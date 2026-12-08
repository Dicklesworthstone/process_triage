//! Bounded Linux Unix-socket topology from the native sock_diag interface.
//!
//! A socketpair's ends have different inode numbers. `/proc/net/unix` does not
//! expose that relationship; `UNIX_DIAG_PEER` does. Names are retained only as a
//! boolean so a named service connection cannot be mistaken for a private pair.
//! The dump covers the calling thread's current network namespace. Callers must
//! bind that namespace to their target before using its evidence.
//!
//! Wire layouts follow `linux/{netlink,sock_diag,unix_diag}.h`. See also
//! <https://www.kernel.org/doc/html/latest/userspace-api/netlink/intro.html>.

use std::collections::BTreeMap;
use std::io;
use std::mem::size_of;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Instant;

const HEADER_LEN: usize = 16;
const DIAG_LEN: usize = 16;
const REQUEST_LEN: usize = 24;
const SOCK_DIAG_BY_FAMILY: u16 = 20;
const NLM_F_REQUEST: u16 = 1;
const NLM_F_MULTI: u16 = 2;
const NLM_F_DUMP_INTR: u16 = 0x10;
const NLM_F_DUMP_FILTERED: u16 = 0x20;
const NLM_F_DUMP: u16 = 0x300;
const NLMSG_NOOP: u16 = 1;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLMSG_OVERRUN: u16 = 4;
const UDIAG_SHOW_NAME: u32 = 1;
const UDIAG_SHOW_PEER: u32 = 4;
// UNIX_DIAG_NAME is zero, unlike most Netlink attribute enumerations.
const UNIX_DIAG_NAME: u16 = 0;
const UNIX_DIAG_PEER: u16 = 2;
const ESTABLISHED: u8 = 1;
const RECEIVE_BYTES: usize = 64 * 1024;
const MAX_DUMP_BYTES: usize = 64 * 1024 * 1024;
const MAX_DUMP_ENTRIES: usize = 200_000;
static NEXT_SEQUENCE: AtomicU32 = AtomicU32::new(0);

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UnixSocketDiag {
    pub inode: u64,
    pub peer_inode: Option<u64>,
    pub socket_type: u8,
    pub state: u8,
    pub named: bool,
}

pub(crate) type UnixSocketTable = BTreeMap<u64, UnixSocketDiag>;

/// No partial snapshot is returned for errors, timeouts or exhausted limits.
#[derive(Debug, thiserror::Error)]
pub(crate) enum UnixDiagError {
    #[error("Unix socket diagnostic {operation} failed: {source}")]
    Io {
        operation: &'static str,
        #[source]
        source: io::Error,
    },
    #[error("Unix socket diagnostic deadline expired")]
    Deadline,
    #[error("Unix socket diagnostic entry limit exceeded")]
    EntryLimit,
    #[error("Unix socket diagnostic byte limit exceeded")]
    ByteLimit,
    #[error("Unix socket diagnostic datagram was truncated or overrun")]
    Truncated,
    #[error("Unix socket diagnostic dump was interrupted; retry a fresh observation")]
    InterruptedDump,
    #[error("Unix socket diagnostic kernel error: {0}")]
    Kernel(i32),
    #[error("malformed Unix socket diagnostic response: {0}")]
    Malformed(&'static str),
    #[error("Unix socket diagnostic response did not match the kernel request")]
    UnexpectedReply,
    #[error("anonymous Unix socket peer topology is incomplete or changed")]
    IncompletePeer,
}

fn syscall_error(operation: &'static str) -> UnixDiagError {
    UnixDiagError::Io {
        operation,
        source: io::Error::last_os_error(),
    }
}

fn check_deadline(deadline: Instant) -> Result<(), UnixDiagError> {
    if Instant::now() >= deadline {
        Err(UnixDiagError::Deadline)
    } else {
        Ok(())
    }
}

fn netlink_address() -> libc::sockaddr_nl {
    // SAFETY: every sockaddr_nl field is an integer; all-zero is valid. Its
    // private padding must remain initialized for the syscall.
    let mut address: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    address.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    address
}

fn wait_ready(fd: RawFd, events: libc::c_short, deadline: Instant) -> Result<(), UnixDiagError> {
    loop {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .filter(|remaining| !remaining.is_zero())
            .ok_or(UnixDiagError::Deadline)?;
        let millis = remaining
            .as_millis()
            .saturating_add(1)
            .min(i32::MAX as u128) as i32;
        let mut descriptor = libc::pollfd {
            fd,
            events,
            revents: 0,
        };
        // SAFETY: descriptor is one initialized, writable pollfd for this call.
        let result = unsafe { libc::poll(&mut descriptor, 1, millis) };
        if result < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(syscall_error("poll"));
        }
        check_deadline(deadline)?;
        if descriptor.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
            return Err(UnixDiagError::Malformed(
                "diagnostic socket became unavailable",
            ));
        }
        if result > 0 && descriptor.revents & events != 0 {
            return Ok(());
        }
    }
}

fn request(sequence: u32, port_id: u32) -> [u8; HEADER_LEN + REQUEST_LEN] {
    let mut bytes = [0; HEADER_LEN + REQUEST_LEN];
    bytes[0..4].copy_from_slice(&((HEADER_LEN + REQUEST_LEN) as u32).to_ne_bytes());
    bytes[4..6].copy_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
    bytes[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
    bytes[8..12].copy_from_slice(&sequence.to_ne_bytes());
    bytes[12..16].copy_from_slice(&port_id.to_ne_bytes());
    bytes[16] = libc::AF_UNIX as u8;
    bytes[20..24].copy_from_slice(&u32::MAX.to_ne_bytes()); // every socket state
    bytes[28..32].copy_from_slice(&(UDIAG_SHOW_NAME | UDIAG_SHOW_PEER).to_ne_bytes());
    bytes[32..40].fill(0xff); // INET_DIAG_NOCOOKIE
    bytes
}

/// Observe one complete, bounded dump in the caller's current network namespace.
pub(crate) fn collect_unix_diag(
    deadline: Instant,
    max_entries: usize,
) -> Result<UnixSocketTable, UnixDiagError> {
    collect_diag(deadline, max_entries, request, UnixSocketTable::new())
}

fn collect_diag<B: AsRef<[u8]>, T: DiagnosticRows>(
    deadline: Instant,
    max_entries: usize,
    build_request: impl FnOnce(u32, u32) -> B,
    rows: T,
) -> Result<T, UnixDiagError> {
    check_deadline(deadline)?;
    if max_entries == 0 || max_entries > MAX_DUMP_ENTRIES {
        return Err(UnixDiagError::EntryLimit);
    }
    // SAFETY: socket takes value arguments. SOCK_NONBLOCK applies to subsequent
    // operations; SOCK_CLOEXEC prevents inheritance by helper tools.
    let raw = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            libc::NETLINK_SOCK_DIAG,
        )
    };
    if raw < 0 {
        return Err(syscall_error("socket"));
    }
    // SAFETY: this is the only owner of the successfully created descriptor.
    let socket = unsafe { OwnedFd::from_raw_fd(raw) };
    let mut local = netlink_address();
    let mut address_len = size_of::<libc::sockaddr_nl>() as libc::socklen_t;
    // SAFETY: local points to a fully initialized sockaddr_nl of address_len.
    if unsafe {
        libc::bind(
            socket.as_raw_fd(),
            (&local as *const libc::sockaddr_nl).cast(),
            address_len,
        )
    } < 0
    {
        return Err(syscall_error("bind"));
    }
    // SAFETY: getsockname receives writable storage and its actual capacity.
    if unsafe {
        libc::getsockname(
            socket.as_raw_fd(),
            (&mut local as *mut libc::sockaddr_nl).cast(),
            &mut address_len,
        )
    } < 0
    {
        return Err(syscall_error("getsockname"));
    }
    if address_len as usize != size_of::<libc::sockaddr_nl>()
        || local.nl_family != libc::AF_NETLINK as libc::sa_family_t
        || local.nl_pid == 0
        || local.nl_groups != 0
    {
        return Err(UnixDiagError::UnexpectedReply);
    }
    let sequence = NEXT_SEQUENCE
        .fetch_add(1, Ordering::Relaxed)
        .wrapping_add(1)
        .max(1);
    let request = build_request(sequence, local.nl_pid);
    let bytes = request.as_ref();
    let kernel = netlink_address();
    loop {
        check_deadline(deadline)?;
        // SAFETY: bytes and kernel remain valid for their exact lengths. Port
        // zero addresses the kernel, never an arbitrary userspace peer.
        let written = unsafe {
            libc::sendto(
                socket.as_raw_fd(),
                bytes.as_ptr().cast(),
                bytes.len(),
                libc::MSG_DONTWAIT,
                (&kernel as *const libc::sockaddr_nl).cast(),
                size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if written < 0 {
            match io::Error::last_os_error().kind() {
                io::ErrorKind::Interrupted => continue,
                io::ErrorKind::WouldBlock => {
                    wait_ready(socket.as_raw_fd(), libc::POLLOUT, deadline)?;
                    continue;
                }
                _ => return Err(syscall_error("send")),
            }
        }
        if written as usize != bytes.len() {
            return Err(UnixDiagError::Malformed("short diagnostic request"));
        }
        break;
    }

    let mut parser = DumpParser::with_rows(sequence, local.nl_pid, max_entries, rows);
    let mut buffer = vec![0u8; RECEIVE_BYTES];
    let mut received_bytes = 0usize;
    while !parser.done {
        check_deadline(deadline)?;
        let mut sender = netlink_address();
        let mut iovec = libc::iovec {
            iov_base: buffer.as_mut_ptr().cast(),
            iov_len: buffer.len(),
        };
        // SAFETY: zero initializes msghdr; pointer fields below refer to live
        // storage with exact writable capacities throughout recvmsg.
        let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
        message.msg_name = (&mut sender as *mut libc::sockaddr_nl).cast();
        message.msg_namelen = size_of::<libc::sockaddr_nl>() as libc::socklen_t;
        message.msg_iov = &mut iovec;
        message.msg_iovlen = 1;
        // SAFETY: message describes writable sender/iovec/buffer storage. No
        // ancillary buffer is supplied; received lengths are checked below.
        let received =
            unsafe { libc::recvmsg(socket.as_raw_fd(), &mut message, libc::MSG_DONTWAIT) };
        if received < 0 {
            match io::Error::last_os_error().kind() {
                io::ErrorKind::Interrupted => continue,
                io::ErrorKind::WouldBlock => {
                    wait_ready(socket.as_raw_fd(), libc::POLLIN, deadline)?;
                    continue;
                }
                _ => return Err(syscall_error("receive")),
            }
        }
        validate_datagram_metadata(
            received as usize,
            buffer.len(),
            message.msg_flags,
            &sender,
            message.msg_namelen,
        )?;
        received_bytes = received_bytes
            .checked_add(received as usize)
            .filter(|&bytes| bytes <= MAX_DUMP_BYTES)
            .ok_or(UnixDiagError::ByteLimit)?;
        parser.datagram(&buffer[..received as usize], deadline)?;
    }
    check_deadline(deadline)?;
    Ok(parser.sockets)
}

/// Observe bound, inactive TCP sockets. Linux omits them from /proc/net/tcp{,6}.
/// Older kernels can return a successful, empty dump for an unknown state
/// bit. Require the dump to include an unlistening control socket, created
/// on a kernel-assigned port and excluded from the returned observations.
pub fn bound_inactive_tcp_ports() -> Result<BTreeMap<u64, u16>, String> {
    use std::os::unix::fs::MetadataExt;
    use std::time::Duration;

    let deadline = Instant::now() + Duration::from_millis(500);
    let mut ports = BTreeMap::new();
    for family in [libc::AF_INET, libc::AF_INET6] {
        let Some(control) = bind_tcp_control(family).map_err(|error| error.to_string())? else {
            continue;
        };
        let inode = control.metadata().map_err(|error| error.to_string())?.ino();
        let family = family as u8;
        let rows = collect_diag(
            deadline,
            MAX_DUMP_ENTRIES,
            |sequence, port_id| bound_tcp_request(sequence, port_id, family),
            BoundTcpRows {
                family,
                ports: BTreeMap::new(),
            },
        )
        .map_err(|error| error.to_string())?;
        ports.extend(rows.without_control(inode)?);
    }
    Ok(ports)
}

fn bind_tcp_control(family: i32) -> io::Result<Option<std::fs::File>> {
    // SAFETY: all arguments are values. The socket never listens or connects.
    let fd = unsafe { libc::socket(family, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        let error = io::Error::last_os_error();
        if family == libc::AF_INET6
            && matches!(
                error.raw_os_error(),
                Some(libc::EAFNOSUPPORT | libc::EPROTONOSUPPORT)
            )
        {
            return Ok(None);
        }
        return Err(error);
    }
    // SAFETY: fd was just created and has no other owner.
    let control = unsafe { std::fs::File::from_raw_fd(fd) };
    // SAFETY: zero initializes the wildcard address and ephemeral port.
    let mut address: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    address.ss_family = family as libc::sa_family_t;
    let size = if family == libc::AF_INET {
        size_of::<libc::sockaddr_in>()
    } else {
        size_of::<libc::sockaddr_in6>()
    };
    // SAFETY: sockaddr_storage has sufficient size and alignment for
    // both family-specific structures and stays live throughout the call.
    if unsafe {
        libc::bind(
            control.as_raw_fd(),
            (&address as *const libc::sockaddr_storage).cast(),
            size as libc::socklen_t,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(Some(control))
}

fn bound_tcp_request(sequence: u32, port_id: u32, family: u8) -> [u8; HEADER_LEN + 56] {
    // inet_diag_req_v2 contains an inet_diag_sockid. Port and address zero
    // select all endpoints. The cookie uses INET_DIAG_NOCOOKIE.
    let mut bytes = [0; HEADER_LEN + 56];
    bytes[..HEADER_LEN].copy_from_slice(&request(sequence, port_id)[..HEADER_LEN]);
    bytes[..4].copy_from_slice(&((HEADER_LEN + 56) as u32).to_ne_bytes());
    bytes[16] = family;
    bytes[17] = libc::IPPROTO_TCP as u8;
    bytes[20..24].copy_from_slice(&(1u32 << 13).to_ne_bytes()); // TCPF_BOUND_INACTIVE
    bytes[64..72].fill(0xff);
    bytes
}

struct BoundTcpRows {
    family: u8,
    ports: BTreeMap<u64, u16>,
}

impl BoundTcpRows {
    fn without_control(mut self, inode: u64) -> Result<BTreeMap<u64, u16>, String> {
        self.ports
            .remove(&inode)
            .ok_or("kernel did not report the bound TCP control socket")?;
        Ok(self.ports)
    }
}

impl DiagnosticRows for BoundTcpRows {
    fn insert_row(&mut self, payload: &[u8]) -> Result<(), UnixDiagError> {
        // inet_diag_msg: idiag_sport is network-order and idiag_inode is a
        // native-order u32. Extra inet_diag attributes are irrelevant here.
        if payload.len() < 72 || payload[0] != self.family {
            return Err(UnixDiagError::Malformed("invalid TCP diagnostic header"));
        }
        let port = u16::from_be_bytes([payload[4], payload[5]]);
        let inode = u64::from(u32_at(payload, 68));
        if inode == 0 || port == 0 || self.ports.insert(inode, port).is_some() {
            return Err(UnixDiagError::Malformed(
                "invalid or duplicate bound TCP socket",
            ));
        }
        Ok(())
    }
}

fn validate_datagram_metadata(
    received: usize,
    capacity: usize,
    flags: libc::c_int,
    sender: &libc::sockaddr_nl,
    address_len: libc::socklen_t,
) -> Result<(), UnixDiagError> {
    if received == 0 {
        return Err(UnixDiagError::Malformed("EOF before dump completion"));
    }
    if received > capacity || flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0 {
        return Err(UnixDiagError::Truncated);
    }
    if address_len as usize != size_of::<libc::sockaddr_nl>()
        || sender.nl_family != libc::AF_NETLINK as libc::sa_family_t
        || sender.nl_pid != 0
        || sender.nl_groups != 0
    {
        return Err(UnixDiagError::UnexpectedReply);
    }
    Ok(())
}

/// Return only a confirmed anonymous connected pair. Named clients and listeners
/// never inherit protection. Missing/conflicting topology remains unknown.
pub(crate) fn anonymous_peer(
    table: &UnixSocketTable,
    inode: u64,
) -> Result<Option<u64>, UnixDiagError> {
    let socket = table.get(&inode).ok_or(UnixDiagError::IncompletePeer)?;
    if socket.named
        || socket.state != ESTABLISHED
        || !matches!(
            i32::from(socket.socket_type),
            libc::SOCK_STREAM | libc::SOCK_SEQPACKET
        )
    {
        return Ok(None);
    }
    let peer_inode = socket.peer_inode.ok_or(UnixDiagError::IncompletePeer)?;
    let peer = table
        .get(&peer_inode)
        .ok_or(UnixDiagError::IncompletePeer)?;
    if peer.named {
        return Ok(None);
    }
    if peer_inode == inode
        || peer.peer_inode != Some(inode)
        || peer.state != ESTABLISHED
        || peer.socket_type != socket.socket_type
    {
        return Err(UnixDiagError::IncompletePeer);
    }
    Ok(Some(peer_inode))
}

fn u16_at(bytes: &[u8], offset: usize) -> u16 {
    u16::from_ne_bytes([bytes[offset], bytes[offset + 1]])
}

fn u32_at(bytes: &[u8], offset: usize) -> u32 {
    u32::from_ne_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

fn aligned(len: usize) -> Result<usize, UnixDiagError> {
    len.checked_add(3)
        .map(|len| len & !3)
        .ok_or(UnixDiagError::Malformed("alignment overflow"))
}

trait DiagnosticRows {
    fn insert_row(&mut self, payload: &[u8]) -> Result<(), UnixDiagError>;
}

impl DiagnosticRows for UnixSocketTable {
    fn insert_row(&mut self, payload: &[u8]) -> Result<(), UnixDiagError> {
        let socket = parse_socket(payload)?;
        if self.insert(socket.inode, socket).is_some() {
            return Err(UnixDiagError::Malformed("duplicate socket inode"));
        }
        Ok(())
    }
}

struct DumpParser<T = UnixSocketTable> {
    sequence: u32,
    port_id: u32,
    max_entries: usize,
    sockets: T,
    entries: usize,
    done: bool,
}

#[cfg(test)]
impl DumpParser {
    fn new(sequence: u32, port_id: u32, max_entries: usize) -> Self {
        Self::with_rows(sequence, port_id, max_entries, UnixSocketTable::new())
    }
}

impl<T: DiagnosticRows> DumpParser<T> {
    fn with_rows(sequence: u32, port_id: u32, max_entries: usize, sockets: T) -> Self {
        Self {
            sequence,
            port_id,
            max_entries,
            sockets,
            entries: 0,
            done: false,
        }
    }

    fn datagram(&mut self, mut bytes: &[u8], deadline: Instant) -> Result<(), UnixDiagError> {
        if bytes.is_empty() {
            return Err(UnixDiagError::Malformed("empty datagram"));
        }
        while !bytes.is_empty() {
            check_deadline(deadline)?;
            if self.done {
                return Err(UnixDiagError::Malformed("message after dump completion"));
            }
            if bytes.len() < HEADER_LEN {
                return Err(UnixDiagError::Malformed("short Netlink header"));
            }
            let len = u32_at(bytes, 0) as usize;
            if len < HEADER_LEN || len > bytes.len() {
                return Err(UnixDiagError::Malformed("invalid Netlink message length"));
            }
            let flags = u16_at(bytes, 6);
            if u32_at(bytes, 8) != self.sequence || u32_at(bytes, 12) != self.port_id {
                return Err(UnixDiagError::UnexpectedReply);
            }
            if flags & NLM_F_DUMP_INTR != 0 {
                return Err(UnixDiagError::InterruptedDump);
            }
            if flags & NLM_F_DUMP_FILTERED != 0 {
                return Err(UnixDiagError::Malformed(
                    "unexpectedly filtered socket dump",
                ));
            }
            let payload = &bytes[HEADER_LEN..len];
            match u16_at(bytes, 4) {
                SOCK_DIAG_BY_FAMILY => {
                    if flags & NLM_F_MULTI == 0 {
                        return Err(UnixDiagError::Malformed("non-multipart diagnostic row"));
                    }
                    if self.entries >= self.max_entries {
                        return Err(UnixDiagError::EntryLimit);
                    }
                    self.sockets.insert_row(payload)?;
                    self.entries += 1;
                }
                NLMSG_DONE => {
                    if payload.len() < 4 {
                        return Err(UnixDiagError::Malformed("missing dump completion status"));
                    }
                    kernel_status(payload)?;
                    self.done = true;
                }
                NLMSG_ERROR => {
                    if payload.len() < 4 + HEADER_LEN {
                        return Err(UnixDiagError::Malformed("short Netlink error"));
                    }
                    kernel_status(payload)?;
                    // An acknowledgement does not complete a multipart dump.
                }
                NLMSG_NOOP => {}
                NLMSG_OVERRUN => return Err(UnixDiagError::Truncated),
                _ => return Err(UnixDiagError::Malformed("unexpected Netlink message type")),
            }
            let next = aligned(len)?;
            if next > bytes.len() {
                if len != bytes.len() {
                    return Err(UnixDiagError::Malformed("truncated Netlink alignment"));
                }
                bytes = &[];
            } else {
                bytes = &bytes[next..];
            }
        }
        Ok(())
    }
}

fn kernel_status(payload: &[u8]) -> Result<(), UnixDiagError> {
    let status = i32::from_ne_bytes([payload[0], payload[1], payload[2], payload[3]]);
    if status == 0 {
        Ok(())
    } else if status < 0 {
        Err(UnixDiagError::Kernel(status.saturating_neg()))
    } else {
        Err(UnixDiagError::Malformed("positive kernel error status"))
    }
}

fn parse_socket(payload: &[u8]) -> Result<UnixSocketDiag, UnixDiagError> {
    if payload.len() < DIAG_LEN || payload[0] != libc::AF_UNIX as u8 {
        return Err(UnixDiagError::Malformed("invalid Unix diagnostic header"));
    }
    let inode = u64::from(u32_at(payload, 4));
    if inode == 0 {
        return Err(UnixDiagError::Malformed("zero socket inode"));
    }
    let mut socket = UnixSocketDiag {
        inode,
        peer_inode: None,
        socket_type: payload[1],
        state: payload[2],
        named: false,
    };
    let mut attributes = &payload[DIAG_LEN..];
    let mut peer_seen = false;
    while !attributes.is_empty() {
        if attributes.len() < 4 {
            return Err(UnixDiagError::Malformed("short diagnostic attribute"));
        }
        let len = usize::from(u16_at(attributes, 0));
        if len < 4 || len > attributes.len() {
            return Err(UnixDiagError::Malformed(
                "invalid diagnostic attribute length",
            ));
        }
        let kind = u16_at(attributes, 2);
        match kind & 0x3fff {
            UNIX_DIAG_NAME => {
                // Linux appends a NUL to a full 108-byte filesystem path, so
                // the diagnostic name may be one byte wider than sun_path.
                // Only presence matters here; abstract names are named too.
                if kind != UNIX_DIAG_NAME || socket.named || !(5..=4 + 109).contains(&len) {
                    return Err(UnixDiagError::Malformed("invalid or duplicate socket name"));
                }
                socket.named = true;
            }
            UNIX_DIAG_PEER => {
                if kind != UNIX_DIAG_PEER || peer_seen || len != 8 {
                    return Err(UnixDiagError::Malformed("invalid or duplicate peer inode"));
                }
                peer_seen = true;
                let peer = u64::from(u32_at(attributes, 4));
                socket.peer_inode = (peer != 0).then_some(peer);
            }
            _ => {} // Future attributes do not change the requested topology.
        }
        let next = aligned(len)?;
        if next > attributes.len() {
            if len != attributes.len() {
                return Err(UnixDiagError::Malformed("truncated attribute alignment"));
            }
            attributes = &[];
        } else {
            attributes = &attributes[next..];
        }
    }
    Ok(socket)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::time::Duration;

    const SEQUENCE: u32 = 17;
    const PORT: u32 = 42;

    fn deadline() -> Instant {
        Instant::now() + Duration::from_secs(5)
    }

    fn attribute(kind: u16, payload: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&((4 + payload.len()) as u16).to_ne_bytes());
        bytes.extend_from_slice(&kind.to_ne_bytes());
        bytes.extend_from_slice(payload);
        bytes.resize((bytes.len() + 3) & !3, 0);
        bytes
    }

    fn row(inode: u32, peer: Option<u32>, name: Option<&[u8]>) -> Vec<u8> {
        let mut bytes = vec![0u8; DIAG_LEN];
        bytes[0] = libc::AF_UNIX as u8;
        bytes[1] = libc::SOCK_STREAM as u8;
        bytes[2] = ESTABLISHED;
        bytes[4..8].copy_from_slice(&inode.to_ne_bytes());
        if let Some(peer) = peer {
            bytes.extend(attribute(UNIX_DIAG_PEER, &peer.to_ne_bytes()));
        }
        if let Some(name) = name {
            bytes.extend(attribute(UNIX_DIAG_NAME, name));
        }
        bytes
    }

    fn message(kind: u16, flags: u16, payload: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0u8; HEADER_LEN];
        bytes[0..4].copy_from_slice(&((HEADER_LEN + payload.len()) as u32).to_ne_bytes());
        bytes[4..6].copy_from_slice(&kind.to_ne_bytes());
        bytes[6..8].copy_from_slice(&flags.to_ne_bytes());
        bytes[8..12].copy_from_slice(&SEQUENCE.to_ne_bytes());
        bytes[12..16].copy_from_slice(&PORT.to_ne_bytes());
        bytes.extend_from_slice(payload);
        bytes.resize((bytes.len() + 3) & !3, 0);
        bytes
    }

    fn parser() -> DumpParser {
        DumpParser::new(SEQUENCE, PORT, 32)
    }

    #[test]
    fn bound_tcp_dump_proves_kernel_support_and_excludes_its_probe() {
        for family in [libc::AF_INET as u8, libc::AF_INET6 as u8] {
            let request = bound_tcp_request(SEQUENCE, PORT, family);
            assert_eq!(u32_at(&request, 0), 72);
            assert_eq!(u32_at(&request, 8), SEQUENCE);
            assert_eq!(&request[16..18], &[family, libc::IPPROTO_TCP as u8]);
            assert_eq!(u32_at(&request, 20), 1 << 13);
            assert_eq!(&request[64..72], &[0xff; 8]);
            let new_rows = || BoundTcpRows {
                family,
                ports: BTreeMap::new(),
            };
            assert!(new_rows().without_control(100).is_err());
            let mut parser = DumpParser::with_rows(SEQUENCE, PORT, 32, new_rows());
            for (inode, port) in [(100_u32, 37123_u16), (200, 24003), (201, 24003)] {
                let mut row = [0; 72];
                row[0] = family;
                row[4..6].copy_from_slice(&port.to_be_bytes());
                row[68..72].copy_from_slice(&inode.to_ne_bytes());
                parser
                    .datagram(&message(SOCK_DIAG_BY_FAMILY, NLM_F_MULTI, &row), deadline())
                    .unwrap();
            }
            parser
                .datagram(
                    &message(NLMSG_DONE, NLM_F_MULTI, &0_i32.to_ne_bytes()),
                    deadline(),
                )
                .unwrap();
            assert!(parser.done);
            assert_eq!(
                parser.sockets.without_control(100).unwrap(),
                BTreeMap::from([(200, 24003), (201, 24003)])
            );
        }
    }

    #[test]
    fn bound_tcp_dump_finds_an_unlistening_loopback_port() {
        use std::os::unix::fs::MetadataExt;
        let socket = bind_tcp_control(libc::AF_INET)
            .expect("bind TCP socket")
            .expect("IPv4 required");
        let inode = socket.metadata().unwrap().ino();
        // Converting the descriptor does not call listen(2).
        let socket = std::net::TcpListener::from(OwnedFd::from(socket));
        let port = socket.local_addr().unwrap().port();
        assert_ne!(port, 0);
        match bound_inactive_tcp_ports() {
            Ok(ports) => assert_eq!(ports.get(&inode), Some(&port)),
            Err(error)
                if error.contains("Operation not permitted")
                    || error.contains("Permission denied")
                    || error.contains("kernel did not report the bound TCP control socket") =>
            {
                eprintln!("SKIP bound-only TCP diagnostic unavailable: {error}");
            }
            Err(error) => panic!("bound-only TCP diagnostic failed: {error}"),
        }
    }

    #[test]
    fn native_request_asks_for_all_states_names_and_peers() {
        let bytes = request(SEQUENCE, PORT);
        assert_eq!(u32_at(&bytes, 0), 40);
        assert_eq!(u16_at(&bytes, 4), SOCK_DIAG_BY_FAMILY);
        assert_eq!(u16_at(&bytes, 6), NLM_F_REQUEST | NLM_F_DUMP);
        assert_eq!(bytes[16], libc::AF_UNIX as u8);
        assert_eq!(u32_at(&bytes, 20), u32::MAX);
        assert_eq!(u32_at(&bytes, 28), UDIAG_SHOW_NAME | UDIAG_SHOW_PEER);
        assert_eq!(&bytes[32..40], &[0xff; 8]);
    }

    #[test]
    fn multipart_dump_preserves_peer_links_and_requires_completion() {
        let mut parser = parser();
        parser
            .datagram(
                &message(SOCK_DIAG_BY_FAMILY, NLM_F_MULTI, &row(10, Some(11), None)),
                deadline(),
            )
            .unwrap();
        assert!(!parser.done);
        assert!(matches!(
            anonymous_peer(&parser.sockets, 10),
            Err(UnixDiagError::IncompletePeer)
        ));
        let mut last = message(SOCK_DIAG_BY_FAMILY, NLM_F_MULTI, &row(11, Some(10), None));
        last.extend(message(NLMSG_DONE, NLM_F_MULTI, &0i32.to_ne_bytes()));
        parser.datagram(&last, deadline()).unwrap();
        assert!(parser.done);
        assert_eq!(anonymous_peer(&parser.sockets, 10).unwrap(), Some(11));
        assert_eq!(anonymous_peer(&parser.sockets, 11).unwrap(), Some(10));
    }

    #[test]
    fn named_service_clients_never_become_anonymous_pairs() {
        for name in [
            b"/run/service.sock\0".as_slice(),
            b"\0abstract-service".as_slice(),
            b"\0".as_slice(),
        ] {
            let mut table = UnixSocketTable::new();
            table.insert(10, parse_socket(&row(10, Some(11), None)).unwrap());
            table.insert(11, parse_socket(&row(11, Some(10), Some(name))).unwrap());
            assert_eq!(anonymous_peer(&table, 10).unwrap(), None);
            assert_eq!(anonymous_peer(&table, 11).unwrap(), None);
        }
        for length in [108, 109] {
            let mut name = vec![b'x'; length];
            *name.last_mut().unwrap() = 0;
            assert!(parse_socket(&row(10, None, Some(&name))).unwrap().named);
        }
        assert!(parse_socket(&row(10, None, Some(&[b'x'; 110]))).is_err());
    }

    #[test]
    fn conflicting_or_missing_topology_remains_unknown() {
        let empty = UnixSocketTable::new();
        assert!(matches!(
            anonymous_peer(&empty, 10),
            Err(UnixDiagError::IncompletePeer)
        ));
        for (peer, state, kind) in [
            (Some(12), ESTABLISHED, libc::SOCK_STREAM),
            (Some(10), 7, libc::SOCK_STREAM),
            (Some(10), ESTABLISHED, libc::SOCK_DGRAM),
            (None, ESTABLISHED, libc::SOCK_STREAM),
        ] {
            let mut table = UnixSocketTable::new();
            table.insert(10, parse_socket(&row(10, Some(11), None)).unwrap());
            let mut second = parse_socket(&row(11, peer, None)).unwrap();
            second.state = state;
            second.socket_type = kind as u8;
            table.insert(11, second);
            assert!(matches!(
                anonymous_peer(&table, 10),
                Err(UnixDiagError::IncompletePeer)
            ));
        }
    }

    #[test]
    fn sequenced_packet_pairs_are_recognized_but_unconnected_sockets_are_not() {
        let mut table = UnixSocketTable::new();
        for (inode, peer) in [(10, 11), (11, 10)] {
            let mut socket = parse_socket(&row(inode, Some(peer), None)).unwrap();
            socket.socket_type = libc::SOCK_SEQPACKET as u8;
            table.insert(u64::from(inode), socket);
        }
        assert_eq!(anonymous_peer(&table, 10).unwrap(), Some(11));
        for (state, kind) in [
            (7, libc::SOCK_STREAM),
            (10, libc::SOCK_STREAM),
            (ESTABLISHED, libc::SOCK_DGRAM),
        ] {
            let socket = table.get_mut(&10).unwrap();
            socket.state = state;
            socket.socket_type = kind as u8;
            assert_eq!(anonymous_peer(&table, 10).unwrap(), None);
        }
    }

    #[test]
    fn datagrams_require_complete_bytes_and_the_kernel_sender() {
        let length = size_of::<libc::sockaddr_nl>() as libc::socklen_t;
        let kernel = netlink_address();
        validate_datagram_metadata(32, 64, 0, &kernel, length).unwrap();
        for (received, capacity, flags) in [
            (0, 64, 0),
            (65, 64, 0),
            (32, 64, libc::MSG_TRUNC),
            (32, 64, libc::MSG_CTRUNC),
        ] {
            assert!(
                validate_datagram_metadata(received, capacity, flags, &kernel, length).is_err()
            );
        }
        for change in ["family", "sender", "group", "short_address"] {
            let mut sender = netlink_address();
            let mut address_len = length;
            match change {
                "family" => sender.nl_family = libc::AF_INET as libc::sa_family_t,
                "sender" => sender.nl_pid = 123,
                "group" => sender.nl_groups = 1,
                "short_address" => address_len -= 1,
                _ => unreachable!(),
            }
            assert!(
                matches!(
                    validate_datagram_metadata(32, 64, 0, &sender, address_len),
                    Err(UnixDiagError::UnexpectedReply)
                ),
                "{change}"
            );
        }
    }

    #[test]
    fn malformed_rows_and_attributes_are_rejected_without_panics() {
        let valid = row(10, Some(11), Some(b"abc\0"));
        for len in 0..DIAG_LEN {
            assert!(parse_socket(&valid[..len]).is_err());
        }
        for change in [
            "family",
            "zero_inode",
            "short_attribute",
            "long_attribute",
            "duplicate_peer",
            "duplicate_name",
            "flagged_peer",
            "empty_name",
        ] {
            let mut bytes = valid.clone();
            match change {
                "family" => bytes[0] = libc::AF_INET as u8,
                "zero_inode" => bytes[4..8].fill(0),
                "short_attribute" => bytes[16..18].copy_from_slice(&3u16.to_ne_bytes()),
                "long_attribute" => bytes[16..18].copy_from_slice(&1000u16.to_ne_bytes()),
                "duplicate_peer" => bytes.extend(attribute(UNIX_DIAG_PEER, &12u32.to_ne_bytes())),
                "duplicate_name" => bytes.extend(attribute(UNIX_DIAG_NAME, b"other\0")),
                "flagged_peer" => {
                    bytes[18..20].copy_from_slice(&(UNIX_DIAG_PEER | 0x4000).to_ne_bytes())
                }
                "empty_name" => {
                    bytes = row(10, None, None);
                    bytes.extend(attribute(UNIX_DIAG_NAME, &[]));
                }
                _ => unreachable!(),
            }
            assert!(parse_socket(&bytes).is_err(), "{change}");
        }
    }

    #[test]
    fn malformed_dump_identity_errors_interruptions_and_limits_fail_closed() {
        let valid = message(SOCK_DIAG_BY_FAMILY, NLM_F_MULTI, &row(10, Some(11), None));
        for len in 0..valid.len() {
            assert!(
                parser().datagram(&valid[..len], deadline()).is_err(),
                "len={len}"
            );
        }
        for change in [
            "length",
            "sequence",
            "port",
            "multipart",
            "interrupted",
            "filtered",
            "overrun",
            "duplicate",
            "done_error",
            "short_done",
            "after_done",
        ] {
            let mut bytes = valid.clone();
            match change {
                "length" => bytes[..4].copy_from_slice(&15u32.to_ne_bytes()),
                "sequence" => bytes[8..12].copy_from_slice(&99u32.to_ne_bytes()),
                "port" => bytes[12..16].copy_from_slice(&99u32.to_ne_bytes()),
                "multipart" => bytes[6..8].fill(0),
                "interrupted" => {
                    bytes[6..8].copy_from_slice(&(NLM_F_MULTI | NLM_F_DUMP_INTR).to_ne_bytes())
                }
                "filtered" => {
                    bytes[6..8].copy_from_slice(&(NLM_F_MULTI | NLM_F_DUMP_FILTERED).to_ne_bytes())
                }
                "overrun" => bytes = message(NLMSG_OVERRUN, 0, &[]),
                "duplicate" => bytes.extend(valid.clone()),
                "done_error" => {
                    bytes = message(NLMSG_DONE, NLM_F_MULTI, &(-libc::EINTR).to_ne_bytes())
                }
                "short_done" => bytes = message(NLMSG_DONE, NLM_F_MULTI, &[]),
                "after_done" => {
                    bytes = message(NLMSG_DONE, NLM_F_MULTI, &0i32.to_ne_bytes());
                    bytes.extend(valid.clone());
                }
                _ => unreachable!(),
            }
            assert!(parser().datagram(&bytes, deadline()).is_err(), "{change}");
        }
        assert!(matches!(
            DumpParser::new(SEQUENCE, PORT, 0).datagram(&valid, deadline()),
            Err(UnixDiagError::EntryLimit)
        ));
        assert!(matches!(
            parser().datagram(&valid, Instant::now()),
            Err(UnixDiagError::Deadline)
        ));
        assert!(matches!(
            collect_unix_diag(Instant::now(), 100),
            Err(UnixDiagError::Deadline)
        ));
    }

    #[test]
    fn successful_ack_is_not_dump_completion() {
        let mut payload = vec![0; 4];
        payload.extend_from_slice(&request(SEQUENCE, PORT)[..HEADER_LEN]);
        let mut parser = parser();
        parser
            .datagram(&message(NLMSG_ERROR, 0, &payload), deadline())
            .unwrap();
        assert!(!parser.done);
        payload[..4].copy_from_slice(&(-libc::EPERM).to_ne_bytes());
        assert!(matches!(
            parser.datagram(&message(NLMSG_ERROR, 0, &payload), deadline()),
            Err(UnixDiagError::Kernel(libc::EPERM))
        ));
    }

    fn socket_inode(fd: RawFd) -> u64 {
        let path = std::fs::read_link(format!("/proc/self/fd/{fd}")).unwrap();
        path.to_str()
            .unwrap()
            .strip_prefix("socket:[")
            .unwrap()
            .strip_suffix(']')
            .unwrap()
            .parse()
            .unwrap()
    }

    fn live_table() -> Option<UnixSocketTable> {
        match collect_unix_diag(deadline(), MAX_DUMP_ENTRIES) {
            Ok(table) => Some(table),
            Err(UnixDiagError::Io { source, .. })
                if matches!(
                    source.raw_os_error(),
                    Some(libc::EPERM | libc::EACCES | libc::EAFNOSUPPORT | libc::EPROTONOSUPPORT)
                ) =>
            {
                eprintln!("SKIP native Unix sock_diag: kernel capability unavailable: {source}");
                None
            }
            Err(UnixDiagError::Kernel(error))
                if matches!(
                    error,
                    libc::EPERM | libc::EACCES | libc::ENOENT | libc::EOPNOTSUPP
                ) =>
            {
                eprintln!(
                    "SKIP native Unix sock_diag: kernel diagnostic protocol unavailable ({error})"
                );
                None
            }
            Err(error) => panic!("native Unix sock_diag observation failed: {error}"),
        }
    }

    #[test]
    fn real_socketpair_resolves_both_inodes_without_an_external_tool() {
        let (left, right) = UnixStream::pair().unwrap();
        let left_inode = socket_inode(left.as_raw_fd());
        let right_inode = socket_inode(right.as_raw_fd());
        assert_ne!(left_inode, right_inode);
        let Some(table) = live_table() else { return };
        assert_eq!(
            anonymous_peer(&table, left_inode).unwrap(),
            Some(right_inode)
        );
        assert_eq!(
            anonymous_peer(&table, right_inode).unwrap(),
            Some(left_inode)
        );
    }

    #[test]
    fn real_named_listener_and_client_are_excluded() {
        // Some sandboxes prohibit both sock_diag and named Unix sockets. Probe
        // the independent kernel capability before constructing the fixture.
        if live_table().is_none() {
            return;
        }
        let directory = tempfile::tempdir().unwrap().keep();
        let path = directory.join("service.sock");
        let listener = match UnixListener::bind(&path) {
            Ok(listener) => listener,
            Err(error)
                if matches!(
                    error.raw_os_error(),
                    Some(libc::EPERM | libc::EACCES | libc::EAFNOSUPPORT)
                ) =>
            {
                eprintln!("SKIP named Unix socket fixture: kernel capability unavailable: {error}");
                return;
            }
            Err(error) => panic!("cannot create named Unix socket fixture: {error}"),
        };
        let client = UnixStream::connect(&path).unwrap();
        let (accepted, _) = listener.accept().unwrap();
        let table = live_table().expect("diagnostic capability was already verified");
        for fd in [
            listener.as_raw_fd(),
            client.as_raw_fd(),
            accepted.as_raw_fd(),
        ] {
            assert_eq!(anonymous_peer(&table, socket_inode(fd)).unwrap(), None);
        }
    }
}
