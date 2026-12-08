//! Network connection collection for process analysis.
//!
//! This module provides network connection information per process:
//! - TCP/UDP/Unix socket enumeration
//! - Connection states (ESTABLISHED, LISTEN, TIME_WAIT, etc.)
//! - Local and remote addresses
//! - Per-process socket counts
//!
//! # Data Sources
//! - `/proc/[pid]/net/*` - Socket tables in the target's network namespace
//! - `/proc/[pid]/task/[tid]/fd/` - All task descriptor tables, including unshared ones

use pt_common::{IdentityQuality, ProcessIdentity, StartId};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{BufRead, BufReader, Read};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

/// Identity of a network namespace, held open for the lifetime of its snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct NetworkNamespace {
    pub device: u64,
    pub inode: u64,
}

impl NetworkNamespace {
    fn from_metadata(metadata: &fs::Metadata) -> Self {
        Self {
            device: metadata.dev(),
            inode: metadata.ino(),
        }
    }

    pub fn resource_key(&self, resource: &str) -> String {
        format!("netns:{}:{}:{resource}", self.device, self.inode)
    }
}

/// Network connection information for a process.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NetworkInfo {
    /// Namespace in which socket addresses were observed. Legacy serialized
    /// observations without this field cannot establish cross-process sharing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<NetworkNamespace>,
    /// Total socket count by protocol.
    pub socket_counts: SocketCounts,
    /// Active TCP connections.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tcp_connections: Vec<TcpConnection>,
    /// Active UDP sockets.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub udp_sockets: Vec<UdpSocket>,
    /// Listening ports (TCP and UDP).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub listen_ports: Vec<ListenPort>,
    /// Unix domain sockets.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unix_sockets: Vec<UnixSocket>,
}

/// Identity-validated positive observations and explicit attribution gaps.
/// Unmatched descriptors never establish that no listeners exist, and must not
/// erase listeners that were resolved in the same stable process/namespace.
#[derive(Debug, Clone)]
pub struct NetworkObservation {
    pub info: NetworkInfo,
    pub unavailable: Vec<String>,
}

impl NetworkInfo {
    /// TCP rows whose kernel queue counters describe stream data. Linux uses
    /// the LISTEN receive counter for the number of pending accepts on both
    /// IPv4 and IPv6. Keep those raw rows for listener diagnostics.
    pub fn tcp_data_connections(&self) -> impl Iterator<Item = &TcpConnection> {
        self.tcp_connections.iter().filter(|c| !c.state.is_listen())
    }

    /// Observed receive queue bytes across non-listening TCP sockets.
    pub fn total_rx_queue(&self) -> u64 {
        self.tcp_data_connections()
            .map(|c| u64::from(c.rx_queue))
            .sum()
    }

    /// Observed transmit queue bytes across non-listening TCP sockets.
    pub fn total_tx_queue(&self) -> u64 {
        self.tcp_data_connections()
            .map(|c| u64::from(c.tx_queue))
            .sum()
    }

    /// Whether any observed TCP data queue exceeds the threshold in bytes.
    pub fn has_saturated_queue(&self, threshold: u32) -> bool {
        self.tcp_data_connections()
            .any(|c| c.rx_queue > threshold || c.tx_queue > threshold)
    }

    /// A large observed TCP queue supports a positive backlog signal. A
    /// single observation cannot establish spare capacity or throughput.
    pub fn observed_queue_saturation(&self) -> Option<bool> {
        self.has_saturated_queue(4096).then_some(true)
    }
}

#[derive(Debug, Default)]
struct NetworkTables {
    tcp_by_inode: HashMap<u64, TcpConnection>,
    udp_by_inode: HashMap<u64, UdpSocket>,
    unix_by_inode: HashMap<u64, UnixSocket>,
    other_inodes: HashSet<u64>,
}

type ObservedNetworkTables = Result<Arc<NetworkTables>, (std::io::ErrorKind, String)>;

/// Hard limits for one pass over a process's complete thread group. Descriptor
/// visits include inherited duplicates, while reported sockets are deduplicated.
pub const NETWORK_MAX_TASKS: usize = 1024;
pub const NETWORK_MAX_DESCRIPTORS: usize = 50_000;

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct TaskNetworkInventory {
    identities: Vec<(u32, (u64, u64, u64, u32))>,
    pub(crate) socket_inodes: HashSet<u64>,
}

#[derive(Debug)]
struct NamespaceTables {
    _namespace: fs::File,
    tables: OnceLock<ObservedNetworkTables>,
}

/// Scan-scoped socket tables, indexed by network namespace and socket inode.
///
/// Tables are read lazily from `/proc/PID/net` once per observed namespace.
/// Holding namespace handles prevents inode reuse while the snapshot is alive.
/// Construct a fresh snapshot for each scan and before action-time validation.
#[derive(Debug)]
pub struct NetworkSnapshot {
    proc_root: PathBuf,
    namespaces: Mutex<HashMap<NetworkNamespace, Arc<NamespaceTables>>>,
    max_namespaces: usize,
    max_namespace_bytes: usize,
}

impl Default for NetworkSnapshot {
    fn default() -> Self {
        Self {
            proc_root: PathBuf::from("/proc"),
            namespaces: Mutex::new(HashMap::new()),
            max_namespaces: usize::MAX,
            max_namespace_bytes: 16 * 1024 * 1024,
        }
    }
}

impl NetworkSnapshot {
    /// Start a scan-scoped snapshot. Each namespace is collected on first use.
    pub fn collect() -> Self {
        Self::default()
    }

    /// Bound the number of namespace tables retained and their aggregate input
    /// bytes per namespace. Exhaustion is unavailable evidence, never an empty
    /// socket inventory. A namespace is charged only on its first collection.
    pub fn with_limits(max_namespaces: usize, max_namespace_bytes: usize) -> Self {
        Self {
            max_namespaces,
            max_namespace_bytes,
            ..Self::default()
        }
    }

    /// Get complete network evidence, retaining diagnostics for inaccessible,
    /// truncated, unclassified or changing observations.
    pub fn get_process_info_checked(&self, pid: u32) -> std::io::Result<NetworkInfo> {
        let observation = self.observe_process(pid)?;
        if let Some(reason) = observation.unavailable.first() {
            return Err(invalid_network(reason));
        }
        Ok(observation.info)
    }

    /// Retain known sockets alongside unmatched-inode diagnostics. Namespace,
    /// process incarnation and the complete descriptor set are revalidated
    /// before exposing any result, including a partial one. Unreadable or
    /// malformed tables and changing process scopes remain errors.
    pub fn observe_process(&self, pid: u32) -> std::io::Result<NetworkObservation> {
        self.observe_process_with_identity(pid, None)
    }

    /// Join network evidence only to the exact process incarnation recorded by
    /// the caller. In addition to the live scope checks, validate boot ID,
    /// kernel start ticks and owner UID before any socket table is read.
    pub fn observe_identity(
        &self,
        expected: &ProcessIdentity,
    ) -> std::io::Result<NetworkObservation> {
        if expected.quality != IdentityQuality::Full {
            return Err(invalid_network(
                "network observation requires a complete process identity",
            ));
        }
        self.observe_process_with_identity(expected.pid.0, Some(expected))
    }

    fn observe_process_with_identity(
        &self,
        pid: u32,
        expected: Option<&ProcessIdentity>,
    ) -> std::io::Result<NetworkObservation> {
        let process_dir = self.proc_root.join(pid.to_string());
        let before = read_network_process_identity(&process_dir, pid)?;
        if let Some(expected) = expected {
            let boot_id = fs::read_to_string(self.proc_root.join("sys/kernel/random/boot_id"))?;
            let boot_id = boot_id.trim();
            if uuid::Uuid::parse_str(boot_id).is_err()
                || expected.start_id != StartId::from_linux(boot_id, before.2, pid)
                || expected.uid != before.3
            {
                return Err(invalid_network(
                    "process identity no longer matches the snapshot (boot ID, start time or UID)",
                ));
            }
        }
        let namespace_handle = fs::File::open(process_dir.join("ns/net"))?;
        let namespace = NetworkNamespace::from_metadata(&namespace_handle.metadata()?);
        let inventory = read_task_network_inventory(
            &process_dir,
            namespace,
            NETWORK_MAX_TASKS,
            NETWORK_MAX_DESCRIPTORS,
        )?;
        let mut observation = NetworkObservation {
            info: NetworkInfo {
                namespace: Some(namespace),
                ..NetworkInfo::default()
            },
            unavailable: Vec::new(),
        };

        if !inventory.socket_inodes.is_empty() {
            let tables = self.tables_for(&process_dir, namespace, namespace_handle)?;
            observation = tables.process_observation(&inventory.socket_inodes, namespace);
        }

        revalidate_network_observation(&process_dir, pid, namespace, before, &inventory)?;
        Ok(observation)
    }

    /// Get complete evidence, or `None` when its coverage cannot be established.
    pub fn get_process_info(&self, pid: u32) -> Option<NetworkInfo> {
        self.get_process_info_checked(pid).ok()
    }

    fn tables_for(
        &self,
        process_dir: &Path,
        namespace: NetworkNamespace,
        handle: fs::File,
    ) -> std::io::Result<Arc<NetworkTables>> {
        check_network_namespace(process_dir, namespace)?;
        let entry = {
            let mut namespaces = self
                .namespaces
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !namespaces.contains_key(&namespace) && namespaces.len() >= self.max_namespaces {
                return Err(invalid_network(
                    "network namespace inspection limit reached",
                ));
            }
            Arc::clone(namespaces.entry(namespace).or_insert_with(|| {
                Arc::new(NamespaceTables {
                    _namespace: handle,
                    tables: OnceLock::new(),
                })
            }))
        };
        // Serialize only readers of the same namespace. Different containers
        // can collect in parallel; a shared namespace is still parsed once.
        let observed = entry.tables.get_or_init(|| {
            let result =
                NetworkTables::read_from(&process_dir.join("net"), self.max_namespace_bytes)
                    .and_then(|tables| {
                        check_network_namespace(process_dir, namespace)?;
                        Ok(Arc::new(tables))
                    });
            result.map_err(|error| (error.kind(), error.to_string()))
        });
        match observed {
            Ok(tables) => Ok(Arc::clone(tables)),
            Err((kind, reason)) => Err(std::io::Error::new(*kind, reason.clone())),
        }
    }
}

fn invalid_network(reason: &str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, reason)
}

pub(crate) fn read_network_process_identity(
    process_dir: &Path,
    pid: u32,
) -> std::io::Result<(u64, u64, u64, u32)> {
    let directory = fs::metadata(process_dir)?;
    let content = fs::read_to_string(process_dir.join("stat"))?;
    let stat = super::proc_parsers::parse_required_proc_stat_content(pid, &content)
        .map_err(|error| invalid_network(&error.to_string()))?;
    Ok((
        directory.dev(),
        directory.ino(),
        stat.starttime,
        directory.uid(),
    ))
}

fn check_network_namespace(process_dir: &Path, expected: NetworkNamespace) -> std::io::Result<()> {
    let observed = NetworkNamespace::from_metadata(&fs::metadata(process_dir.join("ns/net"))?);
    if observed != expected {
        return Err(invalid_network(
            "network namespace changed during collection",
        ));
    }
    Ok(())
}

pub(crate) fn revalidate_network_observation(
    process_dir: &Path,
    pid: u32,
    namespace: NetworkNamespace,
    identity: (u64, u64, u64, u32),
    inventory: &TaskNetworkInventory,
) -> std::io::Result<()> {
    // Neither a namespace switch nor PID reuse may join evidence from two
    // processes. FD or task churn also makes a negative observation unsafe.
    let observed = read_task_network_inventory(
        process_dir,
        namespace,
        NETWORK_MAX_TASKS,
        NETWORK_MAX_DESCRIPTORS,
    )?;
    check_network_namespace(process_dir, namespace)?;
    if read_network_process_identity(process_dir, pid)? != identity || &observed != inventory {
        return Err(invalid_network(
            "process, tasks or socket descriptors changed during collection",
        ));
    }
    Ok(())
}

fn read_task_ids(process_dir: &Path, max_tasks: usize) -> std::io::Result<Vec<u32>> {
    let mut tids = Vec::new();
    for entry in fs::read_dir(process_dir.join("task"))? {
        if tids.len() >= max_tasks {
            return Err(invalid_network("network task inspection limit exceeded"));
        }
        let entry = entry?;
        let tid = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
            .filter(|tid| *tid != 0)
            .ok_or_else(|| invalid_network("invalid task directory entry"))?;
        tids.push(tid);
    }
    if tids.is_empty() {
        return Err(invalid_network(
            "process task inventory is empty or unavailable",
        ));
    }
    tids.sort_unstable();
    Ok(tids)
}

pub(crate) fn read_task_network_inventory(
    process_dir: &Path,
    namespace: NetworkNamespace,
    max_tasks: usize,
    max_descriptors: usize,
) -> std::io::Result<TaskNetworkInventory> {
    let tids = read_task_ids(process_dir, max_tasks)?;
    let mut inventory = TaskNetworkInventory {
        identities: Vec::with_capacity(tids.len()),
        socket_inodes: HashSet::new(),
    };
    let mut remaining_descriptors = max_descriptors;
    for &tid in &tids {
        let task_dir = process_dir.join("task").join(tid.to_string());
        let identity = read_network_process_identity(&task_dir, tid)?;
        // A thread can unshare its descriptor table or network namespace.
        // Different namespaces cannot be attributed using the leader's tables.
        check_network_namespace(&task_dir, namespace)?;
        inventory
            .socket_inodes
            .extend(read_socket_inodes_with_budget(
                &task_dir.join("fd"),
                &mut remaining_descriptors,
            )?);
        check_network_namespace(&task_dir, namespace)?;
        if read_network_process_identity(&task_dir, tid)? != identity {
            return Err(invalid_network("task identity changed during collection"));
        }
        inventory.identities.push((tid, identity));
    }
    if read_task_ids(process_dir, max_tasks)? != tids {
        return Err(invalid_network(
            "process task census changed during collection",
        ));
    }
    Ok(inventory)
}

fn read_optional_socket_table(
    path: &Path,
    remaining_bytes: &mut usize,
) -> std::io::Result<Option<String>> {
    match fs::File::open(path) {
        Ok(file) => {
            let mut content = String::new();
            file.take(remaining_bytes.saturating_add(1) as u64)
                .read_to_string(&mut content)
                .map_err(|error| {
                    std::io::Error::new(error.kind(), format!("{}: {error}", path.display()))
                })?;
            if content.len() > *remaining_bytes {
                return Err(invalid_network(&format!(
                    "{}: network namespace table byte limit exceeded",
                    path.display()
                )));
            }
            *remaining_bytes -= content.len();
            Ok(Some(content))
        }
        // Protocol modules (notably IPv6) may be absent. This never proves
        // absence: every descriptor must still resolve through another table.
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(std::io::Error::new(
            error.kind(),
            format!("{}: {error}", path.display()),
        )),
    }
}

impl NetworkTables {
    fn read_from(net_dir: &Path, mut remaining_bytes: usize) -> std::io::Result<Self> {
        let mut tables = Self::default();
        for (name, ipv6, tcp) in [
            ("tcp", false, true),
            ("tcp6", true, true),
            ("udp", false, false),
            ("udp6", true, false),
        ] {
            let Some(content) =
                read_optional_socket_table(&net_dir.join(name), &mut remaining_bytes)?
            else {
                continue;
            };
            validate_inet_table(&content, ipv6)?;
            if tcp {
                for connection in parse_proc_net_tcp_reader(content.as_bytes(), ipv6) {
                    tables.tcp_by_inode.insert(connection.inode, connection);
                }
            } else {
                for socket in parse_proc_net_udp_reader(content.as_bytes(), ipv6) {
                    tables.udp_by_inode.insert(socket.inode, socket);
                }
            }
        }
        if let Some(content) =
            read_optional_socket_table(&net_dir.join("unix"), &mut remaining_bytes)?
        {
            for socket in parse_proc_net_unix_reader(content.as_bytes())? {
                tables.unix_by_inode.insert(socket.inode, socket);
            }
        }
        tables.other_inodes = auxiliary_socket_inodes(net_dir, &mut remaining_bytes)?;
        let mut observed = HashSet::new();
        for &inode in tables
            .tcp_by_inode
            .keys()
            .chain(tables.udp_by_inode.keys())
            .chain(tables.unix_by_inode.keys())
            .chain(tables.other_inodes.iter())
        {
            if inode != 0 && !observed.insert(inode) {
                return Err(invalid_network(
                    "socket inode appears in multiple protocol tables",
                ));
            }
        }
        Ok(tables)
    }

    fn process_observation(
        &self,
        socket_inodes: &HashSet<u64>,
        namespace: NetworkNamespace,
    ) -> NetworkObservation {
        let mut info = NetworkInfo {
            namespace: Some(namespace),
            ..NetworkInfo::default()
        };
        let mut unmatched = Vec::new();

        for &inode in socket_inodes {
            // Check TCP
            if let Some(conn) = self.tcp_by_inode.get(&inode) {
                if conn.is_ipv6 {
                    info.socket_counts.tcp6 += 1;
                    if conn.state.is_listen() {
                        info.listen_ports.push(ListenPort {
                            protocol: "tcp6".to_string(),
                            port: conn.local_port,
                            address: conn.local_addr.clone(),
                            inode,
                        });
                    }
                } else {
                    info.socket_counts.tcp += 1;
                    if conn.state.is_listen() {
                        info.listen_ports.push(ListenPort {
                            protocol: "tcp".to_string(),
                            port: conn.local_port,
                            address: conn.local_addr.clone(),
                            inode,
                        });
                    }
                }
                info.tcp_connections.push(conn.clone());
                continue;
            }

            // Check UDP
            if let Some(sock) = self.udp_by_inode.get(&inode) {
                if sock.is_ipv6 {
                    info.socket_counts.udp6 += 1;
                    if sock.local_port != 0 && sock.remote_port == 0 {
                        info.listen_ports.push(ListenPort {
                            protocol: "udp6".to_string(),
                            port: sock.local_port,
                            address: sock.local_addr.clone(),
                            inode,
                        });
                    }
                } else {
                    info.socket_counts.udp += 1;
                    if sock.local_port != 0 && sock.remote_port == 0 {
                        info.listen_ports.push(ListenPort {
                            protocol: "udp".to_string(),
                            port: sock.local_port,
                            address: sock.local_addr.clone(),
                            inode,
                        });
                    }
                }
                info.udp_sockets.push(sock.clone());
                continue;
            }

            // Check Unix
            if let Some(sock) = self.unix_by_inode.get(&inode) {
                info.socket_counts.unix += 1;
                info.unix_sockets.push(sock.clone());
                continue;
            }
            if self.other_inodes.contains(&inode) {
                info.socket_counts.raw += 1;
                continue;
            }
            unmatched.push(inode);
        }

        info.tcp_connections.sort_by_key(|socket| socket.inode);
        info.udp_sockets.sort_by_key(|socket| socket.inode);
        info.unix_sockets.sort_by_key(|socket| socket.inode);
        info.listen_ports.sort_by_key(|socket| socket.inode);
        // Descriptor inventories are bounded, but diagnostic ledgers must not
        // grow by one message for every unresolved socket in a large process.
        let mut unavailable = Vec::new();
        if !unmatched.is_empty() {
            unmatched.sort_unstable();
            let sample = unmatched
                .iter()
                .take(8)
                .map(|inode| format!("socket inode {inode}"))
                .collect::<Vec<_>>()
                .join(", ");
            unavailable.push(format!(
                "{} socket inode(s) are absent from the namespace snapshot ({sample}{}); their protocol, namespace or creation time is unknown",
                unmatched.len(),
                if unmatched.len() > 8 { ", ..." } else { "" },
            ));
        }
        NetworkObservation { info, unavailable }
    }
}

/// Socket counts by protocol type.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SocketCounts {
    /// TCP socket count.
    pub tcp: usize,
    /// TCP6 socket count.
    pub tcp6: usize,
    /// UDP socket count.
    pub udp: usize,
    /// UDP6 socket count.
    pub udp6: usize,
    /// Unix domain socket count.
    pub unix: usize,
    /// Other observed kernel sockets (raw IP, UDP-Lite, netlink and packet).
    pub raw: usize,
}

/// TCP connection information.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TcpConnection {
    /// Local address.
    pub local_addr: String,
    /// Local port.
    pub local_port: u16,
    /// Remote address.
    pub remote_addr: String,
    /// Remote port.
    pub remote_port: u16,
    /// Connection state.
    pub state: TcpState,
    /// Socket inode number.
    pub inode: u64,
    /// IPv6 connection.
    pub is_ipv6: bool,
    /// Raw Linux transmit queue. Byte aggregates use only non-listening sockets.
    #[serde(default)]
    pub tx_queue: u32,
    /// Raw Linux receive queue: pending accepts for LISTEN, queued bytes otherwise.
    #[serde(default)]
    pub rx_queue: u32,
}

/// TCP connection state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TcpState {
    Established,
    SynSent,
    SynRecv,
    FinWait1,
    FinWait2,
    TimeWait,
    Close,
    CloseWait,
    LastAck,
    Listen,
    Closing,
    Unknown,
}

impl TcpState {
    /// Parse TCP state from /proc/net/tcp hex value.
    pub fn from_hex(hex: u8) -> Self {
        match hex {
            0x01 => TcpState::Established,
            0x02 => TcpState::SynSent,
            0x03 => TcpState::SynRecv,
            0x04 => TcpState::FinWait1,
            0x05 => TcpState::FinWait2,
            0x06 => TcpState::TimeWait,
            0x07 => TcpState::Close,
            0x08 => TcpState::CloseWait,
            0x09 => TcpState::LastAck,
            0x0A => TcpState::Listen,
            0x0B => TcpState::Closing,
            _ => TcpState::Unknown,
        }
    }

    /// Whether this state represents an active connection.
    pub fn is_active(&self) -> bool {
        matches!(
            self,
            TcpState::Established | TcpState::SynSent | TcpState::SynRecv
        )
    }

    /// Whether this state is a listening socket.
    pub fn is_listen(&self) -> bool {
        matches!(self, TcpState::Listen)
    }
}

/// UDP socket information.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UdpSocket {
    /// Local address.
    pub local_addr: String,
    /// Local port.
    pub local_port: u16,
    /// Remote address (often 0.0.0.0:0 for unconnected).
    pub remote_addr: String,
    /// Remote port.
    pub remote_port: u16,
    /// Socket inode number.
    pub inode: u64,
    /// IPv6 socket.
    pub is_ipv6: bool,
}

/// Listening port information.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListenPort {
    /// Protocol (tcp, tcp6, udp, udp6).
    pub protocol: String,
    /// Port number.
    pub port: u16,
    /// Bind address.
    pub address: String,
    /// Socket inode.
    pub inode: u64,
}

/// Unix domain socket information.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnixSocket {
    /// Socket path (if bound).
    pub path: Option<String>,
    /// Socket type (stream, dgram, seqpacket).
    pub socket_type: UnixSocketType,
    /// Socket state.
    pub state: UnixSocketState,
    /// Socket inode number.
    pub inode: u64,
    /// Kernel reference count reported by `/proc/net/unix`.
    #[serde(default)]
    pub ref_count: u32,
}

/// Unix socket type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnixSocketType {
    Stream,
    Dgram,
    SeqPacket,
    Unknown,
}

impl UnixSocketType {
    /// Parse from /proc/net/unix type field.
    pub fn from_type(t: u16) -> Self {
        match t {
            1 => UnixSocketType::Stream,
            2 => UnixSocketType::Dgram,
            5 => UnixSocketType::SeqPacket,
            _ => UnixSocketType::Unknown,
        }
    }
}

/// Unix socket state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnixSocketState {
    Free,
    Unconnected,
    Connecting,
    Connected,
    Disconnecting,
    Unknown,
}

impl UnixSocketState {
    /// Parse from /proc/net/unix state field.
    pub fn from_state(s: u8) -> Self {
        match s {
            0 => UnixSocketState::Free,
            1 => UnixSocketState::Unconnected,
            2 => UnixSocketState::Connecting,
            3 => UnixSocketState::Connected,
            4 => UnixSocketState::Disconnecting,
            _ => UnixSocketState::Unknown,
        }
    }
}

/// Collect network information for a specific process.
///
/// This function reads every task's descriptor table to find socket inodes, then
/// looks them up in the target's /proc/[pid]/net tables.
///
/// Note: For bulk collection, use `NetworkSnapshot::collect()` and `get_process_info`
/// to avoid reading /proc/net/* files repeatedly.
pub fn collect_network_info(pid: u32) -> Option<NetworkInfo> {
    let snapshot = NetworkSnapshot::collect();
    snapshot.get_process_info(pid)
}

/// Read the complete descriptor directory. An inspection budget or failed
/// read is unavailable evidence, never a complete empty socket inventory.
#[cfg(test)]
fn get_process_socket_inodes_from(
    fd_path: &Path,
    max_inspect: usize,
) -> std::io::Result<HashSet<u64>> {
    let mut remaining_descriptors = max_inspect;
    read_socket_inodes_with_budget(fd_path, &mut remaining_descriptors)
}

fn read_socket_inodes_with_budget(
    fd_path: &Path,
    remaining_descriptors: &mut usize,
) -> std::io::Result<HashSet<u64>> {
    let mut inodes = HashSet::new();
    for entry in fs::read_dir(fd_path)? {
        if *remaining_descriptors == 0 {
            return Err(invalid_network("descriptor inspection limit exceeded"));
        }
        *remaining_descriptors -= 1;
        let entry = entry?;
        let name = entry.file_name();
        if name
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
            .is_none()
        {
            return Err(invalid_network("invalid descriptor directory entry"));
        }
        let target = fs::read_link(entry.path())?;
        let target = target.to_string_lossy();
        if let Some(inode) = target.strip_prefix("socket:") {
            let inode = inode
                .strip_prefix('[')
                .and_then(|inode| inode.strip_suffix(']'))
                .and_then(|inode| inode.parse::<u64>().ok())
                .filter(|inode| *inode != 0)
                .ok_or_else(|| invalid_network("invalid socket descriptor link"))?;
            inodes.insert(inode);
        }
    }
    Ok(inodes)
}

/// Parse /proc/net/tcp or /proc/net/tcp6 file.
pub fn parse_proc_net_tcp(path: &str, is_ipv6: bool) -> Option<Vec<TcpConnection>> {
    let file = fs::File::open(path).ok()?;
    let reader = BufReader::new(file);
    Some(parse_proc_net_tcp_reader(reader, is_ipv6))
}

/// Parse TCP content from a reader.
pub fn parse_proc_net_tcp_reader<R: BufRead>(reader: R, is_ipv6: bool) -> Vec<TcpConnection> {
    let mut connections = Vec::new();

    // Skip header line using skip(1), flatten() to ignore I/O errors on individual lines
    for line in reader.lines().skip(1).flatten() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 10 {
            continue;
        }

        // Format: sl local_address rem_address st tx_queue:rx_queue tr:tm->when retrnsmt uid timeout inode
        let local = parts[1];
        let remote = parts[2];
        let state_hex = parts[3];
        let queue_str = parts[4]; // tx_queue:rx_queue
        let inode_str = parts[9];

        let (local_addr, local_port) = parse_addr_port(local, is_ipv6);
        let (remote_addr, remote_port) = parse_addr_port(remote, is_ipv6);
        let state = u8::from_str_radix(state_hex, 16)
            .map(TcpState::from_hex)
            .unwrap_or(TcpState::Unknown);
        let inode = inode_str.parse().unwrap_or(0);

        let (tx_queue, rx_queue) = parse_queue_sizes(queue_str);

        connections.push(TcpConnection {
            local_addr,
            local_port,
            remote_addr,
            remote_port,
            state,
            inode,
            is_ipv6,
            tx_queue,
            rx_queue,
        });
    }

    connections
}

/// Parse TCP content (for testing).
#[cfg(test)]
pub fn parse_proc_net_tcp_content(content: &str, is_ipv6: bool) -> Vec<TcpConnection> {
    parse_proc_net_tcp_reader(content.as_bytes(), is_ipv6)
}

/// Parse /proc/net/udp or /proc/net/udp6 file.
pub fn parse_proc_net_udp(path: &str, is_ipv6: bool) -> Option<Vec<UdpSocket>> {
    let file = fs::File::open(path).ok()?;
    let reader = BufReader::new(file);
    Some(parse_proc_net_udp_reader(reader, is_ipv6))
}

/// Parse UDP content from a reader.
pub fn parse_proc_net_udp_reader<R: BufRead>(reader: R, is_ipv6: bool) -> Vec<UdpSocket> {
    let mut sockets = Vec::new();

    for line in reader.lines().skip(1).flatten() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 10 {
            continue;
        }

        let local = parts[1];
        let remote = parts[2];
        let inode_str = parts[9];

        let (local_addr, local_port) = parse_addr_port(local, is_ipv6);
        let (remote_addr, remote_port) = parse_addr_port(remote, is_ipv6);
        let inode = inode_str.parse().unwrap_or(0);

        sockets.push(UdpSocket {
            local_addr,
            local_port,
            remote_addr,
            remote_port,
            inode,
            is_ipv6,
        });
    }

    sockets
}

/// Parse UDP content (for testing).
#[cfg(test)]
pub fn parse_proc_net_udp_content(content: &str, is_ipv6: bool) -> Vec<UdpSocket> {
    parse_proc_net_udp_reader(content.as_bytes(), is_ipv6)
}

/// Parse /proc/net/unix file.
pub fn parse_proc_net_unix(path: &str) -> std::io::Result<Vec<UnixSocket>> {
    let file = fs::File::open(path)?;
    let reader = BufReader::new(file);
    parse_proc_net_unix_reader(reader)
}

/// Parse Unix socket content from a reader.
pub fn parse_proc_net_unix_reader<R: BufRead>(reader: R) -> std::io::Result<Vec<UnixSocket>> {
    let mut sockets = Vec::new();
    let invalid = |reason: &str| std::io::Error::new(std::io::ErrorKind::InvalidData, reason);
    let mut lines = reader.lines();
    let header = lines
        .next()
        .ok_or_else(|| invalid("missing UNIX socket table header"))??;
    if !header.split_whitespace().eq([
        "Num", "RefCount", "Protocol", "Flags", "Type", "St", "Inode", "Path",
    ]) {
        return Err(invalid("invalid UNIX socket table header"));
    }
    let mut inodes = HashSet::new();
    for line in lines {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let mut remaining = line.as_str();
        let mut parts = Vec::with_capacity(7);
        for _ in 0..7 {
            remaining = remaining.trim_start();
            if remaining.is_empty() {
                return Err(invalid("truncated UNIX socket table row"));
            }
            let end = remaining
                .find(char::is_whitespace)
                .unwrap_or(remaining.len());
            parts.push(&remaining[..end]);
            remaining = &remaining[end..];
        }

        // Format: Num RefCount Protocol Flags Type St Inode Path
        let slot = parts[0]
            .strip_suffix(':')
            .ok_or_else(|| invalid("invalid UNIX socket slot"))?;
        u64::from_str_radix(slot, 16).map_err(|_| invalid("invalid UNIX socket slot"))?;
        let ref_count =
            u32::from_str_radix(parts[1], 16).map_err(|_| invalid("invalid UNIX refcount"))?;
        for field in &parts[2..4] {
            u32::from_str_radix(field, 16)
                .map_err(|_| invalid("invalid UNIX protocol or flags"))?;
        }
        let socket_type = UnixSocketType::from_type(
            u16::from_str_radix(parts[4], 16).map_err(|_| invalid("invalid UNIX socket type"))?,
        );
        let state = UnixSocketState::from_state(
            u8::from_str_radix(parts[5], 16).map_err(|_| invalid("invalid UNIX socket state"))?,
        );
        let inode = parts[6]
            .parse()
            .map_err(|_| invalid("invalid UNIX socket inode"))?;
        // Pending accepts and detached endpoints can coexist in this table
        // with no file inode. None can match a process descriptor.
        if inode == 0 {
            if matches!(
                state,
                UnixSocketState::Connecting | UnixSocketState::Disconnecting
            ) {
                continue;
            }
            return Err(invalid("zero inode on an attached UNIX socket"));
        }
        if !inodes.insert(inode) {
            return Err(invalid("duplicate UNIX socket inode"));
        }
        let path = if remaining.trim_start().is_empty() {
            None
        } else {
            Some(remaining.trim_start().to_string())
        };

        sockets.push(UnixSocket {
            path,
            socket_type,
            state,
            inode,
            ref_count,
        });
    }

    Ok(sockets)
}

/// Parse Unix socket content (for testing).
#[cfg(test)]
pub fn parse_proc_net_unix_content(content: &str) -> std::io::Result<Vec<UnixSocket>> {
    parse_proc_net_unix_reader(content.as_bytes())
}

#[cfg(all(target_os = "linux", test))]
pub(crate) fn has_inet_socket_inode(pid: u32, inode: u64) -> std::io::Result<bool> {
    Ok(read_inet_socket_inodes(pid)?.contains(&inode))
}

/// Read one bounded TCP/UDP inode inventory for the target's network namespace.
/// Every present table is validated before it can establish a socket's protocol.
/// Missing protocol modules are permitted, but an inode absent from this set
/// remains unclassified; an empty set never proves that a process has no IPC.
#[cfg(target_os = "linux")]
pub(crate) fn read_inet_socket_inodes(pid: u32) -> std::io::Result<HashSet<u64>> {
    read_inet_socket_inodes_from(&PathBuf::from(format!("/proc/{pid}/net")), 16 * 1024 * 1024)
}

#[cfg(any(target_os = "linux", test))]
fn read_inet_socket_inodes_from(
    net_dir: &Path,
    mut remaining_bytes: usize,
) -> std::io::Result<HashSet<u64>> {
    let mut inodes = HashSet::new();
    for (protocol, ipv6) in [
        ("tcp", false),
        ("udp", false),
        ("tcp6", true),
        ("udp6", true),
    ] {
        let path = net_dir.join(protocol);
        let Some(content) = read_optional_socket_table(&path, &mut remaining_bytes)? else {
            continue;
        };
        let observed = validate_inet_table(&content, ipv6).map_err(|error| {
            std::io::Error::new(error.kind(), format!("{}: {error}", path.display()))
        })?;
        for inode in observed {
            if !inodes.insert(inode) {
                return Err(invalid_network(
                    "socket inode appears in multiple TCP/UDP protocol tables",
                ));
            }
        }
    }
    Ok(inodes)
}

#[cfg(test)]
fn inet_table_has_inode<R: BufRead>(reader: R, inode: u64) -> std::io::Result<bool> {
    Ok(inet_table_inodes(reader)?.contains(&inode))
}

fn inet_table_inodes<R: BufRead>(reader: R) -> std::io::Result<HashSet<u64>> {
    let invalid = |reason: &str| std::io::Error::new(std::io::ErrorKind::InvalidData, reason);
    let mut inodes = HashSet::new();
    let mut lines = reader.lines();
    let header = lines
        .next()
        .ok_or_else(|| invalid("missing TCP/UDP table header"))??;
    // procfs names the remote column differently for IPv4 and IPv6.
    // Rows combine queue and timer pairs. Their inode is at row index nine
    // only when the kernel header declares the expected column order.
    let columns = header.split_ascii_whitespace().map(|column| match column {
        "remote_address" => "rem_address",
        other => other,
    });
    let expected = [
        "sl",
        "local_address",
        "rem_address",
        "st",
        "tx_queue",
        "rx_queue",
        "tr",
        "tm->when",
        "retrnsmt",
        "uid",
        "timeout",
        "inode",
    ];
    if !columns.take(expected.len()).eq(expected) {
        return Err(invalid("invalid TCP/UDP table header"));
    }
    for line in lines {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let fields: Vec<_> = line.split_whitespace().collect();
        if fields.len() < 10 {
            return Err(invalid("truncated TCP/UDP socket row"));
        }
        let address = |value: &str| {
            value.split_once(':').is_some_and(|(host, port)| {
                matches!(host.len(), 8 | 32)
                    && port.len() == 4
                    && host
                        .bytes()
                        .chain(port.bytes())
                        .all(|byte| byte.is_ascii_hexdigit())
            })
        };
        let hex_pair = |value: &str| {
            value.split_once(':').is_some_and(|(left, right)| {
                u64::from_str_radix(left, 16).is_ok() && u64::from_str_radix(right, 16).is_ok()
            })
        };
        if fields[0]
            .strip_suffix(':')
            .and_then(|slot| slot.parse::<u64>().ok())
            .is_none()
            || !address(fields[1])
            || !address(fields[2])
            || u8::from_str_radix(fields[3], 16).is_err()
            || !hex_pair(fields[4])
            || !hex_pair(fields[5])
            || u64::from_str_radix(fields[6], 16).is_err()
            || fields[7].parse::<u64>().is_err()
            || fields[8].parse::<u64>().is_err()
        {
            return Err(invalid("invalid TCP/UDP socket row"));
        }
        let observed: u64 = fields
            .get(9)
            .and_then(|inode| inode.parse().ok())
            .ok_or_else(|| invalid("invalid TCP/UDP socket inode row"))?;
        // TIME_WAIT rows can carry inode zero; they have no owning descriptor.
        if observed != 0 && !inodes.insert(observed) {
            return Err(invalid("duplicate TCP/UDP socket inode"));
        }
    }
    Ok(inodes)
}

fn validate_inet_table(content: &str, ipv6: bool) -> std::io::Result<HashSet<u64>> {
    let inodes = inet_table_inodes(content.as_bytes())?;
    let address_len = if ipv6 { 32 } else { 8 };
    for line in content
        .lines()
        .skip(1)
        .filter(|line| !line.trim().is_empty())
    {
        let fields: Vec<_> = line.split_whitespace().collect();
        if ![fields[1], fields[2]].iter().all(|address| {
            address
                .split_once(':')
                .is_some_and(|(host, _)| host.len() == address_len)
        }) || !fields[4].split_once(':').is_some_and(|(tx, rx)| {
            u32::from_str_radix(tx, 16).is_ok() && u32::from_str_radix(rx, 16).is_ok()
        }) {
            return Err(invalid_network(
                "invalid address width or queue size in socket table",
            ));
        }
    }
    Ok(inodes)
}

/// Positive inode evidence for protocols outside the TCP, UDP and Unix tables.
/// Missing protocol modules add no evidence. Validate every present table
/// within one byte budget before returning its descriptor identities.
pub(crate) fn auxiliary_socket_inodes(
    net_dir: &Path,
    remaining_bytes: &mut usize,
) -> std::io::Result<HashSet<u64>> {
    let mut inodes = HashSet::new();
    for name in ["raw", "raw6", "udplite", "udplite6", "netlink", "packet"] {
        let path = net_dir.join(name);
        let Some(content) = read_optional_socket_table(&path, remaining_bytes)? else {
            continue;
        };
        let parsed = protocol_socket_inodes(&content, name)
            .map_err(|err| std::io::Error::new(err.kind(), format!("{}: {err}", path.display())))?;
        for inode in parsed {
            if !inodes.insert(inode) {
                return Err(invalid_network(
                    "socket inode appears in multiple protocol tables",
                ));
            }
        }
    }
    Ok(inodes)
}

/// Classify a non-Unix socket only from a complete, validated protocol table.
pub(crate) fn protocol_socket_inodes(content: &str, name: &str) -> std::io::Result<HashSet<u64>> {
    match name {
        "tcp" | "udp" | "raw" | "udplite" => validate_inet_table(content, false),
        "tcp6" | "udp6" | "raw6" | "udplite6" => validate_inet_table(content, true),
        "netlink" | "packet" => kernel_socket_table(content, name),
        _ => Err(invalid_network("unrecognized socket table")),
    }
}

fn kernel_socket_table(content: &str, name: &str) -> std::io::Result<HashSet<u64>> {
    let columns: &[&str] = match name {
        "netlink" => &[
            "sk", "Eth", "Pid", "Groups", "Rmem", "Wmem", "Dump", "Locks", "Drops", "Inode",
        ],
        "packet" => &[
            "sk", "RefCnt", "Type", "Proto", "Iface", "R", "Rmem", "User", "Inode",
        ],
        _ => return Err(invalid_network("unrecognized kernel socket table")),
    };
    let mut lines = content.lines();
    let header = lines
        .next()
        .ok_or_else(|| invalid_network("missing socket table header"))?;
    if !header.split_ascii_whitespace().eq(columns.iter().copied()) {
        return Err(invalid_network("unexpected kernel socket table columns"));
    }
    let mut inodes = HashSet::new();
    for line in lines.filter(|line| !line.trim().is_empty()) {
        let mut fields = line.split_ascii_whitespace();
        let inode = fields
            .next_back()
            .and_then(|value| value.parse::<u64>().ok())
            .ok_or_else(|| invalid_network("invalid kernel socket inode"))?;
        for column in &columns[..columns.len() - 1] {
            let field = fields
                .next()
                .ok_or_else(|| invalid_network("truncated kernel socket table row"))?;
            let valid = match *column {
                "sk" | "Groups" | "Proto" => u64::from_str_radix(field, 16).is_ok(),
                // Older netlink tables print the dump callback as a kernel
                // pointer. Newer kernels expose its running flag instead.
                "Dump" => {
                    matches!(field, "0" | "1")
                        || (matches!(field.len(), 8 | 16)
                            && field.bytes().all(|byte| byte.is_ascii_hexdigit()))
                }
                "Iface" => field.parse::<i32>().is_ok(),
                _ => field.parse::<u64>().is_ok(),
            };
            if !valid {
                return Err(invalid_network("invalid kernel socket table row"));
            }
        }
        if fields.next().is_some() {
            return Err(invalid_network("unexpected kernel socket table field"));
        }
        if inode != 0 && !inodes.insert(inode) {
            return Err(invalid_network("duplicate kernel socket inode"));
        }
    }
    Ok(inodes)
}

/// Parse tx_queue:rx_queue field from /proc/net/tcp format (hex encoded).
fn parse_queue_sizes(queue_field: &str) -> (u32, u32) {
    let parts: Vec<&str> = queue_field.split(':').collect();
    if parts.len() != 2 {
        return (0, 0);
    }
    let tx = u32::from_str_radix(parts[0], 16).unwrap_or(0);
    let rx = u32::from_str_radix(parts[1], 16).unwrap_or(0);
    (tx, rx)
}

/// Parse address:port from /proc/net format (hex encoded).
fn parse_addr_port(addr_port: &str, is_ipv6: bool) -> (String, u16) {
    let parts: Vec<&str> = addr_port.split(':').collect();
    if parts.len() != 2 {
        return ("".to_string(), 0);
    }

    let addr_hex = parts[0];
    let port_hex = parts[1];

    let port = u16::from_str_radix(port_hex, 16).unwrap_or(0);

    let addr = if is_ipv6 {
        parse_ipv6_addr(addr_hex)
    } else {
        parse_ipv4_addr(addr_hex)
    };

    (addr, port)
}

/// Parse IPv4 address from hex (little-endian).
fn parse_ipv4_addr(hex: &str) -> String {
    if hex.len() != 8 {
        return "0.0.0.0".to_string();
    }

    // /proc/net stores IPv4 in little-endian hex
    let bytes: Vec<u8> = (0..4)
        .filter_map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok())
        .collect();

    if bytes.len() != 4 {
        return "0.0.0.0".to_string();
    }

    // Reverse for little-endian
    Ipv4Addr::new(bytes[3], bytes[2], bytes[1], bytes[0]).to_string()
}

/// Parse IPv6 address from hex.
fn parse_ipv6_addr(hex: &str) -> String {
    if hex.len() != 32 {
        return "::".to_string();
    }

    // IPv6 is stored as 4 32-bit words in little-endian
    let mut segments = [0u16; 8];
    for i in 0..4 {
        let word_hex = &hex[i * 8..(i + 1) * 8];
        // Each 32-bit word is little-endian
        if let Ok(word) = u32::from_str_radix(word_hex, 16) {
            let word = word.swap_bytes(); // Convert from little-endian
            segments[i * 2] = (word >> 16) as u16;
            segments[i * 2 + 1] = (word & 0xFFFF) as u16;
        }
    }

    Ipv6Addr::new(
        segments[0],
        segments[1],
        segments[2],
        segments[3],
        segments[4],
        segments[5],
        segments[6],
        segments[7],
    )
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    const INET_HEADER: &str = "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n";
    const UNIX_HEADER: &str = "Num RefCount Protocol Flags Type St Inode Path\n";

    fn fixture_leader_task(process: &Path, pid: u32) {
        let task = process.join("task").join(pid.to_string());
        fs::create_dir_all(&task).unwrap();
        fs::hard_link(process.join("stat"), task.join("stat")).unwrap();
        std::os::unix::fs::symlink("../../fd", task.join("fd")).unwrap();
        std::os::unix::fs::symlink("../../ns", task.join("ns")).unwrap();
    }

    fn fixture_worker_task(process: &Path, tid: u32, namespace: &Path, sockets: &[u64]) -> PathBuf {
        let task = process.join("task").join(tid.to_string());
        fs::create_dir_all(task.join("fd")).unwrap();
        fs::create_dir_all(task.join("ns")).unwrap();
        fs::hard_link(namespace, task.join("ns/net")).unwrap();
        fs::write(
            task.join("stat"),
            format!("{tid} (worker) S 1 100 100 0 0 0 0 0 0 0 0 0 0 0 20 0 1 0 22345 4096 1\n",),
        )
        .unwrap();
        for (fd, inode) in sockets.iter().enumerate() {
            std::os::unix::fs::symlink(
                format!("socket:[{inode}]"),
                task.join("fd").join(fd.to_string()),
            )
            .unwrap();
        }
        task
    }

    fn fixture_process(root: &Path, pid: u32, namespace: &Path, inode: u64, port: u16) -> PathBuf {
        let dir = root.join(pid.to_string());
        for child in ["fd", "net", "ns"] {
            fs::create_dir_all(dir.join(child)).unwrap();
        }
        fs::hard_link(namespace, dir.join("ns/net")).unwrap();
        fs::write(
            dir.join("stat"),
            format!(
                "{pid} (fixture) S 1 {pid} {pid} 0 0 0 0 0 0 0 0 0 0 0 20 0 1 0 12345 4096 1\n"
            ),
        )
        .unwrap();
        fs::write(dir.join("net/unix"), UNIX_HEADER).unwrap();
        fs::write(
            dir.join("net/tcp"),
            format!("{INET_HEADER}0: 00000000:{port:04X} 00000000:0000 0A 00000000:00000000 00:00000000 00000000 1000 0 {inode}\n"),
        ).unwrap();
        std::os::unix::fs::symlink(format!("socket:[{inode}]"), dir.join("fd/3")).unwrap();
        fixture_leader_task(&dir, pid);
        dir
    }

    #[test]
    fn identity_bound_observation_rejects_replaced_or_weak_scan_identities() {
        const BOOT: &str = "12345678-1234-1234-1234-123456789abc";
        let root = tempfile::tempdir().unwrap();
        let namespace = root.path().join("namespace");
        fs::write(&namespace, "namespace").unwrap();
        let process = fixture_process(root.path(), 100, &namespace, 42, 8080);
        let boot_dir = root.path().join("sys/kernel/random");
        fs::create_dir_all(&boot_dir).unwrap();
        fs::write(boot_dir.join("boot_id"), format!("{BOOT}\n")).unwrap();
        let expected = ProcessIdentity::new(
            100,
            StartId::from_linux(BOOT, 12345, 100),
            fs::metadata(&process).unwrap().uid(),
        );
        let snapshot = NetworkSnapshot {
            proc_root: root.path().to_path_buf(),
            ..NetworkSnapshot::default()
        };
        let observed = snapshot.observe_identity(&expected).unwrap();
        assert!(observed.unavailable.is_empty());
        assert_eq!(observed.info.listen_ports[0].port, 8080);

        for changed in ["boot", "birth", "owner", "embedded_pid", "quality"] {
            let mut stale = expected.clone();
            match changed {
                "boot" => {
                    stale.start_id =
                        StartId::from_linux("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", 12345, 100)
                }
                "birth" => stale.start_id = StartId::from_linux(BOOT, 12344, 100),
                "owner" => stale.uid = stale.uid.wrapping_add(1),
                "embedded_pid" => stale.start_id = StartId::from_linux(BOOT, 12345, 101),
                "quality" => stale.quality = IdentityQuality::NoBootId,
                _ => unreachable!(),
            }
            let error = snapshot.observe_identity(&stale).unwrap_err();
            assert_eq!(
                error.kind(),
                std::io::ErrorKind::InvalidData,
                "{changed}: {error}"
            );
        }
        fs::write(boot_dir.join("boot_id"), "unknown\n").unwrap();
        assert!(snapshot.observe_identity(&expected).is_err());
        fs::rename(boot_dir.join("boot_id"), boot_dir.join("saved_boot_id")).unwrap();
        assert_eq!(
            snapshot.observe_identity(&expected).unwrap_err().kind(),
            std::io::ErrorKind::NotFound,
        );
    }

    #[test]
    fn namespace_limits_preserve_cached_evidence_and_reject_excess_work() {
        let root = tempfile::tempdir().unwrap();
        let first_namespace = root.path().join("first");
        let second_namespace = root.path().join("second");
        fs::write(&first_namespace, "first").unwrap();
        fs::write(&second_namespace, "second").unwrap();
        let first = fixture_process(root.path(), 100, &first_namespace, 42, 8080);
        fixture_process(root.path(), 101, &first_namespace, 42, 8080);
        fixture_process(root.path(), 200, &second_namespace, 43, 9090);
        let bytes = fs::read(first.join("net/tcp")).unwrap().len()
            + fs::read(first.join("net/unix")).unwrap().len();
        let snapshot = NetworkSnapshot {
            proc_root: root.path().to_path_buf(),
            ..NetworkSnapshot::with_limits(1, bytes)
        };
        assert_eq!(
            snapshot.observe_process(100).unwrap().info.listen_ports[0].port,
            8080
        );
        let error = snapshot.observe_process(200).unwrap_err();
        assert!(
            error.to_string().contains("namespace inspection limit"),
            "{error}"
        );
        assert_eq!(
            snapshot.observe_process(101).unwrap().info.listen_ports[0].port,
            8080
        );

        // Both files individually fit. Their aggregate exceeds this budget,
        // so partial protocol coverage cannot become a complete observation.
        let too_small = NetworkSnapshot {
            proc_root: root.path().to_path_buf(),
            ..NetworkSnapshot::with_limits(1, bytes - 1)
        };
        let error = too_small.observe_process(100).unwrap_err();
        assert!(
            error.to_string().contains("table byte limit exceeded"),
            "{error}"
        );
        assert!(too_small.get_process_info(100).is_none());
    }

    #[test]
    fn empty_network_info_roundtrips_without_inventing_sockets() {
        let encoded = serde_json::to_value(NetworkInfo::default()).unwrap();
        assert!(encoded.get("tcp_connections").is_none());
        let decoded: NetworkInfo = serde_json::from_value(encoded).unwrap();
        assert!(decoded.tcp_connections.is_empty());
        assert!(decoded.udp_sockets.is_empty());
        assert!(decoded.listen_ports.is_empty());
        assert!(decoded.unix_sockets.is_empty());
        assert_eq!(decoded.socket_counts.tcp, 0);
    }

    #[test]
    fn task_descriptor_union_finds_unshared_listeners_and_deduplicates_inherited_sockets() {
        let root = tempfile::tempdir().unwrap();
        let namespace = root.path().join("namespace");
        fs::write(&namespace, "namespace").unwrap();
        let process = fixture_process(root.path(), 100, &namespace, 42, 8080);
        let worker = fixture_worker_task(&process, 101, &namespace, &[42, 43]);
        let tcp = fs::read_to_string(process.join("net/tcp")).unwrap();
        fs::write(process.join("net/tcp"), format!(
            "{tcp}1: 0100007F:1F91 00000000:0000 0A 00000000:00000000 00:00000000 00000000 1000 0 43\n",
        )).unwrap();
        let snapshot = NetworkSnapshot {
            proc_root: root.path().to_path_buf(),
            ..NetworkSnapshot::default()
        };
        let observed = snapshot.observe_process(100).unwrap();
        assert!(observed.unavailable.is_empty());
        assert_eq!(observed.info.socket_counts.tcp, 2);
        assert_eq!(observed.info.listen_ports.len(), 2);
        assert!(observed
            .info
            .listen_ports
            .iter()
            .any(|port| port.port == 8081));
        let namespace_id = observed.info.namespace.unwrap();
        let inventory = read_task_network_inventory(&process, namespace_id, 2, 3).unwrap();
        assert_eq!(inventory.socket_inodes, HashSet::from([42, 43]));
        assert_eq!(inventory.identities.len(), 2);
        assert!(read_task_network_inventory(&process, namespace_id, 1, 3)
            .unwrap_err()
            .to_string()
            .contains("task inspection limit"));
        assert!(read_task_network_inventory(&process, namespace_id, 2, 2)
            .unwrap_err()
            .to_string()
            .contains("descriptor inspection limit"));

        // No permission/read failure or missing task directory may downgrade
        // an unshared socket table to a proven zero observation.
        fs::rename(worker.join("fd"), worker.join("saved-fd")).unwrap();
        fs::write(worker.join("fd"), "unreadable descriptor directory").unwrap();
        assert!(snapshot.observe_process(100).is_err());
        fs::rename(process.join("task"), process.join("saved-tasks")).unwrap();
        assert!(snapshot.observe_process(100).is_err());
    }

    #[test]
    fn snapshot_isolates_namespaces_and_reuses_each_observed_table() {
        let root = tempfile::tempdir().unwrap();
        let first_namespace = root.path().join("namespace-a");
        let second_namespace = root.path().join("namespace-b");
        fs::write(&first_namespace, "a").unwrap();
        fs::write(&second_namespace, "b").unwrap();
        fixture_process(root.path(), 100, &first_namespace, 42, 8080);
        fixture_process(root.path(), 200, &second_namespace, 42, 9090);
        let sibling = fixture_process(root.path(), 101, &first_namespace, 42, 8080);
        let snapshot = NetworkSnapshot {
            proc_root: root.path().to_path_buf(),
            ..NetworkSnapshot::default()
        };

        let first = snapshot.get_process_info_checked(100).unwrap();
        let second = snapshot.get_process_info_checked(200).unwrap();
        assert_eq!(first.listen_ports[0].port, 8080);
        assert_eq!(second.listen_ports[0].port, 9090);
        assert_ne!(first.namespace, second.namespace);
        // A later candidate in the same namespace must not parse its table
        // again. Its live descriptor and namespace identity are still checked.
        fs::write(sibling.join("net/tcp"), "must not be read again").unwrap();
        let same_namespace = snapshot.get_process_info_checked(101).unwrap();
        assert_eq!(same_namespace.namespace, first.namespace);
        assert_eq!(same_namespace.listen_ports[0].port, 8080);
        assert_eq!(snapshot.namespaces.lock().unwrap().len(), 2);
    }

    #[test]
    fn absent_unclassified_and_changed_socket_evidence_stays_unavailable() {
        let root = tempfile::tempdir().unwrap();
        let namespace = root.path().join("namespace");
        fs::write(&namespace, "namespace").unwrap();
        let dir = fixture_process(root.path(), 100, &namespace, 42, 8080);
        let snapshot = NetworkSnapshot {
            proc_root: root.path().to_path_buf(),
            ..NetworkSnapshot::default()
        };
        assert_eq!(
            snapshot
                .get_process_info_checked(100)
                .unwrap()
                .listen_ports
                .len(),
            1
        );

        // A newly created or foreign inherited socket cannot be resolved in the
        // scan's namespace snapshot. It must not lower the impact estimate.
        std::os::unix::fs::symlink("socket:[43]", dir.join("fd/4")).unwrap();
        let error = snapshot.get_process_info_checked(100).unwrap_err();
        assert!(error.to_string().contains("socket inode 43"));
        assert!(snapshot.get_process_info(100).is_none());
        assert!(snapshot.get_process_info(999).is_none());

        let second_namespace = root.path().join("namespace-b");
        fs::write(&second_namespace, "other").unwrap();
        let observed = NetworkNamespace::from_metadata(&fs::metadata(&namespace).unwrap());
        assert!(snapshot
            .tables_for(
                &dir,
                NetworkNamespace::from_metadata(&fs::metadata(&second_namespace).unwrap()),
                fs::File::open(&second_namespace).unwrap(),
            )
            .is_err());
        assert!(check_network_namespace(&dir, observed).is_ok());
    }

    #[test]
    fn diagnostic_observation_preserves_cached_listener_with_unknown_sockets() {
        let root = tempfile::tempdir().unwrap();
        let namespace = root.path().join("namespace");
        fs::write(&namespace, "namespace").unwrap();
        let dir = fixture_process(root.path(), 100, &namespace, 42, 8080);
        let snapshot = NetworkSnapshot {
            proc_root: root.path().to_path_buf(),
            ..NetworkSnapshot::default()
        };
        let complete = snapshot.observe_process(100).unwrap();
        assert!(complete.unavailable.is_empty());
        assert_eq!(complete.info.listen_ports[0].inode, 42);

        // The namespace table is already cached. Later sockets do not erase
        // the known listener, and their missing attribution remains explicit.
        for inode in 43..55 {
            std::os::unix::fs::symlink(
                format!("socket:[{inode}]"),
                dir.join(format!("fd/{inode}")),
            )
            .unwrap();
        }
        let partial = snapshot.observe_process(100).unwrap();
        assert_eq!(partial.info.namespace, complete.info.namespace);
        assert_eq!(partial.info.socket_counts.tcp, 1);
        assert_eq!(partial.info.listen_ports.len(), 1);
        assert_eq!(partial.info.listen_ports[0].inode, 42);
        assert_eq!(partial.info.listen_ports[0].port, 8080);
        assert_eq!(partial.unavailable.len(), 1);
        let reason = &partial.unavailable[0];
        assert!(reason.contains("12 socket inode(s)"), "{reason}");
        assert!(reason.contains("socket inode 43"), "{reason}");
        assert!(reason.contains("socket inode 50"), "{reason}");
        assert!(!reason.contains("socket inode 51"), "{reason}");
        assert!(reason.len() < 512, "diagnostics must remain bounded");
        assert_eq!(
            snapshot.observe_process(100).unwrap().unavailable,
            partial.unavailable,
            "diagnostics must not depend on hash iteration order"
        );
        assert!(snapshot.get_process_info_checked(100).is_err());
        assert!(snapshot.get_process_info(100).is_none());

        // A process whose only socket was created after the shared snapshot
        // still has an incomplete observation, never a confirmed empty one.
        fixture_process(root.path(), 101, &namespace, 99, 9090);
        let unknown = snapshot.observe_process(101).unwrap();
        assert!(unknown.info.listen_ports.is_empty());
        assert_eq!(unknown.info.socket_counts.tcp, 0);
        assert!(unknown.unavailable[0].contains("socket inode 99"));
        assert!(snapshot.get_process_info_checked(101).is_err());
    }

    #[test]
    fn partial_observation_refuses_identity_namespace_and_descriptor_changes() {
        use std::ffi::CString;
        use std::io::Write;
        use std::os::unix::{ffi::OsStrExt, fs::OpenOptionsExt};
        use std::time::{Duration, Instant};

        for changed in [
            "birth",
            "namespace",
            "descriptors",
            "task_birth",
            "task_census",
            "task_namespace",
        ] {
            let root = tempfile::tempdir().unwrap();
            let namespace = root.path().join("namespace");
            fs::write(&namespace, "namespace").unwrap();
            let dir = fixture_process(root.path(), 100, &namespace, 42, 8080);
            fixture_worker_task(&dir, 101, &namespace, &[42]);
            std::os::unix::fs::symlink("socket:[43]", dir.join("fd/4")).unwrap();
            let tcp_path = dir.join("net/tcp");
            let tcp_contents = fs::read_to_string(&tcp_path).unwrap();
            fs::rename(&tcp_path, dir.join("net/original-tcp")).unwrap();
            let fifo_path = CString::new(tcp_path.as_os_str().as_bytes()).unwrap();
            // SAFETY: this fixture owns the new path and a valid C string.
            assert_eq!(unsafe { libc::mkfifo(fifo_path.as_ptr(), 0o600) }, 0);
            let mutation_dir = dir.clone();
            let writer = std::thread::spawn(move || {
                let started = Instant::now();
                let mut pipe = loop {
                    match fs::OpenOptions::new()
                        .write(true)
                        .custom_flags(libc::O_NONBLOCK)
                        .open(&tcp_path)
                    {
                        Ok(pipe) => break pipe,
                        Err(error) if error.raw_os_error() == Some(libc::ENXIO) => {
                            assert!(started.elapsed() < Duration::from_secs(5));
                            std::thread::sleep(Duration::from_millis(1));
                        }
                        Err(error) => panic!("owned FIFO fixture failed: {error}"),
                    }
                };
                // Opening the FIFO writer proves table collection has begun,
                // after the initial identity, namespace and FD observations.
                match changed {
                    "birth" => {
                        let stat = mutation_dir.join("stat");
                        let content = fs::read_to_string(&stat).unwrap();
                        fs::write(stat, content.replace("12345", "23456")).unwrap();
                    }
                    "namespace" => {
                        fs::rename(
                            mutation_dir.join("ns/net"),
                            mutation_dir.join("ns/original-net"),
                        )
                        .unwrap();
                        fs::write(mutation_dir.join("ns/net"), "other namespace").unwrap();
                    }
                    "descriptors" => {
                        std::os::unix::fs::symlink("socket:[44]", mutation_dir.join("fd/5"))
                            .unwrap();
                    }
                    "task_birth" => {
                        let stat = mutation_dir.join("task/101/stat");
                        let content = fs::read_to_string(&stat).unwrap();
                        fs::write(stat, content.replace("22345", "23456")).unwrap();
                    }
                    "task_census" => {
                        fs::rename(
                            mutation_dir.join("task/101"),
                            mutation_dir.join("saved-task"),
                        )
                        .unwrap();
                    }
                    "task_namespace" => {
                        let task = mutation_dir.join("task/101/ns");
                        fs::rename(task.join("net"), task.join("saved-net")).unwrap();
                        fs::write(task.join("net"), "different namespace").unwrap();
                    }
                    _ => unreachable!(),
                }
                pipe.write_all(tcp_contents.as_bytes()).unwrap();
            });
            let snapshot = NetworkSnapshot {
                proc_root: root.path().to_path_buf(),
                ..NetworkSnapshot::default()
            };
            let result = snapshot.observe_process(100);
            writer.join().unwrap();
            let error = result.expect_err("a partial result still requires stable live scope");
            assert!(
                error.to_string().contains("changed during collection"),
                "{changed}: {error}"
            );
        }
    }

    #[test]
    fn descriptor_failures_and_inspection_limits_are_not_empty_observations() {
        let root = tempfile::tempdir().unwrap();
        assert!(get_process_socket_inodes_from(root.path(), 1)
            .unwrap()
            .is_empty());
        std::os::unix::fs::symlink("/dev/null", root.path().join("0")).unwrap();
        assert!(get_process_socket_inodes_from(root.path(), 1)
            .unwrap()
            .is_empty());
        std::os::unix::fs::symlink("socket:[42]", root.path().join("3")).unwrap();
        assert!(get_process_socket_inodes_from(root.path(), 1).is_err());
        assert_eq!(
            get_process_socket_inodes_from(root.path(), 2).unwrap(),
            HashSet::from([42])
        );
        fs::write(root.path().join("4"), "not a readable descriptor link").unwrap();
        assert!(get_process_socket_inodes_from(root.path(), 10).is_err());

        let malformed = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink("socket:[invalid]", malformed.path().join("0")).unwrap();
        assert!(get_process_socket_inodes_from(malformed.path(), 10).is_err());
    }

    #[test]
    fn known_other_protocols_are_counted_without_inventing_listeners() {
        let root = tempfile::tempdir().unwrap();
        let namespace = root.path().join("namespace");
        fs::write(&namespace, "namespace").unwrap();
        let dir = fixture_process(root.path(), 100, &namespace, 42, 8080);
        std::os::unix::fs::symlink("socket:[43]", dir.join("fd/4")).unwrap();
        fs::write(
            dir.join("net/netlink"),
            "sk Eth Pid Groups Rmem Wmem Dump Locks Drops Inode\n0 0 100 00000000 0 0 0 2 0 43\n",
        )
        .unwrap();
        let snapshot = NetworkSnapshot {
            proc_root: root.path().to_path_buf(),
            ..NetworkSnapshot::default()
        };
        let info = snapshot.get_process_info_checked(100).unwrap();
        assert_eq!(info.socket_counts.raw, 1);
        assert_eq!(info.socket_counts.tcp, 1);
        assert_eq!(info.listen_ports.len(), 1);
    }

    #[test]
    fn auxiliary_inode_evidence_requires_complete_valid_tables_within_budget() {
        let root = tempfile::tempdir().unwrap();
        let header = "sk Eth Pid Groups Rmem Wmem Dump Locks Drops Inode\n";
        let row = "0000000000000000 0 100 0000000a 0 0 0 2 0 43\n";
        let netlink = format!("{header}{row}0 0 0 0 0 0 0 2 0 0\n");
        let packet = "sk RefCnt Type Proto Iface R Rmem User Inode\n0 3 3 86dd -1 1 0 1000 44\n";
        let read = |mut budget: usize| auxiliary_socket_inodes(root.path(), &mut budget);
        assert!(read(0).unwrap().is_empty());
        fs::write(root.path().join("netlink"), &netlink).unwrap();
        fs::write(root.path().join("packet"), packet).unwrap();
        let old_dump = format!("{header}0 0 100 00000000 0 0 ffffffffabcd0123 2 0 45\n");
        assert_eq!(
            kernel_socket_table(&old_dump, "netlink").unwrap(),
            HashSet::from([45])
        );
        let budget = netlink.len() + packet.len();
        assert_eq!(read(budget).unwrap(), HashSet::from([43, 44]));
        assert!(read(budget - 1).is_err());
        fs::write(
            root.path().join("packet"),
            packet.replace("1000 44", "1000 43"),
        )
        .unwrap();
        assert!(read(budget).is_err());
        for malformed in [
            format!("{header}{row}{row}"),
            format!("{header}{row}truncated\n"),
            format!("{header}{}", row.replace("0000000a", "invalid")),
            format!("{header}{}", row.replace("0 43", "0 1 43")),
            netlink.replace("Drops Inode", "Inode Drops"),
        ] {
            assert!(kernel_socket_table(&malformed, "netlink").is_err());
        }
    }

    #[test]
    fn malformed_tables_never_authorize_partial_network_evidence() {
        let root = tempfile::tempdir().unwrap();
        let namespace = root.path().join("namespace");
        fs::write(&namespace, "namespace").unwrap();
        let dir = fixture_process(root.path(), 100, &namespace, 42, 8080);
        let tcp = fs::read_to_string(dir.join("net/tcp")).unwrap();
        fs::write(dir.join("net/tcp"), format!("{tcp}truncated\n")).unwrap();
        let snapshot = NetworkSnapshot {
            proc_root: root.path().to_path_buf(),
            ..NetworkSnapshot::default()
        };
        assert!(snapshot.get_process_info_checked(100).is_err());
        assert!(snapshot.observe_process(100).is_err());
        assert!(validate_inet_table(&format!("{tcp}truncated\n"), false).is_err());
        assert!(kernel_socket_table("Inode\n42\ninvalid\n", "netlink").is_err());
    }

    #[test]
    fn empty_descriptor_inventory_is_observed_even_without_protocol_tables() {
        let root = tempfile::tempdir().unwrap();
        let process = root.path().join("100");
        fs::create_dir_all(process.join("fd")).unwrap();
        fs::create_dir_all(process.join("ns")).unwrap();
        fs::write(process.join("ns/net"), "namespace").unwrap();
        fs::write(
            process.join("stat"),
            "100 (fixture) S 1 100 100 0 0 0 0 0 0 0 0 0 0 0 20 0 1 0 12345 4096 1\n",
        )
        .unwrap();
        fixture_leader_task(&process, 100);
        let snapshot = NetworkSnapshot {
            proc_root: root.path().to_path_buf(),
            ..NetworkSnapshot::default()
        };
        let info = snapshot.get_process_info_checked(100).unwrap();
        assert!(info.namespace.is_some());
        assert!(info.listen_ports.is_empty());
        assert!(snapshot.namespaces.lock().unwrap().is_empty());
    }

    #[test]
    fn final_observation_refuses_pid_reuse_and_incomplete_birth_identity() {
        let root = tempfile::tempdir().unwrap();
        let namespace_path = root.path().join("namespace");
        fs::write(&namespace_path, "namespace").unwrap();
        let dir = fixture_process(root.path(), 100, &namespace_path, 42, 8080);
        let namespace = NetworkNamespace::from_metadata(&fs::metadata(&namespace_path).unwrap());
        let identity = read_network_process_identity(&dir, 100).unwrap();
        let inventory = read_task_network_inventory(&dir, namespace, 10, 10).unwrap();
        revalidate_network_observation(&dir, 100, namespace, identity, &inventory).unwrap();
        let stat = fs::read_to_string(dir.join("stat")).unwrap();
        fs::write(dir.join("stat"), stat.replace("12345", "23456")).unwrap();
        assert!(
            revalidate_network_observation(&dir, 100, namespace, identity, &inventory).is_err()
        );
        fs::write(dir.join("stat"), "100 (fixture) S 1\n").unwrap();
        assert!(read_network_process_identity(&dir, 100).is_err());
        let snapshot = NetworkSnapshot {
            proc_root: root.path().to_path_buf(),
            ..NetworkSnapshot::default()
        };
        assert!(snapshot.get_process_info_checked(100).is_err());
        assert!(snapshot.observe_process(100).is_err());
    }

    #[test]
    fn test_tcp_state_from_hex() {
        assert_eq!(TcpState::from_hex(0x01), TcpState::Established);
        assert_eq!(TcpState::from_hex(0x0A), TcpState::Listen);
        assert_eq!(TcpState::from_hex(0x06), TcpState::TimeWait);
        assert_eq!(TcpState::from_hex(0xFF), TcpState::Unknown);
    }

    #[test]
    fn test_tcp_state_is_active() {
        assert!(TcpState::Established.is_active());
        assert!(!TcpState::Listen.is_active());
        assert!(!TcpState::TimeWait.is_active());
    }

    #[test]
    fn test_parse_ipv4_addr() {
        // 127.0.0.1 in little-endian hex is 0100007F
        assert_eq!(parse_ipv4_addr("0100007F"), "127.0.0.1");
        // 0.0.0.0 is 00000000
        assert_eq!(parse_ipv4_addr("00000000"), "0.0.0.0");
        // 192.168.1.1 is 0101A8C0 (little-endian)
        assert_eq!(parse_ipv4_addr("0101A8C0"), "192.168.1.1");
    }

    #[test]
    fn test_parse_ipv6_addr() {
        // ::1 (localhost)
        // Words (32-bit): 00000000 00000000 00000000 01000000 (each word LE)
        assert_eq!(parse_ipv6_addr("00000000000000000000000001000000"), "::1");

        // :: (unspecified)
        assert_eq!(parse_ipv6_addr("00000000000000000000000000000000"), "::");
    }

    #[test]
    fn test_parse_addr_port() {
        let (addr, port) = parse_addr_port("0100007F:0035", false);
        assert_eq!(addr, "127.0.0.1");
        assert_eq!(port, 53);

        let (addr, port) = parse_addr_port("00000000:1F90", false);
        assert_eq!(addr, "0.0.0.0");
        assert_eq!(port, 8080);
    }

    #[test]
    fn scan_inet_inventory_collects_all_protocols_with_one_byte_budget() {
        const HEADER: &str = "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n";
        let directory = tempfile::tempdir().unwrap();
        let mut bytes = 0;
        for (index, protocol) in ["tcp", "udp", "tcp6", "udp6"].iter().enumerate() {
            let address = if protocol.ends_with('6') {
                "00000000000000000000000000000001"
            } else {
                "0100007F"
            };
            let content = format!(
                "{HEADER}0: {address}:1F90 {address}:0000 0A 00000000:00000000 00:00000000 00000000 1000 0 {}\n",
                42 + index
            );
            bytes += content.len();
            fs::write(directory.path().join(protocol), content).unwrap();
        }
        assert_eq!(
            read_inet_socket_inodes_from(directory.path(), bytes).unwrap(),
            HashSet::from([42, 43, 44, 45])
        );
        let error = read_inet_socket_inodes_from(directory.path(), bytes - 1).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("byte limit exceeded"));
    }

    #[test]
    fn scan_inet_inventory_rejects_incomplete_and_ambiguous_tables() {
        const HEADER: &str = "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n";
        const ROW: &str =
            "0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000 1000 0 42\n";
        for content in [
            String::new(),
            format!("{HEADER}{ROW}truncated\n"),
            format!("{HEADER}{ROW}{ROW}"),
            format!(
                "{HEADER}0: 00000000000000000000000000000001:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000 1000 0 42\n"
            ),
        ] {
            let directory = tempfile::tempdir().unwrap();
            fs::write(directory.path().join("tcp"), &content).unwrap();
            let error = read_inet_socket_inodes_from(directory.path(), 4096).unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidData, "{content}");
        }
        let duplicate = tempfile::tempdir().unwrap();
        for protocol in ["tcp", "udp"] {
            fs::write(duplicate.path().join(protocol), format!("{HEADER}{ROW}")).unwrap();
        }
        assert!(read_inet_socket_inodes_from(duplicate.path(), 4096)
            .unwrap_err()
            .to_string()
            .contains("multiple TCP/UDP protocol tables"));

        let unreadable = tempfile::tempdir().unwrap();
        fs::create_dir(unreadable.path().join("tcp")).unwrap();
        assert!(read_inet_socket_inodes_from(unreadable.path(), 4096).is_err());

        // Kernels without a protocol module may omit a table. The missing
        // table grants no positive protocol classification for any descriptor.
        let absent = tempfile::tempdir().unwrap();
        assert!(read_inet_socket_inodes_from(absent.path(), 4096)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn test_parse_proc_net_tcp_content() {
        let content = r#"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:0035 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1 0000000000000000 100 0 0 10 0
   1: 0100007F:0CEA 0100007F:0035 01 00000000:00000000 00:00000000 00000000  1000        0 67890 1 0000000000000000 20 0 0 10 -1
"#;

        let connections = parse_proc_net_tcp_content(content, false);
        assert_eq!(connections.len(), 2);

        // First entry: listening on 127.0.0.1:53
        assert_eq!(connections[0].local_addr, "127.0.0.1");
        assert_eq!(connections[0].local_port, 53);
        assert_eq!(connections[0].state, TcpState::Listen);
        assert_eq!(connections[0].inode, 12345);
        assert_eq!(connections[0].tx_queue, 0);
        assert_eq!(connections[0].rx_queue, 0);

        // Second entry: established connection
        assert_eq!(connections[1].local_addr, "127.0.0.1");
        assert_eq!(connections[1].local_port, 3306);
        assert_eq!(connections[1].state, TcpState::Established);
        assert_eq!(connections[1].inode, 67890);
        assert_eq!(connections[1].tx_queue, 0);
        assert_eq!(connections[1].rx_queue, 0);
    }

    #[test]
    fn test_parse_proc_net_tcp_content_preserves_queue_depth() {
        let content = r#"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:1F90 0200007F:1770 01 00000010:00000020 00:00000000 00000000  1000        0 99999 1 0000000000000000 20 0 0 10 -1
"#;

        let connections = parse_proc_net_tcp_content(content, false);
        assert_eq!(connections.len(), 1);
        assert_eq!(connections[0].tx_queue, 16);
        assert_eq!(connections[0].rx_queue, 32);
    }

    #[test]
    fn listener_accept_counts_never_contribute_tcp_data_bytes() {
        for (ipv6, address) in [
            (false, "0100007F"),
            (true, "00000000000000000000000001000000"),
        ] {
            let table = format!(
                "sl local_address rem_address st tx_queue:rx_queue tr tm retrnsmt uid timeout inode\n\
                 0: {address}:1F90 {address}:0000 0A 00000000:00002000 00:00000000 00000000 1000 0 42\n\
                 1: {address}:1F90 {address}:1388 01 00000010:00000020 00:00000000 00000000 1000 0 43\n"
            );
            let mut info = NetworkInfo {
                tcp_connections: parse_proc_net_tcp_content(&table, ipv6),
                ..Default::default()
            };
            assert_eq!(info.tcp_connections.len(), 2);
            assert_eq!(info.tcp_connections[0].state, TcpState::Listen);
            let raw = serde_json::to_value(&info.tcp_connections[0]).unwrap();
            assert_eq!(raw["rx_queue"], 8192);
            assert_eq!(info.total_rx_queue(), 32);
            assert_eq!(info.total_tx_queue(), 16);
            assert_eq!(info.observed_queue_saturation(), None);
            info.tcp_connections[1].rx_queue = 8192;
            assert_eq!(info.observed_queue_saturation(), Some(true));
            info.tcp_connections.truncate(1);
            assert_eq!(info.total_rx_queue(), 0);
            assert_eq!(info.total_tx_queue(), 0);
            assert_eq!(info.observed_queue_saturation(), None);
        }
    }

    #[test]
    fn test_parse_proc_net_udp_content() {
        let content = r#"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
   0: 00000000:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 11111 2 0000000000000000 0
"#;

        let sockets = parse_proc_net_udp_content(content, false);
        assert_eq!(sockets.len(), 1);
        assert_eq!(sockets[0].local_addr, "0.0.0.0");
        assert_eq!(sockets[0].local_port, 53);
        assert_eq!(sockets[0].inode, 11111);
    }

    #[test]
    fn test_parse_proc_net_unix_content() {
        let content = r#"Num       RefCount Protocol Flags    Type St Inode Path
0000000000000000: 00000002 00000000 00010000 0001 01 22222 /var/run/dbus/system_bus_socket
0000000000000000: 00000002 00000000 00010000 0002 01 33333
"#;

        let sockets = parse_proc_net_unix_content(content).unwrap();
        assert_eq!(sockets.len(), 2);

        assert_eq!(sockets[0].socket_type, UnixSocketType::Stream);
        assert_eq!(sockets[0].inode, 22222);
        assert_eq!(sockets[0].ref_count, 2);
        assert_eq!(
            sockets[0].path,
            Some("/var/run/dbus/system_bus_socket".to_string())
        );

        assert_eq!(sockets[1].socket_type, UnixSocketType::Dgram);
        assert_eq!(sockets[1].inode, 33333);
        assert_eq!(sockets[1].ref_count, 2);
        assert_eq!(sockets[1].path, None);
    }

    #[test]
    fn test_unix_socket_type_from_type() {
        assert_eq!(UnixSocketType::from_type(1), UnixSocketType::Stream);
        assert_eq!(UnixSocketType::from_type(2), UnixSocketType::Dgram);
        assert_eq!(UnixSocketType::from_type(5), UnixSocketType::SeqPacket);
        assert_eq!(UnixSocketType::from_type(99), UnixSocketType::Unknown);
    }

    #[test]
    fn unix_table_failure_is_not_an_empty_observation() {
        const HEADER: &str = "Num RefCount Protocol Flags Type St Inode Path\n";
        assert!(parse_proc_net_unix_content(HEADER).unwrap().is_empty());
        let backlog = "0: 2 0 0 1 2 0 /owned\n0: 2 0 0 1 2 0 /owned\n0: 2 0 0 1 4 0\n";
        let sockets =
            parse_proc_net_unix_content(&format!("{HEADER}{backlog}0: 2 0 10000 1 1 42 /owned\n"))
                .unwrap();
        assert_eq!(sockets.len(), 1);
        assert_eq!(sockets[0].inode, 42);
        for content in [
            "".to_string(),
            format!("{HEADER}truncated\n"),
            format!("{HEADER}0: 2 0 0 1 1 invalid /owned\n"),
            format!("{HEADER}0: invalid 0 0 1 1 42 /owned\n"),
            format!("{HEADER}0: 2 0 10000 1 1 0 /owned\n"),
            format!("{HEADER}0: invalid 0 0 1 2 0 /owned\n"),
            format!("{HEADER}0: 2 0 0 1 1 42 /owned\n1: 2 0 0 1 1 42 /other\n"),
        ] {
            assert_eq!(
                parse_proc_net_unix_content(&content).unwrap_err().kind(),
                std::io::ErrorKind::InvalidData
            );
        }
        struct FailedRead;
        impl std::io::Read for FailedRead {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "planted reader refusal",
                ))
            }
        }
        assert_eq!(
            parse_proc_net_unix_reader(BufReader::new(FailedRead))
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::PermissionDenied
        );
        let sockets =
            parse_proc_net_unix_content(&format!("{HEADER}0: 2 0 0 1 1 42 /owned  path\n"))
                .unwrap();
        assert_eq!(sockets[0].path.as_deref(), Some("/owned  path"));
    }

    #[test]
    fn inet_protocol_proof_requires_a_readable_valid_inode_row() {
        const HEADER: &str = "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n";
        let row =
            "0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000 1000 0 42\n";
        assert!(inet_table_has_inode(format!("{HEADER}{row}").as_bytes(), 42).unwrap());
        assert!(!inet_table_has_inode(format!("{HEADER}{row}").as_bytes(), 43).unwrap());
        assert!(!inet_table_has_inode(HEADER.as_bytes(), 42).unwrap());
        for content in [
            "".to_string(),
            format!("{HEADER}truncated\n"),
            format!("{HEADER}{}", row.replace("0 42", "0 invalid")),
            format!("{HEADER}{}", row.replace("0A", "invalid")),
        ] {
            assert_eq!(
                inet_table_has_inode(content.as_bytes(), 42)
                    .unwrap_err()
                    .kind(),
                std::io::ErrorKind::InvalidData
            );
        }
    }

    #[test]
    fn test_unix_socket_state_from_state() {
        assert_eq!(UnixSocketState::from_state(0), UnixSocketState::Free);
        assert_eq!(UnixSocketState::from_state(1), UnixSocketState::Unconnected);
        assert_eq!(UnixSocketState::from_state(3), UnixSocketState::Connected);
        assert_eq!(UnixSocketState::from_state(99), UnixSocketState::Unknown);
    }
}
