//! Linux SSH filesystem transports can survive sshfs daemonization as PID 1's
//! children. Their socketpair has two different inode numbers. A transport
//! need not hold /dev/fuse or remain a descendant of the mount server. Other
//! helpers may keep their transport on any descriptor, including a private
//! worker-thread table rather than the leader's standard input/output.
//! Anonymous socketpairs also keep helpers attached to protected infrastructure
//! after reparenting. A verified peer is a dependency even without FUSE; ordinary
//! clients of named Unix sockets or network services do not establish this link.

use super::{
    proc_parsers::{parse_required_proc_stat_content, read_required_proc_stat},
    procfs::{directory_path, open_directory, read_bounded, task_descriptor_snapshot},
};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

const RULE: &str = "builtin.sftp_transport";
const DESCRIPTOR_BUDGET: Duration = Duration::from_millis(300);
const MAX_TASKS: usize = 1024;
const MAX_DESCRIPTOR_ENTRIES: usize = 50_000;

/// Parse the OpenSSH argument boundaries before examining the remote command.
/// A ProxyCommand or an argument to an unrelated remote program can mention SFTP.
fn is_sftp_transport(cmdline: &[u8]) -> Option<bool> {
    let mut argv = cmdline.strip_suffix(&[0])?.split(|&byte| byte == 0);
    if argv.next()?.is_empty() {
        return None;
    }
    let mut destination = false;
    let mut subsystem = false;
    let mut options = true;
    while let Some(arg) = argv.next() {
        if options && arg == b"--" {
            options = false;
            continue;
        }
        if options && arg.len() > 1 && arg[0] == b'-' {
            for (i, &flag) in arg[1..].iter().enumerate() {
                // Options accepting a value consume the rest of this word or
                // the next argv entry, including a value starting with "-".
                if b"BbcDEeFIiJLlmOoPpQRSWw".contains(&flag) {
                    let value = if i + 2 == arg.len() {
                        argv.next()?
                    } else {
                        &arg[i + 2..]
                    };
                    if flag == b'o' {
                        let mut option = value
                            .split(|byte| *byte == b'=' || byte.is_ascii_whitespace())
                            .filter(|word| !word.is_empty());
                        if option
                            .next()
                            .is_some_and(|word| word.eq_ignore_ascii_case(b"SessionType"))
                            && option
                                .next()
                                .is_some_and(|word| word.eq_ignore_ascii_case(b"subsystem"))
                        {
                            subsystem = true;
                        }
                    }
                    break;
                }
                subsystem |= flag == b's';
            }
        } else if destination {
            if subsystem {
                return Some(arg == b"sftp" && argv.next().is_none());
            }
            // sshfs -o sftp_server=/path/to/sftp-server runs the server as
            // a remote command without -s. OpenSSH joins its arguments with
            // spaces. Match a literal executable and plain arguments only.
            let mut words = std::iter::once(arg)
                .chain(argv)
                .flat_map(|arg| arg.split(|byte| matches!(byte, b' ' | b'\t')))
                .filter(|word| !word.is_empty());
            let Some(program) = words.next() else {
                return Some(false);
            };
            return Some(
                program.starts_with(b"/")
                    && program.ends_with(b"/sftp-server")
                    && std::iter::once(program)
                        .chain(words)
                        .flatten()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"/._-,:+=@%".contains(byte)),
            );
        } else {
            destination = true;
        }
    }
    destination.then_some(false)
}

#[cfg(test)]
fn socket_inode(pid: u32, fd: u32) -> Option<u64> {
    socket_link_inode(&std::fs::read_link(format!("/proc/{pid}/fd/{fd}")).ok()?)
}

fn socket_link_inode(link: &Path) -> Option<u64> {
    link.to_str()?
        .strip_prefix("socket:[")?
        .strip_suffix(']')?
        .parse::<u64>()
        .ok()
        .filter(|&inode| inode != 0)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ProcIdentity {
    device: u64,
    inode: u64,
    uid: u32,
    birth_ticks: u64,
}

/// Bind a procfs directory to its current numeric path and kernel birth. The
/// pinned handle cannot follow PID/TID reuse while peer ownership is inspected.
fn proc_identity(directory: &File, path: &Path, pid: u32) -> Option<ProcIdentity> {
    let pinned = directory.metadata().ok()?;
    let current = std::fs::symlink_metadata(path).ok()?;
    if !current.is_dir()
        || pinned.dev() != current.dev()
        || pinned.ino() != current.ino()
        || pinned.uid() != current.uid()
    {
        return None;
    }
    let bytes = read_bounded(&directory_path(directory, "stat"), 16 * 1024).ok()?;
    let stat = parse_required_proc_stat_content(pid, std::str::from_utf8(&bytes).ok()?).ok()?;
    Some(ProcIdentity {
        device: pinned.dev(),
        inode: pinned.ino(),
        uid: pinned.uid(),
        birth_ticks: stat.starttime,
    })
}

struct SocketDescriptor {
    tid: u32,
    fd: u32,
    task_identity: ProcIdentity,
}

/// A bounded complete census followed by exact endpoint revalidation. Repeated
/// descriptors and shared thread tables are indexed once per socket inode, but
/// retain every owner so replacing one FD cannot hide another live copy.
struct TargetSockets {
    pid: u32,
    path: PathBuf,
    directory: File,
    identity: ProcIdentity,
    sockets: BTreeMap<u64, Vec<SocketDescriptor>>,
}

impl TargetSockets {
    fn collect(path: &Path, pid: u32, deadline: Instant) -> Option<Self> {
        let directory = open_directory(path).ok()?;
        let identity = proc_identity(&directory, path, pid)?;
        let pinned = directory_path(&directory, "");
        let tables =
            task_descriptor_snapshot(&pinned, pid, deadline, MAX_TASKS, MAX_DESCRIPTOR_ENTRIES)
                .ok()?;
        let mut sockets = BTreeMap::<u64, Vec<SocketDescriptor>>::new();
        for (tid, descriptors) in tables {
            if Instant::now() >= deadline {
                return None;
            }
            let socket_fds: Vec<_> = descriptors
                .into_iter()
                .filter_map(|(fd, link)| socket_link_inode(&link).map(|inode| (fd, inode)))
                .collect();
            if socket_fds.is_empty() {
                continue;
            }
            let task_path = pinned.join("task").join(tid.to_string());
            let task = open_directory(&task_path).ok()?;
            let task_identity = proc_identity(&task, &task_path, tid)?;
            for (fd, inode) in socket_fds {
                if Instant::now() >= deadline
                    || socket_link_inode(
                        &std::fs::read_link(directory_path(&task, &format!("fd/{fd}"))).ok()?,
                    ) != Some(inode)
                {
                    return None;
                }
                sockets.entry(inode).or_default().push(SocketDescriptor {
                    tid,
                    fd,
                    task_identity,
                });
            }
            if proc_identity(&task, &task_path, tid) != Some(task_identity) {
                return None;
            }
        }
        if Instant::now() >= deadline || proc_identity(&directory, path, pid) != Some(identity) {
            return None;
        }
        Some(Self {
            pid,
            path: path.to_owned(),
            directory,
            identity,
            sockets,
        })
    }

    /// `None` is incomplete evidence, not a closed endpoint. Only a successful
    /// link read (or a missing descriptor on the same task) can clear a copy.
    fn contains(&self, inode: u64, deadline: Instant) -> Option<bool> {
        if Instant::now() >= deadline
            || proc_identity(&self.directory, &self.path, self.pid) != Some(self.identity)
        {
            return None;
        }
        let Some(descriptors) = self.sockets.get(&inode) else {
            return Some(false);
        };
        let mut complete = true;
        for descriptor in descriptors {
            if Instant::now() >= deadline {
                return None;
            }
            let task_path = directory_path(&self.directory, &format!("task/{}", descriptor.tid));
            let Ok(task) = open_directory(&task_path) else {
                complete = false;
                continue;
            };
            if proc_identity(&task, &task_path, descriptor.tid) != Some(descriptor.task_identity) {
                complete = false;
                continue;
            }
            let present = match std::fs::read_link(directory_path(
                &task,
                &format!("fd/{}", descriptor.fd),
            )) {
                Ok(link) => Some(socket_link_inode(&link) == Some(inode)),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Some(false),
                Err(_) => None,
            };
            if proc_identity(&task, &task_path, descriptor.tid) != Some(descriptor.task_identity)
                || proc_identity(&self.directory, &self.path, self.pid) != Some(self.identity)
            {
                complete = false;
                continue;
            }
            match present {
                Some(true) => return Some(true),
                Some(false) => {}
                None => complete = false,
            }
        }
        (complete && Instant::now() < deadline).then_some(false)
    }
}

#[derive(Debug, PartialEq)]
struct Peer {
    target_inode: u64,
    server_inode: u64,
    pid: u32,
    fds: Vec<u32>,
}

impl Peer {
    fn holds_endpoint(&self, deadline: Instant) -> Option<bool> {
        let mut complete = true;
        for fd in &self.fds {
            if Instant::now() >= deadline {
                return None;
            }
            match std::fs::read_link(format!("/proc/{}/fd/{fd}", self.pid)) {
                Ok(link) if socket_link_inode(&link) == Some(self.server_inode) => {
                    return Some(true);
                }
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => complete = false,
            }
        }
        (complete && !self.fds.is_empty()).then_some(false)
    }
}

enum PeerProtection {
    Fuse(Vec<String>),
    Infrastructure {
        comm: String,
        rule: &'static str,
        notes: &'static str,
    },
}

impl PeerProtection {
    fn refusal(self, pid: u32) -> String {
        match self {
            Self::Fuse(mounts) => {
                let mount = if mounts.is_empty() {
                    String::new()
                } else {
                    format!(" for mount(s) {mounts:?}")
                };
                format!(
                    "builtin.fuse_transport: Unix socket peer held by FUSE server PID {pid}{mount}; inspect the mount and transport before taking action"
                )
            }
            Self::Infrastructure { comm, rule, notes } => format!(
                "builtin.peer_transport: anonymous Unix socket peer held by protected process {comm:?} (PID {pid}): {rule}: {notes}; inspect its service and transport before taking action"
            ),
        }
    }
}

/// Classify the live endpoint holder itself, never the command name reported
/// by ss. The caller binds these observations to the holder's kernel birth and
/// rechecks both endpoints afterwards. FUSE keeps its mount-specific guidance.
fn protected_peer(pid: u32) -> Result<Option<PeerProtection>, &'static str> {
    classify_peer(
        pid,
        super::protected::holds_fuse_device(pid),
        || {
            read_bounded(Path::new(&format!("/proc/{pid}/comm")), 4096)
                .map_err(|_| "peer task name is unavailable")
        },
        || {
            read_bounded(Path::new(&format!("/proc/{pid}/cmdline")), 128 * 1024)
                .map_err(|_| "peer command arguments are unavailable")
        },
    )
}

fn classify_peer(
    pid: u32,
    fuse: Option<bool>,
    read_comm: impl FnOnce() -> Result<Vec<u8>, &'static str>,
    read_cmdline: impl FnOnce() -> Result<Vec<u8>, &'static str>,
) -> Result<Option<PeerProtection>, &'static str> {
    if fuse == Some(true) {
        return Ok(Some(PeerProtection::Fuse(super::protected::fuse_mountpoints(
            pid,
        ))));
    }
    let comm = read_comm()?;
    let comm = std::str::from_utf8(&comm)
        .map_err(|_| "peer task name is unreadable")?
        .trim_end();
    if comm.is_empty() {
        return Err("peer task name is empty");
    }
    let matched = if let Some(rule) = super::protected::builtin_protection_match(comm, "") {
        Some(rule)
    } else {
        // A positively identified infrastructure name remains protective even
        // when its argv is private. Argument-dependent rules need the real argv.
        let raw = read_cmdline()?;
        if raw.is_empty() || raw.first() == Some(&0) || !raw.ends_with(&[0]) {
            return Err("peer command arguments are empty or incomplete");
        }
        let cmd = std::str::from_utf8(&raw)
            .map_err(|_| "peer command arguments are unreadable")?
            .split('\0')
            .filter(|arg| !arg.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        super::protected::builtin_protection_match(comm, &cmd)
    };
    if let Some((rule, notes)) = matched {
        return Ok(Some(PeerProtection::Infrastructure {
            comm: comm.to_owned(),
            rule,
            notes,
        }));
    }
    // A non-matching command does not establish that an uninspected descriptor
    // table has no FUSE device. Both facts are required to release a live peer.
    fuse.ok_or("peer FUSE descriptor evidence is unavailable, changed, or over budget")?;
    Ok(None)
}

/// Read the reverse socket row: the local endpoint belongs to a server FD,
/// and the opposite endpoint must match a descriptor of this very transport.
/// Only anonymous stream and sequenced-packet pairs qualify: a client of a named
/// database, bus or agent socket does not inherit the server's protection.
#[derive(Debug, Default)]
struct PeerTable {
    owners: HashMap<u64, Vec<Peer>>,
    /// Valid anonymous-pair rows whose owner metadata is absent or incomplete.
    /// Keep the topology even when ss cannot disclose the process behind it.
    incomplete_owners: HashSet<u64>,
}

fn index_peers(table: &str) -> PeerTable {
    let mut peers = PeerTable::default();
    for row in table.lines() {
        let mut fields = row.split_ascii_whitespace();
        if !matches!(fields.next(), Some("u_str" | "u_seq")) || fields.next() != Some("ESTAB") {
            continue;
        }
        if fields.nth(2) != Some("*") {
            continue;
        }
        let Some(local) = fields.next().and_then(|value| value.parse::<u64>().ok()) else {
            continue;
        };
        if fields.next() != Some("*") {
            continue;
        }
        let Some(remote) = fields.next().and_then(|value| value.parse::<u64>().ok()) else {
            continue;
        };
        if local == 0 || remote == 0 || local == remote {
            continue;
        }
        // The output byte cap bounds this index. Keep every owner: a worker
        // may inherit the endpoint after a server has duplicated it many times.
        let mut owner_fds = BTreeMap::<u32, Vec<u32>>::new();
        let mut complete = true;
        let mut parsed_owners = 0;
        for owner in row.split(",pid=").skip(1) {
            let Some((pid, rest)) = owner.split_once(",fd=") else {
                complete = false;
                continue;
            };
            let Some((fd, _)) = rest.split_once(')') else {
                complete = false;
                continue;
            };
            if let (Ok(pid), Ok(fd)) = (pid.parse::<u32>(), fd.parse::<u32>()) {
                if pid != 0 && pid <= i32::MAX as u32 {
                    owner_fds.entry(pid).or_default().push(fd);
                    parsed_owners += 1;
                } else {
                    complete = false;
                }
            } else {
                complete = false;
            }
        }
        if !complete || owner_fds.is_empty() || parsed_owners != row.matches(",fd=").count() {
            peers.incomplete_owners.insert(remote);
        }
        peers
            .owners
            .entry(remote)
            .or_default()
            .extend(owner_fds.into_iter().map(|(pid, fds)| Peer {
                target_inode: remote,
                server_inode: local,
                pid,
                fds,
            }));
    }
    peers
}

fn read_peer_table() -> Option<PeerTable> {
    use super::tool_runner::{ToolConfig, ToolRunner, ToolSpec};
    let ss = ["/usr/bin/ss", "/usr/sbin/ss", "/bin/ss", "/sbin/ss"]
        .into_iter()
        .find(|path| Path::new(path).is_file())?;
    let runner = ToolRunner::new(ToolConfig {
        use_nice: false,
        default_timeout: std::time::Duration::from_millis(300),
        max_output_bytes: 512 * 1024,
        ..Default::default()
    });
    // ss pads every row to the widest `users:(...)` list. One process holding
    // many descriptors turned a 606-socket table into 680 KB on a dev host,
    // past the cap, so the table was dropped and no transport resolved to its
    // FUSE server. A one-column "terminal" disables the padding: same rows,
    // same fields, 45 KB.
    let spec = ToolSpec::new(ss, ["-H", "-x", "-n", "-p"].map(String::from).to_vec())
        .with_env("COLUMNS", "1");
    let table = runner.run(&spec).ok()?;
    if !table.success() || table.truncated || !table.stderr.is_empty() {
        return None;
    }
    Some(index_peers(std::str::from_utf8(&table.stdout).ok()?))
}

/// One bounded owner census per planning pass. A missing or truncated table
/// is cached for that pass as well. Execution constructs its own observation.
#[derive(Default)]
pub(crate) struct FusePeerLookup {
    table: OnceLock<Option<PeerTable>>,
}

impl FusePeerLookup {
    pub(crate) fn refusal(&self, pid: u32, comm: &str) -> Option<String> {
        self.refusal_with(pid, comm, read_peer_table, protected_peer)
    }

    fn refusal_with(
        &self,
        pid: u32,
        comm: &str,
        read: impl FnOnce() -> Option<PeerTable>,
        server_protection: impl Fn(u32) -> Result<Option<PeerProtection>, &'static str>,
    ) -> Option<String> {
        let deadline = Instant::now() + DESCRIPTOR_BUDGET;
        let Some(target) =
            TargetSockets::collect(Path::new(&format!("/proc/{pid}")), pid, deadline)
        else {
            return Some(unresolved_ssh_refusal(pid, comm).unwrap_or_else(|| {
                "Unix socket descriptor evidence unavailable, changed, or over budget; refusing without complete infrastructure evidence".to_string()
            }));
        };
        // A process without sockets needs no external peer query. Cache
        // the bounded ss observation only once for a complete planning pass.
        if !target.sockets.is_empty() {
            if let Some(table) = self.table.get_or_init(read).as_ref() {
                let deadline = Instant::now() + DESCRIPTOR_BUDGET;
                let owners = target
                    .sockets
                    .keys()
                    .filter_map(|inode| table.owners.get(inode))
                    .flatten()
                    .filter(|peer| peer.pid != pid);
                if let Some(reason) = check_indexed_peers(
                    owners,
                    || Instant::now() >= deadline,
                    |peer| confirm_peer(&target, peer, &server_protection, deadline),
                ) {
                    return Some(reason);
                }
                for inode in target
                    .sockets
                    .keys()
                    .filter(|inode| table.incomplete_owners.contains(*inode))
                {
                    if target.contains(*inode, deadline) != Some(false) {
                        return Some("anonymous Unix socket peer ownership is unavailable; review the transport before taking action".into());
                    }
                }
            }
        }
        unresolved_ssh_refusal(pid, comm)
    }
}

/// A budget may expire inside the last owner's descriptor or protection check.
/// An unfinished check of an indexed anonymous peer is insufficient to release
/// the helper. A socket without a matching external owner never enters this loop.
fn check_indexed_peers<'a>(
    owners: impl Iterator<Item = &'a Peer>,
    expired: impl Fn() -> bool,
    mut confirm: impl FnMut(&Peer) -> Result<Option<String>, &'static str>,
) -> Option<String> {
    let mut unavailable = None;
    for owner in owners {
        if !expired() {
            match confirm(owner) {
                Ok(Some(reason)) => return Some(reason),
                Ok(None) => {}
                Err(reason) => {
                    unavailable.get_or_insert_with(|| format!(
                        "anonymous Unix socket peer PID {} could not be checked: {reason}; review the transport before taking action",
                        owner.pid
                    ));
                }
            }
        }
        if expired() {
            return Some(
                "anonymous Unix socket peer inspection exceeded its time budget; review the transport before taking action"
                    .to_owned(),
            );
        }
    }
    unavailable
}

/// Verify that the reported owner still holds the exact peer endpoint, the
/// server is protected, and the same target incarnation/task still has a live
/// copy of the observed endpoint. Never stat or open the descriptor's target.
fn confirm_peer(
    target: &TargetSockets,
    peer: &Peer,
    server_protection: impl FnOnce(u32) -> Result<Option<PeerProtection>, &'static str>,
    deadline: Instant,
) -> Result<Option<String>, &'static str> {
    if target.pid == peer.pid {
        return Ok(None);
    }
    // The owner must remain inspectable even for a missing FD: procfs can hide
    // a process's directory, which is not proof that its endpoint was closed.
    let before = read_required_proc_stat(peer.pid)
        .map_err(|_| "peer process identity is unavailable")?;
    if !peer
        .holds_endpoint(deadline)
        .ok_or("peer endpoint evidence is unavailable or over budget")?
        || !target
            .contains(peer.target_inode, deadline)
            .ok_or("transport endpoint identity or descriptor evidence changed or is unavailable")?
    {
        let after = read_required_proc_stat(peer.pid)
            .map_err(|_| "peer process identity became unavailable")?;
        if after.starttime != before.starttime {
            return Err("peer process identity changed");
        }
        return Ok(None);
    }
    let protection = server_protection(peer.pid)?;
    let after = read_required_proc_stat(peer.pid)
        .map_err(|_| "peer process identity became unavailable")?;
    if after.starttime != before.starttime {
        return Err("peer process identity changed");
    }
    if !peer
        .holds_endpoint(deadline)
        .ok_or("peer endpoint evidence became unavailable or exceeded its budget")?
        || !target
            .contains(peer.target_inode, deadline)
            .ok_or("transport endpoint identity or descriptor evidence changed or is unavailable")?
    {
        return Ok(None);
    }
    Ok(protection.map(|protection| protection.refusal(peer.pid)))
}

/// Absence of owner attribution cannot release a recognizable SFTP transport.
fn unresolved_ssh_refusal(pid: u32, comm: &str) -> Option<String> {
    if comm.trim_end() != "ssh" {
        return None;
    }
    let path = format!("/proc/{pid}/cmdline");
    match read_bounded(Path::new(&path), 128 * 1024)
        .ok()
        .and_then(|cmdline| is_sftp_transport(&cmdline))
    {
        Some(false) => None,
        None => Some(format!(
            "{RULE}: SSH arguments unavailable; cannot exclude a live filesystem transport"
        )),
        Some(true) => Some(format!(
            "{RULE}: mount ownership is unresolved; an SSH SFTP transport can still carry live filesystem traffic; inspect the mount and transport before taking action"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestChild(std::process::Child);

    impl Drop for TestChild {
        fn drop(&mut self) {
            if self.0.try_wait().ok().flatten().is_none() {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
    }

    fn fixture_stat(directory: &Path, pid: u32, birth: u64) {
        let mut fields = vec!["0".to_string(); 22];
        fields[0] = "S".to_string();
        fields[1] = "1".to_string();
        fields[17] = "2".to_string();
        fields[19] = birth.to_string();
        std::fs::write(
            directory.join("stat"),
            format!("{pid} (helper) {}\n", fields.join(" ")),
        )
        .unwrap();
    }

    fn fixture_task(process: &Path, tid: u32, birth: u64) -> PathBuf {
        let task = process.join("task").join(tid.to_string());
        std::fs::create_dir_all(task.join("fd")).unwrap();
        fixture_stat(&task, tid, birth);
        task
    }

    fn fixture_process() -> PathBuf {
        let process = tempfile::tempdir().unwrap().keep();
        fixture_stat(&process, 42, 100);
        fixture_task(&process, 42, 100);
        process
    }

    fn fixture_sockets(process: &Path) -> TargetSockets {
        TargetSockets::collect(process, 42, Instant::now() + Duration::from_secs(5)).unwrap()
    }

    #[test]
    fn socket_census_covers_nonstdio_private_and_shared_task_descriptors() {
        use std::os::unix::fs::symlink;

        let process = fixture_process();
        let leader = process.join("task/42");
        let worker = fixture_task(&process, 43, 101);
        let shared = fixture_task(&process, 44, 102);
        symlink("/dev/null", leader.join("fd/0")).unwrap();
        symlink("socket:[500]", leader.join("fd/8")).unwrap();
        symlink("socket:[900]", worker.join("fd/8")).unwrap();
        symlink("socket:[500]", worker.join("fd/9")).unwrap();
        symlink("socket:[500]", shared.join("fd/8")).unwrap();
        // This must remain a procfs link read, never an access to the mount.
        symlink("/unavailable-fuse-mount/file", worker.join("fd/10")).unwrap();

        let target = fixture_sockets(&process);
        assert_eq!(target.sockets.len(), 2);
        assert_eq!(target.sockets[&500].len(), 3);
        assert_eq!(target.sockets[&900].len(), 1);
        let deadline = Instant::now() + Duration::from_secs(5);
        assert_eq!(target.contains(500, deadline), Some(true));
        assert_eq!(target.contains(900, deadline), Some(true));
        assert_eq!(target.contains(901, deadline), Some(false));
        assert_eq!(target.contains(500, Instant::now()), None);
    }

    #[test]
    fn socket_revalidation_rejects_reused_descriptors_tasks_and_process_paths() {
        use std::os::unix::fs::symlink;

        for change in [
            "descriptor",
            "task_birth",
            "task_directory",
            "process_birth",
            "process_directory",
        ] {
            let process = fixture_process();
            let worker = fixture_task(&process, 43, 101);
            symlink("socket:[900]", worker.join("fd/8")).unwrap();
            let target = fixture_sockets(&process);
            assert_eq!(
                target.contains(900, Instant::now() + Duration::from_secs(5)),
                Some(true)
            );
            match change {
                "descriptor" => {
                    std::fs::rename(worker.join("fd/8"), worker.join("retained-fd-8")).unwrap();
                    symlink("socket:[901]", worker.join("fd/8")).unwrap();
                }
                "task_birth" => fixture_stat(&worker, 43, 999),
                "task_directory" => {
                    std::fs::rename(&worker, process.join("retained-worker")).unwrap();
                    let replacement = fixture_task(&process, 43, 101);
                    symlink("socket:[900]", replacement.join("fd/8")).unwrap();
                }
                "process_birth" => fixture_stat(&process, 42, 999),
                "process_directory" => {
                    std::fs::rename(&process, process.with_extension("retained")).unwrap();
                    std::fs::create_dir_all(&process).unwrap();
                    fixture_stat(&process, 42, 100);
                    fixture_task(&process, 42, 100);
                    let replacement = fixture_task(&process, 43, 101);
                    symlink("socket:[900]", replacement.join("fd/8")).unwrap();
                }
                _ => unreachable!(),
            }
            assert_ne!(
                target.contains(900, Instant::now() + Duration::from_secs(5)),
                Some(true),
                "{change} must invalidate the old endpoint evidence"
            );
        }
    }

    #[test]
    fn socket_census_keeps_missing_tables_and_exhausted_budgets_unavailable() {
        use std::os::unix::fs::symlink;

        let process = fixture_process();
        let worker = fixture_task(&process, 43, 101);
        symlink("socket:[900]", worker.join("fd/8")).unwrap();
        assert!(TargetSockets::collect(&process, 42, Instant::now()).is_none());
        std::fs::rename(worker.join("fd"), worker.join("retained-fd")).unwrap();
        assert!(
            TargetSockets::collect(&process, 42, Instant::now() + Duration::from_secs(5),)
                .is_none()
        );

        let missing_pid = u32::MAX;
        let refusal = FusePeerLookup::default()
            .refusal_with(missing_pid, "ssh", || None, |_| Ok(None))
            .unwrap();
        assert!(refusal.contains(RULE));
        assert!(refusal.contains("arguments unavailable"));
        let generic = FusePeerLookup::default()
            .refusal_with(
                missing_pid,
                "custom-helper",
                || panic!("incomplete descriptor evidence must stop before the peer query"),
                |_| Ok(None),
            )
            .unwrap();
        assert!(generic.contains("descriptor evidence unavailable"));
        assert!(!generic.contains("builtin.fuse_transport"));
    }

    #[test]
    fn endpoint_read_failures_are_unknown_but_replaced_links_are_absent() {
        use std::os::unix::fs::symlink;

        let process = fixture_process();
        let fd = process.join("task/42/fd/8");
        symlink("socket:[900]", &fd).unwrap();
        let target = fixture_sockets(&process);
        let deadline = Instant::now() + Duration::from_secs(5);
        assert_eq!(target.contains(900, deadline), Some(true));

        // An unreadable descriptor entry must not look like a successfully
        // observed different endpoint. Preserve both fixture versions.
        std::fs::rename(&fd, fd.with_extension("retained-link")).unwrap();
        std::fs::write(&fd, "not a procfs descriptor link").unwrap();
        assert_eq!(target.contains(900, deadline), None);
        std::fs::rename(&fd, fd.with_extension("retained-unreadable")).unwrap();
        symlink("/dev/null", &fd).unwrap();
        assert_eq!(target.contains(900, deadline), Some(false));
    }

    #[test]
    fn ordinary_peer_requires_complete_negative_protection_evidence() {
        let ordinary_comm = || Ok(b"worker\n".to_vec());
        let ordinary_argv = || Ok(b"worker\0--task\0".to_vec());
        assert!(classify_peer(42, Some(false), ordinary_comm, ordinary_argv)
            .unwrap()
            .is_none());
        assert!(classify_peer(42, None, ordinary_comm, ordinary_argv).is_err());
        assert!(classify_peer(
            42,
            Some(false),
            || Err("peer task name is unavailable"),
            ordinary_argv,
        )
        .is_err());
        assert!(classify_peer(
            42,
            Some(false),
            ordinary_comm,
            || Err("peer command arguments are unavailable"),
        )
        .is_err());
        for invalid in [Vec::new(), vec![0xff]] {
            assert!(classify_peer(42, Some(false), || Ok(invalid), ordinary_argv).is_err());
        }
        for invalid in [
            Vec::new(),
            vec![0xff, 0],
            b"worker".to_vec(),
            b"\0".to_vec(),
            b"\0--task\0".to_vec(),
        ] {
            assert!(classify_peer(42, Some(false), ordinary_comm, || Ok(invalid)).is_err());
        }

        // Positive infrastructure evidence remains protective even if other
        // classification inputs are unavailable.
        assert!(matches!(
            classify_peer(
                42,
                None,
                || Ok(b"ssh-agent\n".to_vec()),
                || panic!("positive infrastructure evidence does not require argv"),
            ),
            Ok(Some(PeerProtection::Infrastructure { .. }))
        ));
        assert!(matches!(
            classify_peer(
                42,
                None,
                || Ok(b"ssh\n".to_vec()),
                || Ok(b"ssh\0-M\0host\0".to_vec()),
            ),
            Ok(Some(PeerProtection::Infrastructure { .. }))
        ));
        assert!(matches!(
            classify_peer(
                u32::MAX,
                Some(true),
                || panic!("an observed FUSE device already protects its holder"),
                || panic!("an observed FUSE device already protects its holder"),
            ),
            Ok(Some(PeerProtection::Fuse(_)))
        ));
        assert!(protected_peer(u32::MAX).is_err());
    }

    #[test]
    fn live_nonstdio_peer_survives_duplicate_fd_close_and_rejects_lost_target() {
        use std::cell::Cell;
        use std::io::{BufRead, BufReader, Write};
        use std::os::fd::{AsRawFd, OwnedFd};
        use std::os::unix::net::UnixStream;
        use std::process::{Command, Stdio};

        let (peer, transport) = UnixStream::pair().unwrap();
        let mut child = TestChild(
            Command::new("/bin/sh")
                .args([
                    "-c",
                    "exec 9<&2; exec 8<&2; exec 2>/dev/null; \
                     printf 'ready\\n'; read -r first; exec 9</dev/null; \
                     printf 'one_closed\\n'; read -r last; exec 8</dev/null; \
                     printf 'all_closed\\n'; read -r finished",
                ])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::from(OwnedFd::from(transport)))
                .spawn()
                .unwrap(),
        );
        let mut input = child.0.stdin.take().unwrap();
        let mut output = BufReader::new(child.0.stdout.take().unwrap());
        let mut line = String::new();
        output.read_line(&mut line).unwrap();
        assert_eq!(line.trim(), "ready");
        let pid = child.0.id();
        for fd in 0..=2 {
            assert!(socket_inode(pid, fd).is_none());
        }
        let remote = socket_inode(pid, 8).unwrap();
        assert_eq!(socket_inode(pid, 9), Some(remote));
        let owner_pid = std::process::id();
        let fd = peer.as_raw_fd() as u32;
        let local = socket_inode(owner_pid, fd).unwrap();
        let rows = format!(
            "u_str ESTAB 0 0 * {local} * {remote} users:((\"server\",pid={owner_pid},fd={fd}))"
        );
        let calls = Cell::new(0);
        let read = || {
            calls.set(calls.get() + 1);
            Some(index_peers(&rows))
        };
        let mount = |server| {
            Ok((server == owner_pid).then(|| PeerProtection::Fuse(vec!["/owned".to_string()])))
        };
        let lookup = FusePeerLookup::default();
        assert!(lookup
            .refusal_with(pid, "custom-helper", read, mount)
            .unwrap()
            .contains("builtin.fuse_transport"));
        assert!(lookup
            .refusal_with(pid, "custom-helper", read, |_| Ok(None))
            .is_none());

        let target = TargetSockets::collect(
            Path::new(&format!("/proc/{pid}")),
            pid,
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(target.sockets[&remote].len(), 2);
        input.write_all(b"close-one\n").unwrap();
        line.clear();
        output.read_line(&mut line).unwrap();
        assert_eq!(line.trim(), "one_closed");
        assert_eq!(
            target.contains(remote, Instant::now() + Duration::from_secs(5)),
            Some(true)
        );
        assert!(lookup
            .refusal_with(pid, "custom-helper", read, mount)
            .unwrap()
            .contains("/owned"));
        assert_eq!(calls.get(), 1, "one peer query per planning pass");

        // Lose the final endpoint while server attribution is being collected.
        // The cached socket row must not lend protection to stale target data.
        let description = confirm_peer(
            &target,
            &Peer {
                target_inode: remote,
                server_inode: local,
                pid: owner_pid,
                fds: vec![fd],
            },
            |server| {
                input.write_all(b"close-last\n").unwrap();
                line.clear();
                output.read_line(&mut line).unwrap();
                assert_eq!(line.trim(), "all_closed");
                mount(server)
            },
            Instant::now() + Duration::from_secs(5),
        );
        assert!(description.unwrap().is_none());
        input.write_all(b"finish\n").unwrap();
        assert!(child.0.wait().unwrap().success());
    }

    #[test]
    fn live_pipe_only_helper_does_not_start_a_socket_peer_query() {
        use std::io::{BufRead, BufReader};
        use std::process::{Command, Stdio};

        let mut child = TestChild(
            Command::new("/bin/sh")
                .args(["-c", "printf 'ready\\n'; read -r finished"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        let mut line = String::new();
        BufReader::new(child.0.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        assert_eq!(line.trim(), "ready");
        assert!(FusePeerLookup::default()
            .refusal_with(
                child.0.id(),
                "custom-helper",
                || panic!("a pipe-only process has no Unix socket peers"),
                |_| Ok(None),
            )
            .is_none());
        drop(child.0.stdin.take());
        child.0.wait().unwrap();
    }

    fn live_peer_tools_available() -> bool {
        use std::os::fd::{FromRawFd, OwnedFd};

        if !["/usr/bin/ss", "/usr/sbin/ss", "/bin/ss", "/sbin/ss"]
            .iter()
            .any(|path| Path::new(path).is_file())
        {
            eprintln!("skipping live peer attribution: ss is not installed");
            return false;
        }
        // Some test containers allow socketpair but prohibit sock_diag. Probe
        // that capability independently of the parser under test: a parser or
        // attribution regression must still fail on a supported kernel.
        // SAFETY: socket takes only value arguments and returns an owned FD.
        let raw = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::NETLINK_SOCK_DIAG,
            )
        };
        if raw < 0 {
            let error = std::io::Error::last_os_error();
            if matches!(
                error.raw_os_error(),
                Some(libc::EPERM | libc::EACCES | libc::EAFNOSUPPORT | libc::EPROTONOSUPPORT)
            ) {
                eprintln!("skipping live peer attribution: sock_diag unavailable: {error}");
                return false;
            }
            panic!("cannot probe sock_diag availability: {error}");
        }
        // SAFETY: this test is the sole owner of the successful socket call.
        drop(unsafe { OwnedFd::from_raw_fd(raw) });
        true
    }

    /// A real endpoint holder with a separate control channel. Renaming and
    /// closing the descriptor happen in the child, not in an injected observer.
    fn spawn_endpoint_holder(
        endpoint: std::os::unix::net::UnixStream,
        comm: &str,
    ) -> (
        TestChild,
        std::process::ChildStdin,
        std::io::BufReader<std::process::ChildStdout>,
    ) {
        use std::io::{BufRead, BufReader};
        use std::os::fd::OwnedFd;
        use std::os::unix::process::CommandExt;
        use std::process::{Command, Stdio};

        let mut child = TestChild(
            Command::new("/bin/sh")
                .arg0("peer-holder")
                .args([
                    "-c",
                    "exec 9<&2; exec 2>/dev/null; \
                     printf '%s' \"$1\" >/proc/self/comm; printf 'ready\\n'; \
                     while IFS= read -r command; do \
                       case \"$command\" in \
                         ordinary) printf peer-holder >/proc/self/comm;; \
                         protected) printf '%s' \"$1\" >/proc/self/comm;; \
                         detached) exec 9</dev/null;; \
                       esac; \
                       printf '%s\\n' \"$command\"; \
                     done",
                    "peer-holder",
                    comm,
                ])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::from(OwnedFd::from(endpoint)))
                .spawn()
                .unwrap(),
        );
        let input = child.0.stdin.take().unwrap();
        let mut output = BufReader::new(child.0.stdout.take().unwrap());
        let mut ready = String::new();
        output.read_line(&mut ready).unwrap();
        assert_eq!(ready.trim(), "ready");
        (child, input, output)
    }

    #[test]
    fn live_protected_peer_blocks_disruption_and_rechecks_service_and_endpoint() {
        use crate::action::prechecks::{fuse_target_precheck, fuse_target_precheck_with};
        use crate::decision::Action;
        use std::io::{BufRead, Write};
        use std::os::unix::net::UnixStream;

        let (peer, transport) = UnixStream::pair().unwrap();
        let (mut server, mut control, mut output) = spawn_endpoint_holder(peer, "ssh-agent");
        let (mut helper, input, _output) = spawn_endpoint_holder(transport, "pt-helper");
        let pid = helper.0.id();
        let evidence = super::super::protected::holds_fuse_device(pid);
        assert_eq!(evidence, Some(false));
        assert_eq!(
            super::super::protected::holds_fuse_device(server.0.id()),
            Some(false),
            "this dependency must be recognized without a FUSE device"
        );

        // These endpoints come from one real socketpair. Supplying its known
        // topology also tests live classification/identity/descriptor checks in
        // containers that prohibit sock_diag. The command reported by ss is
        // deliberately wrong: only current process metadata can protect it.
        let local = socket_inode(server.0.id(), 9).unwrap();
        let remote = socket_inode(pid, 9).unwrap();
        // A different holder can appear after more than sixteen duplicate
        // descriptors. Revalidate every distinct owner, and only read its
        // protection state once even if many descriptors point to its endpoint.
        let duplicate_owners = (100..140)
            .map(|fd| format!("(\"dup\",pid={},fd={fd})", helper.0.id()))
            .collect::<Vec<_>>()
            .join(",");
        let rows = format!(
            "u_str ESTAB 0 0 * {local} * {remote} users:({duplicate_owners},(\"untrusted-label\",pid={},fd=9))",
            server.0.id()
        );
        let expected = format!("(PID {})", server.0.id());
        let lookup = FusePeerLookup::default();
        let refusal = lookup
            .refusal_with(
                pid,
                "pt-helper",
                || Some(index_peers(&rows)),
                protected_peer,
            )
            .unwrap();
        assert!(refusal.contains("builtin.peer_transport"), "{refusal}");
        assert!(refusal.contains("builtin.session_infrastructure"));
        assert!(refusal.contains("ssh-agent"));
        assert!(refusal.contains(&expected));
        if live_peer_tools_available() {
            // Apply obtains a fresh external peer table, independent of the
            // planning fixture/cache, before admitting a disruptive action.
            assert!(matches!(
                fuse_target_precheck(pid, "pt-helper", evidence, Action::Kill),
                crate::action::prechecks::PreCheckResult::Blocked { ref reason, .. }
                    if reason.contains("builtin.peer_transport") && reason.contains(&expected)
            ));
        }
        for action in [
            Action::Pause,
            Action::Freeze,
            Action::Kill,
            Action::Restart,
            Action::Renice,
            Action::Throttle,
            Action::CapMemory,
            Action::Quarantine,
        ] {
            let checked = fuse_target_precheck_with(pid, "pt-helper", evidence, action, &lookup);
            assert!(
                matches!(checked, crate::action::prechecks::PreCheckResult::Blocked { ref reason, .. }
                    if reason.contains("builtin.peer_transport") && reason.contains(&expected)),
                "{action:?}: {checked:?}"
            );
        }
        for action in [
            Action::Keep,
            Action::Resume,
            Action::Unfreeze,
            Action::Unquarantine,
        ] {
            assert!(
                fuse_target_precheck_with(pid, "pt-helper", evidence, action, &lookup).is_passed(),
                "a dependency must not block recovery: {action:?}"
            );
        }

        // A stale ss process title cannot lend protection to an ordinary peer.
        // Nor may the plan's table survive the owner closing/replacing its FD.
        for (command, protected) in [
            ("ordinary", false),
            ("protected", true),
            ("detached", false),
        ] {
            writeln!(control, "{command}").unwrap();
            let mut acknowledged = String::new();
            output.read_line(&mut acknowledged).unwrap();
            assert_eq!(acknowledged.trim(), command);
            assert_eq!(lookup.refusal(pid, "pt-helper").is_some(), protected);
        }
        assert!(FusePeerLookup::default()
            .refusal(pid, "pt-helper")
            .is_none());

        drop(control);
        drop(input);
        assert!(server.0.wait().unwrap().success());
        assert!(helper.0.wait().unwrap().success());
    }

    #[test]
    fn live_anonymous_peer_keeps_missing_owner_and_protection_evidence_unknown() {
        use crate::action::prechecks::fuse_target_precheck_with;
        use crate::decision::Action;
        use std::os::unix::net::UnixStream;

        let (peer, transport) = UnixStream::pair().unwrap();
        let (mut server, control, _output) = spawn_endpoint_holder(peer, "pt-peer");
        let (mut helper, input, _helper_output) = spawn_endpoint_holder(transport, "pt-helper");
        let pid = helper.0.id();
        let owner_pid = server.0.id();
        let local = socket_inode(owner_pid, 9).unwrap();
        let remote = socket_inode(pid, 9).unwrap();
        let rows = format!(
            "u_str ESTAB 0 0 * {local} * {remote} users:((\"peer\",pid={owner_pid},fd=9))"
        );
        let lookup = FusePeerLookup::default();
        assert!(lookup
            .refusal_with(pid, "pt-helper", || Some(index_peers(&rows)), protected_peer)
            .is_none());
        for reason in [
            "peer task name is unavailable",
            "peer command arguments are unavailable",
            "peer FUSE descriptor evidence is unavailable",
        ] {
            let refusal = lookup
                .refusal_with(
                    pid,
                    "pt-helper",
                    || panic!("the topology is already cached"),
                    |owner| {
                        assert_eq!(owner, owner_pid);
                        Err(reason)
                    },
                )
                .unwrap();
            assert!(refusal.contains(reason), "{refusal}");
            assert!(refusal.contains(&format!("PID {owner_pid}")));
        }

        // ss may expose a genuine anonymous socket pair but hide some or all
        // owners. Neither a missing owner nor an undecodable additional owner
        // grants permission to stop the transport.
        for owners in [
            String::new(),
            format!("users:((\"visible\",pid={owner_pid},fd=9),(\"hidden\",pid=?,fd=8))"),
        ] {
            let rows = format!("u_str ESTAB 0 0 * {local} * {remote} {owners}");
            let incomplete = FusePeerLookup::default();
            let refusal = incomplete
                .refusal_with(
                    pid,
                    "pt-helper",
                    || Some(index_peers(&rows)),
                    protected_peer,
                )
                .unwrap();
            assert!(refusal.contains("ownership is unavailable"), "{refusal}");
            for action in [
                Action::Pause,
                Action::Freeze,
                Action::Kill,
                Action::Restart,
                Action::Renice,
                Action::Throttle,
                Action::CapMemory,
                Action::Quarantine,
            ] {
                assert!(
                    !fuse_target_precheck_with(pid, "pt-helper", Some(false), action, &incomplete)
                        .is_passed(),
                    "{action:?} must preserve an unresolved anonymous dependency"
                );
            }
            for action in [
                Action::Keep,
                Action::Resume,
                Action::Unfreeze,
                Action::Unquarantine,
            ] {
                assert!(
                    fuse_target_precheck_with(pid, "pt-helper", Some(false), action, &incomplete)
                        .is_passed(),
                    "{action:?} must remain available for recovery"
                );
            }
        }

        // Unrelated, named, datagram, and listening sockets do not inherit this
        // refusal merely because their owner metadata is unavailable.
        for rows in [
            String::new(),
            format!("u_str ESTAB 0 0 * {remote} * {local}"),
            format!("u_str ESTAB 0 0 /run/service.sock {local} * {remote}"),
            format!("u_dgr ESTAB 0 0 * {local} * {remote}"),
            format!("u_str LISTEN 0 0 * {local} * {remote}"),
        ] {
            assert!(
                FusePeerLookup::default()
                    .refusal_with(
                        pid,
                        "pt-helper",
                        || Some(index_peers(&rows)),
                        |_| panic!("no matching anonymous connected owner"),
                    )
                    .is_none(),
                "{rows}"
            );
        }
        drop(control);
        drop(input);
        assert!(server.0.wait().unwrap().success());
        assert!(helper.0.wait().unwrap().success());
    }

    #[test]
    fn live_named_socket_client_does_not_inherit_server_protection() {
        use std::os::unix::net::{UnixListener, UnixStream};

        if !live_peer_tools_available() {
            return;
        }
        let directory = tempfile::tempdir().unwrap().keep();
        let listener = UnixListener::bind(directory.join("service.sock")).unwrap();
        let client = UnixStream::connect(directory.join("service.sock")).unwrap();
        let (accepted, _) = listener.accept().unwrap();
        let (mut server, control, _output) = spawn_endpoint_holder(accepted, "ssh-agent");
        let (mut helper, input, _helper_output) = spawn_endpoint_holder(client, "pt-helper");
        let pid = helper.0.id();
        assert!(matches!(
            protected_peer(server.0.id()),
            Ok(Some(PeerProtection::Infrastructure { .. }))
        ));
        assert!(socket_inode(pid, 9).is_some());
        assert!(FusePeerLookup::default()
            .refusal(pid, "pt-helper")
            .is_none());

        drop(control);
        drop(input);
        assert!(server.0.wait().unwrap().success());
        assert!(helper.0.wait().unwrap().success());
    }

    /// ss pads every row to the widest owner list, so one process holding many
    /// descriptors of a socket pushed the table past the output cap and it was
    /// discarded: no transport could resolve to its FUSE server. Build that
    /// shape (a wide owner list across 120+ rows, ~950 KB padded) and require
    /// the real table to resolve this process's own socketpair.
    #[test]
    fn peer_table_resolves_owners_despite_a_wide_owner_list() {
        use std::os::fd::AsRawFd;
        use std::os::unix::net::UnixStream;
        if !["/usr/bin/ss", "/usr/sbin/ss", "/bin/ss", "/sbin/ss"]
            .iter()
            .any(|path| Path::new(path).is_file())
        {
            eprintln!("skipping: ss is not installed");
            return;
        }
        let inode = |stream: &UnixStream| {
            let fd = u32::try_from(stream.as_raw_fd()).expect("open descriptor");
            socket_inode(std::process::id(), fd).expect("socket inode")
        };
        let (held, target) = UnixStream::pair().expect("socketpair");
        let wide: Vec<UnixStream> = (0..200).map(|_| held.try_clone().expect("dup")).collect();
        let rows: Vec<_> = (0..60)
            .map(|_| UnixStream::pair().expect("socketpair"))
            .collect();

        // A loaded host can exceed the 300 ms tool deadline; the padding
        // failure is deterministic, so retrying cannot hide it.
        let table = (0..3)
            .find_map(|_| read_peer_table())
            .expect("the socket table fits the output cap");
        let owners = table
            .owners
            .get(&inode(&target))
            .expect("the target's peer row is indexed");
        assert!(
            owners
                .iter()
                .any(|peer| peer.pid == std::process::id() && peer.server_inode == inode(&held)),
            "{owners:?}"
        );
        drop((wide, rows));
    }

    #[test]
    fn sftp_parser_respects_argument_and_command_boundaries() {
        let classify = |args: &[&str]| is_sftp_transport((args.join("\0") + "\0").as_bytes());
        for args in [
            vec![
                "ssh",
                "-x",
                "-a",
                "-oClearAllForwardings=yes",
                "-oBatchMode=yes",
                "user@host",
                "-s",
                "sftp",
            ],
            vec!["ssh", "-Ts", "-p", "2222", "host", "sftp"],
            vec![
                "ssh",
                "-x",
                "-a",
                "-2",
                "--",
                "user@host",
                "/usr/lib/openssh/sftp-server",
            ],
            vec!["ssh", "host", "/usr/libexec/sftp-server -R -l INFO"],
            vec!["ssh", "host", "/usr/libexec/sftp-server", "-d", "/data"],
            vec![
                "/usr/bin/ssh",
                "-o",
                "sessionTYPE=subsystem",
                "host",
                "sftp",
            ],
        ] {
            assert_eq!(classify(&args), Some(true), "{args:?}");
        }
        for args in [
            vec!["ssh", "host", "echo", "-s", "sftp"],
            vec!["ssh", "host", "sftp"],
            vec!["ssh", "host", "echo", "/usr/libexec/sftp-server"],
            vec!["ssh", "host", "/tmp/job;/usr/libexec/sftp-server"],
            vec![
                "ssh",
                "host",
                "/usr/libexec/sftp-server",
                "&&",
                "sleep",
                "60",
            ],
            vec!["ssh", "host", "/usr/libexec/sftp-server-backup"],
            vec![
                "ssh",
                "-oProxyCommand=/usr/libexec/sftp-server",
                "host",
                "date",
            ],
            vec!["ssh", "-s", "host", "custom-subsystem"],
            vec!["ssh", "-S", "-s", "host", "sftp"],
            vec![
                "ssh",
                "-o",
                "ProxyCommand=ssh other -s sftp",
                "host",
                "sftp",
            ],
        ] {
            assert_eq!(classify(&args), Some(false), "{args:?}");
        }
        assert_eq!(is_sftp_transport(b"ssh\0-s\0host\0sftp"), None);
        assert_eq!(is_sftp_transport(b""), None);
        assert_eq!(is_sftp_transport(b"ssh: rewritten title\0"), None);
    }

    #[test]
    fn peer_inspection_timeout_requires_a_matching_external_owner() {
        use std::cell::Cell;
        use std::os::fd::AsRawFd;
        use std::os::unix::net::UnixStream;

        let (local, remote) = UnixStream::pair().unwrap();
        let owner = std::process::id();
        let fd = local.as_raw_fd() as u32;
        let server = socket_inode(owner, fd).unwrap();
        let target = socket_inode(owner, remote.as_raw_fd() as u32).unwrap();
        let table = index_peers(&format!(
            "u_str ESTAB 0 0 * {server} * {target} users:((\"worker\",pid={owner},fd={fd}))"
        ));
        let peers = &table.owners[&target];
        let expired = Cell::new(false);
        let refusal = check_indexed_peers(
            peers.iter(),
            || expired.get(),
            |peer| {
                assert_eq!(socket_inode(peer.pid, peer.fds[0]), Some(server));
                expired.set(true); // deadline reached while examining the last owner
                Ok(None)
            },
        );
        assert!(refusal.unwrap().contains("time budget"));
        assert!(check_indexed_peers(peers.iter(), || false, |_| Ok(None)).is_none());
        assert!(check_indexed_peers(peers.iter(), || true, |_| panic!("past deadline")).is_some());
        // A named service is absent from this index, even when ss reports an
        // established connection and the local owner. It cannot time out here.
        let named = index_peers(&format!(
            "u_str ESTAB 0 0 /run/service.sock {server} * {target} users:((\"worker\",pid={owner},fd={fd}))"
        ));
        assert!(check_indexed_peers(
            named.owners.get(&target).into_iter().flatten(),
            || true,
            |_| panic!("named client is outside the anonymous-pair check")
        )
        .is_none());
    }

    #[test]
    fn socket_peer_remains_verifiable_after_earlier_duplicate_fds_close() {
        use std::os::fd::AsRawFd;
        use std::os::unix::net::UnixStream;

        let (held, transport) = UnixStream::pair().unwrap();
        let pid = std::process::id();
        let fd = held.as_raw_fd() as u32;
        let local = socket_inode(pid, fd).unwrap();
        let remote = socket_inode(pid, transport.as_raw_fd() as u32).unwrap();
        let duplicates: Vec<_> = (0..32).map(|_| held.try_clone().unwrap()).collect();
        let owners = duplicates
            .iter()
            .chain(std::iter::once(&held))
            .map(|socket| format!("(\"worker\",pid={pid},fd={})", socket.as_raw_fd()))
            .collect::<Vec<_>>()
            .join(",");
        let table = index_peers(&format!(
            "u_str ESTAB 0 0 * {local} * {remote} users:({owners})"
        ));
        let peers = &table.owners[&remote];
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].fds.len(), 33);
        drop(duplicates);
        assert_eq!(
            peers[0].holds_endpoint(Instant::now() + Duration::from_secs(1)),
            Some(true)
        );
        drop(held);
        assert_eq!(
            peers[0].holds_endpoint(Instant::now() + Duration::from_secs(1)),
            Some(false)
        );
    }

    #[test]
    fn only_reverse_connected_unix_socket_owner_rows_establish_peer_evidence() {
        let rows = concat!(
            "u_str ESTAB 0 0 * 200 * 100 users:((\"sshfs\",pid=42,fd=4))\n",
            "u_str ESTAB 0 0 * 100 * 200 users:((\"ssh\",pid=43,fd=0))\n",
            "u_str ESTAB 0 0 * 100 * 100 users:((\"wrong\",pid=44,fd=5))\n",
            "u_str ESTAB 0 0 * 401 * 0 users:((\"missing\",pid=45,fd=6))\n",
            "u_seq ESTAB 0 0 * 300 * 301 users:((\"packet\",pid=42,fd=9))\n",
            "u_str LISTEN 0 0 * 500 * 100 users:((\"wrong\",pid=46,fd=0))\n",
        );
        let mut table = index_peers(rows);
        assert_eq!(table.owners[&301][0].server_inode, 300);
        assert_eq!(
            table.owners.remove(&100).unwrap(),
            [Peer {
                target_inode: 100,
                server_inode: 200,
                pid: 42,
                fds: vec![4]
            }]
        );
    }

    #[test]
    fn confirmed_unix_peer_protects_any_stdio_helper_and_rechecks_reused_fds() {
        use std::cell::Cell;
        use std::os::fd::{AsRawFd, OwnedFd};
        use std::os::unix::{net::UnixStream, process::CommandExt};
        use std::process::{Command, Stdio};

        let (peer, transport) = UnixStream::pair().unwrap();
        let owner_pid = std::process::id();
        let fd = peer.as_raw_fd();
        let keep_peer = peer.try_clone().unwrap();
        let mut child = Command::new("/bin/sh")
            .arg0("ssh")
            .args(["-c", "read -r line", "host", "/opt/custom-fs-helper"])
            .stdin(Stdio::from(OwnedFd::from(transport)))
            .spawn()
            .unwrap();
        let pid = child.id();
        let local = socket_inode(owner_pid, fd as u32).unwrap();
        let remote = socket_inode(pid, 0).unwrap();
        let rows = format!(
            "u_str ESTAB 0 0 * {local} * {remote} users:((\"server\",pid={owner_pid},fd={fd}))"
        );
        let calls = Cell::new(0);
        let read = || {
            calls.set(calls.get() + 1);
            Some(index_peers(&rows))
        };
        let mount = |server| {
            Ok((server == owner_pid).then(|| PeerProtection::Fuse(vec!["/owned".to_owned()])))
        };
        let lookup = FusePeerLookup::default();
        for name in ["custom-helper", "ssh"] {
            assert!(lookup
                .refusal_with(pid, name, read, mount)
                .unwrap()
                .contains("/owned"));
            assert!(
                lookup.refusal_with(pid, name, read, |_| Ok(None)).is_none(),
                "an unrelated ordinary peer does not establish mount protection"
            );
        }
        assert_eq!(calls.get(), 1);

        // Replace the server's numeric FD while retaining the original endpoint
        // through another descriptor. The old ss entry must no longer match.
        let (unrelated, _other) = UnixStream::pair().unwrap();
        // SAFETY: both FDs refer to socket endpoints owned by this test.
        assert_eq!(unsafe { libc::dup2(unrelated.as_raw_fd(), fd) }, fd);
        assert!(lookup.refusal_with(pid, "ssh", read, mount).is_none());
        assert!(lookup
            .refusal_with(pid, "other-helper", read, mount)
            .is_none());
        assert_eq!(calls.get(), 1);
        let fresh = FusePeerLookup::default();
        assert!(fresh
            .refusal_with(pid, "other-helper", || None, mount)
            .is_none());
        drop(keep_peer);
        child.wait().unwrap();
    }

    #[test]
    fn live_subsystem_with_socketpair_is_refused_without_mount_or_owner_visibility() {
        check_live_sftp_transport(&["-s", "host", "sftp"]);
    }

    #[test]
    fn live_sftp_server_command_is_refused_without_mount_or_owner_visibility() {
        check_live_sftp_transport(&["--", "host", "/usr/lib/openssh/sftp-server"]);
    }

    fn check_live_sftp_transport(args: &[&str]) {
        use crate::action::prechecks::{fuse_target_precheck, PreCheckResult};
        use crate::decision::Action;
        use std::io::{BufRead, BufReader};
        use std::os::fd::{AsRawFd, OwnedFd};
        use std::os::unix::{net::UnixStream, process::CommandExt};
        use std::process::{Command, Stdio};

        let (peer, stdio) = UnixStream::pair().unwrap();
        // Both the stand-in shell and OpenSSH consume the -c operand.
        // Everything after it has the SSH transport's actual argv shape.
        let mut child = Command::new("/bin/sh")
            .arg0("ssh")
            .args([
                "-c",
                "printf ssh >/proc/self/comm; printf 'ready\\n'; read -r finish",
            ])
            .args(args)
            .stdin(Stdio::from(OwnedFd::from(stdio)))
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut ready = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut ready)
            .unwrap();
        let pid = child.id();
        let comm = std::fs::read_to_string(format!("/proc/{pid}/comm")).unwrap();
        assert_eq!(ready.trim(), "ready");
        assert_eq!(comm.trim(), "ssh");
        // Stand-in protected owner, genuine Unix socketpair, process births
        // and procfs FD links. A stale/wrong fd must not be attributed.
        let mut owner = Peer {
            pid: std::process::id(),
            fds: vec![peer.as_raw_fd() as u32],
            server_inode: socket_inode(std::process::id(), peer.as_raw_fd() as u32).unwrap(),
            target_inode: socket_inode(pid, 0).unwrap(),
        };
        let mount = |server| {
            Ok((server == std::process::id())
                .then(|| PeerProtection::Fuse(vec!["/stand-in".to_string()])))
        };
        let target = TargetSockets::collect(
            Path::new(&format!("/proc/{pid}")),
            pid,
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap();
        let description = confirm_peer(
            &target,
            &owner,
            mount,
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap()
        .unwrap();
        assert!(description.contains("/stand-in"));
        assert!(description.contains(&format!("PID {}", owner.pid)));
        owner.server_inode = owner.target_inode;
        assert!(confirm_peer(
            &target,
            &owner,
            mount,
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap()
        .is_none());
        let fallback = FusePeerLookup::default()
            .refusal_with(pid, &comm, || None, mount)
            .unwrap();
        assert!(fallback.contains(RULE));
        assert!(fallback.contains("ownership is unresolved"));
        let evidence = super::super::protected::holds_fuse_device(pid);
        assert_eq!(evidence, Some(false));
        for action in [
            Action::Pause,
            Action::Freeze,
            Action::Kill,
            Action::Restart,
            Action::Renice,
            Action::Throttle,
            Action::CapMemory,
            Action::Quarantine,
        ] {
            let result = fuse_target_precheck(pid, &comm, evidence, action);
            assert!(
                matches!(result, PreCheckResult::Blocked { ref reason, .. } if reason.contains(RULE)),
                "{action:?}: {result:?}"
            );
        }
        for action in [
            Action::Keep,
            Action::Resume,
            Action::Unfreeze,
            Action::Unquarantine,
        ] {
            assert!(fuse_target_precheck(pid, &comm, evidence, action).is_passed());
        }
        drop(peer);
        child.wait().unwrap();
    }
}
