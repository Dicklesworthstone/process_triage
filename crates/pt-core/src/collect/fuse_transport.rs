//! Linux SSH filesystem transports can survive sshfs daemonization as PID 1's
//! children. Their socketpair has two different inode numbers. A transport
//! need not hold /dev/fuse or remain a descendant of the mount server. Other
//! helpers may keep their transport on any descriptor, including a private
//! worker-thread table rather than the leader's standard input/output.
//! Anonymous socketpairs also keep helpers attached to protected infrastructure
//! after reparenting. A verified peer is a dependency even without FUSE; ordinary
//! clients of named Unix sockets or network services do not establish this link.

use super::{
    proc_parsers::parse_required_proc_stat_content,
    procfs::{directory_path, open_directory, read_bounded, task_descriptor_snapshot},
    unix_diag::{anonymous_peer, collect_unix_diag, UnixSocketTable},
};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::File;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

const RULE: &str = "builtin.sftp_transport";
const DESCRIPTOR_BUDGET: Duration = Duration::from_millis(300);
const MAX_TASKS: usize = 1024;
const MAX_DESCRIPTOR_ENTRIES: usize = 50_000;
const MAX_NETWORK_TABLE_BYTES: usize = 2 * 1024 * 1024;
const MAX_PEER_CENSUS_ENTRIES: usize = 500_000;
const MAX_DIAGNOSTIC_SOCKETS: usize = 200_000;
const MAX_SCAN_TARGETS: usize = 64;
const MAX_SCAN_REGISTRATIONS: usize = 4096;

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

#[derive(Debug, PartialEq, Eq)]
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
            let present =
                match std::fs::read_link(directory_path(&task, &format!("fd/{}", descriptor.fd))) {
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

    fn unchanged(&self, deadline: Instant) -> bool {
        Self::collect(&self.path, self.pid, deadline).is_some_and(|current| {
            current.identity == self.identity && current.sockets == self.sockets
        })
    }
}

#[derive(Debug, PartialEq)]
struct Peer {
    target_inode: u64,
    server_inode: u64,
    pid: u32,
    tid: u32,
    identity: (ProcIdentity, ProcIdentity),
    fds: Vec<u32>,
}

impl Peer {
    fn holds_endpoint(&self, deadline: Instant) -> Option<bool> {
        let mut complete = true;
        for fd in &self.fds {
            if Instant::now() >= deadline {
                return None;
            }
            match std::fs::read_link(format!("/proc/{}/task/{}/fd/{fd}", self.pid, self.tid)) {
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
    Supervised(String),
    Policy {
        rule: &'static str,
        matched: String,
    },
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
            Self::Supervised(path) => format!(
                "builtin.peer_transport: anonymous Unix socket peer held by supervised PID {pid} in cgroup {path:?}; inspect its service and transport before taking action"
            ),
            Self::Policy { rule, matched } => format!(
                "guardrails.peer_transport: anonymous Unix socket peer held by policy-protected PID {pid}: {rule}: {matched}; inspect its service and transport before taking action"
            ),
        }
    }
}

/// Explicit identity and command rules apply to a verified endpoint holder even
/// when built-in protection is disabled. These rules never traverse the peer's
/// own sockets, so policy inheritance cannot recurse around a socket graph.
struct PeerPolicyRules {
    protected: super::protected::ProtectedFilter,
    review: super::protected::ProtectedFilter,
    groups: HashSet<String>,
}

impl PeerPolicyRules {
    fn needs_owner_identity(&self) -> bool {
        !self.protected.protected_ppids().is_empty()
            || !self.protected.protected_users().is_empty()
            || !self.groups.is_empty()
    }
}

/// Unlike a PID's birth, credentials, parent and placement can change in place.
/// Keep these observations together across directory lookups before accepting
/// either a positive policy match or an ordinary-owner result.
#[derive(Clone, Debug, PartialEq, Eq)]
struct PeerOwnerIdentity {
    process: ProcIdentity,
    ppid: u32,
    uids: [u32; 4],
    gids: [u32; 4],
    cgroup: Option<String>,
    role: super::cgroup::CgroupRole,
}

impl PeerOwnerIdentity {
    fn observe(
        directory: &File,
        path: &Path,
        pid: u32,
        placement: bool,
    ) -> Result<Self, &'static str> {
        let process = proc_identity(directory, path, pid)
            .ok_or("policy peer process identity is unavailable")?;
        let stat = read_bounded(&directory_path(directory, "stat"), 16 * 1024)
            .map_err(|_| "policy peer parent evidence is unavailable")?;
        let stat = parse_required_proc_stat_content(
            pid,
            std::str::from_utf8(&stat).map_err(|_| "policy peer parent evidence is unreadable")?,
        )
        .map_err(|_| "policy peer parent evidence is invalid")?;
        let status = read_bounded(&directory_path(directory, "status"), 128 * 1024)
            .map_err(|_| "policy peer credentials are unavailable")?;
        let uids = super::protected::credential_ids_from_status(&status, b"Uid:")
            .ok_or("policy peer user credentials are invalid")?;
        let gids = super::protected::credential_ids_from_status(&status, b"Gid:")
            .ok_or("policy peer group credentials are invalid")?;
        let cgroup = if placement {
            let bytes = read_bounded(&directory_path(directory, "cgroup"), 128 * 1024)
                .map_err(|_| "policy peer cgroup placement is unavailable")?;
            super::cgroup::parse_supervision_cgroup_path(
                pid,
                std::str::from_utf8(&bytes)
                    .map_err(|_| "policy peer cgroup placement is unreadable")?,
            )
            .map_err(|_| "policy peer cgroup placement is invalid")?
        } else {
            None
        };
        let role = cgroup
            .as_deref()
            .map(|path| super::cgroup::classify_live_cgroup_path(pid, path))
            .unwrap_or(super::cgroup::CgroupRole::Unknown);
        if stat.starttime != process.birth_ticks
            || proc_identity(directory, path, pid) != Some(process)
        {
            return Err("policy peer process identity changed during inspection");
        }
        Ok(Self {
            process,
            ppid: stat.ppid,
            uids,
            gids,
            cgroup,
            role,
        })
    }
}

/// Match the same local account source as Linux's direct action precheck. An
/// NSS-only or missing name is unknown; a numeric UID is not a resolved name.
fn peer_owner_user_name(uid: u32) -> Result<String, &'static str> {
    let bytes = read_bounded(Path::new("/etc/passwd"), 1024 * 1024)
        .map_err(|_| "policy peer user directory is unavailable")?;
    let accounts =
        std::str::from_utf8(&bytes).map_err(|_| "policy peer user directory is unreadable")?;
    let mut matching = accounts.lines().filter_map(|line| {
        let mut fields = line.split(':');
        let name = fields.next()?;
        fields.next()?;
        (fields.next()?.parse::<u32>().ok()? == uid).then_some(name)
    });
    let name = matching
        .next()
        .filter(|name| {
            !name.is_empty() && name.trim() == *name && !name.chars().any(char::is_control)
        })
        .ok_or("policy peer user name is unavailable")?;
    if matching.next().is_some() {
        return Err("policy peer user name is ambiguous");
    }
    Ok(name.to_string())
}

/// Compiled once and shared immutably by a planning batch and fresh live checks.
/// Multiple policies contribute an additive union: removing a current rule must
/// not release a dependency protected by the recorded plan's policy.
struct PeerPolicy {
    builtin: bool,
    rules: Vec<PeerPolicyRules>,
}

impl Default for PeerPolicy {
    fn default() -> Self {
        Self {
            builtin: true,
            rules: Vec::new(),
        }
    }
}

impl PeerPolicy {
    fn from_guardrails<'a>(
        policies: impl IntoIterator<Item = &'a crate::config::policy::Guardrails>,
    ) -> Result<Self, super::protected::ProtectedFilterError> {
        let mut builtin = false;
        let mut rules = Vec::new();
        for guardrails in policies {
            builtin |= guardrails.builtin_protection;
            let protected = super::protected::ProtectedFilter::from_guardrails(guardrails)?;
            let mut review_rules = guardrails.clone();
            review_rules.protected_patterns = guardrails.force_review_patterns.clone();
            let review = super::protected::ProtectedFilter::from_guardrails(&review_rules)?;
            let groups = guardrails
                .protected_groups
                .iter()
                .map(|group| group.to_lowercase())
                .collect();
            rules.push(PeerPolicyRules {
                protected,
                review,
                groups,
            });
        }
        Ok(Self { builtin, rules })
    }

    fn requires_inspection(&self) -> bool {
        self.builtin
            || self.rules.iter().any(|rules| {
                !rules.protected.protected_pids().is_empty()
                    || rules.needs_owner_identity()
                    || rules.protected.pattern_count() > 0
                    || rules.review.pattern_count() > 0
            })
    }

    fn command_match(&self, command: &str) -> Option<PeerProtection> {
        for rules in &self.rules {
            for (filter, rule) in [
                (&rules.protected, "guardrails.protected_patterns"),
                (&rules.review, "guardrails.force_review_patterns"),
            ] {
                if let Some(pattern) = filter.matches_any_pattern(command) {
                    return Some(PeerProtection::Policy {
                        rule,
                        matched: pattern.to_string(),
                    });
                }
            }
        }
        None
    }

    fn explicit_protection(&self, pid: u32) -> Result<Option<PeerProtection>, &'static str> {
        if self
            .rules
            .iter()
            .any(|rules| rules.protected.protected_pids().contains(&pid))
        {
            return Ok(Some(PeerProtection::Policy {
                rule: "guardrails.never_kill_pid",
                matched: pid.to_string(),
            }));
        }
        let commands = self
            .rules
            .iter()
            .any(|rules| rules.protected.pattern_count() > 0 || rules.review.pattern_count() > 0);
        let identity = self.rules.iter().any(PeerPolicyRules::needs_owner_identity);
        if !commands && !identity {
            return Ok(None);
        }
        let path = PathBuf::from(format!("/proc/{pid}"));
        let directory =
            open_directory(&path).map_err(|_| "policy peer process directory is unavailable")?;
        let before = proc_identity(&directory, &path, pid)
            .ok_or("policy peer process identity is unavailable")?;
        let observed = (|| {
            if commands {
                let comm = read_bounded(&directory_path(&directory, "comm"), 4096)
                    .map_err(|_| "policy peer task name is unavailable")?;
                let comm = std::str::from_utf8(&comm)
                    .map_err(|_| "policy peer task name is unreadable")?
                    .trim_end();
                if comm.is_empty() {
                    return Err("policy peer task name is empty");
                }
                if let Some(protection) = self.command_match(comm) {
                    return Ok(Some(protection));
                }
                let raw = read_bounded(&directory_path(&directory, "cmdline"), 128 * 1024)
                    .map_err(|_| "policy peer command arguments are unavailable")?;
                if raw.is_empty() || raw.first() == Some(&0) || !raw.ends_with(&[0]) {
                    return Err("policy peer command arguments are empty or incomplete");
                }
                let command = std::str::from_utf8(&raw)
                    .map_err(|_| "policy peer command arguments are unreadable")?
                    .split('\0')
                    .filter(|arg| !arg.is_empty())
                    .collect::<Vec<_>>()
                    .join(" ");
                if let Some(protection) = self.command_match(&command) {
                    return Ok(Some(protection));
                }
            }
            if !identity {
                return Ok(None);
            }
            let placement = self
                .rules
                .iter()
                .any(|rules| rules.needs_owner_identity() && rules.protected.builtin_enabled());
            self.owner_identity_protection_with(
                pid,
                || PeerOwnerIdentity::observe(&directory, &path, pid, placement),
                peer_owner_user_name,
                |gid| {
                    super::protected::group_name(gid)
                        .map_err(|_| "policy peer effective group name is unavailable")
                },
            )
        })();
        if proc_identity(&directory, &path, pid) != Some(before) {
            return Err("policy peer process identity changed during inspection");
        }
        observed
    }

    fn owner_identity_protection_with(
        &self,
        pid: u32,
        mut observe: impl FnMut() -> Result<PeerOwnerIdentity, &'static str>,
        user_name: impl FnOnce(u32) -> Result<String, &'static str>,
        group_name: impl FnOnce(u32) -> Result<String, &'static str>,
    ) -> Result<Option<PeerProtection>, &'static str> {
        let before = observe()?;
        let needs_name = self.rules.iter().any(|rules| {
            rules
                .protected
                .protected_users()
                .iter()
                .any(|user| user.parse::<u32>().is_err())
        });
        let user = if needs_name {
            user_name(before.uids[0])?
        } else {
            String::new()
        };
        let group = if self.rules.iter().any(|rules| !rules.groups.is_empty()) {
            // Match ps "group" and the direct action guardrail: effective GID,
            // never the job-control PGID or a supplementary group.
            Some(group_name(before.gids[1])?)
        } else {
            None
        };
        if observe()? != before {
            return Err(
                "policy peer owner, parent, credentials or placement changed during inspection",
            );
        }
        for rules in &self.rules {
            let session_workload = rules.protected.builtin_enabled()
                && matches!(
                    super::protected::builtin_placement(before.role, &user, "", ""),
                    super::protected::BuiltinPlacement::UserWorkload
                );
            if let Some((field, matched, _)) = rules.protected.identity_rule_match(
                pid,
                before.ppid,
                before.uids[0],
                &user,
                session_workload,
            ) {
                let rule = match field {
                    super::protected::MatchedField::Pid => "guardrails.never_kill_pid",
                    super::protected::MatchedField::Ppid => "guardrails.never_kill_ppid",
                    super::protected::MatchedField::User => "guardrails.protected_users",
                    _ => unreachable!("identity predicates only match PID, parent or user"),
                };
                return Ok(Some(PeerProtection::Policy { rule, matched }));
            }
            if let Some(group) = &group {
                if rules.groups.contains(&group.to_lowercase()) {
                    return Ok(Some(PeerProtection::Policy {
                        rule: "guardrails.protected_groups",
                        matched: group.clone(),
                    }));
                }
            }
        }
        Ok(None)
    }

    fn protection(&self, pid: u32) -> Result<Option<PeerProtection>, &'static str> {
        let explicit = self.explicit_protection(pid);
        if matches!(explicit, Ok(Some(_))) || !self.builtin {
            return explicit;
        }
        match protected_endpoint_owner(pid)? {
            Some(protection) => Ok(Some(protection)),
            None => explicit,
        }
    }

    fn unresolved_transport(&self, pid: u32, comm: &str) -> Option<String> {
        self.builtin
            .then(|| unresolved_ssh_refusal(pid, comm))
            .flatten()
    }
}

/// Classify the live endpoint holder itself, never the command name reported
/// by a diagnostic tool. The caller binds these observations to the holder's kernel birth and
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

/// An endpoint holder can run an arbitrary binary inside a protected service.
/// Re-observe placement across command and FUSE inspection before clearing it.
fn protected_endpoint_owner(pid: u32) -> Result<Option<PeerProtection>, &'static str> {
    peer_protection_with_placement(
        || {
            super::cgroup::observe_supervision_cgroup_path(pid)
                .map_err(|_| "peer cgroup placement evidence is unavailable or invalid")
        },
        |path| super::cgroup::classify_live_cgroup_path(pid, path),
        || protected_peer(pid),
    )
}

fn peer_protection_with_placement(
    mut membership: impl FnMut() -> Result<Option<String>, &'static str>,
    role: impl FnOnce(&str) -> super::cgroup::CgroupRole,
    command_and_fuse: impl FnOnce() -> Result<Option<PeerProtection>, &'static str>,
) -> Result<Option<PeerProtection>, &'static str> {
    let before = membership();
    let evidence = command_and_fuse();
    if matches!(evidence, Ok(Some(_))) {
        return evidence;
    }
    let path = before?;
    if let Some(path) = &path {
        if role(path).is_supervised_service() {
            return Ok(Some(PeerProtection::Supervised(path.clone())));
        }
    }
    if membership()? != path {
        return Err("peer cgroup placement changed during inspection");
    }
    evidence
}

fn classify_peer(
    pid: u32,
    fuse: Option<bool>,
    read_comm: impl FnOnce() -> Result<Vec<u8>, &'static str>,
    read_cmdline: impl FnOnce() -> Result<Vec<u8>, &'static str>,
) -> Result<Option<PeerProtection>, &'static str> {
    if fuse == Some(true) {
        return Ok(Some(PeerProtection::Fuse(
            super::protected::fuse_mountpoints(pid),
        )));
    }
    let comm = read_comm()?;
    let comm = std::str::from_utf8(&comm)
        .map_err(|_| "peer task name is unreadable")?
        .trim_end();
    if comm.is_empty() {
        return Err("peer task name is empty");
    }
    let protection = if let Some(protection) = super::protected::builtin_protection_match(comm, "")
    {
        Some(protection)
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
            .or_else(|| super::protected::builtin_force_review_match(&cmd))
    };
    if let Some((rule, notes)) = protection {
        return Ok(Some(PeerProtection::Infrastructure {
            comm: comm.to_owned(),
            rule,
            notes,
        }));
    }
    // A non-matching command cannot clear an uninspected FUSE descriptor table.
    fuse.ok_or("peer FUSE descriptor evidence is unavailable, changed, or over budget")?;
    Ok(None)
}

/// Read the reverse socket row: the local endpoint belongs to a server FD,
/// and the opposite endpoint must match a descriptor of this very transport.
/// Only anonymous stream and sequenced-packet pairs qualify: a client of a named
/// database, bus or agent socket does not inherit the server's protection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PeerLink {
    Anonymous(u64),
    Named,
    Disconnected,
    Conflicting,
}

#[derive(Debug, Default)]
struct PeerTable {
    owners: HashMap<u64, Vec<Peer>>,
    /// Keep topology even when a visible endpoint holder cannot be fully inspected.
    incomplete_owners: HashSet<u64>,
    links: HashMap<u64, PeerLink>,
    // Pin the namespace so its inode cannot be reused during this planning pass.
    namespace: Option<File>,
}

fn namespace_matches(observed: &File, path: &Path) -> bool {
    observed
        .metadata()
        .ok()
        .zip(std::fs::metadata(path).ok())
        .is_some_and(|(observed, current)| {
            observed.dev() == current.dev() && observed.ino() == current.ino()
        })
}

#[cfg(test)]
fn record_link(links: &mut HashMap<u64, PeerLink>, inode: u64, link: PeerLink) {
    links
        .entry(inode)
        .and_modify(|previous| {
            if *previous != link {
                *previous = PeerLink::Conflicting;
            }
        })
        .or_insert(link);
}

#[cfg(test)]
fn fixture_peer(target_inode: u64, server_inode: u64, pid: u32, tid: u32, fds: Vec<u32>) -> Peer {
    let unavailable = ProcIdentity {
        device: 0,
        inode: 0,
        uid: 0,
        birth_ticks: 0,
    };
    let identity = |path: &Path, id| {
        open_directory(path)
            .ok()
            .and_then(|directory| proc_identity(&directory, path, id))
            .unwrap_or(unavailable)
    };
    Peer {
        target_inode,
        server_inode,
        pid,
        tid,
        identity: (
            identity(Path::new(&format!("/proc/{pid}")), pid),
            identity(Path::new(&format!("/proc/{pid}/task/{tid}")), tid),
        ),
        fds,
    }
}

/// Compact topology fixtures for the existing identity/endpoint race tests.
/// Production consumes native sock_diag records, never this text representation.
#[cfg(test)]
fn index_peers(table: &str) -> PeerTable {
    let mut peers = PeerTable {
        namespace: File::open("/proc/self/ns/net").ok(),
        ..Default::default()
    };
    for row in table.lines() {
        let mut fields = row.split_ascii_whitespace();
        if !matches!(fields.next(), Some("u_str" | "u_seq")) || fields.next() != Some("ESTAB") {
            continue;
        }
        let Some(local_name) = fields.nth(2) else {
            continue;
        };
        let Some(local) = fields.next().and_then(|value| value.parse::<u64>().ok()) else {
            continue;
        };
        let Some(remote_name) = fields.next() else {
            continue;
        };
        let Some(remote) = fields.next().and_then(|value| value.parse::<u64>().ok()) else {
            continue;
        };
        if local == 0 || local == remote {
            continue;
        }
        if remote == 0 {
            record_link(&mut peers.links, local, PeerLink::Disconnected);
            continue;
        }
        if local_name != "*" || remote_name != "*" {
            record_link(&mut peers.links, local, PeerLink::Named);
            record_link(&mut peers.links, remote, PeerLink::Named);
            continue;
        }
        record_link(&mut peers.links, local, PeerLink::Anonymous(remote));
        record_link(&mut peers.links, remote, PeerLink::Anonymous(local));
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
        peers.owners.entry(remote).or_default().extend(
            owner_fds
                .into_iter()
                .map(|(pid, fds)| fixture_peer(remote, local, pid, pid, fds)),
        );
    }
    peers
}

/// Native topology has no subprocess dependency or terminal-width/output limit.
/// A single deadline covers the dump, owner census, and final topology recheck.
fn read_peer_table(target: &TargetSockets, deadline: Instant) -> Option<PeerTable> {
    read_peer_table_for_targets(&[target], deadline)
}

/// The planning batch queries the union of its endpoints. All targets must be
/// in the diagnostic socket's namespace; an unavailable or foreign target
/// cannot borrow another target's topology.
fn read_peer_table_for_targets(targets: &[&TargetSockets], deadline: Instant) -> Option<PeerTable> {
    if targets.is_empty() {
        return None;
    }
    let namespace = File::open("/proc/thread-self/ns/net").ok()?;
    if targets
        .iter()
        .any(|target| !namespace_matches(&namespace, &directory_path(&target.directory, "ns/net")))
    {
        return None;
    }
    let topology = collect_unix_diag(deadline, MAX_DIAGNOSTIC_SOCKETS).ok()?;
    let wanted: BTreeSet<_> = targets
        .iter()
        .flat_map(|target| target.sockets.keys().copied())
        .collect();
    let links = native_peer_links(&topology, &wanted);
    let peer_inodes: BTreeSet<_> = links
        .values()
        .filter_map(|link| match link {
            PeerLink::Anonymous(inode) => Some(*inode),
            _ => None,
        })
        .collect();
    let mut table = PeerTable {
        links,
        namespace: Some(namespace),
        ..Default::default()
    };
    if !peer_inodes.is_empty() {
        // Only a single-target observation can reuse its own initial snapshot.
        // A batch must also inspect every registered target as a possible peer
        // owner: it may have received another target's endpoint since capture.
        let sole_target = targets.first().copied().filter(|_| targets.len() == 1);
        collect_visible_peer_owners(sole_target, &peer_inodes, &mut table, deadline)?;
        // Descriptor ownership checks do not detect a reconnect using the
        // same inode. The second complete dump must preserve every used link.
        let after = collect_unix_diag(deadline, MAX_DIAGNOSTIC_SOCKETS).ok()?;
        if native_peer_links(&after, &wanted) != table.links {
            return None;
        }
    }
    if Instant::now() >= deadline
        || !table.namespace.as_ref().is_some_and(|namespace| {
            namespace_matches(namespace, Path::new("/proc/thread-self/ns/net"))
                && targets.iter().all(|target| {
                    namespace_matches(namespace, &directory_path(&target.directory, "ns/net"))
                })
        })
    {
        return None;
    }
    Some(table)
}

fn native_peer_links(topology: &UnixSocketTable, wanted: &BTreeSet<u64>) -> HashMap<u64, PeerLink> {
    wanted
        .iter()
        .filter_map(|&inode| {
            let socket = topology.get(&inode)?;
            let link = match anonymous_peer(topology, inode) {
                Ok(Some(peer)) => PeerLink::Anonymous(peer),
                Ok(None) if socket.named => PeerLink::Named,
                Ok(None) => PeerLink::Disconnected,
                Err(_) => PeerLink::Conflicting,
            };
            Some((inode, link))
        })
        .collect()
}

/// Find visible holders using descriptor links only, including private worker
/// tables. As with `ss -p`, procfs can hide unrelated processes from this user;
/// this is an observable-owner census, not proof against invisible cross-UID
/// copies. Missing owners and any incomplete *observed* holder remain unknown.
/// Matching holders receive the same bounded, stable all-task snapshot as the
/// target before their ownership can be used for either refusal or clearance.
/// The coarse walk has one entry limit; each detailed snapshot has its own
/// descriptor limit. All phases share the original end-to-end deadline.
fn collect_visible_peer_owners(
    target: Option<&TargetSockets>,
    wanted: &BTreeSet<u64>,
    table: &mut PeerTable,
    deadline: Instant,
) -> Option<()> {
    let mut remaining = MAX_PEER_CENSUS_ENTRIES;
    let targets: HashMap<_, _> = table
        .links
        .iter()
        .filter_map(|(&target, link)| match link {
            PeerLink::Anonymous(peer) => Some((*peer, target)),
            _ => None,
        })
        .collect();
    let entries = std::fs::read_dir("/proc").ok()?;
    for entry in entries {
        census_visit(deadline, &mut remaining)?;
        let entry = entry.ok()?;
        let name = entry.file_name();
        let Some(pid) = name.to_str().and_then(|name| name.parse::<u32>().ok()) else {
            continue;
        };
        if pid == 0 || pid > i32::MAX as u32 {
            continue;
        }
        if let Some(target) = target.filter(|target| pid == target.pid) {
            index_native_owner(target, &targets, table);
            continue;
        }
        let path = entry.path();
        let hinted = visible_peer_hints(&path, wanted, deadline, &mut remaining)?;
        if hinted.is_empty() {
            continue;
        }
        let snapshot = TargetSockets::collect(&path, pid, deadline);
        if let Some(snapshot) = snapshot {
            for inode in &hinted {
                if !snapshot.sockets.contains_key(inode) {
                    mark_incomplete_owner(table, *inode);
                }
            }
            index_native_owner(&snapshot, &targets, table);
        } else {
            for inode in hinted {
                mark_incomplete_owner(table, inode);
            }
        }
    }
    census_visit(deadline, &mut remaining)
}

fn census_visit(deadline: Instant, remaining: &mut usize) -> Option<()> {
    if Instant::now() >= deadline {
        return None;
    }
    *remaining = remaining.checked_sub(1)?;
    Some(())
}

/// Procfs explicitly hides some process evidence, and entries can disappear
/// during exit. Operational failures (including descriptor exhaustion), invalid
/// entries and directory-iteration errors must invalidate the whole census.
fn hidden_or_gone(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::NotFound
    )
}

fn visible_peer_hints(
    path: &Path,
    wanted: &BTreeSet<u64>,
    deadline: Instant,
    remaining: &mut usize,
) -> Option<BTreeSet<u64>> {
    use rustix::fs::{open, readlinkat_raw, Mode, OFlags, RawDir};
    use std::ffi::OsStr;
    use std::mem::MaybeUninit;
    use std::os::unix::ffi::OsStrExt;

    let mut hints = BTreeSet::new();
    // A socket link has at most 29 bytes ("socket:[" + 20 digits + "]").
    // Longer filesystem paths cannot be sockets. Never follow a link to decide.
    let mut link = [0u8; 32];
    let mut entries = [MaybeUninit::uninit(); 8192];
    let tasks = match std::fs::read_dir(path.join("task")) {
        Ok(tasks) => tasks,
        Err(error) if hidden_or_gone(&error) => return Some(hints),
        Err(_) => return None,
    };
    for task in tasks {
        census_visit(deadline, remaining)?;
        let task = task.ok()?;
        let fd_dir = match open(
            task.path().join("fd"),
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => fd,
            Err(error) if hidden_or_gone(&error.into()) => continue,
            Err(_) => return None,
        };
        // Resolve each numeric link relative to the directory being enumerated.
        // This avoids resolving the entire procfs path and allocating a path
        // and link buffer for every FD on every visible thread on the host.
        let mut descriptors = RawDir::new(&fd_dir, &mut entries);
        while let Some(descriptor) = descriptors.next() {
            let descriptor = descriptor.ok()?;
            let name = descriptor.file_name();
            if matches!(name.to_bytes(), b"." | b"..") {
                continue;
            }
            census_visit(deadline, remaining)?;
            let len = match readlinkat_raw(&fd_dir, name, &mut link[..]) {
                Ok(len) => len,
                Err(error) if hidden_or_gone(&error.into()) => continue,
                Err(_) => return None,
            };
            if len < link.len() {
                let path = Path::new(OsStr::from_bytes(&link[..len]));
                if let Some(inode) = socket_link_inode(path).filter(|inode| wanted.contains(inode))
                {
                    hints.insert(inode);
                }
            }
        }
    }
    Some(hints)
}

fn mark_incomplete_owner(table: &mut PeerTable, server_inode: u64) {
    for (&inode, link) in &table.links {
        if *link == PeerLink::Anonymous(server_inode) {
            table.incomplete_owners.insert(inode);
        }
    }
}

fn index_native_owner(owner: &TargetSockets, targets: &HashMap<u64, u64>, table: &mut PeerTable) {
    for (&server_inode, descriptors) in &owner.sockets {
        let Some(&target_inode) = targets.get(&server_inode) else {
            continue;
        };
        let mut tasks = BTreeMap::<u32, (ProcIdentity, Vec<u32>)>::new();
        for descriptor in descriptors {
            tasks
                .entry(descriptor.tid)
                .or_insert_with(|| (descriptor.task_identity, Vec::new()))
                .1
                .push(descriptor.fd);
        }
        table
            .owners
            .entry(target_inode)
            .or_default()
            .extend(tasks.into_iter().map(|(tid, (task_identity, fds))| Peer {
                target_inode,
                server_inode,
                pid: owner.pid,
                tid,
                identity: (owner.identity, task_identity),
                fds,
            }));
    }
}

/// A small, lazy observation shared only by one planning scan. These are
/// predictions from one synchronous census, never execution authority. Passing
/// another copy of a peer endpoint does not change existing descriptors, so
/// live action admission must continue to use a fresh `FusePeerLookup`.
///
/// Repeated zombie-parent predictions may reuse an observation only while its
/// original interval is still open, with target and known-owner revalidation.
/// A request outside that window of targets, or after its deadline, obtains a
/// wholly new census after dropping the previous handles. No snapshot's lifetime
/// is extended. Contention and incomplete individual evidence use the ordinary
/// fresh path; an unproductive batch disables batching for the rest of the scan.
#[derive(Default)]
pub(crate) struct FusePeerScan {
    pids: Vec<u32>,
    state: Mutex<ScanPeerState>,
    policy: Arc<PeerPolicy>,
}

#[derive(Default)]
struct ScanPeerState {
    batch: Option<ScanPeerBatch>,
    disabled: bool,
}

impl FusePeerScan {
    pub(crate) fn new(pids: impl IntoIterator<Item = u32>) -> Self {
        let mut registered = Vec::new();
        let mut seen = HashSet::new();
        for pid in pids {
            if pid <= 1 || pid > i32::MAX as u32 || !seen.insert(pid) {
                continue;
            }
            registered.push(pid);
            if registered.len() == MAX_SCAN_REGISTRATIONS {
                break;
            }
        }
        Self {
            pids: registered,
            state: Mutex::default(),
            policy: Arc::default(),
        }
    }

    /// Outer `None` means unavailable: perform a fresh lookup. Only
    /// `Some(None)` is a complete, currently revalidated planning prediction.
    pub(crate) fn try_refusal(&self, pid: u32, comm: &str) -> Option<Option<String>> {
        self.try_refusal_with(
            pid,
            comm,
            DESCRIPTOR_BUDGET,
            read_peer_table_for_targets,
            |owner| self.policy.protection(owner),
        )
    }

    fn try_refusal_with(
        &self,
        pid: u32,
        comm: &str,
        budget: Duration,
        read: impl FnOnce(&[&TargetSockets], Instant) -> Option<PeerTable>,
        mut server_protection: impl FnMut(u32) -> Result<Option<PeerProtection>, &'static str>,
    ) -> Option<Option<String>> {
        if !self.policy.requires_inspection() || !self.pids.contains(&pid) {
            return None;
        }
        // Planning must never wait for another prediction or recover poisoned
        // evidence. The caller can always perform its independent fresh check.
        let mut state = self.state.try_lock().ok()?;
        if state.disabled {
            return None;
        }
        let refresh = state
            .batch
            .as_ref()
            .is_none_or(|batch| Instant::now() >= batch.deadline || !batch.selected.contains(&pid));
        if refresh {
            if state
                .batch
                .as_ref()
                .is_some_and(|batch| !batch.yielded_prediction)
            {
                // A sealed result that could not survive consumption is not
                // progress either. Avoid repeating that cost in later windows.
                state.batch = None;
                state.disabled = true;
                return None;
            }
            // Release every old proc and namespace handle before opening the
            // next window, keeping resource bounds independent of scan length.
            state.batch = None;
            let targets = select_scan_targets(&self.pids, pid);
            let batch = ScanPeerBatch::collect(
                &targets,
                Instant::now() + budget,
                read,
                &mut server_protection,
                &self.policy,
            );
            if !batch.has_usable_predictions() {
                // Unsupported or repeatedly incomplete/over-budget native
                // evidence must not add another batch attempt to every PID.
                state.disabled = true;
                return None;
            }
            state.batch = Some(batch);
        }
        let batch = state.batch.as_mut()?;
        let entry = batch.entries.get(&pid)?;
        if entry.comm != comm {
            return None;
        }
        let prediction = entry.prediction.as_ref()?;
        let result = if let Some(reason) = prediction {
            entry
                .unchanged(batch.deadline)
                .then(|| Some(reason.clone()))
        } else {
            // Recheck every captured peer's identity, descriptor and current
            // protection before returning a negative prediction. This cannot
            // discover newly duplicated owners; execution always obtains a
            // fresh complete census independently of planning.
            scan_entry_refusal(
                entry,
                batch.table.as_ref(),
                &mut server_protection,
                batch.deadline,
                &self.policy,
            )
        };
        batch.yielded_prediction |= result.is_some();
        result
    }
}

/// Keep the actual requesting candidate first, even when many earlier scan
/// rows never needed a disruptive-action prediction. Only PID metadata is
/// registered eagerly; handles are opened for this bounded window.
fn select_scan_targets(pids: &[u32], first: u32) -> Vec<u32> {
    let Some(start) = pids.iter().position(|&pid| pid == first) else {
        return Vec::new();
    };
    pids[start..]
        .iter()
        .chain(pids[..start].iter())
        .take(MAX_SCAN_TARGETS)
        .copied()
        .collect()
}

fn reserve_scan_descriptors(target: &TargetSockets, remaining: &mut usize) -> bool {
    let Some(count) = target
        .sockets
        .values()
        .try_fold(0usize, |total, descriptors| {
            total.checked_add(descriptors.len())
        })
    else {
        return false;
    };
    let Some(left) = remaining.checked_sub(count) else {
        return false;
    };
    *remaining = left;
    true
}

struct ScanPeerEntry {
    target: TargetSockets,
    namespace: File,
    comm: String,
    needs_peers: bool,
    prediction: Option<Option<String>>,
}

impl ScanPeerEntry {
    fn unchanged(&self, deadline: Instant) -> bool {
        let namespace_path = directory_path(&self.target.directory, "ns/net");
        Instant::now() < deadline
            && namespace_matches(&self.namespace, &namespace_path)
            && self.target.unchanged(deadline)
            && namespace_matches(&self.namespace, &namespace_path)
    }
}

struct ScanPeerBatch {
    /// Include failed captures so an unavailable member does not rebuild the
    /// same window on each query. It uses the fresh individual path instead.
    selected: Vec<u32>,
    yielded_prediction: bool,
    entries: BTreeMap<u32, ScanPeerEntry>,
    table: Option<PeerTable>,
    deadline: Instant,
}

impl ScanPeerBatch {
    fn has_usable_predictions(&self) -> bool {
        if Instant::now() >= self.deadline {
            return false;
        }
        let needs_peers = self.entries.values().any(|entry| entry.needs_peers);
        if needs_peers && self.table.is_none() {
            return false;
        }
        // Unrelated pipe/TCP-only successes must not hide a failed native
        // batch and trigger the same expensive failure in every later window.
        self.entries
            .values()
            .any(|entry| entry.prediction.is_some() && (!needs_peers || entry.needs_peers))
    }

    fn collect(
        pids: &[u32],
        deadline: Instant,
        read: impl FnOnce(&[&TargetSockets], Instant) -> Option<PeerTable>,
        mut server_protection: impl FnMut(u32) -> Result<Option<PeerProtection>, &'static str>,
        policy: &PeerPolicy,
    ) -> Self {
        let mut entries = BTreeMap::new();
        let mut remaining_descriptors = MAX_DESCRIPTOR_ENTRIES;
        for &pid in pids {
            if Instant::now() >= deadline {
                break;
            }
            let Some(target) =
                TargetSockets::collect(Path::new(&format!("/proc/{pid}")), pid, deadline)
            else {
                continue;
            };
            let Ok(namespace) = File::open(directory_path(&target.directory, "ns/net")) else {
                continue;
            };
            let Some(comm) = read_bounded(&directory_path(&target.directory, "comm"), 4096)
                .ok()
                .and_then(|bytes| String::from_utf8(bytes).ok())
                .map(|comm| comm.trim_end().to_owned())
                .filter(|comm| !comm.is_empty())
            else {
                continue;
            };
            let sockets: BTreeSet<_> = target.sockets.keys().copied().collect();
            let needs_peers = !sockets.is_empty()
                && confirm_non_transport_sockets(&target, &sockets, deadline).is_err();
            if needs_peers && !namespace_matches(&namespace, Path::new("/proc/thread-self/ns/net"))
            {
                // One foreign namespace must not invalidate the covered peers
                // of every other candidate. This target uses the fresh path.
                continue;
            }
            if !reserve_scan_descriptors(&target, &mut remaining_descriptors) {
                continue;
            }
            entries.insert(
                pid,
                ScanPeerEntry {
                    target,
                    namespace,
                    comm,
                    needs_peers,
                    prediction: None,
                },
            );
        }
        let table = {
            let targets: Vec<_> = entries
                .values()
                .filter(|entry| entry.needs_peers)
                .map(|entry| &entry.target)
                .collect();
            if targets.is_empty() {
                None
            } else {
                read(&targets, deadline)
            }
        };
        // Seal the requester first, in the same order used during capture.
        // Retained target handles and descriptors have separate aggregate bounds;
        // candidates beyond either bound retain the existing fresh behavior.
        for pid in pids {
            if let Some(entry) = entries.get_mut(pid) {
                entry.prediction = scan_entry_refusal(
                    entry,
                    table.as_ref(),
                    &mut server_protection,
                    deadline,
                    policy,
                );
            }
        }
        Self {
            selected: pids.to_vec(),
            yielded_prediction: false,
            entries,
            table,
            deadline,
        }
    }
}

fn scan_entry_refusal(
    entry: &ScanPeerEntry,
    table: Option<&PeerTable>,
    mut server_protection: impl FnMut(u32) -> Result<Option<PeerProtection>, &'static str>,
    deadline: Instant,
    policy: &PeerPolicy,
) -> Option<Option<String>> {
    if Instant::now() >= deadline {
        return None;
    }
    let target = &entry.target;
    let namespace_path = directory_path(&target.directory, "ns/net");
    if !namespace_matches(&entry.namespace, &namespace_path) {
        return None;
    }
    let mut refusal = None;
    if entry.needs_peers {
        match inspect_current_peers(
            target,
            table,
            &namespace_path,
            &mut server_protection,
            deadline,
        ) {
            Ok(unresolved) => {
                if !unresolved.is_empty()
                    && confirm_non_transport_sockets(target, &unresolved, deadline).is_err()
                {
                    return None;
                }
            }
            Err(reason)
                if reason.starts_with("builtin.fuse_transport:")
                    || reason.starts_with("builtin.peer_transport:")
                    || reason.starts_with("guardrails.peer_transport:") =>
            {
                refusal = Some(reason);
            }
            // Incomplete topology, a missing owner, a raced descriptor or an
            // unavailable classification must trigger fresh individual work.
            Err(_) => return None,
        }
    }
    let refusal = refusal.or_else(|| policy.unresolved_transport(target.pid, &entry.comm));
    entry.unchanged(deadline).then_some(refusal)
}

/// Reuse protective hints across a planning pass. Clearance always uses current
/// protocol evidence or a fresh peer-and-owner census: descriptors can be passed
/// to another owner while the original holder and target both remain unchanged.
#[derive(Default)]
pub(crate) struct FusePeerLookup {
    table: OnceLock<Option<PeerTable>>,
    policy: Arc<PeerPolicy>,
}

impl FusePeerLookup {
    pub(crate) fn from_guardrails<'a>(
        policies: impl IntoIterator<Item = &'a crate::config::policy::Guardrails>,
    ) -> Result<Self, super::protected::ProtectedFilterError> {
        Ok(Self {
            table: OnceLock::new(),
            policy: Arc::new(PeerPolicy::from_guardrails(policies)?),
        })
    }

    pub(crate) fn requires_inspection(&self) -> bool {
        self.policy.requires_inspection()
    }

    pub(crate) fn uses_builtin_protection(&self) -> bool {
        self.policy.builtin
    }

    /// An execution cannot inherit a planning census, even when the immutable
    /// policy rules are shared. A fresh lookup owns its own empty evidence cache.
    pub(crate) fn fresh(&self) -> Self {
        Self {
            table: OnceLock::new(),
            policy: Arc::clone(&self.policy),
        }
    }

    pub(crate) fn planning_scan(&self, pids: impl IntoIterator<Item = u32>) -> FusePeerScan {
        let mut scan = FusePeerScan::new(pids);
        scan.policy = Arc::clone(&self.policy);
        scan
    }

    pub(crate) fn refusal(&self, pid: u32, comm: &str) -> Option<String> {
        self.refusal_with_reader(pid, comm, read_peer_table, |owner| {
            self.policy.protection(owner)
        })
    }

    #[cfg(test)]
    fn refusal_with(
        &self,
        pid: u32,
        comm: &str,
        read: impl FnOnce() -> Option<PeerTable>,
        server_protection: impl FnMut(u32) -> Result<Option<PeerProtection>, &'static str>,
    ) -> Option<String> {
        self.refusal_with_reader(pid, comm, |_, _| read(), server_protection)
    }

    fn refusal_with_reader(
        &self,
        pid: u32,
        comm: &str,
        read: impl FnOnce(&TargetSockets, Instant) -> Option<PeerTable>,
        mut server_protection: impl FnMut(u32) -> Result<Option<PeerProtection>, &'static str>,
    ) -> Option<String> {
        if !self.policy.requires_inspection() {
            return None;
        }
        let deadline = Instant::now() + DESCRIPTOR_BUDGET;
        let Some(target) =
            TargetSockets::collect(Path::new(&format!("/proc/{pid}")), pid, deadline)
        else {
            return Some(self.policy.unresolved_transport(pid, comm).unwrap_or_else(|| {
                "Unix socket descriptor evidence unavailable, changed, or over budget; refusing without complete infrastructure evidence".to_string()
            }));
        };
        // A process without sockets needs no external peer query. Never refresh
        // this call's deadline during protocol, topology or owner inspection.
        if target.sockets.is_empty() {
            return self.policy.unresolved_transport(pid, comm);
        }
        let namespace_path = directory_path(&target.directory, "ns/net");
        let namespace = File::open(&namespace_path).ok();
        let sockets: BTreeSet<_> = target.sockets.keys().copied().collect();
        if confirm_non_transport_sockets(&target, &sockets, deadline).is_err() {
            // A cached ordinary, named, or disconnected endpoint cannot clear
            // this observation. Its inode may be reused, or its endpoint passed
            // to a protected owner absent from the earlier census.
            if let Some(table) = self.table.get().and_then(Option::as_ref).filter(|table| {
                table
                    .namespace
                    .as_ref()
                    .is_some_and(|observed| namespace_matches(observed, &namespace_path))
            }) {
                // A cached positive or unresolved dependency may still refuse
                // this action. A cached negative is never permission to act.
                if let Err(reason) = inspect_current_peers(
                    &target,
                    Some(table),
                    &namespace_path,
                    &mut server_protection,
                    deadline,
                ) {
                    return Some(reason);
                }
            }
            if Instant::now() >= deadline {
                return Some(incomplete_peer_refusal(
                    "socket peer inspection exceeded its time budget",
                ));
            }
            let fresh = read(&target, deadline);
            // Inspect the owned fresh result before publishing a cache hint.
            // A concurrent initializer must never substitute an older census.
            let observed = inspect_current_peers(
                &target,
                fresh.as_ref(),
                &namespace_path,
                &mut server_protection,
                deadline,
            );
            let _ = self.table.set(fresh);
            let unresolved = match observed {
                Ok(unresolved) => unresolved,
                Err(reason) => return Some(reason),
            };
            if !unresolved.is_empty() {
                if let Err(reason) = confirm_non_transport_sockets(&target, &unresolved, deadline) {
                    return Some(
                        self.policy
                            .unresolved_transport(pid, comm)
                            .unwrap_or_else(|| incomplete_peer_refusal(reason)),
                    );
                }
            }
        }
        if !namespace
            .as_ref()
            .is_some_and(|observed| namespace_matches(observed, &namespace_path))
            || !target.unchanged(deadline)
        {
            return Some(incomplete_peer_refusal(
                "socket descriptors, process identity, namespace, or inspection budget changed",
            ));
        }
        self.policy.unresolved_transport(pid, comm)
    }
}

/// Cached refusals may be retained, but only a census obtained during this call
/// may use the successful result to establish negative peer facts.
fn inspect_current_peers(
    target: &TargetSockets,
    table: Option<&PeerTable>,
    namespace_path: &Path,
    mut server_protection: impl FnMut(u32) -> Result<Option<PeerProtection>, &'static str>,
    deadline: Instant,
) -> Result<BTreeSet<u64>, String> {
    let mut unresolved: BTreeSet<_> = target.sockets.keys().copied().collect();
    let Some(table) = table.filter(|table| {
        table
            .namespace
            .as_ref()
            .is_some_and(|observed| namespace_matches(observed, namespace_path))
    }) else {
        return Ok(unresolved);
    };
    let mut peers = Vec::new();
    let mut incomplete_owners = false;
    for &inode in target.sockets.keys() {
        if Instant::now() >= deadline {
            return Err(incomplete_peer_refusal(
                "socket peer inspection exceeded its time budget",
            ));
        }
        match table.links.get(&inode) {
            Some(PeerLink::Named | PeerLink::Disconnected) => {
                unresolved.remove(&inode);
            }
            Some(PeerLink::Anonymous(peer_inode)) => {
                let owners = table.owners.get(&inode).filter(|owners| !owners.is_empty());
                let Some(owners) = owners else {
                    return Err(incomplete_peer_refusal(
                        "anonymous Unix socket peer ownership is unavailable",
                    ));
                };
                if owners
                    .iter()
                    .any(|owner| owner.server_inode != *peer_inode || owner.target_inode != inode)
                {
                    return Err(incomplete_peer_refusal(
                        "anonymous Unix socket peer topology changed",
                    ));
                }
                // A process can own many of this target's anonymous endpoints.
                // Keep every task/endpoint binding, then classify that process
                // once across all endpoints: its FUSE check already inspects
                // every thread's complete descriptor table.
                peers.extend(owners);
                incomplete_owners |= table.incomplete_owners.contains(&inode);
                unresolved.remove(&inode);
            }
            Some(PeerLink::Conflicting) => {
                return Err(incomplete_peer_refusal(
                    "Unix socket peer topology is inconsistent",
                ))
            }
            None => {}
        }
    }
    if let Some(reason) = check_indexed_peers(
        peers.into_iter(),
        || Instant::now() >= deadline,
        |tasks| confirm_peer_tasks(target, tasks, &mut server_protection, deadline),
    ) {
        return Err(reason);
    }
    if incomplete_owners {
        return Err(incomplete_peer_refusal(
            "anonymous Unix socket peer ownership is unavailable",
        ));
    }
    Ok(unresolved)
}

fn incomplete_peer_refusal(reason: &str) -> String {
    format!(
        "Unix socket infrastructure evidence incomplete: {reason}; review the transport before taking action"
    )
}

/// An absent ss row is not proof that a socket is TCP: a descriptor can survive
/// setns or arrive over SCM_RIGHTS from a different network namespace. Release
/// only inodes positively identified as non-transports in this process's pinned
/// namespace. An unnamed client of a named service remains unknown without peer
/// topology; a named local endpoint, datagram, listener or known IP socket does not.
fn confirm_non_transport_sockets(
    target: &TargetSockets,
    inodes: &BTreeSet<u64>,
    deadline: Instant,
) -> Result<(), &'static str> {
    let mut remaining = inodes.clone();
    if Instant::now() >= deadline {
        return Err("socket peer inspection exceeded its time budget");
    }
    let unix = read_bounded(
        &directory_path(&target.directory, "net/unix"),
        MAX_NETWORK_TABLE_BYTES,
    );
    if let Ok(unix) = unix {
        if let Some(sockets) = unix_socket_kinds(&unix) {
            for inode in inodes {
                match sockets.get(inode) {
                    Some(true) => {
                        return Err(
                            "anonymous connected Unix socket has no verifiable peer ownership",
                        )
                    }
                    Some(false) => {
                        remaining.remove(inode);
                    }
                    None => {}
                }
            }
        }
    }
    for table in [
        "tcp", "tcp6", "udp", "udp6", "udplite", "udplite6", "raw", "raw6", "netlink", "packet",
    ] {
        if remaining.is_empty() {
            break;
        }
        if Instant::now() >= deadline {
            return Err("socket peer inspection exceeded its time budget");
        }
        let bytes = read_bounded(
            &directory_path(&target.directory, &format!("net/{table}")),
            MAX_NETWORK_TABLE_BYTES,
        );
        if let Ok(bytes) = bytes {
            if let Some(observed) = std::str::from_utf8(&bytes)
                .ok()
                .and_then(|content| super::network::protocol_socket_inodes(content, table).ok())
            {
                remaining.retain(|inode| !observed.contains(inode));
            }
        }
    }
    if Instant::now() >= deadline {
        Err("socket peer inspection exceeded its time budget")
    } else if remaining.is_empty() {
        Ok(())
    } else {
        Err("socket protocol or originating network namespace is unavailable")
    }
}

fn unix_socket_kinds(bytes: &[u8]) -> Option<HashMap<u64, bool>> {
    let mut rows = std::str::from_utf8(bytes).ok()?.lines();
    if rows.next()?.split_ascii_whitespace().collect::<Vec<_>>()
        != [
            "Num", "RefCount", "Protocol", "Flags", "Type", "St", "Inode", "Path",
        ]
    {
        return None;
    }
    let mut sockets = HashMap::new();
    for row in rows {
        let fields: Vec<_> = row.split_ascii_whitespace().collect();
        if fields.len() < 7 {
            return None;
        }
        u64::from_str_radix(fields[0].strip_suffix(':')?, 16).ok()?;
        u32::from_str_radix(fields[1], 16).ok()?;
        u32::from_str_radix(fields[2], 16).ok()?;
        let flags = u32::from_str_radix(fields[3], 16).ok()?;
        let kind = u32::from_str_radix(fields[4], 16).ok()?;
        let state = u32::from_str_radix(fields[5], 16).ok()?;
        if !matches!(kind, 1 | 2 | 5) || !(1..=4).contains(&state) {
            return None;
        }
        let inode = fields[6].parse::<u64>().ok()?;
        if inode == 0 {
            // A pending accept or detached endpoint has no descriptor owner.
            if matches!(state, 2 | 4) {
                continue;
            }
            return None;
        }
        // An unbound stream can connect without changing its descriptor or
        // inode. Only a named endpoint or an actual listener is a safe negative.
        let anonymous = matches!(kind, 1 | 5) && flags & 0x10000 == 0 && fields.len() == 7;
        if sockets.insert(inode, anonymous).is_some() {
            return None;
        }
    }
    Some(sockets)
}

/// A budget may expire inside the last owner's descriptor or protection check.
/// An unfinished check of an indexed anonymous peer is insufficient to release
/// the helper. A socket without a matching external owner never enters this loop.
fn check_indexed_peers<'a>(
    owners: impl Iterator<Item = &'a Peer>,
    expired: impl Fn() -> bool,
    mut confirm: impl FnMut(&[&Peer]) -> Result<Option<String>, &'static str>,
) -> Option<String> {
    let timeout = || {
        "anonymous Unix socket peer inspection exceeded its time budget; review the transport before taking action"
            .to_owned()
    };
    let mut processes = BTreeMap::<u32, Vec<&Peer>>::new();
    for owner in owners {
        if expired() {
            return Some(timeout());
        }
        processes.entry(owner.pid).or_default().push(owner);
    }
    let mut incomplete = None;
    for (pid, tasks) in processes {
        if !expired() {
            match confirm(&tasks) {
                Ok(Some(reason)) => return Some(reason),
                Ok(None) => {}
                Err(reason) => {
                    incomplete.get_or_insert_with(|| {
                        incomplete_peer_refusal(&format!("peer PID {pid}: {reason}"))
                    });
                }
            }
        }
        if expired() {
            return Some(timeout());
        }
    }
    incomplete
}

/// Bind every task and endpoint belonging to one process around a single
/// protection observation. Sharing a PID never implies sharing a descriptor
/// table: private worker tables and every observed endpoint remain mandatory
/// for clearance. A protective refusal needs one copy bound in both phases.
/// No classification result survives this invocation.
fn confirm_peer_tasks(
    target: &TargetSockets,
    peers: &[&Peer],
    server_protection: impl FnOnce(u32) -> Result<Option<PeerProtection>, &'static str>,
    deadline: Instant,
) -> Result<Option<String>, &'static str> {
    let owner = peers.first().ok_or("peer owner group is empty")?;
    let pid = owner.pid;
    let path = PathBuf::from(format!("/proc/{pid}"));
    let directory = open_directory(&path).map_err(|_| "peer process is unavailable")?;
    let before =
        proc_identity(&directory, &path, pid).ok_or("peer process identity is unavailable")?;
    let mut tasks = BTreeMap::<u32, Vec<(usize, &Peer)>>::new();
    let mut target_inodes = BTreeSet::new();
    for (index, &peer) in peers.iter().enumerate() {
        if Instant::now() >= deadline {
            return Err("peer binding inspection exceeded its time budget");
        }
        if peer.pid != pid {
            return Err("peer owner group contains different processes");
        }
        tasks.entry(peer.tid).or_default().push((index, peer));
        target_inodes.insert(peer.target_inode);
    }

    let inspect = |after_protection| -> Result<_, &'static str> {
        let changed = if after_protection {
            "peer or transport endpoint changed during protection inspection"
        } else {
            "peer or transport endpoint changed after the ownership census"
        };
        let identity_changed = if after_protection {
            changed
        } else {
            "peer process or task identity changed after the ownership census"
        };
        if Instant::now() >= deadline {
            return Err("peer endpoint inspection exceeded its time budget");
        }
        if proc_identity(&directory, &path, pid) != Some(before) {
            return Err("peer process identity changed or became unavailable");
        }
        let mut transports = BTreeMap::new();
        for &inode in &target_inodes {
            transports.insert(inode, target.contains(inode, deadline));
        }
        let mut live = BTreeSet::new();
        let mut incomplete = None;
        for (&tid, endpoints) in &tasks {
            if Instant::now() >= deadline {
                return Err("peer binding inspection exceeded its time budget");
            }
            let task_path = directory_path(&directory, &format!("task/{tid}"));
            let Ok(task) = open_directory(&task_path) else {
                incomplete.get_or_insert(changed);
                continue;
            };
            let Some(identity) = proc_identity(&task, &task_path, tid) else {
                incomplete.get_or_insert(identity_changed);
                continue;
            };
            let mut bound = Vec::new();
            for &(index, peer) in endpoints {
                if peer.identity != (before, identity) {
                    incomplete.get_or_insert(identity_changed);
                } else if transports.get(&peer.target_inode) != Some(&Some(true))
                    || peer.holds_endpoint(deadline) != Some(true)
                {
                    incomplete.get_or_insert(changed);
                } else {
                    bound.push(index);
                }
            }
            if proc_identity(&task, &task_path, tid) != Some(identity) {
                incomplete.get_or_insert(identity_changed);
            } else {
                live.extend(bound);
            }
            // Reopen and compare the recorded task identity in each phase,
            // retaining only this task and the process. There is no need to
            // repeat a process-wide classification to bound open handles.
        }
        let mut changed_transports = BTreeSet::new();
        for &inode in &target_inodes {
            if target.contains(inode, deadline) != Some(true) {
                incomplete.get_or_insert(changed);
                changed_transports.insert(inode);
            }
        }
        live.retain(|&index| !changed_transports.contains(&peers[index].target_inode));
        if proc_identity(&directory, &path, pid) != Some(before) {
            return Err("peer process identity changed or became unavailable");
        }
        if Instant::now() >= deadline {
            return Err("peer endpoint inspection exceeded its time budget");
        }
        Ok((live, incomplete))
    };

    let (before_live, before_incomplete) = inspect(false)?;
    if before_live.is_empty() {
        return Err(before_incomplete.unwrap_or("peer ownership is unavailable"));
    }
    let protection = if pid == target.pid {
        // Local socket pairs have no external owner to inherit. Their exact
        // task/endpoint manifest must still survive both observations.
        None
    } else {
        server_protection(pid)?
    };
    let (after_live, after_incomplete) = inspect(true)?;
    if !before_live.is_disjoint(&after_live) {
        if let Some(protection) = protection {
            // A single still-bound copy establishes this protective dependency.
            return Ok(Some(protection.refusal(pid)));
        }
    }
    // Clearance requires every task to retain its identity and endpoint.
    match before_incomplete.or(after_incomplete) {
        Some(reason) => Err(reason),
        None if before_live.len() == peers.len() && after_live.len() == peers.len() => Ok(None),
        None => Err("peer ownership is unavailable"),
    }
}

#[cfg(test)]
fn confirm_peer(
    target: &TargetSockets,
    peer: &Peer,
    server_protection: impl FnOnce(u32) -> Result<Option<PeerProtection>, &'static str>,
    deadline: Instant,
) -> Result<Option<String>, &'static str> {
    confirm_peer_tasks(target, &[peer], server_protection, deadline)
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
    fn native_owner_index_keeps_private_task_descriptors_and_census_identity() {
        use std::os::unix::fs::symlink;

        let process = fixture_process();
        let worker = fixture_task(&process, 43, 101);
        symlink("socket:[900]", worker.join("fd/8")).unwrap();
        symlink("socket:[900]", worker.join("fd/9")).unwrap();
        let observed = fixture_sockets(&process);
        let mut table = PeerTable {
            links: HashMap::from([(100, PeerLink::Anonymous(900))]),
            ..Default::default()
        };
        index_native_owner(&observed, &HashMap::from([(900, 100)]), &mut table);
        let owners = &table.owners[&100];
        assert_eq!(owners.len(), 1);
        assert_eq!(owners[0].pid, 42);
        assert_eq!(owners[0].tid, 43);
        assert_eq!(owners[0].fds, vec![8, 9]);
        assert_eq!(owners[0].identity.0, observed.identity);
        assert_eq!(
            owners[0].identity.1,
            observed.sockets[&900][0].task_identity
        );
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut budget = 100;
        assert_eq!(
            visible_peer_hints(&process, &BTreeSet::from([900]), deadline, &mut budget),
            Some(BTreeSet::from([900]))
        );
        assert!(visible_peer_hints(&process, &BTreeSet::from([900]), deadline, &mut 0,).is_none());
        assert!(
            visible_peer_hints(&process, &BTreeSet::from([900]), Instant::now(), &mut 100,)
                .is_none()
        );
        mark_incomplete_owner(&mut table, 900);
        assert!(table.incomplete_owners.contains(&100));
        assert!(!table.incomplete_owners.contains(&900));
    }

    #[test]
    fn coarse_census_reads_complete_socket_links_and_accounts_for_every_fd() {
        use std::os::unix::fs::symlink;

        let process = tempfile::tempdir().unwrap();
        let table = process.path().join("task/42/fd");
        std::fs::create_dir_all(&table).unwrap();
        symlink(format!("socket:[{}]", u64::MAX), table.join("7")).unwrap();
        symlink(format!("socket:[41]{}", "x".repeat(256)), table.join("8")).unwrap();
        let wanted = BTreeSet::from([u64::MAX, 41]);
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut remaining = 3;
        assert_eq!(
            visible_peer_hints(process.path(), &wanted, deadline, &mut remaining),
            Some(BTreeSet::from([u64::MAX]))
        );
        assert_eq!(remaining, 0);
        assert!(visible_peer_hints(process.path(), &wanted, deadline, &mut 2).is_none());
    }

    #[test]
    fn native_owner_census_preserves_operational_errors() {
        let root = tempfile::tempdir().unwrap().keep();
        let wanted = BTreeSet::from([900]);
        let deadline = Instant::now() + Duration::from_secs(5);
        assert_eq!(
            visible_peer_hints(&root, &wanted, deadline, &mut 100),
            Some(BTreeSet::new()),
            "a vanished process is outside this visible census"
        );

        std::fs::write(root.join("task"), "invalid procfs task directory").unwrap();
        assert!(
            visible_peer_hints(&root, &wanted, deadline, &mut 100).is_none(),
            "an operational traversal failure is not an empty owner set"
        );

        let process = fixture_process();
        std::fs::write(process.join("task/42/fd/8"), "not a descriptor symlink").unwrap();
        assert!(
            visible_peer_hints(&process, &wanted, deadline, &mut 100).is_none(),
            "malformed or unreadable descriptor evidence must invalidate the census"
        );
        for errno in [libc::EIO, libc::EMFILE, libc::ENFILE, libc::EINVAL] {
            assert!(!hidden_or_gone(&std::io::Error::from_raw_os_error(errno)));
        }
        for errno in [libc::ENOENT, libc::EACCES, libc::EPERM] {
            assert!(hidden_or_gone(&std::io::Error::from_raw_os_error(errno)));
        }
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

        // Preserve both fixture versions while distinguishing unreadable
        // descriptor evidence from an observed replacement endpoint.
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
        assert!(classify_peer(42, Some(false), ordinary_comm, || Err(
            "peer command arguments are unavailable"
        ),)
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
                || Ok(b"ssh\0-M\0host\0".to_vec())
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
    fn anonymous_transport_inherits_verified_peer_placement() {
        use super::super::cgroup::{classify_cgroup_path, parse_supervision_cgroup_path};
        use std::os::unix::net::UnixStream;

        let (peer, transport) = UnixStream::pair().unwrap();
        let (mut owner, control, _) = spawn_endpoint_holder(peer, "pt-worker");
        let (mut helper, input, _) = spawn_endpoint_holder(transport, "pt-helper");
        let pid = helper.0.id();
        let owner_pid = owner.0.id();
        let remote = socket_inode(pid, 9).unwrap();
        let local = socket_inode(owner_pid, 9).unwrap();
        let row = format!(
            "u_str ESTAB 0 0 * {local} * {remote} users:((\"worker\",pid={owner_pid},fd=9))"
        );
        for (content, expected) in [
            (
                "0::/system.slice/private-worker.service",
                Some("private-worker.service"),
            ),
            (
                "1:name=systemd:/user.slice/user@1000.service/app.slice/worker.service",
                Some("worker.service"),
            ),
            ("0::/kubepods.slice/workload", Some("kubepods.slice")),
            ("0::/user.slice/user-1000.slice/session-7.scope", None),
            ("4:cpu:/batch", None),
            ("0::/one\n0::/two", Some("cgroup evidence invalid")),
        ] {
            let refusal = FusePeerLookup::default().refusal_with(
                pid,
                "pt-helper",
                || Some(index_peers(&row)),
                |observed| {
                    assert_eq!(observed, owner_pid);
                    peer_protection_with_placement(
                        || {
                            parse_supervision_cgroup_path(observed, content)
                                .map_err(|_| "cgroup evidence invalid")
                        },
                        classify_cgroup_path,
                        || protected_peer(observed),
                    )
                },
            );
            match expected {
                Some(expected) => {
                    let reason = refusal.unwrap();
                    assert!(reason.contains(expected), "{reason}");
                    assert!(reason.contains(&owner_pid.to_string()), "{reason}");
                }
                None => assert!(refusal.is_none(), "{refusal:?}"),
            }
        }
        drop((control, input));
        assert!(owner.0.wait().unwrap().success());
        assert!(helper.0.wait().unwrap().success());
    }

    #[test]
    fn endpoint_owner_clearance_requires_stable_membership() {
        use super::super::cgroup::classify_cgroup_path;
        for after in [
            Err("peer membership unreadable"),
            Ok(Some("/system.slice/db.service".into())),
        ] {
            let mut samples = [Ok(Some("/session-1.scope".into())), after].into_iter();
            assert!(peer_protection_with_placement(
                || samples.next().unwrap(),
                classify_cgroup_path,
                || Ok(None),
            )
            .is_err());
        }
        let reason = peer_protection_with_placement(
            || Ok(Some("/system.slice/private-worker.service".into())),
            classify_cgroup_path,
            || Err("peer command unavailable"),
        )
        .unwrap()
        .unwrap()
        .refusal(42);
        assert!(reason.contains("private-worker.service"), "{reason}");
        assert!(matches!(
            peer_protection_with_placement(
                || Err("peer membership unreadable"),
                classify_cgroup_path,
                || Ok(Some(PeerProtection::Fuse(vec![]))),
            ),
            Ok(Some(PeerProtection::Fuse(_)))
        ));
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
        assert_eq!(
            calls.get(),
            2,
            "negative peer clearance needs a fresh owner census"
        );

        // Lose the final endpoint while server attribution is being collected.
        // The cached socket row must not lend protection to stale target data.
        let description = confirm_peer(
            &target,
            &fixture_peer(remote, local, owner_pid, owner_pid, vec![fd]),
            |server| {
                input.write_all(b"close-last\n").unwrap();
                line.clear();
                output.read_line(&mut line).unwrap();
                assert_eq!(line.trim(), "all_closed");
                mount(server)
            },
            Instant::now() + Duration::from_secs(5),
        );
        let error = description.unwrap_err();
        assert!(
            error.contains("changed during protection inspection"),
            "{error}"
        );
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
        endpoint: impl Into<std::os::fd::OwnedFd>,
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
                         duplicated) exec 8<&9;; \
                         detached) exec 9</dev/null;; \
                       esac; \
                       printf '%s\\n' \"$command\"; \
                     done",
                    "peer-holder",
                    comm,
                ])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::from(Into::<OwnedFd>::into(endpoint)))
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

    fn spawn_two_endpoint_holder(
        first: std::os::unix::net::UnixStream,
        second: std::os::unix::net::UnixStream,
    ) -> TestChild {
        use std::io::{BufRead, BufReader};
        use std::os::fd::OwnedFd;
        use std::process::{Command, Stdio};

        let mut child = TestChild(
            Command::new("/bin/sh")
                .args([
                    "-c",
                    "exec 9<&2; exec 2>/dev/null; printf pt-helper >/proc/self/comm; \
                     printf 'ready\\n'; read -r finish",
                ])
                .stdin(Stdio::from(OwnedFd::from(first)))
                .stderr(Stdio::from(OwnedFd::from(second)))
                .stdout(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let mut ready = String::new();
        BufReader::new(child.0.stdout.take().unwrap())
            .read_line(&mut ready)
            .unwrap();
        assert_eq!(ready.trim(), "ready");
        child
    }

    #[test]
    fn peer_owner_classification_is_once_across_worker_threads_and_endpoints() {
        use std::cell::Cell;
        use std::io::Write;
        use std::os::fd::AsRawFd;
        use std::os::unix::net::UnixStream;
        use std::sync::mpsc;

        let (mut first_peer, first_transport) = UnixStream::pair().unwrap();
        let (second_peer, second_transport) = UnixStream::pair().unwrap();
        // Another copy keeps the socket alive when its recorded FD disappears.
        let retained_second = second_peer.try_clone().unwrap();
        let mut helper = spawn_two_endpoint_holder(first_transport, second_transport);
        let pid = helper.0.id();
        let owner = std::process::id();
        let first_fd = first_peer.as_raw_fd() as u32;
        let second_fd = second_peer.as_raw_fd() as u32;
        let first_local = socket_inode(owner, first_fd).unwrap();
        let second_local = socket_inode(owner, second_fd).unwrap();
        let first_remote = socket_inode(pid, 0).unwrap();
        let second_remote = socket_inode(pid, 9).unwrap();
        let target = TargetSockets::collect(
            Path::new(&format!("/proc/{pid}")),
            pid,
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap();
        let namespace_path = directory_path(&target.directory, "ns/net");

        std::thread::scope(|scope| {
            let (ready, ready_rx) = mpsc::channel();
            let mut release = Vec::new();
            for _ in 0..6 {
                let (done, done_rx) = mpsc::channel::<()>();
                release.push(done);
                let ready = ready.clone();
                scope.spawn(move || {
                    let task = std::fs::read_link("/proc/thread-self").unwrap();
                    let tid: u32 = task.file_name().unwrap().to_str().unwrap().parse().unwrap();
                    ready.send(tid).unwrap();
                    let _ = done_rx.recv();
                });
            }
            let tids: Vec<_> = std::iter::once(owner)
                .chain((0..6).map(|_| ready_rx.recv().unwrap()))
                .collect();
            let mut table = PeerTable {
                links: HashMap::from([
                    (first_remote, PeerLink::Anonymous(first_local)),
                    (second_remote, PeerLink::Anonymous(second_local)),
                ]),
                namespace: Some(File::open("/proc/thread-self/ns/net").unwrap()),
                ..Default::default()
            };
            for (remote, local, fd) in [
                (first_remote, first_local, first_fd),
                (second_remote, second_local, second_fd),
            ] {
                table.owners.insert(
                    remote,
                    tids.iter()
                        .map(|&tid| fixture_peer(remote, local, owner, tid, vec![fd]))
                        .collect(),
                );
            }
            let calls = Cell::new(0);
            for expected in 1..=2 {
                let unresolved = inspect_current_peers(
                    &target,
                    Some(&table),
                    &namespace_path,
                    |observed| {
                        assert_eq!(observed, owner);
                        calls.set(calls.get() + 1);
                        Ok(None)
                    },
                    Instant::now() + Duration::from_secs(5),
                )
                .unwrap();
                assert!(unresolved.is_empty());
                assert_eq!(
                    calls.get(),
                    expected,
                    "14 thread/endpoint records need one classification per call, never a cross-call cache"
                );
            }

            // A separately protected alias holder must still be classified.
            let (mut protected, control, _) =
                spawn_endpoint_holder(first_peer.try_clone().unwrap(), "ssh-agent");
            table
                .owners
                .get_mut(&first_remote)
                .unwrap()
                .push(fixture_peer(
                    first_remote,
                    first_local,
                    protected.0.id(),
                    protected.0.id(),
                    vec![9],
                ));
            let refusal = inspect_current_peers(
                &target,
                Some(&table),
                &namespace_path,
                |observed| {
                    if observed == owner {
                        Ok(None)
                    } else {
                        assert_eq!(observed, protected.0.id());
                        protected_peer(observed)
                    }
                },
                Instant::now() + Duration::from_secs(5),
            )
            .unwrap_err();
            assert!(refusal.contains("builtin.peer_transport"), "{refusal}");
            assert!(refusal.contains(&format!("PID {}", protected.0.id())));
            table.owners.get_mut(&first_remote).unwrap().pop();
            drop(control);
            assert!(protected.0.wait().unwrap().success());

            // One stale worker forbids clearance despite the ordinary copies.
            let stale = table
                .owners
                .get_mut(&second_remote)
                .unwrap()
                .last_mut()
                .unwrap();
            stale.identity.1.birth_ticks += 1;
            let refusal = inspect_current_peers(
                &target,
                Some(&table),
                &namespace_path,
                |_| Ok(None),
                Instant::now() + Duration::from_secs(5),
            )
            .unwrap_err();
            assert!(refusal.contains("identity changed"), "{refusal}");
            table
                .owners
                .get_mut(&second_remote)
                .unwrap()
                .last_mut()
                .unwrap()
                .identity
                .1
                .birth_ticks -= 1;

            let mut second_peer = Some(second_peer);
            let refusal = inspect_current_peers(
                &target,
                Some(&table),
                &namespace_path,
                |observed| {
                    assert_eq!(observed, owner);
                    drop(second_peer.take());
                    Ok(None)
                },
                Instant::now() + Duration::from_secs(5),
            )
            .unwrap_err();
            assert!(
                refusal.contains("changed during protection inspection"),
                "{refusal}"
            );
            assert_eq!(
                socket_inode(owner, retained_second.as_raw_fd() as u32),
                Some(second_local),
                "a surviving unrecorded copy cannot hide the lost recorded descriptor"
            );
            drop(release);
        });
        writeln!(first_peer, "finish").unwrap();
        assert!(helper.0.wait().unwrap().success());
    }

    #[test]
    fn local_peer_copies_require_every_recorded_task_and_endpoint() {
        use std::os::unix::net::UnixStream;

        let (first, second) = UnixStream::pair().unwrap();
        let helper = spawn_two_endpoint_holder(first, second);
        let pid = helper.0.id();
        let first_inode = socket_inode(pid, 0).unwrap();
        let second_inode = socket_inode(pid, 9).unwrap();
        let target = TargetSockets::collect(
            Path::new(&format!("/proc/{pid}")),
            pid,
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap();
        let namespace_path = directory_path(&target.directory, "ns/net");
        let mut table = PeerTable {
            links: HashMap::from([
                (first_inode, PeerLink::Anonymous(second_inode)),
                (second_inode, PeerLink::Anonymous(first_inode)),
            ]),
            owners: HashMap::from([
                (
                    first_inode,
                    vec![fixture_peer(first_inode, second_inode, pid, pid, vec![9])],
                ),
                (
                    second_inode,
                    vec![fixture_peer(second_inode, first_inode, pid, pid, vec![0])],
                ),
            ]),
            namespace: Some(File::open("/proc/thread-self/ns/net").unwrap()),
            ..Default::default()
        };
        let inspect = |table: &PeerTable| {
            inspect_current_peers(
                &target,
                Some(table),
                &namespace_path,
                |_| panic!("local copies have no external owner to classify"),
                Instant::now() + Duration::from_secs(5),
            )
        };
        assert!(inspect(&table).unwrap().is_empty());
        table.owners.get_mut(&second_inode).unwrap()[0].fds = vec![1];
        let refusal = inspect(&table).unwrap_err();
        assert!(
            refusal.contains("changed after the ownership census"),
            "{refusal}"
        );
        table.owners.get_mut(&second_inode).unwrap()[0].fds = vec![0];
        table.owners.get_mut(&second_inode).unwrap()[0]
            .identity
            .1
            .birth_ticks += 1;
        let refusal = inspect(&table).unwrap_err();
        assert!(refusal.contains("identity changed"), "{refusal}");
    }

    fn explicit_peer_guardrails() -> crate::config::policy::Guardrails {
        crate::config::policy::Guardrails {
            builtin_protection: false,
            protected_patterns: Vec::new(),
            force_review_patterns: Vec::new(),
            protected_users: Vec::new(),
            never_kill_pid: Vec::new(),
            never_kill_ppid: Vec::new(),
            ..Default::default()
        }
    }

    fn peer_pattern(pattern: &str) -> crate::config::policy::PatternEntry {
        crate::config::policy::PatternEntry {
            pattern: pattern.into(),
            kind: crate::config::policy::PatternKind::Regex,
            case_insensitive: false,
            notes: None,
        }
    }

    #[test]
    fn explicit_peer_rules_protect_verified_holders_with_builtins_disabled() {
        use crate::action::prechecks::fuse_target_precheck_with;
        use crate::decision::Action;
        use std::os::unix::net::UnixStream;

        let (peer, transport) = UnixStream::pair().unwrap();
        let (mut owner, control, _) = spawn_endpoint_holder(peer, "protected-peer");
        let (mut helper, input, _) = spawn_endpoint_holder(transport, "pt-helper");
        let pid = helper.0.id();
        let owner_pid = owner.0.id();
        let local = socket_inode(owner_pid, 9).unwrap();
        let remote = socket_inode(pid, 9).unwrap();
        let row =
            format!("u_str ESTAB 0 0 * {local} * {remote} users:((\"peer\",pid={owner_pid},fd=9))");
        let owner_path = PathBuf::from(format!("/proc/{owner_pid}"));
        let owner_directory = open_directory(&owner_path).unwrap();
        let identity =
            PeerOwnerIdentity::observe(&owner_directory, &owner_path, owner_pid, false).unwrap();

        for case in [
            "pid", "parent", "user", "uid", "group", "comm", "argv", "review",
        ] {
            let mut guardrails = explicit_peer_guardrails();
            let rule = match case {
                "pid" => {
                    guardrails.never_kill_pid.push(owner_pid);
                    "guardrails.never_kill_pid"
                }
                "parent" => {
                    guardrails.never_kill_ppid.push(identity.ppid);
                    "guardrails.never_kill_ppid"
                }
                "user" => {
                    guardrails
                        .protected_users
                        .push(peer_owner_user_name(identity.uids[0]).unwrap());
                    "guardrails.protected_users"
                }
                "uid" => {
                    guardrails
                        .protected_users
                        .push(identity.uids[0].to_string());
                    "guardrails.protected_users"
                }
                "group" => {
                    guardrails
                        .protected_groups
                        .push(super::super::protected::group_name(identity.gids[1]).unwrap());
                    "guardrails.protected_groups"
                }
                "comm" => {
                    guardrails
                        .protected_patterns
                        .push(peer_pattern("^protected-peer$"));
                    "guardrails.protected_patterns"
                }
                "argv" => {
                    // This suffix exists only in the actual NUL-delimited argv,
                    // not in comm or the topology fixture's owner label.
                    guardrails
                        .protected_patterns
                        .push(peer_pattern("peer-holder protected-peer$"));
                    "guardrails.protected_patterns"
                }
                _ => {
                    guardrails
                        .force_review_patterns
                        .push(peer_pattern("^protected-peer$"));
                    "guardrails.force_review_patterns"
                }
            };
            let lookup = FusePeerLookup::from_guardrails([&guardrails]).unwrap();
            assert!(lookup.requires_inspection());
            assert!(!lookup.uses_builtin_protection());
            let refusal = lookup
                .refusal_with(
                    pid,
                    "pt-helper",
                    || Some(index_peers(&row)),
                    |owner| lookup.policy.protection(owner),
                )
                .expect("a verified policy-protected peer must protect its transport");
            assert!(
                refusal.contains("guardrails.peer_transport"),
                "{case}: {refusal}"
            );
            assert!(refusal.contains(rule), "{case}: {refusal}");
            assert!(refusal.contains(&format!("PID {owner_pid}")), "{refusal}");

            let scan = lookup.planning_scan([pid]);
            let prediction = scan
                .try_refusal_with(
                    pid,
                    "pt-helper",
                    Duration::from_secs(5),
                    |_, _| Some(index_peers(&row)),
                    |owner| lookup.policy.protection(owner),
                )
                .flatten()
                .expect("the planning batch must inherit the same explicit policy");
            assert!(prediction.contains(rule), "{case}: {prediction}");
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
                    !fuse_target_precheck_with(pid, "pt-helper", None, action, &lookup).is_passed(),
                    "{case}: {action:?} must preserve the protected dependency"
                );
            }
            let fresh = lookup.fresh();
            assert!(
                fresh.table.get().is_none(),
                "apply cannot inherit the planning census"
            );
            for action in [
                Action::Keep,
                Action::Resume,
                Action::Unfreeze,
                Action::Unquarantine,
            ] {
                assert!(
                    fuse_target_precheck_with(pid, "pt-helper", None, action, &fresh).is_passed()
                );
            }
            assert!(
                fresh.table.get().is_none(),
                "recovery must not initiate a census"
            );
        }
        drop((control, input));
        assert!(owner.0.wait().unwrap().success());
        assert!(helper.0.wait().unwrap().success());
    }

    #[test]
    fn explicit_peer_rules_preserve_ordinary_negative_and_disabled_builtins() {
        use std::os::unix::net::UnixStream;

        let (peer, transport) = UnixStream::pair().unwrap();
        let (mut owner, control, _) = spawn_endpoint_holder(peer, "tmux");
        let (mut helper, input, _) = spawn_endpoint_holder(transport, "pt-helper");
        let pid = helper.0.id();
        let owner_pid = owner.0.id();
        let local = socket_inode(owner_pid, 9).unwrap();
        let remote = socket_inode(pid, 9).unwrap();
        let row =
            format!("u_str ESTAB 0 0 * {local} * {remote} users:((\"peer\",pid={owner_pid},fd=9))");
        let mut guardrails = explicit_peer_guardrails();
        let disabled = FusePeerLookup::from_guardrails([&guardrails]).unwrap();
        assert!(!disabled.requires_inspection());
        assert!(disabled.refusal(u32::MAX, "ssh").is_none());
        guardrails
            .protected_patterns
            .push(peer_pattern("^unrelated-protected-service$"));
        let uid = std::fs::read(format!("/proc/{owner_pid}/status"))
            .ok()
            .and_then(|status| {
                super::super::protected::credential_ids_from_status(&status, b"Uid:")
            })
            .unwrap()[0];
        guardrails
            .protected_users
            .push(uid.wrapping_add(1).to_string());
        guardrails.never_kill_ppid.push(u32::MAX);
        guardrails
            .protected_groups
            .push("pt-no-such-protected-group".into());
        let lookup = FusePeerLookup::from_guardrails([&guardrails]).unwrap();
        assert!(lookup.requires_inspection());
        assert!(lookup
            .policy
            .unresolved_transport(u32::MAX, "ssh")
            .is_none());
        assert!(
            lookup
                .refusal_with(
                    pid,
                    "pt-helper",
                    || Some(index_peers(&row)),
                    |owner| { lookup.policy.protection(owner) }
                )
                .is_none(),
            "disabled built-ins must not reclassify tmux as an explicitly protected peer"
        );
        let scan = lookup.planning_scan([pid]);
        assert_eq!(
            scan.try_refusal_with(
                pid,
                "pt-helper",
                Duration::from_secs(5),
                |_, _| Some(index_peers(&row)),
                |owner| lookup.policy.protection(owner),
            ),
            Some(None)
        );
        let unavailable = lookup
            .fresh()
            .refusal_with(
                pid,
                "pt-helper",
                || None,
                |owner| lookup.policy.protection(owner),
            )
            .unwrap();
        assert!(unavailable.contains("evidence incomplete"), "{unavailable}");
        drop((control, input));
        assert!(owner.0.wait().unwrap().success());
        assert!(helper.0.wait().unwrap().success());
    }

    #[test]
    fn peer_owner_identity_exceptions_belong_to_each_policy() {
        let owner = PeerOwnerIdentity {
            process: ProcIdentity {
                device: 1,
                inode: 2,
                uid: 0,
                birth_ticks: 3,
            },
            ppid: 1,
            uids: [0; 4],
            // Distinct real and effective groups catch selection of the wrong
            // credential even when the process's user name is root.
            gids: [10, 20, 30, 40],
            cgroup: Some("/user.slice/user-0.slice/session-2.scope".into()),
            role: super::super::cgroup::CgroupRole::LoginSession,
        };
        for case in ["parent", "user", "uid", "group"] {
            let mut current = explicit_peer_guardrails();
            current.builtin_protection = true;
            let expected = match case {
                "parent" => {
                    current.never_kill_ppid.push(1);
                    "guardrails.never_kill_ppid"
                }
                "user" => {
                    current.protected_users.push("root".into());
                    "guardrails.protected_users"
                }
                "uid" => {
                    current.protected_users.push("0".into());
                    "guardrails.protected_users"
                }
                _ => {
                    current.protected_groups.push("service-group".into());
                    "guardrails.protected_groups"
                }
            };
            let mut recorded = current.clone();
            recorded.builtin_protection = false;
            let inspect = |policy: &PeerPolicy| {
                policy
                    .owner_identity_protection_with(
                        42,
                        || Ok(owner.clone()),
                        |uid| {
                            assert_eq!(uid, 0);
                            Ok("root".into())
                        },
                        |gid| {
                            assert_eq!(gid, 20, "only the effective GID controls group protection");
                            Ok("service-group".into())
                        },
                    )
                    .unwrap()
                    .map(|protection| protection.refusal(42))
            };
            let current_only = PeerPolicy::from_guardrails([&current]).unwrap();
            assert_eq!(
                inspect(&current_only).is_none(),
                matches!(case, "parent" | "user"),
                "only named root and parent 1 receive the built-in session exception"
            );
            for policies in [[&current, &recorded], [&recorded, &current]] {
                let policy = PeerPolicy::from_guardrails(policies).unwrap();
                let refusal = inspect(&policy).expect("recorded explicit rules remain binding");
                assert!(refusal.contains(expected), "{case}: {refusal}");
            }
        }
        // An explicitly named non-root user is never relaxed by placement.
        let mut policy = explicit_peer_guardrails();
        policy.builtin_protection = true;
        policy.protected_users.push("service-user".into());
        assert!(PeerPolicy::from_guardrails([&policy])
            .unwrap()
            .owner_identity_protection_with(
                42,
                || Ok(owner.clone()),
                |_| Ok("service-user".into()),
                |_| panic!("no group rule requires a lookup"),
            )
            .unwrap()
            .is_some());
    }

    #[test]
    fn live_peer_identity_rules_refuse_unavailable_or_changed_observations() {
        use std::os::unix::net::UnixStream;

        let (peer, transport) = UnixStream::pair().unwrap();
        let (mut owner, control, _) = spawn_endpoint_holder(peer, "peer-holder");
        let (mut helper, input, _) = spawn_endpoint_holder(transport, "pt-helper");
        let pid = helper.0.id();
        let owner_pid = owner.0.id();
        let local = socket_inode(owner_pid, 9).unwrap();
        let remote = socket_inode(pid, 9).unwrap();
        let row =
            format!("u_str ESTAB 0 0 * {local} * {remote} users:((\"peer\",pid={owner_pid},fd=9))");
        let path = PathBuf::from(format!("/proc/{owner_pid}"));
        let directory = open_directory(&path).unwrap();
        for case in [
            "unavailable",
            "birth",
            "parent",
            "uid",
            "gid",
            "placement",
            "user-name",
            "group-name",
        ] {
            let mut guardrails = explicit_peer_guardrails();
            guardrails.never_kill_ppid.push(u32::MAX);
            if case == "user-name" {
                guardrails.protected_users.push("unrelated-user".into());
            }
            if case == "group-name" {
                guardrails.protected_groups.push("unrelated-group".into());
            }
            let lookup = FusePeerLookup::from_guardrails([&guardrails]).unwrap();
            assert!(lookup.requires_inspection());
            let classify = |owner| {
                assert_eq!(owner, owner_pid);
                let mut observations = 0;
                lookup.policy.owner_identity_protection_with(
                    owner,
                    || {
                        let mut live = PeerOwnerIdentity::observe(&directory, &path, owner, false)?;
                        observations += 1;
                        if observations > 1 {
                            match case {
                                "unavailable" => {
                                    return Err("policy peer credentials are unavailable")
                                }
                                "birth" => live.process.birth_ticks += 1,
                                "parent" => live.ppid = live.ppid.wrapping_add(1),
                                "uid" => live.uids[0] = live.uids[0].wrapping_add(1),
                                "gid" => live.gids[1] = live.gids[1].wrapping_add(1),
                                "placement" => live.cgroup = Some("/changed.scope".into()),
                                _ => {}
                            }
                        }
                        Ok(live)
                    },
                    |_| Err("policy peer user name is unavailable"),
                    |_| Err("policy peer effective group name is unavailable"),
                )
            };
            // Real socket descriptors and births still bind the classification;
            // only the observation failure/change is injected at its read seam.
            let refusal = lookup
                .refusal_with(pid, "pt-helper", || Some(index_peers(&row)), classify)
                .unwrap();
            assert!(refusal.contains("evidence incomplete"), "{case}: {refusal}");
            assert!(refusal.contains("policy peer"), "{case}: {refusal}");
            let scan = lookup.planning_scan([pid]);
            assert_eq!(
                scan.try_refusal_with(
                    pid,
                    "pt-helper",
                    Duration::from_secs(5),
                    |_, _| Some(index_peers(&row)),
                    classify,
                ),
                None,
                "{case}: a planning batch cannot cache incomplete owner evidence"
            );
        }
        drop((control, input));
        assert!(owner.0.wait().unwrap().success());
        assert!(helper.0.wait().unwrap().success());
    }

    #[test]
    fn explicit_peer_rules_recheck_policy_matches_and_replaced_endpoints() {
        use std::io::{BufRead, Write};
        use std::os::unix::net::UnixStream;

        let (peer, transport) = UnixStream::pair().unwrap();
        // Keep an unreported copy live so replacing the reported FD cannot be
        // confused with a kernel-confirmed disconnected socket.
        let retained = peer.try_clone().unwrap();
        let (mut owner, mut control, mut output) = spawn_endpoint_holder(peer, "protected-peer");
        let (mut helper, input, _) = spawn_endpoint_holder(transport, "pt-helper");
        let pid = helper.0.id();
        let owner_pid = owner.0.id();
        let local = socket_inode(owner_pid, 9).unwrap();
        let remote = socket_inode(pid, 9).unwrap();
        let row =
            format!("u_str ESTAB 0 0 * {local} * {remote} users:((\"peer\",pid={owner_pid},fd=9))");
        let mut guardrails = explicit_peer_guardrails();
        guardrails
            .protected_patterns
            .push(peer_pattern("^protected-peer$"));
        let lookup = FusePeerLookup::from_guardrails([&guardrails]).unwrap();
        let scan = lookup.planning_scan([pid]);
        writeln!(control, "ordinary").unwrap();
        let mut acknowledged = String::new();
        output.read_line(&mut acknowledged).unwrap();
        assert_eq!(acknowledged.trim(), "ordinary");
        assert_eq!(
            scan.try_refusal_with(
                pid,
                "pt-helper",
                Duration::from_secs(5),
                |_, _| Some(index_peers(&row)),
                |owner| lookup.policy.protection(owner),
            ),
            Some(None)
        );
        writeln!(control, "protected").unwrap();
        acknowledged.clear();
        output.read_line(&mut acknowledged).unwrap();
        assert_eq!(acknowledged.trim(), "protected");
        let protected = scan
            .try_refusal_with(
                pid,
                "pt-helper",
                Duration::from_secs(5),
                |_, _| panic!("a known owner must be rechecked in the existing planning batch"),
                |owner| lookup.policy.protection(owner),
            )
            .flatten()
            .unwrap();
        assert!(
            protected.contains("guardrails.protected_patterns"),
            "{protected}"
        );
        assert!(lookup
            .refusal_with(
                pid,
                "pt-helper",
                || Some(index_peers(&row)),
                |owner| lookup.policy.protection(owner),
            )
            .unwrap()
            .contains("guardrails.peer_transport"));
        writeln!(control, "detached").unwrap();
        acknowledged.clear();
        output.read_line(&mut acknowledged).unwrap();
        assert_eq!(acknowledged.trim(), "detached");
        let stale = lookup
            .refusal_with(
                pid,
                "pt-helper",
                || panic!("stale endpoint evidence must refuse without granting a cached negative"),
                |owner| lookup.policy.protection(owner),
            )
            .unwrap();
        assert!(
            stale.contains("evidence incomplete") && stale.contains("changed"),
            "{stale}"
        );
        assert!(!stale.contains("guardrails.peer_transport"), "{stale}");
        assert_eq!(
            scan.try_refusal_with(
                pid,
                "pt-helper",
                Duration::from_secs(5),
                |_, _| panic!("changed endpoint requires a fresh caller observation"),
                |owner| lookup.policy.protection(owner),
            ),
            None
        );
        drop(retained);
        drop((control, input));
        assert!(owner.0.wait().unwrap().success());
        assert!(helper.0.wait().unwrap().success());
    }

    #[test]
    fn explicit_peer_rules_union_current_and_recorded_policies_at_live_boundaries() {
        use crate::action::prechecks::{
            LivePreCheckConfig, LivePreCheckProvider, PreCheckProvider, PreCheckResult,
        };
        use crate::decision::{Action, PolicyEnforcer};
        use std::os::unix::net::UnixStream;

        let (peer, transport) = UnixStream::pair().unwrap();
        let (mut owner, control, _) = spawn_endpoint_holder(peer, "protected-peer");
        let (mut helper, input, _) = spawn_endpoint_holder(transport, "pt-helper");
        let pid = helper.0.id();
        let owner_pid = owner.0.id();
        let local = socket_inode(owner_pid, 9).unwrap();
        let remote = socket_inode(pid, 9).unwrap();
        let row =
            format!("u_str ESTAB 0 0 * {local} * {remote} users:((\"peer\",pid={owner_pid},fd=9))");
        let ordinary = crate::config::policy::Policy {
            guardrails: explicit_peer_guardrails(),
            ..Default::default()
        };
        let mut protected = ordinary.clone();
        protected.guardrails.never_kill_pid.push(owner_pid);
        for (current, recorded) in [(&ordinary, &protected), (&protected, &ordinary)] {
            let lookup =
                FusePeerLookup::from_guardrails([&current.guardrails, &recorded.guardrails])
                    .unwrap();
            let refusal = lookup
                .refusal_with(
                    pid,
                    "pt-helper",
                    || Some(index_peers(&row)),
                    |owner| lookup.policy.protection(owner),
                )
                .unwrap();
            assert!(refusal.contains("guardrails.never_kill_pid"), "{refusal}");
            let enforcer =
                PolicyEnforcer::new_with_recorded_policy(current, Some(recorded), None).unwrap();
            assert!(enforcer.requires_peer_protection());
            assert!(!enforcer.requires_builtin_placement());
            if live_peer_tools_available() {
                enforcer.prepare_planning_fuse_peers([pid]);
                for result in [
                    enforcer.planning_fuse_target_precheck(pid, "pt-helper", None, Action::Pause),
                    enforcer.live_fuse_target_precheck(pid, "pt-helper", None, Action::Kill),
                ] {
                    assert!(matches!(result, PreCheckResult::Blocked { reason, .. }
                        if reason.contains("guardrails.never_kill_pid") && reason.contains(&format!("PID {owner_pid}"))));
                }
            }
        }
        if live_peer_tools_available() {
            let provider = LivePreCheckProvider::new(
                Some(&protected.guardrails),
                LivePreCheckConfig::default(),
            )
            .unwrap();
            assert!(
                matches!(provider.check_not_protected_for_action(pid, Action::Pause),
                PreCheckResult::Blocked { reason, .. } if reason.contains("guardrails.never_kill_pid"))
            );
            for action in [
                Action::Keep,
                Action::Resume,
                Action::Unfreeze,
                Action::Unquarantine,
            ] {
                assert!(
                    provider
                        .check_not_protected_for_action(pid, action)
                        .is_passed(),
                    "{action:?}"
                );
            }
        }
        drop((control, input));
        assert!(owner.0.wait().unwrap().success());
        assert!(helper.0.wait().unwrap().success());
    }

    #[test]
    fn planning_batch_shares_one_census_for_mixed_and_repeated_targets() {
        use std::cell::Cell;
        use std::os::unix::net::UnixStream;

        let (first_peer, first_transport) = UnixStream::pair().unwrap();
        let (second_peer, second_transport) = UnixStream::pair().unwrap();
        let (mut ordinary, ordinary_input, _) = spawn_endpoint_holder(first_peer, "pt-peer");
        let (mut protected, protected_input, _) = spawn_endpoint_holder(second_peer, "tmux");
        let (mut first, first_input, _) = spawn_endpoint_holder(first_transport, "pt-helper-a");
        let (mut second, second_input, _) = spawn_endpoint_holder(second_transport, "pt-helper-b");
        let first_pid = first.0.id();
        let second_pid = second.0.id();
        let rows = [(ordinary.0.id(), first_pid), (protected.0.id(), second_pid)]
            .into_iter()
            .map(|(owner, target)| {
                let local = socket_inode(owner, 9).unwrap();
                let remote = socket_inode(target, 9).unwrap();
                format!("u_str ESTAB 0 0 * {local} * {remote} users:((\"peer\",pid={owner},fd=9))")
            })
            .collect::<Vec<_>>()
            .join("\n");
        let calls = Cell::new(0);
        let unrelated = i32::MAX as u32 - 100..i32::MAX as u32 - 20;
        let mut scan = FusePeerScan::new(unrelated.chain([first_pid, second_pid, first_pid]));
        assert!(scan.pids.iter().position(|&pid| pid == first_pid).unwrap() >= MAX_SCAN_TARGETS);
        assert!(
            scan.state.lock().unwrap().batch.is_none(),
            "registration must stay lazy"
        );
        assert_eq!(
            scan.try_refusal_with(
                u32::MAX,
                "unknown",
                Duration::from_secs(5),
                |_, _| panic!("an uncovered target must use the caller's fresh path"),
                protected_peer,
            ),
            None
        );
        assert!(scan.state.lock().unwrap().batch.is_none());
        assert_eq!(
            scan.try_refusal_with(
                first_pid,
                "pt-helper-a",
                Duration::from_secs(5),
                |targets, _| {
                    calls.set(calls.get() + 1);
                    assert_eq!(targets.len(), 2);
                    let ids: BTreeSet<_> = targets.iter().map(|target| target.pid).collect();
                    assert_eq!(ids, BTreeSet::from([first_pid, second_pid]));
                    Some(index_peers(&rows))
                },
                protected_peer,
            ),
            Some(None)
        );
        let refusal = scan
            .try_refusal_with(
                second_pid,
                "pt-helper-b",
                Duration::from_secs(5),
                |_, _| panic!("the second target must share the complete census"),
                protected_peer,
            )
            .expect("covered protected target")
            .expect("protected peer");
        assert!(refusal.contains("builtin.peer_transport"), "{refusal}");
        assert!(refusal.contains("tmux"), "{refusal}");
        for _ in 0..3 {
            assert_eq!(
                scan.try_refusal_with(
                    first_pid,
                    "pt-helper-a",
                    Duration::from_secs(5),
                    |_, _| panic!("repeated parent predictions must not repeat the census"),
                    protected_peer,
                ),
                Some(None)
            );
        }
        assert_eq!(calls.get(), 1);
        if live_peer_tools_available() {
            // Exercise the production union dump and all-thread ownership
            // census as well as the deterministic topology fixture above.
            let native_calls = Cell::new(0);
            let native = FusePeerScan::new([first_pid, second_pid]);
            assert_eq!(
                native.try_refusal_with(
                    first_pid,
                    "pt-helper-a",
                    Duration::from_secs(5),
                    |targets, deadline| {
                        native_calls.set(native_calls.get() + 1);
                        read_peer_table_for_targets(targets, deadline)
                    },
                    protected_peer,
                ),
                Some(None)
            );
            let native_refusal = native
                .try_refusal_with(
                    second_pid,
                    "pt-helper-b",
                    Duration::from_secs(5),
                    |_, _| panic!("native batch must share one owner census"),
                    protected_peer,
                )
                .flatten()
                .expect("native shared census must retain the protected peer");
            assert!(
                native_refusal.contains("builtin.peer_transport"),
                "{native_refusal}"
            );
            assert_eq!(native_calls.get(), 1);
        }
        scan.state
            .get_mut()
            .unwrap()
            .batch
            .as_mut()
            .unwrap()
            .deadline = Instant::now();
        assert_eq!(
            scan.try_refusal_with(
                first_pid,
                "pt-helper-a",
                Duration::from_secs(5),
                |_, _| {
                    calls.set(calls.get() + 1);
                    Some(index_peers(&rows))
                },
                protected_peer,
            ),
            Some(None),
            "expiry must obtain new evidence instead of extending the old snapshot"
        );
        assert_eq!(calls.get(), 2);
        drop((ordinary_input, protected_input, first_input, second_input));
        for child in [&mut ordinary, &mut protected, &mut first, &mut second] {
            assert!(child.0.wait().unwrap().success());
        }
    }

    #[test]
    fn planning_batch_rechecks_known_peers_and_changed_target_descriptors() {
        use std::io::{BufRead, Write};
        use std::os::unix::net::UnixStream;

        let (peer, transport) = UnixStream::pair().unwrap();
        let (mut server, mut control, mut output) = spawn_endpoint_holder(peer, "tmux");
        let (mut helper, mut input, mut helper_output) =
            spawn_endpoint_holder(transport, "pt-helper");
        writeln!(control, "ordinary").unwrap();
        let mut acknowledged = String::new();
        output.read_line(&mut acknowledged).unwrap();
        assert_eq!(acknowledged.trim(), "ordinary");
        let pid = helper.0.id();
        let owner = server.0.id();
        let local = socket_inode(owner, 9).unwrap();
        let remote = socket_inode(pid, 9).unwrap();
        let row =
            format!("u_str ESTAB 0 0 * {local} * {remote} users:((\"peer\",pid={owner},fd=9))");
        let scan = FusePeerScan::new([pid]);
        assert_eq!(
            scan.try_refusal_with(
                pid,
                "pt-helper",
                Duration::from_secs(5),
                |_, _| Some(index_peers(&row)),
                protected_peer,
            ),
            Some(None)
        );
        writeln!(control, "protected").unwrap();
        acknowledged.clear();
        output.read_line(&mut acknowledged).unwrap();
        assert_eq!(acknowledged.trim(), "protected");
        let changed = scan
            .try_refusal_with(
                pid,
                "pt-helper",
                Duration::from_secs(5),
                |_, _| panic!("known owners are rechecked without another census"),
                protected_peer,
            )
            .flatten()
            .expect("a newly protected known owner must block the prediction");
        assert!(changed.contains("builtin.peer_transport"), "{changed}");

        writeln!(input, "duplicated").unwrap();
        acknowledged.clear();
        helper_output.read_line(&mut acknowledged).unwrap();
        assert_eq!(acknowledged.trim(), "duplicated");
        assert_eq!(
            scan.try_refusal_with(
                pid,
                "pt-helper",
                Duration::from_secs(5),
                |_, _| panic!("changed target descriptors require the caller's fresh path"),
                protected_peer,
            ),
            None
        );
        drop((control, input));
        assert!(server.0.wait().unwrap().success());
        assert!(helper.0.wait().unwrap().success());
    }

    #[test]
    fn planning_batch_never_clears_incomplete_changed_or_over_budget_observations() {
        use std::os::unix::net::UnixStream;

        let (peer, transport) = UnixStream::pair().unwrap();
        let (mut server, control, _) = spawn_endpoint_holder(peer, "pt-peer");
        let (mut helper, input, _) = spawn_endpoint_holder(transport, "pt-helper");
        let pid = helper.0.id();
        let owner = server.0.id();
        let local = socket_inode(owner, 9).unwrap();
        let remote = socket_inode(pid, 9).unwrap();
        let row =
            format!("u_str ESTAB 0 0 * {local} * {remote} users:((\"peer\",pid={owner},fd=9))");
        for table in [
            None,
            Some(index_peers("")),
            Some(index_peers(&format!(
                "u_str ESTAB 0 0 * {local} * {remote}"
            ))),
        ] {
            let scan = FusePeerScan::new([pid]);
            assert_eq!(
                scan.try_refusal_with(
                    pid,
                    "pt-helper",
                    Duration::from_secs(5),
                    |_, _| table,
                    protected_peer,
                ),
                None,
                "incomplete batch evidence must request fresh individual inspection"
            );
        }
        let exhausted = FusePeerScan::new([pid]);
        assert_eq!(
            exhausted.try_refusal_with(
                pid,
                "pt-helper",
                Duration::ZERO,
                |_, _| panic!("an exhausted batch must not start diagnostic work"),
                protected_peer,
            ),
            None
        );
        assert_eq!(
            exhausted.try_refusal_with(
                pid,
                "pt-helper",
                Duration::from_secs(5),
                |_, _| panic!("a batch with no progress must remain disabled for this scan"),
                protected_peer,
            ),
            None
        );
        for change in ["process", "task", "namespace", "comm"] {
            let mut scan = FusePeerScan::new([pid]);
            assert_eq!(
                scan.try_refusal_with(
                    pid,
                    "pt-helper",
                    Duration::from_secs(5),
                    |_, _| Some(index_peers(&row)),
                    protected_peer,
                ),
                Some(None)
            );
            let entry = scan
                .state
                .get_mut()
                .unwrap()
                .batch
                .as_mut()
                .unwrap()
                .entries
                .get_mut(&pid)
                .unwrap();
            match change {
                "process" => entry.target.identity.birth_ticks += 1,
                "task" => {
                    entry.target.sockets.values_mut().next().unwrap()[0]
                        .task_identity
                        .birth_ticks += 1;
                }
                "namespace" => entry.namespace = File::open("/proc/self/ns/pid").unwrap(),
                "comm" => entry.comm = "another-command".to_owned(),
                _ => unreachable!(),
            }
            assert_eq!(
                scan.try_refusal_with(
                    pid,
                    "pt-helper",
                    Duration::from_secs(5),
                    |_, _| panic!("invalidated batch observations require fresh work"),
                    protected_peer,
                ),
                None,
                "{change} must invalidate the planning observation"
            );
        }
        drop((control, input));
        assert!(server.0.wait().unwrap().success());
        assert!(helper.0.wait().unwrap().success());
    }

    #[test]
    fn planning_batches_roll_to_new_windows_and_refresh_expired_evidence() {
        use std::cell::Cell;
        use std::os::unix::net::UnixStream;

        let (first_peer, first_transport) = UnixStream::pair().unwrap();
        let (second_peer, second_transport) = UnixStream::pair().unwrap();
        let (mut first_owner, first_control, _) = spawn_endpoint_holder(first_peer, "pt-peer");
        let (mut second_owner, second_control, _) = spawn_endpoint_holder(second_peer, "pt-peer");
        let (mut first, first_input, _) = spawn_endpoint_holder(first_transport, "pt-helper-a");
        let (mut second, second_input, _) = spawn_endpoint_holder(second_transport, "pt-helper-b");
        let first_pid = first.0.id();
        let second_pid = second.0.id();
        let row = |owner, target| {
            let local = socket_inode(owner, 9).unwrap();
            let remote = socket_inode(target, 9).unwrap();
            format!("u_str ESTAB 0 0 * {local} * {remote} users:((\"peer\",pid={owner},fd=9))")
        };
        let first_row = row(first_owner.0.id(), first_pid);
        let second_row = row(second_owner.0.id(), second_pid);
        let unused = i32::MAX as u32 - 1000;
        let registrations = std::iter::once(first_pid)
            .chain(unused..unused + 128)
            .chain(std::iter::once(second_pid))
            .chain(unused + 200..unused + 328);
        let mut scan = FusePeerScan::new(registrations);
        let calls = Cell::new(0);
        let native_available = live_peer_tools_available();
        let read = |targets: &[&TargetSockets], deadline: Instant| {
            calls.set(calls.get() + 1);
            assert_eq!(targets.len(), 1, "the requested windows must be distinct");
            if native_available {
                read_peer_table_for_targets(targets, deadline)
            } else {
                // Keep orchestration coverage in sandboxes that prohibit
                // sock_diag; supported kernels use the real union reader.
                Some(index_peers(if targets[0].pid == first_pid {
                    &first_row
                } else {
                    assert_eq!(targets[0].pid, second_pid);
                    &second_row
                }))
            }
        };
        assert_eq!(
            scan.try_refusal_with(
                first_pid,
                "pt-helper-a",
                Duration::from_secs(5),
                read,
                protected_peer,
            ),
            Some(None)
        );
        assert_eq!(calls.get(), 1);
        assert_eq!(
            scan.try_refusal_with(
                unused,
                "missing-process",
                Duration::from_secs(5),
                |_, _| panic!("a failed member of this window must not rebuild the batch"),
                protected_peer,
            ),
            None
        );
        assert_eq!(calls.get(), 1);
        assert_eq!(
            scan.try_refusal_with(
                second_pid,
                "pt-helper-b",
                Duration::from_secs(5),
                read,
                protected_peer,
            ),
            Some(None)
        );
        assert_eq!(calls.get(), 2, "a new window needs a fresh complete census");
        let expired = Instant::now();
        scan.state
            .get_mut()
            .unwrap()
            .batch
            .as_mut()
            .unwrap()
            .deadline = expired;
        assert_eq!(
            scan.try_refusal_with(
                second_pid,
                "pt-helper-b",
                Duration::from_secs(5),
                read,
                protected_peer,
            ),
            Some(None)
        );
        assert_eq!(
            calls.get(),
            3,
            "expiry must recollect, never extend old evidence"
        );
        assert!(scan.state.lock().unwrap().batch.as_ref().unwrap().deadline > expired);
        drop((first_control, second_control, first_input, second_input));
        for child in [&mut first_owner, &mut second_owner, &mut first, &mut second] {
            assert!(child.0.wait().unwrap().success());
        }
    }

    #[test]
    fn planning_batches_stop_after_native_or_consumption_makes_no_progress() {
        use std::cell::Cell;
        use std::os::unix::net::UnixStream;

        let (first_peer, first_transport) = UnixStream::pair().unwrap();
        let (second_peer, second_transport) = UnixStream::pair().unwrap();
        let (mut first_owner, first_control, _) = spawn_endpoint_holder(first_peer, "pt-peer");
        let (mut second_owner, second_control, _) = spawn_endpoint_holder(second_peer, "pt-peer");
        let (mut first, first_input, _) = spawn_endpoint_holder(first_transport, "pt-helper-a");
        let (mut second, second_input, _) = spawn_endpoint_holder(second_transport, "pt-helper-b");
        let (mut pipe_only, pipe_input, _) =
            spawn_endpoint_holder(File::open("/dev/null").unwrap(), "pt-pipe");
        let first_pid = first.0.id();
        let second_pid = second.0.id();
        let unused = i32::MAX as u32 - 1000;
        for incomplete_table in [false, true] {
            let scan = FusePeerScan::new(
                [first_pid, pipe_only.0.id()]
                    .into_iter()
                    .chain(unused..unused + 128)
                    .chain(std::iter::once(second_pid)),
            );
            let calls = Cell::new(0);
            assert_eq!(
                scan.try_refusal_with(
                    first_pid,
                    "pt-helper-a",
                    Duration::from_secs(5),
                    |_, _| {
                        calls.set(calls.get() + 1);
                        incomplete_table.then(|| index_peers(""))
                    },
                    protected_peer,
                ),
                None,
                "pipe-only successes cannot mask an unusable native peer census"
            );
            assert_eq!(
                scan.try_refusal_with(
                    second_pid,
                    "pt-helper-b",
                    Duration::from_secs(5),
                    |_, _| panic!(
                        "unsupported/incomplete native evidence must not retry per window"
                    ),
                    protected_peer,
                ),
                None
            );
            assert_eq!(calls.get(), 1);
            let state = scan.state.lock().unwrap();
            assert!(state.disabled);
            assert!(
                state.batch.is_none(),
                "failed batches must release their handles"
            );
        }

        // A sealed negative that never survived consumption must not trigger
        // another batch after it expires, even though capture initially worked.
        let local = socket_inode(first_owner.0.id(), 9).unwrap();
        let remote = socket_inode(first_pid, 9).unwrap();
        let owner = first_owner.0.id();
        let row =
            format!("u_str ESTAB 0 0 * {local} * {remote} users:((\"peer\",pid={owner},fd=9))");
        let mut scan = FusePeerScan::new([first_pid]);
        assert_eq!(
            scan.try_refusal_with(
                first_pid,
                "mismatched-command",
                Duration::from_secs(5),
                |_, _| Some(index_peers(&row)),
                protected_peer,
            ),
            None
        );
        let batch = scan.state.get_mut().unwrap().batch.as_mut().unwrap();
        assert!(!batch.yielded_prediction);
        assert!(batch.entries[&first_pid].prediction.is_some());
        batch.deadline = Instant::now();
        assert_eq!(
            scan.try_refusal_with(
                first_pid,
                "pt-helper-a",
                Duration::from_secs(5),
                |_, _| panic!("an unproductive consumed batch must not restart"),
                protected_peer,
            ),
            None
        );
        assert!(scan.state.lock().unwrap().disabled);
        drop((
            first_control,
            second_control,
            first_input,
            second_input,
            pipe_input,
        ));
        for child in [
            &mut first_owner,
            &mut second_owner,
            &mut first,
            &mut second,
            &mut pipe_only,
        ] {
            assert!(child.0.wait().unwrap().success());
        }
    }

    #[test]
    fn planning_batch_lock_contention_and_poison_request_fresh_individual_work() {
        let scan = FusePeerScan::new([42]);
        let guard = scan.state.lock().unwrap();
        assert_eq!(
            scan.try_refusal_with(
                42,
                "pt-helper",
                Duration::from_secs(5),
                |_, _| panic!("contended planning state must not collect or block"),
                protected_peer,
            ),
            None
        );
        drop(guard);
        let poisoned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = scan.state.lock().unwrap();
            panic!("intentional planning state poison");
        }));
        assert!(poisoned.is_err());
        assert!(scan.state.is_poisoned());
        assert_eq!(
            scan.try_refusal_with(
                42,
                "pt-helper",
                Duration::from_secs(5),
                |_, _| panic!("poisoned planning state must not be reused"),
                protected_peer,
            ),
            None
        );
    }

    #[test]
    fn planning_batch_bounds_registration_selection_and_retained_descriptors() {
        use std::os::unix::fs::symlink;

        let scan = FusePeerScan::new(
            [0, u32::MAX, 1, 1, 2, 2]
                .into_iter()
                .chain(3..MAX_SCAN_REGISTRATIONS as u32 + 20),
        );
        assert_eq!(scan.pids.len(), MAX_SCAN_REGISTRATIONS);
        assert!(!scan.pids.contains(&0));
        assert!(!scan.pids.contains(&1));
        assert!(!scan.pids.contains(&u32::MAX));
        assert!(scan.state.lock().unwrap().batch.is_none());
        let selected = select_scan_targets(&scan.pids, 1000);
        assert_eq!(selected.len(), MAX_SCAN_TARGETS);
        assert_eq!(selected[0], 1000);
        assert_eq!(selected[1], 1001);
        let last = *scan.pids.last().unwrap();
        let wrapped = select_scan_targets(&scan.pids, last);
        assert_eq!(wrapped[0], last);
        assert_eq!(wrapped[1], 2);
        assert!(select_scan_targets(&scan.pids, u32::MAX).is_empty());

        let process = fixture_process();
        symlink("socket:[900]", process.join("task/42/fd/8")).unwrap();
        symlink("socket:[900]", process.join("task/42/fd/9")).unwrap();
        let target = fixture_sockets(&process);
        let mut remaining = 4;
        assert!(reserve_scan_descriptors(&target, &mut remaining));
        assert_eq!(remaining, 2);
        assert!(reserve_scan_descriptors(&target, &mut remaining));
        assert_eq!(remaining, 0);
        assert!(!reserve_scan_descriptors(&target, &mut remaining));
        assert_eq!(remaining, 0);
    }

    #[test]
    fn live_generic_pair_refuses_missing_incomplete_and_changed_peer_evidence() {
        use std::io::{BufRead, Write};
        use std::os::unix::net::UnixStream;

        let (peer, transport) = UnixStream::pair().unwrap();
        let (mut server, mut control, mut output) = spawn_endpoint_holder(peer, "ordinary-peer");
        let (mut helper, mut input, mut helper_output) =
            spawn_endpoint_holder(transport, "pt-helper");
        let pid = helper.0.id();
        let local = socket_inode(server.0.id(), 9).unwrap();
        let remote = socket_inode(pid, 9).unwrap();
        let row = format!(
            "u_str ESTAB 0 0 * {local} * {remote} users:((\"ordinary-peer\",pid={},fd=9))",
            server.0.id()
        );
        assert!(protected_peer(u32::MAX).is_err());

        for table in [
            None,
            Some(index_peers("")),
            Some(index_peers(&format!(
                "u_str ESTAB 0 0 * {local} * {remote}"
            ))),
        ] {
            let refusal = FusePeerLookup::default()
                .refusal_with(pid, "pt-helper", || table, protected_peer)
                .unwrap();
            assert!(refusal.contains("evidence incomplete"), "{refusal}");
            assert!(!refusal.contains("builtin.fuse_transport"), "{refusal}");
            assert!(!refusal.contains("builtin.peer_transport"), "{refusal}");
        }
        let unavailable = FusePeerLookup::default()
            .refusal_with(
                pid,
                "pt-helper",
                || Some(index_peers(&row)),
                |_| Err("peer FUSE descriptor evidence is unavailable"),
            )
            .unwrap();
        assert!(unavailable.contains(&format!("peer PID {}", server.0.id())));
        assert!(unavailable.contains("peer FUSE descriptor evidence is unavailable"));
        assert!(
            FusePeerLookup::default()
                .refusal_with(pid, "pt-helper", || Some(index_peers(&row)), protected_peer)
                .is_none(),
            "a fully observed ordinary peer remains actionable"
        );

        let target = TargetSockets::collect(
            Path::new(&format!("/proc/{pid}")),
            pid,
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap();
        assert!(
            confirm_non_transport_sockets(
                &target,
                &BTreeSet::from([u64::MAX]),
                Instant::now() + Duration::from_secs(5),
            )
            .is_err(),
            "absence from this namespace is not evidence of a non-Unix socket"
        );
        for changed_task in [false, true] {
            let mut stale = fixture_peer(remote, local, server.0.id(), server.0.id(), vec![9]);
            if changed_task {
                stale.identity.1.birth_ticks = stale.identity.1.birth_ticks.saturating_add(1);
            } else {
                stale.identity.0.birth_ticks = stale.identity.0.birth_ticks.saturating_add(1);
            }
            let error = confirm_peer(
                &target,
                &stale,
                |_| panic!("stale owner identity cannot authorize a negative classification"),
                Instant::now() + Duration::from_secs(5),
            )
            .unwrap_err();
            assert!(error.contains("identity changed after the ownership census"));
        }

        let mut wrong_namespace = index_peers(&format!(
            "u_str ESTAB 0 0 /named/service {local} * {remote}"
        ));
        wrong_namespace.namespace = Some(File::open("/proc/self/ns/mnt").unwrap());
        let refusal = FusePeerLookup::default()
            .refusal_with(pid, "pt-helper", || Some(wrong_namespace), protected_peer)
            .unwrap();
        assert!(refusal.contains("evidence incomplete"));

        // The negative classification must revalidate its peer after the call,
        // and the entire target census before it can release the helper.
        let duplicate = FusePeerLookup::default()
            .refusal_with(
                pid,
                "pt-helper",
                || Some(index_peers(&row)),
                |_| {
                    writeln!(input, "duplicated").unwrap();
                    let mut acknowledged = String::new();
                    helper_output.read_line(&mut acknowledged).unwrap();
                    assert_eq!(acknowledged.trim(), "duplicated");
                    Ok(None)
                },
            )
            .unwrap();
        assert!(duplicate.contains("socket descriptors"), "{duplicate}");
        let changed = FusePeerLookup::default()
            .refusal_with(
                pid,
                "pt-helper",
                || Some(index_peers(&row)),
                |_| {
                    writeln!(control, "detached").unwrap();
                    let mut acknowledged = String::new();
                    output.read_line(&mut acknowledged).unwrap();
                    assert_eq!(acknowledged.trim(), "detached");
                    Ok(None)
                },
            )
            .unwrap();
        assert!(
            changed.contains("changed during protection inspection"),
            "{changed}"
        );
        assert!(!changed.contains("builtin.peer_transport"));

        // Explicitly exercise the early peer-loss branch. The owner has
        // detached from fd 9, but an absent endpoint is not permission to
        // disrupt the still-live opposite endpoint.
        let stale_owner = fixture_peer(remote, local, server.0.id(), server.0.id(), vec![9]);
        let error = confirm_peer(
            &target,
            &stale_owner,
            |_| panic!("detached endpoint must not be classified"),
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap_err();
        assert!(
            error.contains("changed after the ownership census"),
            "{error}"
        );

        drop(control);
        drop(input);
        assert!(server.0.wait().unwrap().success());
        assert!(helper.0.wait().unwrap().success());
    }

    #[test]
    fn cached_negative_topology_and_owners_never_clear_a_new_observation() {
        use std::cell::Cell;
        use std::os::unix::net::UnixStream;

        let (peer, transport) = UnixStream::pair().unwrap();
        let retained = peer.try_clone().unwrap();
        let (mut ordinary, ordinary_input, _ordinary_output) =
            spawn_endpoint_holder(peer, "pt-peer");
        let (mut helper, helper_input, _helper_output) =
            spawn_endpoint_holder(transport, "pt-helper");
        let pid = helper.0.id();
        let local = socket_inode(ordinary.0.id(), 9).unwrap();
        let remote = socket_inode(pid, 9).unwrap();
        let row = format!(
            "u_str ESTAB 0 0 * {local} * {remote} users:((\"ordinary\",pid={},fd=9))",
            ordinary.0.id()
        );
        let lookup = FusePeerLookup::default();
        assert!(lookup
            .refusal_with(pid, "pt-helper", || Some(index_peers(&row)), protected_peer)
            .is_none());
        let target = TargetSockets::collect(
            Path::new(&format!("/proc/{pid}")),
            pid,
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap();

        // A new protected holder inherits the very same endpoint. Both the
        // previous ordinary holder and the target keep every descriptor intact.
        let (mut protected, protected_input, _protected_output) =
            spawn_endpoint_holder(retained, "ssh-agent");
        assert_eq!(socket_inode(protected.0.id(), 9), Some(local));
        assert_eq!(socket_inode(ordinary.0.id(), 9), Some(local));
        assert!(target.unchanged(Instant::now() + Duration::from_secs(5)));
        let current = format!(
            "u_str ESTAB 0 0 * {local} * {remote} users:((\"ordinary\",pid={},fd=9),(\"protected\",pid={},fd=9))",
            ordinary.0.id(), protected.0.id()
        );
        let refreshed = Cell::new(false);
        let refusal = lookup
            .refusal_with(
                pid,
                "pt-helper",
                || {
                    refreshed.set(true);
                    Some(index_peers(&current))
                },
                protected_peer,
            )
            .unwrap();
        assert!(
            refreshed.get(),
            "an unchanged old holder cannot authorize a cached negative"
        );
        assert!(refusal.contains("builtin.peer_transport"), "{refusal}");
        assert!(refusal.contains(&format!("PID {}", protected.0.id())));

        // These rows model earlier named/disconnected sockets whose inode
        // numbers were reused. Current target identity alone cannot bind them
        // to the socket generation observed by that old census.
        for old in [
            format!("u_str ESTAB 0 0 /run/old.service {local} * {remote}"),
            format!("u_str ESTAB 0 0 * {remote} * 0"),
        ] {
            let cached = FusePeerLookup::default();
            cached.table.set(Some(index_peers(&old))).unwrap();
            let refreshed = Cell::new(false);
            let refusal = cached
                .refusal_with(
                    pid,
                    "pt-helper",
                    || {
                        refreshed.set(true);
                        Some(index_peers(&current))
                    },
                    protected_peer,
                )
                .unwrap();
            assert!(refreshed.get());
            assert!(
                refusal.contains("builtin.peer_transport"),
                "{old}: {refusal}"
            );
            let missing = cached
                .refusal_with(pid, "pt-helper", || None, protected_peer)
                .unwrap();
            assert!(missing.contains("evidence incomplete"), "{missing}");
        }
        drop(ordinary_input);
        drop(protected_input);
        drop(helper_input);
        assert!(ordinary.0.wait().unwrap().success());
        assert!(protected.0.wait().unwrap().success());
        assert!(helper.0.wait().unwrap().success());
    }

    #[test]
    fn missing_peer_query_keeps_real_tcp_and_datagram_endpoints_out_of_infrastructure() {
        use std::net::{TcpListener, TcpStream};
        use std::os::unix::net::UnixDatagram;

        let (datagram, _peer) = UnixDatagram::pair().unwrap();
        let (mut helper, input, _output) = spawn_endpoint_holder(datagram, "pt-helper");
        assert!(FusePeerLookup::default()
            .refusal_with(helper.0.id(), "pt-helper", || None, protected_peer)
            .is_none());
        drop(input);
        assert!(helper.0.wait().unwrap().success());

        let listener = match TcpListener::bind("127.0.0.1:0") {
            Ok(listener) => listener,
            Err(error)
                if matches!(
                    error.raw_os_error(),
                    Some(libc::EPERM | libc::EACCES | libc::EAFNOSUPPORT)
                ) =>
            {
                eprintln!("SKIP TCP peer fallback: network sockets unavailable: {error}");
                return;
            }
            Err(error) => panic!("cannot create TCP peer fixture: {error}"),
        };
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (_accepted, _) = listener.accept().unwrap();
        let (mut helper, input, _output) = spawn_endpoint_holder(client, "pt-helper");
        assert!(FusePeerLookup::default()
            .refusal_with(helper.0.id(), "pt-helper", || None, protected_peer)
            .is_none());
        drop(input);
        assert!(helper.0.wait().unwrap().success());
    }

    #[test]
    fn kernel_protocol_fallback_requires_an_exact_positive_row() {
        let fixture = tempfile::tempdir().unwrap();
        let process = fixture.path();
        fixture_stat(process, 42, 100);
        let leader = fixture_task(process, 42, 100);
        std::os::unix::fs::symlink("socket:[43]", leader.join("fd/3")).unwrap();
        std::os::unix::fs::symlink("socket:[44]", leader.join("fd/4")).unwrap();
        let target = fixture_sockets(process);
        assert_eq!(
            target.sockets.keys().copied().collect::<Vec<_>>(),
            vec![43, 44]
        );
        let net = process.join("net");
        std::fs::create_dir(&net).unwrap();
        let header = "sk Eth Pid Groups Rmem Wmem Dump Locks Drops Inode\n";
        let row = "0 0 100 00000000 0 0 0 2 0 43\n";
        std::fs::write(net.join("netlink"), format!("{header}{row}")).unwrap();
        let check = |inodes| {
            confirm_non_transport_sockets(&target, &inodes, Instant::now() + Duration::from_secs(1))
        };
        assert!(check(BTreeSet::from([43])).is_ok());
        assert!(check(BTreeSet::from([43, 44])).is_err());
        // The inode-shaped tenth field alone cannot establish an IP socket.
        std::fs::write(
            net.join("tcp"),
            "sl inode\n0: invalid invalid zz - - - - - 44\n",
        )
        .unwrap();
        assert!(check(BTreeSet::from([44])).is_err());
        std::fs::write(net.join("netlink"), format!("{header}{row}truncated\n")).unwrap();
        assert!(check(BTreeSet::from([43])).is_err());
        std::fs::write(
            net.join("packet"),
            "sk RefCnt Type Proto Iface R Rmem User Inode\n0 3 3 0800 1 1 0 1000 44\n",
        )
        .unwrap();
        assert!(check(BTreeSet::from([44])).is_ok());
        std::fs::write(
            net.join("unix"),
            "Num RefCount Protocol Flags Type St Inode Path\n0: 2 0 0 0001 03 44\n",
        )
        .unwrap();
        assert!(check(BTreeSet::from([44])).is_err());
    }

    #[test]
    fn protocol_fallback_requires_positive_well_formed_inode_evidence() {
        let header = "Num RefCount Protocol Flags Type St Inode Path\n";
        let sockets = unix_socket_kinds(
            format!(
                "{header}0000: 0003 0000 0000 0001 03 101\n\
             0001: 0003 0000 0000 0005 03 102\n\
             0002: 0003 0000 0000 0001 03 103 /run/service.sock\n\
             0003: 0003 0000 0000 0002 03 104\n\
             0004: 0003 0000 00010000 0001 01 105\n\
             0005: 0003 0000 0000 0001 02 106\n\
             0006: 0003 0000 0000 0001 01 107\n\
             0007: 0002 0000 0000 0001 02 0 /run/pending.sock\n\
             0008: 0002 0000 0000 0001 02 0 /run/pending.sock\n\
             0009: 0002 0000 0000 0001 04 0\n"
            )
            .as_bytes(),
        )
        .unwrap();
        assert_eq!(
            sockets,
            HashMap::from([
                (101, true),
                (102, true),
                (103, false),
                (104, false),
                (105, false),
                (106, true),
                (107, true)
            ])
        );
        for row in [
            "truncated",
            "0000: 3 0 0 1 9 101",
            "0000: 3 0 0 99 3 101",
            "0000: 3 0 0 1 3 0",
            "0000: bad-refcount 0 0 1 2 0",
        ] {
            assert!(
                unix_socket_kinds(format!("{header}{row}\n").as_bytes()).is_none(),
                "{row}"
            );
        }
        assert!(unix_socket_kinds(
            format!("{header}0000: 3 0 0 1 3 101\n0001: 3 0 0 2 3 101\n").as_bytes()
        )
        .is_none());
        assert!(unix_socket_kinds(b"").is_none());
        let inet = "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n0: 0100007F:1234 0100007F:4321 01 0:0 0:0 0 1000 0 500 1\n1: 0100007F:1234 00000000:0000 06 0:0 0:0 0 1000 0 0 1\n";
        assert_eq!(
            super::super::network::protocol_socket_inodes(inet, "tcp").unwrap(),
            HashSet::from([500])
        );
        assert!(super::super::network::protocol_socket_inodes(inet, "tcp6").is_err());
        assert!(super::super::network::protocol_socket_inodes(
            &inet.replace("timeout inode", "inode timeout"),
            "tcp"
        )
        .is_err());
    }

    #[test]
    fn anonymous_helper_of_review_only_agent_inherits_review() {
        use std::os::fd::OwnedFd;
        use std::os::unix::net::UnixStream;
        use std::os::unix::process::CommandExt;
        use std::process::{Command, Stdio};

        // Keep the kernel task name as sh. Recognition must use the holder's
        // argv, independently of its task name and ss's reported owner label.
        for (program, expected_rule) in [("pi", Some("builtin.agent_cli")), ("pt-worker", None)] {
            let (peer, transport) = UnixStream::pair().unwrap();
            let mut server = TestChild(
                Command::new("/bin/sh")
                    .arg0(program)
                    .args(["-c", "read -r finish || exit 0"])
                    .stdin(Stdio::piped())
                    .stderr(Stdio::from(OwnedFd::from(peer)))
                    .spawn()
                    .unwrap(),
            );
            let (mut helper, control, _output) = spawn_endpoint_holder(transport, "pt-helper");
            let pid = helper.0.id();
            let server_pid = server.0.id();
            let local = socket_inode(server_pid, 2).unwrap();
            let remote = socket_inode(pid, 9).unwrap();
            let rows = format!(
                "u_str ESTAB 0 0 * {local} * {remote} users:((\"worker\",pid={server_pid},fd=2))"
            );
            let refusal = FusePeerLookup::default().refusal_with(
                pid,
                "pt-helper",
                || Some(index_peers(&rows)),
                protected_peer,
            );
            match expected_rule {
                Some(rule) => {
                    let reason = refusal.expect("agent peer must protect its helper");
                    assert!(
                        reason.contains("builtin.peer_transport") && reason.contains(rule),
                        "{reason}"
                    );
                    assert!(reason.contains(&format!("(PID {server_pid})")), "{reason}");
                }
                None => assert!(refusal.is_none(), "{refusal:?}"),
            }
            drop(server.0.stdin.take());
            drop(control);
            assert!(server.0.wait().unwrap().success());
            assert!(helper.0.wait().unwrap().success());
        }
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
        // A still-held endpoint can appear after many stale duplicated FDs.
        // Check every reported descriptor, then classify its actual holder
        // once. The inherited-holder regression covers distinct live owners.
        let duplicate_owners = (100..140)
            .map(|fd| format!("(\"dup\",pid={},fd={fd})", server.0.id()))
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

        // A stale diagnostic label cannot lend protection to an ordinary peer.
        // Nor may the plan's table survive the owner closing/replacing its FD.
        let native_available = live_peer_tools_available();
        for (command, protected) in [("ordinary", false), ("protected", true)] {
            writeln!(control, "{command}").unwrap();
            let mut acknowledged = String::new();
            output.read_line(&mut acknowledged).unwrap();
            assert_eq!(acknowledged.trim(), command);
            assert_eq!(
                lookup
                    .refusal_with(
                        pid,
                        "pt-helper",
                        || Some(index_peers(&rows)),
                        protected_peer
                    )
                    .is_some(),
                protected
            );
            if native_available {
                let actual = FusePeerLookup::default().refusal(pid, "pt-helper");
                let supervised =
                    super::super::cgroup::read_cgroup_role(server.0.id()).is_supervised_service();
                assert_eq!(
                    actual.is_some(),
                    protected || supervised,
                    "{command}: {actual:?}"
                );
                if supervised && !protected {
                    assert!(actual.unwrap().contains("supervised PID"));
                }
            }
        }
        writeln!(control, "detached").unwrap();
        let mut acknowledged = String::new();
        output.read_line(&mut acknowledged).unwrap();
        assert_eq!(acknowledged.trim(), "detached");
        let stale = lookup
            .refusal_with(
                pid,
                "pt-helper",
                || Some(index_peers(&rows)),
                protected_peer,
            )
            .unwrap();
        assert!(stale.contains("evidence incomplete"));
        assert!(!stale.contains("builtin.peer_transport"));
        if live_peer_tools_available() {
            assert!(FusePeerLookup::default()
                .refusal(pid, "pt-helper")
                .is_none());
        }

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
        let rows =
            format!("u_str ESTAB 0 0 * {local} * {remote} users:((\"peer\",pid={owner_pid},fd=9))");
        let lookup = FusePeerLookup::default();
        assert!(lookup
            .refusal_with(
                pid,
                "pt-helper",
                || Some(index_peers(&rows)),
                protected_peer
            )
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
                    || panic!("cached unknown evidence can refuse, never clear"),
                    |owner| {
                        assert_eq!(owner, owner_pid);
                        Err(reason)
                    },
                )
                .unwrap();
            assert!(refusal.contains(reason), "{refusal}");
            assert!(refusal.contains(&format!("PID {owner_pid}")));
        }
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
        // These unrelated rows still cannot establish peer protection. They
        // also cannot erase the kernel's actual anonymous socketpair evidence.
        // Real named-service and datagram allowances are exercised separately.
        for rows in [
            String::new(),
            format!("u_str ESTAB 0 0 * {remote} * {local}"),
            format!("u_dgr ESTAB 0 0 * {local} * {remote}"),
            format!("u_str LISTEN 0 0 * {local} * {remote}"),
        ] {
            let refusal = FusePeerLookup::default()
                .refusal_with(
                    pid,
                    "pt-helper",
                    || Some(index_peers(&rows)),
                    |_| panic!("no matching anonymous connected owner"),
                )
                .unwrap();
            assert!(refusal.contains("evidence incomplete"), "{rows}: {refusal}");
            assert!(!refusal.contains("builtin.peer_transport"));
        }
        let named = index_peers(&format!(
            "u_str ESTAB 0 0 /run/service.sock {local} * {remote}"
        ));
        assert!(!named.owners.contains_key(&remote));
        assert!(!named.incomplete_owners.contains(&remote));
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
        let unavailable = FusePeerLookup::default()
            .refusal_with(pid, "pt-helper", || None, protected_peer)
            .unwrap();
        assert!(unavailable.contains("evidence incomplete"));
        assert!(!unavailable.contains("builtin.peer_transport"));
        assert!(
            FusePeerLookup::default()
                .refusal_with(server.0.id(), "ssh-agent", || None, protected_peer)
                .is_none(),
            "a named local endpoint does not become an anonymous transport"
        );

        drop(control);
        drop(input);
        assert!(server.0.wait().unwrap().success());
        assert!(helper.0.wait().unwrap().success());
    }

    /// Native topology and task-aware ownership are independent of the old
    /// subprocess's padded owner-list output and of whether ss is installed.
    #[test]
    fn peer_table_resolves_owners_despite_a_wide_owner_list() {
        use std::io::{BufRead, BufReader};
        use std::os::fd::OwnedFd;
        use std::os::unix::net::UnixStream;
        use std::os::unix::process::CommandExt;
        use std::process::{Command, Stdio};

        if !live_peer_tools_available() {
            return;
        }
        let (held, transport) = UnixStream::pair().expect("socketpair");
        let mut command = Command::new("/bin/sh");
        command
            .args(["-c", "printf 'ready\\n'; read -r finish || exit 0"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::from(OwnedFd::from(held)));
        // SAFETY: pre_exec performs only async-signal-safe fcntl calls on the
        // inherited socket. The parent and its other test threads are untouched.
        unsafe {
            command.pre_exec(|| {
                for _ in 0..200 {
                    if libc::fcntl(2, libc::F_DUPFD, 10) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
        let mut server = TestChild(command.spawn().unwrap());
        let mut ready = String::new();
        BufReader::new(server.0.stdout.take().unwrap())
            .read_line(&mut ready)
            .unwrap();
        assert_eq!(ready.trim(), "ready");
        let (mut helper, input, _output) = spawn_endpoint_holder(transport, "pt-helper");
        let peer_inode = socket_inode(server.0.id(), 2).unwrap();
        let target_inode = socket_inode(helper.0.id(), 9).unwrap();
        let rows: Vec<_> = (0..60)
            .map(|_| UnixStream::pair().expect("socketpair"))
            .collect();
        let deadline = Instant::now() + Duration::from_secs(5);
        let target = TargetSockets::collect(
            Path::new(&format!("/proc/{}", helper.0.id())),
            helper.0.id(),
            deadline,
        )
        .unwrap();
        let table = read_peer_table(&target, deadline).expect("complete native peer observation");
        let owners = table
            .owners
            .get(&target_inode)
            .expect("the target's peer row is indexed");
        assert!(
            owners.iter().any(|peer| {
                peer.pid == server.0.id()
                    && peer.tid == server.0.id()
                    && peer.server_inode == peer_inode
                    && peer.fds.len() >= 201
            }),
            "{owners:?}"
        );
        drop(rows);
        drop(server.0.stdin.take());
        drop(input);
        assert!(server.0.wait().unwrap().success());
        assert!(helper.0.wait().unwrap().success());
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
    fn shared_peer_tasks_classify_once_and_recheck_every_copy_for_clearance() {
        use std::os::fd::AsRawFd;
        use std::os::unix::net::UnixStream;
        use std::sync::mpsc;

        let (server, transport) = UnixStream::pair().unwrap();
        let (mut child, control, _output) = spawn_endpoint_holder(transport, "pt-helper");
        let pid = child.0.id();
        let owner = std::process::id();
        let fd = server.as_raw_fd() as u32;
        let local = socket_inode(owner, fd).unwrap();
        let remote = socket_inode(pid, 9).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        let target =
            TargetSockets::collect(Path::new(&format!("/proc/{pid}")), pid, deadline).unwrap();
        std::thread::scope(|scope| {
            let mut workers = Vec::new();
            let mut peers = Vec::new();
            for _ in 0..3 {
                let (ready, tid) = mpsc::channel();
                let (release, hold) = mpsc::channel::<()>();
                let worker = scope.spawn(move || {
                    let task = std::fs::read_link("/proc/thread-self").unwrap();
                    ready
                        .send(task.file_name().unwrap().to_str().unwrap().parse().unwrap())
                        .unwrap();
                    let _ = hold.recv();
                });
                peers.push(fixture_peer(
                    remote,
                    local,
                    owner,
                    tid.recv().unwrap(),
                    vec![fd],
                ));
                workers.push((release, worker));
            }
            let namespace_path = directory_path(&target.directory, "ns/net");
            let table = PeerTable {
                owners: HashMap::from([(remote, peers)]),
                links: HashMap::from([(remote, PeerLink::Anonymous(local))]),
                namespace: Some(File::open(&namespace_path).unwrap()),
                ..Default::default()
            };
            let peers = &table.owners[&remote];
            let peer_refs: Vec<_> = peers.iter().collect();
            let mut calls = 0;
            let cleared = inspect_current_peers(
                &target,
                Some(&table),
                &namespace_path,
                |_| {
                    calls += 1;
                    Ok(None)
                },
                deadline,
            )
            .unwrap();
            assert!(cleared.is_empty());
            assert_eq!(calls, 1, "policy and FUSE scans are process-wide");
            let (release, worker) = workers.pop().unwrap();
            let changed = confirm_peer_tasks(
                &target,
                &peer_refs,
                |_| {
                    drop(release);
                    worker.join().unwrap();
                    Ok(None)
                },
                deadline,
            );
            assert!(changed
                .unwrap_err()
                .contains("changed during protection inspection"));

            // The two surviving copies still identify a genuinely protected owner.
            let positive = confirm_peer_tasks(
                &target,
                &peer_refs,
                |_| Ok(Some(PeerProtection::Supervised("/test.service".into()))),
                deadline,
            )
            .unwrap()
            .unwrap();
            assert!(positive.contains("/test.service"));
            drop(workers);
        });
        drop(control);
        assert!(child.0.wait().unwrap().success());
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
            |peers| {
                let peer = &peers[0];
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
            [fixture_peer(100, 200, 42, 42, vec![4])]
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
        assert_eq!(
            calls.get(),
            3,
            "each negative result observes current owners"
        );

        // Replace the server's numeric FD while retaining the original endpoint
        // through another descriptor. The old ss entry must no longer match.
        let (unrelated, _other) = UnixStream::pair().unwrap();
        // SAFETY: both FDs refer to socket endpoints owned by this test.
        assert_eq!(unsafe { libc::dup2(unrelated.as_raw_fd(), fd) }, fd);
        for name in ["ssh", "other-helper"] {
            let refusal = lookup.refusal_with(pid, name, read, mount).unwrap();
            assert!(refusal.contains("evidence incomplete"));
            assert!(!refusal.contains("builtin.fuse_transport"));
        }
        assert_eq!(
            calls.get(),
            3,
            "stale positive hints cannot clear changed endpoints"
        );
        let fresh = FusePeerLookup::default();
        let refusal = fresh
            .refusal_with(pid, "other-helper", || None, mount)
            .unwrap();
        assert!(refusal.contains("evidence incomplete"));
        assert!(!refusal.contains("builtin.fuse_transport"));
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
        let mut owner = fixture_peer(
            socket_inode(pid, 0).unwrap(),
            socket_inode(std::process::id(), peer.as_raw_fd() as u32).unwrap(),
            std::process::id(),
            std::process::id(),
            vec![peer.as_raw_fd() as u32],
        );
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
        // A previously indexed peer pointing to a different endpoint is
        // stale evidence, not a verified ordinary connection.
        let error = confirm_peer(
            &target,
            &owner,
            mount,
            Instant::now() + Duration::from_secs(5),
        )
        .unwrap_err();
        assert!(
            error.contains("changed after the ownership census"),
            "{error}"
        );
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
