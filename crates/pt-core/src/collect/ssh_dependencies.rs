//! Bounded, identity-checked SSH endpoint observations from the full census.
//!
//! These are historical positive observations for fleet dependency protection.
//! A missing connection or peer never proves abandonment. The capture is limited
//! to the planning process's pinned network namespace; container-local tuples
//! cannot silently masquerade as host endpoints.

use super::ProcessRecord;
use crate::fleet::dependencies::{SshDependencySnapshot, SshRole, SSH_DEPENDENCY_VERSION};

fn ssh_role(comm: &str) -> Option<SshRole> {
    match std::path::Path::new(comm).file_name()?.to_str()? {
        "ssh" => Some(SshRole::SshClient),
        "sshd" | "sshd-session" => Some(SshRole::SshdSession),
        _ => None,
    }
}

/// Capture before candidate/protection/age filters, so a protected transport can
/// still establish a dependency for a remote workload. The time budget stops
/// admission between processes; individual procfs observations retain their
/// existing descriptor/table bounds rather than claiming cancellable reads.
pub fn capture_ssh_dependencies(
    processes: &[ProcessRecord],
    census_complete: bool,
) -> SshDependencySnapshot {
    #[cfg(target_os = "linux")]
    {
        use super::network::{NetworkNamespace, NetworkSnapshot};
        use std::os::unix::fs::MetadataExt;

        // Holding the namespace handle prevents inode reuse during capture.
        let namespace_handle = match std::fs::File::open("/proc/self/ns/net") {
            Ok(handle) => handle,
            Err(error) => {
                return unavailable_snapshot(
                    processes,
                    format!("cannot pin the planning network namespace: {error}",),
                )
            }
        };
        let metadata = match namespace_handle.metadata() {
            Ok(metadata) => metadata,
            Err(error) => {
                return unavailable_snapshot(
                    processes,
                    format!("cannot identify the planning network namespace: {error}",),
                )
            }
        };
        let namespace = NetworkNamespace {
            device: metadata.dev(),
            inode: metadata.ino(),
        };
        let network = NetworkSnapshot::with_limits(1, 16 * 1024 * 1024);
        capture_with(
            processes,
            census_complete,
            std::time::Duration::from_secs(2),
            |process| {
                let executable = std::fs::read_link(format!("/proc/{}/exe", process.pid.0))
                    .map_err(|error| format!("cannot inspect SSH executable: {error}"))?;
                let name = executable
                    .file_name()
                    .and_then(|name| name.to_str())
                    .ok_or("SSH executable has no usable name")?
                    .trim_end_matches(" (deleted)");
                if ssh_role(name) != ssh_role(&process.comm) {
                    return Err("census name does not match the live SSH executable".into());
                }
                // Reject another namespace before it can consume the single
                // namespace-table allowance intended for this planning host.
                let target_namespace =
                    std::fs::File::open(format!("/proc/{}/ns/net", process.pid.0))
                        .map_err(|error| format!("cannot pin SSH network namespace: {error}"))?;
                let target_metadata = target_namespace
                    .metadata()
                    .map_err(|error| format!("cannot inspect SSH network namespace: {error}"))?;
                if (NetworkNamespace {
                    device: target_metadata.dev(),
                    inode: target_metadata.ino(),
                }) != namespace
                {
                    return Err("SSH process is in a different network namespace".into());
                }
                let observation = network
                    .observe_identity(&process.identity())
                    .map_err(|error| format!("cannot bind SSH socket observation: {error}"))?;
                if observation.info.namespace != Some(namespace) {
                    return Err("SSH process is in a different or unknown network namespace".into());
                }
                Ok(observation)
            },
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = census_complete;
        unavailable_snapshot(
            processes,
            "SSH endpoint capture is currently supported only on Linux".into(),
        )
    }
}

fn unavailable_snapshot(processes: &[ProcessRecord], reason: String) -> SshDependencySnapshot {
    SshDependencySnapshot {
        version: SSH_DEPENDENCY_VERSION,
        observed_at: chrono::Utc::now().to_rfc3339(),
        complete: false,
        eligible_processes: processes
            .iter()
            .filter(|process| ssh_role(&process.comm).is_some())
            .count(),
        inspected_processes: 0,
        connections: Vec::new(),
        unavailable: vec![reason],
    }
}

#[cfg(target_os = "linux")]
fn usable_identity(process: &ProcessRecord) -> bool {
    let identity = process.identity();
    identity.pid.0 > 1
        && identity.quality == pt_common::IdentityQuality::Full
        && identity.can_safely_revalidate()
        && pt_common::StartId::parse(&identity.start_id.0).is_some()
        && identity
            .start_id
            .0
            .rsplit(':')
            .next()
            .and_then(|pid| pid.parse::<u32>().ok())
            == Some(identity.pid.0)
}

#[cfg(target_os = "linux")]
fn unavailable(snapshot: &mut SshDependencySnapshot, reason: String) {
    snapshot.complete = false;
    // An exhausted diagnostic budget must not make coverage look complete.
    if snapshot.unavailable.len() < 256 {
        snapshot.unavailable.push(reason);
    }
}

#[cfg(target_os = "linux")]
fn capture_with<F>(
    processes: &[ProcessRecord],
    census_complete: bool,
    admission_budget: std::time::Duration,
    mut observe: F,
) -> SshDependencySnapshot
where
    F: FnMut(&ProcessRecord) -> Result<super::network::NetworkObservation, String>,
{
    use crate::fleet::dependencies::{
        SshConnection, MAX_SSH_CONNECTIONS, MAX_SSH_DESCENDANTS, MAX_SSH_PROCESSES,
    };
    use std::collections::{HashMap, HashSet};

    let started = std::time::Instant::now();
    let eligible: Vec<_> = processes
        .iter()
        .enumerate()
        .filter_map(|(index, process)| ssh_role(&process.comm).map(|role| (index, role)))
        .collect();
    let mut snapshot = SshDependencySnapshot {
        version: SSH_DEPENDENCY_VERSION,
        observed_at: chrono::Utc::now().to_rfc3339(),
        complete: census_complete,
        eligible_processes: eligible.len(),
        inspected_processes: 0,
        connections: Vec::new(),
        unavailable: Vec::new(),
    };
    if !census_complete {
        unavailable(&mut snapshot, "process census has collection gaps".into());
    }
    let mut by_pid = HashMap::new();
    let mut duplicates = HashSet::new();
    for (index, process) in processes.iter().enumerate() {
        if by_pid.insert(process.pid.0, index).is_some() {
            duplicates.insert(process.pid.0);
        }
    }
    if !duplicates.is_empty() {
        unavailable(
            &mut snapshot,
            format!(
                "process census contains {} ambiguous PID identities",
                duplicates.len(),
            ),
        );
        for pid in &duplicates {
            by_pid.remove(pid);
        }
    }
    let mut children: HashMap<u32, Vec<usize>> = HashMap::new();
    for (index, process) in processes.iter().enumerate() {
        if by_pid.contains_key(&process.pid.0) {
            children.entry(process.ppid.0).or_default().push(index);
        }
    }

    let mut descendant_visits = 0;
    let mut emitted_descendants = 0;
    let mut seen_connections = HashSet::new();
    for (index, role) in eligible {
        if snapshot.inspected_processes >= MAX_SSH_PROCESSES
            || snapshot.connections.len() >= MAX_SSH_CONNECTIONS
            || started.elapsed() >= admission_budget
        {
            unavailable(
                &mut snapshot,
                "SSH process observation budget exhausted".into(),
            );
            break;
        }
        let process = &processes[index];
        snapshot.inspected_processes += 1;
        if duplicates.contains(&process.pid.0) || !usable_identity(process) {
            unavailable(
                &mut snapshot,
                format!(
                    "PID {} has no unique complete birth identity",
                    process.pid.0
                ),
            );
            continue;
        }
        let observation = match observe(process) {
            Ok(observation) => observation,
            Err(error) => {
                unavailable(&mut snapshot, format!("PID {}: {error}", process.pid.0));
                continue;
            }
        };
        if observation.info.namespace.is_none() {
            unavailable(
                &mut snapshot,
                format!("PID {} has no checked network namespace", process.pid.0),
            );
            continue;
        }
        // The daemon may briefly retain accepted descriptors while forking.
        // It is not a session owner: attributing its whole tree would include
        // unrelated logins. Session children no longer own the listening socket.
        if role == SshRole::SshdSession
            && observation
                .info
                .tcp_connections
                .iter()
                .any(|connection| connection.state == super::network::TcpState::Listen)
        {
            continue;
        }
        for reason in observation.unavailable {
            unavailable(&mut snapshot, format!("PID {}: {reason}", process.pid.0));
        }
        let established: Vec<_> = observation
            .info
            .tcp_connections
            .iter()
            .filter(|connection| connection.state == super::network::TcpState::Established)
            .collect();
        if established.is_empty() {
            continue;
        }
        let (descendants, lineage_gaps) =
            collect_descendants(index, processes, &children, &mut descendant_visits);
        for reason in lineage_gaps {
            unavailable(&mut snapshot, reason);
        }
        for connection in established {
            if snapshot.connections.len() >= MAX_SSH_CONNECTIONS {
                unavailable(
                    &mut snapshot,
                    "SSH connection observation budget exhausted".into(),
                );
                break;
            }
            let endpoints = (|| {
                let local = std::net::SocketAddr::new(
                    connection
                        .local_addr
                        .parse()
                        .map_err(|_| "invalid local IP address")?,
                    connection.local_port,
                );
                let remote = std::net::SocketAddr::new(
                    connection
                        .remote_addr
                        .parse()
                        .map_err(|_| "invalid remote IP address")?,
                    connection.remote_port,
                );
                if local.port() == 0 || remote.port() == 0 {
                    return Err("established SSH endpoint has a zero port");
                }
                Ok((local, remote))
            })();
            let (local, remote) = match endpoints {
                Ok(endpoints) => endpoints,
                Err(error) => {
                    unavailable(&mut snapshot, format!("PID {}: {error}", process.pid.0));
                    continue;
                }
            };
            if !seen_connections.insert((process.pid.0, role, local, remote)) {
                continue;
            }
            let remaining = MAX_SSH_DESCENDANTS.saturating_sub(emitted_descendants);
            let retained: Vec<_> = descendants.iter().take(remaining).cloned().collect();
            if retained.len() < descendants.len() {
                unavailable(
                    &mut snapshot,
                    "SSH descendant output budget exhausted".into(),
                );
            }
            emitted_descendants += retained.len();
            snapshot.connections.push(SshConnection {
                process: process.identity(),
                role,
                local,
                remote,
                descendants: retained,
            });
        }
    }
    snapshot
}

/// Visit the original census tree once per observed owner, with a shared bound
/// across owners. No argv is retained. Unknown births, impossible parent ages
/// and cycles cannot establish descendants of a recorded session.
#[cfg(target_os = "linux")]
fn collect_descendants(
    root: usize,
    processes: &[ProcessRecord],
    children: &std::collections::HashMap<u32, Vec<usize>>,
    visits: &mut usize,
) -> (Vec<pt_common::ProcessIdentity>, Vec<String>) {
    use crate::fleet::dependencies::MAX_SSH_DESCENDANTS;
    use std::collections::{HashSet, VecDeque};

    let mut result = Vec::new();
    let mut unavailable = Vec::new();
    let mut queue = VecDeque::new();
    let mut seen = HashSet::from([processes[root].pid.0]);
    queue.push_back(root);
    while let Some(parent_index) = queue.pop_front() {
        let parent = &processes[parent_index];
        for &index in children.get(&parent.pid.0).into_iter().flatten() {
            if *visits >= MAX_SSH_DESCENDANTS {
                unavailable.push(format!(
                    "PID {} descendant traversal budget exhausted",
                    processes[root].pid.0
                ));
                return (result, unavailable);
            }
            *visits += 1;
            let child = &processes[index];
            if !seen.insert(child.pid.0) {
                unavailable.push(format!("PID {} has cyclic census ancestry", child.pid.0));
                // A unique-PID tree can reach a cycle from this root only if
                // the root participates in it. Withhold the whole lineage;
                // the independently observed transport owner remains usable.
                return (Vec::new(), unavailable);
            }
            if !usable_identity(child) || child.start_time_unix < parent.start_time_unix {
                unavailable.push(format!(
                    "PID {} has unverified census parentage",
                    child.pid.0
                ));
                continue;
            }
            result.push(child.identity());
            queue.push_back(index);
        }
    }
    (result, unavailable)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::collect::network::{
        NetworkInfo, NetworkNamespace, NetworkObservation, TcpConnection, TcpState,
    };
    use crate::collect::ProcessState;
    use crate::fleet::dependencies::{MAX_SSH_DESCENDANTS, MAX_SSH_PROCESSES};
    use pt_common::{ProcessId, StartId};
    use std::time::Duration;

    fn process(pid: u32, parent: u32, comm: &str) -> ProcessRecord {
        ProcessRecord {
            pid: ProcessId(pid),
            ppid: ProcessId(parent),
            uid: 1000,
            user: "test".into(),
            pgid: Some(pid),
            sid: Some(pid),
            start_id: StartId::from_linux(
                "11111111-2222-4333-8444-555555555555",
                u64::from(pid),
                pid,
            ),
            comm: comm.into(),
            cmd: format!("{comm} private-command-argument"),
            state: ProcessState::Sleeping,
            cpu_percent: 0.0,
            rss_bytes: 0,
            vsz_bytes: 0,
            tty: None,
            start_time_unix: 1_700_000_000,
            elapsed: Duration::from_secs(100),
            source: "quick_scan".into(),
            container_info: None,
        }
    }

    fn network(state: TcpState) -> NetworkObservation {
        NetworkObservation {
            info: NetworkInfo {
                namespace: Some(NetworkNamespace {
                    device: 1,
                    inode: 2,
                }),
                tcp_connections: vec![TcpConnection {
                    local_addr: "192.0.2.10".into(),
                    local_port: 22,
                    remote_addr: "192.0.2.20".into(),
                    remote_port: 55000,
                    state,
                    inode: 42,
                    is_ipv6: false,
                    tx_queue: 0,
                    rx_queue: 0,
                }],
                ..Default::default()
            },
            unavailable: Vec::new(),
        }
    }

    #[test]
    fn protected_and_young_census_members_remain_available_for_dependency_capture() {
        let mut records = vec![
            process(100, 1, "sshd"),
            process(101, 100, "bash"),
            process(102, 101, "cargo"),
            process(103, 102, "rustc"),
            process(104, 1, "unrelated"),
        ];
        records[3].elapsed = Duration::ZERO;
        let mut inspected = Vec::new();
        let snapshot = capture_with(&records, true, Duration::from_secs(60), |record| {
            inspected.push(record.pid.0);
            Ok(network(TcpState::Established))
        });
        snapshot.validate().unwrap();
        assert!(snapshot.complete);
        assert_eq!(inspected, [100]);
        assert_eq!(snapshot.connections.len(), 1);
        assert_eq!(
            snapshot.connections[0]
                .descendants
                .iter()
                .map(|identity| identity.pid.0)
                .collect::<Vec<_>>(),
            [101, 102, 103]
        );
        assert!(!serde_json::to_string(&snapshot)
            .unwrap()
            .contains("private-command-argument"));
    }

    #[test]
    fn listeners_and_nonestablished_sockets_do_not_imply_remote_work() {
        let records = vec![
            process(100, 1, "sshd"),
            process(101, 100, "sshd-session"),
            process(102, 1, "ssh"),
        ];
        let snapshot = capture_with(&records, true, Duration::from_secs(60), |process| {
            if process.pid.0 == 100 {
                let mut observation = network(TcpState::Listen);
                observation.info.tcp_connections.push(
                    network(TcpState::Established)
                        .info
                        .tcp_connections
                        .remove(0),
                );
                Ok(observation)
            } else {
                Ok(network(TcpState::CloseWait))
            }
        });
        snapshot.validate().unwrap();
        assert!(snapshot.complete);
        assert!(snapshot.connections.is_empty());
        assert_eq!(snapshot.inspected_processes, 3);
    }

    #[test]
    fn partial_network_and_identity_failures_preserve_only_observed_positive_connections() {
        let records = vec![
            process(100, 1, "ssh"),
            process(101, 1, "sshd-session"),
            process(102, 1, "ssh"),
        ];
        let snapshot = capture_with(
            &records,
            true,
            Duration::from_secs(60),
            |process| match process.pid.0 {
                100 => {
                    let mut observed = network(TcpState::Established);
                    observed
                        .unavailable
                        .push("unclassified socket descriptor".into());
                    Ok(observed)
                }
                101 => Err("birth identity changed".into()),
                _ => {
                    let mut observed = network(TcpState::Established);
                    observed.info.namespace = None;
                    Ok(observed)
                }
            },
        );
        snapshot.validate().unwrap();
        assert!(!snapshot.complete);
        assert_eq!(snapshot.connections.len(), 1);
        assert_eq!(snapshot.connections[0].process.pid.0, 100);
        assert_eq!(snapshot.unavailable.len(), 3);
    }

    #[test]
    fn invalid_duplicate_and_cyclic_lineage_cannot_expand_session_protection() {
        let mut records = vec![
            process(100, 102, "sshd-session"),
            process(101, 100, "bash"),
            process(102, 101, "cargo"),
            process(103, 100, "unknown"),
            process(104, 103, "rustc"),
            process(105, 100, "duplicate"),
            process(105, 100, "duplicate"),
            process(106, 100, "adopted"),
        ];
        records[3].start_id = StartId("unknown".into());
        records[7].start_time_unix -= 1;
        let snapshot = capture_with(&records, true, Duration::from_secs(60), |_| {
            Ok(network(TcpState::Established))
        });
        snapshot.validate().unwrap();
        assert!(!snapshot.complete);
        assert!(snapshot.connections[0].descendants.is_empty());
        assert!(snapshot
            .unavailable
            .iter()
            .any(|reason| reason.contains("cyclic")));
    }

    #[test]
    fn admission_limits_and_incomplete_census_never_report_complete_coverage() {
        let records: Vec<_> = (0..MAX_SSH_PROCESSES + 1)
            .map(|index| process(100 + index as u32, 1, "ssh"))
            .collect();
        let timed_out = capture_with(&records, true, Duration::ZERO, |_| {
            panic!("zero budget cannot inspect a process")
        });
        timed_out.validate().unwrap();
        assert!(!timed_out.complete);
        assert_eq!(timed_out.inspected_processes, 0);
        let limited = capture_with(&records, true, Duration::from_secs(60), |_| {
            Ok(network(TcpState::Established))
        });
        limited.validate().unwrap();
        assert!(!limited.complete);
        assert_eq!(limited.inspected_processes, MAX_SSH_PROCESSES);
        let missing = capture_with(&[], false, Duration::from_secs(60), |_| {
            panic!("empty census")
        });
        missing.validate().unwrap();
        assert!(!missing.complete);
    }

    #[test]
    fn inherited_connections_and_large_descendant_sets_stay_within_wire_bounds() {
        let mut records = vec![process(100, 1, "sshd-session")];
        records.extend(
            (0..MAX_SSH_DESCENDANTS + 1).map(|index| process(200 + index as u32, 100, "worker")),
        );
        let snapshot = capture_with(&records, true, Duration::from_secs(60), |_| {
            let mut observed = network(TcpState::Established);
            let duplicate = observed.info.tcp_connections[0].clone();
            observed.info.tcp_connections.push(duplicate);
            let mut another = observed.info.tcp_connections[0].clone();
            another.remote_port += 1;
            observed.info.tcp_connections.push(another);
            Ok(observed)
        });
        snapshot.validate().unwrap();
        assert!(!snapshot.complete);
        assert_eq!(snapshot.connections.len(), 2);
        assert_eq!(
            snapshot
                .connections
                .iter()
                .map(|connection| connection.descendants.len())
                .sum::<usize>(),
            MAX_SSH_DESCENDANTS
        );
        assert_eq!(
            snapshot.connections[0].descendants.len(),
            MAX_SSH_DESCENDANTS
        );
        assert!(snapshot.connections[1].descendants.is_empty());
    }

    #[test]
    fn known_executable_names_are_exact_and_unknown_names_do_not_gain_ssh_roles() {
        for name in ["ssh", "/usr/bin/ssh"] {
            assert_eq!(ssh_role(name), Some(SshRole::SshClient));
        }
        for name in ["sshd", "sshd-session", "/usr/sbin/sshd"] {
            assert_eq!(ssh_role(name), Some(SshRole::SshdSession));
        }
        for name in ["ssh-agent", "sshfs", "autossh", "sshd-auth", "my-ssh", ""] {
            assert_eq!(ssh_role(name), None);
        }
    }
}
