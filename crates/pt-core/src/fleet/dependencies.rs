//! Positive SSH dependencies across retained host observations.
//!
//! Reversed established endpoints connect independently observed SSH owners.
//! This is historical evidence, not a synchronized distributed snapshot. Missing,
//! stale or ambiguous peers never establish abandonment or increase kill advice.

use super::ssh_scan::{scan_result_to_host_input, HostScanResult};
use crate::session::fleet::HostInput;
use chrono::{DateTime, FixedOffset};
use pt_common::{IdentityQuality, ProcessIdentity, SessionId, StartId};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};

pub const SSH_DEPENDENCY_VERSION: u32 = 1;
pub const MAX_SSH_PROCESSES: usize = 256;
pub const MAX_SSH_CONNECTIONS: usize = 2048;
pub const MAX_SSH_DESCENDANTS: usize = 4096;
pub const MAX_OBSERVATION_SKEW_SECONDS: i64 = 120;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SshRole {
    SshClient,
    SshdSession,
}

/// One established TCP socket observed in the owner's validated descriptor set.
/// Multiple owners of a shared sshd socket are retained independently.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshConnection {
    pub process: ProcessIdentity,
    pub role: SshRole,
    pub local: SocketAddr,
    pub remote: SocketAddr,
    /// Recorded census descendants. They are protective context, not proof
    /// that these children still exist or still have the same parent.
    pub descendants: Vec<ProcessIdentity>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshDependencySnapshot {
    pub version: u32,
    pub observed_at: String,
    pub complete: bool,
    pub eligible_processes: usize,
    pub inspected_processes: usize,
    pub connections: Vec<SshConnection>,
    pub unavailable: Vec<String>,
}

fn valid_identity(identity: &ProcessIdentity) -> bool {
    identity.pid.0 > 1
        && identity.quality == IdentityQuality::Full
        && identity.can_safely_revalidate()
        && StartId::parse(&identity.start_id.0).is_some()
        && identity
            .start_id
            .0
            .split(':')
            .next()
            .is_some_and(|boot| uuid::Uuid::parse_str(boot).is_ok_and(|boot| !boot.is_nil()))
        && identity
            .start_id
            .0
            .rsplit(':')
            .next()
            .and_then(|pid| pid.parse::<u32>().ok())
            == Some(identity.pid.0)
}

fn same_incarnation(left: &ProcessIdentity, right: &ProcessIdentity) -> bool {
    valid_identity(left)
        && valid_identity(right)
        && left.pid == right.pid
        && left.start_id == right.start_id
        && left.uid == right.uid
        && left.pgid.zip(right.pgid).is_none_or(|(a, b)| a == b)
        && left.sid.zip(right.sid).is_none_or(|(a, b)| a == b)
}

impl SshDependencySnapshot {
    /// Validate the bounded wire evidence before accepting an explicit remote
    /// capture request. Partial observations can establish positive matches.
    pub fn validate(&self) -> Result<(), String> {
        if self.version != SSH_DEPENDENCY_VERSION
            || DateTime::parse_from_rfc3339(&self.observed_at).is_err()
            || self.inspected_processes > self.eligible_processes
            || self.inspected_processes > MAX_SSH_PROCESSES
            || self.connections.len() > MAX_SSH_CONNECTIONS
            || self.unavailable.len() > MAX_SSH_DESCENDANTS
            || (self.complete
                && (self.inspected_processes != self.eligible_processes
                    || !self.unavailable.is_empty()))
        {
            return Err(
                "invalid SSH dependency version, clock, coverage or collection bounds".into(),
            );
        }
        let mut identities = HashMap::<u32, ProcessIdentity>::new();
        let mut owners = HashMap::new();
        let mut sockets = HashSet::new();
        let mut descendants = 0usize;
        for connection in &self.connections {
            descendants = descendants
                .checked_add(connection.descendants.len())
                .ok_or("SSH descendant count overflow")?;
            if descendants > MAX_SSH_DESCENDANTS
                || connection.local.port() == 0
                || connection.remote.port() == 0
                || !sockets.insert((
                    connection.process.pid.0,
                    connection.role,
                    connection.local,
                    connection.remote,
                ))
            {
                return Err("invalid, duplicate or oversized SSH connection evidence".into());
            }
            if owners
                .insert(connection.process.pid.0, connection.role)
                .is_some_and(|role| role != connection.role)
            {
                return Err("one SSH process has conflicting observed roles".into());
            }
            for identity in std::iter::once(&connection.process).chain(&connection.descendants) {
                if !valid_identity(identity)
                    || identities
                        .get(&identity.pid.0)
                        .is_some_and(|known| known != identity)
                {
                    return Err(
                        "SSH evidence contains weak or conflicting process incarnations".into(),
                    );
                }
                identities
                    .entry(identity.pid.0)
                    .or_insert_with(|| identity.clone());
            }
            let mut children = HashSet::new();
            if connection
                .descendants
                .iter()
                .any(|child| child.pid == connection.process.pid || !children.insert(child.pid.0))
            {
                return Err("SSH descendants repeat an owner or child identity".into());
            }
        }
        if owners.len() > self.inspected_processes {
            return Err("SSH socket owners exceed the inspected process census".into());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DependencyHostCoverage {
    pub host: String,
    pub host_id: Option<String>,
    pub observed_at: Option<String>,
    pub complete: bool,
    pub eligible_processes: usize,
    pub inspected_processes: usize,
    pub observed_connections: usize,
    pub matched_connections: usize,
    pub unavailable: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DependencySide {
    pub host: String,
    pub host_id: String,
    pub session_id: String,
    pub owners: Vec<ProcessIdentity>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshDependencyPair {
    pub client: DependencySide,
    pub server: DependencySide,
    pub client_endpoint: SocketAddr,
    pub server_endpoint: SocketAddr,
    pub observed_skew_seconds: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostDependencyProtection {
    pub host: String,
    pub host_id: String,
    pub session_id: String,
    pub processes: Vec<ProcessIdentity>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FleetDependencyReport {
    pub version: u32,
    pub coverage: Vec<DependencyHostCoverage>,
    pub pairs: Vec<SshDependencyPair>,
    pub protected: Vec<HostDependencyProtection>,
    pub limitation: String,
}

impl FleetDependencyReport {
    pub fn has_observations(&self) -> bool {
        self.coverage.iter().any(|host| host.observed_at.is_some())
    }

    pub fn protects(&self, host: &str, target: &ProcessIdentity) -> bool {
        self.protected.iter().any(|entry| {
            entry.host == host
                && entry
                    .processes
                    .iter()
                    .any(|process| same_incarnation(process, target))
        })
    }
}

struct HostEvidence {
    coverage_index: usize,
    host: String,
    host_id: String,
    session_id: String,
    observed_at: DateTime<FixedOffset>,
    snapshot: SshDependencySnapshot,
}

fn normalized_endpoint(endpoint: SocketAddr) -> Option<SocketAddr> {
    let ip = match endpoint.ip() {
        IpAddr::V6(ip) => ip
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(ip)),
        ip => ip,
    };
    let local_only = match ip {
        IpAddr::V4(ip) => ip.is_link_local() || ip.is_broadcast(),
        IpAddr::V6(ip) => ip.is_unicast_link_local(),
    };
    if endpoint.port() == 0
        || ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || local_only
    {
        None
    } else {
        Some(SocketAddr::new(ip, endpoint.port()))
    }
}

/// Recompute only from complete retained documents. No cached protection list
/// or user-editable summary can authorize a previously excluded action.
pub fn assess_scan_dependencies(results: &[HostScanResult]) -> FleetDependencyReport {
    let mut report = FleetDependencyReport {
        version: SSH_DEPENDENCY_VERSION,
        coverage: Vec::new(),
        pairs: Vec::new(),
        protected: Vec::new(),
        limitation: "Historical positive SSH endpoint and census-lineage observations; clocks are not synchronized and this is not a consistent distributed cut. Missing, unpaired or inaccessible peers do not establish abandonment. Apply still revalidates each local target.".into(),
    };
    let mut hosts = Vec::<HostEvidence>::new();
    for result in results {
        let document = result.plan.as_ref().and_then(|plan| plan.document.as_ref());
        let mut coverage = DependencyHostCoverage {
            host: result.host.clone(),
            host_id: document
                .and_then(|doc| doc["host_id"].as_str())
                .map(str::to_owned),
            observed_at: None,
            complete: false,
            eligible_processes: 0,
            inspected_processes: 0,
            observed_connections: 0,
            matched_connections: 0,
            unavailable: Vec::new(),
        };
        let parsed = document
            .ok_or_else(|| "remote plan unavailable".to_string())
            .and_then(|doc| {
                let host_id = doc["host_id"]
                    .as_str()
                    .filter(|value| !value.trim().is_empty())
                    .ok_or("SSH dependency evidence has no recorded host identity")?;
                let session_id = doc["session_id"]
                    .as_str()
                    .filter(|value| SessionId::parse(value).is_some())
                    .ok_or("SSH dependency evidence has no valid saved session identity")?;
                let snapshot: SshDependencySnapshot =
                    serde_json::from_value(doc["ssh_dependencies"].clone())
                        .map_err(|_| "SSH dependency capture is absent or malformed")?;
                snapshot.validate()?;
                let observed_at = DateTime::parse_from_rfc3339(&snapshot.observed_at)
                    .map_err(|_| "invalid SSH observation clock")?;
                Ok((
                    host_id.to_owned(),
                    session_id.to_owned(),
                    snapshot,
                    observed_at,
                ))
            });
        match parsed {
            Ok((host_id, session_id, snapshot, observed_at)) => {
                coverage.observed_at = Some(snapshot.observed_at.clone());
                coverage.complete = snapshot.complete;
                coverage.eligible_processes = snapshot.eligible_processes;
                coverage.inspected_processes = snapshot.inspected_processes;
                coverage.observed_connections = snapshot.connections.len();
                coverage.unavailable = snapshot.unavailable.clone();
                hosts.push(HostEvidence {
                    coverage_index: report.coverage.len(),
                    host: result.host.clone(),
                    host_id,
                    session_id,
                    observed_at,
                    snapshot,
                });
            }
            Err(error) => coverage.unavailable.push(error),
        }
        report.coverage.push(coverage);
    }
    let mut aliases = HashMap::<&str, usize>::new();
    for host in &hosts {
        *aliases.entry(&host.host_id).or_default() += 1;
    }
    // Group by the client's orientation. Shared sshd descriptors on one host
    // are legitimate; the same tuple attributed to distinct hosts is ambiguous.
    let mut groups = BTreeMap::<(SocketAddr, SocketAddr), Vec<(usize, usize)>>::new();
    for (host_index, host) in hosts.iter().enumerate() {
        if aliases.get(host.host_id.as_str()).copied().unwrap_or(0) != 1 {
            report.coverage[host.coverage_index].complete = false;
            report.coverage[host.coverage_index].unavailable.push(
                "multiple fleet aliases report the same actual host; dependency pairing withheld"
                    .into(),
            );
            continue;
        }
        for (connection_index, connection) in host.snapshot.connections.iter().enumerate() {
            let Some((local, remote)) =
                normalized_endpoint(connection.local).zip(normalized_endpoint(connection.remote))
            else {
                continue;
            };
            let key = match connection.role {
                SshRole::SshClient => (local, remote),
                SshRole::SshdSession => (remote, local),
            };
            groups
                .entry(key)
                .or_default()
                .push((host_index, connection_index));
        }
    }
    let mut protected = BTreeMap::<usize, BTreeMap<u32, ProcessIdentity>>::new();
    for ((client_endpoint, server_endpoint), entries) in groups {
        let clients: Vec<_> = entries
            .iter()
            .copied()
            .filter(|&(host, connection)| {
                hosts[host].snapshot.connections[connection].role == SshRole::SshClient
            })
            .collect();
        let servers: Vec<_> = entries
            .iter()
            .copied()
            .filter(|&(host, connection)| {
                hosts[host].snapshot.connections[connection].role == SshRole::SshdSession
            })
            .collect();
        let client_hosts: BTreeSet<_> = clients.iter().map(|&(host, _)| host).collect();
        let server_hosts: BTreeSet<_> = servers.iter().map(|&(host, _)| host).collect();
        if client_hosts.len() != 1 || server_hosts.len() != 1 {
            continue;
        }
        let client_index = *client_hosts.first().unwrap();
        let server_index = *server_hosts.first().unwrap();
        let client_host = &hosts[client_index];
        let server_host = &hosts[server_index];
        if client_host.host_id == server_host.host_id {
            continue;
        }
        let skew = client_host
            .observed_at
            .signed_duration_since(server_host.observed_at)
            .num_seconds()
            .abs();
        if skew > MAX_OBSERVATION_SKEW_SECONDS {
            continue;
        }
        let side = |index: usize, entries: &[(usize, usize)]| {
            let host = &hosts[index];
            let owners: BTreeMap<_, _> = entries
                .iter()
                .map(|&(_, connection)| {
                    let process = &host.snapshot.connections[connection].process;
                    (process.pid.0, process.clone())
                })
                .collect();
            DependencySide {
                host: host.host.clone(),
                host_id: host.host_id.clone(),
                session_id: host.session_id.clone(),
                owners: owners.into_values().collect(),
            }
        };
        report.pairs.push(SshDependencyPair {
            client: side(client_index, &clients),
            server: side(server_index, &servers),
            client_endpoint,
            server_endpoint,
            observed_skew_seconds: skew,
        });
        for (host_index, connection_index) in clients.into_iter().chain(servers) {
            let host = &hosts[host_index];
            let connection = &host.snapshot.connections[connection_index];
            report.coverage[host.coverage_index].matched_connections += 1;
            for process in std::iter::once(&connection.process).chain(&connection.descendants) {
                protected
                    .entry(host_index)
                    .or_default()
                    .insert(process.pid.0, process.clone());
            }
        }
    }
    report.protected = protected
        .into_iter()
        .map(|(index, processes)| {
            let host = &hosts[index];
            HostDependencyProtection {
                host: host.host.clone(),
                host_id: host.host_id.clone(),
                session_id: host.session_id.clone(),
                processes: processes.into_values().collect(),
            }
        })
        .collect();
    for coverage in &mut report.coverage {
        let unmatched = coverage
            .observed_connections
            .saturating_sub(coverage.matched_connections);
        if unmatched > 0 {
            coverage.unavailable.push(format!(
                "{unmatched} observed SSH owner/connection rows have no unambiguous cross-host match within {MAX_OBSERVATION_SKEW_SECONDS}s; peer state is unknown"));
        }
    }
    report
}

/// The fleet may only reduce host advice. Compare the exact candidate action
/// incarnation before pooling; another incarnation of the same PID is distinct.
pub fn dependency_aware_host_inputs(
    results: &[HostScanResult],
) -> (Vec<HostInput>, FleetDependencyReport) {
    let report = assess_scan_dependencies(results);
    let mut inputs: Vec<_> = results.iter().map(scan_result_to_host_input).collect();
    for (input, result) in inputs.iter_mut().zip(results) {
        let candidates = result
            .plan
            .as_ref()
            .and_then(|plan| plan.document.as_ref())
            .and_then(|doc| doc["candidates"].as_array());
        let protected: HashMap<_, _> = report
            .protected
            .iter()
            .filter(|entry| entry.host == input.host_id)
            .flat_map(|entry| &entry.processes)
            .map(|process| (process.pid.0, process))
            .collect();
        // Decode each retained candidate once. A large --max-candidates value
        // must not turn dependency reconciliation into a quadratic row scan.
        let protected_pids: HashSet<_> = candidates
            .into_iter()
            .flatten()
            .filter_map(|row| {
                let pid = row["pid"]
                    .as_u64()
                    .and_then(|pid| u32::try_from(pid).ok())?;
                let target: ProcessIdentity =
                    serde_json::from_value(row["action_target"].clone()).ok()?;
                protected
                    .get(&target.pid.0)
                    .is_some_and(|known| same_incarnation(known, &target))
                    .then_some(pid)
            })
            .collect();
        for candidate in &mut input.candidates {
            if protected_pids.contains(&candidate.pid)
                && !matches!(candidate.recommended_action.as_str(), "keep" | "spare")
            {
                candidate.recommended_action = "review".into();
            }
        }
    }
    (inputs, report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fleet::ssh_scan::{RemoteCandidate, RemotePlan};
    use serde_json::Value;

    fn identity(pid: u32) -> ProcessIdentity {
        ProcessIdentity::new(
            pid,
            StartId::from_linux(
                "11111111-2222-4333-8444-555555555555",
                1000 + u64::from(pid),
                pid,
            ),
            1000,
        )
    }

    fn observed(host: &str, role: SshRole, pid: u32) -> HostScanResult {
        let (local, remote) = match role {
            SshRole::SshClient => ("192.0.2.10:41000", "192.0.2.20:22"),
            SshRole::SshdSession => ("192.0.2.20:22", "192.0.2.10:41000"),
        };
        let snapshot = SshDependencySnapshot {
            version: SSH_DEPENDENCY_VERSION,
            observed_at: "2026-12-01T00:00:00Z".into(),
            complete: true,
            eligible_processes: 1,
            inspected_processes: 1,
            connections: vec![SshConnection {
                process: identity(pid),
                role,
                local: local.parse().unwrap(),
                remote: remote.parse().unwrap(),
                descendants: vec![identity(pid + 1)],
            }],
            unavailable: Vec::new(),
        };
        let document = serde_json::json!({
            "host_id": format!("actual-{host}"),
            "session_id": SessionId::new().0,
            "ssh_dependencies": snapshot,
            "candidates": [
                {"pid": pid, "action_target": identity(pid)},
                {"pid": pid + 1, "action_target": identity(pid + 1)},
                {"pid": pid + 2, "action_target": identity(pid + 2)}
            ]
        });
        HostScanResult {
            host: host.into(),
            success: true,
            error: None,
            duration_ms: 1,
            provenance: None,
            plan: Some(RemotePlan {
                generated_at: "2026-12-01T00:00:00Z".into(),
                pt_version: Some("test".into()),
                total_processes: 3,
                candidates: (pid..pid + 3)
                    .map(|pid| RemoteCandidate {
                        pid,
                        comm: "worker".into(),
                        classification: "abandoned".into(),
                        recommendation: "KILL".into(),
                        score: 0.99,
                    })
                    .collect(),
                document: Some(document),
            }),
        }
    }

    fn document(result: &mut HostScanResult) -> &mut Value {
        result.plan.as_mut().unwrap().document.as_mut().unwrap()
    }

    #[test]
    fn reversed_ssh_endpoints_protect_shared_owners_and_observed_workloads() {
        let client = observed("dev", SshRole::SshClient, 100);
        let mut server = observed("worker", SshRole::SshdSession, 200);
        let snapshot = &mut document(&mut server)["ssh_dependencies"];
        let mut shared = snapshot["connections"][0].clone();
        shared["process"] = serde_json::json!(identity(210));
        shared["descendants"] = serde_json::json!([identity(201), identity(211)]);
        snapshot["connections"].as_array_mut().unwrap().push(shared);
        snapshot["eligible_processes"] = serde_json::json!(2);
        snapshot["inspected_processes"] = serde_json::json!(2);
        let results = [client, server];
        let (inputs, report) = dependency_aware_host_inputs(&results);
        assert_eq!(report.pairs.len(), 1);
        assert_eq!(report.pairs[0].client.owners, [identity(100)]);
        assert_eq!(
            report.pairs[0].server.owners,
            [identity(200), identity(210)]
        );
        assert_eq!(
            report.protected[1].processes,
            [identity(200), identity(201), identity(210), identity(211)]
        );
        assert_eq!(report.coverage[1].matched_connections, 2);
        for input in inputs {
            assert_eq!(input.candidates[0].recommended_action, "review");
            assert_eq!(input.candidates[1].recommended_action, "review");
            assert_eq!(input.candidates[2].recommended_action, "kill");
            assert_eq!(input.candidates[0].score, 0.99);
        }
        assert_eq!(
            results[0].plan.as_ref().unwrap().candidates[0].recommendation,
            "KILL"
        );
        assert!(report.protects("worker", &identity(201)));
        assert!(!report.protects("dev", &identity(201)));
        let mut reused = identity(201);
        reused.start_id = StartId::from_linux("11111111-2222-4333-8444-555555555555", 9999, 201);
        assert!(!report.protects("worker", &reused));
        let mut different_owner = identity(201);
        different_owner.uid = 0;
        assert!(!report.protects("worker", &different_owner));
    }

    #[test]
    fn absent_stale_ambiguous_and_wrong_role_peers_never_increase_advice() {
        for case in [
            "absent",
            "stale",
            "ambiguous",
            "same-host",
            "same-role",
            "unavailable",
            "invalid-clock",
            "unknown-identity",
            "wrong-port",
        ] {
            let mut results = vec![
                observed("dev", SshRole::SshClient, 100),
                observed("worker", SshRole::SshdSession, 200),
            ];
            match case {
                "absent" => {
                    results.pop();
                }
                "stale" => {
                    document(&mut results[1])["ssh_dependencies"]["observed_at"] =
                        serde_json::json!("2026-12-01T00:03:00Z")
                }
                "ambiguous" => results.push(observed("another-worker", SshRole::SshdSession, 300)),
                "same-host" => {
                    document(&mut results[1])["host_id"] = serde_json::json!("actual-dev")
                }
                "same-role" => {
                    document(&mut results[1])["ssh_dependencies"]["connections"][0]["role"] =
                        serde_json::json!("ssh_client")
                }
                "unavailable" => {
                    results[1].success = false;
                    results[1].plan = None;
                }
                "invalid-clock" => {
                    document(&mut results[1])["ssh_dependencies"]["observed_at"] =
                        serde_json::json!("unknown")
                }
                "unknown-identity" => {
                    document(&mut results[1])["ssh_dependencies"]["connections"][0]["process"]
                        ["quality"] = serde_json::json!("PidOnly")
                }
                "wrong-port" => {
                    document(&mut results[1])["ssh_dependencies"]["connections"][0]["remote"] =
                        serde_json::json!("192.0.2.10:41001")
                }
                _ => unreachable!(),
            }
            let (inputs, report) = dependency_aware_host_inputs(&results);
            assert!(report.pairs.is_empty(), "{case}");
            assert!(report.protected.is_empty(), "{case}");
            assert!(
                inputs
                    .iter()
                    .flat_map(|input| &input.candidates)
                    .all(|candidate| candidate.recommended_action == "kill"
                        && candidate.score == 0.99),
                "{case}"
            );
        }
    }

    #[test]
    fn mapped_ipv4_and_partial_positive_captures_preserve_observed_pairs() {
        let client = observed("dev", SshRole::SshClient, 100);
        let mut server = observed("worker", SshRole::SshdSession, 200);
        let snapshot = &mut document(&mut server)["ssh_dependencies"];
        snapshot["connections"][0]["local"] = serde_json::json!("[::ffff:192.0.2.20]:22");
        snapshot["connections"][0]["remote"] = serde_json::json!("[::ffff:192.0.2.10]:41000");
        snapshot["complete"] = serde_json::json!(false);
        snapshot["eligible_processes"] = serde_json::json!(3);
        snapshot["unavailable"] = serde_json::json!(["another SSH owner was inaccessible"]);
        let report = assess_scan_dependencies(&[client, server]);
        assert_eq!(report.pairs.len(), 1);
        assert!(!report.coverage[1].complete);
        assert!(report.protects("worker", &identity(201)));
        for endpoint in [
            "127.0.0.1:22",
            "[::1]:22",
            "169.254.1.2:22",
            "[fe80::1]:22",
            "0.0.0.0:22",
            "224.0.0.1:22",
            "192.0.2.10:0",
        ] {
            assert!(
                normalized_endpoint(endpoint.parse().unwrap()).is_none(),
                "{endpoint}"
            );
        }
    }

    #[test]
    fn snapshot_rejects_conflicting_incarnations_and_fabricated_coverage() {
        let mut result = observed("dev", SshRole::SshClient, 100);
        let base: SshDependencySnapshot =
            serde_json::from_value(document(&mut result)["ssh_dependencies"].clone()).unwrap();
        base.validate().unwrap();
        for case in [
            "duplicate",
            "weak",
            "synthetic-full",
            "unknown-full",
            "nil-boot",
            "conflicting-child",
            "owner-as-child",
            "missing-inspection",
            "false-complete",
            "port",
            "schema",
        ] {
            let mut snapshot = base.clone();
            match case {
                "duplicate" => snapshot.connections.push(snapshot.connections[0].clone()),
                "weak" => snapshot.connections[0].process.quality = IdentityQuality::PidOnly,
                "synthetic-full" => {
                    snapshot.connections[0].process.start_id = StartId("synthetic:1100:100".into())
                }
                "unknown-full" => {
                    snapshot.connections[0].process.start_id = StartId("unknown:1100:100".into())
                }
                "nil-boot" => {
                    snapshot.connections[0].process.start_id =
                        StartId("00000000-0000-0000-0000-000000000000:1100:100".into())
                }
                "conflicting-child" => {
                    let mut conflict = identity(101);
                    conflict.uid = 0;
                    snapshot.connections[0].descendants.push(conflict);
                }
                "owner-as-child" => snapshot.connections[0].descendants.push(identity(100)),
                "missing-inspection" => snapshot.inspected_processes = 0,
                "false-complete" => snapshot.unavailable.push("denied".into()),
                "port" => snapshot.connections[0].remote.set_port(0),
                "schema" => snapshot.version = 2,
                _ => unreachable!(),
            }
            assert!(snapshot.validate().is_err(), "{case}");
        }
    }

    #[test]
    fn routed_zombie_advice_uses_the_actual_parent_incarnation() {
        let mut results = vec![
            observed("dev", SshRole::SshClient, 100),
            observed("worker", SshRole::SshdSession, 200),
        ];
        // The source row is a zombie; the intervention targets its paired SSH
        // parent. Pooling must retain the source PID while protecting the target.
        document(&mut results[1])["candidates"][2]["action_target"] =
            serde_json::json!(identity(200));
        let candidate = &mut results[1].plan.as_mut().unwrap().candidates[2];
        candidate.classification = "zombie".into();
        candidate.recommendation = "RESTART".into();
        let (inputs, _) = dependency_aware_host_inputs(&results);
        assert_eq!(inputs[1].candidates[2].pid, 202);
        assert_eq!(inputs[1].candidates[2].recommended_action, "review");
        assert_eq!(inputs[0].candidates[2].recommended_action, "kill");
        let mut different_parent = identity(200);
        different_parent.uid = 0;
        document(&mut results[1])["candidates"][2]["action_target"] =
            serde_json::json!(different_parent);
        let (inputs, _) = dependency_aware_host_inputs(&results);
        assert_eq!(inputs[1].candidates[2].recommended_action, "restart");
    }

    #[test]
    fn restored_documents_recompute_the_same_identity_bound_protection() {
        let results = vec![
            observed("dev", SshRole::SshClient, 100),
            observed("worker", SshRole::SshdSession, 200),
        ];
        let expected = assess_scan_dependencies(&results);
        let restored: Vec<HostScanResult> =
            serde_json::from_slice(&serde_json::to_vec(&results).unwrap()).unwrap();
        assert_eq!(assess_scan_dependencies(&restored), expected);
        let mut changed = restored;
        document(&mut changed[0])["candidates"][0]["action_target"] =
            serde_json::json!(identity(999));
        let (inputs, _) = dependency_aware_host_inputs(&changed);
        assert_eq!(inputs[0].candidates[0].recommended_action, "kill");
        assert_eq!(inputs[0].candidates[1].recommended_action, "review");
    }
}
