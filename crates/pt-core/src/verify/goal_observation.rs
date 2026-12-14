//! Run-bound observations for process, descriptor, port and disk goals.
//!
//! These supplemental readings surround the saved resource windows. They never
//! replace their host CPU or memory evidence, and never store a goal verdict.

use super::relief::{ResourceDelta, ResourceEvidenceBinding, ResourceObservation};
use super::relief_store::{ensure_action_directory, no_follow, MAX_RESOURCE_ARTIFACTS};
use crate::collect::disk::{DiskMountIdentity, DiskMountObservation};
use crate::collect::pressure::Unavailable;
use crate::decision::goal_progress::MetricSnapshot;
use crate::plan::Plan;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

pub const GOAL_OBSERVATION_SCHEMA_VERSION: u32 = 1;
pub const MAX_GOAL_OBSERVATION_BYTES: u64 = 1024 * 1024;
const MAX_GOAL_REPLAY_BYTES: u64 = 8 * MAX_GOAL_OBSERVATION_BYTES;
const MAX_ACTION_DIRECTORY_ENTRIES: usize = 4096;
const MAX_READ_NS: u64 = super::relief::MAX_RESOURCE_WINDOW_MS * 1_000_000;
const ARTIFACT_PREFIX: &str = "goal_observations-";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileIdentity {
    pub device: u64,
    pub inode: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GoalObservationClock {
    pub boot_id: String,
    pub monotonic_start_ns: u64,
    pub monotonic_end_ns: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessCensusScope {
    pub pid_namespace: FileIdentity,
    pub mount_namespace: FileIdentity,
    pub procfs: FileIdentity,
    pub effective_uid: u32,
    pub include_kernel_threads: bool,
}

impl ProcessCensusScope {
    fn valid(&self) -> bool {
        self.pid_namespace.inode > 0
            && self.mount_namespace.inode > 0
            && self.procfs.inode > 0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestedPortObservation {
    pub port: u16,
    /// Positive occupancy survives a partial census. Absence requires a
    /// complete census; a missing requested-port row is always unknown.
    pub occupied: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GoalObservationSnapshot {
    pub clock: GoalObservationClock,
    pub process_scope: Option<ProcessCensusScope>,
    pub process_count: Option<u64>,
    pub total_fds: Option<u64>,
    pub network_namespace: Option<FileIdentity>,
    pub ports_complete: bool,
    pub ports: Vec<RequestedPortObservation>,
    pub disk_space: Option<DiskMountObservation>,
}

#[derive(Debug, Clone, Default)]
pub struct GoalObservationScope {
    pub include_kernel_threads: bool,
    pub requested_ports: BTreeSet<u16>,
    pub disk_mount: Option<DiskMountIdentity>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GoalObservationArtifact {
    pub schema_version: u32,
    pub session_id: String,
    pub plan_id: String,
    pub plan_sha256: String,
    pub run_id: String,
    pub action_ids: Vec<String>,
    pub before: GoalObservationSnapshot,
    pub after: GoalObservationSnapshot,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReplayedGoalObservations {
    pub run_id: String,
    /// Scope-invalid readings have been cleared independently of other metrics.
    pub before: GoalObservationSnapshot,
    pub after: GoalObservationSnapshot,
    pub unavailable: Vec<Unavailable>,
}

impl ReplayedGoalObservations {
    pub fn after_port_occupied(&self, port: u16) -> Option<bool> {
        let mut rows = self.after.ports.iter().filter(|row| row.port == port);
        let row = rows.next()?;
        if rows.next().is_some() {
            return None;
        }
        row.occupied
    }
}

#[derive(Debug, Serialize)]
pub struct RejectedGoalObservation {
    pub artifact_file: String,
    pub reason: String,
}

#[derive(Debug, Default, Serialize)]
pub struct GoalObservationReplayReport {
    pub runs: Vec<ReplayedGoalObservations>,
    pub rejected: Vec<RejectedGoalObservation>,
    pub unavailable: Vec<Unavailable>,
}

#[derive(Debug)]
struct ClockReading {
    boot_id: String,
    monotonic_ns: u64,
}

/// Keep one set of scope witnesses open across both censuses. Reusing the guard
/// avoids adding another three observer descriptors to the after FD count.
#[derive(Debug)]
pub struct GoalObservationCapture {
    start: Result<ClockReading, String>,
    scope: Option<ProcessCensusScope>,
    scope_matches_start: bool,
    _witnesses: Vec<File>,
}

impl GoalObservationCapture {
    pub fn begin(include_kernel_threads: bool) -> Self {
        let start = read_clock();
        let (scope, witnesses) = match read_process_scope(include_kernel_threads) {
            Ok((scope, witnesses)) => (Some(scope), witnesses),
            Err(_) => (None, Vec::new()),
        };
        Self {
            start,
            scope_matches_start: scope.is_some(),
            scope,
            _witnesses: witnesses,
        }
    }

    /// Begin the after census without changing the pinned witness population.
    pub fn restart(&mut self) {
        self.start = read_clock();
        self.scope_matches_start = self.scope_matches_current();
    }

    fn scope_matches_current(&self) -> bool {
        self.scope.as_ref().is_some_and(|expected| {
            read_process_scope(expected.include_kernel_threads)
                .is_ok_and(|(observed, _)| observed == *expected)
        })
    }

    pub fn finish(
        &self,
        metrics: &MetricSnapshot,
        network_namespace: Option<FileIdentity>,
        ports_complete: bool,
        ports: Vec<RequestedPortObservation>,
    ) -> Result<GoalObservationSnapshot, String> {
        let start = self.start.as_ref().map_err(Clone::clone)?;
        let scope_matches = self.scope_matches_start && self.scope_matches_current();
        let end = read_clock()?;
        if start.boot_id != end.boot_id || end.monotonic_ns < start.monotonic_ns {
            return Err("goal observation boot or monotonic clock changed during collection".into());
        }
        Ok(GoalObservationSnapshot {
            clock: GoalObservationClock {
                boot_id: start.boot_id.clone(),
                monotonic_start_ns: start.monotonic_ns,
                monotonic_end_ns: end.monotonic_ns,
            },
            process_scope: self.scope.clone().filter(|_| scope_matches),
            process_count: metrics.process_count,
            total_fds: metrics.total_fds,
            network_namespace,
            ports_complete,
            ports,
            disk_space: metrics.disk_space.clone(),
        })
    }
}

#[cfg(target_os = "linux")]
fn read_clock() -> Result<ClockReading, String> {
    let boot_id = fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map_err(|error| error.to_string())?
        .trim()
        .to_string();
    if !canonical_uuid(&boot_id) {
        return Err("goal observation requires a valid kernel boot UUID".into());
    }
    Ok(ClockReading {
        boot_id,
        monotonic_ns: super::relief::boot_clock_ns()?,
    })
}

#[cfg(not(target_os = "linux"))]
fn read_clock() -> Result<ClockReading, String> {
    Err("boot-bound supplemental goal observations currently require Linux".into())
}

#[cfg(target_os = "linux")]
fn read_process_scope(
    include_kernel_threads: bool,
) -> Result<(ProcessCensusScope, Vec<File>), String> {
    use std::os::unix::fs::MetadataExt;
    let mut files = Vec::with_capacity(3);
    let mut identities = Vec::with_capacity(3);
    for path in ["/proc/self/ns/pid", "/proc/self/ns/mnt", "/proc"] {
        let file = File::open(path).map_err(|error| error.to_string())?;
        let metadata = file.metadata().map_err(|error| error.to_string())?;
        if path == "/proc" && !metadata.is_dir() {
            return Err("process census scope is not a procfs directory".into());
        }
        identities.push(FileIdentity {
            device: metadata.dev(),
            inode: metadata.ino(),
        });
        files.push(file);
    }
    Ok((
        ProcessCensusScope {
            pid_namespace: identities[0],
            mount_namespace: identities[1],
            procfs: identities[2],
            // SAFETY: geteuid has no arguments and reads the caller's effective UID.
            effective_uid: unsafe { libc::geteuid() },
            include_kernel_threads,
        },
        files,
    ))
}

#[cfg(not(target_os = "linux"))]
fn read_process_scope(
    _include_kernel_threads: bool,
) -> Result<(ProcessCensusScope, Vec<File>), String> {
    Err("a pinned procfs process census scope is unavailable on this platform".into())
}

fn canonical_uuid(value: &str) -> bool {
    uuid::Uuid::parse_str(value).is_ok_and(|id| !id.is_nil() && id.to_string() == value)
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn note(errors: &mut Vec<Unavailable>, source: &str, reason: impl Into<String>) {
    let error = Unavailable {
        source: source.into(),
        reason: reason.into(),
    };
    if !errors.contains(&error) {
        errors.push(error);
    }
}

fn validate_binding<'a>(
    artifact: &GoalObservationArtifact,
    plan: &Plan,
    plan_sha256: &str,
    resource: &'a ResourceDelta,
    current: Option<&ResourceObservation>,
) -> Result<&'a ResourceEvidenceBinding, String> {
    if artifact.schema_version != GOAL_OBSERVATION_SCHEMA_VERSION
        || artifact.session_id != plan.session_id
        || artifact.plan_id != plan.plan_id
        || artifact.session_id.is_empty()
        || artifact.plan_id.is_empty()
        || !valid_digest(&artifact.plan_sha256)
        || !valid_digest(plan_sha256)
        || !artifact.plan_sha256.eq_ignore_ascii_case(plan_sha256)
    {
        return Err("goal observations do not match the complete canonical plan".into());
    }
    let binding = resource
        .binding
        .as_ref()
        .filter(|_| {
            resource.comparable && resource.before_window.complete && resource.after_window.complete
        })
        .ok_or("goal observations require a validated comparable resource run")?;
    if artifact.run_id != binding.run_id
        || !canonical_uuid(&artifact.run_id)
        || !canonical_uuid(&binding.boot_id)
    {
        return Err("goal observations do not bind this resource run and boot".into());
    }
    let action_ids: HashSet<_> = artifact.action_ids.iter().map(String::as_str).collect();
    let expected_ids: HashSet<_> = binding.action_ids.iter().map(String::as_str).collect();
    if action_ids.is_empty()
        || action_ids.len() != artifact.action_ids.len()
        || expected_ids.len() != binding.action_ids.len()
        || action_ids != expected_ids
        || action_ids.len() > plan.actions.len()
        || action_ids
            .iter()
            .any(|id| !plan.actions.iter().any(|action| action.action_id == *id))
    {
        return Err("goal observations do not match the exact executed action set".into());
    }
    let bounds = binding
        .observation_bounds
        .ok_or("resource run has no validated monotonic observation bounds")?;
    if bounds.before_first_start_ns > bounds.before_last_end_ns
        || bounds.after_first_start_ns > bounds.after_last_end_ns
        || bounds.before_last_end_ns > bounds.after_first_start_ns
        || bounds.before_last_end_ns >= bounds.after_last_end_ns
    {
        return Err("resource observation bounds are unordered".into());
    }
    for snapshot in [&artifact.before, &artifact.after] {
        let clock = &snapshot.clock;
        if clock.boot_id != binding.boot_id
            || clock.monotonic_start_ns > clock.monotonic_end_ns
            || clock.monotonic_end_ns - clock.monotonic_start_ns > MAX_READ_NS
            || snapshot.ports.len() > usize::from(u16::MAX)
        {
            return Err("goal observation has an invalid boot, read interval or port bound".into());
        }
    }
    if artifact.before.clock.monotonic_end_ns > bounds.before_first_start_ns
        || artifact.after.clock.monotonic_start_ns < bounds.after_last_end_ns
    {
        return Err("goal observations do not surround the saved execution resource windows".into());
    }
    if let Some(current) = current {
        let current_start = current
            .monotonic_start_ns
            .ok_or("current boot clock is unavailable")?;
        if current.boot_id.as_deref() != Some(binding.boot_id.as_str())
            || current
                .monotonic_end_ns
                .is_none_or(|end| end < current_start)
            || artifact.after.clock.monotonic_end_ns > current_start
        {
            return Err("goal observations belong to another boot or a future timeline".into());
        }
    }
    Ok(binding)
}

fn replay_artifact(
    artifact: &GoalObservationArtifact,
    plan: &Plan,
    plan_sha256: &str,
    resource: &ResourceDelta,
    current: Option<&ResourceObservation>,
    scope: &GoalObservationScope,
) -> Result<ReplayedGoalObservations, String> {
    let binding = validate_binding(artifact, plan, plan_sha256, resource, current)?;
    let mut before = artifact.before.clone();
    let mut after = artifact.after.clone();
    let mut unavailable = Vec::new();
    let process_scope_matches = before
        .process_scope
        .as_ref()
        .zip(after.process_scope.as_ref())
        .is_some_and(|(a, b)| {
            a == b && a.valid() && a.include_kernel_threads == scope.include_kernel_threads
        });
    if !process_scope_matches {
        before.process_count = None;
        after.process_count = None;
        before.total_fds = None;
        after.total_fds = None;
        note(
            &mut unavailable,
            "goal_process_scope",
            "matching complete PID namespace, procfs, observer UID and canonical process-census scope are unavailable",
        );
    }
    for snapshot in [&mut before, &mut after] {
        if snapshot
            .process_count
            .is_some_and(|count| count > u64::from(u32::MAX))
        {
            snapshot.process_count = None;
            note(
                &mut unavailable,
                "goal_process_count",
                "process census exceeds the PID count range",
            );
        }
    }
    let network_matches = before
        .network_namespace
        .zip(after.network_namespace)
        .is_some_and(|(a, b)| a == b && a.inode > 0);
    if !scope.requested_ports.is_empty() && !network_matches {
        note(
            &mut unavailable,
            "goal_port_scope",
            "matching pinned network namespaces are unavailable for the saved port observations",
        );
    }
    for snapshot in [&mut before, &mut after] {
        let mut counts = BTreeMap::new();
        for row in &snapshot.ports {
            *counts.entry(row.port).or_insert(0_usize) += 1;
        }
        for row in &mut snapshot.ports {
            if !network_matches
                || row.port == 0
                || !scope.requested_ports.contains(&row.port)
                || counts[&row.port] != 1
            {
                row.occupied = None;
                if scope.requested_ports.contains(&row.port) {
                    note(
                        &mut unavailable,
                        "goal_ports",
                        "requested-port evidence has a missing namespace or duplicate row",
                    );
                }
            } else if row.occupied == Some(false) && !snapshot.ports_complete {
                row.occupied = None;
                note(
                    &mut unavailable,
                    "goal_ports",
                    "a partial port census cannot establish absence",
                );
            }
        }
        for port in &scope.requested_ports {
            if !counts.contains_key(port) {
                note(
                    &mut unavailable,
                    "goal_ports",
                    format!("requested port {port} has no saved observation"),
                );
            }
        }
    }
    for snapshot in [&mut before, &mut after] {
        if let Some(disk) = &snapshot.disk_space {
            if scope.disk_mount.as_ref() != Some(&disk.identity)
                || disk.identity.boot_id != binding.boot_id
                || disk.validate_capacity().is_err()
            {
                snapshot.disk_space = None;
                note(
                    &mut unavailable,
                    "goal_disk_scope",
                    "disk observation lacks valid capacity on the canonical planned mount and boot",
                );
            }
        }
    }
    if before
        .disk_space
        .as_ref()
        .zip(after.disk_space.as_ref())
        .is_some_and(|(a, b)| a.total_bytes != b.total_bytes)
    {
        before.disk_space = None;
        after.disk_space = None;
        note(
            &mut unavailable,
            "goal_disk_capacity",
            "filesystem capacity changed across the saved goal observations",
        );
    }
    Ok(ReplayedGoalObservations {
        run_id: artifact.run_id.clone(),
        before,
        after,
        unavailable,
    })
}

/// Save supplemental evidence once for this validated run. Raw unavailable
/// readings are retained; replay clears only metrics whose scopes are invalid.
pub fn persist_goal_observations(
    action_dir: &Path,
    plan: &Plan,
    plan_sha256: &str,
    resource: &ResourceDelta,
    before: GoalObservationSnapshot,
    after: GoalObservationSnapshot,
    scope: &GoalObservationScope,
) -> Result<PathBuf, String> {
    let binding = resource
        .binding
        .as_ref()
        .ok_or("resource run is not bound")?;
    let artifact = GoalObservationArtifact {
        schema_version: GOAL_OBSERVATION_SCHEMA_VERSION,
        session_id: plan.session_id.clone(),
        plan_id: plan.plan_id.clone(),
        plan_sha256: plan_sha256.into(),
        run_id: binding.run_id.clone(),
        action_ids: binding.action_ids.clone(),
        before,
        after,
    };
    replay_artifact(&artifact, plan, plan_sha256, resource, None, scope)?;
    let mut bytes = serde_json::to_vec(&artifact).map_err(|error| error.to_string())?;
    bytes.push(b'\n');
    if bytes.len() as u64 > MAX_GOAL_OBSERVATION_BYTES {
        return Err("goal observation artifact exceeds its bounded byte limit".into());
    }
    ensure_action_directory(action_dir, true)?;
    let path = action_dir.join(format!("{ARTIFACT_PREFIX}{}.json", artifact.run_id));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    no_follow(&mut options);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&path).map_err(|error| error.to_string())?;
    file.write_all(&bytes).map_err(|error| error.to_string())?;
    file.sync_all().map_err(|error| error.to_string())?;
    Ok(path)
}

fn filename_run_id(name: &str) -> Option<&str> {
    let id = name.strip_prefix(ARTIFACT_PREFIX)?.strip_suffix(".json")?;
    canonical_uuid(id).then_some(id)
}

fn reject(report: &mut GoalObservationReplayReport, file: &str, reason: impl Into<String>) {
    report.rejected.push(RejectedGoalObservation {
        artifact_file: file.into(),
        reason: reason.into(),
    });
}

/// Replay only sidecars for already validated resource runs. Current host data
/// supplies boot/time validation, never replacements for historical readings.
pub fn load_goal_observations(
    action_dir: &Path,
    plan: &Plan,
    plan_sha256: &str,
    resources: &[ResourceDelta],
    current: &ResourceObservation,
    scope: &GoalObservationScope,
) -> GoalObservationReplayReport {
    let mut report = GoalObservationReplayReport::default();
    if !valid_digest(plan_sha256) || resources.len() > MAX_RESOURCE_ARTIFACTS {
        note(
            &mut report.unavailable,
            "goal_observations",
            "a complete plan digest and bounded validated resource history are required",
        );
        return report;
    }
    let mut by_run = BTreeMap::new();
    for resource in resources {
        if let Some(binding) = &resource.binding {
            if by_run.insert(binding.run_id.as_str(), resource).is_some() {
                note(
                    &mut report.unavailable,
                    "goal_observations",
                    "resource history repeats a run ID; no ambiguous supplemental history was selected",
                );
                return report;
            }
        }
    }
    if by_run.is_empty() {
        note(
            &mut report.unavailable,
            "goal_observations",
            "no validated execution resource runs are available",
        );
        return report;
    }
    if let Err(reason) = ensure_action_directory(action_dir, false) {
        note(&mut report.unavailable, "goal_observations", reason);
        return report;
    }
    let entries = match fs::read_dir(action_dir) {
        Ok(entries) => entries,
        Err(error) => {
            note(&mut report.unavailable, "goal_observations", error.to_string());
            return report;
        }
    };
    let mut candidates = Vec::new();
    let mut seen_runs = HashSet::new();
    let mut candidate_count = 0;
    let mut declared_bytes = 0_u64;
    for (index, entry) in entries.enumerate() {
        if index >= MAX_ACTION_DIRECTORY_ENTRIES {
            note(
                &mut report.unavailable,
                "goal_observations",
                "action directory exceeds the bounded inspection count; no partial goal history was selected",
            );
            return report;
        }
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                note(&mut report.unavailable, "goal_observations", error.to_string());
                continue;
            }
        };
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if !name.starts_with(ARTIFACT_PREFIX) {
            continue;
        }
        candidate_count += 1;
        if candidate_count > MAX_RESOURCE_ARTIFACTS {
            note(
                &mut report.unavailable,
                "goal_observations",
                "too many goal observation artifacts; no partial history was selected",
            );
            return report;
        }
        let Some(run_id) = filename_run_id(&name) else {
            reject(
                &mut report,
                &name,
                "goal artifact filename lacks a canonical run UUID",
            );
            continue;
        };
        if !by_run.contains_key(run_id) {
            reject(
                &mut report,
                &name,
                "goal artifact has no validated execution resource run",
            );
            continue;
        }
        seen_runs.insert(run_id.to_string());
        let metadata = match fs::symlink_metadata(entry.path()) {
            Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => metadata,
            Ok(_) => {
                reject(
                    &mut report,
                    &name,
                    "goal artifact is not a regular file; symlinks are not followed",
                );
                continue;
            }
            Err(error) => {
                reject(&mut report, &name, error.to_string());
                continue;
            }
        };
        if metadata.len() > MAX_GOAL_OBSERVATION_BYTES {
            reject(
                &mut report,
                &name,
                "goal artifact exceeds the per-file byte limit",
            );
            continue;
        }
        declared_bytes = declared_bytes.saturating_add(metadata.len());
        if declared_bytes > MAX_GOAL_REPLAY_BYTES {
            note(
                &mut report.unavailable,
                "goal_observations",
                "goal history exceeds the total replay byte limit; no partial history was selected",
            );
            return report;
        }
        candidates.push((name, entry.path()));
    }
    candidates.sort_by(|left, right| left.0.cmp(&right.0));
    let mut bytes_read = 0_u64;
    for (name, path) in candidates {
        let mut options = OpenOptions::new();
        options.read(true);
        no_follow(&mut options);
        let file = match options.open(&path) {
            Ok(file) => file,
            Err(error) => {
                reject(&mut report, &name, error.to_string());
                continue;
            }
        };
        if !file.metadata().is_ok_and(|metadata| metadata.is_file()) {
            reject(
                &mut report,
                &name,
                "goal artifact ceased to be a regular file",
            );
            continue;
        }
        let limit =
            MAX_GOAL_OBSERVATION_BYTES.min(MAX_GOAL_REPLAY_BYTES.saturating_sub(bytes_read));
        let mut bytes = Vec::new();
        let read = file.take(limit + 1).read_to_end(&mut bytes);
        bytes_read = bytes_read.saturating_add(bytes.len() as u64);
        if let Err(error) = read {
            reject(&mut report, &name, error.to_string());
            continue;
        }
        if bytes.len() as u64 > limit {
            reject(
                &mut report,
                &name,
                "goal artifact grew beyond the bounded replay byte limit",
            );
            continue;
        }
        let artifact: GoalObservationArtifact = match serde_json::from_slice(&bytes) {
            Ok(artifact) => artifact,
            Err(error) => {
                reject(&mut report, &name, format!("invalid goal artifact: {error}"));
                continue;
            }
        };
        if filename_run_id(&name) != Some(artifact.run_id.as_str()) {
            reject(
                &mut report,
                &name,
                "goal artifact run ID does not match its filename",
            );
            continue;
        }
        let resource = by_run[artifact.run_id.as_str()];
        match replay_artifact(&artifact, plan, plan_sha256, resource, Some(current), scope) {
            Ok(run) => report.runs.push(run),
            Err(reason) => reject(&mut report, &name, reason),
        }
    }
    for run_id in by_run.keys() {
        if !seen_runs.contains(*run_id) {
            note(
                &mut report.unavailable,
                "goal_observations",
                format!("run {run_id} has no immutable supplemental goal observations; legacy goal_progress.json cannot supply them"),
            );
        }
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collect::pressure::{MemInfo, PressureSnapshot};
    use crate::decision::goal_parser::parse_goal;
    use crate::decision::goal_progress::assess_goal;
    use crate::verify::relief::{
        replay_resource_artifact, HostCpuTimes, ResourceActionBinding, ResourceObservationArtifact,
        ResourceObservationWindow, RESOURCE_OBSERVATION_SCHEMA_VERSION,
    };
    use crate::verify::SavedActionOutcome;
    use pt_common::{ProcessIdentity, StartId};
    use sha2::Digest;

    const BOOT: &str = "11111111-1111-4111-8111-111111111111";
    const OTHER_BOOT: &str = "22222222-2222-4222-8222-222222222222";
    const RUN_A: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
    const RUN_B: &str = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";

    fn resource_sample(ms: u64) -> ResourceObservation {
        ResourceObservation {
            boot_id: Some(BOOT.into()),
            clock_ticks_per_second: Some(100),
            monotonic_start_ns: Some(ms * 1_000_000),
            monotonic_end_ns: Some(ms * 1_000_000),
            cpu_times: Some(HostCpuTimes {
                user: ms / 10,
                nice: 0,
                system: 0,
                idle: ms / 10,
                iowait: 0,
                irq: 0,
                softirq: 0,
                steal: 0,
            }),
            processes: Vec::new(),
            memory_caps: Vec::new(),
            unavailable: Vec::new(),
            pressure: PressureSnapshot {
                sampled_at_ms: ms,
                cpus: 2,
                cpu: None,
                memory: None,
                io: None,
                irq: None,
                load: None,
                vmstat: None,
                file_handles: None,
                unavailable: Vec::new(),
                meminfo: Some(MemInfo {
                    total: Some(100_000_000),
                    available: Some(ms * 1000),
                    ..MemInfo::default()
                }),
            },
        }
    }

    fn resource_window(first_ms: u64, last_ms: u64) -> ResourceObservationWindow {
        ResourceObservationWindow {
            requested_duration_ms: last_ms - first_ms,
            sample_interval_ms: 1000,
            samples: vec![resource_sample(first_ms), resource_sample(last_ms)],
        }
    }

    struct Fixture {
        plan: Plan,
        digest: String,
        resource: ResourceDelta,
        current: ResourceObservation,
        scope: GoalObservationScope,
        before: GoalObservationSnapshot,
        after: GoalObservationSnapshot,
    }

    fn fixture() -> Fixture {
        let target = ProcessIdentity::new(42, StartId::from_linux(BOOT, 10, 42), 1000);
        let plan: Plan = serde_json::from_value(serde_json::json!({
            "plan_id": "goal-plan",
            "session_id": "goal-session",
            "generated_at": "1970-01-01T00:00:00Z",
            "policy_version": "test",
            "pre_toggled": [],
            "gates_summary": {
                "total_candidates": 1,
                "blocked_candidates": 0,
                "pre_toggled_actions": 0
            },
            "actions": [{
                "action_id": "renice-42",
                "target": target,
                "action": "renice",
                "order": 0,
                "stage": 1,
                "timeouts": crate::plan::ActionTimeouts::default(),
                "pre_checks": [],
                "rationale": {},
                "on_success": [],
                "on_failure": [],
                "blocked": false
            }]
        }))
        .unwrap();
        let saved: SavedActionOutcome = serde_json::from_value(serde_json::json!({
            "action_id": "renice-42",
            "pid": 42,
            "action": "renice",
            "target": target,
            "status": "success",
            "executed_at": chrono::DateTime::<chrono::Utc>::from_timestamp_millis(2000).unwrap(),
            "execution_clock": {"boot_id": BOOT, "ticks": 200}
        }))
        .unwrap();
        let digest = hex::encode(sha2::Sha256::digest(serde_json::to_vec(&plan).unwrap()));
        let raw = ResourceObservationArtifact {
            schema_version: RESOURCE_OBSERVATION_SCHEMA_VERSION,
            session_id: plan.session_id.clone(),
            plan_id: plan.plan_id.clone(),
            plan_sha256: digest.clone(),
            run_id: RUN_A.into(),
            actions: vec![ResourceActionBinding::from_saved(&saved).unwrap()],
            resource_predictions: None,
            observation_limitations: Vec::new(),
            before: resource_window(1000, 1500),
            after: resource_window(3000, 4000),
        };
        let current = resource_sample(6000);
        let resource =
            replay_resource_artifact(&raw, &plan, &digest, &[saved], &current, None).unwrap();
        let identity = |inode| FileIdentity { device: 4, inode };
        let process_scope = ProcessCensusScope {
            pid_namespace: identity(12),
            mount_namespace: identity(13),
            procfs: FileIdentity { device: 5, inode: 1 },
            effective_uid: 1000,
            include_kernel_threads: false,
        };
        let mount = DiskMountIdentity {
            boot_id: BOOT.into(),
            mount_namespace_device: 4,
            mount_namespace_inode: 13,
            mount_id: 23,
            device_major: 8,
            device_minor: 1,
            filesystem_type: "ext4".into(),
            mount_root_sha256: "a".repeat(64),
            mount_source_sha256: "b".repeat(64),
            mount_options_sha256: "c".repeat(64),
        };
        let before = GoalObservationSnapshot {
            clock: GoalObservationClock {
                boot_id: BOOT.into(),
                monotonic_start_ns: 500_000_000,
                monotonic_end_ns: 900_000_000,
            },
            process_scope: Some(process_scope),
            process_count: Some(10),
            total_fds: Some(100),
            network_namespace: Some(identity(14)),
            ports_complete: true,
            ports: vec![RequestedPortObservation {
                port: 3000,
                occupied: Some(true),
            }],
            disk_space: Some(DiskMountObservation {
                identity: mount.clone(),
                mount_point: "/data".into(),
                total_bytes: Some(100_000),
                free_bytes: Some(30_000),
                available_bytes: Some(20_000),
                ..DiskMountObservation::default()
            }),
        };
        let mut after = before.clone();
        after.clock.monotonic_start_ns = 4_100_000_000;
        after.clock.monotonic_end_ns = 4_500_000_000;
        after.process_count = Some(7);
        after.total_fds = Some(80);
        after.ports[0].occupied = Some(false);
        let disk = after.disk_space.as_mut().unwrap();
        disk.free_bytes = Some(40_000);
        disk.available_bytes = Some(30_000);
        Fixture {
            plan,
            digest,
            resource,
            current,
            scope: GoalObservationScope {
                include_kernel_threads: false,
                requested_ports: BTreeSet::from([3000]),
                disk_mount: Some(mount),
            },
            before,
            after,
        }
    }

    fn persist(fixture: &Fixture, dir: &Path) -> PathBuf {
        persist_goal_observations(
            dir,
            &fixture.plan,
            &fixture.digest,
            &fixture.resource,
            fixture.before.clone(),
            fixture.after.clone(),
            &fixture.scope,
        )
        .unwrap()
    }

    fn load(fixture: &Fixture, dir: &Path) -> GoalObservationReplayReport {
        load_goal_observations(
            dir,
            &fixture.plan,
            &fixture.digest,
            std::slice::from_ref(&fixture.resource),
            &fixture.current,
            &fixture.scope,
        )
    }

    fn attainment(run: &ReplayedGoalObservations, goal: &str) -> Option<bool> {
        let snapshot = |observed: &GoalObservationSnapshot, timestamp| MetricSnapshot {
            available_memory_bytes: None,
            total_cpu_frac: None,
            occupied_ports: None,
            total_fds: observed.total_fds,
            process_count: observed.process_count,
            disk_space: observed.disk_space.clone(),
            timestamp,
        };
        let before = snapshot(&run.before, 1.0);
        let after = snapshot(&run.after, 5.0);
        assess_goal(&parse_goal(goal).unwrap(), Ok((&before, &after)), |port| {
            run.after_port_occupied(port)
        })
        .unwrap()
        .met
    }

    #[test]
    fn persisted_goal_readings_replay_real_outcomes_without_overwriting_a_run() {
        let fixture = fixture();
        let temp = tempfile::tempdir().unwrap();
        let path = persist(&fixture, temp.path());
        let original = fs::read(&path).unwrap();
        let document: serde_json::Value = serde_json::from_slice(&original).unwrap();
        assert!(document["before"].get("available_memory_bytes").is_none());
        assert!(document["before"].get("total_cpu_frac").is_none());
        let report = load(&fixture, temp.path());
        assert!(report.rejected.is_empty());
        assert_eq!(report.runs.len(), 1);
        let run = &report.runs[0];
        assert!(run.unavailable.is_empty());
        for (goal, expected) in [
            ("free 3 processes", true),
            ("processes < 8", true),
            ("processes < 7", false),
            ("free 20 FDs", true),
            ("free port 3000", true),
            ("free-disk 10000B", true),
        ] {
            assert_eq!(attainment(run, goal), Some(expected), "{goal}");
        }
        assert!(persist_goal_observations(
            temp.path(),
            &fixture.plan,
            &fixture.digest,
            &fixture.resource,
            fixture.before.clone(),
            fixture.after.clone(),
            &fixture.scope,
        )
        .is_err());
        assert_eq!(fs::read(path).unwrap(), original);
    }

    #[test]
    fn scope_failures_do_not_erase_independent_supplemental_metrics() {
        for changed in [
            "pid",
            "mount",
            "procfs",
            "uid",
            "kernel_threads",
            "network",
            "disk",
            "different_planned_disk",
            "disk_boot",
            "disk_capacity",
        ] {
            let mut fixture = fixture();
            match changed {
                "pid" => fixture.after.process_scope.as_mut().unwrap().pid_namespace.inode += 1,
                "mount" => fixture.after.process_scope.as_mut().unwrap().mount_namespace.inode += 1,
                "procfs" => fixture.after.process_scope.as_mut().unwrap().procfs.inode += 1,
                "uid" => fixture.after.process_scope.as_mut().unwrap().effective_uid += 1,
                "kernel_threads" => fixture.scope.include_kernel_threads = true,
                "network" => fixture.after.network_namespace.as_mut().unwrap().inode += 1,
                "disk" => fixture.after.disk_space.as_mut().unwrap().identity.mount_id += 1,
                "different_planned_disk" => {
                    fixture.before.disk_space.as_mut().unwrap().identity.mount_id += 1;
                    fixture.after.disk_space.as_mut().unwrap().identity.mount_id += 1;
                }
                "disk_boot" => {
                    fixture.after.disk_space.as_mut().unwrap().identity.boot_id = OTHER_BOOT.into();
                }
                "disk_capacity" => {
                    fixture.after.disk_space.as_mut().unwrap().total_bytes = Some(200_000);
                }
                _ => unreachable!(),
            }
            let temp = tempfile::tempdir().unwrap();
            persist(&fixture, temp.path());
            let report = load(&fixture, temp.path());
            assert!(report.rejected.is_empty(), "{changed}");
            let run = &report.runs[0];
            assert!(!run.unavailable.is_empty(), "{changed}");
            let process_valid = matches!(
                changed,
                "network" | "disk" | "different_planned_disk" | "disk_boot" | "disk_capacity"
            );
            assert_eq!(
                attainment(run, "free 3 processes"),
                process_valid.then_some(true),
                "{changed}",
            );
            assert_eq!(
                attainment(run, "free 20 FDs"),
                process_valid.then_some(true),
                "{changed}",
            );
            assert_eq!(
                attainment(run, "free port 3000"),
                (changed != "network").then_some(true),
                "{changed}",
            );
            let disk_valid = !matches!(
                changed,
                "disk" | "different_planned_disk" | "disk_boot" | "disk_capacity"
            );
            assert_eq!(
                attainment(run, "free-disk 10000B"),
                disk_valid.then_some(true),
                "{changed}",
            );
            assert_eq!(fixture.resource.cpu.busy_percent.after, Some(50.0));
            assert!(fixture.resource.available_memory_bytes.delta.is_some());
        }
    }

    #[test]
    fn partial_evidence_preserves_known_after_counts_and_positive_port_occupancy() {
        let mut fixture = fixture();
        fixture.before.process_count = None;
        fixture.before.total_fds = None;
        fixture.before.ports_complete = false;
        fixture.before.ports[0].occupied = None;
        let temp = tempfile::tempdir().unwrap();
        persist(&fixture, temp.path());
        let report = load(&fixture, temp.path());
        let run = &report.runs[0];
        assert_eq!(attainment(run, "processes < 8"), Some(true));
        assert_eq!(attainment(run, "free 3 processes"), None);
        assert_eq!(attainment(run, "free 20 FDs"), None);
        assert_eq!(attainment(run, "free port 3000"), Some(true));
        for (complete, occupied, expected) in [
            (false, Some(true), Some(false)),
            (false, Some(false), None),
            (false, None, None),
            (true, Some(false), Some(true)),
        ] {
            fixture.after.ports_complete = complete;
            fixture.after.ports[0].occupied = occupied;
            let temp = tempfile::tempdir().unwrap();
            persist(&fixture, temp.path());
            let report = load(&fixture, temp.path());
            assert_eq!(attainment(&report.runs[0], "free port 3000"), expected);
            assert_eq!(report.runs[0].after.process_count, Some(7));
        }
        for duplicate in [false, true] {
            fixture.after.ports_complete = true;
            fixture.after.ports = if duplicate {
                vec![
                    RequestedPortObservation {
                        port: 3000,
                        occupied: Some(false),
                    },
                    RequestedPortObservation {
                        port: 3000,
                        occupied: Some(true),
                    },
                ]
            } else {
                Vec::new()
            };
            let temp = tempfile::tempdir().unwrap();
            persist(&fixture, temp.path());
            let report = load(&fixture, temp.path());
            assert_eq!(attainment(&report.runs[0], "free port 3000"), None);
        }
    }

    #[test]
    fn replay_rejects_wrong_binding_and_invalid_collection_brackets() {
        for changed in [
            "schema",
            "session",
            "plan",
            "digest",
            "run",
            "empty_actions",
            "duplicate_actions",
            "other_action",
            "boot",
            "before_overlap",
            "after_overlap",
            "reversed_read",
            "future_read",
            "oversized_read",
            "host_metric_injection",
        ] {
            let fixture = fixture();
            let temp = tempfile::tempdir().unwrap();
            let path = persist(&fixture, temp.path());
            let mut document: serde_json::Value =
                serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            match changed {
                "schema" => document["schema_version"] = serde_json::json!(2),
                "session" => document["session_id"] = serde_json::json!("another-session"),
                "plan" => document["plan_id"] = serde_json::json!("another-plan"),
                "digest" => document["plan_sha256"] = serde_json::json!("f".repeat(64)),
                "run" => document["run_id"] = serde_json::json!(RUN_B),
                "empty_actions" => document["action_ids"] = serde_json::json!([]),
                "duplicate_actions" => {
                    document["action_ids"] = serde_json::json!(["renice-42", "renice-42"]);
                }
                "other_action" => document["action_ids"] = serde_json::json!(["renice-99"]),
                "boot" => document["before"]["clock"]["boot_id"] = serde_json::json!(OTHER_BOOT),
                "before_overlap" => {
                    document["before"]["clock"]["monotonic_end_ns"] =
                        serde_json::json!(1_000_000_001_u64);
                }
                "after_overlap" => {
                    document["after"]["clock"]["monotonic_start_ns"] =
                        serde_json::json!(3_999_999_999_u64);
                }
                "reversed_read" => {
                    document["before"]["clock"]["monotonic_start_ns"] =
                        serde_json::json!(900_000_001_u64);
                }
                "future_read" => {
                    document["after"]["clock"]["monotonic_end_ns"] =
                        serde_json::json!(6_000_000_001_u64);
                }
                "oversized_read" => {
                    document["after"]["clock"]["monotonic_end_ns"] =
                        serde_json::json!(4_100_000_000_u64 + MAX_READ_NS + 1);
                }
                "host_metric_injection" => {
                    document["after"]["total_cpu_frac"] = serde_json::json!(0.0);
                }
                _ => unreachable!(),
            }
            fs::write(path, serde_json::to_vec(&document).unwrap()).unwrap();
            let report = load(&fixture, temp.path());
            assert!(report.runs.is_empty(), "{changed}");
            assert_eq!(report.rejected.len(), 1, "{changed}");
            assert_eq!(fixture.resource.cpu.busy_percent.after, Some(50.0));
            assert!(fixture.resource.available_memory_bytes.delta.is_some());
        }
    }

    #[test]
    fn replay_requires_current_boot_time_and_validated_resource_bounds() {
        for changed in ["bounds", "current_boot", "current_start", "current_end"] {
            let mut fixture = fixture();
            let temp = tempfile::tempdir().unwrap();
            persist(&fixture, temp.path());
            match changed {
                "bounds" => {
                    let mut binding = serde_json::to_value(&fixture.resource.binding).unwrap();
                    binding.as_object_mut().unwrap().remove("observation_bounds");
                    fixture.resource.binding = Some(serde_json::from_value(binding).unwrap());
                    assert!(fixture
                        .resource
                        .binding
                        .as_ref()
                        .unwrap()
                        .observation_bounds
                        .is_none());
                }
                "current_boot" => fixture.current.boot_id = Some(OTHER_BOOT.into()),
                "current_start" => fixture.current.monotonic_start_ns = None,
                "current_end" => fixture.current.monotonic_end_ns = Some(5_999_999_999),
                _ => unreachable!(),
            }
            let report = load(&fixture, temp.path());
            assert!(report.runs.is_empty(), "{changed}");
            assert_eq!(report.rejected.len(), 1, "{changed}");
        }
    }

    #[test]
    fn legacy_and_malformed_goal_reports_never_supply_missing_run_evidence() {
        let fixture = fixture();
        let temp = tempfile::tempdir().unwrap();
        fs::write(
            temp.path().join("goal_progress.json"),
            br#"{"met":true,"observed_progress":1000000}"#,
        )
        .unwrap();
        let report = load(&fixture, temp.path());
        assert!(report.runs.is_empty());
        assert!(report.rejected.is_empty());
        assert!(report
            .unavailable
            .iter()
            .any(|error| error.reason.contains("no immutable supplemental goal observations")));

        let path = temp.path().join(format!("{ARTIFACT_PREFIX}{RUN_A}.json"));
        fs::write(&path, b"{").unwrap();
        let report = load(&fixture, temp.path());
        assert!(report.runs.is_empty());
        assert_eq!(report.rejected.len(), 1);
        assert!(report.rejected[0].reason.contains("invalid goal artifact"));
        assert_eq!(fixture.resource.cpu.busy_percent.after, Some(50.0));
        assert!(fixture.resource.available_memory_bytes.delta.is_some());
    }

    #[test]
    fn each_saved_run_remains_separate_and_orphan_sidecars_are_rejected() {
        let fixture = fixture();
        let temp = tempfile::tempdir().unwrap();
        persist(&fixture, temp.path());
        let mut second_resource = fixture.resource.clone();
        second_resource.binding.as_mut().unwrap().run_id = RUN_B.into();
        let mut second_before = fixture.before.clone();
        let mut second_after = fixture.after.clone();
        second_before.process_count = Some(7);
        second_after.process_count = Some(5);
        persist_goal_observations(
            temp.path(),
            &fixture.plan,
            &fixture.digest,
            &second_resource,
            second_before,
            second_after,
            &fixture.scope,
        )
        .unwrap();

        let report = load(&fixture, temp.path());
        assert_eq!(report.runs.len(), 1);
        assert_eq!(report.runs[0].run_id, RUN_A);
        assert_eq!(report.rejected.len(), 1);
        assert!(report.rejected[0].reason.contains("no validated execution resource run"));

        let report = load_goal_observations(
            temp.path(),
            &fixture.plan,
            &fixture.digest,
            &[fixture.resource.clone(), second_resource],
            &fixture.current,
            &fixture.scope,
        );
        assert!(report.rejected.is_empty());
        assert_eq!(report.runs.len(), 2);
        assert_eq!(attainment(&report.runs[0], "free 4 processes"), Some(false));
        assert_eq!(attainment(&report.runs[1], "free 4 processes"), Some(false));
        assert_eq!(report.runs[0].before.process_count, Some(10));
        assert_eq!(report.runs[1].before.process_count, Some(7));

        let duplicate = load_goal_observations(
            temp.path(),
            &fixture.plan,
            &fixture.digest,
            &[fixture.resource.clone(), fixture.resource.clone()],
            &fixture.current,
            &fixture.scope,
        );
        assert!(duplicate.runs.is_empty());
        assert!(duplicate
            .unavailable
            .iter()
            .any(|error| error.reason.contains("repeats a run ID")));
    }

    #[test]
    fn oversized_and_nonregular_goal_artifacts_are_rejected_before_reading() {
        for directory in [false, true] {
            let fixture = fixture();
            let temp = tempfile::tempdir().unwrap();
            let path = temp.path().join(format!("{ARTIFACT_PREFIX}{RUN_A}.json"));
            if directory {
                fs::create_dir(&path).unwrap();
            } else {
                File::create(&path)
                    .unwrap()
                    .set_len(MAX_GOAL_OBSERVATION_BYTES + 1)
                    .unwrap();
            }
            let report = load(&fixture, temp.path());
            assert!(report.runs.is_empty());
            assert_eq!(report.rejected.len(), 1);
            assert!(report.rejected[0].reason.contains(if directory {
                "not a regular file"
            } else {
                "per-file byte limit"
            }));
        }
    }

    #[cfg(unix)]
    #[test]
    fn replay_and_persistence_refuse_symlink_artifacts() {
        let fixture = fixture();
        let temp = tempfile::tempdir().unwrap();
        let target = temp.path().join("unchanged.json");
        fs::write(&target, b"unchanged").unwrap();
        let path = temp.path().join(format!("{ARTIFACT_PREFIX}{RUN_A}.json"));
        std::os::unix::fs::symlink(&target, &path).unwrap();
        let report = load(&fixture, temp.path());
        assert!(report.runs.is_empty());
        assert_eq!(report.rejected.len(), 1);
        assert!(report.rejected[0].reason.contains("symlinks are not followed"));
        assert!(persist_goal_observations(
            temp.path(),
            &fixture.plan,
            &fixture.digest,
            &fixture.resource,
            fixture.before.clone(),
            fixture.after.clone(),
            &fixture.scope,
        )
        .is_err());
        assert_eq!(fs::read(target).unwrap(), b"unchanged");
    }
}
