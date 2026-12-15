//! Append-only storage and replay of host measurements for actual apply runs.
//!
//! Persistence or sensor failures describe missing resource evidence. They never
//! turn a completed action into a failed action, and saved runs never substitute
//! for a fresh observation of an action's current postcondition.

use super::relief::{
    capture_resource_observation, collect_resource_window_with_memory_caps,
    replay_resource_artifact, summarize_window, ResourceActionBinding, ResourceDelta,
    ResourceObservation, ResourceObservationArtifact, ResourceObservationWindow,
    MAX_PROCESS_RESOURCE_TARGETS, MAX_RESOURCE_WINDOW_MS, RESOURCE_OBSERVATION_SCHEMA_VERSION,
};
use super::resource_prediction::ValidatedResourcePredictions;
use super::SavedActionOutcome;
use crate::action::memory_cap::MemoryCapPlan;
use crate::collect::pressure::Unavailable;
use crate::decision::Action;
use crate::plan::Plan;
use pt_common::{IdentityQuality, ProcessIdentity};
use serde::Serialize;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const BASELINE_WINDOW_MS: u64 = 500;
pub const MAX_RESOURCE_ARTIFACTS: usize = 64;
pub const MAX_RESOURCE_ARTIFACT_BYTES: u64 = 8 * 1024 * 1024;
pub const MAX_RESOURCE_REPLAY_BYTES: u64 = 32 * 1024 * 1024;
const MAX_ACTION_DIRECTORY_ENTRIES: usize = 4096;
const SAMPLE_FILE: &str = "resource_samples.jsonl";
const ARTIFACT_PREFIX: &str = "resource_delta-";
const ARTIFACT_SUFFIX: &str = ".json";

#[derive(Debug)]
pub struct ResourceRun {
    pub run_id: String,
    pub before: Option<ResourceObservationWindow>,
    pub unavailable: Vec<Unavailable>,
    action_dir: PathBuf,
    session_id: String,
    plan_id: String,
    plan_sha256: String,
    settle_ms: u64,
    observed_targets: Vec<ProcessIdentity>,
    observed_memory_caps: Vec<MemoryCapPlan>,
    enabled: bool,
    predictions: Option<ValidatedResourcePredictions>,
}

impl ResourceRun {
    /// Shorten observation to the remaining apply timeout without changing any
    /// action result. Exhausted budgets retain a point observation, not a rate.
    pub fn cap_settle_ms(&mut self, remaining_ms: u64) {
        if remaining_ms < self.settle_ms {
            let requested_ms = self.settle_ms;
            self.settle_ms = remaining_ms;
            missing(
                &mut self.unavailable,
                "settle_timeout_budget",
                format!(
                    "the remaining apply timeout capped the settle window from {requested_ms} ms to {remaining_ms} ms; the full requested settling opportunity was not observed"
                ),
            );
        }
    }
}

#[derive(Debug, Serialize)]
pub struct ResourceRunResult {
    pub run_id: String,
    /// Raw windows are retained for the caller's goal measurements.
    pub before: Option<ResourceObservationWindow>,
    pub after: Option<ResourceObservationWindow>,
    pub artifact_path: Option<PathBuf>,
    pub resource_delta: Option<ResourceDelta>,
    pub unavailable: Vec<Unavailable>,
}

#[derive(Debug, Serialize)]
pub struct RejectedResourceArtifact {
    pub artifact_file: String,
    pub reason: String,
}

#[derive(Debug, Default, Serialize)]
pub struct ResourceReplayReport {
    /// Every valid bounded historical run, with its explicit action-ID binding.
    pub reports: Vec<ResourceDelta>,
    pub rejected: Vec<RejectedResourceArtifact>,
    pub unavailable: Vec<Unavailable>,
}

#[derive(Serialize)]
struct RawSample<'a> {
    schema_version: u32,
    session_id: &'a str,
    plan_id: &'a str,
    plan_sha256: &'a str,
    run_id: &'a str,
    phase: &'a str,
    observation: &'a ResourceObservation,
}

fn missing(errors: &mut Vec<Unavailable>, source: &str, reason: impl Into<String>) {
    let item = Unavailable {
        source: source.to_string(),
        reason: reason.into(),
    };
    if !errors.contains(&item) {
        errors.push(item);
    }
}

fn valid_digest(digest: &str) -> bool {
    digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn canonical_run_id(id: &str) -> bool {
    uuid::Uuid::parse_str(id).is_ok_and(|uuid| !uuid.is_nil() && uuid.to_string() == id)
}

pub(super) fn no_follow(options: &mut OpenOptions) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // NONBLOCK also prevents a raced FIFO from blocking before the metadata
        // check; it has no effect on a regular file.
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    #[cfg(not(unix))]
    let _ = options;
}

pub(super) fn ensure_action_directory(path: &Path, create: bool) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => Ok(()),
        Ok(_) => Err("the action evidence path is not a regular directory".into()),
        Err(error) if create && error.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(path).map_err(|error| error.to_string())?;
            ensure_action_directory(path, false)
        }
        Err(error) => Err(error.to_string()),
    }
}

fn open_sample_log(run: &ResourceRun) -> Result<(File, bool), String> {
    ensure_action_directory(&run.action_dir, true)?;
    let mut options = OpenOptions::new();
    options.create(true).read(true).append(true);
    no_follow(&mut options);
    let mut file = options
        .open(run.action_dir.join(SAMPLE_FILE))
        .map_err(|error| error.to_string())?;
    let metadata = file.metadata().map_err(|error| error.to_string())?;
    if !metadata.is_file() {
        return Err("raw sample evidence is not a regular file".into());
    }
    let mut preserved_partial_line = false;
    if metadata.len() > 0 {
        file.seek(SeekFrom::End(-1))
            .map_err(|error| error.to_string())?;
        let mut last = [0u8; 1];
        file.read_exact(&mut last)
            .map_err(|error| error.to_string())?;
        if last[0] != b'\n' {
            // Preserve a torn previous record and separate the next valid
            // JSONL record without truncating or rewriting any prior bytes.
            file.write_all(b"\n").map_err(|error| error.to_string())?;
            preserved_partial_line = true;
        }
    }
    Ok((file, preserved_partial_line))
}

fn collect_for_run(
    run: &ResourceRun,
    phase: &str,
    duration: Duration,
    errors: &mut Vec<Unavailable>,
    collect: impl FnOnce(
        Duration,
        &mut dyn FnMut(&ResourceObservation),
    ) -> Result<ResourceObservationWindow, String>,
) -> Option<ResourceObservationWindow> {
    let mut writer = match open_sample_log(run) {
        Ok((file, preserved_partial_line)) => {
            if preserved_partial_line {
                missing(errors, "resource_samples", "an incomplete prior raw record was preserved and separated from this run's new records");
            }
            Some(file)
        }
        Err(reason) => {
            missing(errors, "resource_samples", reason);
            None
        }
    };
    let measured = {
        let mut on_sample = |observation: &ResourceObservation| {
            let Some(file) = writer.as_mut() else { return };
            let record = RawSample {
                schema_version: RESOURCE_OBSERVATION_SCHEMA_VERSION,
                session_id: &run.session_id,
                plan_id: &run.plan_id,
                plan_sha256: &run.plan_sha256,
                run_id: &run.run_id,
                phase,
                observation,
            };
            let result = serde_json::to_vec(&record)
                .map_err(|error| error.to_string())
                .and_then(|mut bytes| {
                    bytes.push(b'\n');
                    file.write_all(&bytes).map_err(|error| error.to_string())
                });
            if let Err(reason) = result {
                missing(errors, "resource_samples", reason);
                // Retain all bytes already written, including a partial record.
                // Avoid flooding the report with the same storage failure.
                writer = None;
            }
        };
        collect(duration, &mut on_sample)
    };
    if let Some(file) = writer {
        if let Err(error) = file.sync_data() {
            missing(errors, "resource_samples", error.to_string());
        }
    }
    match measured {
        Ok(window) => {
            for sample in &window.samples {
                for error in sample
                    .unavailable
                    .iter()
                    .chain(&sample.pressure.unavailable)
                {
                    missing(
                        errors,
                        &format!("{phase}.{}", error.source),
                        error.reason.clone(),
                    );
                }
            }
            Some(window)
        }
        Err(reason) => {
            missing(errors, phase, reason);
            None
        }
    }
}

/// Capture the baseline only after execution policy and the action lock have
/// been acquired. The full digest must hash the actual saved canonical plan bytes.
pub fn begin_resource_run(
    action_dir: &Path,
    plan: &Plan,
    plan_sha256: &str,
    settle_ms: u64,
    predictions: Option<&ValidatedResourcePredictions>,
    observed_targets: &[ProcessIdentity],
) -> ResourceRun {
    let memory_caps = checked_observation_targets(plan, observed_targets)
        .and_then(|targets| checked_memory_cap_plans(plan, &targets));
    let caps_to_observe = memory_caps.as_deref().unwrap_or(&[]);
    let mut run = begin_resource_run_with(
        action_dir,
        plan,
        plan_sha256,
        settle_ms,
        observed_targets,
        |duration, targets, sample| {
            collect_resource_window_with_memory_caps(duration, targets, caps_to_observe, sample)
        },
    );
    match memory_caps {
        Ok(caps) => run.observed_memory_caps = caps,
        Err(reason) => missing(&mut run.unavailable, "memory_cap_observations", reason),
    }
    if let Some(predictions) = predictions {
        match predictions.snapshot().validate(plan) {
            Ok(predictions) => run.predictions = Some(predictions),
            Err(reason) => missing(&mut run.unavailable, "resource_predictions", reason),
        }
    }
    run
}

/// Observe only immutable cap requests attached to the selected canonical
/// process births. Selection is process-wide because several stages may act on
/// one target; replay subsequently reports only cap stages actually attempted.
/// A conflicting request cannot select an arbitrary scope for that process.
fn checked_memory_cap_plans(
    plan: &Plan,
    targets: &[ProcessIdentity],
) -> Result<Vec<MemoryCapPlan>, String> {
    let mut caps: Vec<MemoryCapPlan> = Vec::new();
    for action in &plan.actions {
        if action.blocked || action.action != Action::CapMemory || !targets.contains(&action.target)
        {
            continue;
        }
        if action.routing != crate::plan::ActionRouting::Direct
            || action.original_zombie_target.is_some()
            || action.supervisor_restart.is_some()
        {
            return Err("memory-cap observation requires a direct canonical action".into());
        }
        let cap = action.memory_cap.as_ref().ok_or_else(|| {
            "a selected memory-cap action has no recorded cgroup binding".to_string()
        })?;
        cap.validate(&action.target)
            .map_err(|error| error.to_string())?;
        if let Some(existing) = caps.iter().find(|existing| existing.target == cap.target) {
            if existing != cap {
                return Err("conflicting memory-cap scopes or limits for one selected process; no partial cap set was sampled".into());
            }
            continue;
        }
        if caps.len() >= MAX_PROCESS_RESOURCE_TARGETS {
            return Err("memory-cap selection exceeds the bounded observation set".into());
        }
        caps.push(cap.clone());
    }
    Ok(caps)
}

fn checked_observation_targets(
    plan: &Plan,
    targets: &[ProcessIdentity],
) -> Result<Vec<ProcessIdentity>, String> {
    let mut selected: Vec<ProcessIdentity> = Vec::new();
    for target in targets {
        if target.quality != IdentityQuality::Full
            || !plan.actions.iter().any(|action| {
                !action.blocked && action.action != Action::Keep && action.target == *target
            })
        {
            return Err("a selected process observation does not match a full, unblocked canonical action target; no partial subset was sampled".into());
        }
        if let Some(existing) = selected.iter().find(|existing| existing.pid == target.pid) {
            if existing.matches(target) {
                continue;
            }
            return Err("selection contains conflicting incarnations of the same PID; no partial subset was sampled".into());
        }
        if selected.len() >= MAX_PROCESS_RESOURCE_TARGETS {
            return Err(format!("selection exceeds the {MAX_PROCESS_RESOURCE_TARGETS}-process observation bound; no partial subset was sampled"));
        }
        selected.push(target.clone());
    }
    Ok(selected)
}

fn begin_resource_run_with(
    action_dir: &Path,
    plan: &Plan,
    plan_sha256: &str,
    settle_ms: u64,
    observed_targets: &[ProcessIdentity],
    collect: impl FnOnce(
        Duration,
        &[ProcessIdentity],
        &mut dyn FnMut(&ResourceObservation),
    ) -> Result<ResourceObservationWindow, String>,
) -> ResourceRun {
    let mut run = ResourceRun {
        run_id: uuid::Uuid::new_v4().to_string(),
        before: None,
        unavailable: Vec::new(),
        action_dir: action_dir.to_path_buf(),
        session_id: plan.session_id.clone(),
        plan_id: plan.plan_id.clone(),
        plan_sha256: plan_sha256.to_string(),
        settle_ms,
        observed_targets: Vec::new(),
        observed_memory_caps: Vec::new(),
        enabled: true,
        predictions: None,
    };
    if !valid_digest(plan_sha256) || settle_ms > MAX_RESOURCE_WINDOW_MS {
        missing(
            &mut run.unavailable,
            "resource_run",
            "a complete plan SHA-256 and a bounded settle duration are required",
        );
        run.enabled = false;
        return run;
    }
    match checked_observation_targets(plan, observed_targets) {
        Ok(targets) => run.observed_targets = targets,
        Err(reason) => missing(&mut run.unavailable, "process_observations", reason),
    }
    let duration = if settle_ms == 0 || !cfg!(target_os = "linux") {
        Duration::ZERO
    } else {
        Duration::from_millis(BASELINE_WINDOW_MS.min(settle_ms))
    };
    let mut errors = Vec::new();
    run.before = collect_for_run(&run, "before", duration, &mut errors, |duration, sample| {
        collect(duration, &run.observed_targets, sample)
    });
    run.unavailable.extend(errors);
    run
}

fn has_boot_clock(window: &ResourceObservationWindow) -> bool {
    let Some(first) = window.samples.first() else {
        return false;
    };
    let Some(boot) = first.boot_id.as_deref() else {
        return false;
    };
    canonical_run_id(boot)
        && window.samples.iter().all(|sample| {
            sample.boot_id.as_deref() == Some(boot)
                && sample.clock_ticks_per_second.is_some_and(|hz| hz > 0)
                && sample
                    .monotonic_start_ns
                    .zip(sample.monotonic_end_ns)
                    .is_some_and(|(start, end)| end >= start)
        })
}

fn persist_artifact(
    action_dir: &Path,
    artifact: &ResourceObservationArtifact,
) -> Result<PathBuf, String> {
    if !canonical_run_id(&artifact.run_id) {
        return Err("invalid apply-run UUID".into());
    }
    let mut bytes = serde_json::to_vec(artifact).map_err(|error| error.to_string())?;
    bytes.push(b'\n');
    if bytes.len() as u64 > MAX_RESOURCE_ARTIFACT_BYTES {
        return Err("resource artifact exceeds its bounded replay byte limit; no oversized artifact was written".into());
    }
    ensure_action_directory(action_dir, true)?;
    let path = action_dir.join(format!(
        "{ARTIFACT_PREFIX}{}{ARTIFACT_SUFFIX}",
        artifact.run_id
    ));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    no_follow(&mut options);
    let mut file = options.open(&path).map_err(|error| error.to_string())?;
    file.write_all(&bytes).map_err(|error| error.to_string())?;
    file.sync_all().map_err(|error| error.to_string())?;
    Ok(path)
}

/// Call only after actual action outcomes have already been persisted. An
/// unavailable measurement never changes those execution outcomes. No genuine
/// bound execution means no settle wait and no completed resource-run artifact.
pub fn finish_resource_run(
    run: ResourceRun,
    plan: &Plan,
    saved_outcomes: &[SavedActionOutcome],
) -> ResourceRunResult {
    let targets = run.observed_targets.clone();
    let memory_caps = run.observed_memory_caps.clone();
    finish_resource_run_with(
        run,
        plan,
        saved_outcomes,
        |duration, sample| {
            collect_resource_window_with_memory_caps(duration, &targets, &memory_caps, sample)
        },
        capture_resource_observation,
    )
}

fn finish_resource_run_with(
    run: ResourceRun,
    plan: &Plan,
    saved_outcomes: &[SavedActionOutcome],
    collect: impl FnOnce(
        Duration,
        &mut dyn FnMut(&ResourceObservation),
    ) -> Result<ResourceObservationWindow, String>,
    observe_current: impl FnOnce() -> ResourceObservation,
) -> ResourceRunResult {
    let mut result = ResourceRunResult {
        run_id: run.run_id.clone(),
        before: run.before.clone(),
        after: None,
        artifact_path: None,
        resource_delta: None,
        unavailable: run.unavailable.clone(),
    };
    if !run.enabled || run.session_id != plan.session_id || run.plan_id != plan.plan_id {
        missing(
            &mut result.unavailable,
            "resource_run",
            "the baseline does not bind this apply plan",
        );
        return result;
    }
    let recorded = match super::recorded_plan_actions(plan, saved_outcomes) {
        Ok(recorded) => recorded,
        Err(error) => {
            missing(
                &mut result.unavailable,
                "execution_binding",
                error.to_string(),
            );
            return result;
        }
    };
    let mut actions = Vec::new();
    for (_, outcome) in recorded {
        match ResourceActionBinding::from_saved(outcome) {
            Ok(binding) => actions.push(binding),
            Err(reason) => missing(&mut result.unavailable, "execution_binding", reason),
        }
    }
    if actions.is_empty() {
        missing(&mut result.unavailable, "execution_binding", "no actual executed attempt has complete identity and clock evidence; no settle window was collected");
        return result;
    }
    let Some(before) = run.before.as_ref() else {
        missing(
            &mut result.unavailable,
            "before",
            "the pre-execution resource window is unavailable",
        );
        return result;
    };
    if !has_boot_clock(before) || !summarize_window(before).complete {
        missing(&mut result.unavailable, "resource_run", "boot-bound host measurements are unavailable on this platform or the baseline clock is missing; no settle wait was performed");
        return result;
    }
    let duration = if cfg!(target_os = "linux") {
        Duration::from_millis(run.settle_ms)
    } else {
        Duration::ZERO
    };
    let Some(after) = collect_for_run(&run, "after", duration, &mut result.unavailable, collect)
    else {
        return result;
    };
    result.after = Some(after.clone());
    let artifact = ResourceObservationArtifact {
        schema_version: RESOURCE_OBSERVATION_SCHEMA_VERSION,
        session_id: run.session_id.clone(),
        plan_id: run.plan_id.clone(),
        plan_sha256: run.plan_sha256.clone(),
        run_id: run.run_id.clone(),
        actions,
        resource_predictions: run
            .predictions
            .as_ref()
            .map(|predictions| predictions.snapshot().clone()),
        observation_limitations: result.unavailable.clone(),
        before: before.clone(),
        after,
    };
    match persist_artifact(&run.action_dir, &artifact) {
        Ok(path) => result.artifact_path = Some(path),
        Err(reason) => missing(&mut result.unavailable, "resource_artifact", reason),
    }
    match replay_resource_artifact(
        &artifact,
        plan,
        &run.plan_sha256,
        saved_outcomes,
        &observe_current(),
        run.predictions.as_ref(),
    ) {
        Ok(delta) => result.resource_delta = Some(delta),
        Err(reason) => missing(&mut result.unavailable, "resource_replay", reason),
    }
    result
}

fn artifact_run_id(name: &str) -> Option<&str> {
    let id = name
        .strip_prefix(ARTIFACT_PREFIX)?
        .strip_suffix(ARTIFACT_SUFFIX)?;
    canonical_run_id(id).then_some(id)
}

fn reject(report: &mut ResourceReplayReport, file: &str, reason: impl Into<String>) {
    report.rejected.push(RejectedResourceArtifact {
        artifact_file: file.to_string(),
        reason: reason.into(),
    });
}

/// Load every valid bounded historical run. Files are never selected by mtime,
/// lexical UUID ordering, or a guessed "latest" artifact. The caller supplies a
/// fresh host observation solely for replay identity/time validation; each delta
/// continues to describe its saved apply-time windows and named action IDs.
pub fn load_resource_runs(
    action_dir: &Path,
    plan: &Plan,
    current_plan_sha256: &str,
    saved_outcomes: &[SavedActionOutcome],
    current_observation: &ResourceObservation,
    predictions: Option<&ValidatedResourcePredictions>,
) -> ResourceReplayReport {
    let mut report = ResourceReplayReport::default();
    if !valid_digest(current_plan_sha256) {
        missing(
            &mut report.unavailable,
            "resource_artifacts",
            "the full current canonical plan SHA-256 is unavailable",
        );
        return report;
    }
    if let Err(reason) = ensure_action_directory(action_dir, false) {
        missing(&mut report.unavailable, "resource_artifacts", reason);
        return report;
    }
    let entries = match fs::read_dir(action_dir) {
        Ok(entries) => entries,
        Err(error) => {
            missing(
                &mut report.unavailable,
                "resource_artifacts",
                error.to_string(),
            );
            return report;
        }
    };
    let mut candidates = Vec::new();
    let mut candidate_count = 0;
    let mut declared_bytes = 0u64;
    for (index, entry) in entries.enumerate() {
        if index >= MAX_ACTION_DIRECTORY_ENTRIES {
            missing(&mut report.unavailable, "resource_artifacts", "the action directory exceeds the bounded inspection count; no partial history was selected");
            return report;
        }
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                missing(
                    &mut report.unavailable,
                    "resource_artifacts",
                    error.to_string(),
                );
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
            missing(&mut report.unavailable, "resource_artifacts", "too many resource artifacts for a complete bounded replay; no partial history was selected");
            return report;
        }
        if artifact_run_id(&name).is_none() {
            reject(
                &mut report,
                &name,
                "artifact filename is not a canonical apply-run UUID",
            );
            continue;
        }
        let metadata = match fs::symlink_metadata(entry.path()) {
            Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => metadata,
            Ok(_) => {
                reject(
                    &mut report,
                    &name,
                    "artifact is not a regular file; symlinks are not followed",
                );
                continue;
            }
            Err(error) => {
                reject(&mut report, &name, error.to_string());
                continue;
            }
        };
        if metadata.len() > MAX_RESOURCE_ARTIFACT_BYTES {
            reject(
                &mut report,
                &name,
                "artifact exceeds the per-file byte limit",
            );
            continue;
        }
        declared_bytes = declared_bytes.saturating_add(metadata.len());
        if declared_bytes > MAX_RESOURCE_REPLAY_BYTES {
            missing(&mut report.unavailable, "resource_artifacts", "resource history exceeds the total replay byte limit; no partial history was selected");
            return report;
        }
        candidates.push((name, entry.path()));
    }
    // Deterministic output is useful, but every accepted run is retained.
    candidates.sort_by(|left, right| left.0.cmp(&right.0));
    let mut bytes_read = 0u64;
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
            reject(&mut report, &name, "artifact ceased to be a regular file");
            continue;
        }
        let limit =
            MAX_RESOURCE_ARTIFACT_BYTES.min(MAX_RESOURCE_REPLAY_BYTES.saturating_sub(bytes_read));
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
                "artifact grew beyond a bounded replay byte limit",
            );
            continue;
        }
        let artifact: ResourceObservationArtifact = match serde_json::from_slice(&bytes) {
            Ok(artifact) => artifact,
            Err(error) => {
                reject(
                    &mut report,
                    &name,
                    format!("invalid resource artifact: {error}"),
                );
                continue;
            }
        };
        if artifact_run_id(&name) != Some(artifact.run_id.as_str()) {
            reject(
                &mut report,
                &name,
                "artifact run ID does not match its filename",
            );
            continue;
        }
        match replay_resource_artifact(
            &artifact,
            plan,
            current_plan_sha256,
            saved_outcomes,
            current_observation,
            predictions,
        ) {
            Ok(delta) => report.reports.push(delta),
            Err(reason) => reject(&mut report, &name, reason),
        }
    }
    if report.reports.is_empty() && report.rejected.is_empty() && report.unavailable.is_empty() {
        missing(
            &mut report.unavailable,
            "resource_artifacts",
            "no saved resource observations are available for this session",
        );
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collect::pressure::{MemInfo, PressureSnapshot};
    use pt_common::{ProcessIdentity, StartId};
    use sha2::Digest;

    const BOOT: &str = "11111111-1111-4111-8111-111111111111";
    const RUN_A: &str = "22222222-2222-4222-8222-222222222222";
    const RUN_B: &str = "33333333-3333-4333-8333-333333333333";
    const RUN_C: &str = "44444444-4444-4444-8444-444444444444";

    fn observation(ms: u64) -> ResourceObservation {
        ResourceObservation {
            boot_id: Some(BOOT.into()),
            clock_ticks_per_second: Some(100),
            monotonic_start_ns: Some(ms * 1_000_000),
            monotonic_end_ns: Some(ms * 1_000_000),
            cpu_times: None,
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

    fn window(ms: u64, duration: Duration) -> ResourceObservationWindow {
        let duration_ms = duration.as_millis() as u64;
        let mut samples = vec![observation(ms)];
        if duration_ms > 0 {
            samples.push(observation(ms + duration_ms));
        }
        ResourceObservationWindow {
            requested_duration_ms: duration_ms,
            sample_interval_ms: 1000,
            samples,
        }
    }

    fn stream(window: &ResourceObservationWindow, callback: &mut dyn FnMut(&ResourceObservation)) {
        for sample in &window.samples {
            callback(sample);
        }
    }

    fn fixture() -> (Plan, SavedActionOutcome, String) {
        let target = ProcessIdentity::new(42, StartId::from_linux(BOOT, 10, 42), 1000);
        let plan: Plan = serde_json::from_value(serde_json::json!({
            "plan_id": "store-plan", "session_id": "store-session", "generated_at": "1970-01-01T00:00:00Z", "policy_version": "test", "pre_toggled": [],
            "gates_summary": {"total_candidates": 1, "blocked_candidates": 0, "pre_toggled_actions": 0},
            "actions": [{"action_id": "renice-42", "target": target, "action": "renice", "order": 0, "stage": 1, "timeouts": crate::plan::ActionTimeouts::default(), "pre_checks": [], "rationale": {}, "on_success": [], "on_failure": [], "blocked": false}]
        })).unwrap();
        let saved: SavedActionOutcome = serde_json::from_value(serde_json::json!({
            "action_id": "renice-42", "pid": 42, "action": "renice", "target": target, "status": "success",
            "executed_at": chrono::DateTime::<chrono::Utc>::from_timestamp_millis(2500).unwrap(), "execution_clock": {"boot_id": BOOT, "ticks": 250},
        })).unwrap();
        let digest = hex::encode(sha2::Sha256::digest(serde_json::to_vec(&plan).unwrap()));
        (plan, saved, digest)
    }

    fn artifact(
        plan: &Plan,
        saved: &SavedActionOutcome,
        digest: &str,
        run_id: &str,
        start: u64,
        end: u64,
    ) -> ResourceObservationArtifact {
        ResourceObservationArtifact {
            schema_version: RESOURCE_OBSERVATION_SCHEMA_VERSION,
            session_id: plan.session_id.clone(),
            plan_id: plan.plan_id.clone(),
            plan_sha256: digest.into(),
            run_id: run_id.into(),
            actions: vec![ResourceActionBinding::from_saved(saved).unwrap()],
            resource_predictions: None,
            observation_limitations: Vec::new(),
            before: window(start, Duration::ZERO),
            after: window(end, Duration::ZERO),
        }
    }

    #[test]
    fn historical_limitations_deduplicate_and_older_artifacts_keep_valid_measurements() {
        let temp = tempfile::tempdir().unwrap();
        let (plan, saved, digest) = fixture();
        let legacy = artifact(&plan, &saved, &digest, RUN_A, 1000, 3000);
        let path = persist_artifact(temp.path(), &legacy).unwrap();
        let bytes = fs::read(path).unwrap();
        let document: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert!(document.get("observation_limitations").is_none());
        let decoded: ResourceObservationArtifact = serde_json::from_slice(&bytes).unwrap();
        assert!(decoded.observation_limitations.is_empty());

        let mut limited = artifact(&plan, &saved, &digest, RUN_B, 1000, 3000);
        let reason = "optional probe did not complete";
        limited.before.samples[0].unavailable.push(Unavailable {
            source: "optional_probe".into(),
            reason: reason.into(),
        });
        let limitation = Unavailable {
            source: "before.optional_probe".into(),
            reason: reason.into(),
        };
        // Collection reports can repeat a raw sample's limitation. Neither that
        // overlap nor repeated stored entries should duplicate replay diagnostics.
        limited.observation_limitations = vec![limitation.clone(), limitation];
        persist_artifact(temp.path(), &limited).unwrap();
        let restored = load_resource_runs(
            temp.path(),
            &plan,
            &digest,
            std::slice::from_ref(&saved),
            &observation(4000),
            None,
        );
        assert!(restored.rejected.is_empty());
        assert_eq!(restored.reports.len(), 2);
        for delta in &restored.reports {
            assert!(delta.comparable);
            assert_eq!(delta.available_memory_bytes.delta, Some(2_000_000.0));
            let count = delta
                .unavailable
                .iter()
                .filter(|item| item.source == "before.optional_probe" && item.reason == reason)
                .count();
            if delta.binding.as_ref().unwrap().run_id == RUN_A {
                assert_eq!(count, 0, "an older artifact invents no run limitation");
            } else {
                assert_eq!(delta.binding.as_ref().unwrap().run_id, RUN_B);
                assert_eq!(count, 1);
            }
        }
    }

    #[test]
    fn selected_process_observations_require_canonical_targets_and_a_complete_bounded_set() {
        let (plan, _, _) = fixture();
        let target = plan.actions[0].target.clone();
        assert_eq!(
            checked_observation_targets(&plan, &[target.clone(), target.clone()]).unwrap(),
            std::slice::from_ref(&target)
        );
        let mut foreign = target.clone();
        foreign.uid = 1001;
        assert!(checked_observation_targets(&plan, &[foreign]).is_err());
        let mut weak = target.clone();
        weak.quality = IdentityQuality::NoBootId;
        assert!(checked_observation_targets(&plan, &[weak]).is_err());
        let mut blocked = plan.clone();
        blocked.actions[0].blocked = true;
        assert!(checked_observation_targets(&blocked, std::slice::from_ref(&target)).is_err());
        let mut keep = plan.clone();
        keep.actions[0].action = Action::Keep;
        assert!(checked_observation_targets(&keep, std::slice::from_ref(&target)).is_err());

        let mut conflicting = plan.clone();
        let mut newer = conflicting.actions[0].clone();
        newer.action_id = "newer-42".into();
        newer.target.start_id = StartId::from_linux(BOOT, 11, 42);
        conflicting.actions.push(newer.clone());
        assert!(
            checked_observation_targets(&conflicting, &[target, newer.target])
                .unwrap_err()
                .contains("conflicting incarnations")
        );

        let mut many = plan.clone();
        many.actions.clear();
        let mut targets = Vec::new();
        for i in 0..=MAX_PROCESS_RESOURCE_TARGETS {
            let pid = 100 + i as u32;
            let mut action = plan.actions[0].clone();
            action.action_id = format!("renice-{pid}");
            action.target = ProcessIdentity::new(pid, StartId::from_linux(BOOT, 10, pid), 1000);
            targets.push(action.target.clone());
            many.actions.push(action);
        }
        assert!(checked_observation_targets(&many, &targets)
            .unwrap_err()
            .contains("observation bound"));
        targets.pop();
        assert_eq!(
            checked_observation_targets(&many, &targets).unwrap().len(),
            MAX_PROCESS_RESOURCE_TARGETS
        );
    }

    #[test]
    fn memory_cap_collection_uses_only_selected_canonical_scopes_without_ambiguity() {
        let (mut plan, _, _) = fixture();
        let target = plan.actions[0].target.clone();
        let cap = MemoryCapPlan {
            target: target.clone(),
            scope: crate::action::reversal::ReversalScope {
                cgroup_path: "/user.slice/delegated/workload".into(),
                device: 1,
                inode: 42,
                mount_id: 3,
                boot_id: BOOT.into(),
                mount_namespace_device: 4,
                mount_namespace_inode: 5,
                cgroup_namespace_device: 6,
                cgroup_namespace_inode: 7,
            },
            limit_bytes: 180 * 1024 * 1024,
            observed_high_bytes: None,
            observed_current_bytes: 200 * 1024 * 1024,
            observed_low_bytes: 0,
            observed_min_bytes: 0,
            page_size_bytes: 4096,
        };
        cap.validate(&target).unwrap();
        plan.actions[0].action = Action::CapMemory;
        plan.actions[0].memory_cap = Some(cap.clone());
        let selected = std::slice::from_ref(&target);
        assert_eq!(
            checked_memory_cap_plans(&plan, selected).unwrap(),
            [cap.clone()]
        );
        assert!(checked_memory_cap_plans(&plan, &[]).unwrap().is_empty());

        let mut second_stage = plan.actions[0].clone();
        second_stage.action_id = "later-cap-42".into();
        second_stage.order = 1;
        plan.actions.push(second_stage);
        assert_eq!(checked_memory_cap_plans(&plan, selected).unwrap(), [cap]);
        plan.actions[1].memory_cap.as_mut().unwrap().scope.inode += 1;
        assert!(checked_memory_cap_plans(&plan, selected)
            .unwrap_err()
            .contains("conflicting"));
        plan.actions[1].blocked = true;
        assert_eq!(checked_memory_cap_plans(&plan, selected).unwrap().len(), 1);

        plan.actions[0].memory_cap = None;
        assert!(checked_memory_cap_plans(&plan, selected)
            .unwrap_err()
            .contains("no recorded cgroup binding"));
        plan.actions[0].blocked = true;
        assert!(checked_memory_cap_plans(&plan, selected).unwrap().is_empty());
    }

    #[test]
    fn target_samples_persist_and_replay_without_becoming_freed_memory() {
        let temp = tempfile::tempdir().unwrap();
        let (plan, saved, digest) = fixture();
        let target = plan.actions[0].target.clone();
        let measured = |ms, rss| {
            let mut sample = observation(ms);
            sample.processes = vec![super::super::relief::ProcessResourceObservation {
                target: target.clone(),
                monotonic_start_ns: sample.monotonic_start_ns,
                monotonic_end_ns: sample.monotonic_end_ns,
                user_ticks: Some(10),
                system_ticks: Some(2),
                rss_bytes: Some(rss),
                storage_io: None,
                storage_io_unavailable: None,
                unavailable: Vec::new(),
            }];
            ResourceObservationWindow {
                requested_duration_ms: 0,
                sample_interval_ms: 1000,
                samples: vec![sample],
            }
        };
        let run = begin_resource_run_with(
            temp.path(),
            &plan,
            &digest,
            0,
            &[target.clone(), target.clone()],
            |duration, selected, callback| {
                assert_eq!(duration, Duration::ZERO);
                assert_eq!(selected, std::slice::from_ref(&target));
                let window = measured(1000, 20_000);
                stream(&window, callback);
                Ok(window)
            },
        );
        assert_eq!(run.observed_targets, std::slice::from_ref(&target));
        let report = finish_resource_run_with(
            run,
            &plan,
            std::slice::from_ref(&saved),
            |duration, callback| {
                assert_eq!(duration, Duration::ZERO);
                let window = measured(3000, 15_000);
                stream(&window, callback);
                Ok(window)
            },
            || observation(4000),
        );
        let delta = report.resource_delta.as_ref().unwrap();
        assert_eq!(delta.processes.len(), 1);
        assert_eq!(delta.processes[0].rss_bytes.delta, Some(-5000.0));
        assert_eq!(delta.processes[0].cpu_cores.delta, None);
        assert_eq!(delta.available_memory_bytes.delta, Some(2_000_000.0));
        let restored = load_resource_runs(
            temp.path(),
            &plan,
            &digest,
            &[saved],
            &observation(4000),
            None,
        );
        assert!(restored.rejected.is_empty());
        assert_eq!(restored.reports.len(), 1);
        assert_eq!(restored.reports[0].processes[0].target, target);
        assert_eq!(
            restored.reports[0].processes[0].rss_bytes.delta,
            Some(-5000.0)
        );
        let lines = fs::read_to_string(temp.path().join(SAMPLE_FILE)).unwrap();
        let records: Vec<serde_json::Value> = lines
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(records.len(), 2);
        assert_eq!(
            records[0]["observation"]["processes"][0]["rss_bytes"],
            20_000
        );
        assert_eq!(
            records[1]["observation"]["processes"][0]["rss_bytes"],
            15_000
        );
    }

    #[test]
    fn invalid_target_selection_retains_host_evidence_without_sampling_a_subset() {
        let temp = tempfile::tempdir().unwrap();
        let (plan, _, digest) = fixture();
        let mut wrong = plan.actions[0].target.clone();
        wrong.uid += 1;
        let run = begin_resource_run_with(
            temp.path(),
            &plan,
            &digest,
            0,
            &[plan.actions[0].target.clone(), wrong],
            |duration, selected, callback| {
                assert!(selected.is_empty());
                let measured = window(1000, duration);
                stream(&measured, callback);
                Ok(measured)
            },
        );
        assert!(run.observed_targets.is_empty());
        assert!(run.before.is_some());
        assert!(run
            .unavailable
            .iter()
            .any(|error| error.source == "process_observations"));
    }

    #[test]
    fn artifact_size_is_bounded_before_any_file_is_created() {
        let temp = tempfile::tempdir().unwrap();
        let (plan, saved, digest) = fixture();
        let mut evidence = artifact(&plan, &saved, &digest, RUN_A, 1000, 3000);
        evidence.before.samples[0].unavailable.push(Unavailable {
            source: "oversized_fixture".into(),
            reason: "x".repeat(MAX_RESOURCE_ARTIFACT_BYTES as usize),
        });
        let error = persist_artifact(temp.path(), &evidence).unwrap_err();
        assert!(error.contains("byte limit"), "{error}");
        assert_eq!(fs::read_dir(temp.path()).unwrap().count(), 0);
    }

    #[test]
    fn baseline_streams_run_identity_and_appends_without_replacing_previous_samples() {
        let temp = tempfile::tempdir().unwrap();
        let action_dir = temp.path().join("action");
        let (plan, _, digest) = fixture();
        let run = begin_resource_run_with(
            &action_dir,
            &plan,
            &digest,
            15_000,
            &[],
            |duration, _, callback| {
                assert_eq!(
                    duration,
                    if cfg!(target_os = "linux") {
                        Duration::from_millis(500)
                    } else {
                        Duration::ZERO
                    }
                );
                let measured = window(1000, duration);
                stream(&measured, callback);
                Ok(measured)
            },
        );
        assert!(run.before.is_some());
        assert!(run.unavailable.is_empty());
        let first_bytes = fs::read(action_dir.join(SAMPLE_FILE)).unwrap();
        let first_records: Vec<serde_json::Value> = String::from_utf8(first_bytes.clone())
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert!(!first_records.is_empty());
        for record in first_records {
            assert_eq!(record["run_id"], run.run_id);
            assert_eq!(record["session_id"], plan.session_id);
            assert_eq!(record["plan_sha256"], digest);
            assert_eq!(record["phase"], "before");
        }
        let next = begin_resource_run_with(
            &action_dir,
            &plan,
            &digest,
            0,
            &[],
            |duration, _, callback| {
                assert_eq!(duration, Duration::ZERO);
                let measured = window(2000, duration);
                stream(&measured, callback);
                Ok(measured)
            },
        );
        assert_ne!(run.run_id, next.run_id);
        let appended = fs::read(action_dir.join(SAMPLE_FILE)).unwrap();
        assert!(appended.starts_with(&first_bytes));
        assert!(appended.len() > first_bytes.len());
        let invalid = begin_resource_run_with(
            &action_dir,
            &plan,
            "not-a-full-digest",
            0,
            &[],
            |_, _, _| panic!("invalid binding must not collect"),
        );
        assert!(invalid.before.is_none());
        let invalid = begin_resource_run_with(
            &action_dir,
            &plan,
            &digest,
            MAX_RESOURCE_WINDOW_MS + 1,
            &[],
            |_, _, _| panic!("unbounded duration must not collect"),
        );
        assert!(invalid.before.is_none());
    }

    #[test]
    fn finish_persists_one_exclusive_artifact_and_replays_the_actual_observations() {
        let temp = tempfile::tempdir().unwrap();
        let action_dir = temp.path().join("action");
        let (plan, saved, digest) = fixture();
        let run = begin_resource_run_with(
            &action_dir,
            &plan,
            &digest,
            0,
            &[],
            |duration, _, callback| {
                let measured = window(1000, duration);
                stream(&measured, callback);
                Ok(measured)
            },
        );
        let report = finish_resource_run_with(
            run,
            &plan,
            std::slice::from_ref(&saved),
            |duration, callback| {
                assert_eq!(duration, Duration::ZERO);
                let measured = window(3000, duration);
                stream(&measured, callback);
                Ok(measured)
            },
            || observation(4000),
        );
        assert_eq!(
            report
                .resource_delta
                .as_ref()
                .unwrap()
                .available_memory_bytes
                .delta,
            Some(2_000_000.0)
        );
        let path = report.artifact_path.as_ref().unwrap();
        let persisted = fs::read(path).unwrap();
        let artifact: ResourceObservationArtifact = serde_json::from_slice(&persisted).unwrap();
        assert_eq!(artifact.run_id, report.run_id);
        assert!(persist_artifact(&action_dir, &artifact).is_err());
        assert_eq!(
            fs::read(path).unwrap(),
            persisted,
            "existing runs must not be overwritten"
        );
        let replay = load_resource_runs(
            &action_dir,
            &plan,
            &digest,
            &[saved],
            &observation(5000),
            None,
        );
        assert_eq!(replay.reports.len(), 1);
        assert!(replay.rejected.is_empty());
        assert_eq!(
            replay.reports[0].binding.as_ref().unwrap().run_id,
            report.run_id
        );
        let samples: Vec<serde_json::Value> = fs::read_to_string(action_dir.join(SAMPLE_FILE))
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(samples.len(), 2);
        assert_eq!(samples[0]["phase"], "before");
        assert_eq!(samples[1]["phase"], "after");
    }

    #[test]
    fn saved_predictions_survive_apply_resume_replay_without_later_recalculation() {
        use crate::decision::Action;
        use crate::verify::resource_prediction::{
            ActionResourcePrediction, PrivateMemoryPrediction, ResourcePredictionSnapshot,
            RESOURCE_PREDICTION_SCHEMA_VERSION,
        };
        let temp = tempfile::tempdir().unwrap();
        let (mut plan, mut saved, _) = fixture();
        plan.actions[0].action = Action::Kill;
        saved.action = Some(Action::Kill);
        saved.command = Some("sleep 30".into());
        saved.parent_pid = Some(1);
        let snapshot = ResourcePredictionSnapshot {
            schema_version: RESOURCE_PREDICTION_SCHEMA_VERSION,
            session_id: plan.session_id.clone(),
            plan_id: plan.plan_id.clone(),
            generated_at: "1970-01-01T00:00:01Z".into(),
            actions: vec![ActionResourcePrediction {
                action_id: plan.actions[0].action_id.clone(),
                action: Action::Kill,
                target: plan.actions[0].target.clone(),
                memory: Some(PrivateMemoryPrediction::new(40, 60, Some(9000), 900).unwrap()),
                cpu: None,
                cpu_throttle: None,
                file_descriptors: None,
                disk: None,
                unavailable: Vec::new(),
            }],
        };
        let predictions = snapshot.validate(&plan).unwrap();
        let mut canonical = serde_json::to_value(&plan).unwrap();
        canonical["resource_predictions"] = serde_json::to_value(&snapshot).unwrap();
        let digest = hex::encode(sha2::Sha256::digest(
            serde_json::to_vec(&canonical).unwrap(),
        ));
        let mut run = begin_resource_run_with(
            temp.path(),
            &plan,
            &digest,
            0,
            &[],
            |duration, _, callback| {
                let measured = window(1000, duration);
                stream(&measured, callback);
                Ok(measured)
            },
        );
        run.predictions = Some(predictions.clone());
        let report = finish_resource_run_with(
            run,
            &plan,
            std::slice::from_ref(&saved),
            |duration, callback| {
                let measured = window(3000, duration);
                stream(&measured, callback);
                Ok(measured)
            },
            || observation(4000),
        );
        assert!(
            report.artifact_path.is_some(),
            "resource artifact was unavailable: {:?}",
            report.unavailable
        );
        let stored: ResourceObservationArtifact =
            serde_json::from_slice(&fs::read(report.artifact_path.unwrap()).unwrap()).unwrap();
        assert_eq!(stored.resource_predictions.as_ref(), Some(&snapshot));
        let comparison = report
            .resource_delta
            .as_ref()
            .unwrap()
            .prediction_comparison
            .as_ref()
            .unwrap();
        assert_eq!(comparison.memory.predicted, Some(100.0));
        assert_eq!(comparison.memory.observed, Some(2_000_000.0));
        assert_eq!(comparison.cpu.predicted, None);

        let mut resume_skip = saved.clone();
        resume_skip.status = "already_completed".into();
        resume_skip.executed_at = None;
        let outcomes = [saved, resume_skip];
        let replay = load_resource_runs(
            temp.path(),
            &plan,
            &digest,
            &outcomes,
            &observation(5000),
            Some(&predictions),
        );
        assert_eq!(replay.reports.len(), 1);
        let comparison = replay.reports[0].prediction_comparison.as_ref().unwrap();
        assert_eq!(comparison.memory.predicted, Some(100.0));
        assert_eq!(comparison.unique_targets, 1);

        let mut changed = snapshot;
        changed.actions[0].memory =
            Some(PrivateMemoryPrediction::new(4000, 6000, None, 900).unwrap());
        let changed = changed.validate(&plan).unwrap();
        let replay = load_resource_runs(
            temp.path(),
            &plan,
            &digest,
            &outcomes,
            &observation(5000),
            Some(&changed),
        );
        assert_eq!(
            replay.reports.len(),
            1,
            "valid original host observations survive a forecast mismatch"
        );
        assert!(replay.reports[0].prediction_comparison.is_none());
        assert!(replay.reports[0]
            .unavailable
            .iter()
            .any(|item| item.source == "resource_predictions"));
        let wrong_hash = "b".repeat(64);
        let rejected = load_resource_runs(
            temp.path(),
            &plan,
            &wrong_hash,
            &outcomes,
            &observation(5000),
            Some(&predictions),
        );
        assert!(rejected.reports.is_empty());
        assert_eq!(rejected.rejected.len(), 1);
    }

    #[test]
    fn timeout_budget_shortens_baseline_and_settle_without_changing_execution_evidence() {
        let (plan, saved, digest) = fixture();
        let rate_window = |ms, duration| {
            let mut measured = window(ms, duration);
            for sample in &mut measured.samples {
                let ticks = sample.pressure.sampled_at_ms / 10;
                sample.cpu_times = Some(super::super::relief::HostCpuTimes {
                    user: ticks,
                    nice: 0,
                    system: 0,
                    idle: ticks,
                    iowait: 0,
                    irq: 0,
                    softirq: 0,
                    steal: 0,
                });
            }
            measured
        };
        for remaining_ms in [0, 50] {
            let temp = tempfile::tempdir().unwrap();
            let mut run = begin_resource_run_with(
                temp.path(),
                &plan,
                &digest,
                120,
                &[],
                |duration, _, callback| {
                    assert_eq!(
                        duration,
                        if cfg!(target_os = "linux") {
                            Duration::from_millis(120)
                        } else {
                            Duration::ZERO
                        }
                    );
                    let measured = rate_window(1000, duration);
                    stream(&measured, callback);
                    Ok(measured)
                },
            );
            run.cap_settle_ms(500);
            assert_eq!(
                run.settle_ms, 120,
                "a larger remaining budget cannot extend the requested wait"
            );
            assert!(!run
                .unavailable
                .iter()
                .any(|item| item.source == "settle_timeout_budget"));
            run.cap_settle_ms(remaining_ms);
            run.cap_settle_ms(remaining_ms);
            assert_eq!(run.settle_ms, remaining_ms);
            assert_eq!(
                run.unavailable
                    .iter()
                    .filter(|item| item.source == "settle_timeout_budget")
                    .count(),
                1,
                "repeating the same cap must not duplicate its limitation"
            );
            let expected_ms = if cfg!(target_os = "linux") {
                remaining_ms
            } else {
                0
            };
            let report = finish_resource_run_with(
                run,
                &plan,
                std::slice::from_ref(&saved),
                |duration, callback| {
                    assert_eq!(duration, Duration::from_millis(expected_ms));
                    let measured = rate_window(3000, duration);
                    stream(&measured, callback);
                    Ok(measured)
                },
                || observation(4000),
            );
            assert_eq!(
                report.after.as_ref().unwrap().requested_duration_ms,
                expected_ms
            );
            assert!(report
                .unavailable
                .iter()
                .any(|item| item.source == "settle_timeout_budget"
                    && item
                        .reason
                        .contains(&format!("120 ms to {remaining_ms} ms"))));
            let artifact: ResourceObservationArtifact =
                serde_json::from_slice(&fs::read(report.artifact_path.unwrap()).unwrap()).unwrap();
            assert_eq!(artifact.actions[0].status, "success");
            assert_eq!(artifact.actions[0].executed_at, saved.executed_at.unwrap());
            assert!(artifact
                .observation_limitations
                .iter()
                .any(|item| item.source == "settle_timeout_budget"));
            let reloaded = load_resource_runs(
                temp.path(),
                &plan,
                &digest,
                std::slice::from_ref(&saved),
                &observation(4000),
                None,
            );
            assert!(reloaded.rejected.is_empty());
            assert_eq!(reloaded.reports.len(), 1);
            for delta in [report.resource_delta.as_ref().unwrap(), &reloaded.reports[0]] {
                assert!(delta.comparable);
                assert!(delta.available_memory_bytes.delta.is_some());
                let limitations: Vec<_> = delta
                    .unavailable
                    .iter()
                    .filter(|item| item.source == "settle_timeout_budget")
                    .collect();
                assert_eq!(limitations.len(), 1);
                assert!(limitations[0]
                    .reason
                    .contains(&format!("120 ms to {remaining_ms} ms")));
                if expected_ms == 0 {
                    assert!(delta.after_window.cpu_usage.is_none());
                    assert!(delta.after_window.pressure_rates.is_none());
                } else {
                    assert_eq!(delta.cpu.busy_percent.after, Some(50.0));
                    assert_eq!(delta.cpu.busy_percent.delta, Some(0.0));
                }
            }
        }
    }

    #[test]
    fn unexecuted_or_unmeasurable_runs_never_spend_a_settle_wait() {
        let temp = tempfile::tempdir().unwrap();
        let (plan, saved, digest) = fixture();
        for status in [
            "none",
            "dry_run",
            "shadow",
            "precheck_blocked",
            "failed_without_execution",
        ] {
            let run = begin_resource_run_with(
                temp.path(),
                &plan,
                &digest,
                15_000,
                &[],
                |duration, _, callback| {
                    let measured = window(1000, duration);
                    stream(&measured, callback);
                    Ok(measured)
                },
            );
            let mut outcomes = vec![saved.clone()];
            match status {
                "none" => outcomes.clear(),
                "failed_without_execution" => {
                    outcomes[0].status = "failed".into();
                    outcomes[0].executed_at = None;
                    outcomes[0].execution_clock = None;
                }
                status => outcomes[0].status = status.into(),
            }
            let report = finish_resource_run_with(
                run,
                &plan,
                &outcomes,
                |_, _| panic!("{status} must not settle"),
                || panic!("{status} must not replay"),
            );
            assert!(report.after.is_none());
            assert!(report.artifact_path.is_none());
            assert!(report.resource_delta.is_none());
            assert!(!report.unavailable.is_empty());
        }
        for missing in ["boot", "incomplete"] {
            let run = begin_resource_run_with(
                temp.path(),
                &plan,
                &digest,
                15_000,
                &[],
                |_, _, callback| {
                    let mut measured = window(1000, Duration::ZERO);
                    if missing == "boot" {
                        measured.samples[0].boot_id = None;
                    } else {
                        measured.requested_duration_ms = 500;
                    }
                    stream(&measured, callback);
                    Ok(measured)
                },
            );
            let report = finish_resource_run_with(
                run,
                &plan,
                std::slice::from_ref(&saved),
                |_, _| panic!("{missing} must not settle"),
                || panic!("{missing} must not replay"),
            );
            assert!(report.after.is_none());
            assert!(!report.unavailable.is_empty());
        }
    }

    #[test]
    fn storage_failure_retains_live_observations_and_preserves_existing_evidence() {
        let temp = tempfile::tempdir().unwrap();
        fs::create_dir(temp.path().join(SAMPLE_FILE)).unwrap();
        let (plan, saved, digest) = fixture();
        let run = begin_resource_run_with(
            temp.path(),
            &plan,
            &digest,
            0,
            &[],
            |duration, _, callback| {
                let measured = window(1000, duration);
                stream(&measured, callback);
                Ok(measured)
            },
        );
        assert!(run
            .unavailable
            .iter()
            .any(|item| item.source == "resource_samples"));
        let occupied = temp
            .path()
            .join(format!("{ARTIFACT_PREFIX}{}{ARTIFACT_SUFFIX}", run.run_id));
        fs::write(&occupied, b"previous evidence must survive").unwrap();
        let report = finish_resource_run_with(
            run,
            &plan,
            &[saved],
            |duration, callback| {
                let measured = window(3000, duration);
                stream(&measured, callback);
                Ok(measured)
            },
            || observation(4000),
        );
        assert!(report.artifact_path.is_none());
        assert!(
            report.resource_delta.is_some(),
            "valid live observations survive a persistence failure"
        );
        let delta = report.resource_delta.as_ref().unwrap();
        assert!(delta
            .unavailable
            .iter()
            .any(|item| item.source == "resource_samples"));
        assert!(!delta
            .unavailable
            .iter()
            .any(|item| item.source == "resource_artifact"));
        // The artifact write failed after its limitations were captured. That
        // later persistence failure belongs to the live result, not saved history.
        assert!(report
            .unavailable
            .iter()
            .any(|item| item.source == "resource_artifact"));
        assert_eq!(
            fs::read(occupied).unwrap(),
            b"previous evidence must survive"
        );
    }

    #[test]
    fn appending_after_a_torn_sample_preserves_it_and_keeps_new_records_parseable() {
        let temp = tempfile::tempdir().unwrap();
        let sample_path = temp.path().join(SAMPLE_FILE);
        let torn = b"{\"run_id\":\"unfinished";
        fs::write(&sample_path, torn).unwrap();
        let (plan, _, digest) = fixture();
        let run = begin_resource_run_with(
            temp.path(),
            &plan,
            &digest,
            0,
            &[],
            |duration, _, callback| {
                let measured = window(1000, duration);
                stream(&measured, callback);
                Ok(measured)
            },
        );
        let bytes = fs::read(&sample_path).unwrap();
        assert!(bytes.starts_with(torn));
        assert_eq!(bytes[torn.len()], b'\n');
        let new: serde_json::Value = serde_json::from_slice(&bytes[torn.len() + 1..]).unwrap();
        assert_eq!(new["run_id"], run.run_id);
        assert!(run
            .unavailable
            .iter()
            .any(|item| item.reason.contains("incomplete prior raw record")));
    }

    #[test]
    fn loader_returns_all_bound_runs_and_explicit_rejections_without_latest_file_guessing() {
        let temp = tempfile::tempdir().unwrap();
        let (mut plan, first, _) = fixture();
        let mut second_action = plan.actions[0].clone();
        second_action.action_id = "renice-43".into();
        second_action.order = 1;
        second_action.target = ProcessIdentity::new(43, StartId::from_linux(BOOT, 10, 43), 1000);
        plan.actions.push(second_action.clone());
        plan.gates_summary.total_candidates = 2;
        let mut second = first.clone();
        second.action_id = second_action.action_id.clone();
        second.pid = 43;
        second.target = Some(second_action.target);
        second.executed_at = chrono::DateTime::<chrono::Utc>::from_timestamp_millis(6500);
        second.execution_clock.as_mut().unwrap().ticks = 650;
        let digest = hex::encode(sha2::Sha256::digest(serde_json::to_vec(&plan).unwrap()));
        persist_artifact(
            temp.path(),
            &artifact(&plan, &first, &digest, RUN_A, 1000, 3000),
        )
        .unwrap();
        persist_artifact(
            temp.path(),
            &artifact(&plan, &second, &digest, RUN_B, 5000, 7000),
        )
        .unwrap();
        fs::write(
            temp.path()
                .join(format!("{ARTIFACT_PREFIX}{RUN_C}{ARTIFACT_SUFFIX}")),
            b"incomplete-json",
        )
        .unwrap();
        let saved = vec![first.clone(), second];
        let report = load_resource_runs(
            temp.path(),
            &plan,
            &digest,
            &saved,
            &observation(8000),
            None,
        );
        assert_eq!(report.reports.len(), 2);
        assert_eq!(report.rejected.len(), 1);
        let mut ids: Vec<_> = report
            .reports
            .iter()
            .flat_map(|report| report.binding.as_ref().unwrap().action_ids.clone())
            .collect();
        ids.sort();
        assert_eq!(ids, vec!["renice-42", "renice-43"]);

        let mut latest = saved;
        let mut retry = first;
        retry.executed_at = chrono::DateTime::<chrono::Utc>::from_timestamp_millis(7500);
        retry.execution_clock.as_mut().unwrap().ticks = 750;
        latest.push(retry);
        let stale = load_resource_runs(
            temp.path(),
            &plan,
            &digest,
            &latest,
            &observation(8000),
            None,
        );
        assert_eq!(stale.reports.len(), 1);
        assert_eq!(
            stale.reports[0].binding.as_ref().unwrap().action_ids,
            vec!["renice-43"]
        );
        assert_eq!(stale.rejected.len(), 2);
    }

    #[test]
    fn loader_enforces_names_sizes_counts_and_filename_identity() {
        let temp = tempfile::tempdir().unwrap();
        let (plan, saved, digest) = fixture();
        let wrong_name = temp
            .path()
            .join(format!("{ARTIFACT_PREFIX}{RUN_B}{ARTIFACT_SUFFIX}"));
        fs::write(
            &wrong_name,
            serde_json::to_vec(&artifact(&plan, &saved, &digest, RUN_A, 1000, 3000)).unwrap(),
        )
        .unwrap();
        let oversized = File::create(
            temp.path()
                .join(format!("{ARTIFACT_PREFIX}{RUN_C}{ARTIFACT_SUFFIX}")),
        )
        .unwrap();
        oversized.set_len(MAX_RESOURCE_ARTIFACT_BYTES + 1).unwrap();
        fs::write(temp.path().join("resource_delta-not-a-uuid.json"), b"{}").unwrap();
        let report = load_resource_runs(
            temp.path(),
            &plan,
            &digest,
            std::slice::from_ref(&saved),
            &observation(4000),
            None,
        );
        assert!(report.reports.is_empty());
        assert_eq!(report.rejected.len(), 3);
        assert!(report
            .rejected
            .iter()
            .any(|item| item.reason.contains("does not match its filename")));
        assert!(report
            .rejected
            .iter()
            .any(|item| item.reason.contains("byte limit")));
        assert!(report
            .rejected
            .iter()
            .any(|item| item.reason.contains("canonical apply-run UUID")));
        let many = tempfile::tempdir().unwrap();
        for _ in 0..=MAX_RESOURCE_ARTIFACTS {
            let name = format!("{ARTIFACT_PREFIX}{}{ARTIFACT_SUFFIX}", uuid::Uuid::new_v4());
            fs::write(many.path().join(name), b"{}").unwrap();
        }
        let report = load_resource_runs(
            many.path(),
            &plan,
            &digest,
            &[saved],
            &observation(4000),
            None,
        );
        assert!(report.reports.is_empty());
        assert!(report
            .unavailable
            .iter()
            .any(|item| item.reason.contains("too many resource artifacts")));
    }

    #[cfg(unix)]
    #[test]
    fn evidence_symlinks_are_not_followed_or_modified() {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir().unwrap();
        let action_dir = temp.path().join("action");
        fs::create_dir(&action_dir).unwrap();
        let outside = temp.path().join("outside");
        fs::write(&outside, b"do not follow or modify").unwrap();
        symlink(&outside, action_dir.join(SAMPLE_FILE)).unwrap();
        symlink(
            &outside,
            action_dir.join(format!("{ARTIFACT_PREFIX}{RUN_A}{ARTIFACT_SUFFIX}")),
        )
        .unwrap();
        let (plan, saved, digest) = fixture();
        let run = begin_resource_run_with(
            &action_dir,
            &plan,
            &digest,
            0,
            &[],
            |duration, _, callback| {
                let measured = window(1000, duration);
                stream(&measured, callback);
                Ok(measured)
            },
        );
        assert!(run
            .unavailable
            .iter()
            .any(|item| item.source == "resource_samples"));
        let replay = load_resource_runs(
            &action_dir,
            &plan,
            &digest,
            &[saved],
            &observation(4000),
            None,
        );
        assert!(replay.reports.is_empty());
        assert_eq!(replay.rejected.len(), 1);
        assert!(replay.rejected[0].reason.contains("symlinks"));
        assert_eq!(fs::read(outside).unwrap(), b"do not follow or modify");
    }
}
