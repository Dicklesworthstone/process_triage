//! Descriptive efficacy reports from validated saved apply windows.
//!
//! Callers must replay raw observations against their canonical plan and action
//! journal before calling this module. A host-wide change is one observation per
//! apply run, never a training label or an effect assigned to every action.

use super::goal_observation::{
    GoalObservationReplayReport, GoalObservationScope, RejectedGoalObservation,
    ReplayedGoalObservations,
};
use super::relief::{
    MemoryCapResourceDelta, ObservedMetricDelta, PsiResourceDelta, ResourceDelta,
    ResourceEvidenceBinding,
};
use super::relief_store::{RejectedResourceArtifact, ResourceReplayReport, MAX_RESOURCE_ARTIFACTS};
use super::resource_prediction::{
    ResourcePredictionComparison, RunResourcePredictionComparison, ValidatedResourcePredictions,
};
use super::SavedActionOutcome;
use crate::collect::pressure::Unavailable;
use crate::decision::Action;
use crate::plan::{ActionRouting, Plan, PlanAction};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// All three inputs must come from the same canonical saved plan and replay.
/// The optional forecasts are the original snapshot accepted by resource replay.
#[derive(Clone, Copy)]
pub struct SupplementalGoalEvidence<'a> {
    pub observations: &'a GoalObservationReplayReport,
    pub predictions: Option<&'a ValidatedResourcePredictions>,
    pub scope: &'a GoalObservationScope,
}

#[derive(Debug, Serialize)]
pub struct EfficacyReport {
    pub session_id: String,
    pub host_id: String,
    pub evidence_scope: String,
    pub coverage: EfficacyCoverage,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub goal_coverage: Option<GoalEfficacyCoverage>,
    pub resources: Vec<ResourceEfficacySummary>,
    pub runs: Vec<EfficacyRun>,
    pub rejected: Vec<RejectedResourceArtifact>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub goal_rejected: Vec<RejectedGoalObservation>,
    pub unavailable: Vec<Unavailable>,
    pub limitations: Vec<String>,
}

#[derive(Debug, Default, Serialize)]
pub struct EfficacyCoverage {
    pub accepted_runs: usize,
    pub rejected_artifacts: usize,
    pub excluded_run_reports: usize,
    pub runs_with_predictions: usize,
    pub runs_without_predictions: usize,
    pub unavailable_sources: usize,
}

#[derive(Debug, Default, Serialize)]
pub struct GoalEfficacyCoverage {
    pub accepted_runs: usize,
    pub rejected_artifacts: usize,
    pub excluded_run_reports: usize,
    pub missing_runs: usize,
    pub unavailable_sources: usize,
}

#[derive(Debug, Serialize)]
pub struct ResourceEfficacySummary {
    pub resource: String,
    pub unit: String,
    pub run_count: usize,
    pub observed_runs: usize,
    pub unavailable_observation_runs: usize,
    pub complete_forecast_runs: usize,
    pub comparable_runs: usize,
    pub unavailable_runs: usize,
    pub zero_forecast_runs: usize,
    /// Comparable observations with negative improvement are retained.
    pub worsened_runs: usize,
    /// Negative measured change, including runs without a comparable forecast.
    pub worsened_observed_runs: usize,
    pub ratio_runs: usize,
    pub relative_error_runs: usize,
    pub mean_signed_error: Option<f64>,
    pub mean_absolute_error: Option<f64>,
    pub mean_observed_to_predicted_ratio: Option<f64>,
    pub median_observed_to_predicted_ratio: Option<f64>,
    pub minimum_observed_to_predicted_ratio: Option<f64>,
    pub maximum_observed_to_predicted_ratio: Option<f64>,
    /// 100 * abs(observed - predicted) / predicted, for positive forecasts.
    /// The denominator is the forecast, not the observed value.
    pub mean_absolute_prediction_relative_error_percent: Option<f64>,
}

#[derive(Debug, Serialize)]
pub struct EfficacyAttempt {
    pub action_id: String,
    pub action: Option<Action>,
    pub status: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct EfficacyRun {
    pub binding: ResourceEvidenceBinding,
    pub before_at_ms: Option<u64>,
    pub after_at_ms: Option<u64>,
    pub comparable: bool,
    pub before_window_complete: bool,
    pub after_window_complete: bool,
    pub observed_logical_cpus: Option<u32>,
    pub attempts: Vec<EfficacyAttempt>,
    pub successful_attempts: usize,
    pub failed_attempts: usize,
    pub unknown_attempts: usize,
    pub prediction_generated_at: Option<String>,
    pub successful_action_ids: Vec<String>,
    pub resources: Vec<ResourceEfficacyObservation>,
    pub memory_caps: Vec<MemoryCapEfficacyObservation>,
    pub goal_observations_available: bool,
    pub ports: Vec<PortEfficacyObservation>,
    pub unavailable: Vec<Unavailable>,
}

#[derive(Debug, Serialize)]
pub struct ResourceEfficacyObservation {
    pub resource: String,
    pub unit: String,
    pub predicted: Option<f64>,
    pub known_subtotal: Option<f64>,
    pub known_targets: usize,
    /// Positive means resource improvement. Censuses use before minus after;
    /// memory and disk availability use after minus before.
    pub observed: Option<f64>,
    pub before: Option<f64>,
    pub after: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observation_scope: Option<String>,
    pub observed_minus_predicted: Option<f64>,
    pub observed_to_predicted_ratio: Option<f64>,
    pub absolute_prediction_relative_error_percent: Option<f64>,
    pub complete: bool,
    pub comparable: bool,
    pub missing_action_ids: Vec<String>,
    pub unavailable: Vec<String>,
}

/// Port occupancy is an observation, not a numerical recovery forecast or a
/// claim that a particular action released an exclusive socket.
#[derive(Debug, Serialize)]
pub struct PortEfficacyObservation {
    pub port: u16,
    pub before_occupied: Option<bool>,
    pub after_occupied: Option<bool>,
    pub comparable: bool,
    pub became_available: Option<bool>,
    pub became_occupied: Option<bool>,
    pub unavailable: Vec<String>,
}

/// Local controller evidence is separate from the host forecast comparisons.
/// The session/run/action binding locates the original scope without copying
/// command lines, cgroup paths or process identities into this compact report.
#[derive(Debug, Serialize)]
pub struct MemoryCapEfficacyObservation {
    pub action_id: String,
    pub comparable: bool,
    pub before_window_complete: bool,
    pub after_window_complete: bool,
    /// Positive delta means more charged memory; it does not mean bytes freed.
    pub memory_current_bytes: ObservedMetricDelta,
    /// Positive pressure delta means worse pressure in the observed cgroup.
    pub memory_pressure: PsiResourceDelta,
    pub events_source: String,
    pub event_deltas: BTreeMap<String, u64>,
    pub high_events_delta: Option<u64>,
    pub planned_limit_observed: Option<bool>,
    pub high_throttling_observed: Option<bool>,
    pub unavailable: Vec<Unavailable>,
}

#[derive(Clone, Copy)]
enum Resource {
    Memory,
    Cpu,
    FileDescriptors,
    ProcessCount,
    Disk,
}

const RESOURCES: [Resource; 5] = [
    Resource::Memory,
    Resource::Cpu,
    Resource::FileDescriptors,
    Resource::ProcessCount,
    Resource::Disk,
];

impl Resource {
    fn name(self) -> &'static str {
        match self {
            Self::Memory => "memory",
            Self::Cpu => "cpu",
            Self::FileDescriptors => "file_descriptors",
            Self::ProcessCount => "process_count",
            Self::Disk => "disk",
        }
    }

    fn unit(self) -> &'static str {
        match self {
            Self::Memory => "bytes",
            Self::Cpu => "fraction_of_host_capacity",
            Self::FileDescriptors => "descriptor_count",
            Self::ProcessCount => "processes",
            Self::Disk => "bytes",
        }
    }

    fn prediction(
        self,
        comparison: &RunResourcePredictionComparison,
    ) -> Option<&ResourcePredictionComparison> {
        match self {
            Self::Memory => Some(&comparison.memory),
            Self::Cpu => Some(&comparison.cpu),
            Self::FileDescriptors => Some(&comparison.file_descriptors),
            Self::ProcessCount | Self::Disk => None,
        }
    }

    fn observed(self, delta: &ResourceDelta) -> Option<f64> {
        if !delta.comparable {
            return None;
        }
        finite(match self {
            Self::Memory => delta.available_memory_bytes.delta,
            Self::Cpu if delta.cpu_capacity_comparable => {
                delta.cpu.busy_percent.delta.map(|change| -change / 100.0)
            }
            Self::Cpu | Self::FileDescriptors | Self::ProcessCount | Self::Disk => None,
        })
    }
}

fn finite(value: Option<f64>) -> Option<f64> {
    value.filter(|value| value.is_finite())
}

fn nonnegative(value: Option<f64>) -> Option<f64> {
    finite(value).filter(|value| *value >= 0.0)
}

fn note(errors: &mut Vec<String>, reason: impl Into<String>) {
    let reason = reason.into();
    if !errors.contains(&reason) {
        errors.push(reason);
    }
}

fn canonical_uuid(value: &str) -> bool {
    uuid::Uuid::parse_str(value).is_ok_and(|id| !id.is_nil() && id.to_string() == value)
}

fn run_binding(delta: &ResourceDelta) -> Result<&ResourceEvidenceBinding, &'static str> {
    let binding = delta
        .binding
        .as_ref()
        .ok_or("run has no validated execution binding")?;
    if !canonical_uuid(&binding.run_id) || !canonical_uuid(&binding.boot_id) {
        return Err("run has no canonical apply-run or boot identity");
    }
    let unique: BTreeSet<_> = binding.action_ids.iter().collect();
    if binding.action_ids.is_empty()
        || unique.len() != binding.action_ids.len()
        || binding.action_ids.iter().any(String::is_empty)
    {
        return Err("run has missing or repeated bound action IDs");
    }
    if delta.scope != "host" {
        return Err("run does not describe host resource observations");
    }
    Ok(binding)
}

fn attempts_for(
    binding: &ResourceEvidenceBinding,
    canonical: &BTreeMap<&str, &SavedActionOutcome>,
) -> Vec<EfficacyAttempt> {
    binding
        .action_ids
        .iter()
        .map(|action_id| {
            let recorded = canonical
                .get(action_id.as_str())
                .filter(|outcome| {
                    outcome.preview.is_none() && outcome.control_started != Some(false)
                })
                .and_then(|outcome| super::relief::ResourceActionBinding::from_saved(outcome).ok())
                .filter(|outcome| outcome.execution_clock.boot_id == binding.boot_id);
            EfficacyAttempt {
                action_id: action_id.clone(),
                action: recorded.as_ref().map(|outcome| outcome.action),
                status: recorded.map(|outcome| outcome.status),
            }
        })
        .collect()
}

fn resource_observation(
    resource: Resource,
    delta: &ResourceDelta,
    attempts: &[EfficacyAttempt],
) -> ResourceEfficacyObservation {
    let observed = resource.observed(delta);
    let mut row = ResourceEfficacyObservation {
        resource: resource.name().into(),
        unit: resource.unit().into(),
        predicted: None,
        known_subtotal: None,
        known_targets: 0,
        observed,
        before: match resource {
            Resource::Memory => finite(delta.available_memory_bytes.before),
            Resource::Cpu => finite(delta.cpu.busy_percent.before.map(|value| value / 100.0)),
            _ => None,
        },
        after: match resource {
            Resource::Memory => finite(delta.available_memory_bytes.after),
            Resource::Cpu => finite(delta.cpu.busy_percent.after.map(|value| value / 100.0)),
            _ => None,
        },
        observation_scope: None,
        observed_minus_predicted: None,
        observed_to_predicted_ratio: None,
        absolute_prediction_relative_error_percent: None,
        complete: false,
        comparable: false,
        missing_action_ids: Vec::new(),
        unavailable: Vec::new(),
    };
    let Some(comparison) = &delta.prediction_comparison else {
        note(
            &mut row.unavailable,
            "original validated planning-time forecast is unavailable",
        );
        return row;
    };
    let Some(prediction) = resource.prediction(comparison) else {
        note(
            &mut row.unavailable,
            "validated supplemental goal evidence is required for this resource",
        );
        return row;
    };
    row.unavailable.clone_from(&prediction.unavailable);
    row.missing_action_ids
        .clone_from(&prediction.missing_action_ids);
    if prediction.unit != resource.unit() {
        note(
            &mut row.unavailable,
            "forecast unit does not match this resource; values were not combined",
        );
        return row;
    }
    row.predicted = nonnegative(prediction.predicted);
    row.known_subtotal = nonnegative(prediction.known_subtotal);
    row.known_targets = prediction.known_targets;
    row.complete =
        prediction.complete && row.predicted.is_some() && prediction.missing_action_ids.is_empty();
    let successful: BTreeSet<_> = comparison
        .successful_action_ids
        .iter()
        .map(String::as_str)
        .collect();
    let actual: BTreeSet<_> = attempts
        .iter()
        .filter(|attempt| attempt.status.as_deref() == Some("success"))
        .map(|attempt| attempt.action_id.as_str())
        .collect();
    let successful_context = !successful.is_empty()
        && successful.len() == comparison.successful_action_ids.len()
        && successful == actual
        && attempts.iter().all(|attempt| attempt.status.is_some());
    if !successful_context {
        note(&mut row.unavailable, "forecast lacks the exact successful executions and complete attempt context for this run");
    }
    if !row.complete {
        note(
            &mut row.unavailable,
            "complete forecast unavailable; a known subtotal is not a full-run prediction",
        );
    }
    if observed.is_none() {
        note(
            &mut row.unavailable,
            "comparable observed resource change is unavailable",
        );
    }
    let observations_match = finite(prediction.observed) == observed;
    if !observations_match {
        note(
            &mut row.unavailable,
            "forecast comparison differs from its validated host observation",
        );
    }
    if !prediction.comparable {
        note(
            &mut row.unavailable,
            "saved forecast and observation were not comparable",
        );
    }
    if row.complete
        && successful_context
        && prediction.comparable
        && observations_match
        && delta.comparable
    {
        row.observed_minus_predicted = row
            .predicted
            .zip(observed)
            .and_then(|(predicted, observed)| finite(Some(observed - predicted)));
        row.comparable = row.observed_minus_predicted.is_some();
        if !row.comparable && row.predicted.is_some() && observed.is_some() {
            note(
                &mut row.unavailable,
                "prediction residual exceeds finite arithmetic",
            );
        }
    }
    if let Some(predicted) = row.predicted.filter(|_| row.comparable) {
        if predicted > 0.0 {
            row.observed_to_predicted_ratio =
                observed.and_then(|observed| finite(Some(observed / predicted)));
            row.absolute_prediction_relative_error_percent = row
                .observed_minus_predicted
                .and_then(|error| finite(Some(100.0 * (error.abs() / predicted))));
            if row.observed_to_predicted_ratio.is_none()
                || row.absolute_prediction_relative_error_percent.is_none()
            {
                note(
                    &mut row.unavailable,
                    "forecast-relative statistic exceeds finite arithmetic",
                );
            }
        } else {
            note(
                &mut row.unavailable,
                "a zero forecast has no defined observed-to-predicted ratio or relative error",
            );
        }
    }
    row
}

fn memory_cap_observation(
    cap: &MemoryCapResourceDelta,
    host_comparable: bool,
) -> MemoryCapEfficacyObservation {
    let comparable = host_comparable && cap.comparable;
    let mut memory_current_bytes = cap.memory_current_bytes.clone();
    let mut memory_pressure = cap.memory_pressure.clone();
    if !comparable {
        memory_current_bytes.delta = None;
        memory_pressure.some_avg10_percent.delta = None;
        memory_pressure.full_avg10_percent.delta = None;
        memory_pressure.some_window_percent.delta = None;
        memory_pressure.full_window_percent.delta = None;
    }
    MemoryCapEfficacyObservation {
        action_id: cap.action_id.clone(),
        comparable,
        before_window_complete: cap.before_window.complete,
        after_window_complete: cap.after_window.complete,
        memory_current_bytes,
        memory_pressure,
        events_source: cap.events_source.clone(),
        event_deltas: if comparable {
            cap.event_deltas.clone()
        } else {
            BTreeMap::new()
        },
        high_events_delta: comparable.then_some(cap.high_events_delta).flatten(),
        planned_limit_observed: cap.planned_limit_observed,
        high_throttling_observed: comparable.then_some(cap.high_throttling_observed).flatten(),
        unavailable: cap.unavailable.clone(),
    }
}

fn finite_mean(values: &[f64]) -> Option<f64> {
    if values.is_empty() {
        return None;
    }
    // Divide before adding so a finite mean does not require a finite sum.
    let count = values.len() as f64;
    values
        .iter()
        .try_fold(0.0, |mean, value| finite(Some(mean + value / count)))
}

fn summarize_resource(resource: Resource, runs: &[EfficacyRun]) -> ResourceEfficacySummary {
    let rows: Vec<_> = runs
        .iter()
        .flat_map(|run| &run.resources)
        .filter(|row| row.resource == resource.name())
        .collect();
    let residuals: Vec<_> = rows
        .iter()
        .filter_map(|row| row.observed_minus_predicted)
        .collect();
    let absolute: Vec<_> = residuals.iter().map(|value| value.abs()).collect();
    let mut ratios: Vec<_> = rows
        .iter()
        .filter_map(|row| row.observed_to_predicted_ratio)
        .collect();
    ratios.sort_by(f64::total_cmp);
    let relative: Vec<_> = rows
        .iter()
        .filter_map(|row| row.absolute_prediction_relative_error_percent)
        .collect();
    let median = if ratios.is_empty() {
        None
    } else if ratios.len().is_multiple_of(2) {
        let middle = ratios.len() / 2;
        finite(Some(ratios[middle - 1] / 2.0 + ratios[middle] / 2.0))
    } else {
        Some(ratios[ratios.len() / 2])
    };
    let comparable_runs = rows.iter().filter(|row| row.comparable).count();
    ResourceEfficacySummary {
        resource: resource.name().into(),
        unit: resource.unit().into(),
        run_count: rows.len(),
        observed_runs: rows.iter().filter(|row| row.observed.is_some()).count(),
        unavailable_observation_runs: rows.iter().filter(|row| row.observed.is_none()).count(),
        complete_forecast_runs: rows.iter().filter(|row| row.complete).count(),
        comparable_runs,
        unavailable_runs: rows.len() - comparable_runs,
        zero_forecast_runs: rows
            .iter()
            .filter(|row| row.comparable && row.predicted == Some(0.0))
            .count(),
        worsened_runs: rows
            .iter()
            .filter(|row| row.comparable && row.observed.is_some_and(|value| value < 0.0))
            .count(),
        worsened_observed_runs: rows
            .iter()
            .filter(|row| row.observed.is_some_and(|value| value < 0.0))
            .count(),
        ratio_runs: ratios.len(),
        relative_error_runs: relative.len(),
        mean_signed_error: finite_mean(&residuals),
        mean_absolute_error: finite_mean(&absolute),
        mean_observed_to_predicted_ratio: finite_mean(&ratios),
        median_observed_to_predicted_ratio: median,
        minimum_observed_to_predicted_ratio: ratios.first().copied(),
        maximum_observed_to_predicted_ratio: ratios.last().copied(),
        mean_absolute_prediction_relative_error_percent: finite_mean(&relative),
    }
}

fn goal_run_matches(run: &EfficacyRun, observed: &ReplayedGoalObservations) -> bool {
    let Some(bounds) = run.binding.observation_bounds else {
        return false;
    };
    !run.goal_observations_available
        && observed.run_id == run.binding.run_id
        && run.comparable
        && run.before_window_complete
        && run.after_window_complete
        && bounds.before_first_start_ns <= bounds.before_last_end_ns
        && bounds.before_last_end_ns <= bounds.after_first_start_ns
        && bounds.after_first_start_ns <= bounds.after_last_end_ns
        && bounds.before_last_end_ns < bounds.after_last_end_ns
        && [&observed.before, &observed.after].iter().all(|snapshot| {
            snapshot.clock.boot_id == run.binding.boot_id
                && snapshot.clock.monotonic_start_ns <= snapshot.clock.monotonic_end_ns
                && snapshot.clock.monotonic_end_ns - snapshot.clock.monotonic_start_ns
                    <= super::relief::MAX_RESOURCE_WINDOW_MS * 1_000_000
        })
        && observed.before.clock.monotonic_end_ns <= bounds.before_first_start_ns
        && observed.after.clock.monotonic_start_ns >= bounds.after_last_end_ns
}

fn goal_values(
    resource: Resource,
    observed: Option<&ReplayedGoalObservations>,
    scope: &GoalObservationScope,
) -> (Option<u64>, Option<u64>, Option<String>, Vec<String>) {
    let Some(observed) = observed else {
        return (
            None,
            None,
            None,
            vec![
                "matching validated supplemental observations are unavailable for this run".into(),
            ],
        );
    };
    match resource {
        Resource::FileDescriptors | Resource::ProcessCount => {
            let valid_scope = observed
                .before
                .process_scope
                .as_ref()
                .zip(observed.after.process_scope.as_ref())
                .is_some_and(|(before, after)| {
                    before == after
                        && before.pid_namespace.inode > 0
                        && before.mount_namespace.inode > 0
                        && before.procfs.inode > 0
                        && before.include_kernel_threads == scope.include_kernel_threads
                });
            if !valid_scope {
                return (None, None, None, vec![
                    "matching complete process census scope is unavailable; host file handles are not a descriptor census".into(),
                ]);
            }
            let (before, after) = match resource {
                Resource::FileDescriptors => (observed.before.total_fds, observed.after.total_fds),
                _ => (
                    observed
                        .before
                        .process_count
                        .filter(|count| *count <= u64::from(u32::MAX)),
                    observed
                        .after
                        .process_count
                        .filter(|count| *count <= u64::from(u32::MAX)),
                ),
            };
            (
                before,
                after,
                Some("same_observer_uid_pid_namespace_and_procfs_census".into()),
                Vec::new(),
            )
        }
        Resource::Disk => {
            let disk = observed
                .before
                .disk_space
                .as_ref()
                .zip(observed.after.disk_space.as_ref())
                .filter(|(before, after)| {
                    before.identity == after.identity
                        && scope.disk_mount.as_ref() == Some(&before.identity)
                        && before.identity.boot_id == observed.before.clock.boot_id
                        && before.total_bytes == after.total_bytes
                        && before.validate_capacity().is_ok()
                        && after.validate_capacity().is_ok()
                });
            match disk {
                Some((before, after)) => (
                    before.available_bytes,
                    after.available_bytes,
                    Some(format!("planned_filesystem:{}", before.identity.key())),
                    Vec::new(),
                ),
                None => (None, None, None, vec![
                    "matching valid available-byte readings on the planned filesystem and capacity are unavailable".into(),
                ]),
            }
        }
        _ => (None, None, None, Vec::new()),
    }
}

fn saved_forecasts_match_run(
    run: &EfficacyRun,
    source: &ResourceDelta,
    predictions: Option<&ValidatedResourcePredictions>,
) -> bool {
    let Some(predictions) = predictions else {
        return false;
    };
    let Some(comparison) = source.prediction_comparison.as_ref() else {
        return false;
    };
    let saved: BTreeSet<_> = comparison.successful_action_ids.iter().collect();
    let actual: BTreeSet<_> = run.successful_action_ids.iter().collect();
    comparison.prediction_generated_at == predictions.snapshot().generated_at
        && !saved.is_empty()
        && saved.len() == comparison.successful_action_ids.len()
        && saved == actual
        && run.unknown_attempts == 0
}

fn target_goal_forecast(
    resource: Resource,
    actions: &[&PlanAction],
    predictions: Option<&ValidatedResourcePredictions>,
    scope: &GoalObservationScope,
) -> Option<u64> {
    if matches!(resource, Resource::ProcessCount) {
        return Some(1);
    }
    let predictions = predictions?;
    let first = predictions.for_action(actions.first()?)?;
    match resource {
        Resource::FileDescriptors => {
            let count = first.file_descriptors.as_ref()?;
            actions
                .iter()
                .all(|action| {
                    predictions
                        .for_action(action)
                        .and_then(|value| value.file_descriptors.as_ref())
                        == Some(count)
                })
                .then_some(count.count)
        }
        Resource::Disk => {
            let disk = first.disk.as_ref()?;
            (scope.disk_mount.as_ref() == Some(&disk.mount)
                && actions.iter().all(|action| {
                    predictions
                        .for_action(action)
                        .and_then(|value| value.disk.as_ref())
                        == Some(disk)
                }))
            .then_some(disk.allocated_bytes)
        }
        _ => None,
    }
}

fn goal_resource_observation(
    resource: Resource,
    run: &EfficacyRun,
    observed: Option<&ReplayedGoalObservations>,
    plan: &Plan,
    predictions: Option<&ValidatedResourcePredictions>,
    scope: &GoalObservationScope,
) -> ResourceEfficacyObservation {
    let (before, after, observation_scope, errors) = goal_values(resource, observed, scope);
    // Subtract integer counters before conversion, retaining a one-unit change
    // even when each census exceeds f64's exact integer range.
    let change = before.zip(after).map(|(before, after)| {
        let difference = i128::from(after) - i128::from(before);
        if matches!(resource, Resource::Disk) {
            difference as f64
        } else {
            -difference as f64
        }
    });
    let mut row = ResourceEfficacyObservation {
        resource: resource.name().into(),
        unit: resource.unit().into(),
        predicted: None,
        known_subtotal: None,
        known_targets: 0,
        observed: change,
        before: before.map(|value| value as f64),
        after: after.map(|value| value as f64),
        observation_scope,
        observed_minus_predicted: None,
        observed_to_predicted_ratio: None,
        absolute_prediction_relative_error_percent: None,
        complete: false,
        comparable: false,
        missing_action_ids: Vec::new(),
        unavailable: errors,
    };
    // Process-group and session metadata can change without creating another
    // process. Credit each birth identity and UID once across recorded stages.
    let mut targets: HashMap<(u32, &str, u32), Vec<&PlanAction>> = HashMap::new();
    let mut missing = BTreeSet::new();
    for attempt in &run.attempts {
        if attempt.status.is_none() {
            missing.insert(attempt.action_id.clone());
        }
        if attempt.status.as_deref() != Some("success") {
            continue;
        }
        let action = plan
            .actions
            .iter()
            .find(|action| action.action_id == attempt.action_id);
        match action.filter(|action| {
            !action.blocked
                && action.action == Action::Kill
                && action.routing == ActionRouting::Direct
                && action.original_zombie_target.is_none()
                && action.supervisor_restart.is_none()
                && action.target.can_safely_revalidate()
        }) {
            Some(action) => targets
                .entry((
                    action.target.pid.0,
                    action.target.start_id.0.as_str(),
                    action.target.uid,
                ))
                .or_default()
                .push(action),
            None => {
                missing.insert(attempt.action_id.clone());
            }
        }
    }
    let mut known = Some(0_u64);
    for actions in targets.values() {
        match target_goal_forecast(resource, actions, predictions, scope) {
            Some(value) => {
                row.known_targets += 1;
                known = known.and_then(|total| total.checked_add(value));
            }
            None => missing.extend(actions.iter().map(|action| action.action_id.clone())),
        }
    }
    if run.successful_attempts > 0 {
        row.known_subtotal = known.map(|value| value as f64);
    } else {
        note(
            &mut row.unavailable,
            "no successful canonical execution supplies a resource forecast",
        );
    }
    if known.is_none() {
        note(
            &mut row.unavailable,
            "unique-target forecast total exceeds the resource count range",
        );
    }
    row.missing_action_ids = missing.into_iter().collect();
    row.complete = run.successful_attempts > 0
        && run.unknown_attempts == 0
        && row.missing_action_ids.is_empty()
        && known.is_some();
    row.predicted = row.complete.then_some(row.known_subtotal).flatten();
    if !matches!(resource, Resource::ProcessCount) && predictions.is_none() {
        note(
            &mut row.unavailable,
            "the original saved forecast was not validated for this apply run",
        );
    }
    if !row.complete {
        note(
            &mut row.unavailable,
            "complete direct-kill forecast unavailable; known target subtotals remain partial",
        );
    }
    if row.observed.is_none() {
        note(
            &mut row.unavailable,
            "comparable supplemental resource change is unavailable",
        );
    }
    if row.complete {
        row.observed_minus_predicted = row
            .predicted
            .zip(row.observed)
            .and_then(|(predicted, observed)| finite(Some(observed - predicted)));
        row.comparable = row.observed_minus_predicted.is_some();
    }
    if let Some(predicted) = row.predicted.filter(|_| row.comparable) {
        if predicted > 0.0 {
            row.observed_to_predicted_ratio = row
                .observed
                .and_then(|observed| finite(Some(observed / predicted)));
            row.absolute_prediction_relative_error_percent = row
                .observed_minus_predicted
                .and_then(|error| finite(Some(100.0 * (error.abs() / predicted))));
        } else {
            note(
                &mut row.unavailable,
                "a zero forecast has no defined observed-to-predicted ratio or relative error",
            );
        }
    }
    row
}

fn goal_ports(
    observed: Option<&ReplayedGoalObservations>,
    scope: &GoalObservationScope,
) -> Vec<PortEfficacyObservation> {
    let network_matches = observed.is_some_and(|observed| {
        observed
            .before
            .network_namespace
            .zip(observed.after.network_namespace)
            .is_some_and(|(before, after)| before == after && before.inode > 0)
    });
    let census = |snapshot: Option<&super::goal_observation::GoalObservationSnapshot>| {
        let mut result = BTreeMap::new();
        if let Some(snapshot) = snapshot {
            for row in &snapshot.ports {
                if !scope.requested_ports.contains(&row.port) {
                    continue;
                }
                let occupied = row.occupied.filter(|occupied| {
                    network_matches && row.port > 0 && (*occupied || snapshot.ports_complete)
                });
                match result.entry(row.port) {
                    std::collections::btree_map::Entry::Vacant(entry) => {
                        entry.insert(occupied);
                    }
                    std::collections::btree_map::Entry::Occupied(mut entry) => {
                        entry.insert(None);
                    }
                }
            }
        }
        result
    };
    let before = census(observed.map(|observed| &observed.before));
    let after = census(observed.map(|observed| &observed.after));
    scope.requested_ports.iter().map(|port| {
        let before_occupied = before.get(port).copied().flatten();
        let after_occupied = after.get(port).copied().flatten();
        let pair = before_occupied.zip(after_occupied);
        let mut unavailable = Vec::new();
        if !network_matches {
            note(&mut unavailable, "matching validated observer network namespaces are unavailable");
        }
        if before_occupied.is_none() || after_occupied.is_none() {
            note(&mut unavailable, "before or after occupancy is missing, duplicated, or lacks a complete absence census");
        }
        PortEfficacyObservation {
            port: *port,
            before_occupied,
            after_occupied,
            comparable: pair.is_some(),
            became_available: pair.map(|(before, after)| before && !after),
            became_occupied: pair.map(|(before, after)| !before && after),
            unavailable,
        }
    }).collect()
}

fn attach_goal_efficacy(
    report: &mut EfficacyReport,
    replay: &ResourceReplayReport,
    plan: &Plan,
    evidence: SupplementalGoalEvidence<'_>,
) {
    let original_unavailable = report.unavailable.len();
    let mut coverage = GoalEfficacyCoverage {
        rejected_artifacts: evidence.observations.rejected.len(),
        ..GoalEfficacyCoverage::default()
    };
    report
        .unavailable
        .extend(evidence.observations.unavailable.iter().cloned());
    report.goal_rejected = evidence
        .observations
        .rejected
        .iter()
        .map(|rejected| RejectedGoalObservation {
            artifact_file: rejected.artifact_file.clone(),
            reason: rejected.reason.clone(),
        })
        .collect();
    if !report.goal_rejected.is_empty() {
        report.unavailable.push(Unavailable {
            source: "efficacy_goal_history".into(),
            reason: format!(
                "{} supplemental goal artifacts were rejected",
                report.goal_rejected.len()
            ),
        });
    }
    let accepted: BTreeSet<_> = report
        .runs
        .iter()
        .map(|run| run.binding.run_id.as_str())
        .collect();
    let mut counts = BTreeMap::new();
    for observed in &evidence.observations.runs {
        *counts.entry(observed.run_id.as_str()).or_insert(0_usize) += 1;
    }
    let mut by_run = BTreeMap::new();
    if evidence.observations.runs.len() > MAX_RESOURCE_ARTIFACTS {
        coverage.excluded_run_reports = evidence.observations.runs.len();
        report.unavailable.push(Unavailable {
            source: "efficacy_goal_history".into(),
            reason:
                "supplemental replay exceeds the bounded run count; no partial subset was selected"
                    .into(),
        });
    } else {
        for observed in &evidence.observations.runs {
            if !canonical_uuid(&observed.run_id)
                || counts[observed.run_id.as_str()] != 1
                || !accepted.contains(observed.run_id.as_str())
            {
                coverage.excluded_run_reports += 1;
                continue;
            }
            by_run.insert(observed.run_id.as_str(), observed);
        }
        if coverage.excluded_run_reports > 0 {
            report.unavailable.push(Unavailable {
                source: "efficacy_goal_binding".into(),
                reason: format!("{} supplemental reports repeat a run or lack an accepted canonical resource run", coverage.excluded_run_reports),
            });
        }
    }
    let predictions = evidence.predictions.filter(|predictions| {
        predictions.snapshot().session_id == plan.session_id
            && predictions.snapshot().plan_id == plan.plan_id
            && predictions.snapshot().validate(plan).is_ok()
    });
    for run in &mut report.runs {
        let observed = by_run.get(run.binding.run_id.as_str()).copied();
        let observed = observed.filter(|observed| {
            if goal_run_matches(run, observed) {
                true
            } else {
                coverage.excluded_run_reports += 1;
                report.unavailable.push(Unavailable {
                    source: "efficacy_goal_binding".into(),
                    reason: format!("supplemental observations for run {} do not surround its accepted execution windows", run.binding.run_id),
                });
                false
            }
        });
        if let Some(observed) = observed {
            coverage.accepted_runs += 1;
            run.unavailable.extend(observed.unavailable.iter().cloned());
        } else {
            coverage.missing_runs += 1;
        }
        let source = replay.reports.iter().find(|source| {
            source
                .binding
                .as_ref()
                .is_some_and(|binding| binding.run_id == run.binding.run_id)
        });
        let saved_predictions = predictions.filter(|_| {
            source.is_some_and(|source| saved_forecasts_match_run(run, source, predictions))
        });
        for resource in [
            Resource::FileDescriptors,
            Resource::ProcessCount,
            Resource::Disk,
        ] {
            let replacement = goal_resource_observation(
                resource,
                run,
                observed,
                plan,
                saved_predictions,
                evidence.scope,
            );
            if let Some(row) = run
                .resources
                .iter_mut()
                .find(|row| row.resource == resource.name())
            {
                *row = replacement;
            }
        }
        run.ports = goal_ports(observed, evidence.scope);
        run.goal_observations_available = observed.is_some();
    }
    if coverage.missing_runs > 0 {
        report.unavailable.push(Unavailable {
            source: "efficacy_goal_history".into(),
            reason: format!(
                "{} accepted apply runs have no uniquely bound supplemental observations",
                coverage.missing_runs
            ),
        });
    }
    coverage.unavailable_sources = report.unavailable.len() - original_unavailable;
    report.goal_coverage = Some(coverage);
    report.limitations.push("Descriptor and process changes compare complete censuses in one observer scope; disk changes compare available bytes on the planned filesystem. Other workloads may affect all three. Their forecasts cover successful unique direct-kill targets only.".into());
    report.limitations.push("Port rows report requested occupancy transitions in the same observed network namespace. An already free port is not counted as a release, and neither a transition nor a descriptor forecast proves which action caused it.".into());
}

/// Summarize a bounded replay produced by load_resource_runs, without reading
/// files, observing current processes, or changing any learning/planning state.
/// The saved outcomes must be the same canonical journal snapshot used for
/// replay. Repeated run identities cannot increase an observation's weight.
pub fn summarize_resource_runs(
    session_id: &str,
    host_id: &str,
    replay: &ResourceReplayReport,
    saved_outcomes: &[SavedActionOutcome],
    plan: &Plan,
    supplemental: Option<SupplementalGoalEvidence<'_>>,
) -> EfficacyReport {
    let mut unavailable = replay.unavailable.clone();
    let canonical = match super::recorded_plan_actions(plan, saved_outcomes) {
        Ok(attempts) => attempts
            .into_iter()
            .map(|(action, outcome)| (action.action_id.as_str(), outcome))
            .collect::<BTreeMap<_, _>>(),
        Err(error) => {
            unavailable.push(Unavailable {
                source: "efficacy_execution_context".into(),
                reason: format!("canonical attempt context unavailable: {error}"),
            });
            BTreeMap::new()
        }
    };
    let mut coverage = EfficacyCoverage {
        rejected_artifacts: replay.rejected.len(),
        ..EfficacyCoverage::default()
    };
    let mut runs = Vec::new();
    if replay.reports.len() > MAX_RESOURCE_ARTIFACTS {
        coverage.excluded_run_reports = replay.reports.len();
        unavailable.push(Unavailable {
            source: "efficacy_history".into(),
            reason: "replay exceeds the bounded apply-run count; no partial set was summarized"
                .into(),
        });
    } else {
        let mut counts = BTreeMap::new();
        for report in &replay.reports {
            if let Some(binding) = &report.binding {
                *counts.entry(binding.run_id.as_str()).or_insert(0_usize) += 1;
            }
        }
        let mut repeated = BTreeSet::new();
        for (index, report) in replay.reports.iter().enumerate() {
            let binding = match run_binding(report) {
                Ok(binding) => binding,
                Err(reason) => {
                    coverage.excluded_run_reports += 1;
                    unavailable.push(Unavailable {
                        source: "efficacy_binding".into(),
                        reason: format!("report {}: {reason}", index + 1),
                    });
                    continue;
                }
            };
            if counts.get(binding.run_id.as_str()).copied().unwrap_or(0) != 1 {
                coverage.excluded_run_reports += 1;
                if repeated.insert(binding.run_id.as_str()) {
                    unavailable.push(Unavailable {
                        source: "efficacy_binding".into(),
                        reason: format!(
                            "apply run {} is repeated; every ambiguous copy was excluded",
                            binding.run_id
                        ),
                    });
                }
                continue;
            }
            let attempts = attempts_for(binding, &canonical);
            let successful_action_ids: Vec<_> = attempts
                .iter()
                .filter(|attempt| attempt.status.as_deref() == Some("success"))
                .map(|attempt| attempt.action_id.clone())
                .collect();
            let successful_attempts = successful_action_ids.len();
            let failed_attempts = attempts
                .iter()
                .filter(|attempt| {
                    attempt
                        .status
                        .as_deref()
                        .is_some_and(super::is_failed_attempt)
                })
                .count();
            let unknown_attempts = attempts.len() - successful_attempts - failed_attempts;
            if unknown_attempts > 0 {
                unavailable.push(Unavailable {
                    source: "efficacy_execution_context".into(),
                    reason: format!("apply run {} lacks canonical attempt status for {unknown_attempts} action(s)", binding.run_id),
                });
            }
            if report.prediction_comparison.is_some() {
                coverage.runs_with_predictions += 1;
            } else {
                coverage.runs_without_predictions += 1;
            }
            let resources = RESOURCES
                .iter()
                .map(|resource| resource_observation(*resource, report, &attempts))
                .collect();
            runs.push(EfficacyRun {
                binding: binding.clone(),
                before_at_ms: report.before_at_ms,
                after_at_ms: report.after_at_ms,
                comparable: report.comparable,
                before_window_complete: report.before_window.complete,
                after_window_complete: report.after_window.complete,
                observed_logical_cpus: report.observed_logical_cpus,
                attempts,
                successful_attempts,
                failed_attempts,
                unknown_attempts,
                prediction_generated_at: report
                    .prediction_comparison
                    .as_ref()
                    .map(|comparison| comparison.prediction_generated_at.clone()),
                successful_action_ids,
                resources,
                memory_caps: report
                    .memory_caps
                    .iter()
                    .map(|cap| memory_cap_observation(cap, report.comparable))
                    .collect(),
                goal_observations_available: false,
                ports: Vec::new(),
                unavailable: report.unavailable.clone(),
            });
        }
    }
    runs.sort_by(|left, right| {
        left.before_at_ms
            .cmp(&right.before_at_ms)
            .then_with(|| left.binding.run_id.cmp(&right.binding.run_id))
    });
    if replay.reports.is_empty() && replay.rejected.is_empty() && unavailable.is_empty() {
        unavailable.push(Unavailable {
            source: "efficacy_history".into(),
            reason: "no validated saved apply runs are available".into(),
        });
    }
    coverage.accepted_runs = runs.len();
    coverage.unavailable_sources = unavailable.len();
    let mut report = EfficacyReport {
        session_id: session_id.into(),
        host_id: host_id.into(),
        evidence_scope: "validated_saved_apply_windows".into(),
        coverage,
        goal_coverage: None,
        resources: Vec::new(),
        runs,
        rejected: replay.rejected.iter().map(|rejected| RejectedResourceArtifact {
            artifact_file: rejected.artifact_file.clone(),
            reason: rejected.reason.clone(),
        }).collect(),
        goal_rejected: Vec::new(),
        unavailable,
        limitations: vec![
            "Host changes are associations for one complete apply run; other workloads, caches and failed-action effects may contribute. A run is counted once, never once per action.".into(),
            "Only complete, comparable forecasts contribute errors. Known subtotals, absent sensors and unsupported forecasts remain unknown; descriptor counts are never compared with host file-handle counts.".into(),
            "Ratios and forecast-relative errors require a positive forecast. Negative observed improvement is retained. These descriptive summaries are not causal calibration, posterior intervals or evidence that a lever is ineffective.".into(),
            "CPU values and errors use a fraction of whole-host capacity (1.0 means 100%); memory values and errors use bytes. Ratios are dimensionless.".into(),
            "Memory-cap rows describe local controller engagement and charge/pressure changes. More high events can coexist with worse cgroup pressure and do not establish host memory recovery.".into(),
            "Coverage follows the canonical replay rules: only the current boot and matching latest execution evidence are accepted. Rejected or missing history remains visible; this report does not verify current action postconditions.".into(),
        ],
    };
    if let Some(evidence) = supplemental {
        attach_goal_efficacy(&mut report, replay, plan, evidence);
    }
    report.resources = RESOURCES
        .iter()
        .map(|resource| summarize_resource(*resource, &report.runs))
        .collect();
    report.coverage.unavailable_sources = report.unavailable.len();
    report
}

#[cfg(test)]
mod tests {
    use super::super::relief::{
        CpuResourceDelta, MemoryCapResourceWindowSummary, ResourceObservationBounds,
        ResourceWindowSummary,
    };
    use super::*;
    use crate::action::reversal::ReversalScope;
    use pt_common::{ProcessIdentity, StartId};

    const BOOT: &str = "11111111-1111-4111-8111-111111111111";
    const RUN_A: &str = "22222222-2222-4222-8222-222222222222";
    const RUN_B: &str = "33333333-3333-4333-8333-333333333333";
    const RUN_C: &str = "44444444-4444-4444-8444-444444444444";

    fn forecast(unit: &str, predicted: f64, observed: Option<f64>) -> ResourcePredictionComparison {
        ResourcePredictionComparison {
            unit: unit.into(),
            predicted: Some(predicted),
            known_subtotal: Some(predicted),
            known_targets: 1,
            observed,
            observed_minus_predicted: observed.map(|value| value - predicted),
            comparable: observed.is_some(),
            complete: true,
            missing_action_ids: Vec::new(),
            unavailable: Vec::new(),
        }
    }

    fn fixture(
        run_id: &str,
        predicted: f64,
        observed: f64,
    ) -> (ResourceDelta, Vec<SavedActionOutcome>) {
        let action_id = format!("kill-{run_id}");
        let target = ProcessIdentity::new(42, StartId::from_linux(BOOT, 10, 42), 1000);
        let saved = serde_json::from_value(serde_json::json!({
            "action_id": action_id, "pid": 42, "action": "kill", "target": target,
            "status": "success", "executed_at": "2026-01-01T00:00:02.500Z",
            "execution_clock": {"boot_id": BOOT, "ticks": 250},
            "command": "PRIVATE_COMMAND_SENTINEL", "parent_pid": 1,
        }))
        .unwrap();
        let window = || ResourceWindowSummary {
            requested_duration_ms: 1000,
            observed_duration_ms: Some(1000.0),
            sample_count: 2,
            complete: true,
            available_memory_bytes: None,
            cpu_usage: None,
            pressure_rates: None,
            unavailable: Vec::new(),
        };
        let delta = ResourceDelta {
            scope: "host".into(),
            attribution: "observed_host_change_not_per_action_recovery".into(),
            delta_convention: "after_minus_before".into(),
            comparable: true,
            cpu_capacity_comparable: true,
            observed_logical_cpus: Some(2),
            before_at_ms: Some(2000),
            after_at_ms: Some(4000),
            interval_ms: Some(2000.0),
            before_window: window(),
            after_window: window(),
            available_memory_bytes: ObservedMetricDelta {
                before: Some(1000.0),
                after: Some(1000.0 + observed),
                delta: Some(observed),
            },
            swap_used_bytes: ObservedMetricDelta::default(),
            allocated_file_handles: ObservedMetricDelta {
                before: Some(100.0),
                after: Some(68.0),
                delta: Some(-32.0),
            },
            load1: ObservedMetricDelta::default(),
            load5: ObservedMetricDelta::default(),
            load15: ObservedMetricDelta::default(),
            load_ratio: ObservedMetricDelta::default(),
            cpu: CpuResourceDelta {
                busy_percent: ObservedMetricDelta {
                    before: Some(50.0),
                    after: Some(30.0),
                    delta: Some(-20.0),
                },
                ..CpuResourceDelta::default()
            },
            cpu_pressure: PsiResourceDelta::default(),
            memory_pressure: PsiResourceDelta::default(),
            io_pressure: PsiResourceDelta::default(),
            processes: Vec::new(),
            memory_caps: Vec::new(),
            binding: Some(ResourceEvidenceBinding {
                run_id: run_id.into(),
                action_ids: vec![action_id.clone()],
                boot_id: BOOT.into(),
                execution_clock_resolution_ns: 10_000_000,
                timing_validation: "execution_tick_interval_overlaps_inter_window_gap".into(),
                observation_bounds: Some(ResourceObservationBounds {
                    before_first_start_ns: 1_000_000_000,
                    before_last_end_ns: 2_000_000_000,
                    after_first_start_ns: 3_000_000_000,
                    after_last_end_ns: 4_000_000_000,
                }),
            }),
            prediction_comparison: Some(RunResourcePredictionComparison {
                scope: "successful_bound_execution_targets".into(),
                attribution: "observed_host_association_not_per_action_causal_relief".into(),
                prediction_generated_at: "2026-01-01T00:00:00Z".into(),
                successful_action_ids: vec![action_id],
                unique_targets: 1,
                memory: forecast("bytes", predicted, Some(observed)),
                cpu: forecast("fraction_of_host_capacity", 0.25, Some(0.2)),
                file_descriptors: forecast("descriptor_count", 8.0, None),
                limitations: Vec::new(),
            }),
            unavailable: Vec::new(),
            limitations: Vec::new(),
        };
        (delta, vec![saved])
    }

    fn canonical_plan(saved: &[SavedActionOutcome]) -> Plan {
        let mut actions = BTreeMap::new();
        for outcome in saved {
            actions.entry(outcome.action_id.clone()).or_insert_with(|| serde_json::json!({
                "action_id": outcome.action_id, "action": outcome.action, "target": outcome.target,
                "order": 0, "stage": 1, "timeouts": crate::plan::ActionTimeouts::default(),
                "pre_checks": [], "rationale": {}, "on_success": [], "on_failure": [], "blocked": false,
            }));
        }
        serde_json::from_value(serde_json::json!({
            "plan_id": "efficacy-plan", "session_id": "test-session",
            "generated_at": "2026-01-01T00:00:00Z", "policy_version": "test", "pre_toggled": [],
            "gates_summary": {"total_candidates": actions.len(), "blocked_candidates": 0, "pre_toggled_actions": 0},
            "actions": actions.into_values().collect::<Vec<_>>(),
        })).unwrap()
    }

    fn summarize(fixtures: Vec<(ResourceDelta, Vec<SavedActionOutcome>)>) -> EfficacyReport {
        let mut replay = ResourceReplayReport::default();
        let mut saved = Vec::new();
        for (delta, outcomes) in fixtures {
            replay.reports.push(delta);
            saved.extend(outcomes);
        }
        let plan = canonical_plan(&saved);
        summarize_resource_runs("test-session", "test-host", &replay, &saved, &plan, None)
    }

    fn metric<'a>(report: &'a EfficacyReport, resource: &str) -> &'a ResourceEfficacySummary {
        report
            .resources
            .iter()
            .find(|metric| metric.resource == resource)
            .unwrap()
    }

    fn approx(actual: Option<f64>, expected: f64) {
        let actual = actual.expect("measured statistic");
        assert!(
            (actual - expected).abs() <= 1e-12 * expected.abs().max(1.0),
            "actual={actual}, expected={expected}"
        );
    }

    #[test]
    fn host_forecast_errors_count_each_apply_run_once_and_preserve_units() {
        let (mut first, mut saved) = fixture(RUN_A, 100.0, 80.0);
        let mut second = saved[0].clone();
        second.action_id = "second-kill-in-the-same-run".into();
        second.pid = 43;
        second.target = Some(ProcessIdentity::new(
            43,
            StartId::from_linux(BOOT, 10, 43),
            1000,
        ));
        first
            .binding
            .as_mut()
            .unwrap()
            .action_ids
            .push(second.action_id.clone());
        let prediction = first.prediction_comparison.as_mut().unwrap();
        prediction
            .successful_action_ids
            .push(second.action_id.clone());
        prediction.unique_targets = 2;
        prediction.memory.known_targets = 2;
        saved.push(second);
        let report = summarize(vec![(first, saved), fixture(RUN_B, 200.0, 300.0)]);
        assert_eq!(report.coverage.accepted_runs, 2);
        assert_eq!(report.runs[0].successful_attempts, 2);
        assert_eq!(report.runs[0].attempts.len(), 2);
        let memory = metric(&report, "memory");
        assert_eq!(memory.unit, "bytes");
        assert_eq!(memory.comparable_runs, 2);
        assert_eq!(memory.ratio_runs, 2);
        approx(memory.mean_signed_error, 40.0);
        approx(memory.mean_absolute_error, 60.0);
        approx(memory.mean_observed_to_predicted_ratio, 1.15);
        approx(memory.median_observed_to_predicted_ratio, 1.15);
        approx(memory.mean_absolute_prediction_relative_error_percent, 35.0);
        let cpu = metric(&report, "cpu");
        assert_eq!(cpu.unit, "fraction_of_host_capacity");
        approx(cpu.mean_signed_error, -0.05);
        approx(cpu.mean_observed_to_predicted_ratio, 0.8);
        let fds = metric(&report, "file_descriptors");
        assert_eq!(fds.unit, "descriptor_count");
        assert_eq!(fds.comparable_runs, 0);
        assert_eq!(fds.mean_absolute_error, None);
        assert!(report
            .runs
            .iter()
            .all(|run| run.resources[2].observed.is_none()));
        assert!(!serde_json::to_string(&report)
            .unwrap()
            .contains("PRIVATE_COMMAND_SENTINEL"));
    }

    #[test]
    fn missing_and_partial_forecasts_keep_observations_without_scoring_subtotals() {
        let (mut missing, saved_missing) = fixture(RUN_A, 100.0, 40.0);
        missing.prediction_comparison = None;
        let (mut partial, saved_partial) = fixture(RUN_B, 200.0, 300.0);
        let prediction = &mut partial.prediction_comparison.as_mut().unwrap().memory;
        prediction.predicted = None;
        prediction.known_subtotal = Some(100.0);
        prediction.complete = false;
        prediction.comparable = false;
        prediction
            .missing_action_ids
            .push("unforecast-stage".into());
        let report = summarize(vec![(missing, saved_missing), (partial, saved_partial)]);
        assert_eq!(report.coverage.runs_with_predictions, 1);
        assert_eq!(report.coverage.runs_without_predictions, 1);
        assert_eq!(report.runs[0].successful_attempts, 1);
        let first = &report.runs[0].resources[0];
        assert_eq!(first.observed, Some(40.0));
        assert_eq!(first.predicted, None);
        assert_eq!(first.observed_minus_predicted, None);
        let second = &report.runs[1].resources[0];
        assert_eq!(second.observed, Some(300.0));
        assert_eq!(second.known_subtotal, Some(100.0));
        assert_eq!(second.observed_to_predicted_ratio, None);
        let memory = metric(&report, "memory");
        assert_eq!(memory.comparable_runs, 0);
        assert_eq!(memory.unavailable_runs, 2);
        assert_eq!(memory.mean_absolute_error, None);
        assert_eq!(memory.mean_absolute_prediction_relative_error_percent, None);
    }

    #[test]
    fn zero_forecasts_and_worsening_observations_are_not_clamped_or_discarded() {
        let report = summarize(vec![
            fixture(RUN_A, 0.0, 20.0),
            fixture(RUN_B, 100.0, -50.0),
        ]);
        let memory = metric(&report, "memory");
        assert_eq!(memory.comparable_runs, 2);
        assert_eq!(memory.zero_forecast_runs, 1);
        assert_eq!(memory.worsened_runs, 1);
        assert_eq!(memory.ratio_runs, 1);
        approx(memory.mean_signed_error, -65.0);
        approx(memory.mean_absolute_error, 85.0);
        approx(memory.mean_observed_to_predicted_ratio, -0.5);
        approx(
            memory.mean_absolute_prediction_relative_error_percent,
            150.0,
        );
        assert_eq!(
            report.runs[0].resources[0].observed_to_predicted_ratio,
            None
        );
        assert_eq!(report.runs[1].resources[0].observed, Some(-50.0));
    }

    #[test]
    fn incompatible_cpu_forecasts_do_not_erase_independent_memory_observations() {
        let (mut delta, saved) = fixture(RUN_A, 100.0, 80.0);
        delta.prediction_comparison.as_mut().unwrap().cpu.comparable = false;
        let report = summarize(vec![(delta.clone(), saved.clone())]);
        assert_eq!(metric(&report, "memory").comparable_runs, 1);
        assert_eq!(metric(&report, "cpu").comparable_runs, 0);
        assert_eq!(report.runs[0].resources[1].observed, Some(0.2));
        assert_eq!(report.runs[0].resources[1].observed_minus_predicted, None);
        delta.prediction_comparison.as_mut().unwrap().cpu.unit = "percent".into();
        let report = summarize(vec![(delta, saved)]);
        assert_eq!(report.runs[0].resources[1].predicted, None);
        assert_eq!(metric(&report, "cpu").mean_absolute_error, None);
        assert_eq!(metric(&report, "memory").comparable_runs, 1);
    }

    #[test]
    fn absent_rejected_and_ambiguous_history_keep_explicit_coverage() {
        let plan = canonical_plan(&[]);
        let empty = summarize_resource_runs(
            "test-session",
            "test-host",
            &ResourceReplayReport::default(),
            &[],
            &plan,
            None,
        );
        assert_eq!(empty.coverage.accepted_runs, 0);
        assert!(!empty.unavailable.is_empty());
        assert!(empty
            .resources
            .iter()
            .all(|metric| metric.mean_absolute_error.is_none()));
        let mut rejected = ResourceReplayReport::default();
        rejected.rejected.push(RejectedResourceArtifact {
            artifact_file: format!("resource_delta-{RUN_A}.json"),
            reason: "complete canonical plan differs".into(),
        });
        let report =
            summarize_resource_runs("test-session", "test-host", &rejected, &[], &plan, None);
        assert_eq!(report.coverage.rejected_artifacts, 1);
        assert_eq!(report.coverage.accepted_runs, 0);
        assert!(report.rejected[0].reason.contains("canonical plan"));

        let (first, saved_first) = fixture(RUN_A, 100.0, 80.0);
        let (mut unbound, saved_unbound) = fixture(RUN_B, 100.0, 80.0);
        unbound.binding = None;
        let report = summarize(vec![
            (first.clone(), saved_first.clone()),
            (first, saved_first),
            (unbound, saved_unbound),
            fixture(RUN_C, 100.0, 80.0),
        ]);
        assert_eq!(report.coverage.accepted_runs, 1);
        assert_eq!(report.coverage.excluded_run_reports, 3);
        assert_eq!(metric(&report, "memory").comparable_runs, 1);
        let (delta, saved) = fixture(RUN_A, 100.0, 80.0);
        let report = summarize(vec![(delta, saved); MAX_RESOURCE_ARTIFACTS + 1]);
        assert_eq!(report.coverage.accepted_runs, 0);
        assert_eq!(
            report.coverage.excluded_run_reports,
            MAX_RESOURCE_ARTIFACTS + 1
        );
        assert!(report
            .unavailable
            .iter()
            .any(|error| error.reason.contains("bounded")));
    }

    #[test]
    fn failed_and_unknown_attempts_are_not_implied_successes() {
        let (mut delta, mut saved) = fixture(RUN_A, 0.0, 80.0);
        saved[0].status = "failed".into();
        delta
            .prediction_comparison
            .as_mut()
            .unwrap()
            .successful_action_ids
            .clear();
        let report = summarize(vec![(delta, saved)]);
        assert_eq!(report.runs[0].successful_attempts, 0);
        assert_eq!(report.runs[0].failed_attempts, 1);
        assert_eq!(report.runs[0].unknown_attempts, 0);
        assert_eq!(report.runs[0].attempts[0].status.as_deref(), Some("failed"));
        assert_eq!(metric(&report, "memory").comparable_runs, 0);
        assert_eq!(metric(&report, "memory").mean_absolute_error, None);

        let (delta, saved) = fixture(RUN_A, 100.0, 80.0);
        let plan = canonical_plan(&saved);
        let replay = ResourceReplayReport {
            reports: vec![delta],
            ..ResourceReplayReport::default()
        };
        let report =
            summarize_resource_runs("test-session", "test-host", &replay, &[], &plan, None);
        assert_eq!(report.runs[0].unknown_attempts, 1);
        assert_eq!(report.runs[0].successful_attempts, 0);
        assert_eq!(metric(&report, "memory").comparable_runs, 0);
        assert!(report
            .unavailable
            .iter()
            .any(|error| error.source == "efficacy_execution_context"));
    }

    #[test]
    fn canonical_attempts_survive_neutral_resume_and_preview_journal_rows() {
        let (delta, saved) = fixture(RUN_A, 100.0, 80.0);
        let baseline = summarize(vec![(delta.clone(), saved.clone())]);
        for status in [
            "skipped",
            "already_completed",
            "blocked_by_policy",
            "timeout",
        ] {
            let mut later = serde_json::json!({
                "action_id": saved[0].action_id, "pid": saved[0].pid, "status": status,
            });
            if status == "timeout" {
                later["preview"] = serde_json::json!("dry_run");
            }
            let mut extended = saved.clone();
            extended.push(serde_json::from_value(later).unwrap());
            let report = summarize(vec![(delta.clone(), extended)]);
            assert_eq!(report.runs[0].successful_attempts, 1, "{status}");
            assert_eq!(report.runs[0].failed_attempts, 0, "{status}");
            assert_eq!(report.runs[0].unknown_attempts, 0, "{status}");
            assert_eq!(metric(&report, "memory").comparable_runs, 1, "{status}");
            assert_eq!(
                serde_json::to_value(&report).unwrap(),
                serde_json::to_value(&baseline).unwrap(),
                "{status}",
            );
        }
        let mut later_failure = saved[0].clone();
        later_failure.status = "failed".into();
        let mut with_failure = saved.clone();
        with_failure.push(later_failure);
        let report = summarize(vec![(delta, with_failure)]);
        assert_eq!(report.runs[0].successful_attempts, 0);
        assert_eq!(report.runs[0].failed_attempts, 1);
        assert_eq!(metric(&report, "memory").comparable_runs, 0);
    }

    #[test]
    fn cap_engagement_stays_separate_from_host_error_and_worsening_local_pressure() {
        let (mut delta, saved) = fixture(RUN_A, 100.0, 60.0);
        let target = saved[0].target.clone().unwrap();
        delta.memory_caps.push(MemoryCapResourceDelta {
            action_id: saved[0].action_id.clone(),
            target,
            scope: ReversalScope {
                cgroup_path: "/PRIVATE_SCOPE_SENTINEL".into(),
                device: 1,
                inode: 2,
                mount_id: 3,
                boot_id: BOOT.into(),
                mount_namespace_device: 4,
                mount_namespace_inode: 5,
                cgroup_namespace_device: 6,
                cgroup_namespace_inode: 7,
            },
            attribution: "cgroup_local_observed_change_not_causal_host_relief".into(),
            comparable: true,
            before_window: MemoryCapResourceWindowSummary {
                complete: true,
                ..Default::default()
            },
            after_window: MemoryCapResourceWindowSummary {
                complete: true,
                ..Default::default()
            },
            memory_current_bytes: ObservedMetricDelta {
                before: Some(100.0),
                after: Some(80.0),
                delta: Some(-20.0),
            },
            memory_pressure: PsiResourceDelta {
                some_window_percent: ObservedMetricDelta {
                    before: Some(10.0),
                    after: Some(20.0),
                    delta: Some(10.0),
                },
                ..PsiResourceDelta::default()
            },
            events_source: "memory.events.local".into(),
            event_deltas: BTreeMap::from([("high".into(), 7), ("oom_kill".into(), 0)]),
            high_events_delta: Some(7),
            planned_limit_observed: Some(true),
            high_throttling_observed: Some(true),
            unavailable: Vec::new(),
        });
        let report = summarize(vec![(delta.clone(), saved.clone())]);
        let cap = &report.runs[0].memory_caps[0];
        assert_eq!(cap.high_events_delta, Some(7));
        assert_eq!(cap.high_throttling_observed, Some(true));
        assert_eq!(cap.memory_current_bytes.delta, Some(-20.0));
        assert_eq!(cap.memory_pressure.some_window_percent.delta, Some(10.0));
        approx(
            metric(&report, "memory").mean_observed_to_predicted_ratio,
            0.6,
        );
        let serialized = serde_json::to_string(&report).unwrap();
        assert!(!serialized.contains("PRIVATE_SCOPE_SENTINEL"));
        assert!(!serialized.contains("PRIVATE_COMMAND_SENTINEL"));

        delta.memory_caps[0].high_events_delta = None;
        delta.memory_caps[0].high_throttling_observed = None;
        delta.memory_caps[0].event_deltas.remove("high");
        delta.prediction_comparison = None;
        let report = summarize(vec![(delta, saved)]);
        assert_eq!(report.runs[0].memory_caps[0].high_throttling_observed, None);
        assert_eq!(
            report.runs[0].memory_caps[0].memory_current_bytes.delta,
            Some(-20.0)
        );
        assert_eq!(metric(&report, "memory").mean_absolute_error, None);
        assert_eq!(report.runs[0].resources[0].observed, Some(60.0));
    }

    #[test]
    fn finite_summaries_keep_outliers_visible_without_inventing_confidence() {
        let report = summarize(vec![
            fixture(RUN_A, 100.0, 100.0),
            fixture(RUN_B, 100.0, 100.0),
            fixture(RUN_C, 100.0, 1_000_000.0),
        ]);
        let memory = metric(&report, "memory");
        assert_eq!(memory.ratio_runs, 3);
        approx(memory.median_observed_to_predicted_ratio, 1.0);
        approx(memory.mean_observed_to_predicted_ratio, 3334.0);
        approx(memory.maximum_observed_to_predicted_ratio, 10_000.0);

        let (mut delta, saved) = fixture(RUN_A, 100.0, 80.0);
        delta
            .prediction_comparison
            .as_mut()
            .unwrap()
            .memory
            .predicted = Some(f64::NAN);
        let report = summarize(vec![(delta, saved)]);
        assert_eq!(report.runs[0].resources[0].predicted, None);
        assert_eq!(metric(&report, "memory").mean_absolute_error, None);
        serde_json::to_string(&report).unwrap();

        let report = summarize(vec![fixture(RUN_A, f64::MIN_POSITIVE, f64::MAX)]);
        assert_eq!(metric(&report, "memory").comparable_runs, 1);
        assert_eq!(metric(&report, "memory").ratio_runs, 0);
        assert_eq!(
            metric(&report, "memory").mean_absolute_error,
            Some(f64::MAX)
        );
        assert!(report.runs[0].resources[0]
            .unavailable
            .iter()
            .any(|reason| reason.contains("finite arithmetic")));
    }

    struct GoalFixture {
        replay: ResourceReplayReport,
        saved: Vec<SavedActionOutcome>,
        plan: Plan,
        goals: GoalObservationReplayReport,
        predictions: Option<ValidatedResourcePredictions>,
        scope: GoalObservationScope,
    }

    impl GoalFixture {
        fn new() -> Self {
            use super::super::goal_observation::{
                FileIdentity, GoalObservationClock, GoalObservationSnapshot, ProcessCensusScope,
                RequestedPortObservation,
            };
            use crate::collect::disk::{DiskMountIdentity, DiskMountObservation};
            let (delta, saved) = fixture(RUN_A, 100.0, 80.0);
            let plan = canonical_plan(&saved);
            let mount = DiskMountIdentity {
                boot_id: BOOT.into(),
                mount_namespace_device: 1,
                mount_namespace_inode: 13,
                mount_id: 3,
                device_major: 8,
                device_minor: 1,
                filesystem_type: "ext4".into(),
                mount_root_sha256: "1".repeat(64),
                mount_source_sha256: "2".repeat(64),
                mount_options_sha256: "3".repeat(64),
            };
            let scope = GoalObservationScope {
                include_kernel_threads: false,
                requested_ports: [9000, 9001, 9002, 9003].into_iter().collect(),
                disk_mount: Some(mount.clone()),
            };
            let before = GoalObservationSnapshot {
                clock: GoalObservationClock {
                    boot_id: BOOT.into(),
                    monotonic_start_ns: 500_000_000,
                    monotonic_end_ns: 600_000_000,
                },
                process_scope: Some(ProcessCensusScope {
                    pid_namespace: FileIdentity {
                        device: 1,
                        inode: 12,
                    },
                    mount_namespace: FileIdentity {
                        device: 1,
                        inode: 13,
                    },
                    procfs: FileIdentity {
                        device: 2,
                        inode: 14,
                    },
                    effective_uid: 1000,
                    include_kernel_threads: false,
                }),
                process_count: Some(8),
                total_fds: Some(100),
                network_namespace: Some(FileIdentity {
                    device: 1,
                    inode: 15,
                }),
                ports_complete: true,
                ports: vec![
                    RequestedPortObservation {
                        port: 9000,
                        occupied: Some(true),
                    },
                    RequestedPortObservation {
                        port: 9001,
                        occupied: Some(false),
                    },
                    RequestedPortObservation {
                        port: 9002,
                        occupied: Some(true),
                    },
                ],
                disk_space: Some(DiskMountObservation {
                    identity: mount.clone(),
                    mount_point: "PRIVATE_MOUNT_SENTINEL".into(),
                    total_bytes: Some(16384),
                    free_bytes: Some(1000),
                    available_bytes: Some(1000),
                    ..DiskMountObservation::default()
                }),
            };
            let mut after = before.clone();
            after.clock.monotonic_start_ns = 4_500_000_000;
            after.clock.monotonic_end_ns = 4_600_000_000;
            after.process_count = Some(7);
            after.total_fds = Some(92);
            after.ports[0].occupied = Some(false);
            after.disk_space.as_mut().unwrap().free_bytes = Some(5096);
            after.disk_space.as_mut().unwrap().available_bytes = Some(5096);
            let snapshot: super::super::resource_prediction::ResourcePredictionSnapshot =
                serde_json::from_value(serde_json::json!({
                    "schema_version": super::super::resource_prediction::RESOURCE_PREDICTION_SCHEMA_VERSION,
                    "session_id": plan.session_id, "plan_id": plan.plan_id,
                    "generated_at": "2026-01-01T00:00:00Z",
                    "actions": [{
                        "action_id": plan.actions[0].action_id, "action": "kill",
                        "target": plan.actions[0].target,
                        "memory": null, "cpu": null,
                        "file_descriptors": {"count": 8, "observed_at_unix_ms": 1000},
                        "disk": {"mount": mount, "allocated_bytes": 4096, "observed_at_unix_ms": 1000},
                        "unavailable": [],
                    }],
                })).unwrap();
            let predictions = Some(snapshot.validate(&plan).unwrap());
            let mut fixture = Self {
                replay: ResourceReplayReport {
                    reports: vec![delta],
                    ..ResourceReplayReport::default()
                },
                saved,
                plan,
                predictions,
                scope,
                goals: GoalObservationReplayReport {
                    runs: vec![ReplayedGoalObservations {
                        run_id: RUN_A.into(),
                        before,
                        after,
                        unavailable: Vec::new(),
                    }],
                    ..GoalObservationReplayReport::default()
                },
            };
            fixture.refresh_comparison();
            fixture
        }

        fn refresh_comparison(&mut self) {
            self.replay.reports[0].prediction_comparison =
                self.predictions.as_ref().map(|predictions| {
                    let actions = self
                        .saved
                        .iter()
                        .filter_map(|outcome| {
                            super::super::relief::ResourceActionBinding::from_saved(outcome).ok()
                        })
                        .collect::<Vec<_>>();
                    super::super::resource_prediction::compare_run_predictions(
                        predictions,
                        &actions,
                        &self.replay.reports[0],
                    )
                });
        }

        fn report(&self) -> EfficacyReport {
            summarize_resource_runs(
                "test-session",
                "test-host",
                &self.replay,
                &self.saved,
                &self.plan,
                Some(SupplementalGoalEvidence {
                    observations: &self.goals,
                    predictions: self.predictions.as_ref(),
                    scope: &self.scope,
                }),
            )
        }
    }

    fn goal_row<'a>(report: &'a EfficacyReport, resource: &str) -> &'a ResourceEfficacyObservation {
        report.runs[0]
            .resources
            .iter()
            .find(|row| row.resource == resource)
            .unwrap()
    }

    #[test]
    fn saved_goal_censuses_and_filesystem_observations_supply_separate_efficacy() {
        let report = GoalFixture::new().report();
        let coverage = report.goal_coverage.as_ref().unwrap();
        assert_eq!(coverage.accepted_runs, 1);
        assert_eq!(coverage.missing_runs, 0);
        assert!(report.runs[0].goal_observations_available);
        for (name, unit, predicted, observed) in [
            ("file_descriptors", "descriptor_count", 8.0, 8.0),
            ("process_count", "processes", 1.0, 1.0),
            ("disk", "bytes", 4096.0, 4096.0),
        ] {
            let row = goal_row(&report, name);
            assert_eq!(row.unit, unit);
            assert_eq!(row.predicted, Some(predicted));
            assert_eq!(row.observed, Some(observed));
            assert_eq!(row.observed_to_predicted_ratio, Some(1.0));
            assert_eq!(metric(&report, name).observed_runs, 1);
            assert_eq!(metric(&report, name).comparable_runs, 1);
        }
        assert_eq!(goal_row(&report, "file_descriptors").before, Some(100.0));
        assert_eq!(goal_row(&report, "file_descriptors").after, Some(92.0));
        // The source host file-handle delta is -32, not the census change of -8.
        assert_ne!(goal_row(&report, "file_descriptors").observed, Some(32.0));
        let ports = &report.runs[0].ports;
        assert_eq!(ports[0].became_available, Some(true));
        assert_eq!(ports[1].became_available, Some(false));
        assert_eq!(ports[2].became_available, Some(false));
        assert_eq!(ports[3].before_occupied, None);
        assert_eq!(ports[3].became_available, None);
        let serialized = serde_json::to_string(&report).unwrap();
        assert!(!serialized.contains("PRIVATE_MOUNT_SENTINEL"));
        assert!(!serialized.contains("PRIVATE_COMMAND_SENTINEL"));
    }

    #[test]
    fn supplemental_outcomes_preserve_missing_forecasts_and_negative_changes() {
        let mut fixture = GoalFixture::new();
        fixture.goals.runs[0].after.total_fds = Some(108);
        fixture.goals.runs[0].after.process_count = Some(9);
        fixture.goals.runs[0]
            .after
            .disk_space
            .as_mut()
            .unwrap()
            .available_bytes = Some(500);
        let report = fixture.report();
        for (name, observed) in [
            ("file_descriptors", -8.0),
            ("process_count", -1.0),
            ("disk", -500.0),
        ] {
            assert_eq!(goal_row(&report, name).observed, Some(observed));
            assert!(goal_row(&report, name).observed_to_predicted_ratio.unwrap() < 0.0);
            assert_eq!(metric(&report, name).worsened_observed_runs, 1);
        }
        fixture.predictions = None;
        fixture.refresh_comparison();
        let report = fixture.report();
        for name in ["file_descriptors", "disk"] {
            assert!(goal_row(&report, name).observed.is_some());
            assert_eq!(goal_row(&report, name).predicted, None);
            assert_eq!(goal_row(&report, name).observed_to_predicted_ratio, None);
            assert_eq!(metric(&report, name).observed_runs, 1);
            assert_eq!(metric(&report, name).comparable_runs, 0);
            assert_eq!(metric(&report, name).worsened_observed_runs, 1);
        }
        // One departure is a forecast from the immutable direct kill itself.
        assert_eq!(goal_row(&report, "process_count").predicted, Some(1.0));
        assert_eq!(goal_row(&report, "process_count").observed, Some(-1.0));
        assert_eq!(report.runs[0].resources[0].observed, Some(80.0));
    }

    #[test]
    fn supplemental_metrics_fail_independently_on_scope_or_capacity_mismatch() {
        for mismatch in ["pid", "uid", "mount", "capacity", "network"] {
            let mut fixture = GoalFixture::new();
            let after = &mut fixture.goals.runs[0].after;
            match mismatch {
                "pid" => after.process_scope.as_mut().unwrap().pid_namespace.inode += 1,
                "uid" => after.process_scope.as_mut().unwrap().effective_uid += 1,
                "mount" => after.disk_space.as_mut().unwrap().identity.mount_id += 1,
                "capacity" => after.disk_space.as_mut().unwrap().total_bytes = Some(32768),
                "network" => after.network_namespace.as_mut().unwrap().inode += 1,
                _ => unreachable!(),
            }
            let report = fixture.report();
            let census_matches = !matches!(mismatch, "pid" | "uid");
            let disk_matches = !matches!(mismatch, "mount" | "capacity");
            assert_eq!(
                goal_row(&report, "file_descriptors").observed.is_some(),
                census_matches
            );
            assert_eq!(
                goal_row(&report, "process_count").observed.is_some(),
                census_matches
            );
            assert_eq!(goal_row(&report, "disk").observed.is_some(), disk_matches);
            assert_eq!(report.runs[0].ports[0].comparable, mismatch != "network");
            assert_eq!(report.runs[0].resources[0].observed, Some(80.0));
        }
    }

    #[test]
    fn ambiguous_missing_rejected_and_wrong_window_goal_history_is_never_joined() {
        for mismatch in ["missing", "duplicate", "foreign", "window", "rejected"] {
            let mut fixture = GoalFixture::new();
            match mismatch {
                "missing" => fixture.goals.runs.clear(),
                "duplicate" => fixture.goals.runs.push(fixture.goals.runs[0].clone()),
                "foreign" => fixture.goals.runs[0].run_id = RUN_B.into(),
                "window" => fixture.goals.runs[0].before.clock.monotonic_end_ns = 1_500_000_000,
                "rejected" => {
                    fixture.goals.runs.clear();
                    fixture.goals.rejected.push(RejectedGoalObservation {
                        artifact_file: format!("goal_observations-{RUN_A}.json"),
                        reason: "canonical plan hash differs".into(),
                    });
                }
                _ => unreachable!(),
            }
            let report = fixture.report();
            let coverage = report.goal_coverage.as_ref().unwrap();
            assert_eq!(report.coverage.accepted_runs, 1);
            assert_eq!(coverage.accepted_runs, 0);
            assert_eq!(coverage.missing_runs, 1);
            assert!(!report.runs[0].goal_observations_available);
            assert_eq!(goal_row(&report, "file_descriptors").observed, None);
            assert_eq!(goal_row(&report, "disk").observed, None);
            assert_eq!(report.runs[0].ports.len(), 4);
            assert!(report.runs[0]
                .ports
                .iter()
                .all(|port| port.became_available.is_none()));
            assert_eq!(report.runs[0].resources[0].observed, Some(80.0));
            assert!(!report.unavailable.is_empty());
            if mismatch == "duplicate" {
                assert_eq!(coverage.excluded_run_reports, 2);
            }
            if mismatch == "rejected" {
                assert_eq!(report.goal_rejected.len(), 1);
            }
        }
    }

    #[test]
    fn partial_or_duplicate_port_censuses_cannot_establish_absence() {
        let mut fixture = GoalFixture::new();
        fixture.goals.runs[0].after.ports_complete = false;
        let report = fixture.report();
        assert_eq!(report.runs[0].ports[0].before_occupied, Some(true));
        assert_eq!(report.runs[0].ports[0].after_occupied, None);
        assert_eq!(report.runs[0].ports[0].became_available, None);
        assert_eq!(report.runs[0].ports[2].after_occupied, Some(true));
        fixture.goals.runs[0].after.ports_complete = true;
        let duplicate = fixture.goals.runs[0].after.ports[0].clone();
        fixture.goals.runs[0].after.ports.push(duplicate);
        let report = fixture.report();
        assert_eq!(report.runs[0].ports[0].after_occupied, None);
        assert_eq!(report.runs[0].ports[1].became_available, Some(false));
    }

    #[test]
    fn direct_kill_forecasts_count_unique_targets_and_keep_other_actions_partial() {
        let mut fixture = GoalFixture::new();
        let mut action = fixture.plan.actions[0].clone();
        action.action_id = "second-stage-same-target".into();
        action.stage += 1;
        action.target.pgid = Some(4242);
        action.target.sid = Some(4343);
        let mut saved = fixture.saved[0].clone();
        saved.action_id = action.action_id.clone();
        saved.target = Some(action.target.clone());
        let mut snapshot = fixture.predictions.as_ref().unwrap().snapshot().clone();
        let mut prediction = snapshot.actions[0].clone();
        prediction.action_id = action.action_id.clone();
        prediction.target = action.target.clone();
        snapshot.actions.push(prediction);
        fixture.replay.reports[0]
            .binding
            .as_mut()
            .unwrap()
            .action_ids
            .push(action.action_id.clone());
        fixture.plan.actions.push(action);
        fixture.saved.push(saved);
        fixture.predictions = Some(snapshot.validate(&fixture.plan).unwrap());
        fixture.refresh_comparison();
        let report = fixture.report();
        assert_eq!(report.runs[0].successful_attempts, 2);
        for (name, value) in [
            ("file_descriptors", 8.0),
            ("process_count", 1.0),
            ("disk", 4096.0),
        ] {
            assert_eq!(goal_row(&report, name).predicted, Some(value));
            assert_eq!(goal_row(&report, name).known_targets, 1);
        }

        fixture.plan.actions[1].action = Action::Pause;
        fixture.saved[1].action = Some(Action::Pause);
        let mut snapshot = fixture.predictions.as_ref().unwrap().snapshot().clone();
        snapshot.actions[1].action = Action::Pause;
        snapshot.actions[1].file_descriptors = None;
        snapshot.actions[1].disk = None;
        fixture.predictions = Some(snapshot.validate(&fixture.plan).unwrap());
        fixture.refresh_comparison();
        let report = fixture.report();
        for name in ["file_descriptors", "process_count", "disk"] {
            assert_eq!(goal_row(&report, name).predicted, None);
            assert_eq!(goal_row(&report, name).known_targets, 1);
            assert!(goal_row(&report, name).observed.is_some());
            assert_eq!(
                goal_row(&report, name).missing_action_ids,
                vec!["second-stage-same-target"]
            );
        }
    }

    #[test]
    fn failed_execution_and_unaccepted_forecast_never_receive_supplemental_credit() {
        let mut fixture = GoalFixture::new();
        fixture.saved[0].status = "failed".into();
        fixture.refresh_comparison();
        let report = fixture.report();
        assert_eq!(report.runs[0].successful_attempts, 0);
        for name in ["file_descriptors", "process_count", "disk"] {
            assert_eq!(goal_row(&report, name).predicted, None);
            assert_eq!(goal_row(&report, name).known_subtotal, None);
            assert!(goal_row(&report, name).observed.is_some());
            assert_eq!(goal_row(&report, name).observed_to_predicted_ratio, None);
        }
        let mut fixture = GoalFixture::new();
        fixture.replay.reports[0].prediction_comparison = None;
        let report = fixture.report();
        assert_eq!(goal_row(&report, "file_descriptors").predicted, None);
        assert_eq!(goal_row(&report, "disk").predicted, None);
        assert_eq!(goal_row(&report, "process_count").predicted, Some(1.0));
    }

    #[test]
    fn large_censuses_retain_small_signed_changes_and_zero_forecasts_have_no_ratio() {
        let mut fixture = GoalFixture::new();
        fixture.goals.runs[0].before.total_fds = Some(u64::MAX - 1);
        fixture.goals.runs[0].after.total_fds = Some(u64::MAX);
        assert_eq!(
            goal_row(&fixture.report(), "file_descriptors").observed,
            Some(-1.0)
        );
        let mut snapshot = fixture.predictions.as_ref().unwrap().snapshot().clone();
        snapshot.actions[0].file_descriptors.as_mut().unwrap().count = 0;
        snapshot.actions[0].disk.as_mut().unwrap().allocated_bytes = 0;
        fixture.predictions = Some(snapshot.validate(&fixture.plan).unwrap());
        fixture.refresh_comparison();
        let report = fixture.report();
        for name in ["file_descriptors", "disk"] {
            assert_eq!(goal_row(&report, name).predicted, Some(0.0));
            assert!(goal_row(&report, name).comparable);
            assert_eq!(goal_row(&report, name).observed_to_predicted_ratio, None);
            assert_eq!(metric(&report, name).zero_forecast_runs, 1);
        }
    }
}
