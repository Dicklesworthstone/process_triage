//! Post-apply goal progress measurement and discrepancy logging.
//!
//! Closes the loop between expected and actual goal achievement by
//! comparing predicted vs observed outcomes and logging discrepancies
//! for calibration.

use serde::{Deserialize, Serialize};

use super::goal_parser::{Comparator, Goal, Metric, ResourceTarget};
use crate::collect::disk::DiskMountObservation;

/// Metric snapshot (before or after action application).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetricSnapshot {
    /// Total available memory bytes; absent when the reading is unavailable.
    pub available_memory_bytes: Option<u64>,
    /// Interval-derived host CPU utilization fraction in [0, 1].
    /// Lifetime process CPU averages are not comparable before/after samples.
    pub total_cpu_frac: Option<f64>,
    /// Complete set of occupied ports; an absent census is not an empty set.
    pub occupied_ports: Option<Vec<u16>>,
    /// Total open file descriptors in a consistent, completely observed scope.
    pub total_fds: Option<u64>,
    /// Full process-table count in the same scan scope before and after actions.
    /// Missing or partial censuses are unknown, not an observed empty table.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_count: Option<u64>,
    /// Available space on the one filesystem selected by the saved disk goal.
    /// Its mount identity is required to compare two observations. Older
    /// snapshots have no disk observation, rather than a measured zero.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_space: Option<DiskMountObservation>,
    /// Timestamp (epoch seconds).
    pub timestamp: f64,
}

/// Outcome of a single action.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActionOutcome {
    /// Process identifier.
    pub pid: u32,
    /// Label.
    pub label: String,
    /// Whether the action succeeded.
    pub success: bool,
    /// Whether a respawn was detected.
    pub respawn_detected: bool,
    /// Expected contribution in the same units and scope as the measured metric.
    /// CPU predictions must be host utilization fractions, not lifetime process
    /// CPU or cores. `None` means no comparable prediction; zero is `Some(0.0)`.
    #[serde(default)]
    pub expected_contribution: Option<f64>,
}

/// Goal progress measurement result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GoalProgressReport {
    /// Complete expected total, absent if any action's prediction is unavailable
    /// or invalid. A known subtotal is not a prediction for the whole action set.
    #[serde(default)]
    pub expected_progress: Option<f64>,
    /// Observed progress, absent unless both required readings are available.
    pub observed_progress: Option<f64>,
    /// Discrepancy (observed - expected), absent without a valid comparison.
    pub discrepancy: Option<f64>,
    /// Discrepancy as a fraction of expected, absent without a valid comparison.
    pub discrepancy_fraction: Option<f64>,
    /// Why measurement or comparison could not be established.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub measurement_unavailable_reason: Option<String>,
    /// Classification of the discrepancy.
    pub classification: DiscrepancyClass,
    /// Per-action outcomes.
    pub action_outcomes: Vec<ActionOutcome>,
    /// Suspected causes for discrepancy.
    pub suspected_causes: Vec<SuspectedCause>,
    /// Session ID.
    pub session_id: Option<String>,
}

/// Classification of observed vs expected discrepancy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DiscrepancyClass {
    /// Observed matches expected within tolerance.
    AsExpected,
    /// Observed significantly less than expected (underperformance).
    Underperformance,
    /// Observed significantly more than expected (overperformance).
    Overperformance,
    /// No progress observed despite actions.
    NoEffect,
    /// No valid observed-versus-expected comparison can be made.
    Unavailable,
}

impl std::fmt::Display for DiscrepancyClass {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AsExpected => write!(f, "as_expected"),
            Self::Underperformance => write!(f, "underperformance"),
            Self::Overperformance => write!(f, "overperformance"),
            Self::NoEffect => write!(f, "no_effect"),
            Self::Unavailable => write!(f, "unavailable"),
        }
    }
}

/// Suspected causes for a discrepancy.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SuspectedCause {
    pub cause: String,
    pub confidence: f64,
}

/// Metric type for goal measurement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GoalMetric {
    Memory,
    Cpu,
    Port,
    FileDescriptors,
    ProcessCount,
    Disk,
}

/// Configuration for progress measurement.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProgressConfig {
    /// Tolerance for "as expected" classification (fraction).
    pub tolerance: f64,
    /// Threshold below which we classify as "no effect".
    pub no_effect_threshold: f64,
}

impl Default for ProgressConfig {
    fn default() -> Self {
        Self {
            tolerance: 0.2,
            no_effect_threshold: 0.05,
        }
    }
}

/// Measure goal progress by comparing before/after snapshots.
///
/// Callers must keep collection scope and methods comparable and validate CPU
/// sample windows before supplying them. A valid host delta is an observation,
/// not evidence that a particular action caused the change.
pub fn measure_progress(
    metric: GoalMetric,
    target_port: Option<u16>,
    before: &MetricSnapshot,
    after: &MetricSnapshot,
    action_outcomes: Vec<ActionOutcome>,
    config: &ProgressConfig,
    session_id: Option<String>,
) -> GoalProgressReport {
    let observation = compute_observed_delta(metric, target_port, before, after);
    let observed = observation.as_ref().ok().copied();
    let mut measurement_unavailable_reason = observation.err().map(str::to_string);
    let expected = match compute_expected_total(&action_outcomes) {
        Ok(expected) => Some(expected),
        Err(reason) => {
            match &mut measurement_unavailable_reason {
                Some(existing) => {
                    existing.push_str("; ");
                    existing.push_str(reason);
                }
                missing => *missing = Some(reason.to_string()),
            }
            None
        }
    };
    let mut discrepancy = None;
    let mut discrepancy_fraction = None;
    let mut classification = DiscrepancyClass::Unavailable;

    if let Some((observed, expected)) = observed.zip(expected) {
        if !config.tolerance.is_finite()
            || config.tolerance < 0.0
            || !config.no_effect_threshold.is_finite()
            || !(0.0..=1.0).contains(&config.no_effect_threshold)
        {
            measurement_unavailable_reason =
                Some("The discrepancy classification thresholds are invalid".to_string());
        } else {
            let delta = observed - expected;
            let fraction = if expected.abs() > 1e-12 {
                delta / expected
            } else if observed.abs() > 1e-12 {
                observed.signum() // All observed, nothing expected.
            } else {
                0.0
            };
            if delta.is_finite() && fraction.is_finite() {
                discrepancy = Some(delta);
                discrepancy_fraction = Some(fraction);
                classification = classify_discrepancy(expected, observed, fraction, config);
            } else {
                measurement_unavailable_reason =
                    Some("The observed-versus-expected comparison is not finite".to_string());
            }
        }
    }

    let suspected_causes = if classification == DiscrepancyClass::Unavailable {
        // Missing evidence says nothing about an action's effect or its causes.
        Vec::new()
    } else {
        diagnose_causes(&action_outcomes, classification)
    };

    GoalProgressReport {
        expected_progress: expected,
        observed_progress: observed,
        discrepancy,
        discrepancy_fraction,
        measurement_unavailable_reason,
        classification,
        action_outcomes,
        suspected_causes,
        session_id,
    }
}

/// Compare the observed run with forecasts for actions that actually succeeded.
/// Failed/skipped attempts stay in the report and diagnostics, but neither
/// contribute recovery nor make a complete successful-action forecast unknown.
fn compute_expected_total(outcomes: &[ActionOutcome]) -> Result<f64, &'static str> {
    if outcomes
        .iter()
        .filter(|action| action.success)
        .any(|action| action.expected_contribution.is_none())
    {
        return Err("Expected contribution is unavailable for one or more actions");
    }
    if outcomes
        .iter()
        .filter(|action| action.success)
        .filter_map(|action| action.expected_contribution)
        .any(|value| !value.is_finite() || value < 0.0)
    {
        return Err("Expected contributions must be finite and nonnegative");
    }
    let total: f64 = outcomes
        .iter()
        .filter(|action| action.success)
        .filter_map(|action| action.expected_contribution)
        .fold(0.0, |acc, value| acc + value);
    if !total.is_finite() {
        return Err("The complete expected contribution total is not finite");
    }
    Ok(total)
}

/// Attainment of the user's requested goal against execution-bound observations.
/// A null verdict means a missing measurement could still change the answer.
#[derive(Debug, Serialize)]
pub struct GoalAttainment {
    pub met: Option<bool>,
    pub targets: Vec<TargetAttainment>,
}

#[derive(Debug, Serialize)]
pub struct TargetAttainment {
    pub target: ResourceTarget,
    pub observation: &'static str,
    pub observed: Option<serde_json::Value>,
    pub met: Option<bool>,
    pub unavailable_reason: Option<&'static str>,
}

/// Preserve a known 'false' in AND and a known 'true' in OR even when another
/// target is unmeasured. Compare all the original OR branches, including ones
/// the optimizer did not choose. Qualitative pressure relief has no threshold.
pub fn assess_goal(
    goal: &Goal,
    snapshots: Result<(&MetricSnapshot, &MetricSnapshot), &'static str>,
    port_occupied: impl Fn(u16) -> Option<bool>,
) -> Option<GoalAttainment> {
    let mut targets = Vec::new();
    let met = assess_node(goal, &mut |target| {
        let attainment = assess_target(target, snapshots, &port_occupied);
        let met = attainment.met;
        targets.push(attainment);
        met
    })?;
    Some(GoalAttainment { met, targets })
}

// The outer option excludes pressure-only requests, whose outcomes use a
// separate assessment. The inner option represents missing resource evidence.
fn assess_node(
    goal: &Goal,
    measure: &mut impl FnMut(&ResourceTarget) -> Option<bool>,
) -> Option<Option<bool>> {
    let (parts, decisive) = match goal {
        Goal::Target(target) => return Some(measure(target)),
        Goal::And(parts) => (parts, false),
        Goal::Or(parts) => (parts, true),
        Goal::Relieve(_) | Goal::PressureBelow(_) => return None,
    };
    let mut any_decisive = false;
    let mut complete = !parts.is_empty();
    for part in parts {
        let met = assess_node(part, measure)?;
        any_decisive |= met == Some(decisive);
        complete &= met.is_some();
    }
    Some(if any_decisive {
        Some(decisive)
    } else {
        complete.then_some(!decisive)
    })
}

fn assess_target(
    target: &ResourceTarget,
    snapshots: Result<(&MetricSnapshot, &MetricSnapshot), &'static str>,
    port_occupied: &impl Fn(u16) -> Option<bool>,
) -> TargetAttainment {
    let (metric, observation) = match (target.metric, target.comparator) {
        (Metric::Cpu, Comparator::ReduceBelow) => (GoalMetric::Cpu, "after_busy_cpu_fraction"),
        (Metric::ProcessCount, Comparator::ReduceBelow) => {
            (GoalMetric::ProcessCount, "after_process_count")
        }
        (Metric::Memory, _) => (GoalMetric::Memory, "available_memory_increase_bytes"),
        (Metric::AvailableMemory, _) => (GoalMetric::Memory, "after_available_memory_bytes"),
        (Metric::Disk, _) => (GoalMetric::Disk, "available_disk_increase_bytes"),
        (Metric::Cpu, _) => (GoalMetric::Cpu, "busy_cpu_reduction_fraction"),
        (Metric::FileDescriptors, _) => (GoalMetric::FileDescriptors, "fd_count_reduction"),
        (Metric::ProcessCount, _) => (GoalMetric::ProcessCount, "process_count_reduction"),
        (Metric::Port, _) => (GoalMetric::Port, "after_port_occupied"),
    };
    let outcome = snapshots.and_then(|(before, after)| {
        if !target.value.is_finite() || target.value < 0.0 {
            return Err("Invalid goal threshold");
        }
        if target.metric != Metric::AvailableMemory
            && matches!(
                target.comparator,
                Comparator::AtLeast | Comparator::GreaterThan
            )
        {
            return Err("Absolute lower bounds require an available-memory target");
        }
        if !before.timestamp.is_finite()
            || !after.timestamp.is_finite()
            || after.timestamp <= before.timestamp
        {
            return Err("The execution observation window is unordered");
        }
        if target.metric == Metric::AvailableMemory {
            let floor = target.available_memory_floor()?;
            // Keep the paired execution window requirement. A saved
            // prediction or an unbound later reading cannot fill a hole.
            before
                .available_memory_bytes
                .ok_or("No host available-memory observation before application")?;
            let observed = after
                .available_memory_bytes
                .ok_or("No host available-memory observation after application")?;
            return Ok((serde_json::json!(observed), observed >= floor));
        }
        if metric == GoalMetric::Port {
            let occupied = target
                .port
                .and_then(port_occupied)
                .ok_or("No comparable binding observation for this port")?;
            return Ok((serde_json::Value::Bool(occupied), !occupied));
        }
        let amount = match (target.metric, target.comparator) {
            (Metric::ProcessCount, Comparator::ReduceBelow) => Amount::Count(i128::from(
                after
                    .process_count
                    .ok_or("No complete process census after application")?,
            )),
            (Metric::Cpu, Comparator::ReduceBelow) => Amount::Fraction(
                after
                    .total_cpu_frac
                    .filter(|v| v.is_finite() && (0.0..=1.0).contains(v))
                    .ok_or("No valid host CPU window after application")?,
            ),
            _ => observed_amount(metric, None, before, after)?,
        };
        let met = match (amount, target.comparator) {
            (Amount::Count(n), Comparator::ReduceBelow) => n <= target.value.floor() as i128,
            (Amount::Count(n), _) => n >= target.value.ceil() as i128,
            (Amount::Fraction(v), Comparator::ReduceBelow) => v <= target.value,
            (Amount::Fraction(v), _) => v >= target.value,
        };
        Ok((amount.json(), met))
    });
    let (observed, met, unavailable_reason) = match outcome {
        Ok((value, met)) => (Some(value), Some(met), None),
        Err(reason) => (None, None, Some(reason)),
    };
    TargetAttainment {
        target: target.clone(),
        observation,
        observed,
        met,
        unavailable_reason,
    }
}

#[derive(Clone, Copy)]
enum Amount {
    Count(i128),
    Fraction(f64),
}

impl Amount {
    fn as_f64(self) -> f64 {
        match self {
            Self::Count(n) => n as f64,
            Self::Fraction(v) => v,
        }
    }

    fn json(self) -> serde_json::Value {
        match self {
            Self::Count(n) => {
                // Preserve exact integer recovery, including a decline exceeding
                // the signed JSON integer range on very large filesystems.
                i64::try_from(n)
                    .map(serde_json::Value::from)
                    .ok()
                    .or_else(|| u64::try_from(n).ok().map(serde_json::Value::from))
                    .unwrap_or_else(|| serde_json::Value::String(n.to_string()))
            }
            Self::Fraction(v) => serde_json::Value::from(v),
        }
    }
}

fn compute_observed_delta(
    metric: GoalMetric,
    target_port: Option<u16>,
    before: &MetricSnapshot,
    after: &MetricSnapshot,
) -> Result<f64, &'static str> {
    observed_amount(metric, target_port, before, after).map(Amount::as_f64)
}

fn observed_amount(
    metric: GoalMetric,
    target_port: Option<u16>,
    before: &MetricSnapshot,
    after: &MetricSnapshot,
) -> Result<Amount, &'static str> {
    if !before.timestamp.is_finite()
        || !after.timestamp.is_finite()
        || after.timestamp <= before.timestamp
    {
        return Err("Metric observations do not have ordered, finite before/after timestamps");
    }
    match metric {
        GoalMetric::Memory => {
            // Freed memory = after_available - before_available.
            let before = before
                .available_memory_bytes
                .ok_or("Available memory was not observed before application")?;
            let after = after
                .available_memory_bytes
                .ok_or("Available memory was not observed after application")?;
            Ok(Amount::Count(i128::from(after) - i128::from(before)))
        }
        GoalMetric::Cpu => {
            // CPU reduction = before_cpu - after_cpu.
            let before = before
                .total_cpu_frac
                .ok_or("An interval CPU observation is unavailable before application")?;
            let after = after
                .total_cpu_frac
                .ok_or("An interval CPU observation is unavailable after application")?;
            if !before.is_finite()
                || !after.is_finite()
                || !(0.0..=1.0).contains(&before)
                || !(0.0..=1.0).contains(&after)
            {
                return Err("CPU observations must be finite host utilization fractions in [0, 1]");
            }
            Ok(Amount::Fraction(before - after))
        }
        GoalMetric::Port => {
            let before_ports = before
                .occupied_ports
                .as_ref()
                .ok_or("A complete occupied-port census is unavailable before application")?;
            let after_ports = after
                .occupied_ports
                .as_ref()
                .ok_or("A complete occupied-port census is unavailable after application")?;
            if let Some(port) = target_port {
                let was_occupied = before_ports.contains(&port);
                let is_occupied = after_ports.contains(&port);
                if was_occupied && !is_occupied {
                    Ok(Amount::Count(1))
                } else {
                    Ok(Amount::Count(0))
                }
            } else {
                let before_ports: std::collections::HashSet<u16> =
                    before_ports.iter().copied().collect();
                let after_ports: std::collections::HashSet<u16> =
                    after_ports.iter().copied().collect();
                Ok(Amount::Count(
                    before_ports.difference(&after_ports).count() as i128
                ))
            }
        }
        GoalMetric::FileDescriptors => {
            // FDs freed = before_fds - after_fds.
            let before = before
                .total_fds
                .ok_or("A complete file-descriptor total is unavailable before application")?;
            let after = after
                .total_fds
                .ok_or("A complete file-descriptor total is unavailable after application")?;
            Ok(Amount::Count(i128::from(before) - i128::from(after)))
        }
        GoalMetric::ProcessCount => {
            let before = before
                .process_count
                .ok_or("A complete process census is unavailable before application")?;
            let after = after
                .process_count
                .ok_or("A complete process census is unavailable after application")?;
            // Preserve growth as negative progress: concurrent spawns and
            // unreaped zombies can defeat the forecast even after a valid kill.
            Ok(Amount::Count(i128::from(before) - i128::from(after)))
        }
        GoalMetric::Disk => {
            let before = before
                .disk_space
                .as_ref()
                .ok_or("Filesystem available space was not observed before application")?;
            let after = after
                .disk_space
                .as_ref()
                .ok_or("Filesystem available space was not observed after application")?;
            before
                .identity
                .validate()
                .map_err(|_| "The before filesystem identity is incomplete or invalid")?;
            after
                .identity
                .validate()
                .map_err(|_| "The after filesystem identity is incomplete or invalid")?;
            if before.identity != after.identity {
                return Err(
                    "Filesystem observations belong to different mounts, namespaces, or boots",
                );
            }
            before.validate_capacity().map_err(|_| {
                "Filesystem capacity was not completely observed before application"
            })?;
            after
                .validate_capacity()
                .map_err(|_| "Filesystem capacity was not completely observed after application")?;
            if before.total_bytes != after.total_bytes {
                return Err(
                    "Filesystem capacity changed between the before and after observations",
                );
            }
            let before = before
                .available_bytes
                .ok_or("Filesystem available space was not observed before application")?;
            let after = after
                .available_bytes
                .ok_or("Filesystem available space was not observed after application")?;
            // A concurrent writer can consume more space than the selected
            // processes released. Preserve that loss; this is a filesystem
            // observation, not proof of the actions' causal contribution.
            Ok(Amount::Count(i128::from(after) - i128::from(before)))
        }
    }
}

fn classify_discrepancy(
    expected: f64,
    observed: f64,
    frac: f64,
    config: &ProgressConfig,
) -> DiscrepancyClass {
    if expected.abs() < 1e-12 && observed.abs() < 1e-12 {
        return DiscrepancyClass::NoEffect;
    }
    if expected > 0.0 && observed.abs() < expected * config.no_effect_threshold {
        return DiscrepancyClass::NoEffect;
    }
    if frac.abs() <= config.tolerance {
        DiscrepancyClass::AsExpected
    } else if frac < -config.tolerance {
        DiscrepancyClass::Underperformance
    } else {
        DiscrepancyClass::Overperformance
    }
}

fn diagnose_causes(outcomes: &[ActionOutcome], class: DiscrepancyClass) -> Vec<SuspectedCause> {
    let mut causes = Vec::new();

    let respawn_count = outcomes.iter().filter(|a| a.respawn_detected).count();
    let fail_count = outcomes.iter().filter(|a| !a.success).count();

    if class == DiscrepancyClass::Underperformance || class == DiscrepancyClass::NoEffect {
        if respawn_count > 0 {
            causes.push(SuspectedCause {
                cause: format!(
                    "{} process(es) respawned after kill; consider supervisor-level action",
                    respawn_count
                ),
                confidence: 0.9,
            });
        }
        if fail_count > 0 {
            causes.push(SuspectedCause {
                cause: format!("{} action(s) failed to execute", fail_count),
                confidence: 0.95,
            });
        }
    }

    // A host-wide metric delta does not establish shared-memory cleanup,
    // termination of children, or individual action causation. Only execution
    // and identity-bound respawn evidence can support a concrete diagnosis.
    causes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn available_memory_attainment_uses_measured_capacity_not_recovery_or_forecasts() {
        let mut before = make_before();
        before.available_memory_bytes = Some(90);
        for (goal_text, after_bytes, expected) in [
            ("available-mem >= 100B", 100, true),
            ("available-mem > 100B", 100, false),
            ("available-mem > 100B", 101, true),
            ("available-mem >= 100B", 99, false),
        ] {
            let goal = super::super::goal_parser::parse_goal(goal_text).unwrap();
            let mut after = make_after_good();
            after.available_memory_bytes = Some(after_bytes);
            let report = assess_goal(&goal, Ok((&before, &after)), |_| None).unwrap();
            assert_eq!(report.met, Some(expected), "{goal_text}, {after_bytes}");
            assert_eq!(
                report.targets[0].observed,
                Some(serde_json::json!(after_bytes))
            );
            assert_eq!(
                report.targets[0].observation,
                "after_available_memory_bytes"
            );
        }
        // Capacity can remain sufficient even while another workload consumes
        // memory. Conversely, a positive recovery need not reach the threshold.
        before.available_memory_bytes = Some(200);
        let mut after = make_after_good();
        after.available_memory_bytes = Some(150);
        let goal = super::super::goal_parser::parse_goal("available-mem >= 100B").unwrap();
        assert_eq!(
            assess_goal(&goal, Ok((&before, &after)), |_| None)
                .unwrap()
                .met,
            Some(true)
        );
        before.available_memory_bytes = Some(0);
        after.available_memory_bytes = Some(99);
        assert_eq!(
            assess_goal(&goal, Ok((&before, &after)), |_| None)
                .unwrap()
                .met,
            Some(false)
        );
    }

    #[test]
    fn available_memory_attainment_retains_unknown_windows_and_or_semantics() {
        let mut before = make_before();
        let mut after = make_after_good();
        after.available_memory_bytes = None;
        for (text, expected) in [
            ("available-mem >= 4GB", None),
            ("available-mem >= 4GB OR free port 4040", Some(true)),
            ("available-mem >= 4GB AND free port 8080", Some(false)),
        ] {
            let goal = super::super::goal_parser::parse_goal(text).unwrap();
            let report =
                assess_goal(&goal, Ok((&before, &after)), |port| Some(port == 8080)).unwrap();
            assert_eq!(report.met, expected, "{text}");
            assert!(report.targets[0].observed.is_none());
            assert!(report.targets[0].unavailable_reason.is_some());
        }
        let goal = super::super::goal_parser::parse_goal("available-mem >= 0B").unwrap();
        after.available_memory_bytes = Some(100);
        before.available_memory_bytes = None;
        assert_eq!(
            assess_goal(&goal, Ok((&before, &after)), |_| None)
                .unwrap()
                .met,
            None
        );
        assert_eq!(
            assess_goal(&goal, Err("no executed attempt"), |_| None)
                .unwrap()
                .met,
            None
        );
    }

    #[test]
    fn requested_threshold_is_independent_of_a_correct_forecast() {
        let before = make_before();
        let after = make_after_good();
        let predicted = measure_progress(
            GoalMetric::Memory,
            None,
            &before,
            &after,
            make_outcomes(1_000_000_000.0, true, false),
            &ProgressConfig::default(),
            None,
        );
        assert_eq!(predicted.classification, DiscrepancyClass::AsExpected);
        let goal = super::super::goal_parser::parse_goal("free 4GB RAM").unwrap();
        let report = assess_goal(&goal, Ok((&before, &after)), |_| None).unwrap();
        assert_eq!(report.met, Some(false));
        assert_eq!(
            report.targets[0].observed,
            Some(serde_json::json!(1_000_000_000))
        );
    }

    #[test]
    fn assessment_uses_absolute_limits_and_actual_port_state() {
        let before = make_before();
        let mut after = make_after_good();
        after.process_count = Some(100);
        for (text, expected) in [
            ("processes < 100", Some(false)),
            ("processes <= 100", Some(true)),
            ("free 1 process", Some(false)),
            ("CPU <= 50%", Some(true)),
            ("free 40% CPU", Some(false)),
            ("free 500 FDs", Some(true)),
            ("free-disk 2GB", Some(false)),
            ("free port 4040", Some(true)),
        ] {
            let goal = super::super::goal_parser::parse_goal(text).unwrap();
            // Already free is a satisfied port target. Requested binding evidence
            // includes connected sockets that a listener-only aggregate misses.
            let report = assess_goal(&goal, Ok((&before, &after)), |p| {
                (p == 4040).then_some(false)
            })
            .unwrap();
            assert_eq!(report.met, expected, "{text}");
        }
    }

    #[test]
    fn saved_grouped_request_measures_each_original_leaf_once() {
        let before = make_before();
        let after = make_after_good();
        for (text, expected) in [
            (
                "(free port 80 OR free port 443) AND free port 53",
                Some(false),
            ),
            ("(free port 80 AND free port 53) OR free port 443", None),
            (
                "(free port 53 AND free port 443) OR free port 80",
                Some(true),
            ),
        ] {
            let goal = super::super::goal_parser::parse_goal(text).unwrap();
            let report = assess_goal(&goal, Ok((&before, &after)), |port| match port {
                80 => Some(false),
                53 => Some(true),
                _ => None,
            })
            .unwrap();
            assert_eq!(report.met, expected, "{text}");
            assert_eq!(report.targets.len(), 3);
            assert_eq!(
                report
                    .targets
                    .iter()
                    .filter(|target| target.met.is_none())
                    .count(),
                1
            );
        }
    }

    #[test]
    fn missing_measurements_only_mask_undecided_composites() {
        let before = make_before();
        let mut after = make_after_good();
        after.total_cpu_frac = None;
        for (text, expected) in [
            ("free 4GB RAM AND CPU <= 50%", Some(false)),
            ("free 1MB RAM AND CPU <= 50%", None),
            ("free 4GB RAM OR CPU <= 50%", None),
            ("CPU <= 50% OR free port 4040", Some(true)),
            ("free 4GB RAM OR free port 8080", Some(false)),
        ] {
            let goal = super::super::goal_parser::parse_goal(text).unwrap();
            let report =
                assess_goal(&goal, Ok((&before, &after)), |port| Some(port == 8080)).unwrap();
            assert_eq!(report.met, expected, "{text}");
            assert_eq!(report.targets.len(), 2);
            let preview =
                assess_goal(&goal, Err("not executed"), |_| panic!("unbound port")).unwrap();
            assert_eq!(preview.met, None);
            assert!(preview
                .targets
                .iter()
                .all(|t| t.unavailable_reason == Some("not executed")));
        }
    }

    #[test]
    fn disk_mount_change_reversed_windows_and_rounding_do_not_prove_attainment() {
        let before = make_before();
        let mut after = make_after_good();
        after.disk_space.as_mut().unwrap().identity.mount_id += 1;
        let disk = super::super::goal_parser::parse_goal("free-disk 1MB").unwrap();
        assert_eq!(
            assess_goal(&disk, Ok((&before, &after)), |_| None)
                .unwrap()
                .met,
            None
        );
        after.timestamp = before.timestamp;
        let absolute = super::super::goal_parser::parse_goal("processes <= 100").unwrap();
        assert_eq!(
            assess_goal(&absolute, Ok((&before, &after)), |_| None)
                .unwrap()
                .met,
            None
        );

        let mut before = make_before();
        before.available_memory_bytes = Some(0);
        let mut after = make_after_good();
        let threshold = 1_u64 << 54;
        after.available_memory_bytes = Some(threshold - 1);
        let goal =
            super::super::goal_parser::parse_goal(&format!("free {threshold}B RAM")).unwrap();
        let report = assess_goal(&goal, Ok((&before, &after)), |_| None).unwrap();
        assert_eq!(report.met, Some(false));
        assert_eq!(
            report.targets[0].observed,
            Some(serde_json::json!(threshold - 1))
        );
    }

    fn disk_observation(available_bytes: u64) -> DiskMountObservation {
        DiskMountObservation {
            identity: crate::collect::disk::DiskMountIdentity {
                boot_id: "11111111-1111-4111-8111-111111111111".into(),
                mount_namespace_device: 1,
                mount_namespace_inode: 2,
                mount_id: 3,
                device_major: 8,
                device_minor: 1,
                filesystem_type: "ext4".into(),
                mount_root_sha256: "1".repeat(64),
                mount_source_sha256: "2".repeat(64),
                mount_options_sha256: "3".repeat(64),
            },
            mount_point: "/observed".into(),
            total_bytes: Some(10_000_000_000),
            free_bytes: Some(available_bytes),
            available_bytes: Some(available_bytes),
            ..Default::default()
        }
    }

    fn make_before() -> MetricSnapshot {
        MetricSnapshot {
            available_memory_bytes: Some(2_000_000_000),
            total_cpu_frac: Some(0.8),
            occupied_ports: Some(vec![3000, 8080]),
            total_fds: Some(5000),
            process_count: Some(100),
            disk_space: Some(disk_observation(2_000_000_000)),
            timestamp: 1000.0,
        }
    }

    fn make_after_good() -> MetricSnapshot {
        MetricSnapshot {
            available_memory_bytes: Some(3_000_000_000), // 1GB freed
            total_cpu_frac: Some(0.5),
            occupied_ports: Some(vec![8080]), // Port 3000 freed
            total_fds: Some(4500),
            process_count: Some(99),
            disk_space: Some(disk_observation(3_000_000_000)),
            timestamp: 1010.0,
        }
    }

    fn make_outcomes(expected: f64, success: bool, respawn: bool) -> Vec<ActionOutcome> {
        vec![ActionOutcome {
            pid: 1234,
            label: "test-process".to_string(),
            success,
            respawn_detected: respawn,
            expected_contribution: Some(expected),
        }]
    }

    #[test]
    fn disk_progress_preserves_space_increases_and_losses_without_crediting_failed_actions() {
        let before = make_before();
        for (available, expected_delta) in [
            (3_000_000_000, 1_000_000_000.0),
            (1_500_000_000, -500_000_000.0),
        ] {
            let after = MetricSnapshot {
                disk_space: Some(disk_observation(available)),
                ..make_after_good()
            };
            let mut outcomes = make_outcomes(1_000_000_000.0, true, false);
            outcomes.push(ActionOutcome {
                pid: 5678,
                label: "failed or skipped process".into(),
                success: false,
                respawn_detected: false,
                expected_contribution: None,
            });
            let report = measure_progress(
                GoalMetric::Disk,
                None,
                &before,
                &after,
                outcomes,
                &ProgressConfig::default(),
                None,
            );
            assert_eq!(report.expected_progress, Some(1_000_000_000.0));
            assert_eq!(report.observed_progress, Some(expected_delta));
            assert_eq!(report.discrepancy, Some(expected_delta - 1_000_000_000.0));
            assert_eq!(report.action_outcomes.len(), 2);
        }
    }

    #[test]
    fn disk_progress_rejects_missing_invalid_and_changed_filesystem_observations() {
        for case in [
            "missing",
            "error",
            "total",
            "free",
            "available",
            "invalid_capacity",
            "empty_boot",
            "boot",
            "namespace",
            "mount",
            "device",
            "options",
            "resize",
        ] {
            for change_before in [true, false] {
                let mut before = make_before();
                let mut after = make_after_good();
                let changed = if change_before {
                    &mut before
                } else {
                    &mut after
                };
                if case == "missing" {
                    changed.disk_space = None;
                } else {
                    let disk = changed.disk_space.as_mut().unwrap();
                    match case {
                        "error" => disk.error = Some("permission denied".into()),
                        "total" => disk.total_bytes = None,
                        "free" => disk.free_bytes = None,
                        "available" => disk.available_bytes = None,
                        "invalid_capacity" => disk.available_bytes = Some(11_000_000_000),
                        "empty_boot" => disk.identity.boot_id.clear(),
                        "boot" => {
                            disk.identity.boot_id = "22222222-2222-4222-8222-222222222222".into()
                        }
                        "namespace" => disk.identity.mount_namespace_inode += 1,
                        "mount" => disk.identity.mount_id += 1,
                        "device" => disk.identity.device_minor += 1,
                        "options" => disk.identity.mount_options_sha256 = "4".repeat(64),
                        "resize" => disk.total_bytes = Some(20_000_000_000),
                        _ => unreachable!(),
                    }
                }
                let report = measure_progress(
                    GoalMetric::Disk,
                    None,
                    &before,
                    &after,
                    make_outcomes(1_000_000_000.0, true, false),
                    &ProgressConfig::default(),
                    None,
                );
                assert_eq!(
                    report.classification,
                    DiscrepancyClass::Unavailable,
                    "{case}, before={change_before}"
                );
                assert_eq!(report.observed_progress, None);
                assert_eq!(report.discrepancy, None);
                assert!(report.measurement_unavailable_reason.is_some());
                assert!(report.suspected_causes.is_empty());
            }
        }
    }

    #[test]
    fn older_metric_snapshot_preserves_its_serialized_representation() {
        let mut older = serde_json::to_value(make_before()).unwrap();
        older.as_object_mut().unwrap().remove("disk_space");
        let restored: MetricSnapshot = serde_json::from_value(older.clone()).unwrap();
        assert!(restored.disk_space.is_none());
        assert_eq!(serde_json::to_value(restored).unwrap(), older);
    }

    #[test]
    fn test_memory_as_expected() {
        let report = measure_progress(
            GoalMetric::Memory,
            None,
            &make_before(),
            &make_after_good(),
            make_outcomes(1_000_000_000.0, true, false),
            &ProgressConfig::default(),
            Some("pt-test".to_string()),
        );
        assert_eq!(report.classification, DiscrepancyClass::AsExpected);
        assert!((report.observed_progress.unwrap() - 1_000_000_000.0).abs() < 1.0);
    }

    #[test]
    fn test_underperformance_with_respawn() {
        let after = MetricSnapshot {
            available_memory_bytes: Some(2_100_000_000), // Only 100MB freed
            ..make_after_good()
        };
        let report = measure_progress(
            GoalMetric::Memory,
            None,
            &make_before(),
            &after,
            make_outcomes(1_000_000_000.0, true, true),
            &ProgressConfig::default(),
            None,
        );
        assert_eq!(report.classification, DiscrepancyClass::Underperformance);
        assert!(report
            .suspected_causes
            .iter()
            .any(|c| c.cause.contains("respawn")));
    }

    #[test]
    fn test_no_effect() {
        let after = MetricSnapshot {
            available_memory_bytes: Some(2_010_000_000), // ~10MB, negligible
            ..make_after_good()
        };
        let report = measure_progress(
            GoalMetric::Memory,
            None,
            &make_before(),
            &after,
            make_outcomes(1_000_000_000.0, true, false),
            &ProgressConfig::default(),
            None,
        );
        assert_eq!(report.classification, DiscrepancyClass::NoEffect);
    }

    #[test]
    fn test_port_release() {
        let report = measure_progress(
            GoalMetric::Port,
            Some(3000),
            &make_before(),
            &make_after_good(),
            make_outcomes(1.0, true, false),
            &ProgressConfig::default(),
            None,
        );
        assert_eq!(report.classification, DiscrepancyClass::AsExpected);
        assert!((report.observed_progress.unwrap() - 1.0).abs() < 0.01);
    }

    #[test]
    fn test_port_not_released() {
        let after = MetricSnapshot {
            occupied_ports: Some(vec![3000, 8080]), // Port still occupied
            ..make_after_good()
        };
        let report = measure_progress(
            GoalMetric::Port,
            Some(3000),
            &make_before(),
            &after,
            make_outcomes(1.0, true, true),
            &ProgressConfig::default(),
            None,
        );
        assert_eq!(report.observed_progress, Some(0.0));
    }

    #[test]
    fn test_port_release_without_specific_target() {
        let report = measure_progress(
            GoalMetric::Port,
            None,
            &make_before(),
            &make_after_good(),
            make_outcomes(1.0, true, false),
            &ProgressConfig::default(),
            None,
        );
        assert_eq!(report.observed_progress, Some(1.0));
    }

    #[test]
    fn test_cpu_reduction() {
        let report = measure_progress(
            GoalMetric::Cpu,
            None,
            &make_before(),
            &make_after_good(),
            make_outcomes(0.3, true, false),
            &ProgressConfig::default(),
            None,
        );
        assert!((report.observed_progress.unwrap() - 0.3).abs() < 0.01);
        assert_eq!(report.classification, DiscrepancyClass::AsExpected);
    }

    #[test]
    fn unavailable_prediction_preserves_real_cpu_reduction_without_comparison() {
        let mut outcomes = make_outcomes(0.0, true, true);
        outcomes[0].expected_contribution = None;
        let report = measure_progress(
            GoalMetric::Cpu,
            None,
            &make_before(),
            &make_after_good(),
            outcomes,
            &ProgressConfig::default(),
            None,
        );
        assert_eq!(report.expected_progress, None);
        assert!((report.observed_progress.unwrap() - 0.3).abs() < 1e-12);
        assert_eq!(report.discrepancy, None);
        assert_eq!(report.discrepancy_fraction, None);
        assert_eq!(report.classification, DiscrepancyClass::Unavailable);
        assert!(report
            .measurement_unavailable_reason
            .as_deref()
            .unwrap()
            .contains("Expected contribution is unavailable"));
        assert!(report.suspected_causes.is_empty());
        let json = serde_json::to_value(&report).unwrap();
        assert!(json["expected_progress"].is_null());
        assert!(json["action_outcomes"][0]["expected_contribution"].is_null());
        assert!(json["observed_progress"].is_number());
        let roundtrip: GoalProgressReport = serde_json::from_value(json).unwrap();
        assert_eq!(roundtrip.expected_progress, None);
        assert_eq!(roundtrip.observed_progress, report.observed_progress);
    }

    #[test]
    fn one_unknown_prediction_prevents_a_misleading_known_subtotal() {
        let mut outcomes = make_outcomes(500_000_000.0, true, false);
        let mut missing = outcomes[0].clone();
        missing.pid += 1;
        missing.expected_contribution = None;
        outcomes.push(missing);
        let report = measure_progress(
            GoalMetric::Memory,
            None,
            &make_before(),
            &make_after_good(),
            outcomes,
            &ProgressConfig::default(),
            None,
        );
        assert_eq!(report.expected_progress, None);
        assert_eq!(report.observed_progress, Some(1_000_000_000.0));
        assert_eq!(report.classification, DiscrepancyClass::Unavailable);
        assert_eq!(
            report.action_outcomes[0].expected_contribution,
            Some(500_000_000.0)
        );
        assert_eq!(report.discrepancy, None);
    }

    #[test]
    fn known_zero_prediction_is_not_an_unknown_prediction() {
        let after = MetricSnapshot {
            timestamp: 1010.0,
            ..make_before()
        };
        let mut outcomes = make_outcomes(0.0, true, false);
        let known = measure_progress(
            GoalMetric::Cpu,
            None,
            &make_before(),
            &after,
            outcomes.clone(),
            &ProgressConfig::default(),
            None,
        );
        assert_eq!(known.expected_progress, Some(0.0));
        assert_eq!(known.discrepancy, Some(0.0));
        assert_eq!(known.classification, DiscrepancyClass::NoEffect);
        outcomes[0].expected_contribution = None;
        let unknown = measure_progress(
            GoalMetric::Cpu,
            None,
            &make_before(),
            &after,
            outcomes,
            &ProgressConfig::default(),
            None,
        );
        assert_eq!(unknown.expected_progress, None);
        assert_eq!(unknown.observed_progress, Some(0.0));
        assert_eq!(unknown.discrepancy, None);
        assert_eq!(unknown.classification, DiscrepancyClass::Unavailable);
    }

    #[test]
    fn missing_prediction_and_measurement_reasons_are_both_retained() {
        let before = MetricSnapshot {
            total_cpu_frac: None,
            ..make_before()
        };
        let mut outcomes = make_outcomes(0.0, true, false);
        outcomes[0].expected_contribution = None;
        let report = measure_progress(
            GoalMetric::Cpu,
            None,
            &before,
            &make_after_good(),
            outcomes,
            &ProgressConfig::default(),
            None,
        );
        assert_eq!(report.expected_progress, None);
        assert_eq!(report.observed_progress, None);
        let reason = report.measurement_unavailable_reason.as_deref().unwrap();
        assert!(reason.contains("unavailable before application"));
        assert!(reason.contains("Expected contribution is unavailable"));
        let missing: ActionOutcome = serde_json::from_value(serde_json::json!({
            "pid": 1234, "label": "no prediction", "success": true, "respawn_detected": false,
        }))
        .unwrap();
        assert_eq!(missing.expected_contribution, None);
    }

    #[test]
    fn test_fd_reduction() {
        let report = measure_progress(
            GoalMetric::FileDescriptors,
            None,
            &make_before(),
            &make_after_good(),
            make_outcomes(500.0, true, false),
            &ProgressConfig::default(),
            None,
        );
        assert!((report.observed_progress.unwrap() - 500.0).abs() < 1.0);
        assert_eq!(report.classification, DiscrepancyClass::AsExpected);
    }

    #[test]
    fn test_overperformance() {
        let after = MetricSnapshot {
            available_memory_bytes: Some(4_000_000_000), // 2GB freed
            ..make_after_good()
        };
        let report = measure_progress(
            GoalMetric::Memory,
            None,
            &make_before(),
            &after,
            make_outcomes(1_000_000_000.0, true, false),
            &ProgressConfig::default(),
            None,
        );
        assert_eq!(report.classification, DiscrepancyClass::Overperformance);
        assert!(report.suspected_causes.is_empty());
    }

    #[test]
    fn test_failed_actions_diagnosed() {
        let after = MetricSnapshot {
            available_memory_bytes: Some(2_000_000_000), // No change
            ..make_after_good()
        };
        let report = measure_progress(
            GoalMetric::Memory,
            None,
            &make_before(),
            &after,
            make_outcomes(1_000_000_000.0, false, false),
            &ProgressConfig::default(),
            None,
        );
        assert!(report
            .suspected_causes
            .iter()
            .any(|c| c.cause.contains("failed")));
    }

    #[test]
    fn missing_metric_readings_are_unknown_in_both_directions() {
        for metric in [
            GoalMetric::Memory,
            GoalMetric::Cpu,
            GoalMetric::Port,
            GoalMetric::FileDescriptors,
            GoalMetric::ProcessCount,
            GoalMetric::Disk,
        ] {
            for missing_before in [true, false] {
                let mut before = make_before();
                let mut after = make_after_good();
                let missing = if missing_before {
                    &mut before
                } else {
                    &mut after
                };
                match metric {
                    GoalMetric::Memory => missing.available_memory_bytes = None,
                    GoalMetric::Cpu => missing.total_cpu_frac = None,
                    GoalMetric::Port => missing.occupied_ports = None,
                    GoalMetric::FileDescriptors => missing.total_fds = None,
                    GoalMetric::ProcessCount => missing.process_count = None,
                    GoalMetric::Disk => missing.disk_space = None,
                }
                let report = measure_progress(
                    metric,
                    Some(3000),
                    &before,
                    &after,
                    make_outcomes(5.0, true, true),
                    &ProgressConfig::default(),
                    None,
                );
                assert_eq!(report.classification, DiscrepancyClass::Unavailable);
                assert_eq!(report.expected_progress, Some(5.0));
                assert_eq!(report.observed_progress, None);
                assert_eq!(report.discrepancy, None);
                assert_eq!(report.discrepancy_fraction, None);
                assert!(report.measurement_unavailable_reason.is_some());
                assert!(
                    report.suspected_causes.is_empty(),
                    "missing readings cannot establish failed relief or its causes"
                );
                let json = serde_json::to_value(&report).unwrap();
                assert!(json["observed_progress"].is_null());
                assert!(json["discrepancy"].is_null());
                assert_eq!(json["classification"], "Unavailable");
            }
        }
    }

    #[test]
    fn observed_zero_is_distinct_from_missing_and_other_metrics_do_not_gate_it() {
        let zero = MetricSnapshot {
            available_memory_bytes: Some(0),
            total_cpu_frac: Some(0.0),
            occupied_ports: Some(Vec::new()),
            total_fds: Some(0),
            process_count: Some(0),
            disk_space: Some(disk_observation(0)),
            timestamp: 1.0,
        };
        let after = MetricSnapshot {
            timestamp: 2.0,
            ..zero.clone()
        };
        for metric in [
            GoalMetric::Memory,
            GoalMetric::Cpu,
            GoalMetric::Port,
            GoalMetric::FileDescriptors,
            GoalMetric::ProcessCount,
            GoalMetric::Disk,
        ] {
            let report = measure_progress(
                metric,
                None,
                &zero,
                &after,
                Vec::new(),
                &ProgressConfig::default(),
                None,
            );
            assert_eq!(report.observed_progress, Some(0.0));
            assert_eq!(report.discrepancy, Some(0.0));
            assert_eq!(report.classification, DiscrepancyClass::NoEffect);
            assert!(report.measurement_unavailable_reason.is_none());
        }
        let before = MetricSnapshot {
            available_memory_bytes: None,
            total_cpu_frac: Some(0.8),
            occupied_ports: None,
            total_fds: None,
            process_count: None,
            disk_space: None,
            timestamp: 1.0,
        };
        let after = MetricSnapshot {
            total_cpu_frac: Some(0.5),
            timestamp: 2.0,
            ..before.clone()
        };
        let report = measure_progress(
            GoalMetric::Cpu,
            None,
            &before,
            &after,
            make_outcomes(0.3, true, false),
            &ProgressConfig::default(),
            None,
        );
        assert_eq!(report.classification, DiscrepancyClass::AsExpected);
        assert!((report.observed_progress.unwrap() - 0.3).abs() < 1e-12);
        assert!(report.suspected_causes.is_empty());
    }

    #[test]
    fn invalid_cpu_observations_are_unavailable_not_clamped() {
        for invalid in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -0.1, 1.1] {
            for invalid_before in [true, false] {
                let mut before = make_before();
                let mut after = make_after_good();
                if invalid_before {
                    before.total_cpu_frac = Some(invalid);
                } else {
                    after.total_cpu_frac = Some(invalid);
                }
                let report = measure_progress(
                    GoalMetric::Cpu,
                    None,
                    &before,
                    &after,
                    make_outcomes(0.3, true, false),
                    &ProgressConfig::default(),
                    None,
                );
                assert_eq!(report.observed_progress, None);
                assert_eq!(report.classification, DiscrepancyClass::Unavailable);
                assert!(report.measurement_unavailable_reason.is_some());
                assert!(report.suspected_causes.is_empty());
            }
        }
    }

    #[test]
    fn unordered_or_nonfinite_observation_times_cannot_prove_progress() {
        for (start, end) in [
            (1000.0, 1000.0),
            (1010.0, 1000.0),
            (f64::NAN, 1010.0),
            (1000.0, f64::INFINITY),
        ] {
            let before = MetricSnapshot {
                timestamp: start,
                ..make_before()
            };
            let after = MetricSnapshot {
                timestamp: end,
                ..make_after_good()
            };
            let report = measure_progress(
                GoalMetric::Memory,
                None,
                &before,
                &after,
                make_outcomes(1_000_000_000.0, true, false),
                &ProgressConfig::default(),
                None,
            );
            assert_eq!(report.observed_progress, None);
            assert_eq!(report.classification, DiscrepancyClass::Unavailable);
            assert!(report.suspected_causes.is_empty());
        }
    }

    #[test]
    fn invalid_predictions_or_thresholds_preserve_observed_data_without_comparison() {
        for expected in [f64::NAN, f64::INFINITY, -1.0] {
            let report = measure_progress(
                GoalMetric::Memory,
                None,
                &make_before(),
                &make_after_good(),
                make_outcomes(expected, true, true),
                &ProgressConfig::default(),
                None,
            );
            assert_eq!(report.observed_progress, Some(1_000_000_000.0));
            assert_eq!(report.expected_progress, None);
            assert_eq!(report.discrepancy, None);
            assert_eq!(report.discrepancy_fraction, None);
            assert_eq!(report.classification, DiscrepancyClass::Unavailable);
            assert!(report.suspected_causes.is_empty());
        }
        let mut outcomes = make_outcomes(f64::MAX, true, true);
        outcomes.extend(make_outcomes(f64::MAX, true, true));
        let report = measure_progress(
            GoalMetric::Memory,
            None,
            &make_before(),
            &make_after_good(),
            outcomes,
            &ProgressConfig::default(),
            None,
        );
        assert_eq!(report.observed_progress, Some(1_000_000_000.0));
        assert_eq!(report.expected_progress, None);
        assert_eq!(report.discrepancy, None);
        assert_eq!(report.classification, DiscrepancyClass::Unavailable);

        for config in [
            ProgressConfig {
                tolerance: f64::NAN,
                ..ProgressConfig::default()
            },
            ProgressConfig {
                tolerance: -0.1,
                ..ProgressConfig::default()
            },
            ProgressConfig {
                no_effect_threshold: f64::INFINITY,
                ..ProgressConfig::default()
            },
            ProgressConfig {
                no_effect_threshold: 2.0,
                ..ProgressConfig::default()
            },
        ] {
            let report = measure_progress(
                GoalMetric::Memory,
                None,
                &make_before(),
                &make_after_good(),
                make_outcomes(1_000_000_000.0, true, false),
                &config,
                None,
            );
            assert_eq!(report.observed_progress, Some(1_000_000_000.0));
            assert_eq!(report.discrepancy_fraction, None);
            assert_eq!(report.classification, DiscrepancyClass::Unavailable);
            assert!(report.suspected_causes.is_empty());
        }
    }

    #[test]
    fn unsuccessful_forecasts_do_not_inflate_or_null_successful_recovery() {
        for failed_prediction in [None, Some(1_000_000_000.0), Some(f64::NAN), Some(-1.0)] {
            let mut outcomes = make_outcomes(100.0, true, true);
            let mut failed = make_outcomes(0.0, false, false).remove(0);
            failed.pid = 5678;
            failed.expected_contribution = failed_prediction;
            outcomes.push(failed);
            assert_eq!(compute_expected_total(&outcomes), Ok(100.0));
            let after = MetricSnapshot {
                available_memory_bytes: make_before().available_memory_bytes,
                ..make_after_good()
            };
            let report = measure_progress(
                GoalMetric::Memory,
                None,
                &make_before(),
                &after,
                outcomes,
                &ProgressConfig::default(),
                None,
            );
            assert_eq!(report.expected_progress, Some(100.0));
            assert_eq!(report.action_outcomes.len(), 2);
            assert!(!report.action_outcomes[1].success);
            assert!(report
                .suspected_causes
                .iter()
                .any(|cause| cause.cause.contains("failed")));
            assert!(report
                .suspected_causes
                .iter()
                .any(|cause| cause.cause.contains("respawn")));
        }
        let mut unknown_success = make_outcomes(0.0, true, false);
        unknown_success[0].expected_contribution = None;
        assert!(compute_expected_total(&unknown_success).is_err());
    }

    #[test]
    fn no_successful_actions_have_zero_expected_recovery_even_with_missing_forecasts() {
        let mut outcomes = make_outcomes(1000.0, false, false);
        outcomes[0].expected_contribution = None;
        assert_eq!(compute_expected_total(&outcomes), Ok(0.0));
        assert_eq!(compute_expected_total(&[]), Ok(0.0));
    }

    #[test]
    fn a_resource_regression_with_zero_prediction_is_not_overperformance() {
        let before = make_before();
        let after = MetricSnapshot {
            total_cpu_frac: Some(0.9),
            ..make_after_good()
        };
        let report = measure_progress(
            GoalMetric::Cpu,
            None,
            &before,
            &after,
            Vec::new(),
            &ProgressConfig::default(),
            None,
        );
        assert!(report.observed_progress.unwrap() < 0.0);
        assert_eq!(report.discrepancy_fraction, Some(-1.0));
        assert_eq!(report.classification, DiscrepancyClass::Underperformance);
        assert!(report.suspected_causes.is_empty());
    }

    #[test]
    fn process_count_progress_measures_departures_and_concurrent_growth() {
        for (count, delta, classification) in [
            (99, 1.0, DiscrepancyClass::AsExpected),
            (100, 0.0, DiscrepancyClass::NoEffect),
            (102, -2.0, DiscrepancyClass::Underperformance),
        ] {
            let before = make_before();
            let after = MetricSnapshot {
                process_count: Some(count),
                ..make_after_good()
            };
            let report = measure_progress(
                GoalMetric::ProcessCount,
                None,
                &before,
                &after,
                make_outcomes(1.0, true, false),
                &ProgressConfig::default(),
                None,
            );
            assert_eq!(report.observed_progress, Some(delta));
            assert_eq!(report.expected_progress, Some(1.0));
            assert_eq!(report.discrepancy, Some(delta - 1.0));
            assert_eq!(report.classification, classification);
        }
        // Old saved snapshots have no process observation. Loading them cannot
        // invent an empty process table and a successful reduction.
        let mut old = serde_json::to_value(make_before()).unwrap();
        old.as_object_mut().unwrap().remove("process_count");
        let old: MetricSnapshot = serde_json::from_value(old).unwrap();
        assert!(old.process_count.is_none());
    }

    #[test]
    fn integer_deltas_preserve_small_changes_in_large_counters() {
        let before = MetricSnapshot {
            available_memory_bytes: Some(u64::MAX - 1),
            total_fds: Some(u64::MAX),
            process_count: Some(u64::MAX),
            ..make_before()
        };
        let after = MetricSnapshot {
            available_memory_bytes: Some(u64::MAX),
            total_fds: Some(u64::MAX - 1),
            process_count: Some(u64::MAX - 1),
            ..make_after_good()
        };
        for metric in [
            GoalMetric::Memory,
            GoalMetric::FileDescriptors,
            GoalMetric::ProcessCount,
        ] {
            let report = measure_progress(
                metric,
                None,
                &before,
                &after,
                make_outcomes(1.0, true, false),
                &ProgressConfig::default(),
                None,
            );
            assert_eq!(report.observed_progress, Some(1.0));
            assert_eq!(report.discrepancy, Some(0.0));
            assert_eq!(report.classification, DiscrepancyClass::AsExpected);
        }
    }
}
