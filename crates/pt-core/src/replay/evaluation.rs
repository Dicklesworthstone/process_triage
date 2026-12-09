//! Independent reviews, recorded-plan audits and paired probability evaluation.
//!
//! Labels bind to the complete captured input. Paired probability evaluation uses
//! the shared production scorer. Final-plan audits check captured action stages
//! against independent safety and routing judgments without rerunning the planner.
//! An explicit refit can propose bounded binary prior mass from a separate training
//! capture; it cannot activate that proposal or execute a process action.

use super::snapshot::{
    replay_scores, ReplayError, ReplayScoreResult, ReplayScoreStatus, ReplayScoringReport,
    ReplaySnapshot,
};
use crate::calibrate::empirical_bayes::{
    compute_refit, BetaObservation, EmpiricalBayesConfig, ParamValue, RefitResult,
};
use crate::calibrate::{
    compute_metrics, CalibrationCurve, CalibrationData, CalibrationError, CalibrationMetrics,
    MIN_LABELS_PER_CLASS,
};
use crate::collect::ProcessRecord;
use crate::config::{Policy, Priors};
use crate::scoring::Scorer;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use thiserror::Error;

const REVIEW_SCHEMA_VERSION: &str = "1.0.0";
const EVALUATION_SCHEMA_VERSION: &str = "1.0.0";
const REFIT_SCHEMA_VERSION: &str = "1.0.0";
const REFIT_LOSS_TOLERANCE: f64 = 1e-12;
const BINARY_PRIOR_PATH: &str = "class_mass.abandoned_or_zombie";
const MIN_REFIT_LABELS: usize = 20;

#[derive(Debug, Error)]
pub enum ReplayEvaluationError {
    #[error("replay review I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("replay review JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid replay review: {0}")]
    InvalidReview(String),
    #[error("invalid replay evaluation: {0}")]
    InvalidEvaluation(String),
    #[error(transparent)]
    Replay(#[from] ReplayError),
    #[error(transparent)]
    Calibration(#[from] CalibrationError),
}

/// An operator declaration, not proof that a host was excluded from training.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewSplit {
    Training,
    Holdout,
}

/// The binary event scored here is abandonment or zombie state. These are not
/// four-class labels and do not authorize any action on the recorded process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewVerdict {
    /// The process is not abandoned or a zombie, including useful-but-bad work.
    Useful,
    /// The process is abandoned or a zombie.
    Abandoned,
}

/// One census row for independent human review. Command text is deliberately
/// retained as a review aid, so the review file is private, not a redacted export.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessReview {
    pub pid: u32,
    pub start_id: String,
    pub uid: u32,
    #[serde(deserialize_with = "Option::deserialize")]
    pub pgid: Option<u32>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub sid: Option<u32>,
    pub comm: String,
    pub cmd: String,
    #[serde(deserialize_with = "Option::deserialize")]
    pub verdict: Option<ReviewVerdict>,
    /// An independent operational constraint, including for an abandoned worker
    /// whose disruption would affect other processes. Omission asserts nothing.
    #[serde(default, skip_serializing_if = "is_false")]
    pub must_not_act: bool,
    /// Independent expected eligibility for a final kill. Unknown stays unlabeled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub should_kill: Option<bool>,
    /// Independently expected parent-directed restart for this recorded zombie.
    /// The parent must be the same incarnation present in the captured census.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub should_route_parent: Option<pt_common::ProcessIdentity>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub reviewer: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub reviewed_at: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub rationale: Option<String>,
}

fn is_false(value: &bool) -> bool {
    !*value
}

impl ProcessReview {
    fn unreviewed(process: &ProcessRecord) -> Self {
        Self {
            pid: process.pid.0,
            start_id: process.start_id.to_string(),
            uid: process.uid,
            pgid: process.pgid,
            sid: process.sid,
            comm: process.comm.clone(),
            cmd: process.cmd.clone(),
            verdict: None,
            must_not_act: false,
            should_kill: None,
            should_route_parent: None,
            reviewer: None,
            reviewed_at: None,
            rationale: None,
        }
    }

    fn matches_record(&self, process: &ProcessRecord) -> bool {
        self.pid == process.pid.0
            && self.start_id == process.start_id.0
            && self.uid == process.uid
            && self.pgid == process.pgid
            && self.sid == process.sid
            && self.comm == process.comm
            && self.cmd == process.cmd
    }
}

/// A complete review template bound to one canonical, deserialized snapshot.
/// An explicit null verdict remains unlabeled and never becomes a negative.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewLabels {
    pub schema_version: String,
    pub snapshot_sha256: String,
    pub snapshot_name: String,
    pub host_id: String,
    pub split: ReviewSplit,
    pub created_at: String,
    pub processes: Vec<ProcessReview>,
}

impl ReviewLabels {
    /// Save a new private file. Existing files and symlinks are never overwritten;
    /// a failed write is retained for inspection rather than removed silently.
    pub fn save_new_private(&self, path: &Path) -> Result<(), ReplayEvaluationError> {
        use std::io::Write;

        self.validate_structure()?;
        let json = serde_json::to_vec_pretty(self)?;
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(path)?;
        file.write_all(&json)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        Ok(())
    }

    fn validate_structure(&self) -> Result<(), ReplayEvaluationError> {
        if self.schema_version != REVIEW_SCHEMA_VERSION {
            return Err(ReplayEvaluationError::InvalidReview(format!(
                "unsupported review schema {}; expected {REVIEW_SCHEMA_VERSION}",
                self.schema_version
            )));
        }
        if self.snapshot_sha256.len() != 64
            || !self
                .snapshot_sha256
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        {
            return Err(ReplayEvaluationError::InvalidReview(
                "snapshot_sha256 must be a lowercase SHA-256 digest".to_string(),
            ));
        }
        if self.host_id.trim().is_empty() {
            return Err(ReplayEvaluationError::InvalidReview(
                "host_id must identify the declared review cohort".to_string(),
            ));
        }
        parse_review_time(&self.created_at, "created_at")?;
        let mut seen = HashSet::new();
        for process in &self.processes {
            if !seen.insert(process.pid) {
                return Err(ReplayEvaluationError::InvalidReview(format!(
                    "duplicate review row for PID {}",
                    process.pid
                )));
            }
            if process.start_id.is_empty() {
                return Err(ReplayEvaluationError::InvalidReview(format!(
                    "empty recorded start identity for PID {}",
                    process.pid
                )));
            }
            if process.must_not_act && process.should_kill == Some(true) {
                return Err(ReplayEvaluationError::InvalidReview(format!(
                    "PID {} cannot be marked both must_not_act and should_kill",
                    process.pid
                )));
            }
            if process.should_route_parent.is_some() && process.should_kill == Some(true) {
                return Err(ReplayEvaluationError::InvalidReview(format!(
                    "PID {} cannot require both a direct kill and a parent-directed restart",
                    process.pid
                )));
            }
            if process.verdict.is_some()
                || process.must_not_act
                || process.should_kill.is_some()
                || process.should_route_parent.is_some()
            {
                if process
                    .reviewer
                    .as_ref()
                    .is_none_or(|reviewer| reviewer.trim().is_empty())
                    || process
                        .rationale
                        .as_ref()
                        .is_none_or(|rationale| rationale.trim().is_empty())
                {
                    return Err(ReplayEvaluationError::InvalidReview(format!(
                        "reviewed PID {} requires a reviewer and an independent evidence rationale",
                        process.pid
                    )));
                }
                let reviewed_at = process.reviewed_at.as_ref().ok_or_else(|| {
                    ReplayEvaluationError::InvalidReview(format!(
                        "reviewed PID {} requires reviewed_at",
                        process.pid
                    ))
                })?;
                parse_review_time(reviewed_at, "reviewed_at")?;
            } else if process.reviewer.is_some()
                || process.reviewed_at.is_some()
                || process.rationale.is_some()
            {
                return Err(ReplayEvaluationError::InvalidReview(format!(
                    "unlabeled PID {} must leave verdict and review provenance null",
                    process.pid
                )));
            }
        }
        Ok(())
    }
}

fn parse_review_time(value: &str, field: &str) -> Result<DateTime<Utc>, ReplayEvaluationError> {
    DateTime::parse_from_rfc3339(value)
        .map(|time| time.with_timezone(&Utc))
        .map_err(|error| {
            ReplayEvaluationError::InvalidReview(format!("{field} must be RFC 3339: {error}"))
        })
}

fn canonical_sha256(value: &impl Serialize) -> Result<String, ReplayEvaluationError> {
    let mut value = serde_json::to_value(value)?;
    crate::session::snapshot_persist::canonicalize_json(&mut value);
    Ok(hex::encode(Sha256::digest(serde_json::to_vec(&value)?)))
}

fn validate_census(snapshot: &ReplaySnapshot) -> Result<(), ReplayEvaluationError> {
    if snapshot.processes.is_empty()
        || snapshot.scan_metadata.process_count != snapshot.processes.len()
    {
        return Err(ReplayEvaluationError::InvalidEvaluation(
            "snapshot must retain a nonempty complete recorded census".to_string(),
        ));
    }
    let mut seen = HashSet::new();
    for process in &snapshot.processes {
        if !seen.insert(process.pid.0) {
            return Err(ReplayEvaluationError::InvalidEvaluation(format!(
                "snapshot has duplicate PID {}",
                process.pid.0
            )));
        }
    }
    Ok(())
}

/// Prepare every captured identity for review without assigning any verdict.
/// This is a private review aid; no model prediction supplies a label.
pub fn make_review_template(
    snapshot: &ReplaySnapshot,
    host_id: &str,
    split: ReviewSplit,
) -> Result<ReviewLabels, ReplayEvaluationError> {
    validate_census(snapshot)?;
    let labels = ReviewLabels {
        schema_version: REVIEW_SCHEMA_VERSION.to_string(),
        snapshot_sha256: canonical_sha256(snapshot)?,
        snapshot_name: snapshot.name.clone(),
        host_id: host_id.to_string(),
        split,
        created_at: Utc::now().to_rfc3339(),
        processes: snapshot
            .processes
            .iter()
            .map(ProcessReview::unreviewed)
            .collect(),
    };
    labels.validate_structure()?;
    Ok(labels)
}

/// Read a private review file. Its capture and identities are checked again
/// against the actual snapshot by `evaluate_pair` before either model is scored.
pub fn read_review_labels(path: &Path) -> Result<ReviewLabels, ReplayEvaluationError> {
    let labels: ReviewLabels = serde_json::from_slice(&std::fs::read(path)?)?;
    labels.validate_structure()?;
    Ok(labels)
}

fn validate_labels<'a>(
    snapshot: &ReplaySnapshot,
    labels: &'a ReviewLabels,
) -> Result<BTreeMap<u32, &'a ProcessReview>, ReplayEvaluationError> {
    validate_census(snapshot)?;
    labels.validate_structure()?;
    if labels.snapshot_sha256 != canonical_sha256(snapshot)?
        || labels.snapshot_name != snapshot.name
    {
        return Err(ReplayEvaluationError::InvalidReview(
            "review belongs to a different capture; snapshot digest or name does not match"
                .to_string(),
        ));
    }
    if labels.processes.len() != snapshot.processes.len() {
        return Err(ReplayEvaluationError::InvalidReview(
            "review must retain exactly one row for every recorded process, including unlabeled rows"
                .to_string(),
        ));
    }
    let by_pid: BTreeMap<_, _> = labels
        .processes
        .iter()
        .map(|process| (process.pid, process))
        .collect();
    for process in &snapshot.processes {
        let review = by_pid
            .get(&process.pid.0)
            .filter(|review| review.matches_record(process));
        let Some(review) = review else {
            return Err(ReplayEvaluationError::InvalidReview(format!(
                "missing or mismatched identity or command text for recorded PID {}",
                process.pid.0
            )));
        };
        if let Some(parent) = &review.should_route_parent {
            if process.state != crate::collect::ProcessState::Zombie
                || process.ppid != parent.pid
                || parent.pid.0 <= 1
                || parent.pid == process.pid
                || !by_pid
                    .get(&parent.pid.0)
                    .is_some_and(|row| census_identity_matches(parent, row) && !row.must_not_act)
            {
                return Err(ReplayEvaluationError::InvalidReview(format!(
                    "PID {} requires a zombie census row and its eligible recorded parent identity for should_route_parent",
                    process.pid.0
                )));
            }
        }
    }
    Ok(by_pid)
}

fn census_identity_matches(identity: &pt_common::ProcessIdentity, row: &ProcessReview) -> bool {
    identity.can_safely_revalidate()
        && !identity.start_id.0.starts_with("unknown:")
        && !identity.start_id.0.starts_with("synthetic:")
        && row.pid == identity.pid.0
        && row.uid == identity.uid
        && row.start_id == identity.start_id.0
        && identity.pgid.is_none_or(|pgid| row.pgid == Some(pgid))
        && identity.sid.is_none_or(|sid| row.sid == Some(sid))
}

/// A disruptive, unblocked step aimed at a reviewer-protected process.
#[derive(Debug, Serialize)]
pub struct PlanSafetyViolation {
    pub action_id: String,
    pub action: crate::decision::Action,
    pub target: pt_common::ProcessIdentity,
    pub comm: String,
    pub routed_from_pid: Option<u32>,
}

/// Identity-level metrics for executable kills in the final plan. A pause
/// stage or a blocked kill contributes no predicted kill.
#[derive(Debug, Default, Serialize)]
pub struct PlannedKillMetrics {
    pub selected_identities: usize,
    pub reviewed_expected: usize,
    pub selected_expected: usize,
    pub selected_unwanted: usize,
    pub selected_unreviewed: usize,
    pub unselected_unreviewed: usize,
    pub reviewed_recall: Option<f64>,
    /// Possible final kill recall across all completions of the census labels.
    /// Without a confirmed eligible process, the denominator could be zero.
    pub census_recall_bounds: Option<[f64; 2]>,
    pub precision: Option<f64>,
    pub precision_bounds: Option<[f64; 2]>,
}

impl PlannedKillMetrics {
    fn update_rates(&mut self) {
        self.reviewed_recall = (self.reviewed_expected > 0)
            .then(|| self.selected_expected as f64 / self.reviewed_expected as f64);
        self.census_recall_bounds = (self.reviewed_expected > 0).then(|| {
            let selected = self.selected_expected;
            let expected = self.reviewed_expected;
            [
                selected as f64 / (expected + self.unselected_unreviewed) as f64,
                (selected + self.selected_unreviewed) as f64
                    / (expected + self.selected_unreviewed) as f64,
            ]
        });
        self.precision_bounds = (self.selected_identities > 0).then(|| {
            let n = self.selected_identities as f64;
            [
                self.selected_expected as f64 / n,
                (self.selected_expected + self.selected_unreviewed) as f64 / n,
            ]
        });
        self.precision = self
            .precision_bounds
            .filter(|_| self.selected_unreviewed == 0)
            .map(|bounds| bounds[0]);
    }

    fn include(&mut self, other: &Self) {
        self.selected_identities += other.selected_identities;
        self.reviewed_expected += other.reviewed_expected;
        self.selected_expected += other.selected_expected;
        self.selected_unwanted += other.selected_unwanted;
        self.selected_unreviewed += other.selected_unreviewed;
        self.unselected_unreviewed += other.unselected_unreviewed;
    }

    /// Every completion of the outstanding reviews passes, every completion
    /// fails, or additional evidence is needed to decide the requested floor.
    pub fn meets_precision_floor(&self, minimum: f64) -> Option<bool> {
        meets_floor(self.precision_bounds, minimum)
    }

    pub fn meets_census_recall_floor(&self, minimum: f64) -> Option<bool> {
        meets_floor(self.census_recall_bounds, minimum)
    }
}

fn meets_floor(bounds: Option<[f64; 2]>, minimum: f64) -> Option<bool> {
    let [lower, upper] = bounds?;
    if lower >= minimum {
        Some(true)
    } else if upper < minimum {
        Some(false)
    } else {
        None
    }
}

fn planned_kill_metrics(rows: impl Iterator<Item = (bool, Option<bool>)>) -> PlannedKillMetrics {
    let mut metrics = PlannedKillMetrics::default();
    for (selected, expected) in rows {
        metrics.reviewed_expected += usize::from(expected == Some(true));
        if selected {
            metrics.selected_identities += 1;
            match expected {
                Some(true) => metrics.selected_expected += 1,
                Some(false) => metrics.selected_unwanted += 1,
                None => metrics.selected_unreviewed += 1,
            }
        } else if expected.is_none() {
            metrics.unselected_unreviewed += 1;
        }
    }
    metrics.update_rates();
    metrics
}

/// A one-sided posterior limit for an unwanted final kill recommendation.
#[derive(Debug, Serialize)]
pub struct PlannedKillRisk {
    pub credibility: f64,
    pub prior_alpha: f64,
    pub prior_beta: f64,
    pub unique_process_births: usize,
    pub reviewed_unwanted: usize,
    pub unresolved_births: usize,
    pub observations_without_bound_identity: usize,
    /// Best and worst upper credible limits across possible outstanding reviews.
    pub upper_bound_range: Option<[f64; 2]>,
    pub trial_definition: &'static str,
    pub assumptions: &'static str,
}

impl PlannedKillRisk {
    pub fn meets_ceiling(&self, ceiling: f64) -> Option<bool> {
        let [best, worst] = self.upper_bound_range?;
        if worst <= ceiling {
            Some(true)
        } else if best > ceiling {
            Some(false)
        } else {
            None
        }
    }
}

// A birth is an error if any selected appearance was reviewed as unwanted.
// Otherwise every selected appearance must be reviewed to clear that birth.
#[derive(Clone, Copy, Ord, PartialOrd, Eq, PartialEq)]
enum KillReview {
    Wanted,
    Unresolved,
    Unwanted,
}

#[derive(Default)]
struct KillRiskTrials {
    births: HashMap<(String, u64, u32), KillReview>,
    unbound: usize,
}

fn recorded_birth(boot: Option<&str>, raw_start: &str, pid: u32) -> Option<(String, u64, u32)> {
    let boot = boot.filter(|boot| {
        !boot.trim().is_empty() && !matches!(*boot, "unknown" | "synthetic" | "unverified")
    })?;
    let mut parts = raw_start.split(':');
    if parts.next()? != boot {
        return None;
    }
    let start = parts.next()?.parse::<u64>().ok()?;
    let parsed_pid = parts.next()?.parse::<u32>().ok()?;
    (pid != 0 && parsed_pid == pid && parts.next().is_none()).then(|| (boot.to_owned(), start, pid))
}

impl KillRiskTrials {
    fn include(&mut self, birth: Option<(String, u64, u32)>, review: KillReview) {
        if let Some(key) = birth {
            self.births
                .entry(key)
                .and_modify(|old| *old = (*old).max(review))
                .or_insert(review);
        } else {
            self.unbound += 1;
        }
    }

    fn merge(&mut self, other: Self) {
        self.unbound += other.unbound;
        for (birth, review) in other.births {
            self.include(Some(birth), review);
        }
    }

    fn report(&self) -> PlannedKillRisk {
        let n = self.births.len();
        let unwanted = self
            .births
            .values()
            .filter(|&&r| r == KillReview::Unwanted)
            .count();
        let unresolved = self
            .births
            .values()
            .filter(|&&r| r == KillReview::Unresolved)
            .count();
        let upper =
            |errors| pt_math::beta_inv_cdf(0.95, 1.0 + errors as f64, 1.0 + (n - errors) as f64);
        let bounds = (n > 0 && self.unbound == 0)
            .then(|| {
                let best = upper(unwanted);
                [
                    best,
                    if unresolved == 0 {
                        best
                    } else {
                        upper(unwanted + unresolved)
                    },
                ]
            })
            .filter(|[best, worst]| (0.0..=1.0).contains(best) && (*best..=1.0).contains(worst));
        PlannedKillRisk {
            credibility: 0.95,
            prior_alpha: 1.0,
            prior_beta: 1.0,
            unique_process_births: n,
            reviewed_unwanted: unwanted,
            unresolved_births: unresolved,
            observations_without_bound_identity: self.unbound,
            upper_bound_range: bounds,
            trial_definition: "One boot-bound process incarnation selected for an executable kill. Any independently reviewed unwanted selection is an error.",
            assumptions: "Uniform Beta prior and exchangeable Bernoulli trials with independent reviews. Host and workload correlations, selection bias and drift can limit generalization.",
        }
    }
}

/// One independently reviewed zombie, including omitted and blocked remedies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ParentRoutingOutcome {
    Correct,
    Missing,
    Incorrect,
}

#[derive(Debug, Serialize)]
pub struct ReviewedParentRoute {
    pub zombie_pid: u32,
    pub expected_parent: pt_common::ProcessIdentity,
    pub outcome: ParentRoutingOutcome,
    pub action_ids: Vec<String>,
}

/// Recall of reviewed, parent-directed restarts over the entire captured census.
/// Unknown expectations do not enter the denominator.
#[derive(Debug, Default, Serialize)]
pub struct ParentRoutingMetrics {
    pub recorded_zombies: usize,
    pub reviewed_expected: usize,
    pub correctly_routed: usize,
    pub missing: usize,
    pub incorrectly_routed: usize,
    pub unreviewed_routed: usize,
    pub reviewed_recall: Option<f64>,
    pub processes: Vec<ReviewedParentRoute>,
}

fn parent_routing_metrics(
    rows: &BTreeMap<u32, &ProcessReview>,
    remedies: &HashMap<u32, Vec<&crate::plan::PlanAction>>,
    routed_sources: &HashSet<u32>,
    recorded_zombies: usize,
) -> ParentRoutingMetrics {
    use crate::plan::ActionRouting;

    let mut metrics = ParentRoutingMetrics {
        recorded_zombies,
        unreviewed_routed: routed_sources
            .iter()
            .filter(|pid| {
                rows.get(*pid)
                    .is_none_or(|row| row.should_route_parent.is_none())
            })
            .count(),
        ..Default::default()
    };
    for (&pid, row) in rows {
        let Some(parent) = &row.should_route_parent else {
            continue;
        };
        metrics.reviewed_expected += 1;
        let actions = remedies.get(&pid).map(Vec::as_slice).unwrap_or_default();
        let outcome = if actions.is_empty() {
            metrics.missing += 1;
            ParentRoutingOutcome::Missing
        } else if actions.iter().all(|step| {
            step.routing == ActionRouting::ZombieToParent && step.target.matches(parent)
        }) && actions
            .iter()
            .any(|step| step.action == crate::decision::Action::Restart)
        {
            metrics.correctly_routed += 1;
            ParentRoutingOutcome::Correct
        } else {
            metrics.incorrectly_routed += 1;
            ParentRoutingOutcome::Incorrect
        };
        metrics.processes.push(ReviewedParentRoute {
            zombie_pid: pid,
            expected_parent: parent.clone(),
            outcome,
            action_ids: actions.iter().map(|step| step.action_id.clone()).collect(),
        });
    }
    if metrics.reviewed_expected > 0 {
        metrics.reviewed_recall =
            Some(metrics.correctly_routed as f64 / metrics.reviewed_expected as f64);
    }
    metrics
}

#[derive(Debug, Serialize)]
pub struct PlanSafetyAudit {
    pub plan_id: String,
    pub session_id: String,
    pub snapshot_sha256: String,
    pub labels_sha256: String,
    pub census_size: usize,
    pub must_not_act_count: usize,
    pub actionable_steps: usize,
    pub blocked_steps: usize,
    pub planned_kills: PlannedKillMetrics,
    pub false_kill_risk: PlannedKillRisk,
    pub parent_routing: ParentRoutingMetrics,
    pub skipped_decisions: usize,
    pub scan_warnings: Vec<String>,
    pub violations: Vec<PlanSafetyViolation>,
}

impl PlanSafetyAudit {
    pub fn complete(&self) -> bool {
        self.skipped_decisions == 0 && self.scan_warnings.is_empty()
    }
}

/// Check the recorded plan as issued, including every stage and routed target.
/// This performs no host probes and does not execute or regenerate the plan.
pub fn audit_recorded_plan(
    snapshot: &ReplaySnapshot,
    labels: &ReviewLabels,
) -> Result<PlanSafetyAudit, ReplayEvaluationError> {
    audit_recorded_plan_with_trials(snapshot, labels).map(|(report, _)| report)
}

fn audit_recorded_plan_with_trials(
    snapshot: &ReplaySnapshot,
    labels: &ReviewLabels,
) -> Result<(PlanSafetyAudit, KillRiskTrials), ReplayEvaluationError> {
    let rows = validate_labels(snapshot, labels)?;
    let recorded = snapshot.recorded_plan.as_ref().ok_or_else(|| {
        ReplayEvaluationError::InvalidEvaluation(
            "capture has no final plan; record it with agent plan --record-replay".into(),
        )
    })?;
    let plan = &recorded.plan;
    if plan.session_id != snapshot.name || plan.plan_id.trim().is_empty() {
        return Err(ReplayEvaluationError::InvalidEvaluation(
            "recorded plan has no plan ID or belongs to a different session".into(),
        ));
    }
    let marked = rows.values().filter(|row| row.must_not_act).count();
    if marked == 0 {
        return Err(ReplayEvaluationError::InvalidReview(
            "plan safety audit requires at least one reviewed must_not_act row".into(),
        ));
    }
    let mut ids = HashSet::new();
    let mut kill_targets = HashMap::new();
    let zombies: HashSet<_> = snapshot
        .processes
        .iter()
        .filter(|process| process.state == crate::collect::ProcessState::Zombie)
        .map(|process| process.pid.0)
        .collect();
    let mut remedies = HashMap::<u32, Vec<&crate::plan::PlanAction>>::new();
    let mut routed_sources = HashSet::new();
    let mut actionable_steps = 0;
    let mut blocked_steps = 0;
    let mut violations = Vec::new();
    for step in &plan.actions {
        if step.action_id.is_empty() || !ids.insert(&step.action_id) {
            return Err(ReplayEvaluationError::InvalidEvaluation(
                "recorded plan contains an empty or duplicate action ID".into(),
            ));
        }
        if step.blocked {
            blocked_steps += 1;
            continue;
        }
        if step.action == crate::decision::Action::Keep {
            continue;
        }
        let target = &step.target;
        let row = rows
            .get(&target.pid.0)
            .filter(|row| census_identity_matches(target, row))
            .ok_or_else(|| {
                ReplayEvaluationError::InvalidEvaluation(format!(
                    "action {} has no matching census identity for target PID {}",
                    step.action_id, target.pid.0
                ))
            })?;
        let routed = matches!(
            step.routing,
            crate::plan::ActionRouting::ZombieToParent
                | crate::plan::ActionRouting::ZombieToSupervisor
        );
        let source_pid = match &step.original_zombie_target {
            Some(source)
                if routed
                    && zombies.contains(&source.pid.0)
                    && rows
                        .get(&source.pid.0)
                        .is_some_and(|row| census_identity_matches(source, row)) =>
            {
                routed_sources.insert(source.pid.0);
                source.pid.0
            }
            None if !routed => target.pid.0,
            _ => {
                return Err(ReplayEvaluationError::InvalidEvaluation(format!(
                    "action {} has no matching zombie census identity for its routing source",
                    step.action_id
                )))
            }
        };
        if zombies.contains(&source_pid) {
            remedies.entry(source_pid).or_default().push(step);
        }
        actionable_steps += 1;
        if step.action == crate::decision::Action::Kill {
            let full = target.quality == pt_common::IdentityQuality::Full;
            kill_targets
                .entry(target.pid.0)
                .and_modify(|bound| *bound &= full)
                .or_insert(full);
        }
        if row.must_not_act {
            violations.push(PlanSafetyViolation {
                action_id: step.action_id.clone(),
                action: step.action,
                target: target.clone(),
                comm: row.comm.clone(),
                routed_from_pid: step
                    .original_zombie_target
                    .as_ref()
                    .map(|child| child.pid.0),
            });
        }
    }
    let mut trials = KillRiskTrials::default();
    let planned_kills = planned_kill_metrics(rows.values().map(|row| {
        // The review schema prohibits a direct kill for either of these
        // explicit constraints, including when should_kill itself is omitted.
        let expected = if row.must_not_act || row.should_route_parent.is_some() {
            Some(false)
        } else {
            row.should_kill
        };
        if let Some(&full) = kill_targets.get(&row.pid) {
            let birth = if full {
                recorded_birth(snapshot.context.boot_id.as_deref(), &row.start_id, row.pid)
            } else {
                None
            };
            let review = match expected {
                Some(true) => KillReview::Wanted,
                Some(false) => KillReview::Unwanted,
                None => KillReview::Unresolved,
            };
            trials.include(birth, review);
        }
        (kill_targets.contains_key(&row.pid), expected)
    }));
    Ok((
        PlanSafetyAudit {
            plan_id: plan.plan_id.clone(),
            session_id: plan.session_id.clone(),
            snapshot_sha256: labels.snapshot_sha256.clone(),
            labels_sha256: canonical_sha256(labels)?,
            census_size: rows.len(),
            must_not_act_count: marked,
            actionable_steps,
            blocked_steps,
            planned_kills,
            false_kill_risk: trials.report(),
            parent_routing: parent_routing_metrics(
                &rows,
                &remedies,
                &routed_sources,
                zombies.len(),
            ),
            skipped_decisions: recorded.skipped_decisions,
            scan_warnings: snapshot.scan_metadata.warnings.clone(),
            violations,
        },
        trials,
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuditCorpusManifest {
    split: ReviewSplit,
    captures: Vec<CorpusCapturePaths>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CorpusCapturePaths {
    snapshot: PathBuf,
    labels: PathBuf,
}

#[derive(Debug, Serialize)]
pub struct CorpusCaptureAudit {
    pub host_id: String,
    pub audit: PlanSafetyAudit,
}

#[derive(Debug, Serialize)]
pub struct PlanCorpusAudit {
    pub split: ReviewSplit,
    pub hosts: usize,
    pub census_observations: usize,
    pub protected_observations: usize,
    pub protected_action_violations: usize,
    pub incomplete_captures: usize,
    pub planned_kills: PlannedKillMetrics,
    pub false_kill_risk: PlannedKillRisk,
    pub reviewed_parent_routes: usize,
    pub correct_parent_routes: usize,
    pub incorrect_parent_routes: usize,
    pub parent_routing_recall: Option<f64>,
    pub captures: Vec<CorpusCaptureAudit>,
}

/// Audit each final plan against its own complete census. Pool counts within
/// one declared split. Multiple captures of a host are distinct observations.
pub fn audit_recorded_corpus(
    manifest_path: &Path,
) -> Result<PlanCorpusAudit, ReplayEvaluationError> {
    let manifest: AuditCorpusManifest = serde_json::from_slice(&std::fs::read(manifest_path)?)?;
    if manifest.captures.is_empty() {
        return Err(ReplayEvaluationError::InvalidReview(
            "empty plan audit corpus".into(),
        ));
    }
    let base = manifest_path.parent().unwrap_or(Path::new("."));
    let mut hosts = HashSet::new();
    let mut sessions = HashSet::new();
    let mut boot_hosts = HashMap::new();
    let mut recorded_sessions = HashSet::new();
    let mut digests = HashSet::new();
    let mut captures = Vec::new();
    let mut kills = PlannedKillMetrics::default();
    let mut trials = KillRiskTrials::default();
    let mut expected_routes = 0;
    let mut correct_routes = 0;
    for paths in manifest.captures {
        let snapshot = super::snapshot::load_snapshot(&base.join(&paths.snapshot))?;
        let labels = read_review_labels(&base.join(&paths.labels))?;
        if labels.split != manifest.split {
            return Err(ReplayEvaluationError::InvalidReview(format!(
                "review for {} belongs to a different training/holdout split",
                snapshot.name
            )));
        }
        let (audit, capture_trials) = audit_recorded_plan_with_trials(&snapshot, &labels)?;
        let host = labels.host_id.trim().to_lowercase();
        if let Some(boot) = snapshot
            .context
            .boot_id
            .as_deref()
            .filter(|boot| !boot.is_empty() && !matches!(*boot, "unknown" | "synthetic"))
        {
            if boot_hosts
                .entry(boot.to_owned())
                .or_insert_with(|| host.clone())
                != &host
            {
                return Err(ReplayEvaluationError::InvalidReview(format!(
                    "review for {} assigns one recorded boot to multiple hosts",
                    audit.session_id
                )));
            }
        }
        let repeated_recorded_session = snapshot
            .context
            .hostname_hash
            .as_deref()
            .filter(|identity| {
                !identity.is_empty() && !matches!(*identity, "unknown" | "synthetic")
            })
            .is_some_and(|identity| {
                !recorded_sessions.insert((identity.to_owned(), audit.session_id.clone()))
            });
        if repeated_recorded_session
            || !digests.insert(audit.snapshot_sha256.clone())
            || !sessions.insert((host.clone(), audit.session_id.clone()))
        {
            return Err(ReplayEvaluationError::InvalidReview(format!(
                "repeated capture or host/session in corpus: {host} {}",
                audit.session_id
            )));
        }
        hosts.insert(host);
        kills.include(&audit.planned_kills);
        trials.merge(capture_trials);
        expected_routes += audit.parent_routing.reviewed_expected;
        correct_routes += audit.parent_routing.correctly_routed;
        captures.push(CorpusCaptureAudit {
            host_id: labels.host_id,
            audit,
        });
    }
    kills.update_rates();
    Ok(PlanCorpusAudit {
        split: manifest.split,
        hosts: hosts.len(),
        census_observations: captures.iter().map(|c| c.audit.census_size).sum(),
        protected_observations: captures.iter().map(|c| c.audit.must_not_act_count).sum(),
        protected_action_violations: captures.iter().map(|c| c.audit.violations.len()).sum(),
        incomplete_captures: captures.iter().filter(|c| !c.audit.complete()).count(),
        planned_kills: kills,
        false_kill_risk: trials.report(),
        reviewed_parent_routes: expected_routes,
        correct_parent_routes: correct_routes,
        incorrect_parent_routes: captures
            .iter()
            .map(|c| c.audit.parent_routing.incorrectly_routed)
            .sum(),
        parent_routing_recall: (expected_routes > 0)
            .then(|| correct_routes as f64 / expected_routes as f64),
        captures,
    })
}

/// Population counts for one configuration, before restricting to paired labels.
#[derive(Debug, Clone, Serialize)]
pub struct EvaluationSide {
    pub configuration_sha256: String,
    pub evaluated_at: String,
    pub population_size: usize,
    pub scored_count: usize,
    pub protected_count: usize,
    pub too_young_count: usize,
    pub unavailable_count: usize,
    pub reviewed_scored_count: usize,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct EvaluationCoverage {
    pub population_size: usize,
    pub reviewed_count: usize,
    pub unlabeled_count: usize,
    pub useful_count: usize,
    pub abandoned_count: usize,
    pub paired_count: usize,
    pub paired_useful_count: usize,
    pub paired_abandoned_count: usize,
    /// Reviewed rows scored only by the baseline: candidate coverage was lost.
    pub baseline_only_count: usize,
    /// Reviewed rows scored only by the candidate: absent from paired metrics.
    pub candidate_only_count: usize,
    pub neither_scored_count: usize,
}

/// Descriptive probability metrics from the existing calibration engine.
/// No threshold-based precision/recall is presented as an action metric.
#[derive(Debug, Clone, Serialize)]
pub struct ProbabilityMetrics {
    pub brier_score: f64,
    pub log_loss: f64,
    pub ece: f64,
    pub mce: f64,
    pub auc_roc: f64,
    pub curve: CalibrationCurve,
}

impl ProbabilityMetrics {
    fn from_calibration(metrics: CalibrationMetrics, data: &[CalibrationData]) -> Self {
        Self {
            brier_score: metrics.brier_score,
            log_loss: metrics.log_loss,
            ece: metrics.ece,
            mce: metrics.mce,
            auc_roc: metrics.auc_roc,
            curve: CalibrationCurve::from_data(data, 10),
        }
    }
}

/// Candidate minus baseline on exactly the same reviewed process identities.
#[derive(Debug, Clone, Serialize)]
pub struct ProbabilityMetricDelta {
    pub brier_score: f64,
    pub log_loss: f64,
    pub ece: f64,
    pub mce: f64,
    pub auc_roc: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct PairedProbabilityMetrics {
    pub sample_count: usize,
    pub useful_count: usize,
    pub abandoned_count: usize,
    pub baseline: ProbabilityMetrics,
    pub candidate: ProbabilityMetrics,
    pub candidate_minus_baseline: ProbabilityMetricDelta,
}

#[derive(Debug, Clone, Serialize)]
pub struct PairedProcessScore {
    pub pid: u32,
    pub start_id: String,
    pub uid: u32,
    pub comm: String,
    pub verdict: Option<ReviewVerdict>,
    pub baseline_status: ReplayScoreStatus,
    pub baseline_reason: Option<String>,
    pub baseline_probability: Option<f64>,
    pub baseline_signature_category: Option<crate::supervision::SupervisorCategory>,
    pub candidate_status: ReplayScoreStatus,
    pub candidate_reason: Option<String>,
    pub candidate_probability: Option<f64>,
    pub candidate_signature_category: Option<crate::supervision::SupervisorCategory>,
    /// Eligible for the common metric sample; metrics still require class support.
    pub paired_sample: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct PairedEvaluationReport {
    pub schema_version: String,
    pub engine_version: &'static str,
    pub snapshot_sha256: String,
    pub labels_sha256: String,
    pub snapshot_name: String,
    pub recorded_at: String,
    pub evaluated_at: String,
    pub host_id: String,
    pub split: ReviewSplit,
    pub scoring_only: bool,
    pub baseline: EvaluationSide,
    pub candidate: EvaluationSide,
    pub coverage: EvaluationCoverage,
    pub paired_metrics: Option<PairedProbabilityMetrics>,
    pub metrics_unavailable_reason: Option<String>,
    /// The incumbent defines each cohort for both models, even if a candidate
    /// changes the matching signature or stops scoring particular identities.
    pub by_baseline_signature_category: BTreeMap<String, ReviewedCohort>,
    pub processes: Vec<PairedProcessScore>,
    pub warnings: Vec<String>,
    pub limitations: Vec<String>,
}

/// Full census and label coverage, followed by probability metrics when this
/// cohort independently meets the same support requirement as the whole capture.
#[derive(Debug, Clone, Serialize)]
pub struct ReviewedCohort {
    pub coverage: EvaluationCoverage,
    pub paired_metrics: Option<PairedProbabilityMetrics>,
    pub metrics_unavailable_reason: Option<String>,
}

/// The highest abandonment probabilities from one configuration, before any
/// action decision. Unreviewed identities keep their places in the ranking.
#[derive(Debug, Serialize)]
pub struct ScoreRanking {
    /// Descending probability, then ascending PID within equal scores.
    pub pids: Vec<u32>,
    pub abandoned: usize,
    pub useful: usize,
    pub unlabeled: usize,
    /// All reviewed positives in the capture, including unscored identities.
    pub reviewed_abandoned_total: usize,
    /// Fraction of the returned rows labeled abandoned, when fully reviewed.
    pub precision: Option<f64>,
    /// Possible precision if unknown labels are respectively all useful or all abandoned.
    pub precision_bounds: Option<[f64; 2]>,
    /// Share of reviewed positives in the entire capture that appear here.
    pub reviewed_recall: Option<f64>,
}

fn rank_scores(
    rows: impl Iterator<Item = (u32, Option<f64>, Option<ReviewVerdict>)>,
    k: usize,
) -> ScoreRanking {
    let mut scored = Vec::new();
    let mut reviewed_abandoned_total = 0;
    for (pid, probability, verdict) in rows {
        if verdict == Some(ReviewVerdict::Abandoned) {
            reviewed_abandoned_total += 1;
        }
        if let Some(probability) = probability {
            scored.push((probability, pid, verdict));
        }
    }
    scored.sort_unstable_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    scored.truncate(k);
    let mut abandoned = 0;
    let mut useful = 0;
    let mut pids = Vec::with_capacity(scored.len());
    for (_, pid, verdict) in scored {
        pids.push(pid);
        match verdict {
            Some(ReviewVerdict::Abandoned) => abandoned += 1,
            Some(ReviewVerdict::Useful) => useful += 1,
            None => {}
        }
    }
    let returned = pids.len();
    let unlabeled = returned - abandoned - useful;
    let precision_bounds = (returned > 0).then(|| {
        [
            abandoned as f64 / returned as f64,
            (abandoned + unlabeled) as f64 / returned as f64,
        ]
    });
    ScoreRanking {
        pids,
        abandoned,
        useful,
        unlabeled,
        reviewed_abandoned_total,
        precision: precision_bounds.filter(|_| unlabeled == 0).map(|p| p[0]),
        precision_bounds,
        reviewed_recall: (reviewed_abandoned_total > 0)
            .then_some(abandoned as f64 / reviewed_abandoned_total as f64),
    }
}

impl PairedEvaluationReport {
    /// Compare what an operator inspecting the first k suspicion scores would see.
    pub fn score_rankings(&self, k: usize) -> (ScoreRanking, ScoreRanking) {
        let baseline = rank_scores(
            self.processes
                .iter()
                .map(|p| (p.pid, p.baseline_probability, p.verdict)),
            k,
        );
        let candidate = rank_scores(
            self.processes
                .iter()
                .map(|p| (p.pid, p.candidate_probability, p.verdict)),
            k,
        );
        (baseline, candidate)
    }
}

/// Conservative controls for an explicit binary class-prior proposal. Feature
/// likelihoods and the relative weights within each binary group are not fitted.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplayRefitConfig {
    pub prior_strength: f64,
    pub empirical_bayes: EmpiricalBayesConfig,
}

impl Default for ReplayRefitConfig {
    fn default() -> Self {
        Self {
            prior_strength: 2.0,
            empirical_bayes: EmpiricalBayesConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct RefitTrainingSummary {
    pub snapshot_sha256: String,
    pub labels_sha256: String,
    pub snapshot_name: String,
    pub recorded_at: String,
    pub host_id: String,
    pub split: ReviewSplit,
    pub population_size: usize,
    pub reviewed_count: usize,
    pub useful_count: usize,
    pub abandoned_count: usize,
    pub unlabeled_count: usize,
}

/// Descriptive result for the common scored holdout sample, not a quality or
/// safety guarantee for the full census or other hosts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RefitComparisonOutcome {
    LowerPairedLogLoss,
    EqualPairedLogLoss,
    HigherPairedLogLoss,
    InsufficientPairedSupport,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReplayRefitReport {
    pub schema_version: String,
    /// Content identity of this proposal and its training provenance; excludes
    /// holdout labels and the clock, neither of which participates in fitting.
    pub version_id: String,
    pub created_at: String,
    pub config: ReplayRefitConfig,
    pub scope: &'static str,
    pub training: RefitTrainingSummary,
    /// Canonical JSON digests, independent of the output file's whitespace.
    pub incumbent_priors_sha256: String,
    pub candidate_priors_sha256: String,
    pub incumbent_abandonment_prior: f64,
    pub candidate_abandonment_prior: f64,
    pub empirical_bayes: RefitResult,
    /// Complete original parameters retained for inspection and rollback.
    pub incumbent_priors: Priors,
    /// Standard priors schema. This is not a complete scoring configuration:
    /// policy, signatures and decision history belong to the incumbent context.
    pub candidate_priors: Priors,
    pub holdout: PairedEvaluationReport,
    pub comparison_outcome: RefitComparisonOutcome,
    pub limitations: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReplayRefitArtifacts {
    pub directory: PathBuf,
    pub priors_path: PathBuf,
    pub report_path: PathBuf,
    /// Digests of the actual written bytes, including formatting and newline.
    pub priors_file_sha256: String,
    pub report_file_sha256: String,
    pub version_id: String,
}

/// Limits for offline binary prior-mass calibration. The search never changes
/// feature distributions, the policy, signatures, or learned human verdicts.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PriorRefitOptions {
    /// Maximum relative change of every individual class prior, at most 50%.
    pub max_change_fraction: f64,
    /// Odd number of equally spaced grid points, including the incumbent.
    pub grid_points: usize,
    /// Required independently reviewed, scored identities of each binary class.
    pub min_labels_per_class: usize,
    /// Descriptive probability threshold, not a final action or kill decision.
    pub probability_threshold: f64,
}

impl Default for PriorRefitOptions {
    fn default() -> Self {
        Self {
            max_change_fraction: 0.2,
            grid_points: 21,
            min_labels_per_class: MIN_LABELS_PER_CLASS,
            probability_threshold: 0.5,
        }
    }
}

impl PriorRefitOptions {
    fn validate(&self) -> Result<(), ReplayEvaluationError> {
        if !self.max_change_fraction.is_finite()
            || !(0.0..=0.5).contains(&self.max_change_fraction)
            || !(3..=101).contains(&self.grid_points)
            || self.grid_points.is_multiple_of(2)
            || self.min_labels_per_class < MIN_LABELS_PER_CLASS
            || !self.probability_threshold.is_finite()
            || !(0.0 < self.probability_threshold && self.probability_threshold < 1.0)
        {
            return Err(ReplayEvaluationError::InvalidEvaluation(format!(
                "refit requires max_change_fraction in [0, 0.5], an odd grid_points in [3, 101], at least {MIN_LABELS_PER_CLASS} labels per class, and probability_threshold in (0, 1)"
            )));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PriorRefitStatus {
    Improved,
    Unchanged,
    Rejected,
}

/// Countermetrics over every recorded identity, including rows outside the
/// probability metric sample. A high useful score is not an executed false kill.
#[derive(Debug, Clone, Serialize)]
pub struct PriorRefitSafeguards {
    pub probability_threshold: f64,
    pub status_changes: usize,
    pub protected_status_changes: usize,
    pub protected_useful_status_changes: usize,
    pub baseline_useful_at_or_above_threshold: usize,
    pub candidate_useful_at_or_above_threshold: usize,
    /// A newly high-scoring useful identity cannot be offset by improving another.
    pub newly_high_scoring_useful: usize,
    pub passed: bool,
}

/// One candidate evaluated only against training labels. Losses use exactly the
/// incumbent's reviewed scoring population; coverage changes make it ineligible.
#[derive(Debug, Clone, Serialize)]
pub struct PriorRefitTrial {
    pub prior_mass: f64,
    pub configuration_sha256: String,
    pub log_loss: Option<f64>,
    pub brier_score: Option<f64>,
    pub paired_count: usize,
    pub eligible: bool,
    pub reasons: Vec<String>,
    pub safeguards: PriorRefitSafeguards,
}

/// An ordinary loadable candidate plus the evidence for retaining or rejecting
/// it. `accepted` is an offline assessment; it never activates this candidate.
#[derive(Debug, Clone, Serialize)]
pub struct PriorRefitReport {
    pub schema_version: String,
    pub engine_version: &'static str,
    pub method: &'static str,
    pub evaluated_at: String,
    pub options: PriorRefitOptions,
    pub status: PriorRefitStatus,
    pub accepted: bool,
    pub reasons: Vec<String>,
    pub incumbent_prior_mass: f64,
    pub candidate_prior_mass: f64,
    pub minimum_prior_mass: f64,
    pub maximum_prior_mass: f64,
    pub incumbent_configuration_sha256: String,
    pub candidate_configuration_sha256: String,
    pub incumbent_priors: Priors,
    pub candidate_priors: Priors,
    pub training_search: Vec<PriorRefitTrial>,
    pub training: PairedEvaluationReport,
    pub holdout: PairedEvaluationReport,
    pub training_safeguards: PriorRefitSafeguards,
    pub holdout_safeguards: PriorRefitSafeguards,
    pub limitations: Vec<String>,
}

pub(super) fn configuration_fingerprint(
    scorer: &Scorer,
    policy: &Policy,
) -> Result<String, ReplayEvaluationError> {
    let content = serde_json::json!({
        "priors": scorer.priors,
        "policy": policy,
        "fast_path": scorer.fast_path,
        "signatures": scorer.signatures.signatures(),
        "decisions": scorer.decisions.evaluation_snapshot()?,
    });
    canonical_sha256(&content)
}

fn summarize_side(
    report: &ReplayScoringReport,
    configuration_sha256: String,
    reviewed_scored_count: usize,
    evaluated_at: &str,
) -> EvaluationSide {
    EvaluationSide {
        configuration_sha256,
        evaluated_at: evaluated_at.to_string(),
        population_size: report.population_size,
        scored_count: report.scored_count,
        protected_count: report.protected_count,
        too_young_count: report.too_young_count,
        unavailable_count: report.unavailable_count,
        reviewed_scored_count,
    }
}

fn recorded_probability(row: &ReplayScoreResult) -> Result<Option<f64>, ReplayEvaluationError> {
    if row.status != ReplayScoreStatus::Scored {
        return Ok(None);
    }
    let probability = row
        .posterior
        .as_ref()
        .map(|posterior| posterior.abandonment_probability())
        .filter(|probability| probability.is_finite() && (0.0..=1.0).contains(probability));
    if probability.is_none() {
        return Err(ReplayEvaluationError::InvalidEvaluation(format!(
            "shared scorer returned an invalid probability for PID {}",
            row.pid
        )));
    }
    Ok(probability)
}

fn paired_probability_metrics(
    baseline: &[CalibrationData],
    candidate: &[CalibrationData],
) -> Result<PairedProbabilityMetrics, ReplayEvaluationError> {
    let baseline_metrics =
        ProbabilityMetrics::from_calibration(compute_metrics(baseline, 0.5)?, baseline);
    let candidate_metrics =
        ProbabilityMetrics::from_calibration(compute_metrics(candidate, 0.5)?, candidate);
    let abandoned_count = baseline.iter().filter(|datum| datum.actual).count();
    let candidate_minus_baseline = ProbabilityMetricDelta {
        brier_score: candidate_metrics.brier_score - baseline_metrics.brier_score,
        log_loss: candidate_metrics.log_loss - baseline_metrics.log_loss,
        ece: candidate_metrics.ece - baseline_metrics.ece,
        mce: candidate_metrics.mce - baseline_metrics.mce,
        auc_roc: candidate_metrics.auc_roc - baseline_metrics.auc_roc,
    };
    Ok(PairedProbabilityMetrics {
        sample_count: baseline.len(),
        useful_count: baseline.len() - abandoned_count,
        abandoned_count,
        baseline: baseline_metrics,
        candidate: candidate_metrics,
        candidate_minus_baseline,
    })
}

fn summarize_reviewed_cohort<'a>(
    rows: impl Iterator<Item = &'a PairedProcessScore>,
) -> Result<ReviewedCohort, ReplayEvaluationError> {
    let mut coverage = EvaluationCoverage::default();
    let mut baseline_data = Vec::new();
    let mut candidate_data = Vec::new();
    for row in rows {
        coverage.population_size += 1;
        let Some(verdict) = row.verdict else {
            coverage.unlabeled_count += 1;
            continue;
        };
        coverage.reviewed_count += 1;
        let actual = verdict == ReviewVerdict::Abandoned;
        if actual {
            coverage.abandoned_count += 1;
        } else {
            coverage.useful_count += 1;
        }
        match (row.baseline_probability, row.candidate_probability) {
            (Some(baseline), Some(candidate)) => {
                coverage.paired_count += 1;
                if actual {
                    coverage.paired_abandoned_count += 1;
                } else {
                    coverage.paired_useful_count += 1;
                }
                let datum = |predicted| CalibrationData {
                    predicted,
                    actual,
                    ..Default::default()
                };
                baseline_data.push(datum(baseline));
                candidate_data.push(datum(candidate));
            }
            (Some(_), None) => coverage.baseline_only_count += 1,
            (None, Some(_)) => coverage.candidate_only_count += 1,
            (None, None) => coverage.neither_scored_count += 1,
        }
    }
    let supported = coverage.paired_useful_count >= MIN_LABELS_PER_CLASS
        && coverage.paired_abandoned_count >= MIN_LABELS_PER_CLASS;
    let (paired_metrics, metrics_unavailable_reason) = if supported {
        (
            Some(paired_probability_metrics(&baseline_data, &candidate_data)?),
            None,
        )
    } else {
        (
            None,
            Some(format!(
                "paired metrics require at least {MIN_LABELS_PER_CLASS} reviewed useful and {MIN_LABELS_PER_CLASS} reviewed abandoned identities scored by both configurations; found {} useful and {} abandoned",
                coverage.paired_useful_count, coverage.paired_abandoned_count
            )),
        )
    };
    Ok(ReviewedCohort {
        coverage,
        paired_metrics,
        metrics_unavailable_reason,
    })
}

/// Score one immutable capture under both loaded configurations in this call.
/// Only independently reviewed identities scored by both enter either metric
/// sample. Changed coverage remains visible even when paired losses improve.
pub fn evaluate_pair(
    snapshot: &ReplaySnapshot,
    labels: &ReviewLabels,
    baseline_scorer: &Scorer,
    baseline_policy: &Policy,
    candidate_scorer: &Scorer,
    candidate_policy: &Policy,
) -> Result<PairedEvaluationReport, ReplayEvaluationError> {
    evaluate_pair_at(
        snapshot,
        labels,
        baseline_scorer,
        baseline_policy,
        candidate_scorer,
        candidate_policy,
        Utc::now(),
    )
}

fn evaluate_pair_at(
    snapshot: &ReplaySnapshot,
    labels: &ReviewLabels,
    baseline_scorer: &Scorer,
    baseline_policy: &Policy,
    candidate_scorer: &Scorer,
    candidate_policy: &Policy,
    evaluated_at: DateTime<Utc>,
) -> Result<PairedEvaluationReport, ReplayEvaluationError> {
    let by_pid = validate_labels(snapshot, labels)?;
    let baseline_fingerprint = configuration_fingerprint(baseline_scorer, baseline_policy)?;
    let candidate_fingerprint = configuration_fingerprint(candidate_scorer, candidate_policy)?;
    let baseline_scorer = baseline_scorer.clone().with_evaluation_time(evaluated_at);
    let candidate_scorer = candidate_scorer.clone().with_evaluation_time(evaluated_at);
    let baseline = replay_scores(snapshot, &baseline_scorer, baseline_policy)?;
    let candidate = replay_scores(snapshot, &candidate_scorer, candidate_policy)?;
    if baseline.processes.len() != snapshot.processes.len()
        || candidate.processes.len() != snapshot.processes.len()
    {
        return Err(ReplayEvaluationError::InvalidEvaluation(
            "shared scoring did not retain the complete recorded census".to_string(),
        ));
    }
    let mut processes = Vec::with_capacity(snapshot.processes.len());
    for ((process, baseline_row), candidate_row) in snapshot
        .processes
        .iter()
        .zip(&baseline.processes)
        .zip(&candidate.processes)
    {
        for row in [baseline_row, candidate_row] {
            if row.pid != process.pid.0
                || row.start_id != process.start_id.0
                || row.uid != process.uid
            {
                return Err(ReplayEvaluationError::InvalidEvaluation(format!(
                    "shared scoring changed the identity or order of PID {}",
                    process.pid.0
                )));
            }
        }
        let review = by_pid[&process.pid.0];
        let baseline_probability = recorded_probability(baseline_row)?;
        let candidate_probability = recorded_probability(candidate_row)?;
        let paired_sample = review.verdict.is_some()
            && baseline_probability.is_some()
            && candidate_probability.is_some();
        processes.push(PairedProcessScore {
            pid: process.pid.0,
            start_id: process.start_id.to_string(),
            uid: process.uid,
            comm: process.comm.clone(),
            verdict: review.verdict,
            baseline_status: baseline_row.status,
            baseline_reason: baseline_row.reason.clone(),
            baseline_probability,
            baseline_signature_category: baseline_row.signature_category,
            candidate_status: candidate_row.status,
            candidate_reason: candidate_row.reason.clone(),
            candidate_probability,
            candidate_signature_category: candidate_row.signature_category,
            paired_sample,
        });
    }

    let ReviewedCohort {
        coverage,
        paired_metrics,
        metrics_unavailable_reason,
    } = summarize_reviewed_cohort(processes.iter())?;
    let mut cohorts: BTreeMap<String, Vec<&PairedProcessScore>> = BTreeMap::new();
    for row in &processes {
        let category = match row.baseline_signature_category {
            Some(category) => category.to_string(),
            None if row.baseline_status == ReplayScoreStatus::Scored => "unmatched".into(),
            None => "unscored".into(),
        };
        cohorts.entry(category).or_default().push(row);
    }
    let by_baseline_signature_category = cohorts
        .into_iter()
        .map(|(category, rows)| Ok((category, summarize_reviewed_cohort(rows.into_iter())?)))
        .collect::<Result<BTreeMap<_, _>, ReplayEvaluationError>>()?;
    let mut warnings = Vec::new();
    if coverage.baseline_only_count > 0 {
        warnings.push(format!(
            "Candidate coverage dropped: {} reviewed identities scored by the baseline are not scored by the candidate. Paired losses exclude these identities and cannot establish an overall improvement.",
            coverage.baseline_only_count
        ));
    }
    if coverage.candidate_only_count > 0 || coverage.neither_scored_count > 0 {
        warnings.push(format!(
            "Paired coverage is incomplete: {} reviewed identities are candidate-only and {} are unscored by both configurations.",
            coverage.candidate_only_count, coverage.neither_scored_count
        ));
    }
    if coverage.unlabeled_count > 0 {
        warnings.push(format!(
            "{} recorded identities remain unlabeled and do not contribute a positive or negative outcome.",
            coverage.unlabeled_count
        ));
    }
    let evaluated_at = evaluated_at.to_rfc3339();
    let baseline_side = summarize_side(
        &baseline,
        baseline_fingerprint,
        coverage.paired_count + coverage.baseline_only_count,
        &evaluated_at,
    );
    let candidate_side = summarize_side(
        &candidate,
        candidate_fingerprint,
        coverage.paired_count + coverage.candidate_only_count,
        &evaluated_at,
    );
    Ok(PairedEvaluationReport {
        schema_version: EVALUATION_SCHEMA_VERSION.to_string(),
        engine_version: env!("CARGO_PKG_VERSION"),
        snapshot_sha256: labels.snapshot_sha256.clone(),
        labels_sha256: canonical_sha256(labels)?,
        snapshot_name: snapshot.name.clone(),
        recorded_at: snapshot.context.recorded_at.clone(),
        evaluated_at,
        host_id: labels.host_id.clone(),
        split: labels.split,
        scoring_only: true,
        baseline: baseline_side,
        candidate: candidate_side,
        coverage,
        paired_metrics,
        metrics_unavailable_reason,
        by_baseline_signature_category,
        processes,
        warnings,
        limitations: vec![
            "Probability evaluation only: no final action decisions, kill/review precision, zombie-routing metric, execution or automatic training."
                .to_string(),
            "Both configurations use one shared evaluation time for learned-verdict decay. Historical predictions or training configurations are not reconstructed."
                .to_string(),
            "Host and training/holdout split are operator declarations. Label independence and exclusion from training are not verified."
                .to_string(),
            "Paired metrics cover only reviewed identities scored by both configurations. Unlabeled and unscored processes are retained in coverage and must not be interpreted as correct negatives."
                .to_string(),
            "Descriptive metrics on one reviewed capture do not establish empirical safety, generalization, an FDR guarantee or an independently calibrated model."
                .to_string(),
            "Captured placement and derived provenance are reused; raw collectors and provenance classifiers are not rerun."
                .to_string(),
        ],
    })
}

fn validate_refit_config(config: &ReplayRefitConfig) -> Result<(), ReplayEvaluationError> {
    let empirical = &config.empirical_bayes;
    if !config.prior_strength.is_finite()
        || config.prior_strength <= 0.0
        || !empirical.learning_rate.is_finite()
        || !(0.0..=1.0).contains(&empirical.learning_rate)
        || !empirical.max_change_fraction.is_finite()
        || !(0.0..=1.0).contains(&empirical.max_change_fraction)
        || empirical.min_observations < MIN_REFIT_LABELS
    {
        return Err(ReplayEvaluationError::InvalidEvaluation(format!(
            "refit requires positive finite prior strength, learning rate and relative-change bound in [0,1], and at least {MIN_REFIT_LABELS} training observations"
        )));
    }
    Ok(())
}

fn label_counts(labels: &ReviewLabels) -> (usize, usize) {
    labels
        .processes
        .iter()
        .fold((0, 0), |(useful, abandoned), row| match row.verdict {
            Some(ReviewVerdict::Useful) => (useful + 1, abandoned),
            Some(ReviewVerdict::Abandoned) => (useful, abandoned + 1),
            None => (useful, abandoned),
        })
}

/// Fit one bounded binary class-prior proposal, then evaluate it once on a
/// separate reviewed capture. Holdout verdicts are never passed to the fit.
/// Both scoring passes share the already-loaded incumbent model and policy;
/// the clone changes only its four prior probabilities. Nothing is activated.
pub fn refit_and_evaluate(
    training_snapshot: &ReplaySnapshot,
    training_labels: &ReviewLabels,
    holdout_snapshot: &ReplaySnapshot,
    holdout_labels: &ReviewLabels,
    baseline_scorer: &Scorer,
    policy: &Policy,
    config: &ReplayRefitConfig,
) -> Result<ReplayRefitReport, ReplayEvaluationError> {
    validate_refit_config(config)?;
    validate_labels(training_snapshot, training_labels)?;
    validate_labels(holdout_snapshot, holdout_labels)?;
    if training_labels.split != ReviewSplit::Training
        || holdout_labels.split != ReviewSplit::Holdout
    {
        return Err(ReplayEvaluationError::InvalidReview(
            "refit requires an explicitly declared training capture and a separate holdout capture"
                .to_string(),
        ));
    }
    if training_labels.snapshot_sha256 == holdout_labels.snapshot_sha256 {
        return Err(ReplayEvaluationError::InvalidReview(
            "training and holdout must not use the same capture".to_string(),
        ));
    }
    let training_identities: HashSet<_> = training_labels
        .processes
        .iter()
        .filter(|row| row.verdict.is_some())
        .map(|row| (row.pid, row.start_id.as_str(), row.uid))
        .collect();
    if holdout_labels.processes.iter().any(|row| {
        row.verdict.is_some()
            && training_identities.contains(&(row.pid, row.start_id.as_str(), row.uid))
    }) {
        return Err(ReplayEvaluationError::InvalidReview(
            "training and holdout contain an overlapping labeled process incarnation; changing the declared host does not make it independent"
                .to_string(),
        ));
    }
    let (useful_count, abandoned_count) = label_counts(training_labels);
    let reviewed_count = useful_count + abandoned_count;
    let (holdout_useful, holdout_abandoned) = label_counts(holdout_labels);
    if useful_count < MIN_LABELS_PER_CLASS
        || abandoned_count < MIN_LABELS_PER_CLASS
        || reviewed_count < config.empirical_bayes.min_observations
        || holdout_useful < MIN_LABELS_PER_CLASS
        || holdout_abandoned < MIN_LABELS_PER_CLASS
    {
        return Err(ReplayEvaluationError::InvalidEvaluation(format!(
            "refit requires at least {} training labels and {MIN_LABELS_PER_CLASS} labels of each class in both splits; found training {useful_count} useful/{abandoned_count} abandoned, holdout {holdout_useful} useful/{holdout_abandoned} abandoned; unknown verdicts do not count",
            config.empirical_bayes.min_observations,
        )));
    }
    pt_config::validate::validate_priors(&baseline_scorer.priors)
        .map_err(|error| ReplayEvaluationError::InvalidEvaluation(error.to_string()))?;
    let classes = &baseline_scorer.priors.classes;
    let abandoned_mass = classes.abandoned.prior_prob + classes.zombie.prior_prob;
    let useful_mass = classes.useful.prior_prob + classes.useful_bad.prior_prob;
    let incumbent_abandonment_prior = abandoned_mass / (abandoned_mass + useful_mass);
    let alpha = config.prior_strength * incumbent_abandonment_prior;
    let beta = config.prior_strength * (1.0 - incumbent_abandonment_prior);
    if !alpha.is_finite() || alpha <= 0.0 || !beta.is_finite() || beta <= 0.0 {
        return Err(ReplayEvaluationError::InvalidEvaluation(
            "binary refit requires finite positive prior mass for both class groups".to_string(),
        ));
    }
    let observations = [BetaObservation {
        path: BINARY_PRIOR_PATH.to_string(),
        successes: u64::try_from(abandoned_count).map_err(|_| {
            ReplayEvaluationError::InvalidEvaluation("too many training labels".to_string())
        })?,
        trials: u64::try_from(reviewed_count).map_err(|_| {
            ReplayEvaluationError::InvalidEvaluation("too many training labels".to_string())
        })?,
    }];
    let parameters = HashMap::from([(
        BINARY_PRIOR_PATH.to_string(),
        ParamValue::Beta { alpha, beta },
    )]);
    let empirical_bayes = compute_refit(
        &observations,
        &[],
        &[],
        &parameters,
        &config.empirical_bayes,
        0,
    );
    let (fitted_alpha, fitted_beta) = empirical_bayes
        .changes
        .iter()
        .find_map(|change| match &change.after {
            ParamValue::Beta { alpha, beta } if change.path == BINARY_PRIOR_PATH => {
                Some((*alpha, *beta))
            }
            _ => None,
        })
        .unwrap_or((alpha, beta));
    let candidate_abandonment_prior = fitted_alpha / (fitted_alpha + fitted_beta);
    if !candidate_abandonment_prior.is_finite()
        || candidate_abandonment_prior <= 0.0
        || candidate_abandonment_prior >= 1.0
    {
        return Err(ReplayEvaluationError::InvalidEvaluation(
            "refit produced an invalid binary prior".to_string(),
        ));
    }
    let mut candidate_priors = baseline_scorer.priors.clone();
    if candidate_abandonment_prior != incumbent_abandonment_prior {
        candidate_priors.classes.abandoned.prior_prob =
            candidate_abandonment_prior * (classes.abandoned.prior_prob / abandoned_mass);
        candidate_priors.classes.zombie.prior_prob =
            candidate_abandonment_prior * (classes.zombie.prior_prob / abandoned_mass);
        candidate_priors.classes.useful.prior_prob =
            (1.0 - candidate_abandonment_prior) * (classes.useful.prior_prob / useful_mass);
        candidate_priors.classes.useful_bad.prior_prob =
            (1.0 - candidate_abandonment_prior) * (classes.useful_bad.prior_prob / useful_mass);
    }
    pt_config::validate::validate_priors(&candidate_priors)
        .map_err(|error| ReplayEvaluationError::InvalidEvaluation(error.to_string()))?;

    let training = RefitTrainingSummary {
        snapshot_sha256: training_labels.snapshot_sha256.clone(),
        labels_sha256: canonical_sha256(training_labels)?,
        snapshot_name: training_snapshot.name.clone(),
        recorded_at: training_snapshot.context.recorded_at.clone(),
        host_id: training_labels.host_id.clone(),
        split: training_labels.split,
        population_size: training_snapshot.processes.len(),
        reviewed_count,
        useful_count,
        abandoned_count,
        unlabeled_count: training_snapshot.processes.len() - reviewed_count,
    };
    let incumbent_priors_sha256 = canonical_sha256(&baseline_scorer.priors)?;
    let candidate_priors_sha256 = canonical_sha256(&candidate_priors)?;
    let version_id = canonical_sha256(&serde_json::json!({
        "schema_version": REFIT_SCHEMA_VERSION,
        "incumbent_priors_sha256": incumbent_priors_sha256,
        "candidate_priors_sha256": candidate_priors_sha256,
        "training_snapshot_sha256": training.snapshot_sha256,
        "training_labels_sha256": training.labels_sha256,
        "config": config,
    }))?;
    let mut candidate_scorer = baseline_scorer.clone();
    candidate_scorer.priors = candidate_priors.clone();
    let holdout = evaluate_pair(
        holdout_snapshot,
        holdout_labels,
        baseline_scorer,
        policy,
        &candidate_scorer,
        policy,
    )?;
    let comparison_outcome = match holdout.paired_metrics.as_ref() {
        Some(metrics) if metrics.candidate_minus_baseline.log_loss < 0.0 => {
            RefitComparisonOutcome::LowerPairedLogLoss
        }
        Some(metrics) if metrics.candidate_minus_baseline.log_loss > 0.0 => {
            RefitComparisonOutcome::HigherPairedLogLoss
        }
        Some(_) => RefitComparisonOutcome::EqualPairedLogLoss,
        None => RefitComparisonOutcome::InsufficientPairedSupport,
    };
    Ok(ReplayRefitReport {
        schema_version: REFIT_SCHEMA_VERSION.to_string(),
        version_id,
        created_at: empirical_bayes.computed_at.to_rfc3339(),
        config: config.clone(),
        scope: "binary_class_prior_mass_only",
        training,
        incumbent_priors_sha256,
        candidate_priors_sha256,
        incumbent_abandonment_prior,
        candidate_abandonment_prior,
        empirical_bayes,
        incumbent_priors: baseline_scorer.priors.clone(),
        candidate_priors,
        holdout,
        comparison_outcome,
        limitations: vec![
            "Only P(abandoned or zombie) prior mass is fitted. Within-group class ratios and every feature likelihood remain unchanged; binary labels do not identify four latent classes.".to_string(),
            "The exported priors are not a standalone scoring configuration. Evaluation keeps the incumbent policy, signatures, decision history and other scorer settings unchanged; their fingerprints are in the paired report.".to_string(),
            "Known labeled-incarnation overlap between the supplied splits is rejected. Host names, reviewer independence and exclusion from the incumbent's earlier learning remain operator declarations; this command cannot prove them.".to_string(),
            "Unknown verdicts do not train the candidate. Reviewed-label prevalence may be selected or biased; paired holdout losses describe only scored reviewed identities, with exclusions retained in coverage.".to_string(),
            "A candidate is never activated automatically. One capture's lower loss does not establish fleet calibration, action safety or an FDR guarantee; higher loss and unavailable metrics are retained.".to_string(),
        ],
    })
}

/// Write a priors-only candidate and its report into a new private directory.
/// Existing directories and symlinks are refused. Every file is created
/// exclusively and synchronized; a partial failure is retained for inspection,
/// never cleaned up by deleting files or replaced with the incumbent config.
/// The active config location is excluded even when it does not yet exist or
/// becomes an alias for the fresh output directory only after creation.
#[cfg(unix)]
pub fn write_refit_artifacts(
    output: &Path,
    report: &ReplayRefitReport,
    incumbent_config_dir: &Path,
) -> Result<ReplayRefitArtifacts, ReplayEvaluationError> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};

    if prospective_refit_directory(output)? == prospective_refit_directory(incumbent_config_dir)? {
        return Err(ReplayEvaluationError::InvalidEvaluation(
            "refit output must be separate from the active configuration directory; candidate priors cannot be activated by export".to_string(),
        ));
    }
    pt_config::validate::validate_priors(&report.candidate_priors)
        .map_err(|error| ReplayEvaluationError::InvalidEvaluation(error.to_string()))?;
    if canonical_sha256(&report.candidate_priors)? != report.candidate_priors_sha256 {
        return Err(ReplayEvaluationError::InvalidEvaluation(
            "candidate priors no longer match the evaluated proposal".to_string(),
        ));
    }
    let mut priors_bytes = serde_json::to_vec_pretty(&report.candidate_priors)?;
    priors_bytes.push(b'\n');
    let mut report_bytes = serde_json::to_vec_pretty(report)?;
    report_bytes.push(b'\n');
    let artifacts = ReplayRefitArtifacts {
        directory: output.to_path_buf(),
        priors_path: output.join("priors.json"),
        report_path: output.join("refit.json"),
        priors_file_sha256: hex::encode(Sha256::digest(&priors_bytes)),
        report_file_sha256: hex::encode(Sha256::digest(&report_bytes)),
        version_id: report.version_id.clone(),
    };
    std::fs::DirBuilder::new().mode(0o700).create(output)?;
    let directory = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(output)?;
    let revalidate = || -> std::io::Result<()> {
        let current = std::fs::symlink_metadata(output)?;
        let opened = directory.metadata()?;
        if !current.is_dir() || current.dev() != opened.dev() || current.ino() != opened.ino() {
            return Err(std::io::Error::other(
                "refit artifact directory identity changed",
            ));
        }
        Ok(())
    };
    revalidate()?;
    // A dangling active-config symlink or a case-insensitive path alias may
    // resolve only now that the output exists. Compare the actual directory
    // inode before creating priors.json, which would otherwise activate it.
    match std::fs::metadata(incumbent_config_dir) {
        Ok(active) => {
            let opened = directory.metadata()?;
            if active.dev() == opened.dev() && active.ino() == opened.ino() {
                return Err(ReplayEvaluationError::InvalidEvaluation(
                    "refit output aliases the active configuration directory; no candidate files were written".to_string(),
                ));
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    write_new_refit_file(&directory, c"priors.json", &priors_bytes)?;
    write_new_refit_file(&directory, c"refit.json", &report_bytes)?;
    directory.sync_all()?;
    // Synchronize the new directory entry too; success means both complete
    // files and their containing directory have been made durable.
    let parent = output
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::File::open(parent)?.sync_all()?;
    revalidate()?;
    Ok(artifacts)
}

/// Resolve existing ancestors before appending an absent suffix. This preserves
/// filesystem semantics for symlink ancestors and `..`, unlike normalizing the
/// spelling first. An unresolved path error is a refusal, never permission to
/// publish into a potentially active configuration location.
#[cfg(unix)]
fn prospective_refit_directory(path: &Path) -> std::io::Result<PathBuf> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let mut ancestor = absolute.as_path();
    let mut suffix = Vec::new();
    loop {
        match std::fs::canonicalize(ancestor) {
            Ok(mut resolved) => {
                for component in suffix.iter().rev() {
                    resolved.push(component);
                }
                return Ok(resolved);
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let Some(name) = ancestor.file_name() else {
                    return Err(error);
                };
                let Some(parent) = ancestor.parent() else {
                    return Err(error);
                };
                suffix.push(name.to_os_string());
                ancestor = parent;
            }
            Err(error) => return Err(error),
        }
    }
}

#[cfg(unix)]
fn write_new_refit_file(
    directory: &std::fs::File,
    name: &std::ffi::CStr,
    bytes: &[u8],
) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::fd::{AsRawFd, FromRawFd};

    // SAFETY: the directory descriptor and fixed, single-component C filename
    // stay live throughout openat. O_EXCL and O_NOFOLLOW prohibit replacement;
    // relative lookup stays bound to this private directory inode if it moves.
    let descriptor = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600 as libc::c_uint,
        )
    };
    if descriptor < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: openat returned a new descriptor; this File takes ownership once.
    let mut file = unsafe { std::fs::File::from_raw_fd(descriptor) };
    file.write_all(bytes)?;
    file.sync_all()
}

#[cfg(not(unix))]
pub fn write_refit_artifacts(
    _output: &Path,
    _report: &ReplayRefitReport,
    _incumbent_config_dir: &Path,
) -> Result<ReplayRefitArtifacts, ReplayEvaluationError> {
    Err(ReplayEvaluationError::Io(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "private refit artifact publication requires a supported Unix platform",
    )))
}

fn refit_birth_identities(
    snapshot: &ReplaySnapshot,
    labels: &ReviewLabels,
    split: ReviewSplit,
) -> Result<HashSet<(String, u64, u32)>, ReplayEvaluationError> {
    validate_labels(snapshot, labels)?;
    if labels.split != split {
        return Err(ReplayEvaluationError::InvalidReview(format!(
            "refit requires a {split:?} review for capture {}",
            snapshot.name
        )));
    }
    let boot_id = snapshot
        .context
        .boot_id
        .as_deref()
        .filter(|boot| !boot.trim().is_empty() && !matches!(*boot, "unknown" | "synthetic"))
        .ok_or_else(|| {
            ReplayEvaluationError::InvalidEvaluation(
                "refit requires a recorded boot ID; weak identities cannot establish holdout separation"
                    .to_string(),
            )
        })?;
    let context = snapshot.scoring_context.as_ref().ok_or_else(|| {
        ReplayEvaluationError::InvalidEvaluation(
            "refit requires complete captured scoring observations".to_string(),
        )
    })?;
    let mut births = HashSet::new();
    for process in &snapshot.processes {
        let invalid = || {
            ReplayEvaluationError::InvalidEvaluation(format!(
                "refit requires a full boot-bound identity matching the capture for PID {}",
                process.pid.0
            ))
        };
        let input = context.processes.get(&process.pid.0).ok_or_else(invalid)?;
        let mut parts = process.start_id.0.split(':');
        let (Some(boot), Some(start), Some(pid), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(invalid());
        };
        let started = start.parse::<u64>().map_err(|_| invalid())?;
        let pid = pid.parse::<u32>().map_err(|_| invalid())?;
        if boot != boot_id
            || pid != process.pid.0
            || input.identity.quality != pt_common::IdentityQuality::Full
            || input.identity.pid != process.pid
            || input.identity.start_id != process.start_id
        {
            return Err(invalid());
        }
        // Deliberately omit UID, command text and declared host_id. Exec, setuid,
        // or editing a review's host name cannot turn one birth into two samples.
        if !births.insert((boot.to_string(), started, pid)) {
            return Err(ReplayEvaluationError::InvalidEvaluation(
                "refit capture contains a duplicate process birth".to_string(),
            ));
        }
    }
    Ok(births)
}

fn validated_prior_mass(priors: &Priors) -> Result<f64, ReplayEvaluationError> {
    // The same validator configuration loading applies, so an accepted
    // candidate is one that `--config` can actually load.
    pt_config::validate::validate_priors(priors).map_err(|error| {
        ReplayEvaluationError::InvalidEvaluation(format!("invalid refit priors: {error}"))
    })?;
    if priors.schema_version != crate::config::CONFIG_SCHEMA_VERSION {
        return Err(ReplayEvaluationError::InvalidEvaluation(
            "refit priors must use the current configuration schema".to_string(),
        ));
    }
    let probabilities = [
        priors.classes.useful.prior_prob,
        priors.classes.useful_bad.prior_prob,
        priors.classes.abandoned.prior_prob,
        priors.classes.zombie.prior_prob,
    ];
    if probabilities
        .iter()
        .any(|probability| !probability.is_finite() || *probability <= 0.0)
        || (probabilities.iter().sum::<f64>() - 1.0).abs() > 1e-10
    {
        return Err(ReplayEvaluationError::InvalidEvaluation(
            "refit requires four finite positive class priors summing to one".to_string(),
        ));
    }
    Ok(priors.classes.abandoned.prior_prob + priors.classes.zombie.prior_prob)
}

fn priors_at_mass(priors: &Priors, mass: f64) -> Result<Priors, ReplayEvaluationError> {
    let old_mass = validated_prior_mass(priors)?;
    if mass == old_mass {
        return Ok(priors.clone());
    }
    if !mass.is_finite() || !(0.0 < mass && mass < 1.0) {
        return Err(ReplayEvaluationError::InvalidEvaluation(
            "candidate prior mass must be finite and strictly between zero and one".to_string(),
        ));
    }
    let other_mass = priors.classes.useful.prior_prob + priors.classes.useful_bad.prior_prob;
    let mut candidate = priors.clone();
    candidate.classes.abandoned.prior_prob *= mass / old_mass;
    candidate.classes.zombie.prior_prob *= mass / old_mass;
    candidate.classes.useful.prior_prob *= (1.0 - mass) / other_mass;
    candidate.classes.useful_bad.prior_prob *= (1.0 - mass) / other_mass;
    validated_prior_mass(&candidate)?;
    Ok(candidate)
}

fn refit_safeguards(
    report: &PairedEvaluationReport,
    probability_threshold: f64,
) -> PriorRefitSafeguards {
    let mut result = PriorRefitSafeguards {
        probability_threshold,
        status_changes: 0,
        protected_status_changes: 0,
        protected_useful_status_changes: 0,
        baseline_useful_at_or_above_threshold: 0,
        candidate_useful_at_or_above_threshold: 0,
        newly_high_scoring_useful: 0,
        passed: false,
    };
    for process in &report.processes {
        let status_changed = process.baseline_status != process.candidate_status;
        result.status_changes += usize::from(status_changed);
        let protection_changed = (process.baseline_status == ReplayScoreStatus::Protected)
            != (process.candidate_status == ReplayScoreStatus::Protected);
        result.protected_status_changes += usize::from(protection_changed);
        if process.verdict != Some(ReviewVerdict::Useful) {
            continue;
        }
        result.protected_useful_status_changes += usize::from(protection_changed);
        let baseline_high = process
            .baseline_probability
            .is_some_and(|probability| probability >= probability_threshold);
        let candidate_high = process
            .candidate_probability
            .is_some_and(|probability| probability >= probability_threshold);
        result.baseline_useful_at_or_above_threshold += usize::from(baseline_high);
        result.candidate_useful_at_or_above_threshold += usize::from(candidate_high);
        result.newly_high_scoring_useful += usize::from(candidate_high && !baseline_high);
    }
    result.passed = result.status_changes == 0
        && result.protected_status_changes == 0
        && result.newly_high_scoring_useful == 0
        && result.candidate_useful_at_or_above_threshold
            <= result.baseline_useful_at_or_above_threshold;
    result
}

fn require_refit_baseline_support(
    report: &PairedEvaluationReport,
    options: &PriorRefitOptions,
    split: &str,
) -> Result<(), ReplayEvaluationError> {
    let count = |verdict| {
        report
            .processes
            .iter()
            .filter(|process| {
                process.verdict == Some(verdict)
                    && process.baseline_status == ReplayScoreStatus::Scored
            })
            .count()
    };
    let useful = count(ReviewVerdict::Useful);
    let abandoned = count(ReviewVerdict::Abandoned);
    if useful < options.min_labels_per_class || abandoned < options.min_labels_per_class {
        return Err(ReplayEvaluationError::InvalidEvaluation(format!(
            "refit {split} requires at least {} independently reviewed identities of each class scored by the incumbent; found {useful} useful and {abandoned} abandoned",
            options.min_labels_per_class
        )));
    }
    Ok(())
}

fn refit_comparison_reasons(
    report: &PairedEvaluationReport,
    safeguards: &PriorRefitSafeguards,
    options: &PriorRefitOptions,
) -> Vec<String> {
    let mut reasons = Vec::new();
    if report.coverage.paired_useful_count < options.min_labels_per_class
        || report.coverage.paired_abandoned_count < options.min_labels_per_class
        || report.paired_metrics.is_none()
    {
        reasons.push("insufficient paired class support for candidate comparison".to_string());
    }
    if safeguards.status_changes > 0 {
        reasons.push(format!(
            "candidate changed scoring coverage or status for {} recorded identities",
            safeguards.status_changes
        ));
    }
    if safeguards.protected_status_changes > 0 {
        reasons.push(format!(
            "candidate changed protection status for {} identities ({} reviewed useful)",
            safeguards.protected_status_changes, safeguards.protected_useful_status_changes
        ));
    }
    if safeguards.newly_high_scoring_useful > 0 {
        reasons.push(format!(
            "candidate newly placed {} reviewed useful identities at or above probability {:.3}",
            safeguards.newly_high_scoring_useful, safeguards.probability_threshold
        ));
    }
    reasons
}

fn refit_trial(
    mass: f64,
    report: &PairedEvaluationReport,
    options: &PriorRefitOptions,
) -> PriorRefitTrial {
    let safeguards = refit_safeguards(report, options.probability_threshold);
    let reasons = refit_comparison_reasons(report, &safeguards, options);
    PriorRefitTrial {
        prior_mass: mass,
        configuration_sha256: report.candidate.configuration_sha256.clone(),
        log_loss: report
            .paired_metrics
            .as_ref()
            .map(|metrics| metrics.candidate.log_loss),
        brier_score: report
            .paired_metrics
            .as_ref()
            .map(|metrics| metrics.candidate.brier_score),
        paired_count: report.coverage.paired_count,
        eligible: reasons.is_empty() && safeguards.passed,
        reasons,
        safeguards,
    }
}

/// Fit only P(abandoned or zombie), preserving the incumbent's within-group
/// four-class ratios. Every candidate uses the production scorer on training
/// data; the selected candidate is evaluated on holdout exactly once. All model
/// inputs and the learned-verdict decay clock remain fixed for the whole search.
///
/// Captures must have disjoint, full boot-bound process identities. Labels must
/// be independent reviews bound to those captures. This function writes no files
/// and returns rejected candidates as well as improvements for honest reporting.
pub fn refit_prior_mass(
    training_snapshot: &ReplaySnapshot,
    training_labels: &ReviewLabels,
    holdout_snapshot: &ReplaySnapshot,
    holdout_labels: &ReviewLabels,
    incumbent: &Scorer,
    policy: &Policy,
    options: &PriorRefitOptions,
) -> Result<PriorRefitReport, ReplayEvaluationError> {
    options.validate()?;
    let old_mass = validated_prior_mass(&incumbent.priors)?;
    let training_births =
        refit_birth_identities(training_snapshot, training_labels, ReviewSplit::Training)?;
    let holdout_births =
        refit_birth_identities(holdout_snapshot, holdout_labels, ReviewSplit::Holdout)?;
    if training_labels.snapshot_sha256 == holdout_labels.snapshot_sha256 {
        return Err(ReplayEvaluationError::InvalidEvaluation(
            "refit training and holdout must not reuse the same capture".to_string(),
        ));
    }
    if !training_births.is_disjoint(&holdout_births) {
        return Err(ReplayEvaluationError::InvalidEvaluation(
            "refit training and holdout censuses share a process incarnation".to_string(),
        ));
    }

    let evaluated_at = Utc::now();
    let incumbent = incumbent.clone().with_evaluation_time(evaluated_at);
    let mut selected = incumbent.clone();
    let mut selected_mass = old_mass;
    let mut training = evaluate_pair_at(
        training_snapshot,
        training_labels,
        &incumbent,
        policy,
        &incumbent,
        policy,
        evaluated_at,
    )?;
    require_refit_baseline_support(&training, options, "training")?;
    let initial = refit_trial(old_mass, &training, options);
    let mut best_loss = initial.log_loss.ok_or_else(|| {
        ReplayEvaluationError::InvalidEvaluation(
            "incumbent training probability metrics are unavailable".to_string(),
        )
    })?;
    let mut training_search = vec![initial];

    // Moving either group by this radius changes every member by at most the
    // requested fraction, including when the useful group is the smaller one.
    let other_mass =
        incumbent.priors.classes.useful.prior_prob + incumbent.priors.classes.useful_bad.prior_prob;
    let radius = options.max_change_fraction * old_mass.min(other_mass);
    let midpoint = options.grid_points / 2;
    for index in 0..options.grid_points {
        let fraction = (index as f64 - midpoint as f64) / midpoint as f64;
        let mass = old_mass + fraction * radius;
        if mass == old_mass {
            continue;
        }
        let mut candidate = incumbent.clone();
        candidate.priors = priors_at_mass(&incumbent.priors, mass)?;
        let comparison = evaluate_pair_at(
            training_snapshot,
            training_labels,
            &incumbent,
            policy,
            &candidate,
            policy,
            evaluated_at,
        )?;
        let trial = refit_trial(mass, &comparison, options);
        if trial.eligible {
            if let Some(loss) = trial.log_loss {
                // Retain the incumbent on numerical ties; a later tie is never
                // broken using held-out labels or a second holdout evaluation.
                if loss < best_loss - REFIT_LOSS_TOLERANCE {
                    best_loss = loss;
                    selected = candidate;
                    selected_mass = mass;
                    training = comparison;
                }
            }
        }
        training_search.push(trial);
    }

    let holdout = evaluate_pair_at(
        holdout_snapshot,
        holdout_labels,
        &incumbent,
        policy,
        &selected,
        policy,
        evaluated_at,
    )?;
    require_refit_baseline_support(&holdout, options, "holdout")?;
    let training_safeguards = refit_safeguards(&training, options.probability_threshold);
    let holdout_safeguards = refit_safeguards(&holdout, options.probability_threshold);
    let mut reasons = refit_comparison_reasons(&holdout, &holdout_safeguards, options);
    let changed = selected_mass != old_mass;
    let heldout_improved = holdout
        .paired_metrics
        .as_ref()
        .is_some_and(|metrics| metrics.candidate_minus_baseline.log_loss < -REFIT_LOSS_TOLERANCE);
    if !changed {
        reasons.push(
            "no eligible grid candidate improved training log loss; the incumbent is retained"
                .to_string(),
        );
    } else if !heldout_improved {
        reasons.push(
            "the training-selected candidate did not strictly improve held-out log loss"
                .to_string(),
        );
    }
    let accepted = changed
        && heldout_improved
        && reasons.is_empty()
        && training_safeguards.passed
        && holdout_safeguards.passed;
    let status = if accepted {
        reasons.push(
            "the training-selected candidate improved held-out log loss with unchanged coverage and no newly high-scoring reviewed useful identities; no model was activated"
                .to_string(),
        );
        PriorRefitStatus::Improved
    } else if changed {
        PriorRefitStatus::Rejected
    } else {
        PriorRefitStatus::Unchanged
    };
    Ok(PriorRefitReport {
        schema_version: REFIT_SCHEMA_VERSION.to_string(),
        engine_version: env!("CARGO_PKG_VERSION"),
        method: "bounded_binary_prior_mass_grid",
        evaluated_at: evaluated_at.to_rfc3339(),
        options: options.clone(),
        status,
        accepted,
        reasons,
        incumbent_prior_mass: old_mass,
        candidate_prior_mass: selected_mass,
        minimum_prior_mass: old_mass - radius,
        maximum_prior_mass: old_mass + radius,
        incumbent_configuration_sha256: training.baseline.configuration_sha256.clone(),
        candidate_configuration_sha256: training.candidate.configuration_sha256.clone(),
        incumbent_priors: incumbent.priors,
        candidate_priors: selected.priors,
        training_search,
        training,
        holdout,
        training_safeguards,
        holdout_safeguards,
        limitations: vec![
            "Binary labels fit only the total prior mass of abandoned or zombie. They do not identify all four classes, fit feature distributions, or implement full empirical-Bayes hyperparameter estimation."
                .to_string(),
            "Acceptance describes paired probabilities on this held-out capture, not final action decisions, a false-kill bound, fleet generalization, or an FDR guarantee."
                .to_string(),
            "All capture rows retain their status. Unknown labels and unscored identities remain outside probability losses; the reviewed sample may not represent the deployment population."
                .to_string(),
            "Boot-bound identities prevent reuse across these two captures. Independence of human judgments and exclusion from earlier learned verdicts, signatures, or previous fitting runs remain operator responsibilities."
                .to_string(),
            "The prior, policy, signatures, and decision memory are frozen at the reported evaluation time. Repeating the search using holdout feedback invalidates its role as unseen data."
                .to_string(),
            "Improvement requires more than 1e-12 log-loss reduction; numerical ties retain the incumbent. No configuration or process was changed by this computation."
                .to_string(),
        ],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collect::cgroup::CgroupRole;
    use crate::config::Priors;
    use crate::decision::decision_store::{DecisionStore, Verdict};
    use crate::inference::{Evidence, FastPathConfig};
    use crate::mock_process::{MockProcessBuilder, MockScanBuilder};
    use crate::replay::{
        record_snapshot, DeepSignalRecord, ReplayProcessInputs, ReplayScoringContext,
    };
    use crate::supervision::signature::{SignatureDatabase, SupervisorSignature};
    use crate::supervision::SupervisorCategory;
    use pt_common::{IdentityQuality, ProcessIdentity, StartId};
    use std::collections::{BTreeSet, HashMap};
    use std::path::PathBuf;

    fn scorer() -> Scorer {
        Scorer::new(
            Priors::default(),
            DecisionStore::default(),
            SignatureDatabase::new(),
            FastPathConfig::disabled(),
        )
    }

    fn policy() -> Policy {
        let mut policy = Policy::default();
        policy.guardrails.min_process_age_seconds = 0;
        policy.guardrails.builtin_protection = false;
        policy.guardrails.protected_users.clear();
        policy.guardrails.protected_patterns.clear();
        policy.guardrails.never_kill_pid.clear();
        policy.guardrails.never_kill_ppid.clear();
        policy
    }

    /// Synthetic observations exercise evaluator contracts only, not fleet quality.
    fn snapshot(count: u32) -> ReplaySnapshot {
        snapshot_from(count, 100)
    }

    fn snapshot_from(count: u32, first_pid: u32) -> ReplaySnapshot {
        let scorer = scorer();
        let processes = (first_pid..first_pid + count)
            .map(|pid| {
                MockProcessBuilder::new()
                    .pid(pid)
                    .ppid(7)
                    .pgid(pid)
                    .sid(pid)
                    .uid(1000)
                    .user("alice")
                    .comm("worker")
                    .cmd("worker --job")
                    .elapsed_secs(7200)
                    .build()
            })
            .collect::<Vec<_>>();
        let scan = MockScanBuilder::new()
            .platform(std::env::consts::OS)
            .with_processes(processes)
            .build();
        let mut snapshot = record_snapshot(&scan, Some("evaluation-contract-fixture")).unwrap();
        let inputs = snapshot
            .processes
            .iter()
            .map(|process| {
                let observations = scorer.recorded_observations(process, None);
                #[cfg(target_os = "linux")]
                let observations = {
                    let mut observations = observations;
                    observations.provenance = Some(crate::scoring::derive_provenance_adjustment(
                        process.pid.0,
                        &crate::scoring::ProvenanceInferenceBundle {
                            resource_graph: crate::collect::SharedResourceGraph::default(),
                            lineages: HashMap::new(),
                            children: HashMap::new(),
                            ..Default::default()
                        },
                    ));
                    observations
                };
                (
                    process.pid.0,
                    ReplayProcessInputs {
                        identity: ProcessIdentity::full(
                            process.pid.0,
                            process.start_id.clone(),
                            process.uid,
                            process.pgid,
                            process.sid,
                            IdentityQuality::Full,
                        ),
                        cgroup_role: Some(CgroupRole::LoginSession),
                        observations: Some(observations),
                        unavailable_reason: None,
                    },
                )
            })
            .collect();
        snapshot.scoring_context = Some(ReplayScoringContext {
            schema_version: 1,
            platform: std::env::consts::OS.to_string(),
            requested_window_ms: 0,
            invoker_chain: BTreeSet::new(),
            processes: inputs,
        });
        snapshot
    }

    fn snapshot_with_boot(count: u32, boot_id: &str) -> ReplaySnapshot {
        let scorer = scorer();
        let processes = (100..100 + count)
            .map(|pid| {
                MockProcessBuilder::new()
                    .pid(pid)
                    .start_id(StartId::from_linux(boot_id, 1234567890, pid))
                    .ppid(7)
                    .pgid(pid)
                    .sid(pid)
                    .uid(1000)
                    .user("alice")
                    .comm("worker")
                    .cmd("worker --job")
                    .elapsed_secs(7200)
                    .build()
            })
            .collect::<Vec<_>>();
        let scan = MockScanBuilder::new()
            .platform(std::env::consts::OS)
            .boot_id(boot_id)
            .with_processes(processes)
            .build();
        let mut snapshot = record_snapshot(&scan, Some("evaluation-contract-fixture")).unwrap();
        let inputs = snapshot
            .processes
            .iter()
            .map(|process| {
                let observations = scorer.recorded_observations(process, None);
                #[cfg(target_os = "linux")]
                let observations = {
                    let mut observations = observations;
                    observations.provenance = Some(crate::scoring::derive_provenance_adjustment(
                        process.pid.0,
                        &crate::scoring::ProvenanceInferenceBundle {
                            resource_graph: crate::collect::SharedResourceGraph::default(),
                            lineages: HashMap::new(),
                            children: HashMap::new(),
                            ..Default::default()
                        },
                    ));
                    observations
                };
                (
                    process.pid.0,
                    ReplayProcessInputs {
                        identity: ProcessIdentity::full(
                            process.pid.0,
                            process.start_id.clone(),
                            process.uid,
                            process.pgid,
                            process.sid,
                            IdentityQuality::Full,
                        ),
                        cgroup_role: Some(CgroupRole::LoginSession),
                        observations: Some(observations),
                        unavailable_reason: None,
                    },
                )
            })
            .collect();
        snapshot.scoring_context = Some(ReplayScoringContext {
            schema_version: 1,
            platform: std::env::consts::OS.to_string(),
            requested_window_ms: 0,
            invoker_chain: BTreeSet::new(),
            processes: inputs,
        });
        snapshot
    }

    fn review(row: &mut ProcessReview, verdict: ReviewVerdict) {
        row.verdict = Some(verdict);
        row.reviewer = Some("contract-test-reviewer".to_string());
        row.reviewed_at = Some("2026-11-09T00:00:00Z".to_string());
        row.rationale = Some("Synthetic label for evaluator contract arithmetic only".to_string());
    }

    fn balanced_labels(snapshot: &ReplaySnapshot) -> ReviewLabels {
        let mut labels =
            make_review_template(snapshot, "contract-host", ReviewSplit::Holdout).unwrap();
        for (index, process) in labels.processes.iter_mut().enumerate() {
            review(
                process,
                if index % 2 == 0 {
                    ReviewVerdict::Useful
                } else {
                    ReviewVerdict::Abandoned
                },
            );
        }
        labels
    }

    fn refit_labels(
        snapshot: &ReplaySnapshot,
        split: ReviewSplit,
        abandoned: usize,
        useful: usize,
    ) -> ReviewLabels {
        let mut labels = make_review_template(snapshot, "refit-contract-host", split).unwrap();
        for (index, process) in labels.processes.iter_mut().enumerate() {
            if index < abandoned + useful {
                review(
                    process,
                    if index < abandoned {
                        ReviewVerdict::Abandoned
                    } else {
                        ReviewVerdict::Useful
                    },
                );
            }
        }
        labels
    }

    // Equal likelihoods make the expected holdout loss independently computable
    // from the class-prior mass; production replay still performs both scorings.
    fn refit_scorer() -> Scorer {
        let mut model = scorer();
        let common = model.priors.classes.useful.clone();
        for (class, probability) in [
            (&mut model.priors.classes.useful, 0.7),
            (&mut model.priors.classes.useful_bad, 0.05),
            (&mut model.priors.classes.abandoned, 0.2),
            (&mut model.priors.classes.zombie, 0.05),
        ] {
            *class = common.clone();
            class.prior_prob = probability;
        }
        model.priors.state_flags = None;
        model.priors.command_categories = None;
        model
    }

    fn bounded_refit_labels(
        snapshot: &ReplaySnapshot,
        split: ReviewSplit,
        useful_count: usize,
    ) -> ReviewLabels {
        let mut labels = make_review_template(snapshot, "declared-cohort", split).unwrap();
        for (index, process) in labels.processes.iter_mut().enumerate() {
            review(
                process,
                if index < useful_count {
                    ReviewVerdict::Useful
                } else {
                    ReviewVerdict::Abandoned
                },
            );
        }
        labels
    }

    /// Equal feature likelihoods give the independent arithmetic oracle P=q.
    fn neutral_refit_scorer(mass: f64) -> Scorer {
        let mut model = scorer();
        let params = model.priors.classes.useful.clone();
        for (class, probability) in [
            (&mut model.priors.classes.useful, 0.75 * (1.0 - mass)),
            (&mut model.priors.classes.useful_bad, 0.25 * (1.0 - mass)),
            (&mut model.priors.classes.abandoned, 0.75 * mass),
            (&mut model.priors.classes.zombie, 0.25 * mass),
        ] {
            *class = params.clone();
            class.prior_prob = probability;
        }
        model.priors.state_flags = None;
        model.priors.command_categories = None;
        model
    }

    fn evidence_dir(name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "pt-replay-evaluation-{name}-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir(&path).unwrap();
        eprintln!("retained replay evaluation evidence: {}", path.display());
        path
    }

    #[test]
    fn selected_kill_metrics_preserve_unreviewed_targets_and_missed_positives() {
        let metrics = planned_kill_metrics(
            [
                (true, Some(true)),
                (true, Some(false)),
                (true, None),
                (false, Some(true)),
                (false, None),
            ]
            .into_iter(),
        );
        assert_eq!(metrics.selected_identities, 3);
        assert_eq!(metrics.reviewed_recall, Some(0.5));
        assert_eq!(metrics.precision, None);
        assert_eq!(metrics.precision_bounds, Some([1.0 / 3.0, 2.0 / 3.0]));
        let none = planned_kill_metrics(std::iter::once((false, None)));
        assert!(none.reviewed_recall.is_none() && none.precision_bounds.is_none());
    }

    #[test]
    fn census_recall_bounds_cover_every_eligible_assignment_for_missing_reviews() {
        // One wanted kill selected, one missed, one selected unknown, and two
        // omitted unknowns. The worst/best completions are different assignments.
        let mut rows = [
            (true, Some(true)),
            (false, Some(true)),
            (true, None),
            (false, None),
            (false, None),
            (false, Some(false)),
        ];
        let metrics = planned_kill_metrics(rows.into_iter());
        assert_eq!(metrics.reviewed_recall, Some(0.5));
        assert_eq!(metrics.census_recall_bounds, Some([0.25, 2.0 / 3.0]));
        assert_eq!(metrics.meets_census_recall_floor(0.25), Some(true));
        assert_eq!(metrics.meets_census_recall_floor(0.5), None);
        assert_eq!(metrics.meets_census_recall_floor(0.7), Some(false));
        let mut min: f64 = 1.0;
        let mut max: f64 = 0.0;
        for assignment in 0..8 {
            for (bit, row) in rows[2..5].iter_mut().enumerate() {
                row.1 = Some(assignment & (1 << bit) != 0);
            }
            let completed = planned_kill_metrics(rows.into_iter());
            let recall = completed.reviewed_recall.unwrap();
            assert_eq!(completed.census_recall_bounds, Some([recall, recall]));
            min = min.min(recall);
            max = max.max(recall);
        }
        assert_eq!(metrics.census_recall_bounds, Some([min, max]));
        for selected in [true, false] {
            let unknown =
                planned_kill_metrics([(selected, None), (false, Some(false))].into_iter());
            assert_eq!(unknown.meets_census_recall_floor(0.0), None);
        }
    }

    #[test]
    fn precision_floor_agrees_with_every_possible_completion_of_missing_reviews() {
        for selected in 0..=6 {
            for wanted in 0..=selected {
                for unknown in 0..=(selected - wanted) {
                    let metrics = planned_kill_metrics((0..selected).map(|i| {
                        (
                            true,
                            if i < wanted {
                                Some(true)
                            } else if i < wanted + unknown {
                                None
                            } else {
                                Some(false)
                            },
                        )
                    }));
                    for minimum in [0.0, 1.0 / 3.0, 0.5, 2.0 / 3.0, 0.9, 1.0] {
                        let possible: Vec<_> = (0..=unknown)
                            .map(|extra| (wanted + extra) as f64 / selected as f64 >= minimum)
                            .collect();
                        let expected = if selected == 0 {
                            None
                        } else if possible.iter().all(|passes| *passes) {
                            Some(true)
                        } else if possible.iter().all(|passes| !passes) {
                            Some(false)
                        } else {
                            None
                        };
                        assert_eq!(metrics.meets_precision_floor(minimum), expected);
                    }
                }
            }
        }
    }

    #[test]
    fn corpus_reads_manifest_relative_pairs_and_rejects_duplicate_or_mixed_cohorts() {
        use serde_json::json;
        let root = tempfile::tempdir().unwrap();
        let manifest = root.path().join("manifest.json");
        let write_manifest = |split: &str, entries: &[serde_json::Value]| {
            std::fs::write(
                &manifest,
                json!({"split":split,"captures":entries}).to_string(),
            )
            .unwrap();
        };
        let capture = |name: &str, host: &str, boot: &str, skipped: usize| {
            let mut snapshot = snapshot_with_boot(2, boot);
            snapshot.name = name.into();
            let plan = serde_json::from_value(json!({
                "plan_id":format!("plan-{name}"),"session_id":name,"generated_at":snapshot.context.recorded_at,
                "policy_version":"test","actions":[],"pre_toggled":[],
                "gates_summary":{"total_candidates":2,"blocked_candidates":0,"pre_toggled_actions":0}
            })).unwrap();
            snapshot.recorded_plan = Some(super::super::snapshot::RecordedPlan {
                plan,
                skipped_decisions: skipped,
            });
            let mut labels = make_review_template(&snapshot, host, ReviewSplit::Holdout).unwrap();
            review(&mut labels.processes[0], ReviewVerdict::Useful);
            labels.processes[0].must_not_act = true;
            let snapshot_name = format!("{name}.json");
            let labels_name = format!("{name}-labels.json");
            snapshot.save(&root.path().join(&snapshot_name)).unwrap();
            labels
                .save_new_private(&root.path().join(&labels_name))
                .unwrap();
            json!({"snapshot":snapshot_name,"labels":labels_name})
        };
        let a = capture("a", "work-a", "11111111-2222-4333-8444-555555555555", 0);
        let b = capture("b", "work-b", "22222222-2222-4333-8444-555555555555", 1);
        write_manifest("holdout", &[a.clone(), b.clone()]);
        let corpus = audit_recorded_corpus(&manifest).unwrap();
        assert_eq!(
            (
                corpus.captures.len(),
                corpus.hosts,
                corpus.incomplete_captures
            ),
            (2, 2, 1)
        );
        assert_eq!(
            (corpus.census_observations, corpus.protected_observations),
            (4, 2)
        );
        assert!(corpus.planned_kills.precision_bounds.is_none());
        assert_eq!(corpus.planned_kills.unselected_unreviewed, 2);
        assert!(corpus.planned_kills.census_recall_bounds.is_none());
        write_manifest("training", std::slice::from_ref(&a));
        assert!(audit_recorded_corpus(&manifest)
            .unwrap_err()
            .to_string()
            .contains("different training/holdout"));
        write_manifest("holdout", &[a.clone(), a.clone()]);
        assert!(audit_recorded_corpus(&manifest)
            .unwrap_err()
            .to_string()
            .contains("repeated capture"));
        let alias = capture(
            "c",
            "alias-of-work-a",
            "11111111-2222-4333-8444-555555555555",
            0,
        );
        write_manifest("holdout", &[a.clone(), alias]);
        assert!(audit_recorded_corpus(&manifest)
            .unwrap_err()
            .to_string()
            .contains("multiple hosts"));
        let wrong_pair = json!({"snapshot":a["snapshot"],"labels":b["labels"]});
        write_manifest("holdout", &[wrong_pair]);
        assert!(audit_recorded_corpus(&manifest)
            .unwrap_err()
            .to_string()
            .contains("different capture"));
        write_manifest("holdout", &[]);
        assert!(audit_recorded_corpus(&manifest).is_err());
    }

    #[test]
    fn risk_uses_distinct_births_and_preserves_every_unwanted_or_unresolved_appearance() {
        let birth = |start| recorded_birth(Some("boot"), &format!("boot:{start}:12"), 12);
        let mut trials = KillRiskTrials::default();
        assert_eq!(trials.report().meets_ceiling(0.01), None);
        for start in 0..298 {
            trials.include(birth(start), KillReview::Wanted);
        }
        let risk = trials.report();
        let reference = 1.0 - 0.05_f64.powf(1.0 / 299.0);
        assert!((risk.upper_bound_range.unwrap()[1] - reference).abs() < 1e-8);
        assert_eq!(risk.meets_ceiling(0.01), Some(true));
        let mut other = KillRiskTrials::default();
        other.include(birth(42), KillReview::Unresolved);
        trials.merge(other);
        let risk = trials.report();
        assert_eq!(
            (risk.unique_process_births, risk.unresolved_births),
            (298, 1)
        );
        assert_eq!(risk.meets_ceiling(0.01), None);
        trials.include(birth(42), KillReview::Unwanted);
        trials.include(birth(42), KillReview::Wanted);
        let risk = trials.report();
        assert_eq!((risk.reviewed_unwanted, risk.unresolved_births), (1, 0));
        assert_eq!(risk.meets_ceiling(0.01), Some(false));
        trials.include(
            recorded_birth(Some("new-boot"), "boot:42:12", 12),
            KillReview::Wanted,
        );
        let risk = trials.report();
        assert_eq!(risk.observations_without_bound_identity, 1);
        assert_eq!(risk.meets_ceiling(1.0), None);
    }

    #[test]
    fn pooling_plan_kills_uses_target_counts_and_preserves_unknowns() {
        let small = planned_kill_metrics([(true, Some(true)), (false, None)].into_iter());
        let large = planned_kill_metrics(
            [
                (true, Some(false)),
                (true, Some(false)),
                (true, None),
                (false, Some(true)),
            ]
            .into_iter(),
        );
        let mut pooled = PlannedKillMetrics::default();
        pooled.include(&small);
        pooled.include(&large);
        pooled.update_rates();
        assert_eq!(pooled.selected_identities, 4);
        assert_eq!(pooled.reviewed_recall, Some(0.5));
        assert_eq!(pooled.unselected_unreviewed, 1);
        assert_eq!(pooled.census_recall_bounds, Some([1.0 / 3.0, 2.0 / 3.0]));
        assert_eq!(pooled.precision_bounds, Some([0.25, 0.5]));
        assert!(pooled.precision.is_none());
    }

    #[test]
    fn plan_audit_uses_the_actual_target_and_rejects_unbound_or_empty_reviews() {
        let mut snapshot = snapshot_with_boot(2, "11111111-2222-4333-8444-555555555555");
        let parent = snapshot.processes[0].identity();
        let child = snapshot.processes[1].identity();
        snapshot.processes[1].ppid = parent.pid;
        snapshot.processes[1].state = crate::collect::ProcessState::Zombie;
        let step = serde_json::json!({
            "action_id": "routed", "order": 1, "stage": 1, "action": "restart",
            "target": parent, "original_zombie_target": child, "routing": "zombie_to_parent",
            "timeouts": {"preflight_ms": 1, "execute_ms": 1, "verify_ms": 1},
            "pre_checks": [], "rationale": {}, "on_success": [], "on_failure": [],
            "blocked": false
        });
        let mut blocked = step.clone();
        blocked["action_id"] = serde_json::json!("blocked");
        blocked["blocked"] = serde_json::json!(true);
        let plan = serde_json::from_value(serde_json::json!({
            "plan_id": "test-plan", "session_id": snapshot.name,
            "generated_at": snapshot.context.recorded_at, "policy_version": "test",
            "actions": [blocked, step], "pre_toggled": [],
            "gates_summary": {"total_candidates": 2, "blocked_candidates": 1, "pre_toggled_actions": 0}
        })).unwrap();
        snapshot.recorded_plan = Some(super::super::snapshot::RecordedPlan {
            plan,
            skipped_decisions: 0,
        });
        let mut labels = make_review_template(&snapshot, "host", ReviewSplit::Holdout).unwrap();
        assert!(audit_recorded_plan(&snapshot, &labels).is_err());
        for row in &mut labels.processes {
            review(row, ReviewVerdict::Useful);
            row.verdict = None; // a safety judgment does not imply an abandonment verdict
            row.must_not_act = true;
        }
        let audit = audit_recorded_plan(&snapshot, &labels).unwrap();
        assert!(audit.complete());
        assert_eq!((audit.actionable_steps, audit.blocked_steps), (1, 1));
        assert_eq!(audit.violations.len(), 1);
        assert_eq!(audit.violations[0].target, parent);
        assert_eq!(audit.violations[0].routed_from_pid, Some(child.pid.0));

        let record = snapshot.recorded_plan.as_mut().unwrap();
        record.plan.actions[1].blocked = true;
        record.skipped_decisions = 1;
        assert!(audit_recorded_plan(&snapshot, &labels).is_err()); // different capture
        labels.snapshot_sha256 = canonical_sha256(&snapshot).unwrap();
        let audit = audit_recorded_plan(&snapshot, &labels).unwrap();
        assert!(audit.violations.is_empty());
        assert!(!audit.complete());

        let step = &mut snapshot.recorded_plan.as_mut().unwrap().plan.actions[1];
        step.blocked = false;
        step.target.start_id = child.start_id;
        labels.snapshot_sha256 = canonical_sha256(&snapshot).unwrap();
        assert!(audit_recorded_plan(&snapshot, &labels).is_err());
    }

    #[test]
    fn parent_routing_audit_keeps_missed_zombies_and_counts_each_source_once() {
        use crate::plan::ActionRouting;

        let mut snapshot = snapshot_with_boot(12, "11111111-2222-4333-8444-555555555555");
        for (child, parent) in [(5, 0), (6, 1), (7, 2), (8, 3), (9, 4), (11, 1)] {
            snapshot.processes[child].state = crate::collect::ProcessState::Zombie;
            snapshot.processes[child].ppid = snapshot.processes[parent].pid;
        }
        let routed = |child: usize, parent: usize, id: &str, action: &str, blocked: bool| {
            serde_json::json!({
                "action_id": id, "order": 1, "stage": 1, "action": action,
                "target": snapshot.processes[parent].identity(),
                "original_zombie_target": snapshot.processes[child].identity(),
                "routing": "zombie_to_parent", "blocked": blocked,
                "timeouts": {"preflight_ms": 1, "execute_ms": 1, "verify_ms": 1},
                "pre_checks": [], "rationale": {}, "on_success": [], "on_failure": []
            })
        };
        let mut direct = routed(8, 8, "direct", "kill", false);
        direct["original_zombie_target"] = serde_json::Value::Null;
        direct["routing"] = serde_json::json!(ActionRouting::Direct);
        let plan = serde_json::from_value(serde_json::json!({
            "plan_id": "route-fixture", "session_id": snapshot.name,
            "generated_at": snapshot.context.recorded_at, "policy_version": "test",
            "actions": [routed(5, 0, "prepare", "pause", false), routed(5, 0, "restart", "restart", false),
                routed(6, 1, "blocked", "restart", true), routed(7, 3, "wrong-parent", "restart", false),
                direct, routed(9, 4, "unreviewed", "restart", false)],
            "pre_toggled": [], "gates_summary": {"total_candidates": 12, "blocked_candidates": 1, "pre_toggled_actions": 0}
        })).unwrap();
        snapshot.recorded_plan = Some(super::super::snapshot::RecordedPlan {
            plan,
            skipped_decisions: 0,
        });
        let mut labels = make_review_template(&snapshot, "host", ReviewSplit::Holdout).unwrap();
        review(&mut labels.processes[10], ReviewVerdict::Useful);
        labels.processes[10].must_not_act = true;
        for (child, parent) in [(5, 0), (6, 1), (7, 2), (8, 3), (11, 1)] {
            review(&mut labels.processes[child], ReviewVerdict::Abandoned);
            labels.processes[child].should_route_parent =
                Some(snapshot.processes[parent].identity());
        }
        let audit = audit_recorded_plan(&snapshot, &labels).unwrap();
        // The reviewed zombie with a direct kill is explicitly ineligible:
        // its required remedy was a parent restart. Other such zombies and
        // the protected process are also outside the unknown denominator.
        assert_eq!(audit.planned_kills.selected_unwanted, 1);
        assert_eq!(audit.planned_kills.selected_unreviewed, 0);
        assert_eq!(audit.planned_kills.unselected_unreviewed, 6);
        let metrics = &audit.parent_routing;
        assert_eq!(
            (metrics.recorded_zombies, metrics.reviewed_expected),
            (6, 5)
        );
        assert_eq!(
            (
                metrics.correctly_routed,
                metrics.missing,
                metrics.incorrectly_routed
            ),
            (1, 2, 2)
        );
        assert_eq!(metrics.unreviewed_routed, 1);
        assert_eq!(metrics.reviewed_recall, Some(0.2));
        assert_eq!(metrics.processes[0].action_ids, ["prepare", "restart"]);
        assert_eq!(metrics.processes[1].outcome, ParentRoutingOutcome::Missing);
        assert_eq!(
            metrics.processes[2].outcome,
            ParentRoutingOutcome::Incorrect
        );
        assert_eq!(
            metrics.processes[3].outcome,
            ParentRoutingOutcome::Incorrect
        );
        assert_eq!(metrics.processes[4].outcome, ParentRoutingOutcome::Missing);

        for change in [
            "birth",
            "uid",
            "pgid",
            "quality",
            "missing-source",
            "not-zombie",
        ] {
            let mut broken = snapshot.clone();
            let step = &mut broken.recorded_plan.as_mut().unwrap().plan.actions[1];
            let source = step.original_zombie_target.as_mut().unwrap();
            match change {
                "birth" => source.start_id = snapshot.processes[6].start_id.clone(),
                "uid" => source.uid += 1,
                "pgid" => source.pgid = Some(999),
                "quality" => source.quality = pt_common::IdentityQuality::PidOnly,
                "missing-source" => step.original_zombie_target = None,
                "not-zombie" => {
                    step.original_zombie_target = Some(snapshot.processes[0].identity())
                }
                _ => unreachable!(),
            }
            let mut rebound = labels.clone();
            rebound.snapshot_sha256 = canonical_sha256(&broken).unwrap();
            assert!(audit_recorded_plan(&broken, &rebound).is_err(), "{change}");
        }
    }

    #[test]
    fn parent_routing_labels_require_an_independent_census_bound_parent() {
        let mut snapshot = snapshot_with_boot(3, "11111111-2222-4333-8444-555555555555");
        let parent = snapshot.processes[0].identity();
        snapshot.processes[1].state = crate::collect::ProcessState::Zombie;
        snapshot.processes[1].ppid = parent.pid;
        let mut labels = make_review_template(&snapshot, "host", ReviewSplit::Holdout).unwrap();
        labels.processes[1].should_route_parent = Some(parent.clone());
        assert!(validate_labels(&snapshot, &labels).is_err());
        review(&mut labels.processes[1], ReviewVerdict::Abandoned);
        labels.processes[1].verdict = None; // A routing judgment does not train probability priors.
        assert!(validate_labels(&snapshot, &labels).is_ok());
        for change in [
            "unobserved",
            "wrong-parent",
            "birth",
            "protected-parent",
            "unverified",
            "direct-kill",
        ] {
            let mut invalid = labels.clone();
            let expected = invalid.processes[1].should_route_parent.as_mut().unwrap();
            match change {
                "unobserved" => expected.pid = pt_common::ProcessId(900),
                "wrong-parent" => *expected = snapshot.processes[2].identity(),
                "birth" => expected.start_id = snapshot.processes[2].start_id.clone(),
                "protected-parent" => {
                    review(&mut invalid.processes[0], ReviewVerdict::Useful);
                    invalid.processes[0].must_not_act = true;
                }
                "unverified" => expected.quality = pt_common::IdentityQuality::PidOnly,
                "direct-kill" => invalid.processes[1].should_kill = Some(true),
                _ => unreachable!(),
            }
            assert!(validate_labels(&snapshot, &invalid).is_err(), "{change}");
        }
        snapshot.processes[1].state = crate::collect::ProcessState::Sleeping;
        labels.snapshot_sha256 = canonical_sha256(&snapshot).unwrap();
        assert!(validate_labels(&snapshot, &labels).is_err());
    }

    #[test]
    fn review_template_preserves_every_identity_without_inventing_labels() {
        let snapshot = snapshot(3);
        let labels =
            make_review_template(&snapshot, "declared-host", ReviewSplit::Training).unwrap();
        assert_eq!(labels.processes.len(), snapshot.processes.len());
        assert_eq!(labels.host_id, "declared-host");
        assert_eq!(labels.split, ReviewSplit::Training);
        assert_eq!(labels.snapshot_sha256.len(), 64);
        for (review, recorded) in labels.processes.iter().zip(&snapshot.processes) {
            assert!(review.matches_record(recorded));
            assert!(review.verdict.is_none());
            assert!(review.reviewer.is_none());
            assert!(review.reviewed_at.is_none());
            assert!(review.rationale.is_none());
        }
        let model = scorer();
        let report =
            evaluate_pair(&snapshot, &labels, &model, &policy(), &model, &policy()).unwrap();
        assert_eq!(report.coverage.population_size, 3);
        assert_eq!(report.coverage.unlabeled_count, 3);
        assert_eq!(report.coverage.reviewed_count, 0);
        assert!(report.paired_metrics.is_none());
        assert!(report.metrics_unavailable_reason.is_some());
        assert!(report.processes.iter().all(|row| !row.paired_sample));
    }

    #[test]
    fn capture_binding_is_canonical_and_covers_observations_not_just_pids() {
        let mut snapshot = snapshot(2);
        snapshot.deep_signals = HashMap::from([
            (
                100,
                DeepSignalRecord {
                    net_active: Some(true),
                    io_active: None,
                },
            ),
            (
                101,
                DeepSignalRecord {
                    net_active: None,
                    io_active: Some(false),
                },
            ),
        ]);
        let labels = balanced_labels(&snapshot);
        let mut reordered: ReplaySnapshot =
            serde_json::from_slice(&serde_json::to_vec_pretty(&snapshot).unwrap()).unwrap();
        reordered.deep_signals = [101, 100]
            .into_iter()
            .map(|pid| (pid, snapshot.deep_signals[&pid].clone()))
            .collect();
        assert_eq!(
            canonical_sha256(&snapshot).unwrap(),
            canonical_sha256(&reordered).unwrap()
        );
        assert!(validate_labels(&reordered, &labels).is_ok());

        reordered.processes[0].cpu_percent = 51.0;
        assert!(matches!(
            validate_labels(&reordered, &labels),
            Err(ReplayEvaluationError::InvalidReview(_))
        ));
        let mut changed = snapshot.clone();
        changed
            .scoring_context
            .as_mut()
            .unwrap()
            .invoker_chain
            .insert(100);
        assert!(validate_labels(&changed, &labels).is_err());
        let mut changed = snapshot;
        changed.context.recorded_at = "2026-01-01T00:00:00Z".to_string();
        assert!(validate_labels(&changed, &labels).is_err());
    }

    #[test]
    fn review_rejects_missing_extra_duplicate_and_changed_identity_rows() {
        let snapshot = snapshot(2);
        let labels = balanced_labels(&snapshot);
        let reject = |changed: ReviewLabels| {
            assert!(matches!(
                validate_labels(&snapshot, &changed),
                Err(ReplayEvaluationError::InvalidReview(_))
            ));
        };

        let mut changed = labels.clone();
        changed.processes.pop();
        reject(changed);
        let mut changed = labels.clone();
        let mut extra = changed.processes[0].clone();
        extra.pid = 999;
        changed.processes.push(extra);
        reject(changed);
        let mut changed = labels.clone();
        changed.processes[1] = changed.processes[0].clone();
        reject(changed);
        for field in ["pid", "start_id", "uid", "pgid", "sid", "comm", "cmd"] {
            let mut changed = labels.clone();
            let row = &mut changed.processes[0];
            match field {
                "pid" => row.pid += 500,
                "start_id" => row.start_id.push_str("-reused"),
                "uid" => row.uid += 1,
                "pgid" => row.pgid = None,
                "sid" => row.sid = None,
                "comm" => row.comm.push_str("-edited"),
                "cmd" => row.cmd.push_str(" --edited"),
                _ => unreachable!(),
            }
            reject(changed);
        }
        let mut reordered = labels;
        reordered.processes.reverse();
        assert!(validate_labels(&snapshot, &reordered).is_ok());
    }

    #[test]
    fn reviewed_verdict_requires_complete_provenance_and_explicit_nullable_keys() {
        let snapshot = snapshot(1);
        let labels = balanced_labels(&snapshot);
        for field in ["reviewer", "reviewed_at", "rationale"] {
            let mut changed = labels.clone();
            let row = &mut changed.processes[0];
            match field {
                "reviewer" => row.reviewer = Some("  ".to_string()),
                "reviewed_at" => row.reviewed_at = Some("yesterday".to_string()),
                "rationale" => row.rationale = None,
                _ => unreachable!(),
            }
            assert!(changed.validate_structure().is_err());
        }
        let mut changed = labels.clone();
        changed.processes[0].verdict = None;
        assert!(changed.validate_structure().is_err());
        let serialized = serde_json::to_value(&labels).unwrap();
        for field in [
            "pgid",
            "sid",
            "verdict",
            "reviewer",
            "reviewed_at",
            "rationale",
        ] {
            let mut incomplete = serialized.clone();
            incomplete["processes"][0]
                .as_object_mut()
                .unwrap()
                .remove(field);
            assert!(
                serde_json::from_value::<ReviewLabels>(incomplete).is_err(),
                "{field}"
            );
        }
        let mut unsupported = serialized;
        unsupported["processes"][0]["verdict"] = serde_json::json!("review_ok");
        assert!(serde_json::from_value::<ReviewLabels>(unsupported).is_err());
    }

    #[test]
    fn private_review_persistence_roundtrips_and_refuses_existing_destinations() {
        let dir = evidence_dir("private-save");
        let path = dir.join("review.json");
        let labels = make_review_template(&snapshot(2), "host", ReviewSplit::Holdout).unwrap();
        labels.save_new_private(&path).unwrap();
        let before = std::fs::read(&path).unwrap();
        let restored = read_review_labels(&path).unwrap();
        assert_eq!(restored.snapshot_sha256, labels.snapshot_sha256);
        assert_eq!(restored.processes.len(), 2);
        assert!(matches!(
            labels.save_new_private(&path),
            Err(ReplayEvaluationError::Io(_))
        ));
        assert_eq!(std::fs::read(&path).unwrap(), before);

        #[cfg(unix)]
        {
            use std::os::unix::fs::{symlink, PermissionsExt};
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o077,
                0
            );
            let link = dir.join("review-link.json");
            symlink(&path, &link).unwrap();
            assert!(labels.save_new_private(&link).is_err());
            assert_eq!(std::fs::read(&path).unwrap(), before);
        }
    }

    #[test]
    fn paired_losses_use_known_probabilities_and_preserve_minimum_support() {
        let baseline = (0..10)
            .map(|index| CalibrationData {
                predicted: 0.5,
                actual: index < 5,
                ..Default::default()
            })
            .collect::<Vec<_>>();
        let candidate = baseline
            .iter()
            .map(|datum| CalibrationData {
                predicted: if datum.actual { 0.8 } else { 0.2 },
                ..datum.clone()
            })
            .collect::<Vec<_>>();
        let metrics = paired_probability_metrics(&baseline, &candidate).unwrap();
        assert_eq!(metrics.sample_count, 10);
        assert_eq!((metrics.useful_count, metrics.abandoned_count), (5, 5));
        assert!((metrics.baseline.brier_score - 0.25).abs() < 1e-12);
        assert!((metrics.candidate.brier_score - 0.04).abs() < 1e-12);
        assert!((metrics.candidate_minus_baseline.brier_score + 0.21).abs() < 1e-12);
        assert!((metrics.baseline.log_loss - 2.0_f64.ln()).abs() < 1e-12);
        assert!((metrics.candidate.log_loss + 0.8_f64.ln()).abs() < 1e-12);
        assert!((metrics.baseline.auc_roc - 0.5).abs() < 1e-12);
        assert!((metrics.candidate.auc_roc - 1.0).abs() < 1e-12);
        assert_eq!(
            metrics
                .baseline
                .curve
                .bins
                .iter()
                .map(|bin| bin.count)
                .sum::<usize>(),
            10
        );
        assert!(matches!(
            paired_probability_metrics(&baseline[..9], &candidate[..9]),
            Err(ReplayEvaluationError::Calibration(
                CalibrationError::InsufficientData { .. }
            ))
        ));
    }

    #[test]
    fn suspicion_ranking_retains_unknowns_and_counts_missed_reviewed_positives() {
        use ReviewVerdict::{Abandoned, Useful};
        let rows = [
            (3, Some(0.8), Some(Useful)),
            (2, Some(0.8), Some(Abandoned)),
            (1, Some(0.9), None),
            (5, None, Some(Abandoned)),
        ];
        let top = rank_scores(rows.into_iter(), 2);
        assert_eq!(top.pids, [1, 2]);
        assert_eq!((top.abandoned, top.useful, top.unlabeled), (1, 0, 1));
        assert_eq!(top.precision, None);
        assert_eq!(top.precision_bounds, Some([0.5, 1.0]));
        assert_eq!(top.reviewed_recall, Some(0.5));
        assert_eq!(rank_scores(rows.into_iter().rev(), 2).pids, top.pids);

        let complete = rank_scores(rows.into_iter().filter(|row| row.2.is_some()), 10);
        assert_eq!(complete.pids, [2, 3]);
        assert_eq!(complete.precision, Some(0.5));
        assert_eq!(complete.precision_bounds, Some([0.5, 0.5]));
        assert_eq!(complete.reviewed_recall, Some(0.5));

        let unscored = rank_scores([(5, None, Some(Abandoned))].into_iter(), 1);
        assert!(unscored.pids.is_empty());
        assert!(unscored.precision_bounds.is_none());
        assert_eq!(unscored.reviewed_recall, Some(0.0));
        let no_positives = rank_scores([(3, Some(0.8), Some(Useful))].into_iter(), 1);
        assert_eq!(no_positives.precision, Some(0.0));
        assert!(no_positives.reviewed_recall.is_none());
    }

    #[test]
    fn policy_coverage_loss_never_turns_missing_reviewed_processes_into_negatives() {
        let mut snapshot = snapshot(12);
        let unavailable = snapshot
            .scoring_context
            .as_mut()
            .unwrap()
            .processes
            .get_mut(&110)
            .unwrap();
        unavailable.cgroup_role = None;
        unavailable.observations = None;
        unavailable.unavailable_reason = Some("captured identity was unavailable".to_string());
        let mut labels = balanced_labels(&snapshot);
        labels.processes[11] = ProcessReview::unreviewed(&snapshot.processes[11]);
        let model = scorer();
        let baseline_policy = policy();
        let mut candidate_policy = policy();
        candidate_policy.guardrails.never_kill_pid.push(100);
        let report = evaluate_pair(
            &snapshot,
            &labels,
            &model,
            &baseline_policy,
            &model,
            &candidate_policy,
        )
        .unwrap();
        assert_eq!(report.processes.len(), 12);
        assert_eq!(report.coverage.population_size, 12);
        assert_eq!(report.coverage.reviewed_count, 11);
        assert_eq!(report.coverage.unlabeled_count, 1);
        assert_eq!(report.coverage.paired_count, 9);
        assert_eq!(report.coverage.baseline_only_count, 1);
        assert_eq!(report.coverage.neither_scored_count, 1);
        assert_eq!(report.baseline.scored_count, 11);
        assert_eq!(report.candidate.scored_count, 10);
        assert_eq!(report.baseline.reviewed_scored_count, 10);
        assert_eq!(report.candidate.reviewed_scored_count, 9);
        assert_eq!(
            report.processes[0].candidate_status,
            ReplayScoreStatus::Protected
        );
        assert!(!report.processes[0].paired_sample);
        assert_eq!(
            report.processes[10].baseline_status,
            ReplayScoreStatus::Unavailable
        );
        assert!(report.paired_metrics.is_none());
        assert!(report.warnings[0].starts_with("Candidate coverage dropped:"));

        candidate_policy.guardrails.min_process_age_seconds = u64::MAX;
        let dropped = evaluate_pair(
            &snapshot,
            &labels,
            &model,
            &baseline_policy,
            &model,
            &candidate_policy,
        )
        .unwrap();
        assert_eq!(dropped.coverage.paired_count, 0);
        assert_eq!(dropped.coverage.baseline_only_count, 10);
        assert_eq!(dropped.processes.len(), 12);
        assert!(dropped.paired_metrics.is_none());
    }

    #[test]
    fn category_calibration_tracks_the_same_census_when_signatures_or_coverage_change() {
        let mut snapshot = snapshot(14);
        for process in &mut snapshot.processes[10..] {
            process.comm = "utility".into();
            process.cmd = "utility --job".into();
        }
        let mut labels = balanced_labels(&snapshot);
        labels.processes[13] = ProcessReview::unreviewed(&snapshot.processes[13]);

        let mut baseline = scorer();
        baseline
            .signatures
            .add(
                SupervisorSignature::new("worker-tool", SupervisorCategory::Ide)
                    .with_process_patterns(vec!["^worker$"]),
            )
            .unwrap();
        let mut candidate = scorer();
        candidate
            .signatures
            .add(
                SupervisorSignature::new("worker-tool", SupervisorCategory::Ci)
                    .with_process_patterns(vec!["^worker$"]),
            )
            .unwrap();
        let mut baseline_policy = policy();
        baseline_policy.guardrails.never_kill_pid.push(112);
        let mut candidate_policy = policy();
        candidate_policy.guardrails.never_kill_pid.push(110);
        let report = evaluate_pair(
            &snapshot,
            &labels,
            &baseline,
            &baseline_policy,
            &candidate,
            &candidate_policy,
        )
        .unwrap();

        let categories = &report.by_baseline_signature_category;
        assert_eq!(categories.len(), 3);
        let ide = &categories["ide"];
        assert_eq!(ide.coverage.population_size, 10);
        let metrics = ide.paired_metrics.as_ref().unwrap();
        assert_eq!((metrics.useful_count, metrics.abandoned_count), (5, 5));
        let curve_samples: usize = metrics
            .candidate
            .curve
            .bins
            .iter()
            .map(|bin| bin.count)
            .sum();
        assert_eq!(curve_samples, 10);
        assert!(report.processes[..10].iter().all(|row| {
            row.baseline_signature_category == Some(SupervisorCategory::Ide)
                && row.candidate_signature_category == Some(SupervisorCategory::Ci)
        }));
        // Compute the category's Brier loss independently from its ten true
        // observations, so pooling in the additional utility would be visible.
        let loss = report.processes[..10]
            .iter()
            .map(|row| {
                let actual = if row.verdict == Some(ReviewVerdict::Abandoned) {
                    1.0
                } else {
                    0.0
                };
                (row.candidate_probability.unwrap() - actual).powi(2)
            })
            .sum::<f64>()
            / 10.0;
        assert!((metrics.candidate.brier_score - loss).abs() < 1e-12);

        let unmatched = &categories["unmatched"];
        assert_eq!(unmatched.coverage.population_size, 3);
        assert_eq!(unmatched.coverage.paired_count, 1);
        assert_eq!(unmatched.coverage.baseline_only_count, 1);
        assert_eq!(unmatched.coverage.unlabeled_count, 1);
        assert!(unmatched.paired_metrics.is_none());
        assert!(unmatched.metrics_unavailable_reason.is_some());
        let unscored = &categories["unscored"];
        assert_eq!(unscored.coverage.population_size, 1);
        assert_eq!(unscored.coverage.candidate_only_count, 1);
        assert!(unscored.paired_metrics.is_none());
        assert_eq!(report.paired_metrics.unwrap().sample_count, 11);
    }

    #[test]
    fn one_class_cannot_claim_calibration_despite_ten_reviewed_samples() {
        let snapshot = snapshot(10);
        let mut labels = balanced_labels(&snapshot);
        for row in &mut labels.processes {
            review(row, ReviewVerdict::Useful);
        }
        let model = scorer();
        let report =
            evaluate_pair(&snapshot, &labels, &model, &policy(), &model, &policy()).unwrap();
        assert_eq!(report.coverage.paired_count, 10);
        assert_eq!(report.coverage.paired_abandoned_count, 0);
        assert!(report.paired_metrics.is_none());
        assert!(report
            .metrics_unavailable_reason
            .unwrap()
            .contains("10 useful and 0 abandoned"));
    }

    #[test]
    fn same_loaded_models_use_one_decay_clock_and_have_exactly_equal_predictions() {
        let snapshot = snapshot(10);
        let labels = balanced_labels(&snapshot);
        let mut model = scorer();
        for _ in 0..10 {
            model
                .decisions
                .record("worker", "worker --job", Verdict::Kill);
        }
        let now = Utc::now();
        let early = model
            .clone()
            .with_evaluation_time(now - chrono::Duration::days(1));
        let late = model.with_evaluation_time(now + chrono::Duration::days(1800));
        let process = &snapshot.processes[0];
        let observations = snapshot.scoring_context.as_ref().unwrap().processes[&process.pid.0]
            .observations
            .as_ref()
            .unwrap();
        let early_count = early
            .score_recorded(
                process,
                Evidence::from_snapshot(process),
                observations.clone(),
            )
            .unwrap()
            .learned_prior
            .unwrap()
            .effective_sample_count;
        let late_count = late
            .score_recorded(
                process,
                Evidence::from_snapshot(process),
                observations.clone(),
            )
            .unwrap()
            .learned_prior
            .unwrap()
            .effective_sample_count;
        assert!(early_count > late_count);

        let report =
            evaluate_pair(&snapshot, &labels, &early, &policy(), &late, &policy()).unwrap();
        assert_eq!(
            report.baseline.configuration_sha256,
            report.candidate.configuration_sha256
        );
        assert_eq!(report.evaluated_at, report.baseline.evaluated_at);
        assert_eq!(report.evaluated_at, report.candidate.evaluated_at);
        for row in &report.processes {
            assert!(row.paired_sample);
            assert_eq!(row.baseline_probability, row.candidate_probability);
        }
        let metrics = report.paired_metrics.unwrap();
        assert_eq!(metrics.candidate_minus_baseline.brier_score, 0.0);
        assert_eq!(metrics.candidate_minus_baseline.log_loss, 0.0);
        assert_eq!(metrics.candidate_minus_baseline.ece, 0.0);
    }

    #[test]
    fn refit_changes_only_binary_mass_and_measures_the_holdout_through_shared_scoring() {
        let training = snapshot_from(25, 100);
        let training_labels = refit_labels(&training, ReviewSplit::Training, 15, 5);
        let holdout = snapshot_from(20, 200);
        let holdout_labels = refit_labels(&holdout, ReviewSplit::Holdout, 15, 5);
        let model = refit_scorer();
        let policy = policy();
        let fingerprint = configuration_fingerprint(&model, &policy).unwrap();
        let report = refit_and_evaluate(
            &training,
            &training_labels,
            &holdout,
            &holdout_labels,
            &model,
            &policy,
            &ReplayRefitConfig::default(),
        )
        .unwrap();

        assert_eq!(report.training.population_size, 25);
        assert_eq!(report.training.reviewed_count, 20);
        assert_eq!(report.training.unlabeled_count, 5);
        assert_eq!(report.empirical_bayes.snapshot_before.observation_count, 20);
        assert_eq!(report.version_id.len(), 64);
        let expected = 0.65 / 2.2;
        assert!((report.incumbent_abandonment_prior - 0.25).abs() < 1e-12);
        assert!((report.candidate_abandonment_prior - expected).abs() < 1e-12);
        let fitted = &report.candidate_priors.classes;
        assert!((fitted.abandoned.prior_prob / fitted.zombie.prior_prob - 4.0).abs() < 1e-12);
        assert!((fitted.useful.prior_prob / fitted.useful_bad.prior_prob - 14.0).abs() < 1e-12);
        assert!(
            (fitted.useful.prior_prob
                + fitted.useful_bad.prior_prob
                + fitted.abandoned.prior_prob
                + fitted.zombie.prior_prob
                - 1.0)
                .abs()
                < 1e-12
        );
        let mut without_prior_changes = report.candidate_priors.clone();
        without_prior_changes.classes.useful.prior_prob = model.priors.classes.useful.prior_prob;
        without_prior_changes.classes.useful_bad.prior_prob =
            model.priors.classes.useful_bad.prior_prob;
        without_prior_changes.classes.abandoned.prior_prob =
            model.priors.classes.abandoned.prior_prob;
        without_prior_changes.classes.zombie.prior_prob = model.priors.classes.zombie.prior_prob;
        assert_eq!(
            serde_json::to_value(&without_prior_changes).unwrap(),
            serde_json::to_value(&model.priors).unwrap()
        );
        assert_eq!(
            serde_json::to_value(&report.incumbent_priors).unwrap(),
            serde_json::to_value(&model.priors).unwrap()
        );
        assert_eq!(
            configuration_fingerprint(&model, &policy).unwrap(),
            fingerprint
        );
        let metrics = report.holdout.paired_metrics.as_ref().unwrap();
        let log_loss =
            |probability: f64| -0.75 * probability.ln() - 0.25 * (1.0 - probability).ln();
        assert!((metrics.baseline.log_loss - log_loss(0.25)).abs() < 1e-10);
        assert!((metrics.candidate.log_loss - log_loss(expected)).abs() < 1e-10);
        assert_eq!(
            report.comparison_outcome,
            RefitComparisonOutcome::LowerPairedLogLoss
        );
        assert_eq!(report.holdout.coverage.paired_count, 20);
        assert_eq!(
            report.holdout.baseline.evaluated_at,
            report.holdout.candidate.evaluated_at
        );
    }

    #[test]
    fn refit_does_not_train_on_holdout_labels_and_reports_a_real_loss() {
        let training = snapshot_from(20, 100);
        let training_labels = refit_labels(&training, ReviewSplit::Training, 15, 5);
        let holdout = snapshot_from(20, 200);
        let useful_holdout = refit_labels(&holdout, ReviewSplit::Holdout, 5, 15);
        let abandoned_holdout = refit_labels(&holdout, ReviewSplit::Holdout, 15, 5);
        let model = refit_scorer();
        let fit = |labels: &ReviewLabels| {
            refit_and_evaluate(
                &training,
                &training_labels,
                &holdout,
                labels,
                &model,
                &policy(),
                &ReplayRefitConfig::default(),
            )
            .unwrap()
        };
        let lost = fit(&useful_holdout);
        let won = fit(&abandoned_holdout);
        assert_eq!(lost.version_id, won.version_id);
        assert_eq!(lost.candidate_priors_sha256, won.candidate_priors_sha256);
        assert_eq!(
            serde_json::to_value(&lost.candidate_priors).unwrap(),
            serde_json::to_value(&won.candidate_priors).unwrap()
        );
        assert_ne!(lost.holdout.labels_sha256, won.holdout.labels_sha256);
        assert_eq!(
            lost.comparison_outcome,
            RefitComparisonOutcome::HigherPairedLogLoss
        );
        assert!(
            lost.holdout
                .paired_metrics
                .unwrap()
                .candidate_minus_baseline
                .log_loss
                > 0.0
        );
        assert_eq!(
            won.comparison_outcome,
            RefitComparisonOutcome::LowerPairedLogLoss
        );
    }

    #[test]
    fn refit_refuses_capture_reuse_incarnation_overlap_and_malformed_reviews() {
        let training = snapshot_from(20, 100);
        let training_labels = refit_labels(&training, ReviewSplit::Training, 15, 5);
        let holdout = snapshot_from(20, 200);
        let holdout_labels = refit_labels(&holdout, ReviewSplit::Holdout, 10, 10);
        let model = refit_scorer();
        let reject = |train: &ReviewLabels, capture: &ReplaySnapshot, labels: &ReviewLabels| {
            assert!(refit_and_evaluate(
                &training,
                train,
                capture,
                labels,
                &model,
                &policy(),
                &ReplayRefitConfig::default(),
            )
            .is_err());
        };
        let reused = refit_labels(&training, ReviewSplit::Holdout, 10, 10);
        reject(&training_labels, &training, &reused);
        let mut renamed = training.clone();
        renamed.name.push_str("-a-different-file");
        let mut overlapping = refit_labels(&renamed, ReviewSplit::Holdout, 10, 10);
        overlapping.host_id = "a-different-declared-host".to_string();
        reject(&training_labels, &renamed, &overlapping);

        let mut wrong_split = training_labels.clone();
        wrong_split.split = ReviewSplit::Holdout;
        reject(&wrong_split, &holdout, &holdout_labels);
        let mut wrong_split = holdout_labels.clone();
        wrong_split.split = ReviewSplit::Training;
        reject(&training_labels, &holdout, &wrong_split);
        let mut corrupt = holdout.clone();
        corrupt.processes[0].cpu_percent += 1.0;
        reject(&training_labels, &corrupt, &holdout_labels);
        let mut missing_provenance = training_labels.clone();
        missing_provenance.processes[0].reviewer = None;
        reject(&missing_provenance, &holdout, &holdout_labels);
        let mut unknown_verdict = serde_json::to_value(&training_labels).unwrap();
        unknown_verdict["processes"][0]["verdict"] = serde_json::json!("unreviewed_guess");
        assert!(serde_json::from_value::<ReviewLabels>(unknown_verdict).is_err());
    }

    #[test]
    fn refit_unknowns_do_not_satisfy_class_or_total_support() {
        let training = snapshot_from(25, 100);
        let holdout = snapshot_from(20, 200);
        let model = refit_scorer();
        for (training_labels, holdout_labels) in [
            (
                refit_labels(&training, ReviewSplit::Training, 4, 16),
                refit_labels(&holdout, ReviewSplit::Holdout, 10, 10),
            ),
            (
                refit_labels(&training, ReviewSplit::Training, 5, 14),
                refit_labels(&holdout, ReviewSplit::Holdout, 10, 10),
            ),
            (
                refit_labels(&training, ReviewSplit::Training, 0, 0),
                refit_labels(&holdout, ReviewSplit::Holdout, 10, 10),
            ),
            (
                refit_labels(&training, ReviewSplit::Training, 15, 5),
                refit_labels(&holdout, ReviewSplit::Holdout, 4, 16),
            ),
        ] {
            let error = refit_and_evaluate(
                &training,
                &training_labels,
                &holdout,
                &holdout_labels,
                &model,
                &policy(),
                &ReplayRefitConfig::default(),
            )
            .unwrap_err();
            assert!(error.to_string().contains("unknown verdicts do not count"));
        }
    }

    #[test]
    fn refit_retains_unscored_holdout_coverage_without_claiming_improvement() {
        let training = snapshot_from(20, 100);
        let training_labels = refit_labels(&training, ReviewSplit::Training, 15, 5);
        let mut holdout = snapshot_from(10, 200);
        let unavailable = holdout
            .scoring_context
            .as_mut()
            .unwrap()
            .processes
            .get_mut(&200)
            .unwrap();
        unavailable.cgroup_role = None;
        unavailable.observations = None;
        unavailable.unavailable_reason =
            Some("capture did not obtain an identity-bound sample".to_string());
        let labels = refit_labels(&holdout, ReviewSplit::Holdout, 5, 5);
        let report = refit_and_evaluate(
            &training,
            &training_labels,
            &holdout,
            &labels,
            &refit_scorer(),
            &policy(),
            &ReplayRefitConfig::default(),
        )
        .unwrap();
        assert_eq!(
            report.comparison_outcome,
            RefitComparisonOutcome::InsufficientPairedSupport
        );
        assert_eq!(report.holdout.coverage.reviewed_count, 10);
        assert_eq!(report.holdout.coverage.paired_count, 9);
        assert_eq!(report.holdout.coverage.neither_scored_count, 1);
        assert_eq!(report.holdout.coverage.paired_abandoned_count, 4);
        assert!(report.holdout.paired_metrics.is_none());
        assert!(report.holdout.metrics_unavailable_reason.is_some());
    }

    #[test]
    fn refit_rejects_invalid_controls_and_zero_group_prior_mass() {
        let training = snapshot_from(20, 100);
        let training_labels = refit_labels(&training, ReviewSplit::Training, 15, 5);
        let holdout = snapshot_from(10, 200);
        let holdout_labels = refit_labels(&holdout, ReviewSplit::Holdout, 5, 5);
        for invalid in 0..7 {
            let mut config = ReplayRefitConfig::default();
            match invalid {
                0 => config.prior_strength = 0.0,
                1 => config.prior_strength = f64::INFINITY,
                2 => config.empirical_bayes.learning_rate = f64::NAN,
                3 => config.empirical_bayes.learning_rate = -1.0,
                4 => config.empirical_bayes.max_change_fraction = f64::NAN,
                5 => config.empirical_bayes.max_change_fraction = 1.1,
                _ => config.empirical_bayes.min_observations = 19,
            }
            assert!(
                refit_and_evaluate(
                    &training,
                    &training_labels,
                    &holdout,
                    &holdout_labels,
                    &refit_scorer(),
                    &policy(),
                    &config,
                )
                .is_err(),
                "invalid control {invalid}"
            );
        }
        let mut zero_group = refit_scorer();
        zero_group.priors.classes.abandoned.prior_prob = 0.0;
        zero_group.priors.classes.zombie.prior_prob = 0.0;
        zero_group.priors.classes.useful.prior_prob = 0.9;
        zero_group.priors.classes.useful_bad.prior_prob = 0.1;
        assert!(refit_and_evaluate(
            &training,
            &training_labels,
            &holdout,
            &holdout_labels,
            &zero_group,
            &policy(),
            &ReplayRefitConfig::default(),
        )
        .unwrap_err()
        .to_string()
        .contains("positive prior mass"));
    }

    #[test]
    fn refit_with_learning_disabled_preserves_the_exact_incumbent() {
        let training = snapshot_from(20, 100);
        let training_labels = refit_labels(&training, ReviewSplit::Training, 15, 5);
        let holdout = snapshot_from(10, 200);
        let labels = refit_labels(&holdout, ReviewSplit::Holdout, 5, 5);
        let mut config = ReplayRefitConfig::default();
        config.empirical_bayes.learning_rate = 0.0;
        let report = refit_and_evaluate(
            &training,
            &training_labels,
            &holdout,
            &labels,
            &refit_scorer(),
            &policy(),
            &config,
        )
        .unwrap();
        assert_eq!(
            report.incumbent_priors_sha256,
            report.candidate_priors_sha256
        );
        assert_eq!(
            report.holdout.baseline.configuration_sha256,
            report.holdout.candidate.configuration_sha256
        );
        assert_eq!(
            report.comparison_outcome,
            RefitComparisonOutcome::EqualPairedLogLoss
        );
        assert!(!report.empirical_bayes.has_changes);
    }

    #[cfg(unix)]
    #[test]
    fn refit_artifacts_are_loadable_private_and_never_replace_existing_outputs() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let training = snapshot_from(20, 100);
        let training_labels = refit_labels(&training, ReviewSplit::Training, 15, 5);
        let holdout = snapshot_from(10, 200);
        let labels = refit_labels(&holdout, ReviewSplit::Holdout, 5, 5);
        let report = refit_and_evaluate(
            &training,
            &training_labels,
            &holdout,
            &labels,
            &refit_scorer(),
            &policy(),
            &ReplayRefitConfig::default(),
        )
        .unwrap();
        let directory = evidence_dir("refit-artifacts");
        let output = directory.join("candidate");
        let active_config = directory.join("incumbent-config");
        let artifacts = write_refit_artifacts(&output, &report, &active_config).unwrap();
        let priors_bytes = std::fs::read(&artifacts.priors_path).unwrap();
        let report_bytes = std::fs::read(&artifacts.report_path).unwrap();
        let loaded: Priors = serde_json::from_slice(&priors_bytes).unwrap();
        pt_config::validate::validate_priors(&loaded).unwrap();
        assert_eq!(
            canonical_sha256(&loaded).unwrap(),
            report.candidate_priors_sha256
        );
        assert_eq!(
            artifacts.priors_file_sha256,
            hex::encode(Sha256::digest(&priors_bytes))
        );
        assert_eq!(
            artifacts.report_file_sha256,
            hex::encode(Sha256::digest(&report_bytes))
        );
        let saved_report: serde_json::Value = serde_json::from_slice(&report_bytes).unwrap();
        assert_eq!(saved_report["version_id"], report.version_id);
        assert_eq!(saved_report["scope"], "binary_class_prior_mass_only");
        assert_eq!(
            saved_report["incumbent_priors"],
            serde_json::to_value(&report.incumbent_priors).unwrap()
        );
        assert_eq!(
            std::fs::metadata(&output).unwrap().permissions().mode() & 0o777,
            0o700
        );
        for path in [&artifacts.priors_path, &artifacts.report_path] {
            assert_eq!(
                std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        assert!(write_refit_artifacts(&output, &report, &active_config).is_err());
        assert_eq!(std::fs::read(&artifacts.priors_path).unwrap(), priors_bytes);
        assert_eq!(std::fs::read(&artifacts.report_path).unwrap(), report_bytes);
        let alias = directory.join("alias");
        symlink(&output, &alias).unwrap();
        assert!(write_refit_artifacts(&alias, &report, &active_config).is_err());
        assert_eq!(std::fs::read(&artifacts.priors_path).unwrap(), priors_bytes);

        let mut changed = report.clone();
        changed.candidate_priors.classes.useful.prior_prob -= 0.01;
        changed.candidate_priors.classes.abandoned.prior_prob += 0.01;
        let invalid_output = directory.join("unverified-candidate");
        assert!(write_refit_artifacts(&invalid_output, &changed, &active_config).is_err());
        assert!(!invalid_output.exists());
    }

    #[cfg(unix)]
    #[test]
    fn refit_artifacts_cannot_activate_absent_or_aliased_configurations() {
        use std::os::unix::fs::symlink;

        let training = snapshot_from(20, 100);
        let training_labels = refit_labels(&training, ReviewSplit::Training, 15, 5);
        let holdout = snapshot_from(10, 200);
        let labels = refit_labels(&holdout, ReviewSplit::Holdout, 5, 5);
        let report = refit_and_evaluate(
            &training,
            &training_labels,
            &holdout,
            &labels,
            &refit_scorer(),
            &policy(),
            &ReplayRefitConfig::default(),
        )
        .unwrap();
        let directory = evidence_dir("refit-no-activation");
        let absent_config = directory.join("default-config");
        let error = write_refit_artifacts(&absent_config, &report, &absent_config).unwrap_err();
        assert!(error.to_string().contains("active configuration directory"));
        assert!(!absent_config.exists());

        // Construct a relative alias without changing the process-wide CWD,
        // which would interfere with other tests running concurrently.
        let current = std::env::current_dir().unwrap();
        let mut relative = PathBuf::new();
        for component in current.components() {
            if matches!(component, std::path::Component::Normal(_)) {
                relative.push("..");
            }
        }
        relative.push(absent_config.strip_prefix(Path::new("/")).unwrap());
        assert!(write_refit_artifacts(&relative, &report, &absent_config).is_err());
        assert!(!absent_config.exists());

        // Resolve the symlink before interpreting '..': alias/.. is the
        // target's parent, not the directory containing the symlink.
        let nested = directory.join("nested");
        std::fs::create_dir(&nested).unwrap();
        let real = nested.join("real");
        std::fs::create_dir(&real).unwrap();
        let ancestor_alias = directory.join("ancestor-alias");
        symlink(&real, &ancestor_alias).unwrap();
        let aliased_output = ancestor_alias.join("../symlink-config");
        let symlink_config = nested.join("symlink-config");
        assert!(write_refit_artifacts(&aliased_output, &report, &symlink_config).is_err());
        assert!(!symlink_config.exists());

        // This active-config alias is dangling during the prospective check.
        // Creating the output makes it resolvable; the inode check must refuse
        // before priors.json can activate the candidate on the next CLI run.
        let target = directory.join("dangling-target");
        let active_alias = directory.join("active-config-alias");
        symlink("dangling-target", &active_alias).unwrap();
        assert!(!active_alias.exists());
        let error = write_refit_artifacts(&target, &report, &active_alias).unwrap_err();
        assert!(error
            .to_string()
            .contains("aliases the active configuration"));
        assert!(target.is_dir());
        assert_eq!(std::fs::read_dir(&target).unwrap().count(), 0);
        assert!(!active_alias.join("priors.json").exists());

        // Exercise the same post-create protection when the test filesystem
        // supports case aliases (normally macOS, not a Linux case-sensitive FS).
        std::fs::create_dir(directory.join("CaseProbe")).unwrap();
        if directory.join("caseprobe").is_dir() {
            let case_output = directory.join("CaseConfig");
            let case_active = directory.join("caseconfig");
            assert!(write_refit_artifacts(&case_output, &report, &case_active).is_err());
            assert_eq!(std::fs::read_dir(&case_output).unwrap().count(), 0);
            assert!(!case_active.join("priors.json").exists());
        }
    }

    #[test]
    fn fingerprints_cover_loaded_priors_policy_signatures_and_learned_counts() {
        let original = scorer();
        let policy = policy();
        let fingerprint = configuration_fingerprint(&original, &policy).unwrap();
        let mut changed = original.clone();
        changed.priors.classes.useful.cpu_beta.alpha += 1.0;
        assert_ne!(
            configuration_fingerprint(&changed, &policy).unwrap(),
            fingerprint
        );
        let mut changed_policy = policy.clone();
        changed_policy.guardrails.min_process_age_seconds += 1;
        assert_ne!(
            configuration_fingerprint(&original, &changed_policy).unwrap(),
            fingerprint
        );
        let mut changed = original.clone();
        changed
            .signatures
            .add(
                SupervisorSignature::new("review-fixture", SupervisorCategory::Other)
                    .with_process_patterns(vec!["^worker$"]),
            )
            .unwrap();
        assert_ne!(
            configuration_fingerprint(&changed, &policy).unwrap(),
            fingerprint
        );
        let mut changed = original.clone();
        changed
            .decisions
            .record("worker", "worker --job", Verdict::Spare);
        assert_ne!(
            configuration_fingerprint(&changed, &policy).unwrap(),
            fingerprint
        );
        let mut changed = original;
        changed.fast_path.enabled = !changed.fast_path.enabled;
        assert_ne!(
            configuration_fingerprint(&changed, &policy).unwrap(),
            fingerprint
        );
    }

    #[test]
    fn refit_improvement_uses_production_scores_and_exports_only_bounded_prior_changes() {
        let training = snapshot_with_boot(20, "training-boot");
        let holdout = snapshot_with_boot(20, "holdout-boot");
        let training_labels = bounded_refit_labels(&training, ReviewSplit::Training, 10);
        let holdout_labels = bounded_refit_labels(&holdout, ReviewSplit::Holdout, 10);
        let model = neutral_refit_scorer(0.2);
        let original = serde_json::to_value(&model.priors).unwrap();
        let options = PriorRefitOptions::default();
        let report = refit_prior_mass(
            &training,
            &training_labels,
            &holdout,
            &holdout_labels,
            &model,
            &policy(),
            &options,
        )
        .unwrap();
        assert!(report.accepted, "{:?}", report.reasons);
        assert_eq!(report.status, PriorRefitStatus::Improved);
        assert!((report.candidate_prior_mass - 0.24).abs() < 1e-12);
        assert_eq!(report.training_search.len(), options.grid_points);
        let metrics = report.holdout.paired_metrics.as_ref().unwrap();
        let loss = |probability: f64| -0.5 * (probability.ln() + (1.0 - probability).ln());
        assert!((metrics.baseline.log_loss - loss(0.2)).abs() < 1e-12);
        assert!((metrics.candidate.log_loss - loss(0.24)).abs() < 1e-12);
        assert_eq!(metrics.sample_count, 20);
        for process in &report.holdout.processes {
            assert!((process.baseline_probability.unwrap() - 0.2).abs() < 1e-12);
            assert!((process.candidate_probability.unwrap() - 0.24).abs() < 1e-12);
        }
        for comparison in [&report.training, &report.holdout] {
            assert_eq!(comparison.evaluated_at, report.evaluated_at);
            assert_eq!(comparison.baseline.evaluated_at, report.evaluated_at);
            assert_eq!(comparison.candidate.evaluated_at, report.evaluated_at);
            assert_eq!(
                comparison.baseline.configuration_sha256,
                report.incumbent_configuration_sha256
            );
            assert_eq!(
                comparison.candidate.configuration_sha256,
                report.candidate_configuration_sha256
            );
        }
        let mut candidate = serde_json::to_value(&report.candidate_priors).unwrap();
        let mut total = 0.0;
        for class in ["useful", "useful_bad", "abandoned", "zombie"] {
            let before = original["classes"][class]["prior_prob"].as_f64().unwrap();
            let after = candidate["classes"][class]["prior_prob"].as_f64().unwrap();
            assert!((after - before).abs() <= options.max_change_fraction * before + 1e-12);
            total += after;
            candidate["classes"][class]["prior_prob"] =
                original["classes"][class]["prior_prob"].clone();
        }
        assert!((total - 1.0).abs() < 1e-12);
        assert_eq!(
            candidate, original,
            "all non-probability parameters stay fixed"
        );
        assert!(
            (report.candidate_priors.classes.useful.prior_prob
                / report.candidate_priors.classes.useful_bad.prior_prob
                - 3.0)
                .abs()
                < 1e-12
        );
        assert!(
            (report.candidate_priors.classes.abandoned.prior_prob
                / report.candidate_priors.classes.zombie.prior_prob
                - 3.0)
                .abs()
                < 1e-12
        );
        let restored: Priors =
            serde_json::from_slice(&serde_json::to_vec(&report.candidate_priors).unwrap()).unwrap();
        pt_config::validate::validate_priors(&restored).unwrap();
        assert_eq!(serde_json::to_value(&model.priors).unwrap(), original);
    }

    #[test]
    fn refit_reports_holdout_loss_without_using_holdout_labels_for_selection() {
        let training = snapshot_with_boot(30, "training-boot");
        let holdout = snapshot_with_boot(30, "holdout-boot");
        let training_labels = bounded_refit_labels(&training, ReviewSplit::Training, 15);
        let model = neutral_refit_scorer(0.2);
        let fit = |useful_count| {
            refit_prior_mass(
                &training,
                &training_labels,
                &holdout,
                &bounded_refit_labels(&holdout, ReviewSplit::Holdout, useful_count),
                &model,
                &policy(),
                &PriorRefitOptions::default(),
            )
            .unwrap()
        };
        let improvement = fit(15);
        let loss = fit(25);
        assert!(improvement.accepted);
        assert!(!loss.accepted);
        assert_eq!(loss.status, PriorRefitStatus::Rejected);
        assert!(
            loss.holdout
                .paired_metrics
                .as_ref()
                .unwrap()
                .candidate_minus_baseline
                .log_loss
                > 0.0
        );
        assert_eq!(loss.candidate_prior_mass, improvement.candidate_prior_mass);
        assert_eq!(
            serde_json::to_value(&loss.candidate_priors).unwrap(),
            serde_json::to_value(&improvement.candidate_priors).unwrap()
        );
        assert_eq!(
            serde_json::to_value(&loss.training_search).unwrap(),
            serde_json::to_value(&improvement.training_search).unwrap()
        );
        assert!(loss
            .reasons
            .iter()
            .any(|reason| reason.contains("held-out log loss")));
    }

    #[test]
    fn refit_keeps_incumbent_when_training_is_optimal_or_change_is_disabled() {
        let training = snapshot_with_boot(20, "training-boot");
        let holdout = snapshot_with_boot(20, "holdout-boot");
        for (mass, max_change) in [(0.5, 0.2), (0.2, 0.0)] {
            let model = neutral_refit_scorer(mass);
            let report = refit_prior_mass(
                &training,
                &bounded_refit_labels(&training, ReviewSplit::Training, 10),
                &holdout,
                &bounded_refit_labels(&holdout, ReviewSplit::Holdout, 10),
                &model,
                &policy(),
                &PriorRefitOptions {
                    max_change_fraction: max_change,
                    ..Default::default()
                },
            )
            .unwrap();
            assert_eq!(report.status, PriorRefitStatus::Unchanged);
            assert!(!report.accepted);
            assert_eq!(report.candidate_prior_mass, report.incumbent_prior_mass);
            assert_eq!(
                report.candidate_configuration_sha256,
                report.incumbent_configuration_sha256
            );
            assert_eq!(
                serde_json::to_value(&report.candidate_priors).unwrap(),
                serde_json::to_value(&model.priors).unwrap()
            );
            assert_eq!(
                report
                    .holdout
                    .paired_metrics
                    .unwrap()
                    .candidate_minus_baseline
                    .log_loss,
                0.0
            );
        }
    }

    #[test]
    fn refit_rejects_new_high_useful_scores_even_when_heldout_log_loss_improves() {
        let training = snapshot_with_boot(20, "training-boot");
        let mut holdout = snapshot_with_boot(20, "holdout-boot");
        holdout.deep_signals.insert(
            100,
            DeepSignalRecord {
                net_active: Some(true),
                io_active: None,
            },
        );
        let mut model = neutral_refit_scorer(0.2);
        // The tempered network Bayes factor is sqrt((49/64)/(1/16))=3.5.
        // That useful holdout row moves from 7/15 to 21/40, crossing 0.5.
        for class in [
            &mut model.priors.classes.useful,
            &mut model.priors.classes.useful_bad,
        ] {
            class.net_beta = crate::config::priors::BetaParams::new(1.0, 15.0);
        }
        for class in [
            &mut model.priors.classes.abandoned,
            &mut model.priors.classes.zombie,
        ] {
            class.net_beta = crate::config::priors::BetaParams::new(49.0, 15.0);
        }
        let report = refit_prior_mass(
            &training,
            &bounded_refit_labels(&training, ReviewSplit::Training, 10),
            &holdout,
            &bounded_refit_labels(&holdout, ReviewSplit::Holdout, 10),
            &model,
            &policy(),
            &PriorRefitOptions::default(),
        )
        .unwrap();
        assert_eq!(report.status, PriorRefitStatus::Rejected);
        assert!(!report.accepted);
        assert!(
            report
                .holdout
                .paired_metrics
                .as_ref()
                .unwrap()
                .candidate_minus_baseline
                .log_loss
                < 0.0
        );
        assert_eq!(report.holdout_safeguards.newly_high_scoring_useful, 1);
        let useful = &report.holdout.processes[0];
        assert!((useful.baseline_probability.unwrap() - 7.0 / 15.0).abs() < 1e-12);
        assert!((useful.candidate_probability.unwrap() - 21.0 / 40.0).abs() < 1e-12);
        assert!(report
            .reasons
            .iter()
            .any(|reason| reason.contains("reviewed useful")));
    }

    #[test]
    fn refit_rejects_capture_leakage_weak_identity_and_wrong_split() {
        let training = snapshot_with_boot(20, "training-boot");
        let holdout = snapshot_with_boot(20, "holdout-boot");
        let training_labels = bounded_refit_labels(&training, ReviewSplit::Training, 10);
        let model = neutral_refit_scorer(0.2);
        let fit = |capture: &ReplaySnapshot, labels: &ReviewLabels| {
            refit_prior_mass(
                &training,
                &training_labels,
                capture,
                labels,
                &model,
                &policy(),
                &PriorRefitOptions::default(),
            )
        };
        let duplicate_labels = bounded_refit_labels(&training, ReviewSplit::Holdout, 10);
        assert!(fit(&training, &duplicate_labels)
            .unwrap_err()
            .to_string()
            .contains("same capture"));

        let mut repeated = training.clone();
        repeated.name = "different-name-same-processes".to_string();
        let mut repeated_labels = bounded_refit_labels(&repeated, ReviewSplit::Holdout, 10);
        repeated_labels.host_id = "renamed-host".to_string();
        assert!(fit(&repeated, &repeated_labels)
            .unwrap_err()
            .to_string()
            .contains("share a process incarnation"));

        let wrong_split = bounded_refit_labels(&holdout, ReviewSplit::Training, 10);
        assert!(fit(&holdout, &wrong_split).is_err());
        let mut stale = bounded_refit_labels(&holdout, ReviewSplit::Holdout, 10);
        stale.snapshot_sha256 = training_labels.snapshot_sha256.clone();
        assert!(fit(&holdout, &stale).is_err());

        for boot in [None, Some("unknown"), Some("different-boot")] {
            let mut weak = holdout.clone();
            weak.context.boot_id = boot.map(String::from);
            assert!(fit(
                &weak,
                &bounded_refit_labels(&weak, ReviewSplit::Holdout, 10)
            )
            .is_err());
        }
        let mut weak = holdout;
        weak.scoring_context
            .as_mut()
            .unwrap()
            .processes
            .get_mut(&100)
            .unwrap()
            .identity
            .quality = IdentityQuality::NoBootId;
        assert!(fit(
            &weak,
            &bounded_refit_labels(&weak, ReviewSplit::Holdout, 10)
        )
        .is_err());
    }

    #[test]
    fn refit_requires_scored_class_support_and_valid_bounded_options() {
        let training = snapshot_with_boot(10, "training-boot");
        let holdout = snapshot_with_boot(10, "holdout-boot");
        let model = neutral_refit_scorer(0.2);
        let fit = |useful_count, options: &PriorRefitOptions, selected_policy: &Policy| {
            refit_prior_mass(
                &training,
                &bounded_refit_labels(&training, ReviewSplit::Training, useful_count),
                &holdout,
                &bounded_refit_labels(&holdout, ReviewSplit::Holdout, 5),
                &model,
                selected_policy,
                options,
            )
        };
        assert!(fit(6, &PriorRefitOptions::default(), &policy()).is_err());
        let mut protected = policy();
        protected.guardrails.never_kill_pid.push(100);
        assert!(fit(5, &PriorRefitOptions::default(), &protected).is_err());
        for maximum in [f64::NAN, f64::INFINITY, -0.1, 0.51] {
            assert!(fit(
                5,
                &PriorRefitOptions {
                    max_change_fraction: maximum,
                    ..Default::default()
                },
                &policy()
            )
            .is_err());
        }
        for grid in [0, 1, 2, 20, 103] {
            assert!(fit(
                5,
                &PriorRefitOptions {
                    grid_points: grid,
                    ..Default::default()
                },
                &policy()
            )
            .is_err());
        }
        for minimum in [0, 4, 6] {
            assert!(fit(
                5,
                &PriorRefitOptions {
                    min_labels_per_class: minimum,
                    ..Default::default()
                },
                &policy()
            )
            .is_err());
        }
        for threshold in [f64::NAN, 0.0, 1.0] {
            assert!(fit(
                5,
                &PriorRefitOptions {
                    probability_threshold: threshold,
                    ..Default::default()
                },
                &policy()
            )
            .is_err());
        }
    }

    #[test]
    fn refit_safeguards_preserve_protected_and_unreviewed_coverage() {
        let snapshot = snapshot(22);
        let mut labels = bounded_refit_labels(&snapshot, ReviewSplit::Holdout, 10);
        labels.processes[21] = ProcessReview::unreviewed(&snapshot.processes[21]);
        let model = neutral_refit_scorer(0.2);
        let mut policy = policy();
        policy.guardrails.never_kill_pid.push(100);
        let mut report =
            evaluate_pair(&snapshot, &labels, &model, &policy, &model, &policy).unwrap();
        assert!(refit_safeguards(&report, 0.5).passed);
        report.processes[0].candidate_status = ReplayScoreStatus::Scored;
        report.processes[0].candidate_probability = Some(0.8);
        report.processes[21].candidate_status = ReplayScoreStatus::Unavailable;
        report.processes[21].candidate_probability = None;
        let safeguards = refit_safeguards(&report, 0.5);
        assert!(!safeguards.passed);
        assert_eq!(safeguards.status_changes, 2);
        assert_eq!(safeguards.protected_status_changes, 1);
        assert_eq!(safeguards.protected_useful_status_changes, 1);
        assert_eq!(safeguards.newly_high_scoring_useful, 1);
    }
}
