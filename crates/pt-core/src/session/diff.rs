//! Differential scanning: compare two session snapshots and classify changes.
//!
//! Produces a structured delta (new, resolved, changed, unchanged) that
//! downstream commands can use for incremental display and agent diffs.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};

use super::snapshot_persist::{PersistedInference, PersistedProcess};

// ---------------------------------------------------------------------------
// Delta types
// ---------------------------------------------------------------------------

/// Classification of how a candidate changed between snapshots.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeltaKind {
    /// Present only in the newer snapshot.
    New,
    /// Absent from newer observations; a filtered snapshot does not prove exit.
    Resolved,
    /// Present in both but inference, action, or lifecycle changed.
    Changed,
    /// Present in both, effectively the same.
    Unchanged,
}

/// A single process delta entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessDelta {
    pub pid: u32,
    pub start_id: String,
    pub kind: DeltaKind,
    /// Temporal continuity/lifecycle metadata for this identity match.
    pub lifecycle: LifecycleDelta,
    /// Previous inference (if present in old snapshot).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old_inference: Option<InferenceSummary>,
    /// Current inference (if present in new snapshot).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_inference: Option<InferenceSummary>,
    /// Score drift (new - old), if both present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub score_drift: Option<i64>,
    /// Classification changed.
    pub classification_changed: bool,
    /// Worsened (score increased = more suspicious).
    pub worsened: bool,
    /// Improved (score decreased = less suspicious).
    pub improved: bool,
}

/// High-level lifecycle transition inferred across snapshots.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LifecycleTransition {
    Appeared,
    Resolved,
    Stable,
    NewlyOrphaned,
    LongOrphaned,
    Reparented,
    OwnershipChanged,
    StateChanged,
    Multiple,
}

/// Continuity metadata attached to a process delta.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LifecycleDelta {
    pub transition: LifecycleTransition,
    pub continuity_confidence: f64,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signals: Vec<String>,
}

/// Compact inference summary for delta display.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InferenceSummary {
    pub classification: String,
    pub score: u32,
    pub recommended_action: String,
    pub posterior_abandoned: f64,
    pub posterior_zombie: f64,
}

impl From<&PersistedInference> for InferenceSummary {
    fn from(inf: &PersistedInference) -> Self {
        Self {
            classification: inf.classification.clone(),
            score: inf.score,
            recommended_action: inf.recommended_action.clone(),
            posterior_abandoned: inf.posterior_abandoned,
            posterior_zombie: inf.posterior_zombie,
        }
    }
}

/// Complete session diff result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionDiff {
    pub old_session_id: String,
    pub new_session_id: String,
    pub generated_at: String,
    /// Per-process deltas.
    pub deltas: Vec<ProcessDelta>,
    /// Summary counts.
    pub summary: DiffSummary,
}

/// Aggregate diff statistics.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DiffSummary {
    pub total_old: usize,
    pub total_new: usize,
    /// A missing native birth on either side prevents lifecycle comparisons for that PID.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub unverified_pids: BTreeSet<u32>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub decision_skipped_pids: BTreeSet<u32>,
    pub new_count: usize,
    pub resolved_count: usize,
    pub changed_count: usize,
    pub unchanged_count: usize,
    pub worsened_count: usize,
    pub improved_count: usize,
}

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

/// Thresholds for classifying changes.
#[derive(Debug, Clone)]
pub struct DiffConfig {
    /// Unscored PIDs on either side cannot establish a change in candidacy.
    pub decision_skipped_pids: BTreeSet<u32>,
    /// Minimum absolute score drift to classify as "changed" (vs unchanged).
    pub score_drift_threshold: u32,
    /// Always treat classification changes as "changed" regardless of score.
    pub always_flag_classification_change: bool,
}

impl Default for DiffConfig {
    fn default() -> Self {
        Self {
            decision_skipped_pids: BTreeSet::new(),
            score_drift_threshold: 5,
            always_flag_classification_change: true,
        }
    }
}

// ---------------------------------------------------------------------------
// Core diff algorithm
// ---------------------------------------------------------------------------

/// A whole PID is incomparable when either snapshot lacks its birth. Keeping
/// only the stronger side would turn unknown continuity into an arrival or exit.
pub fn unverified_comparison_pids<'a>(
    observations: impl Iterator<Item = (u32, &'a str)>,
) -> BTreeSet<u32> {
    observations
        .filter_map(|(pid, raw)| {
            pt_common::StartId::is_unverified_observation_for(raw, pid).then_some(pid)
        })
        .collect()
}

/// Compute the diff between two session snapshots.
///
/// `old_procs` / `old_inferences` are from the baseline session.
/// `new_procs` / `new_inferences` are from the current session.
pub fn compute_diff(
    old_session_id: &str,
    new_session_id: &str,
    old_procs: &[PersistedProcess],
    old_inferences: &[PersistedInference],
    new_procs: &[PersistedProcess],
    new_inferences: &[PersistedInference],
    config: &DiffConfig,
) -> SessionDiff {
    let unverified_pids = unverified_comparison_pids(
        old_procs
            .iter()
            .chain(new_procs)
            .map(|p| (p.pid, p.start_id.as_str())),
    );
    // Build lookup maps by identity key.
    let old_proc_map: HashMap<&str, &PersistedProcess> =
        old_procs.iter().map(|p| (p.start_id.as_str(), p)).collect();
    let new_proc_map: HashMap<&str, &PersistedProcess> =
        new_procs.iter().map(|p| (p.start_id.as_str(), p)).collect();

    let old_inf_map: HashMap<&str, &PersistedInference> = old_inferences
        .iter()
        .map(|i| (i.start_id.as_str(), i))
        .collect();
    let new_inf_map: HashMap<&str, &PersistedInference> = new_inferences
        .iter()
        .map(|i| (i.start_id.as_str(), i))
        .collect();

    let mut deltas = Vec::new();

    // Processes in new snapshot: either New or Changed/Unchanged.
    for (key, new_proc) in &new_proc_map {
        if unverified_pids.contains(&new_proc.pid)
            || config.decision_skipped_pids.contains(&new_proc.pid)
        {
            continue;
        }
        let new_inf = new_inf_map.get(key);
        let old_inf = old_inf_map.get(key);

        if old_proc_map.contains_key(key) {
            // Present in both snapshots.
            let old_proc = old_proc_map[key];
            let delta = classify_change(
                old_proc,
                new_proc,
                old_inf.copied(),
                new_inf.copied(),
                config,
            );
            deltas.push(delta);
        } else {
            // New process.
            deltas.push(ProcessDelta {
                pid: new_proc.pid,
                start_id: new_proc.start_id.clone(),
                kind: DeltaKind::New,
                lifecycle: LifecycleDelta {
                    transition: LifecycleTransition::Appeared,
                    continuity_confidence: 1.0,
                    reason: "present only in newer snapshot".to_string(),
                    signals: vec!["new_process".to_string()],
                },
                old_inference: None,
                new_inference: new_inf.map(|i| InferenceSummary::from(*i)),
                score_drift: None,
                classification_changed: false,
                worsened: false,
                improved: false,
            });
        }
    }

    // Processes only in old snapshot: Resolved.
    for (key, old_proc) in &old_proc_map {
        if !unverified_pids.contains(&old_proc.pid)
            && !config.decision_skipped_pids.contains(&old_proc.pid)
            && !new_proc_map.contains_key(key)
        {
            let old_inf = old_inf_map.get(key);
            deltas.push(ProcessDelta {
                pid: old_proc.pid,
                start_id: old_proc.start_id.clone(),
                kind: DeltaKind::Resolved,
                lifecycle: LifecycleDelta {
                    transition: LifecycleTransition::Resolved,
                    continuity_confidence: 1.0,
                    reason: "absent from newer observations; this does not establish process exit"
                        .to_string(),
                    signals: vec!["absent_from_current_observations".to_string()],
                },
                old_inference: old_inf.map(|i| InferenceSummary::from(*i)),
                new_inference: None,
                score_drift: None,
                classification_changed: false,
                worsened: false,
                improved: false,
            });
        }
    }

    // Sort deterministically:
    // 1) kind priority (New, Changed, Unchanged, Resolved)
    // 2) stable identity key (start_id)
    // 3) pid as final tie-breaker.
    deltas.sort_by(|a, b| {
        delta_kind_rank(a.kind)
            .cmp(&delta_kind_rank(b.kind))
            .then_with(|| a.start_id.cmp(&b.start_id))
            .then_with(|| a.pid.cmp(&b.pid))
    });

    // Compute summary in a single pass.
    let mut summary = DiffSummary {
        total_old: old_procs.len(),
        total_new: new_procs.len(),
        unverified_pids,
        decision_skipped_pids: config.decision_skipped_pids.clone(),
        new_count: 0,
        resolved_count: 0,
        changed_count: 0,
        unchanged_count: 0,
        worsened_count: 0,
        improved_count: 0,
    };
    for delta in &deltas {
        match delta.kind {
            DeltaKind::New => summary.new_count += 1,
            DeltaKind::Resolved => summary.resolved_count += 1,
            DeltaKind::Changed => summary.changed_count += 1,
            DeltaKind::Unchanged => summary.unchanged_count += 1,
        }
        if delta.worsened {
            summary.worsened_count += 1;
        }
        if delta.improved {
            summary.improved_count += 1;
        }
    }

    SessionDiff {
        old_session_id: old_session_id.to_string(),
        new_session_id: new_session_id.to_string(),
        generated_at: chrono::Utc::now().to_rfc3339(),
        deltas,
        summary,
    }
}

#[inline]
fn delta_kind_rank(kind: DeltaKind) -> u8 {
    match kind {
        DeltaKind::New => 0,
        DeltaKind::Changed => 1,
        DeltaKind::Unchanged => 2,
        DeltaKind::Resolved => 3,
    }
}

fn classify_change(
    old_proc: &PersistedProcess,
    new_proc: &PersistedProcess,
    old_inf: Option<&PersistedInference>,
    new_inf: Option<&PersistedInference>,
    config: &DiffConfig,
) -> ProcessDelta {
    let (score_drift, classification_changed) = match (old_inf, new_inf) {
        (Some(old), Some(new)) => {
            let drift = new.score as i64 - old.score as i64;
            let class_changed = old.classification != new.classification;
            (Some(drift), class_changed)
        }
        _ => (None, false),
    };

    let action_or_evidence_changed = match (old_inf, new_inf) {
        (Some(old), Some(new)) => old.recommended_action != new.recommended_action,
        (None, None) => false,
        _ => true,
    };
    // A transition must remain visible even when the posterior is unchanged.
    // Repeated observation of PPID 1 is continuity, not a new lifecycle change.
    let lifecycle_changed = old_proc.ppid != new_proc.ppid
        || old_proc.uid != new_proc.uid
        || old_proc.state != new_proc.state
        || old_proc.identity_quality != new_proc.identity_quality;
    let is_changed = action_or_evidence_changed
        || lifecycle_changed
        || classification_changed && config.always_flag_classification_change
        || score_drift
            .map(|d| d.unsigned_abs() as u32 >= config.score_drift_threshold)
            .unwrap_or(false);

    let worsened = score_drift.map(|d| d > 0).unwrap_or(false) && is_changed;
    let improved = score_drift.map(|d| d < 0).unwrap_or(false) && is_changed;

    ProcessDelta {
        pid: new_proc.pid,
        start_id: new_proc.start_id.clone(),
        kind: if is_changed {
            DeltaKind::Changed
        } else {
            DeltaKind::Unchanged
        },
        lifecycle: classify_lifecycle(old_proc, new_proc),
        old_inference: old_inf.map(InferenceSummary::from),
        new_inference: new_inf.map(InferenceSummary::from),
        score_drift,
        classification_changed,
        worsened,
        improved,
    }
}

fn classify_lifecycle(old_proc: &PersistedProcess, new_proc: &PersistedProcess) -> LifecycleDelta {
    let mut signals = Vec::new();

    if old_proc.ppid != 1 && new_proc.ppid == 1 {
        signals.push("newly_orphaned".to_string());
    } else if old_proc.ppid == 1 && new_proc.ppid == 1 {
        signals.push("long_orphaned".to_string());
    } else if old_proc.ppid != new_proc.ppid {
        signals.push("parent_transition".to_string());
    }

    if old_proc.uid != new_proc.uid {
        signals.push("ownership_transition".to_string());
    }

    if old_proc.state != new_proc.state {
        signals.push("state_transition".to_string());
    }

    if old_proc.identity_quality != new_proc.identity_quality {
        signals.push("identity_quality_transition".to_string());
    }

    let transition = if signals.is_empty() {
        LifecycleTransition::Stable
    } else if signals.len() > 1 {
        LifecycleTransition::Multiple
    } else {
        match signals[0].as_str() {
            "newly_orphaned" => LifecycleTransition::NewlyOrphaned,
            "long_orphaned" => LifecycleTransition::LongOrphaned,
            "parent_transition" => LifecycleTransition::Reparented,
            "ownership_transition" => LifecycleTransition::OwnershipChanged,
            "state_transition" => LifecycleTransition::StateChanged,
            _ => LifecycleTransition::Stable,
        }
    };

    LifecycleDelta {
        transition,
        continuity_confidence: estimate_continuity_confidence(old_proc, new_proc),
        reason: build_lifecycle_reason(old_proc, new_proc, &signals),
        signals,
    }
}

fn estimate_continuity_confidence(old_proc: &PersistedProcess, new_proc: &PersistedProcess) -> f64 {
    let mut confidence: f64 = 0.75;

    if old_proc.pid == new_proc.pid {
        confidence += 0.15;
    } else {
        confidence -= 0.2;
    }

    if old_proc.uid == new_proc.uid {
        confidence += 0.05;
    } else {
        confidence -= 0.1;
    }

    if old_proc.comm == new_proc.comm {
        confidence += 0.03;
    } else {
        confidence -= 0.05;
    }

    if old_proc.identity_quality == new_proc.identity_quality {
        confidence += 0.02;
    }

    confidence.clamp(0.0, 1.0)
}

fn build_lifecycle_reason(
    old_proc: &PersistedProcess,
    new_proc: &PersistedProcess,
    signals: &[String],
) -> String {
    if signals.is_empty() {
        return format!(
            "stable continuity via start_id match; pid {} unchanged and no lifecycle transition detected",
            new_proc.pid
        );
    }

    let mut fragments = Vec::new();
    for signal in signals {
        match signal.as_str() {
            "newly_orphaned" => fragments.push(format!(
                "PPID {} -> {} (newly orphaned)",
                old_proc.ppid, new_proc.ppid
            )),
            "long_orphaned" => fragments.push("PPID remained 1 across both snapshots".to_string()),
            "parent_transition" => {
                fragments.push(format!("PPID {} -> {}", old_proc.ppid, new_proc.ppid))
            }
            "ownership_transition" => {
                fragments.push(format!("UID {} -> {}", old_proc.uid, new_proc.uid))
            }
            "state_transition" => {
                fragments.push(format!("state {} -> {}", old_proc.state, new_proc.state))
            }
            "identity_quality_transition" => fragments.push(format!(
                "identity quality {} -> {}",
                old_proc.identity_quality, new_proc.identity_quality
            )),
            _ => {}
        }
    }

    format!("matched by start_id continuity; {}", fragments.join(", "))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn proc(pid: u32, start_id: &str) -> PersistedProcess {
        PersistedProcess {
            pid,
            ppid: 1,
            uid: 1000,
            start_id: start_id.to_string(),
            comm: "test".to_string(),
            cmd: "test cmd".to_string(),
            state: "S".to_string(),
            start_time_unix: 1700000000,
            elapsed_secs: 100,
            identity_quality: "Full".to_string(),
        }
    }

    #[test]
    fn decisions_skipped_on_either_side_do_not_create_lifecycle_changes() {
        let old = vec![proc(1, "b:88:1"), proc(2, "b:88:2")];
        let new = vec![proc(3, "b:88:3"), proc(4, "b:88:4")];
        let config = DiffConfig {
            decision_skipped_pids: [1, 3].into_iter().collect(),
            ..Default::default()
        };
        let diff = compute_diff("old", "new", &old, &[], &new, &[], &config);
        assert_eq!(
            diff.summary.decision_skipped_pids,
            config.decision_skipped_pids
        );
        assert_eq!(diff.summary.resolved_count, 1);
        assert_eq!(diff.summary.new_count, 1);
        assert!(diff.deltas.iter().all(|d| [2, 4].contains(&d.pid)));
    }

    #[test]
    fn unavailable_birth_does_not_assert_a_lifecycle_change_for_either_side() {
        let tag = pt_common::StartId::unverified(42);
        let old = vec![proc(42, &tag.0), proc(43, "boot:15:43")];
        for other in [&tag.0[..], "boot:20:42"] {
            let new = vec![proc(42, other), proc(44, "boot:22:44")];
            for (base, current) in [(&old, &new), (&new, &old)] {
                let diff = compute_diff(
                    "base",
                    "current",
                    base,
                    &[],
                    current,
                    &[],
                    &DiffConfig::default(),
                );
                assert_eq!(diff.summary.unverified_pids, BTreeSet::from([42]));
                assert_eq!((diff.summary.total_old, diff.summary.total_new), (2, 2));
                assert_eq!(
                    (diff.summary.new_count, diff.summary.resolved_count),
                    (1, 1)
                );
                assert!(diff.deltas.iter().all(|delta| delta.pid != 42));
            }
        }
    }

    fn inf(pid: u32, start_id: &str, class: &str, score: u32, action: &str) -> PersistedInference {
        PersistedInference {
            pid,
            start_id: start_id.to_string(),
            classification: class.to_string(),
            posterior_useful: 0.1,
            posterior_useful_bad: 0.1,
            posterior_abandoned: if class == "abandoned" { 0.7 } else { 0.1 },
            posterior_zombie: if class == "zombie" { 0.7 } else { 0.1 },
            confidence: "high".to_string(),
            recommended_action: action.to_string(),
            score,
            evidence_ledger: None,
            blast_radius_risk_level: None,
            blast_radius_total_affected: None,
            provenance_evidence_completeness: None,
            provenance_score_terms: Vec::new(),
            provenance_log_odds_shift: None,
        }
    }

    #[test]
    fn test_empty_diff() {
        let diff = compute_diff("s1", "s2", &[], &[], &[], &[], &DiffConfig::default());
        assert_eq!(diff.summary.total_old, 0);
        assert_eq!(diff.summary.total_new, 0);
        assert!(diff.deltas.is_empty());
    }

    #[test]
    fn test_self_diff_all_unchanged() {
        let procs = vec![proc(1, "a:1:1"), proc(2, "a:2:2")];
        let infs = vec![
            inf(1, "a:1:1", "useful", 10, "keep"),
            inf(2, "a:2:2", "useful", 15, "keep"),
        ];
        let diff = compute_diff(
            "s1",
            "s1",
            &procs,
            &infs,
            &procs,
            &infs,
            &DiffConfig::default(),
        );
        assert_eq!(diff.summary.unchanged_count, 2);
        assert_eq!(diff.summary.new_count, 0);
        assert_eq!(diff.summary.resolved_count, 0);
        assert_eq!(diff.summary.changed_count, 0);
    }

    #[test]
    fn test_new_process() {
        let old_procs = vec![proc(1, "a:1:1")];
        let new_procs = vec![proc(1, "a:1:1"), proc(2, "a:2:2")];
        let diff = compute_diff(
            "s1",
            "s2",
            &old_procs,
            &[],
            &new_procs,
            &[],
            &DiffConfig::default(),
        );
        assert_eq!(diff.summary.new_count, 1);
        assert_eq!(diff.summary.unchanged_count, 1);
        let new_delta = diff
            .deltas
            .iter()
            .find(|d| d.kind == DeltaKind::New)
            .unwrap();
        assert_eq!(new_delta.pid, 2);
        assert_eq!(
            new_delta.lifecycle.transition,
            LifecycleTransition::Appeared
        );
    }

    #[test]
    fn test_resolved_process() {
        let old_procs = vec![proc(1, "a:1:1"), proc(2, "a:2:2")];
        let new_procs = vec![proc(1, "a:1:1")];
        let diff = compute_diff(
            "s1",
            "s2",
            &old_procs,
            &[],
            &new_procs,
            &[],
            &DiffConfig::default(),
        );
        assert_eq!(diff.summary.resolved_count, 1);
        let resolved = diff
            .deltas
            .iter()
            .find(|d| d.kind == DeltaKind::Resolved)
            .unwrap();
        assert_eq!(resolved.pid, 2);
        assert_eq!(resolved.lifecycle.transition, LifecycleTransition::Resolved);
    }

    #[test]
    fn test_classification_change() {
        let procs = vec![proc(1, "a:1:1")];
        let old_infs = vec![inf(1, "a:1:1", "useful", 10, "keep")];
        let new_infs = vec![inf(1, "a:1:1", "abandoned", 85, "kill")];
        let diff = compute_diff(
            "s1",
            "s2",
            &procs,
            &old_infs,
            &procs,
            &new_infs,
            &DiffConfig::default(),
        );
        assert_eq!(diff.summary.changed_count, 1);
        let changed = diff
            .deltas
            .iter()
            .find(|d| d.kind == DeltaKind::Changed)
            .unwrap();
        assert!(changed.classification_changed);
        assert!(changed.worsened);
        assert_eq!(changed.score_drift, Some(75));
    }

    #[test]
    fn test_score_improvement() {
        let procs = vec![proc(1, "a:1:1")];
        let old_infs = vec![inf(1, "a:1:1", "abandoned", 80, "kill")];
        let new_infs = vec![inf(1, "a:1:1", "useful", 10, "keep")];
        let diff = compute_diff(
            "s1",
            "s2",
            &procs,
            &old_infs,
            &procs,
            &new_infs,
            &DiffConfig::default(),
        );
        let changed = diff
            .deltas
            .iter()
            .find(|d| d.kind == DeltaKind::Changed)
            .unwrap();
        assert!(changed.improved);
        assert!(!changed.worsened);
        assert_eq!(changed.score_drift, Some(-70));
    }

    #[test]
    fn test_small_drift_unchanged() {
        let procs = vec![proc(1, "a:1:1")];
        let old_infs = vec![inf(1, "a:1:1", "useful", 10, "keep")];
        let new_infs = vec![inf(1, "a:1:1", "useful", 13, "keep")]; // drift=3 < threshold=5
        let diff = compute_diff(
            "s1",
            "s2",
            &procs,
            &old_infs,
            &procs,
            &new_infs,
            &DiffConfig::default(),
        );
        assert_eq!(diff.summary.unchanged_count, 1);
        assert_eq!(diff.summary.changed_count, 0);
    }

    #[test]
    fn test_custom_threshold() {
        let procs = vec![proc(1, "a:1:1")];
        let old_infs = vec![inf(1, "a:1:1", "useful", 10, "keep")];
        let new_infs = vec![inf(1, "a:1:1", "useful", 13, "keep")];
        let config = DiffConfig {
            score_drift_threshold: 2, // Now 3 >= 2 triggers change
            ..Default::default()
        };
        let diff = compute_diff("s1", "s2", &procs, &old_infs, &procs, &new_infs, &config);
        assert_eq!(diff.summary.changed_count, 1);
    }

    #[test]
    fn test_sort_order() {
        let old_procs = vec![proc(1, "a:1:1"), proc(3, "a:3:3")];
        let new_procs = vec![proc(1, "a:1:1"), proc(2, "a:2:2")];
        let old_infs = vec![inf(1, "a:1:1", "useful", 10, "keep")];
        let new_infs = vec![inf(1, "a:1:1", "abandoned", 90, "kill")];
        let diff = compute_diff(
            "s1",
            "s2",
            &old_procs,
            &old_infs,
            &new_procs,
            &new_infs,
            &DiffConfig::default(),
        );
        // Order: New (pid=2), Changed (pid=1), Resolved (pid=3)
        assert_eq!(diff.deltas[0].kind, DeltaKind::New);
        assert_eq!(diff.deltas[1].kind, DeltaKind::Changed);
        assert_eq!(diff.deltas[2].kind, DeltaKind::Resolved);
    }

    #[test]
    fn test_deterministic_order_within_kind() {
        let old_procs = vec![proc(1, "a:1:1"), proc(2, "a:2:2")];
        let new_procs = vec![
            proc(3, "a:3:3"), // New
            proc(2, "a:2:2"), // Unchanged
            proc(4, "a:0:0"), // New
            proc(1, "a:1:1"), // Unchanged
        ];

        let diff = compute_diff(
            "s1",
            "s2",
            &old_procs,
            &[],
            &new_procs,
            &[],
            &DiffConfig::default(),
        );

        let ordered: Vec<(DeltaKind, String)> = diff
            .deltas
            .iter()
            .map(|d| (d.kind, d.start_id.clone()))
            .collect();

        assert_eq!(
            ordered,
            vec![
                (DeltaKind::New, "a:0:0".to_string()),
                (DeltaKind::New, "a:3:3".to_string()),
                (DeltaKind::Unchanged, "a:1:1".to_string()),
                (DeltaKind::Unchanged, "a:2:2".to_string()),
            ]
        );
    }

    #[test]
    fn test_summary_counts_consistent() {
        let old_procs = vec![proc(1, "a:1:1"), proc(2, "a:2:2"), proc(3, "a:3:3")];
        let new_procs = vec![proc(1, "a:1:1"), proc(2, "a:2:2"), proc(4, "a:4:4")];
        let old_infs = vec![
            inf(1, "a:1:1", "useful", 10, "keep"),
            inf(2, "a:2:2", "useful", 20, "keep"),
        ];
        let new_infs = vec![
            inf(1, "a:1:1", "useful", 12, "keep"), // small drift → unchanged
            inf(2, "a:2:2", "abandoned", 85, "kill"), // classification change → changed
        ];
        let diff = compute_diff(
            "s1",
            "s2",
            &old_procs,
            &old_infs,
            &new_procs,
            &new_infs,
            &DiffConfig::default(),
        );
        let s = &diff.summary;
        assert_eq!(
            s.new_count + s.resolved_count + s.changed_count + s.unchanged_count,
            diff.deltas.len()
        );
        assert_eq!(s.total_old, 3);
        assert_eq!(s.total_new, 3);
    }

    #[test]
    fn test_identity_based_matching() {
        // Same PID but different start_id → treated as different processes
        let old_procs = vec![proc(1, "boot1:100:1")];
        let new_procs = vec![proc(1, "boot2:200:1")]; // PID reused after reboot
        let diff = compute_diff(
            "s1",
            "s2",
            &old_procs,
            &[],
            &new_procs,
            &[],
            &DiffConfig::default(),
        );
        assert_eq!(diff.summary.new_count, 1);
        assert_eq!(diff.summary.resolved_count, 1);
    }

    #[test]
    fn test_newly_orphaned_transition() {
        let old_proc = PersistedProcess {
            ppid: 42,
            ..proc(7, "a:7:7")
        };
        let new_proc = PersistedProcess {
            ppid: 1,
            ..proc(7, "a:7:7")
        };
        let diff = compute_diff(
            "s1",
            "s2",
            &[old_proc],
            &[],
            &[new_proc],
            &[],
            &DiffConfig::default(),
        );
        let delta = &diff.deltas[0];
        assert_eq!(
            delta.lifecycle.transition,
            LifecycleTransition::NewlyOrphaned
        );
        assert!(delta.lifecycle.reason.contains("newly orphaned"));
        assert!(delta.lifecycle.continuity_confidence >= 0.9);
    }

    #[test]
    fn test_long_orphaned_transition() {
        let old_proc = proc(7, "a:7:7");
        let new_proc = proc(7, "a:7:7");
        let diff = compute_diff(
            "s1",
            "s2",
            &[old_proc],
            &[],
            &[new_proc],
            &[],
            &DiffConfig::default(),
        );
        let delta = &diff.deltas[0];
        assert_eq!(
            delta.lifecycle.transition,
            LifecycleTransition::LongOrphaned
        );
        assert!(delta.lifecycle.signals.iter().any(|s| s == "long_orphaned"));
    }

    #[test]
    fn test_parent_transition() {
        let old_proc = PersistedProcess {
            ppid: 42,
            ..proc(7, "a:7:7")
        };
        let new_proc = PersistedProcess {
            ppid: 99,
            ..proc(7, "a:7:7")
        };
        let diff = compute_diff(
            "s1",
            "s2",
            &[old_proc],
            &[],
            &[new_proc],
            &[],
            &DiffConfig::default(),
        );
        let delta = &diff.deltas[0];
        assert_eq!(delta.lifecycle.transition, LifecycleTransition::Reparented);
        assert!(delta.lifecycle.reason.contains("PPID 42 -> 99"));
    }

    #[test]
    fn test_multiple_lifecycle_signals() {
        let old_proc = PersistedProcess {
            ppid: 42,
            uid: 1000,
            state: "S".to_string(),
            ..proc(7, "a:7:7")
        };
        let new_proc = PersistedProcess {
            ppid: 1,
            uid: 0,
            state: "R".to_string(),
            ..proc(7, "a:7:7")
        };
        let diff = compute_diff(
            "s1",
            "s2",
            &[old_proc],
            &[],
            &[new_proc],
            &[],
            &DiffConfig::default(),
        );
        let delta = &diff.deltas[0];
        assert_eq!(delta.lifecycle.transition, LifecycleTransition::Multiple);
        assert!(delta
            .lifecycle
            .signals
            .iter()
            .any(|s| s == "newly_orphaned"));
        assert!(delta
            .lifecycle
            .signals
            .iter()
            .any(|s| s == "ownership_transition"));
        assert!(delta
            .lifecycle
            .signals
            .iter()
            .any(|s| s == "state_transition"));
    }
}
