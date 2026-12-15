//! Action plan generation from decision outputs.
//!
//! Converts per-candidate decision results into a deterministic, resumable plan.
//!
//! # Special Process State Handling
//!
//! ## Zombie (Z-state)
//! Zombie processes are already dead and cannot be killed. The planner routes
//! actions targeting zombies to their parent process or supervisor instead.
//!
//! ## D-state (Uninterruptible Sleep)
//! D-state processes may ignore SIGKILL while waiting on kernel I/O. The planner
//! marks any kill-like actions as low-confidence and surfaces diagnostics.

use crate::action::cgroup_throttle::CpuThrottlePlan;
use crate::action::supervisor::SystemdUserServiceBinding;
use crate::collect::ProcessState;
use crate::config::Policy;
use crate::decision::{Action, DecisionOutcome, SprtBoundary};
use chrono::Utc;
use pt_common::{ProcessIdentity, SessionId};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap, HashSet};

/// Decision bundle input to the planner.
#[derive(Debug, Clone)]
pub struct DecisionBundle {
    pub session_id: SessionId,
    pub policy: Policy,
    pub candidates: Vec<DecisionCandidate>,
    pub generated_at: Option<String>,
}

/// Per-candidate decision input to the planner.
#[derive(Debug, Clone)]
pub struct DecisionCandidate {
    pub identity: ProcessIdentity,
    pub ppid: Option<u32>,
    pub decision: DecisionOutcome,
    pub blocked_reasons: Vec<String>,
    pub stage_pause_before_kill: bool,
    /// Current process state (Z, D, etc.) for special handling.
    pub process_state: Option<ProcessState>,
    /// Parent process identity for zombie routing.
    pub parent_identity: Option<ProcessIdentity>,
    /// D-state diagnostics if process is in uninterruptible sleep.
    pub d_state_diagnostics: Option<DStateDiagnostics>,
    /// Observed current-user service route for a non-zombie restart.
    pub supervisor_restart: Option<SystemdUserServiceBinding>,
    /// Exact observed leaf-cgroup cap; missing or invalid evidence disables it.
    pub memory_cap: Option<crate::action::memory_cap::MemoryCapPlan>,
    /// Exact CPU control and host capacity supporting a numeric CPU forecast.
    pub cpu_throttle: Option<CpuThrottlePlan>,
}

/// Diagnostics for D-state (uninterruptible sleep) processes.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DStateDiagnostics {
    /// Kernel function where process is blocked (from /proc/\[pid\]/wchan).
    pub wchan: Option<String>,
    /// I/O read bytes at time of detection.
    pub io_read_bytes: Option<u64>,
    /// I/O write bytes at time of detection.
    pub io_write_bytes: Option<u64>,
    /// Time spent in D-state (if known).
    pub d_state_duration_ms: Option<u64>,
}

/// Action plan output.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct Plan {
    pub plan_id: String,
    pub session_id: String,
    pub generated_at: String,
    pub policy_id: Option<String>,
    pub policy_version: String,
    pub actions: Vec<PlanAction>,
    pub pre_toggled: Vec<String>,
    pub gates_summary: GatesSummary,
}

impl Plan {
    /// Bind a learned cleanup allowance while constructing a new plan, before
    /// saving or approving it. Execution never invokes this method: saved timing
    /// remains immutable even when later observations or policy change.
    pub fn bind_term_grace(&mut self, action_id: &str, grace_ms: u64) -> Result<(), &'static str> {
        self.bind_term_grace_inner(action_id, grace_ms, None)
    }

    /// Bind learned timing to the exact NUL-delimited argv observed for this
    /// incarnation. A later exec must not inherit another command's shorter grace.
    pub fn bind_term_grace_for_command(
        &mut self,
        action_id: &str,
        grace_ms: u64,
        command_sha256: &str,
    ) -> Result<(), &'static str> {
        self.bind_term_grace_inner(action_id, grace_ms, Some(command_sha256))
    }

    fn bind_term_grace_inner(
        &mut self,
        action_id: &str,
        grace_ms: u64,
        command_sha256: Option<&str>,
    ) -> Result<(), &'static str> {
        let mut matches = self
            .actions
            .iter()
            .enumerate()
            .filter(|(_, action)| action.action_id == action_id);
        let (index, action) = matches
            .next()
            .ok_or("kill action is absent from the plan")?;
        if matches.next().is_some() {
            return Err("kill action ID is ambiguous in the plan");
        }
        let mut updated = action.clone();
        updated.timeouts.term_grace_ms = Some(grace_ms);
        updated.timeouts.term_grace_command_sha256 = command_sha256.map(str::to_string);
        updated.validate_signal_timing()?;
        updated.action_id = kill_action_id_for(&updated.target, updated.stage, grace_ms);
        if let Some(command) = command_sha256 {
            let key = format!("{}:argv_sha256={command}", updated.action_id);
            updated.action_id = format!("act-{:016x}", fnv1a64(key.as_bytes()));
        }
        if self.actions.iter().enumerate().any(|(other_index, other)| {
            other_index != index && other.action_id == updated.action_id
        }) {
            return Err("learned cleanup timing would duplicate another action ID");
        }
        // Shorter cleanup never shortens the already planned execution budget.
        updated.timeouts.execute_ms = updated
            .timeouts
            .execute_ms
            .max(grace_ms.saturating_add(5_000));
        for selected in &mut self.pre_toggled {
            if selected == action_id {
                *selected = updated.action_id.clone();
            }
        }
        self.actions[index] = updated;
        Ok(())
    }
}

/// High-level gate summary for the plan.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct GatesSummary {
    pub total_candidates: usize,
    pub blocked_candidates: usize,
    pub pre_toggled_actions: usize,
}

/// A single action in a plan.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct PlanAction {
    pub action_id: String,
    pub target: ProcessIdentity,
    pub action: Action,
    pub order: u32,
    pub stage: u8,
    pub timeouts: ActionTimeouts,
    pub pre_checks: Vec<PreCheck>,
    pub rationale: ActionRationale,
    pub on_success: Vec<ActionHook>,
    pub on_failure: Vec<ActionHook>,
    pub blocked: bool,
    /// How the action was routed (direct, zombie-to-parent, etc.).
    #[serde(default, skip_serializing_if = "is_direct_routing")]
    pub routing: ActionRouting,
    /// Confidence level for this action.
    #[serde(default, skip_serializing_if = "is_normal_confidence")]
    pub confidence: ActionConfidence,
    /// Original target if this action was rerouted from a zombie.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub original_zombie_target: Option<ProcessIdentity>,
    /// D-state diagnostics if targeting a D-state process.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub d_state_diagnostics: Option<DStateDiagnostics>,
    /// Exact user-manager service binding observed during planning.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supervisor_restart: Option<SystemdUserServiceBinding>,
    /// Bound cgroup identity and exact memory.high bytes observed at planning.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_cap: Option<crate::action::memory_cap::MemoryCapPlan>,
    /// Bound cgroup-v2 CPU quota and the host capacity used by its forecast.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_throttle: Option<CpuThrottlePlan>,
}

impl PlanAction {
    /// Reject malformed cleanup timing before any action can send a signal.
    /// Manager restarts and zombie-parent nudges do not use direct TERM grace.
    pub fn validate_signal_timing(&self) -> Result<(), &'static str> {
        if let Some(command) = &self.timeouts.term_grace_command_sha256 {
            if self.timeouts.term_grace_ms.is_none()
                || self.routing != ActionRouting::Direct
                || self.target.quality != pt_common::IdentityQuality::Full
                || command.len() != 64
                || !command
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            {
                return Err("learned SIGTERM grace requires a full direct target, explicit timing and a lowercase SHA256 command binding");
            }
        }
        if let Some(grace_ms) = self.timeouts.term_grace_ms {
            if self.action != Action::Kill
                || !matches!(
                    self.routing,
                    ActionRouting::Direct | ActionRouting::DStateLowConfidence
                )
                || self.original_zombie_target.is_some()
                || self.supervisor_restart.is_some()
            {
                return Err("SIGTERM grace is only valid for a direct kill action");
            }
            crate::config::policy::validate_term_grace_ms(grace_ms)?;
        }
        Ok(())
    }
}

fn is_direct_routing(routing: &ActionRouting) -> bool {
    *routing == ActionRouting::Direct
}

fn is_normal_confidence(confidence: &ActionConfidence) -> bool {
    *confidence == ActionConfidence::Normal
}

/// Action timeouts for staged execution.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ActionTimeouts {
    pub preflight_ms: u64,
    pub execute_ms: u64,
    pub verify_ms: u64,
    /// Approved SIGTERM cleanup allowance for kill. Newly generated kill plans
    /// always record it; older plans retain the runner's five-second default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 1, max = 300_000))]
    pub term_grace_ms: Option<u64>,
    /// Exact NUL-delimited argv digest for a learned cleanup allowance.
    /// The runner must revalidate it before TERM; fixed and legacy plans omit it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(regex(pattern = "^[a-f0-9]{64}$"))]
    pub term_grace_command_sha256: Option<String>,
}

impl Default for ActionTimeouts {
    fn default() -> Self {
        Self {
            preflight_ms: 2_000,
            execute_ms: 10_000,
            verify_ms: 5_000,
            term_grace_ms: None,
            term_grace_command_sha256: None,
        }
    }
}

/// Preconditions that must be revalidated at apply time.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PreCheck {
    VerifyIdentity,
    CheckNotProtected,
    CheckSessionSafety,
    CheckDataLossGate,
    /// Suspending a lock holder can stall its waiters until it is resumed.
    CheckSuspensionLocks,
    CheckSupervisor,
    CheckAgentSupervision,
    /// Verify process is still in expected state (not zombie/D-state if expecting killable).
    VerifyProcessState,
}

/// Why an action was routed differently than the direct target.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum ActionRouting {
    /// Direct action on the target process.
    #[default]
    Direct,
    /// Restart through the explicitly recorded current-user service manager.
    Supervisor,
    /// Zombie: routed to parent process.
    ZombieToParent,
    /// Zombie: routed to supervisor (systemd, docker, etc.).
    ZombieToSupervisor,
    /// Zombie: investigate only (no viable parent/supervisor).
    ZombieInvestigateOnly,
    /// D-state: low confidence, may not succeed.
    DStateLowConfidence,
}

/// Confidence level for action success.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, JsonSchema)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum ActionConfidence {
    /// Normal confidence - action should succeed.
    #[default]
    Normal,
    /// Low confidence - action may fail due to process state (D-state).
    Low,
    /// Very low - action is unlikely to succeed.
    VeryLow,
}

/// Structured action rationale.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ActionRationale {
    pub expected_loss: Option<f64>,
    pub expected_recovery: Option<f64>,
    pub expected_recovery_stddev: Option<f64>,
    pub posterior_odds_abandoned_vs_useful: Option<f64>,
    pub sprt_boundary: Option<SprtBoundary>,
    // Extended fields for context
    pub posterior: Option<crate::inference::ClassScores>,
    pub memory_mb: Option<f64>,
    pub has_known_signature: Option<bool>,
    pub category: Option<String>,
}

/// Simple action hook for success/failure paths.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ActionHook {
    pub action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<String>,
}

/// Generate a deterministic action plan from a decision bundle.
///
/// Handles special process states:
/// - **Zombie (Z)**: Routes kill/restart actions to parent process or supervisor.
///   Cannot kill a zombie directly; must get parent to reap it.
/// - **D-state (D)**: Marks actions as low-confidence since process may ignore signals.
///   Includes diagnostics (wchan, I/O counters) for debugging.
pub fn generate_plan(bundle: &DecisionBundle) -> Plan {
    let generated_at = bundle
        .generated_at
        .clone()
        .unwrap_or_else(|| Utc::now().to_rfc3339());

    let mut actions = Vec::new();
    let mut blocked_candidates = 0;

    for candidate in &bundle.candidates {
        let blocked =
            !candidate.blocked_reasons.is_empty() || !candidate.identity.can_safely_revalidate();
        if blocked {
            blocked_candidates += 1;
            continue;
        }

        // Check for zombie state - route to parent/supervisor instead
        if candidate.process_state == Some(ProcessState::Zombie) {
            if let Some(zombie_actions) = plan_zombie_actions(candidate, &bundle.policy) {
                for plan_action in zombie_actions {
                    actions.push(plan_action);
                }
            }
            continue;
        }

        // An unsupported restart never becomes executable. A typed binding is
        // an observation, not authorization; apply revalidates all live gates.
        let supervisor_restart = candidate
            .supervisor_restart
            .as_ref()
            .filter(|binding| binding.matches_target(&candidate.identity));
        if candidate.decision.optimal_action == Action::Restart && supervisor_restart.is_none() {
            continue;
        }

        let memory_cap = candidate
            .memory_cap
            .as_ref()
            .filter(|cap| cap.validate(&candidate.identity).is_ok());
        if candidate.decision.optimal_action == Action::CapMemory
            && (memory_cap.is_none()
                || !matches!(
                    candidate.process_state,
                    Some(
                        ProcessState::Running
                            | ProcessState::Sleeping
                            | ProcessState::Stopped
                            | ProcessState::Idle
                    )
                ))
        {
            continue;
        }

        // Check for D-state - mark as low-confidence
        let is_d_state = candidate.process_state == Some(ProcessState::DiskSleep);

        let cpu_throttle = candidate
            .cpu_throttle
            .as_ref()
            .filter(|control| control.validate(&candidate.identity).is_ok());
        if candidate.decision.optimal_action == Action::Throttle
            && candidate.cpu_throttle.is_some()
            && (cpu_throttle.is_none() || is_d_state)
        {
            // An invalid reviewed control must never silently become an
            // unbound legacy throttle against whichever quota exists later.
            continue;
        }

        let mut action_sequence = Vec::new();
        if candidate.decision.optimal_action == Action::Kill && candidate.stage_pause_before_kill {
            action_sequence.push((Action::Pause, 0));
            action_sequence.push((Action::Kill, 1));
        } else if candidate.decision.optimal_action != Action::Keep {
            action_sequence.push((candidate.decision.optimal_action, 0));
        } else {
            continue;
        }

        for (action, stage) in action_sequence {
            let action_id = if action == Action::CapMemory {
                // A different limit or cgroup observation is a different action,
                // even when the process incarnation has not changed.
                let binding = serde_json::to_vec(memory_cap.expect("validated cap binding"))
                    .expect("memory cap contains serializable integer observations");
                let key = format!(
                    "{}:{:016x}",
                    action_id_for(action, &candidate.identity, stage),
                    fnv1a64(&binding)
                );
                format!("act-{:016x}", fnv1a64(key.as_bytes()))
            } else if let (Action::Throttle, Some(control)) = (action, cpu_throttle) {
                let binding = serde_json::to_vec(control)
                    .expect("CPU throttle contains serializable integer observations");
                let key = format!(
                    "{}:{:016x}",
                    action_id_for(action, &candidate.identity, stage),
                    fnv1a64(&binding)
                );
                format!("act-{:016x}", fnv1a64(key.as_bytes()))
            } else if action == Action::Kill {
                // Cleanup timing is part of the reviewed operation. Changing
                // policy must not reuse the ID of an earlier approved attempt.
                kill_action_id_for(
                    &candidate.identity,
                    stage,
                    bundle.policy.signal.term_grace_ms,
                )
            } else {
                action_id_for(action, &candidate.identity, stage)
            };
            let expected_loss = loss_for_action(&candidate.decision, action);
            let (expected_recovery, expected_recovery_stddev) =
                recovery_stats_for_action(&candidate.decision, action);
            let rationale = ActionRationale {
                expected_loss,
                expected_recovery,
                expected_recovery_stddev,
                posterior_odds_abandoned_vs_useful: candidate
                    .decision
                    .posterior_odds_abandoned_vs_useful,
                sprt_boundary: candidate.decision.sprt_boundary.clone(),
                posterior: candidate.decision.rationale.posterior,
                memory_mb: candidate.decision.rationale.memory_mb,
                has_known_signature: candidate.decision.rationale.has_known_signature,
                category: candidate.decision.rationale.category.clone(),
            };

            // Determine confidence and routing for D-state
            let (confidence, mut routing, d_state_diag) = if is_d_state {
                let confidence = if action == Action::Kill || action == Action::Restart {
                    ActionConfidence::Low
                } else {
                    ActionConfidence::Normal
                };
                (
                    confidence,
                    ActionRouting::DStateLowConfidence,
                    candidate.d_state_diagnostics.clone(),
                )
            } else {
                (ActionConfidence::Normal, ActionRouting::Direct, None)
            };
            if action == Action::Restart && supervisor_restart.is_some() {
                routing = ActionRouting::Supervisor;
            }

            let mut pre_checks = pre_checks_for(action);
            if is_d_state && action == Action::Restart {
                pre_checks.push(PreCheck::VerifyProcessState);
            }

            let mut timeouts = if routing == ActionRouting::Supervisor {
                ActionTimeouts {
                    preflight_ms: 5_000,
                    execute_ms: 30_000,
                    verify_ms: 10_000,
                    ..ActionTimeouts::default()
                }
            } else {
                ActionTimeouts::default()
            };
            if action == Action::Kill {
                let grace_ms = bundle.policy.signal.term_grace_ms;
                timeouts.term_grace_ms = Some(grace_ms);
                // Keep the existing execution budget, extending it only when
                // needed to preserve five seconds beyond the approved grace.
                timeouts.execute_ms = timeouts.execute_ms.max(grace_ms.saturating_add(5_000));
            }

            actions.push(PlanAction {
                action_id,
                target: candidate.identity.clone(),
                action,
                order: 0,
                stage,
                timeouts,
                pre_checks,
                rationale,
                on_success: vec![],
                on_failure: vec![ActionHook {
                    action: "report_failure".to_string(),
                    details: if is_d_state {
                        Some("process was in D-state (uninterruptible sleep)".to_string())
                    } else {
                        None
                    },
                }],
                blocked: false,
                routing,
                confidence,
                original_zombie_target: None,
                d_state_diagnostics: d_state_diag,
                supervisor_restart: if action == Action::Restart {
                    supervisor_restart.cloned()
                } else {
                    None
                },
                memory_cap: if action == Action::CapMemory {
                    memory_cap.cloned()
                } else {
                    None
                },
                cpu_throttle: if action == Action::Throttle {
                    cpu_throttle.cloned()
                } else {
                    None
                },
            });
        }
    }

    blocked_candidates += order_plan_actions(&mut actions, &bundle.candidates);

    for (idx, action) in actions.iter_mut().enumerate() {
        action.order = idx as u32;
    }
    let pre_toggled: Vec<_> = actions
        .iter()
        .map(|action| action.action_id.clone())
        .collect();

    let plan_id = plan_id_for(
        &bundle.session_id,
        bundle.policy.policy_id.as_deref(),
        actions.len(),
    );

    Plan {
        plan_id,
        session_id: bundle.session_id.0.clone(),
        generated_at,
        policy_id: bundle.policy.policy_id.clone(),
        policy_version: bundle.policy.schema_version.clone(),
        actions,
        gates_summary: GatesSummary {
            total_candidates: bundle.candidates.len(),
            blocked_candidates,
            pre_toggled_actions: pre_toggled.len(),
        },
        pre_toggled,
    }
}

/// Plan actions for a zombie process.
///
/// Zombies cannot be killed directly - they are already dead. Route destructive
/// requests to a known parent identity; leave other requests or unknown parents
/// to the candidate report.
///
/// Returns None when no executable action is appropriate. Keep, pause and
/// other direct interventions cannot change a process that is already dead.
fn plan_zombie_actions(candidate: &DecisionCandidate, policy: &Policy) -> Option<Vec<PlanAction>> {
    let original_action = candidate.decision.optimal_action;

    if !matches!(original_action, Action::Kill | Action::Restart) {
        return None;
    }
    let parent_identity = candidate.parent_identity.as_ref()?;
    // PID 0/1 is never an eligible parent target, even with an empty policy
    // list. Other explicitly protected parent PIDs are also non-executable;
    // the summary still counts only candidates carrying blocked_reasons.
    if parent_identity.pid.0 <= 1
        || !parent_identity.can_safely_revalidate()
        || policy
            .guardrails
            .never_kill_pid
            .contains(&parent_identity.pid.0)
    {
        return None;
    }

    let expected_loss = loss_for_action(&candidate.decision, original_action);
    let (expected_recovery, expected_recovery_stddev) =
        recovery_stats_for_action(&candidate.decision, original_action);
    let base_rationale = ActionRationale {
        expected_loss,
        expected_recovery,
        expected_recovery_stddev,
        posterior_odds_abandoned_vs_useful: candidate.decision.posterior_odds_abandoned_vs_useful,
        sprt_boundary: candidate.decision.sprt_boundary.clone(),
        posterior: candidate.decision.rationale.posterior,
        memory_mb: candidate.decision.rationale.memory_mb,
        has_known_signature: candidate.decision.rationale.has_known_signature,
        category: candidate.decision.rationale.category.clone(),
    };

    // Preserve parent routing for both Kill and Restart requests. No direct
    // action can make the zombie reap itself.
    let parent_action = Action::Restart;
    let action_id = zombie_parent_action_id_for(&candidate.identity, parent_identity);

    Some(vec![PlanAction {
        action_id,
        target: parent_identity.clone(),
        action: parent_action,
        order: 0,
        stage: 0,
        timeouts: ActionTimeouts::default(),
        pre_checks: pre_checks_for(parent_action),
        rationale: base_rationale,
        on_success: vec![ActionHook {
            action: "zombie_reaped".to_string(),
            details: Some(format!(
                "parent restart should reap zombie PID {}",
                candidate.identity.pid.0
            )),
        }],
        on_failure: vec![ActionHook {
            action: "report_failure".to_string(),
            details: Some("failed to restart parent of zombie".to_string()),
        }],
        blocked: false,
        routing: ActionRouting::ZombieToParent,
        confidence: ActionConfidence::Normal,
        original_zombie_target: Some(candidate.identity.clone()),
        d_state_diagnostics: None,
        supervisor_restart: None,
        memory_cap: None,
        cpu_throttle: None,
    }])
}

/// Pre-checks to run for `action` at apply time: the ones the plan lists plus every
/// check pt itself generates for that action type. A plan (hand-written, stale, or
/// tampered) can add checks but never opt out of protection, session safety,
/// data-loss or supervisor checks.
pub fn effective_pre_checks(action: &PlanAction) -> Vec<PreCheck> {
    let mut checks = action.pre_checks.clone();
    for check in pre_checks_for(action.action) {
        if !checks.contains(&check) {
            checks.push(check);
        }
    }
    checks
}

fn pre_checks_for(action: Action) -> Vec<PreCheck> {
    let mut checks = vec![
        PreCheck::VerifyIdentity,
        PreCheck::CheckNotProtected,
        PreCheck::CheckSessionSafety,
    ];
    match action {
        Action::Kill | Action::Restart => {
            // A target seen running can enter uninterruptible sleep or exit
            // before a saved kill plan is applied.
            if action == Action::Kill {
                checks.push(PreCheck::VerifyProcessState);
            }
            checks.push(PreCheck::CheckDataLossGate);
            checks.push(PreCheck::CheckSupervisor);
            checks.push(PreCheck::CheckAgentSupervision);
        }
        Action::Pause | Action::Freeze => {
            checks.push(PreCheck::CheckSuspensionLocks);
            checks.push(PreCheck::CheckSupervisor);
            checks.push(PreCheck::CheckAgentSupervision);
        }
        Action::Throttle
        | Action::CapMemory
        | Action::Renice
        | Action::Unfreeze
        | Action::Quarantine => {
            checks.push(PreCheck::CheckSupervisor);
            checks.push(PreCheck::CheckAgentSupervision);
        }
        // Resume/Unquarantine only need identity verification
        Action::Resume | Action::Unquarantine => {}
        Action::Keep => {}
    }
    checks
}

fn loss_for_action(decision: &DecisionOutcome, action: Action) -> Option<f64> {
    decision
        .expected_loss
        .iter()
        .find(|e| e.action == action)
        .map(|e| e.loss)
}

fn recovery_stats_for_action(
    decision: &DecisionOutcome,
    action: Action,
) -> (Option<f64>, Option<f64>) {
    match decision.recovery_expectations.as_ref() {
        Some(expectations) => expectations
            .iter()
            .find(|entry| entry.action == action)
            .map(|entry| (Some(entry.probability), entry.std_dev))
            .unwrap_or((None, None)),
        None => (None, None),
    }
}

fn plan_id_for(session_id: &SessionId, policy_id: Option<&str>, action_count: usize) -> String {
    let key = format!(
        "{}:{}:{}",
        session_id.0,
        policy_id.unwrap_or("unknown"),
        action_count
    );
    let hash = fnv1a64(key.as_bytes());
    format!("plan-{hash:016x}")
}

fn action_id_for(action: Action, identity: &ProcessIdentity, stage: u8) -> String {
    let key = format!(
        "{}:{}:{}:{}:{}",
        action_str(action),
        identity.pid.0,
        identity.start_id.0,
        identity.uid,
        stage
    );
    let hash = fnv1a64(key.as_bytes());
    format!("act-{hash:016x}")
}

fn kill_action_id_for(identity: &ProcessIdentity, stage: u8, grace_ms: u64) -> String {
    let key = format!(
        "{}:term_grace_ms={grace_ms}",
        action_id_for(Action::Kill, identity, stage)
    );
    format!("act-{:016x}", fnv1a64(key.as_bytes()))
}

fn zombie_parent_action_id_for(zombie: &ProcessIdentity, parent: &ProcessIdentity) -> String {
    // Bind the route to both complete identities. The requested Kill/Restart
    // choice does not change this canonical Restart action. Length-prefixed
    // start IDs prevent their delimiters from obscuring identity boundaries.
    let key = format!(
        "zombie_to_parent:restart:0:zombie(pid={},uid={},pgid={:?},sid={:?},quality={},start={}:{}):parent(pid={},uid={},pgid={:?},sid={:?},quality={},start={}:{})",
        zombie.pid.0,
        zombie.uid,
        zombie.pgid,
        zombie.sid,
        zombie.quality,
        zombie.start_id.0.len(),
        zombie.start_id.0,
        parent.pid.0,
        parent.uid,
        parent.pgid,
        parent.sid,
        parent.quality,
        parent.start_id.0.len(),
        parent.start_id.0
    );
    format!("act-{:016x}", fnv1a64(key.as_bytes()))
}

fn action_str(action: Action) -> &'static str {
    match action {
        Action::Keep => "keep",
        Action::Renice => "renice",
        Action::Pause => "pause",
        Action::Resume => "resume",
        Action::Throttle => "throttle",
        Action::CapMemory => "cap_memory",
        Action::Restart => "restart",
        Action::Kill => "kill",
        Action::Freeze => "freeze",
        Action::Unfreeze => "unfreeze",
        Action::Quarantine => "quarantine",
        Action::Unquarantine => "unquarantine",
    }
}

/// Keep the established priority among ready steps. A direct kill or service
/// restart waits for any disruptive step on a live child. A zombie-to-parent
/// notification only asks for reaping and has no such dependency.
fn order_plan_actions(actions: &mut Vec<PlanAction>, candidates: &[DecisionCandidate]) -> usize {
    let mut by_pid = HashMap::new();
    for candidate in candidates {
        by_pid.entry(candidate.identity.pid.0).or_insert(candidate);
    }
    actions
        .sort_by_cached_key(|action| sort_key(by_pid.get(&action.target.pid.0).copied(), action));
    let disruptive: HashMap<_, _> = actions
        .iter()
        .enumerate()
        .filter(|(_, action)| {
            action.action == Action::Kill || action.routing == ActionRouting::Supervisor
        })
        .map(|(index, action)| (action.target.pid.0, index))
        .collect();
    let mut pending_children = vec![0usize; actions.len()];
    let mut parent_of = vec![None; actions.len()];
    for (&pid, &child) in &disruptive {
        if let Some(parent) = by_pid
            .get(&pid)
            .and_then(|input| input.ppid)
            .and_then(|ppid| disruptive.get(&ppid))
        {
            pending_children[*parent] += 1;
            parent_of[child] = Some(*parent);
        }
    }
    if pending_children.iter().all(|count| *count == 0) {
        return 0;
    }
    let mut ready: BTreeSet<_> = (0..actions.len())
        .filter(|&i| pending_children[i] == 0)
        .collect();
    let mut order = 0;
    while let Some(index) = ready.pop_first() {
        actions[index].order = order;
        order += 1;
        if let Some(parent) = parent_of[index] {
            pending_children[parent] -= 1;
            if pending_children[parent] == 0 {
                ready.insert(parent);
            }
        }
    }
    // Contradictory parent data cannot yield a safe order. Also withhold a
    // paired pause for a cyclic kill so a process cannot be left suspended.
    let cyclic: HashSet<_> = disruptive
        .iter()
        .filter(|(_, index)| pending_children[**index] != 0)
        .map(|(&pid, _)| pid)
        .collect();
    actions.retain(|action| {
        action.original_zombie_target.is_some() || !cyclic.contains(&action.target.pid.0)
    });
    actions.sort_by_key(|action| action.order);
    cyclic.len()
}

fn sort_key(
    candidate: Option<&DecisionCandidate>,
    action: &PlanAction,
) -> (u8, u32, u8, i64, String, String) {
    let tier = action_tier(action.action);
    let group = candidate
        .and_then(|c| c.identity.pgid)
        .unwrap_or(action.target.pid.0);
    let benefit = candidate
        .and_then(|c| {
            loss_for_action(&c.decision, Action::Keep).map(|keep_loss| {
                loss_for_action(&c.decision, action.action)
                    .unwrap_or(keep_loss)
                    .mul_add(-1.0, keep_loss)
            })
        })
        .unwrap_or(0.0);
    let benefit_key = (benefit * 1_000_000.0).round() as i64;
    let identity_key = format!(
        "{}:{}:{}",
        action.target.pid.0, action.target.uid, action.target.start_id.0
    );
    (
        tier,
        group,
        action.stage,
        -benefit_key,
        identity_key,
        action.action_id.clone(),
    )
}

fn action_tier(action: Action) -> u8 {
    match action {
        Action::Keep => 0,
        Action::Renice => 1,
        Action::Pause => 1,
        Action::Resume => 1, // Same tier as Pause (reversible)
        Action::Throttle => 1,
        Action::CapMemory => 1,
        Action::Freeze => 1,       // Reversible via Unfreeze
        Action::Unfreeze => 1,     // Same tier as Freeze (reversible)
        Action::Quarantine => 1,   // Reversible via Unquarantine
        Action::Unquarantine => 1, // Same tier as Quarantine (reversible)
        Action::Restart => 2,
        Action::Kill => 3,
    }
}

fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decision::{DecisionOutcome, ExpectedLoss};
    use pt_common::{ProcessId, StartId};

    fn decision_with_action(action: Action, keep_loss: f64, action_loss: f64) -> DecisionOutcome {
        DecisionOutcome {
            expected_loss: vec![
                ExpectedLoss {
                    action: Action::Keep,
                    loss: keep_loss,
                },
                ExpectedLoss {
                    action,
                    loss: action_loss,
                },
            ],
            optimal_action: action,
            sprt_boundary: None,
            posterior_odds_abandoned_vs_useful: None,
            recovery_expectations: None,
            rationale: crate::decision::DecisionRationale {
                chosen_action: action,
                tie_break: false,
                disabled_actions: vec![],
                used_recovery_preference: false,
                posterior: None,
                memory_mb: None,
                has_known_signature: None,
                category: None,
            },
            risk_sensitive: None,
            dro: None,
        }
    }

    fn identity(pid: u32) -> ProcessIdentity {
        ProcessIdentity {
            pid: ProcessId(pid),
            start_id: StartId(format!("boot:{pid}:{pid}")),
            uid: 1000,
            pgid: Some(pid + 10),
            sid: None,
            quality: pt_common::IdentityQuality::Full,
        }
    }

    #[test]
    fn action_id_is_stable() {
        let id = identity(42);
        let a1 = action_id_for(Action::Pause, &id, 0);
        let a2 = action_id_for(Action::Pause, &id, 0);
        assert_eq!(a1, a2);
    }

    /// Helper to create a candidate with optional state info
    fn candidate(pid: u32, action: Action, keep_loss: f64, action_loss: f64) -> DecisionCandidate {
        DecisionCandidate {
            identity: identity(pid),
            ppid: None,
            decision: decision_with_action(action, keep_loss, action_loss),
            blocked_reasons: vec![],
            stage_pause_before_kill: false,
            process_state: None,
            parent_identity: None,
            d_state_diagnostics: None,
            supervisor_restart: None,
            memory_cap: None,
            cpu_throttle: None,
        }
    }

    fn memory_cap_candidate(pid: u32) -> DecisionCandidate {
        let boot = "11111111-2222-4333-8444-555555555555";
        let mut input = candidate(pid, Action::CapMemory, 1.0, 0.95);
        input.identity.start_id = StartId::from_linux(boot, 100, pid);
        input.process_state = Some(ProcessState::Sleeping);
        input.memory_cap = Some(crate::action::memory_cap::MemoryCapPlan {
            target: input.identity.clone(),
            scope: crate::action::reversal::ReversalScope {
                cgroup_path: "/user.slice/owned/workload".into(),
                device: 1,
                inode: 2,
                mount_id: 3,
                boot_id: boot.into(),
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
        });
        input
    }

    fn cpu_throttle_candidate(pid: u32) -> DecisionCandidate {
        let mut input = memory_cap_candidate(pid);
        let cap = input.memory_cap.take().unwrap();
        input.decision = decision_with_action(Action::Throttle, 1.0, 0.5);
        input.cpu_throttle = Some(CpuThrottlePlan {
            admission: crate::action::cgroup_throttle::CpuThrottleAdmission {
                target: input.identity.clone(),
                scope: cap.scope,
                before_quota_us: 100_000,
                before_period_us: 100_000,
                applied_quota_us: 25_000,
                applied_period_us: 100_000,
            },
            logical_cpus: 8,
        });
        input
    }

    #[test]
    fn numeric_cpu_plan_binds_exact_control_and_capacity_into_action_id() {
        let input = cpu_throttle_candidate(123);
        let binding = input.cpu_throttle.clone().unwrap();
        let bundle = DecisionBundle {
            session_id: SessionId("pt-20260115-120000-abcd".into()),
            policy: Policy::default(),
            candidates: vec![input],
            generated_at: Some("2026-01-15T12:00:00Z".into()),
        };
        let plan = generate_plan(&bundle);
        assert_eq!(plan.actions.len(), 1);
        let action = &plan.actions[0];
        assert_eq!(action.cpu_throttle.as_ref(), Some(&binding));
        binding.validate_action(action).unwrap();
        let restored: Plan = serde_json::from_value(serde_json::to_value(&plan).unwrap()).unwrap();
        assert_eq!(restored.actions[0].cpu_throttle.as_ref(), Some(&binding));
        assert_eq!(
            generate_plan(&bundle).actions[0].action_id,
            action.action_id
        );

        for change in ["quota", "period", "scope", "capacity"] {
            let mut changed = bundle.clone();
            let control = changed.candidates[0].cpu_throttle.as_mut().unwrap();
            match change {
                "quota" => control.admission.before_quota_us = 200_000,
                "period" => control.admission.before_period_us = 200_000,
                "scope" => control.admission.scope.inode += 1,
                "capacity" => control.logical_cpus += 1,
                _ => unreachable!(),
            }
            let revised = generate_plan(&changed);
            assert_eq!(revised.actions.len(), 1, "{change}");
            assert_ne!(revised.actions[0].action_id, action.action_id, "{change}");
        }
    }

    #[test]
    fn invalid_numeric_cpu_binding_cannot_fall_back_to_legacy_throttle() {
        let bundle = DecisionBundle {
            session_id: SessionId("pt-20260115-120000-abcd".into()),
            policy: Policy::default(),
            candidates: vec![cpu_throttle_candidate(123)],
            generated_at: Some("2026-01-15T12:00:00Z".into()),
        };
        for change in ["capacity", "target", "scope", "quota", "d_state"] {
            let mut changed = bundle.clone();
            let candidate = &mut changed.candidates[0];
            let control = candidate.cpu_throttle.as_mut().unwrap();
            match change {
                "capacity" => control.logical_cpus = 0,
                "target" => control.admission.target.uid += 1,
                "scope" => control.admission.scope.inode = 0,
                "quota" => control.admission.before_quota_us = 25_000,
                "d_state" => candidate.process_state = Some(ProcessState::DiskSleep),
                _ => unreachable!(),
            }
            assert!(generate_plan(&changed).actions.is_empty(), "{change}");
        }

        let mut legacy = bundle.clone();
        legacy.candidates[0].cpu_throttle = None;
        let legacy_plan = generate_plan(&legacy);
        assert_eq!(legacy_plan.actions.len(), 1);
        let encoded = serde_json::to_value(&legacy_plan.actions[0]).unwrap();
        assert!(encoded.get("cpu_throttle").is_none());
        let restored: PlanAction = serde_json::from_value(encoded).unwrap();
        assert!(restored.cpu_throttle.is_none());

        let mut other = bundle;
        other.candidates[0].decision = decision_with_action(Action::Renice, 1.0, 0.5);
        assert!(generate_plan(&other).actions[0].cpu_throttle.is_none());
    }

    #[test]
    fn unverified_process_birth_never_produces_a_direct_or_routed_action() {
        let mut direct = candidate(42, Action::Renice, 1.0, 0.3);
        direct.identity.start_id = StartId::unverified(42);
        let mut zombie = candidate(43, Action::Kill, 1.0, 0.3);
        zombie.process_state = Some(ProcessState::Zombie);
        zombie.parent_identity = Some(direct.identity.clone());
        let bundle = DecisionBundle {
            session_id: SessionId("pt-20260115-120000-abcd".into()),
            policy: Policy::default(),
            candidates: vec![direct, zombie, candidate(44, Action::Renice, 1.0, 0.3)],
            generated_at: Some("2026-01-15T12:00:00Z".into()),
        };
        let plan = generate_plan(&bundle);
        assert_eq!(plan.actions.len(), 1);
        assert_eq!(plan.actions[0].target.pid.0, 44);
    }

    #[test]
    fn memory_cap_plan_preserves_exact_limit_scope_and_identity() {
        let input = memory_cap_candidate(123);
        let binding = input.memory_cap.clone().unwrap();
        binding.validate(&input.identity).unwrap();
        let mut bundle = DecisionBundle {
            session_id: SessionId("pt-20260115-120000-abcd".into()),
            policy: Policy::default(),
            candidates: vec![input],
            generated_at: Some("2026-01-15T12:00:00Z".into()),
        };
        let plan = generate_plan(&bundle);
        assert_eq!(plan.actions.len(), 1);
        let action = &plan.actions[0];
        assert_eq!(action.action, Action::CapMemory);
        assert_eq!(action.routing, ActionRouting::Direct);
        assert_eq!(action.memory_cap.as_ref(), Some(&binding));
        assert!(action.pre_checks.contains(&PreCheck::VerifyIdentity));
        assert!(action.pre_checks.contains(&PreCheck::CheckNotProtected));
        assert!(action.pre_checks.contains(&PreCheck::CheckSupervisor));
        assert!(action.pre_checks.contains(&PreCheck::CheckAgentSupervision));
        let serialized = serde_json::to_value(&plan).unwrap();
        assert_eq!(serialized["actions"][0]["action"], "cap_memory");
        assert_eq!(
            serialized["actions"][0]["memory_cap"]["limit_bytes"],
            180 * 1024 * 1024
        );
        let restored: Plan = serde_json::from_value(serialized).unwrap();
        assert_eq!(restored.actions[0].memory_cap.as_ref(), Some(&binding));
        assert_eq!(
            generate_plan(&bundle).actions[0].action_id,
            action.action_id
        );

        // Changing a valid cap is a new approved action, not a replay of the old ID.
        let cap = bundle.candidates[0].memory_cap.as_mut().unwrap();
        cap.observed_current_bytes = 220 * 1024 * 1024;
        cap.limit_bytes = 198 * 1024 * 1024;
        let changed = generate_plan(&bundle);
        assert_eq!(changed.actions.len(), 1);
        assert_ne!(changed.actions[0].action_id, action.action_id);
        bundle.candidates[0]
            .memory_cap
            .as_mut()
            .unwrap()
            .scope
            .inode += 1;
        let rebound = generate_plan(&bundle);
        assert_eq!(rebound.actions.len(), 1);
        assert_ne!(rebound.actions[0].action_id, changed.actions[0].action_id);

        bundle.candidates[0].decision = decision_with_action(Action::Pause, 1.0, 0.9);
        let paused = generate_plan(&bundle);
        assert_eq!(paused.actions.len(), 1);
        assert!(paused.actions[0].memory_cap.is_none());
        assert!(serde_json::to_value(&paused.actions[0])
            .unwrap()
            .get("memory_cap")
            .is_none());
    }

    #[test]
    fn memory_cap_plan_omits_unbound_modified_and_unsafe_candidates() {
        let valid = memory_cap_candidate(123);
        let mut invalid = Vec::new();
        let mut missing = valid.clone();
        missing.memory_cap = None;
        invalid.push(missing);
        let mut rebound = valid.clone();
        rebound.memory_cap.as_mut().unwrap().target.uid += 1;
        invalid.push(rebound);
        let mut modified = valid.clone();
        modified.memory_cap.as_mut().unwrap().limit_bytes += 4096;
        invalid.push(modified);
        let mut unsafe_scope = valid.clone();
        unsafe_scope.memory_cap.as_mut().unwrap().scope.cgroup_path = "/".into();
        invalid.push(unsafe_scope);
        let mut blocked = valid.clone();
        blocked.blocked_reasons.push("protected process".into());
        invalid.push(blocked);
        for state in [
            None,
            Some(ProcessState::DiskSleep),
            Some(ProcessState::Zombie),
            Some(ProcessState::Dead),
            Some(ProcessState::Unknown),
        ] {
            let mut unsafe_state = valid.clone();
            unsafe_state.process_state = state;
            invalid.push(unsafe_state);
        }
        for input in invalid {
            let bundle = DecisionBundle {
                session_id: SessionId("pt-20260115-120000-abcd".into()),
                policy: Policy::default(),
                candidates: vec![input],
                generated_at: Some("2026-01-15T12:00:00Z".into()),
            };
            let plan = generate_plan(&bundle);
            assert!(
                plan.actions.is_empty(),
                "accepted {:?}",
                bundle.candidates[0]
            );
            assert!(plan.pre_toggled.is_empty());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn restart_plan_persists_only_an_exact_supported_supervisor_route() {
        let mut input = candidate(12345, Action::Restart, 10.0, 1.0);
        // SAFETY: geteuid only reads the test process's credentials.
        let uid = unsafe { libc::geteuid() };
        input.identity.uid = uid;
        let binding = SystemdUserServiceBinding {
            target: input.identity.clone(),
            unit: "worker-proof.service".into(),
            control_group: format!(
                "/user.slice/user-{uid}.slice/user@{uid}.service/worker-proof.service"
            ),
            invocation_id: "1234567890abcdef1234567890abcdef".into(),
        };
        input.supervisor_restart = Some(binding.clone());
        let mut bundle = DecisionBundle {
            session_id: SessionId("pt-20260115-120000-abcd".into()),
            policy: Policy::default(),
            candidates: vec![input],
            generated_at: Some("2026-01-15T12:00:00Z".into()),
        };
        let plan = generate_plan(&bundle);
        assert_eq!(plan.actions.len(), 1);
        assert_eq!(plan.actions[0].routing, ActionRouting::Supervisor);
        assert_eq!(plan.actions[0].supervisor_restart, Some(binding.clone()));
        assert!(plan.actions[0]
            .pre_checks
            .contains(&PreCheck::CheckSupervisor));
        assert!(plan.actions[0]
            .pre_checks
            .contains(&PreCheck::CheckDataLossGate));
        let restored: Plan = serde_json::from_str(&serde_json::to_string(&plan).unwrap()).unwrap();
        assert_eq!(
            restored.actions[0].supervisor_restart,
            Some(binding.clone())
        );

        bundle.candidates[0].supervisor_restart = None;
        assert!(generate_plan(&bundle).actions.is_empty());
        let mut mismatched = binding.clone();
        mismatched.target.start_id = pt_common::StartId("different-birth".into());
        bundle.candidates[0].supervisor_restart = Some(mismatched);
        assert!(generate_plan(&bundle).actions.is_empty());

        bundle.candidates[0].supervisor_restart = Some(binding);
        bundle.candidates[0].process_state = Some(ProcessState::Zombie);
        bundle.candidates[0].parent_identity = Some(identity(23456));
        let zombie = generate_plan(&bundle);
        assert_eq!(zombie.actions[0].routing, ActionRouting::ZombieToParent);
        assert!(zombie.actions[0].supervisor_restart.is_none());

        let mut legacy = serde_json::to_value(&zombie.actions[0]).unwrap();
        legacy.as_object_mut().unwrap().remove("supervisor_restart");
        let parsed: PlanAction = serde_json::from_value(legacy).unwrap();
        assert!(parsed.supervisor_restart.is_none());
    }

    #[test]
    fn blocked_candidates_are_counted_but_have_no_executable_actions() {
        let bundle = DecisionBundle {
            session_id: SessionId("pt-20260115-120000-abcd".to_string()),
            policy: Policy::default(),
            generated_at: Some("2026-01-15T12:00:00Z".to_string()),
            candidates: vec![
                candidate(10, Action::Pause, 10.0, 1.0),
                {
                    let mut c = candidate(20, Action::Kill, 10.0, 1.0);
                    c.blocked_reasons = vec!["policy blocked".to_string()];
                    c.stage_pause_before_kill = true;
                    c
                },
                candidate(30, Action::Keep, 1.0, 1.0),
                {
                    let mut c = candidate(40, Action::Kill, 10.0, 1.0);
                    c.blocked_reasons = vec!["protected zombie parent".to_string()];
                    c.process_state = Some(ProcessState::Zombie);
                    c.parent_identity = Some(identity(100));
                    c
                },
            ],
        };
        let plan = generate_plan(&bundle);
        assert_eq!(plan.gates_summary.total_candidates, 4);
        assert_eq!(plan.gates_summary.blocked_candidates, 2);
        assert_eq!(plan.gates_summary.pre_toggled_actions, 1);
        assert_eq!(plan.actions.len(), 1);
        assert_eq!(plan.actions[0].target, identity(10));
        assert_eq!(plan.actions[0].action, Action::Pause);
        assert!(!plan.actions[0].blocked);
        assert_eq!(plan.pre_toggled, vec![plan.actions[0].action_id.clone()]);
    }

    #[test]
    fn unsupported_direct_restart_is_omitted_without_losing_eligible_actions() {
        for state in [
            None,
            Some(ProcessState::Running),
            Some(ProcessState::DiskSleep),
        ] {
            let bundle = DecisionBundle {
                session_id: SessionId("pt-20260115-120000-abcd".to_string()),
                policy: Policy::default(),
                generated_at: Some("2026-01-15T12:00:00Z".to_string()),
                candidates: vec![
                    candidate(10, Action::Pause, 10.0, 1.0),
                    {
                        let mut c = candidate(42, Action::Restart, 100.0, 1.0);
                        c.process_state = state;
                        c.parent_identity = Some(identity(100));
                        c
                    },
                    {
                        let mut c = candidate(43, Action::Restart, 100.0, 1.0);
                        c.blocked_reasons = vec!["protected target".to_string()];
                        c
                    },
                ],
            };
            let plan = generate_plan(&bundle);

            assert_eq!(plan.actions.len(), 1);
            assert_eq!(plan.actions[0].target, identity(10));
            assert_eq!(plan.actions[0].action, Action::Pause);
            assert_eq!(plan.actions[0].routing, ActionRouting::Direct);
            assert!(!plan.actions[0].blocked);
            assert_eq!(plan.pre_toggled, vec![plan.actions[0].action_id.clone()]);
            assert_eq!(plan.gates_summary.total_candidates, 3);
            assert_eq!(plan.gates_summary.blocked_candidates, 1);
            assert_eq!(plan.gates_summary.pre_toggled_actions, 1);
        }
    }

    #[test]
    fn staging_inserts_pause_before_kill() {
        let bundle = DecisionBundle {
            session_id: SessionId("pt-20260115-120000-abcd".to_string()),
            policy: Policy::default(),
            generated_at: Some("2026-01-15T12:00:00Z".to_string()),
            candidates: vec![{
                let mut c = candidate(30, Action::Kill, 100.0, 1.0);
                c.stage_pause_before_kill = true;
                c
            }],
        };
        let plan = generate_plan(&bundle);
        assert_eq!(plan.actions.len(), 2);
        assert_eq!(plan.actions[0].action, Action::Pause);
        assert_eq!(plan.actions[1].action, Action::Kill);
    }

    #[test]
    fn kill_grace_is_bound_to_saved_plan_and_changes_action_identity() {
        let mut input = candidate(30, Action::Kill, 100.0, 1.0);
        input.stage_pause_before_kill = true;
        let mut bundle = DecisionBundle {
            session_id: SessionId("pt-20260115-120000-abcd".into()),
            policy: Policy::default(),
            generated_at: Some("2026-01-15T12:00:00Z".into()),
            candidates: vec![input],
        };
        bundle.policy.signal.term_grace_ms = 12_500;
        let reviewed = generate_plan(&bundle);
        assert_eq!(reviewed.actions.len(), 2);
        assert_eq!(reviewed.actions[0].action, Action::Pause);
        assert_eq!(reviewed.actions[0].timeouts.term_grace_ms, None);
        assert_eq!(reviewed.actions[0].timeouts.execute_ms, 10_000);
        let kill = &reviewed.actions[1];
        assert_eq!(kill.action, Action::Kill);
        assert_eq!(kill.timeouts.term_grace_ms, Some(12_500));
        assert_eq!(kill.timeouts.execute_ms, 17_500);
        let saved = serde_json::to_string(&reviewed).unwrap();

        // A later policy edit changes future plans, not an already reviewed one.
        bundle.policy.signal.term_grace_ms = 50;
        let later = generate_plan(&bundle);
        assert_eq!(later.actions[1].timeouts.term_grace_ms, Some(50));
        assert_eq!(later.actions[1].timeouts.execute_ms, 10_000);
        assert_ne!(later.actions[1].action_id, kill.action_id);
        assert_eq!(later.actions[0].action_id, reviewed.actions[0].action_id);
        let restored = crate::verify::parse_agent_plan(&saved).unwrap();
        assert_eq!(restored.actions[1].timeouts.term_grace_ms, Some(12_500));
        assert_eq!(restored.actions[1].timeouts.execute_ms, 17_500);
        assert_eq!(restored.actions[1].action_id, kill.action_id);
    }

    #[test]
    fn learned_grace_binds_selection_and_survives_later_policy_changes() {
        let mut input = candidate(30, Action::Kill, 100.0, 1.0);
        input.stage_pause_before_kill = true;
        let mut bundle = DecisionBundle {
            session_id: SessionId("pt-20260115-120000-abcd".into()),
            policy: Policy::default(),
            generated_at: Some("2026-01-15T12:00:00Z".into()),
            candidates: vec![input],
        };
        let mut reviewed = generate_plan(&bundle);
        let original = reviewed.actions[1].action_id.clone();
        let pause_id = reviewed.actions[0].action_id.clone();
        reviewed.actions[1].timeouts.execute_ms = 25_000;
        reviewed.bind_term_grace(&original, 2_500).unwrap();
        assert_eq!(reviewed.actions[0].action_id, pause_id);
        assert_eq!(reviewed.actions[1].timeouts.term_grace_ms, Some(2_500));
        assert_eq!(reviewed.actions[1].timeouts.execute_ms, 25_000);
        assert_ne!(reviewed.actions[1].action_id, original);
        assert!(!reviewed.pre_toggled.contains(&original));
        assert!(reviewed
            .pre_toggled
            .contains(&reviewed.actions[1].action_id));
        let saved = serde_json::to_string(&reviewed).unwrap();
        bundle.policy.signal.term_grace_ms = 1_000;
        let future = generate_plan(&bundle);
        assert_eq!(future.actions[1].timeouts.term_grace_ms, Some(1_000));
        let restored = crate::verify::parse_agent_plan(&saved).unwrap();
        assert_eq!(restored.actions[1].timeouts.term_grace_ms, Some(2_500));
        assert_eq!(restored.actions[1].timeouts.execute_ms, 25_000);
        assert_eq!(restored.pre_toggled, reviewed.pre_toggled);
        // Rebinding during plan construction is canonical, not an accumulating
        // hash chain; the same identity, stage and timing produce the same ID.
        bundle.policy.signal.term_grace_ms = 2_500;
        assert_eq!(
            generate_plan(&bundle).actions[1].action_id,
            restored.actions[1].action_id
        );
    }

    #[test]
    fn learned_grace_rejects_ambiguous_invalid_and_nonkill_actions_without_mutation() {
        let bundle = DecisionBundle {
            session_id: SessionId("pt-20260115-120000-abcd".into()),
            policy: Policy::default(),
            generated_at: Some("2026-01-15T12:00:00Z".into()),
            candidates: vec![candidate(30, Action::Kill, 100.0, 1.0)],
        };
        let original = generate_plan(&bundle);
        let id = original.actions[0].action_id.clone();
        for grace in [0, 300_001] {
            let mut plan = original.clone();
            assert!(plan.bind_term_grace(&id, grace).is_err());
            assert_eq!(
                serde_json::to_value(plan).unwrap(),
                serde_json::to_value(&original).unwrap()
            );
        }
        let mut duplicate = original.clone();
        duplicate.actions.push(duplicate.actions[0].clone());
        assert!(duplicate.bind_term_grace(&id, 1_000).is_err());
        let mut pause = original.clone();
        pause.actions[0].action = Action::Pause;
        let before = serde_json::to_value(&pause).unwrap();
        assert!(pause.bind_term_grace(&id, 1_000).is_err());
        assert_eq!(serde_json::to_value(pause).unwrap(), before);
        let mut extended = original.clone();
        extended.bind_term_grace(&id, 12_500).unwrap();
        assert_eq!(extended.actions[0].timeouts.execute_ms, 17_500);
    }

    #[test]
    fn learned_grace_is_bound_to_exact_command_and_rejects_malformed_bindings() {
        let bundle = DecisionBundle {
            session_id: SessionId("pt-20260115-120000-abcd".into()),
            policy: Policy::default(),
            generated_at: Some("2026-01-15T12:00:00Z".into()),
            candidates: vec![candidate(30, Action::Kill, 100.0, 1.0)],
        };
        let base = generate_plan(&bundle);
        let id = base.actions[0].action_id.clone();
        let first_digest = "a".repeat(64);
        let second_digest = "b".repeat(64);
        let mut first = base.clone();
        first
            .bind_term_grace_for_command(&id, 1_000, &first_digest)
            .unwrap();
        let mut second = base.clone();
        second
            .bind_term_grace_for_command(&id, 1_000, &second_digest)
            .unwrap();
        assert_ne!(first.actions[0].action_id, second.actions[0].action_id);
        assert_eq!(
            first.actions[0]
                .timeouts
                .term_grace_command_sha256
                .as_deref(),
            Some(first_digest.as_str())
        );
        assert_eq!(first.pre_toggled, vec![first.actions[0].action_id.clone()]);
        let saved = serde_json::to_string(&first).unwrap();
        let restored = crate::verify::parse_agent_plan(&saved).unwrap();
        assert_eq!(
            restored.actions[0].timeouts.term_grace_command_sha256,
            Some(first_digest.clone())
        );
        assert_eq!(restored.actions[0].action_id, first.actions[0].action_id);
        for invalid in [
            "".to_string(),
            "a".repeat(63),
            "A".repeat(64),
            "g".repeat(64),
        ] {
            let mut plan = base.clone();
            assert!(plan
                .bind_term_grace_for_command(&id, 1_000, &invalid)
                .is_err());
            assert_eq!(plan.actions[0].action_id, id);
            assert!(plan.actions[0].timeouts.term_grace_command_sha256.is_none());
        }
        let mut missing_grace = first.actions[0].clone();
        missing_grace.timeouts.term_grace_ms = None;
        assert!(missing_grace.validate_signal_timing().is_err());
        let mut routed = first.actions[0].clone();
        routed.routing = ActionRouting::DStateLowConfidence;
        assert!(routed.validate_signal_timing().is_err());
        let schema = serde_json::to_value(schemars::schema_for!(ActionTimeouts)).unwrap();
        assert_eq!(
            schema["properties"]["term_grace_command_sha256"]["pattern"],
            "^[a-f0-9]{64}$"
        );
    }

    #[test]
    fn kill_grace_defaults_and_shorter_values_preserve_execution_budget() {
        let mut bundle = DecisionBundle {
            session_id: SessionId("pt-20260115-120000-abcd".into()),
            policy: Policy::default(),
            generated_at: Some("2026-01-15T12:00:00Z".into()),
            candidates: vec![candidate(30, Action::Kill, 100.0, 1.0)],
        };
        let default_plan = generate_plan(&bundle);
        assert_eq!(default_plan.actions[0].timeouts.term_grace_ms, Some(5_000));
        assert_eq!(default_plan.actions[0].timeouts.execute_ms, 10_000);
        for (grace_ms, execute_ms) in [
            (1, 10_000),
            (5_000, 10_000),
            (12_500, 17_500),
            (300_000, 305_000),
        ] {
            bundle.policy.signal.term_grace_ms = grace_ms;
            let plan = generate_plan(&bundle);
            assert_eq!(plan.actions[0].timeouts.term_grace_ms, Some(grace_ms));
            assert_eq!(plan.actions[0].timeouts.execute_ms, execute_ms);
            plan.actions[0].validate_signal_timing().unwrap();
        }
        let old: ActionTimeouts =
            serde_json::from_str(r#"{"preflight_ms":2000,"execute_ms":10000,"verify_ms":5000}"#)
                .unwrap();
        assert_eq!(old.term_grace_ms, None);
        let schema = serde_json::to_value(schemars::schema_for!(ActionTimeouts)).unwrap();
        let timing = &schema["properties"]["term_grace_ms"];
        assert_eq!(timing["minimum"].as_f64(), Some(1.0));
        assert_eq!(timing["maximum"].as_f64(), Some(300_000.0));
    }

    #[test]
    fn generated_kill_order_waits_for_children_and_preserves_ready_priority() {
        let mut parent = candidate(10, Action::Kill, 100.0, 1.0);
        parent.stage_pause_before_kill = true;
        let mut child = candidate(20, Action::Kill, 10.0, 1.0);
        child.ppid = Some(10);
        let mut grandchild = candidate(40, Action::Kill, 10.0, 1.0);
        grandchild.ppid = Some(20);
        let independent = candidate(30, Action::Kill, 10.0, 1.0);
        let mut bundle = DecisionBundle {
            session_id: SessionId("tree".into()),
            policy: Policy::default(),
            candidates: vec![parent, child, grandchild, independent],
            generated_at: Some("now".into()),
        };
        for _ in 0..2 {
            let plan = generate_plan(&bundle);
            let order: Vec<_> = plan
                .actions
                .iter()
                .map(|action| {
                    (
                        action.target.pid.0,
                        action.action,
                        action.stage,
                        action.order,
                    )
                })
                .collect();
            assert_eq!(
                order,
                [
                    (10, Action::Pause, 0, 0),
                    (30, Action::Kill, 0, 1),
                    (40, Action::Kill, 0, 2),
                    (20, Action::Kill, 0, 3),
                    (10, Action::Kill, 1, 4),
                ]
            );
            assert!(plan
                .pre_toggled
                .iter()
                .eq(plan.actions.iter().map(|action| &action.action_id)));
            bundle.candidates.reverse();
        }
    }

    #[test]
    fn contradictory_tree_omits_cyclic_kills_and_their_staged_pauses() {
        let mut parent = candidate(10, Action::Kill, 10.0, 1.0);
        parent.ppid = Some(20);
        parent.stage_pause_before_kill = true;
        let mut child = candidate(20, Action::Kill, 10.0, 1.0);
        child.ppid = Some(10);
        let plan = generate_plan(&DecisionBundle {
            session_id: SessionId("tree".into()),
            policy: Policy::default(),
            candidates: vec![parent, child, candidate(30, Action::Kill, 10.0, 1.0)],
            generated_at: Some("now".into()),
        });
        assert_eq!(plan.gates_summary.blocked_candidates, 2);
        assert_eq!(plan.actions.len(), 1);
        assert_eq!(plan.actions[0].target.pid.0, 30);
        assert_eq!(plan.pre_toggled, vec![plan.actions[0].action_id.clone()]);
    }

    #[test]
    fn deterministic_ordering() {
        let mut bundle = DecisionBundle {
            session_id: SessionId("pt-20260115-120000-abcd".to_string()),
            policy: Policy::default(),
            generated_at: Some("2026-01-15T12:00:00Z".to_string()),
            candidates: vec![
                candidate(2, Action::Pause, 10.0, 1.0),
                candidate(1, Action::Pause, 10.0, 2.0),
            ],
        };
        let plan1 = generate_plan(&bundle);
        bundle.candidates.reverse();
        let plan2 = generate_plan(&bundle);
        let ids1: Vec<String> = plan1.actions.iter().map(|a| a.action_id.clone()).collect();
        let ids2: Vec<String> = plan2.actions.iter().map(|a| a.action_id.clone()).collect();
        assert_eq!(ids1, ids2);
    }

    // =========================================================================
    // Zombie (Z-state) Process Tests
    // =========================================================================

    #[test]
    fn zombie_kill_and_restart_route_to_parent_with_execution_contract() {
        let parent_id = identity(900);
        let mut parent_action_id = None;
        for requested_action in [Action::Kill, Action::Restart] {
            let bundle = DecisionBundle {
                session_id: SessionId("pt-20260115-120000-abcd".to_string()),
                policy: Policy::default(),
                generated_at: Some("2026-01-15T12:00:00Z".to_string()),
                candidates: vec![{
                    let mut c = candidate(42, requested_action, 100.0, 1.0);
                    c.process_state = Some(ProcessState::Zombie);
                    c.parent_identity = Some(parent_id.clone());
                    c
                }],
            };
            let plan = generate_plan(&bundle);

            assert_eq!(plan.actions.len(), 1);
            let action = &plan.actions[0];
            assert_eq!(action.target, parent_id);
            if let Some(previous_id) = &parent_action_id {
                assert_eq!(&action.action_id, previous_id);
            } else {
                parent_action_id = Some(action.action_id.clone());
            }
            assert_eq!(action.action, Action::Restart);
            assert_eq!(action.routing, ActionRouting::ZombieToParent);
            assert_eq!(action.original_zombie_target, Some(identity(42)));
            assert!(!action.blocked);
            assert_eq!(action.confidence, ActionConfidence::Normal);
            assert_eq!(action.order, 0);
            assert_eq!(action.stage, 0);
            assert_eq!(action.timeouts.preflight_ms, 2_000);
            assert_eq!(action.timeouts.execute_ms, 10_000);
            assert_eq!(action.timeouts.verify_ms, 5_000);
            assert_eq!(
                action.pre_checks,
                vec![
                    PreCheck::VerifyIdentity,
                    PreCheck::CheckNotProtected,
                    PreCheck::CheckSessionSafety,
                    PreCheck::CheckDataLossGate,
                    PreCheck::CheckSupervisor,
                    PreCheck::CheckAgentSupervision,
                ]
            );
            assert_eq!(action.rationale.expected_loss, Some(1.0));
            assert_eq!(action.on_success[0].action, "zombie_reaped");
            assert_eq!(action.on_failure[0].action, "report_failure");
            assert_eq!(plan.pre_toggled, vec![action.action_id.clone()]);
            assert_eq!(plan.gates_summary.total_candidates, 1);
            assert_eq!(plan.gates_summary.blocked_candidates, 0);
        }
    }

    #[test]
    fn zombies_sharing_a_parent_have_distinct_verifiable_actions() {
        let parent = identity(900);
        let mut bundle = DecisionBundle {
            session_id: SessionId("pt-20260115-120000-abcd".to_string()),
            policy: Policy::default(),
            generated_at: Some("2026-01-15T12:00:00Z".to_string()),
            candidates: [42, 43]
                .into_iter()
                .map(|pid| {
                    let mut c = candidate(pid, Action::Kill, 100.0, 1.0);
                    c.process_state = Some(ProcessState::Zombie);
                    c.ppid = Some(parent.pid.0);
                    c.parent_identity = Some(parent.clone());
                    c
                })
                .collect(),
        };
        let mut plan = generate_plan(&bundle);
        assert_eq!(plan.actions.len(), 2);
        assert_eq!(plan.gates_summary.total_candidates, 2);
        assert_eq!(plan.gates_summary.blocked_candidates, 0);
        assert_eq!(plan.gates_summary.pre_toggled_actions, 2);
        assert_eq!(plan.pre_toggled.len(), 2);
        assert_ne!(plan.actions[0].action_id, plan.actions[1].action_id);
        for zombie_pid in [42, 43] {
            let action = plan
                .actions
                .iter()
                .find(|action| action.original_zombie_target == Some(identity(zombie_pid)))
                .unwrap();
            assert_eq!(action.target, parent);
            assert_eq!(action.action, Action::Restart);
            assert_eq!(action.routing, ActionRouting::ZombieToParent);
            assert_eq!(action.rationale.expected_loss, Some(1.0));
            assert!(action.pre_checks.contains(&PreCheck::VerifyIdentity));
            assert!(action.pre_checks.contains(&PreCheck::CheckNotProtected));
            assert!(plan.pre_toggled.contains(&action.action_id));
        }
        let parsed =
            crate::verify::parse_agent_plan(&serde_json::to_string(&plan).unwrap()).unwrap();
        assert_eq!(parsed.actions.len(), 2);
        for (actual, expected) in parsed.actions.iter().zip(&plan.actions) {
            assert_eq!(actual.action_id, expected.action_id);
            assert_eq!(actual.target, expected.target);
            assert_eq!(
                actual.original_zombie_target,
                expected.original_zombie_target
            );
        }

        bundle.candidates.reverse();
        let reversed = generate_plan(&bundle);
        assert_eq!(
            reversed
                .actions
                .iter()
                .map(|action| &action.action_id)
                .collect::<Vec<_>>(),
            plan.actions
                .iter()
                .map(|action| &action.action_id)
                .collect::<Vec<_>>()
        );

        // The real verification parser must still refuse the prior collision.
        plan.actions[1].action_id = plan.actions[0].action_id.clone();
        assert!(matches!(
            crate::verify::parse_agent_plan(&serde_json::to_string(&plan).unwrap()),
            Err(crate::verify::VerifyError::InvalidPlan(reason))
                if reason == "empty or duplicate action_id"
        ));
    }

    #[test]
    fn routed_action_ids_bind_each_field_of_both_process_identities() {
        let bundle = DecisionBundle {
            session_id: SessionId("pt-20260115-120000-abcd".to_string()),
            policy: Policy::default(),
            generated_at: Some("2026-01-15T12:00:00Z".to_string()),
            candidates: vec![{
                let mut c = candidate(42, Action::Kill, 100.0, 1.0);
                c.process_state = Some(ProcessState::Zombie);
                c.ppid = Some(900);
                c.parent_identity = Some(identity(900));
                c
            }],
        };
        let baseline = generate_plan(&bundle);
        assert_eq!(baseline.actions.len(), 1);
        for original_zombie in [true, false] {
            for field in ["pid", "boot", "birth", "uid", "pgid", "sid", "quality"] {
                let mut changed = bundle.clone();
                let c = &mut changed.candidates[0];
                let id = if original_zombie {
                    &mut c.identity
                } else {
                    c.parent_identity.as_mut().unwrap()
                };
                match field {
                    "pid" => id.pid.0 += 1,
                    "boot" => id.start_id.0 = format!("other-boot:{}:{}", id.pid.0, id.pid.0),
                    "birth" => id.start_id.0 = format!("boot:{}:{}", id.pid.0, id.pid.0 + 1),
                    "uid" => id.uid += 1,
                    "pgid" => id.pgid = None,
                    "sid" => id.sid = Some(777),
                    "quality" => id.quality = pt_common::IdentityQuality::NoBootId,
                    _ => unreachable!(),
                }
                c.ppid = Some(c.parent_identity.as_ref().unwrap().pid.0);
                let expected_parent = c.parent_identity.clone().unwrap();
                let expected_zombie = c.identity.clone();
                let actual = generate_plan(&changed);
                assert_eq!(actual.actions.len(), 1);
                assert_ne!(
                    actual.actions[0].action_id, baseline.actions[0].action_id,
                    "identity field {field}, original zombie={original_zombie}"
                );
                assert_eq!(actual.actions[0].target, expected_parent);
                assert_eq!(
                    actual.actions[0].original_zombie_target,
                    Some(expected_zombie)
                );
                assert_eq!(actual.actions[0].rationale.expected_loss, Some(1.0));
            }
        }
    }

    #[test]
    fn protected_zombie_parents_are_omitted_without_losing_eligible_actions() {
        for requested_action in [Action::Kill, Action::Restart] {
            for parent_pid in [0, 1, 900] {
                let mut policy = Policy::default();
                // PID 0/1 must stay protected even if no PID is configured.
                policy.guardrails.never_kill_pid =
                    if parent_pid == 900 { vec![900] } else { vec![] };
                let bundle = DecisionBundle {
                    session_id: SessionId("pt-20260115-120000-abcd".to_string()),
                    policy,
                    generated_at: Some("2026-01-15T12:00:00Z".to_string()),
                    candidates: vec![candidate(10, Action::Pause, 10.0, 1.0), {
                        let mut c = candidate(42, requested_action, 100.0, 1.0);
                        c.process_state = Some(ProcessState::Zombie);
                        c.ppid = Some(parent_pid);
                        c.parent_identity = Some(identity(parent_pid));
                        c
                    }],
                };
                let plan = generate_plan(&bundle);
                assert_eq!(plan.actions.len(), 1);
                assert_eq!(plan.actions[0].target, identity(10));
                assert_eq!(plan.actions[0].action, Action::Pause);
                assert_eq!(plan.actions[0].routing, ActionRouting::Direct);
                assert_eq!(plan.pre_toggled, vec![plan.actions[0].action_id.clone()]);
                assert_eq!(plan.gates_summary.total_candidates, 2);
                // Only an explicit source blocked_reason spends this count.
                assert_eq!(plan.gates_summary.blocked_candidates, 0);
                assert_eq!(plan.gates_summary.pre_toggled_actions, 1);
            }
        }
    }

    #[test]
    fn zombie_without_parent_has_no_executable_kill_or_restart() {
        for requested_action in [Action::Kill, Action::Restart] {
            let bundle = DecisionBundle {
                session_id: SessionId("pt-20260115-120000-abcd".to_string()),
                policy: Policy::default(),
                generated_at: Some("2026-01-15T12:00:00Z".to_string()),
                candidates: vec![{
                    let mut c = candidate(42, requested_action, 100.0, 1.0);
                    c.process_state = Some(ProcessState::Zombie);
                    c.parent_identity = None;
                    c
                }],
            };
            let plan = generate_plan(&bundle);

            assert!(plan.actions.is_empty());
            assert!(plan.pre_toggled.is_empty());
            assert_eq!(plan.gates_summary.total_candidates, 1);
            assert_eq!(plan.gates_summary.blocked_candidates, 0);
            assert_eq!(plan.gates_summary.pre_toggled_actions, 0);
        }
    }

    #[test]
    fn zombie_pause_has_no_executable_action() {
        // Pause on a zombie doesn't make sense - it's already dead
        let bundle = DecisionBundle {
            session_id: SessionId("pt-20260115-120000-abcd".to_string()),
            policy: Policy::default(),
            generated_at: Some("2026-01-15T12:00:00Z".to_string()),
            candidates: vec![{
                let mut c = candidate(42, Action::Pause, 10.0, 1.0);
                c.process_state = Some(ProcessState::Zombie);
                c.parent_identity = Some(identity(100));
                c
            }],
        };
        let plan = generate_plan(&bundle);

        assert!(plan.actions.is_empty());
        assert!(plan.pre_toggled.is_empty());
        assert_eq!(plan.gates_summary.total_candidates, 1);
        assert_eq!(plan.gates_summary.blocked_candidates, 0);
        assert_eq!(plan.gates_summary.pre_toggled_actions, 0);
    }

    #[test]
    fn zombie_never_gets_direct_kill() {
        // Acceptance criteria: "Zombie targets never receive a direct kill action"
        let parent_id = identity(100);
        let bundle = DecisionBundle {
            session_id: SessionId("pt-20260115-120000-abcd".to_string()),
            policy: Policy::default(),
            generated_at: Some("2026-01-15T12:00:00Z".to_string()),
            candidates: vec![{
                let mut c = candidate(42, Action::Kill, 100.0, 1.0);
                c.process_state = Some(ProcessState::Zombie);
                c.parent_identity = Some(parent_id);
                c
            }],
        };
        let plan = generate_plan(&bundle);

        // No action should target the zombie PID with Kill
        for action in &plan.actions {
            if action.target.pid.0 == 42 {
                assert_ne!(action.action, Action::Kill, "zombie got direct kill!");
            }
        }
    }

    // =========================================================================
    // D-state (Uninterruptible Sleep) Process Tests
    // =========================================================================

    #[test]
    fn d_state_kill_marked_low_confidence() {
        let bundle = DecisionBundle {
            session_id: SessionId("pt-20260115-120000-abcd".to_string()),
            policy: Policy::default(),
            generated_at: Some("2026-01-15T12:00:00Z".to_string()),
            candidates: vec![{
                let mut c = candidate(42, Action::Kill, 100.0, 1.0);
                c.process_state = Some(ProcessState::DiskSleep);
                c.d_state_diagnostics = Some(DStateDiagnostics {
                    wchan: Some("nfs_wait_client_init".to_string()),
                    io_read_bytes: Some(1024),
                    io_write_bytes: Some(512),
                    d_state_duration_ms: Some(5000),
                });
                c
            }],
        };
        let plan = generate_plan(&bundle);

        assert_eq!(plan.actions.len(), 1);
        let action = &plan.actions[0];
        assert_eq!(action.action, Action::Kill);
        assert_eq!(action.confidence, ActionConfidence::Low);
        assert_eq!(action.routing, ActionRouting::DStateLowConfidence);
        assert!(action.d_state_diagnostics.is_some());

        let diag = action.d_state_diagnostics.as_ref().unwrap();
        assert_eq!(diag.wchan.as_deref(), Some("nfs_wait_client_init"));
    }

    #[test]
    fn d_state_pause_normal_confidence() {
        // Pause should still work on D-state (just won't have effect until it wakes)
        let bundle = DecisionBundle {
            session_id: SessionId("pt-20260115-120000-abcd".to_string()),
            policy: Policy::default(),
            generated_at: Some("2026-01-15T12:00:00Z".to_string()),
            candidates: vec![{
                let mut c = candidate(42, Action::Pause, 10.0, 1.0);
                c.process_state = Some(ProcessState::DiskSleep);
                c
            }],
        };
        let plan = generate_plan(&bundle);

        assert_eq!(plan.actions.len(), 1);
        let action = &plan.actions[0];
        assert_eq!(action.action, Action::Pause);
        assert_eq!(action.confidence, ActionConfidence::Normal); // Not low for pause
        assert_eq!(action.routing, ActionRouting::DStateLowConfidence);
    }

    #[test]
    fn d_state_pause_does_not_require_state_precheck() {
        let bundle = DecisionBundle {
            session_id: SessionId("pt-20260115-120000-abcd".to_string()),
            policy: Policy::default(),
            generated_at: Some("2026-01-15T12:00:00Z".to_string()),
            candidates: vec![{
                let mut c = candidate(42, Action::Pause, 10.0, 1.0);
                c.process_state = Some(ProcessState::DiskSleep);
                c
            }],
        };
        let plan = generate_plan(&bundle);

        let action = &plan.actions[0];
        assert!(!action.pre_checks.contains(&PreCheck::VerifyProcessState));
    }

    #[test]
    fn suspension_rechecks_locks_even_for_preexisting_plans() {
        let bundle = DecisionBundle {
            session_id: SessionId("pt-20260115-120000-abcd".to_string()),
            policy: Policy::default(),
            generated_at: None,
            candidates: vec![candidate(42, Action::Pause, 10.0, 1.0)],
        };
        let mut action = generate_plan(&bundle).actions.remove(0);
        assert!(action.pre_checks.contains(&PreCheck::CheckSuspensionLocks));
        action.pre_checks.clear();
        for intervention in [
            Action::Pause,
            Action::Freeze,
            Action::Resume,
            Action::Unfreeze,
        ] {
            action.action = intervention;
            let checks = effective_pre_checks(&action);
            assert_eq!(
                checks.contains(&PreCheck::CheckSuspensionLocks),
                matches!(intervention, Action::Pause | Action::Freeze)
            );
            assert!(!checks.contains(&PreCheck::CheckDataLossGate));
        }
    }

    #[test]
    fn d_state_includes_verify_process_state_precheck() {
        let bundle = DecisionBundle {
            session_id: SessionId("pt-20260115-120000-abcd".to_string()),
            policy: Policy::default(),
            generated_at: Some("2026-01-15T12:00:00Z".to_string()),
            candidates: vec![{
                let mut c = candidate(42, Action::Kill, 100.0, 1.0);
                c.process_state = Some(ProcessState::DiskSleep);
                c
            }],
        };
        let plan = generate_plan(&bundle);

        let action = &plan.actions[0];
        assert!(action.pre_checks.contains(&PreCheck::VerifyProcessState));
    }

    #[test]
    fn normal_process_direct_routing() {
        let bundle = DecisionBundle {
            session_id: SessionId("pt-20260115-120000-abcd".to_string()),
            policy: Policy::default(),
            generated_at: Some("2026-01-15T12:00:00Z".to_string()),
            candidates: vec![{
                let mut c = candidate(42, Action::Kill, 100.0, 1.0);
                c.process_state = Some(ProcessState::Running); // Normal state
                c
            }],
        };
        let plan = generate_plan(&bundle);

        assert_eq!(plan.actions.len(), 1);
        let action = &plan.actions[0];
        assert_eq!(action.action, Action::Kill);
        assert_eq!(action.routing, ActionRouting::Direct);
        assert_eq!(action.confidence, ActionConfidence::Normal);
        assert!(action.d_state_diagnostics.is_none());
        assert!(action.pre_checks.contains(&PreCheck::VerifyProcessState));

        // Earlier plans saved this check only for a known D-state target.
        let mut saved = action.clone();
        saved
            .pre_checks
            .retain(|c| *c != PreCheck::VerifyProcessState);
        assert!(effective_pre_checks(&saved).contains(&PreCheck::VerifyProcessState));
    }

    #[test]
    fn kill_includes_agent_supervision_precheck() {
        let bundle = DecisionBundle {
            session_id: SessionId("pt-20260115-120000-abcd".to_string()),
            policy: Policy::default(),
            generated_at: Some("2026-01-15T12:00:00Z".to_string()),
            candidates: vec![candidate(42, Action::Kill, 100.0, 1.0)],
        };
        let plan = generate_plan(&bundle);

        let action = &plan.actions[0];
        assert!(action.pre_checks.contains(&PreCheck::CheckAgentSupervision));
    }

    #[test]
    fn pause_includes_agent_supervision_precheck() {
        let bundle = DecisionBundle {
            session_id: SessionId("pt-20260115-120000-abcd".to_string()),
            policy: Policy::default(),
            generated_at: Some("2026-01-15T12:00:00Z".to_string()),
            candidates: vec![candidate(42, Action::Pause, 10.0, 1.0)],
        };
        let plan = generate_plan(&bundle);

        let action = &plan.actions[0];
        assert!(action.pre_checks.contains(&PreCheck::CheckAgentSupervision));
    }
}
