//! Staged action execution protocol.

use crate::action::prechecks::PreCheckProvider;
use crate::plan::{Plan, PlanAction, PreCheck};
use pt_common::ProcessIdentity;
use serde::Serialize;
use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use thiserror::Error;

/// Errors during plan execution.
#[derive(Debug, Error)]
pub enum ExecutionError {
    #[error("failed to acquire action lock")]
    LockUnavailable,
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

/// Errors during action execution.
#[derive(Debug, Error)]
pub enum ActionError {
    #[error("identity mismatch")]
    IdentityMismatch,
    #[error("process not found")]
    ProcessNotFound,
    #[error("permission denied")]
    PermissionDenied,
    #[error("timeout")]
    Timeout,
    #[error("action failed: {0}")]
    Failed(String),
}

/// A phase budget from the approved plan, measured with a monotonic clock.
/// Keep a duration instead of adding to `Instant`, so even the largest saved
/// budget cannot overflow the platform's clock representation. Callers check
/// again immediately before mutation; an expired budget never undoes an effect.
pub(crate) struct ActionDeadline {
    started: Instant,
    budget: Duration,
}

impl ActionDeadline {
    pub(crate) fn new(timeout_ms: u64) -> Self {
        Self {
            started: Instant::now(),
            budget: Duration::from_millis(timeout_ms),
        }
    }

    pub(crate) fn remaining(&self) -> Result<Duration, ActionError> {
        self.budget
            .checked_sub(self.started.elapsed())
            .filter(|remaining| !remaining.is_zero())
            .ok_or(ActionError::Timeout)
    }

    pub(crate) fn check(&self) -> Result<(), ActionError> {
        self.remaining().map(|_| ())
    }
}

/// Status of a single action.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ActionStatus {
    Success,
    IdentityMismatch,
    ProcessNotFound,
    PermissionDenied,
    Timeout,
    Failed,
    Skipped,
    /// Pre-check failed (protected, data-loss risk, etc.)
    PreCheckBlocked {
        check: PreCheck,
        reason: String,
    },
}

/// Per-action result with timing and details.
#[derive(Debug, Clone, Serialize)]
pub struct ActionResult {
    pub action_id: String,
    pub status: ActionStatus,
    pub time_ms: u128,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<String>,
}

/// Summary of execution results.
#[derive(Debug, Clone, Serialize)]
pub struct ExecutionSummary {
    pub actions_attempted: usize,
    pub actions_succeeded: usize,
    pub actions_failed: usize,
}

/// Full execution result with per-action outcomes.
#[derive(Debug, Clone, Serialize)]
pub struct ExecutionResult {
    pub summary: ExecutionSummary,
    pub outcomes: Vec<ActionResult>,
}

/// Trait for executing actions (signals, cgroup ops, etc.).
pub trait ActionRunner {
    fn execute(&self, action: &PlanAction) -> Result<(), ActionError>;
    fn verify(&self, action: &PlanAction) -> Result<(), ActionError>;

    /// Revalidate the identity of the target process before taking action.
    fn revalidate(
        &self,
        _action: &PlanAction,
        _provider: &dyn IdentityProvider,
    ) -> Result<bool, ActionError> {
        Ok(true)
    }
}

/// No-op action runner (used for tests and scaffolding).
#[derive(Debug, Default)]
pub struct NoopActionRunner;

impl ActionRunner for NoopActionRunner {
    fn execute(&self, _action: &PlanAction) -> Result<(), ActionError> {
        Ok(())
    }

    fn verify(&self, _action: &PlanAction) -> Result<(), ActionError> {
        Ok(())
    }
}

/// Trait for revalidating identity before action.
pub trait IdentityProvider {
    fn revalidate(&self, target: &ProcessIdentity) -> Result<bool, ActionError>;
}

/// Static identity provider for tests.
#[derive(Debug, Default)]
pub struct StaticIdentityProvider {
    identities: HashMap<u32, ProcessIdentity>,
}

impl StaticIdentityProvider {
    pub fn with_identity(mut self, identity: ProcessIdentity) -> Self {
        self.identities.insert(identity.pid.0, identity);
        self
    }
}

impl IdentityProvider for StaticIdentityProvider {
    fn revalidate(&self, target: &ProcessIdentity) -> Result<bool, ActionError> {
        match self.identities.get(&target.pid.0) {
            Some(current) => Ok(current.matches(target)),
            None => Ok(false),
        }
    }
}

/// Action executor with staged protocol.
pub struct ActionExecutor<'a> {
    runner: &'a dyn ActionRunner,
    identity_provider: &'a dyn IdentityProvider,
    pre_check_provider: Option<&'a dyn PreCheckProvider>,
    lock_path: PathBuf,
}

/// An execution lock held across both serial checks and pending signal waits.
/// Parallel direct kills use `preflight` before starting a private runner; all
/// other actions use the ordinary complete `execute_action` path.
pub struct LockedActionExecution<'execution, 'providers> {
    executor: &'execution ActionExecutor<'providers>,
    _lock: ActionLock,
}

impl LockedActionExecution<'_, '_> {
    pub fn preflight(&self, action: &PlanAction) -> Result<(), ActionResult> {
        let start = Instant::now();
        self.executor
            .check_action(action)
            .map_err(|(status, details)| ActionResult {
                action_id: action.action_id.clone(),
                status,
                time_ms: start.elapsed().as_millis(),
                details,
            })
    }

    pub fn execute_action(&self, action: &PlanAction) -> ActionResult {
        let start = Instant::now();
        let (status, details) = self.executor.execute_action(action);
        ActionResult {
            action_id: action.action_id.clone(),
            status,
            time_ms: start.elapsed().as_millis(),
            details,
        }
    }
}

impl<'a> ActionExecutor<'a> {
    pub fn new(
        runner: &'a dyn ActionRunner,
        identity_provider: &'a dyn IdentityProvider,
        lock_path: impl Into<PathBuf>,
    ) -> Self {
        Self {
            runner,
            identity_provider,
            pre_check_provider: None,
            lock_path: lock_path.into(),
        }
    }

    /// Set the pre-check provider for safety gates.
    pub fn with_pre_check_provider(mut self, provider: &'a dyn PreCheckProvider) -> Self {
        self.pre_check_provider = Some(provider);
        self
    }

    pub fn begin_execution(&self) -> Result<LockedActionExecution<'_, 'a>, ExecutionError> {
        Ok(LockedActionExecution {
            executor: self,
            _lock: ActionLock::acquire(&self.lock_path)?,
        })
    }

    pub fn execute_plan(&self, plan: &Plan) -> Result<ExecutionResult, ExecutionError> {
        let execution = self.begin_execution()?;
        let mut outcomes = Vec::new();
        let mut succeeded = 0;
        let mut failed = 0;

        for action in &plan.actions {
            let outcome = execution.execute_action(action);
            match &outcome.status {
                ActionStatus::Success => succeeded += 1,
                ActionStatus::Skipped => {}
                _ => failed += 1,
            }

            outcomes.push(outcome);
        }

        Ok(ExecutionResult {
            summary: ExecutionSummary {
                actions_attempted: plan.actions.len(),
                actions_succeeded: succeeded,
                actions_failed: failed,
            },
            outcomes,
        })
    }

    fn execute_action(&self, action: &PlanAction) -> (ActionStatus, Option<String>) {
        if let Err(refusal) = self.check_action(action) {
            return refusal;
        }

        if let Err(err) = self.runner.execute(action) {
            return outcome_from_error(err);
        }

        if let Err(err) = self.runner.verify(action) {
            return outcome_from_error(err);
        }

        (ActionStatus::Success, None)
    }

    fn check_action(&self, action: &PlanAction) -> Result<(), (ActionStatus, Option<String>)> {
        if action.blocked {
            return Err((ActionStatus::Skipped, None));
        }

        // The saved preflight allowance covers identity reads and all live
        // safety checks, including providers that do not have their own clock.
        // Never shorten an evidence window to fit: if it finishes too late,
        // refuse execution (and parallel admission) before any mutation starts.
        let deadline = ActionDeadline::new(action.timeouts.preflight_ms);
        deadline.check().map_err(outcome_from_error)?;

        if action.routing == crate::plan::ActionRouting::Supervisor
            || action.supervisor_restart.is_some()
        {
            if let Err(error) = super::supervisor::restart_binding_for_action(action) {
                return Err(outcome_from_error(error));
            }
            if self.pre_check_provider.is_none() {
                return Err(outcome_from_error(ActionError::Failed(
                    "supervisor restart requires the live plan-aware safety prechecks".to_string(),
                )));
            }
        }

        // The plan's pre-checks plus the ones pt requires for this action type.
        let pre_checks = crate::plan::effective_pre_checks(action);

        // Run identity verification pre-check first
        if pre_checks.contains(&PreCheck::VerifyIdentity) {
            match self.identity_provider.revalidate(&action.target) {
                Ok(true) => {}
                Ok(false) => return Err(outcome_from_error(ActionError::IdentityMismatch)),
                Err(error) => {
                    return Err((ActionStatus::IdentityMismatch, Some(error.to_string())));
                }
            }
        }
        deadline.check().map_err(outcome_from_error)?;

        // Just-in-time revalidation by the runner itself
        match self.runner.revalidate(action, self.identity_provider) {
            Ok(true) => {}
            Ok(false) => return Err(outcome_from_error(ActionError::IdentityMismatch)),
            Err(error) => return Err(outcome_from_error(error)),
        }
        deadline.check().map_err(outcome_from_error)?;

        // Run other pre-checks (protected, data-loss, supervisor, session safety)
        if let Some(provider) = self.pre_check_provider {
            let results = provider.run_checks_for_plan(action);

            // If any pre-check fails, block the action
            for result in results {
                if let crate::action::prechecks::PreCheckResult::Blocked { check, reason } = result
                {
                    return Err((ActionStatus::PreCheckBlocked { check, reason }, None));
                }
            }
        }

        deadline.check().map_err(outcome_from_error)
    }
}

fn outcome_from_error(error: ActionError) -> (ActionStatus, Option<String>) {
    // A failed action can already have changed part of its target. Preserve the
    // runner's explanation in persisted/JSON outcomes instead of discarding it.
    let details = error.to_string();
    (status_from_error(error), Some(details))
}

fn status_from_error(err: ActionError) -> ActionStatus {
    match err {
        ActionError::IdentityMismatch => ActionStatus::IdentityMismatch,
        ActionError::ProcessNotFound => ActionStatus::ProcessNotFound,
        ActionError::PermissionDenied => ActionStatus::PermissionDenied,
        ActionError::Timeout => ActionStatus::Timeout,
        ActionError::Failed(_) => ActionStatus::Failed,
    }
}

struct ActionLock {
    file: std::fs::File,
}

impl ActionLock {
    fn acquire(path: &Path) -> Result<Self, ExecutionError> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false) // Keep lock file contents (advisory lock only)
            .open(path)?;

        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            let fd = file.as_raw_fd();
            // LOCK_EX = Exclusive lock
            // LOCK_NB = Non-blocking (fail if held)
            let result = unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) };

            if result != 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::WouldBlock {
                    return Err(ExecutionError::LockUnavailable);
                }
                return Err(ExecutionError::Io(err));
            }
        }

        // On non-unix, we just hold the file handle (basic locking)
        // Ideally we'd use a crate like fs2 for cross-platform, but we stick to libc/std

        // Truncate and write our PID
        file.set_len(0)?;
        let mut writer = &file;
        let _ = writer.write_all(format!("{}", std::process::id()).as_bytes());
        let _ = writer.flush();

        Ok(Self { file })
    }
}

impl Drop for ActionLock {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            // Best effort unlock
            unsafe {
                libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
            }
        }
        // Do NOT remove the lock file. Removing it introduces a race condition
        // where a waiting process might acquire a lock on a file descriptor
        // that refers to a deleted inode, while a new process creates a new file.
        // Letting the empty lock file persist is safe and standard practice.
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Policy;
    use crate::decision::{Action, DecisionOutcome, ExpectedLoss};
    use crate::plan::{DecisionBundle, DecisionCandidate};
    use pt_common::{IdentityQuality, ProcessId, SessionId, StartId};
    use tempfile::tempdir;

    fn make_plan() -> Plan {
        let identity = ProcessIdentity {
            pid: ProcessId(123),
            start_id: StartId("boot:1:123".to_string()),
            uid: 1000,
            pgid: None,
            sid: None,
            quality: IdentityQuality::Full,
        };
        let decision = DecisionOutcome {
            expected_loss: vec![ExpectedLoss {
                action: Action::Pause,
                loss: 1.0,
            }],
            optimal_action: Action::Pause,
            sprt_boundary: None,
            posterior_odds_abandoned_vs_useful: None,
            recovery_expectations: None,
            rationale: crate::decision::DecisionRationale {
                chosen_action: Action::Pause,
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
        };
        let bundle = DecisionBundle {
            session_id: SessionId("pt-20260115-120000-abcd".to_string()),
            policy: Policy::default(),
            candidates: vec![DecisionCandidate {
                identity,
                ppid: None,
                decision,
                blocked_reasons: vec![],
                stage_pause_before_kill: false,
                process_state: None,
                parent_identity: None,
                d_state_diagnostics: None,
                supervisor_restart: None,
                memory_cap: None,
                cpu_throttle: None,
            }],
            generated_at: Some("2026-01-15T12:00:00Z".to_string()),
        };
        crate::plan::generate_plan(&bundle)
    }

    #[test]
    fn action_deadline_refuses_zero_and_elapsed_budgets_without_clock_overflow() {
        assert!(matches!(
            ActionDeadline::new(0).check(),
            Err(ActionError::Timeout)
        ));
        let expired = ActionDeadline {
            started: Instant::now() - Duration::from_secs(1),
            budget: Duration::from_millis(1),
        };
        assert!(matches!(expired.remaining(), Err(ActionError::Timeout)));
        let large = ActionDeadline::new(u64::MAX);
        assert!(large.check().is_ok());
        assert!(large.remaining().unwrap() <= Duration::from_millis(u64::MAX));
    }

    #[test]
    fn preflight_budget_covers_identity_runner_and_safety_checks() {
        use crate::action::prechecks::PreCheckResult;
        use std::cell::Cell;

        struct TimedIdentity {
            inner: StaticIdentityProvider,
            delay: Duration,
            calls: Cell<usize>,
        }

        impl IdentityProvider for TimedIdentity {
            fn revalidate(&self, target: &ProcessIdentity) -> Result<bool, ActionError> {
                self.calls.set(self.calls.get() + 1);
                std::thread::sleep(self.delay);
                self.inner.revalidate(target)
            }
        }

        struct TimedRunner {
            delay: Duration,
            revalidations: Cell<usize>,
            executions: Cell<usize>,
            verifications: Cell<usize>,
        }

        impl ActionRunner for TimedRunner {
            fn revalidate(
                &self,
                _: &PlanAction,
                _: &dyn IdentityProvider,
            ) -> Result<bool, ActionError> {
                self.revalidations.set(self.revalidations.get() + 1);
                std::thread::sleep(self.delay);
                Ok(true)
            }

            fn execute(&self, _: &PlanAction) -> Result<(), ActionError> {
                self.executions.set(self.executions.get() + 1);
                Ok(())
            }

            fn verify(&self, _: &PlanAction) -> Result<(), ActionError> {
                self.verifications.set(self.verifications.get() + 1);
                Ok(())
            }
        }

        struct TimedPreChecks {
            delay: Duration,
            started: Cell<usize>,
            completed: Cell<usize>,
        }

        impl PreCheckProvider for TimedPreChecks {
            fn check_not_protected(&self, _: u32) -> PreCheckResult {
                self.started.set(self.started.get() + 1);
                std::thread::sleep(self.delay);
                self.completed.set(self.completed.get() + 1);
                PreCheckResult::Passed
            }

            fn check_data_loss(&self, _: u32) -> PreCheckResult {
                PreCheckResult::Passed
            }

            fn check_supervisor(&self, _: u32) -> PreCheckResult {
                PreCheckResult::Passed
            }

            fn check_session_safety(&self, _: u32, _: Option<u32>) -> PreCheckResult {
                PreCheckResult::Passed
            }
        }

        for scenario in ["zero", "identity", "runner", "checks", "within_budget"] {
            let within_budget = scenario == "within_budget";
            let delay_for = |phase: &str| {
                if scenario == phase {
                    Duration::from_millis(20)
                } else {
                    Duration::ZERO
                }
            };
            let mut plan = make_plan();
            if !within_budget {
                plan.actions[0].timeouts.preflight_ms = if scenario == "zero" { 0 } else { 1 };
            }
            let dir = tempdir().unwrap();
            let identity = TimedIdentity {
                inner: StaticIdentityProvider::default()
                    .with_identity(plan.actions[0].target.clone()),
                delay: delay_for("identity"),
                calls: Cell::new(0),
            };
            let runner = TimedRunner {
                delay: delay_for("runner"),
                revalidations: Cell::new(0),
                executions: Cell::new(0),
                verifications: Cell::new(0),
            };
            let prechecks = TimedPreChecks {
                delay: delay_for("checks"),
                started: Cell::new(0),
                completed: Cell::new(0),
            };
            let executor = ActionExecutor::new(&runner, &identity, dir.path().join("lock"))
                .with_pre_check_provider(&prechecks);
            let expected = if within_budget {
                ActionStatus::Success
            } else {
                ActionStatus::Timeout
            };

            let result = executor.execute_plan(&plan).unwrap();
            assert_eq!(result.summary.actions_attempted, 1, "{scenario}");
            assert_eq!(
                result.summary.actions_succeeded,
                usize::from(within_budget),
                "{scenario}"
            );
            assert_eq!(
                result.summary.actions_failed,
                usize::from(!within_budget),
                "{scenario}"
            );
            assert_eq!(result.outcomes[0].status, expected, "{scenario}");
            assert_eq!(result.outcomes[0].action_id, plan.actions[0].action_id);
            if !within_budget {
                assert_eq!(result.outcomes[0].details.as_deref(), Some("timeout"));
            }
            let serialized = serde_json::to_value(&result).unwrap();
            assert_eq!(
                serialized["outcomes"][0]["status"],
                if within_budget { "success" } else { "timeout" },
                "{scenario}"
            );

            let execution = executor.begin_execution().unwrap();
            let admission = execution.preflight(&plan.actions[0]);
            if within_budget {
                admission.unwrap();
            } else {
                let refusal = admission.unwrap_err();
                assert_eq!(refusal.status, ActionStatus::Timeout, "{scenario}");
                assert_eq!(refusal.action_id, plan.actions[0].action_id);
            }
            assert_eq!(
                execution.execute_action(&plan.actions[0]).status,
                expected,
                "{scenario}"
            );
            assert_eq!(
                runner.executions.get(),
                2 * usize::from(within_budget),
                "{scenario}"
            );
            assert_eq!(
                runner.verifications.get(),
                2 * usize::from(within_budget),
                "{scenario}"
            );
            if scenario == "zero" {
                assert_eq!(identity.calls.get(), 0);
                assert_eq!(runner.revalidations.get(), 0);
                assert_eq!(prechecks.completed.get(), 0);
            }
            if scenario == "identity" {
                assert_eq!(runner.revalidations.get(), 0);
                assert_eq!(prechecks.completed.get(), 0);
            }
            if scenario == "runner" {
                assert_eq!(prechecks.completed.get(), 0);
            }
            if scenario == "checks" {
                assert_eq!(
                    prechecks.completed.get(),
                    prechecks.started.get(),
                    "an observation that starts must finish without its evidence window being shortened"
                );
                assert!(prechecks.completed.get() <= 3);
            }
        }
    }

    #[test]
    fn identity_mismatch_blocks_action() {
        let plan = make_plan();
        let dir = tempdir().expect("tempdir");
        let runner = NoopActionRunner;
        let identity_provider = StaticIdentityProvider::default();
        let executor = ActionExecutor::new(&runner, &identity_provider, dir.path().join("lock"));
        let result = executor.execute_plan(&plan).expect("execute");
        assert_eq!(result.outcomes[0].status, ActionStatus::IdentityMismatch);
    }

    #[test]
    fn locked_preflight_does_not_execute_and_retains_the_action_lock() {
        struct CountingRunner(std::cell::Cell<usize>);
        impl ActionRunner for CountingRunner {
            fn execute(&self, _: &PlanAction) -> Result<(), ActionError> {
                self.0.set(self.0.get() + 1);
                Ok(())
            }
            fn verify(&self, _: &PlanAction) -> Result<(), ActionError> {
                Ok(())
            }
        }
        let plan = make_plan();
        let dir = tempdir().unwrap();
        let identities =
            StaticIdentityProvider::default().with_identity(plan.actions[0].target.clone());
        let runner = CountingRunner(std::cell::Cell::new(0));
        let executor = ActionExecutor::new(&runner, &identities, dir.path().join("lock"));
        let execution = executor.begin_execution().unwrap();
        execution.preflight(&plan.actions[0]).unwrap();
        assert_eq!(runner.0.get(), 0, "preflight cannot send signals");
        #[cfg(unix)]
        assert!(matches!(
            executor.begin_execution(),
            Err(ExecutionError::LockUnavailable)
        ));
        let mut stale = plan.actions[0].clone();
        stale.target.uid += 1;
        assert_eq!(
            execution.preflight(&stale).unwrap_err().status,
            ActionStatus::IdentityMismatch
        );
        assert_eq!(runner.0.get(), 0);
        assert_eq!(
            execution.execute_action(&plan.actions[0]).status,
            ActionStatus::Success
        );
        assert_eq!(runner.0.get(), 1);
        drop(execution);
        assert!(executor.begin_execution().is_ok());
    }

    #[test]
    fn locked_preflight_preserves_the_required_live_protection_gate() {
        use crate::action::prechecks::PreCheckResult;

        struct Protected;
        impl PreCheckProvider for Protected {
            fn check_not_protected(&self, _: u32) -> PreCheckResult {
                PreCheckResult::Blocked {
                    check: PreCheck::CheckNotProtected,
                    reason: "protected test target".into(),
                }
            }
            fn check_data_loss(&self, _: u32) -> PreCheckResult {
                panic!("protection must run before data-loss probes")
            }
            fn check_supervisor(&self, _: u32) -> PreCheckResult {
                panic!("protection already refused this target")
            }
            fn check_session_safety(&self, _: u32, _: Option<u32>) -> PreCheckResult {
                panic!("protection already refused this target")
            }
        }
        let mut plan = make_plan();
        plan.actions[0].pre_checks.clear();
        let identities =
            StaticIdentityProvider::default().with_identity(plan.actions[0].target.clone());
        let runner = NoopActionRunner;
        let prechecks = Protected;
        let dir = tempdir().unwrap();
        let executor = ActionExecutor::new(&runner, &identities, dir.path().join("lock"))
            .with_pre_check_provider(&prechecks);
        let execution = executor.begin_execution().unwrap();
        assert!(matches!(
            execution.preflight(&plan.actions[0]).unwrap_err().status,
            ActionStatus::PreCheckBlocked {
                check: PreCheck::CheckNotProtected,
                ..
            }
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn supervisor_restart_cannot_bypass_plan_aware_prechecks() {
        struct CountingRunner(std::cell::Cell<bool>);
        impl ActionRunner for CountingRunner {
            fn execute(&self, _: &PlanAction) -> Result<(), ActionError> {
                self.0.set(true);
                Ok(())
            }
            fn verify(&self, _: &PlanAction) -> Result<(), ActionError> {
                Ok(())
            }
        }
        let mut plan = make_plan();
        let action = &mut plan.actions[0];
        action.action = crate::decision::Action::Restart;
        action.routing = crate::plan::ActionRouting::Supervisor;
        // SAFETY: geteuid only reads the test process's credentials.
        let uid = unsafe { libc::geteuid() };
        action.target.uid = uid;
        action.supervisor_restart = Some(crate::action::SystemdUserServiceBinding {
            target: action.target.clone(),
            unit: "worker-proof.service".into(),
            control_group: format!(
                "/user.slice/user-{uid}.slice/user@{uid}.service/worker-proof.service"
            ),
            invocation_id: "1234567890abcdef1234567890abcdef".into(),
        });
        let identities = StaticIdentityProvider::default().with_identity(action.target.clone());
        let runner = CountingRunner(std::cell::Cell::new(false));
        let dir = tempdir().unwrap();
        let executor = ActionExecutor::new(&runner, &identities, dir.path().join("restart.lock"));
        let result = executor.execute_plan(&plan).unwrap();
        assert_eq!(result.outcomes[0].status, ActionStatus::Failed);
        assert!(!runner.0.get());

        let provider = crate::action::NoopPreCheckProvider;
        let executor = executor.with_pre_check_provider(&provider);
        let result = executor.execute_plan(&plan).unwrap();
        assert!(matches!(
            result.outcomes[0].status,
            ActionStatus::PreCheckBlocked {
                check: PreCheck::CheckSupervisor,
                ..
            }
        ));
        assert!(!runner.0.get());
    }

    #[test]
    fn execution_and_verification_failures_preserve_partial_action_details() {
        struct PartialRunner {
            fail_during_verify: bool,
        }
        const DETAIL: &str = "renice incomplete: permission denied; 1 thread priority write(s) already succeeded; changes were not rolled back";
        impl ActionRunner for PartialRunner {
            fn execute(&self, _: &PlanAction) -> Result<(), ActionError> {
                if self.fail_during_verify {
                    Ok(())
                } else {
                    Err(ActionError::Failed(DETAIL.into()))
                }
            }
            fn verify(&self, _: &PlanAction) -> Result<(), ActionError> {
                assert!(
                    self.fail_during_verify,
                    "verification must not run after execution failure"
                );
                Err(ActionError::Failed(DETAIL.into()))
            }
        }
        for fail_during_verify in [false, true] {
            let plan = make_plan();
            let dir = tempdir().expect("tempdir");
            let runner = PartialRunner { fail_during_verify };
            let provider =
                StaticIdentityProvider::default().with_identity(plan.actions[0].target.clone());
            let executor = ActionExecutor::new(&runner, &provider, dir.path().join("lock"));
            let result = executor.execute_plan(&plan).expect("execute");
            assert_eq!(result.summary.actions_failed, 1);
            assert_eq!(result.outcomes[0].status, ActionStatus::Failed);
            let expected = format!("action failed: {DETAIL}");
            assert_eq!(
                result.outcomes[0].details.as_deref(),
                Some(expected.as_str())
            );
            let json = serde_json::to_value(&result).expect("serialize outcome");
            assert!(json["outcomes"][0]["details"]
                .as_str()
                .unwrap()
                .contains("changes were not rolled back"));
        }
    }

    #[test]
    fn lock_contention_returns_error() {
        let plan = make_plan();
        let dir = tempdir().expect("tempdir");
        let lock_path = dir.path().join("lock");
        let _held = ActionLock::acquire(&lock_path).expect("lock");
        let runner = NoopActionRunner;
        let identity_provider = StaticIdentityProvider::default();
        let executor = ActionExecutor::new(&runner, &identity_provider, lock_path);
        let err = executor.execute_plan(&plan).unwrap_err();
        match err {
            ExecutionError::LockUnavailable => {}
            _ => panic!("unexpected error"),
        }
    }

    // ── ActionStatus serde ──────────────────────────────────────────

    #[test]
    fn action_status_serde_success() {
        let json = serde_json::to_string(&ActionStatus::Success).unwrap();
        assert_eq!(json, r#""success""#);
    }

    #[test]
    fn action_status_serde_identity_mismatch() {
        let json = serde_json::to_string(&ActionStatus::IdentityMismatch).unwrap();
        assert_eq!(json, r#""identity_mismatch""#);
    }

    #[test]
    fn action_status_serde_permission_denied() {
        let json = serde_json::to_string(&ActionStatus::PermissionDenied).unwrap();
        assert_eq!(json, r#""permission_denied""#);
    }

    #[test]
    fn action_status_serde_timeout() {
        let json = serde_json::to_string(&ActionStatus::Timeout).unwrap();
        assert_eq!(json, r#""timeout""#);
    }

    #[test]
    fn action_status_serde_failed() {
        let json = serde_json::to_string(&ActionStatus::Failed).unwrap();
        assert_eq!(json, r#""failed""#);
    }

    #[test]
    fn action_status_serde_skipped() {
        let json = serde_json::to_string(&ActionStatus::Skipped).unwrap();
        assert_eq!(json, r#""skipped""#);
    }

    #[test]
    fn action_status_serde_pre_check_blocked() {
        let status = ActionStatus::PreCheckBlocked {
            check: PreCheck::VerifyIdentity,
            reason: "pid changed".to_string(),
        };
        let json = serde_json::to_string(&status).unwrap();
        assert!(json.contains("pre_check_blocked"));
        assert!(json.contains("pid changed"));
    }

    #[test]
    fn action_status_eq() {
        assert_eq!(ActionStatus::Success, ActionStatus::Success);
        assert_ne!(ActionStatus::Success, ActionStatus::Failed);
    }

    // ── status_from_error ───────────────────────────────────────────

    #[test]
    fn status_from_error_identity_mismatch() {
        assert_eq!(
            status_from_error(ActionError::IdentityMismatch),
            ActionStatus::IdentityMismatch
        );
    }

    #[test]
    fn status_from_error_permission_denied() {
        assert_eq!(
            status_from_error(ActionError::PermissionDenied),
            ActionStatus::PermissionDenied
        );
    }

    #[test]
    fn status_from_error_timeout() {
        assert_eq!(
            status_from_error(ActionError::Timeout),
            ActionStatus::Timeout
        );
    }

    #[test]
    fn status_from_error_failed() {
        assert_eq!(
            status_from_error(ActionError::Failed("err".into())),
            ActionStatus::Failed
        );
    }

    // ── ActionError display ─────────────────────────────────────────

    #[test]
    fn action_error_display() {
        assert_eq!(
            ActionError::IdentityMismatch.to_string(),
            "identity mismatch"
        );
        assert_eq!(
            ActionError::PermissionDenied.to_string(),
            "permission denied"
        );
        assert_eq!(ActionError::Timeout.to_string(), "timeout");
        assert!(ActionError::Failed("oops".into())
            .to_string()
            .contains("oops"));
    }

    // ── ExecutionError display ──────────────────────────────────────

    #[test]
    fn execution_error_display() {
        assert!(ExecutionError::LockUnavailable.to_string().contains("lock"));
    }

    // ── NoopActionRunner ────────────────────────────────────────────

    #[test]
    fn noop_runner_execute_succeeds() {
        let runner = NoopActionRunner;
        let plan = make_plan();
        assert!(runner.execute(&plan.actions[0]).is_ok());
    }

    #[test]
    fn noop_runner_verify_succeeds() {
        let runner = NoopActionRunner;
        let plan = make_plan();
        assert!(runner.verify(&plan.actions[0]).is_ok());
    }

    // ── StaticIdentityProvider ──────────────────────────────────────

    #[test]
    fn static_identity_provider_empty_returns_false() {
        let provider = StaticIdentityProvider::default();
        let identity = ProcessIdentity {
            pid: ProcessId(1),
            start_id: StartId("boot:1:1".to_string()),
            uid: 1000,
            pgid: None,
            sid: None,
            quality: IdentityQuality::Full,
        };
        assert!(!provider.revalidate(&identity).unwrap());
    }

    #[test]
    fn static_identity_provider_with_matching_identity() {
        let identity = ProcessIdentity {
            pid: ProcessId(123),
            start_id: StartId("boot:1:123".to_string()),
            uid: 1000,
            pgid: None,
            sid: None,
            quality: IdentityQuality::Full,
        };
        let provider = StaticIdentityProvider::default().with_identity(identity.clone());
        assert!(provider.revalidate(&identity).unwrap());
    }

    #[test]
    fn static_identity_provider_pid_not_found() {
        let identity_in = ProcessIdentity {
            pid: ProcessId(123),
            start_id: StartId("boot:1:123".to_string()),
            uid: 1000,
            pgid: None,
            sid: None,
            quality: IdentityQuality::Full,
        };
        let provider = StaticIdentityProvider::default().with_identity(identity_in);
        let query = ProcessIdentity {
            pid: ProcessId(999),
            start_id: StartId("boot:1:999".to_string()),
            uid: 1000,
            pgid: None,
            sid: None,
            quality: IdentityQuality::Full,
        };
        assert!(!provider.revalidate(&query).unwrap());
    }

    // ── ActionLock ──────────────────────────────────────────────────

    #[test]
    fn action_lock_acquires_and_writes_pid() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("action.lock");
        {
            let _lock = ActionLock::acquire(&path).unwrap();
            assert!(path.exists());
            let content = std::fs::read_to_string(&path).unwrap();
            let pid: u32 = content.trim().parse().unwrap();
            assert_eq!(pid, std::process::id());
        }
        // After drop, lock file is NOT removed (per design comment in code)
        assert!(path.exists());
    }

    #[test]
    fn action_lock_double_acquire_fails() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("double.lock");
        let _lock1 = ActionLock::acquire(&path).unwrap();
        let result = ActionLock::acquire(&path);
        assert!(result.is_err());
    }

    // ── ActionResult serialization ──────────────────────────────────

    #[test]
    fn action_result_serializes() {
        let r = ActionResult {
            action_id: "act-1".to_string(),
            status: ActionStatus::Success,
            time_ms: 42,
            details: None,
        };
        let json = serde_json::to_string(&r).unwrap();
        assert!(json.contains("act-1"));
        assert!(json.contains("success"));
        assert!(!json.contains("details")); // skip_serializing_if None
    }

    #[test]
    fn action_result_with_details() {
        let r = ActionResult {
            action_id: "act-2".to_string(),
            status: ActionStatus::Failed,
            time_ms: 100,
            details: Some("something went wrong".to_string()),
        };
        let json = serde_json::to_string(&r).unwrap();
        assert!(json.contains("something went wrong"));
    }

    // ── ExecutionResult serialization ────────────────────────────────

    #[test]
    fn execution_result_serializes() {
        let r = ExecutionResult {
            summary: ExecutionSummary {
                actions_attempted: 3,
                actions_succeeded: 2,
                actions_failed: 1,
            },
            outcomes: vec![],
        };
        let json = serde_json::to_string(&r).unwrap();
        assert!(json.contains("\"actions_attempted\":3"));
        assert!(json.contains("\"actions_succeeded\":2"));
    }

    // ── ActionExecutor success path ─────────────────────────────────

    #[test]
    fn executor_success_with_matching_identity() {
        let plan = make_plan();
        let dir = tempdir().unwrap();
        let runner = NoopActionRunner;
        let target_identity = plan.actions[0].target.clone();
        let identity_provider = StaticIdentityProvider::default().with_identity(target_identity);
        let executor = ActionExecutor::new(&runner, &identity_provider, dir.path().join("lock"));
        let result = executor.execute_plan(&plan).unwrap();
        assert_eq!(result.outcomes[0].status, ActionStatus::Success);
        assert_eq!(result.summary.actions_succeeded, 1);
        assert_eq!(result.summary.actions_failed, 0);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn executor_passes_action_context_to_live_protection_without_bypassing_other_protections() {
        use crate::action::prechecks::{LivePreCheckConfig, LivePreCheckProvider, PreCheckResult};
        use crate::config::policy::Guardrails;

        // Exercise real live protection through executor dispatch. Isolate
        // unrelated probes, and use a no-op runner: no process is signalled.
        struct ProtectionOnly(LivePreCheckProvider);
        impl PreCheckProvider for ProtectionOnly {
            fn check_not_protected(&self, pid: u32) -> PreCheckResult {
                self.0.check_not_protected(pid)
            }

            fn check_not_protected_for_action(&self, pid: u32, action: Action) -> PreCheckResult {
                self.0.check_not_protected_for_action(pid, action)
            }

            fn check_data_loss(&self, _pid: u32) -> PreCheckResult {
                PreCheckResult::Passed
            }

            fn check_supervisor(&self, _pid: u32) -> PreCheckResult {
                PreCheckResult::Passed
            }

            fn check_session_safety(&self, _pid: u32, _sid: Option<u32>) -> PreCheckResult {
                PreCheckResult::Passed
            }
        }

        let mut guardrails = Guardrails {
            protected_patterns: Vec::new(),
            protected_users: Vec::new(),
            never_kill_pid: Vec::new(),
            never_kill_ppid: Vec::new(),
            ..Guardrails::default()
        };
        let provider = ProtectionOnly(
            LivePreCheckProvider::new(Some(&guardrails), LivePreCheckConfig::default()).unwrap(),
        );
        let mut plan = make_plan();
        plan.actions[0].target.pid = ProcessId(u32::MAX);
        // An edited saved plan must not opt out of mandatory apply-time safety.
        plan.actions[0].pre_checks.clear();
        let identity_provider =
            StaticIdentityProvider::default().with_identity(plan.actions[0].target.clone());
        let runner = NoopActionRunner;
        let dir = tempdir().unwrap().keep();

        for action in [
            Action::Kill,
            Action::Restart,
            Action::Pause,
            Action::Freeze,
            Action::Throttle,
            Action::CapMemory,
            Action::Renice,
            Action::Quarantine,
        ] {
            plan.actions[0].action = action;
            let executor = ActionExecutor::new(&runner, &identity_provider, dir.join("lock"))
                .with_pre_check_provider(&provider);
            let result = executor.execute_plan(&plan).unwrap();
            assert!(
                matches!(&result.outcomes[0].status, ActionStatus::PreCheckBlocked {
                    check: PreCheck::CheckNotProtected, reason
                } if reason.contains("complete infrastructure evidence")
                    || reason.contains("protection evidence unavailable")),
                "{action:?}: {:?}",
                result.outcomes[0].status
            );
        }
        plan.actions[0].action = Action::Keep;
        let executor = ActionExecutor::new(&runner, &identity_provider, dir.join("lock"))
            .with_pre_check_provider(&provider);
        let result = executor.execute_plan(&plan).unwrap();
        assert_eq!(result.outcomes[0].status, ActionStatus::Success, "Keep");

        // Unreadable metadata must also refuse recovery actions until identity
        // metadata is observable; explicit protected PIDs still take precedence.
        for action in [Action::Resume, Action::Unfreeze, Action::Unquarantine] {
            plan.actions[0].action = action;
            let executor = ActionExecutor::new(&runner, &identity_provider, dir.join("lock"))
                .with_pre_check_provider(&provider);
            let result = executor.execute_plan(&plan).unwrap();
            assert!(
                matches!(&result.outcomes[0].status, ActionStatus::PreCheckBlocked {
                    check: PreCheck::CheckNotProtected, reason
                } if reason.contains("protection evidence unavailable")),
                "{action:?}: {:?}",
                result.outcomes[0].status
            );
        }

        guardrails.never_kill_pid.push(u32::MAX);
        let provider = ProtectionOnly(
            LivePreCheckProvider::new(Some(&guardrails), LivePreCheckConfig::default()).unwrap(),
        );
        for action in [Action::Resume, Action::Unfreeze, Action::Unquarantine] {
            plan.actions[0].action = action;
            let executor = ActionExecutor::new(&runner, &identity_provider, dir.join("lock"))
                .with_pre_check_provider(&provider);
            let result = executor.execute_plan(&plan).unwrap();
            assert!(
                matches!(&result.outcomes[0].status, ActionStatus::PreCheckBlocked {
                    check: PreCheck::CheckNotProtected, reason
                } if reason.contains("protected PID")),
                "{action:?}: {:?}",
                result.outcomes[0].status
            );
        }
    }

    #[test]
    fn executor_blocked_action_skipped() {
        let mut plan = make_plan();
        plan.actions[0].blocked = true;
        let dir = tempdir().unwrap();
        let runner = NoopActionRunner;
        let identity_provider = StaticIdentityProvider::default();
        let executor = ActionExecutor::new(&runner, &identity_provider, dir.path().join("lock"));
        let result = executor.execute_plan(&plan).unwrap();
        assert_eq!(result.outcomes[0].status, ActionStatus::Skipped);
        // Skipped actions don't count as succeeded or failed
        assert_eq!(result.summary.actions_succeeded, 0);
        assert_eq!(result.summary.actions_failed, 0);
    }

    #[test]
    fn executor_empty_plan() {
        let mut plan = make_plan();
        plan.actions.clear();
        let dir = tempdir().unwrap();
        let runner = NoopActionRunner;
        let identity_provider = StaticIdentityProvider::default();
        let executor = ActionExecutor::new(&runner, &identity_provider, dir.path().join("lock"));
        let result = executor.execute_plan(&plan).unwrap();
        assert_eq!(result.summary.actions_attempted, 0);
        assert!(result.outcomes.is_empty());
    }

    #[test]
    fn executor_has_timing() {
        let plan = make_plan();
        let dir = tempdir().unwrap();
        let runner = NoopActionRunner;
        let identity_provider = StaticIdentityProvider::default();
        let executor = ActionExecutor::new(&runner, &identity_provider, dir.path().join("lock"));
        let result = executor.execute_plan(&plan).unwrap();
        // time_ms should be a small non-negative number (noop is fast)
        assert!(result.outcomes[0].time_ms < 1000);
    }
}
