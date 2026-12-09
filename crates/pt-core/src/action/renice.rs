//! Renice (priority adjustment) action execution.
//!
//! Implements process priority adjustment using setpriority(2) with:
//! - TOCTOU safety via identity revalidation
//! - Linux task enumeration and per-thread identity/priority verification
//! - Graceful handling of permission denied
//! - Reversal metadata capture for undo operations

#[cfg(unix)]
use super::executor::ActionDeadline;
use super::executor::{ActionError, ActionRunner};
#[cfg(target_os = "linux")]
use super::reversal::{PreparedReversal, ReversalJournal, ReversalStatus};
use crate::decision::Action;
use crate::plan::PlanAction;
use serde::{Deserialize, Serialize};
#[cfg(target_os = "linux")]
use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
};
#[cfg(target_os = "linux")]
use tracing::{debug, info};

/// Default nice value to apply (positive = lower priority).
pub const DEFAULT_NICE_VALUE: i32 = 10;

/// Maximum nice value allowed (19 = lowest priority).
pub const MAX_NICE_VALUE: i32 = 19;

/// Renice action runner configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReniceConfig {
    /// Nice value to set (0-19 for unprivileged, -20 to 19 for root).
    pub nice_value: i32,
    /// Whether to clamp nice values to valid range instead of erroring.
    pub clamp_to_range: bool,
    /// Whether to record previous nice value for reversal.
    pub capture_reversal: bool,
}

impl Default for ReniceConfig {
    fn default() -> Self {
        Self {
            nice_value: DEFAULT_NICE_VALUE,
            clamp_to_range: true,
            capture_reversal: true,
        }
    }
}

/// Captured state for reversal of renice action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReniceReversalMetadata {
    /// PID of the reniced process.
    pub pid: u32,

    /// Previous nice value before renice was applied.
    pub previous_nice: i32,

    /// New nice value that was applied.
    pub applied_nice: i32,

    /// Timestamp when renice was applied.
    pub applied_at: String,

    /// Original process incarnation, required for restoration on every platform.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<pt_common::ProcessIdentity>,

    /// Exact Linux thread priorities. A leader's nice value is not a process-wide snapshot.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub threads: Vec<ReniceThreadReversal>,
}

/// Identity-bound prior state of one Linux thread, for exact restoration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReniceThreadReversal {
    pub tid: u32,
    pub start_ticks: u64,
    pub uid: u32,
    pub previous_nice: i32,
    pub applied_nice: i32,
}

/// Result of a renice operation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReniceResult {
    /// Whether the renice was successful.
    pub success: bool,

    /// New effective nice value.
    pub effective_nice: Option<i32>,

    /// Reversal metadata if captured.
    pub reversal: Option<ReniceReversalMetadata>,

    /// Error message if failed.
    pub error: Option<String>,
}

/// Renice action runner using setpriority(2).
#[derive(Debug)]
pub struct ReniceActionRunner {
    config: ReniceConfig,
    #[cfg(target_os = "linux")]
    reversal_journal: Option<Arc<ReversalJournal>>,
    #[cfg(target_os = "linux")]
    reversal_ownership_root: Option<PathBuf>,
    #[cfg(target_os = "linux")]
    applied: Mutex<Option<AppliedRenice>>,
}

#[cfg(target_os = "linux")]
#[derive(Debug)]
struct AppliedRenice {
    action_id: String,
    metadata: ReniceReversalMetadata,
    reversal: PreparedReversal,
}

impl ReniceActionRunner {
    pub fn new(config: ReniceConfig) -> Self {
        Self {
            config,
            #[cfg(target_os = "linux")]
            reversal_journal: None,
            #[cfg(target_os = "linux")]
            reversal_ownership_root: None,
            #[cfg(target_os = "linux")]
            applied: Mutex::new(None),
        }
    }

    pub fn with_defaults() -> Self {
        Self::new(ReniceConfig::default())
    }

    /// Persist exact thread priorities before any journaled priority change.
    #[cfg(target_os = "linux")]
    pub fn with_reversal_journal(mut self, journal: Arc<ReversalJournal>) -> Self {
        self.reversal_journal = Some(journal);
        self
    }

    /// Unjournaled callers must not supersede a durable priority restoration.
    #[cfg(target_os = "linux")]
    pub fn with_reversal_ownership_guard(mut self, sessions_root: PathBuf) -> Self {
        self.reversal_ownership_root = Some(sessions_root);
        self
    }

    /// Get the nice value to use, clamped if configured.
    fn effective_nice_value(&self) -> i32 {
        if self.config.clamp_to_range {
            self.config.nice_value.clamp(-20, MAX_NICE_VALUE)
        } else {
            self.config.nice_value
        }
    }

    /// Set process priority using setpriority(2).
    #[cfg(unix)]
    fn set_priority(
        &self,
        pid: u32,
        nice_value: i32,
        deadline: Option<&ActionDeadline>,
        write_attempted: Option<&std::cell::Cell<bool>>,
    ) -> Result<(), ActionError> {
        // A zero ID means the caller, not an absent/invalid target.
        if pid == 0 || pid > i32::MAX as u32 {
            return Err(ActionError::Failed(
                "invalid priority target PID/TID".into(),
            ));
        }
        if !(-20..=MAX_NICE_VALUE).contains(&nice_value) {
            return Err(ActionError::Failed("invalid priority value".into()));
        }
        super::signal::ensure_action_pid_namespace()?;
        // Namespace inspection can block; the caller's earlier check cannot
        // authorize a new setpriority after that observation consumed the budget.
        if let Some(deadline) = deadline {
            deadline.check()?;
        }
        // Only this syscall can change a priority. Validation and deadline
        // failures above leave a prepared journal entry safe to release.
        if let Some(attempted) = write_attempted {
            attempted.set(true);
        }
        let result =
            unsafe { libc::setpriority(libc::PRIO_PROCESS, pid as libc::id_t, nice_value) };

        if result == 0 {
            return Ok(());
        }

        let err = std::io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::ESRCH) => Err(ActionError::ProcessNotFound),
            Some(libc::EPERM) => Err(ActionError::PermissionDenied),
            Some(libc::EINVAL) => Err(ActionError::Failed("invalid priority value".to_string())),
            Some(libc::EACCES) => Err(ActionError::PermissionDenied),
            _ => Err(ActionError::Failed(err.to_string())),
        }
    }

    /// Get current nice value from /proc/[pid]/stat.
    #[cfg(all(target_os = "linux", test))]
    fn get_nice_value(&self, pid: u32) -> Option<i32> {
        let stat_path = format!("/proc/{pid}/stat");
        let content_bytes = std::fs::read(stat_path).ok()?;
        let content = String::from_utf8_lossy(&content_bytes);

        // Format: pid (comm) state ...
        // Field 19 (0-indexed from start, or field 17 after comm+state) is nice
        let comm_end = content.rfind(')')?;
        let after_comm = content.get(comm_end + 2..)?;
        let fields: Vec<&str> = after_comm.split_whitespace().collect();

        // Fields after (comm) state:
        // 0=state, 1=ppid, 2=pgrp, 3=session, 4=tty_nr, 5=tpgid,
        // 6=flags, 7=minflt, 8=cminflt, 9=majflt, 10=cmajflt,
        // 11=utime, 12=stime, 13=cutime, 14=cstime, 15=priority, 16=nice
        // So nice is at index 16 after the state field
        fields.get(16)?.parse::<i32>().ok()
    }

    /// Current nice value via getpriority(2).
    #[cfg(target_os = "macos")]
    fn get_nice_value(&self, pid: u32) -> Option<i32> {
        if pid <= 1 || pid > i32::MAX as u32 {
            return None;
        }
        // getpriority can legitimately return -1, so errors are told apart by errno.
        // SAFETY: plain libc calls on a pid; errno is thread-local.
        unsafe {
            *libc::__error() = 0;
            let value = libc::getpriority(libc::PRIO_PROCESS, pid as libc::id_t);
            if value == -1 && *libc::__error() != 0 {
                None
            } else {
                Some(value)
            }
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    fn get_nice_value(&self, _pid: u32) -> Option<i32> {
        None
    }

    /// Capture a stable, identity-bound snapshot of every Linux thread.
    /// Restoration refuses new or reused threads for which no prior state was captured.
    #[cfg(target_os = "linux")]
    pub fn capture_reversal_metadata(&self, pid: u32) -> Option<ReniceReversalMetadata> {
        linux_threads::capture(self, pid).ok()
    }

    /// Capture the process-level priority on platforms with process-level nice semantics.
    #[cfg(all(unix, not(target_os = "linux")))]
    pub fn capture_reversal_metadata(&self, pid: u32) -> Option<ReniceReversalMetadata> {
        let target = process_priority::capture_identity(pid).ok()?;
        process_priority::capture(
            &process_priority::LiveProcess(self, None),
            &target,
            self.effective_nice_value(),
        )
        .ok()
    }

    #[cfg(not(unix))]
    pub fn capture_reversal_metadata(&self, _pid: u32) -> Option<ReniceReversalMetadata> {
        None
    }

    /// Restore exact Linux thread priorities, revalidating each captured incarnation.
    /// Raising priority can require CAP_SYS_NICE or a suitable RLIMIT_NICE.
    #[cfg(target_os = "linux")]
    pub fn restore_from_metadata(
        &self,
        metadata: &ReniceReversalMetadata,
    ) -> Result<(), ActionError> {
        linux_threads::restore(&linux_threads::LiveTasks::new(self, None), metadata)
    }

    /// Durable receipts use stricter conditional restoration: a completed undo
    /// cannot authorize a second write, and unrelated priority changes refuse.
    #[cfg(target_os = "linux")]
    pub(crate) fn restore_recorded(
        &self,
        metadata: &ReniceReversalMetadata,
        allow_write: bool,
    ) -> Result<bool, ActionError> {
        linux_threads::restore_conditional(
            &linux_threads::LiveTasks::new(self, None),
            metadata,
            allow_write,
        )
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn observe_restored(
        &self,
        metadata: &ReniceReversalMetadata,
    ) -> Result<(), ActionError> {
        linux_threads::observe_captured(&linux_threads::LiveTasks::new(self, None), metadata, false)
    }

    /// Restore the process-level priority on other Unix platforms.
    #[cfg(all(unix, not(target_os = "linux")))]
    pub fn restore_from_metadata(
        &self,
        metadata: &ReniceReversalMetadata,
    ) -> Result<(), ActionError> {
        process_priority::restore(&process_priority::LiveProcess(self, None), metadata)
    }

    #[cfg(not(unix))]
    pub fn restore_from_metadata(
        &self,
        _metadata: &ReniceReversalMetadata,
    ) -> Result<(), ActionError> {
        Err(ActionError::Failed(
            "renice restoration not supported on this platform".to_string(),
        ))
    }

    /// Linux nice values belong to threads, including threads other than the leader.
    #[cfg(target_os = "linux")]
    fn execute_renice(&self, action: &PlanAction) -> Result<(), ActionError> {
        let deadline = ActionDeadline::new(action.timeouts.execute_ms);
        let mut applied = self
            .applied
            .lock()
            .map_err(|_| ActionError::Failed("renice execution record is unavailable".into()))?;
        *applied = None;
        deadline.check()?;
        let live = linux_threads::LiveTasks::new(self, Some(&deadline));
        let ops = linux_threads::with_budget(&live, || deadline.check());
        let nice = self.effective_nice_value();
        if let Some(journal) = &self.reversal_journal {
            let metadata = linux_threads::capture_for_target(&ops, &action.target, nice)?;
            let reversal = journal.prepare_renice(action, metadata.clone())?;
            let execution = linux_threads::apply_captured(&ops, &metadata);
            reversal.finish_renice_execution(execution, live.write_attempted.get())?;
            *applied = Some(AppliedRenice {
                action_id: action.action_id.clone(),
                metadata,
                reversal,
            });
            Ok(())
        } else {
            if let Some(root) = &self.reversal_ownership_root {
                let metadata = linux_threads::capture_for_target(&ops, &action.target, nice)?;
                super::reversal::ensure_renice_unowned(root, &metadata)?;
            }
            linux_threads::apply(&ops, &action.target, nice)
        }
    }

    /// Execute a process-level priority change on other Unix platforms.
    #[cfg(all(unix, not(target_os = "linux")))]
    fn execute_renice(&self, action: &PlanAction) -> Result<(), ActionError> {
        let deadline = ActionDeadline::new(action.timeouts.execute_ms);
        deadline.check()?;
        let live = process_priority::LiveProcess(self, Some(&deadline));
        let ops = process_priority::with_budget(&live, || deadline.check());
        process_priority::apply(&ops, &action.target, self.effective_nice_value())
    }

    #[cfg(target_os = "linux")]
    fn verify_renice(&self, action: &PlanAction) -> Result<(), ActionError> {
        let deadline = ActionDeadline::new(action.timeouts.verify_ms);
        deadline.check()?;
        let live = linux_threads::LiveTasks::new(self, Some(&deadline));
        let ops = linux_threads::with_budget(&live, || deadline.check());
        if self.reversal_journal.is_some() {
            let applied = self.applied.lock().map_err(|_| {
                ActionError::Failed("renice execution record is unavailable".into())
            })?;
            let applied = applied.as_ref().ok_or_else(|| {
                ActionError::Failed(
                    "cannot verify journaled renice without its execution record".into(),
                )
            })?;
            if applied.action_id != action.action_id
                || applied.metadata.identity.as_ref() != Some(&action.target)
            {
                return Err(ActionError::IdentityMismatch);
            }
            return applied.reversal.finish(
                linux_threads::observe_captured(&ops, &applied.metadata, true)
                    .and_then(|()| deadline.check()),
                ReversalStatus::Verified,
            );
        }
        linux_threads::verify(&ops, &action.target, self.effective_nice_value())
            .and_then(|()| deadline.check())
    }

    /// Verify a process-level priority change on other Unix platforms.
    #[cfg(all(unix, not(target_os = "linux")))]
    fn verify_renice(&self, action: &PlanAction) -> Result<(), ActionError> {
        let deadline = ActionDeadline::new(action.timeouts.verify_ms);
        deadline.check()?;
        let live = process_priority::LiveProcess(self, Some(&deadline));
        let ops = process_priority::with_budget(&live, || deadline.check());
        process_priority::verify(&ops, &action.target, self.effective_nice_value())
            .and_then(|()| deadline.check())
    }

    #[cfg(all(unix, any(not(target_os = "linux"), test)))]
    fn verify_observed_priority(actual: Option<i32>, expected: i32) -> Result<(), ActionError> {
        match actual {
            // At or below the target priority (never raised by execute_renice).
            Some(actual) if actual >= expected => Ok(()),
            Some(actual) => Err(ActionError::Failed(format!(
                "nice value mismatch: expected {expected}, got {actual}"
            ))),
            None => Err(ActionError::Failed(
                "unable to observe process priority; renice is unverified".to_string(),
            )),
        }
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn validate_reversal_metadata(
    metadata: &ReniceReversalMetadata,
) -> Result<(), ActionError> {
    linux_threads::validate_saved(metadata)
}

/// Process-level nice semantics on macOS. Identity observations bracket each
/// priority read and are repeated at the write boundary. Unlike Linux signals,
/// setpriority has no pidfd form: these guards detect reuse and changes but do
/// not make the identity/priority observations and the numeric-PID syscall
/// atomic against process exit or another actor's concurrent adjustment.
#[cfg(all(unix, any(not(target_os = "linux"), test)))]
mod process_priority {
    use super::*;
    use pt_common::ProcessIdentity;

    pub(super) trait ProcessOps {
        fn revalidate(&self, target: &ProcessIdentity) -> Result<(), ActionError>;
        fn read(&self, pid: u32) -> Result<i32, ActionError>;
        fn set(&self, pid: u32, nice: i32) -> Result<(), ActionError>;
    }

    /// Budget every observation and final write without hiding an already
    /// successful syscall from the caller's partial-effect accounting.
    struct BudgetedProcess<'a, T, F> {
        inner: &'a T,
        check: F,
    }

    pub(super) fn with_budget<'a>(
        inner: &'a impl ProcessOps,
        check: impl Fn() -> Result<(), ActionError> + 'a,
    ) -> impl ProcessOps + 'a {
        BudgetedProcess { inner, check }
    }

    impl<T: ProcessOps, F: Fn() -> Result<(), ActionError>> ProcessOps for BudgetedProcess<'_, T, F> {
        fn revalidate(&self, target: &ProcessIdentity) -> Result<(), ActionError> {
            (self.check)()?;
            self.inner.revalidate(target)?;
            (self.check)()
        }

        fn read(&self, pid: u32) -> Result<i32, ActionError> {
            (self.check)()?;
            let value = self.inner.read(pid)?;
            (self.check)()?;
            Ok(value)
        }

        fn set(&self, pid: u32, nice: i32) -> Result<(), ActionError> {
            (self.check)()?;
            self.inner.set(pid, nice)
        }
    }

    #[cfg(not(target_os = "linux"))]
    pub(super) struct LiveProcess<'a>(pub &'a ReniceActionRunner, pub Option<&'a ActionDeadline>);

    #[cfg(not(target_os = "linux"))]
    impl ProcessOps for LiveProcess<'_> {
        fn revalidate(&self, target: &ProcessIdentity) -> Result<(), ActionError> {
            #[cfg(target_os = "macos")]
            {
                use crate::action::executor::IdentityProvider;
                if super::super::signal::LiveIdentityProvider::new().revalidate(target)? {
                    Ok(())
                } else {
                    Err(ActionError::IdentityMismatch)
                }
            }
            #[cfg(not(target_os = "macos"))]
            {
                let _ = target;
                Err(ActionError::Failed(
                    "identity-bound renice is unsupported on this platform".into(),
                ))
            }
        }

        fn read(&self, pid: u32) -> Result<i32, ActionError> {
            self.0.get_nice_value(pid).ok_or_else(|| {
                ActionError::Failed("unable to observe original process priority".into())
            })
        }

        fn set(&self, pid: u32, nice: i32) -> Result<(), ActionError> {
            self.0.set_priority(pid, nice, self.1, None)
        }
    }

    #[cfg(not(target_os = "linux"))]
    pub(super) fn capture_identity(pid: u32) -> Result<ProcessIdentity, ActionError> {
        if pid <= 1 || pid > i32::MAX as u32 {
            return Err(ActionError::IdentityMismatch);
        }
        #[cfg(target_os = "macos")]
        {
            let before = crate::collect::macos::read_bsd_info(pid).ok_or_else(|| {
                ActionError::Failed("cannot capture native process identity".into())
            })?;
            let stat = crate::collect::macos::read_session_stat(pid).ok_or_else(|| {
                ActionError::Failed("cannot capture native process context".into())
            })?;
            let boot = crate::collect::macos::boot_session_id();
            let target = ProcessIdentity::full(
                pid,
                pt_common::StartId::from_macos(
                    boot.as_deref().unwrap_or("unknown"),
                    before.start_us,
                    pid,
                ),
                before.uid,
                Some(u32::try_from(stat.pgrp).map_err(|_| ActionError::IdentityMismatch)?),
                Some(u32::try_from(stat.session).map_err(|_| ActionError::IdentityMismatch)?),
                if boot.is_some() {
                    pt_common::IdentityQuality::Full
                } else {
                    pt_common::IdentityQuality::NoBootId
                },
            );
            if stat.starttime != before.start_us {
                return Err(ActionError::IdentityMismatch);
            }
            validate_target(&target)?;
            use crate::action::executor::IdentityProvider;
            if !super::super::signal::LiveIdentityProvider::new().revalidate(&target)? {
                return Err(ActionError::IdentityMismatch);
            }
            Ok(target)
        }
        #[cfg(not(target_os = "macos"))]
        {
            Err(ActionError::Failed(
                "native process identity capture is unsupported on this platform".into(),
            ))
        }
    }

    fn validate_target(target: &ProcessIdentity) -> Result<(), ActionError> {
        let mut birth = target.start_id.0.split(':');
        if target.pid.0 <= 1
            || target.pid.0 > i32::MAX as u32
            || !target.can_safely_revalidate()
            || !birth.next().is_some_and(|boot| !boot.is_empty())
            || !birth
                .next()
                .is_some_and(|start| start.parse::<u64>().is_ok_and(|start| start > 0))
            || !birth
                .next()
                .is_some_and(|pid| pid.parse::<u32>() == Ok(target.pid.0))
            || birth.next().is_some()
            || target
                .pgid
                .is_some_and(|pgid| pgid == 0 || pgid > i32::MAX as u32)
            || target
                .sid
                .is_some_and(|sid| sid == 0 || sid > i32::MAX as u32)
        {
            return Err(ActionError::IdentityMismatch);
        }
        Ok(())
    }

    fn validate_nice(nice: i32) -> Result<(), ActionError> {
        if !(-20..=MAX_NICE_VALUE).contains(&nice) {
            return Err(ActionError::Failed("invalid priority value".into()));
        }
        Ok(())
    }

    fn observe(ops: &impl ProcessOps, target: &ProcessIdentity) -> Result<i32, ActionError> {
        validate_target(target)?;
        ops.revalidate(target)?;
        let nice = ops.read(target.pid.0)?;
        validate_nice(nice)?;
        ops.revalidate(target)?;
        Ok(nice)
    }

    pub(super) fn capture(
        ops: &impl ProcessOps,
        target: &ProcessIdentity,
        requested: i32,
    ) -> Result<ReniceReversalMetadata, ActionError> {
        validate_nice(requested)?;
        let before = observe(ops, target)?;
        if observe(ops, target)? != before {
            return Err(ActionError::Failed(
                "process priority changed during renice reversal capture".into(),
            ));
        }
        Ok(ReniceReversalMetadata {
            pid: target.pid.0,
            previous_nice: before,
            applied_nice: before.max(requested),
            applied_at: chrono::Utc::now().to_rfc3339(),
            identity: Some(target.clone()),
            threads: Vec::new(),
        })
    }

    pub(super) fn apply(
        ops: &impl ProcessOps,
        target: &ProcessIdentity,
        requested: i32,
    ) -> Result<(), ActionError> {
        validate_nice(requested)?;
        let previous = observe(ops, target)?;
        // Lower priority only; an already lower priority is never raised.
        if previous >= requested {
            return Ok(());
        }
        ops.revalidate(target)?;
        ops.set(target.pid.0, requested)?;
        let current = observe(ops, target).map_err(|error| {
            if matches!(&error, ActionError::Timeout) {
                ActionError::Failed(
                    "renice timed out after the priority write; its effect may remain and was not rolled back".into(),
                )
            } else {
                error
            }
        })?;
        if current != requested {
            return Err(ActionError::Failed(
                "original process priority differs from the applied renice value".into(),
            ));
        }
        Ok(())
    }

    pub(super) fn verify(
        ops: &impl ProcessOps,
        target: &ProcessIdentity,
        requested: i32,
    ) -> Result<(), ActionError> {
        validate_nice(requested)?;
        ReniceActionRunner::verify_observed_priority(Some(observe(ops, target)?), requested)
    }

    pub(super) fn restore(
        ops: &impl ProcessOps,
        metadata: &ReniceReversalMetadata,
    ) -> Result<(), ActionError> {
        let target = metadata.identity.as_ref().ok_or_else(|| {
            ActionError::Failed("renice restoration requires the original process identity".into())
        })?;
        validate_target(target)?;
        validate_nice(metadata.previous_nice)?;
        validate_nice(metadata.applied_nice)?;
        if target.pid.0 != metadata.pid
            || !metadata.threads.is_empty()
            || metadata.applied_nice < metadata.previous_nice
        {
            return Err(ActionError::Failed(
                "invalid process-level renice metadata".into(),
            ));
        }
        let current = observe(ops, target)?;
        if current == metadata.previous_nice {
            return Ok(());
        }
        if current != metadata.applied_nice {
            return Err(ActionError::Failed(
                "process priority changed after renice; refusing to overwrite another adjustment"
                    .into(),
            ));
        }
        ops.revalidate(target)?;
        ops.set(target.pid.0, metadata.previous_nice)?;
        if observe(ops, target)? != metadata.previous_nice {
            return Err(ActionError::Failed(
                "nice value restoration mismatch".into(),
            ));
        }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::cell::{Cell, RefCell};

        #[derive(Clone, Copy, PartialEq, Eq)]
        enum Fault {
            None,
            BirthOnRead,
            OwnerOnRead,
            GroupOnRead,
            SessionOnRead,
            BirthBeforeWrite,
            BirthAfterWrite,
            Unreadable,
            UnreadableAfterWrite,
            DeniedWrite,
            IgnoredWrite,
            PriorityOnSecondRead,
        }

        struct FakeProcess {
            target: RefCell<ProcessIdentity>,
            nice: Cell<i32>,
            writes: RefCell<Vec<(u32, i32)>>,
            checks: Cell<usize>,
            reads: Cell<usize>,
            fault: Fault,
        }

        impl FakeProcess {
            fn target() -> ProcessIdentity {
                ProcessIdentity::full(
                    42,
                    pt_common::StartId::from_macos("unknown", 1_800_000_000_000_000, 42),
                    501,
                    Some(40),
                    Some(39),
                    pt_common::IdentityQuality::NoBootId,
                )
            }

            fn new(nice: i32, fault: Fault) -> Self {
                Self {
                    target: RefCell::new(Self::target()),
                    nice: Cell::new(nice),
                    writes: RefCell::new(Vec::new()),
                    checks: Cell::new(0),
                    reads: Cell::new(0),
                    fault,
                }
            }

            fn replace(&self) {
                self.target.borrow_mut().start_id =
                    pt_common::StartId::from_macos("unknown", 1_800_000_001_000_000, 42);
            }
        }

        impl ProcessOps for FakeProcess {
            fn revalidate(&self, target: &ProcessIdentity) -> Result<(), ActionError> {
                self.checks.set(self.checks.get() + 1);
                if self.fault == Fault::BirthBeforeWrite && self.checks.get() == 3 {
                    self.replace();
                }
                if *self.target.borrow() == *target {
                    Ok(())
                } else {
                    Err(ActionError::IdentityMismatch)
                }
            }

            fn read(&self, pid: u32) -> Result<i32, ActionError> {
                assert_eq!(pid, 42);
                self.reads.set(self.reads.get() + 1);
                match self.fault {
                    Fault::BirthOnRead => self.replace(),
                    Fault::OwnerOnRead => self.target.borrow_mut().uid += 1,
                    Fault::GroupOnRead => self.target.borrow_mut().pgid = Some(99),
                    Fault::SessionOnRead => self.target.borrow_mut().sid = Some(99),
                    Fault::Unreadable => {
                        return Err(ActionError::Failed("priority unavailable".into()));
                    }
                    Fault::UnreadableAfterWrite if !self.writes.borrow().is_empty() => {
                        return Err(ActionError::Failed(
                            "priority unavailable after write".into(),
                        ));
                    }
                    Fault::PriorityOnSecondRead if self.reads.get() == 2 => {
                        self.nice.set(self.nice.get() + 1);
                    }
                    _ => {}
                }
                Ok(self.nice.get())
            }

            fn set(&self, pid: u32, nice: i32) -> Result<(), ActionError> {
                self.writes.borrow_mut().push((pid, nice));
                if self.fault == Fault::DeniedWrite {
                    return Err(ActionError::PermissionDenied);
                }
                if self.fault != Fault::IgnoredWrite {
                    self.nice.set(nice);
                }
                if self.fault == Fault::BirthAfterWrite {
                    self.replace();
                }
                Ok(())
            }
        }

        #[test]
        fn process_renice_budget_checks_preserve_actual_write_outcomes() {
            let ops = FakeProcess::new(0, Fault::None);
            let zero = ActionDeadline::new(0);
            let bounded = with_budget(&ops, || zero.check());
            assert!(matches!(
                apply(&bounded, &FakeProcess::target(), 10),
                Err(ActionError::Timeout)
            ));
            assert!(ops.writes.borrow().is_empty());
            assert_eq!(ops.reads.get(), 0);

            let bounded = with_budget(&ops, || {
                if ops.writes.borrow().is_empty() {
                    Ok(())
                } else {
                    Err(ActionError::Timeout)
                }
            });
            let detail = apply(&bounded, &FakeProcess::target(), 10)
                .unwrap_err()
                .to_string();
            assert!(detail.contains("timed out after the priority write"));
            assert!(detail.contains("was not rolled back"));
            assert_eq!(ops.nice.get(), 10);
            assert_eq!(*ops.writes.borrow(), vec![(42, 10)]);

            let positive = FakeProcess::new(0, Fault::None);
            let deadline = ActionDeadline::new(u64::MAX);
            let bounded = with_budget(&positive, || deadline.check());
            apply(&bounded, &FakeProcess::target(), 10).unwrap();
            verify(&bounded, &FakeProcess::target(), 10).unwrap();
            assert_eq!(positive.nice.get(), 10);
        }

        #[test]
        fn process_priority_verification_cannot_accept_an_observation_after_its_budget() {
            let ops = FakeProcess::new(10, Fault::None);
            let bounded = with_budget(&ops, || {
                if ops.reads.get() == 0 {
                    Ok(())
                } else {
                    Err(ActionError::Timeout)
                }
            });
            assert!(matches!(
                verify(&bounded, &FakeProcess::target(), 10),
                Err(ActionError::Timeout)
            ));
            assert_eq!(ops.reads.get(), 1);
            assert!(ops.writes.borrow().is_empty());
            assert_eq!(ops.nice.get(), 10);
            // The same observed state is valid when a fresh phase has time.
            verify(&ops, &FakeProcess::target(), 10).unwrap();
        }

        #[test]
        fn process_renice_applies_only_lower_priorities_and_captures_actual_values() {
            for (previous, requested, applied, writes) in
                [(0, 10, 10, 1), (15, 10, 15, 0), (-10, -5, -5, 1)]
            {
                let ops = FakeProcess::new(previous, Fault::None);
                let target = FakeProcess::target();
                let saved = capture(&ops, &target, requested).unwrap();
                assert_eq!(saved.previous_nice, previous);
                assert_eq!(saved.applied_nice, applied);
                assert_eq!(saved.identity.as_ref(), Some(&target));
                apply(&ops, &target, requested).unwrap();
                verify(&ops, &target, requested).unwrap();
                assert_eq!(ops.nice.get(), applied);
                assert_eq!(ops.writes.borrow().len(), writes);
            }
        }

        #[test]
        fn process_renice_refuses_changed_or_missing_evidence_before_writing() {
            for fault in [
                Fault::BirthOnRead,
                Fault::OwnerOnRead,
                Fault::GroupOnRead,
                Fault::SessionOnRead,
                Fault::BirthBeforeWrite,
                Fault::Unreadable,
            ] {
                let ops = FakeProcess::new(0, fault);
                assert!(apply(&ops, &FakeProcess::target(), 10).is_err());
                assert!(ops.writes.borrow().is_empty());
                assert_eq!(ops.nice.get(), 0);
            }
            let ops = FakeProcess::new(0, Fault::PriorityOnSecondRead);
            assert!(capture(&ops, &FakeProcess::target(), 10).is_err());
            assert!(ops.writes.borrow().is_empty());
        }

        #[test]
        fn process_renice_never_reports_success_without_original_effect_evidence() {
            for fault in [
                Fault::BirthAfterWrite,
                Fault::UnreadableAfterWrite,
                Fault::DeniedWrite,
                Fault::IgnoredWrite,
            ] {
                let ops = FakeProcess::new(0, fault);
                assert!(apply(&ops, &FakeProcess::target(), 10).is_err());
                assert_eq!(ops.writes.borrow().as_slice(), &[(42, 10)]);
            }
            let ops = FakeProcess::new(15, Fault::BirthOnRead);
            assert!(verify(&ops, &FakeProcess::target(), 10).is_err());
            assert!(ops.writes.borrow().is_empty());
            let ops = FakeProcess::new(15, Fault::Unreadable);
            assert!(verify(&ops, &FakeProcess::target(), 10).is_err());
        }

        #[test]
        fn process_renice_restoration_requires_identity_and_unchanged_owned_priority() {
            let target = FakeProcess::target();
            let saved = capture(&FakeProcess::new(0, Fault::None), &target, 10).unwrap();
            let ops = FakeProcess::new(10, Fault::None);
            restore(&ops, &saved).unwrap();
            restore(&ops, &saved).unwrap();
            assert_eq!(ops.nice.get(), 0);
            assert_eq!(ops.writes.borrow().as_slice(), &[(42, 0)]);

            let ops = FakeProcess::new(15, Fault::None);
            assert!(restore(&ops, &saved).is_err());
            assert!(ops.writes.borrow().is_empty());
            for change in ["identity", "pid", "birth", "owner", "quality", "priority"] {
                let ops = FakeProcess::new(10, Fault::None);
                let mut changed = saved.clone();
                match change {
                    "identity" => changed.identity = None,
                    "pid" => changed.pid = 43,
                    "birth" => {
                        changed.identity.as_mut().unwrap().start_id.0 = "unknown:2:42".into()
                    }
                    "owner" => changed.identity.as_mut().unwrap().uid += 1,
                    "quality" => {
                        changed.identity.as_mut().unwrap().quality =
                            pt_common::IdentityQuality::PidOnly;
                    }
                    _ => changed.applied_nice = -1,
                }
                assert!(restore(&ops, &changed).is_err(), "{change}");
                assert!(ops.writes.borrow().is_empty(), "{change}");
            }
            for fault in [Fault::Unreadable, Fault::BirthBeforeWrite] {
                let ops = FakeProcess::new(10, fault);
                assert!(restore(&ops, &saved).is_err());
                assert!(ops.writes.borrow().is_empty());
            }
            for fault in [
                Fault::UnreadableAfterWrite,
                Fault::BirthAfterWrite,
                Fault::IgnoredWrite,
            ] {
                let ops = FakeProcess::new(10, fault);
                assert!(restore(&ops, &saved).is_err());
                assert_eq!(ops.writes.borrow().as_slice(), &[(42, 0)]);
            }
        }

        #[test]
        fn process_renice_rejects_invalid_requests_before_observation_or_mutation() {
            for pid in [0, 1, u32::MAX] {
                let ops = FakeProcess::new(0, Fault::None);
                let mut target = FakeProcess::target();
                target.pid.0 = pid;
                assert!(apply(&ops, &target, 10).is_err());
                assert_eq!(ops.reads.get(), 0);
                assert!(ops.writes.borrow().is_empty());
            }
            for nice in [i32::MIN, -21, 20, i32::MAX] {
                let ops = FakeProcess::new(0, Fault::None);
                assert!(apply(&ops, &FakeProcess::target(), nice).is_err());
                assert_eq!(ops.reads.get(), 0);
                assert!(ops.writes.borrow().is_empty());
            }
        }

        #[cfg(target_os = "macos")]
        #[test]
        fn macos_renice_preserves_native_identity_on_a_real_child() {
            struct Child(std::process::Child);
            impl Drop for Child {
                fn drop(&mut self) {
                    let _ = self.0.kill();
                    let _ = self.0.wait();
                }
            }
            let child = Child(
                std::process::Command::new("sleep")
                    .arg("60")
                    .spawn()
                    .unwrap(),
            );
            let runner = ReniceActionRunner::with_defaults();
            let saved = runner.capture_reversal_metadata(child.0.id()).unwrap();
            let target = saved.identity.as_ref().unwrap();
            assert_eq!(target.pid.0, child.0.id());
            assert!(target.pgid.is_some());
            assert!(target.sid.is_some());
            assert!(saved.threads.is_empty());
            let ops = LiveProcess(&runner, None);

            let mut stale = target.clone();
            stale.uid ^= 1;
            assert!(apply(&ops, &stale, DEFAULT_NICE_VALUE).is_err());
            assert_eq!(observe(&ops, target).unwrap(), saved.previous_nice);
            apply(&ops, target, DEFAULT_NICE_VALUE).unwrap();
            verify(&ops, target, DEFAULT_NICE_VALUE).unwrap();
            assert_eq!(observe(&ops, target).unwrap(), saved.applied_nice);

            let mut wrong_receipt = saved.clone();
            wrong_receipt.identity = Some(stale);
            assert!(runner.restore_from_metadata(&wrong_receipt).is_err());
            assert_eq!(observe(&ops, target).unwrap(), saved.applied_nice);
            // A real priority increase can require privileges. Refusal is an
            // honest result; it must not be silently reported as restored.
            match runner.restore_from_metadata(&saved) {
                Ok(()) => assert_eq!(observe(&ops, target).unwrap(), saved.previous_nice),
                Err(ActionError::PermissionDenied) => {
                    assert_eq!(observe(&ops, target).unwrap(), saved.applied_nice);
                }
                Err(error) => panic!("unexpected native restoration error: {error}"),
            }
        }
    }
}

#[cfg(target_os = "linux")]
mod linux_threads {
    use super::*;
    use crate::action::executor::IdentityProvider;
    use pt_common::{ProcessIdentity, StartId};

    const MAX_PASSES: usize = 4;
    const MAX_THREADS: usize = 65_536;

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub(super) struct TaskPriority {
        pub tid: u32,
        pub start_ticks: u64,
        pub uid: u32,
        pub nice: i32,
    }

    impl TaskPriority {
        fn same_task(&self, other: &Self) -> bool {
            self.tid == other.tid && self.start_ticks == other.start_ticks && self.uid == other.uid
        }
    }

    // Keep observation and mutation separable so disappearance, reuse and partial
    // failures can be exercised without signaling unrelated host processes.
    pub(super) trait TaskOps {
        fn revalidate(&self, target: &ProcessIdentity) -> Result<(), ActionError>;
        fn tids(&self, pid: u32) -> Result<Vec<u32>, ActionError>;
        fn read(&self, pid: u32, tid: u32) -> Result<Option<TaskPriority>, ActionError>;
        fn set(&self, tid: u32, nice: i32) -> Result<(), ActionError>;
    }

    /// Every thread read and census shares one execution budget. Do not check
    /// after a successful setpriority here: apply must first record the TID so
    /// a later expiry cannot erase a partial write from its error or journal.
    struct BudgetedTasks<'a, T, F> {
        inner: &'a T,
        check: F,
    }

    pub(super) fn with_budget<'a>(
        inner: &'a impl TaskOps,
        check: impl Fn() -> Result<(), ActionError> + 'a,
    ) -> impl TaskOps + 'a {
        BudgetedTasks { inner, check }
    }

    impl<T: TaskOps, F: Fn() -> Result<(), ActionError>> TaskOps for BudgetedTasks<'_, T, F> {
        fn revalidate(&self, target: &ProcessIdentity) -> Result<(), ActionError> {
            (self.check)()?;
            self.inner.revalidate(target)?;
            (self.check)()
        }

        fn tids(&self, pid: u32) -> Result<Vec<u32>, ActionError> {
            (self.check)()?;
            let tids = self.inner.tids(pid)?;
            (self.check)()?;
            Ok(tids)
        }

        fn read(&self, pid: u32, tid: u32) -> Result<Option<TaskPriority>, ActionError> {
            (self.check)()?;
            let task = self.inner.read(pid, tid)?;
            (self.check)()?;
            Ok(task)
        }

        fn set(&self, tid: u32, nice: i32) -> Result<(), ActionError> {
            (self.check)()?;
            self.inner.set(tid, nice)
        }
    }

    pub(super) struct LiveTasks<'a> {
        runner: &'a ReniceActionRunner,
        deadline: Option<&'a ActionDeadline>,
        pub(super) write_attempted: std::cell::Cell<bool>,
    }

    impl<'a> LiveTasks<'a> {
        pub(super) fn new(
            runner: &'a ReniceActionRunner,
            deadline: Option<&'a ActionDeadline>,
        ) -> Self {
            Self {
                runner,
                deadline,
                write_attempted: std::cell::Cell::new(false),
            }
        }
    }

    impl TaskOps for LiveTasks<'_> {
        fn revalidate(&self, target: &ProcessIdentity) -> Result<(), ActionError> {
            if target.pid.0 == 0 || !target.can_safely_revalidate() {
                return Err(ActionError::IdentityMismatch);
            }
            if super::super::signal::LiveIdentityProvider::new().revalidate(target)? {
                Ok(())
            } else {
                Err(ActionError::IdentityMismatch)
            }
        }

        fn tids(&self, pid: u32) -> Result<Vec<u32>, ActionError> {
            let entries = std::fs::read_dir(format!("/proc/{pid}/task")).map_err(|error| {
                ActionError::Failed(format!("cannot enumerate threads of {pid}: {error}"))
            })?;
            let mut tids = Vec::new();
            for entry in entries {
                if let Some(deadline) = self.deadline {
                    deadline.check()?;
                }
                let entry = entry.map_err(|error| {
                    ActionError::Failed(format!("incomplete thread enumeration for {pid}: {error}"))
                })?;
                let tid = entry
                    .file_name()
                    .to_str()
                    .and_then(|name| name.parse::<u32>().ok())
                    .filter(|tid| *tid > 0 && *tid <= i32::MAX as u32)
                    .ok_or_else(|| {
                        ActionError::Failed(format!("invalid thread entry for {pid}"))
                    })?;
                tids.push(tid);
                if tids.len() > MAX_THREADS {
                    return Err(ActionError::Failed(
                        "thread enumeration exceeds the renice safety bound".into(),
                    ));
                }
            }
            tids.sort_unstable();
            Ok(tids)
        }

        fn read(&self, pid: u32, tid: u32) -> Result<Option<TaskPriority>, ActionError> {
            let read = |name: &str| -> Result<Option<Vec<u8>>, ActionError> {
                if let Some(deadline) = self.deadline {
                    deadline.check()?;
                }
                let path = format!("/proc/{pid}/task/{tid}/{name}");
                match std::fs::read(&path) {
                    Ok(bytes) => Ok(Some(bytes)),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
                    Err(error) => Err(ActionError::Failed(format!(
                        "cannot read thread evidence {path}: {error}"
                    ))),
                }
            };
            let Some(status) = read("status")? else {
                return Ok(None);
            };
            let Some(stat) = read("stat")? else {
                return Ok(None);
            };
            // comm can contain non-UTF-8 bytes and parentheses. Only numeric
            // fields outside comm participate in priority/identity checks.
            parse_task(
                pid,
                tid,
                &String::from_utf8_lossy(&stat),
                &String::from_utf8_lossy(&status),
            )
            .map(Some)
        }

        fn set(&self, tid: u32, nice: i32) -> Result<(), ActionError> {
            self.runner
                .set_priority(tid, nice, self.deadline, Some(&self.write_attempted))
        }
    }

    fn parse_task(
        pid: u32,
        tid: u32,
        stat: &str,
        status: &str,
    ) -> Result<TaskPriority, ActionError> {
        let invalid = || {
            ActionError::Failed(format!(
                "incomplete or invalid identity/priority evidence for thread {tid}"
            ))
        };
        let open = stat.find('(').ok_or_else(invalid)?;
        let close = stat
            .rfind(')')
            .filter(|close| *close > open)
            .ok_or_else(invalid)?;
        if stat[..open].trim().parse::<u32>().ok() != Some(tid) {
            return Err(ActionError::IdentityMismatch);
        }
        let fields: Vec<_> = stat[close + 1..].split_whitespace().collect();
        let nice = fields
            .get(16)
            .and_then(|value| value.parse::<i32>().ok())
            .filter(|nice| (-20..=MAX_NICE_VALUE).contains(nice))
            .ok_or_else(invalid)?;
        let start_ticks = fields
            .get(19)
            .and_then(|value| value.parse::<u64>().ok())
            .ok_or_else(invalid)?;
        let status_id = |key: &str| -> Result<u32, ActionError> {
            let mut matches = status.lines().filter_map(|line| line.strip_prefix(key));
            let id = matches
                .next()
                .and_then(|line| line.split_whitespace().next())
                .and_then(|value| value.parse().ok())
                .ok_or_else(invalid)?;
            if matches.next().is_some() {
                return Err(invalid());
            }
            Ok(id)
        };
        if status_id("Tgid:")? != pid || status_id("Pid:")? != tid {
            return Err(ActionError::IdentityMismatch);
        }
        Ok(TaskPriority {
            tid,
            start_ticks,
            uid: status_id("Uid:")?,
            nice,
        })
    }

    struct Snapshot {
        tasks: Vec<TaskPriority>,
        complete: bool,
    }

    fn snapshot(ops: &impl TaskOps, target: &ProcessIdentity) -> Result<Snapshot, ActionError> {
        ops.revalidate(target)?;
        let tids = ops.tids(target.pid.0)?;
        if tids.is_empty() || tids.len() > MAX_THREADS {
            return Err(ActionError::Failed(
                "no complete bounded thread census is available".into(),
            ));
        }
        let mut tasks = Vec::with_capacity(tids.len());
        for tid in &tids {
            if let Some(task) = ops.read(target.pid.0, *tid)? {
                if task.tid != *tid || task.uid != target.uid {
                    return Err(ActionError::IdentityMismatch);
                }
                tasks.push(task);
            }
        }
        ops.revalidate(target)?;
        let complete = tasks.len() == tids.len() && ops.tids(target.pid.0)? == tids;
        Ok(Snapshot { tasks, complete })
    }

    fn same_tasks(left: &[TaskPriority], right: &[TaskPriority]) -> bool {
        left.len() == right.len() && left.iter().zip(right).all(|(a, b)| a.same_task(b))
    }

    fn partial_error(operation: &str, writes: &[u32], error: ActionError) -> ActionError {
        if writes.is_empty() {
            return error;
        }
        let tids: Vec<_> = writes.iter().take(8).map(u32::to_string).collect();
        ActionError::Failed(format!(
            "{operation} incomplete: {error}; {} thread priority write(s) already succeeded (TIDs {}{}); changes were not rolled back",
            writes.len(), tids.join(", "), if writes.len() > 8 { ", ..." } else { "" }
        ))
    }

    pub(super) fn apply(
        ops: &impl TaskOps,
        target: &ProcessIdentity,
        nice: i32,
    ) -> Result<(), ActionError> {
        let mut writes = Vec::new();
        let result = (|| {
            if !(-20..=MAX_NICE_VALUE).contains(&nice) {
                return Err(ActionError::Failed("invalid priority value".into()));
            }
            for _ in 0..MAX_PASSES {
                let before = snapshot(ops, target)?;
                for task in &before.tasks {
                    ops.revalidate(target)?;
                    let Some(current) = ops.read(target.pid.0, task.tid)? else {
                        continue;
                    };
                    if !task.same_task(&current) {
                        return Err(ActionError::IdentityMismatch);
                    }
                    // Never raise a thread that already has a lower priority,
                    // even when another thread in this process needs renicing.
                    if current.nice >= nice {
                        continue;
                    }
                    // Linux provides no pidfd variant of setpriority. Check the
                    // thread incarnation immediately before and after the numeric
                    // TID syscall; never present that check as an atomic guarantee.
                    match ops.set(current.tid, nice) {
                        Err(ActionError::ProcessNotFound)
                            if ops.read(target.pid.0, current.tid)?.is_none() =>
                        {
                            continue
                        }
                        other => other?,
                    }
                    writes.push(current.tid);
                    debug!(
                        pid = target.pid.0,
                        tid = current.tid,
                        previous_nice = current.nice,
                        nice,
                        "thread renice applied"
                    );
                    let after = ops.read(target.pid.0, current.tid)?.ok_or_else(|| {
                        ActionError::Failed(format!(
                            "thread {} disappeared before priority readback",
                            current.tid
                        ))
                    })?;
                    if !current.same_task(&after) {
                        return Err(ActionError::IdentityMismatch);
                    }
                    if after.nice < nice {
                        return Err(ActionError::Failed(format!("thread {} priority readback mismatch: expected at least {nice}, got {}", current.tid, after.nice)));
                    }
                }
                let after = snapshot(ops, target)?;
                if before.complete
                    && after.complete
                    && same_tasks(&before.tasks, &after.tasks)
                    && after.tasks.iter().all(|task| task.nice >= nice)
                {
                    info!(
                        pid = target.pid.0,
                        threads = after.tasks.len(),
                        writes = writes.len(),
                        nice,
                        "all observed threads reniced and verified"
                    );
                    return Ok(());
                }
            }
            Err(ActionError::Failed(format!("thread membership or priority did not settle within {MAX_PASSES} renice passes; all-thread result is unverified")))
        })();
        result.map_err(|error| partial_error("renice", &writes, error))
    }

    pub(super) fn verify(
        ops: &impl TaskOps,
        target: &ProcessIdentity,
        nice: i32,
    ) -> Result<(), ActionError> {
        let mut previous = snapshot(ops, target)?;
        for _ in 0..MAX_PASSES {
            let current = snapshot(ops, target)?;
            if previous.complete && current.complete && same_tasks(&previous.tasks, &current.tasks)
            {
                if let Some(task) = current.tasks.iter().find(|task| task.nice < nice) {
                    return Err(ActionError::Failed(format!("thread {} remains at nice {}, expected at least {nice}; all-thread renice is unverified", task.tid, task.nice)));
                }
                return Ok(());
            }
            previous = current;
        }
        Err(ActionError::Failed(
            "thread membership did not settle for all-thread renice verification".into(),
        ))
    }

    pub(super) fn capture(
        runner: &ReniceActionRunner,
        pid: u32,
    ) -> Result<ReniceReversalMetadata, ActionError> {
        super::super::signal::ensure_action_pid_namespace()?;
        let ops = LiveTasks::new(runner, None);
        let leader = ops.read(pid, pid)?.ok_or(ActionError::ProcessNotFound)?;
        let boot_id =
            std::fs::read_to_string("/proc/sys/kernel/random/boot_id").map_err(|error| {
                ActionError::Failed(format!("cannot capture renice boot identity: {error}"))
            })?;
        let target = ProcessIdentity::new(
            pid,
            StartId::from_linux(boot_id.trim(), leader.start_ticks, pid),
            leader.uid,
        );
        capture_for_target(&ops, &target, runner.effective_nice_value())
    }

    pub(super) fn capture_for_target(
        ops: &impl TaskOps,
        target: &ProcessIdentity,
        nice: i32,
    ) -> Result<ReniceReversalMetadata, ActionError> {
        let before = snapshot(ops, target)?;
        let after = snapshot(ops, target)?;
        if !before.complete || !after.complete || before.tasks != after.tasks {
            return Err(ActionError::Failed(
                "thread state changed during renice reversal capture".into(),
            ));
        }
        if !(-20..=MAX_NICE_VALUE).contains(&nice) {
            return Err(ActionError::Failed("invalid priority value".into()));
        }
        let previous_nice = after
            .tasks
            .iter()
            .find(|task| task.tid == target.pid.0)
            .ok_or(ActionError::ProcessNotFound)?
            .nice;
        Ok(ReniceReversalMetadata {
            pid: target.pid.0,
            previous_nice,
            applied_nice: previous_nice.max(nice),
            applied_at: chrono::Utc::now().to_rfc3339(),
            identity: Some(target.clone()),
            threads: after
                .tasks
                .into_iter()
                .map(|task| ReniceThreadReversal {
                    tid: task.tid,
                    start_ticks: task.start_ticks,
                    uid: task.uid,
                    previous_nice: task.nice,
                    applied_nice: task.nice.max(nice),
                })
                .collect(),
        })
    }

    /// A journaled operation only writes priorities whose original values are
    /// already durable. New or changed threads require a fresh reviewed attempt;
    /// they must never be silently changed without a recoverable prior value.
    pub(super) fn apply_captured(
        ops: &impl TaskOps,
        metadata: &ReniceReversalMetadata,
    ) -> Result<(), ActionError> {
        let target = validate_metadata(metadata)?;
        observe_captured(ops, metadata, false)?;
        let mut writes = Vec::new();
        let result = (|| {
            for saved in &metadata.threads {
                ops.revalidate(target)?;
                let Some(current) = ops.read(target.pid.0, saved.tid)? else {
                    continue;
                };
                if current.start_ticks != saved.start_ticks || current.uid != saved.uid {
                    return Err(ActionError::IdentityMismatch);
                }
                if current.nice != saved.previous_nice {
                    return Err(ActionError::Failed(format!(
                        "thread {} priority changed after undo capture; refusing to overwrite it",
                        saved.tid
                    )));
                }
                if saved.previous_nice == saved.applied_nice {
                    continue;
                }
                ops.set(saved.tid, saved.applied_nice)?;
                writes.push(saved.tid);
                let after = ops
                    .read(target.pid.0, saved.tid)?
                    .ok_or(ActionError::ProcessNotFound)?;
                if !current.same_task(&after) {
                    return Err(ActionError::IdentityMismatch);
                }
                if after.nice != saved.applied_nice {
                    return Err(ActionError::Failed(format!(
                        "thread {} priority changed during journaled renice",
                        saved.tid
                    )));
                }
            }
            observe_captured(ops, metadata, true)
        })();
        result.map_err(|error| partial_error("journaled renice", &writes, error))
    }

    fn validate_metadata(
        metadata: &ReniceReversalMetadata,
    ) -> Result<&ProcessIdentity, ActionError> {
        let target = metadata
            .identity
            .as_ref()
            .filter(|target| target.pid.0 == metadata.pid)
            .ok_or_else(|| {
                ActionError::Failed("renice reversal lacks a matching process identity".into())
            })?;
        if metadata.threads.is_empty() || metadata.threads.len() > MAX_THREADS {
            return Err(ActionError::Failed(
                "renice reversal lacks a bounded set of per-thread priorities".into(),
            ));
        }
        let mut tids = std::collections::BTreeSet::new();
        for saved in &metadata.threads {
            if saved.tid == 0
                || saved.tid > i32::MAX as u32
                || saved.start_ticks == 0
                || saved.uid != target.uid
                || !(-20..=MAX_NICE_VALUE).contains(&saved.previous_nice)
                || !(saved.previous_nice..=MAX_NICE_VALUE).contains(&saved.applied_nice)
                || !tids.insert(saved.tid)
            {
                return Err(ActionError::Failed(
                    "invalid or duplicate per-thread renice reversal state".into(),
                ));
            }
        }
        let leader = metadata
            .threads
            .iter()
            .find(|thread| thread.tid == metadata.pid)
            .ok_or_else(|| {
                ActionError::Failed("renice reversal lacks the process leader".into())
            })?;
        if leader.previous_nice != metadata.previous_nice
            || leader.applied_nice != metadata.applied_nice
            || target
                .start_id
                .0
                .split(':')
                .nth(1)
                .and_then(|ticks| ticks.parse::<u64>().ok())
                != Some(leader.start_ticks)
        {
            return Err(ActionError::Failed(
                "renice leader identity or priority differs from its receipt".into(),
            ));
        }
        Ok(target)
    }

    pub(super) fn validate_saved(metadata: &ReniceReversalMetadata) -> Result<(), ActionError> {
        validate_metadata(metadata).map(|_| ())
    }

    /// Observe two stable censuses without writes. Exited threads need no action;
    /// unknown/reused threads make the original process-wide state unverifiable.
    pub(super) fn observe_captured(
        ops: &impl TaskOps,
        metadata: &ReniceReversalMetadata,
        applied: bool,
    ) -> Result<(), ActionError> {
        let target = validate_metadata(metadata)?;
        let before = snapshot(ops, target)?;
        let after = snapshot(ops, target)?;
        if !before.complete || !after.complete || before.tasks != after.tasks {
            return Err(ActionError::Failed(
                "thread state changed during recorded-priority observation".into(),
            ));
        }
        let saved_by_tid: std::collections::BTreeMap<_, _> = metadata
            .threads
            .iter()
            .map(|saved| (saved.tid, saved))
            .collect();
        for task in &after.tasks {
            let saved = saved_by_tid.get(&task.tid).ok_or_else(|| {
                ActionError::Failed(format!(
                    "no prior priority recorded for thread {}",
                    task.tid
                ))
            })?;
            if saved.start_ticks != task.start_ticks || saved.uid != task.uid {
                return Err(ActionError::IdentityMismatch);
            }
            let expected = if applied {
                saved.applied_nice
            } else {
                saved.previous_nice
            };
            if task.nice != expected {
                return Err(ActionError::Failed(format!(
                    "thread {} priority differs from recorded {} value: expected {}, got {}",
                    task.tid,
                    if applied { "applied" } else { "original" },
                    expected,
                    task.nice
                )));
            }
        }
        Ok(())
    }

    pub(super) fn restore(
        ops: &impl TaskOps,
        metadata: &ReniceReversalMetadata,
    ) -> Result<(), ActionError> {
        restore_conditional(ops, metadata, true).map(|_| ())
    }

    pub(super) fn restore_conditional(
        ops: &impl TaskOps,
        metadata: &ReniceReversalMetadata,
        allow_write: bool,
    ) -> Result<bool, ActionError> {
        let target = validate_metadata(metadata)?;
        let mut saved_by_tid = std::collections::BTreeMap::new();
        for saved in &metadata.threads {
            saved_by_tid.insert(saved.tid, saved);
        }
        let mut writes = Vec::new();
        let result = (|| {
            let before = snapshot(ops, target)?;
            if !before.complete {
                return Err(ActionError::Failed(
                    "thread census changed before renice restoration".into(),
                ));
            }
            // Refuse unknown or reused live threads before making any changes.
            // Threads that exited need no restoration; new threads have no saved priority.
            for task in &before.tasks {
                let saved = saved_by_tid.get(&task.tid).ok_or_else(|| {
                    ActionError::Failed(format!(
                        "no prior priority recorded for thread {}",
                        task.tid
                    ))
                })?;
                if saved.start_ticks != task.start_ticks || saved.uid != task.uid {
                    return Err(ActionError::IdentityMismatch);
                }
                if task.nice != saved.previous_nice
                    && (task.nice != saved.applied_nice || !allow_write)
                {
                    return Err(ActionError::Failed(format!(
                        "thread {} priority changed or its receipt was already restored; refusing to overwrite it",
                        task.tid
                    )));
                }
            }
            for task in &before.tasks {
                let saved = saved_by_tid
                    .get(&task.tid)
                    .ok_or(ActionError::IdentityMismatch)?;
                ops.revalidate(target)?;
                let current = ops
                    .read(target.pid.0, task.tid)?
                    .ok_or(ActionError::ProcessNotFound)?;
                if !task.same_task(&current) {
                    return Err(ActionError::IdentityMismatch);
                }
                if current.nice == saved.previous_nice {
                    continue;
                }
                if !allow_write {
                    return Err(ActionError::Failed("this receipt was already restored; it cannot authorize another priority write".into()));
                }
                if current.nice != saved.applied_nice {
                    return Err(ActionError::Failed(format!(
                        "thread {} priority changed since renice; refusing to overwrite it",
                        task.tid
                    )));
                }
                ops.set(task.tid, saved.previous_nice)?;
                writes.push(task.tid);
                let after = ops
                    .read(target.pid.0, task.tid)?
                    .ok_or(ActionError::ProcessNotFound)?;
                if !task.same_task(&after) {
                    return Err(ActionError::IdentityMismatch);
                }
                if after.nice != saved.previous_nice {
                    return Err(ActionError::Failed(format!(
                        "thread {} priority restoration is unverified",
                        task.tid
                    )));
                }
            }
            let after = snapshot(ops, target)?;
            if !after.complete
                || !same_tasks(&before.tasks, &after.tasks)
                || after.tasks.iter().any(|task| {
                    saved_by_tid
                        .get(&task.tid)
                        .is_none_or(|saved| task.nice != saved.previous_nice)
                })
            {
                return Err(ActionError::Failed(
                    "all-thread priority restoration could not be verified".into(),
                ));
            }
            Ok(!writes.is_empty())
        })();
        result.map_err(|error| partial_error("renice restoration", &writes, error))
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::cell::{Cell, RefCell};
        use std::collections::BTreeMap;

        struct FakeTasks {
            tasks: RefCell<BTreeMap<u32, TaskPriority>>,
            writes: RefCell<Vec<(u32, i32)>>,
            reads: RefCell<BTreeMap<u32, usize>>,
            fail_set: Option<u32>,
            fail_read: Option<u32>,
            reuse_on_read: Option<(u32, usize)>,
            add_after_write: Cell<bool>,
            churn: bool,
            censuses: Cell<usize>,
        }

        impl FakeTasks {
            fn new(priorities: &[(u32, i32)]) -> Self {
                Self {
                    tasks: RefCell::new(
                        priorities
                            .iter()
                            .map(|(tid, nice)| {
                                (
                                    *tid,
                                    TaskPriority {
                                        tid: *tid,
                                        start_ticks: u64::from(*tid) * 2,
                                        uid: 1000,
                                        nice: *nice,
                                    },
                                )
                            })
                            .collect(),
                    ),
                    writes: RefCell::new(Vec::new()),
                    reads: RefCell::new(BTreeMap::new()),
                    fail_set: None,
                    fail_read: None,
                    reuse_on_read: None,
                    add_after_write: Cell::new(false),
                    churn: false,
                    censuses: Cell::new(0),
                }
            }
            fn target() -> ProcessIdentity {
                ProcessIdentity::new(100, StartId::from_linux("boot", 200, 100), 1000)
            }
            fn saved(&self, nice: i32) -> ReniceReversalMetadata {
                ReniceReversalMetadata {
                    pid: 100,
                    previous_nice: self.tasks.borrow()[&100].nice,
                    applied_nice: nice,
                    applied_at: "2026-01-21T00:00:00Z".into(),
                    identity: Some(Self::target()),
                    threads: self
                        .tasks
                        .borrow()
                        .values()
                        .map(|task| ReniceThreadReversal {
                            tid: task.tid,
                            start_ticks: task.start_ticks,
                            uid: task.uid,
                            previous_nice: task.nice,
                            applied_nice: task.nice.max(nice),
                        })
                        .collect(),
                }
            }
        }

        impl TaskOps for FakeTasks {
            fn revalidate(&self, target: &ProcessIdentity) -> Result<(), ActionError> {
                if target.matches(&Self::target()) {
                    Ok(())
                } else {
                    Err(ActionError::IdentityMismatch)
                }
            }
            fn tids(&self, _: u32) -> Result<Vec<u32>, ActionError> {
                self.censuses.set(self.censuses.get() + 1);
                if self.churn {
                    let tid = 1000 + self.censuses.get() as u32;
                    self.tasks.borrow_mut().insert(
                        tid,
                        TaskPriority {
                            tid,
                            start_ticks: u64::from(tid),
                            uid: 1000,
                            nice: 19,
                        },
                    );
                }
                Ok(self.tasks.borrow().keys().copied().collect())
            }
            fn read(&self, _: u32, tid: u32) -> Result<Option<TaskPriority>, ActionError> {
                if self.fail_read == Some(tid) {
                    return Err(ActionError::Failed(
                        "thread evidence permission denied".into(),
                    ));
                }
                let mut reads = self.reads.borrow_mut();
                let count = reads.entry(tid).or_default();
                *count += 1;
                if self.reuse_on_read == Some((tid, *count)) {
                    self.tasks.borrow_mut().get_mut(&tid).unwrap().start_ticks += 1;
                }
                Ok(self.tasks.borrow().get(&tid).cloned())
            }
            fn set(&self, tid: u32, nice: i32) -> Result<(), ActionError> {
                if self.fail_set == Some(tid) {
                    return Err(ActionError::PermissionDenied);
                }
                self.tasks
                    .borrow_mut()
                    .get_mut(&tid)
                    .ok_or(ActionError::ProcessNotFound)?
                    .nice = nice;
                self.writes.borrow_mut().push((tid, nice));
                if self.add_after_write.replace(false) {
                    self.tasks.borrow_mut().insert(
                        400,
                        TaskPriority {
                            tid: 400,
                            start_ticks: 800,
                            uid: 1000,
                            nice: 0,
                        },
                    );
                }
                Ok(())
            }
        }

        #[test]
        fn renice_zero_budget_refuses_before_thread_observation_or_write() {
            for journaled in [false, true] {
                let ops = FakeTasks::new(&[(100, 0), (200, 0)]);
                let saved = ops.saved(10);
                let deadline = ActionDeadline::new(0);
                let bounded = with_budget(&ops, || deadline.check());
                let result = if journaled {
                    apply_captured(&bounded, &saved)
                } else {
                    apply(&bounded, &FakeTasks::target(), 10)
                };
                assert!(matches!(result, Err(ActionError::Timeout)));
                assert!(ops.writes.borrow().is_empty());
                assert!(ops.reads.borrow().is_empty());
                assert_eq!(ops.censuses.get(), 0);
            }
        }

        #[test]
        fn renice_verification_expiry_never_accepts_a_partial_thread_census() {
            for journaled in [false, true] {
                for expire_after_read in [false, true] {
                    let ops = FakeTasks::new(&[(100, 10), (200, 10), (300, 19)]);
                    let saved = ops.saved(10);
                    let bounded = with_budget(&ops, || {
                        if expire_after_read && ops.reads.borrow().is_empty() {
                            Ok(())
                        } else {
                            Err(ActionError::Timeout)
                        }
                    });
                    let result = if journaled {
                        observe_captured(&bounded, &saved, true)
                    } else {
                        verify(&bounded, &FakeTasks::target(), 10)
                    };
                    assert!(matches!(result, Err(ActionError::Timeout)));
                    assert_eq!(ops.censuses.get(), usize::from(expire_after_read));
                    assert_eq!(ops.reads.borrow().len(), usize::from(expire_after_read));
                    assert!(ops.writes.borrow().is_empty());
                    assert_eq!(ops.tasks.borrow()[&100].nice, 10);
                    assert_eq!(ops.tasks.borrow()[&300].nice, 19);
                    // These are settled, correct priorities. Only the expired
                    // observation budget prevented confirming the operation.
                    if journaled {
                        observe_captured(&ops, &saved, true).unwrap();
                    } else {
                        verify(&ops, &FakeTasks::target(), 10).unwrap();
                    }
                }
            }
        }

        #[test]
        fn renice_budget_expiry_retains_partial_thread_effects() {
            for journaled in [false, true] {
                let ops = FakeTasks::new(&[(100, 0), (200, 0), (300, 0)]);
                let saved = ops.saved(10);
                let bounded = with_budget(&ops, || {
                    if ops.writes.borrow().is_empty() {
                        Ok(())
                    } else {
                        Err(ActionError::Timeout)
                    }
                });
                let result = if journaled {
                    apply_captured(&bounded, &saved)
                } else {
                    apply(&bounded, &FakeTasks::target(), 10)
                };
                let detail = result.unwrap_err().to_string();
                assert!(detail.contains("timeout"));
                assert!(detail.contains("1 thread priority write(s) already succeeded (TIDs 100)"));
                assert!(detail.contains("changes were not rolled back"));
                assert_eq!(*ops.writes.borrow(), vec![(100, 10)]);
                assert_eq!(ops.tasks.borrow()[&100].nice, 10);
                assert_eq!(ops.tasks.borrow()[&200].nice, 0);
                assert_eq!(ops.tasks.borrow()[&300].nice, 0);
            }
        }

        #[test]
        fn renice_positive_budget_preserves_priority_and_identity_guards() {
            for journaled in [false, true] {
                let ops = FakeTasks::new(&[(100, 0), (200, 19)]);
                let saved = ops.saved(10);
                let deadline = ActionDeadline::new(u64::MAX);
                let bounded = with_budget(&ops, || deadline.check());
                if journaled {
                    apply_captured(&bounded, &saved).unwrap();
                    observe_captured(&bounded, &saved, true).unwrap();
                } else {
                    apply(&bounded, &FakeTasks::target(), 10).unwrap();
                    verify(&bounded, &FakeTasks::target(), 10).unwrap();
                }
                assert_eq!(*ops.writes.borrow(), vec![(100, 10)]);
                assert_eq!(ops.tasks.borrow()[&200].nice, 19);
                let mut changed = FakeTasks::target();
                changed.uid += 1;
                assert!(matches!(
                    apply(&bounded, &changed, 15),
                    Err(ActionError::IdentityMismatch)
                ));
                assert_eq!(*ops.writes.borrow(), vec![(100, 10)]);
            }
        }

        #[test]
        fn renice_rejects_thread_reuse_before_and_after_priority_write() {
            for read_number in [2, 3] {
                let mut ops = FakeTasks::new(&[(100, 0), (200, 0)]);
                ops.reuse_on_read = Some((100, read_number));
                let error = apply(&ops, &FakeTasks::target(), 10).unwrap_err();
                assert_eq!(ops.writes.borrow().len(), read_number - 2);
                if read_number == 2 {
                    assert!(matches!(error, ActionError::IdentityMismatch));
                } else {
                    assert!(error
                        .to_string()
                        .contains("1 thread priority write(s) already succeeded"));
                    assert!(error.to_string().contains("identity mismatch"));
                }
                assert_eq!(
                    ops.tasks.borrow()[&200].nice,
                    0,
                    "do not continue after identity failure"
                );
            }
        }

        #[test]
        fn renice_partial_permission_failure_preserves_successful_write_count() {
            let mut ops = FakeTasks::new(&[(100, 0), (200, 0), (300, 0)]);
            ops.fail_set = Some(200);
            let error = apply(&ops, &FakeTasks::target(), 10)
                .unwrap_err()
                .to_string();
            assert!(error.contains("permission denied"));
            assert!(error.contains("1 thread priority write(s) already succeeded (TIDs 100)"));
            assert!(error.contains("changes were not rolled back"));
            assert_eq!(*ops.writes.borrow(), vec![(100, 10)]);
            assert_eq!(ops.tasks.borrow()[&300].nice, 0);
        }

        #[test]
        fn renice_refuses_unreadable_threads_and_invalid_targets_before_writes() {
            let mut ops = FakeTasks::new(&[(100, 0), (200, 0)]);
            ops.fail_read = Some(200);
            assert!(apply(&ops, &FakeTasks::target(), 10)
                .unwrap_err()
                .to_string()
                .contains("evidence permission denied"));
            assert!(ops.writes.borrow().is_empty());
            ops.fail_read = None;
            let mut target = FakeTasks::target();
            target.start_id = StartId::from_linux("boot", 201, 100);
            assert!(matches!(
                apply(&ops, &target, 10),
                Err(ActionError::IdentityMismatch)
            ));
            assert!(apply(&ops, &FakeTasks::target(), 100).is_err());
            assert!(ops.writes.borrow().is_empty());
        }

        #[test]
        fn renice_catches_new_threads_and_bounds_persistent_churn() {
            let ops = FakeTasks::new(&[(100, 10), (200, 0), (300, 19)]);
            ops.add_after_write.set(true);
            apply(&ops, &FakeTasks::target(), 10)
                .expect("new worker should be caught on next pass");
            assert_eq!(*ops.writes.borrow(), vec![(200, 10), (400, 10)]);
            assert_eq!(
                ops.tasks.borrow()[&300].nice,
                19,
                "never raise an already-lower priority"
            );
            verify(&ops, &FakeTasks::target(), 10).expect("all workers verified");

            let mut churn = FakeTasks::new(&[(100, 0), (200, 0)]);
            churn.churn = true;
            let error = apply(&churn, &FakeTasks::target(), 10)
                .unwrap_err()
                .to_string();
            assert!(error.contains("did not settle"));
            assert!(error.contains("already succeeded"));
            assert!(churn.censuses.get() <= MAX_PASSES * 4);
        }

        #[test]
        fn renice_verification_includes_workers() {
            let ops = FakeTasks::new(&[(100, 10), (200, 0)]);
            let error = verify(&ops, &FakeTasks::target(), 10)
                .unwrap_err()
                .to_string();
            assert!(error.contains("thread 200 remains at nice 0"));
            assert!(
                ops.writes.borrow().is_empty(),
                "verification must not mutate the process"
            );
        }

        #[test]
        fn reversal_restores_each_threads_exact_priority() {
            let ops = FakeTasks::new(&[(100, 0), (200, 5), (300, 19)]);
            let before = ops.tasks.borrow().clone();
            let saved = ops.saved(10);
            apply(&ops, &FakeTasks::target(), 10).unwrap();
            restore(&ops, &saved).unwrap();
            assert_eq!(*ops.tasks.borrow(), before);
            assert!(!ops.writes.borrow().iter().any(|(tid, _)| *tid == 300));
            let roundtrip: ReniceReversalMetadata =
                serde_json::from_str(&serde_json::to_string(&saved).unwrap()).unwrap();
            assert_eq!(roundtrip.threads[1].previous_nice, 5);
            assert_eq!(roundtrip.threads[2].applied_nice, 19);
        }

        #[test]
        fn reversal_refuses_unbound_reused_and_unknown_threads() {
            let ops = FakeTasks::new(&[(100, 10), (200, 10)]);
            let saved = ops.saved(10);
            let mut missing = saved.clone();
            missing.identity = None;
            assert!(restore(&ops, &missing).is_err());
            missing = saved.clone();
            missing.threads.pop();
            assert!(restore(&ops, &missing)
                .unwrap_err()
                .to_string()
                .contains("no prior priority"));
            let mut reused = saved;
            reused.threads[1].start_ticks += 1;
            assert!(matches!(
                restore(&ops, &reused),
                Err(ActionError::IdentityMismatch)
            ));
            assert!(ops.writes.borrow().is_empty());
        }

        #[test]
        fn journaled_renice_only_changes_threads_with_durable_original_values() {
            let ops = FakeTasks::new(&[(100, 0), (200, 5), (300, 19)]);
            let saved = capture_for_target(&ops, &FakeTasks::target(), 10).unwrap();
            apply_captured(&ops, &saved).unwrap();
            observe_captured(&ops, &saved, true).unwrap();
            assert_eq!(*ops.writes.borrow(), vec![(100, 10), (200, 10)]);

            let ops = FakeTasks::new(&[(100, 0), (200, 5)]);
            let saved = capture_for_target(&ops, &FakeTasks::target(), 10).unwrap();
            ops.add_after_write.set(true);
            let error = apply_captured(&ops, &saved).unwrap_err().to_string();
            assert!(error.contains("no prior priority recorded for thread 400"));
            assert!(error.contains("already succeeded"));
            assert_eq!(ops.tasks.borrow()[&400].nice, 0);
            assert!(!ops.writes.borrow().iter().any(|(tid, _)| *tid == 400));
        }

        #[test]
        fn journaled_renice_refuses_priority_changes_after_capture_before_any_write() {
            let ops = FakeTasks::new(&[(100, 0), (200, 5)]);
            let saved = capture_for_target(&ops, &FakeTasks::target(), 10).unwrap();
            ops.tasks.borrow_mut().get_mut(&200).unwrap().nice = 15;
            let error = apply_captured(&ops, &saved).unwrap_err().to_string();
            assert!(error.contains("recorded original"));
            assert!(ops.writes.borrow().is_empty());
            assert_eq!(ops.tasks.borrow()[&100].nice, 0);
        }

        #[test]
        fn recorded_renice_restore_is_exact_idempotent_and_never_reauthorizes_a_write() {
            let ops = FakeTasks::new(&[(100, 0), (200, 5), (300, 19)]);
            let before = ops.tasks.borrow().clone();
            let saved = capture_for_target(&ops, &FakeTasks::target(), 10).unwrap();
            apply_captured(&ops, &saved).unwrap();
            assert!(restore_conditional(&ops, &saved, true).unwrap());
            assert_eq!(*ops.tasks.borrow(), before);
            observe_captured(&ops, &saved, false).unwrap();
            let writes = ops.writes.borrow().len();
            assert!(!restore_conditional(&ops, &saved, false).unwrap());
            assert_eq!(ops.writes.borrow().len(), writes);
            ops.tasks.borrow_mut().get_mut(&100).unwrap().nice = 10;
            assert!(restore_conditional(&ops, &saved, false).is_err());
            assert_eq!(ops.writes.borrow().len(), writes);
            assert_eq!(ops.tasks.borrow()[&100].nice, 10);
        }

        #[test]
        fn recorded_renice_restore_refuses_interference_before_touching_other_threads() {
            let ops = FakeTasks::new(&[(100, 0), (200, 5)]);
            let saved = capture_for_target(&ops, &FakeTasks::target(), 10).unwrap();
            apply_captured(&ops, &saved).unwrap();
            ops.tasks.borrow_mut().get_mut(&200).unwrap().nice = 15;
            let writes = ops.writes.borrow().len();
            assert!(restore_conditional(&ops, &saved, true).is_err());
            assert_eq!(ops.writes.borrow().len(), writes);
            assert_eq!(ops.tasks.borrow()[&100].nice, 10);
            assert_eq!(ops.tasks.borrow()[&200].nice, 15);
        }

        #[test]
        fn recorded_renice_partial_permission_failure_remains_retryable() {
            let mut ops = FakeTasks::new(&[(100, 0), (200, 5), (300, 19)]);
            let saved = capture_for_target(&ops, &FakeTasks::target(), 10).unwrap();
            apply_captured(&ops, &saved).unwrap();
            ops.fail_set = Some(200);
            let error = restore_conditional(&ops, &saved, true)
                .unwrap_err()
                .to_string();
            assert!(error.contains("permission denied"));
            assert!(error.contains("1 thread priority write(s) already succeeded"));
            assert_eq!(ops.tasks.borrow()[&100].nice, 0);
            assert_eq!(ops.tasks.borrow()[&200].nice, 10);
            ops.fail_set = None;
            assert!(restore_conditional(&ops, &saved, true).unwrap());
            observe_captured(&ops, &saved, false).unwrap();
        }

        #[test]
        fn thread_parser_requires_membership_birth_and_priority_evidence() {
            let stat = "200 (worker (name)) S 1 1 1 0 0 0 0 0 0 0 0 0 0 0 20 5 2 0 400";
            let status = "Tgid:\t100\nPid:\t200\nUid:\t1000 1000 1000 1000\n";
            let task = parse_task(100, 200, stat, status).unwrap();
            assert_eq!((task.nice, task.start_ticks, task.uid), (5, 400, 1000));
            assert!(parse_task(101, 200, stat, status).is_err());
            assert!(parse_task(100, 201, stat, status).is_err());
            assert!(parse_task(100, 200, "200 (worker) S 1", status).is_err());
            assert!(parse_task(100, 200, &stat.replace("20 5 2", "20 unknown 2"), status).is_err());
            assert!(parse_task(100, 200, stat, "Tgid: 100\nPid: 200\n").is_err());
        }

        const MODE: &str = "PT_RENICE_MULTITHREAD_FIXTURE";
        const READY: &str = "PT_RENICE_THREADS_READY:";

        struct OwnedChild {
            child: std::process::Child,
            reader: Option<std::thread::JoinHandle<()>>,
        }
        impl Drop for OwnedChild {
            fn drop(&mut self) {
                let _ = self.child.kill();
                let _ = self.child.wait();
                if let Some(reader) = self.reader.take() {
                    let _ = reader.join();
                }
            }
        }

        fn spawn_owned_multithread_process() -> (OwnedChild, i32) {
            use std::io::BufRead;
            use std::process::{Command, Stdio};

            let mut owned = OwnedChild {
                child: Command::new(std::env::current_exe().unwrap())
                    .args([
                        "--exact",
                        "action::renice::linux_threads::tests::renice_owned_multithread_process",
                        "--nocapture",
                        "--test-threads=1",
                    ])
                    .env(MODE, "1")
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .spawn()
                    .expect("owned multithread fixture"),
                reader: None,
            };
            let output = owned.child.stdout.take().unwrap();
            let (ready_tx, ready_rx) = std::sync::mpsc::channel();
            owned.reader = Some(std::thread::spawn(move || {
                for line in std::io::BufReader::new(output).lines() {
                    match line {
                        Ok(line) => {
                            if let Some((_, value)) = line.split_once(READY) {
                                let _ = ready_tx.send(
                                    value
                                        .trim()
                                        .parse::<i32>()
                                        .map_err(|error| error.to_string()),
                                );
                            }
                        }
                        Err(error) => {
                            let _ = ready_tx.send(Err(error.to_string()));
                            break;
                        }
                    }
                }
            }));
            let target_nice = ready_rx
                .recv_timeout(std::time::Duration::from_secs(5))
                .expect("fixture readiness deadline")
                .expect("fixture readiness");
            (owned, target_nice)
        }

        #[test]
        fn journaled_renice_refuses_external_priorities_and_retains_partial_thread_writes() {
            use std::os::unix::fs::DirBuilderExt;

            for external_change in [true, false] {
                let (owned, target_nice) = spawn_owned_multithread_process();
                let runner = ReniceActionRunner::new(ReniceConfig {
                    nice_value: target_nice,
                    ..Default::default()
                });
                let before = runner.capture_reversal_metadata(owned.child.id()).unwrap();
                let action: PlanAction = serde_json::from_value(serde_json::json!({
                    "action_id": "journaled-renice", "target": before.identity.as_ref().unwrap(),
                    "action": "renice", "order": 0, "stage": 1, "timeouts": crate::plan::ActionTimeouts::default(),
                    "pre_checks": [], "rationale": {}, "on_success": [], "on_failure": [], "blocked": false,
                })).unwrap();
                let sessions = tempfile::tempdir().unwrap();
                let session = "pt-20261209-120000-abcd";
                let directory = sessions.path().join(session).join("action");
                std::fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(&directory)
                    .unwrap();
                let journal = Arc::new(
                    ReversalJournal::new(directory, session, "a".repeat(64), sessions.path())
                        .unwrap(),
                );
                let receipt = journal.prepare_renice(&action, before.clone()).unwrap();
                let live = LiveTasks::new(&runner, None);
                let eligible: Vec<_> = before
                    .threads
                    .iter()
                    .filter(|task| task.previous_nice != task.applied_nice)
                    .collect();
                assert!(eligible.len() >= 2);
                if external_change {
                    // The independently requested priority matches the saved
                    // action. Undo must not restore this thread from that alone.
                    let task = eligible[0];
                    runner
                        .set_priority(task.tid, task.applied_nice, None, None)
                        .unwrap();
                }
                let bounded = with_budget(&live, || {
                    if live.write_attempted.get() {
                        return Err(ActionError::Timeout);
                    }
                    Ok(())
                });
                let result = apply_captured(&bounded, &before);
                assert!(result.is_err());
                assert_eq!(live.write_attempted.get(), !external_change);
                assert!(receipt
                    .finish_renice_execution(result, live.write_attempted.get())
                    .is_err());

                let after = runner.capture_reversal_metadata(owned.child.id()).unwrap();
                let changed: Vec<_> = before
                    .threads
                    .iter()
                    .zip(&after.threads)
                    .filter(|(old, new)| {
                        assert_eq!((old.tid, old.start_ticks), (new.tid, new.start_ticks));
                        old.previous_nice != new.previous_nice
                    })
                    .collect();
                assert_eq!(before.threads.len(), after.threads.len());
                assert_eq!(changed.len(), 1);
                assert_eq!(changed[0].0.tid, eligible[0].tid);
                assert_eq!(changed[0].1.previous_nice, eligible[0].applied_nice);
                let records = journal.inspect(&action).unwrap();
                assert_eq!(records.len(), 1);
                if external_change {
                    assert_eq!(records[0].status, ReversalStatus::NotApplied);
                    journal.check_retry(&action).unwrap();
                    assert!(journal.restore(&action, None).is_err());
                    assert_eq!(
                        runner
                            .capture_reversal_metadata(owned.child.id())
                            .unwrap()
                            .threads,
                        after.threads
                    );
                } else {
                    assert_eq!(records[0].status, ReversalStatus::Failed);
                    assert!(journal.check_retry(&action).is_err());
                    assert_eq!(
                        journal
                            .inspect_plan(std::slice::from_ref(&action))
                            .unwrap()
                            .pending_attempt_ids,
                        [records[0].attempt_id.clone()]
                    );
                }
            }
        }

        #[test]
        fn renice_owned_multithread_process() {
            use std::io::{Read, Write};
            if std::env::var_os(MODE).is_some() {
                let runner = ReniceActionRunner::with_defaults();
                let tid = unsafe { libc::syscall(libc::SYS_gettid) } as u32;
                let initial = runner.get_nice_value(tid).expect("fixture thread nice");
                assert!(
                    initial < 18,
                    "fixture requires room to lower priority without privileges"
                );
                let target = initial + 2;
                let (ready_tx, ready_rx) = std::sync::mpsc::channel();
                for nice in [initial, initial + 1, 19] {
                    let ready_tx = ready_tx.clone();
                    std::thread::spawn(move || {
                        let tid = unsafe { libc::syscall(libc::SYS_gettid) } as u32;
                        ReniceActionRunner::with_defaults()
                            .set_priority(tid, nice, None, None)
                            .expect("owned worker priority");
                        ready_tx.send(()).unwrap();
                        loop {
                            std::thread::park();
                        }
                    });
                }
                for _ in 0..3 {
                    ready_rx
                        .recv_timeout(std::time::Duration::from_secs(5))
                        .expect("owned worker readiness");
                }
                // Reproduce the former early-success bug: the leader is already
                // niced, while workers still retain higher scheduling priority.
                runner
                    .set_priority(std::process::id(), target, None, None)
                    .expect("owned leader priority");
                println!("{READY}{target}");
                std::io::stdout().flush().unwrap();
                let _ = std::io::stdin().read(&mut [0u8; 1]);
                return;
            }

            let (owned, target_nice) = spawn_owned_multithread_process();
            let runner = ReniceActionRunner::new(ReniceConfig {
                nice_value: target_nice,
                ..ReniceConfig::default()
            });
            let pid = owned.child.id();
            let before = runner
                .capture_reversal_metadata(pid)
                .expect("complete owned thread snapshot");
            assert!(before.threads.len() >= 4);
            assert_eq!(before.previous_nice, target_nice);
            assert!(before
                .threads
                .iter()
                .any(|thread| thread.previous_nice < target_nice));
            assert!(before
                .threads
                .iter()
                .any(|thread| thread.previous_nice == 19));
            let mut action: PlanAction = serde_json::from_value(serde_json::json!({
                "action_id": "owned-renice", "target": before.identity.as_ref().unwrap(), "action": "renice",
                "order": 0, "stage": 1, "timeouts": crate::plan::ActionTimeouts::default(),
                "pre_checks": [], "rationale": {}, "on_success": [], "on_failure": [], "blocked": false,
            })).expect("owned action");
            assert!(
                runner.verify(&action).is_err(),
                "leader-only priority must not satisfy verification"
            );
            let identity = action.target.clone();
            action.target.start_id = StartId::from_linux("wrong-boot", 0, pid);
            assert!(matches!(
                runner.execute(&action),
                Err(ActionError::IdentityMismatch)
            ));
            let unchanged = runner.capture_reversal_metadata(pid).unwrap();
            assert_eq!(
                before
                    .threads
                    .iter()
                    .map(|task| (task.tid, task.previous_nice))
                    .collect::<Vec<_>>(),
                unchanged
                    .threads
                    .iter()
                    .map(|task| (task.tid, task.previous_nice))
                    .collect::<Vec<_>>()
            );
            action.target = identity;
            runner.execute(&action).expect("renice every owned worker");
            runner.verify(&action).expect("verify every owned worker");
            let after = runner.capture_reversal_metadata(pid).unwrap();
            assert_eq!(after.threads.len(), before.threads.len());
            for prior in &before.threads {
                let current = after
                    .threads
                    .iter()
                    .find(|thread| thread.tid == prior.tid)
                    .unwrap();
                assert_eq!(current.start_ticks, prior.start_ticks);
                assert_eq!(current.previous_nice, prior.previous_nice.max(target_nice));
            }
        }
    }
}

#[cfg(unix)]
impl ActionRunner for ReniceActionRunner {
    fn execute(&self, action: &PlanAction) -> Result<(), ActionError> {
        match action.action {
            Action::Renice => self.execute_renice(action),
            Action::Keep => Ok(()),
            Action::Pause
            | Action::Resume
            | Action::Kill
            | Action::Throttle
            | Action::CapMemory
            | Action::Restart
            | Action::Freeze
            | Action::Unfreeze
            | Action::Quarantine
            | Action::Unquarantine => Err(ActionError::Failed(format!(
                "{:?} requires signal/cgroup support, not renice",
                action.action
            ))),
        }
    }

    fn verify(&self, action: &PlanAction) -> Result<(), ActionError> {
        match action.action {
            Action::Renice => self.verify_renice(action),
            Action::Keep => Ok(()),
            Action::Pause
            | Action::Resume
            | Action::Kill
            | Action::Throttle
            | Action::CapMemory
            | Action::Restart
            | Action::Freeze
            | Action::Unfreeze
            | Action::Quarantine
            | Action::Unquarantine => Ok(()),
        }
    }
}

#[cfg(not(unix))]
impl ActionRunner for ReniceActionRunner {
    fn execute(&self, _action: &PlanAction) -> Result<(), ActionError> {
        Err(ActionError::Failed(
            "renice not supported on this platform".to_string(),
        ))
    }

    fn verify(&self, _action: &PlanAction) -> Result<(), ActionError> {
        Err(ActionError::Failed(
            "renice not supported on this platform".to_string(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renice_config_defaults() {
        let config = ReniceConfig::default();
        assert_eq!(config.nice_value, DEFAULT_NICE_VALUE);
        assert!(config.clamp_to_range);
    }

    #[test]
    fn effective_nice_value_clamped() {
        let runner = ReniceActionRunner::new(ReniceConfig {
            nice_value: 100,
            clamp_to_range: true,
            capture_reversal: false,
        });
        assert_eq!(runner.effective_nice_value(), MAX_NICE_VALUE);

        let runner = ReniceActionRunner::new(ReniceConfig {
            nice_value: -100,
            clamp_to_range: true,
            capture_reversal: false,
        });
        assert_eq!(runner.effective_nice_value(), -20);
    }

    #[test]
    fn effective_nice_value_unclamped() {
        let runner = ReniceActionRunner::new(ReniceConfig {
            nice_value: 100,
            clamp_to_range: false,
            capture_reversal: false,
        });
        assert_eq!(runner.effective_nice_value(), 100);
    }

    #[test]
    fn renice_config_with_capture_reversal() {
        let config = ReniceConfig {
            nice_value: 5,
            clamp_to_range: true,
            capture_reversal: true,
        };
        assert_eq!(config.nice_value, 5);
        assert!(config.capture_reversal);
    }

    #[cfg(unix)]
    mod unix_tests {
        use super::*;
        use std::process::Command;

        struct ChildGuard(std::process::Child);

        impl Drop for ChildGuard {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }

        #[test]
        fn runner_can_be_created() {
            let runner = ReniceActionRunner::with_defaults();
            assert_eq!(runner.config.nice_value, DEFAULT_NICE_VALUE);
        }

        #[test]
        fn verification_requires_observed_priority_at_or_below_target() {
            // Higher nice means lower priority. Equality and a pre-existing
            // lower priority are valid; missing evidence and higher priority are not.
            for (observed, target) in [(Some(10), 10), (Some(19), 10), (Some(-20), -20)] {
                assert!(ReniceActionRunner::verify_observed_priority(observed, target).is_ok());
            }
            for (observed, target) in [(Some(9), 10), (Some(-20), -19), (None, 10)] {
                assert!(matches!(
                    ReniceActionRunner::verify_observed_priority(observed, target),
                    Err(ActionError::Failed(_))
                ));
            }
        }

        #[test]
        #[cfg(target_os = "linux")]
        fn get_nice_value_for_self() {
            let runner = ReniceActionRunner::with_defaults();
            let pid = std::process::id();
            let nice = runner.get_nice_value(pid);
            // Our process should have a nice value (typically 0)
            assert!(nice.is_some());
        }

        #[cfg(target_os = "linux")]
        #[test]
        fn zero_execution_budget_preserves_a_real_childs_priorities() {
            let child = Command::new("sleep").arg("60").spawn().unwrap();
            let pid = child.id();
            let _guard = ChildGuard(child);
            let runner = ReniceActionRunner::with_defaults();
            let before = runner.capture_reversal_metadata(pid).unwrap();
            let action: PlanAction = serde_json::from_value(serde_json::json!({
                "action_id": "zero-budget-renice",
                "target": before.identity,
                "action": "renice",
                "order": 0,
                "stage": 0,
                "timeouts": {"preflight_ms": 1, "execute_ms": 0, "verify_ms": 1},
                "pre_checks": [],
                "rationale": {},
                "on_success": [],
                "on_failure": [],
                "blocked": false
            }))
            .unwrap();
            assert!(matches!(runner.execute(&action), Err(ActionError::Timeout)));
            let after = runner.capture_reversal_metadata(pid).unwrap();
            assert_eq!(after.identity, before.identity);
            assert_eq!(after.threads, before.threads);
        }

        #[cfg(target_os = "linux")]
        #[test]
        fn zero_verification_budget_retains_real_renice_effect_and_undo_receipt() {
            use std::os::unix::fs::PermissionsExt;

            for journaled in [false, true] {
                let child = Command::new("sleep").arg("60").spawn().unwrap();
                let pid = child.id();
                let _guard = ChildGuard(child);
                let baseline = ReniceActionRunner::with_defaults()
                    .capture_reversal_metadata(pid)
                    .unwrap();
                let mut runner = ReniceActionRunner::new(ReniceConfig {
                    nice_value: (baseline.previous_nice + 1).min(MAX_NICE_VALUE),
                    ..Default::default()
                });
                let mut action: PlanAction = serde_json::from_value(serde_json::json!({
                    "action_id": "zero-verify-renice",
                    "target": baseline.identity,
                    "action": "renice", "order": 0, "stage": 0,
                    "timeouts": {"preflight_ms": 1000, "execute_ms": 10000, "verify_ms": 0},
                    "pre_checks": [], "rationale": {},
                    "on_success": [], "on_failure": [], "blocked": false
                }))
                .unwrap();
                let directory = tempfile::tempdir().unwrap();
                let sessions = directory.path().join("sessions");
                let session_id = "pt-renice-verification-budget";
                let session = sessions.join(session_id);
                let actions = session.join("action");
                for path in [&sessions, &session, &actions] {
                    std::fs::create_dir_all(path).unwrap();
                    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
                }
                let journal = Arc::new(
                    ReversalJournal::new(actions, session_id, "a".repeat(64), sessions).unwrap(),
                );
                if journaled {
                    runner = runner.with_reversal_journal(Arc::clone(&journal));
                }
                runner.execute(&action).unwrap();
                let executed = runner.capture_reversal_metadata(pid).unwrap();
                assert_eq!(executed.previous_nice, runner.effective_nice_value());
                let receipt_before = journal.inspect(&action).unwrap();
                let receipt_snapshot = if journaled {
                    assert_eq!(receipt_before.len(), 1);
                    assert_eq!(receipt_before[0].status, ReversalStatus::Applied);
                    Some(serde_json::to_value(&receipt_before[0]).unwrap())
                } else {
                    assert!(receipt_before.is_empty());
                    None
                };
                assert!(matches!(runner.verify(&action), Err(ActionError::Timeout)));
                let after = runner.capture_reversal_metadata(pid).unwrap();
                assert_eq!(after.threads, executed.threads);
                assert_eq!(after.identity, executed.identity);
                if let Some(expected) = receipt_snapshot {
                    let retained = journal.inspect(&action).unwrap();
                    assert_eq!(retained.len(), 1);
                    assert_eq!(serde_json::to_value(&retained[0]).unwrap(), expected);
                    assert!(journal.check_retry(&action).is_err());
                    assert!(runner.applied.lock().unwrap().is_some());
                }
                // A later separately budgeted verification can confirm the
                // retained effect; timeout did not roll it back or erase it.
                action.timeouts.verify_ms = 10_000;
                runner.verify(&action).unwrap();
                if journaled {
                    assert_eq!(
                        journal.inspect(&action).unwrap()[0].status,
                        ReversalStatus::Verified
                    );
                }
            }
        }

        #[test]
        fn can_renice_child_process() {
            // Spawn a sleep process
            let child = Command::new("sleep")
                .arg("60")
                .spawn()
                .expect("failed to spawn sleep");

            let pid = child.id();
            let _guard = ChildGuard(child);
            let runner = ReniceActionRunner::with_defaults();

            // Renice it - this may fail with PermissionDenied in some environments
            // (e.g., containers, certain security profiles, or systems with strict resource limits)
            let renice_result = runner.set_priority(pid, 15, None, None);
            match &renice_result {
                Ok(_) => {
                    // Verify the new nice value
                    #[cfg(target_os = "linux")]
                    {
                        std::thread::sleep(std::time::Duration::from_millis(50));
                        let nice = runner.get_nice_value(pid);
                        assert_eq!(nice, Some(15), "expected nice value 15");
                    }
                }
                Err(ActionError::PermissionDenied) => {
                    // Skip verification in environments without renice permissions
                    eprintln!(
                        "Note: Skipping renice verification - insufficient permissions in this environment"
                    );
                }
                Err(e) => {
                    panic!("renice failed with unexpected error: {:?}", e);
                }
            }
        }

        #[test]
        fn renice_nonexistent_process_fails() {
            let runner = ReniceActionRunner::with_defaults();
            let result = runner.set_priority(999_999_999, 10, None, None);
            assert!(result.is_err());
        }

        #[test]
        #[cfg(target_os = "linux")]
        fn capture_reversal_metadata_for_owned_child() {
            let runner = ReniceActionRunner::with_defaults();
            let child = Command::new("sleep")
                .arg("60")
                .spawn()
                .expect("owned child");
            let pid = child.id();
            let _guard = ChildGuard(child);

            let metadata = runner.capture_reversal_metadata(pid);
            assert!(metadata.is_some(), "should capture reversal metadata");

            let meta = metadata.unwrap();
            assert_eq!(meta.pid, pid);
            assert_eq!(
                meta.applied_nice,
                meta.previous_nice.max(DEFAULT_NICE_VALUE)
            );
            assert!(meta.identity.is_some());
            assert_eq!(meta.threads.len(), 1);
            assert_eq!(meta.threads[0].previous_nice, meta.previous_nice);
            // Previous nice should be captured (typically 0 for normal processes)
            eprintln!(
                "Captured reversal metadata: previous_nice={}, applied_nice={}",
                meta.previous_nice, meta.applied_nice
            );
        }

        #[test]
        fn renice_result_serialization() {
            let result = ReniceResult {
                success: true,
                effective_nice: Some(10),
                reversal: Some(ReniceReversalMetadata {
                    pid: 1234,
                    previous_nice: 0,
                    applied_nice: 10,
                    applied_at: "2026-01-21T00:00:00Z".to_string(),
                    identity: None,
                    threads: Vec::new(),
                }),
                error: None,
            };

            let json = serde_json::to_string(&result).expect("serialization");
            assert!(json.contains("success"));
            assert!(json.contains("effective_nice"));
            assert!(json.contains("reversal"));
            assert!(json.contains("previous_nice"));
        }

        #[test]
        fn renice_reversal_metadata_serialization() {
            let metadata = ReniceReversalMetadata {
                pid: 5678,
                previous_nice: 5,
                applied_nice: 15,
                applied_at: "2026-01-21T12:00:00Z".to_string(),
                identity: None,
                threads: Vec::new(),
            };

            let json = serde_json::to_string(&metadata).expect("serialization");
            let deserialized: ReniceReversalMetadata =
                serde_json::from_str(&json).expect("deserialization");

            assert_eq!(deserialized.pid, 5678);
            assert_eq!(deserialized.previous_nice, 5);
            assert_eq!(deserialized.applied_nice, 15);
        }
    }
}
