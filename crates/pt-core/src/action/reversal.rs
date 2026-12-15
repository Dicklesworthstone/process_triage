//! Durable, conditional undo for recorded cgroup-v2, renice and pause actions.
//!
//! A receipt is synchronized before a controller is changed. `Prepared` means
//! that execution may or may not have reached the kernel; it is never a success
//! claim. Undo uses the saved values only after revalidating the original live
//! process, isolated cgroup, boot, namespaces, mount, and directory identity.
//! Callers must hold the same execution-policy lock used for normal actions.

use super::executor::ActionError;
use super::renice::{ReniceReversalMetadata, ReniceThreadReversal};
use crate::decision::Action;
use crate::plan::{ActionRouting, PlanAction};
use pt_common::ProcessIdentity;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[cfg(target_os = "linux")]
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::{fd::AsRawFd, unix::fs::MetadataExt, unix::fs::OpenOptionsExt},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

#[cfg(target_os = "linux")]
use sha2::{Digest, Sha256};

#[cfg(target_os = "linux")]
const JOURNAL_VERSION: u32 = 1;
#[cfg(target_os = "linux")]
const MAX_RECEIPT_BYTES: u64 = 128 * 1024;
#[cfg(target_os = "linux")]
const MAX_RECEIPTS: usize = 4096;
#[cfg(target_os = "linux")]
const MAX_RESTORATIONS: usize = 64;
#[cfg(target_os = "linux")]
const MAX_RESTORE_VERIFY_MS: u64 = 10_000;

/// New journaled freezes, pauses, memory caps and explicitly admitted automatic
/// CPU caps schedule recovery after this many seconds. The daemon or next
/// mutating invocation attempts conditional restoration; read-only scans do not.
pub const DEFAULT_FREEZE_TTL_SECS: u64 = 30 * 60;

#[cfg(target_os = "linux")]
const MAX_RECOVERY_SESSIONS: usize = 64;
#[cfg(target_os = "linux")]
const MAX_RECOVERY_RECEIPTS: usize = MAX_RECEIPTS;
#[cfg(target_os = "linux")]
const MAX_RECOVERY_ACTIONS: usize = 16;
#[cfg(target_os = "linux")]
const RECOVERY_WALL_BUDGET: Duration = Duration::from_secs(2);
#[cfg(target_os = "linux")]
const MAX_AUTOMATIC_THAW_ATTEMPTS: u8 = 8;

/// A deadline in Linux's suspend-aware boot clock. The recorded cgroup or process
/// supplies the boot identity; the time namespace must match before clocks compare.
/// Only a newly owned freeze, pause, memory.high reduction or explicitly admitted
/// automatic CPU cap is eligible. Manual CPU caps retain unleased durable undo.
/// The existing type and serialized field names also cover pause and cap leases.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FreezeLease {
    pub created_boottime_ms: u64,
    pub expires_boottime_ms: u64,
    pub time_namespace_device: u64,
    pub time_namespace_inode: u64,
    /// The exact approved action survives later edits of the session plan.
    pub approved_action: PlanAction,
    pub approved_action_sha256: String,
    pub approved_plan_sha256: String,
    /// Bound repeated failures without consuming the manual undo attempt budget.
    #[serde(default)]
    pub recovery_attempts: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_recovery_boottime_ms: Option<u64>,
}

/// A due receipt found by the bounded recovery scan. Discovery alone is not a
/// claim that its current process or cgroup is eligible for restoration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FreezeRecoveryCandidate {
    pub session_id: String,
    pub action_id: String,
    pub attempt_id: String,
    pub target: ProcessIdentity,
    pub expires_boottime_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FreezeRecoveryResult {
    pub session_id: String,
    pub action_id: String,
    pub attempt_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outcome: Option<ReversalOutcome>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Recovery preserves its ordinary durable undo results, including actual
/// refusals. A cursor lets a daemon continue through older sessions fairly.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FreezeRecoveryReport {
    pub sessions_inspected: usize,
    pub receipts_inspected: usize,
    pub candidates: Vec<FreezeRecoveryCandidate>,
    pub outcomes: Vec<FreezeRecoveryResult>,
    pub errors: Vec<String>,
    pub budget_exhausted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_session: Option<String>,
}

/// Read-only state of a retained automatic recovery lease. A due lease is
/// discoverable authority, not proof that its live target still passes undo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryLeaseState {
    Waiting,
    Due,
    RetryBackoff,
    Restored,
    PreviousBoot,
    Blocked,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveryLeaseInspection {
    pub session_id: String,
    pub action_id: String,
    pub attempt_id: String,
    pub action: Action,
    pub target: ProcessIdentity,
    pub execution_status: ReversalStatus,
    pub state: RecoveryLeaseState,
    pub created_boottime_ms: u64,
    pub expires_boottime_ms: u64,
    pub recovery_attempts: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_recovery_boottime_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// A bounded inventory never calls an undo writer, consumes recovery attempts,
/// updates a continuation cursor, or creates an absent session directory.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RecoveryInspectionReport {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observed_boot_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observed_boottime_ms: Option<u64>,
    pub leases: Vec<RecoveryLeaseInspection>,
    pub scan: FreezeRecoveryReport,
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone)]
struct FreezeRecoveryClock {
    boot_id: String,
    boottime_ms: u64,
    time_namespace_device: u64,
    time_namespace_inode: u64,
}

#[cfg(target_os = "linux")]
impl FreezeRecoveryClock {
    fn read() -> Result<Self, ActionError> {
        let boot_id = fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .map_err(|error| failed(format!("cannot read freeze lease boot: {error}")))?
            .trim()
            .to_string();
        if !canonical_uuid(&boot_id) {
            return Err(failed("freeze lease requires a known boot identity"));
        }
        let namespace = fs::metadata("/proc/self/ns/time")
            .map_err(|error| failed(format!("cannot bind freeze lease time namespace: {error}")))?;
        let mut clock = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: clock_gettime writes into a valid stack-allocated timespec.
        if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut clock) } != 0 {
            return Err(failed(format!(
                "cannot read freeze lease boot clock: {}",
                std::io::Error::last_os_error()
            )));
        }
        let seconds =
            u64::try_from(clock.tv_sec).map_err(|_| failed("negative freeze lease boot clock"))?;
        let nanos = u64::try_from(clock.tv_nsec)
            .map_err(|_| failed("negative freeze lease clock nanoseconds"))?;
        if nanos >= 1_000_000_000 {
            return Err(failed("invalid freeze lease clock nanoseconds"));
        }
        let boottime_ms = seconds
            .checked_mul(1000)
            .and_then(|value| value.checked_add(nanos / 1_000_000))
            .ok_or_else(|| failed("freeze lease clock overflow"))?;
        let after = fs::metadata("/proc/self/ns/time").map_err(|error| {
            failed(format!(
                "cannot recheck freeze lease time namespace: {error}"
            ))
        })?;
        if namespace.dev() != after.dev() || namespace.ino() != after.ino() {
            return Err(failed(
                "time namespace changed while reading freeze lease clock",
            ));
        }
        Ok(Self {
            boot_id,
            boottime_ms,
            time_namespace_device: namespace.dev(),
            time_namespace_inode: namespace.ino(),
        })
    }

    fn lease(&self, action: &PlanAction, plan_sha256: &str) -> Result<FreezeLease, ActionError> {
        let expires_boottime_ms = self
            .boottime_ms
            .checked_add(DEFAULT_FREEZE_TTL_SECS * 1000)
            .ok_or_else(|| failed("freeze lease deadline overflow"))?;
        Ok(FreezeLease {
            created_boottime_ms: self.boottime_ms,
            expires_boottime_ms,
            time_namespace_device: self.time_namespace_device,
            time_namespace_inode: self.time_namespace_inode,
            approved_action: action.clone(),
            approved_action_sha256: action_digest(action)?,
            approved_plan_sha256: plan_sha256.to_string(),
            recovery_attempts: 0,
            last_recovery_boottime_ms: None,
        })
    }
}

#[cfg(target_os = "linux")]
fn action_digest(action: &PlanAction) -> Result<String, ActionError> {
    let bytes = serde_json::to_vec(action)
        .map_err(|error| failed(format!("cannot bind freeze lease action: {error}")))?;
    Ok(hex::encode(Sha256::digest(&bytes)))
}

#[cfg(target_os = "linux")]
impl FreezeLease {
    fn validate(&self, record: &ReversalRecord) -> Result<(), ActionError> {
        let owns_control = match &record.operation {
            ReversalOperation::CgroupV2 {
                scope,
                before,
                applied,
                ..
            } => {
                owns_automatic_cgroup_recovery(record.action, before, applied)
                    || (record.action == Action::Throttle
                        && owns_automatic_throttle_recovery(
                            &self.approved_action,
                            scope,
                            before,
                            applied,
                        ))
            }
            ReversalOperation::SignalStop { was_stopped, .. } => {
                record.action == Action::Pause && !was_stopped
            }
            _ => false,
        };
        if !owns_control
            || record.status == ReversalStatus::NotApplied
            || self.time_namespace_inode == 0
            || self
                .expires_boottime_ms
                .checked_sub(self.created_boottime_ms)
                != Some(DEFAULT_FREEZE_TTL_SECS * 1000)
            || self.approved_action.blocked
            || self.approved_action_sha256 != action_digest(&self.approved_action)?
            || self.approved_plan_sha256 != record.plan_sha256
            || self.recovery_attempts > MAX_AUTOMATIC_THAW_ATTEMPTS
            || usize::from(self.recovery_attempts) > record.restorations.len()
            || (self.recovery_attempts == 0) != self.last_recovery_boottime_ms.is_none()
            || self
                .last_recovery_boottime_ms
                .is_some_and(|last| last < self.expires_boottime_ms)
        {
            return Err(failed("invalid or unowned automatic recovery lease"));
        }
        self.approved_action
            .validate_signal_timing()
            .map_err(failed)?;
        record.check_action(&self.approved_action)
    }
}

/// Recovery may release only a restriction introduced by this action. An
/// already frozen cgroup or unchanged/pre-existing cap conveys no authority.
/// Complete target, cgroup and planned memory-limit validation still happens
/// before the receipt is written and immediately before restoration.
#[cfg(target_os = "linux")]
fn owns_automatic_cgroup_recovery(
    action: Action,
    before: &ReversalValue,
    applied: &ReversalValue,
) -> bool {
    match (action, before, applied) {
        (
            Action::Freeze,
            ReversalValue::Freeze { requested: false },
            ReversalValue::Freeze { requested: true },
        ) => true,
        (
            Action::CapMemory,
            ReversalValue::MemoryHigh {
                limit_bytes: before,
            },
            ReversalValue::MemoryHigh {
                limit_bytes: Some(applied),
            },
        ) => *applied > 0 && before.is_none_or(|before| *applied < before),
        _ => false,
    }
}

/// CPU restoration authority exists only on explicitly leased automatic
/// receipts. Ordinary manual throttle preparation never calls this branch.
/// The exact scope and before/applied transition reconstruct the admission;
/// validation refuses unchanged caps, widening, v1 and noncanonical actions.
#[cfg(target_os = "linux")]
fn owns_automatic_throttle_recovery(
    action: &PlanAction,
    scope: &ReversalScope,
    before: &ReversalValue,
    applied: &ReversalValue,
) -> bool {
    let (
        ReversalValue::CpuMax {
            quota_us: before_quota_us,
            period_us: before_period_us,
        },
        ReversalValue::CpuMax {
            quota_us: applied_quota_us,
            period_us: applied_period_us,
        },
    ) = (before, applied)
    else {
        return false;
    };
    super::cgroup_throttle::CpuThrottleAdmission {
        target: action.target.clone(),
        scope: scope.clone(),
        before_quota_us: *before_quota_us,
        before_period_us: *before_period_us,
        applied_quota_us: *applied_quota_us,
        applied_period_us: *applied_period_us,
    }
    .validate_action(action)
    .is_ok()
}

#[cfg(target_os = "linux")]
fn freeze_lease_due(
    record: &ReversalRecord,
    clock: &FreezeRecoveryClock,
) -> Result<bool, ActionError> {
    let Some(lease) = &record.freeze_lease else {
        return Ok(false);
    };
    lease.validate(record)?;
    if !record.has_unresolved_control() {
        return Ok(false);
    }
    let boot_id = match &record.operation {
        ReversalOperation::CgroupV2 { scope, .. } => scope.boot_id.as_str(),
        ReversalOperation::SignalStop { target, .. } => {
            target.start_id.0.split(':').next().unwrap_or_default()
        }
        _ => {
            return Err(failed(
                "automatic recovery requires a recorded leased cgroup control or pause",
            ))
        }
    };
    if clock.boot_id != boot_id {
        // An earlier boot cannot own a control in this boot.
        return Ok(false);
    }
    if clock.time_namespace_device != lease.time_namespace_device
        || clock.time_namespace_inode != lease.time_namespace_inode
        || clock.boottime_ms < lease.created_boottime_ms
    {
        return Err(failed(
            "freeze lease clock or time namespace is not comparable",
        ));
    }
    if matches!(record.operation, ReversalOperation::SignalStop { .. })
        && !record.restorations.is_empty()
    {
        // A failed or interrupted restoration might already have sent SIGCONT.
        // Retrying automatically could release a later external stop; explicit
        // undo must review that ambiguous ownership instead.
        return Err(failed(
            "automatic pause recovery cannot retry an attempted restoration; inspect the retained receipt and use agent undo",
        ));
    }
    if lease.recovery_attempts >= MAX_AUTOMATIC_THAW_ATTEMPTS {
        return Err(failed("automatic thaw attempt budget exhausted; inspect the retained receipt and use agent undo"));
    }
    if let Some(last) = lease.last_recovery_boottime_ms {
        if clock.boottime_ms < last {
            return Err(failed(
                "freeze recovery clock moved before its last attempt",
            ));
        }
        // One minute, then exponential backoff capped at an hour. A daemon
        // cannot exhaust durable/manual recovery storage by polling a refusal.
        let delay_ms = (60_000_u64 << (lease.recovery_attempts - 1)).min(3_600_000);
        if clock.boottime_ms - last < delay_ms {
            return Ok(false);
        }
    }
    Ok(clock.boottime_ms >= lease.expires_boottime_ms)
}

#[cfg(target_os = "linux")]
fn check_recovery_deadline(deadline: Option<Instant>) -> Result<(), ActionError> {
    if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
        Err(ActionError::Timeout)
    } else {
        Ok(())
    }
}

/// Execution status is independent of subsequent undo attempts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReversalStatus {
    Prepared,
    Applied,
    Verified,
    Failed,
    /// Execution stopped before the first signal, cgroup or priority write attempt.
    /// The receipt retains the refusal but owns no control or recovery lease.
    NotApplied,
    Unsupported,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RestorationStatus {
    Prepared,
    Restored,
    Failed,
}

/// Typed controls prevent a receipt from authorizing an arbitrary file write.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "control", rename_all = "snake_case", deny_unknown_fields)]
pub enum ReversalValue {
    Freeze {
        requested: bool,
    },
    CpuMax {
        quota_us: i64,
        period_us: u64,
    },
    /// `None` records the kernel's unlimited `max` value.
    MemoryHigh {
        limit_bytes: Option<u64>,
    },
    /// Canonical requested CPU list. Empty preserves inheritance from the
    /// parent; effective CPUs are observed afresh and are never written.
    Cpuset {
        cpus: String,
    },
}

#[cfg(target_os = "linux")]
impl ReversalValue {
    fn same_control(&self, other: &Self) -> bool {
        matches!(
            (self, other),
            (Self::Freeze { .. }, Self::Freeze { .. })
                | (Self::CpuMax { .. }, Self::CpuMax { .. })
                | (Self::MemoryHigh { .. }, Self::MemoryHigh { .. })
                | (Self::Cpuset { .. }, Self::Cpuset { .. })
        )
    }

    fn validate(&self) -> Result<(), ActionError> {
        if let Self::CpuMax {
            quota_us,
            period_us,
        } = self
        {
            if (*quota_us != -1 && *quota_us < 1_000) || !(1_000..=1_000_000).contains(period_us) {
                return Err(failed("invalid saved CPU bandwidth limit"));
            }
        }
        if let Self::Cpuset { cpus } = self {
            if !cpus.is_empty() && super::cpuset_quarantine::CpuSet::parse(cpus)?.as_list() != *cpus
            {
                return Err(failed("saved cpuset is not a canonical CPU list"));
            }
        }
        Ok(())
    }

    fn filename(&self) -> &'static str {
        match self {
            Self::Freeze { .. } => "cgroup.freeze",
            Self::CpuMax { .. } => "cpu.max",
            Self::MemoryHigh { .. } => "memory.high",
            Self::Cpuset { .. } => "cpuset.cpus",
        }
    }

    fn contents(&self) -> String {
        match self {
            Self::Freeze { requested } => u8::from(*requested).to_string(),
            Self::CpuMax {
                quota_us,
                period_us,
            } => format!(
                "{} {period_us}",
                if *quota_us == -1 {
                    "max".to_string()
                } else {
                    quota_us.to_string()
                }
            ),
            Self::MemoryHigh { limit_bytes } => {
                limit_bytes.map_or_else(|| "max".to_string(), |limit| limit.to_string())
            }
            // A zero-byte write cannot clear a kernfs cpuset assignment.
            Self::Cpuset { cpus } => format!("{cpus}\n"),
        }
    }
}

/// A pathname alone is not an identity and is never sufficient for restoration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReversalScope {
    pub cgroup_path: String,
    pub device: u64,
    pub inode: u64,
    pub mount_id: u64,
    pub boot_id: String,
    pub mount_namespace_device: u64,
    pub mount_namespace_inode: u64,
    pub cgroup_namespace_device: u64,
    pub cgroup_namespace_inode: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ReversalOperation {
    CgroupV2 {
        scope: ReversalScope,
        before: ReversalValue,
        applied: ReversalValue,
        verify_timeout_ms: u64,
    },
    Renice {
        metadata: ReniceReversalMetadata,
        pid_namespace_device: u64,
        pid_namespace_inode: u64,
    },
    /// A single process's job-control stop, never a process-group signal or
    /// debugger stop. Undo may release a stop but never invent a new one.
    SignalStop {
        target: ProcessIdentity,
        was_stopped: bool,
        pid_namespace_device: u64,
        pid_namespace_inode: u64,
        verify_timeout_ms: u64,
    },
    Unsupported {
        reason: String,
    },
}

/// The original state that was observed after an intentional restoration.
/// Thread priorities retain every captured incarnation and value; a leader's
/// priority alone cannot establish that a multithreaded process was restored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "control", rename_all = "snake_case", deny_unknown_fields)]
pub enum RestorationValue {
    Freeze { requested: bool },
    CpuMax { quota_us: i64, period_us: u64 },
    MemoryHigh { limit_bytes: Option<u64> },
    Cpuset { cpus: String },
    ThreadPriorities { threads: Vec<ReniceThreadReversal> },
    JobControl { stopped: bool },
}

impl From<ReversalValue> for RestorationValue {
    fn from(value: ReversalValue) -> Self {
        match value {
            ReversalValue::Freeze { requested } => Self::Freeze { requested },
            ReversalValue::CpuMax {
                quota_us,
                period_us,
            } => Self::CpuMax {
                quota_us,
                period_us,
            },
            ReversalValue::Cpuset { cpus } => Self::Cpuset { cpus },
            ReversalValue::MemoryHigh { limit_bytes } => Self::MemoryHigh { limit_bytes },
        }
    }
}

/// Every restore attempt is retained separately from the execution result.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReversalOutcome {
    pub attempt_id: String,
    pub restore_id: String,
    pub action_id: String,
    pub status: RestorationStatus,
    /// `None` on failure because a write may have preceded the failed check.
    pub changed: Option<bool>,
    pub detail: Option<String>,
    pub timestamp: String,
}

/// Read-only evidence that a successfully executed action was intentionally
/// undone and that its exact original controller state is still present.
/// The original execution and restoration records remain unchanged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestorationObservation {
    pub attempt_id: String,
    pub restore_id: String,
    pub action_id: String,
    pub original_value: RestorationValue,
    pub recorded_restored_at: String,
    pub observed_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReversalRecord {
    pub version: u32,
    pub attempt_id: String,
    pub sequence: u64,
    pub session_id: String,
    pub plan_sha256: String,
    pub action_id: String,
    pub action: Action,
    pub target: ProcessIdentity,
    pub routing: ActionRouting,
    pub original_zombie_target: Option<ProcessIdentity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_cap: Option<super::memory_cap::MemoryCapPlan>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_throttle: Option<super::cgroup_throttle::CpuThrottlePlan>,
    /// Present only for a new, owned freeze, pause, memory cap or explicitly
    /// admitted automatic CPU cap. Older unleased records and pre-existing
    /// controls never acquire recovery authority on read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub freeze_lease: Option<FreezeLease>,
    pub operation: ReversalOperation,
    pub status: ReversalStatus,
    pub detail: Option<String>,
    pub prepared_at: String,
    pub updated_at: String,
    pub restorations: Vec<ReversalOutcome>,
}

/// A read-only, canonically bound inventory for restoring a whole session.
/// Pending attempts are ordered newest first so an older control never takes
/// precedence over a later owner. Settled and unsupported receipts remain
/// visible; missing receipts never become authority to reconstruct old state.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReversalBatchInspection {
    pub records: Vec<ReversalRecord>,
    pub pending_attempt_ids: Vec<String>,
    pub unsupported_attempt_ids: Vec<String>,
    pub unrecorded_action_ids: Vec<String>,
}

/// Results from one bounded batch. A failed or incomplete restore stops the
/// batch; remaining attempts retain their original order and durable authority.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReversalBatchResult {
    pub inspection: ReversalBatchInspection,
    pub restorations: Vec<ReversalOutcome>,
    pub remaining_attempt_ids: Vec<String>,
    pub error: Option<String>,
}

/// Bound one explicitly confirmed session-wide restoration. Larger sessions
/// can still be inspected and restored through individual action selections.
pub const MAX_BATCH_RESTORATIONS: usize = 64;

#[cfg(target_os = "linux")]
impl ReversalRecord {
    fn is_restored(&self) -> bool {
        self.restorations
            .iter()
            .any(|outcome| outcome.status == RestorationStatus::Restored)
    }

    fn has_unresolved_control(&self) -> bool {
        !matches!(
            self.status,
            ReversalStatus::Unsupported | ReversalStatus::NotApplied
        ) && !self.is_restored()
    }

    fn check_action(&self, action: &PlanAction) -> Result<(), ActionError> {
        if self.action_id != action.action_id
            || self.action != action.action
            || self.target != action.target
            || self.routing != action.routing
            || self.original_zombie_target != action.original_zombie_target
            || self.memory_cap != action.memory_cap
            || self.cpu_throttle != action.cpu_throttle
            || action.supervisor_restart.is_some()
        {
            return Err(failed(
                "undo receipt does not match the complete planned target/action",
            ));
        }
        if let ReversalOperation::CgroupV2 {
            verify_timeout_ms, ..
        }
        | ReversalOperation::SignalStop {
            verify_timeout_ms, ..
        } = self.operation
        {
            if verify_timeout_ms > action.timeouts.verify_ms {
                return Err(failed(
                    "undo deadline exceeds the saved action's verification budget",
                ));
            }
        }
        Ok(())
    }
}

/// The constructor is read-only. The private directory is created only when an
/// actual supported execution prepares its receipt (or records unsupported v1).
#[derive(Debug)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub struct ReversalJournal {
    directory: PathBuf,
    sessions_root: PathBuf,
    session_id: String,
    plan_sha256: String,
    #[cfg(target_os = "linux")]
    lock: Mutex<()>,
}

impl ReversalJournal {
    pub fn new(
        action_dir: impl Into<PathBuf>,
        session_id: impl Into<String>,
        plan_sha256: impl Into<String>,
        sessions_root: impl Into<PathBuf>,
    ) -> Result<Self, ActionError> {
        let session_id = session_id.into();
        let plan_sha256 = plan_sha256.into();
        let sessions_root = sessions_root.into();
        let action_dir = action_dir.into();
        if session_id.is_empty()
            || session_id.len() > 128
            || !session_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
            || plan_sha256.len() != 64
            || !plan_sha256.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(failed(
                "undo journal requires a session ID and canonical plan SHA-256",
            ));
        }
        if action_dir != sessions_root.join(&session_id).join("action") {
            return Err(failed(
                "undo action directory must belong to its explicit session root and ID",
            ));
        }
        Ok(Self {
            directory: action_dir.join("reversals"),
            sessions_root,
            session_id,
            plan_sha256: plan_sha256.to_ascii_lowercase(),
            #[cfg(target_os = "linux")]
            lock: Mutex::new(()),
        })
    }

    pub fn directory(&self) -> &Path {
        &self.directory
    }

    /// Refuse a repeated control before its execution admission is journaled.
    /// A completed action can still own an undo receipt: retrying it would
    /// overwrite the original state, and a failed retry must not erase its
    /// earlier successful execution. The writer repeats this check immediately
    /// before preparing a new receipt; this read grants no actuation authority.
    #[cfg(target_os = "linux")]
    pub fn check_retry(&self, action: &PlanAction) -> Result<(), ActionError> {
        let records = self.inspect(action)?;
        if records.iter().any(ReversalRecord::has_unresolved_control) {
            return Err(failed(format!(
                "action {} already has an unresolved undo receipt; inspect or undo that attempt before retrying",
                action.action_id
            )));
        }
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    pub fn check_retry(&self, _action: &PlanAction) -> Result<(), ActionError> {
        // These platforms never create the Linux-only durable control receipts.
        Ok(())
    }

    /// Inspect saved facts only. This neither creates files nor promises that a
    /// target is currently eligible for restoration.
    #[cfg(target_os = "linux")]
    pub fn inspect(&self, action: &PlanAction) -> Result<Vec<ReversalRecord>, ActionError> {
        let _lock = self
            .lock
            .lock()
            .map_err(|_| failed("undo journal lock unavailable"))?;
        let Some(directory) = JournalDirectory::open(&self.directory, false)? else {
            return Ok(Vec::new());
        };
        let records = self.read_records(&directory)?;
        let mut selected = Vec::new();
        for record in records {
            if record.action_id == action.action_id {
                record.check_action(action)?;
                selected.push(record);
            }
        }
        Ok(selected)
    }

    #[cfg(not(target_os = "linux"))]
    pub fn inspect(&self, _action: &PlanAction) -> Result<Vec<ReversalRecord>, ActionError> {
        Err(failed("durable undo receipts are supported only on Linux"))
    }

    /// Inspect every receipt once, requiring each to match an action in the
    /// complete saved plan. Callers retain the execution-policy lock throughout
    /// confirmed batch restoration and pass each exact pending attempt to
    /// `restore`, which revalidates its current owner and live state again.
    #[cfg(target_os = "linux")]
    pub fn inspect_plan(
        &self,
        actions: &[PlanAction],
    ) -> Result<ReversalBatchInspection, ActionError> {
        let _lock = self
            .lock
            .lock()
            .map_err(|_| failed("undo journal lock unavailable"))?;
        let records = match JournalDirectory::open(&self.directory, false)? {
            Some(directory) => self.read_records(&directory)?,
            None => Vec::new(),
        };
        inspect_plan_records(actions, records)
    }

    #[cfg(not(target_os = "linux"))]
    pub fn inspect_plan(
        &self,
        _actions: &[PlanAction],
    ) -> Result<ReversalBatchInspection, ActionError> {
        Err(failed("durable undo receipts are supported only on Linux"))
    }

    /// Restore all unresolved supported receipts from a canonically bound plan.
    /// Callers must hold the normal execution-policy lock for the entire call.
    /// Every write still goes through the single-attempt restoration protocol;
    /// a failure stops the batch without pretending earlier writes were rolled back.
    #[cfg(target_os = "linux")]
    pub fn restore_plan(&self, actions: &[PlanAction]) -> Result<ReversalBatchResult, ActionError> {
        self.restore_plan_with(actions, |action, attempt| {
            self.restore(action, Some(attempt))
        })
    }

    #[cfg(target_os = "linux")]
    fn restore_plan_with(
        &self,
        actions: &[PlanAction],
        mut restore: impl FnMut(&PlanAction, &str) -> Result<ReversalOutcome, ActionError>,
    ) -> Result<ReversalBatchResult, ActionError> {
        let inspection = self.inspect_plan(actions)?;
        if inspection.pending_attempt_ids.len() > MAX_BATCH_RESTORATIONS {
            return Err(failed(format!(
                "session has more than {MAX_BATCH_RESTORATIONS} pending restorations; select individual actions"
            )));
        }
        let canonical: std::collections::HashMap<_, _> = actions
            .iter()
            .map(|action| (action.action_id.as_str(), action))
            .collect();
        let pending: std::collections::HashSet<_> = inspection
            .pending_attempt_ids
            .iter()
            .map(String::as_str)
            .collect();
        let mut restorations = Vec::new();
        let mut error = None;
        let mut completed = 0;
        for record in &inspection.records {
            if !pending.contains(record.attempt_id.as_str()) {
                continue;
            }
            // inspect_plan checked every receipt before the first mutation.
            let action = canonical[record.action_id.as_str()];
            match restore(action, &record.attempt_id) {
                Ok(outcome) => {
                    let restored = outcome.status == RestorationStatus::Restored;
                    restorations.push(outcome);
                    if !restored {
                        break;
                    }
                    completed += 1;
                }
                Err(failure) => {
                    error = Some(format!(
                        "restoration of action {} attempt {} is incomplete: {failure}",
                        record.action_id, record.attempt_id
                    ));
                    break;
                }
            }
        }
        let remaining_attempt_ids = inspection.pending_attempt_ids[completed..].to_vec();
        let inspection = match self.inspect_plan(actions) {
            Ok(current) => current,
            Err(failure) => {
                let detail = format!("cannot inspect final undo receipts: {failure}");
                error = Some(match error {
                    Some(previous) => format!("{previous}; {detail}"),
                    None => detail,
                });
                inspection
            }
        };
        Ok(ReversalBatchResult {
            inspection,
            restorations,
            remaining_attempt_ids,
            error,
        })
    }

    #[cfg(not(target_os = "linux"))]
    pub fn restore_plan(
        &self,
        _actions: &[PlanAction],
    ) -> Result<ReversalBatchResult, ActionError> {
        Err(failed("durable undo is supported only on Linux"))
    }

    /// Observe intentional restoration without changing a controller or receipt.
    /// Callers hold the same execution-policy lock as apply and undo. Only the
    /// latest execution receipt can change the expected postcondition; a newer
    /// incomplete attempt or restoration never inherits an older success.
    #[cfg(target_os = "linux")]
    pub fn observe_restoration(
        &self,
        action: &PlanAction,
    ) -> Result<Option<RestorationObservation>, ActionError> {
        match self.observe_history(action, false)? {
            Some(crate::verify::ActionPostcondition::Restored { observation }) => {
                Ok(Some(observation))
            }
            _ => Ok(None),
        }
    }

    /// Verify a still-applied cgroup control against the exact leaf and value
    /// saved by the writer. A completed undo changes the expected state.
    pub fn observe_recorded_postcondition(
        &self,
        action: &PlanAction,
    ) -> Result<Option<crate::verify::ActionPostcondition>, ActionError> {
        #[cfg(target_os = "linux")]
        {
            self.observe_history(action, true)
        }
        #[cfg(not(target_os = "linux"))]
        {
            self.observe_restoration(action).map(|restored| {
                restored
                    .map(|observation| crate::verify::ActionPostcondition::Restored { observation })
            })
        }
    }

    #[cfg(target_os = "linux")]
    fn observe_history(
        &self,
        action: &PlanAction,
        include_applied: bool,
    ) -> Result<Option<crate::verify::ActionPostcondition>, ActionError> {
        use crate::verify::ActionPostcondition;

        if !matches!(
            action.action,
            Action::Freeze
                | Action::Unfreeze
                | Action::Throttle
                | Action::CapMemory
                | Action::Quarantine
                | Action::Renice
                | Action::Pause
        ) {
            return Ok(None);
        }
        let _lock = self
            .lock
            .lock()
            .map_err(|_| failed("undo journal lock unavailable"))?;
        let Some(directory) = JournalDirectory::open(&self.directory, false)? else {
            return Ok(None);
        };
        let records = self.read_records(&directory)?;
        let Some(record) = latest_action_record(&records, action)? else {
            return Ok(None);
        };
        if record.status == ReversalStatus::NotApplied {
            return Ok(include_applied.then(|| ActionPostcondition::NotSatisfied {
                detail: format!(
                    "Receipt {} confirms the action was refused before actuation",
                    record.attempt_id
                ),
            }));
        }
        let Some(restored) = recorded_restoration(record)? else {
            if include_applied {
                if let ReversalOperation::CgroupV2 { scope, applied, .. } = &record.operation {
                    let observed = refuse_newer_control(&records, record)
                        .and_then(|()| observe_recorded_cgroup(record, scope, applied));
                    directory.revalidate()?;
                    let detail = format!(
                        "Receipt {} records {} = {} in {}",
                        record.attempt_id,
                        applied.filename(),
                        applied.contents().trim_end(),
                        scope.cgroup_path,
                    );
                    return Ok(Some(match observed {
                        Ok(true) => ActionPostcondition::Satisfied {
                            detail: format!("{detail}. Verified the recorded setting and scope"),
                        },
                        Ok(false) => ActionPostcondition::NotSatisfied {
                            detail: format!(
                                "{detail}. The live controller differs from that setting"
                            ),
                        },
                        Err(ActionError::IdentityMismatch) => ActionPostcondition::IdentityChanged,
                        Err(error) => ActionPostcondition::Unavailable {
                            reason: format!(
                                "{detail}. Cannot verify the recorded control: {error}"
                            ),
                        },
                    }));
                }
            }
            return Ok(None);
        };
        let observed_at = chrono::Utc::now();
        validate_restoration_times(record, restored, observed_at)?;
        refuse_newer_control(&records, record)?;
        refuse_other_session_owner(
            &self.sessions_root,
            &record.operation,
            Some(&self.session_id),
        )?;
        observe_restored_control(record)?;
        directory.revalidate()?;
        let observed_at = chrono::Utc::now();
        validate_restoration_times(record, restored, observed_at)?;
        let original_value = match &record.operation {
            ReversalOperation::CgroupV2 { before, .. } => before.clone().into(),
            ReversalOperation::Renice { metadata, .. } => RestorationValue::ThreadPriorities {
                threads: metadata.threads.clone(),
            },
            ReversalOperation::SignalStop { was_stopped, .. } => RestorationValue::JobControl {
                stopped: *was_stopped,
            },
            ReversalOperation::Unsupported { .. } => {
                return Err(failed("unsupported recorded restoration"))
            }
        };
        Ok(Some(ActionPostcondition::Restored {
            observation: RestorationObservation {
                attempt_id: record.attempt_id.clone(),
                restore_id: restored.restore_id.clone(),
                action_id: record.action_id.clone(),
                original_value,
                recorded_restored_at: restored.timestamp.clone(),
                observed_at: observed_at.to_rfc3339(),
            },
        }))
    }

    #[cfg(not(target_os = "linux"))]
    pub fn observe_restoration(
        &self,
        _action: &PlanAction,
    ) -> Result<Option<RestorationObservation>, ActionError> {
        Err(failed("restoration observation is supported only on Linux"))
    }

    /// Restore one saved attempt. The caller must hold the normal action and
    /// execution-policy locks. A selected attempt's live refusal is persisted
    /// and returned as `Ok(Failed)`; callers must inspect the outcome status.
    #[cfg(target_os = "linux")]
    pub fn restore(
        &self,
        action: &PlanAction,
        attempt_id: Option<&str>,
    ) -> Result<ReversalOutcome, ActionError> {
        self.restore_before(action, attempt_id, None)
    }

    #[cfg(target_os = "linux")]
    fn restore_before(
        &self,
        action: &PlanAction,
        attempt_id: Option<&str>,
        recovery: Option<(&FreezeRecoveryClock, Instant)>,
    ) -> Result<ReversalOutcome, ActionError> {
        self.restore_before_with(action, attempt_id, recovery, restore_live_before)
    }

    #[cfg(target_os = "linux")]
    fn restore_before_with(
        &self,
        action: &PlanAction,
        attempt_id: Option<&str>,
        recovery: Option<(&FreezeRecoveryClock, Instant)>,
        restore_effect: impl FnOnce(&ReversalRecord, Option<Instant>) -> Result<bool, ActionError>,
    ) -> Result<ReversalOutcome, ActionError> {
        let deadline = recovery.map(|(_, deadline)| deadline);
        check_recovery_deadline(deadline)?;
        let _lock = self
            .lock
            .lock()
            .map_err(|_| failed("undo journal lock unavailable"))?;
        let directory = JournalDirectory::open(&self.directory, false)?
            .ok_or_else(|| failed("no durable undo receipt exists for this action"))?;
        let records = read_stored_records_with(
            &directory,
            &self.session_id,
            Some(&self.plan_sha256),
            || check_recovery_deadline(deadline),
        )?;
        let mut record = select_receipt(&records, action, attempt_id)?.clone();
        if let Some((clock, _)) = recovery {
            if !freeze_lease_due(&record, clock)? {
                return Err(failed(
                    "receipt has no due, unresolved automatic recovery lease",
                ));
            }
            let lease = record.freeze_lease.as_ref().expect("due lease");
            if lease.approved_action_sha256 != action_digest(action)? {
                return Err(failed(
                    "automatic recovery action differs from its approved snapshot",
                ));
            }
        }
        if record.status == ReversalStatus::NotApplied {
            return Err(failed(
                "this action was aborted before any control attempt; its receipt cannot authorize undo",
            ));
        }
        if matches!(record.operation, ReversalOperation::Unsupported { .. }) {
            return Err(failed(
                "this execution has no supported durable undo operation",
            ));
        }
        if record.restorations.len() >= MAX_RESTORATIONS {
            return Err(failed(
                "undo attempt limit reached; existing receipts are retained",
            ));
        }
        let mut outcome = ReversalOutcome {
            attempt_id: record.attempt_id.clone(),
            restore_id: uuid::Uuid::new_v4().to_string(),
            action_id: record.action_id.clone(),
            status: RestorationStatus::Prepared,
            changed: None,
            detail: None,
            timestamp: now(),
        };
        record.restorations.push(outcome.clone());
        if let Some((clock, _)) = recovery {
            let lease = record.freeze_lease.as_mut().expect("due lease");
            lease.recovery_attempts += 1;
            lease.last_recovery_boottime_ms = Some(clock.boottime_ms);
        }
        record.updated_at = now();
        check_recovery_deadline(deadline)?;
        self.write_record(&directory, &record, false)?;

        let restored = refuse_newer_control(&records, &record)
            .and_then(|()| {
                refuse_other_session_owner_before(
                    &self.sessions_root,
                    &record.operation,
                    Some(&self.session_id),
                    deadline,
                )
            })
            .and_then(|()| restore_effect(&record, deadline));
        match restored {
            Ok(changed) => {
                outcome.status = RestorationStatus::Restored;
                outcome.changed = Some(changed);
            }
            Err(error) => {
                outcome.status = RestorationStatus::Failed;
                outcome.detail = Some(error.to_string());
            }
        }
        outcome.timestamp = now();
        *record
            .restorations
            .last_mut()
            .expect("inserted restoration") = outcome.clone();
        record.updated_at = now();
        self.write_record(&directory, &record, false)
            .map_err(|error| {
                failed(format!(
                    "{error}; undo may have changed the target; retained receipt {}",
                    record.attempt_id
                ))
            })?;
        Ok(outcome)
    }

    #[cfg(not(target_os = "linux"))]
    pub fn restore(
        &self,
        _action: &PlanAction,
        _attempt_id: Option<&str>,
    ) -> Result<ReversalOutcome, ActionError> {
        Err(failed("durable undo is supported only on Linux"))
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn prepare(
        self: &Arc<Self>,
        action: &PlanAction,
        cgroup_path: &str,
        handle: &File,
        before: ReversalValue,
        applied: ReversalValue,
        verify_timeout_ms: u64,
    ) -> Result<PreparedReversal, ActionError> {
        let scope = ReversalScope::capture(cgroup_path, handle)?;
        validate_target(&action.target, &scope.boot_id)?;
        let freeze_lease = if owns_automatic_cgroup_recovery(action.action, &before, &applied) {
            let clock = FreezeRecoveryClock::read()?;
            if clock.boot_id != scope.boot_id {
                return Err(failed("boot changed before preparing the recovery lease"));
            }
            Some(clock.lease(action, &self.plan_sha256)?)
        } else {
            None
        };
        let operation = ReversalOperation::CgroupV2 {
            scope,
            before,
            applied,
            verify_timeout_ms: verify_timeout_ms.min(MAX_RESTORE_VERIFY_MS),
        };
        let record =
            self.insert_with_lease(action, operation, ReversalStatus::Prepared, freeze_lease)?;
        Ok(PreparedReversal {
            journal: Arc::clone(self),
            attempt_id: record.attempt_id,
        })
    }

    /// Grant finite recovery only to an explicitly admitted automatic CPU
    /// restriction. The normal `prepare` path keeps manual throttle semantics.
    #[cfg(target_os = "linux")]
    pub(crate) fn prepare_automatic_throttle(
        self: &Arc<Self>,
        action: &PlanAction,
        admission: &super::cgroup_throttle::CpuThrottleAdmission,
        handle: &File,
    ) -> Result<PreparedReversal, ActionError> {
        admission.validate_action(action)?;
        let scope = ReversalScope::capture(&admission.scope.cgroup_path, handle)?;
        if scope != admission.scope {
            return Err(failed(
                "CPU cgroup identity changed before preparing automatic recovery",
            ));
        }
        validate_target(&action.target, &scope.boot_id)?;
        if handle
            .metadata()
            .map_err(|error| failed(error.to_string()))?
            .uid()
            != action.target.uid
        {
            return Err(failed(
                "automatic CPU recovery requires the delegated target-owned cgroup",
            ));
        }
        let clock = FreezeRecoveryClock::read()?;
        if clock.boot_id != scope.boot_id {
            return Err(failed(
                "boot changed before preparing the CPU recovery lease",
            ));
        }
        let lease = clock.lease(action, &self.plan_sha256)?;
        let operation = ReversalOperation::CgroupV2 {
            scope,
            before: ReversalValue::CpuMax {
                quota_us: admission.before_quota_us,
                period_us: admission.before_period_us,
            },
            applied: ReversalValue::CpuMax {
                quota_us: admission.applied_quota_us,
                period_us: admission.applied_period_us,
            },
            verify_timeout_ms: 0,
        };
        let record =
            self.insert_with_lease(action, operation, ReversalStatus::Prepared, Some(lease))?;
        Ok(PreparedReversal {
            journal: Arc::clone(self),
            attempt_id: record.attempt_id,
        })
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn prepare_renice(
        self: &Arc<Self>,
        action: &PlanAction,
        metadata: ReniceReversalMetadata,
    ) -> Result<PreparedReversal, ActionError> {
        ensure_renice_target(&action.target)?;
        let namespace = fs::metadata("/proc/self/ns/pid")
            .map_err(|error| failed(format!("cannot bind renice PID namespace: {error}")))?;
        let record = self.insert(
            action,
            ReversalOperation::Renice {
                metadata,
                pid_namespace_device: namespace.dev(),
                pid_namespace_inode: namespace.ino(),
            },
            ReversalStatus::Prepared,
        )?;
        Ok(PreparedReversal {
            journal: Arc::clone(self),
            attempt_id: record.attempt_id,
        })
    }

    /// Persist the original single-process job-control state before SIGSTOP.
    /// The caller must still pin and revalidate the target immediately before
    /// delivering the signal. A tracing stop is never a restorable pause.
    #[cfg(target_os = "linux")]
    pub(crate) fn prepare_signal_stop(
        self: &Arc<Self>,
        action: &PlanAction,
        was_stopped: bool,
    ) -> Result<PreparedReversal, ActionError> {
        self.ensure_signal_stop_unowned(&action.target)?;
        let operation = signal_stop_operation(
            &action.target,
            was_stopped,
            action.timeouts.verify_ms.min(MAX_RESTORE_VERIFY_MS),
        )?;
        let freeze_lease = if was_stopped {
            None
        } else {
            let clock = FreezeRecoveryClock::read()?;
            validate_target(&action.target, &clock.boot_id)?;
            Some(clock.lease(action, &self.plan_sha256)?)
        };
        if job_control_stopped(super::signal::signal_state(&action.target)?)? != was_stopped {
            return Err(failed(
                "job-control state changed before pause receipt preparation",
            ));
        }
        let record =
            self.insert_with_lease(action, operation, ReversalStatus::Prepared, freeze_lease)?;
        Ok(PreparedReversal {
            journal: Arc::clone(self),
            attempt_id: record.attempt_id,
        })
    }

    /// Explicit Resume must not release a stop with unresolved durable recovery.
    /// `agent undo` is the operation that restores and releases that ownership.
    #[cfg(target_os = "linux")]
    pub(crate) fn ensure_signal_stop_unowned(
        &self,
        target: &ProcessIdentity,
    ) -> Result<(), ActionError> {
        refuse_other_session_owner(
            &self.sessions_root,
            &signal_stop_operation(target, false, 0)?,
            None,
        )
    }

    /// V1 actuation keeps its existing behavior but must never appear undoable.
    #[cfg(target_os = "linux")]
    pub(crate) fn record_unsupported(
        &self,
        action: &PlanAction,
        reason: &str,
    ) -> Result<(), ActionError> {
        self.insert(
            action,
            ReversalOperation::Unsupported {
                reason: reason.to_string(),
            },
            ReversalStatus::Unsupported,
        )?;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn insert(
        &self,
        action: &PlanAction,
        operation: ReversalOperation,
        status: ReversalStatus,
    ) -> Result<ReversalRecord, ActionError> {
        self.insert_with_lease(action, operation, status, None)
    }

    #[cfg(target_os = "linux")]
    fn insert_with_lease(
        &self,
        action: &PlanAction,
        operation: ReversalOperation,
        status: ReversalStatus,
        freeze_lease: Option<FreezeLease>,
    ) -> Result<ReversalRecord, ActionError> {
        if action.supervisor_restart.is_some() || action.routing == ActionRouting::Supervisor {
            return Err(failed("undo cannot record a supervisor-routed operation"));
        }
        let _lock = self
            .lock
            .lock()
            .map_err(|_| failed("undo journal lock unavailable"))?;
        let directory = JournalDirectory::open(&self.directory, true)?
            .ok_or_else(|| failed("cannot create private undo directory"))?;
        let records = self.read_records(&directory)?;
        if records
            .iter()
            .any(|record| record.action_id == action.action_id && record.has_unresolved_control())
        {
            return Err(failed(format!(
                "action {} already has an unresolved undo receipt; inspect or undo that attempt before retrying",
                action.action_id
            )));
        }
        if records.len() >= MAX_RECEIPTS {
            return Err(failed("undo receipt limit reached"));
        }
        let sequence = records
            .last()
            .map_or(Some(1), |record| record.sequence.checked_add(1))
            .ok_or_else(|| failed("undo receipt sequence exhausted"))?;
        let timestamp = now();
        let record = ReversalRecord {
            version: JOURNAL_VERSION,
            attempt_id: uuid::Uuid::new_v4().to_string(),
            sequence,
            session_id: self.session_id.clone(),
            plan_sha256: self.plan_sha256.clone(),
            action_id: action.action_id.clone(),
            action: action.action,
            target: action.target.clone(),
            routing: action.routing.clone(),
            original_zombie_target: action.original_zombie_target.clone(),
            memory_cap: action.memory_cap.clone(),
            cpu_throttle: action.cpu_throttle.clone(),
            freeze_lease,
            operation,
            status,
            detail: None,
            prepared_at: timestamp.clone(),
            updated_at: timestamp,
            restorations: Vec::new(),
        };
        validate_record(&record)?;
        refuse_other_session_owner(
            &self.sessions_root,
            &record.operation,
            Some(&self.session_id),
        )?;
        self.write_record(&directory, &record, true)?;
        Ok(record)
    }

    #[cfg(target_os = "linux")]
    fn read_records(
        &self,
        directory: &JournalDirectory,
    ) -> Result<Vec<ReversalRecord>, ActionError> {
        read_stored_records(directory, &self.session_id, Some(&self.plan_sha256))
    }

    #[cfg(target_os = "linux")]
    fn write_record(
        &self,
        directory: &JournalDirectory,
        record: &ReversalRecord,
        create: bool,
    ) -> Result<(), ActionError> {
        validate_record(record)?;
        let mut bytes = serde_json::to_vec(record)
            .map_err(|error| failed(format!("cannot encode undo receipt: {error}")))?;
        bytes.push(b'\n');
        if bytes.len() as u64 > MAX_RECEIPT_BYTES {
            return Err(failed("undo receipt exceeds the bounded record size"));
        }
        let destination = format!("{}.json", record.attempt_id);
        let temporary = (!create).then(|| format!("{}.tmp", uuid::Uuid::new_v4()));
        write_receipt_bytes(directory, &destination, temporary.as_deref(), &bytes)
    }
}

/// Restore due, owned freezes, pauses, memory caps and admitted automatic CPU caps
/// using their approved action and exact recorded controller transition.
///
/// The caller must hold the same execution-policy lock as apply/undo for this
/// entire call and must not invoke it from dry-run, shadow, or read-only paths.
/// A missing current plan does not remove the recovery obligation; the private
/// receipt retains the approved action and its original plan digest. Ordinary
/// undo continues to require the current canonical plan's exact digest.
/// Signal pauses allow only one automatic restoration attempt: an interrupted
/// SIGCONT cannot establish ownership of a later stop. Explicit undo remains
/// available for review after any failed or interrupted restoration.
///
/// Work stops at bounded session, receipt, restoration, and wall-time budgets.
/// One pass inspects at most 64 sessions and 4096 discovery receipts, and starts
/// at most 16 restorations within a two-second work window. The complete session
/// root also has the existing 4096-entry ownership ceiling: exceeding it is an
/// explicit error, not permission to ignore older controller owners.
/// The wall budget prevents further reads/writes and bounds transition polling;
/// already-issued filesystem operations and durable outcome synchronization can
/// finish after it. Pass `next_session` to the next daemon tick for fair progress.
#[cfg(target_os = "linux")]
pub fn recover_expired_freezes(
    sessions_root: &Path,
    after_session: Option<&str>,
) -> Result<FreezeRecoveryReport, ActionError> {
    if fs::symlink_metadata(sessions_root)
        .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
    {
        return Ok(FreezeRecoveryReport::default());
    }
    let clock = FreezeRecoveryClock::read()?;
    recover_expired_freezes_with(
        sessions_root,
        after_session,
        &clock,
        &FreezeRecoveryLimits::default(),
        |journal, action, attempt_id, clock, deadline| {
            journal.restore_before(action, Some(attempt_id), Some((clock, deadline)))
        },
    )
}

#[cfg(not(target_os = "linux"))]
pub fn recover_expired_freezes(
    _sessions_root: &Path,
    _after_session: Option<&str>,
) -> Result<FreezeRecoveryReport, ActionError> {
    Err(failed(
        "automatic control recovery is supported only on Linux",
    ))
}

/// Restore one forward-only page of due controls for an explicitly confirmed
/// command. Unlike the daemon's circular scheduler, following next_session
/// eventually reaches the end. The caller must hold the execution-policy lock
/// and must not use this entry point in dry-run, shadow or inspection modes.
#[cfg(target_os = "linux")]
pub fn recover_expired_controls_page(
    sessions_root: &Path,
    after_session: Option<&str>,
) -> Result<FreezeRecoveryReport, ActionError> {
    if fs::symlink_metadata(sessions_root)
        .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
    {
        return Ok(FreezeRecoveryReport::default());
    }
    let clock = FreezeRecoveryClock::read()?;
    let mut restore = |journal: &ReversalJournal,
                       action: &PlanAction,
                       attempt_id: &str,
                       clock: &FreezeRecoveryClock,
                       deadline: Instant| {
        journal.restore_before(action, Some(attempt_id), Some((clock, deadline)))
    };
    scan_recovery_leases_with(
        sessions_root,
        after_session,
        &clock,
        &FreezeRecoveryLimits::default(),
        false,
        Some(&mut restore),
        None,
    )
}

#[cfg(not(target_os = "linux"))]
pub fn recover_expired_controls_page(
    _sessions_root: &Path,
    _after_session: Option<&str>,
) -> Result<FreezeRecoveryReport, ActionError> {
    Err(failed(
        "automatic control recovery is supported only on Linux",
    ))
}

/// Inspect retained leases without changing process controls or receipt bytes.
/// Legacy receipts without a lease are counted by the scan, but never acquire
/// automatic recovery authority. Invalid journals remain explicit scan errors.
#[cfg(target_os = "linux")]
pub fn inspect_recovery_leases(
    sessions_root: &Path,
    after_session: Option<&str>,
) -> Result<RecoveryInspectionReport, ActionError> {
    if fs::symlink_metadata(sessions_root)
        .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
    {
        return Ok(RecoveryInspectionReport::default());
    }
    inspect_recovery_leases_with(
        sessions_root,
        after_session,
        &FreezeRecoveryClock::read()?,
        &FreezeRecoveryLimits::default(),
    )
}

#[cfg(not(target_os = "linux"))]
pub fn inspect_recovery_leases(
    _sessions_root: &Path,
    _after_session: Option<&str>,
) -> Result<RecoveryInspectionReport, ActionError> {
    Err(failed(
        "automatic control recovery is supported only on Linux",
    ))
}

#[cfg(target_os = "linux")]
fn inspect_recovery_leases_with(
    sessions_root: &Path,
    after_session: Option<&str>,
    clock: &FreezeRecoveryClock,
    limits: &FreezeRecoveryLimits,
) -> Result<RecoveryInspectionReport, ActionError> {
    let mut report = RecoveryInspectionReport {
        observed_boot_id: Some(clock.boot_id.clone()),
        observed_boottime_ms: Some(clock.boottime_ms),
        ..RecoveryInspectionReport::default()
    };
    report.scan = scan_recovery_leases_with(
        sessions_root,
        after_session,
        clock,
        limits,
        false,
        None,
        Some(&mut report.leases),
    )?;
    Ok(report)
}

#[cfg(target_os = "linux")]
fn inspect_lease(
    record: &ReversalRecord,
    clock: &FreezeRecoveryClock,
    due: &Result<bool, ActionError>,
) -> Option<RecoveryLeaseInspection> {
    let lease = record.freeze_lease.as_ref()?;
    let state = if !record.has_unresolved_control() {
        RecoveryLeaseState::Restored
    } else if record.target.start_id.0.split(':').next() != Some(clock.boot_id.as_str()) {
        RecoveryLeaseState::PreviousBoot
    } else {
        match due {
            Ok(true) => RecoveryLeaseState::Due,
            Ok(false) if clock.boottime_ms < lease.expires_boottime_ms => {
                RecoveryLeaseState::Waiting
            }
            Ok(false) => RecoveryLeaseState::RetryBackoff,
            Err(_) => RecoveryLeaseState::Blocked,
        }
    };
    Some(RecoveryLeaseInspection {
        session_id: record.session_id.clone(),
        action_id: record.action_id.clone(),
        attempt_id: record.attempt_id.clone(),
        action: record.action,
        target: record.target.clone(),
        execution_status: record.status,
        state,
        created_boottime_ms: lease.created_boottime_ms,
        expires_boottime_ms: lease.expires_boottime_ms,
        recovery_attempts: lease.recovery_attempts,
        last_recovery_boottime_ms: lease.last_recovery_boottime_ms,
        reason: due.as_ref().err().map(ToString::to_string),
    })
}

#[cfg(target_os = "linux")]
struct FreezeRecoveryLimits {
    session_entries: usize,
    sessions: usize,
    receipts: usize,
    actions: usize,
    wall: Duration,
}

#[cfg(target_os = "linux")]
impl Default for FreezeRecoveryLimits {
    fn default() -> Self {
        Self {
            session_entries: MAX_RECEIPTS,
            sessions: MAX_RECOVERY_SESSIONS,
            receipts: MAX_RECOVERY_RECEIPTS,
            actions: MAX_RECOVERY_ACTIONS,
            wall: RECOVERY_WALL_BUDGET,
        }
    }
}

#[cfg(target_os = "linux")]
fn check_recovery_directory(path: &Path, pinned: &File) -> Result<(), ActionError> {
    let original = pinned
        .metadata()
        .map_err(|error| failed(error.to_string()))?;
    let current = fs::symlink_metadata(path)
        .map_err(|error| failed(format!("freeze recovery directory changed: {error}")))?;
    check_owned_directory(&original, false)?;
    check_owned_directory(&current, false)?;
    if original.dev() != current.dev() || original.ino() != current.ino() {
        return Err(failed("freeze recovery directory identity changed"));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn recover_expired_freezes_with(
    sessions_root: &Path,
    after_session: Option<&str>,
    clock: &FreezeRecoveryClock,
    limits: &FreezeRecoveryLimits,
    mut restore: impl FnMut(
        &ReversalJournal,
        &PlanAction,
        &str,
        &FreezeRecoveryClock,
        Instant,
    ) -> Result<ReversalOutcome, ActionError>,
) -> Result<FreezeRecoveryReport, ActionError> {
    scan_recovery_leases_with(
        sessions_root,
        after_session,
        clock,
        limits,
        true,
        Some(&mut restore),
        None,
    )
}

#[cfg(target_os = "linux")]
type RecoveryEffect<'a> = dyn FnMut(
        &ReversalJournal,
        &PlanAction,
        &str,
        &FreezeRecoveryClock,
        Instant,
    ) -> Result<ReversalOutcome, ActionError>
    + 'a;

/// The inventory and recovery modes share directory pinning, complete receipt
/// validation and all discovery budgets. Only the explicit effect callback can
/// reach a writer; inspection never constructs a mutating journal.
#[cfg(target_os = "linux")]
fn scan_recovery_leases_with(
    sessions_root: &Path,
    after_session: Option<&str>,
    clock: &FreezeRecoveryClock,
    limits: &FreezeRecoveryLimits,
    wrap_sessions: bool,
    mut restore: Option<&mut RecoveryEffect<'_>>,
    mut inspection: Option<&mut Vec<RecoveryLeaseInspection>>,
) -> Result<FreezeRecoveryReport, ActionError> {
    let deadline = Instant::now()
        .checked_add(limits.wall)
        .ok_or_else(|| failed("freeze recovery deadline overflow"))?;
    let mut report = FreezeRecoveryReport {
        next_session: after_session.map(str::to_string),
        ..FreezeRecoveryReport::default()
    };
    let root = open_directory(sessions_root)?;
    check_recovery_directory(sessions_root, &root)?;
    let mut names = Vec::new();
    for (index, entry) in fs::read_dir(pinned_directory(&root))
        .map_err(|error| {
            failed(format!(
                "cannot enumerate freeze recovery sessions: {error}"
            ))
        })?
        .enumerate()
    {
        if check_recovery_deadline(Some(deadline)).is_err() {
            report.budget_exhausted = true;
            return Ok(report);
        }
        if index >= limits.session_entries {
            return Err(failed(format!(
                "session-entry ceiling ({}) prevents a complete freeze recovery ownership scan; existing leases are retained",
                limits.session_entries
            )));
        }
        let entry =
            entry.map_err(|error| failed(format!("cannot read recovery session: {error}")))?;
        let kind = entry
            .file_type()
            .map_err(|error| failed(error.to_string()))?;
        if !kind.is_dir() && !kind.is_symlink() {
            continue;
        }
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| failed("invalid freeze recovery session name"))?;
        if name.is_empty()
            || name.len() > 128
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return Err(failed("invalid freeze recovery session name"));
        }
        names.push(name);
    }
    names.sort();
    let start = after_session
        .map(|cursor| names.partition_point(|name| name.as_str() <= cursor))
        .unwrap_or(0);
    let wrap_to = if wrap_sessions { start } else { 0 };
    for name in names.iter().skip(start).chain(names.iter().take(wrap_to)) {
        if report.sessions_inspected >= limits.sessions
            || report.receipts_inspected >= limits.receipts
            || (restore.is_some() && report.outcomes.len() >= limits.actions)
            || check_recovery_deadline(Some(deadline)).is_err()
        {
            report.budget_exhausted = true;
            return Ok(report);
        }
        report.sessions_inspected += 1;
        // The background scheduler rotates even after a partial session. An
        // explicit forward page must retry that session until it completes.
        if wrap_sessions {
            report.next_session = Some(name.clone());
        }
        let session_path = pinned_directory(&root).join(name);
        let opened: Result<_, ActionError> = (|| {
            check_recovery_directory(sessions_root, &root)?;
            let session = open_directory(&session_path)?;
            check_recovery_directory(&session_path, &session)?;
            let action_path = pinned_directory(&session).join("action");
            if fs::symlink_metadata(&action_path)
                .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
            {
                return Ok(None);
            }
            let action = open_directory(&action_path)?;
            check_recovery_directory(&action_path, &action)?;
            let Some(directory) =
                JournalDirectory::open(&pinned_directory(&action).join("reversals"), false)?
            else {
                return Ok(None);
            };
            Ok(Some((session, action, directory)))
        })();
        let (session, action_directory, directory) = match opened {
            Ok(Some(opened)) => opened,
            Ok(None) => {
                report.next_session = Some(name.clone());
                continue;
            }
            Err(error) => {
                report.errors.push(format!("{name}: {error}"));
                report.next_session = Some(name.clone());
                continue;
            }
        };
        let records = match read_stored_records_with(&directory, name, None, || {
            check_recovery_deadline(Some(deadline))?;
            if report.receipts_inspected >= limits.receipts {
                return Err(ActionError::Timeout);
            }
            report.receipts_inspected += 1;
            Ok(())
        }) {
            Ok(records) => records,
            Err(ActionError::Timeout) => {
                report.budget_exhausted = true;
                return Ok(report);
            }
            Err(error) => {
                report.errors.push(format!("{name}: {error}"));
                report.next_session = Some(name.clone());
                continue;
            }
        };
        if records.first().is_some_and(|first| {
            records
                .iter()
                .any(|record| record.plan_sha256 != first.plan_sha256)
        }) {
            report.errors.push(format!(
                "{name}: mixed canonical-plan hashes in one undo journal; automatic thaw refused"
            ));
            report.next_session = Some(name.clone());
            continue;
        }
        let mut due = Vec::new();
        for record in &records {
            let eligibility = freeze_lease_due(record, clock);
            if let Some(inspection) = inspection.as_deref_mut() {
                if let Some(lease) = inspect_lease(record, clock, &eligibility) {
                    inspection.push(lease);
                }
            }
            match eligibility {
                Ok(true) => due.push(record),
                Ok(false) => {}
                Err(error) => report
                    .errors
                    .push(format!("{name}/{}: {error}", record.attempt_id)),
            }
        }
        // A repeatedly refused receipt cannot monopolize the action budget.
        due.sort_by_key(|record| (record.restorations.len(), record.sequence));
        for record in due {
            let lease = record.freeze_lease.as_ref().expect("due lease");
            report.candidates.push(FreezeRecoveryCandidate {
                session_id: name.clone(),
                action_id: record.action_id.clone(),
                attempt_id: record.attempt_id.clone(),
                target: record.target.clone(),
                expires_boottime_ms: lease.expires_boottime_ms,
            });
            if (restore.is_some() && report.outcomes.len() >= limits.actions)
                || check_recovery_deadline(Some(deadline)).is_err()
            {
                report.budget_exhausted = true;
                return Ok(report);
            }
            let Some(restore_control) = restore.as_deref_mut() else {
                continue;
            };
            let result = (|| {
                check_recovery_directory(sessions_root, &root)?;
                check_recovery_directory(&session_path, &session)?;
                check_recovery_directory(
                    &pinned_directory(&session).join("action"),
                    &action_directory,
                )?;
                directory.revalidate()?;
                let mut journal = ReversalJournal::new(
                    sessions_root.join(name).join("action"),
                    name,
                    &record.plan_sha256,
                    sessions_root,
                )?;
                // Retain the opened action directory through restoration; a
                // replaced pathname cannot redirect either receipt write.
                journal.directory = directory.path.clone();
                // The trailing component lets O_NOFOLLOW open the pinned root
                // itself. Ownership checks must inspect this same physical
                // session collection even if its pathname is replaced.
                journal.sessions_root = pinned_directory(&root).join(".");
                restore_control(
                    &journal,
                    &lease.approved_action,
                    &record.attempt_id,
                    clock,
                    deadline,
                )
            })();
            let (outcome, error) = match result {
                Ok(outcome) => (Some(outcome), None),
                Err(error) => (None, Some(error.to_string())),
            };
            report.outcomes.push(FreezeRecoveryResult {
                session_id: name.clone(),
                action_id: record.action_id.clone(),
                attempt_id: record.attempt_id.clone(),
                outcome,
                error,
            });
        }
        report.next_session = Some(name.clone());
    }
    report.next_session = None;
    Ok(report)
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone)]
pub(crate) struct PreparedReversal {
    journal: Arc<ReversalJournal>,
    attempt_id: String,
}

/// The writer can relinquish a prepared receipt only for its own operation
/// and only before attempting the first syscall that could change the target.
#[cfg(target_os = "linux")]
#[derive(Clone, Copy)]
enum UnattemptedControl {
    SignalStop,
    CgroupWrite,
    Renice,
}

#[cfg(target_os = "linux")]
impl PreparedReversal {
    /// Any failure after preparation names the retained receipt. Persistence
    /// failures never erase the original write-before-act record.
    pub(crate) fn finish<T>(
        &self,
        result: Result<T, ActionError>,
        success: ReversalStatus,
    ) -> Result<T, ActionError> {
        if success == ReversalStatus::NotApplied {
            return Err(failed(
                "a known-unapplied receipt requires an explicit pre-actuation refusal",
            ));
        }
        self.finish_with_failure_status(result, success, None)
    }

    /// Once a write has been attempted, even a failing syscall or readback
    /// can leave a changed controller. Only a pre-write refusal releases it.
    pub(crate) fn finish_cgroup_execution<T>(
        &self,
        result: Result<T, ActionError>,
        write_attempted: bool,
    ) -> Result<T, ActionError> {
        let unattempted =
            (!write_attempted && result.is_err()).then_some(UnattemptedControl::CgroupWrite);
        self.finish_with_failure_status(result, ReversalStatus::Applied, unattempted)
    }

    /// Each thread has its own priority. Only a failure before every
    /// setpriority attempt can release the complete recorded thread set.
    pub(crate) fn finish_renice_execution(
        &self,
        result: Result<(), ActionError>,
        write_attempted: bool,
    ) -> Result<(), ActionError> {
        let unattempted =
            (!write_attempted && result.is_err()).then_some(UnattemptedControl::Renice);
        self.finish_with_failure_status(result, ReversalStatus::Applied, unattempted)
    }

    /// Record a failure known to precede every SIGSTOP delivery attempt. Never
    /// use this for a failed syscall or after a crash: those remain uncertain.
    /// The error is returned after persisting a terminal, non-owning receipt.
    pub(crate) fn abort_signal_stop(&self, error: ActionError) -> Result<(), ActionError> {
        self.finish_with_failure_status(
            Err(error),
            ReversalStatus::Applied,
            Some(UnattemptedControl::SignalStop),
        )
    }

    fn finish_with_failure_status<T>(
        &self,
        result: Result<T, ActionError>,
        success: ReversalStatus,
        unattempted: Option<UnattemptedControl>,
    ) -> Result<T, ActionError> {
        let update = || -> Result<(), ActionError> {
            let _lock = self
                .journal
                .lock
                .lock()
                .map_err(|_| failed("undo journal lock unavailable"))?;
            let directory = JournalDirectory::open(&self.journal.directory, false)?
                .ok_or_else(|| failed("prepared undo directory disappeared"))?;
            let mut record = self
                .journal
                .read_records(&directory)?
                .into_iter()
                .find(|record| record.attempt_id == self.attempt_id)
                .ok_or_else(|| failed("prepared undo receipt disappeared"))?;
            if record.is_restored() {
                return Err(failed("cannot update an already restored execution"));
            }
            if record.status == ReversalStatus::NotApplied {
                return Err(failed("cannot reactivate a known-unapplied receipt"));
            }
            if let Some(control) = unattempted {
                if record.status != ReversalStatus::Prepared
                    || !record.restorations.is_empty()
                    || !matches!(
                        (control, &record.operation),
                        (
                            UnattemptedControl::SignalStop,
                            ReversalOperation::SignalStop { .. }
                        ) | (
                            UnattemptedControl::CgroupWrite,
                            ReversalOperation::CgroupV2 { .. }
                        ) | (UnattemptedControl::Renice, ReversalOperation::Renice { .. })
                    )
                {
                    return Err(failed(
                        "only the matching untouched prepared operation can be marked unattempted",
                    ));
                }
                // An independent writer can later set exactly the requested
                // value. That value must never give this attempt undo authority.
                record.freeze_lease = None;
                record.status = ReversalStatus::NotApplied;
            } else {
                record.status = if result.is_ok() {
                    success
                } else {
                    ReversalStatus::Failed
                };
            }
            record.detail = result.as_ref().err().map(ToString::to_string);
            record.updated_at = now();
            self.journal.write_record(&directory, &record, false)
        };
        if let Err(error) = update() {
            return Err(failed(format!(
                "{error}; execution may have changed the target; retained undo receipt {}",
                self.attempt_id
            )));
        }
        result.map_err(|error| {
            failed(format!(
                "{error}; retained undo receipt {}",
                self.attempt_id
            ))
        })
    }
}

fn failed(message: impl Into<String>) -> ActionError {
    ActionError::Failed(message.into())
}

#[cfg(target_os = "linux")]
fn now() -> String {
    chrono::Utc::now().to_rfc3339()
}

#[cfg(target_os = "linux")]
fn canonical_uuid(value: &str) -> bool {
    uuid::Uuid::parse_str(value).is_ok_and(|id| id.to_string() == value)
}

#[cfg(target_os = "linux")]
fn validate_cgroup_path(path: &str) -> Result<(), ActionError> {
    if !path.starts_with('/')
        || path == "/"
        || path.len() > 4096
        || path.chars().any(char::is_control)
        || path[1..]
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == "..")
    {
        return Err(failed("undo requires an unambiguous non-root cgroup path"));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn validate_target(target: &ProcessIdentity, boot_id: &str) -> Result<(), ActionError> {
    let mut parts = target.start_id.0.split(':');
    if target.quality != pt_common::IdentityQuality::Full
        || target.pid.0 <= 1
        || !canonical_uuid(boot_id)
        || parts.next() != Some(boot_id)
        || !parts
            .next()
            .is_some_and(|value| value.parse::<u64>().is_ok_and(|ticks| ticks > 0))
        || !parts
            .next()
            .is_some_and(|value| value.parse::<u32>() == Ok(target.pid.0))
        || parts.next().is_some()
    {
        return Err(failed(
            "undo requires the original full Linux process identity and boot",
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn validate_record(record: &ReversalRecord) -> Result<(), ActionError> {
    if record.version != JOURNAL_VERSION
        || !canonical_uuid(&record.attempt_id)
        || record.sequence == 0
        || record.action_id.is_empty()
        || record.action_id.len() > 256
        || record.plan_sha256.len() != 64
        || !record
            .plan_sha256
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        || record.restorations.len() > MAX_RESTORATIONS
        || record.routing == ActionRouting::Supervisor
        || (record.action != Action::CapMemory && record.memory_cap.is_some())
    {
        return Err(failed("invalid or unsupported undo receipt"));
    }
    if let Some(plan) = &record.cpu_throttle {
        plan.validate(&record.target)?;
        match &record.operation {
            ReversalOperation::CgroupV2 {
                scope,
                before:
                    ReversalValue::CpuMax {
                        quota_us: before_quota,
                        period_us: before_period,
                    },
                applied:
                    ReversalValue::CpuMax {
                        quota_us: applied_quota,
                        period_us: applied_period,
                    },
                ..
            } if record.action == Action::Throttle
                && record.routing == ActionRouting::Direct
                && record.original_zombie_target.is_none()
                && plan.admission.scope == *scope
                && plan.admission.before_quota_us == *before_quota
                && plan.admission.before_period_us == *before_period
                && plan.admission.applied_quota_us == *applied_quota
                && plan.admission.applied_period_us == *applied_period => {}
            _ => {
                return Err(failed(
                    "CPU throttle receipt differs from the exact planned control",
                ));
            }
        }
    }
    if record.status == ReversalStatus::NotApplied
        && (!matches!(
            record.operation,
            ReversalOperation::SignalStop { .. }
                | ReversalOperation::CgroupV2 { .. }
                | ReversalOperation::Renice { .. }
        ) || !record.restorations.is_empty()
            || record.freeze_lease.is_some()
            || record.detail.as_deref().is_none_or(str::is_empty))
    {
        return Err(failed(
            "known-unapplied status requires an aborted control and no restoration claim",
        ));
    }
    match &record.operation {
        ReversalOperation::CgroupV2 {
            scope,
            before,
            applied,
            verify_timeout_ms,
        } => {
            validate_cgroup_path(&scope.cgroup_path)?;
            validate_target(&record.target, &scope.boot_id)?;
            before.validate()?;
            applied.validate()?;
            if !before.same_control(applied)
                || *verify_timeout_ms > MAX_RESTORE_VERIFY_MS
                || scope.inode == 0
                || scope.mount_id == 0
                || scope.mount_namespace_inode == 0
                || scope.cgroup_namespace_inode == 0
                || record.status == ReversalStatus::Unsupported
                || !matches!(
                    (record.action, applied),
                    (Action::Freeze, ReversalValue::Freeze { requested: true })
                        | (Action::Unfreeze, ReversalValue::Freeze { requested: false })
                        | (Action::Throttle, ReversalValue::CpuMax { .. })
                        | (Action::CapMemory, ReversalValue::MemoryHigh { .. })
                        | (Action::Quarantine, ReversalValue::Cpuset { .. })
                )
            {
                return Err(failed(
                    "undo control does not match the recorded action/scope",
                ));
            }
            if let (
                ReversalValue::CpuMax {
                    quota_us: previous_quota,
                    period_us: previous_period,
                },
                ReversalValue::CpuMax {
                    quota_us: applied_quota,
                    period_us: applied_period,
                },
            ) = (before, applied)
            {
                if *applied_quota <= 0
                    || (*previous_quota > 0
                        && (*applied_quota as u128) * u128::from(*previous_period)
                            > (*previous_quota as u128) * u128::from(*applied_period))
                {
                    return Err(failed("saved throttle would increase CPU bandwidth"));
                }
            }
            if let (
                ReversalValue::Cpuset { cpus: previous },
                ReversalValue::Cpuset { cpus: requested },
            ) = (before, applied)
            {
                let requested = super::cpuset_quarantine::CpuSet::parse(requested)?;
                if !previous.is_empty()
                    && !requested.is_subset_of(&super::cpuset_quarantine::CpuSet::parse(previous)?)
                {
                    return Err(failed(
                        "saved quarantine would expand the requested CPU set",
                    ));
                }
            }
            if let (
                ReversalValue::MemoryHigh {
                    limit_bytes: before,
                },
                ReversalValue::MemoryHigh {
                    limit_bytes: applied,
                },
            ) = (before, applied)
            {
                let plan = record.memory_cap.as_ref().ok_or_else(|| {
                    failed("memory cap receipt is missing its complete planned binding")
                })?;
                plan.validate(&record.target)?;
                if record.routing != ActionRouting::Direct
                    || record.original_zombie_target.is_some()
                    || plan.scope != *scope
                    || plan.observed_high_bytes != *before
                    || *applied != Some(plan.limit_bytes)
                {
                    return Err(failed(
                        "memory cap receipt differs from the exact planned control",
                    ));
                }
            } else if record.memory_cap.is_some() {
                return Err(failed(
                    "non-memory action contains an unrelated memory cap binding",
                ));
            }
        }
        ReversalOperation::Renice {
            metadata,
            pid_namespace_inode,
            ..
        } => {
            let boot_id = record
                .target
                .start_id
                .0
                .split(':')
                .next()
                .unwrap_or_default();
            validate_target(&record.target, boot_id)?;
            super::renice::validate_reversal_metadata(metadata)?;
            if record.action != Action::Renice
                || record.routing != ActionRouting::Direct
                || record.original_zombie_target.is_some()
                || metadata.identity.as_ref() != Some(&record.target)
                || *pid_namespace_inode == 0
                || record.status == ReversalStatus::Unsupported
            {
                return Err(failed(
                    "renice receipt does not match its action, target, or namespace",
                ));
            }
        }
        ReversalOperation::SignalStop {
            target,
            pid_namespace_inode,
            verify_timeout_ms,
            ..
        } => {
            let boot_id = target.start_id.0.split(':').next().unwrap_or_default();
            validate_target(target, boot_id)?;
            if record.action != Action::Pause
                || record.routing != ActionRouting::Direct
                || record.original_zombie_target.is_some()
                || *target != record.target
                || *pid_namespace_inode == 0
                || *verify_timeout_ms > MAX_RESTORE_VERIFY_MS
                || record.status == ReversalStatus::Unsupported
            {
                return Err(failed(
                    "pause receipt does not match its action, target, namespace or deadline",
                ));
            }
        }
        ReversalOperation::Unsupported { reason } => {
            if record.status != ReversalStatus::Unsupported || reason.is_empty() {
                return Err(failed("malformed unsupported undo receipt"));
            }
        }
    }
    if let Some(lease) = &record.freeze_lease {
        lease.validate(record)?;
    }
    for outcome in &record.restorations {
        if outcome.attempt_id != record.attempt_id
            || outcome.action_id != record.action_id
            || !canonical_uuid(&outcome.restore_id)
            || (outcome.status == RestorationStatus::Restored) != outcome.changed.is_some()
        {
            return Err(failed(
                "restoration outcome does not match its execution receipt",
            ));
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn inspect_plan_records(
    actions: &[PlanAction],
    mut records: Vec<ReversalRecord>,
) -> Result<ReversalBatchInspection, ActionError> {
    let mut canonical = std::collections::HashMap::new();
    for action in actions {
        if canonical
            .insert(action.action_id.as_str(), action)
            .is_some()
        {
            return Err(failed("canonical undo plan contains duplicate action IDs"));
        }
    }
    let mut recorded = std::collections::HashSet::new();
    for record in &records {
        let action = canonical.get(record.action_id.as_str()).ok_or_else(|| {
            failed(format!(
                "undo receipt {} has no action in the canonical saved plan",
                record.attempt_id
            ))
        })?;
        record.check_action(action)?;
        recorded.insert(record.action_id.as_str());
    }
    let unrecorded_action_ids = actions
        .iter()
        .filter(|action| !recorded.contains(action.action_id.as_str()))
        .map(|action| action.action_id.clone())
        .collect();
    records.sort_by_key(|record| std::cmp::Reverse(record.sequence));
    Ok(ReversalBatchInspection {
        pending_attempt_ids: records
            .iter()
            .filter(|record| record.has_unresolved_control())
            .map(|record| record.attempt_id.clone())
            .collect(),
        unsupported_attempt_ids: records
            .iter()
            .filter(|record| matches!(record.operation, ReversalOperation::Unsupported { .. }))
            .map(|record| record.attempt_id.clone())
            .collect(),
        unrecorded_action_ids,
        records,
    })
}

#[cfg(target_os = "linux")]
fn select_receipt<'a>(
    records: &'a [ReversalRecord],
    action: &PlanAction,
    attempt_id: Option<&str>,
) -> Result<&'a ReversalRecord, ActionError> {
    let matching: Vec<_> = records
        .iter()
        .filter(|record| record.action_id == action.action_id)
        .collect();
    for record in &matching {
        record.check_action(action)?;
    }
    if let Some(id) = attempt_id {
        if !canonical_uuid(id) {
            return Err(failed("invalid undo attempt ID"));
        }
        return matching
            .into_iter()
            .find(|record| record.attempt_id == id)
            .ok_or_else(|| failed("requested undo attempt does not belong to this action"));
    }
    let unresolved: Vec<_> = matching
        .iter()
        .copied()
        .filter(|record| record.has_unresolved_control())
        .collect();
    match unresolved.as_slice() {
        [record] => Ok(record),
        [] if matching.len() == 1 => Ok(matching[0]),
        [] if matching.is_empty() => Err(failed("no durable undo receipt exists for this action")),
        _ => Err(failed(
            "multiple undo attempts exist; select an explicit --attempt-id",
        )),
    }
}

#[cfg(target_os = "linux")]
fn refuse_newer_control(
    records: &[ReversalRecord],
    selected: &ReversalRecord,
) -> Result<(), ActionError> {
    for later in records
        .iter()
        .filter(|record| record.sequence > selected.sequence && record.has_unresolved_control())
    {
        if operations_share_control(&selected.operation, &later.operation) {
            return Err(failed(format!(
                "a later recorded action controls this target; undo receipt {} first",
                later.attempt_id
            )));
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn latest_action_record<'a>(
    records: &'a [ReversalRecord],
    action: &PlanAction,
) -> Result<Option<&'a ReversalRecord>, ActionError> {
    let mut latest: Option<&ReversalRecord> = None;
    for record in records
        .iter()
        .filter(|record| record.action_id == action.action_id)
    {
        record.check_action(action)?;
        if latest.is_none_or(|previous| previous.sequence < record.sequence) {
            latest = Some(record);
        }
    }
    Ok(latest)
}

#[cfg(target_os = "linux")]
fn recorded_restoration(record: &ReversalRecord) -> Result<Option<&ReversalOutcome>, ActionError> {
    if matches!(
        record.status,
        ReversalStatus::Prepared | ReversalStatus::Failed
    ) {
        return Err(failed(
            "latest recorded execution is incomplete or failed; restoration cannot replace its verification",
        ));
    }
    let Some(restored) = record.restorations.last() else {
        return Ok(None);
    };
    if record.status != ReversalStatus::Verified
        || restored.status != RestorationStatus::Restored
        || !matches!(
            record.operation,
            ReversalOperation::CgroupV2 { .. }
                | ReversalOperation::Renice { .. }
                | ReversalOperation::SignalStop { .. }
        )
    {
        return Err(failed(
            "latest recorded execution/restoration is not a verified action followed by a completed undo",
        ));
    }
    Ok(Some(restored))
}

#[cfg(target_os = "linux")]
fn validate_restoration_times(
    record: &ReversalRecord,
    restored: &ReversalOutcome,
    observed_at: chrono::DateTime<chrono::Utc>,
) -> Result<(), ActionError> {
    let parse = |value: &str| {
        chrono::DateTime::parse_from_rfc3339(value)
            .map(|timestamp| timestamp.with_timezone(&chrono::Utc))
            .map_err(|_| failed("invalid recorded restoration timestamp"))
    };
    let prepared_at = parse(&record.prepared_at)?;
    let restored_at = parse(&restored.timestamp)?;
    let updated_at = parse(&record.updated_at)?;
    if prepared_at > restored_at || restored_at > updated_at || updated_at > observed_at {
        return Err(failed(
            "recorded restoration timestamps are out of order or in the future",
        ));
    }
    Ok(())
}

/// Ownership follows the physical cgroup across path, bind-mount and namespace
/// aliases. Full mount/namespace provenance remains mandatory during restoration.
#[cfg(target_os = "linux")]
fn operations_share_control(left: &ReversalOperation, right: &ReversalOperation) -> bool {
    match (left, right) {
        (
            ReversalOperation::CgroupV2 {
                scope: a,
                applied: control_a,
                ..
            },
            ReversalOperation::CgroupV2 {
                scope: b,
                applied: control_b,
                ..
            },
        ) => {
            a.boot_id == b.boot_id
                && a.device == b.device
                && a.inode == b.inode
                && control_a.same_control(control_b)
        }
        (
            ReversalOperation::Renice {
                metadata: a,
                pid_namespace_device: device_a,
                pid_namespace_inode: inode_a,
            },
            ReversalOperation::Renice {
                metadata: b,
                pid_namespace_device: device_b,
                pid_namespace_inode: inode_b,
            },
        ) => {
            device_a == device_b
                && inode_a == inode_b
                && a.identity
                    .as_ref()
                    .zip(b.identity.as_ref())
                    .is_some_and(|(a, b)| a.matches(b))
        }
        (
            ReversalOperation::SignalStop {
                target: a,
                pid_namespace_device: device_a,
                pid_namespace_inode: inode_a,
                ..
            },
            ReversalOperation::SignalStop {
                target: b,
                pid_namespace_device: device_b,
                pid_namespace_inode: inode_b,
                ..
            },
        ) => {
            device_a == device_b && inode_a == inode_b && a.pid == b.pid && a.start_id == b.start_id
        }
        _ => false,
    }
}

#[cfg(target_os = "linux")]
fn read_stored_records(
    directory: &JournalDirectory,
    session_id: &str,
    plan_sha256: Option<&str>,
) -> Result<Vec<ReversalRecord>, ActionError> {
    read_stored_records_with(directory, session_id, plan_sha256, || Ok(()))
}

#[cfg(target_os = "linux")]
fn read_stored_records_with(
    directory: &JournalDirectory,
    session_id: &str,
    plan_sha256: Option<&str>,
    mut before_read: impl FnMut() -> Result<(), ActionError>,
) -> Result<Vec<ReversalRecord>, ActionError> {
    directory.revalidate()?;
    let mut records = Vec::new();
    for (index, entry) in fs::read_dir(directory.pinned())
        .map_err(|error| failed(format!("cannot enumerate undo receipts: {error}")))?
        .enumerate()
    {
        if index >= MAX_RECEIPTS * 2 {
            return Err(failed("undo journal entry limit exceeded"));
        }
        let entry = entry.map_err(|error| failed(format!("cannot read undo entry: {error}")))?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            return Err(failed("invalid undo receipt filename"));
        };
        if name.ends_with(".tmp") {
            continue;
        }
        let id = name
            .strip_suffix(".json")
            .filter(|id| canonical_uuid(id))
            .ok_or_else(|| failed("unrecognized file in private undo directory"))?;
        if records.len() >= MAX_RECEIPTS {
            return Err(failed("undo receipt limit exceeded"));
        }
        before_read()?;
        let bytes = read_bounded(open_private_file(&entry.path())?, MAX_RECEIPT_BYTES)?;
        let record: ReversalRecord = serde_json::from_slice(&bytes)
            .map_err(|error| failed(format!("malformed undo receipt {id}: {error}")))?;
        if record.attempt_id != id
            || record.session_id != session_id
            || plan_sha256.is_some_and(|expected| record.plan_sha256 != expected)
        {
            return Err(failed(
                "undo receipt filename/session/canonical-plan binding differs",
            ));
        }
        validate_record(&record)?;
        records.push(record);
    }
    records.sort_by_key(|record| record.sequence);
    if records
        .windows(2)
        .any(|pair| pair[0].sequence == pair[1].sequence)
    {
        return Err(failed("ambiguous duplicate undo receipt sequence"));
    }
    directory.revalidate()?;
    Ok(records)
}

/// All action entry points hold the data directory's execution-policy lock, so
/// another pt action cannot publish an owner between this scan and the write.
/// Refuse cross-session stacking rather than guessing a global undo order.
#[cfg(target_os = "linux")]
fn refuse_other_session_owner(
    sessions_root: &Path,
    operation: &ReversalOperation,
    own_session: Option<&str>,
) -> Result<(), ActionError> {
    refuse_other_session_owner_before(sessions_root, operation, own_session, None)
}

#[cfg(target_os = "linux")]
fn refuse_other_session_owner_before(
    sessions_root: &Path,
    operation: &ReversalOperation,
    own_session: Option<&str>,
    deadline: Option<Instant>,
) -> Result<(), ActionError> {
    check_recovery_deadline(deadline)?;
    if matches!(operation, ReversalOperation::Unsupported { .. }) {
        return Ok(());
    }
    let root = open_directory(sessions_root)?;
    let root_metadata = root.metadata().map_err(|error| failed(error.to_string()))?;
    check_owned_directory(&root_metadata, false)?;
    let mut receipts_read = 0usize;
    for (index, entry) in fs::read_dir(pinned_directory(&root))
        .map_err(|error| failed(format!("cannot inspect shared undo ownership: {error}")))?
        .enumerate()
    {
        check_recovery_deadline(deadline)?;
        if index >= MAX_RECEIPTS {
            return Err(failed(
                "session limit prevents a complete undo ownership check",
            ));
        }
        let entry =
            entry.map_err(|error| failed(format!("cannot inspect session ownership: {error}")))?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            return Err(failed("ambiguous session directory name"));
        };
        if own_session == Some(name) {
            continue;
        }
        let kind = entry
            .file_type()
            .map_err(|error| failed(error.to_string()))?;
        if kind.is_symlink() {
            return Err(failed(
                "cannot establish undo ownership through a symlinked session",
            ));
        }
        if !kind.is_dir() {
            continue;
        }
        let session = open_directory(&entry.path())?;
        check_owned_directory(
            &session
                .metadata()
                .map_err(|error| failed(error.to_string()))?,
            false,
        )?;
        let action_path = pinned_directory(&session).join("action");
        let action_directory = match open_directory(&action_path) {
            Ok(handle) => handle,
            Err(_)
                if fs::symlink_metadata(&action_path)
                    .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound) =>
            {
                continue;
            }
            Err(error) => return Err(error),
        };
        check_owned_directory(
            &action_directory
                .metadata()
                .map_err(|error| failed(error.to_string()))?,
            false,
        )?;
        let journal_path = pinned_directory(&action_directory).join("reversals");
        let Some(directory) = JournalDirectory::open(&journal_path, false)? else {
            continue;
        };
        // Foreign plans may have changed or disappeared. Their unresolved
        // receipts still own a controller; a current plan mismatch must not hide them.
        let records =
            read_stored_records_with(&directory, name, None, || check_recovery_deadline(deadline))?;
        receipts_read = receipts_read
            .checked_add(records.len())
            .ok_or_else(|| failed("undo ownership count overflow"))?;
        if receipts_read > MAX_RECEIPTS {
            return Err(failed(
                "receipt limit prevents a complete undo ownership check",
            ));
        }
        for record in records {
            if record.has_unresolved_control()
                && operations_share_control(operation, &record.operation)
            {
                return Err(failed(format!(
                    "controller has an unresolved durable owner in session {} (receipt {}); undo that attempt first",
                    record.session_id, record.attempt_id
                )));
            }
        }
    }
    let current = fs::symlink_metadata(sessions_root).map_err(|error| {
        failed(format!(
            "session root changed during ownership check: {error}"
        ))
    })?;
    check_owned_directory(&current, false)?;
    if current.dev() != root_metadata.dev() || current.ino() != root_metadata.ino() {
        return Err(failed(
            "session root identity changed during undo ownership check",
        ));
    }
    Ok(())
}

/// Read-only protection for callers whose plans are mutable (notably the TUI).
/// Such callers do not promise undo, but cannot overwrite a durable owner.
#[cfg(target_os = "linux")]
pub(crate) fn ensure_control_unowned(
    sessions_root: &Path,
    cgroup_path: &str,
    handle: &File,
    control: ReversalValue,
) -> Result<(), ActionError> {
    let scope = ReversalScope::capture(cgroup_path, handle)?;
    refuse_other_session_owner(
        sessions_root,
        &ReversalOperation::CgroupV2 {
            scope,
            before: control.clone(),
            applied: control,
            verify_timeout_ms: 0,
        },
        None,
    )
}

#[cfg(target_os = "linux")]
pub(crate) fn ensure_renice_unowned(
    sessions_root: &Path,
    metadata: &ReniceReversalMetadata,
) -> Result<(), ActionError> {
    super::renice::validate_reversal_metadata(metadata)?;
    let namespace = fs::metadata("/proc/self/ns/pid")
        .map_err(|error| failed(format!("cannot identify renice PID namespace: {error}")))?;
    refuse_other_session_owner(
        sessions_root,
        &ReversalOperation::Renice {
            metadata: metadata.clone(),
            pid_namespace_device: namespace.dev(),
            pid_namespace_inode: namespace.ino(),
        },
        None,
    )
}

/// A mutable-plan caller may pause or resume a process only while no other
/// session owns its job-control state. This scan is read-only.
#[cfg(target_os = "linux")]
pub(crate) fn ensure_signal_stop_unowned(
    sessions_root: &Path,
    target: &ProcessIdentity,
) -> Result<(), ActionError> {
    refuse_other_session_owner(
        sessions_root,
        &signal_stop_operation(target, false, 0)?,
        None,
    )
}

#[cfg(target_os = "linux")]
#[derive(Debug)]
struct JournalDirectory {
    path: PathBuf,
    handle: File,
}

#[cfg(target_os = "linux")]
impl JournalDirectory {
    fn open(path: &Path, create: bool) -> Result<Option<Self>, ActionError> {
        if create {
            use std::os::unix::fs::DirBuilderExt;
            let parent = path
                .parent()
                .ok_or_else(|| failed("undo directory has no parent"))?;
            let parent_handle = open_directory(parent)?;
            check_owned_directory(
                &parent_handle
                    .metadata()
                    .map_err(|error| failed(error.to_string()))?,
                false,
            )?;
            let mut builder = fs::DirBuilder::new();
            builder.mode(0o700);
            match builder.create(path) {
                Ok(()) => parent_handle.sync_all().map_err(|error| {
                    failed(format!("cannot sync undo directory creation: {error}"))
                })?,
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => {
                    return Err(failed(format!(
                        "cannot create private undo directory: {error}"
                    )));
                }
            }
        }
        let handle = match open_directory(path) {
            Ok(handle) => handle,
            Err(_)
                if !create
                    && fs::symlink_metadata(path)
                        .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound) =>
            {
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        check_owned_directory(
            &handle
                .metadata()
                .map_err(|error| failed(error.to_string()))?,
            true,
        )?;
        let directory = Self {
            path: path.to_path_buf(),
            handle,
        };
        directory.revalidate()?;
        Ok(Some(directory))
    }

    fn pinned(&self) -> PathBuf {
        pinned_directory(&self.handle)
    }

    fn revalidate(&self) -> Result<(), ActionError> {
        let saved = self
            .handle
            .metadata()
            .map_err(|error| failed(error.to_string()))?;
        let current = fs::symlink_metadata(&self.path)
            .map_err(|error| failed(format!("undo directory changed: {error}")))?;
        check_owned_directory(&current, true)?;
        if saved.dev() != current.dev() || saved.ino() != current.ino() {
            return Err(failed("undo directory identity changed"));
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn check_owned_directory(metadata: &fs::Metadata, private: bool) -> Result<(), ActionError> {
    // SAFETY: geteuid only reads the caller's effective credentials.
    if !metadata.is_dir()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & if private { 0o077 } else { 0o022 } != 0
    {
        return Err(failed(
            "undo storage requires an owned, non-writable-by-others directory (receipts private)",
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn open_directory(path: &Path) -> Result<File, ActionError> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|error| failed(format!("cannot open directory {}: {error}", path.display())))
}

#[cfg(target_os = "linux")]
fn open_private_file(path: &Path) -> Result<File, ActionError> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|error| failed(format!("cannot open undo receipt: {error}")))?;
    let metadata = file.metadata().map_err(|error| failed(error.to_string()))?;
    // SAFETY: geteuid only reads the caller's effective credentials.
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
        || metadata.nlink() != 1
    {
        return Err(failed(
            "undo receipt must be a private, owned, singly linked regular file",
        ));
    }
    Ok(file)
}

/// Persist an initial record exclusively, or replace an existing private record
/// only after the complete replacement has been synchronized. Keeping this byte
/// protocol separate from JSON encoding permits real filesystem failure tests.
#[cfg(target_os = "linux")]
fn write_receipt_bytes(
    directory: &JournalDirectory,
    destination_name: &str,
    temporary_name: Option<&str>,
    bytes: &[u8],
) -> Result<(), ActionError> {
    for name in std::iter::once(destination_name).chain(temporary_name) {
        if name.is_empty()
            || name.len() > 128
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
            || name == "."
            || name == ".."
        {
            return Err(failed("invalid private undo filename"));
        }
    }
    if bytes.len() as u64 > MAX_RECEIPT_BYTES {
        return Err(failed("undo receipt exceeds the bounded record size"));
    }
    directory.revalidate()?;
    let destination = directory.pinned().join(destination_name);
    let path = match temporary_name {
        None => destination.clone(),
        Some(name) => {
            // Refuse a substituted symlink, hard link, nonregular file, or
            // widened permissions before replacing a known receipt.
            open_private_file(&destination)?;
            directory.pinned().join(name)
        }
    };
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(&path)
        .map_err(|error| failed(format!("cannot create durable undo receipt: {error}")))?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|error| failed(format!("cannot synchronize undo receipt: {error}")))?;
    if temporary_name.is_some() {
        fs::rename(&path, &destination)
            .map_err(|error| failed(format!("cannot replace undo receipt: {error}")))?;
    }
    directory
        .handle
        .sync_all()
        .map_err(|error| failed(format!("cannot synchronize undo directory: {error}")))?;
    directory.revalidate()
}

#[cfg(target_os = "linux")]
fn read_bounded(file: File, maximum: u64) -> Result<Vec<u8>, ActionError> {
    let mut bytes = Vec::new();
    file.take(maximum + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| failed(format!("cannot read undo evidence: {error}")))?;
    if bytes.len() as u64 > maximum {
        return Err(failed("undo evidence exceeds its size bound"));
    }
    Ok(bytes)
}

#[cfg(target_os = "linux")]
fn pinned_directory(handle: &File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", handle.as_raw_fd()))
}

#[cfg(target_os = "linux")]
fn mount_id(handle: &File) -> Result<u64, ActionError> {
    let path = format!("/proc/self/fdinfo/{}", handle.as_raw_fd());
    let contents = fs::read_to_string(path)
        .map_err(|error| failed(format!("cannot read cgroup mount identity: {error}")))?;
    let mut values = contents
        .lines()
        .filter_map(|line| line.strip_prefix("mnt_id:"));
    let id = values
        .next()
        .and_then(|value| value.trim().parse::<u64>().ok())
        .filter(|id| *id > 0)
        .ok_or_else(|| failed("missing cgroup mount identity"))?;
    if values.next().is_some() {
        return Err(failed("ambiguous cgroup mount identity"));
    }
    Ok(id)
}

#[cfg(target_os = "linux")]
impl ReversalScope {
    pub(crate) fn capture(cgroup_path: &str, handle: &File) -> Result<Self, ActionError> {
        validate_cgroup_path(cgroup_path)?;
        let metadata = handle
            .metadata()
            .map_err(|error| failed(error.to_string()))?;
        let mut filesystem = std::mem::MaybeUninit::<libc::statfs>::uninit();
        // SAFETY: handle is a live file descriptor and statfs points to writable storage.
        if unsafe { libc::fstatfs(handle.as_raw_fd(), filesystem.as_mut_ptr()) } != 0 {
            return Err(failed(format!(
                "cannot identify cgroup filesystem: {}",
                std::io::Error::last_os_error()
            )));
        }
        // SAFETY: successful fstatfs initialized the structure.
        if !metadata.is_dir() || unsafe { filesystem.assume_init() }.f_type as u64 != 0x6367_7270 {
            return Err(failed(
                "durable undo requires the actual cgroup-v2 filesystem",
            ));
        }
        let boot_id = fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .map_err(|error| failed(format!("cannot bind undo to this boot: {error}")))?;
        let boot_id = boot_id.trim().to_string();
        if !canonical_uuid(&boot_id) {
            return Err(failed("invalid kernel boot ID"));
        }
        let mount_namespace = fs::metadata("/proc/self/ns/mnt")
            .map_err(|error| failed(format!("cannot identify mount namespace: {error}")))?;
        let cgroup_namespace = fs::metadata("/proc/self/ns/cgroup")
            .map_err(|error| failed(format!("cannot identify cgroup namespace: {error}")))?;
        Ok(Self {
            cgroup_path: cgroup_path.to_string(),
            device: metadata.dev(),
            inode: metadata.ino(),
            mount_id: mount_id(handle)?,
            boot_id,
            mount_namespace_device: mount_namespace.dev(),
            mount_namespace_inode: mount_namespace.ino(),
            cgroup_namespace_device: cgroup_namespace.dev(),
            cgroup_namespace_inode: cgroup_namespace.ino(),
        })
    }
}

#[cfg(target_os = "linux")]
fn restore_live_before(
    record: &ReversalRecord,
    deadline: Option<Instant>,
) -> Result<bool, ActionError> {
    check_recovery_deadline(deadline)?;
    if record.status == ReversalStatus::NotApplied {
        return Err(failed("a known-unapplied action has no control to restore"));
    }
    if record.memory_cap.is_some() {
        super::memory_cap::ensure_nonblocking_kernel()?;
    }
    if let ReversalOperation::Renice { metadata, .. } = &record.operation {
        validate_renice_scope(record)?;
        let changed = super::renice::ReniceActionRunner::with_defaults()
            .restore_recorded(metadata, !record.is_restored())?;
        validate_renice_scope(record)?;
        return Ok(changed);
    }
    if matches!(record.operation, ReversalOperation::SignalStop { .. }) {
        return restore_signal_stop(record, deadline);
    }
    let ReversalOperation::CgroupV2 { scope, .. } = &record.operation else {
        return Err(failed("unsupported recorded undo operation"));
    };
    let current_path = super::dispatch::ensure_cgroup_target(&record.target)?;
    if current_path != scope.cgroup_path {
        return Err(failed("target moved from its recorded cgroup"));
    }
    let directory = PathBuf::from(format!("/sys/fs/cgroup{current_path}"));
    let handle = open_directory(&directory)?;
    let pinned = pinned_directory(&handle);
    let revalidate = || -> Result<(), ActionError> {
        check_recovery_deadline(deadline)?;
        if let Some(plan) = &record.memory_cap {
            super::memory_cap::validate_live_scope(&record.target, plan)?;
        }
        if super::dispatch::ensure_cgroup_target(&record.target)? != scope.cgroup_path {
            return Err(failed("target changed cgroup during undo"));
        }
        let current = open_directory(&directory)?;
        if ReversalScope::capture(&scope.cgroup_path, &current)? != *scope
            || ReversalScope::capture(&scope.cgroup_path, &handle)? != *scope
        {
            return Err(failed(
                "recorded cgroup directory, mount, namespace, or boot changed",
            ));
        }
        super::dispatch::ensure_exclusive_cgroup_path(record.target.pid.0, &pinned)?;
        check_recovery_deadline(deadline)
    };
    if let Some(deadline) = deadline {
        let remaining_ms = u64::try_from(
            deadline
                .saturating_duration_since(Instant::now())
                .as_millis(),
        )
        .unwrap_or(u64::MAX);
        if remaining_ms == 0 {
            return Err(ActionError::Timeout);
        }
        let ReversalOperation::CgroupV2 {
            before,
            applied,
            verify_timeout_ms,
            ..
        } = &record.operation
        else {
            return Err(failed("automatic recovery requires a cgroup control"));
        };
        restore_control_before(
            &pinned,
            before,
            applied,
            (*verify_timeout_ms).min(remaining_ms),
            !record.is_restored(),
            Some(deadline),
            revalidate,
        )
    } else {
        restore_record_at(record, &pinned, revalidate)
    }
}

/// The observation path deliberately invokes no restoration writer or journal
/// updater. It proves the same complete live scope before reading old values.
#[cfg(target_os = "linux")]
fn observe_restored_control(record: &ReversalRecord) -> Result<(), ActionError> {
    if let ReversalOperation::Renice { metadata, .. } = &record.operation {
        validate_renice_scope(record)?;
        super::renice::ReniceActionRunner::with_defaults().observe_restored(metadata)?;
        return validate_renice_scope(record);
    }
    if let ReversalOperation::SignalStop { was_stopped, .. } = &record.operation {
        return observe_original_signal_stop(record, *was_stopped);
    }
    let ReversalOperation::CgroupV2 { scope, before, .. } = &record.operation else {
        return Err(failed("unsupported recorded restoration"));
    };
    if observe_recorded_cgroup(record, scope, before)? {
        Ok(())
    } else {
        Err(failed(
            "current cgroup control differs from the recorded original",
        ))
    }
}

#[cfg(target_os = "linux")]
fn observe_recorded_cgroup(
    record: &ReversalRecord,
    scope: &ReversalScope,
    expected: &ReversalValue,
) -> Result<bool, ActionError> {
    let directory = PathBuf::from(format!("/sys/fs/cgroup{}", scope.cgroup_path));
    let check_membership = || {
        if let Some(plan) = &record.memory_cap {
            super::memory_cap::validate_live_scope(&record.target, plan)?;
        }
        if super::dispatch::ensure_cgroup_target(&record.target)? != scope.cgroup_path {
            return Err(failed("target moved from its recorded cgroup"));
        }
        Ok(())
    };
    observe_scoped_control(
        &directory,
        scope,
        expected,
        check_membership,
        |handle| ReversalScope::capture(&scope.cgroup_path, handle),
        |pinned| super::dispatch::ensure_exclusive_cgroup_path(record.target.pid.0, pinned),
    )
}

#[cfg(target_os = "linux")]
fn observe_scoped_control(
    directory: &Path,
    scope: &ReversalScope,
    expected: &ReversalValue,
    check_membership: impl Fn() -> Result<(), ActionError>,
    capture: impl Fn(&File) -> Result<ReversalScope, ActionError>,
    check_leaf: impl Fn(&Path) -> Result<(), ActionError>,
) -> Result<bool, ActionError> {
    check_membership()?;
    let handle = open_directory(directory)?;
    let pinned = pinned_directory(&handle);
    let revalidate = || {
        check_membership()?;
        if capture(&open_directory(directory)?)? != *scope || capture(&handle)? != *scope {
            return Err(failed(
                "recorded cgroup directory, mount, namespace, or boot changed",
            ));
        }
        check_leaf(&pinned)
    };
    observe_control_at(&pinned, expected, revalidate)
}

#[cfg(target_os = "linux")]
fn ensure_renice_target(target: &ProcessIdentity) -> Result<(), ActionError> {
    use super::executor::IdentityProvider;
    super::signal::ensure_action_pid_namespace()?;
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map_err(|error| failed(format!("cannot revalidate renice boot: {error}")))?;
    validate_target(target, boot.trim())?;
    // SAFETY: geteuid only reads the calling process's credentials.
    if target.uid != unsafe { libc::geteuid() } {
        return Err(ActionError::PermissionDenied);
    }
    if crate::collect::protected::live_invoker_chain_pids().contains(&target.pid.0) {
        return Err(failed(
            "renice undo refuses the invoker and its ancestor chain",
        ));
    }
    if !super::signal::LiveIdentityProvider::new().revalidate(target)? {
        return Err(ActionError::IdentityMismatch);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn validate_renice_scope(record: &ReversalRecord) -> Result<(), ActionError> {
    let ReversalOperation::Renice {
        pid_namespace_device,
        pid_namespace_inode,
        ..
    } = &record.operation
    else {
        return Err(failed("receipt is not a renice operation"));
    };
    ensure_renice_target(&record.target)?;
    let namespace = fs::metadata("/proc/self/ns/pid")
        .map_err(|error| failed(format!("cannot revalidate renice PID namespace: {error}")))?;
    if namespace.dev() != *pid_namespace_device || namespace.ino() != *pid_namespace_inode {
        return Err(failed(
            "renice PID namespace differs from the recorded namespace",
        ));
    }
    Ok(())
}

/// Only a kernel job-control stop is resumable. A debugger owns tracing stops,
/// and exited or unobservable targets cannot establish a restored live state.
#[cfg(target_os = "linux")]
fn job_control_stopped(state: char) -> Result<bool, ActionError> {
    match state {
        'T' => Ok(true),
        'R' | 'S' | 'D' | 'I' => Ok(false),
        't' => Err(failed("pause undo refuses a debugger tracing stop")),
        _ => Err(failed(
            "pause undo requires an observable live process state",
        )),
    }
}

#[cfg(target_os = "linux")]
fn signal_stop_operation(
    target: &ProcessIdentity,
    was_stopped: bool,
    verify_timeout_ms: u64,
) -> Result<ReversalOperation, ActionError> {
    ensure_signal_stop_target(target)?;
    let namespace = fs::metadata("/proc/self/ns/pid")
        .map_err(|error| failed(format!("cannot bind pause PID namespace: {error}")))?;
    Ok(ReversalOperation::SignalStop {
        target: target.clone(),
        was_stopped,
        pid_namespace_device: namespace.dev(),
        pid_namespace_inode: namespace.ino(),
        verify_timeout_ms,
    })
}

#[cfg(target_os = "linux")]
fn ensure_signal_stop_target(target: &ProcessIdentity) -> Result<(), ActionError> {
    super::signal::ensure_action_pid_namespace()?;
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map_err(|error| failed(format!("cannot revalidate pause boot: {error}")))?;
    validate_target(target, boot.trim())?;
    // SAFETY: geteuid only reads the caller's effective credentials.
    if target.uid != unsafe { libc::geteuid() } {
        return Err(ActionError::PermissionDenied);
    }
    if crate::collect::protected::live_invoker_chain_pids().contains(&target.pid.0) {
        return Err(failed(
            "pause undo refuses the invoker and its ancestor chain",
        ));
    }
    job_control_stopped(super::signal::signal_state(target)?)?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn validate_signal_stop_scope(record: &ReversalRecord) -> Result<(), ActionError> {
    let ReversalOperation::SignalStop {
        target,
        pid_namespace_device,
        pid_namespace_inode,
        ..
    } = &record.operation
    else {
        return Err(failed("receipt is not a signal pause operation"));
    };
    if *target != record.target {
        return Err(failed(
            "pause receipt target differs from its action binding",
        ));
    }
    ensure_signal_stop_target(target)?;
    let namespace = fs::metadata("/proc/self/ns/pid")
        .map_err(|error| failed(format!("cannot revalidate pause PID namespace: {error}")))?;
    if namespace.dev() != *pid_namespace_device || namespace.ino() != *pid_namespace_inode {
        return Err(failed(
            "pause PID namespace differs from the recorded namespace",
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn observe_original_signal_stop(
    record: &ReversalRecord,
    was_stopped: bool,
) -> Result<(), ActionError> {
    for _ in 0..2 {
        validate_signal_stop_scope(record)?;
        if job_control_stopped(super::signal::signal_state(&record.target)?)? != was_stopped {
            return Err(failed("original job-control state is not present"));
        }
    }
    validate_signal_stop_scope(record)
}

#[cfg(target_os = "linux")]
fn restore_signal_stop(
    record: &ReversalRecord,
    deadline: Option<Instant>,
) -> Result<bool, ActionError> {
    let ReversalOperation::SignalStop {
        was_stopped,
        verify_timeout_ms,
        ..
    } = &record.operation
    else {
        return Err(failed("receipt is not a signal pause operation"));
    };
    let restored = record.is_restored();
    restore_signal_stop_with(
        *was_stopped,
        restored,
        Duration::from_millis(*verify_timeout_ms),
        deadline,
        || {
            check_recovery_deadline(deadline)?;
            validate_signal_stop_scope(record)?;
            check_recovery_deadline(deadline)?;
            let state = super::signal::signal_state(&record.target)?;
            check_recovery_deadline(deadline)?;
            validate_signal_stop_scope(record)?;
            check_recovery_deadline(deadline)?;
            Ok(state)
        },
        || {
            check_recovery_deadline(deadline)?;
            validate_signal_stop_scope(record)?;
            check_recovery_deadline(deadline)?;
            if super::signal::signal_state(&record.target)? != 'T' {
                return Err(failed("job-control stop changed before pause restoration"));
            }
            check_recovery_deadline(deadline)?;
            // No numeric-PID fallback: a replacement cannot inherit this signal.
            super::signal::send_bound_signal(&record.target, libc::SIGCONT, deadline)
        },
    )
}

/// Keep the transition protocol testable without manufacturing a live process
/// identity. The real callbacks validate the complete scope around observations
/// and pin the delivery to the original process with a pidfd.
#[cfg(target_os = "linux")]
fn restore_signal_stop_with(
    was_stopped: bool,
    already_restored: bool,
    timeout: Duration,
    deadline: Option<Instant>,
    mut observe: impl FnMut() -> Result<char, ActionError>,
    mut resume: impl FnMut() -> Result<(), ActionError>,
) -> Result<bool, ActionError> {
    let mut observe_before_deadline = || -> Result<char, ActionError> {
        check_recovery_deadline(deadline)?;
        let state = observe()?;
        check_recovery_deadline(deadline)?;
        Ok(state)
    };
    let stopped = job_control_stopped(observe_before_deadline()?)?;
    if already_restored || was_stopped {
        if stopped != was_stopped || job_control_stopped(observe_before_deadline()?)? != was_stopped
        {
            return Err(failed(
                "original job-control state changed after pause restoration",
            ));
        }
        return Ok(false);
    }
    if !stopped {
        // A Prepared receipt can precede a pending SIGSTOP. Merely seeing a
        // running process does not prove that the original stop was never sent.
        return Err(failed(
            "unresolved pause has no completed job-control stop; refusing to infer restoration",
        ));
    }
    if timeout.is_zero() {
        return Err(ActionError::Timeout);
    }
    if !job_control_stopped(observe_before_deadline()?)? {
        return Err(failed("job-control stop changed before pause restoration"));
    }
    check_recovery_deadline(deadline)?;
    let started = std::time::Instant::now();
    resume()?;
    loop {
        let state = observe_before_deadline()?;
        if started.elapsed() >= timeout {
            return Err(ActionError::Timeout);
        }
        if !job_control_stopped(state)? {
            let confirmed = observe_before_deadline()?;
            if started.elapsed() >= timeout {
                return Err(ActionError::Timeout);
            }
            if !job_control_stopped(confirmed)? {
                return Ok(true);
            }
            return Err(failed("job-control state changed during pause restoration"));
        }
        let remaining = timeout
            .checked_sub(started.elapsed())
            .filter(|remaining| !remaining.is_zero())
            .ok_or(ActionError::Timeout)?;
        let remaining = if let Some(deadline) = deadline {
            remaining.min(
                deadline
                    .checked_duration_since(Instant::now())
                    .filter(|remaining| !remaining.is_zero())
                    .ok_or(ActionError::Timeout)?,
            )
        } else {
            remaining
        };
        std::thread::sleep(remaining.min(Duration::from_millis(25)));
    }
}

/// Read exact recorded values twice with scope guards surrounding each sample.
/// Freezer request and completed state must agree; no waiting or repair occurs.
#[cfg(target_os = "linux")]
fn observe_control_at(
    directory: &Path,
    expected: &ReversalValue,
    revalidate: impl Fn() -> Result<(), ActionError>,
) -> Result<bool, ActionError> {
    expected.validate()?;
    revalidate()?;
    for _ in 0..2 {
        let matches = match expected {
            ReversalValue::Freeze { requested } => {
                let state = super::freeze::read_freezer_state(directory)?;
                state.requested == *requested && state.frozen == *requested
            }
            ReversalValue::CpuMax { .. } | ReversalValue::MemoryHigh { .. } => {
                read_control(directory, expected)? == *expected
            }
            ReversalValue::Cpuset { cpus } => super::cpuset_quarantine::cpuset_assignment_matches(
                directory,
                "cpuset.cpus.effective",
                cpus,
            )?,
        };
        revalidate()?;
        if !matches {
            return Ok(false);
        }
    }
    Ok(true)
}

#[cfg(target_os = "linux")]
fn restore_record_at(
    record: &ReversalRecord,
    directory: &Path,
    revalidate: impl Fn() -> Result<(), ActionError>,
) -> Result<bool, ActionError> {
    let ReversalOperation::CgroupV2 {
        before,
        applied,
        verify_timeout_ms,
        ..
    } = &record.operation
    else {
        return Err(failed("unsupported recorded undo operation"));
    };
    restore_control_at(
        directory,
        before,
        applied,
        *verify_timeout_ms,
        !record.is_restored(),
        revalidate,
    )
}

#[cfg(target_os = "linux")]
fn needs_restore(
    before: &ReversalValue,
    applied: &ReversalValue,
    current: &ReversalValue,
) -> Result<bool, ActionError> {
    before.validate()?;
    applied.validate()?;
    current.validate()?;
    if !before.same_control(applied) || !before.same_control(current) {
        return Err(failed("undo controller kinds differ"));
    }
    if current == before {
        return Ok(false);
    }
    if current == applied {
        return Ok(true);
    }
    Err(failed(
        "controller changed since the recorded action; refusing to overwrite another value",
    ))
}

#[cfg(target_os = "linux")]
fn read_control(directory: &Path, kind: &ReversalValue) -> Result<ReversalValue, ActionError> {
    if matches!(kind, ReversalValue::MemoryHigh { .. }) {
        return super::memory_cap::read_high(directory)
            .map(|limit_bytes| ReversalValue::MemoryHigh { limit_bytes });
    }
    if matches!(kind, ReversalValue::Cpuset { .. }) {
        return super::cpuset_quarantine::read_cpuset_assignment(&directory.join("cpuset.cpus"))
            .map(|cpus| ReversalValue::Cpuset { cpus });
    }
    let bytes = read_bounded(
        File::open(directory.join(kind.filename()))
            .map_err(|error| failed(format!("cannot read saved controller: {error}")))?,
        4096,
    )?;
    let contents = std::str::from_utf8(&bytes).map_err(|_| failed("controller is not UTF-8"))?;
    let value = match kind {
        ReversalValue::Freeze { .. } => match contents.trim() {
            "0" => ReversalValue::Freeze { requested: false },
            "1" => ReversalValue::Freeze { requested: true },
            _ => return Err(failed("invalid freezer request")),
        },
        ReversalValue::CpuMax { .. } => {
            let fields: Vec<_> = contents.split_whitespace().collect();
            if fields.len() != 2 || !fields[1].bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(failed("malformed cpu.max during undo"));
            }
            let quota_us = if fields[0] == "max" {
                -1
            } else {
                if !fields[0].bytes().all(|byte| byte.is_ascii_digit()) {
                    return Err(failed("malformed CPU quota"));
                }
                fields[0].parse().map_err(|_| failed("invalid CPU quota"))?
            };
            ReversalValue::CpuMax {
                quota_us,
                period_us: fields[1]
                    .parse()
                    .map_err(|_| failed("invalid CPU period"))?,
            }
        }
        ReversalValue::Cpuset { .. } => unreachable!("cpuset uses its bounded CPU-list parser"),
        ReversalValue::MemoryHigh { .. } => {
            unreachable!("memory.high uses its bounded limit parser")
        }
    };
    value.validate()?;
    Ok(value)
}

/// The only low-level undo writer. Production supplies the complete live scope
/// guard; tests exercise its real file and deadline behavior on owned fixtures.
#[cfg(target_os = "linux")]
fn restore_control_at(
    directory: &Path,
    before: &ReversalValue,
    applied: &ReversalValue,
    verify_timeout_ms: u64,
    allow_write: bool,
    revalidate: impl Fn() -> Result<(), ActionError>,
) -> Result<bool, ActionError> {
    restore_control_before(
        directory,
        before,
        applied,
        verify_timeout_ms,
        allow_write,
        None,
        revalidate,
    )
}

#[cfg(target_os = "linux")]
fn restore_control_before(
    directory: &Path,
    before: &ReversalValue,
    applied: &ReversalValue,
    verify_timeout_ms: u64,
    allow_write: bool,
    deadline: Option<Instant>,
    revalidate: impl Fn() -> Result<(), ActionError>,
) -> Result<bool, ActionError> {
    check_recovery_deadline(deadline)?;
    revalidate()?;
    let current = read_control(directory, applied)?;
    let changed = needs_restore(before, applied, &current)?;
    if changed && !allow_write {
        return Err(failed(
            "this receipt was already restored; it cannot authorize another controller write",
        ));
    }
    if let ReversalValue::Cpuset { cpus } = &current {
        super::cpuset_quarantine::verify_cpuset_assignment(
            directory,
            "cpuset.cpus.effective",
            cpus,
        )?;
    }
    revalidate()?;
    if read_control(directory, applied)? != current {
        return Err(failed("controller changed immediately before undo"));
    }
    if let ReversalValue::Cpuset { cpus } = &current {
        super::cpuset_quarantine::verify_cpuset_assignment(
            directory,
            "cpuset.cpus.effective",
            cpus,
        )?;
    }
    if changed {
        check_recovery_deadline(deadline)?;
        if let ReversalValue::MemoryHigh { limit_bytes } = before {
            super::memory_cap::check_restore_floor(directory, *limit_bytes)?;
            super::memory_cap::write_memory_high(directory, *limit_bytes)?;
        } else {
            fs::write(directory.join(before.filename()), before.contents())
                .map_err(|error| failed(format!("cannot restore controller: {error}")))?;
        }
    }
    revalidate()?;
    match before {
        ReversalValue::Freeze { requested } => {
            super::freeze::wait_for_frozen_state(
                *requested,
                Duration::from_millis(verify_timeout_ms.min(MAX_RESTORE_VERIFY_MS)),
                || {
                    revalidate()?;
                    let state = super::freeze::read_freezer_state(directory);
                    revalidate()?;
                    state
                },
            )?;
        }
        ReversalValue::CpuMax { .. } => {
            if read_control(directory, before)? != *before {
                return Err(failed(
                    "restored CPU limit does not match the saved original",
                ));
            }
            revalidate()?;
            if read_control(directory, before)? != *before {
                return Err(failed("restored CPU limit changed during verification"));
            }
        }
        ReversalValue::MemoryHigh { .. } => {
            for _ in 0..2 {
                if read_control(directory, before)? != *before {
                    return Err(failed(
                        "restored memory.high does not match the saved original",
                    ));
                }
                revalidate()?;
            }
        }
        ReversalValue::Cpuset { cpus } => {
            for _ in 0..2 {
                super::cpuset_quarantine::verify_cpuset_assignment(
                    directory,
                    "cpuset.cpus.effective",
                    cpus,
                )?;
                revalidate()?;
            }
        }
    }
    revalidate()?;
    Ok(changed)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::os::unix::fs::{symlink, PermissionsExt};

    const BOOT: &str = "11111111-2222-4333-8444-555555555555";

    fn latest_recorded_restoration<'a>(
        records: &'a [ReversalRecord],
        action: &PlanAction,
    ) -> Result<Option<&'a ReversalOutcome>, ActionError> {
        let Some(record) = latest_action_record(records, action)? else {
            return Ok(None);
        };
        recorded_restoration(record)
    }

    fn action(kind: Action) -> PlanAction {
        PlanAction {
            action_id: "recorded-action".to_string(),
            target: ProcessIdentity::new(123, pt_common::StartId::from_linux(BOOT, 456, 123), 1000),
            action: kind,
            order: 0,
            stage: 0,
            timeouts: Default::default(),
            pre_checks: Vec::new(),
            rationale: crate::plan::ActionRationale {
                expected_loss: None,
                expected_recovery: None,
                expected_recovery_stddev: None,
                posterior_odds_abandoned_vs_useful: None,
                sprt_boundary: None,
                posterior: None,
                memory_mb: None,
                has_known_signature: None,
                category: None,
            },
            on_success: Vec::new(),
            on_failure: Vec::new(),
            blocked: false,
            routing: Default::default(),
            confidence: Default::default(),
            original_zombie_target: None,
            d_state_diagnostics: None,
            supervisor_restart: None,
            memory_cap: None,
            cpu_throttle: None,
        }
    }

    // These are historical record fixtures, not a simulated live cgroup. Live
    // restore deliberately cannot authorize a kernel write from these values.
    fn operation(before: ReversalValue, applied: ReversalValue) -> ReversalOperation {
        ReversalOperation::CgroupV2 {
            scope: ReversalScope {
                cgroup_path: "/owned-leaf".to_string(),
                device: 42,
                inode: 43,
                mount_id: 44,
                boot_id: BOOT.to_string(),
                mount_namespace_device: 45,
                mount_namespace_inode: 46,
                cgroup_namespace_device: 45,
                cgroup_namespace_inode: 47,
            },
            before,
            applied,
            verify_timeout_ms: 0,
        }
    }

    fn journal(directory: &Path) -> Arc<ReversalJournal> {
        journal_in_sessions(&directory.join("sessions"), "pt-20261108-120000-abcd")
    }

    fn create_private_test_dir(path: &Path) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::create_dir_all(path).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        #[cfg(not(unix))]
        {
            fs::create_dir_all(path).unwrap();
        }
    }

    fn journal_in_sessions(sessions_root: &Path, session_id: &str) -> Arc<ReversalJournal> {
        let session_directory = sessions_root.join(session_id);
        let action_directory = session_directory.join("action");
        create_private_test_dir(sessions_root);
        create_private_test_dir(&session_directory);
        create_private_test_dir(&action_directory);
        Arc::new(
            ReversalJournal::new(action_directory, session_id, "a".repeat(64), sessions_root)
                .unwrap(),
        )
    }

    fn freeze_operation() -> ReversalOperation {
        operation(
            ReversalValue::Freeze { requested: false },
            ReversalValue::Freeze { requested: true },
        )
    }

    #[test]
    fn retry_preflight_preserves_unresolved_controls_without_creating_receipts() {
        let temp = tempfile::tempdir().unwrap();
        let journal = journal(temp.path());
        let target = action(Action::Freeze);
        journal.check_retry(&target).unwrap();
        assert!(!journal.directory().exists());

        for status in [
            ReversalStatus::Prepared,
            ReversalStatus::Applied,
            ReversalStatus::Verified,
            ReversalStatus::Failed,
        ] {
            let mut target = target.clone();
            target.action_id = format!("retry-{status:?}");
            let record = journal.insert(&target, freeze_operation(), status).unwrap();
            let before = journal.inspect(&target).unwrap();
            let refusal = journal.check_retry(&target).unwrap_err().to_string();
            assert!(refusal.contains("unresolved undo receipt"), "{refusal}");
            let after = journal.inspect(&target).unwrap();
            assert_eq!(
                serde_json::to_value(&before).unwrap(),
                serde_json::to_value(&after).unwrap()
            );
            assert_eq!(after[0].attempt_id, record.attempt_id);
        }

        // Record an actual pre-delivery refusal rather than inserting an
        // unexplained terminal status into the journal.
        let (_child, mut untouched) = owned_renice_target();
        untouched.action = Action::Pause;
        untouched.action_id = "not-applied".into();
        let prepared = journal.prepare_signal_stop(&untouched, false).unwrap();
        assert!(prepared
            .abort_signal_stop(failed("refused before any SIGSTOP attempt"))
            .is_err());
        assert_eq!(
            journal.inspect(&untouched).unwrap()[0].status,
            ReversalStatus::NotApplied
        );
        journal.check_retry(&untouched).unwrap();

        let mut changed = target;
        changed.action_id = "retry-Verified".into();
        changed.target.uid += 1;
        assert!(journal.check_retry(&changed).is_err());
    }

    fn freeze_clock(boottime_ms: u64) -> FreezeRecoveryClock {
        FreezeRecoveryClock {
            boot_id: BOOT.to_string(),
            boottime_ms,
            time_namespace_device: 71,
            time_namespace_inode: 72,
        }
    }

    fn leased_freeze(
        journal: &ReversalJournal,
        pid: u32,
        status: ReversalStatus,
    ) -> (PlanAction, ReversalRecord) {
        let mut action = action(Action::Freeze);
        action.action_id = format!("freeze-{pid}");
        action.target =
            ProcessIdentity::new(pid, pt_common::StartId::from_linux(BOOT, 456, pid), 1000);
        let mut operation = freeze_operation();
        if let ReversalOperation::CgroupV2 { scope, .. } = &mut operation {
            scope.inode = u64::from(pid);
            scope.cgroup_path = format!("/owned-{pid}");
        }
        let lease = freeze_clock(1000)
            .lease(&action, &journal.plan_sha256)
            .unwrap();
        let record = journal
            .insert_with_lease(&action, operation, status, Some(lease))
            .unwrap();
        (action, record)
    }

    #[test]
    fn freeze_leases_expire_on_boot_time_and_preserve_clock_scope() {
        let temp = tempfile::tempdir().unwrap();
        let journal = journal(temp.path());
        let (_, record) = leased_freeze(&journal, 123, ReversalStatus::Prepared);
        let expires = 1000 + DEFAULT_FREEZE_TTL_SECS * 1000;
        assert!(!freeze_lease_due(&record, &freeze_clock(expires - 1)).unwrap());
        assert!(freeze_lease_due(&record, &freeze_clock(expires)).unwrap());
        assert!(freeze_lease_due(&record, &freeze_clock(expires + 1)).unwrap());

        let mut rebooted = freeze_clock(expires);
        rebooted.boot_id = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee".into();
        assert!(!freeze_lease_due(&record, &rebooted).unwrap());
        let mut other_namespace = freeze_clock(expires);
        other_namespace.time_namespace_inode += 1;
        assert!(freeze_lease_due(&record, &other_namespace).is_err());
        assert!(freeze_lease_due(&record, &freeze_clock(999)).is_err());
        assert!(freeze_clock(u64::MAX)
            .lease(&action(Action::Freeze), &journal.plan_sha256)
            .is_err());

        // Wall-clock jumps do not decide whether the boot-clock lease is due.
        let mut wall_clock_changed = record.clone();
        wall_clock_changed.prepared_at = "2099-01-01T00:00:00Z".into();
        wall_clock_changed.updated_at = "1970-01-01T00:00:00Z".into();
        assert!(freeze_lease_due(&wall_clock_changed, &freeze_clock(expires)).unwrap());
    }

    #[test]
    fn freeze_lease_cannot_authorize_another_action_or_a_preexisting_freeze() {
        let temp = tempfile::tempdir().unwrap();
        let journal = journal(temp.path());
        let (action, record) = leased_freeze(&journal, 123, ReversalStatus::Verified);
        for altered in [
            "target",
            "snapshot",
            "plan",
            "duration",
            "preexisting",
            "kind",
        ] {
            let mut changed = record.clone();
            match altered {
                "target" => changed.target.uid += 1,
                "snapshot" => changed.freeze_lease.as_mut().unwrap().approved_action.order += 1,
                "plan" => {
                    changed.freeze_lease.as_mut().unwrap().approved_plan_sha256 = "b".repeat(64)
                }
                "duration" => changed.freeze_lease.as_mut().unwrap().expires_boottime_ms += 1,
                "preexisting" => {
                    if let ReversalOperation::CgroupV2 { before, .. } = &mut changed.operation {
                        *before = ReversalValue::Freeze { requested: true };
                    }
                }
                _ => changed.action = Action::Unfreeze,
            }
            assert!(
                validate_record(&changed).is_err(),
                "accepted changed {altered}"
            );
        }
        let clock = freeze_clock(1000 + DEFAULT_FREEZE_TTL_SECS * 1000);
        let mut old = serde_json::to_value(&record).unwrap();
        old.as_object_mut().unwrap().remove("freeze_lease");
        let old: ReversalRecord = serde_json::from_value(old).unwrap();
        validate_record(&old).unwrap();
        assert!(!freeze_lease_due(&old, &clock).unwrap());

        let mut restored = record;
        restored.restorations.push(restored_outcome(&restored));
        assert!(!freeze_lease_due(&restored, &clock).unwrap());
        assert!(journal.inspect(&action).unwrap()[0].restorations.is_empty());
    }

    #[test]
    fn expired_freeze_recovery_uses_the_durable_snapshot_and_restores_only_once() {
        let temp = tempfile::tempdir().unwrap();
        let journal = journal(temp.path());
        let (action, record) = leased_freeze(&journal, 123, ReversalStatus::Prepared);
        // The crash-recovery evidence is durable before any fixture control is
        // changed. The mutable session plan is deliberately unrelated now.
        let saved = journal.inspect(&action).unwrap();
        assert_eq!(saved[0].status, ReversalStatus::Prepared);
        assert!(saved[0].freeze_lease.is_some());
        let decision = journal
            .sessions_root
            .join(&journal.session_id)
            .join("decision");
        fs::create_dir_all(&decision).unwrap();
        fs::write(decision.join("plan.json"), "a later, unrelated plan").unwrap();
        let control = temp.path().join("fixture-control");
        fs::create_dir(&control).unwrap();
        fs::write(control.join("cgroup.freeze"), "1").unwrap();
        fs::write(control.join("cgroup.events"), "populated 1\nfrozen 1\n").unwrap();
        let expired = freeze_clock(record.freeze_lease.as_ref().unwrap().expires_boottime_ms);

        let early = recover_expired_freezes_with(
            &journal.sessions_root,
            None,
            &freeze_clock(expired.boottime_ms - 1),
            &FreezeRecoveryLimits::default(),
            |_, _, _, _, _| panic!("early thaw"),
        )
        .unwrap();
        assert!(early.outcomes.is_empty());
        assert_eq!(
            fs::read_to_string(control.join("cgroup.freeze")).unwrap(),
            "1"
        );

        let report = recover_expired_freezes_with(
            &journal.sessions_root,
            None,
            &expired,
            &FreezeRecoveryLimits::default(),
            |journal, action, attempt, clock, deadline| {
                journal.restore_before_with(
                    action,
                    Some(attempt),
                    Some((clock, deadline)),
                    |record, _| {
                        // This fixture models acknowledgement after a real ordinary
                        // file write; it does not pretend to be a kernel cgroup.
                        restore_record_at(record, &control, || {
                            if fs::read_to_string(control.join("cgroup.freeze")).unwrap() == "0" {
                                fs::write(control.join("cgroup.events"), "populated 1\nfrozen 0\n")
                                    .unwrap();
                            }
                            Ok(())
                        })
                    },
                )
            },
        )
        .unwrap();
        assert!(report.errors.is_empty());
        assert_eq!(report.candidates.len(), 1);
        assert_eq!(report.outcomes.len(), 1);
        let restored = report.outcomes[0].outcome.as_ref().unwrap();
        assert_eq!(restored.status, RestorationStatus::Restored);
        assert_eq!(restored.changed, Some(true));
        assert_eq!(
            fs::read_to_string(control.join("cgroup.freeze")).unwrap(),
            "0"
        );
        assert_eq!(
            journal.inspect(&action).unwrap()[0].restorations[0].restore_id,
            restored.restore_id
        );
        let repeat = recover_expired_freezes_with(
            &journal.sessions_root,
            None,
            &expired,
            &FreezeRecoveryLimits::default(),
            |_, _, _, _, _| panic!("a restored lease cannot authorize another thaw"),
        )
        .unwrap();
        assert!(repeat.candidates.is_empty());
        assert!(repeat.outcomes.is_empty());

        let different_plan = ReversalJournal::new(
            journal
                .sessions_root
                .join(&journal.session_id)
                .join("action"),
            &journal.session_id,
            "b".repeat(64),
            &journal.sessions_root,
        )
        .unwrap();
        assert!(
            different_plan.inspect(&action).is_err(),
            "ordinary undo retains exact plan binding"
        );
    }

    #[test]
    fn automatic_thaw_persists_real_identity_refusal_without_touching_a_control() {
        let temp = tempfile::tempdir().unwrap();
        let journal = journal(temp.path());
        let (action, record) = leased_freeze(&journal, u32::MAX, ReversalStatus::Failed);
        let clock = freeze_clock(record.freeze_lease.as_ref().unwrap().expires_boottime_ms);
        let report = recover_expired_freezes_with(
            &journal.sessions_root,
            None,
            &clock,
            &FreezeRecoveryLimits::default(),
            |journal, action, attempt, clock, deadline| {
                journal.restore_before(action, Some(attempt), Some((clock, deadline)))
            },
        )
        .unwrap();
        let outcome = report.outcomes[0].outcome.as_ref().unwrap();
        assert_eq!(outcome.status, RestorationStatus::Failed);
        assert!(outcome.changed.is_none());
        assert!(outcome.detail.as_ref().unwrap().contains("identity"));
        let persisted = journal.inspect(&action).unwrap();
        assert_eq!(persisted[0].restorations[0].restore_id, outcome.restore_id);
    }

    #[test]
    fn automatic_thaw_refuses_newer_owners_before_the_controller_writer() {
        let temp = tempfile::tempdir().unwrap();
        let journal = journal(temp.path());
        let (action, record) = leased_freeze(&journal, 123, ReversalStatus::Verified);
        let mut later = action.clone();
        later.action_id = "later-unfreeze".into();
        later.action = Action::Unfreeze;
        let mut operation = record.operation.clone();
        if let ReversalOperation::CgroupV2 {
            before, applied, ..
        } = &mut operation
        {
            *before = ReversalValue::Freeze { requested: true };
            *applied = ReversalValue::Freeze { requested: false };
        }
        journal
            .insert(&later, operation, ReversalStatus::Applied)
            .unwrap();
        let clock = freeze_clock(record.freeze_lease.as_ref().unwrap().expires_boottime_ms);
        let report = recover_expired_freezes_with(
            &journal.sessions_root,
            None,
            &clock,
            &FreezeRecoveryLimits::default(),
            |journal, action, attempt, clock, deadline| {
                journal.restore_before_with(
                    action,
                    Some(attempt),
                    Some((clock, deadline)),
                    |_, _| panic!("a newer owner must block the controller writer"),
                )
            },
        )
        .unwrap();
        let outcome = report.outcomes[0].outcome.as_ref().unwrap();
        assert_eq!(outcome.status, RestorationStatus::Failed);
        assert!(outcome
            .detail
            .as_ref()
            .unwrap()
            .contains("later recorded action"));
    }

    #[test]
    fn automatic_thaw_backs_off_failures_and_preserves_manual_recovery() {
        let temp = tempfile::tempdir().unwrap();
        let journal = journal(temp.path());
        let (action, record) = leased_freeze(&journal, 123, ReversalStatus::Prepared);
        let mut clock = freeze_clock(record.freeze_lease.as_ref().unwrap().expires_boottime_ms);
        for attempt in 1..=MAX_AUTOMATIC_THAW_ATTEMPTS {
            let outcome = journal
                .restore_before_with(
                    &action,
                    Some(&record.attempt_id),
                    Some((&clock, Instant::now() + Duration::from_secs(60))),
                    |_, _| Err(failed("temporary fixture refusal")),
                )
                .unwrap();
            assert_eq!(outcome.status, RestorationStatus::Failed);
            let saved = journal.inspect(&action).unwrap().remove(0);
            assert_eq!(
                saved.freeze_lease.as_ref().unwrap().recovery_attempts,
                attempt
            );
            if attempt < MAX_AUTOMATIC_THAW_ATTEMPTS {
                assert!(!freeze_lease_due(&saved, &clock).unwrap());
                // Recovery remains deferred even just before the exact retry
                // boundary; neither daemon polling nor wall time can bypass it.
                clock.boottime_ms += (60_000_u64 << (attempt - 1)).min(3_600_000) - 1;
                assert!(!freeze_lease_due(&saved, &clock).unwrap());
                clock.boottime_ms += 1;
                assert!(freeze_lease_due(&saved, &clock).unwrap());
            } else {
                assert!(freeze_lease_due(&saved, &clock).is_err());
            }
        }
        let outcome = journal
            .restore_before_with(&action, Some(&record.attempt_id), None, |_, _| Ok(false))
            .unwrap();
        assert_eq!(outcome.status, RestorationStatus::Restored);
        let saved = journal.inspect(&action).unwrap().remove(0);
        assert_eq!(
            saved.restorations.len(),
            usize::from(MAX_AUTOMATIC_THAW_ATTEMPTS) + 1
        );
        assert!(!freeze_lease_due(&saved, &clock).unwrap());
    }

    #[test]
    fn freeze_recovery_budgets_rotate_sessions_and_do_not_starve_untried_receipts() {
        let temp = tempfile::tempdir().unwrap();
        let sessions = temp.path().join("sessions");
        let first = journal_in_sessions(&sessions, "pt-20261108-120000-abcd");
        let second = journal_in_sessions(&sessions, "pt-20261108-120001-abcd");
        leased_freeze(&first, 123, ReversalStatus::Prepared);
        leased_freeze(&first, 124, ReversalStatus::Prepared);
        leased_freeze(&second, 125, ReversalStatus::Prepared);
        let clock = freeze_clock(1000 + DEFAULT_FREEZE_TTL_SECS * 1000);
        let limits = FreezeRecoveryLimits {
            actions: 1,
            ..FreezeRecoveryLimits::default()
        };
        let refuse = |journal: &ReversalJournal,
                      action: &PlanAction,
                      attempt: &str,
                      clock: &FreezeRecoveryClock,
                      deadline| {
            journal.restore_before_with(action, Some(attempt), Some((clock, deadline)), |_, _| {
                Err(failed("fixture live scope refused"))
            })
        };
        let one = recover_expired_freezes_with(&sessions, None, &clock, &limits, refuse).unwrap();
        assert!(one.budget_exhausted);
        assert_eq!(one.outcomes.len(), 1);
        let two = recover_expired_freezes_with(
            &sessions,
            one.next_session.as_deref(),
            &clock,
            &limits,
            refuse,
        )
        .unwrap();
        assert_eq!(two.outcomes.len(), 1);
        assert_ne!(one.outcomes[0].session_id, two.outcomes[0].session_id);
        let three = recover_expired_freezes_with(
            &sessions,
            two.next_session.as_deref(),
            &clock,
            &limits,
            refuse,
        )
        .unwrap();
        assert_eq!(three.outcomes[0].session_id, one.outcomes[0].session_id);
        assert_ne!(three.outcomes[0].attempt_id, one.outcomes[0].attempt_id);

        for limits in [
            FreezeRecoveryLimits {
                wall: Duration::ZERO,
                ..FreezeRecoveryLimits::default()
            },
            FreezeRecoveryLimits {
                receipts: 1,
                ..FreezeRecoveryLimits::default()
            },
        ] {
            let report =
                recover_expired_freezes_with(&sessions, None, &clock, &limits, |_, _, _, _, _| {
                    panic!("an exhausted or partial scan cannot begin a restoration")
                })
                .unwrap();
            assert!(report.budget_exhausted);
            assert!(report.outcomes.is_empty());
            assert!(report.receipts_inspected <= limits.receipts);
        }
    }

    #[test]
    fn automatic_thaw_rejects_mixed_plan_hashes_and_expired_write_budgets() {
        let temp = tempfile::tempdir().unwrap();
        let journal = journal(temp.path());
        let (action, record) = leased_freeze(&journal, 123, ReversalStatus::Prepared);
        let clock = freeze_clock(record.freeze_lease.as_ref().unwrap().expires_boottime_ms);
        assert!(matches!(
            journal.restore_before_with(
                &action,
                Some(&record.attempt_id),
                Some((&clock, Instant::now())),
                |_, _| panic!("expired recovery cannot write"),
            ),
            Err(ActionError::Timeout)
        ));
        assert!(journal.inspect(&action).unwrap()[0].restorations.is_empty());

        let mut mixed = record;
        mixed.attempt_id = uuid::Uuid::new_v4().to_string();
        mixed.sequence += 1;
        mixed.plan_sha256 = "b".repeat(64);
        mixed.freeze_lease.as_mut().unwrap().approved_plan_sha256 = mixed.plan_sha256.clone();
        let directory = JournalDirectory::open(journal.directory(), false)
            .unwrap()
            .unwrap();
        journal.write_record(&directory, &mixed, true).unwrap();
        let report = recover_expired_freezes_with(
            &journal.sessions_root,
            None,
            &clock,
            &FreezeRecoveryLimits::default(),
            |_, _, _, _, _| panic!("mixed plans cannot authorize automatic recovery"),
        )
        .unwrap();
        assert!(report.outcomes.is_empty());
        assert!(report.errors[0].contains("mixed canonical-plan hashes"));
    }

    #[test]
    fn freeze_recovery_keeps_the_complete_ownership_session_ceiling() {
        let temp = tempfile::tempdir().unwrap();
        let sessions = temp.path().join("sessions");
        let journal = journal_in_sessions(&sessions, "pt-20261108-120000-abcd");
        let (action, record) = leased_freeze(&journal, 123, ReversalStatus::Prepared);
        journal_in_sessions(&sessions, "pt-20261108-120001-abcd");
        journal_in_sessions(&sessions, "pt-20261108-120002-abcd");
        let limits = FreezeRecoveryLimits {
            session_entries: 2,
            ..FreezeRecoveryLimits::default()
        };
        let clock = freeze_clock(record.freeze_lease.as_ref().unwrap().expires_boottime_ms);
        let error =
            recover_expired_freezes_with(&sessions, None, &clock, &limits, |_, _, _, _, _| {
                panic!("a partial ownership history cannot authorize a thaw")
            })
            .unwrap_err();
        assert!(error.to_string().contains("session-entry ceiling (2)"));
        let retained = journal.inspect(&action).unwrap();
        assert!(retained[0].restorations.is_empty());
        assert_eq!(
            retained[0].freeze_lease.as_ref().unwrap().recovery_attempts,
            0
        );
        assert_eq!(
            FreezeRecoveryLimits::default().session_entries,
            MAX_RECEIPTS
        );
    }

    fn renice_operation(action: &PlanAction) -> ReversalOperation {
        ReversalOperation::Renice {
            metadata: ReniceReversalMetadata {
                pid: action.target.pid.0,
                previous_nice: 0,
                applied_nice: 10,
                applied_at: now(),
                identity: Some(action.target.clone()),
                threads: vec![ReniceThreadReversal {
                    tid: action.target.pid.0,
                    start_ticks: 456,
                    uid: action.target.uid,
                    previous_nice: 0,
                    applied_nice: 10,
                }],
            },
            pid_namespace_device: 1,
            pid_namespace_inode: 2,
        }
    }

    fn pause_operation(action: &PlanAction, was_stopped: bool) -> ReversalOperation {
        ReversalOperation::SignalStop {
            target: action.target.clone(),
            was_stopped,
            pid_namespace_device: 1,
            pid_namespace_inode: 2,
            verify_timeout_ms: action.timeouts.verify_ms.min(MAX_RESTORE_VERIFY_MS),
        }
    }

    fn leased_pause(journal: &ReversalJournal) -> (PlanAction, ReversalRecord) {
        let action = action(Action::Pause);
        let lease = freeze_clock(1000)
            .lease(&action, &journal.plan_sha256)
            .unwrap();
        let record = journal
            .insert_with_lease(
                &action,
                pause_operation(&action, false),
                ReversalStatus::Prepared,
                Some(lease),
            )
            .unwrap();
        (action, record)
    }

    #[test]
    fn pause_leases_expire_on_the_original_boot_and_time_namespace() {
        let directory = tempfile::tempdir().unwrap();
        let journal = journal(directory.path());
        let (_, mut record) = leased_pause(&journal);
        let expires = record.freeze_lease.as_ref().unwrap().expires_boottime_ms;
        for status in [
            ReversalStatus::Prepared,
            ReversalStatus::Applied,
            ReversalStatus::Verified,
            ReversalStatus::Failed,
        ] {
            // A crash or error after attempted SIGSTOP may still own a stop.
            record.status = status;
            validate_record(&record).unwrap();
            assert!(!freeze_lease_due(&record, &freeze_clock(expires - 1)).unwrap());
            assert!(freeze_lease_due(&record, &freeze_clock(expires)).unwrap());
        }
        let mut changed = freeze_clock(expires);
        changed.boot_id = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee".into();
        assert!(!freeze_lease_due(&record, &changed).unwrap());
        changed = freeze_clock(expires);
        changed.time_namespace_inode += 1;
        assert!(freeze_lease_due(&record, &changed).is_err());
        changed = freeze_clock(expires);
        changed.time_namespace_device += 1;
        assert!(freeze_lease_due(&record, &changed).is_err());
        assert!(freeze_lease_due(&record, &freeze_clock(999)).is_err());

        record.prepared_at = "2099-01-01T00:00:00Z".into();
        record.updated_at = "1970-01-01T00:00:00Z".into();
        assert!(freeze_lease_due(&record, &freeze_clock(expires)).unwrap());
    }

    #[test]
    fn pause_lease_rejects_changed_authority_and_preserves_legacy_receipts() {
        let directory = tempfile::tempdir().unwrap();
        let journal = journal(directory.path());
        let (action, record) = leased_pause(&journal);
        for alteration in [
            "preexisting",
            "kind",
            "target",
            "snapshot",
            "plan",
            "unsent",
        ] {
            let mut changed = record.clone();
            match alteration {
                "preexisting" => changed.operation = pause_operation(&action, true),
                "kind" => changed.action = Action::Resume,
                "target" => changed.target.uid += 1,
                "snapshot" => changed.freeze_lease.as_mut().unwrap().approved_action.order += 1,
                "plan" => {
                    changed.freeze_lease.as_mut().unwrap().approved_plan_sha256 = "b".repeat(64)
                }
                _ => {
                    changed.status = ReversalStatus::NotApplied;
                    changed.detail = Some("known failure before delivery".into());
                }
            }
            assert!(validate_record(&changed).is_err(), "{alteration}");
        }
        let clock = freeze_clock(record.freeze_lease.as_ref().unwrap().expires_boottime_ms);
        let mut legacy = serde_json::to_value(&record).unwrap();
        legacy.as_object_mut().unwrap().remove("freeze_lease");
        let legacy: ReversalRecord = serde_json::from_value(legacy).unwrap();
        validate_record(&legacy).unwrap();
        legacy.check_action(&action).unwrap();
        assert!(!freeze_lease_due(&legacy, &clock).unwrap());

        let mut restored = record;
        restored.restorations.push(restored_outcome(&restored));
        assert!(!freeze_lease_due(&restored, &clock).unwrap());
    }

    #[test]
    fn automatic_pause_recovery_never_retries_an_uncertain_resume() {
        let directory = tempfile::tempdir().unwrap();
        let journal = journal(directory.path());
        let (action, record) = leased_pause(&journal);
        let clock = freeze_clock(record.freeze_lease.as_ref().unwrap().expires_boottime_ms);
        for status in [RestorationStatus::Prepared, RestorationStatus::Failed] {
            for automatic in [false, true] {
                let mut changed = record.clone();
                let mut restoration = restored_outcome(&record);
                restoration.status = status;
                restoration.changed = None;
                changed.restorations.push(restoration);
                if automatic {
                    let lease = changed.freeze_lease.as_mut().unwrap();
                    lease.recovery_attempts = 1;
                    lease.last_recovery_boottime_ms = Some(clock.boottime_ms);
                }
                validate_record(&changed).unwrap();
                changed.check_action(&action).unwrap();
                assert!(changed.has_unresolved_control());
                assert!(freeze_lease_due(&changed, &clock)
                    .unwrap_err()
                    .to_string()
                    .contains("cannot retry"));
            }
        }
    }

    #[test]
    fn pause_receipts_bind_the_exact_process_action_namespace_and_budget() {
        let temp = tempfile::tempdir().unwrap();
        let journal = journal(temp.path());
        let action = action(Action::Pause);
        let record = journal
            .insert(
                &action,
                pause_operation(&action, false),
                ReversalStatus::Prepared,
            )
            .unwrap();
        let encoded = serde_json::to_value(&record).unwrap();
        assert_eq!(encoded["operation"]["kind"], "signal_stop");
        assert_eq!(encoded["operation"]["was_stopped"], false);
        assert_eq!(
            journal.inspect(&action).unwrap()[0].attempt_id,
            record.attempt_id
        );
        record.check_action(&action).unwrap();
        for changed in [
            "action",
            "target",
            "namespace",
            "timeout",
            "zombie",
            "route",
        ] {
            let mut invalid = record.clone();
            match changed {
                "action" => invalid.action = Action::Resume,
                "zombie" => invalid.original_zombie_target = Some(action.target.clone()),
                "route" => invalid.routing = ActionRouting::ZombieToParent,
                _ => {
                    let ReversalOperation::SignalStop {
                        target,
                        pid_namespace_inode,
                        verify_timeout_ms,
                        ..
                    } = &mut invalid.operation
                    else {
                        unreachable!()
                    };
                    match changed {
                        "target" => target.uid += 1,
                        "namespace" => *pid_namespace_inode = 0,
                        _ => *verify_timeout_ms = MAX_RESTORE_VERIFY_MS + 1,
                    }
                }
            }
            assert!(validate_record(&invalid).is_err(), "{changed}");
        }
        let mut shortened = action.clone();
        shortened.timeouts.verify_ms = 0;
        assert!(record.check_action(&shortened).is_err());
        assert!(
            journal
                .insert(
                    &action,
                    pause_operation(&action, true),
                    ReversalStatus::Prepared,
                )
                .is_err(),
            "an unresolved attempt cannot be overwritten"
        );
    }

    #[test]
    fn known_unsent_pause_is_terminal_without_claiming_restoration() {
        let directory = tempfile::tempdir().unwrap();
        let journal = journal(directory.path());
        let (action, original) = leased_pause(&journal);
        let receipt = PreparedReversal {
            journal: Arc::clone(&journal),
            attempt_id: original.attempt_id.clone(),
        };
        let error = receipt
            .abort_signal_stop(failed("stop changed before delivery"))
            .unwrap_err();
        assert!(error.to_string().contains(&original.attempt_id));
        let saved = journal.inspect(&action).unwrap().remove(0);
        assert_eq!(saved.status, ReversalStatus::NotApplied);
        assert_eq!(saved.operation, original.operation);
        assert_eq!(saved.prepared_at, original.prepared_at);
        assert!(saved.detail.as_deref().unwrap().contains("before delivery"));
        assert!(!saved.has_unresolved_control());
        assert!(!saved.is_restored());
        assert!(saved.restorations.is_empty());
        assert!(saved.freeze_lease.is_none());
        assert!(!freeze_lease_due(
            &saved,
            &freeze_clock(original.freeze_lease.as_ref().unwrap().expires_boottime_ms),
        )
        .unwrap());
        assert_eq!(
            serde_json::to_value(&saved).unwrap()["status"],
            "not_applied"
        );
        assert!(journal.observe_restoration(&action).unwrap().is_none());

        let path = journal
            .directory()
            .join(format!("{}.json", saved.attempt_id));
        let bytes = fs::read(&path).unwrap();
        assert!(journal.restore(&action, None).is_err());
        assert!(receipt.finish(Ok(()), ReversalStatus::Applied).is_err());
        assert!(receipt
            .finish::<()>(Err(ActionError::Timeout), ReversalStatus::Applied)
            .is_err());
        assert!(receipt.abort_signal_stop(ActionError::Timeout).is_err());
        assert_eq!(fs::read(&path).unwrap(), bytes);

        let mut false_restoration = saved.clone();
        false_restoration
            .restorations
            .push(restored_outcome(&saved));
        assert!(validate_record(&false_restoration).is_err());
        let mut missing_reason = saved.clone();
        missing_reason.detail = None;
        assert!(validate_record(&missing_reason).is_err());
        let mut wrong_control = saved;
        wrong_control.action = Action::Renice;
        wrong_control.operation = ReversalOperation::Unsupported {
            reason: "not a signal or cgroup control".into(),
        };
        assert!(validate_record(&wrong_control).is_err());

        // A known-unsent attempt remains in history but does not block retry.
        journal
            .insert(
                &action,
                pause_operation(&action, true),
                ReversalStatus::Prepared,
            )
            .unwrap();
        assert_eq!(journal.inspect(&action).unwrap().len(), 2);
    }

    #[test]
    fn known_unsent_abort_cannot_revoke_uncertain_or_other_control_receipts() {
        for status in [
            ReversalStatus::Applied,
            ReversalStatus::Verified,
            ReversalStatus::Failed,
        ] {
            let directory = tempfile::tempdir().unwrap();
            let journal = journal(directory.path());
            let action = action(Action::Pause);
            let original = journal
                .insert(&action, pause_operation(&action, false), status)
                .unwrap();
            let receipt = PreparedReversal {
                journal: Arc::clone(&journal),
                attempt_id: original.attempt_id,
            };
            assert!(receipt.abort_signal_stop(ActionError::Timeout).is_err());
            let saved = journal.inspect(&action).unwrap().remove(0);
            assert_eq!(saved.status, status);
            assert!(saved.has_unresolved_control());
        }

        let directory = tempfile::tempdir().unwrap();
        let journal = journal(directory.path());
        let action = action(Action::Freeze);
        let original = journal
            .insert(&action, freeze_operation(), ReversalStatus::Prepared)
            .unwrap();
        let receipt = PreparedReversal {
            journal: Arc::clone(&journal),
            attempt_id: original.attempt_id,
        };
        assert!(receipt.abort_signal_stop(ActionError::Timeout).is_err());
        assert_eq!(
            journal.inspect(&action).unwrap()[0].status,
            ReversalStatus::Prepared
        );
    }

    #[test]
    fn pause_ownership_follows_incarnation_even_after_group_or_owner_changes() {
        let temp = tempfile::tempdir().unwrap();
        let first = journal_in_sessions(temp.path(), "pause-first");
        let second = journal_in_sessions(temp.path(), "pause-second");
        let action = action(Action::Pause);
        first
            .insert(
                &action,
                pause_operation(&action, false),
                ReversalStatus::Verified,
            )
            .unwrap();
        for changed in ["same", "groups", "uid"] {
            let mut next = action.clone();
            next.action_id = format!("next-{changed}");
            if changed == "groups" {
                next.target.pgid = Some(999);
                next.target.sid = Some(998);
            } else if changed == "uid" {
                next.target.uid += 1;
            }
            assert!(
                second
                    .insert(
                        &next,
                        pause_operation(&next, true),
                        ReversalStatus::Prepared
                    )
                    .is_err(),
                "{changed}"
            );
        }
        let mut replacement = action.clone();
        replacement.target.start_id = pt_common::StartId::from_linux(BOOT, 789, 123);
        assert!(
            second
                .insert(
                    &replacement,
                    pause_operation(&replacement, false),
                    ReversalStatus::Prepared,
                )
                .is_ok(),
            "a genuinely different incarnation does not inherit the old stop"
        );
    }

    #[test]
    fn pause_restore_requires_completed_job_control_stop_before_any_signal() {
        for state in ['R', 'S', 'D', 'I', 't', 'Z', 'X', '?'] {
            let sent = Cell::new(0);
            let result = restore_signal_stop_with(
                false,
                false,
                Duration::from_millis(10),
                None,
                || Ok(state),
                || {
                    sent.set(sent.get() + 1);
                    Ok(())
                },
            );
            assert!(result.is_err(), "{state}");
            assert_eq!(sent.get(), 0, "{state}");
        }
        let sent = Cell::new(false);
        assert!(restore_signal_stop_with(
            false,
            false,
            Duration::ZERO,
            None,
            || Ok('T'),
            || {
                sent.set(true);
                Ok(())
            },
        )
        .is_err());
        assert!(!sent.get());
        let mut samples = ['T', 'S'].into_iter();
        assert!(restore_signal_stop_with(
            false,
            false,
            Duration::from_millis(10),
            None,
            || Ok(samples.next().expect("two pre-signal observations")),
            || panic!("a changed stop must not receive SIGCONT"),
        )
        .is_err());
    }

    #[test]
    fn pause_restore_releases_once_and_preserves_original_job_control_stops() {
        let state = Cell::new('T');
        let sent = Cell::new(0);
        let changed = restore_signal_stop_with(
            false,
            false,
            Duration::from_secs(1),
            None,
            || Ok(state.get()),
            || {
                sent.set(sent.get() + 1);
                state.set('S');
                Ok(())
            },
        )
        .unwrap();
        assert!(changed);
        assert_eq!(sent.get(), 1);
        assert!(!restore_signal_stop_with(
            false,
            true,
            Duration::from_millis(10),
            None,
            || Ok('S'),
            || panic!("a completed receipt must never signal again"),
        )
        .unwrap());
        assert!(restore_signal_stop_with(
            false,
            true,
            Duration::from_millis(10),
            None,
            || Ok('T'),
            || panic!("an external later stop belongs to its new controller"),
        )
        .is_err());
        for completed in [false, true] {
            assert!(!restore_signal_stop_with(
                true,
                completed,
                Duration::ZERO,
                None,
                || Ok('T'),
                || panic!("never resume a process that was already stopped"),
            )
            .unwrap());
            assert!(restore_signal_stop_with(
                true,
                completed,
                Duration::from_millis(10),
                None,
                || Ok('S'),
                || panic!("undo cannot recreate somebody else's original stop"),
            )
            .is_err());
        }
    }

    #[test]
    fn pause_restore_never_claims_observation_after_its_deadline() {
        let resumed = Cell::new(false);
        let result = restore_signal_stop_with(
            false,
            false,
            Duration::from_millis(1),
            None,
            || {
                if resumed.get() {
                    std::thread::sleep(Duration::from_millis(2));
                    Ok('S')
                } else {
                    Ok('T')
                }
            },
            || {
                resumed.set(true);
                Ok(())
            },
        );
        assert!(resumed.get());
        assert!(matches!(result, Err(ActionError::Timeout)));
    }

    #[test]
    fn pause_recovery_deadline_covers_preflight_and_final_observations() {
        for slow_sample in [1, 2] {
            let samples = Cell::new(0);
            let deadline = Instant::now() + Duration::from_millis(10);
            let result = restore_signal_stop_with(
                false,
                false,
                Duration::from_secs(1),
                Some(deadline),
                || {
                    samples.set(samples.get() + 1);
                    if samples.get() == slow_sample {
                        std::thread::sleep(deadline.saturating_duration_since(Instant::now()));
                    }
                    Ok('T')
                },
                || panic!("expired preflight cannot send SIGCONT"),
            );
            assert!(matches!(result, Err(ActionError::Timeout)));
        }

        let resumed = Cell::new(false);
        let deadline = Instant::now() + Duration::from_millis(10);
        let result = restore_signal_stop_with(
            false,
            false,
            Duration::from_secs(1),
            Some(deadline),
            || {
                if resumed.get() {
                    std::thread::sleep(deadline.saturating_duration_since(Instant::now()));
                    Ok('S')
                } else {
                    Ok('T')
                }
            },
            || {
                resumed.set(true);
                Ok(())
            },
        );
        assert!(matches!(result, Err(ActionError::Timeout)));
    }

    #[test]
    fn pause_restore_reports_post_signal_identity_loss_tracing_and_timeout() {
        for failure in ["identity", "gone", "tracing", "timeout"] {
            let sent = Cell::new(false);
            let result = restore_signal_stop_with(
                false,
                false,
                Duration::from_millis(1),
                None,
                || {
                    if !sent.get() {
                        return Ok('T');
                    }
                    match failure {
                        "identity" => Err(ActionError::IdentityMismatch),
                        "gone" => Err(ActionError::ProcessNotFound),
                        "tracing" => Ok('t'),
                        _ => Ok('T'),
                    }
                },
                || {
                    sent.set(true);
                    Ok(())
                },
            );
            assert!(sent.get(), "{failure}");
            assert!(result.is_err(), "{failure}");
        }
    }

    fn leased_cpu_throttle(
        journal: &ReversalJournal,
        before_quota_us: i64,
        before_period_us: u64,
        status: ReversalStatus,
    ) -> (PlanAction, ReversalRecord) {
        let action = action(Action::Throttle);
        let operation = operation(
            ReversalValue::CpuMax {
                quota_us: before_quota_us,
                period_us: before_period_us,
            },
            ReversalValue::CpuMax {
                quota_us: 25_000,
                period_us: 100_000,
            },
        );
        let ReversalOperation::CgroupV2 {
            scope,
            before,
            applied,
            ..
        } = &operation
        else {
            unreachable!()
        };
        assert!(!owns_automatic_cgroup_recovery(
            action.action,
            before,
            applied
        ));
        assert!(owns_automatic_throttle_recovery(
            &action, scope, before, applied
        ));
        let lease = freeze_clock(1000)
            .lease(&action, &journal.plan_sha256)
            .unwrap();
        let record = journal
            .insert_with_lease(&action, operation, status, Some(lease))
            .unwrap();
        (action, record)
    }

    #[test]
    fn automatic_cpu_leases_bind_strict_reductions_and_leave_manual_undo_unleased() {
        let directory = tempfile::tempdir().unwrap();
        let journal = journal(directory.path());
        let (action, record) = leased_cpu_throttle(&journal, -1, 100_000, ReversalStatus::Prepared);
        let expired = freeze_clock(record.freeze_lease.as_ref().unwrap().expires_boottime_ms);
        assert!(!freeze_lease_due(&record, &freeze_clock(expired.boottime_ms - 1)).unwrap());
        assert!(freeze_lease_due(&record, &expired).unwrap());
        let mut changed_clock = expired.clone();
        changed_clock.boot_id = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee".into();
        assert!(!freeze_lease_due(&record, &changed_clock).unwrap());
        changed_clock = expired.clone();
        changed_clock.time_namespace_inode += 1;
        assert!(freeze_lease_due(&record, &changed_clock).is_err());

        for change in [
            "unchanged",
            "widening",
            "applied",
            "period",
            "target",
            "plan",
            "snapshot",
        ] {
            let mut altered = record.clone();
            if let ReversalOperation::CgroupV2 {
                before, applied, ..
            } = &mut altered.operation
            {
                match change {
                    "unchanged" => *before = applied.clone(),
                    "widening" => {
                        *before = ReversalValue::CpuMax {
                            quota_us: 20_000,
                            period_us: 100_000,
                        };
                    }
                    "applied" => {
                        *applied = ReversalValue::CpuMax {
                            quota_us: 20_000,
                            period_us: 100_000,
                        };
                    }
                    "period" => {
                        *before = ReversalValue::CpuMax {
                            quota_us: -1,
                            period_us: 1_000_001,
                        };
                    }
                    "target" => altered.target.uid += 1,
                    "plan" => altered.plan_sha256 = "b".repeat(64),
                    "snapshot" => altered.freeze_lease.as_mut().unwrap().approved_action.order += 1,
                    _ => unreachable!(),
                }
            }
            assert!(
                validate_record(&altered).is_err(),
                "accepted changed {change}"
            );
        }
        let mut manual = serde_json::to_value(&record).unwrap();
        manual.as_object_mut().unwrap().remove("freeze_lease");
        let manual: ReversalRecord = serde_json::from_value(manual).unwrap();
        validate_record(&manual).unwrap();
        manual.check_action(&action).unwrap();
        assert!(!freeze_lease_due(&manual, &expired).unwrap());
    }

    #[test]
    fn automatic_cpu_prewrite_refusal_releases_only_known_unapplied_ownership() {
        for attempted in [false, true] {
            let directory = tempfile::tempdir().unwrap();
            let journal = journal(directory.path());
            let (action, record) =
                leased_cpu_throttle(&journal, 50_000, 100_000, ReversalStatus::Prepared);
            let expires = record.freeze_lease.as_ref().unwrap().expires_boottime_ms;
            let receipt = PreparedReversal {
                journal: Arc::clone(&journal),
                attempt_id: record.attempt_id,
            };
            assert!(receipt
                .finish_cgroup_execution::<()>(
                    Err(failed("revoked automatic CPU authority")),
                    attempted
                )
                .is_err());
            let saved = journal.inspect(&action).unwrap().remove(0);
            if attempted {
                assert_eq!(saved.status, ReversalStatus::Failed);
                assert!(saved.has_unresolved_control());
                assert!(freeze_lease_due(&saved, &freeze_clock(expires)).unwrap());
                assert!(journal.check_retry(&action).is_err());
            } else {
                assert_eq!(saved.status, ReversalStatus::NotApplied);
                assert!(!saved.has_unresolved_control());
                assert!(saved.freeze_lease.is_none());
                assert!(!freeze_lease_due(&saved, &freeze_clock(expires)).unwrap());
                journal.check_retry(&action).unwrap();
            }
        }
    }

    #[test]
    fn numeric_cpu_receipts_preserve_exact_reviewed_control_without_automatic_lease() {
        let directory = tempfile::tempdir().unwrap();
        let journal = journal(directory.path());
        let mut action = action(Action::Throttle);
        let before = ReversalValue::CpuMax {
            quota_us: 50_000,
            period_us: 100_000,
        };
        let applied = ReversalValue::CpuMax {
            quota_us: 25_000,
            period_us: 100_000,
        };
        let operation = operation(before.clone(), applied.clone());
        let ReversalOperation::CgroupV2 { scope, .. } = &operation else {
            unreachable!()
        };
        action.cpu_throttle = Some(super::super::cgroup_throttle::CpuThrottlePlan {
            admission: super::super::cgroup_throttle::CpuThrottleAdmission {
                target: action.target.clone(),
                scope: scope.clone(),
                before_quota_us: 50_000,
                before_period_us: 100_000,
                applied_quota_us: 25_000,
                applied_period_us: 100_000,
            },
            logical_cpus: 8,
        });
        action
            .cpu_throttle
            .as_ref()
            .unwrap()
            .validate_action(&action)
            .unwrap();
        assert!(!owns_automatic_cgroup_recovery(
            action.action,
            &before,
            &applied
        ));
        let record = journal
            .insert(&action, operation, ReversalStatus::Applied)
            .unwrap();
        assert_eq!(record.cpu_throttle, action.cpu_throttle);
        assert!(record.freeze_lease.is_none());
        assert!(!freeze_lease_due(&record, &freeze_clock(u64::MAX)).unwrap());
        record.check_action(&action).unwrap();
        assert_eq!(
            journal.inspect(&action).unwrap()[0].cpu_throttle,
            action.cpu_throttle
        );

        for change in ["missing", "capacity", "target", "scope", "quota", "applied"] {
            let mut changed = record.clone();
            match change {
                "missing" => changed.cpu_throttle = None,
                "capacity" => changed.cpu_throttle.as_mut().unwrap().logical_cpus += 1,
                "target" => changed.cpu_throttle.as_mut().unwrap().admission.target.uid += 1,
                "scope" => changed.cpu_throttle.as_mut().unwrap().admission.scope.inode += 1,
                "quota" => {
                    changed
                        .cpu_throttle
                        .as_mut()
                        .unwrap()
                        .admission
                        .before_quota_us += 1
                }
                "applied" => {
                    changed
                        .cpu_throttle
                        .as_mut()
                        .unwrap()
                        .admission
                        .applied_quota_us += 1
                }
                _ => unreachable!(),
            }
            assert!(changed.check_action(&action).is_err(), "{change}");
            if !matches!(change, "missing" | "capacity") {
                assert!(validate_record(&changed).is_err(), "{change}");
            }
        }

        let mut rebound = action.clone();
        rebound.cpu_throttle.as_mut().unwrap().logical_cpus = 16;
        assert!(journal.inspect(&rebound).is_err());
        let mut legacy = action;
        legacy.cpu_throttle = None;
        assert!(journal.inspect(&legacy).is_err());
    }

    #[test]
    fn expired_automatic_cpu_caps_restore_exact_prior_bandwidth_once() {
        for (before_quota, before_period) in [(-1, 100_000), (100_000, 200_000)] {
            for status in [
                ReversalStatus::Prepared,
                ReversalStatus::Applied,
                ReversalStatus::Verified,
                ReversalStatus::Failed,
            ] {
                let directory = tempfile::tempdir().unwrap();
                let journal = journal(directory.path());
                let (action, record) =
                    leased_cpu_throttle(&journal, before_quota, before_period, status);
                let expires = record.freeze_lease.as_ref().unwrap().expires_boottime_ms;
                let expired = freeze_clock(expires);
                let control = directory.path().join("control");
                fs::create_dir(&control).unwrap();
                fs::write(control.join("cpu.max"), "25000 100000").unwrap();
                let early = recover_expired_freezes_with(
                    &journal.sessions_root,
                    None,
                    &freeze_clock(expires - 1),
                    &FreezeRecoveryLimits::default(),
                    |_, _, _, _, _| panic!("an automatic CPU cap cannot expire early"),
                )
                .unwrap();
                assert!(early.outcomes.is_empty());
                // Ordinary file fixtures exercise the real durable recovery and
                // conditional writer without pretending to be delegated cgroups.
                let report = recover_expired_freezes_with(
                    &journal.sessions_root,
                    None,
                    &expired,
                    &FreezeRecoveryLimits::default(),
                    |journal, action, attempt, clock, deadline| {
                        journal.restore_before_with(
                            action,
                            Some(attempt),
                            Some((clock, deadline)),
                            |record, deadline| {
                                let ReversalOperation::CgroupV2 {
                                    before, applied, ..
                                } = &record.operation
                                else {
                                    unreachable!()
                                };
                                restore_control_before(
                                    &control,
                                    before,
                                    applied,
                                    0,
                                    true,
                                    deadline,
                                    || Ok(()),
                                )
                            },
                        )
                    },
                )
                .unwrap();
                assert!(report.errors.is_empty(), "{:?}", report.errors);
                assert_eq!(report.candidates.len(), 1);
                assert_eq!(report.outcomes.len(), 1);
                let outcome = report.outcomes[0].outcome.as_ref().unwrap();
                assert_eq!(outcome.status, RestorationStatus::Restored);
                assert_eq!(outcome.changed, Some(true));
                let before = ReversalValue::CpuMax {
                    quota_us: before_quota,
                    period_us: before_period,
                };
                assert_eq!(read_control(&control, &before).unwrap(), before);
                assert_eq!(
                    journal.inspect(&action).unwrap()[0]
                        .freeze_lease
                        .as_ref()
                        .unwrap()
                        .recovery_attempts,
                    1
                );
                fs::write(control.join("cpu.max"), "17000 100000").unwrap();
                let repeat = recover_expired_freezes_with(
                    &journal.sessions_root,
                    None,
                    &expired,
                    &FreezeRecoveryLimits::default(),
                    |_, _, _, _, _| panic!("restored CPU receipt cannot authorize another write"),
                )
                .unwrap();
                assert!(repeat.candidates.is_empty());
                assert!(repeat.outcomes.is_empty());
                assert_eq!(
                    fs::read_to_string(control.join("cpu.max")).unwrap(),
                    "17000 100000"
                );
            }
        }
    }

    #[test]
    fn expired_automatic_cpu_caps_preserve_external_values_and_newer_owners() {
        for newer_owner in [false, true] {
            let directory = tempfile::tempdir().unwrap();
            let journal = journal(directory.path());
            let (action, record) =
                leased_cpu_throttle(&journal, -1, 100_000, ReversalStatus::Verified);
            let expired = freeze_clock(record.freeze_lease.as_ref().unwrap().expires_boottime_ms);
            let control = directory.path().join("control");
            fs::create_dir(&control).unwrap();
            let unchanged = if newer_owner {
                "25000 100000"
            } else {
                "17000 100000"
            };
            fs::write(control.join("cpu.max"), unchanged).unwrap();
            if newer_owner {
                let mut later = action.clone();
                later.action_id = "later-cpu-owner".into();
                journal
                    .insert(&later, record.operation.clone(), ReversalStatus::Applied)
                    .unwrap();
            }
            let report = recover_expired_freezes_with(
                &journal.sessions_root,
                None,
                &expired,
                &FreezeRecoveryLimits::default(),
                |journal, action, attempt, clock, deadline| {
                    journal.restore_before_with(
                        action,
                        Some(attempt),
                        Some((clock, deadline)),
                        |record, _| {
                            assert!(
                                !newer_owner,
                                "newer receipt must block before controller access"
                            );
                            restore_record_at(record, &control, || Ok(()))
                        },
                    )
                },
            )
            .unwrap();
            assert!(report.errors.is_empty(), "{:?}", report.errors);
            assert_eq!(report.outcomes.len(), 1);
            assert_eq!(
                report.outcomes[0].outcome.as_ref().unwrap().status,
                RestorationStatus::Failed
            );
            assert_eq!(
                fs::read_to_string(control.join("cpu.max")).unwrap(),
                unchanged
            );
            let retained = journal.inspect(&action).unwrap();
            assert!(retained[0].has_unresolved_control());
            assert!(!freeze_lease_due(&retained[0], &expired).unwrap());
        }
    }

    fn leased_memory_cap(
        journal: &ReversalJournal,
        original: Option<u64>,
        status: ReversalStatus,
    ) -> (PlanAction, ReversalRecord) {
        let mut action = action(Action::CapMemory);
        let before = ReversalValue::MemoryHigh {
            limit_bytes: original,
        };
        let applied = ReversalValue::MemoryHigh {
            limit_bytes: Some(180 * 1024 * 1024),
        };
        assert!(owns_automatic_cgroup_recovery(
            action.action,
            &before,
            &applied,
        ));
        let operation = operation(before, applied);
        let ReversalOperation::CgroupV2 { scope, .. } = &operation else {
            unreachable!()
        };
        action.memory_cap = Some(super::super::memory_cap::MemoryCapPlan {
            target: action.target.clone(),
            scope: scope.clone(),
            limit_bytes: 180 * 1024 * 1024,
            observed_high_bytes: original,
            observed_current_bytes: 200 * 1024 * 1024,
            observed_low_bytes: 0,
            observed_min_bytes: 0,
            page_size_bytes: 4096,
        });
        let lease = freeze_clock(1000)
            .lease(&action, &journal.plan_sha256)
            .unwrap();
        let record = journal
            .insert_with_lease(&action, operation, status, Some(lease))
            .unwrap();
        (action, record)
    }

    #[test]
    fn prewrite_refusal_never_owns_an_external_cap_but_readback_failure_remains_pending() {
        use super::super::memory_cap::{apply_at, read_high};

        for external_write in [true, false] {
            let temp = tempfile::tempdir().unwrap();
            let journal = journal(temp.path());
            let (action, record) = leased_memory_cap(&journal, None, ReversalStatus::Prepared);
            let plan = action.memory_cap.as_ref().unwrap();
            let controller = temp.path().join("fixture");
            fs::create_dir(&controller).unwrap();
            for (file, value) in [
                ("memory.high", "max".to_string()),
                ("memory.current", plan.observed_current_bytes.to_string()),
                ("memory.low", "0".to_string()),
                ("memory.min", "0".to_string()),
            ] {
                fs::write(controller.join(file), value).unwrap();
            }
            let receipt = PreparedReversal {
                journal: Arc::clone(&journal),
                attempt_id: record.attempt_id.clone(),
            };
            let expired = freeze_clock(record.freeze_lease.as_ref().unwrap().expires_boottime_ms);
            let result = apply_at(
                &controller,
                plan,
                || {
                    // In the second case the writer runs, then readback is interrupted.
                    if !external_write && read_high(&controller)? == Some(plan.limit_bytes) {
                        return Err(ActionError::Timeout);
                    }
                    Ok(())
                },
                || Ok(()),
                || {
                    if external_write {
                        // A different owner chose the exact requested cap after
                        // receipt preparation but before our final comparison.
                        fs::write(controller.join("memory.high"), plan.limit_bytes.to_string())
                            .unwrap();
                    }
                    Ok(Some(receipt))
                },
            );
            assert!(result.is_err());
            assert_eq!(read_high(&controller).unwrap(), Some(plan.limit_bytes));
            let saved = journal.inspect(&action).unwrap().remove(0);
            if external_write {
                assert_eq!(saved.status, ReversalStatus::NotApplied);
                assert!(saved.freeze_lease.is_none());
                assert!(!freeze_lease_due(&saved, &expired).unwrap());
                assert!(!saved.has_unresolved_control());
                journal.check_retry(&action).unwrap();
                assert!(matches!(
                    journal.observe_recorded_postcondition(&action).unwrap(),
                    Some(crate::verify::ActionPostcondition::NotSatisfied { .. })
                ));
                assert!(journal
                    .restore_before_with(&action, Some(&saved.attempt_id), None, |_, _| {
                        panic!("a pre-write refusal cannot restore the independent cap")
                    })
                    .is_err());
                assert!(journal
                    .restore_plan(std::slice::from_ref(&action))
                    .unwrap()
                    .restorations
                    .is_empty());
                assert_eq!(read_high(&controller).unwrap(), Some(plan.limit_bytes));
            } else {
                assert_eq!(saved.status, ReversalStatus::Failed);
                assert!(saved.has_unresolved_control());
                assert!(freeze_lease_due(&saved, &expired).unwrap());
                assert!(journal.check_retry(&action).is_err());
            }
        }
    }

    #[test]
    fn memory_cap_leases_require_owned_reductions_and_preserve_legacy_undo() {
        let directory = tempfile::tempdir().unwrap();
        let journal = journal(directory.path());
        let (action, record) = leased_memory_cap(&journal, None, ReversalStatus::Prepared);
        let expired = freeze_clock(record.freeze_lease.as_ref().unwrap().expires_boottime_ms);
        assert!(!freeze_lease_due(&record, &freeze_clock(expired.boottime_ms - 1)).unwrap());
        assert!(freeze_lease_due(&record, &expired).unwrap());
        let mut rebooted = expired.clone();
        rebooted.boot_id = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee".into();
        assert!(!freeze_lease_due(&record, &rebooted).unwrap());
        let mut other_namespace = expired.clone();
        other_namespace.time_namespace_inode += 1;
        assert!(freeze_lease_due(&record, &other_namespace).is_err());

        let applied = ReversalValue::MemoryHigh {
            limit_bytes: Some(180 * 1024 * 1024),
        };
        for original in [Some(180 * 1024 * 1024), Some(170 * 1024 * 1024)] {
            assert!(!owns_automatic_cgroup_recovery(
                Action::CapMemory,
                &ReversalValue::MemoryHigh {
                    limit_bytes: original,
                },
                &applied,
            ));
        }
        assert!(!owns_automatic_cgroup_recovery(
            Action::Throttle,
            &ReversalValue::MemoryHigh { limit_bytes: None },
            &applied,
        ));
        for limit in [None, Some(0)] {
            assert!(!owns_automatic_cgroup_recovery(
                Action::CapMemory,
                &ReversalValue::MemoryHigh { limit_bytes: None },
                &ReversalValue::MemoryHigh { limit_bytes: limit },
            ));
        }

        for changed in ["snapshot", "limit", "plan"] {
            let mut altered = record.clone();
            match changed {
                "snapshot" => {
                    altered.freeze_lease.as_mut().unwrap().approved_action.order += 1;
                }
                "limit" => altered.memory_cap.as_mut().unwrap().limit_bytes -= 4096,
                _ => altered.plan_sha256 = "b".repeat(64),
            }
            assert!(validate_record(&altered).is_err(), "{changed}");
        }
        let mut legacy = serde_json::to_value(&record).unwrap();
        legacy.as_object_mut().unwrap().remove("freeze_lease");
        let legacy: ReversalRecord = serde_json::from_value(legacy).unwrap();
        validate_record(&legacy).unwrap();
        legacy.check_action(&action).unwrap();
        assert!(!freeze_lease_due(&legacy, &expired).unwrap());
    }

    #[test]
    fn expired_memory_caps_restore_the_original_limit_once_from_durable_receipts() {
        for original in [None, Some(200 * 1024 * 1024)] {
            for status in [
                ReversalStatus::Prepared,
                ReversalStatus::Applied,
                ReversalStatus::Verified,
                ReversalStatus::Failed,
            ] {
                let directory = tempfile::tempdir().unwrap();
                let journal = journal(directory.path());
                let (action, record) = leased_memory_cap(&journal, original, status);
                let expires = record.freeze_lease.as_ref().unwrap().expires_boottime_ms;
                let expired = freeze_clock(expires);
                let saved = journal.inspect(&action).unwrap();
                assert_eq!(saved[0].status, status);
                assert!(saved[0].freeze_lease.is_some());

                // These are real ordinary files, not a claim of kernel cgroup
                // delegation. Exercise the actual journal and conditional writer.
                let control = directory.path().join("control");
                fs::create_dir(&control).unwrap();
                fs::write(control.join("memory.high"), (180 * 1024 * 1024).to_string()).unwrap();
                fs::write(control.join("memory.low"), "0\n").unwrap();
                fs::write(control.join("memory.min"), "0\n").unwrap();
                fs::write(control.join("memory.max"), "300000000\n").unwrap();
                let decision = journal
                    .directory()
                    .parent()
                    .unwrap()
                    .parent()
                    .unwrap()
                    .join("decision");
                fs::create_dir(&decision).unwrap();
                fs::write(decision.join("plan.json"), "a later unrelated plan").unwrap();

                let early = recover_expired_freezes_with(
                    &journal.sessions_root,
                    None,
                    &freeze_clock(expires - 1),
                    &FreezeRecoveryLimits::default(),
                    |_, _, _, _, _| panic!("a memory cap cannot expire early"),
                )
                .unwrap();
                assert!(early.outcomes.is_empty());
                let report = recover_expired_freezes_with(
                    &journal.sessions_root,
                    None,
                    &expired,
                    &FreezeRecoveryLimits::default(),
                    |journal, action, attempt, clock, deadline| {
                        journal.restore_before_with(
                            action,
                            Some(attempt),
                            Some((clock, deadline)),
                            |record, deadline| {
                                let ReversalOperation::CgroupV2 {
                                    before, applied, ..
                                } = &record.operation
                                else {
                                    unreachable!()
                                };
                                restore_control_before(
                                    &control,
                                    before,
                                    applied,
                                    0,
                                    true,
                                    deadline,
                                    || Ok(()),
                                )
                            },
                        )
                    },
                )
                .unwrap();
                assert!(report.errors.is_empty(), "{:?}", report.errors);
                assert_eq!(report.candidates.len(), 1);
                assert_eq!(report.outcomes.len(), 1);
                let outcome = report.outcomes[0].outcome.as_ref().unwrap();
                assert_eq!(outcome.status, RestorationStatus::Restored);
                assert_eq!(outcome.changed, Some(true));
                let original = ReversalValue::MemoryHigh {
                    limit_bytes: original,
                };
                assert_eq!(read_control(&control, &original).unwrap(), original);
                assert_eq!(
                    fs::read_to_string(control.join("memory.max")).unwrap(),
                    "300000000\n"
                );
                let retained = journal.inspect(&action).unwrap();
                assert_eq!(retained[0].restorations[0].restore_id, outcome.restore_id);
                assert_eq!(
                    retained[0].freeze_lease.as_ref().unwrap().recovery_attempts,
                    1
                );

                fs::write(control.join("memory.high"), "123456789\n").unwrap();
                let repeat = recover_expired_freezes_with(
                    &journal.sessions_root,
                    None,
                    &expired,
                    &FreezeRecoveryLimits::default(),
                    |_, _, _, _, _| panic!("restored memory cap cannot authorize another write"),
                )
                .unwrap();
                assert!(repeat.candidates.is_empty());
                assert!(repeat.outcomes.is_empty());
                assert_eq!(
                    fs::read_to_string(control.join("memory.high")).unwrap(),
                    "123456789\n"
                );
            }
        }
    }

    #[test]
    fn expired_memory_caps_preserve_external_limits_protection_and_newer_owners() {
        for conflict in ["limit", "protection", "newer_owner"] {
            let directory = tempfile::tempdir().unwrap();
            let journal = journal(directory.path());
            let (action, record) =
                leased_memory_cap(&journal, Some(200 * 1024 * 1024), ReversalStatus::Verified);
            let expired = freeze_clock(record.freeze_lease.as_ref().unwrap().expires_boottime_ms);
            let control = directory.path().join("control");
            fs::create_dir(&control).unwrap();
            fs::write(control.join("memory.high"), (180 * 1024 * 1024).to_string()).unwrap();
            fs::write(control.join("memory.low"), "0\n").unwrap();
            fs::write(control.join("memory.min"), "0\n").unwrap();
            match conflict {
                "limit" => fs::write(control.join("memory.high"), "123456789\n").unwrap(),
                "protection" => fs::write(control.join("memory.low"), "250000000\n").unwrap(),
                _ => {
                    let mut later = action.clone();
                    later.action_id = "later-memory-owner".into();
                    journal
                        .insert(&later, record.operation.clone(), ReversalStatus::Applied)
                        .unwrap();
                }
            }
            let unchanged = fs::read_to_string(control.join("memory.high")).unwrap();
            let report = recover_expired_freezes_with(
                &journal.sessions_root,
                None,
                &expired,
                &FreezeRecoveryLimits::default(),
                |journal, action, attempt, clock, deadline| {
                    journal.restore_before_with(
                        action,
                        Some(attempt),
                        Some((clock, deadline)),
                        |record, _| {
                            assert_ne!(conflict, "newer_owner");
                            restore_record_at(record, &control, || Ok(()))
                        },
                    )
                },
            )
            .unwrap();
            assert!(report.errors.is_empty(), "{:?}", report.errors);
            assert_eq!(report.outcomes.len(), 1, "{conflict}");
            assert_eq!(
                report.outcomes[0].outcome.as_ref().unwrap().status,
                RestorationStatus::Failed,
                "{conflict}"
            );
            assert_eq!(
                fs::read_to_string(control.join("memory.high")).unwrap(),
                unchanged
            );
            let retained = journal.inspect(&action).unwrap();
            assert_eq!(retained[0].restorations.len(), 1);
            assert!(retained[0].has_unresolved_control());
            assert!(!freeze_lease_due(&retained[0], &expired).unwrap());
        }
    }

    #[test]
    fn recovery_inventory_lists_all_leased_controls_without_writing_or_consuming_attempts() {
        let directory = tempfile::tempdir().unwrap();
        let sessions = directory.path().join("sessions");
        let freeze = journal_in_sessions(&sessions, "pt-20261108-120000-aaaa");
        let (_, frozen) = leased_freeze(&freeze, 123, ReversalStatus::Verified);
        let pause = journal_in_sessions(&sessions, "pt-20261108-120000-bbbb");
        let (_, paused) = leased_pause(&pause);
        let memory = journal_in_sessions(&sessions, "pt-20261108-120000-cccc");
        let (_, capped) = leased_memory_cap(&memory, None, ReversalStatus::Failed);
        let legacy = journal_in_sessions(&sessions, "pt-20261108-120000-dddd");
        let (_, mut legacy_record) = leased_freeze(&legacy, 124, ReversalStatus::Verified);
        legacy_record.freeze_lease = None;
        let legacy_directory = JournalDirectory::open(legacy.directory(), false)
            .unwrap()
            .unwrap();
        legacy
            .write_record(&legacy_directory, &legacy_record, false)
            .unwrap();
        let paths = [
            freeze
                .directory()
                .join(format!("{}.json", frozen.attempt_id)),
            pause
                .directory()
                .join(format!("{}.json", paused.attempt_id)),
            memory
                .directory()
                .join(format!("{}.json", capped.attempt_id)),
            legacy
                .directory()
                .join(format!("{}.json", legacy_record.attempt_id)),
        ];
        let before: Vec<_> = paths.iter().map(|path| fs::read(path).unwrap()).collect();
        let expires = frozen.freeze_lease.as_ref().unwrap().expires_boottime_ms;
        let limits = FreezeRecoveryLimits {
            // Inspection has no execution budget to spend.
            actions: 0,
            ..FreezeRecoveryLimits::default()
        };
        let waiting =
            inspect_recovery_leases_with(&sessions, None, &freeze_clock(expires - 1), &limits)
                .unwrap();
        assert_eq!(waiting.leases.len(), 3);
        assert!(waiting
            .leases
            .iter()
            .all(|lease| lease.state == RecoveryLeaseState::Waiting));
        assert!(waiting.scan.candidates.is_empty());
        assert!(waiting.scan.outcomes.is_empty());
        assert!(!waiting.scan.budget_exhausted);
        assert_eq!(waiting.scan.receipts_inspected, 4);

        let due =
            inspect_recovery_leases_with(&sessions, None, &freeze_clock(expires), &limits).unwrap();
        assert_eq!(due.leases.len(), 3);
        assert_eq!(due.scan.candidates.len(), 3);
        assert!(due.scan.outcomes.is_empty());
        assert!(due.scan.errors.is_empty());
        assert!(due.leases.iter().all(|lease| {
            lease.state == RecoveryLeaseState::Due
                && lease.recovery_attempts == 0
                && lease.last_recovery_boottime_ms.is_none()
        }));
        assert_eq!(
            due.leases
                .iter()
                .map(|lease| lease.action)
                .collect::<Vec<_>>(),
            vec![Action::Freeze, Action::Pause, Action::CapMemory]
        );
        let after: Vec<_> = paths.iter().map(|path| fs::read(path).unwrap()).collect();
        assert_eq!(before, after, "inspection must retain exact receipt bytes");
        assert!(!sessions
            .parent()
            .unwrap()
            .join("freeze_recovery_cursor.json")
            .exists());
    }

    #[test]
    fn recovery_inventory_distinguishes_restored_backoff_prior_boot_and_blocked_leases() {
        let directory = tempfile::tempdir().unwrap();
        let journal = journal(directory.path());
        let (action, original) = leased_freeze(&journal, 123, ReversalStatus::Verified);
        let expired = freeze_clock(original.freeze_lease.as_ref().unwrap().expires_boottime_ms);
        let outcome = journal
            .restore_before_with(
                &action,
                Some(&original.attempt_id),
                Some((&expired, Instant::now() + Duration::from_secs(2))),
                |_, _| Err(failed("fixture target is unavailable")),
            )
            .unwrap();
        assert_eq!(outcome.status, RestorationStatus::Failed);
        let before = fs::read(
            journal
                .directory()
                .join(format!("{}.json", original.attempt_id)),
        )
        .unwrap();
        let report = inspect_recovery_leases_with(
            &journal.sessions_root,
            None,
            &expired,
            &FreezeRecoveryLimits::default(),
        )
        .unwrap();
        assert_eq!(report.leases[0].state, RecoveryLeaseState::RetryBackoff);
        assert_eq!(report.leases[0].recovery_attempts, 1);
        assert!(report.scan.outcomes.is_empty());

        let mut record = journal.inspect(&action).unwrap().remove(0);
        let mut rebooted = expired.clone();
        rebooted.boot_id = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee".into();
        assert_eq!(
            inspect_lease(&record, &rebooted, &freeze_lease_due(&record, &rebooted))
                .unwrap()
                .state,
            RecoveryLeaseState::PreviousBoot
        );
        let mut other_namespace = expired.clone();
        other_namespace.time_namespace_inode += 1;
        let blocked = inspect_lease(
            &record,
            &other_namespace,
            &freeze_lease_due(&record, &other_namespace),
        )
        .unwrap();
        assert_eq!(blocked.state, RecoveryLeaseState::Blocked);
        assert!(blocked.reason.unwrap().contains("time namespace"));
        record.restorations.push(restored_outcome(&record));
        assert_eq!(
            inspect_lease(&record, &expired, &freeze_lease_due(&record, &expired))
                .unwrap()
                .state,
            RecoveryLeaseState::Restored
        );
        assert_eq!(
            before,
            fs::read(
                journal
                    .directory()
                    .join(format!("{}.json", original.attempt_id))
            )
            .unwrap()
        );
    }

    #[test]
    fn recovery_inventory_bounds_pages_reports_corruption_and_creates_nothing_when_absent() {
        let directory = tempfile::tempdir().unwrap();
        let sessions = directory.path().join("sessions");
        let empty = inspect_recovery_leases(&sessions, None).unwrap();
        assert!(empty.leases.is_empty());
        assert!(!sessions.exists());
        for (name, pid) in [("first", 123), ("second", 124), ("third", 125)] {
            let journal = journal_in_sessions(&sessions, name);
            leased_freeze(&journal, pid, ReversalStatus::Verified);
        }
        let clock = freeze_clock(1000 + DEFAULT_FREEZE_TTL_SECS * 1000);
        let limits = FreezeRecoveryLimits {
            sessions: 1,
            ..FreezeRecoveryLimits::default()
        };
        let first = inspect_recovery_leases_with(&sessions, None, &clock, &limits).unwrap();
        assert_eq!(first.leases[0].session_id, "first");
        assert!(first.scan.budget_exhausted);
        assert_eq!(first.scan.next_session.as_deref(), Some("first"));
        let second = inspect_recovery_leases_with(
            &sessions,
            first.scan.next_session.as_deref(),
            &clock,
            &limits,
        )
        .unwrap();
        assert_eq!(second.leases[0].session_id, "second");
        assert!(second.scan.outcomes.is_empty());
        let third = inspect_recovery_leases_with(
            &sessions,
            second.scan.next_session.as_deref(),
            &clock,
            &limits,
        )
        .unwrap();
        assert_eq!(third.leases[0].session_id, "third");
        assert!(!third.scan.budget_exhausted);
        assert!(third.scan.next_session.is_none());
        let end = inspect_recovery_leases_with(&sessions, Some("third"), &clock, &limits).unwrap();
        assert!(end.leases.is_empty());
        assert!(end.scan.next_session.is_none());
        assert!(!end.scan.budget_exhausted);
        let damaged = journal_in_sessions(&sessions, "third");
        let path = fs::read_dir(damaged.directory())
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        fs::write(&path, b"corrupt retained receipt").unwrap();
        let corrupt = inspect_recovery_leases_with(
            &sessions,
            second.scan.next_session.as_deref(),
            &clock,
            &limits,
        )
        .unwrap();
        assert!(corrupt.leases.is_empty());
        assert!(!corrupt.scan.errors.is_empty());
        assert_eq!(
            fs::read(&path).unwrap(),
            b"corrupt retained receipt".to_vec()
        );
        assert!(corrupt.scan.outcomes.is_empty());
    }

    #[test]
    fn recovery_pages_retry_a_partially_restored_session_without_skipping_controls() {
        for with_previous_session in [false, true] {
            let directory = tempfile::tempdir().unwrap();
            let sessions = directory.path().join("sessions");
            if with_previous_session {
                // A session without a journal is still a completed scan entry.
                journal_in_sessions(&sessions, "a-completed");
            }
            let journal = journal_in_sessions(&sessions, "b-pending");
            leased_freeze(&journal, 123, ReversalStatus::Verified);
            leased_freeze(&journal, 124, ReversalStatus::Verified);
            let clock = freeze_clock(1000 + DEFAULT_FREEZE_TTL_SECS * 1000);
            let limits = FreezeRecoveryLimits {
                actions: 1,
                ..FreezeRecoveryLimits::default()
            };
            let mut restore = |journal: &ReversalJournal,
                               action: &PlanAction,
                               attempt_id: &str,
                               clock: &FreezeRecoveryClock,
                               deadline: Instant| {
                // Persist truthful failed attempts/backoff without pretending
                // that this filesystem fixture restored a kernel control.
                journal.restore_before_with(
                    action,
                    Some(attempt_id),
                    Some((clock, deadline)),
                    |_, _| Err(failed("fixture target is unavailable")),
                )
            };
            let first = scan_recovery_leases_with(
                &sessions,
                None,
                &clock,
                &limits,
                false,
                Some(&mut restore),
                None,
            )
            .unwrap();
            assert!(first.budget_exhausted);
            assert_eq!(
                first.next_session.as_deref(),
                with_previous_session.then_some("a-completed")
            );
            assert_eq!(first.outcomes.len(), 1);
            assert_eq!(
                first.outcomes[0].outcome.as_ref().unwrap().status,
                RestorationStatus::Failed
            );
            let second = scan_recovery_leases_with(
                &sessions,
                first.next_session.as_deref(),
                &clock,
                &limits,
                false,
                Some(&mut restore),
                None,
            )
            .unwrap();
            assert!(!second.budget_exhausted);
            assert!(second.next_session.is_none());
            assert_eq!(second.outcomes.len(), 1);
            assert_ne!(first.outcomes[0].attempt_id, second.outcomes[0].attempt_id);
            let inventory = inspect_recovery_leases_with(
                &sessions,
                None,
                &clock,
                &FreezeRecoveryLimits::default(),
            )
            .unwrap();
            assert_eq!(inventory.leases.len(), 2);
            assert!(inventory.leases.iter().all(|lease| {
                lease.state == RecoveryLeaseState::RetryBackoff && lease.recovery_attempts == 1
            }));
        }
    }

    #[test]
    fn recovery_inventory_retains_cursor_before_a_partially_read_session() {
        for with_previous_session in [false, true] {
            let directory = tempfile::tempdir().unwrap();
            let sessions = directory.path().join("sessions");
            if with_previous_session {
                journal_in_sessions(&sessions, "a-completed");
            }
            let journal = journal_in_sessions(&sessions, "b-pending");
            leased_freeze(&journal, 123, ReversalStatus::Verified);
            leased_freeze(&journal, 124, ReversalStatus::Verified);
            let clock = freeze_clock(1000 + DEFAULT_FREEZE_TTL_SECS * 1000);
            let limited = FreezeRecoveryLimits {
                receipts: 1,
                ..FreezeRecoveryLimits::default()
            };
            let partial = inspect_recovery_leases_with(&sessions, None, &clock, &limited).unwrap();
            assert!(partial.scan.budget_exhausted);
            assert_eq!(
                partial.scan.next_session.as_deref(),
                with_previous_session.then_some("a-completed")
            );
            assert!(partial.leases.is_empty());
            assert!(partial.scan.outcomes.is_empty());
            let complete = inspect_recovery_leases_with(
                &sessions,
                partial.scan.next_session.as_deref(),
                &clock,
                &FreezeRecoveryLimits::default(),
            )
            .unwrap();
            assert_eq!(complete.leases.len(), 2);
            assert!(complete
                .leases
                .iter()
                .all(|lease| lease.recovery_attempts == 0));
            assert!(!complete.scan.budget_exhausted);
            assert!(complete.scan.next_session.is_none());
        }
    }

    #[test]
    fn memory_high_receipts_bind_the_exact_reviewed_limit_and_scope() {
        let temp = tempfile::tempdir().unwrap();
        let journal = journal(temp.path());
        let mut action = action(Action::CapMemory);
        let before = ReversalValue::MemoryHigh { limit_bytes: None };
        let applied = ReversalValue::MemoryHigh {
            limit_bytes: Some(180 * 1024 * 1024),
        };
        let operation = operation(before, applied);
        let ReversalOperation::CgroupV2 { scope, .. } = &operation else {
            unreachable!()
        };
        action.memory_cap = Some(super::super::memory_cap::MemoryCapPlan {
            target: action.target.clone(),
            scope: scope.clone(),
            limit_bytes: 180 * 1024 * 1024,
            observed_high_bytes: None,
            observed_current_bytes: 200 * 1024 * 1024,
            observed_low_bytes: 0,
            observed_min_bytes: 0,
            page_size_bytes: 4096,
        });
        let record = journal
            .insert(&action, operation, ReversalStatus::Verified)
            .unwrap();
        assert_eq!(
            journal.inspect(&action).unwrap()[0].memory_cap,
            action.memory_cap
        );
        record.check_action(&action).unwrap();
        let mut changed_action = action.clone();
        changed_action.memory_cap.as_mut().unwrap().limit_bytes += 4096;
        assert!(record.check_action(&changed_action).is_err());
        for changed in ["missing", "cap", "scope", "before", "action"] {
            let mut changed_record = record.clone();
            match changed {
                "missing" => changed_record.memory_cap = None,
                "cap" => changed_record.memory_cap.as_mut().unwrap().limit_bytes -= 4096,
                "scope" => changed_record.memory_cap.as_mut().unwrap().scope.inode += 1,
                "before" => {
                    if let ReversalOperation::CgroupV2 { before, .. } =
                        &mut changed_record.operation
                    {
                        *before = ReversalValue::MemoryHigh {
                            limit_bytes: Some(190 * 1024 * 1024),
                        };
                    }
                }
                _ => changed_record.action = Action::Throttle,
            }
            assert!(validate_record(&changed_record).is_err(), "{changed}");
        }
    }

    #[test]
    fn memory_high_undo_restores_exact_limits_without_touching_hard_limits() {
        for original in [None, Some(200 * 1024 * 1024)] {
            let directory = tempfile::tempdir().unwrap();
            let before = ReversalValue::MemoryHigh {
                limit_bytes: original,
            };
            let applied = ReversalValue::MemoryHigh {
                limit_bytes: Some(180 * 1024 * 1024),
            };
            fs::write(directory.path().join("memory.high"), applied.contents()).unwrap();
            fs::write(directory.path().join("memory.low"), "0\n").unwrap();
            fs::write(directory.path().join("memory.min"), "0\n").unwrap();
            fs::write(directory.path().join("memory.max"), "250000000\n").unwrap();
            assert!(
                restore_control_at(directory.path(), &before, &applied, 0, true, || Ok(()))
                    .unwrap()
            );
            assert_eq!(read_control(directory.path(), &before).unwrap(), before);
            assert!(
                !restore_control_at(directory.path(), &before, &applied, 0, false, || Ok(()))
                    .unwrap()
            );
            assert!(observe_control_at(directory.path(), &before, || Ok(())).unwrap());
            assert_eq!(
                fs::read_to_string(directory.path().join("memory.max")).unwrap(),
                "250000000\n"
            );
        }
    }

    #[test]
    fn memory_high_undo_refuses_intervening_changes_and_new_protection() {
        let directory = tempfile::tempdir().unwrap();
        let before = ReversalValue::MemoryHigh {
            limit_bytes: Some(200 * 1024 * 1024),
        };
        let applied = ReversalValue::MemoryHigh {
            limit_bytes: Some(180 * 1024 * 1024),
        };
        let high = directory.path().join("memory.high");
        fs::write(directory.path().join("memory.low"), "0\n").unwrap();
        fs::write(directory.path().join("memory.min"), "0\n").unwrap();
        for external in ["max\n", "123456789\n", "broken\n"] {
            fs::write(&high, external).unwrap();
            assert!(
                restore_control_at(directory.path(), &before, &applied, 0, true, || Ok(()))
                    .is_err()
            );
            assert_eq!(fs::read_to_string(&high).unwrap(), external);
        }
        fs::write(&high, applied.contents()).unwrap();
        fs::write(directory.path().join("memory.low"), "250000000\n").unwrap();
        assert!(
            restore_control_at(directory.path(), &before, &applied, 0, true, || Ok(())).is_err()
        );
        assert_eq!(read_control(directory.path(), &applied).unwrap(), applied);
        fs::write(directory.path().join("memory.low"), "0\n").unwrap();
        assert!(
            restore_control_at(directory.path(), &before, &applied, 0, true, || Err(
                ActionError::IdentityMismatch
            ))
            .is_err()
        );
        assert_eq!(read_control(directory.path(), &applied).unwrap(), applied);
    }

    #[test]
    fn renice_receipts_preserve_exact_identity_and_per_thread_priorities() {
        let directory = tempfile::tempdir().unwrap();
        let journal = journal(directory.path());
        let mut action = action(Action::Renice);
        action.target.pgid = Some(101);
        action.target.sid = Some(102);
        let operation = renice_operation(&action);
        let record = journal
            .insert(&action, operation.clone(), ReversalStatus::Prepared)
            .unwrap();
        let reopened = ReversalJournal::new(
            journal.directory().parent().unwrap(),
            &journal.session_id,
            &journal.plan_sha256,
            &journal.sessions_root,
        )
        .unwrap();
        let saved = reopened.inspect(&action).unwrap();
        assert_eq!(saved.len(), 1);
        assert_eq!(saved[0].operation, operation);
        assert_eq!(saved[0].target, action.target);
        assert_eq!(saved[0].attempt_id, record.attempt_id);
        assert_eq!(saved[0].status, ReversalStatus::Prepared);
        for changed in ["pid", "birth", "uid", "pgid", "sid", "action"] {
            let mut changed_action = action.clone();
            match changed {
                "pid" => changed_action.target.pid.0 += 1,
                "birth" => {
                    changed_action.target.start_id = pt_common::StartId::from_linux(BOOT, 457, 123)
                }
                "uid" => changed_action.target.uid += 1,
                "pgid" => changed_action.target.pgid = Some(999),
                "sid" => changed_action.target.sid = Some(999),
                "action" => changed_action.action = Action::Pause,
                _ => unreachable!(),
            }
            assert!(reopened.inspect(&changed_action).is_err(), "{changed}");
        }
    }

    #[test]
    fn renice_receipts_refuse_unbound_duplicate_and_priority_raising_states() {
        let directory = tempfile::tempdir().unwrap();
        let journal = journal(directory.path());
        let action = action(Action::Renice);
        for changed in [
            "identity",
            "birth",
            "uid",
            "leader",
            "duplicate",
            "raise",
            "namespace",
        ] {
            let mut operation = renice_operation(&action);
            let ReversalOperation::Renice {
                metadata,
                pid_namespace_inode,
                ..
            } = &mut operation
            else {
                unreachable!();
            };
            match changed {
                "identity" => metadata.identity = None,
                "birth" => metadata.threads[0].start_ticks += 1,
                "uid" => metadata.threads[0].uid += 1,
                "leader" => metadata.applied_nice += 1,
                "duplicate" => metadata.threads.push(metadata.threads[0].clone()),
                "raise" => metadata.threads[0].applied_nice = -1,
                "namespace" => *pid_namespace_inode = 0,
                _ => unreachable!(),
            }
            assert!(
                journal
                    .insert(&action, operation, ReversalStatus::Prepared)
                    .is_err(),
                "{changed}"
            );
            assert!(journal.inspect(&action).unwrap().is_empty());
        }
    }

    #[test]
    fn renice_control_ownership_blocks_cross_session_and_unjournaled_changes() {
        let directory = tempfile::tempdir().unwrap();
        let sessions = directory.path().join("sessions");
        let first = journal_in_sessions(&sessions, "session-a");
        let second = journal_in_sessions(&sessions, "session-b");
        let action = action(Action::Renice);
        let operation = renice_operation(&action);
        let mut record = first
            .insert(&action, operation.clone(), ReversalStatus::Verified)
            .unwrap();
        assert!(second
            .insert(&action, operation.clone(), ReversalStatus::Prepared)
            .is_err());
        assert!(refuse_other_session_owner(&sessions, &operation, None).is_err());
        let mut different = operation.clone();
        if let ReversalOperation::Renice { metadata, .. } = &mut different {
            metadata.identity.as_mut().unwrap().start_id =
                pt_common::StartId::from_linux(BOOT, 789, 123);
            metadata.threads[0].start_ticks = 789;
        }
        assert!(!operations_share_control(&operation, &different));
        assert!(!operations_share_control(&operation, &freeze_operation()));
        record.restorations.push(restored_outcome(&record));
        let stored = JournalDirectory::open(first.directory(), false)
            .unwrap()
            .unwrap();
        first.write_record(&stored, &record, false).unwrap();
        assert!(second
            .insert(&action, operation, ReversalStatus::Prepared)
            .is_ok());
    }

    struct OwnedReniceChild(std::process::Child);

    impl Drop for OwnedReniceChild {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn owned_renice_target() -> (OwnedReniceChild, PlanAction) {
        let child = OwnedReniceChild(
            std::process::Command::new("sleep")
                .arg("60")
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .expect("owned disposable process"),
        );
        let mut action = action(Action::Renice);
        action.target = super::super::dispatch::read_cgroup_identity(child.0.id())
            .expect("owned process full Linux identity");
        (child, action)
    }

    fn expired_live_pause_clock(record: &ReversalRecord) -> FreezeRecoveryClock {
        let mut clock = FreezeRecoveryClock::read().unwrap();
        clock.boottime_ms = record.freeze_lease.as_ref().unwrap().expires_boottime_ms;
        clock
    }

    #[test]
    fn expired_pause_recovery_resumes_an_owned_child_once_after_runner_exit() {
        use crate::action::{ActionRunner, SignalActionRunner};
        let (_child, mut action) = owned_renice_target();
        action.action = Action::Pause;
        let directory = tempfile::tempdir().unwrap();
        let journal = journal(directory.path());
        {
            let runner =
                SignalActionRunner::with_defaults().with_reversal_journal(Arc::clone(&journal));
            runner.execute(&action).unwrap();
            runner.verify(&action).unwrap();
        }
        let record = journal.inspect(&action).unwrap().remove(0);
        assert_eq!(record.status, ReversalStatus::Verified);
        let clock = expired_live_pause_clock(&record);
        let inventory = inspect_recovery_leases_with(
            &journal.sessions_root,
            None,
            &clock,
            &FreezeRecoveryLimits::default(),
        )
        .unwrap();
        assert_eq!(inventory.leases[0].state, RecoveryLeaseState::Due);
        assert!(inventory.scan.outcomes.is_empty());
        assert!(journal.inspect(&action).unwrap()[0].restorations.is_empty());
        assert_eq!(
            super::super::signal::signal_state(&action.target).unwrap(),
            'T',
            "inspecting an expired lease must not resume the owned child"
        );
        let mut early = clock.clone();
        early.boottime_ms -= 1;
        let report = recover_expired_freezes_with(
            &journal.sessions_root,
            None,
            &early,
            &FreezeRecoveryLimits::default(),
            |_, _, _, _, _| panic!("pause cannot expire early"),
        )
        .unwrap();
        assert!(report.errors.is_empty());
        assert!(report.candidates.is_empty());
        assert_eq!(
            super::super::signal::signal_state(&action.target).unwrap(),
            'T'
        );
        assert!(matches!(
            journal.restore_before(
                &action,
                Some(&record.attempt_id),
                Some((&clock, Instant::now())),
            ),
            Err(ActionError::Timeout)
        ));
        assert!(journal.inspect(&action).unwrap()[0].restorations.is_empty());
        assert_eq!(
            super::super::signal::signal_state(&action.target).unwrap(),
            'T'
        );

        let mut wrong_namespace = record.clone();
        if let ReversalOperation::SignalStop {
            pid_namespace_inode,
            ..
        } = &mut wrong_namespace.operation
        {
            *pid_namespace_inode += 1;
        }
        assert!(restore_live_before(
            &wrong_namespace,
            Some(Instant::now() + Duration::from_secs(1)),
        )
        .is_err());
        assert_eq!(
            super::super::signal::signal_state(&action.target).unwrap(),
            'T'
        );

        let report = recover_expired_freezes_with(
            &journal.sessions_root,
            None,
            &clock,
            &FreezeRecoveryLimits::default(),
            |journal, action, attempt, clock, deadline| {
                journal.restore_before(action, Some(attempt), Some((clock, deadline)))
            },
        )
        .unwrap();
        assert!(report.errors.is_empty());
        assert_eq!(report.candidates.len(), 1);
        assert_eq!(report.outcomes.len(), 1);
        let outcome = report.outcomes[0].outcome.as_ref().unwrap();
        assert_eq!(outcome.status, RestorationStatus::Restored);
        assert_eq!(outcome.changed, Some(true));
        assert!(
            !job_control_stopped(super::super::signal::signal_state(&action.target).unwrap())
                .unwrap()
        );
        let saved = journal.inspect(&action).unwrap().remove(0);
        assert_eq!(saved.restorations.len(), 1);
        assert_eq!(saved.restorations[0].restore_id, outcome.restore_id);
        assert_eq!(saved.freeze_lease.as_ref().unwrap().recovery_attempts, 1);

        // A later independent stop cannot inherit the completed lease.
        let external = SignalActionRunner::with_defaults();
        external.execute(&action).unwrap();
        external.verify(&action).unwrap();
        let repeated = recover_expired_freezes_with(
            &journal.sessions_root,
            None,
            &clock,
            &FreezeRecoveryLimits::default(),
            |_, _, _, _, _| panic!("settled pause must not resume a later stop"),
        )
        .unwrap();
        assert!(repeated.errors.is_empty());
        assert!(repeated.candidates.is_empty());
        assert!(repeated.outcomes.is_empty());
        assert_eq!(
            super::super::signal::signal_state(&action.target).unwrap(),
            'T'
        );
    }

    #[test]
    fn expired_pause_recovers_an_owned_stop_after_uncertain_signal_execution() {
        use crate::action::{ActionRunner, SignalActionRunner};
        for failed_execution in [false, true] {
            let (_child, mut action) = owned_renice_target();
            action.action = Action::Pause;
            let directory = tempfile::tempdir().unwrap();
            let journal = journal(directory.path());
            let prepared = journal.prepare_signal_stop(&action, false).unwrap();
            // Deliver the prepared pause, then model a crash before completion
            // persistence or an error reported after the signal was delivered.
            let delivery = SignalActionRunner::with_defaults();
            delivery.execute(&action).unwrap();
            delivery.verify(&action).unwrap();
            if failed_execution {
                assert!(prepared
                    .finish::<()>(Err(ActionError::Timeout), ReversalStatus::Applied)
                    .is_err());
            }
            let record = journal.inspect(&action).unwrap().remove(0);
            assert_eq!(
                record.status,
                if failed_execution {
                    ReversalStatus::Failed
                } else {
                    ReversalStatus::Prepared
                }
            );
            let clock = expired_live_pause_clock(&record);
            let report = recover_expired_freezes_with(
                &journal.sessions_root,
                None,
                &clock,
                &FreezeRecoveryLimits::default(),
                |journal, action, attempt, clock, deadline| {
                    journal.restore_before(action, Some(attempt), Some((clock, deadline)))
                },
            )
            .unwrap();
            assert!(report.errors.is_empty());
            assert_eq!(report.outcomes.len(), 1);
            let outcome = report.outcomes[0].outcome.as_ref().unwrap();
            assert_eq!(outcome.status, RestorationStatus::Restored);
            assert_eq!(outcome.changed, Some(true));
            assert!(!job_control_stopped(
                super::super::signal::signal_state(&action.target).unwrap()
            )
            .unwrap());
        }
    }

    #[test]
    fn uncertain_automatic_resume_cannot_release_a_later_external_stop() {
        use crate::action::{ActionRunner, SignalActionRunner};
        let (_child, mut action) = owned_renice_target();
        action.action = Action::Pause;
        let directory = tempfile::tempdir().unwrap();
        let journal = journal(directory.path());
        let runner =
            SignalActionRunner::with_defaults().with_reversal_journal(Arc::clone(&journal));
        runner.execute(&action).unwrap();
        runner.verify(&action).unwrap();
        let record = journal.inspect(&action).unwrap().remove(0);
        let clock = expired_live_pause_clock(&record);
        let report = recover_expired_freezes_with(
            &journal.sessions_root,
            None,
            &clock,
            &FreezeRecoveryLimits::default(),
            |journal, action, attempt, clock, deadline| {
                journal.restore_before_with(
                    action,
                    Some(attempt),
                    Some((clock, deadline)),
                    |record, deadline| {
                        assert!(restore_live_before(record, deadline)?);
                        // SIGCONT happened, but completion is uncertain to the
                        // durable caller. A later stop no longer belongs to it.
                        Err(ActionError::Timeout)
                    },
                )
            },
        )
        .unwrap();
        assert!(report.errors.is_empty());
        assert_eq!(report.outcomes.len(), 1);
        assert_eq!(
            report.outcomes[0].outcome.as_ref().unwrap().status,
            RestorationStatus::Failed
        );
        assert!(
            !job_control_stopped(super::super::signal::signal_state(&action.target).unwrap())
                .unwrap()
        );
        let external = SignalActionRunner::with_defaults();
        external.execute(&action).unwrap();
        external.verify(&action).unwrap();
        let retry = recover_expired_freezes_with(
            &journal.sessions_root,
            None,
            &clock,
            &FreezeRecoveryLimits::default(),
            |_, _, _, _, _| panic!("uncertain resume must not retry automatically"),
        )
        .unwrap();
        assert!(retry.candidates.is_empty());
        assert!(retry.outcomes.is_empty());
        assert!(retry
            .errors
            .iter()
            .any(|error| error.contains("cannot retry")));
        assert_eq!(
            super::super::signal::signal_state(&action.target).unwrap(),
            'T'
        );
        assert_eq!(journal.inspect(&action).unwrap()[0].restorations.len(), 1);
    }

    #[test]
    fn known_unsent_pause_releases_ownership_without_resuming_an_external_stop() {
        use crate::action::{ActionRunner, SignalActionRunner};
        let (_child, mut action) = owned_renice_target();
        action.action = Action::Pause;
        let directory = tempfile::tempdir().unwrap();
        let first = journal_in_sessions(directory.path(), "aborted-pause");
        let next = journal_in_sessions(directory.path(), "next-pause");
        let prepared = first.prepare_signal_stop(&action, false).unwrap();
        let original = first.inspect(&action).unwrap().remove(0);
        assert_eq!(original.status, ReversalStatus::Prepared);
        assert!(original.freeze_lease.is_some());

        // This stop belongs to an independent actor and predates our own send.
        let external = SignalActionRunner::with_defaults();
        external.execute(&action).unwrap();
        external.verify(&action).unwrap();
        assert!(prepared
            .abort_signal_stop(failed("external stop observed before delivery"))
            .is_err());
        let aborted = first.inspect(&action).unwrap().remove(0);
        assert_eq!(aborted.status, ReversalStatus::NotApplied);
        assert_eq!(aborted.operation, original.operation);
        assert!(aborted.restorations.is_empty());
        assert!(aborted.freeze_lease.is_none());
        assert!(first.restore(&action, None).is_err());
        assert!(first.observe_restoration(&action).unwrap().is_none());
        assert_eq!(
            super::super::signal::signal_state(&action.target).unwrap(),
            'T'
        );
        assert!(first.ensure_signal_stop_unowned(&action.target).is_ok());
        assert!(next.ensure_signal_stop_unowned(&action.target).is_ok());
        assert!(ensure_signal_stop_unowned(directory.path(), &action.target).is_ok());

        // A later legitimate action sees the existing stop as its original
        // state. Its own successful no-op undo must also preserve that stop.
        let runner = SignalActionRunner::with_defaults().with_reversal_journal(Arc::clone(&next));
        runner.execute(&action).unwrap();
        runner.verify(&action).unwrap();
        let outcome = next.restore(&action, None).unwrap();
        assert_eq!(outcome.status, RestorationStatus::Restored);
        assert_eq!(outcome.changed, Some(false));
        assert_eq!(
            super::super::signal::signal_state(&action.target).unwrap(),
            'T'
        );
        let retained = first.inspect(&action).unwrap().remove(0);
        assert_eq!(retained.status, ReversalStatus::NotApplied);
        assert_eq!(retained.attempt_id, original.attempt_id);
        assert!(retained.restorations.is_empty());
    }

    #[test]
    fn durable_pause_owned_child_survives_runner_exit_and_undo_is_not_reusable() {
        use crate::action::{ActionRunner, SignalActionRunner};
        let (_child, mut action) = owned_renice_target();
        action.action = Action::Pause;
        let directory = tempfile::tempdir().unwrap();
        let journal = journal(directory.path());
        {
            let runner =
                SignalActionRunner::with_defaults().with_reversal_journal(Arc::clone(&journal));
            runner.execute(&action).unwrap();
            runner.verify(&action).unwrap();
        }
        assert_eq!(
            super::super::signal::signal_state(&action.target).unwrap(),
            'T'
        );
        let records = journal.inspect(&action).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].status, ReversalStatus::Verified);
        assert!(matches!(
            records[0].operation,
            ReversalOperation::SignalStop {
                was_stopped: false,
                ..
            }
        ));
        // Construct a fresh journal as a later CLI invocation does; no runner
        // memory supplies the original state or authorizes the restoration.
        let reopened = ReversalJournal::new(
            journal.directory().parent().unwrap(),
            &journal.session_id,
            &journal.plan_sha256,
            &journal.sessions_root,
        )
        .unwrap();
        let restored = reopened.restore(&action, None).unwrap();
        assert_eq!(restored.status, RestorationStatus::Restored);
        assert_eq!(restored.changed, Some(true));
        assert!(
            !job_control_stopped(super::super::signal::signal_state(&action.target).unwrap())
                .unwrap()
        );
        assert_eq!(
            reopened
                .observe_restoration(&action)
                .unwrap()
                .unwrap()
                .original_value,
            RestorationValue::JobControl { stopped: false },
        );
        assert_eq!(
            reopened.restore(&action, None).unwrap().changed,
            Some(false)
        );

        // A subsequent stop belongs to another actor. The old receipt cannot
        // release it even though its PID, birth and state still match.
        let later = SignalActionRunner::with_defaults();
        later.execute(&action).unwrap();
        later.verify(&action).unwrap();
        let refused = reopened.restore(&action, None).unwrap();
        assert_eq!(refused.status, RestorationStatus::Failed);
        assert_eq!(refused.changed, None);
        assert_eq!(
            super::super::signal::signal_state(&action.target).unwrap(),
            'T'
        );
    }

    #[test]
    fn durable_pause_preserves_a_disposable_process_that_was_already_stopped() {
        use crate::action::{ActionRunner, SignalActionRunner};
        let (_child, mut action) = owned_renice_target();
        action.action = Action::Pause;
        let original_stop = SignalActionRunner::with_defaults();
        original_stop.execute(&action).unwrap();
        original_stop.verify(&action).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let journal = journal(directory.path());
        let runner =
            SignalActionRunner::with_defaults().with_reversal_journal(Arc::clone(&journal));
        runner.execute(&action).unwrap();
        runner.verify(&action).unwrap();
        assert!(matches!(
            journal.inspect(&action).unwrap()[0].operation,
            ReversalOperation::SignalStop {
                was_stopped: true,
                ..
            }
        ));
        assert!(journal.inspect(&action).unwrap()[0].freeze_lease.is_none());
        let mut clock = FreezeRecoveryClock::read().unwrap();
        clock.boottime_ms += DEFAULT_FREEZE_TTL_SECS * 1000;
        let recovery = recover_expired_freezes_with(
            &journal.sessions_root,
            None,
            &clock,
            &FreezeRecoveryLimits::default(),
            |_, _, _, _, _| panic!("a preexisting stop cannot acquire a resume lease"),
        )
        .unwrap();
        assert!(recovery.errors.is_empty());
        assert!(recovery.candidates.is_empty());
        assert!(recovery.outcomes.is_empty());
        let restored = journal.restore(&action, None).unwrap();
        assert_eq!(restored.status, RestorationStatus::Restored);
        assert_eq!(restored.changed, Some(false));
        assert_eq!(
            super::super::signal::signal_state(&action.target).unwrap(),
            'T'
        );
        assert_eq!(
            journal
                .observe_restoration(&action)
                .unwrap()
                .unwrap()
                .original_value,
            RestorationValue::JobControl { stopped: true },
        );
    }

    #[test]
    fn legacy_pause_receipt_remains_readable_and_requires_explicit_undo() {
        use crate::action::{ActionRunner, SignalActionRunner};
        let (_child, mut action) = owned_renice_target();
        action.action = Action::Pause;
        let directory = tempfile::tempdir().unwrap();
        let journal = journal(directory.path());
        {
            let runner =
                SignalActionRunner::with_defaults().with_reversal_journal(Arc::clone(&journal));
            runner.execute(&action).unwrap();
            runner.verify(&action).unwrap();
        }
        let record = journal.inspect(&action).unwrap().remove(0);
        let clock = expired_live_pause_clock(&record);
        // Model an on-disk receipt produced before pause leases existed.
        let mut legacy = serde_json::to_value(&record).unwrap();
        legacy.as_object_mut().unwrap().remove("freeze_lease");
        let legacy: ReversalRecord = serde_json::from_value(legacy).unwrap();
        let stored = JournalDirectory::open(journal.directory(), false)
            .unwrap()
            .unwrap();
        journal.write_record(&stored, &legacy, false).unwrap();
        let recovery = recover_expired_freezes_with(
            &journal.sessions_root,
            None,
            &clock,
            &FreezeRecoveryLimits::default(),
            |_, _, _, _, _| panic!("legacy pause requires explicit undo"),
        )
        .unwrap();
        assert!(recovery.errors.is_empty());
        assert!(recovery.candidates.is_empty());
        assert!(recovery.outcomes.is_empty());
        assert_eq!(
            super::super::signal::signal_state(&action.target).unwrap(),
            'T'
        );
        let restored = journal.restore(&action, None).unwrap();
        assert_eq!(restored.status, RestorationStatus::Restored);
        assert_eq!(restored.changed, Some(true));
        assert!(
            !job_control_stopped(super::super::signal::signal_state(&action.target).unwrap())
                .unwrap()
        );
    }

    #[test]
    fn durable_pause_storage_failure_never_stops_the_disposable_process() {
        use crate::action::{ActionRunner, SignalActionRunner};
        let (_child, mut action) = owned_renice_target();
        action.action = Action::Pause;
        let directory = tempfile::tempdir().unwrap();
        let journal = journal(directory.path());
        fs::write(journal.directory(), b"receipt storage is unavailable").unwrap();
        let runner = SignalActionRunner::with_defaults().with_reversal_journal(journal);
        assert!(runner.execute(&action).is_err());
        assert!(
            !job_control_stopped(super::super::signal::signal_state(&action.target).unwrap())
                .unwrap()
        );
    }

    #[test]
    fn durable_pause_refuses_group_signaling_without_stopping_the_group() {
        use crate::action::{ActionRunner, SignalActionRunner, SignalConfig};
        use std::os::unix::process::CommandExt;

        // Isolate the disposable target's group even if the refusal regresses.
        let child = OwnedReniceChild(
            std::process::Command::new("sleep")
                .arg("60")
                .process_group(0)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .unwrap(),
        );
        let mut action = action(Action::Pause);
        action.target = super::super::dispatch::read_cgroup_identity(child.0.id()).unwrap();
        let directory = tempfile::tempdir().unwrap();
        let journal = journal(directory.path());
        let runner = SignalActionRunner::new(SignalConfig {
            use_process_groups: true,
            ..Default::default()
        })
        .with_reversal_journal(Arc::clone(&journal));
        assert!(runner.execute(&action).is_err());
        assert!(journal.inspect(&action).unwrap().is_empty());
        assert!(
            !job_control_stopped(super::super::signal::signal_state(&action.target).unwrap())
                .unwrap()
        );
    }

    #[test]
    fn explicit_resume_and_unjournaled_pause_cannot_supersede_durable_stop() {
        use crate::action::{ActionRunner, SignalActionRunner};
        let (_child, mut pause) = owned_renice_target();
        pause.action = Action::Pause;
        let directory = tempfile::tempdir().unwrap();
        let first = journal_in_sessions(directory.path(), "first-pause");
        let second = journal_in_sessions(directory.path(), "second-pause");
        let owner = SignalActionRunner::with_defaults().with_reversal_journal(Arc::clone(&first));
        owner.execute(&pause).unwrap();
        owner.verify(&pause).unwrap();
        let mut repeated_pause = pause.clone();
        repeated_pause.action_id = "another-pause-in-the-same-session".into();
        assert!(owner.execute(&repeated_pause).is_err());
        assert!(first.inspect(&repeated_pause).unwrap().is_empty());
        let mut resume = pause.clone();
        resume.action = Action::Resume;
        resume.action_id = "explicit-resume".into();
        assert!(owner.execute(&resume).is_err());
        let other = SignalActionRunner::with_defaults().with_reversal_journal(second);
        assert!(other.execute(&resume).is_err());
        assert!(other.execute(&pause).is_err());
        let mutable = SignalActionRunner::with_defaults()
            .with_reversal_ownership_guard(directory.path().to_path_buf());
        assert!(mutable.execute(&resume).is_err());
        assert!(mutable.execute(&pause).is_err());
        assert_eq!(
            super::super::signal::signal_state(&pause.target).unwrap(),
            'T'
        );
        assert_eq!(
            first.restore(&pause, None).unwrap().status,
            RestorationStatus::Restored
        );
        mutable.execute(&resume).unwrap();
        mutable.verify(&resume).unwrap();
    }

    #[test]
    fn durable_renice_owned_child_roundtrips_and_observes_idempotent_restoration() {
        use crate::action::{ActionRunner, ReniceActionRunner, ReniceConfig};
        let (_child, action) = owned_renice_target();
        let directory = tempfile::tempdir().unwrap();
        let journal = journal(directory.path());
        // No privilege is needed for this intentionally unchanged priority.
        // Changed-priority restoration and permission failures have separate tests.
        let runner = ReniceActionRunner::new(ReniceConfig {
            nice_value: -20,
            ..Default::default()
        })
        .with_reversal_journal(Arc::clone(&journal));
        runner.execute(&action).unwrap();
        runner.verify(&action).unwrap();
        let saved = journal.inspect(&action).unwrap();
        assert_eq!(saved.len(), 1);
        assert_eq!(saved[0].status, ReversalStatus::Verified);
        let ReversalOperation::Renice { metadata, .. } = &saved[0].operation else {
            panic!("renice execution must capture its exact original state");
        };
        assert_eq!(metadata.identity.as_ref(), Some(&action.target));
        assert_eq!(metadata.threads.len(), 1);
        assert!(metadata
            .threads
            .iter()
            .all(|thread| thread.previous_nice == thread.applied_nice));
        for _ in 0..2 {
            let restored = journal.restore(&action, None).unwrap();
            assert_eq!(restored.status, RestorationStatus::Restored);
            assert_eq!(restored.changed, Some(false));
        }
        let bytes = fs::read(
            journal
                .directory()
                .join(format!("{}.json", saved[0].attempt_id)),
        )
        .unwrap();
        let observed = journal.observe_restoration(&action).unwrap().unwrap();
        assert_eq!(
            observed.original_value,
            RestorationValue::ThreadPriorities {
                threads: metadata.threads.clone()
            }
        );
        assert_eq!(
            fs::read(
                journal
                    .directory()
                    .join(format!("{}.json", saved[0].attempt_id))
            )
            .unwrap(),
            bytes
        );
    }

    #[test]
    fn durable_renice_never_changes_priority_when_receipt_persistence_is_unavailable() {
        use crate::action::{ActionRunner, ReniceActionRunner};
        let (_child, action) = owned_renice_target();
        let directory = tempfile::tempdir().unwrap();
        let journal = journal(directory.path());
        fs::write(journal.directory(), b"not a private receipt directory").unwrap();
        let runner = ReniceActionRunner::with_defaults().with_reversal_journal(journal);
        let before = runner
            .capture_reversal_metadata(action.target.pid.0)
            .unwrap();
        assert!(runner.execute(&action).is_err());
        let after = runner
            .capture_reversal_metadata(action.target.pid.0)
            .unwrap();
        assert_eq!(before.threads, after.threads);
    }

    #[test]
    fn durable_renice_owned_priority_change_preserves_permission_failure_or_exact_undo() {
        use crate::action::{ActionRunner, ReniceActionRunner, ReniceConfig};
        let (_child, action) = owned_renice_target();
        let baseline = ReniceActionRunner::with_defaults()
            .capture_reversal_metadata(action.target.pid.0)
            .unwrap();
        if baseline.previous_nice == 19 {
            eprintln!("SKIP changed-priority live restoration: test runner inherited nice 19; exact mutation/permission behavior is covered by task-state tests");
            return;
        }
        let directory = tempfile::tempdir().unwrap();
        let journal = journal(directory.path());
        let runner = ReniceActionRunner::new(ReniceConfig {
            nice_value: baseline.previous_nice + 1,
            ..Default::default()
        })
        .with_reversal_journal(Arc::clone(&journal));
        runner.execute(&action).unwrap();
        runner.verify(&action).unwrap();
        let lowered = runner
            .capture_reversal_metadata(action.target.pid.0)
            .unwrap();
        assert_eq!(lowered.previous_nice, baseline.previous_nice + 1);
        let restored = journal.restore(&action, None).unwrap();
        let current = runner
            .capture_reversal_metadata(action.target.pid.0)
            .unwrap();
        match restored.status {
            RestorationStatus::Restored => {
                assert_eq!(restored.changed, Some(true));
                assert_eq!(current.previous_nice, baseline.previous_nice);
                assert!(journal.observe_restoration(&action).unwrap().is_some());
            }
            RestorationStatus::Failed => {
                assert!(
                    restored
                        .detail
                        .as_deref()
                        .unwrap_or_default()
                        .contains("permission denied"),
                    "{restored:?}"
                );
                assert_eq!(restored.changed, None);
                assert_eq!(current.previous_nice, lowered.previous_nice);
                assert!(journal.observe_restoration(&action).is_err());
                let records = journal.inspect(&action).unwrap();
                assert_eq!(records[0].status, ReversalStatus::Verified);
                assert_eq!(
                    records[0].restorations.last().unwrap().status,
                    RestorationStatus::Failed
                );
            }
            RestorationStatus::Prepared => panic!("a completed restore cannot still be prepared"),
        }
    }

    fn restored_outcome(record: &ReversalRecord) -> ReversalOutcome {
        ReversalOutcome {
            attempt_id: record.attempt_id.clone(),
            restore_id: uuid::Uuid::new_v4().to_string(),
            action_id: record.action_id.clone(),
            status: RestorationStatus::Restored,
            changed: Some(true),
            detail: None,
            timestamp: now(),
        }
    }

    #[test]
    fn batch_inspection_binds_every_receipt_and_orders_actual_execution() {
        let directory = tempfile::tempdir().unwrap();
        let journal = journal(directory.path());
        let (first, first_record) = leased_freeze(&journal, 123, ReversalStatus::Verified);
        let (second, second_record) = leased_freeze(&journal, 124, ReversalStatus::Prepared);
        let mut unrecorded = action(Action::Kill);
        unrecorded.action_id = "irreversible-without-receipt".into();
        let actions = vec![second.clone(), unrecorded.clone(), first.clone()];
        let inspection = journal.inspect_plan(&actions).unwrap();
        assert_eq!(
            inspection.pending_attempt_ids,
            vec![second_record.attempt_id, first_record.attempt_id]
        );
        assert_eq!(inspection.unrecorded_action_ids, vec![unrecorded.action_id]);
        assert!(inspection.unsupported_attempt_ids.is_empty());
        assert!(inspection
            .records
            .iter()
            .all(|record| record.restorations.is_empty()));

        let mut changed = first.clone();
        changed.target.uid += 1;
        for invalid in [
            vec![first.clone()],
            vec![changed, second.clone()],
            vec![first.clone(), first, second],
        ] {
            assert!(journal
                .restore_plan_with(&invalid, |_, _| panic!("invalid batch must not mutate"))
                .is_err());
        }
    }

    #[test]
    fn batch_restore_unwinds_newer_control_first_and_never_reuses_settled_authority() {
        let directory = tempfile::tempdir().unwrap();
        let journal = journal(directory.path());
        let first = action(Action::Freeze);
        let first_record = journal
            .insert(&first, freeze_operation(), ReversalStatus::Verified)
            .unwrap();
        let mut second = first.clone();
        second.action_id = "later-unfreeze".into();
        second.action = Action::Unfreeze;
        let second_record = journal
            .insert(
                &second,
                operation(
                    ReversalValue::Freeze { requested: true },
                    ReversalValue::Freeze { requested: false },
                ),
                ReversalStatus::Applied,
            )
            .unwrap();
        let actions = [first, second];
        let requested = Cell::new(false);
        let result = journal
            .restore_plan_with(&actions, |action, attempt| {
                journal.restore_before_with(action, Some(attempt), None, |record, _| {
                    let ReversalOperation::CgroupV2 {
                        before, applied, ..
                    } = &record.operation
                    else {
                        panic!("expected freezer receipt");
                    };
                    let current = ReversalValue::Freeze {
                        requested: requested.get(),
                    };
                    let changed = needs_restore(before, applied, &current)?;
                    let ReversalValue::Freeze {
                        requested: original,
                    } = before
                    else {
                        panic!("expected freezer state");
                    };
                    requested.set(*original);
                    Ok(changed)
                })
            })
            .unwrap();
        assert_eq!(
            result
                .restorations
                .iter()
                .map(|outcome| outcome.attempt_id.as_str())
                .collect::<Vec<_>>(),
            vec![
                second_record.attempt_id.as_str(),
                first_record.attempt_id.as_str()
            ]
        );
        assert!(result
            .restorations
            .iter()
            .all(|outcome| outcome.status == RestorationStatus::Restored
                && outcome.changed == Some(true)));
        assert!(!requested.get());
        assert!(result.remaining_attempt_ids.is_empty());
        assert!(result.error.is_none());
        assert!(result.inspection.pending_attempt_ids.is_empty());

        requested.set(true); // A later external change is not ours to undo.
        let repeated = journal
            .restore_plan_with(&actions, |_, _| {
                panic!("settled authority must not be reused")
            })
            .unwrap();
        assert!(repeated.restorations.is_empty());
        assert!(requested.get());
    }

    #[test]
    fn batch_restore_stops_on_failure_and_retains_pending_attempts() {
        let directory = tempfile::tempdir().unwrap();
        let journal = journal(directory.path());
        let (first, first_record) = leased_freeze(&journal, 123, ReversalStatus::Verified);
        let (second, second_record) = leased_freeze(&journal, 124, ReversalStatus::Failed);
        let actions = [first, second];
        let calls = Cell::new(0);
        let result = journal
            .restore_plan_with(&actions, |action, attempt| {
                calls.set(calls.get() + 1);
                journal.restore_before_with(action, Some(attempt), None, |_, _| {
                    Err(failed("target identity changed"))
                })
            })
            .unwrap();
        assert_eq!(calls.get(), 1);
        assert_eq!(result.restorations.len(), 1);
        assert_eq!(result.restorations[0].status, RestorationStatus::Failed);
        assert_eq!(
            result.remaining_attempt_ids,
            vec![second_record.attempt_id, first_record.attempt_id]
        );
        assert_eq!(
            journal.inspect(&actions[0]).unwrap()[0].restorations.len(),
            0
        );
        assert_eq!(
            journal.inspect(&actions[1]).unwrap()[0].restorations.len(),
            1
        );

        let failed_write = journal
            .restore_plan_with(&actions, |_, _| Err(failed("receipt persistence failed")))
            .unwrap();
        assert!(failed_write.restorations.is_empty());
        assert_eq!(failed_write.remaining_attempt_ids.len(), 2);
        assert!(failed_write
            .error
            .unwrap()
            .contains("receipt persistence failed"));
    }

    #[test]
    fn batch_inspection_retains_unsupported_and_missing_history_without_guessing() {
        let directory = tempfile::tempdir().unwrap();
        let journal = journal(directory.path());
        let action = action(Action::Throttle);
        let empty = journal.inspect_plan(std::slice::from_ref(&action)).unwrap();
        assert!(empty.records.is_empty());
        assert_eq!(empty.unrecorded_action_ids, vec![action.action_id.clone()]);
        assert!(!journal.directory().exists());
        let record = journal
            .insert(
                &action,
                ReversalOperation::Unsupported {
                    reason: "cgroup v1 receipt".into(),
                },
                ReversalStatus::Unsupported,
            )
            .unwrap();
        let result = journal
            .restore_plan_with(&[action], |_, _| {
                panic!("unsupported control must not mutate")
            })
            .unwrap();
        assert_eq!(
            result.inspection.unsupported_attempt_ids,
            vec![record.attempt_id]
        );
        assert!(result.restorations.is_empty());
        assert!(result.remaining_attempt_ids.is_empty());
    }

    #[test]
    fn batch_restore_limit_is_checked_before_any_mutation() {
        let directory = tempfile::tempdir().unwrap();
        let journal = journal(directory.path());
        let actions: Vec<_> = (0..=MAX_BATCH_RESTORATIONS)
            .map(|index| leased_freeze(&journal, 1000 + index as u32, ReversalStatus::Applied).0)
            .collect();
        assert_eq!(
            journal
                .inspect_plan(&actions)
                .unwrap()
                .pending_attempt_ids
                .len(),
            65
        );
        let error = journal
            .restore_plan_with(&actions, |_, _| panic!("over-budget batch must not mutate"))
            .unwrap_err();
        assert!(error.to_string().contains("more than 64"));
        assert!(journal
            .inspect_plan(&actions)
            .unwrap()
            .records
            .iter()
            .all(|record| record.restorations.is_empty()));
    }

    #[test]
    fn preview_is_read_only_and_old_sessions_have_no_invented_state() {
        let directory = tempfile::tempdir().unwrap();
        let journal = journal(directory.path());
        assert!(journal.inspect(&action(Action::Freeze)).unwrap().is_empty());
        assert!(!journal.directory().exists());
        assert_eq!(
            fs::read_dir(journal.directory().parent().unwrap())
                .unwrap()
                .count(),
            0
        );
        assert!(journal.restore(&action(Action::Freeze), None).is_err());
        assert!(!journal.directory().exists());
        assert_eq!(
            fs::read_dir(journal.directory().parent().unwrap())
                .unwrap()
                .count(),
            0
        );
    }

    #[test]
    fn restoration_observation_without_history_is_read_only() {
        let directory = tempfile::tempdir().unwrap();
        let journal = journal(directory.path());
        assert!(journal
            .observe_restoration(&action(Action::Freeze))
            .unwrap()
            .is_none());
        assert!(journal
            .observe_recorded_postcondition(&action(Action::Freeze))
            .unwrap()
            .is_none());
        assert!(!journal.directory().exists());

        let action = action(Action::Freeze);
        journal
            .insert(&action, freeze_operation(), ReversalStatus::Verified)
            .unwrap();
        let before = fs::read_dir(journal.directory())
            .unwrap()
            .map(|entry| {
                let path = entry.unwrap().path();
                (path.clone(), fs::read(path).unwrap())
            })
            .collect::<Vec<_>>();
        assert!(journal.observe_restoration(&action).unwrap().is_none());
        // The fixture records a foreign boot/scope. This receipt cannot fall
        // back to observing a potentially unrelated process or cgroup.
        assert!(matches!(
            journal.observe_recorded_postcondition(&action).unwrap(),
            Some(
                crate::verify::ActionPostcondition::IdentityChanged
                    | crate::verify::ActionPostcondition::Unavailable { .. }
            )
        ));
        assert_eq!(
            fs::read_dir(journal.directory()).unwrap().count(),
            before.len()
        );
        for (path, bytes) in before {
            assert_eq!(fs::read(path).unwrap(), bytes);
        }
    }

    #[test]
    fn restoration_credit_requires_latest_verified_execution_and_latest_completed_undo() {
        let directory = tempfile::tempdir().unwrap();
        let journal = journal(directory.path());
        let action = action(Action::Freeze);
        let mut earlier = journal
            .insert(&action, freeze_operation(), ReversalStatus::Verified)
            .unwrap();
        earlier.restorations.push(restored_outcome(&earlier));
        assert!(latest_recorded_restoration(&[earlier.clone()], &action)
            .unwrap()
            .is_some());

        for status in [ReversalStatus::Prepared, ReversalStatus::Failed] {
            let mut later = earlier.clone();
            later.attempt_id = uuid::Uuid::new_v4().to_string();
            later.sequence += 1;
            later.status = status;
            later.restorations.clear();
            assert!(latest_recorded_restoration(&[later, earlier.clone()], &action).is_err());
        }
        for status in [ReversalStatus::Applied, ReversalStatus::Verified] {
            let mut later = earlier.clone();
            later.attempt_id = uuid::Uuid::new_v4().to_string();
            later.sequence += 1;
            later.status = status;
            later.restorations.clear();
            assert!(
                latest_recorded_restoration(&[later, earlier.clone()], &action)
                    .unwrap()
                    .is_none()
            );
        }
        for status in [RestorationStatus::Prepared, RestorationStatus::Failed] {
            let mut record = earlier.clone();
            let mut latest = restored_outcome(&record);
            latest.status = status;
            latest.changed = None;
            record.restorations.push(latest);
            assert!(latest_recorded_restoration(&[record], &action).is_err());
        }
        for status in [
            ReversalStatus::Applied,
            ReversalStatus::Prepared,
            ReversalStatus::Failed,
        ] {
            let mut record = earlier.clone();
            record.status = status;
            assert!(latest_recorded_restoration(&[record], &action).is_err());
        }
        let mut foreign_action = action.clone();
        foreign_action.target.uid += 1;
        assert!(latest_recorded_restoration(&[earlier], &foreign_action).is_err());
    }

    #[test]
    fn unsupported_execution_has_no_restoration_credit() {
        let directory = tempfile::tempdir().unwrap();
        let journal = journal(directory.path());
        let action = action(Action::Throttle);
        let mut record = journal
            .insert(
                &action,
                ReversalOperation::Unsupported {
                    reason: "v1 has no durable undo".to_string(),
                },
                ReversalStatus::Unsupported,
            )
            .unwrap();
        assert!(latest_recorded_restoration(&[record.clone()], &action)
            .unwrap()
            .is_none());
        record.restorations.push(restored_outcome(&record));
        assert!(latest_recorded_restoration(&[record], &action).is_err());
    }

    #[test]
    fn restoration_observation_refuses_malformed_future_and_reversed_timestamps() {
        let directory = tempfile::tempdir().unwrap();
        let journal = journal(directory.path());
        let mut record = journal
            .insert(
                &action(Action::Freeze),
                freeze_operation(),
                ReversalStatus::Verified,
            )
            .unwrap();
        record.prepared_at = "2020-01-01T00:00:00Z".to_string();
        record.updated_at = "2020-01-01T00:00:02Z".to_string();
        let mut restored = restored_outcome(&record);
        restored.timestamp = "2020-01-01T00:00:01Z".to_string();
        let now = chrono::DateTime::parse_from_rfc3339("2020-01-01T00:00:03Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        assert!(validate_restoration_times(&record, &restored, now).is_ok());
        for timestamp in ["invalid", "2019-12-31T23:59:59Z", "2020-01-01T00:00:04Z"] {
            let mut invalid = restored.clone();
            invalid.timestamp = timestamp.to_string();
            assert!(validate_restoration_times(&record, &invalid, now).is_err());
        }
        record.updated_at = "2020-01-01T00:00:04Z".to_string();
        assert!(validate_restoration_times(&record, &restored, now).is_err());
    }

    #[test]
    fn original_cpu_observation_never_repairs_a_different_or_missing_value() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("cpu.max");
        let original = ReversalValue::CpuMax {
            quota_us: -1,
            period_us: 100_000,
        };
        assert!(observe_control_at(directory.path(), &original, || Ok(())).is_err());
        assert!(!path.exists());
        for (text, matches) in [
            ("max 100000\n", true),
            ("25000 100000\n", false),
            ("max 50000\n", false),
            ("not-a-limit\n", false),
        ] {
            fs::write(&path, text).unwrap();
            assert_eq!(
                matches!(
                    observe_control_at(directory.path(), &original, || Ok(())),
                    Ok(true)
                ),
                matches
            );
            assert_eq!(fs::read_to_string(&path).unwrap(), text);
        }
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 1);
    }

    #[test]
    fn original_freezer_observation_requires_request_and_completed_state_without_writes() {
        let directory = tempfile::tempdir().unwrap();
        for requested in [false, true] {
            let original = ReversalValue::Freeze { requested };
            for current_request in [false, true] {
                for completed in [false, true] {
                    let request = format!("{}\n", u8::from(current_request));
                    let events = format!("populated 1\nfrozen {}\n", u8::from(completed));
                    fs::write(directory.path().join("cgroup.freeze"), &request).unwrap();
                    fs::write(directory.path().join("cgroup.events"), &events).unwrap();
                    assert_eq!(
                        observe_control_at(directory.path(), &original, || Ok(())).unwrap(),
                        current_request == requested && completed == requested,
                    );
                    assert_eq!(
                        fs::read_to_string(directory.path().join("cgroup.freeze")).unwrap(),
                        request
                    );
                    assert_eq!(
                        fs::read_to_string(directory.path().join("cgroup.events")).unwrap(),
                        events
                    );
                }
            }
        }
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 2);
    }

    #[test]
    fn original_control_observation_rechecks_late_controller_and_directory_changes() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("cpu.max");
        fs::write(&path, "max 100000").unwrap();
        let checks = Cell::new(0);
        let original = ReversalValue::CpuMax {
            quota_us: -1,
            period_us: 100_000,
        };
        let result = observe_control_at(directory.path(), &original, || {
            checks.set(checks.get() + 1);
            if checks.get() == 2 {
                fs::write(&path, "25000 100000").unwrap();
            }
            Ok(())
        });
        assert!(!result.unwrap());
        assert_eq!(fs::read_to_string(&path).unwrap(), "25000 100000");

        let leaf = directory.path().join("leaf");
        let moved = directory.path().join("moved");
        fs::create_dir(&leaf).unwrap();
        fs::write(leaf.join("cpu.max"), "max 100000").unwrap();
        let handle = open_directory(&leaf).unwrap();
        let expected = handle.metadata().unwrap();
        let checks = Cell::new(0);
        let result = observe_control_at(&pinned_directory(&handle), &original, || {
            checks.set(checks.get() + 1);
            if checks.get() == 2 {
                fs::rename(&leaf, &moved).unwrap();
                fs::create_dir(&leaf).unwrap();
                fs::write(leaf.join("cpu.max"), "25000 100000").unwrap();
            }
            let current = fs::symlink_metadata(&leaf).unwrap();
            if current.dev() != expected.dev() || current.ino() != expected.ino() {
                Err(failed("directory changed"))
            } else {
                Ok(())
            }
        });
        assert!(result.is_err());
        assert_eq!(
            fs::read_to_string(moved.join("cpu.max")).unwrap(),
            "max 100000"
        );
        assert_eq!(
            fs::read_to_string(leaf.join("cpu.max")).unwrap(),
            "25000 100000"
        );
    }

    #[test]
    fn applied_cpu_limit_requires_the_recorded_leaf_and_exact_controller_value() {
        let fixture = tempfile::tempdir().unwrap();
        let leaf = fixture.path().join("leaf");
        let sibling = fixture.path().join("sibling");
        for directory in [&leaf, &sibling] {
            fs::create_dir(directory).unwrap();
            fs::write(directory.join("cpu.max"), "25000 100000\n").unwrap();
        }
        let applied = ReversalValue::CpuMax {
            quota_us: 25_000,
            period_us: 100_000,
        };
        let ReversalOperation::CgroupV2 { scope, .. } = freeze_operation() else {
            unreachable!()
        };
        // Use the fixture directories' real device/inode and pinning semantics.
        // Boot, namespace, and mount fields represent a single observer.
        let capture = |file: &File| {
            let metadata = file.metadata().unwrap();
            Ok(ReversalScope {
                device: metadata.dev(),
                inode: metadata.ino(),
                ..scope.clone()
            })
        };
        let recorded = capture(&open_directory(&leaf).unwrap()).unwrap();
        let observe = |directory: &Path| {
            observe_scoped_control(
                directory,
                &recorded,
                &applied,
                || Ok(()),
                capture,
                |_| Ok(()),
            )
        };
        assert!(observe(&leaf).unwrap());
        assert!(observe(&sibling).is_err());
        fs::write(leaf.join("cpu.max"), "10000 100000\n").unwrap();
        assert!(!observe(&leaf).unwrap());
        fs::write(leaf.join("cpu.max"), "malformed\n").unwrap();
        assert!(observe(&leaf).is_err());
        fs::write(leaf.join("cpu.max"), "25000 100000\n").unwrap();
        let checks = Cell::new(0);
        let result = observe_scoped_control(
            &leaf,
            &recorded,
            &applied,
            || {
                checks.set(checks.get() + 1);
                if checks.get() == 3 {
                    fs::rename(&leaf, fixture.path().join("original")).unwrap();
                    fs::rename(&sibling, &leaf).unwrap();
                }
                Ok(())
            },
            capture,
            |_| Ok(()),
        );
        assert!(result.is_err());
        for directory in [&leaf, &fixture.path().join("original")] {
            assert_eq!(
                fs::read_to_string(directory.join("cpu.max")).unwrap(),
                "25000 100000\n"
            );
        }
    }

    #[test]
    fn prepared_receipt_is_private_and_survives_failed_execution() {
        let directory = tempfile::tempdir().unwrap();
        let journal = journal(directory.path());
        let action = action(Action::Freeze);
        let saved = journal
            .insert(&action, freeze_operation(), ReversalStatus::Prepared)
            .unwrap();
        let file = journal
            .directory()
            .join(format!("{}.json", saved.attempt_id));
        assert_eq!(
            fs::metadata(journal.directory()).unwrap().mode() & 0o777,
            0o700
        );
        assert_eq!(fs::metadata(&file).unwrap().mode() & 0o777, 0o600);
        let read = journal.inspect(&action).unwrap();
        assert_eq!(read[0].status, ReversalStatus::Prepared);
        assert_eq!(read[0].operation, freeze_operation());
        let receipt = PreparedReversal {
            journal: Arc::clone(&journal),
            attempt_id: saved.attempt_id.clone(),
        };
        let failure = receipt
            .finish::<()>(Err(ActionError::IdentityMismatch), ReversalStatus::Applied)
            .unwrap_err();
        assert!(failure.to_string().contains(&saved.attempt_id));
        let read = journal.inspect(&action).unwrap();
        assert_eq!(read[0].status, ReversalStatus::Failed);
        assert_eq!(read[0].operation, freeze_operation());
        assert!(read[0].restorations.is_empty());
    }

    #[test]
    fn receipt_binding_refuses_plan_session_identity_and_routing_changes() {
        let directory = tempfile::tempdir().unwrap();
        let journal = journal(directory.path());
        let action = action(Action::Freeze);
        journal
            .insert(&action, freeze_operation(), ReversalStatus::Prepared)
            .unwrap();
        for changed in 0..5 {
            let mut other = action.clone();
            match changed {
                0 => other.target.uid += 1,
                1 => other.target.quality = pt_common::IdentityQuality::PidOnly,
                2 => other.target.pgid = Some(999),
                3 => other.routing = ActionRouting::DStateLowConfidence,
                _ => other.action = Action::Unfreeze,
            }
            assert!(journal.inspect(&other).is_err());
        }
        for (session, digest) in [
            ("another-session", "a".repeat(64)),
            ("pt-20261108-120000-abcd", "b".repeat(64)),
        ] {
            let other = ReversalJournal::new(
                journal.directory().parent().unwrap(),
                session,
                digest,
                &journal.sessions_root,
            );
            match other {
                Ok(other) => assert!(other.inspect(&action).is_err()),
                Err(error) => assert!(error.to_string().contains("explicit session root")),
            }
        }
    }

    #[test]
    fn unresolved_execution_cannot_overwrite_its_original_receipt() {
        let directory = tempfile::tempdir().unwrap();
        let journal = journal(directory.path());
        let action = action(Action::Freeze);
        let first = journal
            .insert(&action, freeze_operation(), ReversalStatus::Prepared)
            .unwrap();
        assert!(journal
            .insert(&action, freeze_operation(), ReversalStatus::Prepared)
            .is_err());
        let read = journal.inspect(&action).unwrap();
        assert_eq!(read.len(), 1);
        assert_eq!(read[0].attempt_id, first.attempt_id);
        assert_eq!(read[0].status, ReversalStatus::Prepared);
    }

    #[test]
    fn failed_outcome_persistence_retains_the_original_prepared_receipt() {
        let directory = tempfile::tempdir().unwrap();
        let journal = journal(directory.path());
        let action = action(Action::Freeze);
        let saved = journal
            .insert(&action, freeze_operation(), ReversalStatus::Prepared)
            .unwrap();
        let retained = directory.path().join("retained");
        fs::rename(journal.directory(), &retained).unwrap();
        symlink(&retained, journal.directory()).unwrap();
        let receipt = PreparedReversal {
            journal,
            attempt_id: saved.attempt_id.clone(),
        };
        let error = receipt.finish(Ok(()), ReversalStatus::Applied).unwrap_err();
        assert!(error.to_string().contains(&saved.attempt_id));
        let original: ReversalRecord = serde_json::from_slice(
            &fs::read(retained.join(format!("{}.json", saved.attempt_id))).unwrap(),
        )
        .unwrap();
        assert_eq!(original.status, ReversalStatus::Prepared);
    }

    #[test]
    fn receipts_refuse_symlinks_hard_links_and_widened_permissions() {
        for kind in 0..3 {
            let directory = tempfile::tempdir().unwrap();
            let journal = journal(directory.path());
            let action = action(Action::Freeze);
            let record = journal
                .insert(&action, freeze_operation(), ReversalStatus::Prepared)
                .unwrap();
            let path = journal
                .directory()
                .join(format!("{}.json", record.attempt_id));
            let retained = directory.path().join("retained.json");
            match kind {
                0 => {
                    fs::rename(&path, &retained).unwrap();
                    symlink(&retained, &path).unwrap();
                }
                1 => fs::hard_link(&path, &retained).unwrap(),
                _ => fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap(),
            }
            assert!(journal.inspect(&action).is_err());
        }
    }

    #[test]
    fn malformed_or_oversized_receipts_are_not_partial_undo_authority() {
        for bytes in [
            b"{\"version\":1".to_vec(),
            vec![b' '; MAX_RECEIPT_BYTES as usize + 1],
        ] {
            let directory = tempfile::tempdir().unwrap();
            let journal = journal(directory.path());
            let action = action(Action::Freeze);
            let record = journal
                .insert(&action, freeze_operation(), ReversalStatus::Prepared)
                .unwrap();
            fs::write(
                journal
                    .directory()
                    .join(format!("{}.json", record.attempt_id)),
                bytes,
            )
            .unwrap();
            assert!(journal.inspect(&action).is_err());
        }
    }

    #[test]
    fn private_directory_identity_replacement_is_rejected() {
        let parent = tempfile::tempdir().unwrap();
        create_private_test_dir(parent.path());
        let path = parent.path().join("reversals");
        let pinned = JournalDirectory::open(&path, true).unwrap().unwrap();
        fs::rename(&path, parent.path().join("retained")).unwrap();
        JournalDirectory::open(&path, true).unwrap();
        assert!(pinned.revalidate().is_err());
    }

    #[test]
    fn durable_byte_writer_preserves_prior_record_when_replacement_cannot_be_created() {
        let parent = tempfile::tempdir().unwrap();
        create_private_test_dir(parent.path());
        let directory = JournalDirectory::open(&parent.path().join("reversals"), true)
            .unwrap()
            .unwrap();
        write_receipt_bytes(&directory, "receipt.json", None, b"prepared\n").unwrap();
        assert!(write_receipt_bytes(&directory, "receipt.json", None, b"overwritten\n").is_err());
        fs::write(directory.pinned().join("occupied.tmp"), b"reserved").unwrap();
        assert!(write_receipt_bytes(
            &directory,
            "receipt.json",
            Some("occupied.tmp"),
            b"applied\n"
        )
        .is_err());
        assert_eq!(
            read_bounded(
                open_private_file(&directory.pinned().join("receipt.json")).unwrap(),
                100
            )
            .unwrap(),
            b"prepared\n"
        );
        write_receipt_bytes(
            &directory,
            "receipt.json",
            Some("complete.tmp"),
            b"applied\n",
        )
        .unwrap();
        assert_eq!(
            read_bounded(
                open_private_file(&directory.pinned().join("receipt.json")).unwrap(),
                100
            )
            .unwrap(),
            b"applied\n"
        );
        assert!(!directory.pinned().join("complete.tmp").exists());
        assert_eq!(
            fs::metadata(directory.pinned().join("receipt.json"))
                .unwrap()
                .mode()
                & 0o777,
            0o600
        );
    }

    #[test]
    fn durable_byte_writer_refuses_symlink_and_out_of_directory_destinations() {
        let parent = tempfile::tempdir().unwrap();
        create_private_test_dir(parent.path());
        let directory = JournalDirectory::open(&parent.path().join("reversals"), true)
            .unwrap()
            .unwrap();
        let outside = parent.path().join("outside");
        fs::write(&outside, b"unchanged").unwrap();
        symlink(&outside, directory.pinned().join("receipt.json")).unwrap();
        assert!(write_receipt_bytes(
            &directory,
            "receipt.json",
            Some("replacement.tmp"),
            b"changed"
        )
        .is_err());
        assert!(write_receipt_bytes(&directory, "receipt.json", None, b"changed").is_err());
        assert!(write_receipt_bytes(&directory, "../outside", None, b"changed").is_err());
        assert_eq!(fs::read(outside).unwrap(), b"unchanged");
    }

    #[test]
    fn ordinary_directories_cannot_be_captured_as_cgroup_v2() {
        let directory = tempfile::tempdir().unwrap();
        let handle = open_directory(directory.path()).unwrap();
        let error = ReversalScope::capture("/owned-leaf", &handle).unwrap_err();
        assert!(error.to_string().contains("actual cgroup-v2 filesystem"));
        assert!(mount_id(&handle).unwrap() > 0);
    }

    #[test]
    fn unsupported_v1_execution_is_inspectable_but_not_undoable() {
        let directory = tempfile::tempdir().unwrap();
        let journal = journal(directory.path());
        let action = action(Action::Throttle);
        journal
            .record_unsupported(&action, "v1 CPU controller")
            .unwrap();
        let records = journal.inspect(&action).unwrap();
        assert_eq!(records[0].status, ReversalStatus::Unsupported);
        assert!(matches!(
            records[0].operation,
            ReversalOperation::Unsupported { .. }
        ));
        assert!(journal.restore(&action, None).is_err());
    }

    #[test]
    fn malformed_controls_paths_and_identity_quality_are_rejected() {
        let directory = tempfile::tempdir().unwrap();
        let journal = journal(directory.path());
        for path in ["/", "relative", "/a/../b", "/a/./b", "/a//b", "/a\nb"] {
            assert!(validate_cgroup_path(path).is_err());
        }
        for value in [
            ReversalValue::CpuMax {
                quota_us: 0,
                period_us: 100_000,
            },
            ReversalValue::CpuMax {
                quota_us: 999,
                period_us: 100_000,
            },
            ReversalValue::CpuMax {
                quota_us: 25_000,
                period_us: 1_000_001,
            },
        ] {
            assert!(value.validate().is_err());
        }
        let mut action = action(Action::Freeze);
        action.target.quality = pt_common::IdentityQuality::NoBootId;
        assert!(journal
            .insert(&action, freeze_operation(), ReversalStatus::Prepared)
            .is_err());
        action.target.quality = pt_common::IdentityQuality::Full;
        action.target.start_id = pt_common::StartId::from_linux(BOOT, 456, 124);
        assert!(journal
            .insert(&action, freeze_operation(), ReversalStatus::Prepared)
            .is_err());
    }

    #[test]
    fn later_control_receipt_must_be_undone_first_and_attempts_stay_distinct() {
        let directory = tempfile::tempdir().unwrap();
        let journal = journal(directory.path());
        let first_action = action(Action::Freeze);
        let first = journal
            .insert(&first_action, freeze_operation(), ReversalStatus::Prepared)
            .unwrap();
        let mut second_action = action(Action::Unfreeze);
        second_action.action_id = "later-unfreeze".to_string();
        let second = journal
            .insert(
                &second_action,
                operation(
                    ReversalValue::Freeze { requested: true },
                    ReversalValue::Freeze { requested: false },
                ),
                ReversalStatus::Prepared,
            )
            .unwrap();
        assert_ne!(first.attempt_id, second.attempt_id);
        let records = vec![first.clone(), second.clone()];
        assert!(refuse_newer_control(&records, &first).is_err());
        assert!(refuse_newer_control(&records, &second).is_ok());
        let mut completed_second = second.clone();
        completed_second
            .restorations
            .push(restored_outcome(&second));
        assert!(refuse_newer_control(&[first.clone(), completed_second], &first).is_ok());
        let mut duplicate = first.clone();
        duplicate.attempt_id = uuid::Uuid::new_v4().to_string();
        duplicate.sequence = 3;
        let duplicates = [first.clone(), duplicate];
        assert!(select_receipt(&duplicates, &first_action, None).is_err());
        assert_eq!(
            select_receipt(&duplicates, &first_action, Some(&first.attempt_id))
                .unwrap()
                .attempt_id,
            first.attempt_id
        );
    }

    #[test]
    fn control_ownership_follows_physical_cgroup_across_mount_and_namespace_aliases() {
        let original = freeze_operation();
        let mut aliased = original.clone();
        if let ReversalOperation::CgroupV2 { scope, .. } = &mut aliased {
            scope.cgroup_path = "/other-view".to_string();
            scope.mount_id += 1;
            scope.mount_namespace_inode += 1;
            scope.cgroup_namespace_inode += 1;
        }
        assert!(operations_share_control(&original, &aliased));
        let cpu = operation(
            ReversalValue::CpuMax {
                quota_us: -1,
                period_us: 100_000,
            },
            ReversalValue::CpuMax {
                quota_us: 25_000,
                period_us: 100_000,
            },
        );
        assert!(!operations_share_control(&original, &cpu));
        if let ReversalOperation::CgroupV2 { scope, .. } = &mut aliased {
            scope.inode += 1;
        }
        assert!(!operations_share_control(&original, &aliased));
    }

    #[test]
    fn foreign_session_cannot_claim_even_an_unchanged_cap_until_original_is_restored() {
        let directory = tempfile::tempdir().unwrap();
        let sessions = directory.path().join("sessions");
        let first = journal_in_sessions(&sessions, "session-a");
        let second = journal_in_sessions(&sessions, "session-b");
        let action = action(Action::Throttle);
        let unlimited = ReversalValue::CpuMax {
            quota_us: -1,
            period_us: 100_000,
        };
        let capped = ReversalValue::CpuMax {
            quota_us: 25_000,
            period_us: 100_000,
        };
        let mut original = first
            .insert(
                &action,
                operation(unlimited, capped.clone()),
                ReversalStatus::Applied,
            )
            .unwrap();
        let unchanged_cap = operation(capped.clone(), capped);
        assert!(second
            .insert(&action, unchanged_cap.clone(), ReversalStatus::Prepared)
            .is_err());
        assert!(second.inspect(&action).unwrap().is_empty());
        // A historical completed restoration makes the old claim inactive.
        // This fixture exercises durable ownership state, not kernel actuation.
        original.restorations.push(restored_outcome(&original));
        let stored = JournalDirectory::open(first.directory(), false)
            .unwrap()
            .unwrap();
        first.write_record(&stored, &original, false).unwrap();
        let new_owner = second
            .insert(&action, unchanged_cap, ReversalStatus::Prepared)
            .unwrap();
        let result = first.restore(&action, Some(&original.attempt_id)).unwrap();
        assert_eq!(result.status, RestorationStatus::Failed);
        assert!(result.detail.unwrap().contains("session-b"));
        assert_eq!(result.changed, None);
        assert_eq!(
            second.inspect(&action).unwrap()[0].attempt_id,
            new_owner.attempt_id
        );
    }

    #[test]
    fn unjournaled_guard_refuses_all_live_owners_including_its_own_session() {
        let directory = tempfile::tempdir().unwrap();
        let journal = journal(directory.path());
        let operation = freeze_operation();
        assert!(refuse_other_session_owner(&journal.sessions_root, &operation, None).is_ok());
        journal
            .insert(
                &action(Action::Freeze),
                operation.clone(),
                ReversalStatus::Prepared,
            )
            .unwrap();
        assert!(refuse_other_session_owner(&journal.sessions_root, &operation, None).is_err());
        assert!(refuse_other_session_owner(
            &journal.sessions_root,
            &operation,
            Some(&journal.session_id)
        )
        .is_ok());
    }

    #[test]
    fn cpuset_receipts_require_canonical_nonexpanding_assignments() {
        let directory = tempfile::tempdir().unwrap();
        let journal = journal(directory.path());
        let record = journal
            .insert(
                &action(Action::Quarantine),
                operation(
                    ReversalValue::Cpuset {
                        cpus: String::new(),
                    },
                    ReversalValue::Cpuset {
                        cpus: "8".to_string(),
                    },
                ),
                ReversalStatus::Applied,
            )
            .unwrap();
        for (previous, requested, valid) in [
            ("", "8", true),
            ("8-11", "8", true),
            ("8-11", "8-11", true),
            ("8-11", "", false),
            ("8-11", "0", false),
            ("8-11", "8-12", false),
            ("8-11", "8,9", false),
            ("8,9", "8", false),
            ("\n", "8", false),
            ("", "8,broken", false),
        ] {
            let mut changed = record.clone();
            changed.operation = operation(
                ReversalValue::Cpuset {
                    cpus: previous.to_string(),
                },
                ReversalValue::Cpuset {
                    cpus: requested.to_string(),
                },
            );
            assert_eq!(
                validate_record(&changed).is_ok(),
                valid,
                "{previous:?} -> {requested:?}"
            );
        }
        let mut wrong_action = record.clone();
        wrong_action.action = Action::Throttle;
        assert!(validate_record(&wrong_action).is_err());
        let mut wrong_controller = record;
        if let ReversalOperation::CgroupV2 { before, .. } = &mut wrong_controller.operation {
            *before = ReversalValue::Freeze { requested: false };
        }
        assert!(validate_record(&wrong_controller).is_err());
    }

    #[test]
    fn cpuset_ownership_survives_new_journal_instances_without_claiming_other_controls() {
        let directory = tempfile::tempdir().unwrap();
        let sessions = directory.path().join("sessions");
        let first = journal_in_sessions(&sessions, "session-a");
        let second = journal_in_sessions(&sessions, "session-b");
        let quarantine = action(Action::Quarantine);
        let restricted = ReversalValue::Cpuset {
            cpus: "8".to_string(),
        };
        let mut original = first
            .insert(
                &quarantine,
                operation(
                    ReversalValue::Cpuset {
                        cpus: String::new(),
                    },
                    restricted.clone(),
                ),
                ReversalStatus::Verified,
            )
            .unwrap();
        drop(first);
        let first = journal_in_sessions(&sessions, "session-a");
        let unchanged = operation(restricted.clone(), restricted);
        assert!(second
            .insert(&quarantine, unchanged.clone(), ReversalStatus::Prepared)
            .is_err());
        assert!(refuse_other_session_owner(&sessions, &unchanged, None).is_err());
        assert!(!operations_share_control(
            &original.operation,
            &freeze_operation()
        ));
        let throttle = operation(
            ReversalValue::CpuMax {
                quota_us: -1,
                period_us: 100_000,
            },
            ReversalValue::CpuMax {
                quota_us: 25_000,
                period_us: 100_000,
            },
        );
        assert!(!operations_share_control(&original.operation, &throttle));
        let mut throttle_action = action(Action::Throttle);
        throttle_action.action_id = "other-controller".to_string();
        second
            .insert(&throttle_action, throttle, ReversalStatus::Prepared)
            .unwrap();

        // Historical journal transition only: this does not stand in for a
        // live kernel restore, which separately proves the full cgroup scope.
        original.restorations.push(restored_outcome(&original));
        let stored = JournalDirectory::open(first.directory(), false)
            .unwrap()
            .unwrap();
        first.write_record(&stored, &original, false).unwrap();
        second
            .insert(&quarantine, unchanged, ReversalStatus::Prepared)
            .unwrap();
        assert_eq!(
            first.inspect(&quarantine).unwrap()[0].operation,
            original.operation
        );
    }

    #[test]
    fn real_file_cpuset_restore_preserves_inherited_and_explicit_intent() {
        for previous in ["", "8-11", "8"] {
            let directory = tempfile::tempdir().unwrap();
            let requested = directory.path().join("cpuset.cpus");
            let effective = directory.path().join("cpuset.cpus.effective");
            let sibling = directory.path().join("sibling.cpus");
            let before = ReversalValue::Cpuset {
                cpus: previous.to_string(),
            };
            let applied = ReversalValue::Cpuset {
                cpus: "8".to_string(),
            };
            fs::write(&requested, "8\n").unwrap();
            fs::write(&effective, "8\n").unwrap();
            fs::write(&sibling, "16-19\n").unwrap();
            let observe_effective = || {
                // Exercise write/read ordering on files; delegated integration
                // tests supply kernel-managed effective CPU evidence.
                if fs::read_to_string(&requested).unwrap() == before.contents() {
                    fs::write(&effective, if previous == "8" { "8\n" } else { "8-11\n" }).unwrap();
                }
                Ok(())
            };
            assert_eq!(
                restore_control_at(
                    directory.path(),
                    &before,
                    &applied,
                    0,
                    true,
                    observe_effective
                )
                .unwrap(),
                previous != "8"
            );
            assert_eq!(
                fs::read_to_string(&requested).unwrap(),
                format!("{previous}\n")
            );
            assert!(
                !restore_control_at(directory.path(), &before, &applied, 0, false, || Ok(()))
                    .unwrap()
            );
            assert!(observe_control_at(directory.path(), &before, || Ok(())).unwrap());
            assert_eq!(fs::read_to_string(&sibling).unwrap(), "16-19\n");
        }
    }

    #[test]
    fn cpuset_restore_and_observation_refuse_external_or_missing_evidence_without_writes() {
        let directory = tempfile::tempdir().unwrap();
        let requested = directory.path().join("cpuset.cpus");
        let effective = directory.path().join("cpuset.cpus.effective");
        let before = ReversalValue::Cpuset {
            cpus: "8-11".to_string(),
        };
        let applied = ReversalValue::Cpuset {
            cpus: "8".to_string(),
        };
        fs::write(&requested, "8\n").unwrap();
        assert!(
            restore_control_at(directory.path(), &before, &applied, 0, true, || Ok(())).is_err()
        );
        assert_eq!(fs::read_to_string(&requested).unwrap(), "8\n");
        for (current, available) in [
            ("9\n", "9\n"),
            ("\n", "8-11\n"),
            ("8\n", "\n"),
            ("8\n", "0-15\n"),
            ("8\n", "8,broken\n"),
            ("8-11\n", "0-15\n"),
        ] {
            fs::write(&requested, current).unwrap();
            fs::write(&effective, available).unwrap();
            assert!(
                restore_control_at(directory.path(), &before, &applied, 0, true, || Ok(()))
                    .is_err(),
                "accepted {current:?}/{available:?}"
            );
            assert!(!matches!(
                observe_control_at(directory.path(), &before, || Ok(())),
                Ok(true)
            ));
            assert_eq!(fs::read_to_string(&requested).unwrap(), current);
            assert_eq!(fs::read_to_string(&effective).unwrap(), available);
        }
        fs::write(&requested, "8\n").unwrap();
        fs::write(&effective, "8\n").unwrap();
        assert!(
            restore_control_at(directory.path(), &before, &applied, 0, false, || Ok(())).is_err()
        );
        assert_eq!(fs::read_to_string(&requested).unwrap(), "8\n");
    }

    #[test]
    fn real_file_cpu_restore_preserves_exact_prior_limit_and_is_idempotent() {
        for before in [
            ReversalValue::CpuMax {
                quota_us: -1,
                period_us: 50_000,
            },
            ReversalValue::CpuMax {
                quota_us: 50_000,
                period_us: 100_000,
            },
            ReversalValue::CpuMax {
                quota_us: 10_000,
                period_us: 100_000,
            },
        ] {
            let directory = tempfile::tempdir().unwrap();
            let applied = if matches!(
                before,
                ReversalValue::CpuMax {
                    quota_us: 10_000,
                    ..
                }
            ) {
                before.clone()
            } else {
                ReversalValue::CpuMax {
                    quota_us: 25_000,
                    period_us: 100_000,
                }
            };
            fs::write(directory.path().join("cpu.max"), applied.contents()).unwrap();
            assert_eq!(
                restore_control_at(directory.path(), &before, &applied, 0, true, || Ok(()))
                    .unwrap(),
                before != applied
            );
            assert_eq!(
                fs::read_to_string(directory.path().join("cpu.max")).unwrap(),
                before.contents()
            );
            assert!(
                !restore_control_at(directory.path(), &before, &applied, 0, false, || Ok(()))
                    .unwrap()
            );
        }
    }

    #[test]
    fn real_file_restore_refuses_external_values_and_reuse_of_completed_receipts() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("cpu.max");
        let before = ReversalValue::CpuMax {
            quota_us: -1,
            period_us: 100_000,
        };
        let applied = ReversalValue::CpuMax {
            quota_us: 25_000,
            period_us: 100_000,
        };
        fs::write(&path, "17000 100000").unwrap();
        assert!(
            restore_control_at(directory.path(), &before, &applied, 0, true, || Ok(())).is_err()
        );
        assert_eq!(fs::read_to_string(&path).unwrap(), "17000 100000");
        fs::write(&path, applied.contents()).unwrap();
        assert!(
            restore_control_at(directory.path(), &before, &applied, 0, false, || Ok(())).is_err()
        );
        assert_eq!(fs::read_to_string(&path).unwrap(), applied.contents());
    }

    #[test]
    fn completed_receipt_stays_non_mutating_after_a_new_prepared_restore_attempt() {
        let directory = tempfile::tempdir().unwrap();
        let journal = journal(directory.path());
        let action = action(Action::Throttle);
        let before = ReversalValue::CpuMax {
            quota_us: -1,
            period_us: 100_000,
        };
        let applied = ReversalValue::CpuMax {
            quota_us: 25_000,
            period_us: 100_000,
        };
        let mut record = journal
            .insert(
                &action,
                operation(before.clone(), applied.clone()),
                ReversalStatus::Applied,
            )
            .unwrap();
        record.restorations.push(restored_outcome(&record));
        let mut next = restored_outcome(&record);
        next.status = RestorationStatus::Prepared;
        next.changed = None;
        record.restorations.push(next);
        // Another actor has returned the controller to the former applied cap.
        // The original completed receipt has no authority for another write,
        // even though restore() has appended a new Prepared outcome.
        let path = directory.path().join("cpu.max");
        fs::write(&path, applied.contents()).unwrap();
        assert!(record.is_restored());
        assert!(restore_record_at(&record, directory.path(), || Ok(())).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), applied.contents());
        record.restorations.last_mut().unwrap().status = RestorationStatus::Failed;
        assert!(record.is_restored());
        assert!(restore_record_at(&record, directory.path(), || Ok(())).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), applied.contents());
        fs::write(&path, before.contents()).unwrap();
        assert!(!restore_record_at(&record, directory.path(), || Ok(())).unwrap());
    }

    #[test]
    fn real_file_restore_rechecks_after_prepare_and_refuses_late_changes() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("cpu.max");
        let before = ReversalValue::CpuMax {
            quota_us: -1,
            period_us: 100_000,
        };
        let applied = ReversalValue::CpuMax {
            quota_us: 25_000,
            period_us: 100_000,
        };
        fs::write(&path, applied.contents()).unwrap();
        let calls = Cell::new(0);
        let result = restore_control_at(directory.path(), &before, &applied, 0, true, || {
            calls.set(calls.get() + 1);
            if calls.get() == 2 {
                fs::write(&path, "17000 100000").unwrap();
            }
            Ok(())
        });
        assert!(result.is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), "17000 100000");
    }

    #[test]
    fn real_file_freezer_restore_requires_completed_state_even_for_noop() {
        for before_requested in [true, false] {
            let directory = tempfile::tempdir().unwrap();
            let before = ReversalValue::Freeze {
                requested: before_requested,
            };
            let applied = ReversalValue::Freeze {
                requested: !before_requested,
            };
            fs::write(directory.path().join("cgroup.freeze"), applied.contents()).unwrap();
            fs::write(
                directory.path().join("cgroup.events"),
                format!("populated 1\nfrozen {}\n", u8::from(before_requested)),
            )
            .unwrap();
            assert!(
                restore_control_at(directory.path(), &before, &applied, 0, true, || Ok(()))
                    .unwrap()
            );
            assert!(
                !restore_control_at(directory.path(), &before, &applied, 0, false, || Ok(()))
                    .unwrap()
            );
            fs::write(
                directory.path().join("cgroup.events"),
                format!("frozen {}\n", u8::from(!before_requested)),
            )
            .unwrap();
            assert!(matches!(
                restore_control_at(directory.path(), &before, &applied, 0, false, || Ok(())),
                Err(ActionError::Timeout)
            ));
        }
    }

    #[test]
    fn malformed_controller_evidence_never_authorizes_restoration() {
        let directory = tempfile::tempdir().unwrap();
        let before = ReversalValue::CpuMax {
            quota_us: -1,
            period_us: 100_000,
        };
        let applied = ReversalValue::CpuMax {
            quota_us: 25_000,
            period_us: 100_000,
        };
        for contents in [
            "",
            "25000",
            "25000 100000 extra",
            "+25000 100000",
            "-1 100000",
            "max 0",
            "999 100000",
        ] {
            fs::write(directory.path().join("cpu.max"), contents).unwrap();
            assert!(
                restore_control_at(directory.path(), &before, &applied, 0, true, || Ok(()))
                    .is_err()
            );
            assert_eq!(
                fs::read_to_string(directory.path().join("cpu.max")).unwrap(),
                contents
            );
        }
    }
}
