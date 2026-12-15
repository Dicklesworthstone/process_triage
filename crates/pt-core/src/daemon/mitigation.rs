//! Durable admission for explicitly enabled memory.high and cpu.max remedies.
//!
//! This module never writes a process controller. A reservation is persisted
//! before the shared apply path may act; only that path's exact reversal receipt
//! authorizes restoration. Missing observations, missing storage and uncertain
//! execution retain their charges instead of creating another spending allowance.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use pt_config::policy::{AutoMitigationAction, AutoMitigationPolicy};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::action::cgroup_throttle::CpuThrottleAdmission;
use crate::action::reversal::ReversalScope;
use crate::decision::Action;
use crate::decision::pressure_regime::RegimeKind;
use crate::plan::{ActionConfidence, ActionRouting, Plan, PlanAction};

pub const MITIGATION_LEDGER_FILE: &str = "daemon-mitigations.json";
const MARKER_FILE: &str = "daemon-mitigations.initialized";
const LOCK_FILE: &str = "daemon-mitigations.lock";
const SCHEMA_VERSION: u32 = 1;
const MAX_LEDGER_BYTES: usize = 2 * 1024 * 1024;
const MAX_RECORDS: usize = 128;
const HOUR_MS: u64 = 3_600_000;
pub const MITIGATION_TTL_MS: u64 = crate::action::reversal::DEFAULT_FREEZE_TTL_SECS * 1000;
pub const MAX_ADMISSION_AGE_MS: u64 = 120_000;
const MAX_RESTORE_ATTEMPTS: u32 = 8;
#[cfg(target_os = "linux")]
const STORE_LOCK_WAIT: std::time::Duration = std::time::Duration::from_millis(250);
#[cfg(target_os = "linux")]
const STORE_LOCK_RETRY: std::time::Duration = std::time::Duration::from_millis(5);

/// Boot-clock deadlines survive daemon restarts and system suspend. Wall time
/// is used only to retain an hourly admission charge across a host reboot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MitigationClock {
    pub boot_id: String,
    pub boottime_ms: u64,
    pub unix_ms: u64,
    pub time_namespace_device: u64,
    pub time_namespace_inode: u64,
}

impl MitigationClock {
    #[cfg(target_os = "linux")]
    pub fn read() -> Result<Self, String> {
        use std::os::unix::fs::MetadataExt;
        let before = std::fs::metadata("/proc/self/ns/time").map_err(|e| e.to_string())?;
        let boot_id = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .map_err(|e| e.to_string())?
            .trim()
            .to_string();
        let mut clock = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: clock points to initialized, writable timespec storage.
        if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut clock) } != 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        let seconds = u64::try_from(clock.tv_sec).map_err(|_| "negative boot clock")?;
        let nanos = u64::try_from(clock.tv_nsec).map_err(|_| "negative boot clock fraction")?;
        if nanos >= 1_000_000_000 {
            return Err("invalid boot clock fraction".into());
        }
        let boottime_ms = seconds
            .checked_mul(1000)
            .and_then(|ms| ms.checked_add(nanos / 1_000_000))
            .ok_or("boot clock overflow")?;
        let after = std::fs::metadata("/proc/self/ns/time").map_err(|e| e.to_string())?;
        if before.dev() != after.dev() || before.ino() != after.ino() {
            return Err("time namespace changed while observing mitigation clock".into());
        }
        let clock = Self {
            boot_id,
            boottime_ms,
            unix_ms: u64::try_from(chrono::Utc::now().timestamp_millis())
                .map_err(|_| "wall clock precedes the epoch")?,
            time_namespace_device: before.dev(),
            time_namespace_inode: before.ino(),
        };
        clock.validate()?;
        Ok(clock)
    }

    #[cfg(not(target_os = "linux"))]
    pub fn read() -> Result<Self, String> {
        Err("automatic pressure mitigation requires Linux boot-clock evidence".into())
    }

    fn validate(&self) -> Result<(), String> {
        if !uuid::Uuid::parse_str(&self.boot_id).is_ok_and(|id| id.to_string() == self.boot_id)
            || self.time_namespace_inode == 0
            || self.unix_ms == 0
        {
            return Err(
                "mitigation clock lacks a complete boot and time-namespace identity".into(),
            );
        }
        Ok(())
    }

    fn elapsed_since(&self, earlier: &Self) -> Result<Option<u64>, String> {
        self.validate()?;
        earlier.validate()?;
        if self.boot_id != earlier.boot_id {
            return Ok(None);
        }
        if self.time_namespace_device != earlier.time_namespace_device
            || self.time_namespace_inode != earlier.time_namespace_inode
        {
            return Err("mitigation clocks belong to different time namespaces".into());
        }
        self.boottime_ms
            .checked_sub(earlier.boottime_ms)
            .map(Some)
            .ok_or_else(|| "mitigation boot clock moved backwards".into())
    }

    fn within_hour(&self, earlier: &Self) -> Result<bool, String> {
        Ok(match self.elapsed_since(earlier)? {
            Some(elapsed) => elapsed < HOUR_MS,
            // A backwards wall clock cannot release an earlier admission.
            None => self
                .unix_ms
                .checked_sub(earlier.unix_ms)
                .is_none_or(|ms| ms < HOUR_MS),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MitigationState {
    Reserved,
    Uncertain,
    Active,
    Restoring,
    NotApplied,
    Restored,
    PreviousBoot,
}

impl MitigationState {
    pub fn is_pending(self) -> bool {
        matches!(
            self,
            Self::Reserved | Self::Uncertain | Self::Active | Self::Restoring
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MitigationAdmissionRequest {
    pub incident_session_id: String,
    pub session_id: String,
    pub canonical_plan_sha256: String,
    pub raw_plan_sha256: String,
    /// Exact pressure-regime settings used to confirm the admission cause.
    pub pressure_config_sha256: String,
    pub action: PlanAction,
    pub regime: RegimeKind,
    pub affected_memory_bytes: u64,
    pub host_memory_total_bytes: u64,
    /// Exact controller values captured for an automatic CPU throttle. Old
    /// memory-only requests and ledgers retain their original meaning.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_throttle: Option<CpuThrottleAdmission>,
    #[serde(default)]
    pub host_cpu_count: u32,
    /// The full capacity affected by the control, not the quota reduction or
    /// recently sampled CPU use. Unlimited prior quotas charge the whole host.
    #[serde(default)]
    pub affected_cpu_cores: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MitigationReservation {
    pub id: String,
    pub host_id: String,
    pub incident_session_id: String,
    pub session_id: String,
    pub canonical_plan_sha256: String,
    pub raw_plan_sha256: String,
    pub pressure_config_sha256: String,
    pub action: PlanAction,
    pub regime: RegimeKind,
    pub affected_memory_bytes: u64,
    pub host_memory_total_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_throttle: Option<CpuThrottleAdmission>,
    #[serde(default)]
    pub host_cpu_count: u32,
    #[serde(default)]
    pub affected_cpu_cores: f64,
    pub clock: MitigationClock,
    pub expires_boottime_ms: u64,
    pub state: MitigationState,
    pub receipt_attempt_id: Option<String>,
    pub restoration_attempts: u32,
    pub last_restoration_boottime_ms: Option<u64>,
    pub last_error: Option<String>,
}

impl MitigationReservation {
    pub fn is_pending(&self) -> bool {
        self.state.is_pending()
    }

    /// After ReversalJournal::inspect has bound the records to this plan and
    /// action, require exactly one receipt with the approved recovery lease.
    pub fn inspected_restore_receipt<'a>(
        &self,
        records: &'a [crate::action::reversal::ReversalRecord],
    ) -> Result<&'a crate::action::reversal::ReversalRecord, &'static str> {
        use crate::action::reversal::{ReversalOperation, ReversalStatus, ReversalValue};
        let [record] = records else {
            return Err("expected exactly one automatic control receipt");
        };
        let invalid = "the receipt does not prove this admitted control and recovery lease";
        let lease = record.freeze_lease.as_ref().ok_or(invalid)?;
        let exact_control = match (&record.operation, self.action.action) {
            (
                ReversalOperation::CgroupV2 {
                    scope,
                    before,
                    applied,
                    ..
                },
                Action::CapMemory,
            ) => self.action.memory_cap.as_ref().is_some_and(|cap| {
                scope == &cap.scope
                    && before
                        == &ReversalValue::MemoryHigh {
                            limit_bytes: cap.observed_high_bytes,
                        }
                    && applied
                        == &ReversalValue::MemoryHigh {
                            limit_bytes: Some(cap.limit_bytes),
                        }
            }),
            (
                ReversalOperation::CgroupV2 {
                    scope,
                    before,
                    applied,
                    ..
                },
                Action::Throttle,
            ) => self.cpu_throttle.as_ref().is_some_and(|cpu| {
                cpu.target == record.target
                    && scope == &cpu.scope
                    && before
                        == &ReversalValue::CpuMax {
                            quota_us: cpu.before_quota_us,
                            period_us: cpu.before_period_us,
                        }
                    && applied
                        == &ReversalValue::CpuMax {
                            quota_us: cpu.applied_quota_us,
                            period_us: cpu.applied_period_us,
                        }
            }),
            _ => false,
        };
        if self
            .receipt_attempt_id
            .as_ref()
            .is_some_and(|id| id != &record.attempt_id)
            || !matches!(
                record.status,
                ReversalStatus::Applied
                    | ReversalStatus::Verified
                    | ReversalStatus::Prepared
                    | ReversalStatus::Failed
            )
            || !exact_control
            || record.target != self.action.target
            || record.action != self.action.action
            || record.action_id != self.action.action_id
            || record.session_id != self.session_id
            || record.plan_sha256 != self.raw_plan_sha256
            || lease.approved_plan_sha256 != self.raw_plan_sha256
            || serde_json::to_value(&lease.approved_action).map_err(|_| invalid)?
                != serde_json::to_value(&self.action).map_err(|_| invalid)?
        {
            return Err(invalid);
        }
        Ok(record)
    }

    fn validate(&self, host_id: &str) -> Result<(), String> {
        self.clock.validate()?;
        match self.action.action {
            Action::CapMemory => {
                let charge = validate_cap_action(&self.action)?;
                if !is_memory_regime(self.regime)
                    || self.affected_memory_bytes != charge
                    || self.host_memory_total_bytes == 0
                    || charge > self.host_memory_total_bytes
                    || self.cpu_throttle.is_some()
                    || self.host_cpu_count != 0
                    || self.affected_cpu_cores != 0.0
                {
                    return Err("invalid memory mitigation charge or regime".into());
                }
            }
            Action::Throttle => {
                let cpu = self
                    .cpu_throttle
                    .as_ref()
                    .ok_or("automatic throttle has no immutable CPU admission")?;
                let charge = validate_throttle_action(&self.action, cpu, self.host_cpu_count)?;
                if self.regime != RegimeKind::CpuContention
                    || self.affected_memory_bytes != 0
                    || self.host_memory_total_bytes != 0
                    || self.affected_cpu_cores.to_bits() != charge.to_bits()
                {
                    return Err("invalid CPU mitigation charge or regime".into());
                }
            }
            _ => return Err("unsupported automatic mitigation action".into()),
        }
        if self.host_id != host_id
            || !uuid::Uuid::parse_str(&self.id).is_ok_and(|id| id.to_string() == self.id)
            || !valid_session(&self.session_id)
            || !valid_session(&self.incident_session_id)
            || !valid_digest(&self.canonical_plan_sha256)
            || !valid_digest(&self.raw_plan_sha256)
            || !valid_digest(&self.pressure_config_sha256)
            || self.scope()?.boot_id != self.clock.boot_id
            || self.expires_boottime_ms.checked_sub(self.clock.boottime_ms)
                != Some(MITIGATION_TTL_MS)
            || self.restoration_attempts > MAX_RESTORE_ATTEMPTS
            || self
                .last_error
                .as_ref()
                .is_some_and(|error| error.len() > 2048)
            || self
                .receipt_attempt_id
                .as_ref()
                .is_some_and(|id| !valid_token(id))
            || (self.restoration_attempts == 0) != self.last_restoration_boottime_ms.is_none()
            || self
                .last_restoration_boottime_ms
                .is_some_and(|ms| ms < self.clock.boottime_ms)
            || (self.state == MitigationState::Active && self.receipt_attempt_id.is_none())
            || (matches!(
                self.state,
                MitigationState::Reserved | MitigationState::NotApplied
            ) && self.receipt_attempt_id.is_some())
            || (matches!(
                self.state,
                MitigationState::Reserved
                    | MitigationState::Uncertain
                    | MitigationState::Active
                    | MitigationState::NotApplied
            ) && self.restoration_attempts != 0)
            || (self.state == MitigationState::Restoring
                && (self.restoration_attempts == 0 || self.receipt_attempt_id.is_none()))
            || (self.state == MitigationState::Restored && self.receipt_attempt_id.is_none())
        {
            return Err("invalid mitigation reservation or changed admission binding".into());
        }
        Ok(())
    }

    fn scope(&self) -> Result<&ReversalScope, String> {
        match self.action.action {
            Action::CapMemory => self.action.memory_cap.as_ref().map(|cap| &cap.scope),
            Action::Throttle => self.cpu_throttle.as_ref().map(|cpu| &cpu.scope),
            _ => None,
        }
        .ok_or_else(|| "missing mitigation cgroup binding".into())
    }

    /// Additional authority restriction for the ordinary shared apply path.
    /// This does not replace that path's live checks, locks or receipt writer.
    #[allow(clippy::too_many_arguments)]
    pub fn validate_for_apply(
        &self,
        policy: &AutoMitigationPolicy,
        host_id: &str,
        session_id: &str,
        canonical_plan_sha256: &str,
        raw_plan_sha256: &str,
        action: &PlanAction,
        clock: &MitigationClock,
    ) -> Result<(), String> {
        self.validate(host_id)?;
        require_enabled(policy)?;
        require_allowed_action(policy, self.action.action)?;
        let age = clock
            .elapsed_since(&self.clock)?
            .ok_or("mitigation belongs to a previous boot")?;
        if self.state != MitigationState::Reserved
            || self.receipt_attempt_id.is_some()
            || age > MAX_ADMISSION_AGE_MS
            || self.session_id != session_id
            || self.canonical_plan_sha256 != canonical_plan_sha256
            || self.raw_plan_sha256 != raw_plan_sha256
            || serde_json::to_value(&self.action).map_err(|e| e.to_string())?
                != serde_json::to_value(action).map_err(|e| e.to_string())?
        {
            return Err("mitigation is stale, already attempted, or does not bind this exact action and plan".into());
        }
        self.check_budget(policy)
    }

    fn check_budget(&self, policy: &AutoMitigationPolicy) -> Result<(), String> {
        match self.action.action {
            Action::CapMemory => check_memory_budget(
                policy,
                self.affected_memory_bytes,
                self.host_memory_total_bytes,
            ),
            Action::Throttle => {
                check_cpu_budget(policy, self.affected_cpu_cores, self.host_cpu_count)
            }
            _ => Err("unsupported automatic mitigation action".into()),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MitigationLedger {
    pub schema_version: u32,
    pub generation: String,
    pub host_id: String,
    pub revision: u64,
    pub last_clock: Option<MitigationClock>,
    pub reservations: Vec<MitigationReservation>,
}

impl MitigationLedger {
    fn validate(&self, marker: &InitializationMarker, host_id: &str) -> Result<(), String> {
        if self.schema_version != SCHEMA_VERSION
            || self.generation != marker.generation
            || self.revision != marker.revision
            || self.host_id != host_id
            || marker.host_id != host_id
            || self.reservations.len() > MAX_RECORDS
            || (self.revision == 0 && !self.reservations.is_empty())
            || (self.revision == 0) != self.last_clock.is_none()
        {
            return Err("mitigation ledger schema, generation or host identity is invalid".into());
        }
        if let Some(clock) = &self.last_clock {
            clock.validate()?;
        }
        let mut ids = BTreeSet::new();
        let mut targets = BTreeSet::new();
        let mut pids = BTreeSet::new();
        for record in &self.reservations {
            record.validate(host_id)?;
            if let Some(clock) = &self.last_clock {
                if clock.elapsed_since(&record.clock)?.is_some()
                    && record
                        .last_restoration_boottime_ms
                        .is_some_and(|last| last > clock.boottime_ms)
                {
                    return Err(
                        "mitigation restoration is newer than the durable ledger clock".into(),
                    );
                }
            }
            if !ids.insert(&record.id) {
                return Err("duplicate mitigation reservation identity".into());
            }
            if record.state.is_pending()
                && (!targets.insert(scope_key(record)?)
                    || !pids.insert((record.clock.boot_id.clone(), record.action.target.pid.0)))
            {
                return Err("overlapping unresolved mitigation controls".into());
            }
        }
        Ok(())
    }

    /// Only positively confirmed recovered regimes are passed here. Absence
    /// from an unavailable assessment must never be converted into recovery.
    pub fn records_due_for_restore(
        &self,
        clock: &MitigationClock,
        recovered_regimes: &BTreeSet<RegimeKind>,
        force: bool,
    ) -> Result<Vec<MitigationReservation>, String> {
        let mut due = Vec::new();
        for record in &self.reservations {
            if !record.state.is_pending() {
                continue;
            }
            let Some(_) = clock.elapsed_since(&record.clock)? else {
                // A host reboot removes the old process incarnation; callers
                // may mark it PreviousBoot without performing restoration.
                due.push(record.clone());
                continue;
            };
            if record.restoration_attempts >= MAX_RESTORE_ATTEMPTS {
                continue;
            }
            if let Some(last) = record.last_restoration_boottime_ms {
                let elapsed = clock
                    .boottime_ms
                    .checked_sub(last)
                    .ok_or("mitigation restoration clock moved backwards")?;
                let backoff =
                    (60_000u64 << record.restoration_attempts.saturating_sub(1)).min(HOUR_MS);
                if elapsed < backoff {
                    continue;
                }
            }
            if force
                || recovered_regimes.contains(&record.regime)
                || clock.boottime_ms >= record.expires_boottime_ms
            {
                due.push(record.clone());
            }
        }
        // Newest controls first, consistently with ordinary batch undo.
        due.reverse();
        Ok(due)
    }

    /// Only restore a reservation and exact attempt verified in this poll,
    /// even if the ledger retains its receipt ID across an inconclusive read.
    pub fn restoration_batch(
        &self,
        clock: &MitigationClock,
        recovered_regimes: &BTreeSet<RegimeKind>,
        force: bool,
        verified_attempts: &BTreeMap<String, String>,
    ) -> Result<Vec<MitigationReservation>, String> {
        Ok(self
            .records_due_for_restore(clock, recovered_regimes, force)?
            .into_iter()
            .filter(|record| {
                record.clock.boot_id == clock.boot_id
                    && record
                        .receipt_attempt_id
                        .as_ref()
                        .is_some_and(|id| verified_attempts.get(&record.id) == Some(id))
            })
            .take(4)
            .collect())
    }

    /// Apply rechecks aggregate budgets too, including tighter current limits.
    /// The already-reserved action is included once, never charged twice.
    pub fn validate_admission(
        &self,
        policy: &AutoMitigationPolicy,
        id: &str,
        clock: &MitigationClock,
    ) -> Result<(), String> {
        self.validate_admission_inner(policy, id, clock, None)
    }

    /// Execution must reobserve the capacity of every resource whose control
    /// remains outstanding. A missing observation cannot free a retained charge.
    pub fn validate_admission_with_capacity(
        &self,
        policy: &AutoMitigationPolicy,
        id: &str,
        clock: &MitigationClock,
        current_memory_total_bytes: Option<u64>,
        current_cpu_count: Option<u32>,
    ) -> Result<(), String> {
        self.validate_admission_inner(
            policy,
            id,
            clock,
            Some((current_memory_total_bytes, current_cpu_count)),
        )
    }

    fn validate_admission_inner(
        &self,
        policy: &AutoMitigationPolicy,
        id: &str,
        clock: &MitigationClock,
        live_capacity: Option<(Option<u64>, Option<u32>)>,
    ) -> Result<(), String> {
        require_enabled(policy)?;
        let selected = self
            .reservations
            .iter()
            .find(|record| record.id == id)
            .ok_or("mitigation reservation is absent from the ledger")?;
        if selected.state != MitigationState::Reserved {
            return Err("mitigation reservation is not awaiting its first execution".into());
        }
        require_allowed_action(policy, selected.action.action)?;
        let mut hourly = 0u32;
        let mut active = 0u32;
        let mut bytes = 0u64;
        let mut cores = 0.0;
        let mut memory_capacity: Option<u64> = None;
        let mut cpu_capacity: Option<u32> = None;
        for record in &self.reservations {
            if clock.within_hour(&record.clock)? {
                hourly = hourly.saturating_add(1);
            }
            if record.state.is_pending() && record.clock.boot_id == clock.boot_id {
                active = active.saturating_add(1);
                bytes = bytes
                    .checked_add(record.affected_memory_bytes)
                    .ok_or("mitigation memory budget overflow")?;
                cores = add_cpu_charge(cores, record.affected_cpu_cores)?;
                match record.action.action {
                    Action::CapMemory => {
                        memory_capacity = Some(
                            memory_capacity.map_or(record.host_memory_total_bytes, |prior| {
                                prior.min(record.host_memory_total_bytes)
                            }),
                        )
                    }
                    Action::Throttle => {
                        if cpu_capacity.is_some_and(|prior| prior != record.host_cpu_count)
                            || live_capacity
                                .is_some_and(|(_, current)| current != Some(record.host_cpu_count))
                        {
                            return Err("host CPU capacity changed or is unavailable for an outstanding mitigation; its saved charge cannot authorize another control".into());
                        }
                        cpu_capacity = Some(record.host_cpu_count)
                    }
                    _ => return Err("unsupported outstanding mitigation".into()),
                }
            }
        }
        if hourly > policy.max_units_per_hour || active > policy.max_active {
            return Err("current mitigation policy is tighter than the retained admissions".into());
        }
        if let Some(mut total) = memory_capacity {
            if let Some((current, _)) = live_capacity {
                total = total
                    .min(current.ok_or(
                        "live memory capacity is unavailable for outstanding mitigations",
                    )?);
            }
            check_memory_budget(policy, bytes, total)?;
        }
        if let Some(mut total) = cpu_capacity {
            if let Some((_, current)) = live_capacity {
                total = total.min(
                    current
                        .ok_or("live CPU capacity is unavailable for outstanding mitigations")?,
                );
            }
            check_cpu_budget(policy, cores, total)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub enum MitigationUpdate {
    Applied {
        attempt_id: String,
    },
    Uncertain {
        reason: String,
        attempt_id: Option<String>,
    },
    NotApplied {
        reason: String,
    },
    Restoring,
    Restored,
    /// Reconciliation independently verified normal TTL recovery or manual
    /// undo in this exact receipt, possibly before the daemon recorded apply.
    ObservedRestored {
        attempt_id: String,
    },
    RestoreFailed {
        reason: String,
    },
    PreviousBoot,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct InitializationMarker {
    schema_version: u32,
    generation: String,
    host_id: String,
    revision: u64,
}

/// Each operation takes a file lock with a bounded wait. No lifetime lock is
/// held while the daemon launches the apply child that reopens this store.
#[derive(Debug, Clone)]
pub struct MitigationStore {
    base_dir: PathBuf,
    host_id: String,
}

impl MitigationStore {
    pub fn open(base_dir: &Path, host_id: &str) -> Result<Self, String> {
        validate_host(host_id)?;
        #[cfg(not(target_os = "linux"))]
        return Err("automatic pressure mitigation is supported only on Linux".into());
        #[cfg(target_os = "linux")]
        {
            create_private_dir(base_dir).map_err(|e| e.to_string())?;
            let store = Self {
                base_dir: base_dir.to_path_buf(),
                host_id: host_id.to_string(),
            };
            let directory = open_directory(base_dir)?.ok_or("mitigation directory disappeared")?;
            let _lock = lock_store(&directory)?;
            match store.read_at(&directory)? {
                Some(_) => {}
                None => {
                    // Publish a durable history marker first. A crash before
                    // the empty ledger is synced fails closed on the next open.
                    let marker = InitializationMarker {
                        schema_version: SCHEMA_VERSION,
                        generation: uuid::Uuid::new_v4().to_string(),
                        host_id: host_id.to_string(),
                        revision: 0,
                    };
                    write_new_marker(&directory, &marker)?;
                    let ledger = MitigationLedger {
                        schema_version: SCHEMA_VERSION,
                        generation: marker.generation,
                        host_id: host_id.to_string(),
                        revision: 0,
                        last_clock: None,
                        reservations: Vec::new(),
                    };
                    store.write_at(&directory, &ledger)?;
                }
            }
            Ok(store)
        }
    }

    pub fn load(base_dir: &Path, host_id: &str) -> Result<Option<MitigationLedger>, String> {
        validate_host(host_id)?;
        #[cfg(target_os = "linux")]
        {
            let Some(directory) = open_directory(base_dir)? else {
                return Ok(None);
            };
            // Both atomic files belong to one transaction. An ordinary writer
            // must not make a reader mistake a new ledger and old marker for
            // lost history or a replayed admission budget.
            let Some(_lock) = read_lock_store(&directory)? else {
                return Ok(None);
            };
            Self {
                base_dir: base_dir.to_path_buf(),
                host_id: host_id.to_string(),
            }
            .read_at(&directory)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = base_dir;
            Ok(None)
        }
    }

    pub fn snapshot(&self) -> Result<MitigationLedger, String> {
        Self::load(&self.base_dir, &self.host_id)?
            .ok_or_else(|| "initialized mitigation ledger is missing".into())
    }

    pub fn find(&self, id: &str) -> Result<MitigationReservation, String> {
        self.snapshot()?
            .reservations
            .into_iter()
            .find(|record| record.id == id)
            .ok_or_else(|| "mitigation reservation not found".into())
    }

    pub fn reserve(
        &self,
        policy: &AutoMitigationPolicy,
        request: MitigationAdmissionRequest,
        clock: &MitigationClock,
    ) -> Result<MitigationReservation, String> {
        require_enabled(policy)?;
        let record = MitigationReservation {
            id: uuid::Uuid::new_v4().to_string(),
            host_id: self.host_id.clone(),
            incident_session_id: request.incident_session_id,
            session_id: request.session_id,
            canonical_plan_sha256: request.canonical_plan_sha256,
            raw_plan_sha256: request.raw_plan_sha256,
            pressure_config_sha256: request.pressure_config_sha256,
            action: request.action,
            regime: request.regime,
            affected_memory_bytes: request.affected_memory_bytes,
            host_memory_total_bytes: request.host_memory_total_bytes,
            cpu_throttle: request.cpu_throttle,
            host_cpu_count: request.host_cpu_count,
            affected_cpu_cores: request.affected_cpu_cores,
            clock: clock.clone(),
            expires_boottime_ms: clock
                .boottime_ms
                .checked_add(MITIGATION_TTL_MS)
                .ok_or("mitigation deadline overflow")?,
            state: MitigationState::Reserved,
            receipt_attempt_id: None,
            restoration_attempts: 0,
            last_restoration_boottime_ms: None,
            last_error: None,
        };
        record.validate(&self.host_id)?;
        self.change(clock, |ledger| {
            // Only completed records outside the hour can leave the bounded
            // ledger. Uncertain application continues to occupy its full budget.
            let mut retained = Vec::with_capacity(ledger.reservations.len());
            for mut previous in ledger.reservations.drain(..) {
                if previous.clock.boot_id != clock.boot_id && previous.state.is_pending() {
                    previous.state = MitigationState::PreviousBoot;
                }
                if previous.state.is_pending() || clock.within_hour(&previous.clock)? {
                    retained.push(previous);
                }
            }
            ledger.reservations = retained;
            if ledger.reservations.len() >= MAX_RECORDS {
                return Err("mitigation ledger is full".into());
            }
            let key = scope_key(&record)?;
            if ledger.reservations.iter().any(|prior| {
                prior.state.is_pending()
                    && (prior.action.target.pid == record.action.target.pid
                        || scope_key(prior).is_ok_and(|scope| scope == key))
            }) {
                return Err(
                    "target or cgroup already has an unresolved mitigation reservation".into(),
                );
            }
            ledger.reservations.push(record.clone());
            ledger.validate_admission(policy, &record.id, clock)?;
            Ok(record)
        })
    }

    pub fn update(
        &self,
        id: &str,
        update: MitigationUpdate,
        clock: &MitigationClock,
    ) -> Result<MitigationReservation, String> {
        self.change(clock, |ledger| {
            let record = ledger.reservations.iter_mut().find(|record| record.id == id)
                .ok_or("mitigation reservation not found")?;
            if !record.state.is_pending() {
                return Err("settled mitigation cannot authorize another update or restoration".into());
            }
            let same_boot = clock.elapsed_since(&record.clock)?.is_some();
            if !same_boot && !matches!(update, MitigationUpdate::PreviousBoot) {
                return Err("previous-boot mitigation cannot change a current process".into());
            }
            match update {
                MitigationUpdate::Applied { attempt_id } => {
                    if !matches!(record.state, MitigationState::Reserved | MitigationState::Uncertain)
                        || !valid_token(&attempt_id)
                        || record.receipt_attempt_id.as_ref().is_some_and(|id| id != &attempt_id)
                    { return Err("invalid mitigation application transition".into()); }
                    record.receipt_attempt_id = Some(attempt_id);
                    record.state = MitigationState::Active;
                    record.last_error = None;
                },
                MitigationUpdate::Uncertain { reason, attempt_id } => {
                    if attempt_id.as_ref().is_some_and(|id| !valid_token(id))
                        || record.receipt_attempt_id.as_ref().is_some_and(|old| attempt_id.as_ref() != Some(old))
                    {
                        return Err("uncertain application cannot discard or replace its exact receipt".into());
                    }
                    record.receipt_attempt_id = attempt_id;
                    // A failed read cannot reset an existing restoration
                    // attempt or its durable retry backoff.
                    if record.state != MitigationState::Restoring {
                        record.state = MitigationState::Uncertain;
                    }
                    record.last_error = Some(bounded_reason(reason));
                },
                MitigationUpdate::NotApplied { reason } => {
                    if !matches!(record.state, MitigationState::Reserved | MitigationState::Uncertain)
                        || record.receipt_attempt_id.is_some()
                    { return Err("an owned controller cannot be marked never applied".into()); }
                    record.state = MitigationState::NotApplied;
                    record.last_error = Some(bounded_reason(reason));
                },
                MitigationUpdate::Restoring => {
                    if record.receipt_attempt_id.is_none() {
                        return Err("restoration requires the exact durable action receipt".into());
                    }
                    if record.restoration_attempts >= MAX_RESTORE_ATTEMPTS {
                        return Err("automatic mitigation restoration attempt limit reached".into());
                    }
                    if let Some(last) = record.last_restoration_boottime_ms {
                        let delay = (60_000u64 << record.restoration_attempts.saturating_sub(1)).min(HOUR_MS);
                        if clock.boottime_ms.checked_sub(last).is_none_or(|age| age < delay) {
                            return Err("mitigation restoration is in retry backoff".into());
                        }
                    }
                    record.restoration_attempts += 1;
                    record.last_restoration_boottime_ms = Some(clock.boottime_ms);
                    record.state = MitigationState::Restoring;
                },
                MitigationUpdate::Restored => {
                    if record.state != MitigationState::Restoring {
                        return Err("restoration completion requires its durable attempt".into());
                    }
                    record.state = MitigationState::Restored;
                    record.last_error = None;
                },
                MitigationUpdate::ObservedRestored { attempt_id } => {
                    if !valid_token(&attempt_id)
                        || record.receipt_attempt_id.as_ref().is_some_and(|id| id != &attempt_id)
                    {
                        return Err("observed restoration must retain the exact action receipt".into());
                    }
                    record.receipt_attempt_id = Some(attempt_id);
                    record.state = MitigationState::Restored;
                    record.last_error = None;
                },
                MitigationUpdate::RestoreFailed { reason } => {
                    if record.state != MitigationState::Restoring {
                        return Err("restoration failure requires its durable attempt".into());
                    }
                    // Stay pending, with the same receipt and retry deadline.
                    record.last_error = Some(bounded_reason(reason));
                },
                MitigationUpdate::PreviousBoot => {
                    if same_boot { return Err("current-boot mitigation cannot be dismissed as previous boot".into()); }
                    record.state = MitigationState::PreviousBoot;
                    record.last_error = Some("recorded process belonged to a previous boot; no current control was changed".into());
                },
            }
            Ok(record.clone())
        })
    }

    #[cfg(target_os = "linux")]
    fn change<T>(
        &self,
        clock: &MitigationClock,
        change: impl FnOnce(&mut MitigationLedger) -> Result<T, String>,
    ) -> Result<T, String> {
        clock.validate()?;
        let directory = open_directory(&self.base_dir)?.ok_or("mitigation directory is missing")?;
        let _lock = lock_store(&directory)?;
        let mut ledger = self
            .read_at(&directory)?
            .ok_or("mitigation ledger is missing")?;
        if let Some(last) = &ledger.last_clock {
            clock.elapsed_since(last)?;
        }
        let result = change(&mut ledger)?;
        ledger.revision = ledger
            .revision
            .checked_add(1)
            .ok_or("mitigation ledger revision overflow")?;
        ledger.last_clock = Some(clock.clone());
        let mut marker = read_owned_json::<InitializationMarker>(&directory, MARKER_FILE, 2048)?
            .ok_or("mitigation initialization history disappeared")?;
        marker.revision = ledger.revision;
        ledger.validate(&marker, &self.host_id)?;
        self.write_at(&directory, &ledger)?;
        // A crash between these durable publications is deliberately closed:
        // the retained ledger and marker revisions disagree, so no fresh
        // admission can silently forget a reservation or reuse its budget.
        let marker_bytes = serde_json::to_vec(&marker).map_err(|e| e.to_string())?;
        crate::session::write_serialized_json_at(
            &self.base_dir.join(MARKER_FILE),
            &directory,
            &marker_bytes,
        )
        .map_err(|e| e.to_string())?;
        Ok(result)
    }

    #[cfg(not(target_os = "linux"))]
    fn change<T>(
        &self,
        _clock: &MitigationClock,
        _change: impl FnOnce(&mut MitigationLedger) -> Result<T, String>,
    ) -> Result<T, String> {
        Err("automatic pressure mitigation is supported only on Linux".into())
    }

    #[cfg(target_os = "linux")]
    fn read_at(&self, directory: &std::fs::File) -> Result<Option<MitigationLedger>, String> {
        let marker = read_owned_json::<InitializationMarker>(directory, MARKER_FILE, 2048)?;
        let ledger = read_owned_json::<MitigationLedger>(
            directory,
            MITIGATION_LEDGER_FILE,
            MAX_LEDGER_BYTES,
        )?;
        match (marker, ledger) {
            (None, None) => Ok(None),
            (Some(marker), Some(ledger)) => {
                if marker.schema_version != SCHEMA_VERSION
                    || !uuid::Uuid::parse_str(&marker.generation)
                        .is_ok_and(|id| id.to_string() == marker.generation)
                {
                    return Err("invalid mitigation initialization history".into());
                }
                ledger.validate(&marker, &self.host_id)?;
                Ok(Some(ledger))
            }
            _ => Err(
                "mitigation ledger or initialization history is missing; refusing to reset budgets"
                    .into(),
            ),
        }
    }

    #[cfg(target_os = "linux")]
    fn write_at(&self, directory: &std::fs::File, ledger: &MitigationLedger) -> Result<(), String> {
        let bytes = serde_json::to_vec(ledger).map_err(|e| e.to_string())?;
        if bytes.len() > MAX_LEDGER_BYTES {
            return Err("mitigation ledger exceeds its byte budget".into());
        }
        crate::session::write_serialized_json_at(
            &self.base_dir.join(MITIGATION_LEDGER_FILE),
            directory,
            &bytes,
        )
        .map_err(|e| e.to_string())
    }
}

pub fn is_memory_regime(regime: RegimeKind) -> bool {
    matches!(
        regime,
        RegimeKind::MemoryExhaustion | RegimeKind::MemoryFullStall
    )
}

fn require_enabled(policy: &AutoMitigationPolicy) -> Result<(), String> {
    policy.validate()?;
    if !policy.enabled || policy.allowed_actions.is_empty() {
        return Err("automatic pressure mitigation is not explicitly enabled".into());
    }
    Ok(())
}

fn require_allowed_action(policy: &AutoMitigationPolicy, action: Action) -> Result<(), String> {
    let control = match action {
        Action::CapMemory => AutoMitigationAction::CapMemory,
        Action::Throttle => AutoMitigationAction::Throttle,
        _ => return Err("action is not an automatic pressure remedy".into()),
    };
    if !policy.allowed_actions.contains(&control) {
        return Err("the automatic pressure remedy is not explicitly allowed".into());
    }
    Ok(())
}

/// Check a proposed total charge without reserving it. Candidate selection uses
/// this same exact comparison so an oversized candidate cannot hide a smaller fit.
pub fn check_memory_budget(
    policy: &AutoMitigationPolicy,
    bytes: u64,
    total: u64,
) -> Result<(), String> {
    policy.validate()?;
    // Compare integer bytes against the exact finite binary fraction. Casting
    // large byte counts to f64 could otherwise round an over-budget admission
    // down onto the allowed boundary.
    let bits = policy.max_affected_memory_fraction.to_bits();
    let exponent = (bits >> 52) & 0x7ff;
    let mantissa = (bits & ((1u64 << 52) - 1)) | if exponent == 0 { 0 } else { 1u64 << 52 };
    let shift = if exponent == 0 { 1074 } else { 1075 - exponent };
    let product = u128::from(total) * u128::from(mantissa);
    let allowed = if shift >= 128 { 0 } else { product >> shift };
    if total == 0
        || bytes > policy.max_affected_memory_bytes
        || bytes > total
        || u128::from(bytes) > allowed
    {
        return Err("mitigation exceeds the affected-memory budget".into());
    }
    Ok(())
}

/// CPU charges describe the entire capacity touched by a throttle. Arithmetic
/// never rounds a charge down onto a fractional policy boundary.
pub fn check_cpu_budget(
    policy: &AutoMitigationPolicy,
    cores: f64,
    host_cpu_count: u32,
) -> Result<(), String> {
    policy.validate()?;
    if !cores.is_finite()
        || cores <= 0.0
        || host_cpu_count == 0
        || cores > f64::from(host_cpu_count)
        || cores > policy.max_affected_cpu_cores
        || !within_cpu_fraction(cores, host_cpu_count, policy.max_affected_cpu_fraction)
    {
        return Err("mitigation exceeds the affected-CPU budget".into());
    }
    Ok(())
}

/// Compare exact binary representations, avoiding a rounded-up product of
/// host capacity and the configured fraction accepting an oversized charge.
fn within_cpu_fraction(cores: f64, count: u32, fraction: f64) -> bool {
    let parts = |value: f64| {
        let bits = value.to_bits();
        let exponent = ((bits >> 52) & 0x7ff) as i32;
        let mantissa = (bits & ((1u64 << 52) - 1)) | if exponent == 0 { 0 } else { 1u64 << 52 };
        (
            u128::from(mantissa),
            if exponent == 0 {
                -1074
            } else {
                exponent - 1075
            },
        )
    };
    let (left, left_exponent) = parts(cores);
    let (right, right_exponent) = parts(fraction);
    let right = right * u128::from(count);
    let shift = left_exponent - right_exponent;
    if shift >= 0 {
        u32::try_from(shift)
            .ok()
            .and_then(|shift| 1u128.checked_shl(shift))
            .and_then(|factor| left.checked_mul(factor))
            .is_some_and(|left| left <= right)
    } else {
        u32::try_from(-shift)
            .ok()
            .and_then(|shift| 1u128.checked_shl(shift))
            .and_then(|factor| right.checked_mul(factor))
            .is_none_or(|right| left <= right)
    }
}

/// Error-free addition exposes a positive rounding residual. Round upward only
/// then; exact boundaries such as two half-core controls remain exactly one.
pub fn add_cpu_charge(total: f64, additional: f64) -> Result<f64, String> {
    if !total.is_finite() || !additional.is_finite() || total < 0.0 || additional < 0.0 {
        return Err("invalid CPU mitigation charge".into());
    }
    let sum = total + additional;
    if !sum.is_finite() {
        return Err("mitigation CPU budget overflow".into());
    }
    let second = sum - total;
    let residual = (total - (sum - second)) + (additional - second);
    let charged = if residual > 0.0 { sum.next_up() } else { sum };
    if !charged.is_finite() {
        return Err("mitigation CPU budget overflow".into());
    }
    Ok(charged)
}

fn validate_automatic_action(action: &PlanAction, expected: Action) -> Result<(), String> {
    if action.action != expected
        || action.routing != ActionRouting::Direct
        || action.stage != 0
        || action.blocked
        || action.confidence != ActionConfidence::Normal
        || action.supervisor_restart.is_some()
        || action.original_zombie_target.is_some()
        || action.d_state_diagnostics.is_some()
        || !valid_token(&action.action_id)
        || action.timeouts.execute_ms == 0
        || action.timeouts.verify_ms == 0
        || action
            .on_success
            .iter()
            .chain(&action.on_failure)
            .any(|hook| hook.action != "report_failure")
    {
        return Err(
            "automated mitigation requires one direct, unblocked pressure control without other effects"
                .into(),
        );
    }
    action.validate_signal_timing().map_err(str::to_string)?;
    if serde_json::to_vec(action).map_err(|e| e.to_string())?.len() > 64 * 1024 {
        return Err("automated control action exceeds its size budget".into());
    }
    Ok(())
}

fn validate_cap_action(action: &PlanAction) -> Result<u64, String> {
    validate_automatic_action(action, Action::CapMemory)?;
    let cap = action
        .memory_cap
        .as_ref()
        .ok_or("automated cap has no exact memory.high binding")?;
    cap.validate(&action.target).map_err(|e| e.to_string())?;
    Ok(cap.observed_current_bytes)
}

pub fn validate_throttle_action(
    action: &PlanAction,
    admission: &CpuThrottleAdmission,
    host_cpu_count: u32,
) -> Result<f64, String> {
    validate_automatic_action(action, Action::Throttle)?;
    if action.memory_cap.is_some() {
        return Err("automatic CPU throttle cannot carry a memory control".into());
    }
    admission
        .validate(&action.target)
        .map_err(|e| e.to_string())?;
    let charge = admission
        .affected_cpu_cores(host_cpu_count)
        .map_err(|e| e.to_string())?;
    if !charge.is_finite() || charge <= 0.0 || charge > f64::from(host_cpu_count) {
        return Err("automatic CPU throttle has an invalid affected capacity".into());
    }
    Ok(charge)
}

/// Validate the final public plan, not an intermediate expected-loss winner.
/// The shared apply guard must independently recollect live safety evidence.
pub fn validate_cap_memory_candidate(document: &Value, action: &PlanAction) -> Result<u64, String> {
    let charge = validate_cap_action(action)?;
    let candidate = validate_pressure_candidate(document, action, "cap_memory", "memory")?;
    if candidate["memory_cap"]
        != serde_json::to_value(&action.memory_cap).map_err(|e| e.to_string())?
    {
        return Err("final candidate changed the exact admitted memory cap".into());
    }
    Ok(charge)
}

/// Require the ordinary planner's final CPU-pressure recommendation. Capturing
/// a writable controller alone never makes its process an automatic candidate.
pub fn validate_throttle_candidate(
    document: &Value,
    action: &PlanAction,
    admission: &CpuThrottleAdmission,
    host_cpu_count: u32,
) -> Result<f64, String> {
    let charge = validate_throttle_action(action, admission, host_cpu_count)?;
    let candidate = validate_pressure_candidate(document, action, "throttle", "cpu")?;
    if !candidate["memory_cap"].is_null()
        || !candidate["pressure_decision"]["shares"]["cpu"]
            .as_f64()
            .is_some_and(|value| value.is_finite() && value > 0.0 && value <= 1.0)
    {
        return Err("final CPU remedy lacks a positive attributed CPU share".into());
    }
    Ok(charge)
}

fn validate_pressure_candidate<'a>(
    document: &'a Value,
    action: &PlanAction,
    action_name: &str,
    resource: &str,
) -> Result<&'a Value, String> {
    if document["command"] != "agent plan" || !document["error"].is_null() {
        return Err("mitigation requires a successful agent plan document".into());
    }
    let plan: Plan = serde_json::from_value(document.clone())
        .map_err(|e| format!("invalid mitigation plan: {e}"))?;
    let selected: Vec<_> = plan
        .actions
        .iter()
        .filter(|item| item.target.pid == action.target.pid)
        .collect();
    if selected.len() != 1
        || plan
            .actions
            .iter()
            .filter(|item| item.action_id == action.action_id)
            .count()
            != 1
        || serde_json::to_value(selected[0]).map_err(|e| e.to_string())?
            != serde_json::to_value(action).map_err(|e| e.to_string())?
    {
        return Err("mitigation PID has a changed, mixed or multistage action set".into());
    }
    let candidates = document["candidates"]
        .as_array()
        .ok_or("mitigation plan has no candidates")?;
    let matching: Vec<_> = candidates
        .iter()
        .filter(|candidate| candidate["pid"] == action.target.pid.0)
        .collect();
    if matching.len() != 1 {
        return Err("mitigation target candidate is missing or ambiguous".into());
    }
    let candidate = matching[0];
    let pressure = &candidate["pressure_decision"];
    if candidate["recommended_action"] != action_name
        || candidate["policy_blocked"] != false
        || candidate["start_id"] != action.target.start_id.0
        || candidate["uid"] != action.target.uid
        || !matches!(candidate["state"].as_str(), Some("R" | "S"))
        || !candidate["agent_kind"].is_null()
        || !candidate["supervisor_restart"].is_null()
        || candidate["supervisor"]["status"] != "observed"
        || candidate["supervisor"]["detected"] != false
        || !candidate["supervisor"]["human_supervision_refusal"].is_null()
        || !candidate["tree_safety"].is_null()
        || pressure["enabled"] != true
        || pressure["applied"] != true
        || pressure["chosen_action"] != action_name
        || !pressure["severity"][resource]
            .as_f64()
            .is_some_and(|value| value.is_finite() && value > 0.0)
        || !pressure["modeled_pressure_relief"]
            .as_f64()
            .is_some_and(|value| value.is_finite() && value > 0.0)
    {
        return Err(
            "final candidate does not establish an eligible unsupervised pressure remedy".into(),
        );
    }
    Ok(candidate)
}

fn scope_key(record: &MitigationReservation) -> Result<(String, u64, u64, u64), String> {
    let scope = record.scope()?;
    Ok((
        scope.boot_id.clone(),
        scope.device,
        scope.inode,
        scope.mount_id,
    ))
}
fn valid_session(id: &str) -> bool {
    pt_common::SessionId::parse(id).is_some()
}
fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}
fn valid_token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}
fn validate_host(host: &str) -> Result<(), String> {
    if host.is_empty() || host.len() > 256 || host.chars().any(char::is_control) {
        Err("invalid mitigation host identity".into())
    } else {
        Ok(())
    }
}
fn bounded_reason(reason: String) -> String {
    reason.chars().take(512).collect()
}

/// Create `path` and any missing parents as private (0700 on Unix)
/// directories. The store refuses a group- or world-writable directory, and
/// `create_dir_all` follows the umask (0775 under the common 002), so a store
/// created that way could never initialize. The daemon directory that holds
/// the store must be created with this too. Existing directories keep their
/// mode; the store still checks it.
pub fn create_private_dir(path: &Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(path)
}

#[cfg(target_os = "linux")]
fn open_directory(path: &Path) -> Result<Option<std::fs::File>, String> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let directory = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(directory) => directory,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.to_string()),
    };
    let metadata = directory.metadata().map_err(|e| e.to_string())?;
    // SAFETY: geteuid has no arguments or pointer requirements.
    if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o022 != 0 {
        return Err("mitigation storage must be owned and not writable by other users".into());
    }
    Ok(Some(directory))
}

#[cfg(target_os = "linux")]
fn open_owned_file(
    directory: &std::fs::File,
    name: &str,
    flags: i32,
) -> Result<Option<std::fs::File>, String> {
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::fs::MetadataExt;
    let name = std::ffi::CString::new(name).map_err(|e| e.to_string())?;
    // SAFETY: directory is held, name is one NUL-terminated component, and a
    // newly returned descriptor is transferred exactly once into File.
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
            0o600,
        )
    };
    if fd < 0 {
        let error = std::io::Error::last_os_error();
        return if error.kind() == std::io::ErrorKind::NotFound {
            Ok(None)
        } else {
            Err(error.to_string())
        };
    }
    // SAFETY: openat returned a new owned descriptor, transferred exactly once.
    let file = unsafe { std::fs::File::from_raw_fd(fd) };
    let metadata = file.metadata().map_err(|e| e.to_string())?;
    // SAFETY: geteuid has no arguments or pointer requirements.
    let effective_uid = unsafe { libc::geteuid() };
    if !metadata.is_file()
        || metadata.nlink() != 1
        || metadata.uid() != effective_uid
        || metadata.mode() & 0o077 != 0
    {
        return Err(
            "mitigation artifacts must be private, singly linked owned regular files".into(),
        );
    }
    Ok(Some(file))
}

#[cfg(target_os = "linux")]
struct MitigationLock(std::fs::File);

#[cfg(target_os = "linux")]
impl Drop for MitigationLock {
    fn drop(&mut self) {
        use std::os::fd::AsRawFd;
        // A concurrently spawned child can hold this open file description
        // until exec. Release at the end of the ledger transaction even when
        // that child's duplicate still exists.
        // SAFETY: the owned file remains open until after Drop returns.
        unsafe { libc::flock(self.0.as_raw_fd(), libc::LOCK_UN) };
    }
}

#[cfg(target_os = "linux")]
fn acquire_store_lock(file: std::fs::File, operation: i32) -> Result<MitigationLock, String> {
    use std::os::fd::AsRawFd;
    let deadline = std::time::Instant::now() + STORE_LOCK_WAIT;
    loop {
        // SAFETY: flock operates on this owned descriptor; no pointers are passed.
        if unsafe { libc::flock(file.as_raw_fd(), operation | libc::LOCK_NB) } == 0 {
            return Ok(MitigationLock(file));
        }
        let error = std::io::Error::last_os_error();
        if !matches!(
            error.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
        ) {
            return Err(format!("cannot lock mitigation ledger: {error}"));
        }
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return Err(format!("mitigation ledger is busy: {error}"));
        }
        std::thread::sleep(remaining.min(STORE_LOCK_RETRY));
    }
}

#[cfg(target_os = "linux")]
fn lock_store(directory: &std::fs::File) -> Result<MitigationLock, String> {
    let file = open_owned_file(directory, LOCK_FILE, libc::O_RDWR | libc::O_CREAT)?
        .ok_or("mitigation lock disappeared")?;
    acquire_store_lock(file, libc::LOCK_EX)
}

#[cfg(target_os = "linux")]
fn read_lock_store(directory: &std::fs::File) -> Result<Option<MitigationLock>, String> {
    let file = match open_owned_file(directory, LOCK_FILE, libc::O_RDONLY)? {
        Some(file) => file,
        None => {
            let has_history = open_owned_file(directory, MARKER_FILE, libc::O_RDONLY)?.is_some()
                || open_owned_file(directory, MITIGATION_LEDGER_FILE, libc::O_RDONLY)?.is_some();
            if !has_history {
                // Read-only status must not initialize an unused store.
                return Ok(None);
            }
            // An initializer may have published the lock and history since
            // our first lookup. Join its lock if present; never read existing
            // history unlocked or silently create missing coordination state.
            open_owned_file(directory, LOCK_FILE, libc::O_RDONLY)?
                .ok_or("mitigation history exists but its coordination lock is missing")?
        }
    };
    acquire_store_lock(file, libc::LOCK_SH).map(Some)
}

#[cfg(target_os = "linux")]
fn read_owned_json<T: serde::de::DeserializeOwned>(
    directory: &std::fs::File,
    name: &str,
    max: usize,
) -> Result<Option<T>, String> {
    use std::io::Read;
    let Some(file) = open_owned_file(directory, name, libc::O_RDONLY)? else {
        return Ok(None);
    };
    if file.metadata().map_err(|e| e.to_string())?.len() > max as u64 {
        return Err(format!("{name} exceeds its storage budget"));
    }
    let mut bytes = Vec::new();
    file.take(max as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() > max {
        return Err(format!("{name} grew beyond its storage budget"));
    }
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|e| format!("invalid {name}: {e}; refusing to reset mitigation state"))
}

#[cfg(target_os = "linux")]
fn write_new_marker(
    directory: &std::fs::File,
    marker: &InitializationMarker,
) -> Result<(), String> {
    use std::io::Write;
    let mut file = open_owned_file(
        directory,
        MARKER_FILE,
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
    )?
    .ok_or("mitigation initialization marker disappeared")?;
    let bytes = serde_json::to_vec(marker).map_err(|e| e.to_string())?;
    file.write_all(&bytes)
        .and_then(|()| file.sync_all())
        .map_err(|e| e.to_string())?;
    directory.sync_all().map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use pt_common::{IdentityQuality, ProcessIdentity, StartId};
    use serde_json::json;

    const HOST: &str = "test-mitigation-host";
    const BOOT: &str = "11111111-2222-4333-8444-555555555555";
    const MIB: u64 = 1024 * 1024;

    /// A private existing directory, as `MitigationStore::open` creates one.
    /// A plain tempdir follows the umask (0775 under 002), which the store
    /// correctly refuses.
    #[cfg(target_os = "linux")]
    fn private_dir() -> tempfile::TempDir {
        use std::os::unix::fs::PermissionsExt;
        let private = tempfile::tempdir().unwrap();
        std::fs::set_permissions(private.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        private
    }

    /// The store creates its directories private whatever the umask: under
    /// 002 the previous create_dir_all made 0775, which open then refused.
    #[cfg(target_os = "linux")]
    #[test]
    fn open_creates_private_storage_whatever_the_umask() {
        use std::os::unix::fs::PermissionsExt;
        let parent = private_dir();
        let base = parent.path().join("daemon").join("mitigation");
        MitigationStore::open(&base, HOST).unwrap();
        for created in [base.parent().unwrap(), base.as_path()] {
            assert_eq!(
                std::fs::metadata(created).unwrap().permissions().mode() & 0o777,
                0o700,
                "{}",
                created.display()
            );
        }
        assert!(MitigationStore::load(&base, HOST).unwrap().is_some());
        // An existing shared directory is still refused, never silently fixed.
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o770)).unwrap();
        assert!(MitigationStore::open(&base, HOST).is_err());
        assert!(MitigationStore::load(&base, HOST).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn snapshots_distinguish_in_progress_publication_from_interrupted_history() {
        let dir = private_dir();
        let store = MitigationStore::open(dir.path(), HOST).unwrap();
        let admitted = store.reserve(&policy(), request(42), &clock(1000)).unwrap();
        let directory = open_directory(dir.path()).unwrap().unwrap();
        let held = lock_store(&directory).unwrap();
        let mut ledger = store.read_at(&directory).unwrap().unwrap();
        ledger.revision += 1;
        store.write_at(&directory, &ledger).unwrap();
        let error = store.snapshot().unwrap_err();
        assert!(error.starts_with("mitigation ledger is busy:"), "{error}");

        let mut marker = read_owned_json::<InitializationMarker>(&directory, MARKER_FILE, 2048)
            .unwrap()
            .unwrap();
        marker.revision = ledger.revision;
        crate::session::write_serialized_json_at(
            &dir.path().join(MARKER_FILE),
            &directory,
            &serde_json::to_vec(&marker).unwrap(),
        )
        .unwrap();
        drop(held);
        let observed = store.snapshot().unwrap();
        assert_eq!(observed.revision, ledger.revision);
        assert_eq!(observed.reservations.len(), 1);
        assert_eq!(observed.reservations[0].id, admitted.id);
        assert_eq!(observed.reservations[0].state, MitigationState::Reserved);

        // The same partial publication without a live writer is still an
        // interrupted transaction. Synchronization must not reset its budget.
        let held = lock_store(&directory).unwrap();
        ledger.revision += 1;
        store.write_at(&directory, &ledger).unwrap();
        drop(held);
        let error = store.snapshot().unwrap_err();
        assert!(
            error.contains("generation or host identity is invalid"),
            "{error}"
        );
        assert!(store.reserve(&policy(), request(43), &clock(1001)).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn shared_snapshots_keep_writers_out_without_mutating_admission_budgets() {
        let dir = private_dir();
        let store = MitigationStore::open(dir.path(), HOST).unwrap();
        let mut settings = policy();
        settings.max_active = 2;
        let admitted = store.reserve(&settings, request(42), &clock(1000)).unwrap();
        let directory = open_directory(dir.path()).unwrap().unwrap();
        let reader = read_lock_store(&directory).unwrap().unwrap();
        let before = store.snapshot().unwrap();
        let error = store
            .reserve(&settings, request(43), &clock(1001))
            .unwrap_err();
        assert!(error.starts_with("mitigation ledger is busy:"), "{error}");
        let after = store.snapshot().unwrap();
        assert_eq!(before.revision, after.revision);
        assert_eq!(after.reservations.len(), 1);
        assert_eq!(after.reservations[0].id, admitted.id);
        drop(reader);
        store.reserve(&settings, request(43), &clock(1001)).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn status_never_initializes_storage_and_refuses_history_without_its_lock() {
        let dir = private_dir();
        let missing = dir.path().join("unused-store");
        assert!(MitigationStore::load(&missing, HOST).unwrap().is_none());
        assert!(!missing.exists());
        assert!(MitigationStore::load(dir.path(), HOST).unwrap().is_none());
        assert!(std::fs::read_dir(dir.path()).unwrap().next().is_none());

        let store = MitigationStore::open(dir.path(), HOST).unwrap();
        store.reserve(&policy(), request(42), &clock(1000)).unwrap();
        std::fs::rename(
            dir.path().join(LOCK_FILE),
            dir.path().join("displaced-lock"),
        )
        .unwrap();
        let error = store.snapshot().unwrap_err();
        assert!(error.contains("coordination lock is missing"), "{error}");
        assert!(!dir.path().join(LOCK_FILE).exists());
    }

    fn clock(ms: u64) -> MitigationClock {
        MitigationClock {
            boot_id: BOOT.into(),
            boottime_ms: ms,
            unix_ms: 1_700_000_000_000 + ms,
            time_namespace_device: 1,
            time_namespace_inode: 2,
        }
    }

    fn policy() -> AutoMitigationPolicy {
        AutoMitigationPolicy {
            enabled: true,
            allowed_actions: vec![AutoMitigationAction::CapMemory],
            ..AutoMitigationPolicy::default()
        }
    }

    fn action(pid: u32) -> PlanAction {
        let target = ProcessIdentity::full(
            pid,
            StartId::from_linux(BOOT, 100, pid),
            1000,
            Some(pid),
            Some(pid + 100),
            IdentityQuality::Full,
        );
        let cap = crate::action::memory_cap::MemoryCapPlan {
            target: target.clone(),
            scope: crate::action::reversal::ReversalScope {
                cgroup_path: format!("/user.slice/owned/workload-{pid}"),
                device: 1,
                inode: u64::from(pid),
                mount_id: 3,
                boot_id: BOOT.into(),
                mount_namespace_device: 4,
                mount_namespace_inode: 5,
                cgroup_namespace_device: 6,
                cgroup_namespace_inode: 7,
            },
            limit_bytes: 180 * MIB,
            observed_high_bytes: None,
            observed_current_bytes: 200 * MIB,
            observed_low_bytes: 0,
            observed_min_bytes: 0,
            page_size_bytes: 4096,
        };
        // Deserialize the public wire shape through the real PlanAction type;
        // MemoryCapPlan::validate checks the real cap/identity invariants.
        serde_json::from_value(json!({
            "action_id": format!("act-{pid}"), "target": target, "action": "cap_memory",
            "order": 0, "stage": 0, "timeouts": crate::plan::ActionTimeouts::default(),
            "pre_checks": ["verify_identity", "check_not_protected", "check_session_safety", "check_supervisor", "check_agent_supervision"],
            "rationale": {}, "on_success": [], "on_failure": [{"action":"report_failure"}],
            "blocked": false, "memory_cap": cap,
        })).unwrap()
    }

    fn request(pid: u32) -> MitigationAdmissionRequest {
        MitigationAdmissionRequest {
            incident_session_id: "pt-20260115-120000-abcd".into(),
            session_id: "pt-20260115-120001-abcd".into(),
            canonical_plan_sha256: "a".repeat(64),
            raw_plan_sha256: "b".repeat(64),
            pressure_config_sha256: "c".repeat(64),
            action: action(pid),
            regime: RegimeKind::MemoryExhaustion,
            affected_memory_bytes: 200 * MIB,
            host_memory_total_bytes: 8 * 1024 * MIB,
            cpu_throttle: None,
            host_cpu_count: 0,
            affected_cpu_cores: 0.0,
        }
    }

    fn cpu_policy() -> AutoMitigationPolicy {
        AutoMitigationPolicy {
            enabled: true,
            allowed_actions: vec![
                AutoMitigationAction::CapMemory,
                AutoMitigationAction::Throttle,
            ],
            max_affected_cpu_cores: 2.0,
            max_affected_cpu_fraction: 0.25,
            max_active: 4,
            max_units_per_hour: 8,
            ..AutoMitigationPolicy::default()
        }
    }

    fn cpu_request(pid: u32) -> MitigationAdmissionRequest {
        let mut request = request(pid);
        let cap = request.action.memory_cap.take().unwrap();
        request.action.action = Action::Throttle;
        request.regime = RegimeKind::CpuContention;
        request.affected_memory_bytes = 0;
        request.host_memory_total_bytes = 0;
        request.host_cpu_count = 8;
        request.affected_cpu_cores = 1.0;
        request.cpu_throttle = Some(CpuThrottleAdmission {
            target: request.action.target.clone(),
            scope: cap.scope,
            before_quota_us: 100_000,
            before_period_us: 100_000,
            applied_quota_us: 25_000,
            applied_period_us: 100_000,
        });
        request
    }

    fn cpu_document(action: &PlanAction) -> Value {
        let mut document = document(action);
        let candidate = &mut document["candidates"][0];
        candidate["recommended_action"] = json!("throttle");
        candidate["pressure_decision"] = json!({
            "enabled":true, "applied":true, "chosen_action":"throttle",
            "severity":{"cpu":1.0}, "shares":{"cpu":0.125},
            "modeled_pressure_relief":0.1
        });
        document
    }

    #[test]
    fn cpu_candidate_requires_exact_final_cpu_remedy_and_controller() {
        let request = cpu_request(42);
        let admission = request.cpu_throttle.as_ref().unwrap();
        let original = cpu_document(&request.action);
        let validate = |document: &Value, action: &PlanAction, cpu: &CpuThrottleAdmission| {
            validate_throttle_candidate(document, action, cpu, request.host_cpu_count)
        };
        assert_eq!(
            validate(&original, &request.action, admission).unwrap(),
            1.0
        );
        for mutation in [
            "review",
            "memory",
            "zero_share",
            "missing_share",
            "too_large_share",
            "mixed",
            "protected",
            "agent",
            "supervised",
        ] {
            let mut changed = original.clone();
            match mutation {
                "review" => changed["candidates"][0]["recommended_action"] = json!("review"),
                "memory" => {
                    changed["candidates"][0]["pressure_decision"]["severity"] =
                        json!({"memory":1.0})
                }
                "zero_share" => {
                    changed["candidates"][0]["pressure_decision"]["shares"]["cpu"] = json!(0.0)
                }
                "missing_share" => {
                    changed["candidates"][0]["pressure_decision"]["shares"] = Value::Null
                }
                "too_large_share" => {
                    changed["candidates"][0]["pressure_decision"]["shares"]["cpu"] = json!(1.01)
                }
                "mixed" => changed["actions"]
                    .as_array_mut()
                    .unwrap()
                    .push(serde_json::to_value(&request.action).unwrap()),
                "protected" => changed["candidates"][0]["policy_blocked"] = json!(true),
                "agent" => changed["candidates"][0]["agent_kind"] = json!("codex"),
                "supervised" => changed["candidates"][0]["supervisor"]["detected"] = json!(true),
                _ => unreachable!(),
            }
            assert!(
                validate(&changed, &request.action, admission).is_err(),
                "{mutation}"
            );
        }
        let mut foreign = admission.clone();
        foreign.target.uid += 1;
        assert!(validate(&original, &request.action, &foreign).is_err());
        let mut different_effect = request.action.clone();
        different_effect.memory_cap = action(42).memory_cap;
        assert!(validate(&original, &different_effect, admission).is_err());
        different_effect = request.action.clone();
        different_effect.stage = 1;
        assert!(validate(&original, &different_effect, admission).is_err());
    }

    #[test]
    fn cpu_budget_charges_prior_capacity_and_exact_fraction_boundaries() {
        let settings = cpu_policy();
        let request = cpu_request(42);
        let mut admission = request.cpu_throttle.clone().unwrap();
        assert_eq!(
            validate_throttle_action(&request.action, &admission, 8).unwrap(),
            1.0
        );
        let mut tight = settings.clone();
        tight.max_affected_cpu_cores = 0.5;
        assert!(
            check_cpu_budget(&tight, 1.0, 8).is_err(),
            "the quarter-core new limit is not the affected-capacity charge"
        );
        admission.before_quota_us = -1;
        let full = validate_throttle_action(&request.action, &admission, 8).unwrap();
        assert_eq!(full, 8.0);
        assert!(check_cpu_budget(&settings, full, 8).is_err());
        admission.before_quota_us = 1_600_000;
        assert_eq!(
            validate_throttle_action(&request.action, &admission, 8).unwrap(),
            8.0
        );
        for invalid in [0.0, -1.0, f64::NAN, f64::INFINITY] {
            assert!(check_cpu_budget(&settings, invalid, 8).is_err());
        }
        assert!(check_cpu_budget(&settings, 1.0, 0).is_err());
        tight = settings.clone();
        tight.max_affected_cpu_fraction = 0.1;
        assert!(check_cpu_budget(&tight, 0.3, 3).is_ok());
        assert!(
            check_cpu_budget(&tight, 0.3_f64.next_up(), 3).is_err(),
            "a rounded-up host*fraction product must not admit an oversized charge"
        );
        tight.max_affected_cpu_fraction = 0.5;
        assert!(check_cpu_budget(&tight, 1.0, 2).is_ok());
        assert!(check_cpu_budget(&tight, 1.0_f64.next_up(), 2).is_err());
        tight.max_affected_cpu_fraction = f64::MIN_POSITIVE;
        assert!(check_cpu_budget(&tight, 0.001, u32::MAX).is_err());
        assert_eq!(add_cpu_charge(0.5, 0.5).unwrap(), 1.0);
        assert!(add_cpu_charge(1.0, f64::EPSILON / 4.0).unwrap() > 1.0);
        assert!(add_cpu_charge(f64::MAX, 1.0).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cpu_reservations_bind_charges_and_preserve_legacy_memory_ledgers() {
        let dir = private_dir();
        let store = MitigationStore::open(dir.path(), HOST).unwrap();
        let original = cpu_request(42);
        assert!(
            store
                .reserve(&policy(), original.clone(), &clock(1000))
                .is_err(),
            "CPU control needs its own explicit allowlist entry"
        );
        for mutation in [
            "missing",
            "undercharge",
            "capacity",
            "regime",
            "mixed",
            "target",
            "quota",
        ] {
            let mut changed = original.clone();
            match mutation {
                "missing" => changed.cpu_throttle = None,
                "undercharge" => changed.affected_cpu_cores = 0.25,
                "capacity" => changed.host_cpu_count = 0,
                "regime" => changed.regime = RegimeKind::MemoryExhaustion,
                "mixed" => changed.affected_memory_bytes = 1,
                "target" => changed.cpu_throttle.as_mut().unwrap().target.uid += 1,
                "quota" => changed.cpu_throttle.as_mut().unwrap().applied_quota_us = 50_000,
                _ => unreachable!(),
            }
            assert!(
                store.reserve(&cpu_policy(), changed, &clock(1000)).is_err(),
                "{mutation}"
            );
        }
        let saved = store
            .reserve(&cpu_policy(), original, &clock(1000))
            .unwrap();
        let reopened = MitigationStore::open(dir.path(), HOST)
            .unwrap()
            .find(&saved.id)
            .unwrap();
        assert_eq!(reopened.cpu_throttle, saved.cpu_throttle);
        assert_eq!(reopened.affected_cpu_cores, 1.0);
        assert!(
            reopened
                .validate_for_apply(
                    &cpu_policy(),
                    HOST,
                    &reopened.session_id,
                    &reopened.canonical_plan_sha256,
                    &reopened.raw_plan_sha256,
                    &reopened.action,
                    &clock(1001),
                )
                .is_ok()
        );
        assert!(
            reopened
                .validate_for_apply(
                    &policy(),
                    HOST,
                    &reopened.session_id,
                    &reopened.canonical_plan_sha256,
                    &reopened.raw_plan_sha256,
                    &reopened.action,
                    &clock(1001),
                )
                .is_err()
        );
        let mut legacy = serde_json::to_value(request(43)).unwrap();
        for field in ["cpu_throttle", "host_cpu_count", "affected_cpu_cores"] {
            legacy.as_object_mut().unwrap().remove(field);
        }
        let legacy: MitigationAdmissionRequest = serde_json::from_value(legacy).unwrap();
        assert!(legacy.cpu_throttle.is_none());
        assert_eq!(legacy.affected_cpu_cores, 0.0);
        let memory = store.reserve(&cpu_policy(), legacy, &clock(1002)).unwrap();
        let mut legacy_record = serde_json::to_value(memory).unwrap();
        for field in ["cpu_throttle", "host_cpu_count", "affected_cpu_cores"] {
            legacy_record.as_object_mut().unwrap().remove(field);
        }
        serde_json::from_value::<MitigationReservation>(legacy_record)
            .unwrap()
            .validate(HOST)
            .unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn mixed_controls_share_admission_counts_and_recheck_both_resource_budgets() {
        let dir = private_dir();
        let store = MitigationStore::open(dir.path(), HOST).unwrap();
        let settings = cpu_policy();
        let memory = store.reserve(&settings, request(42), &clock(1000)).unwrap();
        let cpu = store
            .reserve(&settings, cpu_request(43), &clock(1001))
            .unwrap();
        let mut overlapping = cpu_request(44);
        overlapping.cpu_throttle.as_mut().unwrap().scope =
            memory.action.memory_cap.as_ref().unwrap().scope.clone();
        assert!(
            store.reserve(&settings, overlapping, &clock(1002)).is_err(),
            "different controllers cannot take ownership of the same cgroup"
        );
        let mut limited = settings.clone();
        limited.max_active = 2;
        assert!(
            store
                .reserve(&limited, cpu_request(44), &clock(1002))
                .is_err()
        );
        limited = settings.clone();
        limited.max_active = 2;
        limited.max_units_per_hour = 2;
        assert!(store.reserve(&limited, request(44), &clock(1002)).is_err());
        let other = store
            .reserve(&settings, cpu_request(44), &clock(1002))
            .unwrap();
        assert!(
            store
                .reserve(&settings, cpu_request(45), &clock(1003))
                .is_err(),
            "full affected CPU charges accumulate"
        );
        let ledger = store.snapshot().unwrap();
        let total_memory = Some(memory.host_memory_total_bytes);
        assert!(
            ledger
                .validate_admission_with_capacity(
                    &settings,
                    &other.id,
                    &clock(1003),
                    total_memory,
                    Some(8)
                )
                .is_ok()
        );
        assert!(
            ledger
                .validate_admission_with_capacity(
                    &settings,
                    &memory.id,
                    &clock(1003),
                    total_memory,
                    Some(4)
                )
                .is_err(),
            "memory admission must recheck outstanding CPU capacity after hotplug"
        );
        assert!(
            ledger
                .validate_admission_with_capacity(
                    &settings,
                    &memory.id,
                    &clock(1003),
                    total_memory,
                    Some(16)
                )
                .is_err(),
            "CPU capacity increases can expand the full affected scope of an existing quota"
        );
        assert!(
            ledger
                .validate_admission_with_capacity(&settings, &cpu.id, &clock(1003), None, Some(8))
                .is_err()
        );
        assert!(
            ledger
                .validate_admission_with_capacity(
                    &settings,
                    &memory.id,
                    &clock(1003),
                    total_memory,
                    None
                )
                .is_err()
        );
        limited = settings.clone();
        limited.max_affected_cpu_cores = 1.5;
        assert!(
            ledger
                .validate_admission(&limited, &memory.id, &clock(1003))
                .is_err()
        );
        limited = settings.clone();
        limited.max_affected_memory_bytes = 199 * MIB;
        assert!(
            ledger
                .validate_admission(&limited, &cpu.id, &clock(1003))
                .is_err()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn uncertain_cpu_restore_retains_capacity_and_only_cpu_recovery_releases_control() {
        let dir = private_dir();
        let store = MitigationStore::open(dir.path(), HOST).unwrap();
        let mut settings = cpu_policy();
        settings.max_affected_cpu_cores = 1.0;
        let saved = store
            .reserve(&settings, cpu_request(42), &clock(1000))
            .unwrap();
        store
            .update(
                &saved.id,
                MitigationUpdate::Applied {
                    attempt_id: "cpu-receipt".into(),
                },
                &clock(1001),
            )
            .unwrap();
        let ledger = store.snapshot().unwrap();
        assert!(
            ledger
                .records_due_for_restore(
                    &clock(1002),
                    &BTreeSet::from([RegimeKind::MemoryExhaustion]),
                    false
                )
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            ledger
                .records_due_for_restore(
                    &clock(1002),
                    &BTreeSet::from([RegimeKind::CpuContention]),
                    false
                )
                .unwrap()
                .len(),
            1
        );
        store
            .update(&saved.id, MitigationUpdate::Restoring, &clock(1002))
            .unwrap();
        let failed = store
            .update(
                &saved.id,
                MitigationUpdate::RestoreFailed {
                    reason: "quota readback unavailable".into(),
                },
                &clock(1003),
            )
            .unwrap();
        assert_eq!(failed.state, MitigationState::Restoring);
        assert_eq!(failed.affected_cpu_cores, 1.0);
        assert!(
            store
                .reserve(&settings, cpu_request(43), &clock(HOUR_MS + 2000))
                .is_err(),
            "TTL and hourly expiry cannot refund uncertain CPU capacity"
        );
        store
            .update(
                &saved.id,
                MitigationUpdate::ObservedRestored {
                    attempt_id: "cpu-receipt".into(),
                },
                &clock(HOUR_MS + 2001),
            )
            .unwrap();
        assert!(
            store
                .reserve(&settings, cpu_request(43), &clock(HOUR_MS + 2002))
                .is_ok()
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cpu_restore_requires_exact_admitted_quota_scope_and_recovery_lease() {
        use crate::action::reversal::{
            FreezeLease, ReversalOperation, ReversalRecord, ReversalStatus, ReversalValue,
        };
        use sha2::{Digest, Sha256};
        let dir = private_dir();
        let store = MitigationStore::open(dir.path(), HOST).unwrap();
        let saved = store
            .reserve(&cpu_policy(), cpu_request(42), &clock(1000))
            .unwrap();
        let saved = store
            .update(
                &saved.id,
                MitigationUpdate::Applied {
                    attempt_id: "cpu-receipt".into(),
                },
                &clock(1001),
            )
            .unwrap();
        let cpu = saved.cpu_throttle.as_ref().unwrap();
        let receipt = ReversalRecord {
            version: 1,
            sequence: 1,
            session_id: saved.session_id.clone(),
            plan_sha256: saved.raw_plan_sha256.clone(),
            attempt_id: "cpu-receipt".into(),
            action_id: saved.action.action_id.clone(),
            action: Action::Throttle,
            target: saved.action.target.clone(),
            routing: saved.action.routing.clone(),
            original_zombie_target: None,
            memory_cap: None,
            cpu_throttle: None,
            status: ReversalStatus::Applied,
            operation: ReversalOperation::CgroupV2 {
                scope: cpu.scope.clone(),
                before: ReversalValue::CpuMax {
                    quota_us: cpu.before_quota_us,
                    period_us: cpu.before_period_us,
                },
                applied: ReversalValue::CpuMax {
                    quota_us: cpu.applied_quota_us,
                    period_us: cpu.applied_period_us,
                },
                verify_timeout_ms: saved.action.timeouts.verify_ms,
            },
            detail: None,
            prepared_at: "2026-01-15T12:00:01Z".into(),
            updated_at: "2026-01-15T12:00:01Z".into(),
            restorations: Vec::new(),
            freeze_lease: Some(FreezeLease {
                created_boottime_ms: 1000,
                expires_boottime_ms: saved.expires_boottime_ms,
                time_namespace_device: 1,
                time_namespace_inode: 2,
                approved_action: saved.action.clone(),
                approved_action_sha256: hex::encode(Sha256::digest(
                    serde_json::to_vec(&saved.action).unwrap(),
                )),
                approved_plan_sha256: saved.raw_plan_sha256.clone(),
                recovery_attempts: 0,
                last_recovery_boottime_ms: None,
            }),
        };
        assert!(
            saved
                .inspected_restore_receipt(std::slice::from_ref(&receipt))
                .is_ok()
        );
        for mutation in [
            "before", "applied", "period", "scope", "target", "attempt", "kind", "lease",
        ] {
            let mut changed = receipt.clone();
            match mutation {
                "before" | "applied" | "period" | "scope" | "kind" => {
                    let ReversalOperation::CgroupV2 {
                        scope,
                        before,
                        applied,
                        ..
                    } = &mut changed.operation
                    else {
                        unreachable!()
                    };
                    match mutation {
                        "before" => {
                            *before = ReversalValue::CpuMax {
                                quota_us: 200_000,
                                period_us: 100_000,
                            }
                        }
                        "applied" => {
                            *applied = ReversalValue::CpuMax {
                                quota_us: 50_000,
                                period_us: 100_000,
                            }
                        }
                        "period" => {
                            *applied = ReversalValue::CpuMax {
                                quota_us: 50_000,
                                period_us: 200_000,
                            }
                        }
                        "scope" => scope.inode += 1,
                        "kind" => {
                            *applied = ReversalValue::MemoryHigh {
                                limit_bytes: Some(1024),
                            }
                        }
                        _ => unreachable!(),
                    }
                }
                "target" => changed.target.uid += 1,
                "attempt" => changed.attempt_id = "other-attempt".into(),
                "lease" => changed.freeze_lease = None,
                _ => unreachable!(),
            }
            assert!(
                saved.inspected_restore_receipt(&[changed]).is_err(),
                "{mutation}"
            );
        }
    }

    fn document(action: &PlanAction) -> Value {
        json!({
            "command": "agent plan", "host_id": HOST,
            "plan_id": "plan-test", "session_id": "pt-20260115-120001-abcd",
            "generated_at": "2026-01-15T12:00:01Z", "policy_id": null,
            "policy_version": "1.0.0", "actions": [action], "pre_toggled": [],
            "gates_summary": {"total_candidates":1,"blocked_candidates":0,"pre_toggled_actions":0},
            "candidates": [{
                "pid":action.target.pid.0,"start_id":action.target.start_id,"uid":action.target.uid,
                "state":"S","recommended_action":"cap_memory","policy_blocked":false,
                "agent_kind":null,"supervisor_restart":null,
                "supervisor":{"status":"observed","detected":false,"human_supervision_refusal":null},
                "memory_cap":action.memory_cap,
                "pressure_decision":{"enabled":true,"applied":true,"chosen_action":"cap_memory","severity":{"memory":1.0},"modeled_pressure_relief":0.2}
            }]
        })
    }

    #[test]
    fn pure_selection_requires_final_actionable_memory_candidate_and_exact_scope() {
        let selected = action(42);
        let original = document(&selected);
        assert_eq!(
            validate_cap_memory_candidate(&original, &selected).unwrap(),
            200 * MIB
        );
        for mutation in [
            "review",
            "agent",
            "supervised",
            "unknown_supervision",
            "pid_birth",
            "blocked",
            "no_pressure",
            "zero_relief",
            "mixed_actions",
            "duplicate_candidate",
            "changed_cap",
        ] {
            let mut changed = original.clone();
            match mutation {
                "review" => changed["candidates"][0]["recommended_action"] = json!("review"),
                "agent" => changed["candidates"][0]["agent_kind"] = json!("codex"),
                "supervised" => changed["candidates"][0]["supervisor"]["detected"] = json!(true),
                "unknown_supervision" => {
                    changed["candidates"][0]["supervisor"]["status"] = json!("unknown")
                }
                "pid_birth" => {
                    changed["candidates"][0]["start_id"] = json!(StartId::from_linux(BOOT, 101, 42))
                }
                "blocked" => changed["candidates"][0]["policy_blocked"] = json!(true),
                "no_pressure" => {
                    changed["candidates"][0]["pressure_decision"]["applied"] = json!(false)
                }
                "zero_relief" => {
                    changed["candidates"][0]["pressure_decision"]["modeled_pressure_relief"] =
                        json!(0)
                }
                "mixed_actions" => {
                    let mut kill = changed["actions"][0].clone();
                    kill["action"] = json!("kill");
                    changed["actions"].as_array_mut().unwrap().push(kill);
                }
                "duplicate_candidate" => {
                    let duplicate = changed["candidates"][0].clone();
                    changed["candidates"]
                        .as_array_mut()
                        .unwrap()
                        .push(duplicate);
                }
                "changed_cap" => {
                    changed["actions"][0]["memory_cap"]["limit_bytes"] = json!(179 * MIB)
                }
                _ => unreachable!(),
            }
            assert!(
                validate_cap_memory_candidate(&changed, &selected).is_err(),
                "{mutation}"
            );
        }
        for forbidden in [
            Action::Kill,
            Action::Restart,
            Action::Renice,
            Action::Pause,
            Action::Throttle,
        ] {
            let mut changed = selected.clone();
            changed.action = forbidden;
            assert!(validate_cap_action(&changed).is_err());
        }
    }

    #[test]
    fn fractional_budget_uses_exact_integer_bytes_at_large_boundaries() {
        let mut settings = policy();
        settings.max_affected_memory_bytes = u64::MAX;
        settings.max_affected_memory_fraction = 0.5;
        let boundary = u64::MAX / 2;
        assert!(check_memory_budget(&settings, boundary, u64::MAX).is_ok());
        assert!(check_memory_budget(&settings, boundary + 1, u64::MAX).is_err());
        settings.max_affected_memory_fraction = f64::MIN_POSITIVE;
        assert!(check_memory_budget(&settings, 1, u64::MAX).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reservation_is_durable_before_return_and_bound_to_exact_action_and_clock() {
        let dir = private_dir();
        assert!(MitigationStore::load(dir.path(), HOST).unwrap().is_none());
        assert!(
            std::fs::read_dir(dir.path()).unwrap().next().is_none(),
            "read-only status must not initialize state"
        );
        let store = MitigationStore::open(dir.path(), HOST).unwrap();
        let now = clock(10_000);
        for invalid in [
            String::new(),
            "c".repeat(63),
            "C".repeat(64),
            "z".repeat(64),
        ] {
            let mut malformed = request(42);
            malformed.pressure_config_sha256 = invalid;
            assert!(store.reserve(&policy(), malformed, &now).is_err());
        }
        let mut missing = serde_json::to_value(request(42)).unwrap();
        missing
            .as_object_mut()
            .unwrap()
            .remove("pressure_config_sha256");
        assert!(serde_json::from_value::<MitigationAdmissionRequest>(missing).is_err());
        assert!(
            store
                .reserve(&AutoMitigationPolicy::default(), request(42), &now)
                .is_err()
        );
        let admission = store.reserve(&policy(), request(42), &now).unwrap();
        let restored = MitigationStore::open(dir.path(), HOST)
            .unwrap()
            .find(&admission.id)
            .unwrap();
        assert_eq!(restored.state, MitigationState::Reserved);
        assert_eq!(restored.affected_memory_bytes, 200 * MIB);
        assert_eq!(restored.pressure_config_sha256, "c".repeat(64));
        assert_eq!(
            restored.expires_boottime_ms - now.boottime_ms,
            MITIGATION_TTL_MS
        );
        let validate =
            |record: &MitigationReservation, now: &MitigationClock, action: &PlanAction| {
                record.validate_for_apply(
                    &policy(),
                    HOST,
                    &record.session_id,
                    &record.canonical_plan_sha256,
                    &record.raw_plan_sha256,
                    action,
                    now,
                )
            };
        assert!(validate(&restored, &clock(10_001), &restored.action).is_ok());
        assert!(
            validate(
                &restored,
                &clock(10_000 + MAX_ADMISSION_AGE_MS + 1),
                &restored.action
            )
            .is_err()
        );
        let mut changed = restored.action.clone();
        changed.target.uid += 1;
        assert!(validate(&restored, &now, &changed).is_err());
        let mut wrong_namespace = now.clone();
        wrong_namespace.time_namespace_inode += 1;
        assert!(validate(&restored, &wrong_namespace, &restored.action).is_err());
        assert!(validate(&restored, &clock(9_999), &restored.action).is_err());
        assert!(MitigationStore::load(dir.path(), "another-host").is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn restored_actions_keep_hourly_charges_and_pending_actions_keep_capacity() {
        let dir = private_dir();
        let store = MitigationStore::open(dir.path(), HOST).unwrap();
        let mut settings = policy();
        settings.max_units_per_hour = 1;
        let first = store.reserve(&settings, request(42), &clock(1000)).unwrap();
        assert!(store.reserve(&settings, request(43), &clock(1001)).is_err());
        store
            .update(
                &first.id,
                MitigationUpdate::Applied {
                    attempt_id: "receipt-42".into(),
                },
                &clock(1001),
            )
            .unwrap();
        store
            .update(&first.id, MitigationUpdate::Restoring, &clock(2000))
            .unwrap();
        store
            .update(&first.id, MitigationUpdate::Restored, &clock(2001))
            .unwrap();
        assert!(
            store.reserve(&settings, request(43), &clock(2002)).is_err(),
            "restoring cannot refund hourly admissions"
        );
        let next = store
            .reserve(&settings, request(43), &clock(1000 + HOUR_MS))
            .unwrap();
        assert_eq!(store.snapshot().unwrap().reservations.len(), 1);
        assert_eq!(store.snapshot().unwrap().reservations[0].id, next.id);
        assert!(
            store
                .reserve(&settings, request(44), &clock(1000 + 2 * HOUR_MS))
                .is_err(),
            "TTL elapsed is not proof of restoration"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn uncertain_receipts_cannot_be_rebound_discarded_or_executed_again() {
        let dir = private_dir();
        let store = MitigationStore::open(dir.path(), HOST).unwrap();
        let saved = store.reserve(&policy(), request(42), &clock(1000)).unwrap();
        let uncertain = store
            .update(
                &saved.id,
                MitigationUpdate::Uncertain {
                    reason: "child stopped after receipt preparation".into(),
                    attempt_id: Some("receipt-42".into()),
                },
                &clock(1001),
            )
            .unwrap();
        assert_eq!(uncertain.receipt_attempt_id.as_deref(), Some("receipt-42"));
        assert!(
            store
                .update(
                    &saved.id,
                    MitigationUpdate::Uncertain {
                        reason: "unknown".into(),
                        attempt_id: None
                    },
                    &clock(1002)
                )
                .is_err()
        );
        assert!(
            store
                .update(
                    &saved.id,
                    MitigationUpdate::NotApplied {
                        reason: "exit code failed".into()
                    },
                    &clock(1002)
                )
                .is_err()
        );
        assert!(
            store
                .update(
                    &saved.id,
                    MitigationUpdate::Applied {
                        attempt_id: "different-receipt".into()
                    },
                    &clock(1002)
                )
                .is_err()
        );
        assert!(
            store
                .snapshot()
                .unwrap()
                .validate_admission(&policy(), &saved.id, &clock(1002))
                .is_err()
        );
        assert!(store.reserve(&policy(), request(43), &clock(1002)).is_err());
        store
            .update(
                &saved.id,
                MitigationUpdate::Applied {
                    attempt_id: "receipt-42".into(),
                },
                &clock(1002),
            )
            .unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reconciliation_preserves_restoration_backoff_and_accepts_exact_external_undo() {
        let dir = private_dir();
        let store = MitigationStore::open(dir.path(), HOST).unwrap();
        let saved = store.reserve(&policy(), request(42), &clock(1000)).unwrap();
        assert!(
            store
                .update(&saved.id, MitigationUpdate::Restoring, &clock(1001))
                .is_err()
        );
        store
            .update(
                &saved.id,
                MitigationUpdate::Applied {
                    attempt_id: "receipt-42".into(),
                },
                &clock(1001),
            )
            .unwrap();
        let unknown = MitigationUpdate::Uncertain {
            reason: "receipt temporarily unreadable".into(),
            attempt_id: Some("receipt-42".into()),
        };
        assert_eq!(
            store
                .update(&saved.id, unknown.clone(), &clock(1002))
                .unwrap()
                .state,
            MitigationState::Uncertain
        );
        store
            .update(&saved.id, MitigationUpdate::Restoring, &clock(1003))
            .unwrap();
        let uncertain = store.update(&saved.id, unknown, &clock(1004)).unwrap();
        assert_eq!(uncertain.state, MitigationState::Restoring);
        assert_eq!(uncertain.restoration_attempts, 1);
        assert_eq!(uncertain.last_restoration_boottime_ms, Some(1003));
        assert!(
            store
                .update(&saved.id, MitigationUpdate::Restoring, &clock(1005))
                .is_err()
        );
        assert!(
            store
                .update(
                    &saved.id,
                    MitigationUpdate::ObservedRestored {
                        attempt_id: "wrong-receipt".into()
                    },
                    &clock(1005)
                )
                .is_err()
        );
        let restored = store
            .update(
                &saved.id,
                MitigationUpdate::ObservedRestored {
                    attempt_id: "receipt-42".into(),
                },
                &clock(1005),
            )
            .unwrap();
        assert_eq!(restored.state, MitigationState::Restored);
        assert_eq!(restored.restoration_attempts, 1);
        let second = store.reserve(&policy(), request(43), &clock(1006)).unwrap();
        let restored = store
            .update(
                &second.id,
                MitigationUpdate::ObservedRestored {
                    attempt_id: "receipt-43".into(),
                },
                &clock(1007),
            )
            .unwrap();
        assert_eq!(restored.state, MitigationState::Restored);
        assert_eq!(
            restored.restoration_attempts, 0,
            "external undo does not invent a daemon restoration attempt"
        );
        assert!(
            store.reserve(&policy(), request(44), &clock(1008)).is_err(),
            "external restoration retains hourly charges"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn receiptless_reservations_cannot_starve_expired_controls() {
        let dir = private_dir();
        let store = MitigationStore::open(dir.path(), HOST).unwrap();
        let settings = AutoMitigationPolicy {
            max_units_per_hour: 9,
            max_active: 9,
            max_affected_memory_bytes: 2 * 1024 * MIB,
            max_affected_memory_fraction: 0.5,
            ..policy()
        };
        let mut expiry = 0;
        for pid in 42..51 {
            let mut request = request(pid);
            // Session suffixes are base32 (a-z, 2-7); hex digits such as the
            // 0 in "002a" made reservation validation reject every request.
            let suffix = char::from(b'a' + u8::try_from(pid - 42).unwrap());
            request.session_id = format!("pt-20260115-120001-abc{suffix}");
            let now = clock(1000 + u64::from(pid));
            let saved = store.reserve(&settings, request, &now).unwrap();
            expiry = saved.expires_boottime_ms;
            let update = if pid < 47 {
                MitigationUpdate::Applied {
                    attempt_id: format!("receipt-{pid}"),
                }
            } else {
                MitigationUpdate::Uncertain {
                    reason: "receipt unavailable".into(),
                    attempt_id: None,
                }
            };
            store.update(&saved.id, update, &now).unwrap();
        }
        let ledger = store.snapshot().unwrap();
        let recovered = BTreeSet::new();
        let now = clock(expiry);
        assert_eq!(
            ledger
                .records_due_for_restore(&now, &recovered, false)
                .unwrap()
                .len(),
            9
        );
        let mut verified: BTreeMap<_, _> = ledger
            .reservations
            .iter()
            .filter_map(|r| Some((r.id.clone(), r.receipt_attempt_id.clone()?)))
            .collect();
        for force in [false, true] {
            let batch = ledger
                .restoration_batch(&now, &recovered, force, &verified)
                .unwrap();
            let pids: Vec<_> = batch
                .iter()
                .map(|record| record.action.target.pid.0)
                .collect();
            assert_eq!(pids, [46, 45, 44, 43]);
        }
        // Uninspected and changed receipts do not consume the four slots.
        verified.remove(&ledger.reservations[4].id);
        verified.insert(ledger.reservations[3].id.clone(), "other-attempt".into());
        let batch = ledger
            .restoration_batch(&now, &recovered, true, &verified)
            .unwrap();
        assert_eq!(
            batch
                .iter()
                .map(|r| r.action.target.pid.0)
                .collect::<Vec<_>>(),
            [44, 43, 42]
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn retained_attempt_id_requires_one_matching_lease_this_poll() {
        use crate::action::reversal::{
            FreezeLease, ReversalOperation, ReversalRecord, ReversalStatus, ReversalValue,
        };
        use sha2::{Digest, Sha256};
        let dir = private_dir();
        let store = MitigationStore::open(dir.path(), HOST).unwrap();
        let saved = store.reserve(&policy(), request(42), &clock(1000)).unwrap();
        let attempt = uuid::Uuid::new_v4().to_string();
        let saved = store
            .update(
                &saved.id,
                MitigationUpdate::Applied {
                    attempt_id: attempt.clone(),
                },
                &clock(1001),
            )
            .unwrap();
        let cap = saved.action.memory_cap.as_ref().unwrap();
        let mut record = ReversalRecord {
            version: 1,
            sequence: 1,
            session_id: saved.session_id.clone(),
            plan_sha256: saved.raw_plan_sha256.clone(),
            attempt_id: attempt.clone(),
            action_id: saved.action.action_id.clone(),
            action: saved.action.action,
            target: saved.action.target.clone(),
            routing: saved.action.routing.clone(),
            original_zombie_target: None,
            memory_cap: Some(cap.clone()),
            cpu_throttle: None,
            status: ReversalStatus::Applied,
            operation: ReversalOperation::CgroupV2 {
                scope: cap.scope.clone(),
                before: ReversalValue::MemoryHigh { limit_bytes: None },
                applied: ReversalValue::MemoryHigh {
                    limit_bytes: Some(cap.limit_bytes),
                },
                verify_timeout_ms: saved.action.timeouts.verify_ms,
            },
            detail: None,
            prepared_at: "2026-01-15T12:00:01Z".into(),
            updated_at: "2026-01-15T12:00:01Z".into(),
            restorations: Vec::new(),
            freeze_lease: Some(FreezeLease {
                created_boottime_ms: 1000,
                expires_boottime_ms: saved.expires_boottime_ms,
                time_namespace_device: 1,
                time_namespace_inode: 2,
                approved_action: saved.action.clone(),
                approved_action_sha256: hex::encode(Sha256::digest(
                    serde_json::to_vec(&saved.action).unwrap(),
                )),
                approved_plan_sha256: saved.raw_plan_sha256.clone(),
                recovery_attempts: 0,
                last_recovery_boottime_ms: None,
            }),
        };
        let ledger = store.snapshot().unwrap();
        let select = |receipts: &[ReversalRecord]| {
            let mut verified = BTreeMap::new();
            if let Ok(proof) = saved.inspected_restore_receipt(receipts) {
                verified.insert(saved.id.clone(), proof.attempt_id.clone());
            }
            ledger
                .restoration_batch(
                    &clock(saved.expires_boottime_ms),
                    &BTreeSet::new(),
                    false,
                    &verified,
                )
                .unwrap()
                .len()
        };
        assert_eq!(select(&[]), 0);
        let mut second = record.clone();
        second.attempt_id = uuid::Uuid::new_v4().to_string();
        assert_eq!(select(std::slice::from_ref(&second)), 0);
        assert_eq!(select(&[record.clone(), second]), 0);
        for status in [
            ReversalStatus::Applied,
            ReversalStatus::Verified,
            ReversalStatus::Prepared,
            ReversalStatus::Failed,
        ] {
            record.status = status;
            assert_eq!(select(std::slice::from_ref(&record)), 1);
        }
        record.status = ReversalStatus::NotApplied;
        assert_eq!(select(std::slice::from_ref(&record)), 0);
        record.status = ReversalStatus::Applied;
        record.freeze_lease.as_mut().unwrap().approved_action.order += 1;
        assert_eq!(select(std::slice::from_ref(&record)), 0);
        record.freeze_lease = None;
        assert_eq!(select(std::slice::from_ref(&record)), 0);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn restoration_needs_positive_recovery_or_ttl_and_attempts_back_off_durably() {
        let dir = private_dir();
        let store = MitigationStore::open(dir.path(), HOST).unwrap();
        let saved = store.reserve(&policy(), request(42), &clock(1000)).unwrap();
        store
            .update(
                &saved.id,
                MitigationUpdate::Applied {
                    attempt_id: "receipt-42".into(),
                },
                &clock(1001),
            )
            .unwrap();
        let ledger = store.snapshot().unwrap();
        assert!(
            ledger
                .records_due_for_restore(&clock(2000), &BTreeSet::new(), false)
                .unwrap()
                .is_empty()
        );
        let unrelated = BTreeSet::from([RegimeKind::CpuContention]);
        assert!(
            ledger
                .records_due_for_restore(&clock(2000), &unrelated, false)
                .unwrap()
                .is_empty()
        );
        let recovered = BTreeSet::from([RegimeKind::MemoryExhaustion]);
        assert_eq!(
            ledger
                .records_due_for_restore(&clock(2000), &recovered, false)
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            ledger
                .records_due_for_restore(&clock(2000), &BTreeSet::new(), true)
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            ledger
                .records_due_for_restore(&clock(saved.expires_boottime_ms), &BTreeSet::new(), false)
                .unwrap()
                .len(),
            1
        );
        store
            .update(&saved.id, MitigationUpdate::Restoring, &clock(2000))
            .unwrap();
        store
            .update(
                &saved.id,
                MitigationUpdate::RestoreFailed {
                    reason: "controller changed externally".into(),
                },
                &clock(2001),
            )
            .unwrap();
        let reopened = MitigationStore::open(dir.path(), HOST).unwrap();
        assert!(
            reopened
                .snapshot()
                .unwrap()
                .records_due_for_restore(&clock(2002), &recovered, true)
                .unwrap()
                .is_empty()
        );
        assert!(
            reopened
                .update(&saved.id, MitigationUpdate::Restoring, &clock(2002))
                .is_err()
        );
        assert_eq!(
            reopened
                .snapshot()
                .unwrap()
                .records_due_for_restore(&clock(62_000), &recovered, true)
                .unwrap()
                .len(),
            1
        );
        reopened
            .update(&saved.id, MitigationUpdate::Restoring, &clock(62_000))
            .unwrap();
        reopened
            .update(&saved.id, MitigationUpdate::Restored, &clock(62_001))
            .unwrap();
        assert!(
            reopened
                .update(&saved.id, MitigationUpdate::Restoring, &clock(122_001))
                .is_err(),
            "settled receipt cannot gain new authority"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn corruption_missing_history_and_replayed_empty_ledger_fail_closed() {
        for mutation in [
            "corrupt",
            "missing",
            "missing_marker",
            "rewind",
            "foreign_generation",
        ] {
            let dir = private_dir();
            let store = MitigationStore::open(dir.path(), HOST).unwrap();
            let original = std::fs::read(dir.path().join(MITIGATION_LEDGER_FILE)).unwrap();
            store.reserve(&policy(), request(42), &clock(1000)).unwrap();
            let path = dir.path().join(MITIGATION_LEDGER_FILE);
            match mutation {
                "corrupt" => std::fs::write(&path, b"{damaged").unwrap(),
                "missing" => {
                    std::fs::rename(&path, dir.path().join("lost-ledger.json")).unwrap();
                }
                "missing_marker" => {
                    std::fs::rename(
                        dir.path().join(MARKER_FILE),
                        dir.path().join("lost-marker.json"),
                    )
                    .unwrap();
                }
                "rewind" => std::fs::write(&path, original).unwrap(),
                "foreign_generation" => {
                    let mut value: Value =
                        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
                    value["generation"] = json!(uuid::Uuid::new_v4().to_string());
                    std::fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
                }
                _ => unreachable!(),
            }
            assert!(
                MitigationStore::load(dir.path(), HOST).is_err(),
                "{mutation}"
            );
            assert!(
                MitigationStore::open(dir.path(), HOST).is_err(),
                "{mutation}"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn finished_transaction_releases_lock_while_a_duplicate_descriptor_is_open() {
        let dir = private_dir();
        let store = MitigationStore::open(dir.path(), HOST).unwrap();
        let directory = open_directory(dir.path()).unwrap().unwrap();
        let transaction = lock_store(&directory).unwrap();
        // dup and fork share the same open file description on Linux.
        let inherited = transaction.0.try_clone().unwrap();
        assert!(store.reserve(&policy(), request(42), &clock(1000)).is_err());
        drop(transaction);
        store.reserve(&policy(), request(42), &clock(1000)).unwrap();
        drop(inherited);
        assert_eq!(store.snapshot().unwrap().reservations.len(), 1);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn storage_refuses_links_shared_permissions_and_parallel_admission() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let dir = private_dir();
        let store = MitigationStore::open(dir.path(), HOST).unwrap();
        let directory = open_directory(dir.path()).unwrap().unwrap();
        let _held = lock_store(&directory).unwrap();
        assert!(
            store.reserve(&policy(), request(42), &clock(1000)).is_err(),
            "admission never waits indefinitely for another writer"
        );
        drop(_held);
        std::fs::set_permissions(
            dir.path().join(MITIGATION_LEDGER_FILE),
            std::fs::Permissions::from_mode(0o666),
        )
        .unwrap();
        assert!(store.snapshot().is_err());
        std::fs::set_permissions(
            dir.path().join(MITIGATION_LEDGER_FILE),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        std::fs::rename(
            dir.path().join(MITIGATION_LEDGER_FILE),
            dir.path().join("real-ledger.json"),
        )
        .unwrap();
        symlink("real-ledger.json", dir.path().join(MITIGATION_LEDGER_FILE)).unwrap();
        assert!(store.snapshot().is_err());
        assert!(MitigationStore::open(dir.path(), HOST).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn aggregate_budgets_and_same_cgroup_ownership_are_rechecked() {
        let dir = private_dir();
        let store = MitigationStore::open(dir.path(), HOST).unwrap();
        let mut settings = policy();
        settings.max_active = 2;
        let first = store.reserve(&settings, request(42), &clock(1000)).unwrap();
        let mut same_group = request(43);
        same_group.action.memory_cap.as_mut().unwrap().scope =
            first.action.memory_cap.as_ref().unwrap().scope.clone();
        assert!(store.reserve(&settings, same_group, &clock(1001)).is_err());
        let second = store.reserve(&settings, request(43), &clock(1001)).unwrap();
        let mut tighter = settings.clone();
        tighter.max_active = 1;
        assert!(
            store
                .snapshot()
                .unwrap()
                .validate_admission(&tighter, &second.id, &clock(1002))
                .is_err()
        );
        tighter = settings.clone();
        tighter.max_affected_memory_bytes = 300 * MIB;
        assert!(
            store
                .snapshot()
                .unwrap()
                .validate_admission(&tighter, &second.id, &clock(1002))
                .is_err()
        );
        assert!(
            store
                .snapshot()
                .unwrap()
                .validate_admission(&settings, &second.id, &clock(1002))
                .is_ok()
        );
    }
}
