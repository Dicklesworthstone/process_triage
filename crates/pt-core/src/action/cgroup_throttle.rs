//! Cgroup CPU throttle action execution.
//!
//! Implements CPU throttling via cgroup v2 cpu.max with:
//! - Automatic cgroup path discovery for target process
//! - Reversal metadata capture for undo operations
//! - Verification via read-back of cpu.max
//! - Hybrid v1 fallback with separate controller isolation checks
//! - Explicit refusal when safe cgroup mutation is unavailable

#[cfg(target_os = "linux")]
use super::executor::ActionDeadline;
use super::executor::{ActionError, ActionRunner};
use super::reversal::ReversalScope;
#[cfg(target_os = "linux")]
use super::reversal::{PreparedReversal, ReversalJournal, ReversalStatus, ReversalValue};
use crate::collect::cgroup::{collect_cgroup_details, CpuLimitSource};
use crate::decision::Action;
use crate::plan::PlanAction;
use pt_common::{IdentityQuality, ProcessIdentity};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::sync::{Arc, Mutex};
use tracing::{debug, info};

/// Default maximum CPU bandwidth (25% of one core).
pub const DEFAULT_THROTTLE_FRACTION: f64 = 0.25;

/// Default period in microseconds (100ms = standard scheduler quantum).
pub const DEFAULT_PERIOD_US: u64 = 100_000;

/// Minimum quota in microseconds (1ms - prevent starvation).
pub const MIN_QUOTA_US: i64 = 1_000;

/// Scheduler bandwidth periods are limited to 1ms through 1s.
const MIN_PERIOD_US: u64 = 1_000;
const MAX_PERIOD_US: u64 = 1_000_000;

/// CPU throttle action configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CpuThrottleConfig {
    /// Maximum CPU fraction (0.0-1.0 for fraction, >1.0 for multiple cores).
    /// E.g., 0.25 = 25% of one core, 2.0 = 2 full cores.
    /// An existing stricter limit is preserved.
    pub target_fraction: f64,

    /// Period in microseconds for the throttle quota.
    pub period_us: u64,

    /// Whether to fallback to cgroup v1 if v2 unavailable.
    pub fallback_to_v1: bool,

    /// Whether to record previous settings for reversal.
    pub capture_reversal: bool,
}

impl Default for CpuThrottleConfig {
    fn default() -> Self {
        Self {
            target_fraction: DEFAULT_THROTTLE_FRACTION,
            period_us: DEFAULT_PERIOD_US,
            fallback_to_v1: true,
            capture_reversal: true,
        }
    }
}

impl CpuThrottleConfig {
    /// Create a config with a specific CPU fraction.
    pub fn with_fraction(fraction: f64) -> Self {
        Self {
            target_fraction: fraction,
            ..Default::default()
        }
    }

    /// Calculate the nominal quota from fraction and period.
    /// Execution separately refuses invalid or unrepresentable configurations;
    /// it never rounds an unrepresentable requested cap up to this minimum.
    pub fn quota_us(&self) -> i64 {
        let quota = (self.target_fraction * self.period_us as f64) as i64;
        quota.max(MIN_QUOTA_US)
    }

    fn validated_limit(&self) -> Result<CpuBandwidthLimit, ActionError> {
        if !self.target_fraction.is_finite() || self.target_fraction <= 0.0 {
            return Err(ActionError::Failed(
                "CPU throttle fraction must be finite and positive".to_string(),
            ));
        }
        let quota = self.target_fraction * self.period_us as f64;
        if !quota.is_finite() || quota < MIN_QUOTA_US as f64 || quota >= i64::MAX as f64 {
            return Err(ActionError::Failed(
                "CPU throttle cap cannot be represented by a valid scheduler quota".to_string(),
            ));
        }
        CpuBandwidthLimit::new(quota as i64, self.period_us)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CpuBandwidthLimit {
    /// -1 is the kernel's unlimited sentinel.
    quota_us: i64,
    period_us: u64,
}

impl CpuBandwidthLimit {
    fn new(quota_us: i64, period_us: u64) -> Result<Self, ActionError> {
        if (quota_us != -1 && quota_us < MIN_QUOTA_US)
            || !(MIN_PERIOD_US..=MAX_PERIOD_US).contains(&period_us)
        {
            return Err(ActionError::Failed(
                "invalid CPU quota or scheduler period".to_string(),
            ));
        }
        Ok(Self {
            quota_us,
            period_us,
        })
    }

    fn within(self, maximum: Self) -> bool {
        self.quota_us > 0
            && (self.quota_us as u128) * u128::from(maximum.period_us)
                <= (maximum.quota_us as u128) * u128::from(self.period_us)
    }
}

/// Derive exactly the cap the runner can apply, without changing a controller.
/// v1 preserves its period and must never round a too-small quota upward.
fn desired_cpu_limit(
    current: CpuBandwidthLimit,
    maximum: CpuBandwidthLimit,
    is_v2: bool,
) -> Result<CpuBandwidthLimit, ActionError> {
    if current.within(maximum) {
        Ok(current)
    } else if is_v2 {
        Ok(maximum)
    } else {
        let quota = (maximum.quota_us as u128) * u128::from(current.period_us)
            / u128::from(maximum.period_us);
        let quota = i64::try_from(quota).map_err(|_| {
            ActionError::Failed("CPU quota is not representable at the current period".to_string())
        })?;
        CpuBandwidthLimit::new(quota, current.period_us)
    }
}

/// Exact, read-only evidence for a CPU restriction. Automatic execution also
/// uses the prior bandwidth as its conservative charge against the daemon budget.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CpuThrottleAdmission {
    pub target: ProcessIdentity,
    pub scope: ReversalScope,
    /// The kernel's -1 sentinel denotes an unlimited prior quota.
    pub before_quota_us: i64,
    pub before_period_us: u64,
    pub applied_quota_us: i64,
    pub applied_period_us: u64,
}

/// A reviewed CPU control and the observed host capacity used by its forecast.
/// Persisting this binding does not grant automatic execution or a recovery lease.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CpuThrottlePlan {
    pub admission: CpuThrottleAdmission,
    pub logical_cpus: u32,
}

impl CpuThrottlePlan {
    pub fn validate(&self, target: &ProcessIdentity) -> Result<(), ActionError> {
        self.admission.validate(target)?;
        self.check_capacity(Some(self.logical_cpus))
    }

    fn check_capacity(&self, observed: Option<u32>) -> Result<(), ActionError> {
        if self.logical_cpus == 0 || observed != Some(self.logical_cpus) {
            return Err(ActionError::Failed(
                "CPU throttle host capacity is unavailable or differs from the saved forecast"
                    .into(),
            ));
        }
        Ok(())
    }

    pub(crate) fn validate_action(&self, action: &PlanAction) -> Result<(), ActionError> {
        self.validate(&action.target)?;
        self.admission.validate_action(action)
    }

    fn check_live_capacity(&self) -> Result<(), ActionError> {
        self.check_capacity(crate::collect::cpu_capacity::observed_logical_cpus())
    }
}

/// Observe the exact control between two matching host-capacity observations.
/// Unknown capacity cannot support a numeric CPU forecast.
pub fn capture_cpu_throttle_plan(target: &ProcessIdentity) -> Result<CpuThrottlePlan, ActionError> {
    let logical_cpus = crate::collect::cpu_capacity::observed_logical_cpus()
        .filter(|count| *count > 0)
        .ok_or_else(|| ActionError::Failed("host logical CPU count is unavailable".into()))?;
    let admission = capture_cpu_throttle_admission(target)?;
    let plan = CpuThrottlePlan {
        admission,
        logical_cpus,
    };
    plan.validate(target)?;
    plan.check_live_capacity()?;
    Ok(plan)
}

impl CpuThrottleAdmission {
    /// Validate serialized evidence without consulting or changing the kernel.
    pub fn validate(&self, target: &ProcessIdentity) -> Result<(), ActionError> {
        let path = &self.scope.cgroup_path;
        let mut birth = target.start_id.0.split(':');
        if self.target != *target
            || target.quality != IdentityQuality::Full
            || target.pid.0 <= 1
            || !uuid::Uuid::parse_str(&self.scope.boot_id)
                .is_ok_and(|id| id.to_string() == self.scope.boot_id)
            || birth.next() != Some(self.scope.boot_id.as_str())
            || !birth
                .next()
                .is_some_and(|ticks| ticks.parse::<u64>().is_ok_and(|value| value > 0))
            || !birth
                .next()
                .is_some_and(|pid| pid.parse::<u32>() == Ok(target.pid.0))
            || birth.next().is_some()
            || !path.starts_with('/')
            || path == "/"
            || path.len() > 4096
            || path.chars().any(char::is_control)
            || path[1..]
                .split('/')
                .any(|part| part.is_empty() || part == "." || part == "..")
            || self.scope.inode == 0
            || self.scope.mount_id == 0
            || self.scope.mount_namespace_inode == 0
            || self.scope.cgroup_namespace_inode == 0
        {
            return Err(ActionError::Failed(
                "automatic CPU throttle requires an exact process and cgroup-v2 identity".into(),
            ));
        }
        let before = CpuBandwidthLimit::new(self.before_quota_us, self.before_period_us)?;
        let applied = CpuBandwidthLimit::new(self.applied_quota_us, self.applied_period_us)?;
        if applied != CpuThrottleConfig::default().validated_limit()? || before.within(applied) {
            return Err(ActionError::Failed(
                "automatic CPU throttle must strictly tighten to the default quarter-core cap"
                    .into(),
            ));
        }
        Ok(())
    }

    pub(crate) fn validate_action(&self, action: &PlanAction) -> Result<(), ActionError> {
        self.validate(&action.target)?;
        if let Some(plan) = &action.cpu_throttle {
            plan.validate(&action.target)?;
            if plan.admission != *self {
                return Err(ActionError::Failed(
                    "CPU admission differs from the saved throttle control".into(),
                ));
            }
        }
        if action.action != Action::Throttle
            || action.blocked
            || action.stage != 0
            || action.routing != crate::plan::ActionRouting::Direct
            || action.original_zombie_target.is_some()
            || action.d_state_diagnostics.is_some()
            || action.supervisor_restart.is_some()
            || action.memory_cap.is_some()
            || action
                .on_success
                .iter()
                .chain(&action.on_failure)
                .any(|hook| hook.action != "report_failure")
        {
            return Err(ActionError::Failed(
                "automatic CPU admission requires one direct, unstaged throttle action".into(),
            ));
        }
        action
            .validate_signal_timing()
            .map_err(|error| ActionError::Failed(error.into()))
    }

    /// Charge prior runnable capacity, not sampled utilization or expected
    /// savings. An unlimited cgroup can consume the entire observed host.
    pub fn affected_cpu_cores(&self, host_cpu_count: u32) -> Result<f64, ActionError> {
        self.validate(&self.target)?;
        if host_cpu_count == 0 {
            return Err(ActionError::Failed(
                "automatic CPU admission requires a positive host CPU count".into(),
            ));
        }
        let host = f64::from(host_cpu_count);
        if self.before_quota_us == -1
            || self.before_quota_us as u128
                >= u128::from(host_cpu_count) * u128::from(self.before_period_us)
        {
            return Ok(host);
        }
        // The host bound makes both integer conversions exact (< 2^52).
        // Round division upward only when its exact rational was rounded down;
        // an over-budget quota must not become admissible at an f64 boundary.
        let quota = self.before_quota_us as u64;
        let value = quota as f64 / self.before_period_us as f64;
        let bits = value.to_bits();
        let significand = (bits & ((1_u64 << 52) - 1)) | (1_u64 << 52);
        let shift = 1075 - ((bits >> 52) & 0x7ff) as u32;
        let rounded_down = u128::from(significand) * u128::from(self.before_period_us)
            < u128::from(quota) << shift;
        Ok(if rounded_down {
            f64::from_bits(bits + 1)
        } else {
            value
        })
    }

    #[cfg(target_os = "linux")]
    fn check_limits(
        &self,
        current: CpuBandwidthLimit,
        desired: CpuBandwidthLimit,
    ) -> Result<(), ActionError> {
        if current.quota_us != self.before_quota_us
            || current.period_us != self.before_period_us
            || desired.quota_us != self.applied_quota_us
            || desired.period_us != self.applied_period_us
        {
            return Err(ActionError::Failed(
                "CPU limits differ from the reserved automatic admission".into(),
            ));
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn check_scope(&self, observed: &ReversalScope) -> Result<(), ActionError> {
        if self.scope != *observed {
            return Err(ActionError::Failed(
                "CPU throttle cgroup or namespace identity changed".into(),
            ));
        }
        Ok(())
    }
}

/// Capture an exclusive, delegated cgroup-v2 controller without changing it.
#[cfg(target_os = "linux")]
pub fn capture_cpu_throttle_admission(
    target: &ProcessIdentity,
) -> Result<CpuThrottleAdmission, ActionError> {
    let checked_path = super::dispatch::ensure_cgroup_target(target)?;
    let group = ThrottleCgroup::open(
        checked_path.clone(),
        PathBuf::from(format!("/sys/fs/cgroup{checked_path}")),
    )?;
    group.check_owner(target.uid)?;
    let scope = ReversalScope::capture(&checked_path, &group.handle)?;
    let before = read_cpu_limit(&group.pinned_directory(), true)?;
    let applied = CpuThrottleConfig::default().validated_limit()?;
    let admission = CpuThrottleAdmission {
        target: target.clone(),
        scope,
        before_quota_us: before.quota_us,
        before_period_us: before.period_us,
        applied_quota_us: applied.quota_us,
        applied_period_us: applied.period_us,
    };
    admission.validate(target)?;
    check_admission_scope(target, &admission, &group)?;
    open_cpu_max(&group.pinned_directory())?;
    admission.check_limits(read_cpu_limit(&group.pinned_directory(), true)?, applied)?;
    check_admission_scope(target, &admission, &group)?;
    Ok(admission)
}

/// Recheck exact scope, ownership, writable controller and unchanged prior
/// quota. This intentionally does not scan receipt ownership: the runner owns
/// that protocol, and its Prepared receipt already exists on the second check.
#[cfg(target_os = "linux")]
pub fn validate_cpu_throttle_admission_live(
    target: &ProcessIdentity,
    admission: &CpuThrottleAdmission,
) -> Result<(), ActionError> {
    admission.validate(target)?;
    let group = ThrottleCgroup::open(
        admission.scope.cgroup_path.clone(),
        PathBuf::from(format!("/sys/fs/cgroup{}", admission.scope.cgroup_path)),
    )?;
    check_admission_scope(target, admission, &group)?;
    let desired = CpuBandwidthLimit::new(admission.applied_quota_us, admission.applied_period_us)?;
    admission.check_limits(read_cpu_limit(&group.pinned_directory(), true)?, desired)?;
    open_cpu_max(&group.pinned_directory())?;
    check_admission_scope(target, admission, &group)?;
    admission.check_limits(read_cpu_limit(&group.pinned_directory(), true)?, desired)?;
    check_admission_scope(target, admission, &group)
}

/// Read the current quota and period in the saved physical cgroup. Unlike
/// admission validation, this observes the post-action value and requires no
/// controller write access. Unknown or changed host capacity remains unknown.
#[cfg(target_os = "linux")]
pub fn observe_cpu_throttle(
    target: &ProcessIdentity,
    plan: &CpuThrottlePlan,
) -> Result<(i64, u64), ActionError> {
    plan.validate(target)?;
    plan.check_live_capacity()?;
    let group = ThrottleCgroup::open(
        plan.admission.scope.cgroup_path.clone(),
        PathBuf::from(format!(
            "/sys/fs/cgroup{}",
            plan.admission.scope.cgroup_path
        )),
    )?;
    check_admission_scope(target, &plan.admission, &group)?;
    let observed = read_cpu_limit(&group.pinned_directory(), true)?;
    check_admission_scope(target, &plan.admission, &group)?;
    let repeated = read_cpu_limit(&group.pinned_directory(), true)?;
    check_admission_scope(target, &plan.admission, &group)?;
    plan.check_live_capacity()?;
    if repeated != observed {
        return Err(ActionError::Failed(
            "CPU limits changed during bound throttle observation".into(),
        ));
    }
    Ok((observed.quota_us, observed.period_us))
}

#[cfg(not(target_os = "linux"))]
pub fn observe_cpu_throttle(
    _target: &ProcessIdentity,
    _plan: &CpuThrottlePlan,
) -> Result<(i64, u64), ActionError> {
    Err(ActionError::Failed(
        "bound CPU throttle observation requires Linux cgroup v2".into(),
    ))
}

#[cfg(target_os = "linux")]
fn check_admission_scope(
    target: &ProcessIdentity,
    admission: &CpuThrottleAdmission,
    group: &ThrottleCgroup,
) -> Result<(), ActionError> {
    let current = super::dispatch::ensure_cgroup_target(target)?;
    group.check_current_path(&current)?;
    group.check_owner(target.uid)?;
    admission.check_scope(&ReversalScope::capture(&current, &group.handle)?)
}

#[cfg(not(target_os = "linux"))]
pub fn capture_cpu_throttle_admission(
    _target: &ProcessIdentity,
) -> Result<CpuThrottleAdmission, ActionError> {
    Err(ActionError::Failed(
        "automatic CPU throttle requires Linux cgroup v2".into(),
    ))
}

#[cfg(not(target_os = "linux"))]
pub fn validate_cpu_throttle_admission_live(
    _target: &ProcessIdentity,
    _admission: &CpuThrottleAdmission,
) -> Result<(), ActionError> {
    Err(ActionError::Failed(
        "automatic CPU throttle requires Linux cgroup v2".into(),
    ))
}

/// Check a finite controller limit against the requested maximum bandwidth.
/// Invalid observations/configuration are errors; a valid unlimited limit (-1)
/// is an observed failure to meet the cap, not missing evidence.
pub(crate) fn quota_within_limit(
    current_quota: i64,
    current_period: u64,
    config: &CpuThrottleConfig,
) -> Result<bool, ActionError> {
    let current = CpuBandwidthLimit::new(current_quota, current_period)?;
    Ok(current.within(config.validated_limit()?))
}

/// Captured state for reversal of throttle action.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThrottleReversalMetadata {
    /// PID of the throttled process.
    pub pid: u32,

    /// Exact process incarnation whose previous limits were captured.
    pub identity: pt_common::ProcessIdentity,

    /// Cgroup path where throttle was applied.
    pub cgroup_path: String,

    /// Previous cpu.max value (for v2) or quota_us (for v1).
    pub previous_quota_us: Option<i64>,

    /// Previous period_us value.
    pub previous_period_us: Option<u64>,

    /// Source of previous limits.
    pub source: CpuLimitSource,

    /// Timestamp when throttle was applied.
    pub applied_at: String,
}

/// Result of a throttle operation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThrottleResult {
    /// Whether the throttle was successful.
    pub success: bool,

    /// Cgroup path where throttle was applied.
    pub cgroup_path: Option<String>,

    /// New effective CPU fraction.
    pub effective_fraction: Option<f64>,

    /// Reversal metadata if captured.
    pub reversal: Option<ThrottleReversalMetadata>,

    /// Error message if failed.
    pub error: Option<String>,
}

/// CPU throttle action runner using cgroup v2/v1.
#[derive(Debug)]
pub struct CpuThrottleActionRunner {
    config: CpuThrottleConfig,
    /// Keep verification bound to the action, process and controller that were
    /// actually used, including changes before verification starts.
    #[cfg(target_os = "linux")]
    applied: Mutex<Option<AppliedThrottle>>,
    #[cfg(target_os = "linux")]
    reversal_journal: Option<Arc<ReversalJournal>>,
    #[cfg(target_os = "linux")]
    reversal_ownership_root: Option<PathBuf>,
    #[cfg(target_os = "linux")]
    automatic_authority: Option<CpuThrottleAuthority>,
}

#[cfg(target_os = "linux")]
type CpuThrottlePrewriteFn = dyn Fn(&PlanAction) -> Result<(), ActionError> + Send + Sync;

/// A serialized admission alone cannot authorize an automatic write. Keep its
/// revocable guard attached to the same execution-local runner configuration.
#[cfg(target_os = "linux")]
struct CpuThrottleAuthority {
    admission: CpuThrottleAdmission,
    check: Arc<CpuThrottlePrewriteFn>,
}

#[cfg(target_os = "linux")]
impl std::fmt::Debug for CpuThrottleAuthority {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CpuThrottleAuthority")
            .field("admission", &self.admission)
            .finish_non_exhaustive()
    }
}

#[cfg(target_os = "linux")]
#[derive(Debug)]
struct AppliedThrottle {
    action_id: String,
    identity: pt_common::ProcessIdentity,
    cpu_throttle: Option<CpuThrottlePlan>,
    limit: CpuBandwidthLimit,
    scope: ThrottleScope,
    reversal: Option<PreparedReversal>,
}

#[cfg(target_os = "linux")]
impl AppliedThrottle {
    fn check_action(&self, action: &PlanAction) -> Result<(), ActionError> {
        if self.action_id != action.action_id
            || self.identity != action.target
            || action.action != Action::Throttle
            || self.cpu_throttle != action.cpu_throttle
        {
            return Err(ActionError::IdentityMismatch);
        }
        Ok(())
    }

    fn verify_limit(
        &self,
        config: &CpuThrottleConfig,
        mut revalidate: impl FnMut() -> Result<(), ActionError>,
    ) -> Result<(), ActionError> {
        revalidate()?;
        self.scope.check_directories()?;
        let directory = self.scope.controller().pinned_directory();
        let observed = read_cpu_limit(&directory, self.scope.is_v2());
        // A controller observation can exhaust the approved phase budget.
        // Recheck before admitting the second sample, not only after it.
        revalidate()?;
        self.scope.check_directories()?;
        let repeated = read_cpu_limit(&directory, self.scope.is_v2());
        revalidate()?;
        self.scope.check_directories()?;
        let observed = observed?;
        if repeated? != observed {
            return Err(ActionError::Failed(
                "CPU limits changed during throttle verification".to_string(),
            ));
        }
        if observed != self.limit {
            return Err(ActionError::Failed(
                "CPU bandwidth differs from the executed throttle cap".to_string(),
            ));
        }
        if !quota_within_limit(observed.quota_us, observed.period_us, config)? {
            return Err(ActionError::Failed(
                "CPU bandwidth remains above the requested throttle cap".to_string(),
            ));
        }
        Ok(())
    }
}

/// Pin the selected controller and, on hybrid hosts, the unified cgroup whose
/// isolation also authorized the action. Neither pathname may name a new group.
#[cfg(target_os = "linux")]
#[derive(Debug)]
struct ThrottleScope {
    unified: ThrottleCgroup,
    cpu_v1: Option<ThrottleCgroup>,
}

#[cfg(target_os = "linux")]
impl ThrottleScope {
    fn controller(&self) -> &ThrottleCgroup {
        self.cpu_v1.as_ref().unwrap_or(&self.unified)
    }

    fn is_v2(&self) -> bool {
        self.cpu_v1.is_none()
    }

    fn check_current_paths(
        &self,
        unified_path: &str,
        v1_cpu_path: Option<&str>,
    ) -> Result<(), ActionError> {
        self.unified.check_current_path(unified_path)?;
        match (&self.cpu_v1, v1_cpu_path) {
            (Some(original), Some(current)) => original.check_current_path(current),
            (None, None) => Ok(()),
            _ => Err(ActionError::Failed(
                "CPU controller hierarchy changed since throttle execution".to_string(),
            )),
        }
    }

    fn check_directories(&self) -> Result<(), ActionError> {
        self.check_current_paths(
            &self.unified.cgroup_path,
            self.cpu_v1.as_ref().map(|group| group.cgroup_path.as_str()),
        )
    }
}

#[cfg(target_os = "linux")]
#[derive(Debug)]
struct ThrottleCgroup {
    cgroup_path: String,
    directory: PathBuf,
    handle: fs::File,
}

#[cfg(target_os = "linux")]
impl ThrottleCgroup {
    fn open(cgroup_path: String, directory: PathBuf) -> Result<Self, ActionError> {
        let handle = fs::File::open(&directory).map_err(|error| {
            ActionError::Failed(format!(
                "cannot open throttle cgroup {}: {error}",
                directory.display()
            ))
        })?;
        let group = Self {
            cgroup_path,
            directory,
            handle,
        };
        group.check_current_path(&group.cgroup_path)?;
        Ok(group)
    }

    fn pinned_directory(&self) -> PathBuf {
        use std::os::fd::AsRawFd;
        PathBuf::from(format!("/proc/self/fd/{}", self.handle.as_raw_fd()))
    }

    fn check_current_path(&self, current_path: &str) -> Result<(), ActionError> {
        use std::os::unix::fs::MetadataExt;
        if current_path != self.cgroup_path {
            return Err(ActionError::Failed(
                "target cgroup changed since throttle execution".to_string(),
            ));
        }
        let original = self.handle.metadata().map_err(|error| {
            ActionError::Failed(format!("cannot inspect pinned throttle cgroup: {error}"))
        })?;
        let current = fs::symlink_metadata(&self.directory).map_err(|error| {
            ActionError::Failed(format!(
                "cannot inspect throttle cgroup {}: {error}",
                self.directory.display()
            ))
        })?;
        if !original.is_dir()
            || !current.is_dir()
            || original.dev() != current.dev()
            || original.ino() != current.ino()
        {
            return Err(ActionError::Failed(
                "throttle cgroup directory changed since execution".to_string(),
            ));
        }
        Ok(())
    }

    fn check_owner(&self, uid: u32) -> Result<(), ActionError> {
        use std::os::unix::fs::MetadataExt;
        let metadata = self.handle.metadata().map_err(|error| {
            ActionError::Failed(format!("cannot inspect delegated CPU cgroup: {error}"))
        })?;
        if !metadata.is_dir() || metadata.uid() != uid {
            return Err(ActionError::Failed(
                "automatic CPU throttle requires a cgroup owned by the target user".into(),
            ));
        }
        Ok(())
    }
}

impl CpuThrottleActionRunner {
    pub fn new(config: CpuThrottleConfig) -> Self {
        Self {
            config,
            #[cfg(target_os = "linux")]
            applied: Mutex::new(None),
            #[cfg(target_os = "linux")]
            reversal_journal: None,
            #[cfg(target_os = "linux")]
            reversal_ownership_root: None,
            #[cfg(target_os = "linux")]
            automatic_authority: None,
        }
    }

    pub fn with_defaults() -> Self {
        Self::new(CpuThrottleConfig::default())
    }

    /// Attach write-before-act receipts for v2; v1 remains explicitly unsupported
    /// for durable undo instead of promising an unsafe two-file restoration.
    #[cfg(target_os = "linux")]
    pub fn with_reversal_journal(mut self, journal: Arc<ReversalJournal>) -> Self {
        self.reversal_journal = Some(journal);
        self
    }

    /// Protect durable v2 owners for callers which do not record undo receipts.
    #[cfg(target_os = "linux")]
    pub fn with_reversal_ownership_guard(mut self, sessions_root: PathBuf) -> Self {
        self.reversal_ownership_root = Some(sessions_root);
        self
    }

    /// Require this exact reserved scope and quota transition, with revocable
    /// authority checked before and after durable receipt synchronization.
    /// Automatic execution additionally requires an attached reversal journal.
    #[cfg(target_os = "linux")]
    pub fn with_cpu_throttle_admission(
        mut self,
        admission: CpuThrottleAdmission,
        check: impl Fn(&PlanAction) -> Result<(), ActionError> + Send + Sync + 'static,
    ) -> Self {
        self.automatic_authority = Some(CpuThrottleAuthority {
            admission,
            check: Arc::new(check),
        });
        self
    }

    /// Execute a throttle action on a process.
    #[cfg(target_os = "linux")]
    fn execute_throttle(
        &self,
        action: &PlanAction,
        deadline: &ActionDeadline,
    ) -> Result<AppliedThrottle, ActionError> {
        deadline.check()?;
        let maximum = self.config.validated_limit()?;
        if let Some(plan) = &action.cpu_throttle {
            plan.validate_action(action)?;
            plan.check_live_capacity()?;
            if maximum.quota_us != plan.admission.applied_quota_us
                || maximum.period_us != plan.admission.applied_period_us
            {
                return Err(ActionError::Failed(
                    "CPU runner configuration differs from the saved throttle control".into(),
                ));
            }
        }
        if let Some(authority) = &self.automatic_authority {
            authority.admission.validate_action(action)?;
            if self.reversal_journal.is_none()
                || maximum.quota_us != authority.admission.applied_quota_us
                || maximum.period_us != authority.admission.applied_period_us
            {
                return Err(ActionError::Failed(
                    "automatic CPU throttle requires its admitted cap and a durable reversal journal"
                        .into(),
                ));
            }
        }
        let pid = action.target.pid.0;
        let checked_path = super::dispatch::ensure_cgroup_target(&action.target)?;
        debug!(
            pid,
            fraction = self.config.target_fraction,
            "executing CPU throttle"
        );

        // Collect cgroup details for the target process
        let cgroup_details = collect_cgroup_details(pid)
            .ok_or_else(|| ActionError::Failed(format!("failed to read cgroup for pid {}", pid)))?;
        if cgroup_details.unified_path.as_deref() != Some(checked_path.as_str()) {
            return Err(ActionError::Failed(
                "refusing throttle after cgroup membership changed".to_string(),
            ));
        }

        let v2_directory = PathBuf::from(format!("/sys/fs/cgroup{checked_path}"));
        let v1_path = self
            .config
            .fallback_to_v1
            .then(|| cgroup_details.v1_paths.get("cpu"))
            .flatten();
        let v1_directory = v1_path.map(|path| PathBuf::from(format!("/sys/fs/cgroup/cpu{path}")));
        let (directory, is_v2) = select_cpu_controller(&v2_directory, v1_directory.as_deref())?;
        let scope = ThrottleScope {
            unified: ThrottleCgroup::open(checked_path, v2_directory)?,
            cpu_v1: if is_v2 {
                None
            } else {
                let path = v1_path.ok_or_else(|| {
                    ActionError::Failed("selected v1 CPU membership is missing".to_string())
                })?;
                Some(ThrottleCgroup::open(path.clone(), directory)?)
            },
        };
        deadline.check()?;
        if (self.automatic_authority.is_some() || action.cpu_throttle.is_some()) && !scope.is_v2() {
            return Err(ActionError::Failed(
                "bound CPU throttle requires the admitted cgroup-v2 controller".into(),
            ));
        }
        if !scope.is_v2() {
            if let Some(journal) = &self.reversal_journal {
                journal.record_unsupported(
                    action,
                    "cgroup-v1 throttle has no supported durable undo; its two-file restoration is not journaled",
                )?;
            }
        }
        let (limit, reversal) = self.apply_throttle_with_authority(
            &scope.controller().pinned_directory(),
            scope.is_v2(),
            || {
                deadline.check()?;
                self.revalidate_membership(action, &scope)?;
                let checked_path =
                    super::dispatch::ensure_cgroup_action_target(&action.target, Action::Throttle)?;
                scope.unified.check_current_path(&checked_path)?;
                deadline.check()
            },
            |before, applied| {
                if let Some(plan) = &action.cpu_throttle {
                    plan.validate_action(action)?;
                    plan.admission.check_limits(before, applied)?;
                    check_admission_scope(&action.target, &plan.admission, &scope.unified)?;
                    open_cpu_max(&scope.controller().pinned_directory())?;
                    plan.check_live_capacity()?;
                }
                if let Some(authority) = &self.automatic_authority {
                    authority.admission.check_limits(before, applied)?;
                    check_admission_scope(&action.target, &authority.admission, &scope.unified)?;
                    open_cpu_max(&scope.controller().pinned_directory())?;
                    (authority.check)(action)?;
                }
                deadline.check()
            },
            |before, applied| match &self.reversal_journal {
                Some(journal) if self.automatic_authority.is_some() => {
                    let authority = self.automatic_authority.as_ref().ok_or_else(|| {
                        ActionError::Failed("automatic CPU authority became unavailable".into())
                    })?;
                    journal
                        .prepare_automatic_throttle(
                            action,
                            &authority.admission,
                            &scope.unified.handle,
                        )
                        .map(Some)
                }
                Some(journal) if scope.is_v2() => journal
                    .prepare(
                        action,
                        &scope.unified.cgroup_path,
                        &scope.unified.handle,
                        ReversalValue::CpuMax {
                            quota_us: before.quota_us,
                            period_us: before.period_us,
                        },
                        ReversalValue::CpuMax {
                            quota_us: applied.quota_us,
                            period_us: applied.period_us,
                        },
                        0,
                    )
                    .map(Some),
                _ => {
                    if scope.is_v2() {
                        if let Some(sessions_root) = &self.reversal_ownership_root {
                            super::reversal::ensure_control_unowned(
                                sessions_root,
                                &scope.unified.cgroup_path,
                                &scope.unified.handle,
                                ReversalValue::CpuMax {
                                    quota_us: applied.quota_us,
                                    period_us: applied.period_us,
                                },
                            )?;
                        }
                    }
                    Ok(None)
                }
            },
        )?;
        Ok(AppliedThrottle {
            action_id: action.action_id.clone(),
            identity: action.target.clone(),
            cpu_throttle: action.cpu_throttle.clone(),
            limit,
            scope,
            reversal,
        })
    }

    /// Recheck the planned incarnation and isolation in every affected hierarchy.
    #[cfg(target_os = "linux")]
    fn revalidate_membership(
        &self,
        action: &PlanAction,
        scope: &ThrottleScope,
    ) -> Result<(), ActionError> {
        let unified_path = super::dispatch::ensure_cgroup_target(&action.target)?;
        scope.unified.check_current_path(&unified_path)?;
        if let Some(expected) = &scope.cpu_v1 {
            let details = collect_cgroup_details(action.target.pid.0).ok_or_else(|| {
                ActionError::Failed("cannot revalidate CPU controller membership".to_string())
            })?;
            if details.unified_path.as_deref() != Some(unified_path.as_str()) {
                return Err(ActionError::Failed(
                    "refusing throttle after unified cgroup membership changed".to_string(),
                ));
            }
            scope.check_current_paths(
                &unified_path,
                details.v1_paths.get("cpu").map(String::as_str),
            )?;
            super::dispatch::ensure_exclusive_cgroup_path(
                action.target.pid.0,
                &expected.pinned_directory(),
            )?;
        }
        scope.check_directories()?;
        if let Some(authority) = &self.automatic_authority {
            check_admission_scope(&action.target, &authority.admission, &scope.unified)?;
        }
        if let Some(plan) = &action.cpu_throttle {
            check_admission_scope(&action.target, &plan.admission, &scope.unified)?;
            plan.check_live_capacity()?;
        }
        Ok(())
    }

    /// Tighten a controller without increasing a pre-existing bandwidth limit.
    /// v1 keeps its period and changes only quota, avoiding a partial two-file
    /// update that could transiently increase bandwidth.
    #[cfg(all(target_os = "linux", test))]
    fn apply_throttle_at(
        &self,
        directory: &Path,
        is_v2: bool,
        revalidate: impl Fn() -> Result<(), ActionError>,
    ) -> Result<CpuBandwidthLimit, ActionError> {
        self.apply_throttle_with_reversal(directory, is_v2, revalidate, |_, _| Ok(None))
            .map(|(limit, _)| limit)
    }

    #[cfg(all(target_os = "linux", test))]
    fn apply_throttle_with_reversal(
        &self,
        directory: &Path,
        is_v2: bool,
        revalidate: impl Fn() -> Result<(), ActionError>,
        prepare: impl FnOnce(
            CpuBandwidthLimit,
            CpuBandwidthLimit,
        ) -> Result<Option<PreparedReversal>, ActionError>,
    ) -> Result<(CpuBandwidthLimit, Option<PreparedReversal>), ActionError> {
        self.apply_throttle_with_authority(directory, is_v2, revalidate, |_, _| Ok(()), prepare)
    }

    #[cfg(target_os = "linux")]
    fn apply_throttle_with_authority(
        &self,
        directory: &Path,
        is_v2: bool,
        revalidate: impl Fn() -> Result<(), ActionError>,
        before_write: impl Fn(CpuBandwidthLimit, CpuBandwidthLimit) -> Result<(), ActionError>,
        prepare: impl FnOnce(
            CpuBandwidthLimit,
            CpuBandwidthLimit,
        ) -> Result<Option<PreparedReversal>, ActionError>,
    ) -> Result<(CpuBandwidthLimit, Option<PreparedReversal>), ActionError> {
        let maximum = self.config.validated_limit()?;
        revalidate()?;
        let current = read_cpu_limit(directory, is_v2)?;
        let desired = desired_cpu_limit(current, maximum, is_v2)?;
        before_write(current, desired)?;
        // The durable before/applied values come from this exact observation,
        // followed by the existing final revalidation and concurrent-change check.
        let reversal = prepare(current, desired)?;
        let mut write_attempted = false;
        let execution = (|| {
            revalidate()?;
            if read_cpu_limit(directory, is_v2)? != current {
                return Err(ActionError::Failed(
                    "CPU limits changed before applying throttle".to_string(),
                ));
            }
            if desired != current {
                let (path, value) = if is_v2 {
                    (
                        directory.join("cpu.max"),
                        format!("{} {}", desired.quota_us, desired.period_us),
                    )
                } else {
                    (
                        directory.join("cpu.cfs_quota_us"),
                        desired.quota_us.to_string(),
                    )
                };
                // Controller reads and receipt persistence can consume the budget.
                before_write(current, desired)?;
                if read_cpu_limit(directory, is_v2)? != current {
                    return Err(ActionError::Failed(
                        "CPU limits changed during final throttle authorization".into(),
                    ));
                }
                revalidate()?;
                write_attempted = true;
                write_cpu_control(&path, &value).map_err(|error| {
                    if error.kind() == std::io::ErrorKind::PermissionDenied {
                        ActionError::PermissionDenied
                    } else {
                        ActionError::Failed(format!("cannot write {}: {error}", path.display()))
                    }
                })?;
            }
            revalidate()?;
            let observed = read_cpu_limit(directory, is_v2)?;
            if observed != desired || !observed.within(maximum) {
                return Err(ActionError::Failed(
                    "CPU throttle readback does not match the selected cap".to_string(),
                ));
            }
            revalidate()?;
            info!(
                cgroup = %directory.display(),
                quota_us = observed.quota_us,
                period_us = observed.period_us,
                changed = desired != current,
                is_v2,
                "CPU bandwidth cap verified"
            );
            Ok(observed)
        })()
        .map_err(|error| {
            if write_attempted && matches!(&error, ActionError::Timeout) {
                ActionError::Failed(
                    "CPU throttle timed out after the controller write; its effect may remain and was not rolled back".to_string(),
                )
            } else {
                error
            }
        });
        let observed = match &reversal {
            Some(receipt) => receipt.finish_cgroup_execution(execution, write_attempted)?,
            None => execution?,
        };
        Ok((observed, reversal))
    }

    /// Verify the exact cap and controller retained by the successful execution.
    #[cfg(target_os = "linux")]
    fn verify_throttle(&self, action: &PlanAction) -> Result<(), ActionError> {
        let deadline = ActionDeadline::new(action.timeouts.verify_ms);
        deadline.check()?;
        let applied = self.applied.lock().map_err(|_| {
            ActionError::Failed("throttle execution record is unavailable".to_string())
        })?;
        let record = applied.as_ref().ok_or_else(|| {
            ActionError::Failed(format!(
                "cannot verify throttle without an executed request for {}",
                action.action_id
            ))
        })?;
        record.check_action(action)?;
        let verification = record
            .verify_limit(&self.config, || {
                deadline.check()?;
                self.revalidate_membership(action, &record.scope)?;
                deadline.check()
            })
            .and_then(|()| deadline.check());
        match &record.reversal {
            Some(receipt) => receipt.finish(verification, ReversalStatus::Verified),
            None => verification,
        }
    }

    /// Capture reversal metadata before applying throttle.
    #[cfg(target_os = "linux")]
    pub fn capture_reversal_metadata(&self, pid: u32) -> Option<ThrottleReversalMetadata> {
        let identity = super::dispatch::read_cgroup_identity(pid)?;
        let cgroup_details = collect_cgroup_details(pid)?;

        let (cgroup_path, previous_quota, previous_period, source) =
            if let Some(ref limits) = cgroup_details.cpu_limits {
                let path = match limits.source {
                    CpuLimitSource::CgroupV2CpuMax => cgroup_details.unified_path.clone()?,
                    CpuLimitSource::CgroupV1Cfs => cgroup_details.v1_paths.get("cpu").cloned()?,
                    CpuLimitSource::None => cgroup_details.unified_path.clone()?,
                };
                (path, limits.quota_us, limits.period_us, limits.source)
            } else {
                let path = cgroup_details
                    .unified_path
                    .clone()
                    .or_else(|| cgroup_details.v1_paths.get("cpu").cloned())?;
                (path, None, None, CpuLimitSource::None)
            };

        Some(ThrottleReversalMetadata {
            pid,
            identity,
            cgroup_path,
            previous_quota_us: previous_quota,
            previous_period_us: previous_period,
            source,
            applied_at: chrono::Utc::now().to_rfc3339(),
        })
    }

    /// Restore previous CPU limits from reversal metadata.
    #[cfg(target_os = "linux")]
    pub fn restore_from_metadata(
        &self,
        metadata: &ThrottleReversalMetadata,
    ) -> Result<(), ActionError> {
        if metadata.pid != metadata.identity.pid.0 {
            return Err(ActionError::IdentityMismatch);
        }
        let checked_path = super::dispatch::ensure_cgroup_target(&metadata.identity)?;
        match metadata.source {
            CpuLimitSource::CgroupV2CpuMax => {
                if checked_path != metadata.cgroup_path {
                    return Err(ActionError::Failed(
                        "refusing throttle reversal after cgroup membership changed".to_string(),
                    ));
                }
                let cpu_max_path = format!("/sys/fs/cgroup{}/cpu.max", metadata.cgroup_path);
                let value = match (metadata.previous_quota_us, metadata.previous_period_us) {
                    (Some(q), Some(p)) if q > 0 && p > 0 => format!("{} {}", q, p),
                    (None, Some(p)) if p > 0 => format!("max {}", p),
                    _ => {
                        return Err(ActionError::Failed(
                            "refusing reversal without the recorded previous CPU limits"
                                .to_string(),
                        ));
                    }
                };
                fs::write(&cpu_max_path, &value).map_err(|e| {
                    ActionError::Failed(format!("failed to restore cpu.max: {}", e))
                })?;
                info!(
                    path = %cpu_max_path,
                    value = %value,
                    "restored CPU limits from reversal metadata"
                );
                Ok(())
            }
            CpuLimitSource::CgroupV1Cfs => {
                let current_cpu_path = collect_cgroup_details(metadata.pid)
                    .and_then(|details| details.v1_paths.get("cpu").cloned());
                if current_cpu_path.as_deref() != Some(metadata.cgroup_path.as_str()) {
                    return Err(ActionError::Failed(
                        "refusing throttle reversal after CPU controller membership changed"
                            .to_string(),
                    ));
                }
                super::dispatch::ensure_exclusive_cgroup_path(
                    metadata.pid,
                    Path::new(&format!("/sys/fs/cgroup/cpu{}", metadata.cgroup_path)),
                )?;
                let quota_path = format!(
                    "/sys/fs/cgroup/cpu{}/cpu.cfs_quota_us",
                    metadata.cgroup_path
                );
                let period_path = format!(
                    "/sys/fs/cgroup/cpu{}/cpu.cfs_period_us",
                    metadata.cgroup_path
                );

                let period = metadata
                    .previous_period_us
                    .filter(|period| *period > 0)
                    .ok_or_else(|| {
                        ActionError::Failed(
                            "refusing reversal without the recorded previous period".to_string(),
                        )
                    })?;
                // The v1 collector represents the kernel's unlimited sentinel
                // (-1) as None, while retaining its controller source and period.
                let quota_value = metadata.previous_quota_us.unwrap_or(-1);
                if quota_value != -1 && quota_value <= 0 {
                    return Err(ActionError::Failed(
                        "invalid recorded previous quota".to_string(),
                    ));
                }
                fs::write(&period_path, period.to_string())
                    .map_err(|e| ActionError::Failed(format!("failed to restore period: {}", e)))?;
                fs::write(&quota_path, quota_value.to_string())
                    .map_err(|e| ActionError::Failed(format!("failed to restore quota: {}", e)))?;

                info!(
                    quota_path = %quota_path,
                    quota = quota_value,
                    "restored CPU limits from reversal metadata (v1)"
                );
                Ok(())
            }
            CpuLimitSource::None => Err(ActionError::Failed(
                "refusing reversal without the recorded previous CPU limits".to_string(),
            )),
        }
    }
}

#[cfg(target_os = "linux")]
impl ActionRunner for CpuThrottleActionRunner {
    fn execute(&self, action: &PlanAction) -> Result<(), ActionError> {
        let deadline = ActionDeadline::new(action.timeouts.execute_ms);
        let mut applied = self.applied.lock().map_err(|_| {
            ActionError::Failed("throttle execution record is unavailable".to_string())
        })?;
        // A failed or unrelated attempt must not leave an older success
        // available for verification.
        *applied = None;
        match action.action {
            Action::Throttle => {
                *applied = Some(self.execute_throttle(action, &deadline)?);
                Ok(())
            }
            Action::Keep => Ok(()),
            Action::Pause
            | Action::Resume
            | Action::Kill
            | Action::Renice
            | Action::CapMemory
            | Action::Restart
            | Action::Freeze
            | Action::Unfreeze
            | Action::Quarantine
            | Action::Unquarantine => Err(ActionError::Failed(format!(
                "{:?} is not a throttle action",
                action.action
            ))),
        }
    }

    fn verify(&self, action: &PlanAction) -> Result<(), ActionError> {
        match action.action {
            Action::Keep => Ok(()),
            _ => self.verify_throttle(action),
        }
    }
}

#[cfg(not(target_os = "linux"))]
impl ActionRunner for CpuThrottleActionRunner {
    fn execute(&self, _action: &PlanAction) -> Result<(), ActionError> {
        Err(ActionError::Failed(
            "cgroup CPU throttle not supported on this platform".to_string(),
        ))
    }

    fn verify(&self, _action: &PlanAction) -> Result<(), ActionError> {
        Err(ActionError::Failed(
            "cgroup CPU throttle not supported on this platform".to_string(),
        ))
    }
}

/// Check if cgroup CPU throttle is available for a process.
#[cfg(target_os = "linux")]
pub fn can_throttle_process(pid: u32) -> bool {
    let Some(identity) = super::dispatch::read_cgroup_identity(pid) else {
        return false;
    };
    super::dispatch::cgroup_action_feasibility(&identity).is_allowed(Action::Throttle)
}

#[cfg(not(target_os = "linux"))]
pub fn can_throttle_process(_pid: u32) -> bool {
    false
}

/// Use the execution selector and limit parser. Only an absent v2 controller
/// permits fallback; the distinct v1 hierarchy must also contain only this PID.
#[cfg(target_os = "linux")]
pub(super) fn check_throttle_capability(
    pid: u32,
    v2_directory: &Path,
    v1_directory: Option<&Path>,
) -> Result<(), ActionError> {
    let (directory, is_v2) = select_cpu_controller(v2_directory, v1_directory)?;
    if !is_v2 {
        super::dispatch::ensure_exclusive_cgroup_path(pid, &directory)?;
    }
    let current = read_cpu_limit(&directory, is_v2)?;
    let maximum = CpuThrottleConfig::default().validated_limit()?;
    desired_cpu_limit(current, maximum, is_v2)?;
    super::dispatch::check_controller_access(&directory.join(if is_v2 {
        "cpu.max"
    } else {
        "cpu.cfs_quota_us"
    }))
}

/// Choose v1 only when the v2 controller is absent. A present but unreadable,
/// invalid or unwritable v2 limit is never a reason to mutate another hierarchy.
#[cfg(target_os = "linux")]
fn select_cpu_controller(
    v2_directory: &Path,
    v1_directory: Option<&Path>,
) -> Result<(PathBuf, bool), ActionError> {
    let v2_path = v2_directory.join("cpu.max");
    match fs::metadata(&v2_path) {
        Ok(_) => return Ok((v2_directory.to_path_buf(), true)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(ActionError::Failed(format!(
                "cannot inspect {}: {error}",
                v2_path.display()
            )));
        }
    }
    let directory = v1_directory
        .ok_or_else(|| ActionError::Failed("no cgroup CPU controller is available".to_string()))?;
    let quota_path = directory.join("cpu.cfs_quota_us");
    fs::metadata(&quota_path).map_err(|error| {
        ActionError::Failed(format!("cannot inspect {}: {error}", quota_path.display()))
    })?;
    Ok((directory.to_path_buf(), false))
}

#[cfg(target_os = "linux")]
fn read_cpu_control(path: &Path) -> Result<String, ActionError> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|error| ActionError::Failed(format!("cannot read {}: {error}", path.display())))?;
    if !file
        .metadata()
        .map_err(|error| ActionError::Failed(error.to_string()))?
        .is_file()
    {
        return Err(ActionError::Failed(
            "CPU controller is not a regular kernel file".into(),
        ));
    }
    let mut content = String::new();
    file.take(129)
        .read_to_string(&mut content)
        .map_err(|error| ActionError::Failed(format!("cannot read {}: {error}", path.display())))?;
    if content.len() > 128 {
        return Err(ActionError::Failed(
            "CPU controller observation exceeds its bounded size".into(),
        ));
    }
    Ok(content)
}

/// Opening without truncation proves access but never changes a CPU limit.
#[cfg(target_os = "linux")]
fn open_cpu_max(directory: &Path) -> Result<fs::File, ActionError> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(directory.join("cpu.max"))
        .map_err(|error| {
            ActionError::Failed(format!("cpu.max requires read/write access: {error}"))
        })?;
    if !file
        .metadata()
        .map_err(|error| ActionError::Failed(error.to_string()))?
        .is_file()
    {
        return Err(ActionError::Failed(
            "cpu.max is not a regular kernel controller file".into(),
        ));
    }
    Ok(file)
}

#[cfg(target_os = "linux")]
fn write_cpu_control(path: &Path, value: &str) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)?
        .write_all(value.as_bytes())
}

fn parse_cpu_limit(
    quota: &str,
    period: &str,
    is_v2: bool,
) -> Result<CpuBandwidthLimit, ActionError> {
    let quota = quota.trim();
    let period = period.trim();
    let invalid = || ActionError::Failed("invalid CPU bandwidth controller evidence".to_string());
    if period.is_empty() || !period.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(invalid());
    }
    let period = period.parse().map_err(|_| invalid())?;
    let quota = if (is_v2 && quota == "max") || (!is_v2 && quota == "-1") {
        -1
    } else {
        if quota.is_empty() || !quota.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(invalid());
        }
        quota.parse().map_err(|_| invalid())?
    };
    CpuBandwidthLimit::new(quota, period)
}

#[cfg(target_os = "linux")]
fn read_cpu_limit(directory: &Path, is_v2: bool) -> Result<CpuBandwidthLimit, ActionError> {
    if is_v2 {
        let content = read_cpu_control(&directory.join("cpu.max"))?;
        let mut fields = content.split_whitespace();
        let quota = fields
            .next()
            .ok_or_else(|| ActionError::Failed("CPU quota is missing".to_string()))?;
        let period = fields
            .next()
            .ok_or_else(|| ActionError::Failed("CPU period is missing".to_string()))?;
        if fields.next().is_some() {
            return Err(ActionError::Failed(
                "unexpected fields in CPU bandwidth controller evidence".to_string(),
            ));
        }
        parse_cpu_limit(quota, period, true)
    } else {
        let period_path = directory.join("cpu.cfs_period_us");
        let period = read_cpu_control(&period_path)?;
        let quota = read_cpu_control(&directory.join("cpu.cfs_quota_us"))?;
        if read_cpu_control(&period_path)?.trim() != period.trim() {
            return Err(ActionError::Failed(
                "CPU period changed while reading the v1 bandwidth limit".to_string(),
            ));
        }
        parse_cpu_limit(&quota, &period, false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cpu_admission() -> CpuThrottleAdmission {
        let boot = "11111111-2222-4333-8444-555555555555";
        CpuThrottleAdmission {
            target: ProcessIdentity::new(123, pt_common::StartId::from_linux(boot, 456, 123), 1000),
            scope: ReversalScope {
                cgroup_path: "/delegated-leaf".into(),
                device: 42,
                inode: 43,
                mount_id: 44,
                boot_id: boot.into(),
                mount_namespace_device: 45,
                mount_namespace_inode: 46,
                cgroup_namespace_device: 45,
                cgroup_namespace_inode: 47,
            },
            before_quota_us: 50_000,
            before_period_us: 100_000,
            applied_quota_us: 25_000,
            applied_period_us: 100_000,
        }
    }

    #[test]
    fn automatic_admission_requires_complete_bound_identity_and_strict_tightening() {
        let admission = cpu_admission();
        admission.validate(&admission.target).unwrap();
        for change in [
            "target",
            "pid",
            "birth",
            "quality",
            "path",
            "root",
            "inode",
            "mount",
            "namespace",
            "unlimited_applied",
            "equivalent",
            "stricter",
            "period",
            "different_default",
        ] {
            let mut altered = admission.clone();
            let mut target = admission.target.clone();
            match change {
                "target" => target.uid += 1,
                "pid" => altered.target.pid.0 = 1,
                "birth" => altered.target.start_id.0.push_str(":unexpected"),
                "quality" => altered.target.quality = IdentityQuality::PidOnly,
                "path" => altered.scope.cgroup_path = "/a/../b".into(),
                "root" => altered.scope.cgroup_path = "/".into(),
                "inode" => altered.scope.inode = 0,
                "mount" => altered.scope.mount_id = 0,
                "namespace" => altered.scope.cgroup_namespace_inode = 0,
                "unlimited_applied" => altered.applied_quota_us = -1,
                "equivalent" => {
                    altered.before_quota_us = 50_000;
                    altered.before_period_us = 200_000;
                }
                "stricter" => altered.before_quota_us = 20_000,
                "period" => altered.before_period_us = 0,
                "different_default" => altered.applied_quota_us = 20_000,
                _ => unreachable!(),
            }
            if change != "target" {
                target = altered.target.clone();
            }
            assert!(altered.validate(&target).is_err(), "accepted {change}");
        }
        let mut encoded = serde_json::to_value(&admission).unwrap();
        encoded["untrusted_override"] = serde_json::json!(true);
        assert!(serde_json::from_value::<CpuThrottleAdmission>(encoded).is_err());
    }

    #[test]
    fn automatic_cpu_charge_uses_conservative_prior_capacity() {
        let mut admission = cpu_admission();
        assert_eq!(admission.affected_cpu_cores(8).unwrap(), 0.5);
        admission.before_quota_us = 100_000;
        assert_eq!(admission.affected_cpu_cores(8).unwrap(), 1.0);
        admission.before_quota_us = 200_000;
        assert_eq!(admission.affected_cpu_cores(1).unwrap(), 1.0);
        admission.before_quota_us = -1;
        assert_eq!(admission.affected_cpu_cores(128).unwrap(), 128.0);
        assert!(admission.affected_cpu_cores(0).is_err());
        admission.before_quota_us = i64::MAX;
        assert_eq!(
            admission.affected_cpu_cores(u32::MAX).unwrap(),
            f64::from(u32::MAX)
        );

        admission.before_quota_us = 30_000;
        // 0.3 is rounded below 3/10 in IEEE binary64. Charging that lower
        // value would admit capacity just beyond an exact budget boundary.
        assert_eq!(
            admission.affected_cpu_cores(8).unwrap().to_bits(),
            0.3_f64.to_bits() + 1,
        );
        admission.before_quota_us = 60_000;
        assert_eq!(
            admission.affected_cpu_cores(8).unwrap().to_bits(),
            0.6_f64.to_bits() + 1,
        );
        admission.before_quota_us = 50_000;
        admission.before_period_us = 125_000;
        assert_eq!(admission.affected_cpu_cores(8).unwrap(), 0.4);
    }

    #[test]
    fn planned_cpu_capacity_is_exact_and_never_falls_back_to_one() {
        let mut plan = CpuThrottlePlan {
            admission: cpu_admission(),
            logical_cpus: 8,
        };
        plan.validate(&plan.admission.target).unwrap();
        plan.check_capacity(Some(8)).unwrap();
        for count in [None, Some(0), Some(1), Some(7), Some(9)] {
            assert!(plan.check_capacity(count).is_err(), "accepted {count:?}");
        }
        plan.logical_cpus = 0;
        assert!(plan.validate(&plan.admission.target).is_err());
        assert!(plan.check_capacity(Some(0)).is_err());
    }

    #[test]
    fn cpu_throttle_config_defaults() {
        let config = CpuThrottleConfig::default();
        assert_eq!(config.target_fraction, DEFAULT_THROTTLE_FRACTION);
        assert_eq!(config.period_us, DEFAULT_PERIOD_US);
        assert!(config.fallback_to_v1);
        assert!(config.capture_reversal);
    }

    #[test]
    fn cpu_throttle_config_with_fraction() {
        let config = CpuThrottleConfig::with_fraction(0.5);
        assert_eq!(config.target_fraction, 0.5);
        assert_eq!(config.period_us, DEFAULT_PERIOD_US);
    }

    #[test]
    fn quota_calculation() {
        let config = CpuThrottleConfig {
            target_fraction: 0.25,
            period_us: 100_000,
            ..Default::default()
        };
        assert_eq!(config.quota_us(), 25_000);

        let config = CpuThrottleConfig {
            target_fraction: 2.0, // 2 cores
            period_us: 100_000,
            ..Default::default()
        };
        assert_eq!(config.quota_us(), 200_000);
    }

    #[test]
    fn quota_minimum_enforced() {
        let config = CpuThrottleConfig {
            target_fraction: 0.00001, // Very small
            period_us: 100_000,
            ..Default::default()
        };
        assert_eq!(config.quota_us(), MIN_QUOTA_US);
        assert!(config.validated_limit().is_err());
    }

    #[test]
    fn cpu_quota_bound_accepts_equivalent_and_stricter_limits() {
        let config = CpuThrottleConfig::default();
        for (quota, period) in [
            (10_000, 100_000),
            (25_000, 100_000),
            (50_000, 200_000),
            (1_000, 1_000_000),
        ] {
            assert!(quota_within_limit(quota, period, &config).unwrap());
        }
        for (quota, period) in [
            (-1, 100_000),
            (25_001, 100_000),
            (50_000, 100_000),
            (i64::MAX, 1_000_000),
        ] {
            assert!(!quota_within_limit(quota, period, &config).unwrap());
        }
    }

    #[test]
    fn cpu_quota_bound_refuses_invalid_limits_and_configuration() {
        let config = CpuThrottleConfig::default();
        for (quota, period) in [
            (0, 100_000),
            (-2, 100_000),
            (999, 100_000),
            (25_000, 0),
            (25_000, 999),
            (25_000, 1_000_001),
        ] {
            assert!(quota_within_limit(quota, period, &config).is_err());
        }
        for fraction in [0.0, -0.25, f64::NAN, f64::INFINITY, f64::MAX, 0.00001] {
            assert!(quota_within_limit(
                10_000,
                100_000,
                &CpuThrottleConfig::with_fraction(fraction)
            )
            .is_err());
        }
        for period_us in [0, 999, 1_000_001] {
            let invalid = CpuThrottleConfig {
                period_us,
                ..Default::default()
            };
            assert!(quota_within_limit(10_000, 100_000, &invalid).is_err());
        }
    }

    #[test]
    fn cpu_controller_parser_requires_complete_valid_evidence() {
        for (quota, period, is_v2) in [
            ("max", "100000", true),
            ("-1", "100000", false),
            ("25000", "100000", true),
        ] {
            assert!(parse_cpu_limit(quota, period, is_v2).is_ok());
        }
        for (quota, period, is_v2) in [
            ("", "100000", true),
            ("bad", "100000", true),
            ("+25000", "100000", true),
            ("-1", "100000", true),
            ("max", "100000", false),
            ("25000", "100000 extra", false),
            ("25000", "+100000", true),
            ("9223372036854775808", "100000", true),
        ] {
            assert!(parse_cpu_limit(quota, period, is_v2).is_err());
        }
    }

    #[test]
    fn runner_can_be_created() {
        let runner = CpuThrottleActionRunner::with_defaults();
        assert_eq!(runner.config.target_fraction, DEFAULT_THROTTLE_FRACTION);
        #[cfg(target_os = "linux")]
        assert!(runner.applied.lock().unwrap().is_none());
    }

    #[cfg(target_os = "linux")]
    mod linux_tests {
        use super::*;

        fn controller_fixture(is_v2: bool, quota: &str, period: &str) -> tempfile::TempDir {
            let fixture = tempfile::tempdir().unwrap();
            write_controller_files(fixture.path(), is_v2, quota, period);
            fixture
        }

        fn write_controller_files(directory: &Path, is_v2: bool, quota: &str, period: &str) {
            if is_v2 {
                fs::write(directory.join("cpu.max"), format!("{quota} {period}\n")).unwrap();
            } else {
                fs::write(directory.join("cpu.cfs_quota_us"), format!("{quota}\n")).unwrap();
                fs::write(directory.join("cpu.cfs_period_us"), format!("{period}\n")).unwrap();
            }
        }

        fn throttle_action() -> PlanAction {
            PlanAction {
                action_id: "test-throttle-request".to_string(),
                target: pt_common::ProcessIdentity::new(
                    123,
                    pt_common::StartId("test-boot:456:123".to_string()),
                    1000,
                ),
                action: Action::Throttle,
                order: 0,
                stage: 0,
                timeouts: Default::default(),
                pre_checks: vec![],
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
                on_success: vec![],
                on_failure: vec![],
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

        #[test]
        fn automatic_admission_accepts_reporting_but_rejects_staged_or_mutating_hooks() {
            let admission = cpu_admission();
            let mut action = throttle_action();
            action.target = admission.target.clone();
            action.on_failure.push(crate::plan::ActionHook {
                action: "report_failure".into(),
                details: None,
            });
            admission.validate_action(&action).unwrap();
            let mut changed = action.clone();
            changed.stage = 1;
            assert!(admission.validate_action(&changed).is_err());
            changed = action.clone();
            changed.on_failure[0].action = "kill".into();
            assert!(admission.validate_action(&changed).is_err());
            let runner = CpuThrottleActionRunner::with_defaults()
                .with_cpu_throttle_admission(admission, |_| Ok(()));
            let error = runner.execute(&action).unwrap_err().to_string();
            assert!(error.contains("durable reversal journal"), "{error}");
        }

        #[test]
        fn planned_control_rejects_other_actions_and_disagrees_with_automatic_authority() {
            let plan = CpuThrottlePlan {
                admission: cpu_admission(),
                logical_cpus: 8,
            };
            let mut action = throttle_action();
            action.target = plan.admission.target.clone();
            action.cpu_throttle = Some(plan.clone());
            plan.validate_action(&action).unwrap();
            for kind in [
                Action::Keep,
                Action::Kill,
                Action::CapMemory,
                Action::Renice,
            ] {
                let mut other = action.clone();
                other.action = kind;
                assert!(plan.validate_action(&other).is_err(), "{kind:?}");
                // The shared dispatcher refuses the payload before calling a
                // signal, renice or memory runner, even for Keep.
                assert!(
                    super::super::super::dispatch::CompositeActionRunner::default()
                        .execute(&other)
                        .is_err()
                );
            }
            let mut different = plan.admission.clone();
            different.before_quota_us += 1;
            assert!(different.validate_action(&action).is_err());
        }

        #[test]
        fn planned_control_rechecks_capacity_and_physical_scope_after_receipt() {
            for change in ["capacity", "missing_capacity", "scope"] {
                for change_at in [1, 2] {
                    let fixture = controller_fixture(true, "50000", "100000");
                    let before = fs::read(fixture.path().join("cpu.max")).unwrap();
                    let plan = CpuThrottlePlan {
                        admission: cpu_admission(),
                        logical_cpus: 8,
                    };
                    let checks = std::cell::Cell::new(0);
                    let prepared = std::cell::Cell::new(false);
                    let result = CpuThrottleActionRunner::with_defaults()
                        .apply_throttle_with_authority(
                            fixture.path(),
                            true,
                            || Ok(()),
                            |current, desired| {
                                checks.set(checks.get() + 1);
                                assert_eq!(prepared.get(), checks.get() > 1);
                                plan.admission.check_limits(current, desired)?;
                                let mut scope = plan.admission.scope.clone();
                                let mut capacity = Some(8);
                                if checks.get() == change_at {
                                    match change {
                                        "capacity" => capacity = Some(16),
                                        "missing_capacity" => capacity = None,
                                        "scope" => scope.inode += 1,
                                        _ => unreachable!(),
                                    }
                                }
                                plan.admission.check_scope(&scope)?;
                                plan.check_capacity(capacity)
                            },
                            |_, _| {
                                prepared.set(true);
                                Ok(None)
                            },
                        );
                    assert!(result.is_err(), "{change} at {change_at}");
                    assert_eq!(checks.get(), change_at);
                    assert_eq!(prepared.get(), change_at == 2);
                    assert_eq!(fs::read(fixture.path().join("cpu.max")).unwrap(), before);
                }
            }
        }

        #[test]
        fn automatic_prewrite_guard_rechecks_after_receipt_and_preserves_revoked_controls() {
            for revoke_at in [1, 2, 3] {
                let fixture = controller_fixture(true, "50000", "100000");
                let before = fs::read_to_string(fixture.path().join("cpu.max")).unwrap();
                let calls = std::cell::Cell::new(0);
                let prepared = std::cell::Cell::new(false);
                let admission = cpu_admission();
                let result = CpuThrottleActionRunner::with_defaults()
                    .apply_throttle_with_authority(
                        fixture.path(),
                        true,
                        || Ok(()),
                        |current, desired| {
                            calls.set(calls.get() + 1);
                            assert_eq!(prepared.get(), calls.get() > 1);
                            admission.check_limits(current, desired)?;
                            if calls.get() == revoke_at {
                                return Err(ActionError::Failed(
                                    "automatic authority revoked".into(),
                                ));
                            }
                            Ok(())
                        },
                        |_, _| {
                            prepared.set(true);
                            Ok(None)
                        },
                    );
                if revoke_at <= 2 {
                    assert!(result.is_err());
                    assert_eq!(calls.get(), revoke_at);
                    assert_eq!(
                        fs::read_to_string(fixture.path().join("cpu.max")).unwrap(),
                        before
                    );
                } else {
                    assert!(result.is_ok());
                    assert_eq!(calls.get(), 2, "authority is checked only before mutation");
                    assert_eq!(
                        fs::read_to_string(fixture.path().join("cpu.max")).unwrap(),
                        "25000 100000"
                    );
                }
            }
        }

        #[test]
        fn automatic_prewrite_refuses_changed_exact_limits_and_last_moment_interference() {
            let admission = cpu_admission();
            for (quota, period) in [(100_000, 200_000), (75_000, 100_000)] {
                let fixture = controller_fixture(true, &quota.to_string(), &period.to_string());
                let before = fs::read_to_string(fixture.path().join("cpu.max")).unwrap();
                assert!(CpuThrottleActionRunner::with_defaults()
                    .apply_throttle_with_authority(
                        fixture.path(),
                        true,
                        || Ok(()),
                        |current, desired| admission.check_limits(current, desired),
                        |_, _| panic!("changed admission must refuse before creating a receipt"),
                    )
                    .is_err());
                assert_eq!(
                    fs::read_to_string(fixture.path().join("cpu.max")).unwrap(),
                    before
                );
            }
            let fixture = controller_fixture(true, "50000", "100000");
            let path = fixture.path().join("cpu.max");
            let checks = std::cell::Cell::new(0);
            assert!(CpuThrottleActionRunner::with_defaults()
                .apply_throttle_with_authority(
                    fixture.path(),
                    true,
                    || Ok(()),
                    |current, desired| {
                        checks.set(checks.get() + 1);
                        admission.check_limits(current, desired)?;
                        if checks.get() == 2 {
                            fs::write(&path, "17000 100000").unwrap();
                        }
                        Ok(())
                    },
                    |_, _| Ok(None),
                )
                .is_err());
            assert_eq!(checks.get(), 2);
            assert_eq!(fs::read_to_string(path).unwrap(), "17000 100000");
        }

        #[test]
        fn automatic_access_probe_is_read_only_and_controller_evidence_is_bounded() {
            let fixture = controller_fixture(true, "50000", "100000");
            let path = fixture.path().join("cpu.max");
            let before = fs::read(&path).unwrap();
            open_cpu_max(fixture.path()).unwrap();
            assert_eq!(fs::read(&path).unwrap(), before);
            let linked = tempfile::tempdir().unwrap();
            std::os::unix::fs::symlink(&path, linked.path().join("cpu.max")).unwrap();
            assert!(open_cpu_max(linked.path()).is_err());
            assert!(read_cpu_limit(linked.path(), true).is_err());
            fs::write(&path, "9".repeat(129)).unwrap();
            assert!(read_cpu_limit(fixture.path(), true).is_err());
        }

        fn throttle_scope_fixture(
            directory: &Path,
            is_v2: bool,
            quota: &str,
            period: &str,
        ) -> ThrottleScope {
            let unified_directory = directory.join("unified");
            fs::create_dir(&unified_directory).unwrap();
            let cpu_v1 = if is_v2 {
                write_controller_files(&unified_directory, true, quota, period);
                None
            } else {
                let cpu_directory = directory.join("cpu-v1");
                fs::create_dir(&cpu_directory).unwrap();
                write_controller_files(&cpu_directory, false, quota, period);
                Some(ThrottleCgroup::open("/executed-cpu".to_string(), cpu_directory).unwrap())
            };
            ThrottleScope {
                unified: ThrottleCgroup::open("/executed".to_string(), unified_directory).unwrap(),
                cpu_v1,
            }
        }

        fn applied_throttle_fixture(
            directory: &Path,
            is_v2: bool,
            quota: &str,
            period: &str,
        ) -> AppliedThrottle {
            let scope = throttle_scope_fixture(directory, is_v2, quota, period);
            let runner = CpuThrottleActionRunner::with_defaults();
            let limit = runner
                .apply_throttle_at(&scope.controller().pinned_directory(), is_v2, || {
                    scope.check_directories()
                })
                .unwrap();
            let action = throttle_action();
            AppliedThrottle {
                action_id: action.action_id,
                identity: action.target,
                cpu_throttle: None,
                limit,
                scope,
                reversal: None,
            }
        }

        #[test]
        fn zero_execution_budget_refuses_throttle_before_live_probes() {
            let runner = CpuThrottleActionRunner::with_defaults();
            let mut action = throttle_action();
            action.timeouts.execute_ms = 0;
            assert!(matches!(runner.execute(&action), Err(ActionError::Timeout)));
            assert!(runner.applied.lock().unwrap().is_none());
        }

        #[test]
        fn verification_cannot_drop_or_replace_the_executed_numeric_cpu_binding() {
            let fixture = tempfile::tempdir().unwrap();
            let mut record = applied_throttle_fixture(fixture.path(), true, "50000", "100000");
            let plan = CpuThrottlePlan {
                admission: cpu_admission(),
                logical_cpus: 8,
            };
            let mut action = throttle_action();
            action.target = plan.admission.target.clone();
            action.cpu_throttle = Some(plan.clone());
            record.identity = action.target.clone();
            record.cpu_throttle = Some(plan);
            record.check_action(&action).unwrap();
            action.cpu_throttle.as_mut().unwrap().logical_cpus = 16;
            assert!(record.check_action(&action).is_err());
            action.cpu_throttle = None;
            assert!(record.check_action(&action).is_err());
        }

        #[test]
        fn throttle_verification_timeout_preserves_the_executed_cap() {
            for is_v2 in [true, false] {
                let runner = CpuThrottleActionRunner::with_defaults();
                let directory = tempfile::tempdir().unwrap();
                let record = applied_throttle_fixture(directory.path(), is_v2, "25000", "100000");
                let selected = record.limit;
                let controller = record.scope.controller().directory.clone();
                record.verify_limit(&runner.config, || Ok(())).unwrap();
                *runner.applied.lock().unwrap() = Some(record);
                let mut action = throttle_action();
                action.timeouts.verify_ms = 0;
                assert!(matches!(runner.verify(&action), Err(ActionError::Timeout)));
                assert_eq!(read_cpu_limit(&controller, is_v2).unwrap(), selected);
                assert!(runner.applied.lock().unwrap().is_some());

                // Expire immediately after the first controller observation.
                // Correct controller bytes cannot make a late read successful.
                let applied = runner.applied.lock().unwrap();
                let record = applied.as_ref().unwrap();
                let mut observations = 0;
                let result = record.verify_limit(&runner.config, || {
                    observations += 1;
                    if observations == 1 {
                        Ok(())
                    } else {
                        Err(ActionError::Timeout)
                    }
                });
                assert!(matches!(result, Err(ActionError::Timeout)));
                assert_eq!(observations, 2);
                assert_eq!(read_cpu_limit(&controller, is_v2).unwrap(), selected);
            }
        }

        #[test]
        fn throttle_timeout_preserves_unwritten_or_already_written_limits() {
            let runner = CpuThrottleActionRunner::with_defaults();
            for after_write in [false, true] {
                let fixture = controller_fixture(true, "max", "100000");
                let path = fixture.path().join("cpu.max");
                let prepared = std::cell::Cell::new(false);
                let result = runner.apply_throttle_with_reversal(
                    fixture.path(),
                    true,
                    || {
                        if prepared.get()
                            && (!after_write
                                || fs::read_to_string(&path).unwrap() == "25000 100000")
                        {
                            Err(ActionError::Timeout)
                        } else {
                            Ok(())
                        }
                    },
                    |_, _| {
                        prepared.set(true);
                        Ok(None)
                    },
                );
                if after_write {
                    let detail = result.unwrap_err().to_string();
                    assert!(detail.contains("timed out after the controller write"));
                    assert!(detail.contains("was not rolled back"));
                    assert_eq!(fs::read_to_string(path).unwrap(), "25000 100000");
                } else {
                    assert!(matches!(result, Err(ActionError::Timeout)));
                    assert_eq!(fs::read_to_string(path).unwrap(), "max 100000\n");
                }
            }
        }

        #[test]
        fn throttle_verification_requires_an_executed_request() {
            let runner = CpuThrottleActionRunner::with_defaults();
            let action = throttle_action();
            assert!(runner
                .verify(&action)
                .unwrap_err()
                .to_string()
                .contains("without an executed request"));
        }

        #[test]
        fn throttle_receipt_requires_the_entire_planned_action() {
            let action = throttle_action();
            let directory = tempfile::tempdir().unwrap();
            let record = applied_throttle_fixture(directory.path(), true, "max", "100000");
            record.check_action(&action).unwrap();
            for field in [
                "action_id",
                "action_kind",
                "birth",
                "pid",
                "uid",
                "pgid",
                "sid",
                "quality",
            ] {
                let mut changed = action.clone();
                match field {
                    "action_id" => changed.action_id.push_str("-different"),
                    "action_kind" => changed.action = Action::Freeze,
                    "birth" => changed.target.start_id.0.push_str("-different"),
                    "pid" => changed.target.pid.0 += 1,
                    "uid" => changed.target.uid += 1,
                    "pgid" => changed.target.pgid = Some(234),
                    "sid" => changed.target.sid = Some(345),
                    "quality" => changed.target.quality = pt_common::IdentityQuality::PidOnly,
                    _ => unreachable!(),
                }
                assert!(
                    matches!(
                        record.check_action(&changed),
                        Err(ActionError::IdentityMismatch)
                    ),
                    "accepted mismatched {field}"
                );
            }
        }

        #[test]
        fn failed_throttle_execution_clears_the_previous_receipt() {
            for failure in [
                "protected_target",
                "invalid_configuration",
                "unsupported_action",
            ] {
                let mut runner = CpuThrottleActionRunner::with_defaults();
                let original = throttle_action();
                let directory = tempfile::tempdir().unwrap();
                *runner.applied.lock().unwrap() = Some(applied_throttle_fixture(
                    directory.path(),
                    true,
                    "max",
                    "100000",
                ));
                let mut action = original.clone();
                match failure {
                    // These attempts fail before any cgroup write.
                    "protected_target" => action.target.pid.0 = 1,
                    "invalid_configuration" => runner.config.target_fraction = f64::NAN,
                    "unsupported_action" => action.action = Action::Renice,
                    _ => unreachable!(),
                }
                assert!(runner.execute(&action).is_err(), "accepted {failure}");
                assert!(runner.applied.lock().unwrap().is_none());
                assert!(runner
                    .verify(&original)
                    .unwrap_err()
                    .to_string()
                    .contains("without an executed request"));
            }
        }

        #[test]
        fn throttle_receipt_verifies_the_selected_limit_in_both_hierarchies() {
            for is_v2 in [true, false] {
                for (quota, period) in [
                    (if is_v2 { "max" } else { "-1" }, "100000"),
                    ("10000", "100000"),
                    ("20000", "200000"),
                    ("50000", "200000"),
                ] {
                    let directory = tempfile::tempdir().unwrap();
                    let record = applied_throttle_fixture(directory.path(), is_v2, quota, period);
                    record
                        .verify_limit(&CpuThrottleConfig::default(), || {
                            record.scope.check_current_paths(
                                "/executed",
                                (!is_v2).then_some("/executed-cpu"),
                            )
                        })
                        .unwrap();
                    if quota == "max" || quota == "-1" {
                        assert_eq!(
                            record.limit,
                            CpuBandwidthLimit::new(25_000, 100_000).unwrap()
                        );
                    } else {
                        // A stricter or equivalent pre-existing cap is the
                        // exact selected value, not the configured default.
                        assert_eq!(record.limit, parse_cpu_limit(quota, period, is_v2).unwrap());
                    }
                }
            }
        }

        #[test]
        fn throttle_receipt_rejects_a_changed_limit_even_when_it_meets_the_cap() {
            for is_v2 in [true, false] {
                for (quota, period) in [("10000", "100000"), ("50000", "200000")] {
                    let directory = tempfile::tempdir().unwrap();
                    let record =
                        applied_throttle_fixture(directory.path(), is_v2, "25000", "100000");
                    write_controller_files(
                        &record.scope.controller().directory,
                        is_v2,
                        quota,
                        period,
                    );
                    assert!(matches!(
                        record.verify_limit(&CpuThrottleConfig::default(), || Ok(())),
                        Err(ActionError::Failed(reason)) if reason.contains("differs from the executed")
                    ));
                }
            }
        }

        #[test]
        fn throttle_scope_rejects_migration_before_or_during_verification() {
            for is_v2 in [true, false] {
                for change_unified in [true, false] {
                    if is_v2 && !change_unified {
                        continue;
                    }
                    for before_verification in [true, false] {
                        let directory = tempfile::tempdir().unwrap();
                        let record =
                            applied_throttle_fixture(directory.path(), is_v2, "25000", "100000");
                        let mut observations = 0;
                        let result = record.verify_limit(&CpuThrottleConfig::default(), || {
                            observations += 1;
                            let moved = before_verification || observations == 2;
                            record.scope.check_current_paths(
                                if moved && change_unified {
                                    "/moved"
                                } else {
                                    "/executed"
                                },
                                (!is_v2).then_some(if moved && !change_unified {
                                    "/moved-cpu"
                                } else {
                                    "/executed-cpu"
                                }),
                            )
                        });
                        assert!(matches!(
                            result,
                            Err(ActionError::Failed(reason)) if reason.contains("target cgroup changed")
                        ));
                        assert_eq!(observations, if before_verification { 1 } else { 2 });
                    }
                }
                for failure_check in [1, 2] {
                    let directory = tempfile::tempdir().unwrap();
                    let record =
                        applied_throttle_fixture(directory.path(), is_v2, "25000", "100000");
                    let mut observations = 0;
                    let result = record.verify_limit(&CpuThrottleConfig::default(), || {
                        observations += 1;
                        if observations == failure_check {
                            Err(ActionError::IdentityMismatch)
                        } else {
                            Ok(())
                        }
                    });
                    assert!(matches!(result, Err(ActionError::IdentityMismatch)));
                }
            }
        }

        #[test]
        fn throttle_scope_rejects_replaced_controller_and_unified_directories() {
            for (is_v2, replace_unified) in [(true, true), (false, false), (false, true)] {
                for before_verification in [true, false] {
                    let directory = tempfile::tempdir().unwrap();
                    let record =
                        applied_throttle_fixture(directory.path(), is_v2, "25000", "100000");
                    let group = if replace_unified {
                        &record.scope.unified
                    } else {
                        record.scope.controller()
                    };
                    let previous = group.directory.with_extension("previous");
                    let replace = || {
                        fs::rename(&group.directory, &previous).unwrap();
                        fs::create_dir(&group.directory).unwrap();
                        // A matching cap on the replacement cannot establish
                        // continuity with the group used during execution.
                        write_controller_files(&group.directory, is_v2, "25000", "100000");
                    };
                    if before_verification {
                        replace();
                    }
                    let mut observations = 0;
                    let result = record.verify_limit(&CpuThrottleConfig::default(), || {
                        observations += 1;
                        if !before_verification && observations == 2 {
                            replace();
                        }
                        Ok(())
                    });
                    assert!(matches!(
                        result,
                        Err(ActionError::Failed(reason)) if reason.contains("directory changed")
                    ));
                }
            }
        }

        /// The runner revalidates three times before its controller write
        /// (initial, after the concurrent-change read, and immediately before
        /// writing; 9a2649f added the last). Replacing the path during the
        /// second call must be caught by the final pre-write guard, so nothing
        /// is written anywhere. Replacing it during the third, after that
        /// guard's check, must not redirect the write: it lands in the pinned
        /// original directory, and the following guard reports the change.
        #[test]
        fn throttle_write_stays_on_the_pinned_controller_during_path_replacement() {
            for (replace_during, pinned_quota) in [(2, -1), (3, 25_000)] {
                for is_v2 in [true, false] {
                    let directory = tempfile::tempdir().unwrap();
                    let unlimited = if is_v2 { "max" } else { "-1" };
                    let scope =
                        throttle_scope_fixture(directory.path(), is_v2, unlimited, "100000");
                    let controller = scope.controller();
                    let previous = controller.directory.with_extension("previous");
                    let observations = std::cell::Cell::new(0);
                    let runner = CpuThrottleActionRunner::with_defaults();
                    let result =
                        runner.apply_throttle_at(&controller.pinned_directory(), is_v2, || {
                            scope.check_directories()?;
                            observations.set(observations.get() + 1);
                            if observations.get() == replace_during {
                                fs::rename(&controller.directory, &previous).unwrap();
                                fs::create_dir(&controller.directory).unwrap();
                                write_controller_files(
                                    &controller.directory,
                                    is_v2,
                                    unlimited,
                                    "100000",
                                );
                            }
                            Ok(())
                        });
                    let case = format!("replace during call {replace_during}, v2={is_v2}");
                    assert!(
                        matches!(
                            &result,
                            Err(ActionError::Failed(reason)) if reason.contains("directory changed")
                        ),
                        "{case}: {result:?}"
                    );
                    assert_eq!(
                        read_cpu_limit(&previous, is_v2).unwrap().quota_us,
                        pinned_quota,
                        "{case}"
                    );
                    assert_eq!(
                        read_cpu_limit(&controller.directory, is_v2)
                            .unwrap()
                            .quota_us,
                        -1,
                        "{case}: the replacement directory is never written"
                    );
                }
            }
        }

        #[test]
        fn throttle_v1_verification_never_switches_to_a_new_v2_controller() {
            let directory = tempfile::tempdir().unwrap();
            let record = applied_throttle_fixture(directory.path(), false, "-1", "100000");
            write_controller_files(&record.scope.unified.directory, true, "10000", "100000");
            record
                .verify_limit(&CpuThrottleConfig::default(), || {
                    record
                        .scope
                        .check_current_paths("/executed", Some("/executed-cpu"))
                })
                .unwrap();
            write_controller_files(
                &record.scope.controller().directory,
                false,
                "50000",
                "100000",
            );
            assert!(matches!(
                record.verify_limit(&CpuThrottleConfig::default(), || Ok(())),
                Err(ActionError::Failed(reason)) if reason.contains("differs from the executed")
            ));
        }

        #[test]
        fn throttle_preserves_existing_ten_percent_and_equivalent_caps_exactly() {
            let runner = CpuThrottleActionRunner::with_defaults();
            for is_v2 in [true, false] {
                for (quota, period) in [
                    ("10000", "100000"),
                    ("20000", "200000"),
                    ("50000", "200000"),
                ] {
                    let fixture = controller_fixture(is_v2, quota, period);
                    runner
                        .apply_throttle_at(fixture.path(), is_v2, || Ok(()))
                        .unwrap();
                    if is_v2 {
                        assert_eq!(
                            fs::read_to_string(fixture.path().join("cpu.max")).unwrap(),
                            format!("{quota} {period}\n")
                        );
                    } else {
                        assert_eq!(
                            fs::read_to_string(fixture.path().join("cpu.cfs_quota_us")).unwrap(),
                            format!("{quota}\n")
                        );
                        assert_eq!(
                            fs::read_to_string(fixture.path().join("cpu.cfs_period_us")).unwrap(),
                            format!("{period}\n")
                        );
                    }
                }
            }
        }

        #[test]
        fn throttle_tightens_unlimited_and_weaker_v2_caps_to_the_default_maximum() {
            let runner = CpuThrottleActionRunner::with_defaults();
            for quota in ["max", "50000", "100000"] {
                let fixture = controller_fixture(true, quota, "100000");
                runner
                    .apply_throttle_at(fixture.path(), true, || Ok(()))
                    .unwrap();
                assert_eq!(
                    fs::read_to_string(fixture.path().join("cpu.max")).unwrap(),
                    "25000 100000"
                );
            }
        }

        #[test]
        fn throttle_v1_changes_only_quota_at_the_existing_period_and_rounds_down() {
            let runner = CpuThrottleActionRunner::with_defaults();
            for (quota, period, expected) in [
                ("-1", "200000", "50000"),
                ("200000", "200000", "50000"),
                ("333333", "333333", "83333"),
            ] {
                let fixture = controller_fixture(false, quota, period);
                runner
                    .apply_throttle_at(fixture.path(), false, || Ok(()))
                    .unwrap();
                assert_eq!(
                    fs::read_to_string(fixture.path().join("cpu.cfs_quota_us")).unwrap(),
                    expected
                );
                assert_eq!(
                    fs::read_to_string(fixture.path().join("cpu.cfs_period_us")).unwrap(),
                    format!("{period}\n")
                );
                let observed = read_cpu_limit(fixture.path(), false).unwrap();
                assert!(
                    quota_within_limit(observed.quota_us, observed.period_us, &runner.config)
                        .unwrap()
                );
            }
        }

        #[test]
        fn throttle_v1_refuses_an_unrepresentable_cap_without_changing_either_file() {
            let runner = CpuThrottleActionRunner::with_defaults();
            let fixture = controller_fixture(false, "1000", "2000");
            assert!(runner
                .apply_throttle_at(fixture.path(), false, || Ok(()))
                .is_err());
            assert_eq!(
                fs::read_to_string(fixture.path().join("cpu.cfs_quota_us")).unwrap(),
                "1000\n"
            );
            assert_eq!(
                fs::read_to_string(fixture.path().join("cpu.cfs_period_us")).unwrap(),
                "2000\n"
            );
        }

        #[test]
        fn throttle_refuses_invalid_configuration_before_mutating_a_valid_limit() {
            for fraction in [f64::NAN, f64::INFINITY, -1.0, 0.0, 0.00001] {
                let runner =
                    CpuThrottleActionRunner::new(CpuThrottleConfig::with_fraction(fraction));
                let fixture = controller_fixture(true, "10000", "100000");
                assert!(runner
                    .apply_throttle_at(fixture.path(), true, || Ok(()))
                    .is_err());
                assert_eq!(
                    fs::read_to_string(fixture.path().join("cpu.max")).unwrap(),
                    "10000 100000\n"
                );
            }
        }

        #[test]
        fn throttle_refuses_invalid_or_missing_controller_evidence_before_mutation() {
            let runner = CpuThrottleActionRunner::with_defaults();
            for content in [
                "",
                "max",
                "bad 100000",
                "25000 0",
                "25000 100000 extra",
                "999 100000",
            ] {
                let fixture = tempfile::tempdir().unwrap();
                let path = fixture.path().join("cpu.max");
                fs::write(&path, content).unwrap();
                assert!(runner
                    .apply_throttle_at(fixture.path(), true, || Ok(()))
                    .is_err());
                assert_eq!(fs::read_to_string(path).unwrap(), content);
            }
            let fixture = tempfile::tempdir().unwrap();
            let quota_path = fixture.path().join("cpu.cfs_quota_us");
            fs::write(&quota_path, "-1\n").unwrap();
            assert!(runner
                .apply_throttle_at(fixture.path(), false, || Ok(()))
                .is_err());
            assert_eq!(fs::read_to_string(quota_path).unwrap(), "-1\n");
            assert!(!fixture.path().join("cpu.cfs_period_us").exists());
        }

        #[test]
        fn throttle_prepare_observes_exact_original_and_applied_limits_before_write() {
            let runner = CpuThrottleActionRunner::with_defaults();
            for original in ["max", "10000"] {
                let fixture = controller_fixture(true, original, "100000");
                let path = fixture.path().join("cpu.max");
                let observed_before = fs::read_to_string(&path).unwrap();
                let captured = std::cell::Cell::new(None);
                let (applied, receipt) = runner
                    .apply_throttle_with_reversal(
                        fixture.path(),
                        true,
                        || Ok(()),
                        |before, after| {
                            assert_eq!(fs::read_to_string(&path).unwrap(), observed_before);
                            captured.set(Some((before, after)));
                            Ok(None)
                        },
                    )
                    .unwrap();
                let (before, desired) = captured.get().unwrap();
                assert_eq!(before.quota_us, if original == "max" { -1 } else { 10_000 });
                assert_eq!(
                    desired.quota_us,
                    if original == "max" { 25_000 } else { 10_000 }
                );
                assert_eq!(applied, desired);
                assert!(receipt.is_none());
            }
        }

        #[test]
        fn throttle_refuses_new_fuse_evidence_before_controller_write() {
            let target = crate::test_utils::ProcessHarness.spawn_sleep(60).unwrap();
            let comm = target.snapshot().unwrap().comm.unwrap();
            for is_v2 in [true, false] {
                for changed in [Some(true), None] {
                    let fixture =
                        controller_fixture(is_v2, if is_v2 { "max" } else { "-1" }, "100000");
                    let filename = if is_v2 { "cpu.max" } else { "cpu.cfs_quota_us" };
                    let path = fixture.path().join(filename);
                    let before = fs::read_to_string(&path).unwrap();
                    let evidence = std::cell::Cell::new(Some(false));
                    let checks = std::cell::Cell::new(0);
                    let result = CpuThrottleActionRunner::with_defaults()
                        .apply_throttle_with_reversal(
                            fixture.path(),
                            is_v2,
                            || {
                                checks.set(checks.get() + 1);
                                crate::action::dispatch::ensure_cgroup_fuse_evidence(
                                    target.pid(),
                                    &comm,
                                    Action::Throttle,
                                    evidence.get(),
                                )
                            },
                            |_, _| {
                                evidence.set(changed);
                                Ok(None)
                            },
                        );
                    assert_eq!(evidence.get(), changed, "preparation must run first");
                    assert_eq!(checks.get(), 2, "refusal must occur at the write boundary");
                    let error = result.unwrap_err().to_string();
                    assert!(
                        error.contains(if changed == Some(true) {
                            "builtin.fuse_server"
                        } else {
                            "cannot inspect FUSE device descriptors"
                        }),
                        "v2={is_v2}, evidence={changed:?}: {error}",
                    );
                    assert_eq!(fs::read_to_string(path).unwrap(), before);
                }
            }
        }

        #[test]
        fn throttle_preparation_io_failure_prevents_controller_mutation() {
            let fixture = controller_fixture(true, "max", "100000");
            let path = fixture.path().join("cpu.max");
            let before = fs::read_to_string(&path).unwrap();
            let result = CpuThrottleActionRunner::with_defaults().apply_throttle_with_reversal(
                fixture.path(),
                true,
                || Ok(()),
                |_, _| {
                    // An actual unavailable record file, not a successful fake journal.
                    fs::File::open(fixture.path().join("absent-receipt-directory/receipt"))
                        .map_err(|error| ActionError::Failed(error.to_string()))?;
                    Ok(None)
                },
            );
            assert!(result.is_err());
            assert_eq!(fs::read_to_string(path).unwrap(), before);
        }

        #[test]
        fn throttle_rechecks_current_limit_after_preparation() {
            let fixture = controller_fixture(true, "max", "100000");
            let path = fixture.path().join("cpu.max");
            let result = CpuThrottleActionRunner::with_defaults().apply_throttle_with_reversal(
                fixture.path(),
                true,
                || Ok(()),
                |_, _| {
                    fs::write(&path, "17000 100000").unwrap();
                    Ok(None)
                },
            );
            assert!(result.is_err());
            assert_eq!(fs::read_to_string(path).unwrap(), "17000 100000");
        }

        #[test]
        fn throttle_fallback_requires_an_absent_v2_controller() {
            let runner = CpuThrottleActionRunner::with_defaults();
            let v1 = controller_fixture(false, "-1", "100000");
            for unreadable in [false, true] {
                let v2 = tempfile::tempdir().unwrap();
                if unreadable {
                    fs::create_dir(v2.path().join("cpu.max")).unwrap();
                } else {
                    fs::write(v2.path().join("cpu.max"), "malformed").unwrap();
                }
                let (selected, is_v2) = select_cpu_controller(v2.path(), Some(v1.path())).unwrap();
                assert!(is_v2);
                assert!(runner
                    .apply_throttle_at(&selected, is_v2, || Ok(()))
                    .is_err());
                assert_eq!(
                    fs::read_to_string(v1.path().join("cpu.cfs_quota_us")).unwrap(),
                    "-1\n"
                );
                assert_eq!(
                    fs::read_to_string(v1.path().join("cpu.cfs_period_us")).unwrap(),
                    "100000\n"
                );
            }
            let absent_v2 = tempfile::tempdir().unwrap();
            let (selected, is_v2) =
                select_cpu_controller(absent_v2.path(), Some(v1.path())).unwrap();
            assert!(!is_v2);
            runner
                .apply_throttle_at(&selected, is_v2, || Ok(()))
                .unwrap();
            assert_eq!(
                fs::read_to_string(v1.path().join("cpu.cfs_quota_us")).unwrap(),
                "25000"
            );
            assert_eq!(
                fs::read_to_string(v1.path().join("cpu.cfs_period_us")).unwrap(),
                "100000\n"
            );
        }

        #[test]
        fn throttle_preserves_a_concurrent_stricter_limit_instead_of_overwriting_it() {
            let runner = CpuThrottleActionRunner::with_defaults();
            let fixture = controller_fixture(true, "max", "100000");
            let checks = std::cell::Cell::new(0);
            let path = fixture.path().join("cpu.max");
            let result = runner.apply_throttle_at(fixture.path(), true, || {
                checks.set(checks.get() + 1);
                if checks.get() == 2 {
                    // A different controller owner tightens the limit after the
                    // initial snapshot and before our mutation.
                    fs::write(&path, "1000 100000").unwrap();
                }
                Ok(())
            });
            assert!(result.is_err());
            assert_eq!(fs::read_to_string(path).unwrap(), "1000 100000");
        }

        #[test]
        fn throttle_requires_identity_before_mutation_and_before_success() {
            let runner = CpuThrottleActionRunner::with_defaults();
            for after_write in [false, true] {
                let fixture = controller_fixture(true, "max", "100000");
                let path = fixture.path().join("cpu.max");
                let result = runner.apply_throttle_at(fixture.path(), true, || {
                    // Tie the injected identity change to the observable effect,
                    // independent of the number of intervening pre-write guards.
                    if !after_write || fs::read_to_string(&path).unwrap() == "25000 100000" {
                        Err(ActionError::IdentityMismatch)
                    } else {
                        Ok(())
                    }
                });
                assert!(matches!(result, Err(ActionError::IdentityMismatch)));
                assert_eq!(
                    fs::read_to_string(path).unwrap(),
                    if after_write {
                        "25000 100000"
                    } else {
                        "max 100000\n"
                    }
                );
            }
        }

        #[test]
        fn can_check_throttle_availability() {
            // Check for our own process
            let my_pid = std::process::id();
            let result = can_throttle_process(my_pid);
            // Result depends on system configuration - just ensure no panic
            crate::test_log!(
                INFO,
                "can_throttle_process check",
                pid = my_pid,
                can_throttle = result
            );
        }

        #[test]
        fn can_capture_reversal_metadata() {
            let runner = CpuThrottleActionRunner::with_defaults();
            let my_pid = std::process::id();

            let metadata = runner.capture_reversal_metadata(my_pid);
            crate::test_log!(
                INFO,
                "capture_reversal_metadata",
                pid = my_pid,
                has_metadata = metadata.is_some()
            );

            if let Some(meta) = metadata {
                assert_eq!(meta.pid, my_pid);
                assert!(!meta.cgroup_path.is_empty());
                crate::test_log!(
                    INFO,
                    "reversal metadata captured",
                    cgroup_path = meta.cgroup_path.as_str(),
                    source = format!("{:?}", meta.source).as_str()
                );
            }
        }

        #[test]
        fn throttle_result_serialization() {
            let result = ThrottleResult {
                success: true,
                cgroup_path: Some("/user.slice/user-1000.slice".to_string()),
                effective_fraction: Some(0.25),
                reversal: None,
                error: None,
            };

            let json = serde_json::to_string(&result).expect("serialization");
            assert!(json.contains("success"));
            assert!(json.contains("cgroup_path"));
        }
    }
}
