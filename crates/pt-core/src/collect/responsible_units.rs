//! Responsible-unit diagnostics over one observed process census.
//!
//! Units partition the census: a process contributes once, even when an agent,
//! terminal and cgroup overlap. The result is attribution, never authorization
//! to act on a group or credit a single-process action with a group's resources.
//! Rates must come from the caller's shared sampling window; this module does
//! not sleep, collect lifetime CPU, or turn partial observations into totals.

use super::protected::{agent_kind, builtin_protection_match};
use super::{ProcessActivity, ProcessRecord};
use pt_common::{ProcessIdentity, StartId};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

const MAX_UNIT_DIAGNOSTICS: usize = 8;

/// A bounded number of distinct kernel cgroups is inspected per census.
#[cfg(target_os = "linux")]
const MAX_CGROUP_SAMPLES: usize = 256;

/// Each unit observes at most this many cgroup directories, including the root.
const MAX_MEMORY_HIERARCHY_DEPTH: usize = 32;

/// A kernel `max` is different from an unreadable or malformed limit (`None`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CgroupMemoryLimit {
    Finite { bytes: u64 },
    Unlimited,
}

/// One directory's own subtree usage and limits. Ancestor usage includes its
/// other descendants; subtracting a leaf's usage from an ancestor limit would
/// overstate the memory still available to the workload.
#[derive(Debug, Clone, Serialize)]
pub struct CgroupMemoryScope {
    pub path: String,
    pub directory_device: u64,
    pub directory_inode: u64,
    pub memory_current_bytes: Option<u64>,
    /// Lifetime events charged locally to this cgroup, before any descendant roll-up.
    pub memory_events_local: Option<super::cgroup_memory_events::MemoryEventCounts>,
    pub memory_high: Option<CgroupMemoryLimit>,
    pub memory_max: Option<CgroupMemoryLimit>,
    pub swap_current_bytes: Option<u64>,
    pub swap_max: Option<CgroupMemoryLimit>,
    pub high_headroom_bytes: Option<u64>,
    pub max_headroom_bytes: Option<u64>,
    pub swap_headroom_bytes: Option<u64>,
    pub unavailable: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CgroupMemoryConstraint {
    pub path: String,
    pub directory_device: u64,
    pub directory_inode: u64,
    pub current_bytes: u64,
    pub limit_bytes: u64,
    pub headroom_bytes: u64,
}

/// A diagnostic observation near a finite boundary, not an OOM prediction.
/// `memory.high` throttles/reclaims; it does not itself invoke the OOM killer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CgroupMemoryWarning {
    pub path: String,
    pub directory_device: u64,
    pub directory_inode: u64,
    pub control: &'static str,
    pub current_bytes: u64,
    pub limit_bytes: u64,
    pub headroom_bytes: u64,
    pub at_or_above_limit: bool,
    pub hierarchy_complete: bool,
}

/// Read-only headroom through the visible ancestry. The complete summaries are
/// absent when an ancestor is hidden, a path changed, or a required measurement
/// is unknown. Observed scopes can still identify a known limiting ancestor.
/// Headroom is a point-in-time difference, never a reservation or a promise that
/// further allocations will succeed; global pressure and sibling growth remain.
#[derive(Debug, Clone, Default, Serialize)]
pub struct CgroupMemoryHeadroom {
    pub scopes: Vec<CgroupMemoryScope>,
    pub hierarchy_complete: bool,
    pub high_complete: bool,
    pub max_complete: bool,
    pub swap_complete: bool,
    pub tightest_high: Option<CgroupMemoryConstraint>,
    pub tightest_max: Option<CgroupMemoryConstraint>,
    pub tightest_swap: Option<CgroupMemoryConstraint>,
    pub unavailable: Vec<String>,
    #[cfg(target_os = "linux")]
    #[serde(skip)]
    observation_paths: Vec<std::path::PathBuf>,
}

impl CgroupMemoryScope {
    fn constraint(
        &self,
        limit: Option<CgroupMemoryLimit>,
        current: Option<u64>,
    ) -> Option<CgroupMemoryConstraint> {
        let CgroupMemoryLimit::Finite { bytes } = limit? else {
            return None;
        };
        let current = current?;
        Some(CgroupMemoryConstraint {
            path: self.path.clone(),
            directory_device: self.directory_device,
            directory_inode: self.directory_inode,
            current_bytes: current,
            limit_bytes: bytes,
            headroom_bytes: bytes.saturating_sub(current),
        })
    }
}

impl CgroupMemoryHeadroom {
    #[cfg(target_os = "linux")]
    fn summarize(&mut self) {
        let complete = |limit: Option<CgroupMemoryLimit>, current: Option<u64>| match limit {
            Some(CgroupMemoryLimit::Unlimited) => true,
            Some(CgroupMemoryLimit::Finite { .. }) => current.is_some(),
            None => false,
        };
        self.high_complete = self.hierarchy_complete
            && self
                .scopes
                .iter()
                .all(|scope| complete(scope.memory_high, scope.memory_current_bytes));
        self.max_complete = self.hierarchy_complete
            && self
                .scopes
                .iter()
                .all(|scope| complete(scope.memory_max, scope.memory_current_bytes));
        self.swap_complete = self.hierarchy_complete
            && self
                .scopes
                .iter()
                .all(|scope| complete(scope.swap_max, scope.swap_current_bytes));
        let tightest = |values: Vec<CgroupMemoryConstraint>| {
            values.into_iter().min_by(|a, b| {
                a.headroom_bytes
                    .cmp(&b.headroom_bytes)
                    .then(a.path.cmp(&b.path))
            })
        };
        self.tightest_high = self
            .high_complete
            .then(|| {
                tightest(
                    self.scopes
                        .iter()
                        .filter_map(|scope| {
                            scope.constraint(scope.memory_high, scope.memory_current_bytes)
                        })
                        .collect(),
                )
            })
            .flatten();
        self.tightest_max = self
            .max_complete
            .then(|| {
                tightest(
                    self.scopes
                        .iter()
                        .filter_map(|scope| {
                            scope.constraint(scope.memory_max, scope.memory_current_bytes)
                        })
                        .collect(),
                )
            })
            .flatten();
        self.tightest_swap = self
            .swap_complete
            .then(|| {
                tightest(
                    self.scopes
                        .iter()
                        .filter_map(|scope| {
                            scope.constraint(scope.swap_max, scope.swap_current_bytes)
                        })
                        .collect(),
                )
            })
            .flatten();
    }

    /// Report observed usage at least 90% of a finite limit. This fixed display
    /// threshold is diagnostic only and has no effect on decisions or actions.
    /// Zero limits warn only for positive usage (disabled swap alone is normal).
    /// At most 32 scopes x 3 controls are returned, including partial hierarchies.
    pub fn observed_limit_warnings(&self) -> Vec<CgroupMemoryWarning> {
        let mut warnings = Vec::new();
        for scope in self.scopes.iter().take(MAX_MEMORY_HIERARCHY_DEPTH) {
            for (control, limit, current) in [
                ("memory.high", scope.memory_high, scope.memory_current_bytes),
                ("memory.max", scope.memory_max, scope.memory_current_bytes),
                ("memory.swap.max", scope.swap_max, scope.swap_current_bytes),
            ] {
                let Some(value) = scope.constraint(limit, current) else {
                    continue;
                };
                // limit - floor(limit/10) = ceil(0.9 * limit), without overflow.
                if (value.limit_bytes == 0 && value.current_bytes == 0)
                    || value.current_bytes < value.limit_bytes - value.limit_bytes / 10
                {
                    continue;
                }
                warnings.push(CgroupMemoryWarning {
                    path: value.path,
                    directory_device: value.directory_device,
                    directory_inode: value.directory_inode,
                    control,
                    current_bytes: value.current_bytes,
                    limit_bytes: value.limit_bytes,
                    headroom_bytes: value.headroom_bytes,
                    at_or_above_limit: value.current_bytes >= value.limit_bytes,
                    hierarchy_complete: self.hierarchy_complete,
                });
            }
        }
        warnings
    }
}

/// Cumulative CPU accounting from one cgroup-v2 `cpu.stat` read. These are
/// counters, not a CPU rate; a single observation cannot establish a delta.
#[derive(Debug, Clone, Serialize)]
pub struct CgroupCpuAccounting {
    pub usage_usec: u64,
    pub user_usec: Option<u64>,
    pub system_usec: Option<u64>,
    pub nr_periods: Option<u64>,
    pub nr_throttled: Option<u64>,
    pub throttled_usec: Option<u64>,
}

/// One bounded cpu.stat read. Wall-clock time is descriptive only; interval
/// arithmetic uses the monotonic read brackets retained by the sampler.
#[derive(Debug, Clone, Serialize)]
pub struct CgroupCpuSample {
    pub observed_at_ms: Option<u64>,
    pub read_duration_seconds: f64,
    pub counter_device: u64,
    pub counter_inode: u64,
    pub counters: CgroupCpuAccounting,
}

/// Rates for the entire kernel cgroup subtree, including children that may have
/// exited between process censuses. A core is one CPU-second per wall second.
/// Throttled time may exceed one second per second across parallel runqueues;
/// it is not a fraction of host capacity or permission to act on the subtree.
#[derive(Debug, Clone, Serialize)]
pub struct CgroupCpuRates {
    pub available: bool,
    pub scope: &'static str,
    pub source: &'static str,
    pub binding: Option<CgroupUsageBinding>,
    pub before: Option<CgroupCpuSample>,
    pub after: Option<CgroupCpuSample>,
    /// Midpoint interval estimate, with bounds from the actual read brackets.
    pub interval_seconds: Option<f64>,
    pub minimum_interval_seconds: Option<f64>,
    pub maximum_interval_seconds: Option<f64>,
    pub usage_cores: Option<f64>,
    pub user_cores: Option<f64>,
    pub system_cores: Option<f64>,
    pub periods_per_second: Option<f64>,
    pub throttled_periods_per_second: Option<f64>,
    pub throttled_seconds_per_second: Option<f64>,
    pub unavailable: Vec<String>,
}

impl CgroupCpuRates {
    #[cfg(target_os = "linux")]
    fn unavailable(reason: impl Into<String>) -> Self {
        Self {
            available: false,
            scope: "cgroup_subtree",
            source: "cpu.stat",
            binding: None,
            before: None,
            after: None,
            interval_seconds: None,
            minimum_interval_seconds: None,
            maximum_interval_seconds: None,
            usage_cores: None,
            user_cores: None,
            system_cores: None,
            periods_per_second: None,
            throttled_periods_per_second: None,
            throttled_seconds_per_second: None,
            unavailable: vec![reason.into()],
        }
    }

    fn invalidate(&mut self, reason: impl Into<String>) {
        self.available = false;
        self.usage_cores = None;
        self.user_cores = None;
        self.system_cores = None;
        self.periods_per_second = None;
        self.throttled_periods_per_second = None;
        self.throttled_seconds_per_second = None;
        self.unavailable.push(reason.into());
    }
}

/// Read-only baselines taken before the caller's existing shared sampling wait.
/// This type never sleeps and never takes separate per-unit process samples.
pub struct CgroupCpuSampler {
    #[cfg(target_os = "linux")]
    inner: linux_cgroup_usage::CpuSampler,
}

impl CgroupCpuSampler {
    pub fn begin(processes: &[ProcessRecord]) -> Self {
        #[cfg(target_os = "linux")]
        {
            let memberships = collect_cgroup_memberships(processes);
            let table = attribute_responsible_units(
                processes,
                &[],
                &memberships,
                None,
                AttributionResource::Cpu,
            );
            Self {
                inner: linux_cgroup_usage::CpuSampler::begin_from(
                    &table,
                    processes,
                    Path::new("/proc"),
                    linux_cgroup_usage::verify_filesystem,
                ),
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = processes;
            Self {}
        }
    }

    pub fn finish(
        self,
        processes: &[ProcessRecord],
        minimum_window: std::time::Duration,
    ) -> CgroupCpuWindow {
        #[cfg(target_os = "linux")]
        {
            self.inner
                .finish_from(processes, Path::new("/proc"), minimum_window)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (processes, minimum_window);
            CgroupCpuWindow::default()
        }
    }
}

/// Retains physical directory and counter pins until attribution consumes the
/// rates. A reused pathname or inode cannot rebind the earlier observations.
#[derive(Default)]
pub struct CgroupCpuWindow {
    observations: BTreeMap<String, CgroupCpuRates>,
    #[cfg(target_os = "linux")]
    pins: BTreeMap<String, linux_cgroup_usage::PinnedCpuScope>,
}

impl CgroupCpuWindow {
    /// Attach only to matching current kernel-accounting scopes. Measured
    /// process totals, posterior inputs and the unit ordering remain unchanged.
    pub fn attach_to(&self, table: &mut ResponsibleUnitTable) {
        for unit in &mut table.units {
            let Some(usage) = unit.cgroup_usage.as_mut() else {
                continue;
            };
            usage.cpu_rates = self.observations.get(&usage.path).map(|observation| {
                let mut rates = observation.clone();
                if let Some(binding) = &rates.binding {
                    if usage
                        .binding
                        .as_ref()
                        .is_none_or(|current| !same_cgroup_scope(binding, current))
                    {
                        rates.invalidate(
                            "current cgroup accounting does not match the sampled scope",
                        );
                    }
                    #[cfg(target_os = "linux")]
                    if let Err(reason) = self
                        .pins
                        .get(&usage.path)
                        .ok_or_else(|| "cgroup CPU observation pin is unavailable".to_string())
                        .and_then(linux_cgroup_usage::PinnedCpuScope::validate)
                    {
                        rates.invalidate(reason);
                    }
                }
                rates
            });
        }
    }
}

fn same_cgroup_scope(left: &CgroupUsageBinding, right: &CgroupUsageBinding) -> bool {
    left.directory_device == right.directory_device
        && left.directory_inode == right.directory_inode
        && left.mount_root == right.mount_root
        && left.mount_point == right.mount_point
        && left.mount_namespace == right.mount_namespace
        && left.cgroup_namespace == right.cgroup_namespace
        && left.boot_id == right.boot_id
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CgroupNamespaceIdentity {
    pub device: u64,
    pub inode: u64,
}

/// The physical directory and reader namespaces observed around collection.
/// The witness binds that directory to one still-observed census incarnation;
/// it does not claim that the census enumerated every member of the cgroup.
#[derive(Debug, Clone, Serialize)]
pub struct CgroupUsageBinding {
    pub directory_device: u64,
    pub directory_inode: u64,
    pub mount_root: String,
    pub mount_point: String,
    pub mount_namespace: CgroupNamespaceIdentity,
    pub cgroup_namespace: CgroupNamespaceIdentity,
    pub boot_id: String,
    pub witness: AttributionIdentity,
}

/// Kernel accounting for the entire cgroup subtree, kept separately from the
/// observed-member sums. Subtrees may overlap and may contain unobserved users
/// or processes: these values must not be summed or credited to a single action.
#[derive(Debug, Clone, Serialize)]
pub struct CgroupResourceUsage {
    pub available: bool,
    pub path: String,
    pub scope: &'static str,
    pub observed_at_ms: Option<u64>,
    pub binding: Option<CgroupUsageBinding>,
    pub memory_current_bytes: Option<u64>,
    pub memory_peak_bytes: Option<u64>,
    pub memory_swap_current_bytes: Option<u64>,
    pub memory_headroom: Option<CgroupMemoryHeadroom>,
    pub cpu_stat: Option<CgroupCpuAccounting>,
    pub cpu_rates: Option<CgroupCpuRates>,
    pub cpu_pressure: Option<super::pressure::PsiResource>,
    pub memory_pressure: Option<super::pressure::PsiResource>,
    pub io_pressure: Option<super::pressure::PsiResource>,
    pub unavailable: Vec<String>,
}

impl CgroupResourceUsage {
    fn unavailable(path: &str, reason: impl Into<String>) -> Self {
        Self {
            available: false,
            path: path.to_string(),
            scope: "cgroup_subtree",
            observed_at_ms: None,
            binding: None,
            memory_current_bytes: None,
            memory_peak_bytes: None,
            memory_swap_current_bytes: None,
            memory_headroom: None,
            cpu_stat: None,
            cpu_rates: None,
            cpu_pressure: None,
            memory_pressure: None,
            io_pressure: None,
            unavailable: vec![reason.into()],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AttributionResource {
    Cpu,
    Memory,
    Io,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ResponsibleUnitKind {
    TransientScope,
    UserService,
    AgentTree,
    TerminalTree,
    SystemService,
    LoginSession,
    Process,
}

/// An observed identity, not an execution manifest or a proof of current liveness.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AttributionIdentity {
    pub pid: u32,
    pub start_id: StartId,
    pub uid: u32,
}

impl AttributionIdentity {
    fn from_process(process: &ProcessRecord) -> Self {
        Self {
            pid: process.pid.0,
            start_id: process.start_id.clone(),
            uid: process.uid,
        }
    }

    fn matches(&self, process: &ProcessRecord) -> bool {
        self.pid == process.pid.0 && self.start_id == process.start_id && self.uid == process.uid
    }
}

/// Cgroup placement bracketed by checks against the scanned incarnation.
#[derive(Debug, Clone, Serialize)]
pub struct CgroupMembership {
    pub pid: u32,
    pub start_id: StartId,
    pub uid: u32,
    pub path: Option<String>,
    pub source: String,
    pub unavailable: Option<String>,
}

impl CgroupMembership {
    fn matches(&self, process: &ProcessRecord) -> bool {
        self.pid == process.pid.0 && self.start_id == process.start_id && self.uid == process.uid
    }
}

/// A complete total is present only when every observed member supplied a value.
/// `observed` is the known subtotal, with its coverage, not a whole-unit estimate.
#[derive(Debug, Clone, Default, Serialize)]
pub struct ObservedTotal {
    pub value: Option<f64>,
    pub observed: Option<f64>,
    pub observed_members: usize,
    pub total_members: usize,
}

impl ObservedTotal {
    fn from_values(values: impl Iterator<Item = Option<f64>>) -> Self {
        let mut result = Self::default();
        let mut sum = 0.0;
        for value in values {
            result.total_members += 1;
            if let Some(value) = valid_nonnegative(value) {
                sum += value;
                result.observed_members += 1;
            }
        }
        if result.observed_members > 0 && sum.is_finite() {
            result.observed = Some(sum);
            if result.observed_members == result.total_members {
                result.value = Some(sum);
            }
        }
        result
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct UnitResourceUsage {
    pub cpu_cores: ObservedTotal,
    /// Measured cores / observed online capacity. Values above one remain visible
    /// when sampling skew or changing capacity makes the observations disagree.
    pub cpu_capacity_fraction: Option<f64>,
    pub observed_cpu_capacity_fraction: Option<f64>,
    /// Sum of process RSS; shared pages can be counted more than once.
    pub rss_bytes: ObservedTotal,
    pub swap_bytes: ObservedTotal,
    pub read_bytes_per_second: ObservedTotal,
    pub write_bytes_per_second: ObservedTotal,
    pub major_faults_per_second: ObservedTotal,
    /// These diagnostics cover the leaders, not all threads of each process.
    pub leader_run_queue_wait_seconds_per_second: ObservedTotal,
    pub leader_blkio_delay_seconds_per_second: ObservedTotal,
}

#[derive(Debug, Clone, Serialize)]
pub struct AttributedProcess {
    pub identity: AttributionIdentity,
    pub comm: String,
    pub cpu_cores: Option<f64>,
    pub rss_bytes: u64,
    pub swap_bytes: Option<u64>,
    pub read_bytes_per_second: Option<f64>,
    pub write_bytes_per_second: Option<f64>,
    pub major_faults_per_second: Option<f64>,
    pub leader_run_queue_wait_seconds_per_second: Option<f64>,
    pub leader_blkio_delay_seconds_per_second: Option<f64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ResponsibleUnit {
    pub id: String,
    pub kind: ResponsibleUnitKind,
    pub label: String,
    pub cgroup_path: Option<String>,
    pub root: Option<AttributionIdentity>,
    pub member_count: usize,
    pub members: Vec<AttributionIdentity>,
    pub usage: UnitResourceUsage,
    /// Available only for a verified cgroup-backed unit. Tree-only units have
    /// no exclusive kernel accounting scope and keep this field null.
    pub cgroup_usage: Option<CgroupResourceUsage>,
    pub top_processes: Vec<AttributedProcess>,
    pub unavailable: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ResponsibleUnitTable {
    pub units: Vec<ResponsibleUnit>,
    pub rank_by: AttributionResource,
    pub input_processes: usize,
    pub attributed_processes: usize,
    pub excluded_duplicate_pids: Vec<u32>,
    pub cgroup_memberships_observed: usize,
    pub online_cpus: Option<u32>,
    pub sampling_window_ms: Option<u64>,
    pub unavailable: Vec<String>,
    pub limitations: Vec<&'static str>,
    #[serde(skip)]
    lookup: BTreeMap<u32, (AttributionIdentity, usize)>,
}

impl ResponsibleUnitTable {
    /// A replacement process must never inherit an earlier incarnation's unit.
    pub fn unit_for(&self, process: &ProcessRecord) -> Option<&ResponsibleUnit> {
        let (identity, index) = self.lookup.get(&process.pid.0)?;
        identity
            .matches(process)
            .then(|| self.units.get(*index))
            .flatten()
    }
}

/// Add read-only kernel accounting to cgroup-backed units. One pinned directory
/// is read per distinct cgroup, even when the observed census partitions a
/// shared subtree into several owner-specific units. No controls are written,
/// and these subtree values never replace the process-level action evidence.
pub fn collect_cgroup_usage(table: &mut ResponsibleUnitTable, processes: &[ProcessRecord]) {
    #[cfg(target_os = "linux")]
    linux_cgroup_usage::collect_from(
        table,
        processes,
        Path::new("/proc"),
        linux_cgroup_usage::verify_filesystem,
    );
    #[cfg(not(target_os = "linux"))]
    {
        let _ = processes;
        for unit in &mut table.units {
            unit.cgroup_usage = unit.cgroup_path.as_deref().map(|path| {
                CgroupResourceUsage::unavailable(path, "cgroup-v2 accounting requires Linux")
            });
        }
    }
}

/// Observe one PID's cgroup subtree and visible memory ancestors without a
/// process census.
///
/// The live birth, owner, membership, namespaces and physical directories are
/// checked around collection. Identity failures return an error; unreadable
/// counters and hidden ancestors remain explicit partial evidence in the result.
/// Reads have size limits, at most 32 hierarchy directories are admitted, and a
/// two-second soft budget stops new hierarchy observations. Already-issued kernel
/// reads and final identity checks can finish after that budget. This observation
/// does not authorize actions on the PID, its cgroup or its ancestors.
pub fn collect_pid_cgroup_usage(pid: u32) -> Result<CgroupResourceUsage, String> {
    #[cfg(target_os = "linux")]
    {
        linux_cgroup_usage::collect_pid_from(
            pid,
            Path::new("/proc"),
            linux_cgroup_usage::verify_filesystem,
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        Err("cgroup-v2 accounting requires Linux".to_string())
    }
}

/// Maximum PID selectors retained from a daemon's existing process census.
/// This bounds membership inspection independently of the distinct-group and
/// shared ancestor budgets used by the batch collector.
pub const MAX_CGROUP_PID_SELECTORS: usize = 4096;

/// A bounded collection of distinct live cgroups. These are observations, never
/// action targets: every accepted group has a newly validated process witness.
#[derive(Debug, Default)]
pub struct PidCgroupUsageCollection {
    pub observations: Vec<CgroupResourceUsage>,
    pub complete: bool,
    pub omitted_processes: usize,
    pub unavailable: Vec<String>,
}

impl PidCgroupUsageCollection {
    fn note(&mut self, reason: impl AsRef<str>) {
        self.complete = false;
        if self.unavailable.len() < MAX_UNIT_DIAGNOSTICS {
            let reason = reason.as_ref();
            // Leave room for the daemon's diagnostic prefix in its bounded
            // checkpoint, without splitting a UTF-8 character.
            let mut end = reason.len().min(960);
            while !reason.is_char_boundary(end) {
                end -= 1;
            }
            let reason = reason[..end].to_string();
            if !self.unavailable.contains(&reason) {
                self.unavailable.push(reason);
            }
        }
    }
}

/// Observe distinct workload cgroups selected by an already collected process
/// census. No process-table enumeration is performed here. Memberships and
/// ancestors are shared across the batch, with one two-second soft budget,
/// at most 256 cgroups, and at most 512 physical hierarchy observations.
/// Missing selectors, namespace mismatches and exhausted budgets remain partial
/// evidence; independently valid groups remain useful for review-only forecasts.
pub fn collect_pid_cgroup_usage_batch(pids: &[u32]) -> PidCgroupUsageCollection {
    #[cfg(target_os = "linux")]
    {
        linux_cgroup_usage::collect_pids_from(
            pids,
            Path::new("/proc"),
            linux_cgroup_usage::verify_filesystem,
            MAX_CGROUP_SAMPLES,
            MEMORY_CGROUP_BATCH_BUDGET,
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        let mut result = PidCgroupUsageCollection {
            omitted_processes: pids.len(),
            ..PidCgroupUsageCollection::default()
        };
        result.note("cgroup-v2 accounting requires Linux");
        result
    }
}

/// Observe cgroup accounting for exact process incarnations under one budget.
/// Unlike the PID-selector batch, every returned observation has its own checked
/// witness. Sharing a counter read never turns one member into evidence for a
/// different process. The full census remains the caller's safety input.
pub fn collect_process_cgroup_usage_batch(targets: &[ProcessIdentity]) -> PidCgroupUsageCollection {
    #[cfg(target_os = "linux")]
    {
        linux_cgroup_usage::collect_targets_from(
            targets,
            Path::new("/proc"),
            linux_cgroup_usage::verify_filesystem,
            MAX_CGROUP_SAMPLES,
            MEMORY_CGROUP_BATCH_BUDGET,
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        let mut result = PidCgroupUsageCollection {
            omitted_processes: targets.len(),
            ..PidCgroupUsageCollection::default()
        };
        result.note("cgroup-v2 accounting requires Linux");
        result
    }
}

#[cfg(target_os = "linux")]
const MEMORY_CGROUP_BATCH_BUDGET: std::time::Duration = std::time::Duration::from_secs(2);

#[cfg(target_os = "linux")]
mod linux_cgroup_usage {
    use super::*;
    use crate::collect::cgroup::{resolve_cgroup_mount, CgroupMount};
    use crate::collect::pressure::{parse_psi, PsiResource};
    use std::fs::{self, File, OpenOptions};
    use std::io::Read;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    use std::path::PathBuf;

    const MAX_CONTROL_BYTES: usize = 65_536;
    const MAX_MOUNTINFO_BYTES: usize = 1_048_576;
    const MAX_WITNESSES: usize = 32;
    const MAX_MEMORY_COUNTER_BYTES: usize = 64;
    const MAX_MEMORY_SCOPE_SAMPLES: usize = 512;
    const MEMORY_OBSERVATION_BUDGET: std::time::Duration = std::time::Duration::from_secs(2);

    struct Context {
        boot: String,
        mountinfo: String,
        mount_namespace: CgroupNamespaceIdentity,
        cgroup_namespace: CgroupNamespaceIdentity,
    }

    struct Witness {
        identity: AttributionIdentity,
        binding: Binding,
        membership: String,
    }

    pub(super) struct PinnedCpuScope {
        directory: File,
        counter: File,
        path: PathBuf,
    }

    impl PinnedCpuScope {
        pub(super) fn validate(&self) -> Result<(), String> {
            same_directory(&self.directory, &self.path)?;
            let current = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(self.path.join("cpu.stat"))
                .map_err(|error| format!("cpu.stat binding unreadable: {error}"))?;
            let old = self.counter.metadata().map_err(|error| error.to_string())?;
            let new = current.metadata().map_err(|error| error.to_string())?;
            if old.dev() != new.dev() || old.ino() != new.ino() {
                return Err("cpu.stat counter file was replaced".into());
            }
            Ok(())
        }
    }

    struct TimedCpuSample {
        value: CgroupCpuSample,
        started: std::time::Instant,
        finished: std::time::Instant,
        handle: File,
    }

    struct CpuBaseline {
        pin: PinnedCpuScope,
        witness: Witness,
        binding: CgroupUsageBinding,
        value: CgroupCpuSample,
        started: std::time::Instant,
        finished: std::time::Instant,
    }

    pub(super) struct CpuSampler {
        context: Result<Context, String>,
        baselines: BTreeMap<String, Result<CpuBaseline, String>>,
    }

    fn read_cpu_sample(directory: &File) -> Result<TimedCpuSample, String> {
        let path = PathBuf::from(format!("/proc/self/fd/{}/cpu.stat", directory.as_raw_fd()));
        let started = std::time::Instant::now();
        let mut handle = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .map_err(|error| format!("cpu.stat unreadable: {error}"))?;
        let metadata = handle.metadata().map_err(|error| error.to_string())?;
        if !metadata.is_file() {
            return Err("cpu.stat is not a regular kernel file".into());
        }
        let mut bytes = Vec::new();
        (&mut handle)
            .take(MAX_CONTROL_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|error| format!("cpu.stat unreadable: {error}"))?;
        let finished = std::time::Instant::now();
        if bytes.len() > MAX_CONTROL_BYTES {
            return Err("cpu.stat exceeds the observation size limit".into());
        }
        let text = std::str::from_utf8(&bytes).map_err(|_| "cpu.stat is not UTF-8")?;
        Ok(TimedCpuSample {
            value: CgroupCpuSample {
                observed_at_ms: std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .ok()
                    .and_then(|elapsed| u64::try_from(elapsed.as_millis()).ok()),
                read_duration_seconds: finished.duration_since(started).as_secs_f64(),
                counter_device: metadata.dev(),
                counter_inode: metadata.ino(),
                counters: cpu_stat(text)?,
            },
            started,
            finished,
            handle,
        })
    }

    fn same_cpu_context(before: &Context, after: &Context, path: &str) -> Result<(), String> {
        if before.boot != after.boot
            || before.mount_namespace != after.mount_namespace
            || before.cgroup_namespace != after.cgroup_namespace
        {
            return Err("reader boot or namespace changed during the CPU window".into());
        }
        let old = resolve_cgroup_mount(path, &before.mountinfo, "cgroup2", None)?;
        let new = resolve_cgroup_mount(path, &after.mountinfo, "cgroup2", None)?;
        if old.directory != new.directory
            || old.mount_root != new.mount_root
            || old.mount_point != new.mount_point
        {
            return Err("cgroup mount mapping changed during the CPU window".into());
        }
        Ok(())
    }

    impl CpuSampler {
        pub(super) fn begin_from(
            table: &ResponsibleUnitTable,
            processes: &[ProcessRecord],
            proc_root: &Path,
            verify: impl Fn(&File) -> Result<(), String>,
        ) -> Self {
            let mut groups: BTreeMap<&str, BTreeMap<u32, &AttributionIdentity>> = BTreeMap::new();
            for unit in &table.units {
                if let Some(path) = unit.cgroup_path.as_deref() {
                    let members = groups.entry(path).or_default();
                    for member in &unit.members {
                        members.entry(member.pid).or_insert(member);
                    }
                }
            }
            let (process_index, _) = unique_index(processes, |process| process.pid.0);
            let before = context(proc_root);
            let started = std::time::Instant::now();
            let mut baselines = BTreeMap::new();
            for (index, (path, members)) in groups.iter().enumerate() {
                let observation = (|| {
                    if index >= MAX_CGROUP_SAMPLES
                        || started.elapsed() >= std::time::Duration::from_secs(2)
                    {
                        return Err("cgroup CPU observation budget reached".to_string());
                    }
                    let context = before.as_ref().map_err(Clone::clone)?;
                    let mount = resolve_cgroup_mount(path, &context.mountinfo, "cgroup2", None)?;
                    let mut reasons = Vec::new();
                    for member in members.values().take(MAX_WITNESSES) {
                        let Some(process) = process_index
                            .get(&member.pid)
                            .filter(|process| member.matches(process))
                        else {
                            continue;
                        };
                        let witness = match witness(proc_root, process, path, context) {
                            Ok(witness) => witness,
                            Err(reason) => {
                                if reasons.len() < MAX_UNIT_DIAGNOSTICS {
                                    reasons.push(format!("PID {}: {reason}", member.pid));
                                }
                                continue;
                            }
                        };
                        let directory = open_directory(&mount.directory)?;
                        verify(&directory)?;
                        let metadata = directory.metadata().map_err(|error| error.to_string())?;
                        validate_witness(proc_root, &witness, context)?;
                        let sample = read_cpu_sample(&directory)?;
                        let pin = PinnedCpuScope {
                            directory,
                            counter: sample.handle,
                            path: mount.directory.clone(),
                        };
                        pin.validate()?;
                        validate_witness(proc_root, &witness, context)?;
                        let binding = CgroupUsageBinding {
                            directory_device: metadata.dev(),
                            directory_inode: metadata.ino(),
                            mount_root: mount.mount_root.to_string_lossy().into_owned(),
                            mount_point: mount.mount_point.to_string_lossy().into_owned(),
                            mount_namespace: context.mount_namespace.clone(),
                            cgroup_namespace: context.cgroup_namespace.clone(),
                            boot_id: context.boot.clone(),
                            witness: witness.identity.clone(),
                        };
                        return Ok(CpuBaseline {
                            pin,
                            witness,
                            binding,
                            value: sample.value,
                            started: sample.started,
                            finished: sample.finished,
                        });
                    }
                    Err(format!(
                        "no live census witness for CPU accounting: {}",
                        reasons.join("; ")
                    ))
                })();
                baselines.insert((*path).to_string(), observation);
            }
            let after = context(proc_root);
            for (path, observation) in &mut baselines {
                if observation.is_ok() {
                    let valid = before.as_ref().map_err(Clone::clone).and_then(|before| {
                        after
                            .as_ref()
                            .map_err(Clone::clone)
                            .and_then(|after| same_cpu_context(before, after, path))
                    });
                    if let Err(reason) = valid {
                        *observation = Err(reason);
                    }
                }
            }
            Self {
                context: before,
                baselines,
            }
        }

        pub(super) fn finish_from(
            self,
            processes: &[ProcessRecord],
            proc_root: &Path,
            minimum_window: std::time::Duration,
        ) -> CgroupCpuWindow {
            let (process_index, _) = unique_index(processes, |process| process.pid.0);
            let endpoint_context = context(proc_root);
            let started = std::time::Instant::now();
            let mut window = CgroupCpuWindow::default();
            for (path, baseline) in self.baselines {
                let baseline = match baseline {
                    Ok(baseline) => baseline,
                    Err(reason) => {
                        window
                            .observations
                            .insert(path, CgroupCpuRates::unavailable(reason));
                        continue;
                    }
                };
                let result = (|| {
                    if started.elapsed() >= std::time::Duration::from_secs(2) {
                        return Err("cgroup CPU endpoint observation budget reached".to_string());
                    }
                    let original = self.context.as_ref().map_err(Clone::clone)?;
                    let current = endpoint_context.as_ref().map_err(Clone::clone)?;
                    same_cpu_context(original, current, &path)?;
                    if process_index
                        .get(&baseline.witness.identity.pid)
                        .is_none_or(|process| !baseline.witness.identity.matches(process))
                    {
                        return Err("CPU observation witness is absent from the census".to_string());
                    }
                    validate_witness(proc_root, &baseline.witness, current)?;
                    baseline.pin.validate()?;
                    let sample = read_cpu_sample(&baseline.pin.directory)?;
                    baseline.pin.validate()?;
                    validate_witness(proc_root, &baseline.witness, current)?;
                    let minimum = sample
                        .started
                        .checked_duration_since(baseline.finished)
                        .ok_or("CPU sample read brackets overlap")?;
                    let maximum = sample
                        .finished
                        .checked_duration_since(baseline.started)
                        .ok_or("CPU sample clock moved backwards")?;
                    Ok(cpu_rates(
                        &baseline.value,
                        &sample.value,
                        minimum,
                        maximum,
                        minimum_window,
                    ))
                })();
                let mut rates = result.unwrap_or_else(CgroupCpuRates::unavailable);
                rates.binding = Some(baseline.binding);
                if rates.before.is_none() {
                    rates.before = Some(baseline.value);
                }
                window.pins.insert(path.clone(), baseline.pin);
                window.observations.insert(path, rates);
            }
            let final_context = context(proc_root);
            for (path, rates) in &mut window.observations {
                if rates.binding.is_some() {
                    let valid = self
                        .context
                        .as_ref()
                        .map_err(Clone::clone)
                        .and_then(|before| {
                            final_context
                                .as_ref()
                                .map_err(Clone::clone)
                                .and_then(|after| same_cpu_context(before, after, path))
                        });
                    if let Err(reason) = valid {
                        rates.invalidate(reason);
                    }
                }
            }
            window
        }
    }

    /// Counter arithmetic shared by live samples and deterministic fixtures.
    pub(super) fn cpu_rates(
        before: &CgroupCpuSample,
        after: &CgroupCpuSample,
        minimum: std::time::Duration,
        maximum: std::time::Duration,
        required: std::time::Duration,
    ) -> CgroupCpuRates {
        let mut result = CgroupCpuRates::unavailable("");
        result.unavailable.clear();
        result.before = Some(before.clone());
        result.after = Some(after.clone());
        if minimum.is_zero() || minimum < required || maximum < minimum {
            result.invalidate("CPU sampling did not complete a positive requested interval");
            return result;
        }
        if before.counter_device != after.counter_device
            || before.counter_inode != after.counter_inode
        {
            result.invalidate("cpu.stat counter identity changed between samples");
            return result;
        }
        let minimum_seconds = minimum.as_secs_f64();
        let maximum_seconds = maximum.as_secs_f64();
        let seconds = minimum_seconds + (maximum_seconds - minimum_seconds) / 2.0;
        result.interval_seconds = Some(seconds);
        result.minimum_interval_seconds = Some(minimum_seconds);
        result.maximum_interval_seconds = Some(maximum_seconds);
        let b = &before.counters;
        let a = &after.counters;
        let counters = [
            ("usage_usec", Some(b.usage_usec), Some(a.usage_usec)),
            ("user_usec", b.user_usec, a.user_usec),
            ("system_usec", b.system_usec, a.system_usec),
            ("nr_periods", b.nr_periods, a.nr_periods),
            ("nr_throttled", b.nr_throttled, a.nr_throttled),
            ("throttled_usec", b.throttled_usec, a.throttled_usec),
        ];
        for (name, before, after) in counters {
            if before
                .zip(after)
                .is_some_and(|(before, after)| after < before)
            {
                result.invalidate(format!("cpu.stat counter moved backwards: {name}"));
                return result;
            }
        }
        let unavailable = &mut result.unavailable;
        let mut rate =
            |name, before: Option<u64>, after: Option<u64>, scale: f64| match before.zip(after) {
                Some((before, after)) => {
                    let value = after.checked_sub(before)? as f64 / seconds / scale;
                    if value.is_finite() {
                        Some(value)
                    } else {
                        unavailable.push(format!("cpu.stat {name} rate is not finite"));
                        None
                    }
                }
                None => {
                    unavailable.push(format!(
                        "cpu.stat {name} is unavailable at one or both endpoints"
                    ));
                    None
                }
            };
        result.usage_cores = rate(
            "usage_usec",
            Some(b.usage_usec),
            Some(a.usage_usec),
            1_000_000.0,
        );
        result.user_cores = rate("user_usec", b.user_usec, a.user_usec, 1_000_000.0);
        result.system_cores = rate("system_usec", b.system_usec, a.system_usec, 1_000_000.0);
        result.periods_per_second = rate("nr_periods", b.nr_periods, a.nr_periods, 1.0);
        result.throttled_periods_per_second =
            rate("nr_throttled", b.nr_throttled, a.nr_throttled, 1.0);
        result.throttled_seconds_per_second = rate(
            "throttled_usec",
            b.throttled_usec,
            a.throttled_usec,
            1_000_000.0,
        );
        result.available = result.usage_cores.is_some();
        result
    }

    struct MemoryObservation {
        handle: File,
        path: String,
        /// The actual memory-controller root has no local memory limits.
        /// A namespace root is still a non-root cgroup and retains these files.
        scope: Option<CgroupMemoryScope>,
    }

    /// Cache ancestors across units without losing the physical directory pin.
    /// At most 512 directories and 32 levels per unit are
    /// admitted; a two-second soft work budget stops further new observations.
    /// Already-issued kernel reads and final binding checks can finish afterward.
    struct MemoryObservations {
        values: BTreeMap<PathBuf, Result<MemoryObservation, String>>,
        started: std::time::Instant,
        max_samples: usize,
    }

    impl MemoryObservations {
        fn new(max_samples: usize) -> Self {
            Self {
                values: BTreeMap::new(),
                started: std::time::Instant::now(),
                max_samples,
            }
        }

        fn observe(
            &mut self,
            directory: &Path,
            path: &str,
            pinned: Option<&File>,
            verify: &impl Fn(&File) -> Result<(), String>,
        ) -> Result<&MemoryObservation, String> {
            if !self.values.contains_key(directory) {
                if self.values.len() >= self.max_samples {
                    return Err("memory hierarchy directory observation limit reached".into());
                }
                if self.started.elapsed() >= MEMORY_OBSERVATION_BUDGET {
                    return Err("memory hierarchy observation time budget reached".into());
                }
                let observation = read_memory_scope(directory, path, pinned, verify);
                self.values.insert(directory.to_path_buf(), observation);
            }
            let value = self
                .values
                .get(directory)
                .ok_or("memory hierarchy cache entry unavailable")?
                .as_ref()
                .map_err(Clone::clone)?;
            if value.path != path {
                return Err("memory hierarchy path mapping changed".into());
            }
            same_directory(&value.handle, directory)?;
            Ok(value)
        }

        fn validate(&self) -> BTreeMap<PathBuf, Result<(), String>> {
            self.values
                .iter()
                .map(|(path, value)| {
                    let valid = value
                        .as_ref()
                        .map_err(Clone::clone)
                        .and_then(|value| same_directory(&value.handle, path));
                    (path.clone(), valid)
                })
                .collect()
        }
    }

    fn namespace(path: &Path) -> Result<CgroupNamespaceIdentity, String> {
        let metadata = fs::metadata(path)
            .map_err(|error| format!("namespace {} unreadable: {error}", path.display()))?;
        Ok(CgroupNamespaceIdentity {
            device: metadata.dev(),
            inode: metadata.ino(),
        })
    }

    fn read_text(path: &Path, limit: usize) -> Result<String, String> {
        let handle = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .map_err(|error| format!("{} unreadable: {error}", path.display()))?;
        if !handle
            .metadata()
            .map_err(|error| error.to_string())?
            .is_file()
        {
            return Err(format!("{} is not a regular kernel file", path.display()));
        }
        let mut bytes = Vec::new();
        handle
            .take(limit as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|error| format!("{} unreadable: {error}", path.display()))?;
        if bytes.len() > limit {
            return Err(format!(
                "{} exceeds the observation size limit",
                path.display()
            ));
        }
        String::from_utf8(bytes).map_err(|_| format!("{} is not UTF-8", path.display()))
    }

    fn context(root: &Path) -> Result<Context, String> {
        let boot = read_text(&root.join("sys/kernel/random/boot_id"), 128)?;
        let boot = boot.trim().to_string();
        if boot.is_empty() || boot == "unknown" {
            return Err("boot identity unavailable".to_string());
        }
        Ok(Context {
            boot,
            mountinfo: read_text(&root.join("self/mountinfo"), MAX_MOUNTINFO_BYTES)?,
            mount_namespace: namespace(&root.join("self/ns/mnt"))?,
            cgroup_namespace: namespace(&root.join("self/ns/cgroup"))?,
        })
    }

    fn live_membership(root: &Path, pid: u32) -> Result<String, String> {
        let content = read_text(
            &root.join(pid.to_string()).join("cgroup"),
            MAX_CONTROL_BYTES,
        )?;
        let (path, source) = parse_cgroup_membership(&content)?;
        if source != "cgroup_v2" {
            return Err("process has no cgroup-v2 membership".to_string());
        }
        Ok(path)
    }

    fn live_binding(root: &Path, pid: u32) -> Result<Binding, String> {
        if pid == 0 {
            return Err("invalid process ID".to_string());
        }
        let directory = root.join(pid.to_string());
        let stat = read_text(&directory.join("stat"), MAX_CONTROL_BYTES)?;
        let status = read_text(&directory.join("status"), MAX_CONTROL_BYTES)?;
        parse_binding(pid, &stat, &status)
    }

    fn witness(
        root: &Path,
        process: &ProcessRecord,
        path: &str,
        context: &Context,
    ) -> Result<Witness, String> {
        let (boot, ticks) = birth(process)
            .ok_or_else(|| "census process has no precise birth identity".to_string())?;
        if boot != context.boot {
            return Err("census process belongs to a different boot".to_string());
        }
        let binding = live_binding(root, process.pid.0)?;
        if binding.birth != ticks || binding.uid != process.uid || binding.ppid != process.ppid.0 {
            return Err("census process identity, owner or parent changed".to_string());
        }
        let observed = Witness {
            identity: AttributionIdentity::from_process(process),
            binding,
            membership: live_membership(root, process.pid.0)?,
        };
        if !Path::new(&observed.membership).starts_with(path) {
            return Err("census process moved outside the responsible cgroup".to_string());
        }
        validate_witness(root, &observed, context)?;
        Ok(observed)
    }

    fn validate_witness(root: &Path, witness: &Witness, context: &Context) -> Result<(), String> {
        let pid = witness.identity.pid;
        // Be conservative for processes in a different cgroup namespace. Their
        // paths may not map to this reader's mounted hierarchy.
        if namespace(&root.join(pid.to_string()).join("ns/cgroup"))? != context.cgroup_namespace {
            return Err("process and reader have different cgroup namespaces".to_string());
        }
        if live_binding(root, pid)? != witness.binding
            || live_membership(root, pid)? != witness.membership
        {
            return Err(
                "process identity or cgroup placement changed during collection".to_string(),
            );
        }
        Ok(())
    }

    fn open_directory(path: &Path) -> Result<File, String> {
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_CLOEXEC | libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(path)
            .map_err(|error| format!("cgroup directory {} unreadable: {error}", path.display()))
    }

    pub(super) fn verify_filesystem(handle: &File) -> Result<(), String> {
        let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
        // SAFETY: the live descriptor and writable statfs storage are valid.
        if unsafe { libc::fstatfs(handle.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
            return Err(format!(
                "cgroup filesystem unavailable: {}",
                std::io::Error::last_os_error()
            ));
        }
        // SAFETY: successful fstatfs initialized the structure.
        if unsafe { stat.assume_init() }.f_type as u64 != 0x6367_7270 {
            return Err("resolved directory is not a cgroup-v2 filesystem".to_string());
        }
        Ok(())
    }

    fn same_directory(handle: &File, path: &Path) -> Result<(), String> {
        let old = handle.metadata().map_err(|error| error.to_string())?;
        let current = open_directory(path)?
            .metadata()
            .map_err(|error| error.to_string())?;
        if old.dev() != current.dev() || old.ino() != current.ino() {
            return Err("cgroup directory was replaced during collection".to_string());
        }
        Ok(())
    }

    fn scalar(text: &str) -> Result<u64, String> {
        text.trim()
            .parse::<u64>()
            .map_err(|_| "expected one nonnegative integer counter".to_string())
    }

    fn cpu_stat(text: &str) -> Result<CgroupCpuAccounting, String> {
        let mut values = BTreeMap::new();
        for line in text.lines().filter(|line| !line.trim().is_empty()) {
            let mut fields = line.split_whitespace();
            let name = fields.next().ok_or("missing CPU counter name")?;
            let value = fields
                .next()
                .ok_or("missing CPU counter value")?
                .parse::<u64>()
                .map_err(|_| "invalid CPU counter")?;
            if fields.next().is_some() || values.insert(name, value).is_some() {
                return Err("duplicate CPU counter or extra fields".to_string());
            }
        }
        Ok(CgroupCpuAccounting {
            usage_usec: *values.get("usage_usec").ok_or("missing usage_usec")?,
            user_usec: values.get("user_usec").copied(),
            system_usec: values.get("system_usec").copied(),
            nr_periods: values.get("nr_periods").copied(),
            nr_throttled: values.get("nr_throttled").copied(),
            throttled_usec: values.get("throttled_usec").copied(),
        })
    }

    fn psi(text: &str) -> Result<PsiResource, String> {
        let mut kinds = BTreeSet::new();
        for line in text.lines().filter(|line| !line.trim().is_empty()) {
            let mut fields = line.split_whitespace();
            let kind = fields.next().ok_or("missing PSI line type")?;
            if !matches!(kind, "some" | "full") {
                continue;
            }
            if !kinds.insert(kind) {
                return Err("duplicate PSI line".to_string());
            }
            let mut keys = BTreeSet::new();
            for field in fields {
                let (key, _) = field.split_once('=').ok_or("malformed PSI field")?;
                if !keys.insert(key) {
                    return Err("duplicate PSI field".to_string());
                }
            }
            if ["avg10", "avg60", "avg300", "total"]
                .iter()
                .any(|key| !keys.contains(key))
            {
                return Err("missing PSI fields".to_string());
            }
        }
        let parsed = parse_psi(text).ok_or("unrecognized PSI data")?;
        if parsed.some.is_none() || (kinds.contains("full") && parsed.full.is_none()) {
            return Err("invalid PSI stall counters".to_string());
        }
        for line in [parsed.some, parsed.full].into_iter().flatten() {
            if [line.avg10, line.avg60, line.avg300]
                .iter()
                .any(|value| !value.is_finite() || !(0.0..=100.0).contains(value))
            {
                return Err("PSI percentages must be finite and in 0..=100".to_string());
            }
        }
        Ok(parsed)
    }

    fn metric<T>(
        directory: &Path,
        name: &str,
        parser: impl FnOnce(&str) -> Result<T, String>,
        unavailable: &mut Vec<String>,
    ) -> Option<T> {
        match read_text(&directory.join(name), MAX_CONTROL_BYTES).and_then(|text| parser(&text)) {
            Ok(value) => Some(value),
            Err(reason) => {
                unavailable.push(format!("{name}: {reason}"));
                None
            }
        }
    }

    fn memory_limit(text: &str) -> Result<CgroupMemoryLimit, String> {
        let value = text.trim();
        if value == "max" {
            return Ok(CgroupMemoryLimit::Unlimited);
        }
        if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err("expected max or one nonnegative integer byte limit".into());
        }
        value
            .parse::<u64>()
            .map(|bytes| CgroupMemoryLimit::Finite { bytes })
            .map_err(|_| "memory limit exceeds the integer range".into())
    }

    fn memory_metric<T>(
        directory: &Path,
        name: &str,
        parser: impl FnOnce(&str) -> Result<T, String>,
        unavailable: &mut Vec<String>,
    ) -> Option<T> {
        match read_text(&directory.join(name), MAX_MEMORY_COUNTER_BYTES)
            .and_then(|text| parser(&text))
        {
            Ok(value) => Some(value),
            Err(reason) => {
                unavailable.push(format!("{name}: {reason}"));
                None
            }
        }
    }

    /// A mount-root string of `/` is insufficient: cgroup namespaces can hide
    /// constrained ancestors. With the memory controller available, its actual
    /// root lacks the CFTYPE_NOT_ON_ROOT files; an ordinary namespace root does
    /// not. Permission failures and an unavailable controller prove neither.
    fn memory_controller_root(directory: &Path) -> Result<bool, String> {
        let controllers = read_text(&directory.join("cgroup.controllers"), 4096)?;
        if !controllers.split_whitespace().any(|name| name == "memory") {
            return Ok(false);
        }
        for name in ["memory.current", "memory.high", "memory.max"] {
            match fs::symlink_metadata(directory.join(name)) {
                Ok(_) => return Ok(false),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(format!(
                        "memory controller root cannot be verified: {error}"
                    ))
                }
            }
        }
        Ok(true)
    }

    fn read_memory_scope(
        physical: &Path,
        path: &str,
        pinned: Option<&File>,
        verify: &impl Fn(&File) -> Result<(), String>,
    ) -> Result<MemoryObservation, String> {
        let handle = match pinned {
            Some(handle) => handle.try_clone().map_err(|error| error.to_string())?,
            None => {
                let handle = open_directory(physical)?;
                verify(&handle)?;
                handle
            }
        };
        let metadata = handle.metadata().map_err(|error| error.to_string())?;
        let directory = PathBuf::from(format!("/proc/self/fd/{}", handle.as_raw_fd()));
        if path == "/" && memory_controller_root(&directory).unwrap_or(false) {
            same_directory(&handle, physical)?;
            return Ok(MemoryObservation {
                handle,
                path: path.to_string(),
                scope: None,
            });
        }
        let mut unavailable = Vec::new();
        let current = memory_metric(&directory, "memory.current", scalar, &mut unavailable);
        let high = memory_metric(&directory, "memory.high", memory_limit, &mut unavailable);
        let max = memory_metric(&directory, "memory.max", memory_limit, &mut unavailable);
        let memory_events_local = metric(
            &directory,
            "memory.events.local",
            crate::collect::cgroup_memory_events::parse_local_memory_events,
            &mut unavailable,
        );
        let swap_current =
            memory_metric(&directory, "memory.swap.current", scalar, &mut unavailable);
        let swap_max = memory_metric(
            &directory,
            "memory.swap.max",
            memory_limit,
            &mut unavailable,
        );
        let headroom = |limit, current| match (limit, current) {
            (Some(CgroupMemoryLimit::Finite { bytes }), Some(current)) => {
                Some(bytes.saturating_sub(current))
            }
            _ => None,
        };
        same_directory(&handle, physical)?;
        Ok(MemoryObservation {
            handle,
            path: path.to_string(),
            scope: Some(CgroupMemoryScope {
                path: path.to_string(),
                directory_device: metadata.dev(),
                directory_inode: metadata.ino(),
                memory_current_bytes: current,
                memory_high: high,
                memory_events_local,
                memory_max: max,
                swap_current_bytes: swap_current,
                swap_max,
                high_headroom_bytes: headroom(high, current),
                max_headroom_bytes: headroom(max, current),
                swap_headroom_bytes: headroom(swap_max, swap_current),
                unavailable,
            }),
        })
    }

    fn memory_headroom(
        path: &str,
        mount: &CgroupMount,
        pinned: &File,
        observations: &mut MemoryObservations,
        verify: &impl Fn(&File) -> Result<(), String>,
    ) -> CgroupMemoryHeadroom {
        let mut result = CgroupMemoryHeadroom::default();
        let mut logical = PathBuf::from(path);
        let mut physical = mount.directory.clone();
        for depth in 0..MAX_MEMORY_HIERARCHY_DEPTH {
            if !physical.starts_with(&mount.mount_point) || !logical.starts_with(&mount.mount_root)
            {
                result
                    .unavailable
                    .push("memory hierarchy escaped its observed mount boundary".into());
                break;
            }
            let Some(scope_path) = logical.to_str() else {
                result
                    .unavailable
                    .push("memory hierarchy path is not UTF-8".into());
                break;
            };
            let observed = match observations.observe(
                &physical,
                scope_path,
                (depth == 0).then_some(pinned),
                verify,
            ) {
                Ok(value) => value,
                Err(reason) => {
                    result.unavailable.push(format!("{scope_path}: {reason}"));
                    break;
                }
            };
            result.observation_paths.push(physical.clone());
            if let Some(scope) = &observed.scope {
                result.scopes.push(scope.clone());
            }
            if physical == mount.mount_point {
                result.hierarchy_complete =
                    mount.mount_root == Path::new("/") && observed.scope.is_none();
                if !result.hierarchy_complete {
                    result.unavailable.push(
                        "ancestors above the visible cgroup mount/namespace root are hidden or the memory-controller root is unverified".into(),
                    );
                }
                break;
            }
            if depth + 1 == MAX_MEMORY_HIERARCHY_DEPTH {
                result
                    .unavailable
                    .push("memory hierarchy depth limit reached".into());
                break;
            }
            if !physical.pop() || !logical.pop() {
                result
                    .unavailable
                    .push("memory hierarchy parent is unavailable".into());
                break;
            }
        }
        result.summarize();
        result
    }

    fn read_usage(
        path: &str,
        mount: &CgroupMount,
        witness: &Witness,
        context: &Context,
        proc_root: &Path,
        verify: &impl Fn(&File) -> Result<(), String>,
        memory_observations: &mut MemoryObservations,
    ) -> Result<CgroupResourceUsage, String> {
        let handle = open_directory(&mount.directory)?;
        verify(&handle)?;
        let metadata = handle.metadata().map_err(|error| error.to_string())?;
        let directory = PathBuf::from(format!("/proc/self/fd/{}", handle.as_raw_fd()));
        validate_witness(proc_root, witness, context)?;
        let mut result = CgroupResourceUsage::unavailable(path, "");
        result.unavailable.clear();
        result.memory_current_bytes = metric(
            &directory,
            "memory.current",
            scalar,
            &mut result.unavailable,
        );
        result.memory_peak_bytes =
            metric(&directory, "memory.peak", scalar, &mut result.unavailable);
        result.memory_swap_current_bytes = metric(
            &directory,
            "memory.swap.current",
            scalar,
            &mut result.unavailable,
        );
        result.cpu_stat = metric(&directory, "cpu.stat", cpu_stat, &mut result.unavailable);
        result.cpu_pressure = metric(&directory, "cpu.pressure", psi, &mut result.unavailable);
        result.memory_pressure =
            metric(&directory, "memory.pressure", psi, &mut result.unavailable);
        result.io_pressure = metric(&directory, "io.pressure", psi, &mut result.unavailable);
        for (name, pressure) in [
            ("cpu.pressure", result.cpu_pressure),
            ("memory.pressure", result.memory_pressure),
            ("io.pressure", result.io_pressure),
        ] {
            if pressure.is_some_and(|pressure| pressure.full.is_none()) {
                result
                    .unavailable
                    .push(format!("{name}: full stall data unavailable"));
            }
        }
        result.memory_headroom = Some(memory_headroom(
            path,
            mount,
            &handle,
            memory_observations,
            verify,
        ));
        validate_witness(proc_root, witness, context)?;
        same_directory(&handle, &mount.directory)?;
        result.available = result.memory_current_bytes.is_some()
            || result.memory_peak_bytes.is_some()
            || result.memory_swap_current_bytes.is_some()
            || result.cpu_stat.is_some()
            || result.cpu_pressure.is_some()
            || result.memory_pressure.is_some()
            || result.io_pressure.is_some();
        result.observed_at_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|elapsed| u64::try_from(elapsed.as_millis()).ok());
        result.binding = Some(CgroupUsageBinding {
            directory_device: metadata.dev(),
            directory_inode: metadata.ino(),
            mount_root: mount.mount_root.to_string_lossy().into_owned(),
            mount_point: mount.mount_point.to_string_lossy().into_owned(),
            mount_namespace: context.mount_namespace.clone(),
            cgroup_namespace: context.cgroup_namespace.clone(),
            boot_id: context.boot.clone(),
            witness: witness.identity.clone(),
        });
        Ok(result)
    }

    fn validate_context(before: &Context, after: &Context, path: &str) -> Result<(), String> {
        if before.boot != after.boot
            || before.cgroup_namespace != after.cgroup_namespace
            || before.mount_namespace != after.mount_namespace
        {
            return Err("reader boot or namespace changed during cgroup collection".to_string());
        }
        let old = resolve_cgroup_mount(path, &before.mountinfo, "cgroup2", None)?;
        let new = resolve_cgroup_mount(path, &after.mountinfo, "cgroup2", None)?;
        if old.directory != new.directory
            || old.mount_root != new.mount_root
            || old.mount_point != new.mount_point
        {
            return Err("cgroup mount mapping changed during collection".to_string());
        }
        Ok(())
    }

    fn validate_memory_headroom(
        observed: &mut CgroupResourceUsage,
        memory_validation: &BTreeMap<PathBuf, Result<(), String>>,
    ) {
        if let Some(headroom) = &mut observed.memory_headroom {
            let error = headroom.observation_paths.iter().find_map(|directory| {
                match memory_validation.get(directory) {
                    Some(Ok(())) => None,
                    Some(Err(reason)) => Some(reason.clone()),
                    None => Some("memory hierarchy binding was not retained".into()),
                }
            });
            if let Some(reason) = error {
                *headroom = CgroupMemoryHeadroom {
                    unavailable: vec![format!(
                        "memory hierarchy changed during collection: {reason}"
                    )],
                    ..CgroupMemoryHeadroom::default()
                };
            }
        }
    }

    pub(super) fn collect_pid_from(
        pid: u32,
        proc_root: &Path,
        verify: impl Fn(&File) -> Result<(), String>,
    ) -> Result<CgroupResourceUsage, String> {
        if pid == 0 {
            return Err("invalid process ID".to_string());
        }
        let mut memory_observations = MemoryObservations::new(MAX_MEMORY_HIERARCHY_DEPTH);
        let before = context(proc_root)?;
        let binding = live_binding(proc_root, pid)?;
        let witness = Witness {
            identity: AttributionIdentity {
                pid,
                start_id: StartId::from_linux(&before.boot, binding.birth, pid),
                uid: binding.uid,
            },
            binding,
            membership: live_membership(proc_root, pid)?,
        };
        validate_witness(proc_root, &witness, &before)?;
        let path = &witness.membership;
        let mount = resolve_cgroup_mount(path, &before.mountinfo, "cgroup2", None)?;
        if memory_observations.started.elapsed() >= MEMORY_OBSERVATION_BUDGET {
            return Err("cgroup PID observation time budget reached".to_string());
        }
        let mut observed = read_usage(
            path,
            &mount,
            &witness,
            &before,
            proc_root,
            &verify,
            &mut memory_observations,
        )?;
        let memory_validation = memory_observations.validate();
        let after = context(proc_root)?;
        validate_context(&before, &after, path)?;
        validate_witness(proc_root, &witness, &after)?;
        validate_memory_headroom(&mut observed, &memory_validation);
        Ok(observed)
    }

    pub(super) fn collect_pids_from(
        pids: &[u32],
        proc_root: &Path,
        verify: impl Fn(&File) -> Result<(), String>,
        max_groups: usize,
        budget: std::time::Duration,
    ) -> PidCgroupUsageCollection {
        let mut result = PidCgroupUsageCollection {
            complete: true,
            ..PidCgroupUsageCollection::default()
        };
        let mut memory_observations = MemoryObservations::new(MAX_MEMORY_SCOPE_SAMPLES);
        let before = match context(proc_root) {
            Ok(context) => context,
            Err(reason) => {
                result.omitted_processes = pids.len();
                result.note(reason);
                return result;
            }
        };
        let mut seen = BTreeSet::new();
        let mut observations: BTreeMap<String, (Witness, CgroupResourceUsage)> = BTreeMap::new();
        for (index, &pid) in pids.iter().enumerate() {
            if index >= MAX_CGROUP_PID_SELECTORS {
                result.omitted_processes += pids.len() - index;
                result.note("cgroup PID selection limit reached");
                break;
            }
            if memory_observations.started.elapsed() >= budget {
                result.omitted_processes += pids.len() - index;
                result.note("cgroup workload observation time budget reached");
                break;
            }
            if !seen.insert(pid) {
                continue;
            }
            let observation =
                (|| -> Result<Option<(String, Witness, CgroupResourceUsage)>, String> {
                    let path = live_membership(proc_root, pid)?;
                    if namespace(&proc_root.join(pid.to_string()).join("ns/cgroup"))?
                        != before.cgroup_namespace
                    {
                        return Err("process and reader have different cgroup namespaces".into());
                    }
                    // Only a successfully observed, fully bound witness can cover
                    // another member. Failed witnesses never suppress a later one.
                    if observations.contains_key(&path) {
                        return Ok(None);
                    }
                    if observations.len() >= max_groups.min(MAX_CGROUP_SAMPLES) {
                        result.omitted_processes += 1;
                        return Err("distinct cgroup observation limit reached".into());
                    }
                    let binding = live_binding(proc_root, pid)?;
                    let witness = Witness {
                        identity: AttributionIdentity {
                            pid,
                            start_id: StartId::from_linux(&before.boot, binding.birth, pid),
                            uid: binding.uid,
                        },
                        binding,
                        membership: path.clone(),
                    };
                    validate_witness(proc_root, &witness, &before)?;
                    let mount = resolve_cgroup_mount(&path, &before.mountinfo, "cgroup2", None)?;
                    let observed = read_usage(
                        &path,
                        &mount,
                        &witness,
                        &before,
                        proc_root,
                        &verify,
                        &mut memory_observations,
                    )?;
                    Ok(Some((path, witness, observed)))
                })();
            match observation {
                Ok(Some((path, witness, observed))) => {
                    observations.insert(path, (witness, observed));
                }
                Ok(None) => {}
                Err(reason) => result.note(format!("PID {pid}: {reason}")),
            }
        }
        let memory_validation = memory_observations.validate();
        let after = context(proc_root);
        for (path, (witness, mut observed)) in observations {
            let valid = after.as_ref().map_err(Clone::clone).and_then(|after| {
                validate_context(&before, after, &path)?;
                validate_witness(proc_root, &witness, after)
            });
            if let Err(reason) = valid {
                result.note(format!("PID {}: {reason}", witness.identity.pid));
                continue;
            }
            validate_memory_headroom(&mut observed, &memory_validation);
            result.observations.push(observed);
        }
        if result.observations.is_empty() {
            result.note("no live workload cgroup observations available");
        }
        result
    }

    pub(super) fn collect_targets_from(
        targets: &[ProcessIdentity],
        proc_root: &Path,
        verify: impl Fn(&File) -> Result<(), String>,
        max_groups: usize,
        budget: std::time::Duration,
    ) -> PidCgroupUsageCollection {
        let mut result = PidCgroupUsageCollection {
            complete: true,
            ..PidCgroupUsageCollection::default()
        };
        let mut memory_observations = MemoryObservations::new(MAX_MEMORY_SCOPE_SAMPLES);
        let before = match context(proc_root) {
            Ok(context) => context,
            Err(reason) => {
                result.omitted_processes = targets.len();
                result.note(reason);
                return result;
            }
        };
        let mut counts = BTreeMap::new();
        for target in targets.iter().take(MAX_CGROUP_PID_SELECTORS) {
            *counts.entry(target.pid.0).or_insert(0_usize) += 1;
        }
        let mut groups: BTreeMap<String, Vec<Witness>> = BTreeMap::new();
        // Check all candidate identities before reading shared accounting, then
        // check each again afterward. A later-arriving member cannot borrow an
        // earlier representative's accounting or namespace provenance. Reserve
        // half the soft budget for accounting so a large census still yields
        // useful partial evidence instead of spending everything on selectors.
        for (index, target) in targets.iter().enumerate() {
            if index >= MAX_CGROUP_PID_SELECTORS
                || memory_observations.started.elapsed() >= budget / 2
            {
                result.omitted_processes += targets.len() - index;
                result.note("exact process cgroup observation budget exhausted");
                break;
            }
            let pid = target.pid.0;
            let observed = (|| -> Result<Witness, String> {
                if pid == 0
                    || target.quality != pt_common::IdentityQuality::Full
                    || counts.get(&pid) != Some(&1)
                {
                    return Err("process identity is incomplete or duplicated".into());
                }
                let binding = live_binding(proc_root, pid)?;
                if target.uid != binding.uid
                    || target.start_id != StartId::from_linux(&before.boot, binding.birth, pid)
                {
                    return Err("process birth or owner changed since the census".into());
                }
                let witness = Witness {
                    identity: AttributionIdentity {
                        pid,
                        start_id: target.start_id.clone(),
                        uid: target.uid,
                    },
                    binding,
                    membership: live_membership(proc_root, pid)?,
                };
                validate_witness(proc_root, &witness, &before)?;
                if !groups.contains_key(&witness.membership)
                    && groups.len() >= max_groups.min(MAX_CGROUP_SAMPLES)
                {
                    return Err("distinct cgroup observation limit reached".into());
                }
                Ok(witness)
            })();
            match observed {
                Ok(witness) => groups
                    .entry(witness.membership.clone())
                    .or_default()
                    .push(witness),
                Err(reason) => {
                    result.omitted_processes += 1;
                    result.note(format!("PID {pid}: {reason}"));
                }
            }
        }
        let mut readings = Vec::new();
        for (path, witnesses) in groups {
            if memory_observations.started.elapsed() >= budget {
                result.omitted_processes += witnesses.len();
                result.note("exact process cgroup accounting budget exhausted");
                continue;
            }
            let observed = (|| -> Result<(CgroupResourceUsage, File, PathBuf), String> {
                let witness = witnesses.first().ok_or("cgroup has no witnesses")?;
                let mount = resolve_cgroup_mount(&path, &before.mountinfo, "cgroup2", None)?;
                let observed = read_usage(
                    &path,
                    &mount,
                    witness,
                    &before,
                    proc_root,
                    &verify,
                    &mut memory_observations,
                )?;
                let pin = open_directory(&mount.directory)?;
                let metadata = pin.metadata().map_err(|error| error.to_string())?;
                let binding = observed
                    .binding
                    .as_ref()
                    .ok_or("cgroup binding unavailable")?;
                if metadata.dev() != binding.directory_device
                    || metadata.ino() != binding.directory_inode
                {
                    return Err("cgroup directory changed after accounting".into());
                }
                Ok((observed, pin, mount.directory))
            })();
            match observed {
                Ok((observed, pin, directory)) => {
                    readings.push((path, witnesses, observed, pin, directory));
                }
                Err(reason) => {
                    result.omitted_processes += witnesses.len();
                    result.note(format!("cgroup {path}: {reason}"));
                }
            }
        }
        let memory_validation = memory_observations.validate();
        let after = context(proc_root);
        for (path, witnesses, mut observed, pin, directory) in readings {
            validate_memory_headroom(&mut observed, &memory_validation);
            for witness in witnesses {
                let valid = after.as_ref().map_err(Clone::clone).and_then(|after| {
                    validate_context(&before, after, &path)?;
                    same_directory(&pin, &directory)?;
                    validate_witness(proc_root, &witness, after)
                });
                if let Err(reason) = valid {
                    result.omitted_processes += 1;
                    result.note(format!("PID {}: {reason}", witness.identity.pid));
                    continue;
                }
                let mut member = observed.clone();
                if let Some(binding) = &mut member.binding {
                    binding.witness = witness.identity;
                }
                result.observations.push(member);
            }
        }
        if result.observations.is_empty() {
            result.note("no exact process cgroup observations available");
        }
        result
    }

    pub(super) fn collect_from(
        table: &mut ResponsibleUnitTable,
        processes: &[ProcessRecord],
        proc_root: &Path,
        verify: impl Fn(&File) -> Result<(), String>,
    ) {
        collect_from_with_memory_limit(
            table,
            processes,
            proc_root,
            verify,
            MAX_MEMORY_SCOPE_SAMPLES,
        );
    }

    pub(super) fn collect_from_with_memory_limit(
        table: &mut ResponsibleUnitTable,
        processes: &[ProcessRecord],
        proc_root: &Path,
        verify: impl Fn(&File) -> Result<(), String>,
        max_memory_scopes: usize,
    ) {
        let mut groups: BTreeMap<&str, BTreeMap<u32, &AttributionIdentity>> = BTreeMap::new();
        for unit in &table.units {
            if let Some(path) = unit.cgroup_path.as_deref() {
                let members = groups.entry(path).or_default();
                for member in &unit.members {
                    members.entry(member.pid).or_insert(member);
                }
            }
        }
        if groups.is_empty() {
            return;
        }
        let (process_index, _) = unique_index(processes, |process| process.pid.0);
        let before = context(proc_root);
        let mut observations = BTreeMap::new();
        let mut memory_observations = MemoryObservations::new(max_memory_scopes);
        for (index, (path, members)) in groups.iter().enumerate() {
            let observed = (|| {
                if index >= MAX_CGROUP_SAMPLES {
                    return Err("distinct cgroup observation limit reached".to_string());
                }
                let context = before.as_ref().map_err(Clone::clone)?;
                let mount = resolve_cgroup_mount(path, &context.mountinfo, "cgroup2", None)?;
                let mut reasons = Vec::new();
                for member in members.values().take(MAX_WITNESSES) {
                    let Some(process) = process_index
                        .get(&member.pid)
                        .filter(|process| member.matches(process))
                    else {
                        continue;
                    };
                    match witness(proc_root, process, path, context) {
                        Ok(witness) => {
                            return read_usage(
                                path,
                                &mount,
                                &witness,
                                context,
                                proc_root,
                                &verify,
                                &mut memory_observations,
                            );
                        }
                        Err(reason) if reasons.len() < MAX_UNIT_DIAGNOSTICS => {
                            reasons.push(format!("PID {}: {reason}", member.pid));
                        }
                        Err(_) => {}
                    }
                }
                Err(format!(
                    "no live census identity bound to this cgroup (up to {MAX_WITNESSES} checked): {}",
                    reasons.join("; ")
                ))
            })();
            observations.insert(
                (*path).to_string(),
                observed.unwrap_or_else(|reason| CgroupResourceUsage::unavailable(path, reason)),
            );
        }
        // The mapping must still belong to the reader's original namespaces.
        // A changed namespace or mount mapping invalidates, rather than relabels,
        // measurements that were already read from a different physical scope.
        let memory_validation = memory_observations.validate();
        let after = context(proc_root);
        for (path, observed) in &mut observations {
            if observed.binding.is_none() {
                continue;
            }
            let valid = (|| {
                let before = before.as_ref().map_err(Clone::clone)?;
                let after = after.as_ref().map_err(Clone::clone)?;
                validate_context(before, after, path)
            })();
            if let Err(reason) = valid {
                *observed = CgroupResourceUsage::unavailable(path, reason);
                continue;
            }
            validate_memory_headroom(observed, &memory_validation);
        }
        let unavailable = observations
            .values()
            .filter(|value| !value.available)
            .count();
        if unavailable > 0 {
            table.unavailable.push(format!(
                "kernel cgroup accounting unavailable for {unavailable}/{} distinct responsible cgroups",
                observations.len()
            ));
        }
        for unit in &mut table.units {
            unit.cgroup_usage = unit
                .cgroup_path
                .as_ref()
                .and_then(|path| observations.get(path).cloned());
        }
    }
}

/// Read only cgroup membership and the identity fields needed to bind it.
/// The boot ID is read once per batch; there are no per-process sysfs queries.
pub fn collect_cgroup_memberships(processes: &[ProcessRecord]) -> Vec<CgroupMembership> {
    if cfg!(target_os = "linux") {
        collect_cgroup_memberships_from(processes, Path::new("/proc"))
    } else {
        processes
            .iter()
            .map(|process| {
                membership_result(
                    process,
                    Err("cgroup membership is unavailable on this platform".to_string()),
                )
            })
            .collect()
    }
}

/// Injectable proc root for fixtures. No live host reads escape this root.
pub fn collect_cgroup_memberships_from(
    processes: &[ProcessRecord],
    proc_root: &Path,
) -> Vec<CgroupMembership> {
    let boot = std::fs::read_to_string(proc_root.join("sys/kernel/random/boot_id"))
        .map(|boot| boot.trim().to_string())
        .map_err(|error| format!("boot identity unavailable: {error}"));
    processes
        .iter()
        .map(|process| {
            let result = (|| {
                let boot = boot.as_ref().map_err(Clone::clone)?;
                let (expected_boot, expected_birth) = birth(process)
                    .ok_or_else(|| "scanned process birth identity is unavailable".to_string())?;
                if expected_boot != boot || boot.is_empty() {
                    return Err(
                        "scanned process belongs to a different or unknown boot".to_string()
                    );
                }
                let before = read_binding(proc_root, process.pid.0)?;
                if before.birth != expected_birth
                    || before.uid != process.uid
                    || before.ppid != process.ppid.0
                {
                    return Err("process identity or parent changed since the census".to_string());
                }
                let content = std::fs::read_to_string(
                    proc_root.join(process.pid.0.to_string()).join("cgroup"),
                )
                .map_err(|error| format!("cgroup membership unreadable: {error}"))?;
                let membership = parse_cgroup_membership(&content)?;
                let after = read_binding(proc_root, process.pid.0)?;
                if before != after {
                    return Err(
                        "process identity or parent changed while reading membership".to_string(),
                    );
                }
                Ok(membership)
            })();
            membership_result(process, result)
        })
        .collect()
}

fn membership_result(
    process: &ProcessRecord,
    result: Result<(String, &'static str), String>,
) -> CgroupMembership {
    let (path, source, unavailable) = match result {
        Ok((path, source)) => (Some(path), source.to_string(), None),
        Err(reason) => (None, "unavailable".to_string(), Some(reason)),
    };
    CgroupMembership {
        pid: process.pid.0,
        start_id: process.start_id.clone(),
        uid: process.uid,
        path,
        source,
        unavailable,
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Binding {
    birth: u64,
    ppid: u32,
    uid: u32,
    uids: [u32; 4],
}

fn read_binding(root: &Path, pid: u32) -> Result<Binding, String> {
    if pid == 0 {
        return Err("invalid process ID".to_string());
    }
    let directory = root.join(pid.to_string());
    let stat = std::fs::read_to_string(directory.join("stat"))
        .map_err(|error| format!("process stat unreadable: {error}"))?;
    let status = std::fs::read_to_string(directory.join("status"))
        .map_err(|error| format!("process owner unreadable: {error}"))?;
    parse_binding(pid, &stat, &status)
}

fn parse_binding(pid: u32, stat: &str, status: &str) -> Result<Binding, String> {
    let invalid = || "process birth/owner evidence is missing or invalid".to_string();
    let open = stat.find('(').ok_or_else(invalid)?;
    let close = stat
        .rfind(')')
        .filter(|close| *close > open)
        .ok_or_else(invalid)?;
    if stat[..open].trim().parse::<u32>().ok() != Some(pid) {
        return Err("process identity mismatch".to_string());
    }
    let fields: Vec<_> = stat[close + 1..].split_whitespace().collect();
    if fields.first().is_none_or(|state| {
        !matches!(
            *state,
            "R" | "S" | "D" | "Z" | "T" | "t" | "X" | "x" | "K" | "W" | "P" | "I"
        )
    }) {
        return Err(invalid());
    }
    let birth = fields
        .get(19)
        .and_then(|value| value.parse().ok())
        .ok_or_else(invalid)?;
    let ppid = fields
        .get(1)
        .and_then(|value| value.parse().ok())
        .ok_or_else(invalid)?;
    let mut uid_lines = status.lines().filter_map(|line| line.strip_prefix("Uid:"));
    let uids = uid_lines
        .next()
        .ok_or_else(invalid)?
        .split_whitespace()
        .map(str::parse::<u32>)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| invalid())?;
    let uids: [u32; 4] = uids.try_into().map_err(|_| invalid())?;
    if uid_lines.next().is_some() {
        return Err(invalid());
    }
    Ok(Binding {
        birth,
        ppid,
        uid: uids[0],
        uids,
    })
}

fn parse_cgroup_membership(content: &str) -> Result<(String, &'static str), String> {
    let mut unified = BTreeSet::new();
    let mut systemd = BTreeSet::new();
    for line in content.lines() {
        let mut fields = line.splitn(3, ':');
        if let (Some(hierarchy), Some(controllers), Some(path)) =
            (fields.next(), fields.next(), fields.next())
        {
            if hierarchy == "0" && controllers.is_empty() {
                unified.insert(path);
            } else if controllers
                .split(',')
                .any(|controller| controller == "name=systemd")
            {
                systemd.insert(path);
            }
        }
    }
    let (paths, source) = if unified.is_empty() {
        (systemd, "cgroup_v1_systemd")
    } else {
        (unified, "cgroup_v2")
    };
    if paths.len() != 1 {
        return Err("no unambiguous unified/systemd cgroup membership".to_string());
    }
    normalize_cgroup_path(paths.first().copied().unwrap_or_default())
        .map(|path| (path, source))
        .ok_or_else(|| "invalid cgroup path".to_string())
}

fn normalize_cgroup_path(path: &str) -> Option<String> {
    if !path.starts_with('/') || path.len() > 4096 || path.chars().any(char::is_control) {
        return None;
    }
    let components: Vec<_> = path.split('/').filter(|part| !part.is_empty()).collect();
    if components.iter().any(|part| matches!(*part, "." | "..")) {
        return None;
    }
    Some(format!("/{}", components.join("/")))
}

fn birth(process: &ProcessRecord) -> Option<(&str, u64)> {
    let mut parts = process.start_id.0.split(':');
    let boot = parts.next()?;
    let birth: u64 = parts.next()?.parse().ok()?;
    let pid: u32 = parts.next()?.parse().ok()?;
    (parts.next().is_none() && !boot.is_empty() && birth > 0 && pid == process.pid.0 && pid > 0)
        .then_some((boot, birth))
}

fn valid_nonnegative(value: Option<f64>) -> Option<f64> {
    value.filter(|value| value.is_finite() && *value >= 0.0)
}

#[derive(Clone)]
struct UnitDescriptor {
    id: String,
    kind: ResponsibleUnitKind,
    label: String,
    cgroup_path: Option<String>,
    root: Option<AttributionIdentity>,
}

fn cgroup_unit(path: &str, uid: u32) -> Option<UnitDescriptor> {
    let components: Vec<_> = path.split('/').filter(|part| !part.is_empty()).collect();
    let manager = components
        .iter()
        .position(|part| part.starts_with("user@") && part.ends_with(".service"));
    let unit = components
        .iter()
        .enumerate()
        .rev()
        .find_map(|(index, part)| {
            let transient = part.ends_with(".scope")
                && ["run-", "tmux-spawn-", "app-"]
                    .iter()
                    .any(|prefix| part.starts_with(prefix));
            let kind = if transient {
                ResponsibleUnitKind::TransientScope
            } else if part.ends_with(".service") && !part.starts_with("user@") {
                if manager.is_some_and(|manager| manager < index) {
                    ResponsibleUnitKind::UserService
                } else {
                    ResponsibleUnitKind::SystemService
                }
            } else if part.starts_with("session-") && part.ends_with(".scope") {
                ResponsibleUnitKind::LoginSession
            } else if *part == "init.scope" && manager.is_none() {
                ResponsibleUnitKind::SystemService
            } else {
                return None;
            };
            Some((index, *part, kind))
        })?;
    let path = format!("/{}", components[..=unit.0].join("/"));
    Some(UnitDescriptor {
        id: format!("cgroup:{uid}:{path}"),
        kind: unit.2,
        label: unit.1.to_string(),
        cgroup_path: Some(path),
        root: None,
    })
}

fn process_unit(
    process: &ProcessRecord,
    kind: ResponsibleUnitKind,
    label: String,
) -> UnitDescriptor {
    let prefix = match kind {
        ResponsibleUnitKind::AgentTree => "agent",
        ResponsibleUnitKind::TerminalTree => "terminal",
        _ => "process",
    };
    UnitDescriptor {
        id: format!(
            "{prefix}:{}:{}:{}",
            process.uid, process.pid.0, process.start_id
        ),
        kind,
        label,
        cgroup_path: None,
        root: Some(AttributionIdentity::from_process(process)),
    }
}

fn unique_index<T>(values: &[T], pid: impl Fn(&T) -> u32) -> (BTreeMap<u32, &T>, BTreeSet<u32>) {
    let mut index = BTreeMap::new();
    let mut duplicates = BTreeSet::new();
    for value in values {
        let pid = pid(value);
        if !duplicates.contains(&pid) && index.insert(pid, value).is_some() {
            index.remove(&pid);
            duplicates.insert(pid);
        }
    }
    (index, duplicates)
}

#[derive(Clone, Copy, Default)]
struct Lineage {
    agent: Option<usize>,
    mux: Option<usize>,
    terminal: Option<usize>,
}

/// Partition once, aggregate once, and sort deterministically by observed usage.
/// Duplicate PID evidence is excluded rather than selecting whichever row came
/// first. Parents must have comparable birth identities and the same owner.
pub fn attribute_responsible_units(
    processes: &[ProcessRecord],
    activities: &[ProcessActivity],
    memberships: &[CgroupMembership],
    online_cpus: Option<u32>,
    rank_by: AttributionResource,
) -> ResponsibleUnitTable {
    let (mut process_index, duplicate_pids) = unique_index(processes, |process| process.pid.0);
    process_index.remove(&0);
    let records: Vec<_> = process_index.values().copied().collect();
    let indices: BTreeMap<_, _> = records
        .iter()
        .enumerate()
        .map(|(index, process)| (process.pid.0, index))
        .collect();
    let (activity_index, duplicate_activity) = unique_index(activities, |activity| activity.pid);
    let (membership_index, duplicate_membership) =
        unique_index(memberships, |membership| membership.pid);
    let mut reasons = vec![Vec::new(); records.len()];
    for (index, process) in records.iter().enumerate() {
        if birth(process).is_none() {
            reasons[index].push("process birth identity is unavailable; ancestry cannot establish a responsible root".to_string());
        }
    }
    let mut observed_cgroups = 0;
    let paths: Vec<_> = records
        .iter()
        .enumerate()
        .map(|(index, process)| {
            let membership = membership_index
                .get(&process.pid.0)
                .copied()
                .filter(|membership| membership.matches(process));
            let path = membership
                .and_then(|membership| membership.path.as_deref())
                .and_then(normalize_cgroup_path);
            if path.is_some() {
                observed_cgroups += 1;
            } else {
                let reason = if duplicate_membership.contains(&process.pid.0) {
                    "ambiguous duplicate cgroup membership".to_string()
                } else {
                    membership
                        .and_then(|membership| membership.unavailable.clone())
                        .unwrap_or_else(|| {
                            "cgroup membership missing, invalid, or belongs to another incarnation"
                                .to_string()
                        })
                };
                reasons[index].push(reason);
            }
            path
        })
        .collect();
    let cgroups: Vec<_> = records
        .iter()
        .enumerate()
        .map(|(index, process)| {
            paths[index]
                .as_deref()
                .and_then(|path| cgroup_unit(path, process.uid))
        })
        .collect();
    let agents: Vec<_> = records
        .iter()
        .map(|process| agent_kind(&process.cmd))
        .collect();
    let multiplexers: Vec<_> = records
        .iter()
        .map(|process| {
            builtin_protection_match(&process.comm, &process.cmd)
                .is_some_and(|(rule, _)| rule == "builtin.multiplexer")
        })
        .collect();

    let mut parents: Vec<_> = records
        .iter()
        .enumerate()
        .map(|(index, process)| {
            let Some(parent) = indices.get(&process.ppid.0).copied() else {
                if process.ppid.0 > 1 {
                    reasons[index].push(format!(
                        "parent PID {} is absent or ambiguous in this census",
                        process.ppid.0
                    ));
                }
                return None;
            };
            let ancestor = records[parent];
            let valid_birth = match (birth(process), birth(ancestor)) {
                (Some((boot, started)), Some((parent_boot, parent_started)))
                    if boot == parent_boot =>
                {
                    if matches!(boot, "synthetic" | "unknown") {
                        parent_started < started
                    } else {
                        parent_started <= started
                    }
                }
                _ => false,
            };
            if process.uid != ancestor.uid || !valid_birth {
                reasons[index].push(
                    "ancestry stopped at a different owner or unproven parent birth".to_string(),
                );
                return None;
            }
            if let (Some(child_path), Some(parent_path)) = (&paths[index], &paths[parent]) {
                let child_root = cgroups[index]
                    .as_ref()
                    .and_then(|group| group.cgroup_path.as_ref())
                    .unwrap_or(child_path);
                let parent_root = cgroups[parent]
                    .as_ref()
                    .and_then(|group| group.cgroup_path.as_ref())
                    .unwrap_or(parent_path);
                if child_root != parent_root {
                    reasons[index]
                        .push("ancestry stopped at a different observed cgroup root".to_string());
                    return None;
                }
            }
            Some(parent)
        })
        .collect();
    // Iterative cycle detection avoids recursion limits on long process chains.
    let mut state = vec![0u8; records.len()];
    let mut cyclic = vec![false; records.len()];
    for start in 0..records.len() {
        let mut chain: Vec<usize> = Vec::new();
        let mut current = Some(start);
        while let Some(index) = current {
            if state[index] == 2 {
                break;
            }
            if state[index] == 1 {
                if let Some(cycle_start) = chain.iter().position(|node| *node == index) {
                    for node in chain[cycle_start..].iter().copied() {
                        cyclic[node] = true;
                        parents[node] = None;
                        reasons[node].push(
                            "cyclic ancestry cannot establish a responsible root".to_string(),
                        );
                    }
                }
                break;
            }
            state[index] = 1;
            chain.push(index);
            current = parents[index];
        }
        for node in chain {
            state[node] = 2;
        }
    }
    let mut lineage = vec![None; records.len()];
    for start in 0..records.len() {
        if lineage[start].is_some() {
            continue;
        }
        let mut chain = Vec::new();
        let mut current = Some(start);
        let mut inherited = Lineage::default();
        while let Some(index) = current {
            if let Some(resolved) = lineage[index] {
                inherited = resolved;
                break;
            }
            chain.push(index);
            current = parents[index];
        }
        for index in chain.into_iter().rev() {
            if cyclic[index] || birth(records[index]).is_none() {
                inherited = Lineage::default();
            } else if multiplexers[index] {
                inherited = Lineage {
                    mux: Some(index),
                    ..Lineage::default()
                };
            } else {
                if inherited.mux.is_some()
                    && inherited.terminal.is_none()
                    && records[index].has_tty()
                {
                    inherited.terminal = Some(index);
                }
                if agents[index].is_some() {
                    inherited.agent = Some(index);
                }
            }
            lineage[index] = Some(inherited);
        }
    }

    let matching_activity: Vec<_> = records
        .iter()
        .map(|process| {
            activity_index
                .get(&process.pid.0)
                .copied()
                .filter(|activity| activity.matches_record(process))
        })
        .collect();
    let windows: BTreeSet<_> = matching_activity
        .iter()
        .flatten()
        .filter(|activity| activity.source == "procfs_window" && activity.requested_window_ms > 0)
        .map(|activity| activity.requested_window_ms)
        .collect();
    let comparable_window = windows.len() <= 1;
    let measurements: Vec<_> = records
        .iter()
        .enumerate()
        .map(|(index, process)| {
            if matching_activity[index].is_none() {
                reasons[index].push(
                    if duplicate_activity.contains(&process.pid.0) {
                        "ambiguous duplicate activity"
                    } else {
                        "activity missing or belongs to another incarnation"
                    }
                    .to_string(),
                );
            }
            process_usage(process, matching_activity[index], comparable_window)
        })
        .collect();

    let mut groups: BTreeMap<String, (UnitDescriptor, Vec<usize>)> = BTreeMap::new();
    for (index, process) in records.iter().enumerate() {
        let inherited = lineage[index].unwrap_or_default();
        let cgroup = cgroups[index].as_ref();
        // A shared mux service/scope is a container for independent terminals
        // and agents, not proof that every pane belongs to one remediation unit.
        let shared_mux = inherited
            .mux
            .filter(|mux| *mux != index)
            .is_some_and(|mux| {
                cgroup
                    .zip(cgroups[mux].as_ref())
                    .is_some_and(|(own, mux_group)| own.id == mux_group.id)
            });
        let primary_cgroup = cgroup.filter(|group| {
            !shared_mux
                && matches!(
                    group.kind,
                    ResponsibleUnitKind::TransientScope | ResponsibleUnitKind::UserService
                )
        });
        let descriptor = if let Some(group) = primary_cgroup {
            group.clone()
        } else if let Some(root) = inherited.agent {
            process_unit(
                records[root],
                ResponsibleUnitKind::AgentTree,
                format!(
                    "{} (PID {})",
                    agents[root].unwrap_or("agent"),
                    records[root].pid.0
                ),
            )
        } else if let Some(root) = inherited.terminal {
            process_unit(
                records[root],
                ResponsibleUnitKind::TerminalTree,
                format!(
                    "terminal subtree {} (PID {})",
                    records[root].tty.as_deref().unwrap_or("unknown"),
                    records[root].pid.0
                ),
            )
        } else if let Some(group) = cgroup {
            group.clone()
        } else {
            process_unit(
                process,
                ResponsibleUnitKind::Process,
                format!("{} (PID {})", process.comm, process.pid.0),
            )
        };
        groups
            .entry(descriptor.id.clone())
            .or_insert_with(|| (descriptor, Vec::new()))
            .1
            .push(index);
    }
    let online_cpus = online_cpus.filter(|cpus| *cpus > 0);
    let mut units: Vec<_> = groups
        .into_values()
        .map(|(descriptor, indices)| {
            let member_usage: Vec<_> = indices.iter().map(|index| &measurements[*index]).collect();
            let usage = aggregate_usage(&member_usage, online_cpus);
            let mut unavailable = Vec::new();
            for index in &indices {
                for reason in &reasons[*index] {
                    if unavailable.len() < MAX_UNIT_DIAGNOSTICS {
                        unavailable.push(format!("PID {}: {reason}", records[*index].pid.0));
                    }
                }
            }
            for (name, total) in [
                ("cpu", &usage.cpu_cores),
                ("swap", &usage.swap_bytes),
                ("read I/O", &usage.read_bytes_per_second),
                ("write I/O", &usage.write_bytes_per_second),
                ("major faults", &usage.major_faults_per_second),
                (
                    "leader run-queue wait",
                    &usage.leader_run_queue_wait_seconds_per_second,
                ),
                (
                    "leader block-I/O delay",
                    &usage.leader_blkio_delay_seconds_per_second,
                ),
            ] {
                if total.value.is_none() {
                    unavailable.push(format!(
                        "{name}: complete total unavailable; {}/{} members observed",
                        total.observed_members, total.total_members
                    ));
                }
            }
            let mut top_processes: Vec<_> = member_usage.into_iter().cloned().collect();
            top_processes.sort_by(|left, right| {
                compare_usage(process_rank(left, rank_by), process_rank(right, rank_by))
                    .then_with(|| right.rss_bytes.cmp(&left.rss_bytes))
                    .then_with(|| left.identity.pid.cmp(&right.identity.pid))
            });
            top_processes.truncate(3);
            ResponsibleUnit {
                id: descriptor.id,
                kind: descriptor.kind,
                label: descriptor.label,
                cgroup_path: descriptor.cgroup_path,
                root: descriptor.root,
                member_count: indices.len(),
                members: indices
                    .iter()
                    .map(|index| measurements[*index].identity.clone())
                    .collect(),
                usage,
                cgroup_usage: None,
                top_processes,
                unavailable,
            }
        })
        .collect();
    units.sort_by(|left, right| {
        compare_usage(unit_rank(left, rank_by), unit_rank(right, rank_by))
            .then_with(|| {
                compare_usage(
                    left.usage.rss_bytes.observed,
                    right.usage.rss_bytes.observed,
                )
            })
            .then_with(|| left.id.cmp(&right.id))
    });
    let lookup = units
        .iter()
        .enumerate()
        .flat_map(|(index, unit)| {
            unit.members
                .iter()
                .map(move |identity| (identity.pid, (identity.clone(), index)))
        })
        .collect();
    let mut unavailable = Vec::new();
    if !duplicate_pids.is_empty() {
        unavailable.push(
            "duplicate PID rows excluded; ancestry cannot use ambiguous incarnations".to_string(),
        );
    }
    if process_index.len() < processes.len() {
        unavailable.push(format!(
            "{} input rows could not be attributed uniquely",
            processes.len() - process_index.len()
        ));
    }
    if online_cpus.is_none() {
        unavailable
            .push("observed online CPU count unavailable; capacity shares are null".to_string());
    }
    if !comparable_window {
        unavailable
            .push("mixed requested sampling windows; aggregate rates are unavailable".to_string());
    }
    if observed_cgroups < records.len() {
        unavailable.push(format!(
            "cgroup placement unavailable for {}/{} observed processes",
            records.len() - observed_cgroups,
            records.len()
        ));
    }
    ResponsibleUnitTable {
        units, rank_by, input_processes: processes.len(), attributed_processes: records.len(),
        excluded_duplicate_pids: duplicate_pids.into_iter().collect(), cgroup_memberships_observed: observed_cgroups,
        online_cpus, sampling_window_ms: (windows.len() == 1).then(|| *windows.first().unwrap()), unavailable,
        limitations: vec![
            "Observed census members only; this is not proof of complete cgroup membership or current liveness.",
            "Diagnostic groups do not authorize group actions or increase relief credit for a single-process action.",
            "RSS is summed process residency, not unique reclaimable memory; swap is reported separately.",
            "Ranking uses observed subtotals with coverage, not invented complete totals for unmeasured members.",
            "CPU and I/O totals require the caller's shared measurement window; lifetime CPU is never aggregated.",
            "Kernel cgroup observations cover whole subtrees, can overlap other units, and are separate from member sums and single-process relief credit.",
            "Cgroup cpu.stat values are cumulative; cpu_rates requires two bound reads around the shared window. Neither subtree accounting nor its rates replace process-member sums or authorize group actions.",
            "Cgroup CPU rates may include unobserved or exited members and overlapping subtrees; do not sum them. memory.current is charged memory, not private reclaimable pages.",
            "Terminal subtrees are inferred from observed mux/TTY ancestry, not a multiplexer pane-ID query.",
        ],
        lookup,
    }
}

fn process_usage(
    process: &ProcessRecord,
    activity: Option<&ProcessActivity>,
    comparable_window: bool,
) -> AttributedProcess {
    let sampled = activity.filter(|activity| {
        comparable_window && activity.source == "procfs_window" && activity.requested_window_ms > 0
    });
    let cpu = sampled.filter(|activity| {
        valid_window(activity.cpu_window_seconds) && activity.cpu_error.is_none()
    });
    let io = sampled
        .filter(|activity| valid_window(activity.io_window_seconds) && activity.io_error.is_none());
    let pressure = activity.and_then(|activity| activity.pressure.as_ref());
    let memory = pressure
        .filter(|pressure| pressure.memory_error.is_none())
        .and_then(|pressure| pressure.memory.as_ref());
    let sampled_pressure = sampled.and_then(|activity| activity.pressure.as_ref());
    AttributedProcess {
        identity: AttributionIdentity::from_process(process),
        comm: process.comm.clone(),
        cpu_cores: cpu
            .and_then(|activity| valid_nonnegative(activity.cpu_percent))
            .map(|percent| percent / 100.0),
        rss_bytes: memory.map_or(process.rss_bytes, |memory| memory.rss_bytes),
        swap_bytes: memory.map(|memory| memory.swap_bytes),
        read_bytes_per_second: io
            .and_then(|activity| valid_nonnegative(activity.read_bytes_per_second)),
        write_bytes_per_second: io
            .and_then(|activity| valid_nonnegative(activity.write_bytes_per_second)),
        major_faults_per_second: sampled_pressure
            .filter(|pressure| {
                valid_window(pressure.stat_window_seconds) && pressure.faults_error.is_none()
            })
            .and_then(|pressure| valid_nonnegative(pressure.major_faults_per_second)),
        leader_run_queue_wait_seconds_per_second: sampled_pressure
            .filter(|pressure| {
                valid_window(pressure.scheduler_window_seconds)
                    && pressure.scheduler_error.is_none()
            })
            .and_then(|pressure| valid_nonnegative(pressure.leader_run_queue_wait_percent))
            .map(|percent| percent / 100.0),
        leader_blkio_delay_seconds_per_second: sampled_pressure
            .filter(|pressure| {
                valid_window(pressure.stat_window_seconds) && pressure.blkio_error.is_none()
            })
            .and_then(|pressure| valid_nonnegative(pressure.leader_blkio_delay_percent))
            .map(|percent| percent / 100.0),
    }
}

fn valid_window(seconds: Option<f64>) -> bool {
    seconds.is_some_and(|seconds| seconds.is_finite() && seconds > 0.0)
}

fn aggregate_usage(members: &[&AttributedProcess], cpus: Option<u32>) -> UnitResourceUsage {
    let cpu_cores = ObservedTotal::from_values(members.iter().map(|process| process.cpu_cores));
    let share = |cores: Option<f64>| cores.zip(cpus).map(|(cores, cpus)| cores / f64::from(cpus));
    UnitResourceUsage {
        cpu_capacity_fraction: share(cpu_cores.value),
        observed_cpu_capacity_fraction: share(cpu_cores.observed),
        cpu_cores,
        rss_bytes: ObservedTotal::from_values(
            members.iter().map(|process| Some(process.rss_bytes as f64)),
        ),
        swap_bytes: ObservedTotal::from_values(
            members
                .iter()
                .map(|process| process.swap_bytes.map(|bytes| bytes as f64)),
        ),
        read_bytes_per_second: ObservedTotal::from_values(
            members.iter().map(|process| process.read_bytes_per_second),
        ),
        write_bytes_per_second: ObservedTotal::from_values(
            members.iter().map(|process| process.write_bytes_per_second),
        ),
        major_faults_per_second: ObservedTotal::from_values(
            members
                .iter()
                .map(|process| process.major_faults_per_second),
        ),
        leader_run_queue_wait_seconds_per_second: ObservedTotal::from_values(
            members
                .iter()
                .map(|process| process.leader_run_queue_wait_seconds_per_second),
        ),
        leader_blkio_delay_seconds_per_second: ObservedTotal::from_values(
            members
                .iter()
                .map(|process| process.leader_blkio_delay_seconds_per_second),
        ),
    }
}

fn combined_io(read: Option<f64>, write: Option<f64>) -> Option<f64> {
    match (read, write) {
        (None, None) => None,
        (read, write) => valid_nonnegative(Some(read.unwrap_or(0.0) + write.unwrap_or(0.0))),
    }
}

fn process_rank(process: &AttributedProcess, resource: AttributionResource) -> Option<f64> {
    match resource {
        AttributionResource::Cpu => process.cpu_cores,
        AttributionResource::Memory => {
            Some(process.rss_bytes as f64 + process.swap_bytes.unwrap_or(0) as f64)
        }
        AttributionResource::Io => combined_io(
            process.read_bytes_per_second,
            process.write_bytes_per_second,
        ),
    }
}

fn unit_rank(unit: &ResponsibleUnit, resource: AttributionResource) -> Option<f64> {
    match resource {
        AttributionResource::Cpu => unit.usage.cpu_cores.observed,
        AttributionResource::Memory => combined_io(
            unit.usage.rss_bytes.observed,
            unit.usage.swap_bytes.observed,
        ),
        AttributionResource::Io => combined_io(
            unit.usage.read_bytes_per_second.observed,
            unit.usage.write_bytes_per_second.observed,
        ),
    }
}

fn compare_usage(left: Option<f64>, right: Option<f64>) -> std::cmp::Ordering {
    match (left, right) {
        (Some(left), Some(right)) => right.total_cmp(&left),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => std::cmp::Ordering::Equal,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collect::{ProcessMemoryUsage, ProcessPressureActivity, ProcessState};
    use proptest::prelude::*;
    use pt_common::ProcessId;
    use std::time::Duration;

    const AGENT_SCOPE: &str =
        "/user.slice/user-1000.slice/user@1000.service/app.slice/run-p100-test.scope";

    fn process(pid: u32, ppid: u32, command: &str, ticks: u64) -> ProcessRecord {
        ProcessRecord {
            pid: ProcessId(pid),
            ppid: ProcessId(ppid),
            uid: 1000,
            user: "user".to_string(),
            pgid: Some(pid),
            sid: Some(10),
            start_id: StartId::from_linux("boot", ticks, pid),
            comm: command
                .split_whitespace()
                .next()
                .unwrap_or(command)
                .to_string(),
            cmd: command.to_string(),
            state: ProcessState::Sleeping,
            cpu_percent: 999.0,
            rss_bytes: u64::from(pid) * 1024,
            vsz_bytes: 1 << 30,
            tty: None,
            start_time_unix: 12345,
            elapsed: Duration::from_secs(3600),
            source: "fixture".to_string(),
            container_info: None,
        }
    }

    fn activity(process: &ProcessRecord, cpu: f64) -> ProcessActivity {
        let mut activity =
            ProcessActivity::unavailable(process, Duration::from_millis(500), "fixture");
        activity.source = "procfs_window".to_string();
        activity.cpu_percent = Some(cpu);
        activity.cpu_ticks = Some(1);
        activity.cpu_window_seconds = Some(0.5);
        activity.io_window_seconds = Some(0.5);
        activity.read_bytes_per_second = Some(0.0);
        activity.write_bytes_per_second = Some(4096.0);
        activity.cpu_error = None;
        activity.io_error = None;
        activity.pressure = Some(ProcessPressureActivity {
            memory: Some(ProcessMemoryUsage {
                rss_bytes: process.rss_bytes,
                rss_anon_bytes: process.rss_bytes,
                rss_file_bytes: 0,
                rss_shmem_bytes: 0,
                swap_bytes: 1024,
                threads: 1,
            }),
            stat_window_seconds: Some(0.5),
            major_faults_per_second: Some(2.0),
            scheduler_window_seconds: Some(0.5),
            leader_run_queue_wait_percent: Some(20.0),
            leader_blkio_delay_percent: Some(10.0),
            ..ProcessPressureActivity::default()
        });
        activity
    }

    fn membership(process: &ProcessRecord, path: &str) -> CgroupMembership {
        CgroupMembership {
            pid: process.pid.0,
            start_id: process.start_id.clone(),
            uid: process.uid,
            path: Some(path.to_string()),
            source: "fixture".to_string(),
            unavailable: None,
        }
    }

    fn table(
        processes: &[ProcessRecord],
        activities: &[ProcessActivity],
        groups: &[CgroupMembership],
    ) -> ResponsibleUnitTable {
        attribute_responsible_units(
            processes,
            activities,
            groups,
            Some(8),
            AttributionResource::Cpu,
        )
    }

    fn member_pids(unit: &ResponsibleUnit) -> Vec<u32> {
        unit.members.iter().map(|identity| identity.pid).collect()
    }

    #[test]
    fn agent_scope_aggregates_three_busy_children_once() {
        let processes = vec![
            process(100, 1, "claude", 100),
            process(101, 100, "rustc", 101),
            process(102, 100, "rustc", 102),
            process(103, 100, "rustc", 103),
        ];
        let samples: Vec<_> = processes
            .iter()
            .enumerate()
            .map(|(index, process)| activity(process, if index == 0 { 0.0 } else { 100.0 }))
            .collect();
        let memberships: Vec<_> = processes
            .iter()
            .map(|process| membership(process, AGENT_SCOPE))
            .collect();
        let result = table(&processes, &samples, &memberships);
        assert_eq!(result.units.len(), 1);
        let unit = &result.units[0];
        assert_eq!(unit.kind, ResponsibleUnitKind::TransientScope);
        assert_eq!(member_pids(unit), vec![100, 101, 102, 103]);
        assert_eq!(unit.usage.cpu_cores.value, Some(3.0));
        assert_eq!(unit.usage.cpu_capacity_fraction, Some(3.0 / 8.0));
        assert_eq!(unit.usage.swap_bytes.value, Some(4096.0));
        assert_eq!(unit.usage.write_bytes_per_second.value, Some(16_384.0));
        assert_eq!(unit.top_processes.len(), 3);
        assert!(unit
            .top_processes
            .iter()
            .all(|process| process.identity.pid != 100));
        for process in &processes {
            assert_eq!(result.unit_for(process).unwrap().id, unit.id);
        }
    }

    #[test]
    fn nearest_nested_agent_roots_form_disjoint_units() {
        let processes = vec![
            process(100, 1, "claude", 100),
            process(101, 100, "bash", 101),
            process(102, 101, "codex", 102),
            process(103, 102, "rustc", 103),
            process(104, 101, "cargo", 104),
        ];
        let result = table(&processes, &[], &[]);
        assert_eq!(result.units.len(), 2);
        assert_eq!(
            member_pids(result.unit_for(&processes[0]).unwrap()),
            vec![100, 101, 104]
        );
        assert_eq!(
            member_pids(result.unit_for(&processes[2]).unwrap()),
            vec![102, 103]
        );
        assert!(result
            .units
            .iter()
            .all(|unit| unit.kind == ResponsibleUnitKind::AgentTree));
    }

    #[test]
    fn shared_mux_service_does_not_collapse_distinct_agents_and_terminals() {
        let mut processes = vec![
            process(10, 1, "tmux: server", 10),
            process(11, 10, "bash", 11),
            process(12, 11, "codex", 12),
            process(13, 12, "rustc", 13),
            process(20, 10, "bash", 20),
            process(21, 20, "sleep", 21),
        ];
        processes[1].tty = Some("pts/1".to_string());
        processes[2].tty = Some("pts/1".to_string());
        processes[4].tty = Some("pts/2".to_string());
        let memberships: Vec<_> = processes
            .iter()
            .map(|process| {
                membership(
                    process,
                    "/user.slice/user-1000.slice/user@1000.service/app.slice/tmux.service",
                )
            })
            .collect();
        let result = table(&processes, &[], &memberships);
        assert_eq!(result.units.len(), 4);
        assert_eq!(
            member_pids(result.unit_for(&processes[2]).unwrap()),
            vec![12, 13]
        );
        assert_eq!(
            result.unit_for(&processes[2]).unwrap().kind,
            ResponsibleUnitKind::AgentTree
        );
        assert_eq!(
            member_pids(result.unit_for(&processes[4]).unwrap()),
            vec![20, 21]
        );
        assert_eq!(
            result.unit_for(&processes[4]).unwrap().kind,
            ResponsibleUnitKind::TerminalTree
        );
        assert_eq!(
            member_pids(result.unit_for(&processes[0]).unwrap()),
            vec![10]
        );
    }

    #[test]
    fn birth_ticks_owner_and_cgroup_roots_bound_ancestry() {
        let mut processes = vec![
            process(100, 1, "claude", 200),
            process(101, 100, "rustc", 199),
            process(102, 100, "cargo", 200),
            process(103, 100, "rustc", 201),
        ];
        processes[3].uid = 2000;
        // Coarse Unix times deliberately match; tick ordering must reject PID reuse.
        assert_eq!(processes[0].start_time_unix, processes[1].start_time_unix);
        let result = table(&processes, &[], &[]);
        assert_eq!(
            result.unit_for(&processes[1]).unwrap().kind,
            ResponsibleUnitKind::Process
        );
        assert_eq!(
            result.unit_for(&processes[3]).unwrap().kind,
            ResponsibleUnitKind::Process
        );
        assert_eq!(
            member_pids(result.unit_for(&processes[0]).unwrap()),
            vec![100, 102]
        );
        let memberships = vec![
            membership(&processes[0], "/container/one"),
            membership(&processes[2], "/container/two"),
        ];
        let result = table(&processes, &[], &memberships);
        assert_eq!(
            result.unit_for(&processes[2]).unwrap().kind,
            ResponsibleUnitKind::Process
        );
        assert!(result
            .unit_for(&processes[2])
            .unwrap()
            .unavailable
            .iter()
            .any(|reason| reason.contains("different observed cgroup root")));
    }

    #[test]
    fn cycles_and_duplicate_pid_rows_never_establish_agent_ownership() {
        let processes = vec![
            process(100, 101, "claude", 100),
            process(101, 100, "sleep", 100),
            process(102, 100, "rustc", 102),
        ];
        let result = table(&processes, &[], &[]);
        assert_eq!(result.units.len(), 3);
        assert!(result
            .units
            .iter()
            .all(|unit| unit.kind == ResponsibleUnitKind::Process));
        let duplicate = vec![
            process(100, 1, "claude", 100),
            process(100, 1, "codex", 200),
            process(101, 100, "rustc", 300),
        ];
        let result = table(&duplicate, &[], &[]);
        assert_eq!(result.excluded_duplicate_pids, vec![100]);
        assert_eq!(result.attributed_processes, 1);
        assert!(result.unit_for(&duplicate[0]).is_none());
        assert_eq!(
            result.unit_for(&duplicate[2]).unwrap().kind,
            ResponsibleUnitKind::Process
        );
        assert!(result.units[0]
            .unavailable
            .iter()
            .any(|reason| reason.contains("absent or ambiguous")));
    }

    #[test]
    fn shared_slices_and_root_cgroups_are_not_responsible_units() {
        for path in [
            "/",
            "/user.slice",
            "/system.slice",
            "/user.slice/user-1000.slice/user@1000.service/app.slice",
        ] {
            let processes = vec![process(100, 1, "sleep", 100), process(101, 1, "sleep", 101)];
            let memberships: Vec<_> = processes
                .iter()
                .map(|process| membership(process, path))
                .collect();
            let result = table(&processes, &[], &memberships);
            assert_eq!(result.units.len(), 2, "{path}");
            assert!(result
                .units
                .iter()
                .all(|unit| unit.kind == ResponsibleUnitKind::Process));
        }
    }

    #[test]
    fn partial_activity_exposes_known_subtotals_without_fabricating_totals() {
        let processes = vec![
            process(100, 1, "claude", 100),
            process(101, 100, "rustc", 101),
            process(102, 100, "rustc", 102),
        ];
        let mut samples = vec![
            activity(&processes[0], 0.0),
            activity(&processes[1], 100.0),
            activity(&processes[2], 900.0),
        ];
        samples[1].io_error = Some("I/O permission denied".to_string());
        samples[2].start_id = StartId::from_linux("boot", 999, 102);
        let result = table(&processes, &samples, &[]);
        let usage = &result.units[0].usage;
        assert_eq!(usage.cpu_cores.value, None);
        assert_eq!(usage.cpu_cores.observed, Some(1.0));
        assert_eq!(
            (
                usage.cpu_cores.observed_members,
                usage.cpu_cores.total_members
            ),
            (2, 3)
        );
        assert_eq!(usage.cpu_capacity_fraction, None);
        assert_eq!(usage.observed_cpu_capacity_fraction, Some(0.125));
        assert_eq!(usage.swap_bytes.value, None);
        assert_eq!(usage.swap_bytes.observed, Some(2048.0));
        assert_eq!(usage.write_bytes_per_second.value, None);
        assert_eq!(usage.write_bytes_per_second.observed, Some(4096.0));
        assert_eq!(
            usage.rss_bytes.value,
            Some((100 + 101 + 102) as f64 * 1024.0)
        );
    }

    #[test]
    fn lifetime_and_mixed_window_rates_are_not_aggregated_as_current_cpu() {
        let processes = vec![
            process(100, 1, "claude", 100),
            process(101, 100, "rustc", 101),
        ];
        let mut samples: Vec<_> = processes
            .iter()
            .map(|process| activity(process, 100.0))
            .collect();
        samples[1].requested_window_ms = 1000;
        let result = table(&processes, &samples, &[]);
        assert_eq!(result.units[0].usage.cpu_cores.observed, None);
        assert_eq!(result.sampling_window_ms, None);
        assert!(result
            .unavailable
            .iter()
            .any(|reason| reason.contains("mixed requested")));
        samples[1].requested_window_ms = 500;
        for sample in &mut samples {
            sample.source = "ps_lifetime_fallback".to_string();
        }
        let result = table(&processes, &samples, &[]);
        assert_eq!(result.units[0].usage.cpu_cores.observed, None);
        assert_eq!(result.units[0].usage.cpu_cores.observed_members, 0);
    }

    #[test]
    fn zero_rates_and_missing_capacity_are_distinct_from_unavailable_activity() {
        let processes = vec![
            process(100, 1, "claude", 100),
            process(101, 100, "rustc", 101),
        ];
        let samples: Vec<_> = processes
            .iter()
            .map(|process| activity(process, 0.0))
            .collect();
        let result =
            attribute_responsible_units(&processes, &samples, &[], None, AttributionResource::Cpu);
        assert_eq!(result.units[0].usage.cpu_cores.value, Some(0.0));
        assert_eq!(result.units[0].usage.cpu_capacity_fraction, None);
        let absent = table(&processes, &[], &[]);
        assert_eq!(absent.units[0].usage.cpu_cores.value, None);
        assert_eq!(absent.units[0].usage.cpu_cores.observed, None);
    }

    #[test]
    fn duplicate_activity_invalid_rates_and_replaced_memberships_are_unavailable() {
        let processes = vec![process(100, 1, "sleep", 100), process(101, 1, "sleep", 101)];
        let mut samples = vec![
            activity(&processes[0], 100.0),
            activity(&processes[0], 100.0),
            activity(&processes[1], f64::NAN),
        ];
        let mut stale = membership(&processes[0], AGENT_SCOPE);
        stale.start_id = StartId::from_linux("boot", 999, 100);
        let result = table(&processes, &samples, &[stale]);
        assert!(result
            .units
            .iter()
            .all(|unit| unit.usage.cpu_cores.observed.is_none()));
        assert_eq!(result.cgroup_memberships_observed, 0);
        assert_eq!(
            result.unit_for(&processes[0]).unwrap().kind,
            ResponsibleUnitKind::Process
        );
        for invalid in [-1.0, f64::INFINITY] {
            samples[2].cpu_percent = Some(invalid);
            assert_eq!(
                table(&processes, &samples, &[])
                    .unit_for(&processes[1])
                    .unwrap()
                    .usage
                    .cpu_cores
                    .value,
                None
            );
        }
        let mut replacement = processes[0].clone();
        replacement.start_id = StartId::from_linux("boot", 200, 100);
        assert!(result.unit_for(&replacement).is_none());
        replacement = processes[0].clone();
        replacement.uid += 1;
        assert!(result.unit_for(&replacement).is_none());
    }

    #[test]
    fn cgroup_versions_and_unit_kinds_resolve_without_live_reads() {
        for (path, kind) in [
            (AGENT_SCOPE, ResponsibleUnitKind::TransientScope),
            (
                "/user.slice/user-1000.slice/user@1000.service/app.slice/tmux-spawn-a.scope",
                ResponsibleUnitKind::TransientScope,
            ),
            (
                "/user.slice/user-1000.slice/user@1000.service/app.slice/app-editor.scope",
                ResponsibleUnitKind::TransientScope,
            ),
            (
                "/user.slice/user-1000.slice/user@1000.service/app.slice/dbus.service",
                ResponsibleUnitKind::UserService,
            ),
            (
                "/system.slice/sshd.service/worker",
                ResponsibleUnitKind::SystemService,
            ),
            (
                "/user.slice/user-1000.slice/session-2.scope",
                ResponsibleUnitKind::LoginSession,
            ),
            ("/init.scope", ResponsibleUnitKind::SystemService),
        ] {
            assert_eq!(cgroup_unit(path, 1000).unwrap().kind, kind, "{path}");
        }
        assert_eq!(
            parse_cgroup_membership(&format!("4:cpu:/other\n7:name=systemd:{AGENT_SCOPE}\n"))
                .unwrap(),
            (AGENT_SCOPE.to_string(), "cgroup_v1_systemd")
        );
        assert_eq!(
            parse_cgroup_membership(&format!("7:name=systemd:/old\n0::{AGENT_SCOPE}\n")).unwrap(),
            (AGENT_SCOPE.to_string(), "cgroup_v2")
        );
        assert!(parse_cgroup_membership("4:cpu:/container\n").is_err());
        assert!(parse_cgroup_membership("0::/one\n0::/two\n").is_err());
        for path in [
            "relative.scope",
            "/../run-a.scope",
            "/run-a.scope/../b",
            "/bad\0.scope",
        ] {
            assert!(normalize_cgroup_path(path).is_none());
        }
    }

    #[test]
    fn coarse_equal_births_fall_back_but_observed_macos_tree_can_resolve() {
        let mut processes = vec![
            process(100, 1, "claude", 100),
            process(101, 100, "rustc", 101),
        ];
        processes[0].start_id = StartId::from_macos("unknown", 100, 100);
        processes[1].start_id = StartId::from_macos("unknown", 100, 101);
        assert_eq!(
            table(&processes, &[], &[])
                .unit_for(&processes[1])
                .unwrap()
                .kind,
            ResponsibleUnitKind::Process
        );
        processes[1].start_id = StartId::from_macos("unknown", 101, 101);
        assert_eq!(
            member_pids(table(&processes, &[], &[]).unit_for(&processes[0]).unwrap()),
            vec![100, 101]
        );
    }

    fn write_proc_fixture(root: &Path, process: &ProcessRecord, ticks: u64, owner: u32) {
        let path = root.join(process.pid.0.to_string());
        std::fs::create_dir_all(&path).unwrap();
        let mut fields = vec!["0".to_string(); 20];
        fields[0] = "S".to_string();
        fields[1] = process.ppid.0.to_string();
        fields[19] = ticks.to_string();
        std::fs::write(
            path.join("stat"),
            format!(
                "{} (worker (with parentheses)) {}",
                process.pid.0,
                fields.join(" ")
            ),
        )
        .unwrap();
        std::fs::write(
            path.join("status"),
            format!(
                "Pid:\t{}\nTgid:\t{}\nUid:\t{owner} {owner} {owner} {owner}\n",
                process.pid.0, process.pid.0
            ),
        )
        .unwrap();
        std::fs::write(path.join("cgroup"), format!("0::{AGENT_SCOPE}\n")).unwrap();
    }

    #[test]
    fn injected_proc_collector_binds_placement_to_boot_birth_owner_and_parent() {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path();
        std::fs::create_dir_all(root.join("sys/kernel/random")).unwrap();
        std::fs::write(root.join("sys/kernel/random/boot_id"), "boot\n").unwrap();
        let process = process(100, 1, "sleep", 100);
        write_proc_fixture(root, &process, 100, 1000);
        let observed = collect_cgroup_memberships_from(std::slice::from_ref(&process), root);
        assert_eq!(observed[0].path.as_deref(), Some(AGENT_SCOPE));
        assert_eq!(observed[0].source, "cgroup_v2");
        for (ticks, owner) in [(101, 1000), (100, 2000)] {
            write_proc_fixture(root, &process, ticks, owner);
            let observed = collect_cgroup_memberships_from(std::slice::from_ref(&process), root);
            assert!(observed[0].path.is_none());
            assert!(observed[0]
                .unavailable
                .as_deref()
                .unwrap()
                .contains("identity or parent changed"));
        }
        write_proc_fixture(root, &process, 100, 1000);
        let mut changed_parent = process.clone();
        changed_parent.ppid = ProcessId(999);
        assert!(collect_cgroup_memberships_from(&[changed_parent], root)[0]
            .path
            .is_none());
        std::fs::write(root.join("sys/kernel/random/boot_id"), "other-boot\n").unwrap();
        assert!(
            collect_cgroup_memberships_from(std::slice::from_ref(&process), root)[0]
                .path
                .is_none()
        );
        std::fs::write(root.join("sys/kernel/random/boot_id"), "boot\n").unwrap();
        std::fs::write(root.join("100/status"), "Gid:\t0 0 0 0\n").unwrap();
        assert!(
            collect_cgroup_memberships_from(std::slice::from_ref(&process), root)[0]
                .path
                .is_none()
        );
    }

    #[test]
    fn empty_census_has_no_fabricated_unit_or_usage() {
        let result = table(&[], &[], &[]);
        assert!(result.units.is_empty());
        assert_eq!(result.attributed_processes, 0);
        assert_eq!(result.sampling_window_ms, None);
    }

    #[cfg(target_os = "linux")]
    fn write_memory_scope(
        directory: &Path,
        current: &str,
        high: &str,
        max: &str,
        swap_current: &str,
        swap_max: &str,
    ) {
        std::fs::create_dir_all(directory).unwrap();
        for (name, value) in [
            ("memory.current", current),
            (
                "memory.events.local",
                "low 0\nhigh 0\nmax 0\noom 0\noom_kill 0",
            ),
            ("memory.high", high),
            ("memory.max", max),
            ("memory.swap.current", swap_current),
            ("memory.swap.max", swap_max),
        ] {
            std::fs::write(directory.join(name), format!("{value}\n")).unwrap();
        }
    }

    #[cfg(target_os = "linux")]
    fn telemetry_fixture(processes: &[ProcessRecord]) -> tempfile::TempDir {
        let fixture = tempfile::tempdir().unwrap();
        let proc_root = fixture.path().join("proc");
        let mount_point = fixture.path().join("cgroup");
        let directory = mount_point.join(AGENT_SCOPE.trim_start_matches('/'));
        std::fs::create_dir_all(proc_root.join("sys/kernel/random")).unwrap();
        std::fs::create_dir_all(proc_root.join("self/ns")).unwrap();
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(mount_point.join("cgroup.controllers"), "cpu memory io\n").unwrap();
        for ancestor in Path::new(AGENT_SCOPE)
            .ancestors()
            .filter(|path| *path != Path::new("/"))
        {
            write_memory_scope(
                &mount_point.join(ancestor.strip_prefix("/").unwrap()),
                "1048576",
                "max",
                "max",
                "0",
                "max",
            );
        }
        std::fs::write(proc_root.join("sys/kernel/random/boot_id"), "boot\n").unwrap();
        std::fs::write(proc_root.join("self/ns/cgroup"), "namespace fixture").unwrap();
        std::fs::write(proc_root.join("self/ns/mnt"), "mount namespace fixture").unwrap();
        std::fs::write(
            proc_root.join("self/mountinfo"),
            format!(
                "42 25 0:27 / {} rw - cgroup2 cgroup rw\n",
                mount_point.display()
            ),
        )
        .unwrap();
        for process in processes {
            write_proc_fixture(&proc_root, process, birth(process).unwrap().1, process.uid);
            let namespace = proc_root.join(process.pid.0.to_string()).join("ns");
            std::fs::create_dir_all(&namespace).unwrap();
            std::fs::hard_link(proc_root.join("self/ns/cgroup"), namespace.join("cgroup")).unwrap();
        }
        for (name, value) in [
            ("memory.current", "1048576\n"),
            ("memory.events.local", "high 0\nmax 0\noom 0\noom_kill 0\n"),
            ("memory.peak", "2097152\n"),
            ("memory.swap.current", "0\n"),
            ("cpu.stat", "usage_usec 1500000\nuser_usec 1200000\nsystem_usec 300000\nnr_periods 12\nnr_throttled 2\nthrottled_usec 50\n"),
            ("cpu.pressure", "some avg10=10.50 avg60=8.00 avg300=1.00 total=100000\nfull avg10=2.50 avg60=1.00 avg300=0.50 total=25000\n"),
            ("memory.pressure", "some avg10=0.00 avg60=0.00 avg300=0.00 total=0\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n"),
            ("io.pressure", "some avg10=1.00 avg60=0.50 avg300=0.10 total=12500\n"),
        ] {
            std::fs::write(directory.join(name), value).unwrap();
        }
        fixture
    }

    #[cfg(target_os = "linux")]
    fn telemetry_table(root: &Path, processes: &[ProcessRecord]) -> ResponsibleUnitTable {
        let groups = collect_cgroup_memberships_from(processes, &root.join("proc"));
        table(processes, &[], &groups)
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn exact_process_cgroup_batch_shares_accounting_but_checks_each_incarnation() {
        let processes = [
            process(100, 1, "parent", 100),
            process(200, 100, "child", 200),
        ];
        let fixture = telemetry_fixture(&processes);
        let targets: Vec<_> = processes
            .iter()
            .map(|process| {
                ProcessIdentity::new(process.pid.0, process.start_id.clone(), process.uid)
            })
            .collect();
        let root = fixture.path().join("proc");
        let single_reads = std::cell::Cell::new(0);
        let single = linux_cgroup_usage::collect_targets_from(
            &targets[..1],
            &root,
            |_| {
                single_reads.set(single_reads.get() + 1);
                Ok(())
            },
            256,
            std::time::Duration::from_secs(2),
        );
        let shared_reads = std::cell::Cell::new(0);
        let shared = linux_cgroup_usage::collect_targets_from(
            &targets,
            &root,
            |_| {
                shared_reads.set(shared_reads.get() + 1);
                Ok(())
            },
            256,
            std::time::Duration::from_secs(2),
        );
        assert!(single.complete && shared.complete);
        assert_eq!(single.observations.len(), 1);
        assert_eq!(shared.observations.len(), 2);
        assert_eq!(
            single_reads.get(),
            shared_reads.get(),
            "siblings share pinned accounting reads"
        );
        for (observed, target) in shared.observations.iter().zip(&targets) {
            let witness = &observed.binding.as_ref().unwrap().witness;
            assert_eq!(witness.pid, target.pid.0);
            assert_eq!(witness.start_id, target.start_id);
            assert_eq!(witness.uid, target.uid);
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn exact_process_cgroup_batch_rejects_member_migration_during_shared_reads() {
        let processes = [
            process(100, 1, "parent", 100),
            process(200, 100, "child", 200),
        ];
        let fixture = telemetry_fixture(&processes);
        let root = fixture.path().join("proc");
        let targets: Vec<_> = processes
            .iter()
            .map(|process| {
                ProcessIdentity::new(process.pid.0, process.start_id.clone(), process.uid)
            })
            .collect();
        let changed = std::cell::Cell::new(false);
        let observed = linux_cgroup_usage::collect_targets_from(
            &targets,
            &root,
            |_| {
                if !changed.replace(true) {
                    std::fs::write(root.join("200/cgroup"), "0::/unrelated.scope\n").unwrap();
                }
                Ok(())
            },
            256,
            std::time::Duration::from_secs(2),
        );
        assert!(!observed.complete);
        assert_eq!(observed.omitted_processes, 1);
        assert_eq!(observed.observations.len(), 1);
        assert_eq!(
            observed.observations[0]
                .binding
                .as_ref()
                .unwrap()
                .witness
                .pid,
            100
        );
        assert!(observed
            .unavailable
            .iter()
            .any(|reason| reason.contains("PID 200") && reason.contains("placement changed")));
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn exact_process_cgroup_batch_rejects_reuse_ambiguity_and_exhausted_budgets() {
        let processes = [
            process(100, 1, "parent", 100),
            process(200, 100, "child", 200),
        ];
        let fixture = telemetry_fixture(&processes);
        let root = fixture.path().join("proc");
        let targets: Vec<_> = processes
            .iter()
            .map(|process| {
                ProcessIdentity::new(process.pid.0, process.start_id.clone(), process.uid)
            })
            .collect();
        write_proc_fixture(&root, &processes[1], 201, 1000);
        let observed = linux_cgroup_usage::collect_targets_from(
            &targets,
            &root,
            |_| Ok(()),
            256,
            std::time::Duration::from_secs(2),
        );
        assert!(!observed.complete);
        assert_eq!(observed.observations.len(), 1);
        assert_eq!(
            observed.observations[0]
                .binding
                .as_ref()
                .unwrap()
                .witness
                .pid,
            100
        );
        assert!(observed
            .unavailable
            .iter()
            .any(|reason| reason.contains("birth or owner changed")));
        let duplicates = [targets[0].clone(), targets[0].clone()];
        let observed = linux_cgroup_usage::collect_targets_from(
            &duplicates,
            &root,
            |_| Ok(()),
            256,
            std::time::Duration::from_secs(2),
        );
        assert!(observed.observations.is_empty());
        assert_eq!(observed.omitted_processes, 2);
        for (groups, budget) in [
            (0, std::time::Duration::from_secs(2)),
            (256, std::time::Duration::ZERO),
        ] {
            let observed = linux_cgroup_usage::collect_targets_from(
                &targets,
                &root,
                |_| Ok(()),
                groups,
                budget,
            );
            assert!(observed.observations.is_empty());
            assert!(!observed.complete);
            assert_eq!(observed.omitted_processes, 2);
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn memory_events_come_only_from_the_pinned_local_control() {
        let process = process(100, 1, "worker", 100);
        let fixture = telemetry_fixture(std::slice::from_ref(&process));
        let proc_root = fixture.path().join("proc");
        let leaf = fixture
            .path()
            .join("cgroup")
            .join(AGENT_SCOPE.trim_start_matches('/'));
        std::fs::write(leaf.join("memory.events"), "oom_kill 99\n").unwrap();
        for (contents, expected) in [("high 8\noom_kill 2\n", Some(2)), ("oom_kill n/a\n", None)] {
            std::fs::write(leaf.join("memory.events.local"), contents).unwrap();
            let observed =
                linux_cgroup_usage::collect_pid_from(100, &proc_root, |_| Ok(())).unwrap();
            let headroom = observed.memory_headroom.unwrap();
            let scope = headroom
                .scopes
                .iter()
                .find(|scope| scope.path == AGENT_SCOPE)
                .unwrap();
            assert_eq!(
                scope
                    .memory_events_local
                    .as_ref()
                    .and_then(|counts| counts.get("oom_kill"))
                    .copied(),
                expected,
            );
            assert_eq!(
                scope
                    .unavailable
                    .iter()
                    .any(|reason| reason.starts_with("memory.events.local:")),
                expected.is_none()
            );
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn workload_cgroup_batch_observes_siblings_and_reuses_shared_ancestors() {
        use std::os::unix::fs::MetadataExt;

        let processes = [
            process(100, 1, "daemon", 100),
            process(101, 1, "same-workload", 100),
            process(200, 1, "memory-hog", 200),
        ];
        let fixture = telemetry_fixture(&processes);
        let proc_root = fixture.path().join("proc");
        let sibling_path = "/user.slice/user-1000.slice/sibling.scope";
        std::fs::write(proc_root.join("200/cgroup"), format!("0::{sibling_path}\n")).unwrap();
        let mount = fixture.path().join("cgroup");
        write_memory_scope(
            &mount.join(sibling_path.trim_start_matches('/')),
            "950",
            "900",
            "1000",
            "0",
            "max",
        );
        let parent_inode = std::fs::metadata(mount.join("user.slice/user-1000.slice"))
            .unwrap()
            .ino();
        let parent_reads = std::cell::Cell::new(0);
        let observed = linux_cgroup_usage::collect_pids_from(
            &[100, 101, 100, 200],
            &proc_root,
            |handle| {
                if handle.metadata().unwrap().ino() == parent_inode {
                    parent_reads.set(parent_reads.get() + 1);
                }
                Ok(())
            },
            MAX_CGROUP_SAMPLES,
            MEMORY_CGROUP_BATCH_BUDGET,
        );
        assert!(observed.complete, "{:?}", observed.unavailable);
        assert_eq!(observed.omitted_processes, 0);
        assert_eq!(observed.observations.len(), 2);
        assert_eq!(
            parent_reads.get(),
            1,
            "siblings must share the ancestor observation"
        );
        let witnesses: BTreeSet<_> = observed
            .observations
            .iter()
            .map(|usage| usage.binding.as_ref().unwrap().witness.pid)
            .collect();
        assert_eq!(witnesses, BTreeSet::from([100, 200]));
        let sibling = observed
            .observations
            .iter()
            .find(|usage| usage.binding.as_ref().unwrap().witness.pid == 200)
            .unwrap();
        let scope = sibling
            .memory_headroom
            .as_ref()
            .unwrap()
            .scopes
            .iter()
            .find(|scope| scope.path == sibling_path)
            .unwrap();
        assert_eq!(scope.memory_current_bytes, Some(950));
        assert_eq!(
            scope.memory_high,
            Some(CgroupMemoryLimit::Finite { bytes: 900 })
        );

        // Feed the exact batch result into the production tracker: the sibling
        // limit is visible even though the daemon's own group is unlimited.
        let mut tracker = crate::decision::mem_pressure::CgroupMemoryRiskTracker::default();
        let report = tracker.observe_usage(&observed.observations, std::time::Instant::now());
        assert_eq!(report.observed_controls, 2);
        assert!(!report.automatic_action_authorized);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn workload_cgroup_batch_rechecks_earlier_witnesses_after_later_groups() {
        use std::os::unix::fs::MetadataExt;

        let processes = [
            process(100, 1, "daemon", 100),
            process(200, 1, "workload", 200),
        ];
        let fixture = telemetry_fixture(&processes);
        let proc_root = fixture.path().join("proc");
        let sibling_path = "/user.slice/user-1000.slice/sibling.scope";
        std::fs::write(proc_root.join("200/cgroup"), format!("0::{sibling_path}\n")).unwrap();
        let sibling = fixture
            .path()
            .join("cgroup")
            .join(sibling_path.trim_start_matches('/'));
        write_memory_scope(&sibling, "950", "900", "1000", "0", "max");
        let inode = std::fs::metadata(&sibling).unwrap().ino();
        let changed = std::cell::Cell::new(false);
        let observed = linux_cgroup_usage::collect_pids_from(
            &[100, 200],
            &proc_root,
            |handle| {
                if handle.metadata().unwrap().ino() == inode && !changed.replace(true) {
                    // The first group's readings were already collected. A new
                    // birth at its PID cannot validate those earlier readings.
                    write_proc_fixture(&proc_root, &processes[0], 999, processes[0].uid);
                }
                Ok(())
            },
            MAX_CGROUP_SAMPLES,
            MEMORY_CGROUP_BATCH_BUDGET,
        );
        assert!(changed.get());
        assert!(!observed.complete);
        assert_eq!(observed.observations.len(), 1);
        assert_eq!(
            observed.observations[0]
                .binding
                .as_ref()
                .unwrap()
                .witness
                .pid,
            200
        );
        assert!(observed
            .unavailable
            .iter()
            .any(|reason| reason.contains("identity or cgroup placement changed")));
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn workload_cgroup_batch_keeps_failed_witnesses_unknown_and_tries_other_members() {
        let processes = [
            process(100, 1, "unreadable", 100),
            process(101, 1, "workload", 101),
        ];
        let fixture = telemetry_fixture(&processes);
        let proc_root = fixture.path().join("proc");
        std::fs::write(proc_root.join("100/status"), "Uid: unavailable\n").unwrap();
        let observed = linux_cgroup_usage::collect_pids_from(
            &[100, 101],
            &proc_root,
            |_| Ok(()),
            MAX_CGROUP_SAMPLES,
            MEMORY_CGROUP_BATCH_BUDGET,
        );
        assert!(!observed.complete);
        assert_eq!(observed.observations.len(), 1);
        assert_eq!(
            observed.observations[0]
                .binding
                .as_ref()
                .unwrap()
                .witness
                .pid,
            101
        );
        assert!(observed
            .unavailable
            .iter()
            .any(|reason| reason.starts_with("PID 100:")));

        for (max_groups, budget) in [
            (0, MEMORY_CGROUP_BATCH_BUDGET),
            (2, std::time::Duration::ZERO),
        ] {
            let bounded = linux_cgroup_usage::collect_pids_from(
                &[101],
                &proc_root,
                |_| panic!("exhausted budget must not open a controller"),
                max_groups,
                budget,
            );
            assert!(!bounded.complete);
            assert!(bounded.observations.is_empty());
            assert_eq!(bounded.omitted_processes, 1);
            assert!(bounded.unavailable.iter().any(
                |reason| reason.contains("limit reached") || reason.contains("budget reached")
            ));
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn workload_cgroup_batch_does_not_merge_equal_paths_in_foreign_namespaces() {
        let processes = [
            process(100, 1, "daemon", 100),
            process(101, 1, "container", 101),
        ];
        let fixture = telemetry_fixture(&processes);
        let proc_root = fixture.path().join("proc");
        let namespace = proc_root.join("101/ns/cgroup");
        std::fs::rename(&namespace, namespace.with_extension("previous")).unwrap();
        std::fs::write(&namespace, "different cgroup namespace").unwrap();
        let observed = linux_cgroup_usage::collect_pids_from(
            &[100, 101],
            &proc_root,
            |_| Ok(()),
            MAX_CGROUP_SAMPLES,
            MEMORY_CGROUP_BATCH_BUDGET,
        );
        assert!(
            !observed.complete,
            "an equal relative path is not proof of the same scope"
        );
        assert_eq!(observed.observations.len(), 1);
        assert_eq!(
            observed.observations[0]
                .binding
                .as_ref()
                .unwrap()
                .witness
                .pid,
            100
        );
        assert!(observed
            .unavailable
            .iter()
            .any(|reason| reason.contains("different cgroup namespaces")));
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn single_pid_cgroup_observation_uses_live_identity_and_ancestor_usage() {
        let process = process(100, 1, "worker", 100);
        let fixture = telemetry_fixture(std::slice::from_ref(&process));
        let proc_root = fixture.path().join("proc");
        // The caller supplies only the PID, not this earlier fixture identity.
        write_proc_fixture(&proc_root, &process, 777, 2000);
        let mount = fixture.path().join("cgroup");
        let leaf = mount.join(AGENT_SCOPE.trim_start_matches('/'));
        write_memory_scope(&leaf, "100", "max", "10000", "0", "max");
        let parent_path = "/user.slice/user-1000.slice";
        write_memory_scope(
            &mount.join(parent_path.trim_start_matches('/')),
            "950",
            "900",
            "1000",
            "0",
            "max",
        );
        let observed = linux_cgroup_usage::collect_pid_from(100, &proc_root, |_| Ok(())).unwrap();
        assert!(observed.available);
        assert_eq!(observed.path, AGENT_SCOPE);
        assert_eq!(observed.memory_current_bytes, Some(100));
        assert_eq!(observed.memory_swap_current_bytes, Some(0));
        let binding = observed.binding.as_ref().unwrap();
        assert_eq!(binding.witness.pid, 100);
        assert_eq!(binding.witness.uid, 2000);
        assert_eq!(
            binding.witness.start_id,
            StartId::from_linux("boot", 777, 100)
        );
        let headroom = observed.memory_headroom.as_ref().unwrap();
        assert!(headroom.hierarchy_complete && headroom.max_complete);
        let constraint = headroom.tightest_max.as_ref().unwrap();
        assert_eq!(constraint.path, parent_path);
        assert_eq!(constraint.current_bytes, 950);
        assert_eq!(constraint.headroom_bytes, 50);
        assert!(observed.observed_at_ms.is_some());
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn single_pid_cgroup_observation_preserves_partial_memory_evidence() {
        let processes = vec![process(100, 1, "worker", 100)];
        let fixture = telemetry_fixture(&processes);
        let proc_root = fixture.path().join("proc");
        let mount = fixture.path().join("cgroup");
        let leaf = mount.join(AGENT_SCOPE.trim_start_matches('/'));
        std::fs::write(leaf.join("memory.current"), "not a counter\n").unwrap();
        let parent = mount.join("user.slice/user-1000.slice");
        write_memory_scope(&parent, "950", "max", "1000", "0", "max");
        let observed = linux_cgroup_usage::collect_pid_from(100, &proc_root, |_| Ok(())).unwrap();
        assert!(observed.available);
        assert_eq!(observed.memory_current_bytes, None);
        assert_eq!(observed.memory_swap_current_bytes, Some(0));
        let headroom = observed.memory_headroom.as_ref().unwrap();
        assert_eq!(headroom.scopes[0].memory_current_bytes, None);
        assert!(headroom.scopes[0]
            .unavailable
            .iter()
            .any(|reason| reason.starts_with("memory.current:")));
        let warnings = headroom.observed_limit_warnings();
        assert_eq!(warnings.len(), 1);
        assert_eq!(warnings[0].path, "/user.slice/user-1000.slice");
        assert_eq!(warnings[0].headroom_bytes, 50);

        std::fs::write(parent.join("memory.max"), "unreadable limit\n").unwrap();
        let observed = linux_cgroup_usage::collect_pid_from(100, &proc_root, |_| Ok(())).unwrap();
        let headroom = observed.memory_headroom.as_ref().unwrap();
        assert!(!headroom.max_complete);
        assert!(headroom.tightest_max.is_none());
        assert!(headroom
            .scopes
            .iter()
            .any(|scope| scope.memory_max.is_none()));
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn single_pid_cgroup_observation_rejects_changes_after_identity_binding() {
        for change in [
            "birth",
            "owner",
            "effective_owner",
            "parent",
            "placement",
            "boot",
            "process_namespace",
            "reader_mount_namespace",
            "reader_cgroup_namespace",
            "mount_mapping",
            "directory",
        ] {
            let process = process(100, 1, "worker", 100);
            let fixture = telemetry_fixture(std::slice::from_ref(&process));
            let proc_root = fixture.path().join("proc");
            let directory = fixture
                .path()
                .join("cgroup")
                .join(AGENT_SCOPE.trim_start_matches('/'));
            let changed = std::cell::Cell::new(false);
            let observed = linux_cgroup_usage::collect_pid_from(100, &proc_root, |_| {
                if changed.replace(true) {
                    return Ok(());
                }
                match change {
                    "birth" => write_proc_fixture(&proc_root, &process, 101, 1000),
                    "owner" => write_proc_fixture(&proc_root, &process, 100, 2000),
                    "effective_owner" => {
                        std::fs::write(proc_root.join("100/status"), "Uid:\t1000 2000 1000 1000\n")
                            .unwrap()
                    }
                    "parent" => {
                        let mut reparented = process.clone();
                        reparented.ppid = ProcessId(2);
                        write_proc_fixture(&proc_root, &reparented, 100, 1000);
                    }
                    "placement" => {
                        std::fs::write(proc_root.join("100/cgroup"), "0::/other.scope\n").unwrap();
                    }
                    "boot" => {
                        std::fs::write(proc_root.join("sys/kernel/random/boot_id"), "new-boot\n")
                            .unwrap();
                    }
                    "process_namespace" | "reader_mount_namespace" | "reader_cgroup_namespace" => {
                        let path = proc_root.join(match change {
                            "process_namespace" => "100/ns/cgroup",
                            "reader_mount_namespace" => "self/ns/mnt",
                            _ => "self/ns/cgroup",
                        });
                        std::fs::rename(&path, path.with_extension("previous")).unwrap();
                        std::fs::write(path, "replacement namespace").unwrap();
                    }
                    "mount_mapping" => {
                        std::fs::write(
                            proc_root.join("self/mountinfo"),
                            format!(
                                "42 25 0:27 / {} rw - cgroup2 cgroup rw\n",
                                fixture.path().join("replacement-mount").display()
                            ),
                        )
                        .unwrap();
                    }
                    "directory" => {
                        std::fs::rename(&directory, directory.with_extension("previous")).unwrap();
                        std::fs::create_dir(&directory).unwrap();
                        std::fs::write(directory.join("memory.current"), "999\n").unwrap();
                    }
                    _ => unreachable!(),
                }
                Ok(())
            });
            assert!(changed.get(), "{change}: initial witness was not accepted");
            assert!(observed.is_err(), "{change}: changed evidence was accepted");
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn single_pid_cgroup_observation_bounds_identity_and_rejects_unbound_paths() {
        let process = process(100, 1, "worker", 100);
        let fixture = telemetry_fixture(std::slice::from_ref(&process));
        let proc_root = fixture.path().join("proc");
        for pid in [0, 999] {
            assert!(linux_cgroup_usage::collect_pid_from(pid, &proc_root, |_| Ok(())).is_err());
        }
        let error = linux_cgroup_usage::collect_pid_from(
            100,
            &proc_root,
            linux_cgroup_usage::verify_filesystem,
        )
        .unwrap_err();
        assert!(error.contains("not a cgroup-v2 filesystem"));

        for content in [
            "7:name=systemd:/user.slice\n",
            "0::/../../unbound\n",
            "0::/one.scope\n0::/other.scope\n",
        ] {
            std::fs::write(proc_root.join("100/cgroup"), content).unwrap();
            let opened = std::cell::Cell::new(false);
            let observed = linux_cgroup_usage::collect_pid_from(100, &proc_root, |_| {
                opened.set(true);
                Ok(())
            });
            assert!(observed.is_err(), "{content}");
            assert!(!opened.get(), "invalid membership must not open a cgroup");
        }
        for filename in ["stat", "status"] {
            write_proc_fixture(&proc_root, &process, 100, 1000);
            std::fs::write(proc_root.join("100").join(filename), "x".repeat(65_537)).unwrap();
            let opened = std::cell::Cell::new(false);
            let error = linux_cgroup_usage::collect_pid_from(100, &proc_root, |_| {
                opened.set(true);
                Ok(())
            })
            .unwrap_err();
            assert!(
                error.contains("observation size limit"),
                "{filename}: {error}"
            );
            assert!(!opened.get(), "oversized identity must not open a cgroup");
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn single_pid_cgroup_observation_invalidates_a_replaced_ancestor() {
        use std::os::unix::fs::MetadataExt;

        let processes = vec![process(100, 1, "worker", 100)];
        let fixture = telemetry_fixture(&processes);
        let directory = fixture
            .path()
            .join("cgroup")
            .join(AGENT_SCOPE.trim_start_matches('/'));
        let parent = directory.parent().unwrap();
        let grandparent_inode = std::fs::metadata(parent.parent().unwrap()).unwrap().ino();
        let leaf_inode = std::fs::metadata(&directory).unwrap().ino();
        write_memory_scope(parent, "950", "900", "1000", "0", "max");
        let replaced = std::cell::Cell::new(false);
        let observed =
            linux_cgroup_usage::collect_pid_from(100, &fixture.path().join("proc"), |handle| {
                if handle.metadata().unwrap().ino() == grandparent_inode && !replaced.replace(true)
                {
                    let previous = parent.with_extension("previous");
                    std::fs::rename(parent, &previous).unwrap();
                    std::fs::create_dir(parent).unwrap();
                    std::fs::rename(previous.join(directory.file_name().unwrap()), &directory)
                        .unwrap();
                    write_memory_scope(parent, "0", "max", "max", "0", "max");
                }
                Ok(())
            })
            .unwrap();
        assert!(replaced.get());
        assert_eq!(std::fs::metadata(&directory).unwrap().ino(), leaf_inode);
        assert!(observed.available);
        assert_eq!(observed.memory_current_bytes, Some(1_048_576));
        let headroom = observed.memory_headroom.as_ref().unwrap();
        assert!(headroom.scopes.is_empty());
        assert!(!headroom.hierarchy_complete && !headroom.max_complete);
        assert!(headroom.tightest_max.is_none());
        assert!(headroom
            .unavailable
            .iter()
            .any(|reason| reason.contains("hierarchy changed")));
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn memory_headroom_uses_each_ancestors_own_usage_and_keeps_root_semantics() {
        let processes = vec![process(100, 1, "worker", 100)];
        let fixture = telemetry_fixture(&processes);
        let mount = fixture.path().join("cgroup");
        write_memory_scope(
            &mount.join(AGENT_SCOPE.trim_start_matches('/')),
            "100",
            "10000",
            "10000",
            "0",
            "max",
        );
        let parent_path = "/user.slice/user-1000.slice";
        write_memory_scope(
            &mount.join(parent_path.trim_start_matches('/')),
            "950",
            "900",
            "1000",
            "90",
            "100",
        );
        let mut observed = telemetry_table(fixture.path(), &processes);
        linux_cgroup_usage::collect_from(
            &mut observed,
            &processes,
            &fixture.path().join("proc"),
            |_| Ok(()),
        );
        let headroom = observed.units[0]
            .cgroup_usage
            .as_ref()
            .unwrap()
            .memory_headroom
            .as_ref()
            .unwrap();
        assert!(headroom.hierarchy_complete);
        assert!(headroom.high_complete && headroom.max_complete && headroom.swap_complete);
        assert!(headroom.unavailable.is_empty());
        assert!(headroom
            .scopes
            .iter()
            .all(|scope| scope.path != "/" && scope.unavailable.is_empty()));
        let high = headroom.tightest_high.as_ref().unwrap();
        assert_eq!(
            (
                &*high.path,
                high.current_bytes,
                high.limit_bytes,
                high.headroom_bytes
            ),
            (parent_path, 950, 900, 0)
        );
        let max = headroom.tightest_max.as_ref().unwrap();
        assert_eq!(
            (
                &*max.path,
                max.current_bytes,
                max.limit_bytes,
                max.headroom_bytes
            ),
            (parent_path, 950, 1000, 50),
            "the leaf's 100 bytes cannot be subtracted from the parent's 1000-byte limit"
        );
        assert_eq!(headroom.tightest_swap.as_ref().unwrap().headroom_bytes, 10);
        let warnings = headroom.observed_limit_warnings();
        assert_eq!(warnings.len(), 3);
        assert!(warnings.iter().all(|warning| warning.path == parent_path
            && warning.hierarchy_complete
            && warning.directory_inode > 0));
        assert!(
            warnings
                .iter()
                .find(|warning| warning.control == "memory.high")
                .unwrap()
                .at_or_above_limit
        );
        assert!(
            !warnings
                .iter()
                .find(|warning| warning.control == "memory.max")
                .unwrap()
                .at_or_above_limit
        );
        let json = serde_json::to_value(headroom).unwrap();
        assert_eq!(
            json["scopes"][0]["memory_high"],
            serde_json::json!({"kind":"finite","bytes":10000})
        );
        assert!(
            json.get("observation_paths").is_none(),
            "private fd binding paths are not report data"
        );
    }

    #[test]
    fn memory_limit_warnings_are_bounded_overflow_safe_and_do_not_alarm_on_disabled_swap() {
        for (current, limit, expected) in [
            (0, 0, false),
            (1, 0, true),
            (89, 100, false),
            (90, 100, true),
            (4, 5, false),
            (5, 5, true),
            (u64::MAX, u64::MAX, true),
            (u64::MAX - u64::MAX / 10 - 1, u64::MAX, false),
            (u64::MAX - u64::MAX / 10, u64::MAX, true),
        ] {
            let mut headroom = CgroupMemoryHeadroom::default();
            let scope = CgroupMemoryScope {
                path: "/scope".into(),
                directory_device: 1,
                directory_inode: 2,
                memory_current_bytes: None,
                memory_events_local: None,
                memory_high: None,
                memory_max: None,
                swap_current_bytes: Some(current),
                swap_max: Some(CgroupMemoryLimit::Finite { bytes: limit }),
                high_headroom_bytes: None,
                max_headroom_bytes: None,
                swap_headroom_bytes: Some(limit.saturating_sub(current)),
                unavailable: Vec::new(),
            };
            headroom.scopes = vec![scope; MAX_MEMORY_HIERARCHY_DEPTH + 4];
            let warnings = headroom.observed_limit_warnings();
            assert_eq!(
                warnings.len(),
                if expected {
                    MAX_MEMORY_HIERARCHY_DEPTH
                } else {
                    0
                },
                "current={current}, limit={limit}"
            );
            for warning in warnings {
                assert_eq!(warning.control, "memory.swap.max");
                assert_eq!(warning.headroom_bytes, limit.saturating_sub(current));
                assert_eq!(warning.at_or_above_limit, current >= limit);
                assert!(
                    !warning.hierarchy_complete,
                    "a known warning does not certify hidden ancestors"
                );
            }
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn memory_limits_distinguish_unlimited_invalid_and_missing_usage() {
        let processes = vec![process(100, 1, "worker", 100)];
        let fixture = telemetry_fixture(&processes);
        let directory = fixture
            .path()
            .join("cgroup")
            .join(AGENT_SCOPE.trim_start_matches('/'));
        for invalid in ["", "-1", "+1", "1 2", "1G", "18446744073709551616"] {
            std::fs::write(directory.join("memory.high"), invalid).unwrap();
            let mut observed = telemetry_table(fixture.path(), &processes);
            linux_cgroup_usage::collect_from(
                &mut observed,
                &processes,
                &fixture.path().join("proc"),
                |_| Ok(()),
            );
            let headroom = observed.units[0]
                .cgroup_usage
                .as_ref()
                .unwrap()
                .memory_headroom
                .as_ref()
                .unwrap();
            assert!(headroom.hierarchy_complete);
            assert!(!headroom.high_complete);
            assert!(headroom.max_complete && headroom.swap_complete);
            assert!(headroom.tightest_high.is_none() && headroom.tightest_max.is_none());
            assert_eq!(headroom.scopes[0].memory_high, None, "{invalid:?}");
            assert_eq!(
                headroom.scopes[0].memory_max,
                Some(CgroupMemoryLimit::Unlimited)
            );
            assert!(headroom.scopes[0]
                .unavailable
                .iter()
                .any(|reason| reason.starts_with("memory.high:")));
            assert!(headroom.observed_limit_warnings().is_empty());
        }
        std::fs::write(directory.join("memory.high"), "max\n").unwrap();
        let parent = directory.parent().unwrap();
        std::fs::write(parent.join("memory.max"), "1000\n").unwrap();
        std::fs::rename(
            parent.join("memory.current"),
            parent.join("saved-memory.current"),
        )
        .unwrap();
        let mut observed = telemetry_table(fixture.path(), &processes);
        linux_cgroup_usage::collect_from(
            &mut observed,
            &processes,
            &fixture.path().join("proc"),
            |_| Ok(()),
        );
        let headroom = observed.units[0]
            .cgroup_usage
            .as_ref()
            .unwrap()
            .memory_headroom
            .as_ref()
            .unwrap();
        assert!(headroom.hierarchy_complete && headroom.high_complete);
        assert!(!headroom.max_complete);
        assert!(
            headroom.tightest_max.is_none(),
            "missing parent usage is never measured zero"
        );
        let parent = headroom
            .scopes
            .iter()
            .find(|scope| scope.path.ends_with("app.slice"))
            .unwrap();
        assert_eq!(parent.memory_current_bytes, None);
        assert_eq!(parent.max_headroom_bytes, None);
        assert!(headroom.observed_limit_warnings().is_empty());
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn hidden_mount_and_namespace_ancestors_keep_headroom_unknown_but_preserve_observed_warnings() {
        let processes = vec![process(100, 1, "worker", 100)];
        for subtree_mount in [true, false] {
            let fixture = telemetry_fixture(&processes);
            let proc_root = fixture.path().join("proc");
            let cgroup_root = fixture.path().join("cgroup");
            let (visible_root, mount_root) = if subtree_mount {
                (cgroup_root.join("user.slice"), "/user.slice")
            } else {
                (cgroup_root.clone(), "/")
            };
            // A namespaced '/' retains the non-root memory interfaces.
            write_memory_scope(&visible_root, "950", "max", "1000", "0", "max");
            std::fs::write(
                proc_root.join("self/mountinfo"),
                format!(
                    "42 25 0:27 {mount_root} {} rw - cgroup2 cgroup rw\n",
                    visible_root.display(),
                ),
            )
            .unwrap();
            let mut observed = telemetry_table(fixture.path(), &processes);
            linux_cgroup_usage::collect_from(&mut observed, &processes, &proc_root, |_| Ok(()));
            let headroom = observed.units[0]
                .cgroup_usage
                .as_ref()
                .unwrap()
                .memory_headroom
                .as_ref()
                .unwrap();
            assert!(!headroom.hierarchy_complete, "{mount_root}");
            assert!(!headroom.high_complete && !headroom.max_complete && !headroom.swap_complete);
            assert!(headroom.tightest_max.is_none());
            let warnings = headroom.observed_limit_warnings();
            assert_eq!(warnings.len(), 1);
            assert_eq!(warnings[0].path, mount_root);
            assert_eq!(warnings[0].headroom_bytes, 50);
            assert!(!warnings[0].hierarchy_complete);
            assert!(headroom
                .unavailable
                .iter()
                .any(|reason| reason.contains("hidden")));
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn replaced_ancestor_invalidates_headroom_even_when_the_leaf_identity_survives() {
        use std::os::unix::fs::MetadataExt;

        let processes = vec![process(100, 1, "worker", 100)];
        let fixture = telemetry_fixture(&processes);
        let directory = fixture
            .path()
            .join("cgroup")
            .join(AGENT_SCOPE.trim_start_matches('/'));
        let parent = directory.parent().unwrap();
        let grandparent_inode = std::fs::metadata(parent.parent().unwrap()).unwrap().ino();
        let leaf_inode = std::fs::metadata(&directory).unwrap().ino();
        write_memory_scope(parent, "950", "900", "1000", "0", "max");
        let replaced = std::cell::Cell::new(false);
        let mut observed = telemetry_table(fixture.path(), &processes);
        linux_cgroup_usage::collect_from(
            &mut observed,
            &processes,
            &fixture.path().join("proc"),
            |handle| {
                // The parent was already sampled. Replace it while moving the
                // same leaf inode back under its original pathname.
                if handle.metadata().unwrap().ino() == grandparent_inode && !replaced.replace(true)
                {
                    let previous = parent.with_extension("previous");
                    std::fs::rename(parent, &previous).unwrap();
                    std::fs::create_dir(parent).unwrap();
                    std::fs::rename(previous.join(directory.file_name().unwrap()), &directory)
                        .unwrap();
                    write_memory_scope(parent, "0", "max", "max", "0", "max");
                }
                Ok(())
            },
        );
        assert!(replaced.get());
        assert_eq!(std::fs::metadata(&directory).unwrap().ino(), leaf_inode);
        let usage = observed.units[0].cgroup_usage.as_ref().unwrap();
        assert!(
            usage.available,
            "the unchanged leaf accounting remains bound"
        );
        assert_eq!(usage.memory_current_bytes, Some(1_048_576));
        let headroom = usage.memory_headroom.as_ref().unwrap();
        assert!(!headroom.hierarchy_complete && !headroom.max_complete);
        assert!(headroom.scopes.is_empty() && headroom.tightest_max.is_none());
        assert!(headroom.observed_limit_warnings().is_empty());
        assert!(headroom
            .unavailable
            .iter()
            .any(|reason| reason.contains("hierarchy changed")));
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn memory_hierarchy_sampling_limits_keep_partial_evidence_explicit() {
        let processes = vec![process(100, 1, "worker", 100)];
        let fixture = telemetry_fixture(&processes);
        let directory = fixture
            .path()
            .join("cgroup")
            .join(AGENT_SCOPE.trim_start_matches('/'));
        write_memory_scope(&directory, "950", "max", "1000", "0", "max");
        for budget in [0, 2] {
            let mut observed = telemetry_table(fixture.path(), &processes);
            let verified = std::cell::Cell::new(0);
            linux_cgroup_usage::collect_from_with_memory_limit(
                &mut observed,
                &processes,
                &fixture.path().join("proc"),
                |_| {
                    verified.set(verified.get() + 1);
                    Ok(())
                },
                budget,
            );
            let usage = observed.units[0].cgroup_usage.as_ref().unwrap();
            assert!(usage.available);
            let headroom = usage.memory_headroom.as_ref().unwrap();
            assert_eq!(headroom.scopes.len(), budget);
            // The leaf is opened once for existing accounting, even at a zero
            // headroom budget; additional observations use pinned ancestors.
            assert_eq!(verified.get(), budget.max(1));
            assert!(!headroom.hierarchy_complete && !headroom.max_complete);
            assert!(headroom.tightest_max.is_none());
            assert!(headroom
                .unavailable
                .iter()
                .any(|reason| reason.contains("directory observation limit")));
            assert_eq!(
                headroom.observed_limit_warnings().len(),
                usize::from(budget > 0)
            );
        }

        let proc_root = fixture.path().join("proc");
        let deep_path = format!(
            "/user.slice/{}/run-worker.scope",
            vec!["nested.slice"; MAX_MEMORY_HIERARCHY_DEPTH].join("/")
        );
        let mount_point = fixture.path().join("cgroup");
        for ancestor in Path::new(&deep_path)
            .ancestors()
            .filter(|path| *path != Path::new("/"))
        {
            write_memory_scope(
                &mount_point.join(ancestor.strip_prefix("/").unwrap()),
                "0",
                "max",
                "max",
                "0",
                "max",
            );
        }
        std::fs::write(proc_root.join("100/cgroup"), format!("0::{deep_path}\n")).unwrap();
        let mut observed = telemetry_table(fixture.path(), &processes);
        linux_cgroup_usage::collect_from(&mut observed, &processes, &proc_root, |_| Ok(()));
        let headroom = observed.units[0]
            .cgroup_usage
            .as_ref()
            .unwrap()
            .memory_headroom
            .as_ref()
            .unwrap();
        assert_eq!(headroom.scopes.len(), MAX_MEMORY_HIERARCHY_DEPTH);
        assert!(!headroom.hierarchy_complete && headroom.tightest_max.is_none());
        assert!(headroom
            .unavailable
            .iter()
            .any(|reason| reason.contains("depth limit")));

        let verified = std::cell::Cell::new(0);
        let observed = linux_cgroup_usage::collect_pid_from(100, &proc_root, |_| {
            verified.set(verified.get() + 1);
            Ok(())
        })
        .unwrap();
        let headroom = observed.memory_headroom.as_ref().unwrap();
        assert_eq!(headroom.scopes.len(), MAX_MEMORY_HIERARCHY_DEPTH);
        assert_eq!(verified.get(), MAX_MEMORY_HIERARCHY_DEPTH);
        assert!(!headroom.hierarchy_complete && headroom.tightest_max.is_none());
        assert!(headroom
            .unavailable
            .iter()
            .any(|reason| reason.contains("depth limit")));
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn cgroup_kernel_accounting_is_separate_from_member_totals_and_preserves_zero() {
        let processes = vec![
            process(100, 1, "worker", 100),
            process(101, 100, "child", 101),
        ];
        let fixture = telemetry_fixture(&processes);
        let mut observed = telemetry_table(fixture.path(), &processes);
        linux_cgroup_usage::collect_from(
            &mut observed,
            &processes,
            &fixture.path().join("proc"),
            |_| Ok(()),
        );
        assert_eq!(observed.units.len(), 1);
        let unit = &observed.units[0];
        assert_eq!(unit.usage.rss_bytes.value, Some(201.0 * 1024.0));
        assert_eq!(unit.usage.cpu_cores.value, None);
        let kernel = unit.cgroup_usage.as_ref().unwrap();
        assert!(kernel.available);
        assert_eq!(kernel.scope, "cgroup_subtree");
        assert_eq!(kernel.memory_current_bytes, Some(1_048_576));
        assert_eq!(kernel.memory_peak_bytes, Some(2_097_152));
        assert_eq!(kernel.memory_swap_current_bytes, Some(0));
        assert_eq!(kernel.cpu_stat.as_ref().unwrap().usage_usec, 1_500_000);
        assert_eq!(kernel.cpu_stat.as_ref().unwrap().nr_throttled, Some(2));
        assert_eq!(kernel.cpu_pressure.unwrap().some.unwrap().avg10, 10.5);
        assert_eq!(kernel.cpu_pressure.unwrap().full.unwrap().total_us, 25_000);
        assert_eq!(kernel.memory_pressure.unwrap().some.unwrap().total_us, 0);
        assert_eq!(kernel.io_pressure.unwrap().full, None);
        assert!(kernel
            .unavailable
            .iter()
            .any(|reason| reason.contains("io.pressure: full stall")));
        assert_eq!(kernel.binding.as_ref().unwrap().witness.pid, 100);
        assert_eq!(kernel.binding.as_ref().unwrap().boot_id, "boot");
        assert!(kernel.observed_at_ms.is_some());
        let serialized = serde_json::to_value(unit).unwrap();
        assert_eq!(serialized["cgroup_usage"]["memory_swap_current_bytes"], 0);
        assert!(serialized["cgroup_usage"].get("cpu_cores").is_none());
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn shared_cgroup_is_read_once_without_combining_owner_specific_member_totals() {
        use std::os::unix::fs::MetadataExt;

        let mut processes = vec![
            process(100, 1, "worker", 100),
            process(101, 1, "worker", 101),
        ];
        processes[1].uid = 2000;
        let fixture = telemetry_fixture(&processes);
        let mut observed = telemetry_table(fixture.path(), &processes);
        assert_eq!(observed.units.len(), 2);
        let reads = std::cell::RefCell::new(BTreeSet::new());
        linux_cgroup_usage::collect_from(
            &mut observed,
            &processes,
            &fixture.path().join("proc"),
            |handle| {
                let metadata = handle.metadata().unwrap();
                assert!(
                    reads.borrow_mut().insert((metadata.dev(), metadata.ino())),
                    "a physical scope must not be sampled again for another owner"
                );
                Ok(())
            },
        );
        assert_eq!(
            reads.borrow().len(),
            Path::new(AGENT_SCOPE).ancestors().count(),
            "one shared subtree and its ancestor chain must each be sampled once"
        );
        for unit in &observed.units {
            assert_eq!(unit.member_count, 1);
            let kernel = unit.cgroup_usage.as_ref().unwrap();
            assert_eq!(kernel.scope, "cgroup_subtree");
            assert_eq!(kernel.memory_current_bytes, Some(1_048_576));
            assert_ne!(unit.usage.rss_bytes.value, Some(1_048_576.0));
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn malformed_or_missing_cgroup_metrics_stay_unknown_without_losing_valid_sensors() {
        let processes = vec![process(100, 1, "worker", 100)];
        let fixture = telemetry_fixture(&processes);
        let directory = fixture
            .path()
            .join("cgroup")
            .join(AGENT_SCOPE.trim_start_matches('/'));
        std::fs::write(directory.join("memory.current"), "max\n").unwrap();
        std::fs::write(directory.join("cpu.stat"), "usage_usec 2\nusage_usec 3\n").unwrap();
        std::fs::write(
            directory.join("cpu.pressure"),
            "some avg10=NaN avg60=0 avg300=0 total=0\n",
        )
        .unwrap();
        std::fs::rename(
            directory.join("io.pressure"),
            directory.join("saved-io.pressure"),
        )
        .unwrap();
        let mut observed = telemetry_table(fixture.path(), &processes);
        linux_cgroup_usage::collect_from(
            &mut observed,
            &processes,
            &fixture.path().join("proc"),
            |_| Ok(()),
        );
        let kernel = observed.units[0].cgroup_usage.as_ref().unwrap();
        assert!(kernel.available, "known memory sensors remain useful");
        assert_eq!(kernel.memory_current_bytes, None);
        assert_eq!(kernel.memory_peak_bytes, Some(2_097_152));
        assert_eq!(kernel.memory_swap_current_bytes, Some(0));
        assert!(kernel.cpu_stat.is_none());
        assert!(kernel.cpu_pressure.is_none());
        assert!(kernel.io_pressure.is_none());
        assert!(kernel.memory_pressure.is_some());
        for name in ["memory.current", "cpu.stat", "cpu.pressure", "io.pressure"] {
            assert!(
                kernel
                    .unavailable
                    .iter()
                    .any(|reason| reason.starts_with(name)),
                "{name}"
            );
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn cgroup_telemetry_refuses_reuse_owner_parent_placement_boot_and_namespace_changes() {
        let processes = vec![process(100, 1, "worker", 100)];
        for change in [
            "birth",
            "owner",
            "parent",
            "placement",
            "boot",
            "namespace",
            "v1",
        ] {
            let fixture = telemetry_fixture(&processes);
            let proc_root = fixture.path().join("proc");
            let mut observed = telemetry_table(fixture.path(), &processes);
            match change {
                "birth" => write_proc_fixture(&proc_root, &processes[0], 101, 1000),
                "owner" => write_proc_fixture(&proc_root, &processes[0], 100, 2000),
                "parent" => {
                    let mut replacement = processes[0].clone();
                    replacement.ppid = ProcessId(2);
                    write_proc_fixture(&proc_root, &replacement, 100, 1000);
                }
                "placement" => {
                    std::fs::write(proc_root.join("100/cgroup"), "0::/other.scope\n").unwrap()
                }
                "boot" => {
                    std::fs::write(proc_root.join("sys/kernel/random/boot_id"), "other-boot\n")
                        .unwrap()
                }
                "namespace" => {
                    let ns = proc_root.join("100/ns/cgroup");
                    std::fs::rename(&ns, ns.with_extension("previous")).unwrap();
                    std::fs::write(ns, "different namespace").unwrap();
                }
                "v1" => std::fs::write(
                    proc_root.join("100/cgroup"),
                    format!("7:name=systemd:{AGENT_SCOPE}\n"),
                )
                .unwrap(),
                _ => unreachable!(),
            }
            linux_cgroup_usage::collect_from(&mut observed, &processes, &proc_root, |_| Ok(()));
            let kernel = observed.units[0].cgroup_usage.as_ref().unwrap();
            assert!(!kernel.available, "{change}");
            assert!(kernel.binding.is_none(), "{change}");
            assert_eq!(kernel.memory_current_bytes, None, "{change}");
            assert!(!kernel.unavailable.is_empty(), "{change}");
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn replacing_the_pinned_cgroup_directory_cannot_relabel_old_measurements() {
        let processes = vec![process(100, 1, "worker", 100)];
        let fixture = telemetry_fixture(&processes);
        let directory = fixture
            .path()
            .join("cgroup")
            .join(AGENT_SCOPE.trim_start_matches('/'));
        let mut observed = telemetry_table(fixture.path(), &processes);
        linux_cgroup_usage::collect_from(
            &mut observed,
            &processes,
            &fixture.path().join("proc"),
            |_| {
                std::fs::rename(&directory, directory.with_extension("previous")).unwrap();
                std::fs::create_dir_all(&directory).unwrap();
                std::fs::write(directory.join("memory.current"), "999\n").unwrap();
                Ok(())
            },
        );
        let kernel = observed.units[0].cgroup_usage.as_ref().unwrap();
        assert!(!kernel.available);
        assert_eq!(kernel.memory_current_bytes, None);
        assert!(kernel
            .unavailable
            .iter()
            .any(|reason| reason.contains("directory was replaced")));
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn cgroup_usage_resolves_a_visible_subtree_mount_and_rejects_fake_live_filesystems() {
        let processes = vec![process(100, 1, "worker", 100)];
        let fixture = telemetry_fixture(&processes);
        let proc_root = fixture.path().join("proc");
        let mount_point = fixture.path().join("cgroup/user.slice");
        std::fs::write(
            proc_root.join("self/mountinfo"),
            format!(
                "42 25 0:27 /user.slice {} rw - cgroup2 cgroup rw\n",
                mount_point.display()
            ),
        )
        .unwrap();
        let mut observed = telemetry_table(fixture.path(), &processes);
        linux_cgroup_usage::collect_from(&mut observed, &processes, &proc_root, |_| Ok(()));
        let kernel = observed.units[0].cgroup_usage.as_ref().unwrap();
        assert_eq!(kernel.memory_current_bytes, Some(1_048_576));
        assert_eq!(kernel.binding.as_ref().unwrap().mount_root, "/user.slice");
        linux_cgroup_usage::collect_from(
            &mut observed,
            &processes,
            &proc_root,
            linux_cgroup_usage::verify_filesystem,
        );
        let kernel = observed.units[0].cgroup_usage.as_ref().unwrap();
        assert!(!kernel.available);
        assert!(kernel
            .unavailable
            .iter()
            .any(|reason| reason.contains("not a cgroup-v2 filesystem")));
    }

    #[cfg(target_os = "linux")]
    fn cpu_sample() -> CgroupCpuSample {
        CgroupCpuSample {
            observed_at_ms: Some(10000),
            read_duration_seconds: 0.001,
            counter_device: 3,
            counter_inode: 9,
            counters: CgroupCpuAccounting {
                usage_usec: 1_500_000,
                user_usec: Some(1_200_000),
                system_usec: Some(300_000),
                nr_periods: Some(12),
                nr_throttled: Some(2),
                throttled_usec: Some(50),
            },
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn cgroup_cpu_rates_use_counter_deltas_and_monotonic_read_brackets() {
        use std::time::Duration;
        let before = cpu_sample();
        let mut after = before.clone();
        // A wall-clock correction must not change the monotonic interval.
        after.observed_at_ms = Some(1);
        after.counters = CgroupCpuAccounting {
            usage_usec: 5_500_000,
            user_usec: Some(4_200_000),
            system_usec: Some(1_300_000),
            nr_periods: Some(20),
            nr_throttled: Some(4),
            throttled_usec: Some(5_000_050),
        };
        let rates = linux_cgroup_usage::cpu_rates(
            &before,
            &after,
            Duration::from_millis(1990),
            Duration::from_millis(2010),
            Duration::from_millis(500),
        );
        assert!(rates.available);
        assert_eq!(rates.interval_seconds, Some(2.0));
        assert_eq!(rates.minimum_interval_seconds, Some(1.99));
        assert_eq!(rates.maximum_interval_seconds, Some(2.01));
        assert_eq!(rates.usage_cores, Some(2.0));
        assert_eq!(rates.user_cores, Some(1.5));
        assert_eq!(rates.system_cores, Some(0.5));
        assert_eq!(rates.periods_per_second, Some(4.0));
        assert_eq!(rates.throttled_periods_per_second, Some(1.0));
        assert_eq!(rates.throttled_seconds_per_second, Some(2.5));
        assert!(rates.unavailable.is_empty());

        let mut huge = before.clone();
        huge.counters.usage_usec = u64::MAX - 10;
        let mut later = huge.clone();
        later.counters.usage_usec = u64::MAX;
        let rates = linux_cgroup_usage::cpu_rates(
            &huge,
            &later,
            Duration::from_secs(2),
            Duration::from_secs(2),
            Duration::ZERO,
        );
        assert_eq!(rates.usage_cores, Some(0.000005));
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn cgroup_cpu_rates_preserve_zero_and_independently_missing_optional_counters() {
        use std::time::Duration;
        let before = cpu_sample();
        let mut after = before.clone();
        after.counters.user_usec = None;
        after.counters.nr_periods = None;
        after.counters.throttled_usec = None;
        let rates = linux_cgroup_usage::cpu_rates(
            &before,
            &after,
            Duration::from_secs(1),
            Duration::from_secs(1),
            Duration::from_secs(1),
        );
        assert!(rates.available);
        assert_eq!(rates.usage_cores, Some(0.0));
        assert_eq!(rates.system_cores, Some(0.0));
        assert_eq!(rates.throttled_periods_per_second, Some(0.0));
        assert_eq!(rates.user_cores, None);
        assert_eq!(rates.periods_per_second, None);
        assert_eq!(rates.throttled_seconds_per_second, None);
        assert_eq!(rates.unavailable.len(), 3);
        let json = serde_json::to_value(&rates).unwrap();
        assert_eq!(json["usage_cores"], 0.0);
        assert!(json["user_cores"].is_null());
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn cgroup_cpu_rates_reject_every_counter_reset_short_window_and_changed_file() {
        use std::time::Duration;
        let before = cpu_sample();
        for field in 0..6 {
            let mut after = before.clone();
            match field {
                0 => after.counters.usage_usec = 0,
                1 => after.counters.user_usec = Some(0),
                2 => after.counters.system_usec = Some(0),
                3 => after.counters.nr_periods = Some(0),
                4 => after.counters.nr_throttled = Some(0),
                5 => after.counters.throttled_usec = Some(0),
                _ => unreachable!(),
            }
            let rates = linux_cgroup_usage::cpu_rates(
                &before,
                &after,
                Duration::from_secs(1),
                Duration::from_secs(1),
                Duration::ZERO,
            );
            assert!(!rates.available, "field {field}");
            assert!(rates.usage_cores.is_none());
            assert!(rates.user_cores.is_none());
            assert!(rates.system_cores.is_none());
            assert!(rates.periods_per_second.is_none());
            assert!(rates.throttled_periods_per_second.is_none());
            assert!(rates.throttled_seconds_per_second.is_none());
            assert!(rates.before.is_some() && rates.after.is_some());
            assert!(rates.unavailable[0].contains("counter moved backwards"));
        }
        for (minimum, maximum, requested) in [(0, 1, 0), (499, 501, 500), (500, 499, 0)] {
            let rates = linux_cgroup_usage::cpu_rates(
                &before,
                &before,
                Duration::from_millis(minimum),
                Duration::from_millis(maximum),
                Duration::from_millis(requested),
            );
            assert!(!rates.available && rates.usage_cores.is_none());
        }
        for inode_change in [true, false] {
            let mut after = before.clone();
            if inode_change {
                after.counter_inode += 1;
            } else {
                after.counter_device += 1;
            }
            let rates = linux_cgroup_usage::cpu_rates(
                &before,
                &after,
                Duration::from_secs(1),
                Duration::from_secs(1),
                Duration::ZERO,
            );
            assert!(!rates.available);
            assert!(rates.unavailable[0].contains("counter identity changed"));
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn cgroup_cpu_window_reads_shared_scopes_once_and_keeps_member_totals_separate() {
        use std::time::Duration;
        let mut processes = vec![
            process(100, 1, "worker", 100),
            process(101, 1, "worker", 101),
        ];
        processes[1].uid = 2000;
        let fixture = telemetry_fixture(&processes);
        let proc_root = fixture.path().join("proc");
        let directory = fixture
            .path()
            .join("cgroup")
            .join(AGENT_SCOPE.trim_start_matches('/'));
        let mut observed = telemetry_table(fixture.path(), &processes);
        let member_usage: Vec<_> = observed
            .units
            .iter()
            .map(|unit| serde_json::to_value(&unit.usage).unwrap())
            .collect();
        let reads = std::cell::Cell::new(0);
        let sampler =
            linux_cgroup_usage::CpuSampler::begin_from(&observed, &processes, &proc_root, |_| {
                reads.set(reads.get() + 1);
                Ok(())
            });
        assert_eq!(reads.get(), 1);
        std::fs::write(directory.join("cpu.stat"),
            "usage_usec 3500000\nuser_usec 2700000\nsystem_usec 800000\nnr_periods 20\nnr_throttled 2\nthrottled_usec 50\n",
        ).unwrap();
        let window = sampler.finish_from(&processes, &proc_root, Duration::ZERO);
        linux_cgroup_usage::collect_from(&mut observed, &processes, &proc_root, |_| Ok(()));
        window.attach_to(&mut observed);
        assert_eq!(observed.units.len(), 2);
        for (unit, previous) in observed.units.iter().zip(member_usage) {
            assert_eq!(serde_json::to_value(&unit.usage).unwrap(), previous);
            let rates = unit
                .cgroup_usage
                .as_ref()
                .unwrap()
                .cpu_rates
                .as_ref()
                .unwrap();
            assert!(rates.available, "{:?}", rates.unavailable);
            assert!(
                (rates.usage_cores.unwrap() * rates.interval_seconds.unwrap() - 2.0).abs() < 1e-9
            );
            assert_eq!(rates.throttled_seconds_per_second, Some(0.0));
            assert_eq!(rates.binding.as_ref().unwrap().witness.pid, 100);
            assert!(unit.usage.cpu_cores.value.is_none());
        }
        CgroupCpuWindow::default().attach_to(&mut observed);
        assert!(observed.units.iter().all(|unit| unit
            .cgroup_usage
            .as_ref()
            .unwrap()
            .cpu_rates
            .is_none()));
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn cgroup_cpu_window_refuses_changed_witness_scope_and_missing_counter_evidence() {
        use std::time::Duration;
        let processes = vec![process(100, 1, "worker", 100)];
        for change in [
            "birth",
            "owner",
            "parent",
            "placement",
            "boot",
            "namespace",
            "mount",
            "missing_counter",
            "malformed_counter",
            "counter_file",
            "directory",
        ] {
            let fixture = telemetry_fixture(&processes);
            let proc_root = fixture.path().join("proc");
            let directory = fixture
                .path()
                .join("cgroup")
                .join(AGENT_SCOPE.trim_start_matches('/'));
            let observed = telemetry_table(fixture.path(), &processes);
            let sampler = linux_cgroup_usage::CpuSampler::begin_from(
                &observed,
                &processes,
                &proc_root,
                |_| Ok(()),
            );
            match change {
                "birth" => write_proc_fixture(&proc_root, &processes[0], 101, 1000),
                "owner" => write_proc_fixture(&proc_root, &processes[0], 100, 2000),
                "parent" => {
                    let mut changed = processes[0].clone();
                    changed.ppid = ProcessId(2);
                    write_proc_fixture(&proc_root, &changed, 100, 1000);
                }
                "placement" => {
                    std::fs::write(proc_root.join("100/cgroup"), "0::/other.scope\n").unwrap()
                }
                "boot" => {
                    std::fs::write(proc_root.join("sys/kernel/random/boot_id"), "other\n").unwrap()
                }
                "namespace" => {
                    let path = proc_root.join("100/ns/cgroup");
                    std::fs::rename(&path, path.with_extension("previous")).unwrap();
                    std::fs::write(path, "another namespace").unwrap();
                }
                "mount" => std::fs::write(
                    proc_root.join("self/mountinfo"),
                    "42 25 0:27 / /different-mount rw - cgroup2 cgroup rw\n",
                )
                .unwrap(),
                "missing_counter" => {
                    std::fs::rename(directory.join("cpu.stat"), directory.join("saved-cpu.stat"))
                        .unwrap()
                }
                "malformed_counter" => {
                    std::fs::write(directory.join("cpu.stat"), "usage_usec 1\nusage_usec 2\n")
                        .unwrap()
                }
                "counter_file" => {
                    std::fs::rename(directory.join("cpu.stat"), directory.join("saved-cpu.stat"))
                        .unwrap();
                    std::fs::write(directory.join("cpu.stat"), "usage_usec 1500000\n").unwrap();
                }
                "directory" => {
                    std::fs::rename(&directory, directory.with_extension("previous")).unwrap();
                    std::fs::create_dir(&directory).unwrap();
                    std::fs::write(directory.join("cpu.stat"), "usage_usec 1500000\n").unwrap();
                }
                _ => unreachable!(),
            }
            let window = sampler.finish_from(&processes, &proc_root, Duration::ZERO);
            let rates = window.observations.get(AGENT_SCOPE).unwrap();
            assert!(!rates.available && rates.usage_cores.is_none(), "{change}");
            assert!(!rates.unavailable.is_empty(), "{change}");
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn cgroup_cpu_rates_cannot_attach_after_scope_or_counter_replacement() {
        use std::time::Duration;
        let processes = vec![process(100, 1, "worker", 100)];
        for replace_directory in [true, false] {
            let fixture = telemetry_fixture(&processes);
            let proc_root = fixture.path().join("proc");
            let directory = fixture
                .path()
                .join("cgroup")
                .join(AGENT_SCOPE.trim_start_matches('/'));
            let mut observed = telemetry_table(fixture.path(), &processes);
            let sampler = linux_cgroup_usage::CpuSampler::begin_from(
                &observed,
                &processes,
                &proc_root,
                |_| Ok(()),
            );
            let window = sampler.finish_from(&processes, &proc_root, Duration::ZERO);
            assert!(window.observations[AGENT_SCOPE].available);
            if replace_directory {
                std::fs::rename(&directory, directory.with_extension("previous")).unwrap();
                std::fs::create_dir(&directory).unwrap();
            } else {
                std::fs::rename(directory.join("cpu.stat"), directory.join("saved-cpu.stat"))
                    .unwrap();
            }
            std::fs::write(directory.join("cpu.stat"), "usage_usec 1500000\n").unwrap();
            linux_cgroup_usage::collect_from(&mut observed, &processes, &proc_root, |_| Ok(()));
            window.attach_to(&mut observed);
            let rates = observed.units[0]
                .cgroup_usage
                .as_ref()
                .unwrap()
                .cpu_rates
                .as_ref()
                .unwrap();
            assert!(!rates.available && rates.usage_cores.is_none());
            assert!(rates
                .unavailable
                .iter()
                .any(|reason| reason.contains("replaced") || reason.contains("match")));
        }
    }

    proptest! {
        #[test]
        fn partition_and_usage_are_conserved_and_input_order_independent(cpu in prop::collection::vec(0.0f64..300.0, 1..40)) {
            let mut processes: Vec<_> = cpu.iter().enumerate().map(|(index, _)| {
                let pid = 100 + index as u32;
                process(pid, if index == 0 { 1 } else { pid - 1 }, if index % 7 == 0 { "claude" } else { "rustc" }, u64::from(pid))
            }).collect();
            let mut samples: Vec<_> = processes.iter().zip(&cpu).map(|(process, cpu)| activity(process, *cpu)).collect();
            let first = table(&processes, &samples, &[]);
            let members: BTreeSet<_> = first.units.iter().flat_map(|unit| unit.members.iter().map(|identity| identity.pid)).collect();
            prop_assert_eq!(members.len(), processes.len());
            prop_assert_eq!(first.units.iter().map(|unit| unit.member_count).sum::<usize>(), processes.len());
            let cores: f64 = first.units.iter().map(|unit| unit.usage.cpu_cores.value.unwrap()).sum();
            let observed_cpu: f64 = cpu.iter().sum::<f64>() / 100.0;
            prop_assert!((cores - observed_cpu).abs() < 1e-9);
            processes.reverse(); samples.reverse();
            let reversed = table(&processes, &samples, &[]);
            prop_assert_eq!(serde_json::to_value(&first).unwrap(), serde_json::to_value(&reversed).unwrap());
        }

        #[test]
        fn unrelated_owner_cannot_inflate_existing_unit(cpu in 0.0f64..400.0, foreign_cpu in 0.0f64..400.0) {
            let original = process(100, 1, "claude", 100);
            let sample = activity(&original, cpu);
            let group = membership(&original, AGENT_SCOPE);
            let baseline = table(std::slice::from_ref(&original), std::slice::from_ref(&sample), std::slice::from_ref(&group));
            let mut foreign = process(101, 100, "rustc", 101);
            foreign.uid = 2000;
            let expanded = table(&[original.clone(), foreign.clone()], &[sample, activity(&foreign, foreign_cpu)], &[group, membership(&foreign, AGENT_SCOPE)]);
            prop_assert_eq!(serde_json::to_value(baseline.unit_for(&original).unwrap()).unwrap(), serde_json::to_value(expanded.unit_for(&original).unwrap()).unwrap());
        }
    }
}
