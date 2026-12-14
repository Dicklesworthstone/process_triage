//! Planned, reversible memory throttling through an exclusive cgroup-v2 leaf.
//!
//! Only `memory.high` is written. The requested value, original controller value,
//! process incarnation and kernel cgroup identity are all bound into the plan.
//! A configured cap is not evidence that memory was reclaimed: the kernel may
//! exceed this soft boundary, and measured relief remains a separate observation.

use super::executor::ActionError;
use super::reversal::ReversalScope;
use pt_common::{IdentityQuality, ProcessIdentity};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

#[cfg(target_os = "linux")]
use {
    super::executor::{ActionDeadline, ActionRunner},
    super::reversal::{PreparedReversal, ReversalJournal, ReversalStatus, ReversalValue},
    crate::decision::Action,
    crate::plan::{ActionRouting, PlanAction},
    std::{
        fs::{self, File, OpenOptions},
        io::{Read, Write},
        os::{fd::AsRawFd, unix::fs::MetadataExt, unix::fs::OpenOptionsExt},
        path::{Path, PathBuf},
        sync::{Arc, Mutex},
    },
};

/// Never propose a soft memory limit smaller than 64 MiB.
pub const MIN_MEMORY_CAP_BYTES: u64 = 64 * 1024 * 1024;

/// Exact request reviewed by the operator. `None` for the original high value
/// means the kernel's `max` sentinel, not an unavailable observation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MemoryCapPlan {
    pub target: ProcessIdentity,
    pub scope: ReversalScope,
    pub limit_bytes: u64,
    pub observed_high_bytes: Option<u64>,
    pub observed_current_bytes: u64,
    pub observed_low_bytes: u64,
    pub observed_min_bytes: u64,
    pub page_size_bytes: u64,
}

/// The local counter file excludes events from descendant cgroups. Observation
/// additionally requires the same exclusive leaf that was approved in the plan.
pub const MEMORY_CAP_EVENTS_SOURCE: &str = "memory.events.local";

/// An observed unlimited value is different from an unavailable controller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum MemoryCapObservedHigh {
    Unlimited,
    Bytes { bytes: u64 },
}

/// Read-only evidence from the exact cgroup and process named in a memory cap.
///
/// Counters are cumulative observations, not deltas or proof that this action
/// caused an event. Missing files and missing counter keys remain unknown;
/// neither is an observed zero. CLOCK_BOOTTIME brackets the complete read, in
/// the recorded time namespace. A successful sample never changes a control.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryCapObservation {
    pub target: ProcessIdentity,
    pub scope: ReversalScope,
    pub monotonic_start_ns: u64,
    pub monotonic_end_ns: u64,
    pub time_namespace_device: u64,
    pub time_namespace_inode: u64,
    pub memory_current_bytes: Option<u64>,
    pub memory_high: Option<MemoryCapObservedHigh>,
    pub events: Option<crate::collect::cgroup_memory_events::MemoryEventCounts>,
    pub pressure: Option<crate::collect::pressure::PsiResource>,
    pub unavailable: Vec<String>,
}

impl MemoryCapObservation {
    /// Validate saved evidence without making a new live observation. This
    /// binds the sample to the approved action; callers must additionally bind
    /// its interval to the recorded apply run before comparing any counters.
    pub fn validate_binding(&self, plan: &MemoryCapPlan) -> Result<(), ActionError> {
        plan.validate(&self.target)?;
        if self.target != plan.target || self.scope != plan.scope {
            return Err(failed(
                "memory-cap observation differs from the planned process or cgroup identity",
            ));
        }
        if self.monotonic_start_ns == 0
            || self.monotonic_end_ns < self.monotonic_start_ns
            || self.time_namespace_inode == 0
        {
            return Err(failed(
                "memory-cap observation lacks an ordered boot-clock interval and time namespace",
            ));
        }
        if self.events.as_ref().is_some_and(|events| {
            events.is_empty()
                || events.keys().any(|name| {
                    !matches!(
                        name.as_str(),
                        "low"
                            | "high"
                            | "max"
                            | "oom"
                            | "oom_kill"
                            | "oom_group_kill"
                            | "sock_throttled"
                    )
                })
        }) {
            return Err(failed(
                "memory-cap observation has invalid local event counters",
            ));
        }
        if self.pressure.is_some_and(|pressure| {
            (pressure.some.is_none() && pressure.full.is_none())
                || pressure.some.is_some_and(|line| !line.is_valid())
                || pressure.full.is_some_and(|line| !line.is_valid())
        }) {
            return Err(failed(
                "memory-cap observation has invalid memory pressure",
            ));
        }
        Ok(())
    }
}

impl MemoryCapPlan {
    /// Validate the immutable plan without collecting or changing live state.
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
                .is_some_and(|ticks| ticks.parse::<u64>().is_ok_and(|ticks| ticks > 0))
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
            return Err(failed(
                "memory cap requires the complete original process and cgroup identity",
            ));
        }
        let expected = choose_limit(
            self.observed_current_bytes,
            self.observed_high_bytes,
            self.observed_low_bytes,
            self.observed_min_bytes,
            self.page_size_bytes,
        )?;
        if self.limit_bytes != expected {
            return Err(failed(
                "memory cap differs from its bounded, page-aligned planned limit",
            ));
        }
        Ok(())
    }
}

fn failed(message: impl Into<String>) -> ActionError {
    ActionError::Failed(message.into())
}

fn align_up(value: u64, page: u64) -> Result<u64, ActionError> {
    if !page.is_power_of_two() || !(4096..=1_048_576).contains(&page) {
        return Err(failed("unsupported or unavailable kernel page size"));
    }
    value
        .checked_add(page - 1)
        .map(|rounded| rounded / page * page)
        .ok_or_else(|| failed("memory limit cannot be represented in whole pages"))
}

fn choose_limit(
    current: u64,
    high: Option<u64>,
    low: u64,
    min: u64,
    page: u64,
) -> Result<u64, ActionError> {
    let fraction = u64::try_from((u128::from(current) * 9).div_ceil(10))
        .map_err(|_| failed("memory charge is not representable"))?;
    let requested = align_up(fraction.max(MIN_MEMORY_CAP_BYTES).max(low).max(min), page)?;
    if requested >= current || high.is_some_and(|high| requested >= high) {
        return Err(failed(
            "memory.high already limits this workload, or its charge is below the protected cap floor",
        ));
    }
    Ok(requested)
}

/// Plan a conservative soft cap using only a current kernel observation.
/// Shared, protected, non-delegated, old-kernel and non-Linux targets refuse.
#[cfg(target_os = "linux")]
pub fn plan_memory_cap(target: &ProcessIdentity) -> Result<MemoryCapPlan, ActionError> {
    ensure_nonblocking_kernel()?;
    ensure_cap_state(target)?;
    let checked_path = super::dispatch::ensure_cgroup_target(target)?;
    let scope = LiveScope::open(target, &checked_path)?;
    let page_size_bytes = page_size()?;
    let controls = read_controls(&scope.pinned())?;
    let plan = MemoryCapPlan {
        target: target.clone(),
        scope: scope.binding.clone(),
        limit_bytes: choose_limit(
            controls.current,
            controls.high,
            controls.low,
            controls.min,
            page_size_bytes,
        )?,
        observed_high_bytes: controls.high,
        observed_current_bytes: controls.current,
        observed_low_bytes: controls.low,
        observed_min_bytes: controls.min,
        page_size_bytes,
    };
    // Opening read/write establishes effective permission without writing,
    // creating, truncating, moving or otherwise changing anything.
    open_high(&scope.pinned(), false)?;
    scope.revalidate(target, &plan.scope)?;
    validate_prewrite_controls(&scope.pinned(), &plan)?;
    ensure_cap_state(target)?;
    scope.revalidate(target, &plan.scope)?;
    plan.validate(target)?;
    Ok(plan)
}

#[cfg(not(target_os = "linux"))]
pub fn plan_memory_cap(_target: &ProcessIdentity) -> Result<MemoryCapPlan, ActionError> {
    Err(failed("memory.high requires Linux cgroup v2"))
}

/// Observe the exact planned scope without replaying or restoring the action.
/// `None` is an observed unlimited value; it is not a failed observation.
#[cfg(target_os = "linux")]
pub fn observe_memory_cap(
    target: &ProcessIdentity,
    plan: &MemoryCapPlan,
) -> Result<Option<u64>, ActionError> {
    plan.validate(target)?;
    let scope = LiveScope::open(target, &plan.scope.cgroup_path)?;
    scope.revalidate(target, &plan.scope)?;
    let observed = read_high(&scope.pinned())?;
    scope.revalidate(target, &plan.scope)?;
    if read_high(&scope.pinned())? != observed {
        return Err(failed("memory.high changed during observation"));
    }
    scope.revalidate(target, &plan.scope)?;
    Ok(observed)
}

/// Capture local events, charged memory and memory PSI for an approved cap.
/// Incarnation, ownership, membership and physical cgroup identity are checked
/// around the reads. An exited/moved target is unknown, never zero relief.
#[cfg(target_os = "linux")]
pub fn observe_memory_cap_effect(
    target: &ProcessIdentity,
    plan: &MemoryCapPlan,
) -> Result<MemoryCapObservation, ActionError> {
    plan.validate(target)?;
    let scope = LiveScope::open(target, &plan.scope.cgroup_path)?;
    observe_memory_cap_effect_at(
        &scope.pinned(),
        plan,
        || scope.revalidate(target, &plan.scope),
        effect_boot_clock_ns,
        effect_time_namespace,
    )
}

#[cfg(not(target_os = "linux"))]
pub fn observe_memory_cap_effect(
    _target: &ProcessIdentity,
    _plan: &MemoryCapPlan,
) -> Result<MemoryCapObservation, ActionError> {
    Err(failed(
        "memory-cap effect observations require Linux cgroup v2",
    ))
}

#[cfg(target_os = "linux")]
fn effect_boot_clock_ns() -> Result<u64, ActionError> {
    let mut clock = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: clock_gettime writes into a valid stack-allocated timespec.
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut clock) } != 0 {
        return Err(failed(format!(
            "cannot read memory-cap observation boot clock: {}",
            std::io::Error::last_os_error()
        )));
    }
    let seconds = u64::try_from(clock.tv_sec)
        .map_err(|_| failed("negative memory-cap observation boot clock"))?;
    let nanos = u64::try_from(clock.tv_nsec)
        .map_err(|_| failed("negative memory-cap observation clock fraction"))?;
    if nanos >= 1_000_000_000 {
        return Err(failed("invalid memory-cap observation clock fraction"));
    }
    seconds
        .checked_mul(1_000_000_000)
        .and_then(|value| value.checked_add(nanos))
        .ok_or_else(|| failed("memory-cap observation clock overflow"))
}

#[cfg(target_os = "linux")]
fn effect_time_namespace() -> Result<(u64, u64), ActionError> {
    let namespace = fs::metadata("/proc/self/ns/time")
        .map_err(|error| failed(format!("cannot bind memory-cap observation clock: {error}")))?;
    Ok((namespace.dev(), namespace.ino()))
}

/// Bounded reads through the pinned directory. A replaced, linked, special or
/// overlong control is unavailable. Kernel cgroup files are regular files; an
/// unavailable local event source never falls back to hierarchical events.
#[cfg(target_os = "linux")]
fn read_effect_text(directory: &Path, name: &str, max_bytes: u64) -> Result<String, ActionError> {
    let path = directory.join(name);
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(&path)
        .map_err(|error| failed(format!("cannot read {name}: {error}")))?;
    let before = file
        .metadata()
        .map_err(|error| failed(format!("cannot inspect {name}: {error}")))?;
    let directory_metadata = fs::metadata(directory)
        .map_err(|error| failed(format!("cannot inspect memory cgroup: {error}")))?;
    if !before.is_file() || before.dev() != directory_metadata.dev() {
        return Err(failed(format!(
            "{name} is not a regular control in the observed cgroup filesystem",
        )));
    }
    let mut text = String::new();
    (&file)
        .take(max_bytes + 1)
        .read_to_string(&mut text)
        .map_err(|error| failed(format!("cannot read {name}: {error}")))?;
    if text.len() as u64 > max_bytes {
        return Err(failed(format!("{name} exceeds its bounded read size")));
    }
    let after = fs::symlink_metadata(&path)
        .map_err(|error| failed(format!("cannot recheck {name}: {error}")))?;
    if !after.is_file()
        || before.dev() != after.dev()
        || before.ino() != after.ino()
    {
        return Err(failed(format!("{name} changed during observation")));
    }
    Ok(text)
}

#[cfg(target_os = "linux")]
fn observe_memory_cap_effect_at(
    directory: &Path,
    plan: &MemoryCapPlan,
    mut revalidate: impl FnMut() -> Result<(), ActionError>,
    mut clock: impl FnMut() -> Result<u64, ActionError>,
    mut namespace: impl FnMut() -> Result<(u64, u64), ActionError>,
) -> Result<MemoryCapObservation, ActionError> {
    plan.validate(&plan.target)?;
    let before_namespace = namespace()?;
    let monotonic_start_ns = clock()?;
    revalidate()?;

    let current = read_effect_text(directory, "memory.current", 128)
        .and_then(|text| parse_memory_value(&text))
        .and_then(|value| value.ok_or_else(|| failed("memory.current is not a byte count")));
    let read_observed_high = || {
        read_effect_text(directory, "memory.high", 128)
            .and_then(|text| parse_memory_value(&text))
            .map(|value| match value {
                Some(bytes) => MemoryCapObservedHigh::Bytes { bytes },
                None => MemoryCapObservedHigh::Unlimited,
            })
    };
    let mut high = read_observed_high();
    let events = read_effect_text(directory, MEMORY_CAP_EVENTS_SOURCE, 4096).and_then(|text| {
        crate::collect::cgroup_memory_events::parse_local_memory_events(&text)
            .map_err(failed)
    });
    let pressure = read_effect_text(directory, "memory.pressure", 4096).and_then(|text| {
        crate::collect::pressure::parse_psi(&text)
            .ok_or_else(|| failed("memory.pressure is malformed or unavailable"))
    });
    // Current usage and event counters may advance; the configured limit must
    // remain stable within this sample before it can describe a capped window.
    let high_after = read_observed_high();
    if let Ok(before) = high.as_ref() {
        if high_after.as_ref().ok() != Some(before) {
            high = Err(failed("memory.high changed or became unreadable during observation"));
        }
    }

    revalidate()?;
    let monotonic_end_ns = clock()?;
    if namespace()? != before_namespace {
        return Err(failed(
            "time namespace changed during memory-cap effect observation",
        ));
    }
    let mut unavailable = Vec::new();
    let memory_current_bytes = current
        .map_err(|error| unavailable.push(format!("memory.current: {error}")))
        .ok();
    let memory_high = high
        .map_err(|error| unavailable.push(format!("memory.high: {error}")))
        .ok();
    let events = events
        .map_err(|error| unavailable.push(format!("{MEMORY_CAP_EVENTS_SOURCE}: {error}")))
        .ok();
    if let Some(events) = &events {
        for name in ["high", "oom", "oom_kill"] {
            if !events.contains_key(name) {
                unavailable.push(format!("{MEMORY_CAP_EVENTS_SOURCE}: {name} counter unavailable"));
            }
        }
    }
    let pressure = pressure
        .map_err(|error| unavailable.push(format!("memory.pressure: {error}")))
        .ok();
    if let Some(pressure) = &pressure {
        if pressure.some.is_none() {
            unavailable.push("memory.pressure: some line unavailable".into());
        }
        if pressure.full.is_none() {
            unavailable.push("memory.pressure: full line unavailable".into());
        }
    }
    let observation = MemoryCapObservation {
        target: plan.target.clone(),
        scope: plan.scope.clone(),
        monotonic_start_ns,
        monotonic_end_ns,
        time_namespace_device: before_namespace.0,
        time_namespace_inode: before_namespace.1,
        memory_current_bytes,
        memory_high,
        events,
        pressure,
        unavailable,
    };
    observation.validate_binding(plan)?;
    Ok(observation)
}

#[cfg(target_os = "linux")]
pub(crate) fn validate_live_scope(
    target: &ProcessIdentity,
    plan: &MemoryCapPlan,
) -> Result<(), ActionError> {
    plan.validate(target)?;
    LiveScope::open(target, &plan.scope.cgroup_path)?.revalidate(target, &plan.scope)
}

#[cfg(not(target_os = "linux"))]
pub fn observe_memory_cap(
    _target: &ProcessIdentity,
    _plan: &MemoryCapPlan,
) -> Result<Option<u64>, ActionError> {
    Err(failed("memory.high observation requires Linux cgroup v2"))
}

#[cfg(target_os = "linux")]
fn page_size() -> Result<u64, ActionError> {
    // SAFETY: sysconf only reads the system page-size configuration.
    let page = u64::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) })
        .map_err(|_| failed("kernel page size unavailable"))?;
    align_up(0, page)?;
    Ok(page)
}

#[cfg(target_os = "linux")]
fn cap_state_eligible(state: char) -> bool {
    matches!(state, 'R' | 'S' | 'T' | 'I')
}

#[cfg(target_os = "linux")]
fn ensure_cap_state(target: &ProcessIdentity) -> Result<(), ActionError> {
    let stat = crate::collect::proc_parsers::parse_proc_stat(target.pid.0)
        .ok_or(ActionError::ProcessNotFound)?;
    if stat.pid != target.pid.0 || !cap_state_eligible(stat.state) {
        return Err(failed(
            "memory cap requires a live runnable, sleeping, stopped or idle target; blocked, traced and dead states refuse",
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn supports_nonblocking_high(release: &str) -> bool {
    let mut fields = release.trim().split('.');
    let major = fields.next().and_then(|value| value.parse::<u32>().ok());
    let minor = fields.next().and_then(|value| value.parse::<u32>().ok());
    matches!((major, minor), (Some(major), Some(minor)) if major > 6 || (major == 6 && minor >= 16))
}

#[cfg(target_os = "linux")]
pub(crate) fn ensure_nonblocking_kernel() -> Result<(), ActionError> {
    let release = fs::read_to_string("/proc/sys/kernel/osrelease").map_err(|error| {
        failed(format!(
            "cannot establish nonblocking memory.high support: {error}"
        ))
    })?;
    // Linux v6.16 documents O_NONBLOCK for memory.high; v6.15 does not.
    // Older/backported kernels are conservatively unavailable because the flag
    // cannot be probed safely without potentially doing synchronous reclaim.
    // https://www.kernel.org/doc/html/v6.16/admin-guide/cgroup-v2.html
    if !supports_nonblocking_high(&release) {
        return Err(failed(
            "memory cap requires Linux 6.16+ nonblocking memory.high writes",
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[derive(Debug)]
struct LiveScope {
    directory: PathBuf,
    handle: File,
    binding: ReversalScope,
}

#[cfg(target_os = "linux")]
impl LiveScope {
    fn open(target: &ProcessIdentity, cgroup_path: &str) -> Result<Self, ActionError> {
        let observed_path = super::dispatch::ensure_cgroup_target(target)?;
        if observed_path != cgroup_path {
            return Err(failed("target moved from its planned memory cgroup"));
        }
        let directory = PathBuf::from(format!("/sys/fs/cgroup{cgroup_path}"));
        let handle = open_directory(&directory)?;
        check_owner(&handle, target.uid)?;
        let binding = ReversalScope::capture(cgroup_path, &handle)?;
        let scope = Self {
            directory,
            handle,
            binding,
        };
        scope.revalidate(target, &scope.binding)?;
        Ok(scope)
    }

    fn pinned(&self) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}", self.handle.as_raw_fd()))
    }

    fn revalidate(
        &self,
        target: &ProcessIdentity,
        expected: &ReversalScope,
    ) -> Result<(), ActionError> {
        if super::dispatch::ensure_cgroup_target(target)? != expected.cgroup_path {
            return Err(failed(
                "target changed cgroup during memory control observation",
            ));
        }
        let current = open_directory(&self.directory)?;
        check_owner(&current, target.uid)?;
        if ReversalScope::capture(&expected.cgroup_path, &current)? != *expected
            || ReversalScope::capture(&expected.cgroup_path, &self.handle)? != *expected
        {
            return Err(failed(
                "memory cgroup directory, mount, namespace or boot changed",
            ));
        }
        let namespace = fs::metadata(format!("/proc/{}/ns/cgroup", target.pid.0))
            .map_err(|error| failed(format!("cannot identify target cgroup namespace: {error}")))?;
        if namespace.dev() != expected.cgroup_namespace_device
            || namespace.ino() != expected.cgroup_namespace_inode
        {
            return Err(failed(
                "target and observer have different cgroup namespaces",
            ));
        }
        super::dispatch::ensure_exclusive_cgroup_path(target.pid.0, &self.pinned())
    }
}

#[cfg(target_os = "linux")]
fn open_directory(path: &Path) -> Result<File, ActionError> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|error| failed(format!("cannot open memory cgroup: {error}")))
}

#[cfg(target_os = "linux")]
fn check_owner(handle: &File, uid: u32) -> Result<(), ActionError> {
    let metadata = handle
        .metadata()
        .map_err(|error| failed(error.to_string()))?;
    if !metadata.is_dir() || metadata.uid() != uid {
        return Err(failed(
            "memory cap requires a cgroup directory owned by the target user",
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn open_high(directory: &Path, truncate: bool) -> Result<File, ActionError> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .truncate(truncate)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(directory.join("memory.high"))
        .map_err(|error| failed(format!("memory.high requires read/write access: {error}")))?;
    if !file
        .metadata()
        .map_err(|error| failed(error.to_string()))?
        .is_file()
    {
        return Err(failed(
            "memory.high is not a regular kernel controller file",
        ));
    }
    Ok(file)
}

#[cfg(target_os = "linux")]
pub(crate) fn parse_memory_value(text: &str) -> Result<Option<u64>, ActionError> {
    let value = text.trim();
    if value == "max" {
        return Ok(None);
    }
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(failed("malformed memory controller value"));
    }
    value
        .parse::<u64>()
        .map(Some)
        .map_err(|_| failed("memory controller value overflow"))
}

#[cfg(target_os = "linux")]
fn read_memory_value(directory: &Path, name: &str) -> Result<Option<u64>, ActionError> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(directory.join(name))
        .map_err(|error| failed(format!("cannot read {name}: {error}")))?;
    if !file
        .metadata()
        .map_err(|error| failed(error.to_string()))?
        .is_file()
    {
        return Err(failed(format!("{name} is not a regular kernel file")));
    }
    let mut text = String::new();
    file.take(129)
        .read_to_string(&mut text)
        .map_err(|error| failed(format!("cannot read {name}: {error}")))?;
    if text.len() > 128 {
        return Err(failed(format!(
            "{name} exceeds the bounded controller size"
        )));
    }
    parse_memory_value(&text)
}

#[cfg(target_os = "linux")]
pub(crate) fn read_high(directory: &Path) -> Result<Option<u64>, ActionError> {
    read_memory_value(directory, "memory.high")
}

#[cfg(target_os = "linux")]
pub(crate) fn write_memory_high(directory: &Path, limit: Option<u64>) -> Result<(), ActionError> {
    let value = limit.map_or_else(|| "max\n".to_string(), |limit| format!("{limit}\n"));
    open_high(directory, true)?
        .write_all(value.as_bytes())
        .map_err(|error| failed(format!("cannot write nonblocking memory.high: {error}")))
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy)]
struct Controls {
    current: u64,
    high: Option<u64>,
    low: u64,
    min: u64,
}

#[cfg(target_os = "linux")]
fn read_controls(directory: &Path) -> Result<Controls, ActionError> {
    let numeric = |name| {
        read_memory_value(directory, name)?.ok_or_else(|| {
            failed(format!(
                "{name} is unlimited or unavailable; no bounded memory cap is safe"
            ))
        })
    };
    Ok(Controls {
        current: numeric("memory.current")?,
        high: read_high(directory)?,
        low: numeric("memory.low")?,
        min: numeric("memory.min")?,
    })
}

#[cfg(target_os = "linux")]
fn validate_prewrite_controls(directory: &Path, plan: &MemoryCapPlan) -> Result<(), ActionError> {
    let current = read_controls(directory)?;
    if current.high != plan.observed_high_bytes
        || current.low != plan.observed_low_bytes
        || current.min != plan.observed_min_bytes
    {
        return Err(failed(
            "memory limits or protections changed since planning; obtain a new plan",
        ));
    }
    // A stale plan must not impose an unexpectedly large reduction after the
    // workload grew. Preserve at least 90% of the currently observed charge,
    // just as the original plan does, without silently recomputing its limit.
    if u128::from(plan.limit_bytes) * 10 < u128::from(current.current) * 9 {
        return Err(failed(
            "memory charge grew beyond the planned intervention budget; replan",
        ));
    }
    Ok(())
}

/// Memory protection must still be honored when undo restores a finite value.
#[cfg(target_os = "linux")]
pub(crate) fn check_restore_floor(
    directory: &Path,
    original: Option<u64>,
) -> Result<(), ActionError> {
    if let Some(original) = original {
        for name in ["memory.low", "memory.min"] {
            let protection = read_memory_value(directory, name)?.ok_or_else(|| {
                failed("memory protection changed to unlimited; cannot restore finite high")
            })?;
            if original < protection {
                return Err(failed(
                    "original memory.high is below a current memory protection",
                ));
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[derive(Debug, Default)]
pub struct MemoryCapActionRunner {
    reversal_journal: Option<Arc<ReversalJournal>>,
    prewrite_check: Option<MemoryCapPrewriteCheck>,
    applied: Mutex<Option<AppliedMemoryCap>>,
}

#[cfg(target_os = "linux")]
type MemoryCapPrewriteFn = dyn Fn(&PlanAction) -> Result<(), ActionError> + Send + Sync;

/// Execution-local authority, never deserialized from an approved plan.
#[cfg(target_os = "linux")]
struct MemoryCapPrewriteCheck(Arc<MemoryCapPrewriteFn>);

#[cfg(target_os = "linux")]
impl std::fmt::Debug for MemoryCapPrewriteCheck {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("MemoryCapPrewriteCheck(..)")
    }
}

#[cfg(target_os = "linux")]
#[derive(Debug)]
struct AppliedMemoryCap {
    action_id: String,
    plan: MemoryCapPlan,
    scope: LiveScope,
    receipt: PreparedReversal,
}

#[cfg(target_os = "linux")]
impl MemoryCapActionRunner {
    pub fn with_defaults() -> Self {
        Self::default()
    }

    pub fn with_reversal_journal(mut self, journal: Arc<ReversalJournal>) -> Self {
        self.reversal_journal = Some(journal);
        self
    }

    /// Revalidate revocable execution authority at both sides of durable receipt
    /// preparation. A pause or policy change during journal synchronization must
    /// refuse the controller write without invalidating its recovery evidence.
    pub fn with_prewrite_check(
        mut self,
        check: impl Fn(&PlanAction) -> Result<(), ActionError> + Send + Sync + 'static,
    ) -> Self {
        self.prewrite_check = Some(MemoryCapPrewriteCheck(Arc::new(check)));
        self
    }

    fn check_prewrite(&self, action: &PlanAction) -> Result<(), ActionError> {
        self.prewrite_check
            .as_ref()
            .map_or(Ok(()), |check| (check.0)(action))
    }

    fn execute_cap(
        &self,
        action: &PlanAction,
        deadline: &ActionDeadline,
    ) -> Result<AppliedMemoryCap, ActionError> {
        deadline.check()?;
        if action.action != Action::CapMemory
            || action.routing != ActionRouting::Direct
            || action.original_zombie_target.is_some()
            || action.supervisor_restart.is_some()
        {
            return Err(failed("memory cap requires a direct planned action"));
        }
        let plan = action
            .memory_cap
            .as_ref()
            .ok_or_else(|| failed("memory cap is missing its planned limit and scope"))?;
        plan.validate(&action.target)?;
        ensure_nonblocking_kernel()?;
        if page_size()? != plan.page_size_bytes {
            return Err(failed(
                "kernel page size differs from the planned memory cap",
            ));
        }
        let journal = self
            .reversal_journal
            .as_ref()
            .ok_or_else(|| failed("memory cap requires a durable undo journal before execution"))?;
        let scope = LiveScope::open(&action.target, &plan.scope.cgroup_path)?;
        let receipt = apply_at(
            &scope.pinned(),
            plan,
            || {
                deadline.check()?;
                scope.revalidate(&action.target, &plan.scope)?;
                deadline.check()
            },
            || {
                deadline.check()?;
                ensure_cap_state(&action.target)?;
                scope.revalidate(&action.target, &plan.scope)?;
                let checked_path = super::dispatch::ensure_cgroup_action_target(
                    &action.target,
                    Action::CapMemory,
                )?;
                if checked_path != plan.scope.cgroup_path {
                    return Err(failed("target cgroup changed before memory cap"));
                }
                self.check_prewrite(action)?;
                deadline.check()
            },
            || {
                journal
                    .prepare(
                        action,
                        &plan.scope.cgroup_path,
                        &scope.handle,
                        ReversalValue::MemoryHigh {
                            limit_bytes: plan.observed_high_bytes,
                        },
                        ReversalValue::MemoryHigh {
                            limit_bytes: Some(plan.limit_bytes),
                        },
                        0,
                    )
                    .map(Some)
            },
        )?
        .ok_or_else(|| failed("memory cap execution has no durable receipt"))?;
        Ok(AppliedMemoryCap {
            action_id: action.action_id.clone(),
            plan: plan.clone(),
            scope,
            receipt,
        })
    }
}

/// The actual controller path, shared with fixture tests. A receipt must be
/// prepared successfully before any write. Scope guards surround all observations.
#[cfg(target_os = "linux")]
pub(super) fn apply_at(
    directory: &Path,
    plan: &MemoryCapPlan,
    revalidate: impl Fn() -> Result<(), ActionError>,
    before_write: impl Fn() -> Result<(), ActionError>,
    prepare: impl FnOnce() -> Result<Option<PreparedReversal>, ActionError>,
) -> Result<Option<PreparedReversal>, ActionError> {
    plan.validate(&plan.target)?;
    revalidate()?;
    validate_prewrite_controls(directory, plan)?;
    open_high(directory, false)?;
    before_write()?;
    let receipt = prepare()?;
    let mut write_attempted = false;
    let execution = (|| {
        revalidate()?;
        validate_prewrite_controls(directory, plan)?;
        before_write()?;
        write_attempted = true;
        write_memory_high(directory, Some(plan.limit_bytes))?;
        revalidate()?;
        for _ in 0..2 {
            if read_high(directory)? != Some(plan.limit_bytes) {
                return Err(failed(
                    "memory.high readback differs from the exact planned cap",
                ));
            }
            revalidate()?;
        }
        Ok(())
    })()
    .map_err(|error| {
        if write_attempted && matches!(&error, ActionError::Timeout) {
            failed(
                "memory cap timed out after the controller write; its effect may remain and was not rolled back",
            )
        } else {
            error
        }
    });
    match &receipt {
        Some(receipt) => receipt.finish_cgroup_execution(execution, write_attempted)?,
        None => execution?,
    }
    Ok(receipt)
}

#[cfg(target_os = "linux")]
impl ActionRunner for MemoryCapActionRunner {
    fn execute(&self, action: &PlanAction) -> Result<(), ActionError> {
        let deadline = ActionDeadline::new(action.timeouts.execute_ms);
        let mut applied = self
            .applied
            .lock()
            .map_err(|_| failed("memory cap execution record unavailable"))?;
        *applied = None;
        *applied = Some(self.execute_cap(action, &deadline)?);
        Ok(())
    }

    fn verify(&self, action: &PlanAction) -> Result<(), ActionError> {
        let deadline = ActionDeadline::new(action.timeouts.verify_ms);
        deadline.check()?;
        let applied = self
            .applied
            .lock()
            .map_err(|_| failed("memory cap execution record unavailable"))?;
        let applied = applied
            .as_ref()
            .ok_or_else(|| failed("cannot verify a memory cap without its execution record"))?;
        if action.action != Action::CapMemory
            || action.action_id != applied.action_id
            || action.target != applied.plan.target
            || action.memory_cap.as_ref() != Some(&applied.plan)
            || action.routing != ActionRouting::Direct
            || action.original_zombie_target.is_some()
            || action.supervisor_restart.is_some()
        {
            return Err(ActionError::IdentityMismatch);
        }
        let result = (|| {
            for _ in 0..2 {
                deadline.check()?;
                applied
                    .scope
                    .revalidate(&action.target, &applied.plan.scope)?;
                deadline.check()?;
                if read_high(&applied.scope.pinned())? != Some(applied.plan.limit_bytes) {
                    return Err(failed("executed memory.high cap is no longer present"));
                }
            }
            deadline.check()?;
            applied
                .scope
                .revalidate(&action.target, &applied.plan.scope)?;
            deadline.check()
        })();
        applied.receipt.finish(result, ReversalStatus::Verified)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pt_common::{ProcessId, StartId};

    fn plan() -> MemoryCapPlan {
        let boot = "11111111-2222-4333-8444-555555555555";
        let target = ProcessIdentity {
            pid: ProcessId(123),
            start_id: StartId::from_linux(boot, 100, 123),
            uid: 1000,
            pgid: Some(123),
            sid: Some(123),
            quality: IdentityQuality::Full,
        };
        let current = 200 * 1024 * 1024;
        MemoryCapPlan {
            target,
            scope: ReversalScope {
                cgroup_path: "/user.slice/owned/workload".to_string(),
                device: 1,
                inode: 2,
                mount_id: 3,
                boot_id: boot.to_string(),
                mount_namespace_device: 4,
                mount_namespace_inode: 5,
                cgroup_namespace_device: 6,
                cgroup_namespace_inode: 7,
            },
            limit_bytes: 180 * 1024 * 1024,
            observed_high_bytes: None,
            observed_current_bytes: current,
            observed_low_bytes: 0,
            observed_min_bytes: 0,
            page_size_bytes: 4096,
        }
    }

    #[test]
    fn memory_cap_plans_preserve_protection_and_tighter_existing_limits() {
        let mib = 1024 * 1024;
        assert_eq!(
            choose_limit(200 * mib, None, 0, 0, 4096).unwrap(),
            180 * mib
        );
        assert_eq!(
            choose_limit(200 * mib, None, 190 * mib, 0, 4096).unwrap(),
            190 * mib
        );
        assert_eq!(
            choose_limit(200 * mib, None, 0, 195 * mib, 4096).unwrap(),
            195 * mib
        );
        for high in [0, 100 * mib, 180 * mib] {
            assert!(choose_limit(200 * mib, Some(high), 0, 0, 4096).is_err());
        }
        for current in [0, mib, MIN_MEMORY_CAP_BYTES] {
            assert!(choose_limit(current, None, 0, 0, 4096).is_err());
        }
        assert!(choose_limit(200 * mib, None, 200 * mib, 0, 4096).is_err());
        assert!(choose_limit(u64::MAX, None, u64::MAX, 0, 4096).is_err());
        assert!(choose_limit(200 * mib, None, 0, 0, 0).is_err());
        assert_eq!(
            choose_limit(200 * mib + 1, None, 0, 0, 4096).unwrap(),
            180 * mib + 4096
        );
    }

    #[test]
    fn memory_cap_plan_rejects_rebinding_and_modified_requests() {
        let original = plan();
        original.validate(&original.target).unwrap();
        let mut target = original.target.clone();
        target.uid += 1;
        assert!(original.validate(&target).is_err());
        for change in ["cap", "boot", "path", "scope", "page", "floor"] {
            let mut changed = original.clone();
            match change {
                "cap" => changed.limit_bytes -= 4096,
                "boot" => changed.scope.boot_id = "unknown".into(),
                "path" => changed.scope.cgroup_path = "/owned/../system.slice".into(),
                "scope" => changed.scope.inode = 0,
                "page" => changed.page_size_bytes = 0,
                _ => changed.observed_min_bytes = changed.limit_bytes + 4096,
            }
            assert!(changed.validate(&changed.target).is_err(), "{change}");
        }
        let encoded = serde_json::to_string(&original).unwrap();
        assert_eq!(
            serde_json::from_str::<MemoryCapPlan>(&encoded).unwrap(),
            original
        );
    }

    #[cfg(target_os = "linux")]
    fn fixture(plan: &MemoryCapPlan) -> tempfile::TempDir {
        let temp = tempfile::tempdir().unwrap();
        for (name, value) in [
            ("memory.high", "max\n".to_string()),
            ("memory.current", plan.observed_current_bytes.to_string()),
            ("memory.low", plan.observed_low_bytes.to_string()),
            ("memory.min", plan.observed_min_bytes.to_string()),
            ("memory.max", "max\n".to_string()),
            ("cgroup.procs", format!("{}\n", plan.target.pid.0)),
        ] {
            fs::write(temp.path().join(name), value).unwrap();
        }
        temp
    }

    #[cfg(target_os = "linux")]
    fn effect_fixture(plan: &MemoryCapPlan) -> tempfile::TempDir {
        let temp = fixture(plan);
        fs::write(
            temp.path().join(MEMORY_CAP_EVENTS_SOURCE),
            "low 0\nhigh 8\nmax 0\noom 2\noom_kill 1\n",
        )
        .unwrap();
        // The hierarchical file must never substitute for the local source.
        fs::write(
            temp.path().join("memory.events"),
            "high 900\noom 900\noom_kill 900\n",
        )
        .unwrap();
        fs::write(
            temp.path().join("memory.pressure"),
            "some avg10=2.00 avg60=1.00 avg300=0.50 total=2000\n\
             full avg10=0.50 avg60=0.25 avg300=0.10 total=1000\n",
        )
        .unwrap();
        temp
    }

    #[cfg(target_os = "linux")]
    fn observe_fixture(directory: &Path, plan: &MemoryCapPlan) -> MemoryCapObservation {
        let mut clocks = [1_000_000_000, 1_001_000_000].into_iter();
        observe_memory_cap_effect_at(
            directory,
            plan,
            || Ok(()),
            || Ok(clocks.next().unwrap()),
            || Ok((41, 42)),
        )
        .unwrap()
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn memory_cap_effect_observes_local_counters_and_pressure_without_writing() {
        let plan = plan();
        let temp = effect_fixture(&plan);
        let before = observe_fixture(temp.path(), &plan);
        before.validate_binding(&plan).unwrap();
        assert_eq!(before.target, plan.target);
        assert_eq!(before.scope, plan.scope);
        assert_eq!(
            before.memory_current_bytes,
            Some(plan.observed_current_bytes)
        );
        assert_eq!(before.memory_high, Some(MemoryCapObservedHigh::Unlimited));
        let events = before.events.as_ref().unwrap();
        assert_eq!(events["high"], 8);
        assert_eq!(events["oom"], 2);
        assert_eq!(events["oom_kill"], 1);
        assert_eq!(before.pressure.unwrap().some.unwrap().total_us, 2000);
        assert_eq!(before.pressure.unwrap().full.unwrap().total_us, 1000);
        assert_eq!(before.time_namespace_inode, 42);
        assert!(before.unavailable.is_empty());
        assert_eq!(
            fs::read_to_string(temp.path().join("memory.high")).unwrap(),
            "max\n"
        );
        assert_eq!(
            fs::read_to_string(temp.path().join("memory.max")).unwrap(),
            "max\n"
        );

        // A later observation preserves the actual limit rather than reusing
        // the planning-time unlimited value or inferring memory was reclaimed.
        fs::write(temp.path().join("memory.high"), plan.limit_bytes.to_string()).unwrap();
        fs::write(temp.path().join("memory.current"), "0\n").unwrap();
        fs::write(
            temp.path().join(MEMORY_CAP_EVENTS_SOURCE),
            "high 0\noom 0\noom_kill 0\n",
        )
        .unwrap();
        let after = observe_fixture(temp.path(), &plan);
        assert_eq!(
            after.memory_high,
            Some(MemoryCapObservedHigh::Bytes {
                bytes: plan.limit_bytes
            }),
        );
        assert_eq!(after.memory_current_bytes, Some(0));
        assert_eq!(after.events.as_ref().unwrap()["high"], 0);
        assert!(after.unavailable.is_empty());
        let restored: MemoryCapObservation =
            serde_json::from_str(&serde_json::to_string(&after).unwrap()).unwrap();
        assert_eq!(restored, after);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn memory_cap_effect_preserves_partial_and_unavailable_sources() {
        let plan = plan();
        let temp = effect_fixture(&plan);
        fs::rename(
            temp.path().join(MEMORY_CAP_EVENTS_SOURCE),
            temp.path().join("retained-local-events"),
        )
        .unwrap();
        fs::rename(
            temp.path().join("memory.high"),
            temp.path().join("retained-memory-high"),
        )
        .unwrap();
        fs::write(temp.path().join("memory.current"), "max\n").unwrap();
        fs::write(
            temp.path().join("memory.pressure"),
            "some avg10=0 avg60=0 avg300=0 total=0\n",
        )
        .unwrap();
        let observed = observe_fixture(temp.path(), &plan);
        assert!(
            observed.events.is_none(),
            "hierarchical events are not a fallback"
        );
        assert!(observed.memory_high.is_none(), "unknown is not unlimited");
        assert!(
            observed.memory_current_bytes.is_none(),
            "invalid is not zero"
        );
        assert_eq!(observed.pressure.unwrap().some.unwrap().total_us, 0);
        assert!(observed.pressure.unwrap().full.is_none());
        for source in [
            "memory.current",
            "memory.high",
            "memory.events.local",
            "memory.pressure: full",
        ] {
            assert!(
                observed
                    .unavailable
                    .iter()
                    .any(|reason| reason.starts_with(source)),
                "{source}"
            );
        }
        observed.validate_binding(&plan).unwrap();

        fs::write(temp.path().join(MEMORY_CAP_EVENTS_SOURCE), "high 0\n").unwrap();
        let partial = observe_fixture(temp.path(), &plan);
        assert_eq!(partial.events.as_ref().unwrap().get("high"), Some(&0));
        assert!(!partial.events.as_ref().unwrap().contains_key("oom"));
        assert!(partial
            .unavailable
            .iter()
            .any(|reason| reason.contains("oom counter unavailable")));
        assert!(partial
            .unavailable
            .iter()
            .any(|reason| reason.contains("oom_kill counter unavailable")));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn memory_cap_effect_rejects_malformed_overlong_linked_and_special_sources() {
        let plan = plan();
        let temp = effect_fixture(&plan);
        for invalid in [
            "high 1\nhigh 2\n",
            "high -1\n",
            "high 18446744073709551616\n",
        ] {
            fs::write(temp.path().join(MEMORY_CAP_EVENTS_SOURCE), invalid).unwrap();
            let observed = observe_fixture(temp.path(), &plan);
            assert!(observed.events.is_none(), "{invalid}");
            assert!(observed.memory_current_bytes.is_some());
        }
        fs::write(
            temp.path().join(MEMORY_CAP_EVENTS_SOURCE),
            " ".repeat(4097),
        )
        .unwrap();
        assert!(observe_fixture(temp.path(), &plan).events.is_none());
        fs::write(
            temp.path().join("memory.pressure"),
            "some avg10=NaN avg60=0 avg300=0 total=0\n",
        )
        .unwrap();
        assert!(observe_fixture(temp.path(), &plan).pressure.is_none());

        fs::rename(
            temp.path().join("memory.high"),
            temp.path().join("high-before-link"),
        )
        .unwrap();
        std::os::unix::fs::symlink("high-before-link", temp.path().join("memory.high")).unwrap();
        assert!(observe_fixture(temp.path(), &plan).memory_high.is_none());
        fs::rename(
            temp.path().join("memory.current"),
            temp.path().join("current-before-directory"),
        )
        .unwrap();
        fs::create_dir(temp.path().join("memory.current")).unwrap();
        assert!(observe_fixture(temp.path(), &plan).memory_current_bytes.is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn memory_cap_effect_discards_reads_when_scope_or_clock_binding_changes() {
        let plan = plan();
        let temp = effect_fixture(&plan);
        for fail_at in [0, 1] {
            let mut validations = 0;
            let result = observe_memory_cap_effect_at(
                temp.path(),
                &plan,
                || {
                    let at = validations;
                    validations += 1;
                    if at == fail_at {
                        Err(ActionError::IdentityMismatch)
                    } else {
                        Ok(())
                    }
                },
                || Ok(1_000_000_000),
                || Ok((41, 42)),
            );
            assert!(matches!(result, Err(ActionError::IdentityMismatch)));
        }
        for (clocks, namespaces) in [
            ([0, 1], [(41, 42), (41, 42)]),
            ([2, 1], [(41, 42), (41, 42)]),
            ([1, 2], [(41, 42), (41, 43)]),
            ([1, 2], [(41, 42), (40, 42)]),
            ([1, 2], [(41, 0), (41, 0)]),
        ] {
            let mut clocks = clocks.into_iter();
            let mut namespaces = namespaces.into_iter();
            assert!(observe_memory_cap_effect_at(
                temp.path(),
                &plan,
                || Ok(()),
                || Ok(clocks.next().unwrap()),
                || Ok(namespaces.next().unwrap()),
            )
            .is_err());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn saved_memory_cap_observations_cannot_be_rebound_or_hide_invalid_readings() {
        let plan = plan();
        let temp = effect_fixture(&plan);
        let observed = observe_fixture(temp.path(), &plan);
        for case in 0..10 {
            let mut changed = observed.clone();
            match case {
                0 => changed.target.uid += 1,
                1 => changed.target.start_id = StartId::from_linux(&plan.scope.boot_id, 101, 123),
                2 => changed.target.sid = None,
                3 => changed.scope.inode += 1,
                4 => changed.scope.mount_id += 1,
                5 => changed.scope.cgroup_namespace_inode += 1,
                6 => changed.monotonic_end_ns = changed.monotonic_start_ns - 1,
                7 => changed.time_namespace_inode = 0,
                8 => {
                    changed.events.as_mut().unwrap().insert("invented_counter".into(), 0);
                }
                _ => changed.pressure.as_mut().unwrap().full.as_mut().unwrap().avg10 = 101.0,
            }
            assert!(changed.validate_binding(&plan).is_err(), "case {case}");
        }
        let mut encoded = serde_json::to_value(&observed).unwrap();
        encoded["claimed_success"] = serde_json::json!(true);
        assert!(serde_json::from_value::<MemoryCapObservation>(encoded).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn zero_execution_budget_refuses_memory_cap_before_live_probes() {
        let plan = plan();
        let mut action: PlanAction = serde_json::from_value(serde_json::json!({
            "action_id": "test-memory-cap-deadline",
            "target": plan.target,
            "action": "cap_memory",
            "order": 0,
            "stage": 0,
            "timeouts": {"preflight_ms": 1, "execute_ms": 0, "verify_ms": 1},
            "pre_checks": [],
            "rationale": {},
            "on_success": [],
            "on_failure": [],
            "blocked": false,
            "memory_cap": plan
        }))
        .unwrap();
        let runner = MemoryCapActionRunner::with_defaults();
        assert!(matches!(runner.execute(&action), Err(ActionError::Timeout)));
        assert!(runner.applied.lock().unwrap().is_none());
        action.timeouts.verify_ms = 0;
        assert!(matches!(runner.verify(&action), Err(ActionError::Timeout)));
        assert!(runner.applied.lock().unwrap().is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn memory_cap_timeout_reports_a_retained_write_without_claiming_rollback() {
        let plan = plan();
        for after_write in [false, true] {
            let temp = fixture(&plan);
            let prepared = std::cell::Cell::new(false);
            let result = apply_at(
                temp.path(),
                &plan,
                || {
                    if prepared.get() && (!after_write || read_high(temp.path()).unwrap().is_some())
                    {
                        Err(ActionError::Timeout)
                    } else {
                        Ok(())
                    }
                },
                || Ok(()),
                || {
                    prepared.set(true);
                    Ok(None)
                },
            );
            if after_write {
                let detail = result.unwrap_err().to_string();
                assert!(detail.contains("timed out after the controller write"));
                assert!(detail.contains("was not rolled back"));
                assert_eq!(read_high(temp.path()).unwrap(), Some(plan.limit_bytes));
            } else {
                assert!(matches!(result, Err(ActionError::Timeout)));
                assert_eq!(read_high(temp.path()).unwrap(), None);
            }
            assert_eq!(
                fs::read_to_string(temp.path().join("memory.max")).unwrap(),
                "max\n"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn memory_cap_refuses_new_fuse_evidence_before_controller_write() {
        let target = crate::test_utils::ProcessHarness.spawn_sleep(60).unwrap();
        let comm = target.snapshot().unwrap().comm.unwrap();
        let mut plan = plan();
        plan.target = crate::action::dispatch::read_cgroup_identity(target.pid()).unwrap();
        plan.scope.boot_id = plan
            .target
            .start_id
            .0
            .split(':')
            .next()
            .unwrap()
            .to_string();
        for changed in [Some(true), None] {
            let temp = fixture(&plan);
            let evidence = std::cell::Cell::new(Some(false));
            let checks = std::cell::Cell::new(0);
            let result = apply_at(
                temp.path(),
                &plan,
                || Ok(()),
                || {
                    checks.set(checks.get() + 1);
                    crate::action::dispatch::ensure_cgroup_fuse_evidence(
                        target.pid(),
                        &comm,
                        Action::CapMemory,
                        evidence.get(),
                    )
                },
                || {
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
                "evidence={changed:?}: {error}",
            );
            assert_eq!(read_high(temp.path()).unwrap(), None);
            assert_eq!(
                fs::read_to_string(temp.path().join("memory.max")).unwrap(),
                "max\n"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn memory_cap_prewrite_authority_can_be_revoked_during_durable_preparation() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let plan = plan();
        let action: PlanAction = serde_json::from_value(serde_json::json!({
            "action_id": "revocable-memory-cap",
            "target": plan.target,
            "action": "cap_memory",
            "order": 0, "stage": 0,
            "timeouts": {"preflight_ms": 1000, "execute_ms": 1000, "verify_ms": 1000},
            "pre_checks": [], "rationale": {},
            "on_success": [], "on_failure": [], "blocked": false,
            "memory_cap": plan,
        }))
        .unwrap();

        for (initially_allowed, revoke_during_prepare) in
            [(true, false), (false, false), (true, true)]
        {
            let directory = fixture(&plan).keep();
            let prepared_path = directory.join("prepared-action.json");
            let allowed = Arc::new(AtomicBool::new(initially_allowed));
            let checks = Arc::new(AtomicUsize::new(0));
            let expected = action.clone();
            let observed_allowed = Arc::clone(&allowed);
            let observed_checks = Arc::clone(&checks);
            let runner =
                MemoryCapActionRunner::with_defaults().with_prewrite_check(move |current| {
                    assert_eq!(
                        serde_json::to_value(current).unwrap(),
                        serde_json::to_value(&expected).unwrap(),
                        "each check receives the exact action whose control will be written",
                    );
                    observed_checks.fetch_add(1, Ordering::SeqCst);
                    if observed_allowed.load(Ordering::SeqCst) {
                        Ok(())
                    } else {
                        Err(failed("automatic admission was revoked"))
                    }
                });
            let result = apply_at(
                &directory,
                &plan,
                || Ok(()),
                || runner.check_prewrite(&action),
                || {
                    // Fixture for the durable preparation boundary. This tests
                    // ordering without impersonating a cgroup-v2 filesystem or
                    // claiming to exercise a live kernel controller/undo lease.
                    let mut prepared = fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(&prepared_path)
                        .map_err(|error| failed(error.to_string()))?;
                    prepared
                        .write_all(&serde_json::to_vec(&action).unwrap())
                        .and_then(|()| prepared.sync_all())
                        .map_err(|error| failed(error.to_string()))?;
                    if revoke_during_prepare {
                        allowed.store(false, Ordering::SeqCst);
                    }
                    Ok(None)
                },
            );
            if initially_allowed && !revoke_during_prepare {
                result.unwrap();
                assert_eq!(read_high(&directory).unwrap(), Some(plan.limit_bytes));
            } else {
                assert!(result
                    .unwrap_err()
                    .to_string()
                    .contains("admission was revoked"));
                assert_eq!(read_high(&directory).unwrap(), None);
            }
            assert_eq!(
                checks.load(Ordering::SeqCst),
                if initially_allowed { 2 } else { 1 }
            );
            assert_eq!(prepared_path.exists(), initially_allowed);
            if initially_allowed {
                assert_eq!(
                    serde_json::from_slice::<serde_json::Value>(&fs::read(&prepared_path).unwrap())
                        .unwrap(),
                    serde_json::to_value(&action).unwrap(),
                    "revocation preserves the prepared evidence",
                );
            }
            assert_eq!(
                fs::read_to_string(directory.join("memory.max")).unwrap(),
                "max\n"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn memory_cap_nonblocking_support_and_values_fail_closed() {
        for release in ["6.16.0", "6.18.1-custom", "7.0.0"] {
            assert!(supports_nonblocking_high(release));
        }
        for release in ["6.15.99", "5.15.0", "6.unknown", "", "-1.16.0"] {
            assert!(!supports_nonblocking_high(release));
        }
        assert_eq!(parse_memory_value("max\n").unwrap(), None);
        assert_eq!(parse_memory_value("1024\n").unwrap(), Some(1024));
        for value in ["", "-1", "+1", "1 2", "max 1", "18446744073709551616"] {
            assert!(parse_memory_value(value).is_err(), "{value}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn memory_cap_fixture_writes_only_soft_cap_and_requires_receipt_preparation() {
        let plan = plan();
        let temp = fixture(&plan);
        assert!(apply_at(
            temp.path(),
            &plan,
            || Ok(()),
            || Ok(()),
            || Err(failed("journal unavailable"))
        )
        .is_err());
        assert_eq!(read_high(temp.path()).unwrap(), None);
        apply_at(temp.path(), &plan, || Ok(()), || Ok(()), || Ok(None)).unwrap();
        assert_eq!(read_high(temp.path()).unwrap(), Some(plan.limit_bytes));
        assert_eq!(
            fs::read_to_string(temp.path().join("memory.max")).unwrap(),
            "max\n"
        );
        // Usage remains above high: control verification must not claim reclaim.
        assert_eq!(
            read_controls(temp.path()).unwrap().current,
            plan.observed_current_bytes
        );
        write_memory_high(temp.path(), None).unwrap();
        assert_eq!(read_high(temp.path()).unwrap(), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn memory_cap_fixture_refuses_stale_protection_scope_and_membership() {
        let plan = plan();
        for (name, value) in [
            ("memory.high", "123456789"),
            ("memory.low", "1"),
            ("memory.min", "1"),
            ("memory.current", "1073741824"),
        ] {
            let temp = fixture(&plan);
            fs::write(temp.path().join(name), value).unwrap();
            let old = read_high(temp.path()).unwrap();
            assert!(
                apply_at(temp.path(), &plan, || Ok(()), || Ok(()), || Ok(None)).is_err(),
                "{name}"
            );
            assert_eq!(read_high(temp.path()).unwrap(), old);
        }
        let temp = fixture(&plan);
        let calls = std::cell::Cell::new(0);
        assert!(apply_at(
            temp.path(),
            &plan,
            || {
                calls.set(calls.get() + 1);
                if calls.get() == 2 {
                    Err(ActionError::IdentityMismatch)
                } else {
                    Ok(())
                }
            },
            || Ok(()),
            || Ok(None)
        )
        .is_err());
        assert_eq!(read_high(temp.path()).unwrap(), None);
        fs::write(temp.path().join("cgroup.procs"), "123\n456\n").unwrap();
        assert!(apply_at(
            temp.path(),
            &plan,
            || super::super::dispatch::ensure_exclusive_cgroup_path(123, temp.path()),
            || Ok(()),
            || Ok(None)
        )
        .is_err());
        assert_eq!(read_high(temp.path()).unwrap(), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn memory_cap_fixture_refuses_controller_symlinks_and_new_protections_on_undo() {
        use std::os::unix::fs::symlink;
        let plan = plan();
        let temp = fixture(&plan);
        let linked = tempfile::tempdir().unwrap();
        symlink(
            temp.path().join("memory.high"),
            linked.path().join("memory.high"),
        )
        .unwrap();
        assert!(read_high(linked.path()).is_err());
        assert!(write_memory_high(linked.path(), Some(plan.limit_bytes)).is_err());
        fs::write(temp.path().join("memory.min"), "250000000\n").unwrap();
        assert!(check_restore_floor(temp.path(), Some(200000000)).is_err());
        assert!(check_restore_floor(temp.path(), None).is_ok());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn memory_cap_checks_live_state_again_after_preparing_its_receipt() {
        for state in ['R', 'S', 'T', 'I'] {
            assert!(cap_state_eligible(state));
        }
        for state in ['D', 'Z', 'X', 'x', 't', '?'] {
            assert!(!cap_state_eligible(state));
        }
        let plan = plan();
        let temp = fixture(&plan);
        let state = std::cell::Cell::new('S');
        assert!(apply_at(
            temp.path(),
            &plan,
            || Ok(()),
            || if cap_state_eligible(state.get()) {
                Ok(())
            } else {
                Err(failed("state changed"))
            },
            || {
                state.set('D');
                Ok(None)
            },
        )
        .is_err());
        assert_eq!(read_high(temp.path()).unwrap(), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn memory_cap_live_probe_never_changes_the_invokers_cgroup() {
        let pid = std::process::id();
        let target = super::super::dispatch::read_cgroup_identity(pid).unwrap();
        let before = fs::read_to_string("/proc/self/cgroup").unwrap();
        assert!(super::super::dispatch::ensure_cgroup_target(&target).is_err());
        assert!(plan_memory_cap(&target).is_err());
        assert_eq!(fs::read_to_string("/proc/self/cgroup").unwrap(), before);
    }
}
