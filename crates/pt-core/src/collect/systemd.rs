//! Systemd unit detection and collection.
//!
//! This module provides systemd unit information for process triage:
//! - Unit name and type detection via `systemctl status <pid>`
//! - Active state and sub-state
//! - Main PID tracking for service restart detection
//!
//! # Data Sources
//! - `systemctl show --property=... <pid>` - structured unit info
//! - Cgroup path parsing (fallback when systemctl unavailable)

use crate::collect::tool_runner::run_tool;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::time::Duration;

/// Which local manager supplied a unit's effective, loaded properties.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OomdManager {
    System,
    User { uid: u32 },
}

/// Read-only service attribution for a particular process incarnation. This is
/// evidence for reviewing a respawn loop, never authorization to stop a unit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SystemdServiceObservation {
    pub target: pt_common::ProcessIdentity,
    pub manager: OomdManager,
    pub unit: String,
    pub control_group: String,
    pub invocation_id: String,
}

impl SystemdServiceObservation {
    pub fn is_valid_for(&self, target: &pt_common::ProcessIdentity) -> bool {
        self.target == *target
            && target.quality == pt_common::IdentityQuality::Full
            && target.pid.0 > 1
            && service_manager_at_path(&self.control_group, target.uid)
                == Some((self.manager, self.unit.as_str()))
            && self.invocation_id.len() == 32
            && self
                .invocation_id
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
            && self.invocation_id.bytes().any(|byte| byte != b'0')
    }

    pub fn stop_command_for_review(&self) -> String {
        match self.manager {
            OomdManager::System => format!("systemctl --system stop -- {}", self.unit),
            OomdManager::User { .. } => format!("systemctl --user stop -- {}", self.unit),
        }
    }

    /// Recheck the process and its namespace/placement without spawning tools.
    /// The manager's invocation itself is refreshed once when history is loaded.
    pub fn matches_live_process(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            live_oomd_policy::service_still_matches(self)
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }
}

/// A small shared observation budget. Only verified respawn histories use this
/// collector; ordinary candidates never launch systemctl. Unit queries, including
/// failures, are shared within the snapshot and capped independently of time.
pub struct SystemdServiceObserver {
    #[cfg(target_os = "linux")]
    inner: live_oomd_policy::ServiceObserver,
}

impl SystemdServiceObserver {
    pub fn new(budget: Duration) -> Self {
        #[cfg(target_os = "linux")]
        {
            Self {
                inner: live_oomd_policy::ServiceObserver::new(budget),
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = budget;
            Self {}
        }
    }

    pub fn observe(
        &mut self,
        target: &pt_common::ProcessIdentity,
    ) -> Option<SystemdServiceObservation> {
        #[cfg(target_os = "linux")]
        {
            self.inner.observe(target).ok()
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = target;
            None
        }
    }
}

/// Support literal leaf services in the local system manager or the target's
/// own user manager. Container, session, delegated and ambiguous paths are not
/// inferred to be managed services.
fn service_manager_at_path(path: &str, uid: u32) -> Option<(OomdManager, &str)> {
    if path.len() > 4096 || !path.starts_with('/') || path.chars().any(char::is_control) {
        return None;
    }
    let mut parts: Vec<&str> = path[1..].split('/').collect();
    if parts
        .iter()
        .any(|part| part.is_empty() || matches!(*part, "." | ".."))
    {
        return None;
    }
    let unit = parts.pop()?;
    if !is_literal_service_unit(unit) {
        return None;
    }
    let user_prefix = format!("/user.slice/user-{uid}.slice/user@{uid}.service/");
    if path.starts_with(&user_prefix) {
        if parts.len() < 3
            || parts[3..]
                .iter()
                .any(|part| !part.ends_with(".slice") || !literal_slice(part))
        {
            return None;
        }
        Some((OomdManager::User { uid }, unit))
    } else if parts.first() == Some(&"system.slice")
        && parts.iter().all(|part| literal_slice(part))
        && !unit.starts_with("user@")
    {
        Some((OomdManager::System, unit))
    } else {
        None
    }
}

fn literal_slice(value: &str) -> bool {
    value.len() > ".slice".len()
        && value.ends_with(".slice")
        && !value.starts_with(['-', '.'])
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.@:-".contains(&byte))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagedOomMode {
    Auto,
    Kill,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OomdPressureLimit {
    Inherit,
    Percent { value: f64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum OomdPressureDuration {
    Inherit,
    Seconds { value: f64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagedOomPreference {
    None,
    Avoid,
    Omit,
}

/// A manager observation, not a prediction that oomd will kill any workload.
#[derive(Debug, Clone, Serialize)]
pub struct OomdDaemonState {
    pub load_state: String,
    pub active_state: String,
    pub sub_state: String,
    pub main_pid: Option<u32>,
    pub invocation_id: Option<String>,
}

/// Live policy for one physically bound cgroup. Auto does not prevent an
/// ancestor from being monitored. Preferences and OOMScoreAdjust are reported
/// settings, not immunity: oomd preference eligibility also depends on ownership.
#[derive(Debug, Clone, Serialize)]
pub struct OomdUnitPolicy {
    pub unit: String,
    pub manager: OomdManager,
    pub cgroup_path: String,
    pub binding: Option<super::responsible_units::CgroupUsageBinding>,
    pub available: bool,
    pub active_state: Option<String>,
    pub invocation_id: Option<String>,
    pub managed_oom_memory_pressure: Option<ManagedOomMode>,
    pub managed_oom_swap: Option<ManagedOomMode>,
    pub pressure_limit: Option<OomdPressureLimit>,
    pub pressure_duration: Option<OomdPressureDuration>,
    pub preference: Option<ManagedOomPreference>,
    pub memory_min: Option<super::responsible_units::CgroupMemoryLimit>,
    pub memory_low: Option<super::responsible_units::CgroupMemoryLimit>,
    pub memory_high: Option<super::responsible_units::CgroupMemoryLimit>,
    pub memory_max: Option<super::responsible_units::CgroupMemoryLimit>,
    pub effective_memory_max: Option<super::responsible_units::CgroupMemoryLimit>,
    pub oom_policy: Option<String>,
    pub oom_score_adjust: Option<i32>,
    pub custom_oom_rules_present: Option<bool>,
    pub unavailable: Vec<String>,
}

/// Bounded, read-only systemd evidence. No configuration file is presented as
/// the running daemon's configuration, and no command starts/reloads a unit.
#[derive(Debug, Clone, Serialize)]
pub struct OomdPolicySnapshot {
    pub source: &'static str,
    pub observed_at_ms: Option<u64>,
    pub duration_ms: u64,
    pub complete: bool,
    pub automatic_action_authorized: bool,
    pub daemon: Option<OomdDaemonState>,
    pub global_thresholds_available: bool,
    pub custom_oom_rules_semantics_available: bool,
    pub units: Vec<OomdUnitPolicy>,
    pub omitted_units: usize,
    pub unavailable: Vec<String>,
}

impl OomdPolicySnapshot {
    fn new() -> Self {
        Self {
            source: "systemd_manager_live_properties",
            observed_at_ms: None,
            duration_ms: 0,
            complete: false,
            automatic_action_authorized: false,
            daemon: None,
            global_thresholds_available: false,
            custom_oom_rules_semantics_available: false,
            units: Vec::new(),
            omitted_units: 0,
            unavailable: vec![
                "live global oomd thresholds are unavailable; inherited limits and durations are not resolved from static files or guessed defaults".into(),
                "custom OOMRules semantics are not evaluated; this observation cannot exclude other oomd policies".into(),
            ],
        }
    }
}

/// Read the loaded policy of at most 32 distinct observed ancestor units, using
/// at most one query per local manager and a shared budget capped at two seconds.
/// Missing properties, foreign user managers and invalidated bindings remain
/// explicit unknowns. This does not invoke oomctl: its D-Bus call may activate
/// an inactive daemon, which is inappropriate for a read-only observation.
pub fn collect_oomd_policy(
    table: &super::responsible_units::ResponsibleUnitTable,
    budget: Duration,
) -> OomdPolicySnapshot {
    #[cfg(target_os = "linux")]
    {
        live_oomd_policy::collect(
            table
                .units
                .iter()
                .filter_map(|unit| unit.cgroup_usage.as_ref()),
            budget,
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (table, budget);
        let mut report = OomdPolicySnapshot::new();
        report
            .unavailable
            .push("live oomd policy requires Linux".into());
        report
    }
}

/// The same collector for a daemon's own cgroup and inherited memory scopes.
/// It does not need an additional process census or construct a synthetic unit.
pub fn collect_oomd_policy_for_usage(
    usage: &super::responsible_units::CgroupResourceUsage,
    budget: Duration,
) -> OomdPolicySnapshot {
    #[cfg(target_os = "linux")]
    {
        live_oomd_policy::collect(std::iter::once(usage), budget)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (usage, budget);
        let mut report = OomdPolicySnapshot::new();
        report
            .unavailable
            .push("live oomd policy requires Linux".into());
        report
    }
}

#[cfg(target_os = "linux")]
mod live_oomd_policy {
    use super::*;
    use crate::collect::cgroup::resolve_cgroup_mount;
    use crate::collect::proc_parsers::parse_required_proc_stat_content;
    use crate::collect::procfs::{directory_path, open_directory, read_bounded};
    use crate::collect::responsible_units::{
        AttributionIdentity, CgroupMemoryLimit, CgroupNamespaceIdentity, CgroupResourceUsage,
        CgroupUsageBinding,
    };
    use crate::collect::tool_runner::{ToolConfig, ToolRunner};
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs::File;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::MetadataExt;
    use std::path::{Path, PathBuf};
    use std::time::{Instant, SystemTime, UNIX_EPOCH};

    const MAX_UNITS: usize = 32;
    const MAX_CANDIDATES: usize = 512;
    const MAX_OUTPUT: usize = 64 * 1024;
    const MAX_DIAGNOSTICS: usize = 16;
    const OOMD_UNIT: &str = "systemd-oomd.service";
    const PROPERTIES: &str = "--property=Id,LoadState,ActiveState,SubState,MainPID,ControlGroup,InvocationID,ManagedOOMMemoryPressure,ManagedOOMMemoryPressureLimit,ManagedOOMMemoryPressureDurationUSec,ManagedOOMSwap,ManagedOOMPreference,MemoryMin,MemoryLow,MemoryHigh,MemoryMax,EffectiveMemoryMax,OOMPolicy,OOMScoreAdjust,OOMRules";

    fn unavailable(reasons: &mut Vec<String>, reason: impl AsRef<str>) {
        let reason: String = reason
            .as_ref()
            .chars()
            .filter(|c| !c.is_control())
            .take(512)
            .collect();
        if reasons.len() < MAX_DIAGNOSTICS && !reasons.contains(&reason) {
            reasons.push(reason);
        }
    }

    fn deadline_check(deadline: Instant) -> Result<(), String> {
        if Instant::now() >= deadline {
            Err("live oomd policy observation budget exhausted".into())
        } else {
            Ok(())
        }
    }

    fn literal_unit(unit: &str) -> bool {
        if unit == "-.slice" {
            return true;
        }
        if unit.len() > 255
            || unit.starts_with(['-', '.'])
            || ![".service", ".scope", ".slice"]
                .iter()
                .any(|suffix| unit.len() > suffix.len() && unit.ends_with(*suffix))
            || [".service", ".scope", ".slice"]
                .iter()
                .any(|suffix| unit.ends_with(&format!("@{suffix}")))
        {
            return false;
        }
        let mut bytes = unit.bytes();
        while let Some(byte) = bytes.next() {
            if byte.is_ascii_alphanumeric() || b"_.@:-".contains(&byte) {
                continue;
            }
            if byte != b'\\'
                || bytes.next() != Some(b'x')
                || !bytes.next().is_some_and(|b| b.is_ascii_hexdigit())
                || !bytes.next().is_some_and(|b| b.is_ascii_hexdigit())
            {
                return false;
            }
        }
        true
    }

    fn unit_for_path(path: &str) -> Result<(OomdManager, String), String> {
        if path == "/" {
            return Ok((OomdManager::System, "-.slice".into()));
        }
        if path.len() > 4096 || !path.starts_with('/') || path.chars().any(char::is_control) {
            return Err("cgroup path is not a bounded absolute path".into());
        }
        let parts: Vec<&str> = path[1..].split('/').collect();
        if parts
            .iter()
            .any(|part| part.is_empty() || matches!(*part, "." | ".."))
        {
            return Err("cgroup path contains an invalid component".into());
        }
        let unit = *parts.last().ok_or("cgroup unit name unavailable")?;
        if !literal_unit(unit) || unit == "-.slice" {
            return Err(
                "observed cgroup does not name a literal systemd service, scope or slice".into(),
            );
        }
        let mut manager = OomdManager::System;
        for part in &parts[..parts.len() - 1] {
            let Some(uid) = part
                .strip_prefix("user@")
                .and_then(|s| s.strip_suffix(".service"))
            else {
                continue;
            };
            let parsed = uid
                .parse::<u32>()
                .map_err(|_| "user manager UID unavailable")?;
            if uid != parsed.to_string() || !matches!(manager, OomdManager::System) {
                return Err("user manager identity is ambiguous".into());
            }
            manager = OomdManager::User { uid: parsed };
        }
        Ok((manager, unit.to_string()))
    }

    type Properties = BTreeMap<String, String>;

    /// A separate property block must name exactly one requested unit. Aliases,
    /// duplicate properties and a partial/oversized response cannot be evidence.
    fn parse_batch(
        output: &str,
        requested: &[String],
    ) -> Result<BTreeMap<String, Properties>, String> {
        if output.len() > MAX_OUTPUT || !output.ends_with('\n') || requested.len() > MAX_UNITS + 2 {
            return Err("systemd policy response exceeded its bounded size".into());
        }
        let allowed: BTreeSet<&str> = requested.iter().map(String::as_str).collect();
        if allowed.len() != requested.len() {
            return Err("duplicate systemd policy request".into());
        }
        let allowed_properties: BTreeSet<&str> = PROPERTIES
            .strip_prefix("--property=")
            .expect("constant property prefix")
            .split(',')
            .collect();
        let mut result = BTreeMap::new();
        let mut properties = Properties::new();
        for line in output.lines().chain(std::iter::once("")) {
            if line.is_empty() {
                if properties.is_empty() {
                    continue;
                }
                let id = properties
                    .get("Id")
                    .ok_or("systemd policy block has no Id")?
                    .clone();
                if !allowed.contains(id.as_str()) || result.contains_key(&id) {
                    return Err("systemd returned an alias, duplicate or unrequested unit".into());
                }
                result.insert(id, std::mem::take(&mut properties));
                continue;
            }
            let (key, value) = line
                .split_once('=')
                .ok_or("malformed systemd policy property")?;
            if !allowed_properties.contains(key)
                || value.len() > 4096
                || value.contains('\0')
                || properties
                    .insert(key.to_string(), value.to_string())
                    .is_some()
            {
                return Err("duplicate, unexpected or oversized systemd policy property".into());
            }
        }
        if result.len() != requested.len() {
            return Err("systemd policy response omitted a requested unit".into());
        }
        Ok(result)
    }

    fn property<'a>(properties: &'a Properties, name: &str) -> Result<&'a str, String> {
        properties
            .get(name)
            .map(String::as_str)
            .ok_or_else(|| format!("{name}: live property unavailable"))
    }

    fn mode(text: &str) -> Option<ManagedOomMode> {
        match text {
            "auto" => Some(ManagedOomMode::Auto),
            "kill" => Some(ManagedOomMode::Kill),
            _ => None,
        }
    }

    fn pressure_limit(text: &str) -> Option<OomdPressureLimit> {
        // systemctl show prints the D-Bus uint32, scaled across UINT32_MAX.
        // It is not a literal percentage. Zero explicitly inherits oomd.conf.
        // Upstream: src/core/dbus-cgroup.c and src/shared/bus-print-properties.c.
        let raw = text.parse::<u32>().ok()?;
        Some(if raw == 0 {
            OomdPressureLimit::Inherit
        } else {
            OomdPressureLimit::Percent {
                value: f64::from(raw) * 100.0 / f64::from(u32::MAX),
            }
        })
    }

    fn pressure_duration(text: &str) -> Option<OomdPressureDuration> {
        // v257 systemctl renders USEC_INFINITY as [not set], meaning inherit.
        if text == "[not set]" || text == "infinity" {
            return Some(OomdPressureDuration::Inherit);
        }
        let mut seconds = 0.0;
        let mut components = 0;
        for component in text.split_whitespace() {
            components += 1;
            if components > 8 {
                return None;
            }
            let split = component.find(|c: char| !c.is_ascii_digit() && c != '.')?;
            let (number, unit) = component.split_at(split);
            let value = number.parse::<f64>().ok()?;
            if !value.is_finite() || value < 0.0 {
                return None;
            }
            let multiplier = match unit {
                "us" | "µs" | "μs" => 0.000_001,
                "ms" => 0.001,
                "s" => 1.0,
                "min" => 60.0,
                "h" => 3600.0,
                "d" => 86_400.0,
                "w" => 604_800.0,
                // systemd.time uses 365.25 days per year, one twelfth per month.
                "month" => 2_629_800.0,
                "y" => 31_557_600.0,
                _ => return None,
            };
            seconds += value * multiplier;
        }
        (components > 0 && seconds.is_finite() && seconds >= 1.0)
            .then_some(OomdPressureDuration::Seconds { value: seconds })
    }

    fn memory_limit(text: &str) -> Option<CgroupMemoryLimit> {
        if text == "infinity" {
            Some(CgroupMemoryLimit::Unlimited)
        } else {
            text.parse::<u64>().ok().map(|bytes| {
                if bytes == u64::MAX {
                    CgroupMemoryLimit::Unlimited
                } else {
                    CgroupMemoryLimit::Finite { bytes }
                }
            })
        }
    }

    fn preference(text: &str) -> Option<ManagedOomPreference> {
        match text {
            "none" => Some(ManagedOomPreference::None),
            "avoid" => Some(ManagedOomPreference::Avoid),
            "omit" => Some(ManagedOomPreference::Omit),
            _ => None,
        }
    }

    fn optional<T>(
        properties: &Properties,
        key: &str,
        parse: impl FnOnce(&str) -> Option<T>,
        reasons: &mut Vec<String>,
    ) -> Option<T> {
        match properties.get(key).and_then(|value| parse(value)) {
            Some(value) => Some(value),
            None => {
                unavailable(
                    reasons,
                    format!("{key}: live property unavailable or unsupported"),
                );
                None
            }
        }
    }

    fn invocation(properties: &Properties, reasons: &mut Vec<String>) -> Option<String> {
        match properties.get("InvocationID") {
            Some(value)
                if value.is_empty() || (value.len() == 32 && value.bytes().all(|b| b == b'0')) =>
            {
                None
            }
            Some(value) if value.len() == 32 && value.bytes().all(|b| b.is_ascii_hexdigit()) => {
                Some(value.clone())
            }
            _ => {
                unavailable(
                    reasons,
                    "InvocationID: live identity unavailable or malformed",
                );
                None
            }
        }
    }

    fn daemon_state(properties: &Properties) -> Result<OomdDaemonState, String> {
        if property(properties, "Id")? != OOMD_UNIT {
            return Err("oomd service identity does not match".into());
        }
        let mut reasons = Vec::new();
        let state = OomdDaemonState {
            load_state: property(properties, "LoadState")?.to_string(),
            active_state: property(properties, "ActiveState")?.to_string(),
            sub_state: property(properties, "SubState")?.to_string(),
            main_pid: Some(
                property(properties, "MainPID")?
                    .parse::<u32>()
                    .map_err(|_| "oomd MainPID is malformed")?,
            )
            .filter(|pid| *pid > 0),
            invocation_id: invocation(properties, &mut reasons),
        };
        if !reasons.is_empty()
            || !matches!(
                state.load_state.as_str(),
                "loaded" | "not-found" | "masked" | "error"
            )
            || !matches!(
                state.active_state.as_str(),
                "active" | "reloading" | "inactive" | "failed" | "activating" | "deactivating"
            )
        {
            return Err("oomd service state is incomplete or unsupported".into());
        }
        Ok(state)
    }

    #[derive(Clone)]
    struct Candidate {
        unit: String,
        manager: OomdManager,
        path: String,
        device: u64,
        inode: u64,
        usage_path: String,
        binding: CgroupUsageBinding,
    }

    impl Candidate {
        fn new(
            path: &str,
            device: u64,
            inode: u64,
            usage: &CgroupResourceUsage,
            binding: &CgroupUsageBinding,
        ) -> Result<Self, String> {
            let (manager, unit) = unit_for_path(path)?;
            if inode == 0 || !Path::new(&usage.path).starts_with(path) {
                return Err(
                    "memory scope is not an identified ancestor of the observed workload".into(),
                );
            }
            Ok(Self {
                unit,
                manager,
                path: path.to_string(),
                device,
                inode,
                usage_path: usage.path.clone(),
                binding: binding.clone(),
            })
        }

        fn same_scope(&self, other: &Self) -> bool {
            self.path == other.path
                && self.device == other.device
                && self.inode == other.inode
                && self.binding.boot_id == other.binding.boot_id
                && self.binding.mount_namespace == other.binding.mount_namespace
                && self.binding.cgroup_namespace == other.binding.cgroup_namespace
        }

        fn observation(&self) -> OomdUnitPolicy {
            OomdUnitPolicy {
                unit: self.unit.clone(),
                manager: self.manager,
                cgroup_path: self.path.clone(),
                binding: None,
                available: false,
                active_state: None,
                invocation_id: None,
                managed_oom_memory_pressure: None,
                managed_oom_swap: None,
                pressure_limit: None,
                pressure_duration: None,
                preference: None,
                memory_min: None,
                memory_low: None,
                memory_high: None,
                memory_max: None,
                effective_memory_max: None,
                oom_policy: None,
                oom_score_adjust: None,
                custom_oom_rules_present: None,
                unavailable: Vec::new(),
            }
        }
    }

    fn unit_policy(
        candidate: &Candidate,
        properties: &Properties,
    ) -> Result<OomdUnitPolicy, String> {
        if property(properties, "Id")? != candidate.unit
            || property(properties, "ControlGroup")? != candidate.path
            || property(properties, "LoadState")? != "loaded"
        {
            return Err("loaded systemd unit does not match the observed cgroup identity".into());
        }
        let mut result = candidate.observation();
        let active = property(properties, "ActiveState")?;
        if !matches!(
            active,
            "active" | "reloading" | "inactive" | "failed" | "activating" | "deactivating"
        ) {
            return Err("systemd unit active state is unsupported".into());
        }
        result.active_state = Some(active.to_string());
        result.invocation_id = invocation(properties, &mut result.unavailable);
        result.managed_oom_memory_pressure = optional(
            properties,
            "ManagedOOMMemoryPressure",
            mode,
            &mut result.unavailable,
        );
        result.managed_oom_swap =
            optional(properties, "ManagedOOMSwap", mode, &mut result.unavailable);
        result.pressure_limit = optional(
            properties,
            "ManagedOOMMemoryPressureLimit",
            pressure_limit,
            &mut result.unavailable,
        );
        result.pressure_duration = optional(
            properties,
            "ManagedOOMMemoryPressureDurationUSec",
            pressure_duration,
            &mut result.unavailable,
        );
        result.preference = optional(
            properties,
            "ManagedOOMPreference",
            preference,
            &mut result.unavailable,
        );
        result.memory_min = optional(
            properties,
            "MemoryMin",
            memory_limit,
            &mut result.unavailable,
        );
        result.memory_low = optional(
            properties,
            "MemoryLow",
            memory_limit,
            &mut result.unavailable,
        );
        result.memory_high = optional(
            properties,
            "MemoryHigh",
            memory_limit,
            &mut result.unavailable,
        );
        result.memory_max = optional(
            properties,
            "MemoryMax",
            memory_limit,
            &mut result.unavailable,
        );
        result.effective_memory_max = optional(
            properties,
            "EffectiveMemoryMax",
            memory_limit,
            &mut result.unavailable,
        );
        result.custom_oom_rules_present = optional(
            properties,
            "OOMRules",
            |value| (value != "[unprintable]").then_some(!value.is_empty()),
            &mut result.unavailable,
        );
        if candidate.unit.ends_with(".service") || candidate.unit.ends_with(".scope") {
            result.oom_policy = optional(
                properties,
                "OOMPolicy",
                |value| matches!(value, "continue" | "stop" | "kill").then(|| value.to_string()),
                &mut result.unavailable,
            );
        }
        if candidate.unit.ends_with(".service") {
            result.oom_score_adjust = optional(
                properties,
                "OOMScoreAdjust",
                |value| {
                    value
                        .parse::<i32>()
                        .ok()
                        .filter(|value| (-1000..=1000).contains(value))
                },
                &mut result.unavailable,
            );
        }
        if result.custom_oom_rules_present == Some(true) {
            unavailable(
                &mut result.unavailable,
                "custom OOMRules are configured; their conditions and actions are not evaluated",
            );
        }
        if matches!(
            result.preference,
            Some(ManagedOomPreference::Avoid | ManagedOomPreference::Omit)
        ) {
            unavailable(&mut result.unavailable, "oomd preference eligibility also depends on ownership; this setting does not establish immunity");
        }
        // The caller marks this available only after the final physical checks.
        Ok(result)
    }

    fn read_text(path: &Path, limit: usize) -> Result<String, String> {
        let bytes = read_bounded(path, limit).map_err(|reason| reason.to_string())?;
        String::from_utf8(bytes).map_err(|_| "kernel identity evidence is not UTF-8".into())
    }

    fn namespace(path: &Path) -> Result<CgroupNamespaceIdentity, String> {
        let value = std::fs::metadata(path).map_err(|_| "namespace identity unavailable")?;
        Ok(CgroupNamespaceIdentity {
            device: value.dev(),
            inode: value.ino(),
        })
    }

    struct Context {
        boot: String,
        mountinfo: String,
        mount_namespace: CgroupNamespaceIdentity,
        cgroup_namespace: CgroupNamespaceIdentity,
        manager_birth: u64,
        manager_device: u64,
        manager_inode: u64,
    }

    impl Context {
        fn read(proc_root: &Path) -> Result<Self, String> {
            let boot = read_text(&proc_root.join("sys/kernel/random/boot_id"), 128)?
                .trim()
                .to_string();
            uuid::Uuid::parse_str(&boot).map_err(|_| "boot identity is malformed")?;
            let cgroup_namespace = namespace(&proc_root.join("self/ns/cgroup"))?;
            // A foreign/virtualized hierarchy must not be joined to properties
            // from a host manager visible through a mounted bus socket.
            if read_text(&proc_root.join("1/comm"), 64)?.trim() != "systemd"
                || namespace(&proc_root.join("1/ns/cgroup"))? != cgroup_namespace
            {
                return Err(
                    "the local system manager and reader do not share an observed cgroup namespace"
                        .into(),
                );
            }
            let manager = std::fs::symlink_metadata(proc_root.join("1"))
                .map_err(|_| "system manager process identity unavailable")?;
            let stat = read_text(&proc_root.join("1/stat"), 8192)?;
            let manager_birth = parse_required_proc_stat_content(1, &stat)
                .map_err(|_| "system manager birth identity unavailable")?
                .starttime;
            if !manager.is_dir() || manager_birth == 0 {
                return Err("system manager process identity is incomplete".into());
            }
            Ok(Self {
                boot,
                mountinfo: read_text(&proc_root.join("self/mountinfo"), 1024 * 1024)?,
                mount_namespace: namespace(&proc_root.join("self/ns/mnt"))?,
                cgroup_namespace,
                manager_birth,
                manager_device: manager.dev(),
                manager_inode: manager.ino(),
            })
        }

        fn matches_binding(&self, binding: &CgroupUsageBinding) -> bool {
            self.boot == binding.boot_id
                && self.mount_namespace == binding.mount_namespace
                && self.cgroup_namespace == binding.cgroup_namespace
        }

        fn same_reader_and_manager(&self, other: &Self) -> bool {
            self.boot == other.boot
                && self.mount_namespace == other.mount_namespace
                && self.cgroup_namespace == other.cgroup_namespace
                && self.manager_birth == other.manager_birth
                && self.manager_device == other.manager_device
                && self.manager_inode == other.manager_inode
        }
    }

    fn same_directory(directory: &File, path: &Path) -> Result<(), String> {
        let original = directory
            .metadata()
            .map_err(|_| "pinned directory metadata unavailable")?;
        let current =
            std::fs::symlink_metadata(path).map_err(|_| "observed directory path disappeared")?;
        if !current.is_dir() || original.dev() != current.dev() || original.ino() != current.ino() {
            return Err("observed directory path was replaced".into());
        }
        Ok(())
    }

    fn verify_cgroup(directory: &File) -> Result<(), String> {
        let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
        // SAFETY: the live file descriptor and writable statfs storage are valid.
        if unsafe { libc::fstatfs(directory.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
            return Err("cgroup filesystem identity unavailable".into());
        }
        // SAFETY: successful fstatfs initialized stat.
        if unsafe { stat.assume_init() }.f_type as u64 != 0x6367_7270 {
            return Err("observed policy scope is not a cgroup-v2 filesystem".into());
        }
        Ok(())
    }

    struct WitnessPin {
        directory: File,
        path: PathBuf,
        identity: AttributionIdentity,
        membership: String,
    }

    impl WitnessPin {
        fn new(candidate: &Candidate, context: &Context, proc_root: &Path) -> Result<Self, String> {
            let path = proc_root.join(candidate.binding.witness.pid.to_string());
            let directory = open_directory(&path).map_err(|reason| reason.to_string())?;
            let membership = Self::membership(&directory)?;
            if !Path::new(&membership).starts_with(&candidate.usage_path) {
                return Err("cgroup accounting witness moved outside its observed subtree".into());
            }
            let result = Self {
                directory,
                path,
                identity: candidate.binding.witness.clone(),
                membership,
            };
            result.validate(context)?;
            Ok(result)
        }

        fn membership(directory: &File) -> Result<String, String> {
            let text = read_text(&directory_path(directory, "cgroup"), 64 * 1024)?;
            let mut entries = text.lines().filter_map(|line| line.strip_prefix("0::"));
            let path = entries
                .next()
                .ok_or("witness has no cgroup-v2 membership")?;
            if entries.next().is_some()
                || !path.starts_with('/')
                || path.chars().any(char::is_control)
                || path.split('/').any(|part| matches!(part, "." | ".."))
            {
                return Err("witness cgroup-v2 membership is ambiguous".into());
            }
            Ok(path.to_string())
        }

        fn validate(&self, context: &Context) -> Result<(), String> {
            same_directory(&self.directory, &self.path)?;
            let stat = read_text(&directory_path(&self.directory, "stat"), 8192)?;
            let stat = parse_required_proc_stat_content(self.identity.pid, &stat)
                .map_err(|_| "cgroup witness birth evidence unavailable")?;
            let status = read_text(&directory_path(&self.directory, "status"), 64 * 1024)?;
            let uid = status
                .lines()
                .find_map(|line| line.strip_prefix("Uid:"))
                .and_then(|line| line.split_whitespace().next())
                .and_then(|value| value.parse::<u32>().ok());
            if stat.starttime == 0
                || self.identity.start_id
                    != pt_common::StartId::from_linux(
                        &context.boot,
                        stat.starttime,
                        self.identity.pid,
                    )
                || uid != Some(self.identity.uid)
                || namespace(&directory_path(&self.directory, "ns/cgroup"))?
                    != context.cgroup_namespace
                || Self::membership(&self.directory)? != self.membership
            {
                return Err(
                    "cgroup witness identity, owner, namespace or placement changed".into(),
                );
            }
            same_directory(&self.directory, &self.path)
        }
    }

    struct ScopePin {
        directory: File,
        path: PathBuf,
        leaf: File,
        leaf_path: PathBuf,
        witness: WitnessPin,
    }

    impl ScopePin {
        fn new(
            candidate: &Candidate,
            context: &Context,
            proc_root: &Path,
            verify: impl Fn(&File) -> Result<(), String>,
        ) -> Result<Self, String> {
            if !context.matches_binding(&candidate.binding) {
                return Err(
                    "cgroup evidence belongs to a different reader boot or namespace".into(),
                );
            }
            let mount = resolve_cgroup_mount(&candidate.path, &context.mountinfo, "cgroup2", None)?;
            let leaf_mount =
                resolve_cgroup_mount(&candidate.usage_path, &context.mountinfo, "cgroup2", None)?;
            for observed in [&mount, &leaf_mount] {
                if observed.mount_root != Path::new(&candidate.binding.mount_root)
                    || observed.mount_point != Path::new(&candidate.binding.mount_point)
                {
                    return Err("cgroup mount mapping changed since accounting".into());
                }
            }
            let directory =
                open_directory(&mount.directory).map_err(|reason| reason.to_string())?;
            verify(&directory)?;
            let scope_meta = directory
                .metadata()
                .map_err(|_| "cgroup scope metadata unavailable")?;
            let leaf =
                open_directory(&leaf_mount.directory).map_err(|reason| reason.to_string())?;
            verify(&leaf)?;
            let leaf_meta = leaf
                .metadata()
                .map_err(|_| "cgroup leaf metadata unavailable")?;
            if scope_meta.dev() != candidate.device
                || scope_meta.ino() != candidate.inode
                || leaf_meta.dev() != candidate.binding.directory_device
                || leaf_meta.ino() != candidate.binding.directory_inode
            {
                return Err(
                    "cgroup scope or accounting leaf was replaced since observation".into(),
                );
            }
            let result = Self {
                directory,
                path: mount.directory,
                leaf,
                leaf_path: leaf_mount.directory,
                witness: WitnessPin::new(candidate, context, proc_root)?,
            };
            result.validate(candidate, context)?;
            Ok(result)
        }

        fn validate(&self, candidate: &Candidate, context: &Context) -> Result<(), String> {
            if !context.matches_binding(&candidate.binding) {
                return Err("reader identity changed during systemd policy observation".into());
            }
            for (logical, physical) in [
                (candidate.path.as_str(), &self.path),
                (candidate.usage_path.as_str(), &self.leaf_path),
            ] {
                let mount = resolve_cgroup_mount(logical, &context.mountinfo, "cgroup2", None)?;
                if mount.directory != *physical
                    || mount.mount_root != Path::new(&candidate.binding.mount_root)
                    || mount.mount_point != Path::new(&candidate.binding.mount_point)
                {
                    return Err(
                        "cgroup mount mapping changed during systemd policy observation".into(),
                    );
                }
            }
            same_directory(&self.directory, &self.path)?;
            same_directory(&self.leaf, &self.leaf_path)?;
            self.witness.validate(context)?;
            same_directory(&self.leaf, &self.leaf_path)?;
            same_directory(&self.directory, &self.path)
        }
    }

    fn query(manager: OomdManager, units: &[String], timeout: Duration) -> Result<String, String> {
        if units.len() > MAX_UNITS + 2 || units.iter().any(|unit| !literal_unit(unit)) {
            return Err("systemd policy query is not a bounded literal unit list".into());
        }
        let mut args = vec!["show", "--all", PROPERTIES, "--"];
        args.extend(units.iter().map(String::as_str));
        let output = match manager {
            OomdManager::User { uid } => run_user_systemctl(uid, &args, timeout)?,
            OomdManager::System => {
                let started = Instant::now();
                let program = ["/usr/bin/systemctl", "/bin/systemctl"]
                    .into_iter()
                    .find(|path| Path::new(path).is_file())
                    .ok_or("systemctl is unavailable")?;
                let command_timeout = timeout
                    .checked_sub(Duration::from_millis(600))
                    .filter(|remaining| *remaining >= Duration::from_millis(1))
                    .ok_or("systemctl policy budget exhausted before invocation")?;
                let mut system_args = vec!["--system", "--no-pager", "--no-ask-password"];
                system_args.extend(args);
                let runner = ToolRunner::new(ToolConfig {
                    default_timeout: command_timeout,
                    budget_ms: u64::try_from(command_timeout.as_millis()).unwrap_or(u64::MAX),
                    max_output_bytes: MAX_OUTPUT,
                    use_nice: false,
                    use_ionice: false,
                    ..ToolConfig::default()
                });
                let output = runner
                    .run_tool(program, &system_args, Some(command_timeout))
                    .map_err(|_| "systemctl live policy query failed")?;
                if started.elapsed() >= timeout || output.timed_out {
                    return Err("systemctl live policy query exhausted its budget".into());
                }
                if output.truncated || !output.success() {
                    return Err(
                        "systemctl live policy query failed or returned incomplete output".into(),
                    );
                }
                output
            }
        };
        if output.stdout.len() > MAX_OUTPUT {
            return Err("systemctl live policy response exceeded its output limit".into());
        }
        String::from_utf8(output.stdout).map_err(|_| "systemctl policy output is not UTF-8".into())
    }

    pub(super) struct ServiceObserver {
        deadline: Instant,
        context: Option<Context>,
        queries: BTreeMap<(OomdManager, String), Option<Properties>>,
    }

    impl ServiceObserver {
        pub(super) fn new(budget: Duration) -> Self {
            let deadline = Instant::now() + budget.min(Duration::from_secs(2));
            let context = crate::action::signal::ensure_action_pid_namespace()
                .ok()
                .and_then(|()| Context::read(Path::new("/proc")).ok());
            Self {
                deadline,
                context,
                queries: BTreeMap::new(),
            }
        }

        fn properties(
            queries: &mut BTreeMap<(OomdManager, String), Option<Properties>>,
            deadline: Instant,
            manager: OomdManager,
            unit: &str,
        ) -> Result<Properties, String> {
            deadline_check(deadline)?;
            let key = (manager, unit.to_string());
            if let Some(cached) = queries.get(&key) {
                return cached
                    .clone()
                    .ok_or_else(|| "service observation unavailable".into());
            }
            if queries.len() >= 8 {
                return Err("respawn service query limit exhausted".into());
            }
            let requested = [unit.to_string()];
            let result = query(
                manager,
                &requested,
                deadline.saturating_duration_since(Instant::now()),
            )
            .and_then(|output| parse_batch(&output, &requested))
            .ok()
            .and_then(|mut units| units.remove(unit));
            queries.insert(key, result.clone());
            deadline_check(deadline)?;
            result.ok_or_else(|| "service observation unavailable".into())
        }

        pub(super) fn observe(
            &mut self,
            target: &pt_common::ProcessIdentity,
        ) -> Result<SystemdServiceObservation, String> {
            deadline_check(self.deadline)?;
            crate::action::signal::ensure_action_pid_namespace()
                .map_err(|error| error.to_string())?;
            let context = self
                .context
                .as_ref()
                .ok_or("local manager context unavailable")?;
            let root = Path::new("/proc");
            let pin = service_process_pin(target, context, root)?;
            let (manager, unit) = service_manager_at_path(&pin.membership, target.uid)
                .ok_or("process is not in a supported literal service")?;
            let user_manager = if let OomdManager::User { uid } = manager {
                let manager_unit = format!("user@{uid}.service");
                let properties = Self::properties(
                    &mut self.queries,
                    self.deadline,
                    OomdManager::System,
                    &manager_unit,
                )?;
                let expected_group = format!("/user.slice/user-{uid}.slice/{manager_unit}");
                if property(&properties, "ControlGroup")? != expected_group {
                    return Err("user manager placement changed".into());
                }
                Some(user_manager_pin(&properties, uid, context, root, &[])?)
            } else {
                None
            };
            let properties = Self::properties(&mut self.queries, self.deadline, manager, unit)?;
            let observation = service_observation(target, &pin.membership, &properties)?;
            let after = Context::read(root)?;
            if !context.same_reader_and_manager(&after) || context.mountinfo != after.mountinfo {
                return Err("reader or manager changed during service observation".into());
            }
            pin.validate(&after)?;
            validate_service_job_control(target, &pin)?;
            if let Some(manager) = user_manager {
                manager.validate(&after)?;
            }
            crate::action::signal::ensure_action_pid_namespace()
                .map_err(|error| error.to_string())?;
            deadline_check(self.deadline)?;
            Ok(observation)
        }
    }

    fn service_process_pin(
        target: &pt_common::ProcessIdentity,
        context: &Context,
        proc_root: &Path,
    ) -> Result<WitnessPin, String> {
        if target.quality != pt_common::IdentityQuality::Full || target.pid.0 <= 1 {
            return Err("service attribution requires a full process identity".into());
        }
        let path = proc_root.join(target.pid.0.to_string());
        let directory = open_directory(&path).map_err(|reason| reason.to_string())?;
        let membership = WitnessPin::membership(&directory)?;
        let pin = WitnessPin {
            directory,
            path,
            identity: AttributionIdentity {
                pid: target.pid.0,
                uid: target.uid,
                start_id: target.start_id.clone(),
            },
            membership,
        };
        pin.validate(context)?;
        validate_service_job_control(target, &pin)?;
        Ok(pin)
    }

    fn validate_service_job_control(
        target: &pt_common::ProcessIdentity,
        pin: &WitnessPin,
    ) -> Result<(), String> {
        let stat = read_text(&directory_path(&pin.directory, "stat"), 8192)?;
        let stat = parse_required_proc_stat_content(target.pid.0, &stat)
            .map_err(|_| "service process state unavailable")?;
        if matches!(stat.state, 'Z' | 'X' | 'x')
            || target
                .pgid
                .is_some_and(|pgid| Some(pgid) != u32::try_from(stat.pgrp).ok())
            || target
                .sid
                .is_some_and(|sid| Some(sid) != u32::try_from(stat.session).ok())
        {
            return Err("service process state or job-control membership changed".into());
        }
        Ok(())
    }

    fn service_observation(
        target: &pt_common::ProcessIdentity,
        membership: &str,
        properties: &Properties,
    ) -> Result<SystemdServiceObservation, String> {
        let (manager, unit) = service_manager_at_path(membership, target.uid)
            .ok_or("process is not in a supported literal service")?;
        if property(properties, "Id")? != unit
            || property(properties, "LoadState")? != "loaded"
            || property(properties, "ActiveState")? != "active"
            || property(properties, "SubState")? != "running"
            || property(properties, "ControlGroup")? != membership
            || property(properties, "MainPID")?
                .parse::<u32>()
                .ok()
                .is_none_or(|pid| pid <= 1)
        {
            return Err("manager does not confirm the observed running service".into());
        }
        let observation = SystemdServiceObservation {
            target: target.clone(),
            manager,
            unit: unit.to_string(),
            control_group: membership.to_string(),
            invocation_id: property(properties, "InvocationID")?.to_string(),
        };
        if !observation.is_valid_for(target) {
            return Err("service invocation or manager identity is incomplete".into());
        }
        Ok(observation)
    }

    pub(super) fn service_still_matches(observation: &SystemdServiceObservation) -> bool {
        let check = || -> Result<(), String> {
            if !observation.is_valid_for(&observation.target) {
                return Err("invalid service observation".into());
            }
            crate::action::signal::ensure_action_pid_namespace()
                .map_err(|error| error.to_string())?;
            let root = Path::new("/proc");
            let context = Context::read(root)?;
            let pin = service_process_pin(&observation.target, &context, root)?;
            if pin.membership != observation.control_group {
                return Err("service process moved".into());
            }
            pin.validate(&context)
        };
        check().is_ok()
    }

    fn insert_candidate(
        candidates: &mut BTreeMap<(OomdManager, String), Option<Candidate>>,
        candidate: Candidate,
        report: &mut OomdPolicySnapshot,
    ) {
        let key = (candidate.manager, candidate.unit.clone());
        if let Some(prior) = candidates.get_mut(&key) {
            if prior
                .as_ref()
                .is_some_and(|prior| !prior.same_scope(&candidate))
            {
                *prior = None;
                unavailable(
                    &mut report.unavailable,
                    "one manager unit maps to conflicting physical cgroups in this census",
                );
            }
        } else if candidates.len() >= MAX_CANDIDATES {
            report.omitted_units = report.omitted_units.saturating_add(1);
            unavailable(
                &mut report.unavailable,
                "systemd ancestor candidate budget exhausted",
            );
        } else {
            candidates.insert(key, Some(candidate));
        }
    }

    fn candidates<'a>(
        usages: impl Iterator<Item = &'a CgroupResourceUsage>,
        context: &Context,
        deadline: Instant,
        report: &mut OomdPolicySnapshot,
    ) -> Vec<Candidate> {
        let mut candidates = BTreeMap::new();
        for (index, usage) in usages.enumerate() {
            if index >= 256 || deadline_check(deadline).is_err() {
                report.omitted_units = report.omitted_units.saturating_add(1);
                unavailable(
                    &mut report.unavailable,
                    "systemd workload observation budget exhausted",
                );
                break;
            }
            let Some(binding) = usage
                .binding
                .as_ref()
                .filter(|binding| context.matches_binding(binding))
            else {
                unavailable(
                    &mut report.unavailable,
                    "some workloads lack current bound cgroup accounting",
                );
                continue;
            };
            if !usage.available {
                unavailable(&mut report.unavailable, "leaf counters are unavailable; independently bound ancestor policies are still inspected");
            }
            match Candidate::new(
                &usage.path,
                binding.directory_device,
                binding.directory_inode,
                usage,
                binding,
            ) {
                Ok(candidate) => insert_candidate(&mut candidates, candidate, report),
                Err(reason) => unavailable(&mut report.unavailable, reason),
            }
            let Some(headroom) = &usage.memory_headroom else {
                unavailable(
                    &mut report.unavailable,
                    "memory ancestry unavailable; ancestor oomd policy coverage is incomplete",
                );
                continue;
            };
            if !headroom.hierarchy_complete || headroom.scopes.len() > 32 {
                unavailable(&mut report.unavailable, "some cgroup ancestors are hidden or over budget; ancestor oomd policy coverage is incomplete");
            }
            for scope in headroom.scopes.iter().take(32) {
                match Candidate::new(
                    &scope.path,
                    scope.directory_device,
                    scope.directory_inode,
                    usage,
                    binding,
                ) {
                    Ok(candidate) => insert_candidate(&mut candidates, candidate, report),
                    Err(reason) => unavailable(&mut report.unavailable, reason),
                }
            }
            // The hierarchy root has no memory.current, so it is deliberately
            // absent from memory scopes. Its ManagedOOMSwap policy still matters.
            if headroom.hierarchy_complete
                && binding.mount_root == "/"
                && !candidates.contains_key(&(OomdManager::System, "-.slice".to_string()))
            {
                let root = (|| {
                    let mount = resolve_cgroup_mount("/", &context.mountinfo, "cgroup2", None)?;
                    let directory =
                        open_directory(&mount.directory).map_err(|reason| reason.to_string())?;
                    let metadata = directory
                        .metadata()
                        .map_err(|_| "root cgroup identity unavailable")?;
                    Candidate::new("/", metadata.dev(), metadata.ino(), usage, binding)
                })();
                match root {
                    Ok(candidate) => insert_candidate(&mut candidates, candidate, report),
                    Err(reason) => unavailable(&mut report.unavailable, reason),
                }
            }
        }
        let mut result: Vec<Candidate> = candidates.into_values().flatten().collect();
        result.sort_by(|left, right| {
            left.path
                .matches('/')
                .count()
                .cmp(&right.path.matches('/').count())
                .then_with(|| left.path.cmp(&right.path))
                .then_with(|| left.manager.cmp(&right.manager))
        });
        if result.len() > MAX_UNITS {
            report.omitted_units = report
                .omitted_units
                .saturating_add(result.len() - MAX_UNITS);
            result.truncate(MAX_UNITS);
            unavailable(
                &mut report.unavailable,
                "systemd policy unit budget exhausted; shallow ancestors were prioritized",
            );
        }
        result
    }

    fn user_manager_pin(
        properties: &Properties,
        uid: u32,
        context: &Context,
        proc_root: &Path,
        candidates: &[&Candidate],
    ) -> Result<WitnessPin, String> {
        let expected = format!("user@{uid}.service");
        let group = property(properties, "ControlGroup")?;
        if property(properties, "Id")? != expected
            || property(properties, "LoadState")? != "loaded"
            || property(properties, "ActiveState")? != "active"
            || !group.starts_with('/')
            || Path::new(group).file_name().and_then(|name| name.to_str())
                != Some(expected.as_str())
            || candidates
                .iter()
                .any(|candidate| !Path::new(&candidate.path).starts_with(group))
        {
            return Err("current-user manager is not bound to the observed ancestor".into());
        }
        let pid = property(properties, "MainPID")?
            .parse::<u32>()
            .map_err(|_| "current-user manager PID unavailable")?;
        if pid <= 1 {
            return Err("current-user manager has no live PID".into());
        }
        let path = proc_root.join(pid.to_string());
        let directory = open_directory(&path).map_err(|reason| reason.to_string())?;
        if read_text(&directory_path(&directory, "comm"), 64)?.trim() != "systemd" {
            return Err("current-user manager process identity changed".into());
        }
        let stat = read_text(&directory_path(&directory, "stat"), 8192)?;
        let stat = parse_required_proc_stat_content(pid, &stat)
            .map_err(|_| "current-user manager birth evidence unavailable")?;
        let membership = WitnessPin::membership(&directory)?;
        if !Path::new(&membership).starts_with(group) {
            return Err("current-user manager is outside the reported cgroup".into());
        }
        let pin = WitnessPin {
            directory,
            path,
            identity: AttributionIdentity {
                pid,
                uid,
                start_id: pt_common::StartId::from_linux(&context.boot, stat.starttime, pid),
            },
            membership,
        };
        pin.validate(context)?;
        Ok(pin)
    }

    fn invalidate(unit: &mut OomdUnitPolicy, candidate: &Candidate, reason: impl AsRef<str>) {
        let previous = std::mem::take(&mut unit.unavailable);
        *unit = candidate.observation();
        unavailable(&mut unit.unavailable, reason);
        for reason in previous {
            unavailable(&mut unit.unavailable, reason);
        }
    }

    fn finish(report: &mut OomdPolicySnapshot, started: Instant) {
        report.duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        report.observed_at_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|elapsed| u64::try_from(elapsed.as_millis()).ok());
    }

    pub(super) fn collect<'a>(
        usages: impl Iterator<Item = &'a CgroupResourceUsage>,
        budget: Duration,
    ) -> OomdPolicySnapshot {
        collect_from(usages, budget, Path::new("/proc"), verify_cgroup, query)
    }

    fn collect_from<'a>(
        usages: impl Iterator<Item = &'a CgroupResourceUsage>,
        budget: Duration,
        proc_root: &Path,
        verify: impl Fn(&File) -> Result<(), String>,
        mut query: impl FnMut(OomdManager, &[String], Duration) -> Result<String, String>,
    ) -> OomdPolicySnapshot {
        let started = Instant::now();
        let deadline = started + budget.min(Duration::from_secs(2));
        let mut report = OomdPolicySnapshot::new();
        let context = match deadline_check(deadline).and_then(|()| Context::read(proc_root)) {
            Ok(context) => context,
            Err(reason) => {
                unavailable(&mut report.unavailable, reason);
                finish(&mut report, started);
                return report;
            }
        };
        let candidates = candidates(usages, &context, deadline, &mut report);
        if candidates.iter().any(|candidate| {
            matches!(candidate.manager, OomdManager::User { .. })
                || (candidate.unit.starts_with("user@") && candidate.unit.ends_with(".service"))
        }) {
            unavailable(&mut report.unavailable, "the user manager's own -.slice policy is not observed separately; user@UID.service properties describe the system manager's unit");
        }
        let mut pins = Vec::with_capacity(candidates.len());
        for candidate in &candidates {
            let mut unit = candidate.observation();
            let pin = deadline_check(deadline)
                .and_then(|()| ScopePin::new(candidate, &context, proc_root, &verify));
            match pin {
                Ok(pin) => pins.push(Some(pin)),
                Err(reason) => {
                    unavailable(&mut unit.unavailable, reason);
                    pins.push(None);
                }
            }
            report.units.push(unit);
        }
        // SAFETY: geteuid only reads the current process credentials.
        let uid = unsafe { libc::geteuid() };
        let user_indices: Vec<usize> = candidates
            .iter()
            .enumerate()
            .filter_map(|(index, candidate)| {
                (matches!(candidate.manager, OomdManager::User { uid: owner } if owner == uid)
                    && pins[index].is_some())
                .then_some(index)
            })
            .collect();
        let mut system_properties: Option<BTreeMap<String, Properties>> = None;
        let mut received = vec![false; candidates.len()];
        for manager in [OomdManager::System, OomdManager::User { uid }] {
            let indices: Vec<usize> = candidates
                .iter()
                .enumerate()
                .filter_map(|(index, candidate)| {
                    (candidate.manager == manager && pins[index].is_some()).then_some(index)
                })
                .collect();
            if indices.is_empty() && manager != OomdManager::System {
                continue;
            }
            let mut names: BTreeSet<String> = indices
                .iter()
                .map(|index| candidates[*index].unit.clone())
                .collect();
            let manager_pin = match manager {
                OomdManager::System => {
                    names.insert(OOMD_UNIT.to_string());
                    if !user_indices.is_empty() {
                        names.insert(format!("user@{uid}.service"));
                    }
                    Ok(None)
                }
                OomdManager::User { uid } => {
                    let selected: Vec<&Candidate> =
                        indices.iter().map(|index| &candidates[*index]).collect();
                    system_properties
                        .as_ref()
                        .and_then(|properties| properties.get(&format!("user@{uid}.service")))
                        .ok_or_else(|| {
                            "system-manager evidence for this user manager is unavailable"
                                .to_string()
                        })
                        .and_then(|properties| {
                            user_manager_pin(properties, uid, &context, proc_root, &selected)
                        })
                        .map(Some)
                }
            };
            let response = (|| {
                deadline_check(deadline)?;
                let manager_pin = manager_pin?;
                let names: Vec<String> = names.into_iter().collect();
                let output = query(
                    manager,
                    &names,
                    deadline.saturating_duration_since(Instant::now()),
                )?;
                deadline_check(deadline)?;
                if let Some(pin) = manager_pin {
                    pin.validate(&context)?;
                }
                parse_batch(&output, &names)
            })();
            match response {
                Ok(properties) => {
                    if manager == OomdManager::System {
                        match properties
                            .get(OOMD_UNIT)
                            .ok_or_else(|| "oomd service state unavailable".into())
                            .and_then(daemon_state)
                        {
                            Ok(state) => report.daemon = Some(state),
                            Err(reason) => unavailable(&mut report.unavailable, reason),
                        }
                    }
                    for index in indices {
                        match properties
                            .get(&candidates[index].unit)
                            .ok_or_else(|| "requested systemd policy is missing".into())
                            .and_then(|properties| unit_policy(&candidates[index], properties))
                        {
                            Ok(unit) => {
                                report.units[index] = unit;
                                received[index] = true;
                            }
                            Err(reason) => {
                                invalidate(&mut report.units[index], &candidates[index], reason)
                            }
                        }
                    }
                    if manager == OomdManager::System {
                        system_properties = Some(properties);
                    }
                }
                Err(reason) => {
                    unavailable(&mut report.unavailable, &reason);
                    for index in indices {
                        invalidate(&mut report.units[index], &candidates[index], &reason);
                    }
                }
            }
        }
        let after = deadline_check(deadline)
            .and_then(|()| Context::read(proc_root))
            .and_then(|after| {
                deadline_check(deadline)?;
                if context.same_reader_and_manager(&after) {
                    Ok(after)
                } else {
                    Err("reader or system manager identity changed during the policy query".into())
                }
            });
        if after.is_err() {
            report.daemon = None;
        }
        for (index, candidate) in candidates.iter().enumerate() {
            if matches!(candidate.manager, OomdManager::User { uid: other } if other != uid) {
                invalidate(&mut report.units[index], candidate, "foreign user manager is unavailable; no fallback to the system manager was used");
                continue;
            }
            if !received[index] {
                continue;
            }
            let valid = deadline_check(deadline)
                .and_then(|()| after.as_ref().map_err(Clone::clone))
                .and_then(|after| {
                    pins[index]
                        .as_ref()
                        .ok_or_else(|| "cgroup policy observation pin unavailable".to_string())?
                        .validate(candidate, after)
                })
                .and_then(|()| deadline_check(deadline));
            match valid {
                Ok(()) => {
                    let mut binding = candidate.binding.clone();
                    binding.directory_device = candidate.device;
                    binding.directory_inode = candidate.inode;
                    report.units[index].binding = Some(binding);
                    report.units[index].available = true;
                }
                Err(reason) => invalidate(&mut report.units[index], candidate, reason),
            }
        }
        if let Err(reason) = after {
            unavailable(&mut report.unavailable, reason);
        }
        finish(&mut report, started);
        report
    }

    #[cfg(test)]
    mod oomd_policy_tests {
        use super::*;
        use crate::collect::responsible_units::{CgroupMemoryHeadroom, CgroupMemoryScope};
        use std::cell::Cell;
        use std::fs;

        const BOOT: &str = "11111111-2222-4333-8444-555555555555";
        const GROUP: &str = "/system.slice/fixture.service";

        fn stat(pid: u32, comm: &str, birth: u64) -> String {
            let mut fields = vec!["0".to_string(); 50];
            fields[0] = "S".into();
            fields[1] = "1".into();
            fields[2] = pid.to_string();
            fields[3] = pid.to_string();
            fields[19] = birth.to_string();
            format!("{pid} ({comm}) {}\n", fields.join(" "))
        }

        fn properties(unit: &str, path: &str) -> String {
            format!(
                "Id={unit}\nLoadState=loaded\nActiveState=active\nSubState=running\nMainPID=42\nControlGroup={path}\nInvocationID=11111111222243338444555555555555\nManagedOOMMemoryPressure=kill\nManagedOOMMemoryPressureLimit=2147483647\nManagedOOMMemoryPressureDurationUSec=1min 30s\nManagedOOMSwap=auto\nManagedOOMPreference=none\nMemoryMin=0\nMemoryLow=4096\nMemoryHigh=524288\nMemoryMax=infinity\nEffectiveMemoryMax=1048576\nOOMPolicy=continue\nOOMScoreAdjust=-500\nOOMRules=\n"
            )
        }

        fn response(units: &[String]) -> String {
            units
                .iter()
                .map(|unit| match unit.as_str() {
                    "-.slice" => properties(unit, "/"),
                    "system.slice" => properties(unit, "/system.slice"),
                    "fixture.service" => properties(unit, GROUP),
                    OOMD_UNIT => properties(unit, "/system.slice/systemd-oomd.service"),
                    _ => panic!("unexpected fixture query {unit}"),
                })
                .collect::<Vec<_>>()
                .join("\n")
        }

        fn respawn_target() -> pt_common::ProcessIdentity {
            pt_common::ProcessIdentity::full(
                pt_common::ProcessId(42),
                pt_common::StartId::from_linux(BOOT, 100, 42),
                1000,
                Some(42),
                Some(42),
                pt_common::IdentityQuality::Full,
            )
        }

        #[test]
        fn respawn_service_requires_complete_matching_manager_properties() {
            let requested = ["fixture.service".to_string()];
            let text = properties(&requested[0], GROUP);
            let parsed = parse_batch(&text, &requested).unwrap();
            let props = &parsed[&requested[0]];
            let target = respawn_target();
            let observed = service_observation(&target, GROUP, props).unwrap();
            assert_eq!(observed.manager, OomdManager::System);
            assert_eq!(
                observed.stop_command_for_review(),
                "systemctl --system stop -- fixture.service"
            );
            assert!(observed.is_valid_for(&target));
            for key in [
                "Id",
                "LoadState",
                "ActiveState",
                "SubState",
                "MainPID",
                "ControlGroup",
                "InvocationID",
            ] {
                let mut missing = props.clone();
                missing.remove(key);
                assert!(
                    service_observation(&target, GROUP, &missing).is_err(),
                    "missing {key}"
                );
            }
            for (key, value) in [
                ("Id", "alias.service"),
                ("LoadState", "not-found"),
                ("ActiveState", "inactive"),
                ("SubState", "exited"),
                ("MainPID", "0"),
                ("MainPID", "bad"),
                ("ControlGroup", "/system.slice/other.service"),
                ("InvocationID", "00000000000000000000000000000000"),
                ("InvocationID", "unknown"),
            ] {
                let mut changed = props.clone();
                changed.insert(key.into(), value.into());
                assert!(
                    service_observation(&target, GROUP, &changed).is_err(),
                    "{key}={value}"
                );
            }
        }

        #[test]
        fn respawn_service_pin_rejects_process_reuse_moves_and_incomplete_evidence() {
            for change in [
                "birth",
                "owner",
                "membership",
                "pgid",
                "sid",
                "zombie",
                "unreadable",
            ] {
                let fixture = Fixture::new(true);
                let context = Context::read(&fixture.proc_root).unwrap();
                let target = respawn_target();
                let pin = service_process_pin(&target, &context, &fixture.proc_root).unwrap();
                assert!(pin.validate(&context).is_ok());
                let process = fixture.proc_root.join("42");
                match change {
                    "birth" => {
                        fs::write(process.join("stat"), stat(42, "replacement", 101)).unwrap()
                    }
                    "owner" => {
                        fs::write(process.join("status"), "Uid:\t1001\t1001\t1001\t1001\n").unwrap()
                    }
                    "membership" => {
                        fs::write(process.join("cgroup"), "0::/system.slice/other.service\n")
                            .unwrap()
                    }
                    "pgid" => fs::write(
                        process.join("stat"),
                        stat(42, "fixture", 100).replace("S 1 42 42", "S 1 43 42"),
                    )
                    .unwrap(),
                    "sid" => fs::write(
                        process.join("stat"),
                        stat(42, "fixture", 100).replace("S 1 42 42", "S 1 42 43"),
                    )
                    .unwrap(),
                    "zombie" => fs::write(
                        process.join("stat"),
                        stat(42, "fixture", 100).replace(") S ", ") Z "),
                    )
                    .unwrap(),
                    "unreadable" => fs::write(process.join("status"), "Name:\tfixture\n").unwrap(),
                    _ => unreachable!(),
                }
                assert!(
                    pin.validate(&context)
                        .and_then(|()| validate_service_job_control(&target, &pin))
                        .is_err(),
                    "{change}"
                );
            }
        }

        #[test]
        fn respawn_service_query_cache_and_total_budget_bound_observation() {
            let mut cache = BTreeMap::new();
            for index in 0..8 {
                cache.insert(
                    (OomdManager::System, format!("failed-{index}.service")),
                    None,
                );
            }
            let deadline = Instant::now() + Duration::from_secs(1);
            assert!(ServiceObserver::properties(
                &mut cache,
                deadline,
                OomdManager::System,
                "failed-0.service"
            )
            .is_err());
            assert!(ServiceObserver::properties(
                &mut cache,
                deadline,
                OomdManager::System,
                "new.service"
            )
            .unwrap_err()
            .contains("query limit"));
            let mut props = Properties::new();
            props.insert("Id".into(), "failed-0.service".into());
            cache.insert(
                (OomdManager::System, "failed-0.service".into()),
                Some(props.clone()),
            );
            assert_eq!(
                ServiceObserver::properties(
                    &mut cache,
                    deadline,
                    OomdManager::System,
                    "failed-0.service"
                )
                .unwrap(),
                props
            );
            assert!(ServiceObserver::properties(
                &mut cache,
                Instant::now(),
                OomdManager::System,
                "failed-0.service"
            )
            .is_err());
            assert_eq!(cache.len(), 8);
        }

        struct Fixture {
            proc_root: PathBuf,
            cgroup_root: PathBuf,
            usage: CgroupResourceUsage,
        }

        impl Fixture {
            fn new(leaf_available: bool) -> Self {
                let root = tempfile::tempdir().unwrap().keep();
                let proc_root = root.join("proc");
                let cgroup_root = root.join("cgroup");
                let leaf = cgroup_root.join("system.slice/fixture.service");
                fs::create_dir_all(&leaf).unwrap();
                fs::create_dir_all(proc_root.join("sys/kernel/random")).unwrap();
                fs::create_dir_all(proc_root.join("self/ns")).unwrap();
                fs::write(proc_root.join("sys/kernel/random/boot_id"), BOOT).unwrap();
                fs::write(proc_root.join("self/ns/mnt"), "").unwrap();
                fs::write(proc_root.join("self/ns/cgroup"), "").unwrap();
                fs::write(
                    proc_root.join("self/mountinfo"),
                    format!(
                        "36 25 0:42 / {} rw - cgroup2 cgroup rw\n",
                        cgroup_root.display()
                    ),
                )
                .unwrap();
                for (pid, comm, birth, uid, membership) in [
                    (1, "systemd", 50, 0, "/init.scope"),
                    (42, "fixture", 100, 1000, GROUP),
                ] {
                    let process = proc_root.join(pid.to_string());
                    fs::create_dir_all(process.join("ns")).unwrap();
                    fs::write(process.join("comm"), format!("{comm}\n")).unwrap();
                    fs::write(process.join("stat"), stat(pid, comm, birth)).unwrap();
                    fs::write(
                        process.join("status"),
                        format!("Uid:\t{uid}\t{uid}\t{uid}\t{uid}\n"),
                    )
                    .unwrap();
                    fs::write(process.join("cgroup"), format!("0::{membership}\n")).unwrap();
                    fs::hard_link(proc_root.join("self/ns/cgroup"), process.join("ns/cgroup"))
                        .unwrap();
                }
                let context = Context::read(&proc_root).unwrap();
                let metadata = fs::metadata(&leaf).unwrap();
                let binding = CgroupUsageBinding {
                    directory_device: metadata.dev(),
                    directory_inode: metadata.ino(),
                    mount_root: "/".into(),
                    mount_point: cgroup_root.to_str().unwrap().into(),
                    mount_namespace: context.mount_namespace.clone(),
                    cgroup_namespace: context.cgroup_namespace.clone(),
                    boot_id: BOOT.into(),
                    witness: AttributionIdentity {
                        pid: 42,
                        uid: 1000,
                        start_id: pt_common::StartId::from_linux(BOOT, 100, 42),
                    },
                };
                let scope = |path: &str, current| {
                    let metadata =
                        fs::metadata(cgroup_root.join(path.trim_start_matches('/'))).unwrap();
                    CgroupMemoryScope {
                        path: path.into(),
                        directory_device: metadata.dev(),
                        directory_inode: metadata.ino(),
                        memory_current_bytes: current,
                        memory_events_local: None,
                        memory_high: Some(CgroupMemoryLimit::Unlimited),
                        memory_max: Some(CgroupMemoryLimit::Finite { bytes: 1024 * 1024 }),
                        swap_current_bytes: Some(0),
                        swap_max: Some(CgroupMemoryLimit::Finite { bytes: 0 }),
                        high_headroom_bytes: None,
                        max_headroom_bytes: None,
                        swap_headroom_bytes: Some(0),
                        unavailable: Vec::new(),
                    }
                };
                let mut headroom = CgroupMemoryHeadroom::default();
                headroom.hierarchy_complete = true;
                headroom.scopes = vec![
                    scope(GROUP, leaf_available.then_some(4096)),
                    scope("/system.slice", Some(32_768)),
                ];
                let usage = CgroupResourceUsage {
                    available: leaf_available,
                    path: GROUP.into(),
                    scope: "cgroup_subtree",
                    observed_at_ms: Some(1),
                    binding: Some(binding),
                    memory_current_bytes: leaf_available.then_some(4096),
                    memory_peak_bytes: None,
                    memory_swap_current_bytes: None,
                    memory_headroom: Some(headroom),
                    cpu_stat: None,
                    cpu_rates: None,
                    cpu_pressure: None,
                    memory_pressure: None,
                    io_pressure: None,
                    unavailable: Vec::new(),
                };
                Self {
                    proc_root,
                    cgroup_root,
                    usage,
                }
            }

            fn candidate(&self) -> Candidate {
                let binding = self.usage.binding.as_ref().unwrap();
                Candidate::new(
                    GROUP,
                    binding.directory_device,
                    binding.directory_inode,
                    &self.usage,
                    binding,
                )
                .unwrap()
            }
        }

        #[test]
        fn loaded_properties_preserve_scaling_inheritance_and_effective_limits() {
            let fixture = Fixture::new(true);
            let text = properties("fixture.service", GROUP);
            let parsed = parse_batch(&text, &["fixture.service".into()]).unwrap();
            let policy = unit_policy(&fixture.candidate(), &parsed["fixture.service"]).unwrap();
            let Some(OomdPressureLimit::Percent { value }) = policy.pressure_limit else {
                panic!("expected a live percentage override")
            };
            assert!((value - 50.0).abs() < 0.000_001);
            assert_eq!(
                policy.pressure_duration,
                Some(OomdPressureDuration::Seconds { value: 90.0 })
            );
            assert_eq!(policy.memory_max, Some(CgroupMemoryLimit::Unlimited));
            assert_eq!(
                policy.effective_memory_max,
                Some(CgroupMemoryLimit::Finite { bytes: 1_048_576 })
            );
            assert_eq!(
                policy.memory_low,
                Some(CgroupMemoryLimit::Finite { bytes: 4096 })
            );
            assert_eq!(policy.oom_score_adjust, Some(-500));
            assert!(
                !policy.available,
                "property parsing alone cannot validate physical identity"
            );
            assert_eq!(pressure_limit("0"), Some(OomdPressureLimit::Inherit));
            assert_eq!(
                pressure_limit("4294967295"),
                Some(OomdPressureLimit::Percent { value: 100.0 })
            );
            assert!(
                pressure_limit("60%").is_none(),
                "display integers must not be mistaken for percentages"
            );
            assert_eq!(
                pressure_duration("[not set]"),
                Some(OomdPressureDuration::Inherit)
            );
            assert!(pressure_duration("500ms").is_none());
            assert!(pressure_duration("NaNs").is_none());
        }

        #[test]
        fn scope_oom_policy_is_reported_without_service_only_score_adjustment() {
            let fixture = Fixture::new(true);
            let mut candidate = fixture.candidate();
            candidate.unit = "fixture.scope".into();
            candidate.path = "/system.slice/fixture.scope".into();
            let text = properties(&candidate.unit, &candidate.path)
                .replace("OOMPolicy=continue", "OOMPolicy=kill")
                .replace("OOMRules=", "OOMRules=[unprintable]");
            let parsed = parse_batch(&text, &[candidate.unit.clone()]).unwrap();
            let policy = unit_policy(&candidate, &parsed[&candidate.unit]).unwrap();
            assert_eq!(policy.oom_policy.as_deref(), Some("kill"));
            assert!(policy.oom_score_adjust.is_none());
            assert!(policy.custom_oom_rules_present.is_none());
            assert!(!policy.available);
        }

        #[test]
        fn missing_properties_and_custom_rules_remain_explicit_unknowns() {
            let fixture = Fixture::new(true);
            let text = properties("fixture.service", GROUP)
                .replace("ManagedOOMMemoryPressureLimit=2147483647\n", "")
                .replace("ManagedOOMMemoryPressureDurationUSec=1min 30s\n", "")
                .replace("ManagedOOMSwap=auto", "ManagedOOMSwap=unsupported")
                .replace("ManagedOOMPreference=none", "ManagedOOMPreference=omit")
                .replace("OOMRules=", "OOMRules=custom-high-pressure");
            let parsed = parse_batch(&text, &["fixture.service".into()]).unwrap();
            let policy = unit_policy(&fixture.candidate(), &parsed["fixture.service"]).unwrap();
            assert!(policy.pressure_limit.is_none());
            assert!(policy.pressure_duration.is_none());
            assert!(policy.managed_oom_swap.is_none());
            assert_eq!(policy.preference, Some(ManagedOomPreference::Omit));
            assert_eq!(policy.custom_oom_rules_present, Some(true));
            assert!(policy
                .unavailable
                .iter()
                .any(|reason| reason.contains("not evaluated")));
            assert!(policy
                .unavailable
                .iter()
                .any(|reason| reason.contains("immunity")));
            let snapshot = OomdPolicySnapshot::new();
            assert!(!snapshot.complete && !snapshot.automatic_action_authorized);
            assert!(
                !snapshot.global_thresholds_available
                    && !snapshot.custom_oom_rules_semantics_available
            );
        }

        #[test]
        fn batched_properties_reject_aliases_duplicates_and_partial_responses() {
            let text = properties("fixture.service", GROUP);
            let requested = vec!["fixture.service".into()];
            for invalid in [
                text.replace("Id=fixture.service", "Id=alias.service"),
                format!("{text}Id=fixture.service\n"),
                format!("{text}\n{text}"),
                text.replace("LoadState=loaded", "LoadState"),
                text.trim_end_matches('\n').to_string(),
            ] {
                assert!(parse_batch(&invalid, &requested).is_err());
            }
            assert!(
                parse_batch(&text, &["fixture.service".into(), "other.service".into()]).is_err()
            );
            assert!(parse_batch(&"a".repeat(MAX_OUTPUT + 1), &requested).is_err());
            let candidate = Fixture::new(true).candidate();
            let wrong_scope = text.replace(GROUP, "/system.slice/other.service");
            let parsed = parse_batch(&wrong_scope, &requested).unwrap();
            assert!(unit_policy(&candidate, &parsed["fixture.service"]).is_err());
        }

        #[test]
        fn unit_selection_keeps_manager_identity_and_literal_names() {
            assert_eq!(
                unit_for_path("/").unwrap(),
                (OomdManager::System, "-.slice".into())
            );
            assert_eq!(
                unit_for_path("/user.slice/user-1000.slice/user@1000.service").unwrap(),
                (OomdManager::System, "user@1000.service".into()),
            );
            assert_eq!(
                unit_for_path(
                    "/user.slice/user-1000.slice/user@1000.service/app.slice/app-foo\\x2dbar.scope"
                )
                .unwrap(),
                (
                    OomdManager::User { uid: 1000 },
                    "app-foo\\x2dbar.scope".into()
                ),
            );
            for invalid in [
                "/system.slice/evil*.service",
                "/system.slice/../fixture.service",
                "/system.slice/--all.service",
                "/system.slice/fixture@.service",
                "/system.slice/bad\\xzz.service",
                "/system.slice//fixture.service",
                "/user@name.service/fixture.service",
            ] {
                assert!(unit_for_path(invalid).is_err(), "{invalid}");
            }
        }

        #[test]
        fn live_collection_deduplicates_ancestors_even_without_leaf_counters() {
            for leaf_available in [true, false] {
                let fixture = Fixture::new(leaf_available);
                let calls = Cell::new(0);
                let report = collect_from(
                    [&fixture.usage, &fixture.usage].into_iter(),
                    Duration::from_secs(2),
                    &fixture.proc_root,
                    |_| Ok(()),
                    |manager, units, timeout| {
                        assert_eq!(manager, OomdManager::System);
                        assert!(timeout > Duration::ZERO && timeout <= Duration::from_secs(2));
                        calls.set(calls.get() + 1);
                        Ok(response(units))
                    },
                );
                assert_eq!(calls.get(), 1);
                assert_eq!(
                    report.units.len(),
                    3,
                    "shared ancestry must be queried once"
                );
                assert!(report
                    .units
                    .iter()
                    .all(|unit| unit.available && unit.binding.is_some()));
                assert!(report.units.iter().any(|unit| unit.unit == "-.slice"));
                let parent = report
                    .units
                    .iter()
                    .find(|unit| unit.unit == "system.slice")
                    .unwrap();
                assert_eq!(
                    parent.managed_oom_memory_pressure,
                    Some(ManagedOomMode::Kill)
                );
                assert!(!report.complete && !report.automatic_action_authorized);
                if !leaf_available {
                    assert!(report
                        .unavailable
                        .iter()
                        .any(|reason| reason.contains("leaf counters")));
                }
                serde_json::to_string(&report).unwrap();
            }
        }

        #[test]
        fn changed_directories_processes_namespaces_and_mounts_invalidate_policy() {
            for change in [
                "directory",
                "birth",
                "placement",
                "namespace",
                "mount",
                "reader",
            ] {
                let fixture = Fixture::new(true);
                let calls = Cell::new(0);
                let report = collect_from(
                    std::iter::once(&fixture.usage),
                    Duration::from_secs(2),
                    &fixture.proc_root,
                    |_| Ok(()),
                    |_, units, _| {
                        calls.set(calls.get() + 1);
                        let output = response(units);
                        match change {
                            "directory" => {
                                let path = fixture.cgroup_root.join("system.slice/fixture.service");
                                fs::rename(
                                    &path,
                                    fixture.cgroup_root.join("system.slice/retained.service"),
                                )
                                .unwrap();
                                fs::create_dir(&path).unwrap();
                            }
                            "birth" => fs::write(
                                fixture.proc_root.join("42/stat"),
                                stat(42, "fixture", 101),
                            )
                            .unwrap(),
                            "placement" => {
                                fs::write(fixture.proc_root.join("42/cgroup"), "0::/other.scope\n")
                                    .unwrap()
                            }
                            "namespace" => {
                                let path = fixture.proc_root.join("42/ns/cgroup");
                                fs::rename(&path, fixture.proc_root.join("42/ns/retained-cgroup"))
                                    .unwrap();
                                fs::write(path, "new namespace").unwrap();
                            }
                            "mount" => fs::write(
                                fixture.proc_root.join("self/mountinfo"),
                                format!(
                                    "36 25 0:42 / {} rw - cgroup2 cgroup rw\n",
                                    fixture.cgroup_root.join("system.slice").display()
                                ),
                            )
                            .unwrap(),
                            _ => {
                                let path = fixture.proc_root.join("self/ns/mnt");
                                fs::rename(&path, fixture.proc_root.join("self/ns/retained-mnt"))
                                    .unwrap();
                                fs::write(path, "new namespace").unwrap();
                            }
                        }
                        Ok(output)
                    },
                );
                assert_eq!(
                    calls.get(),
                    1,
                    "{change}: the query must be reached before invalidation"
                );
                assert_eq!(report.units.len(), 3);
                assert!(
                    report
                        .units
                        .iter()
                        .all(|unit| !unit.available && unit.binding.is_none()),
                    "{change}"
                );
            }
        }

        #[test]
        fn exhausted_budget_and_failed_queries_never_manufacture_policy() {
            let report = collect_from(
                std::iter::empty(),
                Duration::ZERO,
                Path::new("/unavailable-proc"),
                |_| panic!("expired observation must not open a cgroup"),
                |_, _, _| panic!("expired observation must not invoke systemctl"),
            );
            assert!(report.units.is_empty() && report.daemon.is_none());
            assert!(report
                .unavailable
                .iter()
                .any(|reason| reason.contains("budget")));
            let fixture = Fixture::new(true);
            let report = collect_from(
                std::iter::once(&fixture.usage),
                Duration::from_secs(2),
                &fixture.proc_root,
                |_| Ok(()),
                |_, _, _| Err("system manager inaccessible".into()),
            );
            assert!(report.daemon.is_none());
            assert_eq!(report.units.len(), 3);
            assert!(report
                .units
                .iter()
                .all(|unit| !unit.available && unit.managed_oom_memory_pressure.is_none()));
        }
    }
}

/// Ready-to-restart service state from the current user's actual systemd manager.
/// Cgroup-only fallback evidence is deliberately insufficient for this type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemdUserServiceState {
    pub unit: String,
    pub main_pid: u32,
    pub control_group: String,
    pub invocation_id: String,
}

#[cfg(target_os = "linux")]
const USER_RESTART_PROPERTIES: &str = "--property=Id,LoadState,ActiveState,SubState,MainPID,ControlPID,ControlGroup,InvocationID,Type,KillMode,Delegate,CanStart,CanStop,RefuseManualStart,RefuseManualStop,DefaultDependencies,Requires,Wants,Requisite,BindsTo,Upholds,Conflicts,ConflictedBy,ConsistsOf,BoundBy,RequiredBy,RequisiteOf,PropagatesStopTo,OnFailure,OnSuccess,FailureAction,SuccessAction,StartLimitAction,StopWhenUnneeded";

/// Names passed to systemctl must name one literal service, never a pattern,
/// option, path, template without an instance, or escaped alternative spelling.
pub fn is_literal_service_unit(unit: &str) -> bool {
    unit.len() <= 255
        && unit.len() > ".service".len()
        && unit.ends_with(".service")
        && !unit.starts_with(['-', '.'])
        && !unit.ends_with("@.service")
        && unit
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.@:-".contains(&byte))
}

/// Query the current user's manager, with no fallback to the system manager or
/// a guessed unit. The timeout includes the tool runner's termination grace.
#[cfg(target_os = "linux")]
pub fn query_systemd_user_service(
    unit: &str,
    uid: u32,
    timeout: Duration,
) -> Result<SystemdUserServiceState, String> {
    let started = std::time::Instant::now();
    if !is_literal_service_unit(unit) {
        return Err("restart requires one literal .service unit".to_string());
    }
    let output = run_user_systemctl(
        uid,
        &["show", "--all", USER_RESTART_PROPERTIES, "--", unit],
        timeout,
    )?;
    let state = parse_systemd_user_service(&output.stdout_str())?;
    if state.unit != unit {
        return Err("systemd returned an alias or a different service identity".to_string());
    }
    // Every service implicitly Requires its slice. Permit only the manager's
    // perpetual root slice, and prove its START transaction cannot pull in any
    // further units. Even active ordinary slices/targets can expand a start job.
    let remaining = timeout
        .checked_sub(started.elapsed())
        .ok_or_else(|| "user-manager scope proof exhausted its budget".to_string())?;
    let root = run_user_systemctl(
        uid,
        &["show", "--all", USER_RESTART_PROPERTIES, "--", "-.slice"],
        remaining,
    )?;
    validate_user_root_slice(&root.stdout_str())?;
    Ok(state)
}

/// Run a literal command against `/run/user/<uid>/bus`. ToolRunner clears the
/// environment, so passing --user alone cannot select the user's manager; using
/// inherited DBUS_SESSION_BUS_ADDRESS would also permit a different manager.
#[cfg(target_os = "linux")]
pub(crate) fn run_user_systemctl(
    uid: u32,
    args: &[&str],
    timeout: Duration,
) -> Result<crate::collect::tool_runner::ToolOutput, String> {
    use crate::collect::tool_runner::{ToolConfig, ToolRunner};
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    use std::time::Instant;

    let started = Instant::now();
    // SAFETY: geteuid only reads the caller's credentials.
    if uid != unsafe { libc::geteuid() } {
        return Err("restart is restricted to the current user's manager".to_string());
    }
    let runtime = format!("/run/user/{uid}");
    let directory = std::fs::symlink_metadata(&runtime)
        .map_err(|error| format!("user manager runtime directory unavailable: {error}"))?;
    if !directory.is_dir() || directory.uid() != uid || directory.mode() & 0o077 != 0 {
        return Err("user manager runtime directory is not private to this user".to_string());
    }
    let bus = std::fs::symlink_metadata(format!("{runtime}/bus"))
        .map_err(|error| format!("user manager bus unavailable: {error}"))?;
    if !bus.file_type().is_socket() || bus.uid() != uid {
        return Err("user manager bus is not a socket owned by this user".to_string());
    }
    let systemctl = ["/usr/bin/systemctl", "/bin/systemctl"]
        .into_iter()
        .find(|path| std::path::Path::new(path).is_file())
        .ok_or_else(|| "systemctl is unavailable".to_string())?;
    let env = ["/usr/bin/env", "/bin/env"]
        .into_iter()
        .find(|path| std::path::Path::new(path).is_file())
        .ok_or_else(|| "env is unavailable".to_string())?;
    let owned_args = user_systemctl_arguments(uid, systemctl, args);
    let borrowed_args: Vec<&str> = owned_args.iter().map(String::as_str).collect();
    // ToolRunner allows 500 ms for SIGTERM cleanup and polls every 10 ms. Reserve
    // that time before spawning, rather than exceeding the caller's whole budget.
    let command_timeout = timeout
        .checked_sub(started.elapsed())
        .and_then(|remaining| remaining.checked_sub(Duration::from_millis(600)))
        .filter(|remaining| *remaining >= Duration::from_millis(1))
        .ok_or_else(|| "systemctl time budget exhausted before invocation".to_string())?;
    let config = ToolConfig {
        default_timeout: command_timeout,
        budget_ms: u64::try_from(command_timeout.as_millis()).unwrap_or(u64::MAX),
        max_output_bytes: 64 * 1024,
        use_nice: false,
        use_ionice: false,
        ..ToolConfig::default()
    };
    let output = ToolRunner::new(config)
        .run_tool(env, &borrowed_args, Some(command_timeout))
        .map_err(|error| format!("systemctl failed: {error}"))?;
    if started.elapsed() >= timeout || output.timed_out {
        return Err("systemctl time budget exhausted".to_string());
    }
    if output.truncated {
        return Err("systemctl evidence exceeded the output limit".to_string());
    }
    if !output.success() {
        return Err(format!(
            "systemctl exited with {:?}: {}",
            output.exit_code,
            output.stderr_str().trim()
        ));
    }
    Ok(output)
}

#[cfg(any(target_os = "linux", test))]
fn user_systemctl_arguments(uid: u32, systemctl: &str, args: &[&str]) -> Vec<String> {
    let mut result = vec![
        format!("XDG_RUNTIME_DIR=/run/user/{uid}"),
        format!("DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/{uid}/bus"),
        systemctl.to_string(),
        "--user".to_string(),
        "--no-pager".to_string(),
        "--no-ask-password".to_string(),
    ];
    result.extend(args.iter().map(|argument| (*argument).to_string()));
    result
}

/// Parse complete properties without turning missing or duplicate evidence into
/// empty dependency lists. `show --all` is required to retain empty properties.
#[cfg(any(target_os = "linux", test))]
fn user_unit_properties(output: &str) -> Result<HashMap<&str, &str>, String> {
    let mut properties = HashMap::new();
    if !output.ends_with('\n') {
        return Err("incomplete systemd service evidence".to_string());
    }
    for line in output.lines() {
        let (key, value) = line
            .split_once('=')
            .ok_or_else(|| "malformed systemd service property".to_string())?;
        if properties.insert(key, value).is_some() {
            return Err(format!("duplicate systemd service property {key}"));
        }
    }
    Ok(properties)
}

#[cfg(any(target_os = "linux", test))]
fn required_user_property<'a>(
    properties: &HashMap<&str, &'a str>,
    key: &str,
) -> Result<&'a str, String> {
    properties
        .get(key)
        .copied()
        .ok_or_else(|| format!("missing systemd service property {key}"))
}

/// A restart recursively adds START jobs for forward requirements, even if they
/// are already active, and STOP jobs for conflicts. No dependency-bypass mode is
/// used: require an isolated service and prove the sole root-slice START is inert.
#[cfg(any(target_os = "linux", test))]
fn validate_user_start_scope(properties: &HashMap<&str, &str>, root: bool) -> Result<(), String> {
    let requires = required_user_property(properties, "Requires")?;
    if requires != if root { "" } else { "-.slice" } {
        return Err(format!(
            "bounded restart requires DefaultDependencies=no and Slice=-.slice; Requires={requires}"
        ));
    }
    for key in [
        "Wants",
        "Requisite",
        "BindsTo",
        "Upholds",
        "Conflicts",
        "ConflictedBy",
        "OnFailure",
        "OnSuccess",
    ] {
        let actual = required_user_property(properties, key)?;
        if !actual.is_empty() {
            return Err(format!(
                "service transaction would extend its scope: {key}={actual}"
            ));
        }
    }
    for (key, expected) in [
        ("DefaultDependencies", "no"),
        ("FailureAction", "none"),
        ("SuccessAction", "none"),
        ("StartLimitAction", "none"),
        ("StopWhenUnneeded", "no"),
    ] {
        let actual = required_user_property(properties, key)?;
        if actual != expected {
            return Err(format!(
                "service transaction has unsafe side effects: {key}={actual}"
            ));
        }
    }
    Ok(())
}

#[cfg(any(target_os = "linux", test))]
fn validate_user_root_slice(output: &str) -> Result<(), String> {
    let properties = user_unit_properties(output)?;
    for (key, expected) in [
        ("Id", "-.slice"),
        ("LoadState", "loaded"),
        ("ActiveState", "active"),
    ] {
        if required_user_property(&properties, key)? != expected {
            return Err(format!(
                "user manager root slice is unavailable or changed: {key}"
            ));
        }
    }
    // RequiredBy/BoundBy are intentionally not rejected here: this perpetual
    // slice receives START, never STOP/RESTART, so reverse propagation cannot
    // occur. Its RequiredBy list normally includes every service in this slice.
    validate_user_start_scope(&properties, true)
}

/// Require a complete ready state and no stop/restart propagation to other units.
/// Only simple/exec services with control-group termination are supported.
#[cfg(any(target_os = "linux", test))]
fn parse_systemd_user_service(output: &str) -> Result<SystemdUserServiceState, String> {
    let properties = user_unit_properties(output)?;
    validate_user_start_scope(&properties, false)?;
    let required = |key: &str| required_user_property(&properties, key);
    for (key, expected) in [
        ("LoadState", "loaded"),
        ("ActiveState", "active"),
        ("SubState", "running"),
        ("ControlPID", "0"),
        ("KillMode", "control-group"),
        ("Delegate", "no"),
        ("CanStart", "yes"),
        ("CanStop", "yes"),
        ("RefuseManualStart", "no"),
        ("RefuseManualStop", "no"),
        ("ConsistsOf", ""),
        ("BoundBy", ""),
        ("RequiredBy", ""),
        ("RequisiteOf", ""),
        ("PropagatesStopTo", ""),
    ] {
        let actual = required(key)?;
        if actual != expected {
            return Err(format!(
                "service is not eligible for bounded restart: {key}={actual}"
            ));
        }
    }
    if !matches!(required("Type")?, "simple" | "exec") {
        return Err("bounded restart requires Type=simple or Type=exec".to_string());
    }
    let unit = required("Id")?;
    if !is_literal_service_unit(unit) {
        return Err("systemd returned an invalid literal service name".to_string());
    }
    let main_pid = required("MainPID")?
        .parse::<u32>()
        .ok()
        .filter(|pid| *pid > 1)
        .ok_or_else(|| "systemd returned no usable MainPID".to_string())?;
    Ok(SystemdUserServiceState {
        unit: unit.to_string(),
        main_pid,
        control_group: required("ControlGroup")?.to_string(),
        invocation_id: required("InvocationID")?.to_string(),
    })
}

/// Systemd unit information for a process.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SystemdUnit {
    /// Full unit name (e.g., "nginx.service", "session-1.scope").
    pub name: String,

    /// Unit type (service, scope, slice, socket, etc.).
    pub unit_type: SystemdUnitType,

    /// Current active state.
    pub active_state: SystemdActiveState,

    /// Sub-state (running, exited, dead, etc.).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sub_state: Option<String>,

    /// Main PID of the unit (for services).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub main_pid: Option<u32>,

    /// Control PID (for units with control processes).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub control_pid: Option<u32>,

    /// Fragment path (unit file location).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fragment_path: Option<String>,

    /// Unit description.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,

    /// Whether this process is the main process of the unit.
    pub is_main_process: bool,

    /// Provenance tracking.
    pub provenance: SystemdProvenance,
}

/// Systemd unit type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SystemdUnitType {
    /// .service units (daemons, services).
    Service,
    /// .scope units (externally started processes).
    Scope,
    /// .slice units (resource management).
    Slice,
    /// .socket units (socket activation).
    Socket,
    /// .target units (synchronization points).
    Target,
    /// .mount units (mount points).
    Mount,
    /// .timer units (timer activation).
    Timer,
    /// .path units (path-based activation).
    Path,
    /// Unknown or not a systemd unit.
    #[default]
    Unknown,
}

impl SystemdUnitType {
    /// Parse unit type from unit name suffix.
    pub fn from_unit_name(name: &str) -> Self {
        if name.ends_with(".service") {
            SystemdUnitType::Service
        } else if name.ends_with(".scope") {
            SystemdUnitType::Scope
        } else if name.ends_with(".slice") {
            SystemdUnitType::Slice
        } else if name.ends_with(".socket") {
            SystemdUnitType::Socket
        } else if name.ends_with(".target") {
            SystemdUnitType::Target
        } else if name.ends_with(".mount") {
            SystemdUnitType::Mount
        } else if name.ends_with(".timer") {
            SystemdUnitType::Timer
        } else if name.ends_with(".path") {
            SystemdUnitType::Path
        } else {
            SystemdUnitType::Unknown
        }
    }
}

/// Systemd active state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SystemdActiveState {
    /// Unit is active and running.
    Active,
    /// Unit is being activated.
    Activating,
    /// Unit is being deactivated.
    Deactivating,
    /// Unit is inactive (stopped).
    Inactive,
    /// Unit has failed.
    Failed,
    /// Unit is being reloaded.
    Reloading,
    /// Unknown state.
    #[default]
    Unknown,
}

impl SystemdActiveState {
    /// Parse active state from string.
    pub fn parse(s: &str) -> Self {
        match s.to_lowercase().as_str() {
            "active" => SystemdActiveState::Active,
            "activating" => SystemdActiveState::Activating,
            "deactivating" => SystemdActiveState::Deactivating,
            "inactive" => SystemdActiveState::Inactive,
            "failed" => SystemdActiveState::Failed,
            "reloading" => SystemdActiveState::Reloading,
            _ => SystemdActiveState::Unknown,
        }
    }

    /// Whether the unit is in a running/active state.
    pub fn is_running(&self) -> bool {
        matches!(
            self,
            SystemdActiveState::Active | SystemdActiveState::Reloading
        )
    }
}

/// Provenance tracking for systemd data.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SystemdProvenance {
    /// Source of the unit info (systemctl, cgroup_path, etc.).
    pub source: SystemdDataSource,

    /// Any warnings during collection.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Source of systemd unit information.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SystemdDataSource {
    /// From `systemctl show` command.
    SystemctlShow,
    /// From cgroup path parsing.
    CgroupPath,
    /// Not available.
    #[default]
    None,
}

/// Collect systemd unit information for a process.
///
/// First tries `systemctl show`, falls back to cgroup path parsing.
///
/// # Arguments
/// * `pid` - Process ID
/// * `cgroup_unit` - Unit name from cgroup path (fallback)
///
/// # Returns
/// * `Option<SystemdUnit>` - Unit info or None if not managed by systemd
pub fn collect_systemd_unit(pid: u32, cgroup_unit: Option<&str>) -> Option<SystemdUnit> {
    if let Some(unit_name) = cgroup_unit {
        // Try systemctl show first
        if let Some(unit) = query_systemctl(unit_name, pid) {
            return Some(unit);
        }

        // Fall back to cgroup path info
        return Some(unit_from_cgroup_path(unit_name, pid));
    }

    None
}

/// Query systemctl for unit information.
fn query_systemctl(unit_name: &str, pid: u32) -> Option<SystemdUnit> {
    // Properties to query
    let properties = [
        "Id",
        "ActiveState",
        "SubState",
        "MainPID",
        "ControlPID",
        "FragmentPath",
        "Description",
    ];

    let property_arg = properties.join(",");
    let output = run_tool(
        "systemctl",
        &["show", "--property", &property_arg, unit_name],
        Some(Duration::from_secs(5)),
        None,
    )
    .ok()?;

    if !output.success() {
        return None;
    }

    let stdout = output.stdout_str();
    parse_systemctl_output(&stdout, pid)
}

/// Parse systemctl show output.
pub fn parse_systemctl_output(output: &str, pid: u32) -> Option<SystemdUnit> {
    let props = parse_properties(output);

    // Get unit name (Id)
    let name = props.get("Id")?.clone();

    // Skip if it's just "-" or empty (not managed by systemd)
    if name.is_empty() || name == "-" {
        return None;
    }

    let unit_type = SystemdUnitType::from_unit_name(&name);

    let active_state = props
        .get("ActiveState")
        .map(|s| SystemdActiveState::parse(s))
        .unwrap_or_default();

    let sub_state = props
        .get("SubState")
        .cloned()
        .filter(|s| !s.is_empty() && s != "-");

    let main_pid = props
        .get("MainPID")
        .and_then(|s| s.parse::<u32>().ok())
        .filter(|&p| p > 0);

    let control_pid = props
        .get("ControlPID")
        .and_then(|s| s.parse::<u32>().ok())
        .filter(|&p| p > 0);

    let fragment_path = props
        .get("FragmentPath")
        .cloned()
        .filter(|s| !s.is_empty() && s != "-");

    let description = props
        .get("Description")
        .cloned()
        .filter(|s| !s.is_empty() && s != "-");

    // Check if this PID is the main process
    let is_main_process = main_pid.map(|mp| mp == pid).unwrap_or(false);

    Some(SystemdUnit {
        name,
        unit_type,
        active_state,
        sub_state,
        main_pid,
        control_pid,
        fragment_path,
        description,
        is_main_process,
        provenance: SystemdProvenance {
            source: SystemdDataSource::SystemctlShow,
            warnings: Vec::new(),
        },
    })
}

/// Parse key=value properties from systemctl output.
fn parse_properties(output: &str) -> HashMap<String, String> {
    let mut props = HashMap::new();

    for line in output.lines() {
        if let Some((key, value)) = line.split_once('=') {
            props.insert(key.to_string(), value.to_string());
        }
    }

    props
}

/// Create unit info from cgroup path (fallback).
fn unit_from_cgroup_path(unit_name: &str, _pid: u32) -> SystemdUnit {
    let unit_type = SystemdUnitType::from_unit_name(unit_name);

    SystemdUnit {
        name: unit_name.to_string(),
        unit_type,
        active_state: SystemdActiveState::Unknown,
        sub_state: None,
        main_pid: None,
        control_pid: None,
        fragment_path: None,
        description: None,
        is_main_process: false,
        provenance: SystemdProvenance {
            source: SystemdDataSource::CgroupPath,
            warnings: vec!["Unit info from cgroup path only; systemctl unavailable".to_string()],
        },
    }
}

/// Check if systemd is available on the system.
pub fn is_systemd_available() -> bool {
    // Check if systemctl exists and is functional
    run_tool(
        "systemctl",
        &["--version"],
        Some(Duration::from_secs(2)),
        None,
    )
    .map(|o| o.success())
    .unwrap_or(false)
}

/// Check if a process is managed by systemd.
pub fn is_systemd_managed(pid: u32) -> bool {
    let pid_str = pid.to_string();
    run_tool(
        "systemctl",
        &["status", &pid_str],
        Some(Duration::from_secs(2)),
        None,
    )
    .map(|o| o.success())
    .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn respawn_service_manager_scope_requires_a_literal_leaf_and_matching_user() {
        assert_eq!(
            service_manager_at_path("/system.slice/work.slice/worker.service", 1000),
            Some((OomdManager::System, "worker.service"))
        );
        assert_eq!(
            service_manager_at_path(
                "/user.slice/user-1000.slice/user@1000.service/app.slice/worker.service",
                1000
            ),
            Some((OomdManager::User { uid: 1000 }, "worker.service"))
        );
        for path in [
            "/user.slice/user-1001.slice/user@1001.service/worker.service",
            "/user.slice/user-1000.slice/user@1000.service",
            "/user.slice/user-1000.slice/session-1.scope",
            "/system.slice/user@1000.service",
            "/system.slice/worker.service/delegated.service",
            "/system.slice/docker-deadbeef.scope/worker.service",
            "/system.slice/../worker.service",
            "/system.slice//worker.service",
            "/system.slice/worker*.service",
            "/system.slice/worker@.service",
            "/system.slice/-worker.service",
            "/system.slice/worker.service\n",
        ] {
            assert!(service_manager_at_path(path, 1000).is_none(), "{path}");
        }
    }

    fn isolated_user_service() -> String {
        [
            "Id=pt-restart-test.service",
            "LoadState=loaded",
            "ActiveState=active",
            "SubState=running",
            "MainPID=1234",
            "ControlPID=0",
            "ControlGroup=/user.slice/user-1000.slice/user@1000.service/pt-restart-test.service",
            "InvocationID=1234567890abcdef1234567890abcdef",
            "Type=exec",
            "KillMode=control-group",
            "Delegate=no",
            "CanStart=yes",
            "CanStop=yes",
            "RefuseManualStart=no",
            "RefuseManualStop=no",
            "DefaultDependencies=no",
            "Requires=-.slice",
            "Wants=",
            "Requisite=",
            "BindsTo=",
            "Upholds=",
            "Conflicts=",
            "ConflictedBy=",
            "ConsistsOf=",
            "BoundBy=",
            "RequiredBy=",
            "RequisiteOf=",
            "PropagatesStopTo=",
            "OnFailure=",
            "OnSuccess=",
            "FailureAction=none",
            "SuccessAction=none",
            "StartLimitAction=none",
            "StopWhenUnneeded=no",
            "",
        ]
        .join("\n")
    }

    #[test]
    fn user_service_requires_complete_inert_transaction_scope() {
        let fixture = isolated_user_service();
        let state = parse_systemd_user_service(&fixture).expect("isolated service");
        assert_eq!(state.main_pid, 1234);
        assert_eq!(state.unit, "pt-restart-test.service");
        for key in [
            "Wants",
            "Requisite",
            "BindsTo",
            "Upholds",
            "Conflicts",
            "ConflictedBy",
            "ConsistsOf",
            "BoundBy",
            "RequiredBy",
            "RequisiteOf",
            "PropagatesStopTo",
            "OnFailure",
            "OnSuccess",
        ] {
            let old = format!("{key}=\n");
            let expanded = fixture.replace(&old, &format!("{key}=other.service\n"));
            assert!(parse_systemd_user_service(&expanded).is_err(), "{key}");
            assert!(
                parse_systemd_user_service(&fixture.replace(&old, "")).is_err(),
                "missing {key}"
            );
        }
        for (before, after) in [
            ("Requires=-.slice", "Requires=basic.target -.slice"),
            ("Requires=-.slice", "Requires=app.slice"),
            ("DefaultDependencies=no", "DefaultDependencies=yes"),
            ("FailureAction=none", "FailureAction=exit"),
            ("SuccessAction=none", "SuccessAction=exit-force"),
            ("StartLimitAction=none", "StartLimitAction=reboot"),
            ("StopWhenUnneeded=no", "StopWhenUnneeded=yes"),
            ("KillMode=control-group", "KillMode=process"),
            ("Delegate=no", "Delegate=yes"),
            ("ControlPID=0", "ControlPID=4321"),
            ("Type=exec", "Type=oneshot"),
            ("ActiveState=active", "ActiveState=activating"),
            ("SubState=running", "SubState=exited"),
            ("MainPID=1234", "MainPID=0"),
            ("CanStop=yes", "CanStop=no"),
            ("RefuseManualStart=no", "RefuseManualStart=yes"),
        ] {
            assert!(
                parse_systemd_user_service(&fixture.replace(before, after)).is_err(),
                "{after}"
            );
        }
        assert!(parse_systemd_user_service(&format!("{fixture}MainPID=4321\n")).is_err());
        assert!(parse_systemd_user_service(fixture.trim_end()).is_err());
    }

    #[test]
    fn root_slice_start_proof_rejects_outward_jobs_but_not_reverse_dependents() {
        let fixture = isolated_user_service()
            .replace("Id=pt-restart-test.service", "Id=-.slice")
            .replace("Requires=-.slice", "Requires=")
            .replace(
                "RequiredBy=\n",
                "RequiredBy=pt-restart-test.service other.service\n",
            );
        validate_user_root_slice(&fixture).expect("perpetual root-slice START is inert");
        for (before, after) in [
            ("Requires=\n", "Requires=basic.target\n"),
            ("Wants=\n", "Wants=unrelated.service\n"),
            ("Conflicts=\n", "Conflicts=other.service\n"),
            ("ActiveState=active", "ActiveState=inactive"),
            ("OnFailure=\n", "OnFailure=recovery.service\n"),
            ("FailureAction=none", "FailureAction=exit"),
        ] {
            assert!(
                validate_user_root_slice(&fixture.replace(before, after)).is_err(),
                "{after}"
            );
        }
    }

    #[test]
    fn user_manager_command_has_explicit_scope_and_literal_arguments() {
        let args = user_systemctl_arguments(
            1234,
            "/usr/bin/systemctl",
            &[
                "--job-mode=fail",
                "try-restart",
                "--",
                "worker@blue.service",
            ],
        );
        assert_eq!(args[0], "XDG_RUNTIME_DIR=/run/user/1234");
        assert_eq!(
            args[1],
            "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1234/bus"
        );
        assert_eq!(
            &args[2..],
            &[
                "/usr/bin/systemctl",
                "--user",
                "--no-pager",
                "--no-ask-password",
                "--job-mode=fail",
                "try-restart",
                "--",
                "worker@blue.service",
            ]
        );
        for name in [
            "worker.service",
            "worker@blue.service",
            "build-worker_1.service",
        ] {
            assert!(is_literal_service_unit(name), "{name}");
        }
        for name in [
            ".service",
            "--all.service",
            "*.service",
            "a?.service",
            "a[b].service",
            "../worker.service",
            "a/b.service",
            "worker@.service",
            "a\\x2db.service",
            "a\nb.service",
            "a b.service",
            "worker.scope",
            "worker.service\0",
        ] {
            assert!(!is_literal_service_unit(name), "{name:?}");
        }
    }

    #[test]
    fn test_unit_type_from_name() {
        assert_eq!(
            SystemdUnitType::from_unit_name("nginx.service"),
            SystemdUnitType::Service
        );
        assert_eq!(
            SystemdUnitType::from_unit_name("session-1.scope"),
            SystemdUnitType::Scope
        );
        assert_eq!(
            SystemdUnitType::from_unit_name("user-1000.slice"),
            SystemdUnitType::Slice
        );
        assert_eq!(
            SystemdUnitType::from_unit_name("ssh.socket"),
            SystemdUnitType::Socket
        );
        assert_eq!(
            SystemdUnitType::from_unit_name("graphical.target"),
            SystemdUnitType::Target
        );
        assert_eq!(
            SystemdUnitType::from_unit_name("random-name"),
            SystemdUnitType::Unknown
        );
    }

    #[test]
    fn test_active_state_from_str() {
        assert_eq!(
            SystemdActiveState::parse("active"),
            SystemdActiveState::Active
        );
        assert_eq!(
            SystemdActiveState::parse("Active"),
            SystemdActiveState::Active
        );
        assert_eq!(
            SystemdActiveState::parse("inactive"),
            SystemdActiveState::Inactive
        );
        assert_eq!(
            SystemdActiveState::parse("failed"),
            SystemdActiveState::Failed
        );
        assert_eq!(
            SystemdActiveState::parse("unknown-state"),
            SystemdActiveState::Unknown
        );
    }

    #[test]
    fn test_active_state_is_running() {
        assert!(SystemdActiveState::Active.is_running());
        assert!(SystemdActiveState::Reloading.is_running());
        assert!(!SystemdActiveState::Inactive.is_running());
        assert!(!SystemdActiveState::Failed.is_running());
    }

    #[test]
    fn test_parse_systemctl_output() {
        let output = r#"Id=nginx.service
ActiveState=active
SubState=running
MainPID=1234
ControlPID=0
FragmentPath=/usr/lib/systemd/system/nginx.service
Description=The nginx HTTP and reverse proxy server
"#;

        let unit = parse_systemctl_output(output, 1234).unwrap();

        assert_eq!(unit.name, "nginx.service");
        assert_eq!(unit.unit_type, SystemdUnitType::Service);
        assert_eq!(unit.active_state, SystemdActiveState::Active);
        assert_eq!(unit.sub_state, Some("running".to_string()));
        assert_eq!(unit.main_pid, Some(1234));
        assert_eq!(unit.control_pid, None); // 0 should be filtered
        assert!(unit.fragment_path.is_some());
        assert!(unit.description.is_some());
        assert!(unit.is_main_process);
    }

    #[test]
    fn test_parse_systemctl_output_not_main_process() {
        let output = r#"Id=nginx.service
ActiveState=active
SubState=running
MainPID=1234
ControlPID=0
FragmentPath=/usr/lib/systemd/system/nginx.service
Description=The nginx HTTP and reverse proxy server
"#;

        // PID 5678 is not the main process
        let unit = parse_systemctl_output(output, 5678).unwrap();
        assert!(!unit.is_main_process);
    }

    #[test]
    fn test_parse_systemctl_output_scope() {
        let output = r#"Id=session-1.scope
ActiveState=active
SubState=running
MainPID=0
ControlPID=0
FragmentPath=
Description=Session 1 of user ubuntu
"#;

        let unit = parse_systemctl_output(output, 1234).unwrap();

        assert_eq!(unit.name, "session-1.scope");
        assert_eq!(unit.unit_type, SystemdUnitType::Scope);
        assert_eq!(unit.main_pid, None); // 0 filtered
        assert_eq!(unit.fragment_path, None); // Empty filtered
    }

    #[test]
    fn test_parse_systemctl_output_empty_id() {
        let output = r#"Id=-
ActiveState=inactive
"#;

        let unit = parse_systemctl_output(output, 1234);
        assert!(unit.is_none());
    }

    #[test]
    fn test_unit_from_cgroup_path() {
        let unit = unit_from_cgroup_path("nginx.service", 1234);

        assert_eq!(unit.name, "nginx.service");
        assert_eq!(unit.unit_type, SystemdUnitType::Service);
        assert_eq!(unit.active_state, SystemdActiveState::Unknown);
        assert_eq!(unit.provenance.source, SystemdDataSource::CgroupPath);
        assert!(!unit.provenance.warnings.is_empty());
    }

    #[test]
    fn test_parse_properties() {
        let output = "Key1=value1\nKey2=value2\nKey3=\n";
        let props = parse_properties(output);

        assert_eq!(props.get("Key1"), Some(&"value1".to_string()));
        assert_eq!(props.get("Key2"), Some(&"value2".to_string()));
        assert_eq!(props.get("Key3"), Some(&"".to_string()));
    }

    // =====================================================
    // No-mock tests using real systemd commands
    // =====================================================

    #[test]
    fn test_nomock_is_systemd_available() {
        // This test just checks if is_systemd_available works without panicking
        crate::test_log!(INFO, "systemd availability test starting");

        let available = is_systemd_available();

        crate::test_log!(INFO, "systemd availability result", available = available);

        // The result depends on the system, but the function should not panic
        // On most modern Linux systems with systemd, this should be true
    }

    #[test]
    fn test_nomock_is_systemd_managed_self() {
        // Test if our own process is systemd-managed
        if !is_systemd_available() {
            crate::test_log!(INFO, "Skipping test: systemd not available");
            return;
        }

        let my_pid = std::process::id();
        crate::test_log!(INFO, "systemd managed check for self", pid = my_pid);

        let managed = is_systemd_managed(my_pid);

        crate::test_log!(
            INFO,
            "systemd managed result",
            pid = my_pid,
            managed = managed
        );

        // On a systemd system, most processes should be managed
        // (but don't fail the test if not - depends on system config)
    }

    #[test]
    fn test_nomock_collect_systemd_unit_self() {
        // Test collecting systemd unit info for our own process
        if !is_systemd_available() {
            crate::test_log!(INFO, "Skipping test: systemd not available");
            return;
        }

        let my_pid = std::process::id();
        crate::test_log!(INFO, "systemd unit collection for self", pid = my_pid);

        let cgroup = crate::collect::cgroup::collect_cgroup_details(my_pid);
        let cgroup_unit = cgroup.as_ref().and_then(|c| c.systemd_unit.as_deref());

        let unit = collect_systemd_unit(my_pid, cgroup_unit);

        crate::test_log!(
            INFO,
            "systemd unit result",
            pid = my_pid,
            has_unit = unit.is_some()
        );

        if let Some(unit) = unit {
            crate::test_log!(
                INFO,
                "systemd unit details",
                name = unit.name.as_str(),
                unit_type = format!("{:?}", unit.unit_type).as_str(),
                active_state = format!("{:?}", unit.active_state).as_str(),
                is_main_process = unit.is_main_process
            );

            // Verify the data is reasonable
            assert!(!unit.name.is_empty());
            assert_ne!(unit.provenance.source, SystemdDataSource::None);
        }
    }

    #[test]
    fn test_nomock_collect_systemd_unit_spawned() {
        use crate::test_utils::ProcessHarness;

        if !is_systemd_available() {
            crate::test_log!(INFO, "Skipping test: systemd not available");
            return;
        }

        if !ProcessHarness::is_available() {
            crate::test_log!(INFO, "Skipping test: ProcessHarness not available");
            return;
        }

        let harness = ProcessHarness;
        let proc = harness
            .spawn_shell("sleep 30")
            .expect("spawn sleep process");

        crate::test_log!(
            INFO,
            "systemd unit collection for spawned process",
            pid = proc.pid()
        );

        let cgroup = crate::collect::cgroup::collect_cgroup_details(proc.pid());
        let cgroup_unit = cgroup.as_ref().and_then(|c| c.systemd_unit.as_deref());

        let unit = collect_systemd_unit(proc.pid(), cgroup_unit);

        crate::test_log!(
            INFO,
            "systemd unit result for spawned",
            pid = proc.pid(),
            has_unit = unit.is_some()
        );

        if let Some(unit) = unit {
            crate::test_log!(
                INFO,
                "systemd unit details for spawned",
                name = unit.name.as_str(),
                unit_type = format!("{:?}", unit.unit_type).as_str(),
                active_state = format!("{:?}", unit.active_state).as_str()
            );
        }
    }

    #[test]
    fn test_nomock_collect_systemd_unit_with_fallback() {
        // Test the fallback path using cgroup_unit parameter
        crate::test_log!(INFO, "systemd unit fallback test");

        // Simulate fallback case where systemctl fails but we have cgroup info
        let unit = unit_from_cgroup_path("test-session.scope", 99999);

        crate::test_log!(
            INFO,
            "systemd unit fallback result",
            name = unit.name.as_str(),
            unit_type = format!("{:?}", unit.unit_type).as_str(),
            source = format!("{:?}", unit.provenance.source).as_str()
        );

        assert_eq!(unit.name, "test-session.scope");
        assert_eq!(unit.unit_type, SystemdUnitType::Scope);
        assert_eq!(unit.provenance.source, SystemdDataSource::CgroupPath);
        assert!(!unit.provenance.warnings.is_empty()); // Should have warning about systemctl
    }

    #[test]
    fn test_nomock_systemd_active_state_running() {
        // Test active state running detection
        assert!(SystemdActiveState::Active.is_running());
        assert!(SystemdActiveState::Reloading.is_running());
        assert!(!SystemdActiveState::Inactive.is_running());
        assert!(!SystemdActiveState::Failed.is_running());
        assert!(!SystemdActiveState::Activating.is_running());
        assert!(!SystemdActiveState::Deactivating.is_running());
        assert!(!SystemdActiveState::Unknown.is_running());

        crate::test_log!(INFO, "systemd active state is_running tests passed");
    }
}
