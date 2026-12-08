//! Memory pressure response state machine for dormant daemon mode.
//!
//! Monitors memory utilization signals and transitions between Normal,
//! Warning, and Emergency modes. Generates plan proposals and notifications
//! without taking destructive action by default.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use crate::calibrate::kalman::{KalmanConfig, KalmanFilter};
use crate::collect::responsible_units::{
    collect_process_cgroup_usage_batch, CgroupMemoryLimit, CgroupMemoryScope, CgroupResourceUsage,
    ResponsibleUnitTable,
};
use crate::decision::load_aware::{PressureContext, ResourceShares};
use crate::decision::pressure_regime::{ResourceSeverity, Severity};
use crate::decision::relief::ReliefGoal;
use pt_common::{IdentityQuality, ProcessIdentity, StartId};

/// Memory pressure state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PressureMode {
    /// Normal operation.
    Normal,
    /// Elevated pressure; increased scan cadence.
    Warning,
    /// Critical pressure; immediate scan and urgent notification.
    Emergency,
}

impl std::fmt::Display for PressureMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Normal => write!(f, "normal"),
            Self::Warning => write!(f, "warning"),
            Self::Emergency => write!(f, "emergency"),
        }
    }
}

/// Memory utilization signals for pressure evaluation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemorySignals {
    /// Total system memory in bytes.
    pub total_bytes: u64,
    /// Used memory in bytes.
    pub used_bytes: u64,
    /// Available memory in bytes (may differ from total - used).
    pub available_bytes: u64,
    /// Swap used in bytes.
    pub swap_used_bytes: u64,
    /// Swap total in bytes.
    pub swap_total_bytes: u64,
    /// PSI memory pressure (some10, if available, 0-100).
    pub psi_some10: Option<f64>,
    /// Timestamp (epoch seconds).
    pub timestamp: f64,
}

impl MemorySignals {
    /// Build a reading only when memory capacity and availability were observed.
    /// Missing `/proc` evidence must not become a zero-utilization sample.
    pub fn from_pressure_snapshot(
        snapshot: &crate::collect::pressure::PressureSnapshot,
    ) -> Option<Self> {
        let memory = snapshot.meminfo?;
        let total_bytes = memory.total?;
        let available_bytes = memory.available?;
        let signals = Self {
            total_bytes,
            used_bytes: total_bytes.saturating_sub(available_bytes),
            available_bytes,
            swap_used_bytes: memory.swap_used().unwrap_or(0),
            swap_total_bytes: memory.swap_total.unwrap_or(0),
            psi_some10: snapshot
                .memory
                .and_then(|psi| psi.some)
                .map(|psi| psi.avg10),
            timestamp: snapshot.sampled_at_ms as f64 / 1000.0,
        };
        signals.is_valid().then_some(signals)
    }

    fn is_valid(&self) -> bool {
        self.total_bytes > 0
            && self.available_bytes <= self.total_bytes
            && self.timestamp.is_finite()
            && self.timestamp >= 0.0
            && self
                .psi_some10
                .is_none_or(|psi| psi.is_finite() && (0.0..=100.0).contains(&psi))
    }

    /// Memory utilization as a fraction (0.0 to 1.0).
    pub fn utilization(&self) -> f64 {
        if self.total_bytes == 0 {
            return 0.0;
        }
        (1.0 - (self.available_bytes as f64 / self.total_bytes as f64)).clamp(0.0, 1.0)
    }

    /// Swap utilization as a fraction.
    pub fn swap_utilization(&self) -> f64 {
        if self.swap_total_bytes == 0 {
            return 0.0;
        }
        (self.swap_used_bytes as f64 / self.swap_total_bytes as f64).clamp(0.0, 1.0)
    }
}

/// Configuration for memory pressure response.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct MemPressureConfig {
    /// Memory utilization threshold for Warning mode (fraction).
    pub warning_threshold: f64,
    /// Memory utilization threshold for Emergency mode (fraction).
    pub emergency_threshold: f64,
    /// PSI threshold for Warning mode (percent).
    pub psi_warning_threshold: f64,
    /// PSI threshold for Emergency mode (percent).
    pub psi_emergency_threshold: f64,
    /// Scan interval in Normal mode (seconds).
    pub normal_interval_secs: f64,
    /// Scan interval in Warning mode (seconds).
    pub warning_interval_secs: f64,
    /// Scan interval in Emergency mode (seconds).
    pub emergency_interval_secs: f64,
    /// Number of consecutive signals required for transition.
    pub transition_count: usize,
    /// Whether auto-apply is enabled (default: false).
    pub auto_apply: bool,
}

impl Default for MemPressureConfig {
    fn default() -> Self {
        Self {
            warning_threshold: 0.80,
            emergency_threshold: 0.95,
            psi_warning_threshold: 20.0,
            psi_emergency_threshold: 60.0,
            normal_interval_secs: 60.0,
            warning_interval_secs: 30.0,
            emergency_interval_secs: 15.0,
            transition_count: 2,
            auto_apply: false,
        }
    }
}

/// Action proposed by the pressure response system.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PressureAction {
    /// Continue normal scanning.
    Continue,
    /// Increase scan cadence.
    IncreaseCadence,
    /// Generate a mitigation plan and notify.
    GeneratePlan,
    /// Send urgent notification with immediate plan.
    UrgentPlan,
}

/// Result of a pressure evaluation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PressureEvaluation {
    /// Current mode.
    pub mode: PressureMode,
    /// Previous mode (if changed).
    pub previous_mode: Option<PressureMode>,
    /// Whether a transition occurred.
    pub transitioned: bool,
    /// Recommended action.
    pub action: PressureAction,
    /// Recommended scan interval (seconds).
    pub scan_interval_secs: f64,
    /// Memory utilization at evaluation.
    pub utilization: f64,
    /// Observed memory PSI (some avg10), when supported by this host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub psi_some10: Option<f64>,
    /// False when utilization supports escalation but a previously observed PSI
    /// sensor is unavailable; such a reading cannot establish recovery.
    #[serde(default)]
    pub evidence_complete: bool,
    /// Human-readable explanation.
    pub explanation: String,
}

/// Memory pressure state machine.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemPressureMonitor {
    config: MemPressureConfig,
    current_mode: PressureMode,
    /// Consecutive signals at each level.
    warning_count: usize,
    emergency_count: usize,
    normal_count: usize,
    /// Last evaluation timestamp.
    last_eval_ts: Option<f64>,
    /// Total transitions.
    transition_count: u64,
    /// Once PSI is observable on this host, losing it cannot prove recovery.
    #[serde(default)]
    psi_observed: bool,
}

impl Default for MemPressureMonitor {
    fn default() -> Self {
        Self::new(MemPressureConfig::default())
    }
}

impl MemPressureMonitor {
    pub fn new(config: MemPressureConfig) -> Self {
        Self {
            config,
            current_mode: PressureMode::Normal,
            warning_count: 0,
            emergency_count: 0,
            normal_count: 0,
            last_eval_ts: None,
            transition_count: 0,
            psi_observed: false,
        }
    }

    /// Apply changed thresholds without forgetting an existing pressure episode.
    /// Consecutive readings under the old thresholds do not count under the new ones.
    pub fn reconfigure(&mut self, config: MemPressureConfig) {
        if self.config != config {
            self.config = config;
            self.reset_observation_counts();
        }
    }

    /// Observe an optional live reading. Unreadable or invalid evidence breaks a
    /// consecutive-sample streak, but never clears an elevated pressure mode.
    pub fn observe(&mut self, signals: Option<&MemorySignals>) -> Option<PressureEvaluation> {
        let Some(signals) = signals.filter(|signals| signals.is_valid()) else {
            self.reset_observation_counts();
            return None;
        };
        if self
            .last_eval_ts
            .is_some_and(|last| signals.timestamp <= last)
        {
            self.reset_observation_counts();
            return None;
        }
        self.last_eval_ts = Some(signals.timestamp);
        let missing_psi = self.psi_observed && signals.psi_some10.is_none();
        // A failed optional PSI read must not suppress an emergency established
        // independently by MemAvailable, but absence is never a normal PSI value.
        if missing_psi && self.classify_signal(signals) == PressureMode::Normal {
            self.reset_observation_counts();
            return None;
        }
        self.psi_observed |= signals.psi_some10.is_some();
        let mut evaluation = self.evaluate(signals);
        evaluation.evidence_complete = !missing_psi;
        if missing_psi {
            evaluation.explanation.push_str(
                "; memory PSI unavailable: utilization supports escalation, recovery requires PSI",
            );
        }
        Some(evaluation)
    }

    fn reset_observation_counts(&mut self) {
        self.warning_count = 0;
        self.emergency_count = 0;
        self.normal_count = 0;
    }

    /// Evaluate memory signals and return the pressure response.
    pub fn evaluate(&mut self, signals: &MemorySignals) -> PressureEvaluation {
        let util = signals.utilization();
        self.last_eval_ts = Some(signals.timestamp);

        let signal_level = self.classify_signal(signals);

        // Update counters.
        match signal_level {
            PressureMode::Emergency => {
                self.emergency_count = self.emergency_count.saturating_add(1);
                // Emergency readings also establish sustained warning-level
                // pressure; oscillation around the upper threshold is not normal.
                self.warning_count = self.warning_count.saturating_add(1);
                self.normal_count = 0;
            }
            PressureMode::Warning => {
                self.warning_count = self.warning_count.saturating_add(1);
                self.emergency_count = 0;
                self.normal_count = 0;
            }
            PressureMode::Normal => {
                self.normal_count = self.normal_count.saturating_add(1);
                self.warning_count = 0;
                self.emergency_count = 0;
            }
        }

        // Determine transitions.
        let previous_mode = self.current_mode;
        let new_mode = self.compute_transition();

        let transitioned = new_mode != previous_mode;
        if transitioned {
            self.current_mode = new_mode;
            self.transition_count = self.transition_count.saturating_add(1);
        }

        let action = match (new_mode, transitioned) {
            (PressureMode::Emergency, _) => PressureAction::UrgentPlan,
            (PressureMode::Warning, true) => PressureAction::GeneratePlan,
            (PressureMode::Warning, false) => PressureAction::IncreaseCadence,
            (PressureMode::Normal, _) => PressureAction::Continue,
        };

        let interval = self.scan_interval_secs();

        let explanation = format!(
            "Memory {:.0}%{} → {} mode{}",
            util * 100.0,
            signals
                .psi_some10
                .map(|psi| format!(", PSI some avg10 {psi:.1}%"))
                .unwrap_or_default(),
            new_mode,
            if transitioned {
                format!(" (was {})", previous_mode)
            } else {
                String::new()
            },
        );

        PressureEvaluation {
            mode: new_mode,
            previous_mode: if transitioned {
                Some(previous_mode)
            } else {
                None
            },
            transitioned,
            action,
            scan_interval_secs: interval,
            utilization: util,
            psi_some10: signals.psi_some10,
            evidence_complete: true,
            explanation,
        }
    }

    fn classify_signal(&self, signals: &MemorySignals) -> PressureMode {
        let util = signals.utilization();
        let psi = signals.psi_some10.unwrap_or(0.0);

        if util >= self.config.emergency_threshold || psi >= self.config.psi_emergency_threshold {
            PressureMode::Emergency
        } else if util >= self.config.warning_threshold || psi >= self.config.psi_warning_threshold
        {
            PressureMode::Warning
        } else {
            PressureMode::Normal
        }
    }

    fn compute_transition(&self) -> PressureMode {
        let threshold = self.config.transition_count.max(1);

        // Escalation requires consecutive signals.
        if self.emergency_count >= threshold {
            return PressureMode::Emergency;
        }
        if self.warning_count >= threshold && self.current_mode == PressureMode::Normal {
            return PressureMode::Warning;
        }
        // De-escalation also requires consecutive normal signals.
        if self.normal_count >= threshold && self.current_mode != PressureMode::Normal {
            return PressureMode::Normal;
        }

        self.current_mode
    }

    /// Current mode.
    pub fn mode(&self) -> PressureMode {
        self.current_mode
    }

    /// Cadence for the retained mode, including when a later reading is missing.
    pub fn scan_interval_secs(&self) -> f64 {
        match self.current_mode {
            PressureMode::Normal => self.config.normal_interval_secs,
            PressureMode::Warning => self.config.warning_interval_secs,
            PressureMode::Emergency => self.config.emergency_interval_secs,
        }
    }

    /// Consecutive readings supporting the retained mode. This can be zero while
    /// hysteresis waits for enough lower-pressure readings to establish recovery.
    pub fn sustained_samples(&self) -> usize {
        match self.current_mode {
            PressureMode::Normal => self.normal_count,
            PressureMode::Warning => self.warning_count,
            PressureMode::Emergency => self.emergency_count,
        }
    }

    /// Total transition count.
    pub fn transitions(&self) -> u64 {
        self.transition_count
    }

    /// Whether auto-apply is enabled.
    pub fn auto_apply_enabled(&self) -> bool {
        self.config.auto_apply
    }
}

// Advisory bounds, never policy or permission to act. Forecasts use the census
// already collected by watch or the daemon; they add no I/O or process actions.
pub(crate) const MEMORY_FORECAST_CONTROLS: usize = 256;
// An episode can recover only strictly below this utilization and with a quiet forecast.
const MEMORY_RECOVERY_PERCENT: u64 = 85;

/// Distance from the largest integer charge strictly below the recovery band.
/// A zero-byte control (for example, disabled swap) can only recover at zero.
fn memory_recovery_deficit(current: u64, limit: u64) -> u64 {
    let boundary = (u128::from(limit) * u128::from(MEMORY_RECOVERY_PERCENT)).div_ceil(100);
    current.saturating_sub(boundary.saturating_sub(1) as u64)
}

const MEMORY_FORECAST_HORIZON_SECS: u64 = 600;
const MEMORY_FORECAST_MIN_SAMPLES: u64 = 5;
const MEMORY_FORECAST_MIN_SPAN_SECS: u64 = 120;
const MEMORY_FORECAST_MAX_GAP_SECS: u64 = 300;

/// A local-linear forecast conditional on continued growth. These are nominal
/// Kalman model intervals, not calibrated coverage or a prediction of oomd.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CgroupMemoryForecast {
    pub horizon_seconds: u64,
    pub growth_bytes_per_second: f64,
    pub estimated_seconds_to_limit: f64,
    pub predicted_bytes_at_horizon: f64,
    pub nominal_interval_bytes_at_horizon: [f64; 2],
    pub nominal_standard_deviations: u32,
}

/// One retained episode for an independently measured cgroup control. Ancestor
/// usage must not be summed with its leaves or credited to a single PID.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CgroupMemoryRisk {
    pub scope_id: String,
    pub path: String,
    pub control: String,
    pub severity: Severity,
    pub source: String,
    pub evidence_current: bool,
    pub observed_at_ms: u64,
    pub current_bytes: u64,
    pub limit_bytes: u64,
    pub headroom_bytes: u64,
    pub samples: u64,
    pub span_seconds: f64,
    pub forecast: Option<CgroupMemoryForecast>,
    pub explanation: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CgroupMemoryRiskTransition {
    /// raised, escalated, recovered, limit_removed, limit_changed,
    /// evidence_unavailable or evidence_restored.
    pub change: String,
    pub risk: CgroupMemoryRisk,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CgroupMemoryRiskReport {
    pub model: String,
    pub calibrated: bool,
    pub automatic_action_authorized: bool,
    pub horizon_seconds: u64,
    pub complete: bool,
    pub observed_controls: usize,
    pub tracked_controls: usize,
    pub omitted_observations: usize,
    pub active_risks: Vec<CgroupMemoryRisk>,
    pub transitions: Vec<CgroupMemoryRiskTransition>,
    pub unavailable: Vec<String>,
}

impl CgroupMemoryRiskReport {
    /// Validate a bounded advisory checkpoint before retaining or restoring it.
    /// Restoring a report never restores elapsed time, a slope or action rights.
    pub fn validate(&self) -> Result<(), String> {
        if self.model != "local_linear_kalman_percentage_points_per_minute"
            || self.calibrated
            || self.automatic_action_authorized
            || self.horizon_seconds != MEMORY_FORECAST_HORIZON_SECS
            || self.active_risks.len() > MEMORY_FORECAST_CONTROLS
            || self.transitions.len() > MEMORY_FORECAST_CONTROLS * 3
            || self.unavailable.len() > 16
            || self.unavailable.iter().any(|reason| reason.len() > 1024)
        {
            return Err(
                "memory forecast checkpoint has unsupported metadata or exceeds its bounds".into(),
            );
        }
        let mut identities = std::collections::BTreeSet::new();
        for risk in &self.active_risks {
            risk.validate()?;
            if !identities.insert(&risk.scope_id) {
                return Err("memory forecast checkpoint repeats a control identity".into());
            }
        }
        for transition in &self.transitions {
            transition.risk.validate()?;
            if !matches!(
                transition.change.as_str(),
                "raised"
                    | "escalated"
                    | "recovered"
                    | "limit_removed"
                    | "limit_changed"
                    | "evidence_unavailable"
                    | "evidence_restored"
            ) || transition.reason.len() > 1024
            {
                return Err("memory forecast checkpoint has an invalid transition".into());
            }
        }
        if serde_json::to_vec(self)
            .map_err(|error| error.to_string())?
            .len()
            > 256 * 1024
        {
            return Err("memory forecast checkpoint exceeds its byte budget".into());
        }
        Ok(())
    }

    /// A restart or configuration reload makes retained observations historical.
    /// Keep the episode, but discard obsolete transition deliveries and ETAs.
    pub fn interrupt_observations(&mut self) {
        self.complete = false;
        self.transitions.clear();
        for risk in &mut self.active_risks {
            risk.interrupt_observations();
        }
        self.unavailable(
            "live memory forecast continuity was interrupted; active episodes retained",
        );
    }

    fn unavailable(&mut self, reason: &str) {
        self.complete = false;
        if self.unavailable.len() < 16 && !self.unavailable.iter().any(|value| value == reason) {
            self.unavailable.push(reason.into());
        }
    }
}

// boot, mount namespace, cgroup namespace, directory identity, control. The
// physical scope, not its current witness PID or path, binds repeated samples.
type MemoryScopeKey = (String, u64, u64, u64, u64, u64, u64, &'static str);

impl CgroupMemoryRisk {
    fn scope_key(&self) -> Result<MemoryScopeKey, String> {
        memory_scope_key(&self.scope_id, &self.control)
    }

    pub fn validate(&self) -> Result<(), String> {
        self.scope_key()?;
        if self.scope_id.len() > 320
            || self.path.len() > 4096
            || !self.path.starts_with('/')
            || self.path.split('/').any(|part| matches!(part, "." | ".."))
            || self.explanation.len() > 1024
            || !matches!(self.severity, Severity::Warn | Severity::Crit)
            || !matches!(self.source.as_str(), "forecast" | "observed_limit")
            || !self.span_seconds.is_finite()
            || self.span_seconds < 0.0
            || (!self.evidence_current && self.forecast.is_some())
        {
            return Err("memory forecast risk has invalid or oversized metadata".into());
        }
        if let Some(forecast) = &self.forecast {
            if forecast.horizon_seconds != MEMORY_FORECAST_HORIZON_SECS
                || forecast.nominal_standard_deviations != 2
                || forecast.growth_bytes_per_second <= 0.0
                || forecast.nominal_interval_bytes_at_horizon[0]
                    > forecast.nominal_interval_bytes_at_horizon[1]
                || [
                    forecast.growth_bytes_per_second,
                    forecast.estimated_seconds_to_limit,
                    forecast.predicted_bytes_at_horizon,
                    forecast.nominal_interval_bytes_at_horizon[0],
                    forecast.nominal_interval_bytes_at_horizon[1],
                ]
                .iter()
                .any(|value| !value.is_finite() || *value < 0.0)
            {
                return Err("memory forecast risk has an invalid numerical prediction".into());
            }
        }
        Ok(())
    }

    /// Check the reason for intervening against the newly observed charge.
    /// At a live breach the finite control itself supplies the evidence. Below
    /// the limit only a recent physical episode can justify this saved review.
    fn confirm_charge_at(
        &self,
        observed: &CgroupMemoryPlanningScope,
        planned_charge: u64,
        now_ms: u64,
    ) -> Result<(), String> {
        self.validate()?;
        if !self.evidence_current
            || self.headroom_bytes != self.limit_bytes.saturating_sub(self.current_bytes)
        {
            return Err("memory forecast lacks current, consistent limit evidence".into());
        }
        let at_limit = self.current_bytes > 0 && self.current_bytes >= self.limit_bytes;
        let projected = self.forecast.as_ref().is_some_and(|forecast| {
            self.limit_bytes > 0
                && self.samples >= MEMORY_FORECAST_MIN_SAMPLES
                && self.span_seconds >= MEMORY_FORECAST_MIN_SPAN_SECS as f64
                && forecast.nominal_interval_bytes_at_horizon[0] >= self.limit_bytes as f64
                && forecast.predicted_bytes_at_horizon
                    >= forecast.nominal_interval_bytes_at_horizon[0]
                && forecast.predicted_bytes_at_horizon
                    <= forecast.nominal_interval_bytes_at_horizon[1]
        });
        if !(at_limit || (self.source == "forecast" && projected)) {
            return Err("memory episode no longer establishes a current limit risk".into());
        }
        if !observed.evidence_current
            || observed.scope_id != self.scope_id
            || observed.path != self.path
            || observed.control != self.control
            || observed.limit_bytes != self.limit_bytes
            || self.observed_at_ms == 0
            || self.observed_at_ms > observed.observed_at_ms
        {
            return Err(
                "memory action lacks a matching live observation of the reviewed control".into(),
            );
        }
        memory_planning_fresh(observed.observed_at_ms, now_ms)?;
        if observed.current_bytes > 0 && observed.current_bytes >= self.limit_bytes {
            return Ok(());
        }
        memory_planning_fresh(self.observed_at_ms, now_ms)?;
        if observed.recovery_deficit_bytes() == 0
            && (!projected || observed.current_bytes < self.current_bytes.max(planned_charge))
        {
            return Err("fresh scope usage no longer supports the recorded memory risk".into());
        }
        Ok(())
    }

    pub fn interrupt_observations(&mut self) {
        self.evidence_current = false;
        self.forecast = None;
    }
}

fn memory_scope_key(scope_id: &str, expected_control: &str) -> Result<MemoryScopeKey, String> {
    let invalid = || "memory forecast has an invalid physical control identity".to_string();
    let mut fields = scope_id.rsplitn(8, ':');
    let control = match fields.next() {
        Some("memory.high") => "memory.high",
        Some("memory.max") => "memory.max",
        Some("memory.swap.max") => "memory.swap.max",
        _ => return Err(invalid()),
    };
    let mut number = || {
        fields
            .next()
            .ok_or_else(invalid)?
            .parse::<u64>()
            .map_err(|_| invalid())
    };
    let directory_inode = number()?;
    let directory_device = number()?;
    let cgroup_inode = number()?;
    let cgroup_device = number()?;
    let mount_inode = number()?;
    let mount_device = number()?;
    let boot = fields.next().ok_or_else(invalid)?;
    let canonical = format!(
        "{boot}:{mount_device}:{mount_inode}:{cgroup_device}:{cgroup_inode}:{directory_device}:{directory_inode}:{control}"
    );
    if boot.is_empty()
        || boot == "unknown"
        || boot.len() > 128
        || directory_inode == 0
        || cgroup_inode == 0
        || mount_inode == 0
        || expected_control != control
        || scope_id != canonical
    {
        return Err(invalid());
    }
    Ok((
        boot.into(),
        mount_device,
        mount_inode,
        cgroup_device,
        cgroup_inode,
        directory_device,
        directory_inode,
        control,
    ))
}

/// One memory controller selected for a review plan. The identity and finite
/// limit are immutable; charge and witness may change after fresh observation.
/// Deserialization preserves a reference to the scope, never live evidence:
/// a saved `evidence_current` is accepted for the record and read back false.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CgroupMemoryPlanningScope {
    pub scope_id: String,
    pub path: String,
    pub control: String,
    pub limit_bytes: u64,
    pub current_bytes: u64,
    pub observed_at_ms: u64,
    pub witness: ProcessIdentity,
    #[serde(default, deserialize_with = "saved_scope_evidence_is_historical")]
    pub evidence_current: bool,
}

/// Plans serialize the scope with its planning-time flag. Skipping the field on
/// deserialization made `deny_unknown_fields` reject every saved memory plan.
fn saved_scope_evidence_is_historical<'de, D>(deserializer: D) -> Result<bool, D::Error>
where
    D: serde::Deserializer<'de>,
{
    <bool as Deserialize>::deserialize(deserializer).map(|_| false)
}

const MEMORY_PLANNING_MAX_AGE_MS: u64 = 120_000;

fn memory_planning_now_ms() -> Result<u64, String> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| u64::try_from(elapsed.as_millis()).ok())
        .ok_or_else(|| "memory planning clock is unavailable".into())
}

fn memory_planning_fresh(timestamp_ms: u64, now_ms: u64) -> Result<(), String> {
    if timestamp_ms == 0
        || timestamp_ms > now_ms
        || now_ms - timestamp_ms > MEMORY_PLANNING_MAX_AGE_MS
    {
        return Err("memory planning observation is stale or its clock moved backwards".into());
    }
    Ok(())
}

impl CgroupMemoryPlanningScope {
    pub fn from_risk(risk: &CgroupMemoryRisk, usage: &CgroupResourceUsage) -> Result<Self, String> {
        Self::from_risk_at(risk, usage, memory_planning_now_ms()?)
    }

    /// The explicit clock supports deterministic replay without treating saved
    /// evidence as live. Production callers use `from_risk`.
    pub fn from_risk_at(
        risk: &CgroupMemoryRisk,
        usage: &CgroupResourceUsage,
        now_ms: u64,
    ) -> Result<Self, String> {
        memory_planning_fresh(risk.observed_at_ms, now_ms)?;
        let binding = usage
            .binding
            .as_ref()
            .ok_or("memory scope witness unavailable")?;
        let scope = Self {
            scope_id: risk.scope_id.clone(),
            path: risk.path.clone(),
            control: risk.control.clone(),
            limit_bytes: risk.limit_bytes,
            current_bytes: risk.current_bytes,
            observed_at_ms: risk.observed_at_ms,
            witness: ProcessIdentity::new(
                binding.witness.pid,
                binding.witness.start_id.clone(),
                binding.witness.uid,
            ),
            evidence_current: false,
        };
        let refreshed = scope.refresh_from_usage_at(usage, now_ms)?;
        risk.confirm_charge_at(&refreshed, risk.current_bytes, now_ms)?;
        Ok(refreshed)
    }

    pub fn validate(&self) -> Result<(), String> {
        let key = memory_scope_key(&self.scope_id, &self.control)?;
        let path = &self.path;
        let target = &self.witness;
        let birth = target.start_id.0.rsplitn(3, ':').collect::<Vec<_>>();
        if self.scope_id.len() > 320
            || path.len() > 4096
            || !path.starts_with('/')
            || path.chars().any(char::is_control)
            || (path != "/"
                && path[1..]
                    .split('/')
                    .any(|part| part.is_empty() || matches!(part, "." | "..")))
            || target.quality != IdentityQuality::Full
            || target.pid.0 == 0
            || birth.len() != 3
            || birth.first().and_then(|value| value.parse::<u32>().ok()) != Some(target.pid.0)
            || !birth
                .get(1)
                .is_some_and(|value| value.parse::<u64>().is_ok_and(|ticks| ticks > 0))
            || birth.get(2).copied() != Some(key.0.as_str())
            || StartId::parse(&target.start_id.0).is_none()
        {
            return Err("memory planning scope has invalid path or witness identity".into());
        }
        Ok(())
    }

    /// The current observed deficit sizes the next review. An active forecast
    /// can warrant one preventive step even when current charge is below the band.
    pub fn recovery_deficit_bytes(&self) -> u64 {
        memory_recovery_deficit(self.current_bytes, self.limit_bytes)
    }

    /// Swap limits are a separate objective: a resident-memory cap cannot be
    /// credited as releasing existing swap merely because both are memory.
    pub fn relief_goal(&self) -> ReliefGoal {
        if self.control == "memory.swap.max" {
            ReliefGoal::Swap
        } else {
            ReliefGoal::Memory
        }
    }

    fn observed_scope<'a>(
        &self,
        usage: &'a CgroupResourceUsage,
    ) -> Result<Option<&'a CgroupMemoryScope>, String> {
        self.validate()?;
        if !usage.available || usage.scope != "cgroup_subtree" {
            return Err("candidate cgroup accounting is unavailable".into());
        }
        let key = memory_scope_key(&self.scope_id, &self.control)?;
        let binding = usage
            .binding
            .as_ref()
            .ok_or("memory scope binding unavailable")?;
        if binding.boot_id != key.0
            || binding.mount_namespace.device != key.1
            || binding.mount_namespace.inode != key.2
            || binding.cgroup_namespace.device != key.3
            || binding.cgroup_namespace.inode != key.4
        {
            return Ok(None);
        }
        let headroom = usage
            .memory_headroom
            .as_ref()
            .ok_or("memory ancestry unavailable")?;
        if headroom.scopes.len() > MAX_PLANNING_MEMORY_SCOPES {
            return Err("memory ancestry exceeds the planning observation bound".into());
        }
        if !headroom.scopes.first().is_some_and(|leaf| {
            leaf.path == usage.path
                && leaf.directory_device == binding.directory_device
                && leaf.directory_inode == binding.directory_inode
        }) {
            return Err("candidate leaf directory does not bind its observed ancestry".into());
        }
        let mut matching = headroom
            .scopes
            .iter()
            .filter(|scope| scope.directory_device == key.5 && scope.directory_inode == key.6);
        let Some(scope) = matching.next() else {
            return Ok(None);
        };
        if matching.next().is_some() || scope.path != self.path {
            return Err("memory scope has an ambiguous or changed ancestor path".into());
        }
        Ok(Some(scope))
    }

    fn current_charge(&self, scope: &CgroupMemoryScope) -> Result<u64, String> {
        let (limit, current) = match self.control.as_str() {
            "memory.high" => (scope.memory_high, scope.memory_current_bytes),
            "memory.max" => (scope.memory_max, scope.memory_current_bytes),
            "memory.swap.max" => (scope.swap_max, scope.swap_current_bytes),
            _ => return Err("unsupported memory planning control".into()),
        };
        match limit {
            Some(CgroupMemoryLimit::Finite { bytes }) if bytes == self.limit_bytes => {}
            Some(CgroupMemoryLimit::Finite { .. }) => {
                return Err("memory planning finite limit changed".into());
            }
            Some(CgroupMemoryLimit::Unlimited) => {
                return Err("memory planning control is no longer finite".into());
            }
            None => return Err("memory planning control is unavailable".into()),
        }
        current.ok_or_else(|| "memory planning usage is unavailable".into())
    }

    pub fn refresh_from_usage(&self, usage: &CgroupResourceUsage) -> Result<Self, String> {
        self.refresh_from_usage_at(usage, memory_planning_now_ms()?)
    }

    pub fn refresh_from_usage_at(
        &self,
        usage: &CgroupResourceUsage,
        now_ms: u64,
    ) -> Result<Self, String> {
        let scope = self
            .observed_scope(usage)?
            .ok_or("memory planning physical scope changed or was not observed")?;
        let observed_at_ms = usage
            .observed_at_ms
            .ok_or("memory sample timestamp unavailable")?;
        memory_planning_fresh(observed_at_ms, now_ms)?;
        let current_bytes = self.current_charge(scope)?;
        let binding = usage
            .binding
            .as_ref()
            .ok_or("memory scope witness unavailable")?;
        let mut refreshed = self.clone();
        refreshed.current_bytes = current_bytes;
        refreshed.observed_at_ms = observed_at_ms;
        refreshed.witness = ProcessIdentity::new(
            binding.witness.pid,
            binding.witness.start_id.clone(),
            binding.witness.uid,
        );
        refreshed.evidence_current = true;
        refreshed.validate()?;
        Ok(refreshed)
    }

    /// Admit an action only while the original risk and the fresh observation
    /// still justify intervention. Measurement-only callers may observe recovery.
    pub fn refresh_for_action(
        &self,
        risk: &CgroupMemoryRisk,
        usage: &CgroupResourceUsage,
    ) -> Result<Self, String> {
        let now_ms = memory_planning_now_ms()?;
        let observed = self.refresh_from_usage_at(usage, now_ms)?;
        risk.confirm_charge_at(&observed, self.current_bytes, now_ms)?;
        Ok(observed)
    }

    pub fn refresh(&self) -> Result<Self, String> {
        self.refresh_with_candidates(&[])
    }

    /// A terminated original witness is not recovery. A surviving, independently
    /// verified member may witness the same ancestor, while changed limits,
    /// replaced directories and unavailable remaining members stay unknown.
    pub fn refresh_with_candidates(&self, candidates: &[ProcessIdentity]) -> Result<Self, String> {
        self.validate()?;
        let targets: Vec<_> = std::iter::once(self.witness.clone())
            .chain(
                candidates
                    .iter()
                    .filter(|target| !target.matches(&self.witness))
                    .take(4095)
                    .cloned(),
            )
            .collect();
        let observations = collect_process_cgroup_usage_batch(&targets);
        let now_ms = memory_planning_now_ms()?;
        let mut failure =
            "no surviving process could establish the memory planning scope".to_string();
        for usage in &observations.observations {
            match self.refresh_from_usage_at(usage, now_ms) {
                Ok(scope) => return Ok(scope),
                Err(reason) => failure = reason,
            }
        }
        Err(failure)
    }

    pub fn matches_process(
        &self,
        target: &ProcessIdentity,
        usage: &CgroupResourceUsage,
    ) -> Result<bool, String> {
        self.matches_process_at(target, usage, memory_planning_now_ms()?)
    }

    pub fn matches_process_at(
        &self,
        target: &ProcessIdentity,
        usage: &CgroupResourceUsage,
        now_ms: u64,
    ) -> Result<bool, String> {
        let binding = usage
            .binding
            .as_ref()
            .ok_or("candidate cgroup binding unavailable")?;
        if target.quality != IdentityQuality::Full
            || binding.witness.pid != target.pid.0
            || binding.witness.start_id != target.start_id
            || binding.witness.uid != target.uid
        {
            return Ok(false);
        }
        let Some(scope) = self.observed_scope(usage)? else {
            return Ok(false);
        };
        memory_planning_fresh(
            usage
                .observed_at_ms
                .ok_or("candidate cgroup timestamp unavailable")?,
            now_ms,
        )?;
        self.current_charge(scope)?;
        Ok(true)
    }

    /// A local limit can be full while host PSI is quiet. Its observed occupied
    /// fraction supplies a bounded decision cost only for this exact member.
    /// RSS/VmSwap are demand footprints, not guaranteed reclaimable charges;
    /// the existing evidence-only destructive-action gate remains mandatory.
    pub fn pressure_context_for(
        &self,
        target: &ProcessIdentity,
        usage: &CgroupResourceUsage,
        resident_bytes: Option<u64>,
        swap_bytes: Option<u64>,
    ) -> Result<PressureContext, String> {
        self.pressure_context_for_at(
            target,
            usage,
            resident_bytes,
            swap_bytes,
            memory_planning_now_ms()?,
        )
    }

    pub fn pressure_context_for_at(
        &self,
        target: &ProcessIdentity,
        usage: &CgroupResourceUsage,
        resident_bytes: Option<u64>,
        swap_bytes: Option<u64>,
        now_ms: u64,
    ) -> Result<PressureContext, String> {
        if !self.evidence_current || !self.matches_process_at(target, usage, now_ms)? {
            return Err("local memory pressure requires a fresh scope and exact member".into());
        }
        memory_planning_fresh(self.observed_at_ms, now_ms)?;
        let scope = self
            .observed_scope(usage)?
            .ok_or("memory scope is unavailable")?;
        let current = self.current_charge(scope)?;
        let fraction = if self.limit_bytes == 0 {
            if current > 0 {
                1.0
            } else {
                0.0
            }
        } else {
            (current as f64 / self.limit_bytes as f64).clamp(0.0, 1.0)
        };
        let footprint = if self.relief_goal() == ReliefGoal::Swap {
            swap_bytes
        } else {
            resident_bytes
        };
        let memory = footprint
            .filter(|_| current > 0)
            .map(|bytes| (bytes as f64 / current as f64).clamp(0.0, 1.0));
        let mut unavailable = vec![
            "local memory cost uses finite-limit utilization and the exact process footprint; neither is uniquely charged or guaranteed recoverable memory".into(),
        ];
        if memory.is_none() {
            unavailable.push(
                "matching process memory footprint or nonzero scope usage unavailable".into(),
            );
        }
        Ok(PressureContext {
            severity: ResourceSeverity {
                cpu: 0.0,
                memory: fraction,
                io: 0.0,
                fd: 0.0,
            },
            shares: ResourceShares {
                cpu: None,
                memory,
                io: None,
            },
            observed_cpu_percent: None,
            unavailable,
        })
    }
}

const MAX_PLANNING_MEMORY_SCOPES: usize = 32;

#[derive(Clone)]
struct MemoryLimitSample {
    path: String,
    timestamp_ms: u64,
    limit: CgroupMemoryLimit,
    current: Option<u64>,
}

#[derive(Default)]
struct MemoryLimitTrend {
    filter: Option<KalmanFilter>,
    first_at: Option<Instant>,
    last_at: Option<Instant>,
    last_sample_ms: Option<u64>,
    limit: Option<u64>,
    recoveries: u32,
    active: Option<CgroupMemoryRisk>,
    unavailable: bool,
}

impl MemoryLimitTrend {
    fn reset_history(&mut self) {
        self.filter = None;
        self.first_at = None;
        self.last_at = None;
        self.recoveries = 0;
    }

    fn interrupt(&mut self, reason: &str, report: &mut CgroupMemoryRiskReport) {
        self.reset_history();
        if let Some(risk) = &mut self.active {
            risk.evidence_current = false;
            risk.forecast = None;
            if !self.unavailable {
                report.transitions.push(CgroupMemoryRiskTransition {
                    change: "evidence_unavailable".into(),
                    risk: risk.clone(),
                    reason: reason.into(),
                });
            }
        }
        self.unavailable = true;
        report.unavailable(reason);
    }

    fn observe(
        &mut self,
        key: &MemoryScopeKey,
        sample: &MemoryLimitSample,
        now: Instant,
        report: &mut CgroupMemoryRiskReport,
    ) {
        if self
            .last_sample_ms
            .is_some_and(|prior| sample.timestamp_ms <= prior)
        {
            self.interrupt(
                "cgroup sample timestamp did not advance; trend history reset",
                report,
            );
            // Preserve the accepted watermark. A series of older snapshots
            // must not rebuild quiet history after one backwards timestamp.
            return;
        }
        self.last_sample_ms = Some(sample.timestamp_ms);
        let CgroupMemoryLimit::Finite { bytes: limit } = sample.limit else {
            if let Some(mut risk) = self.active.take() {
                risk.observed_at_ms = sample.timestamp_ms;
                risk.evidence_current = true;
                risk.forecast = None;
                report.transitions.push(CgroupMemoryRiskTransition {
                    change: "limit_removed".into(),
                    risk,
                    reason: "the same observed control now contains max; a limit change is not memory recovery".into(),
                });
            }
            self.reset_history();
            self.limit = None;
            return;
        };
        let Some(current) = sample.current else {
            self.interrupt("cgroup memory usage unavailable", report);
            return;
        };
        if self.limit.is_some_and(|prior| prior != limit) {
            self.reset_history();
            if let Some(risk) = &self.active {
                let mut historical = risk.clone();
                historical.interrupt_observations();
                report.transitions.push(CgroupMemoryRiskTransition {
                    change: "limit_changed".into(),
                    risk: historical,
                    reason: "finite limit changed; incompatible trend history discarded".into(),
                });
            }
        } else if self.last_at.is_some_and(|prior| {
            now.saturating_duration_since(prior) > Duration::from_secs(MEMORY_FORECAST_MAX_GAP_SECS)
        }) {
            self.interrupt(
                "cgroup observation gap exceeded the forecast budget",
                report,
            );
        }
        self.limit = Some(limit);
        self.last_at = Some(now);
        let span = now
            .duration_since(*self.first_at.get_or_insert(now))
            .as_secs_f64();
        let percent = if limit == 0 {
            0.0
        } else {
            100.0 * current as f64 / limit as f64
        };
        // Percentage points and minutes let the existing memory model cover
        // small containers and large user slices without a byte-scale prior.
        let filter = self
            .filter
            .get_or_insert_with(|| KalmanFilter::new(KalmanConfig::memory()));
        let estimate = filter.update(percent, span / 60.0);
        let horizon = filter.predict_future(MEMORY_FORECAST_HORIZON_SECS as f64 / 60.0);
        let ready = estimate.update_count >= MEMORY_FORECAST_MIN_SAMPLES
            && span >= MEMORY_FORECAST_MIN_SPAN_SECS as f64;
        let valid = [
            estimate.value,
            estimate.velocity,
            estimate.velocity_variance,
            horizon.value,
            horizon.interval_low,
            horizon.interval_high,
        ]
        .iter()
        .all(|value| value.is_finite())
            && estimate.velocity_variance >= 0.0;
        let forecast = (limit > 0
            && ready
            && valid
            && estimate.velocity > 2.0 * estimate.velocity_variance.sqrt())
        .then(|| CgroupMemoryForecast {
            horizon_seconds: MEMORY_FORECAST_HORIZON_SECS,
            growth_bytes_per_second: estimate.velocity * limit as f64 / 6000.0,
            estimated_seconds_to_limit: (100.0 - estimate.value).max(0.0) / estimate.velocity
                * 60.0,
            predicted_bytes_at_horizon: horizon.value.max(0.0) * limit as f64 / 100.0,
            nominal_interval_bytes_at_horizon: [
                horizon.interval_low.max(0.0) * limit as f64 / 100.0,
                horizon.interval_high.max(0.0) * limit as f64 / 100.0,
            ],
            nominal_standard_deviations: 2,
        });
        let at_limit = current > 0 && current >= limit;
        let risky = at_limit || (forecast.is_some() && horizon.interval_low >= 100.0);
        let quiet = ready
            && valid
            && ((limit == 0 && current == 0)
                || (memory_recovery_deficit(current, limit) == 0 && horizon.interval_high < 100.0));
        self.recoveries = if quiet {
            self.recoveries.saturating_add(1)
        } else {
            0
        };
        let restored = self.unavailable && self.active.is_some();
        self.unavailable = false;
        let mut risk = CgroupMemoryRisk {
            scope_id: format!(
                "{}:{}:{}:{}:{}:{}:{}:{}",
                key.0, key.1, key.2, key.3, key.4, key.5, key.6, key.7
            ),
            path: sample.path.clone(),
            control: key.7.into(),
            severity: if at_limit && key.7 != "memory.high" {
                Severity::Crit
            } else {
                Severity::Warn
            },
            source: if at_limit {
                "observed_limit"
            } else {
                "forecast"
            }
            .into(),
            evidence_current: true,
            observed_at_ms: sample.timestamp_ms,
            current_bytes: current,
            limit_bytes: limit,
            headroom_bytes: limit.saturating_sub(current),
            samples: estimate.update_count,
            span_seconds: span,
            forecast,
            explanation: if at_limit {
                format!("observed {} boundary reached; memory.high causes reclaim/throttling, and kernel OOM/oomd action is not inferred", key.7)
            } else if risky {
                format!("local-linear growth projects crossing {} within ten minutes; interval coverage is uncalibrated", key.7)
            } else {
                "memory-limit episode retained pending observed recovery".into()
            },
        };
        if let Some(prior) = &self.active {
            risk.severity = risk.severity.max(prior.severity);
            if !risky {
                risk.source = prior.source.clone();
            }
        }
        if risky {
            let change = match &self.active {
                None => Some("raised"),
                Some(prior) if risk.severity > prior.severity => Some("escalated"),
                _ => None,
            };
            if let Some(change) = change {
                report.transitions.push(CgroupMemoryRiskTransition {
                    change: change.into(),
                    risk: risk.clone(),
                    reason: risk.explanation.clone(),
                });
            }
            self.active = Some(risk.clone());
        } else if self.recoveries >= 3 && self.active.take().is_some() {
            report.transitions.push(CgroupMemoryRiskTransition {
                change: "recovered".into(),
                risk: risk.clone(),
                reason:
                    "three observed quiet samples; no remaining projected crossing of this control"
                        .into(),
            });
        }
        if self.active.is_some() {
            self.active = Some(risk.clone());
            if restored {
                report.transitions.push(CgroupMemoryRiskTransition {
                    change: "evidence_restored".into(), risk,
                    reason: "the same physical control is observed again; trend confirmation restarts after missing evidence".into(),
                });
            }
        }
    }
}

/// Live-only, bounded forecasts for every observed leaf and ancestor. Missing
/// samples, changed limits and changed identities never share trend history.
#[derive(Default)]
pub struct CgroupMemoryRiskTracker {
    trends: BTreeMap<MemoryScopeKey, MemoryLimitTrend>,
    last_clock: Option<Instant>,
}

impl CgroupMemoryRiskTracker {
    /// Restore retained episodes, never a model fitted before downtime. The
    /// accepted sample watermark survives so replayed snapshots cannot recover
    /// an episode or be mistaken for fresh evidence after a restart.
    pub fn restore_active(report: &CgroupMemoryRiskReport) -> Result<Self, String> {
        report.validate()?;
        let mut tracker = Self::default();
        for risk in &report.active_risks {
            let key = risk.scope_key()?;
            let mut risk = risk.clone();
            risk.interrupt_observations();
            tracker.trends.insert(
                key,
                MemoryLimitTrend {
                    last_sample_ms: Some(risk.observed_at_ms),
                    limit: Some(risk.limit_bytes),
                    active: Some(risk),
                    unavailable: true,
                    ..MemoryLimitTrend::default()
                },
            );
        }
        Ok(tracker)
    }

    pub fn observe(
        &mut self,
        table: &ResponsibleUnitTable,
        now: Instant,
    ) -> CgroupMemoryRiskReport {
        self.observe_observations(
            table.units.iter().map(|unit| unit.cgroup_usage.as_ref()),
            !table.units.is_empty() && table.unavailable.is_empty(),
            now,
        )
    }

    /// Observe already-collected, identity-bound kernel cgroup accounting.
    /// An empty slice is an unavailable reading, never evidence of recovery.
    /// This allows a dormant daemon to reuse a bounded workload batch from its
    /// existing census without performing a second process-table walk.
    pub fn observe_usage(
        &mut self,
        usage: &[CgroupResourceUsage],
        now: Instant,
    ) -> CgroupMemoryRiskReport {
        self.observe_observations(usage.iter().map(Some), !usage.is_empty(), now)
    }

    fn observe_observations<'a>(
        &mut self,
        observations: impl IntoIterator<Item = Option<&'a CgroupResourceUsage>>,
        complete: bool,
        now: Instant,
    ) -> CgroupMemoryRiskReport {
        let mut report = CgroupMemoryRiskReport {
            model: "local_linear_kalman_percentage_points_per_minute".into(),
            calibrated: false,
            automatic_action_authorized: false,
            horizon_seconds: MEMORY_FORECAST_HORIZON_SECS,
            complete,
            observed_controls: 0,
            tracked_controls: 0,
            omitted_observations: 0,
            active_risks: Vec::new(),
            transitions: Vec::new(),
            unavailable: Vec::new(),
        };
        if self.last_clock.is_some_and(|prior| now <= prior) {
            for trend in self.trends.values_mut() {
                trend.interrupt(
                    "memory observation clock did not advance monotonically",
                    &mut report,
                );
            }
            report.unavailable("memory observation clock did not advance monotonically");
            self.finish(&mut report);
            return report;
        }
        self.last_clock = Some(now);
        let mut samples: BTreeMap<MemoryScopeKey, Option<MemoryLimitSample>> = BTreeMap::new();
        for usage in observations {
            let Some(usage) = usage else {
                report.unavailable("some workloads lack observed cgroup accounting");
                continue;
            };
            if !usage.available {
                report.unavailable("some leaf cgroup accounting is unavailable");
            }
            // Ancestors have their own pinned identities and readings. Missing
            // leaf counters cannot erase an independently observed slice limit.
            let (Some(binding), Some(headroom), Some(timestamp_ms)) =
                (&usage.binding, &usage.memory_headroom, usage.observed_at_ms)
            else {
                report.unavailable("cgroup identity, hierarchy or sample timestamp unavailable");
                continue;
            };
            if binding.boot_id.is_empty()
                || binding.mount_namespace.inode == 0
                || binding.cgroup_namespace.inode == 0
            {
                report.unavailable("cgroup boot or namespace identity unavailable");
                continue;
            }
            if !headroom.hierarchy_complete
                || !headroom.high_complete
                || !headroom.max_complete
                || !headroom.swap_complete
                || headroom.scopes.len() > 32
            {
                report.unavailable("some cgroup ancestors or limits were not observed");
            }
            for scope in headroom.scopes.iter().take(32) {
                if scope.directory_inode == 0 {
                    report.unavailable("cgroup directory identity unavailable");
                    continue;
                }
                for (control, limit, current) in [
                    ("memory.high", scope.memory_high, scope.memory_current_bytes),
                    ("memory.max", scope.memory_max, scope.memory_current_bytes),
                    ("memory.swap.max", scope.swap_max, scope.swap_current_bytes),
                ] {
                    let Some(limit) = limit else {
                        report.unavailable("some cgroup memory controls were unreadable");
                        continue;
                    };
                    let key = (
                        binding.boot_id.clone(),
                        binding.mount_namespace.device,
                        binding.mount_namespace.inode,
                        binding.cgroup_namespace.device,
                        binding.cgroup_namespace.inode,
                        scope.directory_device,
                        scope.directory_inode,
                        control,
                    );
                    let existing = self.trends.contains_key(&key);
                    if limit != CgroupMemoryLimit::Unlimited && current.is_none() {
                        report.unavailable("some cgroup memory usage was unreadable");
                        continue;
                    }
                    if !existing
                        && (limit == CgroupMemoryLimit::Unlimited
                            || (limit == CgroupMemoryLimit::Finite { bytes: 0 }
                                && current == Some(0)))
                    {
                        continue;
                    }
                    if !existing
                        && !samples.contains_key(&key)
                        && samples.len() >= MEMORY_FORECAST_CONTROLS
                    {
                        report.omitted_observations += 1;
                        report.unavailable("cgroup memory forecast control budget exhausted");
                        continue;
                    }
                    let sample = MemoryLimitSample {
                        path: scope.path.clone(),
                        timestamp_ms,
                        limit,
                        current,
                    };
                    if let Some(prior) = samples.get_mut(&key) {
                        if let Some(value) = prior {
                            if value.limit != limit {
                                *prior = None;
                                report.unavailable("shared cgroup limit changed during the census");
                            } else if timestamp_ms > value.timestamp_ms
                                || (timestamp_ms == value.timestamp_ms && current > value.current)
                            {
                                *value = sample;
                            }
                        }
                    } else {
                        samples.insert(key, Some(sample));
                    }
                }
            }
        }
        report.observed_controls = samples
            .values()
            .filter(|sample| {
                sample
                    .as_ref()
                    .is_some_and(|sample| matches!(sample.limit, CgroupMemoryLimit::Finite { .. }))
            })
            .count();
        self.trends.retain(|key, trend| {
            if samples.get(key).is_some_and(Option::is_some) {
                return true;
            }
            trend.interrupt(
                "previously observed control is unavailable; recovery unknown",
                &mut report,
            );
            trend.active.is_some()
        });
        for (key, sample) in samples {
            let Some(sample) = sample else { continue };
            if !self.trends.contains_key(&key) && self.trends.len() >= MEMORY_FORECAST_CONTROLS {
                report.omitted_observations += 1;
                report.unavailable("retained episodes exhausted the cgroup forecast budget");
                continue;
            }
            let trend = self.trends.entry(key.clone()).or_default();
            trend.observe(&key, &sample, now, &mut report);
            // Keep a stale unlimited observation from erasing an existing risk.
            if sample.limit == CgroupMemoryLimit::Unlimited && trend.active.is_none() {
                self.trends.remove(&key);
            }
        }
        self.finish(&mut report);
        report
    }

    fn finish(&self, report: &mut CgroupMemoryRiskReport) {
        report.tracked_controls = self.trends.len();
        report.active_risks = self
            .trends
            .values()
            .filter_map(|trend| trend.active.clone())
            .collect();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_signals(util_pct: f64, ts: f64) -> MemorySignals {
        let total = 16_000_000_000u64;
        let available = ((1.0 - util_pct / 100.0) * total as f64) as u64;
        MemorySignals {
            total_bytes: total,
            used_bytes: total - available,
            available_bytes: available,
            swap_used_bytes: 0,
            swap_total_bytes: 4_000_000_000,
            psi_some10: None,
            timestamp: ts,
        }
    }

    #[test]
    fn test_starts_normal() {
        let mon = MemPressureMonitor::new(MemPressureConfig::default());
        assert_eq!(mon.mode(), PressureMode::Normal);
    }

    #[test]
    fn test_stays_normal_below_threshold() {
        let mut mon = MemPressureMonitor::new(MemPressureConfig::default());
        let eval = mon.evaluate(&make_signals(50.0, 1000.0));
        assert_eq!(eval.mode, PressureMode::Normal);
        assert!(!eval.transitioned);
        assert_eq!(eval.action, PressureAction::Continue);
    }

    #[test]
    fn test_transition_to_warning() {
        let config = MemPressureConfig {
            transition_count: 2,
            warning_threshold: 0.80,
            ..Default::default()
        };
        let mut mon = MemPressureMonitor::new(config);

        // First signal → not enough for transition.
        let eval1 = mon.evaluate(&make_signals(85.0, 1000.0));
        assert_eq!(eval1.mode, PressureMode::Normal);
        assert!(!eval1.transitioned);

        // Second consecutive signal → transition.
        let eval2 = mon.evaluate(&make_signals(85.0, 1060.0));
        assert_eq!(eval2.mode, PressureMode::Warning);
        assert!(eval2.transitioned);
        assert_eq!(eval2.action, PressureAction::GeneratePlan);
    }

    #[test]
    fn test_transition_to_emergency() {
        let config = MemPressureConfig {
            transition_count: 2,
            ..Default::default()
        };
        let mut mon = MemPressureMonitor::new(config);

        mon.evaluate(&make_signals(96.0, 1000.0));
        let eval = mon.evaluate(&make_signals(97.0, 1015.0));
        assert_eq!(eval.mode, PressureMode::Emergency);
        assert!(eval.transitioned);
        assert_eq!(eval.action, PressureAction::UrgentPlan);
    }

    #[test]
    fn test_de_escalation() {
        let config = MemPressureConfig {
            transition_count: 2,
            ..Default::default()
        };
        let mut mon = MemPressureMonitor::new(config);

        // Escalate to warning.
        mon.evaluate(&make_signals(85.0, 1000.0));
        mon.evaluate(&make_signals(85.0, 1060.0));
        assert_eq!(mon.mode(), PressureMode::Warning);

        // De-escalate to normal.
        mon.evaluate(&make_signals(50.0, 1120.0));
        let eval = mon.evaluate(&make_signals(50.0, 1180.0));
        assert_eq!(eval.mode, PressureMode::Normal);
        assert!(eval.transitioned);
    }

    #[test]
    fn test_scan_interval_by_mode() {
        let config = MemPressureConfig {
            transition_count: 1,
            normal_interval_secs: 300.0,
            warning_interval_secs: 60.0,
            emergency_interval_secs: 15.0,
            ..Default::default()
        };
        let mut mon = MemPressureMonitor::new(config);

        let normal = mon.evaluate(&make_signals(50.0, 1000.0));
        assert_eq!(normal.scan_interval_secs, 300.0);

        let warning = mon.evaluate(&make_signals(85.0, 1300.0));
        assert_eq!(warning.scan_interval_secs, 60.0);

        let emergency = mon.evaluate(&make_signals(96.0, 1360.0));
        assert_eq!(emergency.scan_interval_secs, 15.0);
    }

    #[test]
    fn test_psi_triggers_warning() {
        let config = MemPressureConfig {
            transition_count: 1,
            psi_warning_threshold: 20.0,
            ..Default::default()
        };
        let mut mon = MemPressureMonitor::new(config);

        let mut signals = make_signals(50.0, 1000.0); // Low memory util
        signals.psi_some10 = Some(25.0); // But high PSI
        let eval = mon.evaluate(&signals);
        assert_eq!(eval.mode, PressureMode::Warning);
    }

    #[test]
    fn test_auto_apply_default_off() {
        let mon = MemPressureMonitor::new(MemPressureConfig::default());
        assert!(!mon.auto_apply_enabled());
    }

    #[test]
    fn test_transition_count_tracked() {
        let config = MemPressureConfig {
            transition_count: 1,
            ..Default::default()
        };
        let mut mon = MemPressureMonitor::new(config);

        mon.evaluate(&make_signals(85.0, 1000.0)); // → Warning
        mon.evaluate(&make_signals(50.0, 1060.0)); // → Normal
        mon.evaluate(&make_signals(96.0, 1120.0)); // → Emergency
        assert_eq!(mon.transitions(), 3);
    }

    #[test]
    fn test_interrupted_escalation() {
        let config = MemPressureConfig {
            transition_count: 2,
            ..Default::default()
        };
        let mut mon = MemPressureMonitor::new(config);

        // One warning signal, then normal → counter resets.
        mon.evaluate(&make_signals(85.0, 1000.0));
        mon.evaluate(&make_signals(50.0, 1060.0));
        mon.evaluate(&make_signals(85.0, 1120.0));

        // Only 1 consecutive warning, not 2 → stays normal.
        assert_eq!(mon.mode(), PressureMode::Normal);
    }

    #[test]
    fn unavailable_readings_break_streaks_and_never_establish_recovery() {
        let mut monitor = MemPressureMonitor::default();

        monitor.observe(Some(&make_signals(97.0, 1000.0)));
        assert!(monitor.observe(None).is_none());
        monitor.observe(Some(&make_signals(97.0, 1060.0)));
        assert_eq!(monitor.mode(), PressureMode::Normal);
        monitor.observe(Some(&make_signals(97.0, 1120.0)));
        assert_eq!(monitor.mode(), PressureMode::Emergency);

        monitor.observe(Some(&make_signals(40.0, 1180.0)));
        assert!(monitor.observe(None).is_none());
        monitor.observe(Some(&make_signals(40.0, 1240.0)));
        assert_eq!(monitor.mode(), PressureMode::Emergency);
        monitor.observe(Some(&make_signals(40.0, 1300.0)));
        assert_eq!(monitor.mode(), PressureMode::Normal);
    }

    #[test]
    fn observed_psi_cannot_disappear_and_count_as_recovery() {
        let mut monitor = MemPressureMonitor::default();
        let mut signals = make_signals(40.0, 1000.0);
        signals.psi_some10 = Some(75.0);
        monitor.observe(Some(&signals));
        signals.timestamp += 60.0;
        let emergency = monitor.observe(Some(&signals)).unwrap();
        assert_eq!(emergency.mode, PressureMode::Emergency);
        assert_eq!(emergency.psi_some10, Some(75.0));

        signals.psi_some10 = None;
        for _ in 0..3 {
            signals.timestamp += 60.0;
            assert!(monitor.observe(Some(&signals)).is_none());
            assert_eq!(monitor.mode(), PressureMode::Emergency);
        }
        signals.psi_some10 = Some(1.0);
        signals.timestamp += 60.0;
        monitor.observe(Some(&signals));
        assert_eq!(monitor.mode(), PressureMode::Emergency);
        signals.timestamp += 60.0;
        monitor.observe(Some(&signals));
        assert_eq!(monitor.mode(), PressureMode::Normal);
    }

    #[test]
    fn missing_psi_cannot_suppress_an_observed_utilization_emergency() {
        let mut monitor = MemPressureMonitor::default();
        let mut normal = make_signals(40.0, 1000.0);
        normal.psi_some10 = Some(1.0);
        monitor.observe(Some(&normal));

        monitor.observe(Some(&make_signals(99.0, 1060.0)));
        let emergency = monitor.observe(Some(&make_signals(99.0, 1120.0))).unwrap();
        assert_eq!(emergency.mode, PressureMode::Emergency);
        assert!(!emergency.evidence_complete);
        assert!(emergency.explanation.contains("PSI unavailable"));

        for timestamp in [1180.0, 1240.0] {
            assert!(monitor
                .observe(Some(&make_signals(40.0, timestamp)))
                .is_none());
            assert_eq!(monitor.mode(), PressureMode::Emergency);
        }
        normal.timestamp = 1300.0;
        monitor.observe(Some(&normal));
        normal.timestamp = 1360.0;
        monitor.observe(Some(&normal));
        assert_eq!(monitor.mode(), PressureMode::Normal);
    }

    #[test]
    fn repeated_or_older_samples_cannot_satisfy_sustained_pressure() {
        let mut monitor = MemPressureMonitor::default();
        monitor.observe(Some(&make_signals(99.0, 1060.0)));
        assert!(monitor.observe(Some(&make_signals(99.0, 1060.0))).is_none());
        assert!(monitor.observe(Some(&make_signals(99.0, 1000.0))).is_none());
        monitor.observe(Some(&make_signals(99.0, 1120.0)));
        assert_eq!(monitor.mode(), PressureMode::Normal);
        monitor.observe(Some(&make_signals(99.0, 1180.0)));
        assert_eq!(monitor.mode(), PressureMode::Emergency);
    }

    #[test]
    fn oscillating_high_pressure_still_establishes_a_warning() {
        let mut monitor = MemPressureMonitor::default();
        monitor.observe(Some(&make_signals(94.0, 1000.0)));
        let warning = monitor.observe(Some(&make_signals(96.0, 1060.0))).unwrap();
        assert_eq!(warning.mode, PressureMode::Warning);
        monitor.observe(Some(&make_signals(94.0, 1120.0)));
        monitor.observe(Some(&make_signals(96.0, 1180.0)));
        assert_eq!(monitor.mode(), PressureMode::Warning);
        monitor.observe(Some(&make_signals(96.0, 1240.0)));
        assert_eq!(monitor.mode(), PressureMode::Emergency);
    }

    #[test]
    fn invalid_capacity_or_psi_cannot_clear_pressure() {
        let mut monitor = MemPressureMonitor::new(MemPressureConfig {
            transition_count: 1,
            ..Default::default()
        });
        monitor.observe(Some(&make_signals(97.0, 1000.0)));
        let normal = make_signals(40.0, 1060.0);
        let invalid = [
            MemorySignals {
                total_bytes: 0,
                ..normal.clone()
            },
            MemorySignals {
                available_bytes: normal.total_bytes + 1,
                ..normal.clone()
            },
            MemorySignals {
                psi_some10: Some(f64::NAN),
                ..normal.clone()
            },
            MemorySignals {
                psi_some10: Some(101.0),
                ..normal
            },
        ];
        for reading in invalid {
            assert!(monitor.observe(Some(&reading)).is_none());
            assert_eq!(monitor.mode(), PressureMode::Emergency);
        }
    }

    #[test]
    fn persisted_monitor_retains_pressure_and_recovery_evidence() {
        let mut monitor = MemPressureMonitor::default();
        monitor.observe(Some(&make_signals(97.0, 1000.0)));
        monitor.observe(Some(&make_signals(97.0, 1060.0)));
        let bytes = serde_json::to_vec(&monitor).unwrap();
        let mut restored: MemPressureMonitor = serde_json::from_slice(&bytes).unwrap();

        assert_eq!(restored.mode(), PressureMode::Emergency);
        assert_eq!(restored.scan_interval_secs(), 15.0);
        restored.observe(None);
        restored.observe(Some(&make_signals(40.0, 1120.0)));
        assert_eq!(restored.mode(), PressureMode::Emergency);
        restored.observe(Some(&make_signals(40.0, 1180.0)));
        assert_eq!(restored.mode(), PressureMode::Normal);
    }

    #[test]
    fn reconfiguration_retains_mode_but_resets_old_threshold_streaks() {
        let mut monitor = MemPressureMonitor::default();
        monitor.observe(Some(&make_signals(97.0, 1000.0)));
        monitor.observe(Some(&make_signals(97.0, 1060.0)));
        monitor.observe(Some(&make_signals(40.0, 1120.0)));
        monitor.reconfigure(MemPressureConfig {
            warning_threshold: 0.75,
            ..Default::default()
        });
        monitor.observe(Some(&make_signals(40.0, 1180.0)));
        assert_eq!(monitor.mode(), PressureMode::Emergency);
        monitor.observe(Some(&make_signals(40.0, 1240.0)));
        assert_eq!(monitor.mode(), PressureMode::Normal);
    }

    #[test]
    fn zero_transition_count_still_requires_an_observed_pressure_signal() {
        let mut monitor = MemPressureMonitor::new(MemPressureConfig {
            transition_count: 0,
            ..Default::default()
        });
        let evaluation = monitor.observe(Some(&make_signals(40.0, 1000.0))).unwrap();
        assert_eq!(evaluation.mode, PressureMode::Normal);
    }

    #[test]
    fn test_utilization_clamps_when_available_exceeds_total() {
        let signals = MemorySignals {
            total_bytes: 100,
            used_bytes: 0,
            available_bytes: 150,
            swap_used_bytes: 0,
            swap_total_bytes: 100,
            psi_some10: None,
            timestamp: 0.0,
        };

        assert_eq!(signals.utilization(), 0.0);
    }

    #[test]
    fn test_swap_utilization_clamps_above_one() {
        let signals = MemorySignals {
            total_bytes: 100,
            used_bytes: 100,
            available_bytes: 0,
            swap_used_bytes: 250,
            swap_total_bytes: 100,
            psi_some10: None,
            timestamp: 0.0,
        };

        assert_eq!(signals.swap_utilization(), 1.0);
    }
}

#[cfg(test)]
mod cgroup_memory_forecast_tests {
    use super::*;
    use crate::collect::responsible_units::{
        attribute_responsible_units, AttributionIdentity, AttributionResource,
        CgroupMemoryHeadroom, CgroupMemoryScope, CgroupNamespaceIdentity, CgroupResourceUsage,
        CgroupUsageBinding, ObservedTotal, ResponsibleUnit, ResponsibleUnitKind, UnitResourceUsage,
    };

    const MIB: u64 = 1024 * 1024;

    fn unit(inode: u64, percent: u64) -> ResponsibleUnit {
        let identity = AttributionIdentity {
            pid: 41,
            start_id: pt_common::StartId::from_linux("forecast-test", 100, 41),
            uid: 1000,
        };
        let mut headroom = CgroupMemoryHeadroom::default();
        headroom.hierarchy_complete = true;
        headroom.high_complete = true;
        headroom.max_complete = true;
        headroom.swap_complete = true;
        headroom.scopes.push(CgroupMemoryScope {
            path: format!("/user.slice/unit-{inode}"),
            directory_device: 2,
            directory_inode: inode,
            memory_current_bytes: Some(percent * MIB),
            memory_events_local: None,
            memory_high: Some(CgroupMemoryLimit::Unlimited),
            memory_max: Some(CgroupMemoryLimit::Finite { bytes: 100 * MIB }),
            swap_current_bytes: Some(0),
            swap_max: Some(CgroupMemoryLimit::Finite { bytes: 0 }),
            high_headroom_bytes: None,
            max_headroom_bytes: Some(100u64.saturating_sub(percent) * MIB),
            swap_headroom_bytes: Some(0),
            unavailable: Vec::new(),
        });
        ResponsibleUnit {
            id: format!("unit-{inode}"),
            kind: ResponsibleUnitKind::TransientScope,
            label: format!("unit-{inode}"),
            cgroup_path: Some(format!("/user.slice/unit-{inode}")),
            root: None,
            member_count: 1,
            members: vec![identity.clone()],
            usage: UnitResourceUsage {
                cpu_cores: ObservedTotal::default(),
                cpu_capacity_fraction: None,
                observed_cpu_capacity_fraction: None,
                rss_bytes: ObservedTotal::default(),
                swap_bytes: ObservedTotal::default(),
                read_bytes_per_second: ObservedTotal::default(),
                write_bytes_per_second: ObservedTotal::default(),
                major_faults_per_second: ObservedTotal::default(),
                leader_run_queue_wait_seconds_per_second: ObservedTotal::default(),
                leader_blkio_delay_seconds_per_second: ObservedTotal::default(),
            },
            cgroup_usage: Some(CgroupResourceUsage {
                available: true,
                path: format!("/user.slice/unit-{inode}"),
                scope: "cgroup_subtree",
                observed_at_ms: Some(1),
                binding: Some(CgroupUsageBinding {
                    directory_device: 2,
                    directory_inode: inode,
                    mount_root: "/".into(),
                    mount_point: "/sys/fs/cgroup".into(),
                    mount_namespace: CgroupNamespaceIdentity {
                        device: 1,
                        inode: 2,
                    },
                    cgroup_namespace: CgroupNamespaceIdentity {
                        device: 1,
                        inode: 3,
                    },
                    boot_id: "forecast-test".into(),
                    witness: identity,
                }),
                memory_current_bytes: Some(percent * MIB),
                memory_peak_bytes: None,
                memory_swap_current_bytes: Some(0),
                memory_headroom: Some(headroom),
                cpu_stat: None,
                cpu_rates: None,
                cpu_pressure: None,
                memory_pressure: None,
                io_pressure: None,
                unavailable: Vec::new(),
            }),
            top_processes: Vec::new(),
            unavailable: Vec::new(),
        }
    }

    fn fixture_table(units: Vec<ResponsibleUnit>) -> ResponsibleUnitTable {
        let mut table =
            attribute_responsible_units(&[], &[], &[], Some(4), AttributionResource::Memory);
        table.units = units;
        table
    }

    fn sample(table: &mut ResponsibleUnitTable, seconds: u64, percent: u64) {
        for unit in &mut table.units {
            let usage = unit.cgroup_usage.as_mut().unwrap();
            usage.observed_at_ms = Some(seconds * 1000 + 1);
            usage.memory_current_bytes = Some(percent * MIB);
            for scope in &mut usage.memory_headroom.as_mut().unwrap().scopes {
                scope.memory_current_bytes = Some(percent * MIB);
            }
        }
    }

    fn growing_episode(
        start: Instant,
    ) -> (
        CgroupMemoryRiskTracker,
        ResponsibleUnitTable,
        CgroupMemoryRiskReport,
    ) {
        let mut tracker = CgroupMemoryRiskTracker::default();
        let mut table = fixture_table(vec![unit(10, 50)]);
        let mut report = tracker.observe(&table, start);
        for minute in 1..=5 {
            sample(&mut table, minute * 60, 50 + minute * 5);
            report = tracker.observe(&table, start + Duration::from_secs(minute * 60));
        }
        assert_eq!(report.active_risks.len(), 1);
        (tracker, table, report)
    }

    fn planning_fixture() -> (CgroupMemoryRisk, CgroupResourceUsage, ProcessIdentity) {
        let table = fixture_table(vec![unit(10, 100)]);
        let report = CgroupMemoryRiskTracker::default().observe(&table, Instant::now());
        let usage = table.units[0].cgroup_usage.clone().unwrap();
        let witness = &usage.binding.as_ref().unwrap().witness;
        let target = ProcessIdentity::new(witness.pid, witness.start_id.clone(), witness.uid);
        (report.active_risks[0].clone(), usage, target)
    }

    #[test]
    fn apply_requires_a_live_breach_or_a_recent_corroborated_episode() {
        let risk = CgroupMemoryRisk {
            scope_id: "test-boot:1:2:3:4:5:6:memory.max".into(),
            path: "/workers".into(),
            control: "memory.max".into(),
            severity: Severity::Warn,
            source: "forecast".into(),
            evidence_current: true,
            observed_at_ms: 1_000,
            current_bytes: 70,
            limit_bytes: 100,
            headroom_bytes: 30,
            samples: 5,
            span_seconds: 180.0,
            forecast: Some(CgroupMemoryForecast {
                horizon_seconds: 600,
                growth_bytes_per_second: 0.1,
                estimated_seconds_to_limit: 300.0,
                predicted_bytes_at_horizon: 130.0,
                nominal_interval_bytes_at_horizon: [110.0, 150.0],
                nominal_standard_deviations: 2,
            }),
            explanation: String::new(),
        };
        let mut observed = CgroupMemoryPlanningScope {
            scope_id: risk.scope_id.clone(),
            path: risk.path.clone(),
            control: risk.control.clone(),
            limit_bytes: 100,
            current_bytes: 76,
            observed_at_ms: 2_000,
            witness: ProcessIdentity::new(42, StartId::from_linux("test-boot", 1, 42), 1000),
            evidence_current: true,
        };
        // It was 75 at planning. The forecast is young and still supported.
        assert!(risk.confirm_charge_at(&observed, 75, 2_000).is_ok());
        observed.current_bytes = 72;
        assert!(risk.confirm_charge_at(&observed, 75, 2_000).is_err());
        observed.current_bytes = 92;
        observed.observed_at_ms = 1_001 + MEMORY_PLANNING_MAX_AGE_MS;
        let now = observed.observed_at_ms;
        assert!(risk.confirm_charge_at(&observed, 75, now).is_err());
        observed.current_bytes = 100;
        assert!(risk.confirm_charge_at(&observed, 75, now).is_ok());
        observed.evidence_current = false;
        assert!(risk.confirm_charge_at(&observed, 75, now).is_err());
        observed.evidence_current = true;
        observed.path.push_str("/replacement");
        assert!(risk.confirm_charge_at(&observed, 75, now).is_err());
        observed.path = risk.path.clone();
        assert!(risk
            .confirm_charge_at(&observed, 75, now + MEMORY_PLANNING_MAX_AGE_MS + 1)
            .is_err());

        let mut breach = risk;
        breach.source = "observed_limit".into();
        breach.current_bytes = 100;
        breach.headroom_bytes = 0;
        breach.forecast = None;
        for control in ["memory.high", "memory.max", "memory.swap.max"] {
            breach.scope_id = format!("test-boot:1:2:3:4:5:6:{control}");
            breach.control = control.into();
            observed.scope_id = breach.scope_id.clone();
            observed.control = control.into();
            observed.observed_at_ms = 3_000;
            observed.current_bytes = 84;
            assert!(
                breach.confirm_charge_at(&observed, 100, 3_000).is_err(),
                "{control}"
            );
            observed.current_bytes = 85;
            assert!(
                breach.confirm_charge_at(&observed, 100, 3_000).is_ok(),
                "{control}"
            );
        }
    }

    #[test]
    fn cgroup_deficit_requires_strict_recovery_and_handles_large_or_zero_limits() {
        assert_eq!(memory_recovery_deficit(84, 100), 0);
        assert_eq!(memory_recovery_deficit(85, 100), 1);
        assert_eq!(memory_recovery_deficit(100, 100), 16);
        assert_eq!(memory_recovery_deficit(6, 7), 1);
        assert_eq!(memory_recovery_deficit(17, 0), 17);
        assert_eq!(memory_recovery_deficit(0, 0), 0);
        let target = u64::MAX - memory_recovery_deficit(u64::MAX, u64::MAX);
        assert!(u128::from(target) * 100 < u128::from(u64::MAX) * 85);
        assert!(u128::from(target + 1) * 100 >= u128::from(u64::MAX) * 85);
    }

    #[test]
    fn scoped_memory_planning_uses_local_limit_on_a_healthy_host() {
        let (_, table, report) = growing_episode(Instant::now());
        let usage = table.units[0].cgroup_usage.as_ref().unwrap();
        let now = usage.observed_at_ms.unwrap();
        let scope =
            CgroupMemoryPlanningScope::from_risk_at(&report.active_risks[0], usage, now).unwrap();
        let context = scope
            .pressure_context_for_at(&scope.witness, usage, Some(15 * MIB), None, now)
            .unwrap();
        assert_eq!(scope.relief_goal(), ReliefGoal::Memory);
        assert_eq!(context.severity.memory, 0.75);
        assert_eq!(context.shares.memory, Some(0.2));
        assert_eq!(context.severity.cpu, 0.0);
        assert_eq!(context.severity.io, 0.0);
        assert_eq!(context.shares.cpu, None);
        assert_eq!(context.shares.io, None);
    }

    #[test]
    fn scoped_memory_planning_binds_each_incarnation_and_physical_ancestor() {
        let (risk, mut usage, target) = planning_fixture();
        let ancestor = usage.memory_headroom.as_ref().unwrap().scopes[0].clone();
        let mut leaf = ancestor.clone();
        leaf.path.push_str("/child.scope");
        leaf.directory_inode = 20;
        leaf.memory_current_bytes = Some(10 * MIB);
        usage.path = leaf.path.clone();
        usage.binding.as_mut().unwrap().directory_inode = 20;
        usage.memory_headroom.as_mut().unwrap().scopes = vec![leaf, ancestor];
        let scope = CgroupMemoryPlanningScope::from_risk_at(&risk, &usage, 1).unwrap();
        assert!(scope.matches_process_at(&target, &usage, 1).unwrap());
        assert_eq!(
            scope.current_bytes,
            100 * MIB,
            "an ancestor owns its full charge"
        );
        let mut another_pid = target.clone();
        another_pid.pid.0 += 1;
        assert!(!scope.matches_process_at(&another_pid, &usage, 1).unwrap());
        let mut reused = target.clone();
        reused.start_id = StartId::from_linux("forecast-test", 101, target.pid.0);
        assert!(!scope.matches_process_at(&reused, &usage, 1).unwrap());
        let mut owner = target.clone();
        owner.uid += 1;
        assert!(!scope.matches_process_at(&owner, &usage, 1).unwrap());
        for changed in ["inode", "boot", "mount_namespace", "cgroup_namespace"] {
            let mut changed_usage = usage.clone();
            match changed {
                "inode" => {
                    changed_usage.memory_headroom.as_mut().unwrap().scopes[1].directory_inode += 1
                }
                "boot" => changed_usage.binding.as_mut().unwrap().boot_id = "different".into(),
                "mount_namespace" => {
                    changed_usage
                        .binding
                        .as_mut()
                        .unwrap()
                        .mount_namespace
                        .inode += 1
                }
                _ => {
                    changed_usage
                        .binding
                        .as_mut()
                        .unwrap()
                        .cgroup_namespace
                        .inode += 1
                }
            }
            assert!(
                !scope
                    .matches_process_at(&target, &changed_usage, 1)
                    .unwrap(),
                "{changed}"
            );
            assert!(
                scope.refresh_from_usage_at(&changed_usage, 1).is_err(),
                "{changed}"
            );
        }
        let mut forged_leaf = usage.clone();
        forged_leaf.binding.as_mut().unwrap().directory_inode += 1;
        assert!(scope.matches_process_at(&target, &forged_leaf, 1).is_err());
        usage.available = false;
        assert!(scope.matches_process_at(&target, &usage, 1).is_err());
    }

    #[test]
    fn scoped_memory_planning_separates_recovery_from_control_changes() {
        let (risk, mut usage, _) = planning_fixture();
        let scope = CgroupMemoryPlanningScope::from_risk_at(&risk, &usage, 1).unwrap();
        usage.memory_headroom.as_mut().unwrap().scopes[0].memory_current_bytes = Some(10 * MIB);
        let refreshed = scope.refresh_from_usage_at(&usage, 1).unwrap();
        assert_eq!(refreshed.current_bytes, 10 * MIB);
        assert_eq!(refreshed.limit_bytes, scope.limit_bytes);
        assert!(
            CgroupMemoryPlanningScope::from_risk_at(&risk, &usage, 1).is_err(),
            "old at-limit evidence cannot revive a now-quiet scope"
        );
        for changed in [
            Some(CgroupMemoryLimit::Finite { bytes: 101 * MIB }),
            Some(CgroupMemoryLimit::Unlimited),
            None,
        ] {
            usage.memory_headroom.as_mut().unwrap().scopes[0].memory_max = changed;
            assert!(scope.refresh_from_usage_at(&usage, 1).is_err());
        }
        usage.memory_headroom.as_mut().unwrap().scopes[0].memory_max =
            Some(CgroupMemoryLimit::Finite { bytes: 100 * MIB });
        usage.memory_headroom.as_mut().unwrap().scopes[0].memory_current_bytes = None;
        assert!(scope.refresh_from_usage_at(&usage, 1).is_err());
    }

    #[test]
    fn scoped_memory_planning_rejects_historical_inconsistent_and_stale_risks() {
        let (risk, usage, _) = planning_fixture();
        let mut historical = risk.clone();
        historical.interrupt_observations();
        assert!(CgroupMemoryPlanningScope::from_risk_at(&historical, &usage, 1).is_err());
        let mut inconsistent = risk.clone();
        inconsistent.headroom_bytes = 1;
        assert!(CgroupMemoryPlanningScope::from_risk_at(&inconsistent, &usage, 1).is_err());
        assert!(CgroupMemoryPlanningScope::from_risk_at(
            &risk,
            &usage,
            MEMORY_PLANNING_MAX_AGE_MS + 2
        )
        .is_err());
        assert!(CgroupMemoryPlanningScope::from_risk_at(&risk, &usage, 0).is_err());
        let (_, table, report) = growing_episode(Instant::now());
        let usage = table.units[0].cgroup_usage.as_ref().unwrap();
        let mut inconsistent = report.active_risks[0].clone();
        inconsistent
            .forecast
            .as_mut()
            .unwrap()
            .predicted_bytes_at_horizon = 0.0;
        assert!(CgroupMemoryPlanningScope::from_risk_at(
            &inconsistent,
            usage,
            usage.observed_at_ms.unwrap()
        )
        .is_err());
        let mut unconfirmed = report.active_risks[0].clone();
        unconfirmed.samples = 1;
        assert!(CgroupMemoryPlanningScope::from_risk_at(
            &unconfirmed,
            usage,
            usage.observed_at_ms.unwrap()
        )
        .is_err());
        unconfirmed.samples = MEMORY_FORECAST_MIN_SAMPLES;
        unconfirmed.span_seconds = 0.0;
        assert!(CgroupMemoryPlanningScope::from_risk_at(
            &unconfirmed,
            usage,
            usage.observed_at_ms.unwrap()
        )
        .is_err());
    }

    #[test]
    fn scoped_memory_planning_serialized_scope_requires_a_fresh_observation() {
        let (risk, usage, target) = planning_fixture();
        let scope = CgroupMemoryPlanningScope::from_risk_at(&risk, &usage, 1).unwrap();
        assert!(scope.evidence_current);
        let serialized = serde_json::to_value(&scope).unwrap();
        assert_eq!(serialized["evidence_current"], true);
        let saved: CgroupMemoryPlanningScope = serde_json::from_value(serialized.clone()).unwrap();
        assert!(!saved.evidence_current);
        // The saved flag is accepted only as a boolean; other fields stay strict.
        let mut malformed = serialized.clone();
        malformed["evidence_current"] = serde_json::json!("yes");
        assert!(serde_json::from_value::<CgroupMemoryPlanningScope>(malformed).is_err());
        let mut unknown = serialized;
        unknown["unexpected"] = serde_json::json!(1);
        assert!(serde_json::from_value::<CgroupMemoryPlanningScope>(unknown).is_err());
        assert!(saved
            .pressure_context_for_at(&target, &usage, Some(MIB), None, 1)
            .is_err());
        let refreshed = saved.refresh_from_usage_at(&usage, 1).unwrap();
        assert!(refreshed
            .pressure_context_for_at(&target, &usage, Some(MIB), None, 1)
            .is_ok());
        let mut replacement_witness = usage.clone();
        replacement_witness.binding.as_mut().unwrap().witness.pid = 42;
        replacement_witness
            .binding
            .as_mut()
            .unwrap()
            .witness
            .start_id = StartId::from_linux("forecast-test", 200, 42);
        let replacement = saved
            .refresh_from_usage_at(&replacement_witness, 1)
            .unwrap();
        assert_eq!(replacement.witness.pid.0, 42);
        assert_eq!(replacement.scope_id, saved.scope_id);
    }

    #[test]
    fn scoped_memory_planning_uses_swap_charge_without_resident_memory_credit() {
        let (mut risk, mut usage, target) = planning_fixture();
        risk.control = "memory.swap.max".into();
        risk.scope_id = risk.scope_id.replace("memory.max", "memory.swap.max");
        let leaf = &mut usage.memory_headroom.as_mut().unwrap().scopes[0];
        leaf.swap_max = Some(CgroupMemoryLimit::Finite { bytes: 100 * MIB });
        leaf.swap_current_bytes = Some(100 * MIB);
        let scope = CgroupMemoryPlanningScope::from_risk_at(&risk, &usage, 1).unwrap();
        assert_eq!(scope.relief_goal(), ReliefGoal::Swap);
        let missing = scope
            .pressure_context_for_at(&target, &usage, Some(90 * MIB), None, 1)
            .unwrap();
        assert_eq!(missing.shares.memory, None);
        let observed = scope
            .pressure_context_for_at(&target, &usage, Some(90 * MIB), Some(5 * MIB), 1)
            .unwrap();
        assert_eq!(observed.shares.memory, Some(0.05));
        usage.memory_headroom.as_mut().unwrap().scopes[0].swap_current_bytes = Some(0);
        let recovered = scope.refresh_from_usage_at(&usage, 1).unwrap();
        assert_eq!(recovered.current_bytes, 0);
        assert_eq!(
            recovered
                .pressure_context_for_at(&target, &usage, Some(90 * MIB), Some(0), 1)
                .unwrap()
                .severity
                .memory,
            0.0
        );
    }

    #[test]
    fn cgroup_growth_warns_before_ninety_percent_with_five_minutes_lead() {
        let (_, _, report) = growing_episode(Instant::now());
        let risk = &report.active_risks[0];
        assert_eq!(risk.current_bytes, 75 * MIB);
        assert_eq!(risk.samples, 6);
        assert_eq!(risk.severity, Severity::Warn);
        assert_eq!(risk.source, "forecast");
        let forecast = risk.forecast.as_ref().unwrap();
        assert!((295.0..310.0).contains(&forecast.estimated_seconds_to_limit));
        assert!(forecast.nominal_interval_bytes_at_horizon[0] > risk.limit_bytes as f64);
        assert!((4.9 * MIB as f64 / 60.0..5.1 * MIB as f64 / 60.0)
            .contains(&forecast.growth_bytes_per_second));
        assert_eq!(report.transitions[0].change, "raised");
        assert!(!report.automatic_action_authorized);
        assert!(!report.calibrated);
        serde_json::to_string(&report).unwrap();
    }

    #[test]
    fn quiet_falling_and_one_sample_values_do_not_invent_growth() {
        for falling in [false, true] {
            let start = Instant::now();
            let mut tracker = CgroupMemoryRiskTracker::default();
            let mut table = fixture_table(vec![unit(10, 80)]);
            for minute in 0..20 {
                sample(
                    &mut table,
                    minute * 60,
                    if falling { 80 - minute * 3 } else { 80 },
                );
                let report = tracker.observe(&table, start + Duration::from_secs(minute * 60));
                assert!(report.active_risks.is_empty());
                assert!(report.transitions.is_empty());
            }
        }
        let mut tracker = CgroupMemoryRiskTracker::default();
        let report = tracker.observe(&fixture_table(vec![unit(10, 95)]), Instant::now());
        assert!(
            report.active_risks.is_empty(),
            "near a limit is not evidence of growth"
        );
    }

    #[test]
    fn shared_ancestors_use_their_own_usage_once_per_observation() {
        let start = Instant::now();
        let mut table = fixture_table(vec![unit(10, 20), unit(20, 20)]);
        for unit in &mut table.units {
            let scopes = &mut unit
                .cgroup_usage
                .as_mut()
                .unwrap()
                .memory_headroom
                .as_mut()
                .unwrap()
                .scopes;
            let mut ancestor = scopes[0].clone();
            ancestor.path = "/user.slice".into();
            ancestor.directory_inode = 99;
            ancestor.memory_current_bytes = Some(50 * MIB);
            scopes.push(ancestor);
        }
        let mut tracker = CgroupMemoryRiskTracker::default();
        for minute in 0..=5 {
            for unit in &mut table.units {
                let usage = unit.cgroup_usage.as_mut().unwrap();
                usage.observed_at_ms = Some(minute * 60_000 + 1);
                usage.memory_headroom.as_mut().unwrap().scopes[1].memory_current_bytes =
                    Some((50 + minute * 5) * MIB);
            }
            let report = tracker.observe(&table, start + Duration::from_secs(minute * 60));
            assert_eq!(report.observed_controls, 3);
            if minute == 5 {
                assert_eq!(report.active_risks.len(), 1);
                assert_eq!(report.active_risks[0].path, "/user.slice");
                assert_eq!(
                    report.active_risks[0].samples, 6,
                    "two leaves cannot double sample count"
                );
            }
        }
    }

    #[test]
    fn scope_identity_changes_cannot_pool_growth_history() {
        for changed in ["boot", "mount_namespace", "cgroup_namespace", "directory"] {
            let start = Instant::now();
            let mut tracker = CgroupMemoryRiskTracker::default();
            let mut table = fixture_table(vec![unit(10, 50)]);
            for minute in 0..5 {
                sample(&mut table, minute * 60, 50 + minute * 5);
                assert!(tracker
                    .observe(&table, start + Duration::from_secs(minute * 60))
                    .active_risks
                    .is_empty());
            }
            let usage = table.units[0].cgroup_usage.as_mut().unwrap();
            let binding = usage.binding.as_mut().unwrap();
            match changed {
                "boot" => binding.boot_id = "new-boot".into(),
                "mount_namespace" => binding.mount_namespace.inode += 1,
                "cgroup_namespace" => binding.cgroup_namespace.inode += 1,
                _ => usage.memory_headroom.as_mut().unwrap().scopes[0].directory_inode += 1,
            }
            sample(&mut table, 300, 75);
            let report = tracker.observe(&table, start + Duration::from_secs(300));
            assert!(
                report.active_risks.is_empty(),
                "{changed} reused another scope's history"
            );
        }
    }

    #[test]
    fn missing_samples_retain_risk_without_eta_and_need_observed_recovery() {
        let start = Instant::now();
        let (mut tracker, mut table, _) = growing_episode(start);
        let absent = fixture_table(Vec::new());
        let missing = tracker.observe(&absent, start + Duration::from_secs(360));
        assert_eq!(missing.transitions[0].change, "evidence_unavailable");
        assert!(!missing.active_risks[0].evidence_current);
        assert!(missing.active_risks[0].forecast.is_none());
        let still_missing = tracker.observe(&absent, start + Duration::from_secs(420));
        assert!(still_missing.transitions.is_empty());
        for index in 0..7 {
            let seconds = 480 + index * 60;
            sample(&mut table, seconds, 40);
            let report = tracker.observe(&table, start + Duration::from_secs(seconds));
            if index < 6 {
                assert_eq!(
                    report.active_risks.len(),
                    1,
                    "warming data cannot establish recovery"
                );
            } else {
                assert!(report.active_risks.is_empty());
                assert_eq!(report.transitions[0].change, "recovered");
            }
        }
    }

    #[test]
    fn stale_samples_and_nonadvancing_clocks_cannot_build_or_clear_risk() {
        let start = Instant::now();
        let (mut tracker, mut table, _) = growing_episode(start);
        let stale = tracker.observe(&table, start + Duration::from_secs(360));
        assert!(!stale.active_risks[0].evidence_current);
        assert!(stale.active_risks[0].forecast.is_none());
        sample(&mut table, 420, 10);
        let bad_clock = tracker.observe(&table, start + Duration::from_secs(360));
        assert!(!bad_clock.complete);
        assert_eq!(bad_clock.active_risks.len(), 1);
        assert!(!bad_clock
            .transitions
            .iter()
            .any(|change| change.change == "recovered"));
        let restored = tracker.observe(&table, start + Duration::from_secs(420));
        assert_eq!(restored.active_risks[0].samples, 1);
        assert!(restored.active_risks[0].forecast.is_none());
    }

    #[test]
    fn increasing_stale_snapshots_cannot_recover_an_active_episode() {
        let start = Instant::now();
        let (mut tracker, mut table, _) = growing_episode(start);
        for (index, old_seconds) in (20..=90).step_by(10).enumerate() {
            sample(&mut table, old_seconds, 10);
            let now = start + Duration::from_secs(360 + index as u64 * 60);
            let report = tracker.observe(&table, now);
            assert_eq!(report.active_risks.len(), 1);
            assert!(!report.active_risks[0].evidence_current);
            assert!(report.active_risks[0].forecast.is_none());
            assert!(!report
                .transitions
                .iter()
                .any(|change| change.change == "recovered"));
        }
    }

    #[test]
    fn changed_limits_and_long_gaps_restart_the_forecast() {
        let start = Instant::now();
        let (mut tracker, mut table, _) = growing_episode(start);
        table.units[0]
            .cgroup_usage
            .as_mut()
            .unwrap()
            .memory_headroom
            .as_mut()
            .unwrap()
            .scopes[0]
            .memory_max = Some(CgroupMemoryLimit::Finite { bytes: 200 * MIB });
        sample(&mut table, 360, 75);
        let changed = tracker.observe(&table, start + Duration::from_secs(360));
        assert_eq!(changed.active_risks[0].samples, 1);
        assert!(changed.active_risks[0].forecast.is_none());
        assert!(changed
            .transitions
            .iter()
            .any(|change| change.change == "limit_changed"));
        sample(&mut table, 960, 75);
        let gap = tracker.observe(&table, start + Duration::from_secs(960));
        assert_eq!(gap.active_risks[0].samples, 1);
        assert!(gap.active_risks[0].forecast.is_none());
        assert!(!gap
            .transitions
            .iter()
            .any(|change| change.change == "recovered"));
    }

    #[test]
    fn unlimited_limit_is_a_policy_change_and_requires_a_fresh_sample() {
        let start = Instant::now();
        let (mut tracker, mut table, _) = growing_episode(start);
        table.units[0]
            .cgroup_usage
            .as_mut()
            .unwrap()
            .memory_headroom
            .as_mut()
            .unwrap()
            .scopes[0]
            .memory_max = Some(CgroupMemoryLimit::Unlimited);
        let stale = tracker.observe(&table, start + Duration::from_secs(360));
        assert_eq!(stale.active_risks.len(), 1);
        sample(&mut table, 420, 75);
        let removed = tracker.observe(&table, start + Duration::from_secs(420));
        assert!(removed.active_risks.is_empty());
        assert_eq!(removed.transitions[0].change, "limit_removed");
        assert_eq!(removed.tracked_controls, 0);
    }

    #[test]
    fn distinct_controls_and_zero_swap_are_not_pooled() {
        let start = Instant::now();
        let mut table = fixture_table(vec![unit(10, 10)]);
        let scope = &mut table.units[0]
            .cgroup_usage
            .as_mut()
            .unwrap()
            .memory_headroom
            .as_mut()
            .unwrap()
            .scopes[0];
        scope.memory_high = Some(CgroupMemoryLimit::Finite { bytes: 8 * MIB });
        scope.memory_max = Some(CgroupMemoryLimit::Finite { bytes: 9 * MIB });
        let report = CgroupMemoryRiskTracker::default().observe(&table, start);
        assert_eq!(report.observed_controls, 2);
        assert_eq!(report.active_risks.len(), 2);
        assert_eq!(report.active_risks[0].control, "memory.high");
        assert_eq!(report.active_risks[0].severity, Severity::Warn);
        assert_eq!(report.active_risks[1].severity, Severity::Crit);
        assert!(report
            .active_risks
            .iter()
            .all(|risk| risk.forecast.is_none()));
    }

    #[test]
    fn direct_usage_and_watch_share_forecasts_and_restart_discards_the_model() {
        let start = Instant::now();
        let (_, mut table, report) = growing_episode(start);
        let mut direct = CgroupMemoryRiskTracker::default();
        let mut direct_report = direct.observe_usage(&[], start);
        for minute in 0..=5 {
            sample(&mut table, minute * 60, 50 + minute * 5);
            direct_report = direct.observe_usage(
                std::slice::from_ref(table.units[0].cgroup_usage.as_ref().unwrap()),
                start + Duration::from_secs(1 + minute * 60),
            );
        }
        assert_eq!(direct_report.active_risks, report.active_risks);
        report.validate().unwrap();
        let saved = serde_json::to_vec(&report).unwrap();
        let restored_report: CgroupMemoryRiskReport = serde_json::from_slice(&saved).unwrap();
        assert_eq!(restored_report, report);
        let mut restored = CgroupMemoryRiskTracker::restore_active(&restored_report).unwrap();
        let missing = restored.observe_usage(&[], start + Duration::from_secs(360));
        assert_eq!(missing.active_risks.len(), 1);
        assert!(!missing.active_risks[0].evidence_current);
        assert!(missing.active_risks[0].forecast.is_none());

        // A cold model still knows the old accepted sample watermark.
        let stale = restored.observe_usage(
            std::slice::from_ref(table.units[0].cgroup_usage.as_ref().unwrap()),
            start + Duration::from_secs(420),
        );
        assert!(!stale.active_risks[0].evidence_current);
        assert!(stale
            .transitions
            .iter()
            .all(|change| change.change != "recovered"));

        for index in 0..7 {
            let seconds = 480 + index * 60;
            sample(&mut table, seconds, 10);
            let current = restored.observe_usage(
                std::slice::from_ref(table.units[0].cgroup_usage.as_ref().unwrap()),
                start + Duration::from_secs(seconds),
            );
            if index < 6 {
                assert_eq!(current.active_risks.len(), 1);
                assert!(current.active_risks[0].forecast.is_none());
                if index == 0 {
                    assert_eq!(current.active_risks[0].samples, 1);
                    assert_eq!(current.active_risks[0].span_seconds, 0.0);
                }
            } else {
                assert!(current.active_risks.is_empty());
                assert!(current
                    .transitions
                    .iter()
                    .any(|change| change.change == "recovered"));
            }
        }
    }

    #[test]
    fn missing_leaf_counters_do_not_erase_a_bound_ancestor_forecast() {
        let start = Instant::now();
        let mut tracker = CgroupMemoryRiskTracker::default();
        let mut usage = unit(10, 50).cgroup_usage.unwrap();
        usage.available = false;
        usage.memory_current_bytes = None;
        let mut report = tracker.observe_usage(&[], start);
        for minute in 0..=5 {
            usage.observed_at_ms = Some(1 + minute * 60_000);
            let scope = &mut usage.memory_headroom.as_mut().unwrap().scopes[0];
            scope.path = "/user.slice".into();
            scope.memory_current_bytes = Some((50 + minute * 5) * MIB);
            report = tracker.observe_usage(
                std::slice::from_ref(&usage),
                start + Duration::from_secs(1 + minute * 60),
            );
        }
        assert!(!report.complete);
        assert_eq!(report.active_risks.len(), 1);
        assert_eq!(report.active_risks[0].path, "/user.slice");
        assert!(report.active_risks[0].evidence_current);
        assert!(report.active_risks[0].forecast.is_some());
    }

    #[test]
    fn memory_checkpoint_rejects_changed_authority_identity_and_unbounded_metadata() {
        let (_, _, report) = growing_episode(Instant::now());
        let mut invalid = report.clone();
        invalid.automatic_action_authorized = true;
        assert!(CgroupMemoryRiskTracker::restore_active(&invalid).is_err());
        invalid = report.clone();
        invalid.calibrated = true;
        assert!(invalid.validate().is_err());
        invalid = report.clone();
        invalid.active_risks[0].scope_id = "forecast-test:1:2:1:3:2:0:memory.max".into();
        assert!(invalid.validate().is_err());
        invalid = report.clone();
        invalid.active_risks[0].control = "cpu.max".into();
        assert!(invalid.validate().is_err());
        invalid = report.clone();
        invalid.active_risks[0].path = "x".repeat(4097);
        assert!(invalid.validate().is_err());
        invalid = report.clone();
        invalid.active_risks.push(invalid.active_risks[0].clone());
        assert!(invalid.validate().is_err());
        invalid = report.clone();
        invalid.active_risks[0]
            .forecast
            .as_mut()
            .unwrap()
            .estimated_seconds_to_limit = f64::NAN;
        assert!(invalid.validate().is_err());

        let mut interrupted = report;
        interrupted.interrupt_observations();
        interrupted.validate().unwrap();
        assert!(!interrupted.complete);
        assert!(interrupted.transitions.is_empty());
        assert!(!interrupted.active_risks[0].evidence_current);
        assert!(interrupted.active_risks[0].forecast.is_none());
    }

    #[test]
    fn inconsistent_shared_limits_and_budget_exhaustion_are_explicit() {
        let start = Instant::now();
        let mut duplicates = fixture_table(vec![unit(10, 100), unit(10, 100)]);
        duplicates.units[1]
            .cgroup_usage
            .as_mut()
            .unwrap()
            .memory_headroom
            .as_mut()
            .unwrap()
            .scopes[0]
            .memory_max = Some(CgroupMemoryLimit::Finite { bytes: 200 * MIB });
        let report = CgroupMemoryRiskTracker::default().observe(&duplicates, start);
        assert!(report.active_risks.is_empty());
        assert!(!report.complete);
        assert!(report
            .unavailable
            .iter()
            .any(|reason| reason.contains("shared cgroup")));
        let many = fixture_table((1..=300).map(|inode| unit(inode, 10)).collect());
        let report = CgroupMemoryRiskTracker::default().observe(&many, start);
        assert!(report.tracked_controls <= 256);
        assert!(report.omitted_observations > 0);
        assert!(!report.complete);
    }
}
