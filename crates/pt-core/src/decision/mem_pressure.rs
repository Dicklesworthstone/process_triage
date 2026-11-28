//! Memory pressure response state machine for dormant daemon mode.
//!
//! Monitors memory utilization signals and transitions between Normal,
//! Warning, and Emergency modes. Generates plan proposals and notifications
//! without taking destructive action by default.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use crate::calibrate::kalman::{KalmanConfig, KalmanFilter};
use crate::collect::responsible_units::{CgroupMemoryLimit, ResponsibleUnitTable};
use crate::decision::pressure_regime::Severity;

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
// already collected by watch; they add no I/O, sleeps or process actions.
const MEMORY_FORECAST_CONTROLS: usize = 256;
const MEMORY_FORECAST_HORIZON_SECS: u64 = 600;
const MEMORY_FORECAST_MIN_SAMPLES: u64 = 5;
const MEMORY_FORECAST_MIN_SPAN_SECS: u64 = 120;
const MEMORY_FORECAST_MAX_GAP_SECS: u64 = 300;

/// A local-linear forecast conditional on continued growth. These are nominal
/// Kalman model intervals, not calibrated coverage or a prediction of oomd.
#[derive(Debug, Clone, Serialize)]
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
#[derive(Debug, Clone, Serialize)]
pub struct CgroupMemoryRisk {
    pub scope_id: String,
    pub path: String,
    pub control: &'static str,
    pub severity: Severity,
    pub source: &'static str,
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

#[derive(Debug, Clone, Serialize)]
pub struct CgroupMemoryRiskTransition {
    /// raised, escalated, recovered, limit_removed, limit_changed,
    /// evidence_unavailable or evidence_restored.
    pub change: &'static str,
    pub risk: CgroupMemoryRisk,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct CgroupMemoryRiskReport {
    pub model: &'static str,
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
                    change: "evidence_unavailable",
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
            if let Some(risk) = self.active.take() {
                report.transitions.push(CgroupMemoryRiskTransition {
                    change: "limit_removed",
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
                report.transitions.push(CgroupMemoryRiskTransition {
                    change: "limit_changed",
                    risk: risk.clone(),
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
            && ((limit == 0 && current == 0) || (percent < 85.0 && horizon.interval_high < 100.0));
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
            control: key.7,
            severity: if at_limit && key.7 != "memory.high" {
                Severity::Crit
            } else {
                Severity::Warn
            },
            source: if at_limit {
                "observed_limit"
            } else {
                "forecast"
            },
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
                risk.source = prior.source;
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
                    change,
                    risk: risk.clone(),
                    reason: risk.explanation.clone(),
                });
            }
            self.active = Some(risk.clone());
        } else if self.recoveries >= 3 && self.active.take().is_some() {
            report.transitions.push(CgroupMemoryRiskTransition {
                change: "recovered",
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
                    change: "evidence_restored", risk,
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
    pub fn observe(
        &mut self,
        table: &ResponsibleUnitTable,
        now: Instant,
    ) -> CgroupMemoryRiskReport {
        let mut report = CgroupMemoryRiskReport {
            model: "local_linear_kalman_percentage_points_per_minute",
            calibrated: false,
            automatic_action_authorized: false,
            horizon_seconds: MEMORY_FORECAST_HORIZON_SECS,
            complete: !table.units.is_empty() && table.unavailable.is_empty(),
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
        for unit in &table.units {
            let Some(usage) = unit.cgroup_usage.as_ref().filter(|usage| usage.available) else {
                report.unavailable("some workloads lack observed cgroup accounting");
                continue;
            };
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
