//! Policy configuration types.
//!
//! These types match the policy.schema.json specification.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Complete policy configuration.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct Policy {
    pub schema_version: String,

    #[serde(default)]
    pub policy_id: Option<String>,

    #[serde(default)]
    pub description: Option<String>,

    #[serde(default)]
    pub created_at: Option<String>,

    #[serde(default)]
    pub updated_at: Option<String>,

    #[serde(default)]
    pub inherits: Vec<String>,

    pub loss_matrix: LossMatrix,
    pub guardrails: Guardrails,
    pub robot_mode: RobotMode,
    #[serde(default)]
    pub signature_fast_path: SignatureFastPath,
    pub fdr_control: FdrControl,
    pub data_loss_gates: DataLossGates,
    #[serde(default)]
    pub signal: SignalPolicy,
    #[serde(default)]
    pub load_aware: LoadAwareDecision,
    #[serde(default)]
    pub decision_time_bound: DecisionTimeBound,

    /// Explicit, bounded permission for unattended pressure mitigation.
    #[serde(default)]
    pub pressure: PressurePolicy,

    #[serde(default)]
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct PressurePolicy {
    pub auto_mitigation: AutoMitigationPolicy,
}

/// Reversible Linux controls with bounded admission and automatic restoration.
/// Each action requires explicit permission; memory caps do not permit CPU caps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AutoMitigationAction {
    CapMemory,
    Throttle,
}

/// Automatic execution remains disabled even when ordinary robot mode is on.
/// Affected memory is the complete observed charge of every admitted target,
/// not the smaller proposed reduction or an assumed amount of reclaimed RAM.
/// Affected CPU is the existing scope's full permitted capacity before throttling;
/// an unlimited scope is charged the full host capacity, not its recent usage.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct AutoMitigationPolicy {
    pub enabled: bool,
    pub allowed_actions: Vec<AutoMitigationAction>,
    #[schemars(range(min = 1, max = 64))]
    pub max_units_per_hour: u32,
    #[schemars(range(min = 1, max = 16))]
    pub max_active: u32,
    #[schemars(range(min = 1))]
    pub max_affected_memory_bytes: u64,
    #[schemars(range(min = 0, max = 1))]
    pub max_affected_memory_fraction: f64,
    #[schemars(range(min = 0))]
    pub max_affected_cpu_cores: f64,
    #[schemars(range(min = 0, max = 1))]
    pub max_affected_cpu_fraction: f64,
    #[schemars(range(min = 1, max = 120))]
    pub sustained_crit_ticks: u32,
    #[schemars(range(min = 1, max = 120))]
    pub exit_ticks: u32,
}

impl Default for AutoMitigationPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            allowed_actions: Vec::new(),
            max_units_per_hour: 2,
            max_active: 1,
            max_affected_memory_bytes: 1024 * 1024 * 1024,
            max_affected_memory_fraction: 0.1,
            max_affected_cpu_cores: 1.0,
            max_affected_cpu_fraction: 0.1,
            sustained_crit_ticks: 3,
            exit_ticks: 3,
        }
    }
}

impl AutoMitigationPolicy {
    pub fn validate(&self) -> Result<(), String> {
        if (self.enabled && self.allowed_actions.is_empty())
            || self
                .allowed_actions
                .iter()
                .enumerate()
                .any(|(index, action)| self.allowed_actions[..index].contains(action))
        {
            return Err("auto-mitigation requires unique allowed_actions from [\"cap_memory\", \"throttle\"], with at least one action when enabled".into());
        }
        if !(1..=64).contains(&self.max_units_per_hour)
            || !(1..=16).contains(&self.max_active)
            || self.max_active > self.max_units_per_hour
            || self.max_affected_memory_bytes == 0
            || !self.max_affected_memory_fraction.is_finite()
            || self.max_affected_memory_fraction <= 0.0
            || self.max_affected_memory_fraction > 1.0
            || !self.max_affected_cpu_cores.is_finite()
            || self.max_affected_cpu_cores <= 0.0
            || !self.max_affected_cpu_fraction.is_finite()
            || self.max_affected_cpu_fraction <= 0.0
            || self.max_affected_cpu_fraction > 1.0
            || !(1..=120).contains(&self.sustained_crit_ticks)
            || !(1..=120).contains(&self.exit_ticks)
        {
            return Err("auto-mitigation requires finite positive budgets, max_active <= max_units_per_hour, and observation counts in 1..=120".into());
        }
        Ok(())
    }

    /// An approved policy and current policy can only narrow one another.
    pub fn intersection(&self, recorded: &Self) -> Result<Self, String> {
        self.validate()?;
        recorded.validate()?;
        let policy = Self {
            enabled: self.enabled && recorded.enabled,
            allowed_actions: [
                AutoMitigationAction::CapMemory,
                AutoMitigationAction::Throttle,
            ]
            .into_iter()
            .filter(|action| {
                self.allowed_actions.contains(action) && recorded.allowed_actions.contains(action)
            })
            .collect(),
            max_units_per_hour: self.max_units_per_hour.min(recorded.max_units_per_hour),
            max_active: self.max_active.min(recorded.max_active),
            max_affected_memory_bytes: self
                .max_affected_memory_bytes
                .min(recorded.max_affected_memory_bytes),
            max_affected_memory_fraction: self
                .max_affected_memory_fraction
                .min(recorded.max_affected_memory_fraction),
            max_affected_cpu_cores: self
                .max_affected_cpu_cores
                .min(recorded.max_affected_cpu_cores),
            max_affected_cpu_fraction: self
                .max_affected_cpu_fraction
                .min(recorded.max_affected_cpu_fraction),
            sustained_crit_ticks: self.sustained_crit_ticks.max(recorded.sustained_crit_ticks),
            exit_ticks: self.exit_ticks.max(recorded.exit_ticks),
        };
        policy.validate()?;
        Ok(policy)
    }
}

/// Default cleanup allowance after delivering SIGTERM.
pub const DEFAULT_TERM_GRACE_MS: u64 = 5_000;

/// Upper bound on an explicitly configured cleanup allowance (five minutes).
pub const MAX_TERM_GRACE_MS: u64 = 300_000;

/// At most four independent targets wait for TERM cleanup at the same time.
pub const DEFAULT_MAX_PARALLEL_KILLS: u32 = 4;

/// Bound worker creation even when a policy file is edited by hand.
pub const MAX_PARALLEL_KILLS: u32 = 32;

/// Signal execution settings recorded with the approved plan's policy.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct SignalPolicy {
    /// Milliseconds allowed for SIGTERM cleanup before SIGKILL is considered.
    /// Must be in 1..=300_000. A shorter execution deadline never shortens this
    /// grace; it ends the attempt without sending an early SIGKILL.
    #[schemars(range(min = 1, max = 300_000))]
    pub term_grace_ms: u64,
    /// Maximum independent direct kills in flight. Admission, fresh safety
    /// checks and durable delivery accounting remain serial; only cleanup
    /// waits overlap. Stages, dependent targets and other actions are barriers.
    #[schemars(range(min = 1, max = 32))]
    pub max_parallel_kills: u32,
    /// Optional timing adaptation from verified executions of the exact command.
    /// This never changes whether a process is eligible for termination.
    pub adaptive_term_grace: AdaptiveTermGracePolicy,
}

/// Bounded, opt-in learning of TERM cleanup time for future plans.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct AdaptiveTermGracePolicy {
    pub enabled: bool,
    /// Minimum learned grace, clamped to the policy's upper cleanup allowance.
    #[schemars(range(min = 1, max = 300_000))]
    pub min_grace_ms: u64,
    /// Minimum verified outcomes before a timing recommendation is available.
    #[schemars(range(min = 8, max = 64))]
    pub min_samples: usize,
}

impl Default for AdaptiveTermGracePolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            min_grace_ms: 1_000,
            min_samples: 8,
        }
    }
}

impl Default for SignalPolicy {
    fn default() -> Self {
        Self {
            term_grace_ms: DEFAULT_TERM_GRACE_MS,
            max_parallel_kills: DEFAULT_MAX_PARALLEL_KILLS,
            adaptive_term_grace: AdaptiveTermGracePolicy::default(),
        }
    }
}

impl SignalPolicy {
    /// Execution must obey both the current and the recorded concurrency cap.
    /// Reject invalid values instead of silently raising a zero cap to one.
    pub fn parallel_kill_limit(&self, recorded: Option<&Self>) -> Result<usize, &'static str> {
        validate_max_parallel_kills(self.max_parallel_kills)?;
        let limit = if let Some(recorded) = recorded {
            validate_max_parallel_kills(recorded.max_parallel_kills)?;
            self.max_parallel_kills.min(recorded.max_parallel_kills)
        } else {
            self.max_parallel_kills
        };
        Ok(limit as usize)
    }
}

pub fn validate_max_parallel_kills(limit: u32) -> Result<(), &'static str> {
    if (1..=MAX_PARALLEL_KILLS).contains(&limit) {
        Ok(())
    } else {
        Err("parallel kill limit must be between 1 and 32")
    }
}

/// Shared validation for configuration and the immutable saved action.
pub fn validate_term_grace_ms(grace_ms: u64) -> Result<(), &'static str> {
    if (1..=MAX_TERM_GRACE_MS).contains(&grace_ms) {
        Ok(())
    } else {
        Err("SIGTERM grace must be between 1 and 300000 milliseconds")
    }
}

/// Time-to-decision bound configuration.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DecisionTimeBound {
    pub enabled: bool,
    pub min_seconds: u64,
    pub max_seconds: u64,
    pub voi_decay_half_life_seconds: u64,
    pub voi_floor: f64,
    pub overhead_budget_seconds: u64,
    pub fallback_action: String,
}

impl Default for DecisionTimeBound {
    fn default() -> Self {
        Self {
            enabled: true,
            min_seconds: 60,
            max_seconds: 600,
            voi_decay_half_life_seconds: 120,
            voi_floor: 0.01,
            overhead_budget_seconds: 300,
            fallback_action: "pause".to_string(),
        }
    }
}

/// Loss matrix by class for each action.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct LossMatrix {
    pub useful: LossRow,
    pub useful_bad: LossRow,
    pub abandoned: LossRow,
    pub zombie: LossRow,
}

/// Loss values for each action against a class.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct LossRow {
    pub keep: f64,

    #[serde(default)]
    pub pause: Option<f64>,

    #[serde(default)]
    pub throttle: Option<f64>,

    /// Cost of a reversible, identity-bound cgroup `memory.high` cap.
    /// Omitted in existing custom policies means the action is unavailable.
    #[serde(default)]
    pub cap_memory: Option<f64>,

    pub kill: f64,

    #[serde(default)]
    pub restart: Option<f64>,

    #[serde(default)]
    pub renice: Option<f64>,
}

impl Default for LossRow {
    fn default() -> Self {
        Self {
            keep: 0.0,
            pause: Some(0.5),
            throttle: Some(1.0),
            cap_memory: None,
            kill: 100.0,
            restart: Some(50.0),
            renice: None,
        }
    }
}

/// Loss-matrix design rule for the `abandoned` and `zombie` rows:
///
/// A non-terminal action (renice/pause/throttle/restart) applied to an abandoned
/// process leaves its memory, ports, locks and file descriptors held, so its loss
/// must stay close to the loss of `keep` (it only removes part of the harm).
/// Only `kill` actually resolves an abandoned process. For zombies, renice/pause/
/// throttle have no effect at all (loss == keep); `kill`/`restart` are routed to
/// the parent by the planner. If these rows let a cheap reversible action tie or
/// beat `kill`, the argmin can never recommend a kill (observed on a 20-host fleet
/// on 2026-09-24: 0 kill recommendations, everything became `renice`).
impl Default for LossMatrix {
    fn default() -> Self {
        Self {
            useful: LossRow {
                keep: 0.0,
                pause: Some(0.5),
                throttle: Some(1.0),
                cap_memory: Some(0.5),
                kill: 500.0,
                restart: Some(10.0),
                renice: Some(0.2),
            },
            useful_bad: LossRow {
                keep: 0.0,
                pause: Some(0.3),
                throttle: Some(0.5),
                cap_memory: Some(0.05),
                kill: 100.0,
                restart: Some(5.0),
                renice: Some(0.1),
            },
            abandoned: LossRow {
                keep: 5.0,
                pause: Some(3.5),
                throttle: Some(4.0),
                cap_memory: Some(5.0),
                kill: 0.1,
                restart: Some(4.0),
                renice: Some(4.5),
            },
            zombie: LossRow {
                keep: 1.0,
                pause: Some(1.0),
                throttle: Some(1.0),
                cap_memory: Some(1.0),
                kill: 0.1,
                restart: Some(0.1),
                renice: Some(1.0),
            },
        }
    }
}

/// Safety guardrails and protected patterns.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct Guardrails {
    pub protected_patterns: Vec<PatternEntry>,

    #[serde(default)]
    pub force_review_patterns: Vec<PatternEntry>,

    #[serde(default)]
    pub protected_users: Vec<String>,

    #[serde(default)]
    pub protected_groups: Vec<String>,

    #[serde(default)]
    pub protected_categories: Vec<String>,

    pub never_kill_ppid: Vec<u32>,

    #[serde(default)]
    pub never_kill_pid: Vec<u32>,

    pub max_kills_per_run: u32,

    #[serde(default)]
    pub max_kills_per_minute: Option<u32>,

    #[serde(default)]
    pub max_kills_per_hour: Option<u32>,

    #[serde(default)]
    pub max_kills_per_day: Option<u32>,

    pub min_process_age_seconds: u64,

    #[serde(default)]
    pub require_confirmation: Option<bool>,

    /// Built-in protection for live infrastructure, on top of the patterns above:
    /// terminal multiplexers, SSH ControlMasters, session daemons, interactive shells,
    /// pt's own invoker chain, systemd/container-supervised services (Linux cgroups),
    /// plus force-review (never robot-killed) for agent CLIs. On Linux it also makes
    /// login-session workloads eligible even when they run as a protected user (e.g.
    /// root build workers) or were reparented to PID 1 (orphans). Disable only when a
    /// policy lists all of this explicitly.
    #[serde(default = "default_true")]
    pub builtin_protection: bool,

    /// Lookback for recent modification of a transcript an agent holds writable.
    /// Zero disables this observation; missing evidence never proves inactivity.
    /// This is independent of the short CPU/I/O sampling window.
    #[serde(default = "default_agent_session_window_seconds")]
    pub agent_session_window_seconds: u64,
}

pub const DEFAULT_AGENT_SESSION_WINDOW_SECONDS: u64 = 30 * 60;

fn default_agent_session_window_seconds() -> u64 {
    DEFAULT_AGENT_SESSION_WINDOW_SECONDS
}

impl Default for Guardrails {
    fn default() -> Self {
        Self {
            protected_patterns: vec![
                PatternEntry {
                    pattern: "^systemd$".to_string(),
                    kind: PatternKind::Regex,
                    case_insensitive: true,
                    notes: Some("Init system".to_string()),
                },
                PatternEntry {
                    pattern: "^sshd$".to_string(),
                    kind: PatternKind::Regex,
                    case_insensitive: true,
                    notes: Some("SSH daemon".to_string()),
                },
            ],
            force_review_patterns: Vec::new(),
            protected_users: vec!["root".to_string()],
            protected_groups: Vec::new(),
            protected_categories: vec!["database".to_string(), "webserver".to_string()],
            never_kill_ppid: vec![1],
            never_kill_pid: Vec::new(),
            max_kills_per_run: 10,
            max_kills_per_minute: Some(5),
            max_kills_per_hour: Some(20),
            max_kills_per_day: Some(100),
            // Also the default candidate min-age for plan/TUI/watch when --min-age is not
            // given (README: "minimum age threshold is 1 hour by default").
            min_process_age_seconds: 3600,
            require_confirmation: Some(true),
            builtin_protection: true,
            agent_session_window_seconds: DEFAULT_AGENT_SESSION_WINDOW_SECONDS,
        }
    }
}

/// Pattern entry for matching commands/processes.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct PatternEntry {
    pub pattern: String,

    #[serde(default = "default_pattern_kind")]
    pub kind: PatternKind,

    #[serde(default = "default_true")]
    pub case_insensitive: bool,

    #[serde(default)]
    pub notes: Option<String>,
}

fn default_pattern_kind() -> PatternKind {
    PatternKind::Regex
}

fn default_true() -> bool {
    true
}

/// Pattern matching type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum PatternKind {
    Regex,
    Glob,
    Literal,
}

impl PatternKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Regex => "regex",
            Self::Glob => "glob",
            Self::Literal => "literal",
        }
    }
}

/// Robot/agent automation gates.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct RobotMode {
    pub enabled: bool,
    pub min_posterior: f64,

    #[serde(default)]
    pub min_confidence: Option<ConfidenceLevel>,

    pub max_blast_radius_mb: f64,

    /// Cumulative RSS budget in MiB for one robot apply run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_total_blast_radius_mb: Option<f64>,
    pub max_kills: u32,
    pub require_known_signature: bool,

    #[serde(default)]
    pub require_policy_snapshot: Option<bool>,

    #[serde(default)]
    pub allow_categories: Vec<String>,

    #[serde(default)]
    pub exclude_categories: Vec<String>,

    #[serde(default = "default_true")]
    pub require_human_for_supervised: bool,
}

/// Signature-informed inference fast-path controls.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SignatureFastPath {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_fast_path_threshold")]
    pub min_confidence_threshold: f64,
    #[serde(default = "default_true")]
    pub require_explicit_priors: bool,
}

fn default_fast_path_threshold() -> f64 {
    0.9
}

/// Confidence level enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum ConfidenceLevel {
    Low,
    Medium,
    High,
}

/// False discovery rate control settings.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct FdrControl {
    pub enabled: bool,
    pub method: FdrMethod,
    pub alpha: f64,

    #[serde(default)]
    /// Advisory batch size. Single-host posterior-risk gates still apply to
    /// smaller execution subsets, including retries and partial successes.
    pub min_candidates: Option<u32>,

    #[serde(default)]
    /// Null classes for posterior risk; an empty list means useful + useful_bad.
    pub lfdr_null: Vec<String>,

    #[serde(default)]
    pub alpha_investing: Option<AlphaInvesting>,
}

/// FDR control method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum FdrMethod {
    /// Posterior expected false-discovery control. This is a model-based risk
    /// limit, not a frequentist guarantee or a substitute for calibration.
    Bayesian,
    /// Benjamini-Hochberg
    Bh,
    /// Benjamini-Yekutieli
    By,
    /// Alpha-investing
    #[serde(rename = "alpha_investing")]
    AlphaInvesting,
    /// No FDR control
    None,
}

impl FdrMethod {
    pub fn as_str(&self) -> &'static str {
        match self {
            FdrMethod::Bayesian => "bayesian",
            FdrMethod::Bh => "bh",
            FdrMethod::By => "by",
            FdrMethod::AlphaInvesting => "alpha_investing",
            FdrMethod::None => "none",
        }
    }
}

/// Alpha-investing parameters.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct AlphaInvesting {
    #[serde(default)]
    pub w0: Option<f64>,

    #[serde(default)]
    pub alpha_spend: Option<f64>,

    #[serde(default)]
    pub alpha_earn: Option<f64>,
}

/// Data loss prevention gates.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DataLossGates {
    pub block_if_open_write_fds: bool,

    #[serde(default)]
    pub max_open_write_fds: Option<u32>,

    pub block_if_locked_files: bool,

    #[serde(default)]
    pub block_if_deleted_cwd: Option<bool>,

    pub block_if_active_tty: bool,

    #[serde(default)]
    pub block_if_recent_io_seconds: Option<u64>,
}

/// Load-aware decision configuration for adaptive thresholds.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct LoadAwareDecision {
    pub enabled: bool,
    #[serde(default = "default_queue_high")]
    pub queue_high: u32,
    #[serde(default = "default_load_per_core_high")]
    pub load_per_core_high: f64,
    #[serde(default = "default_memory_used_fraction_high")]
    pub memory_used_fraction_high: f64,
    #[serde(default = "default_psi_avg10_high")]
    pub psi_avg10_high: f64,
    #[serde(default)]
    pub weights: LoadWeights,
    #[serde(default)]
    pub multipliers: LoadMultipliers,
    /// Additive, process-attributed pressure cost. The master `enabled` flag
    /// controls this model; the legacy multiplier fields do not affect it.
    #[serde(default)]
    pub pressure: PressureLossConfig,
}

/// Heuristic pressure-relief estimates, not measured recovery guarantees.
///
/// The additive cost is `kappa * severity * process_share * (1 - relief)`.
/// CPU relief is modeled only for the action's verified process scope. No
/// A verified `memory.high` cap has a small configurable memory-pressure credit;
/// this predicts reclaim pressure, not released resident bytes or I/O completion.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct PressureLossConfig {
    pub kappa: f64,
    pub renice_cpu_relief: f64,
    /// Pause and Freeze share a loss column and the same CPU relief estimate.
    pub pause_cpu_relief: f64,
    /// Opt-in reduction in new process I/O submissions while paused or frozen.
    /// Zero by default: pending kernel I/O and writeback may continue.
    pub pause_io_relief: f64,
    /// Throttle and Quarantine share a loss column and this heuristic estimate.
    pub throttle_cpu_relief: f64,
    /// Heuristic memory-pressure relief for a verified `memory.high` cap.
    pub cap_memory_relief: f64,
}

impl Default for PressureLossConfig {
    fn default() -> Self {
        Self {
            kappa: 1.0,
            renice_cpu_relief: 0.5,
            pause_cpu_relief: 1.0,
            pause_io_relief: 0.0,
            throttle_cpu_relief: 0.5,
            cap_memory_relief: 0.1,
        }
    }
}

impl PressureLossConfig {
    /// Validate even when constructed directly rather than loaded from JSON.
    pub fn validation_error(&self) -> Option<(&'static str, &'static str)> {
        if !self.kappa.is_finite() || self.kappa < 0.0 {
            return Some(("kappa", "must be finite and >= 0"));
        }
        for (name, value) in [
            ("renice_cpu_relief", self.renice_cpu_relief),
            ("pause_cpu_relief", self.pause_cpu_relief),
            ("pause_io_relief", self.pause_io_relief),
            ("throttle_cpu_relief", self.throttle_cpu_relief),
            ("cap_memory_relief", self.cap_memory_relief),
        ] {
            if !value.is_finite() || !(0.0..=1.0).contains(&value) {
                return Some((name, "must be finite and in [0, 1]"));
            }
        }
        None
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct LoadWeights {
    pub queue: f64,
    pub load: f64,
    pub memory: f64,
    pub psi: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct LoadMultipliers {
    pub keep_max: f64,
    pub reversible_min: f64,
    pub risky_max: f64,
}

fn default_queue_high() -> u32 {
    50
}

fn default_load_per_core_high() -> f64 {
    1.0
}

fn default_memory_used_fraction_high() -> f64 {
    0.85
}

fn default_psi_avg10_high() -> f64 {
    20.0
}

impl Default for LoadWeights {
    fn default() -> Self {
        Self {
            queue: 0.25,
            load: 0.35,
            memory: 0.25,
            psi: 0.15,
        }
    }
}

impl Default for LoadMultipliers {
    fn default() -> Self {
        Self {
            keep_max: 1.4,
            reversible_min: 0.6,
            risky_max: 1.8,
        }
    }
}

impl Default for LoadAwareDecision {
    fn default() -> Self {
        Self {
            enabled: false,
            queue_high: default_queue_high(),
            load_per_core_high: default_load_per_core_high(),
            memory_used_fraction_high: default_memory_used_fraction_high(),
            psi_avg10_high: default_psi_avg10_high(),
            weights: LoadWeights::default(),
            multipliers: LoadMultipliers::default(),
            pressure: PressureLossConfig::default(),
        }
    }
}

impl Default for RobotMode {
    fn default() -> Self {
        Self {
            enabled: false,
            min_posterior: 0.95,
            min_confidence: None,
            max_blast_radius_mb: 4096.0,
            max_total_blast_radius_mb: None,
            max_kills: 5,
            require_known_signature: false,
            require_policy_snapshot: None,
            allow_categories: Vec::new(),
            exclude_categories: Vec::new(),
            require_human_for_supervised: true,
        }
    }
}

impl Default for SignatureFastPath {
    fn default() -> Self {
        Self {
            enabled: true,
            min_confidence_threshold: default_fast_path_threshold(),
            require_explicit_priors: true,
        }
    }
}

impl Default for FdrControl {
    fn default() -> Self {
        Self {
            enabled: true,
            method: FdrMethod::Bayesian,
            alpha: 0.05,
            min_candidates: None,
            lfdr_null: Vec::new(),
            alpha_investing: None,
        }
    }
}

impl Default for DataLossGates {
    fn default() -> Self {
        Self {
            block_if_open_write_fds: true,
            max_open_write_fds: None,
            block_if_locked_files: true,
            block_if_deleted_cwd: None,
            block_if_active_tty: true,
            block_if_recent_io_seconds: None,
        }
    }
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            schema_version: "1.0.0".to_string(),
            policy_id: None,
            description: None,
            created_at: None,
            updated_at: None,
            inherits: Vec::new(),
            loss_matrix: LossMatrix::default(),
            guardrails: Guardrails::default(),
            robot_mode: RobotMode::default(),
            signature_fast_path: SignatureFastPath::default(),
            fdr_control: FdrControl::default(),
            data_loss_gates: DataLossGates::default(),
            signal: SignalPolicy::default(),
            load_aware: LoadAwareDecision::default(),
            decision_time_bound: DecisionTimeBound::default(),
            pressure: PressurePolicy::default(),
            notes: None,
        }
    }
}

impl Policy {
    /// Load policy from a JSON file.
    pub fn from_file(path: &std::path::Path) -> Result<Self, crate::validate::ValidationError> {
        let content = std::fs::read_to_string(path).map_err(|e| {
            crate::validate::ValidationError::IoError(format!(
                "Failed to read {}: {}",
                path.display(),
                e
            ))
        })?;

        Self::parse_json(&content)
    }

    /// Parse policy from a JSON string.
    pub fn parse_json(json: &str) -> Result<Self, crate::validate::ValidationError> {
        serde_json::from_str(json).map_err(|e| {
            crate::validate::ValidationError::ParseError(format!("Invalid JSON: {}", e))
        })
    }

    /// Get the loss for a given class and action.
    pub fn loss(&self, class: &str, action: &str) -> Option<f64> {
        let row = match class {
            "useful" => &self.loss_matrix.useful,
            "useful_bad" => &self.loss_matrix.useful_bad,
            "abandoned" => &self.loss_matrix.abandoned,
            "zombie" => &self.loss_matrix.zombie,
            _ => return None,
        };

        match action {
            "keep" => Some(row.keep),
            "pause" => row.pause,
            "throttle" => row.throttle,
            "cap_memory" => row.cap_memory,
            "kill" => Some(row.kill),
            "restart" => row.restart,
            _ => None,
        }
    }

    /// Check if robot mode is enabled and properly configured.
    pub fn is_robot_enabled(&self) -> bool {
        self.robot_mode.enabled
    }

    /// Check if a command matches any protected pattern.
    pub fn is_protected(&self, command: &str) -> bool {
        self.guardrails.protected_patterns.iter().any(|p| {
            match p.kind {
                PatternKind::Literal => {
                    if p.case_insensitive {
                        command.to_lowercase().contains(&p.pattern.to_lowercase())
                    } else {
                        command.contains(&p.pattern)
                    }
                }
                PatternKind::Regex => {
                    // Basic regex check fallback (full implementation uses regex crate in pt-core)
                    let stripped = p
                        .pattern
                        .replace("\\b", "")
                        .replace("^", "")
                        .replace("$", "");
                    if p.case_insensitive {
                        command.to_lowercase().contains(&stripped.to_lowercase())
                    } else {
                        command.contains(&stripped)
                    }
                }
                PatternKind::Glob => {
                    // Simplified glob matching fallback
                    let stripped = p.pattern.replace("*", "");
                    if p.case_insensitive {
                        command.to_lowercase().contains(&stripped.to_lowercase())
                    } else {
                        command.contains(&stripped)
                    }
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_minimal_policy() {
        let json = r#"{
            "schema_version": "1.0.0",
            "loss_matrix": {
                "useful": {"keep": 0, "kill": 100},
                "useful_bad": {"keep": 10, "kill": 20},
                "abandoned": {"keep": 30, "kill": 1},
                "zombie": {"keep": 50, "kill": 1}
            },
            "guardrails": {
                "protected_patterns": [],
                "never_kill_ppid": [1],
                "max_kills_per_run": 5,
                "min_process_age_seconds": 3600
            },
            "robot_mode": {
                "enabled": false,
                "min_posterior": 0.99,
                "max_blast_radius_mb": 4096,
                "max_kills": 5,
                "require_known_signature": false
            },
            "fdr_control": {
                "enabled": true,
                "method": "bh",
                "alpha": 0.05
            },
            "data_loss_gates": {
                "block_if_open_write_fds": true,
                "block_if_locked_files": true,
                "block_if_active_tty": true
            }
        }"#;

        let policy = Policy::parse_json(json).unwrap();
        assert_eq!(policy.schema_version, "1.0.0");
        assert!(!policy.is_robot_enabled());
        assert_eq!(policy.loss("useful", "kill"), Some(100.0));
        assert_eq!(policy.loss("zombie", "kill"), Some(1.0));
        assert_eq!(policy.signal.term_grace_ms, DEFAULT_TERM_GRACE_MS);
        assert!(!policy.pressure.auto_mitigation.enabled);
        assert!(policy.pressure.auto_mitigation.allowed_actions.is_empty());
    }

    #[test]
    fn automatic_mitigation_requires_explicit_action_permission_and_valid_limits() {
        let empty: AutoMitigationPolicy = serde_json::from_str("{}").unwrap();
        assert!(!empty.enabled);
        assert!(empty.allowed_actions.is_empty());
        assert_eq!(empty.max_affected_cpu_cores, 1.0);
        assert_eq!(empty.max_affected_cpu_fraction, 0.1);
        assert!(empty.validate().is_ok());
        let mut enabled = empty.clone();
        enabled.enabled = true;
        assert!(enabled.validate().is_err());
        enabled
            .allowed_actions
            .push(AutoMitigationAction::CapMemory);
        assert!(enabled.validate().is_ok());
        assert!(serde_json::from_str::<AutoMitigationPolicy>(
            r#"{"enabled":true,"allowed_actions":["kill"]}"#
        )
        .is_err());
        assert!(
            serde_json::from_str::<AutoMitigationPolicy>(
                r#"{"enable":true,"allowed_actions":["cap_memory"]}"#
            )
            .is_err(),
            "misspelled automation permission must not be ignored"
        );
        for invalid in [0.0, -0.1, 1.1, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            for cpu in [false, true] {
                let mut settings = enabled.clone();
                if cpu {
                    settings.max_affected_cpu_fraction = invalid;
                } else {
                    settings.max_affected_memory_fraction = invalid;
                }
                assert!(settings.validate().is_err());
            }
        }
        for invalid in [0.0, -0.1, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let mut settings = enabled.clone();
            settings.max_affected_cpu_cores = invalid;
            assert!(settings.validate().is_err());
        }
        for field in [
            "hourly",
            "active",
            "bytes",
            "cpu_cores",
            "cpu_fraction",
            "sustain",
            "exit",
            "duplicate",
            "active_exceeds_hour",
        ] {
            let mut settings = enabled.clone();
            match field {
                "hourly" => settings.max_units_per_hour = 65,
                "active" => settings.max_active = 0,
                "bytes" => settings.max_affected_memory_bytes = 0,
                "cpu_cores" => settings.max_affected_cpu_cores = 0.0,
                "cpu_fraction" => settings.max_affected_cpu_fraction = 0.0,
                "sustain" => settings.sustained_crit_ticks = 121,
                "exit" => settings.exit_ticks = 0,
                "duplicate" => settings
                    .allowed_actions
                    .push(AutoMitigationAction::CapMemory),
                "active_exceeds_hour" => settings.max_active = settings.max_units_per_hour + 1,
                _ => unreachable!(),
            }
            assert!(settings.validate().is_err(), "{field}");
            let mut full_policy = Policy::default();
            full_policy.pressure.auto_mitigation = settings;
            assert!(crate::validate::validate_policy(&full_policy)
                .unwrap_err()
                .to_string()
                .contains("pressure.auto_mitigation"));
        }
    }

    #[test]
    fn automatic_cpu_throttle_requires_its_own_explicit_permission() {
        let memory_only: AutoMitigationPolicy =
            serde_json::from_str(r#"{"enabled":true,"allowed_actions":["cap_memory"]}"#).unwrap();
        assert!(memory_only.validate().is_ok());
        assert_eq!(
            memory_only.allowed_actions,
            [AutoMitigationAction::CapMemory]
        );
        assert_eq!(memory_only.max_affected_cpu_cores, 1.0);
        assert_eq!(memory_only.max_affected_cpu_fraction, 0.1);

        let cpu_only: AutoMitigationPolicy = serde_json::from_str(
            r#"{"enabled":true,"allowed_actions":["throttle"],"max_affected_cpu_cores":4.0,"max_affected_cpu_fraction":0.25}"#,
        )
        .unwrap();
        assert!(cpu_only.validate().is_ok());
        assert_eq!(cpu_only.allowed_actions, [AutoMitigationAction::Throttle]);
        assert_eq!(cpu_only.max_affected_cpu_cores, 4.0);
        assert_eq!(cpu_only.max_affected_cpu_fraction, 0.25);
        assert!(cpu_only.intersection(&memory_only).is_err());
        assert!(memory_only.intersection(&cpu_only).is_err());

        let both = AutoMitigationPolicy {
            allowed_actions: vec![
                AutoMitigationAction::Throttle,
                AutoMitigationAction::CapMemory,
            ],
            ..cpu_only.clone()
        };
        assert!(both.validate().is_ok());
        assert_eq!(
            both.intersection(&memory_only).unwrap().allowed_actions,
            [AutoMitigationAction::CapMemory]
        );
        assert_eq!(
            both.intersection(&cpu_only).unwrap().allowed_actions,
            [AutoMitigationAction::Throttle]
        );
        let reversed = AutoMitigationPolicy {
            allowed_actions: vec![
                AutoMitigationAction::CapMemory,
                AutoMitigationAction::Throttle,
            ],
            ..both.clone()
        };
        assert_eq!(
            serde_json::to_value(both.intersection(&reversed).unwrap()).unwrap(),
            serde_json::to_value(reversed.intersection(&both).unwrap()).unwrap()
        );
        for enabled in [false, true] {
            let duplicated = AutoMitigationPolicy {
                enabled,
                allowed_actions: vec![
                    AutoMitigationAction::Throttle,
                    AutoMitigationAction::Throttle,
                ],
                ..cpu_only.clone()
            };
            assert!(duplicated.validate().is_err());
        }
    }

    #[test]
    fn current_and_recorded_mitigation_policies_can_only_narrow_permissions() {
        let recorded = AutoMitigationPolicy {
            enabled: true,
            allowed_actions: vec![AutoMitigationAction::CapMemory],
            max_units_per_hour: 5,
            max_active: 3,
            max_affected_memory_bytes: 1000,
            max_affected_memory_fraction: 0.25,
            max_affected_cpu_cores: 4.0,
            max_affected_cpu_fraction: 0.25,
            sustained_crit_ticks: 4,
            exit_ticks: 2,
        };
        let current = AutoMitigationPolicy {
            max_units_per_hour: 4,
            max_active: 2,
            max_affected_memory_bytes: 2000,
            max_affected_memory_fraction: 0.1,
            max_affected_cpu_cores: 2.0,
            max_affected_cpu_fraction: 0.5,
            sustained_crit_ticks: 2,
            exit_ticks: 5,
            ..recorded.clone()
        };
        let intersection = current.intersection(&recorded).unwrap();
        assert!(intersection.enabled);
        assert_eq!(
            intersection.allowed_actions,
            [AutoMitigationAction::CapMemory]
        );
        assert_eq!(intersection.max_units_per_hour, 4);
        assert_eq!(intersection.max_active, 2);
        assert_eq!(intersection.max_affected_memory_bytes, 1000);
        assert_eq!(intersection.max_affected_memory_fraction, 0.1);
        assert_eq!(intersection.max_affected_cpu_cores, 2.0);
        assert_eq!(intersection.max_affected_cpu_fraction, 0.25);
        assert_eq!(intersection.sustained_crit_ticks, 4);
        assert_eq!(intersection.exit_ticks, 5);
        assert_eq!(
            serde_json::to_value(&intersection).unwrap(),
            serde_json::to_value(recorded.intersection(&current).unwrap()).unwrap()
        );
        let disabled = AutoMitigationPolicy::default();
        let narrowed = current.intersection(&disabled).unwrap();
        assert!(!narrowed.enabled);
        assert!(narrowed.allowed_actions.is_empty());
        let mut invalid = current.clone();
        invalid.max_active = 0;
        assert!(current.intersection(&invalid).is_err());
    }

    #[test]
    fn signal_policy_defaults_and_explicit_grace_round_trip() {
        let empty: SignalPolicy = serde_json::from_str("{}").unwrap();
        assert_eq!(empty.term_grace_ms, 5_000);
        assert_eq!(empty.max_parallel_kills, 4);
        let schema = serde_json::to_value(schemars::schema_for!(SignalPolicy)).unwrap();
        let timing = &schema["properties"]["term_grace_ms"];
        assert_eq!(timing["minimum"].as_f64(), Some(1.0));
        assert_eq!(timing["maximum"].as_f64(), Some(MAX_TERM_GRACE_MS as f64));
        let concurrency = &schema["properties"]["max_parallel_kills"];
        assert_eq!(concurrency["minimum"].as_f64(), Some(1.0));
        assert_eq!(
            concurrency["maximum"].as_f64(),
            Some(MAX_PARALLEL_KILLS as f64)
        );

        let mut document = serde_json::to_value(Policy::default()).unwrap();
        document["signal"] = serde_json::json!({"term_grace_ms": 12_500});
        let policy: Policy = serde_json::from_value(document).unwrap();
        assert_eq!(policy.signal.term_grace_ms, 12_500);
        let restored: Policy =
            serde_json::from_str(&serde_json::to_string(&policy).unwrap()).unwrap();
        assert_eq!(restored.signal.term_grace_ms, 12_500);

        for invalid in [
            r#"{"term_grace_ms": -1}"#,
            r#"{"term_grace_ms": 1.5}"#,
            r#"{"term_grace_ms": "5000"}"#,
            r#"{"term_grace_ms": null}"#,
            r#"{"term_grace_milliseconds": 5000}"#,
            r#"{"max_parallel_kills": -1}"#,
            r#"{"max_parallel_kills": 1.5}"#,
            r#"{"max_parallel_kills": "4"}"#,
        ] {
            assert!(
                serde_json::from_str::<SignalPolicy>(invalid).is_err(),
                "{invalid}"
            );
        }
    }

    #[test]
    fn adaptive_term_grace_is_opt_in_and_round_trips_explicit_settings() {
        let empty: SignalPolicy = serde_json::from_str("{}").unwrap();
        assert!(!empty.adaptive_term_grace.enabled);
        assert_eq!(empty.adaptive_term_grace.min_grace_ms, 1_000);
        assert_eq!(empty.adaptive_term_grace.min_samples, 8);
        let configured: SignalPolicy = serde_json::from_value(serde_json::json!({
            "term_grace_ms": 30_000,
            "adaptive_term_grace": {
                "enabled": true,
                "min_grace_ms": 2_000,
                "min_samples": 16
            }
        }))
        .unwrap();
        let restored: SignalPolicy =
            serde_json::from_str(&serde_json::to_string(&configured).unwrap()).unwrap();
        assert!(restored.adaptive_term_grace.enabled);
        assert_eq!(restored.adaptive_term_grace.min_grace_ms, 2_000);
        assert_eq!(restored.adaptive_term_grace.min_samples, 16);
        assert_eq!(restored.term_grace_ms, 30_000);

        for invalid in [
            serde_json::json!({"enabled": "true"}),
            serde_json::json!({"min_grace_ms": -1}),
            serde_json::json!({"min_samples": 8.5}),
            serde_json::json!({"minimum_samples": 8}),
        ] {
            assert!(serde_json::from_value::<AdaptiveTermGracePolicy>(invalid).is_err());
        }

        let schema = serde_json::to_value(schemars::schema_for!(AdaptiveTermGracePolicy)).unwrap();
        assert_eq!(
            schema["properties"]["min_grace_ms"]["minimum"].as_f64(),
            Some(1.0)
        );
        assert_eq!(
            schema["properties"]["min_grace_ms"]["maximum"].as_f64(),
            Some(300_000.0)
        );
        assert_eq!(
            schema["properties"]["min_samples"]["minimum"].as_f64(),
            Some(8.0)
        );
        assert_eq!(
            schema["properties"]["min_samples"]["maximum"].as_f64(),
            Some(64.0)
        );
    }

    #[test]
    fn parallel_kill_admission_obeys_both_current_and_saved_policy() {
        let mut recorded = SignalPolicy {
            max_parallel_kills: 2,
            ..Default::default()
        };
        let saved = serde_json::to_string(&recorded).unwrap();
        let mut current = recorded.clone();
        current.max_parallel_kills = 8;
        let restored: SignalPolicy = serde_json::from_str(&saved).unwrap();
        assert_eq!(current.parallel_kill_limit(Some(&restored)), Ok(2));
        current.max_parallel_kills = 1;
        assert_eq!(current.parallel_kill_limit(Some(&restored)), Ok(1));
        assert_eq!(SignalPolicy::default().parallel_kill_limit(None), Ok(4));
        for invalid in [0, MAX_PARALLEL_KILLS + 1] {
            recorded.max_parallel_kills = invalid;
            assert!(current.parallel_kill_limit(Some(&recorded)).is_err());
            assert!(recorded.parallel_kill_limit(Some(&current)).is_err());
        }
    }

    #[test]
    fn test_protected_pattern_matching() {
        let json = r#"{
            "schema_version": "1.0.0",
            "loss_matrix": {
                "useful": {"keep": 0, "kill": 100},
                "useful_bad": {"keep": 10, "kill": 20},
                "abandoned": {"keep": 30, "kill": 1},
                "zombie": {"keep": 50, "kill": 1}
            },
            "guardrails": {
                "protected_patterns": [
                    {"pattern": "systemd", "kind": "literal"}
                ],
                "never_kill_ppid": [1],
                "max_kills_per_run": 5,
                "min_process_age_seconds": 3600
            },
            "robot_mode": {
                "enabled": false,
                "min_posterior": 0.99,
                "max_blast_radius_mb": 4096,
                "max_kills": 5,
                "require_known_signature": false
            },
            "fdr_control": {
                "enabled": true,
                "method": "bh",
                "alpha": 0.05
            },
            "data_loss_gates": {
                "block_if_open_write_fds": true,
                "block_if_locked_files": true,
                "block_if_active_tty": true
            }
        }"#;

        let policy = Policy::parse_json(json).unwrap();
        assert!(policy.is_protected("/usr/lib/systemd/systemd-logind"));
        assert!(!policy.is_protected("python my_script.py"));
    }

    // ── Policy defaults ────────────────────────────────────────────

    #[test]
    fn policy_default_schema_version() {
        let p = Policy::default();
        assert_eq!(p.schema_version, "1.0.0");
    }

    #[test]
    fn policy_default_optional_fields_none() {
        let p = Policy::default();
        assert!(p.policy_id.is_none());
        assert!(p.description.is_none());
        assert!(p.created_at.is_none());
        assert!(p.notes.is_none());
    }

    #[test]
    fn policy_default_inherits_empty() {
        let p = Policy::default();
        assert!(p.inherits.is_empty());
    }

    #[test]
    fn policy_default_robot_disabled() {
        let p = Policy::default();
        assert!(!p.is_robot_enabled());
    }

    #[test]
    fn policy_serde_roundtrip() {
        let p = Policy::default();
        let json = serde_json::to_string(&p).unwrap();
        let back = Policy::parse_json(&json).unwrap();
        assert_eq!(back.schema_version, "1.0.0");
        assert!(!back.is_robot_enabled());
    }

    #[test]
    fn policy_parse_invalid_json() {
        let result = Policy::parse_json("{bad}");
        assert!(result.is_err());
    }

    #[test]
    fn policy_from_file_nonexistent() {
        let result = Policy::from_file(std::path::Path::new("/nonexistent/policy.json"));
        assert!(result.is_err());
    }

    // ── loss() ─────────────────────────────────────────────────────

    #[test]
    fn loss_useful_keep() {
        let p = Policy::default();
        assert_eq!(p.loss("useful", "keep"), Some(0.0));
    }

    #[test]
    fn loss_useful_kill() {
        let p = Policy::default();
        assert_eq!(p.loss("useful", "kill"), Some(500.0));
    }

    #[test]
    fn loss_zombie_kill() {
        let p = Policy::default();
        assert_eq!(p.loss("zombie", "kill"), Some(0.1));
    }

    #[test]
    fn loss_useful_pause() {
        let p = Policy::default();
        assert_eq!(p.loss("useful", "pause"), Some(0.5));
    }

    #[test]
    fn loss_useful_throttle() {
        let p = Policy::default();
        assert_eq!(p.loss("useful", "throttle"), Some(1.0));
    }

    #[test]
    fn loss_useful_restart() {
        let p = Policy::default();
        assert_eq!(p.loss("useful", "restart"), Some(10.0));
    }

    #[test]
    fn loss_unknown_class() {
        let p = Policy::default();
        assert_eq!(p.loss("nonexistent", "kill"), None);
    }

    #[test]
    fn loss_unknown_action() {
        let p = Policy::default();
        assert_eq!(p.loss("useful", "nonexistent"), None);
    }

    #[test]
    fn loss_all_classes() {
        let p = Policy::default();
        for class in &["useful", "useful_bad", "abandoned", "zombie"] {
            assert!(p.loss(class, "keep").is_some());
            assert!(p.loss(class, "kill").is_some());
        }
    }

    // ── is_protected ───────────────────────────────────────────────

    #[test]
    fn is_protected_no_patterns() {
        let mut p = Policy::default();
        p.guardrails.protected_patterns.clear();
        assert!(!p.is_protected("anything"));
    }

    #[test]
    fn is_protected_literal_case_insensitive() {
        let mut p = Policy::default();
        p.guardrails.protected_patterns = vec![PatternEntry {
            pattern: "sshd".to_string(),
            kind: PatternKind::Literal,
            case_insensitive: true,
            notes: None,
        }];
        assert!(p.is_protected("SSHD"));
        assert!(p.is_protected("sshd"));
    }

    #[test]
    fn is_protected_literal_case_sensitive() {
        let mut p = Policy::default();
        p.guardrails.protected_patterns = vec![PatternEntry {
            pattern: "sshd".to_string(),
            kind: PatternKind::Literal,
            case_insensitive: false,
            notes: None,
        }];
        assert!(p.is_protected("sshd"));
        assert!(!p.is_protected("SSHD"));
    }

    #[test]
    fn is_protected_glob_pattern() {
        let mut p = Policy::default();
        p.guardrails.protected_patterns = vec![PatternEntry {
            pattern: "*mysql*".to_string(),
            kind: PatternKind::Glob,
            case_insensitive: true,
            notes: None,
        }];
        assert!(p.is_protected("/usr/sbin/mysqld"));
    }

    // ── PatternKind ────────────────────────────────────────────────

    #[test]
    fn pattern_kind_as_str() {
        assert_eq!(PatternKind::Regex.as_str(), "regex");
        assert_eq!(PatternKind::Glob.as_str(), "glob");
        assert_eq!(PatternKind::Literal.as_str(), "literal");
    }

    #[test]
    fn pattern_kind_serde_roundtrip() {
        for kind in &[PatternKind::Regex, PatternKind::Glob, PatternKind::Literal] {
            let json = serde_json::to_string(kind).unwrap();
            let back: PatternKind = serde_json::from_str(&json).unwrap();
            assert_eq!(*kind, back);
        }
    }

    #[test]
    fn pattern_kind_eq() {
        assert_eq!(PatternKind::Regex, PatternKind::Regex);
        assert_ne!(PatternKind::Regex, PatternKind::Glob);
    }

    // ── FdrMethod ──────────────────────────────────────────────────

    #[test]
    fn fdr_method_as_str() {
        assert_eq!(FdrMethod::Bayesian.as_str(), "bayesian");
        assert_eq!(FdrMethod::Bh.as_str(), "bh");
        assert_eq!(FdrMethod::By.as_str(), "by");
        assert_eq!(FdrMethod::AlphaInvesting.as_str(), "alpha_investing");
        assert_eq!(FdrMethod::None.as_str(), "none");
    }

    #[test]
    fn fdr_method_serde_roundtrip() {
        for method in &[
            FdrMethod::Bayesian,
            FdrMethod::Bh,
            FdrMethod::By,
            FdrMethod::AlphaInvesting,
            FdrMethod::None,
        ] {
            let json = serde_json::to_string(method).unwrap();
            let back: FdrMethod = serde_json::from_str(&json).unwrap();
            assert_eq!(*method, back);
        }
    }

    #[test]
    fn fdr_method_serde_alpha_investing_rename() {
        let json = serde_json::to_string(&FdrMethod::AlphaInvesting).unwrap();
        assert_eq!(json, "\"alpha_investing\"");
    }

    // ── ConfidenceLevel ────────────────────────────────────────────

    #[test]
    fn confidence_level_serde() {
        for level in &[
            ConfidenceLevel::Low,
            ConfidenceLevel::Medium,
            ConfidenceLevel::High,
        ] {
            let json = serde_json::to_string(level).unwrap();
            let back: ConfidenceLevel = serde_json::from_str(&json).unwrap();
            assert_eq!(*level, back);
        }
    }

    #[test]
    fn confidence_level_serde_names() {
        assert_eq!(
            serde_json::to_string(&ConfidenceLevel::Low).unwrap(),
            "\"low\""
        );
        assert_eq!(
            serde_json::to_string(&ConfidenceLevel::Medium).unwrap(),
            "\"medium\""
        );
        assert_eq!(
            serde_json::to_string(&ConfidenceLevel::High).unwrap(),
            "\"high\""
        );
    }

    // ── Sub-struct defaults ────────────────────────────────────────

    #[test]
    fn loss_row_default() {
        let lr = LossRow::default();
        assert!((lr.keep - 0.0).abs() < f64::EPSILON);
        assert_eq!(lr.pause, Some(0.5));
        assert_eq!(lr.throttle, Some(1.0));
        assert!((lr.kill - 100.0).abs() < f64::EPSILON);
        assert_eq!(lr.restart, Some(50.0));
        assert!(lr.renice.is_none());
        assert!(lr.cap_memory.is_none());
    }

    #[test]
    fn memory_cap_defaults_preserve_keep_without_pressure_and_omission_disables_it() {
        let policy = Policy::default();
        for (class, row) in [
            ("useful", &policy.loss_matrix.useful),
            ("useful_bad", &policy.loss_matrix.useful_bad),
            ("abandoned", &policy.loss_matrix.abandoned),
            ("zombie", &policy.loss_matrix.zombie),
        ] {
            assert!(row.cap_memory.unwrap() >= row.keep, "{class}");
            assert_eq!(policy.loss(class, "cap_memory"), row.cap_memory);
            let mut legacy = serde_json::to_value(row).unwrap();
            legacy.as_object_mut().unwrap().remove("cap_memory");
            let parsed: LossRow = serde_json::from_value(legacy).unwrap();
            assert!(parsed.cap_memory.is_none());
        }
        assert_eq!(policy.load_aware.pressure.cap_memory_relief, 0.1);
    }

    #[test]
    fn guardrails_default_protected_patterns() {
        let g = Guardrails::default();
        assert_eq!(g.protected_patterns.len(), 2);
        assert!(g.protected_patterns[0].pattern.contains("systemd"));
        assert!(g.protected_patterns[1].pattern.contains("sshd"));
    }

    #[test]
    fn guardrails_default_limits() {
        let g = Guardrails::default();
        assert_eq!(g.max_kills_per_run, 10);
        assert_eq!(g.min_process_age_seconds, 3600);
        assert_eq!(g.never_kill_ppid, vec![1]);
    }

    #[test]
    fn agent_session_window_defaults_and_explicit_disable_roundtrip() {
        let mut policy = serde_json::to_value(Policy::default()).unwrap();
        policy["guardrails"]
            .as_object_mut()
            .unwrap()
            .remove("agent_session_window_seconds");
        let omitted: Policy = serde_json::from_value(policy.clone()).unwrap();
        assert_eq!(omitted.guardrails.agent_session_window_seconds, 1800);

        for window in [0_u64, 60, 7200] {
            policy["guardrails"]["agent_session_window_seconds"] = window.into();
            let parsed: Policy = serde_json::from_value(policy.clone()).unwrap();
            assert_eq!(parsed.guardrails.agent_session_window_seconds, window);
            let saved = serde_json::to_value(&parsed).unwrap();
            assert_eq!(saved["guardrails"]["agent_session_window_seconds"], window);
        }

        for invalid in [
            serde_json::json!(-1),
            serde_json::json!(1.5),
            serde_json::Value::Null,
        ] {
            policy["guardrails"]["agent_session_window_seconds"] = invalid;
            assert!(serde_json::from_value::<Policy>(policy.clone()).is_err());
        }
    }

    #[test]
    fn robot_mode_default() {
        let rm = RobotMode::default();
        assert!(!rm.enabled);
        assert!((rm.min_posterior - 0.95).abs() < f64::EPSILON);
        assert!((rm.max_blast_radius_mb - 4096.0).abs() < f64::EPSILON);
        assert_eq!(rm.max_kills, 5);
        assert!(rm.require_human_for_supervised);
    }

    #[test]
    fn fdr_control_default() {
        let fc = FdrControl::default();
        assert!(fc.enabled);
        assert_eq!(fc.method, FdrMethod::Bayesian);
        assert!((fc.alpha - 0.05).abs() < f64::EPSILON);
        assert!(fc.min_candidates.is_none());
        assert!(fc.alpha_investing.is_none());
    }

    #[test]
    fn data_loss_gates_default() {
        let dlg = DataLossGates::default();
        assert!(dlg.block_if_open_write_fds);
        assert!(dlg.block_if_locked_files);
        assert!(dlg.block_if_active_tty);
        assert!(dlg.max_open_write_fds.is_none());
    }

    #[test]
    fn signature_fast_path_default() {
        let sfp = SignatureFastPath::default();
        assert!(sfp.enabled);
        assert!((sfp.min_confidence_threshold - 0.9).abs() < f64::EPSILON);
        assert!(sfp.require_explicit_priors);
    }

    #[test]
    fn load_aware_default() {
        let la = LoadAwareDecision::default();
        assert!(!la.enabled);
        assert_eq!(la.queue_high, 50);
        assert!((la.load_per_core_high - 1.0).abs() < f64::EPSILON);
        assert!((la.memory_used_fraction_high - 0.85).abs() < f64::EPSILON);
    }

    #[test]
    fn load_weights_default() {
        let lw = LoadWeights::default();
        let sum = lw.queue + lw.load + lw.memory + lw.psi;
        assert!((sum - 1.0).abs() < f64::EPSILON);
    }

    #[test]
    fn load_multipliers_default() {
        let lm = LoadMultipliers::default();
        assert!((lm.keep_max - 1.4).abs() < f64::EPSILON);
        assert!((lm.reversible_min - 0.6).abs() < f64::EPSILON);
        assert!((lm.risky_max - 1.8).abs() < f64::EPSILON);
    }

    #[test]
    fn decision_time_bound_default() {
        let dtb = DecisionTimeBound::default();
        assert!(dtb.enabled);
        assert_eq!(dtb.min_seconds, 60);
        assert_eq!(dtb.max_seconds, 600);
        assert_eq!(dtb.fallback_action, "pause");
    }

    // ── Serde for sub-structs ──────────────────────────────────────

    #[test]
    fn alpha_investing_serde() {
        let ai = AlphaInvesting {
            w0: Some(0.2),
            alpha_spend: Some(0.1),
            alpha_earn: Some(0.01),
        };
        let json = serde_json::to_string(&ai).unwrap();
        let back: AlphaInvesting = serde_json::from_str(&json).unwrap();
        assert_eq!(back.w0, Some(0.2));
        assert_eq!(back.alpha_spend, Some(0.1));
        assert_eq!(back.alpha_earn, Some(0.01));
    }

    #[test]
    fn pattern_entry_serde_roundtrip() {
        let pe = PatternEntry {
            pattern: "^test$".to_string(),
            kind: PatternKind::Regex,
            case_insensitive: false,
            notes: Some("test pattern".to_string()),
        };
        let json = serde_json::to_string(&pe).unwrap();
        let back: PatternEntry = serde_json::from_str(&json).unwrap();
        assert_eq!(back.pattern, "^test$");
        assert_eq!(back.kind, PatternKind::Regex);
        assert!(!back.case_insensitive);
        assert_eq!(back.notes.as_deref(), Some("test pattern"));
    }

    #[test]
    fn data_loss_gates_serde() {
        let dlg = DataLossGates {
            block_if_open_write_fds: false,
            max_open_write_fds: Some(10),
            block_if_locked_files: false,
            block_if_deleted_cwd: Some(true),
            block_if_active_tty: false,
            block_if_recent_io_seconds: Some(30),
        };
        let json = serde_json::to_string(&dlg).unwrap();
        let back: DataLossGates = serde_json::from_str(&json).unwrap();
        assert!(!back.block_if_open_write_fds);
        assert_eq!(back.max_open_write_fds, Some(10));
        assert_eq!(back.block_if_deleted_cwd, Some(true));
        assert_eq!(back.block_if_recent_io_seconds, Some(30));
    }

    #[test]
    fn load_aware_serde_roundtrip() {
        let la = LoadAwareDecision::default();
        let json = serde_json::to_string(&la).unwrap();
        let back: LoadAwareDecision = serde_json::from_str(&json).unwrap();
        assert!(!back.enabled);
        assert_eq!(back.queue_high, 50);
    }

    #[test]
    fn existing_load_aware_config_keeps_pressure_opt_in_and_defaults() {
        let disabled: LoadAwareDecision = serde_json::from_str(r#"{"enabled":false}"#).unwrap();
        assert!(!disabled.enabled);
        assert_eq!(disabled.pressure.kappa, 1.0);
        let enabled: LoadAwareDecision =
            serde_json::from_str(r#"{"enabled":true,"pressure":{"kappa":0.25}}"#).unwrap();
        assert!(enabled.enabled);
        assert_eq!(enabled.pressure.kappa, 0.25);
        assert_eq!(enabled.pressure.renice_cpu_relief, 0.5);
        assert_eq!(enabled.pressure.pause_cpu_relief, 1.0);
        assert_eq!(enabled.pressure.pause_io_relief, 0.0);
        assert_eq!(enabled.pressure.throttle_cpu_relief, 0.5);
    }

    #[test]
    fn pause_io_relief_requires_a_finite_probability() {
        let configured: PressureLossConfig =
            serde_json::from_str(r#"{"pause_io_relief":0.5}"#).unwrap();
        assert_eq!(configured.pause_io_relief, 0.5);
        assert_eq!(configured.validation_error(), None);
        for value in [-0.1, 1.1, f64::NAN, f64::INFINITY] {
            let invalid = PressureLossConfig {
                pause_io_relief: value,
                ..PressureLossConfig::default()
            };
            assert_eq!(
                invalid.validation_error(),
                Some(("pause_io_relief", "must be finite and in [0, 1]"))
            );
        }
    }
}
