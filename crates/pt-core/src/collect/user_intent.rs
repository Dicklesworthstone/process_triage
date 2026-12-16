//! User-intent/context feature computation for process triage.
//!
//! This module implements user-intent features per Plan §3.2 and §8 "context priors":
//! - Active controlling TTY / recent TTY activity
//! - tmux/screen session attribution
//! - Recent shell activity heuristics
//! - Repo activity windows (git status timestamps, file modification recency)
//! - Editor focus signals (optional, privacy-safe, opt-in)
//!
//! These features help avoid false kills by detecting when a process is likely
//! part of an *active workflow*.
//!
//! # Privacy
//!
//! All features respect redaction/hashing policy. Default behavior does not require
//! invasive telemetry. Missing context is always explicit (not silently assumed).
//!
//! # Example
//!
//! ```no_run
//! use pt_core::collect::user_intent::{collect_user_intent, UserIntentConfig};
//!
//! let config = UserIntentConfig::default();
//! if let Some(features) = collect_user_intent(1234, &config) {
//!     println!("User intent score: {:.2}", features.user_intent_score);
//!     for evidence in &features.evidence {
//!         println!("  - {}: {:.2}", evidence.signal_type.name(), evidence.weight);
//!     }
//! }
//! ```

#[cfg(target_os = "linux")]
use crate::collect::parse_proc_stat as read_proc_stat;
use crate::supervision::session::{
    detect_screen_session, detect_ssh_connection, detect_tmux_session,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};
use tracing::{debug, trace};

/// Schema version for user intent features.
pub const USER_INTENT_SCHEMA_VERSION: &str = "1.0.0";

/// Maximum age for "recent" TTY activity (seconds).
const RECENT_TTY_ACTIVITY_SECS: u64 = 300; // 5 minutes

/// Maximum age for "recent" repo activity (seconds).
const RECENT_REPO_ACTIVITY_SECS: u64 = 600; // 10 minutes

/// Maximum age for "recent" shell activity (seconds).
const RECENT_SHELL_ACTIVITY_SECS: u64 = 300; // 5 minutes

/// Signal types for user intent detection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntentSignalType {
    /// Process has an active controlling TTY.
    ActiveTty,
    /// Process shows recent TTY activity (input/output).
    RecentTtyActivity,
    /// Process is in a tmux session.
    TmuxSession,
    /// Process is in a screen session.
    ScreenSession,
    /// Process is in an SSH session chain.
    SshSession,
    /// Process has a recent shell parent.
    RecentShellActivity,
    /// Process CWD is in an active repo.
    ActiveRepoContext,
    /// Process is associated with an active editor (opt-in).
    EditorFocus,
    /// Process is the foreground job in its terminal.
    ForegroundJob,
    /// Process session has multiple active processes.
    ActiveSessionContext,
}

impl IntentSignalType {
    /// Get human-readable name for this signal type.
    pub fn name(&self) -> &'static str {
        match self {
            Self::ActiveTty => "active_tty",
            Self::RecentTtyActivity => "recent_tty_activity",
            Self::TmuxSession => "tmux_session",
            Self::ScreenSession => "screen_session",
            Self::SshSession => "ssh_session",
            Self::RecentShellActivity => "recent_shell_activity",
            Self::ActiveRepoContext => "active_repo_context",
            Self::EditorFocus => "editor_focus",
            Self::ForegroundJob => "foreground_job",
            Self::ActiveSessionContext => "active_session_context",
        }
    }

    /// Get the default weight for this signal type.
    pub fn default_weight(&self) -> f64 {
        match self {
            Self::ActiveTty => 0.7,
            Self::RecentTtyActivity => 0.8,
            Self::TmuxSession => 0.85,
            Self::ScreenSession => 0.85,
            Self::SshSession => 0.6,
            Self::RecentShellActivity => 0.65,
            Self::ActiveRepoContext => 0.75,
            Self::EditorFocus => 0.9,
            Self::ForegroundJob => 0.95,
            Self::ActiveSessionContext => 0.5,
        }
    }
}

/// Evidence for user intent detection.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntentEvidence {
    /// Type of signal detected.
    pub signal_type: IntentSignalType,
    /// Weight/confidence of this signal (0.0 to 1.0).
    pub weight: f64,
    /// Human-readable description.
    pub description: String,
    /// Additional structured data (privacy-safe).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata: Option<IntentMetadata>,
}

/// Structured metadata for intent evidence (privacy-safe).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum IntentMetadata {
    /// TTY device info.
    Tty { device: String },
    /// Tmux session info (sanitized).
    Tmux {
        server_pid: Option<u32>,
        socket_hash: String,
    },
    /// Screen session info (sanitized).
    Screen {
        session_pid: Option<u32>,
        session_hash: String,
    },
    /// SSH connection info (sanitized, no IPs).
    Ssh { connection_hash: String },
    /// Repo activity info.
    Repo {
        last_modified_secs_ago: u64,
        has_uncommitted_changes: Option<bool>,
    },
    /// Shell activity info.
    Shell { shell_type: String, shell_pid: u32 },
    /// Foreground job info.
    Foreground { pgid: u32, tpgid: i32 },
    /// Opt-in editor/window focus match (strictly PID/provider only; never window titles or file contents).
    EditorFocus {
        provider: String,
        match_kind: EditorFocusMatch,
    },
}

/// How an opt-in editor-focus probe matched the subject process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EditorFocusMatch {
    /// Active focused window directly belongs to the subject PID.
    DirectPid,
    /// Active focused window belongs to a bounded ancestor PID of the subject.
    AncestorWindowPid { ancestor_pid: u32 },
}

/// Explicit epistemic outcome for the opt-in editor-focus probe.
///
/// Distinguishes disabled (opt-out), unavailable/failed probes, completed
/// negative checks, and completed positive focus matches so an unavailable
/// probe never inflates `signals_checked` or impersonates an idle verdict.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum EditorFocusProbeStatus {
    /// `enable_editor_focus` was false; no focus lookup was performed.
    #[default]
    Disabled,
    /// `enable_editor_focus` was true, but no supported provider ran or the probe failed/was denied.
    Unavailable {
        reason: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        provider: Option<String>,
    },
    /// Supported provider completed cleanly and confirmed the subject is not focused.
    CompletedNegative { provider: String },
    /// Supported provider completed cleanly and confirmed active focus on the subject or its window ancestor.
    CompletedPositive {
        provider: String,
        match_kind: EditorFocusMatch,
    },
}

/// Structured record for a signal that was enabled but could not be measured.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnavailableSignal {
    pub signal: String,
    pub reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
}

/// Result returned by an opt-in editor-focus provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EditorFocusLookup {
    /// Provider completed cleanly and observed the active window owner PID (or `None` if no window is focused).
    ActiveWindowOwner {
        provider: String,
        owner_pid: Option<u32>,
    },
    /// Provider was unsupported, unreachable, denied access, or failed cleanly.
    Unavailable {
        provider: Option<String>,
        reason: String,
    },
}

/// Trait abstracting an opt-in, bounded, metadata-only focus provider.
///
/// Implementations must NEVER collect window titles, document names, file
/// contents, or unrelated session state — only the active window's owning PID.
pub trait EditorFocusProvider {
    fn query_active_window_owner(&self) -> EditorFocusLookup;
}

/// User intent features for a process.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserIntentFeatures {
    /// Process ID.
    pub pid: u32,

    /// Normalized user intent score (0.0 to 1.0).
    /// Higher values indicate stronger evidence of active user engagement.
    pub user_intent_score: f64,

    /// Individual evidence items contributing to the score.
    pub evidence: Vec<IntentEvidence>,

    /// Privacy mode metadata.
    pub privacy_mode: PrivacyMode,

    /// Provenance tracking.
    pub provenance: UserIntentProvenance,

    /// Schema version for reproducibility.
    pub schema_version: String,
}

impl UserIntentFeatures {
    /// Create features indicating no user intent detected.
    pub fn none(pid: u32, privacy_mode: PrivacyMode) -> Self {
        Self {
            pid,
            user_intent_score: 0.0,
            evidence: vec![],
            privacy_mode,
            provenance: UserIntentProvenance::default(),
            schema_version: USER_INTENT_SCHEMA_VERSION.to_string(),
        }
    }

    /// Check if any intent signals were detected.
    pub fn has_intent(&self) -> bool {
        self.user_intent_score > 0.0
    }

    /// Get the strongest signal type (if any).
    pub fn strongest_signal(&self) -> Option<IntentSignalType> {
        self.evidence
            .iter()
            .max_by(|a, b| {
                a.weight
                    .partial_cmp(&b.weight)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .map(|e| e.signal_type)
    }
}

/// Privacy mode metadata tracking what was collected.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivacyMode {
    /// Whether TTY detection was enabled.
    pub tty_enabled: bool,
    /// Whether TTY detection succeeded.
    pub tty_collected: bool,

    /// Whether session multiplexer detection was enabled.
    pub session_mux_enabled: bool,
    /// Whether session multiplexer detection succeeded.
    pub session_mux_collected: bool,

    /// Whether SSH detection was enabled.
    pub ssh_enabled: bool,
    /// Whether SSH detection succeeded.
    pub ssh_collected: bool,

    /// Whether shell activity detection was enabled.
    pub shell_activity_enabled: bool,
    /// Whether shell activity detection succeeded.
    pub shell_activity_collected: bool,

    /// Whether repo activity detection was enabled.
    pub repo_activity_enabled: bool,
    /// Whether repo activity detection succeeded.
    pub repo_activity_collected: bool,

    /// Whether editor focus detection was enabled (opt-in).
    pub editor_focus_enabled: bool,
    /// Whether editor focus detection observed positive focus evidence.
    pub editor_focus_collected: bool,
    /// Explicit outcome of the opt-in editor-focus probe.
    #[serde(default)]
    pub editor_focus_status: EditorFocusProbeStatus,

    /// Signals that were skipped due to privacy settings.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skipped_signals: Vec<String>,
}

impl Default for PrivacyMode {
    fn default() -> Self {
        Self {
            tty_enabled: true,
            tty_collected: false,
            session_mux_enabled: true,
            session_mux_collected: false,
            ssh_enabled: true,
            ssh_collected: false,
            shell_activity_enabled: true,
            shell_activity_collected: false,
            repo_activity_enabled: true,
            repo_activity_collected: false,
            editor_focus_enabled: false, // Opt-in by default
            editor_focus_collected: false,
            editor_focus_status: EditorFocusProbeStatus::Disabled,
            skipped_signals: vec![],
        }
    }
}

/// Provenance tracking for user intent computation.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UserIntentProvenance {
    /// Timestamp when collection was performed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub collected_at_unix_us: Option<u64>,

    /// Number of signals whose probes actually completed.
    pub signals_checked: u32,

    /// Number of signals detected.
    pub signals_detected: u32,

    /// Number of enabled signals that were unavailable or failed to run.
    #[serde(default)]
    pub signals_unavailable: u32,

    /// Structured reasons for enabled signals that could not be measured.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unavailable_signals: Vec<UnavailableSignal>,

    /// Explicit status of the opt-in editor-focus probe.
    #[serde(default)]
    pub editor_focus_status: EditorFocusProbeStatus,

    /// Scoring method used.
    pub scoring_method: ScoringMethod,

    /// Data sources consulted.
    pub data_sources: Vec<String>,

    /// Warnings during collection.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Method used to compute the final intent score.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScoringMethod {
    /// Maximum of all signal weights.
    #[default]
    MaxWeight,
    /// Weighted average of signal weights.
    WeightedAverage,
    /// Probabilistic combination (1 - product of (1 - weights)).
    Probabilistic,
}

/// Configuration for user intent collection.
#[derive(Debug, Clone)]
pub struct UserIntentConfig {
    /// Enable TTY detection.
    pub enable_tty: bool,
    /// Enable session multiplexer detection (tmux/screen).
    pub enable_session_mux: bool,
    /// Enable SSH session detection.
    pub enable_ssh: bool,
    /// Enable shell activity detection.
    pub enable_shell_activity: bool,
    /// Enable repo activity detection.
    pub enable_repo_activity: bool,
    /// Enable editor focus detection (opt-in feature).
    pub enable_editor_focus: bool,
    /// Scoring method for combining signals.
    pub scoring_method: ScoringMethod,
    /// Custom signal weights (overrides defaults).
    pub custom_weights: HashMap<IntentSignalType, f64>,
    /// Maximum age for recent TTY activity (seconds).
    pub recent_tty_secs: u64,
    /// Maximum age for recent repo activity (seconds).
    pub recent_repo_secs: u64,
    /// Maximum age for recent shell activity (seconds).
    pub recent_shell_secs: u64,
}

impl Default for UserIntentConfig {
    fn default() -> Self {
        Self {
            enable_tty: true,
            enable_session_mux: true,
            enable_ssh: true,
            enable_shell_activity: true,
            enable_repo_activity: true,
            enable_editor_focus: false, // Opt-in
            scoring_method: ScoringMethod::MaxWeight,
            custom_weights: HashMap::new(),
            recent_tty_secs: RECENT_TTY_ACTIVITY_SECS,
            recent_repo_secs: RECENT_REPO_ACTIVITY_SECS,
            recent_shell_secs: RECENT_SHELL_ACTIVITY_SECS,
        }
    }
}

impl UserIntentConfig {
    /// Get the weight for a signal type (custom or default).
    pub fn weight_for(&self, signal: IntentSignalType) -> f64 {
        normalize_intent_weight(
            self.custom_weights
                .get(&signal)
                .copied()
                .unwrap_or_else(|| signal.default_weight()),
        )
    }
}

/// Collect user intent features for a process.
///
/// # Arguments
/// * `pid` - Process ID to analyze
/// * `config` - Configuration for collection
///
/// # Returns
/// * `Option<UserIntentFeatures>` - Features or None if process not found
#[cfg(target_os = "linux")]
pub fn collect_user_intent(pid: u32, config: &UserIntentConfig) -> Option<UserIntentFeatures> {
    let provider = SystemX11FocusProvider::from_env();
    collect_user_intent_with_provider(pid, config, &provider)
}

/// Collect user intent features using an explicit opt-in editor-focus provider.
///
/// The provider is never invoked when `config.enable_editor_focus` is `false`.
#[cfg(target_os = "linux")]
pub fn collect_user_intent_with_provider(
    pid: u32,
    config: &UserIntentConfig,
    focus_provider: &dyn EditorFocusProvider,
) -> Option<UserIntentFeatures> {
    collect_user_intent_with_runtime(pid, config, focus_provider, read_proc_stat, read_proc_ppid)
}

#[cfg(target_os = "linux")]
fn collect_user_intent_with_runtime<FStat, FPpid>(
    pid: u32,
    config: &UserIntentConfig,
    focus_provider: &dyn EditorFocusProvider,
    mut read_stat: FStat,
    mut read_ppid: FPpid,
) -> Option<UserIntentFeatures>
where
    FStat: FnMut(u32) -> Option<ProcessStat>,
    FPpid: FnMut(u32) -> Option<u32>,
{
    trace!(pid, "collecting user intent features");

    let mut evidence = Vec::new();
    let mut privacy_mode = PrivacyMode::default();
    let mut provenance = UserIntentProvenance::default();
    let mut data_sources = Vec::new();

    let now = SystemTime::now();
    provenance.collected_at_unix_us = now
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_micros() as u64);

    // Read process stat
    let proc_stat = read_stat(pid)?;
    if proc_stat.pid != pid || proc_stat.starttime == 0 {
        return None;
    }
    data_sources.push("proc_stat".to_string());

    let mut signals_checked = 0u32;

    // 1. TTY detection
    privacy_mode.tty_enabled = config.enable_tty;
    if config.enable_tty {
        signals_checked += 1;
        if let Some(tty_evidence) = detect_tty_signals(pid, &proc_stat, config) {
            privacy_mode.tty_collected = true;
            data_sources.push("proc_fd".to_string());
            evidence.extend(tty_evidence);
        }
    } else {
        privacy_mode.skipped_signals.push("tty".to_string());
    }

    // 2. Session multiplexer detection (tmux/screen)
    privacy_mode.session_mux_enabled = config.enable_session_mux;
    if config.enable_session_mux {
        signals_checked += 1;
        if let Some(mux_evidence) = detect_session_mux_signals(pid, config) {
            privacy_mode.session_mux_collected = true;
            data_sources.push("proc_environ".to_string());
            evidence.extend(mux_evidence);
        }
    } else {
        privacy_mode.skipped_signals.push("session_mux".to_string());
    }

    // 3. SSH detection
    privacy_mode.ssh_enabled = config.enable_ssh;
    if config.enable_ssh {
        signals_checked += 1;
        if let Some(ssh_evidence) = detect_ssh_signals(pid, config) {
            privacy_mode.ssh_collected = true;
            evidence.extend(ssh_evidence);
        }
    } else {
        privacy_mode.skipped_signals.push("ssh".to_string());
    }

    // 4. Shell activity detection
    privacy_mode.shell_activity_enabled = config.enable_shell_activity;
    if config.enable_shell_activity {
        signals_checked += 1;
        if let Some(shell_evidence) = detect_shell_activity_signals(pid, config) {
            privacy_mode.shell_activity_collected = true;
            evidence.extend(shell_evidence);
        }
    } else {
        privacy_mode
            .skipped_signals
            .push("shell_activity".to_string());
    }

    // 5. Repo activity detection
    privacy_mode.repo_activity_enabled = config.enable_repo_activity;
    if config.enable_repo_activity {
        signals_checked += 1;
        if let Some(repo_evidence) = detect_repo_activity_signals(pid, config) {
            privacy_mode.repo_activity_collected = true;
            data_sources.push("cwd_stat".to_string());
            evidence.extend(repo_evidence);
        }
    } else {
        privacy_mode
            .skipped_signals
            .push("repo_activity".to_string());
    }

    // 6. Editor focus detection (opt-in, strictly bounded, metadata-only)
    privacy_mode.editor_focus_enabled = config.enable_editor_focus;
    if config.enable_editor_focus {
        let (focus_status, maybe_evidence) =
            evaluate_editor_focus_probe(pid, config, focus_provider, &mut read_ppid);
        match &focus_status {
            EditorFocusProbeStatus::CompletedPositive { provider, .. } => {
                signals_checked += 1;
                privacy_mode.editor_focus_collected = true;
                data_sources.push(provider.clone());
                if let Some(ev) = maybe_evidence {
                    evidence.push(ev);
                }
            }
            EditorFocusProbeStatus::CompletedNegative { provider } => {
                signals_checked += 1;
                data_sources.push(provider.clone());
            }
            EditorFocusProbeStatus::Unavailable { reason, provider } => {
                // An unavailable probe never increments `signals_checked` and
                // supplies zero evidence that the process is idle.
                provenance.signals_unavailable = provenance.signals_unavailable.saturating_add(1);
                provenance.unavailable_signals.push(UnavailableSignal {
                    signal: "editor_focus".to_string(),
                    reason: reason.clone(),
                    provider: provider.clone(),
                });
                provenance
                    .warnings
                    .push(format!("editor_focus unavailable: {reason}"));
            }
            EditorFocusProbeStatus::Disabled => {
                privacy_mode
                    .skipped_signals
                    .push("editor_focus".to_string());
            }
        }
        privacy_mode.editor_focus_status = focus_status.clone();
        provenance.editor_focus_status = focus_status;
    } else {
        privacy_mode
            .skipped_signals
            .push("editor_focus".to_string());
        privacy_mode.editor_focus_status = EditorFocusProbeStatus::Disabled;
        provenance.editor_focus_status = EditorFocusProbeStatus::Disabled;
    }

    // The context probes read several procfs and filesystem objects. Discard
    // their combined evidence if the PID exited or changed incarnation.
    let current_stat = read_stat(pid)?;
    if current_stat.pid != proc_stat.pid || current_stat.starttime != proc_stat.starttime {
        return None;
    }

    // Compute final score
    let user_intent_score = compute_intent_score(&evidence, config);

    provenance.signals_checked = signals_checked;
    provenance.signals_detected = evidence.len() as u32;
    provenance.scoring_method = config.scoring_method;
    provenance.data_sources = data_sources;

    debug!(
        pid,
        score = user_intent_score,
        signals = evidence.len(),
        "user intent features collected"
    );

    Some(UserIntentFeatures {
        pid,
        user_intent_score,
        evidence,
        privacy_mode,
        provenance,
        schema_version: USER_INTENT_SCHEMA_VERSION.to_string(),
    })
}

#[cfg(not(target_os = "linux"))]
pub fn collect_user_intent(pid: u32, config: &UserIntentConfig) -> Option<UserIntentFeatures> {
    let mut privacy_mode = PrivacyMode {
        editor_focus_enabled: config.enable_editor_focus,
        ..PrivacyMode::default()
    };
    let mut features = UserIntentFeatures::none(pid, privacy_mode.clone());
    if config.enable_editor_focus {
        let status = EditorFocusProbeStatus::Unavailable {
            reason: "editor focus probe is unavailable on this platform".to_string(),
            provider: None,
        };
        privacy_mode.editor_focus_status = status.clone();
        features.privacy_mode = privacy_mode;
        features.provenance.editor_focus_status = status;
        features.provenance.signals_unavailable = 1;
        features
            .provenance
            .unavailable_signals
            .push(UnavailableSignal {
                signal: "editor_focus".to_string(),
                reason: "editor focus probe is unavailable on this platform".to_string(),
                provider: None,
            });
        features.provenance.warnings.push(
            "editor_focus unavailable: editor focus probe is unavailable on this platform"
                .to_string(),
        );
    } else {
        privacy_mode
            .skipped_signals
            .push("editor_focus".to_string());
        privacy_mode.editor_focus_status = EditorFocusProbeStatus::Disabled;
        features.privacy_mode = privacy_mode;
        features.provenance.editor_focus_status = EditorFocusProbeStatus::Disabled;
    }
    Some(features)
}

#[cfg(target_os = "linux")]
use crate::collect::ProcessStat;

/// Detect TTY-related intent signals.
#[cfg(target_os = "linux")]
fn detect_tty_signals(
    pid: u32,
    proc_stat: &ProcessStat,
    config: &UserIntentConfig,
) -> Option<Vec<IntentEvidence>> {
    let mut evidence = Vec::new();

    // Check if process has a controlling TTY
    if proc_stat.tty_nr != 0 {
        let tty_device = format!("tty:{}", proc_stat.tty_nr);
        evidence.push(IntentEvidence {
            signal_type: IntentSignalType::ActiveTty,
            weight: config.weight_for(IntentSignalType::ActiveTty),
            description: format!("Process has controlling TTY ({})", proc_stat.tty_nr),
            metadata: Some(IntentMetadata::Tty { device: tty_device }),
        });

        // Check if process is foreground job
        if proc_stat.tpgid > 0 && proc_stat.pgrp == proc_stat.tpgid {
            evidence.push(IntentEvidence {
                signal_type: IntentSignalType::ForegroundJob,
                weight: config.weight_for(IntentSignalType::ForegroundJob),
                description: format!(
                    "Process is in foreground process group (PGID={}, TPGID={})",
                    proc_stat.pgrp, proc_stat.tpgid
                ),
                metadata: Some(IntentMetadata::Foreground {
                    pgid: proc_stat.pgrp as u32,
                    tpgid: proc_stat.tpgid,
                }),
            });
        }
    }

    // Check for recent TTY activity by examining fd timestamps
    if let Some(activity_evidence) = detect_recent_tty_activity(pid, config) {
        evidence.push(activity_evidence);
    }

    if evidence.is_empty() {
        None
    } else {
        Some(evidence)
    }
}

/// Detect recent TTY activity by examining file descriptor timestamps.
#[cfg(target_os = "linux")]
fn detect_recent_tty_activity(pid: u32, config: &UserIntentConfig) -> Option<IntentEvidence> {
    let fd_path = format!("/proc/{}/fd", pid);

    // Check stdin (fd 0), stdout (fd 1), stderr (fd 2)
    for fd in [0, 1, 2] {
        let link_path = format!("{}/{}", fd_path, fd);
        if let Ok(target) = fs::read_link(&link_path) {
            let target_str = target.to_string_lossy();
            // Check if it's a tty/pts device
            if target_str.contains("/dev/pts/") || target_str.contains("/dev/tty") {
                // Check modification and access time of the target file (not the symlink)
                if let Ok(metadata) = fs::metadata(&link_path) {
                    let mut min_age_secs = u64::MAX;
                    if let Ok(accessed) = metadata.accessed() {
                        if let Ok(age) = SystemTime::now().duration_since(accessed) {
                            min_age_secs = min_age_secs.min(age.as_secs());
                        }
                    }
                    if let Ok(modified) = metadata.modified() {
                        if let Ok(age) = SystemTime::now().duration_since(modified) {
                            min_age_secs = min_age_secs.min(age.as_secs());
                        }
                    }

                    if min_age_secs < config.recent_tty_secs {
                        return Some(IntentEvidence {
                            signal_type: IntentSignalType::RecentTtyActivity,
                            weight: config.weight_for(IntentSignalType::RecentTtyActivity),
                            description: format!(
                                "Recent TTY activity on fd {} ({} secs ago)",
                                fd, min_age_secs
                            ),
                            metadata: Some(IntentMetadata::Tty {
                                device: target_str.to_string(),
                            }),
                        });
                    }
                }
            }
        }
    }

    None
}

/// Detect session multiplexer signals (tmux/screen).
#[cfg(target_os = "linux")]
fn detect_session_mux_signals(pid: u32, config: &UserIntentConfig) -> Option<Vec<IntentEvidence>> {
    let mut evidence = Vec::new();

    // Check for tmux session
    if let Some(tmux_info) = detect_tmux_session(pid) {
        let socket_hash = hash_string(&tmux_info.socket_path);
        evidence.push(IntentEvidence {
            signal_type: IntentSignalType::TmuxSession,
            weight: config.weight_for(IntentSignalType::TmuxSession),
            description: format!(
                "Process is in tmux session (server PID: {:?})",
                tmux_info.server_pid
            ),
            metadata: Some(IntentMetadata::Tmux {
                server_pid: tmux_info.server_pid,
                socket_hash,
            }),
        });
    }

    // Check for screen session
    if let Some(screen_info) = detect_screen_session(pid) {
        let session_hash = hash_string(&screen_info.session_id);
        evidence.push(IntentEvidence {
            signal_type: IntentSignalType::ScreenSession,
            weight: config.weight_for(IntentSignalType::ScreenSession),
            description: format!("Process is in screen session (PID: {:?})", screen_info.pid),
            metadata: Some(IntentMetadata::Screen {
                session_pid: screen_info.pid,
                session_hash,
            }),
        });
    }

    if evidence.is_empty() {
        None
    } else {
        Some(evidence)
    }
}

/// Detect SSH session signals.
#[cfg(target_os = "linux")]
fn detect_ssh_signals(pid: u32, config: &UserIntentConfig) -> Option<Vec<IntentEvidence>> {
    let ssh_info = detect_ssh_connection(pid)?;

    // Hash the connection info for privacy
    let connection_str = format!(
        "{}:{}->{}:{}",
        ssh_info.client_ip, ssh_info.client_port, ssh_info.server_ip, ssh_info.server_port
    );
    let connection_hash = hash_string(&connection_str);

    Some(vec![IntentEvidence {
        signal_type: IntentSignalType::SshSession,
        weight: config.weight_for(IntentSignalType::SshSession),
        description: "Process is in an SSH session".to_string(),
        metadata: Some(IntentMetadata::Ssh { connection_hash }),
    }])
}

/// Shell process names for detection.
const SHELL_NAMES: &[&str] = &[
    "bash", "sh", "zsh", "fish", "dash", "tcsh", "csh", "ksh", "ash",
];

/// Detect shell activity signals.
#[cfg(target_os = "linux")]
fn detect_shell_activity_signals(
    pid: u32,
    config: &UserIntentConfig,
) -> Option<Vec<IntentEvidence>> {
    // Walk up the process tree looking for recent shell activity
    let mut current_pid = pid;
    let mut depth = 0;
    const MAX_DEPTH: u32 = 10;

    while depth < MAX_DEPTH {
        let proc_stat = read_proc_stat(current_pid)?;

        // Check if this is a shell
        let comm_lower = proc_stat.comm.to_lowercase();
        if SHELL_NAMES.iter().any(|&s| comm_lower == s) {
            // Check if shell has recent activity by checking its stdin TTY
            let fd0_path = format!("/proc/{}/fd/0", current_pid);
            if let Ok(target) = fs::read_link(&fd0_path) {
                let target_str = target.to_string_lossy();
                if target_str.contains("/dev/pts/") || target_str.contains("/dev/tty") {
                    if let Ok(metadata) = fs::metadata(&fd0_path) {
                        if let Ok(accessed) = metadata.accessed() {
                            if let Ok(age) = SystemTime::now().duration_since(accessed) {
                                if age.as_secs() < config.recent_shell_secs {
                                    return Some(vec![IntentEvidence {
                                        signal_type: IntentSignalType::RecentShellActivity,
                                        weight: config.weight_for(IntentSignalType::RecentShellActivity),
                                        description: format!(
                                            "Parent shell {} (PID {}) has recent activity ({} secs ago)",
                                            proc_stat.comm,
                                            current_pid,
                                            age.as_secs()
                                        ),
                                        metadata: Some(IntentMetadata::Shell {
                                            shell_type: proc_stat.comm,
                                            shell_pid: current_pid,
                                        }),
                                    }]);
                                }
                            }
                        }
                    }
                }
            }
        }

        // Move to parent
        if proc_stat.ppid == 0 || proc_stat.ppid == current_pid {
            break;
        }
        current_pid = proc_stat.ppid;
        depth += 1;
    }

    None
}

/// Detect repo activity signals.
#[cfg(target_os = "linux")]
fn detect_repo_activity_signals(
    pid: u32,
    config: &UserIntentConfig,
) -> Option<Vec<IntentEvidence>> {
    let cwd_path = format!("/proc/{}/cwd", pid);
    let cwd = fs::read_link(&cwd_path).ok()?;
    let evidence = detect_repo_activity_at(&cwd, config, SystemTime::now())?;
    // A stable PID can still chdir. Do not report another checkout's activity
    // if it changed while the metadata was being read.
    if fs::read_link(&cwd_path).ok()? != cwd {
        return None;
    }
    Some(evidence)
}

/// Inspect only the nearest checkout's own Git metadata. A linked worktree's
/// HEAD and index live in its gitdir, while a submodule has the same pointer
/// format. Neither should inherit activity from the enclosing/main checkout.
#[cfg(target_os = "linux")]
fn detect_repo_activity_at(
    cwd: &std::path::Path,
    config: &UserIntentConfig,
    now: SystemTime,
) -> Option<Vec<IntentEvidence>> {
    let mut search_path = cwd;
    let mut git_dir: Option<std::path::PathBuf> = None;

    for _ in 0..10 {
        let marker = search_path.join(".git");
        match fs::symlink_metadata(&marker) {
            Ok(_) => {
                // Even a malformed or dangling nearest marker is a boundary.
                // Falling through would attribute an outer repo's activity to
                // this checkout. metadata follows a legitimate marker symlink.
                let metadata = fs::metadata(&marker).ok()?;
                git_dir = if metadata.is_dir() {
                    Some(marker)
                } else if metadata.is_file() {
                    super::workspace_resolver::parse_gitdir_file(&marker)
                } else {
                    None
                };
                break;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return None,
        }
        match search_path.parent() {
            Some(parent) => search_path = parent,
            None => break,
        }
    }

    let git_dir = git_dir?;

    // Check the checkout-local index or HEAD for recent modification.
    let index_path = git_dir.join("index");
    let head_path = git_dir.join("HEAD");

    let mut most_recent_secs: Option<u64> = None;

    for path in [&index_path, &head_path] {
        if let Ok(metadata) = fs::metadata(path) {
            if let Ok(modified) = metadata.modified() {
                if let Ok(age) = now.duration_since(modified) {
                    let age_secs = age.as_secs();
                    if age_secs < config.recent_repo_secs {
                        most_recent_secs = Some(
                            most_recent_secs
                                .map(|prev| prev.min(age_secs))
                                .unwrap_or(age_secs),
                        );
                    }
                }
            }
        }
    }

    let last_modified_secs = most_recent_secs?;

    Some(vec![IntentEvidence {
        signal_type: IntentSignalType::ActiveRepoContext,
        weight: config.weight_for(IntentSignalType::ActiveRepoContext),
        description: format!(
            "Process CWD is in git repo with recent activity ({} secs ago)",
            last_modified_secs
        ),
        metadata: Some(IntentMetadata::Repo {
            last_modified_secs_ago: last_modified_secs,
            has_uncommitted_changes: None, // Could check git status but privacy concern
        }),
    }])
}

#[cfg(target_os = "linux")]
const MAX_FOCUS_ANCESTOR_HOPS: usize = 16;

#[cfg(target_os = "linux")]
const X11_PROBE_TIMEOUT_MS: u64 = 200;

#[cfg(target_os = "linux")]
const X11_MAX_XAUTH_BYTES: u64 = 64 * 1024;

#[cfg(target_os = "linux")]
const X11_MAX_REPLY_BYTES: usize = 64 * 1024;

#[cfg(target_os = "linux")]
fn read_proc_ppid(pid: u32) -> Option<u32> {
    let stat = read_proc_stat(pid)?;
    (stat.ppid > 0).then_some(stat.ppid)
}

/// Evaluate the opt-in editor-focus probe using a bounded, metadata-only provider.
#[cfg(target_os = "linux")]
fn evaluate_editor_focus_probe<FPpid>(
    pid: u32,
    config: &UserIntentConfig,
    focus_provider: &dyn EditorFocusProvider,
    read_ppid: &mut FPpid,
) -> (EditorFocusProbeStatus, Option<IntentEvidence>)
where
    FPpid: FnMut(u32) -> Option<u32>,
{
    match focus_provider.query_active_window_owner() {
        EditorFocusLookup::Unavailable { provider, reason } => (
            EditorFocusProbeStatus::Unavailable { reason, provider },
            None,
        ),
        EditorFocusLookup::ActiveWindowOwner {
            provider,
            owner_pid: None,
        } => (EditorFocusProbeStatus::CompletedNegative { provider }, None),
        EditorFocusLookup::ActiveWindowOwner {
            provider,
            owner_pid: Some(active_pid),
        } => {
            if active_pid == pid {
                let match_kind = EditorFocusMatch::DirectPid;
                let evidence = IntentEvidence {
                    signal_type: IntentSignalType::EditorFocus,
                    weight: config.weight_for(IntentSignalType::EditorFocus),
                    description: format!("Process owns the active focused window ({provider})"),
                    metadata: Some(IntentMetadata::EditorFocus {
                        provider: provider.clone(),
                        match_kind,
                    }),
                };
                return (
                    EditorFocusProbeStatus::CompletedPositive {
                        provider,
                        match_kind,
                    },
                    Some(evidence),
                );
            }

            // Walk a bounded ancestor chain so subshells/LSPs inside a focused
            // editor window are recognized without inspecting window titles or files.
            let mut cursor = pid;
            let mut seen = std::collections::HashSet::new();
            seen.insert(cursor);
            for _ in 0..MAX_FOCUS_ANCESTOR_HOPS {
                let Some(ppid) = read_ppid(cursor) else {
                    break;
                };
                if ppid <= 1 || !seen.insert(ppid) {
                    break;
                }
                if ppid == active_pid {
                    let match_kind = EditorFocusMatch::AncestorWindowPid { ancestor_pid: ppid };
                    let evidence = IntentEvidence {
                        signal_type: IntentSignalType::EditorFocus,
                        weight: config.weight_for(IntentSignalType::EditorFocus),
                        description: format!(
                            "Process descends from active focused window PID {ppid} ({provider})"
                        ),
                        metadata: Some(IntentMetadata::EditorFocus {
                            provider: provider.clone(),
                            match_kind,
                        }),
                    };
                    return (
                        EditorFocusProbeStatus::CompletedPositive {
                            provider,
                            match_kind,
                        },
                        Some(evidence),
                    );
                }
                cursor = ppid;
            }

            (EditorFocusProbeStatus::CompletedNegative { provider }, None)
        }
    }
}

/// Bounded, read-only Linux X11 `_NET_ACTIVE_WINDOW` / `_NET_WM_PID` focus provider.
///
/// Connects exclusively to local Unix domain X11 sockets with a strict timeout,
/// requests only the numeric `_NET_ACTIVE_WINDOW` and `_NET_WM_PID` properties,
/// and never requests window titles, class names, or file contents.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone)]
pub struct SystemX11FocusProvider {
    display: Option<String>,
    wayland_display: Option<String>,
    xauthority: Option<std::path::PathBuf>,
    socket_override: Option<std::path::PathBuf>,
    timeout: std::time::Duration,
}

#[cfg(target_os = "linux")]
impl SystemX11FocusProvider {
    pub const PROVIDER_NAME: &'static str = "x11_net_wm_pid";

    /// Construct from current process environment (`DISPLAY`, `WAYLAND_DISPLAY`, `XAUTHORITY`).
    pub fn from_env() -> Self {
        let display = std::env::var("DISPLAY")
            .ok()
            .filter(|v| !v.trim().is_empty());
        let wayland_display = std::env::var("WAYLAND_DISPLAY")
            .ok()
            .filter(|v| !v.trim().is_empty());
        let xauthority = std::env::var_os("XAUTHORITY")
            .filter(|v| !v.is_empty())
            .map(std::path::PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME")
                    .map(std::path::PathBuf::from)
                    .map(|home| home.join(".Xauthority"))
            });
        Self {
            display,
            wayland_display,
            xauthority,
            socket_override: None,
            timeout: std::time::Duration::from_millis(X11_PROBE_TIMEOUT_MS),
        }
    }

    /// Construct a controlled provider pointing directly at a local Unix domain X11 socket.
    pub fn for_socket_path(socket_path: std::path::PathBuf) -> Self {
        Self {
            display: Some(":0".to_string()),
            wayland_display: None,
            xauthority: None,
            socket_override: Some(socket_path),
            timeout: std::time::Duration::from_millis(X11_PROBE_TIMEOUT_MS),
        }
    }

    /// Construct with explicit environment values (never touches real process env).
    pub fn with_session_env(
        display: Option<String>,
        wayland_display: Option<String>,
        xauthority: Option<std::path::PathBuf>,
    ) -> Self {
        Self {
            display: display.filter(|v| !v.trim().is_empty()),
            wayland_display: wayland_display.filter(|v| !v.trim().is_empty()),
            xauthority,
            socket_override: None,
            timeout: std::time::Duration::from_millis(X11_PROBE_TIMEOUT_MS),
        }
    }

    fn connect_local_x11(
        &self,
    ) -> Result<(std::os::unix::net::UnixStream, u32), EditorFocusLookup> {
        use std::os::unix::net::UnixStream;

        if let Some(path) = &self.socket_override {
            let stream =
                UnixStream::connect(path).map_err(|err| EditorFocusLookup::Unavailable {
                    provider: Some(Self::PROVIDER_NAME.to_string()),
                    reason: classify_socket_error(&err),
                })?;
            return Ok((stream, 0));
        }

        let Some(display) = self.display.as_deref() else {
            if self.wayland_display.is_some() {
                return Err(EditorFocusLookup::Unavailable {
                    provider: Some("wayland".to_string()),
                    reason: "Wayland active-window focus probe is unsupported without a compositor focus protocol".to_string(),
                });
            }
            return Err(EditorFocusLookup::Unavailable {
                provider: None,
                reason: "no supported display session (DISPLAY is unset)".to_string(),
            });
        };

        let display_num = parse_local_x11_display_number(display).ok_or_else(|| {
            EditorFocusLookup::Unavailable {
                provider: Some(Self::PROVIDER_NAME.to_string()),
                reason: "DISPLAY is not a local Unix X11 socket".to_string(),
            }
        })?;

        let socket_path = std::path::PathBuf::from(format!("/tmp/.X11-unix/X{display_num}"));
        let stream =
            UnixStream::connect(&socket_path).map_err(|err| EditorFocusLookup::Unavailable {
                provider: Some(Self::PROVIDER_NAME.to_string()),
                reason: classify_socket_error(&err),
            })?;
        Ok((stream, display_num))
    }
}

#[cfg(target_os = "linux")]
impl EditorFocusProvider for SystemX11FocusProvider {
    fn query_active_window_owner(&self) -> EditorFocusLookup {
        let (mut stream, display_num) = match self.connect_local_x11() {
            Ok(pair) => pair,
            Err(unavailable) => return unavailable,
        };
        let _ = stream.set_read_timeout(Some(self.timeout));
        let _ = stream.set_write_timeout(Some(self.timeout));

        let auth = self
            .xauthority
            .as_deref()
            .and_then(|path| read_xauthority_cookie(path, display_num));

        let auth_ref = auth
            .as_ref()
            .map(|(name, data)| (name.as_str(), data.as_slice()));

        match x11_query_active_window_pid(&mut stream, auth_ref) {
            Ok(owner_pid) => EditorFocusLookup::ActiveWindowOwner {
                provider: Self::PROVIDER_NAME.to_string(),
                owner_pid,
            },
            Err(reason) => EditorFocusLookup::Unavailable {
                provider: Some(Self::PROVIDER_NAME.to_string()),
                reason,
            },
        }
    }
}

#[cfg(target_os = "linux")]
fn classify_socket_error(err: &std::io::Error) -> String {
    match err.kind() {
        std::io::ErrorKind::PermissionDenied => "x11 display socket access denied".to_string(),
        std::io::ErrorKind::NotFound => "x11 display socket not found".to_string(),
        std::io::ErrorKind::ConnectionRefused => "x11 display refused connection".to_string(),
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => {
            "x11 display probe timed out".to_string()
        }
        _ => format!("x11 display connection failed: {}", err.kind()),
    }
}

#[cfg(target_os = "linux")]
fn parse_local_x11_display_number(display: &str) -> Option<u32> {
    let trimmed = display.trim();
    let rest = trimmed
        .strip_prefix("unix:")
        .or_else(|| trimmed.strip_prefix(':'))?;
    let num_part = rest.split('.').next()?;
    if num_part.is_empty() || !num_part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    num_part.parse::<u32>().ok()
}

#[cfg(target_os = "linux")]
fn read_xauthority_cookie(path: &std::path::Path, display_num: u32) -> Option<(String, Vec<u8>)> {
    use std::io::Read;

    let file = fs::File::open(path).ok()?;
    let mut data = Vec::new();
    file.take(X11_MAX_XAUTH_BYTES).read_to_end(&mut data).ok()?;

    let display_str = display_num.to_string();
    let mut pos = 0usize;
    while pos + 2 <= data.len() {
        let family = u16::from_be_bytes([data[pos], data[pos + 1]]);
        pos += 2;
        let read_bytes = |cursor: &mut usize| -> Option<&[u8]> {
            if *cursor + 2 > data.len() {
                return None;
            }
            let len = u16::from_be_bytes([data[*cursor], data[*cursor + 1]]) as usize;
            *cursor += 2;
            if *cursor + len > data.len() {
                return None;
            }
            let slice = &data[*cursor..*cursor + len];
            *cursor += len;
            Some(slice)
        };
        let _addr = read_bytes(&mut pos)?;
        let number = read_bytes(&mut pos)?;
        let name = read_bytes(&mut pos)?;
        let auth_data = read_bytes(&mut pos)?;
        // FamilyLocal = 256, FamilyWild = 65535
        let local_family = family == 256 || family == 65535;
        let number_matches = number.is_empty() || number == display_str.as_bytes();
        if local_family && number_matches {
            if let Ok(name_str) = std::str::from_utf8(name) {
                return Some((name_str.to_string(), auth_data.to_vec()));
            }
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn x11_pad4(len: usize) -> usize {
    (4 - (len % 4)) % 4
}

#[cfg(target_os = "linux")]
fn x11_query_active_window_pid(
    stream: &mut std::os::unix::net::UnixStream,
    auth: Option<(&str, &[u8])>,
) -> Result<Option<u32>, String> {
    use std::io::{Read, Write};

    // 1. Minimal X11 connection setup (little-endian 'l', protocol 11.0).
    let (auth_name, auth_data) = auth.unwrap_or(("", &[]));
    let auth_name_bytes = auth_name.as_bytes();
    let mut setup = Vec::with_capacity(
        12 + auth_name_bytes.len()
            + x11_pad4(auth_name_bytes.len())
            + auth_data.len()
            + x11_pad4(auth_data.len()),
    );
    setup.push(b'l');
    setup.push(0);
    setup.extend_from_slice(&11u16.to_le_bytes());
    setup.extend_from_slice(&0u16.to_le_bytes());
    setup.extend_from_slice(&(auth_name_bytes.len() as u16).to_le_bytes());
    setup.extend_from_slice(&(auth_data.len() as u16).to_le_bytes());
    setup.extend_from_slice(&0u16.to_le_bytes());
    setup.extend_from_slice(auth_name_bytes);
    setup.resize(setup.len() + x11_pad4(auth_name_bytes.len()), 0);
    setup.extend_from_slice(auth_data);
    setup.resize(setup.len() + x11_pad4(auth_data.len()), 0);

    stream
        .write_all(&setup)
        .map_err(|err| format!("x11 setup write failed: {}", err.kind()))?;

    let mut header = [0u8; 8];
    stream
        .read_exact(&mut header)
        .map_err(|err| format!("x11 setup read failed: {}", err.kind()))?;
    let status = header[0];
    let additional_words = u16::from_le_bytes([header[6], header[7]]) as usize;
    let additional_bytes = additional_words.saturating_mul(4);
    if additional_bytes > X11_MAX_REPLY_BYTES {
        return Err("x11 setup reply exceeded size limit".to_string());
    }
    let mut body = vec![0u8; additional_bytes];
    stream
        .read_exact(&mut body)
        .map_err(|err| format!("x11 setup body read failed: {}", err.kind()))?;

    if status != 1 {
        return Err("x11 server rejected connection (access denied or auth required)".to_string());
    }
    if body.len() < 32 {
        return Err("x11 setup reply truncated".to_string());
    }

    let vendor_len = u16::from_le_bytes([body[16], body[17]]) as usize;
    let num_screens = body[20] as usize;
    let num_formats = body[21] as usize;
    if num_screens == 0 {
        return Err("x11 setup reply contains no screens".to_string());
    }
    let screen_offset = 32usize
        .saturating_add(vendor_len)
        .saturating_add(x11_pad4(vendor_len))
        .saturating_add(num_formats.saturating_mul(8));
    if screen_offset + 4 > body.len() {
        return Err("x11 setup reply missing root window".to_string());
    }
    let root_window = u32::from_le_bytes([
        body[screen_offset],
        body[screen_offset + 1],
        body[screen_offset + 2],
        body[screen_offset + 3],
    ]);

    // 2. Intern only `_NET_ACTIVE_WINDOW` and `_NET_WM_PID` (only_if_exists=1).
    let active_window_atom = x11_intern_atom(stream, "_NET_ACTIVE_WINDOW")?;
    let wm_pid_atom = x11_intern_atom(stream, "_NET_WM_PID")?;
    if active_window_atom == 0 || wm_pid_atom == 0 {
        return Err("window manager does not advertise _NET_ACTIVE_WINDOW/_NET_WM_PID".to_string());
    }

    // 3. Query `_NET_ACTIVE_WINDOW` (XA_WINDOW = 33) on root window.
    let active_window = x11_get_u32_property(stream, root_window, active_window_atom, 33)?;
    let Some(active_window) = active_window.filter(|&w| w != 0) else {
        return Ok(None);
    };

    // 4. Query `_NET_WM_PID` (XA_CARDINAL = 6) on the active window.
    let owner_pid = x11_get_u32_property(stream, active_window, wm_pid_atom, 6)?;
    match owner_pid.filter(|&p| p > 0) {
        Some(pid) => Ok(Some(pid)),
        None => Err("active window does not expose _NET_WM_PID".to_string()),
    }
}

#[cfg(target_os = "linux")]
fn x11_intern_atom(stream: &mut std::os::unix::net::UnixStream, name: &str) -> Result<u32, String> {
    use std::io::Write;

    let bytes = name.as_bytes();
    let pad = x11_pad4(bytes.len());
    let req_words = ((8 + bytes.len() + pad) / 4) as u16;
    let mut req = Vec::with_capacity(8 + bytes.len() + pad);
    req.push(16); // InternAtom opcode
    req.push(1); // only_if_exists = true
    req.extend_from_slice(&req_words.to_le_bytes());
    req.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
    req.extend_from_slice(&0u16.to_le_bytes());
    req.extend_from_slice(bytes);
    req.resize(req.len() + pad, 0);

    stream
        .write_all(&req)
        .map_err(|err| format!("x11 InternAtom write failed: {}", err.kind()))?;

    let reply = x11_read_reply(stream)?;
    Ok(u32::from_le_bytes([
        reply[8], reply[9], reply[10], reply[11],
    ]))
}

#[cfg(target_os = "linux")]
fn x11_get_u32_property(
    stream: &mut std::os::unix::net::UnixStream,
    window: u32,
    property: u32,
    prop_type: u32,
) -> Result<Option<u32>, String> {
    use std::io::Write;

    let mut req = [0u8; 24];
    req[0] = 20; // GetProperty opcode
    req[1] = 0; // delete = false
    req[2..4].copy_from_slice(&6u16.to_le_bytes());
    req[4..8].copy_from_slice(&window.to_le_bytes());
    req[8..12].copy_from_slice(&property.to_le_bytes());
    req[12..16].copy_from_slice(&prop_type.to_le_bytes());
    req[16..20].copy_from_slice(&0u32.to_le_bytes()); // long_offset = 0
    req[20..24].copy_from_slice(&1u32.to_le_bytes()); // long_length = 1

    stream
        .write_all(&req)
        .map_err(|err| format!("x11 GetProperty write failed: {}", err.kind()))?;

    let reply = x11_read_reply(stream)?;
    let format = reply[1];
    let value_len = u32::from_le_bytes([reply[16], reply[17], reply[18], reply[19]]);
    if format != 32 || value_len == 0 || reply.len() < 36 {
        return Ok(None);
    }
    Ok(Some(u32::from_le_bytes([
        reply[32], reply[33], reply[34], reply[35],
    ])))
}

#[cfg(target_os = "linux")]
fn x11_read_reply(stream: &mut std::os::unix::net::UnixStream) -> Result<Vec<u8>, String> {
    use std::io::Read;

    // Discard up to a bounded number of unsolicited X11 events before our reply.
    for _ in 0..16 {
        let mut head = [0u8; 32];
        stream
            .read_exact(&mut head)
            .map_err(|err| format!("x11 reply read failed: {}", err.kind()))?;
        match head[0] {
            0 => {
                let err_code = head[1];
                return Err(format!("x11 protocol error (code {err_code})"));
            }
            1 => {
                let extra_words = u32::from_le_bytes([head[4], head[5], head[6], head[7]]) as usize;
                let extra_bytes = extra_words.saturating_mul(4);
                if extra_bytes > X11_MAX_REPLY_BYTES {
                    return Err("x11 reply exceeded size limit".to_string());
                }
                let mut reply = Vec::with_capacity(32 + extra_bytes);
                reply.extend_from_slice(&head);
                if extra_bytes > 0 {
                    reply.resize(32 + extra_bytes, 0);
                    stream
                        .read_exact(&mut reply[32..])
                        .map_err(|err| format!("x11 reply payload read failed: {}", err.kind()))?;
                }
                return Ok(reply);
            }
            _ => continue,
        }
    }
    Err("x11 reply was not received within event budget".to_string())
}

/// Compute the final intent score from evidence.
fn compute_intent_score(evidence: &[IntentEvidence], config: &UserIntentConfig) -> f64 {
    if evidence.is_empty() {
        return 0.0;
    }

    let normalized_weights = evidence.iter().map(|e| normalize_intent_weight(e.weight));

    match config.scoring_method {
        ScoringMethod::MaxWeight => normalized_weights.fold(0.0f64, |a, b| a.max(b)),
        ScoringMethod::WeightedAverage => {
            let sum: f64 = normalized_weights.sum();
            (sum / evidence.len() as f64).clamp(0.0, 1.0)
        }
        ScoringMethod::Probabilistic => {
            // P(at least one intent) = 1 - P(no intent)
            // P(no intent) = product of (1 - weight) for each signal
            let no_intent_prob: f64 = normalized_weights.map(|weight| 1.0 - weight).product();
            (1.0 - no_intent_prob).clamp(0.0, 1.0)
        }
    }
}

fn normalize_intent_weight(weight: f64) -> f64 {
    if weight.is_finite() {
        weight.clamp(0.0, 1.0)
    } else {
        0.0
    }
}

/// Hash a string for privacy-safe logging (truncated SHA-256).
fn hash_string(s: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(s.as_bytes());
    let hash = hasher.finalize();
    hex::encode(&hash[..8]) // First 8 bytes = 16 hex chars
}

/// Batch collect user intent features for multiple processes.
pub fn collect_user_intent_batch(
    pids: &[u32],
    config: &UserIntentConfig,
) -> Vec<(u32, Option<UserIntentFeatures>)> {
    pids.iter()
        .map(|&pid| (pid, collect_user_intent(pid, config)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_intent_signal_default_weights() {
        assert!(IntentSignalType::ForegroundJob.default_weight() > 0.9);
        assert!(IntentSignalType::TmuxSession.default_weight() > 0.8);
        assert!(IntentSignalType::ActiveTty.default_weight() > 0.5);
    }

    #[test]
    fn test_intent_signal_names() {
        assert_eq!(IntentSignalType::ActiveTty.name(), "active_tty");
        assert_eq!(IntentSignalType::TmuxSession.name(), "tmux_session");
        assert_eq!(IntentSignalType::ForegroundJob.name(), "foreground_job");
    }

    #[test]
    fn test_scoring_methods() {
        let evidence = vec![
            IntentEvidence {
                signal_type: IntentSignalType::ActiveTty,
                weight: 0.7,
                description: "test".to_string(),
                metadata: None,
            },
            IntentEvidence {
                signal_type: IntentSignalType::TmuxSession,
                weight: 0.85,
                description: "test".to_string(),
                metadata: None,
            },
        ];

        // MaxWeight
        let config_max = UserIntentConfig {
            scoring_method: ScoringMethod::MaxWeight,
            ..Default::default()
        };
        let score_max = compute_intent_score(&evidence, &config_max);
        assert!((score_max - 0.85).abs() < 0.001);

        // WeightedAverage
        let config_avg = UserIntentConfig {
            scoring_method: ScoringMethod::WeightedAverage,
            ..Default::default()
        };
        let score_avg = compute_intent_score(&evidence, &config_avg);
        assert!((score_avg - 0.775).abs() < 0.001);

        // Probabilistic
        let config_prob = UserIntentConfig {
            scoring_method: ScoringMethod::Probabilistic,
            ..Default::default()
        };
        let score_prob = compute_intent_score(&evidence, &config_prob);
        // 1 - (1-0.7) * (1-0.85) = 1 - 0.3 * 0.15 = 1 - 0.045 = 0.955
        assert!((score_prob - 0.955).abs() < 0.001);
    }

    #[test]
    fn test_empty_evidence_score() {
        let evidence: Vec<IntentEvidence> = vec![];
        let config = UserIntentConfig::default();
        assert_eq!(compute_intent_score(&evidence, &config), 0.0);
    }

    #[test]
    fn test_custom_weight_is_clamped() {
        let mut config = UserIntentConfig::default();
        config
            .custom_weights
            .insert(IntentSignalType::ActiveTty, 1.5);
        config
            .custom_weights
            .insert(IntentSignalType::TmuxSession, -0.25);
        config
            .custom_weights
            .insert(IntentSignalType::SshSession, f64::NAN);

        assert_eq!(config.weight_for(IntentSignalType::ActiveTty), 1.0);
        assert_eq!(config.weight_for(IntentSignalType::TmuxSession), 0.0);
        assert_eq!(config.weight_for(IntentSignalType::SshSession), 0.0);
    }

    #[test]
    fn test_probabilistic_score_is_clamped_for_invalid_evidence_weights() {
        let evidence = vec![
            IntentEvidence {
                signal_type: IntentSignalType::ActiveTty,
                weight: 1.5,
                description: "too high".to_string(),
                metadata: None,
            },
            IntentEvidence {
                signal_type: IntentSignalType::TmuxSession,
                weight: -0.25,
                description: "too low".to_string(),
                metadata: None,
            },
            IntentEvidence {
                signal_type: IntentSignalType::SshSession,
                weight: f64::NAN,
                description: "not a number".to_string(),
                metadata: None,
            },
        ];

        let config = UserIntentConfig {
            scoring_method: ScoringMethod::Probabilistic,
            ..Default::default()
        };

        assert_eq!(compute_intent_score(&evidence, &config), 1.0);
    }

    #[test]
    fn test_privacy_mode_default() {
        let privacy = PrivacyMode::default();
        assert!(privacy.tty_enabled);
        assert!(privacy.session_mux_enabled);
        assert!(!privacy.editor_focus_enabled); // Opt-in
    }

    #[test]
    fn test_user_intent_features_none() {
        let features = UserIntentFeatures::none(1234, PrivacyMode::default());
        assert_eq!(features.pid, 1234);
        assert_eq!(features.user_intent_score, 0.0);
        assert!(features.evidence.is_empty());
        assert!(!features.has_intent());
        assert!(features.strongest_signal().is_none());
    }

    #[test]
    fn test_config_custom_weights() {
        let mut config = UserIntentConfig::default();
        config
            .custom_weights
            .insert(IntentSignalType::ActiveTty, 0.99);

        assert_eq!(config.weight_for(IntentSignalType::ActiveTty), 0.99);
        assert_eq!(
            config.weight_for(IntentSignalType::TmuxSession),
            IntentSignalType::TmuxSession.default_weight()
        );
    }

    #[test]
    fn test_hash_string() {
        let hash1 = hash_string("test");
        let hash2 = hash_string("test");
        let hash3 = hash_string("different");

        assert_eq!(hash1, hash2);
        assert_ne!(hash1, hash3);
        assert_eq!(hash1.len(), 16); // 8 bytes = 16 hex chars
    }

    #[test]
    fn test_user_intent_features_strongest_signal() {
        let mut features = UserIntentFeatures::none(1234, PrivacyMode::default());
        features.evidence.push(IntentEvidence {
            signal_type: IntentSignalType::ActiveTty,
            weight: 0.7,
            description: "test".to_string(),
            metadata: None,
        });
        features.evidence.push(IntentEvidence {
            signal_type: IntentSignalType::ForegroundJob,
            weight: 0.95,
            description: "test".to_string(),
            metadata: None,
        });
        features.user_intent_score = 0.95;

        assert!(features.has_intent());
        assert_eq!(
            features.strongest_signal(),
            Some(IntentSignalType::ForegroundJob)
        );
    }

    #[test]
    fn test_intent_metadata_serialization() {
        let metadata = IntentMetadata::Tty {
            device: "/dev/pts/0".to_string(),
        };
        let json = serde_json::to_string(&metadata).unwrap();
        assert!(json.contains("tty"));
        assert!(json.contains("/dev/pts/0"));

        let metadata = IntentMetadata::Tmux {
            server_pid: Some(1234),
            socket_hash: "abc123".to_string(),
        };
        let json = serde_json::to_string(&metadata).unwrap();
        assert!(json.contains("tmux"));
        assert!(json.contains("1234"));
    }

    #[test]
    fn test_provenance_default() {
        let prov = UserIntentProvenance::default();
        assert_eq!(prov.signals_checked, 0);
        assert_eq!(prov.signals_detected, 0);
        assert_eq!(prov.scoring_method, ScoringMethod::MaxWeight);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_collect_user_intent_current_process() {
        let pid = std::process::id();
        let config = UserIntentConfig::default();
        let features = collect_user_intent(pid, &config);

        assert!(features.is_some());
        let features = features.unwrap();
        assert_eq!(features.pid, pid);
        assert!(!features.schema_version.is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_collect_user_intent_batch() {
        let pid = std::process::id();
        let config = UserIntentConfig::default();
        let results = collect_user_intent_batch(&[pid], &config);

        assert_eq!(results.len(), 1);
        assert_eq!(results[0].0, pid);
        assert!(results[0].1.is_some());
    }

    #[cfg(target_os = "linux")]
    mod repo_activity {
        use super::*;
        use std::path::{Path, PathBuf};
        use std::time::Duration;

        struct RepoFixture {
            root: PathBuf,
            now: SystemTime,
        }

        impl RepoFixture {
            fn new(label: &str) -> Self {
                let root = std::env::temp_dir().join(format!(
                    "pt-intent-repo-{label}-{}-{}",
                    std::process::id(),
                    uuid::Uuid::new_v4()
                ));
                fs::create_dir(&root).unwrap();
                // Retain each owned fixture; no cleanup can touch another run.
                Self {
                    root,
                    now: UNIX_EPOCH + Duration::from_secs(1_700_000_000),
                }
            }

            fn metadata(&self, gitdir: &Path, head_age: u64, index_age: u64) {
                fs::create_dir_all(gitdir).unwrap();
                fs::write(gitdir.join("HEAD"), "ref: refs/heads/fixture\n").unwrap();
                fs::write(gitdir.join("index"), b"owned timestamp fixture").unwrap();
                self.set_age(&gitdir.join("HEAD"), head_age);
                self.set_age(&gitdir.join("index"), index_age);
            }

            fn set_age(&self, path: &Path, seconds: u64) {
                fs::File::open(path)
                    .unwrap()
                    .set_times(
                        fs::FileTimes::new().set_modified(self.now - Duration::from_secs(seconds)),
                    )
                    .unwrap();
            }

            fn activity(&self, cwd: &Path) -> Option<Vec<IntentEvidence>> {
                detect_repo_activity_at(cwd, &UserIntentConfig::default(), self.now)
            }

            fn assert_age(&self, cwd: &Path, expected: u64) {
                let evidence = self.activity(cwd).expect("checkout has recent activity");
                assert_eq!(evidence.len(), 1);
                assert_eq!(evidence[0].signal_type, IntentSignalType::ActiveRepoContext);
                match evidence[0].metadata.as_ref() {
                    Some(IntentMetadata::Repo {
                        last_modified_secs_ago,
                        has_uncommitted_changes,
                    }) => {
                        assert_eq!(*last_modified_secs_ago, expected);
                        assert_eq!(*has_uncommitted_changes, None);
                    }
                    other => panic!("expected repository metadata, got {other:?}"),
                }
            }
        }

        #[test]
        fn ordinary_repo_uses_recent_index_or_head() {
            for (label, head_age, index_age, expected) in
                [("index", 7200, 30, 30), ("head", 40, 7200, 40)]
            {
                let fixture = RepoFixture::new(label);
                let checkout = fixture.root.join("repo");
                let cwd = checkout.join("nested/working");
                fs::create_dir_all(&cwd).unwrap();
                fixture.metadata(&checkout.join(".git"), head_age, index_age);
                fixture.assert_age(&cwd, expected);
            }
        }

        #[test]
        fn linked_worktrees_use_their_own_metadata_for_both_pointer_forms() {
            for relative in [false, true] {
                let fixture = RepoFixture::new("worktree");
                let main_gitdir = fixture.root.join("main/.git");
                let checkout = fixture.root.join("linked");
                let gitdir = main_gitdir.join("worktrees/linked");
                let cwd = checkout.join("src/nested");
                fs::create_dir_all(&cwd).unwrap();
                fixture.metadata(&main_gitdir, 2, 2);
                fixture.metadata(&gitdir, 30, 7200);
                fs::write(gitdir.join("commondir"), "../..\n").unwrap();
                let pointer = if relative {
                    "gitdir: ../main/.git/worktrees/linked\n".to_string()
                } else {
                    format!("gitdir: {}\n", gitdir.display())
                };
                fs::write(checkout.join(".git"), pointer).unwrap();
                fixture.assert_age(&cwd, 30);

                // The other checkout's fresh metadata must not keep this
                // inactive worktree looking active.
                fixture.set_age(&gitdir.join("HEAD"), 7200);
                assert!(fixture.activity(&cwd).is_none());
                fixture.set_age(&gitdir.join("index"), 45);
                fixture.assert_age(&cwd, 45);
            }
        }

        #[test]
        fn submodule_pointer_uses_its_index_instead_of_outer_repo_activity() {
            let fixture = RepoFixture::new("submodule");
            let outer = fixture.root.join("super");
            let checkout = outer.join("vendor/component");
            let gitdir = outer.join(".git/modules/component");
            let cwd = checkout.join("src");
            fs::create_dir_all(&cwd).unwrap();
            fixture.metadata(&outer.join(".git"), 1, 1);
            fixture.metadata(&gitdir, 7200, 55);
            fs::write(
                checkout.join(".git"),
                "gitdir: ../../.git/modules/component\n",
            )
            .unwrap();
            fixture.assert_age(&cwd, 55);

            fixture.set_age(&gitdir.join("index"), 7200);
            assert!(fixture.activity(&cwd).is_none());
        }

        #[test]
        fn invalid_nearest_marker_never_falls_back_to_active_outer_repo() {
            let fixture = RepoFixture::new("invalid-marker");
            fixture.metadata(&fixture.root.join(".git"), 1, 1);
            let contents = [
                "not a gitdir pointer\n".to_string(),
                "gitdir: \n".to_string(),
                "gitdir: missing\n".to_string(),
                format!("gitdir: ../.git\n{}", "x".repeat(4096)),
            ];
            for (index, content) in contents.iter().enumerate() {
                let checkout = fixture.root.join(format!("child-{index}"));
                let cwd = checkout.join("src");
                fs::create_dir_all(&cwd).unwrap();
                fs::write(checkout.join(".git"), content).unwrap();
                assert!(fixture.activity(&cwd).is_none(), "marker {index}");
            }

            let checkout = fixture.root.join("dangling");
            fs::create_dir(&checkout).unwrap();
            std::os::unix::fs::symlink("missing", checkout.join(".git")).unwrap();
            assert!(fixture.activity(&checkout).is_none());
        }

        #[test]
        fn repository_search_retains_its_ancestor_limit() {
            let fixture = RepoFixture::new("depth");
            fixture.metadata(&fixture.root.join(".git"), 1, 1);
            let mut cwd = fixture.root.clone();
            for _ in 0..9 {
                cwd = cwd.join("nested");
            }
            fs::create_dir_all(&cwd).unwrap();
            fixture.assert_age(&cwd, 1);
            cwd = cwd.join("one-too-deep");
            fs::create_dir(&cwd).unwrap();
            assert!(fixture.activity(&cwd).is_none());
        }
    }

    // === Deterministic fixture tests for session attribution ===

    #[test]
    fn test_tmux_metadata_hashing_is_deterministic() {
        // Same socket path should produce same hash
        let socket1 = "/tmp/tmux-1000/default";
        let socket2 = "/tmp/tmux-1000/default";
        let socket_different = "/tmp/tmux-2000/other";

        let hash1 = hash_string(socket1);
        let hash2 = hash_string(socket2);
        let hash3 = hash_string(socket_different);

        assert_eq!(hash1, hash2, "Same socket path should produce same hash");
        assert_ne!(
            hash1, hash3,
            "Different paths should produce different hashes"
        );
    }

    #[test]
    fn test_screen_metadata_hashing_is_deterministic() {
        // Same session ID should produce same hash
        let session1 = "12345.pts-0.hostname";
        let session2 = "12345.pts-0.hostname";
        let session_different = "67890.pts-1.otherhost";

        let hash1 = hash_string(session1);
        let hash2 = hash_string(session2);
        let hash3 = hash_string(session_different);

        assert_eq!(hash1, hash2, "Same session ID should produce same hash");
        assert_ne!(
            hash1, hash3,
            "Different sessions should produce different hashes"
        );
    }

    #[test]
    fn test_ssh_connection_hashing_is_deterministic() {
        // Same connection info should produce same hash
        let conn1 = "192.168.1.100:54321->192.168.1.1:22";
        let conn2 = "192.168.1.100:54321->192.168.1.1:22";
        let conn_different = "10.0.0.5:12345->10.0.0.1:22";

        let hash1 = hash_string(conn1);
        let hash2 = hash_string(conn2);
        let hash3 = hash_string(conn_different);

        assert_eq!(hash1, hash2, "Same connection should produce same hash");
        assert_ne!(
            hash1, hash3,
            "Different connections should produce different hashes"
        );
    }

    // === Privacy tests ===

    #[test]
    fn test_privacy_mode_tracks_all_signals() {
        let privacy = PrivacyMode::default();

        // Verify default privacy toggles match the intended defaults.
        assert!(privacy.tty_enabled);
        assert!(privacy.session_mux_enabled);
        assert!(privacy.ssh_enabled);
        assert!(privacy.shell_activity_enabled);
        assert!(privacy.repo_activity_enabled);
        assert!(!privacy.editor_focus_enabled); // Opt-in only
    }

    #[test]
    fn test_privacy_mode_default_disables_invasive_signals() {
        let privacy = PrivacyMode::default();

        // Editor focus should be disabled by default (opt-in only)
        assert!(!privacy.editor_focus_enabled);
    }

    #[test]
    fn test_privacy_mode_skipped_signals_tracking() {
        let mut privacy = PrivacyMode {
            tty_enabled: false,
            ..Default::default()
        };

        // Simulate disabled signals
        privacy.skipped_signals.push("tty".to_string());

        assert!(privacy.skipped_signals.iter().any(|i| i == "tty"));
    }

    #[test]
    fn test_metadata_does_not_leak_raw_paths() {
        // Tmux metadata should hash the socket path
        let metadata = IntentMetadata::Tmux {
            server_pid: Some(1234),
            socket_hash: hash_string("/tmp/tmux-1000/default"),
        };
        let json = serde_json::to_string(&metadata).unwrap();

        // Should not contain raw path
        assert!(!json.contains("/tmp/tmux"), "Should not contain raw path");
        // Should contain only the hash
        assert!(json.contains("socket_hash"));
    }

    #[test]
    fn test_metadata_does_not_leak_ip_addresses() {
        // SSH metadata should hash connection info
        let metadata = IntentMetadata::Ssh {
            connection_hash: hash_string("192.168.1.100:54321->192.168.1.1:22"),
        };
        let json = serde_json::to_string(&metadata).unwrap();

        // Should not contain raw IP
        assert!(!json.contains("192.168"), "Should not contain raw IP");
        assert!(!json.contains(":22"), "Should not contain port info");
    }

    #[test]
    fn test_repo_metadata_does_not_leak_file_contents() {
        // Repo metadata should only contain timing info, not file contents
        let metadata = IntentMetadata::Repo {
            last_modified_secs_ago: 300,
            has_uncommitted_changes: None, // Explicitly not tracked for privacy
        };
        let json = serde_json::to_string(&metadata).unwrap();

        // Should only contain timing info
        assert!(json.contains("last_modified_secs_ago"));
        assert!(!json.contains("file_content"));
        assert!(!json.contains("diff"));
    }

    // === Signal weight boundary tests ===

    #[test]
    fn test_all_signal_weights_are_valid() {
        // All signal types should have weights in [0, 1]
        let signals = [
            IntentSignalType::ActiveTty,
            IntentSignalType::RecentTtyActivity,
            IntentSignalType::TmuxSession,
            IntentSignalType::ScreenSession,
            IntentSignalType::SshSession,
            IntentSignalType::RecentShellActivity,
            IntentSignalType::ActiveRepoContext,
            IntentSignalType::EditorFocus,
            IntentSignalType::ForegroundJob,
            IntentSignalType::ActiveSessionContext,
        ];

        for signal in signals {
            let weight = signal.default_weight();
            assert!(
                (0.0..=1.0).contains(&weight),
                "Signal {:?} weight {} is out of bounds",
                signal,
                weight
            );
        }
    }

    #[test]
    fn test_scoring_methods_produce_valid_scores() {
        // Test that all scoring methods produce scores in [0, 1]
        let evidence = vec![
            IntentEvidence {
                signal_type: IntentSignalType::ActiveTty,
                weight: 0.7,
                description: "test".to_string(),
                metadata: None,
            },
            IntentEvidence {
                signal_type: IntentSignalType::TmuxSession,
                weight: 0.85,
                description: "test".to_string(),
                metadata: None,
            },
            IntentEvidence {
                signal_type: IntentSignalType::ForegroundJob,
                weight: 0.95,
                description: "test".to_string(),
                metadata: None,
            },
        ];

        for method in [
            ScoringMethod::MaxWeight,
            ScoringMethod::WeightedAverage,
            ScoringMethod::Probabilistic,
        ] {
            let config = UserIntentConfig {
                scoring_method: method,
                ..Default::default()
            };
            let score = compute_intent_score(&evidence, &config);
            assert!(
                (0.0..=1.0).contains(&score),
                "Scoring method {:?} produced invalid score {}",
                method,
                score
            );
        }
    }

    // === Serialization round-trip tests ===

    #[test]
    fn test_user_intent_features_serialization_roundtrip() {
        let mut features = UserIntentFeatures::none(1234, PrivacyMode::default());
        features.evidence.push(IntentEvidence {
            signal_type: IntentSignalType::TmuxSession,
            weight: 0.85,
            description: "In tmux session".to_string(),
            metadata: Some(IntentMetadata::Tmux {
                server_pid: Some(5678),
                socket_hash: "abc123def456".to_string(),
            }),
        });
        features.user_intent_score = 0.85;
        features.provenance.signals_checked = 5;
        features.provenance.signals_detected = 1;

        // Serialize and deserialize
        let json = serde_json::to_string_pretty(&features).unwrap();
        let parsed: UserIntentFeatures = serde_json::from_str(&json).unwrap();

        assert_eq!(features.pid, parsed.pid);
        assert!((features.user_intent_score - parsed.user_intent_score).abs() < 0.001);
        assert_eq!(features.evidence.len(), parsed.evidence.len());
        assert_eq!(features.schema_version, parsed.schema_version);
    }

    #[test]
    fn test_privacy_mode_serialization_roundtrip() {
        let mut privacy = PrivacyMode {
            tty_collected: true,
            ..Default::default()
        };
        privacy.skipped_signals.push("editor_focus".to_string());

        let json = serde_json::to_string(&privacy).unwrap();
        let parsed: PrivacyMode = serde_json::from_str(&json).unwrap();

        assert_eq!(privacy.tty_enabled, parsed.tty_enabled);
        assert_eq!(privacy.tty_collected, parsed.tty_collected);
        assert_eq!(privacy.skipped_signals, parsed.skipped_signals);
    }

    // === Config validation tests ===

    #[test]
    fn test_config_with_all_disabled() {
        let config = UserIntentConfig {
            enable_tty: false,
            enable_session_mux: false,
            enable_ssh: false,
            enable_shell_activity: false,
            enable_repo_activity: false,
            enable_editor_focus: false,
            ..Default::default()
        };

        // With all disabled, we should track what was skipped
        let evidence: Vec<IntentEvidence> = vec![];
        let score = compute_intent_score(&evidence, &config);
        assert_eq!(score, 0.0, "No evidence should produce zero score");
    }

    #[test]
    fn test_config_time_thresholds() {
        let config = UserIntentConfig::default();

        // Verify reasonable defaults
        assert!(config.recent_tty_secs > 0);
        assert!(config.recent_repo_secs > 0);
        assert!(config.recent_shell_secs > 0);

        // Verify tty threshold is less than repo threshold (tty is more recent)
        assert!(
            config.recent_tty_secs <= config.recent_repo_secs,
            "TTY recency should be at most as long as repo recency"
        );
    }

    #[test]
    fn test_schema_version_is_valid_semver() {
        let version = USER_INTENT_SCHEMA_VERSION;
        let parts: Vec<&str> = version.split('.').collect();
        assert_eq!(parts.len(), 3, "Schema version should be semver format");
        for part in parts {
            assert!(
                part.parse::<u32>().is_ok(),
                "Each semver part should be numeric"
            );
        }
    }

    #[cfg(target_os = "linux")]
    mod editor_focus_probe {
        use super::*;
        use std::io::{Read, Write};
        use std::os::unix::net::UnixListener;
        use std::sync::{
            atomic::{AtomicUsize, Ordering},
            Arc, Mutex,
        };
        use std::thread;

        struct StubFocusProvider {
            calls: Arc<AtomicUsize>,
            outcome: EditorFocusLookup,
        }

        impl EditorFocusProvider for StubFocusProvider {
            fn query_active_window_owner(&self) -> EditorFocusLookup {
                self.calls.fetch_add(1, Ordering::SeqCst);
                self.outcome.clone()
            }
        }

        fn editor_focus_only_config(enable_editor_focus: bool) -> UserIntentConfig {
            UserIntentConfig {
                enable_tty: false,
                enable_session_mux: false,
                enable_ssh: false,
                enable_shell_activity: false,
                enable_repo_activity: false,
                enable_editor_focus,
                ..UserIntentConfig::default()
            }
        }

        fn fake_stat(pid: u32, ppid: u32, starttime: u64) -> ProcessStat {
            ProcessStat {
                pid,
                comm: "editor-worker".to_string(),
                state: 'S',
                ppid,
                pgrp: pid as i32,
                session: pid as i32,
                tty_nr: 0,
                tpgid: -1,
                flags: Some(0),
                utime: 0,
                stime: 0,
                starttime,
                vsize: 0,
                rss: 0,
                nice: 0,
                num_threads: 1,
            }
        }

        enum MockX11Behavior {
            ActivePid(Option<u32>),
            AuthDenied,
            MissingWmPid,
        }

        fn spawn_mock_x11_server(
            socket_path: &std::path::Path,
            behavior: MockX11Behavior,
        ) -> (Arc<Mutex<Vec<String>>>, thread::JoinHandle<()>) {
            let listener = UnixListener::bind(socket_path).expect("bind mock X11 socket");
            let interned_atoms = Arc::new(Mutex::new(Vec::<String>::new()));
            let atoms_log = Arc::clone(&interned_atoms);

            let handle = thread::spawn(move || {
                let Ok((mut conn, _)) = listener.accept() else {
                    return;
                };
                let mut init_hdr = [0u8; 12];
                if conn.read_exact(&mut init_hdr).is_err() {
                    return;
                }
                let auth_name_len = u16::from_le_bytes([init_hdr[6], init_hdr[7]]) as usize;
                let auth_data_len = u16::from_le_bytes([init_hdr[8], init_hdr[9]]) as usize;
                let auth_bytes = auth_name_len
                    + x11_pad4(auth_name_len)
                    + auth_data_len
                    + x11_pad4(auth_data_len);
                if auth_bytes > 0 {
                    let mut auth_buf = vec![0u8; auth_bytes];
                    let _ = conn.read_exact(&mut auth_buf);
                }

                if matches!(behavior, MockX11Behavior::AuthDenied) {
                    let reason = b"No protocol specified";
                    let pad = x11_pad4(reason.len());
                    let words = ((reason.len() + pad) / 4) as u16;
                    let mut reply = vec![0u8; 8 + reason.len() + pad];
                    reply[0] = 0; // Failed
                    reply[1] = reason.len() as u8;
                    reply[2..4].copy_from_slice(&11u16.to_le_bytes());
                    reply[6..8].copy_from_slice(&words.to_le_bytes());
                    reply[8..8 + reason.len()].copy_from_slice(reason);
                    let _ = conn.write_all(&reply);
                    return;
                }

                // Build minimal valid X11 setup reply with 1 screen (root_window = 0x100).
                let mut setup_body = vec![0u8; 32 + 40];
                setup_body[16..18].copy_from_slice(&0u16.to_le_bytes()); // vendor len = 0
                setup_body[20] = 1; // num_screens = 1
                setup_body[21] = 0; // num_formats = 0
                setup_body[32..36].copy_from_slice(&0x0000_0100u32.to_le_bytes()); // root window
                let mut setup_hdr = [0u8; 8];
                setup_hdr[0] = 1; // Success
                setup_hdr[2..4].copy_from_slice(&11u16.to_le_bytes());
                setup_hdr[6..8].copy_from_slice(&((setup_body.len() / 4) as u16).to_le_bytes());
                if conn.write_all(&setup_hdr).is_err() || conn.write_all(&setup_body).is_err() {
                    return;
                }

                // Serve InternAtom and GetProperty requests.
                for seq in 1u16..=8 {
                    let mut req_hdr = [0u8; 4];
                    if conn.read_exact(&mut req_hdr).is_err() {
                        break;
                    }
                    let opcode = req_hdr[0];
                    let req_words = u16::from_le_bytes([req_hdr[2], req_hdr[3]]) as usize;
                    let rest_len = req_words.saturating_mul(4).saturating_sub(4);
                    let mut rest = vec![0u8; rest_len];
                    if conn.read_exact(&mut rest).is_err() {
                        break;
                    }
                    match opcode {
                        16 => {
                            // InternAtom
                            let name_len = u16::from_le_bytes([rest[0], rest[1]]) as usize;
                            let name = String::from_utf8_lossy(&rest[4..4 + name_len]).into_owned();
                            let atom_id: u32 = match name.as_str() {
                                "_NET_ACTIVE_WINDOW" => 301,
                                "_NET_WM_PID" => 302,
                                _ => 0,
                            };
                            atoms_log.lock().unwrap().push(name);
                            let mut reply = [0u8; 32];
                            reply[0] = 1;
                            reply[2..4].copy_from_slice(&seq.to_le_bytes());
                            reply[8..12].copy_from_slice(&atom_id.to_le_bytes());
                            let _ = conn.write_all(&reply);
                        }
                        20 => {
                            // GetProperty
                            let property = u32::from_le_bytes([rest[4], rest[5], rest[6], rest[7]]);
                            let value: Option<u32> = match (property, &behavior) {
                                (301, MockX11Behavior::ActivePid(None)) => Some(0),
                                (301, _) => Some(0x0000_0200),
                                (302, MockX11Behavior::ActivePid(pid)) => *pid,
                                (302, MockX11Behavior::MissingWmPid) => None,
                                _ => None,
                            };
                            let mut reply = vec![0u8; if value.is_some() { 36 } else { 32 }];
                            reply[0] = 1;
                            reply[2..4].copy_from_slice(&seq.to_le_bytes());
                            if let Some(val) = value {
                                reply[1] = 32; // format
                                reply[4..8].copy_from_slice(&1u32.to_le_bytes()); // extra words
                                reply[16..20].copy_from_slice(&1u32.to_le_bytes()); // value len
                                reply[32..36].copy_from_slice(&val.to_le_bytes());
                            }
                            let _ = conn.write_all(&reply);
                        }
                        _ => break,
                    }
                }
            });

            (interned_atoms, handle)
        }

        #[test]
        fn distinguishes_opt_out_unavailable_and_provider_failure_without_idle_evidence() {
            let calls = Arc::new(AtomicUsize::new(0));
            let provider = StubFocusProvider {
                calls: Arc::clone(&calls),
                outcome: EditorFocusLookup::Unavailable {
                    provider: Some("x11_net_wm_pid".to_string()),
                    reason: "x11 display socket access denied".to_string(),
                },
            };

            // 1. Default / opt-out path performs ZERO focus lookups.
            let default_cfg = editor_focus_only_config(false);
            let opt_out = collect_user_intent_with_runtime(
                500,
                &default_cfg,
                &provider,
                |p| Some(fake_stat(p, 1, 1000)),
                |_| None,
            )
            .expect("opt-out features");
            assert_eq!(calls.load(Ordering::SeqCst), 0);
            assert!(!opt_out.privacy_mode.editor_focus_enabled);
            assert!(!opt_out.privacy_mode.editor_focus_collected);
            assert_eq!(
                opt_out.privacy_mode.editor_focus_status,
                EditorFocusProbeStatus::Disabled
            );
            assert_eq!(
                opt_out.provenance.editor_focus_status,
                EditorFocusProbeStatus::Disabled
            );
            assert!(opt_out
                .privacy_mode
                .skipped_signals
                .iter()
                .any(|s| s == "editor_focus"));
            assert_eq!(opt_out.provenance.signals_checked, 0);
            assert_eq!(opt_out.provenance.signals_unavailable, 0);
            assert!(opt_out.provenance.unavailable_signals.is_empty());

            // 2. Opt-in without a supported display provider (unset DISPLAY).
            let headless = SystemX11FocusProvider::with_session_env(None, None, None);
            let enabled_cfg = editor_focus_only_config(true);
            let no_provider = collect_user_intent_with_runtime(
                500,
                &enabled_cfg,
                &headless,
                |p| Some(fake_stat(p, 1, 1000)),
                |_| None,
            )
            .expect("headless features");
            assert!(no_provider.privacy_mode.editor_focus_enabled);
            assert!(!no_provider.privacy_mode.editor_focus_collected);
            assert!(matches!(
                no_provider.provenance.editor_focus_status,
                EditorFocusProbeStatus::Unavailable {
                    provider: None,
                    ref reason
                } if reason.contains("DISPLAY is unset")
            ));
            assert_eq!(no_provider.provenance.signals_checked, 0);
            assert_eq!(no_provider.provenance.signals_unavailable, 1);
            assert_eq!(no_provider.provenance.unavailable_signals.len(), 1);
            assert!(no_provider.evidence.is_empty());
            assert_eq!(no_provider.user_intent_score, 0.0);
            assert!(!no_provider
                .privacy_mode
                .skipped_signals
                .iter()
                .any(|s| s == "editor_focus"));

            // 3. Opt-in with provider failure / access denial.
            let failed = collect_user_intent_with_runtime(
                500,
                &enabled_cfg,
                &provider,
                |p| Some(fake_stat(p, 1, 1000)),
                |_| None,
            )
            .expect("failed provider features");
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            assert_eq!(failed.provenance.signals_checked, 0);
            assert_eq!(failed.provenance.signals_unavailable, 1);
            assert!(matches!(
                failed.provenance.editor_focus_status,
                EditorFocusProbeStatus::Unavailable {
                    provider: Some(ref p),
                    ref reason
                } if p == "x11_net_wm_pid" && reason.contains("access denied")
            ));
            assert!(failed.evidence.is_empty());
            assert_eq!(failed.user_intent_score, 0.0);
        }

        #[test]
        fn controlled_x11_session_measures_focused_ancestor_unfocused_and_never_requests_titles() {
            let tmp = tempfile::tempdir().expect("tempdir");
            let enabled_cfg = editor_focus_only_config(true);

            // A. Direct focused PID match.
            let sock_direct = tmp.path().join("X_direct");
            let (atoms_direct, handle_direct) =
                spawn_mock_x11_server(&sock_direct, MockX11Behavior::ActivePid(Some(700)));
            let provider = SystemX11FocusProvider::for_socket_path(sock_direct);
            let focused = collect_user_intent_with_runtime(
                700,
                &enabled_cfg,
                &provider,
                |p| Some(fake_stat(p, 1, 2000)),
                |_| None,
            )
            .expect("focused features");
            handle_direct.join().unwrap();
            assert_eq!(focused.provenance.signals_checked, 1);
            assert_eq!(focused.provenance.signals_detected, 1);
            assert_eq!(focused.provenance.signals_unavailable, 0);
            assert!(focused.privacy_mode.editor_focus_collected);
            assert_eq!(
                focused.provenance.editor_focus_status,
                EditorFocusProbeStatus::CompletedPositive {
                    provider: "x11_net_wm_pid".to_string(),
                    match_kind: EditorFocusMatch::DirectPid,
                }
            );
            assert!(focused.user_intent_score >= 0.89);
            assert_eq!(
                *atoms_direct.lock().unwrap(),
                vec!["_NET_ACTIVE_WINDOW", "_NET_WM_PID"],
                "must never request window titles or unrelated atoms"
            );

            // B. Ancestor focused PID match (worker spawned under focused editor PID 600).
            let sock_anc = tmp.path().join("X_anc");
            let (_atoms_anc, handle_anc) =
                spawn_mock_x11_server(&sock_anc, MockX11Behavior::ActivePid(Some(600)));
            let provider = SystemX11FocusProvider::for_socket_path(sock_anc);
            let child = collect_user_intent_with_runtime(
                701,
                &enabled_cfg,
                &provider,
                |p| Some(fake_stat(p, 600, 2001)),
                |p| (p == 701).then_some(600),
            )
            .expect("ancestor focused features");
            handle_anc.join().unwrap();
            assert_eq!(child.provenance.signals_checked, 1);
            assert_eq!(
                child.provenance.editor_focus_status,
                EditorFocusProbeStatus::CompletedPositive {
                    provider: "x11_net_wm_pid".to_string(),
                    match_kind: EditorFocusMatch::AncestorWindowPid { ancestor_pid: 600 },
                }
            );

            // C. Unfocused process (active window belongs to unrelated PID 999).
            let sock_unfocused = tmp.path().join("X_unfocused");
            let (_atoms_u, handle_u) =
                spawn_mock_x11_server(&sock_unfocused, MockX11Behavior::ActivePid(Some(999)));
            let provider = SystemX11FocusProvider::for_socket_path(sock_unfocused);
            let unfocused = collect_user_intent_with_runtime(
                702,
                &enabled_cfg,
                &provider,
                |p| Some(fake_stat(p, 1, 2002)),
                |_| None,
            )
            .expect("unfocused features");
            handle_u.join().unwrap();
            assert_eq!(unfocused.provenance.signals_checked, 1);
            assert_eq!(unfocused.provenance.signals_detected, 0);
            assert_eq!(unfocused.provenance.signals_unavailable, 0);
            assert!(!unfocused.privacy_mode.editor_focus_collected);
            assert_eq!(
                unfocused.provenance.editor_focus_status,
                EditorFocusProbeStatus::CompletedNegative {
                    provider: "x11_net_wm_pid".to_string(),
                }
            );

            // D. X11 auth/access denial yields explicit Unavailable, 0 checked.
            let sock_denied = tmp.path().join("X_denied");
            let (_atoms_d, handle_d) =
                spawn_mock_x11_server(&sock_denied, MockX11Behavior::AuthDenied);
            let provider = SystemX11FocusProvider::for_socket_path(sock_denied);
            let denied = collect_user_intent_with_runtime(
                703,
                &enabled_cfg,
                &provider,
                |p| Some(fake_stat(p, 1, 2003)),
                |_| None,
            )
            .expect("denied features");
            handle_d.join().unwrap();
            assert_eq!(denied.provenance.signals_checked, 0);
            assert_eq!(denied.provenance.signals_unavailable, 1);
            assert!(matches!(
                denied.provenance.editor_focus_status,
                EditorFocusProbeStatus::Unavailable { ref reason, .. }
                if reason.contains("rejected") || reason.contains("access denied")
            ));

            // E. Active window missing `_NET_WM_PID` yields Unavailable, NOT CompletedNegative.
            let sock_missing = tmp.path().join("X_missing_pid");
            let (_atoms_m, handle_m) =
                spawn_mock_x11_server(&sock_missing, MockX11Behavior::MissingWmPid);
            let provider = SystemX11FocusProvider::for_socket_path(sock_missing);
            let missing = collect_user_intent_with_runtime(
                704,
                &enabled_cfg,
                &provider,
                |p| Some(fake_stat(p, 1, 2004)),
                |_| None,
            )
            .expect("missing pid features");
            handle_m.join().unwrap();
            assert_eq!(missing.provenance.signals_checked, 0);
            assert_eq!(missing.provenance.signals_unavailable, 1);
            assert!(matches!(
                missing.provenance.editor_focus_status,
                EditorFocusProbeStatus::Unavailable { ref reason, .. }
                if reason.contains("_NET_WM_PID")
            ));

            // F. Wayland-only session yields explicit unavailable reason.
            let wayland =
                SystemX11FocusProvider::with_session_env(None, Some("wayland-0".to_string()), None);
            let wl = collect_user_intent_with_runtime(
                705,
                &enabled_cfg,
                &wayland,
                |p| Some(fake_stat(p, 1, 2005)),
                |_| None,
            )
            .expect("wayland features");
            assert_eq!(wl.provenance.signals_checked, 0);
            assert_eq!(wl.provenance.signals_unavailable, 1);
            assert!(matches!(
                wl.provenance.editor_focus_status,
                EditorFocusProbeStatus::Unavailable {
                    provider: Some(ref p),
                    ref reason
                } if p == "wayland" && reason.contains("Wayland")
            ));
        }

        #[test]
        fn discards_stale_observation_when_incarnation_changes_during_focus_probe() {
            let calls = Arc::new(AtomicUsize::new(0));
            let stat_reads = Arc::new(AtomicUsize::new(0));
            let stat_reads_hook = Arc::clone(&stat_reads);
            let provider = StubFocusProvider {
                calls: Arc::clone(&calls),
                outcome: EditorFocusLookup::ActiveWindowOwner {
                    provider: "x11_net_wm_pid".to_string(),
                    owner_pid: Some(800),
                },
            };
            let enabled_cfg = editor_focus_only_config(true);

            // Second stat read sees a recycled PID with a newer starttime -> must discard!
            let stale = collect_user_intent_with_runtime(
                800,
                &enabled_cfg,
                &provider,
                |p| {
                    let n = stat_reads_hook.fetch_add(1, Ordering::SeqCst);
                    let starttime = if n == 0 { 1000 } else { 9999 };
                    Some(fake_stat(p, 1, starttime))
                },
                |_| None,
            );
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            assert!(
                stale.is_none(),
                "must discard focus observation when PID start time changes mid-collection"
            );

            // Unreachable/missing socket file fails cleanly as Unavailable without panicking.
            let tmp = tempfile::tempdir().expect("tempdir");
            let missing_sock = tmp.path().join("nonexistent-X0");
            let missing_provider = SystemX11FocusProvider::for_socket_path(missing_sock);
            let unreachable = collect_user_intent_with_runtime(
                801,
                &enabled_cfg,
                &missing_provider,
                |p| Some(fake_stat(p, 1, 5000)),
                |_| None,
            )
            .expect("unreachable socket still returns features with unavailable status");
            assert_eq!(unreachable.provenance.signals_checked, 0);
            assert_eq!(unreachable.provenance.signals_unavailable, 1);
        }
    }
}
