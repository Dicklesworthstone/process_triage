//! Respawn loop detection and event persistence.
//!
//! Detects repeated kill→respawn cycles for process identities across sessions
//! and provides planning adjustments: down-weight kill contribution for processes
//! that always respawn, and recommend supervisor-level actions instead.

use crate::collect::systemd::{OomdManager, SystemdServiceObservation, SystemdServiceObserver};
use crate::collect::ProcessRecord;
use crate::plan::PlanAction;
use crate::verify::{detect_respawn, SavedActionOutcome};
use chrono::{DateTime, Utc};
use pt_common::{IdentityQuality, ProcessIdentity};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

/// A record of a kill→respawn event for a process identity.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RespawnEvent {
    /// Fingerprint matching the process (e.g., command pattern hash).
    pub identity_key: String,
    /// Optional supervisor unit (e.g., systemd service name).
    pub supervisor_unit: Option<String>,
    /// Optional cgroup path.
    pub cgroup: Option<String>,
    /// Timestamp of the kill action (epoch seconds).
    pub kill_ts: f64,
    /// Timestamp when respawn was detected (epoch seconds).
    pub respawn_ts: f64,
    /// Delay between kill and respawn in seconds.
    pub respawn_delay_secs: f64,
    /// Session ID where the kill was issued.
    pub session_id: Option<String>,
}

/// Configuration for respawn loop detection.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RespawnLoopConfig {
    /// Minimum repeated respawns to declare a loop.
    pub min_respawns: usize,
    /// Maximum time window (seconds) within which respawns count as a loop.
    pub window_secs: f64,
    /// Maximum delay (seconds) between kill and respawn to consider as respawn.
    pub max_respawn_delay_secs: f64,
    /// Kill utility discount factor for respawning processes (0.0 to 1.0).
    /// Applied as: effective_kill_utility *= (1 - discount * loop_count / max_loops)
    pub kill_discount_factor: f64,
    /// Maximum loop count for discount saturation.
    pub max_loops_for_discount: usize,
}

impl Default for RespawnLoopConfig {
    fn default() -> Self {
        Self {
            min_respawns: 2,
            window_secs: 3600.0,
            max_respawn_delay_secs: 30.0,
            kill_discount_factor: 0.8,
            max_loops_for_discount: 5,
        }
    }
}

/// Summary of detected respawn loop for a process identity.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RespawnLoopDetection {
    /// Process identity key.
    pub identity_key: String,
    /// Number of kill→respawn cycles in the window.
    pub loop_count: usize,
    /// Whether this qualifies as a loop (count >= min_respawns).
    pub is_loop: bool,
    /// Average respawn delay (seconds).
    pub avg_respawn_delay_secs: f64,
    /// Recommended action.
    pub recommendation: RespawnRecommendation,
    /// Kill utility discount (0.0 = full discount, 1.0 = no discount).
    pub kill_utility_multiplier: f64,
}

/// Recommended action for a respawn loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RespawnRecommendation {
    /// Normal kill is fine (no loop detected).
    KillOk,
    /// Warn about respawn pattern but proceed with kill.
    WarnRespawn,
    /// Suggest supervisor stop instead of kill.
    SupervisorStop,
    /// Suggest disabling the supervisor unit entirely.
    SupervisorDisable,
}

impl std::fmt::Display for RespawnRecommendation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::KillOk => write!(f, "kill_ok"),
            Self::WarnRespawn => write!(f, "warn_respawn"),
            Self::SupervisorStop => write!(f, "supervisor_stop"),
            Self::SupervisorDisable => write!(f, "supervisor_disable"),
        }
    }
}

/// Tracks respawn events and detects loops.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RespawnTracker {
    /// All recorded respawn events, keyed by identity_key.
    events: HashMap<String, Vec<RespawnEvent>>,
}

impl RespawnTracker {
    pub fn new() -> Self {
        Self {
            events: HashMap::new(),
        }
    }

    /// Record a respawn event.
    pub fn record_event(&mut self, event: RespawnEvent) {
        self.events
            .entry(event.identity_key.clone())
            .or_default()
            .push(event);
    }

    /// Record a kill→respawn pair.
    pub fn record_respawn(
        &mut self,
        identity_key: String,
        supervisor_unit: Option<String>,
        cgroup: Option<String>,
        kill_ts: f64,
        respawn_ts: f64,
        session_id: Option<String>,
    ) {
        let delay = respawn_ts - kill_ts;
        self.record_event(RespawnEvent {
            identity_key,
            supervisor_unit,
            cgroup,
            kill_ts,
            respawn_ts,
            respawn_delay_secs: delay,
            session_id,
        });
    }

    /// Detect respawn loop for a given identity.
    pub fn detect_loop(
        &self,
        identity_key: &str,
        config: &RespawnLoopConfig,
        now: f64,
    ) -> RespawnLoopDetection {
        let events = match self
            .events
            .get(identity_key)
            .filter(|_| valid_loop_config(config) && now.is_finite())
        {
            Some(evts) => evts,
            None => {
                return RespawnLoopDetection {
                    identity_key: identity_key.to_string(),
                    loop_count: 0,
                    is_loop: false,
                    avg_respawn_delay_secs: 0.0,
                    recommendation: RespawnRecommendation::KillOk,
                    kill_utility_multiplier: 1.0,
                };
            }
        };

        // Filter events within the time window and with acceptable delay.
        let recent: Vec<&RespawnEvent> = events
            .iter()
            .filter(|e| {
                current_event(e, config, now)
                    && e.respawn_delay_secs <= config.max_respawn_delay_secs
            })
            .collect();

        let loop_count = recent.len();
        let is_loop = loop_count >= config.min_respawns;

        let avg_delay = if recent.is_empty() {
            0.0
        } else {
            recent.iter().map(|e| e.respawn_delay_secs).sum::<f64>() / recent.len() as f64
        };

        let has_supervisor = recent.iter().any(|e| {
            e.supervisor_unit
                .as_deref()
                .is_some_and(|unit| !unit.trim().is_empty())
        });

        let recommendation = if !is_loop {
            RespawnRecommendation::KillOk
        } else if loop_count >= config.max_loops_for_discount && has_supervisor {
            RespawnRecommendation::SupervisorDisable
        } else if has_supervisor {
            RespawnRecommendation::SupervisorStop
        } else {
            RespawnRecommendation::WarnRespawn
        };

        let discount = if is_loop {
            let ratio = (loop_count as f64 / config.max_loops_for_discount as f64).min(1.0);
            1.0 - config.kill_discount_factor * ratio
        } else {
            1.0
        };

        RespawnLoopDetection {
            identity_key: identity_key.to_string(),
            loop_count,
            is_loop,
            avg_respawn_delay_secs: avg_delay,
            recommendation,
            kill_utility_multiplier: discount,
        }
    }

    /// Get all identities with detected loops.
    pub fn all_loops(&self, config: &RespawnLoopConfig, now: f64) -> Vec<RespawnLoopDetection> {
        self.events
            .keys()
            .map(|key| self.detect_loop(key, config, now))
            .filter(|d| d.is_loop)
            .collect()
    }

    /// Number of tracked identities.
    pub fn identity_count(&self) -> usize {
        self.events.len()
    }

    /// Total event count.
    pub fn event_count(&self) -> usize {
        self.events.values().map(|v| v.len()).sum()
    }

    /// Prune events older than the window.
    pub fn prune(&mut self, config: &RespawnLoopConfig, now: f64) {
        for events in self.events.values_mut() {
            events.retain(|e| current_event(e, config, now));
        }
        self.events.retain(|_, v| !v.is_empty());
    }
}

fn valid_loop_config(config: &RespawnLoopConfig) -> bool {
    config.min_respawns > 0
        && config.max_loops_for_discount > 0
        && config.window_secs.is_finite()
        && config.window_secs > 0.0
        && config.max_respawn_delay_secs.is_finite()
        && config.max_respawn_delay_secs >= 0.0
        && config.kill_discount_factor.is_finite()
        && (0.0..=1.0).contains(&config.kill_discount_factor)
}

fn current_event(event: &RespawnEvent, config: &RespawnLoopConfig, now: f64) -> bool {
    valid_loop_config(config)
        && now.is_finite()
        && event.kill_ts.is_finite()
        && event.respawn_ts.is_finite()
        && event.respawn_delay_secs.is_finite()
        && event.kill_ts <= event.respawn_ts
        && event.respawn_ts <= now
        && event.respawn_delay_secs >= 0.0
        && ((event.respawn_ts - event.kill_ts) - event.respawn_delay_secs).abs() < 0.000_001
        && (now - event.kill_ts) <= config.window_secs
}

/// Apply respawn loop discount to a kill utility score.
pub fn discount_kill_utility(base_utility: f64, detection: &RespawnLoopDetection) -> f64 {
    base_utility * detection.kill_utility_multiplier
}

const HISTORY_FILE: &str = "respawn_history.json";
const HISTORY_SCHEMA_VERSION: u32 = 1;
const MAX_HISTORY_EVENTS: usize = 4096;
const MAX_EVENTS_PER_IDENTITY: usize = 64;
const MAX_HISTORY_BYTES: usize = 8 * 1024 * 1024;

/// A recognized session or shell occupying the verified parent position.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RespawnSpawnerRole {
    AgentSession { agent: String },
    Shell { shell: String },
}

impl RespawnSpawnerRole {
    pub(crate) fn from_command(command: &str) -> Option<Self> {
        let mut arguments = command.split_whitespace();
        let executable = Path::new(arguments.next()?);
        let program = executable.file_name()?.to_str()?;
        let shell = program.strip_prefix('-').unwrap_or(program);
        if matches!(shell, "sh" | "bash" | "dash" | "zsh" | "ksh" | "fish") {
            return Some(Self::Shell {
                shell: shell.to_string(),
            });
        }
        let agent = if matches!(program, "node" | "nodejs" | "bun") {
            let script = Path::new(arguments.next()?);
            [
                ("@openai/codex/bin/codex.js", "codex"),
                ("@anthropic-ai/claude-code/cli.js", "claude"),
                ("@google/gemini-cli/dist/index.js", "gemini"),
                ("@mariozechner/pi-coding-agent/dist/cli.js", "pi"),
            ]
            .into_iter()
            .find_map(|(entry, agent)| script.ends_with(entry).then_some(agent))?
        } else {
            // Agent names mentioned in a helper's filename or in its arguments
            // do not establish that the helper is an agent session.
            if !matches!(
                program,
                "claude"
                    | "codex"
                    | "cod"
                    | "cursor-agent"
                    | "agy"
                    | "gemini"
                    | "aider"
                    | "opencode"
                    | "goose"
                    | "amp"
                    | "crush"
                    | "qwen"
                    | "droid"
                    | "pi"
            ) {
                return None;
            }
            crate::collect::protected::agent_kind(program)?
        };
        Some(Self::AgentSession {
            agent: agent.to_string(),
        })
    }

    fn guidance(&self) -> String {
        match self {
            Self::AgentSession { agent } => format!(
                "Review the active task in the {agent} session and cancel the job there if it is obsolete."
            ),
            Self::Shell { shell } => format!(
                "Inspect the {shell} session or script for a retry loop before stopping another child."
            ),
        }
    }
}

/// A current, incarnation-bound explanation for repeated child replacement.
///
/// This is evidence for reviewing the spawner, never permission to kill it or
/// disable a service. Supervisor actions still require their own fresh binding.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RespawnLoopSummary {
    pub identity_key: String,
    pub uid: u32,
    pub command: String,
    pub parent: ProcessIdentity,
    pub parent_command: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_role: Option<RespawnSpawnerRole>,
    pub latest_replacement_pid: u32,
    pub last_observed_at: DateTime<Utc>,
    pub detection: RespawnLoopDetection,
    pub review_message: String,
    /// A freshly confirmed service containing this exact replacement. This
    /// observation and its review guidance never authorize a supervisor action.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub supervisor: Option<SystemdServiceObservation>,
}

impl RespawnLoopSummary {
    pub fn matches_review_spawner(&self, process: &ProcessRecord) -> bool {
        self.detection.is_loop
            && self.parent_role.is_some()
            && process.pid.0 > 1
            && !matches!(
                process.state,
                crate::collect::ProcessState::Dead
                    | crate::collect::ProcessState::Zombie
                    | crate::collect::ProcessState::Unknown
            )
            && process.matches_saved_identity(&self.parent)
            && process
                .cmd
                .split_whitespace()
                .eq(self.parent_command.split_whitespace())
    }
}

/// Result of persisting an observation. Replaying a saved execution returns
/// `inserted = false`, so callers can avoid emitting duplicate inbox items.
#[derive(Debug, Clone, Serialize)]
pub struct RecordedRespawn {
    pub inserted: bool,
    pub summary: RespawnLoopSummary,
}

#[derive(Debug, thiserror::Error)]
pub enum RespawnHistoryError {
    #[error("unable to resolve the process_triage data directory")]
    DataDirUnavailable,
    #[error("respawn history I/O at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid respawn history JSON at {path}: {source}")]
    Json {
        path: PathBuf,
        #[source]
        source: serde_json::Error,
    },
    #[error("invalid respawn history: {0}")]
    InvalidHistory(String),
    #[error("durable respawn history requires an operating-system file lock")]
    LockUnavailable,
}

/// Host-local history shared by apply, verify, and later planning sessions.
/// Reads observe an atomic file version. Writers lock a stable sibling inode,
/// reread and merge, then atomically replace the history while holding the lock.
/// One store (including its clones) shares one bounded service-observation
/// budget for an ingestion batch. A later CLI invocation creates a fresh store.
#[derive(Clone)]
pub struct RespawnHistoryStore {
    path: PathBuf,
    service_observer: std::sync::Arc<std::sync::Mutex<Option<SystemdServiceObserver>>>,
}

impl std::fmt::Debug for RespawnHistoryStore {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RespawnHistoryStore")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DurableRespawnEvent {
    attempt_id: String,
    identity_key: String,
    session_id: String,
    action_id: String,
    target: ProcessIdentity,
    command: String,
    parent: ProcessIdentity,
    parent_command: String,
    replacement: ProcessIdentity,
    executed_at: DateTime<Utc>,
    observed_at: DateTime<Utc>,
    respawn_delay_secs: f64,
    /// Another execution claimed the same killed or replacement incarnation.
    /// Retain the conflict across expiry and compaction of the other record.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    disputed: bool,
    #[serde(
        default,
        deserialize_with = "optional_supervisor_observation",
        skip_serializing_if = "Option::is_none"
    )]
    supervisor: Option<SystemdServiceObservation>,
}

/// Attribution is optional advice, not part of the verified kill/respawn fact.
/// Invalid optional metadata must not erase valid loop counts and discounts.
fn optional_supervisor_observation<'de, D>(
    deserializer: D,
) -> Result<Option<SystemdServiceObservation>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = serde_json::Value::deserialize(deserializer)?;
    Ok(serde_json::from_value(value).ok())
}

impl DurableRespawnEvent {
    fn same_replacement_edge(&self, other: &Self) -> bool {
        self.identity_key == other.identity_key
            && self.target.start_id == other.target.start_id
            && self.replacement.start_id == other.replacement.start_id
    }

    fn tracker_event(&self) -> RespawnEvent {
        let kill_ts = epoch_seconds(self.executed_at);
        RespawnEvent {
            identity_key: self.identity_key.clone(),
            supervisor_unit: self.supervisor.as_ref().map(|binding| binding.unit.clone()),
            cgroup: self
                .supervisor
                .as_ref()
                .map(|binding| binding.control_group.clone()),
            kill_ts,
            respawn_ts: kill_ts + self.respawn_delay_secs,
            respawn_delay_secs: self.respawn_delay_secs,
            session_id: Some(self.session_id.clone()),
        }
    }

    fn is_current(&self, now: DateTime<Utc>) -> bool {
        self.observed_at <= now
            && current_event(
                &self.tracker_event(),
                &RespawnLoopConfig::default(),
                epoch_seconds(now),
            )
    }

    fn valid(&self) -> bool {
        let config = RespawnLoopConfig::default();
        !self.session_id.trim().is_empty()
            && !self.action_id.trim().is_empty()
            && !self.command.is_empty()
            && normalize_command(&self.command) == self.command
            && full_identity_parts(&self.target).is_some()
            && full_identity_parts(&self.parent).is_some()
            && full_identity_parts(&self.replacement).is_some()
            && same_boot(&self.target, &self.parent)
            && same_boot(&self.target, &self.replacement)
            && self.target.uid == self.replacement.uid
            && self.target.pid != self.parent.pid
            && self.replacement.pid != self.parent.pid
            && self.target.start_id != self.replacement.start_id
            && self.attempt_id
                == attempt_key(
                    &self.session_id,
                    &self.action_id,
                    self.executed_at,
                    &self.target,
                )
            && self.identity_key
                == respawn_identity_key(self.target.uid, &self.command, &self.parent)
            && self.respawn_delay_secs > 0.0
            && self.respawn_delay_secs <= config.max_respawn_delay_secs
            && current_event(
                &self.tracker_event(),
                &config,
                epoch_seconds(self.observed_at),
            )
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct RespawnHistoryFile {
    schema_version: u32,
    events: Vec<DurableRespawnEvent>,
}

impl Default for RespawnHistoryFile {
    fn default() -> Self {
        Self {
            schema_version: HISTORY_SCHEMA_VERSION,
            events: Vec::new(),
        }
    }
}

impl RespawnHistoryFile {
    /// Separate target and replacement maps allow genuine chains A→B→C.
    /// A→B plus A→C, or A→C plus B→C, cannot establish two distinct
    /// replacements. Old histories can already contain either conflict.
    fn mark_disputed_births(&mut self) {
        fn claim<'a>(
            owners: &mut HashMap<&'a str, Option<(&'a str, &'a str)>>,
            birth: &'a str,
            counterpart: &'a str,
            lineage: &'a str,
            disputed: bool,
        ) {
            let evidence = (!disputed).then_some((counterpart, lineage));
            let owner = owners.entry(birth).or_insert(evidence);
            if *owner != evidence {
                *owner = None;
            }
        }
        let mut targets = HashMap::new();
        let mut replacements = HashMap::new();
        for event in &self.events {
            let target = event.target.start_id.0.as_str();
            let replacement = event.replacement.start_id.0.as_str();
            claim(
                &mut targets,
                target,
                replacement,
                &event.identity_key,
                event.disputed,
            );
            claim(
                &mut replacements,
                replacement,
                target,
                &event.identity_key,
                event.disputed,
            );
        }
        let disputed: Vec<bool> = self
            .events
            .iter()
            .map(|event| {
                targets[event.target.start_id.0.as_str()].is_none()
                    || replacements[event.replacement.start_id.0.as_str()].is_none()
            })
            .collect();
        for (event, disputed) in self.events.iter_mut().zip(disputed) {
            event.disputed |= disputed;
        }
    }
}

/// One read of the shared history, indexed for a whole process census. Loading
/// this snapshot does not write files or acquire an execution lock.
#[derive(Debug, Clone, Default)]
pub struct RespawnHistorySnapshot {
    events: HashMap<String, Vec<DurableRespawnEvent>>,
    // Saved attribution alone cannot justify current service-specific advice.
    supervisors: HashMap<String, SystemdServiceObservation>,
}

impl RespawnHistorySnapshot {
    fn from_history(history: RespawnHistoryFile) -> Self {
        let mut snapshot = Self::default();
        for event in history.events.into_iter().filter(|e| !e.disputed) {
            snapshot
                .events
                .entry(event.identity_key.clone())
                .or_default()
                .push(event);
        }
        snapshot
    }

    fn refresh_supervisors(
        &mut self,
        now: DateTime<Utc>,
        mut observe: impl FnMut(&ProcessIdentity) -> Option<SystemdServiceObservation>,
    ) {
        self.supervisors.clear();
        let mut latest: Vec<_> = self
            .events
            .iter()
            .filter_map(|(key, events)| {
                let event = events
                    .iter()
                    .filter(|event| event.is_current(now))
                    .max_by_key(|event| (event.executed_at, event.observed_at))?;
                Some((key, event))
            })
            .collect();
        latest.sort_by(|(left_key, left), (right_key, right)| {
            (right.executed_at, right.observed_at, right_key).cmp(&(
                left.executed_at,
                left.observed_at,
                left_key,
            ))
        });
        // Most recent loops first; a corrupt or huge history cannot create an
        // unbounded procfs walk. The collector also shares a two-second budget
        // and at most eight manager queries across this entire snapshot.
        for (key, event) in latest.into_iter().take(32) {
            let Some(saved) = &event.supervisor else {
                continue;
            };
            if let Some(current) = observe(&event.replacement)
                .filter(|current| current == saved && current.is_valid_for(&event.replacement))
            {
                self.supervisors.insert(key.clone(), current);
            }
        }
    }

    pub fn event_count(&self) -> usize {
        self.events.values().map(Vec::len).sum()
    }

    pub fn identity_count(&self) -> usize {
        self.events.len()
    }

    /// Join verified replacement history to a live launcher, even after its
    /// replacement child exits. The census index excludes duplicate PIDs.
    pub fn review_spawners<'a>(
        &self,
        now: DateTime<Utc>,
        lookup: impl Fn(u32) -> Option<&'a ProcessRecord>,
    ) -> Vec<RespawnLoopSummary> {
        let mut reviews = Vec::new();
        for (key, events) in &self.events {
            let Some(first) = events.first() else {
                continue;
            };
            let Some(parent) = lookup(first.parent.pid.0) else {
                continue;
            };
            if !parent.matches_saved_identity(&first.parent) {
                continue;
            }
            if let Some(summary) = self
                .summarize(key, now, Some(&parent.cmd), None)
                .filter(|summary| summary.matches_review_spawner(parent))
            {
                reviews.push(summary);
            }
        }
        reviews.sort_by(|a, b| {
            a.parent
                .pid
                .0
                .cmp(&b.parent.pid.0)
                .then_with(|| b.detection.loop_count.cmp(&a.detection.loop_count))
                .then_with(|| a.identity_key.cmp(&b.identity_key))
        });
        reviews
    }

    pub fn for_process(
        &self,
        process: &ProcessRecord,
        current: &[ProcessRecord],
        now: DateTime<Utc>,
    ) -> Option<RespawnLoopSummary> {
        self.for_process_with_parent(process, unique_process(process.ppid.0, current), now)
    }

    /// Use a caller's census index to avoid searching the full population for
    /// every candidate. A missing parent or reused PID cannot inherit history.
    pub fn for_process_with_parent(
        &self,
        process: &ProcessRecord,
        parent: Option<&ProcessRecord>,
        now: DateTime<Utc>,
    ) -> Option<RespawnLoopSummary> {
        self.for_process_with_parent_and_check(process, parent, now, |binding| {
            binding.matches_live_process()
        })
    }

    fn for_process_with_parent_and_check(
        &self,
        process: &ProcessRecord,
        parent: Option<&ProcessRecord>,
        now: DateTime<Utc>,
        current_binding: impl FnOnce(&SystemdServiceObservation) -> bool,
    ) -> Option<RespawnLoopSummary> {
        let parent = parent?;
        if process.ppid != parent.pid || process.state.is_zombie() || parent.state.is_zombie() {
            return None;
        }
        let parent_identity = full_process_identity(parent)?;
        let child_identity = full_process_identity(process)?;
        if !same_boot(&child_identity, &parent_identity) {
            return None;
        }
        let command = normalize_command(&process.cmd);
        let key = respawn_identity_key(process.uid, &command, &parent_identity);
        let supervisor = self
            .supervisors
            .get(&key)
            .filter(|binding| binding.is_valid_for(&child_identity) && current_binding(binding));
        self.summarize(&key, now, Some(&parent.cmd), supervisor)
    }

    fn summarize(
        &self,
        key: &str,
        now: DateTime<Utc>,
        parent_command: Option<&str>,
        supervisor: Option<&SystemdServiceObservation>,
    ) -> Option<RespawnLoopSummary> {
        let events = self.events.get(key)?;
        let config = RespawnLoopConfig::default();
        let latest = events
            .iter()
            .filter(|event| event.is_current(now))
            .max_by_key(|event| (event.executed_at, event.observed_at))?;
        // Attribute a loop to one service only when multiple verified events
        // observed that same manager/unit/placement and the latest replacement
        // still has its recorded invocation. Older or missing bindings do not
        // inherit a newly observed service name.
        let supervisor = supervisor.filter(|current| {
            latest.supervisor.as_ref() == Some(*current)
                && events
                    .iter()
                    .filter(|event| event.is_current(now))
                    .filter(|event| {
                        event.supervisor.as_ref().is_some_and(|saved| {
                            saved.manager == current.manager
                                && saved.unit == current.unit
                                && saved.control_group == current.control_group
                        })
                    })
                    .count()
                    >= config.min_respawns
        });
        let mut tracker = RespawnTracker::new();
        for event in events.iter().filter(|event| event.is_current(now)) {
            let mut tracked = event.tracker_event();
            if supervisor.is_none() {
                tracked.supervisor_unit = None;
                tracked.cgroup = None;
            }
            tracker.record_event(tracked);
        }
        let mut detection = tracker.detect_loop(key, &config, epoch_seconds(now));
        if detection.loop_count == 0 {
            return None;
        }
        let parent_command = normalize_command(parent_command.unwrap_or(&latest.parent_command));
        // exec preserves the parent's PID and birth. Require the same command
        // throughout this series before directing review to its current job.
        let parent_role = RespawnSpawnerRole::from_command(&parent_command).filter(|_| {
            events
                .iter()
                .filter(|event| event.is_current(now))
                .all(|event| event.parent_command == parent_command)
        });
        let mut review_message = format!(
            "Spawner PID {} ({:?}) has replaced {:?} after {} verified kill(s). Review this spawner and its supervisor before repeating a child kill; no parent action has been authorized.",
            latest.parent.pid.0, parent_command, latest.command, detection.loop_count,
        );
        if let Some(role) = &parent_role {
            review_message.push(' ');
            review_message.push_str(&role.guidance());
        }
        if let Some(binding) = supervisor {
            // Respawn count alone does not establish that disabling a service
            // is appropriate. Offer a bounded review of stopping it instead.
            if detection.recommendation == RespawnRecommendation::SupervisorDisable {
                detection.recommendation = RespawnRecommendation::SupervisorStop;
            }
            let manager = match binding.manager {
                OomdManager::System => "the system manager".to_string(),
                OomdManager::User { uid } => format!("the user manager for UID {uid}"),
            };
            review_message.push_str(&format!(
                " The replacement is currently observed in service {:?} under {manager}. Review this unit and its dependents before considering `{}`; stopping affects the whole unit. No supervisor action is authorized or executed.",
                binding.unit, binding.stop_command_for_review(),
            ));
        }
        Some(RespawnLoopSummary {
            identity_key: key.to_string(),
            uid: latest.target.uid,
            command: latest.command.clone(),
            parent: latest.parent.clone(),
            parent_command,
            parent_role,
            latest_replacement_pid: latest.replacement.pid.0,
            last_observed_at: events
                .iter()
                .filter(|event| event.is_current(now))
                .map(|event| event.observed_at)
                .max()?,
            detection,
            review_message,
            supervisor: supervisor.cloned(),
        })
    }
}

impl RespawnHistoryStore {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            service_observer: std::sync::Arc::new(std::sync::Mutex::new(None)),
        }
    }

    fn observe_service(&self, target: &ProcessIdentity) -> Option<SystemdServiceObservation> {
        let mut observer = self.service_observer.lock().ok()?;
        observer
            .get_or_insert_with(|| SystemdServiceObserver::new(std::time::Duration::from_secs(2)))
            .observe(target)
    }

    pub fn from_data_dir(data_dir: &Path) -> Self {
        Self::new(data_dir.join(HISTORY_FILE))
    }

    /// Match the session and inbox data-directory resolution order.
    pub fn from_env() -> Result<Self, RespawnHistoryError> {
        let data_dir = if let Ok(dir) = std::env::var("PROCESS_TRIAGE_DATA") {
            PathBuf::from(dir)
        } else if let Ok(dir) = std::env::var("XDG_DATA_HOME") {
            PathBuf::from(dir).join("process_triage")
        } else {
            dirs::data_dir()
                .ok_or(RespawnHistoryError::DataDirUnavailable)?
                .join("process_triage")
        };
        Ok(Self::from_data_dir(&data_dir))
    }

    pub fn load(&self, now: DateTime<Utc>) -> Result<RespawnHistorySnapshot, RespawnHistoryError> {
        let mut history = self.read_history()?;
        self.prune_history(&mut history, now)?;
        let mut snapshot = RespawnHistorySnapshot::from_history(history);
        if snapshot
            .events
            .values()
            .flatten()
            .any(|event| event.supervisor.is_some())
        {
            let mut observer = SystemdServiceObserver::new(std::time::Duration::from_secs(2));
            snapshot.refresh_supervisors(now, |target| observer.observe(target));
        }
        Ok(snapshot)
    }

    /// Learn only from the shared verifier's positive replacement match, plus a
    /// full, live parent incarnation. The attempt key includes session, action,
    /// execution timestamp, and target incarnation: apply and verify can safely
    /// replay the same successful execution without manufacturing another loop.
    pub fn ingest_verified_respawn(
        &self,
        action: &PlanAction,
        execution: &SavedActionOutcome,
        current: &[ProcessRecord],
        session_id: &str,
        observed_at: DateTime<Utc>,
    ) -> Result<Option<RecordedRespawn>, RespawnHistoryError> {
        self.ingest_verified_respawn_with(
            action,
            execution,
            current,
            session_id,
            observed_at,
            |target| self.observe_service(target),
        )
    }

    fn ingest_verified_respawn_with(
        &self,
        action: &PlanAction,
        execution: &SavedActionOutcome,
        current: &[ProcessRecord],
        session_id: &str,
        observed_at: DateTime<Utc>,
        observe: impl FnOnce(&ProcessIdentity) -> Option<SystemdServiceObservation>,
    ) -> Result<Option<RecordedRespawn>, RespawnHistoryError> {
        let Some(mut event) =
            verified_respawn_event(action, execution, current, session_id, observed_at)
        else {
            return Ok(None);
        };
        event.supervisor =
            observe(&event.replacement).filter(|binding| binding.is_valid_for(&event.replacement));
        let supervisor = event.supervisor.clone();
        let _lock = HistoryLock::acquire(&self.path)?;
        let mut history = self.read_history()?;
        self.prune_history(&mut history, observed_at)?;
        let key = event.identity_key.clone();
        let parent_command = event.parent_command.clone();
        let inserted = if let Some(saved) = history
            .events
            .iter()
            .find(|saved| saved.same_replacement_edge(&event))
        {
            if saved.disputed {
                return Ok(None);
            }
            false
        } else {
            let replacement = event.replacement.start_id.clone();
            let target = event.target.start_id.clone();
            history.events.push(event);
            self.prune_history(&mut history, observed_at)?;
            self.write_history(&history)?;
            if !history.events.iter().any(|saved| {
                saved.target.start_id == target
                    && saved.replacement.start_id == replacement
                    && saved.identity_key == key
                    && !saved.disputed
            }) {
                return Ok(None);
            }
            true
        };
        let snapshot = RespawnHistorySnapshot::from_history(history);
        Ok(snapshot
            .summarize(
                &key,
                observed_at,
                Some(&parent_command),
                supervisor.as_ref(),
            )
            .map(|summary| RecordedRespawn { inserted, summary }))
    }

    fn read_history(&self) -> Result<RespawnHistoryFile, RespawnHistoryError> {
        let mut options = OpenOptions::new();
        options.read(true);
        history_file_options(&mut options);
        let file = match options.open(&self.path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(RespawnHistoryFile::default());
            }
            Err(source) => return Err(history_io(&self.path, source)),
        };
        if !file
            .metadata()
            .map_err(|source| history_io(&self.path, source))?
            .is_file()
        {
            return Err(RespawnHistoryError::InvalidHistory(
                "history must be a regular file".to_string(),
            ));
        }
        let mut bytes = Vec::new();
        file.take(MAX_HISTORY_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|source| history_io(&self.path, source))?;
        if bytes.len() > MAX_HISTORY_BYTES {
            return Err(RespawnHistoryError::InvalidHistory(
                "history exceeds its size bound".to_string(),
            ));
        }
        let mut history: RespawnHistoryFile =
            serde_json::from_slice(&bytes).map_err(|source| RespawnHistoryError::Json {
                path: self.path.clone(),
                source,
            })?;
        for event in &mut history.events {
            if event
                .supervisor
                .as_ref()
                .is_some_and(|binding| !binding.is_valid_for(&event.replacement))
            {
                event.supervisor = None;
            }
        }
        if history.schema_version != HISTORY_SCHEMA_VERSION
            || history.events.iter().any(|event| !event.valid())
        {
            return Err(RespawnHistoryError::InvalidHistory(
                "unsupported schema or inconsistent execution/parent evidence".to_string(),
            ));
        }
        Ok(history)
    }

    fn prune_history(
        &self,
        history: &mut RespawnHistoryFile,
        now: DateTime<Utc>,
    ) -> Result<(), RespawnHistoryError> {
        history.events.retain(|event| event.is_current(now));
        history.mark_disputed_births();
        history.events.sort_by(|left, right| {
            (right.executed_at, right.observed_at, &right.attempt_id).cmp(&(
                left.executed_at,
                left.observed_at,
                &left.attempt_id,
            ))
        });
        let mut edges = HashSet::new();
        let mut counts: HashMap<String, usize> = HashMap::new();
        let mut retained = Vec::new();
        // Leave space for the schema envelope and array punctuation.
        let mut total_bytes = 128usize;
        for event in history.events.drain(..) {
            if retained.len() >= MAX_HISTORY_EVENTS {
                break;
            }
            if !edges.insert((
                event.target.start_id.clone(),
                event.replacement.start_id.clone(),
                event.identity_key.clone(),
            )) {
                continue;
            }
            let count = counts.entry(event.identity_key.clone()).or_default();
            if *count >= MAX_EVENTS_PER_IDENTITY {
                continue;
            }
            let bytes = serde_json::to_vec(&event).map_err(|source| RespawnHistoryError::Json {
                path: self.path.clone(),
                source,
            })?;
            if total_bytes.saturating_add(bytes.len() + 1) > MAX_HISTORY_BYTES {
                continue;
            }
            total_bytes += bytes.len() + 1;
            *count += 1;
            retained.push(event);
        }
        history.events = retained;
        Ok(())
    }

    fn write_history(&self, history: &RespawnHistoryFile) -> Result<(), RespawnHistoryError> {
        let temporary = history_sibling(
            &self.path,
            &format!(".{}.{}.tmp", std::process::id(), uuid::Uuid::new_v4()),
        );
        let bytes = serde_json::to_vec(history).map_err(|source| RespawnHistoryError::Json {
            path: self.path.clone(),
            source,
        })?;
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        history_file_options(&mut options);
        let mut file = options
            .open(&temporary)
            .map_err(|source| history_io(&temporary, source))?;
        file.write_all(&bytes)
            .and_then(|()| file.sync_all())
            .map_err(|source| history_io(&temporary, source))?;
        fs::rename(&temporary, &self.path).map_err(|source| history_io(&self.path, source))?;
        #[cfg(unix)]
        {
            let parent = history_parent(&self.path);
            File::open(parent)
                .and_then(|directory| directory.sync_all())
                .map_err(|source| history_io(parent, source))?;
        }
        Ok(())
    }
}

fn verified_respawn_event(
    action: &PlanAction,
    execution: &SavedActionOutcome,
    current: &[ProcessRecord],
    session_id: &str,
    observed_at: DateTime<Utc>,
) -> Option<DurableRespawnEvent> {
    let parent_identity = execution.parent_identity.as_ref()?;
    full_identity_parts(parent_identity)?;
    full_identity_parts(&action.target)?;
    full_identity_parts(execution.target.as_ref()?)?;
    let parent = unique_process(parent_identity.pid.0, current)?;
    let detected = detect_respawn(action, execution, current)?;
    let replacement = unique_process(detected.pid, current)?;
    if replacement.start_time_unix > observed_at.timestamp() {
        return None;
    }
    let executed_at = execution.executed_at?;
    let command = normalize_command(execution.command.as_deref()?);
    let delay = replacement_delay(execution, replacement)?;
    let event = DurableRespawnEvent {
        attempt_id: attempt_key(session_id, &action.action_id, executed_at, &action.target),
        identity_key: respawn_identity_key(action.target.uid, &command, parent_identity),
        session_id: session_id.to_string(),
        action_id: action.action_id.clone(),
        target: action.target.clone(),
        command,
        parent: parent_identity.clone(),
        parent_command: normalize_command(&parent.cmd),
        replacement: full_process_identity(replacement)?,
        executed_at,
        observed_at,
        respawn_delay_secs: delay,
        disputed: false,
        supervisor: None,
    };
    (event.valid() && event.is_current(observed_at)).then_some(event)
}

pub(crate) fn replacement_delay(
    execution: &SavedActionOutcome,
    replacement: &ProcessRecord,
) -> Option<f64> {
    if let Some(clock) = &execution.execution_clock {
        let (boot, ticks) = start_parts(&replacement.start_id.0, replacement.pid.0)?;
        if boot != clock.boot_id {
            return None;
        }
        #[cfg(unix)]
        {
            // SAFETY: sysconf reads the host's clock-tick rate without modifying state.
            let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
            if hz <= 0 {
                return None;
            }
            return Some(ticks.checked_sub(clock.ticks)? as f64 / hz as f64);
        }
        #[cfg(not(unix))]
        {
            let _ = ticks;
            return None;
        }
    }
    let at = execution.executed_at?;
    Some(
        replacement.start_time_unix.checked_sub(at.timestamp())? as f64
            - f64::from(at.timestamp_subsec_nanos()) / 1_000_000_000.0,
    )
}

fn epoch_seconds(at: DateTime<Utc>) -> f64 {
    at.timestamp() as f64 + f64::from(at.timestamp_subsec_nanos()) / 1_000_000_000.0
}

fn normalize_command(command: &str) -> String {
    command.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn unique_process(pid: u32, current: &[ProcessRecord]) -> Option<&ProcessRecord> {
    let mut matches = current.iter().filter(|process| process.pid.0 == pid);
    let process = matches.next()?;
    matches.next().is_none().then_some(process)
}

fn start_parts(start_id: &str, pid: u32) -> Option<(&str, u64)> {
    let mut parts = start_id.split(':');
    let boot = parts.next()?;
    let start = parts.next()?.parse::<u64>().ok()?;
    let recorded_pid = parts.next()?.parse::<u32>().ok()?;
    (parts.next().is_none()
        && !boot.is_empty()
        && !matches!(boot, "unknown" | "synthetic")
        && start > 0
        && pid > 0
        && recorded_pid == pid)
        .then_some((boot, start))
}

fn full_identity_parts(identity: &ProcessIdentity) -> Option<(&str, u64)> {
    (identity.quality == IdentityQuality::Full)
        .then(|| start_parts(&identity.start_id.0, identity.pid.0))?
}

fn full_process_identity(process: &ProcessRecord) -> Option<ProcessIdentity> {
    start_parts(&process.start_id.0, process.pid.0)?;
    Some(ProcessIdentity::full(
        process.pid.0,
        process.start_id.clone(),
        process.uid,
        process.pgid,
        process.sid,
        IdentityQuality::Full,
    ))
}

fn same_boot(left: &ProcessIdentity, right: &ProcessIdentity) -> bool {
    full_identity_parts(left)
        .zip(full_identity_parts(right))
        .is_some_and(|((left_boot, _), (right_boot, _))| left_boot == right_boot)
}

fn hash_field(hash: &mut Sha256, value: &str) {
    hash.update((value.len() as u64).to_le_bytes());
    hash.update(value.as_bytes());
}

fn hash_identity(hash: &mut Sha256, identity: &ProcessIdentity) {
    hash.update(identity.pid.0.to_le_bytes());
    hash.update(identity.uid.to_le_bytes());
    hash_field(hash, &identity.start_id.0);
}

fn respawn_identity_key(uid: u32, command: &str, parent: &ProcessIdentity) -> String {
    let mut hash = Sha256::new();
    hash.update(b"process_triage.respawn.identity.v1");
    hash.update(uid.to_le_bytes());
    hash_field(&mut hash, command);
    hash_identity(&mut hash, parent);
    hex::encode(hash.finalize())
}

fn attempt_key(
    session_id: &str,
    action_id: &str,
    executed_at: DateTime<Utc>,
    target: &ProcessIdentity,
) -> String {
    let mut hash = Sha256::new();
    hash.update(b"process_triage.respawn.attempt.v1");
    hash_field(&mut hash, session_id);
    hash_field(&mut hash, action_id);
    hash.update(executed_at.timestamp().to_le_bytes());
    hash.update(executed_at.timestamp_subsec_nanos().to_le_bytes());
    hash_identity(&mut hash, target);
    hex::encode(hash.finalize())
}

fn history_io(path: &Path, source: std::io::Error) -> RespawnHistoryError {
    RespawnHistoryError::Io {
        path: path.to_path_buf(),
        source,
    }
}

fn history_parent(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

fn history_sibling(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(suffix);
    path.with_file_name(name)
}

fn history_file_options(options: &mut OpenOptions) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    #[cfg(not(unix))]
    let _ = options;
}

struct HistoryLock {
    _file: File,
}

impl HistoryLock {
    fn acquire(path: &Path) -> Result<Self, RespawnHistoryError> {
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            let parent = history_parent(path);
            fs::create_dir_all(parent).map_err(|source| history_io(parent, source))?;
            let lock_path = history_sibling(path, ".lock");
            let mut options = OpenOptions::new();
            options.create(true).truncate(false).write(true);
            history_file_options(&mut options);
            let file = options
                .open(&lock_path)
                .map_err(|source| history_io(&lock_path, source))?;
            if !file
                .metadata()
                .map_err(|source| history_io(&lock_path, source))?
                .is_file()
            {
                return Err(RespawnHistoryError::InvalidHistory(
                    "history lock must be a regular file".to_string(),
                ));
            }
            loop {
                // SAFETY: the guard owns this descriptor; closing it releases
                // the advisory lock even when a subsequent write fails.
                if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } == 0 {
                    break;
                }
                let source = std::io::Error::last_os_error();
                if source.kind() != std::io::ErrorKind::Interrupted {
                    return Err(history_io(&lock_path, source));
                }
            }
            Ok(Self { _file: file })
        }
        #[cfg(not(unix))]
        {
            let _ = path;
            Err(RespawnHistoryError::LockUnavailable)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_tracker_with_respawns(n: usize, delay: f64) -> (RespawnTracker, f64) {
        let mut tracker = RespawnTracker::new();
        let base_ts = 1000.0;
        for i in 0..n {
            let kill_ts = base_ts + i as f64 * 60.0;
            tracker.record_respawn(
                "nginx".to_string(),
                Some("nginx.service".to_string()),
                None,
                kill_ts,
                kill_ts + delay,
                Some("pt-session-1".to_string()),
            );
        }
        let now = base_ts + n as f64 * 60.0;
        (tracker, now)
    }

    #[test]
    fn test_no_events() {
        let tracker = RespawnTracker::new();
        let config = RespawnLoopConfig::default();
        let det = tracker.detect_loop("unknown", &config, 1000.0);
        assert!(!det.is_loop);
        assert_eq!(det.loop_count, 0);
        assert_eq!(det.recommendation, RespawnRecommendation::KillOk);
        assert_eq!(det.kill_utility_multiplier, 1.0);
    }

    #[test]
    fn test_single_respawn_no_loop() {
        let (tracker, now) = make_tracker_with_respawns(1, 2.0);
        let config = RespawnLoopConfig::default();
        let det = tracker.detect_loop("nginx", &config, now);
        assert!(!det.is_loop);
        assert_eq!(det.loop_count, 1);
        assert_eq!(det.recommendation, RespawnRecommendation::KillOk);
    }

    #[test]
    fn test_detects_loop() {
        let (tracker, now) = make_tracker_with_respawns(3, 2.0);
        let config = RespawnLoopConfig::default();
        let det = tracker.detect_loop("nginx", &config, now);
        assert!(det.is_loop);
        assert_eq!(det.loop_count, 3);
        assert_eq!(det.recommendation, RespawnRecommendation::SupervisorStop);
        assert!(det.kill_utility_multiplier < 1.0);
    }

    #[test]
    fn test_supervisor_disable_at_max() {
        let (tracker, now) = make_tracker_with_respawns(5, 2.0);
        let config = RespawnLoopConfig::default();
        let det = tracker.detect_loop("nginx", &config, now);
        assert!(det.is_loop);
        assert_eq!(det.recommendation, RespawnRecommendation::SupervisorDisable);
        // At max loops, discount should be at maximum.
        let expected = 1.0 - 0.8; // kill_discount_factor
        assert!((det.kill_utility_multiplier - expected).abs() < 0.01);
    }

    #[test]
    fn test_warn_without_supervisor() {
        let mut tracker = RespawnTracker::new();
        for i in 0..3 {
            tracker.record_respawn(
                "rogue_process".to_string(),
                None, // No supervisor
                None,
                1000.0 + i as f64 * 60.0,
                1002.0 + i as f64 * 60.0,
                None,
            );
        }
        let config = RespawnLoopConfig::default();
        let det = tracker.detect_loop("rogue_process", &config, 1200.0);
        assert!(det.is_loop);
        assert_eq!(det.recommendation, RespawnRecommendation::WarnRespawn);
    }

    #[test]
    fn test_slow_respawn_ignored() {
        let (tracker, now) = make_tracker_with_respawns(3, 60.0); // 60s delay
        let config = RespawnLoopConfig {
            max_respawn_delay_secs: 30.0,
            ..Default::default()
        };
        let det = tracker.detect_loop("nginx", &config, now);
        assert!(!det.is_loop); // Delays too long
        assert_eq!(det.loop_count, 0);
    }

    #[test]
    fn test_old_events_outside_window() {
        let mut tracker = RespawnTracker::new();
        // Events from long ago.
        for i in 0..5 {
            tracker.record_respawn(
                "old_proc".to_string(),
                Some("old.service".to_string()),
                None,
                100.0 + i as f64 * 60.0,
                102.0 + i as f64 * 60.0,
                None,
            );
        }
        let config = RespawnLoopConfig {
            window_secs: 3600.0,
            ..Default::default()
        };
        let det = tracker.detect_loop("old_proc", &config, 100000.0);
        assert!(!det.is_loop); // All events outside window.
    }

    #[test]
    fn test_prune_removes_old() {
        let (mut tracker, _) = make_tracker_with_respawns(5, 2.0);
        assert_eq!(tracker.event_count(), 5);
        let config = RespawnLoopConfig {
            window_secs: 60.0,
            ..Default::default()
        };
        tracker.prune(&config, 100000.0);
        assert_eq!(tracker.event_count(), 0);
        assert_eq!(tracker.identity_count(), 0);
    }

    #[test]
    fn test_discount_kill_utility() {
        let det = RespawnLoopDetection {
            identity_key: "test".to_string(),
            loop_count: 3,
            is_loop: true,
            avg_respawn_delay_secs: 2.0,
            recommendation: RespawnRecommendation::SupervisorStop,
            kill_utility_multiplier: 0.52,
        };
        let discounted = discount_kill_utility(100.0, &det);
        assert!((discounted - 52.0).abs() < 0.1);
    }

    #[test]
    fn test_all_loops() {
        let mut tracker = RespawnTracker::new();
        // nginx loops
        for i in 0..3 {
            tracker.record_respawn(
                "nginx".to_string(),
                Some("nginx.service".to_string()),
                None,
                1000.0 + i as f64 * 60.0,
                1002.0 + i as f64 * 60.0,
                None,
            );
        }
        // single event for redis (no loop)
        tracker.record_respawn(
            "redis".to_string(),
            Some("redis.service".to_string()),
            None,
            1000.0,
            1002.0,
            None,
        );
        let config = RespawnLoopConfig::default();
        let loops = tracker.all_loops(&config, 1200.0);
        assert_eq!(loops.len(), 1);
        assert_eq!(loops[0].identity_key, "nginx");
    }

    #[test]
    fn test_avg_delay() {
        let mut tracker = RespawnTracker::new();
        tracker.record_respawn("svc".to_string(), None, None, 100.0, 102.0, None);
        tracker.record_respawn("svc".to_string(), None, None, 200.0, 206.0, None);
        let config = RespawnLoopConfig::default();
        let det = tracker.detect_loop("svc", &config, 300.0);
        assert!((det.avg_respawn_delay_secs - 4.0).abs() < 0.01); // (2+6)/2
    }

    #[test]
    fn invalid_or_future_events_do_not_create_a_loop() {
        let mut tracker = RespawnTracker::new();
        for (kill, replacement) in [
            (1001.0, 1002.0),
            (999.0, 1001.0),
            (900.0, 899.0),
            (f64::NAN, 950.0),
            (950.0, f64::INFINITY),
        ] {
            tracker.record_respawn("svc".to_string(), None, None, kill, replacement, None);
        }
        let config = RespawnLoopConfig::default();
        let detection = tracker.detect_loop("svc", &config, 1000.0);
        assert_eq!(detection.loop_count, 0);
        assert!(!detection.is_loop);
        assert_eq!(detection.kill_utility_multiplier, 1.0);
        tracker.prune(&config, 1000.0);
        assert_eq!(tracker.event_count(), 0);
    }

    #[test]
    fn stale_supervisor_evidence_does_not_escalate_current_events() {
        let mut tracker = RespawnTracker::new();
        tracker.record_respawn(
            "svc".to_string(),
            Some("old.service".to_string()),
            None,
            10.0,
            11.0,
            None,
        );
        tracker.record_respawn("svc".to_string(), None, None, 4000.0, 4001.0, None);
        tracker.record_respawn("svc".to_string(), None, None, 4100.0, 4101.0, None);
        let detection = tracker.detect_loop("svc", &RespawnLoopConfig::default(), 4200.0);
        assert_eq!(detection.loop_count, 2);
        assert_eq!(detection.recommendation, RespawnRecommendation::WarnRespawn);
    }

    #[test]
    fn invalid_discount_config_never_generates_nan_or_invented_loops() {
        let (tracker, now) = make_tracker_with_respawns(3, 2.0);
        for config in [
            RespawnLoopConfig {
                min_respawns: 0,
                ..Default::default()
            },
            RespawnLoopConfig {
                max_loops_for_discount: 0,
                ..Default::default()
            },
            RespawnLoopConfig {
                window_secs: f64::INFINITY,
                ..Default::default()
            },
            RespawnLoopConfig {
                kill_discount_factor: 1.5,
                ..Default::default()
            },
        ] {
            let detection = tracker.detect_loop("nginx", &config, now);
            assert!(!detection.is_loop);
            assert_eq!(detection.kill_utility_multiplier, 1.0);
        }
    }

    #[cfg(unix)]
    mod persistence {
        use super::*;
        use crate::collect::ProcessState;
        use crate::decision::Action;
        use crate::verify::ExecutionClock;
        use pt_common::{ProcessId, StartId};
        use std::sync::{Arc, Barrier};
        use std::time::Duration;

        fn at(seconds: i64) -> DateTime<Utc> {
            DateTime::from_timestamp(seconds, 0).unwrap()
        }

        fn clock_hz() -> u64 {
            // SAFETY: sysconf only reads the host clock configuration.
            u64::try_from(unsafe { libc::sysconf(libc::_SC_CLK_TCK) }).unwrap()
        }

        fn process(pid: u32, parent: u32, command: &str, started: i64) -> ProcessRecord {
            ProcessRecord {
                pid: ProcessId(pid),
                ppid: ProcessId(parent),
                uid: 1000,
                user: "fixture".to_string(),
                pgid: Some(10),
                sid: Some(10),
                start_id: StartId::from_linux("boot", started as u64 * clock_hz(), pid),
                comm: command.split_whitespace().next().unwrap_or("").to_string(),
                cmd: command.to_string(),
                state: ProcessState::Sleeping,
                cpu_percent: 0.0,
                rss_bytes: 0,
                vsz_bytes: 0,
                tty: None,
                start_time_unix: started,
                elapsed: Duration::from_secs(1),
                source: "respawn history fixture".to_string(),
                container_info: None,
            }
        }

        // These are canonical execution/census fixtures, not live signal proof.
        fn fixture(
            attempt: u32,
        ) -> (
            PlanAction,
            SavedActionOutcome,
            Vec<ProcessRecord>,
            DateTime<Utc>,
        ) {
            let pid = 100 + attempt * 2;
            let killed_at = 1000 + i64::from(attempt) * 2;
            let target = process(pid, 10, "sleep 1000", killed_at - 1);
            let parent = process(10, 1, "bash respawner.sh", 1);
            let replacement = process(pid + 1, 10, " sleep   1000 ", killed_at + 1);
            let action: PlanAction = serde_json::from_value(serde_json::json!({
                "action_id": format!("kill-{attempt}"),
                "target": full_process_identity(&target).unwrap(),
                "action": "kill",
                "order": 0,
                "stage": 0,
                "timeouts": {"preflight_ms": 2000, "execute_ms": 10000, "verify_ms": 5000},
                "pre_checks": [],
                "rationale": {},
                "on_success": [],
                "on_failure": [],
                "blocked": false,
            }))
            .unwrap();
            let execution = SavedActionOutcome {
                action_id: action.action_id.clone(),
                pid,
                status: "success".to_string(),
                action: Some(Action::Kill),
                target: Some(action.target.clone()),
                original_zombie_target: None,
                command: Some(target.cmd),
                parent_pid: Some(10),
                parent_identity: full_process_identity(&parent),
                executed_at: Some(at(killed_at)),
                execution_clock: Some(ExecutionClock {
                    boot_id: "boot".to_string(),
                    ticks: killed_at as u64 * clock_hz(),
                    pid_namespace: None,
                }),
                time_ms: Some(50),
                supervisor_restart: None,
                preview: None,
                control_started: None,
                delivery: Default::default(),
            };
            (
                action,
                execution,
                vec![replacement, parent],
                at(killed_at + 2),
            )
        }

        fn service(target: &ProcessIdentity, attempt: u32) -> SystemdServiceObservation {
            SystemdServiceObservation {
                target: target.clone(),
                manager: OomdManager::User { uid: target.uid },
                unit: "worker.service".into(),
                control_group: format!(
                    "/user.slice/user-{}.slice/user@{}.service/app.slice/worker.service",
                    target.uid, target.uid,
                ),
                invocation_id: format!("{:032x}", attempt + 1),
            }
        }

        #[test]
        fn next_plan_reviews_only_the_live_spawning_shell_or_agent() {
            for (command, role) in [
                (
                    "bash respawner.sh",
                    Some(RespawnSpawnerRole::Shell {
                        shell: "bash".into(),
                    }),
                ),
                (
                    "/opt/bin/codex exec task",
                    Some(RespawnSpawnerRole::AgentSession {
                        agent: "codex".into(),
                    }),
                ),
                (
                    "/usr/bin/node /opt/@anthropic-ai/claude-code/cli.js task",
                    Some(RespawnSpawnerRole::AgentSession {
                        agent: "claude".into(),
                    }),
                ),
                ("worker --agent codex", None),
                ("codex-helper", None),
            ] {
                let dir = tempfile::tempdir().unwrap();
                let store = RespawnHistoryStore::from_data_dir(dir.path());
                for attempt in 0..2 {
                    let (action, execution, mut current, now) = fixture(attempt);
                    current[1].cmd = command.to_string();
                    store
                        .ingest_verified_respawn_with(
                            &action,
                            &execution,
                            &current,
                            "test",
                            now,
                            |_| None,
                        )
                        .unwrap()
                        .unwrap();
                    let snapshot =
                        RespawnHistorySnapshot::from_history(store.read_history().unwrap());
                    let parent = &current[1];
                    // Only the parent survives to the next census.
                    let reviews = snapshot
                        .review_spawners(now, |pid| (pid == parent.pid.0).then_some(parent));
                    if attempt == 0 || role.is_none() {
                        assert!(reviews.is_empty(), "{command}");
                        continue;
                    }
                    assert_eq!(reviews.len(), 1);
                    assert_eq!(reviews[0].parent_role, role);
                    assert_eq!(reviews[0].parent, parent.identity());
                    assert_eq!(reviews[0].command, "sleep 1000");
                    assert_eq!(reviews[0].detection.loop_count, 2);
                    assert!(snapshot.review_spawners(now, |_| None).is_empty());
                    assert!(snapshot
                        .review_spawners(at(8000), |_| Some(parent))
                        .is_empty());
                    let mut changed = parent.clone();
                    changed.cmd.push_str(" other-job");
                    assert!(snapshot.review_spawners(now, |_| Some(&changed)).is_empty());
                    changed = parent.clone();
                    changed.start_id = StartId::from_linux("boot", 2 * clock_hz(), parent.pid.0);
                    assert!(snapshot.review_spawners(now, |_| Some(&changed)).is_empty());
                    changed = parent.clone();
                    changed.state = ProcessState::Unknown;
                    assert!(snapshot.review_spawners(now, |_| Some(&changed)).is_empty());
                }
            }
        }

        #[test]
        fn observed_service_respawns_produce_review_only_advice_across_sessions() {
            let dir = tempfile::tempdir().unwrap();
            let store = RespawnHistoryStore::from_data_dir(dir.path());
            for attempt in 0..6 {
                let (action, execution, current, observed) = fixture(attempt);
                let recorded = store
                    .ingest_verified_respawn_with(
                        &action,
                        &execution,
                        &current,
                        "service-session",
                        observed,
                        |target| Some(service(target, attempt)),
                    )
                    .unwrap()
                    .unwrap();
                if attempt == 0 {
                    assert!(recorded.summary.supervisor.is_none());
                    continue;
                }
                assert_eq!(
                    recorded.summary.detection.recommendation,
                    RespawnRecommendation::SupervisorStop
                );
                assert!(recorded
                    .summary
                    .review_message
                    .contains("systemctl --user stop -- worker.service"));
                assert!(recorded
                    .summary
                    .review_message
                    .contains("No supervisor action is authorized or executed"));
                assert!(!recorded.summary.review_message.contains("disable"));
                assert_eq!(
                    recorded.summary.supervisor.as_ref().unwrap().target,
                    current[0].identity()
                );

                let mut snapshot =
                    RespawnHistorySnapshot::from_history(store.read_history().unwrap());
                let binding = service(&current[0].identity(), attempt);
                snapshot.refresh_supervisors(observed, |target| {
                    assert_eq!(target, &binding.target);
                    Some(binding.clone())
                });
                let next_plan = snapshot
                    .for_process_with_parent_and_check(
                        &current[0],
                        Some(&current[1]),
                        observed,
                        |_| true,
                    )
                    .unwrap();
                assert_eq!(
                    next_plan.detection.recommendation,
                    RespawnRecommendation::SupervisorStop
                );
                assert_eq!(next_plan.detection.loop_count, attempt as usize + 1);
                assert_eq!(
                    next_plan.detection.kill_utility_multiplier,
                    recorded.summary.detection.kill_utility_multiplier
                );

                let replay = store
                    .ingest_verified_respawn_with(
                        &action,
                        &execution,
                        &current,
                        "service-session",
                        observed,
                        |target| Some(service(target, attempt)),
                    )
                    .unwrap()
                    .unwrap();
                assert!(!replay.inserted);
                assert_eq!(replay.summary.detection.loop_count, attempt as usize + 1);
            }
        }

        #[test]
        fn changed_or_missing_service_binding_keeps_generic_warning_and_discount() {
            let dir = tempfile::tempdir().unwrap();
            let store = RespawnHistoryStore::from_data_dir(dir.path());
            for attempt in 0..2 {
                let (action, execution, current, observed) = fixture(attempt);
                store
                    .ingest_verified_respawn_with(
                        &action,
                        &execution,
                        &current,
                        "service-session",
                        observed,
                        |target| Some(service(target, attempt)),
                    )
                    .unwrap();
            }
            let (_, _, current, observed) = fixture(1);
            for change in [
                "missing",
                "invocation",
                "unit",
                "manager",
                "owner",
                "birth",
                "moved_after_load",
            ] {
                let mut snapshot =
                    RespawnHistorySnapshot::from_history(store.read_history().unwrap());
                snapshot.refresh_supervisors(observed, |target| {
                    let mut binding = service(target, 1);
                    match change {
                        "missing" => return None,
                        "invocation" => binding.invocation_id = "f".repeat(32),
                        "unit" => {
                            binding.unit = "other.service".into();
                            binding.control_group = binding
                                .control_group
                                .replace("worker.service", "other.service");
                        }
                        "manager" => {
                            binding.manager = OomdManager::System;
                            binding.control_group = "/system.slice/worker.service".into();
                        }
                        "owner" => binding.target.uid += 1,
                        "birth" => {
                            binding.target.start_id =
                                StartId::from_linux("other-boot", 1, target.pid.0)
                        }
                        _ => {}
                    }
                    Some(binding)
                });
                let summary = snapshot
                    .for_process_with_parent_and_check(
                        &current[0],
                        Some(&current[1]),
                        observed,
                        |_| change != "moved_after_load",
                    )
                    .unwrap();
                assert!(summary.supervisor.is_none(), "{change}");
                assert_eq!(
                    summary.detection.recommendation,
                    RespawnRecommendation::WarnRespawn,
                    "{change}"
                );
                assert_eq!(summary.detection.loop_count, 2);
                assert!((summary.detection.kill_utility_multiplier - 0.68).abs() < 1e-12);
                assert!(!summary.review_message.contains("systemctl"), "{change}");
            }
        }

        #[test]
        fn older_service_binding_does_not_fill_in_an_unobserved_latest_respawn() {
            let dir = tempfile::tempdir().unwrap();
            let store = RespawnHistoryStore::from_data_dir(dir.path());
            for attempt in 0..3 {
                let (action, execution, current, observed) = fixture(attempt);
                let recorded = store
                    .ingest_verified_respawn_with(
                        &action,
                        &execution,
                        &current,
                        "service-session",
                        observed,
                        |target| (attempt < 2).then(|| service(target, attempt)),
                    )
                    .unwrap()
                    .unwrap();
                if attempt == 2 {
                    assert!(recorded.summary.supervisor.is_none());
                    assert_eq!(
                        recorded.summary.detection.recommendation,
                        RespawnRecommendation::WarnRespawn
                    );
                }
            }
            let (_, _, current, observed) = fixture(2);
            let mut snapshot = RespawnHistorySnapshot::from_history(store.read_history().unwrap());
            snapshot.refresh_supervisors(observed, |_| {
                panic!("latest event has no supervisor to refresh")
            });
            let summary = snapshot
                .for_process_with_parent_and_check(&current[0], Some(&current[1]), observed, |_| {
                    panic!("no current binding")
                })
                .unwrap();
            assert!(summary.supervisor.is_none());
            assert_eq!(summary.detection.loop_count, 3);
        }

        #[test]
        fn legacy_respawn_history_loads_without_service_observations_or_queries() {
            let dir = tempfile::tempdir().unwrap();
            let store = RespawnHistoryStore::from_data_dir(dir.path());
            for attempt in 0..2 {
                let (action, execution, current, observed) = fixture(attempt);
                store
                    .ingest_verified_respawn_with(
                        &action,
                        &execution,
                        &current,
                        "legacy-session",
                        observed,
                        |_| None,
                    )
                    .unwrap();
            }
            let raw = fs::read_to_string(&store.path).unwrap();
            assert!(!raw.contains("supervisor"));
            let (_, _, current, observed) = fixture(1);
            let snapshot = store.load(observed).unwrap();
            let summary = snapshot
                .for_process_with_parent(&current[0], Some(&current[1]), observed)
                .unwrap();
            assert_eq!(
                summary.detection.recommendation,
                RespawnRecommendation::WarnRespawn
            );
            assert_eq!(summary.detection.loop_count, 2);
            assert!(summary.supervisor.is_none());
        }

        #[test]
        fn invalid_optional_service_advice_preserves_verified_respawn_history() {
            let dir = tempfile::tempdir().unwrap();
            let store = RespawnHistoryStore::from_data_dir(dir.path());
            for attempt in 0..2 {
                let (action, execution, current, observed) = fixture(attempt);
                store
                    .ingest_verified_respawn_with(
                        &action,
                        &execution,
                        &current,
                        "service-session",
                        observed,
                        |target| Some(service(target, attempt)),
                    )
                    .unwrap();
            }
            let original: serde_json::Value =
                serde_json::from_slice(&fs::read(&store.path).unwrap()).unwrap();
            let (_, _, current, observed) = fixture(1);
            for change in [
                "missing_fields",
                "wrong_shape",
                "manager",
                "invocation",
                "replacement",
            ] {
                let mut value = original.clone();
                for event in value["events"].as_array_mut().unwrap() {
                    let binding = &mut event["supervisor"];
                    match change {
                        "missing_fields" => {
                            binding.as_object_mut().unwrap().remove("unit");
                        }
                        "wrong_shape" => *binding = serde_json::json!("unavailable"),
                        "manager" => binding["manager"] = serde_json::json!({"kind":"other"}),
                        "invocation" => binding["invocation_id"] = serde_json::json!("bad"),
                        "replacement" => binding["target"]["pid"] = serde_json::json!(999),
                        _ => unreachable!(),
                    }
                }
                fs::write(&store.path, serde_json::to_vec(&value).unwrap()).unwrap();
                let snapshot = store.load(observed).unwrap();
                assert_eq!(snapshot.event_count(), 2, "{change}");
                let summary = snapshot
                    .for_process_with_parent(&current[0], Some(&current[1]), observed)
                    .unwrap();
                assert!(summary.supervisor.is_none(), "{change}");
                assert_eq!(
                    summary.detection.recommendation,
                    RespawnRecommendation::WarnRespawn,
                    "{change}"
                );
                assert!((summary.detection.kill_utility_multiplier - 0.68).abs() < 1e-12);
            }
            // Core execution evidence remains strict, even when attribution is optional.
            let mut invalid_execution = original;
            invalid_execution["events"][0]["attempt_id"] = serde_json::json!("unbound");
            fs::write(&store.path, serde_json::to_vec(&invalid_execution).unwrap()).unwrap();
            assert!(matches!(
                store.load(observed),
                Err(RespawnHistoryError::InvalidHistory(_))
            ));
        }

        #[test]
        fn changed_service_on_duplicate_observation_cannot_rewrite_recorded_attribution() {
            let dir = tempfile::tempdir().unwrap();
            let store = RespawnHistoryStore::from_data_dir(dir.path());
            for attempt in 0..2 {
                let (action, execution, current, observed) = fixture(attempt);
                store
                    .ingest_verified_respawn_with(
                        &action,
                        &execution,
                        &current,
                        "service-session",
                        observed,
                        |target| Some(service(target, attempt)),
                    )
                    .unwrap();
            }
            let before = fs::read(&store.path).unwrap();
            let (action, execution, current, observed) = fixture(1);
            let replay = store
                .ingest_verified_respawn_with(
                    &action,
                    &execution,
                    &current,
                    "service-session",
                    observed,
                    |target| Some(service(target, 99)),
                )
                .unwrap()
                .unwrap();
            assert!(!replay.inserted);
            assert_eq!(fs::read(&store.path).unwrap(), before);
            assert!(replay.summary.supervisor.is_none());
            assert_eq!(
                replay.summary.detection.recommendation,
                RespawnRecommendation::WarnRespawn
            );
        }

        #[test]
        fn persistence_survives_sessions_and_deduplicates_apply_verify_replay() {
            let dir = tempfile::tempdir().unwrap();
            let store = RespawnHistoryStore::from_data_dir(dir.path());
            assert_eq!(store.load(at(1000)).unwrap().event_count(), 0);
            assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
            let (action, execution, current, observed) = fixture(0);
            let first = store
                .ingest_verified_respawn(&action, &execution, &current, "session-a", observed)
                .unwrap()
                .unwrap();
            assert!(first.inserted);
            assert_eq!(first.summary.detection.loop_count, 1);
            assert!(!first.summary.detection.is_loop);
            let replay = RespawnHistoryStore::from_data_dir(dir.path())
                .ingest_verified_respawn(&action, &execution, &current, "session-a", at(1100))
                .unwrap()
                .unwrap();
            assert!(!replay.inserted);
            assert_eq!(replay.summary.detection.loop_count, 1);
            assert_eq!(replay.summary.last_observed_at, observed);

            let (action, execution, current, _) = fixture(1);
            let second = RespawnHistoryStore::from_data_dir(dir.path())
                .ingest_verified_respawn(&action, &execution, &current, "session-b", at(1101))
                .unwrap()
                .unwrap();
            assert!(second.inserted);
            assert!(second.summary.detection.is_loop);
            assert_eq!(second.summary.detection.loop_count, 2);
            assert!((second.summary.detection.kill_utility_multiplier - 0.68).abs() < 0.000_001);
            assert!(second.summary.review_message.contains("Spawner PID 10"));
            assert!(second.summary.review_message.contains("bash respawner.sh"));
            assert_eq!(second.summary.parent.start_id, current[1].start_id);

            let snapshot = RespawnHistoryStore::from_data_dir(dir.path())
                .load(at(1101))
                .unwrap();
            let summary = snapshot
                .for_process(&current[0], &current, at(1101))
                .unwrap();
            assert_eq!(snapshot.event_count(), 2);
            assert_eq!(snapshot.identity_count(), 1);
            let json = serde_json::to_value(&summary).unwrap();
            assert_eq!(json["detection"]["loop_count"], 2);
            assert_eq!(json["parent"]["pid"], 10);
            assert_eq!(json["latest_replacement_pid"], current[0].pid.0);
        }

        #[test]
        fn cross_session_replays_and_conflicting_births_never_form_a_loop() {
            let dir = tempfile::tempdir().unwrap();
            let store = RespawnHistoryStore::from_data_dir(dir.path());
            let (a, first, _, _) = fixture(0);
            let (b, second, current, observed) = fixture(1);
            let ingest = |action, execution, session| {
                store
                    .ingest_verified_respawn_with(
                        action,
                        execution,
                        &current,
                        session,
                        observed,
                        |_| None,
                    )
                    .unwrap()
            };
            // Both successful kill attempts occurred before this single birth.
            let original = ingest(&a, &first, "first-session").unwrap();
            assert!(original.inserted);
            let same = ingest(&a, &first, "copied-session").unwrap();
            assert!(!same.inserted);
            assert_eq!(same.summary.detection.loop_count, 1);
            assert!(ingest(&b, &second, "different-kill").is_none());
            assert!(ingest(&a, &first, "first-session").is_none());
            assert_eq!(store.load(observed).unwrap().event_count(), 0);
            // The first attempt expires ahead of the second. The remaining
            // disputed record cannot become a confirmed respawn by itself.
            assert_eq!(store.load(at(4601)).unwrap().event_count(), 0);
            let historical = store.read_history().unwrap();
            assert_eq!(historical.events.len(), 2);
            assert!(historical.events.iter().all(|event| event.disputed));

            let (c, third, next, next_time) = fixture(2);
            let fresh = store
                .ingest_verified_respawn_with(&c, &third, &next, "independent", next_time, |_| None)
                .unwrap()
                .unwrap();
            assert_eq!(fresh.summary.detection.loop_count, 1);
            assert!(!fresh.summary.detection.is_loop);
        }

        #[test]
        fn later_verify_of_one_attempt_with_a_different_birth_disputes_both_edges() {
            let dir = tempfile::tempdir().unwrap();
            let store = RespawnHistoryStore::from_data_dir(dir.path());
            let (action, execution, current, observed) = fixture(0);
            let ingest = |census: &[ProcessRecord], observed| {
                store
                    .ingest_verified_respawn_with(
                        &action,
                        &execution,
                        census,
                        "same-session",
                        observed,
                        |_| None,
                    )
                    .unwrap()
            };
            assert!(ingest(&current, observed).unwrap().inserted);
            let (_, _, later, later_time) = fixture(1);
            assert!(ingest(&later, later_time).is_none());
            let history = store.read_history().unwrap();
            assert_eq!(history.events.len(), 2);
            assert_eq!(history.events[0].attempt_id, history.events[1].attempt_id);
            assert!(history.events.iter().all(|event| event.disputed));
            assert_eq!(store.load(later_time).unwrap().event_count(), 0);
            assert!(ingest(&current, later_time).is_none());
        }

        #[test]
        fn next_plan_requires_the_same_owner_command_and_parent_incarnation() {
            let dir = tempfile::tempdir().unwrap();
            let store = RespawnHistoryStore::from_data_dir(dir.path());
            let (action, execution, current, observed) = fixture(0);
            store
                .ingest_verified_respawn(&action, &execution, &current, "session", observed)
                .unwrap()
                .unwrap();
            let snapshot = store.load(observed).unwrap();
            assert!(snapshot
                .for_process_with_parent(&current[0], Some(&current[1]), observed)
                .is_some());
            assert!(snapshot
                .for_process_with_parent(&current[0], None, observed)
                .is_none());
            for change in [
                "parent_pid",
                "parent_birth",
                "parent_uid",
                "boot",
                "child_uid",
                "command",
            ] {
                let mut child = current[0].clone();
                let mut parent = current[1].clone();
                match change {
                    "parent_pid" => {
                        parent.pid = ProcessId(11);
                        parent.start_id = StartId::from_linux("boot", clock_hz(), 11);
                        child.ppid = parent.pid;
                    }
                    "parent_birth" => {
                        parent.start_id = StartId::from_linux("boot", 2 * clock_hz(), 10)
                    }
                    "parent_uid" => parent.uid = 1001,
                    "boot" => {
                        parent.start_id = StartId::from_linux("another-boot", clock_hz(), 10);
                        child.start_id =
                            StartId::from_linux("another-boot", 1001 * clock_hz(), child.pid.0);
                    }
                    "child_uid" => child.uid = 1001,
                    "command" => child.cmd = "sleep 10000".to_string(),
                    _ => unreachable!(),
                }
                assert!(
                    snapshot
                        .for_process_with_parent(&child, Some(&parent), observed)
                        .is_none(),
                    "{change}"
                );
            }
            let mut child = current[0].clone();
            child.pid = ProcessId(999);
            child.start_id = StartId::from_linux("boot", 1001 * clock_hz(), 999);
            child.cmd = "\tsleep\t1000\n".to_string();
            assert!(snapshot
                .for_process_with_parent(&child, Some(&current[1]), observed)
                .is_some());
        }

        #[test]
        fn incomplete_or_unbound_execution_evidence_never_creates_history() {
            let dir = tempfile::tempdir().unwrap();
            let store = RespawnHistoryStore::from_data_dir(dir.path());
            for change in [
                "missing_parent",
                "weak_parent",
                "synthetic_parent",
                "parent_reused",
                "parent_missing",
                "parent_zombie",
                "failed",
                "not_kill",
                "blocked",
                "wrong_parent",
                "original_alive",
                "duplicate_parent",
                "future",
                "preexisting",
                "different_command",
            ] {
                let (mut action, mut execution, mut current, mut observed) = fixture(0);
                match change {
                    "missing_parent" => execution.parent_identity = None,
                    "weak_parent" => {
                        execution.parent_identity.as_mut().unwrap().quality =
                            IdentityQuality::NoBootId
                    }
                    "synthetic_parent" => {
                        let start = StartId::from_linux("synthetic", clock_hz(), 10);
                        execution.parent_identity.as_mut().unwrap().start_id = start.clone();
                        current[1].start_id = start;
                    }
                    "parent_reused" => {
                        current[1].start_id = StartId::from_linux("boot", 2 * clock_hz(), 10)
                    }
                    "parent_missing" => current.truncate(1),
                    "parent_zombie" => current[1].state = ProcessState::Zombie,
                    "failed" => execution.status = "failed".to_string(),
                    "not_kill" => {
                        action.action = Action::Pause;
                        execution.action = Some(Action::Pause);
                    }
                    "blocked" => action.blocked = true,
                    "wrong_parent" => current[0].ppid = ProcessId(11),
                    "original_alive" => {
                        current.push(process(action.target.pid.0, 10, "sleep 1000", 999))
                    }
                    "duplicate_parent" => current.push(current[1].clone()),
                    "future" => observed = at(999),
                    "preexisting" => {
                        current[0].start_id =
                            StartId::from_linux("boot", 1000 * clock_hz(), current[0].pid.0)
                    }
                    "different_command" => current[0].cmd = "sleep 10000".to_string(),
                    _ => unreachable!(),
                }
                assert!(
                    store
                        .ingest_verified_respawn(&action, &execution, &current, "session", observed)
                        .unwrap()
                        .is_none(),
                    "{change}"
                );
            }
            assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
        }

        #[test]
        fn replacement_birth_controls_delay_even_when_verification_is_late() {
            let dir = tempfile::tempdir().unwrap();
            let store = RespawnHistoryStore::from_data_dir(dir.path());
            let (action, execution, mut current, _) = fixture(0);
            let record = store
                .ingest_verified_respawn(&action, &execution, &current, "late-verify", at(1200))
                .unwrap()
                .unwrap();
            assert_eq!(record.summary.detection.avg_respawn_delay_secs, 1.0);

            // Linux birth ticks can establish a replacement within the same
            // wall-clock second; whole-second timestamps must not round it away.
            let same_second_dir = tempfile::tempdir().unwrap();
            let same_second = RespawnHistoryStore::from_data_dir(same_second_dir.path());
            current[0].start_time_unix = 1000;
            current[0].start_id =
                StartId::from_linux("boot", 1000 * clock_hz() + 1, current[0].pid.0);
            let record = same_second
                .ingest_verified_respawn(&action, &execution, &current, "same-second", at(1002))
                .unwrap()
                .unwrap();
            assert!(
                (record.summary.detection.avg_respawn_delay_secs - 1.0 / clock_hz() as f64).abs()
                    < 0.000_001
            );

            let boundary_dir = tempfile::tempdir().unwrap();
            let boundary = RespawnHistoryStore::from_data_dir(boundary_dir.path());
            current[0].start_time_unix = 1030;
            current[0].start_id = StartId::from_linux("boot", 1030 * clock_hz(), current[0].pid.0);
            assert!(boundary
                .ingest_verified_respawn(&action, &execution, &current, "boundary", at(1031))
                .unwrap()
                .is_some());
            current[0].start_time_unix = 1031;
            current[0].start_id = StartId::from_linux("boot", 1031 * clock_hz(), current[0].pid.0);
            assert!(boundary
                .ingest_verified_respawn(&action, &execution, &current, "too-slow", at(1032))
                .unwrap()
                .is_none());
        }

        #[test]
        fn concurrent_writers_merge_distinct_attempts_and_deduplicate_replays() {
            let dir = tempfile::tempdir().unwrap();
            let store = RespawnHistoryStore::from_data_dir(dir.path());
            let barrier = Arc::new(Barrier::new(8));
            let workers: Vec<_> = (0..8)
                .map(|index| {
                    let store = store.clone();
                    let barrier = Arc::clone(&barrier);
                    std::thread::spawn(move || {
                        let (action, execution, current, _) = fixture(index / 2);
                        barrier.wait();
                        store
                            .ingest_verified_respawn(
                                &action,
                                &execution,
                                &current,
                                "concurrent",
                                at(1100),
                            )
                            .unwrap()
                            .unwrap()
                            .inserted
                    })
                })
                .collect();
            let inserted = workers
                .into_iter()
                .map(|worker| worker.join().unwrap())
                .filter(|inserted| *inserted)
                .count();
            assert_eq!(inserted, 4);
            let snapshot = store.load(at(1100)).unwrap();
            assert_eq!(snapshot.event_count(), 4);
            let (_, _, current, _) = fixture(3);
            let summary = snapshot
                .for_process(&current[0], &current, at(1100))
                .unwrap();
            assert_eq!(summary.detection.loop_count, 4);
            assert!((summary.detection.kill_utility_multiplier - 0.36).abs() < 0.000_001);
        }

        #[test]
        fn corrupt_history_is_reported_and_never_replaced_by_new_learning() {
            let dir = tempfile::tempdir().unwrap();
            let store = RespawnHistoryStore::from_data_dir(dir.path());
            let invalid = b"{truncated history";
            fs::write(&store.path, invalid).unwrap();
            assert!(store.load(at(1002)).is_err());
            let (action, execution, current, observed) = fixture(0);
            assert!(store
                .ingest_verified_respawn(&action, &execution, &current, "session", observed)
                .is_err());
            assert_eq!(fs::read(&store.path).unwrap(), invalid);

            let event =
                verified_respawn_event(&action, &execution, &current, "session", observed).unwrap();
            let mut history = RespawnHistoryFile {
                schema_version: HISTORY_SCHEMA_VERSION,
                events: vec![event],
            };
            history.events[0].parent.start_id = StartId::from_linux("boot", 999, 10);
            let inconsistent = serde_json::to_vec(&history).unwrap();
            fs::write(&store.path, &inconsistent).unwrap();
            assert!(matches!(
                store.load(observed),
                Err(RespawnHistoryError::InvalidHistory(_))
            ));
            assert!(store
                .ingest_verified_respawn(&action, &execution, &current, "session", observed)
                .is_err());
            assert_eq!(fs::read(&store.path).unwrap(), inconsistent);
        }

        #[test]
        fn retention_and_capacity_bounds_preserve_recent_distinct_attempts() {
            let dir = tempfile::tempdir().unwrap();
            let store = RespawnHistoryStore::from_data_dir(dir.path());
            let (action, execution, current, observed) = fixture(0);
            store
                .ingest_verified_respawn(&action, &execution, &current, "first", observed)
                .unwrap()
                .unwrap();
            assert_eq!(store.load(at(4600)).unwrap().event_count(), 1);
            assert_eq!(store.load(at(4601)).unwrap().event_count(), 0);
            assert_eq!(store.load(at(999)).unwrap().event_count(), 0);

            let mut history = RespawnHistoryFile::default();
            for index in 0..MAX_EVENTS_PER_IDENTITY + 3 {
                let (action, execution, current, observed) = fixture(index as u32);
                history.events.push(
                    verified_respawn_event(&action, &execution, &current, "capacity", observed)
                        .unwrap(),
                );
            }
            let (_, _, current, observed) = fixture(MAX_EVENTS_PER_IDENTITY as u32 + 2);
            store.prune_history(&mut history, observed).unwrap();
            assert_eq!(history.events.len(), MAX_EVENTS_PER_IDENTITY);
            store.write_history(&history).unwrap();
            let loaded = store.load(observed).unwrap();
            assert_eq!(loaded.event_count(), MAX_EVENTS_PER_IDENTITY);
            assert!(fs::metadata(&store.path).unwrap().len() <= MAX_HISTORY_BYTES as u64);
            let summary = loaded.for_process(&current[0], &current, observed).unwrap();
            assert!((summary.detection.kill_utility_multiplier - 0.2).abs() < 0.000_001);
        }
    }
}
