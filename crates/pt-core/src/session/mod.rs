//! Session persistence and resumability primitives.
//!
//! This module implements the core pieces of the session model from
//! `specs/session-model.md`:
//! - Resolve session root dir via XDG + env overrides
//! - Create/open session directories
//! - Persist `manifest.json` + `context.json` + optional `capabilities.json`
//! - Update session state history in an append-only manner
//!
//! NOTE: Higher-level commands (agent plan/apply/verify, etc.) build on these
//! primitives. This module intentionally avoids any TUI assumptions.

pub mod compare;
pub mod diff;
#[cfg(test)]
mod diff_tests;
pub mod fleet;
pub mod lifecycle;
pub mod resume;
#[cfg(test)]
mod resume_tests;
pub mod snapshot_persist;
pub mod typestate;
pub mod verify;

use chrono::{DateTime, Duration, Utc};
use pt_common::{schema::SCHEMA_VERSION, ProcessId, SessionId, StartId};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use thiserror::Error;

const ENV_DATA_DIR: &str = "PROCESS_TRIAGE_DATA";

const DIR_NAME: &str = "process_triage";
const SESSIONS_DIR_NAME: &str = "sessions";

const MANIFEST_FILE: &str = "manifest.json";
const CONTEXT_FILE: &str = "context.json";
const CAPABILITIES_FILE: &str = "capabilities.json";

const SCAN_DIR: &str = "scan";
const INFERENCE_DIR: &str = "inference";
const DECISION_DIR: &str = "decision";
const ACTION_DIR: &str = "action";
const TELEMETRY_DIR: &str = "telemetry";
const LOGS_DIR: &str = "logs";
const EXPORTS_DIR: &str = "exports";

const SCAN_PROBES_DIR: &str = "scan/probes";
const SNAPSHOT_FILE: &str = "scan/snapshot.json";

/// Schema version for session snapshots.
pub const SNAPSHOT_SCHEMA_VERSION: &str = "1.0.0";

#[derive(Debug, Error)]
pub enum SessionError {
    #[error("failed to resolve XDG data dir (set {ENV_DATA_DIR} or XDG_DATA_HOME)")]
    DataDirUnavailable,

    #[error("session not found: {session_id}")]
    NotFound { session_id: String },

    #[error("I/O error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("failed to parse JSON at {path}: {source}")]
    Json {
        path: PathBuf,
        #[source]
        source: serde_json::Error,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionState {
    Created,
    Scanning,
    Planned,
    Executing,
    Completed,
    Cancelled,
    Failed,
    Archived,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionMode {
    Interactive,
    RobotPlan,
    RobotApply,
    DaemonAlert,
    ScanOnly,
    Export,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SnapshotConfigFile {
    pub path: Option<String>,
    pub hash: Option<String>,
    pub schema_version: String,
    pub using_defaults: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SnapshotConfig {
    pub config_dir: String,
    pub priors: SnapshotConfigFile,
    pub policy: SnapshotConfigFile,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SnapshotScanSummary {
    pub total_processes: u64,
    pub protected_filtered: u64,
    pub candidates_evaluated: u64,
    pub scan_duration_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SnapshotHost {
    pub hostname: String,
    pub cores: u32,
    pub memory_total_gb: f64,
    pub memory_used_gb: f64,
    pub load_avg: Vec<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SnapshotProcess {
    pub pid: ProcessId,
    pub ppid: ProcessId,
    pub uid: u32,
    pub start_id: StartId,
    pub comm: String,
    pub cmd: String,
    pub state: crate::collect::ProcessState,
    pub start_time_unix: i64,
    pub elapsed_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SnapshotInventory {
    pub total: u64,
    pub sampled: bool,
    pub sample_size: Option<u32>,
    pub records: Vec<SnapshotProcess>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SnapshotInferenceCandidate {
    pub pid: ProcessId,
    pub score: u32,
    pub classification: String,
    pub recommended_action: String,
    pub posterior: crate::inference::ClassScores,
    pub confidence: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SnapshotInferenceSummary {
    pub candidate_count: usize,
    pub candidates: Vec<SnapshotInferenceCandidate>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SnapshotPlanRef {
    pub path: String,
    pub candidates: usize,
    pub kill_recommendations: usize,
    pub review_recommendations: usize,
    pub spare_recommendations: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SnapshotProvenanceRef {
    pub path: String,
    pub provenance_schema_version: String,
    pub privacy_version: String,
    pub integrity_sha256: String,
    pub node_count: usize,
    pub edge_count: usize,
    pub evidence_count: usize,
    pub redacted_evidence_count: usize,
    pub missing_or_conflicted_evidence_count: usize,
    pub warning_count: usize,
    pub audit_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct SessionSnapshot {
    pub schema_version: String,
    pub session_id: String,
    pub generated_at: String,
    pub host_id: String,
    pub pt_version: String,
    pub host: SnapshotHost,
    pub config: SnapshotConfig,
    pub scan: SnapshotScanSummary,
    pub inventory: SnapshotInventory,
    pub inference: SnapshotInferenceSummary,
    pub plan: SnapshotPlanRef,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<SnapshotProvenanceRef>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StateTransition {
    pub state: SessionState,
    pub ts: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionTiming {
    pub created_at: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionManifest {
    pub schema_version: String,
    pub session_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_session_id: Option<String>,
    pub state: SessionState,
    pub state_history: Vec<StateTransition>,
    pub mode: SessionMode,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub timing: SessionTiming,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl SessionManifest {
    pub fn new(
        session_id: &SessionId,
        parent_session_id: Option<&SessionId>,
        mode: SessionMode,
        label: Option<String>,
    ) -> Self {
        let now = Utc::now().to_rfc3339();
        Self {
            schema_version: SCHEMA_VERSION.to_string(),
            session_id: session_id.0.clone(),
            parent_session_id: parent_session_id.map(|id| id.0.clone()),
            state: SessionState::Created,
            state_history: vec![StateTransition {
                state: SessionState::Created,
                ts: now.clone(),
            }],
            mode,
            label,
            timing: SessionTiming {
                created_at: now,
                updated_at: None,
            },
            error: None,
        }
    }

    pub fn record_state(&mut self, state: SessionState) {
        let now = Utc::now().to_rfc3339();
        self.state = state;
        self.state_history.push(StateTransition {
            state,
            ts: now.clone(),
        });
        self.timing.updated_at = Some(now);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionContext {
    pub schema_version: String,
    pub session_id: String,
    pub generated_at: String,
    pub host_id: String,
    pub run_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub os: SessionOs,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionOs {
    pub family: String,
    pub arch: String,
}

impl SessionContext {
    pub fn new(
        session_id: &SessionId,
        host_id: String,
        run_id: String,
        label: Option<String>,
    ) -> Self {
        Self {
            schema_version: SCHEMA_VERSION.to_string(),
            session_id: session_id.0.clone(),
            generated_at: Utc::now().to_rfc3339(),
            host_id,
            run_id,
            label,
            os: SessionOs {
                family: std::env::consts::OS.to_string(),
                arch: std::env::consts::ARCH.to_string(),
            },
        }
    }
}

/// Summary of a session for listing purposes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionSummary {
    pub session_id: String,
    pub created_at: String,
    pub state: SessionState,
    pub mode: SessionMode,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub host_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub candidates_count: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actions_count: Option<u32>,
    pub path: PathBuf,
}

/// Options for listing sessions.
#[derive(Debug, Default)]
pub struct ListSessionsOptions {
    /// Maximum number of sessions to return.
    pub limit: Option<u32>,
    /// Filter by state.
    pub state: Option<SessionState>,
    /// Only return sessions older than this duration (for cleanup).
    pub older_than: Option<Duration>,
}

/// An original journal record, including failure details and repeated attempts.
/// A saved status is historical evidence, not a fresh verification of an effect.
#[derive(Debug, Serialize)]
pub struct ActionHistoryEntry {
    pub session_id: String,
    pub journal_line: u64,
    pub outcome: serde_json::Value,
}

#[derive(Debug, Default, Serialize)]
pub struct ActionHistory {
    pub actions: Vec<ActionHistoryEntry>,
    pub total_count: u64,
    pub sessions_examined: usize,
    pub truncated: bool,
}

/// Bound retained raw journal payloads independently of the requested row limit.
pub const ACTION_HISTORY_BYTE_LIMIT: usize = 16 * 1024 * 1024;

/// Maximum number of session directories examined by bounded query operations.
pub const MAX_SESSIONS_EXAMINED: usize = 10_000;

/// Read-only filter options for bounded session queries.
#[derive(Debug, Default, Clone)]
pub struct SessionQueryFilter {
    pub state: Option<SessionState>,
    pub mode: Option<SessionMode>,
    pub session_id: Option<SessionId>,
    pub label: Option<String>,
    pub older_than: Option<Duration>,
    pub since: Option<DateTime<Utc>>,
    pub until: Option<DateTime<Utc>>,
}

/// Result of a bounded, cancellable session query.
#[derive(Debug, Default, Serialize)]
pub struct BoundedSessionsResult {
    pub sessions: Vec<SessionSummary>,
    pub total_count: u64,
    pub sessions_examined: usize,
    pub truncated: bool,
    pub work_cap_reached: bool,
    pub interrupted: bool,
}

/// Read-only filter options for bounded action-history queries.
#[derive(Debug, Default, Clone)]
pub struct ActionHistoryFilter {
    pub session_id: Option<SessionId>,
    pub pid: Option<u32>,
    pub status: Option<String>,
    pub action: Option<String>,
}

impl ActionHistoryFilter {
    fn matches_outcome(&self, outcome: &serde_json::Value) -> bool {
        if let Some(pid) = self.pid {
            if outcome["pid"].as_u64() != Some(u64::from(pid)) {
                return false;
            }
        }
        if let Some(status) = &self.status {
            if outcome["status"].as_str() != Some(status.as_str()) {
                return false;
            }
        }
        if let Some(action) = &self.action {
            if outcome["action"].as_str() != Some(action.as_str()) {
                return false;
            }
        }
        true
    }
}

/// Result of a bounded, cancellable action-history query.
#[derive(Debug, Default, Serialize)]
pub struct BoundedActionHistory {
    pub history: ActionHistory,
    pub work_cap_reached: bool,
    pub interrupted: bool,
}

/// Result of a cleanup operation.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CleanupResult {
    /// Session IDs eligible at inspection time, including those removed.
    #[serde(default)]
    pub eligible_sessions: Vec<String>,
    /// Sum of regular file lengths per eligible directory entry. This is not
    /// an estimate of freed blocks (files may be sparse or hard-linked).
    #[serde(default)]
    pub eligible_file_bytes: u64,
    pub removed_count: u32,
    pub removed_sessions: Vec<String>,
    pub preserved_count: u32,
    pub errors: Vec<String>,
}

#[derive(Clone, Copy)]
enum CleanupMode {
    Preview,
    Confirmed,
    #[cfg(not(target_os = "linux"))]
    Automatic,
}

#[derive(Debug, Clone)]
pub struct SessionStore {
    sessions_root: PathBuf,
}

impl SessionStore {
    pub fn from_env() -> Result<Self, SessionError> {
        Ok(Self {
            sessions_root: resolve_sessions_root()?,
        })
    }

    /// Store rooted at an explicit data directory (what `PROCESS_TRIAGE_DATA` selects),
    /// without reading or mutating process-global environment.
    pub fn at_data_dir(data_dir: &Path) -> Self {
        Self {
            sessions_root: data_dir.join(SESSIONS_DIR_NAME),
        }
    }

    pub fn sessions_root(&self) -> &Path {
        &self.sessions_root
    }

    pub fn session_dir(&self, session_id: &SessionId) -> PathBuf {
        self.sessions_root.join(&session_id.0)
    }

    pub fn create(&self, manifest: &SessionManifest) -> Result<SessionHandle, SessionError> {
        create_session_directory(&self.sessions_root)?;

        let session_id = SessionId(manifest.session_id.clone());
        let dir = self.session_dir(&session_id);
        create_session_directory(&dir)?;

        // Create canonical subdirs upfront (makes later phases simpler).
        for rel in [
            SCAN_DIR,
            SCAN_PROBES_DIR,
            INFERENCE_DIR,
            DECISION_DIR,
            ACTION_DIR,
            TELEMETRY_DIR,
            LOGS_DIR,
            EXPORTS_DIR,
        ] {
            let p = dir.join(rel);
            create_session_directory(&p)?;
        }

        let handle = SessionHandle {
            id: session_id,
            dir,
        };
        handle.write_manifest(manifest)?;
        self.auto_gc();
        Ok(handle)
    }

    /// Enforce the session retention policy (`PROCESS_TRIAGE_RETENTION` days,
    /// default 7; `0`/`off`/`never` disables). Linux advances a bounded, durable
    /// cleanup cursor; the hourly throttle applies only after a complete pass.
    ///
    /// Before this existed nothing ever removed sessions: a dev box accumulated
    /// 3 017 session dirs (289 MB) from one test burst.
    fn auto_gc(&self) {
        let Some(retention) = retention_from_env(std::env::var("PROCESS_TRIAGE_RETENTION").ok())
        else {
            return;
        };
        #[cfg(target_os = "linux")]
        {
            if let Err(error) = automatic_retention::run(self, retention) {
                tracing::debug!(%error, "session retention deferred");
            }
        }
        #[cfg(not(target_os = "linux"))]
        self.auto_gc_portable(retention);
    }

    // Other platforms retain their existing cleanup semantics until a native
    // resumable directory iterator is available. POSIX telldir cookies cannot
    // be persisted and passed to seekdir on a different directory stream.
    #[cfg(not(target_os = "linux"))]
    fn auto_gc_portable(&self, retention: Duration) {
        let marker = self.sessions_root.join(".last_gc");
        let recently_ran = std::fs::metadata(&marker)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|age| age < std::time::Duration::from_secs(3600));
        if recently_ran {
            return;
        }
        let _ = std::fs::write(&marker, b"");
        if let Ok(result) = self.inspect_or_cleanup_sessions(retention, CleanupMode::Automatic) {
            if result.removed_count > 0 {
                tracing::debug!(
                    removed = result.removed_count,
                    preserved = result.preserved_count,
                    "session retention cleanup"
                );
            }
        }
    }

    pub fn open(&self, session_id: &SessionId) -> Result<SessionHandle, SessionError> {
        let dir = self.session_dir(session_id);
        if !dir.exists() {
            return Err(SessionError::NotFound {
                session_id: session_id.0.clone(),
            });
        }
        Ok(SessionHandle {
            id: session_id.clone(),
            dir,
        })
    }

    /// Read recorded action attempts without consulting or executing a plan.
    /// Sessions are newest-created first, with reverse journal order inside each
    /// session. This deliberately does not invent timestamps for blocked or
    /// skipped records, which may have no execution time. Only `limit` records
    /// are retained, but all selected journals are validated and counted.
    /// Global queries omit a parent control mirror only after validating the same
    /// ordered outcomes in its canonical child. Parent-scoped queries retain it.
    /// Execution admissions are validated but never counted as terminal attempts;
    /// verification and session status report any unresolved execution instead.
    pub fn action_history(
        &self,
        session_id: Option<&SessionId>,
        limit: usize,
    ) -> Result<ActionHistory, SessionError> {
        let cancel = AtomicBool::new(false);
        let filter = ActionHistoryFilter {
            session_id: session_id.cloned(),
            ..ActionHistoryFilter::default()
        };
        Ok(self
            .action_history_bounded(&filter, limit, usize::MAX, &cancel)?
            .history)
    }

    /// Read bounded, validated action history with optional read-only record
    /// filters, a session work cap, and cooperative cancellation.
    pub fn action_history_bounded(
        &self,
        filter: &ActionHistoryFilter,
        limit: usize,
        max_sessions_examined: usize,
        cancel: &AtomicBool,
    ) -> Result<BoundedActionHistory, SessionError> {
        if cancel.load(AtomicOrdering::Relaxed) {
            return Ok(BoundedActionHistory {
                history: ActionHistory {
                    truncated: true,
                    ..ActionHistory::default()
                },
                work_cap_reached: false,
                interrupted: true,
            });
        }
        let mut sessions = Vec::new();
        let mut work_cap_reached = false;
        if let Some(session_id) = &filter.session_id {
            self.open(session_id)?;
            sessions.push(session_id.clone());
        } else {
            let entries = match std::fs::read_dir(&self.sessions_root) {
                Ok(entries) => entries,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    return Ok(BoundedActionHistory::default());
                }
                Err(source) => {
                    return Err(SessionError::Io {
                        path: self.sessions_root.clone(),
                        source,
                    });
                }
            };
            for entry in entries {
                if cancel.load(AtomicOrdering::Relaxed) {
                    return Ok(BoundedActionHistory {
                        history: ActionHistory {
                            truncated: true,
                            ..ActionHistory::default()
                        },
                        work_cap_reached: false,
                        interrupted: true,
                    });
                }
                let entry = entry.map_err(|source| SessionError::Io {
                    path: self.sessions_root.clone(),
                    source,
                })?;
                if let Some(id) = entry.file_name().to_str().and_then(SessionId::parse) {
                    sessions.push(id);
                }
            }
        }

        // Unlike list_sessions, discovery here never loads a plan or reads each
        // complete journal merely to count it before reading it a second time.
        let mut ordered = Vec::with_capacity(sessions.len().min(max_sessions_examined));
        let mut control_mirrors = filter
            .session_id
            .is_none()
            .then(ControlHistoryMirrors::default);
        for id in sessions {
            if cancel.load(AtomicOrdering::Relaxed) {
                return Ok(BoundedActionHistory {
                    history: ActionHistory {
                        truncated: true,
                        ..ActionHistory::default()
                    },
                    work_cap_reached: false,
                    interrupted: true,
                });
            }
            if ordered.len() >= max_sessions_examined {
                work_cap_reached = true;
                break;
            }
            let dir = self.session_dir(&id);
            for path in [&self.sessions_root, &dir] {
                let metadata =
                    std::fs::symlink_metadata(path).map_err(|source| SessionError::Io {
                        path: path.clone(),
                        source,
                    })?;
                if !metadata.is_dir() {
                    return Err(history_data_error(
                        path,
                        "expected a real session directory",
                    ));
                }
            }
            let path = dir.join(MANIFEST_FILE);
            let file = open_history_file(&path)?;
            if file
                .metadata()
                .map_err(|source| SessionError::Io {
                    path: path.clone(),
                    source,
                })?
                .len()
                > MAX_HISTORY_RECORD_BYTES
            {
                return Err(history_data_error(&path, "session manifest exceeds 1 MiB"));
            }
            let manifest: SessionManifest =
                serde_json::from_reader(std::io::Read::take(file, MAX_HISTORY_RECORD_BYTES))
                    .map_err(|source| SessionError::Json {
                        path: path.clone(),
                        source,
                    })?;
            if manifest.session_id != id.0 {
                return Err(history_data_error(
                    &path,
                    "manifest session identity differs",
                ));
            }
            let created_at =
                DateTime::parse_from_rfc3339(&manifest.timing.created_at).map_err(|error| {
                    history_data_error(&path, &format!("invalid creation time: {error}"))
                })?;
            if let Some(mirrors) = &mut control_mirrors {
                mirrors
                    .parents
                    .insert(id.0.clone(), manifest.parent_session_id);
            }
            ordered.push((created_at, id));
        }
        ordered.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1 .0.cmp(&b.1 .0)));

        let mut history = ActionHistory::default();
        let mut retained_bytes = 0;
        let mut selection_complete = false;
        let mut interrupted = false;
        for (_, id) in ordered {
            if cancel.load(AtomicOrdering::Relaxed) {
                interrupted = true;
                break;
            }
            let action_dir = self.session_dir(&id).join(ACTION_DIR);
            match std::fs::symlink_metadata(&action_dir) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    history.sessions_examined += 1;
                    continue;
                }
                Err(source) => {
                    return Err(SessionError::Io {
                        path: action_dir,
                        source,
                    });
                }
                Ok(metadata) if !metadata.is_dir() => {
                    return Err(history_data_error(
                        &action_dir,
                        "expected a real action directory",
                    ));
                }
                Ok(_) => {}
            }
            let path = action_dir.join("outcomes.jsonl");
            let file = match open_history_file(&path) {
                Ok(file) => file,
                Err(SessionError::Io { source, .. })
                    if source.kind() == std::io::ErrorKind::NotFound =>
                {
                    history.sessions_examined += 1;
                    continue;
                }
                Err(error) => return Err(error),
            };
            let (entries, count, bytes, journal_interrupted) = read_action_history_journal_bounded(
                file,
                &path,
                &id,
                if selection_complete {
                    0
                } else {
                    limit.saturating_sub(history.actions.len())
                },
                ACTION_HISTORY_BYTE_LIMIT.saturating_sub(retained_bytes),
                control_mirrors.as_mut(),
                filter,
                cancel,
            )?;
            if journal_interrupted {
                interrupted = true;
                break;
            }
            // Once a newer session's records were omitted by either bound,
            // including records from older sessions would break the ordering.
            selection_complete |= count > entries.len() as u64;
            retained_bytes += bytes;
            history.actions.extend(entries);
            history.total_count += count;
            history.sessions_examined += 1;
        }
        if !interrupted && !work_cap_reached {
            if let Some(mirrors) = control_mirrors {
                mirrors.validate(&self.sessions_root)?;
            }
        }
        history.truncated =
            history.total_count > history.actions.len() as u64 || work_cap_reached || interrupted;
        Ok(BoundedActionHistory {
            history,
            work_cap_reached,
            interrupted,
        })
    }

    /// Query sessions with read-only filters, bounded directory traversal, and
    /// cooperative cancellation.
    pub fn query_sessions_bounded(
        &self,
        filter: &SessionQueryFilter,
        limit: usize,
        max_sessions_examined: usize,
        cancel: &AtomicBool,
    ) -> Result<BoundedSessionsResult, SessionError> {
        if cancel.load(AtomicOrdering::Relaxed) {
            return Ok(BoundedSessionsResult {
                truncated: true,
                interrupted: true,
                ..BoundedSessionsResult::default()
            });
        }
        if !self.sessions_root.exists() {
            return Ok(BoundedSessionsResult::default());
        }

        let entries = std::fs::read_dir(&self.sessions_root).map_err(|e| SessionError::Io {
            path: self.sessions_root.clone(),
            source: e,
        })?;

        let now = Utc::now();
        let mut summaries = Vec::new();
        let mut sessions_examined = 0usize;
        let mut work_cap_reached = false;

        for entry in entries.flatten() {
            if cancel.load(AtomicOrdering::Relaxed) {
                return Ok(BoundedSessionsResult {
                    sessions: Vec::new(),
                    total_count: 0,
                    sessions_examined,
                    truncated: true,
                    work_cap_reached: false,
                    interrupted: true,
                });
            }
            if sessions_examined >= max_sessions_examined {
                work_cap_reached = true;
                break;
            }
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }

            let dir_name = match path.file_name().and_then(|n| n.to_str()) {
                Some(name) => name.to_string(),
                None => continue,
            };

            if !dir_name.starts_with("pt-") || dir_name.len() < 20 {
                continue;
            }

            let manifest_path = path.join(MANIFEST_FILE);
            if !manifest_path.exists() {
                continue;
            }

            sessions_examined += 1;

            let content = match std::fs::read_to_string(&manifest_path) {
                Ok(c) => c,
                Err(_) => continue,
            };

            let manifest: SessionManifest = match serde_json::from_str(&content) {
                Ok(m) => m,
                Err(_) => continue,
            };

            if let Some(session_filter) = &filter.session_id {
                if manifest.session_id != session_filter.0 {
                    continue;
                }
            }

            if let Some(state_filter) = &filter.state {
                if manifest.state != *state_filter {
                    continue;
                }
            }

            if let Some(mode_filter) = &filter.mode {
                if manifest.mode != *mode_filter {
                    continue;
                }
            }

            if let Some(label_filter) = &filter.label {
                if manifest.label.as_deref() != Some(label_filter.as_str()) {
                    continue;
                }
            }

            if filter.older_than.is_some() || filter.since.is_some() || filter.until.is_some() {
                let created_utc = DateTime::parse_from_rfc3339(&manifest.timing.created_at)
                    .map(|created| created.with_timezone(&Utc))
                    .ok()
                    .or_else(|| {
                        std::fs::metadata(&manifest_path)
                            .and_then(|m| m.modified())
                            .ok()
                            .map(DateTime::<Utc>::from)
                    });
                let Some(created) = created_utc else {
                    continue;
                };
                if let Some(older_than) = &filter.older_than {
                    if now.signed_duration_since(created) < *older_than {
                        continue;
                    }
                }
                if let Some(since) = filter.since {
                    if created < since {
                        continue;
                    }
                }
                if let Some(until) = filter.until {
                    if created > until {
                        continue;
                    }
                }
            }

            let context_path = path.join(CONTEXT_FILE);
            let host_id = std::fs::read_to_string(&context_path)
                .ok()
                .and_then(|c| serde_json::from_str::<SessionContext>(&c).ok())
                .map(|ctx| ctx.host_id);

            let candidates_count = count_candidates(&path);
            let actions_count = count_actions(&path);

            summaries.push(SessionSummary {
                session_id: manifest.session_id,
                created_at: manifest.timing.created_at,
                state: manifest.state,
                mode: manifest.mode,
                label: manifest.label,
                host_id,
                candidates_count,
                actions_count,
                path,
            });
        }

        summaries.sort_by(|a, b| {
            b.created_at
                .cmp(&a.created_at)
                .then_with(|| a.session_id.cmp(&b.session_id))
        });

        let total_count = summaries.len() as u64;
        summaries.truncate(limit);
        let truncated = total_count > summaries.len() as u64 || work_cap_reached;

        Ok(BoundedSessionsResult {
            sessions: summaries,
            total_count,
            sessions_examined,
            truncated,
            work_cap_reached,
            interrupted: false,
        })
    }

    /// List sessions with optional filtering.
    ///
    /// Returns sessions sorted by creation time (newest first).
    pub fn list_sessions(
        &self,
        options: &ListSessionsOptions,
    ) -> Result<Vec<SessionSummary>, SessionError> {
        let mut summaries = Vec::new();

        // If sessions root doesn't exist, return empty list
        if !self.sessions_root.exists() {
            return Ok(summaries);
        }

        let entries = std::fs::read_dir(&self.sessions_root).map_err(|e| SessionError::Io {
            path: self.sessions_root.clone(),
            source: e,
        })?;

        let now = Utc::now();

        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }

            // Directory name should be the session ID
            let dir_name = match path.file_name().and_then(|n| n.to_str()) {
                Some(name) => name.to_string(),
                None => continue,
            };

            // Validate session ID format (pt-YYYYMMDD-HHMMSS-XXXX)
            if !dir_name.starts_with("pt-") || dir_name.len() < 20 {
                continue;
            }

            let manifest_path = path.join(MANIFEST_FILE);
            if !manifest_path.exists() {
                continue;
            }

            // Read manifest
            let content = match std::fs::read_to_string(&manifest_path) {
                Ok(c) => c,
                Err(_) => continue,
            };

            let manifest: SessionManifest = match serde_json::from_str(&content) {
                Ok(m) => m,
                Err(_) => continue,
            };

            // Apply state filter
            if let Some(state_filter) = &options.state {
                if manifest.state != *state_filter {
                    continue;
                }
            }

            // Apply older_than filter. A session whose age cannot be established is
            // not "older than" anything: an unparsable created_at used to pass this
            // filter, so retention cleanup deleted such a session at any age. Without
            // a timestamp, the manifest's modification time is the age.
            if let Some(older_than) = &options.older_than {
                let created_utc = DateTime::parse_from_rfc3339(&manifest.timing.created_at)
                    .map(|created| created.with_timezone(&Utc))
                    .ok()
                    .or_else(|| {
                        std::fs::metadata(&manifest_path)
                            .and_then(|m| m.modified())
                            .ok()
                            .map(DateTime::<Utc>::from)
                    });
                match created_utc {
                    Some(created) if now.signed_duration_since(created) >= *older_than => {}
                    _ => continue,
                }
            }

            // Try to read context for host_id
            let context_path = path.join(CONTEXT_FILE);
            let host_id = std::fs::read_to_string(&context_path)
                .ok()
                .and_then(|c| serde_json::from_str::<SessionContext>(&c).ok())
                .map(|ctx| ctx.host_id);

            // Count candidates and actions from session artifacts (optional)
            let candidates_count = count_candidates(&path);
            let actions_count = count_actions(&path);

            summaries.push(SessionSummary {
                session_id: manifest.session_id,
                created_at: manifest.timing.created_at,
                state: manifest.state,
                mode: manifest.mode,
                label: manifest.label,
                host_id,
                candidates_count,
                actions_count,
                path,
            });
        }

        // Sort by created_at (newest first)
        summaries.sort_by(|a, b| b.created_at.cmp(&a.created_at));

        // Apply limit
        if let Some(limit) = options.limit {
            summaries.truncate(limit as usize);
        }

        Ok(summaries)
    }

    /// Remove sessions older than `older_than`.
    ///
    /// Retain executing sessions and every session with reversal artifacts,
    /// including incomplete or unreadable artifacts. A reversible controller can
    /// outlive the ordinary retention window; its original settings and ownership
    /// receipt must survive too. Cleanup shares the execution-policy lock with
    /// action preparation, undo and canonical plan writes.
    pub fn cleanup_sessions(&self, older_than: Duration) -> Result<CleanupResult, SessionError> {
        self.inspect_or_cleanup_sessions(older_than, CleanupMode::Confirmed)
    }

    /// Inspect the same candidates as a confirmed cleanup, without removing artifacts.
    pub fn preview_cleanup(&self, older_than: Duration) -> Result<CleanupResult, SessionError> {
        self.inspect_or_cleanup_sessions(older_than, CleanupMode::Preview)
    }

    fn inspect_or_cleanup_sessions(
        &self,
        older_than: Duration,
        mode: CleanupMode,
    ) -> Result<CleanupResult, SessionError> {
        let mut result = CleanupResult::default();
        match std::fs::symlink_metadata(&self.sessions_root) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(result),
            Err(source) => {
                return Err(SessionError::Io {
                    path: self.sessions_root.clone(),
                    source,
                });
            }
            Ok(metadata) if !metadata.is_dir() => {
                return Err(SessionError::Io {
                    path: self.sessions_root.clone(),
                    source: std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "session retention root is not a real directory",
                    ),
                });
            }
            Ok(_) => {}
        }
        let cleanup_lock = SessionCleanupLock::acquire(&self.sessions_root).map_err(|source| {
            SessionError::Io {
                path: self.sessions_root.clone(),
                source,
            }
        })?;
        // Listing for display reads plans and journals to count their records.
        // Retention needs only the directory name, manifest and reversal metadata.
        let entries = std::fs::read_dir(&self.sessions_root)
            .map_err(|e| session_io(&self.sessions_root, e))?;
        for entry in entries {
            let entry = entry.map_err(|e| session_io(&self.sessions_root, e))?;
            let Some(session_id) = entry.file_name().to_str().and_then(SessionId::parse) else {
                continue;
            };
            let path = entry.path();
            cleanup_lock
                .revalidate()
                .map_err(|e| session_io(&path, e))?;
            if retention_requires_preservation(&path, &session_id.0, older_than) {
                result.preserved_count += 1;
                continue;
            }
            let bytes = match mode {
                CleanupMode::Preview | CleanupMode::Confirmed => {
                    match session_file_bytes(&self.sessions_root, &path) {
                        Ok(bytes) => Some(bytes),
                        Err(error) => {
                            result.errors.push(format!("{session_id}: {error}"));
                            continue;
                        }
                    }
                }
                // Ordinary session creation does not need a byte inventory.
                #[cfg(not(target_os = "linux"))]
                CleanupMode::Automatic => None,
            };
            cleanup_lock
                .revalidate()
                .map_err(|e| session_io(&path, e))?;
            if retention_requires_preservation(&path, &session_id.0, older_than) {
                result.preserved_count += 1;
                continue;
            }
            if let Some(bytes) = bytes {
                result.eligible_file_bytes = result.eligible_file_bytes.saturating_add(bytes);
                result.eligible_sessions.push(session_id.0.clone());
            }
            if matches!(mode, CleanupMode::Preview) {
                continue;
            }
            #[cfg(target_os = "linux")]
            let removal = automatic_retention::remove_manual(
                &cleanup_lock,
                &self.sessions_root,
                &session_id.0,
                older_than,
            );
            #[cfg(not(target_os = "linux"))]
            let removal = std::fs::remove_dir_all(&path).map_err(|e| session_io(&path, e));
            match removal {
                Ok(()) => {
                    result.removed_count += 1;
                    result.removed_sessions.push(session_id.0);
                }
                Err(e) => {
                    result.errors.push(format!("{session_id}: {e}"));
                }
            }
        }
        result.eligible_sessions.sort_unstable();
        result.removed_sessions.sort_unstable();
        Ok(result)
    }
}

/// Inspect directory entries without opening journal contents, devices or symlinks.
fn session_file_bytes(root: &Path, session: &Path) -> Result<u64, SessionError> {
    #[cfg(unix)]
    fn mount(path: &Path) -> Result<u64, SessionError> {
        let dir = JsonDirectory::open(path)?;
        #[cfg(target_os = "linux")]
        {
            automatic_retention::directory_mount_id(&dir)
        }
        #[cfg(not(target_os = "linux"))]
        {
            use std::os::unix::fs::MetadataExt;
            Ok(dir
                .handle
                .metadata()
                .map_err(|e| session_io(path, e))?
                .dev() as u64)
        }
    }
    #[cfg(unix)]
    let root_mount = mount(root)?;
    #[cfg(not(unix))]
    let _ = root;
    let mut bytes = 0u64;
    let mut pending = vec![(session.to_owned(), 0)];
    while let Some((path, depth)) = pending.pop() {
        #[cfg(unix)]
        if mount(&path)? != root_mount {
            return Err(session_io(
                &path,
                std::io::Error::other("session contains a mounted directory"),
            ));
        }
        if depth > 32 {
            return Err(session_io(
                &path,
                std::io::Error::other("retention tree exceeds depth limit"),
            ));
        }
        for entry in std::fs::read_dir(&path).map_err(|e| session_io(&path, e))? {
            let child = entry.map_err(|e| session_io(&path, e))?.path();
            let metadata = std::fs::symlink_metadata(&child).map_err(|e| session_io(&child, e))?;
            if metadata.is_dir() {
                pending.push((child, depth + 1));
            } else if metadata.is_file() {
                bytes = bytes.saturating_add(metadata.len());
            }
        }
    }
    Ok(bytes)
}

/// Automatic retention is deliberately independent from the manual cleanup
/// command: an ordinary scan must not enumerate every plan/journal or recursively
/// remove an unbounded tree before it can start collecting processes.
#[cfg(target_os = "linux")]
mod automatic_retention {
    use super::*;
    use std::fs::{self, File};
    use std::os::{fd::AsRawFd, unix::ffi::OsStringExt, unix::fs::MetadataExt};
    use std::time::{Duration as WallDuration, Instant};

    const PROGRESS_FILE: &str = ".retention-progress.json";
    const MAX_PROGRESS_BYTES: u64 = 4096;

    #[derive(Clone, Copy)]
    pub(super) struct Limits {
        pub entries: usize,
        pub sessions: usize,
        pub tree_nodes: usize,
        pub wall: WallDuration,
    }

    impl Default for Limits {
        fn default() -> Self {
            Self {
                entries: 128,
                sessions: 32,
                tree_nodes: 256,
                wall: WallDuration::from_millis(50),
            }
        }
    }

    #[derive(Debug, Default, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Progress {
        device: u64,
        inode: u64,
        offset: i64,
        in_progress: bool,
        pending: Option<Pending>,
    }

    #[derive(Debug, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Pending {
        session_id: String,
        device: u64,
        inode: u64,
    }

    #[derive(Debug, Default, Serialize)]
    pub(super) struct Report {
        pub entries: usize,
        pub sessions: usize,
        pub tree_nodes: usize,
        pub removed: usize,
        pub preserved: usize,
        pub complete: bool,
        pub errors: Vec<String>,
    }

    struct Budget {
        started: Instant,
        limits: Limits,
        report: Report,
    }

    impl Budget {
        fn expired(&self) -> bool {
            self.started.elapsed() >= self.limits.wall
        }

        fn take_tree_node(&mut self) -> bool {
            if self.expired() || self.report.tree_nodes >= self.limits.tree_nodes {
                return false;
            }
            self.report.tree_nodes += 1;
            true
        }
    }

    pub(super) fn run(store: &SessionStore, retention: Duration) -> Result<(), SessionError> {
        let report = run_limited(store, retention, Limits::default(), true)?;
        if report.entries > 0 || report.tree_nodes > 0 || !report.errors.is_empty() {
            tracing::debug!(
                entries = report.entries,
                inspected = report.sessions,
                tree_nodes = report.tree_nodes,
                removed = report.removed,
                preserved = report.preserved,
                complete = report.complete,
                errors = ?report.errors,
                "bounded session retention cleanup"
            );
        }
        Ok(())
    }

    /// Limits bound loop work and manifest bytes, not the latency of one kernel
    /// filesystem operation. A stalled filesystem cannot be given a hard wall
    /// guarantee by synchronous I/O; no new work starts after the wall budget.
    pub(super) fn run_limited(
        store: &SessionStore,
        retention: Duration,
        limits: Limits,
        respect_throttle: bool,
    ) -> Result<Report, SessionError> {
        let mut budget = Budget {
            started: Instant::now(),
            limits,
            report: Report::default(),
        };
        let lock = SessionCleanupLock::acquire(&store.sessions_root)
            .map_err(|error| session_io(&store.sessions_root, error))?;
        let root = JsonDirectory::open(&store.sessions_root)?;
        let identity = root
            .handle
            .metadata()
            .map_err(|e| session_io(&root.path, e))?;
        let state_path = root.path.join(PROGRESS_FILE);
        let mut progress = read_progress(&state_path)?.unwrap_or_default();
        if progress.device != identity.dev() || progress.inode != identity.ino() {
            progress = Progress {
                device: identity.dev(),
                inode: identity.ino(),
                ..Progress::default()
            };
        }
        if progress.offset < 0
            || progress.pending.as_ref().is_some_and(|pending| {
                SessionId::parse(&pending.session_id).is_none()
                    || Path::new(&pending.session_id)
                        .file_name()
                        .and_then(|n| n.to_str())
                        != Some(pending.session_id.as_str())
            })
        {
            return Err(session_io(
                &state_path,
                std::io::Error::other("invalid retention cursor"),
            ));
        }
        let marker = root.path.join(".last_gc");
        if respect_throttle && !progress.in_progress {
            let recent = fs::symlink_metadata(&marker)
                .ok()
                .filter(|metadata| metadata.is_file())
                .and_then(|metadata| metadata.modified().ok())
                .and_then(|modified| modified.elapsed().ok())
                .is_some_and(|age| age < WallDuration::from_secs(3600));
            if recent {
                return Ok(budget.report);
            }
        }
        progress.in_progress = true;
        let mut directory = match DirectoryCursor::open(&root, progress.offset) {
            Err(SessionError::Io { source, .. })
                if progress.offset != 0 && source.raw_os_error() == Some(libc::EINVAL) =>
            {
                // A filesystem may invalidate an old directory cookie after
                // mutation. Keep a pending tree's identity, but restart discovery
                // instead of leaving every future create stuck on the same seek.
                progress.offset = 0;
                DirectoryCursor::open(&root, 0)?
            }
            opened => opened?,
        };
        loop {
            if budget.expired() || budget.report.sessions >= limits.sessions {
                break;
            }
            lock.revalidate().map_err(|e| session_io(&root.path, e))?;
            root.revalidate()?;
            if progress.pending.is_some() {
                budget.report.sessions += 1;
            } else {
                if budget.report.entries >= limits.entries {
                    break;
                }
                let next = match directory.next() {
                    Err(SessionError::Io { source, .. })
                        if progress.offset != 0 && source.raw_os_error() == Some(libc::EINVAL) =>
                    {
                        // Some filesystems reject the cookie only at getdents.
                        // Persist the restart and yield, with no hourly throttle.
                        progress.offset = 0;
                        break;
                    }
                    next => next?,
                };
                let Some(name) = next else {
                    progress.offset = 0;
                    progress.in_progress = false;
                    budget.report.complete = true;
                    break;
                };
                budget.report.entries += 1;
                progress.offset = directory.offset;
                let Some(name) = name
                    .to_str()
                    .filter(|name| SessionId::parse(name).is_some())
                else {
                    continue;
                };
                let path = root.path.join(name);
                let metadata = match fs::symlink_metadata(&path) {
                    Ok(metadata) if metadata.is_dir() && metadata.dev() == identity.dev() => {
                        metadata
                    }
                    _ => continue,
                };
                budget.report.sessions += 1;
                if retention_requires_preservation(&path, name, retention) {
                    budget.report.preserved += 1;
                    continue;
                }
                progress.pending = Some(Pending {
                    session_id: name.to_string(),
                    device: metadata.dev(),
                    inode: metadata.ino(),
                });
                // A crash midway through a large tree must retain both the next
                // directory position and the exact selected directory identity.
                write_json_pretty(&state_path, &progress)?;
            }
            let pending = progress.pending.as_ref().unwrap();
            let path = root.path.join(&pending.session_id);
            let deleted = prune_session(&lock, &root, pending, retention, &mut budget);
            match deleted {
                Ok(true) => {
                    budget.report.removed += 1;
                    progress.pending = None;
                }
                Ok(false) => break,
                Err(error) => {
                    // A bad session cannot pin the cursor in front of all other
                    // sessions forever. Its remaining artifacts are retained.
                    budget
                        .report
                        .errors
                        .push(format!("{}: {error}", path.display()));
                    progress.pending = None;
                }
            }
        }
        lock.revalidate().map_err(|e| session_io(&root.path, e))?;
        root.revalidate()?;
        write_json_pretty(&state_path, &progress)?;
        if budget.report.complete {
            // Only a fully enumerated pass earns the hourly throttle. Contention,
            // partial deletion and exhausted budgets resume on the next create.
            write_json_pretty(&marker, &budget.report)?;
        }
        Ok(budget.report)
    }

    fn read_progress(path: &Path) -> Result<Option<Progress>, SessionError> {
        use std::io::Read;
        let file = match open_history_file(path) {
            Ok(file) => file,
            Err(SessionError::Io { source, .. })
                if source.kind() == std::io::ErrorKind::NotFound =>
            {
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        let mut content = Vec::new();
        file.take(MAX_PROGRESS_BYTES + 1)
            .read_to_end(&mut content)
            .map_err(|e| session_io(path, e))?;
        if content.len() as u64 > MAX_PROGRESS_BYTES {
            return Err(session_io(
                path,
                std::io::Error::other("retention cursor exceeds 4 KiB"),
            ));
        }
        serde_json::from_slice(&content)
            .map(Some)
            .map_err(|source| SessionError::Json {
                path: path.to_path_buf(),
                source,
            })
    }

    /// Linux directory offsets are opaque filesystem cookies, never byte or
    /// entry counts. Resuming getdents64 with lseek avoids rescanning an ever-
    /// growing prefix. Bind cookies to the directory inode and wrap at EOF;
    /// concurrent additions/deletions may defer an entry to the next full pass.
    struct DirectoryCursor {
        file: File,
        path: PathBuf,
        buffer: [u8; 4096],
        position: usize,
        length: usize,
        offset: i64,
    }

    impl DirectoryCursor {
        fn open(directory: &JsonDirectory, offset: i64) -> Result<Self, SessionError> {
            use std::os::unix::fs::OpenOptionsExt;
            let file = File::options()
                .read(true)
                .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&directory.path)
                .map_err(|e| session_io(&directory.path, e))?;
            directory.revalidate()?;
            let expected = directory
                .handle
                .metadata()
                .map_err(|e| session_io(&directory.path, e))?;
            let observed = file
                .metadata()
                .map_err(|e| session_io(&directory.path, e))?;
            if expected.dev() != observed.dev() || expected.ino() != observed.ino() {
                return Err(session_io(
                    &directory.path,
                    std::io::Error::other("retention directory changed"),
                ));
            }
            // SAFETY: file owns a directory descriptor; offset is a previous
            // kernel cookie for this same directory inode (or zero).
            if unsafe { libc::lseek(file.as_raw_fd(), offset, libc::SEEK_SET) } < 0 {
                return Err(session_io(&directory.path, std::io::Error::last_os_error()));
            }
            Ok(Self {
                file,
                path: directory.path.clone(),
                buffer: [0; 4096],
                position: 0,
                length: 0,
                offset,
            })
        }

        fn next(&mut self) -> Result<Option<std::ffi::OsString>, SessionError> {
            if self.position == self.length {
                // SAFETY: getdents64 receives a live directory descriptor and
                // exclusive access to this correctly sized writable byte buffer.
                let count = unsafe {
                    libc::syscall(
                        libc::SYS_getdents64,
                        self.file.as_raw_fd(),
                        self.buffer.as_mut_ptr(),
                        self.buffer.len(),
                    )
                };
                if count < 0 {
                    return Err(session_io(&self.path, std::io::Error::last_os_error()));
                }
                self.length = count as usize;
                self.position = 0;
                if self.length == 0 {
                    return Ok(None);
                }
            }
            let record = &self.buffer[self.position..self.length];
            let invalid = || {
                session_io(
                    &self.path,
                    std::io::Error::other("invalid kernel directory record"),
                )
            };
            if record.len() < 20 {
                return Err(invalid());
            }
            let offset = i64::from_ne_bytes(record[8..16].try_into().unwrap());
            let length = usize::from(u16::from_ne_bytes(record[16..18].try_into().unwrap()));
            if offset < 0 || length < 20 || length > record.len() {
                return Err(invalid());
            }
            let name = &record[19..length];
            let end = name
                .iter()
                .position(|byte| *byte == 0)
                .ok_or_else(invalid)?;
            if end == 0 || name[..end].contains(&b'/') {
                return Err(invalid());
            }
            let name = std::ffi::OsString::from_vec(name[..end].to_vec());
            self.position += length;
            self.offset = offset;
            Ok(Some(name))
        }
    }

    fn prune_session(
        lock: &SessionCleanupLock,
        root: &JsonDirectory,
        pending: &Pending,
        retention: Duration,
        budget: &mut Budget,
    ) -> Result<bool, SessionError> {
        let path = root.path.join(&pending.session_id);
        let session = match JsonDirectory::open(&path) {
            Ok(session) => session,
            Err(SessionError::Io { source, .. })
                if source.kind() == std::io::ErrorKind::NotFound =>
            {
                return Ok(true)
            }
            Err(error) => return Err(error),
        };
        let identity = session
            .handle
            .metadata()
            .map_err(|e| session_io(&path, e))?;
        if identity.dev() != pending.device || identity.ino() != pending.inode {
            return Err(session_io(
                &path,
                std::io::Error::other("pending retention session was replaced"),
            ));
        }
        if retention_requires_preservation(&path, &pending.session_id, retention) {
            // If the last pass crashed after removing the manifest, only an
            // already empty original directory can be completed. Never infer
            // permission to remove unrecognized files from missing metadata.
            if fs::symlink_metadata(path.join(MANIFEST_FILE))
                .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
            {
                lock.revalidate().map_err(|e| session_io(&root.path, e))?;
                session.revalidate()?;
                return unlink(root, std::ffi::OsStr::new(&pending.session_id), true)
                    .map(|()| true);
            }
            budget.report.preserved += 1;
            return Err(session_io(
                &path,
                std::io::Error::other("session now requires preservation"),
            ));
        }
        let mount = directory_mount_id(&session)?;
        if mount != directory_mount_id(root)? {
            return Err(session_io(
                &path,
                std::io::Error::other("retention never traverses a session mount"),
            ));
        }
        if !prune_contents(lock, &session, &session, mount, 0, budget)? || !budget.take_tree_node()
        {
            return Ok(false);
        }
        lock.revalidate().map_err(|e| session_io(&root.path, e))?;
        session.revalidate()?;
        if retention_requires_preservation(&path, &pending.session_id, retention) {
            return Err(session_io(
                &path,
                std::io::Error::other("session changed before final removal"),
            ));
        }
        unlink(&session, std::ffi::OsStr::new(MANIFEST_FILE), false)?;
        session.revalidate()?;
        unlink(root, std::ffi::OsStr::new(&pending.session_id), true)?;
        Ok(true)
    }

    fn prune_contents(
        lock: &SessionCleanupLock,
        session: &JsonDirectory,
        directory: &JsonDirectory,
        mount: u64,
        depth: usize,
        budget: &mut Budget,
    ) -> Result<bool, SessionError> {
        if depth > 32 {
            return Err(session_io(
                &directory.path,
                std::io::Error::other("retention tree exceeds depth limit"),
            ));
        }
        let mut entries = DirectoryCursor::open(directory, 0)?;
        loop {
            if !budget.take_tree_node() {
                return Ok(false);
            }
            lock.revalidate()
                .map_err(|e| session_io(&directory.path, e))?;
            session.revalidate()?;
            directory.revalidate()?;
            let Some(name) = entries.next()? else {
                return Ok(true);
            };
            if name == "." || name == ".." || (depth == 0 && name == MANIFEST_FILE) {
                continue;
            }
            let path = directory.path.join(&name);
            let metadata = fs::symlink_metadata(&path).map_err(|e| session_io(&path, e))?;
            if metadata.is_dir() {
                let session_device = session
                    .handle
                    .metadata()
                    .map_err(|e| session_io(&session.path, e))?
                    .dev();
                if metadata.dev() != session_device {
                    return Err(session_io(
                        &path,
                        std::io::Error::other("retention never traverses a mounted filesystem"),
                    ));
                }
                let child = JsonDirectory::open(&path)?;
                // st_dev alone cannot detect a bind mount of another directory
                // from the same filesystem. Pin and compare kernel mount IDs.
                if directory_mount_id(&child)? != mount {
                    return Err(session_io(
                        &path,
                        std::io::Error::other("retention never traverses a mounted directory"),
                    ));
                }
                if !prune_contents(lock, session, &child, mount, depth + 1, budget)? {
                    return Ok(false);
                }
                child.revalidate()?;
                unlink(directory, &name, true)?;
            } else {
                unlink(directory, &name, false)?;
            }
        }
    }

    pub(super) fn remove_manual(
        lock: &SessionCleanupLock,
        root_path: &Path,
        session_id: &str,
        retention: Duration,
    ) -> Result<(), SessionError> {
        let root = JsonDirectory::open(root_path)?;
        let path = root.path.join(session_id);
        let identity = fs::symlink_metadata(&path).map_err(|e| session_io(&path, e))?;
        let pending = Pending {
            session_id: session_id.to_owned(),
            device: identity.dev(),
            inode: identity.ino(),
        };
        let mut budget = Budget {
            started: Instant::now(),
            limits: Limits {
                tree_nodes: usize::MAX,
                wall: WallDuration::MAX,
                ..Limits::default()
            },
            report: Report::default(),
        };
        if prune_session(lock, &root, &pending, retention, &mut budget)? {
            Ok(())
        } else {
            Err(session_io(
                &path,
                std::io::Error::other("incomplete session removal"),
            ))
        }
    }

    pub(super) fn directory_mount_id(directory: &JsonDirectory) -> Result<u64, SessionError> {
        use std::io::Read;
        let path = PathBuf::from(format!(
            "/proc/self/fdinfo/{}",
            directory.handle.as_raw_fd()
        ));
        let mut bytes = Vec::new();
        File::open(&path)
            .map_err(|e| session_io(&path, e))?
            .take(4097)
            .read_to_end(&mut bytes)
            .map_err(|e| session_io(&path, e))?;
        if bytes.len() > 4096 {
            return Err(session_io(
                &path,
                std::io::Error::other("directory fdinfo exceeds retention bound"),
            ));
        }
        let text = std::str::from_utf8(&bytes).map_err(|e| {
            session_io(
                &path,
                std::io::Error::new(std::io::ErrorKind::InvalidData, e),
            )
        })?;
        let mut ids = text.lines().filter_map(|line| line.strip_prefix("mnt_id:"));
        let id = ids
            .next()
            .and_then(|value| value.trim().parse::<u64>().ok())
            .filter(|value| *value > 0);
        if ids.next().is_some() {
            return Err(session_io(
                &path,
                std::io::Error::other("ambiguous directory mount identity"),
            ));
        }
        id.ok_or_else(|| {
            session_io(
                &path,
                std::io::Error::other("directory mount identity unavailable"),
            )
        })
    }

    fn unlink(
        directory: &JsonDirectory,
        name: &std::ffi::OsStr,
        is_dir: bool,
    ) -> Result<(), SessionError> {
        directory.revalidate()?;
        let path = directory.path.join(name);
        let name = artifact_name(name).map_err(|e| session_io(&path, e))?;
        // SAFETY: both arguments are live, the name is a single component, and
        // unlinkat never follows a symlink or recurses into a directory.
        let result = unsafe {
            libc::unlinkat(
                directory.handle.as_raw_fd(),
                name.as_ptr(),
                if is_dir { libc::AT_REMOVEDIR } else { 0 },
            )
        };
        if result != 0 {
            return Err(session_io(&path, std::io::Error::last_os_error()));
        }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn fixture(root: &Path, suffix: &str, old: bool, state: SessionState) -> PathBuf {
            let id = SessionId(format!("pt-20260101-000000-{suffix}"));
            assert!(SessionId::parse(&id.0).is_some());
            let path = root.join(&id.0);
            fs::create_dir_all(path.join("action")).unwrap();
            let mut manifest = SessionManifest::new(&id, None, SessionMode::RobotPlan, None);
            manifest.state = state;
            if old {
                manifest.timing.created_at = (Utc::now() - Duration::days(30)).to_rfc3339();
            }
            fs::write(
                path.join(MANIFEST_FILE),
                serde_json::to_vec(&manifest).unwrap(),
            )
            .unwrap();
            path
        }

        fn limits() -> Limits {
            Limits {
                entries: 5,
                sessions: 2,
                tree_nodes: 32,
                wall: WallDuration::from_secs(5),
            }
        }

        #[test]
        fn bounded_retention_continues_past_preserved_sessions_and_skips_large_payload_reads() {
            let temp = tempfile::tempdir().unwrap();
            let store = SessionStore::at_data_dir(temp.path());
            fs::create_dir(&store.sessions_root).unwrap();
            let mut kept = Vec::new();
            let mut old = Vec::new();
            for index in 0..20u8 {
                let suffix = format!("aaa{}", char::from(b'a' + index));
                kept.push(fixture(
                    &store.sessions_root,
                    &suffix,
                    false,
                    SessionState::Planned,
                ));
            }
            for index in 0..12u8 {
                let suffix = format!("bbb{}", char::from(b'a' + index));
                old.push(fixture(
                    &store.sessions_root,
                    &suffix,
                    true,
                    SessionState::Completed,
                ));
            }
            // Retention needs only manifest/ownership evidence. A huge journal
            // must not be read just to compute the session-list action count.
            File::create(old[0].join("action/outcomes.jsonl"))
                .unwrap()
                .set_len(128 * 1024 * 1024)
                .unwrap();
            let mut completed = false;
            for _ in 0..150 {
                let report = run_limited(&store, Duration::days(7), limits(), false).unwrap();
                assert!(report.entries <= 5);
                assert!(report.sessions <= 2);
                assert!(report.tree_nodes <= 32);
                assert!(report.errors.is_empty(), "{:?}", report.errors);
                if report.complete {
                    completed = true;
                    break;
                }
            }
            assert!(completed, "cursor must finish despite a preserved prefix");
            assert!(old.iter().all(|path| !path.exists()));
            assert!(kept.iter().all(|path| path.join(MANIFEST_FILE).is_file()));
            assert!(store.sessions_root.join(".last_gc").is_file());
        }

        #[test]
        fn bounded_retention_resumes_large_trees_with_the_manifest_intact() {
            let temp = tempfile::tempdir().unwrap();
            let store = SessionStore::at_data_dir(temp.path());
            let old = fixture(&store.sessions_root, "tree", true, SessionState::Planned);
            let nested = old.join("scan/probes/nested");
            fs::create_dir_all(&nested).unwrap();
            for index in 0..90 {
                fs::write(nested.join(index.to_string()), b"old probe").unwrap();
            }
            let mut partial = false;
            let bounded = Limits {
                tree_nodes: 24,
                ..limits()
            };
            for _ in 0..100 {
                let report = run_limited(&store, Duration::days(7), bounded, true).unwrap();
                assert!(report.tree_nodes <= 24);
                assert!(report.errors.is_empty(), "{:?}", report.errors);
                if !old.exists() {
                    break;
                }
                if report.tree_nodes > 0 {
                    partial = true;
                    assert!(old.join(MANIFEST_FILE).is_file());
                    assert!(
                        !store.sessions_root.join(".last_gc").exists(),
                        "unfinished work must not be hidden behind the hourly throttle"
                    );
                }
            }
            assert!(partial, "fixture must require more than one bounded batch");
            assert!(
                !old.exists(),
                "partial tree removal must make progress each batch"
            );
        }

        #[test]
        fn bounded_retention_preserves_execution_reversals_and_unreadable_manifests() {
            let temp = tempfile::tempdir().unwrap();
            let store = SessionStore::at_data_dir(temp.path());
            let executing = fixture(&store.sessions_root, "exec", true, SessionState::Executing);
            let reversals = fixture(&store.sessions_root, "undo", true, SessionState::Completed);
            fs::create_dir(reversals.join("action/reversals")).unwrap();
            let malformed = fixture(&store.sessions_root, "badx", true, SessionState::Completed);
            fs::write(malformed.join(MANIFEST_FILE), b"partial").unwrap();
            let missing = store.sessions_root.join("pt-20260101-000000-none");
            fs::create_dir(&missing).unwrap();
            let outside = temp.path().join("outside");
            fs::create_dir(&outside).unwrap();
            fs::write(outside.join("important"), b"retained").unwrap();
            let old = fixture(&store.sessions_root, "link", true, SessionState::Cancelled);
            std::os::unix::fs::symlink(&outside, old.join("linked-artifacts")).unwrap();
            for _ in 0..50 {
                let report = run_limited(&store, Duration::days(7), limits(), false).unwrap();
                if report.complete {
                    break;
                }
            }
            assert!(executing.exists());
            assert!(reversals.join("action/reversals").exists());
            assert_eq!(fs::read(malformed.join(MANIFEST_FILE)).unwrap(), b"partial");
            assert!(missing.exists());
            assert_eq!(fs::read(outside.join("important")).unwrap(), b"retained");
            assert!(!old.exists());
        }

        #[test]
        fn bounded_retention_lock_and_zero_budget_do_not_delay_a_later_retry() {
            let temp = tempfile::tempdir().unwrap();
            let store = SessionStore::at_data_dir(temp.path());
            let old = fixture(&store.sessions_root, "oldx", true, SessionState::Completed);
            let execution = SessionCleanupLock::acquire(&store.sessions_root).unwrap();
            assert!(run_limited(&store, Duration::days(7), limits(), true).is_err());
            assert!(!store.sessions_root.join(PROGRESS_FILE).exists());
            assert!(!store.sessions_root.join(".last_gc").exists());
            drop(execution);
            let zero = Limits {
                wall: WallDuration::ZERO,
                ..limits()
            };
            let report = run_limited(&store, Duration::days(7), zero, true).unwrap();
            assert_eq!(report.entries, 0);
            assert!(old.exists());
            assert!(!store.sessions_root.join(".last_gc").exists());
            for _ in 0..30 {
                let report = run_limited(&store, Duration::days(7), limits(), true).unwrap();
                if report.complete {
                    break;
                }
            }
            assert!(!old.exists());
        }

        #[test]
        fn bounded_retention_rejects_redirected_or_malformed_progress_without_deletion() {
            for symlink in [false, true] {
                let temp = tempfile::tempdir().unwrap();
                let store = SessionStore::at_data_dir(temp.path());
                let old = fixture(&store.sessions_root, "oldx", true, SessionState::Completed);
                let state = store.sessions_root.join(PROGRESS_FILE);
                if symlink {
                    let outside = temp.path().join("outside.json");
                    fs::write(&outside, b"{}").unwrap();
                    std::os::unix::fs::symlink(&outside, &state).unwrap();
                } else {
                    fs::write(&state, b"partial").unwrap();
                }
                assert!(run_limited(&store, Duration::days(7), limits(), false).is_err());
                assert!(old.join(MANIFEST_FILE).exists());
            }
        }
    }
}

const MAX_HISTORY_RECORD_BYTES: u64 = 1024 * 1024;

fn history_data_error(path: &Path, message: &str) -> SessionError {
    SessionError::Io {
        path: path.to_path_buf(),
        source: std::io::Error::new(std::io::ErrorKind::InvalidData, message),
    }
}

fn open_history_file(path: &Path) -> Result<std::fs::File, SessionError> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    }
    let file = options.open(path).map_err(|source| SessionError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let metadata = file.metadata().map_err(|source| SessionError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !metadata.is_file() {
        return Err(history_data_error(path, "expected a regular history file"));
    }
    Ok(file)
}

/// A fixed-size proof per discovered session, never a cache of journal rows.
/// Both streams are collected in the existing single pass and checked before a
/// global result is returned, regardless of journal order or output limits.
#[derive(Default)]
struct ControlHistoryMirrors {
    parents: std::collections::HashMap<String, Option<String>>,
    streams: std::collections::HashMap<String, ControlHistoryStreams>,
}

#[derive(Default)]
struct ControlHistoryStreams {
    canonical: ControlHistoryDigest,
    mirrored: ControlHistoryDigest,
}

#[derive(Default)]
struct ControlHistoryDigest {
    count: u64,
    digest: sha2::Sha256,
}

impl ControlHistoryMirrors {
    /// Return true only for a parent row whose omission must be proven by
    /// matching the complete ordered canonical stream at the end of the query.
    fn record(
        &mut self,
        path: &Path,
        session_id: &SessionId,
        line_number: u64,
        outcome: &serde_json::Value,
    ) -> Result<bool, SessionError> {
        use sha2::Digest;

        let Some(owner) = outcome
            .get("control_session_id")
            .and_then(serde_json::Value::as_str)
            .filter(|owner| SessionId::parse(owner).is_some())
        else {
            // An invalid reference cannot hide an otherwise readable attempt.
            return Ok(false);
        };
        let mirrored = owner != session_id.0.as_str();
        if mirrored
            && self.parents.get(owner).and_then(Option::as_deref) != Some(session_id.0.as_str())
        {
            return Err(history_data_error(
                path,
                &format!(
                    "journal line {line_number} references missing or unrelated canonical control session {owner}"
                ),
            ));
        }
        // Only self-tagged child rows belong to the canonical control stream.
        // Later ordinary apply outcomes remain independent visible history.
        let streams = self.streams.entry(owner.to_string()).or_default();
        let stream = if mirrored {
            &mut streams.mirrored
        } else {
            &mut streams.canonical
        };
        let encoded = serde_json::to_vec(outcome).map_err(|source| SessionError::Json {
            path: path.to_path_buf(),
            source,
        })?;
        // Length framing preserves full row boundaries as well as row order.
        stream.digest.update((encoded.len() as u64).to_le_bytes());
        stream.digest.update(&encoded);
        stream.count += 1;
        Ok(mirrored)
    }

    fn validate(self, sessions_root: &Path) -> Result<(), SessionError> {
        use sha2::Digest;

        for (owner, streams) in self.streams {
            // A crash can leave only the child journal. With no parent mirrors
            // omitted there is no deduplication claim that needs proving.
            if streams.mirrored.count == 0 {
                continue;
            }
            if streams.canonical.count == 0
                || streams.canonical.count != streams.mirrored.count
                || streams.canonical.digest.finalize() != streams.mirrored.digest.finalize()
            {
                return Err(history_data_error(
                    &sessions_root.join(owner).join("action/outcomes.jsonl"),
                    "canonical control outcomes do not match the complete ordered parent mirror stream",
                ));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
fn read_action_history_journal(
    file: std::fs::File,
    path: &Path,
    session_id: &SessionId,
    limit: usize,
    byte_limit: usize,
    control_mirrors: Option<&mut ControlHistoryMirrors>,
) -> Result<(Vec<ActionHistoryEntry>, u64, usize), SessionError> {
    let filter = ActionHistoryFilter::default();
    let cancel = AtomicBool::new(false);
    let (entries, count, bytes, _) = read_action_history_journal_bounded(
        file,
        path,
        session_id,
        limit,
        byte_limit,
        control_mirrors,
        &filter,
        &cancel,
    )?;
    Ok((entries, count, bytes))
}

#[allow(clippy::too_many_arguments)]
fn read_action_history_journal_bounded(
    file: std::fs::File,
    path: &Path,
    session_id: &SessionId,
    limit: usize,
    byte_limit: usize,
    mut control_mirrors: Option<&mut ControlHistoryMirrors>,
    filter: &ActionHistoryFilter,
    cancel: &AtomicBool,
) -> Result<(Vec<ActionHistoryEntry>, u64, usize, bool), SessionError> {
    use std::io::{BufRead, Read};
    let length = file
        .metadata()
        .map_err(|source| SessionError::Io {
            path: path.to_path_buf(),
            source,
        })?
        .len();
    // A concurrent append cannot make the query chase an ever-growing journal.
    let mut reader = std::io::BufReader::new(file.take(length));
    let mut latest = std::collections::VecDeque::new();
    let mut line = Vec::new();
    let mut line_number = 0_u64;
    let mut count = 0_u64;
    let mut retained_bytes = 0;
    let mut has_admissions = false;
    let mut complete_tail = true;
    loop {
        if cancel.load(AtomicOrdering::Relaxed) {
            return Ok((Vec::new(), 0, 0, true));
        }
        line.clear();
        let bytes = (&mut reader)
            .take(MAX_HISTORY_RECORD_BYTES + 1)
            .read_until(b'\n', &mut line)
            .map_err(|source| SessionError::Io {
                path: path.to_path_buf(),
                source,
            })?;
        if bytes == 0 {
            break;
        }
        complete_tail = line.ends_with(b"\n");
        line_number += 1;
        if bytes as u64 > MAX_HISTORY_RECORD_BYTES {
            return Err(history_data_error(
                path,
                &format!("journal line {line_number} exceeds 1 MiB"),
            ));
        }
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let outcome: serde_json::Value = serde_json::from_slice(&line).map_err(|error| {
            history_data_error(path, &format!("journal line {line_number}: {error}"))
        })?;
        // Validate the execution-record contract without dropping additional
        // refusal reasons, guardrail diagnostics, or future audit fields.
        serde_json::from_value::<crate::verify::SavedActionOutcome>(outcome.clone()).map_err(
            |error| history_data_error(path, &format!("journal line {line_number}: {error}")),
        )?;
        let admission = outcome["status"] == "execution_started";
        has_admissions |= admission;
        // Validate every row before filtering, including skipped and refused
        // attempts. Mirrors consume neither row nor byte capacity; the complete
        // child proof is checked even when no result rows can be retained.
        if let Some(mirrors) = control_mirrors.as_deref_mut() {
            if mirrors.record(path, session_id, line_number, &outcome)? {
                continue;
            }
        }
        // Admission is evidence that execution may have started, not a result.
        // Preserve it in mirror proofs, but do not let it claim completion or
        // consume result capacity at the expense of an actual terminal attempt.
        if admission {
            continue;
        }
        if !filter.matches_outcome(&outcome) {
            continue;
        }
        count += 1;
        if limit > 0 {
            latest.push_back((
                ActionHistoryEntry {
                    session_id: session_id.0.clone(),
                    journal_line: line_number,
                    outcome,
                },
                bytes,
            ));
            retained_bytes += bytes;
            while latest.len() > limit || retained_bytes > byte_limit {
                if let Some((_, removed_bytes)) = latest.pop_front() {
                    retained_bytes -= removed_bytes;
                }
            }
        }
    }
    if reader.get_ref().limit() != 0 {
        return Err(history_data_error(
            path,
            "journal was truncated while being read",
        ));
    }
    if has_admissions && !complete_tail {
        return Err(history_data_error(
            path,
            "execution journal has an incomplete final record",
        ));
    }
    Ok((
        latest.into_iter().rev().map(|(entry, _)| entry).collect(),
        count,
        retained_bytes,
        false,
    ))
}

/// This lock uses the same stable inode and flock protocol as main's
/// `.execution-policy-lock`. It is never removed or truncated by retention.
struct SessionCleanupLock {
    #[cfg(unix)]
    file: std::fs::File,
    #[cfg(unix)]
    path: PathBuf,
    #[cfg(unix)]
    directory: std::fs::File,
    #[cfg(unix)]
    sessions_root: PathBuf,
}

impl SessionCleanupLock {
    #[cfg(unix)]
    fn acquire(sessions_root: &Path) -> std::io::Result<Self> {
        use std::os::{fd::AsRawFd, unix::fs::OpenOptionsExt};
        let data_directory = sessions_root
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "session root has no execution data directory",
                )
            })?;
        let path = data_directory.join(".execution-policy-lock");
        let directory = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(sessions_root)?;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(&path)?;
        // SAFETY: file owns a live descriptor; flock only acquires its advisory lock.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let lock = Self {
            file,
            path,
            directory,
            sessions_root: sessions_root.to_path_buf(),
        };
        lock.revalidate()?;
        Ok(lock)
    }

    #[cfg(not(unix))]
    fn acquire(_sessions_root: &Path) -> std::io::Result<Self> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "session retention requires the shared execution-policy file lock",
        ))
    }

    #[cfg(unix)]
    fn revalidate(&self) -> std::io::Result<()> {
        use std::os::unix::fs::MetadataExt;
        let opened = self.file.metadata()?;
        let current = std::fs::symlink_metadata(&self.path)?;
        let opened_directory = self.directory.metadata()?;
        let current_directory = std::fs::symlink_metadata(&self.sessions_root)?;
        // SAFETY: geteuid only reads the caller's effective credentials.
        let uid = unsafe { libc::geteuid() };
        if !opened.is_file()
            || !current.is_file()
            || opened.nlink() != 1
            || opened.uid() != uid
            || current.uid() != uid
            || current.mode() & 0o022 != 0
            || opened.dev() != current.dev()
            || opened.ino() != current.ino()
            || !current_directory.is_dir()
            || opened_directory.dev() != current_directory.dev()
            || opened_directory.ino() != current_directory.ino()
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "execution-policy lock identity, ownership or permissions changed",
            ));
        }
        Ok(())
    }

    #[cfg(not(unix))]
    fn revalidate(&self) -> std::io::Result<()> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "session retention requires the shared execution-policy file lock",
        ))
    }
}

impl Drop for SessionCleanupLock {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            // SAFETY: this guard still owns the descriptor acquired above.
            unsafe {
                libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
            }
        }
    }
}

/// Absence is the only evidence that permits ordinary retention. Even an empty
/// directory can be a crash-interrupted prepare; a malformed file or lookup
/// failure must not erase the only path to the original controller settings.
fn retention_has_reversal_artifacts(session_path: &Path) -> bool {
    let action_path = session_path.join(ACTION_DIR);
    match std::fs::symlink_metadata(&action_path) {
        Ok(metadata) if !metadata.is_dir() => return true,
        Err(error) => return error.kind() != std::io::ErrorKind::NotFound,
        Ok(_) => {}
    }
    !matches!(
        std::fs::symlink_metadata(action_path.join("reversals")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound
    )
}

fn retention_requires_preservation(
    session_path: &Path,
    expected_session_id: &str,
    older_than: Duration,
) -> bool {
    if retention_has_reversal_artifacts(session_path) {
        return true;
    }
    let inspect = || -> Option<bool> {
        use std::io::Read;
        if session_path.file_name()?.to_str()? != expected_session_id {
            return None;
        }
        let directory_metadata = std::fs::symlink_metadata(session_path).ok()?;
        if !directory_metadata.is_dir() {
            return None;
        }
        let manifest_path = session_path.join(MANIFEST_FILE);
        let mut options = std::fs::OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
        }
        let file = options.open(&manifest_path).ok()?;
        let metadata = file.metadata().ok()?;
        const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;
        if !metadata.is_file() || metadata.len() > MAX_MANIFEST_BYTES {
            return None;
        }
        let mut content = Vec::new();
        file.take(MAX_MANIFEST_BYTES + 1)
            .read_to_end(&mut content)
            .ok()?;
        if content.len() as u64 > MAX_MANIFEST_BYTES {
            return None;
        }
        let manifest: SessionManifest = serde_json::from_slice(&content).ok()?;
        if manifest.session_id != expected_session_id {
            return None;
        }
        if manifest.state == SessionState::Executing {
            return Some(true);
        }
        // A pressure incident can remain active longer than the ordinary
        // retention window. Scanning here means ongoing observation, not action
        // execution; only confirmed recovery moves the alert to Completed.
        if manifest.mode == SessionMode::DaemonAlert && manifest.state == SessionState::Scanning {
            return Some(true);
        }
        let created = DateTime::parse_from_rfc3339(&manifest.timing.created_at)
            .map(|value| value.with_timezone(&Utc))
            .ok()
            .or_else(|| metadata.modified().ok().map(DateTime::<Utc>::from))?;
        if Utc::now().signed_duration_since(created) < older_than {
            return Some(true);
        }
        let current_directory = std::fs::symlink_metadata(session_path).ok()?;
        let current_manifest = std::fs::symlink_metadata(&manifest_path).ok()?;
        if !current_directory.is_dir() || !current_manifest.is_file() {
            return None;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if current_directory.dev() != directory_metadata.dev()
                || current_directory.ino() != directory_metadata.ino()
                || current_manifest.dev() != metadata.dev()
                || current_manifest.ino() != metadata.ino()
                || current_manifest.mtime() != metadata.mtime()
                || current_manifest.mtime_nsec() != metadata.mtime_nsec()
            {
                return None;
            }
        }
        Some(retention_has_reversal_artifacts(session_path))
    };
    inspect().unwrap_or(true)
}

#[derive(Debug, Clone)]
pub struct SessionHandle {
    pub id: SessionId,
    pub dir: PathBuf,
}

impl SessionHandle {
    pub fn manifest_path(&self) -> PathBuf {
        self.dir.join(MANIFEST_FILE)
    }

    pub fn context_path(&self) -> PathBuf {
        self.dir.join(CONTEXT_FILE)
    }

    pub fn capabilities_path(&self) -> PathBuf {
        self.dir.join(CAPABILITIES_FILE)
    }

    pub fn snapshot_path(&self) -> PathBuf {
        self.dir.join(SNAPSHOT_FILE)
    }

    pub fn read_manifest(&self) -> Result<SessionManifest, SessionError> {
        let path = self.manifest_path();
        let content = std::fs::read_to_string(&path).map_err(|e| SessionError::Io {
            path: path.clone(),
            source: e,
        })?;
        serde_json::from_str(&content).map_err(|e| SessionError::Json { path, source: e })
    }

    pub fn read_context(&self) -> Result<SessionContext, SessionError> {
        let path = self.context_path();
        let content = std::fs::read_to_string(&path).map_err(|e| SessionError::Io {
            path: path.clone(),
            source: e,
        })?;
        serde_json::from_str(&content).map_err(|e| SessionError::Json { path, source: e })
    }

    pub fn write_manifest(&self, manifest: &SessionManifest) -> Result<(), SessionError> {
        write_json_pretty(&self.manifest_path(), manifest)
    }

    pub fn write_context(&self, ctx: &SessionContext) -> Result<(), SessionError> {
        write_json_pretty(&self.context_path(), ctx)
    }

    pub fn write_capabilities_json(&self, raw_json: &str) -> Result<(), SessionError> {
        // Best-effort: if invalid JSON, still store as a JSON string wrapper to keep file parseable.
        let value: serde_json::Value = match serde_json::from_str(raw_json) {
            Ok(v) => v,
            Err(_) => serde_json::json!({ "raw": raw_json }),
        };
        write_json_pretty(&self.capabilities_path(), &value)
    }

    pub fn write_snapshot(&self, snapshot: &SessionSnapshot) -> Result<(), SessionError> {
        write_json_pretty(&self.snapshot_path(), snapshot)
    }

    pub fn update_state(&self, new_state: SessionState) -> Result<SessionManifest, SessionError> {
        let mut manifest = self.read_manifest()?;
        manifest.record_state(new_state);
        self.write_manifest(&manifest)?;
        Ok(manifest)
    }
}

/// Count candidates from plan.json if it exists.
fn count_candidates(session_dir: &Path) -> Option<u32> {
    let plan_path = session_dir.join(DECISION_DIR).join("plan.json");
    if !plan_path.exists() {
        return None;
    }
    let content = std::fs::read_to_string(&plan_path).ok()?;
    let value: serde_json::Value = serde_json::from_str(&content).ok()?;
    value
        .get("candidates")
        .and_then(|c| c.as_array())
        .map(|arr| arr.len() as u32)
        .or_else(|| {
            value
                .get("summary")
                .and_then(|s| s.get("candidates_returned"))
                .and_then(|v| v.as_u64())
                .map(|v| v as u32)
        })
        .or_else(|| {
            value
                .get("gates_summary")
                .and_then(|g| g.get("total_candidates"))
                .and_then(|v| v.as_u64())
                .map(|v| v as u32)
        })
        .or_else(|| {
            value
                .get("actions")
                .and_then(|a| a.as_array())
                .map(|arr| arr.len() as u32)
        })
}

/// Count actions from outcomes.jsonl if it exists.
fn count_actions(session_dir: &Path) -> Option<u32> {
    let outcomes_path = session_dir.join(ACTION_DIR).join("outcomes.jsonl");
    if !outcomes_path.exists() {
        return None;
    }
    let content = std::fs::read_to_string(&outcomes_path).ok()?;
    let count = content.lines().filter(|l| !l.trim().is_empty()).count();
    Some(count as u32)
}

/// Default session retention in days (README: `PROCESS_TRIAGE_RETENTION`, default 7).
const DEFAULT_RETENTION_DAYS: i64 = 7;

/// Parse `PROCESS_TRIAGE_RETENTION` (whole days). `None` disables automatic cleanup.
fn retention_from_env(value: Option<String>) -> Option<Duration> {
    match value.as_deref().map(str::trim) {
        None | Some("") => Some(Duration::days(DEFAULT_RETENTION_DAYS)),
        Some(v) if matches!(v.to_ascii_lowercase().as_str(), "0" | "off" | "never") => None,
        Some(v) => Some(
            v.parse::<i64>()
                .ok()
                .filter(|d| *d > 0)
                .and_then(Duration::try_days)
                .unwrap_or_else(|| Duration::days(DEFAULT_RETENTION_DAYS)),
        ),
    }
}

fn resolve_sessions_root() -> Result<PathBuf, SessionError> {
    // 1) Explicit override: PROCESS_TRIAGE_DATA
    if let Ok(dir) = std::env::var(ENV_DATA_DIR) {
        return Ok(PathBuf::from(dir).join(SESSIONS_DIR_NAME));
    }

    // 2) XDG_DATA_HOME
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
        return Ok(PathBuf::from(xdg).join(DIR_NAME).join(SESSIONS_DIR_NAME));
    }

    // 3) Platform default (dirs)
    if let Some(base) = dirs::data_dir() {
        return Ok(base.join(DIR_NAME).join(SESSIONS_DIR_NAME));
    }

    Err(SessionError::DataDirUnavailable)
}

/// Atomically publish a complete JSON artifact and synchronize its directory.
///
/// Failures before rename leave an existing artifact untouched. A directory-sync
/// failure after rename is reported, but the complete new artifact may already
/// be visible; callers must not interpret an error as a rollback. Failed private
/// temporary files are retained rather than deleting possible recovery evidence.
pub fn write_json_pretty<T: Serialize>(path: &Path, value: &T) -> Result<(), SessionError> {
    let content = serde_json::to_vec_pretty(value).map_err(|e| SessionError::Json {
        path: path.to_path_buf(),
        source: e,
    })?;
    publish_json_bytes(path, &content)
}

/// Publish an already serialized JSON artifact without changing any bytes.
///
/// This is intended for exact configuration backups: whitespace and fields not
/// known to the current typed model are preserved. Invalid JSON is rejected
/// before creating directories or temporary files. Publication uses the same
/// private inode, synchronization and path checks as [`write_json_pretty`],
/// including its post-publication directory-sync error semantics.
pub fn write_serialized_json(path: &Path, content: &[u8]) -> Result<(), SessionError> {
    serde_json::from_slice::<serde::de::IgnoredAny>(content).map_err(|source| {
        SessionError::Json {
            path: path.to_path_buf(),
            source,
        }
    })?;
    publish_json_bytes(path, content)
}

/// Publish JSON relative to a caller-held parent directory, preserving its identity.
///
/// The parent must already exist and still be the directory containing `path`.
/// It is never reopened or recreated. A substituted parent is rejected before
/// creating a temporary file; all publication operations use the supplied inode.
/// As with [`write_serialized_json`], an error after rename can leave the complete
/// replacement visible, so callers must retain their recovery evidence.
pub fn write_serialized_json_at(
    path: &Path,
    parent: &std::fs::File,
    content: &[u8],
) -> Result<(), SessionError> {
    serde_json::from_slice::<serde::de::IgnoredAny>(content).map_err(|source| {
        SessionError::Json {
            path: path.to_path_buf(),
            source,
        }
    })?;
    #[cfg(unix)]
    {
        let directory = JsonDirectory::from_file(artifact_parent(path), parent)?;
        directory.sync_parent_entry(&std::fs::File::sync_all)?;
        let temporary = format!(".pt-json-{}.tmp", uuid::Uuid::new_v4());
        write_json_bytes_in_directory(
            path,
            &directory,
            content,
            temporary.as_ref(),
            std::fs::File::sync_all,
        )
    }
    #[cfg(not(unix))]
    {
        let _ = parent;
        Err(session_io(
            path,
            std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "durable session publication requires Unix directory synchronization",
            ),
        ))
    }
}

/// Retain an exact JSON artifact outside its active name without deleting it.
///
/// Both parents are caller-held descriptors whose current path identities must
/// still match. The source must be a regular, singly linked file containing
/// `expected` bytes, and an existing destination is never replaced. Callers must
/// serialize writers while checking the source and retiring it. A rename can
/// succeed before a later sync error. Failures trigger no cleanup or retry;
/// callers must inspect both names when recovering an uncertain result.
pub fn retire_serialized_json_at(
    source: &Path,
    source_parent: &std::fs::File,
    destination: &Path,
    destination_parent: &std::fs::File,
    expected: &[u8],
) -> Result<(), SessionError> {
    serde_json::from_slice::<serde::de::IgnoredAny>(expected).map_err(|error| {
        SessionError::Json {
            path: source.to_path_buf(),
            source: error,
        }
    })?;
    #[cfg(unix)]
    {
        retire_json_bytes(
            source,
            source_parent,
            destination,
            destination_parent,
            expected,
            std::fs::File::sync_all,
        )
    }
    #[cfg(not(unix))]
    {
        let _ = (source_parent, destination, destination_parent);
        Err(session_io(
            source,
            std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "durable artifact retirement requires Unix directory synchronization",
            ),
        ))
    }
}

fn publish_json_bytes(path: &Path, content: &[u8]) -> Result<(), SessionError> {
    // Randomness prevents same-process writers from sharing a temporary path;
    // exclusive creation, rather than randomness, enforces collision safety.
    let temporary = format!(".pt-json-{}.tmp", uuid::Uuid::new_v4());
    write_json_bytes(path, content, temporary.as_ref(), std::fs::File::sync_all)
}

fn session_io(path: &Path, source: std::io::Error) -> SessionError {
    SessionError::Io {
        path: path.to_path_buf(),
        source,
    }
}

#[cfg(unix)]
fn artifact_parent(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

#[cfg(unix)]
fn artifact_name(name: &std::ffi::OsStr) -> Result<std::ffi::CString, std::io::Error> {
    use std::os::unix::ffi::OsStrExt;
    if name.is_empty() || Path::new(name).file_name() != Some(name) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "artifact name must be one normal path component",
        ));
    }
    std::ffi::CString::new(name.as_bytes())
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidInput, error))
}

/// An append-only JSONL journal pinned before any externally visible action.
///
/// Callers serialize writers with their execution lock and retain this handle
/// through the last checkpoint. Neither an existing symlink/device nor a later
/// replacement of the file or its directory can redirect writes. A failed
/// checkpoint may already have published bytes, so the handle refuses retries.
#[derive(Debug)]
pub struct DurableJsonlJournal {
    path: PathBuf,
    #[cfg(unix)]
    directory: JsonDirectory,
    #[cfg(unix)]
    file: std::fs::File,
    #[cfg(unix)]
    expected_len: u64,
    failed: bool,
}

impl DurableJsonlJournal {
    /// Preflight the actual destination and synchronize its directory entry.
    /// Existing bytes are never truncated, repaired or replaced.
    pub fn open(path: &Path) -> Result<Self, SessionError> {
        #[cfg(unix)]
        {
            use std::os::fd::{AsRawFd, FromRawFd};
            use std::os::unix::fs::{FileExt, MetadataExt};
            let name = path.file_name().ok_or_else(|| {
                session_io(path, std::io::Error::other("journal has no filename"))
            })?;
            let component = artifact_name(name).map_err(|error| session_io(path, error))?;
            let directory = JsonDirectory::create(artifact_parent(path))?;
            directory.revalidate()?;
            // SAFETY: the live directory fd and validated single-component name
            // remain valid. NONBLOCK makes FIFO/device rejection nonblocking.
            let fd = unsafe {
                libc::openat(
                    directory.handle.as_raw_fd(),
                    component.as_ptr(),
                    libc::O_RDWR
                        | libc::O_APPEND
                        | libc::O_CREAT
                        | libc::O_NOFOLLOW
                        | libc::O_NONBLOCK
                        | libc::O_CLOEXEC,
                    0o600 as libc::c_uint,
                )
            };
            if fd < 0 {
                return Err(session_io(path, std::io::Error::last_os_error()));
            }
            // SAFETY: ownership of this newly opened fd is transferred once.
            let file = unsafe { std::fs::File::from_raw_fd(fd) };
            let metadata = file.metadata().map_err(|error| session_io(path, error))?;
            if !metadata.is_file() || metadata.nlink() != 1 {
                return Err(session_io(
                    path,
                    std::io::Error::other("journal must be a regular, singly linked file"),
                ));
            }
            let expected_len = metadata.len();
            if expected_len > 0 {
                let mut tail = [0];
                if file
                    .read_at(&mut tail, expected_len - 1)
                    .map_err(|error| session_io(path, error))?
                    != 1
                    || tail != *b"\n"
                {
                    return Err(session_io(
                        path,
                        std::io::Error::other("journal has an incomplete final record"),
                    ));
                }
            }
            let journal = Self {
                path: path.to_path_buf(),
                directory,
                file,
                expected_len,
                failed: false,
            };
            journal.validate()?;
            journal
                .file
                .sync_all()
                .map_err(|error| session_io(path, error))?;
            journal
                .directory
                .handle
                .sync_all()
                .map_err(|error| session_io(artifact_parent(path), error))?;
            journal.validate()?;
            Ok(journal)
        }
        #[cfg(not(unix))]
        {
            Err(session_io(
                path,
                std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "durable journals require Unix directory synchronization",
                ),
            ))
        }
    }

    /// Refuse changed paths, new hard links, truncation or unexpected appends.
    pub fn validate(&self) -> Result<(), SessionError> {
        if self.failed {
            return Err(session_io(
                &self.path,
                std::io::Error::other(
                    "journal checkpoint failed; uncertain bytes must not be retried",
                ),
            ));
        }
        #[cfg(unix)]
        {
            validate_journal_file(&self.path, &self.directory, &self.file, self.expected_len)
        }
        #[cfg(not(unix))]
        {
            Err(session_io(
                &self.path,
                std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "durable journal unavailable",
                ),
            ))
        }
    }

    /// Bind previously validated bytes to this exact append destination.
    /// Reads use the held descriptor without changing its cursor. A different
    /// snapshot returns false; an invalid or replaced journal remains an error.
    pub fn matches_snapshot(&self, expected: &[u8]) -> Result<bool, SessionError> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileExt;
            self.matches_snapshot_with(expected, |file, buffer, offset| {
                file.read_exact_at(buffer, offset)
            })
        }
        #[cfg(not(unix))]
        {
            let _ = expected;
            self.validate().map(|()| false)
        }
    }

    #[cfg(unix)]
    fn matches_snapshot_with(
        &self,
        expected: &[u8],
        mut read: impl FnMut(&std::fs::File, &mut [u8], u64) -> std::io::Result<()>,
    ) -> Result<bool, SessionError> {
        self.validate()?;
        let mut matches = self.expected_len == expected.len() as u64;
        if matches {
            let mut buffer = [0; 8192];
            let mut offset = 0;
            for chunk in expected.chunks(buffer.len()) {
                let observed = &mut buffer[..chunk.len()];
                read(&self.file, observed, offset)
                    .map_err(|error| session_io(&self.path, error))?;
                if observed != chunk {
                    matches = false;
                    break;
                }
                offset += chunk.len() as u64;
            }
        }
        self.validate()?;
        Ok(matches)
    }

    /// Append complete serialized records and durably checkpoint before return.
    /// Serialization failure writes nothing and leaves the handle reusable.
    pub fn append<T: Serialize>(&mut self, records: &[T]) -> Result<(), SessionError> {
        if records.is_empty() {
            return Ok(());
        }
        let mut content = Vec::new();
        for record in records {
            serde_json::to_writer(&mut content, record).map_err(|source| SessionError::Json {
                path: self.path.clone(),
                source,
            })?;
            content.push(b'\n');
        }
        #[cfg(unix)]
        {
            self.append_bytes_with(
                &content,
                |mut file, bytes| {
                    use std::io::Write;
                    file.write_all(bytes)
                },
                std::fs::File::sync_all,
            )
        }
        #[cfg(not(unix))]
        {
            let _ = content;
            self.validate()
        }
    }

    #[cfg(unix)]
    fn append_bytes_with(
        &mut self,
        content: &[u8],
        write: impl FnOnce(&std::fs::File, &[u8]) -> std::io::Result<()>,
        synchronize: impl Fn(&std::fs::File) -> std::io::Result<()>,
    ) -> Result<(), SessionError> {
        self.validate()?;
        let next_len = self
            .expected_len
            .checked_add(content.len() as u64)
            .ok_or_else(|| {
                session_io(&self.path, std::io::Error::other("journal length overflow"))
            })?;
        self.failed = true;
        write(&self.file, content).map_err(|error| session_io(&self.path, error))?;
        synchronize(&self.file).map_err(|error| session_io(&self.path, error))?;
        synchronize(&self.directory.handle)
            .map_err(|error| session_io(&self.directory.path, error))?;
        validate_journal_file(&self.path, &self.directory, &self.file, next_len)?;
        self.expected_len = next_len;
        self.failed = false;
        Ok(())
    }
}

#[cfg(unix)]
fn validate_journal_file(
    path: &Path,
    directory: &JsonDirectory,
    file: &std::fs::File,
    expected_len: u64,
) -> Result<(), SessionError> {
    use std::os::unix::fs::MetadataExt;
    directory.revalidate()?;
    let name = path
        .file_name()
        .ok_or_else(|| session_io(path, std::io::Error::other("journal has no filename")))?;
    let current = directory.open_artifact(name)?;
    let saved = file.metadata().map_err(|error| session_io(path, error))?;
    let current = current
        .metadata()
        .map_err(|error| session_io(path, error))?;
    if !saved.is_file()
        || saved.nlink() != 1
        || current.nlink() != 1
        || saved.dev() != current.dev()
        || saved.ino() != current.ino()
        || saved.len() != expected_len
        || current.len() != expected_len
    {
        return Err(session_io(
            path,
            std::io::Error::other("journal identity or length changed"),
        ));
    }
    directory.revalidate()
}

/// Read existing journal bytes without following links or blocking on FIFOs.
/// Missing journals remain absent; this read never creates or repairs a file.
pub fn read_jsonl(path: &Path) -> Result<Option<Vec<u8>>, SessionError> {
    read_session_artifact_bounded(path, u64::MAX)
}

/// Read an existing raw session artifact through a pinned directory, rejecting
/// links, special files, changed identity and bytes beyond the caller's limit.
/// The limit is checked before allocating a content buffer and also bounds the
/// read itself. Missing artifacts remain absent; no bytes are created, repaired
/// or parsed, so callers can bind the complete original bytes to a digest.
pub fn read_session_artifact_bounded(
    path: &Path,
    maximum: u64,
) -> Result<Option<Vec<u8>>, SessionError> {
    #[cfg(unix)]
    {
        use std::io::Read;
        let directory = match JsonDirectory::open(artifact_parent(path)) {
            Ok(directory) => directory,
            Err(SessionError::Io { source, .. })
                if source.kind() == std::io::ErrorKind::NotFound =>
            {
                return Ok(None)
            }
            Err(error) => return Err(error),
        };
        let name = path
            .file_name()
            .ok_or_else(|| session_io(path, std::io::Error::other("journal has no filename")))?;
        let file = match directory.open_artifact(name) {
            Ok(file) => file,
            Err(SessionError::Io { source, .. })
                if source.kind() == std::io::ErrorKind::NotFound =>
            {
                directory.revalidate()?;
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        let len = file
            .metadata()
            .map_err(|error| session_io(path, error))?
            .len();
        validate_journal_file(path, &directory, &file, len)?;
        if len > maximum {
            return Err(session_io(
                path,
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("session artifact length {len} exceeds {maximum}-byte limit"),
                ),
            ));
        }
        // One extra byte detects growth without permitting an unbounded read.
        // The original length is revalidated after reading the pinned file.
        let read_limit = len.saturating_add(1).min(maximum.saturating_add(1));
        let mut content = Vec::new();
        (&file)
            .take(read_limit)
            .read_to_end(&mut content)
            .map_err(|error| session_io(path, error))?;
        validate_journal_file(path, &directory, &file, len)?;
        if content.len() as u64 != len {
            return Err(session_io(
                path,
                std::io::Error::other("journal changed while reading"),
            ));
        }
        Ok(Some(content))
    }
    #[cfg(not(unix))]
    {
        let _ = maximum;
        Err(session_io(
            path,
            std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "durable journal unavailable",
            ),
        ))
    }
}

/// Hold the parent inode throughout creation, synchronization and rename. Path
/// revalidation detects moved directories; descriptor-relative operations never
/// follow a replacement directory or a temporary-file symlink.
#[cfg(unix)]
#[derive(Debug)]
struct JsonDirectory {
    path: PathBuf,
    handle: std::fs::File,
}

#[cfg(unix)]
impl JsonDirectory {
    fn from_file(path: &Path, handle: &std::fs::File) -> Result<Self, SessionError> {
        let directory = Self {
            path: path.to_path_buf(),
            handle: handle
                .try_clone()
                .map_err(|error| session_io(path, error))?,
        };
        directory.revalidate()?;
        Ok(directory)
    }

    fn open(path: &Path) -> Result<Self, SessionError> {
        use std::os::unix::fs::OpenOptionsExt;
        let handle = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .map_err(|error| session_io(path, error))?;
        let directory = Self {
            path: path.to_path_buf(),
            handle,
        };
        directory.revalidate()?;
        Ok(directory)
    }

    fn create(path: &Path) -> Result<Self, SessionError> {
        Self::create_with_sync(path, &std::fs::File::sync_all)
    }

    fn create_with_sync(
        path: &Path,
        synchronize: &impl Fn(&std::fs::File) -> std::io::Result<()>,
    ) -> Result<Self, SessionError> {
        use std::os::fd::AsRawFd;
        match Self::open(path) {
            Ok(directory) => {
                // A concurrent creator, or an earlier attempt whose sync failed,
                // can leave a visible directory with an unpersisted parent entry.
                // Existence alone must not skip this part of publication.
                directory.sync_parent_entry(synchronize)?;
                return Ok(directory);
            }
            Err(SessionError::Io { source, .. })
                if source.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        let name = path.file_name().ok_or_else(|| {
            session_io(
                path,
                std::io::Error::new(std::io::ErrorKind::InvalidInput, "directory has no name"),
            )
        })?;
        let name = artifact_name(name).map_err(|error| session_io(path, error))?;
        let parent = Self::create_with_sync(artifact_parent(path), synchronize)?;
        parent.revalidate()?;
        // SAFETY: the live directory descriptor and NUL-terminated name remain
        // valid for this call; mkdirat creates only this one private child.
        let created = unsafe { libc::mkdirat(parent.handle.as_raw_fd(), name.as_ptr(), 0o700) };
        if created != 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() != std::io::ErrorKind::AlreadyExists {
                return Err(session_io(path, error));
            }
        }
        parent.revalidate()?;
        let directory = Self::open(path)?;
        // Synchronize the directory inode and the entry linking it to its
        // parent, including a concurrent creator's entry. Every new ancestor
        // is handled by the same path before an artifact can report success.
        synchronize(&directory.handle).map_err(|error| session_io(path, error))?;
        synchronize(&parent.handle).map_err(|error| session_io(&parent.path, error))?;
        parent.revalidate()?;
        directory.revalidate()?;
        Ok(directory)
    }

    fn sync_parent_entry(
        &self,
        synchronize: &impl Fn(&std::fs::File) -> std::io::Result<()>,
    ) -> Result<(), SessionError> {
        use std::os::fd::{AsRawFd, FromRawFd};
        self.revalidate()?;
        let path = self.path.join("..");
        // SAFETY: the directory descriptor remains live. Resolving '..' from
        // that inode also handles '.' and filesystem roots without guessing a
        // parent from the spelling of a relative path.
        let fd = unsafe {
            libc::openat(
                self.handle.as_raw_fd(),
                c"..".as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(session_io(&path, std::io::Error::last_os_error()));
        }
        // SAFETY: ownership of the new descriptor is transferred exactly once.
        let parent = unsafe { std::fs::File::from_raw_fd(fd) };
        synchronize(&parent).map_err(|error| session_io(&path, error))?;
        self.revalidate()
    }

    fn revalidate(&self) -> Result<(), SessionError> {
        use std::os::unix::fs::MetadataExt;
        let saved = self
            .handle
            .metadata()
            .map_err(|error| session_io(&self.path, error))?;
        let current =
            std::fs::symlink_metadata(&self.path).map_err(|error| session_io(&self.path, error))?;
        if !current.is_dir() || saved.dev() != current.dev() || saved.ino() != current.ino() {
            return Err(session_io(
                &self.path,
                std::io::Error::other("artifact directory identity changed"),
            ));
        }
        Ok(())
    }

    fn create_temporary(&self, name: &std::ffi::OsStr) -> Result<std::fs::File, SessionError> {
        use std::os::fd::{AsRawFd, FromRawFd};
        self.revalidate()?;
        let path = self.path.join(name);
        let name = artifact_name(name).map_err(|error| session_io(&path, error))?;
        // SAFETY: openat borrows the live directory fd and valid C string. The
        // returned descriptor is exclusively owned by the File constructed below.
        let fd = unsafe {
            libc::openat(
                self.handle.as_raw_fd(),
                name.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600 as libc::c_uint,
            )
        };
        if fd < 0 {
            return Err(session_io(&path, std::io::Error::last_os_error()));
        }
        // SAFETY: fd is a newly opened, valid descriptor transferred exactly once.
        Ok(unsafe { std::fs::File::from_raw_fd(fd) })
    }

    fn open_artifact(&self, name: &std::ffi::OsStr) -> Result<std::fs::File, SessionError> {
        use std::os::fd::{AsRawFd, FromRawFd};
        self.revalidate()?;
        let path = self.path.join(name);
        let name = artifact_name(name).map_err(|error| session_io(&path, error))?;
        // SAFETY: the descriptor stays live and the validated name is one
        // NUL-terminated component. Neither symlinks nor blocking FIFOs are read.
        let fd = unsafe {
            libc::openat(
                self.handle.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(session_io(&path, std::io::Error::last_os_error()));
        }
        // SAFETY: this new descriptor is transferred to File exactly once.
        let file = unsafe { std::fs::File::from_raw_fd(fd) };
        if !file
            .metadata()
            .map_err(|error| session_io(&path, error))?
            .is_file()
        {
            return Err(session_io(
                &path,
                std::io::Error::other("artifact must be a regular file"),
            ));
        }
        Ok(file)
    }

    fn retire(
        &self,
        source_name: &std::ffi::OsStr,
        source_file: &std::fs::File,
        destination: &Self,
        destination_name: &std::ffi::OsStr,
        expected: &[u8],
    ) -> Result<(), SessionError> {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::MetadataExt;
        self.revalidate()?;
        destination.revalidate()?;
        let source_path = self.path.join(source_name);
        let destination_path = destination.path.join(destination_name);
        let source = artifact_name(source_name).map_err(|error| session_io(&source_path, error))?;
        let target = artifact_name(destination_name)
            .map_err(|error| session_io(&destination_path, error))?;
        let saved = source_file
            .metadata()
            .map_err(|error| session_io(&source_path, error))?;
        let current_file = self.open_artifact(source_name)?;
        let current = current_file
            .metadata()
            .map_err(|error| session_io(&source_path, error))?;
        if saved.dev() != current.dev() || saved.ino() != current.ino() || current.nlink() != 1 {
            return Err(session_io(
                &source_path,
                std::io::Error::other("artifact retirement source identity changed"),
            ));
        }
        verify_retirement_source(&source_path, &current_file, expected)?;
        self.revalidate()?;
        destination.revalidate()?;
        renameat_no_replace(
            self.handle.as_raw_fd(),
            &source,
            destination.handle.as_raw_fd(),
            &target,
        )
        .map_err(|error| session_io(&destination_path, error))
    }

    fn rename(
        &self,
        temporary: &std::ffi::OsStr,
        destination: &std::ffi::OsStr,
        file: &std::fs::File,
    ) -> Result<(), SessionError> {
        use std::os::fd::{AsRawFd, FromRawFd};
        use std::os::unix::fs::MetadataExt;
        self.revalidate()?;
        let source = artifact_name(temporary)
            .map_err(|error| session_io(&self.path.join(temporary), error))?;
        let target = artifact_name(destination)
            .map_err(|error| session_io(&self.path.join(destination), error))?;
        let saved = file
            .metadata()
            .map_err(|error| session_io(&self.path.join(temporary), error))?;
        // SAFETY: the name and directory descriptor remain live. O_NOFOLLOW
        // refuses a substituted symlink; O_NONBLOCK avoids waiting on a FIFO.
        let fd = unsafe {
            libc::openat(
                self.handle.as_raw_fd(),
                source.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            let error = std::io::Error::last_os_error();
            return Err(session_io(
                &self.path.join(temporary),
                std::io::Error::new(
                    error.kind(),
                    format!("artifact temporary identity changed or unreadable: {error}"),
                ),
            ));
        }
        // SAFETY: this newly opened descriptor is transferred exactly once.
        let current_file = unsafe { std::fs::File::from_raw_fd(fd) };
        let current = current_file
            .metadata()
            .map_err(|error| session_io(&self.path.join(temporary), error))?;
        if !current.is_file()
            || current.dev() != saved.dev()
            || current.ino() != saved.ino()
            || current.nlink() != 1
        {
            return Err(session_io(
                &self.path.join(temporary),
                std::io::Error::other("artifact temporary identity changed"),
            ));
        }
        // SAFETY: both names are single NUL-terminated components relative to
        // the same live directory descriptor; renameat never follows the target.
        let result = unsafe {
            libc::renameat(
                self.handle.as_raw_fd(),
                source.as_ptr(),
                self.handle.as_raw_fd(),
                target.as_ptr(),
            )
        };
        if result != 0 {
            return Err(session_io(
                &self.path.join(destination),
                std::io::Error::last_os_error(),
            ));
        }
        Ok(())
    }
}

#[cfg(unix)]
fn renameat_no_replace(
    source_parent: std::os::fd::RawFd,
    source: &std::ffi::CStr,
    destination_parent: std::os::fd::RawFd,
    destination: &std::ffi::CStr,
) -> Result<(), std::io::Error> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        // SAFETY: both borrowed descriptors remain live and both names are
        // validated single components. The exclusive flag refuses any existing
        // recovery destination, including a symlink, in the rename itself.
        #[cfg(target_os = "linux")]
        let result = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                source_parent,
                source.as_ptr(),
                destination_parent,
                destination.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        };
        #[cfg(target_os = "macos")]
        let result = unsafe {
            libc::renameatx_np(
                source_parent,
                source.as_ptr(),
                destination_parent,
                destination.as_ptr(),
                libc::RENAME_EXCL,
            )
        };
        if result != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (source_parent, source, destination_parent, destination);
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "exclusive artifact retirement requires Linux or macOS",
        ))
    }
}

#[cfg(unix)]
fn verify_retirement_source(
    path: &Path,
    file: &std::fs::File,
    expected: &[u8],
) -> Result<(), SessionError> {
    use std::io::Read;
    use std::os::unix::fs::MetadataExt;
    let metadata = file.metadata().map_err(|error| session_io(path, error))?;
    if metadata.len() != expected.len() as u64 || metadata.nlink() != 1 {
        return Err(session_io(
            path,
            std::io::Error::other("artifact retirement source does not match expected bytes"),
        ));
    }
    let mut observed = Vec::with_capacity(expected.len().min(65536));
    file.take((expected.len() as u64).saturating_add(1))
        .read_to_end(&mut observed)
        .map_err(|error| session_io(path, error))?;
    if observed != expected {
        return Err(session_io(
            path,
            std::io::Error::other("artifact retirement source does not match expected bytes"),
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn retire_json_bytes(
    source: &Path,
    source_parent: &std::fs::File,
    destination: &Path,
    destination_parent: &std::fs::File,
    expected: &[u8],
    synchronize: impl Fn(&std::fs::File) -> std::io::Result<()>,
) -> Result<(), SessionError> {
    let source_name = source
        .file_name()
        .ok_or_else(|| session_io(source, std::io::Error::other("artifact has no filename")))?;
    let destination_name = destination.file_name().ok_or_else(|| {
        session_io(
            destination,
            std::io::Error::other("artifact has no filename"),
        )
    })?;
    artifact_name(source_name).map_err(|error| session_io(source, error))?;
    artifact_name(destination_name).map_err(|error| session_io(destination, error))?;
    let source_directory = JsonDirectory::from_file(artifact_parent(source), source_parent)?;
    let destination_directory =
        JsonDirectory::from_file(artifact_parent(destination), destination_parent)?;
    let file = source_directory.open_artifact(source_name)?;
    verify_retirement_source(source, &file, expected)?;
    destination_directory.sync_parent_entry(&std::fs::File::sync_all)?;
    synchronize(&file).map_err(|error| session_io(source, error))?;
    source_directory.retire(
        source_name,
        &file,
        &destination_directory,
        destination_name,
        expected,
    )?;
    for directory in [&destination_directory, &source_directory] {
        synchronize(&directory.handle).map_err(|error| {
            session_io(
                &directory.path,
                std::io::Error::new(
                    error.kind(),
                    format!(
                        "artifact {} was retired to {}, but directory synchronization failed: {error}",
                        source.display(),
                        destination.display()
                    ),
                ),
            )
        })?;
    }
    source_directory.revalidate()?;
    destination_directory.revalidate()
}

#[cfg(unix)]
fn create_session_directory(path: &Path) -> Result<(), SessionError> {
    JsonDirectory::create(path).map(|_| ())
}

#[cfg(not(unix))]
fn create_session_directory(path: &Path) -> Result<(), SessionError> {
    Err(session_io(
        path,
        std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "durable session publication requires Unix directory synchronization",
        ),
    ))
}

// The synchronization operation is explicit so failure tests can exercise the
// complete publication protocol, without weakening production synchronization.
#[cfg(unix)]
fn write_json_bytes(
    path: &Path,
    content: &[u8],
    temporary: &std::ffi::OsStr,
    synchronize: impl Fn(&std::fs::File) -> std::io::Result<()>,
) -> Result<(), SessionError> {
    let destination = path.file_name().ok_or_else(|| {
        session_io(
            path,
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "artifact has no filename"),
        )
    })?;
    artifact_name(destination).map_err(|error| session_io(path, error))?;
    let directory = JsonDirectory::create(artifact_parent(path))?;
    write_json_bytes_in_directory(path, &directory, content, temporary, synchronize)
}

#[cfg(unix)]
fn write_json_bytes_in_directory(
    path: &Path,
    directory: &JsonDirectory,
    content: &[u8],
    temporary: &std::ffi::OsStr,
    synchronize: impl Fn(&std::fs::File) -> std::io::Result<()>,
) -> Result<(), SessionError> {
    use std::io::Write;
    let destination = path.file_name().ok_or_else(|| {
        session_io(
            path,
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "artifact has no filename"),
        )
    })?;
    artifact_name(destination).map_err(|error| session_io(path, error))?;
    let temporary_path = directory.path.join(temporary);
    let mut file = directory.create_temporary(temporary)?;
    file.write_all(content)
        .map_err(|error| session_io(&temporary_path, error))?;
    synchronize(&file).map_err(|error| session_io(&temporary_path, error))?;
    directory.rename(temporary, destination, &file)?;
    synchronize(&directory.handle).map_err(|error| {
        session_io(
            &directory.path,
            std::io::Error::new(
                error.kind(),
                format!(
                    "artifact {} was renamed, but directory synchronization failed: {error}",
                    path.display()
                ),
            ),
        )
    })?;
    directory.revalidate()
}

#[cfg(not(unix))]
fn write_json_bytes(
    path: &Path,
    _content: &[u8],
    _temporary: &std::ffi::OsStr,
    _synchronize: impl Fn(&std::fs::File) -> std::io::Result<()>,
) -> Result<(), SessionError> {
    create_session_directory(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pt_common::SessionId;

    #[cfg(unix)]
    #[test]
    fn bounded_session_artifacts_preserve_exact_bytes_and_missing_state() {
        let root = tempfile::tempdir().unwrap().keep();
        let missing = root.join("missing/plan.json");
        assert!(read_session_artifact_bounded(&missing, 0)
            .unwrap()
            .is_none());
        assert!(!root.join("missing").exists());

        let path = root.join("plan.json");
        // Raw evidence is returned unchanged, including invalid UTF-8 and JSON.
        // Parsing and digest binding belong to the consumer of these bytes.
        let original = b" \r\n{\"plan_id\":\"original\"}\n\0\xff";
        std::fs::write(&path, original).unwrap();
        let maximum = original.len() as u64;
        assert_eq!(
            read_session_artifact_bounded(&path, maximum)
                .unwrap()
                .unwrap(),
            original
        );
        assert_eq!(read_jsonl(&path).unwrap().unwrap(), original);
        assert!(read_session_artifact_bounded(&path, maximum - 1)
            .unwrap_err()
            .to_string()
            .contains("byte limit"));
        assert_eq!(std::fs::read(&path).unwrap(), original);

        let empty = root.join("empty.jsonl");
        std::fs::write(&empty, b"").unwrap();
        assert_eq!(
            read_session_artifact_bounded(&empty, 0).unwrap(),
            Some(Vec::new())
        );
        assert_eq!(std::fs::metadata(&empty).unwrap().len(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn bounded_session_artifacts_refuse_sparse_oversize_and_linked_directories() {
        use std::os::unix::fs::symlink;

        let root = tempfile::tempdir().unwrap().keep();
        let oversized = root.join("oversized.jsonl");
        std::fs::File::create(&oversized)
            .unwrap()
            .set_len(128 * 1024 * 1024)
            .unwrap();
        let error = read_session_artifact_bounded(&oversized, 1024).unwrap_err();
        assert!(error.to_string().contains("exceeds 1024-byte limit"));
        assert_eq!(
            std::fs::metadata(&oversized).unwrap().len(),
            128 * 1024 * 1024
        );

        let original = root.join("original");
        std::fs::create_dir(&original).unwrap();
        std::fs::write(original.join("plan.json"), b"{}\n").unwrap();
        let linked = root.join("linked");
        symlink(&original, &linked).unwrap();
        assert!(read_session_artifact_bounded(&linked.join("plan.json"), 1024).is_err());
        assert_eq!(std::fs::read(original.join("plan.json")).unwrap(), b"{}\n");
    }

    #[cfg(unix)]
    #[test]
    fn durable_jsonl_preserves_records_and_preflights_private_storage() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap().keep();
        let path = root.join("new/action/outcomes.jsonl");
        assert!(read_jsonl(&path).unwrap().is_none());
        assert!(!root.join("new").exists());
        let mut journal = DurableJsonlJournal::open(&path).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let first = serde_json::json!({"action_id": "first", "status": "success"});
        let second = serde_json::json!({"action_id": "second", "status": "precheck_blocked"});
        journal.append(std::slice::from_ref(&first)).unwrap();
        let prefix = std::fs::read(&path).unwrap();
        journal.append(std::slice::from_ref(&second)).unwrap();
        let bytes = read_jsonl(&path).unwrap().unwrap();
        assert!(bytes.starts_with(&prefix));
        assert_eq!(bytes.last(), Some(&b'\n'));
        let actual: Vec<serde_json::Value> = std::str::from_utf8(&bytes)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(actual, vec![first, second]);
        journal.validate().unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn durable_jsonl_snapshot_compares_exact_bytes_without_moving_the_cursor() {
        use std::io::{Seek, SeekFrom};
        let root = tempfile::tempdir().unwrap().keep();
        let path = root.join("outcomes.jsonl");
        let mut journal = DurableJsonlJournal::open(&path).unwrap();
        assert!(journal.matches_snapshot(b"").unwrap());
        assert!(!journal.matches_snapshot(b"\n").unwrap());
        journal
            .append(&[serde_json::json!({"payload": "x".repeat(20_000)})])
            .unwrap();
        let original = std::fs::read(&path).unwrap();
        let mut cursor = &journal.file;
        cursor.seek(SeekFrom::Start(7)).unwrap();
        assert!(journal.matches_snapshot(&original).unwrap());
        assert!(!journal
            .matches_snapshot(&original[..original.len() - 1])
            .unwrap());
        let mut different = original.clone();
        // Change a byte beyond the first read buffer, preserving JSON and length.
        different[original.len() - 4] = b'y';
        assert!(!journal.matches_snapshot(&different).unwrap());
        assert_eq!(cursor.stream_position().unwrap(), 7);

        // In-place edits preserve the inode and length, so metadata validation
        // alone cannot bind the previously accepted execution evidence.
        std::fs::write(&path, &different).unwrap();
        journal.validate().unwrap();
        assert!(!journal.matches_snapshot(&original).unwrap());
        assert!(journal.matches_snapshot(&different).unwrap());
        assert_eq!(cursor.stream_position().unwrap(), 7);
        journal
            .append(&[serde_json::json!({"next": true})])
            .unwrap();
        let appended = std::fs::read(&path).unwrap();
        assert!(appended.starts_with(&different));
        assert!(journal.matches_snapshot(&appended).unwrap());
    }

    #[cfg(unix)]
    #[test]
    fn durable_jsonl_snapshot_cannot_follow_a_replacement_file_or_directory() {
        for replace_parent in [false, true] {
            let root = tempfile::tempdir().unwrap().keep();
            let parent = root.join("action");
            let path = parent.join("outcomes.jsonl");
            let mut journal = DurableJsonlJournal::open(&path).unwrap();
            journal
                .append(&[serde_json::json!({"generation": 1})])
                .unwrap();
            let original = std::fs::read(&path).unwrap();
            let replacement = b"{\"generation\":2}\n";
            assert_eq!(original.len(), replacement.len());
            let retained = if replace_parent {
                let retained_parent = root.join("original-action");
                std::fs::rename(&parent, &retained_parent).unwrap();
                std::fs::create_dir(&parent).unwrap();
                retained_parent.join("outcomes.jsonl")
            } else {
                let retained = root.join("original.jsonl");
                std::fs::rename(&path, &retained).unwrap();
                retained
            };
            std::fs::write(&path, replacement).unwrap();
            assert!(journal.matches_snapshot(&original).is_err());
            assert!(journal.matches_snapshot(replacement).is_err());
            assert_eq!(std::fs::read(&retained).unwrap(), original);
            assert_eq!(std::fs::read(&path).unwrap(), replacement);
        }
    }

    #[cfg(unix)]
    #[test]
    fn durable_jsonl_snapshot_rechecks_identity_after_reading_the_held_descriptor() {
        use std::os::unix::fs::FileExt;
        let root = tempfile::tempdir().unwrap().keep();
        let parent = root.join("action");
        let path = parent.join("outcomes.jsonl");
        let mut journal = DurableJsonlJournal::open(&path).unwrap();
        journal
            .append(&[serde_json::json!({"generation": 1})])
            .unwrap();
        let original = std::fs::read(&path).unwrap();
        let replacement = b"{\"generation\":2}\n";
        let retained = root.join("original-action");
        let error = journal
            .matches_snapshot_with(&original, |file, buffer, offset| {
                // Substitute after the initial validation. The content comparison
                // must read the original descriptor, and final validation must
                // still reject the now-unbound append destination.
                std::fs::rename(&parent, &retained)?;
                std::fs::create_dir(&parent)?;
                std::fs::write(&path, replacement)?;
                file.read_exact_at(buffer, offset)?;
                assert_eq!(buffer, original.as_slice());
                Ok(())
            })
            .unwrap_err();
        assert!(error.to_string().contains("directory identity changed"));
        assert_eq!(
            std::fs::read(retained.join("outcomes.jsonl")).unwrap(),
            original
        );
        assert_eq!(std::fs::read(&path).unwrap(), replacement);
    }

    #[cfg(unix)]
    #[test]
    fn durable_jsonl_refuses_links_nonregular_files_and_torn_tails_without_writes() {
        use std::os::unix::{ffi::OsStrExt, fs::symlink};
        for case in ["symlink", "hardlink", "fifo", "directory", "torn"] {
            let root = tempfile::tempdir().unwrap().keep();
            let path = root.join("outcomes.jsonl");
            let outside = root.join("outside.jsonl");
            let original = b"{\"sentinel\":true}\n";
            std::fs::write(&outside, original).unwrap();
            match case {
                "symlink" => symlink(&outside, &path).unwrap(),
                "hardlink" => std::fs::hard_link(&outside, &path).unwrap(),
                "fifo" => {
                    let name = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
                    // SAFETY: the valid path is a new owned fixture endpoint.
                    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
                }
                "directory" => std::fs::create_dir(&path).unwrap(),
                "torn" => std::fs::write(&path, b"{\"action_id\":").unwrap(),
                _ => unreachable!(),
            }
            let started = std::time::Instant::now();
            assert!(DurableJsonlJournal::open(&path).is_err(), "{case}");
            if case != "torn" {
                assert!(read_jsonl(&path).is_err(), "{case}");
                assert!(
                    read_session_artifact_bounded(&path, 1024).is_err(),
                    "{case}"
                );
            } else {
                assert_eq!(read_jsonl(&path).unwrap().unwrap(), b"{\"action_id\":");
                assert_eq!(
                    read_session_artifact_bounded(&path, 1024).unwrap().unwrap(),
                    b"{\"action_id\":"
                );
            }
            assert!(
                started.elapsed() < std::time::Duration::from_secs(5),
                "{case} blocked"
            );
            assert_eq!(std::fs::read(&outside).unwrap(), original);
        }
    }

    #[cfg(unix)]
    #[test]
    fn durable_jsonl_pins_file_and_directory_across_substitution() {
        use std::os::unix::fs::symlink;
        for case in [
            "file",
            "symlink",
            "directory",
            "hardlink",
            "truncate",
            "append",
        ] {
            let root = tempfile::tempdir().unwrap().keep();
            let parent = root.join("action");
            let path = parent.join("outcomes.jsonl");
            let mut journal = DurableJsonlJournal::open(&path).unwrap();
            journal
                .append(&[serde_json::json!({"original": true})])
                .unwrap();
            let original = std::fs::read(&path).unwrap();
            let retained = root.join("retained.jsonl");
            let sentinel = b"{\"replacement\":true}\n";
            match case {
                "file" | "symlink" => {
                    std::fs::rename(&path, &retained).unwrap();
                    if case == "file" {
                        std::fs::write(&path, sentinel).unwrap();
                    } else {
                        let outside = root.join("outside.jsonl");
                        std::fs::write(&outside, sentinel).unwrap();
                        symlink(outside, &path).unwrap();
                    }
                }
                "directory" => {
                    std::fs::rename(&parent, root.join("retained-action")).unwrap();
                    std::fs::create_dir(&parent).unwrap();
                    std::fs::write(&path, sentinel).unwrap();
                }
                "hardlink" => std::fs::hard_link(&path, &retained).unwrap(),
                "truncate" => std::fs::write(&path, b"").unwrap(),
                "append" => {
                    use std::io::Write;
                    std::fs::OpenOptions::new()
                        .append(true)
                        .open(&path)
                        .unwrap()
                        .write_all(sentinel)
                        .unwrap();
                }
                _ => unreachable!(),
            }
            let before = std::fs::read(&path).unwrap();
            assert!(
                journal
                    .append(&[serde_json::json!({"must_not_write": true})])
                    .is_err(),
                "{case}"
            );
            assert_eq!(std::fs::read(&path).unwrap(), before, "{case}");
            if matches!(case, "file" | "symlink" | "hardlink") {
                assert_eq!(std::fs::read(&retained).unwrap(), original, "{case}");
            }
            if case == "directory" {
                assert_eq!(
                    std::fs::read(root.join("retained-action/outcomes.jsonl")).unwrap(),
                    original
                );
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn durable_jsonl_late_directory_replacement_cannot_redirect_checkpoint_bytes() {
        use std::io::Write;
        let root = tempfile::tempdir().unwrap().keep();
        let parent = root.join("action");
        let retained = root.join("retained-action");
        let path = parent.join("outcomes.jsonl");
        let mut journal = DurableJsonlJournal::open(&path).unwrap();
        journal
            .append(&[serde_json::json!({"completed": true})])
            .unwrap();
        let original = std::fs::read(&path).unwrap();
        let next = b"{\"next\":true}\n";
        let replacement = b"{\"replacement\":true}\n";
        let error = journal
            .append_bytes_with(
                next,
                |mut file, bytes| {
                    // Replace the path AFTER admission's identity check. The write
                    // must still reach the pinned original inode, never this file.
                    std::fs::rename(&parent, &retained)?;
                    std::fs::create_dir(&parent)?;
                    std::fs::write(&path, replacement)?;
                    file.write_all(bytes)
                },
                std::fs::File::sync_all,
            )
            .unwrap_err();
        assert!(error.to_string().contains("directory identity changed"));
        assert_eq!(std::fs::read(&path).unwrap(), replacement);
        let retained_bytes = std::fs::read(retained.join("outcomes.jsonl")).unwrap();
        assert_eq!(retained_bytes, [original.as_slice(), next].concat());
        assert!(journal
            .append(&[serde_json::json!({"retry": true})])
            .is_err());
        assert_eq!(
            std::fs::read(retained.join("outcomes.jsonl")).unwrap(),
            retained_bytes
        );
        assert_eq!(std::fs::read(&path).unwrap(), replacement);
    }

    #[cfg(unix)]
    #[test]
    fn durable_jsonl_failed_write_or_sync_preserves_bytes_and_refuses_retries() {
        use std::io::Write;
        for failure in ["write", "file_sync", "directory_sync"] {
            let root = tempfile::tempdir().unwrap().keep();
            let path = root.join("outcomes.jsonl");
            let mut journal = DurableJsonlJournal::open(&path).unwrap();
            journal
                .append(&[serde_json::json!({"completed": true})])
                .unwrap();
            let original = std::fs::read(&path).unwrap();
            let checkpoint = b"{\"next\":true}\n";
            let error = journal
                .append_bytes_with(
                    checkpoint,
                    |mut file, bytes| {
                        if failure == "write" {
                            file.write_all(&bytes[..4])?;
                            Err(std::io::Error::other("injected short write"))
                        } else {
                            file.write_all(bytes)
                        }
                    },
                    |file| {
                        if file.metadata()?.is_dir() == (failure == "directory_sync") {
                            Err(std::io::Error::other("injected sync failure"))
                        } else {
                            file.sync_all()
                        }
                    },
                )
                .unwrap_err();
            assert!(error.to_string().contains("injected"), "{error}");
            let bytes = std::fs::read(&path).unwrap();
            let appended: &[u8] = if failure == "write" {
                &checkpoint[..4]
            } else {
                checkpoint
            };
            assert_eq!(bytes, [original.as_slice(), appended].concat());
            assert!(journal
                .matches_snapshot(&bytes)
                .unwrap_err()
                .to_string()
                .contains("must not be retried"));
            let retry = journal
                .append(&[serde_json::json!({"retry": true})])
                .unwrap_err();
            assert!(retry.to_string().contains("must not be retried"));
            assert_eq!(std::fs::read(&path).unwrap(), bytes);
        }
    }

    // ── SessionState serde ──────────────────────────────────────────

    #[test]
    fn session_state_serde_roundtrip() {
        for state in [
            SessionState::Created,
            SessionState::Scanning,
            SessionState::Planned,
            SessionState::Executing,
            SessionState::Completed,
            SessionState::Cancelled,
            SessionState::Failed,
            SessionState::Archived,
        ] {
            let json = serde_json::to_string(&state).unwrap();
            let back: SessionState = serde_json::from_str(&json).unwrap();
            assert_eq!(state, back);
        }
    }

    #[test]
    fn session_state_snake_case() {
        assert_eq!(
            serde_json::to_string(&SessionState::Created).unwrap(),
            r#""created""#
        );
        assert_eq!(
            serde_json::to_string(&SessionState::Scanning).unwrap(),
            r#""scanning""#
        );
        assert_eq!(
            serde_json::to_string(&SessionState::Completed).unwrap(),
            r#""completed""#
        );
    }

    // ── SessionMode serde ───────────────────────────────────────────

    #[test]
    fn session_mode_serde_roundtrip() {
        for mode in [
            SessionMode::Interactive,
            SessionMode::RobotPlan,
            SessionMode::RobotApply,
            SessionMode::DaemonAlert,
            SessionMode::ScanOnly,
            SessionMode::Export,
        ] {
            let json = serde_json::to_string(&mode).unwrap();
            let back: SessionMode = serde_json::from_str(&json).unwrap();
            assert_eq!(mode, back);
        }
    }

    #[test]
    fn session_mode_snake_case() {
        assert_eq!(
            serde_json::to_string(&SessionMode::RobotPlan).unwrap(),
            r#""robot_plan""#
        );
        assert_eq!(
            serde_json::to_string(&SessionMode::DaemonAlert).unwrap(),
            r#""daemon_alert""#
        );
        assert_eq!(
            serde_json::to_string(&SessionMode::ScanOnly).unwrap(),
            r#""scan_only""#
        );
    }

    // ── SessionManifest ─────────────────────────────────────────────

    #[test]
    fn manifest_new_sets_created_state() {
        let sid = SessionId("pt-20260115-120000-abcd".to_string());
        let m = SessionManifest::new(&sid, None, SessionMode::Interactive, None);
        assert_eq!(m.session_id, "pt-20260115-120000-abcd");
        assert_eq!(m.state, SessionState::Created);
        assert!(m.parent_session_id.is_none());
        assert_eq!(m.mode, SessionMode::Interactive);
        assert!(m.label.is_none());
        assert!(m.error.is_none());
        assert_eq!(m.schema_version, pt_common::SCHEMA_VERSION);
    }

    #[test]
    fn manifest_new_has_initial_state_history() {
        let sid = SessionId("pt-test".to_string());
        let m = SessionManifest::new(&sid, None, SessionMode::ScanOnly, None);
        assert_eq!(m.state_history.len(), 1);
        assert_eq!(m.state_history[0].state, SessionState::Created);
        assert!(!m.state_history[0].ts.is_empty());
    }

    #[test]
    fn manifest_new_with_parent_and_label() {
        let sid = SessionId("pt-child".to_string());
        let parent = SessionId("pt-parent".to_string());
        let m = SessionManifest::new(
            &sid,
            Some(&parent),
            SessionMode::RobotApply,
            Some("test run".to_string()),
        );
        assert_eq!(m.parent_session_id.as_deref(), Some("pt-parent"));
        assert_eq!(m.label.as_deref(), Some("test run"));
    }

    #[test]
    fn manifest_record_state_appends_history() {
        let sid = SessionId("pt-test".to_string());
        let mut m = SessionManifest::new(&sid, None, SessionMode::Interactive, None);
        m.record_state(SessionState::Scanning);
        assert_eq!(m.state, SessionState::Scanning);
        assert_eq!(m.state_history.len(), 2);
        assert_eq!(m.state_history[1].state, SessionState::Scanning);
        assert!(m.timing.updated_at.is_some());
    }

    #[test]
    fn manifest_record_state_multiple() {
        let sid = SessionId("pt-test".to_string());
        let mut m = SessionManifest::new(&sid, None, SessionMode::Interactive, None);
        m.record_state(SessionState::Scanning);
        m.record_state(SessionState::Planned);
        m.record_state(SessionState::Executing);
        m.record_state(SessionState::Completed);
        assert_eq!(m.state, SessionState::Completed);
        assert_eq!(m.state_history.len(), 5);
    }

    #[test]
    fn manifest_timing_created_at_set() {
        let sid = SessionId("pt-test".to_string());
        let m = SessionManifest::new(&sid, None, SessionMode::Interactive, None);
        assert!(!m.timing.created_at.is_empty());
        assert!(m.timing.updated_at.is_none());
    }

    #[test]
    fn manifest_serde_roundtrip() {
        let sid = SessionId("pt-test".to_string());
        let m = SessionManifest::new(&sid, None, SessionMode::Interactive, None);
        let json = serde_json::to_string(&m).unwrap();
        let back: SessionManifest = serde_json::from_str(&json).unwrap();
        assert_eq!(m.session_id, back.session_id);
        assert_eq!(m.state, back.state);
        assert_eq!(m.mode, back.mode);
    }

    // ── SessionContext ──────────────────────────────────────────────

    #[test]
    fn context_new_sets_fields() {
        let sid = SessionId("pt-test".to_string());
        let ctx = SessionContext::new(&sid, "host1".to_string(), "run1".to_string(), None);
        assert_eq!(ctx.session_id, "pt-test");
        assert_eq!(ctx.host_id, "host1");
        assert_eq!(ctx.run_id, "run1");
        assert!(ctx.label.is_none());
        assert!(!ctx.generated_at.is_empty());
        assert_eq!(ctx.schema_version, pt_common::SCHEMA_VERSION);
        assert!(!ctx.os.family.is_empty());
        assert!(!ctx.os.arch.is_empty());
    }

    #[test]
    fn context_new_with_label() {
        let sid = SessionId("pt-test".to_string());
        let ctx = SessionContext::new(
            &sid,
            "h".to_string(),
            "r".to_string(),
            Some("my run".to_string()),
        );
        assert_eq!(ctx.label.as_deref(), Some("my run"));
    }

    #[test]
    fn context_serde_roundtrip() {
        let sid = SessionId("pt-test".to_string());
        let ctx = SessionContext::new(&sid, "host".to_string(), "run".to_string(), None);
        let json = serde_json::to_string(&ctx).unwrap();
        let back: SessionContext = serde_json::from_str(&json).unwrap();
        assert_eq!(ctx.session_id, back.session_id);
        assert_eq!(ctx.host_id, back.host_id);
    }

    // ── ListSessionsOptions ─────────────────────────────────────────

    #[test]
    fn list_sessions_options_defaults() {
        let opts = ListSessionsOptions::default();
        assert!(opts.limit.is_none());
        assert!(opts.state.is_none());
        assert!(opts.older_than.is_none());
    }

    // ── CleanupResult ───────────────────────────────────────────────

    #[test]
    fn cleanup_result_serde_roundtrip() {
        let result = CleanupResult {
            removed_count: 3,
            removed_sessions: vec!["s1".to_string(), "s2".to_string(), "s3".to_string()],
            preserved_count: 1,
            ..Default::default()
        };
        let json = serde_json::to_string(&result).unwrap();
        let back: CleanupResult = serde_json::from_str(&json).unwrap();
        assert_eq!(result.removed_count, back.removed_count);
        assert_eq!(result.removed_sessions.len(), back.removed_sessions.len());
    }

    // ── SessionError ────────────────────────────────────────────────

    #[test]
    fn session_error_display() {
        let e = SessionError::DataDirUnavailable;
        let msg = format!("{}", e);
        assert!(msg.contains("XDG"));

        let e = SessionError::NotFound {
            session_id: "pt-123".to_string(),
        };
        let msg = format!("{}", e);
        assert!(msg.contains("pt-123"));
    }

    // ── SnapshotConfigFile ──────────────────────────────────────────

    #[test]
    fn snapshot_config_file_serde() {
        let scf = SnapshotConfigFile {
            path: Some("/etc/priors.json".to_string()),
            hash: Some("abc123".to_string()),
            schema_version: "1.0".to_string(),
            using_defaults: false,
        };
        let json = serde_json::to_string(&scf).unwrap();
        let back: SnapshotConfigFile = serde_json::from_str(&json).unwrap();
        assert_eq!(scf.path, back.path);
        assert!(!back.using_defaults);
    }

    // ── SessionStore with tempdir ───────────────────────────────────

    fn make_store(dir: &std::path::Path) -> SessionStore {
        // Use the production data-dir/sessions layout so parallel fixtures do
        // not accidentally share their parent's execution-policy lock.
        SessionStore::at_data_dir(dir)
    }

    #[test]
    fn store_create_and_open_session() {
        let tmp = tempfile::tempdir().unwrap();
        let store = make_store(tmp.path());
        let sid = SessionId("pt-20260115-120000-abcd".to_string());
        let manifest = SessionManifest::new(&sid, None, SessionMode::Interactive, None);
        let handle = store.create(&manifest).unwrap();
        assert!(handle.dir.exists());
        assert!(handle.manifest_path().exists());

        // Verify subdirectories are created
        assert!(handle.dir.join("scan").exists());
        assert!(handle.dir.join("inference").exists());
        assert!(handle.dir.join("decision").exists());
        assert!(handle.dir.join("action").exists());
        assert!(handle.dir.join("telemetry").exists());
        assert!(handle.dir.join("logs").exists());
        assert!(handle.dir.join("exports").exists());

        // Can re-open
        let handle2 = store.open(&sid).unwrap();
        assert_eq!(handle.dir, handle2.dir);
    }

    #[test]
    fn action_history_byte_budget_keeps_the_latest_complete_attempts() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("outcomes.jsonl");
        let row = |pid| format!("{{\"action_id\":\"a\",\"pid\":{pid},\"status\":\"failed\"}}\n");
        let first = row(1);
        std::fs::write(&path, format!("{}{}{}", first, row(2), row(3))).unwrap();
        let id = SessionId::new();
        let (entries, count, bytes) = read_action_history_journal(
            open_history_file(&path).unwrap(),
            &path,
            &id,
            10_000,
            first.len() * 2,
            None,
        )
        .unwrap();
        assert_eq!(count, 3);
        assert_eq!(entries.len(), 2);
        assert_eq!(bytes, first.len() * 2);
        assert_eq!(entries[0].outcome["pid"], 3);
        assert_eq!(entries[1].outcome["pid"], 2);
    }

    #[test]
    fn action_history_excludes_lone_and_paired_execution_admissions() {
        let tmp = tempfile::tempdir().unwrap().keep();
        let store = make_store(&tmp);
        let id = SessionId::new();
        let handle = store
            .create(&SessionManifest::new(
                &id,
                None,
                SessionMode::RobotApply,
                None,
            ))
            .unwrap();
        let path = handle.dir.join("action/outcomes.jsonl");
        let admission = serde_json::json!({
            "action_id": "admitted", "pid": 42, "status": "execution_started",
        });
        let pending = serde_json::json!({
            "action_id": "interrupted", "pid": 43, "status": "execution_started",
        });
        for status in [None, Some("success"), Some("failed")] {
            let terminal = status.map(|status| {
                serde_json::json!({
                    "action_id": "admitted", "pid": 42, "status": status,
                })
            });
            let terminal_line = terminal
                .as_ref()
                .map(|record| format!("{record}\n"))
                .unwrap_or_default();
            let journal = format!("{admission}\n{terminal_line}{pending}\n");
            std::fs::write(&path, &journal).unwrap();
            let expected_count = u64::from(terminal.is_some());

            for limit in [0, 1, 10] {
                let (entries, count, retained_bytes) = read_action_history_journal(
                    open_history_file(&path).unwrap(),
                    &path,
                    &id,
                    limit,
                    terminal_line.len(),
                    None,
                )
                .unwrap();
                assert_eq!(count, expected_count, "{status:?}");
                assert_eq!(entries.len(), usize::from(terminal.is_some() && limit > 0));
                assert_eq!(
                    retained_bytes,
                    if limit == 0 { 0 } else { terminal_line.len() }
                );
                if let Some(entry) = entries.first() {
                    assert_eq!(entry.journal_line, 2);
                    assert_eq!(Some(&entry.outcome), terminal.as_ref());
                }
                for scope in [None, Some(&id)] {
                    let history = store.action_history(scope, limit).unwrap();
                    assert_eq!(history.total_count, expected_count);
                    assert_eq!(history.actions.len(), entries.len());
                    assert_eq!(history.truncated, expected_count > entries.len() as u64);
                }
            }
            assert_eq!(std::fs::read_to_string(&path).unwrap(), journal);
        }

        // Admission filtering must not conceal a malformed journal, including
        // when the caller requests no result rows.
        std::fs::write(
            &path,
            "{\"action_id\":\"admitted\",\"pid\":\"invalid\",\"status\":\"execution_started\"}\n",
        )
        .unwrap();
        for limit in [0, 1] {
            assert!(store
                .action_history(Some(&id), limit)
                .unwrap_err()
                .to_string()
                .contains("journal line 1"));
        }
    }

    #[test]
    fn action_history_refuses_torn_admission_records_and_preserves_legacy_rows() {
        let root = tempfile::tempdir().unwrap().keep();
        let store = make_store(&root);
        let id = SessionId::new();
        let handle = store
            .create(&SessionManifest::new(
                &id,
                None,
                SessionMode::RobotApply,
                None,
            ))
            .unwrap();
        let path = handle.dir.join("action/outcomes.jsonl");
        let started = serde_json::json!({
            "action_id": "owned", "pid": 42, "status": "execution_started",
        });
        let terminal = serde_json::json!({
            "action_id": "owned", "pid": 42, "status": "success",
        });
        for (content, uncertain) in [
            (started.to_string(), true),
            (format!("{started}\n{terminal}"), true),
            (terminal.to_string(), false),
        ] {
            std::fs::write(&path, &content).unwrap();
            for scope in [None, Some(&id)] {
                for limit in [0, 1] {
                    let result = store.action_history(scope, limit);
                    if uncertain {
                        assert!(result
                            .unwrap_err()
                            .to_string()
                            .contains("incomplete final record"));
                    } else {
                        let history = result.unwrap();
                        assert_eq!(history.total_count, 1);
                        assert_eq!(history.actions.len(), limit);
                    }
                }
            }
            assert_eq!(std::fs::read_to_string(&path).unwrap(), content);
        }
    }

    #[test]
    fn action_history_counts_controls_once_and_preserves_parent_timeline() {
        let tmp = tempfile::tempdir().unwrap();
        let store = make_store(tmp.path());
        let parent_id = SessionId::new();
        let child_id = SessionId::new();
        let mut parent_manifest =
            SessionManifest::new(&parent_id, None, SessionMode::Interactive, None);
        parent_manifest.timing.created_at =
            (Utc::now() - chrono::Duration::seconds(1)).to_rfc3339();
        let parent = store.create(&parent_manifest).unwrap();
        let child = store
            .create(&SessionManifest::new(
                &child_id,
                Some(&parent_id),
                SessionMode::Interactive,
                None,
            ))
            .unwrap();
        let controls = [
            serde_json::json!({
                "action_id": "pause",
                "pid": 42,
                "status": "execution_started",
                "control_session_id": child_id.0,
            }),
            serde_json::json!({
                "action_id": "pause",
                "pid": 42,
                "status": "success",
                "control_session_id": child_id.0,
            }),
            serde_json::json!({
                "action_id": "refused",
                "pid": 43,
                "status": "precheck_blocked",
                "control_session_id": child_id.0,
            }),
        ];
        let control_journal = controls
            .iter()
            .map(serde_json::Value::to_string)
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";
        let parent_journal = format!(
            "{{\"action_id\":\"ordinary\",\"pid\":1,\"status\":\"failed\"}}\n{control_journal}"
        );
        let parent_path = parent.dir.join("action/outcomes.jsonl");
        let child_path = child.dir.join("action/outcomes.jsonl");
        std::fs::write(&parent_path, &parent_journal).unwrap();
        std::fs::write(&child_path, &control_journal).unwrap();

        let global = store.action_history(None, 10).unwrap();
        assert_eq!(global.total_count, 3);
        assert_eq!(global.actions.len(), 3);
        assert_eq!(global.sessions_examined, 2);
        assert!(!global.truncated);
        assert_eq!(global.actions[0].session_id, child_id.0);
        assert_eq!(global.actions[0].outcome["action_id"], "refused");
        assert_eq!(global.actions[1].session_id, child_id.0);
        assert_eq!(global.actions[1].outcome["action_id"], "pause");
        assert_eq!(global.actions[2].session_id, parent_id.0);
        assert_eq!(global.actions[2].outcome["action_id"], "ordinary");
        for limit in [0, 1, 2] {
            let limited = store.action_history(None, limit).unwrap();
            assert_eq!(limited.total_count, 3);
            assert_eq!(limited.actions.len(), limit);
            assert!(limited.truncated);
            assert!(limited
                .actions
                .iter()
                .all(|entry| entry.session_id == child_id.0));
        }

        let timeline = store.action_history(Some(&parent_id), 10).unwrap();
        assert_eq!(timeline.total_count, 3);
        assert_eq!(timeline.actions.len(), 3);
        assert_eq!(timeline.actions[0].journal_line, 4);
        assert_eq!(timeline.actions[1].journal_line, 3);
        assert_eq!(timeline.actions[2].journal_line, 1);
        assert!(timeline
            .actions
            .iter()
            .all(|entry| entry.session_id == parent_id.0));
        let canonical = store.action_history(Some(&child_id), 10).unwrap();
        assert_eq!(canonical.total_count, 2);
        assert_eq!(canonical.actions.len(), 2);
        assert_eq!(
            std::fs::read_to_string(parent_path).unwrap(),
            parent_journal
        );
        assert_eq!(
            std::fs::read_to_string(child_path).unwrap(),
            control_journal
        );
    }

    #[test]
    fn action_history_control_mirrors_require_complete_canonical_authority() {
        for failure in [
            "missing_child",
            "unrelated_child",
            "missing_journal",
            "empty_journal",
            "whitespace_journal",
            "missing_admission",
            "untagged_rows",
            "changed_audit_fields",
            "partial_journal",
            "reordered_rows",
            "malformed_outcome",
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let store = make_store(tmp.path());
            let parent_id = SessionId::new();
            let child_id = SessionId::new();
            let parent = store
                .create(&SessionManifest::new(
                    &parent_id,
                    None,
                    SessionMode::Interactive,
                    None,
                ))
                .unwrap();
            let controls = [
                serde_json::json!({
                    "action_id": "pause",
                    "pid": 42,
                    "status": "execution_started",
                    "control_session_id": child_id.0,
                }),
                serde_json::json!({
                    "action_id": "pause",
                    "pid": 42,
                    "status": "success",
                    "control_session_id": child_id.0,
                }),
                serde_json::json!({
                    "action_id": "refused",
                    "pid": 43,
                    "status": "precheck_blocked",
                    "reason": "protected process",
                    "control_session_id": child_id.0,
                }),
            ];
            let journal = |rows: &[serde_json::Value]| {
                rows.iter()
                    .map(serde_json::Value::to_string)
                    .collect::<Vec<_>>()
                    .join("\n")
                    + "\n"
            };
            let parent_path = parent.dir.join("action/outcomes.jsonl");
            let parent_journal = journal(&controls);
            std::fs::write(&parent_path, &parent_journal).unwrap();

            if failure != "missing_child" {
                let child = store
                    .create(&SessionManifest::new(
                        &child_id,
                        if failure == "unrelated_child" {
                            None
                        } else {
                            Some(&parent_id)
                        },
                        SessionMode::Interactive,
                        None,
                    ))
                    .unwrap();
                let mut child_rows = controls.to_vec();
                match failure {
                    "missing_admission" => {
                        child_rows.remove(0);
                    }
                    "untagged_rows" => {
                        for row in &mut child_rows {
                            row.as_object_mut().unwrap().remove("control_session_id");
                        }
                    }
                    "changed_audit_fields" => {
                        child_rows[2]["reason"] = serde_json::json!("different refusal");
                    }
                    "partial_journal" => child_rows.truncate(1),
                    "reordered_rows" => child_rows.reverse(),
                    "malformed_outcome" => {
                        child_rows[0]["pid"] = serde_json::json!("not-a-pid");
                    }
                    _ => {}
                }
                let content = match failure {
                    "empty_journal" => String::new(),
                    "whitespace_journal" => " \n\t\n".to_string(),
                    _ => journal(&child_rows),
                };
                if failure != "missing_journal" {
                    std::fs::write(child.dir.join("action/outcomes.jsonl"), content).unwrap();
                }
            }

            // A zero output limit must not disable authority validation.
            for limit in [0, 1, 10] {
                let error = store.action_history(None, limit).unwrap_err().to_string();
                let expected = if failure == "malformed_outcome" {
                    "journal line"
                } else {
                    "control"
                };
                assert!(
                    error.contains(expected),
                    "{failure}, limit {limit}: {error}"
                );
            }
            let parent_history = store.action_history(Some(&parent_id), 10).unwrap();
            assert_eq!(parent_history.total_count, 2, "{failure}");
            assert_eq!(parent_history.actions.len(), 2, "{failure}");
            assert_eq!(
                std::fs::read_to_string(parent_path).unwrap(),
                parent_journal
            );
        }
    }

    #[test]
    fn action_history_child_only_and_later_ordinary_outcomes_remain_visible() {
        for mirror_parent in [false, true] {
            let tmp = tempfile::tempdir().unwrap();
            let store = make_store(tmp.path());
            let parent_id = SessionId::new();
            let child_id = SessionId::new();
            let parent = store
                .create(&SessionManifest::new(
                    &parent_id,
                    None,
                    SessionMode::Interactive,
                    None,
                ))
                .unwrap();
            let mut child_manifest =
                SessionManifest::new(&child_id, Some(&parent_id), SessionMode::Interactive, None);
            // Proof must work even if wall-clock ordering places the parent first.
            child_manifest.timing.created_at =
                (Utc::now() - chrono::Duration::seconds(1)).to_rfc3339();
            let child = store.create(&child_manifest).unwrap();
            let control_journal = format!(
                "{}\n{}\n",
                serde_json::json!({
                    "action_id": "pause",
                    "pid": 42,
                    "status": "success",
                    "control_session_id": child_id.0,
                }),
                serde_json::json!({
                    "action_id": "refused",
                    "pid": 43,
                    "status": "precheck_blocked",
                    "control_session_id": child_id.0,
                }),
            );
            let child_journal = format!(
                "{control_journal}{{\"action_id\":\"later-cli\",\"pid\":44,\"status\":\"success\"}}\n"
            );
            std::fs::write(child.dir.join("action/outcomes.jsonl"), child_journal).unwrap();
            if mirror_parent {
                std::fs::write(parent.dir.join("action/outcomes.jsonl"), control_journal).unwrap();
            }
            for limit in [0, 1, 2, 10] {
                let history = store.action_history(None, limit).unwrap();
                assert_eq!(history.total_count, 3, "mirror_parent={mirror_parent}");
                assert_eq!(history.actions.len(), limit.min(3));
                assert_eq!(history.truncated, limit < 3);
                assert!(history
                    .actions
                    .iter()
                    .all(|entry| entry.session_id == child_id.0));
                if limit > 0 {
                    assert_eq!(history.actions[0].outcome["action_id"], "later-cli");
                }
            }
        }
    }

    #[test]
    fn action_history_mirror_filter_still_rejects_malformed_outcomes() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("outcomes.jsonl");
        let parent_id = SessionId::new();
        let child_id = SessionId::new();
        let invalid = serde_json::json!({
            "action_id": "corrupt-mirror",
            "pid": "not-a-pid",
            "status": "success",
            "control_session_id": child_id.0,
        });
        std::fs::write(&path, format!("{invalid}\n")).unwrap();
        let error = read_action_history_journal(
            open_history_file(&path).unwrap(),
            &path,
            &parent_id,
            0,
            0,
            Some(&mut ControlHistoryMirrors::default()),
        )
        .unwrap_err();
        assert!(error.to_string().contains("journal line 1"));
    }

    #[test]
    fn action_history_invalid_control_references_cannot_hide_attempts() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("outcomes.jsonl");
        let id = SessionId::new();
        let mut journal = String::new();
        for owner in [
            serde_json::json!(null),
            serde_json::json!(42),
            serde_json::json!("../another-session"),
        ] {
            let row = serde_json::json!({
                "action_id": "untrusted-reference",
                "pid": 42,
                "status": "failed",
                "control_session_id": owner,
            });
            journal.push_str(&format!("{row}\n"));
        }
        std::fs::write(&path, journal).unwrap();
        let (entries, count, _) = read_action_history_journal(
            open_history_file(&path).unwrap(),
            &path,
            &id,
            10,
            ACTION_HISTORY_BYTE_LIMIT,
            Some(&mut ControlHistoryMirrors::default()),
        )
        .unwrap();
        assert_eq!(count, 3);
        assert_eq!(entries.len(), 3);
    }

    #[test]
    fn store_open_nonexistent() {
        let tmp = tempfile::tempdir().unwrap();
        let store = make_store(tmp.path());
        let sid = SessionId("pt-nonexistent".to_string());
        let result = store.open(&sid);
        assert!(result.is_err());
        assert!(matches!(
            result,
            Err(SessionError::NotFound { ref session_id }) if session_id == "pt-nonexistent"
        ));
    }

    #[test]
    fn handle_read_write_manifest() {
        let tmp = tempfile::tempdir().unwrap();
        let store = make_store(tmp.path());
        let sid = SessionId("pt-20260115-120000-test".to_string());
        let manifest =
            SessionManifest::new(&sid, None, SessionMode::RobotPlan, Some("test".to_string()));
        let handle = store.create(&manifest).unwrap();
        let read_back = handle.read_manifest().unwrap();
        assert_eq!(read_back.session_id, "pt-20260115-120000-test");
        assert_eq!(read_back.mode, SessionMode::RobotPlan);
        assert_eq!(read_back.label.as_deref(), Some("test"));
    }

    #[test]
    fn handle_read_write_context() {
        let tmp = tempfile::tempdir().unwrap();
        let store = make_store(tmp.path());
        let sid = SessionId("pt-20260115-120000-ctx".to_string());
        let manifest = SessionManifest::new(&sid, None, SessionMode::Interactive, None);
        let handle = store.create(&manifest).unwrap();
        let ctx = SessionContext::new(&sid, "host".to_string(), "run".to_string(), None);
        handle.write_context(&ctx).unwrap();
        assert!(handle.context_path().exists());

        let back = handle.read_context().unwrap();
        assert_eq!(back.host_id, "host");
    }

    #[test]
    fn handle_write_capabilities_valid_json() {
        let tmp = tempfile::tempdir().unwrap();
        let store = make_store(tmp.path());
        let sid = SessionId("pt-20260115-120000-cap".to_string());
        let manifest = SessionManifest::new(&sid, None, SessionMode::Interactive, None);
        let handle = store.create(&manifest).unwrap();
        handle
            .write_capabilities_json(r#"{"can_kill":true}"#)
            .unwrap();
        assert!(handle.capabilities_path().exists());
        let content = std::fs::read_to_string(handle.capabilities_path()).unwrap();
        let v: serde_json::Value = serde_json::from_str(&content).unwrap();
        assert_eq!(v["can_kill"], true);
    }

    #[test]
    fn handle_write_capabilities_invalid_json_wraps() {
        let tmp = tempfile::tempdir().unwrap();
        let store = make_store(tmp.path());
        let sid = SessionId("pt-20260115-120000-bad".to_string());
        let manifest = SessionManifest::new(&sid, None, SessionMode::Interactive, None);
        let handle = store.create(&manifest).unwrap();
        handle.write_capabilities_json("not json at all").unwrap();
        let content = std::fs::read_to_string(handle.capabilities_path()).unwrap();
        let v: serde_json::Value = serde_json::from_str(&content).unwrap();
        assert_eq!(v["raw"], "not json at all");
    }

    #[test]
    fn handle_update_state() {
        let tmp = tempfile::tempdir().unwrap();
        let store = make_store(tmp.path());
        let sid = SessionId("pt-20260115-120000-upd".to_string());
        let manifest = SessionManifest::new(&sid, None, SessionMode::Interactive, None);
        let handle = store.create(&manifest).unwrap();
        let updated = handle.update_state(SessionState::Scanning).unwrap();
        assert_eq!(updated.state, SessionState::Scanning);
        assert_eq!(updated.state_history.len(), 2);

        // Read back from disk confirms persistence
        let read_back = handle.read_manifest().unwrap();
        assert_eq!(read_back.state, SessionState::Scanning);
    }

    #[test]
    fn handle_paths() {
        let tmp = tempfile::tempdir().unwrap();
        let store = make_store(tmp.path());
        let sid = SessionId("pt-20260115-120000-pth".to_string());
        let manifest = SessionManifest::new(&sid, None, SessionMode::Interactive, None);
        let handle = store.create(&manifest).unwrap();
        assert!(handle.manifest_path().ends_with("manifest.json"));
        assert!(handle.context_path().ends_with("context.json"));
        assert!(handle.capabilities_path().ends_with("capabilities.json"));
        assert!(handle.snapshot_path().ends_with("scan/snapshot.json"));
    }

    #[test]
    fn store_sessions_root() {
        let tmp = tempfile::tempdir().unwrap();
        let store = make_store(tmp.path());
        assert_eq!(store.sessions_root(), tmp.path().join("sessions"));
    }

    #[test]
    fn store_session_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let store = make_store(tmp.path());
        let sid = SessionId("pt-test".to_string());
        assert_eq!(store.session_dir(&sid), tmp.path().join("sessions/pt-test"));
    }

    // ── list_sessions ───────────────────────────────────────────────

    #[test]
    fn list_sessions_empty_root() {
        let tmp = tempfile::tempdir().unwrap();
        let store = make_store(tmp.path());
        let result = store
            .list_sessions(&ListSessionsOptions::default())
            .unwrap();
        assert!(result.is_empty());
    }

    #[test]
    fn list_sessions_nonexistent_root() {
        let store = make_store(Path::new("/tmp/nonexistent-pt-test-root-12345"));
        let result = store
            .list_sessions(&ListSessionsOptions::default())
            .unwrap();
        assert!(result.is_empty());
    }

    #[test]
    fn list_sessions_finds_created_sessions() {
        let tmp = tempfile::tempdir().unwrap();
        let store = make_store(tmp.path());

        let sid1 = SessionId("pt-20260115-120000-aaaa".to_string());
        let m1 = SessionManifest::new(&sid1, None, SessionMode::Interactive, None);
        store.create(&m1).unwrap();

        let sid2 = SessionId("pt-20260115-120001-bbbb".to_string());
        let m2 = SessionManifest::new(&sid2, None, SessionMode::RobotPlan, None);
        store.create(&m2).unwrap();

        let result = store
            .list_sessions(&ListSessionsOptions::default())
            .unwrap();
        assert_eq!(result.len(), 2);
    }

    #[test]
    fn list_sessions_with_limit() {
        let tmp = tempfile::tempdir().unwrap();
        let store = make_store(tmp.path());

        for i in 0..5 {
            let sid = SessionId(format!("pt-20260115-12000{}-{:04}", i, i));
            let m = SessionManifest::new(&sid, None, SessionMode::Interactive, None);
            store.create(&m).unwrap();
        }

        let opts = ListSessionsOptions {
            limit: Some(3),
            ..Default::default()
        };
        let result = store.list_sessions(&opts).unwrap();
        assert_eq!(result.len(), 3);
    }

    #[test]
    fn list_sessions_filter_by_state() {
        let tmp = tempfile::tempdir().unwrap();
        let store = make_store(tmp.path());

        let sid1 = SessionId("pt-20260115-120000-aaaa".to_string());
        let m1 = SessionManifest::new(&sid1, None, SessionMode::Interactive, None);
        let h1 = store.create(&m1).unwrap();
        h1.update_state(SessionState::Completed).unwrap();

        let sid2 = SessionId("pt-20260115-120001-bbbb".to_string());
        let m2 = SessionManifest::new(&sid2, None, SessionMode::Interactive, None);
        store.create(&m2).unwrap(); // stays Created

        let opts = ListSessionsOptions {
            state: Some(SessionState::Completed),
            ..Default::default()
        };
        let result = store.list_sessions(&opts).unwrap();
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].session_id, "pt-20260115-120000-aaaa");
    }

    #[test]
    fn list_sessions_skips_non_session_dirs() {
        let tmp = tempfile::tempdir().unwrap();
        let store = make_store(tmp.path());

        // Create a dir that doesn't match session format
        std::fs::create_dir_all(store.sessions_root()).unwrap();
        std::fs::create_dir(store.sessions_root().join("random-dir")).unwrap();
        // Create a dir too short to be session ID
        std::fs::create_dir(store.sessions_root().join("pt-short")).unwrap();

        let result = store
            .list_sessions(&ListSessionsOptions::default())
            .unwrap();
        assert!(result.is_empty());
    }

    // ── cleanup_sessions ────────────────────────────────────────────

    /// Retention safety tests keep every fixture and never call a deletion path.
    fn retained_retention_fixture() -> PathBuf {
        let directory = tempfile::tempdir().unwrap().keep();
        std::fs::create_dir(directory.join("sessions")).unwrap();
        directory
    }

    #[test]
    fn retention_preserves_empty_partial_and_malformed_reversal_artifacts() {
        for kind in 0..3 {
            let directory = retained_retention_fixture();
            let session = directory.join("sessions/pt-retained");
            let action = session.join(ACTION_DIR);
            std::fs::create_dir_all(&action).unwrap();
            assert!(!retention_has_reversal_artifacts(&session));
            let reversals = action.join("reversals");
            match kind {
                0 => std::fs::create_dir(&reversals).unwrap(),
                1 => {
                    std::fs::create_dir(&reversals).unwrap();
                    std::fs::write(reversals.join("incomplete.tmp"), b"{\"version\":").unwrap();
                }
                _ => std::fs::write(&reversals, b"not a directory or valid receipt").unwrap(),
            }
            assert!(retention_has_reversal_artifacts(&session));
            assert!(std::fs::symlink_metadata(&reversals).is_ok());
        }
    }

    #[test]
    fn retention_preserves_on_actual_metadata_lookup_errors() {
        let directory = retained_retention_fixture();
        let not_a_directory = directory.join("not-a-directory");
        std::fs::write(&not_a_directory, b"retained").unwrap();
        assert!(std::fs::symlink_metadata(not_a_directory.join(ACTION_DIR)).is_err());
        assert!(retention_has_reversal_artifacts(&not_a_directory));
        assert_eq!(std::fs::read(&not_a_directory).unwrap(), b"retained");
    }

    #[cfg(unix)]
    #[test]
    fn retention_preserves_dangling_or_redirected_reversal_locations() {
        use std::os::unix::fs::symlink;
        let directory = retained_retention_fixture();
        let session = directory.join("sessions/pt-retained");
        let action = session.join(ACTION_DIR);
        std::fs::create_dir_all(&action).unwrap();
        symlink(directory.join("missing-receipt"), action.join("reversals")).unwrap();
        assert!(retention_has_reversal_artifacts(&session));
        std::fs::rename(&action, session.join("retained-action")).unwrap();
        symlink(directory.join("missing-action"), &action).unwrap();
        assert!(retention_has_reversal_artifacts(&session));
        assert!(std::fs::symlink_metadata(&action)
            .unwrap()
            .file_type()
            .is_symlink());
    }

    #[cfg(unix)]
    #[test]
    fn retention_lock_contends_with_the_real_execution_policy_flock_without_deleting() {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::OpenOptionsExt;
        let directory = retained_retention_fixture();
        let root = directory.join("sessions");
        let path = directory.join(".execution-policy-lock");
        let other = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .unwrap();
        std::fs::write(&path, b"active executor").unwrap();
        // SAFETY: other owns this descriptor for the complete external lock lifetime.
        assert_eq!(
            unsafe { libc::flock(other.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            0
        );
        let error = match SessionCleanupLock::acquire(&root) {
            Ok(_) => panic!("retention must not acquire an active execution lock"),
            Err(error) => error,
        };
        assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
        assert_eq!(std::fs::read(&path).unwrap(), b"active executor");
        // SAFETY: this is the same owned descriptor which acquired the lock.
        assert_eq!(unsafe { libc::flock(other.as_raw_fd(), libc::LOCK_UN) }, 0);
        {
            let guard = SessionCleanupLock::acquire(&root).unwrap();
            guard.revalidate().unwrap();
            // SAFETY: other remains open, independently from the retention descriptor.
            assert_ne!(
                unsafe { libc::flock(other.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
                0
            );
            assert_eq!(
                std::io::Error::last_os_error().kind(),
                std::io::ErrorKind::WouldBlock
            );
        }
        let guard = SessionCleanupLock::acquire(&root).unwrap();
        guard.revalidate().unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"active executor");
        assert!(root.exists());
    }

    #[cfg(unix)]
    #[test]
    fn retention_lock_refuses_symlink_and_replaced_lock_inodes() {
        use std::os::unix::fs::symlink;
        let directory = retained_retention_fixture();
        let outside = directory.join("outside");
        std::fs::write(&outside, b"unchanged").unwrap();
        symlink(&outside, directory.join(".execution-policy-lock")).unwrap();
        assert!(SessionCleanupLock::acquire(&directory.join("sessions")).is_err());
        assert_eq!(std::fs::read(&outside).unwrap(), b"unchanged");

        let directory = retained_retention_fixture();
        let path = directory.join(".execution-policy-lock");
        let guard = SessionCleanupLock::acquire(&directory.join("sessions")).unwrap();
        let retained = directory.join("retained-lock");
        std::fs::rename(&path, &retained).unwrap();
        std::fs::write(&path, b"replacement").unwrap();
        assert!(guard.revalidate().is_err());
        assert!(retained.exists());
        assert_eq!(std::fs::read(&path).unwrap(), b"replacement");

        let directory = retained_retention_fixture();
        let root = directory.join("sessions");
        let guard = SessionCleanupLock::acquire(&root).unwrap();
        let retained_root = directory.join("retained-sessions");
        std::fs::rename(&root, &retained_root).unwrap();
        std::fs::create_dir(&root).unwrap();
        assert!(guard.revalidate().is_err());
        assert!(retained_root.exists());
        assert!(root.exists());
    }

    #[cfg(unix)]
    #[test]
    fn retention_lock_storage_failure_does_not_touch_session_artifacts() {
        let directory = retained_retention_fixture();
        let artifact = directory.join("sessions/retained-artifact");
        std::fs::write(&artifact, b"receipt evidence").unwrap();
        std::fs::create_dir(directory.join(".execution-policy-lock")).unwrap();
        assert!(SessionCleanupLock::acquire(&directory.join("sessions")).is_err());
        assert_eq!(std::fs::read(&artifact).unwrap(), b"receipt evidence");
    }

    #[test]
    fn retention_rechecks_current_manifest_state_age_and_errors() {
        let directory = retained_retention_fixture();
        let id = SessionId("pt-20260101-000000-kept".to_string());
        let session = directory.join("sessions").join(&id.0);
        std::fs::create_dir_all(session.join(ACTION_DIR)).unwrap();
        let mut manifest = SessionManifest::new(&id, None, SessionMode::RobotApply, None);
        manifest.state = SessionState::Completed;
        manifest.timing.created_at = (Utc::now() - Duration::days(30)).to_rfc3339();
        let path = session.join(MANIFEST_FILE);
        std::fs::write(&path, serde_json::to_vec(&manifest).unwrap()).unwrap();
        assert!(!retention_requires_preservation(
            &session,
            &id.0,
            Duration::days(7)
        ));
        // A discovery summary can still say Completed while execution has begun.
        manifest.state = SessionState::Executing;
        std::fs::write(&path, serde_json::to_vec(&manifest).unwrap()).unwrap();
        assert!(retention_requires_preservation(
            &session,
            &id.0,
            Duration::days(7)
        ));
        manifest.state = SessionState::Completed;
        manifest.timing.created_at = Utc::now().to_rfc3339();
        std::fs::write(&path, serde_json::to_vec(&manifest).unwrap()).unwrap();
        assert!(retention_requires_preservation(
            &session,
            &id.0,
            Duration::days(7)
        ));
        std::fs::write(&path, b"partial manifest").unwrap();
        assert!(retention_requires_preservation(
            &session,
            &id.0,
            Duration::days(7)
        ));
        assert_eq!(std::fs::read(&path).unwrap(), b"partial manifest");
    }

    #[test]
    fn retention_keeps_active_incidents_until_confirmed_completion() {
        let directory = retained_retention_fixture();
        let id = SessionId("pt-20260101-000000-alrt".to_string());
        let session = directory.join("sessions").join(&id.0);
        std::fs::create_dir_all(session.join(ACTION_DIR)).unwrap();
        let mut manifest = SessionManifest::new(&id, None, SessionMode::DaemonAlert, None);
        manifest.state = SessionState::Scanning;
        manifest.timing.created_at = (Utc::now() - Duration::days(30)).to_rfc3339();
        let path = session.join(MANIFEST_FILE);
        std::fs::write(&path, serde_json::to_vec(&manifest).unwrap()).unwrap();
        let store = SessionStore::at_data_dir(&directory);
        assert!(retention_requires_preservation(
            &session,
            &id.0,
            Duration::days(7)
        ));
        assert_eq!(
            store
                .cleanup_sessions(Duration::days(7))
                .unwrap()
                .removed_count,
            0
        );
        assert!(path.is_file());

        // Ordinary stale scans remain eligible, and a recovered incident returns
        // to the same age-based retention lifecycle as completed sessions.
        manifest.mode = SessionMode::ScanOnly;
        std::fs::write(&path, serde_json::to_vec(&manifest).unwrap()).unwrap();
        assert!(!retention_requires_preservation(
            &session,
            &id.0,
            Duration::days(7)
        ));
        manifest.mode = SessionMode::DaemonAlert;
        manifest.state = SessionState::Completed;
        std::fs::write(&path, serde_json::to_vec(&manifest).unwrap()).unwrap();
        assert_eq!(
            store
                .cleanup_sessions(Duration::days(7))
                .unwrap()
                .removed_count,
            1
        );
        assert!(!session.exists());
    }

    #[test]
    fn cleanup_preserves_executing_sessions() {
        let tmp = tempfile::tempdir().unwrap();
        let store = make_store(tmp.path());

        let sid = SessionId("pt-20260101-000000-exec".to_string());
        let m = SessionManifest::new(&sid, None, SessionMode::Interactive, None);
        let h = store.create(&m).unwrap();
        h.update_state(SessionState::Executing).unwrap();

        let result = store.cleanup_sessions(Duration::zero()).unwrap();
        assert_eq!(result.preserved_count, 1);
        assert_eq!(result.removed_count, 0);
        assert!(store.session_dir(&sid).exists());
    }

    #[test]
    fn cleanup_removes_stale_planned_and_scanning_sessions() {
        let tmp = tempfile::tempdir().unwrap();
        let store = make_store(tmp.path());
        for (suffix, state) in [
            ("plan", SessionState::Planned),
            ("scan", SessionState::Scanning),
        ] {
            let sid = SessionId(format!("pt-20260101-000000-{suffix}"));
            let m = SessionManifest::new(&sid, None, SessionMode::RobotPlan, None);
            store.create(&m).unwrap().update_state(state).unwrap();
        }
        let result = store.cleanup_sessions(Duration::zero()).unwrap();
        assert_eq!(result.removed_count, 2);
        assert_eq!(result.preserved_count, 0);
    }

    /// A manifest whose created_at does not parse is aged by the manifest's mtime: a
    /// fresh one is kept (it used to be deleted at any age), an old one is removed.
    #[test]
    fn cleanup_ages_sessions_with_unparsable_created_at_by_manifest_mtime() {
        let tmp = tempfile::tempdir().unwrap();
        let store = make_store(tmp.path());
        let mut paths = Vec::new();
        for suffix in ["fres", "stal"] {
            let sid = SessionId(format!("pt-20260101-000000-{suffix}"));
            let mut m = SessionManifest::new(&sid, None, SessionMode::RobotPlan, None);
            m.timing.created_at = "not a timestamp".to_string();
            let handle = store.create(&m).unwrap();
            paths.push(handle.dir.join(MANIFEST_FILE));
        }
        let ten_days_ago = std::time::SystemTime::now() - std::time::Duration::from_secs(864_000);
        std::fs::File::options()
            .write(true)
            .open(&paths[1])
            .unwrap()
            .set_modified(ten_days_ago)
            .unwrap();

        let result = store.cleanup_sessions(Duration::days(7)).unwrap();
        assert_eq!(
            result.removed_sessions,
            vec!["pt-20260101-000000-stal".to_string()]
        );
        assert!(paths[0].exists(), "fresh session kept");
        assert!(!paths[1].exists(), "stale session removed");
    }

    #[test]
    fn retention_env_parsing() {
        assert_eq!(retention_from_env(None), Some(Duration::days(7)));
        assert_eq!(retention_from_env(Some("".into())), Some(Duration::days(7)));
        assert_eq!(
            retention_from_env(Some("30".into())),
            Some(Duration::days(30))
        );
        assert_eq!(retention_from_env(Some("0".into())), None);
        assert_eq!(retention_from_env(Some("off".into())), None);
        assert_eq!(
            retention_from_env(Some("junk".into())),
            Some(Duration::days(7))
        );
        assert_eq!(
            retention_from_env(Some(i64::MAX.to_string())),
            Some(Duration::days(7)),
            "out-of-range retention must not panic during session creation"
        );
    }

    #[test]
    fn create_runs_throttled_auto_gc_without_touching_fresh_sessions() {
        let tmp = tempfile::tempdir().unwrap();
        let store = make_store(tmp.path());
        let sid = SessionId("pt-20260101-000000-new1".to_string());
        let m = SessionManifest::new(&sid, None, SessionMode::RobotPlan, None);
        store.create(&m).unwrap();
        assert!(store.session_dir(&sid).exists(), "fresh session kept");
        assert!(
            store.sessions_root().join(".last_gc").exists(),
            "gc marker written"
        );
        let listed = store
            .list_sessions(&ListSessionsOptions::default())
            .unwrap();
        assert_eq!(listed.len(), 1, "marker file is not listed as a session");
    }

    #[test]
    fn cleanup_removes_completed_sessions() {
        let tmp = tempfile::tempdir().unwrap();
        let store = make_store(tmp.path());

        let sid = SessionId("pt-20260101-000000-done".to_string());
        let m = SessionManifest::new(&sid, None, SessionMode::Interactive, None);
        let h = store.create(&m).unwrap();
        h.update_state(SessionState::Completed).unwrap();

        let result = store.cleanup_sessions(Duration::zero()).unwrap();
        assert_eq!(result.removed_count, 1);
        assert!(!store.session_dir(&sid).exists());
    }

    // ── count_candidates / count_actions ─────────────────────────────

    #[test]
    fn count_candidates_none_when_no_plan() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(count_candidates(tmp.path()).is_none());
    }

    #[test]
    fn count_candidates_from_candidates_array() {
        let tmp = tempfile::tempdir().unwrap();
        let decision_dir = tmp.path().join("decision");
        std::fs::create_dir_all(&decision_dir).unwrap();
        let plan = serde_json::json!({
            "candidates": [{"pid": 1}, {"pid": 2}, {"pid": 3}]
        });
        std::fs::write(decision_dir.join("plan.json"), plan.to_string()).unwrap();
        assert_eq!(count_candidates(tmp.path()), Some(3));
    }

    #[test]
    fn count_actions_none_when_no_outcomes() {
        let tmp = tempfile::tempdir().unwrap();
        assert!(count_actions(tmp.path()).is_none());
    }

    #[test]
    fn count_actions_counts_lines() {
        let tmp = tempfile::tempdir().unwrap();
        let action_dir = tmp.path().join("action");
        std::fs::create_dir_all(&action_dir).unwrap();
        std::fs::write(
            action_dir.join("outcomes.jsonl"),
            "{\"action\":\"kill\"}\n{\"action\":\"spare\"}\n",
        )
        .unwrap();
        assert_eq!(count_actions(tmp.path()), Some(2));
    }

    #[test]
    fn count_actions_skips_empty_lines() {
        let tmp = tempfile::tempdir().unwrap();
        let action_dir = tmp.path().join("action");
        std::fs::create_dir_all(&action_dir).unwrap();
        std::fs::write(
            action_dir.join("outcomes.jsonl"),
            "{\"a\":1}\n\n{\"a\":2}\n  \n",
        )
        .unwrap();
        assert_eq!(count_actions(tmp.path()), Some(2));
    }

    // ── write_json_pretty ────────────────

    #[test]
    fn write_serialized_json_preserves_bytes_and_rejects_invalid_input_before_mutation() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("backup.json");
        let original = b" \n{\"unrecognized_field\": [1,  2], \"model\":{}}\n \n";
        write_serialized_json(&path, original).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), original);

        for invalid in [b"{} {}".as_slice(), b"{\"partial\":", b"not json"] {
            assert!(matches!(
                write_serialized_json(&path, invalid),
                Err(SessionError::Json { .. })
            ));
            assert_eq!(std::fs::read(&path).unwrap(), original);
            let missing_parent = tmp.path().join("not-created");
            assert!(write_serialized_json(&missing_parent.join("backup.json"), invalid).is_err());
            assert!(!missing_parent.exists());
        }
        assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn write_serialized_json_at_uses_the_held_parent_and_refuses_late_replacement() {
        use std::os::unix::fs::symlink;
        for substitute_symlink in [false, true] {
            let root = tempfile::tempdir().unwrap().keep();
            let directory = root.join("config");
            let retained = root.join("original-config");
            let replacement = root.join("replacement");
            std::fs::create_dir(&directory).unwrap();
            std::fs::create_dir(&replacement).unwrap();
            let parent = std::fs::File::open(&directory).unwrap();
            let path = directory.join("priors.json");
            let original = b" {\"generation\":1, \"preserve\":[1,  2]}\n";
            write_serialized_json_at(&path, &parent, original).unwrap();
            assert_eq!(std::fs::read(&path).unwrap(), original);
            assert!(matches!(
                write_serialized_json_at(&path, &parent, b"{invalid"),
                Err(SessionError::Json { .. })
            ));
            assert_eq!(std::fs::read_dir(&directory).unwrap().count(), 1);

            // Substitute before the helper is called: reopening a parent here
            // would accept a replacement real directory as well as a redirect.
            std::fs::rename(&directory, &retained).unwrap();
            if substitute_symlink {
                symlink(&replacement, &directory).unwrap();
            } else {
                std::fs::rename(&replacement, &directory).unwrap();
            }
            let error =
                write_serialized_json_at(&path, &parent, b"{\"generation\":2}").unwrap_err();
            assert!(error.to_string().contains("directory identity changed"));
            assert_eq!(
                std::fs::read(retained.join("priors.json")).unwrap(),
                original
            );
            assert_eq!(std::fs::read_dir(&retained).unwrap().count(), 1);
            assert_eq!(std::fs::read_dir(&directory).unwrap().count(), 0);
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn retire_serialized_json_at_preserves_exact_bytes_and_never_overwrites_a_name() {
        let root = tempfile::tempdir().unwrap().keep();
        let active = root.join("active");
        let retained = root.join("retained");
        std::fs::create_dir(&active).unwrap();
        std::fs::create_dir(&retained).unwrap();
        let active_parent = std::fs::File::open(&active).unwrap();
        let retained_parent = std::fs::File::open(&retained).unwrap();
        let source = active.join("new.json");
        let destination = retained.join("0.json");
        let original = b" {\"generation\":2, \"unrecognized\":[1,  2]}\n";
        let preexisting = b"{\"preserve\":\"recovery evidence\"}";
        std::fs::write(&source, original).unwrap();
        std::fs::write(&destination, preexisting).unwrap();
        let error = retire_serialized_json_at(
            &source,
            &active_parent,
            &destination,
            &retained_parent,
            original,
        )
        .unwrap_err();
        assert!(matches!(error, SessionError::Io { source, .. }
            if source.kind() == std::io::ErrorKind::AlreadyExists));
        assert_eq!(std::fs::read(&source).unwrap(), original);
        assert_eq!(std::fs::read(&destination).unwrap(), preexisting);

        let destination = retained.join("1.json");
        assert!(retire_serialized_json_at(
            &source,
            &active_parent,
            &destination,
            &retained_parent,
            b"{\"wrong\":true}",
        )
        .unwrap_err()
        .to_string()
        .contains("expected bytes"));
        assert!(!destination.exists());
        assert_eq!(std::fs::read(&source).unwrap(), original);
        retire_serialized_json_at(
            &source,
            &active_parent,
            &destination,
            &retained_parent,
            original,
        )
        .unwrap();
        assert!(!source.exists());
        assert_eq!(std::fs::read(&destination).unwrap(), original);
        assert_eq!(std::fs::read(retained.join("0.json")).unwrap(), preexisting);
    }

    #[cfg(unix)]
    #[test]
    fn retire_serialized_json_at_refuses_either_replaced_parent_before_mutation() {
        for replace_source in [false, true] {
            let root = tempfile::tempdir().unwrap().keep();
            let active = root.join("active");
            let retained = root.join("retained");
            std::fs::create_dir(&active).unwrap();
            std::fs::create_dir(&retained).unwrap();
            let active_parent = std::fs::File::open(&active).unwrap();
            let retained_parent = std::fs::File::open(&retained).unwrap();
            let source = active.join("new.json");
            let destination = retained.join("0.json");
            let expected = b"{\"generation\":2}";
            std::fs::write(&source, expected).unwrap();
            let replaced = if replace_source { &active } else { &retained };
            let old_parent = root.join("old-parent");
            std::fs::rename(replaced, &old_parent).unwrap();
            std::fs::create_dir(replaced).unwrap();
            // Even identical contents in a new source directory cannot make
            // that directory inherit the original descriptor's authority.
            if replace_source {
                std::fs::write(&source, expected).unwrap();
            }
            let error = retire_serialized_json_at(
                &source,
                &active_parent,
                &destination,
                &retained_parent,
                expected,
            )
            .unwrap_err();
            assert!(error.to_string().contains("directory identity changed"));
            assert_eq!(std::fs::read(&source).unwrap(), expected);
            assert!(!destination.exists());
            if replace_source {
                assert_eq!(
                    std::fs::read(old_parent.join("new.json")).unwrap(),
                    expected
                );
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn retire_serialized_json_at_revalidates_parents_and_source_after_sync() {
        for substitution in [
            "source_parent",
            "destination_parent",
            "source_inode",
            "source_bytes",
        ] {
            let root = tempfile::tempdir().unwrap().keep();
            let active = root.join("active");
            let retained = root.join("retained");
            std::fs::create_dir(&active).unwrap();
            std::fs::create_dir(&retained).unwrap();
            let active_parent = std::fs::File::open(&active).unwrap();
            let retained_parent = std::fs::File::open(&retained).unwrap();
            let source = active.join("new.json");
            let destination = retained.join("0.json");
            let expected = b"{\"generation\":2}";
            let changed = b"{\"generation\":3}";
            std::fs::write(&source, expected).unwrap();
            let error = retire_json_bytes(
                &source,
                &active_parent,
                &destination,
                &retained_parent,
                expected,
                |file| {
                    assert!(file.metadata()?.is_file());
                    file.sync_all()?;
                    match substitution {
                        "source_parent" | "destination_parent" => {
                            let parent = if substitution == "source_parent" {
                                &active
                            } else {
                                &retained
                            };
                            std::fs::rename(parent, root.join("old-parent"))?;
                            std::fs::create_dir(parent)
                        }
                        "source_inode" => {
                            std::fs::rename(&source, active.join("original.json"))?;
                            std::fs::write(&source, changed)
                        }
                        "source_bytes" => std::fs::write(&source, changed),
                        _ => unreachable!(),
                    }
                },
            )
            .unwrap_err();
            assert!(!destination.exists(), "{substitution}: {error}");
            match substitution {
                "source_parent" => {
                    assert_eq!(
                        std::fs::read(root.join("old-parent/new.json")).unwrap(),
                        expected
                    );
                    assert_eq!(std::fs::read_dir(&active).unwrap().count(), 0);
                }
                "destination_parent" => assert_eq!(std::fs::read(&source).unwrap(), expected),
                "source_inode" | "source_bytes" => {
                    assert_eq!(std::fs::read(&source).unwrap(), changed)
                }
                _ => unreachable!(),
            }
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn retire_serialized_json_at_reports_sync_failure_without_retry_or_cleanup() {
        for fail_after_rename in [false, true] {
            let root = tempfile::tempdir().unwrap().keep();
            let active = root.join("active");
            let retained = root.join("retained");
            std::fs::create_dir(&active).unwrap();
            std::fs::create_dir(&retained).unwrap();
            let source = active.join("new.json");
            let destination = retained.join("0.json");
            let expected = b"{\"generation\":2}";
            std::fs::write(&source, expected).unwrap();
            let error = retire_json_bytes(
                &source,
                &std::fs::File::open(&active).unwrap(),
                &destination,
                &std::fs::File::open(&retained).unwrap(),
                expected,
                |file| {
                    if file.metadata()?.is_dir() == fail_after_rename {
                        Err(std::io::Error::other("injected synchronization failure"))
                    } else {
                        file.sync_all()
                    }
                },
            )
            .unwrap_err();
            if fail_after_rename {
                assert!(error.to_string().contains("was retired to"));
                assert!(error
                    .to_string()
                    .contains("directory synchronization failed"));
                assert!(!source.exists());
                assert_eq!(std::fs::read(&destination).unwrap(), expected);
            } else {
                assert_eq!(std::fs::read(&source).unwrap(), expected);
                assert!(!destination.exists());
            }
        }
    }

    #[test]
    fn write_json_pretty_creates_file() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("test.json");
        let value = serde_json::json!({"hello": "world"});
        write_json_pretty(&path, &value).unwrap();
        assert!(path.exists());
        let content = std::fs::read_to_string(&path).unwrap();
        assert!(content.contains("hello"));
        assert!(content.contains("world"));
    }

    #[test]
    fn write_json_pretty_creates_parent_dirs() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("a").join("b").join("test.json");
        write_json_pretty(&path, &serde_json::json!({"ok": true})).unwrap();
        assert!(path.exists());
    }

    #[test]
    fn write_json_pretty_no_temp_file_left() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("clean.json");
        write_json_pretty(&path, &serde_json::json!({})).unwrap();
        // No .tmp files should remain
        let entries: Vec<_> = std::fs::read_dir(tmp.path()).unwrap().collect();
        assert_eq!(entries.len(), 1);
        assert!(entries[0].as_ref().unwrap().file_name().to_str().unwrap() == "clean.json");
    }

    #[cfg(unix)]
    #[test]
    fn write_json_pretty_concurrent_readers_observe_complete_artifacts() {
        use std::sync::Barrier;
        let directory = tempfile::tempdir().unwrap().keep();
        let path = directory.join("snapshot.json");
        let value = |writer: usize, generation: usize| {
            serde_json::json!({
                "writer": writer,
                "generation": generation,
                "payload": format!("{writer}:{generation}:").repeat(4096),
            })
        };
        write_json_pretty(&path, &value(0, 0)).unwrap();
        const WRITERS: usize = 4;
        let barrier = Barrier::new(WRITERS + 1);
        std::thread::scope(|scope| {
            let mut writers = Vec::new();
            for writer in 1..=WRITERS {
                let (path, barrier) = (&path, &barrier);
                writers.push(scope.spawn(move || {
                    barrier.wait();
                    for generation in 0..4 {
                        write_json_pretty(path, &value(writer, generation)).unwrap();
                    }
                }));
            }
            barrier.wait();
            loop {
                let observed: serde_json::Value =
                    serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
                let writer = observed["writer"].as_u64().unwrap() as usize;
                let generation = observed["generation"].as_u64().unwrap() as usize;
                assert!(writer <= WRITERS && generation < 4);
                assert_eq!(observed, value(writer, generation));
                if writers
                    .iter()
                    .all(std::thread::ScopedJoinHandle::is_finished)
                {
                    break;
                }
                std::thread::yield_now();
            }
            for writer in writers {
                writer.join().unwrap();
            }
        });
        assert_eq!(std::fs::read_dir(&directory).unwrap().count(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn write_json_pretty_preserves_artifact_when_serialization_fails() {
        struct Invalid;
        impl Serialize for Invalid {
            fn serialize<S: serde::Serializer>(&self, _serializer: S) -> Result<S::Ok, S::Error> {
                Err(serde::ser::Error::custom(
                    "deliberate serialization failure",
                ))
            }
        }
        let directory = tempfile::tempdir().unwrap().keep();
        let path = directory.join("snapshot.json");
        let original = b"{\"generation\":1}\n";
        std::fs::write(&path, original).unwrap();
        assert!(matches!(
            write_json_pretty(&path, &Invalid),
            Err(SessionError::Json { .. })
        ));
        assert_eq!(std::fs::read(&path).unwrap(), original);
        assert_eq!(std::fs::read_dir(&directory).unwrap().count(), 1);
        let absent_parent = directory.join("absent/nested");
        assert!(write_json_pretty(&absent_parent.join("snapshot.json"), &Invalid).is_err());
        assert!(!absent_parent.exists());
    }

    #[cfg(unix)]
    #[test]
    fn write_json_pretty_does_not_follow_old_temporary_or_destination_symlinks() {
        use std::os::unix::fs::symlink;
        let directory = tempfile::tempdir().unwrap().keep();
        let outside = directory.join("outside.json");
        let path = directory.join("snapshot.json");
        let legacy = directory.join(format!("snapshot.json.tmp.{}", std::process::id()));
        std::fs::write(&outside, b"retain the referent").unwrap();
        symlink(&outside, &legacy).unwrap();
        symlink(&outside, &path).unwrap();
        let replacement = serde_json::json!({"published": true});
        write_json_pretty(&path, &replacement).unwrap();
        assert_eq!(std::fs::read(&outside).unwrap(), b"retain the referent");
        assert_eq!(std::fs::read_link(&legacy).unwrap(), outside);
        assert!(std::fs::symlink_metadata(&path).unwrap().is_file());
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&std::fs::read(&path).unwrap()).unwrap(),
            replacement
        );
    }

    #[cfg(unix)]
    #[test]
    fn write_json_bytes_refuses_existing_temporary_files_and_symlinks() {
        use std::os::unix::fs::symlink;
        let directory = tempfile::tempdir().unwrap().keep();
        let path = directory.join("snapshot.json");
        let outside = directory.join("outside.json");
        let original = b"{\"generation\":1}\n";
        std::fs::write(&path, original).unwrap();
        std::fs::write(&outside, b"retain the outside file").unwrap();
        std::fs::write(directory.join("existing.tmp"), b"retain the temporary file").unwrap();
        symlink(&outside, directory.join("symlink.tmp")).unwrap();
        std::fs::hard_link(&outside, directory.join("hardlink.tmp")).unwrap();
        std::fs::create_dir(directory.join("directory.tmp")).unwrap();
        for name in [
            "existing.tmp",
            "symlink.tmp",
            "hardlink.tmp",
            "directory.tmp",
        ] {
            let result = write_json_bytes(
                &path,
                b"{\"generation\":2}",
                name.as_ref(),
                std::fs::File::sync_all,
            );
            assert!(
                matches!(result, Err(SessionError::Io { source, .. }) if source.kind() == std::io::ErrorKind::AlreadyExists)
            );
            assert_eq!(std::fs::read(&path).unwrap(), original);
        }
        assert_eq!(std::fs::read(&outside).unwrap(), b"retain the outside file");
        assert_eq!(
            std::fs::read(directory.join("existing.tmp")).unwrap(),
            b"retain the temporary file"
        );
        assert_eq!(
            std::fs::read_link(directory.join("symlink.tmp")).unwrap(),
            outside
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn write_json_bytes_preserves_original_on_file_sync_error() {
        let directory = tempfile::tempdir().unwrap().keep();
        let path = directory.join("snapshot.json");
        let original = b"{\"generation\":1}\n";
        let replacement = b"{\"generation\":2}";
        std::fs::write(&path, original).unwrap();
        let device = std::fs::File::open("/dev/null").unwrap();
        let failure_kind = device.sync_all().unwrap_err().kind();
        let syncs = std::cell::Cell::new(0);
        let result = write_json_bytes(&path, replacement, "retained.tmp".as_ref(), |file| {
            assert!(file.metadata()?.is_file());
            syncs.set(syncs.get() + 1);
            // A real failing fsync exercises the same publication error path as
            // a storage failure, without depending on a writable faulting mount.
            device.sync_all()
        });
        assert!(
            matches!(result, Err(SessionError::Io { path: failed, source })
            if failed == directory.join("retained.tmp") && source.kind() == failure_kind)
        );
        assert_eq!(syncs.get(), 1);
        assert_eq!(std::fs::read(&path).unwrap(), original);
        assert_eq!(
            std::fs::read(directory.join("retained.tmp")).unwrap(),
            replacement
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn write_json_bytes_reports_directory_sync_error_after_publication() {
        let directory = tempfile::tempdir().unwrap().keep();
        let path = directory.join("snapshot.json");
        std::fs::write(&path, b"{\"generation\":1}").unwrap();
        let replacement = b"{\"generation\":2}";
        let device = std::fs::File::open("/dev/null").unwrap();
        let failure_kind = device.sync_all().unwrap_err().kind();
        let syncs = std::cell::Cell::new(0);
        let result = write_json_bytes(&path, replacement, "complete.tmp".as_ref(), |file| {
            syncs.set(syncs.get() + 1);
            if file.metadata()?.is_dir() {
                device.sync_all()
            } else {
                file.sync_all()
            }
        });
        let error = result.unwrap_err();
        assert!(error
            .to_string()
            .contains("was renamed, but directory synchronization failed"));
        assert!(matches!(error, SessionError::Io { path: failed, source }
            if failed == directory && source.kind() == failure_kind));
        assert_eq!(syncs.get(), 2);
        assert_eq!(std::fs::read(&path).unwrap(), replacement);
        assert!(!directory.join("complete.tmp").exists());
    }

    #[cfg(unix)]
    #[test]
    fn write_json_bytes_retains_complete_temporary_on_rename_failure() {
        let directory = tempfile::tempdir().unwrap().keep();
        let path = directory.join("snapshot.json");
        std::fs::create_dir(&path).unwrap();
        std::fs::write(path.join("retained"), b"existing directory content").unwrap();
        let replacement = b"{\"generation\":2}";
        assert!(write_json_bytes(
            &path,
            replacement,
            "complete.tmp".as_ref(),
            std::fs::File::sync_all
        )
        .is_err());
        assert_eq!(
            std::fs::read(path.join("retained")).unwrap(),
            b"existing directory content"
        );
        assert_eq!(
            std::fs::read(directory.join("complete.tmp")).unwrap(),
            replacement
        );
    }

    #[cfg(unix)]
    #[test]
    fn write_json_bytes_refuses_a_substituted_parent_directory() {
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir().unwrap().keep();
        let directory = root.join("artifacts");
        let retained = root.join("retained-artifacts");
        let redirect = root.join("redirect");
        std::fs::create_dir(&directory).unwrap();
        std::fs::create_dir(&redirect).unwrap();
        let path = directory.join("snapshot.json");
        let original = b"{\"generation\":1}";
        std::fs::write(&path, original).unwrap();
        let replacement = b"{\"generation\":2}";
        let result = write_json_bytes(&path, replacement, "retained.tmp".as_ref(), |file| {
            file.sync_all()?;
            std::fs::rename(&directory, &retained)?;
            symlink(&redirect, &directory)
        });
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("directory identity changed"));
        assert_eq!(
            std::fs::read(retained.join("snapshot.json")).unwrap(),
            original
        );
        assert_eq!(
            std::fs::read(retained.join("retained.tmp")).unwrap(),
            replacement
        );
        assert_eq!(std::fs::read_dir(&redirect).unwrap().count(), 0);
        assert!(
            write_json_pretty(&directory.join("another.json"), &serde_json::json!({})).is_err()
        );
        assert_eq!(std::fs::read_dir(&redirect).unwrap().count(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn write_json_bytes_refuses_a_substituted_temporary_file() {
        use std::os::unix::fs::symlink;
        let directory = tempfile::tempdir().unwrap().keep();
        let path = directory.join("snapshot.json");
        let outside = directory.join("outside.json");
        let temporary = directory.join("complete.tmp");
        let retained = directory.join("retained.tmp");
        let original = b"{\"generation\":1}";
        let replacement = b"{\"generation\":2}";
        std::fs::write(&path, original).unwrap();
        std::fs::write(&outside, b"retain the referent").unwrap();
        let result = write_json_bytes(&path, replacement, "complete.tmp".as_ref(), |file| {
            file.sync_all()?;
            std::fs::rename(&temporary, &retained)?;
            symlink(&outside, &temporary)
        });
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("temporary identity changed"));
        assert_eq!(std::fs::read(&path).unwrap(), original);
        assert_eq!(std::fs::read(&retained).unwrap(), replacement);
        assert_eq!(std::fs::read(&outside).unwrap(), b"retain the referent");
        assert_eq!(std::fs::read_link(&temporary).unwrap(), outside);
    }

    #[cfg(unix)]
    #[test]
    fn write_json_bytes_binds_publication_to_the_written_inode() {
        let directory = tempfile::tempdir().unwrap().keep();
        let path = directory.join("snapshot.json");
        let temporary = directory.join("complete.tmp");
        let retained = directory.join("retained.tmp");
        let original = b"{\"generation\":1}";
        let replacement = b"{\"generation\":2}";
        let substituted = b"{\"unexpected\":true}";
        std::fs::write(&path, original).unwrap();
        let result = write_json_bytes(&path, replacement, "complete.tmp".as_ref(), |file| {
            file.sync_all()?;
            std::fs::rename(&temporary, &retained)?;
            std::fs::write(&temporary, substituted)
        });
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("temporary identity changed"));
        assert_eq!(std::fs::read(&path).unwrap(), original);
        assert_eq!(std::fs::read(&retained).unwrap(), replacement);
        assert_eq!(std::fs::read(&temporary).unwrap(), substituted);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn session_directory_retry_syncs_an_existing_parent_entry() {
        use std::os::unix::fs::MetadataExt;
        let root = tempfile::tempdir().unwrap().keep();
        let path = root.join("new-session");
        let root_metadata = std::fs::metadata(&root).unwrap();
        let device = std::fs::File::open("/dev/null").unwrap();
        let failure_kind = device.sync_all().unwrap_err().kind();
        let fail_parent_sync = |file: &std::fs::File| {
            let metadata = file.metadata()?;
            if metadata.dev() == root_metadata.dev() && metadata.ino() == root_metadata.ino() {
                device.sync_all()
            } else {
                file.sync_all()
            }
        };
        assert!(
            matches!(JsonDirectory::create_with_sync(&path, &fail_parent_sync),
            Err(SessionError::Io { source, .. }) if source.kind() == failure_kind)
        );
        assert!(path.is_dir());
        // Retry must still fail: visible directory creation is not proof that
        // the entry in its parent has reached durable storage.
        assert!(
            matches!(JsonDirectory::create_with_sync(&path, &fail_parent_sync),
            Err(SessionError::Io { source, .. }) if source.kind() == failure_kind)
        );
        let parent_syncs = std::cell::Cell::new(0);
        JsonDirectory::create_with_sync(&path.join("."), &|file| {
            let metadata = file.metadata()?;
            assert_eq!(
                (metadata.dev(), metadata.ino()),
                (root_metadata.dev(), root_metadata.ino())
            );
            parent_syncs.set(parent_syncs.get() + 1);
            file.sync_all()
        })
        .unwrap();
        assert_eq!(parent_syncs.get(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn write_json_pretty_creates_private_artifacts_with_non_utf8_names() {
        use std::os::unix::{ffi::OsStrExt, fs::PermissionsExt};
        let directory = tempfile::tempdir().unwrap().keep();
        let parent = directory.join("new/nested");
        let path = parent.join(std::ffi::OsStr::from_bytes(b"snapshot-\xff.json"));
        let value = serde_json::json!({"published": true});
        write_json_pretty(&path, &value).unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&std::fs::read(&path).unwrap()).unwrap(),
            value
        );
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(&parent).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::metadata(directory.join("new"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
    }

    // ── SnapshotHost / SnapshotScanSummary ──────────────────────────

    #[test]
    fn snapshot_host_serde() {
        let h = SnapshotHost {
            hostname: "test-host".to_string(),
            cores: 8,
            memory_total_gb: 32.0,
            memory_used_gb: 16.5,
            load_avg: vec![1.0, 2.0, 3.0],
        };
        let json = serde_json::to_string(&h).unwrap();
        let back: SnapshotHost = serde_json::from_str(&json).unwrap();
        assert_eq!(back.hostname, "test-host");
        assert_eq!(back.cores, 8);
    }

    #[test]
    fn snapshot_scan_summary_serde() {
        let s = SnapshotScanSummary {
            total_processes: 500,
            protected_filtered: 100,
            candidates_evaluated: 50,
            scan_duration_ms: 1200,
        };
        let json = serde_json::to_string(&s).unwrap();
        let back: SnapshotScanSummary = serde_json::from_str(&json).unwrap();
        assert_eq!(back.total_processes, 500);
    }

    #[test]
    fn snapshot_provenance_ref_serde() {
        let provenance = SnapshotProvenanceRef {
            path: "scan/provenance.json".to_string(),
            provenance_schema_version: "1.0.0".to_string(),
            privacy_version: "1.0.0".to_string(),
            integrity_sha256: "abcd".repeat(16),
            node_count: 2,
            edge_count: 1,
            evidence_count: 3,
            redacted_evidence_count: 1,
            missing_or_conflicted_evidence_count: 2,
            warning_count: 1,
            audit_path: "scan/provenance_audit.json".to_string(),
        };
        let json = serde_json::to_string(&provenance).unwrap();
        let back: SnapshotProvenanceRef = serde_json::from_str(&json).unwrap();
        assert_eq!(back.path, "scan/provenance.json");
        assert_eq!(back.provenance_schema_version, "1.0.0");
        assert_eq!(back.node_count, 2);
        assert_eq!(back.redacted_evidence_count, 1);
        assert_eq!(back.missing_or_conflicted_evidence_count, 2);
        assert_eq!(back.warning_count, 1);
        assert_eq!(back.audit_path, "scan/provenance_audit.json");
    }

    // ── SessionSummary ──────────────────────────────────────────────

    #[test]
    fn session_summary_serde_skip_none() {
        let s = SessionSummary {
            session_id: "pt-test".to_string(),
            created_at: "2026-01-15T00:00:00Z".to_string(),
            state: SessionState::Created,
            mode: SessionMode::Interactive,
            label: None,
            host_id: None,
            candidates_count: None,
            actions_count: None,
            path: PathBuf::from("/tmp/test"),
        };
        let json = serde_json::to_string(&s).unwrap();
        assert!(!json.contains("label"));
        assert!(!json.contains("candidates_count"));
        assert!(!json.contains("actions_count"));
    }

    // ── StateTransition ─────────────────────────────────────────────

    #[test]
    fn state_transition_serde() {
        let t = StateTransition {
            state: SessionState::Scanning,
            ts: "2026-01-15T00:00:00Z".to_string(),
        };
        let json = serde_json::to_string(&t).unwrap();
        let back: StateTransition = serde_json::from_str(&json).unwrap();
        assert_eq!(back.state, SessionState::Scanning);
    }
}
