//! Policy enforcement engine for Process Triage.
//!
//! The PolicyEnforcer validates actions against policy.json rules. It sits between
//! the decision engine and action execution, blocking actions that violate safety
//! guardrails, rate limits, or robot mode gates.
//!
//! # Architecture
//!
//! ```text
//! Posterior → Decision → PolicyEnforcer → Executor
//!                              ↑
//!                        policy.json
//! ```
//!
//! # Usage
//!
//! ```ignore
//! let enforcer = PolicyEnforcer::new(&policy)?;
//! let result = enforcer.check_action(&candidate, Action::Kill)?;
//! if let Some(violation) = result.violation {
//!     // Action blocked - show user why
//! }
//! ```

use crate::collect::{CriticalFile, DetectionStrength, ProcessState};
use crate::config::policy::{DataLossGates, PatternEntry, Policy, RobotMode};
use regex::Regex;
use serde::Serialize;
use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, Instant};
use thiserror::Error;

use super::Action;
use crate::decision::rate_limit::{RateLimitError, SlidingWindowRateLimiter};

/// Errors during policy enforcement.
#[derive(Debug, Error)]
pub enum EnforcerError {
    #[error("invalid pattern at {path}: {message}")]
    InvalidPattern { path: String, message: String },

    #[error("policy validation failed: {0}")]
    PolicyInvalid(String),
}

/// Result of a policy check.
#[derive(Debug, Clone, Serialize)]
pub struct PolicyCheckResult {
    /// Whether the action is allowed.
    pub allowed: bool,
    /// Violation details if blocked.
    pub violation: Option<PolicyViolation>,
    /// Warnings that don't block but should be noted.
    pub warnings: Vec<String>,
}

impl PolicyCheckResult {
    fn allowed() -> Self {
        Self {
            allowed: true,
            violation: None,
            warnings: Vec::new(),
        }
    }

    fn blocked(violation: PolicyViolation) -> Self {
        Self {
            allowed: false,
            violation: Some(violation),
            warnings: Vec::new(),
        }
    }

    fn with_warning(mut self, warning: String) -> Self {
        self.warnings.push(warning);
        self
    }
}

/// Details about why an action was blocked.
#[derive(Debug, Clone, Serialize)]
pub struct PolicyViolation {
    /// Category of violation.
    pub kind: ViolationKind,
    /// Human-readable explanation.
    pub message: String,
    /// Which policy rule triggered this.
    pub rule: String,
    /// Additional context.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context: Option<String>,
}

/// Summary of critical files detected for a process.
#[derive(Debug, Clone, Serialize)]
pub struct CriticalFilesSummary {
    /// Number of hard (definite lock) detections.
    pub hard_count: usize,
    /// Number of soft (heuristic) detections.
    pub soft_count: usize,
    /// Rule IDs that matched.
    pub rules: Vec<String>,
    /// Human-readable remediation hints.
    pub remediation_hints: Vec<String>,
}

/// Categories of policy violations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ViolationKind {
    /// Process matches a protected pattern.
    ProtectedPattern,
    /// Process is in never_kill_pid list.
    ProtectedPid,
    /// Process parent is in never_kill_ppid list.
    ProtectedPpid,
    /// Process user is protected.
    ProtectedUser,
    /// Process group is protected.
    ProtectedGroup,
    /// Process category is protected.
    ProtectedCategory,
    /// Process is too young.
    MinAgeBreach,
    /// Rate limit exceeded.
    RateLimitExceeded,
    /// Robot mode gate failed.
    RobotModeGate,
    /// Data loss gate triggered.
    DataLossGate,
    /// Force review required.
    ForceReview,
    /// Process state prevents action (zombie/D-state).
    ProcessStateInvalid,
    /// Provenance evidence blocks automated action.
    ProvenanceGate,
}

/// Information about a process candidate for policy checking.
#[derive(Debug, Clone)]
pub struct ProcessCandidate {
    /// Process ID.
    pub pid: i32,
    /// Parent process ID.
    pub ppid: i32,
    /// Command line (for pattern matching).
    pub cmdline: String,
    /// Process owner username.
    pub user: Option<String>,
    /// Canonical directory name for the process's effective GID.
    pub group: Option<String>,
    /// Process category (e.g., "daemon", "shell").
    pub category: Option<String>,
    /// Process age in seconds.
    pub age_seconds: u64,
    /// Posterior probability for the predicted class.
    pub posterior: Option<f64>,
    /// Memory usage in MB (for blast radius).
    pub memory_mb: Option<f64>,
    /// Whether process has known signature.
    pub has_known_signature: bool,
    /// Open write file descriptors; None cannot satisfy an enabled data-loss gate.
    pub open_write_fds: Option<u32>,
    /// Whether process has locked files.
    pub has_locked_files: Option<bool>,
    /// Whether process has active TTY.
    pub has_active_tty: Option<bool>,
    /// Seconds since last I/O activity.
    pub seconds_since_io: Option<u64>,
    /// Whether process CWD is deleted.
    pub cwd_deleted: Option<bool>,
    /// Current process state (for zombie/D-state detection).
    pub process_state: Option<ProcessState>,
    /// Kernel wait channel (what D-state process is blocked on).
    pub wchan: Option<String>,
    /// Critical files detected (for data-loss safety gate).
    pub critical_files: Vec<CriticalFile>,
    /// systemd/container placement (Linux). With `guardrails.builtin_protection`,
    /// supervised services are blocked and login-session workloads are exempt from
    /// `never_kill_ppid` / `protected_users` (same rule as the scan-time filter).
    pub cgroup_role: Option<crate::collect::CgroupRole>,

    // ── Provenance fields (bd-ppcl.11) ────────────────────────────
    /// Blast-radius risk level from provenance graph analysis.
    /// Values: "low", "medium", "high", "critical", or None if unavailable.
    pub blast_radius_risk_level: Option<String>,
    /// Total processes/resources affected if this process is killed.
    pub blast_radius_total_affected: Option<usize>,
    /// Provenance evidence completeness [0, 1].
    /// 1.0 = all expected evidence collected; <1.0 = gaps exist.
    pub provenance_evidence_completeness: Option<f64>,
    /// Number of confidence downgrade steps applied from provenance.
    pub provenance_confidence_penalty: Option<usize>,
}

/// Compiled pattern for efficient matching.
#[derive(Debug, Clone)]
struct CompiledPattern {
    original: String,
    kind: PatternKind,
    regex: Option<Regex>,
    case_insensitive: bool,
    notes: Option<String>,
}

#[derive(Debug, Clone, Copy)]
enum PatternKind {
    Regex,
    Glob,
    Literal,
}

impl CompiledPattern {
    fn compile(entry: &PatternEntry, path: &str) -> Result<Self, EnforcerError> {
        let kind = match entry.kind {
            crate::config::policy::PatternKind::Regex => PatternKind::Regex,
            crate::config::policy::PatternKind::Glob => PatternKind::Glob,
            crate::config::policy::PatternKind::Literal => PatternKind::Literal,
        };

        let regex = match kind {
            PatternKind::Regex => {
                let pattern = if entry.case_insensitive {
                    format!("(?i){}", entry.pattern)
                } else {
                    entry.pattern.clone()
                };
                Some(
                    Regex::new(&pattern).map_err(|e| EnforcerError::InvalidPattern {
                        path: path.to_string(),
                        message: e.to_string(),
                    })?,
                )
            }
            PatternKind::Glob => {
                // Convert glob to regex with proper handling of:
                // - ** for recursive matching (any depth)
                // - * for single segment wildcard
                // - ? for single character wildcard
                // - [...] for character classes
                let mut regex_str = String::from("^");
                let pattern = if entry.case_insensitive {
                    entry.pattern.to_lowercase()
                } else {
                    entry.pattern.clone()
                };
                let chars: Vec<char> = pattern.chars().collect();
                let mut i = 0;
                while i < chars.len() {
                    let c = chars[i];
                    match c {
                        '*' => {
                            // Check for ** (recursive match)
                            if i + 1 < chars.len() && chars[i + 1] == '*' {
                                regex_str.push_str(".*");
                                i += 2;
                                continue;
                            }
                            // Single * matches anything except path separator in some contexts,
                            // but for cmdline matching we use .*
                            regex_str.push_str(".*");
                        }
                        '?' => regex_str.push('.'),
                        '[' => {
                            // Character class - find matching ] and pass through
                            let start = i;
                            i += 1;
                            // Handle negation and initial ]
                            if i < chars.len() && (chars[i] == '!' || chars[i] == '^') {
                                i += 1;
                            }
                            if i < chars.len() && chars[i] == ']' {
                                i += 1;
                            }
                            // Find closing ]
                            while i < chars.len() && chars[i] != ']' {
                                i += 1;
                            }
                            if i < chars.len() {
                                // Valid character class - convert ! to ^ for negation
                                let class_content: String = chars[start..=i].iter().collect();
                                let converted = class_content.replace("[!", "[^");
                                regex_str.push_str(&converted);
                            } else {
                                // No closing ] - escape the [
                                regex_str.push_str("\\[");
                                i = start; // Reset to just after [
                            }
                        }
                        '.' | '+' | '(' | ')' | '{' | '}' | '^' | '$' | '|' | '\\' => {
                            regex_str.push('\\');
                            regex_str.push(c);
                        }
                        _ => regex_str.push(c),
                    }
                    i += 1;
                }
                regex_str.push('$');
                let full_pattern = if entry.case_insensitive {
                    format!("(?i){}", regex_str)
                } else {
                    regex_str
                };
                Some(
                    Regex::new(&full_pattern).map_err(|e| EnforcerError::InvalidPattern {
                        path: path.to_string(),
                        message: e.to_string(),
                    })?,
                )
            }
            PatternKind::Literal => None, // Use string matching
        };

        Ok(Self {
            original: entry.pattern.clone(),
            kind,
            regex,
            case_insensitive: entry.case_insensitive,
            notes: entry.notes.clone(),
        })
    }

    fn matches(&self, text: &str) -> bool {
        match self.kind {
            PatternKind::Regex | PatternKind::Glob => self
                .regex
                .as_ref()
                .map(|r| r.is_match(text))
                .unwrap_or(false),
            PatternKind::Literal => {
                if self.case_insensitive {
                    text.to_lowercase().contains(&self.original.to_lowercase())
                } else {
                    text.contains(&self.original)
                }
            }
        }
    }
}

/// Policy enforcement engine.
///
/// Thread-safe, designed for long-running daemon mode with hot-reload support.
pub struct PolicyEnforcer {
    /// Compiled protected patterns.
    protected_patterns: Vec<CompiledPattern>,
    /// Compiled force-review patterns.
    force_review_patterns: Vec<CompiledPattern>,
    /// Protected users (lowercase for case-insensitive matching).
    protected_users: HashSet<String>,
    /// Protected groups (lowercase).
    protected_groups: HashSet<String>,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    planning_group_names: crate::collect::protected::PlanningGroupNames,
    #[cfg(target_os = "linux")]
    planning_fuse_peers: crate::collect::fuse_transport::FusePeerLookup,
    #[cfg(target_os = "linux")]
    planning_fuse_scan: std::sync::OnceLock<crate::collect::fuse_transport::FusePeerScan>,
    /// Protected categories (lowercase).
    protected_categories: HashSet<String>,
    /// Never kill these PIDs.
    never_kill_pid: HashSet<i32>,
    /// Never kill children of these PPIDs.
    never_kill_ppid: HashSet<i32>,
    /// Minimum process age in seconds.
    min_age_seconds: u64,
    /// Whether confirmation is required.
    require_confirmation: bool,
    /// Rate limiter.
    rate_limiter: Arc<SlidingWindowRateLimiter>,
    /// Robot mode settings.
    robot_mode: RobotMode,
    /// Data loss gates.
    data_loss_gates: DataLossGates,
    /// `guardrails.builtin_protection`.
    builtin_protection: bool,
    /// The recorded policy independently restricts the current policy. Both
    /// predicates share one durable limiter and one per-run count.
    recorded_policy: Option<Box<PolicyEnforcer>>,
    /// Policy snapshot timestamp for hot-reload detection.
    loaded_at: Instant,
}

impl PolicyEnforcer {
    /// Create a new enforcer from a policy.
    pub fn new(
        policy: &Policy,
        state_path: Option<&std::path::Path>,
    ) -> Result<Self, EnforcerError> {
        // Compile protected patterns
        let protected_patterns = policy
            .guardrails
            .protected_patterns
            .iter()
            .enumerate()
            .map(|(i, p)| {
                CompiledPattern::compile(p, &format!("guardrails.protected_patterns[{i}]"))
            })
            .collect::<Result<Vec<_>, _>>()?;

        // Compile force-review patterns
        let force_review_patterns = policy
            .guardrails
            .force_review_patterns
            .iter()
            .enumerate()
            .map(|(i, p)| {
                CompiledPattern::compile(p, &format!("guardrails.force_review_patterns[{i}]"))
            })
            .collect::<Result<Vec<_>, _>>()?;

        // Build lookup sets (lowercase for case-insensitive matching)
        let protected_users: HashSet<String> = policy
            .guardrails
            .protected_users
            .iter()
            .map(|u| u.to_lowercase())
            .collect();

        let protected_groups: HashSet<String> = policy
            .guardrails
            .protected_groups
            .iter()
            .map(|g| g.to_lowercase())
            .collect();

        let protected_categories: HashSet<String> = policy
            .guardrails
            .protected_categories
            .iter()
            .map(|c| c.to_lowercase())
            .collect();

        let never_kill_pid: HashSet<i32> = policy
            .guardrails
            .never_kill_pid
            .iter()
            .map(|&p| p as i32)
            .collect();
        let never_kill_ppid: HashSet<i32> = policy
            .guardrails
            .never_kill_ppid
            .iter()
            .map(|&p| p as i32)
            .collect();

        // Initialize rate limiter
        let rate_limiter =
            SlidingWindowRateLimiter::from_guardrails(&policy.guardrails, state_path)
                .map_err(|e: RateLimitError| EnforcerError::PolicyInvalid(e.to_string()))?;

        Ok(Self {
            protected_patterns,
            force_review_patterns,
            protected_users,
            protected_groups,
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            planning_group_names: Default::default(),
            #[cfg(target_os = "linux")]
            planning_fuse_peers: crate::collect::fuse_transport::FusePeerLookup::from_guardrails([
                &policy.guardrails,
            ])
            .map_err(|error| EnforcerError::PolicyInvalid(error.to_string()))?,
            #[cfg(target_os = "linux")]
            planning_fuse_scan: Default::default(),
            protected_categories,
            never_kill_pid,
            never_kill_ppid,
            min_age_seconds: policy.guardrails.min_process_age_seconds,
            require_confirmation: policy.guardrails.require_confirmation.unwrap_or(true),
            rate_limiter: Arc::new(rate_limiter),
            robot_mode: policy.robot_mode.clone(),
            data_loss_gates: policy.data_loss_gates.clone(),
            builtin_protection: policy.guardrails.builtin_protection,
            recorded_policy: None,
            loaded_at: Instant::now(),
        })
    }

    /// Enforce both policies without merging their protection exceptions or
    /// charging one delivered kill twice. Only the four numeric budget caps
    /// are intersected, with an absent window cap meaning no limit.
    pub fn new_with_recorded_policy(
        current: &Policy,
        recorded: Option<&Policy>,
        state_path: Option<&std::path::Path>,
    ) -> Result<Self, EnforcerError> {
        let mut enforcer = Self::new(current, state_path)?;
        if let Some(recorded) = recorded {
            let stricter_cap = |left: Option<u32>, right: Option<u32>| match (left, right) {
                (Some(left), Some(right)) => Some(left.min(right)),
                (Some(cap), None) | (None, Some(cap)) => Some(cap),
                (None, None) => None,
            };
            let mut budgets = current.guardrails.clone();
            budgets.max_kills_per_run = budgets
                .max_kills_per_run
                .min(recorded.guardrails.max_kills_per_run);
            budgets.max_kills_per_minute = stricter_cap(
                budgets.max_kills_per_minute,
                recorded.guardrails.max_kills_per_minute,
            );
            budgets.max_kills_per_hour = stricter_cap(
                budgets.max_kills_per_hour,
                recorded.guardrails.max_kills_per_hour,
            );
            budgets.max_kills_per_day = stricter_cap(
                budgets.max_kills_per_day,
                recorded.guardrails.max_kills_per_day,
            );
            enforcer.rate_limiter = Arc::new(
                SlidingWindowRateLimiter::from_guardrails(&budgets, state_path)
                    .map_err(|error| EnforcerError::PolicyInvalid(error.to_string()))?,
            );
            let mut recorded_enforcer = Self::new(recorded, None)?;
            recorded_enforcer.rate_limiter = Arc::clone(&enforcer.rate_limiter);
            enforcer.recorded_policy = Some(Box::new(recorded_enforcer));
            #[cfg(target_os = "linux")]
            {
                enforcer.planning_fuse_peers =
                    crate::collect::fuse_transport::FusePeerLookup::from_guardrails([
                        &current.guardrails,
                        &recorded.guardrails,
                    ])
                    .map_err(|error| EnforcerError::PolicyInvalid(error.to_string()))?;
            }
        }
        Ok(enforcer)
    }

    /// Preserve both policy predicates and the existing rate-limit history,
    /// while isolating all subsequent accounting to this preview's memory.
    /// Use this before checking a dry-run batch: ordinary limiter reads may
    /// reconcile an abandoned intent, which a preview must not persist.
    pub fn into_preview(mut self) -> Result<Self, EnforcerError> {
        let limiter = Arc::new(
            self.rate_limiter
                .preview()
                .map_err(|error| EnforcerError::PolicyInvalid(error.to_string()))?,
        );
        if let Some(recorded) = &mut self.recorded_policy {
            recorded.rate_limiter = Arc::clone(&limiter);
        }
        self.rate_limiter = limiter;
        Ok(self)
    }

    /// Collect evidence needed by either policy, even if the current policy
    /// removed every protected group or disabled built-in protection.
    pub fn requires_group_evidence(&self) -> bool {
        !self.protected_groups.is_empty()
            || self
                .recorded_policy
                .as_ref()
                .is_some_and(|policy| policy.requires_group_evidence())
    }

    pub fn requires_lock_evidence(&self) -> bool {
        self.data_loss_gates.block_if_locked_files
            || self
                .recorded_policy
                .as_ref()
                .is_some_and(|policy| policy.requires_lock_evidence())
    }

    pub fn requires_cwd_evidence(&self) -> bool {
        cfg!(target_os = "linux")
            && (self.data_loss_gates.block_if_deleted_cwd.unwrap_or(true)
                || self
                    .recorded_policy
                    .as_ref()
                    .is_some_and(|policy| policy.requires_cwd_evidence()))
    }

    /// Register candidates and possible zombie parents for one planning pass.
    /// Collection is lazy: keep/recovery actions and direct FUSE refusals never
    /// start a host-wide peer census. Construct a new enforcer for each scan.
    #[cfg(target_os = "linux")]
    pub fn prepare_planning_fuse_peers(&self, pids: impl IntoIterator<Item = u32>) {
        if self.requires_peer_protection() {
            let _ = self
                .planning_fuse_scan
                .set(self.planning_fuse_peers.planning_scan(pids));
        }
    }

    /// Anonymous endpoint dependencies inherit explicit PID and command rules
    /// from either policy even when built-in infrastructure checks are disabled.
    #[cfg(target_os = "linux")]
    pub fn requires_peer_protection(&self) -> bool {
        self.planning_fuse_peers.requires_inspection()
    }

    /// Revalidate with a new socket census at the action boundary. Compiled
    /// policy rules are shared, but planning observations never authorize apply.
    #[cfg(target_os = "linux")]
    pub fn live_fuse_target_precheck(
        &self,
        pid: u32,
        comm: &str,
        evidence: Option<bool>,
        action: Action,
    ) -> crate::action::prechecks::PreCheckResult {
        crate::action::prechecks::fuse_target_precheck_with(
            pid,
            comm,
            evidence,
            action,
            &self.planning_fuse_peers.fresh(),
        )
    }

    /// Share a bounded peer observation only for predictions from this scan.
    /// Missing, expired or changed batch evidence falls back to a fresh lookup;
    /// action-time admission always uses the independent live precheck.
    #[cfg(target_os = "linux")]
    pub fn planning_fuse_target_precheck(
        &self,
        pid: u32,
        comm: &str,
        evidence: Option<bool>,
        action: Action,
    ) -> crate::action::prechecks::PreCheckResult {
        crate::action::prechecks::fuse_target_precheck_with_peer_refusal(
            evidence,
            action,
            self.planning_fuse_peers.uses_builtin_protection(),
            || {
                self.planning_fuse_scan
                    .get()
                    .and_then(|scan| scan.try_refusal(pid, comm))
                    .unwrap_or_else(|| self.planning_fuse_peers.refusal(pid, comm))
            },
        )
    }

    /// Retrieve the effective credential group for either applicable policy.
    /// Execution always resolves the current directory mapping independently.
    pub fn observe_policy_group(
        &self,
        target: &pt_common::ProcessIdentity,
        action: Action,
        planning: bool,
    ) -> Result<Option<String>, String> {
        if action == Action::Keep || !self.requires_group_evidence() {
            return Ok(None);
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            use crate::collect::protected::{group_name, observe_effective_group};
            observe_effective_group(target, |gid| {
                if planning {
                    self.planning_group_names.lookup(gid, group_name)
                } else {
                    group_name(gid)
                }
            })
            .map(Some)
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = (target, planning);
            Err("effective process group evidence is unsupported on this platform".into())
        }
    }

    pub fn requires_builtin_placement(&self) -> bool {
        self.builtin_protection
            || self
                .recorded_policy
                .as_ref()
                .is_some_and(|policy| policy.requires_builtin_placement())
    }

    /// Check if an action is allowed for a candidate.
    ///
    /// Returns a result indicating whether the action is allowed, and if not,
    /// detailed information about why it was blocked.
    pub fn check_action(
        &self,
        candidate: &ProcessCandidate,
        action: Action,
        robot_mode: bool,
    ) -> PolicyCheckResult {
        self.check_action_with_supervisor_restart(candidate, action, robot_mode, None)
    }

    /// Authorize only the service-placement aspect of a recorded user-service
    /// restart. Explicit protected users/PIDs/patterns, data loss, robot gates,
    /// age and rate limits remain independent. Apply revalidates the binding.
    pub fn check_action_with_supervisor_restart(
        &self,
        candidate: &ProcessCandidate,
        action: Action,
        robot_mode: bool,
        supervisor_restart: Option<&crate::action::SystemdUserServiceBinding>,
    ) -> PolicyCheckResult {
        let bound_restart = action == Action::Restart
            && supervisor_restart.is_some_and(|binding| {
                i32::try_from(binding.target.pid.0).ok() == Some(candidate.pid)
                    && binding.matches_target(&binding.target)
            });
        // Keep does nothing, so no gate can block it. Blocking it turned a plain "leave
        // it alone" into a "review" item (every candidate of a `--robot` plan under the
        // default policy, every macOS orphan through never_kill_ppid).
        if action == Action::Keep {
            return PolicyCheckResult::allowed();
        }

        let mut warnings = Vec::new();
        if let Some(recorded) = &self.recorded_policy {
            let check = recorded.check_action_with_supervisor_restart(
                candidate,
                action,
                robot_mode,
                supervisor_restart,
            );
            if !check.allowed {
                return check;
            }
            warnings.extend(check.warnings);
        }
        // Only enforce most rules for destructive actions
        let is_destructive = matches!(action, Action::Kill | Action::Restart);

        // PID 0/1 are untouchable regardless of policy (never_kill_pid may be empty).
        if candidate.pid <= 1 {
            return PolicyCheckResult::blocked(PolicyViolation {
                kind: ViolationKind::ProtectedPid,
                message: format!("PID {} is init/kernel and is never acted on", candidate.pid),
                rule: "builtin.pid1".to_string(),
                context: None,
            });
        }

        // Check protected PIDs (always, for any action)
        if self.never_kill_pid.contains(&candidate.pid) {
            return PolicyCheckResult::blocked(PolicyViolation {
                kind: ViolationKind::ProtectedPid,
                message: format!("PID {} is in the never_kill_pid list", candidate.pid),
                rule: "guardrails.never_kill_pid".to_string(),
                context: None,
            });
        }

        // Built-in live-infrastructure protection (mirrors collect::protected).
        let mut session_workload = false;
        if self.builtin_protection {
            let argv0 = candidate.cmdline.split_whitespace().next().unwrap_or("");
            let comm = argv0.rsplit('/').next().unwrap_or(argv0);
            if let Some((rule, notes)) =
                crate::collect::protected::builtin_protection_match(comm, &candidate.cmdline)
            {
                return PolicyCheckResult::blocked(PolicyViolation {
                    kind: ViolationKind::ProtectedPattern,
                    message: format!("built-in protection: {notes}"),
                    rule: rule.to_string(),
                    context: None,
                });
            }
            // Same placement as the scan-time filter (cgroup role on Linux, owner and
            // executable on macOS), so the scan's candidates are not blocked here for it.
            if let Some(role) = candidate.cgroup_role {
                use crate::collect::protected::{builtin_placement, BuiltinPlacement};
                let user = candidate.user.as_deref().unwrap_or("");
                match builtin_placement(role, user, argv0, &candidate.cmdline) {
                    BuiltinPlacement::SupervisedService
                        if bound_restart && role == crate::collect::CgroupRole::UserService => {}
                    BuiltinPlacement::SupervisedService => {
                        return PolicyCheckResult::blocked(PolicyViolation {
                            kind: ViolationKind::ProtectedPattern,
                            message: format!(
                                "supervised service (cgroup {role:?}); stop the unit instead"
                            ),
                            rule: "builtin.supervised_service".to_string(),
                            context: None,
                        });
                    }
                    BuiltinPlacement::MacSystem(notes) => {
                        return PolicyCheckResult::blocked(PolicyViolation {
                            kind: ViolationKind::ProtectedPattern,
                            message: format!("built-in protection: {notes}"),
                            rule: crate::collect::protected::MACOS_SYSTEM_RULE.to_string(),
                            context: None,
                        });
                    }
                    BuiltinPlacement::UserWorkload => session_workload = true,
                    BuiltinPlacement::Unplaced => {}
                }
            }
            if let Some((rule, notes)) =
                crate::collect::protected::builtin_force_review_match(&candidate.cmdline)
            {
                if robot_mode {
                    return PolicyCheckResult::blocked(PolicyViolation {
                        kind: ViolationKind::ForceReview,
                        message: format!("{notes} (robot mode)"),
                        rule: rule.to_string(),
                        context: None,
                    });
                }
                warnings.push(format!("{rule}: {notes}"));
            }
        }

        // Check protected PPIDs (login-session workloads reparented to init are
        // orphans, i.e. candidates, when built-in protection classified them)
        if self.never_kill_ppid.contains(&candidate.ppid)
            && !(session_workload && candidate.ppid == 1)
        {
            return PolicyCheckResult::blocked(PolicyViolation {
                kind: ViolationKind::ProtectedPpid,
                message: format!(
                    "PID {} has parent {} which is in never_kill_ppid list",
                    candidate.pid, candidate.ppid
                ),
                rule: "guardrails.never_kill_ppid".to_string(),
                context: None,
            });
        }

        // Check process state constraints (zombie/D-state)
        // These are fundamental constraints: you cannot kill a zombie (already dead)
        // and killing D-state processes usually fails (stuck in kernel I/O)
        if let Some(ref state) = candidate.process_state {
            if let Some(violation) = self.check_process_state_constraints(candidate, state, action)
            {
                return PolicyCheckResult::blocked(violation);
            }
        }

        // Check protected patterns
        for pattern in &self.protected_patterns {
            if pattern.matches(&candidate.cmdline) {
                return PolicyCheckResult::blocked(PolicyViolation {
                    kind: ViolationKind::ProtectedPattern,
                    message: format!("command matches protected pattern: {}", pattern.original),
                    rule: "guardrails.protected_patterns".to_string(),
                    context: pattern.notes.clone(),
                });
            }
        }

        // Check protected user (login-session workloads exempt, see above)
        if let Some(ref user) = candidate.user {
            if !(session_workload && crate::collect::protected::is_root_user(user))
                && self.protected_users.contains(&user.to_lowercase())
            {
                return PolicyCheckResult::blocked(PolicyViolation {
                    kind: ViolationKind::ProtectedUser,
                    message: format!("user '{}' is protected", user),
                    rule: "guardrails.protected_users".to_string(),
                    context: None,
                });
            }
        }

        // A missing group is not evidence of non-membership. Live callers may
        // lack this observation, but must still honor explicit group protection.
        if !self.protected_groups.is_empty() {
            let Some(group) = candidate
                .group
                .as_deref()
                .filter(|group| !group.trim().is_empty())
            else {
                return PolicyCheckResult::blocked(PolicyViolation {
                    kind: ViolationKind::ProtectedGroup,
                    message: "process group evidence is unavailable; cannot evaluate configured protected groups"
                        .to_string(),
                    rule: "guardrails.protected_groups".to_string(),
                    context: None,
                });
            };
            if self.protected_groups.contains(&group.to_lowercase()) {
                return PolicyCheckResult::blocked(PolicyViolation {
                    kind: ViolationKind::ProtectedGroup,
                    message: format!("group '{}' is protected", group),
                    rule: "guardrails.protected_groups".to_string(),
                    context: None,
                });
            }
        }

        // Check protected category
        if let Some(ref category) = candidate.category {
            if self.protected_categories.contains(&category.to_lowercase()) {
                return PolicyCheckResult::blocked(PolicyViolation {
                    kind: ViolationKind::ProtectedCategory,
                    message: format!("category '{}' is protected", category),
                    rule: "guardrails.protected_categories".to_string(),
                    context: None,
                });
            }
        }

        // Check force-review patterns (only blocks in robot mode)
        for pattern in &self.force_review_patterns {
            if pattern.matches(&candidate.cmdline) {
                if robot_mode {
                    return PolicyCheckResult::blocked(PolicyViolation {
                        kind: ViolationKind::ForceReview,
                        message: format!(
                            "command matches force_review pattern (robot mode): {}",
                            pattern.original
                        ),
                        rule: "guardrails.force_review_patterns".to_string(),
                        context: pattern.notes.clone(),
                    });
                }
                // In interactive mode, just warn and continue evaluating other gates
                warnings.push(format!(
                    "matches force_review pattern: {} ({})",
                    pattern.original,
                    pattern.notes.as_deref().unwrap_or("requires manual review")
                ));
                break;
            }
        }

        // Check minimum age (only for destructive actions)
        if is_destructive && candidate.age_seconds < self.min_age_seconds {
            return PolicyCheckResult::blocked(PolicyViolation {
                kind: ViolationKind::MinAgeBreach,
                message: format!(
                    "process age {}s is below minimum {}s",
                    candidate.age_seconds, self.min_age_seconds
                ),
                rule: "guardrails.min_process_age_seconds".to_string(),
                context: None,
            });
        }

        // Check robot mode gates
        if robot_mode {
            if let Some(violation) = self.check_robot_mode_gates(candidate, action) {
                return PolicyCheckResult::blocked(violation);
            }
        }

        // Suspending an in-progress transaction also strands its application
        // lock. These files need no kernel advisory lock to block other users.
        if is_destructive || matches!(action, Action::Pause | Action::Freeze) {
            if let Some(cf) = candidate
                .critical_files
                .iter()
                .find(|file| file.strength == DetectionStrength::Hard)
            {
                return PolicyCheckResult::blocked(PolicyViolation {
                    kind: ViolationKind::DataLossGate,
                    message: format!(
                        "process has critical lock: {} ({})",
                        cf.path,
                        cf.category.remediation_hint()
                    ),
                    rule: format!("data_loss_gates.critical_file.{}", cf.rule_id),
                    context: Some(format!(
                        "Detected {} with rule '{}'. Remediation: {}",
                        format!("{:?}", cf.category).to_lowercase(),
                        cf.rule_id,
                        cf.category.remediation_hint()
                    )),
                });
            }
        }

        if matches!(action, Action::Pause | Action::Freeze)
            && self.data_loss_gates.block_if_locked_files
            && candidate.has_locked_files != Some(false)
        {
            let reason = if candidate.has_locked_files == Some(true) {
                crate::action::prechecks::SUSPENSION_LOCK_REASON
            } else {
                "locked-file evidence unavailable for suspension"
            };
            return PolicyCheckResult::blocked(PolicyViolation {
                kind: ViolationKind::DataLossGate,
                message: reason.to_string(),
                rule: "data_loss_gates.block_if_locked_files".to_string(),
                context: None,
            });
        }

        // Check data loss gates (only for destructive actions)
        if is_destructive {
            if let Some(violation) = self.check_data_loss_gates(candidate) {
                return PolicyCheckResult::blocked(violation);
            }
        }

        // A real service restart also terminates the bound process. Reaping a
        // zombie via its parent remains outside these destructive-action caps.
        if action == Action::Kill || bound_restart {
            let limit = if robot_mode {
                Some(self.robot_mode.max_kills)
            } else {
                None
            };

            // Check if rate limit would be exceeded
            // Note: This only CHECKS, it does not increment.
            // The actual increment should happen when the action is executed.
            // However, PolicyEnforcer is often used as a gate before execution.
            // If we want to strictly enforce here, we might need a way to reserve or check-only.
            // SlidingWindowRateLimiter::check(false) does a check without recording.
            // SlidingWindowRateLimiter::check_with_override(false, limit) does a check.

            // Check rate limit once and use the result (avoids double-check race window)
            match self.rate_limiter.check_with_override(false, limit) {
                Ok(result) => {
                    if !result.allowed {
                        let reason = result
                            .block_reason
                            .map(|b| b.message)
                            .unwrap_or_else(|| "rate limit exceeded".to_string());
                        return PolicyCheckResult::blocked(PolicyViolation {
                            kind: ViolationKind::RateLimitExceeded,
                            message: reason,
                            rule: "guardrails.max_kills_per_run".to_string(),
                            context: None,
                        });
                    }
                    // If allowed but warning
                    if let Some(w) = result.warning {
                        warnings.push(w.message);
                    }
                }
                Err(e) => {
                    // Fail safe (block) on rate limiter errors (e.g. lock poisoned)
                    return PolicyCheckResult::blocked(PolicyViolation {
                        kind: ViolationKind::RateLimitExceeded,
                        message: format!("rate limit check failed: {}", e),
                        rule: "guardrails.rate_limit_error".to_string(),
                        context: None,
                    });
                }
            }
        }

        let mut result = PolicyCheckResult::allowed();
        for warning in warnings {
            result = result.with_warning(warning);
        }
        result
    }

    /// Check robot mode specific gates.
    fn check_robot_mode_gates(
        &self,
        candidate: &ProcessCandidate,
        _action: Action,
    ) -> Option<PolicyViolation> {
        // Robot mode must be enabled
        if !self.robot_mode.enabled {
            return Some(PolicyViolation {
                kind: ViolationKind::RobotModeGate,
                message: "robot_mode.enabled is false".to_string(),
                rule: "robot_mode.enabled".to_string(),
                context: None,
            });
        }

        // Unknown evidence cannot satisfy a positive confidence floor. Explicit
        // zero-floor policies still permit execution-only test/manual plans.
        if candidate
            .posterior
            .is_some_and(|value| !value.is_finite() || !(0.0..=1.0).contains(&value))
            || (candidate.posterior.is_none() && self.robot_mode.min_posterior > 0.0)
        {
            return Some(PolicyViolation {
                kind: ViolationKind::RobotModeGate,
                message: "valid posterior evidence is required by the confidence floor".to_string(),
                rule: "robot_mode.min_posterior".to_string(),
                context: None,
            });
        }

        // Check minimum posterior
        if let Some(posterior) = candidate.posterior {
            if posterior < self.robot_mode.min_posterior {
                return Some(PolicyViolation {
                    kind: ViolationKind::RobotModeGate,
                    message: format!(
                        "posterior {:.4} is below robot_mode.min_posterior {:.4}",
                        posterior, self.robot_mode.min_posterior
                    ),
                    rule: "robot_mode.min_posterior".to_string(),
                    context: None,
                });
            }
        }

        // Check blast radius (memory)
        if let Some(memory_mb) = candidate.memory_mb {
            if memory_mb > self.robot_mode.max_blast_radius_mb {
                return Some(PolicyViolation {
                    kind: ViolationKind::RobotModeGate,
                    message: format!(
                        "memory usage {:.1}MB exceeds robot_mode.max_blast_radius_mb {:.1}MB",
                        memory_mb, self.robot_mode.max_blast_radius_mb
                    ),
                    rule: "robot_mode.max_blast_radius_mb".to_string(),
                    context: None,
                });
            }
        }

        // ── Provenance gates (bd-ppcl.11) ────────────────────────────
        // Block automated kills for high/critical blast-radius risk.
        if let Some(ref risk_level) = candidate.blast_radius_risk_level {
            match risk_level.as_str() {
                "critical" => {
                    let affected = candidate.blast_radius_total_affected.unwrap_or(0);
                    return Some(PolicyViolation {
                        kind: ViolationKind::ProvenanceGate,
                        message: format!(
                            "provenance blast radius is critical ({} affected); \
                             automated action blocked",
                            affected
                        ),
                        rule: "provenance.blast_radius_critical".to_string(),
                        context: Some(
                            "Process has critical blast radius from provenance graph. \
                             Manual review required."
                                .to_string(),
                        ),
                    });
                }
                "high" => {
                    let affected = candidate.blast_radius_total_affected.unwrap_or(0);
                    return Some(PolicyViolation {
                        kind: ViolationKind::ProvenanceGate,
                        message: format!(
                            "provenance blast radius is high ({} affected); \
                             automated action blocked — confirm manually",
                            affected
                        ),
                        rule: "provenance.blast_radius_high".to_string(),
                        context: Some(
                            "Process has high blast radius from provenance graph. \
                             Killing may affect dependent processes or shared resources."
                                .to_string(),
                        ),
                    });
                }
                _ => {}
            }
        }

        // Block automated kills when provenance evidence is too incomplete.
        // If we can't assess blast radius reliably, err on the safe side.
        if let Some(completeness) = candidate.provenance_evidence_completeness {
            if completeness < 0.3 {
                if let Some(penalty) = candidate.provenance_confidence_penalty {
                    if penalty >= 2 {
                        return Some(PolicyViolation {
                            kind: ViolationKind::ProvenanceGate,
                            message: format!(
                                "provenance evidence completeness is {:.0}% with {} confidence \
                                 downgrade(s); insufficient evidence for automated action",
                                completeness * 100.0,
                                penalty
                            ),
                            rule: "provenance.evidence_completeness".to_string(),
                            context: Some(
                                "Provenance data is too sparse to reliably assess blast radius. \
                                 Manual review recommended."
                                    .to_string(),
                            ),
                        });
                    }
                }
            }
        }

        // Check known signature requirement
        if self.robot_mode.require_known_signature && !candidate.has_known_signature {
            return Some(PolicyViolation {
                kind: ViolationKind::RobotModeGate,
                message:
                    "robot_mode.require_known_signature is true but process has no known signature"
                        .to_string(),
                rule: "robot_mode.require_known_signature".to_string(),
                context: None,
            });
        }

        // Check category exclusions
        if let Some(ref category) = candidate.category {
            let cat_lower = category.to_lowercase();
            if self
                .robot_mode
                .exclude_categories
                .iter()
                .any(|c| c.to_lowercase() == cat_lower)
            {
                return Some(PolicyViolation {
                    kind: ViolationKind::RobotModeGate,
                    message: format!(
                        "category '{}' is in robot_mode.exclude_categories",
                        category
                    ),
                    rule: "robot_mode.exclude_categories".to_string(),
                    context: None,
                });
            }

            // If allow_categories is non-empty, category must be in it
            if !self.robot_mode.allow_categories.is_empty()
                && !self
                    .robot_mode
                    .allow_categories
                    .iter()
                    .any(|c| c.to_lowercase() == cat_lower)
            {
                return Some(PolicyViolation {
                    kind: ViolationKind::RobotModeGate,
                    message: format!(
                        "category '{}' is not in robot_mode.allow_categories",
                        category
                    ),
                    rule: "robot_mode.allow_categories".to_string(),
                    context: None,
                });
            }
        }

        // Check for hard critical files - these always block kill-like actions in robot mode
        // This is a data-loss safety gate: killing processes with active locks/writes is too risky
        // for automation to handle without human review
        if self.has_hard_critical_files(candidate) {
            // Find the first hard critical file for the message
            if let Some(cf) = candidate
                .critical_files
                .iter()
                .find(|cf| cf.strength == DetectionStrength::Hard)
            {
                return Some(PolicyViolation {
                    kind: ViolationKind::RobotModeGate,
                    message: format!(
                        "robot mode blocked: process has hard critical file '{}' (rule: {})",
                        cf.path, cf.rule_id
                    ),
                    rule: "robot_mode.data_loss_gate".to_string(),
                    context: Some(format!(
                        "Detected {:?} lock. Remediation: {}",
                        cf.category,
                        cf.category.remediation_hint()
                    )),
                });
            }
        }

        None
    }

    /// Evaluate configurable data-loss gates after the mandatory transaction-file check.
    fn check_data_loss_gates(&self, candidate: &ProcessCandidate) -> Option<PolicyViolation> {
        // Check open write FDs
        if self.data_loss_gates.block_if_open_write_fds {
            if let Some(fds) = candidate.open_write_fds {
                let max_fds = self.data_loss_gates.max_open_write_fds.unwrap_or(0);
                if fds > max_fds {
                    // If we have soft critical files, include them in the message
                    let soft_files: Vec<_> = candidate
                        .critical_files
                        .iter()
                        .filter(|cf| cf.strength == DetectionStrength::Soft)
                        .collect();

                    let context = if soft_files.is_empty() {
                        "killing may cause data loss".to_string()
                    } else {
                        let hints: Vec<_> = soft_files
                            .iter()
                            .map(|cf| format!("{}: {}", cf.path, cf.category.remediation_hint()))
                            .collect();
                        format!(
                            "killing may cause data loss. Detected files:\n{}",
                            hints.join("\n")
                        )
                    };

                    return Some(PolicyViolation {
                        kind: ViolationKind::DataLossGate,
                        message: format!(
                            "process has {} open write FDs (max allowed: {})",
                            fds, max_fds
                        ),
                        rule: "data_loss_gates.block_if_open_write_fds".to_string(),
                        context: Some(context),
                    });
                }
            } else {
                return Some(PolicyViolation {
                    kind: ViolationKind::DataLossGate,
                    message: "open write file descriptor evidence is unavailable".to_string(),
                    rule: "data_loss_gates.block_if_open_write_fds".to_string(),
                    context: Some(
                        "cannot establish the configured writable-file limit without complete evidence"
                            .to_string(),
                    ),
                });
            }
        }

        // Check locked files
        if self.data_loss_gates.block_if_locked_files && candidate.has_locked_files == Some(true) {
            return Some(PolicyViolation {
                kind: ViolationKind::DataLossGate,
                message: "process has locked files".to_string(),
                rule: "data_loss_gates.block_if_locked_files".to_string(),
                context: Some("killing may corrupt locked files".to_string()),
            });
        }

        // Check active TTY
        if self.data_loss_gates.block_if_active_tty && candidate.has_active_tty == Some(true) {
            return Some(PolicyViolation {
                kind: ViolationKind::DataLossGate,
                message: "process has active TTY".to_string(),
                rule: "data_loss_gates.block_if_active_tty".to_string(),
                context: Some("process may be interactive".to_string()),
            });
        }

        // Check deleted CWD
        if self.data_loss_gates.block_if_deleted_cwd.unwrap_or(true)
            && candidate.cwd_deleted == Some(true)
        {
            return Some(PolicyViolation {
                kind: ViolationKind::DataLossGate,
                message: "process CWD is deleted".to_string(),
                rule: "data_loss_gates.block_if_deleted_cwd".to_string(),
                context: Some("process may be orphaned or stale".to_string()),
            });
        }

        // Check recent I/O
        if let Some(threshold) = self.data_loss_gates.block_if_recent_io_seconds {
            if let Some(since_io) = candidate.seconds_since_io {
                if since_io < threshold {
                    return Some(PolicyViolation {
                        kind: ViolationKind::DataLossGate,
                        message: format!(
                            "process had I/O {}s ago (threshold: {}s)",
                            since_io, threshold
                        ),
                        rule: "data_loss_gates.block_if_recent_io_seconds".to_string(),
                        context: Some("process may be actively writing".to_string()),
                    });
                }
            }
        }

        None
    }

    /// Check if any hard critical files are detected for this candidate.
    ///
    /// This is used for robot mode blocking - hard detections always block
    /// kill-like actions in robot mode.
    pub fn has_hard_critical_files(&self, candidate: &ProcessCandidate) -> bool {
        candidate
            .critical_files
            .iter()
            .any(|cf| cf.strength == DetectionStrength::Hard)
    }

    /// Get a summary of critical files for reporting.
    pub fn critical_files_summary(
        &self,
        candidate: &ProcessCandidate,
    ) -> Option<CriticalFilesSummary> {
        if candidate.critical_files.is_empty() {
            return None;
        }

        let hard_count = candidate
            .critical_files
            .iter()
            .filter(|cf| cf.strength == DetectionStrength::Hard)
            .count();

        let soft_count = candidate
            .critical_files
            .iter()
            .filter(|cf| cf.strength == DetectionStrength::Soft)
            .count();

        let rules: Vec<_> = candidate
            .critical_files
            .iter()
            .map(|cf| cf.rule_id.clone())
            .collect();

        let remediation_hints: Vec<_> = candidate
            .critical_files
            .iter()
            .map(|cf| cf.category.remediation_hint().to_string())
            .collect();

        Some(CriticalFilesSummary {
            hard_count,
            soft_count,
            rules,
            remediation_hints,
        })
    }

    /// Check process state constraints for zombie and D-state processes.
    ///
    /// Zombie processes are already dead and cannot be killed - the parent must reap them.
    /// D-state processes are stuck in uninterruptible kernel I/O and may ignore SIGKILL.
    fn check_process_state_constraints(
        &self,
        candidate: &ProcessCandidate,
        state: &ProcessState,
        action: Action,
    ) -> Option<PolicyViolation> {
        // Only check for destructive signal-based actions
        let is_signal_action = matches!(action, Action::Kill | Action::Pause | Action::Resume);
        if !is_signal_action {
            return None;
        }

        // Zombie processes: cannot be killed, they're already dead
        if state.is_zombie() {
            return Some(PolicyViolation {
                kind: ViolationKind::ProcessStateInvalid,
                message: format!(
                    "PID {} is a zombie (Z state): process is already dead, \
                     only its parent (PPID {}) can reap it",
                    candidate.pid, candidate.ppid
                ),
                rule: "process_state.zombie".to_string(),
                context: Some(
                    "Zombie processes cannot be killed. Consider restarting the parent \
                     process or its supervisor to clean up the zombie."
                        .to_string(),
                ),
            });
        }

        // D-state processes: may not respond to signals
        if state.is_disksleep() && action == Action::Kill {
            let wchan_info = candidate
                .wchan
                .as_ref()
                .map(|w| format!(" (blocked in kernel: {})", w))
                .unwrap_or_default();

            return Some(PolicyViolation {
                kind: ViolationKind::ProcessStateInvalid,
                message: format!(
                    "PID {} is in uninterruptible sleep (D state){}: \
                     kill action is unreliable and may fail",
                    candidate.pid, wchan_info
                ),
                rule: "process_state.disksleep".to_string(),
                context: Some(
                    "D-state processes are blocked in kernel I/O and may ignore SIGKILL. \
                     Consider investigating the underlying I/O issue (check mounts, \
                     disk health, NFS locks) instead of killing."
                        .to_string(),
                ),
            });
        }

        None
    }

    /// Reset rate limit counters (call at start of new run).
    pub fn reset_run_counters(&self) {
        let _ = self.rate_limiter.reset_run_counter();
    }

    /// Get current kill count for this run.
    pub fn current_run_kill_count(&self) -> u32 {
        self.rate_limiter.current_run_count().unwrap_or(0)
    }

    /// Record a kill event (consumes rate limit budget).
    pub fn record_kill(
        &self,
    ) -> Result<
        crate::decision::rate_limit::RateLimitCounts,
        crate::decision::rate_limit::RateLimitError,
    > {
        self.rate_limiter.record_kill()
    }

    /// Durably prepare kill accounting before any destructive signal is sent.
    pub fn begin_kill_accounting(&self) -> Result<(), crate::decision::rate_limit::RateLimitError> {
        self.rate_limiter.begin_kill_accounting()
    }

    /// Reserve under both the saved and current robot limits at dispatch.
    pub fn begin_robot_kill_accounting(
        &self,
    ) -> Result<(), crate::decision::rate_limit::RateLimitError> {
        let limit = self
            .recorded_policy
            .as_ref()
            .map_or(self.robot_mode.max_kills, |recorded| {
                self.robot_mode.max_kills.min(recorded.robot_mode.max_kills)
            });
        self.rate_limiter
            .begin_kill_accounting_with_override(false, Some(limit))
    }

    /// Resolve the prepared intent using actual delivery, including actions
    /// whose later effect verification failed.
    pub fn finish_kill_accounting(
        &self,
        delivered: bool,
    ) -> Result<
        crate::decision::rate_limit::RateLimitCounts,
        crate::decision::rate_limit::RateLimitError,
    > {
        self.rate_limiter.finish_kill_accounting(delivered)
    }

    /// Check if the enforcer requires confirmation for actions.
    pub fn requires_confirmation(&self) -> bool {
        self.require_confirmation
            || self
                .recorded_policy
                .as_ref()
                .is_some_and(|policy| policy.requires_confirmation())
    }

    /// Get time since policy was loaded.
    pub fn policy_age(&self) -> Duration {
        self.loaded_at.elapsed()
    }

    /// Check if policy should be reloaded (for daemon mode).
    pub fn should_reload(&self, max_age: Duration) -> bool {
        self.policy_age() > max_age
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::policy::{PatternKind, Policy};

    fn test_policy() -> Policy {
        Policy::default()
    }

    fn test_candidate() -> ProcessCandidate {
        ProcessCandidate {
            pid: 12345,
            ppid: 1000,
            cmdline: "/usr/bin/test-process --flag".to_string(),
            user: Some("testuser".to_string()),
            group: Some("testgroup".to_string()),
            category: Some("shell".to_string()),
            age_seconds: 7200,
            posterior: Some(0.95),
            memory_mb: Some(100.0),
            has_known_signature: false,
            open_write_fds: Some(0),
            has_locked_files: Some(false),
            has_active_tty: Some(false),
            seconds_since_io: Some(120),
            cwd_deleted: Some(false),
            process_state: None, // Normal processes have no special state
            wchan: None,
            critical_files: Vec::new(),
            cgroup_role: None,
            blast_radius_risk_level: None,
            blast_radius_total_affected: None,
            provenance_evidence_completeness: None,
            provenance_confidence_penalty: None,
        }
    }

    #[cfg(target_os = "linux")]
    fn user_restart_binding(
        candidate: &ProcessCandidate,
    ) -> crate::action::SystemdUserServiceBinding {
        // SAFETY: geteuid only reads the test process's credentials.
        let uid = unsafe { libc::geteuid() };
        let pid = u32::try_from(candidate.pid).unwrap();
        crate::action::SystemdUserServiceBinding {
            target: pt_common::ProcessIdentity::full(
                pid,
                pt_common::StartId::from_linux("policy-restart", 100, pid),
                uid,
                Some(pid),
                Some(pid),
                pt_common::IdentityQuality::Full,
            ),
            unit: "worker-proof.service".to_string(),
            control_group: format!(
                "/user.slice/user-{uid}.slice/user@{uid}.service/worker-proof.service"
            ),
            invocation_id: "1234567890abcdef1234567890abcdef".to_string(),
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn bound_user_restart_waives_only_service_placement() {
        let policy = test_policy();
        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();
        let mut candidate = test_candidate();
        candidate.cgroup_role = Some(crate::collect::CgroupRole::UserService);
        let binding = user_restart_binding(&candidate);
        assert!(
            !enforcer
                .check_action(&candidate, Action::Restart, false)
                .allowed
        );
        assert!(
            enforcer
                .check_action_with_supervisor_restart(
                    &candidate,
                    Action::Restart,
                    false,
                    Some(&binding)
                )
                .allowed
        );
        for action in [Action::Kill, Action::Pause, Action::Throttle] {
            assert!(
                !enforcer
                    .check_action_with_supervisor_restart(&candidate, action, false, Some(&binding))
                    .allowed
            );
        }
        let mut foreign = binding.clone();
        foreign.target.pid.0 += 1;
        assert!(
            !enforcer
                .check_action_with_supervisor_restart(
                    &candidate,
                    Action::Restart,
                    false,
                    Some(&foreign)
                )
                .allowed
        );
        for role in [
            crate::collect::CgroupRole::SystemService,
            crate::collect::CgroupRole::Container,
        ] {
            candidate.cgroup_role = Some(role);
            assert!(
                !enforcer
                    .check_action_with_supervisor_restart(
                        &candidate,
                        Action::Restart,
                        false,
                        Some(&binding)
                    )
                    .allowed
            );
        }
        candidate.cgroup_role = Some(crate::collect::CgroupRole::UserService);
        for case in 0..6 {
            let mut policy = policy.clone();
            let mut protected = candidate.clone();
            match case {
                0 => policy.guardrails.never_kill_pid.push(candidate.pid as u32),
                1 => policy
                    .guardrails
                    .never_kill_ppid
                    .push(candidate.ppid as u32),
                2 => policy
                    .guardrails
                    .protected_users
                    .push("testuser".to_string()),
                3 => policy
                    .guardrails
                    .protected_groups
                    .push("testgroup".to_string()),
                4 => protected.open_write_fds = Some(1),
                _ => protected.cmdline = "/usr/bin/postgres".to_string(),
            }
            let enforcer = PolicyEnforcer::new(&policy, None).unwrap();
            assert!(
                !enforcer
                    .check_action_with_supervisor_restart(
                        &protected,
                        Action::Restart,
                        false,
                        Some(&binding)
                    )
                    .allowed,
                "case {case}"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn bound_restart_preserves_recorded_policy_and_destructive_rate_limit() {
        let current = test_policy();
        let mut recorded = current.clone();
        recorded
            .guardrails
            .protected_groups
            .push("testgroup".into());
        let mut candidate = test_candidate();
        candidate.cgroup_role = Some(crate::collect::CgroupRole::UserService);
        let binding = user_restart_binding(&candidate);
        let enforcer =
            PolicyEnforcer::new_with_recorded_policy(&current, Some(&recorded), None).unwrap();
        let result = enforcer.check_action_with_supervisor_restart(
            &candidate,
            Action::Restart,
            false,
            Some(&binding),
        );
        assert_eq!(
            result.violation.unwrap().kind,
            ViolationKind::ProtectedGroup
        );

        let mut capped = current;
        capped.guardrails.max_kills_per_run = 0;
        let enforcer = PolicyEnforcer::new(&capped, None).unwrap();
        let result = enforcer.check_action_with_supervisor_restart(
            &candidate,
            Action::Restart,
            false,
            Some(&binding),
        );
        assert_eq!(
            result.violation.unwrap().kind,
            ViolationKind::RateLimitExceeded
        );
    }

    #[test]
    fn recorded_policy_requests_removed_group_lock_and_builtin_evidence() {
        let mut current = test_policy();
        current.guardrails.builtin_protection = false;
        current.robot_mode.enabled = true;
        current.data_loss_gates.block_if_locked_files = false;
        let mut recorded = current.clone();
        recorded.data_loss_gates.block_if_locked_files = true;
        recorded.guardrails.builtin_protection = true;
        recorded.guardrails.protected_groups = vec!["testgroup".to_string()];
        let enforcer =
            PolicyEnforcer::new_with_recorded_policy(&current, Some(&recorded), None).unwrap();
        assert!(enforcer.requires_group_evidence());
        assert!(enforcer.requires_lock_evidence());
        assert!(enforcer.requires_builtin_placement());
        let candidate = test_candidate();
        assert!(
            PolicyEnforcer::new(&current, None)
                .unwrap()
                .check_action(&candidate, Action::Kill, true)
                .allowed
        );
        let check = enforcer.check_action(&candidate, Action::Kill, true);
        assert_eq!(check.violation.unwrap().kind, ViolationKind::ProtectedGroup);
        assert!(
            enforcer
                .check_action(&candidate, Action::Keep, true)
                .allowed
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn recorded_policy_does_not_merge_builtin_protection_exceptions() {
        let mut current = test_policy();
        current.guardrails.builtin_protection = true;
        current.robot_mode.enabled = true;
        let mut recorded = current.clone();
        recorded.guardrails.builtin_protection = false;
        let mut candidate = test_candidate();
        candidate.user = Some("root".to_string());
        candidate.cgroup_role = Some(crate::collect::CgroupRole::LoginSession);
        assert!(
            PolicyEnforcer::new(&current, None)
                .unwrap()
                .check_action(&candidate, Action::Kill, true)
                .allowed
        );
        let enforcer =
            PolicyEnforcer::new_with_recorded_policy(&current, Some(&recorded), None).unwrap();
        assert!(
            !enforcer
                .check_action(&candidate, Action::Kill, true)
                .allowed
        );
    }

    #[test]
    fn recorded_data_loss_gates_preserve_enabled_positive_boundaries() {
        let mut current = test_policy();
        current.robot_mode.enabled = true;
        current.data_loss_gates.block_if_open_write_fds = true;
        current.data_loss_gates.max_open_write_fds = Some(5);
        let mut recorded = current.clone();
        recorded.data_loss_gates.block_if_open_write_fds = false;
        recorded.data_loss_gates.max_open_write_fds = None;
        let enforcer =
            PolicyEnforcer::new_with_recorded_policy(&current, Some(&recorded), None).unwrap();
        let mut candidate = test_candidate();
        candidate.open_write_fds = Some(5);
        assert!(
            enforcer
                .check_action(&candidate, Action::Kill, true)
                .allowed
        );
        candidate.open_write_fds = Some(6);
        assert!(
            !enforcer
                .check_action(&candidate, Action::Kill, true)
                .allowed
        );
        let reversed =
            PolicyEnforcer::new_with_recorded_policy(&recorded, Some(&current), None).unwrap();
        assert!(
            !reversed
                .check_action(&candidate, Action::Kill, true)
                .allowed
        );
        candidate.open_write_fds = Some(5);
        assert!(
            reversed
                .check_action(&candidate, Action::Kill, true)
                .allowed
        );
    }

    #[test]
    fn recorded_robot_floor_survives_a_looser_current_policy() {
        let mut current = test_policy();
        current.robot_mode.enabled = true;
        current.robot_mode.min_posterior = 0.90;
        let mut recorded = current.clone();
        recorded.robot_mode.min_posterior = 0.99;
        let enforcer =
            PolicyEnforcer::new_with_recorded_policy(&current, Some(&recorded), None).unwrap();
        let mut candidate = test_candidate();
        assert!(
            PolicyEnforcer::new(&current, None)
                .unwrap()
                .check_action(&candidate, Action::Kill, true)
                .allowed
        );
        let refusal = enforcer.check_action(&candidate, Action::Kill, true);
        assert_eq!(refusal.violation.unwrap().rule, "robot_mode.min_posterior");
        candidate.posterior = Some(0.99);
        assert!(
            enforcer
                .check_action(&candidate, Action::Kill, true)
                .allowed
        );
        candidate.posterior = None;
        assert!(
            !enforcer
                .check_action(&candidate, Action::Kill, true)
                .allowed
        );
    }

    #[test]
    fn robot_reservation_enforces_the_stricter_saved_or_current_run_cap() {
        let mut restrictive = test_policy();
        restrictive.robot_mode.max_kills = 1;
        let mut permissive = restrictive.clone();
        permissive.robot_mode.max_kills = 4;
        for (current, recorded) in [(&restrictive, &permissive), (&permissive, &restrictive)] {
            let enforcer =
                PolicyEnforcer::new_with_recorded_policy(current, Some(recorded), None).unwrap();
            enforcer.begin_robot_kill_accounting().unwrap();
            enforcer.finish_kill_accounting(true).unwrap();
            assert!(matches!(
                enforcer.begin_robot_kill_accounting(),
                Err(crate::decision::rate_limit::RateLimitError::BudgetExceeded(
                    _
                ))
            ));
            assert_eq!(enforcer.current_run_kill_count(), 1);
        }
    }

    #[test]
    fn recorded_budget_shares_one_intent_and_charges_each_delivery_once() {
        let data_dir = tempfile::tempdir().unwrap().keep();
        let state_path = data_dir.join("recorded-budget.json");
        let mut current = test_policy();
        current.robot_mode.enabled = true;
        current.robot_mode.max_kills = 10;
        current.guardrails.max_kills_per_run = 10;
        current.guardrails.max_kills_per_minute = Some(10);
        current.guardrails.max_kills_per_hour = None;
        current.guardrails.max_kills_per_day = None;
        let mut recorded = current.clone();
        recorded.guardrails.max_kills_per_run = 2;
        recorded.guardrails.max_kills_per_minute = Some(2);
        recorded.guardrails.max_kills_per_hour = Some(2);
        recorded.guardrails.max_kills_per_day = Some(2);
        let enforcer =
            PolicyEnforcer::new_with_recorded_policy(&current, Some(&recorded), Some(&state_path))
                .unwrap();
        let candidate = test_candidate();
        for delivered in 0..2 {
            assert!(
                enforcer
                    .check_action(&candidate, Action::Kill, true)
                    .allowed
            );
            assert_eq!(enforcer.current_run_kill_count(), delivered);
            enforcer.begin_kill_accounting().unwrap();
            enforcer.finish_kill_accounting(true).unwrap();
        }
        assert_eq!(enforcer.current_run_kill_count(), 2);
        assert_eq!(
            enforcer
                .check_action(&candidate, Action::Kill, true)
                .violation
                .unwrap()
                .kind,
            ViolationKind::RateLimitExceeded
        );
        let saved: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&state_path).unwrap()).unwrap();
        assert_eq!(saved["kill_timestamps"].as_array().unwrap().len(), 2);
        assert_eq!(saved["pending_kill_intent"], false);
        let fresh =
            PolicyEnforcer::new_with_recorded_policy(&current, Some(&recorded), Some(&state_path))
                .unwrap();
        assert_eq!(fresh.current_run_kill_count(), 0);
        assert!(!fresh.check_action(&candidate, Action::Kill, true).allowed);
    }

    #[test]
    fn preview_preserves_recorded_predicates_and_shares_an_isolated_budget() {
        let data_dir = tempfile::tempdir().unwrap().keep();
        let state_path = data_dir.join("preview-budget.json");
        let mut current = test_policy();
        current.robot_mode.enabled = true;
        current.robot_mode.max_kills = 10;
        current.guardrails.max_kills_per_run = 10;
        current.guardrails.max_kills_per_minute = Some(10);
        current.guardrails.max_kills_per_hour = None;
        current.guardrails.max_kills_per_day = None;
        let mut recorded = current.clone();
        recorded.guardrails.max_kills_per_minute = Some(2);
        recorded.guardrails.protected_categories = vec!["protected-preview".to_string()];
        let enforcer =
            PolicyEnforcer::new_with_recorded_policy(&current, Some(&recorded), Some(&state_path))
                .unwrap();
        enforcer.record_kill().unwrap();
        let saved = std::fs::read(&state_path).unwrap();

        let preview = enforcer.into_preview().unwrap();
        let mut candidate = test_candidate();
        assert!(preview.check_action(&candidate, Action::Kill, true).allowed);
        candidate.category = Some("protected-preview".to_string());
        assert_eq!(
            preview
                .check_action(&candidate, Action::Kill, true)
                .violation
                .unwrap()
                .kind,
            ViolationKind::ProtectedCategory
        );
        candidate.category = Some("shell".to_string());
        preview.record_kill().unwrap();
        assert_eq!(preview.current_run_kill_count(), 2);
        assert_eq!(
            preview
                .check_action(&candidate, Action::Kill, true)
                .violation
                .unwrap()
                .kind,
            ViolationKind::RateLimitExceeded
        );
        assert_eq!(std::fs::read(&state_path).unwrap(), saved);
        let repeated =
            PolicyEnforcer::new_with_recorded_policy(&current, Some(&recorded), Some(&state_path))
                .unwrap()
                .into_preview()
                .unwrap();
        assert_eq!(repeated.current_run_kill_count(), 0);
        assert!(
            repeated
                .check_action(&candidate, Action::Kill, true)
                .allowed
        );
        assert_eq!(std::fs::read(&state_path).unwrap(), saved);
    }

    #[test]
    fn robot_confidence_floor_refuses_missing_or_invalid_probability() {
        let mut policy = test_policy();
        policy.robot_mode.enabled = true;
        policy.robot_mode.require_human_for_supervised = false;
        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();
        let mut candidate = test_candidate();
        for posterior in [
            None,
            Some(f64::NAN),
            Some(f64::INFINITY),
            Some(-0.1),
            Some(1.1),
        ] {
            candidate.posterior = posterior;
            let result = enforcer.check_action(&candidate, Action::Kill, true);
            assert!(!result.allowed, "invalid probability {posterior:?}");
            assert_eq!(result.violation.unwrap().rule, "robot_mode.min_posterior");
        }
        candidate.posterior = Some(1.0);
        assert!(
            enforcer
                .check_action(&candidate, Action::Kill, true)
                .allowed
        );
        policy.robot_mode.min_posterior = 0.0;
        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();
        candidate.posterior = None;
        assert!(
            enforcer
                .check_action(&candidate, Action::Kill, true)
                .allowed
        );
    }

    #[test]
    fn test_enforcer_creation() {
        let policy = test_policy();
        let enforcer = PolicyEnforcer::new(&policy, None);
        assert!(enforcer.is_ok());
    }

    #[test]
    fn test_allowed_action() {
        let policy = test_policy();
        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();
        let candidate = test_candidate();

        let result = enforcer.check_action(&candidate, Action::Keep, false);
        assert!(result.allowed);
        assert!(result.violation.is_none());
    }

    #[test]
    fn pid1_blocked_even_with_empty_never_kill_pid() {
        let mut policy = test_policy();
        policy.guardrails.never_kill_pid = vec![];
        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();

        for pid in [0, 1] {
            let mut candidate = test_candidate();
            candidate.pid = pid;
            let result = enforcer.check_action(&candidate, Action::Kill, false);
            assert!(!result.allowed, "pid {pid}");
            assert_eq!(result.violation.as_ref().unwrap().rule, "builtin.pid1");
        }
    }

    #[test]
    fn test_protected_pid_blocked() {
        let mut policy = test_policy();
        policy.guardrails.never_kill_pid = vec![1];
        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();

        let mut candidate = test_candidate();
        candidate.pid = 1; // init process

        let result = enforcer.check_action(&candidate, Action::Kill, false);
        assert!(!result.allowed);
        assert_eq!(
            result.violation.as_ref().unwrap().kind,
            ViolationKind::ProtectedPid
        );
    }

    #[test]
    fn test_protected_ppid_blocked() {
        let policy = test_policy();
        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();

        let mut candidate = test_candidate();
        candidate.ppid = 1; // child of init

        let result = enforcer.check_action(&candidate, Action::Kill, false);
        assert!(!result.allowed);
        assert_eq!(
            result.violation.as_ref().unwrap().kind,
            ViolationKind::ProtectedPpid
        );
    }

    #[test]
    fn test_protected_pattern_blocked() {
        let mut policy = test_policy();
        policy.guardrails.protected_patterns.push(PatternEntry {
            pattern: "sshd".to_string(),
            kind: PatternKind::Literal,
            case_insensitive: true,
            notes: Some("SSH daemon".to_string()),
        });
        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();

        let mut candidate = test_candidate();
        candidate.cmdline = "/usr/bin/sshd -D".to_string();

        let result = enforcer.check_action(&candidate, Action::Kill, false);
        assert!(!result.allowed);
        assert_eq!(
            result.violation.as_ref().unwrap().kind,
            ViolationKind::ProtectedPattern
        );
    }

    #[test]
    fn test_protected_user_blocked() {
        let policy = test_policy();
        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();

        let mut candidate = test_candidate();
        candidate.user = Some("root".to_string());

        let result = enforcer.check_action(&candidate, Action::Kill, false);
        assert!(!result.allowed);
        assert_eq!(
            result.violation.as_ref().unwrap().kind,
            ViolationKind::ProtectedUser
        );
    }

    #[test]
    fn test_min_age_blocked() {
        let policy = test_policy();
        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();

        let mut candidate = test_candidate();
        candidate.age_seconds = 60; // 1 minute, below default 1 hour

        let result = enforcer.check_action(&candidate, Action::Kill, false);
        assert!(!result.allowed);
        assert_eq!(
            result.violation.as_ref().unwrap().kind,
            ViolationKind::MinAgeBreach
        );
    }

    #[test]
    fn test_rate_limit() {
        let mut policy = test_policy();
        policy.guardrails.max_kills_per_run = 5;
        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();
        let candidate = test_candidate();

        // Record kills manually to simulate state
        for _ in 0..5 {
            enforcer.rate_limiter.record_kill().unwrap();
        }

        // 6th kill should be blocked
        let result = enforcer.check_action(&candidate, Action::Kill, false);
        assert!(!result.allowed);
        assert_eq!(
            result.violation.as_ref().unwrap().kind,
            ViolationKind::RateLimitExceeded
        );
    }

    #[test]
    fn test_rate_limit_reset() {
        let mut policy = test_policy();
        // Ensure we only test run limit reset
        policy.guardrails.max_kills_per_run = 5;
        policy.guardrails.max_kills_per_minute = None;
        policy.guardrails.max_kills_per_hour = None;
        policy.guardrails.max_kills_per_day = None;

        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();
        let candidate = test_candidate();

        // Use up rate limit
        for _ in 0..5 {
            enforcer.rate_limiter.record_kill().unwrap();
        }

        // Reset
        enforcer.reset_run_counters();

        // Should be allowed again
        let result = enforcer.check_action(&candidate, Action::Kill, false);
        assert!(result.allowed);
    }

    #[test]
    fn test_robot_mode_disabled_blocks() {
        let policy = test_policy(); // robot_mode.enabled = false by default
        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();
        let candidate = test_candidate();

        let result = enforcer.check_action(&candidate, Action::Kill, true);
        assert!(!result.allowed);
        assert_eq!(
            result.violation.as_ref().unwrap().kind,
            ViolationKind::RobotModeGate
        );
    }

    /// Keep is a no-op: robot gates, never_kill_ppid and protection rules must not turn
    /// "leave it alone" into a review item (a `--robot` plan under the default policy
    /// used to report every candidate, keeps included, as review).
    #[test]
    fn keep_is_never_blocked() {
        let mut policy = test_policy(); // robot_mode.enabled = false
        policy.guardrails.never_kill_ppid = vec![1];
        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();

        let mut orphan = test_candidate();
        orphan.ppid = 1;
        orphan.posterior = Some(0.10);
        for robot_mode in [false, true] {
            let result = enforcer.check_action(&orphan, Action::Keep, robot_mode);
            assert!(
                result.allowed,
                "robot_mode={robot_mode}: {:?}",
                result.violation
            );
        }

        // The same candidate is still gated for anything that acts on it.
        let result = enforcer.check_action(&orphan, Action::Pause, true);
        assert!(!result.allowed);
    }

    /// The scan filter and the enforcer place processes alike: under the configured
    /// guardrails a process the scan
    /// evaluates is never blocked by the enforcer for protection, and a protected one
    /// is never let through. On macOS this runs the owner/executable placement (the
    /// enforcer used to block every macOS orphan through never_kill_ppid).
    #[test]
    fn enforcer_and_scan_filter_agree_on_protection() {
        use crate::collect::protected::ProtectedFilter;
        use crate::collect::{CgroupRole, ProcessRecord, ProcessState};
        use pt_common::{ProcessId, StartId};

        let mut policy = Policy::default();
        let protected_parent = 4700;
        policy.guardrails.never_kill_ppid.push(protected_parent);
        let filter = ProtectedFilter::from_guardrails(&policy.guardrails).unwrap();
        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();
        let roles = [
            CgroupRole::SystemService,
            CgroupRole::UserService,
            CgroupRole::Container,
            CgroupRole::LoginSession,
            CgroupRole::TransientScope,
            CgroupRole::Unknown,
        ];
        let commands = [
            ("python3", "python3 -m http.server 8000"),
            ("node", "node /home/alice/app/server.js"),
            ("zed", "/Applications/Zed.app/Contents/MacOS/zed"),
        ];
        let mut evaluated = 0;
        for role in roles {
            for user in ["alice", "root"] {
                for ppid in [1u32, 4242, protected_parent] {
                    for (comm, cmd) in commands {
                        let record = ProcessRecord {
                            pid: ProcessId(5000),
                            ppid: ProcessId(ppid),
                            uid: if user == "root" { 0 } else { 1000 },
                            user: user.to_string(),
                            pgid: Some(4999),
                            sid: Some(4999),
                            start_id: StartId::from_linux("test-boot-id", 1, 5000),
                            comm: comm.to_string(),
                            cmd: cmd.to_string(),
                            state: ProcessState::Sleeping,
                            cpu_percent: 0.0,
                            rss_bytes: 1 << 20,
                            vsz_bytes: 2 << 20,
                            tty: None,
                            start_time_unix: 1,
                            elapsed: std::time::Duration::from_secs(7200),
                            source: "test".to_string(),
                            container_info: None,
                        };
                        let scan_protected = filter.is_protected_with_role(&record, role);

                        let mut candidate = test_candidate();
                        candidate.pid = 5000;
                        candidate.ppid = ppid as i32;
                        candidate.cmdline = cmd.to_string();
                        candidate.user = Some(user.to_string());
                        candidate.group = None;
                        candidate.category = None;
                        candidate.cgroup_role = Some(role);
                        let result = enforcer.check_action(&candidate, Action::Kill, false);

                        let case = format!("{role:?} {user} ppid={ppid} {cmd}");
                        if ppid == protected_parent && role.is_user_workload() && comm == "python3"
                        {
                            assert_eq!(
                                scan_protected.as_ref().map(|matched| matched.matched_field),
                                Some(crate::collect::protected::MatchedField::Ppid),
                                "{case}"
                            );
                            assert_eq!(
                                result.violation.as_ref().map(|violation| &violation.kind),
                                Some(&ViolationKind::ProtectedPpid),
                                "{case}"
                            );
                        }
                        match scan_protected {
                            Some(m) => assert!(
                                !result.allowed,
                                "{case}: scan protects it ({}), enforcer allows it",
                                m.pattern
                            ),
                            None => {
                                evaluated += 1;
                                assert!(
                                    result.allowed,
                                    "{case}: scan evaluates it, enforcer blocks it: {:?}",
                                    result.violation
                                );
                            }
                        }
                    }
                }
            }
        }
        // Session workloads (and on macOS, users' own processes) are evaluated even as
        // root or as children of PID 1.
        assert!(evaluated >= 12, "only {evaluated} cases evaluated");
    }

    #[test]
    fn test_robot_mode_posterior_gate() {
        let mut policy = test_policy();
        policy.robot_mode.enabled = true;
        policy.robot_mode.min_posterior = 0.99;

        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();

        let mut candidate = test_candidate();
        candidate.posterior = Some(0.95); // Below threshold

        let result = enforcer.check_action(&candidate, Action::Kill, true);
        assert!(!result.allowed);
        assert!(result
            .violation
            .as_ref()
            .unwrap()
            .message
            .contains("posterior"));
    }

    #[test]
    fn test_robot_mode_blast_radius_gate() {
        let mut policy = test_policy();
        policy.robot_mode.enabled = true;
        policy.robot_mode.min_posterior = 0.90;
        policy.robot_mode.max_blast_radius_mb = 50.0;

        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();

        let mut candidate = test_candidate();
        candidate.posterior = Some(0.99);
        candidate.memory_mb = Some(100.0); // Above threshold

        let result = enforcer.check_action(&candidate, Action::Kill, true);
        assert!(!result.allowed);
        assert!(result
            .violation
            .as_ref()
            .unwrap()
            .message
            .contains("memory"));
    }

    #[test]
    fn test_data_loss_gate_open_fds() {
        let policy = test_policy();
        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();

        let mut candidate = test_candidate();
        candidate.open_write_fds = Some(5); // Has open write FDs

        let result = enforcer.check_action(&candidate, Action::Kill, false);
        assert!(!result.allowed);
        assert_eq!(
            result.violation.as_ref().unwrap().kind,
            ViolationKind::DataLossGate
        );
    }

    #[test]
    fn data_loss_gate_unknown_write_descriptors_refuses_destructive_actions() {
        let mut policy = test_policy();
        policy.robot_mode.enabled = true;
        policy.data_loss_gates.max_open_write_fds = Some(u32::MAX);
        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();
        let mut candidate = test_candidate();
        candidate.open_write_fds = None;
        for robot in [false, true] {
            for action in [Action::Kill, Action::Restart] {
                let result = enforcer.check_action(&candidate, action, robot);
                assert!(!result.allowed, "{action:?}, robot={robot}");
                let violation = result.violation.unwrap();
                assert_eq!(violation.kind, ViolationKind::DataLossGate);
                assert_eq!(violation.rule, "data_loss_gates.block_if_open_write_fds");
                assert!(violation.message.contains("unavailable"));
            }
            for action in [
                Action::Keep,
                Action::Renice,
                Action::Resume,
                Action::Unfreeze,
            ] {
                assert!(
                    enforcer.check_action(&candidate, action, robot).allowed,
                    "{action:?}, robot={robot}"
                );
            }
        }
        // An explicit disabled gate is distinct from unknown evidence under an
        // enabled gate, regardless of how generous the numeric limit is.
        policy.data_loss_gates.block_if_open_write_fds = false;
        let disabled = PolicyEnforcer::new(&policy, None).unwrap();
        for action in [Action::Kill, Action::Restart] {
            assert!(disabled.check_action(&candidate, action, false).allowed);
        }
        candidate.open_write_fds = Some(0);
        assert!(
            enforcer
                .check_action(&candidate, Action::Kill, false)
                .allowed
        );
    }

    #[test]
    fn recorded_write_descriptor_gate_refuses_unknown_evidence() {
        let mut current = test_policy();
        current.robot_mode.enabled = true;
        current.data_loss_gates.block_if_open_write_fds = false;
        let mut recorded = current.clone();
        recorded.data_loss_gates.block_if_open_write_fds = true;
        recorded.data_loss_gates.max_open_write_fds = Some(5);
        let mut candidate = test_candidate();
        candidate.open_write_fds = None;
        for (current, recorded) in [(&current, &recorded), (&recorded, &current)] {
            let enforcer =
                PolicyEnforcer::new_with_recorded_policy(current, Some(recorded), None).unwrap();
            for robot in [false, true] {
                let result = enforcer.check_action(&candidate, Action::Kill, robot);
                assert!(!result.allowed);
                let violation = result.violation.unwrap();
                assert_eq!(violation.kind, ViolationKind::DataLossGate);
                assert!(violation.message.contains("unavailable"));
            }
        }
    }

    #[test]
    fn suspension_lock_gate_requires_clear_evidence_and_permits_recovery() {
        let mut policy = test_policy();
        policy.data_loss_gates.block_if_locked_files = true;
        let mut candidate = test_candidate();
        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();
        for locks in [None, Some(true), Some(false)] {
            candidate.has_locked_files = locks;
            for action in [Action::Pause, Action::Freeze] {
                let result = enforcer.check_action(&candidate, action, false);
                assert_eq!(result.allowed, locks == Some(false));
                if let Some(violation) = result.violation {
                    assert_eq!(violation.rule, "data_loss_gates.block_if_locked_files");
                }
            }
            for action in [Action::Resume, Action::Unfreeze] {
                assert!(enforcer.check_action(&candidate, action, false).allowed);
            }
        }
        policy.data_loss_gates.block_if_locked_files = false;
        let disabled = PolicyEnforcer::new(&policy, None).unwrap();
        candidate.has_locked_files = Some(true);
        assert!(
            disabled
                .check_action(&candidate, Action::Pause, false)
                .allowed
        );
    }

    #[test]
    fn test_data_loss_gate_locked_files() {
        let policy = test_policy();
        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();

        let mut candidate = test_candidate();
        candidate.has_locked_files = Some(true);

        let result = enforcer.check_action(&candidate, Action::Kill, false);
        assert!(!result.allowed);
        assert!(result
            .violation
            .as_ref()
            .unwrap()
            .message
            .contains("locked"));
    }

    #[test]
    fn test_data_loss_gate_active_tty() {
        let policy = test_policy();
        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();

        let mut candidate = test_candidate();
        candidate.has_active_tty = Some(true);

        let result = enforcer.check_action(&candidate, Action::Kill, false);
        assert!(!result.allowed);
        assert!(result.violation.as_ref().unwrap().message.contains("TTY"));
    }

    #[test]
    fn test_data_loss_gate_recent_io() {
        let mut policy = test_policy();
        policy.data_loss_gates.block_if_recent_io_seconds = Some(60);
        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();

        let mut candidate = test_candidate();
        candidate.seconds_since_io = Some(30); // Recent I/O (threshold is 60s)

        let result = enforcer.check_action(&candidate, Action::Kill, false);
        assert!(!result.allowed);
        assert!(result.violation.as_ref().unwrap().message.contains("I/O"));
    }

    #[test]
    fn test_force_review_pattern_warning_in_interactive() {
        let mut policy = test_policy();
        policy.guardrails.force_review_patterns = vec![PatternEntry {
            pattern: "kubectl".to_string(),
            kind: PatternKind::Literal,
            case_insensitive: true,
            notes: Some("k8s tool".to_string()),
        }];

        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();

        let mut candidate = test_candidate();
        candidate.cmdline = "kubectl get pods".to_string();

        // Interactive mode: should be allowed with warning
        let result = enforcer.check_action(&candidate, Action::Kill, false);
        assert!(result.allowed);
        assert!(!result.warnings.is_empty());

        // Robot mode: should be blocked
        let result = enforcer.check_action(&candidate, Action::Kill, true);
        // This will fail first on robot_mode.enabled being false
        assert!(!result.allowed);
    }

    #[test]
    fn test_glob_pattern_matching() {
        let mut policy = test_policy();
        policy.guardrails.protected_patterns = vec![PatternEntry {
            pattern: "*.test".to_string(),
            kind: PatternKind::Glob,
            case_insensitive: true,
            notes: None,
        }];
        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();

        let mut candidate = test_candidate();
        candidate.cmdline = "myapp.test".to_string();

        let result = enforcer.check_action(&candidate, Action::Kill, false);
        assert!(!result.allowed);
    }

    #[test]
    fn test_glob_double_star_recursive() {
        // Test that ** matches any path depth (greedy .* in regex)
        let mut policy = test_policy();
        policy.guardrails.protected_patterns = vec![PatternEntry {
            pattern: "/usr/**important".to_string(),
            kind: PatternKind::Glob,
            case_insensitive: false,
            notes: None,
        }];
        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();

        let mut candidate = test_candidate();
        candidate.cmdline = "/usr/local/bin/important".to_string();
        let result = enforcer.check_action(&candidate, Action::Kill, false);
        assert!(!result.allowed, "** should match any characters");

        candidate.cmdline = "/usr/important".to_string();
        let result = enforcer.check_action(&candidate, Action::Kill, false);
        assert!(!result.allowed, "** should also match zero characters");

        // Test that ** is different from single *
        policy.guardrails.protected_patterns = vec![PatternEntry {
            pattern: "test*end".to_string(),
            kind: PatternKind::Glob,
            case_insensitive: false,
            notes: None,
        }];
        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();

        candidate.cmdline = "testmiddleend".to_string();
        let result = enforcer.check_action(&candidate, Action::Kill, false);
        assert!(!result.allowed, "* should match any characters");
    }

    #[test]
    fn test_glob_character_class() {
        // Test that [...] character classes work
        let mut policy = test_policy();
        policy.guardrails.protected_patterns = vec![PatternEntry {
            pattern: "process[0-9]".to_string(),
            kind: PatternKind::Glob,
            case_insensitive: false,
            notes: None,
        }];
        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();

        let mut candidate = test_candidate();
        candidate.cmdline = "process5".to_string();
        let result = enforcer.check_action(&candidate, Action::Kill, false);
        assert!(!result.allowed, "[0-9] should match digits");

        candidate.cmdline = "processX".to_string();
        let result = enforcer.check_action(&candidate, Action::Kill, false);
        assert!(result.allowed, "[0-9] should not match letters");
    }

    #[test]
    fn test_glob_negated_character_class() {
        // Test that [!...] negated character classes work
        let mut policy = test_policy();
        policy.guardrails.protected_patterns = vec![PatternEntry {
            pattern: "proc[!0-9]".to_string(),
            kind: PatternKind::Glob,
            case_insensitive: false,
            notes: None,
        }];
        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();

        let mut candidate = test_candidate();
        candidate.cmdline = "procX".to_string();
        let result = enforcer.check_action(&candidate, Action::Kill, false);
        assert!(!result.allowed, "[!0-9] should match non-digits");

        candidate.cmdline = "proc5".to_string();
        let result = enforcer.check_action(&candidate, Action::Kill, false);
        assert!(result.allowed, "[!0-9] should not match digits");
    }

    #[test]
    fn test_literal_pattern_matching() {
        let mut policy = test_policy();
        policy.guardrails.protected_patterns = vec![PatternEntry {
            pattern: "critical-service".to_string(),
            kind: PatternKind::Literal,
            case_insensitive: true,
            notes: None,
        }];
        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();

        let mut candidate = test_candidate();
        candidate.cmdline = "/usr/bin/critical-service --daemon".to_string();

        let result = enforcer.check_action(&candidate, Action::Kill, false);
        assert!(!result.allowed);
    }

    #[test]
    fn test_protected_category_blocked() {
        let mut policy = test_policy();
        policy.guardrails.protected_categories = vec!["daemon".to_string()];
        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();

        let mut candidate = test_candidate();
        candidate.category = Some("daemon".to_string());

        let result = enforcer.check_action(&candidate, Action::Kill, false);
        assert!(!result.allowed);
        assert_eq!(
            result.violation.as_ref().unwrap().kind,
            ViolationKind::ProtectedCategory
        );
    }

    #[test]
    fn test_keep_action_not_rate_limited() {
        let policy = test_policy();
        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();
        let candidate = test_candidate();

        // Exhaust rate limit with kills
        for _ in 0..5 {
            enforcer.rate_limiter.record_kill().unwrap();
        }

        // Keep should still work
        let result = enforcer.check_action(&candidate, Action::Keep, false);
        assert!(result.allowed);
    }

    #[test]
    fn test_policy_age_tracking() {
        let policy = test_policy();
        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();

        let age = enforcer.policy_age();
        assert!(age.as_millis() < 1000); // Should be very recent

        assert!(!enforcer.should_reload(Duration::from_secs(3600)));
    }

    #[test]
    fn test_rate_limit_robot_mode() {
        let mut policy = test_policy();
        policy.robot_mode.enabled = true;
        policy.robot_mode.max_kills = 3;
        policy.guardrails.max_kills_per_run = 10; // Global is higher

        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();
        let mut candidate = test_candidate();
        candidate.posterior = Some(0.99); // Pass posterior gate

        // 3 kills allowed
        for _ in 0..3 {
            enforcer.rate_limiter.record_kill().unwrap();
            // Note: We check first in test, but also need to increment to hit limit
            // check_action checks against current count
        }

        // 4th kill blocked by robot limit
        let result = enforcer.check_action(&candidate, Action::Kill, true);
        assert!(!result.allowed);
        assert_eq!(
            result.violation.as_ref().unwrap().kind,
            ViolationKind::RateLimitExceeded
        );
    }

    #[test]
    fn test_zombie_process_kill_blocked() {
        let policy = test_policy();
        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();

        let mut candidate = test_candidate();
        candidate.process_state = Some(ProcessState::Zombie);

        // Kill action should be blocked for zombie
        let result = enforcer.check_action(&candidate, Action::Kill, false);
        assert!(!result.allowed);
        assert_eq!(
            result.violation.as_ref().unwrap().kind,
            ViolationKind::ProcessStateInvalid
        );
        assert!(result
            .violation
            .as_ref()
            .unwrap()
            .message
            .contains("zombie"));
        assert!(result
            .violation
            .as_ref()
            .unwrap()
            .message
            .contains(&format!("PPID {}", candidate.ppid)));
    }

    #[test]
    fn test_zombie_process_pause_blocked() {
        let policy = test_policy();
        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();

        let mut candidate = test_candidate();
        candidate.process_state = Some(ProcessState::Zombie);

        // Pause action should also be blocked for zombie
        let result = enforcer.check_action(&candidate, Action::Pause, false);
        assert!(!result.allowed);
        assert_eq!(
            result.violation.as_ref().unwrap().kind,
            ViolationKind::ProcessStateInvalid
        );
    }

    #[test]
    fn test_zombie_process_keep_allowed() {
        let policy = test_policy();
        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();

        let mut candidate = test_candidate();
        candidate.process_state = Some(ProcessState::Zombie);

        // Keep action should be allowed even for zombie
        let result = enforcer.check_action(&candidate, Action::Keep, false);
        assert!(result.allowed);
    }

    #[test]
    fn test_disksleep_process_kill_blocked() {
        let policy = test_policy();
        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();

        let mut candidate = test_candidate();
        candidate.process_state = Some(ProcessState::DiskSleep);
        candidate.wchan = Some("nfs_wait".to_string());

        // Kill action should be blocked for D-state
        let result = enforcer.check_action(&candidate, Action::Kill, false);
        assert!(!result.allowed);
        assert_eq!(
            result.violation.as_ref().unwrap().kind,
            ViolationKind::ProcessStateInvalid
        );
        assert!(result
            .violation
            .as_ref()
            .unwrap()
            .message
            .contains("uninterruptible sleep"));
        assert!(result
            .violation
            .as_ref()
            .unwrap()
            .message
            .contains("nfs_wait"));
    }

    #[test]
    fn test_disksleep_process_pause_allowed() {
        let policy = test_policy();
        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();

        let mut candidate = test_candidate();
        candidate.process_state = Some(ProcessState::DiskSleep);

        // Pause action is technically allowed for D-state (not blocked like Kill)
        // The process might respond to SIGSTOP eventually
        let result = enforcer.check_action(&candidate, Action::Pause, false);
        assert!(result.allowed);
    }

    #[test]
    fn test_disksleep_process_without_wchan() {
        let policy = test_policy();
        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();

        let mut candidate = test_candidate();
        candidate.process_state = Some(ProcessState::DiskSleep);
        candidate.wchan = None; // No wchan info available

        let result = enforcer.check_action(&candidate, Action::Kill, false);
        assert!(!result.allowed);
        // Should still block but message won't include wchan details
        assert!(!result
            .violation
            .as_ref()
            .unwrap()
            .message
            .contains("blocked in kernel"));
    }

    #[test]
    fn test_normal_running_process_allowed() {
        let policy = test_policy();
        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();

        let mut candidate = test_candidate();
        candidate.process_state = Some(ProcessState::Running);

        // Running process can be killed
        let result = enforcer.check_action(&candidate, Action::Kill, false);
        assert!(result.allowed);
    }

    #[test]
    fn test_sleeping_process_allowed() {
        let policy = test_policy();
        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();

        let mut candidate = test_candidate();
        candidate.process_state = Some(ProcessState::Sleeping);

        // Sleeping process can be killed
        let result = enforcer.check_action(&candidate, Action::Kill, false);
        assert!(result.allowed);
    }

    // ── ViolationKind serde ─────────────────────────────────────────

    #[test]
    fn violation_kind_serde_all_variants() {
        let variants = [
            ViolationKind::ProtectedPattern,
            ViolationKind::ProtectedPid,
            ViolationKind::ProtectedPpid,
            ViolationKind::ProtectedUser,
            ViolationKind::ProtectedGroup,
            ViolationKind::ProtectedCategory,
            ViolationKind::MinAgeBreach,
            ViolationKind::RateLimitExceeded,
            ViolationKind::RobotModeGate,
            ViolationKind::DataLossGate,
            ViolationKind::ForceReview,
            ViolationKind::ProcessStateInvalid,
        ];
        for v in &variants {
            let json = serde_json::to_string(v).unwrap();
            assert!(!json.is_empty());
        }
        // Verify snake_case serialization
        let json = serde_json::to_string(&ViolationKind::ProtectedPattern).unwrap();
        assert_eq!(json, "\"protected_pattern\"");
        let json = serde_json::to_string(&ViolationKind::RateLimitExceeded).unwrap();
        assert_eq!(json, "\"rate_limit_exceeded\"");
        let json = serde_json::to_string(&ViolationKind::ProcessStateInvalid).unwrap();
        assert_eq!(json, "\"process_state_invalid\"");
    }

    // ── PolicyCheckResult serde ─────────────────────────────────────

    #[test]
    fn policy_check_result_serde_allowed() {
        let result = PolicyCheckResult::allowed();
        let json = serde_json::to_string(&result).unwrap();
        assert!(json.contains("\"allowed\":true"));
        assert!(json.contains("\"violation\":null"));
    }

    #[test]
    fn policy_check_result_serde_blocked() {
        let result = PolicyCheckResult::blocked(PolicyViolation {
            kind: ViolationKind::ProtectedPid,
            message: "PID 1 is protected".to_string(),
            rule: "guardrails.never_kill_pid".to_string(),
            context: None,
        });
        let json = serde_json::to_string(&result).unwrap();
        assert!(json.contains("\"allowed\":false"));
        assert!(json.contains("\"protected_pid\""));
    }

    #[test]
    fn policy_check_result_with_warning() {
        let result = PolicyCheckResult::allowed()
            .with_warning("first warning".to_string())
            .with_warning("second warning".to_string());
        assert!(result.allowed);
        assert_eq!(result.warnings.len(), 2);
        let json = serde_json::to_string(&result).unwrap();
        assert!(json.contains("first warning"));
    }

    // ── PolicyViolation serde ───────────────────────────────────────

    #[test]
    fn policy_violation_serde_with_context() {
        let v = PolicyViolation {
            kind: ViolationKind::DataLossGate,
            message: "has locked files".to_string(),
            rule: "data_loss_gates.block_if_locked_files".to_string(),
            context: Some("killing may corrupt".to_string()),
        };
        let json = serde_json::to_string(&v).unwrap();
        assert!(json.contains("\"context\":\"killing may corrupt\""));
    }

    #[test]
    fn policy_violation_serde_without_context() {
        let v = PolicyViolation {
            kind: ViolationKind::ProtectedUser,
            message: "user root is protected".to_string(),
            rule: "guardrails.protected_users".to_string(),
            context: None,
        };
        let json = serde_json::to_string(&v).unwrap();
        // context should be omitted entirely
        assert!(!json.contains("context"));
    }

    // ── CriticalFilesSummary ────────────────────────────────────────

    #[test]
    fn critical_files_summary_serde() {
        let s = CriticalFilesSummary {
            hard_count: 2,
            soft_count: 1,
            rules: vec!["sqlite-wal".to_string(), "git-lock".to_string()],
            remediation_hints: vec!["close db".to_string()],
        };
        let json = serde_json::to_string(&s).unwrap();
        assert!(json.contains("\"hard_count\":2"));
        assert!(json.contains("\"soft_count\":1"));
    }

    #[test]
    fn critical_files_summary_from_candidate() {
        use crate::collect::{CriticalFile, CriticalFileCategory, DetectionStrength};
        let policy = test_policy();
        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();

        let mut candidate = test_candidate();
        candidate.critical_files = vec![
            CriticalFile {
                fd: 3,
                path: "/tmp/db.sqlite-wal".to_string(),
                category: CriticalFileCategory::SqliteWal,
                strength: DetectionStrength::Hard,
                rule_id: "sqlite-wal".to_string(),
            },
            CriticalFile {
                fd: 5,
                path: "/tmp/.git/index.lock".to_string(),
                category: CriticalFileCategory::GitLock,
                strength: DetectionStrength::Soft,
                rule_id: "git-lock".to_string(),
            },
        ];

        let summary = enforcer.critical_files_summary(&candidate);
        assert!(summary.is_some());
        let summary = summary.unwrap();
        assert_eq!(summary.hard_count, 1);
        assert_eq!(summary.soft_count, 1);
        assert_eq!(summary.rules.len(), 2);
        assert_eq!(summary.remediation_hints.len(), 2);
    }

    #[test]
    fn critical_files_summary_none_when_empty() {
        let policy = test_policy();
        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();
        let candidate = test_candidate();
        assert!(enforcer.critical_files_summary(&candidate).is_none());
    }

    #[test]
    fn has_hard_critical_files_true() {
        use crate::collect::{CriticalFile, CriticalFileCategory, DetectionStrength};
        let policy = test_policy();
        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();
        let mut candidate = test_candidate();
        candidate.critical_files = vec![CriticalFile {
            fd: 3,
            path: "/tmp/db.sqlite-wal".to_string(),
            category: CriticalFileCategory::SqliteWal,
            strength: DetectionStrength::Hard,
            rule_id: "sqlite-wal".to_string(),
        }];
        assert!(enforcer.has_hard_critical_files(&candidate));
    }

    #[test]
    fn has_hard_critical_files_false_soft_only() {
        use crate::collect::{CriticalFile, CriticalFileCategory, DetectionStrength};
        let policy = test_policy();
        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();
        let mut candidate = test_candidate();
        candidate.critical_files = vec![CriticalFile {
            fd: 5,
            path: "/tmp/.git/index.lock".to_string(),
            category: CriticalFileCategory::GitLock,
            strength: DetectionStrength::Soft,
            rule_id: "git-lock".to_string(),
        }];
        assert!(!enforcer.has_hard_critical_files(&candidate));
    }

    // ── EnforcerError display ───────────────────────────────────────

    #[test]
    fn enforcer_error_invalid_pattern_display() {
        let err = EnforcerError::InvalidPattern {
            path: "guardrails.protected_patterns[0]".to_string(),
            message: "bad regex".to_string(),
        };
        let msg = format!("{}", err);
        assert!(msg.contains("invalid pattern"));
        assert!(msg.contains("guardrails.protected_patterns[0]"));
        assert!(msg.contains("bad regex"));
    }

    #[test]
    fn enforcer_error_policy_invalid_display() {
        let err = EnforcerError::PolicyInvalid("missing field".to_string());
        let msg = format!("{}", err);
        assert!(msg.contains("policy validation failed"));
        assert!(msg.contains("missing field"));
    }

    #[test]
    fn enforcer_error_is_std_error() {
        let err = EnforcerError::PolicyInvalid("test".to_string());
        let _: &dyn std::error::Error = &err;
    }

    // ── Regex pattern matching ──────────────────────────────────────

    #[test]
    fn regex_pattern_matching() {
        let mut policy = test_policy();
        policy.guardrails.protected_patterns = vec![PatternEntry {
            pattern: r"^/usr/bin/python\d+".to_string(),
            kind: PatternKind::Regex,
            case_insensitive: false,
            notes: Some("python interpreters".to_string()),
        }];
        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();

        let mut candidate = test_candidate();
        candidate.cmdline = "/usr/bin/python3.11 script.py".to_string();
        let result = enforcer.check_action(&candidate, Action::Kill, false);
        assert!(!result.allowed);
        assert_eq!(
            result.violation.as_ref().unwrap().kind,
            ViolationKind::ProtectedPattern
        );

        candidate.cmdline = "/usr/local/python --flag".to_string();
        let result = enforcer.check_action(&candidate, Action::Kill, false);
        assert!(result.allowed);
    }

    #[test]
    fn regex_pattern_case_insensitive() {
        let mut policy = test_policy();
        policy.guardrails.protected_patterns = vec![PatternEntry {
            pattern: "CRITICAL".to_string(),
            kind: PatternKind::Regex,
            case_insensitive: true,
            notes: None,
        }];
        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();

        let mut candidate = test_candidate();
        candidate.cmdline = "my-critical-service".to_string();
        let result = enforcer.check_action(&candidate, Action::Kill, false);
        assert!(!result.allowed);
    }

    #[test]
    fn invalid_regex_returns_error() {
        let mut policy = test_policy();
        policy.guardrails.protected_patterns = vec![PatternEntry {
            pattern: "[invalid".to_string(),
            kind: PatternKind::Regex,
            case_insensitive: false,
            notes: None,
        }];
        let result = PolicyEnforcer::new(&policy, None);
        assert!(result.is_err());
        match result {
            Err(EnforcerError::InvalidPattern { .. }) => {}
            _ => panic!("expected InvalidPattern error"),
        }
    }

    // ── Robot mode gates: known signature ───────────────────────────

    #[test]
    fn robot_mode_require_known_signature() {
        let mut policy = test_policy();
        policy.robot_mode.enabled = true;
        policy.robot_mode.min_posterior = 0.50;
        policy.robot_mode.require_known_signature = true;

        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();

        let mut candidate = test_candidate();
        candidate.posterior = Some(0.99);
        candidate.has_known_signature = false; // No signature

        let result = enforcer.check_action(&candidate, Action::Kill, true);
        assert!(!result.allowed);
        assert!(result
            .violation
            .as_ref()
            .unwrap()
            .message
            .contains("known signature"));

        // With known signature should pass this gate
        candidate.has_known_signature = true;
        let result = enforcer.check_action(&candidate, Action::Kill, true);
        // Might still fail on other gates, but not on signature
        if !result.allowed {
            assert_ne!(
                result.violation.as_ref().unwrap().rule,
                "robot_mode.require_known_signature"
            );
        }
    }

    // ── Robot mode gates: category exclusion ────────────────────────

    #[test]
    fn robot_mode_exclude_categories() {
        let mut policy = test_policy();
        policy.robot_mode.enabled = true;
        policy.robot_mode.min_posterior = 0.50;
        policy.robot_mode.exclude_categories = vec!["daemon".to_string()];

        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();

        let mut candidate = test_candidate();
        candidate.posterior = Some(0.99);
        candidate.category = Some("daemon".to_string());

        let result = enforcer.check_action(&candidate, Action::Kill, true);
        assert!(!result.allowed);
        assert!(result
            .violation
            .as_ref()
            .unwrap()
            .message
            .contains("exclude_categories"));
    }

    #[test]
    fn robot_mode_allow_categories() {
        let mut policy = test_policy();
        policy.robot_mode.enabled = true;
        policy.robot_mode.min_posterior = 0.50;
        policy.robot_mode.allow_categories = vec!["abandoned".to_string()];

        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();

        let mut candidate = test_candidate();
        candidate.posterior = Some(0.99);
        candidate.category = Some("shell".to_string()); // Not in allow list

        let result = enforcer.check_action(&candidate, Action::Kill, true);
        assert!(!result.allowed);
        assert!(result
            .violation
            .as_ref()
            .unwrap()
            .message
            .contains("not in robot_mode.allow_categories"));
    }

    // ── Data loss gate: deleted CWD ─────────────────────────────────

    #[test]
    fn data_loss_gate_deleted_cwd() {
        let mut policy = test_policy();
        policy.data_loss_gates.block_if_deleted_cwd = Some(true);
        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();

        let mut candidate = test_candidate();
        candidate.cwd_deleted = Some(true);

        let result = enforcer.check_action(&candidate, Action::Kill, false);
        assert!(!result.allowed);
        assert!(result
            .violation
            .as_ref()
            .unwrap()
            .message
            .contains("CWD is deleted"));
    }

    // ── Data loss gate: hard critical file blocks kill ──────────────

    #[test]
    fn data_loss_gate_hard_critical_file() {
        use crate::collect::{CriticalFile, CriticalFileCategory, DetectionStrength};
        let policy = test_policy();
        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();

        let mut candidate = test_candidate();
        candidate.open_write_fds = Some(0);
        candidate.has_locked_files = Some(false);
        candidate.has_active_tty = Some(false);
        candidate.critical_files = vec![CriticalFile {
            fd: 3,
            path: "/tmp/db.sqlite-wal".to_string(),
            category: CriticalFileCategory::SqliteWal,
            strength: DetectionStrength::Hard,
            rule_id: "sqlite-wal".to_string(),
        }];

        for action in [Action::Kill, Action::Pause, Action::Freeze] {
            let violation = enforcer
                .check_action(&candidate, action, false)
                .violation
                .expect("active transaction must block termination or suspension");
            assert_eq!(violation.kind, ViolationKind::DataLossGate);
            assert_eq!(violation.rule, "data_loss_gates.critical_file.sqlite-wal");
        }
        for action in [Action::Resume, Action::Unfreeze] {
            assert!(enforcer.check_action(&candidate, action, false).allowed);
        }
    }

    // ── Protected group ─────────────────────────────────────────────

    #[test]
    fn protected_group_blocked() {
        let mut policy = test_policy();
        policy.guardrails.protected_groups = vec!["wheel".to_string()];
        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();

        let mut candidate = test_candidate();
        candidate.group = Some("wheel".to_string());

        let result = enforcer.check_action(&candidate, Action::Kill, false);
        assert!(!result.allowed);
        assert_eq!(
            result.violation.as_ref().unwrap().kind,
            ViolationKind::ProtectedGroup
        );
    }

    #[test]
    fn protected_group_case_insensitive() {
        let mut policy = test_policy();
        policy.guardrails.protected_groups = vec!["wheel".to_string()];
        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();

        let mut candidate = test_candidate();
        candidate.group = Some("WHEEL".to_string());

        let result = enforcer.check_action(&candidate, Action::Kill, false);
        assert!(!result.allowed);
    }

    #[test]
    fn protected_groups_refuse_missing_evidence_for_interventions() {
        let mut policy = test_policy();
        policy.guardrails.protected_groups = vec!["wheel".to_string()];
        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();

        for group in [None, Some(String::new()), Some("  ".to_string())] {
            let mut candidate = test_candidate();
            candidate.group = group;
            for robot in [false, true] {
                for action in [Action::Kill, Action::Restart, Action::Pause, Action::Renice] {
                    let result = enforcer.check_action(&candidate, action, robot);
                    assert!(!result.allowed, "{action:?}, robot={robot}");
                    let violation = result.violation.unwrap();
                    assert_eq!(violation.kind, ViolationKind::ProtectedGroup);
                    assert_eq!(violation.rule, "guardrails.protected_groups");
                    assert!(violation.message.contains("evidence is unavailable"));
                }
                assert!(
                    enforcer
                        .check_action(&candidate, Action::Keep, robot)
                        .allowed
                );
            }
        }
    }

    #[test]
    fn group_evidence_is_required_only_when_group_rules_exist() {
        let mut candidate = test_candidate();
        candidate.group = None;
        let mut policy = test_policy();
        policy.guardrails.protected_groups.clear();
        assert!(
            PolicyEnforcer::new(&policy, None)
                .unwrap()
                .check_action(&candidate, Action::Kill, false)
                .allowed
        );

        policy.guardrails.protected_groups = vec!["wheel".to_string()];
        candidate.group = Some("developers".to_string());
        assert!(
            PolicyEnforcer::new(&policy, None)
                .unwrap()
                .check_action(&candidate, Action::Kill, false)
                .allowed
        );
    }

    #[test]
    fn recorded_group_rules_cannot_be_bypassed_by_missing_current_evidence() {
        let mut current = test_policy();
        current.guardrails.protected_groups.clear();
        let mut recorded = current.clone();
        recorded.guardrails.protected_groups = vec!["wheel".to_string()];
        let mut candidate = test_candidate();
        candidate.group = None;

        for (current, recorded) in [(&current, &recorded), (&recorded, &current)] {
            let enforcer =
                PolicyEnforcer::new_with_recorded_policy(current, Some(recorded), None).unwrap();
            let result = enforcer.check_action(&candidate, Action::Kill, false);
            assert!(!result.allowed);
            assert_eq!(
                result.violation.unwrap().rule,
                "guardrails.protected_groups"
            );
            assert!(
                enforcer
                    .check_action(&candidate, Action::Keep, false)
                    .allowed
            );
        }
    }

    // ── Force review in robot mode (enabled) ────────────────────────

    #[test]
    fn force_review_blocks_in_robot_mode_when_enabled() {
        let mut policy = test_policy();
        policy.robot_mode.enabled = true;
        policy.robot_mode.min_posterior = 0.50;
        policy.guardrails.force_review_patterns = vec![PatternEntry {
            pattern: "database".to_string(),
            kind: PatternKind::Literal,
            case_insensitive: true,
            notes: Some("needs review".to_string()),
        }];

        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();

        let mut candidate = test_candidate();
        candidate.cmdline = "my-database-service".to_string();
        candidate.posterior = Some(0.99);

        let result = enforcer.check_action(&candidate, Action::Kill, true);
        assert!(!result.allowed);
        assert_eq!(
            result.violation.as_ref().unwrap().kind,
            ViolationKind::ForceReview
        );
    }

    // ── Min age does not block non-destructive actions ──────────────

    #[test]
    fn min_age_does_not_block_pause() {
        let policy = test_policy();
        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();

        let mut candidate = test_candidate();
        candidate.age_seconds = 10; // Very young

        // Pause is not considered "destructive" in the enforcer
        let result = enforcer.check_action(&candidate, Action::Pause, false);
        // Should pass min-age gate since only Kill/Restart check min age
        assert!(result.allowed);
    }

    // ── Utility methods ─────────────────────────────────────────────

    #[test]
    fn requires_confirmation_default() {
        let policy = test_policy();
        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();
        // Default policy requires confirmation
        assert!(enforcer.requires_confirmation());
    }

    #[test]
    fn current_run_kill_count_starts_at_zero() {
        let policy = test_policy();
        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();
        assert_eq!(enforcer.current_run_kill_count(), 0);
    }

    #[test]
    fn record_kill_increments_count() {
        let policy = test_policy();
        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();
        enforcer.record_kill().unwrap();
        assert_eq!(enforcer.current_run_kill_count(), 1);
        enforcer.record_kill().unwrap();
        assert_eq!(enforcer.current_run_kill_count(), 2);
    }

    #[test]
    fn durable_accounting_wrappers_preserve_pending_refusal_and_non_delivery() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::path::PathBuf::from("target/test-logs/e2e/rate_limit")
            .join(format!("enforcer-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let state_path = dir.join("rate_limit.json");
        let policy = test_policy();
        let owner = PolicyEnforcer::new(&policy, Some(&state_path)).unwrap();
        let fresh = PolicyEnforcer::new(&policy, Some(&state_path)).unwrap();
        let candidate = test_candidate();
        assert!(owner.check_action(&candidate, Action::Kill, false).allowed);

        owner.begin_kill_accounting().unwrap();
        let pending = std::fs::read(&state_path).unwrap();
        for enforcer in [&owner, &fresh] {
            let result = enforcer.check_action(&candidate, Action::Kill, false);
            assert!(!result.allowed);
            let violation = result.violation.unwrap();
            assert_eq!(violation.kind, ViolationKind::RateLimitExceeded);
            assert!(violation.message.contains("unresolved pending kill intent"));
            assert_eq!(enforcer.current_run_kill_count(), 0);
        }
        assert!(fresh.finish_kill_accounting(false).is_err());
        assert!(fresh.begin_kill_accounting().is_err());
        assert_eq!(std::fs::read(&state_path).unwrap(), pending);

        let counts = owner.finish_kill_accounting(false).unwrap();
        assert_eq!(
            (counts.run, counts.minute, counts.hour, counts.day),
            (0, 0, 0, 0)
        );
        let saved: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&state_path).unwrap()).unwrap();
        assert_eq!(saved["pending_kill_intent"], false);
        assert_eq!(saved["kill_timestamps"], serde_json::json!([]));
        assert!(fresh.check_action(&candidate, Action::Kill, false).allowed);
        fresh.begin_kill_accounting().unwrap();
        fresh.finish_kill_accounting(false).unwrap();
        assert!(owner.check_action(&candidate, Action::Kill, false).allowed);
        assert_eq!(owner.current_run_kill_count(), 0);
        assert_eq!(fresh.current_run_kill_count(), 0);
    }

    // ── Robot mode hard critical files gate ──────────────────────────

    #[test]
    fn robot_mode_blocks_hard_critical_files() {
        use crate::collect::{CriticalFile, CriticalFileCategory, DetectionStrength};
        let mut policy = test_policy();
        policy.robot_mode.enabled = true;
        policy.robot_mode.min_posterior = 0.50;
        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();

        let mut candidate = test_candidate();
        candidate.posterior = Some(0.99);
        candidate.critical_files = vec![CriticalFile {
            fd: 3,
            path: "/var/lib/apt/lock".to_string(),
            category: CriticalFileCategory::SystemPackageLock,
            strength: DetectionStrength::Hard,
            rule_id: "apt-lock".to_string(),
        }];

        let result = enforcer.check_action(&candidate, Action::Kill, true);
        assert!(!result.allowed);
        assert_eq!(
            result.violation.as_ref().unwrap().kind,
            ViolationKind::RobotModeGate
        );
        assert!(result
            .violation
            .as_ref()
            .unwrap()
            .message
            .contains("critical file"));
    }

    // ── Glob question mark wildcard ─────────────────────────────────

    #[test]
    fn glob_question_mark_wildcard() {
        let mut policy = test_policy();
        policy.guardrails.protected_patterns = vec![PatternEntry {
            pattern: "proc??s".to_string(),
            kind: PatternKind::Glob,
            case_insensitive: false,
            notes: None,
        }];
        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();

        let mut candidate = test_candidate();
        candidate.cmdline = "process".to_string();
        let result = enforcer.check_action(&candidate, Action::Kill, false);
        assert!(!result.allowed, "? should match single character");

        candidate.cmdline = "procs".to_string();
        let result = enforcer.check_action(&candidate, Action::Kill, false);
        assert!(result.allowed, "? needs exactly one character");
    }

    // ── Literal case-sensitive match ────────────────────────────────

    #[test]
    fn literal_case_sensitive_no_match() {
        let mut policy = test_policy();
        policy.guardrails.protected_patterns = vec![PatternEntry {
            pattern: "MyApp".to_string(),
            kind: PatternKind::Literal,
            case_insensitive: false,
            notes: None,
        }];
        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();

        let mut candidate = test_candidate();
        candidate.cmdline = "myapp --flag".to_string();
        let result = enforcer.check_action(&candidate, Action::Kill, false);
        assert!(result.allowed, "case sensitive literal should not match");

        candidate.cmdline = "MyApp --flag".to_string();
        let result = enforcer.check_action(&candidate, Action::Kill, false);
        assert!(!result.allowed, "exact case should match");
    }

    // ── ProcessCandidate debug ──────────────────────────────────────

    #[test]
    fn process_candidate_debug() {
        let candidate = test_candidate();
        let dbg = format!("{:?}", candidate);
        assert!(dbg.contains("ProcessCandidate"));
        assert!(dbg.contains("12345"));
    }

    // ── Soft critical file data loss gate with open FDs ─────────────

    #[test]
    fn data_loss_soft_critical_in_context() {
        use crate::collect::{CriticalFile, CriticalFileCategory, DetectionStrength};
        let policy = test_policy();
        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();

        let mut candidate = test_candidate();
        candidate.open_write_fds = Some(5);
        candidate.critical_files = vec![CriticalFile {
            fd: 5,
            path: "/tmp/package-lock.json".to_string(),
            category: CriticalFileCategory::NodePackageLock,
            strength: DetectionStrength::Soft,
            rule_id: "npm-lock".to_string(),
        }];

        let result = enforcer.check_action(&candidate, Action::Kill, false);
        assert!(!result.allowed);
        assert_eq!(
            result.violation.as_ref().unwrap().kind,
            ViolationKind::DataLossGate
        );
        // Context should mention detected files
        assert!(result
            .violation
            .as_ref()
            .unwrap()
            .context
            .as_ref()
            .unwrap()
            .contains("Detected files"));
    }

    // ── Should reload ───────────────────────────────────────────────

    #[test]
    fn should_reload_very_short_max_age() {
        let policy = test_policy();
        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();
        // Using a zero-length duration should trigger reload immediately
        std::thread::sleep(std::time::Duration::from_millis(1));
        assert!(enforcer.should_reload(Duration::from_nanos(1)));
    }

    // ── Provenance gates (bd-ppcl.11) ────────────────────────────────

    #[test]
    fn provenance_critical_blast_radius_blocks_robot_kill() {
        let mut policy = test_policy();
        policy.robot_mode.enabled = true;
        policy.robot_mode.min_posterior = 0.50;

        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();
        let mut candidate = test_candidate();
        candidate.posterior = Some(0.99);
        candidate.blast_radius_risk_level = Some("critical".to_string());
        candidate.blast_radius_total_affected = Some(12);

        let result = enforcer.check_action(&candidate, Action::Kill, true);
        assert!(!result.allowed);
        assert_eq!(
            result.violation.as_ref().unwrap().kind,
            ViolationKind::ProvenanceGate
        );
        assert!(result
            .violation
            .as_ref()
            .unwrap()
            .message
            .contains("critical"));
        assert!(result
            .violation
            .as_ref()
            .unwrap()
            .message
            .contains("12 affected"));
    }

    #[test]
    fn provenance_high_blast_radius_blocks_robot_kill() {
        let mut policy = test_policy();
        policy.robot_mode.enabled = true;
        policy.robot_mode.min_posterior = 0.50;

        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();
        let mut candidate = test_candidate();
        candidate.posterior = Some(0.99);
        candidate.blast_radius_risk_level = Some("high".to_string());
        candidate.blast_radius_total_affected = Some(5);

        let result = enforcer.check_action(&candidate, Action::Kill, true);
        assert!(!result.allowed);
        assert_eq!(
            result.violation.as_ref().unwrap().kind,
            ViolationKind::ProvenanceGate
        );
        assert!(result.violation.as_ref().unwrap().message.contains("high"));
    }

    #[test]
    fn provenance_low_blast_radius_allows_robot_kill() {
        let mut policy = test_policy();
        policy.robot_mode.enabled = true;
        policy.robot_mode.min_posterior = 0.50;

        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();
        let mut candidate = test_candidate();
        candidate.posterior = Some(0.99);
        candidate.blast_radius_risk_level = Some("low".to_string());
        candidate.blast_radius_total_affected = Some(0);

        let result = enforcer.check_action(&candidate, Action::Kill, true);
        assert!(result.allowed);
    }

    #[test]
    fn provenance_medium_blast_radius_allows_robot_kill() {
        let mut policy = test_policy();
        policy.robot_mode.enabled = true;
        policy.robot_mode.min_posterior = 0.50;

        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();
        let mut candidate = test_candidate();
        candidate.posterior = Some(0.99);
        candidate.blast_radius_risk_level = Some("medium".to_string());
        candidate.blast_radius_total_affected = Some(2);

        let result = enforcer.check_action(&candidate, Action::Kill, true);
        assert!(result.allowed);
    }

    #[test]
    fn provenance_low_evidence_with_high_penalty_blocks_robot_kill() {
        let mut policy = test_policy();
        policy.robot_mode.enabled = true;
        policy.robot_mode.min_posterior = 0.50;

        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();
        let mut candidate = test_candidate();
        candidate.posterior = Some(0.99);
        candidate.provenance_evidence_completeness = Some(0.20);
        candidate.provenance_confidence_penalty = Some(3);

        let result = enforcer.check_action(&candidate, Action::Kill, true);
        assert!(!result.allowed);
        assert_eq!(
            result.violation.as_ref().unwrap().kind,
            ViolationKind::ProvenanceGate
        );
        assert!(result
            .violation
            .as_ref()
            .unwrap()
            .rule
            .contains("evidence_completeness"));
    }

    #[test]
    fn provenance_low_evidence_with_single_penalty_allows_robot_kill() {
        let mut policy = test_policy();
        policy.robot_mode.enabled = true;
        policy.robot_mode.min_posterior = 0.50;

        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();
        let mut candidate = test_candidate();
        candidate.posterior = Some(0.99);
        candidate.provenance_evidence_completeness = Some(0.25);
        candidate.provenance_confidence_penalty = Some(1); // Only 1, threshold is >= 2

        let result = enforcer.check_action(&candidate, Action::Kill, true);
        assert!(result.allowed);
    }

    #[test]
    fn provenance_absent_does_not_block() {
        let mut policy = test_policy();
        policy.robot_mode.enabled = true;
        policy.robot_mode.min_posterior = 0.50;

        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();
        let mut candidate = test_candidate();
        candidate.posterior = Some(0.99);
        // All provenance fields are None (default)

        let result = enforcer.check_action(&candidate, Action::Kill, true);
        assert!(result.allowed);
    }

    #[test]
    fn provenance_gates_only_apply_in_robot_mode() {
        let policy = test_policy(); // robot_mode.enabled = false
        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();
        let mut candidate = test_candidate();
        candidate.blast_radius_risk_level = Some("critical".to_string());
        candidate.blast_radius_total_affected = Some(20);

        // Not in robot mode — provenance gates are inside check_robot_mode_gates
        // which is only called when robot_mode = true
        let result = enforcer.check_action(&candidate, Action::Kill, false);
        assert!(result.allowed);
    }
}
