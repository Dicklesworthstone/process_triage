//! Fresh, read-only verification of a retained fleet approval.
//!
//! This never dispatches or retries actions and never rewrites apply receipts.
//! Each remote observer checks the original host and complete plan digest under
//! its execution lock. Only the approved actions contribute to the fleet result;
//! an empty successful remote report cannot establish that those actions ran.

use super::apply::{ApplyBindingReceipt, HostApplyRequest, PreparedHostApply, MAX_FLEET_PARALLEL};
use super::ssh_scan::{build_ssh_command_args, run_host_pool, SshScanConfig};
use crate::action::reversal::{RestorationObservation, RestorationValue};
use crate::collect::tool_runner::{run_ssh_tool, ToolError, ToolOutput};
use crate::decision::Action;
use pt_common::ProcessIdentity;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FleetVerifyConfig {
    pub parallel: usize,
    pub timeout_secs: u64,
    pub wait_secs: u64,
    pub check_respawn: bool,
}

impl FleetVerifyConfig {
    fn validate(&self) -> Result<(), String> {
        if !(1..=MAX_FLEET_PARALLEL).contains(&self.parallel) {
            return Err("verification parallelism must be between 1 and 32".into());
        }
        if !(1..=3600).contains(&self.timeout_secs) || self.wait_secs >= self.timeout_secs {
            return Err("verification timeout must be 1..3600 seconds and exceed --wait".into());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostVerificationStatus {
    Verified,
    Incomplete,
    Unavailable,
    NoActions,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionVerificationStatus {
    Verified,
    Unverified,
    MissingExecutionEvidence,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FleetActionVerification {
    pub action_id: String,
    pub target: ProcessIdentity,
    pub action: Action,
    pub status: ActionVerificationStatus,
    /// The host's identity-checked observation; absent if no attempt was recorded.
    pub observation: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostVerification {
    pub host: String,
    pub status: HostVerificationStatus,
    pub attempted: bool,
    pub binding: Option<ApplyBindingReceipt>,
    pub selected_actions: usize,
    pub actions: Vec<FleetActionVerification>,
    pub unselected_actions: usize,
    pub observed_at: Option<String>,
    pub remote_session_status: Option<String>,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub output_truncated: bool,
    pub stderr: String,
    pub error: Option<String>,
    pub duration_ms: u64,
}

impl HostVerification {
    fn unavailable(
        host: &str,
        request: Option<&HostApplyRequest>,
        error: impl Into<String>,
    ) -> Self {
        Self {
            host: host.to_string(),
            status: HostVerificationStatus::Unavailable,
            attempted: false,
            binding: request.map(|request| request.binding.clone()),
            selected_actions: request.map_or(0, |request| request.actions.len()),
            actions: Vec::new(),
            unselected_actions: 0,
            observed_at: None,
            remote_session_status: None,
            exit_code: None,
            timed_out: false,
            output_truncated: false,
            stderr: String::new(),
            error: Some(error.into()),
            duration_ms: 0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FleetVerificationReport {
    pub hosts: Vec<HostVerification>,
    pub verified_hosts: usize,
    pub incomplete_hosts: usize,
    pub unavailable_hosts: usize,
    pub no_action_hosts: usize,
    pub duration_ms: u64,
}

impl FleetVerificationReport {
    pub fn complete(&self) -> bool {
        self.incomplete_hosts == 0 && self.unavailable_hosts == 0
    }
}

/// Retain the planning connection's address and identity, but never enroll a
/// replacement host key while reconciling evidence from a previous operation.
pub fn remote_verify_args(
    request: &HostApplyRequest,
    transport: &SshScanConfig,
    config: &FleetVerifyConfig,
) -> Result<Vec<String>, String> {
    config.validate()?;
    if request.actions.is_empty() || transport.remote_binary.is_empty() {
        return Err("verification requires selected actions and a remote binary".into());
    }
    let mut transport = transport.clone();
    transport.ssh_options.retain(|option| {
        let key = option.split('=').next().unwrap_or_default();
        !key.eq_ignore_ascii_case("StrictHostKeyChecking") && !key.eq_ignore_ascii_case("BatchMode")
    });
    transport
        .ssh_options
        .insert(0, "StrictHostKeyChecking=yes".into());
    transport.ssh_options.insert(1, "BatchMode=yes".into());
    transport.connect_timeout = transport.connect_timeout.min(config.timeout_secs).max(1);
    let mut command = vec![
        transport.remote_binary.clone(),
        "--format".into(),
        "json".into(),
        "--timeout".into(),
        config.timeout_secs.to_string(),
        "agent".into(),
        "verify".into(),
        "--observe-only".into(),
        "--session".into(),
        request.binding.session_id.clone(),
        "--expected-host-id".into(),
        request.binding.host_id.clone(),
        "--expected-plan-sha256".into(),
        request.binding.plan_sha256.clone(),
        "--wait".into(),
        config.wait_secs.to_string(),
    ];
    for action in &request.actions {
        command.push(format!("--action-id={}", action.action_id));
    }
    if config.check_respawn {
        command.push("--check-respawn".into());
    }
    build_ssh_command_args(&request.host, &transport, &command)
}

fn confirmed_outcome(action: Action, outcome: &str) -> bool {
    match outcome {
        "confirmed_dead" => action == Action::Kill,
        "confirmed_stopped" => action == Action::Pause,
        "confirmed_effect" => matches!(
            action,
            Action::Resume
                | Action::Renice
                | Action::Freeze
                | Action::Unfreeze
                | Action::Throttle
                | Action::CapMemory
                | Action::Quarantine
                | Action::Restart
        ),
        "confirmed_restored" => matches!(
            action,
            Action::Pause
                | Action::Renice
                | Action::Freeze
                | Action::Unfreeze
                | Action::Throttle
                | Action::CapMemory
                | Action::Quarantine
        ),
        _ => false,
    }
}

fn validate_observation(
    record: &Value,
    requested_at: chrono::DateTime<chrono::FixedOffset>,
    completed_at: chrono::DateTime<chrono::FixedOffset>,
) -> Result<bool, String> {
    let action: Action = serde_json::from_value(record["action"].clone())
        .map_err(|_| "remote verification has an unknown action")?;
    let outcome = record["outcome"]
        .as_str()
        .ok_or("missing verification outcome")?;
    let verified = confirmed_outcome(action, outcome);
    if verified {
        if record["verified"].as_bool() != Some(true) {
            return Err("confirmed outcome lacks its verification flag".into());
        }
    } else if outcome == "execution_uncertain" {
        if !record["verified"].is_null() {
            return Err("uncertain execution cannot assert a verified or failed effect".into());
        }
    } else if !matches!(
        outcome,
        "restoration_unverified"
            | "effect_not_observed"
            | "still_running"
            | "respawned"
            | "pid_reused"
            | "unsupported"
    ) || record["verified"].as_bool() != Some(false)
    {
        return Err("unknown, contradictory or action-incompatible verification outcome".into());
    }
    if outcome == "confirmed_restored" {
        let restoration: RestorationObservation =
            serde_json::from_value(record["restoration"].clone())
                .map_err(|_| "confirmed restoration lacks its typed observation")?;
        let control_matches = matches!(
            (action, &restoration.original_value),
            (Action::Pause, RestorationValue::JobControl { .. })
                | (Action::Renice, RestorationValue::ThreadPriorities { .. })
                | (
                    Action::Freeze | Action::Unfreeze,
                    RestorationValue::Freeze { .. }
                )
                | (Action::Throttle, RestorationValue::CpuMax { .. })
                | (Action::CapMemory, RestorationValue::MemoryHigh { .. })
                | (Action::Quarantine, RestorationValue::Cpuset { .. })
        );
        let restored_at = chrono::DateTime::parse_from_rfc3339(&restoration.recorded_restored_at)
            .map_err(|_| "restoration has no valid recorded timestamp")?;
        let observed_at = chrono::DateTime::parse_from_rfc3339(&restoration.observed_at)
            .map_err(|_| "restoration has no valid observation timestamp")?;
        if !control_matches
            || record["action_id"].as_str() != Some(restoration.action_id.as_str())
            || uuid::Uuid::parse_str(&restoration.attempt_id).is_err()
            || uuid::Uuid::parse_str(&restoration.restore_id).is_err()
            || observed_at < restored_at
            || observed_at < requested_at
            || observed_at > completed_at
        {
            return Err(
                "restoration does not bind this action, control and observation window".into(),
            );
        }
    } else if !record["restoration"].is_null() {
        return Err("non-restored outcome contains a restoration claim".into());
    }
    Ok(verified)
}

fn parse_output(request: &HostApplyRequest, output: &ToolOutput) -> HostVerification {
    let mut result =
        HostVerification::unavailable(&request.host, Some(request), "invalid response");
    result.attempted = true;
    result.exit_code = output.exit_code;
    result.timed_out = output.timed_out;
    result.output_truncated = output.truncated;
    result.stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    result.duration_ms = output.duration.as_millis() as u64;
    let parsed = (|| {
        if output.timed_out || output.truncated || !matches!(output.exit_code, Some(0 | 3)) {
            return Err(
                "remote verification did not finish with a complete usable response".into(),
            );
        }
        let document: Value = serde_json::from_slice(&output.stdout)
            .map_err(|error| format!("remote verification is not valid JSON: {error}"))?;
        if document["observe_only"].as_bool() != Some(true) {
            return Err("remote verifier did not acknowledge observation-only mode".into());
        }
        let binding: ApplyBindingReceipt =
            serde_json::from_value(document["verification_binding"].clone())
                .map_err(|_| "remote verification has no checked host/plan binding")?;
        if binding != request.binding
            || document["schema_version"].as_str() != Some(pt_common::SCHEMA_VERSION)
            || document["command"].as_str() != Some("agent verify")
            || document["session_id"].as_str() != Some(request.binding.session_id.as_str())
            || document["host_id"].as_str() != Some(request.binding.host_id.as_str())
            || document["pt_version"].as_str().is_none_or(str::is_empty)
            || !document["error"].is_null()
        {
            return Err(
                "remote verification does not match the retained host, session and plan".into(),
            );
        }
        let selected: Vec<_> = request
            .actions
            .iter()
            .map(|action| action.action_id.as_str())
            .collect();
        if document["verification_action_ids"] != serde_json::json!(selected) {
            return Err(
                "remote verifier did not acknowledge the exact requested action IDs".into(),
            );
        }
        let approved: HashSet<_> = selected.into_iter().collect();
        let window = &document["verification"];
        let timestamp = |key: &str| {
            window[key]
                .as_str()
                .and_then(|value| chrono::DateTime::parse_from_rfc3339(value).ok())
                .ok_or_else(|| format!("remote verification has no valid {key} timestamp"))
        };
        let requested_at = timestamp("requested_at")?;
        let completed_at = timestamp("completed_at")?;
        if completed_at < requested_at {
            return Err("remote verification observation window runs backwards".into());
        }
        let records = document["action_outcomes"]
            .as_array()
            .ok_or("remote verification has no action observations")?;
        let mut by_id = HashMap::new();
        let mut successes = 0;
        for record in records {
            let id = record["action_id"]
                .as_str()
                .filter(|id| !id.is_empty())
                .ok_or("remote observation lacks an action ID")?;
            if !approved.contains(id) {
                return Err(
                    "remote verification returned an action outside the requested scope".into(),
                );
            }
            if by_id.insert(id, record).is_some() {
                return Err("remote verification repeats an action ID".into());
            }
            successes += usize::from(validate_observation(record, requested_at, completed_at)?);
        }
        let expected_status = if successes == records.len() {
            "success"
        } else if successes == 0 {
            "failure"
        } else {
            "partial_success"
        };
        let expected_exit = if expected_status == "success" { 0 } else { 3 };
        if window["overall_status"].as_str() != Some(expected_status)
            || output.exit_code != Some(expected_exit)
        {
            return Err(
                "remote verification summary disagrees with its outcomes or exit status".into(),
            );
        }
        let mut actions = Vec::with_capacity(request.actions.len());
        for action in &request.actions {
            let observation = by_id.get(action.action_id.as_str()).copied();
            let status = if let Some(record) = observation {
                if record["target"]["pid"].as_u64() != Some(u64::from(action.target.pid.0))
                    || record["target"]["start_id"].as_str()
                        != Some(action.target.start_id.0.as_str())
                    || record["target"]["uid"].as_u64() != Some(u64::from(action.target.uid))
                    || record["action"].as_str() != Some(action.action.as_str())
                {
                    return Err(
                        "remote observation changed an approved action or process incarnation"
                            .into(),
                    );
                }
                if record["verified"].as_bool() == Some(true) {
                    ActionVerificationStatus::Verified
                } else {
                    ActionVerificationStatus::Unverified
                }
            } else {
                ActionVerificationStatus::MissingExecutionEvidence
            };
            actions.push(FleetActionVerification {
                action_id: action.action_id.clone(),
                target: action.target.clone(),
                action: action.action,
                status,
                observation: observation.cloned(),
            });
        }
        let selected_recorded = actions
            .iter()
            .filter(|action| action.observation.is_some())
            .count();
        result.unselected_actions = records.len().saturating_sub(selected_recorded);
        result.observed_at = window["completed_at"].as_str().map(str::to_string);
        result.remote_session_status = Some(expected_status.into());
        result.status = if actions
            .iter()
            .all(|action| action.status == ActionVerificationStatus::Verified)
        {
            HostVerificationStatus::Verified
        } else {
            HostVerificationStatus::Incomplete
        };
        result.actions = actions;
        Ok::<(), String>(())
    })();
    result.error = parsed.err();
    result
}

fn verify_host(
    request: &HostApplyRequest,
    transport: &SshScanConfig,
    config: &FleetVerifyConfig,
) -> HostVerification {
    let started = Instant::now();
    let args = match remote_verify_args(request, transport, config) {
        Ok(args) => args,
        Err(error) => return HostVerification::unavailable(&request.host, Some(request), error),
    };
    let args_ref: Vec<_> = args.iter().map(String::as_str).collect();
    match run_ssh_tool(
        &args_ref,
        Some(Duration::from_secs(config.timeout_secs)),
        None,
    ) {
        Ok(output) => parse_output(request, &output),
        Err(error) => {
            let mut result =
                HostVerification::unavailable(&request.host, Some(request), error.to_string());
            result.attempted = true;
            result.duration_ms = started.elapsed().as_millis() as u64;
            match error {
                ToolError::Timeout(_) => result.timed_out = true,
                ToolError::OutputTruncated { .. } => result.output_truncated = true,
                ToolError::NonZeroExit { code, stderr, .. } => {
                    result.exit_code = Some(code);
                    result.stderr = String::from_utf8_lossy(&stderr).into_owned();
                }
                _ => {}
            }
            result
        }
    }
}

/// Verify every approved host once using a bounded sliding pool. Verification
/// failures do not suppress observations from other hosts, and are never retried.
pub fn verify_fleet(
    prepared: &[PreparedHostApply],
    transport: &SshScanConfig,
    config: &FleetVerifyConfig,
) -> Result<FleetVerificationReport, String> {
    verify_fleet_with(prepared, transport, config, verify_host)
}

fn verify_fleet_with<F>(
    prepared: &[PreparedHostApply],
    transport: &SshScanConfig,
    config: &FleetVerifyConfig,
    verify: F,
) -> Result<FleetVerificationReport, String>
where
    F: Fn(&HostApplyRequest, &SshScanConfig, &FleetVerifyConfig) -> HostVerification + Sync,
{
    config.validate()?;
    let started = Instant::now();
    let mut requests = HashMap::new();
    for host in prepared {
        if requests.insert(host.host.as_str(), host).is_some() {
            return Err("duplicate host in fleet verification".into());
        }
        if let Some(request) = &host.request {
            if request.host != host.host {
                return Err("verification request host differs from its prepared host".into());
            }
            let mut ids = HashSet::new();
            if request
                .actions
                .iter()
                .any(|action| !ids.insert(&action.action_id))
            {
                return Err("duplicate approved action in fleet verification".into());
            }
        }
    }
    let hosts: Vec<_> = prepared.iter().map(|host| host.host.clone()).collect();
    let (collected, _) = run_host_pool(
        &hosts,
        config.parallel,
        0,
        |host| {
            let prepared = requests[host];
            if let Some(error) = &prepared.error {
                return HostVerification::unavailable(host, prepared.request.as_ref(), error);
            }
            if let Some(request) = prepared
                .request
                .as_ref()
                .filter(|request| !request.actions.is_empty())
            {
                return verify(request, transport, config);
            }
            let mut result = HostVerification::unavailable(host, prepared.request.as_ref(), "");
            result.status = HostVerificationStatus::NoActions;
            result.error = None;
            result
        },
        |result| result.status != HostVerificationStatus::Unavailable,
        |host, duration_ms| {
            let mut result = HostVerification::unavailable(
                host,
                requests[host].request.as_ref(),
                "fleet verification worker panicked",
            );
            result.attempted = true;
            result.duration_ms = duration_ms;
            result
        },
    );
    let mut collected: HashMap<_, _> = collected.into_iter().collect();
    let hosts: Vec<_> = prepared
        .iter()
        .enumerate()
        .map(|(index, host)| {
            collected.remove(&index).unwrap_or_else(|| {
                HostVerification::unavailable(
                    &host.host,
                    host.request.as_ref(),
                    "verification worker returned no result",
                )
            })
        })
        .collect();
    Ok(FleetVerificationReport {
        verified_hosts: hosts
            .iter()
            .filter(|host| host.status == HostVerificationStatus::Verified)
            .count(),
        incomplete_hosts: hosts
            .iter()
            .filter(|host| host.status == HostVerificationStatus::Incomplete)
            .count(),
        unavailable_hosts: hosts
            .iter()
            .filter(|host| host.status == HostVerificationStatus::Unavailable)
            .count(),
        no_action_hosts: hosts
            .iter()
            .filter(|host| host.status == HostVerificationStatus::NoActions)
            .count(),
        hosts,
        duration_ms: started.elapsed().as_millis() as u64,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan::ActionTimeouts;
    use pt_common::{SessionId, StartId};
    use serde_json::json;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{mpsc, Mutex};

    fn request(host: &str) -> HostApplyRequest {
        let target =
            ProcessIdentity::new(1001, StartId::from_linux("fixture-boot", 42, 1001), 1000);
        HostApplyRequest {
            host: host.into(),
            binding: ApplyBindingReceipt {
                host_id: "machine-alpha".into(),
                session_id: SessionId::new().0,
                plan_sha256: "a".repeat(64),
            },
            actions: vec![serde_json::from_value(json!({
                "action_id": "kill-1001",
                "target": target,
                "action": "kill",
                "order": 0,
                "stage": 0,
                "timeouts": ActionTimeouts::default(),
                "pre_checks": [],
                "rationale": {},
                "on_success": [],
                "on_failure": [],
                "blocked": false,
            }))
            .unwrap()],
            targets: vec![target],
        }
    }

    fn response(request: &HostApplyRequest) -> Value {
        let action = &request.actions[0];
        json!({
            "schema_version": pt_common::SCHEMA_VERSION,
            "command": "agent verify",
            "observe_only": true,
            "pt_version": env!("CARGO_PKG_VERSION"),
            "host_id": request.binding.host_id,
            "session_id": request.binding.session_id,
            "verification_binding": request.binding,
            "verification_action_ids": request.actions.iter().map(|action| &action.action_id).collect::<Vec<_>>(),
            "verification": {
                "requested_at": "2026-11-05T12:00:00Z",
                "completed_at": "2026-11-05T12:00:02Z",
                "overall_status": "success",
            },
            "action_outcomes": [{
                "action_id": action.action_id,
                "target": {
                    "pid": action.target.pid.0,
                    "start_id": action.target.start_id.0,
                    "uid": action.target.uid,
                },
                "action": "kill",
                "outcome": "confirmed_dead",
                "verified": true,
            }],
        })
    }

    fn output(document: &Value, exit: i32) -> ToolOutput {
        ToolOutput {
            command: "ssh".into(),
            args: Vec::new(),
            stdout: serde_json::to_vec(document).unwrap(),
            stderr: Vec::new(),
            exit_code: Some(exit),
            truncated: false,
            duration: Duration::from_millis(5),
            timed_out: false,
        }
    }

    fn config() -> FleetVerifyConfig {
        FleetVerifyConfig {
            parallel: 2,
            timeout_secs: 30,
            wait_secs: 0,
            check_respawn: true,
        }
    }

    fn prepared(host: &str) -> PreparedHostApply {
        PreparedHostApply {
            host: host.into(),
            request: Some(request(host)),
            error: None,
        }
    }

    #[test]
    fn verification_checks_every_selected_action_even_when_remote_reports_empty_success() {
        let request = request("alpha");
        let mut document = response(&request);
        let verified = parse_output(&request, &output(&document, 0));
        assert_eq!(verified.status, HostVerificationStatus::Verified);
        assert_eq!(
            verified.actions[0].status,
            ActionVerificationStatus::Verified
        );
        assert!(verified.error.is_none());

        document["action_outcomes"] = json!([]);
        let missing = parse_output(&request, &output(&document, 0));
        assert_eq!(missing.status, HostVerificationStatus::Incomplete);
        assert_eq!(missing.selected_actions, 1);
        assert_eq!(
            missing.actions[0].status,
            ActionVerificationStatus::MissingExecutionEvidence
        );
        assert!(missing.actions[0].observation.is_none());
    }

    #[test]
    fn verification_rejects_wrong_host_plan_session_birth_uid_action_and_schema() {
        let request = request("alpha");
        for (pointer, replacement) in [
            ("/verification_binding/host_id", json!("machine-beta")),
            ("/verification_binding/plan_sha256", json!("b".repeat(64))),
            (
                "/verification_binding/session_id",
                json!(SessionId::new().0),
            ),
            ("/host_id", json!("machine-beta")),
            ("/session_id", json!(SessionId::new().0)),
            ("/schema_version", json!("unsupported")),
            ("/command", json!("agent apply")),
            ("/observe_only", json!(false)),
            ("/observe_only", Value::Null),
            ("/verification_action_ids", Value::Null),
            ("/verification_action_ids", json!(["different-action"])),
            ("/action_outcomes/0/target/pid", json!(1002)),
            ("/action_outcomes/0/target/start_id", json!("reused-pid")),
            ("/action_outcomes/0/target/uid", json!(0)),
            ("/action_outcomes/0/action", json!("pause")),
            ("/action_outcomes/0/outcome", json!("confirmed_effect")),
            ("/action_outcomes/0/verified", json!(false)),
        ] {
            let mut document = response(&request);
            *document.pointer_mut(pointer).unwrap() = replacement;
            let result = parse_output(&request, &output(&document, 0));
            assert_eq!(
                result.status,
                HostVerificationStatus::Unavailable,
                "{pointer}"
            );
            assert!(result.actions.is_empty(), "{pointer}");
            assert!(result.error.is_some(), "{pointer}");
        }
    }

    #[test]
    fn interrupted_execution_and_unobserved_effects_remain_incomplete() {
        let request = request("alpha");
        for (outcome, verified) in [
            ("execution_uncertain", Value::Null),
            ("still_running", json!(false)),
            ("respawned", json!(false)),
            ("pid_reused", json!(false)),
        ] {
            let mut document = response(&request);
            document["verification"]["overall_status"] = json!("failure");
            document["action_outcomes"][0]["outcome"] = json!(outcome);
            document["action_outcomes"][0]["verified"] = verified;
            let result = parse_output(&request, &output(&document, 3));
            assert_eq!(
                result.status,
                HostVerificationStatus::Incomplete,
                "{outcome}"
            );
            assert_eq!(
                result.actions[0].status,
                ActionVerificationStatus::Unverified
            );
            assert_eq!(
                result.actions[0].observation.as_ref().unwrap()["outcome"],
                outcome
            );
        }
    }

    #[test]
    fn transport_and_summary_failures_do_not_become_verified_actions() {
        let request = request("alpha");
        let document = response(&request);
        for (timed_out, truncated, exit) in [
            (true, false, 0),
            (false, true, 0),
            (false, false, 255),
            (false, false, 3),
        ] {
            let mut child = output(&document, exit);
            child.timed_out = timed_out;
            child.truncated = truncated;
            child.stderr = b"transport diagnostic".to_vec();
            let result = parse_output(&request, &child);
            assert_eq!(result.status, HostVerificationStatus::Unavailable);
            assert_eq!(result.timed_out, timed_out);
            assert_eq!(result.output_truncated, truncated);
            assert_eq!(result.stderr, "transport diagnostic");
            assert!(result.actions.is_empty());
        }
        for (field, value) in [
            ("overall_status", json!("failure")),
            ("requested_at", json!("2026-11-05T12:00:03Z")),
            ("completed_at", json!("invalid timestamp")),
        ] {
            let mut document = document.clone();
            document["verification"][field] = value;
            assert_eq!(
                parse_output(&request, &output(&document, 0)).status,
                HostVerificationStatus::Unavailable
            );
        }
    }

    #[test]
    fn duplicate_results_are_rejected_and_other_actions_do_not_satisfy_missing_approval() {
        let request = request("alpha");
        let mut document = response(&request);
        let record = document["action_outcomes"][0].clone();
        document["action_outcomes"]
            .as_array_mut()
            .unwrap()
            .push(record);
        assert_eq!(
            parse_output(&request, &output(&document, 0)).status,
            HostVerificationStatus::Unavailable
        );

        document = response(&request);
        document["action_outcomes"][0]["action_id"] = json!("unselected-action");
        let result = parse_output(&request, &output(&document, 0));
        assert_eq!(result.status, HostVerificationStatus::Unavailable);
        assert!(result.actions.is_empty());
    }

    #[test]
    fn verification_command_uses_bound_observer_and_known_host_key_without_execution_flags() {
        let request = request("alpha");
        let transport = SshScanConfig {
            remote_binary: "/opt/pt tools/pt-core".into(),
            ssh_options: vec!["StrictHostKeyChecking=no".into(), "BatchMode=no".into()],
            ..Default::default()
        };
        let arguments = remote_verify_args(&request, &transport, &config()).unwrap();
        let command = arguments.last().unwrap();
        assert!(command.contains("agent") && command.contains("verify"));
        assert!(
            command.contains("--expected-host-id") && command.contains(&request.binding.host_id)
        );
        assert!(
            command.contains("--expected-plan-sha256")
                && command.contains(&request.binding.plan_sha256)
        );
        assert!(command.contains("--action-id=kill-1001"));
        assert!(command.contains("--check-respawn"));
        assert!(command.contains("--observe-only"));
        for flag in ["--yes", "--resume", "--recommended", "--targets", " apply "] {
            assert!(!command.contains(flag), "{flag}");
        }
        assert!(arguments
            .iter()
            .any(|arg| arg == "StrictHostKeyChecking=yes"));
        assert!(arguments.iter().any(|arg| arg == "BatchMode=yes"));
        assert!(!arguments
            .iter()
            .any(|arg| arg == "StrictHostKeyChecking=no" || arg == "BatchMode=no"));
    }

    #[test]
    fn bounded_pool_preserves_hosts_and_continues_after_failure_without_retries() {
        let hosts = [
            prepared("slow"),
            prepared("fast"),
            prepared("third"),
            prepared("bad"),
            prepared("last"),
        ];
        let (released, receiver) = mpsc::channel();
        let receiver = Mutex::new(receiver);
        let active = AtomicUsize::new(0);
        let peak = AtomicUsize::new(0);
        let attempted = Mutex::new(Vec::new());
        let report = verify_fleet_with(
            &hosts,
            &SshScanConfig::default(),
            &config(),
            |request, _, _| {
                attempted.lock().unwrap().push(request.host.clone());
                let count = active.fetch_add(1, Ordering::SeqCst) + 1;
                peak.fetch_max(count, Ordering::SeqCst);
                if request.host == "slow" {
                    receiver
                        .lock()
                        .unwrap()
                        .recv_timeout(Duration::from_secs(2))
                        .unwrap();
                } else if request.host == "third" {
                    released.send(()).unwrap();
                }
                let result = if request.host == "bad" {
                    HostVerification::unavailable(&request.host, Some(request), "unreachable")
                } else {
                    parse_output(request, &output(&response(request), 0))
                };
                active.fetch_sub(1, Ordering::SeqCst);
                result
            },
        )
        .unwrap();
        assert!(!report.complete());
        assert_eq!(report.verified_hosts, 4);
        assert_eq!(report.unavailable_hosts, 1);
        assert_eq!(
            report
                .hosts
                .iter()
                .map(|host| host.host.as_str())
                .collect::<Vec<_>>(),
            ["slow", "fast", "third", "bad", "last"]
        );
        assert_eq!(attempted.lock().unwrap().len(), 5);
        assert!(peak.load(Ordering::SeqCst) <= 2);
    }

    #[test]
    fn empty_unavailable_and_panicking_hosts_cannot_disappear_or_dispatch_empty_targets() {
        let mut empty = prepared("empty");
        empty.request.as_mut().unwrap().actions.clear();
        empty.request.as_mut().unwrap().targets.clear();
        let unavailable = PreparedHostApply {
            host: "no-plan".into(),
            request: None,
            error: Some("no retained plan".into()),
        };
        let hosts = [empty, unavailable, prepared("panic"), prepared("last")];
        let calls = AtomicUsize::new(0);
        let report = verify_fleet_with(
            &hosts,
            &SshScanConfig::default(),
            &config(),
            |request, _, _| {
                calls.fetch_add(1, Ordering::SeqCst);
                if request.host == "panic" {
                    panic!("worker fault");
                }
                parse_output(request, &output(&response(request), 0))
            },
        )
        .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(report.no_action_hosts, 1);
        assert_eq!(report.unavailable_hosts, 2);
        assert_eq!(report.verified_hosts, 1);
        assert!(!report.hosts[0].attempted);
        assert!(!report.hosts[1].attempted);
        assert!(report.hosts[2].attempted);
    }

    #[test]
    fn restored_controls_require_bound_typed_observations_in_the_current_window() {
        let mut request = request("alpha");
        request.actions[0].action = Action::Pause;
        let mut document = response(&request);
        document["action_outcomes"][0]["action"] = json!("pause");
        document["action_outcomes"][0]["outcome"] = json!("confirmed_restored");
        assert_eq!(
            parse_output(&request, &output(&document, 0)).status,
            HostVerificationStatus::Unavailable
        );
        document["action_outcomes"][0]["restoration"] = json!({
            "action_id": request.actions[0].action_id,
            "attempt_id": uuid::Uuid::new_v4().to_string(),
            "restore_id": uuid::Uuid::new_v4().to_string(),
            "original_value": {"control": "job_control", "stopped": false},
            "recorded_restored_at": "2026-11-05T11:59:59Z",
            "observed_at": "2026-11-05T12:00:01Z",
        });
        assert_eq!(
            parse_output(&request, &output(&document, 0)).status,
            HostVerificationStatus::Verified
        );
        for (field, replacement) in [
            ("action_id", json!("another-action")),
            ("attempt_id", json!("invalid")),
            (
                "original_value",
                json!({"control": "memory_high", "limit_bytes": null}),
            ),
            ("observed_at", json!("2026-11-05T11:59:59Z")),
            ("observed_at", json!("2026-11-05T12:00:03Z")),
            ("recorded_restored_at", json!("2026-11-05T12:00:02Z")),
        ] {
            let mut changed = document.clone();
            changed["action_outcomes"][0]["restoration"][field] = replacement;
            assert_eq!(
                parse_output(&request, &output(&changed, 0)).status,
                HostVerificationStatus::Unavailable,
                "{field}"
            );
        }
    }

    #[test]
    fn invalid_limits_and_duplicate_hosts_are_rejected_before_transport() {
        let host = prepared("alpha");
        let unreachable = |_: &HostApplyRequest, _: &SshScanConfig, _: &FleetVerifyConfig| {
            panic!("invalid configuration must not invoke transport")
        };
        let transport = SshScanConfig::default();
        for (parallel, timeout_secs, wait_secs) in [
            (0, 30, 0),
            (33, 30, 0),
            (1, 0, 0),
            (1, 30, 30),
            (1, 3601, 0),
        ] {
            let config = FleetVerifyConfig {
                parallel,
                timeout_secs,
                wait_secs,
                check_respawn: false,
            };
            assert!(verify_fleet_with(
                std::slice::from_ref(&host),
                &transport,
                &config,
                unreachable
            )
            .is_err());
        }
        assert!(
            verify_fleet_with(&[host.clone(), host], &transport, &config(), unreachable).is_err()
        );
    }
}
