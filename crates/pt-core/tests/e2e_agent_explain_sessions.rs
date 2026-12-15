//! E2E tests for `agent explain`, `agent sessions`, and `agent verify` commands.
//!
//! Tests these subcommands end-to-end through the CLI binary, verifying
//! JSON output schema, exit codes, and correct behavior.

use assert_cmd::cargo::cargo_bin_cmd;
use assert_cmd::Command;
use pt_common::{IdentityQuality, ProcessId, ProcessIdentity, SessionId, StartId};
use pt_core::decision::Action;
use pt_core::exit_codes::ExitCode;
use pt_core::plan::{
    ActionConfidence, ActionHook, ActionRationale, ActionRouting, ActionTimeouts, GatesSummary,
    Plan, PlanAction,
};
use pt_core::session::{SessionContext, SessionManifest, SessionMode, SessionStore};
use serde_json::Value;
use std::env;
use std::fs;
use std::process::Command as ProcessCommand;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;
use tempfile::TempDir;

static ENV_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

fn with_temp_data_dir<T>(f: impl FnOnce(&TempDir) -> T) -> T {
    let _guard = ENV_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner());

    let old = env::var("PROCESS_TRIAGE_DATA").ok();
    let dir = TempDir::new().expect("create temp data dir");
    env::set_var("PROCESS_TRIAGE_DATA", dir.path());

    let result = f(&dir);

    match old {
        Some(val) => env::set_var("PROCESS_TRIAGE_DATA", val),
        None => env::remove_var("PROCESS_TRIAGE_DATA"),
    }

    result
}

fn pt_core_fast() -> Command {
    let mut cmd = cargo_bin_cmd!("pt-core");
    cmd.timeout(Duration::from_secs(120));
    // Avoid lock contention when tests run in parallel
    cmd.env("PT_SKIP_GLOBAL_LOCK", "1");
    cmd
}

/// Create a test session with a plan containing the given process identity.
fn create_session_with_plan(_dir: &TempDir, identity: ProcessIdentity, blocked: bool) -> SessionId {
    let store = SessionStore::from_env().expect("session store from env");
    let session_id = SessionId::new();
    let manifest = SessionManifest::new(&session_id, None, SessionMode::RobotPlan, None);
    let handle = store.create(&manifest).expect("create session");
    let ctx = SessionContext::new(
        &session_id,
        "host-test".to_string(),
        "run-test".to_string(),
        None,
    );
    handle.write_context(&ctx).expect("write context");

    let plan = Plan {
        plan_id: "plan-test".to_string(),
        session_id: session_id.0.clone(),
        generated_at: chrono::Utc::now().to_rfc3339(),
        policy_id: None,
        policy_version: "1.0.0".to_string(),
        actions: vec![PlanAction {
            action_id: "action-1".to_string(),
            target: identity,
            action: Action::Kill,
            order: 0,
            stage: 0,
            timeouts: ActionTimeouts::default(),
            pre_checks: vec![],
            rationale: ActionRationale {
                expected_loss: None,
                expected_recovery: None,
                expected_recovery_stddev: None,
                posterior_odds_abandoned_vs_useful: None,
                sprt_boundary: None,
                posterior: None,
                memory_mb: None,
                has_known_signature: None,
                category: None,
            },
            on_success: Vec::<ActionHook>::new(),
            on_failure: Vec::<ActionHook>::new(),
            blocked,
            routing: ActionRouting::Direct,
            confidence: ActionConfidence::Normal,
            original_zombie_target: None,
            d_state_diagnostics: None,
            memory_cap: None,
            cpu_throttle: None,
            supervisor_restart: None,
        }],
        pre_toggled: Vec::new(),
        gates_summary: GatesSummary {
            total_candidates: 1,
            blocked_candidates: if blocked { 1 } else { 0 },
            pre_toggled_actions: 0,
        },
    };

    let decision_dir = handle.dir.join("decision");
    fs::create_dir_all(&decision_dir).expect("create decision dir");
    let plan_path = decision_dir.join("plan.json");
    fs::write(
        &plan_path,
        serde_json::to_string_pretty(&plan).expect("serialize plan"),
    )
    .expect("write plan");

    // Also create inference dir for explain to write into
    fs::create_dir_all(handle.dir.join("inference")).expect("create inference dir");

    session_id
}

fn test_identity(pid: u32) -> ProcessIdentity {
    ProcessIdentity {
        pid: ProcessId(pid),
        start_id: StartId(format!("boot:1:{}", pid)),
        uid: 1000,
        pgid: None,
        sid: None,
        quality: IdentityQuality::Full,
    }
}

// ============================================================================
// agent explain tests
// ============================================================================

#[test]
fn explain_requires_session_flag() {
    // agent explain without --session should fail with ArgsError
    pt_core_fast()
        .args(["--format", "json", "agent", "explain"])
        .assert()
        .failure();
}

#[test]
fn explain_requires_pids_or_target() {
    with_temp_data_dir(|dir| {
        let session_id = create_session_with_plan(dir, test_identity(999_990), false);

        // explain with session but no --pids or --target should fail
        pt_core_fast()
            .env("PROCESS_TRIAGE_DATA", dir.path())
            .args([
                "--format",
                "json",
                "agent",
                "explain",
                "--session",
                &session_id.0,
            ])
            .assert()
            .code(ExitCode::ArgsError.as_i32());
    });
}

#[test]
fn explain_invalid_session_returns_args_error() {
    with_temp_data_dir(|dir| {
        pt_core_fast()
            .env("PROCESS_TRIAGE_DATA", dir.path())
            .args([
                "--format",
                "json",
                "agent",
                "explain",
                "--session",
                "not-a-valid-session-id",
                "--pids",
                "1",
            ])
            .assert()
            .code(ExitCode::ArgsError.as_i32());
    });
}

#[test]
fn explain_missing_session_returns_args_error() {
    with_temp_data_dir(|dir| {
        // Valid format but doesn't exist
        pt_core_fast()
            .env("PROCESS_TRIAGE_DATA", dir.path())
            .args([
                "--format",
                "json",
                "agent",
                "explain",
                "--session",
                "pt-20260101-000000-zzzz",
                "--pids",
                "1",
            ])
            .assert()
            .code(ExitCode::ArgsError.as_i32());
    });
}

#[test]
fn explain_live_process_returns_explanation() {
    with_temp_data_dir(|dir| {
        // Spawn a known process so we have a valid PID to explain
        let child = ProcessCommand::new("sleep")
            .arg("30")
            .spawn()
            .expect("spawn sleep process");
        let pid = child.id();
        let _guard = ChildGuard { child };

        let session_id = create_session_with_plan(dir, test_identity(pid), false);

        let output = pt_core_fast()
            .env("PROCESS_TRIAGE_DATA", dir.path())
            .args([
                "--format",
                "json",
                "agent",
                "explain",
                "--live",
                "--session",
                &session_id.0,
                "--pids",
                &pid.to_string(),
            ])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();

        let json: Value = serde_json::from_slice(&output).expect("valid JSON");
        assert_eq!(
            json.get("command").and_then(|v| v.as_str()),
            Some("agent explain"),
        );
        assert_eq!(json["mode"], "live");
        assert!(json.get("schema_version").is_some());
        assert_eq!(
            json.get("session_id").and_then(|v| v.as_str()),
            Some(session_id.0.as_str()),
        );

        let explanations = json
            .get("explanations")
            .and_then(|v| v.as_array())
            .expect("explanations array");
        assert_eq!(explanations.len(), 1, "Expected one explanation");

        let expl = &explanations[0];
        assert_eq!(expl.get("pid").and_then(|v| v.as_u64()), Some(pid as u64),);
        // Process was live, so we expect a full explanation with classification
        // (classification is a string like "useful", "abandoned", "zombie")
        // OR if the process exited between spawn and scan, we get an error entry.
        if expl.get("error").is_none() {
            assert!(
                expl.get("classification")
                    .and_then(|v| v.as_str())
                    .is_some(),
                "Expected classification string for live process, got: {}",
                expl,
            );
            assert!(expl.get("posterior").is_some(), "Expected posterior field",);
        }
    });
}

/// Explain reports why agent plan would skip a process (and that an ordinary one
/// is not skipped).
#[test]
fn explain_reports_protection_reason() {
    with_temp_data_dir(|dir| {
        // argv0 "tmux: server" is what a tmux server shows; the built-in multiplexer
        // rule protects it.
        let mux = ProcessCommand::new("bash")
            .args(["-c", "exec -a 'tmux: server' sleep 31"])
            .spawn()
            .expect("spawn fake mux");
        let _mux = ChildGuard { child: mux };
        let plain = ProcessCommand::new("sleep")
            .arg("32")
            .spawn()
            .expect("spawn sleep");
        let plain_pid = plain.id();
        let _plain = ChildGuard { child: plain };
        let mux_pid = _mux.child.id();
        let invoker_pid = std::process::id();
        std::thread::sleep(Duration::from_millis(300));

        let session_id = create_session_with_plan(dir, test_identity(mux_pid), false);
        let output = pt_core_fast()
            .env("PROCESS_TRIAGE_DATA", dir.path())
            .args([
                "--format",
                "json",
                "agent",
                "explain",
                "--live",
                "--session",
            ])
            .arg(&session_id.0)
            .arg("--pids")
            .arg(format!("{mux_pid},{plain_pid},{invoker_pid}"))
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        let json: Value = serde_json::from_slice(&output).expect("valid JSON");
        let by_pid = |pid: u32| {
            json["explanations"]
                .as_array()
                .expect("explanations")
                .iter()
                .find(|e| e["pid"].as_u64() == Some(u64::from(pid)))
                .cloned()
                .unwrap_or_else(|| panic!("pid {pid} not explained: {json}"))
        };
        let mux = by_pid(mux_pid);
        assert_eq!(mux["protection"]["protected"], true, "{mux}");
        assert_eq!(mux["protection"]["rule"], "builtin.multiplexer", "{mux}");
        let plain = by_pid(plain_pid);
        assert_eq!(plain["protection"]["protected"], false, "{plain}");
        let invoker = by_pid(invoker_pid);
        assert_eq!(
            invoker["protection"]["rule"], "builtin.invoker_chain",
            "{invoker}"
        );
    });
}

#[test]
fn explain_nonexistent_pid_returns_error_entry() {
    with_temp_data_dir(|dir| {
        let fake_pid = 999_999u32;
        let session_id = create_session_with_plan(dir, test_identity(fake_pid), false);

        let output = pt_core_fast()
            .env("PROCESS_TRIAGE_DATA", dir.path())
            .args([
                "--format",
                "json",
                "agent",
                "explain",
                "--session",
                &session_id.0,
                "--pids",
                &fake_pid.to_string(),
            ])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();

        let json: Value = serde_json::from_slice(&output).expect("valid JSON");
        let explanations = json
            .get("explanations")
            .and_then(|v| v.as_array())
            .expect("explanations array");
        assert_eq!(explanations.len(), 1);

        let expl = &explanations[0];
        assert_eq!(
            expl.get("pid").and_then(|v| v.as_u64()),
            Some(fake_pid as u64),
        );
        assert!(
            expl.get("error")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .contains("not found"),
            "Expected 'not found' error for nonexistent PID",
        );
    });
}

#[test]
fn explain_recorded_skip_checks_identity_before_returning_saved_reason() {
    with_temp_data_dir(|dir| {
        let sid = create_session_with_plan(dir, test_identity(316), false);
        let handle = SessionStore::from_env().unwrap().open(&sid).unwrap();
        let skip = serde_json::json!({
            "pid": 316, "uid": 1000, "start_id": "boot1:91:316",
            "stage": "pressure_decision", "reason": "unavailable loss matrix",
        });
        let plan = serde_json::json!({
            "session_id": sid.0, "candidates": [],
            "summary": {"decision_complete": false, "decision_skipped_count": 1,
                        "decision_skipped": [skip.clone()]},
        });
        fs::write(
            handle.dir.join("decision/plan.json"),
            serde_json::to_vec(&plan).unwrap(),
        )
        .unwrap();
        for (birth, code) in [
            ("91", ExitCode::PartialFail),
            ("92", ExitCode::IdentityError),
        ] {
            let output = pt_core_fast()
                .env("PROCESS_TRIAGE_DATA", dir.path())
                .args([
                    "--format",
                    "jsonl",
                    "agent",
                    "explain",
                    "--session",
                    &sid.0,
                    "--target",
                    &format!("316:boot1:{birth}:316"),
                ])
                .assert()
                .code(code.as_i32())
                .get_output()
                .stdout
                .clone();
            let report: Value = serde_json::from_slice(&output).unwrap();
            let row = &report["explanations"][0];
            assert_eq!(report["mode"], "recorded");
            assert!(row["classification"].is_null());
            if code == ExitCode::PartialFail {
                assert_eq!(row["decision_skipped"], skip);
                assert_eq!(row["ledger_status"], "decision_skipped");
                assert!(row["error"]
                    .as_str()
                    .unwrap()
                    .contains("unavailable loss matrix"));
            } else {
                assert!(row.get("decision_skipped").is_none());
                assert!(row["error"].as_str().unwrap().contains("identity"));
            }
        }
    });
}

#[test]
fn explain_saves_to_session_dir() {
    with_temp_data_dir(|dir| {
        let fake_pid = 999_998u32;
        let session_id = create_session_with_plan(dir, test_identity(fake_pid), false);

        pt_core_fast()
            .env("PROCESS_TRIAGE_DATA", dir.path())
            .args([
                "--format",
                "json",
                "agent",
                "explain",
                "--session",
                &session_id.0,
                "--pids",
                &fake_pid.to_string(),
            ])
            .assert()
            .success();

        // Check that explain.json was written to session
        let explain_path = dir
            .path()
            .join("sessions")
            .join(&session_id.0)
            .join("inference")
            .join("explain.json");
        assert!(
            explain_path.exists(),
            "explain.json should be saved to session inference dir",
        );

        let content = fs::read_to_string(&explain_path).expect("read explain.json");
        let saved: Value = serde_json::from_str(&content).expect("parse explain.json");
        assert!(saved.get("explanations").is_some());
    });
}

#[test]
fn explain_with_target_flag() {
    with_temp_data_dir(|dir| {
        let fake_pid = 999_997u32;
        let session_id = create_session_with_plan(dir, test_identity(fake_pid), false);

        // Use --target format: pid:start_id
        let output = pt_core_fast()
            .env("PROCESS_TRIAGE_DATA", dir.path())
            .args([
                "--format",
                "json",
                "agent",
                "explain",
                "--session",
                &session_id.0,
                "--target",
                &format!("{}:boot:1:{}", fake_pid, fake_pid),
            ])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();

        let json: Value = serde_json::from_slice(&output).expect("valid JSON");
        let explanations = json
            .get("explanations")
            .and_then(|v| v.as_array())
            .expect("explanations array");
        assert_eq!(explanations.len(), 1);
        assert_eq!(
            explanations[0].get("pid").and_then(|v| v.as_u64()),
            Some(fake_pid as u64),
        );
    });
}

#[test]
fn explain_recorded_plan_survives_process_exit_and_configuration_changes() {
    with_temp_data_dir(|dir| {
        let config = TempDir::new().unwrap();
        // The producer observes only our owned child, including on root-owned
        // build workers. No action is applied by this test.
        let mut policy = pt_core::config::Policy::default();
        let protected_pid = std::process::id();
        policy.guardrails.never_kill_pid.push(protected_pid);
        policy.guardrails.builtin_protection = false;
        policy.guardrails.protected_users.clear();
        policy.guardrails.protected_groups.clear();
        policy.guardrails.protected_patterns.clear();
        policy.guardrails.protected_categories.clear();
        fs::write(
            config.path().join("policy.json"),
            serde_json::to_vec(&policy).unwrap(),
        )
        .unwrap();
        let child = ProcessCommand::new("sleep").arg("61").spawn().unwrap();
        let pid = child.id();
        let child = ChildGuard { child };
        let plan_output = pt_core_fast()
            .env("PROCESS_TRIAGE_DATA", dir.path())
            .env("PROCESS_TRIAGE_RETENTION", "off")
            .arg("--config")
            .arg(config.path())
            .args(["--format", "json", "agent", "plan", "--pids"])
            .arg(pid.to_string())
            .args([
                "--min-age",
                "0",
                "--min-posterior",
                "0",
                "--window-ms",
                "25",
            ])
            .output()
            .unwrap();
        assert!(
            matches!(plan_output.status.code(), Some(0 | 1)),
            "{}",
            String::from_utf8_lossy(&plan_output.stderr)
        );
        let plan: Value = serde_json::from_slice(&plan_output.stdout).unwrap();
        let candidate = plan["candidates"]
            .as_array()
            .unwrap()
            .iter()
            .find(|candidate| candidate["pid"] == pid)
            .unwrap()
            .clone();
        let session = plan["session_id"].as_str().unwrap();
        let plan_path = dir
            .path()
            .join("sessions")
            .join(session)
            .join("decision/plan.json");
        let original_plan = fs::read(&plan_path).unwrap();
        let protected_id = plan["summary"]["protected_start_ids"][protected_pid.to_string()]
            .as_str()
            .expect("birth identity for excluded PID");
        let rule = format!("never_kill_pid[{protected_pid}]");
        assert_eq!(
            plan["summary"]["protected_by_pid"][protected_pid.to_string()],
            rule
        );
        drop(child);
        // A historical explanation must not even need readable current priors.
        fs::write(
            config.path().join("priors.json"),
            b"{invalid-current-priors",
        )
        .unwrap();

        let output = pt_core_fast()
            .env("PROCESS_TRIAGE_DATA", dir.path())
            .env("PROCESS_TRIAGE_RETENTION", "off")
            .arg("--config")
            .arg(config.path())
            .args([
                "--format",
                "json",
                "agent",
                "explain",
                "--session",
                session,
                "--target",
            ])
            .arg(format!("{pid}:{}", candidate["start_id"].as_str().unwrap()))
            .args(["--include", "ledger", "--include", "evidence"])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        let explained: Value = serde_json::from_slice(&output).unwrap();
        let actual = &explained["explanations"][0];
        assert_eq!(explained["mode"], "recorded");
        assert_eq!(explained["source"]["artifact"], "decision/plan.json");
        assert_eq!(explained["source"]["observed_at"], plan["generated_at"]);
        assert_eq!(explained["activity_window_ms"], 25);
        for field in [
            "start_id",
            "uid",
            "score",
            "posterior",
            "recommended_action",
            "evidence_ledger",
            "evidence",
            "policy",
        ] {
            assert_eq!(actual[field], candidate[field], "recorded {field} changed");
        }
        assert_eq!(actual["ledger_status"], "recorded");
        assert_eq!(
            actual["learned_prior"],
            candidate["inference"]["learned_prior"]
        );
        assert_eq!(fs::read(&plan_path).unwrap(), original_plan);

        // This identity was explicitly excluded before inference, so the
        // archived policy reason is available even with invalid current priors.
        for (birth, status) in [
            (protected_id.to_owned(), ExitCode::Clean),
            (
                format!("another-boot:1:{protected_pid}"),
                ExitCode::IdentityError,
            ),
        ] {
            let output = pt_core_fast()
                .env("PROCESS_TRIAGE_DATA", dir.path())
                .arg("--config")
                .arg(config.path())
                .args([
                    "--format",
                    "json",
                    "agent",
                    "explain",
                    "--session",
                    session,
                    "--target",
                ])
                .arg(format!("{protected_pid}:{birth}"))
                .assert()
                .code(status.as_i32())
                .get_output()
                .stdout
                .clone();
            let output: Value = serde_json::from_slice(&output).unwrap();
            let row = &output["explanations"][0];
            if status == ExitCode::Clean {
                assert_eq!(row["protection"]["rule"], rule);
                assert_eq!(row["start_id"], protected_id);
                assert_eq!(row["ledger_status"], "not_evaluated");
                assert!(row["command"].is_null());
            } else {
                assert!(row["error"].is_string());
                assert!(row["protection"].is_null());
            }
            assert!(row["posterior"].is_null());
        }

        // A stable target cannot silently degrade to a PID-only lookup.
        let wrong_target = format!("{pid}:different-boot:1:{pid}");
        let refused = pt_core_fast()
            .env("PROCESS_TRIAGE_DATA", dir.path())
            .args([
                "--format",
                "json",
                "agent",
                "explain",
                "--session",
                session,
                "--target",
                &wrong_target,
            ])
            .assert()
            .code(ExitCode::IdentityError.as_i32())
            .get_output()
            .stdout
            .clone();
        let refused: Value = serde_json::from_slice(&refused).unwrap();
        assert!(refused["explanations"][0]["classification"].is_null());
        assert!(refused["explanations"][0]["posterior"].is_null());
    });
}

#[test]
fn explain_recorded_snapshot_preserves_ledger_after_exit_and_prior_changes() {
    with_temp_data_dir(|dir| {
        let config = TempDir::new().unwrap();
        let mut policy = pt_core::config::Policy::default();
        policy.guardrails.builtin_protection = false;
        policy.guardrails.protected_users.clear();
        policy.guardrails.protected_groups.clear();
        policy.guardrails.protected_patterns.clear();
        policy.guardrails.protected_categories.clear();
        policy.guardrails.min_process_age_seconds = 0;
        // Keep the saved census distinct from the inference population so a
        // report cannot substitute candidate count for processes scanned.
        policy.guardrails.never_kill_pid.push(std::process::id());
        fs::write(
            config.path().join("policy.json"),
            serde_json::to_vec(&policy).unwrap(),
        )
        .unwrap();
        let child = ChildGuard {
            child: ProcessCommand::new("sleep").arg("601").spawn().unwrap(),
        };
        let pid = child.child.id();
        let output = pt_core_fast()
            .env("PROCESS_TRIAGE_DATA", dir.path())
            .env("PROCESS_TRIAGE_RETENTION", "off")
            .arg("--config")
            .arg(config.path())
            .args(["--format", "json", "agent", "snapshot", "--window-ms", "25"])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        let snapshot: Value = serde_json::from_slice(&output).unwrap();
        let session = snapshot["session_id"].as_str().unwrap();
        let session_dir = dir.path().join("sessions").join(session);
        let inventory_path = session_dir.join("scan/inventory.json");
        let inference_path = session_dir.join("inference/results.json");
        let original_inventory = fs::read(&inventory_path).unwrap();
        let original_inference = fs::read(&inference_path).unwrap();
        let inventory: Value = serde_json::from_slice(&original_inventory).unwrap();
        let inference: Value = serde_json::from_slice(&original_inference).unwrap();
        let process = inventory["payload"]["records"]
            .as_array()
            .unwrap()
            .iter()
            .find(|process| process["pid"] == pid)
            .expect("owned process in actual snapshot inventory");
        let candidate = inference["payload"]["candidates"]
            .as_array()
            .unwrap()
            .iter()
            .find(|candidate| candidate["pid"] == pid)
            .expect("owned process evaluated by actual snapshot producer");
        let ledger = &candidate["evidence_ledger"];
        assert!(
            ledger.is_object(),
            "snapshot must preserve its exact ledger"
        );
        assert!(!ledger["posterior"]["evidence_terms"]
            .as_array()
            .expect("numerical evidence terms")
            .is_empty());
        assert_eq!(candidate["start_id"], process["start_id"]);
        assert!(inventory["payload"]["protected_filtered"].as_u64().unwrap() > 0);
        assert!(!session_dir.join("decision/plan.json").exists());
        drop(child);
        // The historical commands must use saved observations even when a new
        // scan could neither find this incarnation nor load current priors.
        fs::write(
            config.path().join("priors.json"),
            b"{invalid-current-priors",
        )
        .unwrap();

        let output = pt_core_fast()
            .env("PROCESS_TRIAGE_DATA", dir.path())
            .env("PROCESS_TRIAGE_RETENTION", "off")
            .arg("--config")
            .arg(config.path())
            .args([
                "--format",
                "json",
                "agent",
                "explain",
                "--session",
                session,
                "--target",
            ])
            .arg(format!("{pid}:{}", process["start_id"].as_str().unwrap()))
            .args(["--include", "ledger"])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        let explained: Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(explained["mode"], "recorded");
        assert_eq!(explained["source"]["artifact"], "inference/results.json");
        assert_eq!(explained["source"]["session_id"], session);
        assert_eq!(
            explained["source"]["observed_at"],
            inference["generated_at"]
        );
        assert_eq!(
            explained["source"]["integrity_sha256"],
            inference["integrity_sha256"]
        );
        assert_eq!(
            explained["source"]["inventory_integrity_sha256"],
            inventory["integrity_sha256"]
        );
        let rows = explained["explanations"].as_array().unwrap();
        assert_eq!(rows.len(), 1);
        let actual = &rows[0];
        assert_eq!(actual["pid"], pid);
        assert_eq!(actual["start_id"], process["start_id"]);
        assert_eq!(actual["uid"], process["uid"]);
        assert_eq!(actual["command"], process["cmd"]);
        for field in [
            "classification",
            "confidence",
            "score",
            "recommended_action",
        ] {
            assert_eq!(actual[field], candidate[field], "recorded {field} changed");
        }
        for class in ["useful", "useful_bad", "abandoned", "zombie"] {
            assert_eq!(
                actual["posterior"][class],
                candidate[format!("posterior_{class}")]
            );
        }
        assert_eq!(actual["evidence_ledger"], *ledger);
        assert_eq!(actual["bayes_factors"], ledger["bayes_factors"]);
        assert_eq!(actual["why_summary"], ledger["why_summary"]);
        assert_eq!(actual["ledger_status"], "recorded");

        #[cfg(feature = "report")]
        {
            let report_path = dir.path().join("snapshot-report.html");
            let output = pt_core_fast()
                .env("PROCESS_TRIAGE_DATA", dir.path())
                .env("PROCESS_TRIAGE_RETENTION", "off")
                .arg("--config")
                .arg(config.path())
                .args([
                    "--format",
                    "json",
                    "agent",
                    "report",
                    "--session",
                    session,
                    "--profile",
                    "forensic",
                    "--galaxy-brain",
                    "--embed-assets",
                    "--out",
                ])
                .arg(&report_path)
                .assert()
                .success()
                .get_output()
                .stdout
                .clone();
            let response: Value = serde_json::from_slice(&output).unwrap();
            assert_eq!(response["status"], "success");
            let html = fs::read_to_string(report_path).unwrap();
            let embedded = html
                .split("id=\"recorded-session-data\">")
                .nth(1)
                .expect("report embeds the validated recorded artifacts")
                .split("</script>")
                .next()
                .unwrap();
            let recorded: Value = serde_json::from_str(embedded).unwrap();
            assert_eq!(
                recorded["overview"]["processes_scanned"],
                inventory["payload"]["total_system_processes"]
            );
            assert_eq!(
                recorded["overview"]["candidates_found"],
                inference["payload"]["candidate_count"]
            );
            assert_eq!(
                recorded["plan"]["source"]["artifact_path"],
                "inference/results.json"
            );
            for field in ["session_id", "host_id", "integrity_sha256"] {
                assert_eq!(
                    recorded["plan"]["source"][field],
                    explained["source"][field]
                );
            }
            assert_eq!(recorded["plan"]["generated_at"], inference["generated_at"]);
            let reported = recorded["plan"]["candidates"]
                .as_array()
                .unwrap()
                .iter()
                .find(|candidate| candidate["pid"] == pid)
                .expect("exited process retained in historical report");
            assert!(reported["start_id"]
                .as_str()
                .is_some_and(|start_id| !start_id.is_empty()));
            assert_eq!(reported["uid"], process["uid"]);
            assert_eq!(reported["posterior"], actual["posterior"]);
            // Export profiles may redact narrative strings. The saved numeric
            // evidence must still survive the same report redaction path.
            let reported_ledger = &reported["evidence_ledger"];
            for field in ["posterior", "log_posterior", "log_odds_abandoned_useful"] {
                assert_eq!(
                    reported_ledger["posterior"][field],
                    ledger["posterior"][field]
                );
            }
            let saved_terms = ledger["posterior"]["evidence_terms"].as_array().unwrap();
            let reported_terms = reported_ledger["posterior"]["evidence_terms"]
                .as_array()
                .unwrap();
            assert_eq!(reported_terms.len(), saved_terms.len());
            for (reported_term, saved_term) in reported_terms.iter().zip(saved_terms) {
                assert_eq!(
                    reported_term["log_likelihood"],
                    saved_term["log_likelihood"]
                );
            }
            let saved_factors = ledger["bayes_factors"].as_array().unwrap();
            let reported_factors = reported_ledger["bayes_factors"].as_array().unwrap();
            assert_eq!(reported_factors.len(), saved_factors.len());
            for (reported_factor, saved_factor) in reported_factors.iter().zip(saved_factors) {
                for field in ["bf", "log_bf", "delta_bits"] {
                    assert_eq!(reported_factor[field], saved_factor[field]);
                }
            }
            assert!(recorded["plan"].get("actions").is_none());
            assert_eq!(recorded["outcomes"], serde_json::json!([]));
        }

        assert_eq!(fs::read(inventory_path).unwrap(), original_inventory);
        assert_eq!(fs::read(inference_path).unwrap(), original_inference);
        assert!(!session_dir.join("decision/plan.json").exists());
        assert!(!session_dir.join("action/outcomes.jsonl").exists());
    });
}

#[test]
fn explain_live_refuses_reused_identity_and_malformed_targets() {
    with_temp_data_dir(|dir| {
        let child = ChildGuard {
            child: ProcessCommand::new("sleep").arg("62").spawn().unwrap(),
        };
        let pid = child.child.id();
        let session = create_session_with_plan(dir, test_identity(pid), false);
        let wrong_target = format!("{pid}:old-boot:1:{pid}");
        let result = pt_core_fast()
            .env("PROCESS_TRIAGE_DATA", dir.path())
            .args([
                "--format",
                "json",
                "agent",
                "explain",
                "--live",
                "--session",
                &session.0,
                "--target",
                &wrong_target,
            ])
            .assert()
            .code(ExitCode::IdentityError.as_i32())
            .get_output()
            .stdout
            .clone();
        let result: Value = serde_json::from_slice(&result).unwrap();
        assert_eq!(result["mode"], "live");
        assert!(result["explanations"][0]["posterior"].is_null());
        for target in [
            pid.to_string(),
            format!("{pid}:boot:1:1"),
            format!("{pid}:not-an-identity"),
        ] {
            pt_core_fast()
                .env("PROCESS_TRIAGE_DATA", dir.path())
                .args([
                    "--format",
                    "json",
                    "agent",
                    "explain",
                    "--session",
                    &session.0,
                    "--target",
                    &target,
                ])
                .assert()
                .code(ExitCode::ArgsError.as_i32());
        }
    });
}

#[test]
fn explain_does_not_rescore_when_recorded_evidence_is_missing_or_corrupt() {
    with_temp_data_dir(|dir| {
        let child = ChildGuard {
            child: ProcessCommand::new("sleep").arg("63").spawn().unwrap(),
        };
        let pid = child.child.id();
        let session = create_session_with_plan(dir, test_identity(pid), false);
        let output = pt_core_fast()
            .env("PROCESS_TRIAGE_DATA", dir.path())
            .args([
                "--format",
                "json",
                "agent",
                "explain",
                "--session",
                &session.0,
                "--pids",
                &pid.to_string(),
            ])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        let output: Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(output["mode"], "recorded");
        assert_eq!(output["explanations"][0]["ledger_status"], "not_recorded");
        assert!(output["explanations"][0]["posterior"].is_null());
        let path = dir
            .path()
            .join("sessions")
            .join(&session.0)
            .join("decision/plan.json");
        fs::write(&path, b"{corrupt-recorded-plan").unwrap();
        pt_core_fast()
            .env("PROCESS_TRIAGE_DATA", dir.path())
            .args([
                "--format",
                "json",
                "agent",
                "explain",
                "--session",
                &session.0,
                "--pids",
                &pid.to_string(),
            ])
            .assert()
            .code(ExitCode::SessionError.as_i32());
        assert_eq!(fs::read(path).unwrap(), b"{corrupt-recorded-plan");
    });
}

// ============================================================================
// agent sessions tests
// ============================================================================

#[test]
fn sessions_list_empty_returns_ok() {
    with_temp_data_dir(|dir| {
        let output = pt_core_fast()
            .env("PROCESS_TRIAGE_DATA", dir.path())
            .args(["--format", "json", "agent", "sessions"])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();

        let json: Value = serde_json::from_slice(&output).expect("valid JSON");
        assert_eq!(json.get("status").and_then(|v| v.as_str()), Some("ok"));
        assert_eq!(json.get("total_count").and_then(|v| v.as_u64()), Some(0),);
        let sessions = json
            .get("sessions")
            .and_then(|v| v.as_array())
            .expect("sessions array");
        assert!(sessions.is_empty());
    });
}

#[test]
fn sessions_list_shows_created_session() {
    with_temp_data_dir(|dir| {
        let session_id = create_session_with_plan(dir, test_identity(111_111), false);

        let output = pt_core_fast()
            .env("PROCESS_TRIAGE_DATA", dir.path())
            .args(["--format", "json", "agent", "sessions"])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();

        let json: Value = serde_json::from_slice(&output).expect("valid JSON");
        assert_eq!(json.get("total_count").and_then(|v| v.as_u64()), Some(1),);

        let sessions = json
            .get("sessions")
            .and_then(|v| v.as_array())
            .expect("sessions array");
        assert_eq!(sessions.len(), 1);
        assert_eq!(
            sessions[0].get("session_id").and_then(|v| v.as_str()),
            Some(session_id.0.as_str()),
        );
    });
}

#[test]
fn sessions_detail_shows_session_info() {
    with_temp_data_dir(|dir| {
        let session_id = create_session_with_plan(dir, test_identity(222_222), false);

        let output = pt_core_fast()
            .env("PROCESS_TRIAGE_DATA", dir.path())
            .args([
                "--format",
                "json",
                "agent",
                "sessions",
                "--session",
                &session_id.0,
            ])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();

        let json: Value = serde_json::from_slice(&output).expect("valid JSON");
        assert_eq!(
            json.get("session_id").and_then(|v| v.as_str()),
            Some(session_id.0.as_str()),
        );
        assert_eq!(json.get("status").and_then(|v| v.as_str()), Some("ok"));
        // Should have progress info
        assert!(json.get("progress").is_some(), "Expected progress field");
    });
}

#[test]
fn sessions_report_interrupted_admissions_without_completed_progress_or_resume_hints() {
    with_temp_data_dir(|dir| {
        use pt_core::session::SessionState;

        let identity = test_identity(222_224);
        let session_id = create_session_with_plan(dir, identity.clone(), false);
        let store = SessionStore::from_env().unwrap();
        let handle = store.open(&session_id).unwrap();
        handle.update_state(SessionState::Executing).unwrap();
        let journal = handle.dir.join("action/outcomes.jsonl");
        fs::create_dir_all(journal.parent().unwrap()).unwrap();
        let started = serde_json::json!({
            "action_id": "action-1",
            "pid": identity.pid.0,
            "status": "execution_started",
            "action": "kill",
            "target": identity,
            "command": "worker --owned-test",
            "parent_pid": 99,
            "executed_at": chrono::Utc::now() - chrono::Duration::seconds(2),
            "execution_clock": {"boot_id": "boot", "ticks": 2},
        });
        let mut completed = started.clone();
        completed["status"] = serde_json::json!("success");
        let mut later = started.clone();
        later["executed_at"] = serde_json::json!(chrono::Utc::now() - chrono::Duration::seconds(1));
        later["execution_clock"]["ticks"] = serde_json::json!(3);

        let mut failed = completed.clone();
        failed["status"] = serde_json::json!("failed");
        let mut skipped = completed.clone();
        skipped["status"] = serde_json::json!("dry_run");
        let mut wrong_pid = completed.clone();
        wrong_pid["pid"] = serde_json::json!(identity.pid.0 + 1);

        for (records, count, failures, uncertain) in [
            (vec![started.clone()], 0, 0, true),
            (vec![started.clone(), completed.clone()], 1, 0, false),
            (vec![started, completed.clone(), later], 0, 0, true),
            // Older journals contain terminal records without admission lines.
            (vec![failed.clone(), skipped.clone()], 0, 1, false),
            (
                vec![failed, completed.clone(), skipped.clone()],
                1,
                0,
                false,
            ),
            (vec![completed.clone(), completed], 1, 0, false),
            (vec![skipped], 0, 0, false),
            (vec![wrong_pid], 0, 0, true),
        ] {
            let content: String = records.iter().map(|record| format!("{record}\n")).collect();
            fs::write(&journal, &content).unwrap();
            let output = pt_core_fast()
                .env("PROCESS_TRIAGE_DATA", dir.path())
                .args([
                    "--format",
                    "json",
                    "agent",
                    "sessions",
                    "--session",
                    &session_id.0,
                    "--detail",
                ])
                .assert()
                .success()
                .get_output()
                .stdout
                .clone();
            let status: Value = serde_json::from_slice(&output).unwrap();
            assert_eq!(status["progress"]["total_actions"], 1, "{status}");
            assert_eq!(status["progress"]["completed_actions"], count, "{status}");
            assert_eq!(status["progress"]["pending_actions"], 1 - count, "{status}");
            assert_eq!(status["execution_uncertain"], uncertain, "{status}");
            assert_eq!(status["progress"]["failed_actions"], failures, "{status}");
            assert_eq!(status["resumable"], false, "{status}");
            assert!(status["resume_command"].is_null(), "{status}");
            assert_eq!(
                status["progress"]["approved_pending_actions"], 0,
                "{status}"
            );
            assert_eq!(
                status["resume_refusal_reason"].is_string(),
                uncertain || count == 0,
                "{status}"
            );
            assert_eq!(status["outcomes"].as_array().unwrap().len(), records.len());
            assert_eq!(fs::read_to_string(&journal).unwrap(), content);
        }
    });
}

#[test]
fn sessions_offer_resume_only_for_an_executable_plan_and_intact_journal() {
    with_temp_data_dir(|dir| {
        let session = create_session_with_plan(dir, test_identity(222_225), false);
        let handle = SessionStore::from_env().unwrap().open(&session).unwrap();
        handle
            .update_state(pt_core::session::SessionState::Planned)
            .unwrap();
        let path = handle.dir.join("decision/plan.json");
        let plan: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        let journal = handle.dir.join("action/outcomes.jsonl");
        let status = || {
            let output = pt_core_fast()
                .env("PROCESS_TRIAGE_DATA", dir.path())
                .args([
                    "--format",
                    "json",
                    "agent",
                    "sessions",
                    "--session",
                    &session.0,
                ])
                .assert()
                .success()
                .get_output()
                .stdout
                .clone();
            serde_json::from_slice::<Value>(&output).unwrap()
        };
        let unapproved = status();
        assert!(unapproved["resume_command"].is_null());
        assert!(unapproved["resume_refusal_reason"]
            .as_str()
            .unwrap()
            .contains("no saved apply scope"));

        fs::rename(&path, path.with_extension("backup")).unwrap();
        let missing = status();
        assert!(missing["resume_command"].is_null());
        assert!(missing["resume_refusal_reason"]
            .as_str()
            .unwrap()
            .contains("missing"));
        assert_eq!(missing["execution_uncertain"], false);

        fs::write(&path, b"{corrupt").unwrap();
        let corrupt = status();
        assert_eq!(corrupt["resumable"], false);
        assert!(corrupt["resume_refusal_reason"].is_string());

        let mut wrong = plan.clone();
        wrong["session_id"] = serde_json::json!("pt-20260101-000000-wxyz");
        fs::write(&path, serde_json::to_vec(&wrong).unwrap()).unwrap();
        assert!(status()["resume_refusal_reason"]
            .as_str()
            .unwrap()
            .contains("another session"));

        let mut blocked = plan.clone();
        blocked["actions"][0]["blocked"] = serde_json::json!(true);
        fs::write(&path, serde_json::to_vec(&blocked).unwrap()).unwrap();
        let inactive = status();
        assert_eq!(inactive["progress"]["ineligible_actions"], 1);
        assert_eq!(inactive["progress"]["pending_actions"], 0);
        assert!(inactive["resume_command"].is_null());

        fs::write(&path, serde_json::to_vec(&plan).unwrap()).unwrap();
        fs::create_dir_all(journal.parent().unwrap()).unwrap();
        fs::write(
            &journal,
            br#"{"action_id":"action-1","pid":222225,"status":"dry_run"}"#,
        )
        .unwrap();
        let partial = status();
        assert_eq!(partial["execution_uncertain"], true);
        assert!(partial["resume_refusal_reason"]
            .as_str()
            .unwrap()
            .contains("incomplete final record"));
        assert!(partial["resume_command"].is_null());
    });
}

#[test]
fn sessions_detail_marks_successful_outcomes_in_human_output() {
    with_temp_data_dir(|dir| {
        let session_id = create_session_with_plan(dir, test_identity(222_223), false);
        let store = SessionStore::from_env().expect("session store from env");
        let handle = store.open(&session_id).expect("open session");

        fs::create_dir_all(handle.dir.join("action")).expect("create action dir");
        fs::write(
            handle.dir.join("action").join("outcomes.jsonl"),
            r#"{"action_id":"action-1","pid":222223,"status":"success","time_ms":12}"#,
        )
        .expect("write outcomes");

        let output = pt_core_fast()
            .env("PROCESS_TRIAGE_DATA", dir.path())
            .args([
                "--format",
                "md",
                "agent",
                "sessions",
                "--session",
                &session_id.0,
                "--detail",
            ])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();

        let text = String::from_utf8(output).expect("utf8 output");
        assert!(
            text.contains("PID 222223 ✓ success"),
            "expected successful outcome marker, got:\n{text}"
        );
    });
}

/// `agent plan` writes each candidate's display command as `command_short`.
/// The detail view used to read a field no plan writes and printed `(?)`.
#[test]
fn sessions_detail_names_each_candidates_command() {
    with_temp_data_dir(|dir| {
        let session_id = create_session_with_plan(dir, test_identity(222_226), false);
        let store = SessionStore::from_env().expect("session store from env");
        let handle = store.open(&session_id).expect("open session");
        let plan_path = handle.dir.join("decision").join("plan.json");
        let mut plan: serde_json::Value =
            serde_json::from_slice(&fs::read(&plan_path).expect("read plan")).expect("plan json");
        // The candidate fields an actual `agent plan` document carries.
        plan["candidates"] = serde_json::json!([{
            "pid": 222226,
            "command": "sleep 86402",
            "command_short": "sleep",
            "recommended_action": "kill",
        }]);
        fs::write(&plan_path, serde_json::to_vec_pretty(&plan).unwrap()).expect("write plan");

        let output = pt_core_fast()
            .env("PROCESS_TRIAGE_DATA", dir.path())
            .args([
                "--format",
                "md",
                "agent",
                "sessions",
                "--session",
                &session_id.0,
                "--detail",
            ])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();

        let text = String::from_utf8(output).expect("utf8 output");
        assert!(
            text.contains("PID 222226 (sleep) -> kill"),
            "expected the candidate's command in the detail view, got:\n{text}"
        );
        assert!(
            !text.contains("(?)"),
            "no candidate may render as (?):\n{text}"
        );
    });
}

#[cfg(unix)]
#[test]
fn sessions_and_bundle_refuse_nonregular_outcome_journals_without_blocking() {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::symlink;

    for kind in ["fifo", "symlink", "hardlink", "directory", "invalid_utf8"] {
        with_temp_data_dir(|dir| {
            let session_id = create_session_with_plan(dir, test_identity(222_224), false);
            let store = SessionStore::from_env().expect("session store from env");
            let handle = store.open(&session_id).expect("open session");
            let action_dir = handle.dir.join("action");
            fs::create_dir_all(&action_dir).unwrap();
            let journal = action_dir.join("outcomes.jsonl");
            match kind {
                "fifo" => {
                    let path = std::ffi::CString::new(journal.as_os_str().as_bytes()).unwrap();
                    // SAFETY: the C string is live and NUL-terminated, and this
                    // creates only the owned test fixture's named pipe.
                    assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
                }
                "symlink" | "hardlink" => {
                    let target = dir.path().join("other-journal.jsonl");
                    fs::write(&target, b"{}\n").unwrap();
                    if kind == "symlink" {
                        symlink(&target, &journal).unwrap();
                    } else {
                        fs::hard_link(&target, &journal).unwrap();
                    }
                }
                "directory" => fs::create_dir(&journal).unwrap(),
                "invalid_utf8" => fs::write(&journal, [0xff, b'\n']).unwrap(),
                _ => unreachable!(),
            }

            for detail in [false, true] {
                let mut command = pt_core_fast();
                command
                    .timeout(Duration::from_secs(5))
                    .env("PROCESS_TRIAGE_DATA", dir.path())
                    .args([
                        "--format",
                        "json",
                        "agent",
                        "sessions",
                        "--session",
                        &session_id.0,
                    ]);
                if detail {
                    command.arg("--detail");
                }
                let output = command
                    .assert()
                    .code(ExitCode::IoError.as_i32())
                    .get_output()
                    .clone();
                assert!(
                    String::from_utf8_lossy(&output.stderr).contains("cannot read action outcomes"),
                    "{kind}: {output:?}",
                );
            }

            let destination = dir.path().join("export.ptb");
            let output = pt_core_fast()
                .timeout(Duration::from_secs(5))
                .env("PROCESS_TRIAGE_DATA", dir.path())
                .args(["bundle", "create", "--session", &session_id.0, "--output"])
                .arg(&destination)
                .assert()
                .code(ExitCode::IoError.as_i32())
                .get_output()
                .clone();
            assert!(
                String::from_utf8_lossy(&output.stderr)
                    .contains("cannot read action/outcomes.jsonl"),
                "{kind}: {output:?}",
            );
            assert!(!destination.exists(), "{kind}: unsafe journal was exported");
        });
    }
}

#[test]
fn sessions_detail_invalid_session_returns_error() {
    with_temp_data_dir(|dir| {
        pt_core_fast()
            .env("PROCESS_TRIAGE_DATA", dir.path())
            .args([
                "--format",
                "json",
                "agent",
                "sessions",
                "--session",
                "not-valid",
            ])
            .assert()
            .code(ExitCode::ArgsError.as_i32());
    });
}

#[test]
fn sessions_detail_missing_session_returns_error() {
    with_temp_data_dir(|dir| {
        pt_core_fast()
            .env("PROCESS_TRIAGE_DATA", dir.path())
            .args([
                "--format",
                "json",
                "agent",
                "sessions",
                "--session",
                "pt-20260101-000000-zzzz",
            ])
            .assert()
            .code(ExitCode::ArgsError.as_i32());
    });
}

#[test]
fn sessions_list_with_limit() {
    with_temp_data_dir(|dir| {
        // Create 3 sessions
        create_session_with_plan(dir, test_identity(333_331), false);
        create_session_with_plan(dir, test_identity(333_332), false);
        create_session_with_plan(dir, test_identity(333_333), false);

        // List with limit=2
        let output = pt_core_fast()
            .env("PROCESS_TRIAGE_DATA", dir.path())
            .args(["--format", "json", "agent", "sessions", "--limit", "2"])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();

        let json: Value = serde_json::from_slice(&output).expect("valid JSON");
        let sessions = json
            .get("sessions")
            .and_then(|v| v.as_array())
            .expect("sessions array");
        assert_eq!(
            sessions.len(),
            2,
            "Expected exactly 2 sessions with --limit 2"
        );
    });
}

#[test]
fn sessions_cleanup_empty_store() {
    with_temp_data_dir(|dir| {
        let output = pt_core_fast()
            .env("PROCESS_TRIAGE_DATA", dir.path())
            .args([
                "--format",
                "json",
                "agent",
                "sessions",
                "--cleanup",
                "--older-than",
                "1d",
            ])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();

        let json: Value = serde_json::from_slice(&output).expect("valid JSON");
        assert_eq!(json.get("removed_count").and_then(|v| v.as_u64()), Some(0),);
    });
}

// ============================================================================
// agent verify tests
// ============================================================================

#[test]
fn verify_requires_session_flag() {
    pt_core_fast()
        .args(["--format", "json", "agent", "verify"])
        .assert()
        .failure();
}

#[test]
fn verify_invalid_session_returns_args_error() {
    with_temp_data_dir(|dir| {
        pt_core_fast()
            .env("PROCESS_TRIAGE_DATA", dir.path())
            .args([
                "--format",
                "json",
                "agent",
                "verify",
                "--session",
                "not-a-valid-session-id",
            ])
            .assert()
            .code(ExitCode::ArgsError.as_i32());
    });
}

#[test]
fn verify_missing_plan_returns_args_error() {
    with_temp_data_dir(|dir| {
        // Create session without a plan
        let store = SessionStore::from_env().expect("session store from env");
        let session_id = SessionId::new();
        let manifest = SessionManifest::new(&session_id, None, SessionMode::RobotPlan, None);
        let handle = store.create(&manifest).expect("create session");
        let ctx = SessionContext::new(
            &session_id,
            "host-test".to_string(),
            "run-test".to_string(),
            None,
        );
        handle.write_context(&ctx).expect("write context");
        // No plan.json written

        pt_core_fast()
            .env("PROCESS_TRIAGE_DATA", dir.path())
            .args([
                "--format",
                "json",
                "agent",
                "verify",
                "--session",
                &session_id.0,
            ])
            .assert()
            .code(ExitCode::ArgsError.as_i32());
    });
}

#[test]
fn verify_with_plan_produces_json() {
    with_temp_data_dir(|dir| {
        // Use a PID that almost certainly doesn't exist
        let fake_pid = 999_996u32;
        let session_id = create_session_with_plan(dir, test_identity(fake_pid), false);

        let output = pt_core_fast()
            .env("PROCESS_TRIAGE_DATA", dir.path())
            .args([
                "--format",
                "json",
                "agent",
                "verify",
                "--session",
                &session_id.0,
            ])
            .assert()
            .get_output()
            .stdout
            .clone();

        let json: Value = serde_json::from_slice(&output).expect("valid JSON");
        assert!(json.get("schema_version").is_some());
        assert_eq!(
            json.get("session_id").and_then(|v| v.as_str()),
            Some(session_id.0.as_str()),
        );
        assert!(
            json.get("verification").is_some(),
            "Expected verification field"
        );
    });
}

/// A process owned by the parent test, with several stable sleeping threads.
/// It is a fixture entry point, not an action on the surrounding test runner.
#[cfg(target_os = "linux")]
#[test]
fn verify_owned_priority_worker() {
    if env::var("PT_VERIFY_OWNED_PRIORITY_WORKER").as_deref() != Ok("1") {
        return;
    }
    use std::io::Write;
    use std::sync::{Arc, Barrier};
    let ready = Arc::new(Barrier::new(4));
    for _ in 0..3 {
        let ready = Arc::clone(&ready);
        std::thread::spawn(move || {
            ready.wait();
            loop {
                std::thread::park();
            }
        });
    }
    ready.wait();
    println!("PT_VERIFY_PRIORITY_READY");
    std::io::stdout().flush().expect("flush fixture readiness");
    loop {
        std::thread::park();
    }
}

#[cfg(target_os = "linux")]
#[test]
fn verify_cli_confirms_fresh_all_thread_renice_without_claiming_resource_relief() {
    use pt_core::action::{ActionRunner, ReniceActionRunner, DEFAULT_NICE_VALUE};
    use pt_core::verify::{capture_execution_clock, SavedActionOutcome};
    use std::io::{BufRead, BufReader};
    use std::process::Stdio;

    with_temp_data_dir(|dir| {
        let mut child = ProcessCommand::new(env::current_exe().expect("current test executable"))
            .args(["--exact", "verify_owned_priority_worker", "--nocapture"])
            .env("PT_VERIFY_OWNED_PRIORITY_WORKER", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .spawn()
            .expect("spawn owned multithreaded fixture");
        let stdout = child.stdout.take().expect("fixture stdout");
        let child = ChildGuard { child };
        let pid = child.child.id();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let readiness = std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                if line
                    .expect("read fixture output")
                    .contains("PT_VERIFY_PRIORITY_READY")
                {
                    let _ = ready_tx.send(());
                    return;
                }
            }
        });
        ready_rx
            .recv_timeout(Duration::from_secs(30))
            .expect("owned fixture readiness");
        readiness.join().expect("readiness observer");

        let identity = pt_core::collect::tick_delta::collect_tick_snapshot(pid)
            .expect("read owned fixture identity")
            .identity;
        let session_id = create_session_with_plan(dir, identity.clone(), false);
        let store = SessionStore::from_env().expect("session store");
        let handle = store.open(&session_id).expect("session");
        let plan_path = handle.dir.join("decision/plan.json");
        let mut plan: Plan =
            serde_json::from_str(&fs::read_to_string(&plan_path).unwrap()).unwrap();
        plan.actions[0].action = Action::Renice;
        fs::write(&plan_path, serde_json::to_vec_pretty(&plan).unwrap()).unwrap();
        let action = &plan.actions[0];
        let runner = ReniceActionRunner::with_defaults();
        let executed_at = chrono::Utc::now();
        let execution_clock = capture_execution_clock().expect("execution clock");
        runner
            .execute(action)
            .expect("renice only the owned fixture");
        runner
            .verify(action)
            .expect("observe all fixture thread priorities");
        let before_verify = runner
            .capture_reversal_metadata(pid)
            .expect("priority census before verify");
        assert!(before_verify.threads.len() >= 4);
        assert!(before_verify
            .threads
            .iter()
            .all(|thread| thread.previous_nice >= DEFAULT_NICE_VALUE));

        let execution = SavedActionOutcome {
            action_id: action.action_id.clone(),
            pid,
            status: "success".into(),
            action: Some(Action::Renice),
            target: Some(identity),
            original_zombie_target: None,
            command: None,
            parent_pid: Some(std::process::id()),
            parent_identity: None,
            executed_at: Some(executed_at),
            execution_clock: Some(execution_clock),
            time_ms: None,
            supervisor_restart: None,
            preview: None,
            control_started: None,
            delivery: Default::default(),
        };
        fs::create_dir_all(handle.dir.join("action")).unwrap();
        fs::write(
            handle.dir.join("action/outcomes.jsonl"),
            format!("{}\n", serde_json::to_string(&execution).unwrap()),
        )
        .unwrap();

        let output = pt_core_fast()
            .env("PROCESS_TRIAGE_DATA", dir.path())
            .args([
                "--format",
                "json",
                "agent",
                "verify",
                "--session",
                &session_id.0,
            ])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        let report: Value = serde_json::from_slice(&output).expect("verification JSON");
        assert_eq!(
            report["verification"]["overall_status"], "success",
            "{report}"
        );
        let outcome = &report["action_outcomes"][0];
        assert_eq!(outcome["action"], "renice");
        assert_eq!(outcome["outcome"], "confirmed_effect", "{outcome}");
        assert_eq!(outcome["actual"], "priority_verified");
        assert_eq!(outcome["verified"], true);
        assert!(outcome["note"]
            .as_str()
            .unwrap()
            .contains("current threads"));
        assert!(outcome.get("expected_resources_freed").is_none());
        assert!(report.get("resource_summary").is_none());
        let persisted: Value = serde_json::from_slice(
            &fs::read(handle.dir.join("action/verifications.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(persisted["action_outcomes"][0]["verified"], true);

        let after_verify = runner
            .capture_reversal_metadata(pid)
            .expect("priority census after verify");
        let priorities = |snapshot: &pt_core::action::ReniceReversalMetadata| {
            snapshot
                .threads
                .iter()
                .map(|thread| {
                    (
                        thread.tid,
                        thread.start_ticks,
                        thread.uid,
                        thread.previous_nice,
                    )
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(
            priorities(&before_verify),
            priorities(&after_verify),
            "verification must not alter priority or membership"
        );
    });
}

// ============================================================================
// helpers
// ============================================================================

struct ChildGuard {
    child: std::process::Child,
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
