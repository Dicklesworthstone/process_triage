//! E2E tests for `agent diff` and `query` subcommands.
//!
//! `agent diff` compares candidates between two sessions (plan.json).
//! `query sessions` lists persisted sessions; `query actions` reads execution journals.

use assert_cmd::cargo::cargo_bin_cmd;
use assert_cmd::Command;
use pt_common::SessionId;
use pt_core::exit_codes::ExitCode;
use pt_core::session::{SessionContext, SessionManifest, SessionMode, SessionStore};
use serde_json::Value;
use std::env;
use std::fs;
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
    cmd.env("PT_SKIP_GLOBAL_LOCK", "1");
    cmd
}

/// Create a session with a plan.json containing the given candidates JSON array.
fn create_session_with_candidates(
    _dir: &TempDir,
    candidates: &[Value],
    generated_at: &str,
) -> SessionId {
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

    let plan = serde_json::json!({
        "schema_version": "1.0.0",
        "plan_id": format!("plan-{}", session_id.0),
        "session_id": session_id.0,
        "host_id": "host-test",
        "generated_at": generated_at,
        "candidates": candidates,
    });

    let decision_dir = handle.dir.join("decision");
    fs::create_dir_all(&decision_dir).expect("create decision dir");
    fs::write(
        decision_dir.join("plan.json"),
        serde_json::to_string_pretty(&plan).expect("serialize plan"),
    )
    .expect("write plan");

    session_id
}

fn make_candidate(pid: u32, classification: &str, action: &str, score: f64) -> Value {
    serde_json::json!({
        "pid": pid,
        "uid": 1000,
        "start_id": format!("test-boot:12345:{pid}"),
        "command_short": format!("proc-{}", pid),
        "command": format!("/usr/bin/proc-{}", pid),
        "classification": classification,
        "recommended_action": action,
        "score": (score * 100.0).round() as u32,
        "posterior": {
            "abandoned": score,
            "useful": 1.0 - score,
            "useful_bad": 0.0,
            "zombie": 0.0,
        },
    })
}

// ============================================================================
// agent diff tests
// ============================================================================

#[test]
fn diff_requires_base_flag() {
    pt_core_fast().args(["agent", "diff"]).assert().failure();
}

#[test]
fn diff_invalid_base_returns_args_error() {
    with_temp_data_dir(|dir| {
        pt_core_fast()
            .env("PROCESS_TRIAGE_DATA", dir.path())
            .args(["agent", "diff", "--base", "not-a-valid-session"])
            .assert()
            .code(ExitCode::ArgsError.as_i32());
    });
}

#[test]
fn diff_missing_base_session_returns_args_error() {
    with_temp_data_dir(|dir| {
        pt_core_fast()
            .env("PROCESS_TRIAGE_DATA", dir.path())
            .args(["agent", "diff", "--base", "pt-20260101-000000-zzzz"])
            .assert()
            .code(ExitCode::ArgsError.as_i32());
    });
}

#[test]
fn diff_base_without_plan_returns_args_error() {
    with_temp_data_dir(|dir| {
        // Create session but no plan.json
        let store = SessionStore::from_env().expect("store");
        let session_id = SessionId::new();
        let manifest = SessionManifest::new(&session_id, None, SessionMode::RobotPlan, None);
        let handle = store.create(&manifest).expect("create");
        let ctx = SessionContext::new(
            &session_id,
            "host-test".to_string(),
            "run-test".to_string(),
            None,
        );
        handle.write_context(&ctx).expect("write ctx");

        pt_core_fast()
            .env("PROCESS_TRIAGE_DATA", dir.path())
            .args(["agent", "diff", "--base", &session_id.0])
            .assert()
            .code(ExitCode::ArgsError.as_i32());
    });
}

#[test]
fn diff_single_session_no_compare_returns_args_error() {
    with_temp_data_dir(|dir| {
        // Only one session exists — no compare session to find
        let base = create_session_with_candidates(
            dir,
            &[make_candidate(100, "abandoned", "kill", 0.9)],
            "2026-01-01T00:00:00Z",
        );

        pt_core_fast()
            .env("PROCESS_TRIAGE_DATA", dir.path())
            .args(["agent", "diff", "--base", &base.0])
            .assert()
            .code(ExitCode::ArgsError.as_i32());
    });
}

#[test]
fn diff_two_sessions_produces_json() {
    with_temp_data_dir(|dir| {
        let base = create_session_with_candidates(
            dir,
            &[
                make_candidate(100, "abandoned", "kill", 0.9),
                make_candidate(200, "useful", "keep", 0.1),
            ],
            "2026-01-01T00:00:00Z",
        );

        let compare = create_session_with_candidates(
            dir,
            &[
                make_candidate(100, "abandoned", "kill", 0.95),
                make_candidate(300, "zombie", "kill", 0.99),
            ],
            "2026-01-01T01:00:00Z",
        );

        let output = pt_core_fast()
            .env("PROCESS_TRIAGE_DATA", dir.path())
            .args(["agent", "diff", "--base", &base.0, "--compare", &compare.0])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();

        let json: Value = serde_json::from_slice(&output).expect("output should be valid JSON");

        // Check structure
        assert!(json.get("comparison").is_some(), "should have comparison");
        assert!(json.get("delta").is_some(), "should have delta");
        assert!(json.get("summary").is_some(), "should have summary");

        let comparison = &json["comparison"];
        assert_eq!(comparison["prior_session"].as_str().unwrap(), base.0);
        assert_eq!(comparison["current_session"].as_str().unwrap(), compare.0);

        let summary = &json["summary"];
        assert_eq!(summary["prior_candidates"].as_u64().unwrap(), 2);
        assert_eq!(summary["current_candidates"].as_u64().unwrap(), 2);

        // PID 200 was in base but not in compare → resolved
        assert!(
            summary["resolved_count"].as_u64().unwrap() >= 1,
            "PID 200 should be resolved"
        );

        // PID 300 is new in compare
        assert!(
            summary["new_count"].as_u64().unwrap() >= 1,
            "PID 300 should be new"
        );
    });
}

#[test]
fn diff_focus_new_only() {
    with_temp_data_dir(|dir| {
        let base = create_session_with_candidates(
            dir,
            &[make_candidate(100, "abandoned", "kill", 0.9)],
            "2026-01-01T00:00:00Z",
        );

        let compare = create_session_with_candidates(
            dir,
            &[
                make_candidate(100, "abandoned", "kill", 0.9),
                make_candidate(300, "zombie", "kill", 0.99),
            ],
            "2026-01-01T01:00:00Z",
        );

        let output = pt_core_fast()
            .env("PROCESS_TRIAGE_DATA", dir.path())
            .args([
                "agent",
                "diff",
                "--base",
                &base.0,
                "--compare",
                &compare.0,
                "--focus",
                "new",
            ])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();

        let json: Value = serde_json::from_slice(&output).expect("valid JSON");
        assert_eq!(json["focus"].as_str().unwrap(), "new");

        // With focus=new, other delta categories should be empty
        let delta = &json["delta"];
        assert!(
            delta["worsened"].as_array().unwrap().is_empty(),
            "worsened should be empty with focus=new"
        );
        assert!(
            delta["resolved"].as_array().unwrap().is_empty(),
            "resolved should be empty with focus=new"
        );
    });
}

#[test]
fn diff_focus_removed() {
    with_temp_data_dir(|dir| {
        let base = create_session_with_candidates(
            dir,
            &[
                make_candidate(100, "abandoned", "kill", 0.9),
                make_candidate(200, "useful", "keep", 0.1),
            ],
            "2026-01-01T00:00:00Z",
        );

        let compare = create_session_with_candidates(
            dir,
            &[make_candidate(100, "abandoned", "kill", 0.9)],
            "2026-01-01T01:00:00Z",
        );

        let output = pt_core_fast()
            .env("PROCESS_TRIAGE_DATA", dir.path())
            .args([
                "agent",
                "diff",
                "--base",
                &base.0,
                "--compare",
                &compare.0,
                "--focus",
                "removed",
            ])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();

        let json: Value = serde_json::from_slice(&output).expect("valid JSON");
        assert_eq!(json["focus"].as_str().unwrap(), "removed");

        let delta = &json["delta"];
        // PID 200 was removed
        let resolved = delta["resolved"].as_array().unwrap();
        assert!(
            !resolved.is_empty(),
            "should have at least one resolved entry"
        );

        // Other categories should be empty with focus=removed
        assert!(delta["new"].as_array().unwrap().is_empty());
        assert!(delta["worsened"].as_array().unwrap().is_empty());
    });
}

#[test]
fn diff_focus_changed_detects_worsened() {
    with_temp_data_dir(|dir| {
        // Base: PID 100 is "keep"
        let base = create_session_with_candidates(
            dir,
            &[make_candidate(100, "useful", "keep", 0.1)],
            "2026-01-01T00:00:00Z",
        );

        // Compare: PID 100 escalated to "kill"
        let compare = create_session_with_candidates(
            dir,
            &[make_candidate(100, "abandoned", "kill", 0.9)],
            "2026-01-01T01:00:00Z",
        );

        let output = pt_core_fast()
            .env("PROCESS_TRIAGE_DATA", dir.path())
            .args([
                "agent",
                "diff",
                "--base",
                &base.0,
                "--compare",
                &compare.0,
                "--focus",
                "changed",
            ])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();

        let json: Value = serde_json::from_slice(&output).expect("valid JSON");
        let delta = &json["delta"];
        let worsened = delta["worsened"].as_array().unwrap();
        assert!(
            !worsened.is_empty(),
            "should detect worsened candidate (keep → kill)"
        );
        assert_eq!(worsened[0]["score_change"], 80);
        assert_eq!(worsened[0]["cmd_short"], "proc-100");
    });
}

#[test]
fn diff_keeps_identical_commands_distinct_and_detects_pid_reuse() {
    with_temp_data_dir(|dir| {
        let mut old = vec![
            make_candidate(100, "abandoned", "kill", 0.9),
            make_candidate(200, "abandoned", "kill", 0.9),
            make_candidate(300, "abandoned", "kill", 0.9),
        ];
        for candidate in &mut old {
            candidate["command_short"] = serde_json::json!("worker");
            candidate["command"] = serde_json::json!("worker --serve");
        }
        let mut current = vec![old[0].clone(), old[2].clone(), old[1].clone()];
        current[1]["start_id"] = serde_json::json!("test-boot:67890:300");
        // Ownership is part of identity, even if the PID and start token match.
        current[2]["uid"] = serde_json::json!(1001);
        let base = create_session_with_candidates(dir, &old, "2026-01-01T00:00:00Z");
        let compare = create_session_with_candidates(dir, &current, "2026-01-01T01:00:00Z");
        let run = || {
            pt_core_fast()
                .env("PROCESS_TRIAGE_DATA", dir.path())
                .args(["agent", "diff", "--base", &base.0, "--compare", &compare.0])
                .assert()
                .success()
                .get_output()
                .stdout
                .clone()
        };
        let output = run();
        assert_eq!(output, run(), "comparison ordering must be deterministic");
        let json: Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(json["summary"]["new_count"], 2);
        assert_eq!(json["summary"]["resolved_count"], 2);
        assert_eq!(json["summary"]["persistent_count"], 1);
        assert_eq!(json["delta"]["persistent"][0]["pid"], 100);
        assert_eq!(json["delta"]["new"][0]["pid"], 200);
        assert_eq!(json["delta"]["new"][1]["start_id"], "test-boot:67890:300");
        assert_eq!(json["delta"]["resolved"][0]["uid"], 1000);
    });
}

#[test]
fn diff_reports_suspicion_drift_without_action_changes() {
    with_temp_data_dir(|dir| {
        let base = create_session_with_candidates(
            dir,
            &[make_candidate(100, "useful", "review", 0.1)],
            "2026-01-01T00:00:00Z",
        );
        let compare = create_session_with_candidates(
            dir,
            &[make_candidate(100, "useful", "review", 0.3)],
            "2026-01-01T01:00:00Z",
        );
        let output = pt_core_fast()
            .env("PROCESS_TRIAGE_DATA", dir.path())
            .args(["agent", "diff", "--base", &base.0, "--compare", &compare.0])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        let json: Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(json["summary"]["worsened_count"], 1);
        assert_eq!(json["delta"]["worsened"][0]["score_change"], 20);
        assert_eq!(json["summary"]["improved_count"], 0);
    });
}

#[test]
fn diff_focus_changed_preserves_action_and_classification_changes() {
    with_temp_data_dir(|dir| {
        let base = create_session_with_candidates(
            dir,
            &[
                make_candidate(100, "useful_bad", "pause", 0.4),
                make_candidate(200, "useful", "review", 0.4),
                make_candidate(300, "useful_bad", "review", 0.4),
            ],
            "2026-01-01T00:00:00Z",
        );
        let compare = create_session_with_candidates(
            dir,
            &[
                make_candidate(100, "useful_bad", "resume", 0.4),
                make_candidate(200, "useful", "throttle", 0.4),
                make_candidate(300, "abandoned", "review", 0.4),
            ],
            "2026-01-01T01:00:00Z",
        );
        for focus in ["changed", "all", "new"] {
            let output = pt_core_fast()
                .env("PROCESS_TRIAGE_DATA", dir.path())
                .args([
                    "agent",
                    "diff",
                    "--base",
                    &base.0,
                    "--compare",
                    &compare.0,
                    "--focus",
                    focus,
                ])
                .assert()
                .success()
                .get_output()
                .stdout
                .clone();
            let json: Value = serde_json::from_slice(&output).unwrap();
            assert_eq!(json["summary"]["changed_count"], 3);
            for category in ["worsened_count", "improved_count", "persistent_count"] {
                assert_eq!(json["summary"][category], 0);
            }
            let changed = json["delta"]["changed"].as_array().unwrap();
            if focus == "new" {
                assert!(changed.is_empty());
            } else {
                assert_eq!(changed.len(), 3);
                assert_eq!(changed[0]["prior_action"], "pause");
                assert_eq!(changed[0]["current_action"], "resume");
                assert_eq!(changed[0]["score_change"], 0);
                assert_eq!(changed[1]["current_action"], "throttle");
                assert_eq!(changed[2]["prior_classification"], "useful_bad");
                assert_eq!(changed[2]["current_classification"], "abandoned");
            }
        }
    });
}

#[test]
fn diff_rejects_incomplete_or_duplicate_candidate_identities() {
    with_temp_data_dir(|dir| {
        let candidate = make_candidate(100, "abandoned", "kill", 0.9);
        let base = create_session_with_candidates(
            dir,
            std::slice::from_ref(&candidate),
            "2026-01-01T00:00:00Z",
        );
        let mut missing_identity = candidate.clone();
        missing_identity.as_object_mut().unwrap().remove("start_id");
        for candidates in [vec![missing_identity], vec![candidate.clone(), candidate]] {
            let compare = create_session_with_candidates(dir, &candidates, "2026-01-01T01:00:00Z");
            pt_core_fast()
                .env("PROCESS_TRIAGE_DATA", dir.path())
                .args(["agent", "diff", "--base", &base.0, "--compare", &compare.0])
                .assert()
                .code(ExitCode::ArgsError.as_i32());
        }
    });
}

#[test]
fn diff_latest_skips_action_only_and_foreign_host_plans() {
    with_temp_data_dir(|dir| {
        let base = create_session_with_candidates(
            dir,
            &[make_candidate(100, "useful", "keep", 0.1)],
            "2026-01-01T00:00:00Z",
        );
        let compare = create_session_with_candidates(
            dir,
            &[make_candidate(100, "abandoned", "kill", 0.9)],
            "2026-01-01T01:00:00Z",
        );
        let action_only = create_session_with_candidates(dir, &[], "2026-01-01T02:00:00Z");
        let foreign = create_session_with_candidates(dir, &[], "2026-01-01T03:00:00Z");
        let store = SessionStore::from_env().unwrap();
        let action_path = store
            .open(&action_only)
            .unwrap()
            .dir
            .join("decision/plan.json");
        fs::write(
            action_path,
            serde_json::to_vec(&serde_json::json!({
                "session_id": action_only.0,
                "actions": [],
            }))
            .unwrap(),
        )
        .unwrap();
        let foreign_path = store.open(&foreign).unwrap().dir.join("decision/plan.json");
        let mut foreign_plan: Value =
            serde_json::from_slice(&fs::read(&foreign_path).unwrap()).unwrap();
        foreign_plan["host_id"] = serde_json::json!("another-host");
        fs::write(&foreign_path, serde_json::to_vec(&foreign_plan).unwrap()).unwrap();

        let output = pt_core_fast()
            .env("PROCESS_TRIAGE_DATA", dir.path())
            .args(["agent", "diff", "--base", &base.0])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        let json: Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(json["comparison"]["current_session"], compare.0);
        assert_eq!(json["delta"]["worsened"][0]["score_change"], 80);

        // Explicit references remain errors rather than silently choosing a
        // different session when the named evidence is incompatible.
        for incompatible in [&action_only, &foreign] {
            pt_core_fast()
                .env("PROCESS_TRIAGE_DATA", dir.path())
                .args([
                    "agent",
                    "diff",
                    "--base",
                    &base.0,
                    "--compare",
                    &incompatible.0,
                ])
                .assert()
                .code(ExitCode::ArgsError.as_i32());
        }
    });
}

#[cfg(unix)]
#[test]
fn diff_latest_uses_plan_observation_times_instead_of_session_creation_order() {
    with_temp_data_dir(|dir| {
        // This older directory represents a resumed session. Its observation
        // is newer after applying the timezone offset, despite its creation
        // order and the misleading lexical order of the timestamp strings.
        let resumed = create_session_with_candidates(
            dir,
            &[make_candidate(100, "abandoned", "kill", 0.9)],
            "2026-01-01T01:00:00Z",
        );
        let resumed_handle = SessionStore::from_env().unwrap().open(&resumed).unwrap();
        let mut manifest = resumed_handle.read_manifest().unwrap();
        manifest.timing.created_at = "2025-12-01T00:00:00Z".to_string();
        resumed_handle.write_manifest(&manifest).unwrap();
        let base = create_session_with_candidates(
            dir,
            &[make_candidate(100, "useful", "keep", 0.1)],
            "2026-01-01T00:00:00Z",
        );
        create_session_with_candidates(
            dir,
            &[make_candidate(100, "useful_bad", "review", 0.3)],
            "2026-01-01T02:30:00+02:00",
        );
        let output = pt_core_fast()
            .env("PROCESS_TRIAGE_DATA", dir.path())
            .args(["agent", "diff", "--base", &base.0, "--compare", "latest"])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        let json: Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(json["comparison"]["current_session"], resumed.0);
        assert_eq!(json["delta"]["worsened"][0]["score_change"], 80);
    });
}

#[cfg(unix)]
#[test]
fn diff_consumes_real_plans_with_concurrent_identical_workers() {
    struct Worker(std::process::Child);
    impl Worker {
        fn spawn() -> Self {
            Self(
                std::process::Command::new("sleep")
                    .arg("120")
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .spawn()
                    .expect("spawn disposable worker"),
            )
        }
    }
    impl Drop for Worker {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    with_temp_data_dir(|dir| {
        let config_dir = dir.path().join("config");
        fs::create_dir_all(&config_dir).unwrap();
        let mut policy = pt_core::config::Policy::default();
        policy.guardrails.builtin_protection = false;
        policy.guardrails.protected_users.clear();
        policy.guardrails.min_process_age_seconds = 0;
        fs::write(
            config_dir.join("policy.json"),
            serde_json::to_vec(&policy).unwrap(),
        )
        .unwrap();
        let stable = Worker::spawn();
        let departed = Worker::spawn();
        let plan = |pids: &[u32]| {
            let selected = pids
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(",");
            let output = pt_core_fast()
                .env("PROCESS_TRIAGE_DATA", dir.path())
                .arg("--config")
                .arg(&config_dir)
                .args([
                    "--format",
                    "json",
                    "agent",
                    "plan",
                    "--pids",
                    &selected,
                    "--min-age",
                    "0",
                    "--min-posterior",
                    "0",
                    "--window-ms",
                    "0",
                ])
                .assert()
                .code(ExitCode::PlanReady.as_i32())
                .get_output()
                .stdout
                .clone();
            let json: Value = serde_json::from_slice(&output).unwrap();
            let actual: std::collections::BTreeSet<_> = json["candidates"]
                .as_array()
                .unwrap()
                .iter()
                .map(|candidate| candidate["pid"].as_u64().unwrap() as u32)
                .collect();
            assert_eq!(actual, pids.iter().copied().collect());
            json
        };
        let base = plan(&[stable.0.id(), departed.0.id()]);
        let departed_pid = departed.0.id();
        drop(departed);
        let arrived = Worker::spawn();
        let compare = plan(&[stable.0.id(), arrived.0.id()]);
        let output = pt_core_fast()
            .env("PROCESS_TRIAGE_DATA", dir.path())
            .args([
                "agent",
                "diff",
                "--base",
                base["session_id"].as_str().unwrap(),
                "--compare",
                compare["session_id"].as_str().unwrap(),
            ])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        let json: Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(json["summary"]["prior_candidates"], 2);
        assert_eq!(json["summary"]["current_candidates"], 2);
        assert_eq!(json["summary"]["new_count"], 1);
        assert_eq!(json["summary"]["resolved_count"], 1);
        assert_eq!(json["delta"]["new"][0]["pid"], arrived.0.id());
        assert_eq!(json["delta"]["new"][0]["cmd_short"], "sleep");
        assert_eq!(json["delta"]["resolved"][0]["pid"], departed_pid);
    });
}

#[test]
fn diff_summary_format() {
    with_temp_data_dir(|dir| {
        let base = create_session_with_candidates(
            dir,
            &[make_candidate(100, "abandoned", "kill", 0.9)],
            "2026-01-01T00:00:00Z",
        );

        let compare = create_session_with_candidates(
            dir,
            &[make_candidate(100, "abandoned", "kill", 0.9)],
            "2026-01-01T01:00:00Z",
        );

        let output = pt_core_fast()
            .env("PROCESS_TRIAGE_DATA", dir.path())
            .args([
                "--format",
                "summary",
                "agent",
                "diff",
                "--base",
                &base.0,
                "--compare",
                &compare.0,
            ])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();

        let stdout = String::from_utf8_lossy(&output);
        // Summary format should contain "agent diff:" prefix
        assert!(
            stdout.contains("agent diff:"),
            "summary output should contain 'agent diff:'"
        );
    });
}

#[test]
fn diff_empty_candidates() {
    with_temp_data_dir(|dir| {
        let base = create_session_with_candidates(dir, &[], "2026-01-01T00:00:00Z");

        let compare = create_session_with_candidates(dir, &[], "2026-01-01T01:00:00Z");

        let output = pt_core_fast()
            .env("PROCESS_TRIAGE_DATA", dir.path())
            .args(["agent", "diff", "--base", &base.0, "--compare", &compare.0])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();

        let json: Value = serde_json::from_slice(&output).expect("valid JSON");
        let summary = &json["summary"];
        assert_eq!(summary["prior_candidates"].as_u64().unwrap(), 0);
        assert_eq!(summary["current_candidates"].as_u64().unwrap(), 0);
        assert_eq!(summary["new_count"].as_u64().unwrap(), 0);
    });
}

// ============================================================================
// Query tests (telemetry round trips are covered in e2e_telemetry).
// ============================================================================

#[test]
fn query_without_subcommand_is_usage_error() {
    // Root query without a subcommand prints guidance; it is a usage error, not success
    // (agents must not read a guidance stub as a completed query).
    pt_core_fast()
        .args(["query"])
        .assert()
        .code(10)
        .stdout(predicates::str::contains("query sessions"));
}

#[test]
fn query_sessions_subcommand() {
    with_temp_data_dir(|dir| {
        let created = create_session_with_candidates(
            dir,
            &[make_candidate(9001, "abandoned", "terminate", 0.92)],
            "2026-01-01T00:00:00Z",
        );

        let output = pt_core_fast()
            .env("PROCESS_TRIAGE_DATA", dir.path())
            .args(["--format", "json", "query", "sessions", "--limit", "10"])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();

        let json: Value = serde_json::from_slice(&output).expect("valid JSON");
        assert_eq!(json["status"].as_str(), Some("ok"));
        assert_eq!(json["query"].as_str(), Some("sessions"));
        assert!(
            json["sessions"].as_array().is_some(),
            "sessions field should be an array"
        );

        let found = json["sessions"].as_array().unwrap().iter().any(|session| {
            session["session_id"]
                .as_str()
                .map(|id| id == created.0.as_str())
                .unwrap_or(false)
        });
        assert!(found, "expected created session to appear in query output");
    });
}

#[test]
fn query_actions_empty_store_and_session_without_attempts() {
    with_temp_data_dir(|dir| {
        let output = pt_core_fast()
            .args(["query", "actions"])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        let empty: Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(empty["actions"], serde_json::json!([]));
        assert_eq!(empty["total_count"], 0);
        assert!(
            !dir.path().join("sessions").exists(),
            "query must not create sessions"
        );

        let id = create_session_with_candidates(dir, &[], "2026-01-01T00:00:00Z");
        let output = pt_core_fast()
            .args(["query", "actions", "--session", &id.0])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        let empty: Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(empty["sessions_examined"], 1);
        assert_eq!(empty["total_count"], 0);
        assert_eq!(empty["truncated"], false);
    });
}

#[test]
fn query_actions_preserves_attempts_details_order_and_session_filter() {
    with_temp_data_dir(|dir| {
        let older = create_session_with_candidates(dir, &[], "2026-01-01T00:00:00Z");
        let newer = create_session_with_candidates(dir, &[], "2026-01-02T00:00:00Z");
        let store = SessionStore::from_env().unwrap();
        for (id, timestamp) in [
            (&older, "2026-01-01T01:00:00+02:00"),
            (&newer, "2026-01-01T00:00:00Z"),
        ] {
            let handle = store.open(id).unwrap();
            let mut manifest = handle.read_manifest().unwrap();
            manifest.timing.created_at = timestamp.to_string();
            handle.write_manifest(&manifest).unwrap();
        }
        let old_record = serde_json::json!({"action_id":"old", "pid":42, "status":"failed", "error":"permission denied"});
        fs::write(
            store
                .open(&older)
                .unwrap()
                .dir
                .join("action/outcomes.jsonl"),
            format!("{old_record}\n"),
        )
        .unwrap();
        let attempts = [
            serde_json::json!({"action_id":"same", "pid":99, "action":"kill", "status":"precheck_blocked", "blocked_checks":["active_writer"]}),
            serde_json::json!({"action_id":"same", "pid":99, "action":"kill", "status":"success", "executed_at":"2026-01-01T00:10:00Z"}),
            serde_json::json!({"action_id":"same", "pid":99, "status":"already_completed"}),
        ];
        let journal = attempts
            .iter()
            .map(|v| format!("{v}\n"))
            .collect::<String>();
        let path = store
            .open(&newer)
            .unwrap()
            .dir
            .join("action/outcomes.jsonl");
        fs::write(&path, &journal).unwrap();

        let output = pt_core_fast()
            .args(["query", "actions", "--limit", "2"])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        let history: Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(history["total_count"], 4);
        assert_eq!(history["returned_count"], 2);
        assert_eq!(history["truncated"], true);
        assert_eq!(history["actions"][0]["session_id"], newer.0);
        assert_eq!(history["actions"][0]["journal_line"], 3);
        assert_eq!(history["actions"][0]["outcome"], attempts[2]);
        assert_eq!(history["actions"][1]["outcome"], attempts[1]);

        let output = pt_core_fast()
            .args(["query", "actions", "--session", &older.0])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        let scoped: Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(scoped["sessions_examined"], 1);
        assert_eq!(scoped["total_count"], 1);
        assert_eq!(scoped["actions"][0]["outcome"], old_record);

        let output = pt_core_fast()
            .args([
                "--format",
                "jsonl",
                "query",
                "actions",
                "--session",
                &newer.0,
            ])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        let records: Vec<Value> = String::from_utf8(output)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(records.len(), 4);
        assert_eq!(records[2]["outcome"], attempts[0]);
        assert_eq!(records[3]["type"], "summary");
        assert_eq!(records[3]["total_count"], 3);
        assert_eq!(
            fs::read_to_string(path).unwrap(),
            journal,
            "queries are read-only"
        );
    });
}

#[test]
fn query_actions_rejects_missing_invalid_and_corrupt_history() {
    with_temp_data_dir(|dir| {
        pt_core_fast()
            .args(["query", "actions", "--session", "../../etc"])
            .assert()
            .code(ExitCode::ArgsError.as_i32());
        pt_core_fast()
            .args(["query", "actions", "--session", &SessionId::new().0])
            .assert()
            .code(ExitCode::SessionError.as_i32());
        for limit in ["0", "10001"] {
            pt_core_fast()
                .args(["query", "actions", "--limit", limit])
                .assert()
                .code(ExitCode::ArgsError.as_i32());
        }
        let id = create_session_with_candidates(dir, &[], "2026-01-01T00:00:00Z");
        let path = SessionStore::from_env()
            .unwrap()
            .open(&id)
            .unwrap()
            .dir
            .join("action/outcomes.jsonl");
        let valid = r#"{"action_id":"a","pid":123,"status":"failed","error":"denied"}"#;
        for bad in ["{", r#"{"pid":123,"status":"success"}"#] {
            let journal = format!("{valid}\n{bad}\n");
            fs::write(&path, &journal).unwrap();
            pt_core_fast()
                .args(["query", "actions", "--limit", "1"])
                .assert()
                .code(ExitCode::IoError.as_i32())
                .stdout("")
                .stderr(predicates::str::contains("journal line 2"));
            assert_eq!(fs::read_to_string(&path).unwrap(), journal);
        }
        fs::write(&path, " ".repeat(1024 * 1024 + 1)).unwrap();
        pt_core_fast()
            .args(["query", "actions"])
            .assert()
            .code(ExitCode::IoError.as_i32())
            .stderr(predicates::str::contains("exceeds 1 MiB"));

        let manifest_path = path
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("manifest.json");
        let mut manifest = fs::read_to_string(&manifest_path).unwrap();
        manifest.push_str(&" ".repeat(1024 * 1024));
        manifest.push_str("invalid trailing data");
        fs::write(&manifest_path, manifest).unwrap();
        pt_core_fast()
            .args(["query", "actions", "--session", &id.0])
            .assert()
            .code(ExitCode::IoError.as_i32())
            .stderr(predicates::str::contains("session manifest exceeds 1 MiB"));
    });
}

#[cfg(unix)]
#[test]
fn query_actions_refuses_symlinked_journals() {
    with_temp_data_dir(|dir| {
        let id = create_session_with_candidates(dir, &[], "2026-01-01T00:00:00Z");
        let path = SessionStore::from_env()
            .unwrap()
            .open(&id)
            .unwrap()
            .dir
            .join("action/outcomes.jsonl");
        std::os::unix::fs::symlink("/dev/zero", &path).unwrap();
        pt_core_fast()
            .timeout(Duration::from_secs(5))
            .args(["query", "actions", "--session", &id.0])
            .assert()
            .code(ExitCode::IoError.as_i32())
            .stdout("");
    });
}

#[cfg(unix)]
#[test]
fn query_actions_refuses_fifo_journals_without_waiting_for_a_writer() {
    use std::os::unix::ffi::OsStrExt;
    with_temp_data_dir(|dir| {
        let id = create_session_with_candidates(dir, &[], "2026-01-01T00:00:00Z");
        let path = SessionStore::from_env()
            .unwrap()
            .open(&id)
            .unwrap()
            .dir
            .join("action/outcomes.jsonl");
        let name = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: name is a valid, NUL-terminated path inside this owned fixture.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        pt_core_fast()
            .timeout(Duration::from_secs(5))
            .args(["query", "actions", "--session", &id.0])
            .assert()
            .code(ExitCode::IoError.as_i32())
            .stdout("")
            .stderr(predicates::str::contains("expected a regular history file"));
    });
}

/// Every stub command reports `"status": "stub"` and exits 11 (CapabilityError),
/// never 0. `output_stub` returns that exit code and is `#[must_use]`; this runs
/// every stub this build can reach. The table is checked against the
/// `output_stub(global, "<command>", ...)` call sites in main.rs, so a new stub
/// command cannot ship without an invocation here.
#[test]
fn every_stub_command_exits_capability_error() {
    // (command, invocation, reachable in this build)
    let stubs: [(&str, &[&str], bool); 3] = [
        // Output is captured, not a terminal, so interactive `run` is a stub
        // with or without the ui feature.
        ("run", &["run"], true),
        (
            "deep-scan",
            &["deep-scan"],
            !cfg!(any(target_os = "linux", target_os = "macos")),
        ),
        ("report", &["report"], !cfg!(feature = "report")),
    ];
    let in_source: std::collections::BTreeSet<&str> = include_str!("../src/main.rs")
        .split("output_stub(")
        .skip(1)
        .filter_map(|call| {
            let rest = call.trim_start().strip_prefix("global")?.trim_start();
            let rest = rest.strip_prefix(',')?.trim_start().strip_prefix('"')?;
            rest.split('"').next()
        })
        .collect();
    let listed: std::collections::BTreeSet<&str> =
        stubs.iter().map(|(command, _, _)| *command).collect();
    assert_eq!(
        in_source, listed,
        "every output_stub command needs an invocation in this table"
    );
    for (_, args, reachable) in stubs {
        if !reachable {
            continue;
        }
        let output = pt_core_fast()
            .args(["--format", "json"])
            .args(args)
            .output()
            .expect("run stub");
        assert_eq!(output.status.code(), Some(11), "{args:?}");
        let json: Value = serde_json::from_slice(&output.stdout)
            .unwrap_or_else(|e| panic!("{args:?}: stub output not JSON ({e})"));
        assert_eq!(json["status"], "stub", "{args:?}: {json}");
    }
}

fn snapshot_tree(
    root: &std::path::Path,
) -> std::collections::BTreeMap<std::path::PathBuf, Vec<u8>> {
    fn walk(
        base: &std::path::Path,
        dir: &std::path::Path,
        out: &mut std::collections::BTreeMap<std::path::PathBuf, Vec<u8>>,
    ) {
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    walk(base, &path, out);
                } else if path.is_file() {
                    let rel = path.strip_prefix(base).unwrap().to_path_buf();
                    out.insert(rel, fs::read(&path).unwrap());
                }
            }
        }
    }
    let mut out = std::collections::BTreeMap::new();
    walk(root, root, &mut out);
    out
}

fn seed_telemetry_events(lake: &std::path::Path, session_id: &str, count: usize) {
    let recorder = pt_telemetry::recorder::TelemetryRecorder::new(
        16,
        pt_telemetry::WriterConfig::new(
            lake.to_path_buf(),
            session_id.to_string(),
            "host-test".to_string(),
        ),
    );
    for idx in 0..count {
        recorder.record_event(
            pt_telemetry::EventType::StateChange,
            (4000 + idx) as u32,
            &format!("audit event {idx}"),
        );
    }
    drop(recorder);
}

#[test]
fn query_help_shows_usable_expression_examples() {
    pt_core_fast()
        .args(["query", "--help"])
        .assert()
        .success()
        .stdout(predicates::str::contains("sessions limit=10"))
        .stdout(predicates::str::contains("actions limit=50"))
        .stdout(predicates::str::contains("telemetry.outcomes range=7d"));
}

#[test]
fn query_expr_matches_named_subcommands_and_empty_results() {
    with_temp_data_dir(|dir| {
        let s1 = create_session_with_candidates(
            dir,
            &[make_candidate(101, "abandoned", "kill", 0.9)],
            "2026-01-01T00:00:00Z",
        );
        let s2 = create_session_with_candidates(
            dir,
            &[make_candidate(202, "abandoned", "kill", 0.9)],
            "2026-01-02T00:00:00Z",
        );
        let store = SessionStore::from_env().unwrap();
        for (id, ts, state, label) in [
            (
                &s1,
                "2026-01-01T00:00:00Z",
                pt_core::session::SessionState::Completed,
                Some("alpha"),
            ),
            (
                &s2,
                "2026-01-02T00:00:00Z",
                pt_core::session::SessionState::Planned,
                Some("beta"),
            ),
        ] {
            let handle = store.open(id).unwrap();
            let mut manifest = handle.read_manifest().unwrap();
            manifest.timing.created_at = ts.to_string();
            manifest.state = state;
            manifest.label = label.map(str::to_string);
            handle.write_manifest(&manifest).unwrap();
        }

        let s1_outcome = serde_json::json!({"action_id":"a1","pid":101,"action":"kill","status":"failed","error":"eperm"});
        let s2_outcomes = [
            serde_json::json!({"action_id":"a2","pid":202,"action":"kill","status":"precheck_blocked"}),
            serde_json::json!({"action_id":"a3","pid":202,"action":"kill","status":"success"}),
        ];
        fs::write(
            store.open(&s1).unwrap().dir.join("action/outcomes.jsonl"),
            format!("{s1_outcome}\n"),
        )
        .unwrap();
        fs::write(
            store.open(&s2).unwrap().dir.join("action/outcomes.jsonl"),
            s2_outcomes
                .iter()
                .map(|v| format!("{v}\n"))
                .collect::<String>(),
        )
        .unwrap();

        let telemetry_root = dir.path().join("telemetry");
        seed_telemetry_events(&telemetry_root, &s1.0, 1);
        seed_telemetry_events(&telemetry_root, &s2.0, 2);

        // 1. Sessions parity with `query sessions --limit 10`
        let named_sessions: Value = serde_json::from_slice(
            &pt_core_fast()
                .args(["--format", "json", "query", "sessions", "--limit", "10"])
                .assert()
                .success()
                .get_output()
                .stdout,
        )
        .unwrap();
        let expr_sessions: Value = serde_json::from_slice(
            &pt_core_fast()
                .args(["--format", "json", "query", "sessions limit=10"])
                .assert()
                .success()
                .get_output()
                .stdout,
        )
        .unwrap();
        assert_eq!(expr_sessions["sessions"], named_sessions["sessions"]);
        assert_eq!(expr_sessions["total_count"], named_sessions["total_count"]);
        assert_eq!(
            expr_sessions["returned_count"],
            named_sessions["returned_count"]
        );
        assert_eq!(expr_sessions["complete"], true);
        assert_eq!(expr_sessions["interrupted"], false);
        assert_eq!(expr_sessions["sessions"][0]["session_id"], s2.0);
        assert_eq!(expr_sessions["sessions"][1]["session_id"], s1.0);

        // Filtered session match & empty session match
        let filtered_sessions: Value = serde_json::from_slice(
            &pt_core_fast()
                .args([
                    "--format",
                    "json",
                    "query",
                    "sessions state=completed label=alpha limit=10",
                ])
                .assert()
                .success()
                .get_output()
                .stdout,
        )
        .unwrap();
        assert_eq!(filtered_sessions["total_count"], 1);
        assert_eq!(filtered_sessions["sessions"][0]["session_id"], s1.0);

        let empty_sessions: Value = serde_json::from_slice(
            &pt_core_fast()
                .args([
                    "--format",
                    "json",
                    "query",
                    "sessions state=archived limit=10",
                ])
                .assert()
                .success()
                .get_output()
                .stdout,
        )
        .unwrap();
        assert_eq!(empty_sessions["status"], "ok");
        assert_eq!(empty_sessions["complete"], true);
        assert_eq!(empty_sessions["interrupted"], false);
        assert_eq!(empty_sessions["total_count"], 0);
        assert_eq!(empty_sessions["sessions"], serde_json::json!([]));

        // 2. Actions parity with `query actions --limit 10` and `--session`
        let named_actions: Value = serde_json::from_slice(
            &pt_core_fast()
                .args(["--format", "json", "query", "actions", "--limit", "10"])
                .assert()
                .success()
                .get_output()
                .stdout,
        )
        .unwrap();
        let expr_actions: Value = serde_json::from_slice(
            &pt_core_fast()
                .args(["--format", "json", "query", "actions limit=10"])
                .assert()
                .success()
                .get_output()
                .stdout,
        )
        .unwrap();
        assert_eq!(expr_actions["actions"], named_actions["actions"]);
        assert_eq!(expr_actions["total_count"], named_actions["total_count"]);
        assert_eq!(
            expr_actions["returned_count"],
            named_actions["returned_count"]
        );

        let named_scoped: Value = serde_json::from_slice(
            &pt_core_fast()
                .args([
                    "--format",
                    "json",
                    "query",
                    "actions",
                    "--session",
                    &s2.0,
                    "--limit",
                    "10",
                ])
                .assert()
                .success()
                .get_output()
                .stdout,
        )
        .unwrap();
        let expr_scoped: Value = serde_json::from_slice(
            &pt_core_fast()
                .args([
                    "--format",
                    "json",
                    "query",
                    &format!("actions session={} limit=10", s2.0),
                ])
                .assert()
                .success()
                .get_output()
                .stdout,
        )
        .unwrap();
        assert_eq!(expr_scoped["actions"], named_scoped["actions"]);
        assert_eq!(expr_scoped["total_count"], named_scoped["total_count"]);

        let empty_actions: Value = serde_json::from_slice(
            &pt_core_fast()
                .args(["--format", "json", "query", "actions pid=999999 limit=10"])
                .assert()
                .success()
                .get_output()
                .stdout,
        )
        .unwrap();
        assert_eq!(empty_actions["status"], "ok");
        assert_eq!(empty_actions["complete"], true);
        assert_eq!(empty_actions["interrupted"], false);
        assert_eq!(empty_actions["total_count"], 0);
        assert_eq!(empty_actions["actions"], serde_json::json!([]));

        // 3. Telemetry parity with `query telemetry --table audit --range 24h --limit 10`
        let named_telem: Value = serde_json::from_slice(
            &pt_core_fast()
                .args([
                    "--format",
                    "json",
                    "query",
                    "telemetry",
                    "--table",
                    "audit",
                    "--range",
                    "24h",
                    "--limit",
                    "10",
                ])
                .assert()
                .success()
                .get_output()
                .stdout,
        )
        .unwrap();
        let expr_telem: Value = serde_json::from_slice(
            &pt_core_fast()
                .args([
                    "--format",
                    "json",
                    "query",
                    "telemetry.audit range=24h limit=10",
                ])
                .assert()
                .success()
                .get_output()
                .stdout,
        )
        .unwrap();
        assert_eq!(expr_telem["rows"], named_telem["rows"]);
        assert_eq!(
            expr_telem["summary"]["rows_matched"],
            named_telem["summary"]["rows_matched"]
        );
        assert_eq!(expr_telem["returned_count"], 3);
        assert_eq!(expr_telem["complete"], true);
        assert_eq!(expr_telem["interrupted"], false);

        let empty_telem: Value = serde_json::from_slice(
            &pt_core_fast()
                .args([
                    "--format",
                    "json",
                    "query",
                    "telemetry table=audit session=does-not-exist range=24h",
                ])
                .assert()
                .success()
                .get_output()
                .stdout,
        )
        .unwrap();
        assert_eq!(empty_telem["status"], "ok");
        assert_eq!(empty_telem["complete"], true);
        assert_eq!(empty_telem["interrupted"], false);
        assert_eq!(empty_telem["rows"], serde_json::json!([]));
        assert_eq!(empty_telem["summary"]["rows_matched"], 0);
    });
}

#[test]
fn query_expr_rejects_invalid_syntax_unknown_fields_and_read_only_violations_without_mutation() {
    with_temp_data_dir(|dir| {
        let s1 = create_session_with_candidates(
            dir,
            &[make_candidate(303, "abandoned", "kill", 0.95)],
            "2026-01-01T00:00:00Z",
        );
        let store = SessionStore::from_env().unwrap();
        fs::write(
            store.open(&s1).unwrap().dir.join("action/outcomes.jsonl"),
            "{\"action_id\":\"keep\",\"pid\":303,\"status\":\"success\"}\n",
        )
        .unwrap();
        seed_telemetry_events(&dir.path().join("telemetry"), &s1.0, 1);

        let before = snapshot_tree(dir.path());

        let cases = [
            ("sessions badtoken", "invalid_syntax"),
            ("SELECT * FROM sessions", "invalid_syntax"),
            ("sessions label=\"unclosed", "invalid_syntax"),
            ("sessions limit=0", "invalid_value"),
            ("sessions limit=10001", "invalid_value"),
            ("sessions unknown_field=1", "unknown_field"),
            ("actions bogus_field=abc", "unknown_field"),
            ("telemetry.audit missing_field=1", "unknown_field"),
            ("unknown_source limit=5", "unknown_source"),
            ("delete sessions", "read_only_violation"),
            ("drop actions", "read_only_violation"),
            ("kill pid=303", "read_only_violation"),
            ("sessions cleanup=1d", "read_only_violation"),
            ("actions; drop sessions", "read_only_violation"),
            ("telemetry output=/tmp/out.json", "read_only_violation"),
        ];

        for (expr, expected_code) in cases {
            let output = pt_core_fast()
                .args(["--format", "json", "query", expr])
                .assert()
                .code(ExitCode::ArgsError.as_i32())
                .get_output()
                .stdout
                .clone();
            let json: Value = serde_json::from_slice(&output)
                .unwrap_or_else(|e| panic!("expected JSON error for {expr:?}: {e}"));
            assert_eq!(json["status"], "error", "{expr:?}: {json}");
            assert_eq!(json["error_code"], expected_code, "{expr:?}: {json}");
            assert_eq!(json["exit_code"], ExitCode::ArgsError.as_i32());
            assert_eq!(json["code_name"], "ERR_ARGS");
        }

        let after = snapshot_tree(dir.path());
        assert_eq!(
            after, before,
            "rejected queries must never mutate the store"
        );
    });
}

#[test]
fn query_expr_truncation_and_interrupted_query_distinguished_from_zero_matches() {
    with_temp_data_dir(|dir| {
        let s1 = create_session_with_candidates(dir, &[], "2026-01-01T00:00:00Z");
        let s2 = create_session_with_candidates(dir, &[], "2026-01-02T00:00:00Z");
        let s3 = create_session_with_candidates(dir, &[], "2026-01-03T00:00:00Z");
        let store = SessionStore::from_env().unwrap();
        for (id, ts) in [
            (&s1, "2026-01-01T00:00:00Z"),
            (&s2, "2026-01-02T00:00:00Z"),
            (&s3, "2026-01-03T00:00:00Z"),
        ] {
            let handle = store.open(id).unwrap();
            let mut manifest = handle.read_manifest().unwrap();
            manifest.timing.created_at = ts.to_string();
            handle.write_manifest(&manifest).unwrap();
        }
        fs::write(
            store.open(&s3).unwrap().dir.join("action/outcomes.jsonl"),
            concat!(
                "{\"action_id\":\"1\",\"pid\":10,\"status\":\"success\"}\n",
                "{\"action_id\":\"2\",\"pid\":11,\"status\":\"success\"}\n",
                "{\"action_id\":\"3\",\"pid\":12,\"status\":\"failed\"}\n",
            ),
        )
        .unwrap();
        let telemetry_root = dir.path().join("telemetry");
        seed_telemetry_events(&telemetry_root, &s3.0, 3);

        // 1. Truncation parity across sessions, actions, telemetry
        let trunc_sessions: Value = serde_json::from_slice(
            &pt_core_fast()
                .args(["--format", "json", "query", "sessions limit=1"])
                .assert()
                .success()
                .get_output()
                .stdout,
        )
        .unwrap();
        assert_eq!(trunc_sessions["status"], "ok");
        assert_eq!(trunc_sessions["complete"], true);
        assert_eq!(trunc_sessions["interrupted"], false);
        assert_eq!(trunc_sessions["truncated"], true);
        assert_eq!(trunc_sessions["total_count"], 3);
        assert_eq!(trunc_sessions["returned_count"], 1);
        assert_eq!(trunc_sessions["sessions"][0]["session_id"], s3.0);

        let trunc_actions: Value = serde_json::from_slice(
            &pt_core_fast()
                .args(["--format", "json", "query", "actions limit=2"])
                .assert()
                .success()
                .get_output()
                .stdout,
        )
        .unwrap();
        assert_eq!(trunc_actions["status"], "ok");
        assert_eq!(trunc_actions["complete"], true);
        assert_eq!(trunc_actions["interrupted"], false);
        assert_eq!(trunc_actions["truncated"], true);
        assert_eq!(trunc_actions["total_count"], 3);
        assert_eq!(trunc_actions["returned_count"], 2);

        let trunc_telem: Value = serde_json::from_slice(
            &pt_core_fast()
                .args([
                    "--format",
                    "json",
                    "query",
                    "telemetry.audit range=24h limit=1",
                ])
                .assert()
                .success()
                .get_output()
                .stdout,
        )
        .unwrap();
        assert_eq!(trunc_telem["status"], "ok");
        assert_eq!(trunc_telem["complete"], true);
        assert_eq!(trunc_telem["interrupted"], false);
        assert_eq!(trunc_telem["truncated"], true);
        assert_eq!(trunc_telem["summary"]["rows_matched"], 3);
        assert_eq!(trunc_telem["returned_count"], 1);

        // 2. Cooperative interruption & work-cap bounds directly against real store
        let cancel = std::sync::atomic::AtomicBool::new(true);
        let interrupted_sessions = store
            .query_sessions_bounded(
                &pt_core::session::SessionQueryFilter::default(),
                10,
                100,
                &cancel,
            )
            .unwrap();
        assert!(interrupted_sessions.interrupted);
        assert!(interrupted_sessions.truncated);

        let interrupted_actions = store
            .action_history_bounded(
                &pt_core::session::ActionHistoryFilter::default(),
                10,
                100,
                &cancel,
            )
            .unwrap();
        assert!(interrupted_actions.interrupted);
        assert!(interrupted_actions.history.truncated);

        let interrupted_telem = pt_telemetry::query::query_rows_bounded(
            &telemetry_root,
            &pt_telemetry::query::QueryOptions::new(pt_telemetry::TableName::Audit),
            10,
            pt_telemetry::query::QueryWorkCaps::default(),
            &cancel,
        )
        .unwrap();
        assert!(interrupted_telem.interrupted);
        assert!(interrupted_telem.truncated);

        // Work cap distinguishes bounded truncation cleanly
        let no_cancel = std::sync::atomic::AtomicBool::new(false);
        let capped_sessions = store
            .query_sessions_bounded(
                &pt_core::session::SessionQueryFilter::default(),
                10,
                1,
                &no_cancel,
            )
            .unwrap();
        assert!(capped_sessions.work_cap_reached);
        assert!(capped_sessions.truncated);
        assert!(!capped_sessions.interrupted);

        // 3. Real POSIX SIGINT delivery into real pt-core binary against populated store
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            let bin = assert_cmd::cargo::cargo_bin!("pt-core");
            for expr in [
                "sessions limit=10",
                "actions limit=10",
                "telemetry.audit range=24h limit=10",
            ] {
                let mut cmd = std::process::Command::new(bin);
                cmd.env("PROCESS_TRIAGE_DATA", dir.path())
                    .env("PT_SKIP_GLOBAL_LOCK", "1")
                    .args(["--format", "json", "query", expr]);
                // SAFETY: Block and raise SIGINT right before execve so the
                // pending signal is preserved across exec and delivered when
                // QuerySignalGuard unmasks SIGINT during real query execution.
                unsafe {
                    cmd.pre_exec(|| {
                        let mut set: libc::sigset_t = std::mem::zeroed();
                        libc::sigemptyset(&mut set);
                        libc::sigaddset(&mut set, libc::SIGINT);
                        if libc::sigprocmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()) != 0 {
                            return Err(std::io::Error::last_os_error());
                        }
                        if libc::raise(libc::SIGINT) != 0 {
                            return Err(std::io::Error::last_os_error());
                        }
                        Ok(())
                    });
                }
                let output = cmd.output().expect("spawn interrupted pt-core");
                assert_eq!(
                    output.status.code(),
                    Some(ExitCode::Interrupted.as_i32()),
                    "expected ExitCode::Interrupted (6) for {expr:?}, stderr={}",
                    String::from_utf8_lossy(&output.stderr)
                );
                let json: Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
                    panic!(
                        "expected JSON interrupted envelope for {expr:?}: {e}, stdout={}",
                        String::from_utf8_lossy(&output.stdout)
                    )
                });
                assert_eq!(json["status"], "interrupted", "{expr:?}: {json}");
                assert_eq!(json["complete"], false, "{expr:?}: {json}");
                assert_eq!(json["interrupted"], true, "{expr:?}: {json}");
                assert_eq!(json["truncated"], true, "{expr:?}: {json}");
                assert_eq!(json["error_code"], "ERR_INTERRUPTED", "{expr:?}: {json}");
            }
        }
    });
}

#[test]
fn query_telemetry_empty_lake_is_read_only() {
    let temp = tempfile::tempdir().unwrap();
    let missing = temp.path().join("missing-telemetry");
    let output = pt_core_fast()
        .args(["--format", "json", "query", "telemetry", "--telemetry-dir"])
        .arg(&missing)
        .assert()
        .code(0)
        .get_output()
        .stdout
        .clone();
    let result: Value = serde_json::from_slice(&output).unwrap();
    assert!(result["rows"].as_array().unwrap().is_empty());
    assert_eq!(result["summary"]["rows_scanned"], 0);
    assert!(!missing.exists(), "queries must not create storage");
}
