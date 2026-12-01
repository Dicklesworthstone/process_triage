//! The learning loop end to end: `agent label` records a human verdict for a live
//! process's command pattern, and the next `agent plan` / `agent explain --live` use it
//! as the prior.

#![cfg(unix)]

use assert_cmd::cargo::cargo_bin_cmd;
use pt_common::SessionId;
use pt_core::session::{SessionManifest, SessionMode, SessionStore};
use serde_json::Value;
use std::path::Path;
use std::process::{Child, Command as ProcessCommand};
use std::time::Duration;
use tempfile::TempDir;

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn pt_core(config_dir: &Path, data_dir: &Path) -> assert_cmd::Command {
    let mut cmd = cargo_bin_cmd!("pt-core");
    // Full-host plans (--min-age 0, every process) took ~150 s on a build host at
    // load 350; the timeout only guards against hangs.
    cmd.timeout(Duration::from_secs(600))
        .env("PT_SKIP_GLOBAL_LOCK", "1")
        .env("PROCESS_TRIAGE_CONFIG", config_dir)
        .env("PROCESS_TRIAGE_DATA", data_dir)
        .env("PROCESS_TRIAGE_RETENTION", "off");
    cmd
}

/// The plan candidate for `pid` (plan run with every process eligible).
fn plan_candidate(config_dir: &Path, data_dir: &Path, pid: u32) -> Value {
    let out = pt_core(config_dir, data_dir)
        .args([
            "--format",
            "json",
            "agent",
            "plan",
            "--min-age",
            "0",
            "--min-posterior",
            "0",
            "--max-candidates",
            "100000",
        ])
        .output()
        .expect("run agent plan");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let json: Value = serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!(
            "plan output not JSON ({e}): {stdout}\nstderr: {}",
            String::from_utf8_lossy(&out.stderr)
        )
    });
    json["candidates"]
        .as_array()
        .expect("candidates array")
        .iter()
        .find(|c| c["pid"].as_u64() == Some(u64::from(pid)))
        .cloned()
        .unwrap_or_else(|| panic!("pid {pid} not among plan candidates"))
}

#[test]
fn human_kill_labels_raise_the_plan_prior_for_that_pattern() {
    let config_dir = TempDir::new().expect("config dir");
    let data_dir = TempDir::new().expect("data dir");
    let child = ProcessCommand::new("sleep")
        .arg("613")
        .spawn()
        .expect("spawn sleep");
    let guard = ChildGuard(child);
    let pid = guard.0.id();

    let before = plan_candidate(config_dir.path(), data_dir.path(), pid);
    assert!(
        before["inference"]["learned_prior"].is_null(),
        "no decisions yet: {before}"
    );

    for _ in 0..3 {
        let out = pt_core(config_dir.path(), data_dir.path())
            .args(["--format", "json", "agent", "label", "--pid"])
            .arg(pid.to_string())
            .arg("--kill")
            .output()
            .expect("run agent label");
        assert!(
            out.status.success(),
            "label failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let receipt: Value = serde_json::from_slice(&out.stdout).expect("label receipt");
        assert_eq!(receipt["command"], "agent label");
        assert_eq!(receipt["pid"], pid);
        assert_eq!(receipt["start_id"], before["start_id"]);
        assert_eq!(receipt["uid"], before["uid"]);
        assert!(receipt["session_id"].is_null());
        assert!(receipt["recorded_source"].is_null());
    }
    let store: Value = serde_json::from_str(
        &std::fs::read_to_string(config_dir.path().join("decisions.json")).expect("store"),
    )
    .expect("store is JSON");
    let keys = pt_core::decision::decision_store::DecisionStore::pattern_keys("sleep", "sleep 613");
    assert!(!keys.is_empty());
    for key in keys {
        assert_eq!(store[&key]["kill"], 1);
        assert_eq!(store[&key]["spare"], 0);
    }

    let after = plan_candidate(config_dir.path(), data_dir.path(), pid);
    let learned = &after["inference"]["learned_prior"];
    assert_eq!(learned["kill"], 1, "learned prior in plan: {after}");
    let p_before = before["posterior"]["abandoned"].as_f64().unwrap()
        + before["posterior"]["zombie"].as_f64().unwrap();
    let p_after = after["posterior"]["abandoned"].as_f64().unwrap()
        + after["posterior"]["zombie"].as_f64().unwrap();
    assert!(
        p_after > p_before,
        "human kills must raise P(abandoned): before {p_before}, after {p_after}"
    );
}

fn explain(config_dir: &Path, data_dir: &Path, pid: u32) -> Value {
    // Explicitly request a new observation after each human verdict.
    let session = SessionId::new();
    SessionStore::at_data_dir(data_dir)
        .create(&SessionManifest::new(
            &session,
            None,
            SessionMode::RobotPlan,
            None,
        ))
        .expect("create session");
    let out = pt_core(config_dir, data_dir)
        .args([
            "--format",
            "json",
            "agent",
            "explain",
            "--live",
            "--session",
        ])
        .arg(&session.0)
        .arg("--pids")
        .arg(pid.to_string())
        .output()
        .expect("run agent explain");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let json: Value = serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!(
            "explain output not JSON ({e}): {stdout}\nstderr: {}",
            String::from_utf8_lossy(&out.stderr)
        )
    });
    json["explanations"][0].clone()
}

#[test]
fn replayed_process_spares_move_explain_once_and_a_correction_replaces_the_vote() {
    let config_dir = TempDir::new().expect("config dir");
    let data_dir = TempDir::new().expect("data dir");
    let child = ProcessCommand::new("sleep")
        .arg("617")
        .spawn()
        .expect("spawn sleep");
    let guard = ChildGuard(child);
    let pid = guard.0.id();

    let before = explain(config_dir.path(), data_dir.path(), pid);
    assert!(before["learned_prior"].is_null(), "{before}");

    for _ in 0..2 {
        pt_core(config_dir.path(), data_dir.path())
            .args(["agent", "label", "--pid"])
            .arg(pid.to_string())
            .arg("--spare")
            .assert()
            .success();
    }

    let after = explain(config_dir.path(), data_dir.path(), pid);
    let learned = &after["learned_prior"];
    assert_eq!(
        learned["spare"], 1,
        "explain shows the learned term: {after}"
    );
    let useful = |e: &Value| {
        e["posterior"]["useful"].as_f64().unwrap() + e["posterior"]["useful_bad"].as_f64().unwrap()
    };
    assert!(
        useful(&after) > useful(&before),
        "spares must raise P(useful): before {}, after {}",
        useful(&before),
        useful(&after)
    );

    let corrected = pt_core(config_dir.path(), data_dir.path())
        .args([
            "--format",
            "json",
            "agent",
            "label",
            "--pid",
            &pid.to_string(),
            "--kill",
        ])
        .output()
        .expect("correct spare");
    assert!(corrected.status.success(), "{corrected:?}");
    let receipt: Value = serde_json::from_slice(&corrected.stdout).unwrap();
    assert_eq!(receipt["learned_prior"]["kill"], 1);
    assert_eq!(receipt["learned_prior"]["spare"], 0);
}

#[test]
fn label_rejects_missing_verdict_and_target() {
    let config_dir = TempDir::new().expect("config dir");
    let data_dir = TempDir::new().expect("data dir");
    pt_core(config_dir.path(), data_dir.path())
        .args(["agent", "label", "--cmd", "sleep 5"])
        .assert()
        .code(10);
    pt_core(config_dir.path(), data_dir.path())
        .args(["agent", "label", "--kill"])
        .assert()
        .code(10);
    assert!(!config_dir.path().join("decisions.json").exists());
}

#[test]
fn command_labels_require_agreement_before_generalizing_to_an_unseen_script() {
    let config_dir = TempDir::new().expect("config dir");
    let data_dir = TempDir::new().expect("data dir");
    let label = |cmd: &str, verdict: &str| {
        pt_core(config_dir.path(), data_dir.path())
            .args(["agent", "label", "--cmd", cmd, verdict])
            .assert()
            .success();
    };
    for _ in 0..3 {
        label("node /srv/abandoned.js", "--kill");
    }
    label("node /srv/useful.js", "--spare");

    let global = pt_core::config::Priors::default();
    let learned = || {
        pt_core::decision::decision_store::DecisionStore::load(config_dir.path())
            .expect("load label output")
            .learned_prior("node", "node /srv/unseen.js", &global)
    };
    assert!(
        learned().is_none(),
        "conflicting scripts must not become a broad kill habit"
    );
    // A revised human decision first ties the second source, then changes its
    // direction; only the latter supplies a second concordant source.
    label("node /srv/useful.js", "--kill");
    assert!(learned().is_none());
    label("node /srv/useful.js", "--kill");
    let learned = learned().expect("two agreeing scripts can generalize");
    assert_eq!(learned.specificity, "broad");
    assert!((learned.effective_sample_count - 6.0).abs() < 0.01);
}

#[test]
fn command_labels_require_agreement_before_standard_transfer_reaches_live_explain() {
    let config = TempDir::new().expect("config directory");
    let data = TempDir::new().expect("data directory");
    let mut live = ChildGuard(
        ProcessCommand::new("sleep")
            .arg("847")
            .spawn()
            .expect("spawn an unlabeled sleep invocation"),
    );
    let label = |command: &str, verdict: &str| {
        pt_core(config.path(), data.path())
            .args(["agent", "label", "--cmd", command, verdict])
            .assert()
            .success();
    };
    // A native command's standard key omits these operands. Repeating one
    // verdict does not establish that a different invocation should inherit it.
    for _ in 0..3 {
        label("sleep 843", "--kill");
    }
    let unrelated = explain(config.path(), data.path(), live.0.id());
    assert!(unrelated["posterior"].is_object(), "{unrelated}");
    assert!(unrelated["learned_prior"].is_null(), "{unrelated}");

    label("sleep 845", "--spare");
    let conflicting = explain(config.path(), data.path(), live.0.id());
    assert!(conflicting["learned_prior"].is_null(), "{conflicting}");

    label("sleep 845", "--kill");
    label("sleep 845", "--kill");
    let generalized = explain(config.path(), data.path(), live.0.id());
    assert_eq!(
        generalized["learned_prior"]["specificity"], "standard",
        "{generalized}"
    );
    assert_eq!(generalized["learned_prior"]["kill"], 5);
    assert_eq!(generalized["learned_prior"]["spare"], 1);

    pt_core(config.path(), data.path())
        .args(["agent", "label", "--pid"])
        .arg(live.0.id().to_string())
        .arg("--spare")
        .assert()
        .success();
    let explicit = explain(config.path(), data.path(), live.0.id());
    assert_eq!(explicit["learned_prior"]["specificity"], "exact");
    assert_eq!(explicit["learned_prior"]["kill"], 0);
    assert_eq!(explicit["learned_prior"]["spare"], 1);
    assert!(live.0.try_wait().unwrap().is_none(), "labels never act");
}

#[test]
fn explicit_live_labels_calibrate_prior_shadow_predictions_once() {
    let config_dir = TempDir::new().expect("config dir");
    let data_dir = TempDir::new().expect("data dir");
    // Observe only owned children, including when CI runs inside a root-owned
    // service cgroup. This read-only scenario never applies an action.
    let mut policy = pt_core::config::Policy::default();
    policy.guardrails.builtin_protection = false;
    policy.guardrails.protected_users.clear();
    std::fs::write(
        config_dir.path().join("policy.json"),
        serde_json::to_vec_pretty(&policy).unwrap(),
    )
    .unwrap();
    let kill_target = ChildGuard(ProcessCommand::new("sleep").arg("619").spawn().unwrap());
    let spare_target = ChildGuard(ProcessCommand::new("sleep").arg("623").spawn().unwrap());
    let pids = format!("{},{}", kill_target.0.id(), spare_target.0.id());
    let plan = || {
        let output = pt_core(config_dir.path(), data_dir.path())
            .args([
                "--shadow",
                "--format",
                "json",
                "agent",
                "plan",
                "--pids",
                &pids,
                "--min-age",
                "0",
                "--min-posterior",
                "0",
                "--window-ms",
                "0",
            ])
            .output()
            .expect("record real shadow predictions");
        assert!(
            matches!(output.status.code(), Some(0 | 1)),
            "shadow plan failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["summary"]["shadow_observations_recorded"], 2);
    };
    plan();

    // Repeating a label may teach the pattern again, but cannot turn a single
    // shadow prediction into multiple independent calibration samples.
    for (pid, verdict) in [
        (kill_target.0.id(), "--kill"),
        (spare_target.0.id(), "--spare"),
        (kill_target.0.id(), "--kill"),
    ] {
        let output = pt_core(config_dir.path(), data_dir.path())
            .args(["--format", "jsonl", "agent", "label", "--pid"])
            .arg(pid.to_string())
            .arg(verdict)
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        let response: Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(
            String::from_utf8_lossy(&output).lines().count(),
            1,
            "JSONL must contain exactly one record per line"
        );
        assert_eq!(response["shadow_label"]["recorded"], true);
        assert!(response["shadow_label"]["identity_hash"].is_string());
    }
    let report = || {
        let output = pt_core(config_dir.path(), data_dir.path())
            .args(["--format", "json", "shadow", "report"])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        serde_json::from_slice::<Value>(&output).unwrap()
    };
    let labeled = report();
    assert_eq!(labeled["total_predictions"], 2, "{labeled}");
    assert_eq!(labeled["resolved_predictions"], 2, "{labeled}");
    assert_eq!(labeled["positive_labels"], 1, "{labeled}");
    assert_eq!(labeled["negative_labels"], 1, "{labeled}");
    assert!(
        labeled["metrics"].is_null(),
        "insufficient labels: {labeled}"
    );
    let text_report = pt_core(config_dir.path(), data_dir.path())
        .args(["--format", "md", "shadow", "report"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let text_report = String::from_utf8(text_report).unwrap();
    assert!(text_report.contains("Positive labels: 1; negative labels: 1"));
    assert!(!text_report.contains("Brier"));

    // Predictions made with the learned prior are new, unlabeled observations.
    plan();
    let later = report();
    assert_eq!(later["resolved_predictions"], 2, "{later}");
    assert_eq!(later["pending_predictions"], 2, "{later}");
    assert_eq!(later["positive_labels"], 1, "{later}");
    assert_eq!(later["negative_labels"], 1, "{later}");

    pt_core(config_dir.path(), data_dir.path())
        .args(["agent", "label", "--pid"])
        .arg(kill_target.0.id().to_string())
        .arg("--kill")
        .assert()
        .success();
    let output = pt_core(config_dir.path(), data_dir.path())
        .args(["--format", "json", "shadow", "report", "--limit", "2"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let limited: Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(limited["resolved_predictions"], 0, "{limited}");
    assert_eq!(limited["positive_labels"], 0, "{limited}");
    assert_eq!(limited["negative_labels"], 0, "{limited}");

    // Export's limit still limits raw records; context retention is a report
    // safeguard rather than a change to the exported observation contract.
    let output = pt_core(config_dir.path(), data_dir.path())
        .args(["--format", "json", "shadow", "export", "--limit", "1"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let exported: Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(exported.as_array().unwrap().len(), 1);
}

#[test]
fn pattern_labels_do_not_invent_shadow_process_identities() {
    let config_dir = TempDir::new().expect("config dir");
    let data_dir = TempDir::new().expect("data dir");
    let output = pt_core(config_dir.path(), data_dir.path())
        .args([
            "--format",
            "json",
            "agent",
            "label",
            "--cmd",
            "sleep 631",
            "--spare",
        ])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let response: Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(response["command"], "agent label");
    for field in ["pid", "session_id", "start_id", "uid", "recorded_source"] {
        assert!(
            response.get(field).is_some_and(Value::is_null),
            "{field}: {response}"
        );
    }
    assert_eq!(response["shadow_label"]["recorded"], false);
    assert!(response["shadow_label"]["identity_hash"].is_null());
    assert!(config_dir.path().join("decisions.json").exists());
    assert!(!data_dir.path().join("shadow").exists());
}

#[test]
fn recorded_labels_resolve_exited_process_predictions_without_live_pid_lookup() {
    let config = TempDir::new().unwrap();
    let data = TempDir::new().unwrap();
    let mut policy = pt_core::config::Policy::default();
    policy.guardrails.builtin_protection = false;
    policy.guardrails.protected_users.clear();
    std::fs::write(
        config.path().join("policy.json"),
        serde_json::to_vec_pretty(&policy).unwrap(),
    )
    .unwrap();
    let mut exited = ChildGuard(ProcessCommand::new("sleep").arg("653").spawn().unwrap());
    let mut living = ChildGuard(ProcessCommand::new("sleep").arg("659").spawn().unwrap());
    let pids = format!("{},{}", exited.0.id(), living.0.id());
    let output = pt_core(config.path(), data.path())
        .args([
            "--shadow",
            "--format",
            "json",
            "agent",
            "plan",
            "--pids",
            &pids,
            "--min-age",
            "0",
            "--min-posterior",
            "0",
            "--window-ms",
            "0",
        ])
        .output()
        .unwrap();
    assert!(matches!(output.status.code(), Some(0 | 1)), "{output:?}");
    let plan: Value = serde_json::from_slice(&output.stdout).unwrap();
    let session = plan["session_id"].as_str().unwrap();
    assert_eq!(plan["summary"]["shadow_observations_recorded"], 2);
    exited.0.kill().unwrap();
    exited.0.wait().unwrap();

    // Both verdicts refer to the immutable inventory, including the process
    // that no longer exists. Repeated feedback cannot inflate calibration N.
    for (pid, verdict) in [
        (exited.0.id(), "--kill"),
        (living.0.id(), "--spare"),
        (exited.0.id(), "--kill"),
    ] {
        let output = pt_core(config.path(), data.path())
            .args([
                "--format",
                "json",
                "agent",
                "label",
                "--session",
                session,
                "--pid",
            ])
            .arg(pid.to_string())
            .arg(verdict)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let label: Value = serde_json::from_slice(&output.stdout).unwrap();
        let candidate = plan["candidates"]
            .as_array()
            .unwrap()
            .iter()
            .find(|candidate| candidate["pid"].as_u64() == Some(u64::from(pid)))
            .unwrap();
        assert_eq!(label["command"], "agent label");
        assert_eq!(label["session_id"], session);
        assert_eq!(label["pid"], pid);
        assert_eq!(label["start_id"], candidate["start_id"]);
        assert_eq!(label["uid"], candidate["uid"]);
        assert_eq!(label["recorded_source"]["uid"], label["uid"]);
        assert_eq!(label["recorded_source"]["session_id"], session);
        assert_eq!(label["recorded_source"]["start_id"], candidate["start_id"]);
        assert_eq!(label["recorded_source"]["pid"], pid);
        assert_eq!(
            label["recorded_source"]["integrity_sha256"]
                .as_str()
                .unwrap()
                .len(),
            64
        );
        assert_eq!(
            label["shadow_label"]["reason"],
            "explicit_session_process_verdict"
        );
        assert_eq!(label["shadow_label"]["recorded"], true);
        assert!(label["learned_prior"].is_object());
        assert!(
            living.0.try_wait().unwrap().is_none(),
            "labels never execute actions"
        );
    }
    let report = pt_core(config.path(), data.path())
        .args(["--format", "json", "shadow", "report"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let report: Value = serde_json::from_slice(&report).unwrap();
    assert_eq!(report["resolved_predictions"], 2, "{report}");
    assert_eq!(report["positive_labels"], 1, "{report}");
    assert_eq!(report["negative_labels"], 1, "{report}");
    assert!(report["metrics"].is_null(), "{report}");
}

#[test]
fn recorded_labels_reject_invalid_evidence_before_any_learning_or_live_fallback() {
    use pt_core::session::snapshot_persist::{
        persist_inventory, InventoryArtifact, PersistedProcess,
    };
    use pt_core::session::SessionContext;

    let mut target = ChildGuard(ProcessCommand::new("sleep").arg("661").spawn().unwrap());
    let pid = target.0.id();
    let process = pt_core::collect::quick_scan(&pt_core::collect::QuickScanOptions {
        pids: vec![pid],
        ..Default::default()
    })
    .unwrap()
    .processes
    .into_iter()
    .find(|process| process.pid.0 == pid)
    .unwrap();

    for defect in [
        "checksum",
        "count",
        "duplicate",
        "missing_pid",
        "birth_pid",
        "zero_birth",
        "identity_quality",
        "empty_command",
        "redacted_command",
        "hashed_command",
        "foreign_host",
        "session_mismatch",
        "context_mismatch",
        "missing_inventory",
        "linked_inventory",
        "linked_scan",
        "linked_context",
        "linked_session",
    ] {
        let config = TempDir::new().unwrap();
        let data = TempDir::new().unwrap();
        let sessions = SessionStore::at_data_dir(data.path());
        let session = SessionId::new();
        let handle = sessions
            .create(&SessionManifest::new(
                &session,
                None,
                SessionMode::RobotPlan,
                None,
            ))
            .unwrap();
        let host = pt_core::logging::get_host_id();
        let mut context = SessionContext::new(&session, host.clone(), "label-test".into(), None);
        if defect == "context_mismatch" {
            context.session_id = SessionId::new().0;
        }
        handle.write_context(&context).unwrap();
        let mut record = PersistedProcess {
            pid,
            ppid: process.ppid.0,
            uid: process.uid,
            start_id: process.start_id.0.clone(),
            comm: process.comm.clone(),
            cmd: process.cmd.clone(),
            state: process.state.to_string(),
            start_time_unix: process.start_time_unix,
            elapsed_secs: process.elapsed.as_secs(),
            identity_quality: "QuickScan".into(),
        };
        match defect {
            "missing_pid" => record.pid = pid + 1,
            "birth_pid" => record.start_id = format!("recorded-boot:100:{}", pid + 1),
            "zero_birth" => record.start_id = format!("recorded-boot:0:{pid}"),
            "identity_quality" => record.identity_quality = "PidOnly".into(),
            "empty_command" => record.cmd.clear(),
            "redacted_command" => record.cmd = "sleep [REDACTED]".into(),
            "hashed_command" => record.cmd = "[HASH:test:123456]".into(),
            _ => {}
        }
        let records = if defect == "duplicate" {
            vec![record.clone(), record]
        } else {
            vec![record]
        };
        let inventory = InventoryArtifact {
            total_system_processes: 1,
            protected_filtered: 0,
            record_count: if defect == "count" { 9 } else { records.len() },
            records,
        };
        let path = persist_inventory(
            &handle,
            if defect == "session_mismatch" {
                "pt-20000101-000000-aaaa"
            } else {
                &session.0
            },
            if defect == "foreign_host" {
                "foreign-host"
            } else {
                &host
            },
            inventory,
        )
        .unwrap();
        if defect == "checksum" {
            let mut artifact: Value =
                serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            artifact["payload"]["records"][0]["cmd"] = serde_json::json!("changed command");
            std::fs::write(&path, serde_json::to_vec(&artifact).unwrap()).unwrap();
        } else if defect == "missing_inventory" {
            std::fs::rename(&path, path.with_extension("retained")).unwrap();
        } else if defect.starts_with("linked_") {
            let original = match defect {
                "linked_scan" => handle.dir.join("scan"),
                "linked_context" => handle.context_path(),
                "linked_session" => handle.dir.clone(),
                _ => path,
            };
            let retained = data.path().join(format!("retained-{defect}"));
            std::fs::rename(&original, &retained).unwrap();
            std::os::unix::fs::symlink(&retained, &original).unwrap();
        }
        let output = pt_core(config.path(), data.path())
            .args(["agent", "label", "--session", &session.0, "--pid"])
            .arg(pid.to_string())
            .arg("--kill")
            .output()
            .unwrap();
        assert!(
            !output.status.success(),
            "defect {defect} accepted: {output:?}"
        );
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("learned prior unchanged"),
            "{defect}: {output:?}"
        );
        assert!(!config.path().join("decisions.json").exists(), "{defect}");
        assert!(!data.path().join("shadow").exists(), "{defect}");
        assert!(target.0.try_wait().unwrap().is_none());
    }
}

#[test]
fn shadow_label_write_failure_does_not_train_the_prior() {
    let config_dir = TempDir::new().expect("config dir");
    let data_dir = TempDir::new().expect("data dir");
    let target = ChildGuard(ProcessCommand::new("sleep").arg("641").spawn().unwrap());
    // A regular file at the storage directory is an actual I/O failure, even
    // under root where chmod-based permission fixtures are ineffective.
    std::fs::write(data_dir.path().join("shadow"), "keep existing data").unwrap();
    let output = pt_core(config_dir.path(), data_dir.path())
        .args(["agent", "label", "--pid"])
        .arg(target.0.id().to_string())
        .arg("--kill")
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("learned prior unchanged"));
    assert!(!config_dir.path().join("decisions.json").exists());
    assert_eq!(
        std::fs::read_to_string(data_dir.path().join("shadow")).unwrap(),
        "keep existing data"
    );
}

/// GH #16/#18/#13: `signature add --prior useful` under a `PT_CONFIG_DIR` override
/// writes the signature there, and both `agent plan` and `agent explain` score the
/// matching live process with the signature's prior.
#[test]
fn signature_prior_from_config_override_reaches_plan_and_explain() {
    let config_dir = TempDir::new().expect("config dir");
    let other_config = TempDir::new().expect("other config dir");
    let data_dir = TempDir::new().expect("data dir");
    let child = ProcessCommand::new("sleep")
        .arg("619")
        .spawn()
        .expect("spawn sleep");
    let guard = ChildGuard(child);
    let pid = guard.0.id();

    // Runtime is evidence, and after clipping (TERM_CLIP_NATS) it is flat for the
    // first ~80 s, pulls P(useful) down until ~7 min (abandoned gains) and pushes it
    // back up afterwards: not monotonic. A full-host plan can take minutes on a
    // loaded host, so plan and explain would see different ages and a different
    // posterior. Default priors without the runtime term make the posterior
    // age-independent, so plan and explain must agree.
    let mut priors = pt_core::config::Priors::default();
    for class in [
        &mut priors.classes.useful,
        &mut priors.classes.useful_bad,
        &mut priors.classes.abandoned,
        &mut priors.classes.zombie,
    ] {
        class.runtime_gamma = None;
    }
    std::fs::write(
        config_dir.path().join("priors.json"),
        serde_json::to_string_pretty(&priors).expect("serialize priors"),
    )
    .expect("write priors");

    // PT_CONFIG_DIR (the --config flag's env) outranks PROCESS_TRIAGE_CONFIG.
    let out = pt_core(other_config.path(), data_dir.path())
        .env("PT_CONFIG_DIR", config_dir.path())
        .args([
            "--format",
            "json",
            "signature",
            "add",
            "sleep-619",
            "--category",
            "other",
            "--pattern",
            "^sleep$",
            "--arg-pattern",
            r"(^|\s)619$",
            "--prior",
            "useful",
        ])
        .output()
        .expect("run signature add");
    assert!(
        out.status.success(),
        "signature add failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let added: Value = serde_json::from_slice(&out.stdout).expect("add output is JSON");
    assert_eq!(added["prior"], "useful", "{added}");
    assert!(config_dir.path().join("signatures.json").exists());
    assert!(!other_config.path().join("signatures.json").exists());

    let planned = plan_candidate(config_dir.path(), data_dir.path(), pid);
    assert_eq!(planned["signature"]["name"], "sleep-619", "{planned}");
    assert_eq!(
        planned["inference"]["prior_source"], "signature",
        "{planned}"
    );

    let explained = explain(config_dir.path(), data_dir.path(), pid);
    assert_eq!(explained["signature"]["name"], "sleep-619", "{explained}");
    assert_eq!(explained["prior_source"], "signature", "{explained}");
    assert_eq!(
        explained["classification"], planned["classification"],
        "plan {planned}\nexplain {explained}"
    );
    let useful = |v: &Value| v["posterior"]["useful"].as_f64().expect("useful");
    // Same scorer (the slack only absorbs CPU-sample jitter).
    assert!(
        (useful(&explained) - useful(&planned)).abs() < 0.01,
        "plan and explain agree: plan {} explain {}",
        useful(&planned),
        useful(&explained)
    );
    // The "useful" prior dominates a seconds-old idle sleep.
    assert!(useful(&planned) > 0.5, "{planned}");

    // The MCP server reads the same config directory (it ignored PT_CONFIG_DIR and
    // listed the signatures of PROCESS_TRIAGE_CONFIG instead).
    let request = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "pt_signatures", "arguments": {"user_only": true}},
    });
    let out = pt_core(other_config.path(), data_dir.path())
        .env("PT_CONFIG_DIR", config_dir.path())
        .arg("mcp")
        .write_stdin(format!("{request}\n"))
        .output()
        .expect("run mcp");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "mcp failed: {stdout}");
    assert!(
        stdout.contains("sleep-619"),
        "MCP lists the user signature from PT_CONFIG_DIR: {stdout}"
    );
}

#[test]
fn labels_of_extensionless_scripts_do_not_train_unrelated_jobs() {
    let scripts = TempDir::new().expect("script directory");
    let first_path = scripts.path().join("backup");
    let second_path = scripts.path().join("worker");
    // A shell builtin keeps each interpreter alive without spawning children.
    // ChildGuard owns the write end of stdin until cleanup, so read cannot see EOF.
    for path in [&first_path, &second_path] {
        std::fs::write(path, "IFS= read -r line\n").expect("write extensionless script");
    }
    let spawn = |path: &Path| {
        ChildGuard(
            ProcessCommand::new("bash")
                .arg(path)
                .env_remove("BASH_ENV")
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .expect("spawn extensionless script"),
        )
    };
    let mut first = spawn(&first_path);
    let mut second = spawn(&second_path);

    for verdict in ["--kill", "--spare"] {
        let config = TempDir::new().expect("config directory");
        let data = TempDir::new().expect("data directory");
        let output = pt_core(config.path(), data.path())
            .args(["--format", "json", "agent", "label", "--pid"])
            .arg(first.0.id().to_string())
            .arg(verdict)
            .output()
            .expect("label the first script");
        assert!(
            output.status.success(),
            "{verdict}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let label: Value = serde_json::from_slice(&output.stdout).expect("label response");
        assert!(label["learned_prior"].is_object(), "{label}");
        assert!(config.path().join("decisions.json").is_file());

        let labeled = explain(config.path(), data.path(), first.0.id());
        assert!(labeled["learned_prior"].is_object(), "{verdict}: {labeled}");
        assert_eq!(
            labeled["learned_prior"][if verdict == "--kill" { "kill" } else { "spare" }],
            1,
            "{labeled}"
        );
        let unrelated = explain(config.path(), data.path(), second.0.id());
        assert!(unrelated.is_object(), "missing explanation: {unrelated}");
        assert_eq!(unrelated["pid"], second.0.id(), "{unrelated}");
        assert!(unrelated["posterior"].is_object(), "{unrelated}");
        assert!(
            unrelated["learned_prior"].is_null(),
            "one {verdict} must not become an interpreter-wide verdict: {unrelated}"
        );
        assert!(
            first.0.try_wait().unwrap().is_none(),
            "labels never execute actions"
        );
        assert!(
            second.0.try_wait().unwrap().is_none(),
            "the other job stays alive"
        );
    }
}
