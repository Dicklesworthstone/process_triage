//! Agent apply precheck-blocked tests.
//!
//! Ensures agent apply returns PolicyBlocked when a live precheck blocks an action.
//! Live prechecks and action execution are Linux-only.

#![cfg(target_os = "linux")]

use assert_cmd::cargo::cargo_bin_cmd;
use assert_cmd::Command;
use pt_common::{IdentityQuality, ProcessIdentity, SessionId};
use pt_core::collect::{quick_scan, ProcessRecord, ProcessState, QuickScanOptions};
use pt_core::config::policy::{PatternEntry, PatternKind};
use pt_core::config::Policy;
use pt_core::decision::Action;
use pt_core::exit_codes::ExitCode;
use pt_core::inference::ClassScores;
use pt_core::plan::{
    ActionConfidence, ActionHook, ActionRationale, ActionRouting, ActionTimeouts, GatesSummary,
    Plan, PlanAction, PreCheck,
};
use pt_core::session::{SessionContext, SessionManifest, SessionMode, SessionStore};
use serde_json::Value;
use std::fs;
use std::path::Path;
use std::process::{Child, Command as ProcessCommand, Stdio};
use std::time::{Duration, Instant};
use tempfile::TempDir;

struct ChildGuard {
    child: Child,
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn with_temp_dirs<T>(f: impl FnOnce(&Path, &Path) -> T) -> T {
    let data_dir = TempDir::new().expect("create temp data dir").keep();
    let config_dir = TempDir::new().expect("create temp config dir").keep();
    f(&data_dir, &config_dir)
}

fn pt_core_fast() -> Command {
    let mut cmd = cargo_bin_cmd!("pt-core");
    cmd.timeout(Duration::from_secs(120));
    // Avoid lock contention when tests run in parallel
    cmd.env("PT_SKIP_GLOBAL_LOCK", "1");
    cmd
}

fn abandoned_posterior() -> ClassScores {
    // Native plans carry this evidence. Keep the FDR gate enabled so it cannot
    // mask the protection/session refusal this suite is meant to exercise.
    ClassScores {
        useful: 0.005,
        useful_bad: 0.005,
        abandoned: 0.98,
        zombie: 0.01,
    }
}

fn scan_owned_target(pid: u32) -> ProcessRecord {
    let scan = quick_scan(&QuickScanOptions {
        pids: vec![pid],
        timeout: Some(Duration::from_secs(30)),
        ..QuickScanOptions::default()
    })
    .expect("scan owned parity target");
    assert!(
        scan.metadata.warnings.is_empty(),
        "{:?}",
        scan.metadata.warnings
    );
    assert_eq!(scan.processes.len(), 1);
    scan.processes.into_iter().next().expect("owned target")
}

/// Multiple safety predicates hold at once. Every apply mode must report the
/// same first refusal for the same live process, rather than letting a later
/// policy or robot constraint hide the native protection/session decision.
#[test]
fn preview_and_real_apply_report_the_same_first_native_refusal() {
    use std::os::unix::process::CommandExt;

    for (protect_command, expected_check) in [
        (true, "check_not_protected"),
        (false, "check_session_safety"),
    ] {
        with_temp_dirs(|data_dir, config_dir| {
            let mut policy = Policy::default();
            policy.robot_mode.enabled = true;
            policy.robot_mode.min_posterior = 0.0;
            policy.robot_mode.require_human_for_supervised = true;
            policy.guardrails.min_process_age_seconds = 0;
            policy.guardrails.protected_users.clear();
            // Isolate configured protection and session safety from whichever
            // service/cgroup happens to host the test runner. These two gates
            // and human-supervision protection remain enabled in every mode.
            policy.guardrails.builtin_protection = false;
            if protect_command {
                policy.guardrails.protected_patterns.push(PatternEntry {
                    pattern: "^sleep(?: |$)".to_string(),
                    kind: PatternKind::Regex,
                    case_insensitive: false,
                    notes: Some("owned preview-parity fixture".to_string()),
                });
            }
            fs::write(
                config_dir.join("policy.json"),
                serde_json::to_vec_pretty(&policy).expect("serialize fixture policy"),
            )
            .expect("write fixture policy");

            let mut command = ProcessCommand::new("sleep");
            command
                .arg("900")
                .env_clear()
                .env("CLAUDECODE", "1")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            // SAFETY: setsid affects only the newly spawned disposable child.
            unsafe {
                command.pre_exec(|| {
                    if libc::setsid() == -1 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
            let mut guard = ChildGuard {
                child: command.spawn().expect("spawn owned session leader"),
            };
            let pid = guard.child.id();
            let started = Instant::now();
            let target = loop {
                let target = scan_owned_target(pid);
                if target.comm == "sleep" && target.state == ProcessState::Sleeping {
                    break target;
                }
                assert!(started.elapsed() < Duration::from_secs(30), "{target:?}");
                std::thread::sleep(Duration::from_millis(10));
            };
            assert_eq!(target.sid, Some(pid), "fixture must be a session leader");
            assert!(!target.has_tty());
            let environ =
                fs::read(format!("/proc/{pid}/environ")).expect("read fixture environment");
            assert!(environ
                .split(|byte| *byte == 0)
                .any(|entry| entry == b"CLAUDECODE=1"));
            let identity = ProcessIdentity::full(
                pid,
                target.start_id.clone(),
                target.uid,
                target.pgid,
                target.sid,
                IdentityQuality::Full,
            );

            let mut first_refusal: Option<Value> = None;
            for mode in ["dry_run", "shadow", "live"] {
                // Independent sessions avoid making an earlier preview's
                // journal part of the next mode's input. The target is shared.
                let store = SessionStore::at_data_dir(data_dir);
                let session_id = SessionId::new();
                let manifest =
                    SessionManifest::new(&session_id, None, SessionMode::RobotPlan, None);
                let handle = store.create(&manifest).expect("create parity session");
                handle
                    .write_context(&SessionContext::new(
                        &session_id,
                        "host-test".to_string(),
                        "precheck-parity".to_string(),
                        None,
                    ))
                    .expect("write parity context");
                let plan = Plan {
                    plan_id: "precheck-parity".to_string(),
                    session_id: session_id.0.clone(),
                    generated_at: chrono::Utc::now().to_rfc3339(),
                    policy_id: None,
                    policy_version: "1.0.0".to_string(),
                    actions: vec![PlanAction {
                        action_id: "owned-target".to_string(),
                        target: identity.clone(),
                        // Pause has the same protection/session/supervision
                        // gates, without a destructive action's minute-long
                        // I/O primer. Keep every production window unchanged.
                        action: Action::Pause,
                        order: 0,
                        stage: 0,
                        timeouts: ActionTimeouts::default(),
                        pre_checks: Vec::new(),
                        rationale: ActionRationale {
                            expected_loss: None,
                            expected_recovery: None,
                            expected_recovery_stddev: None,
                            posterior_odds_abandoned_vs_useful: None,
                            sprt_boundary: None,
                            posterior: Some(abandoned_posterior()),
                            memory_mb: None,
                            has_known_signature: None,
                            category: None,
                        },
                        on_success: Vec::new(),
                        on_failure: Vec::new(),
                        blocked: false,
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
                        blocked_candidates: 0,
                        pre_toggled_actions: 0,
                    },
                };
                fs::create_dir_all(handle.dir.join("decision")).unwrap();
                fs::write(
                    handle.dir.join("decision/plan.json"),
                    serde_json::to_vec_pretty(&plan).unwrap(),
                )
                .unwrap();

                let mut command = pt_core_fast();
                command
                    .env("PROCESS_TRIAGE_DATA", data_dir)
                    .env("PROCESS_TRIAGE_CONFIG", config_dir)
                    .args(["--format", "json"]);
                match mode {
                    "dry_run" => {
                        command.arg("--dry-run");
                    }
                    "shadow" => {
                        command.arg("--shadow");
                    }
                    _ => {}
                }
                command.args([
                    "agent",
                    "apply",
                    "--session",
                    &session_id.0,
                    "--pids",
                    &pid.to_string(),
                ]);
                if mode == "live" {
                    command.arg("--yes");
                }
                let result = command.output().expect("run parity apply");
                let logs = Path::new("target/test-logs/e2e/agent_apply")
                    .join(&session_id.0)
                    .join("precheck-parity");
                fs::create_dir_all(&logs).unwrap();
                fs::write(logs.join(format!("{mode}.json")), &result.stdout).unwrap();
                fs::write(logs.join(format!("{mode}.stderr.log")), &result.stderr).unwrap();
                fs::write(
                    logs.join("identity.json"),
                    serde_json::to_vec_pretty(&identity).unwrap(),
                )
                .unwrap();
                assert_eq!(
                    result.status.code(),
                    Some(ExitCode::PolicyBlocked.as_i32()),
                    "{mode}: stdout={} stderr={}",
                    String::from_utf8_lossy(&result.stdout),
                    String::from_utf8_lossy(&result.stderr),
                );
                let document: Value = serde_json::from_slice(&result.stdout).expect("apply JSON");
                assert_eq!(
                    document["summary"]["blocked_by_prechecks"], 1,
                    "{mode}: {document}"
                );
                assert_eq!(
                    document["summary"]["blocked_by_constraints"], 0,
                    "{mode}: {document}"
                );
                let outcomes = document["outcomes"].as_array().expect("outcomes");
                assert_eq!(outcomes.len(), 1, "{mode}: {document}");
                let refusal = serde_json::json!({
                    "status": outcomes[0]["status"],
                    "check": outcomes[0]["check"],
                    "reason": outcomes[0]["reason"],
                });
                assert_eq!(refusal["status"], "precheck_blocked", "{mode}: {document}");
                assert_eq!(refusal["check"], expected_check, "{mode}: {document}");
                assert!(!refusal["reason"]
                    .as_str()
                    .expect("refusal reason")
                    .is_empty());
                if let Some(first) = &first_refusal {
                    assert_eq!(&refusal, first, "{mode}: first refusal differs");
                } else {
                    first_refusal = Some(refusal);
                }
                assert!(
                    guard.child.try_wait().unwrap().is_none(),
                    "{mode}: target died"
                );
                let survivor = scan_owned_target(pid);
                assert_eq!(
                    survivor.start_id, identity.start_id,
                    "{mode}: birth changed"
                );
                assert_eq!(survivor.uid, identity.uid, "{mode}: owner changed");
                assert_eq!(survivor.sid, identity.sid, "{mode}: session changed");
                assert_eq!(
                    survivor.state,
                    ProcessState::Sleeping,
                    "{mode}: target changed state"
                );
            }
        });
    }
}

#[test]
fn preview_and_real_apply_honor_abort_for_preblocked_actions() {
    with_temp_dirs(|data_dir, config_dir| {
        let mut policy = Policy::default();
        policy.robot_mode.enabled = true;
        policy.guardrails.min_process_age_seconds = 0;
        fs::write(
            config_dir.join("policy.json"),
            serde_json::to_vec_pretty(&policy).unwrap(),
        )
        .unwrap();

        let mut guards = Vec::new();
        let mut actions = Vec::new();
        for order in 0..2 {
            guards.push(ChildGuard {
                child: ProcessCommand::new("sleep")
                    .arg("900")
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .expect("spawn owned preblocked target"),
            });
            let pid = guards.last().unwrap().child.id();
            let started = Instant::now();
            let target = loop {
                let target = scan_owned_target(pid);
                if target.comm == "sleep" && target.state == ProcessState::Sleeping {
                    break target;
                }
                assert!(started.elapsed() < Duration::from_secs(30), "{target:?}");
                std::thread::sleep(Duration::from_millis(10));
            };
            actions.push(PlanAction {
                action_id: format!("owned-preblocked-{order}"),
                target: ProcessIdentity::full(
                    pid,
                    target.start_id,
                    target.uid,
                    target.pgid,
                    target.sid,
                    IdentityQuality::Full,
                ),
                action: Action::Pause,
                order,
                stage: 0,
                timeouts: ActionTimeouts::default(),
                pre_checks: Vec::new(),
                rationale: ActionRationale {
                    expected_loss: None,
                    expected_recovery: None,
                    expected_recovery_stddev: None,
                    posterior_odds_abandoned_vs_useful: None,
                    sprt_boundary: None,
                    posterior: Some(abandoned_posterior()),
                    memory_mb: None,
                    has_known_signature: None,
                    category: None,
                },
                on_success: Vec::new(),
                on_failure: Vec::new(),
                blocked: true,
                routing: ActionRouting::Direct,
                confidence: ActionConfidence::Normal,
                original_zombie_target: None,
                d_state_diagnostics: None,
                memory_cap: None,
                cpu_throttle: None,
                supervisor_restart: None,
            });
        }
        let pids = actions
            .iter()
            .map(|action| action.target.pid.0.to_string())
            .collect::<Vec<_>>()
            .join(",");

        for abort in [false, true] {
            for mode in ["dry_run", "shadow", "live"] {
                let session_id = SessionId::new();
                let manifest =
                    SessionManifest::new(&session_id, None, SessionMode::RobotPlan, None);
                let handle = SessionStore::at_data_dir(data_dir)
                    .create(&manifest)
                    .expect("create preblocked parity session");
                handle
                    .write_context(&SessionContext::new(
                        &session_id,
                        "host-test".to_string(),
                        "preblocked-parity".to_string(),
                        None,
                    ))
                    .unwrap();
                let plan = Plan {
                    plan_id: "preblocked-parity".to_string(),
                    session_id: session_id.0.clone(),
                    generated_at: chrono::Utc::now().to_rfc3339(),
                    policy_id: None,
                    policy_version: "1.0.0".to_string(),
                    actions: actions.clone(),
                    pre_toggled: Vec::new(),
                    gates_summary: GatesSummary {
                        total_candidates: 2,
                        blocked_candidates: 2,
                        pre_toggled_actions: 0,
                    },
                };
                fs::create_dir_all(handle.dir.join("decision")).unwrap();
                fs::write(
                    handle.dir.join("decision/plan.json"),
                    serde_json::to_vec_pretty(&plan).unwrap(),
                )
                .unwrap();

                let mut command = pt_core_fast();
                command
                    .env("PROCESS_TRIAGE_DATA", data_dir)
                    .env("PROCESS_TRIAGE_CONFIG", config_dir)
                    .args(["--format", "json"]);
                match mode {
                    "dry_run" => {
                        command.arg("--dry-run");
                    }
                    "shadow" => {
                        command.arg("--shadow");
                    }
                    _ => {}
                }
                command.args([
                    "agent",
                    "apply",
                    "--session",
                    &session_id.0,
                    "--pids",
                    &pids,
                ]);
                if mode == "live" {
                    command.arg("--yes");
                }
                if abort {
                    command.arg("--abort-on-unknown");
                }
                let result = command.output().expect("run preblocked parity apply");
                let logs = Path::new("target/test-logs/e2e/agent_apply")
                    .join(&session_id.0)
                    .join("preblocked-parity");
                fs::create_dir_all(&logs).unwrap();
                fs::write(
                    logs.join(format!("{mode}-abort-{abort}.json")),
                    &result.stdout,
                )
                .unwrap();
                fs::write(
                    logs.join(format!("{mode}-abort-{abort}.stderr.log")),
                    &result.stderr,
                )
                .unwrap();
                assert_eq!(
                    result.status.code(),
                    Some(ExitCode::PolicyBlocked.as_i32()),
                    "{mode} abort={abort}: stdout={} stderr={}",
                    String::from_utf8_lossy(&result.stdout),
                    String::from_utf8_lossy(&result.stderr),
                );
                let document: Value = serde_json::from_slice(&result.stdout).expect("apply JSON");
                let expected_count = if abort { 1 } else { 2 };
                let outcomes = document["outcomes"].as_array().expect("outcomes");
                assert_eq!(
                    outcomes.len(),
                    expected_count,
                    "{mode} abort={abort}: {document}"
                );
                assert_eq!(document["summary"]["blocked_by_prechecks"], expected_count);
                assert_eq!(document["summary"]["blocked_by_constraints"], 0);
                for (outcome, action) in outcomes.iter().zip(&actions) {
                    assert_eq!(outcome["status"], "blocked_by_plan");
                    assert_eq!(outcome["action_id"], action.action_id);
                    assert_eq!(outcome["pid"], action.target.pid.0);
                }
                for (guard, action) in guards.iter_mut().zip(&actions) {
                    assert!(guard.child.try_wait().unwrap().is_none());
                    let survivor = scan_owned_target(action.target.pid.0);
                    assert_eq!(survivor.start_id, action.target.start_id);
                    assert_eq!(survivor.state, ProcessState::Sleeping);
                }
            }
        }
    });
}

#[test]
#[cfg(target_os = "linux")]
fn agent_apply_returns_policy_blocked_for_precheck_block() {
    with_temp_dirs(|data_dir, config_dir| {
        let mut policy = Policy::default();
        policy.robot_mode.enabled = true;
        policy.robot_mode.min_posterior = 0.0;
        policy.robot_mode.require_human_for_supervised = false;
        policy.guardrails.min_process_age_seconds = 0;
        policy.guardrails.protected_patterns.push(PatternEntry {
            pattern: "^sleep$".to_string(),
            kind: PatternKind::Regex,
            case_insensitive: true,
            notes: Some("test-only protected pattern".to_string()),
        });

        fs::write(
            config_dir.join("policy.json"),
            serde_json::to_string_pretty(&policy).expect("serialize policy"),
        )
        .expect("write policy.json");

        let store = SessionStore::at_data_dir(data_dir);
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

        let child = ProcessCommand::new("sleep")
            .arg("900")
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn sleep process");
        let mut guard = ChildGuard { child };
        let pid = guard.child.id();

        let scan = quick_scan(&QuickScanOptions {
            pids: vec![pid],
            ..QuickScanOptions::default()
        })
        .expect("scan owned target");
        let target = scan.processes.iter().find(|p| p.pid.0 == pid).unwrap();
        assert_eq!(
            target.comm, "sleep",
            "protected fixture must really be sleep"
        );
        let identity = ProcessIdentity::full(
            pid,
            target.start_id.clone(),
            target.uid,
            target.pgid,
            target.sid,
            IdentityQuality::Full,
        );

        let plan = Plan {
            plan_id: "plan-test".to_string(),
            session_id: session_id.0.clone(),
            generated_at: chrono::Utc::now().to_rfc3339(),
            policy_id: None,
            policy_version: "1.0.0".to_string(),
            actions: vec![PlanAction {
                action_id: "action-1".to_string(),
                target: identity.clone(),
                action: Action::Kill,
                order: 0,
                stage: 0,
                timeouts: ActionTimeouts::default(),
                pre_checks: vec![PreCheck::CheckNotProtected],
                rationale: ActionRationale {
                    expected_loss: None,
                    expected_recovery: None,
                    expected_recovery_stddev: None,
                    posterior_odds_abandoned_vs_useful: None,
                    sprt_boundary: None,
                    posterior: Some(abandoned_posterior()),
                    memory_mb: None,
                    has_known_signature: None,
                    category: None,
                },
                on_success: Vec::<ActionHook>::new(),
                on_failure: Vec::<ActionHook>::new(),
                blocked: false,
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
                blocked_candidates: 0,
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

        let result = pt_core_fast()
            .env("PROCESS_TRIAGE_DATA", data_dir)
            .env("PROCESS_TRIAGE_CONFIG", config_dir)
            .args([
                "--format",
                "json",
                "--dry-run",
                "agent",
                "apply",
                "--session",
                &session_id.0,
                "--pids",
                &pid.to_string(),
            ])
            .assert()
            .code(ExitCode::PolicyBlocked.as_i32())
            .get_output()
            .clone();
        let logs = Path::new("target/test-logs/e2e/agent_apply")
            .join(&session_id.0)
            .join("protected-precheck");
        fs::create_dir_all(&logs).unwrap();
        fs::write(logs.join("stdout.json"), &result.stdout).unwrap();
        fs::write(logs.join("stderr.log"), &result.stderr).unwrap();
        fs::write(
            logs.join("identity.json"),
            serde_json::to_vec_pretty(&identity).unwrap(),
        )
        .unwrap();
        let output = result.stdout;

        let json: Value = serde_json::from_slice(&output).expect("Output should be valid JSON");
        let summary = json
            .get("summary")
            .expect("Missing summary in agent apply output");
        assert_eq!(
            summary.get("blocked_by_prechecks").and_then(|v| v.as_u64()),
            Some(1),
            "Expected blocked_by_prechecks to be 1"
        );

        let outcomes = json
            .get("outcomes")
            .and_then(|v| v.as_array())
            .expect("Missing outcomes array");
        assert_eq!(outcomes.len(), 1, "Expected exactly one outcome");
        assert_eq!(
            outcomes[0].get("status").and_then(|v| v.as_str()),
            Some("precheck_blocked"),
            "Expected precheck_blocked status"
        );
        assert_eq!(
            outcomes[0].get("check").and_then(|v| v.as_str()),
            Some("check_not_protected"),
            "Expected check_not_protected in outcome"
        );
        assert!(
            guard.child.try_wait().unwrap().is_none(),
            "protected target died"
        );
        let current = quick_scan(&QuickScanOptions {
            pids: vec![pid],
            ..QuickScanOptions::default()
        })
        .unwrap();
        let survivor = current.processes.iter().find(|p| p.pid.0 == pid).unwrap();
        assert_eq!(survivor.start_id, identity.start_id);
        assert_eq!(survivor.uid, identity.uid);
    });
}
