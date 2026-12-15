//! `agent apply` really executes non-signal actions.
//!
//! Before 2026-09-24 `agent apply` only had a signal runner: kill/pause/resume could
//! run, and every other planned action (renice, freeze, throttle, quarantine) failed.
//! This test applies a real renice and then a real kill to a spawned child process
//! with its live identity (no dry-run) and checks each effect on the live process.
//! Runs on Linux and macOS (the macOS executor landed with bd-o3cd).

#![cfg(any(target_os = "linux", target_os = "macos"))]

use assert_cmd::cargo::cargo_bin_cmd;
use pt_common::{IdentityQuality, ProcessId, ProcessIdentity, SessionId};
use pt_core::collect::{quick_scan, QuickScanOptions};
use pt_core::config::Policy;
use pt_core::decision::Action;
use pt_core::inference::ClassScores;
use pt_core::plan::{
    ActionConfidence, ActionHook, ActionRationale, ActionRouting, ActionTimeouts, GatesSummary,
    Plan, PlanAction,
};
use pt_core::session::{SessionContext, SessionManifest, SessionMode, SessionStore};
use serde_json::Value;
use std::fs;
use std::path::Path;
use std::process::{Child, Command as ProcessCommand};
use std::time::Duration;
use tempfile::TempDir;

#[cfg(target_os = "linux")]
#[path = "support/live_harness.rs"]
mod live_test_harness;

/// How apply delivers signals to a single verified process: a pidfd bound to it on
/// Linux; kill(2) right after an exact start-time recheck on macOS (no pidfds).
#[cfg(target_os = "linux")]
const SIGNAL_PATH: &str = "pidfd";
#[cfg(target_os = "macos")]
const SIGNAL_PATH: &str = "kill";

/// This opt-in acceptance case needs an actual unprivileged user manager. It
/// creates exactly one disposable, explicitly isolated service and retains the
/// real CLI plan/apply/verify artifacts. Run through the existing E2E runner on
/// a systemd user host; absence of that host is not a passing acceptance result.
#[cfg(target_os = "linux")]
mod systemd_user_restart_acceptance {
    use super::*;
    use pt_core::collect::tool_runner::{ToolConfig, ToolOutput, ToolRunner};
    use std::io::Write;

    fn manager_command(program: &str, args: &[&str]) -> Result<ToolOutput, String> {
        // SAFETY: geteuid only reads the fixture caller's credentials.
        let uid = unsafe { libc::geteuid() };
        let mut command = vec![
            format!("XDG_RUNTIME_DIR=/run/user/{uid}"),
            format!("DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/{uid}/bus"),
            program.to_string(),
            "--user".to_string(),
            "--no-ask-password".to_string(),
        ];
        command.extend(args.iter().map(|argument| (*argument).to_string()));
        ToolRunner::new(ToolConfig {
            use_nice: false,
            use_ionice: false,
            budget_ms: 15_000,
            ..ToolConfig::default()
        })
        .run_tool(
            "/usr/bin/env",
            &command.iter().map(String::as_str).collect::<Vec<_>>(),
            Some(Duration::from_secs(10)),
        )
        .map_err(|error| error.to_string())
    }

    struct OwnedService(String);
    impl Drop for OwnedService {
        fn drop(&mut self) {
            match manager_command("/usr/bin/systemctl", &["stop", "--", &self.0]) {
                Ok(output) if output.success() => {}
                output => eprintln!("owned service cleanup {}: {output:?}", self.0),
            }
        }
    }

    fn run_cli(log_dir: &Path, step: &str, data: &Path, config: &Path, args: &[&str]) -> Value {
        let started = std::time::Instant::now();
        let output = cargo_bin_cmd!("pt-core")
            .timeout(Duration::from_secs(120))
            .env("PT_SKIP_GLOBAL_LOCK", "1")
            .env("PROCESS_TRIAGE_DATA", data)
            .env("PROCESS_TRIAGE_CONFIG", config)
            .env("PROCESS_TRIAGE_RETENTION", "off")
            .args(args)
            .output()
            .expect("run actual supervisor CLI step");
        fs::write(log_dir.join(format!("{step}.stdout.json")), &output.stdout).unwrap();
        fs::write(log_dir.join(format!("{step}.stderr.jsonl")), &output.stderr).unwrap();
        let record = serde_json::json!({
            "step": step, "command": "pt-core", "args": args,
            "exit_code": output.status.code(), "elapsed_ms": started.elapsed().as_millis(),
            "stdout_sha256": pt_bundle::FileEntry::compute_checksum(&output.stdout),
            "stderr_sha256": pt_bundle::FileEntry::compute_checksum(&output.stderr),
        });
        let mut log = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(log_dir.join("steps.jsonl"))
            .unwrap();
        writeln!(log, "{record}").unwrap();
        eprintln!("{record}");
        serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
            panic!(
                "{step}: {error}; stderr={}",
                String::from_utf8_lossy(&output.stderr)
            )
        })
    }

    #[test]
    #[ignore = "requires a live unprivileged systemd --user manager; execute explicitly on a user-systemd E2E host"]
    fn isolated_user_service_plan_apply_verify_and_stale_binding_refusal() {
        // SAFETY: geteuid only reads the fixture caller's credentials.
        let uid = unsafe { libc::geteuid() };
        assert_ne!(
            uid, 0,
            "run this fixture as the owner of an unprivileged user manager"
        );
        assert!(
            Path::new(&format!("/run/user/{uid}/bus")).exists(),
            "no user manager bus; acceptance is unavailable"
        );
        let data = TempDir::new().unwrap().keep();
        let config = TempDir::new().unwrap().keep();
        let unit = format!("pt-restart-e2e-{}.service", uuid::Uuid::new_v4().simple());
        let log_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/test-logs/e2e/supervisor_restart")
            .join(&unit);
        fs::create_dir_all(&log_dir).unwrap();
        fs::write(
            log_dir.join("environment.json"),
            serde_json::to_vec_pretty(&serde_json::json!({
                "host": fs::read_to_string("/proc/sys/kernel/hostname").unwrap(),
                "pt_version": env!("CARGO_PKG_VERSION"),
                "git_sha": option_env!("VERGEN_GIT_SHA").unwrap_or("unavailable"),
                "uid": uid, "unit": unit, "data_dir": data, "config_dir": config,
            }))
            .unwrap(),
        )
        .unwrap();

        // Explicit fixture economics exercise routing, not model calibration.
        // Built-in protection and actual session/data-loss checks stay enabled.
        let mut policy = Policy::default();
        policy.robot_mode.enabled = true;
        policy.robot_mode.min_posterior = 0.0;
        policy.robot_mode.require_human_for_supervised = false;
        policy.guardrails.min_process_age_seconds = 0;
        policy.data_loss_gates.block_if_recent_io_seconds = Some(1);
        policy.fdr_control.enabled = false;
        for row in [
            &mut policy.loss_matrix.useful,
            &mut policy.loss_matrix.useful_bad,
            &mut policy.loss_matrix.abandoned,
            &mut policy.loss_matrix.zombie,
        ] {
            row.keep = 1000.0;
            row.kill = 1000.0;
            row.pause = Some(1000.0);
            row.throttle = Some(1000.0);
            row.renice = Some(1000.0);
            row.restart = Some(0.0);
        }
        fs::write(
            config.join("policy.json"),
            serde_json::to_vec_pretty(&policy).unwrap(),
        )
        .unwrap();
        let launched = manager_command(
            "/usr/bin/systemd-run",
            &[
                "--unit",
                &unit,
                "--collect",
                "--slice=-.slice",
                "--property=Type=exec",
                "--property=DefaultDependencies=no",
                "--property=KillMode=control-group",
                "--property=TimeoutStopSec=2s",
                "--property=StandardOutput=null",
                "--property=StandardError=null",
                "--",
                "/bin/sleep",
                "300",
            ],
        )
        .expect("launch isolated disposable service");
        fs::write(
            log_dir.join("systemd-run.json"),
            serde_json::to_vec_pretty(&launched).unwrap(),
        )
        .unwrap();
        assert!(launched.success(), "{}", launched.stderr_str());
        let _owned_service = OwnedService(unit.clone());
        let main = manager_command(
            "/usr/bin/systemctl",
            &["show", "--property=MainPID", "--value", "--", &unit],
        )
        .unwrap();
        assert!(main.success(), "{}", main.stderr_str());
        let pid: u32 = main.stdout_str().trim().parse().unwrap();
        let original = live_identity(pid);
        let binding = pt_core::action::discover_systemd_user_restart(&original)
            .unwrap()
            .expect("eligible isolated service");
        fs::write(
            log_dir.join("before.json"),
            serde_json::to_vec_pretty(&binding).unwrap(),
        )
        .unwrap();
        let document = run_cli(
            &log_dir,
            "plan",
            &data,
            &config,
            &[
                "--format",
                "json",
                "agent",
                "plan",
                "--pids",
                &pid.to_string(),
                "--min-age",
                "0",
                "--max-candidates",
                "1",
            ],
        );
        let plan: Plan = serde_json::from_value(document.clone()).expect("actual canonical plan");
        assert_eq!(plan.actions.len(), 1, "{document}");
        assert_eq!(plan.actions[0].action, Action::Restart);
        assert_eq!(plan.actions[0].routing, ActionRouting::Supervisor);
        assert_eq!(plan.actions[0].supervisor_restart, Some(binding.clone()));
        let request = serde_json::json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "pt_explain", "arguments": {"pid": pid, "window_ms": 0}},
        });
        let output = cargo_bin_cmd!("pt-core")
            .arg("--config")
            .arg(&config)
            .arg("mcp")
            .env("PROCESS_TRIAGE_DATA", &data)
            .env("PROCESS_TRIAGE_RETENTION", "off")
            .write_stdin(format!("{request}\n"))
            .timeout(Duration::from_secs(120))
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let response: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(response["result"]["isError"], false, "{response}");
        let observed: Value =
            serde_json::from_str(response["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap();
        assert_eq!(observed["protected"], Value::Null, "{observed}");
        assert_eq!(
            observed["supervisor_restart"],
            serde_json::to_value(&binding).unwrap()
        );
        assert_eq!(
            live_identity(pid),
            original,
            "inspection changed the service"
        );
        let session = plan.session_id.as_str();
        let target = format!("{pid}:{}", original.start_id.0);
        let handle = SessionStore::at_data_dir(&data)
            .open(&SessionId::parse(session).unwrap())
            .unwrap();
        let plan_path = handle.dir.join("decision/plan.json");
        let saved_plan = fs::read(&plan_path).unwrap();
        let mut changed: Value = serde_json::from_slice(&saved_plan).unwrap();
        changed["actions"][0]["supervisor_restart"]["invocation_id"] =
            Value::String("abcdef0123456789abcdef0123456789".into());
        fs::write(&plan_path, serde_json::to_vec_pretty(&changed).unwrap()).unwrap();
        let (status, refused) = apply(&data, &config, session, &target);
        fs::write(
            log_dir.join("stale-binding-apply.json"),
            serde_json::to_vec_pretty(&refused).unwrap(),
        )
        .unwrap();
        assert_ne!(status, "success");
        assert_eq!(
            pt_core::action::discover_systemd_user_restart(&original).unwrap(),
            Some(binding.clone())
        );
        fs::write(&plan_path, saved_plan).unwrap();

        let (status, applied) = apply(&data, &config, session, &target);
        fs::write(
            log_dir.join("apply.json"),
            serde_json::to_vec_pretty(&applied).unwrap(),
        )
        .unwrap();
        assert_eq!(status, "success", "{applied}");
        assert_eq!(
            applied["outcomes"][0]["supervisor_restart"],
            serde_json::to_value(&binding).unwrap()
        );
        let main = manager_command(
            "/usr/bin/systemctl",
            &["show", "--property=MainPID", "--value", "--", &unit],
        )
        .unwrap();
        let replacement = live_identity(main.stdout_str().trim().parse().unwrap());
        assert_ne!(replacement.pid, original.pid);
        assert_ne!(replacement.start_id, original.start_id);
        let after = pt_core::action::discover_systemd_user_restart(&replacement)
            .unwrap()
            .unwrap();
        assert_ne!(after.invocation_id, binding.invocation_id);
        assert_eq!(after.unit, binding.unit);
        let verified = run_cli(
            &log_dir,
            "verify",
            &data,
            &config,
            &["--format", "json", "agent", "verify", "--session", session],
        );
        assert_eq!(
            verified["action_outcomes"][0]["outcome"], "confirmed_effect",
            "{verified}"
        );
        assert_eq!(
            verified["action_outcomes"][0]["actual"],
            "supervisor_restart_verified"
        );
        assert_eq!(verified["action_outcomes"][0]["verified"], true);
        assert!(verified["action_outcomes"][0]["expected_resources_freed"].is_null());
        assert_eq!(
            pt_core::action::discover_systemd_user_restart(&replacement).unwrap(),
            Some(after)
        );

        let ordinary = ForeignTarget::spawn("sleep 301");
        let unsupervised = run_cli(
            &log_dir,
            "unsupervised_plan",
            &data,
            &config,
            &[
                "--format",
                "json",
                "agent",
                "plan",
                "--pids",
                &ordinary.pid.to_string(),
                "--min-age",
                "0",
                "--max-candidates",
                "1",
            ],
        );
        let unsupervised_plan: Plan = serde_json::from_value(unsupervised).unwrap();
        assert!(unsupervised_plan
            .actions
            .iter()
            .all(|action| action.action != Action::Restart));
        fs::write(log_dir.join("result.txt"), "PASS: live plan, stale-binding refusal, restart, replacement verification, and unsupported ordinary process\n").unwrap();
    }
}

/// A target process in a foreign session and not its leader: how a process left
/// behind by a terminal looks. (pt's own session and session leaders are protected by
/// the session-safety pre-check, which apply always runs.) `sh` leads the new session,
/// starts `script` in the background, reports its pid and reaps it.
struct ForeignTarget {
    leader: Child,
    pid: u32,
    _tty_master: Option<std::os::fd::OwnedFd>,
    #[cfg(target_os = "linux")]
    pidfd: std::os::fd::OwnedFd,
    #[cfg(target_os = "macos")]
    identity: ProcessIdentity,
}

impl ForeignTarget {
    fn spawn(script: &str) -> Self {
        Self::spawn_in_session(script, None)
    }

    fn spawn_with_tty(script: &str) -> Self {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        let mut master = -1;
        let mut slave = -1;
        // SAFETY: openpty initializes both descriptors; default terminal settings
        // and size are requested by null input pointers.
        let result = unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                // null_mut: macOS declares these `*mut`, Linux `*const` (it coerces).
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(result, 0, "openpty: {}", std::io::Error::last_os_error());
        // SAFETY: the two successful descriptors are distinct and uniquely owned.
        let master = unsafe { OwnedFd::from_raw_fd(master) };
        let slave = unsafe { OwnedFd::from_raw_fd(slave) };
        for descriptor in [&master, &slave] {
            // SAFETY: set close-on-exec on this fixture's live descriptors. The
            // slave remains available during pre_exec to acquire the terminal.
            assert_ne!(
                unsafe { libc::fcntl(descriptor.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) },
                -1,
                "terminal close-on-exec: {}",
                std::io::Error::last_os_error()
            );
        }
        Self::spawn_in_session(script, Some((master, slave)))
    }

    fn spawn_in_session(
        script: &str,
        terminal: Option<(std::os::fd::OwnedFd, std::os::fd::OwnedFd)>,
    ) -> Self {
        use std::io::BufRead;
        use std::os::fd::AsRawFd;
        use std::os::unix::process::CommandExt;
        let tty_slave = terminal.as_ref().map(|(_, slave)| slave.as_raw_fd());
        let mut cmd = ProcessCommand::new("sh");
        // This fixture represents an independent login's workload. Inherited
        // agent or SSH session markers would correctly make it supervised or
        // session-protected instead of the foreign target under test.
        cmd.env_clear().env(
            "PATH",
            std::env::var_os("PATH").unwrap_or_else(|| "/usr/bin:/bin".into()),
        );
        // stdio on /dev/null: an inherited log file open for writing would (rightly)
        // trip the data-loss gate.
        cmd.args([
            "-c",
            &format!("{script} </dev/null >/dev/null 2>&1 & echo $!; wait"),
        ])
        .stdout(std::process::Stdio::piped());
        // SAFETY: these calls only configure the child before exec. The borrowed
        // slave stays alive in the parent until spawn has completed.
        unsafe {
            cmd.pre_exec(move || {
                if libc::setsid() == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                if let Some(slave) = tty_slave {
                    // The request is u32 on macOS and c_ulong (or c_int) elsewhere.
                    if libc::ioctl(slave, libc::TIOCSCTTY as _, 0) == -1 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
        let mut leader = cmd.spawn().expect("spawn session leader");
        let mut line = String::new();
        std::io::BufReader::new(leader.stdout.take().expect("stdout"))
            .read_line(&mut line)
            .expect("read target pid");
        let pid: u32 = line.trim().parse().expect("target pid");
        #[cfg(target_os = "linux")]
        let pidfd = {
            use std::os::fd::FromRawFd;
            // SAFETY: pidfd_open observes the test target; OwnedFd takes sole
            // ownership of the successful descriptor.
            let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
            assert!(fd >= 0, "pidfd_open: {}", std::io::Error::last_os_error());
            unsafe { std::os::fd::OwnedFd::from_raw_fd(fd as i32) }
        };
        Self {
            leader,
            pid,
            // Keep the master alive so closing it cannot send SIGHUP to the
            // target before the identity-bound teardown has finished.
            _tty_master: terminal.map(|(master, _)| master),
            #[cfg(target_os = "linux")]
            pidfd,
            #[cfg(target_os = "macos")]
            identity: live_identity(pid),
        }
    }

    fn alive(&self) -> bool {
        // The leader reaps the target, so a dead target disappears from ps.
        state_of(self.pid).is_some_and(|s| s != 'Z')
    }
}

impl Drop for ForeignTarget {
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        // SAFETY: the pidfd still refers only to the original test target,
        // including after it exits and the numeric PID becomes reusable.
        unsafe {
            use std::os::fd::AsRawFd;
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                self.pidfd.as_raw_fd(),
                libc::SIGKILL,
                std::ptr::null::<libc::siginfo_t>(),
                0,
            );
        }
        #[cfg(target_os = "macos")]
        {
            use pt_core::action::{IdentityProvider, LiveIdentityProvider};
            if matches!(
                LiveIdentityProvider::new().revalidate(&self.identity),
                Ok(true)
            ) {
                // SAFETY: macOS lacks pidfds; repeat the exact live identity
                // check immediately before signaling the captured target.
                unsafe {
                    libc::kill(self.pid as libc::pid_t, libc::SIGKILL);
                }
            }
        }
        let _ = self.leader.kill();
        let _ = self.leader.wait();
    }
}

/// Read the kernel nice value. Linux ps displays '-' for scheduling classes
/// where nice does not affect scheduling, even when a numeric value exists.
fn nice_of(pid: u32) -> Result<i64, String> {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: errno is thread-local. getpriority observes only this owned
        // target, and clearing errno distinguishes a valid nice value of -1.
        let (nice, error) = unsafe {
            *libc::__errno_location() = 0;
            let nice = libc::getpriority(libc::PRIO_PROCESS, pid as libc::id_t);
            (nice, *libc::__errno_location())
        };
        if error != 0 {
            return Err(format!(
                "getpriority for {pid}: {}",
                std::io::Error::from_raw_os_error(error)
            ));
        }
        Ok(i64::from(nice))
    }
    #[cfg(target_os = "macos")]
    {
        let out = ProcessCommand::new("ps")
            .args(["-o", "nice=", "-p", &pid.to_string()])
            .output()
            .map_err(|error| format!("ps nice for {pid}: {error}"))?;
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        if !out.status.success() {
            return Err(format!(
                "ps nice for {pid}: status={}, stdout={stdout:?}, stderr={stderr:?}",
                out.status
            ));
        }
        stdout.trim().parse().map_err(|error| {
            format!(
                "ps nice for {pid}: {error}, status={}, stdout={stdout:?}, stderr={stderr:?}",
                out.status
            )
        })
    }
}

/// Live identity of `pid` exactly as a plan records it (via the real quick_scan).
fn live_identity(pid: u32) -> ProcessIdentity {
    let scan = quick_scan(&QuickScanOptions {
        pids: vec![pid],
        include_kernel_threads: false,
        timeout: Some(Duration::from_secs(30)),
        progress: None,
    })
    .expect("quick_scan child");
    let rec = scan
        .processes
        .iter()
        .find(|p| p.pid.0 == pid)
        .expect("child in scan");
    ProcessIdentity {
        pid: ProcessId(pid),
        start_id: rec.start_id.clone(),
        uid: rec.uid,
        pgid: rec.pgid,
        sid: rec.sid,
        quality: IdentityQuality::Full,
    }
}

/// Policy that lets `agent apply` run in a test (robot mode, no posterior gate).
fn write_test_policy(config_dir: &Path) {
    let mut policy = Policy::default();
    policy.robot_mode.enabled = true;
    policy.robot_mode.min_posterior = 0.0;
    policy.robot_mode.require_human_for_supervised = false;
    // These fixtures deliberately act on freshly spawned targets. Production
    // apply now correctly enforces the policy age floor even without --min-age.
    policy.guardrails.min_process_age_seconds = 0;
    fs::write(
        config_dir.join("policy.json"),
        serde_json::to_string_pretty(&policy).expect("serialize policy"),
    )
    .expect("write policy");
}

/// The class posterior `agent plan` records with every action, here confidently
/// abandoned. Real plans always carry one, and the default Bayesian FDR gate
/// refuses a destructive target without it; with a null mass of 0.01 these
/// fixtures pass that gate the way a real plan does, and the gate stays enabled.
fn abandoned_posterior() -> ClassScores {
    ClassScores {
        useful: 0.005,
        useful_bad: 0.005,
        abandoned: 0.98,
        zombie: 0.01,
    }
}

fn plan_action(action: Action, identity: &ProcessIdentity) -> PlanAction {
    PlanAction {
        action_id: format!("a-{action:?}").to_lowercase(),
        target: identity.clone(),
        action,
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
            memory_mb: Some(1.0),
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
    }
}

/// Create a session holding a one-action plan; return the session id.
fn session_with_plan(data_dir: &Path, action: PlanAction) -> String {
    session_with_actions(data_dir, vec![action])
}

/// Create a session holding a plan with `actions`; return the session id.
fn session_with_actions(data_dir: &Path, actions: Vec<PlanAction>) -> String {
    let store = SessionStore::at_data_dir(data_dir);
    let session_id = SessionId::new();
    let handle = store
        .create(&SessionManifest::new(
            &session_id,
            None,
            SessionMode::RobotPlan,
            None,
        ))
        .expect("create session");
    handle
        .write_context(&SessionContext::new(
            &session_id,
            "host-test".to_string(),
            "run-test".to_string(),
            None,
        ))
        .expect("write context");
    let plan = Plan {
        plan_id: format!("plan-{}", actions[0].action_id),
        session_id: session_id.0.clone(),
        generated_at: chrono::Utc::now().to_rfc3339(),
        policy_id: None,
        policy_version: "1.0.0".to_string(),
        gates_summary: GatesSummary {
            total_candidates: actions.len(),
            blocked_candidates: 0,
            pre_toggled_actions: 0,
        },
        actions,
        pre_toggled: Vec::new(),
    };
    let decision_dir = handle.dir.join("decision");
    fs::create_dir_all(&decision_dir).expect("decision dir");
    fs::write(
        decision_dir.join("plan.json"),
        serde_json::to_string_pretty(&plan).expect("serialize plan"),
    )
    .expect("write plan");
    session_id.0
}

/// Existing action fixtures choose a zero-duration resource window so their
/// declared safety and action timing windows stay unchanged. Log the real args.
fn apply_fixture_args<'a>(args: &[&'a str]) -> Vec<&'a str> {
    let mut args = args.to_vec();
    if args.windows(2).any(|pair| pair == ["agent", "apply"])
        && !args
            .iter()
            .any(|arg| *arg == "--settle" || arg.starts_with("--settle="))
    {
        args.extend(["--settle", "0"]);
    }
    args
}

/// Run a real (non-dry-run) `agent apply` and return the single outcome status.
fn apply(data_dir: &Path, config_dir: &Path, session: &str, target: &str) -> (String, Value) {
    apply_with_args(data_dir, config_dir, session, target, &[])
}

/// [`apply`] with extra `agent apply` arguments.
fn apply_with_args(
    data_dir: &Path,
    config_dir: &Path,
    session: &str,
    target: &str,
    extra: &[&str],
) -> (String, Value) {
    let started = std::time::Instant::now();
    let mut args = vec![
        "--format",
        "json",
        "agent",
        "apply",
        "--session",
        session,
        "--targets",
        target,
        "--yes",
    ];
    args.extend_from_slice(extra);
    let args = apply_fixture_args(&args);
    let out = cargo_bin_cmd!("pt-core")
        .timeout(Duration::from_secs(240))
        .env("PT_SKIP_GLOBAL_LOCK", "1")
        .env("PROCESS_TRIAGE_DATA", data_dir)
        .env("PROCESS_TRIAGE_CONFIG", config_dir)
        .env("PROCESS_TRIAGE_RETENTION", "off")
        .args(&args)
        .output()
        .expect("run agent apply");
    let log_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/test-logs/e2e/agent_apply")
        .join(session)
        .join(SessionId::new().0);
    fs::create_dir_all(&log_dir).expect("apply artifacts");
    fs::write(log_dir.join("stdout.json"), &out.stdout).expect("save apply stdout");
    fs::write(log_dir.join("stderr.jsonl"), &out.stderr).expect("save apply stderr");
    fs::write(
        log_dir.join("step.jsonl"),
        format!(
            "{}\n",
            serde_json::json!({
                "command": "pt-core", "session_id": session,
                "args": args, "extra_args": extra,
                "exit_code": out.status.code(), "elapsed_ms": started.elapsed().as_millis(),
                "stdout_sha256": pt_bundle::FileEntry::compute_checksum(&out.stdout),
                "stderr_sha256": pt_bundle::FileEntry::compute_checksum(&out.stderr),
            })
        ),
    )
    .expect("save apply step");
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let json: Value = serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!(
            "apply output not JSON ({e}): {stdout}\nstderr: {}",
            String::from_utf8_lossy(&out.stderr)
        )
    });
    let status = json["outcomes"][0]["status"]
        .as_str()
        .unwrap_or("missing")
        .to_string();
    (status, json)
}

/// A durable admission and its terminal result must describe the same attempt.
/// Comparing both typed and raw records also keeps internal admission records
/// distinct from the terminal-only outcomes returned to callers.
fn assert_execution_pair(started: &impl serde::Serialize, terminal: &impl serde::Serialize) {
    let started = serde_json::to_value(started).unwrap();
    let terminal = serde_json::to_value(terminal).unwrap();
    assert_eq!(started["status"], "execution_started", "{started}");
    assert!(
        matches!(terminal["status"].as_str(), Some("success" | "failed")),
        "an admitted attempt needs an explicit terminal result: {terminal}"
    );
    assert!(!started["action"].is_null(), "{started}");
    assert!(!started["target"].is_null(), "{started}");
    assert!(!started["executed_at"].is_null(), "{started}");
    for field in [
        "action_id",
        "pid",
        "action",
        "target",
        "supervisor_restart",
        "command",
        "parent_pid",
        "parent_identity",
        "executed_at",
        "execution_clock",
        "resource_run_id",
    ] {
        assert_eq!(
            started[field], terminal[field],
            "admission and terminal {field} must match: {started}; {terminal}",
        );
    }
}

fn assert_recovery_is_persisted(
    data_dir: &Path,
    session: &str,
    result: &Value,
    expected_category: &str,
) {
    let outcome = &result["outcomes"][0];
    assert_eq!(outcome["failure_type"], expected_category, "{result}");
    assert_eq!(outcome["automatic_retry"], false, "{result}");
    assert!(
        !outcome["diagnosis"].as_str().unwrap().is_empty(),
        "{result}"
    );
    assert!(
        !outcome["recovery_hint"]["agent_next_step"]
            .as_str()
            .unwrap()
            .is_empty(),
        "{result}"
    );
    let handle = SessionStore::at_data_dir(data_dir)
        .open(&SessionId::parse(session).unwrap())
        .unwrap();
    let saved = fs::read_to_string(handle.dir.join("action/outcomes.jsonl")).unwrap();
    let persisted: Value = saved
        .lines()
        .rev()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .find(|saved| saved["action_id"] == outcome["action_id"])
        .expect("the actual failure was durably checkpointed");
    for key in [
        "failure_type",
        "diagnosis",
        "recovery_hint",
        "automatic_retry",
        "error",
        "reason",
    ] {
        assert_eq!(
            persisted[key], outcome[key],
            "saved {key} differs from CLI output: {result}"
        );
    }
}

fn recorded_action_command(
    data_dir: &Path,
    config_dir: &Path,
    session: &str,
    step: &str,
    args: &[&str],
) -> (Option<i32>, Value) {
    let started = std::time::Instant::now();
    let output = cargo_bin_cmd!("pt-core")
        .timeout(Duration::from_secs(120))
        .env("PT_SKIP_GLOBAL_LOCK", "1")
        .env("PROCESS_TRIAGE_DATA", data_dir)
        .env("PROCESS_TRIAGE_CONFIG", config_dir)
        .env("PROCESS_TRIAGE_RETENTION", "off")
        .args(args)
        .output()
        .expect("run actual action history command");
    let log_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/test-logs/e2e/agent_apply")
        .join(session)
        .join(step);
    fs::create_dir_all(&log_dir).unwrap();
    fs::write(log_dir.join("stdout.json"), &output.stdout).unwrap();
    fs::write(log_dir.join("stderr.jsonl"), &output.stderr).unwrap();
    fs::write(
        log_dir.join("step.jsonl"),
        format!(
            "{}\n",
            serde_json::json!({
                "command": "pt-core", "session_id": session, "args": args,
                "exit_code": output.status.code(), "elapsed_ms": started.elapsed().as_millis(),
                "stdout_sha256": pt_bundle::FileEntry::compute_checksum(&output.stdout),
                "stderr_sha256": pt_bundle::FileEntry::compute_checksum(&output.stderr),
            })
        ),
    )
    .unwrap();
    let document = serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "{step}: {error}; stdout={}, stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        )
    });
    (output.status.code(), document)
}

/// Include directory entries as well as file bytes so a historical report
/// cannot create an empty learning store or action journal unnoticed.
#[cfg(target_os = "linux")]
fn efficacy_storage_snapshot(
    root: &Path,
) -> std::collections::BTreeMap<std::path::PathBuf, Option<Vec<u8>>> {
    fn visit(
        root: &Path,
        directory: &Path,
        snapshot: &mut std::collections::BTreeMap<std::path::PathBuf, Option<Vec<u8>>>,
    ) {
        for entry in fs::read_dir(directory).expect("read fixture storage") {
            let path = entry.expect("fixture directory entry").path();
            let relative = path.strip_prefix(root).unwrap().to_path_buf();
            // This existing synchronization protocol records its holder PID;
            // it is the only state outside the report's read-only contract.
            if relative.as_path() == Path::new(".execution-policy-lock") {
                continue;
            }
            let metadata = fs::symlink_metadata(&path).expect("fixture entry metadata");
            assert!(!metadata.file_type().is_symlink(), "{path:?}");
            if metadata.is_dir() {
                snapshot.insert(relative, None);
                visit(root, &path, snapshot);
            } else {
                assert!(metadata.is_file(), "{path:?}");
                snapshot.insert(relative, Some(fs::read(&path).expect("fixture file")));
            }
        }
    }

    let mut snapshot = std::collections::BTreeMap::new();
    visit(root, root, &mut snapshot);
    snapshot
}

#[cfg(target_os = "linux")]
fn recorded_efficacy_command(
    data_dir: &Path,
    config_dir: &Path,
    session: &str,
    step: &str,
) -> (Option<i32>, Value) {
    let data_before = efficacy_storage_snapshot(data_dir);
    let config_before = efficacy_storage_snapshot(config_dir);
    let result = recorded_action_command(
        data_dir,
        config_dir,
        session,
        step,
        &[
            "--format",
            "json",
            "agent",
            "efficacy",
            "--session",
            session,
        ],
    );
    assert_eq!(
        efficacy_storage_snapshot(data_dir),
        data_before,
        "efficacy must not change session, journal, observation or learning state"
    );
    assert_eq!(
        efficacy_storage_snapshot(config_dir),
        config_before,
        "efficacy must not change configuration or learned priors"
    );
    result
}

#[cfg(target_os = "linux")]
#[test]
fn agent_apply_rejects_unbound_memory_caps_before_prechecks_or_actions() {
    use pt_core::action::memory_cap::MemoryCapPlan;
    use pt_core::action::reversal::ReversalScope;

    let data_dir = TempDir::new().expect("data dir");
    let config_dir = TempDir::new().expect("config dir");
    write_test_policy(config_dir.path());
    let victim = ForeignTarget::spawn("sleep 356");
    let identity = live_identity(victim.pid);
    let original_nice = nice_of(victim.pid).unwrap();
    let original_cgroup = fs::read_to_string(format!("/proc/{}/cgroup", victim.pid)).unwrap();
    let target = format!("{}:{}", victim.pid, identity.start_id.0);
    // This is a structurally valid observation, not permission to touch a live
    // controller. Only its deliberately invalid neighbors are sent to apply.
    let binding = MemoryCapPlan {
        target: identity.clone(),
        scope: ReversalScope {
            cgroup_path: "/pt-memory-cap-parser-fixture".to_string(),
            device: 1,
            inode: 2,
            mount_id: 3,
            boot_id: identity.start_id.0.split(':').next().unwrap().to_string(),
            mount_namespace_device: 4,
            mount_namespace_inode: 5,
            cgroup_namespace_device: 6,
            cgroup_namespace_inode: 7,
        },
        limit_bytes: 144 * 1024 * 1024,
        observed_high_bytes: None,
        observed_current_bytes: 160 * 1024 * 1024,
        observed_low_bytes: 16 * 1024 * 1024,
        observed_min_bytes: 8 * 1024 * 1024,
        page_size_bytes: 4096,
    };
    binding
        .validate(&identity)
        .expect("valid immutable cap binding");
    let mut valid = plan_action(Action::CapMemory, &identity);
    valid.memory_cap = Some(binding);
    let valid_session = session_with_plan(data_dir.path(), valid.clone());
    let valid_document = fs::read_to_string(
        data_dir
            .path()
            .join("sessions")
            .join(&valid_session)
            .join("decision/plan.json"),
    )
    .unwrap();
    pt_core::verify::parse_agent_plan(&valid_document).expect("valid cap parses without executing");

    for defect in [
        "missing",
        "target",
        "scope",
        "zero_limit",
        "raised_limit",
        "wrong_action",
        "routed",
    ] {
        let mut action = valid.clone();
        match defect {
            "missing" => action.memory_cap = None,
            "target" => action.memory_cap.as_mut().unwrap().target.uid ^= 1,
            "scope" => action.memory_cap.as_mut().unwrap().scope.inode = 0,
            "zero_limit" => action.memory_cap.as_mut().unwrap().limit_bytes = 0,
            "raised_limit" => action.memory_cap.as_mut().unwrap().limit_bytes = 256 * 1024 * 1024,
            "wrong_action" => action.action = Action::Renice,
            "routed" => action.routing = ActionRouting::ZombieToParent,
            _ => unreachable!(),
        }
        let session = session_with_plan(data_dir.path(), action);
        let output = cargo_bin_cmd!("pt-core")
            .timeout(Duration::from_secs(60))
            .env("PT_SKIP_GLOBAL_LOCK", "1")
            .env("PROCESS_TRIAGE_DATA", data_dir.path())
            .env("PROCESS_TRIAGE_CONFIG", config_dir.path())
            .env("PROCESS_TRIAGE_RETENTION", "off")
            .args([
                "--format",
                "json",
                "agent",
                "apply",
                "--session",
                &session,
                "--targets",
                &target,
                "--yes",
                "--settle",
                "0",
            ])
            .output()
            .expect("run actual apply with invalid memory cap");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            output.status.code(),
            Some(pt_core::exit_codes::ExitCode::InternalError.as_i32()),
            "{defect}: stdout={} stderr={stderr}",
            String::from_utf8_lossy(&output.stdout)
        );
        assert!(stderr.contains("invalid plan.json"), "{defect}: {stderr}");
        assert!(stderr.contains("memory cap"), "{defect}: {stderr}");
        let session_dir = data_dir.path().join("sessions").join(&session);
        assert!(
            !session_dir.join("action/outcomes.jsonl").exists(),
            "{defect}: no execution attempt"
        );
        assert!(
            !session_dir.join("action/reversals").exists(),
            "{defect}: no controller intent"
        );
        assert!(
            !data_dir.path().join("rate_limit.json").exists(),
            "{defect}: no action budget spent"
        );
        assert!(victim.alive(), "{defect}: owned target must survive");
        assert_eq!(live_identity(victim.pid), identity, "{defect}");
        assert_eq!(nice_of(victim.pid).unwrap(), original_nice, "{defect}");
        assert_eq!(
            fs::read_to_string(format!("/proc/{}/cgroup", victim.pid)).unwrap(),
            original_cgroup,
            "{defect}"
        );
    }
}

#[test]
fn agent_apply_recovery_replans_stale_identities_and_leaves_success_unmodified() {
    let data_dir = TempDir::new().expect("data dir");
    let config_dir = TempDir::new().expect("config dir");
    write_test_policy(config_dir.path());
    let victim = ForeignTarget::spawn("sleep 386");
    let identity = live_identity(victim.pid);
    let original_nice = nice_of(victim.pid).unwrap();
    let target = format!("{}:{}", victim.pid, identity.start_id.0);
    let mut stale = identity.clone();
    stale.uid = stale.uid.wrapping_add(1);
    let session = session_with_plan(data_dir.path(), plan_action(Action::Renice, &stale));

    // Preview and execution use different admission paths. Both must retain the
    // original identity refusal and persist the same safe, actionable response.
    for extra in [&["--dry-run"][..], &[][..]] {
        let (_, result) =
            apply_with_args(data_dir.path(), config_dir.path(), &session, &target, extra);
        assert_recovery_is_persisted(data_dir.path(), &session, &result, "identity_mismatch");
        let outcome = &result["outcomes"][0];
        assert_eq!(outcome["recovery_hint"]["recommended_action"], "replan");
        assert_eq!(
            outcome["recovery_hint"]["agent_next_step"],
            "pt --format json agent plan"
        );
        assert!(
            outcome.get("action").is_none(),
            "refusal is not execution: {result}"
        );
        assert!(outcome.get("executed_at").is_none(), "{result}");
        assert!(victim.alive());
        assert_eq!(live_identity(victim.pid), identity);
        assert_eq!(nice_of(victim.pid), Ok(original_nice));
        assert!(!data_dir.path().join("rate_limit.json").exists());
    }

    let fresh = session_with_plan(data_dir.path(), plan_action(Action::Renice, &identity));
    let (status, result) = apply(data_dir.path(), config_dir.path(), &fresh, &target);
    assert_eq!(status, "success", "{result}");
    assert!(
        result["outcomes"][0].get("failure_type").is_none(),
        "{result}"
    );
    assert!(
        result["outcomes"][0].get("recovery_hint").is_none(),
        "{result}"
    );
    assert!(victim.alive());
}

#[test]
fn agent_apply_refuses_the_live_protected_group_without_spending_budget() {
    let data_dir = TempDir::new().expect("data dir");
    let config_dir = TempDir::new().expect("config dir");
    write_test_policy(config_dir.path());
    let victim = ForeignTarget::spawn("sleep 354");
    let identity = live_identity(victim.pid);
    let target = format!("{}:{}", victim.pid, identity.start_id.0);
    let group = ProcessCommand::new("ps")
        .args(["-o", "group=", "-p", &victim.pid.to_string()])
        .output()
        .expect("collect the actual target group");
    assert!(group.status.success(), "group observation: {group:?}");
    let group = String::from_utf8(group.stdout).expect("group UTF-8");
    assert!(!group.trim().is_empty(), "group must be known");
    let policy_path = config_dir.path().join("policy.json");
    let mut policy: Policy = serde_json::from_slice(&fs::read(&policy_path).unwrap()).unwrap();
    policy.guardrails.protected_groups = vec![group.trim().to_string()];
    policy.data_loss_gates.block_if_recent_io_seconds = Some(1);
    fs::write(&policy_path, serde_json::to_vec_pretty(&policy).unwrap()).unwrap();
    let blocked_session = session_with_plan(data_dir.path(), plan_action(Action::Kill, &identity));
    let (status, json) = apply(
        data_dir.path(),
        config_dir.path(),
        &blocked_session,
        &target,
    );
    assert_eq!(status, "blocked_by_policy", "{json}");
    assert_eq!(
        json["outcomes"][0]["violation"]["rule"], "guardrails.protected_groups",
        "{json}"
    );
    assert_recovery_is_persisted(
        data_dir.path(),
        &blocked_session,
        &json,
        "process_protected",
    );
    assert_eq!(
        json["outcomes"][0]["recovery_hint"]["agent_next_step"],
        format!(
            "pt --format json agent sessions --session '{}' --detail",
            blocked_session
        )
    );
    // Exercise the suggested command through the real CLI. Session inspection
    // needs no target selector and reads the saved failure without resolving a
    // possibly reused numeric PID.
    let (inspection_code, inspection) = recorded_action_command(
        data_dir.path(),
        config_dir.path(),
        &blocked_session,
        "inspect-protected-recovery",
        &[
            "--format",
            "json",
            "agent",
            "sessions",
            "--session",
            &blocked_session,
            "--detail",
        ],
    );
    assert_eq!(inspection_code, Some(0), "{inspection}");
    assert_eq!(inspection["session_id"], blocked_session);
    assert_eq!(
        inspection["outcomes"][0]["recovery_hint"], json["outcomes"][0]["recovery_hint"],
        "the suggested inspection command must expose the saved failure"
    );
    assert!(victim.alive(), "the protected exact target must survive");
    assert_eq!(live_identity(victim.pid), identity);
    assert!(
        !data_dir.path().join("rate_limit.json").exists(),
        "a refused action must not prepare or spend kill budget"
    );

    // Removing only this group restriction permits the same live target, with
    // every other identity, session, writer and built-in check retained.
    policy.guardrails.protected_groups.clear();
    fs::write(&policy_path, serde_json::to_vec_pretty(&policy).unwrap()).unwrap();
    let permitted_session =
        session_with_plan(data_dir.path(), plan_action(Action::Kill, &identity));
    let (status, json) = apply(
        data_dir.path(),
        config_dir.path(),
        &permitted_session,
        &target,
    );
    assert_eq!(status, "success", "{json}");
    assert!(!victim.alive(), "the actually permitted target must exit");
    let budget: Value =
        serde_json::from_slice(&fs::read(data_dir.path().join("rate_limit.json")).unwrap())
            .unwrap();
    assert_eq!(budget["kill_timestamps"].as_array().unwrap().len(), 1);
    assert_eq!(budget["pending_kill_intent"], false);
}

#[test]
fn default_robot_policy_preserves_the_actual_useful_spare_target() {
    let data_dir = TempDir::new().expect("data dir");
    let config_dir = TempDir::new().expect("config dir");
    let policy = Policy::default();
    assert!(!policy.robot_mode.enabled);
    fs::write(
        config_dir.path().join("policy.json"),
        serde_json::to_vec_pretty(&policy).unwrap(),
    )
    .unwrap();
    let victim = ForeignTarget::spawn_with_tty(
        "exec python3 -c 'import time\nwhile True:\n t=time.monotonic()+0.02\n while time.monotonic()<t: pass\n time.sleep(0.08)'",
    );
    let identity = live_identity(victim.pid);
    let observation = quick_scan(&QuickScanOptions {
        pids: vec![victim.pid],
        ..QuickScanOptions::default()
    })
    .expect("observe the useful target's actual controlling terminal");
    assert!(observation
        .processes
        .iter()
        .find(|process| process.pid.0 == victim.pid)
        .expect("owned terminal target is present")
        .has_tty());
    // Fresh owned targets need explicit age/selection/threshold options. The
    // robot policy itself remains default, and no action is executed.
    let output = cargo_bin_cmd!("pt-core")
        .env("PROCESS_TRIAGE_DATA", data_dir.path())
        .env("PROCESS_TRIAGE_CONFIG", config_dir.path())
        .env("PROCESS_TRIAGE_RETENTION", "off")
        .env("PT_SKIP_GLOBAL_LOCK", "1")
        .timeout(Duration::from_secs(60))
        .args([
            "--format",
            "json",
            "--robot",
            "agent",
            "plan",
            "--min-age",
            "0",
            "--min-posterior",
            "0",
            "--pids",
            &victim.pid.to_string(),
        ])
        .output()
        .expect("run the actual default-policy robot planner");
    assert!(
        matches!(output.status.code(), Some(0 | 1)),
        "plan status={}, stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    let plan: Value = serde_json::from_slice(&output.stdout).expect("actual plan JSON");
    assert_eq!(plan["candidates"].as_array().unwrap().len(), 1, "{plan}");
    assert_eq!(plan["candidates"][0]["pid"], victim.pid);
    assert_eq!(
        plan["candidates"][0]["recommended_action"], "keep",
        "{plan}"
    );
    assert_eq!(
        plan["recommendations"]["spare_set"],
        serde_json::json!([victim.pid]),
        "{plan}"
    );
    assert!(plan["actions"].as_array().unwrap().is_empty(), "{plan}");
    assert!(victim.alive());
    assert_eq!(live_identity(victim.pid), identity);
    assert!(!data_dir.path().join("rate_limit.json").exists());
}

#[test]
fn agent_apply_persists_the_kill_budget_across_runs() {
    use std::io::Write;
    let data_dir = TempDir::new().expect("data dir");
    let config_dir = TempDir::new().expect("config dir");
    write_test_policy(config_dir.path());
    let policy_path = config_dir.path().join("policy.json");
    let mut policy: Policy = serde_json::from_slice(&fs::read(&policy_path).unwrap()).unwrap();
    policy.guardrails.max_kills_per_minute = Some(2);
    // A full one-second I/O window keeps this minute-budget probe inside its
    // declared window. The separate writer regressions exercise the data gate.
    policy.data_loss_gates.block_if_recent_io_seconds = Some(1);
    fs::write(&policy_path, serde_json::to_vec_pretty(&policy).unwrap()).unwrap();
    let first = ForeignTarget::spawn("sleep 351");
    let second = ForeignTarget::spawn("sleep 352");
    let third = ForeignTarget::spawn("sleep 353");
    let first_identity = live_identity(first.pid);
    let second_identity = live_identity(second.pid);
    let third_identity = live_identity(third.pid);
    let mut first_action = plan_action(Action::Kill, &first_identity);
    first_action.action_id = "first-kill".to_string();
    let mut second_action = plan_action(Action::Kill, &second_identity);
    second_action.action_id = "second-kill".to_string();
    let first_session = session_with_actions(data_dir.path(), vec![first_action, second_action]);
    let third_session =
        session_with_plan(data_dir.path(), plan_action(Action::Kill, &third_identity));
    let log_dir = Path::new("target/test-logs/e2e/rate_limit").join(format!(
        "{}-{}",
        std::process::id(),
        SessionId::new().0
    ));
    fs::create_dir_all(&log_dir).unwrap();
    let mut steps = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(log_dir.join("steps.jsonl"))
        .unwrap();
    let started = std::time::Instant::now();
    let mut first_execution_at: Option<chrono::DateTime<chrono::Utc>> = None;
    let mut first_budget_bytes = None;
    for (index, session) in [&first_session, &third_session].into_iter().enumerate() {
        let output = cargo_bin_cmd!("pt-core")
            .timeout(Duration::from_secs(120))
            .env("PT_SKIP_GLOBAL_LOCK", "1")
            .env("PROCESS_TRIAGE_DATA", data_dir.path())
            .env("PROCESS_TRIAGE_CONFIG", config_dir.path())
            .env("PROCESS_TRIAGE_RETENTION", "off")
            .args(apply_fixture_args(&[
                "--format",
                "json",
                "agent",
                "apply",
                "--session",
                session,
                "--recommended",
                "--yes",
            ]))
            .output()
            .unwrap();
        let observed_at = chrono::Utc::now();
        let budget_bytes = fs::read(data_dir.path().join("rate_limit.json")).unwrap();
        fs::write(log_dir.join(format!("{index}.budget.json")), &budget_bytes).unwrap();
        fs::write(log_dir.join(format!("{index}.stdout.json")), &output.stdout).unwrap();
        fs::write(
            log_dir.join(format!("{index}.stderr.jsonl")),
            &output.stderr,
        )
        .unwrap();
        writeln!(
            steps,
            "{}",
            serde_json::json!({
                "step": index, "session_id": session, "exit_code": output.status.code(),
                "elapsed_ms": started.elapsed().as_millis(),
                "observed_at": observed_at,
                "first_pre_execution_at": first_execution_at,
                "stdout_sha256": pt_bundle::FileEntry::compute_checksum(&output.stdout),
                "stderr_sha256": pt_bundle::FileEntry::compute_checksum(&output.stderr),
                "budget_sha256": pt_bundle::FileEntry::compute_checksum(&budget_bytes),
            })
        )
        .unwrap();
        let result: Value = serde_json::from_slice(&output.stdout).unwrap();
        let budget: Value = serde_json::from_slice(&budget_bytes).unwrap();
        let charges = budget["kill_timestamps"].as_array().unwrap();
        assert_eq!(charges.len(), 2, "{budget}");
        assert_eq!(budget["pending_kill_intent"], false, "{budget}");
        let charges: Vec<u64> = charges
            .iter()
            .map(|charge| charge.as_u64().unwrap())
            .collect();
        assert!(
            charges.windows(2).all(|pair| pair[0] <= pair[1]),
            "{budget}"
        );
        assert!(
            charges
                .iter()
                .all(|charge| *charge <= observed_at.timestamp().try_into().unwrap()),
            "future kill charge: {budget}"
        );
        if index == 0 {
            assert_eq!(output.status.code(), Some(2), "{result}");
            let outcomes = result["outcomes"].as_array().unwrap();
            assert_eq!(outcomes.len(), 2, "{result}");
            for (outcome, (action_id, identity)) in outcomes.iter().zip([
                ("first-kill", &first_identity),
                ("second-kill", &second_identity),
            ]) {
                assert_eq!(outcome["action_id"], action_id, "{result}");
                assert_eq!(outcome["pid"], identity.pid.0, "{result}");
                assert_eq!(
                    outcome["target"],
                    serde_json::to_value(identity).unwrap(),
                    "{result}"
                );
                assert_eq!(outcome["status"], "success", "{result}");
                assert_eq!(outcome["kill_signal_delivered"], true, "{result}");
                assert_eq!(outcome["signal_path"], SIGNAL_PATH, "{result}");
                let executed_at =
                    chrono::DateTime::parse_from_rfc3339(outcome["executed_at"].as_str().unwrap())
                        .unwrap()
                        .with_timezone(&chrono::Utc);
                first_execution_at =
                    Some(first_execution_at.map_or(executed_at, |first| first.min(executed_at)));
            }
            assert!(!first.alive());
            assert!(!second.alive());
            first_budget_bytes = Some(budget_bytes);
        } else {
            // Bind the endpoint to the actual policy refusal, before reporting
            // tail work. The start is captured before execution, not after slow
            // verification when the durable charge is written. Total command
            // latency remains recorded above and earns no performance credit.
            let events: Vec<Value> = String::from_utf8(output.stderr.clone())
                .unwrap()
                .lines()
                .filter(|line| !line.trim().is_empty())
                .map(|line| serde_json::from_str::<Value>(line).unwrap())
                .filter(|event| {
                    event["event"] == "action_complete"
                        && event["session_id"] == *session
                        && event["phase"] == "apply"
                        && event["details"]["action"] == "Kill"
                        && event["details"]["action_id"] == "a-kill"
                        && event["details"]["pid"] == third.pid
                        && event["details"]["status"] == "blocked_by_policy"
                })
                .collect();
            assert_eq!(
                events.len(),
                1,
                "expected one exact third-action refusal event"
            );
            let refused_at =
                chrono::DateTime::parse_from_rfc3339(events[0]["timestamp"].as_str().unwrap())
                    .unwrap()
                    .with_timezone(&chrono::Utc);
            assert!(refused_at <= observed_at, "refusal event is in the future");
            let window = refused_at.signed_duration_since(first_execution_at.unwrap());
            writeln!(
                steps,
                "{}",
                serde_json::json!({
                    "step": "minute_boundary", "first_pre_execution_at": first_execution_at,
                    "refused_at": refused_at, "observed_at": observed_at,
                    "window_ms": window.num_milliseconds(),
                    "total_elapsed_ms": started.elapsed().as_millis(),
                })
            )
            .unwrap();
            assert!(
                window >= chrono::Duration::zero() && window < chrono::Duration::seconds(60),
                "third attempt is outside the original minute window: {window}"
            );
            assert_eq!(output.status.code(), Some(4), "{result}");
            assert_eq!(result["outcomes"].as_array().unwrap().len(), 1, "{result}");
            assert_eq!(result["outcomes"][0]["action_id"], "a-kill", "{result}");
            assert_eq!(result["outcomes"][0]["pid"], third.pid, "{result}");
            assert_eq!(
                result["outcomes"][0]["status"], "blocked_by_policy",
                "{result}"
            );
            assert_eq!(result["outcomes"][0]["reason"], "rate_limit", "{result}");
            assert_eq!(
                result["outcomes"][0]["violation"]["kind"], "rate_limit_exceeded",
                "{result}"
            );
            assert_eq!(
                result["outcomes"][0]["violation"]["message"],
                "rate limit exceeded: 2 kills already performed this minute (max 2)",
                "{result}"
            );
            assert!(third.alive(), "rate-limited target was signaled");
            assert_eq!(live_identity(third.pid), third_identity);
            assert_eq!(
                budget_bytes,
                first_budget_bytes.as_ref().unwrap().as_slice(),
                "refusal changed the durable budget"
            );
        }
    }
}

/// Exercise the actual planner-to-apply contract, not a hand-authored action.
/// An explicit four-class test signature supplies the prior for our owned orphan;
/// default loss, FDR, posterior thresholds and runtime checks remain intact.
/// This tests controlled execution and identities, not calibration or FDR quality.
#[cfg(target_os = "linux")]
#[test]
fn actual_agent_plan_applies_and_verifies_its_saved_live_identity() {
    if live_test_harness::run_owned_unprivileged_case(
        "actual_agent_plan_applies_and_verifies_its_saved_live_identity",
    ) {
        return;
    }
    use pt_core::supervision::signature::{
        BetaParams, SignaturePriors, SignatureSchema, SupervisorSignature,
    };
    use pt_core::supervision::SupervisorCategory;
    use std::io::{BufRead, Write};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::process::Stdio;

    fn run_step(
        log_dir: &Path,
        step: &str,
        args: &[&str],
        data_dir: &Path,
        config_dir: &Path,
        timeout_seconds: u64,
    ) -> std::process::Output {
        let started = std::time::Instant::now();
        let args = apply_fixture_args(args);
        let output = cargo_bin_cmd!("pt-core")
            .timeout(Duration::from_secs(timeout_seconds))
            .env("PT_SKIP_GLOBAL_LOCK", "1")
            .env("PROCESS_TRIAGE_DATA", data_dir)
            .env("PROCESS_TRIAGE_CONFIG", config_dir)
            .env("PROCESS_TRIAGE_RETENTION", "off")
            .args(&args)
            .output()
            .expect("run actual agent step");
        static STEP_NUMBER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let index = STEP_NUMBER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let stdout_path = format!("{index}-{step}.stdout.json");
        let stderr_path = format!("{index}-{step}.stderr.jsonl");
        fs::write(log_dir.join(&stdout_path), &output.stdout).expect("save actual stdout");
        fs::write(log_dir.join(&stderr_path), &output.stderr).expect("save actual stderr");
        let record = serde_json::json!({
            "step": step, "command": "pt-core", "args": args,
            "exit_code": output.status.code(), "success": output.status.success(),
            "elapsed_ms": started.elapsed().as_millis(),
            "stdout_sha256": pt_bundle::FileEntry::compute_checksum(&output.stdout),
            "stderr_sha256": pt_bundle::FileEntry::compute_checksum(&output.stderr),
            "stdout_path": stdout_path, "stderr_path": stderr_path,
        });
        let mut log = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(log_dir.join("steps.jsonl"))
            .expect("open step log");
        writeln!(log, "{record}").expect("record actual step");
        eprintln!("{record}");
        output
    }

    struct BoundTarget(OwnedFd);
    impl Drop for BoundTarget {
        fn drop(&mut self) {
            // SAFETY: the pidfd binds only the process spawned by this test;
            // unlike a numeric PID it cannot signal a replacement process.
            unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    self.0.as_raw_fd(),
                    libc::SIGKILL,
                    std::ptr::null::<libc::siginfo_t>(),
                    0,
                );
            }
        }
    }

    struct OwnedSubreaper(Child);
    impl Drop for OwnedSubreaper {
        fn drop(&mut self) {
            // EOF asks this dedicated helper to use its original pidfd and reap
            // its own child, including when an assertion unwinds the test.
            drop(self.0.stdin.take());
            if let Err(error) = self.0.wait() {
                eprintln!("owned subreaper wait failed: {error}");
            }
        }
    }

    // Keep artifacts for inspection and never remove files as test cleanup.
    let data_dir = TempDir::new().expect("data dir").keep();
    let config_dir = TempDir::new().expect("config dir").keep();
    let log_dir = std::env::var_os("PT_TEST_UNPRIVILEGED_ARTIFACT_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/test-logs/e2e/agent_loop")
        })
        .join(format!(
            "{}-{}",
            chrono::Utc::now().timestamp_millis(),
            std::process::id()
        ));
    fs::create_dir_all(&log_dir).expect("step log directory");
    let mut policy = Policy::default();
    let defaults = serde_json::to_value(&policy).unwrap();
    policy.robot_mode.enabled = true;
    policy.guardrails.min_process_age_seconds = 0;
    let configured = serde_json::to_value(&policy).unwrap();
    let mut unchanged_defaults = configured.clone();
    unchanged_defaults["robot_mode"]["enabled"] = defaults["robot_mode"]["enabled"].clone();
    unchanged_defaults["guardrails"]["min_process_age_seconds"] =
        defaults["guardrails"]["min_process_age_seconds"].clone();
    assert_eq!(unchanged_defaults, defaults);
    assert_eq!(configured["loss_matrix"], defaults["loss_matrix"]);
    assert_eq!(configured["fdr_control"], defaults["fdr_control"]);
    assert_eq!(configured["fdr_control"]["enabled"], true);
    assert_eq!(
        configured["robot_mode"]["min_posterior"],
        defaults["robot_mode"]["min_posterior"]
    );
    assert_eq!(configured["guardrails"]["builtin_protection"], true);
    assert_eq!(
        configured["guardrails"]["never_kill_ppid"],
        defaults["guardrails"]["never_kill_ppid"]
    );
    fs::write(
        config_dir.join("policy.json"),
        serde_json::to_vec_pretty(&policy).expect("serialize isolated policy"),
    )
    .expect("write isolated policy");

    // The dedicated helper is a kernel child subreaper; do not change the test
    // process's adoption behavior. Its setsid intermediate exits after the
    // helper binds a pidfd, genuinely orphaning and adopting the sleep child.
    let unique_seconds = format!("1000.{}", std::process::id());
    let script = r#"
import ctypes, json, os, signal, sys, time
from pathlib import Path
assert ctypes.CDLL(None, use_errno=True).prctl(36, 1, 0, 0, 0) == 0
zombie_names = json.loads(sys.argv[2])
supervision_ready = json.loads(sys.argv[3])
zombie_parent_script = '''
import ctypes, json, os, signal, sys, time
from pathlib import Path
libc = ctypes.CDLL(None, use_errno=True)
# The exec'd Python runtime can retain its own read-only libffi descriptor.
# Finish interpreter initialization, then establish the same exact descriptor
# isolation as the sleep fixture before announcing the parent or forking.
for fd in [int(name) for name in os.listdir('/proc/self/fd') if int(name) > 2]:
    try:
        os.close(fd)
    except OSError:
        pass
supervision_ready = json.loads(sys.argv[2])
if supervision_ready is not None:
    assert libc.prctl(3, 0, 0, 0, 0) == 1
    def make_nondumpable(signum, frame):
        assert signum == signal.SIGUSR1
        assert libc.prctl(4, 0, 0, 0, 0) == 0
        evidence = {'status': 'READY', 'pid': os.getpid(), 'uid': os.getuid(),
                    'dumpable': libc.prctl(3, 0, 0, 0, 0),
                    'raw_stat': Path('/proc/self/stat').read_text()}
        Path(supervision_ready).write_text(json.dumps(evidence))
    signal.signal(signal.SIGUSR1, make_nondumpable)
assert libc.prctl(15, ctypes.c_char_p(b'pt-zparent'), 0, 0, 0) == 0
for name in json.loads(sys.argv[1]) or []:
    child = os.fork()
    if child == 0:
        try:
            assert libc.prctl(15, ctypes.c_char_p(name.encode()), 0, 0, 0) == 0
        except BaseException:
            os._exit(1)
        os._exit(0)
# Keep the two children unreaped until the owned subreaper ends this fixture.
while True:
    time.sleep(60)
'''
def reap_owned_children():
    while True:
        try:
            os.waitpid(-1, 0)
        except ChildProcessError:
            return
pid_read, pid_write = os.pipe()
ack_read, ack_write = os.pipe()
intermediate = os.fork()
if intermediate == 0:
    os.close(pid_read)
    os.close(ack_write)
    os.setsid()
    target = os.fork()
    if target == 0:
        null = os.open('/dev/null', os.O_RDWR)
        for fd in (0, 1, 2):
            os.dup2(null, fd)
        for fd in [int(name) for name in os.listdir('/proc/self/fd') if int(name) > 2]:
            try:
                os.close(fd)
            except OSError:
                pass
        if zombie_names is None and supervision_ready is None:
            os.execve('/usr/bin/sleep', ['sleep', sys.argv[1]], {'PATH': '/usr/bin:/bin'})
        os.execve('/usr/bin/python3', ['python3', '-c', zombie_parent_script,
                  json.dumps(zombie_names), json.dumps(supervision_ready)], {'PATH': '/usr/bin:/bin'})
    os.write(pid_write, str(target).encode() + b'\n')
    os.close(pid_write)
    if os.read(ack_read, 1) != b'1':
        # Before adoption this is our unreaped direct child: its PID cannot be
        # reused. Bootstrap refusal must kill/reap it without a scanner PID.
        try:
            os.kill(target, signal.SIGKILL)
        except ProcessLookupError:
            pass
        os.waitpid(target, 0)
    os._exit(0)
os.close(pid_write)
os.close(ack_read)
with os.fdopen(pid_read) as pipe:
    target = int(pipe.readline())
try:
    pidfd = os.pidfd_open(target)
except BaseException:
    os.close(ack_write)
    assert os.waitpid(intermediate, 0) == (intermediate, 0)
    reap_owned_children()
    raise
try:
    os.write(ack_write, b'1')
    os.close(ack_write)
    assert os.waitpid(intermediate, 0) == (intermediate, 0)
    deadline = time.monotonic() + 5
    expected_comm = 'sleep' if zombie_names is None and supervision_ready is None else 'pt-zparent'
    while Path('/proc/' + str(target) + '/comm').read_text().strip() != expected_comm:
        assert time.monotonic() < deadline
        time.sleep(0.01)
    zombie_children = []
    if zombie_names is not None:
        while True:
            children_file = Path('/proc/' + str(target) + '/task/' + str(target) + '/children')
            zombie_children = [int(pid) for pid in children_file.read_text().split()]
            observed = [(Path('/proc/' + str(pid) + '/comm').read_text().strip(),
                         Path('/proc/' + str(pid) + '/stat').read_text().rsplit(') ', 1)[1].split()[0])
                        for pid in zombie_children]
            if len(observed) == 2 and sorted(name for name, state in observed) == sorted(zombie_names) \
                    and all(state == 'Z' for name, state in observed):
                break
            assert time.monotonic() < deadline
            time.sleep(0.01)
    # comm changes at exec before the dynamic loader closes its temporary FD.
    # Reuse the original readiness deadline; never filter a live descriptor or
    # relax the independent Rust snapshot's exact [0, 1, 2] /dev/null checks.
    while True:
        descriptors = []
        fd_names = []
        snapshot_race = None
        try:
            fd_names = os.listdir('/proc/' + str(target) + '/fd')
            for name in fd_names:
                descriptors.append({
                    'fd': int(name),
                    'destination': os.readlink('/proc/' + str(target) + '/fd/' + name),
                    'raw_fdinfo': Path('/proc/' + str(target) + '/fdinfo/' + name).read_text()})
        except FileNotFoundError as error:
            snapshot_race = str(error)
        descriptors.sort(key=lambda descriptor: descriptor['fd'])
        if snapshot_race is None and [item['fd'] for item in descriptors] == [0, 1, 2] \
                and all(item['destination'] == '/dev/null' for item in descriptors):
            assert time.monotonic() < deadline, 'owned descriptor readiness deadline expired'
            break
        print(json.dumps({'event': 'owned_descriptor_not_ready', 'pid': target,
                          'fd_names': fd_names, 'descriptors': descriptors,
                          'snapshot_race': snapshot_race}), file=sys.stderr, flush=True)
        assert time.monotonic() < deadline, 'owned descriptor readiness deadline expired'
        time.sleep(0.01)
    print(json.dumps({'pid': target, 'former_parent': intermediate,
                      'adoptive_parent': os.getpid(), 'zombie_children': zombie_children,
                      'descriptors': descriptors}), flush=True)
    command = sys.stdin.readline()
    if supervision_ready is not None and command:
        assert command.strip() == 'nondumpable'
        assert not Path(supervision_ready).exists()
        signal.pidfd_send_signal(pidfd, signal.SIGUSR1, None, 0)
        deadline = time.monotonic() + 5
        while True:
            try:
                ready = json.loads(Path(supervision_ready).read_text())
                break
            except (FileNotFoundError, json.JSONDecodeError):
                assert time.monotonic() < deadline
                time.sleep(0.01)
        assert ready['status'] == 'READY' and ready['pid'] == target and ready['dumpable'] == 0
        print(json.dumps(ready), flush=True)
        sys.stdin.readline()
finally:
    try:
        signal.pidfd_send_signal(pidfd, signal.SIGKILL, None, 0)
    except ProcessLookupError:
        pass
    os.waitpid(target, 0)
    reap_owned_children()
    os.close(pidfd)
    print('Owned pidfd target reaped; files retained', file=sys.stderr, flush=True)
"#;
    let spawn_owned_orphan = |target_log: &Path,
                              seconds: &str,
                              data: &Path,
                              config: &Path,
                              zombie_names: Option<&[String; 2]>,
                              supervision_ready: Option<&Path>| {
        let mut reaper = OwnedSubreaper(
            ProcessCommand::new("python3")
                .args(["-u", "-c", script, seconds])
                .arg(serde_json::to_string(&zombie_names).unwrap())
                .arg(serde_json::to_string(&supervision_ready).unwrap())
                .env_clear()
                .env("PATH", "/usr/bin:/bin")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(fs::File::create(target_log.join("target-launch.stderr")).unwrap())
                .spawn()
                .expect("spawn owned subreaper"),
        );
        let mut line = String::new();
        std::io::BufReader::new(reaper.0.stdout.as_mut().expect("adoption evidence pipe"))
            .read_line(&mut line)
            .expect("read adopted target evidence");
        let adoption: Value = serde_json::from_str(&line).expect("actual kernel adoption evidence");
        let pid: u32 = adoption["pid"].as_u64().unwrap().try_into().unwrap();
        assert_eq!(adoption["adoptive_parent"], reaper.0.id());
        // SAFETY: pidfd_open observes our owned process. Ownership transfers
        // once to OwnedFd and lasts through all assertions and cleanup.
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
        assert!(fd >= 0, "pidfd_open: {}", std::io::Error::last_os_error());
        let target = BoundTarget(unsafe { OwnedFd::from_raw_fd(fd as i32) });
        let identity = live_identity(pid);
        let raw_stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
        let fields: Vec<_> = raw_stat
            .rsplit_once(") ")
            .unwrap()
            .1
            .split_whitespace()
            .collect();
        assert_eq!(fields[1].parse::<u32>().unwrap(), reaper.0.id());
        assert_eq!(
            fields[3].parse::<u32>().unwrap(),
            adoption["former_parent"].as_u64().unwrap() as u32
        );
        assert_ne!(adoption["former_parent"], adoption["adoptive_parent"]);
        assert_ne!(identity.sid, Some(pid));
        assert_eq!(fields[4], "0", "orphan must have no controlling terminal");
        assert_ne!(fields[0], "Z");
        // SAFETY: getuid has no pointer arguments and only observes this process.
        assert_eq!(identity.uid, unsafe { libc::getuid() });
        assert_eq!(
            fs::read(format!("/proc/{pid}/environ")).unwrap(),
            b"PATH=/usr/bin:/bin\0"
        );
        let mut descriptors = Vec::new();
        for path in fs::read_dir(format!("/proc/{pid}/fd")).unwrap() {
            let path = path.unwrap().path();
            let fd: u32 = path.file_name().unwrap().to_str().unwrap().parse().unwrap();
            let destination = fs::read_link(&path).unwrap();
            let raw_fdinfo = fs::read_to_string(format!("/proc/{pid}/fdinfo/{fd}")).unwrap();
            descriptors.push(
                serde_json::json!({"fd":fd, "destination":destination, "raw_fdinfo":raw_fdinfo}),
            );
        }
        descriptors.sort_by_key(|descriptor| descriptor["fd"].as_u64().unwrap());
        // Persist actual readiness and descriptor observations before asserting
        // their shape so a failed owned fixture remains diagnosable.
        fs::write(
            target_log.join("owned-target-before.json"),
            serde_json::to_vec_pretty(&serde_json::json!({
                "adoption":adoption, "identity":identity, "raw_stat":raw_stat,
                "raw_status":fs::read_to_string(format!("/proc/{pid}/status")).unwrap(),
                "descriptors":descriptors, "data_dir":data, "config_dir":config,
            }))
            .unwrap(),
        )
        .unwrap();
        for descriptor in &descriptors {
            assert_eq!(
                Path::new(descriptor["destination"].as_str().unwrap()),
                Path::new("/dev/null")
            );
        }
        assert_eq!(
            descriptors
                .iter()
                .map(|descriptor| descriptor["fd"].as_u64().unwrap())
                .collect::<Vec<_>>(),
            vec![0, 1, 2]
        );
        (reaper, target, identity)
    };
    let (mut reaper, _target, identity) = spawn_owned_orphan(
        &log_dir,
        &unique_seconds,
        &data_dir,
        &config_dir,
        None,
        None,
    );
    let pid = identity.pid.0;

    // This intentionally strong typed prior is input to the real Bayesian path,
    // not a claim that the prior is calibrated for production processes.
    let argument_pattern = format!(r"(^|\s){}$", regex::escape(&unique_seconds));
    let mut signatures = SignatureSchema::new();
    signatures.add(
        SupervisorSignature::new("literal-owned-sleep", SupervisorCategory::Other)
            .with_process_patterns(vec!["^sleep$"])
            .with_arg_patterns(vec![&argument_pattern])
            .with_priors(SignaturePriors {
                useful: Some(BetaParams::new(1.0, 999.0)),
                useful_bad: Some(BetaParams::new(1.0, 999.0)),
                abandoned: Some(BetaParams::new(999.0, 1.0)),
                zombie: Some(BetaParams::new(1.0, 999.0)),
            }),
    );
    signatures.validate_for_activation().unwrap();
    fs::write(
        config_dir.join("signatures.json"),
        signatures.to_json().unwrap(),
    )
    .unwrap();
    let validated = run_step(
        &log_dir,
        "signature_validate",
        &["--format", "json", "signature", "validate"],
        &data_dir,
        &config_dir,
        30,
    );
    assert_eq!(validated.status.code(), Some(0), "{validated:?}");

    let planned = run_step(
        &log_dir,
        "plan",
        &[
            "--format",
            "json",
            "agent",
            "plan",
            "--min-age",
            "0",
            "--max-candidates",
            "20",
            "--pids",
            &pid.to_string(),
        ],
        &data_dir,
        &config_dir,
        180,
    );
    assert!(
        planned.status.code() == Some(1),
        "planner stderr: {}",
        String::from_utf8_lossy(&planned.stderr)
    );
    let document: Value = serde_json::from_slice(&planned.stdout).expect("actual plan JSON");
    let pressure: pt_core::collect::pressure::PressureSnapshot =
        serde_json::from_value(document["system_state"]["pressure"].clone())
            .expect("actual typed kernel-pressure reading is persisted");
    assert!(pressure.sampled_at_ms > 0);
    assert!(pressure.cpus > 0);
    let meminfo = fs::read_to_string("/proc/meminfo").expect("kernel memory inventory");
    let total_kib: u64 = meminfo
        .lines()
        .find_map(|line| line.strip_prefix("MemTotal:"))
        .and_then(|value| value.split_whitespace().next())
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(pressure.meminfo.unwrap().total, Some(total_kib * 1024));
    assert_eq!(document["args"]["pids"], serde_json::json!([pid]));
    assert_eq!(document["candidates"].as_array().unwrap().len(), 1);
    let session = document["session_id"].as_str().expect("actual session ID");
    let store = SessionStore::at_data_dir(&data_dir);
    let handle = store
        .open(&SessionId::parse(session).expect("canonical session ID"))
        .expect("open planned session");
    let persisted = fs::read(handle.dir.join("decision/plan.json")).expect("saved actual plan");
    assert_eq!(
        serde_json::from_slice::<Value>(&persisted).unwrap(),
        document
    );
    let plan: Plan = serde_json::from_slice(&persisted).expect("planner output is executable Plan");
    let action = plan
        .actions
        .iter()
        .find(|action| action.target.pid.0 == pid)
        .unwrap_or_else(|| panic!("spawned target absent from actual plan: {document}"));
    assert_eq!(action.action, Action::Kill);
    assert_eq!(action.target.start_id, identity.start_id);
    assert_eq!(action.target.uid, identity.uid);
    assert_eq!(action.target.sid, identity.sid);
    let io_baseline = document["recent_io_baselines"]
        .as_array()
        .expect("planner retains recent-I/O observations")
        .iter()
        .find(|baseline| baseline["target"]["pid"] == pid)
        .expect("actual executable target has a saved I/O baseline");
    assert_eq!(io_baseline["target"]["start_id"], identity.start_id.0);
    assert_eq!(io_baseline["target"]["uid"], identity.uid);
    assert!(io_baseline["wchar"].is_u64());
    assert!(io_baseline["write_bytes"].is_u64());
    assert!(
        io_baseline["started_boot_ns"].as_u64().unwrap()
            <= io_baseline["finished_boot_ns"].as_u64().unwrap()
    );
    let boot_id = fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap();
    assert_eq!(io_baseline["scope"]["boot_id"], boot_id.trim());
    assert_eq!(document["candidates"][0]["ppid"], reaper.0.id());
    assert_eq!(
        document["candidates"][0]["inference"]["prior_source"],
        "signature"
    );
    assert_eq!(document["candidates"][0]["inference"]["mode"], "bayesian");
    assert_eq!(
        document["candidates"][0]["signature"]["name"],
        "literal-owned-sleep"
    );
    assert_eq!(
        document["candidates"][0]["inference"]["fast_path"]["used"],
        false
    );
    assert!(
        !action.pre_checks.is_empty(),
        "planner must retain required checks"
    );
    assert!(action.rationale.posterior.is_some());

    // Export the actual producer document, including its full executable schema.
    // A sharing profile pseudonymizes identities but must preserve typed checks,
    // timeouts, actions, and numerical evidence for inspection.
    let bundle_path = data_dir.join("actual-plan-safe.ptb");
    let bundled = run_step(
        &log_dir,
        "bundle_actual_plan",
        &[
            "--format",
            "json",
            "bundle",
            "create",
            "--session",
            session,
            "--output",
            bundle_path.to_str().unwrap(),
        ],
        &data_dir,
        &config_dir,
        60,
    );
    assert!(
        bundled.status.success(),
        "actual plan export: {}",
        String::from_utf8_lossy(&bundled.stderr)
    );
    let mut reader = pt_bundle::BundleReader::open(&bundle_path).unwrap();
    assert!(reader.verify_all().is_empty());
    let exported: Plan = reader.read_plan().unwrap().expect("typed exported Plan");
    assert_eq!(exported.actions.len(), plan.actions.len());
    for (exported, original) in exported.actions.iter().zip(&plan.actions) {
        assert_eq!(exported.target.pid, original.target.pid);
        assert_eq!(exported.target.uid, original.target.uid);
        assert_eq!(exported.target.pgid, original.target.pgid);
        assert_eq!(exported.target.sid, original.target.sid);
        assert_eq!(exported.target.quality, original.target.quality);
        assert_eq!(exported.action, original.action);
        assert_eq!(exported.order, original.order);
        assert_eq!(exported.stage, original.stage);
        assert_eq!(exported.pre_checks, original.pre_checks);
        assert_eq!(exported.blocked, original.blocked);
        assert_eq!(exported.routing, original.routing);
        assert_eq!(exported.confidence, original.confidence);
        assert_eq!(
            serde_json::to_value(&exported.timeouts).unwrap(),
            serde_json::to_value(&original.timeouts).unwrap()
        );
        assert_eq!(exported.rationale.posterior, original.rationale.posterior);
        assert_eq!(
            exported.rationale.expected_loss,
            original.rationale.expected_loss
        );
        assert_eq!(
            exported.rationale.expected_recovery,
            original.rationale.expected_recovery
        );
        assert_eq!(exported.rationale.memory_mb, original.rationale.memory_mb);
    }
    assert_eq!(
        serde_json::to_value(&exported.gates_summary).unwrap(),
        serde_json::to_value(&plan.gates_summary).unwrap()
    );
    assert!(
        !String::from_utf8(reader.read_verified("plan.json").unwrap())
            .unwrap()
            .contains(&unique_seconds)
    );

    // A supplied stale identity must refuse before runtime work, even when the
    // saved plan contains a valid action for this same live PID.
    for invalid_target in [format!("{pid}:stale-start-id"), pid.to_string()] {
        let refused = run_step(
            &log_dir,
            "apply_invalid_identity",
            &[
                "--format",
                "json",
                "agent",
                "apply",
                "--session",
                session,
                "--targets",
                &invalid_target,
                "--yes",
            ],
            &data_dir,
            &config_dir,
            30,
        );
        assert!(!refused.status.success());
        assert!(
            String::from_utf8_lossy(&refused.stderr).contains("agent apply:"),
            "identity refusal must come from apply: {refused:?}"
        );
        assert!(state_of(pid).is_some_and(|state| state != 'Z'));
        assert!(!handle.dir.join("action/outcomes.jsonl").exists());
    }

    // Scope the real apply to our one exact identity, regardless of what the
    // planner observes on the worker. The normal runtime safety checks run.
    let target = format!("{pid}:{}", identity.start_id.0);
    policy.robot_mode.require_policy_snapshot = Some(true);
    fs::write(
        config_dir.join("policy.json"),
        serde_json::to_vec_pretty(&policy).unwrap(),
    )
    .unwrap();
    let mut malformed_age_snapshot = serde_json::to_value(&policy).unwrap();
    malformed_age_snapshot["min_process_age_seconds"] = serde_json::json!("invalid");
    for (step, snapshot) in [
        ("apply_missing_snapshot", None),
        (
            "apply_incomplete_snapshot",
            Some(serde_json::json!({"min_process_age_seconds": 0})),
        ),
        (
            "apply_malformed_snapshot",
            Some(serde_json::json!("invalid")),
        ),
        ("apply_malformed_snapshot_age", Some(malformed_age_snapshot)),
    ] {
        let mut without_snapshot: Value = serde_json::from_slice(&persisted).unwrap();
        let has_snapshot = snapshot.is_some();
        if let Some(snapshot) = snapshot {
            without_snapshot["policy_snapshot"] = snapshot;
        } else {
            without_snapshot
                .as_object_mut()
                .unwrap()
                .remove("policy_snapshot");
        }
        fs::write(
            handle.dir.join("decision/plan.json"),
            serde_json::to_vec(&without_snapshot).unwrap(),
        )
        .unwrap();
        let refused = run_step(
            &log_dir,
            step,
            &[
                "--format",
                "json",
                "agent",
                "apply",
                "--session",
                session,
                "--targets",
                &target,
                "--yes",
            ],
            &data_dir,
            &config_dir,
            30,
        );
        assert_eq!(refused.status.code(), Some(4));
        assert!(String::from_utf8_lossy(&refused.stderr)
            .contains("requires a valid recorded policy snapshot"));
        if has_snapshot {
            let response: Value = serde_json::from_slice(&refused.stdout).unwrap();
            assert_eq!(response["error"], "invalid_policy_snapshot");
            assert_eq!(response["session_id"], session);
        }
        assert!(state_of(pid).is_some_and(|state| state != 'Z'));
        assert!(!handle.dir.join("action/outcomes.jsonl").exists());
    }
    let mut tampered: Value = serde_json::from_slice(&persisted).unwrap();
    for saved_action in tampered["actions"].as_array_mut().unwrap() {
        saved_action["pre_checks"] = serde_json::json!([]);
        saved_action["target"]["uid"] = serde_json::json!(identity.uid.wrapping_add(1));
    }
    fs::write(
        handle.dir.join("decision/plan.json"),
        serde_json::to_vec(&tampered).unwrap(),
    )
    .unwrap();
    let refused = run_step(
        &log_dir,
        "apply_tampered_plan",
        &[
            "--format",
            "json",
            "agent",
            "apply",
            "--session",
            session,
            "--targets",
            &target,
            "--yes",
        ],
        &data_dir,
        &config_dir,
        240,
    );
    let refusal: Value = serde_json::from_slice(&refused.stdout).unwrap_or_else(|error| {
        panic!(
            "tampered-plan JSON {error}: {}",
            String::from_utf8_lossy(&refused.stderr)
        )
    });
    assert_eq!(refusal["outcomes"][0]["status"], "identity_mismatch");
    assert!(state_of(pid).is_some_and(|state| state != 'Z'));
    fs::write(handle.dir.join("decision/plan.json"), &persisted).unwrap();

    let applied = run_step(
        &log_dir,
        "apply",
        &[
            "--format",
            "json",
            "agent",
            "apply",
            "--session",
            session,
            "--targets",
            &target,
            "--yes",
        ],
        &data_dir,
        &config_dir,
        240,
    );
    assert_eq!(applied.status.code(), Some(2), "{applied:?}");
    let applied: Value = serde_json::from_slice(&applied.stdout).expect("actual apply JSON");
    assert_eq!(
        applied["outcomes"][0]["status"], "success",
        "actual planned action: {applied}"
    );
    assert_eq!(applied["outcomes"].as_array().unwrap().len(), 1);
    assert_eq!(applied["outcomes"][0]["pid"], pid);
    assert_eq!(applied["outcomes"][0]["action_id"], action.action_id);
    assert!(state_of(pid).is_none_or(|state| state == 'Z'));

    let verified = run_step(
        &log_dir,
        "verify",
        &["--format", "json", "agent", "verify", "--session", session],
        &data_dir,
        &config_dir,
        60,
    );
    assert_eq!(verified.status.code(), Some(0), "{verified:?}");
    let verification: Value = serde_json::from_slice(&verified.stdout).unwrap_or_else(|error| {
        panic!(
            "verify JSON {error}: {}",
            String::from_utf8_lossy(&verified.stderr)
        )
    });
    let outcome = verification["action_outcomes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|outcome| outcome["target"]["pid"] == pid)
        .expect("verified target");
    assert_eq!(outcome["outcome"], "confirmed_dead", "{verification}");
    assert!(outcome["target"]["cmd_full"]
        .as_str()
        .unwrap()
        .contains(&unique_seconds));

    // Resume consumes the actual saved execution, never a manufactured success
    // record. The still-running owned subreaper supplies an independent live
    // identity whose survival is checked across every evidence refusal.
    let resume_survivor = live_identity(reaper.0.id());
    assert!(state_of(resume_survivor.pid.0).is_some_and(|state| state != 'Z'));
    let outcomes_path = handle.dir.join("action/outcomes.jsonl");
    let original_outcomes = fs::read(&outcomes_path).unwrap();
    let original_budget = fs::read(data_dir.join("rate_limit.json")).unwrap();
    fs::write(
        log_dir.join("resume-original-outcomes.jsonl"),
        &original_outcomes,
    )
    .unwrap();
    fs::write(
        log_dir.join("resume-original-budget.json"),
        &original_budget,
    )
    .unwrap();
    let assert_resume_unchanged = |expected_plan: &[u8], expected_outcomes: &[u8]| {
        assert_eq!(
            fs::read(handle.dir.join("decision/plan.json")).unwrap(),
            expected_plan
        );
        assert_eq!(fs::read(&outcomes_path).unwrap(), expected_outcomes);
        assert_eq!(
            fs::read(data_dir.join("rate_limit.json")).unwrap(),
            original_budget
        );
        assert!(state_of(resume_survivor.pid.0).is_some_and(|state| state != 'Z'));
        assert_eq!(live_identity(resume_survivor.pid.0), resume_survivor);
        assert!(state_of(pid).is_none_or(|state| state == 'Z'));
    };
    let resume_args = apply_fixture_args(&[
        "--format",
        "json",
        "agent",
        "apply",
        "--session",
        session,
        "--resume",
        "--yes",
        "--recommended",
    ]);
    let resumed = run_step(
        &log_dir,
        "resume_actual_success",
        &resume_args,
        &data_dir,
        &config_dir,
        30,
    );
    assert_eq!(
        resumed.status.code(),
        Some(pt_core::exit_codes::ExitCode::Clean.as_i32()),
        "{resumed:?}"
    );
    let resume_result: Value = serde_json::from_slice(&resumed.stdout).unwrap();
    assert_eq!(resume_result["session_id"], session);
    assert_eq!(resume_result["note"], "nothing_to_do");
    assert_eq!(resume_result["summary"]["attempted"], 0);
    assert_eq!(resume_result["summary"]["resumed_skipped"], 1);
    assert_eq!(resume_result["resumed"], true);
    assert_eq!(
        resume_result["resume_evidence_scope"],
        "historical_execution_completion_not_current_postcondition"
    );
    assert!(resume_result["outcomes"].as_array().unwrap().is_empty());
    let resumed_outcomes = resume_result["resumed_outcomes"].as_array().unwrap();
    assert_eq!(resumed_outcomes.len(), 1);
    let resume_validated_at: chrono::DateTime<chrono::Utc> =
        serde_json::from_value(resume_result["resume_validated_at"].clone()).unwrap();
    assert_resume_unchanged(&persisted, &original_outcomes);

    let saved_outcomes: Vec<Value> = std::str::from_utf8(&original_outcomes)
        .unwrap()
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let successful_index = saved_outcomes
        .iter()
        .position(|saved| saved["action_id"] == action.action_id && saved["status"] == "success")
        .expect("actual producer action has its real successful outcome");
    assert_eq!(
        saved_outcomes[successful_index]["target"],
        serde_json::to_value(&identity).unwrap()
    );
    let historical: pt_core::verify::SavedActionOutcome =
        serde_json::from_value(saved_outcomes[successful_index].clone()).unwrap();
    assert_eq!(
        resumed_outcomes[0],
        serde_json::to_value(&historical).unwrap()
    );
    assert!(historical.executed_at.unwrap() <= resume_validated_at);
    assert_eq!(
        resumed_outcomes[0]["executed_at"],
        saved_outcomes[successful_index]["executed_at"]
    );
    assert_eq!(
        resumed_outcomes[0]["execution_clock"],
        saved_outcomes[successful_index]["execution_clock"]
    );

    // An exact-target retry must retain the receipt even when the live age
    // filter removes the completed process (or it has left the table entirely).
    let exact_target = format!("{pid}:{}", identity.start_id.0);
    let filtered_resume_args = apply_fixture_args(&[
        "--format",
        "json",
        "agent",
        "apply",
        "--session",
        session,
        "--resume",
        "--yes",
        "--min-age",
        "86400",
        "--targets",
        &exact_target,
    ]);
    let filtered_resume = run_step(
        &log_dir,
        "resume_completed_exact_target_after_age_filter",
        &filtered_resume_args,
        &data_dir,
        &config_dir,
        30,
    );
    assert_eq!(
        filtered_resume.status.code(),
        Some(pt_core::exit_codes::ExitCode::Clean.as_i32()),
        "{filtered_resume:?}"
    );
    let filtered_result: Value = serde_json::from_slice(&filtered_resume.stdout).unwrap();
    assert_eq!(filtered_result["summary"]["attempted"], 0);
    assert_eq!(filtered_result["summary"]["resumed_skipped"], 1);
    assert!(filtered_result["outcomes"].as_array().unwrap().is_empty());
    assert_eq!(filtered_result["resumed_outcomes"][0], resumed_outcomes[0]);
    assert_resume_unchanged(&persisted, &original_outcomes);

    let mut start_parts = identity.start_id.0.rsplitn(3, ':');
    assert_eq!(start_parts.next().unwrap().parse::<u32>().unwrap(), pid);
    let wrong_birth = start_parts
        .next()
        .unwrap()
        .parse::<u64>()
        .unwrap()
        .checked_add(1)
        .unwrap();
    let wrong_start_id = format!("{}:{wrong_birth}:{pid}", start_parts.next().unwrap());
    for field in ["pid", "start_id", "uid", "executed_at"] {
        let mut altered = saved_outcomes.clone();
        let future_execution = chrono::Utc::now() + chrono::Duration::days(1);
        // Keep admission/terminal evidence paired so these cases continue to
        // exercise canonical target and timestamp validation independently.
        for saved in altered.iter_mut().filter(|saved| {
            saved["action_id"] == action.action_id
                && matches!(
                    saved["status"].as_str(),
                    Some("execution_started" | "success")
                )
        }) {
            match field {
                "pid" => {
                    saved["pid"] = serde_json::json!(resume_survivor.pid.0);
                    saved["target"]["pid"] = serde_json::json!(resume_survivor.pid.0);
                }
                "start_id" => saved["target"]["start_id"] = serde_json::json!(wrong_start_id),
                "uid" => {
                    saved["target"]["uid"] = serde_json::json!(identity.uid.wrapping_add(1));
                }
                "executed_at" => saved["executed_at"] = serde_json::json!(future_execution),
                _ => unreachable!("fixed identity mutation cases"),
            }
        }
        assert_eq!(altered[successful_index]["action_id"], action.action_id);
        assert_eq!(altered[successful_index]["status"], "success");
        let altered_bytes = altered
            .iter()
            .map(|saved| serde_json::to_string(saved).unwrap())
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";
        fs::write(&outcomes_path, altered_bytes.as_bytes()).unwrap();
        fs::write(
            log_dir.join(format!("resume-tampered-{field}-outcomes.jsonl")),
            altered_bytes.as_bytes(),
        )
        .unwrap();
        let refused = run_step(
            &log_dir,
            &format!("resume_tampered_{field}"),
            &resume_args,
            &data_dir,
            &config_dir,
            30,
        );
        assert_eq!(
            refused.status.code(),
            Some(pt_core::exit_codes::ExitCode::PolicyBlocked.as_i32()),
            "{refused:?}"
        );
        let error = String::from_utf8_lossy(&refused.stderr);
        assert!(
            error.contains("refusing uncertain execution replay"),
            "{error}"
        );
        let refusal: Value = serde_json::from_slice(&refused.stdout).unwrap();
        assert_eq!(refusal["error"], "incomplete_execution");
        assert_eq!(refusal["summary"]["attempted"], 0);
        assert!(refusal["outcomes"].as_array().unwrap().is_empty());
        if field == "executed_at" {
            assert!(error.contains("invalid execution timestamp"));
            assert!(error.contains(&format!(
                "{} execution occurs after verification",
                action.action_id
            )));
        } else {
            assert!(error.contains(&format!(
                "{} executed target does not match the plan",
                action.action_id
            )));
        }
        assert_resume_unchanged(&persisted, altered_bytes.as_bytes());
        fs::write(&outcomes_path, &original_outcomes).unwrap();
        assert_resume_unchanged(&persisted, &original_outcomes);
    }

    let mut malformed_outcomes = original_outcomes.clone();
    malformed_outcomes.extend_from_slice(b"\n{malformed-outcome\n");
    fs::write(&outcomes_path, &malformed_outcomes).unwrap();
    fs::write(
        log_dir.join("resume-malformed-outcomes.jsonl"),
        &malformed_outcomes,
    )
    .unwrap();
    let refused = run_step(
        &log_dir,
        "resume_malformed_outcomes",
        &resume_args,
        &data_dir,
        &config_dir,
        30,
    );
    assert_eq!(
        refused.status.code(),
        Some(pt_core::exit_codes::ExitCode::PolicyBlocked.as_i32()),
        "{refused:?}"
    );
    let error = String::from_utf8_lossy(&refused.stderr);
    assert!(
        error.contains("refusing uncertain execution replay"),
        "{error}"
    );
    assert!(error.contains("invalid saved action outcomes: line "));
    let refusal: Value = serde_json::from_slice(&refused.stdout).unwrap();
    assert_eq!(refusal["error"], "incomplete_execution");
    assert_eq!(refusal["summary"]["attempted"], 0);
    assert!(refusal["outcomes"].as_array().unwrap().is_empty());
    assert_resume_unchanged(&persisted, &malformed_outcomes);
    fs::write(&outcomes_path, &original_outcomes).unwrap();
    assert_resume_unchanged(&persisted, &original_outcomes);

    for corruption in ["duplicate_id", "empty_id", "session_id"] {
        let mut altered_plan: Value = serde_json::from_slice(&persisted).unwrap();
        match corruption {
            "duplicate_id" => {
                let duplicate = altered_plan["actions"][0].clone();
                altered_plan["actions"]
                    .as_array_mut()
                    .unwrap()
                    .push(duplicate);
            }
            "empty_id" => altered_plan["actions"][0]["action_id"] = serde_json::json!(""),
            "session_id" => altered_plan["session_id"] = serde_json::json!(SessionId::new().0),
            _ => unreachable!("fixed canonical Plan mutation cases"),
        }
        let altered_bytes = serde_json::to_vec(&altered_plan).unwrap();
        fs::write(handle.dir.join("decision/plan.json"), &altered_bytes).unwrap();
        fs::write(
            log_dir.join(format!("resume-invalid-plan-{corruption}.json")),
            &altered_bytes,
        )
        .unwrap();
        let refused = run_step(
            &log_dir,
            &format!("resume_invalid_plan_{corruption}"),
            &resume_args,
            &data_dir,
            &config_dir,
            30,
        );
        assert_eq!(
            refused.status.code(),
            Some(pt_core::exit_codes::ExitCode::InternalError.as_i32()),
            "{refused:?}"
        );
        let error = String::from_utf8_lossy(&refused.stderr);
        if corruption == "session_id" {
            assert!(error.contains("plan session "));
            assert!(error.contains(" does not match requested session "));
            assert!(error.contains(altered_plan["session_id"].as_str().unwrap()));
            assert!(error.contains(session));
        } else {
            assert!(error.contains("invalid plan.json"));
            assert!(error.contains("empty or duplicate action_id"));
        }
        assert_resume_unchanged(&altered_bytes, &original_outcomes);
        fs::write(handle.dir.join("decision/plan.json"), &persisted).unwrap();
        assert_resume_unchanged(&persisted, &original_outcomes);
    }
    drop(reaper.0.stdin.take());
    assert!(reaper.0.wait().expect("reap owned subreaper").success());
    eprint!(
        "{}",
        fs::read_to_string(log_dir.join("target-launch.stderr")).unwrap()
    );

    // A separate real producer phase exercises saved/current policy drift.
    // The default 60s I/O check outlasts a minute-cap probe, so declare an hourly
    // cap of one. Leave the minute, loss, FDR, posterior and I/O defaults intact.
    let drift_log = log_dir.join("policy-drift");
    fs::create_dir_all(&drift_log).unwrap();
    let drift_data = TempDir::new().expect("drift data dir").keep();
    let drift_config = TempDir::new().expect("drift config dir").keep();
    let mut saved_policy = Policy::default();
    saved_policy.robot_mode.enabled = true;
    saved_policy.guardrails.min_process_age_seconds = 0;
    saved_policy.guardrails.max_kills_per_hour = Some(1);
    let original_defaults = serde_json::to_value(Policy::default()).unwrap();
    let mut otherwise_default = serde_json::to_value(&saved_policy).unwrap();
    for (section, field) in [
        ("robot_mode", "enabled"),
        ("guardrails", "min_process_age_seconds"),
        ("guardrails", "max_kills_per_hour"),
    ] {
        otherwise_default[section][field] = original_defaults[section][field].clone();
    }
    assert_eq!(otherwise_default, original_defaults);
    fs::write(
        drift_config.join("policy.json"),
        serde_json::to_vec_pretty(&saved_policy).unwrap(),
    )
    .unwrap();
    let durations = [
        format!("1001.{}", std::process::id()),
        format!("1002.{}", std::process::id()),
    ];
    let mut drift_signatures = signatures.clone();
    drift_signatures.signatures[0].patterns.arg_patterns = vec![format!(
        r"(^|\s)({}|{})$",
        regex::escape(&durations[0]),
        regex::escape(&durations[1])
    )];
    drift_signatures.signatures[0].patterns.min_matches = 2;
    drift_signatures.validate_for_activation().unwrap();
    fs::write(
        drift_config.join("signatures.json"),
        drift_signatures.to_json().unwrap(),
    )
    .unwrap();
    let validated = run_step(
        &drift_log,
        "signature_validate",
        &["--format", "json", "signature", "validate"],
        &drift_data,
        &drift_config,
        30,
    );
    assert_eq!(validated.status.code(), Some(0), "{validated:?}");
    let first_log = drift_log.join("first-target");
    let second_log = drift_log.join("second-target");
    fs::create_dir_all(&first_log).unwrap();
    fs::create_dir_all(&second_log).unwrap();
    let (mut first_reaper, _first_target, first_identity) = spawn_owned_orphan(
        &first_log,
        &durations[0],
        &drift_data,
        &drift_config,
        None,
        None,
    );
    let (mut second_reaper, _second_target, second_identity) = spawn_owned_orphan(
        &second_log,
        &durations[1],
        &drift_data,
        &drift_config,
        None,
        None,
    );
    let identities = [&first_identity, &second_identity];
    let mut sessions = Vec::new();
    let mut produced = Vec::new();
    // Produce both executable sessions before recording any successful kill.
    for (index, identity) in identities.iter().enumerate() {
        let planned = run_step(
            &drift_log,
            &format!("plan-{index}"),
            &[
                "--format",
                "json",
                "agent",
                "plan",
                "--min-age",
                "0",
                "--pids",
                &identity.pid.0.to_string(),
            ],
            &drift_data,
            &drift_config,
            180,
        );
        assert_eq!(planned.status.code(), Some(1), "{planned:?}");
        let actual: Value = serde_json::from_slice(&planned.stdout).unwrap();
        assert_eq!(actual["candidates"].as_array().unwrap().len(), 1);
        assert_eq!(
            actual["candidates"][0]["inference"]["prior_source"],
            "signature"
        );
        assert_eq!(
            actual["candidates"][0]["signature"]["match_level"],
            "command_plus_args"
        );
        assert_eq!(
            actual["policy_snapshot"]["guardrails"]["max_kills_per_hour"],
            1
        );
        let session = actual["session_id"].as_str().unwrap().to_string();
        let handle = SessionStore::at_data_dir(&drift_data)
            .open(&SessionId::parse(&session).unwrap())
            .unwrap();
        let recorded = fs::read(handle.dir.join("decision/plan.json")).unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&recorded).unwrap(), actual);
        let canonical: Plan = serde_json::from_slice(&recorded).unwrap();
        assert_eq!(canonical.actions.len(), 1);
        assert_eq!(canonical.actions[0].target, **identity);
        assert_eq!(canonical.actions[0].action, Action::Kill);
        assert!(!canonical.actions[0].blocked);
        assert!(!canonical.actions[0].pre_checks.is_empty());
        assert!(state_of(identity.pid.0).is_some_and(|state| state != 'Z'));
        sessions.push(session);
        produced.push(canonical);
    }
    assert!(!drift_data.join("rate_limit.json").exists());
    let first_target = format!("{}:{}", first_identity.pid.0, first_identity.start_id.0);
    let applied = run_step(
        &drift_log,
        "apply-first",
        &[
            "--format",
            "json",
            "agent",
            "apply",
            "--session",
            &sessions[0],
            "--targets",
            &first_target,
            "--yes",
        ],
        &drift_data,
        &drift_config,
        240,
    );
    assert_eq!(applied.status.code(), Some(2), "{applied:?}");
    let first: Value = serde_json::from_slice(&applied.stdout).unwrap();
    assert_eq!(first["outcomes"].as_array().unwrap().len(), 1);
    assert_eq!(first["outcomes"][0]["status"], "success");
    assert_eq!(first["outcomes"][0]["pid"], first_identity.pid.0);
    assert_eq!(
        first["outcomes"][0]["action_id"],
        produced[0].actions[0].action_id
    );
    assert!(state_of(first_identity.pid.0).is_none_or(|state| state == 'Z'));
    let delivered_at = std::time::Instant::now();
    let verified = run_step(
        &drift_log,
        "verify-first",
        &[
            "--format",
            "json",
            "agent",
            "verify",
            "--session",
            &sessions[0],
        ],
        &drift_data,
        &drift_config,
        60,
    );
    assert_eq!(verified.status.code(), Some(0), "{verified:?}");
    let verification: Value = serde_json::from_slice(&verified.stdout).unwrap();
    assert!(verification["action_outcomes"]
        .as_array()
        .unwrap()
        .iter()
        .any(|outcome| outcome["target"]["pid"] == first_identity.pid.0
            && outcome["outcome"] == "confirmed_dead"));
    let before_budget: Value =
        serde_json::from_slice(&fs::read(drift_data.join("rate_limit.json")).unwrap()).unwrap();
    assert_eq!(
        before_budget["kill_timestamps"].as_array().unwrap().len(),
        1
    );
    assert_eq!(before_budget["pending_kill_intent"], false);
    let mut current_policy = saved_policy.clone();
    current_policy.guardrails.max_kills_per_run = 100;
    current_policy.guardrails.max_kills_per_minute = Some(100);
    current_policy.guardrails.max_kills_per_hour = Some(100);
    current_policy.guardrails.max_kills_per_day = Some(1000);
    fs::write(
        drift_config.join("policy.json"),
        serde_json::to_vec_pretty(&current_policy).unwrap(),
    )
    .unwrap();
    let second_target = format!("{}:{}", second_identity.pid.0, second_identity.start_id.0);
    let refused = run_step(
        &drift_log,
        "apply-second-after-current-caps-raised",
        &[
            "--format",
            "json",
            "agent",
            "apply",
            "--session",
            &sessions[1],
            "--targets",
            &second_target,
            "--yes",
        ],
        &drift_data,
        &drift_config,
        240,
    );
    assert_ne!(refused.status.code(), Some(2), "{refused:?}");
    let refusal: Value = serde_json::from_slice(&refused.stdout).unwrap();
    assert_eq!(refusal["outcomes"].as_array().unwrap().len(), 1);
    assert_eq!(refusal["outcomes"][0]["pid"], second_identity.pid.0);
    assert_eq!(
        refusal["outcomes"][0]["action_id"],
        produced[1].actions[0].action_id
    );
    assert_eq!(refusal["outcomes"][0]["status"], "blocked_by_policy");
    assert_eq!(refusal["outcomes"][0]["reason"], "rate_limit");
    assert!(
        refusal["outcomes"][0]["violation"]["message"]
            .as_str()
            .unwrap()
            .contains("1 kills already performed this hour (max 1)"),
        "{refusal}"
    );
    assert!(
        delivered_at.elapsed() < Duration::from_secs(3600),
        "hour-cap probe exceeded its actual window"
    );
    assert!(state_of(second_identity.pid.0).is_some_and(|state| state != 'Z'));
    assert_eq!(live_identity(second_identity.pid.0), second_identity);
    let after_budget: Value =
        serde_json::from_slice(&fs::read(drift_data.join("rate_limit.json")).unwrap()).unwrap();
    assert_eq!(
        after_budget["kill_timestamps"],
        before_budget["kill_timestamps"]
    );
    assert_eq!(after_budget["pending_kill_intent"], false);
    eprintln!(
        "saved hourly cap1/current caps100/100/100/1000; actual post-delivery elapsed={}ms; retained={}",
        delivered_at.elapsed().as_millis(),
        drift_log.display()
    );
    for (reaper, target_log) in [
        (&mut first_reaper, &first_log),
        (&mut second_reaper, &second_log),
    ] {
        drop(reaper.0.stdin.take());
        assert!(reaper.0.wait().unwrap().success());
        eprint!(
            "{}",
            fs::read_to_string(target_log.join("target-launch.stderr")).unwrap()
        );
    }

    // Genuine producer-only zombie routing: one adopted parent holds two dead,
    // unreaped children. This checks eligibility and stable contracts, not live
    // reaping or inference calibration. The real SIGCHLD tests below stay separate;
    // missing-parent coverage remains the generated-Plan unit's bounded scope.
    let zombie_log = log_dir.join("two-zombie-routing");
    fs::create_dir_all(&zombie_log).unwrap();
    let zombie_data = TempDir::new().expect("zombie data dir").keep();
    let zombie_config = TempDir::new().expect("zombie config dir").keep();
    let mut zombie_policy: Policy = serde_json::from_value(configured.clone()).unwrap();
    assert_eq!(serde_json::to_value(&zombie_policy).unwrap(), configured);
    fs::write(
        zombie_config.join("policy.json"),
        serde_json::to_vec_pretty(&zombie_policy).unwrap(),
    )
    .unwrap();
    let zombie_names = [
        format!("ptz{}a", std::process::id()),
        format!("ptz{}b", std::process::id()),
    ];
    assert!(zombie_names.iter().all(|name| name.len() <= 15));
    let parent_ready_path =
        zombie_log.join(format!("nondumpable-parent-{}.json", uuid::Uuid::new_v4()));
    assert!(!parent_ready_path.exists());
    let (mut zombie_reaper, _zombie_parent, parent_identity) = spawn_owned_orphan(
        &zombie_log,
        "zombie-parent",
        &zombie_data,
        &zombie_config,
        Some(&zombie_names),
        Some(&parent_ready_path),
    );
    // SAFETY: geteuid only observes this test's caller. The permission-denial
    // phase below requires the genuine unprivileged owner of this exact parent.
    let zombie_owner_uid = unsafe { libc::geteuid() };
    assert_ne!(zombie_owner_uid, 0);
    assert_eq!(parent_identity.uid, zombie_owner_uid);
    let ownership: Value =
        serde_json::from_slice(&fs::read(zombie_log.join("owned-target-before.json")).unwrap())
            .unwrap();
    let child_pids: Vec<u32> = ownership["adoption"]["zombie_children"]
        .as_array()
        .unwrap()
        .iter()
        .map(|pid| pid.as_u64().unwrap().try_into().unwrap())
        .collect();
    assert_eq!(child_pids.len(), 2);
    assert_ne!(child_pids[0], child_pids[1]);
    let scan = quick_scan(&QuickScanOptions {
        pids: child_pids
            .iter()
            .copied()
            .chain(std::iter::once(parent_identity.pid.0))
            .collect(),
        include_kernel_threads: false,
        timeout: Some(Duration::from_secs(30)),
        progress: None,
    })
    .expect("observe actual owned parent and zombies");
    let parent_record = scan
        .processes
        .iter()
        .find(|record| record.pid == parent_identity.pid)
        .expect("owned parent in actual scan");
    assert!(!parent_record.state.is_zombie());
    assert_eq!(parent_record.comm, "pt-zparent");
    assert_eq!(parent_record.uid, parent_identity.uid);
    assert_eq!(parent_record.start_id, parent_identity.start_id);
    let mut zombies = Vec::new();
    let mut zombie_signatures = SignatureSchema::new();
    for pid in &child_pids {
        let record = scan
            .processes
            .iter()
            .find(|record| record.pid.0 == *pid)
            .expect("actual owned zombie in scan")
            .clone();
        assert!(record.state.is_zombie(), "{record:?}");
        assert_eq!(record.ppid, parent_identity.pid);
        assert_eq!(record.uid, parent_identity.uid);
        assert!(zombie_names.contains(&record.comm), "{record:?}");
        assert!(!record.cmd.is_empty());
        let identity = live_identity(*pid);
        assert_eq!(identity.start_id, record.start_id);
        assert_eq!(identity.uid, record.uid);
        let pattern = format!("^{}$", regex::escape(&record.comm));
        zombie_signatures.add(
            SupervisorSignature::new(
                format!("owned-zombie-{}", record.comm),
                SupervisorCategory::Other,
            )
            .with_process_patterns(vec![&pattern])
            .with_priors(SignaturePriors {
                useful: Some(BetaParams::new(1.0, 999.0)),
                useful_bad: Some(BetaParams::new(1.0, 999.0)),
                abandoned: Some(BetaParams::new(1.0, 999.0)),
                zombie: Some(BetaParams::new(999.0, 1.0)),
            }),
        );
        fs::write(
            zombie_log.join(format!("{pid}-actual-observation.json")),
            serde_json::to_vec_pretty(&serde_json::json!({
                "identity":identity, "ppid":record.ppid, "comm":record.comm,
                "command":record.cmd, "state":record.state.to_string(),
                "raw_stat":fs::read_to_string(format!("/proc/{pid}/stat")).unwrap(),
                "raw_status":fs::read_to_string(format!("/proc/{pid}/status")).unwrap(),
            }))
            .unwrap(),
        )
        .unwrap();
        zombies.push((record, identity));
    }
    assert_ne!(zombies[0].0.comm, zombies[1].0.comm);
    zombie_signatures.validate_for_activation().unwrap();
    fs::write(
        zombie_config.join("signatures.json"),
        zombie_signatures.to_json().unwrap(),
    )
    .unwrap();
    let validated = run_step(
        &zombie_log,
        "signature_validate",
        &["--format", "json", "signature", "validate"],
        &zombie_data,
        &zombie_config,
        30,
    );
    assert_eq!(validated.status.code(), Some(0), "{validated:?}");
    let selected_pids = child_pids
        .iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(",");
    for protected_parent in [false, true] {
        if protected_parent {
            zombie_policy
                .guardrails
                .never_kill_pid
                .push(parent_identity.pid.0);
            let mut restored = serde_json::to_value(&zombie_policy).unwrap();
            restored["guardrails"]["never_kill_pid"] =
                configured["guardrails"]["never_kill_pid"].clone();
            assert_eq!(restored, configured);
            fs::write(
                zombie_config.join("policy.json"),
                serde_json::to_vec_pretty(&zombie_policy).unwrap(),
            )
            .unwrap();
        }
        let planned = run_step(
            &zombie_log,
            if protected_parent {
                "plan-protected-parent"
            } else {
                "plan-two-zombies"
            },
            &[
                "--robot",
                "--format",
                "json",
                "agent",
                "plan",
                "--min-age",
                "0",
                "--max-candidates",
                "20",
                "--pids",
                &selected_pids,
            ],
            &zombie_data,
            &zombie_config,
            180,
        );
        assert_eq!(planned.status.code(), Some(1), "{planned:?}");
        let document: Value = serde_json::from_slice(&planned.stdout).unwrap();
        let session = SessionId::parse(document["session_id"].as_str().unwrap()).unwrap();
        let handle = SessionStore::at_data_dir(&zombie_data)
            .open(&session)
            .unwrap();
        let recorded = fs::read(handle.dir.join("decision/plan.json")).unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&recorded).unwrap(),
            document
        );
        let canonical = pt_core::verify::parse_agent_plan(std::str::from_utf8(&recorded).unwrap())
            .expect("real verification consumer accepts generated unique action IDs");
        assert_eq!(document["candidates"].as_array().unwrap().len(), 2);
        let advertised = document["recommended"]["actions"].as_array().unwrap();
        assert_eq!(advertised.len(), canonical.actions.len());
        assert!(document["recommendations"]["kill_set"]
            .as_array()
            .unwrap()
            .is_empty());
        assert!(document["recommendations"]["spare_set"]
            .as_array()
            .unwrap()
            .is_empty());
        if protected_parent {
            assert!(canonical.actions.is_empty());
            assert!(canonical.pre_toggled.is_empty());
            assert_eq!(canonical.gates_summary.blocked_candidates, 2);
            assert_eq!(canonical.gates_summary.pre_toggled_actions, 0);
            let mut reviewed: Vec<u32> = document["recommendations"]["review_set"]
                .as_array()
                .unwrap()
                .iter()
                .map(|pid| pid.as_u64().unwrap() as u32)
                .collect();
            reviewed.sort_unstable();
            let mut expected = child_pids.clone();
            expected.sort_unstable();
            assert_eq!(reviewed, expected);
        } else {
            assert_eq!(canonical.actions.len(), 2);
            assert_ne!(
                canonical.actions[0].action_id,
                canonical.actions[1].action_id
            );
            assert_eq!(canonical.pre_toggled.len(), 2);
            assert_eq!(canonical.gates_summary.blocked_candidates, 0);
            assert_eq!(canonical.gates_summary.pre_toggled_actions, 2);
            assert!(document["recommendations"]["review_set"]
                .as_array()
                .unwrap()
                .is_empty());
            for (advertised, action) in advertised.iter().zip(&canonical.actions) {
                assert_eq!(action.action, Action::Restart);
                assert_eq!(action.routing, ActionRouting::ZombieToParent);
                assert_eq!(action.target, parent_identity);
                assert!(!action.blocked);
                assert!(action
                    .pre_checks
                    .contains(&pt_core::plan::PreCheck::VerifyIdentity));
                assert_eq!(advertised["pid"], action.target.pid.0);
                assert_eq!(advertised["action"], "restart");
                assert_eq!(advertised["action_id"], action.action_id);
                assert_eq!(advertised["stage"], action.stage);
                assert!(canonical.pre_toggled.contains(&action.action_id));
            }
        }
        for (record, identity) in &zombies {
            let candidate = document["candidates"]
                .as_array()
                .unwrap()
                .iter()
                .find(|candidate| candidate["pid"] == identity.pid.0)
                .unwrap();
            assert_eq!(candidate["start_id"], identity.start_id.0);
            assert_eq!(candidate["uid"], identity.uid);
            assert_eq!(candidate["ppid"], parent_identity.pid.0);
            assert_eq!(candidate["state"], record.state.to_string());
            assert_eq!(candidate["command_short"], record.comm);
            assert_eq!(candidate["command"], record.cmd);
            assert_eq!(candidate["supervisor"]["subject_kind"], "zombie_parent");
            assert_eq!(
                candidate["supervisor"]["subject_identity"],
                serde_json::to_value(&parent_identity).unwrap()
            );
            assert_eq!(candidate["supervisor"]["status"], "observed");
            assert_eq!(candidate["supervisor"]["detected"], false);
            assert_eq!(candidate["source_supervisor"]["subject_kind"], "process");
            assert_eq!(
                candidate["source_supervisor"]["subject_identity"],
                serde_json::to_value(identity).unwrap()
            );
            let child_supervision_error =
                pt_core::supervision::detect_supervision(identity.pid.0).unwrap_err();
            match &child_supervision_error {
                pt_core::supervision::DetectionError::Environment(
                    pt_core::supervision::EnvironError::IoError { pid, source },
                ) => {
                    assert_eq!(*pid, identity.pid.0);
                    assert_eq!(source.kind(), std::io::ErrorKind::PermissionDenied);
                }
                other => panic!("expected actual dead-child environment denial, got {other}"),
            }
            assert_eq!(candidate["source_supervisor"]["status"], "unknown");
            assert!(candidate["source_supervisor"]["detected"].is_null());
            assert_eq!(
                candidate["source_supervisor"]["reason"],
                format!(
                    "Mandatory supervision evidence unavailable for PID {}: {child_supervision_error}",
                    identity.pid.0
                )
            );
            assert_eq!(candidate["inference"]["prior_source"], "signature");
            assert_eq!(
                candidate["signature"]["name"],
                format!("owned-zombie-{}", record.comm)
            );
            if protected_parent {
                assert_eq!(candidate["policy_blocked"], true);
                assert_eq!(candidate["recommended_action"], "review");
                assert_eq!(candidate["recommendation"], "REVIEW");
                assert_eq!(
                    candidate["zombie_routing"]["parent_protected_by"],
                    format!("never_kill_pid[{}]", parent_identity.pid.0)
                );
                let refusal = format!(
                    "parent is protected by never_kill_pid[{}]",
                    parent_identity.pid.0
                );
                assert_eq!(candidate["zombie_routing"]["refusal"], refusal);
                assert_eq!(candidate["zombie_routing"]["steps"], serde_json::json!([]));
                assert!(candidate["zombie_routing"]["action_id"].is_null());
                assert_eq!(candidate["execution_plan"]["reason"], refusal);
            } else {
                assert_eq!(candidate["policy_blocked"], false);
                assert_eq!(candidate["recommended_action"], "restart");
                assert_eq!(candidate["recommendation"], "RESTART");
                let action = canonical
                    .actions
                    .iter()
                    .find(|action| action.original_zombie_target.as_ref() == Some(identity))
                    .unwrap();
                assert_eq!(
                    candidate["action_target"],
                    serde_json::to_value(&parent_identity).unwrap()
                );
                assert_eq!(
                    candidate["plan_action_ids"],
                    serde_json::json!([action.action_id])
                );
                assert_eq!(candidate["zombie_routing"]["action_id"], action.action_id);
                assert_eq!(
                    candidate["zombie_routing"]["target"],
                    candidate["action_target"]
                );
            }
            assert_eq!(state_of(identity.pid.0), Some('Z'));
            assert_eq!(live_identity(identity.pid.0), *identity);
        }
        assert!(state_of(parent_identity.pid.0).is_some_and(|state| state != 'Z'));
        assert_eq!(live_identity(parent_identity.pid.0), parent_identity);
        assert!(!handle.dir.join("action/outcomes.jsonl").exists());
        assert!(!zombie_data.join("rate_limit.json").exists());
    }

    // Keep the exact same two zombies and live parent, removing only the
    // preceding declared parent-protection entry. Actual PR_SET_DUMPABLE denial
    // must now block the routed parent's mandatory evidence, even though the
    // original dead-child observations were already Unknown in the positive.
    zombie_policy = serde_json::from_value(configured.clone()).unwrap();
    assert_eq!(serde_json::to_value(&zombie_policy).unwrap(), configured);
    fs::write(
        zombie_config.join("policy.json"),
        serde_json::to_vec_pretty(&zombie_policy).unwrap(),
    )
    .unwrap();
    zombie_reaper
        .0
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"nondumpable\n")
        .unwrap();
    let mut parent_ready_line = String::new();
    std::io::BufReader::new(zombie_reaper.0.stdout.as_mut().unwrap())
        .read_line(&mut parent_ready_line)
        .unwrap();
    let parent_ready: Value = serde_json::from_str(&parent_ready_line).unwrap();
    let parent_pid = parent_identity.pid.0;
    assert_eq!(parent_ready["status"], "READY");
    assert_eq!(parent_ready["pid"], parent_pid);
    assert_eq!(parent_ready["uid"], zombie_owner_uid);
    assert_eq!(parent_ready["dumpable"], 0);
    assert_eq!(
        fs::read(&parent_ready_path).unwrap(),
        parent_ready_line.trim_end().as_bytes()
    );
    assert_eq!(live_identity(parent_pid), parent_identity);
    let parent_raw_stat = fs::read_to_string(format!("/proc/{parent_pid}/stat")).unwrap();
    let ready_stat_fields: Vec<_> = parent_ready["raw_stat"]
        .as_str()
        .unwrap()
        .rsplit_once(") ")
        .unwrap()
        .1
        .split_whitespace()
        .collect();
    let current_stat_fields: Vec<_> = parent_raw_stat
        .rsplit_once(") ")
        .unwrap()
        .1
        .split_whitespace()
        .collect();
    for field in [1, 3, 19] {
        assert_eq!(ready_stat_fields[field], current_stat_fields[field]);
    }
    let parent_environment_error = fs::read(format!("/proc/{parent_pid}/environ")).unwrap_err();
    let parent_descriptor_error = fs::read_dir(format!("/proc/{parent_pid}/fd")).unwrap_err();
    assert_eq!(
        parent_environment_error.kind(),
        std::io::ErrorKind::PermissionDenied
    );
    assert_eq!(
        parent_descriptor_error.kind(),
        std::io::ErrorKind::PermissionDenied
    );
    let parent_supervision_error =
        pt_core::supervision::detect_supervision(parent_pid).unwrap_err();
    match &parent_supervision_error {
        pt_core::supervision::DetectionError::Environment(
            pt_core::supervision::EnvironError::IoError { pid, source },
        ) => {
            assert_eq!(*pid, parent_pid);
            assert_eq!(source.kind(), std::io::ErrorKind::PermissionDenied);
        }
        other => panic!("expected actual parent environment permission error, got {other}"),
    }
    let parent_mandatory_reason = format!(
        "Mandatory supervision evidence unavailable for PID {parent_pid}: {parent_supervision_error}"
    );
    fs::write(
        zombie_log.join("actual-parent-permission-denial.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "ready":parent_ready, "identity":parent_identity, "raw_stat":parent_raw_stat,
            "environment_error":parent_environment_error.to_string(),
            "descriptor_error":parent_descriptor_error.to_string(),
            "supervision_error":parent_supervision_error.to_string(),
        }))
        .unwrap(),
    )
    .unwrap();
    let planned = run_step(
        &zombie_log,
        "plan-unreadable-parent",
        &[
            "--robot",
            "--format",
            "json",
            "agent",
            "plan",
            "--min-age",
            "0",
            "--max-candidates",
            "20",
            "--pids",
            &selected_pids,
        ],
        &zombie_data,
        &zombie_config,
        180,
    );
    assert_eq!(planned.status.code(), Some(1), "{planned:?}");
    let document: Value = serde_json::from_slice(&planned.stdout).unwrap();
    let session = SessionId::parse(document["session_id"].as_str().unwrap()).unwrap();
    let handle = SessionStore::at_data_dir(&zombie_data)
        .open(&session)
        .unwrap();
    let recorded = fs::read(handle.dir.join("decision/plan.json")).unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&recorded).unwrap(),
        document
    );
    let canonical = pt_core::verify::parse_agent_plan(std::str::from_utf8(&recorded).unwrap())
        .expect("real consumer accepts the parent's Unknown review-only Plan");
    assert!(canonical.actions.is_empty());
    assert!(canonical.pre_toggled.is_empty());
    assert_eq!(canonical.gates_summary.blocked_candidates, 2);
    assert_eq!(canonical.gates_summary.pre_toggled_actions, 0);
    assert!(document["recommended"]["actions"]
        .as_array()
        .unwrap()
        .is_empty());
    assert!(document["recommendations"]["kill_set"]
        .as_array()
        .unwrap()
        .is_empty());
    assert!(document["recommendations"]["spare_set"]
        .as_array()
        .unwrap()
        .is_empty());
    let mut reviewed: Vec<u32> = document["recommendations"]["review_set"]
        .as_array()
        .unwrap()
        .iter()
        .map(|pid| pid.as_u64().unwrap() as u32)
        .collect();
    reviewed.sort_unstable();
    let mut expected = child_pids.clone();
    expected.sort_unstable();
    assert_eq!(reviewed, expected);
    assert_eq!(document["candidates"].as_array().unwrap().len(), 2);
    for (record, identity) in &zombies {
        let candidate = document["candidates"]
            .as_array()
            .unwrap()
            .iter()
            .find(|candidate| candidate["pid"] == identity.pid.0)
            .unwrap();
        assert_eq!(candidate["start_id"], identity.start_id.0);
        assert_eq!(candidate["uid"], identity.uid);
        assert_eq!(candidate["ppid"], parent_pid);
        assert_eq!(candidate["state"], record.state.to_string());
        assert_eq!(candidate["command"], record.cmd);
        assert_eq!(candidate["inference"]["prior_source"], "signature");
        assert_eq!(
            candidate["signature"]["name"],
            format!("owned-zombie-{}", record.comm)
        );
        assert_eq!(candidate["supervisor"]["subject_kind"], "zombie_parent");
        assert_eq!(
            candidate["supervisor"]["subject_identity"],
            serde_json::to_value(&parent_identity).unwrap()
        );
        assert_eq!(candidate["supervisor"]["status"], "unknown");
        assert!(candidate["supervisor"]["detected"].is_null());
        assert_eq!(candidate["supervisor"]["recommended_action"], "review");
        assert_eq!(candidate["supervisor"]["reason"], parent_mandatory_reason);
        assert_eq!(candidate["source_supervisor"]["subject_kind"], "process");
        assert_eq!(
            candidate["source_supervisor"]["subject_identity"],
            serde_json::to_value(identity).unwrap()
        );
        assert_eq!(candidate["source_supervisor"]["status"], "unknown");
        assert!(candidate["source_supervisor"]["detected"].is_null());
        assert_eq!(candidate["recommended_action"], "review");
        assert_eq!(candidate["recommendation"], "REVIEW");
        assert!(candidate["action_rationale"]
            .as_str()
            .unwrap()
            .contains(&parent_mandatory_reason));
        assert_eq!(state_of(identity.pid.0), Some('Z'));
        assert_eq!(live_identity(identity.pid.0), *identity);
    }
    assert!(state_of(parent_pid).is_some_and(|state| state != 'Z'));
    assert_eq!(live_identity(parent_pid), parent_identity);
    assert!(!handle.dir.join("action/outcomes.jsonl").exists());
    assert!(!zombie_data.join("rate_limit.json").exists());
    drop(zombie_reaper.0.stdin.take());
    assert!(zombie_reaper.0.wait().unwrap().success());
    eprint!(
        "{}",
        fs::read_to_string(zombie_log.join("target-launch.stderr")).unwrap()
    );

    // Isolate mandatory-supervision availability from the recent-I/O window.
    // This phase alone declares a zero I/O threshold; loss, FDR, confidence,
    // builtin protection and the open-file gate remain their original defaults.
    // A readable real producer plan is followed by a genuine same-UID procfs
    // permission denial, not a synthetic Plan or simulated permission result.
    // SAFETY: geteuid only observes the caller's effective user identity.
    let caller_uid = unsafe { libc::geteuid() };
    assert_ne!(caller_uid, 0, "requires an unprivileged fixture caller");
    let supervision_log = log_dir.join("mandatory-supervision-unknown");
    fs::create_dir_all(&supervision_log).unwrap();
    let supervision_data = TempDir::new().expect("supervision data dir").keep();
    let supervision_config = TempDir::new().expect("supervision config dir").keep();
    let ready_path = supervision_log.join(format!("nondumpable-{}.json", uuid::Uuid::new_v4()));
    assert!(!ready_path.exists());
    let mut supervision_policy: Policy = serde_json::from_value(configured.clone()).unwrap();
    supervision_policy
        .data_loss_gates
        .block_if_recent_io_seconds = Some(0);
    let (mut supervision_reaper, _supervision_target, supervision_identity) = spawn_owned_orphan(
        &supervision_log,
        "supervision-probe",
        &supervision_data,
        &supervision_config,
        None,
        Some(&ready_path),
    );
    let supervision_pid = supervision_identity.pid.0;
    assert_eq!(supervision_identity.uid, caller_uid);
    assert_eq!(
        fs::read(format!("/proc/{supervision_pid}/environ")).unwrap(),
        b"PATH=/usr/bin:/bin\0"
    );
    assert_eq!(
        pt_core::action::prechecks::open_write_fd_count(supervision_pid),
        Some(0)
    );
    let mut supervision_signatures = SignatureSchema::new();
    let ready_pattern = regex::escape(ready_path.to_str().unwrap());
    supervision_signatures.add(
        SupervisorSignature::new("owned-readable-supervision", SupervisorCategory::Other)
            .with_process_patterns(vec!["^pt-zparent$"])
            .with_arg_patterns(vec![&ready_pattern])
            .with_priors(SignaturePriors {
                useful: Some(BetaParams::new(1.0, 999.0)),
                useful_bad: Some(BetaParams::new(1.0, 999.0)),
                abandoned: Some(BetaParams::new(999.0, 1.0)),
                zombie: Some(BetaParams::new(1.0, 999.0)),
            }),
    );
    supervision_signatures.validate_for_activation().unwrap();
    fs::write(
        supervision_config.join("signatures.json"),
        supervision_signatures.to_json().unwrap(),
    )
    .unwrap();
    let validated = run_step(
        &supervision_log,
        "signature_validate",
        &["--format", "json", "signature", "validate"],
        &supervision_data,
        &supervision_config,
        30,
    );
    assert_eq!(validated.status.code(), Some(0), "{validated:?}");
    let mut supervision_sessions = Vec::new();
    for require_human in [false, true] {
        supervision_policy.robot_mode.require_human_for_supervised = require_human;
        let mut restored = serde_json::to_value(&supervision_policy).unwrap();
        restored["data_loss_gates"]["block_if_recent_io_seconds"] =
            configured["data_loss_gates"]["block_if_recent_io_seconds"].clone();
        restored["robot_mode"]["require_human_for_supervised"] =
            configured["robot_mode"]["require_human_for_supervised"].clone();
        assert_eq!(restored, configured);
        fs::write(
            supervision_config.join("policy.json"),
            serde_json::to_vec_pretty(&supervision_policy).unwrap(),
        )
        .unwrap();
        let planned = run_step(
            &supervision_log,
            if require_human {
                "plan-readable-human-required"
            } else {
                "plan-readable-human-optional"
            },
            &[
                "--robot",
                "--format",
                "json",
                "agent",
                "plan",
                "--min-age",
                "0",
                "--max-candidates",
                "20",
                "--pids",
                &supervision_pid.to_string(),
            ],
            &supervision_data,
            &supervision_config,
            180,
        );
        assert_eq!(planned.status.code(), Some(1), "{planned:?}");
        let document: Value = serde_json::from_slice(&planned.stdout).unwrap();
        let session = SessionId::parse(document["session_id"].as_str().unwrap()).unwrap();
        let handle = SessionStore::at_data_dir(&supervision_data)
            .open(&session)
            .unwrap();
        let recorded = fs::read(handle.dir.join("decision/plan.json")).unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&recorded).unwrap(),
            document
        );
        let canonical =
            pt_core::verify::parse_agent_plan(std::str::from_utf8(&recorded).unwrap()).unwrap();
        assert_eq!(canonical.actions.len(), 1);
        assert_eq!(canonical.actions[0].target, supervision_identity);
        assert_eq!(canonical.actions[0].action, Action::Kill);
        assert!(!canonical.actions[0].blocked);
        assert_eq!(
            document["recommended"]["actions"][0]["action_id"],
            canonical.actions[0].action_id
        );
        let candidate = document["candidates"]
            .as_array()
            .unwrap()
            .iter()
            .find(|candidate| candidate["pid"] == supervision_pid)
            .unwrap();
        assert_eq!(candidate["start_id"], supervision_identity.start_id.0);
        assert_eq!(candidate["uid"], supervision_identity.uid);
        assert_eq!(candidate["inference"]["prior_source"], "signature");
        assert_eq!(candidate["signature"]["name"], "owned-readable-supervision");
        assert_eq!(candidate["supervisor"]["status"], "observed");
        assert_eq!(candidate["supervisor"]["detected"], false);
        assert_eq!(candidate["recommended_action"], "kill");
        assert_eq!(live_identity(supervision_pid), supervision_identity);
        supervision_sessions.push((
            require_human,
            session,
            canonical.actions[0].action_id.clone(),
        ));
    }
    supervision_reaper
        .0
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"nondumpable\n")
        .unwrap();
    let mut ready_line = String::new();
    std::io::BufReader::new(supervision_reaper.0.stdout.as_mut().unwrap())
        .read_line(&mut ready_line)
        .unwrap();
    let ready: Value = serde_json::from_str(&ready_line).unwrap();
    assert_eq!(ready["status"], "READY");
    assert_eq!(ready["pid"], supervision_pid);
    assert_eq!(ready["uid"], supervision_identity.uid);
    assert_eq!(ready["dumpable"], 0);
    assert_eq!(
        fs::read(&ready_path).unwrap(),
        ready_line.trim_end().as_bytes()
    );
    assert_eq!(live_identity(supervision_pid), supervision_identity);
    let raw_stat = fs::read_to_string(format!("/proc/{supervision_pid}/stat")).unwrap();
    let ready_stat_fields: Vec<_> = ready["raw_stat"]
        .as_str()
        .unwrap()
        .rsplit_once(") ")
        .unwrap()
        .1
        .split_whitespace()
        .collect();
    let current_stat_fields: Vec<_> = raw_stat
        .rsplit_once(") ")
        .unwrap()
        .1
        .split_whitespace()
        .collect();
    // CPU/time counters can advance between real observations; the original
    // parent, session and boot-relative birth remain exactly bound.
    for field in [1, 3, 19] {
        assert_eq!(ready_stat_fields[field], current_stat_fields[field]);
    }
    let environment_error = fs::read(format!("/proc/{supervision_pid}/environ")).unwrap_err();
    let descriptor_error = fs::read_dir(format!("/proc/{supervision_pid}/fd")).unwrap_err();
    assert_eq!(
        environment_error.kind(),
        std::io::ErrorKind::PermissionDenied
    );
    assert_eq!(
        descriptor_error.kind(),
        std::io::ErrorKind::PermissionDenied
    );
    let supervision_error = pt_core::supervision::detect_supervision(supervision_pid).unwrap_err();
    match &supervision_error {
        pt_core::supervision::DetectionError::Environment(
            pt_core::supervision::EnvironError::IoError { pid, source },
        ) => {
            assert_eq!(*pid, supervision_pid);
            assert_eq!(source.kind(), std::io::ErrorKind::PermissionDenied);
        }
        other => panic!("expected actual environment permission error, got {other}"),
    }
    let mandatory_reason = format!(
        "Mandatory supervision evidence unavailable for PID {supervision_pid}: {supervision_error}"
    );
    fs::write(
        supervision_log.join("actual-permission-denial.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "ready":ready, "identity":supervision_identity, "raw_stat":raw_stat,
            "environment_error":environment_error.to_string(),
            "descriptor_error":descriptor_error.to_string(),
            "supervision_error":supervision_error.to_string(),
        }))
        .unwrap(),
    )
    .unwrap();
    let target = format!("{}:{}", supervision_pid, supervision_identity.start_id.0);
    for (require_human, session, action_id) in supervision_sessions {
        supervision_policy.robot_mode.require_human_for_supervised = require_human;
        fs::write(
            supervision_config.join("policy.json"),
            serde_json::to_vec_pretty(&supervision_policy).unwrap(),
        )
        .unwrap();
        for dry_run in [true, false] {
            let mut args = vec![
                "--robot",
                "--format",
                "json",
                "agent",
                "apply",
                "--session",
                session.0.as_str(),
                "--targets",
                &target,
                "--yes",
            ];
            if dry_run {
                args.push("--dry-run");
            }
            let refused = run_step(
                &supervision_log,
                &format!("apply-nondumpable-human-{require_human}-dry-{dry_run}"),
                &args,
                &supervision_data,
                &supervision_config,
                180,
            );
            assert_eq!(
                refused.status.code(),
                Some(pt_core::exit_codes::ExitCode::PolicyBlocked.as_i32()),
                "{refused:?}"
            );
            let document: Value = serde_json::from_slice(&refused.stdout).unwrap();
            let outcomes = document["outcomes"].as_array().unwrap();
            assert_eq!(outcomes.len(), 1);
            assert_eq!(outcomes[0]["pid"], supervision_pid);
            assert_eq!(outcomes[0]["action_id"], action_id);
            if dry_run {
                assert_eq!(outcomes[0]["status"], "blocked_by_policy");
                assert_eq!(outcomes[0]["reason"], "policy_evidence_unavailable");
                assert_eq!(
                    outcomes[0]["error"],
                    "cannot inspect FUSE device descriptors; refusing without complete infrastructure evidence"
                );
            } else {
                // The FUSE infrastructure check runs before data-loss and supervision gates.
                assert_eq!(outcomes[0]["status"], "precheck_blocked");
                assert_eq!(outcomes[0]["check"], "check_not_protected");
                assert_eq!(
                    outcomes[0]["reason"],
                    "cannot inspect FUSE device descriptors; refusing without complete infrastructure evidence"
                );
            }
            assert!(state_of(supervision_pid).is_some_and(|state| state != 'Z'));
            assert_eq!(live_identity(supervision_pid), supervision_identity);
            assert!(!supervision_data.join("rate_limit.json").exists());
        }
        let planned = run_step(
            &supervision_log,
            &format!("plan-already-nondumpable-human-{require_human}"),
            &[
                "--robot",
                "--format",
                "json",
                "agent",
                "plan",
                "--min-age",
                "0",
                "--max-candidates",
                "20",
                "--pids",
                &supervision_pid.to_string(),
            ],
            &supervision_data,
            &supervision_config,
            180,
        );
        assert_eq!(planned.status.code(), Some(1), "{planned:?}");
        let document: Value = serde_json::from_slice(&planned.stdout).unwrap();
        let session = SessionId::parse(document["session_id"].as_str().unwrap()).unwrap();
        let handle = SessionStore::at_data_dir(&supervision_data)
            .open(&session)
            .unwrap();
        let recorded = fs::read(handle.dir.join("decision/plan.json")).unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&recorded).unwrap(),
            document
        );
        let canonical =
            pt_core::verify::parse_agent_plan(std::str::from_utf8(&recorded).unwrap()).unwrap();
        assert!(canonical.actions.is_empty());
        assert!(canonical.pre_toggled.is_empty());
        assert!(document["recommended"]["actions"]
            .as_array()
            .unwrap()
            .is_empty());
        let candidate = document["candidates"]
            .as_array()
            .unwrap()
            .iter()
            .find(|candidate| candidate["pid"] == supervision_pid)
            .expect("actual still-visible same-UID target must retain Unknown metadata");
        assert_eq!(candidate["start_id"], supervision_identity.start_id.0);
        assert_eq!(candidate["uid"], supervision_identity.uid);
        assert_eq!(candidate["supervisor"]["status"], "unknown");
        assert!(candidate["supervisor"]["detected"].is_null());
        assert_eq!(candidate["supervisor"]["recommended_action"], "review");
        assert_eq!(candidate["supervisor"]["reason"], mandatory_reason);
        assert_eq!(candidate["recommended_action"], "review");
        assert_eq!(candidate["recommendation"], "REVIEW");
        assert_eq!(
            document["recommendations"]["review_set"],
            serde_json::json!([supervision_pid])
        );
        assert!(state_of(supervision_pid).is_some_and(|state| state != 'Z'));
        assert_eq!(live_identity(supervision_pid), supervision_identity);
        assert!(!handle.dir.join("action/outcomes.jsonl").exists());
        assert!(!supervision_data.join("rate_limit.json").exists());
    }
    drop(supervision_reaper.0.stdin.take());
    assert!(supervision_reaper.0.wait().unwrap().success());
    eprint!(
        "{}",
        fs::read_to_string(supervision_log.join("target-launch.stderr")).unwrap()
    );
}

#[test]
fn agent_apply_enforces_policy_age_floor_when_plan_snapshot_is_missing() {
    let data_dir = TempDir::new().expect("data dir").keep();
    let config_dir = TempDir::new().expect("config dir").keep();
    write_test_policy(&config_dir);
    let policy_path = config_dir.join("policy.json");
    let mut policy: Policy = serde_json::from_slice(&fs::read(&policy_path).unwrap()).unwrap();
    policy.guardrails.min_process_age_seconds = 60;
    fs::write(&policy_path, serde_json::to_vec(&policy).unwrap()).unwrap();
    let victim = ForeignTarget::spawn("sleep 903");
    let identity = live_identity(victim.pid);
    let session = session_with_plan(&data_dir, plan_action(Action::Kill, &identity));
    let target = format!("{}:{}", victim.pid, identity.start_id.0);
    let plan_path = SessionStore::at_data_dir(&data_dir)
        .open(&SessionId::parse(&session).unwrap())
        .unwrap()
        .dir
        .join("decision/plan.json");
    for saved_floor in [None, Some(0)] {
        if let Some(floor) = saved_floor {
            let mut plan: Value = serde_json::from_slice(&fs::read(&plan_path).unwrap()).unwrap();
            let mut recorded_policy = policy.clone();
            recorded_policy.guardrails.min_process_age_seconds = floor;
            let mut snapshot = serde_json::to_value(recorded_policy).unwrap();
            snapshot["min_process_age_seconds"] = serde_json::json!(floor);
            plan["policy_snapshot"] = snapshot;
            fs::write(&plan_path, serde_json::to_vec(&plan).unwrap()).unwrap();
        }
        let (status, json) = apply_with_args(
            &data_dir,
            &config_dir,
            &session,
            &target,
            &["--min-age", "0"],
        );
        assert_ne!(
            status, "success",
            "CLI or saved policy must not lower the current policy floor: {json}"
        );
        assert!(json["outcomes"].as_array().unwrap().is_empty());
        assert_eq!(json["summary"]["attempted"], 0);
        assert!(victim.alive());
    }
}

#[test]
#[cfg(target_os = "linux")]
fn agent_apply_subset_and_failed_child_do_not_kill_a_live_parent() {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    struct ChildGuard(OwnedFd);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            // SAFETY: this descriptor is bound to the child spawned below.
            unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    self.0.as_raw_fd(),
                    libc::SIGKILL,
                    std::ptr::null::<libc::siginfo_t>(),
                    0,
                );
            }
        }
    }
    let data_dir = TempDir::new().unwrap().keep();
    let config_dir = TempDir::new().unwrap().keep();
    write_test_policy(&config_dir);
    let writer_path = data_dir.join("child-pending-data.log");
    let parent = ForeignTarget::spawn(&format!(
        "sh -c 'sleep 904 3>>\"{}\" & wait'",
        writer_path.display()
    ));
    let children_path = format!("/proc/{0}/task/{0}/children", parent.pid);
    let mut child_pid = None;
    for _ in 0..100 {
        child_pid = fs::read_to_string(&children_path)
            .unwrap()
            .split_whitespace()
            .next()
            .and_then(|pid| pid.parse::<u32>().ok());
        if child_pid.is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let child_pid = child_pid.expect("spawned writer child");
    // SAFETY: pidfd_open only acquires an identity-bound descriptor.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, child_pid, 0) };
    assert!(fd >= 0);
    let _child = ChildGuard(unsafe { OwnedFd::from_raw_fd(fd as i32) });
    let parent_identity = live_identity(parent.pid);
    let child_identity = live_identity(child_pid);
    let mut parent_action = plan_action(Action::Kill, &parent_identity);
    parent_action.action_id = "kill-parent".to_string();
    let mut child_action = plan_action(Action::Kill, &child_identity);
    child_action.action_id = "kill-child".to_string();
    let session = session_with_actions(&data_dir, vec![parent_action, child_action]);
    let parent_target = format!("{}:{}", parent.pid, parent_identity.start_id.0);
    let child_target = format!("{}:{}", child_pid, child_identity.start_id.0);
    for targets in [
        parent_target.clone(),
        format!("{parent_target},{child_target}"),
    ] {
        let (_, document) = apply(&data_dir, &config_dir, &session, &targets);
        let outcomes = document["outcomes"].as_array().unwrap();
        assert_eq!(
            outcomes.len(),
            if targets == parent_target { 1 } else { 2 },
            "every selected action must have an outcome: {document}"
        );
        let parent_outcome = outcomes
            .iter()
            .find(|outcome| outcome["pid"] == parent.pid)
            .unwrap();
        assert_eq!(parent_outcome["status"], "precheck_blocked", "{document}");
        assert_eq!(parent_outcome["check"], "process_tree", "{document}");
        assert!(parent.alive());
        assert!(state_of(child_pid).is_some_and(|state| state != 'Z'));
        if outcomes.len() == 2 {
            let child_outcome = outcomes
                .iter()
                .find(|outcome| outcome["pid"] == child_pid)
                .unwrap();
            assert_eq!(child_outcome["status"], "precheck_blocked", "{document}");
            assert_eq!(child_outcome["check"], "check_data_loss_gate", "{document}");
            assert_eq!(outcomes[0]["pid"], child_pid, "child must precede parent");
        }
    }
}

#[test]
fn agent_apply_resume_preserves_the_confirmed_selection_across_pid_reuse() {
    let data = TempDir::new().unwrap();
    let config = TempDir::new().unwrap();
    write_test_policy(config.path());
    let first = ForeignTarget::spawn("sleep 354");
    let other = ForeignTarget::spawn("sleep 355");
    let first_id = live_identity(first.pid);
    let other_id = live_identity(other.pid);
    let other_nice = nice_of(other.pid).unwrap();
    let mut previous = other_id.clone();
    let (head, _) = previous.start_id.0.rsplit_once(':').unwrap();
    let (boot, ticks) = head.rsplit_once(':').unwrap();
    previous.start_id.0 = format!("{boot}:{}:{}", ticks.parse::<u64>().unwrap() + 7, other.pid);

    let mut completed = plan_action(Action::Renice, &first_id);
    completed.action_id = "approved-completed".into();
    let mut pending = plan_action(Action::Renice, &previous);
    pending.action_id = "approved-stale".into();
    let mut outside = plan_action(Action::Renice, &other_id);
    outside.action_id = "outside".into();
    let session = session_with_actions(data.path(), vec![completed, pending, outside]);
    let handle = SessionStore::at_data_dir(data.path())
        .open(&SessionId::parse(&session).unwrap())
        .unwrap();
    let scope = handle.dir.join("action/apply_scope.json");
    let selected = format!(
        "{}:{},{}:{}",
        first.pid, first_id.start_id.0, other.pid, previous.start_id.0
    );
    let other_target = format!("{}:{}", other.pid, other_id.start_id.0);
    let run = |label: &str, preview: bool, flags: &[&str]| {
        let mut args = vec!["--format", "json"];
        if preview {
            args.push("--dry-run");
        }
        args.extend(["agent", "apply", "--session", &session, "--settle", "0"]);
        args.extend_from_slice(flags);
        recorded_action_command(data.path(), config.path(), &session, label, &args).1
    };

    run("preview", true, &["--targets", &selected]);
    assert!(
        !scope.exists(),
        "a preview must not grant authority to resume"
    );
    let result = run(
        "confirm",
        false,
        &["--targets", &selected, "--yes", "--max-kills", "2"],
    );
    assert!(
        result["outcomes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["action_id"] == "approved-completed" && row["status"] == "success"),
        "{result}"
    );
    let bytes = fs::read(&scope).unwrap();
    let approval: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        approval["action_ids"],
        serde_json::json!(["approved-completed", "approved-stale"])
    );
    assert_eq!(approval["limits"]["max_kills"], 2);
    let status_args = [
        "--format",
        "json",
        "agent",
        "sessions",
        "--session",
        &session,
    ];
    let (_, status) =
        recorded_action_command(data.path(), config.path(), &session, "status", &status_args);
    assert_eq!(status["progress"]["pending_actions"], 2, "{status}");
    assert_eq!(
        status["progress"]["approved_pending_actions"], 1,
        "{status}"
    );
    assert!(
        status["resume_command"]
            .as_str()
            .unwrap()
            .ends_with("--resume"),
        "{status}"
    );
    for flags in [vec!["--resume"], vec!["--resume", "--recommended"]] {
        let pending = run("resume-preview", true, &flags);
        let rows = pending["outcomes"].as_array().unwrap();
        assert_eq!(rows.len(), 1, "{pending}");
        assert_eq!(rows[0]["action_id"], "approved-stale", "{pending}");
    }
    assert_eq!(
        run("widen", true, &["--resume", "--targets", &other_target])["error"],
        "apply_scope_refused"
    );
    assert_eq!(
        run(
            "ambiguous",
            true,
            &["--resume", "--pids", &other.pid.to_string()]
        )["error"],
        "apply_scope_refused"
    );
    assert_eq!(fs::read(&scope).unwrap(), bytes);
    assert_eq!(nice_of(other.pid).unwrap(), other_nice);

    #[cfg(target_os = "linux")]
    {
        let preview = run("repeat-preview", true, &["--recommended"]);
        let repeated = preview["outcomes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["action_id"] == "approved-completed")
            .unwrap();
        assert_eq!(repeated["status"], "precheck_blocked", "{preview}");
        assert_eq!(repeated["check"], "check_reversal_ownership", "{preview}");
        assert_eq!(fs::read(&scope).unwrap(), bytes);
    }

    // A changed canonical identity cannot inherit even an existing action ID.
    let path = handle.dir.join("decision/plan.json");
    let original = fs::read(&path).unwrap();
    let mut altered: Value = serde_json::from_slice(&original).unwrap();
    altered["actions"][2]["target"]["start_id"] = serde_json::json!(previous.start_id.0);
    fs::write(&path, serde_json::to_vec(&altered).unwrap()).unwrap();
    assert_eq!(
        run("changed-plan", true, &["--resume"])["error"],
        "apply_scope_refused"
    );
    fs::write(path, original).unwrap();

    // Older sessions may have valid terminal outcomes but no record of whether
    // untouched actions were selected. They need an explicit identity approval.
    fs::remove_file(&scope).unwrap();
    for flags in [vec!["--resume"], vec!["--resume", "--recommended"]] {
        assert_eq!(run("legacy", true, &flags)["error"], "apply_scope_refused");
    }
    let exact = run(
        "legacy-exact",
        true,
        &["--resume", "--targets", &other_target],
    );
    assert_eq!(exact["outcomes"][0]["action_id"], "outside", "{exact}");
    assert!(!scope.exists());

    // A deliberate fresh approval can select a full plan. Its following bare
    // resume skips successful rows and keeps the unfinished identity in scope.
    let full = run("fresh-full", false, &["--recommended", "--yes"]);
    #[cfg(target_os = "linux")]
    {
        let completed_retry = full["outcomes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["action_id"] == "approved-completed")
            .expect("the repeated completed action has an explicit refusal");
        assert_eq!(completed_retry["status"], "precheck_blocked", "{full}");
        assert_eq!(
            completed_retry["check"], "check_reversal_ownership",
            "{full}"
        );
        let journal = fs::read_to_string(handle.dir.join("action/outcomes.jsonl")).unwrap();
        let admissions = journal
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .filter(|row| {
                row["action_id"] == "approved-completed" && row["status"] == "execution_started"
            })
            .count();
        assert_eq!(
            admissions, 1,
            "a refused retry must not be admitted: {journal}"
        );
    }
    assert!(
        full["outcomes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["action_id"] == "outside" && row["status"] == "success"),
        "{full}"
    );
    let full_scope: Value = serde_json::from_slice(&fs::read(&scope).unwrap()).unwrap();
    assert_eq!(full_scope["action_ids"].as_array().unwrap().len(), 3);
    let remaining = run("full-resume", true, &["--resume"]);
    let rows = remaining["outcomes"].as_array().unwrap();
    assert_eq!(rows.len(), 1, "{remaining}");
    assert_eq!(rows[0]["action_id"], "approved-stale", "{remaining}");
    let previous_ids: Vec<_> = remaining["resumed_outcomes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|outcome| outcome["action_id"].as_str().unwrap())
        .collect();
    assert!(previous_ids.contains(&"approved-completed"), "{remaining}");
    assert!(previous_ids.contains(&"outside"), "{remaining}");

    // Confirm a narrower approval through the actual producer. A later bare
    // resume must not report successful history outside that saved action scope,
    // even when one of those successes shares the stale target's numeric PID.
    let stale_target = format!("{}:{}", other.pid, previous.start_id.0);
    let priority_after_full = nice_of(other.pid).unwrap();
    run(
        "fresh-narrow",
        false,
        &["--targets", &stale_target, "--yes"],
    );
    let narrowed: Value = serde_json::from_slice(&fs::read(&scope).unwrap()).unwrap();
    assert_eq!(
        narrowed["action_ids"],
        serde_json::json!(["approved-stale"])
    );
    let scoped = run("narrow-history-resume", true, &["--resume"]);
    assert!(
        scoped["resumed_outcomes"].as_array().unwrap().is_empty(),
        "{scoped}"
    );
    assert_eq!(scoped["summary"]["resumed_skipped"], 0);
    let rows = scoped["outcomes"].as_array().unwrap();
    assert_eq!(rows.len(), 1, "{scoped}");
    assert_eq!(rows[0]["action_id"], "approved-stale", "{scoped}");
    assert_eq!(nice_of(other.pid).unwrap(), priority_after_full);
}

#[test]
fn agent_apply_executes_renice_then_kill_on_live_process() {
    let data_dir = TempDir::new().expect("data dir").keep();
    let config_dir = TempDir::new().expect("config dir").keep();
    write_test_policy(&config_dir);

    let mut victim = ForeignTarget::spawn("sleep 300");
    let pid = victim.pid;
    let nice_before = nice_of(pid).unwrap_or_else(|error| {
        panic!(
            "read initial nice: {error}; leader={:?}; target_alive={}",
            victim.leader.try_wait(),
            victim.alive()
        )
    });
    #[cfg(target_os = "linux")]
    fs::write(
        data_dir.join("renice-before.stat"),
        fs::read(format!("/proc/{pid}/stat")).unwrap(),
    )
    .unwrap();

    // Real identity of the live child, exactly as a plan records it.
    let identity = live_identity(pid);
    let target = format!("{}:{}", pid, identity.start_id.0);

    // 1) Renice: previously failed in apply ("requires ... support").
    let s1 = session_with_plan(&data_dir, plan_action(Action::Renice, &identity));
    let (status, json) = apply(&data_dir, &config_dir, &s1, &target);
    assert_eq!(status, "success", "renice outcome: {json}");
    // Renice only lowers priority: target nice is the default (10); a child that
    // already runs at nice >= 10 (the test was launched under `nice`) is left alone.
    let nice_after = nice_of(pid).expect("child alive after renice");
    #[cfg(target_os = "linux")]
    fs::write(
        data_dir.join("renice-after.stat"),
        fs::read(format!("/proc/{pid}/stat")).unwrap(),
    )
    .unwrap();
    let target_nice = i64::from(pt_core::action::renice::DEFAULT_NICE_VALUE);
    assert_eq!(
        nice_after,
        nice_before.max(target_nice),
        "unexpected nice after renice (before {nice_before})"
    );

    assert!(
        json["outcomes"][0]["signal_path"].is_null(),
        "renice sends no signal"
    );

    // 2) Kill.
    let s2 = session_with_plan(&data_dir, plan_action(Action::Kill, &identity));
    let (status, json) = apply(&data_dir, &config_dir, &s2, &target);
    assert_eq!(status, "success", "kill outcome: {json}");
    assert_eq!(json["outcomes"][0]["signal_path"], SIGNAL_PATH, "{json}");
    let exited = (0..50).any(|_| {
        if !victim.alive() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
        false
    });
    assert!(exited, "target {pid} still running after apply kill");

    // The public history command must consume the actual execution journal,
    // including the identity and method used, without replaying the action.
    let output = cargo_bin_cmd!("pt-core")
        .timeout(Duration::from_secs(15))
        .env("PROCESS_TRIAGE_DATA", &data_dir)
        .args(["--format", "json", "query", "actions", "--session", &s2])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let history: Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(history["total_count"], 1);
    assert_eq!(history["actions"][0]["session_id"], s2);
    let mut expected_journal_outcome = json["outcomes"][0].clone();
    if let Some(obj) = expected_journal_outcome.as_object_mut() {
        obj.remove("respawn_detected");
        obj.remove("goal_progress");
    }
    assert_eq!(history["actions"][0]["outcome"], expected_journal_outcome);
}

/// Exercise the real apply -> receipt -> undo -> verify commands. Unchanged
/// priorities can be restored without CAP_SYS_NICE; raising a lowered priority
/// must either restore the saved value or report the actual kernel denial.
#[cfg(target_os = "linux")]
#[test]
fn agent_undo_renice_uses_saved_priorities_and_reports_restoration_truthfully() {
    use pt_core::action::ReniceActionRunner;

    for script in ["sleep 362", "nice -n 19 sleep 363"] {
        let data_dir = TempDir::new().expect("data dir");
        let config_dir = TempDir::new().expect("config dir");
        write_test_policy(config_dir.path());
        let victim = ForeignTarget::spawn(script);
        if script.starts_with("nice ") {
            let started = std::time::Instant::now();
            while nice_of(victim.pid).unwrap() != 19 {
                assert!(
                    started.elapsed() < Duration::from_secs(5),
                    "nice fixture did not become ready"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        let identity = live_identity(victim.pid);
        let target = format!("{}:{}", victim.pid, identity.start_id.0);
        let before = ReniceActionRunner::with_defaults()
            .capture_reversal_metadata(victim.pid)
            .expect("complete original thread priorities");
        let action = plan_action(Action::Renice, &identity);
        let action_id = action.action_id.clone();
        let session = session_with_plan(data_dir.path(), action);
        let (status, applied) = apply(data_dir.path(), config_dir.path(), &session, &target);
        assert_eq!(status, "success", "{applied}");
        let applied_nice = nice_of(victim.pid).expect("applied priority");
        let store = SessionStore::at_data_dir(data_dir.path());
        let handle = store
            .open(&SessionId::parse(&session).unwrap())
            .expect("saved session");
        let plan_bytes = fs::read(handle.dir.join("decision/plan.json")).unwrap();
        let outcomes_bytes = fs::read(handle.dir.join("action/outcomes.jsonl")).unwrap();

        let run = |step: &str, args: &[&str]| {
            let started = std::time::Instant::now();
            let output = cargo_bin_cmd!("pt-core")
                .timeout(Duration::from_secs(120))
                .env("PT_SKIP_GLOBAL_LOCK", "1")
                .env("PROCESS_TRIAGE_DATA", data_dir.path())
                .env("PROCESS_TRIAGE_CONFIG", config_dir.path())
                .env("PROCESS_TRIAGE_RETENTION", "off")
                .args(args)
                .output()
                .expect("run actual undo/verify command");
            let log_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../target/test-logs/e2e/agent_apply")
                .join(&session)
                .join(step);
            fs::create_dir_all(&log_dir).unwrap();
            fs::write(log_dir.join("stdout.json"), &output.stdout).unwrap();
            fs::write(log_dir.join("stderr.jsonl"), &output.stderr).unwrap();
            fs::write(
                log_dir.join("step.jsonl"),
                format!(
                    "{}\n",
                    serde_json::json!({
                        "command": "pt-core", "session_id": session, "args": args,
                        "exit_code": output.status.code(), "elapsed_ms": started.elapsed().as_millis(),
                        "stdout_sha256": pt_bundle::FileEntry::compute_checksum(&output.stdout),
                        "stderr_sha256": pt_bundle::FileEntry::compute_checksum(&output.stderr),
                    })
                ),
            )
            .unwrap();
            let document: Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
                panic!(
                    "{step}: {error}; stdout={}, stderr={}",
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr),
                )
            });
            (output.status.code(), document)
        };

        let undo_args = [
            "--format",
            "json",
            "agent",
            "undo",
            "--session",
            &session,
            "--action-id",
            &action_id,
        ];
        for (step, flags) in [
            ("undo-preview", vec![]),
            ("undo-robot-preview", vec!["--robot"]),
            ("undo-dry-preview", vec!["--confirm", "--dry-run"]),
            ("undo-shadow-preview", vec!["--confirm", "--shadow"]),
        ] {
            let mut args = undo_args.to_vec();
            args.extend(flags);
            let (code, preview) = run(step, &args);
            assert_eq!(
                code,
                Some(pt_core::exit_codes::ExitCode::Clean.as_i32()),
                "{preview}"
            );
            assert_eq!(preview["status"], "preview", "{preview}");
            assert_eq!(preview["records"].as_array().unwrap().len(), 1);
            let receipt = &preview["records"][0];
            assert_eq!(receipt["action"], "renice");
            assert_eq!(receipt["target"], serde_json::to_value(&identity).unwrap());
            assert_eq!(receipt["operation"]["kind"], "renice");
            assert_eq!(
                receipt["operation"]["metadata"]["threads"],
                serde_json::to_value(&before.threads).unwrap(),
                "the receipt must preserve every original priority"
            );
            assert!(receipt["restorations"].as_array().unwrap().is_empty());
            assert_eq!(nice_of(victim.pid).unwrap(), applied_nice);
        }

        let mut restore_args = undo_args.to_vec();
        restore_args.push("--confirm");
        let (code, restored) = run("undo-confirmed", &restore_args);
        let restoration_succeeded = restored["status"] == "restored";
        if restoration_succeeded {
            assert_eq!(
                code,
                Some(pt_core::exit_codes::ExitCode::ActionsOk.as_i32()),
                "{restored}"
            );
            assert_eq!(
                nice_of(victim.pid).unwrap(),
                i64::from(before.previous_nice)
            );
            let (repeat_code, repeated) = run("undo-repeated", &restore_args);
            assert_eq!(repeat_code, code, "{repeated}");
            assert_eq!(repeated["status"], "restored");
            assert_eq!(repeated["restoration"]["changed"], false);
        } else {
            assert_ne!(
                before.previous_nice, applied_nice as i32,
                "an unchanged original priority must be verifiable without special privilege: {restored}"
            );
            assert_eq!(
                code,
                Some(pt_core::exit_codes::ExitCode::PartialFail.as_i32()),
                "{restored}"
            );
            assert_eq!(restored["status"], "failed");
            let reason = restored.to_string().to_lowercase();
            assert!(
                reason.contains("permission"),
                "only the actual kernel permission failure is accepted here: {restored}"
            );
            assert_eq!(nice_of(victim.pid).unwrap(), applied_nice);
        }

        let (_, verified) = run(
            "verify-after-undo",
            &["--format", "json", "agent", "verify", "--session", &session],
        );
        assert_eq!(
            verified["action_outcomes"][0]["outcome"],
            if restoration_succeeded {
                "confirmed_restored"
            } else {
                "restoration_unverified"
            },
            "{verified}",
        );
        assert_eq!(
            verified["restoration_summary"]["confirmed_restored"],
            usize::from(restoration_succeeded),
        );
        assert!(verified["action_outcomes"][0]
            .get("expected_resources_freed")
            .is_none());
        assert_eq!(
            fs::read(handle.dir.join("decision/plan.json")).unwrap(),
            plan_bytes
        );
        assert_eq!(
            fs::read(handle.dir.join("action/outcomes.jsonl")).unwrap(),
            outcomes_bytes
        );
        assert!(victim.alive(), "undo and verify must not signal the target");
    }
}

/// Verification observes the planned incarnation without signaling a different
/// process that happens to have the same numeric PID and job-control state.
#[cfg(target_os = "linux")]
#[test]
fn signal_verification_requires_original_identity_and_live_resume() {
    use pt_core::action::{ActionError, ActionRunner, SignalActionRunner};

    let mut victim = ForeignTarget::spawn("sleep 369");
    let identity = live_identity(victim.pid);
    let mut pause = plan_action(Action::Pause, &identity);
    pause.timeouts.verify_ms = 1_000;
    let actor = SignalActionRunner::with_defaults();
    let observer = SignalActionRunner::with_defaults();
    actor.execute(&pause).expect("stop the owned target");
    observer.verify(&pause).expect("original target is stopped");

    let (birth, embedded_pid) = identity.start_id.0.rsplit_once(':').unwrap();
    let (boot, ticks) = birth.rsplit_once(':').unwrap();
    let ticks: u64 = ticks.parse().unwrap();
    assert_eq!(embedded_pid.parse::<u32>().unwrap(), victim.pid);
    let different_birth = pt_common::StartId::from_linux(boot, ticks + 1, victim.pid);
    for changed in ["birth", "boot", "embedded_pid", "uid", "pgid", "sid"] {
        let mut stale = pause.clone();
        match changed {
            "birth" => stale.target.start_id = different_birth.clone(),
            "boot" => {
                stale.target.start_id =
                    pt_common::StartId::from_linux("different-boot", ticks, victim.pid);
            }
            "embedded_pid" => {
                stale.target.start_id = pt_common::StartId::from_linux(boot, ticks, victim.pid + 1);
            }
            "uid" => stale.target.uid ^= 1,
            "pgid" => stale.target.pgid = Some(identity.pgid.unwrap() + 1),
            "sid" => stale.target.sid = Some(identity.sid.unwrap() + 1),
            _ => unreachable!(),
        }
        assert!(
            matches!(observer.verify(&stale), Err(ActionError::IdentityMismatch)),
            "{changed}: a stopped numeric PID cannot verify another identity"
        );
    }

    let mut replaced = plan_action(Action::Kill, &identity);
    replaced.target.start_id = different_birth;
    observer
        .verify(&replaced)
        .expect("a different birth proves the recorded target is gone");
    let mut live_kill = plan_action(Action::Kill, &identity);
    live_kill.timeouts.verify_ms = 100;
    assert!(matches!(
        observer.verify(&live_kill),
        Err(ActionError::Timeout)
    ));
    let mut reap = plan_action(Action::Restart, &identity);
    reap.routing = ActionRouting::ZombieToParent;
    reap.original_zombie_target = Some(identity.clone());
    reap.timeouts.verify_ms = 100;
    assert!(
        observer.verify_zombie_reaped(&reap).is_err(),
        "a live original process has not been reaped"
    );
    assert_eq!(state_of(victim.pid), Some('T'));
    assert_eq!(live_identity(victim.pid), identity);

    let mut resume = plan_action(Action::Resume, &identity);
    resume.timeouts.verify_ms = 1_000;
    actor.execute(&resume).expect("resume the owned target");
    observer
        .verify(&resume)
        .expect("the original target resumed");
    let mut wrong_owner = resume.clone();
    wrong_owner.target.uid ^= 1;
    assert!(matches!(
        observer.verify(&wrong_owner),
        Err(ActionError::IdentityMismatch)
    ));

    let kill = plan_action(Action::Kill, &identity);
    actor.execute(&kill).expect("terminate the owned target");
    observer.verify(&kill).expect("the original target exited");
    victim.leader.wait().expect("reap the owned session leader");
    for action in [&pause, &resume] {
        assert!(
            matches!(
                observer.verify(action),
                Err(ActionError::ProcessNotFound | ActionError::IdentityMismatch)
            ),
            "exit must not confirm a live pause or resume"
        );
    }
    assert!(!observer.take_kill_signal_delivered());
    assert!(observer.take_signal_path().is_none());
}

/// A new CLI invocation can restore a SIGSTOP after the applying process exits.
/// An existing stop belongs to its original operator and must never be resumed.
#[cfg(target_os = "linux")]
#[test]
fn agent_undo_all_restores_a_live_batch_and_does_not_reclaim_settled_controls() {
    use pt_core::action::{ActionRunner, SignalActionRunner};
    use pt_core::exit_codes::ExitCode;

    let data_dir = TempDir::new().unwrap().keep();
    let config_dir = TempDir::new().unwrap().keep();
    write_test_policy(&config_dir);
    let first = ForeignTarget::spawn("sleep 367");
    let second = ForeignTarget::spawn("sleep 368");
    let first_identity = live_identity(first.pid);
    let second_identity = live_identity(second.pid);
    let mut first_action = plan_action(Action::Pause, &first_identity);
    first_action.action_id = "pause-first".into();
    let mut second_action = plan_action(Action::Pause, &second_identity);
    second_action.action_id = "pause-second".into();
    second_action.order = 1;

    // The second process was already stopped by its owner. Undo must preserve
    // that state while resuming the first process, which pt actually stopped.
    let external = SignalActionRunner::with_defaults();
    external.execute(&second_action).unwrap();
    external.verify(&second_action).unwrap();
    let session =
        session_with_actions(&data_dir, vec![first_action.clone(), second_action.clone()]);
    let targets = format!(
        "{}:{},{}:{}",
        first.pid, first_identity.start_id.0, second.pid, second_identity.start_id.0
    );
    let (status, applied) = apply(&data_dir, &config_dir, &session, &targets);
    assert_eq!(status, "success", "{applied}");
    assert_eq!(applied["outcomes"].as_array().unwrap().len(), 2);
    assert!(applied["outcomes"]
        .as_array()
        .unwrap()
        .iter()
        .all(|outcome| outcome["status"] == "success"));
    assert_eq!(state_of(first.pid), Some('T'));
    assert_eq!(state_of(second.pid), Some('T'));
    let handle = SessionStore::at_data_dir(&data_dir)
        .open(&SessionId::parse(&session).unwrap())
        .unwrap();
    let plan_bytes = fs::read(handle.dir.join("decision/plan.json")).unwrap();
    let outcome_bytes = fs::read(handle.dir.join("action/outcomes.jsonl")).unwrap();
    let args = [
        "--format",
        "json",
        "agent",
        "undo",
        "--session",
        &session,
        "--all",
    ];
    for (step, flags) in [
        ("batch-undo-preview", vec![]),
        ("batch-undo-robot-preview", vec!["--robot"]),
        ("batch-undo-dry-preview", vec!["--confirm", "--dry-run"]),
        ("batch-undo-shadow-preview", vec!["--confirm", "--shadow"]),
    ] {
        let mut selected = args.to_vec();
        selected.extend(flags);
        let (code, preview) =
            recorded_action_command(&data_dir, &config_dir, &session, step, &selected);
        assert_eq!(code, Some(ExitCode::Clean.as_i32()), "{preview}");
        assert_eq!(preview["status"], "preview");
        assert_eq!(
            preview["batch"]["pending_attempt_ids"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        assert!(preview["records"]
            .as_array()
            .unwrap()
            .iter()
            .all(|record| record["restorations"].as_array().unwrap().is_empty()));
        assert_eq!(state_of(first.pid), Some('T'));
        assert_eq!(state_of(second.pid), Some('T'));
    }

    let mut selected = args.to_vec();
    selected.push("--confirm");
    let (code, restored) = recorded_action_command(
        &data_dir,
        &config_dir,
        &session,
        "batch-undo-confirmed",
        &selected,
    );
    assert_eq!(code, Some(ExitCode::ActionsOk.as_i32()), "{restored}");
    assert_eq!(restored["restored_count"], 2);
    assert_eq!(
        restored["restorations"][0]["action_id"],
        second_action.action_id
    );
    assert_eq!(restored["restorations"][0]["changed"], false);
    assert_eq!(
        restored["restorations"][1]["action_id"],
        first_action.action_id
    );
    assert_eq!(restored["restorations"][1]["changed"], true);
    assert!(restored["remaining_attempt_ids"]
        .as_array()
        .unwrap()
        .is_empty());
    assert_ne!(state_of(first.pid), Some('T'));
    assert_eq!(state_of(second.pid), Some('T'));
    assert!(first.alive() && second.alive());

    external.execute(&first_action).unwrap();
    external.verify(&first_action).unwrap();
    let (code, repeated) = recorded_action_command(
        &data_dir,
        &config_dir,
        &session,
        "batch-undo-after-owner-stop",
        &selected,
    );
    assert_eq!(code, Some(ExitCode::Clean.as_i32()), "{repeated}");
    assert_eq!(repeated["status"], "no_pending_restorations");
    assert!(repeated["restorations"].as_array().unwrap().is_empty());
    assert_eq!(state_of(first.pid), Some('T'));
    assert_eq!(state_of(second.pid), Some('T'));
    assert_eq!(
        fs::read(handle.dir.join("decision/plan.json")).unwrap(),
        plan_bytes
    );
    assert_eq!(
        fs::read(handle.dir.join("action/outcomes.jsonl")).unwrap(),
        outcome_bytes
    );
}

#[cfg(target_os = "linux")]
#[test]
fn agent_undo_pause_preserves_original_job_control_and_execution_history() {
    use pt_core::action::{ActionRunner, SignalActionRunner};
    use pt_core::exit_codes::ExitCode;

    for originally_stopped in [false, true] {
        let data_dir = TempDir::new().unwrap().keep();
        let config_dir = TempDir::new().unwrap().keep();
        write_test_policy(&config_dir);
        let victim = ForeignTarget::spawn("sleep 366");
        let identity = live_identity(victim.pid);
        let action = plan_action(Action::Pause, &identity);
        let action_id = action.action_id.clone();
        let target = format!("{}:{}", victim.pid, identity.start_id.0);
        let external = SignalActionRunner::with_defaults();
        if originally_stopped {
            external.execute(&action).unwrap();
            external.verify(&action).unwrap();
        }
        let session = session_with_plan(&data_dir, action.clone());
        let (status, applied) = apply(&data_dir, &config_dir, &session, &target);
        assert_eq!(status, "success", "{applied}");
        assert_eq!(state_of(victim.pid), Some('T'));
        let handle = SessionStore::at_data_dir(&data_dir)
            .open(&SessionId::parse(&session).unwrap())
            .unwrap();
        let plan_bytes = fs::read(handle.dir.join("decision/plan.json")).unwrap();
        let outcomes_bytes = fs::read(handle.dir.join("action/outcomes.jsonl")).unwrap();
        let run = |step: &str, args: &[&str]| {
            recorded_action_command(&data_dir, &config_dir, &session, step, args)
        };
        let undo_args = [
            "--format",
            "json",
            "agent",
            "undo",
            "--session",
            &session,
            "--action-id",
            &action_id,
        ];
        for (step, flags) in [
            ("pause-undo-preview", vec![]),
            ("pause-undo-dry-run", vec!["--confirm", "--dry-run"]),
            ("pause-undo-shadow", vec!["--confirm", "--shadow"]),
        ] {
            let mut args = undo_args.to_vec();
            args.extend(flags);
            let (code, preview) = run(step, &args);
            assert_eq!(code, Some(ExitCode::Clean.as_i32()), "{preview}");
            assert_eq!(preview["status"], "preview", "{preview}");
            assert_eq!(preview["records"].as_array().unwrap().len(), 1);
            let receipt = &preview["records"][0];
            assert_eq!(receipt["action"], "pause");
            assert_eq!(receipt["target"], serde_json::to_value(&identity).unwrap());
            assert_eq!(receipt["operation"]["kind"], "signal_stop");
            assert_eq!(receipt["operation"]["was_stopped"], originally_stopped);
            assert!(receipt["restorations"].as_array().unwrap().is_empty());
            assert_eq!(state_of(victim.pid), Some('T'));
        }

        let mut restore_args = undo_args.to_vec();
        restore_args.push("--confirm");
        let (code, restored) = run("pause-undo-confirmed", &restore_args);
        assert_eq!(code, Some(ExitCode::ActionsOk.as_i32()), "{restored}");
        assert_eq!(restored["status"], "restored", "{restored}");
        assert_eq!(restored["restoration"]["changed"], !originally_stopped);
        assert_eq!(state_of(victim.pid) == Some('T'), originally_stopped);
        assert!(victim.alive());
        assert!(live_identity(victim.pid).matches(&identity));
        let (code, repeated) = run("pause-undo-repeated", &restore_args);
        assert_eq!(code, Some(ExitCode::ActionsOk.as_i32()), "{repeated}");
        assert_eq!(repeated["restoration"]["changed"], false);

        let (_, verified) = run(
            "pause-verify-restored",
            &["--format", "json", "agent", "verify", "--session", &session],
        );
        assert_eq!(
            verified["action_outcomes"][0]["outcome"], "confirmed_restored",
            "{verified}"
        );
        assert_eq!(
            verified["action_outcomes"][0]["restoration"]["original_value"]["control"],
            "job_control"
        );
        assert_eq!(
            verified["action_outcomes"][0]["restoration"]["original_value"]["stopped"],
            originally_stopped
        );
        assert_eq!(verified["restoration_summary"]["confirmed_restored"], 1);
        assert!(verified["action_outcomes"][0]
            .get("expected_resources_freed")
            .is_none());

        if !originally_stopped {
            // Another actor's later stop must not inherit our old undo authority.
            external.execute(&action).unwrap();
            external.verify(&action).unwrap();
            let (code, refused) = run("pause-undo-after-external-stop", &restore_args);
            assert_eq!(code, Some(ExitCode::PartialFail.as_i32()), "{refused}");
            assert_eq!(refused["status"], "failed", "{refused}");
            assert_eq!(state_of(victim.pid), Some('T'));
            let (_, verified) = run(
                "pause-verify-changed-original",
                &["--format", "json", "agent", "verify", "--session", &session],
            );
            assert_eq!(
                verified["action_outcomes"][0]["outcome"], "restoration_unverified",
                "{verified}"
            );
            assert_eq!(state_of(victim.pid), Some('T'));
        }
        assert_eq!(
            fs::read(handle.dir.join("decision/plan.json")).unwrap(),
            plan_bytes
        );
        assert_eq!(
            fs::read(handle.dir.join("action/outcomes.jsonl")).unwrap(),
            outcomes_bytes
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn agent_apply_records_and_replays_bound_resource_windows_without_inventing_rates() {
    use sha2::Digest;

    let data_dir = TempDir::new().expect("data dir").keep();
    let config_dir = TempDir::new().expect("config dir").keep();
    write_test_policy(&config_dir);
    let victim = ForeignTarget::spawn("sleep 359");
    let identity = live_identity(victim.pid);
    let target = format!("{}:{}", victim.pid, identity.start_id.0);
    let action = plan_action(Action::Renice, &identity);
    let session = session_with_plan(&data_dir, action.clone());
    let handle = SessionStore::at_data_dir(&data_dir)
        .open(&SessionId::parse(&session).unwrap())
        .unwrap();
    let plan_path = handle.dir.join("decision/plan.json");
    let original_plan = fs::read(&plan_path).expect("canonical saved plan");
    let plan_sha256 = hex::encode(sha2::Sha256::digest(&original_plan));

    // This is a real, identity-bound reversible action on our owned child. Zero
    // settle time requests points, which cannot establish CPU or PSI rates.
    let (status, applied) = apply_with_args(
        &data_dir,
        &config_dir,
        &session,
        &target,
        &["--settle", "0"],
    );
    assert_eq!(status, "success", "{applied}");
    assert!(victim.alive());
    assert_eq!(live_identity(victim.pid), identity);
    assert!(nice_of(victim.pid).unwrap() >= i64::from(pt_core::action::renice::DEFAULT_NICE_VALUE));
    assert_eq!(applied["resource_observation"]["settle_seconds"], 0);
    let run_id = applied["resource_observation"]["run_id"]
        .as_str()
        .expect("actual apply run ID");
    assert_eq!(applied["outcomes"][0]["resource_run_id"], run_id);
    let delta = &applied["resource_delta"];
    assert!(delta.is_object(), "{applied}");
    assert_eq!(delta["comparable"], true, "{delta}");
    assert_eq!(delta["scope"], "host");
    assert_eq!(
        delta["attribution"],
        "observed_host_change_not_per_action_recovery"
    );
    assert_eq!(delta["binding"]["run_id"], run_id);
    assert_eq!(
        delta["binding"]["action_ids"],
        serde_json::json!([action.action_id])
    );
    for phase in ["before_window", "after_window"] {
        assert_eq!(delta[phase]["requested_duration_ms"], 0);
        assert_eq!(delta[phase]["sample_count"], 1);
        assert_eq!(delta[phase]["complete"], true);
        assert!(delta[phase]["cpu_usage"].is_null());
    }
    for observation in ["before", "after", "delta"] {
        assert!(delta["cpu"]["busy_percent"][observation].is_null());
        for resource in ["cpu_pressure", "memory_pressure", "io_pressure"] {
            assert!(delta[resource]["some_window_percent"][observation].is_null());
            assert!(delta[resource]["full_window_percent"][observation].is_null());
        }
    }
    let cpu_goal = &applied["goal_progress"]["metrics"]["cpu"];
    assert!(cpu_goal["expected_progress"].is_null());
    assert!(cpu_goal["observed_progress"].is_null());
    assert!(cpu_goal["discrepancy"].is_null());
    assert_eq!(cpu_goal["classification"], "Unavailable");
    assert!(!delta["unavailable"].as_array().unwrap().is_empty());

    let action_dir = handle.dir.join("action");
    let artifact_path = action_dir.join(format!("resource_delta-{run_id}.json"));
    assert_eq!(
        applied["resource_observation"]["artifact_path"],
        artifact_path.to_str().unwrap()
    );
    let artifact_bytes = fs::read(&artifact_path).expect("persisted observation artifact");
    let artifact: Value = serde_json::from_slice(&artifact_bytes).unwrap();
    assert_eq!(artifact["schema_version"], 1);
    assert_eq!(artifact["run_id"], run_id);
    assert_eq!(artifact["session_id"], session);
    assert_eq!(artifact["plan_sha256"], plan_sha256);
    assert_eq!(artifact["actions"].as_array().unwrap().len(), 1);
    let binding = &artifact["actions"][0];
    assert_eq!(binding["action_id"], action.action_id);
    assert_eq!(binding["target"], serde_json::to_value(&identity).unwrap());
    assert_eq!(binding["status"], "success");
    assert_eq!(
        binding["executed_at"],
        applied["outcomes"][0]["executed_at"]
    );
    assert_eq!(
        binding["execution_clock"],
        applied["outcomes"][0]["execution_clock"]
    );

    let journal_path = action_dir.join("outcomes.jsonl");
    let journal_bytes = fs::read(&journal_path).expect("original execution journal");
    let journal: Vec<Value> = std::str::from_utf8(&journal_bytes)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(journal.len(), 2, "one admission and one terminal result");
    assert_execution_pair(&journal[0], &journal[1]);
    assert_eq!(journal[1]["status"], "success");
    for record in &journal {
        assert_eq!(record["resource_run_id"], run_id);
        assert_eq!(record["target"], binding["target"]);
        assert_eq!(record["execution_clock"], binding["execution_clock"]);
    }

    let raw_path = action_dir.join("resource_samples.jsonl");
    let raw_bytes = fs::read(&raw_path).expect("raw before/after samples");
    let raw: Vec<Value> = std::str::from_utf8(&raw_bytes)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(raw.len(), 2, "zero-duration windows contain one point each");
    for (sample, phase) in raw.iter().zip(["before", "after"]) {
        assert_eq!(sample["phase"], phase);
        assert_eq!(sample["run_id"], run_id);
        assert_eq!(sample["session_id"], session);
        assert_eq!(sample["plan_sha256"], plan_sha256);
        assert_eq!(sample["observation"], artifact[phase]["samples"][0]);
        assert_eq!(artifact[phase]["samples"].as_array().unwrap().len(), 1);
    }

    let verify_expecting = |step: &str, expected_code: i32| -> Value {
        let output = cargo_bin_cmd!("pt-core")
            .timeout(Duration::from_secs(60))
            .env("PT_SKIP_GLOBAL_LOCK", "1")
            .env("PROCESS_TRIAGE_DATA", &data_dir)
            .env("PROCESS_TRIAGE_CONFIG", &config_dir)
            .env("PROCESS_TRIAGE_RETENTION", "off")
            .args(["--format", "json", "agent", "verify", "--session", &session])
            .output()
            .expect("run actual agent verify");
        fs::write(data_dir.join(format!("{step}.stdout.json")), &output.stdout).unwrap();
        fs::write(
            data_dir.join(format!("{step}.stderr.jsonl")),
            &output.stderr,
        )
        .unwrap();
        assert_eq!(output.status.code(), Some(expected_code), "{output:?}");
        serde_json::from_slice(&output.stdout).expect("verify JSON")
    };
    let verify = |step: &str| verify_expecting(step, 0);
    let verified = verify("resource-replay");
    assert_eq!(
        verified["resource_observation_source"],
        "saved_apply_windows"
    );
    assert_eq!(
        verified["resource_runs"]["reports"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert!(verified["resource_runs"]["rejected"]
        .as_array()
        .unwrap()
        .is_empty());
    assert_eq!(verified["resource_delta"], *delta);
    assert_eq!(verified["resource_runs"]["reports"][0], *delta);
    assert_eq!(verified["action_outcomes"][0]["verified"], true);
    assert_eq!(fs::read(&raw_path).unwrap(), raw_bytes);
    assert_eq!(fs::read(&artifact_path).unwrap(), artifact_bytes);
    assert_eq!(fs::read(&journal_path).unwrap(), journal_bytes);

    // Even a byte-only change to a still-valid canonical plan must reject old
    // resource evidence and flag the durable renice undo receipt binding as
    // unverified (PartialFail / exit 3).
    let mut changed_plan = original_plan.clone();
    changed_plan.push(b'\n');
    fs::write(&plan_path, changed_plan).unwrap();
    let stale = verify_expecting("stale-resource-binding", 3);
    assert_eq!(
        stale["action_outcomes"][0]["outcome"],
        "restoration_unverified"
    );
    assert!(stale["resource_delta"].is_null());
    assert!(stale["resource_runs"]["reports"]
        .as_array()
        .unwrap()
        .is_empty());
    let rejected = stale["resource_runs"]["rejected"].as_array().unwrap();
    assert_eq!(rejected.len(), 1, "{stale}");
    assert!(rejected[0]["reason"]
        .as_str()
        .unwrap()
        .contains("complete canonical plan"));
    assert_eq!(fs::read(&raw_path).unwrap(), raw_bytes);
    assert_eq!(fs::read(&artifact_path).unwrap(), artifact_bytes);
    assert_eq!(fs::read(&journal_path).unwrap(), journal_bytes);

    fs::write(&plan_path, &original_plan).unwrap();
    assert_eq!(
        verify("restored-resource-binding")["resource_delta"],
        *delta
    );
    assert!(victim.alive());
    assert_eq!(live_identity(victim.pid), identity);
}

/// Exercise historical verification and efficacy with explicitly constructed
/// evidence. This does not execute a cap or claim delegated-cgroup acceptance:
/// the recorded target and cgroup do not exist on the test host. Current action
/// verification must therefore remain unsuccessful even when its historical
/// memory-controller observations are internally valid and replayable.
#[cfg(target_os = "linux")]
#[test]
fn agent_verify_and_efficacy_replay_memory_caps_without_confusing_history_with_current_state() {
    use pt_common::StartId;
    use pt_core::action::memory_cap::MemoryCapPlan;
    use pt_core::action::reversal::ReversalScope;
    use pt_core::verify::relief::{capture_resource_observation, ResourceObservationArtifact};
    use sha2::Digest;

    let data_dir = TempDir::new().unwrap().keep();
    let config_dir = TempDir::new().unwrap().keep();
    write_test_policy(&config_dir);
    let current = capture_resource_observation();
    let boot = current.boot_id.as_deref().expect("Linux boot identity");
    let hz = current.clock_ticks_per_second.expect("kernel clock rate");
    let base_ns = current
        .monotonic_start_ns
        .expect("Linux boot clock")
        .checked_sub(10_000_000_000)
        .expect("fixture host has been up for ten seconds");
    let pid = i32::MAX as u32;
    assert!(!Path::new(&format!("/proc/{pid}")).exists());
    let scope_path = format!("/pt-memory-history-{}", uuid::Uuid::new_v4().simple());
    assert!(!Path::new(&format!("/sys/fs/cgroup{scope_path}")).exists());
    let target = ProcessIdentity::new(pid, StartId::from_linux(boot, 1, pid), 1000);
    let cap = MemoryCapPlan {
        target: target.clone(),
        scope: ReversalScope {
            cgroup_path: scope_path,
            device: 1,
            inode: 2,
            mount_id: 3,
            boot_id: boot.to_string(),
            mount_namespace_device: 4,
            mount_namespace_inode: 5,
            cgroup_namespace_device: 6,
            cgroup_namespace_inode: 7,
        },
        limit_bytes: 90 * 1024 * 1024,
        observed_high_bytes: None,
        observed_current_bytes: 100 * 1024 * 1024,
        observed_low_bytes: 0,
        observed_min_bytes: 0,
        page_size_bytes: 4096,
    };
    cap.validate(&target).expect("valid recorded cap request");
    let mut action = plan_action(Action::CapMemory, &target);
    action.memory_cap = Some(cap.clone());
    let session = session_with_plan(&data_dir, action.clone());
    let handle = SessionStore::at_data_dir(&data_dir)
        .open(&SessionId::parse(&session).unwrap())
        .unwrap();
    let plan_path = handle.dir.join("decision/plan.json");
    let plan_bytes = fs::read(&plan_path).unwrap();
    let plan: Plan = serde_json::from_slice(&plan_bytes).unwrap();
    let plan_sha256 = hex::encode(sha2::Sha256::digest(&plan_bytes));
    let run_id = uuid::Uuid::new_v4().to_string();
    let execution_clock = serde_json::json!({
        "boot_id": boot,
        "ticks": u64::try_from(u128::from(base_ns + 2_000_000_000) * u128::from(hz) / 1_000_000_000).unwrap(),
    });
    let executed_at = chrono::Utc::now() - chrono::Duration::seconds(8);
    let outcome = serde_json::json!({
        "action_id": action.action_id, "pid": pid, "action": "cap_memory", "target": target,
        "status": "success", "executed_at": executed_at, "execution_clock": execution_clock,
        "resource_run_id": run_id,
    });
    let mut admission = outcome.clone();
    admission["status"] = serde_json::json!("execution_started");
    let journal_bytes = format!("{admission}\n{outcome}\n").into_bytes();
    let action_dir = handle.dir.join("action");
    fs::create_dir_all(&action_dir).unwrap();
    let journal_path = action_dir.join("outcomes.jsonl");
    fs::write(&journal_path, &journal_bytes).unwrap();

    let sample = |offset_ms: u64, memory_mib: u64, high: u64, stalled_us: u64, after: bool| {
        let start = base_ns + offset_ms * 1_000_000;
        let mut sample = serde_json::to_value(&current).unwrap();
        sample["monotonic_start_ns"] = serde_json::json!(start);
        sample["monotonic_end_ns"] = serde_json::json!(start + 1_000_000);
        sample["pressure"]["sampled_at_ms"] =
            serde_json::json!(current.pressure.sampled_at_ms - 10_000 + offset_ms);
        sample["pressure"]["meminfo"]["total"] = serde_json::json!(512 * 1024 * 1024u64);
        sample["pressure"]["meminfo"]["available"] = serde_json::json!(if after {
            80 * 1024 * 1024u64
        } else {
            64 * 1024 * 1024u64
        });
        sample["processes"] = serde_json::json!([]);
        sample["memory_caps"] = serde_json::json!([{
            "target": target, "scope": cap.scope,
            "monotonic_start_ns": start, "monotonic_end_ns": start + 1_000_000,
            "time_namespace_device": 8, "time_namespace_inode": 9,
            "memory_current_bytes": memory_mib * 1024 * 1024,
            "memory_high": if after {
                serde_json::json!({"kind": "bytes", "bytes": cap.limit_bytes})
            } else {
                serde_json::json!({"kind": "unlimited"})
            },
            "events": {"low": 0, "high": high, "max": 0, "oom": 0, "oom_kill": 0},
            "pressure": {
                "some": {"avg10": 8.0, "avg60": 4.0, "avg300": 2.0, "total_us": stalled_us},
                "full": {"avg10": 4.0, "avg60": 2.0, "avg300": 1.0, "total_us": stalled_us / 2},
            },
            "unavailable": [],
        }]);
        sample
    };
    let artifact = serde_json::json!({
        "schema_version": 1, "session_id": session, "plan_id": plan.plan_id,
        "plan_sha256": plan_sha256, "run_id": run_id,
        "actions": [{
            "action_id": action.action_id, "action": "cap_memory", "target": target,
            "status": "success", "executed_at": executed_at, "execution_clock": execution_clock,
        }],
        "before": {"requested_duration_ms": 1000, "sample_interval_ms": 1000, "samples": [
            sample(0, 100, 10, 100_000, false), sample(1001, 96, 12, 200_000, false),
        ]},
        "after": {"requested_duration_ms": 1000, "sample_interval_ms": 1000, "samples": [
            sample(3000, 84, 15, 300_000, true), sample(4001, 80, 19, 500_000, true),
        ]},
    });
    let artifact_path = action_dir.join(format!("resource_delta-{run_id}.json"));
    let persist = |value: &Value| {
        serde_json::from_value::<ResourceObservationArtifact>(value.clone())
            .expect("fixture follows the real persisted schema");
        fs::write(&artifact_path, serde_json::to_vec_pretty(value).unwrap()).unwrap();
    };
    let verify = |step: &str| {
        let (code, document) = recorded_action_command(
            &data_dir,
            &config_dir,
            &session,
            step,
            &[
                "--format",
                "json",
                "agent",
                "verify",
                "--session",
                &session,
                "--observe-only",
            ],
        );
        assert_eq!(
            code,
            Some(3),
            "a missing current cap is unverified: {document}"
        );
        assert_ne!(document["action_outcomes"][0]["verified"], true);
        assert_eq!(fs::read(&journal_path).unwrap(), journal_bytes);
        document
    };
    let efficacy = |step: &str, expected_code: i32| {
        let (code, document) = recorded_efficacy_command(&data_dir, &config_dir, &session, step);
        assert_eq!(code, Some(expected_code), "{document}");
        assert_eq!(document["command"], "agent efficacy");
        assert_eq!(document["read_only"], true);
        document
    };

    let absent = efficacy("efficacy-without-resource-artifact", 3);
    assert_eq!(absent["coverage"]["accepted_runs"], 0);
    assert_eq!(absent["coverage"]["rejected_artifacts"], 0);
    assert!(absent["runs"].as_array().unwrap().is_empty());
    assert!(!absent["unavailable"].as_array().unwrap().is_empty());
    for resource in absent["resources"].as_array().unwrap() {
        assert_eq!(resource["comparable_runs"], 0, "{resource}");
        assert!(resource["mean_signed_error"].is_null(), "{resource}");
        assert!(resource["mean_absolute_error"].is_null(), "{resource}");
        assert!(
            resource["mean_observed_to_predicted_ratio"].is_null(),
            "{resource}"
        );
    }

    persist(&artifact);
    let recorded_bytes = fs::read(&artifact_path).unwrap();
    let verified = verify("memory-cap-history");
    assert_eq!(
        verified["resource_observation_source"],
        "saved_apply_windows"
    );
    assert!(verified["resource_runs"]["rejected"]
        .as_array()
        .unwrap()
        .is_empty());
    let delta = &verified["resource_delta"];
    assert_eq!(delta["comparable"], true);
    assert_eq!(
        delta["available_memory_bytes"]["delta"].as_f64(),
        Some(16.0 * 1024.0 * 1024.0)
    );
    assert_eq!(delta["memory_caps"].as_array().unwrap().len(), 1);
    let effect = &delta["memory_caps"][0];
    assert_eq!(effect["action_id"], action.action_id);
    assert_eq!(effect["target"], serde_json::to_value(&target).unwrap());
    assert_eq!(effect["scope"], serde_json::to_value(&cap.scope).unwrap());
    assert_eq!(effect["comparable"], true);
    assert_eq!(effect["before_window"]["complete"], true);
    assert_eq!(effect["after_window"]["complete"], true);
    assert_eq!(effect["high_events_delta"], 7);
    assert_eq!(effect["high_throttling_observed"], true);
    assert_eq!(
        effect["memory_current_bytes"]["delta"].as_f64(),
        Some(-16.0 * 1024.0 * 1024.0)
    );
    let before_rate = effect["memory_pressure"]["some_window_percent"]["before"]
        .as_f64()
        .unwrap();
    let after_rate = effect["memory_pressure"]["some_window_percent"]["after"]
        .as_f64()
        .unwrap();
    assert!((before_rate - 100.0 * 100_000.0 / 1_001_000.0).abs() < 1e-9);
    assert!((after_rate - 100.0 * 200_000.0 / 1_001_000.0).abs() < 1e-9);
    assert!(
        after_rate > before_rate,
        "an engaged cap does not imply pressure improved"
    );
    assert_eq!(
        verify("memory-cap-history-repeated")["resource_delta"],
        *delta
    );
    assert_eq!(fs::read(&artifact_path).unwrap(), recorded_bytes);

    // Efficacy reads the same bound historical run without re-running current
    // action verification. The missing process above must not erase evidence
    // that existed during the recorded apply interval.
    let reported = efficacy("efficacy-memory-cap-history", 0);
    assert_eq!(reported["session_id"], session);
    assert_eq!(reported["coverage"]["accepted_runs"], 1);
    assert_eq!(reported["coverage"]["rejected_artifacts"], 0);
    assert_eq!(reported["coverage"]["excluded_run_reports"], 0);
    assert_eq!(reported["coverage"]["runs_with_predictions"], 0);
    assert_eq!(reported["coverage"]["runs_without_predictions"], 1);
    assert_eq!(reported["runs"].as_array().unwrap().len(), 1);
    let efficacy_run = &reported["runs"][0];
    assert_eq!(efficacy_run["binding"]["run_id"], run_id);
    assert_eq!(
        efficacy_run["binding"]["action_ids"],
        serde_json::json!([action.action_id])
    );
    assert_eq!(efficacy_run["successful_attempts"], 1);
    assert_eq!(efficacy_run["failed_attempts"], 0);
    assert_eq!(efficacy_run["unknown_attempts"], 0);
    let memory = efficacy_run["resources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|resource| resource["resource"] == "memory")
        .expect("historical host-memory observation");
    assert_eq!(memory["observed"].as_f64(), Some(16.0 * 1024.0 * 1024.0));
    assert_eq!(efficacy_run["memory_caps"].as_array().unwrap().len(), 1);
    let reported_cap = &efficacy_run["memory_caps"][0];
    assert_eq!(reported_cap["action_id"], action.action_id);
    assert_eq!(reported_cap["high_events_delta"], 7);
    assert_eq!(reported_cap["planned_limit_observed"], true);
    assert_eq!(reported_cap["high_throttling_observed"], true);
    assert_eq!(
        reported_cap["memory_current_bytes"]["delta"].as_f64(),
        Some(-16.0 * 1024.0 * 1024.0)
    );
    assert_eq!(reported_cap["memory_pressure"], effect["memory_pressure"]);
    for resource in efficacy_run["resources"].as_array().unwrap() {
        assert!(resource["predicted"].is_null(), "{resource}");
        assert!(resource["observed_minus_predicted"].is_null(), "{resource}");
        assert!(
            resource["observed_to_predicted_ratio"].is_null(),
            "{resource}"
        );
        assert!(
            resource["absolute_prediction_relative_error_percent"].is_null(),
            "{resource}"
        );
    }
    let repeated = efficacy("efficacy-memory-cap-history-repeated", 0);
    assert_eq!(repeated["coverage"], reported["coverage"]);
    assert_eq!(repeated["resources"], reported["resources"]);
    assert_eq!(repeated["runs"], reported["runs"]);

    // Actual resume bookkeeping has no new control or resource-run evidence.
    // It must leave the original execution and its measured run intact.
    let resumed = serde_json::json!({
        "action_id": action.action_id,
        "pid": pid,
        "status": "already_completed",
        "resume": true,
    });
    let mut resumed_journal = journal_bytes.clone();
    resumed_journal.extend_from_slice(format!("{resumed}\n").as_bytes());
    fs::write(&journal_path, resumed_journal).unwrap();
    let resumed = efficacy("efficacy-after-resume-bookkeeping", 0);
    assert_eq!(resumed["coverage"], reported["coverage"]);
    assert_eq!(resumed["runs"], reported["runs"]);
    fs::write(&journal_path, &journal_bytes).unwrap();

    // A reset anywhere in the interval invalidates the counter delta, while
    // independently valid charge and pressure observations remain available.
    let mut reset = artifact.clone();
    reset["after"]["samples"][0]["memory_caps"][0]["events"]["high"] = serde_json::json!(1);
    persist(&reset);
    let reset = verify("memory-cap-counter-reset");
    let reset_effect = &reset["resource_delta"]["memory_caps"][0];
    assert!(reset_effect["high_events_delta"].is_null());
    assert!(reset_effect["high_throttling_observed"].is_null());
    assert_eq!(
        reset_effect["memory_current_bytes"]["delta"],
        effect["memory_current_bytes"]["delta"]
    );
    assert_eq!(reset_effect["memory_pressure"], effect["memory_pressure"]);
    let reset_efficacy = efficacy("efficacy-memory-cap-counter-reset", 0);
    let reset_cap = &reset_efficacy["runs"][0]["memory_caps"][0];
    assert!(reset_cap["high_events_delta"].is_null());
    assert!(reset_cap["high_throttling_observed"].is_null());

    // Changed controller configuration cannot support a claim that the
    // reviewed cap was engaging, even if local high counters increased.
    let mut changed_high = artifact.clone();
    changed_high["after"]["samples"][1]["memory_caps"][0]["memory_high"] =
        serde_json::json!({"kind": "unlimited"});
    persist(&changed_high);
    let changed_high = verify("memory-cap-changed-controller");
    assert!(changed_high["resource_delta"]["memory_caps"][0]["high_throttling_observed"].is_null());

    for case in [
        "missing",
        "different_target",
        "different_cgroup",
        "different_clock_namespace",
    ] {
        let mut changed = artifact.clone();
        match case {
            "missing" => {
                for phase in ["before", "after"] {
                    for sample in changed[phase]["samples"].as_array_mut().unwrap() {
                        sample.as_object_mut().unwrap().remove("memory_caps");
                    }
                }
            }
            "different_target" => {
                changed["after"]["samples"][1]["memory_caps"][0]["target"]["uid"] =
                    serde_json::json!(1001);
            }
            "different_cgroup" => {
                changed["after"]["samples"][1]["memory_caps"][0]["scope"]["inode"] =
                    serde_json::json!(99);
            }
            "different_clock_namespace" => {
                changed["after"]["samples"][1]["memory_caps"][0]["time_namespace_inode"] =
                    serde_json::json!(99);
            }
            _ => unreachable!(),
        }
        persist(&changed);
        let changed = verify(&format!("memory-cap-{case}"));
        let report = &changed["resource_delta"];
        assert_eq!(
            report["comparable"], true,
            "independent host evidence survives: {changed}"
        );
        assert_eq!(
            report["available_memory_bytes"],
            delta["available_memory_bytes"]
        );
        let cap = &report["memory_caps"][0];
        assert!(cap["high_events_delta"].is_null(), "{case}: {cap}");
        assert!(cap["high_throttling_observed"].is_null(), "{case}: {cap}");
        assert!(
            !cap["unavailable"].as_array().unwrap().is_empty(),
            "{case}: {cap}"
        );
        let efficacy_changed = efficacy(&format!("efficacy-memory-cap-{case}"), 0);
        let efficacy_cap = &efficacy_changed["runs"][0]["memory_caps"][0];
        assert!(
            efficacy_cap["high_events_delta"].is_null(),
            "{case}: {efficacy_cap}"
        );
        assert!(
            efficacy_cap["high_throttling_observed"].is_null(),
            "{case}: {efficacy_cap}"
        );
        assert!(
            !efficacy_cap["unavailable"].as_array().unwrap().is_empty(),
            "{case}: {efficacy_cap}"
        );
    }

    persist(&artifact);
    let mut changed_plan = plan_bytes.clone();
    changed_plan.push(b'\n');
    fs::write(&plan_path, changed_plan).unwrap();
    let stale = verify("memory-cap-stale-plan-binding");
    assert!(stale["resource_delta"].is_null());
    assert!(stale["resource_runs"]["reports"]
        .as_array()
        .unwrap()
        .is_empty());
    assert!(stale["resource_runs"]["rejected"][0]["reason"]
        .as_str()
        .unwrap()
        .contains("complete canonical plan"));
    assert_eq!(fs::read(&artifact_path).unwrap(), recorded_bytes);
    let stale_efficacy = efficacy("efficacy-stale-plan-binding", 3);
    assert_eq!(stale_efficacy["coverage"]["accepted_runs"], 0);
    assert_eq!(stale_efficacy["coverage"]["rejected_artifacts"], 1);
    assert!(stale_efficacy["runs"].as_array().unwrap().is_empty());
    assert!(stale_efficacy["rejected"][0]["reason"]
        .as_str()
        .unwrap()
        .contains("complete canonical plan"));
    fs::write(&plan_path, &plan_bytes).unwrap();
    assert_eq!(
        verify("memory-cap-restored-plan-binding")["resource_delta"],
        *delta
    );
    assert_eq!(
        efficacy("efficacy-restored-plan-binding", 0)["runs"],
        reported["runs"]
    );

    fs::write(&artifact_path, b"{\"schema_version\":").unwrap();
    let corrupt = efficacy("efficacy-corrupt-resource-artifact", 3);
    assert_eq!(corrupt["coverage"]["accepted_runs"], 0);
    assert_eq!(corrupt["coverage"]["rejected_artifacts"], 1);
    assert!(corrupt["runs"].as_array().unwrap().is_empty());
    persist(&artifact);

    let mut foreign_plan: Value = serde_json::from_slice(&plan_bytes).unwrap();
    foreign_plan["host_id"] = serde_json::json!(format!("foreign-host-{}", uuid::Uuid::new_v4()));
    fs::write(
        &plan_path,
        serde_json::to_vec_pretty(&foreign_plan).unwrap(),
    )
    .unwrap();
    let (foreign_code, foreign) = recorded_efficacy_command(
        &data_dir,
        &config_dir,
        &session,
        "efficacy-foreign-plan-host",
    );
    assert_ne!(foreign_code, Some(0), "{foreign}");
    assert_eq!(foreign["status"], "unavailable");
    assert!(
        foreign["reason"].as_str().unwrap().contains("host"),
        "{foreign}"
    );
    fs::write(&plan_path, &plan_bytes).unwrap();

    fs::write(&journal_path, b"{\"action_id\":").unwrap();
    let (corrupt_journal_code, corrupt_journal) = recorded_efficacy_command(
        &data_dir,
        &config_dir,
        &session,
        "efficacy-corrupt-execution-journal",
    );
    assert_ne!(corrupt_journal_code, Some(0), "{corrupt_journal}");
    assert_eq!(corrupt_journal["status"], "unavailable");
    fs::write(&journal_path, &journal_bytes).unwrap();
    assert_eq!(
        efficacy("efficacy-restored-execution-journal", 0)["runs"],
        reported["runs"]
    );

    // An inspection must not race apply or undo while they own the common
    // evidence lock, even when the caller bypasses the optional global lock.
    {
        use std::os::fd::AsRawFd;
        let lock = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(data_dir.join(".execution-policy-lock"))
            .unwrap();
        // SAFETY: lock owns this fixture-only descriptor through the assertion.
        assert_eq!(
            unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            0
        );
        let (locked_code, locked) = recorded_efficacy_command(
            &data_dir,
            &config_dir,
            &session,
            "efficacy-while-execution-locked",
        );
        assert_ne!(locked_code, Some(0), "{locked}");
        assert_eq!(locked["status"], "unavailable");
        assert!(
            locked["error"].as_str().unwrap().contains("lock"),
            "{locked}"
        );
    }
    assert_eq!(
        efficacy("efficacy-after-execution-unlocked", 0)["runs"],
        reported["runs"]
    );
}

/// Replay constructed historical artifacts through the real read-only command.
/// The recorded target is absent; this never signals a process or reclaims disk.
#[cfg(target_os = "linux")]
#[test]
fn agent_efficacy_replays_saved_goal_censuses_disk_and_ports_read_only() {
    use pt_common::StartId;
    use pt_core::verify::goal_observation::GoalObservationArtifact;
    use pt_core::verify::relief::{capture_resource_observation, ResourceObservationArtifact};
    use pt_core::verify::resource_prediction::{
        ResourcePredictionSnapshot, RESOURCE_PREDICTION_SCHEMA_VERSION,
    };
    use sha2::Digest;

    let data_dir = TempDir::new().unwrap().keep();
    let config_dir = TempDir::new().unwrap().keep();
    write_test_policy(&config_dir);
    let current = capture_resource_observation();
    let boot = current.boot_id.as_deref().expect("Linux boot identity");
    let hz = current.clock_ticks_per_second.expect("kernel clock rate");
    let base_ns = current
        .monotonic_start_ns
        .expect("Linux boot clock")
        .checked_sub(10_000_000_000)
        .expect("fixture host has been up for ten seconds");
    let pid = i32::MAX as u32;
    assert!(!Path::new(&format!("/proc/{pid}")).exists());
    let target = ProcessIdentity::new(pid, StartId::from_linux(boot, 1, pid), 1000);
    let action = plan_action(Action::Kill, &target);
    let session = session_with_plan(&data_dir, action.clone());
    let handle = SessionStore::at_data_dir(&data_dir)
        .open(&SessionId::parse(&session).unwrap())
        .unwrap();
    let plan_path = handle.dir.join("decision/plan.json");
    let mut document: Value = serde_json::from_slice(&fs::read(&plan_path).unwrap()).unwrap();
    let planning_at = chrono::Utc::now() - chrono::Duration::seconds(12);
    let executed_at = chrono::Utc::now() - chrono::Duration::seconds(8);
    let mount = serde_json::json!({
        "boot_id": boot, "mount_namespace_device": 1, "mount_namespace_inode": 13,
        "mount_id": 3, "device_major": 8, "device_minor": 1, "filesystem_type": "ext4",
        "mount_root_sha256": "1".repeat(64), "mount_source_sha256": "2".repeat(64),
        "mount_options_sha256": "3".repeat(64),
    });
    let disk = |available: u64| {
        serde_json::json!({
            "identity": mount, "mount_point": "/recorded-fixture-filesystem",
            "total_bytes": 16384, "free_bytes": available, "available_bytes": available,
            "error": null, "deleted_allocated_bytes": 4096,
            "known_holder_count": 1, "ownership_complete": true,
        })
    };
    document["generated_at"] = serde_json::json!(planning_at);
    document["goal"] = serde_json::json!(
        "free 8 FDs AND free 1 processes AND free-disk 4KB on /recorded-fixture-filesystem AND release port 9000 AND release port 9001"
    );
    document["goal_summary"] =
        serde_json::json!({"resource_observations": {"disk": {"mount": disk(1000)}}});
    let predictions = serde_json::json!({
        "schema_version": RESOURCE_PREDICTION_SCHEMA_VERSION,
        "session_id": session, "plan_id": document["plan_id"], "generated_at": planning_at,
        "actions": [{
            "action_id": action.action_id, "action": "kill", "target": target,
            "memory": null, "cpu": null,
            "file_descriptors": {"count": 8, "observed_at_unix_ms": planning_at.timestamp_millis()},
            "disk": {"mount": mount, "allocated_bytes": 4096, "observed_at_unix_ms": planning_at.timestamp_millis()},
            "unavailable": [],
        }],
    });
    document["resource_predictions"] = predictions.clone();
    let plan_bytes = serde_json::to_vec_pretty(&document).unwrap();
    fs::write(&plan_path, &plan_bytes).unwrap();
    let plan: Plan = serde_json::from_slice(&plan_bytes).unwrap();
    serde_json::from_value::<ResourcePredictionSnapshot>(predictions.clone())
        .unwrap()
        .validate(&plan)
        .expect("valid original planning forecasts");
    let plan_sha256 = hex::encode(sha2::Sha256::digest(&plan_bytes));
    let run_id = uuid::Uuid::new_v4().to_string();
    let execution_clock = serde_json::json!({
        "boot_id": boot,
        "ticks": u64::try_from(u128::from(base_ns + 2_000_000_000) * u128::from(hz) / 1_000_000_000).unwrap(),
    });
    let outcome = serde_json::json!({
        "action_id": action.action_id, "pid": pid, "action": "kill", "target": target,
        "status": "success", "executed_at": executed_at, "execution_clock": execution_clock,
        "command": "recorded-goal-fixture-target", "parent_pid": 1, "resource_run_id": run_id,
    });
    let mut admission = outcome.clone();
    admission["status"] = serde_json::json!("execution_started");
    let action_dir = handle.dir.join("action");
    fs::create_dir_all(&action_dir).unwrap();
    fs::write(
        action_dir.join("outcomes.jsonl"),
        format!("{admission}\n{outcome}\n"),
    )
    .unwrap();
    let sample = |offset_ms: u64, after: bool| {
        let start = base_ns + offset_ms * 1_000_000;
        let mut sample = serde_json::to_value(&current).unwrap();
        sample["monotonic_start_ns"] = serde_json::json!(start);
        sample["monotonic_end_ns"] = serde_json::json!(start + 1_000_000);
        sample["pressure"]["sampled_at_ms"] =
            serde_json::json!(current.pressure.sampled_at_ms - 10_000 + offset_ms);
        sample["pressure"]["meminfo"]["total"] = serde_json::json!(512 * 1024 * 1024u64);
        sample["pressure"]["meminfo"]["available"] = serde_json::json!(if after {
            80 * 1024 * 1024u64
        } else {
            64 * 1024 * 1024u64
        });
        sample["processes"] = serde_json::json!([]);
        sample["memory_caps"] = serde_json::json!([]);
        sample
    };
    let artifact = serde_json::json!({
        "schema_version": 1, "session_id": session, "plan_id": plan.plan_id,
        "plan_sha256": plan_sha256, "run_id": run_id, "resource_predictions": predictions,
        "actions": [{
            "action_id": action.action_id, "action": "kill", "target": target,
            "status": "success", "executed_at": executed_at, "execution_clock": execution_clock,
        }],
        "before": {"requested_duration_ms": 1000, "sample_interval_ms": 1000, "samples": [sample(100, false), sample(1101, false)]},
        "after": {"requested_duration_ms": 1000, "sample_interval_ms": 1000, "samples": [sample(3000, true), sample(4001, true)]},
    });
    serde_json::from_value::<ResourceObservationArtifact>(artifact.clone()).unwrap();
    fs::write(
        action_dir.join(format!("resource_delta-{run_id}.json")),
        serde_json::to_vec_pretty(&artifact).unwrap(),
    )
    .unwrap();
    let snapshot = |after: bool| {
        serde_json::json!({
            "clock": {
                "boot_id": boot,
                "monotonic_start_ns": base_ns + if after { 5_000_000_000 } else { 0 },
                "monotonic_end_ns": base_ns + if after { 5_001_000_000 } else { 1_000_000 },
            },
            "process_scope": {
                "pid_namespace": {"device": 1, "inode": 12},
                "mount_namespace": {"device": 1, "inode": 13},
                "procfs": {"device": 2, "inode": 14}, "effective_uid": 1000, "include_kernel_threads": false,
            },
            "process_count": if after { 7 } else { 8 }, "total_fds": if after { 92 } else { 100 },
            "network_namespace": {"device": 1, "inode": 15}, "ports_complete": true,
            "ports": [{"port": 9000, "occupied": !after}, {"port": 9001, "occupied": false}],
            "disk_space": disk(if after { 5096 } else { 1000 }),
        })
    };
    let goals = serde_json::json!({
        "schema_version": 1, "session_id": session, "plan_id": plan.plan_id,
        "plan_sha256": plan_sha256, "run_id": run_id, "action_ids": [action.action_id],
        "before": snapshot(false), "after": snapshot(true),
    });
    let goal_path = action_dir.join(format!("goal_observations-{run_id}.json"));
    let persist_goals = |goals: &Value| {
        serde_json::from_value::<GoalObservationArtifact>(goals.clone())
            .expect("real saved goal schema");
        fs::write(&goal_path, serde_json::to_vec_pretty(goals).unwrap()).unwrap();
    };
    let efficacy = |step: &str, expected_code: i32| {
        let (code, document) = recorded_efficacy_command(&data_dir, &config_dir, &session, step);
        assert_eq!(code, Some(expected_code), "{document}");
        assert_eq!(document["read_only"], true);
        document
    };
    let missing = efficacy("efficacy-requested-goals-missing", 3);
    assert_eq!(missing["coverage"]["accepted_runs"], 1);
    assert_eq!(missing["goal_coverage"]["accepted_runs"], 0);
    assert_eq!(missing["goal_coverage"]["missing_runs"], 1);
    persist_goals(&goals);
    let reported = efficacy("efficacy-saved-goal-observations", 0);
    assert_eq!(reported["goal_coverage"]["accepted_runs"], 1);
    assert_eq!(reported["goal_coverage"]["missing_runs"], 0);
    let row = |document: &Value, name: &str| {
        document["runs"][0]["resources"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["resource"] == name)
            .unwrap()
            .clone()
    };
    for (name, expected) in [
        ("file_descriptors", 8.0),
        ("process_count", 1.0),
        ("disk", 4096.0),
    ] {
        let resource = row(&reported, name);
        assert_eq!(resource["predicted"].as_f64(), Some(expected));
        assert_eq!(resource["observed"].as_f64(), Some(expected));
        assert_eq!(resource["observed_to_predicted_ratio"].as_f64(), Some(1.0));
        assert_eq!(resource["comparable"], true);
    }
    assert_eq!(reported["runs"][0]["ports"][0]["became_available"], true);
    assert_eq!(reported["runs"][0]["ports"][1]["became_available"], false);

    let mut partial = goals.clone();
    partial["after"]["total_fds"] = serde_json::json!(108);
    partial["after"]["process_count"] = serde_json::json!(9);
    partial["after"]["disk_space"]["available_bytes"] = serde_json::json!(500);
    partial["after"]["ports_complete"] = serde_json::json!(false);
    persist_goals(&partial);
    let worsened = efficacy("efficacy-signed-goal-changes-partial-ports", 0);
    for (name, expected) in [
        ("file_descriptors", -8.0),
        ("process_count", -1.0),
        ("disk", -500.0),
    ] {
        assert_eq!(row(&worsened, name)["observed"].as_f64(), Some(expected));
    }
    assert!(worsened["runs"][0]["ports"][0]["after_occupied"].is_null());
    assert!(worsened["runs"][0]["ports"][0]["became_available"].is_null());

    let mut foreign = goals.clone();
    foreign["plan_sha256"] = serde_json::json!("a".repeat(64));
    persist_goals(&foreign);
    let rejected = efficacy("efficacy-rejected-goal-plan-binding", 3);
    assert_eq!(rejected["coverage"]["accepted_runs"], 1);
    assert_eq!(rejected["goal_coverage"]["accepted_runs"], 0);
    assert_eq!(rejected["goal_coverage"]["rejected_artifacts"], 1);
    assert_eq!(rejected["goal_rejected"].as_array().unwrap().len(), 1);
    assert!(row(&rejected, "file_descriptors")["observed"].is_null());
    assert_eq!(
        row(&rejected, "memory")["observed"],
        row(&reported, "memory")["observed"]
    );
    persist_goals(&goals);
    assert_eq!(
        efficacy("efficacy-goal-history-restored", 0)["runs"],
        reported["runs"]
    );
}

/// First letter of the process state from ps ('T' = stopped).
fn state_of(pid: u32) -> Option<char> {
    let out = ProcessCommand::new("ps")
        .args(["-o", "stat=", "-p", &pid.to_string()])
        .output()
        .ok()?;
    String::from_utf8_lossy(&out.stdout).trim().chars().next()
}

#[cfg(target_os = "linux")]
#[test]
fn agent_apply_checkpoints_outcomes_and_stops_on_persistence_failure() {
    use std::os::unix::{ffi::OsStrExt, fs::symlink};

    for failure in [
        "none", "flush", "sync", "refusal", "hardlink", "fifo", "partial",
    ] {
        let data_dir = TempDir::new().unwrap().keep();
        let config_dir = TempDir::new().unwrap().keep();
        write_test_policy(&config_dir);
        let first = ForeignTarget::spawn("sleep 371");
        let later = ForeignTarget::spawn("sleep 372");
        let first_identity = live_identity(first.pid);
        let later_identity = live_identity(later.pid);
        let mut first_action = plan_action(Action::Pause, &first_identity);
        first_action.action_id = "checkpoint-first".to_string();
        first_action.blocked = failure == "refusal";
        let mut later_action = plan_action(Action::Pause, &later_identity);
        later_action.action_id = "checkpoint-later".to_string();
        let session = session_with_actions(&data_dir, vec![first_action, later_action]);
        let handle = SessionStore::at_data_dir(&data_dir)
            .open(&SessionId::parse(&session).unwrap())
            .unwrap();
        let journal = handle.dir.join("action/outcomes.jsonl");
        let outside = data_dir.join("outside.jsonl");
        let sentinel = b"{\"untouched\":true}\n";
        let manifest_before = fs::read(handle.dir.join("manifest.json")).unwrap();
        match failure {
            "flush" => symlink("/dev/full", &journal).unwrap(),
            "sync" => symlink("/dev/null", &journal).unwrap(),
            "refusal" => fs::create_dir(&journal).unwrap(),
            "hardlink" => {
                fs::write(&outside, sentinel).unwrap();
                fs::hard_link(&outside, &journal).unwrap();
            }
            "fifo" => {
                let name = std::ffi::CString::new(journal.as_os_str().as_bytes()).unwrap();
                // SAFETY: this is a new FIFO in the owned test session.
                assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
            }
            "partial" => fs::write(&journal, b"{\"action_id\":").unwrap(),
            _ => {}
        }
        let targets = format!(
            "{}:{},{}:{}",
            first.pid, first_identity.start_id.0, later.pid, later_identity.start_id.0
        );
        let args = [
            "--format",
            "json",
            "agent",
            "apply",
            "--session",
            &session,
            "--targets",
            &targets,
            "--yes",
            "--settle",
            "0",
        ];
        let started = std::time::Instant::now();
        let output = cargo_bin_cmd!("pt-core")
            .timeout(Duration::from_secs(120))
            .env("PT_SKIP_GLOBAL_LOCK", "1")
            .env("PROCESS_TRIAGE_DATA", &data_dir)
            .env("PROCESS_TRIAGE_CONFIG", &config_dir)
            .env("PROCESS_TRIAGE_RETENTION", "off")
            .args(args)
            .output()
            .unwrap();
        fs::write(data_dir.join("checkpoint.stdout.json"), &output.stdout).unwrap();
        fs::write(data_dir.join("checkpoint.stderr.jsonl"), &output.stderr).unwrap();
        fs::write(
            data_dir.join("checkpoint.step.jsonl"),
            format!(
                "{}\n",
                serde_json::json!({
                    "case": failure, "command": "pt-core", "args": args,
                    "exit_code": output.status.code(), "elapsed_ms": started.elapsed().as_millis(),
                })
            ),
        )
        .unwrap();
        let document: Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
            panic!(
                "{failure}: {error}; stderr={}",
                String::from_utf8_lossy(&output.stderr)
            )
        });
        assert_eq!(document["summary"]["selected"], 2, "{document}");
        let outcomes = document["outcomes"].as_array().unwrap();
        assert!(first.alive());
        assert!(later.alive());
        if failure == "none" {
            assert_eq!(outcomes.len(), 2, "admissions are not response outcomes");
            assert!(outcomes
                .iter()
                .all(|outcome| outcome["status"] == "success"));
            assert_eq!(outcomes[0]["action_id"], "checkpoint-first", "{document}");
            assert_eq!(output.status.code(), Some(2), "{document}");
            assert_eq!(document["summary"]["attempted"], 2);
            assert_eq!(document["summary"]["not_attempted"], 0);
            assert!(document["persistence_error"].is_null());
            assert_eq!(state_of(first.pid), Some('T'));
            assert_eq!(state_of(later.pid), Some('T'));
            let saved =
                pt_core::verify::parse_action_outcomes(&fs::read_to_string(&journal).unwrap())
                    .unwrap();
            assert_eq!(
                saved.len(),
                4,
                "each action needs one admission and one terminal checkpoint"
            );
            for (pair, action_id) in saved
                .as_chunks::<2>()
                .0
                .iter()
                .zip(["checkpoint-first", "checkpoint-later"])
            {
                assert_execution_pair(&pair[0], &pair[1]);
                assert_eq!(pair[0].action_id, action_id);
                assert_eq!(pair[1].status, "success");
                assert_eq!(pair[1].action, Some(Action::Pause));
            }
        } else {
            assert_eq!(output.status.code(), Some(21), "{document}");
            assert!(
                outcomes.is_empty(),
                "no action may precede journal preflight: {document}"
            );
            assert_eq!(document["summary"]["attempted"], 0);
            assert_eq!(document["summary"]["not_attempted"], 2);
            assert_eq!(document["summary"]["succeeded"], 0);
            assert_ne!(state_of(first.pid), Some('T'), "first target was mutated");
            assert_ne!(state_of(later.pid), Some('T'), "later target was mutated");
            let error = document["persistence_error"].as_str().unwrap();
            if failure == "partial" {
                assert!(error.contains("incomplete final record"), "{error}");
            } else {
                assert!(error.contains("read action outcomes"), "{error}");
            }
            assert_eq!(
                fs::read(handle.dir.join("manifest.json")).unwrap(),
                manifest_before,
                "journal refusal must not begin execution or rewrite session state",
            );
            if failure == "hardlink" {
                assert_eq!(fs::read(&outside).unwrap(), sentinel);
            }
            if failure == "partial" {
                assert_eq!(fs::read(&journal).unwrap(), b"{\"action_id\":");
            } else {
                // Both readers run before ordinary append preflight. A FIFO
                // must be rejected here too, never waited on as a text file.
                for command in ["resume", "verify"] {
                    let mut reader = cargo_bin_cmd!("pt-core");
                    reader
                        .timeout(Duration::from_secs(30))
                        .env("PT_SKIP_GLOBAL_LOCK", "1")
                        .env("PROCESS_TRIAGE_DATA", &data_dir)
                        .env("PROCESS_TRIAGE_CONFIG", &config_dir)
                        .env("PROCESS_TRIAGE_RETENTION", "off")
                        .args(["--format", "json", "agent"]);
                    if command == "resume" {
                        reader.args(["apply", "--session", &session, "--resume", "--yes"]);
                    } else {
                        reader.args(["verify", "--session", &session]);
                    }
                    let refused = reader.output().unwrap();
                    assert_eq!(
                        refused.status.code(),
                        Some(21),
                        "{failure}/{command}: {refused:?}"
                    );
                    assert_ne!(state_of(first.pid), Some('T'));
                    assert_ne!(state_of(later.pid), Some('T'));
                }
            }
        }
    }
}

#[test]
fn agent_apply_keep_does_not_admit_or_poison_execution_history() {
    let data_dir = TempDir::new().unwrap().keep();
    let config_dir = TempDir::new().unwrap().keep();
    write_test_policy(&config_dir);
    let victim = ForeignTarget::spawn("sleep 375");
    let identity = live_identity(victim.pid);
    let target = format!("{}:{}", victim.pid, identity.start_id.0);
    let nice_before = nice_of(victim.pid).unwrap();
    let session = session_with_plan(&data_dir, plan_action(Action::Keep, &identity));
    let handle = SessionStore::at_data_dir(&data_dir)
        .open(&SessionId::parse(&session).unwrap())
        .unwrap();
    let journal = handle.dir.join("action/outcomes.jsonl");

    for resume in [false, true] {
        let mut args = vec![
            "--format",
            "json",
            "agent",
            "apply",
            "--session",
            &session,
            "--targets",
            &target,
            "--yes",
            "--settle",
            "0",
        ];
        if resume {
            args.push("--resume");
        }
        let (code, result) = recorded_action_command(
            &data_dir,
            &config_dir,
            &session,
            &format!("keep-resume-{resume}"),
            &args,
        );
        assert_eq!(
            code,
            Some(pt_core::exit_codes::ExitCode::ActionsOk.as_i32()),
            "{result}"
        );
        assert_eq!(result["outcomes"].as_array().unwrap().len(), 1);
        assert_eq!(result["outcomes"][0]["status"], "success");
        assert_eq!(result["outcomes"][0]["action"], "keep");
        let saved =
            pt_core::verify::parse_action_outcomes(&fs::read_to_string(&journal).unwrap()).unwrap();
        assert_eq!(saved.len(), if resume { 2 } else { 1 });
        assert!(
            saved
                .iter()
                .all(|record| record.status == "success" && record.action == Some(Action::Keep)),
            "{saved:?}"
        );
        assert!(victim.alive());
        assert_eq!(live_identity(victim.pid), identity);
        assert_ne!(state_of(victim.pid), Some('T'));
        assert_eq!(nice_of(victim.pid).unwrap(), nice_before);
    }

    let before_verify = fs::read(&journal).unwrap();
    let (code, verified) = recorded_action_command(
        &data_dir,
        &config_dir,
        &session,
        "keep-verify",
        &["--format", "json", "agent", "verify", "--session", &session],
    );
    assert_eq!(
        code,
        Some(pt_core::exit_codes::ExitCode::Clean.as_i32()),
        "{verified}"
    );
    assert!(verified["action_outcomes"].as_array().unwrap().is_empty());
    assert_eq!(fs::read(&journal).unwrap(), before_verify);
    assert!(victim.alive());
    assert_eq!(live_identity(victim.pid), identity);
    assert_ne!(state_of(victim.pid), Some('T'));
    assert_eq!(nice_of(victim.pid).unwrap(), nice_before);
}

#[cfg(target_os = "linux")]
#[test]
fn agent_apply_interruption_preserves_admissions_and_refuses_uncertain_replay() {
    use std::process::Stdio;

    struct OwnedApply(Child);
    impl Drop for OwnedApply {
        fn drop(&mut self) {
            if matches!(self.0.try_wait(), Ok(None)) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
    }

    let data_dir = TempDir::new().unwrap().keep();
    let config_dir = TempDir::new().unwrap().keep();
    write_test_policy(&config_dir);
    let policy_path = config_dir.join("policy.json");
    let mut policy: Policy = serde_json::from_slice(&fs::read(&policy_path).unwrap()).unwrap();
    policy.data_loss_gates.block_if_recent_io_seconds = Some(1);
    fs::write(&policy_path, serde_json::to_vec_pretty(&policy).unwrap()).unwrap();
    let ready = data_dir.join("target.ready");
    let term_received = data_dir.join("target.term");
    let script = data_dir.join("owned-term-observer.py");
    fs::write(
        &script,
        r#"import signal, sys, time
from pathlib import Path
def observe_term(*unused):
    Path(sys.argv[2]).write_text("TERM")
signal.signal(signal.SIGTERM, observe_term)
Path(sys.argv[1]).write_text("READY")
while True:
    time.sleep(1)
"#,
    )
    .unwrap();
    let shell_quote = |path: &Path| format!("'{}'", path.to_string_lossy().replace('\'', "'\\''"));
    let first = ForeignTarget::spawn("sleep 373");
    let later = ForeignTarget::spawn(&format!(
        "python3 {} {} {}",
        shell_quote(&script),
        shell_quote(&ready),
        shell_quote(&term_received),
    ));
    let readiness = std::time::Instant::now();
    while !ready.exists() {
        assert!(
            readiness.elapsed() < Duration::from_secs(10),
            "owned target did not initialize"
        );
        assert!(later.alive(), "owned target exited before readiness");
        std::thread::sleep(Duration::from_millis(10));
    }
    let first_identity = live_identity(first.pid);
    let later_identity = live_identity(later.pid);
    let mut first_action = plan_action(Action::Pause, &first_identity);
    first_action.action_id = "checkpoint-completed".to_string();
    let mut later_action = plan_action(Action::Kill, &later_identity);
    later_action.action_id = "checkpoint-interrupted".to_string();
    let session = session_with_actions(&data_dir, vec![first_action, later_action]);
    let handle = SessionStore::at_data_dir(&data_dir)
        .open(&SessionId::parse(&session).unwrap())
        .unwrap();
    let targets = format!(
        "{}:{},{}:{}",
        first.pid, first_identity.start_id.0, later.pid, later_identity.start_id.0,
    );
    let args = [
        "--format",
        "json",
        "agent",
        "apply",
        "--session",
        &session,
        "--targets",
        &targets,
        "--yes",
        "--settle",
        "0",
    ];
    let stderr_path = data_dir.join("interrupted.stderr.jsonl");
    let started = std::time::Instant::now();
    let mut applying = OwnedApply(
        ProcessCommand::new(assert_cmd::cargo::cargo_bin!("pt-core"))
            .env("PT_SKIP_GLOBAL_LOCK", "1")
            .env("PROCESS_TRIAGE_DATA", &data_dir)
            .env("PROCESS_TRIAGE_CONFIG", &config_dir)
            .env("PROCESS_TRIAGE_RETENTION", "off")
            .args(args)
            .stdin(Stdio::null())
            .stdout(fs::File::create(data_dir.join("interrupted.stdout.json")).unwrap())
            .stderr(fs::File::create(&stderr_path).unwrap())
            .spawn()
            .unwrap(),
    );
    // The target's marker proves the second owned action has reached the kernel
    // and is waiting through its SIGTERM grace period. The first action's result
    // and the second action's admission must already be durable at this point.
    while !term_received.exists() {
        assert!(
            applying.0.try_wait().unwrap().is_none(),
            "apply exited before later action: {}",
            fs::read_to_string(&stderr_path).unwrap()
        );
        assert!(
            started.elapsed() < Duration::from_secs(90),
            "apply never reached the later action: {}",
            fs::read_to_string(&stderr_path).unwrap()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    applying
        .0
        .kill()
        .expect("interrupt only the owned apply child");
    let interrupted = applying.0.wait().unwrap();
    fs::write(
        data_dir.join("interrupted.step.jsonl"),
        format!(
            "{}\n",
            serde_json::json!({
                "command": "pt-core", "args": args, "status": interrupted.to_string(),
                "elapsed_ms": started.elapsed().as_millis(),
            })
        ),
    )
    .unwrap();
    assert!(!interrupted.success());
    assert_eq!(state_of(first.pid), Some('T'));
    assert!(
        later.alive(),
        "interruption must precede SIGKILL escalation"
    );
    let journal_path = handle.dir.join("action/outcomes.jsonl");
    let checkpoint =
        fs::read(&journal_path).expect("completed predecessor checkpoint survives interruption");
    fs::write(data_dir.join("interrupted.checkpoint.jsonl"), &checkpoint).unwrap();
    let saved =
        pt_core::verify::parse_action_outcomes(std::str::from_utf8(&checkpoint).unwrap()).unwrap();
    assert_eq!(saved.len(), 3, "two admissions and one completed result");
    assert_execution_pair(&saved[0], &saved[1]);
    assert_eq!(saved[0].action_id, "checkpoint-completed");
    assert_eq!(saved[1].status, "success");
    assert_eq!(saved[1].action, Some(Action::Pause));
    assert!(saved[1].target.as_ref().unwrap().matches(&first_identity));
    assert_eq!(saved[2].action_id, "checkpoint-interrupted");
    assert_eq!(saved[2].status, "execution_started");
    assert_eq!(saved[2].action, Some(Action::Kill));
    assert!(saved[2].target.as_ref().unwrap().matches(&later_identity));
    assert!(saved[2].executed_at.is_some());
    assert!(saved[2]
        .execution_clock
        .as_ref()
        .is_some_and(|clock| !clock.boot_id.is_empty() && clock.ticks > 0));
    assert_eq!(
        handle.read_manifest().unwrap().state,
        pt_core::session::SessionState::Executing
    );

    // No selection may hide an unresolved admission, even if it contains only
    // the completed predecessor or omits --resume. Refusal preserves evidence
    // and accounting without sending another signal to either owned target.
    let manifest_before = fs::read(handle.dir.join("manifest.json")).unwrap();
    let budget_before = fs::read(data_dir.join("rate_limit.json")).ok();
    let first_target = format!("{}:{}", first.pid, first_identity.start_id.0);
    for (selection, target) in [
        ("all", targets.as_str()),
        ("completed", first_target.as_str()),
    ] {
        for resume in [false, true] {
            let mut replay_args = vec![
                "--format",
                "json",
                "agent",
                "apply",
                "--session",
                &session,
                "--targets",
                target,
                "--yes",
                "--settle",
                "0",
            ];
            if resume {
                replay_args.push("--resume");
            }
            let (code, refused) = recorded_action_command(
                &data_dir,
                &config_dir,
                &session,
                &format!("interrupted-{selection}-resume-{resume}"),
                &replay_args,
            );
            assert_eq!(
                code,
                Some(pt_core::exit_codes::ExitCode::PolicyBlocked.as_i32()),
                "{refused}",
            );
            assert_eq!(refused["error"], "incomplete_execution", "{refused}");
            assert_eq!(refused["status"], "blocked");
            assert_eq!(refused["summary"]["attempted"], 0);
            assert!(refused["outcomes"].as_array().unwrap().is_empty());
            assert!(refused["message"]
                .as_str()
                .unwrap()
                .contains("checkpoint-interrupted"));
            assert_eq!(fs::read(&journal_path).unwrap(), checkpoint);
            assert_eq!(
                fs::read(handle.dir.join("manifest.json")).unwrap(),
                manifest_before
            );
            assert_eq!(
                fs::read(data_dir.join("rate_limit.json")).ok(),
                budget_before
            );
            assert_eq!(state_of(first.pid), Some('T'));
            assert!(later.alive());
            assert_eq!(live_identity(later.pid), later_identity);
        }
    }

    let (code, verified) = recorded_action_command(
        &data_dir,
        &config_dir,
        &session,
        "interrupted-verify",
        &[
            "--format",
            "json",
            "agent",
            "verify",
            "--session",
            &session,
            "--check-respawn",
        ],
    );
    assert_eq!(
        code,
        Some(pt_core::exit_codes::ExitCode::PartialFail.as_i32()),
        "{verified}"
    );
    let outcomes = verified["action_outcomes"].as_array().unwrap();
    assert_eq!(outcomes.len(), 2);
    let completed = outcomes
        .iter()
        .find(|outcome| outcome["action_id"] == "checkpoint-completed")
        .unwrap();
    assert_eq!(completed["outcome"], "confirmed_stopped", "{verified}");
    assert_eq!(completed["verified"], true);
    let uncertain = outcomes
        .iter()
        .find(|outcome| outcome["action_id"] == "checkpoint-interrupted")
        .unwrap();
    assert_eq!(uncertain["outcome"], "execution_uncertain", "{verified}");
    assert_eq!(uncertain["actual"], "terminal_outcome_missing");
    assert!(uncertain["verified"].is_null());
    assert!(uncertain["time_to_death_ms"].is_null());
    assert!(uncertain["expected_resources_freed"].is_null());
    assert!(uncertain["respawn_detected"].is_null());
    assert!(verified["resource_summary"].is_null());
    assert!(verified["resource_delta"].is_null());
    assert!(verified["resource_runs"]["reports"]
        .as_array()
        .unwrap()
        .is_empty());
    assert_eq!(verified["follow_up_needed"], true);
    assert_eq!(
        fs::read(&journal_path).unwrap(),
        checkpoint,
        "verification must not rewrite an uncertain attempt as a terminal result",
    );
    assert_eq!(
        fs::read(data_dir.join("rate_limit.json")).ok(),
        budget_before
    );
    assert_eq!(state_of(first.pid), Some('T'));
    assert!(later.alive());
}

#[cfg(target_os = "linux")]
#[test]
fn agent_apply_refuses_missing_or_empty_journals_after_execution_begins() {
    use pt_core::session::SessionState;

    let config_dir = TempDir::new().unwrap().keep();
    write_test_policy(&config_dir);
    let victim = ForeignTarget::spawn("sleep 374");
    let identity = live_identity(victim.pid);
    let target = format!("{}:{}", victim.pid, identity.start_id.0);

    for historical in [false, true] {
        for (case, content) in [
            ("missing", None),
            ("empty", Some("")),
            ("blank", Some(" \n\t\n")),
        ] {
            let data_dir = TempDir::new().unwrap().keep();
            let session = session_with_plan(&data_dir, plan_action(Action::Pause, &identity));
            let handle = SessionStore::at_data_dir(&data_dir)
                .open(&SessionId::parse(&session).unwrap())
                .unwrap();
            handle.update_state(SessionState::Executing).unwrap();
            if historical {
                handle.update_state(SessionState::Completed).unwrap();
            }
            let journal_path = handle.dir.join("action/outcomes.jsonl");
            if let Some(content) = content {
                fs::write(&journal_path, content).unwrap();
            }
            let journal_before = fs::read(&journal_path).ok();
            let manifest_before = fs::read(handle.dir.join("manifest.json")).unwrap();
            let budget_before = fs::read(data_dir.join("rate_limit.json")).ok();
            for resume in [false, true] {
                let mut args = vec![
                    "--format",
                    "json",
                    "agent",
                    "apply",
                    "--session",
                    &session,
                    "--targets",
                    &target,
                    "--yes",
                    "--settle",
                    "0",
                ];
                if resume {
                    args.push("--resume");
                }
                let (code, refused) = recorded_action_command(
                    &data_dir,
                    &config_dir,
                    &session,
                    &format!("{case}-historical-{historical}-resume-{resume}"),
                    &args,
                );
                assert_eq!(
                    code,
                    Some(pt_core::exit_codes::ExitCode::PolicyBlocked.as_i32()),
                    "{refused}",
                );
                assert_eq!(refused["error"], "incomplete_execution", "{refused}");
                assert_eq!(refused["summary"]["attempted"], 0);
                assert!(refused["outcomes"].as_array().unwrap().is_empty());
                assert!(refused["message"]
                    .as_str()
                    .unwrap()
                    .contains("history is missing or empty"));
                assert_eq!(fs::read(&journal_path).ok(), journal_before);
                assert_eq!(
                    fs::read(handle.dir.join("manifest.json")).unwrap(),
                    manifest_before
                );
                assert_eq!(
                    fs::read(data_dir.join("rate_limit.json")).ok(),
                    budget_before
                );
                assert!(victim.alive());
                assert_ne!(state_of(victim.pid), Some('T'));
                assert_eq!(live_identity(victim.pid), identity);
            }
        }
    }
}

#[test]
fn agent_apply_pauses_resumes_and_refuses_stale_or_protected_targets() {
    let data_dir = TempDir::new().expect("data dir").keep();
    let config_dir = TempDir::new().expect("config dir").keep();
    write_test_policy(&config_dir);

    let victim = ForeignTarget::spawn("sleep 301");
    let pid = victim.pid;
    let identity = live_identity(pid);
    let target = format!("{}:{}", pid, identity.start_id.0);

    // Pause (SIGSTOP) then resume (SIGCONT), each checked on the live process.
    let s = session_with_plan(&data_dir, plan_action(Action::Pause, &identity));
    let (status, json) = apply(&data_dir, &config_dir, &s, &target);
    assert_eq!(status, "success", "pause outcome: {json}");
    assert_eq!(json["outcomes"][0]["signal_path"], SIGNAL_PATH, "{json}");
    assert_eq!(json["outcomes"][0]["action"], "pause", "{json}");
    assert_eq!(state_of(pid), Some('T'), "child should be stopped");

    let handle = SessionStore::at_data_dir(&data_dir)
        .open(&SessionId::parse(&s).unwrap())
        .unwrap();
    let plan_path = handle.dir.join("decision/plan.json");
    let outcomes_path = handle.dir.join("action/outcomes.jsonl");
    let budget_path = data_dir.join("rate_limit.json");
    let original_plan = fs::read(&plan_path).unwrap();
    let original_outcomes = fs::read(&outcomes_path).unwrap();
    let original_budget = fs::read(&budget_path).ok();
    let plan: Plan = serde_json::from_slice(&original_plan).unwrap();
    let saved =
        pt_core::verify::parse_action_outcomes(std::str::from_utf8(&original_outcomes).unwrap())
            .unwrap();
    let success = saved
        .iter()
        .find(|outcome| outcome.status == "success")
        .expect("actual SIGSTOP saved its successful execution");
    assert_eq!(success.action_id, plan.actions[0].action_id);
    assert_eq!(success.action, Some(Action::Pause));
    assert!(success.target.as_ref().unwrap().matches(&identity));

    let log_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/test-logs/e2e/agent_apply")
        .join(&s)
        .join("resume-action-kind");
    fs::create_dir_all(&log_dir).unwrap();
    fs::write(log_dir.join("original-plan.json"), &original_plan).unwrap();
    fs::write(log_dir.join("original-outcomes.jsonl"), &original_outcomes).unwrap();
    fs::write(
        log_dir.join("owned-identity.json"),
        serde_json::to_vec_pretty(&identity).unwrap(),
    )
    .unwrap();
    if let Some(budget) = &original_budget {
        fs::write(log_dir.join("original-budget.json"), budget).unwrap();
    }
    let resume_args = apply_fixture_args(&[
        "--format",
        "json",
        "agent",
        "apply",
        "--session",
        &s,
        "--resume",
        "--yes",
        "--recommended",
    ]);
    let resume = |index: usize| {
        let started = std::time::Instant::now();
        let output = cargo_bin_cmd!("pt-core")
            .timeout(Duration::from_secs(30))
            .env("PT_SKIP_GLOBAL_LOCK", "1")
            .env("PROCESS_TRIAGE_DATA", &data_dir)
            .env("PROCESS_TRIAGE_CONFIG", &config_dir)
            .env("PROCESS_TRIAGE_RETENTION", "off")
            .args(&resume_args)
            .output()
            .expect("run actual resume");
        fs::write(log_dir.join(format!("{index}.stdout.json")), &output.stdout).unwrap();
        fs::write(
            log_dir.join(format!("{index}.stderr.jsonl")),
            &output.stderr,
        )
        .unwrap();
        let record = serde_json::json!({
            "command": "pt-core", "args": resume_args, "exit_code": output.status.code(),
            "elapsed_ms": started.elapsed().as_millis(), "session_id": s,
            "stdout_sha256": pt_bundle::FileEntry::compute_checksum(&output.stdout),
            "stderr_sha256": pt_bundle::FileEntry::compute_checksum(&output.stderr),
            "plan_sha256": pt_bundle::FileEntry::compute_checksum(&fs::read(&plan_path).unwrap()),
            "outcomes_sha256": pt_bundle::FileEntry::compute_checksum(&fs::read(&outcomes_path).unwrap()),
            "budget_sha256": fs::read(&budget_path).ok().map(|bytes| pt_bundle::FileEntry::compute_checksum(&bytes)),
        });
        fs::write(
            log_dir.join(format!("{index}.step.jsonl")),
            format!("{record}\n"),
        )
        .unwrap();
        eprintln!("{record}");
        output
    };
    let unchanged = || {
        assert_eq!(fs::read(&outcomes_path).unwrap(), original_outcomes);
        assert_eq!(fs::read(&budget_path).ok(), original_budget);
        assert!(victim.alive());
        assert!(live_identity(pid).matches(&identity));
        assert_eq!(
            state_of(pid),
            Some('T'),
            "original owned child stays stopped"
        );
    };
    let resumed = resume(0);
    assert_eq!(
        resumed.status.code(),
        Some(pt_core::exit_codes::ExitCode::Clean.as_i32())
    );
    let result: Value = serde_json::from_slice(&resumed.stdout).unwrap();
    assert_eq!(result["note"], "nothing_to_do");
    assert_eq!(result["summary"]["attempted"], 0);
    assert!(result["outcomes"].as_array().unwrap().is_empty());
    unchanged();

    // Change only the action kind. ID, target, prechecks and all evidence stay identical.
    let mut altered = plan.clone();
    altered.actions[0].action = Action::Kill;
    let altered_bytes = serde_json::to_vec_pretty(&altered).unwrap();
    fs::write(log_dir.join("tampered-plan.json"), &altered_bytes).unwrap();
    fs::write(&plan_path, &altered_bytes).unwrap();
    let refused = resume(1);
    assert_eq!(
        refused.status.code(),
        Some(pt_core::exit_codes::ExitCode::PolicyBlocked.as_i32())
    );
    let diagnostic = String::from_utf8_lossy(&refused.stderr);
    assert!(diagnostic.contains("action kind"), "{refused:?}");
    unchanged();

    fs::write(&plan_path, &original_plan).unwrap();
    assert_eq!(fs::read(&plan_path).unwrap(), original_plan);
    let restored = resume(2);
    assert_eq!(
        restored.status.code(),
        Some(pt_core::exit_codes::ExitCode::Clean.as_i32())
    );
    let restored_result: Value = serde_json::from_slice(&restored.stdout).unwrap();
    assert_eq!(restored_result["note"], "nothing_to_do");
    unchanged();

    let resume_session = session_with_plan(&data_dir, plan_action(Action::Resume, &identity));
    #[cfg(target_os = "linux")]
    {
        use pt_core::action::{ActionRunner, SignalActionRunner};

        let (status, refused) = apply(&data_dir, &config_dir, &resume_session, &target);
        assert_eq!(
            status, "failed",
            "active pause must retain its undo owner: {refused}"
        );
        assert!(
            refused.to_string().contains("unresolved durable owner"),
            "{refused}"
        );
        assert_eq!(state_of(pid), Some('T'));
        let (code, restored) = recorded_action_command(
            &data_dir,
            &config_dir,
            &s,
            "pause-undo-before-explicit-resume",
            &[
                "--format",
                "json",
                "agent",
                "undo",
                "--session",
                &s,
                "--action-id",
                &plan.actions[0].action_id,
                "--confirm",
            ],
        );
        assert_eq!(
            code,
            Some(pt_core::exit_codes::ExitCode::ActionsOk.as_i32()),
            "{restored}"
        );
        assert_ne!(state_of(pid), Some('T'));
        // The receipt has released ownership. An explicitly requested Resume
        // still works for an independently stopped process with no active owner.
        let external = SignalActionRunner::with_defaults();
        let pause = plan_action(Action::Pause, &identity);
        external.execute(&pause).unwrap();
        external.verify(&pause).unwrap();
    }
    let (status, json) = apply(&data_dir, &config_dir, &resume_session, &target);
    assert_eq!(status, "success", "resume outcome: {json}");
    assert_eq!(json["outcomes"][0]["signal_path"], SIGNAL_PATH, "{json}");
    assert_ne!(state_of(pid), Some('T'), "child should run again");

    // A plan whose identity no longer matches the live process (PID reuse) must not
    // signal it.
    let mut stale = identity.clone();
    let (head, _) = stale.start_id.0.rsplit_once(':').expect("start id has pid");
    let (boot, start) = head.rsplit_once(':').expect("start id has start");
    let start: u64 = start.parse().expect("numeric start");
    stale.start_id.0 = format!("{boot}:{}:{pid}", start + 7);
    let stale_target = format!("{}:{}", pid, stale.start_id.0);
    let s = session_with_plan(&data_dir, plan_action(Action::Kill, &stale));
    let (status, json) = apply(&data_dir, &config_dir, &s, &stale_target);
    assert_ne!(status, "success", "stale identity must be refused: {json}");
    assert!(victim.alive(), "target must survive a stale-identity kill");

    // A built-in-protected process (argv0 of a tmux server) is blocked by the live
    // prechecks at apply time, even if a plan names it. Foreign session and not a
    // leader, so only the built-in protection (not session safety) can block it.
    let mux = ForeignTarget::spawn("bash -c \"exec -a 'tmux: server' sleep 302\"");
    let mux_pid = mux.pid;
    std::thread::sleep(Duration::from_millis(300));
    let mux_identity = live_identity(mux_pid);
    let mux_target = format!("{}:{}", mux_pid, mux_identity.start_id.0);
    let s = session_with_plan(&data_dir, plan_action(Action::Kill, &mux_identity));
    let (status, json) = apply(&data_dir, &config_dir, &s, &mux_target);
    assert_eq!(status, "precheck_blocked", "protected target: {json}");
    assert!(mux.alive(), "protected process must survive");
}

/// Pid of `parent`'s zombie child, once it has one.
fn zombie_child_of(parent: u32) -> u32 {
    for _ in 0..50 {
        let out = ProcessCommand::new("ps")
            .args(["-A", "-o", "pid=,ppid=,stat="])
            .output()
            .expect("ps");
        let text = String::from_utf8_lossy(&out.stdout).to_string();
        let found = text.lines().find_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            (f.len() >= 3 && f[1] == parent.to_string() && f[2].starts_with('Z'))
                .then(|| f[0].parse().ok())
                .flatten()
        });
        if let Some(pid) = found {
            return pid;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("no zombie child of {parent}");
}

/// A zombie-to-parent route: Restart on the parent carrying the zombie's identity.
fn zombie_route(parent: &ProcessIdentity, zombie: &ProcessIdentity) -> PlanAction {
    let mut action = plan_action(Action::Restart, parent);
    action.routing = ActionRouting::ZombieToParent;
    action.original_zombie_target = Some(zombie.clone());
    action
}

/// Applying a zombie route nudges the parent with SIGCHLD and reports honestly when
/// the parent does not reap: the zombie persists, the parent is not harmed.
#[test]
fn agent_apply_zombie_route_reports_non_reaping_parent() {
    let data_dir = TempDir::new().expect("data dir");
    let config_dir = TempDir::new().expect("config dir");
    write_test_policy(config_dir.path());

    // The target sh forks `sleep 0`, then execs `sleep 307`, which never reaps it.
    let parent = ForeignTarget::spawn("sh -c 'sleep 0 & exec sleep 307'");
    let zombie_pid = zombie_child_of(parent.pid);
    let parent_identity = live_identity(parent.pid);
    let zombie_identity = live_identity(zombie_pid);
    let target = format!("{}:{}", parent.pid, parent_identity.start_id.0);

    let s = session_with_plan(
        data_dir.path(),
        zombie_route(&parent_identity, &zombie_identity),
    );
    let (status, json) = apply(data_dir.path(), config_dir.path(), &s, &target);
    assert_ne!(status, "success", "non-reaping parent: {json}");
    assert!(json.to_string().contains("persists"), "{json}");
    assert_recovery_is_persisted(data_dir.path(), &s, &json, "unexpected_error");
    assert_eq!(
        json["outcomes"][0]["recovery_hint"]["recommended_action"],
        "investigate"
    );
    assert!(parent.alive(), "the parent must not be harmed");
    assert_eq!(state_of(zombie_pid), Some('Z'), "zombie still there");
}

/// A parent that reaps on SIGCHLD clears its zombie when pt applies the route.
#[cfg(target_os = "linux")]
#[test]
fn agent_apply_zombie_route_reaps_via_sigchld() {
    let data_dir = TempDir::new().expect("data dir");
    let config_dir = TempDir::new().expect("config dir");
    write_test_policy(config_dir.path());

    // Child exits first (zombie); only then does the parent install a SIGCHLD
    // handler that reaps, so the zombie waits for pt's nudge.
    let script = "import os, signal, time\n\
                  if os.fork() == 0: os._exit(0)\n\
                  time.sleep(1)\n\
                  signal.signal(signal.SIGCHLD, lambda s, f: os.waitpid(-1, os.WNOHANG))\n\
                  time.sleep(300)\n";
    let script_dir = TempDir::new().expect("script dir");
    let script_path = script_dir.path().join("reaper.py");
    fs::write(&script_path, script).expect("write script");
    let parent = ForeignTarget::spawn(&format!("python3 '{}'", script_path.display()));
    let zombie_pid = zombie_child_of(parent.pid);
    std::thread::sleep(Duration::from_millis(1500)); // handler installed
    let mut parent_identity = live_identity(parent.pid);
    let mut zombie_identity = live_identity(zombie_pid);
    // Historical plans can omit group/session constraints independently.
    parent_identity.pgid = None;
    zombie_identity.sid = None;
    let target = format!("{}:{}", parent.pid, parent_identity.start_id.0);

    let s = session_with_plan(
        data_dir.path(),
        zombie_route(&parent_identity, &zombie_identity),
    );
    let (status, json) = apply(data_dir.path(), config_dir.path(), &s, &target);
    assert_eq!(status, "success", "reaping parent: {json}");
    assert_ne!(state_of(zombie_pid), Some('Z'), "zombie reaped");
    assert!(parent.alive(), "the parent must not be harmed");
    let (code, report) = recorded_action_command(
        data_dir.path(),
        config_dir.path(),
        &s,
        "verify-zombie",
        &["--format", "json", "agent", "verify", "--session", &s],
    );
    assert_eq!(code, Some(0), "{report}");
    let verified = &report["action_outcomes"][0];
    assert_eq!(verified["target"]["pid"], parent.pid);
    assert_eq!(verified["outcome"], "confirmed_effect", "{report}");
    assert_eq!(verified["actual"], "original_zombie_reaped");
    assert!(verified["note"]
        .as_str()
        .unwrap()
        .contains(&zombie_identity.start_id.0));
    assert!(verified["expected_resources_freed"].is_null());
    assert!(report["resource_summary"].is_null());
    assert!(parent.alive());
}

#[cfg(target_os = "linux")]
#[test]
fn agent_apply_zero_timeout_refuses_before_mutation_or_budget_charge() {
    let data_dir = TempDir::new().unwrap();
    let config_dir = TempDir::new().unwrap();
    write_test_policy(config_dir.path());
    let victim = ForeignTarget::spawn("sleep 381");
    let identity = live_identity(victim.pid);
    let original_nice = nice_of(victim.pid).unwrap();
    let target = format!("{}:{}", victim.pid, identity.start_id.0);
    let session = session_with_plan(data_dir.path(), plan_action(Action::Renice, &identity));

    for (format, preview) in [("json", false), ("json", true), ("jsonl", false)] {
        let mut args = vec![
            "--format",
            format,
            "--timeout",
            "0",
            "agent",
            "apply",
            "--session",
            &session,
            "--targets",
            &target,
            "--yes",
            "--settle",
            "0",
        ];
        if preview {
            args.push("--dry-run");
        }
        let (code, result) = recorded_action_command(
            data_dir.path(),
            config_dir.path(),
            &session,
            if preview {
                "timeout-zero-preview"
            } else if format == "jsonl" {
                "timeout-zero-jsonl"
            } else {
                "timeout-zero"
            },
            &args,
        );
        assert_eq!(code, Some(22), "{result}");
        assert_eq!(result["status"], "timeout", "{result}");
        assert_eq!(result["failure_type"], "timeout", "{result}");
        assert_eq!(result["automatic_retry"], false);
        assert_eq!(result["recovery_hint"]["recommended_action"], "verify_goal");
        assert_eq!(result["operation_timed_out"], true);
        assert_eq!(result["summary"]["attempted"], 0);
        assert!(result["outcomes"].as_array().unwrap().is_empty());
        assert_eq!(nice_of(victim.pid), Ok(original_nice));
        assert_eq!(live_identity(victim.pid), identity);
        assert!(!data_dir.path().join("rate_limit.json").exists());
    }
}

#[cfg(target_os = "linux")]
#[test]
fn agent_apply_deadline_preserves_an_observed_missing_target_failure() {
    let data_dir = TempDir::new().unwrap();
    let config_dir = TempDir::new().unwrap();
    write_test_policy(config_dir.path());
    let victim = ForeignTarget::spawn("sleep 384");
    let identity = live_identity(victim.pid);
    let target = format!("{}:{}", victim.pid, identity.start_id.0);
    let session = session_with_plan(data_dir.path(), plan_action(Action::Renice, &identity));
    drop(victim);
    let (code, result) = recorded_action_command(
        data_dir.path(),
        config_dir.path(),
        &session,
        "timeout-missing-target",
        &[
            "--format",
            "json",
            "--timeout",
            "10",
            "agent",
            "apply",
            "--session",
            &session,
            "--targets",
            &target,
            "--yes",
            "--settle",
            "0",
        ],
    );
    assert_eq!(code, Some(3), "{result}");
    assert_eq!(result["operation_timed_out"], false);
    assert!(
        matches!(
            result["outcomes"][0]["status"].as_str(),
            Some("identity_mismatch" | "identity_check_failed")
        ),
        "{result}"
    );
    assert!(!data_dir.path().join("rate_limit.json").exists());
}

#[cfg(target_os = "linux")]
#[test]
fn agent_apply_timeout_cannot_shorten_required_recent_io_observation() {
    let data_dir = TempDir::new().unwrap();
    let config_dir = TempDir::new().unwrap();
    write_test_policy(config_dir.path());
    let victim = ForeignTarget::spawn("sleep 382");
    let identity = live_identity(victim.pid);
    let target = format!("{}:{}", victim.pid, identity.start_id.0);
    let session = session_with_plan(data_dir.path(), plan_action(Action::Kill, &identity));
    let started = std::time::Instant::now();
    let (code, result) = recorded_action_command(
        data_dir.path(),
        config_dir.path(),
        &session,
        "timeout-full-io-window",
        &[
            "--format",
            "json",
            "--timeout",
            "10",
            "agent",
            "apply",
            "--session",
            &session,
            "--targets",
            &target,
            "--yes",
            "--settle",
            "0",
        ],
    );
    assert!(started.elapsed() < Duration::from_secs(10));
    // The budget has not expired: this is missing full safety evidence, not a
    // fabricated observation of inactivity and not an elapsed-time failure.
    assert_eq!(code, Some(4), "{result}");
    assert_eq!(result["operation_timed_out"], false);
    assert_eq!(result["outcomes"][0]["status"], "precheck_blocked");
    assert_recovery_is_persisted(data_dir.path(), &session, &result, "pre_check_blocked");
    assert!(
        result["outcomes"][0]["reason"]
            .as_str()
            .unwrap()
            .contains("complete 60s"),
        "{result}"
    );
    assert!(victim.alive());
    assert_eq!(live_identity(victim.pid), identity);
    assert!(!data_dir.path().join("rate_limit.json").exists());
}

#[cfg(target_os = "linux")]
#[test]
fn agent_apply_deadline_preserves_started_grace_and_blocks_later_admission() {
    let data_dir = TempDir::new().unwrap();
    let config_dir = TempDir::new().unwrap();
    write_test_policy(config_dir.path());
    let policy_path = config_dir.path().join("policy.json");
    let mut policy: Policy = serde_json::from_slice(&fs::read(&policy_path).unwrap()).unwrap();
    policy.data_loss_gates.block_if_recent_io_seconds = Some(1);
    policy.signal.term_grace_ms = 10_000;
    policy.signal.max_parallel_kills = 2;
    fs::write(&policy_path, serde_json::to_vec_pretty(&policy).unwrap()).unwrap();

    // A caught TERM, unlike SIG_IGN, must receive its entire approved cleanup
    // interval. The handler creates no child and performs no further I/O.
    let script = data_dir.path().join("owned-timeout-cleanup.py");
    fs::write(
        &script,
        "import signal, sys, time\nfrom pathlib import Path\nsignal.signal(signal.SIGTERM, lambda *_: None)\nPath(sys.argv[1]).write_text('READY')\nwhile True:\n time.sleep(1)\n",
    )
    .unwrap();
    let shell_quote = |path: &Path| format!("'{}'", path.to_string_lossy().replace('\'', "'\\''"));
    let mut targets = Vec::new();
    let mut actions = Vec::new();
    let mut owned = Vec::new();
    for i in 0..2 {
        let ready = data_dir.path().join(format!("cleanup-{i}.ready"));
        let child = ForeignTarget::spawn(&format!(
            "python3 {} {}",
            shell_quote(&script),
            shell_quote(&ready),
        ));
        let waiting = std::time::Instant::now();
        while !ready.exists() {
            assert!(
                child.alive(),
                "owned cleanup target exited before readiness"
            );
            assert!(waiting.elapsed() < Duration::from_secs(10));
            std::thread::sleep(Duration::from_millis(10));
        }
        let identity = live_identity(child.pid);
        targets.push(format!("{}:{}", child.pid, identity.start_id.0));
        let mut action = plan_action(Action::Kill, &identity);
        action.action_id = format!("deadline-started-{i}");
        action.order = i;
        action.timeouts.term_grace_ms = Some(10_000);
        action.timeouts.execute_ms = 15_000;
        actions.push(action);
        owned.push(child);
    }
    let later = ForeignTarget::spawn("sleep 383");
    let later_identity = live_identity(later.pid);
    targets.push(format!("{}:{}", later.pid, later_identity.start_id.0));
    let mut later_action = plan_action(Action::Kill, &later_identity);
    later_action.action_id = "deadline-not-admitted".to_string();
    later_action.order = 2;
    actions.push(later_action);
    let session = session_with_actions(data_dir.path(), actions);
    let targets = targets.join(",");
    let started = std::time::Instant::now();
    let (code, result) = recorded_action_command(
        data_dir.path(),
        config_dir.path(),
        &session,
        "timeout-started-cleanup",
        &[
            "--format",
            "json",
            "--timeout",
            "8",
            "agent",
            "apply",
            "--session",
            &session,
            "--targets",
            &targets,
            "--yes",
            "--settle",
            "0",
        ],
    );
    assert_eq!(code, Some(22), "{result}");
    assert!(started.elapsed() >= Duration::from_secs(10));
    assert_eq!(result["operation_timed_out"], true);
    assert_eq!(result["summary"]["succeeded"], 2, "{result}");
    let outcomes = result["outcomes"].as_array().unwrap();
    assert_eq!(outcomes.len(), 3, "{result}");
    for (i, child) in owned.iter().enumerate() {
        let outcome = &outcomes[i];
        assert_eq!(outcome["pid"], child.pid);
        assert_eq!(outcome["status"], "success", "{outcome}");
        assert_eq!(outcome["kill_signal_delivered"], true);
        assert_eq!(outcome["signal_outcome"]["configured_grace_ms"], 10_000);
        assert!(
            outcome["signal_outcome"]["observed_grace_ms"]
                .as_u64()
                .unwrap()
                >= 10_000
        );
        assert!(!child.alive(), "already-started cleanup must finish");
    }
    assert_eq!(outcomes[2]["status"], "timeout");
    assert_eq!(outcomes[2]["requested_action"], "kill");
    assert_eq!(outcomes[2]["kill_signal_delivered"], false);
    assert!(outcomes[2].get("executed_at").is_none());
    assert!(outcomes[2].get("action").is_none());
    assert!(
        later.alive(),
        "expired operation must not signal another target"
    );
    assert_eq!(live_identity(later.pid), later_identity);

    let budget: Value =
        serde_json::from_slice(&fs::read(data_dir.path().join("rate_limit.json")).unwrap())
            .unwrap();
    assert_eq!(budget["kill_timestamps"].as_array().unwrap().len(), 2);
    assert_eq!(budget["pending_kill_intent"], false);
    let handle = SessionStore::at_data_dir(data_dir.path())
        .open(&SessionId::parse(&session).unwrap())
        .unwrap();
    let persisted: Vec<Value> = fs::read_to_string(handle.dir.join("action/outcomes.jsonl"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(
        persisted.len(),
        5,
        "two admissions and three terminal outcomes"
    );
    let terminal: Vec<_> = persisted
        .iter()
        .filter(|saved| saved["status"] != "execution_started")
        .collect();
    assert_eq!(terminal.len(), 3);
    for (saved, actual) in terminal.iter().zip(outcomes) {
        assert_eq!(saved["action_id"], actual["action_id"]);
        assert_eq!(saved["status"], actual["status"]);
        assert_eq!(
            saved["kill_signal_delivered"],
            actual["kill_signal_delivered"]
        );
        let admissions: Vec<_> = persisted
            .iter()
            .enumerate()
            .filter(|(_, record)| {
                record["status"] == "execution_started"
                    && record["action_id"] == actual["action_id"]
            })
            .collect();
        if actual["status"] == "success" {
            assert_eq!(admissions.len(), 1);
            assert_execution_pair(admissions[0].1, *saved);
            let terminal_index = persisted
                .iter()
                .position(|record| record == *saved)
                .unwrap();
            assert!(
                admissions[0].0 < terminal_index,
                "admission must precede execution result"
            );
        } else {
            assert!(
                admissions.is_empty(),
                "an unadmitted timeout must not claim execution"
            );
        }
    }
}

/// The recent-I/O data-loss probe runs once for all targets (it slept the full
/// 60 s window per target), and still blocks a process that writes periodically.
#[cfg(target_os = "linux")]
#[test]
fn agent_apply_probes_recent_io_once_for_all_targets() {
    let data_dir = TempDir::new().expect("data dir");
    let config_dir = TempDir::new().expect("config dir");
    write_test_policy(config_dir.path());
    let file_dir = TempDir::new().expect("file dir");
    let log = file_dir.path().join("heartbeat.log");

    let a = ForeignTarget::spawn("sleep 308");
    let b = ForeignTarget::spawn("sleep 309");
    // Opens, appends and closes every 5 s: no fd held open, only recent I/O shows it.
    let log_escaped = log.to_str().unwrap().replace('\'', "'\\''");
    let w = ForeignTarget::spawn(&format!(
        "exec python3 -c 'import sys,time\np=sys.argv[1]\nwhile True:\n with open(p,\"a\") as f:\n  f.write(\"x\\n\")\n time.sleep(5)' '{log_escaped}'"
    ));
    std::thread::sleep(Duration::from_millis(300));

    let mut actions = Vec::new();
    let mut targets = Vec::new();
    for (i, pid) in [a.pid, b.pid, w.pid].into_iter().enumerate() {
        let identity = live_identity(pid);
        targets.push(format!("{}:{}", pid, identity.start_id.0));
        let mut action = plan_action(Action::Kill, &identity);
        action.action_id = format!("a-kill-{i}");
        actions.push(action);
    }
    let s = session_with_actions(data_dir.path(), actions);

    let started = std::time::Instant::now();
    let (_, json) = apply(data_dir.path(), config_dir.path(), &s, &targets.join(","));
    let elapsed = started.elapsed();

    let status_of = |pid: u32| {
        json["outcomes"]
            .as_array()
            .expect("outcomes")
            .iter()
            .find(|o| o["pid"].as_u64() == Some(u64::from(pid)))
            .cloned()
            .unwrap_or_else(|| panic!("no outcome for {pid}: {json}"))
    };
    assert_eq!(status_of(a.pid)["status"], "success", "{json}");
    assert_eq!(status_of(b.pid)["status"], "success", "{json}");
    let wo = status_of(w.pid);
    assert_eq!(wo["status"], "precheck_blocked", "{json}");
    assert!(
        wo["reason"].as_str().unwrap_or("").contains("recent I/O"),
        "{wo}"
    );
    assert!(w.alive(), "periodic writer must survive");
    // Three gated targets: one shared 60 s window, not three (>= 180 s).
    assert!(
        elapsed < Duration::from_secs(110),
        "apply took {elapsed:?}: the probe window is not shared"
    );
}

/// The data-loss gate blocks a kill of a process holding a regular file open for
/// writing (the other tests' targets, with stdio on /dev/null, are killable).
#[test]
fn agent_apply_data_loss_gate_blocks_kill_of_open_writer() {
    let data_dir = TempDir::new().expect("data dir");
    let config_dir = TempDir::new().expect("config dir");
    write_test_policy(config_dir.path());
    let file_dir = TempDir::new().expect("file dir");
    let log = file_dir.path().join("journal.log");

    let writer = ForeignTarget::spawn(&format!("sleep 304 3>>'{}'", log.display()));
    let pid = writer.pid;
    std::thread::sleep(Duration::from_millis(300));
    let identity = live_identity(pid);
    let target = format!("{}:{}", pid, identity.start_id.0);

    let s = session_with_plan(data_dir.path(), plan_action(Action::Kill, &identity));
    let (status, json) = apply(data_dir.path(), config_dir.path(), &s, &target);
    assert_eq!(status, "precheck_blocked", "open writer: {json}");
    assert!(
        json.to_string().contains("open write fds"),
        "blocked by the data-loss gate: {json}"
    );
    assert!(writer.alive(), "open writer must survive");
}

/// A clean plan cannot authorize a subsequently acquired critical write handle.
/// The specific lock rule remains mandatory when the generic count is disabled
/// or explicitly permits the descriptor. Ordinary writable files still follow
/// that configured count policy.
#[cfg(target_os = "linux")]
#[test]
fn agent_apply_rechecks_critical_files_acquired_after_real_planning() {
    for (generic_gate, critical) in [(false, true), (true, true), (false, false)] {
        let data_dir = TempDir::new().unwrap();
        let config_dir = TempDir::new().unwrap();
        let files = TempDir::new().unwrap();
        write_test_policy(config_dir.path());
        let policy_path = config_dir.path().join("policy.json");
        let mut policy: Policy = serde_json::from_slice(&fs::read(&policy_path).unwrap()).unwrap();
        policy.guardrails.protected_users.clear();
        policy.guardrails.never_kill_ppid.clear();
        policy.data_loss_gates.block_if_open_write_fds = generic_gate;
        policy.data_loss_gates.max_open_write_fds = Some(10);
        policy.data_loss_gates.block_if_locked_files = false;
        policy.data_loss_gates.block_if_recent_io_seconds = Some(0);
        policy.fdr_control.enabled = false;
        // Explicit test economics admit this disposable workload. No safety
        // check, target binding, saved action, or production default is changed.
        for row in [
            &mut policy.loss_matrix.useful,
            &mut policy.loss_matrix.useful_bad,
            &mut policy.loss_matrix.abandoned,
            &mut policy.loss_matrix.zombie,
        ] {
            row.keep = 1000.0;
            row.kill = 0.0;
            row.pause = Some(1000.0);
            row.throttle = Some(1000.0);
            row.restart = Some(1000.0);
            row.renice = Some(1000.0);
        }
        fs::write(&policy_path, serde_json::to_vec_pretty(&policy).unwrap()).unwrap();

        let git_dir = files.path().join(".git");
        fs::create_dir(&git_dir).unwrap();
        let destination = if critical {
            git_dir.join("index.lock")
        } else {
            files.path().join("ordinary.log")
        };
        let ready = files.path().join("ready");
        let release = files.path().join("release");
        let acquired = files.path().join("acquired");
        assert!(ProcessCommand::new("mkfifo")
            .arg(&release)
            .status()
            .expect("create the owned writer handshake")
            .success());
        let writer = ForeignTarget::spawn(&format!(
            "python3 -c 'import os,time; open(\"{}\",\"w\").close(); \
             gate=os.open(\"{}\",os.O_RDONLY); os.read(gate,1); os.close(gate); \
             fd=os.open(\"{}\",os.O_WRONLY|os.O_CREAT,0o600); \
             open(\"{}\",\"w\").close(); time.sleep(600)'",
            ready.display(),
            release.display(),
            destination.display(),
            acquired.display(),
        ));
        let await_marker = |marker: &Path| {
            let started = std::time::Instant::now();
            while !marker.exists() {
                assert!(
                    writer.alive(),
                    "owned writer exited before {}",
                    marker.display()
                );
                assert!(
                    started.elapsed() < Duration::from_secs(10),
                    "writer handshake timed out"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
        };
        await_marker(&ready);
        let identity = live_identity(writer.pid);
        let output = cargo_bin_cmd!("pt-core")
            .timeout(Duration::from_secs(60))
            .env("PT_SKIP_GLOBAL_LOCK", "1")
            .env("PROCESS_TRIAGE_DATA", data_dir.path())
            .env("PROCESS_TRIAGE_CONFIG", config_dir.path())
            .env("PROCESS_TRIAGE_RETENTION", "off")
            .args([
                "--format",
                "json",
                "--robot",
                "agent",
                "plan",
                "--min-posterior",
                "0",
                "--min-age",
                "0",
                "--probe-budget-ms",
                "0",
                "--window-ms",
                "0",
                "--pids",
                &writer.pid.to_string(),
            ])
            .output()
            .expect("plan the exact disposable writer before it opens a file");
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let document: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(
            document["candidates"][0]["recommended_action"], "kill",
            "{document}"
        );
        let session = document["session_id"].as_str().unwrap();
        let handle = SessionStore::at_data_dir(data_dir.path())
            .open(&SessionId::parse(session).unwrap())
            .unwrap();
        let saved_path = handle.dir.join("decision/plan.json");
        let saved_plan = fs::read(&saved_path).unwrap();
        let plan: Plan = serde_json::from_slice(&saved_plan).unwrap();
        assert_eq!(plan.actions.len(), 1, "{document}");
        assert!(plan.actions[0].target.matches(&identity));
        assert_eq!(plan.actions[0].action, Action::Kill);
        assert!(!plan.actions[0].blocked);
        assert!(
            !destination.exists(),
            "planning happened before the write handle existed"
        );

        fs::write(&release, b"open now").unwrap();
        await_marker(&acquired);
        let target = format!("{}:{}", writer.pid, identity.start_id.0);
        let (status, result) = apply(data_dir.path(), config_dir.path(), session, &target);
        if critical {
            assert_eq!(status, "precheck_blocked", "{result}");
            let reason = result["outcomes"][0]["reason"].as_str().unwrap_or("");
            assert!(
                reason.contains("critical") && reason.contains("index.lock"),
                "{result}"
            );
            assert!(writer.alive(), "critical writer must survive");
        } else {
            assert_eq!(
                status, "success",
                "ordinary writes honor the explicit policy: {result}"
            );
            assert!(!writer.alive(), "the allowed ordinary writer should exit");
        }
        assert_eq!(
            fs::read(saved_path).unwrap(),
            saved_plan,
            "apply must preserve the original plan"
        );
    }
}

/// --max-total-blast-radius accumulates the memory of each kill (bd-qr40.7): apply
/// originally recorded 0 bytes, then trusted saved estimates. Allocate actual
/// resident memory while recording zero estimates: two measured footprints fit
/// the budget, while a third is refused and remains alive.
#[cfg(target_os = "linux")]
#[test]
fn agent_apply_total_blast_radius_budget_refuses_kills_past_the_cap() {
    let data_dir = TempDir::new().expect("data dir");
    let config_dir = TempDir::new().expect("config dir");
    write_test_policy(config_dir.path());

    let policy_path = config_dir.path().join("policy.json");
    let mut policy: Policy = serde_json::from_slice(&fs::read(&policy_path).unwrap()).unwrap();
    policy.data_loss_gates.block_if_recent_io_seconds = Some(1);
    let victims = std::array::from_fn::<_, 3, _>(|_| {
        ForeignTarget::spawn(
            "python3 -c 'import time; memory=bytearray(b\"x\"*(16*1024*1024)); time.sleep(600)'",
        )
    });
    let pids: Vec<u32> = victims.iter().map(|victim| victim.pid).collect();
    let started = std::time::Instant::now();
    let resident_bytes = loop {
        let scan = quick_scan(&QuickScanOptions {
            pids: pids.clone(),
            ..QuickScanOptions::default()
        })
        .unwrap();
        let resident: Vec<u64> = pids
            .iter()
            .map(|pid| {
                scan.processes
                    .iter()
                    .find(|process| process.pid.0 == *pid)
                    .map_or(0, |process| process.rss_bytes)
            })
            .collect();
        if resident.iter().all(|bytes| *bytes >= 16 * 1024 * 1024) {
            break resident;
        }
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "real resident memory: {resident:?}"
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    let budget_mb =
        (resident_bytes[0] + resident_bytes[1] + resident_bytes[2] / 2) as f64 / (1024.0 * 1024.0);
    policy.robot_mode.max_total_blast_radius_mb = Some(budget_mb);
    fs::write(&policy_path, serde_json::to_vec_pretty(&policy).unwrap()).unwrap();
    let mut actions = Vec::new();
    let mut targets = Vec::new();
    for (i, victim) in victims.iter().enumerate() {
        let identity = live_identity(victim.pid);
        targets.push(format!("{}:{}", victim.pid, identity.start_id.0));
        let mut action = plan_action(Action::Kill, &identity);
        action.action_id = format!("a-kill-{i}");
        action.order = i as u32;
        action.rationale.memory_mb = Some(0.0);
        actions.push(action);
    }
    let s = session_with_actions(data_dir.path(), actions);

    let (_, json) = apply_with_args(
        data_dir.path(),
        config_dir.path(),
        &s,
        &targets.join(","),
        &[
            "--max-total-blast-radius",
            &(budget_mb * 2.0).to_string(),
            "--max-kills",
            "2",
        ],
    );
    let outcomes = json["outcomes"].as_array().expect("outcomes");
    let statuses: Vec<(u64, &str)> = outcomes
        .iter()
        .map(|o| {
            (
                o["pid"].as_u64().expect("pid"),
                o["status"].as_str().expect("status"),
            )
        })
        .collect();
    let succeeded: Vec<u64> = statuses
        .iter()
        .filter(|(_, st)| *st == "success")
        .map(|(pid, _)| *pid)
        .collect();
    let refused: Vec<u64> = statuses
        .iter()
        .filter(|(_, st)| *st == "blocked_by_constraints")
        .map(|(pid, _)| *pid)
        .collect();
    assert_eq!(
        succeeded.len(),
        2,
        "two measured kills fit in {budget_mb} MB: {json}"
    );
    assert_eq!(
        refused.len(),
        1,
        "the third measured kill exceeds {budget_mb} MB: {json}"
    );
    let refused_outcome = outcomes
        .iter()
        .find(|outcome| outcome["status"] == "blocked_by_constraints")
        .unwrap();
    assert!(refused_outcome["current_rss_bytes"].as_u64().unwrap() >= 16 * 1024 * 1024);
    assert!(refused_outcome["violations"]
        .as_array()
        .unwrap()
        .iter()
        .any(|violation| {
            violation["constraint"] == "max_total_blast_radius" && violation["source"] == "policy"
        }));
    let survivor = victims
        .iter()
        .find(|v| u64::from(v.pid) == refused[0])
        .expect("refused pid is one of ours");
    assert!(survivor.alive(), "a refused target must survive");

    // Narrowing the original approval to its last live identity must retain
    // both previous charges, even though those identities are now absent.
    let survivor_target = format!(
        "{}:{}",
        survivor.pid,
        live_identity(survivor.pid).start_id.0
    );
    for (step, preview, narrow) in [
        ("resume-preview", true, true),
        ("resume-confirm", false, true),
        ("resume-after-narrowing", false, false),
    ] {
        let mut args = vec!["--format", "json"];
        if preview {
            args.push("--dry-run");
        }
        args.extend([
            "agent",
            "apply",
            "--session",
            &s,
            "--resume",
            "--yes",
            "--settle",
            "0",
        ]);
        if narrow {
            args.extend(["--targets", &survivor_target]);
        }
        let (_, resumed) =
            recorded_action_command(data_dir.path(), config_dir.path(), &s, step, &args);
        let rows = resumed["outcomes"].as_array().expect("resumed outcomes");
        assert_eq!(rows.len(), 1, "{resumed}");
        assert_eq!(rows[0]["pid"], survivor.pid, "{resumed}");
        assert_eq!(rows[0]["status"], "blocked_by_constraints", "{resumed}");
        let violations = rows[0]["violations"].as_array().expect("budget violations");
        for expected in ["max_total_blast_radius", "max_kills"] {
            assert!(
                violations.iter().any(|row| row["constraint"] == expected),
                "{resumed}"
            );
        }
        assert!(
            survivor.alive(),
            "resuming spent an already exhausted approval"
        );
    }

    // A separate explicit approval gets its own run budget.
    let (status, fresh) = apply(data_dir.path(), config_dir.path(), &s, &survivor_target);
    assert_eq!(status, "success", "{fresh}");
    assert!(!survivor.alive());
}

/// Live WS11.2 acceptance. These Linux fixtures exercise the real planner,
/// persisted execution evidence and CLI verifier, not inference calibration.
#[cfg(target_os = "linux")]
mod live_agent_verify {
    use super::*;
    use pt_core::action::{IdentityProvider, LiveIdentityProvider};
    use pt_core::collect::ProcessRecord;
    use pt_core::session::SessionState;
    use std::io::{BufRead, Write};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::process::{Output, Stdio};

    struct BoundProcess {
        identity: ProcessIdentity,
        fd: OwnedFd,
    }

    impl BoundProcess {
        fn bind(identity: ProcessIdentity) -> Option<Self> {
            // SAFETY: opening a pidfd observes the process without signaling it.
            let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, identity.pid.0, 0) };
            if fd < 0 {
                return None;
            }
            // SAFETY: the successful syscall returns a uniquely owned descriptor.
            let fd = unsafe { OwnedFd::from_raw_fd(fd as i32) };
            if !matches!(LiveIdentityProvider::new().revalidate(&identity), Ok(true)) {
                return None;
            }
            Some(Self { identity, fd })
        }

        fn signal(&self, signal: i32) -> libc::c_long {
            // SAFETY: this descriptor can signal only the captured process,
            // including after its numeric PID becomes reusable.
            unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    self.fd.as_raw_fd(),
                    signal,
                    std::ptr::null::<libc::siginfo_t>(),
                    0,
                )
            }
        }
    }

    impl Drop for BoundProcess {
        fn drop(&mut self) {
            self.signal(libc::SIGKILL);
        }
    }

    struct Respawner {
        parent: BoundProcess,
        _initial_child: BoundProcess,
    }

    impl Drop for Respawner {
        fn drop(&mut self) {
            // Stop the bound spawner before collecting its current children so
            // killing a replacement cannot cause another replacement to escape.
            if self.parent.signal(libc::SIGSTOP) == 0 {
                let parent_pid = self.parent.identity.pid.0;
                for _ in 0..50 {
                    if state_of(parent_pid) == Some('T') {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
                if state_of(parent_pid) == Some('T')
                    && matches!(
                        LiveIdentityProvider::new().revalidate(&self.parent.identity),
                        Ok(true)
                    )
                {
                    if let Ok(children) =
                        fs::read_to_string(format!("/proc/{parent_pid}/task/{parent_pid}/children"))
                    {
                        let pids: Vec<u32> = children
                            .split_whitespace()
                            .filter_map(|pid| pid.parse().ok())
                            .collect();
                        if pids.is_empty() {
                            return;
                        }
                        if let Ok(scan) = quick_scan(&QuickScanOptions {
                            pids,
                            include_kernel_threads: false,
                            timeout: Some(Duration::from_secs(5)),
                            progress: None,
                        }) {
                            for child in scan.processes {
                                if child.ppid.0 == parent_pid
                                    && child.uid == self.parent.identity.uid
                                {
                                    let identity = ProcessIdentity {
                                        pid: child.pid,
                                        start_id: child.start_id,
                                        uid: child.uid,
                                        pgid: child.pgid,
                                        sid: child.sid,
                                        quality: IdentityQuality::Full,
                                    };
                                    if let Some(owned_child) = BoundProcess::bind(identity) {
                                        owned_child.signal(libc::SIGKILL);
                                    }
                                }
                            }
                        }
                    }
                }
            }
            self.parent.signal(libc::SIGKILL);
        }
    }

    fn detached_child(script: &str) -> (u32, u32) {
        let mut launcher = ProcessCommand::new("setsid")
            .args(["--fork", "sh", "-c", script])
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn test-owned detached shell");
        let mut line = String::new();
        std::io::BufReader::new(launcher.stdout.take().expect("PID pipe"))
            .read_line(&mut line)
            .expect("read owned parent and child");
        assert!(launcher.wait().expect("wait for setsid launcher").success());
        let mut pids = line.split_whitespace();
        let parent = pids.next().expect("parent PID").parse().unwrap();
        let child = pids.next().expect("child PID").parse().unwrap();
        assert!(pids.next().is_none(), "unexpected PID record: {line}");
        (parent, child)
    }

    fn current_process(pid: u32) -> ProcessRecord {
        quick_scan(&QuickScanOptions {
            pids: vec![pid],
            include_kernel_threads: false,
            timeout: Some(Duration::from_secs(30)),
            progress: None,
        })
        .expect("scan test-owned process")
        .processes
        .into_iter()
        .find(|process| process.pid.0 == pid)
        .expect("test-owned process is present")
    }

    fn orphan(script: &str) -> (BoundProcess, ProcessRecord) {
        let (former_parent, pid) = detached_child(script);
        let target = BoundProcess::bind(live_identity(pid)).expect("bind owned orphan");
        let started = std::time::Instant::now();
        loop {
            let process = current_process(pid);
            if process.ppid.0 != former_parent {
                assert_ne!(process.sid, Some(pid), "orphan is not a session leader");
                return (target, process);
            }
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "shell did not exit"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn run_step(
        log_dir: &Path,
        step: &str,
        args: &[&str],
        data_dir: &Path,
        config_dir: &Path,
        path_override: Option<&std::ffi::OsStr>,
    ) -> Output {
        let started = std::time::Instant::now();
        let args = apply_fixture_args(args);
        let mut command = cargo_bin_cmd!("pt-core");
        command
            .timeout(Duration::from_secs(240))
            .env("PT_SKIP_GLOBAL_LOCK", "1")
            .env("PROCESS_TRIAGE_DATA", data_dir)
            .env("PROCESS_TRIAGE_CONFIG", config_dir)
            .env("PROCESS_TRIAGE_RETENTION", "off")
            .args(&args);
        if let Some(path) = path_override {
            command.env("PATH", path);
        }
        let output = command.output().expect("run actual verify acceptance step");
        let stdout_path = format!("{step}.stdout.json");
        let stderr_path = format!("{step}.stderr.jsonl");
        fs::write(log_dir.join(&stdout_path), &output.stdout).expect("retain stdout");
        fs::write(log_dir.join(&stderr_path), &output.stderr).expect("retain stderr");
        let record = serde_json::json!({
            "step": step, "command": "pt-core", "args": args,
            "path_override": path_override.map(|path| path.to_string_lossy()),
            "exit_code": output.status.code(), "elapsed_ms": started.elapsed().as_millis(),
            "stdout_sha256": pt_bundle::FileEntry::compute_checksum(&output.stdout),
            "stderr_sha256": pt_bundle::FileEntry::compute_checksum(&output.stderr),
            "stdout_path": stdout_path, "stderr_path": stderr_path,
        });
        let mut log = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(log_dir.join("steps.jsonl"))
            .expect("open retained steps");
        writeln!(log, "{record}").expect("record actual command");
        eprintln!("{record}");
        output
    }

    fn plan_owned(
        log_dir: &Path,
        step: &str,
        pid: u32,
        expected_recommendation: &str,
        data_dir: &Path,
        config_dir: &Path,
    ) -> (Value, Plan) {
        let output = run_step(
            log_dir,
            step,
            &[
                "--format",
                "json",
                "--robot",
                "agent",
                "plan",
                "--min-posterior",
                "0",
                "--min-age",
                "0",
                "--max-candidates",
                "20",
                "--pids",
                &pid.to_string(),
            ],
            data_dir,
            config_dir,
            None,
        );
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let document: Value = serde_json::from_slice(&output.stdout).expect("actual plan JSON");
        assert_eq!(document["args"]["pids"], serde_json::json!([pid]));
        assert_eq!(
            document["candidates"].as_array().unwrap().len(),
            1,
            "{document}"
        );
        let candidate = &document["candidates"][0];
        let identity = live_identity(pid);
        assert_eq!(candidate["pid"], pid);
        assert_eq!(candidate["uid"], identity.uid);
        assert_eq!(candidate["start_id"], identity.start_id.0);
        assert_eq!(
            candidate["recommended_action"], expected_recommendation,
            "{document}"
        );
        let session = SessionId::parse(document["session_id"].as_str().unwrap()).unwrap();
        let handle = SessionStore::at_data_dir(data_dir).open(&session).unwrap();
        let saved = fs::read(handle.dir.join("decision/plan.json")).expect("actual saved plan");
        fs::write(log_dir.join(format!("{step}.saved-plan.json")), &saved).unwrap();
        let plan: Plan = serde_json::from_slice(&saved).expect("canonical executable Plan");
        match expected_recommendation {
            "kill" => {
                assert_eq!(plan.actions.len(), 1);
                let action = &plan.actions[0];
                assert_eq!(action.action, Action::Kill);
                assert!(action.target.matches(&identity));
                assert!(
                    !action.pre_checks.is_empty(),
                    "actual safety checks remain present"
                );
                assert!(action.rationale.posterior.is_some());
            }
            "review" => assert!(
                plan.actions.is_empty(),
                "review-only candidates must not produce executable actions"
            ),
            other => panic!("unsupported expected recommendation {other}"),
        }
        (document, plan)
    }

    fn verify(
        log_dir: &Path,
        step: &str,
        session: &str,
        data_dir: &Path,
        config_dir: &Path,
    ) -> (Output, Value) {
        let output = run_step(
            log_dir,
            step,
            &[
                "--format",
                "json",
                "agent",
                "verify",
                "--session",
                session,
                "--check-respawn",
            ],
            data_dir,
            config_dir,
            None,
        );
        let document = serde_json::from_slice(&output.stdout)
            .unwrap_or_else(|error| panic!("verify JSON {error}: {output:?}"));
        (output, document)
    }

    fn apply_owned(
        log_dir: &Path,
        step: &str,
        plan: &Plan,
        data_dir: &Path,
        config_dir: &Path,
    ) -> pt_core::verify::SavedActionOutcome {
        assert_eq!(plan.actions.len(), 1);
        let action = &plan.actions[0];
        assert_eq!(action.action, Action::Kill);
        assert!(
            !action.blocked,
            "the real planner must permit our exact target"
        );
        let target = format!("{}:{}", action.target.pid.0, action.target.start_id.0);
        let output = run_step(
            log_dir,
            step,
            &[
                "--format",
                "json",
                "agent",
                "apply",
                "--session",
                &plan.session_id,
                "--targets",
                &target,
                "--yes",
            ],
            data_dir,
            config_dir,
            None,
        );
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        let document: Value = serde_json::from_slice(&output.stdout).expect("actual apply JSON");
        let outcomes = document["outcomes"].as_array().unwrap();
        assert_eq!(outcomes.len(), 1, "{document}");
        assert_eq!(outcomes[0]["action_id"], action.action_id);
        assert_eq!(outcomes[0]["pid"], action.target.pid.0);
        assert_eq!(outcomes[0]["status"], "success", "{document}");
        let session = SessionId::parse(&plan.session_id).unwrap();
        let handle = SessionStore::at_data_dir(data_dir).open(&session).unwrap();
        let saved =
            fs::read(handle.dir.join("action/outcomes.jsonl")).expect("actual saved outcomes");
        fs::write(log_dir.join(format!("{step}.saved-outcomes.jsonl")), &saved).unwrap();
        let executions =
            pt_core::verify::parse_action_outcomes(std::str::from_utf8(&saved).unwrap())
                .expect("typed successful execution evidence");
        assert_eq!(executions.len(), 2, "one admission and one completed kill");
        assert_execution_pair(&executions[0], &executions[1]);
        let executed = executions.into_iter().nth(1).unwrap();
        assert_eq!(executed.status, "success");
        assert!(executed.target.as_ref().unwrap().matches(&action.target));
        assert_eq!(executed.command.as_deref(), Some("sleep 1000"));
        assert!(executed.parent_pid.is_some_and(|pid| pid > 0));
        assert!(executed.executed_at.is_some());
        assert!(executed
            .execution_clock
            .as_ref()
            .is_some_and(|clock| !clock.boot_id.is_empty() && clock.ticks > 0));
        executed
    }

    fn assert_born_after_execution(
        process: &ProcessRecord,
        executed: &pt_core::verify::SavedActionOutcome,
    ) {
        let clock = executed.execution_clock.as_ref().unwrap();
        let mut parts = process.start_id.0.rsplitn(3, ':');
        assert_eq!(parts.next().unwrap().parse::<u32>().unwrap(), process.pid.0);
        let birth_ticks = parts.next().unwrap().parse::<u64>().unwrap();
        assert_eq!(parts.next().unwrap(), clock.boot_id);
        assert!(
            birth_ticks > clock.ticks,
            "challenge must pass the post-execution birth-time predicate"
        );
    }

    fn recorded_state(log_dir: &Path, step: &str, data_dir: &Path, session: &str) -> SessionState {
        let session = SessionId::parse(session).unwrap();
        let handle = SessionStore::at_data_dir(data_dir).open(&session).unwrap();
        let saved = fs::read(handle.manifest_path()).unwrap();
        fs::write(log_dir.join(format!("{step}.saved-manifest.json")), &saved).unwrap();
        serde_json::from_slice::<SessionManifest>(&saved)
            .unwrap()
            .state
    }

    #[test]
    fn agent_verify_wait_observes_delayed_respawn_and_honors_operation_timeout() {
        let data_dir = TempDir::new().unwrap().keep();
        let config_dir = TempDir::new().unwrap().keep();
        let log_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/test-logs/e2e/agent_verify")
            .join(format!("wait-{}", SessionId::new().0));
        fs::create_dir_all(&log_dir).unwrap();
        write_test_policy(&config_dir);
        let policy_path = config_dir.join("policy.json");
        let mut policy: Policy = serde_json::from_slice(&fs::read(&policy_path).unwrap()).unwrap();
        policy.guardrails.protected_users.clear();
        policy.guardrails.never_kill_ppid.clear();
        policy.fdr_control.enabled = false;
        policy.data_loss_gates.block_if_recent_io_seconds = Some(1);
        fs::write(&policy_path, serde_json::to_vec_pretty(&policy).unwrap()).unwrap();

        // A FIFO keeps the real supervisor from replacing the killed target
        // until the timeout/no-wait checks have finished. The child then appears
        // during verify's requested window, not before invoking the command.
        let gate_path = data_dir.join("respawn-gate");
        let gate_name = std::ffi::CString::new(gate_path.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: the CString is a valid, NUL-terminated new fixture pathname.
        assert_eq!(unsafe { libc::mkfifo(gate_name.as_ptr(), 0o600) }, 0);
        let mut gate = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&gate_path)
            .unwrap();
        let quoted_gate = gate_path.to_str().unwrap().replace('\'', "'\\''");
        let script = format!(
            "sleep 1000 </dev/null >/dev/null 2>&1 & child=$!; \
             printf '%s %s\\n' \"$$\" \"$child\"; exec >/dev/null; \
             wait \"$child\"; read release < '{quoted_gate}'; sleep 1; \
             sleep 1000 </dev/null >/dev/null 2>&1 & wait"
        );
        let (parent_pid, original_pid) = detached_child(&script);
        let respawner = Respawner {
            parent: BoundProcess::bind(live_identity(parent_pid)).expect("bind owned spawner"),
            _initial_child: BoundProcess::bind(live_identity(original_pid))
                .expect("bind owned child"),
        };
        let action = plan_action(Action::Kill, &live_identity(original_pid));
        let session = session_with_plan(&data_dir, action);
        let handle = SessionStore::at_data_dir(&data_dir)
            .open(&SessionId::parse(&session).unwrap())
            .unwrap();
        let plan: Plan =
            serde_json::from_slice(&fs::read(handle.dir.join("decision/plan.json")).unwrap())
                .unwrap();

        // A planned, unexecuted kill must not consume the requested window.
        let unexecuted = run_step(
            &log_dir,
            "unexecuted_wait",
            &[
                "--format",
                "json",
                "--timeout",
                "3",
                "agent",
                "verify",
                "--session",
                &session,
                "--check-respawn",
                "--wait",
                "30",
            ],
            &data_dir,
            &config_dir,
            None,
        );
        assert_eq!(unexecuted.status.code(), Some(0), "{unexecuted:?}");
        let execution = apply_owned(&log_dir, "kill", &plan, &data_dir, &config_dir);
        assert!(state_of(original_pid).is_none_or(|state| state == 'Z'));

        // Without a respawn window, an already-dead target still completes
        // immediately. --wait 0 also retains its immediate-snapshot behavior.
        for (step, extra) in [
            ("termination_wait", vec!["--wait", "30"]),
            ("respawn_no_wait", vec!["--check-respawn", "--wait", "0"]),
        ] {
            let mut args = vec![
                "--format",
                "json",
                "--timeout",
                "3",
                "agent",
                "verify",
                "--session",
                &session,
            ];
            args.extend(extra);
            let output = run_step(&log_dir, step, &args, &data_dir, &config_dir, None);
            assert_eq!(output.status.code(), Some(0), "{output:?}");
        }

        let started = std::time::Instant::now();
        let timed_out = run_step(
            &log_dir,
            "respawn_wait_timeout",
            &[
                "--format",
                "json",
                "--timeout",
                "1",
                "agent",
                "verify",
                "--session",
                &session,
                "--check-respawn",
                "--wait",
                "30",
            ],
            &data_dir,
            &config_dir,
            None,
        );
        assert_eq!(timed_out.status.code(), Some(22), "{timed_out:?}");
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(
            timed_out.stdout.is_empty(),
            "timeout cannot claim a clean respawn check"
        );

        gate.write_all(b"restart\n").unwrap();
        let output = run_step(
            &log_dir,
            "delayed_respawn",
            &[
                "--format",
                "json",
                "--timeout",
                "10",
                "agent",
                "verify",
                "--session",
                &session,
                "--check-respawn",
                "--wait",
                "3",
            ],
            &data_dir,
            &config_dir,
            None,
        );
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(output.status.code(), Some(3), "{report}");
        let requested = chrono::DateTime::parse_from_rfc3339(
            report["verification"]["requested_at"].as_str().unwrap(),
        )
        .unwrap();
        let completed = chrono::DateTime::parse_from_rfc3339(
            report["verification"]["completed_at"].as_str().unwrap(),
        )
        .unwrap();
        assert!((completed - requested).num_milliseconds() >= 3_000);
        assert_eq!(report["respawn_check"]["respawned_count"], 1, "{report}");
        assert_eq!(
            report["respawn_check"]["observation_source"],
            "final_process_snapshot"
        );
        let outcome = &report["action_outcomes"][0];
        assert_eq!(outcome["target"]["pid"], original_pid);
        assert_eq!(outcome["outcome"], "respawned");
        assert_eq!(outcome["respawn_detected"]["parent_pid"], parent_pid);
        assert_eq!(
            outcome["respawn_detected"]["parent_start_id"],
            respawner.parent.identity.start_id.0
        );
        let replacement_pid = outcome["respawn_detected"]["pid"].as_u64().unwrap() as u32;
        assert_born_after_execution(&current_process(replacement_pid), &execution);
        assert_eq!(report["respawn_history"]["new_events"], 1, "{report}");
    }

    #[test]
    fn actual_agent_verify_attributes_respawns_and_ignores_unexecuted_candidates() {
        let data_dir = TempDir::new().unwrap().keep();
        let config_dir = TempDir::new().unwrap().keep();
        let log_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/test-logs/e2e/agent_verify")
            .join(format!("{}-{}", std::process::id(), SessionId::new().0));
        fs::create_dir_all(&log_dir).unwrap();
        write_test_policy(&config_dir);
        let policy_path = config_dir.join("policy.json");
        let mut policy: Policy = serde_json::from_slice(&fs::read(&policy_path).unwrap()).unwrap();
        // This explicit policy permits the PID-scoped disposable fixtures.
        // The probe checks execution plumbing, not default-policy decisions,
        // inference quality or FDR calibration; built-in protection stays enabled.
        policy.guardrails.protected_users.clear();
        policy.guardrails.never_kill_ppid.clear();
        policy.fdr_control.enabled = false;
        policy.data_loss_gates.block_if_recent_io_seconds = Some(1);
        for row in [
            &mut policy.loss_matrix.useful,
            &mut policy.loss_matrix.useful_bad,
            &mut policy.loss_matrix.abandoned,
            &mut policy.loss_matrix.zombie,
        ] {
            row.keep = 1000.0;
            row.kill = 0.0;
            row.pause = Some(1000.0);
            row.throttle = Some(1000.0);
            row.restart = Some(1000.0);
            row.renice = Some(1000.0);
        }
        fs::write(&policy_path, serde_json::to_vec_pretty(&policy).unwrap()).unwrap();

        let (parent_pid, original_pid) = detached_child(
            "first=1; while :; do sleep 1000 </dev/null >/dev/null 2>&1 & child=$!; \
             if [ \"$first\" = 1 ]; then printf '%s %s\\n' \"$$\" \"$child\"; first=0; exec >/dev/null; fi; \
             wait \"$child\"; sleep 0.2; done",
        );
        let respawner = Respawner {
            parent: BoundProcess::bind(live_identity(parent_pid)).expect("bind owned spawner"),
            _initial_child: BoundProcess::bind(live_identity(original_pid))
                .expect("bind owned child"),
        };
        let original = current_process(original_pid);
        assert_eq!(original.ppid.0, parent_pid);
        assert_eq!(original.cmd, "sleep 1000");
        let (_, respawn_plan) = plan_owned(
            &log_dir,
            "respawn_plan",
            original_pid,
            "kill",
            &data_dir,
            &config_dir,
        );
        assert_eq!(
            recorded_state(
                &log_dir,
                "unexecuted_before",
                &data_dir,
                &respawn_plan.session_id
            ),
            SessionState::Planned
        );
        let (unexecuted_output, unexecuted) = verify(
            &log_dir,
            "unexecuted_verify",
            &respawn_plan.session_id,
            &data_dir,
            &config_dir,
        );
        assert_eq!(unexecuted_output.status.code(), Some(0), "{unexecuted}");
        assert!(unexecuted["action_outcomes"].as_array().unwrap().is_empty());
        assert_eq!(unexecuted["verification"]["overall_status"], "success");
        assert_eq!(unexecuted["respawn_check"]["respawned_count"], 0);
        assert_eq!(unexecuted["respawn_check"]["unknown_count"], 0);
        assert!(state_of(original_pid).is_some_and(|state| state != 'Z'));
        assert_eq!(
            recorded_state(
                &log_dir,
                "unexecuted_after",
                &data_dir,
                &respawn_plan.session_id
            ),
            SessionState::Planned
        );

        // Plant a prior failure in the real unexecuted session. A clean verify
        // must not revive it; the positive apply below uses a fresh real plan.
        SessionStore::at_data_dir(&data_dir)
            .open(&SessionId::parse(&respawn_plan.session_id).unwrap())
            .unwrap()
            .update_state(SessionState::Failed)
            .unwrap();
        assert_eq!(
            recorded_state(
                &log_dir,
                "unexecuted_failed_before",
                &data_dir,
                &respawn_plan.session_id
            ),
            SessionState::Failed
        );
        let (failed_unexecuted_output, failed_unexecuted) = verify(
            &log_dir,
            "unexecuted_prior_failed_verify",
            &respawn_plan.session_id,
            &data_dir,
            &config_dir,
        );
        assert_eq!(
            failed_unexecuted_output.status.code(),
            Some(0),
            "{failed_unexecuted}"
        );
        assert!(failed_unexecuted["action_outcomes"]
            .as_array()
            .unwrap()
            .is_empty());
        assert_eq!(failed_unexecuted["respawn_check"]["respawned_count"], 0);
        assert_eq!(failed_unexecuted["respawn_check"]["unknown_count"], 0);
        assert_eq!(
            recorded_state(
                &log_dir,
                "unexecuted_failed_after",
                &data_dir,
                &respawn_plan.session_id
            ),
            SessionState::Failed
        );
        assert!(state_of(original_pid).is_some_and(|state| state != 'Z'));
        let (_, respawn_plan) = plan_owned(
            &log_dir,
            "respawn_execution_plan",
            original_pid,
            "kill",
            &data_dir,
            &config_dir,
        );

        let respawn_execution = apply_owned(
            &log_dir,
            "respawn_apply",
            &respawn_plan,
            &data_dir,
            &config_dir,
        );
        let started = std::time::Instant::now();
        let replacement = loop {
            assert!(
                started.elapsed() < Duration::from_secs(10),
                "owned shell did not respawn child"
            );
            let children =
                fs::read_to_string(format!("/proc/{parent_pid}/task/{parent_pid}/children"))
                    .unwrap();
            let pids: Vec<u32> = children
                .split_whitespace()
                .map(|pid| pid.parse().unwrap())
                .collect();
            if pids.is_empty() {
                std::thread::sleep(Duration::from_millis(20));
                continue;
            }
            let scan = quick_scan(&QuickScanOptions {
                pids,
                include_kernel_threads: false,
                timeout: Some(Duration::from_secs(30)),
                progress: None,
            })
            .unwrap();
            if let Some(process) = scan.processes.into_iter().find(|process| {
                process.ppid.0 == parent_pid
                    && process.pid.0 != original_pid
                    && process.cmd == "sleep 1000"
                    && !process.state.is_zombie()
            }) {
                break process;
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        let _replacement = BoundProcess::bind(live_identity(replacement.pid.0)).unwrap();
        assert_eq!(replacement.uid, original.uid);
        assert_ne!(replacement.start_id, original.start_id);
        assert_born_after_execution(&replacement, &respawn_execution);
        assert_eq!(respawn_execution.parent_pid, Some(parent_pid));
        assert!(respawn_execution
            .parent_identity
            .as_ref()
            .unwrap()
            .matches(&respawner.parent.identity));
        let (respawn_output, respawned) = verify(
            &log_dir,
            "respawn_verify",
            &respawn_plan.session_id,
            &data_dir,
            &config_dir,
        );
        assert_eq!(respawn_output.status.code(), Some(3), "{respawned}");
        assert_eq!(
            respawned["respawn_check"]["respawned_count"], 1,
            "{respawned}"
        );
        assert_eq!(
            respawned["respawn_check"]["unknown_count"], 0,
            "{respawned}"
        );
        assert_eq!(
            recorded_state(
                &log_dir,
                "respawn_verified",
                &data_dir,
                &respawn_plan.session_id
            ),
            SessionState::Failed
        );
        let outcomes = respawned["action_outcomes"].as_array().unwrap();
        assert_eq!(outcomes.len(), 1);
        assert_eq!(outcomes[0]["target"]["pid"], original_pid);
        assert_eq!(outcomes[0]["outcome"], "respawned", "{respawned}");
        assert_eq!(outcomes[0]["verified"], false);
        assert_eq!(outcomes[0]["respawn_detected"]["pid"], replacement.pid.0);
        assert_eq!(outcomes[0]["respawn_detected"]["parent_pid"], parent_pid);
        assert_eq!(
            outcomes[0]["respawn_detected"]["parent_start_id"],
            respawner.parent.identity.start_id.0
        );

        assert_eq!(
            outcomes[0]["respawn_detected"]["parent_role"]["kind"],
            "shell"
        );
        // A second independently executed kill establishes a loop. A new plan
        // must point to the actual shell even when its posterior cannot enter
        // the candidate set. It must never plan an action on that shell.
        let (_, second_plan) = plan_owned(
            &log_dir,
            "second_replacement_plan",
            replacement.pid.0,
            "kill",
            &data_dir,
            &config_dir,
        );
        apply_owned(
            &log_dir,
            "second_replacement_apply",
            &second_plan,
            &data_dir,
            &config_dir,
        );
        let output = run_step(
            &log_dir,
            "second_replacement_verify",
            &[
                "--format",
                "json",
                "agent",
                "verify",
                "--session",
                &second_plan.session_id,
                "--check-respawn",
                "--wait",
                "2",
            ],
            &data_dir,
            &config_dir,
            None,
        );
        let verified: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(output.status.code(), Some(3), "{verified}");
        assert_eq!(verified["action_outcomes"][0]["outcome"], "respawned");
        let replay_path = log_dir.join("review-spawner.replay.json");
        let output = run_step(
            &log_dir,
            "review_spawner_above_candidate_threshold",
            &[
                "--format",
                "json",
                "agent",
                "plan",
                "--pids",
                &parent_pid.to_string(),
                "--min-posterior",
                "1",
                "--brief",
                "--record-replay",
                replay_path.to_str().unwrap(),
            ],
            &data_dir,
            &config_dir,
            None,
        );
        let parent_plan: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(output.status.code(), Some(1), "{parent_plan}");
        let brief = parent_plan["spawner_reviews"].as_array().unwrap();
        assert_eq!(brief.len(), 1, "{parent_plan}");
        assert_eq!(brief[0]["parent_pid"], parent_pid);
        assert_eq!(brief[0]["verified_respawns"], 2);
        let session = SessionId::parse(parent_plan["sid"].as_str().unwrap()).unwrap();
        let handle = SessionStore::at_data_dir(&data_dir).open(&session).unwrap();
        let bytes = fs::read(handle.dir.join("decision/plan.json")).unwrap();
        let document: Value = serde_json::from_slice(&bytes).unwrap();
        let reviews = document["recommendations"]["spawner_reviews"]
            .as_array()
            .unwrap();
        assert_eq!(reviews.len(), 1, "{parent_plan}");
        assert_eq!(reviews[0]["parent"]["pid"], parent_pid);
        assert_eq!(
            reviews[0]["parent"]["start_id"],
            respawner.parent.identity.start_id.0
        );
        assert_eq!(reviews[0]["parent_role"]["kind"], "shell");
        assert_eq!(reviews[0]["detection"]["loop_count"], 2);
        let saved: Plan = serde_json::from_slice(&bytes).unwrap();
        assert!(
            saved.actions.is_empty(),
            "reviewing a spawner authorized an action"
        );
        let capture = pt_core::replay::load_snapshot(&replay_path).unwrap();
        assert!(capture.processes.iter().any(|row| row.pid.0 == parent_pid));
        let recorded = capture.recorded_plan.unwrap();
        assert_eq!(recorded.skipped_decisions, 0);
        assert_eq!(
            serde_json::to_value(recorded.plan).unwrap(),
            serde_json::to_value(saved).unwrap()
        );

        let (_orphan, original_orphan) = orphan(
            "sleep 1000 </dev/null >/dev/null 2>&1 & child=$!; printf '%s %s\\n' \"$$\" \"$child\"",
        );
        let (_, orphan_plan) = plan_owned(
            &log_dir,
            "orphan_plan",
            original_orphan.pid.0,
            "kill",
            &data_dir,
            &config_dir,
        );
        let orphan_execution = apply_owned(
            &log_dir,
            "orphan_apply",
            &orphan_plan,
            &data_dir,
            &config_dir,
        );
        assert!(state_of(original_orphan.pid.0).is_none_or(|state| state == 'Z'));
        assert_eq!(orphan_execution.parent_pid, Some(original_orphan.ppid.0));

        let started = std::time::Instant::now();
        let execution_clock = orphan_execution.execution_clock.as_ref().unwrap();
        loop {
            let now = pt_core::verify::capture_execution_clock().unwrap();
            assert_eq!(now.boot_id, execution_clock.boot_id);
            if now.ticks > execution_clock.ticks {
                break;
            }
            assert!(started.elapsed() < Duration::from_secs(5));
            std::thread::sleep(Duration::from_millis(20));
        }

        // Both challenges are born after the real kill. One has the exact
        // command but another parent; the other shares the adopter but only
        // contains the killed command as a substring.
        let same_command = ForeignTarget::spawn("sleep 1000");
        let same_command_record = current_process(same_command.pid);
        assert_eq!(same_command_record.cmd, original_orphan.cmd);
        assert_eq!(same_command_record.uid, original_orphan.uid);
        assert_ne!(same_command_record.ppid, original_orphan.ppid);
        assert_born_after_execution(&same_command_record, &orphan_execution);
        let (_collision, collision) = orphan(
            "sleep 10000 </dev/null >/dev/null 2>&1 & child=$!; printf '%s %s\\n' \"$$\" \"$child\"",
        );
        assert_eq!(collision.ppid, original_orphan.ppid);
        assert_eq!(collision.uid, original_orphan.uid);
        assert!(collision.cmd.contains(&original_orphan.cmd));
        assert_ne!(collision.cmd, original_orphan.cmd);
        assert_born_after_execution(&collision, &orphan_execution);
        fs::write(
            log_dir.join("live-respawn-and-challenges.json"),
            serde_json::to_vec_pretty(&serde_json::json!({
                "original": original,
                "replacement": replacement,
                "original_orphan": original_orphan,
                "same_command_other_parent": same_command_record,
                "substring_collision_same_parent": collision,
            }))
            .unwrap(),
        )
        .unwrap();
        let (orphan_output, orphan_report) = verify(
            &log_dir,
            "orphan_verify_with_collisions",
            &orphan_plan.session_id,
            &data_dir,
            &config_dir,
        );
        assert_eq!(orphan_output.status.code(), Some(0), "{orphan_report}");
        assert_eq!(
            orphan_report["respawn_check"]["respawned_count"], 0,
            "{orphan_report}"
        );
        assert_eq!(orphan_report["respawn_check"]["unknown_count"], 0);
        let outcomes = orphan_report["action_outcomes"].as_array().unwrap();
        assert_eq!(outcomes.len(), 1);
        assert_eq!(outcomes[0]["target"]["pid"], original_orphan.pid.0);
        assert_eq!(outcomes[0]["outcome"], "confirmed_dead", "{orphan_report}");
        assert_eq!(outcomes[0]["verified"], true);
        assert!(outcomes[0].get("respawn_detected").is_none());
        assert!(orphan_report["resource_summary"]
            .get("expected_freed_mb")
            .is_some());
        assert!(orphan_report["resource_summary"]
            .get("memory_freed_mb")
            .is_none());
        assert!(same_command.alive());
        assert!(!current_process(collision.pid.0).state.is_zombie());

        // Corrupt observations must not replace the real successful report.
        // These are explicit subprocess fault injections, not live process proof.
        let handle = SessionStore::at_data_dir(&data_dir)
            .open(&SessionId::parse(&orphan_plan.session_id).unwrap())
            .unwrap();
        let plan_path = handle.dir.join("decision/plan.json");
        let original_plan = fs::read(&plan_path).unwrap();
        let verification_path = handle.dir.join("action/verifications.json");
        let original_verification = fs::read(&verification_path).unwrap();
        let original_manifest = fs::read(handle.manifest_path()).unwrap();
        let mut wrong_session: Value = serde_json::from_slice(&original_plan).unwrap();
        wrong_session["session_id"] = Value::String(respawn_plan.session_id.clone());
        fs::write(&plan_path, serde_json::to_vec(&wrong_session).unwrap()).unwrap();
        let refused = run_step(
            &log_dir,
            "wrong_session_verify",
            &["agent", "verify", "--session", &orphan_plan.session_id],
            &data_dir,
            &config_dir,
            None,
        );
        assert_eq!(refused.status.code(), Some(20), "{refused:?}");
        assert!(String::from_utf8_lossy(&refused.stderr).contains("does not match"));
        assert!(refused.stdout.is_empty());
        assert_eq!(fs::read(&verification_path).unwrap(), original_verification);
        assert_eq!(fs::read(handle.manifest_path()).unwrap(), original_manifest);
        fs::write(&plan_path, &original_plan).unwrap();

        use std::os::unix::fs::PermissionsExt;
        for (step, script, message) in [
            (
                "failed_ps_verify",
                "#!/bin/sh\nexit 7\n",
                "full process snapshot exited",
            ),
            (
                "malformed_ps_verify",
                "#!/bin/sh\nprintf '%s\\n' 'malformed process row'\n",
                "incomplete process snapshot",
            ),
            (
                "empty_ps_verify",
                "#!/bin/sh\nexit 0\n",
                "full process snapshot contains no processes",
            ),
        ] {
            let probe_dir = log_dir.join(step);
            fs::create_dir(&probe_dir).unwrap();
            let ps_path = probe_dir.join("ps");
            fs::write(&ps_path, script).unwrap();
            fs::set_permissions(&ps_path, fs::Permissions::from_mode(0o700)).unwrap();
            let path =
                std::env::join_paths(std::iter::once(probe_dir).chain(std::env::split_paths(
                    &std::env::var_os("PATH").expect("actual executable search path"),
                )))
                .unwrap();
            let refused = run_step(
                &log_dir,
                step,
                &["agent", "verify", "--session", &orphan_plan.session_id],
                &data_dir,
                &config_dir,
                Some(&path),
            );
            assert_eq!(refused.status.code(), Some(20), "{refused:?}");
            assert!(String::from_utf8_lossy(&refused.stderr).contains(message));
            assert!(refused.stdout.is_empty());
            assert_eq!(fs::read(&verification_path).unwrap(), original_verification);
            assert_eq!(fs::read(handle.manifest_path()).unwrap(), original_manifest);
        }
        let (restored_output, restored) = verify(
            &log_dir,
            "restored_valid_observation_verify",
            &orphan_plan.session_id,
            &data_dir,
            &config_dir,
        );
        assert_eq!(restored_output.status.code(), Some(0), "{restored}");
        assert_eq!(restored["action_outcomes"][0]["verified"], true);

        policy
            .guardrails
            .force_review_patterns
            .push(pt_core::config::policy::PatternEntry {
                pattern: "^sleep 1000$".into(),
                kind: pt_core::config::policy::PatternKind::Regex,
                case_insensitive: false,
                notes: Some("test-owned target requires review".into()),
            });
        fs::write(&policy_path, serde_json::to_vec_pretty(&policy).unwrap()).unwrap();
        let (review_document, review_plan) = plan_owned(
            &log_dir,
            "review_plan",
            same_command.pid,
            "review",
            &data_dir,
            &config_dir,
        );
        assert_eq!(
            review_document["candidates"][0]["recommended_action"], "review",
            "{review_document}"
        );
        assert!(review_plan.actions.is_empty());
        assert_eq!(
            recorded_state(
                &log_dir,
                "review_before",
                &data_dir,
                &review_plan.session_id
            ),
            SessionState::Planned
        );
        let (review_output, review_report) = verify(
            &log_dir,
            "review_verify",
            &review_plan.session_id,
            &data_dir,
            &config_dir,
        );
        assert_eq!(review_output.status.code(), Some(0), "{review_report}");
        assert!(review_report["action_outcomes"]
            .as_array()
            .unwrap()
            .is_empty());
        assert_eq!(review_report["verification"]["overall_status"], "success");
        assert_eq!(review_report["respawn_check"]["respawned_count"], 0);
        assert_eq!(review_report["respawn_check"]["unknown_count"], 0);
        assert_eq!(
            recorded_state(&log_dir, "review_after", &data_dir, &review_plan.session_id),
            SessionState::Planned
        );
        assert!(same_command.alive(), "review-only target must remain alive");

        SessionStore::at_data_dir(&data_dir)
            .open(&SessionId::parse(&review_plan.session_id).unwrap())
            .unwrap()
            .update_state(SessionState::Failed)
            .unwrap();
        assert_eq!(
            recorded_state(
                &log_dir,
                "review_failed_before",
                &data_dir,
                &review_plan.session_id
            ),
            SessionState::Failed
        );
        let (failed_review_output, failed_review) = verify(
            &log_dir,
            "review_prior_failed_verify",
            &review_plan.session_id,
            &data_dir,
            &config_dir,
        );
        assert_eq!(
            failed_review_output.status.code(),
            Some(0),
            "{failed_review}"
        );
        assert!(failed_review["action_outcomes"]
            .as_array()
            .unwrap()
            .is_empty());
        assert_eq!(failed_review["respawn_check"]["respawned_count"], 0);
        assert_eq!(failed_review["respawn_check"]["unknown_count"], 0);
        assert_eq!(
            recorded_state(
                &log_dir,
                "review_failed_after",
                &data_dir,
                &review_plan.session_id
            ),
            SessionState::Failed
        );
        assert!(
            same_command.alive(),
            "prior failure must not turn review into execution"
        );
    }
}
