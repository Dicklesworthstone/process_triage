#![cfg(all(feature = "daemon", unix))]

//! E2E tests for dormant daemon behavior (feature-gated behind `daemon`).
//!
//! These tests exercise the CLI daemon loop end-to-end (spawn process, write
//! config, observe state/inbox artifacts), without requiring any UI.

use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::ops::{Deref, DerefMut};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use tempfile::TempDir;

fn write_daemon_json_config(config_dir: &Path, content: &str) {
    fs::create_dir_all(config_dir).expect("create config dir");
    fs::write(config_dir.join("daemon.json"), content).expect("write daemon.json");
}

fn write_config_file(config_dir: &Path, name: &str, content: &str) {
    fs::create_dir_all(config_dir).expect("create config dir");
    fs::write(config_dir.join(name), content).expect("write config file");
}

fn daemon_pid_path(data_dir: &Path) -> PathBuf {
    data_dir.join("daemon").join("daemon.pid")
}

fn daemon_state_path(data_dir: &Path) -> PathBuf {
    data_dir.join("daemon").join("state.json")
}

fn inbox_items_path(data_dir: &Path) -> PathBuf {
    data_dir.join("inbox").join("items.jsonl")
}

fn acquire_global_lock(data_dir: &Path) -> std::fs::File {
    use std::os::unix::io::AsRawFd;

    let path = data_dir.join(".pt-lock");
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create lock dir");
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)
        .expect("open lock file");

    let fd = file.as_raw_fd();
    let rc = unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) };
    assert_eq!(rc, 0, "expected to acquire global lock at {:?}", path);
    file
}

fn acquire_daemon_pid_lock(data_dir: &Path) -> std::fs::File {
    use std::os::unix::io::AsRawFd;

    let path = data_dir.join("daemon").join("daemon.pid.lock");
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create daemon pid lock dir");
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)
        .expect("open daemon pid lock file");

    let fd = file.as_raw_fd();
    let rc = unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) };
    assert_eq!(rc, 0, "expected to acquire daemon pid lock at {:?}", path);
    file
}

fn read_diagnostic(path: &Path) -> Value {
    match fs::read_to_string(path) {
        Ok(content) => json!({ "path": path, "contents": content }),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            json!({ "path": path, "missing": true })
        }
        Err(error) => json!({
            "path": path, "read_error": error.to_string(),
            "error_kind": format!("{:?}", error.kind()), "os_error": error.raw_os_error()
        }),
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn observed_priority(pid: u32) -> Value {
    // SAFETY: this observes priority only. Thread-local errno distinguishes a
    // legitimate nice -1 from an observation error.
    unsafe {
        #[cfg(target_os = "linux")]
        let errno = libc::__errno_location();
        #[cfg(target_os = "macos")]
        let errno = libc::__error();
        *errno = 0;
        let nice = libc::getpriority(libc::PRIO_PROCESS, pid as libc::id_t);
        if *errno != 0 {
            json!({ "error": std::io::Error::last_os_error().to_string(), "os_error": *errno })
        } else {
            json!({ "nice": nice })
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn observed_priority(_pid: u32) -> Value {
    json!({ "unsupported": true })
}

fn observed_process(pid: u32) -> Value {
    #[cfg(target_os = "linux")]
    {
        let stat = read_diagnostic(Path::new(&format!("/proc/{pid}/stat")));
        let status = read_diagnostic(Path::new(&format!("/proc/{pid}/status")));
        let parsed_stat = match stat.get("contents").and_then(Value::as_str) {
            Some(content) => match pt_core::collect::parse_proc_stat_content(content) {
                Some(parsed) => json!({ "record": parsed }),
                None => json!({ "parse_error": "invalid proc stat" }),
            },
            None => json!({ "unavailable": true }),
        };
        let parsed_status = match status.get("contents").and_then(Value::as_str) {
            Some(content) => {
                match pt_core::collect::proc_parsers::parse_proc_status_content(content) {
                    Some(parsed) => json!({ "record": parsed }),
                    None => json!({ "parse_error": "invalid proc status" }),
                }
            }
            None => json!({ "unavailable": true }),
        };
        json!({
            "pid": pid, "priority": observed_priority(pid),
            "stat": stat, "status": status, "parsed_stat": parsed_stat,
            "parsed_status": parsed_status,
            "boot_id": read_diagnostic(Path::new("/proc/sys/kernel/random/boot_id"))
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        json!({ "pid": pid, "priority": observed_priority(pid), "identity_probe_unsupported": true })
    }
}

fn fixture_artifact_dir(data_dir: &Path) -> PathBuf {
    let path = data_dir
        .join("daemon-fixture-logs")
        .join(uuid::Uuid::new_v4().to_string());
    fs::create_dir_all(&path).expect("create retained daemon artifact directory");
    path
}

struct OwnedDaemon {
    child: Child,
    data_dir: PathBuf,
    config_dir: PathBuf,
    artifact_dir: PathBuf,
}

impl OwnedDaemon {
    fn record_observation(&mut self, phase: &str, elapsed: Duration) -> Value {
        let child_status = match self.child.try_wait() {
            Ok(Some(status)) => {
                json!({ "running": false, "code": status.code(), "signal": status.signal() })
            }
            Ok(None) => json!({ "running": true }),
            Err(error) => {
                json!({ "status_error": error.to_string(), "os_error": error.raw_os_error() })
            }
        };
        let state = read_diagnostic(&daemon_state_path(&self.data_dir));
        let parsed_state = match state.get("contents").and_then(Value::as_str) {
            Some(content) => match serde_json::from_str::<Value>(content) {
                Ok(value) => json!({ "value": value }),
                Err(error) => json!({ "parse_error": error.to_string() }),
            },
            None => json!({ "unavailable": true }),
        };
        let process = if child_status.get("running").and_then(Value::as_bool) == Some(true) {
            observed_process(self.child.id())
        } else {
            json!({ "pid": self.child.id(), "unavailable_reason": "owned child exited or status unknown" })
        };
        let observation = json!({
            "phase": phase, "elapsed_ms": elapsed.as_millis(),
            "timestamp": chrono::Utc::now().to_rfc3339(),
            "child": child_status, "process": process,
            "data_dir": self.data_dir, "config_dir": self.config_dir,
            "pid_file": read_diagnostic(&daemon_pid_path(&self.data_dir)),
            "state": state, "parsed_state": parsed_state,
            "inbox": read_diagnostic(&inbox_items_path(&self.data_dir)),
            "config": read_diagnostic(&self.config_dir.join("daemon.json")),
            "stdout": read_diagnostic(&self.artifact_dir.join("stdout.json")),
            "stderr": read_diagnostic(&self.artifact_dir.join("stderr.jsonl")),
            "artifact_dir": self.artifact_dir
        });
        let line = serde_json::to_string(&observation).expect("serialize daemon observation");
        eprintln!("{line}");
        let mut file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.artifact_dir.join("observations.jsonl"))
            .expect("open retained daemon observations");
        writeln!(file, "{line}").expect("write retained daemon observation");
        file.flush().expect("flush retained daemon observation");
        observation
    }
}

impl Deref for OwnedDaemon {
    type Target = Child;

    fn deref(&self) -> &Child {
        &self.child
    }
}

impl DerefMut for OwnedDaemon {
    fn deref_mut(&mut self) -> &mut Child {
        &mut self.child
    }
}

impl Drop for OwnedDaemon {
    fn drop(&mut self) {
        // An unreaped direct child keeps its PID bound to the original owned
        // incarnation. A cached exit status means no further signal is allowed.
        match self.child.try_wait() {
            Ok(Some(_)) => {}
            Ok(None) => {
                if let Err(error) = self.child.kill() {
                    eprintln!(
                        "owned daemon {} cleanup kill failed: {error}",
                        self.child.id()
                    );
                }
                if let Err(error) = self.child.wait() {
                    eprintln!(
                        "owned daemon {} cleanup wait failed: {error}",
                        self.child.id()
                    );
                }
            }
            Err(error) => {
                eprintln!(
                    "owned daemon {} cleanup status unknown; no signal sent: {error}",
                    self.child.id()
                );
            }
        }
    }
}

fn start_daemon_foreground(config_dir: &Path, data_dir: &Path) -> OwnedDaemon {
    start_daemon_with_registration(config_dir, data_dir, None)
}

fn start_daemon_with_registration(
    config_dir: &Path,
    data_dir: &Path,
    registration: Option<std::os::unix::net::UnixStream>,
) -> OwnedDaemon {
    use std::os::fd::OwnedFd;

    let exe = assert_cmd::cargo::cargo_bin!("pt-core");
    let mut cmd = Command::new(exe);
    cmd.args([
        "--format",
        "json",
        "--config",
        config_dir.to_string_lossy().as_ref(),
        "daemon",
        "start",
        "--foreground",
    ]);
    if let Some(socket) = registration {
        cmd.arg("--wait-for-registration")
            .stdin(OwnedFd::from(socket));
    } else {
        cmd.stdin(Stdio::null());
    }

    cmd.env("PROCESS_TRIAGE_DATA", data_dir);
    cmd.env("PROCESS_TRIAGE_CONFIG", config_dir);
    // The daemon loop uses the global lock directly; make sure we do not skip it.
    cmd.env_remove("PT_SKIP_GLOBAL_LOCK");

    let artifact_dir = fixture_artifact_dir(data_dir);
    let stdout = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(artifact_dir.join("stdout.json"))
        .expect("create retained daemon stdout");
    let stderr = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(artifact_dir.join("stderr.jsonl"))
        .expect("create retained daemon stderr");
    cmd.stdout(stdout).stderr(stderr);
    let invocation = json!({
        "executable": cmd.get_program().to_string_lossy(),
        "argv": cmd.get_args().map(|arg| arg.to_string_lossy().into_owned()).collect::<Vec<_>>(),
        "config_dir": config_dir, "data_dir": data_dir,
        "overrides": { "PROCESS_TRIAGE_DATA": data_dir, "PROCESS_TRIAGE_CONFIG": config_dir,
            "PT_SKIP_GLOBAL_LOCK": null },
        "caller_pid": std::process::id(),
        // SAFETY: geteuid only observes the test's current owner.
        "caller_uid": unsafe { libc::geteuid() },
        "caller_thread_priority": observed_priority(0)
    });
    fs::write(
        artifact_dir.join("invocation.json"),
        serde_json::to_vec_pretty(&invocation).expect("serialize daemon invocation"),
    )
    .expect("write retained daemon invocation");
    let mut daemon = OwnedDaemon {
        child: cmd.spawn().expect("spawn daemon"),
        data_dir: data_dir.to_path_buf(),
        config_dir: config_dir.to_path_buf(),
        artifact_dir,
    };
    daemon.record_observation("spawned", Duration::ZERO);
    daemon
}

fn run_daemon_cli(
    config_dir: &Path,
    data_dir: &Path,
    daemon_args: &[&str],
) -> std::process::Output {
    let exe = assert_cmd::cargo::cargo_bin!("pt-core");
    let mut cmd = Command::new(exe);
    cmd.arg("--format")
        .arg("json")
        .arg("--config")
        .arg(config_dir)
        .env("PROCESS_TRIAGE_DATA", data_dir)
        .env("PROCESS_TRIAGE_CONFIG", config_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    cmd.args(daemon_args);
    let artifact_dir = fixture_artifact_dir(data_dir);
    let argv = cmd
        .get_args()
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect::<Vec<_>>();
    let started = Instant::now();
    let output = cmd.output().expect("run pt-core daemon command");
    fs::write(artifact_dir.join("stdout.json"), &output.stdout).expect("retain daemon CLI stdout");
    fs::write(artifact_dir.join("stderr.jsonl"), &output.stderr).expect("retain daemon CLI stderr");
    let record = json!({
        "executable": exe, "argv": argv, "data_dir": data_dir, "config_dir": config_dir,
        "caller_uid": unsafe { libc::geteuid() }, "caller_thread_priority": observed_priority(0),
        "elapsed_ms": started.elapsed().as_millis(), "exit": output.status.code(),
        "signal": output.status.signal(), "artifact_dir": artifact_dir,
        "pid_file": read_diagnostic(&daemon_pid_path(data_dir)),
        "state": read_diagnostic(&daemon_state_path(data_dir))
    });
    fs::write(
        artifact_dir.join("invocation.json"),
        serde_json::to_vec_pretty(&record).expect("serialize daemon CLI invocation"),
    )
    .expect("retain daemon CLI invocation");
    eprintln!("{record}");
    output
}

fn incident_session_fixture(
    data_dir: &Path,
) -> (
    pt_common::SessionId,
    PathBuf,
    pt_core::daemon::IncidentRecord,
) {
    use pt_core::daemon::{IncidentPlannerAttempt, IncidentRecord, IncidentSample};
    use pt_core::decision::pressure_regime::{Regime, RegimeKind, Severity};
    use pt_core::session::{SessionManifest, SessionMode, SessionState, SessionStore};

    let id = pt_common::SessionId::new();
    let store = SessionStore::at_data_dir(data_dir);
    let mut manifest = SessionManifest::new(&id, None, SessionMode::DaemonAlert, None);
    manifest.record_state(SessionState::Scanning);
    let handle = store.create(&manifest).expect("create incident session");
    let sample = IncidentSample {
        timestamp: "2026-11-23T00:00:00Z".into(),
        pressure: Some(
            serde_json::from_value(json!({
                "sampled_at_ms": 1795392000000_u64,
                "cpus": 4,
                "cpu": {"some": {"avg10": 40.0, "avg60": 40.0, "avg300": 20.0, "total_us": 50000}},
                "load": {"one": 8.0, "five": 4.0, "fifteen": 2.0},
                "unavailable": [{
                    "source": "memory",
                    "reason": "cannot read /home/incident-private-customer/pressure"
                }]
            }))
            .unwrap(),
        ),
        process_census: None,
        memory_mode: Some(pt_core::decision::mem_pressure::PressureMode::Emergency),
        observed_live: true,
        unavailable_reason: None,
    };
    let record = IncidentRecord {
        schema_version: 1,
        session_id: id.0.clone(),
        revision: 2,
        opened_at: sample.timestamp.clone(),
        last_observed_at: sample.timestamp.clone(),
        recovered_at: None,
        causes: vec![Regime {
            kind: RegimeKind::MemoryExhaustion,
            severity: Severity::Crit,
            sustained: true,
            explanation: "Memory usage exceeds the critical threshold".into(),
        }],
        memory_emergency: true,
        before: [sample.clone()].into(),
        after: [sample].into(),
        planner_attempts: [IncidentPlannerAttempt {
            timestamp: "2026-11-23T00:00:00Z".into(),
            status: pt_core::daemon::escalation::EscalationStatus::Deferred,
            reason: "global action lock is held".into(),
            session_id: None,
            plan: None,
        }]
        .into(),
        mitigation_admissions: Vec::new(),
        samples_observed: 2,
        samples_dropped: 0,
        planner_attempts_dropped: 0,
    };
    let path = handle.dir.join("incident.json");
    fs::write(&path, serde_json::to_vec(&record).unwrap()).unwrap();
    (id, path, record)
}

#[test]
fn incident_evidence_is_visible_and_exportable_without_a_plan() {
    let temp = TempDir::new().unwrap();
    let config_dir = temp.path().join("config");
    let data_dir = temp.path().join("data");
    fs::create_dir_all(&config_dir).unwrap();
    let (id, _, record) = incident_session_fixture(&data_dir);
    let output = run_daemon_cli(
        &config_dir,
        &data_dir,
        &["agent", "sessions", "--session", &id.0],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let summary: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(summary["incident"]["session_id"], id.0);
    assert_eq!(summary["incident"]["latest_planner_status"], "deferred");
    assert_eq!(summary["incident"]["samples_observed"], 2);
    assert_eq!(summary["resumable"], false);
    assert_eq!(summary["phase"], "incident");
    assert!(summary["resume_command"].is_null());
    assert!(summary.get("incident_detail").is_none());
    assert!(summary["incident_detail_command"]
        .as_str()
        .unwrap()
        .contains("--detail"));

    let output = run_daemon_cli(
        &config_dir,
        &data_dir,
        &["agent", "sessions", "--session", &id.0, "--detail"],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let detail: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        detail["incident_detail"],
        serde_json::to_value(&record).unwrap()
    );
    assert!(detail.get("plan").is_none());

    for format in ["md", "jsonl"] {
        let output = Command::new(assert_cmd::cargo::cargo_bin!("pt-core"))
            .args(["--format", format, "agent", "sessions", "--session", &id.0])
            .env("PROCESS_TRIAGE_DATA", &data_dir)
            .env("PROCESS_TRIAGE_CONFIG", &config_dir)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let text = String::from_utf8(output.stdout).unwrap();
        if format == "md" {
            assert!(text.contains("Critical Pressure Incident"));
            assert!(text.contains("--detail"));
            assert!(!text.contains("Resume with:"));
        } else {
            assert_eq!(text.lines().count(), 1);
            assert_eq!(
                serde_json::from_str::<Value>(&text).unwrap()["incident"]["samples_observed"],
                2
            );
        }
    }

    for profile in ["safe", "forensic", "minimal"] {
        let path = temp.path().join(format!("incident-{profile}.ptb"));
        let output = run_daemon_cli(
            &config_dir,
            &data_dir,
            &[
                "bundle",
                "create",
                "--session",
                &id.0,
                "--profile",
                profile,
                "--output",
                path.to_str().unwrap(),
            ],
        );
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let mut reader = pt_bundle::BundleReader::open(&path).unwrap();
        assert!(reader.verify_all().is_empty());
        if profile == "minimal" {
            assert!(reader.read_raw("incident.json").is_err());
            assert!(reader.read_json::<Value>("summary.json").is_ok());
        } else {
            let exported: Value = reader.read_json("incident.json").unwrap();
            assert_eq!(exported["samples_observed"], 2);
            assert_eq!(exported["after"].as_array().unwrap().len(), 1);
            assert_eq!(exported["planner_attempts"][0]["status"], "deferred");
            assert_eq!(exported["opened_at"], record.opened_at);
            assert_eq!(
                exported["after"][0]["pressure"]["cpu"]["some"]["total_us"],
                50000
            );
            assert_eq!(exported["after"][0]["pressure"]["load"]["one"], 8.0);
            assert_eq!(exported["after"][0]["memory_mode"], "Emergency");
            // Even forensic exports apply the normal free-text policy to
            // diagnostic strings; structural fields and readings remain usable.
            assert!(!exported.to_string().contains("incident-private-customer"));
            assert!(serde_json::from_value::<pt_core::daemon::IncidentRecord>(exported).is_ok());
        }
    }
}

#[test]
fn incident_evidence_inspection_and_export_refuse_invalid_artifacts() {
    let temp = TempDir::new().unwrap();
    let config_dir = temp.path().join("config");
    fs::create_dir_all(&config_dir).unwrap();
    for defect in ["missing", "mismatched", "symlink", "oversized", "malformed"] {
        let data_dir = temp.path().join(defect);
        let (id, path, mut record) = incident_session_fixture(&data_dir);
        // Retain the valid evidence while installing each broken fixture.
        let original = path.with_extension("original.json");
        fs::rename(&path, &original).unwrap();
        match defect {
            "missing" => {}
            "mismatched" => {
                record.session_id = pt_common::SessionId::new().0;
                fs::write(&path, serde_json::to_vec(&record).unwrap()).unwrap();
            }
            "symlink" => std::os::unix::fs::symlink(&original, &path).unwrap(),
            "oversized" => {
                fs::write(&path, vec![b' '; pt_core::daemon::INCIDENT_MAX_BYTES + 1]).unwrap()
            }
            "malformed" => fs::write(&path, b"{not-json").unwrap(),
            _ => unreachable!(),
        }
        let output = run_daemon_cli(
            &config_dir,
            &data_dir,
            &["agent", "sessions", "--session", &id.0, "--detail"],
        );
        assert!(!output.status.success(), "{defect} inspection must fail");
        assert!(String::from_utf8_lossy(&output.stderr).contains("incident"));
        assert!(!String::from_utf8_lossy(&output.stdout).contains("incident-private-customer"));
        let bundle = temp.path().join(format!("{defect}.ptb"));
        let output = run_daemon_cli(
            &config_dir,
            &data_dir,
            &[
                "bundle",
                "create",
                "--session",
                &id.0,
                "--output",
                bundle.to_str().unwrap(),
            ],
        );
        assert!(!output.status.success(), "{defect} export must fail");
        assert!(!bundle.exists(), "{defect} must not publish a bundle");
    }
}

fn send_signal(child: &mut OwnedDaemon, signal: i32) {
    assert!(
        child
            .try_wait()
            .expect("check owned child before signal")
            .is_none(),
        "refusing signal to an already reaped daemon child"
    );
    let pid = child.id() as i32;
    let rc = unsafe { libc::kill(pid, signal) };
    assert_eq!(
        rc,
        0,
        "failed to send signal {} to pid {}: {}",
        signal,
        pid,
        std::io::Error::last_os_error()
    );
}

fn send_sigterm(child: &mut OwnedDaemon) {
    send_signal(child, libc::SIGTERM);
}

fn wait_for<F: FnMut(&mut OwnedDaemon) -> bool>(
    child: &mut OwnedDaemon,
    timeout: Duration,
    phase: &str,
    mut f: F,
) {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if f(child) && start.elapsed() < timeout {
            child.record_observation(phase, start.elapsed());
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let observation = child.record_observation(phase, start.elapsed());
    panic!("daemon phase {phase} timed out after {timeout:?}: {observation}");
}

fn read_jsonl_items(path: &Path) -> Vec<Value> {
    let content = fs::read_to_string(path).expect("read jsonl");
    content
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|line| serde_json::from_str::<Value>(line).expect("valid JSONL line"))
        .collect()
}

fn state_tick_count(state_path: &Path) -> u64 {
    let state: Value =
        serde_json::from_slice(&fs::read(state_path).expect("read daemon state")).unwrap();
    state["daemon"]["tick_count"]
        .as_u64()
        .expect("recorded daemon tick count")
}

fn state_has_event(state_path: &Path, event_type: &str) -> bool {
    let content = match fs::read_to_string(state_path) {
        Ok(content) => content,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return false,
        Err(error) => panic!(
            "failed to read daemon state {}: {error}",
            state_path.display()
        ),
    };
    let json = serde_json::from_str::<Value>(&content).unwrap_or_else(|error| {
        panic!(
            "invalid daemon state {}: {error}; contents={content}",
            state_path.display()
        )
    });
    let events = json
        .get("daemon")
        .and_then(|d| d.get("recent_events"))
        .and_then(|e| e.as_array())
        .expect("recorded daemon state must contain recent_events");
    events.iter().any(|ev| {
        ev.get("event_type")
            .and_then(|t| t.as_str())
            .map(|t| t == event_type)
            .unwrap_or(false)
    })
}

#[test]
fn daemon_start_fails_when_pid_lock_is_held() {
    let data_dir = TempDir::new().expect("temp data dir").keep();
    let config_dir = TempDir::new().expect("temp config dir").keep();

    write_daemon_json_config(
        &config_dir,
        r#"{
  "tick_interval_secs": 30,
  "max_cpu_percent": 1000.0,
  "max_rss_mb": 4096,
  "triggers": {
    "ewma_alpha": 0.3,
    "load_threshold": 9999.0,
    "memory_threshold": 9999.0,
    "orphan_threshold": 9999999,
    "sustained_ticks": 1,
    "cooldown_ticks": 10
  },
  "escalation": {
    "min_interval_secs": 0,
    "allow_auto_mitigation": false,
    "max_deep_scan_targets": 1
  },
  "notifications": {
    "enabled": false,
    "desktop": false,
    "notify_cmd": null,
    "notify_arg": []
  }
}"#,
    );

    let _pid_lock = acquire_daemon_pid_lock(&data_dir);
    let mut child = start_daemon_foreground(&config_dir, &data_dir);

    wait_for(
        &mut child,
        Duration::from_secs(10),
        "pid_lock_refusal",
        |child| child.try_wait().expect("query child status").is_some(),
    );
    let status = child.wait().expect("wait for daemon exit status");
    // ExitCode::LockError == 14.
    assert_eq!(
        status.code(),
        Some(14),
        "daemon should exit with lock contention when daemon pid lock is held"
    );
    assert!(
        !daemon_pid_path(&data_dir).exists(),
        "daemon pid file should not be written when pid lock acquisition fails"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn shadow_daemon_service_operations_preview_manager_and_file_changes() {
    let home = TempDir::new().unwrap();
    let config = home.path().join("config");
    let preview = |args: &[&str]| {
        let output = Command::new(assert_cmd::cargo::cargo_bin!("pt-core"))
            .args(["--format", "json", "--shadow", "--config"])
            .arg(&config)
            .arg("daemon")
            .args(args)
            .env("HOME", home.path())
            .env("XDG_CONFIG_HOME", &config)
            .env("XDG_RUNTIME_DIR", home.path())
            .env(
                "DBUS_SESSION_BUS_ADDRESS",
                format!("unix:path={}/absent-bus", home.path().display()),
            )
            .env("PROCESS_TRIAGE_DATA", home.path().join("data"))
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let response: Value = serde_json::from_slice(&output.stdout).unwrap();
        let report = &response["service"];
        assert_eq!(report["dry_run"], true);
        assert_eq!(report["changed"], false);
        assert!(report["results"].as_array().unwrap().is_empty());
        report.clone()
    };
    let install = preview(&["install", "--activate"]);
    assert!(!install["commands"].as_array().unwrap().is_empty());
    let path = PathBuf::from(install["path"].as_str().unwrap());
    assert!(path.starts_with(&config));
    assert!(!path.exists());

    let definition = install["definition"].as_str().unwrap();
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    use std::os::unix::fs::PermissionsExt;
    fs::write(&path, definition).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let uninstall = preview(&["uninstall"]);
    assert_eq!(uninstall["installed"], true);
    assert_eq!(fs::read_to_string(path).unwrap(), definition);
}

#[test]
fn background_worker_waits_for_acknowledgement_before_the_first_tick() {
    use std::io::Read;
    use std::os::unix::net::UnixStream;

    for acknowledge in [false, true] {
        let data = TempDir::new().unwrap();
        let config = TempDir::new().unwrap();
        let (mut launcher, worker) = UnixStream::pair().unwrap();
        launcher
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut child = start_daemon_with_registration(config.path(), data.path(), Some(worker));
        let mut ready = [0u8];
        launcher.read_exact(&mut ready).unwrap();
        assert_eq!(&ready, b"R");
        let pid_path = daemon_pid_path(data.path());
        let state_path = daemon_state_path(data.path());
        assert_eq!(
            fs::read_to_string(&pid_path).unwrap(),
            child.id().to_string()
        );
        assert!(!state_path.exists());
        if acknowledge {
            launcher.write_all(b"R").unwrap();
            wait_for(&mut child, Duration::from_secs(10), "registered_tick", |_| {
                state_path.exists()
            });
            send_sigterm(&mut child);
        }
        drop(launcher);
        wait_for(
            &mut child,
            Duration::from_secs(10),
            "registered_exit",
            |child| child.try_wait().unwrap().is_some(),
        );
        assert_eq!(child.wait().unwrap().success(), acknowledge);
        assert!(!pid_path.exists());
        assert_eq!(state_path.exists(), acknowledge);
    }
}

#[test]
fn daemon_background_start_reports_lock_error_when_pid_lock_is_held() {
    let data_dir = TempDir::new().expect("temp data dir").keep();
    let config_dir = TempDir::new().expect("temp config dir").keep();

    write_daemon_json_config(
        &config_dir,
        r#"{
  "tick_interval_secs": 30,
  "max_cpu_percent": 1000.0,
  "max_rss_mb": 4096,
  "triggers": {
    "ewma_alpha": 0.3,
    "load_threshold": 9999.0,
    "memory_threshold": 9999.0,
    "orphan_threshold": 9999999,
    "sustained_ticks": 1,
    "cooldown_ticks": 10
  },
  "escalation": {
    "min_interval_secs": 0,
    "allow_auto_mitigation": false,
    "max_deep_scan_targets": 1
  },
  "notifications": {
    "enabled": false,
    "desktop": false,
    "notify_cmd": null,
    "notify_arg": []
  }
}"#,
    );

    let _pid_lock = acquire_daemon_pid_lock(&data_dir);
    let output = run_daemon_cli(&config_dir, &data_dir, &["daemon", "start"]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let stdout = String::from_utf8_lossy(&output.stdout);

    // ExitCode::LockError == 14.
    assert_eq!(
        output.status.code(),
        Some(14),
        "background daemon start should surface lock contention (stdout={stdout:?}, stderr={stderr:?})"
    );
    assert!(
        !daemon_pid_path(&data_dir).exists(),
        "background start should not leave daemon pid file when pid lock is held"
    );
}

#[test]
fn daemon_stop_preview_exitcode_is_silent_with_no_pid_record() {
    let data = TempDir::new().unwrap();
    let config = TempDir::new().unwrap();
    for mode in ["--shadow", "--dry-run"] {
        let output = Command::new(assert_cmd::cargo::cargo_bin!("pt-core"))
            .args(["--format", "exitcode", "--config"])
            .arg(config.path())
            .args([mode, "daemon", "stop"])
            .env("PROCESS_TRIAGE_DATA", data.path())
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(output.stdout.is_empty());
        assert!(!daemon_pid_path(data.path()).exists());
    }
}

#[test]
fn daemon_stop_preview_preserves_stale_tracking_files() {
    let data_dir = TempDir::new().unwrap();
    let config_dir = TempDir::new().unwrap();
    let pid = daemon_pid_path(data_dir.path());
    let birth = pid.with_extension("pid.birth");
    let lock = pid.with_extension("pid.lock");
    fs::create_dir_all(pid.parent().unwrap()).unwrap();
    fs::write(&pid, "1").unwrap();
    fs::write(&birth, "1 0").unwrap();
    for mode in ["--dry-run", "--shadow"] {
        let output = run_daemon_cli(
            config_dir.path(),
            data_dir.path(),
            &[mode, "daemon", "stop"],
        );
        assert!(output.status.success());
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(report["preview"], true);
        assert_eq!(report["signaled"], false);
        assert_eq!(fs::read_to_string(&pid).unwrap(), "1");
        assert_eq!(fs::read_to_string(&birth).unwrap(), "1 0");
        assert!(!lock.exists());
    }
}

#[test]
fn daemon_starts_with_defaults_when_daemon_json_is_missing() {
    let data_dir = TempDir::new().expect("temp data dir").keep();
    let config_dir = TempDir::new().expect("temp config dir").keep();

    let mut child = start_daemon_foreground(&config_dir, &data_dir);
    let pid_path = daemon_pid_path(&data_dir);
    let state_path = daemon_state_path(&data_dir);

    wait_for(
        &mut child,
        Duration::from_secs(10),
        "default_config_started",
        |_| pid_path.exists() && state_path.exists(),
    );

    assert!(
        child.try_wait().expect("query child status").is_none(),
        "daemon should stay alive when daemon.json is missing (default config path)"
    );
    let status_output = run_daemon_cli(&config_dir, &data_dir, &["daemon", "status"]);
    assert!(status_output.status.success());
    let status: Value = serde_json::from_slice(&status_output.stdout).unwrap();
    assert_eq!(status["running"], true);
    assert!(status["config_error"].is_null());
    assert!(status["state"].is_object());
    for mode in ["--dry-run", "--shadow"] {
        let preview = run_daemon_cli(&config_dir, &data_dir, &[mode, "daemon", "stop"]);
        assert!(preview.status.success());
        let report: Value = serde_json::from_slice(&preview.stdout).unwrap();
        assert_eq!(report["preview"], true);
        assert_eq!(report["pid"], child.id());
        assert_eq!(report["record_identity"], "verified");
        assert_eq!(report["signaled"], false);
        assert!(child.try_wait().unwrap().is_none());
        assert!(pid_path.exists());
    }
    #[cfg(target_os = "linux")]
    {
        assert_eq!(status["auto_mitigation"]["daemon_enabled"], false);
        assert_eq!(status["auto_mitigation"]["policy_enabled"], false);
        assert_eq!(status["auto_mitigation"]["reservations"], json!([]));
        automatic_mitigation_cli::assert_no_action_artifacts(&data_dir);
    }

    send_sigterm(&mut child);
    wait_for(
        &mut child,
        Duration::from_secs(10),
        "default_config_stopped",
        |child| child.try_wait().expect("query child status").is_some(),
    );

    let status = child.wait().expect("wait for daemon exit status");
    assert!(status.success(), "daemon should exit cleanly after SIGTERM");
    assert!(
        !pid_path.exists(),
        "daemon pid file should be removed after clean shutdown"
    );
}

#[test]
fn daemon_start_honors_disabled_policy_and_rejects_unusable_configs() {
    let mut native = serde_json::to_value(pt_core::daemon::DaemonConfig::default()).unwrap();
    native["enabled"] = json!(false);
    for (name, content, should_succeed) in [
        ("native_disabled", Some(native.to_string()), true),
        (
            "legacy_disabled",
            Some(r#"{"enabled":false}"#.to_string()),
            true,
        ),
        ("malformed_json", Some("{ invalid json".to_string()), false),
        (
            "partial_native",
            Some(r#"{"tick_interval_secs":1}"#.to_string()),
            false,
        ),
        (
            "invalid_enabled",
            Some(r#"{"enabled":"false"}"#.to_string()),
            false,
        ),
        ("unreadable_config", None, false),
    ] {
        let data_dir = TempDir::new().expect("temp data dir").keep();
        let config_dir = TempDir::new().expect("temp config dir").keep();
        match content {
            Some(content) => write_daemon_json_config(&config_dir, &content),
            None => fs::create_dir(config_dir.join("daemon.json")).unwrap(),
        }
        let mut child = start_daemon_foreground(&config_dir, &data_dir);
        wait_for(&mut child, Duration::from_secs(10), name, |child| {
            child.try_wait().expect("query child status").is_some()
        });
        let status = child.wait().expect("wait for declined daemon startup");
        assert_eq!(status.success(), should_succeed, "{name}: {status}");
        assert!(!daemon_pid_path(&data_dir).exists(), "{name}");
        assert!(!data_dir.join("daemon/daemon.pid.birth").exists(), "{name}");
        assert!(!daemon_state_path(&data_dir).exists(), "{name}");
    }
}

#[test]
fn daemon_recovers_from_corrupt_state_file() {
    let data_dir = TempDir::new().expect("temp data dir").keep();
    let config_dir = TempDir::new().expect("temp config dir").keep();

    write_daemon_json_config(
        &config_dir,
        r#"{
  "tick_interval_secs": 30,
  "max_cpu_percent": 1000.0,
  "max_rss_mb": 4096,
  "triggers": {
    "ewma_alpha": 0.3,
    "load_threshold": 9999.0,
    "memory_threshold": 9999.0,
    "orphan_threshold": 9999999,
    "sustained_ticks": 1,
    "cooldown_ticks": 10
  },
  "escalation": {
    "min_interval_secs": 0,
    "allow_auto_mitigation": false,
    "max_deep_scan_targets": 1
  },
  "notifications": {
    "enabled": false,
    "desktop": false,
    "notify_cmd": null,
    "notify_arg": []
  }
}"#,
    );

    let state_path = daemon_state_path(&data_dir);
    fs::create_dir_all(
        state_path
            .parent()
            .expect("state path should have daemon parent dir"),
    )
    .expect("create daemon state dir");
    fs::write(&state_path, "{ this is not valid json }").expect("write corrupt state");

    let mut child = start_daemon_foreground(&config_dir, &data_dir);
    let pid_path = daemon_pid_path(&data_dir);

    wait_for(
        &mut child,
        Duration::from_secs(10),
        "corrupt_state_started",
        |_| pid_path.exists(),
    );
    wait_for(
        &mut child,
        Duration::from_secs(10),
        "corrupt_state_replaced",
        |_| {
            let content = match fs::read_to_string(&state_path) {
                Ok(content) => content,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => return false,
                Err(error) => panic!("failed to read corrupt-state recovery input: {error}"),
            };
            serde_json::from_str::<Value>(&content).is_ok()
        },
    );

    assert!(
        child.try_wait().expect("query child status").is_none(),
        "daemon should remain alive after recovering from corrupt state file"
    );

    send_sigterm(&mut child);
    wait_for(
        &mut child,
        Duration::from_secs(10),
        "corrupt_state_stopped",
        |child| child.try_wait().expect("query child status").is_some(),
    );
    let status = child.wait().expect("wait for daemon exit status");
    assert!(
        status.success(),
        "daemon should exit cleanly after corrupt-state recovery test"
    );
}

#[test]
fn daemon_lock_contention_writes_inbox_item_and_cleans_pid() {
    let data_dir = TempDir::new().expect("temp data dir").keep();
    let config_dir = TempDir::new().expect("temp config dir").keep();

    write_daemon_json_config(
        &config_dir,
        r#"{
  "tick_interval_secs": 1,
  "max_cpu_percent": 1000.0,
  "max_rss_mb": 4096,
  "triggers": {
    "ewma_alpha": 0.3,
    "load_threshold": -1.0,
    "memory_threshold": 2.0,
    "orphan_threshold": 999999,
    "sustained_ticks": 1,
    "cooldown_ticks": 10
  },
  "escalation": {
    "min_interval_secs": 0,
    "allow_auto_mitigation": false,
    "max_deep_scan_targets": 1
  },
  "notifications": {
    "enabled": false,
    "desktop": false,
    "notify_cmd": null,
    "notify_arg": []
  }
}"#,
    );

    let _lock = acquire_global_lock(&data_dir);
    let mut child = start_daemon_foreground(&config_dir, &data_dir);

    let inbox_path = inbox_items_path(&data_dir);
    wait_for(
        &mut child,
        Duration::from_secs(10),
        "lock_contention_inbox",
        |_| {
            inbox_path.exists()
                && read_jsonl_items(&inbox_path).iter().any(|v| {
                    v.get("type")
                        .and_then(|t| t.as_str())
                        .map(|t| t == "lock_contention")
                        .unwrap_or(false)
                })
        },
    );

    send_sigterm(&mut child);
    wait_for(
        &mut child,
        Duration::from_secs(10),
        "lock_contention_stopped",
        |child| child.try_wait().unwrap().is_some(),
    );

    // Ensure the daemon cleaned up its own pid file.
    assert!(
        !daemon_pid_path(&data_dir).exists(),
        "daemon pid file should be removed on clean shutdown"
    );
}

#[test]
fn daemon_trigger_cooldown_prevents_repeated_lock_contention_spam() {
    let data_dir = TempDir::new().expect("temp data dir").keep();
    let config_dir = TempDir::new().expect("temp config dir").keep();

    write_daemon_json_config(
        &config_dir,
        r#"{
  "tick_interval_secs": 1,
  "max_cpu_percent": 1000.0,
  "max_rss_mb": 4096,
  "triggers": {
    "ewma_alpha": 0.3,
    "load_threshold": -1.0,
    "memory_threshold": 2.0,
    "orphan_threshold": 999999,
    "sustained_ticks": 1,
    "cooldown_ticks": 100,
    "pressure_regimes": {
      "enabled": false
    }
  },
  "escalation": {
    "min_interval_secs": 0,
    "allow_auto_mitigation": false,
    "max_deep_scan_targets": 1
  },
  "notifications": {
    "enabled": false,
    "desktop": false,
    "notify_cmd": null,
    "notify_arg": []
  }
}"#,
    );

    let _lock = acquire_global_lock(&data_dir);
    let mut child = start_daemon_foreground(&config_dir, &data_dir);

    let inbox_path = inbox_items_path(&data_dir);
    wait_for(
        &mut child,
        Duration::from_secs(10),
        "cooldown_inbox_created",
        |_| inbox_path.exists(),
    );
    std::thread::sleep(Duration::from_secs(3)); // allow multiple ticks

    send_sigterm(&mut child);
    wait_for(
        &mut child,
        Duration::from_secs(10),
        "cooldown_stopped",
        |child| child.try_wait().unwrap().is_some(),
    );

    let items = read_jsonl_items(&inbox_path);
    let lock_items = items
        .iter()
        .filter(|v| v.get("type").and_then(|t| t.as_str()) == Some("lock_contention"))
        .count();
    assert_eq!(
        lock_items, 1,
        "cooldown should prevent repeated lock contention entries across ticks"
    );
}

#[test]
fn daemon_signal_storm_remains_alive_during_storm() {
    let data_dir = TempDir::new().expect("temp data dir").keep();
    let config_dir = TempDir::new().expect("temp config dir").keep();

    write_daemon_json_config(
        &config_dir,
        r#"{
  "tick_interval_secs": 5,
  "max_cpu_percent": 1000.0,
  "max_rss_mb": 4096,
  "triggers": {
    "ewma_alpha": 0.3,
    "load_threshold": -1.0,
    "memory_threshold": 2.0,
    "orphan_threshold": 999999,
    "sustained_ticks": 1,
    "cooldown_ticks": 10
  },
  "escalation": {
    "min_interval_secs": 0,
    "allow_auto_mitigation": false,
    "max_deep_scan_targets": 1
  },
  "notifications": {
    "enabled": false,
    "desktop": false,
    "notify_cmd": null,
    "notify_arg": []
  }
}"#,
    );

    let mut child = start_daemon_foreground(&config_dir, &data_dir);
    std::thread::sleep(Duration::from_millis(250));

    assert!(
        child.try_wait().expect("query child status").is_none(),
        "daemon should still be running shortly after startup"
    );

    for _ in 0..250 {
        send_signal(&mut child, libc::SIGUSR1);
    }
    std::thread::sleep(Duration::from_millis(300));

    assert!(
        child.try_wait().expect("query child status").is_none(),
        "daemon should remain alive after SIGUSR1 storm"
    );

    // Use SIGKILL for deterministic teardown in this chaos test; the purpose here
    // is to ensure the daemon stays alive while under the signal burst.
    send_signal(&mut child, libc::SIGKILL);
    wait_for(
        &mut child,
        Duration::from_secs(10),
        "signal_storm_killed",
        |child| child.try_wait().expect("query child status").is_some(),
    );
    let _ = child.wait().expect("wait for daemon exit status");
}

#[test]
fn daemon_sigint_stops_and_cleans_pid_file() {
    let data_dir = TempDir::new().expect("temp data dir").keep();
    let config_dir = TempDir::new().expect("temp config dir").keep();

    write_daemon_json_config(
        &config_dir,
        r#"{
  "tick_interval_secs": 30,
  "max_cpu_percent": 1000.0,
  "max_rss_mb": 4096,
  "triggers": {
    "ewma_alpha": 0.3,
    "load_threshold": 9999.0,
    "memory_threshold": 9999.0,
    "orphan_threshold": 9999999,
    "sustained_ticks": 1,
    "cooldown_ticks": 10
  },
  "escalation": {
    "min_interval_secs": 0,
    "allow_auto_mitigation": false,
    "max_deep_scan_targets": 1
  },
  "notifications": {
    "enabled": false,
    "desktop": false,
    "notify_cmd": null,
    "notify_arg": []
  }
}"#,
    );

    let mut child = start_daemon_foreground(&config_dir, &data_dir);

    let pid_path = daemon_pid_path(&data_dir);
    wait_for(
        &mut child,
        Duration::from_secs(10),
        "sigint_started",
        |_| pid_path.exists(),
    );
    assert!(
        child.try_wait().expect("query child status").is_none(),
        "daemon should be alive before SIGINT"
    );

    send_signal(&mut child, libc::SIGINT);
    wait_for(
        &mut child,
        Duration::from_secs(10),
        "sigint_stopped",
        |child| child.try_wait().expect("query child status").is_some(),
    );

    let status = child.wait().expect("wait for daemon exit status");
    assert!(status.success(), "daemon should exit cleanly after SIGINT");
    assert!(
        !pid_path.exists(),
        "daemon pid file should be removed after SIGINT shutdown"
    );
}

#[test]
fn daemon_sigterm_stops_and_cleans_pid_file() {
    let data_dir = TempDir::new().expect("temp data dir").keep();
    let config_dir = TempDir::new().expect("temp config dir").keep();

    write_daemon_json_config(
        &config_dir,
        r#"{
  "tick_interval_secs": 30,
  "max_cpu_percent": 1000.0,
  "max_rss_mb": 4096,
  "triggers": {
    "ewma_alpha": 0.3,
    "load_threshold": 9999.0,
    "memory_threshold": 9999.0,
    "orphan_threshold": 9999999,
    "sustained_ticks": 1,
    "cooldown_ticks": 10
  },
  "escalation": {
    "min_interval_secs": 0,
    "allow_auto_mitigation": false,
    "max_deep_scan_targets": 1
  },
  "notifications": {
    "enabled": false,
    "desktop": false,
    "notify_cmd": null,
    "notify_arg": []
  }
}"#,
    );

    let mut child = start_daemon_foreground(&config_dir, &data_dir);

    let pid_path = daemon_pid_path(&data_dir);
    wait_for(
        &mut child,
        Duration::from_secs(10),
        "sigterm_started",
        |_| pid_path.exists(),
    );
    assert!(
        child.try_wait().expect("query child status").is_none(),
        "daemon should be alive before SIGTERM"
    );

    send_sigterm(&mut child);
    wait_for(
        &mut child,
        Duration::from_secs(10),
        "sigterm_stopped",
        |child| child.try_wait().expect("query child status").is_some(),
    );

    let status = child.wait().expect("wait for daemon exit status");
    assert!(status.success(), "daemon should exit cleanly after SIGTERM");
    assert!(
        !pid_path.exists(),
        "daemon pid file should be removed after SIGTERM shutdown"
    );
}

#[test]
fn daemon_sighup_reloads_config_without_exiting() {
    let data_dir = TempDir::new().expect("temp data dir").keep();
    let config_dir = TempDir::new().expect("temp config dir").keep();
    let _execution_lock = acquire_global_lock(&data_dir);

    write_daemon_json_config(
        &config_dir,
        r#"{
  "tick_interval_secs": 30,
  "max_cpu_percent": 1000.0,
  "max_rss_mb": 4096,
  "triggers": {
    "ewma_alpha": 0.3,
    "load_threshold": 9999.0,
    "memory_threshold": 9999.0,
    "orphan_threshold": 9999999,
    "sustained_ticks": 1,
    "cooldown_ticks": 10
  },
  "escalation": {
    "min_interval_secs": 0,
    "allow_auto_mitigation": false,
    "max_deep_scan_targets": 1
  },
  "notifications": {
    "enabled": false,
    "desktop": false,
    "notify_cmd": null,
    "notify_arg": []
  }
}"#,
    );

    let mut child = start_daemon_foreground(&config_dir, &data_dir);
    let pid_path = daemon_pid_path(&data_dir);
    let state_path = daemon_state_path(&data_dir);
    wait_for(
        &mut child,
        Duration::from_secs(10),
        "reload_started",
        |_| pid_path.exists() && state_path.exists(),
    );

    let config_path = config_dir.join("daemon.json");
    let mut reloaded: Value = serde_json::from_slice(&fs::read(&config_path).unwrap()).unwrap();
    reloaded["tick_interval_secs"] = json!(1);
    fs::write(&config_path, serde_json::to_vec(&reloaded).unwrap()).unwrap();
    send_signal(&mut child, libc::SIGHUP);
    wait_for(
        &mut child,
        Duration::from_secs(10),
        "reload_event_observed",
        |child| {
            child
                .try_wait()
                .expect("query child status after SIGHUP")
                .is_none()
                && state_has_event(&state_path, "config_reloaded")
        },
    );
    let ticks_after_reload = state_tick_count(&state_path);
    wait_for(
        &mut child,
        Duration::from_secs(10),
        "reload_applied_one_second_cadence",
        |child| {
            child.try_wait().expect("query child status").is_none()
                && state_tick_count(&state_path) >= ticks_after_reload + 2
        },
    );

    assert!(
        child.try_wait().expect("query child status").is_none(),
        "daemon should stay running after SIGHUP config reload"
    );

    send_sigterm(&mut child);
    wait_for(
        &mut child,
        Duration::from_secs(10),
        "reload_stopped",
        |child| child.try_wait().expect("query child status").is_some(),
    );
    let status = child.wait().expect("wait for daemon exit status");
    assert!(status.success(), "daemon should exit cleanly after SIGTERM");
}

#[test]
fn daemon_sighup_with_deleted_config_keeps_running() {
    let data_dir = TempDir::new().expect("temp data dir").keep();
    let config_dir = TempDir::new().expect("temp config dir").keep();
    let _execution_lock = acquire_global_lock(&data_dir);

    write_daemon_json_config(
        &config_dir,
        r#"{
  "tick_interval_secs": 1,
  "max_cpu_percent": 1000.0,
  "max_rss_mb": 4096,
  "triggers": {
    "ewma_alpha": 0.3,
    "load_threshold": 9999.0,
    "memory_threshold": 9999.0,
    "orphan_threshold": 9999999,
    "sustained_ticks": 1,
    "cooldown_ticks": 10
  },
  "escalation": {
    "min_interval_secs": 0,
    "allow_auto_mitigation": false,
    "max_deep_scan_targets": 1
  },
  "notifications": {
    "enabled": false,
    "desktop": false,
    "notify_cmd": null,
    "notify_arg": []
  }
}"#,
    );

    let daemon_config_path = config_dir.join("daemon.json");
    let mut child = start_daemon_foreground(&config_dir, &data_dir);
    let pid_path = daemon_pid_path(&data_dir);
    let state_path = daemon_state_path(&data_dir);
    wait_for(
        &mut child,
        Duration::from_secs(10),
        "missing_reload_started",
        |_| pid_path.exists() && state_path.exists(),
    );

    let retained_config = config_dir.join(format!("daemon.retained-{}.json", uuid::Uuid::new_v4()));
    assert!(!retained_config.exists());
    fs::rename(&daemon_config_path, &retained_config).expect("retain daemon.json at a fresh path");
    assert!(
        !daemon_config_path.exists(),
        "the original daemon config path must be absent"
    );
    assert!(retained_config.is_file());
    send_signal(&mut child, libc::SIGHUP);

    wait_for(
        &mut child,
        Duration::from_secs(10),
        "missing_reload_event_observed",
        |child| {
            child.try_wait().expect("query child status").is_none()
                && state_has_event(&state_path, "config_reload_rejected")
        },
    );
    assert!(!state_has_event(&state_path, "config_reloaded"));
    let ticks_after_rejection = state_tick_count(&state_path);
    wait_for(
        &mut child,
        Duration::from_secs(10),
        "missing_reload_preserved_one_second_cadence",
        |child| {
            child.try_wait().expect("query child status").is_none()
                && state_tick_count(&state_path) >= ticks_after_rejection + 2
        },
    );

    send_sigterm(&mut child);
    wait_for(
        &mut child,
        Duration::from_secs(10),
        "missing_reload_stopped",
        |child| child.try_wait().expect("query child status").is_some(),
    );
    let status = child.wait().expect("wait for daemon exit status");
    assert!(
        status.success(),
        "daemon should remain healthy when config is deleted before SIGHUP reload"
    );
}

#[test]
fn daemon_sighup_with_invalid_config_keeps_running() {
    let data_dir = TempDir::new().expect("temp data dir").keep();
    let config_dir = TempDir::new().expect("temp config dir").keep();
    let _execution_lock = acquire_global_lock(&data_dir);

    write_daemon_json_config(
        &config_dir,
        r#"{
  "tick_interval_secs": 1,
  "max_cpu_percent": 1000.0,
  "max_rss_mb": 4096,
  "triggers": {
    "ewma_alpha": 0.3,
    "load_threshold": 9999.0,
    "memory_threshold": 9999.0,
    "orphan_threshold": 9999999,
    "sustained_ticks": 1,
    "cooldown_ticks": 10
  },
  "escalation": {
    "min_interval_secs": 0,
    "allow_auto_mitigation": false,
    "max_deep_scan_targets": 1
  },
  "notifications": {
    "enabled": false,
    "desktop": false,
    "notify_cmd": null,
    "notify_arg": []
  }
}"#,
    );

    let daemon_config_path = config_dir.join("daemon.json");
    let mut child = start_daemon_foreground(&config_dir, &data_dir);
    let pid_path = daemon_pid_path(&data_dir);
    let state_path = daemon_state_path(&data_dir);
    wait_for(
        &mut child,
        Duration::from_secs(10),
        "invalid_reload_started",
        |_| pid_path.exists() && state_path.exists(),
    );

    fs::write(&daemon_config_path, "{ invalid json").expect("write invalid daemon.json");
    send_signal(&mut child, libc::SIGHUP);

    wait_for(
        &mut child,
        Duration::from_secs(10),
        "invalid_reload_event_observed",
        |child| {
            child.try_wait().expect("query child status").is_none()
                && state_has_event(&state_path, "config_reload_rejected")
        },
    );
    assert!(!state_has_event(&state_path, "config_reloaded"));
    let ticks_after_rejection = state_tick_count(&state_path);
    wait_for(
        &mut child,
        Duration::from_secs(10),
        "invalid_reload_preserved_one_second_cadence",
        |child| {
            child.try_wait().expect("query child status").is_none()
                && state_tick_count(&state_path) >= ticks_after_rejection + 2
        },
    );
    let status_output = run_daemon_cli(&config_dir, &data_dir, &["daemon", "status"]);
    assert_eq!(status_output.status.code(), Some(3));
    let status: Value = serde_json::from_slice(&status_output.stdout).unwrap();
    assert_eq!(status["running"], true);
    assert!(status["config_error"].as_str().is_some());
    assert!(status["next_tick_interval_secs"].is_null());
    assert!(status["state"].is_object());

    send_sigterm(&mut child);
    wait_for(
        &mut child,
        Duration::from_secs(10),
        "invalid_reload_stopped",
        |child| child.try_wait().expect("query child status").is_some(),
    );
    let status = child.wait().expect("wait for daemon exit status");
    assert!(
        status.success(),
        "daemon should remain healthy when config is invalid during SIGHUP reload"
    );
}

#[test]
fn daemon_sighup_disabled_config_stops_before_another_tick() {
    for native_format in [false, true] {
        let data_dir = TempDir::new().expect("temp data dir").keep();
        let config_dir = TempDir::new().expect("temp config dir").keep();
        let _execution_lock = acquire_global_lock(&data_dir);
        let mut config = pt_core::daemon::DaemonConfig {
            tick_interval_secs: 60,
            max_cpu_percent: 1000.0,
            max_rss_mb: 4096,
            ..Default::default()
        };
        config.triggers.load_threshold = Some(9999.0);
        config.triggers.memory_threshold = 9999.0;
        config.triggers.orphan_threshold = 9999999;
        config.notifications.enabled = false;
        write_daemon_json_config(&config_dir, &serde_json::to_string(&config).unwrap());

        let mut child = start_daemon_foreground(&config_dir, &data_dir);
        let pid_path = daemon_pid_path(&data_dir);
        let state_path = daemon_state_path(&data_dir);
        // The daemon ticks at once and checkpoints state mid-tick (memory
        // forecast), so the state file can exist before the first tick is
        // counted. Take the baseline only after that tick completes, while the
        // daemon sleeps out its 60 s interval; a tick in flight at SIGHUP may
        // finish, but no new tick may start.
        wait_for(
            &mut child,
            Duration::from_secs(30),
            "disabled_reload_started",
            |_| pid_path.exists() && state_path.exists() && state_tick_count(&state_path) >= 1,
        );
        let ticks_before_disable = state_tick_count(&state_path);
        let mut disabled = if native_format {
            serde_json::to_value(config).unwrap()
        } else {
            json!({})
        };
        disabled["enabled"] = json!(false);
        write_daemon_json_config(&config_dir, &disabled.to_string());
        send_signal(&mut child, libc::SIGHUP);
        wait_for(
            &mut child,
            Duration::from_secs(10),
            "disabled_reload_stopped_without_signal",
            |child| child.try_wait().expect("query child status").is_some(),
        );
        let status = child.wait().expect("wait for disabled daemon");
        assert!(status.success(), "native format={native_format}: {status}");
        assert!(!pid_path.exists());
        assert!(!data_dir.join("daemon/daemon.pid.birth").exists());
        assert_eq!(state_tick_count(&state_path), ticks_before_disable);
        assert!(state_has_event(&state_path, "stopped"));
        assert!(!state_has_event(&state_path, "config_reloaded"));
        let state: Value = serde_json::from_slice(&fs::read(&state_path).unwrap()).unwrap();
        assert_eq!(
            state["daemon"]["recent_events"]
                .as_array()
                .unwrap()
                .last()
                .unwrap()["detail"],
            "disabled in reloaded configuration"
        );
    }
}

#[test]
fn daemon_restart_after_sigkill_recovers_cleanly() {
    let data_dir = TempDir::new().expect("temp data dir").keep();
    let config_dir = TempDir::new().expect("temp config dir").keep();

    write_daemon_json_config(
        &config_dir,
        r#"{
  "tick_interval_secs": 30,
  "max_cpu_percent": 1000.0,
  "max_rss_mb": 4096,
  "triggers": {
    "ewma_alpha": 0.3,
    "load_threshold": 9999.0,
    "memory_threshold": 9999.0,
    "orphan_threshold": 9999999,
    "sustained_ticks": 1,
    "cooldown_ticks": 10
  },
  "escalation": {
    "min_interval_secs": 0,
    "allow_auto_mitigation": false,
    "max_deep_scan_targets": 1
  },
  "notifications": {
    "enabled": false,
    "desktop": false,
    "notify_cmd": null,
    "notify_arg": []
  }
}"#,
    );

    let pid_path = daemon_pid_path(&data_dir);

    let mut first = start_daemon_foreground(&config_dir, &data_dir);
    wait_for(
        &mut first,
        Duration::from_secs(10),
        "restart_first_started",
        |_| pid_path.exists(),
    );
    let first_pid: u32 = fs::read_to_string(&pid_path)
        .expect("read first daemon pid file")
        .trim()
        .parse()
        .expect("parse first daemon pid");
    assert_eq!(
        first_pid,
        first.id(),
        "PID file must identify the owned first daemon"
    );
    assert!(
        first
            .try_wait()
            .expect("query first child status")
            .is_none(),
        "first daemon should be alive before SIGKILL"
    );

    send_signal(&mut first, libc::SIGKILL);
    wait_for(
        &mut first,
        Duration::from_secs(10),
        "restart_first_killed",
        |child| {
            child
                .try_wait()
                .expect("query first child status")
                .is_some()
        },
    );
    let first_status = first.wait().expect("wait for first daemon exit status");
    assert_eq!(first_status.signal(), Some(libc::SIGKILL));

    let mut second = start_daemon_foreground(&config_dir, &data_dir);
    wait_for(
        &mut second,
        Duration::from_secs(10),
        "restart_second_pid_bound",
        |child| {
            if !pid_path.exists() {
                return false;
            }
            let pid = fs::read_to_string(&pid_path)
                .expect("read second daemon pid file")
                .trim()
                .parse::<u32>()
                .expect("parse second daemon pid");
            pid != first_pid && pid == child.id()
        },
    );
    assert!(
        second
            .try_wait()
            .expect("query second child status")
            .is_none(),
        "second daemon should be alive after SIGKILL recovery restart"
    );

    send_sigterm(&mut second);
    wait_for(
        &mut second,
        Duration::from_secs(10),
        "restart_second_stopped",
        |child| {
            child
                .try_wait()
                .expect("query second child status")
                .is_some()
        },
    );
    let status = second.wait().expect("wait for second daemon exit status");
    assert!(
        status.success(),
        "second daemon should exit cleanly after SIGTERM"
    );
    assert!(
        !pid_path.exists(),
        "daemon pid file should be removed after clean second shutdown"
    );
}

#[test]
fn daemon_overhead_budget_exceeded_is_persisted_and_skips_inbox_writes() {
    let data_dir = TempDir::new().expect("temp data dir").keep();
    let config_dir = TempDir::new().expect("temp config dir").keep();

    write_daemon_json_config(
        &config_dir,
        r#"{
  "tick_interval_secs": 1,
  "max_cpu_percent": 1000.0,
  "max_rss_mb": 0,
  "triggers": {
    "ewma_alpha": 0.3,
    "load_threshold": -1.0,
    "memory_threshold": 2.0,
    "orphan_threshold": 999999,
    "sustained_ticks": 1,
    "cooldown_ticks": 10
  },
  "escalation": {
    "min_interval_secs": 0,
    "allow_auto_mitigation": false,
    "max_deep_scan_targets": 1
  },
  "notifications": {
    "enabled": false,
    "desktop": false,
    "notify_cmd": null,
    "notify_arg": []
  }
}"#,
    );

    let mut child = start_daemon_foreground(&config_dir, &data_dir);

    let state_path = daemon_state_path(&data_dir);
    wait_for(
        &mut child,
        Duration::from_secs(10),
        "budget_state_created",
        |_| state_path.exists(),
    );

    wait_for(
        &mut child,
        Duration::from_secs(10),
        "budget_exceeded_observed",
        |_| state_has_event(&state_path, "overhead_budget_exceeded"),
    );

    send_sigterm(&mut child);
    wait_for(
        &mut child,
        Duration::from_secs(10),
        "budget_stopped",
        |child| child.try_wait().unwrap().is_some(),
    );

    // When budget is exceeded we skip escalation; inbox should remain absent.
    assert!(
        !inbox_items_path(&data_dir).exists(),
        "no inbox items should be written when overhead budget is exceeded"
    );
}

#[test]
fn daemon_escalation_writes_dormant_inbox_item_and_session_log() {
    let data_dir = TempDir::new().expect("temp data dir").keep();
    let config_dir = TempDir::new().expect("temp config dir").keep();

    // Ensure daemon escalation can successfully run `pt-core agent plan` by
    // providing a minimal config set (policy + priors).
    write_config_file(
        &config_dir,
        "priors.json",
        r#"{
  "schema_version": "1.0.0",
  "description": "E2E daemon priors fixture",
  "classes": {
    "useful": {
      "prior_prob": 0.70,
      "cpu_beta": { "alpha": 5.0, "beta": 3.0 },
      "orphan_beta": { "alpha": 1.0, "beta": 20.0 },
      "tty_beta": { "alpha": 5.0, "beta": 3.0 },
      "net_beta": { "alpha": 4.0, "beta": 4.0 }
    },
    "useful_bad": {
      "prior_prob": 0.10,
      "cpu_beta": { "alpha": 7.0, "beta": 2.0 },
      "orphan_beta": { "alpha": 2.0, "beta": 8.0 },
      "tty_beta": { "alpha": 4.0, "beta": 4.0 },
      "net_beta": { "alpha": 3.0, "beta": 5.0 }
    },
    "abandoned": {
      "prior_prob": 0.15,
      "cpu_beta": { "alpha": 1.0, "beta": 8.0 },
      "orphan_beta": { "alpha": 6.0, "beta": 2.0 },
      "tty_beta": { "alpha": 1.0, "beta": 8.0 },
      "net_beta": { "alpha": 1.0, "beta": 6.0 }
    },
    "zombie": {
      "prior_prob": 0.05,
      "cpu_beta": { "alpha": 1.0, "beta": 100.0 },
      "orphan_beta": { "alpha": 10.0, "beta": 1.0 },
      "tty_beta": { "alpha": 1.0, "beta": 20.0 },
      "net_beta": { "alpha": 1.0, "beta": 50.0 }
    }
  }
}"#,
    );

    write_config_file(
        &config_dir,
        "policy.json",
        r#"{
  "schema_version": "1.0.0",
  "policy_id": "fixture-valid",
  "description": "E2E daemon policy fixture",
  "loss_matrix": {
    "useful": { "keep": 0, "kill": 100 },
    "useful_bad": { "keep": 10, "kill": 20 },
    "abandoned": { "keep": 30, "kill": 1 },
    "zombie": { "keep": 50, "kill": 1 }
  },
  "guardrails": {
    "protected_patterns": [
      { "pattern": ".*", "kind": "regex", "case_insensitive": true, "notes": "protect all for fast E2E" }
    ],
    "never_kill_ppid": [1],
    "max_kills_per_run": 5,
    "min_process_age_seconds": 0
  },
  "robot_mode": {
    "enabled": false,
    "min_posterior": 0.99,
    "max_blast_radius_mb": 4096,
    "max_kills": 5,
    "require_known_signature": false
  },
  "fdr_control": {
    "enabled": true,
    "method": "bh",
    "alpha": 0.05
  },
  "data_loss_gates": {
    "block_if_open_write_fds": true,
    "block_if_locked_files": true,
    "block_if_active_tty": true
  }
}"#,
    );

    write_daemon_json_config(
        &config_dir,
        r#"{
  "tick_interval_secs": 1,
  "max_cpu_percent": 1000.0,
  "max_rss_mb": 4096,
  "triggers": {
    "ewma_alpha": 0.3,
    "load_threshold": -1.0,
    "memory_threshold": 2.0,
    "orphan_threshold": 999999,
    "sustained_ticks": 1,
    "cooldown_ticks": 100,
    "pressure_regimes": {
      "enabled": false
    }
  },
  "escalation": {
    "min_interval_secs": 0,
    "allow_auto_mitigation": false,
    "max_deep_scan_targets": 1
  },
  "notifications": {
    "enabled": false,
    "desktop": false,
    "notify_cmd": null,
    "notify_arg": []
  }
}"#,
    );

    let mut child = start_daemon_foreground(&config_dir, &data_dir);

    let inbox_path = inbox_items_path(&data_dir);
    wait_for(
        &mut child,
        Duration::from_secs(30),
        "escalation_inbox_item",
        |_| {
            inbox_path.exists()
                && read_jsonl_items(&inbox_path).iter().any(|v| {
                    v.get("type")
                        .and_then(|t| t.as_str())
                        .map(|t| t == "dormant_escalation")
                        .unwrap_or(false)
                })
        },
    );

    // Resolve the session id from the inbox item and ensure the session JSONL log was created.
    let items = read_jsonl_items(&inbox_path);
    let session_id = items
        .iter()
        .find(|v| v.get("type").and_then(|t| t.as_str()) == Some("dormant_escalation"))
        .and_then(|v| v.get("session_id").and_then(|s| s.as_str()))
        .expect("dormant_escalation item should include session_id")
        .to_string();

    let session_log = data_dir
        .join("sessions")
        .join(&session_id)
        .join("logs")
        .join("session.jsonl");

    wait_for(
        &mut child,
        Duration::from_secs(30),
        "escalation_session_log",
        |_| session_log.exists(),
    );

    // Spot-check that the session log contains at least one valid JSONL entry.
    let first_line = fs::read_to_string(&session_log)
        .expect("read session.jsonl")
        .lines()
        .next()
        .expect("session.jsonl should not be empty")
        .to_string();
    let v: Value = serde_json::from_str(&first_line).expect("valid JSONL line");
    assert!(
        v.get("event").is_some() && v.get("timestamp").is_some(),
        "expected progress event fields in session.jsonl"
    );

    send_sigterm(&mut child);
    wait_for(
        &mut child,
        Duration::from_secs(30),
        "escalation_stopped",
        |child| child.try_wait().unwrap().is_some(),
    );
}

#[cfg(target_os = "linux")]
mod automatic_mitigation_cli {
    use super::*;
    use pt_common::{IdentityQuality, ProcessIdentity, SessionId};
    use pt_core::action::memory_cap::MemoryCapPlan;
    use pt_core::action::reversal::ReversalScope;
    use pt_core::collect::{quick_scan, QuickScanOptions};
    use pt_core::config::Policy;
    use pt_core::decision::Action;
    use pt_core::plan::{
        ActionConfidence, ActionRationale, ActionRouting, ActionTimeouts, GatesSummary, Plan,
        PlanAction,
    };
    use pt_core::session::{SessionContext, SessionManifest, SessionMode, SessionStore};

    fn write_opt_ins(config_dir: &Path, daemon_enabled: bool, policy_enabled: bool) -> Policy {
        let mut daemon = pt_core::daemon::DaemonConfig::default();
        daemon.escalation.allow_auto_mitigation = daemon_enabled;
        write_daemon_json_config(config_dir, &serde_json::to_string(&daemon).unwrap());

        let mut policy = Policy::default();
        policy.robot_mode.enabled = policy_enabled;
        policy.load_aware.enabled = policy_enabled;
        policy.pressure.auto_mitigation.enabled = policy_enabled;
        if policy_enabled {
            policy.pressure.auto_mitigation.allowed_actions =
                vec![pt_config::policy::AutoMitigationAction::CapMemory];
        }
        write_config_file(
            config_dir,
            "policy.json",
            &serde_json::to_string_pretty(&policy).unwrap(),
        );
        policy
    }

    fn output_json(output: &std::process::Output) -> Value {
        serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
            panic!(
                "invalid CLI JSON: {error}; status={}; stdout={}; stderr={}",
                output.status,
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr),
            )
        })
    }

    fn status(config_dir: &Path, data_dir: &Path) -> Value {
        output_json(&run_daemon_cli(config_dir, data_dir, &["daemon", "status"]))
    }

    pub(super) fn assert_no_action_artifacts(data_dir: &Path) {
        let sessions = data_dir.join("sessions");
        let entries = match fs::read_dir(&sessions) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
            Err(error) => panic!("cannot inspect sessions {}: {error}", sessions.display()),
        };
        for entry in entries {
            let entry = entry.expect("session entry");
            // Daemon incident metadata and the GC timestamp are ordinary
            // files alongside sessions. A file occupying a genuine session
            // name is still an error, as is an unexpected directory symlink.
            let kind = entry.file_type().expect("session entry type");
            let name = entry.file_name();
            if kind.is_file() && name.to_str().and_then(SessionId::parse).is_none() {
                continue;
            }
            assert!(kind.is_dir(), "{entry:?}");
            let action = entry.path().join("action");
            let outcomes = action.join("outcomes.jsonl");
            match fs::read(&outcomes) {
                Ok(bytes) => assert!(bytes.is_empty(), "unexpected actions at {outcomes:?}"),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => panic!("cannot inspect {outcomes:?}: {error}"),
            }
            match fs::read_dir(action.join("reversals")) {
                Ok(mut entries) => assert!(entries.next().is_none(), "unexpected control receipt"),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => panic!("cannot inspect control receipts: {error}"),
            }
        }
    }

    #[test]
    fn daemon_mitigation_status_preserves_the_two_independent_opt_ins() {
        for (daemon_enabled, policy_enabled) in
            [(false, false), (true, false), (false, true), (true, true)]
        {
            let data = TempDir::new().unwrap().keep();
            let config = TempDir::new().unwrap().keep();
            write_opt_ins(&config, daemon_enabled, policy_enabled);
            let output = run_daemon_cli(&config, &data, &["daemon", "status"]);
            let document = output_json(&output);
            let rejected_opt_in = daemon_enabled && !policy_enabled;
            assert_eq!(output.status.success(), !rejected_opt_in, "{document}");
            assert_eq!(document["running"], false);
            if rejected_opt_in {
                assert!(document["config_error"].as_str().is_some(), "{document}");
            } else {
                assert!(document["config_error"].is_null(), "{document}");
            }
            let mitigation = &document["auto_mitigation"];
            assert_eq!(
                mitigation["daemon_enabled"],
                daemon_enabled && policy_enabled
            );
            assert_eq!(mitigation["policy_enabled"], policy_enabled);
            assert_eq!(mitigation["paused"], false);
            assert!(mitigation["pause_error"].is_null(), "{mitigation}");
            assert!(mitigation["state_error"].is_null(), "{mitigation}");
            assert_eq!(mitigation["reservations"], json!([]));
            assert_no_action_artifacts(&data);
        }
    }

    #[test]
    fn daemon_mitigation_rejects_enabled_policy_without_attributed_pressure_credit() {
        for disable_model in [true, false] {
            let data = TempDir::new().unwrap().keep();
            let config = TempDir::new().unwrap().keep();
            let mut policy = write_opt_ins(&config, true, true);
            if disable_model {
                policy.load_aware.enabled = false;
            } else {
                policy.load_aware.pressure.cap_memory_relief = 0.0;
            }
            write_config_file(
                &config,
                "policy.json",
                &serde_json::to_string_pretty(&policy).unwrap(),
            );
            let output = run_daemon_cli(&config, &data, &["daemon", "status"]);
            let document = output_json(&output);
            assert!(!output.status.success(), "{document}");
            assert!(document["config_error"].as_str().is_some(), "{document}");
            assert_eq!(document["auto_mitigation"]["daemon_enabled"], false);
            assert_eq!(document["auto_mitigation"]["policy_enabled"], true);
            assert_eq!(document["auto_mitigation"]["reservations"], json!([]));
            assert_no_action_artifacts(&data);
        }
    }

    #[test]
    fn daemon_mitigation_pause_resume_are_persistent_and_preview_does_not_change_them() {
        let data = TempDir::new().unwrap().keep();
        let config = TempDir::new().unwrap().keep();
        write_opt_ins(&config, false, false);
        let flag = data.join("daemon/pause-mitigation.json");

        let preview = run_daemon_cli(&config, &data, &["--dry-run", "daemon", "pause-mitigation"]);
        assert!(preview.status.success(), "{}", output_json(&preview));
        assert!(
            !flag.exists(),
            "a pause preview must not inhibit the daemon"
        );

        for _ in 0..2 {
            let paused = run_daemon_cli(&config, &data, &["daemon", "pause-mitigation"]);
            assert!(paused.status.success(), "{}", output_json(&paused));
            let stored: Value = serde_json::from_slice(&fs::read(&flag).unwrap()).unwrap();
            assert_eq!(stored["paused"], true);
            assert_eq!(status(&config, &data)["auto_mitigation"]["paused"], true);
        }
        let before_preview = fs::read(&flag).unwrap();
        let preview = run_daemon_cli(
            &config,
            &data,
            &["--dry-run", "daemon", "resume-mitigation"],
        );
        assert!(preview.status.success(), "{}", output_json(&preview));
        assert_eq!(fs::read(&flag).unwrap(), before_preview);

        let resumed = run_daemon_cli(&config, &data, &["daemon", "resume-mitigation"]);
        assert!(resumed.status.success(), "{}", output_json(&resumed));
        let resumed_status = status(&config, &data);
        let mitigation = &resumed_status["auto_mitigation"];
        assert_eq!(mitigation["paused"], false);
        assert_eq!(mitigation["daemon_enabled"], false);
        assert_eq!(mitigation["policy_enabled"], false);
        assert_eq!(mitigation["reservations"], json!([]));

        fs::write(&flag, br#"{"paused":false"#).unwrap();
        let corrupt_status = status(&config, &data);
        let mitigation = &corrupt_status["auto_mitigation"];
        assert_eq!(mitigation["paused"], true, "{corrupt_status}");
        assert!(
            mitigation["pause_error"].as_str().is_some(),
            "{corrupt_status}"
        );
        assert_eq!(mitigation["reservations"], json!([]));
        assert_no_action_artifacts(&data);
    }

    struct OwnedTarget(Child);

    impl Drop for OwnedTarget {
        fn drop(&mut self) {
            match self.0.try_wait() {
                Ok(None) => {
                    self.0.kill().expect("stop owned refusal target");
                    self.0.wait().expect("reap owned refusal target");
                }
                Ok(Some(_)) => {}
                Err(error) => eprintln!("owned refusal target status unavailable: {error}"),
            }
        }
    }

    fn live_identity(pid: u32) -> ProcessIdentity {
        let scan = quick_scan(&QuickScanOptions {
            pids: vec![pid],
            timeout: Some(Duration::from_secs(10)),
            ..QuickScanOptions::default()
        })
        .expect("observe owned target");
        let process = scan.processes.iter().find(|p| p.pid.0 == pid).unwrap();
        ProcessIdentity::full(
            pid,
            process.start_id.clone(),
            process.uid,
            process.pgid,
            process.sid,
            IdentityQuality::Full,
        )
    }

    fn refusal_plan(
        data_dir: &Path,
        policy: &Policy,
        identity: &ProcessIdentity,
        mixed: bool,
    ) -> (String, String) {
        // This is only an immutable parser/admission fixture. No directory or
        // controller backs this scope, and no positive controller test uses it.
        let cap = MemoryCapPlan {
            target: identity.clone(),
            scope: ReversalScope {
                cgroup_path: "/pt-daemon-admission-refusal-fixture".into(),
                device: 1,
                inode: 2,
                mount_id: 3,
                boot_id: identity.start_id.0.split(':').next().unwrap().into(),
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
        cap.validate(identity)
            .expect("well-formed immutable cap binding");
        let action = PlanAction {
            action_id: "memory-cap".into(),
            target: identity.clone(),
            action: Action::CapMemory,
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
                posterior: None,
                memory_mb: Some(160.0),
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
            supervisor_restart: None,
            memory_cap: Some(cap.clone()),
            cpu_throttle: None,
        };
        let mut actions = vec![action.clone()];
        if mixed {
            let mut kill = action;
            kill.action_id = "forbidden-kill".into();
            kill.action = Action::Kill;
            kill.order = 1;
            kill.stage = 1;
            kill.memory_cap = None;
            actions.push(kill);
        }
        let session_id = SessionId::new();
        let host_id = pt_core::logging::get_host_id();
        let handle = SessionStore::at_data_dir(data_dir)
            .create(&SessionManifest::new(
                &session_id,
                None,
                SessionMode::RobotPlan,
                None,
            ))
            .unwrap();
        handle
            .write_context(&SessionContext::new(
                &session_id,
                host_id.clone(),
                "daemon-admission-refusal".into(),
                None,
            ))
            .unwrap();
        let plan = Plan {
            plan_id: "daemon-admission-refusal".into(),
            session_id: session_id.0.clone(),
            generated_at: chrono::Utc::now().to_rfc3339(),
            policy_id: None,
            policy_version: "1.0.0".into(),
            gates_summary: GatesSummary {
                total_candidates: 1,
                blocked_candidates: 0,
                pre_toggled_actions: 0,
            },
            actions,
            pre_toggled: Vec::new(),
        };
        let mut document = serde_json::to_value(&plan).unwrap();
        document["command"] = json!("agent plan");
        document["host_id"] = json!(host_id);
        document["policy_snapshot"] = serde_json::to_value(policy).unwrap();
        document["candidates"] = json!([{
            "pid": identity.pid.0,
            "start_id": identity.start_id.0,
            "uid": identity.uid,
            "state": "S",
            "recommended_action": "cap_memory",
            "policy_blocked": false,
            "agent_kind": null,
            "supervisor": {"status": "observed", "detected": false},
            "memory_cap": cap,
            "pressure_decision": {
                "enabled": true, "applied": true, "chosen_action": "cap_memory",
                "severity": {"memory": 1.0}, "modeled_pressure_relief": 1.0
            }
        }]);
        let content = serde_json::to_vec_pretty(&document).unwrap();
        pt_core::verify::parse_agent_plan(std::str::from_utf8(&content).unwrap())
            .expect("fixture must reach admission after the ordinary plan parser");
        let digest = pt_core::fleet::apply::plan_document_sha256(&document).unwrap();
        fs::write(handle.dir.join("decision/plan.json"), content).unwrap();
        (session_id.0, digest)
    }

    #[test]
    fn daemon_mitigation_apply_refuses_unreserved_and_mixed_plans_before_actions() {
        let data = TempDir::new().unwrap().keep();
        let config = TempDir::new().unwrap().keep();
        let policy = write_opt_ins(&config, true, true);
        let mut target = OwnedTarget(
            Command::new("sleep")
                .arg("900")
                .env_clear()
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn owned refusal target"),
        );
        let identity = live_identity(target.0.id());
        let nice_before = observed_priority(target.0.id());
        assert!(nice_before["nice"].as_i64().is_some(), "{nice_before}");
        let cgroup_path = format!("/proc/{}/cgroup", target.0.id());
        let cgroup_before = fs::read(&cgroup_path).unwrap();
        let host_id = pt_core::logging::get_host_id();
        let target_arg = format!("{}:{}", identity.pid.0, identity.start_id.0);
        let unreserved_id = uuid::Uuid::new_v4().to_string();

        for mixed in [false, true] {
            let (session_id, digest) = refusal_plan(&data, &policy, &identity, mixed);
            let output = run_daemon_cli(
                &config,
                &data,
                &[
                    "agent",
                    "apply",
                    "--session",
                    &session_id,
                    "--targets",
                    &target_arg,
                    "--yes",
                    "--settle",
                    "0",
                    "--max-kills",
                    "0",
                    "--abort-on-unknown",
                    "--expected-host-id",
                    &host_id,
                    "--expected-plan-sha256",
                    &digest,
                    "--daemon-mitigation",
                    &unreserved_id,
                ],
            );
            let document = output_json(&output);
            assert_eq!(
                output.status.code(),
                Some(pt_core::exit_codes::ExitCode::PolicyBlocked.as_i32()),
                "{document}"
            );
            assert_eq!(document["status"], "blocked", "{document}");
            assert_eq!(document["error"], "apply_scope_refused", "{document}");
            assert_eq!(document["outcomes"], json!([]), "{document}");
            let message = document["message"]
                .as_str()
                .expect("admission refusal reason");
            assert!(
                message.starts_with("automatic memory mitigation refused:"),
                "{document}"
            );
            if mixed {
                assert!(
                    message.contains("single exact target") || message.contains("mixed"),
                    "{document}"
                );
            } else {
                assert!(message.contains("durable daemon admission"), "{document}");
            }
            assert!(
                target.0.try_wait().unwrap().is_none(),
                "refused target exited"
            );
            assert_eq!(live_identity(target.0.id()), identity);
            assert_eq!(observed_priority(target.0.id()), nice_before);
            assert_eq!(fs::read(&cgroup_path).unwrap(), cgroup_before);
            let stat = fs::read_to_string(format!("/proc/{}/stat", target.0.id())).unwrap();
            let stat = pt_core::collect::parse_proc_stat_content(&stat).unwrap();
            assert!(!matches!(stat.state, 'T' | 't' | 'Z' | 'X'));
            assert_no_action_artifacts(&data);
        }
    }
}
