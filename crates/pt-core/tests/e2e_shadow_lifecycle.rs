//! CLI E2E tests for `pt-core shadow` subcommands.
//!
//! Validates:
//! - `pt-core shadow status` JSON schema and exit codes
//! - `pt-core shadow stop` when not running (clean exit)
//! - `pt-core shadow export` with empty and populated stores
//! - `pt-core shadow export --export-format jsonl` variant
//! - `pt-core shadow report` with empty and populated stores
//! - `pt-core shadow start --iterations 1` foreground lifecycle
//! - Fixture-based export/report round-trip (write observations, export, report)
//! - Error paths: invalid export path, missing data dir
//! - Exit codes for all success and error paths
//!
//! See: bd-2663

use assert_cmd::cargo::cargo_bin_cmd;
use assert_cmd::Command;
use serde_json::Value;
use std::fs;
use std::io::Write;
use std::time::Duration;
use tempfile::tempdir;

// ============================================================================
// Helpers
// ============================================================================

/// Get a Command for pt-core binary.
fn pt_core() -> Command {
    let mut cmd = cargo_bin_cmd!("pt-core");
    cmd.timeout(Duration::from_secs(60));
    cmd
}

/// Parse any JSON values embedded in stdout by scanning for `{` / `[` and
/// attempting JSON deserialization from that byte offset.
///
/// Some `pt-core` subcommands may emit progress JSONL or other informational
/// lines alongside structured JSON output; this keeps tests resilient by
/// extracting the structured payload(s) from mixed stdout.
fn parse_embedded_json_values(stdout: &[u8]) -> Vec<Value> {
    let text = String::from_utf8_lossy(stdout);
    let bytes = text.as_bytes();
    let mut values = Vec::new();

    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'{' || b == b'[' {
            let sub = &text[i..];
            let mut stream = serde_json::Deserializer::from_str(sub).into_iter::<Value>();
            if let Some(Ok(v)) = stream.next() {
                let consumed = stream.byte_offset();
                values.push(v);
                i += consumed.max(1);
                continue;
            }
        }
        i += 1;
    }

    values
}

/// Parse the last structured JSON object from stdout.
fn parse_last_json_object(stdout: &[u8]) -> Value {
    parse_embedded_json_values(stdout)
        .into_iter()
        .rev()
        .find(|v| v.is_object())
        .expect("expected at least one JSON object in stdout")
}

/// Parse the last structured JSON object that matches `{"command": <value>}`.
fn parse_last_json_object_with_command(stdout: &[u8], command: &str) -> Value {
    let values = parse_embedded_json_values(stdout);
    for v in values.into_iter().rev() {
        if v.get("command").and_then(|c| c.as_str()) == Some(command) {
            return v;
        }
    }

    // Fallback: accept any JSON object so tests fail with more context later.
    parse_last_json_object(stdout)
}

/// Create a minimal observation JSON file in a shadow storage dir.
/// Returns the path to the created file.
fn write_fixture_observations(base_dir: &std::path::Path, count: usize) -> std::path::PathBuf {
    let obs_dir = base_dir.join("observations");
    fs::create_dir_all(&obs_dir).expect("create observations dir");

    let mut observations = Vec::new();
    for i in 0..count {
        observations.push(serde_json::json!({
            "timestamp": format!("2026-01-15T10:{:02}:00Z", i % 60),
            "pid": 1000 + i as u32,
            "identity_hash": format!("hash_{}", i),
            "state": {
                "cpu_percent": 5.0 + (i as f32),
                "memory_bytes": 1024 * 1024 * (i + 1),
                "rss_bytes": 512 * 1024 * (i + 1),
                "fd_count": 10 + i as u32,
                "thread_count": 1,
                "state_char": "S",
                "io_read_bytes": 0,
                "io_write_bytes": 0,
                "has_tty": false,
                "child_count": 0
            },
            "events": [],
            "belief": {
                "p_abandoned": 0.6 + (i as f32 * 0.01),
                "p_legitimate": 0.2,
                "p_zombie": 0.1,
                "p_useful_but_bad": 0.1,
                "confidence": 0.8,
                "score": 60.0 + (i as f32),
                "recommendation": "review"
            }
        }));
    }

    let obs_path = obs_dir.join("fixture.json");
    let content = serde_json::to_string_pretty(&observations).expect("serialize observations");
    let mut f = fs::File::create(&obs_path).expect("create fixture file");
    f.write_all(content.as_bytes()).expect("write fixture");
    obs_path
}

// ============================================================================
// Shadow Status
// ============================================================================

#[test]
fn test_shadow_status_success() {
    let dir = tempdir().expect("tempdir");

    pt_core()
        .env("PROCESS_TRIAGE_DATA", dir.path())
        .args(["--format", "json", "shadow", "status"])
        .assert()
        .success()
        .code(0);
}

#[test]
fn test_shadow_status_json_schema() {
    let dir = tempdir().expect("tempdir");

    let output = pt_core()
        .env("PROCESS_TRIAGE_DATA", dir.path())
        .args(["--format", "json", "shadow", "status"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    let json: Value = serde_json::from_slice(&output).expect("parse JSON");

    assert_eq!(json["command"], "shadow status");
    assert!(
        json.get("running").is_some(),
        "status should have 'running' field"
    );
    assert!(json.get("pid").is_some(), "status should have 'pid' field");
    assert!(
        json.get("stale_pid_file").is_some(),
        "status should have 'stale_pid_file' field"
    );
    assert!(
        json.get("base_dir").is_some(),
        "status should have 'base_dir' field"
    );
    assert!(
        json.get("stats").is_some(),
        "status should have 'stats' field"
    );
}

#[test]
fn test_shadow_status_not_running() {
    let dir = tempdir().expect("tempdir");

    let output = pt_core()
        .env("PROCESS_TRIAGE_DATA", dir.path())
        .args(["--format", "json", "shadow", "status"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    let json: Value = serde_json::from_slice(&output).expect("parse JSON");

    assert_eq!(json["running"], false, "should not be running");
    assert!(json["pid"].is_null(), "pid should be null when not running");
    assert_eq!(
        json["stale_pid_file"], false,
        "no stale pid file in fresh dir"
    );
}

#[test]
fn test_shadow_status_stale_pid_detection() {
    let dir = tempdir().expect("tempdir");
    let shadow_dir = dir.path().join("shadow");
    fs::create_dir_all(&shadow_dir).expect("create shadow dir");

    // Write a PID file for a process that doesn't exist (PID 999999)
    let pid_path = shadow_dir.join("shadow.pid");
    fs::write(&pid_path, "999999").expect("write fake pid");

    let output = pt_core()
        .env("PROCESS_TRIAGE_DATA", dir.path())
        .args(["--format", "json", "shadow", "status"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    let json: Value = serde_json::from_slice(&output).expect("parse JSON");

    assert_eq!(
        json["running"], false,
        "stale process should not show as running"
    );
    assert_eq!(json["stale_pid_file"], true, "should detect stale pid file");
}

// ============================================================================
// Shadow Stop
// ============================================================================

#[test]
fn test_shadow_stop_not_running_success() {
    let dir = tempdir().expect("tempdir");

    pt_core()
        .env("PROCESS_TRIAGE_DATA", dir.path())
        .args(["--format", "json", "shadow", "stop"])
        .assert()
        .success()
        .code(0);
}

#[test]
fn test_shadow_stop_not_running_json_schema() {
    let dir = tempdir().expect("tempdir");

    let output = pt_core()
        .env("PROCESS_TRIAGE_DATA", dir.path())
        .args(["--format", "json", "shadow", "stop"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    let json: Value = serde_json::from_slice(&output).expect("parse JSON");

    assert_eq!(json["command"], "shadow stop");
    assert_eq!(json["running"], false);
    assert!(
        json.get("message").is_some(),
        "should have message when not running"
    );
}

/// Birth as pid files record it (Linux start ticks, macOS start microseconds).
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn birth_of(pid: u32) -> u64 {
    #[cfg(target_os = "linux")]
    {
        pt_core::collect::proc_parsers::read_required_proc_stat(pid)
            .expect("read bystander stat")
            .starttime
    }
    #[cfg(target_os = "macos")]
    {
        pt_core::collect::read_bsd_info(pid)
            .expect("read bystander bsd info")
            .start_us
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn birth_record(pid: u32, birth: u64) -> String {
    let record = format!("{pid} {birth}");
    #[cfg(target_os = "linux")]
    let record = {
        let identity = pt_core::action::signal::capture_process_signal_identity(pid).unwrap();
        let boot = identity.start_id.0.split(':').next().unwrap();
        format!("{record} {} {boot}", identity.uid)
    };
    record
}

/// Run `shadow stop` against a pid file naming a live bystander, with the birth
/// sidecar `birth(pid)` returns (none for a pre-2.3.0 file); report whether the
/// bystander survived, the JSON response and whether the pid file is left.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn stop_with_pid_file(birth: impl Fn(u32) -> Option<u64>) -> (bool, Value, bool) {
    let dir = tempdir().expect("tempdir");
    let shadow_dir = dir.path().join("shadow");
    fs::create_dir_all(&shadow_dir).expect("create shadow dir");
    let mut bystander = std::process::Command::new("sleep")
        .arg("60")
        .spawn()
        .expect("spawn bystander");
    let pid_path = shadow_dir.join("shadow.pid");
    let recorded_birth = birth(bystander.id());
    if let Some(birth) = recorded_birth {
        fs::write(
            shadow_dir.join("shadow.pid.birth"),
            birth_record(bystander.id(), birth),
        )
        .expect("write birth sidecar");
    }
    fs::write(&pid_path, bystander.id().to_string()).expect("write pid file");

    let output = pt_core()
        .env("PROCESS_TRIAGE_DATA", dir.path())
        .args(["--format", "json", "shadow", "stop"])
        .assert()
        .code(if recorded_birth.is_some() { 0 } else { 3 })
        .get_output()
        .stdout
        .clone();
    std::thread::sleep(Duration::from_millis(300));
    let survived = bystander.try_wait().expect("poll bystander").is_none();
    let _ = bystander.kill();
    let _ = bystander.wait();
    let json: Value = serde_json::from_slice(&output).expect("parse JSON");
    (survived, json, pid_path.exists())
}

/// A pid file from before v2.3.0 records no birth: stop cannot tell the observer
/// from an unrelated process that reused the pid, so it does not signal.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn test_shadow_stop_does_not_signal_an_unverified_pid_file() {
    let (survived, json, pid_file_left) = stop_with_pid_file(|_| None);
    assert!(survived, "stop signalled an unverified pid: {json}");
    assert!(json["running"].is_null(), "{json}");
    assert_eq!(json["signaled"], false, "{json}");
    assert!(pid_file_left, "an unverified pid file must be kept: {json}");
}

/// The observer died without cleanup and its pid now belongs to another process
/// (different birth): not signalled, and the stale file is cleared.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn test_shadow_stop_does_not_signal_a_reused_pid() {
    let (survived, json, pid_file_left) =
        stop_with_pid_file(|pid| Some(birth_of(pid).wrapping_add(1)));
    assert!(survived, "stop signalled a reused pid: {json}");
    assert_eq!(json["running"], false, "{json}");
    assert!(!pid_file_left, "stale pid file kept: {json}");
}

/// The recorded birth matches the live process: stop signals it.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn test_shadow_stop_signals_the_recorded_observer() {
    let (survived, json, pid_file_left) = stop_with_pid_file(|pid| Some(birth_of(pid)));
    assert!(
        !survived,
        "stop did not signal the recorded process: {json}"
    );
    assert_eq!(json["stopped"], true);
    assert_eq!(json["running"], false);
    assert!(!pid_file_left, "confirmed stop should clear the pid file");
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn test_shadow_stop_retains_identity_when_exit_is_unconfirmed() {
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};

    let dir = tempdir().unwrap();
    let shadow_dir = dir.path().join("shadow");
    fs::create_dir_all(&shadow_dir).unwrap();
    let mut child = Command::new("sh")
        .args(["-c", "trap '' TERM; echo ready; exec sleep 30"])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut ready = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut ready)
        .unwrap();
    assert_eq!(ready.trim(), "ready");
    let pid = child.id();
    let birth = birth_of(pid);
    let record = birth_record(pid, birth);
    fs::write(shadow_dir.join("shadow.pid"), pid.to_string()).unwrap();
    fs::write(shadow_dir.join("shadow.pid.birth"), &record).unwrap();
    let result = pt_core()
        .env("PROCESS_TRIAGE_DATA", dir.path())
        .args(["--format", "json", "--timeout", "0", "shadow", "stop"])
        .output();
    let alive = child.try_wait().unwrap().is_none();
    if alive {
        child.kill().unwrap();
    }
    child.wait().unwrap();
    let result = result.unwrap();
    assert!(alive);
    assert_eq!(result.status.code(), Some(3));
    let response: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(response["signaled"], true);
    assert_eq!(response["stopped"], false);
    assert_eq!(response["running"], true);
    assert_eq!(
        fs::read_to_string(shadow_dir.join("shadow.pid")).unwrap(),
        pid.to_string()
    );
    assert_eq!(
        fs::read_to_string(shadow_dir.join("shadow.pid.birth")).unwrap(),
        record
    );
}

#[cfg(all(target_os = "linux", feature = "daemon"))]
#[test]
fn test_daemon_stop_requires_full_identity_and_observed_exit() {
    use std::io::{BufRead, BufReader};
    use std::os::fd::AsRawFd;
    use std::os::unix::process::CommandExt;
    use std::process::{Command as ProcessCommand, Stdio};

    struct ChildGuard(std::process::Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    for case in ["missing", "legacy", "boot", "owner", "ignore_term", "exit"] {
        let dir = tempdir().unwrap();
        let daemon = dir.path().join("daemon");
        fs::create_dir_all(&daemon).unwrap();
        let lock_path = daemon.join("daemon.pid.lock");
        let lock = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&lock_path)
            .unwrap();
        let fd = lock.as_raw_fd();
        // SAFETY: the open descriptor is valid; the child inherits this same
        // open-file-description lock, and the parent drops it after spawning.
        assert_eq!(unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) }, 0);
        let mut command = ProcessCommand::new("sh");
        command
            .args([
                "-c",
                if case == "ignore_term" {
                    "trap '' TERM; printf 'ready\\n'; exec sleep 30"
                } else {
                    "printf 'ready\\n'; exec sleep 30"
                },
            ])
            .stdout(Stdio::piped());
        // SAFETY: only fcntl on an existing descriptor runs between fork/exec.
        unsafe {
            command.pre_exec(move || {
                let flags = libc::fcntl(fd, libc::F_GETFD);
                if flags < 0 || libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = ChildGuard(command.spawn().unwrap());
        drop(lock);
        let mut ready = String::new();
        BufReader::new(child.0.stdout.take().unwrap())
            .read_line(&mut ready)
            .unwrap();
        assert_eq!(ready.trim(), "ready");
        let pid = child.0.id();
        let birth = birth_of(pid);
        let identity = pt_core::action::signal::capture_process_signal_identity(pid).unwrap();
        let boot = identity.start_id.0.split(':').next().unwrap();
        let record = match case {
            "missing" => None,
            "legacy" => Some(format!("{pid} {birth}")),
            "boot" => Some(format!("{pid} {birth} {} another-boot", identity.uid)),
            "owner" => Some(format!(
                "{pid} {birth} {} {boot}",
                identity.uid.wrapping_add(1)
            )),
            _ => Some(birth_record(pid, birth)),
        };
        let pid_path = daemon.join("daemon.pid");
        let identity_path = daemon.join("daemon.pid.birth");
        fs::write(&lock_path, pid.to_string()).unwrap();
        fs::write(&pid_path, pid.to_string()).unwrap();
        if let Some(record) = &record {
            fs::write(&identity_path, record).unwrap();
        }
        let result = pt_core()
            .env("PROCESS_TRIAGE_DATA", dir.path())
            .args([
                "--format",
                "json",
                "--timeout",
                if case == "exit" { "5" } else { "0" },
                "daemon",
                "stop",
            ])
            .output()
            .unwrap();
        let alive = child.0.try_wait().unwrap().is_none();
        if case == "exit" {
            assert!(result.status.success(), "{case}: {result:?}");
            assert!(!alive, "stop did not terminate the recorded child");
            assert!(!pid_path.exists());
            assert!(!identity_path.exists());
        } else {
            assert!(!result.status.success(), "{case}: {result:?}");
            assert!(
                alive,
                "{case}: stop terminated a refused or TERM-ignoring child"
            );
            assert_eq!(fs::read_to_string(&pid_path).unwrap(), pid.to_string());
            assert_eq!(fs::read_to_string(&identity_path).ok(), record);
        }
        if matches!(case, "ignore_term" | "exit") {
            let json: Value = serde_json::from_slice(&result.stdout).unwrap();
            assert_eq!(json["signaled"], true);
            assert_eq!(json["stopped"], case == "exit");
            assert_eq!(json["running"], case != "exit");
            if case == "ignore_term" {
                assert_eq!(result.status.code(), Some(3));
            }
        }
    }
}

// ============================================================================
// Shadow Export
// ============================================================================

#[test]
fn test_shadow_export_empty_store_success() {
    let dir = tempdir().expect("tempdir");

    // Export from empty store should produce empty array
    let output = pt_core()
        .env("PROCESS_TRIAGE_DATA", dir.path())
        .args(["--format", "json", "shadow", "export"])
        .assert()
        .success()
        .code(0)
        .get_output()
        .stdout
        .clone();

    let json: Value = serde_json::from_slice(&output).expect("parse JSON");
    assert!(json.is_array(), "empty export should produce JSON array");
    assert_eq!(
        json.as_array().unwrap().len(),
        0,
        "empty export should have 0 observations"
    );
}

#[test]
fn test_shadow_export_with_fixtures() {
    let dir = tempdir().expect("tempdir");
    let shadow_dir = dir.path().join("shadow");
    write_fixture_observations(&shadow_dir, 3);

    let output = pt_core()
        .env("PROCESS_TRIAGE_DATA", dir.path())
        .args(["--format", "json", "shadow", "export"])
        .assert()
        .success()
        .code(0)
        .get_output()
        .stdout
        .clone();

    let json: Value = serde_json::from_slice(&output).expect("parse JSON");
    assert!(json.is_array(), "export should produce JSON array");

    let observations = json.as_array().unwrap();
    assert_eq!(observations.len(), 3, "should export 3 observations");

    // Verify observation structure
    for (i, obs) in observations.iter().enumerate() {
        assert!(
            obs.get("timestamp").is_some(),
            "observation[{}] should have timestamp",
            i
        );
        assert!(
            obs.get("pid").is_some(),
            "observation[{}] should have pid",
            i
        );
        assert!(
            obs.get("identity_hash").is_some(),
            "observation[{}] should have identity_hash",
            i
        );
        assert!(
            obs.get("state").is_some(),
            "observation[{}] should have state",
            i
        );
        assert!(
            obs.get("belief").is_some(),
            "observation[{}] should have belief",
            i
        );
    }
}

#[test]
fn test_shadow_export_observation_fields() {
    let dir = tempdir().expect("tempdir");
    let shadow_dir = dir.path().join("shadow");
    write_fixture_observations(&shadow_dir, 1);

    let output = pt_core()
        .env("PROCESS_TRIAGE_DATA", dir.path())
        .args(["--format", "json", "shadow", "export"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    let json: Value = serde_json::from_slice(&output).expect("parse JSON");
    let obs = &json[0];

    // Verify state snapshot fields
    let state = &obs["state"];
    assert!(
        state.get("cpu_percent").is_some(),
        "state should have cpu_percent"
    );
    assert!(
        state.get("memory_bytes").is_some(),
        "state should have memory_bytes"
    );
    assert!(
        state.get("rss_bytes").is_some(),
        "state should have rss_bytes"
    );
    assert!(
        state.get("fd_count").is_some(),
        "state should have fd_count"
    );
    assert!(
        state.get("thread_count").is_some(),
        "state should have thread_count"
    );

    // Verify belief state fields
    let belief = &obs["belief"];
    assert!(
        belief.get("p_abandoned").is_some(),
        "belief should have p_abandoned"
    );
    assert!(
        belief.get("p_legitimate").is_some(),
        "belief should have p_legitimate"
    );
    assert!(
        belief.get("confidence").is_some(),
        "belief should have confidence"
    );
    assert!(belief.get("score").is_some(), "belief should have score");
    assert!(
        belief.get("recommendation").is_some(),
        "belief should have recommendation"
    );
}

#[test]
fn test_shadow_export_with_limit() {
    let dir = tempdir().expect("tempdir");
    let shadow_dir = dir.path().join("shadow");
    write_fixture_observations(&shadow_dir, 5);

    let output = pt_core()
        .env("PROCESS_TRIAGE_DATA", dir.path())
        .args(["--format", "json", "shadow", "export", "--limit", "2"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    let json: Value = serde_json::from_slice(&output).expect("parse JSON");
    let observations = json.as_array().unwrap();
    assert_eq!(
        observations.len(),
        2,
        "should export at most 2 observations with --limit 2"
    );
}

#[test]
fn test_shadow_export_to_file() {
    let dir = tempdir().expect("tempdir");
    let shadow_dir = dir.path().join("shadow");
    write_fixture_observations(&shadow_dir, 3);

    let output_path = dir.path().join("exported.json");

    let output = pt_core()
        .env("PROCESS_TRIAGE_DATA", dir.path())
        .args([
            "--format",
            "json",
            "shadow",
            "export",
            "-o",
            output_path.to_str().unwrap(),
        ])
        .assert()
        .success()
        .code(0)
        .get_output()
        .stdout
        .clone();

    // File should exist with valid JSON
    assert!(output_path.exists(), "exported file should exist");
    let content = fs::read_to_string(&output_path).expect("read exported file");
    let file_json: Value = serde_json::from_str(&content).expect("file should be valid JSON");
    assert!(file_json.is_array(), "file should contain JSON array");
    assert_eq!(
        file_json.as_array().unwrap().len(),
        3,
        "file should have 3 observations"
    );

    // Stdout should have metadata response
    let meta: Value = serde_json::from_slice(&output).expect("parse metadata JSON");
    assert_eq!(meta["command"], "shadow export");
    assert_eq!(meta["count"], 3);
}

#[test]
fn shadow_history_window_selects_across_batches_and_keeps_prior_verdict_context() {
    use pt_telemetry::shadow::EventType;

    let dir = tempdir().unwrap();
    let store = dir.path().join("shadow");
    let first_batch = write_fixture_observations(&store, 1);
    let seed: Vec<Value> = serde_json::from_slice(&fs::read(&first_batch).unwrap()).unwrap();
    let observation = |minute: u8, verdict: bool| {
        let mut obs = seed[0].clone();
        let timestamp = format!("2026-01-15T10:{minute:02}:00Z");
        obs["timestamp"] = serde_json::json!(timestamp);
        let birth = format!("{:064x}", 1000);
        obs["events"] = if verdict {
            serde_json::json!([{
                "timestamp": timestamp,
                "event_type": EventType::HumanVerdict,
                "details": serde_json::json!({
                    "source": "agent_label",
                    "verdict": "kill",
                    "process_birth_id": birth,
                }).to_string(),
            }])
        } else {
            serde_json::json!([{
                "timestamp": timestamp,
                "event_type": EventType::EvidenceSnapshot,
                "details": serde_json::json!({
                    "process_birth_id": birth,
                    "comm": "worker",
                }).to_string(),
            }])
        };
        obs
    };
    let initial = observation(0, false);
    let label = observation(1, true);
    let trained = observation(2, false);
    let repeated = observation(3, true);
    fs::write(
        &first_batch,
        serde_json::to_vec(&[&repeated, &initial]).unwrap(),
    )
    .unwrap();
    let other = store.join("warm/pid_1000");
    fs::create_dir_all(&other).unwrap();
    fs::write(
        other.join("20260115_100100.000000_1000_1.json"),
        serde_json::to_vec(&[&trained, &label]).unwrap(),
    )
    .unwrap();

    fs::write(store.join("observations/stats.json"), b"{}").unwrap();
    fs::write(other.join("pending.json"), b"{}").unwrap();
    // Neither output is an input batch when the commands run again, even
    // when the export is placed next to an actual published batch.
    let report = store.join("recent-report.json");
    let export = other.join("recent-export.json");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&store, other.join("loop")).unwrap();
    let full = pt_core()
        .env("PROCESS_TRIAGE_DATA", dir.path())
        .args(["--format", "json", "shadow", "report"])
        .assert()
        .success();
    let full = parse_last_json_object(&full.get_output().stdout);
    assert_eq!(full["positive_labels"], 1);
    for _ in 0..2 {
        pt_core()
            .env("PROCESS_TRIAGE_DATA", dir.path())
            .args(["--format", "json", "shadow", "export", "--limit", "2", "-o"])
            .arg(&export)
            .assert()
            .success();
        let rows: Vec<Value> = serde_json::from_slice(&fs::read(&export).unwrap()).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["timestamp"], trained["timestamp"]);
        assert_eq!(rows[1]["timestamp"], repeated["timestamp"]);

        pt_core()
            .env("PROCESS_TRIAGE_DATA", dir.path())
            .args(["--format", "json", "shadow", "report", "--limit", "2", "-o"])
            .arg(&report)
            .assert()
            .success();
        let summary: Value = serde_json::from_slice(&fs::read(&report).unwrap()).unwrap();
        assert_eq!(summary["total_predictions"], 1);
        assert_eq!(summary["pending_predictions"], 1);
        assert_eq!(summary["positive_labels"], 0);
    }
}

#[test]
fn test_shadow_export_jsonl_format() {
    let dir = tempdir().expect("tempdir");
    let shadow_dir = dir.path().join("shadow");
    write_fixture_observations(&shadow_dir, 3);

    let output_path = dir.path().join("exported.jsonl");

    pt_core()
        .env("PROCESS_TRIAGE_DATA", dir.path())
        .args([
            "--format",
            "json",
            "shadow",
            "export",
            "--export-format",
            "jsonl",
            "-o",
            output_path.to_str().unwrap(),
        ])
        .assert()
        .success()
        .code(0);

    let content = fs::read_to_string(&output_path).expect("read JSONL file");
    let lines: Vec<&str> = content.lines().filter(|l| !l.is_empty()).collect();
    assert_eq!(lines.len(), 3, "JSONL should have 3 lines");

    // Each line should be valid JSON
    for (i, line) in lines.iter().enumerate() {
        let _: Value = serde_json::from_str(line)
            .unwrap_or_else(|e| panic!("JSONL line {} should be valid JSON: {}", i, e));
    }
}

#[test]
fn test_shadow_export_chronological_order() {
    let dir = tempdir().expect("tempdir");
    let shadow_dir = dir.path().join("shadow");
    write_fixture_observations(&shadow_dir, 5);

    let output = pt_core()
        .env("PROCESS_TRIAGE_DATA", dir.path())
        .args(["--format", "json", "shadow", "export"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    let json: Value = serde_json::from_slice(&output).expect("parse JSON");
    let observations = json.as_array().unwrap();

    // Verify chronological order (earliest first)
    for i in 1..observations.len() {
        let prev_ts = observations[i - 1]["timestamp"].as_str().unwrap();
        let curr_ts = observations[i]["timestamp"].as_str().unwrap();
        assert!(
            prev_ts <= curr_ts,
            "observations should be in chronological order: {} <= {}",
            prev_ts,
            curr_ts
        );
    }
}

// ============================================================================
// Shadow Report
// ============================================================================

#[test]
fn test_shadow_report_empty_store_success() {
    let dir = tempdir().expect("tempdir");

    // Report with no data should succeed (prints message to stderr)
    pt_core()
        .env("PROCESS_TRIAGE_DATA", dir.path())
        .args(["--format", "json", "shadow", "report"])
        .assert()
        .success()
        .code(0);
}

#[test]
fn test_shadow_report_with_fixtures_structured() {
    let dir = tempdir().expect("tempdir");
    let shadow_dir = dir.path().join("shadow");
    write_fixture_observations(&shadow_dir, 5);

    let output = pt_core()
        .env("PROCESS_TRIAGE_DATA", dir.path())
        .args(["--format", "json", "shadow", "report"])
        .assert()
        .success()
        .code(0)
        .get_output()
        .stdout
        .clone();

    // Structured report should be valid JSON
    if !output.is_empty() {
        let json: Value = serde_json::from_slice(&output).expect("parse JSON");
        assert!(json.is_object(), "structured report should be JSON object");
    }
}

#[test]
fn test_shadow_report_to_file() {
    let dir = tempdir().expect("tempdir");
    let shadow_dir = dir.path().join("shadow");
    write_fixture_observations(&shadow_dir, 5);

    let output_path = dir.path().join("report.json");

    pt_core()
        .env("PROCESS_TRIAGE_DATA", dir.path())
        .args([
            "--format",
            "json",
            "shadow",
            "report",
            "-o",
            output_path.to_str().unwrap(),
        ])
        .assert()
        .success()
        .code(0);

    // If file was created, it should be valid JSON
    if output_path.exists() {
        let content = fs::read_to_string(&output_path).expect("read report file");
        let _: Value = serde_json::from_str(&content).expect("report file should be valid JSON");
    }
}

#[test]
fn test_shadow_report_with_threshold() {
    let dir = tempdir().expect("tempdir");
    let shadow_dir = dir.path().join("shadow");
    write_fixture_observations(&shadow_dir, 5);

    pt_core()
        .env("PROCESS_TRIAGE_DATA", dir.path())
        .args(["--format", "json", "shadow", "report", "--threshold", "0.9"])
        .assert()
        .success()
        .code(0);
}

#[test]
fn test_shadow_report_with_limit() {
    let dir = tempdir().expect("tempdir");
    let shadow_dir = dir.path().join("shadow");
    write_fixture_observations(&shadow_dir, 10);

    pt_core()
        .env("PROCESS_TRIAGE_DATA", dir.path())
        .args(["--format", "json", "shadow", "report", "--limit", "3"])
        .assert()
        .success()
        .code(0);
}

// ============================================================================
// Shadow Start (foreground, limited iterations)
// ============================================================================

fn write_observer_policy(path: &std::path::Path) {
    fs::create_dir_all(path).expect("config directory");
    let mut policy = pt_core::config::Policy::default();
    // These tests only observe. Include ordinary processes on root and non-root
    // runners so a zero-threshold scan reliably produces a PlanReady outcome.
    policy.guardrails.builtin_protection = false;
    policy.guardrails.protected_users.clear();
    policy.guardrails.protected_categories.clear();
    policy.guardrails.protected_patterns.clear();
    policy.guardrails.never_kill_ppid.clear();
    fs::write(
        path.join("policy.json"),
        serde_json::to_vec_pretty(&policy).expect("policy JSON"),
    )
    .expect("write observer policy");
}

#[test]
fn shadow_observer_uses_explicit_config_and_accepts_plan_ready() {
    let dir = tempdir().expect("tempdir");
    let config = dir.path().join("explicit config 'quoted'");
    let invalid_fallback = dir.path().join("invalid fallback");
    write_observer_policy(&config);
    fs::create_dir_all(&invalid_fallback).expect("fallback directory");
    fs::write(invalid_fallback.join("policy.json"), "not JSON").expect("invalid fallback policy");

    let output = pt_core()
        .env("PROCESS_TRIAGE_DATA", dir.path().join("data"))
        .env("PROCESS_TRIAGE_RETENTION", "off")
        .env("PT_CONFIG_DIR", &invalid_fallback)
        .arg("--config")
        .arg(&config)
        .args([
            "--format",
            "json",
            "shadow",
            "start",
            "--iterations",
            "1",
            "--min-age",
            "0",
            "--min-posterior",
            "0",
            "--sample-size",
            "1",
        ])
        .assert()
        .success()
        .get_output()
        .clone();

    let report = parse_last_json_object_with_command(&output.stdout, "shadow run");
    assert_eq!(report["iterations"], 1);
    assert_eq!(report["iterations_succeeded"], 1);
    assert_eq!(report["iterations_failed"], 0);
    assert_eq!(report["last_iteration_exit_code"], 1);
    assert!(report["last_error"].is_null());
    assert!(
        !String::from_utf8_lossy(&output.stderr).contains("iteration 1 failed"),
        "PlanReady must not be reported as a failed observation"
    );
    assert!(
        dir.path().join("data/shadow/pending.json").is_file(),
        "successful observation must persist shadow state"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn shadow_filtered_empty_plans_preserve_live_trajectories_and_confirm_exits() {
    use pt_telemetry::shadow::{EventType, Observation};
    use std::process::{Child, Command as ProcessCommand, Stdio};

    struct OwnedChild(Child);
    impl Drop for OwnedChild {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let dir = tempdir().unwrap();
    let config = dir.path().join("config");
    let data = dir.path().join("data");
    write_observer_policy(&config);
    let spawn = || {
        OwnedChild(
            ProcessCommand::new("sh")
                .args(["-c", "read ignored"])
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        )
    };
    let mut child = spawn();
    let mut other = spawn();
    let pid = child.0.id().to_string();
    let other_pid = other.0.id().to_string();
    let plan = |selected_pid: &str, sample: Option<&str>| {
        let mut cmd = pt_core();
        cmd.env("PROCESS_TRIAGE_DATA", &data)
            .env("PROCESS_TRIAGE_RETENTION", "off")
            .arg("--config")
            .arg(&config)
            .args([
                "--format",
                "json",
                "--shadow",
                "agent",
                "plan",
                "--pids",
                selected_pid,
                "--min-age",
                "0",
                "--min-posterior",
                "0",
                "--window-ms",
                "100",
                "--probe-budget-ms",
                "0",
            ]);
        if let Some(sample) = sample {
            cmd.args(["--sample-size", sample]);
        }
        let output = cmd
            .assert()
            .code(if sample == Some("0") { 0 } else { 1 })
            .get_output()
            .stdout
            .clone();
        parse_last_json_object(&output)
    };
    let planned = plan(&pid, None);
    let pending_path = data.join("shadow/pending.json");
    let pending =
        || -> Vec<Value> { serde_json::from_slice(&fs::read(&pending_path).unwrap()).unwrap() };
    let initial = pending();
    assert_eq!(initial.len(), 1);
    let hash = initial[0]["identity_hash"].clone();
    let candidate = planned["candidates"]
        .as_array()
        .unwrap()
        .iter()
        .find(|candidate| candidate["pid"].as_u64() == Some(u64::from(child.0.id())))
        .expect("the owned child has a measured prediction");
    let measured = &candidate["activity"];
    let state = &initial[0]["state"];
    let recorded = &state["activity"];
    assert_eq!(state["schema_version"], 1);
    assert_eq!(recorded["source"], "procfs_window");
    assert_eq!(recorded["requested_window_ms"], 100);
    assert!(measured["cpu_error"].is_null(), "{measured}");
    assert!(measured["io_error"].is_null(), "{measured}");
    assert!(
        (state["cpu_percent"].as_f64().unwrap() - measured["cpu_percent"].as_f64().unwrap()).abs()
            < 1e-4
    );
    assert_eq!(recorded["cpu_ticks"], measured["cpu_ticks"]);
    assert_eq!(
        recorded["cpu_window_seconds"],
        measured["cpu_window_seconds"]
    );
    assert_eq!(recorded["io_window_seconds"], measured["io_window_seconds"]);
    assert_eq!(recorded["io_read_delta_bytes"], measured["io_read_bytes"]);
    assert_eq!(recorded["io_write_delta_bytes"], measured["io_write_bytes"]);
    assert!(state["fd_count"].is_null());
    assert!(state["io_read_bytes"].is_null());
    assert!(state["io_write_bytes"].is_null());

    // Each invocation reopens persisted state. The first child stays in the
    // census while a PID filter directs all inference to the other child.
    for _ in 0..3 {
        plan(&other_pid, None);
        assert!(child.0.try_wait().unwrap().is_none());
        let records = pending();
        assert_eq!(records.len(), 2);
        let original = records
            .iter()
            .find(|record| record["identity_hash"] == hash)
            .unwrap();
        assert_eq!(original["miss_count"], 0);
        assert_eq!(original["exit_recorded"], false);
    }

    // EOF lets this owned child finish; wait reaps it before any subsequent
    // scan, so no zombie wait status can explain the observed disappearance.
    drop(child.0.stdin.take());
    child.0.wait().unwrap();
    plan(&other_pid, Some("0"));
    let records = pending();
    let original = records
        .iter()
        .find(|record| record["identity_hash"] == hash)
        .unwrap();
    assert_eq!(original["miss_count"], 1);
    plan(&other_pid, Some("0"));
    let records = pending();
    assert_eq!(records.len(), 1);
    assert_ne!(records[0]["identity_hash"], hash);
    assert!(other.0.try_wait().unwrap().is_none());

    let output = pt_core()
        .env("PROCESS_TRIAGE_DATA", &data)
        .args(["--format", "json", "shadow", "export"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let observations: Vec<Observation> = serde_json::from_slice(&output).unwrap();
    assert_eq!(
        observations.len(),
        5,
        "four scored observations and one true departure"
    );
    let exits: Vec<_> = observations
        .iter()
        .filter(|observation| {
            observation
                .events
                .iter()
                .any(|event| event.event_type == EventType::ProcessExit)
        })
        .collect();
    assert_eq!(exits.len(), 1);
    let exit = exits[0];
    assert_eq!(serde_json::json!(exit.identity_hash), hash);
    assert_eq!(exit.belief.recommendation, "observed_exit");
    assert_eq!(exit.belief.p_abandoned, 0.0);
    assert_eq!(exit.belief.p_legitimate, 0.0);

    let output = pt_core()
        .env("PROCESS_TRIAGE_DATA", &data)
        .args(["--format", "json", "shadow", "report"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let report: Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(report["total_predictions"], 2);
    assert_eq!(report["pending_predictions"], 1);
    assert_eq!(report["unlabeled_outcomes"], 1);
    assert_eq!(report["positive_labels"], 0);
    assert_eq!(report["negative_labels"], 0);
    assert!(report["metrics"].is_null());
}

#[test]
fn shadow_observer_reports_failed_iterations_and_returns_failure() {
    let dir = tempdir().expect("tempdir");
    let valid_fallback = dir.path().join("valid fallback");
    let invalid_config = dir.path().join("invalid explicit config");
    write_observer_policy(&valid_fallback);
    fs::create_dir_all(&invalid_config).expect("explicit config directory");
    fs::write(invalid_config.join("policy.json"), "not JSON").expect("invalid explicit policy");

    let output = pt_core()
        .env("PROCESS_TRIAGE_DATA", dir.path().join("data"))
        .env("PT_CONFIG_DIR", &valid_fallback)
        .arg("--config")
        .arg(&invalid_config)
        .args([
            "--format",
            "json",
            "shadow",
            "start",
            "--iterations",
            "2",
            "--interval",
            "0",
        ])
        .assert()
        .code(3)
        .get_output()
        .clone();

    let report = parse_last_json_object_with_command(&output.stdout, "shadow run");
    assert_eq!(report["iterations"], 2);
    assert_eq!(report["iterations_succeeded"], 0);
    assert_eq!(report["iterations_failed"], 2);
    assert_eq!(report["last_iteration_exit_code"], 20);
    assert!(report["last_error"].as_str().is_some_and(|s| !s.is_empty()));
    assert!(String::from_utf8_lossy(&output.stderr).contains("iteration 2 failed"));
}

#[test]
fn shadow_observer_reports_unwritable_observation_store() {
    let dir = tempdir().expect("tempdir");
    let config = dir.path().join("config");
    let data = dir.path().join("data");
    write_observer_policy(&config);
    fs::create_dir_all(&data).expect("data directory");
    // A file in place of the shadow directory fails even for a root test runner.
    fs::write(data.join("shadow"), "not a directory").expect("blocked store");

    let output = pt_core()
        .env("PROCESS_TRIAGE_DATA", &data)
        .env("PROCESS_TRIAGE_RETENTION", "off")
        .arg("--config")
        .arg(&config)
        .args([
            "--format",
            "json",
            "shadow",
            "start",
            "--iterations",
            "1",
            "--sample-size",
            "1",
        ])
        .assert()
        .code(3)
        .get_output()
        .clone();

    let report = parse_last_json_object_with_command(&output.stdout, "shadow run");
    assert_eq!(report["iterations_succeeded"], 0);
    assert_eq!(report["iterations_failed"], 1);
    assert_eq!(report["last_iteration_exit_code"], 21);
    assert!(String::from_utf8_lossy(&output.stderr).contains("failed to initialize storage"));
}

#[test]
fn test_shadow_start_foreground_one_iteration() {
    let dir = tempdir().expect("tempdir");

    // Run 1 iteration in foreground with a short interval and small sample
    // to keep inference fast in CI.
    let mut cmd = pt_core();
    cmd.timeout(Duration::from_secs(300));

    let output = cmd
        .env("PROCESS_TRIAGE_DATA", dir.path())
        .args([
            "--format",
            "json",
            "shadow",
            "start",
            "--iterations",
            "1",
            "--interval",
            "1",
            "--sample-size",
            "5",
        ])
        .assert()
        .success()
        .code(0)
        .get_output()
        .stdout
        .clone();

    // Shadow run inherits stdout from iteration subprocess, so parse the last JSON object
    let json = parse_last_json_object_with_command(&output, "shadow run");
    assert_eq!(json["command"], "shadow run");
    assert_eq!(json["iterations"], 1, "should have completed 1 iteration");
    assert!(json.get("base_dir").is_some(), "should have base_dir");
}

#[test]
fn shadow_iteration_deadline_allows_the_next_observation_to_run() {
    let dir = tempdir().unwrap();
    let result = pt_core()
        .env("PROCESS_TRIAGE_DATA", dir.path())
        .args([
            "--format",
            "json",
            "--timeout",
            "0",
            "shadow",
            "start",
            "--iterations",
            "2",
            "--interval",
            "0",
        ])
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(3));
    let summary = parse_last_json_object_with_command(&result.stdout, "shadow run");
    assert_eq!(summary["iterations"], 2);
    assert_eq!(summary["iterations_failed"], 2);
    assert_eq!(summary["iterations_cancelled"], 0);
    assert!(summary["last_iteration_exit_code"].is_null());
    assert!(summary["last_error"]
        .as_str()
        .unwrap()
        .contains("timed out"));
}

// ============================================================================
// Shadow Start Background (Lock Detection)
// ============================================================================

#[test]
fn test_shadow_start_background_lock_detection() {
    let dir = tempdir().expect("tempdir");
    let shadow_dir = dir.path().join("shadow");
    fs::create_dir_all(&shadow_dir).expect("create shadow dir");

    // Write a PID file for this process (which IS running)
    let pid_path = shadow_dir.join("shadow.pid");
    fs::write(&pid_path, std::process::id().to_string()).expect("write pid");

    pt_core()
        .env("PROCESS_TRIAGE_DATA", dir.path())
        .args(["--format", "json", "shadow", "start", "--background"])
        .assert()
        .failure()
        .code(14); // LockError
}

#[cfg(target_os = "linux")]
#[test]
fn background_launcher_death_before_publication_never_starts_an_untracked_observer() {
    use std::os::unix::ffi::OsStrExt;
    use std::time::Instant;

    let dir = tempdir().unwrap();
    let shadow = dir.path().join("shadow");
    fs::create_dir_all(&shadow).unwrap();
    // Block the launcher's identity write after spawn without changing the
    // worker or requiring a timing hook in the production CLI.
    let fifo =
        std::ffi::CString::new(shadow.join("shadow.pid.birth").as_os_str().as_bytes()).unwrap();
    // SAFETY: fifo is a live NUL-terminated pathname inside this test's directory.
    assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
    let mut launcher = std::process::Command::new(env!("CARGO_BIN_EXE_pt-core"))
        .env("PROCESS_TRIAGE_DATA", dir.path())
        .args([
            "--timeout",
            "4",
            "shadow",
            "start",
            "--background",
            "--iterations",
            "2",
            "--interval",
            "5",
            "--sample-size",
            "1",
        ])
        .spawn()
        .unwrap();
    let launcher_pid = launcher.id();
    let deadline = Instant::now() + Duration::from_secs(5);
    let worker = loop {
        let observer = fs::read_dir("/proc").unwrap().flatten().find_map(|entry| {
            let pid = entry.file_name().to_str()?.parse().ok()?;
            let stat = pt_core::collect::proc_parsers::read_required_proc_stat(pid).ok()?;
            (stat.ppid == launcher_pid).then_some(pid)
        });
        if let Some(pid) = observer {
            break Some(pid);
        }
        if launcher.try_wait().unwrap().is_some() || Instant::now() >= deadline {
            break None;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    if launcher.try_wait().unwrap().is_none() {
        launcher.kill().unwrap();
    }
    launcher.wait().unwrap();
    let worker = worker.expect("launcher spawned the observer before identity publication");
    assert!(!shadow.join("shadow.pid").exists());

    let deadline = Instant::now() + Duration::from_secs(3);
    while pt_core::collect::proc_parsers::read_required_proc_stat(worker)
        .is_ok_and(|stat| !matches!(stat.state, 'Z' | 'X' | 'x'))
    {
        assert!(
            Instant::now() < deadline,
            "unregistered observer {worker} survived its launcher"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(!shadow.join("pending.json").exists());
}

/// A registered observer must survive the successful launcher's exit and stay
/// stoppable through the published identity, including during its first scan.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn background_observer_survives_successful_publication_and_can_be_stopped() {
    let dir = tempdir().unwrap();
    let start = pt_core()
        .env("PROCESS_TRIAGE_DATA", dir.path())
        .args([
            "--format",
            "json",
            "--timeout",
            "4",
            "shadow",
            "start",
            "--background",
            "--iterations",
            "2",
            "--interval",
            "10",
            "--sample-size",
            "1",
        ])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let start = parse_last_json_object_with_command(&start, "shadow start");
    let pid = start["pid"].as_u64().unwrap() as u32;
    let record = dir.path().join("shadow/shadow.pid");
    assert_eq!(fs::read_to_string(&record).unwrap(), pid.to_string());

    let stop = pt_core()
        .env("PROCESS_TRIAGE_DATA", dir.path())
        .args(["--format", "json", "--timeout", "5", "shadow", "stop"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let stopped = parse_last_json_object_with_command(&stop, "shadow stop");
    assert_eq!(stopped["pid"], pid);
    assert_eq!(stopped["signaled"], true);
    assert_eq!(stopped["stopped"], true);
    assert!(!record.exists());
}

#[test]
fn test_shadow_start_background_clears_stale_pid() {
    let dir = tempdir().expect("tempdir");
    let shadow_dir = dir.path().join("shadow");
    fs::create_dir_all(&shadow_dir).expect("create shadow dir");

    // Write a PID file for a non-existent process
    let pid_path = shadow_dir.join("shadow.pid");
    fs::write(&pid_path, "999999").expect("write stale pid");

    // Starting with a stale PID should succeed (clears stale file + spawns)
    // We use start without --background to avoid actually spawning a daemon
    // and instead test just the foreground path with small sample for speed.
    let mut cmd = pt_core();
    cmd.timeout(Duration::from_secs(300));

    cmd.env("PROCESS_TRIAGE_DATA", dir.path())
        .args([
            "--format",
            "json",
            "shadow",
            "start",
            "--iterations",
            "1",
            "--interval",
            "1",
            "--sample-size",
            "5",
        ])
        .assert()
        .success()
        .code(0);
}

// ============================================================================
// Export → Report Round-Trip
// ============================================================================

#[test]
fn test_shadow_export_report_round_trip() {
    let dir = tempdir().expect("tempdir");
    let shadow_dir = dir.path().join("shadow");
    write_fixture_observations(&shadow_dir, 5);

    // Step 1: Export observations
    let export_output = pt_core()
        .env("PROCESS_TRIAGE_DATA", dir.path())
        .args(["--format", "json", "shadow", "export"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    let exported: Value = serde_json::from_slice(&export_output).expect("parse export JSON");
    let obs_count = exported.as_array().unwrap().len();
    assert!(obs_count > 0, "should have exported observations");

    // Step 2: Generate report
    pt_core()
        .env("PROCESS_TRIAGE_DATA", dir.path())
        .args(["--format", "json", "shadow", "report"])
        .assert()
        .success()
        .code(0);
}

// ============================================================================
// Status → Start → Status → Stop → Status Workflow
// ============================================================================

#[test]
fn test_shadow_lifecycle_foreground_workflow() {
    let dir = tempdir().expect("tempdir");
    let dir_str = dir.path().to_str().unwrap();

    // Step 1: Status before start (should not be running)
    let status_before = pt_core()
        .env("PROCESS_TRIAGE_DATA", dir_str)
        .args(["--format", "json", "shadow", "status"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    let json_before: Value = serde_json::from_slice(&status_before).expect("parse");
    assert_eq!(json_before["running"], false);

    // Step 2: Run 1 iteration in foreground with small sample for speed
    let mut run_cmd = pt_core();
    run_cmd.timeout(Duration::from_secs(300));

    let run_output = run_cmd
        .env("PROCESS_TRIAGE_DATA", dir_str)
        .args([
            "--format",
            "json",
            "shadow",
            "start",
            "--iterations",
            "1",
            "--interval",
            "1",
            "--sample-size",
            "5",
        ])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    // Shadow run inherits stdout from iteration subprocess
    let run_json = parse_last_json_object_with_command(&run_output, "shadow run");
    assert_eq!(run_json["command"], "shadow run");
    assert_eq!(run_json["iterations"], 1);

    // Step 3: Status after run (should not be running since foreground exited)
    let status_after = pt_core()
        .env("PROCESS_TRIAGE_DATA", dir_str)
        .args(["--format", "json", "shadow", "status"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    let json_after: Value = serde_json::from_slice(&status_after).expect("parse");
    assert_eq!(json_after["running"], false);

    // Step 4: Stop should be clean (nothing to stop)
    pt_core()
        .env("PROCESS_TRIAGE_DATA", dir_str)
        .args(["--format", "json", "shadow", "stop"])
        .assert()
        .success()
        .code(0);

    eprintln!(
        "[INFO] shadow lifecycle: status(not running) → start(1 iter) → status(not running) → stop(clean)"
    );
}

// ============================================================================
// Output Format Compatibility
// ============================================================================

#[test]
fn test_shadow_commands_work_with_all_formats() {
    let dir = tempdir().expect("tempdir");

    for format in &["json", "toon", "summary"] {
        pt_core()
            .env("PROCESS_TRIAGE_DATA", dir.path())
            .args(["--format", format, "shadow", "status"])
            .assert()
            .success();

        pt_core()
            .env("PROCESS_TRIAGE_DATA", dir.path())
            .args(["--format", format, "shadow", "stop"])
            .assert()
            .success();

        eprintln!("[INFO] Shadow commands work with format '{}'", format);
    }
}

// ============================================================================
// Determinism
// ============================================================================

#[test]
fn test_shadow_status_deterministic() {
    let dir = tempdir().expect("tempdir");

    let output1 = pt_core()
        .env("PROCESS_TRIAGE_DATA", dir.path())
        .args(["--format", "json", "shadow", "status"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    let output2 = pt_core()
        .env("PROCESS_TRIAGE_DATA", dir.path())
        .args(["--format", "json", "shadow", "status"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    let json1: Value = serde_json::from_slice(&output1).expect("parse 1");
    let json2: Value = serde_json::from_slice(&output2).expect("parse 2");

    assert_eq!(json1["running"], json2["running"]);
    assert_eq!(json1["stale_pid_file"], json2["stale_pid_file"]);
    assert_eq!(json1["command"], json2["command"]);
}

#[test]
fn test_shadow_export_deterministic_with_fixtures() {
    let dir = tempdir().expect("tempdir");
    let shadow_dir = dir.path().join("shadow");
    write_fixture_observations(&shadow_dir, 3);

    let output1 = pt_core()
        .env("PROCESS_TRIAGE_DATA", dir.path())
        .args(["--format", "json", "shadow", "export"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    let output2 = pt_core()
        .env("PROCESS_TRIAGE_DATA", dir.path())
        .args(["--format", "json", "shadow", "export"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    let json1: Value = serde_json::from_slice(&output1).expect("parse 1");
    let json2: Value = serde_json::from_slice(&output2).expect("parse 2");

    assert_eq!(
        json1, json2,
        "export should be deterministic with same fixtures"
    );
}
