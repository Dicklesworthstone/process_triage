//! End-to-end tests for agent snapshot workflow.
//!
//! Tests the `agent snapshot` command which creates session snapshots
//! for later comparison and verification.

use assert_cmd::cargo::cargo_bin_cmd;
use assert_cmd::Command;
use predicates::prelude::*;
use serde_json::Value;
use std::time::Duration;

/// Get a Command for pt-core binary.
fn pt_core() -> Command {
    let mut cmd = cargo_bin_cmd!("pt-core");
    cmd.timeout(Duration::from_secs(30));
    cmd
}

#[test]
#[cfg(target_os = "linux")]
fn snapshot_network_listener_child() {
    use std::io::{BufRead, Write};
    if std::env::var_os("PT_SNAPSHOT_NETWORK_CHILD").is_none() {
        return;
    }
    let tcp = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let tcp_port = tcp.local_addr().unwrap().port();
    let _client = std::net::TcpStream::connect(("127.0.0.1", tcp_port)).unwrap();
    let (_server, _) = tcp.accept().unwrap();
    let udp = std::net::UdpSocket::bind(("127.0.0.1", 0)).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let unix_path = directory.path().join("snapshot.sock");
    let _unix = std::os::unix::net::UnixListener::bind(&unix_path).unwrap();
    println!(
        "\nPT_SNAPSHOT_NETWORK_READY {}",
        serde_json::json!({
            "pid": std::process::id(),
            "tcp_port": tcp_port,
            "udp_port": udp.local_addr().unwrap().port(),
            "unix_path": unix_path,
        })
    );
    std::io::stdout().flush().unwrap();
    let mut command = String::new();
    std::io::stdin().lock().read_line(&mut command).unwrap();
}

#[test]
#[cfg(target_os = "linux")]
fn snapshot_network_reports_owned_endpoints_and_persists_identity_bound_evidence() {
    use std::io::{BufRead, BufReader};
    use std::os::unix::fs::MetadataExt;
    use std::process::Stdio;

    struct OwnedListener(std::process::Child);
    impl Drop for OwnedListener {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let mut child = OwnedListener(
        std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "snapshot_network_listener_child",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("PT_SNAPSHOT_NETWORK_CHILD", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    );
    let stdout = child.0.stdout.take().unwrap();
    let (send, receive) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            let Ok(line) = line else { break };
            if let Some(ready) = line.strip_prefix("PT_SNAPSHOT_NETWORK_READY ") {
                let _ = send.send(serde_json::from_str::<Value>(ready).unwrap());
                break;
            }
        }
    });
    let ready = receive.recv_timeout(Duration::from_secs(10)).unwrap();
    let pid = child.0.id();
    assert_eq!(ready["pid"], pid);
    let directory = tempfile::tempdir().unwrap();
    let config = directory.path().join("config");
    std::fs::create_dir(&config).unwrap();
    let bytes = pt_core()
        .env("PROCESS_TRIAGE_DATA", directory.path().join("data"))
        .env("PROCESS_TRIAGE_RETENTION", "off")
        .env("PT_SKIP_GLOBAL_LOCK", "1")
        .arg("--config")
        .arg(&config)
        .args([
            "--format",
            "json",
            "agent",
            "snapshot",
            "--include-network",
            "--window-ms",
            "0",
        ])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let report: Value = serde_json::from_slice(&bytes).unwrap();
    let process = report["process_snapshot"]["processes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|process| process["pid"].as_u64() == Some(u64::from(pid)))
        .expect("snapshot includes the owned listening process");
    let birth = pt_core::collect::proc_parsers::read_required_proc_stat(pid).unwrap();
    let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap();
    assert_eq!(
        process["start_id"],
        format!("{}:{}:{pid}", boot.trim(), birth.starttime)
    );
    assert_eq!(
        process["uid"],
        std::fs::metadata(format!("/proc/{pid}")).unwrap().uid()
    );
    let network = &process["network"];
    assert_eq!(network["status"], "complete", "{network}");
    assert_eq!(process["socket_count"], network["socket_count"]);
    assert!(network["socket_counts"]["tcp"].as_u64().unwrap() >= 3);
    assert!(network["socket_counts"]["udp"].as_u64().unwrap() >= 1);
    assert!(network["socket_counts"]["unix"].as_u64().unwrap() >= 1);
    let namespace = std::fs::metadata(format!("/proc/{pid}/ns/net")).unwrap();
    assert_eq!(network["namespace"]["inode"], namespace.ino());
    assert_eq!(network["namespace"]["device"], namespace.dev());
    for (protocol, port) in [("tcp", &ready["tcp_port"]), ("udp", &ready["udp_port"])] {
        assert!(network["listen_ports"]
            .as_array()
            .unwrap()
            .iter()
            .any(|listener| {
                listener["protocol"] == protocol
                    && &listener["port"] == port
                    && listener["address"] == "127.0.0.1"
            }));
    }
    assert!(network["tcp_connections"]
        .as_array()
        .unwrap()
        .iter()
        .any(|connection| {
            connection["state"] == "ESTABLISHED"
                && connection["remote_addr"] == "127.0.0.1"
                && connection["rx_queue"].is_number()
        }));
    assert!(network["unix_sockets"]
        .as_array()
        .unwrap()
        .iter()
        .any(|socket| { socket["path"] == ready["unix_path"] }));
    let persisted: Value = serde_json::from_slice(
        &std::fs::read(report["process_snapshot_path"].as_str().unwrap()).unwrap(),
    )
    .unwrap();
    assert_eq!(persisted, report["process_snapshot"]);
}

#[test]
#[cfg(target_os = "linux")]
fn snapshot_unshared_thread_network_child() {
    use std::io::{BufRead, Write};
    use std::os::fd::AsRawFd;

    if std::env::var_os("PT_SNAPSHOT_UNSHARED_NETWORK_CHILD").is_none() {
        return;
    }
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        // Only this owned fixture thread receives a separate descriptor table.
        // A socket opened afterwards is invisible in /proc/PID/fd and must be
        // discovered through /proc/PID/task/TID/fd instead.
        // SAFETY: unshare only changes the calling thread's descriptor table.
        assert_eq!(
            unsafe { libc::unshare(libc::CLONE_FILES) },
            0,
            "unshare owned descriptor table: {}",
            std::io::Error::last_os_error()
        );
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        // SAFETY: gettid only reads the current kernel thread ID.
        let tid = unsafe { libc::syscall(libc::SYS_gettid) } as u32;
        ready_tx
            .send(serde_json::json!({
                "pid": std::process::id(),
                "tid": tid,
                "fd": listener.as_raw_fd(),
                "tcp_port": listener.local_addr().unwrap().port(),
            }))
            .unwrap();
        release_rx.recv_timeout(Duration::from_secs(60)).unwrap();
        drop(listener);
    });
    let ready = ready_rx.recv_timeout(Duration::from_secs(10)).unwrap();
    println!("\nPT_SNAPSHOT_TASK_NETWORK_READY {ready}");
    std::io::stdout().flush().unwrap();
    let mut command = String::new();
    std::io::stdin().lock().read_line(&mut command).unwrap();
    let _ = release_tx.send(());
    worker.join().unwrap();
}

#[test]
#[cfg(target_os = "linux")]
fn snapshot_network_includes_listener_in_unshared_thread_descriptor_table() {
    use std::io::{BufRead, BufReader};
    use std::process::Stdio;

    struct OwnedListener(std::process::Child);
    impl Drop for OwnedListener {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let mut child = OwnedListener(
        std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "snapshot_unshared_thread_network_child",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("PT_SNAPSHOT_UNSHARED_NETWORK_CHILD", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    );
    let stdout = child.0.stdout.take().unwrap();
    let (send, receive) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines() {
            let Ok(line) = line else { break };
            if let Some(ready) = line.strip_prefix("PT_SNAPSHOT_TASK_NETWORK_READY ") {
                let _ = send.send(serde_json::from_str::<Value>(ready).unwrap());
                break;
            }
        }
    });
    let ready = receive.recv_timeout(Duration::from_secs(10)).unwrap();
    let pid = child.0.id();
    let tid = ready["tid"].as_u64().unwrap();
    let fd = ready["fd"].as_u64().unwrap();
    assert_eq!(ready["pid"], pid);
    assert_ne!(tid, u64::from(pid));
    let task_socket = std::fs::read_link(format!("/proc/{pid}/task/{tid}/fd/{fd}")).unwrap();
    assert!(task_socket.to_string_lossy().starts_with("socket:["));
    assert_ne!(
        std::fs::read_link(format!("/proc/{pid}/fd/{fd}")).ok(),
        Some(task_socket),
        "the fixture must prove the listener is absent from the leader's table"
    );

    let directory = tempfile::tempdir().unwrap();
    let config = directory.path().join("config");
    std::fs::create_dir(&config).unwrap();
    let bytes = pt_core()
        .env("PROCESS_TRIAGE_DATA", directory.path().join("data"))
        .env("PROCESS_TRIAGE_RETENTION", "off")
        .env("PT_SKIP_GLOBAL_LOCK", "1")
        .arg("--config")
        .arg(&config)
        .args([
            "--format",
            "json",
            "agent",
            "snapshot",
            "--include-network",
            "--window-ms",
            "0",
        ])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let report: Value = serde_json::from_slice(&bytes).unwrap();
    let process = report["process_snapshot"]["processes"]
        .as_array()
        .unwrap()
        .iter()
        .find(|process| process["pid"].as_u64() == Some(u64::from(pid)))
        .expect("snapshot includes the owned multithreaded process");
    let network = &process["network"];
    assert_eq!(network["status"], "complete", "{network}");
    assert!(network["socket_count"].as_u64().unwrap() >= 1);
    assert!(network["listen_ports"]
        .as_array()
        .unwrap()
        .iter()
        .any(|listener| {
            listener["protocol"] == "tcp"
                && listener["port"] == ready["tcp_port"]
                && listener["address"] == "127.0.0.1"
        }));
}

#[test]
fn minimal_snapshot_is_bounded_observation_without_inference_or_executable_plan() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config");
    let data = dir.path().join("data");
    std::fs::create_dir(&config).unwrap();
    std::fs::create_dir(&data).unwrap();
    // Reading host pressure must not depend on mutable execution accounting.
    std::fs::write(data.join("rate_limit.json"), "invalid execution state").unwrap();
    let bytes = pt_core()
        .env("PROCESS_TRIAGE_DATA", &data)
        .env("PROCESS_TRIAGE_RETENTION", "off")
        .env("PT_SKIP_GLOBAL_LOCK", "1")
        .arg("--config")
        .arg(&config)
        .args([
            "--format",
            "json",
            "agent",
            "snapshot",
            "--minimal",
            "--window-ms",
            "0",
        ])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let report: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(report["command"], "agent snapshot");
    assert_eq!(report["minimal"], true);
    assert_eq!(report["read_only"], true);
    assert_eq!(report["pt_version"], env!("CARGO_PKG_VERSION"));
    assert!(report["system_state"].is_object());
    assert!(report["scan"]["complete"].is_boolean());
    assert_eq!(report["agent_activity"]["review_only"], true);
    assert_eq!(
        report["agent_activity"]["automatic_action_authorized"],
        false
    );
    assert!(report["agent_activity"]["units"].as_array().unwrap().len() <= 10);
    for field in [
        "process_snapshot",
        "pressure_decisions",
        "candidates",
        "actions",
        "capabilities",
    ] {
        assert!(report.get(field).is_none(), "unexpected {field}");
    }
    assert!(report["system_state"].get("workloads").is_none());
    assert!(report["system_state"].get("respawn_history").is_none());
    if let Some(units) = report["responsible_units"]["units"].as_array() {
        assert!(units.len() <= 10);
        for unit in units {
            assert!(unit.get("members").is_none());
            assert_eq!(unit["group_action_authorized"], false);
        }
    }
    let session = std::path::Path::new(report["session_dir"].as_str().unwrap());
    assert!(session.join("scan/health.json").exists());
    assert!(session.join("scan/system_state.json").exists());
    for path in [
        "scan/inventory.json",
        "inference/results.json",
        "decision/plan.json",
    ] {
        assert!(
            !session.join(path).exists(),
            "minimal observation unexpectedly wrote {path}"
        );
    }
    let saved: Value =
        serde_json::from_slice(&std::fs::read(session.join("scan/health.json")).unwrap()).unwrap();
    assert_eq!(saved, report);
}

#[test]
#[cfg(target_os = "linux")]
fn snapshot_reports_a_young_headless_agent_without_treating_unsampled_activity_as_idle() {
    struct OwnedAgent(std::process::Child);
    impl Drop for OwnedAgent {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let agent = OwnedAgent(
        std::process::Command::new("/bin/bash")
            .args(["-c", "exec -a claude sleep 60"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap(),
    );
    let pid = agent.0.id();
    let command_path = format!("/proc/{pid}/cmdline");
    let mut ready = false;
    for _ in 0..100 {
        if std::fs::read(&command_path).is_ok_and(|bytes| bytes.starts_with(b"claude\0")) {
            ready = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        ready,
        "owned agent must have entered its named process image"
    );
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config");
    std::fs::create_dir(&config).unwrap();
    let bytes = pt_core()
        .env("PROCESS_TRIAGE_DATA", dir.path().join("data"))
        .env("PROCESS_TRIAGE_RETENTION", "off")
        .env("PT_SKIP_GLOBAL_LOCK", "1")
        .arg("--config")
        .arg(&config)
        .args(["--format", "json", "agent", "snapshot", "--window-ms", "0"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let report: Value = serde_json::from_slice(&bytes).unwrap();
    let row = report["agent_activity"]["units"]
        .as_array()
        .unwrap()
        .iter()
        .find(|unit| unit["root"]["pid"].as_u64() == Some(u64::from(pid)))
        .expect("the full census report must include a young, headless agent");
    assert_eq!(row["activity"], "unknown");
    assert!(row["usage"]["cpu_cores"]["total"].is_null());
    assert!(row["usage"]["cpu_cores"]["observed"].is_null());
    assert!(row["age_seconds"].as_u64().unwrap() < 3600);
    assert_eq!(
        report["agent_activity"]["automatic_action_authorized"],
        false
    );
    let artifact = std::path::Path::new(report["session_dir"].as_str().unwrap())
        .join("scan/responsible_units.json");
    let saved: Value = serde_json::from_slice(&std::fs::read(artifact).unwrap()).unwrap();
    assert_eq!(saved["agent_activity"], report["agent_activity"]);
}

// ============================================================================
// Basic Snapshot Tests
// ============================================================================

mod snapshot_basic {
    use super::*;

    #[test]
    fn snapshot_runs_without_error() {
        pt_core().args(["agent", "snapshot"]).assert().success();
    }

    #[test]
    fn snapshot_with_json_format() {
        pt_core()
            .args(["--format", "json", "agent", "snapshot"])
            .assert()
            .success()
            .stdout(predicate::str::contains("schema_version"))
            .stdout(predicate::str::contains("session_id"));
    }

    #[test]
    fn snapshot_produces_valid_json() {
        let output = pt_core()
            .args(["--format", "json", "agent", "snapshot"])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();

        let json: Value = serde_json::from_slice(&output).expect("Output should be valid JSON");

        // Verify required fields exist
        assert!(
            json.get("schema_version").is_some(),
            "Missing schema_version"
        );
        assert!(json.get("session_id").is_some(), "Missing session_id");
        assert!(json.get("generated_at").is_some(), "Missing generated_at");
    }

    #[test]
    fn snapshot_with_label() {
        pt_core()
            .args(["agent", "snapshot", "--label", "test-snapshot"])
            .assert()
            .success();
    }
}

// ============================================================================
// Output Format Tests
// ============================================================================

mod snapshot_formats {
    use super::*;

    #[test]
    fn snapshot_json_format() {
        pt_core()
            .args(["--format", "json", "agent", "snapshot"])
            .assert()
            .success()
            .stdout(predicate::str::starts_with("{"));
    }

    #[test]
    fn snapshot_summary_format() {
        pt_core()
            .args(["--format", "summary", "agent", "snapshot"])
            .assert()
            .success()
            .stdout(predicate::str::contains("agent snapshot"));
    }

    #[test]
    fn snapshot_prose_format() {
        pt_core()
            .args(["--format", "prose", "agent", "snapshot"])
            .assert()
            .success()
            .stdout(predicate::str::contains("pt-core"));
    }

    #[test]
    fn snapshot_exitcode_format() {
        // Exitcode format produces no output on success
        pt_core()
            .args(["--format", "exitcode", "agent", "snapshot"])
            .assert()
            .success()
            .stdout(predicate::str::is_empty());
    }
}

// ============================================================================
// Schema Validation Tests
// ============================================================================

mod snapshot_schema {
    use super::*;

    #[test]
    fn snapshot_has_schema_version() {
        let output = pt_core()
            .args(["--format", "json", "agent", "snapshot"])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();

        let json: Value = serde_json::from_slice(&output).unwrap();
        let version = json
            .get("schema_version")
            .expect("Missing schema_version")
            .as_str()
            .expect("schema_version should be string");

        // Schema version should be semver-like
        assert!(
            version.contains('.'),
            "Schema version should be semver format: {}",
            version
        );
    }

    #[test]
    fn snapshot_session_id_is_valid() {
        let output = pt_core()
            .args(["--format", "json", "agent", "snapshot"])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();

        let json: Value = serde_json::from_slice(&output).unwrap();
        let session_id = json
            .get("session_id")
            .expect("Missing session_id")
            .as_str()
            .expect("session_id should be string");

        // Session ID should be non-empty and have reasonable format
        assert!(!session_id.is_empty(), "Session ID should not be empty");
        assert!(
            session_id.len() >= 8,
            "Session ID seems too short: {}",
            session_id
        );
    }

    #[test]
    fn snapshot_generated_at_is_iso8601() {
        let output = pt_core()
            .args(["--format", "json", "agent", "snapshot"])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();

        let json: Value = serde_json::from_slice(&output).unwrap();
        let generated_at = json
            .get("generated_at")
            .expect("Missing generated_at")
            .as_str()
            .expect("generated_at should be string");

        // ISO 8601 timestamps contain 'T' separator
        assert!(
            generated_at.contains('T'),
            "Timestamp should be ISO 8601: {}",
            generated_at
        );
    }
}

// ============================================================================
// Integration Tests
// ============================================================================

mod snapshot_integration {
    use super::*;

    #[test]
    fn consecutive_snapshots_have_different_session_ids() {
        let output1 = pt_core()
            .args(["--format", "json", "agent", "snapshot"])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();

        let output2 = pt_core()
            .args(["--format", "json", "agent", "snapshot"])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();

        let json1: Value = serde_json::from_slice(&output1).unwrap();
        let json2: Value = serde_json::from_slice(&output2).unwrap();

        let id1 = json1.get("session_id").unwrap().as_str().unwrap();
        let id2 = json2.get("session_id").unwrap().as_str().unwrap();

        assert_ne!(id1, id2, "Each snapshot should have unique session ID");
    }

    #[test]
    fn snapshot_with_verbose_flag() {
        pt_core()
            .args(["-v", "--format", "json", "agent", "snapshot"])
            .assert()
            .success();
    }

    #[test]
    fn snapshot_with_quiet_flag() {
        pt_core()
            .args(["-q", "--format", "json", "agent", "snapshot"])
            .assert()
            .success();
    }

    #[test]
    fn snapshot_with_standalone_flag() {
        pt_core()
            .args(["--standalone", "--format", "json", "agent", "snapshot"])
            .assert()
            .success();
    }
}

// ============================================================================
// Error Handling Tests
// ============================================================================

mod snapshot_errors {
    use super::*;

    #[test]
    fn snapshot_with_invalid_format_fails() {
        pt_core()
            .args(["--format", "invalid_format", "agent", "snapshot"])
            .assert()
            .failure();
    }

    #[test]
    fn snapshot_help_works() {
        pt_core()
            .args(["agent", "snapshot", "--help"])
            .assert()
            .success()
            .stdout(predicate::str::contains("snapshot"));
    }
}

mod snapshot_policy_safety {
    use super::*;
    use pt_core::config::Policy;
    use pt_core::exit_codes::ExitCode;
    use std::fs;
    use std::path::Path;
    use tempfile::TempDir;

    fn snapshot_command(config: &Path, data: &Path) -> Command {
        let mut cmd = pt_core();
        cmd.timeout(Duration::from_secs(120))
            .env("PROCESS_TRIAGE_DATA", data)
            .env("PROCESS_TRIAGE_RETENTION", "off")
            .env("PT_SKIP_GLOBAL_LOCK", "1")
            .arg("--config")
            .arg(config)
            .args(["--format", "json", "agent", "snapshot"]);
        cmd
    }

    #[cfg(unix)]
    #[test]
    fn snapshot_keeps_young_process_in_inventory_without_action_advice() {
        struct OwnedChild(std::process::Child);
        impl Drop for OwnedChild {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }

        let child = OwnedChild(
            std::process::Command::new("sleep")
                .arg("300")
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .expect("spawn owned process"),
        );
        let config = TempDir::new().expect("config directory");
        let data = TempDir::new().expect("data directory");
        let mut policy = Policy::default();
        // Isolate the age gate even when the test runner is root or supervised.
        policy.guardrails.builtin_protection = false;
        policy.guardrails.protected_users.clear();
        policy.guardrails.protected_categories.clear();
        policy.guardrails.never_kill_ppid.clear();
        policy.guardrails.min_process_age_seconds = u64::MAX;
        // Inference is observable in the control run without requesting any
        // intervention or needing writable-descriptor probes on unrelated PIDs.
        for row in [
            &mut policy.loss_matrix.useful,
            &mut policy.loss_matrix.useful_bad,
            &mut policy.loss_matrix.abandoned,
            &mut policy.loss_matrix.zombie,
        ] {
            row.keep = 0.0;
            row.kill = 10.0;
            row.pause = Some(10.0);
            row.throttle = Some(10.0);
            row.restart = Some(10.0);
            row.renice = Some(10.0);
        }

        let take_snapshot = |policy: &Policy| {
            fs::write(
                config.path().join("policy.json"),
                serde_json::to_vec(policy).expect("serialize policy"),
            )
            .expect("write policy");
            let output = snapshot_command(config.path(), data.path())
                .assert()
                .success()
                .get_output()
                .stdout
                .clone();
            let response: Value = serde_json::from_slice(&output).expect("snapshot JSON");
            let session = Path::new(response["session_dir"].as_str().expect("session directory"));
            let inventory: Value = serde_json::from_slice(
                &fs::read(session.join("scan/inventory.json")).expect("persisted inventory"),
            )
            .expect("inventory JSON");
            let inference: Value = serde_json::from_slice(
                &fs::read(session.join("inference/results.json")).expect("persisted inference"),
            )
            .expect("inference JSON");
            (inventory, inference)
        };

        let (inventory, inference) = take_snapshot(&policy);
        assert!(inventory["payload"]["records"]
            .as_array()
            .expect("inventory records")
            .iter()
            .any(|record| record["pid"].as_u64() == Some(u64::from(child.0.id()))));
        assert!(inference["payload"]["candidates"]
            .as_array()
            .expect("inference candidates")
            .is_empty());

        policy.guardrails.min_process_age_seconds = 0;
        let (_, inference) = take_snapshot(&policy);
        let candidate = inference["payload"]["candidates"]
            .as_array()
            .expect("control inference candidates")
            .iter()
            .find(|record| record["pid"].as_u64() == Some(u64::from(child.0.id())))
            .expect("age-zero control must score the same owned process");
        assert_eq!(candidate["recommended_action"], "keep", "{candidate}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn snapshot_persists_risk_gated_actions_and_reports_the_same_identity() {
        struct OwnedChild(std::process::Child);
        impl Drop for OwnedChild {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }

        let mut child = OwnedChild(
            std::process::Command::new("sleep")
                .arg("300")
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .expect("spawn owned snapshot target"),
        );
        let pid = child.0.id();
        let mut ready = false;
        for _ in 0..100 {
            if fs::read(format!("/proc/{pid}/cmdline"))
                .is_ok_and(|command| command.starts_with(b"sleep\0"))
            {
                ready = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(ready, "owned process must finish exec before observation");

        let config = TempDir::new().unwrap();
        let data = TempDir::new().unwrap();
        let mut policy = Policy::default();
        // Read-only snapshots propose a kill so the risk ceiling, rather than
        // the loss matrix, decides what is written to the inference artifact.
        policy.guardrails.builtin_protection = false;
        policy.guardrails.protected_users.clear();
        policy.guardrails.protected_categories.clear();
        policy.guardrails.never_kill_ppid.clear();
        policy.guardrails.min_process_age_seconds = 0;
        policy.guardrails.max_kills_per_run = u32::MAX;
        // Keep unrelated host processes out of the proposed action set.
        policy.guardrails.never_kill_pid = fs::read_dir("/proc")
            .unwrap()
            .filter_map(Result::ok)
            .filter_map(|entry| entry.file_name().to_str()?.parse::<u32>().ok())
            .filter(|&observed| observed != pid)
            .collect();
        for row in [
            &mut policy.loss_matrix.useful,
            &mut policy.loss_matrix.useful_bad,
            &mut policy.loss_matrix.abandoned,
            &mut policy.loss_matrix.zombie,
        ] {
            row.keep = 10.0;
            row.kill = 0.0;
            row.pause = Some(10.0);
            row.throttle = Some(10.0);
            row.cap_memory = Some(10.0);
            row.restart = Some(10.0);
            row.renice = Some(10.0);
        }
        // An explicit all-class null makes the expected risk one regardless of
        // this host's activity or learned priors; both alpha values are valid.
        policy.fdr_control.lfdr_null = ["useful", "useful_bad", "abandoned", "zombie"]
            .into_iter()
            .map(str::to_string)
            .collect();
        for (alpha, action, selected) in [(1.0, "kill", true), (0.0, "review", false)] {
            policy.fdr_control.alpha = alpha;
            fs::write(
                config.path().join("policy.json"),
                serde_json::to_vec(&policy).unwrap(),
            )
            .unwrap();
            let bytes = snapshot_command(config.path(), data.path())
                .args(["--window-ms", "0"])
                .assert()
                .success()
                .get_output()
                .stdout
                .clone();
            let output: Value = serde_json::from_slice(&bytes).unwrap();
            let report = &output["fdr_control"];
            assert_eq!(report["status"], "enforced", "{report}");
            let risk = report["decisions"]
                .as_array()
                .unwrap()
                .iter()
                .find(|decision| decision["target"]["pid"].as_u64() == Some(u64::from(pid)))
                .expect("the owned target must reach the risk gate");
            assert_eq!(risk["selected"], selected, "{risk}");
            assert!((risk["posterior_null_probability"].as_f64().unwrap() - 1.0).abs() < 1e-10);

            let session = Path::new(output["session_dir"].as_str().unwrap());
            let inference: Value =
                serde_json::from_slice(&fs::read(session.join("inference/results.json")).unwrap())
                    .unwrap();
            let recorded = inference["payload"]["candidates"]
                .as_array()
                .unwrap()
                .iter()
                .find(|record| record["pid"].as_u64() == Some(u64::from(pid)))
                .expect("owned target must be persisted");
            assert_eq!(recorded["recommended_action"], action, "{recorded}");
            assert_eq!(recorded["start_id"], risk["target"]["start_id"]);
            assert!(
                child.0.try_wait().unwrap().is_none(),
                "snapshot must remain read-only"
            );
        }
    }

    #[test]
    fn snapshot_rejects_malformed_policy_instead_of_skipping_inference() {
        let config = TempDir::new().expect("config directory");
        let data = TempDir::new().expect("data directory");
        fs::write(config.path().join("policy.json"), "{ malformed policy")
            .expect("write malformed policy");
        snapshot_command(config.path(), data.path())
            .assert()
            .code(ExitCode::InternalError.as_i32())
            .stderr(predicate::str::contains("agent snapshot: config error"))
            .stdout(predicate::str::is_empty());
    }

    #[test]
    fn snapshot_rejects_invalid_force_review_rule() {
        let config = TempDir::new().expect("config directory");
        let data = TempDir::new().expect("data directory");
        let mut policy = Policy::default();
        let mut pattern = policy.guardrails.protected_patterns[0].clone();
        pattern.pattern = "[".to_string();
        policy.guardrails.force_review_patterns.push(pattern);
        fs::write(
            config.path().join("policy.json"),
            serde_json::to_vec(&policy).expect("serialize policy"),
        )
        .expect("write policy");
        snapshot_command(config.path(), data.path())
            .assert()
            .code(ExitCode::InternalError.as_i32())
            .stderr(predicate::str::contains(
                "agent snapshot: policy enforcer error",
            ))
            .stderr(predicate::str::contains("guardrails.force_review_patterns"))
            .stdout(predicate::str::is_empty());
    }
}

#[test]
fn snapshot_exposes_sampled_activity_and_explicit_single_snapshot_mode() {
    let data = tempfile::tempdir().expect("snapshot data directory");
    for window in ["25", "0"] {
        let output = pt_core()
            .env("PROCESS_TRIAGE_DATA", data.path())
            .env("PROCESS_TRIAGE_RETENTION", "off")
            .args([
                "--format",
                "json",
                "agent",
                "snapshot",
                "--top",
                "5",
                "--window-ms",
                window,
            ])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        let result: Value = serde_json::from_slice(&output).expect("snapshot JSON");
        let expected_window: u64 = window.parse().unwrap();
        assert_eq!(result["activity_window_ms"], expected_window);
        let system = &result["system_state"];
        let pressure_window = system
            .get("pressure_window")
            .expect("explicit pressure-window availability");
        if expected_window > 0 && cfg!(target_os = "linux") {
            assert!(
                pressure_window["seconds"]
                    .as_f64()
                    .is_some_and(|seconds| seconds >= expected_window as f64 / 1000.0),
                "host pressure uses the completed process-sampling interval: {pressure_window}"
            );
        } else {
            assert!(pressure_window.is_null());
        }
        let state_path = std::path::Path::new(
            result["session_dir"]
                .as_str()
                .expect("snapshot session directory"),
        )
        .join("scan/system_state.json");
        let persisted_state: Value = serde_json::from_slice(
            &std::fs::read(state_path).expect("persisted snapshot host pressure evidence"),
        )
        .unwrap();
        assert_eq!(&persisted_state, system);
        let snapshot = &result["process_snapshot"];
        assert_eq!(snapshot["window_ms"], expected_window);
        let processes = snapshot["processes"].as_array().expect("top processes");
        assert!(
            !processes.is_empty(),
            "snapshot must exercise process output"
        );
        for process in processes {
            assert!(process["cpu_lifetime_percent"].is_number());
            if expected_window == 0 {
                assert!(process["activity"].is_null());
                assert_eq!(process["cpu_percent"], process["cpu_lifetime_percent"]);
            } else {
                let activity = &process["activity"];
                assert_eq!(activity["pid"], process["pid"]);
                assert_eq!(activity["requested_window_ms"], expected_window);
                assert_eq!(process["cpu_percent"], activity["cpu_percent"]);
                if process["cpu_percent"].is_null() {
                    assert!(
                        activity["cpu_error"].is_string(),
                        "unknown activity must explain why: {activity}"
                    );
                }
            }
        }
    }
}

#[cfg(unix)]
mod snapshot_completion {
    use super::*;
    use pt_core::config::Policy;
    use pt_core::exit_codes::ExitCode;
    use std::path::Path;

    fn command(directory: &Path, minimal: bool) -> Command {
        let config = directory.join("config");
        std::fs::create_dir(&config).unwrap();
        let mut policy = Policy::default();
        // This protocol test needs no per-process inference or action advice.
        policy.guardrails.min_process_age_seconds = u64::MAX;
        std::fs::write(
            config.join("policy.json"),
            serde_json::to_vec(&policy).unwrap(),
        )
        .unwrap();
        let mut cmd = pt_core();
        cmd.env("PROCESS_TRIAGE_DATA", directory.join("data"))
            .env("PROCESS_TRIAGE_RETENTION", "off")
            .env("PT_SKIP_GLOBAL_LOCK", "1")
            .env_remove("PT_CAPABILITIES_MANIFEST")
            .arg("--config")
            .arg(config)
            .args(["--format", "jsonl", "agent", "snapshot", "--window-ms", "0"]);
        if minimal {
            cmd.arg("--minimal");
        } else {
            cmd.args(["--top", "1"]);
        }
        cmd
    }

    fn single_json_line(output: &std::process::Output) -> Value {
        let stdout = std::str::from_utf8(&output.stdout).unwrap();
        let lines: Vec<_> = stdout.lines().collect();
        assert_eq!(
            lines.len(),
            1,
            "snapshot must emit exactly one JSONL record: {stdout}"
        );
        let report: Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(report["command"], "agent snapshot");
        assert_eq!(
            report["exit_code"].as_i64(),
            output.status.code().map(i64::from)
        );
        report
    }

    #[test]
    fn complete_snapshot_jsonl_matches_durable_artifacts() {
        for minimal in [true, false] {
            let directory = tempfile::tempdir().unwrap();
            let output = command(directory.path(), minimal)
                .assert()
                .success()
                .get_output()
                .clone();
            let report = single_json_line(&output);
            assert_eq!(report["status"], "ok");
            assert_eq!(report["complete"], true);
            assert_eq!(report["scan"]["complete"], true);
            assert!(report["errors"].as_array().unwrap().is_empty());
            let session = Path::new(report["session_dir"].as_str().unwrap());
            let saved_system: Value = serde_json::from_slice(
                &std::fs::read(session.join("scan/system_state.json")).unwrap(),
            )
            .unwrap();
            assert_eq!(saved_system, report["system_state"]);
            let saved_health: Value =
                serde_json::from_slice(&std::fs::read(session.join("scan/health.json")).unwrap())
                    .unwrap();
            assert_eq!(saved_health, report);
            if !minimal {
                assert!(session.join("scan/inventory.json").is_file());
                assert!(session.join("inference/results.json").is_file());
                let saved: Value = serde_json::from_slice(
                    &std::fs::read(session.join("scan/process_snapshot.json")).unwrap(),
                )
                .unwrap();
                assert_eq!(saved, report["process_snapshot"]);
            }
        }
    }

    #[test]
    fn minimal_snapshot_returns_pressure_without_a_writable_session_directory() {
        let directory = tempfile::tempdir().unwrap();
        let mut command = command(directory.path(), true);
        // A regular file in place of the data root fails for privileged users too.
        std::fs::write(directory.path().join("data"), b"occupied").unwrap();
        let output = command
            .assert()
            .code(ExitCode::IoError.as_i32())
            .get_output()
            .clone();
        let report = single_json_line(&output);
        assert_eq!(report["status"], "error");
        assert_eq!(report["complete"], false);
        assert!(report["session_id"].is_null());
        assert!(report["session_dir"].is_null());
        assert!(report["system_state"]["pressure"]["sampled_at_ms"].is_u64());
        assert!(report["system_state"]["io_accounting"]["member_measurements_artifact"].is_null());
        assert!(report["errors"]
            .as_array()
            .unwrap()
            .iter()
            .any(
                |error| error["stage"] == "persistence" && error["artifact"] == "session directory"
            ));
        assert_eq!(
            std::fs::read(directory.path().join("data")).unwrap(),
            b"occupied"
        );
    }

    #[test]
    fn unavailable_or_timed_out_scan_keeps_diagnostics_and_refuses_diff_artifacts() {
        for minimal in [true, false] {
            for timed_out in [false, true] {
                let directory = tempfile::tempdir().unwrap();
                let mut cmd = command(directory.path(), minimal);
                let expected = if timed_out {
                    cmd.args(["--timeout", "0"]);
                    ExitCode::TimeoutError
                } else {
                    let empty_path = directory.path().join("empty_path");
                    std::fs::create_dir(&empty_path).unwrap();
                    // Fail the real collector spawn without replacing any executable.
                    cmd.env("PATH", &empty_path);
                    ExitCode::InternalError
                };
                let output = cmd.assert().code(expected.as_i32()).get_output().clone();
                let report = single_json_line(&output);
                assert_ne!(report["status"], "ok");
                assert_eq!(report["complete"], false);
                assert_eq!(report["scan"]["complete"], false);
                assert!(report["scan"]["processes_observed"].is_null());
                assert!(!report["errors"].as_array().unwrap().is_empty());
                assert!(report["system_state"].is_object());
                assert!(report["system_state"]["census"].is_null());
                let session = Path::new(report["session_dir"].as_str().unwrap());
                assert!(session.join("scan/system_state.json").is_file());
                for path in ["scan/inventory.json", "inference/results.json"] {
                    assert!(!session.join(path).exists(), "failed scan published {path}");
                }
                let saved_health: Value = serde_json::from_slice(
                    &std::fs::read(session.join("scan/health.json")).unwrap(),
                )
                .unwrap();
                assert_eq!(saved_health, report);
            }
        }
    }
}
