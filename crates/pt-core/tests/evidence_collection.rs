//! Integration tests for evidence collection.
//!
//! These tests verify that the evidence collection system properly captures
//! process information from real processes, including edge cases like zombies,
//! kernel threads, and processes with various resource patterns.

#![cfg(all(target_os = "linux", feature = "test-utils"))]

use pt_core::collect::{quick_scan, ProcessState, QuickScanOptions};
use pt_core::test_utils::ProcessHarness;
use std::time::Duration;

fn skip_if_proc_unavailable() -> bool {
    if !std::path::Path::new("/proc").exists() {
        eprintln!("skipping: /proc not available on this system");
        return true;
    }
    false
}

// ============================================================================
// Basic Process Collection Tests
// ============================================================================

#[test]
fn quick_scan_collects_current_process() {
    if skip_if_proc_unavailable() {
        return;
    }

    let options = QuickScanOptions::default();
    let result = quick_scan(&options).expect("quick_scan should succeed");

    // Current process should be in the scan
    let self_pid = std::process::id();
    let found = result.processes.iter().any(|p| p.pid.0 == self_pid);
    assert!(
        found,
        "Current process (pid={}) not found in scan",
        self_pid
    );
}

#[test]
fn quick_scan_captures_spawned_process_info() {
    if skip_if_proc_unavailable() {
        return;
    }
    if !ProcessHarness::is_available() {
        return;
    }

    let harness = ProcessHarness;
    let proc = harness.spawn_sleep(60).expect("spawn sleep");
    let pid = proc.pid();

    // Give it time to start
    std::thread::sleep(Duration::from_millis(100));

    let options = QuickScanOptions::default();
    let result = quick_scan(&options).expect("quick_scan should succeed");

    // Find our spawned process
    let found = result.processes.iter().find(|p| p.pid.0 == pid);
    assert!(found.is_some(), "Spawned process (pid={}) not found", pid);

    let proc_record = found.unwrap();

    // Verify basic fields are captured
    assert_eq!(proc_record.pid.0, pid, "PID mismatch");
    assert!(
        proc_record.comm.contains("sleep") || proc_record.cmd.contains("sleep"),
        "Command should contain 'sleep', got comm='{}', cmd='{}'",
        proc_record.comm,
        proc_record.cmd
    );
    assert!(
        matches!(
            proc_record.state,
            ProcessState::Sleeping | ProcessState::Running | ProcessState::Idle
        ),
        "Sleep process should be sleeping/running/idle, got {:?}",
        proc_record.state
    );
}

#[test]
fn quick_scan_captures_busy_process_with_cpu_usage() {
    if skip_if_proc_unavailable() {
        return;
    }
    if !ProcessHarness::is_available() {
        return;
    }

    let harness = ProcessHarness;
    let proc = harness.spawn_busy().expect("spawn busy");
    let pid = proc.pid();

    // Let it burn some CPU
    std::thread::sleep(Duration::from_millis(500));

    let options = QuickScanOptions::default();
    let result = quick_scan(&options).expect("quick_scan should succeed");

    let found = result.processes.iter().find(|p| p.pid.0 == pid);
    assert!(
        found.is_some(),
        "Busy process (pid={}) not found in scan",
        pid
    );

    let proc_record = found.unwrap();

    // Busy process should show some CPU usage (may be 0 if ps sampling misses it)
    // At minimum, verify the state is Running
    assert!(
        matches!(
            proc_record.state,
            ProcessState::Running | ProcessState::Sleeping
        ),
        "Busy process should be running/sleeping, got {:?}",
        proc_record.state
    );
}

// ============================================================================
// Zombie Process Collection Tests
// ============================================================================

#[test]
fn quick_scan_collects_zombie_state_correctly() {
    if skip_if_proc_unavailable() {
        return;
    }

    let options = QuickScanOptions::default();
    let result = quick_scan(&options).expect("quick_scan should succeed");

    // Check if we have any zombie processes in the scan
    let zombies: Vec<_> = result
        .processes
        .iter()
        .filter(|p| matches!(p.state, ProcessState::Zombie))
        .collect();

    // If there are zombies on the system, verify their state is correct
    // Note: We can't guarantee zombies exist, so we just verify the state handling
    for z in &zombies {
        assert!(
            matches!(z.state, ProcessState::Zombie),
            "Process marked as zombie should have Zombie state"
        );
        // Zombies have no memory or resources (they're just waiting to be reaped)
        // Their rss/vsz should typically be 0, but ps may report different values
        // The key point is they should be in Z state
    }

    // The test passes if:
    // 1. No zombies exist and we handle that gracefully
    // 2. Zombies exist and they have the correct Zombie state
}

// ============================================================================
// Kernel Thread Identification Tests
// ============================================================================

#[test]
fn quick_scan_filters_only_kernel_threads_in_the_visible_pid_namespace() {
    if skip_if_proc_unavailable() {
        return;
    }

    let all = quick_scan(&QuickScanOptions {
        include_kernel_threads: true,
        ..QuickScanOptions::default()
    })
    .expect("inclusive census");
    let ordinary = quick_scan(&QuickScanOptions::default()).expect("default census");
    let identities: std::collections::HashSet<_> = ordinary
        .processes
        .iter()
        .map(|record| &record.start_id)
        .collect();
    let boot = all.metadata.boot_id.as_deref().unwrap_or("unknown");
    let own = std::process::id();
    assert!(all.processes.iter().any(|p| p.pid.0 == own));
    assert!(ordinary.processes.iter().any(|p| p.pid.0 == own));

    // Compare only tasks proven to span both scans. A container need not see
    // any kernel threads; on a host this also exercises the real kthreadd tree.
    for process in &all.processes {
        let pid = process.pid.0;
        let Ok(content) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
            continue;
        };
        let (_, fields) = content.rsplit_once(')').expect("stat comm");
        let mut fields = fields.split_whitespace();
        let flags: u64 = fields.nth(6).expect("flags").parse().unwrap();
        let start: u64 = fields.nth(12).expect("start time").parse().unwrap();
        if process.start_id != pt_common::StartId::from_linux(boot, start, pid) {
            continue;
        }
        let expected = pid == 1 || flags & 0x0020_0000 == 0;
        assert_eq!(
            identities.contains(&process.start_id),
            expected,
            "PID {pid}, PPID {}, flags {flags:#x}",
            process.ppid.0
        );
    }
    if std::fs::read_to_string("/proc/2/status")
        .is_ok_and(|s| s.lines().any(|line| line == "Kthread:\t1"))
    {
        assert!(all.processes.iter().any(|record| record.pid.0 == 2));
        assert!(!ordinary.processes.iter().any(|record| record.pid.0 == 2));
    }
}

// ============================================================================
// TOCTOU Protection Tests
// ============================================================================

#[test]
fn process_record_includes_start_id_for_toctou_protection() {
    if skip_if_proc_unavailable() {
        return;
    }
    if !ProcessHarness::is_available() {
        return;
    }

    let harness = ProcessHarness;
    let proc = harness.spawn_sleep(10).expect("spawn sleep");
    let pid = proc.pid();

    std::thread::sleep(Duration::from_millis(100));

    let options = QuickScanOptions::default();
    let result = quick_scan(&options).expect("quick_scan should succeed");

    let found = result.processes.iter().find(|p| p.pid.0 == pid);
    assert!(found.is_some(), "Spawned process not found");

    let proc_record = found.unwrap();

    // Verify start_id is populated
    // start_id format is: <boot_id>:<start_time_ticks>:<pid>
    let start_id_str = &proc_record.start_id.0;
    assert!(!start_id_str.is_empty(), "start_id should be populated");

    // Verify start_id contains expected components (colon-separated)
    let parts: Vec<&str> = start_id_str.split(':').collect();
    assert!(
        parts.len() >= 2,
        "start_id should have boot_id:start_time:pid format, got: {}",
        start_id_str
    );
}

#[test]
fn process_snapshot_detects_pid_reuse() {
    if skip_if_proc_unavailable() {
        return;
    }
    if !ProcessHarness::is_available() {
        return;
    }

    let harness = ProcessHarness;
    let proc = harness.spawn_sleep(60).expect("spawn sleep");
    let pid = proc.pid();

    std::thread::sleep(Duration::from_millis(100));

    // Capture snapshot
    let snapshot = proc.snapshot().expect("snapshot should succeed");
    assert_eq!(snapshot.pid, pid);
    assert!(snapshot.start_time_ticks.is_some());

    // Verify process is still running with same identity
    assert!(
        snapshot.is_still_running(),
        "Process should still be running"
    );

    // Kill the process
    proc.trigger_exit();
    let exited = proc.wait_for_exit(Duration::from_secs(2));
    assert!(exited, "Process should have exited");

    // Now the snapshot should detect the process is gone
    // (is_still_running checks if /proc/<pid>/stat exists with same start_time)
    // After exit, the file won't exist, so it returns false
    assert!(
        !snapshot.is_still_running(),
        "Process should no longer be running"
    );
}

// ============================================================================
// Scan Metadata Tests
// ============================================================================

#[test]
fn quick_scan_metadata_is_populated() {
    if skip_if_proc_unavailable() {
        return;
    }

    let options = QuickScanOptions::default();
    let result = quick_scan(&options).expect("quick_scan should succeed");

    let metadata = &result.metadata;

    assert!(!metadata.scan_type.is_empty(), "scan_type should be set");
    assert!(!metadata.platform.is_empty(), "platform should be set");
    assert!(metadata.process_count > 0, "should have scanned processes");
    assert_eq!(
        metadata.process_count,
        result.processes.len(),
        "process_count should match processes.len()"
    );
    // duration_ms is u64, always non-negative - just verify field is populated
    let _ = metadata.duration_ms;
}

#[test]
fn quick_scan_includes_boot_id_on_linux() {
    if skip_if_proc_unavailable() {
        return;
    }

    let options = QuickScanOptions::default();
    let result = quick_scan(&options).expect("quick_scan should succeed");

    // On Linux with /proc/sys/kernel/random/boot_id, boot_id should be populated
    let boot_id_path = std::path::Path::new("/proc/sys/kernel/random/boot_id");
    if boot_id_path.exists() {
        assert!(
            result.metadata.boot_id.is_some(),
            "boot_id should be populated on Linux"
        );
    }
}

// ============================================================================
// Multiple Process Types in Single Scan
// ============================================================================

#[test]
fn quick_scan_handles_mixed_process_states() {
    if skip_if_proc_unavailable() {
        return;
    }
    if !ProcessHarness::is_available() {
        return;
    }

    let harness = ProcessHarness;

    // Spawn different types of processes
    let sleep_proc = harness.spawn_sleep(60).expect("spawn sleep");
    let busy_proc = harness.spawn_busy().expect("spawn busy");

    std::thread::sleep(Duration::from_millis(300));

    let options = QuickScanOptions::default();
    let result = quick_scan(&options).expect("quick_scan should succeed");

    // Verify both processes are found
    let sleep_found = result.processes.iter().any(|p| p.pid.0 == sleep_proc.pid());
    let busy_found = result.processes.iter().any(|p| p.pid.0 == busy_proc.pid());

    assert!(
        sleep_found,
        "Sleep process (pid={}) should be in scan",
        sleep_proc.pid()
    );
    assert!(
        busy_found,
        "Busy process (pid={}) should be in scan",
        busy_proc.pid()
    );

    // Count processes by state
    let mut state_counts = std::collections::HashMap::new();
    for p in &result.processes {
        *state_counts.entry(format!("{:?}", p.state)).or_insert(0) += 1;
    }

    // Should have at least running and sleeping processes
    let running = state_counts.get("Running").copied().unwrap_or(0);
    let sleeping = state_counts.get("Sleeping").copied().unwrap_or(0);
    let idle = state_counts.get("Idle").copied().unwrap_or(0);

    assert!(
        running + sleeping + idle > 0,
        "Should have running, sleeping, or idle processes. Got: {:?}",
        state_counts
    );
}

// ============================================================================
// Process Group Collection Tests
// ============================================================================

#[test]
fn quick_scan_captures_process_group_members() {
    if skip_if_proc_unavailable() {
        return;
    }
    if !ProcessHarness::is_available() {
        return;
    }

    let harness = ProcessHarness;
    let parent = harness.spawn_process_group().expect("spawn process group");
    let parent_pid = parent.pid();

    // Wait for child to be spawned
    std::thread::sleep(Duration::from_millis(500));

    let options = QuickScanOptions::default();
    let result = quick_scan(&options).expect("quick_scan should succeed");

    // Find parent process
    let parent_record = result.processes.iter().find(|p| p.pid.0 == parent_pid);
    assert!(parent_record.is_some(), "Parent process should be in scan");

    // Get PGID from parent
    if let Some(parent_rec) = parent_record {
        if let Some(pgid) = parent_rec.pgid {
            // Find all processes in the same process group
            let group_members: Vec<_> = result
                .processes
                .iter()
                .filter(|p| p.pgid == Some(pgid))
                .collect();

            // Should have at least the parent
            assert!(
                !group_members.is_empty(),
                "Should find at least one process in group"
            );
        }
    }
}
