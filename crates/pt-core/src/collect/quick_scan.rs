//! Quick scan implementation via ps command.
//!
//! This module provides fast process collection using the ps command,
//! which is universally available across Unix systems.
//!
//! # Platform Support
//! - Linux: Uses procps-ng ps with extended format
//! - macOS: Uses BSD ps with compatible format
//!
//! # Performance
//! - Target: <1s for 1000 processes
//! - Single ps invocation with custom format string

use super::types::{ProcessRecord, ProcessState, ScanMetadata, ScanResult};
use crate::events::{event_names, Phase, ProgressEmitter, ProgressEvent};
use pt_common::{ProcessId, StartId};
use std::collections::HashSet;
#[cfg(unix)]
use std::io::Read;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};
use thiserror::Error;
use tracing::{debug, span, Level};

/// Options for quick scan operation.
#[derive(Clone, Default)]
pub struct QuickScanOptions {
    /// Only scan specific PIDs (empty = all processes).
    pub pids: Vec<u32>,

    /// Include kernel threads (Linux only).
    pub include_kernel_threads: bool,

    /// Timeout for ps command (default: 30 seconds).
    pub timeout: Option<Duration>,

    /// Optional progress event emitter.
    pub progress: Option<Arc<dyn ProgressEmitter>>,
}

impl std::fmt::Debug for QuickScanOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuickScanOptions")
            .field("pids", &self.pids)
            .field("include_kernel_threads", &self.include_kernel_threads)
            .field("timeout", &self.timeout)
            .field("progress", &self.progress.as_ref().map(|_| "..."))
            .finish()
    }
}

/// Errors that can occur during quick scan.
#[derive(Debug, Error)]
pub enum QuickScanError {
    #[error("Failed to execute ps command: {0}")]
    CommandFailed(String),

    #[error("Failed to parse ps output: {message} at line {line_num}")]
    ParseError { message: String, line_num: usize },

    #[error("ps command timed out after {0:?}")]
    Timeout(Duration),

    #[error("I/O error: {0}")]
    IoError(#[from] std::io::Error),

    #[error("Platform not supported: {0}")]
    UnsupportedPlatform(String),
}

/// Own the collector until it has been reaped. Every error path terminates the
/// same child; no timer can outlive that ownership and signal a recycled PID.
struct PsChildGuard(Option<Child>);

impl PsChildGuard {
    fn finish(mut self, started: Instant, timeout: Duration) -> Result<ExitStatus, QuickScanError> {
        loop {
            check_ps_deadline(started, timeout)?;
            if let Some(status) = self.0.as_mut().expect("owned ps child").try_wait()? {
                // try_wait has reaped this incarnation. Drop must never signal it.
                let _ = self.0.take();
                return Ok(status);
            }
            wait_for_ps_progress(started, timeout);
        }
    }
}

impl Drop for PsChildGuard {
    fn drop(&mut self) {
        if let Some(child) = self.0.take() {
            super::tool_runner::terminate_owned_child(child);
        }
    }
}

fn check_ps_deadline(started: Instant, timeout: Duration) -> Result<(), QuickScanError> {
    if started.elapsed() >= timeout {
        Err(QuickScanError::Timeout(timeout))
    } else {
        Ok(())
    }
}

fn wait_for_ps_progress(started: Instant, timeout: Duration) {
    thread::sleep(Duration::from_millis(5).min(timeout.saturating_sub(started.elapsed())));
}

#[cfg(unix)]
fn nonblocking_ps_pipe(pipe: &impl std::os::fd::AsRawFd) -> std::io::Result<()> {
    let fd = pipe.as_raw_fd();
    // SAFETY: the borrowed pipe owns a valid descriptor throughout both calls.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: the same valid, borrowed descriptor is still owned by the pipe.
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Read both pipes without waiting on either one. An inherited pipe can remain
/// open after the collector exits, so EOF and process termination share one
/// deadline rather than relying on a kill to unblock a blocking reader.
#[cfg(unix)]
fn read_ps_output(
    mut stdout: std::process::ChildStdout,
    mut stderr: std::process::ChildStderr,
    started: Instant,
    timeout: Duration,
    mut on_line: impl FnMut(&str),
) -> Result<Vec<u8>, QuickScanError> {
    nonblocking_ps_pipe(&stdout)?;
    nonblocking_ps_pipe(&stderr)?;
    const MAX_DIAGNOSTIC_BYTES: usize = 16 * 1024;
    let mut diagnostics = Vec::new();
    let mut line = Vec::new();
    let mut buffer = [0_u8; 8192];
    let mut stdout_done = false;
    let mut stderr_done = false;
    while !stdout_done || !stderr_done {
        check_ps_deadline(started, timeout)?;
        let mut progressed = false;
        if !stdout_done {
            match stdout.read(&mut buffer) {
                Ok(0) => {
                    stdout_done = true;
                    progressed = true;
                    if !line.is_empty() {
                        on_line(ps_output_line(&line)?);
                    }
                }
                Ok(count) => {
                    progressed = true;
                    for segment in buffer[..count].split_inclusive(|byte| *byte == b'\n') {
                        line.extend_from_slice(segment);
                        if segment.last() == Some(&b'\n') {
                            line.pop();
                            if line.last() == Some(&b'\r') {
                                line.pop();
                            }
                            on_line(ps_output_line(&line)?);
                            line.clear();
                        }
                    }
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                    ) => {}
                Err(error) => return Err(error.into()),
            }
        }
        if !stderr_done {
            match stderr.read(&mut buffer) {
                Ok(0) => {
                    stderr_done = true;
                    progressed = true;
                }
                Ok(count) => {
                    progressed = true;
                    let retained = count.min(MAX_DIAGNOSTIC_BYTES - diagnostics.len());
                    diagnostics.extend_from_slice(&buffer[..retained]);
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                    ) => {}
                Err(error) => return Err(error.into()),
            }
        }
        if !progressed {
            wait_for_ps_progress(started, timeout);
        }
    }
    Ok(diagnostics)
}

#[cfg(not(unix))]
fn read_ps_output(
    _stdout: std::process::ChildStdout,
    _stderr: std::process::ChildStderr,
    _started: Instant,
    _timeout: Duration,
    _on_line: impl FnMut(&str),
) -> Result<Vec<u8>, QuickScanError> {
    Err(QuickScanError::UnsupportedPlatform(
        "bounded process collection requires Unix pipes".to_string(),
    ))
}

#[cfg(unix)]
fn ps_output_line(bytes: &[u8]) -> Result<&str, QuickScanError> {
    std::str::from_utf8(bytes)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error).into())
}

/// A procfs mount from an ancestor PID namespace can assign unrelated processes
/// the same numeric PIDs as our child handles. A single NSpid entry proves this
/// mount uses our current namespace; even equal numbers in a nested chain do not.
fn procfs_namespace_matches_self(status: &str, local_pid: u32) -> bool {
    if local_pid == 0 {
        return false;
    }
    let mut entries = status
        .lines()
        .filter_map(|line| line.strip_prefix("NSpid:"));
    let Some(entry) = entries.next() else {
        return false;
    };
    if entries.next().is_some() {
        return false;
    }
    let mut pids = entry.split_whitespace();
    pids.next().and_then(|pid| pid.parse::<u32>().ok()) == Some(local_pid) && pids.next().is_none()
}

fn collector_pid_for_scan(platform: &str, child_pid: u32) -> Option<u32> {
    match platform {
        "linux" => {
            let status = std::fs::read_to_string("/proc/self/status").ok()?;
            procfs_namespace_matches_self(&status, std::process::id()).then_some(child_pid)
        }
        // Native macOS ps and child handles use the same process namespace.
        "macos" => Some(child_pid),
        _ => None,
    }
}

/// Only full scans omit their owned collector. Keep targeted results and every
/// row when namespace identity is uncertain; arbitrary missing activity remains
/// unknown. The caller must still own the unreaped child when this is called.
fn omit_owned_collector(
    processes: &mut Vec<ProcessRecord>,
    collector_pid: Option<u32>,
    targeted: bool,
) {
    if let (false, Some(pid)) = (targeted, collector_pid) {
        processes.retain(|process| process.pid.0 != pid);
    }
}

#[cfg(target_os = "linux")]
mod linux_birth;

fn scan_birth_check(pids: &[u32]) -> impl Fn(u32, u64) -> bool {
    #[cfg(target_os = "linux")]
    let fence = linux_birth::LinuxBirthFence::capture(pids, clock_ticks_per_second());
    #[cfg(target_os = "macos")]
    let fence = super::macos::MacosScanBirthFence::capture(pids);
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        move |pid, birth| fence.accepts(pid, birth)
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = pids;
        |_, _| false
    }
}

/// Perform a quick scan of running processes.
///
/// Uses the ps command with a custom format string to collect process
/// information efficiently in a single invocation.
///
/// # Arguments
/// * `options` - Scan configuration options
///
/// # Returns
/// * `ScanResult` containing process records and metadata
///
/// # Errors
/// * `QuickScanError` if ps fails or output cannot be parsed
pub fn quick_scan(options: &QuickScanOptions) -> Result<ScanResult, QuickScanError> {
    quick_scan_including(options, &[])
}

/// A full explanation census also retains kernel threads explicitly named by the caller.
fn quick_scan_including(
    options: &QuickScanOptions,
    retain_kernel_pids: &[u32],
) -> Result<ScanResult, QuickScanError> {
    let _span = span!(Level::DEBUG, "quick_scan").entered();
    debug!("Starting quick scan via ps");

    let start = Instant::now();
    let platform = detect_platform();
    let boot_id = read_boot_id();

    if let Some(emitter) = options.progress.as_ref() {
        emitter.emit(
            ProgressEvent::new(event_names::QUICK_SCAN_STARTED, Phase::QuickScan)
                .with_detail("platform", &platform)
                .with_detail("boot_id", &boot_id),
        );
    }

    // Build ps command
    let mut cmd = build_ps_command(&platform, options)?;

    // Establish the identity boundary before ps can observe any rows.
    let confirms_birth = scan_birth_check(&options.pids);
    // Execute and capture output
    let child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| QuickScanError::CommandFailed(e.to_string()))?;

    scan_ps_child(
        child,
        options,
        &platform,
        &boot_id,
        start,
        &confirms_birth,
        retain_kernel_pids,
    )
}

/// The actual collector lifecycle, separated from command construction so tests
/// can exercise pipe/exit failures with owned subprocesses without changing PATH.
fn scan_ps_child(
    mut child: Child,
    options: &QuickScanOptions,
    platform: &str,
    boot_id: &Option<String>,
    start: Instant,
    confirms_birth: &dyn Fn(u32, u64) -> bool,
    retain_kernel_pids: &[u32],
) -> Result<ScanResult, QuickScanError> {
    let pid = child.id();
    let collector_pid = collector_pid_for_scan(platform, pid);
    // `ps` takes well under a second on a healthy host; the generous default only
    // matters on CPU-starved hosts (the ones most in need of triage), where 10 s
    // made the whole plan fail (ts2 under load, pt at nice 19).
    let timeout = options.timeout.unwrap_or(Duration::from_secs(30));
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    // Install cleanup before any operation that can fail, including missing
    // pipes, nonblocking setup, UTF-8 decoding and line parsing.
    let child = PsChildGuard(Some(child));
    let stdout = stdout
        .ok_or_else(|| QuickScanError::CommandFailed("Failed to capture stdout".to_string()))?;
    let stderr = stderr
        .ok_or_else(|| QuickScanError::CommandFailed("Failed to capture stderr".to_string()))?;

    let mut processes = Vec::new();
    let mut warnings = Vec::new();
    let requested_pids: HashSet<u32> = options.pids.iter().copied().collect();
    let retain_kernel_pids: HashSet<_> = retain_kernel_pids.iter().copied().collect();
    let mut returned_pids = HashSet::new();
    let mut selection_error = None;

    // Parse output
    let mut header_checked = false;
    let mut line_num = 0usize;

    let mut processed = 0usize;
    const PROGRESS_STEP: usize = 200;
    // Read system clock facts once per scan (per-process re-reads of /proc/stat
    // are expensive on many-core hosts).
    let clock = if platform == "linux" {
        LinuxClock::read()
    } else {
        None
    };

    let stderr = read_ps_output(stdout, stderr, start, timeout, |line| {
        line_num += 1;
        if line.trim().is_empty() {
            return;
        }

        if !header_checked {
            header_checked = true;
            if is_header_line(line) {
                return;
            }
        }

        match parse_ps_line_with_timing(
            line,
            platform,
            boot_id,
            None,
            clock.as_ref(),
            confirms_birth,
        ) {
            Ok((record, task_flags)) => {
                if !requested_pids.is_empty() {
                    if !requested_pids.contains(&record.pid.0) {
                        selection_error =
                            Some(format!("ps returned unrequested PID {}", record.pid.0));
                        return;
                    }
                    if !returned_pids.insert(record.pid.0) {
                        selection_error = Some(format!(
                            "ps returned requested PID {} more than once",
                            record.pid.0
                        ));
                        return;
                    }
                }
                // Filter kernel threads if not requested AND not targeting specific PIDs.
                // If user explicitly asks for specific PIDs, we respect that even for kernel threads.
                let is_targeting_specific_pids = !options.pids.is_empty();
                if !options.include_kernel_threads
                    && !is_targeting_specific_pids
                    && is_kernel_thread(&record, task_flags)
                    && !retain_kernel_pids.contains(&record.pid.0)
                {
                    debug!(
                        pid = record.pid.0,
                        ppid = record.ppid.0,
                        comm = %record.comm,
                        "Filtered kernel thread from scan"
                    );
                    return;
                }
                processes.push(record);
            }
            Err(e) => {
                warnings.push(format!("Line {}: {}", line_num, e));
            }
        }

        processed += 1;
        if processed.is_multiple_of(PROGRESS_STEP) {
            if let Some(emitter) = options.progress.as_ref() {
                emitter.emit(
                    ProgressEvent::new(event_names::QUICK_SCAN_PROGRESS, Phase::QuickScan)
                        .with_progress(processed as u64, None)
                        .with_detail("pids_scanned", processed),
                );
            }
        }
    })?;

    // ps exits before the snapshot can be sampled. Leaving its own row in the
    // inventory would make every complete CPU baseline unavailable. Its PID is
    // still pinned by our unreaped Child, and only a proven shared namespace may
    // bind that handle to a row. Preserve all uncertain or explicitly requested rows.
    omit_owned_collector(&mut processes, collector_pid, !options.pids.is_empty());

    // EOF is not process completion: a collector can close its pipes and then
    // stall. Retain the same deadline until the owned child is actually reaped.
    let exit_status = child.finish(start, timeout)?;

    let duration = start.elapsed();
    let process_count = processes.len();

    validate_ps_exit(
        exit_status,
        !options.pids.is_empty(),
        process_count,
        warnings.len(),
        &stderr,
    )?;
    if let Some(error) = selection_error {
        return Err(QuickScanError::CommandFailed(error));
    }
    debug!(
        process_count = processes.len(),
        duration_ms = duration.as_millis(),
        "Quick scan completed"
    );

    if let Some(emitter) = options.progress.as_ref() {
        emitter.emit(
            ProgressEvent::new(event_names::QUICK_SCAN_COMPLETE, Phase::QuickScan)
                .with_progress(process_count as u64, Some(process_count as u64))
                .with_elapsed_ms(duration.as_millis() as u64)
                .with_detail("warnings", warnings.len()),
        );
    }

    Ok(ScanResult {
        processes,
        metadata: ScanMetadata {
            scan_type: "quick".to_string(),
            platform: platform.to_string(),
            boot_id: boot_id.clone(),
            started_at: chrono::Utc::now().to_rfc3339(),
            duration_ms: duration.as_millis() as u64,
            process_count,
            warnings,
        },
    })
}

fn validate_ps_exit(
    status: ExitStatus,
    targeted: bool,
    process_count: usize,
    warning_count: usize,
    diagnostics: &[u8],
) -> Result<(), QuickScanError> {
    // procps reports exit 1 when no requested PID exists. This is absence only
    // when there are no records, malformed lines, or subprocess diagnostics.
    let no_match = targeted
        && status.code() == Some(1)
        && process_count == 0
        && warning_count == 0
        && diagnostics.is_empty();
    if (!status.success() && !no_match) || !diagnostics.is_empty() {
        let scope = if targeted { "targeted" } else { "full" };
        return Err(QuickScanError::CommandFailed(format!(
            "{scope} process snapshot exited with {status}; diagnostics: {}",
            String::from_utf8_lossy(diagnostics)
        )));
    }
    if targeted && warning_count != 0 {
        return Err(QuickScanError::CommandFailed(format!(
            "targeted process snapshot contains {warning_count} parse warnings"
        )));
    }
    if !targeted && process_count == 0 && warning_count == 0 {
        return Err(QuickScanError::CommandFailed(
            "full process snapshot contains no processes".to_string(),
        ));
    }
    Ok(())
}

fn is_header_line(line: &str) -> bool {
    let mut parts = line.split_whitespace();
    matches!(
        (parts.next(), parts.next()),
        (Some("PID"), Some("PPID")) | (Some("pid"), Some("ppid"))
    )
}

// ---------------------------------------------------------------------------
// Deterministic parsing helpers (bench + tests)
// ---------------------------------------------------------------------------

/// Deterministically parse Linux `ps` output into `ProcessRecord`s without
/// consulting `/proc` for boot_id/uptime-derived ticks.
///
/// This exists to support **CI-stable benchmarks** (and potential fixture-based
/// tests). It is not part of the end-user CLI surface.
#[doc(hidden)]
pub fn parse_ps_output_synthetic_linux(output: &str) -> Result<Vec<ProcessRecord>, QuickScanError> {
    // A fixed reference time makes elapsed/start_time values deterministic.
    const NOW_UNIX: i64 = 1_700_000_000;
    const PLATFORM: &str = "linux";
    let boot_id = Some("synthetic".to_string());

    let mut processes = Vec::new();
    let mut header_checked = false;

    for (line_num, line) in output.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }

        if !header_checked {
            header_checked = true;
            if is_header_line(line) {
                continue;
            }
        }

        let record = parse_ps_line_synthetic(line, PLATFORM, &boot_id, NOW_UNIX).map_err(|e| {
            QuickScanError::ParseError {
                message: e,
                line_num: line_num + 1,
            }
        })?;
        processes.push(record);
    }

    Ok(processes)
}

/// Detect the current platform.
fn detect_platform() -> String {
    #[cfg(target_os = "linux")]
    {
        "linux".to_string()
    }
    #[cfg(target_os = "macos")]
    {
        "macos".to_string()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        std::env::consts::OS.to_string()
    }
}

/// Read the running kernel’s boot session identity, when available.
fn read_boot_id() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .ok()
            .map(|s| s.trim().to_string())
    }
    #[cfg(target_os = "macos")]
    {
        super::macos::boot_session_id()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        None
    }
}

/// Build the ps command with platform-specific format string.
fn build_ps_command(platform: &str, options: &QuickScanOptions) -> Result<Command, QuickScanError> {
    let mut cmd = Command::new("ps");
    if options
        .pids
        .iter()
        .any(|pid| *pid == 0 || *pid > i32::MAX as u32)
    {
        return Err(QuickScanError::CommandFailed(
            "target PID must be a positive pid_t value".to_string(),
        ));
    }
    // Selection and formatting are separate. Combining -e with -p selects the
    // union, so it silently turns a target-only scan into a full-host scan.
    if options.pids.is_empty() {
        cmd.arg("-e");
    }

    match platform {
        "linux" => {
            // Only args may contain spaces after etimes. The verified stat read
            // supplies comm independently, including names such as "Web Content".
            cmd.args([
                "-o",
                "pid,ppid,uid,user,pgid,sid,state,%cpu,rss,vsz,tty,lstart,etimes,args",
                "--no-headers",
                "-ww",
            ]);
        }
        "macos" => {
            // BSD ps truncates a non-final comm and cannot delimit two free-form
            // columns. Obtain argv[0] independently and leave args untruncated.
            cmd.args([
                "-ww",
                "-o",
                "pid,ppid,uid,user,pgid,sess,state,%cpu,rss,vsz,tty,lstart,etime,args",
            ]);
        }
        other => {
            return Err(QuickScanError::UnsupportedPlatform(other.to_string()));
        }
    }

    // Filter to specific PIDs if requested
    if !options.pids.is_empty() {
        let mut unique_pids = HashSet::new();
        let pids: Vec<String> = options
            .pids
            .iter()
            .filter(|pid| unique_pids.insert(**pid))
            .map(|pid| pid.to_string())
            .collect();
        // procps quick mode reads only these PIDs. BSD ps uses ordinary -p.
        cmd.arg(if platform == "linux" { "-q" } else { "-p" });
        cmd.arg(pids.join(","));
    }

    Ok(cmd)
}

/// Parse a single line of ps output into a ProcessRecord (reads the clock itself;
/// the scan loop reuses one `LinuxClock` instead).
#[cfg(test)]
fn parse_ps_line(
    line: &str,
    platform: &str,
    boot_id: &Option<String>,
) -> Result<ProcessRecord, String> {
    let clock = if platform == "linux" {
        LinuxClock::read()
    } else {
        None
    };
    parse_ps_line_with_timing(
        line,
        platform,
        boot_id,
        None,
        clock.as_ref(),
        &scan_birth_check(&[]),
    )
    .map(|(record, _)| record)
}

/// Parse a single line of ps output like `parse_ps_line`, but with deterministic
/// timing + start_id derivation and no `/proc` reads (bench/test helper).
fn parse_ps_line_synthetic(
    line: &str,
    platform: &str,
    boot_id: &Option<String>,
    now_unix: i64,
) -> Result<ProcessRecord, String> {
    parse_ps_line_with_timing(line, platform, boot_id, Some(now_unix), None, &|_, _| false)
        .map(|(record, _)| record)
}

fn parse_ps_line_with_timing(
    line: &str,
    platform: &str,
    boot_id: &Option<String>,
    synthetic_now_unix: Option<i64>,
    clock: Option<&LinuxClock>,
    confirms_birth: &dyn Fn(u32, u64) -> bool,
) -> Result<(ProcessRecord, Option<u64>), String> {
    // Saved benchmark rows include a separate comm column.
    let has_comm_column = synthetic_now_unix.is_some();
    let parsed = parse_ps_fields(line, platform, has_comm_column)?;

    // On Linux, prefer the kernel's exact start time over `ps etimes`.
    let exact = match (synthetic_now_unix, clock) {
        (None, Some(clock)) => linux_exact_timing(parsed.pid, clock)
            .filter(|timing| confirms_birth(parsed.pid, timing.start_ticks)),
        _ => None,
    };

    // On macOS, the exact start time (microseconds) from proc_pidinfo; the action layer
    // revalidates identity against the same value before signaling.
    #[cfg(target_os = "macos")]
    let (mac_start_us, sid, mac_name) = if platform == "macos" && synthetic_now_unix.is_none() {
        let birth = crate::collect::macos::read_bsd_info(parsed.pid).map(|info| info.start_us);
        let native = birth.and_then(|start| {
            crate::collect::macos::read_session_stat(parsed.pid)
                .filter(|native| native.starttime == start)
        });
        let name = native.as_ref().and_then(|native| {
            // Apple's ps substitutes <defunct> for a zombie, or (p_comm) when
            // it cannot read argv. Independently corroborate those exact rows.
            if (native.state == 'Z' && parsed.cmd == "<defunct>")
                || parsed
                    .cmd
                    .strip_prefix('(')
                    .and_then(|s| s.strip_suffix(')'))
                    == Some(native.comm.as_str())
            {
                Some(parsed.cmd.to_owned())
            } else {
                crate::collect::macos::read_ps_argv0(parsed.pid, parsed.cmd)
            }
        });
        // The final birth fence follows all PID-addressed name and session reads.
        match birth
            .zip(name)
            .filter(|(start, _)| confirms_birth(parsed.pid, *start))
        {
            Some((start, name)) => (
                Some(start),
                native.and_then(|stat| u32::try_from(stat.session).ok()),
                Some(name),
            ),
            None => (None, None, None),
        }
    } else {
        (None, parsed.sid, None)
    };
    #[cfg(not(target_os = "macos"))]
    let (mac_start_us, sid, mac_name): (Option<u64>, _, Option<String>) = (None, parsed.sid, None);

    let task_flags = exact.as_ref().and_then(|timing| timing.flags);
    let (start_time_unix, elapsed, start_id) = if let Some(exact) = exact.as_ref() {
        let boot = boot_id.as_deref().unwrap_or("unknown");
        (
            exact.start_time_unix,
            exact.elapsed,
            StartId::from_linux(boot, exact.start_ticks, parsed.pid),
        )
    } else if let Some(start_us) = mac_start_us {
        let boot = boot_id.as_deref().unwrap_or("unknown");
        let now_us = u64::try_from(chrono::Utc::now().timestamp_micros()).unwrap_or(0);
        (
            (start_us / 1_000_000) as i64,
            Duration::from_micros(now_us.saturating_sub(start_us)),
            StartId::from_macos(boot, start_us, parsed.pid),
        )
    } else {
        let (mut start_time_unix, mut elapsed) = match synthetic_now_unix {
            Some(now_unix) => parse_timing_field_at(platform, parsed.etimes_str, now_unix)?,
            None => parse_timing_field(platform, parsed.etimes_str)?,
        };
        // /proc was unreadable (process exiting, or raced): never trust an impossible
        // ps age (observed etimes=4123168608 on a host up 27 days). Unknown age is
        // treated as "just started", which also keeps the process out of candidates.
        if let Some(clock) = clock {
            if elapsed.as_secs_f64() > clock.uptime + 1.0 {
                elapsed = Duration::ZERO;
                start_time_unix = chrono::Utc::now().timestamp();
            }
        }
        let start_id = match synthetic_now_unix {
            Some(_) => compute_start_id_synthetic(platform, boot_id, start_time_unix, parsed.pid),
            // A seconds-resolution ps age cannot identify a process birth.
            // Retain the row for the census and tree guards, but never join this
            // observation to a later occupant of the PID or authorize an action.
            None => StartId::unverified(parsed.pid),
        };
        (start_time_unix, elapsed, start_id)
    };

    // No controlling terminal: procps prints `?`, BSD/macOS ps prints `??`.
    let tty = if matches!(parsed.tty_raw, "?" | "??" | "-") {
        None
    } else {
        Some(parsed.tty_raw.to_string())
    };

    let record = ProcessRecord {
        pid: ProcessId(parsed.pid),
        ppid: ProcessId(parsed.ppid),
        uid: parsed.uid,
        user: parsed.user.to_string(),
        pgid: Some(parsed.pgid),
        sid,
        start_id,
        comm: exact
            .map(|timing| timing.comm)
            .or(mac_name)
            .unwrap_or_else(|| parsed.comm.to_owned()),
        cmd: parsed.cmd.to_owned(),
        state: ProcessState::from_char(parsed.state_char),
        cpu_percent: parsed.cpu_percent,
        rss_bytes: parsed.rss_bytes,
        vsz_bytes: parsed.vsz_bytes,
        tty,
        start_time_unix,
        elapsed,
        source: "quick_scan".to_string(),
        container_info: None,
    };
    Ok((record, task_flags))
}

struct ParsedPsFields<'a> {
    pid: u32,
    ppid: u32,
    uid: u32,
    user: &'a str,
    pgid: u32,
    sid: Option<u32>,
    state_char: char,
    cpu_percent: f64,
    rss_bytes: u64,
    vsz_bytes: u64,
    tty_raw: &'a str,
    etimes_str: &'a str,
    comm: &'a str,
    cmd: &'a str,
}

fn parse_ps_fields<'a>(
    line: &'a str,
    platform: &str,
    has_comm_column: bool,
) -> Result<ParsedPsFields<'a>, String> {
    let mut fields = line;
    let mut seen = 0usize;

    let pid: u32 = next_ps_field(&mut fields, &mut seen)?
        .parse()
        .map_err(|_| "Invalid PID")?;
    let ppid: u32 = next_ps_field(&mut fields, &mut seen)?
        .parse()
        .map_err(|_| "Invalid PPID")?;
    let uid: u32 = next_ps_field(&mut fields, &mut seen)?
        .parse()
        .map_err(|_| "Invalid UID")?;
    let user = next_ps_field(&mut fields, &mut seen)?;
    let pgid: u32 = next_ps_field(&mut fields, &mut seen)?
        .parse()
        .map_err(|_| "Invalid PGID")?;
    let session_field = next_ps_field(&mut fields, &mut seen)?;
    // Darwin's `sess` is a hexadecimal kernel pointer, not a session ID:
    // https://github.com/apple-oss-distributions/adv_cmds/blob/main/ps/keyword.c
    // Only a native getsid observation can populate a macOS numeric session.
    let sid = if platform == "macos" {
        None
    } else {
        Some(session_field.parse().map_err(|_| "Invalid SID")?)
    };
    let state_char = next_ps_field(&mut fields, &mut seen)?
        .chars()
        .next()
        .unwrap_or('?');
    let cpu_percent: f64 = next_ps_field(&mut fields, &mut seen)?
        .parse()
        .unwrap_or(0.0);
    let rss_bytes = next_ps_field(&mut fields, &mut seen)?
        .parse::<u64>()
        .map_err(|_| "Invalid RSS")?
        .checked_mul(1024)
        .ok_or("RSS byte count overflow")?;
    let vsz_bytes = next_ps_field(&mut fields, &mut seen)?
        .parse::<u64>()
        .unwrap_or(0)
        .saturating_mul(1024);
    let tty_raw = next_ps_field(&mut fields, &mut seen)?;

    // Skip lstart's five whitespace-delimited fields; elapsed time comes from etimes/etime.
    for _ in 0..5 {
        let _ = next_ps_field(&mut fields, &mut seen)?;
    }

    let etimes_str = next_ps_field(&mut fields, &mut seen)?;
    let (comm, cmd) = if has_comm_column {
        let comm = next_ps_field(&mut fields, &mut seen)?;
        let args = fields.trim_start();
        (comm, if args.is_empty() { comm } else { args })
    } else {
        let args = fields.trim_start();
        let first = args
            .split_whitespace()
            .next()
            .ok_or("Missing process command")?;
        // When the native birth cannot be verified the row is inventory-only.
        // Its own argv provides a display fallback without borrowing another PID's name.
        let comm = if platform == "macos" {
            "unknown"
        } else {
            first.rsplit('/').next().unwrap_or(first)
        };
        (comm, args)
    };

    Ok(ParsedPsFields {
        pid,
        ppid,
        uid,
        user,
        pgid,
        sid,
        state_char,
        cpu_percent,
        rss_bytes,
        vsz_bytes,
        tty_raw,
        etimes_str,
        comm,
        cmd,
    })
}

fn next_ps_field<'a>(fields: &mut &'a str, seen: &mut usize) -> Result<&'a str, String> {
    let remaining = fields.trim_start();
    if remaining.is_empty() {
        return Err(format!(
            "Insufficient fields: expected at least 18, got {}",
            *seen
        ));
    }
    let end = remaining
        .find(char::is_whitespace)
        .unwrap_or(remaining.len());
    let (field, rest) = remaining.split_at(end);
    *fields = rest;
    *seen += 1;
    Ok(field)
}

/// Parse timing fields from ps output.
fn parse_timing_field(_platform: &str, etimes_str: &str) -> Result<(i64, Duration), String> {
    let elapsed_secs: u64 = if etimes_str.contains(':') {
        // Format: [[dd-]hh:]mm:ss
        parse_etime_format(etimes_str).unwrap_or(0)
    } else {
        etimes_str.parse().unwrap_or(0)
    };

    let elapsed = Duration::from_secs(elapsed_secs);

    // Compute approximate start time
    let now = chrono::Utc::now().timestamp();
    let start_time_unix = now - elapsed_secs as i64;

    Ok((start_time_unix, elapsed))
}

fn parse_timing_field_at(
    _platform: &str,
    etimes_str: &str,
    now_unix: i64,
) -> Result<(i64, Duration), String> {
    let elapsed_secs: u64 = if etimes_str.contains(':') {
        parse_etime_format(etimes_str).unwrap_or(0)
    } else {
        etimes_str.parse().unwrap_or(0)
    };

    let elapsed = Duration::from_secs(elapsed_secs);
    let start_time_unix = now_unix - elapsed_secs as i64;
    Ok((start_time_unix, elapsed))
}

fn compute_start_id_synthetic(
    platform: &str,
    boot_id: &Option<String>,
    start_time_unix: i64,
    pid: u32,
) -> StartId {
    let boot = boot_id.as_deref().unwrap_or("synthetic");
    let ticks = start_time_unix.max(0) as u64;
    match platform {
        "linux" => StartId::from_linux(boot, ticks, pid),
        "macos" => StartId::from_macos(boot, ticks, pid),
        _ => StartId(format!("{boot}:{ticks}:{pid}")),
    }
}

/// Parse etime format: [[dd-]hh:]mm:ss
fn parse_etime_format(s: &str) -> Option<u64> {
    let (days_part, time_part) = if let Some((days, time)) = s.split_once('-') {
        (days.parse::<u64>().ok()?, time)
    } else {
        (0, s)
    };

    let mut parts = time_part.rsplit(':');
    let secs = parts.next()?.parse::<u64>().ok()?;
    let mins = match parts.next() {
        Some(value) => value.parse::<u64>().ok()?,
        None => 0,
    };
    let hours = match parts.next() {
        Some(value) => value.parse::<u64>().ok()?,
        None => 0,
    };
    if parts.next().is_some() {
        return None;
    }

    Some(days_part * 86400 + hours * 3600 + mins * 60 + secs)
}

/// Exact process timing read from the kernel.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
struct ExactTiming {
    comm: String,
    /// `/proc/<pid>/stat` field 22: start time in clock ticks since boot.
    start_ticks: u64,
    flags: Option<u64>,
    elapsed: Duration,
    start_time_unix: i64,
}

/// Exact start ticks / elapsed time from `/proc/<pid>/stat`.
///
/// `ps etimes` is not trustworthy: on a live host procps reported
/// `etimes = 4123168608` (≈ 47 721 days) for ordinary processes, which pt then
/// scored as "ancient". It also has 1-second resolution, which blurs the start
/// ticks used for identity (start_id) checks before signaling.
#[cfg(target_os = "linux")]
fn linux_exact_timing(pid: u32, clock: &LinuxClock) -> Option<ExactTiming> {
    let stat = super::proc_parsers::read_required_proc_stat(pid).ok()?;
    let start_secs = stat.starttime as f64 / clock.hz as f64;
    // A start time after "now" means we read a different/garbled record.
    if start_secs > clock.uptime + 1.0 {
        return None;
    }
    // ps escapes control characters for display. Do the same for the kernel
    // name before it reaches the terminal, logs, or evidence matching.
    let mut comm = stat.comm;
    if comm.contains(char::is_control) {
        comm = comm.replace(char::is_control, "?");
    }
    Some(ExactTiming {
        comm,
        start_ticks: stat.starttime,
        flags: stat.flags,
        elapsed: Duration::from_secs_f64((clock.uptime - start_secs).max(0.0)),
        start_time_unix: clock.boot_time + (stat.starttime / clock.hz) as i64,
    })
}

#[cfg(not(target_os = "linux"))]
fn linux_exact_timing(_pid: u32, _clock: &LinuxClock) -> Option<ExactTiming> {
    None
}

/// Per-scan system clock facts. Read ONCE per scan: `/proc/stat` is large and
/// expensive to generate on many-core hosts, and reading it per process made quick
/// scans time out on a 128-core machine.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
struct LinuxClock {
    hz: u64,
    uptime: f64,
    boot_time: i64,
}

impl LinuxClock {
    #[cfg(target_os = "linux")]
    fn read() -> Option<Self> {
        Some(Self {
            hz: clock_ticks_per_second()?,
            uptime: read_uptime_seconds()?,
            boot_time: read_boot_time_unix()?,
        })
    }

    #[cfg(not(target_os = "linux"))]
    fn read() -> Option<Self> {
        None
    }
}

#[cfg(target_os = "linux")]
fn read_uptime_seconds() -> Option<f64> {
    let bytes = std::fs::read("/proc/uptime").ok()?;
    let content = String::from_utf8_lossy(&bytes);
    let first = content.split_whitespace().next()?;
    first.parse::<f64>().ok()
}

#[cfg(target_os = "linux")]
fn read_boot_time_unix() -> Option<i64> {
    let bytes = std::fs::read("/proc/stat").ok()?;
    let content = String::from_utf8_lossy(&bytes);
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("btime") {
            let value = rest.trim();
            if let Ok(parsed) = value.parse::<i64>() {
                return Some(parsed);
            }
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn clock_ticks_per_second() -> Option<u64> {
    let value = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    if value <= 0 {
        None
    } else {
        Some(value as u64)
    }
}

/// Linux task flags come from the same birth-checked stat read as the row's identity.
/// Without them retain the conservative parent filter. PID 2 can be an ordinary
/// process in a PID namespace, and a user task's parent can be outside its view.
fn is_kernel_thread(record: &ProcessRecord, task_flags: Option<u64>) -> bool {
    if record.pid.0 == 1 {
        return false;
    }
    if let Some(flags) = task_flags {
        const PF_KTHREAD: u64 = 0x0020_0000;
        return flags & PF_KTHREAD != 0;
    }
    record.ppid.0 == 0 || (cfg!(target_os = "linux") && record.ppid.0 == 2)
}

/// Inspect explicitly named targets alongside the ordinary planning population.
/// A failed census can still yield a targeted observation, marked incomplete so
/// absence of ancestors or peers cannot establish negative protection evidence.
pub fn scan_explanation_population(
    pids: &[u32],
    timeout: Option<Duration>,
) -> Result<ScanResult, QuickScanError> {
    explanation_population_with(pids, timeout, |options| quick_scan_including(options, pids))
}

fn explanation_population_with(
    pids: &[u32],
    timeout: Option<Duration>,
    mut scan: impl FnMut(&QuickScanOptions) -> Result<ScanResult, QuickScanError>,
) -> Result<ScanResult, QuickScanError> {
    let mut options = QuickScanOptions {
        timeout,
        ..Default::default()
    };
    match scan(&options) {
        Ok(mut population) => {
            if !population.metadata.warnings.is_empty() {
                let mut missing: HashSet<_> = pids.iter().copied().collect();
                for process in &population.processes {
                    missing.remove(&process.pid.0);
                }
                if !missing.is_empty() {
                    // Retry only the missing targets. Retain the first observation
                    // of every other PID and keep the partial-census warning.
                    options.pids = missing.into_iter().collect();
                    options.pids.sort_unstable();
                    match scan(&options) {
                        Ok(targets) => {
                            population.processes.extend(targets.processes);
                            population
                                .metadata
                                .warnings
                                .extend(targets.metadata.warnings);
                        }
                        Err(error) => population.metadata.warnings.push(format!(
                            "Targeted retry after incomplete process census failed: {error}"
                        )),
                    }
                }
            }
            population.metadata.process_count = population.processes.len();
            Ok(population)
        }
        Err(error) if !pids.is_empty() => {
            options.pids = pids.to_vec();
            let mut targets = scan(&options)?;
            targets
                .metadata
                .warnings
                .push(format!("Full process census unavailable: {error}"));
            Ok(targets)
        }
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_etime_seconds() {
        assert_eq!(parse_etime_format("30"), Some(30));
        assert_eq!(parse_etime_format("00:30"), Some(30));
        assert_eq!(parse_etime_format("01:30"), Some(90));
    }

    #[test]
    fn test_parse_etime_minutes() {
        assert_eq!(parse_etime_format("10:30"), Some(630));
        assert_eq!(parse_etime_format("00:10:30"), Some(630));
    }

    #[test]
    fn test_parse_etime_hours() {
        assert_eq!(parse_etime_format("01:00:00"), Some(3600));
        assert_eq!(parse_etime_format("02:30:45"), Some(9045));
    }

    #[test]
    fn test_parse_etime_days() {
        assert_eq!(parse_etime_format("1-00:00:00"), Some(86400));
        assert_eq!(
            parse_etime_format("2-12:30:15"),
            Some(2 * 86400 + 12 * 3600 + 30 * 60 + 15)
        );
    }

    #[test]
    fn test_header_detection() {
        assert!(is_header_line("PID PPID UID USER"));
        assert!(is_header_line("pid ppid uid user"));
        assert!(!is_header_line("123 1 0 root"));
        assert!(!is_header_line("999 42 1000 alice"));
    }

    #[test]
    fn collector_namespace_proof_rejects_nested_and_ambiguous_pid_mappings() {
        assert!(procfs_namespace_matches_self(
            "Name: pt-core\nNSpid:\t42\n",
            42
        ));
        for status in [
            "",
            "Pid:\t42\n",
            "NSpid:\t\n",
            "NSpid:\t43\n",
            "NSpid:\t4200\t42\n",
            // Numeric coincidence does not make two namespace levels identical.
            "NSpid:\t42\t42\n",
            "NSpid:\t42 junk\n",
            "NSpid:\t-42\n",
            "NSpid:\t42\nNSpid:\t42\n",
        ] {
            assert!(!procfs_namespace_matches_self(status, 42), "{status:?}");
        }
        assert!(!procfs_namespace_matches_self("NSpid:\t0\n", 0));
    }

    #[test]
    fn collector_omission_preserves_unrelated_and_explicitly_requested_processes() {
        let record = |pid, comm: &str| ProcessRecord {
            pid: ProcessId(pid),
            ppid: ProcessId(42),
            uid: 1000,
            user: "test-user".to_string(),
            pgid: Some(42),
            sid: Some(42),
            start_id: StartId::from_linux("collector-test", 123, pid),
            comm: comm.to_string(),
            cmd: comm.to_string(),
            state: ProcessState::Sleeping,
            cpu_percent: 2.0,
            rss_bytes: 1024,
            vsz_bytes: 2048,
            tty: None,
            start_time_unix: 123,
            elapsed: Duration::from_secs(7200),
            source: "test".to_string(),
            container_info: None,
        };
        // A different ps process is real inventory; command-name filtering would
        // incorrectly discard it. The owned collector alone has a pinned PID.
        let original = vec![record(500, "ps"), record(501, "ps"), record(777, "worker")];
        let mut full = original.clone();
        omit_owned_collector(&mut full, Some(500), false);
        assert_eq!(
            full.iter().map(|process| process.pid.0).collect::<Vec<_>>(),
            [501, 777]
        );
        assert_eq!(
            serde_json::to_value(&full).unwrap(),
            serde_json::to_value(&original[1..]).unwrap()
        );

        let before = serde_json::to_value(&original).unwrap();
        for (collector_pid, targeted) in [(None, false), (Some(500), true)] {
            let mut preserved = original.clone();
            omit_owned_collector(&mut preserved, collector_pid, targeted);
            assert_eq!(serde_json::to_value(&preserved).unwrap(), before);
        }

        // An ancestor procfs mount may show an unrelated process at the child
        // handle's numeric PID. Failed namespace proof must retain that row.
        let collector_pid = procfs_namespace_matches_self("NSpid:\t42\t42\n", 42).then_some(500);
        let mut mismatched = original;
        omit_owned_collector(&mut mismatched, collector_pid, false);
        assert_eq!(serde_json::to_value(&mismatched).unwrap(), before);
    }

    #[test]
    fn targeted_ps_selection_is_exclusive_and_deduplicated() {
        // BSD ps takes -ww before the format so args stay untruncated (5c7f807).
        for (platform, selector, format) in [
            ("linux", "-q", &["-o"][..]),
            ("macos", "-p", &["-ww", "-o"][..]),
        ] {
            let command = build_ps_command(
                platform,
                &QuickScanOptions {
                    pids: vec![17, 17, 23],
                    ..Default::default()
                },
            )
            .expect("targeted command");
            let args: Vec<_> = command
                .get_args()
                .map(|arg| arg.to_str().unwrap())
                .collect();
            assert_eq!(&args[..format.len()], format);
            assert!(!args.contains(&"-e"));
            assert!(!args.contains(&"-eo"));
            assert_eq!(&args[args.len() - 2..], &[selector, "17,23"]);

            let full = build_ps_command(platform, &QuickScanOptions::default())
                .expect("full-host command");
            let full_args: Vec<_> = full.get_args().map(|arg| arg.to_str().unwrap()).collect();
            assert_eq!(full_args[0], "-e");
            assert_eq!(&full_args[1..=format.len()], format);
            assert!(!full_args.contains(&"-p"));
            assert!(!full_args.contains(&"-q"));
        }
    }

    #[test]
    fn targeted_ps_rejects_zero_and_pid_t_overflow() {
        for platform in ["linux", "macos"] {
            for pid in [0, i32::MAX as u32 + 1, u32::MAX] {
                let options = QuickScanOptions {
                    pids: vec![std::process::id(), pid],
                    ..Default::default()
                };
                assert!(matches!(
                    build_ps_command(platform, &options),
                    Err(QuickScanError::CommandFailed(_))
                ));
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn ps_exit_classification_distinguishes_absence_from_failure() {
        use std::os::unix::process::ExitStatusExt;

        // This tests status classification, not live process disappearance.
        for (targeted, code, records, warnings, diagnostics, allowed) in [
            (true, 0, 1, 0, "", true),
            (true, 0, 0, 0, "", true),
            (true, 0, 0, 1, "", false),
            (true, 0, 1, 1, "", false),
            (true, 1, 0, 0, "", true),
            (true, 1, 1, 0, "", false),
            (true, 1, 0, 1, "", false),
            (true, 1, 0, 0, "invalid field", false),
            (true, 0, 1, 0, "warning", false),
            (true, 2, 0, 0, "", false),
            (false, 1, 0, 0, "", false),
            (false, 0, 0, 0, "", false),
            (false, 0, 1, 0, "", true),
        ] {
            let status = ExitStatus::from_raw(code << 8);
            assert_eq!(
                validate_ps_exit(status, targeted, records, warnings, diagnostics.as_bytes())
                    .is_ok(),
                allowed,
                "targeted={targeted}, code={code}, records={records}, warnings={warnings}, diagnostics={diagnostics:?}"
            );
        }
        assert!(validate_ps_exit(ExitStatus::from_raw(libc::SIGTERM), true, 0, 0, &[]).is_err());
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    struct OwnedScanChild(std::process::Child);

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    impl OwnedScanChild {
        fn spawn() -> Self {
            Self(
                Command::new("sleep")
                    .arg("300")
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .expect("spawn owned scan target"),
            )
        }

        fn pid(&self) -> u32 {
            self.0.id()
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    impl Drop for OwnedScanChild {
        fn drop(&mut self) {
            // This direct child remains owned and unreaped until this cleanup;
            // its PID cannot refer to a replacement process before wait().
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn spawn_ps_fixture(script: &str) -> Child {
        Command::new("sh")
            .args(["-c", script])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn owned collector fixture")
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn assert_collector_reaped(pid: u32) {
        let started = Instant::now();
        loop {
            // SAFETY: signal 0 only checks existence; it never signals a process.
            if unsafe { libc::kill(pid as i32, 0) } < 0
                && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
            {
                return;
            }
            assert!(
                started.elapsed() < Duration::from_secs(2),
                "collector {pid} must terminate and be reaped after a failed scan"
            );
            thread::sleep(Duration::from_millis(5));
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn live_collector_timeout_kills_only_the_owned_child() {
        let mut survivor = OwnedScanChild::spawn();
        let options = QuickScanOptions {
            pids: vec![survivor.pid()],
            ..Default::default()
        };
        let before = quick_scan(&options).expect("live survivor before timeout");
        let target = spawn_ps_fixture("exec sleep 5");
        let target_pid = target.id();
        let start = Instant::now();
        let result = scan_ps_child(
            target,
            &QuickScanOptions {
                timeout: Some(Duration::from_millis(100)),
                ..Default::default()
            },
            &detect_platform(),
            &read_boot_id(),
            start,
            &|_, _| false,
            &[],
        );
        assert!(matches!(result, Err(QuickScanError::Timeout(_))));
        assert!(start.elapsed() < Duration::from_secs(2));
        assert_collector_reaped(target_pid);
        assert!(survivor.0.try_wait().expect("survivor status").is_none());
        let after = quick_scan(&options).expect("live survivor after timeout");
        assert_eq!(before.processes.len(), 1);
        assert_eq!(after.processes.len(), 1);
        assert_eq!(before.processes[0].start_id, after.processes[0].start_id);
        assert_eq!(before.processes[0].uid, after.processes[0].uid);
        crate::test_log!(
            INFO,
            "actual collector timeout and cleanup",
            target_pid = target_pid,
            survivor_pid = survivor.pid(),
            survivor_start_id = after.processes[0].start_id.0.as_str(),
            survivor_uid = after.processes[0].uid
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn live_successful_collection_leaves_owned_children_alive() {
        let mut target = OwnedScanChild::spawn();
        let mut survivor = OwnedScanChild::spawn();
        let options = QuickScanOptions {
            pids: vec![target.pid(), survivor.pid()],
            ..Default::default()
        };
        let before = quick_scan(&options).expect("live children before collector completion");
        assert!(target.0.try_wait().expect("target status").is_none());
        assert!(survivor.0.try_wait().expect("survivor status").is_none());
        let after = quick_scan(&options).expect("live children after collector completion");
        assert_eq!(before.processes.len(), 2);
        assert_eq!(after.processes.len(), 2);
        for record in &before.processes {
            let current = after
                .processes
                .iter()
                .find(|candidate| candidate.pid == record.pid)
                .expect("same owned child remains present");
            assert_eq!(current.start_id, record.start_id);
            assert_eq!(current.uid, record.uid);
        }
        crate::test_log!(
            INFO,
            "actual collector completion preserves unrelated children",
            target_pid = target.pid(),
            survivor_pid = survivor.pid(),
            survivor_uid = after.processes[0].uid
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn live_collector_deadline_covers_closed_pipes() {
        for script in [
            "exec 1>&-; exec sleep 5",
            "exec 1>&-; exec 2>&-; exec sleep 5",
            "exec 2>&-; exec sleep 5",
        ] {
            let child = spawn_ps_fixture(script);
            let pid = child.id();
            let start = Instant::now();
            let result = scan_ps_child(
                child,
                &QuickScanOptions {
                    timeout: Some(Duration::from_millis(100)),
                    ..Default::default()
                },
                &detect_platform(),
                &read_boot_id(),
                start,
                &|_, _| false,
                &[],
            );
            assert!(
                matches!(result, Err(QuickScanError::Timeout(_))),
                "{script}: {result:?}"
            );
            assert!(start.elapsed() < Duration::from_secs(2), "{script}");
            assert_collector_reaped(pid);
            crate::test_log!(
                INFO,
                "actual collector pipe timeout",
                script = script,
                pid = pid
            );
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn live_collector_deadline_covers_inherited_pipes() {
        use std::os::fd::OwnedFd;
        use std::os::unix::net::UnixStream;

        let (stdout_reader, stdout_writer) = UnixStream::pair().expect("collector stdout pair");
        let (stderr_reader, stderr_writer) = UnixStream::pair().expect("collector stderr pair");
        let holder_stdout = stdout_writer.try_clone().expect("shared stdout writer");
        let holder_stderr = stderr_writer.try_clone().expect("shared stderr writer");
        // Keep the pipe holder as our own child so the test can kill and reap it,
        // including when an assertion fails. A shell background job would orphan it.
        let mut holder = OwnedScanChild(
            Command::new("sleep")
                .arg("300")
                .stdin(Stdio::null())
                .stdout(Stdio::from(OwnedFd::from(holder_stdout)))
                .stderr(Stdio::from(OwnedFd::from(holder_stderr)))
                .spawn()
                .expect("spawn owned pipe holder"),
        );
        let mut collector = PsChildGuard(Some(
            Command::new("sh")
                .args(["-c", "exit 0"])
                .stdin(Stdio::null())
                .stdout(Stdio::from(OwnedFd::from(stdout_writer)))
                .stderr(Stdio::from(OwnedFd::from(stderr_writer)))
                .spawn()
                .expect("spawn exiting collector"),
        ));
        let child = collector.0.as_mut().expect("owned collector");
        child.stdout = Some(std::process::ChildStdout::from(OwnedFd::from(
            stdout_reader,
        )));
        child.stderr = Some(std::process::ChildStderr::from(OwnedFd::from(
            stderr_reader,
        )));
        // Establish the exited-child state rather than relying on shell startup
        // completing within the short scan deadline under a loaded test runner.
        let wait_started = Instant::now();
        loop {
            if let Some(status) = child.try_wait().expect("wait for exiting collector") {
                assert!(status.success());
                break;
            }
            assert!(
                wait_started.elapsed() < Duration::from_secs(5),
                "collector fixture must exit before the scan"
            );
            thread::sleep(Duration::from_millis(5));
        }

        let start = Instant::now();
        let result = scan_ps_child(
            collector.0.take().expect("owned collector"),
            &QuickScanOptions {
                timeout: Some(Duration::from_millis(100)),
                ..Default::default()
            },
            &detect_platform(),
            &read_boot_id(),
            start,
            &|_, _| false,
            &[],
        );
        assert!(matches!(result, Err(QuickScanError::Timeout(_))));
        assert!(start.elapsed() < Duration::from_secs(2));
        assert!(
            holder
                .0
                .try_wait()
                .expect("owned pipe holder status")
                .is_none(),
            "collector cleanup must leave the independently owned pipe holder alive"
        );
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn live_collector_read_and_setup_errors_terminate_and_reap_the_child() {
        let malformed = spawn_ps_fixture("printf '\\377\\n'; exec sleep 5");
        let pid = malformed.id();
        let result = scan_ps_child(
            malformed,
            &QuickScanOptions::default(),
            &detect_platform(),
            &read_boot_id(),
            Instant::now(),
            &|_, _| false,
            &[],
        );
        assert!(matches!(
            result,
            Err(QuickScanError::IoError(ref error))
                if error.kind() == std::io::ErrorKind::InvalidData
        ));
        assert_collector_reaped(pid);

        let missing_pipe = Command::new("sleep")
            .arg("5")
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn collector without stdout capture");
        let pid = missing_pipe.id();
        let result = scan_ps_child(
            missing_pipe,
            &QuickScanOptions::default(),
            &detect_platform(),
            &read_boot_id(),
            Instant::now(),
            &|_, _| false,
            &[],
        );
        assert!(matches!(
            result,
            Err(QuickScanError::CommandFailed(ref reason)) if reason.contains("stdout")
        ));
        assert_collector_reaped(pid);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn targeted_scan_preserves_native_task_name_and_command_spacing() {
        use std::io::{BufRead, BufReader};
        let mut target = OwnedScanChild(
            Command::new("sh")
                .args([
                    "-c",
                    "printf 'Web Content' > /proc/self/comm && echo ready && read line",
                    "arg  with spaces",
                ])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let mut ready = String::new();
        BufReader::new(target.0.stdout.take().unwrap())
            .read_line(&mut ready)
            .unwrap();
        assert_eq!(ready, "ready\n");
        let scan = quick_scan(&QuickScanOptions {
            pids: vec![target.pid()],
            ..Default::default()
        })
        .unwrap();
        assert_eq!(scan.processes.len(), 1);
        let row = &scan.processes[0];
        assert_eq!(row.comm, "Web Content");
        assert!(row.cmd.starts_with("sh -c printf"), "{}", row.cmd);
        assert!(row.cmd.ends_with("arg  with spaces"), "{}", row.cmd);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn targeted_scan_preserves_darwin_app_paths_and_argv0_aliases() {
        use std::os::unix::process::CommandExt;
        let dir = tempfile::tempdir().unwrap();
        let executable = dir
            .path()
            .join("Example Browser.app/Contents/MacOS/Example Browser");
        std::fs::create_dir_all(executable.parent().unwrap()).unwrap();
        std::fs::copy("/bin/sleep", &executable).unwrap();
        for name in [executable.to_str().unwrap(), "short alias"] {
            let target = OwnedScanChild(
                Command::new(&executable)
                    .arg0(name)
                    .arg("300")
                    .spawn()
                    .unwrap(),
            );
            let scan = quick_scan(&QuickScanOptions {
                pids: vec![target.pid()],
                ..Default::default()
            })
            .unwrap();
            let row = &scan.processes[0];
            assert_eq!(row.comm, name);
            assert_eq!(row.cmd, format!("{name} 300"));
            assert_ne!(row.start_id, StartId::unverified(target.pid()));
        }
    }

    #[test]
    fn darwin_args_only_row_keeps_an_unverified_app_in_inventory() {
        let args =
            "/Applications/Example Browser.app/Contents/MacOS/Example Browser --profile  work";
        let line = format!("2147483647 1 501 alice 501 c0ffee S 0.0 8192 40960 ?? Mon Feb 24 09:00:00 2026 01:23 {args}");
        let row = parse_ps_line_with_timing(&line, "macos", &None, None, None, &|_, _| false)
            .unwrap()
            .0;
        assert_eq!(row.comm, "unknown");
        assert_eq!(row.cmd, args);
        // Each unverified tag carries a fresh nonce (d82d05b), so it never
        // equals another; check that this one is an unverified tag for the row.
        assert!(
            StartId::is_unverified_observation_for(&row.start_id.0, row.pid.0),
            "{:?}",
            row.start_id
        );
        let command = build_ps_command("macos", &QuickScanOptions::default()).unwrap();
        let fields: Vec<_> = command.get_args().collect();
        assert!(fields.iter().any(|field| *field == "-ww"));
        assert!(fields
            .iter()
            .any(|field| field.to_str().unwrap().ends_with("etime,args")));
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn targeted_quick_scan_returns_only_owned_requested_processes() {
        let first = OwnedScanChild::spawn();
        let second = OwnedScanChild::spawn();
        let excluded = OwnedScanChild::spawn();
        for requested in [
            vec![first.pid()],
            vec![first.pid(), first.pid(), second.pid()],
        ] {
            let scan = quick_scan(&QuickScanOptions {
                pids: requested.clone(),
                ..Default::default()
            })
            .expect("actual targeted scan");
            let actual: HashSet<_> = scan.processes.iter().map(|record| record.pid.0).collect();
            let expected: HashSet<_> = requested.iter().copied().collect();
            crate::test_log!(
                INFO,
                "actual targeted scan result",
                requested = format!("{requested:?}").as_str(),
                actual = format!("{actual:?}").as_str(),
                excluded_pid = excluded.pid(),
                warnings = scan.metadata.warnings.len()
            );
            assert_eq!(actual, expected);
            assert_eq!(scan.processes.len(), expected.len());
            assert_eq!(scan.metadata.process_count, expected.len());
            assert!(scan.metadata.warnings.is_empty());
            assert!(!actual.contains(&excluded.pid()));
            for record in &scan.processes {
                assert_eq!(record.ppid.0, std::process::id());
                assert_eq!(record.uid, unsafe { libc::geteuid() });
                assert_eq!(
                    std::path::Path::new(&record.comm).file_name().unwrap(),
                    "sleep"
                );
                let command: Vec<_> = record.cmd.split_whitespace().collect();
                assert_eq!(command.len(), 2);
                assert_eq!(
                    std::path::Path::new(command[0]).file_name().unwrap(),
                    "sleep"
                );
                assert_eq!(command[1], "300");
                assert!(!record.start_id.0.is_empty());
                #[cfg(target_os = "linux")]
                {
                    let stat = std::fs::read_to_string(format!("/proc/{}/stat", record.pid.0))
                        .expect("independent owned target stat");
                    let (_, fields) = stat.rsplit_once(')').expect("stat command terminator");
                    let start_ticks: u64 = fields
                        .split_whitespace()
                        .nth(19)
                        .expect("stat field 22")
                        .parse()
                        .expect("numeric stat start ticks");
                    let boot_id = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
                        .expect("independent boot identity");
                    assert_eq!(
                        record.start_id,
                        StartId::from_linux(boot_id.trim(), start_ticks, record.pid.0)
                    );
                }
            }
        }
        let full = quick_scan(&QuickScanOptions::default()).expect("actual full-host scan");
        for pid in [
            first.pid(),
            second.pid(),
            excluded.pid(),
            std::process::id(),
        ] {
            assert!(full.processes.iter().any(|record| record.pid.0 == pid));
        }
        assert!(full.metadata.warnings.is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn targeted_quick_scan_missing_and_mixed_pids_are_not_failures() {
        // Linux allocates PIDs strictly below this kernel limit.
        let missing: u32 = std::fs::read_to_string("/proc/sys/kernel/pid_max")
            .expect("kernel PID limit")
            .trim()
            .parse()
            .expect("numeric PID limit");
        assert!(!std::path::Path::new(&format!("/proc/{missing}")).exists());
        let target = OwnedScanChild::spawn();
        for requested in [vec![missing], vec![target.pid(), missing]] {
            let scan = quick_scan(&QuickScanOptions {
                pids: requested.clone(),
                ..Default::default()
            })
            .expect("missing PID is genuine absence");
            let expected = if requested.contains(&target.pid()) {
                1
            } else {
                0
            };
            crate::test_log!(
                INFO,
                "actual targeted missing-PID scan",
                requested = format!("{requested:?}").as_str(),
                process_count = scan.metadata.process_count,
                warnings = scan.metadata.warnings.len()
            );
            assert_eq!(scan.processes.len(), expected);
            assert_eq!(scan.metadata.process_count, expected);
            assert!(scan.metadata.warnings.is_empty());
            assert!(scan
                .processes
                .iter()
                .all(|record| record.pid.0 == target.pid()));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn actual_ps_diagnostics_cannot_be_classified_as_absence() {
        let output = Command::new("ps")
            .args(["-o", "pt_invalid_format_field", "-q"])
            .arg(std::process::id().to_string())
            .output()
            .expect("actual malformed ps command");
        assert!(!output.status.success());
        assert!(!output.stderr.is_empty());
        assert!(validate_ps_exit(output.status, true, 0, 0, &output.stderr).is_err());
        crate::test_log!(
            INFO,
            "actual ps diagnostic refusal",
            status = output.status.to_string().as_str(),
            stderr = String::from_utf8_lossy(&output.stderr)
        );
    }

    #[cfg(unix)]
    #[test]
    fn stderr_drain_handles_more_than_a_pipe_and_bounds_diagnostics() {
        let started = Instant::now();
        let timeout = Duration::from_secs(5);
        let mut child = Command::new("sh")
            .args(["-c", "head -c 131072 /dev/zero >&2; printf ready; exit 2"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn actual diagnostic producer");
        let stdout = child.stdout.take().expect("stdout pipe");
        let stderr = child.stderr.take().expect("stderr pipe");
        let child = PsChildGuard(Some(child));
        let mut lines = Vec::new();
        let diagnostics = read_ps_output(stdout, stderr, started, timeout, |line| {
            lines.push(line.to_string());
        })
        .expect("drain diagnostics alongside stdout");
        let status = child
            .finish(started, timeout)
            .expect("reap diagnostic producer");
        assert_eq!(lines, ["ready"]);
        assert_eq!(diagnostics.len(), 16 * 1024);
        assert_eq!(status.code(), Some(2));
        assert!(validate_ps_exit(status, true, 0, 0, &diagnostics).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn ps_pipe_reader_preserves_split_utf8_crlf_and_final_line() {
        let started = Instant::now();
        let timeout = Duration::from_secs(5);
        let mut child = Command::new("sh")
            .args([
                "-c",
                "printf 'one\\r\\n\\303'; sleep 0.05; printf '\\251\\ntail'",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn segmented output producer");
        let stdout = child.stdout.take().unwrap();
        let stderr = child.stderr.take().unwrap();
        let child = PsChildGuard(Some(child));
        let mut lines = Vec::new();
        let diagnostics = read_ps_output(stdout, stderr, started, timeout, |line| {
            lines.push(line.to_string());
        })
        .expect("read complete UTF-8 lines across pipe writes");
        assert!(child.finish(started, timeout).unwrap().success());
        assert_eq!(lines, ["one", "é", "tail"]);
        assert!(diagnostics.is_empty());
    }

    #[test]
    fn test_process_state_from_char() {
        assert_eq!(ProcessState::from_char('R'), ProcessState::Running);
        assert_eq!(ProcessState::from_char('S'), ProcessState::Sleeping);
        assert_eq!(ProcessState::from_char('Z'), ProcessState::Zombie);
    }

    #[test]
    fn test_detect_platform() {
        let platform = detect_platform();
        assert!(!platform.is_empty());
    }

    // Integration test - only run when ps is available
    #[test]
    #[ignore] // Run with: cargo test -- --ignored
    fn test_quick_scan_integration() {
        let options = QuickScanOptions::default();
        let result = quick_scan(&options);
        assert!(result.is_ok());

        let scan = result.unwrap();
        assert!(!scan.processes.is_empty());
        assert_eq!(scan.metadata.scan_type, "quick");
        assert!(scan.metadata.process_count > 0);
    }

    /// A garbage `etimes` from procps (observed live: 4123168608 s) must not become the
    /// process age on Linux: the kernel's /proc/<pid>/stat start time wins, and the
    /// start_id carries the exact start ticks.
    #[cfg(target_os = "linux")]
    #[test]
    fn linux_timing_ignores_garbage_ps_etimes() {
        let pid = std::process::id();
        let stat = super::super::proc_parsers::parse_proc_stat(pid).expect("own stat");
        let line = format!(
            "{pid} 1 1000 testuser {pid} {pid} S 0.5 10240 20480 pts/0 Tue Jan 14 10:30:00 2026 4123168608 bash /bin/bash"
        );
        let boot_id = Some("test-boot-id".to_string());
        let record = parse_ps_line(&line, "linux", &boot_id).expect("parse");
        let uptime = read_uptime_seconds().expect("uptime");
        assert!(
            record.elapsed.as_secs_f64() <= uptime + 1.0,
            "elapsed {:?} exceeds uptime {uptime}",
            record.elapsed
        );
        assert_eq!(
            record.start_id,
            StartId::from_linux("test-boot-id", stat.starttime, pid)
        );
    }

    /// When /proc is unavailable for a pid, an etimes larger than uptime is discarded.
    #[test]
    fn impossible_ps_age_is_discarded_when_proc_is_unavailable() {
        // PID 4194304 == PID_MAX_LIMIT on 64-bit Linux: never a live pid, so /proc misses.
        let line = "4194304 1 1000 u 4194304 4194304 S 0.0 10 20 ? Tue Jan 14 10:30:00 2026 4123168608 bash bash";
        let clock = LinuxClock {
            hz: 100,
            uptime: 2_323_130.0,
            boot_time: 1_788_000_000,
        };
        let (rec, _) = parse_ps_line_with_timing(
            line,
            "linux",
            &Some("b".into()),
            None,
            Some(&clock),
            &|_, _| false,
        )
        .expect("parse");
        assert_eq!(rec.elapsed, Duration::ZERO);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn unavailable_kernel_birth_preserves_ps_inventory_without_an_action_identity() {
        let line = "4194304 1 1000 u 4194304 4194304 S 0.0 10 20 ? Tue Jan 14 10:30:00 2026 3600 worker --job";
        let clock = LinuxClock {
            hz: 100,
            uptime: 8000.0,
            boot_time: 1_788_000_000,
        };
        let observe = || {
            parse_ps_line_with_timing(
                line,
                "linux",
                &Some("real-boot".into()),
                None,
                Some(&clock),
                &|_, _| false,
            )
            .unwrap()
            .0
        };
        let first = observe();
        assert_eq!(first.elapsed, Duration::from_secs(3600));
        assert_eq!(first.ppid, ProcessId(1));
        assert_eq!(first.cmd, "worker --job");
        assert_ne!(first.start_id, observe().start_id);
        assert!(StartId::parse(&first.start_id.0).is_none());
        let target = pt_common::ProcessIdentity::new(first.pid.0, first.start_id, first.uid);
        assert_eq!(target.quality, pt_common::IdentityQuality::PidOnly);
        assert!(!target.can_safely_revalidate());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn later_native_birth_cannot_promote_a_ps_row_for_that_pid() {
        let pid = std::process::id();
        let line = format!(
            "{pid} 1 1000 user {pid} {pid} S 0.0 1 2 ? Tue Jan 14 10:30:00 2026 0 old-worker job"
        );
        let boot = read_boot_id();
        let clock = LinuxClock::read().unwrap();
        let native = super::super::proc_parsers::read_required_proc_stat(pid)
            .unwrap()
            .starttime;
        let calls = std::cell::Cell::new(0);
        let (result, _) = parse_ps_line_with_timing(
            &line,
            "linux",
            &boot,
            None,
            Some(&clock),
            &|observed_pid, birth| {
                assert_eq!((observed_pid, birth), (pid, native));
                calls.set(calls.get() + 1);
                false
            },
        )
        .unwrap();
        assert_eq!(calls.get(), 1);
        assert_eq!(result.comm, "old-worker");
        assert_eq!(result.elapsed, Duration::ZERO);
        assert!(StartId::is_unverified_observation_for(
            &result.start_id.0,
            pid
        ));
    }

    #[test]
    fn test_parse_ps_line_linux() {
        // Sample Linux ps output line
        let line = "1234 1 1000 testuser 1234 1234 S 0.5 10240 20480 pts/0 Tue Jan 14 10:30:00 2026 3600 bash /bin/bash -c echo hello";
        let boot_id = Some("test-boot-id".to_string());

        // Deterministic path: on a live Linux host PID 1234 may exist, and its real
        // /proc start time (preferred over ps etimes) would replace the 3600 s here.
        let result = parse_ps_line_synthetic(line, "linux", &boot_id, 1_800_000_000);
        assert!(result.is_ok(), "Parse failed: {:?}", result);

        let record = result.unwrap();
        assert_eq!(record.pid.0, 1234);
        assert_eq!(record.ppid.0, 1);
        assert_eq!(record.uid, 1000);
        assert_eq!(record.user, "testuser");
        assert_eq!(record.state, ProcessState::Sleeping);
        assert_eq!(record.comm, "bash");
        assert!(record.cmd.contains("/bin/bash"));
        assert_eq!(record.elapsed.as_secs(), 3600);
    }

    #[test]
    fn test_parse_ps_line_rejects_invalid_rss() {
        let boot_id = Some("test-boot-id".to_string());
        for (rss, expected_error) in [
            ("unavailable", "Invalid RSS"),
            ("-1", "Invalid RSS"),
            ("18446744073709551616", "Invalid RSS"),
            ("18014398509481984", "RSS byte count overflow"),
            ("18446744073709551615", "RSS byte count overflow"),
        ] {
            let line = format!(
                "1234 1 1000 testuser 1234 1234 S 0.5 {rss} 20480 ? Tue Jan 14 10:30:00 2026 3600 bash /bin/bash"
            );
            let error = parse_ps_line_synthetic(&line, "linux", &boot_id, 1_800_000_000)
                .expect_err("invalid RSS must not become an observed byte count");
            assert_eq!(error, expected_error, "RSS fixture: {rss}");
        }
    }

    #[test]
    fn test_parse_ps_line_preserves_zero_and_largest_valid_rss() {
        let boot_id = Some("test-boot-id".to_string());
        for (state, rss_kib) in [('Z', 0), ('S', u64::MAX / 1024)] {
            let line = format!(
                "1234 1 1000 testuser 1234 1234 {state} 0.0 {rss_kib} 20480 ? Tue Jan 14 10:30:00 2026 3600 child child"
            );
            let record = parse_ps_line_synthetic(&line, "linux", &boot_id, 1_800_000_000)
                .expect("valid RSS must remain representable");
            assert_eq!(record.rss_bytes, rss_kib * 1024);
            if rss_kib == 0 {
                assert_eq!(record.state, ProcessState::Zombie);
            }
        }
    }

    #[test]
    fn test_parse_ps_line_macos_short() {
        // macOS ps output typically has fewer fields than Linux (no long args).
        // Previously this was rejected with "expected at least 22, got 19".
        // Format: pid ppid uid user pgid sid state %cpu rss vsz tty + lstart(5) + etime + comm + args
        let line = "  501   1  501 alice  501  501 S  0.0  8192 40960 ??  Mon Feb 24 09:00:00 2026 1:23:45 sleep sleep";
        let boot_id: Option<String> = None;

        let result = parse_ps_line_synthetic(line, "macos", &boot_id, 1_800_000_000);
        assert!(
            result.is_ok(),
            "macOS short line parse failed: {:?}",
            result
        );

        let record = result.unwrap();
        assert_eq!(record.pid.0, 501);
        assert_eq!(record.ppid.0, 1);
        assert_eq!(record.uid, 501);
        assert_eq!(record.user, "alice");
        assert_eq!(record.comm, "sleep");
    }

    #[test]
    fn macos_session_pointer_is_never_a_numeric_session_id() {
        for pointer in ["0", "501", "fffffe001234abcd"] {
            let line = format!("501 1 501 alice 501 {pointer} S 0.0 8192 40960 ?? Mon Feb 24 09:00:00 2026 1:23:45 sleep sleep");
            let record = parse_ps_line_synthetic(&line, "macos", &None, 1_800_000_000)
                .expect("Darwin kernel session pointer must not discard a process");
            assert_eq!(record.pid, ProcessId(501));
            assert_eq!(record.sid, None);
            let linux = parse_ps_line_synthetic(&line, "linux", &None, 1_800_000_000);
            match pointer.parse::<u32>() {
                Ok(sid) => assert_eq!(linux.unwrap().sid, Some(sid)),
                Err(_) => assert!(linux.is_err(), "Linux still requires a numeric SID"),
            }
        }
    }

    #[test]
    fn macos_ps_without_a_terminal_has_no_tty() {
        // BSD/macOS ps prints `??` for a process without a controlling terminal.
        // Reading it as a terminal made every macOS kill fail the active-TTY gate.
        let boot_id: Option<String> = None;
        let detached = "  501   1  501 alice  501  501 S  0.0  8192 40960 ??  Mon Feb 24 09:00:00 2026 1:23:45 sleep sleep";
        let record = parse_ps_line_synthetic(detached, "macos", &boot_id, 1_800_000_000)
            .expect("parse detached macOS line");
        assert_eq!(record.tty, None);
        assert!(!record.has_tty());

        let interactive = "  502 501  501 alice  502  501 S  0.0  8192 40960 ttys003  Mon Feb 24 09:00:00 2026 1:23:45 zsh -zsh";
        let record = parse_ps_line_synthetic(interactive, "macos", &boot_id, 1_800_000_000)
            .expect("parse interactive macOS line");
        assert_eq!(record.tty.as_deref(), Some("ttys003"));
        assert!(record.has_tty());
    }

    #[test]
    fn test_parse_ps_line_minimal_fields() {
        // 18 fields is the absolute minimum: 11 (pid..tty) + 5 (lstart) + 1 (etime) + 1 (comm)
        let line = "1 0 0 root 1 1 S 0.0 0 0 ? Thu Feb 20 00:00:00 2026 3600 init";
        let boot_id = Some("test".to_string());

        let result = parse_ps_line_synthetic(line, "linux", &boot_id, 1_800_000_000);
        assert!(result.is_ok(), "Minimal field parse failed: {:?}", result);

        let record = result.unwrap();
        assert_eq!(record.pid.0, 1);
        assert_eq!(record.comm, "init");
        // When args == comm, cmd should equal comm
        assert_eq!(record.cmd, "init");
    }

    // =====================================================
    // No-mock tests using real processes
    // =====================================================

    #[test]
    fn test_nomock_quick_scan_all_processes() {
        // This test doesn't need ProcessHarness - just verifies quick_scan works
        let platform = detect_platform();
        if platform != "linux" && platform != "macos" {
            crate::test_log!(
                INFO,
                "Skipping no-mock test: unsupported platform",
                platform = platform.as_str()
            );
            return;
        }

        crate::test_log!(
            INFO,
            "quick_scan no-mock test starting",
            platform = platform.as_str()
        );

        let options = QuickScanOptions::default();
        let result = quick_scan(&options);

        crate::test_log!(INFO, "quick_scan result", is_ok = result.is_ok());

        assert!(result.is_ok(), "quick_scan failed: {:?}", result.err());
        let scan = result.unwrap();

        // Should have at least a few processes
        assert!(
            !scan.processes.is_empty(),
            "quick_scan should return at least one process"
        );

        // Our own process should be in the list
        let my_pid = std::process::id();
        let has_self = scan.processes.iter().any(|p| p.pid.0 == my_pid);

        crate::test_log!(
            INFO,
            "quick_scan completed",
            process_count = scan.processes.len(),
            includes_self = has_self,
            scan_type = scan.metadata.scan_type.as_str()
        );

        assert!(has_self, "quick_scan should include our own process");
        assert_eq!(scan.metadata.scan_type, "quick");
    }

    #[test]
    fn test_nomock_quick_scan_specific_pid() {
        use crate::test_utils::ProcessHarness;

        if !ProcessHarness::is_available() {
            crate::test_log!(INFO, "Skipping no-mock test: ProcessHarness not available");
            return;
        }

        let harness = ProcessHarness;
        let proc = harness
            .spawn_shell("sleep 30")
            .expect("spawn sleep process");

        crate::test_log!(INFO, "quick_scan specific PID test", pid = proc.pid());

        // Run a full scan and filter results manually
        // (ps -p doesn't work reliably with -e on all systems)
        let options = QuickScanOptions::default();

        let result = quick_scan(&options);
        crate::test_log!(
            INFO,
            "quick_scan result",
            pid = proc.pid(),
            is_ok = result.is_ok()
        );

        assert!(result.is_ok(), "quick_scan failed: {:?}", result.err());
        let scan = result.unwrap();

        // Find our specific process in the results
        let target_record = scan.processes.iter().find(|p| p.pid.0 == proc.pid());
        assert!(target_record.is_some(), "Should find our spawned process");
        let record = target_record.unwrap();

        assert_eq!(record.pid.0, proc.pid());
        assert!(record.ppid.0 > 0);
        assert!(!record.comm.is_empty());

        crate::test_log!(
            INFO,
            "quick_scan specific PID completed",
            pid = proc.pid(),
            comm = record.comm.as_str(),
            state = format!("{:?}", record.state).as_str(),
            cpu_percent = record.cpu_percent
        );
    }

    #[test]
    fn test_nomock_quick_scan_metadata() {
        let platform = detect_platform();
        if platform != "linux" && platform != "macos" {
            crate::test_log!(INFO, "Skipping no-mock test: unsupported platform");
            return;
        }

        crate::test_log!(INFO, "quick_scan metadata test starting");

        let options = QuickScanOptions::default();
        let result = quick_scan(&options).expect("quick_scan should succeed");

        // Verify metadata fields
        assert_eq!(result.metadata.scan_type, "quick");
        assert!(!result.metadata.platform.is_empty());
        assert!(result.metadata.process_count > 0);
        assert!(result.metadata.duration_ms < 30000); // Should complete within 30s

        // On Linux, boot_id should be present
        if platform == "linux" {
            assert!(
                result.metadata.boot_id.is_some(),
                "Linux should have boot_id"
            );
        }

        crate::test_log!(
            INFO,
            "quick_scan metadata test completed",
            platform = result.metadata.platform.as_str(),
            process_count = result.metadata.process_count,
            duration_ms = result.metadata.duration_ms,
            has_boot_id = result.metadata.boot_id.is_some()
        );
    }

    #[test]
    fn test_nomock_quick_scan_process_fields() {
        use crate::test_utils::ProcessHarness;

        if !ProcessHarness::is_available() {
            crate::test_log!(INFO, "Skipping no-mock test: ProcessHarness not available");
            return;
        }

        let harness = ProcessHarness;
        let proc = harness
            .spawn_shell("sleep 30")
            .expect("spawn sleep process");

        // Give the process a moment to settle
        std::thread::sleep(std::time::Duration::from_millis(100));

        crate::test_log!(INFO, "quick_scan process fields test", pid = proc.pid());

        // Run a full scan and filter results manually
        // (ps -p doesn't work reliably with -e on all systems)
        let options = QuickScanOptions::default();

        let scan = quick_scan(&options).expect("quick_scan should succeed");

        // Find our specific process in the results
        let record = scan
            .processes
            .iter()
            .find(|p| p.pid.0 == proc.pid())
            .expect("Should find our spawned process");

        // Verify all fields are populated correctly
        assert_eq!(record.pid.0, proc.pid());
        assert!(record.ppid.0 > 0);
        assert!(record.uid < u32::MAX); // Should be a valid UID
        assert!(!record.user.is_empty());
        assert!(record.pgid.is_some());
        assert!(record.sid.is_some());
        assert!(!record.start_id.0.is_empty());
        assert!(record.rss_bytes > 0 || record.vsz_bytes > 0); // At least one memory stat
        assert_eq!(record.source, "quick_scan");

        crate::test_log!(
            INFO,
            "quick_scan process fields completed",
            pid = proc.pid(),
            uid = record.uid,
            user = record.user.as_str(),
            rss_bytes = record.rss_bytes,
            vsz_bytes = record.vsz_bytes
        );
    }

    // =====================================================
    // Kernel thread detection tests
    // =====================================================

    fn make_record(pid: u32, ppid: u32, comm: &str, state: ProcessState) -> ProcessRecord {
        ProcessRecord {
            pid: ProcessId(pid),
            ppid: ProcessId(ppid),
            uid: 0,
            user: "root".to_string(),
            pgid: Some(0),
            sid: Some(0),
            start_id: StartId("test:0:0".to_string()),
            comm: comm.to_string(),
            cmd: comm.to_string(),
            state,
            cpu_percent: 0.0,
            rss_bytes: 0,
            vsz_bytes: 0,
            tty: None,
            start_time_unix: 0,
            elapsed: Duration::from_secs(0),
            source: "test".to_string(),
            container_info: None,
        }
    }

    #[test]
    fn test_is_kernel_thread_kthreadd() {
        let kthreadd = make_record(2, 0, "[kthreadd]", ProcessState::Sleeping);
        assert!(
            is_kernel_thread(&kthreadd, None),
            "kthreadd should be detected as kernel thread"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn explanation_population_preserves_explicit_kernel_targets_and_falls_back_on_census_failure() {
        let census = ScanResult {
            metadata: ScanMetadata {
                scan_type: "quick".into(),
                platform: "linux".into(),
                boot_id: None,
                started_at: "2026-01-01T00:00:00Z".into(),
                duration_ms: 1,
                process_count: 3,
                warnings: vec![],
            },
            processes: vec![
                make_record(177, 2, "[kworker]", ProcessState::Sleeping),
                make_record(178, 2, "[kworker]", ProcessState::Sleeping),
                make_record(216, 10, "sleep", ProcessState::Sleeping),
            ],
        };
        let population = explanation_population_with(&[177], None, |options| {
            assert!(!options.include_kernel_threads && options.pids.is_empty());
            // The production scanner applies the kernel filter while the native
            // evidence still belongs to this scan and retains the explicit PID.
            let mut filtered = census.clone();
            filtered
                .processes
                .retain(|p| p.pid.0 == 177 || !is_kernel_thread(p, None));
            Ok(filtered)
        })
        .unwrap();
        assert_eq!(
            population
                .processes
                .iter()
                .map(|p| p.pid.0)
                .collect::<Vec<_>>(),
            [177, 216]
        );
        assert_eq!(population.metadata.process_count, 2);
        assert!(population.metadata.warnings.is_empty());

        let partial = explanation_population_with(&[177], None, |options| {
            if options.pids.is_empty() {
                return Err(QuickScanError::CommandFailed(
                    "fixture census failure".into(),
                ));
            }
            assert_eq!(options.pids, [177]);
            let mut targets = census.clone();
            targets.processes.truncate(1);
            targets.metadata.process_count = 1;
            Ok(targets)
        })
        .unwrap();
        assert_eq!(partial.processes[0].pid.0, 177);
        assert!(partial.metadata.warnings[0].contains("fixture census failure"));

        for retry_succeeds in [true, false] {
            let partial = explanation_population_with(&[177, 216, 216], None, |options| {
                let mut rows = census.clone();
                if options.pids.is_empty() {
                    rows.processes.truncate(1);
                    rows.metadata.warnings.push("unreadable census row".into());
                } else {
                    assert_eq!(options.pids, [216]);
                    if !retry_succeeds {
                        return Err(QuickScanError::CommandFailed(
                            "fixture retry failure".into(),
                        ));
                    }
                    rows.processes.retain(|p| p.pid.0 == 216);
                }
                Ok(rows)
            })
            .unwrap();
            assert_eq!(partial.processes[0].pid.0, 177);
            assert_eq!(partial.metadata.warnings[0], "unreadable census row");
            if retry_succeeds {
                assert_eq!(partial.processes[1].pid.0, 216);
                assert_eq!(partial.metadata.process_count, 2);
            } else {
                assert_eq!(partial.metadata.process_count, 1);
                assert!(partial.metadata.warnings[1].contains("fixture retry failure"));
            }
        }
    }

    // Without native flags retain the conservative Linux parent filter.
    #[cfg(target_os = "linux")]
    #[test]
    fn test_is_kernel_thread_kworker() {
        let kworker = make_record(42, 2, "[kworker/0:0-eve]", ProcessState::Idle);
        assert!(
            is_kernel_thread(&kworker, None),
            "kworker should be detected as kernel thread"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn full_census_keeps_verified_users_and_only_the_explicit_unknown_kernel_target() {
        let pid = std::process::id();
        let columns = "1000 u 8 8 S 0.0 1 2 ? Tue Jan 14 10:30:00 2026 60 worker worker";
        // These two PIDs are outside Linux's assignable range and have no native flags.
        let script = format!(
            "printf '%s\\n' '{pid} 2 {columns}' '4194304 2 {columns}' '4194305 2 {columns}'"
        );
        let scan = scan_ps_child(
            spawn_ps_fixture(&script),
            &QuickScanOptions::default(),
            "linux",
            &read_boot_id(),
            Instant::now(),
            &|observed, _| observed == pid,
            &[4194304],
        )
        .unwrap();
        let pids: Vec<_> = scan.processes.iter().map(|record| record.pid.0).collect();
        assert_eq!(pids, [pid, 4194304]);
        assert_eq!(scan.metadata.process_count, pids.len());
        assert!(scan.metadata.warnings.is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn namespace_parents_cannot_hide_a_birth_verified_user_task() {
        let pid = std::process::id();
        let clock = LinuxClock::read().unwrap();
        for ppid in [0, 2] {
            let line = format!("{pid} {ppid} 1000 u {pid} {pid} S 0.0 1 2 ? Tue Jan 14 10:30:00 2026 60 worker worker");
            for verified in [true, false] {
                let (row, flags) = parse_ps_line_with_timing(
                    &line,
                    "linux",
                    &read_boot_id(),
                    None,
                    Some(&clock),
                    &|_, _| verified,
                )
                .unwrap();
                assert_eq!(flags.is_some(), verified);
                assert_eq!(is_kernel_thread(&row, flags), !verified);
            }
        }
        let worker = make_record(90, 41, "worker", ProcessState::Sleeping);
        assert!(is_kernel_thread(&worker, Some(0x0020_0040)));
        assert!(!is_kernel_thread(&worker, Some(0x0040_0040)));
    }

    // On macOS PID 2 is an ordinary process; its children are not kernel threads.
    #[cfg(target_os = "macos")]
    #[test]
    fn test_ppid_2_is_not_kernel_thread_on_macos() {
        let child = make_record(42, 2, "some-daemon", ProcessState::Sleeping);
        assert!(!is_kernel_thread(&child, None));
    }

    #[test]
    fn test_is_kernel_thread_init_excluded() {
        // init (PID 1) has PPID 0 but is NOT a kernel thread
        let init = make_record(1, 0, "init", ProcessState::Sleeping);
        assert!(
            !is_kernel_thread(&init, None),
            "init should NOT be detected as kernel thread"
        );
    }

    #[test]
    fn test_zombie_not_kernel_thread() {
        // Zombie with bracketed name but user-process parent
        let zombie = make_record(9999, 1234, "[cat]", ProcessState::Zombie);
        assert!(
            !is_kernel_thread(&zombie, None),
            "Zombie should NOT be detected as kernel thread"
        );
    }

    #[test]
    fn test_orphan_not_kernel_thread() {
        // Orphaned process (PPID 1) is NOT a kernel thread
        let orphan = make_record(5000, 1, "defunct_daemon", ProcessState::Sleeping);
        assert!(
            !is_kernel_thread(&orphan, None),
            "Orphan should NOT be detected as kernel thread"
        );
    }

    #[test]
    fn test_normal_process_not_kernel_thread() {
        let normal = make_record(5000, 1500, "bash", ProcessState::Running);
        assert!(
            !is_kernel_thread(&normal, None),
            "Normal process should NOT be kernel thread"
        );
    }

    #[test]
    fn test_nomock_quick_scan_excludes_kernel_threads_by_default() {
        let platform = detect_platform();
        if platform != "linux" {
            crate::test_log!(INFO, "Skipping kernel thread test: Linux only");
            return;
        }

        let options = QuickScanOptions::default(); // include_kernel_threads: false
        let result = quick_scan(&options);
        assert!(result.is_ok(), "quick_scan failed: {:?}", result.err());
        let scan = result.unwrap();

        for proc in &scan.processes {
            // Compare with an independent kernel interface when the task is still visible.
            if let Ok(status) = std::fs::read_to_string(format!("/proc/{}/status", proc.pid.0)) {
                assert!(
                    !status.lines().any(|line| line == "Kthread:\t1"),
                    "Kernel thread PID {} in default census",
                    proc.pid.0
                );
            }
        }

        crate::test_log!(
            INFO,
            "quick_scan excludes kernel threads by default",
            process_count = scan.processes.len()
        );
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn test_nomock_quick_scan_includes_kernel_threads_when_requested() {
        let options = QuickScanOptions {
            include_kernel_threads: true,
            ..Default::default()
        };
        let result = quick_scan(&options);
        assert!(result.is_ok(), "quick_scan failed: {:?}", result.err());
        let scan = result.unwrap();

        // On host procfs PID 2 is the stable kernel manager. In a child PID
        // namespace it can be a user process or no such PID may be visible.
        let has_kthreadd = std::fs::read_to_string("/proc/2/status")
            .is_ok_and(|status| status.lines().any(|line| line == "Kthread:\t1"));
        if has_kthreadd {
            assert!(scan.processes.iter().any(|p| p.pid.0 == 2));
        }
        assert!(scan.processes.iter().any(|p| p.pid.0 == std::process::id()));

        crate::test_log!(
            INFO,
            "quick_scan includes kernel threads when requested",
            process_count = scan.processes.len(),
            has_kthreadd = has_kthreadd
        );
    }
}
