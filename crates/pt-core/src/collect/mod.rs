//! Process collection and scanning.
//!
//! This module provides the evidence collection layer for process triage:
//! - Quick scan via ps parsing (fast, universal)
//! - Deep scan via /proc inspection (detailed, Linux-only)
//! - macOS-specific collection via lsof/launchctl (macOS-only)
//! - Network connection collection
//! - Cgroup and resource limit collection
//! - Systemd unit detection
//! - Container detection (Docker, K8s, etc.)
//! - GPU process detection (NVIDIA CUDA, AMD ROCm)
//! - Tool runner for safe external command execution
//!
//! The collection layer produces structured records that feed into the
//! inference engine for classification.
//!
//! # Platform Support
//! - Linux: Full support via /proc filesystem
//! - macOS: Collection via BSD tools (ps, lsof, launchctl)
//!
//! ## Platform-specific modules
//! - `deep_scan`: Linux-only, uses /proc
//! - `macos`: macOS-only, uses BSD tools and SIP detection

pub mod cgroup;
pub mod cgroup_memory_events;
pub mod container;
#[cfg(target_os = "linux")]
pub mod cpu_capacity;
#[cfg(target_os = "linux")]
mod deep_scan;
pub mod disk;
pub mod duplicates;
#[cfg(target_os = "linux")]
pub(crate) mod fuse_transport;
#[cfg(target_os = "linux")]
pub mod gpu;
pub mod incremental;
#[cfg(target_os = "linux")]
pub mod lineage_collector;
#[cfg(target_os = "linux")]
pub mod network;
#[cfg(target_os = "linux")]
pub mod network_resource_collector;
pub mod pipe_liveness;
pub mod pressure;
#[cfg(any(target_os = "macos", test))]
mod pressure_macos;
#[cfg(target_os = "linux")]
pub mod prober;
pub mod proc_parsers;
#[cfg(target_os = "linux")]
pub(crate) mod procfs;
pub mod protected;
pub mod provenance_continuity;
mod quick_scan;
pub mod resource_collector;
pub mod responsible_units;
pub mod shared_resource_graph;
pub mod ssh_dependencies;
pub mod systemd;
#[cfg(target_os = "linux")]
pub mod tick_delta;
pub mod tool_runner;
mod types;
#[cfg(target_os = "linux")]
pub(crate) mod unix_diag;
#[cfg(target_os = "linux")]
pub use unix_diag::bound_inactive_tcp_ports;
#[cfg(target_os = "linux")]
pub mod user_intent;
pub mod workspace_resolver;

#[cfg(any(target_os = "macos", all(test, target_os = "linux")))]
pub mod macos;

#[cfg(test)]
mod real_tests;

#[cfg(target_os = "linux")]
pub use deep_scan::{
    deep_scan, deep_scan_with_budget, run_deep_scan_worker, DeepScanCollection, DeepScanError,
    DeepScanMetadata, DeepScanOptions, DeepScanRecord, DeepScanResult, DeepScanStage,
};
#[cfg(target_os = "linux")]
pub use network::{
    collect_network_info, parse_proc_net_tcp, parse_proc_net_udp, parse_proc_net_unix, ListenPort,
    NetworkInfo, NetworkObservation, NetworkSnapshot, SocketCounts, TcpConnection, TcpState,
    UdpSocket, UnixSocket, UnixSocketState, UnixSocketType,
};
#[cfg(target_os = "linux")]
pub use prober::{ProbeResult, Prober, ProberConfig};
#[cfg(target_os = "linux")]
pub use proc_parsers::{
    parse_cgroup, parse_environ, parse_environ_content, parse_fd, parse_fd_dir, parse_io,
    parse_proc_stat, parse_proc_stat_content, parse_sched, parse_schedstat, parse_statm,
    parse_wchan, CgroupInfo, CriticalFile, CriticalFileCategory, DetectionStrength, FdInfo, FdType,
    IoStats, MemStats, OpenFile, OpenMode, ProcessStat, SchedInfo, SchedStats,
};
#[cfg(not(target_os = "linux"))]
pub use proc_parsers::{
    parse_environ_content, CriticalFile, CriticalFileCategory, DetectionStrength,
};
pub use provenance_continuity::{
    compute_provenance_delta, pid_continuity, summarize_delta, BlastRadiusDelta, PidContinuity,
    ProvenanceDelta, ResourceChange,
};
pub use quick_scan::{
    parse_ps_output_synthetic_linux, quick_scan, scan_explanation_population, QuickScanError,
    QuickScanOptions,
};
pub use resource_collector::collect_local_resource_evidence;
pub use shared_resource_graph::{BlastRadius, SharedResource, SharedResourceGraph};
pub use tool_runner::{
    run_tool, run_tools_parallel, ToolConfig, ToolError, ToolOutput, ToolRunner, ToolRunnerBuilder,
    ToolSpec, DEFAULT_BUDGET_MS, DEFAULT_MAX_OUTPUT_BYTES, DEFAULT_MAX_PARALLEL,
    DEFAULT_TIMEOUT_SECS,
};
pub use types::{
    CpuOccupancy, LeaderWait, ProcessActivity, ProcessMemoryUsage, ProcessPressureActivity,
    ProcessRecord, ProcessState, ScanMetadata, ScanResult, WaitClass,
};

// Re-export protected filter types
pub use protected::{
    CompiledProtectedPattern, FilterResult, MatchedField, PatternKind, ProtectedFilter,
    ProtectedFilterError, ProtectedMatch,
};

// Re-export cgroup types
pub use cgroup::{
    classify_cgroup_path, classify_live_cgroup_path, collect_cgroup_details,
    collect_cgroup_from_content, desktop_app_unit, effective_cores_from_quota, read_cgroup_role,
    read_systemd_cgroup_path, systemd_service_unit, CgroupDetails, CgroupProvenance, CgroupRole,
    CgroupVersion, CpuLimitSource, CpuLimits, MemoryLimitSource, MemoryLimits,
};

// Re-export systemd types (available on all platforms; collection functions
// gracefully return None / false when systemctl is absent)
pub use systemd::{
    collect_systemd_unit, is_systemd_available, is_systemd_managed, parse_systemctl_output,
    SystemdActiveState, SystemdDataSource, SystemdProvenance, SystemdUnit, SystemdUnitType,
};

// Re-export container types
pub use container::{
    detect_container_from_cgroup, detect_container_from_markers, detect_kubernetes_from_env,
    ContainerDetectionSource, ContainerInfo, ContainerProvenance, ContainerRuntime, KubernetesInfo,
};

// Re-export CPU capacity types
#[cfg(target_os = "linux")]
pub use cpu_capacity::{
    compute_cpu_capacity, compute_n_eff, count_cpus_in_list, num_logical_cpus,
    parse_cpus_allowed_list, AffinitySource, BindingConstraint, CpuCapacity, CpuCapacityProvenance,
    CpusetSource, QuotaSource,
};

// Re-export tick-delta feature types
#[cfg(target_os = "linux")]
pub use tick_delta::{
    clk_tck, collect_tick_snapshot, compute_tick_delta, parse_tick_snapshot, sample_tick_delta,
    BudgetConstraint, NEffPolicy, TickDeltaConfig, TickDeltaFeatures, TickDeltaProvenance,
    TickSnapshot,
};

// Re-export user-intent feature types
#[cfg(target_os = "linux")]
pub use user_intent::{
    collect_user_intent, collect_user_intent_batch, EditorFocusLookup, EditorFocusMatch,
    EditorFocusProbeStatus, EditorFocusProvider, IntentEvidence, IntentMetadata, IntentSignalType,
    PrivacyMode, ScoringMethod, UnavailableSignal, UserIntentConfig, UserIntentFeatures,
    UserIntentProvenance, USER_INTENT_SCHEMA_VERSION,
};
#[cfg(target_os = "linux")]
pub use user_intent::{collect_user_intent_with_provider, SystemX11FocusProvider};

// Re-export GPU detection types
#[cfg(target_os = "linux")]
pub use gpu::{
    collect_gpu_snapshot, gpu_usage_for_pid, is_nvidia_available, is_rocm_available,
    total_vram_mib_for_pid, GpuDetectionSource, GpuDevice, GpuDeviceHandle, GpuError,
    GpuProvenance, GpuQueryStatus, GpuSnapshot, GpuType, ProcessGpuEvidence, ProcessGpuUsage,
};

// Re-export lineage collector types
#[cfg(target_os = "linux")]
pub use lineage_collector::collect_lineage_for_pid;

// Re-export network resource collector types
#[cfg(target_os = "linux")]
pub use network_resource_collector::{
    collect_fd_ipc_resources, collect_fd_ipc_resources_with_diagnostics,
    collect_listener_resources, collect_listener_resources_from,
    collect_listener_resources_from_checked, collect_listener_resources_with_diagnostics,
    detect_listener_conflicts, FdIpcResources, ListenerResources,
};

// Re-export workspace resolver types
#[cfg(target_os = "linux")]
pub use workspace_resolver::resolve_workspace_for_pid;
pub use workspace_resolver::{find_repo_root, read_head_state};

// Re-export incremental scanning types
pub use incremental::{
    compute_identity_hash, DeltaKind, DeltaSummary, IncrementalConfig, IncrementalEngine,
    InventoryEntry, ProcessDelta,
};

// Re-export macOS collection types
#[cfg(target_os = "macos")]
pub use macos::{
    collect_environ, collect_lsof_info, detect_launchd_service, detect_sip_status, macos_scan,
    macos_scan_with_budget, read_bsd_info, read_process_snapshot,
    run_macos_scan_worker as run_deep_scan_worker, LaunchdService, MacBsdInfo, MacOsCapabilities,
    MacOsNetworkConnection, MacOsPsSnapshot, MacOsScanError, MacOsScanMetadata, MacOsScanOptions,
    MacOsScanRecord, MacOsScanResult, OpenFile, SipStatus,
};
