//! Pressure regimes: what kind of trouble the machine is in, from a pressure snapshot.
//!
//! The rules are the operator playbook's (system-performance-remediation), as data
//! with the playbook's numbers as defaults:
//!
//! * PSI `some` avg10 is the sluggishness metric: CPU warn 10 % / crit 30 %, IO 5 / 15,
//!   memory 5 / 20. Load average is read against CPU count (warn 1.5x, crit 2x).
//! * Load vs CPU pressure: high load with low CPU pressure means tasks are blocked
//!   (I/O, D-state), not competing for CPU; both high is CPU contention.
//! * Available RAM vs memory pressure: little available and stalling is real
//!   exhaustion (find the hog); plenty available and still stalling is cache/slab
//!   bloat (VM tuning; dropping caches only treats the symptom).
//! * Swap: pages moving in/out fast is thrashing; lots of swap used while RAM is
//!   plentiful is the "swap paradox" (latency on fault-back); swap nearly full means
//!   the next spike ends in an OOM kill.
//! * File handles near the limit, zombie build-up, many tasks in uninterruptible sleep.
//!
//! Classification is deterministic and stateless; [`RegimeTracker`] adds hysteresis
//! for repeated sampling (the daemon) so a regime neither flaps nor lingers.

use crate::collect::pressure::{MacosPressureLevel, PressureSnapshot, PressureWindow};
use serde::{Deserialize, Serialize};

/// How bad a regime is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Ok,
    Warn,
    Crit,
}

/// The kinds of trouble pt recognizes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegimeKind {
    CpuContention,
    IoBound,
    /// All non-idle tasks stalled on I/O together, independently of some-stall pressure.
    IoFullStall,
    MemoryExhaustion,
    /// All non-idle tasks stalled on memory together.
    MemoryFullStall,
    CacheBloat,
    SwapThrash,
    SwapParadox,
    SwapExhaustion,
    OomKills,
    FdExhaustion,
    ZombieLeak,
    DstateStorm,
}

/// A warn/crit threshold pair (crit > warn).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Band {
    pub warn: f64,
    pub crit: f64,
}

impl Band {
    fn severity(self, value: f64) -> Severity {
        if value >= self.crit {
            Severity::Crit
        } else if value >= self.warn {
            Severity::Warn
        } else {
            Severity::Ok
        }
    }

    /// 0 below warn, rising linearly to 1 at crit.
    fn scale(self, value: f64) -> f64 {
        if value < self.warn {
            0.0
        } else if self.crit <= self.warn {
            1.0
        } else {
            ((value - self.warn) / (self.crit - self.warn)).clamp(0.0, 1.0)
        }
    }
}

/// Thresholds (policy data). Defaults are the playbook's.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PressureThresholds {
    /// PSI `some` avg10, percent.
    pub cpu_psi: Band,
    pub io_psi: Band,
    pub memory_psi: Band,
    /// PSI `full`: all non-idle tasks stalled simultaneously, percent.
    /// These stricter thresholds apply independently of the some-stall bands.
    /// Host CPU full is undefined and deliberately has no threshold.
    pub io_full_psi: Band,
    pub memory_full_psi: Band,
    /// 1-minute load average / CPU count.
    pub load_ratio: Band,
    /// Below this CPU stall (percent) high load is not CPU contention.
    pub cpu_psi_quiet: f64,
    /// Fraction of RAM in use (not available): real exhaustion above this.
    pub memory_used_exhausted: f64,
    /// Fraction of RAM in use below which stalling points at caches, not processes.
    pub memory_used_plentiful: f64,
    /// Swapped pages per second (in + out).
    pub swap_pages_per_s: Band,
    /// Swap in use as a fraction of swap configured.
    pub swap_used: Band,
    /// Swap in use (bytes) above which the paradox is worth reporting.
    pub swap_paradox_min_bytes: u64,
    /// File handles allocated / max.
    pub file_handles: Band,
    pub zombies: Band,
    /// Tasks in uninterruptible sleep per CPU.
    pub dstate_per_cpu: Band,
}

impl Default for PressureThresholds {
    fn default() -> Self {
        Self {
            cpu_psi: Band {
                warn: 10.0,
                crit: 30.0,
            },
            io_psi: Band {
                warn: 5.0,
                crit: 15.0,
            },
            memory_psi: Band {
                warn: 5.0,
                crit: 20.0,
            },
            // Losing all useful work for 1%/5% of the interval deserves a
            // warning/critical review even below the some-stall thresholds.
            io_full_psi: Band {
                warn: 1.0,
                crit: 5.0,
            },
            memory_full_psi: Band {
                warn: 1.0,
                crit: 5.0,
            },
            load_ratio: Band {
                warn: 1.5,
                crit: 2.0,
            },
            cpu_psi_quiet: 10.0,
            memory_used_exhausted: 0.90,
            memory_used_plentiful: 0.80,
            swap_pages_per_s: Band {
                warn: 1_000.0,
                crit: 10_000.0,
            },
            swap_used: Band {
                warn: 0.80,
                crit: 0.95,
            },
            swap_paradox_min_bytes: 1 << 30,
            file_handles: Band {
                warn: 0.80,
                crit: 0.95,
            },
            zombies: Band {
                warn: 20.0,
                crit: 200.0,
            },
            dstate_per_cpu: Band {
                warn: 0.5,
                crit: 2.0,
            },
        }
    }
}

/// Process-state counts from a scan (optional input).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessCensus {
    pub zombies: u32,
    pub dstate: u32,
}

/// One recognized regime.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Regime {
    pub kind: RegimeKind,
    pub severity: Severity,
    /// The 1-minute average agrees (PSI regimes), i.e. not a momentary spike.
    pub sustained: bool,
    /// Plain-language diagnosis with the numbers that support it.
    pub explanation: String,
}

/// Per-resource severity in [0, 1] (0 = healthy, 1 = at or past crit), the input to
/// pressure-conditioned decisions.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct ResourceSeverity {
    pub cpu: f64,
    pub memory: f64,
    pub io: f64,
    pub fd: f64,
}

/// The diagnosis of one snapshot.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PressureAssessment {
    pub worst: Severity,
    pub regimes: Vec<Regime>,
    pub severity: ResourceSeverity,
    /// Figures the regimes were read from (absent when the source was unavailable).
    pub load_ratio: Option<f64>,
    pub cpu_some: Option<f64>,
    pub memory_some: Option<f64>,
    pub io_some: Option<f64>,
    pub memory_used_fraction: Option<f64>,
}

const GIB: f64 = (1u64 << 30) as f64;

fn valid_window_interval(window: &PressureWindow) -> bool {
    window.seconds.is_finite() && window.seconds > 0.0
}

/// Read the same validated PSI value for classification and episode tracking.
/// A missing or invalid supplied fraction is unknown, not a quiet sample or
/// permission to replace the selected interval with a different rolling average.
fn psi_stall_percent(
    resource: Option<crate::collect::pressure::PsiResource>,
    window: Option<&PressureWindow>,
    window_some: Option<f64>,
) -> Option<f64> {
    let some = resource?.some?;
    if !some.is_valid() {
        return None;
    }
    match window {
        Some(window) if valid_window_interval(window) => window_some
            .filter(|fraction| fraction.is_finite() && (0.0..=1.0).contains(fraction))
            .map(|fraction| fraction * 100.0),
        Some(_) => None,
        None => Some(some.avg10),
    }
}

/// Full stalls require their own sensor. A missing or reset exact full counter
/// cannot be replaced with `some` or a rolling average when a window is selected.
/// Kernel semantics: <https://docs.kernel.org/accounting/psi.html>.
fn psi_full_stall_percent(
    resource: Option<crate::collect::pressure::PsiResource>,
    window: Option<&PressureWindow>,
    window_full: Option<f64>,
) -> Option<f64> {
    let full = resource?.full?;
    if !full.is_valid() {
        return None;
    }
    match window {
        Some(window) if valid_window_interval(window) => window_full
            .filter(|fraction| fraction.is_finite() && (0.0..=1.0).contains(fraction))
            .map(|fraction| fraction * 100.0),
        Some(_) => None,
        None => Some(full.avg10),
    }
}

/// PSI `some` stall percent for a resource: the exact window fraction when there is a
/// window, else avg10; and whether avg60 is past the warn line too.
fn stall(
    resource: Option<crate::collect::pressure::PsiResource>,
    window: Option<&PressureWindow>,
    window_some: Option<f64>,
    band: Band,
) -> Option<(f64, bool)> {
    let now = psi_stall_percent(resource, window, window_some)?;
    Some((now, resource?.some?.avg60 >= band.warn))
}

fn swap_rate(window: Option<&PressureWindow>) -> Option<f64> {
    let window = window.filter(|window| valid_window_interval(window))?;
    let (input, output) = (window.swap_in_per_s?, window.swap_out_per_s?);
    let total = input + output;
    (input.is_finite() && input >= 0.0 && output.is_finite() && output >= 0.0 && total.is_finite())
        .then_some(total)
}

fn push(
    regimes: &mut Vec<Regime>,
    kind: RegimeKind,
    severity: Severity,
    sustained: bool,
    explanation: String,
) {
    if severity > Severity::Ok {
        regimes.push(Regime {
            kind,
            severity,
            sustained,
            explanation,
        });
    }
}

/// Classify one snapshot (optionally with the window ending at it and a census).
pub fn assess(
    snapshot: &PressureSnapshot,
    window: Option<&PressureWindow>,
    census: Option<&ProcessCensus>,
    t: &PressureThresholds,
) -> PressureAssessment {
    let mut regimes = Vec::new();
    let mut severity = ResourceSeverity::default();
    let load_ratio = snapshot.load_ratio();

    // CPU: stall with load as corroboration; high load alone is not contention.
    let cpu = stall(
        snapshot.cpu,
        window,
        window.and_then(|w| w.cpu?.some),
        t.cpu_psi,
    );
    if let Some((cpu_some, sustained)) = cpu {
        let level = t.cpu_psi.severity(cpu_some);
        severity.cpu = t.cpu_psi.scale(cpu_some);
        let load_text =
            load_ratio.map_or(String::new(), |r| format!("; load {r:.1}x the CPU count"));
        push(
            &mut regimes,
            RegimeKind::CpuContention,
            level,
            sustained,
            format!(
                "CPU contention: some task waited for a CPU {cpu_some:.0}% of the time{load_text}"
            ),
        );
    } else if let Some(ratio) =
        load_ratio.filter(|_| snapshot.cpu.and_then(|resource| resource.some).is_none())
    {
        // Absent current PSI permits a separate, explicitly labeled load-only
        // diagnosis, including on hosts that never provide PSI. When PSI is
        // present, malformed lines or unavailable window fractions stay unknown.
        // Callers bind active episodes to their original evidence sources.
        let level = t.load_ratio.severity(ratio);
        severity.cpu = t.load_ratio.scale(ratio);
        push(
            &mut regimes,
            RegimeKind::CpuContention,
            level,
            false,
            format!("Load {ratio:.1}x the CPU count (no CPU pressure data to confirm contention)"),
        );
    }

    // IO, including "high load but CPU quiet" (blocked tasks, not CPU demand).
    let io = stall(
        snapshot.io,
        window,
        window.and_then(|w| w.io?.some),
        t.io_psi,
    );
    let cpu_quiet = cpu.is_some_and(|(c, _)| c < t.cpu_psi_quiet);
    let high_load = load_ratio.is_some_and(|r| r >= t.load_ratio.warn);
    if let Some((io_some, sustained)) = io {
        let level = t.io_psi.severity(io_some);
        severity.io = t.io_psi.scale(io_some);
        let why = if high_load && cpu_quiet {
            format!(
                " (load {:.1}x the CPU count while CPU stall is low: tasks are waiting on I/O, not CPU)",
                load_ratio.unwrap_or_default()
            )
        } else {
            String::new()
        };
        push(
            &mut regimes,
            RegimeKind::IoBound,
            level,
            sustained,
            format!("I/O pressure: some task waited on I/O {io_some:.0}% of the time{why}"),
        );
    }

    // Full stalls are independent episodes. Otherwise losing the full sensor
    // could incorrectly clear a full-stall incident using a quiet some reading.
    if let Some(io_full) =
        psi_full_stall_percent(snapshot.io, window, window.and_then(|w| w.io?.full))
    {
        severity.io = severity.io.max(t.io_full_psi.scale(io_full));
        push(
            &mut regimes,
            RegimeKind::IoFullStall,
            t.io_full_psi.severity(io_full),
            snapshot.io.and_then(|r| r.full).is_some_and(|line| {
                line.avg60 >= t.io_full_psi.warn
            }),
            format!(
                "I/O full stall: all non-idle tasks waited on I/O together {io_full:.1}% of the time; no useful work could progress during those intervals"
            ),
        );
    }

    // Memory: stall, read against how much RAM is actually available.
    let mem_used = snapshot.meminfo.and_then(|m| m.used_fraction());
    let memory = stall(
        snapshot.memory,
        window,
        window.and_then(|w| w.memory?.some),
        t.memory_psi,
    );
    if let Some((mem_some, sustained)) = memory {
        let level = t.memory_psi.severity(mem_some);
        severity.memory = t.memory_psi.scale(mem_some);
        let meminfo = snapshot.meminfo.unwrap_or_default();
        let gib = |b: Option<u64>| b.map_or(0.0, |v| v as f64 / GIB);
        let (kind, explanation) = match mem_used {
            Some(used) if used >= t.memory_used_exhausted => (
                RegimeKind::MemoryExhaustion,
                format!(
                    "Memory exhaustion: tasks stalled on memory {mem_some:.0}% of the time with only {:.0}% of RAM available; find the largest consumers",
                    (1.0 - used) * 100.0
                ),
            ),
            Some(used) if used < t.memory_used_plentiful => (
                RegimeKind::CacheBloat,
                format!(
                    "Cache bloat: tasks stalled on memory {mem_some:.0}% of the time although {:.0}% of RAM is available (page cache {:.1} GiB, slab {:.1} GiB): reclaim is stalling on caches. Fix VM tuning (vm.vfs_cache_pressure, vm.min_free_kbytes); dropping caches only treats the symptom",
                    (1.0 - used) * 100.0,
                    gib(meminfo.cached),
                    gib(meminfo.slab)
                ),
            ),
            _ => (
                RegimeKind::MemoryExhaustion,
                format!(
                    "Memory pressure: tasks stalled on memory {mem_some:.0}% of the time{}",
                    mem_used.map_or(String::new(), |u| format!(
                        " with {:.0}% of RAM available",
                        (1.0 - u) * 100.0
                    ))
                ),
            ),
        };
        push(&mut regimes, kind, level, sustained, explanation);
    } else if let Some(native) = snapshot
        .meminfo
        .and_then(|memory| memory.macos_pressure)
        .filter(|_| snapshot.memory.and_then(|resource| resource.some).is_none())
    {
        // Darwin reports a qualitative kernel pressure state. Do not invent a
        // PSI percentage or derive "available" RAM from inactive/cache pages.
        let (level, resource_severity, label) = match native {
            MacosPressureLevel::Normal => (Severity::Ok, 0.0, "normal"),
            MacosPressureLevel::Warning => (Severity::Warn, 0.5, "warning"),
            MacosPressureLevel::Critical => (Severity::Crit, 1.0, "critical"),
        };
        severity.memory = resource_severity;
        push(
            &mut regimes,
            RegimeKind::MemoryExhaustion,
            level,
            false,
            format!(
                "macOS kernel reports {label} memory pressure (kern.memorystatus_vm_pressure_level); available RAM and PSI stall percentages are unavailable"
            ),
        );
    }

    if let Some(memory_full) =
        psi_full_stall_percent(snapshot.memory, window, window.and_then(|w| w.memory?.full))
    {
        severity.memory = severity.memory.max(t.memory_full_psi.scale(memory_full));
        push(
            &mut regimes,
            RegimeKind::MemoryFullStall,
            t.memory_full_psi.severity(memory_full),
            snapshot.memory.and_then(|r| r.full).is_some_and(|line| {
                line.avg60 >= t.memory_full_psi.warn
            }),
            format!(
                "Memory full stall: all non-idle tasks waited on memory together {memory_full:.1}% of the time; reclaim or allocation stalls stopped useful work"
            ),
        );
    }

    // Kernel OOM kills during the window are memory crit whatever the averages say.
    if let Some(kills) = window
        .filter(|window| valid_window_interval(window))
        .and_then(|window| window.oom_kills)
        .filter(|kills| *kills > 0)
    {
        severity.memory = 1.0;
        push(
            &mut regimes,
            RegimeKind::OomKills,
            Severity::Crit,
            true,
            format!("The kernel OOM killer fired {kills} time(s) during the sample window"),
        );
    }

    // Swap.
    if let Some(rate) = swap_rate(window) {
        push(
            &mut regimes,
            RegimeKind::SwapThrash,
            t.swap_pages_per_s.severity(rate),
            true,
            format!("Swap thrashing: {rate:.0} pages/s moving between RAM and swap"),
        );
    }
    if let Some(meminfo) = snapshot.meminfo {
        if let (Some(swap_used), Some(swap_total)) = (meminfo.swap_used(), meminfo.swap_total) {
            if swap_total > 0 {
                let fraction = swap_used as f64 / swap_total as f64;
                push(
                    &mut regimes,
                    RegimeKind::SwapExhaustion,
                    t.swap_used.severity(fraction),
                    true,
                    format!(
                        "Swap {:.0}% full ({:.1} of {:.1} GiB): the next memory spike ends in an OOM kill",
                        fraction * 100.0,
                        swap_used as f64 / GIB,
                        swap_total as f64 / GIB
                    ),
                );
            }
            if let Some(available) = meminfo.available {
                if swap_used >= t.swap_paradox_min_bytes
                    && available >= swap_used.saturating_mul(2)
                    && mem_used.is_some_and(|u| u < t.memory_used_plentiful)
                {
                    push(
                        &mut regimes,
                        RegimeKind::SwapParadox,
                        Severity::Warn,
                        true,
                        format!(
                            "Swap paradox: {:.1} GiB in swap while {:.1} GiB of RAM is available; swapped-out pages fault back slowly (swapoff -a && swapon -a moves them back)",
                            swap_used as f64 / GIB,
                            available as f64 / GIB
                        ),
                    );
                }
            }
        }
    }

    // File handles.
    if let Some(fraction) = snapshot.file_handles.and_then(|f| f.used_fraction()) {
        severity.fd = t.file_handles.scale(fraction);
        push(
            &mut regimes,
            RegimeKind::FdExhaustion,
            t.file_handles.severity(fraction),
            true,
            format!("File handles {:.0}% of the system limit", fraction * 100.0),
        );
    }

    // Census.
    if let Some(census) = census {
        push(
            &mut regimes,
            RegimeKind::ZombieLeak,
            t.zombies.severity(f64::from(census.zombies)),
            true,
            format!(
                "{} zombie processes: their parents are not reaping them",
                census.zombies
            ),
        );
        if snapshot.cpus > 0 {
            let per_cpu = f64::from(census.dstate) / f64::from(snapshot.cpus);
            push(
                &mut regimes,
                RegimeKind::DstateStorm,
                t.dstate_per_cpu.severity(per_cpu),
                true,
                format!(
                    "{} tasks in uninterruptible sleep (D state): stuck in the kernel, usually on storage or a hung mount",
                    census.dstate
                ),
            );
        }
    }

    regimes.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.kind.cmp(&b.kind)));
    PressureAssessment {
        worst: regimes.first().map_or(Severity::Ok, |r| r.severity),
        regimes,
        severity,
        load_ratio,
        cpu_some: cpu.map(|(v, _)| v),
        memory_some: memory.map(|(v, _)| v),
        io_some: io.map(|(v, _)| v),
        memory_used_fraction: mem_used,
    }
}

/// Whether a PSI average is usable evidence, including a genuine observed zero.
pub fn psi_evidence_available(resource: Option<crate::collect::pressure::PsiResource>) -> bool {
    psi_stall_percent(resource, None, None).is_some()
}

/// A missing source cannot establish that a previously observed regime cleared.
/// CPU callers retain which sources supported their pending or active episode.
pub fn regime_evidence_available(
    kind: RegimeKind,
    snapshot: &PressureSnapshot,
    window: Option<&PressureWindow>,
    census: Option<&ProcessCensus>,
    cpu_psi_required: bool,
    cpu_load_required: bool,
) -> bool {
    let memory = snapshot.meminfo.is_some_and(|memory| {
        memory
            .total
            .zip(memory.available)
            .is_some_and(|(total, available)| total > 0 && available <= total)
    });
    let swap = snapshot.meminfo.is_some_and(|memory| {
        memory
            .swap_total
            .zip(memory.swap_free)
            .is_some_and(|(total, free)| free <= total)
    });
    match kind {
        RegimeKind::CpuContention => {
            let psi =
                psi_stall_percent(snapshot.cpu, window, window.and_then(|w| w.cpu?.some)).is_some();
            let load = snapshot
                .load_ratio()
                .is_some_and(|ratio| ratio.is_finite() && ratio >= 0.0);
            (psi || (snapshot.cpu.and_then(|resource| resource.some).is_none() && load))
                && (!cpu_psi_required || psi)
                && (!cpu_load_required || load)
        }
        RegimeKind::IoBound => {
            psi_stall_percent(snapshot.io, window, window.and_then(|w| w.io?.some)).is_some()
        }
        RegimeKind::IoFullStall => {
            psi_full_stall_percent(snapshot.io, window, window.and_then(|w| w.io?.full)).is_some()
        }
        RegimeKind::MemoryFullStall => {
            psi_full_stall_percent(snapshot.memory, window, window.and_then(|w| w.memory?.full))
                .is_some()
        }
        RegimeKind::MemoryExhaustion => {
            // PSI proves memory stalls even when available-RAM accounting is
            // absent. The latter refines the diagnosis into cache bloat; it is
            // not a prerequisite for observing generic memory pressure.
            psi_stall_percent(snapshot.memory, window, window.and_then(|w| w.memory?.some))
                .is_some()
                || (snapshot.memory.and_then(|resource| resource.some).is_none()
                    && snapshot
                        .meminfo
                        .is_some_and(|memory| memory.macos_pressure.is_some()))
        }
        RegimeKind::CacheBloat => {
            psi_stall_percent(snapshot.memory, window, window.and_then(|w| w.memory?.some))
                .is_some()
                && memory
        }
        RegimeKind::SwapThrash => swap_rate(window).is_some(),
        RegimeKind::SwapParadox => memory && swap,
        RegimeKind::SwapExhaustion => swap,
        RegimeKind::OomKills => window
            .filter(|window| valid_window_interval(window))
            .and_then(|window| window.oom_kills)
            .is_some(),
        RegimeKind::FdExhaustion => snapshot
            .file_handles
            .and_then(|handles| handles.used_fraction())
            .is_some_and(|fraction| fraction.is_finite()),
        RegimeKind::ZombieLeak => census.is_some(),
        RegimeKind::DstateStorm => census.is_some() && snapshot.cpus > 0,
    }
}

/// Hysteresis for repeated assessments: a regime is reported only after it was seen in
/// `enter_after` consecutive samples, and stays until it was absent for `exit_after`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegimeTracker {
    enter_after: u32,
    exit_after: u32,
    state: std::collections::BTreeMap<RegimeKind, TrackedRegime>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
struct TrackedRegime {
    /// Consecutive samples it was seen in / missing from.
    seen: u32,
    missed: u32,
    severity: Severity,
    active: bool,
}

impl RegimeTracker {
    pub fn new(enter_after: u32, exit_after: u32) -> Self {
        Self {
            enter_after: enter_after.max(1),
            exit_after: exit_after.max(1),
            state: std::collections::BTreeMap::new(),
        }
    }

    /// Feed one assessment; returns the regimes currently active after hysteresis,
    /// each at the severity of its latest sighting.
    pub fn update(&mut self, assessment: &PressureAssessment) -> Vec<(RegimeKind, Severity)> {
        self.update_observed(Some(assessment), |_| true)
    }

    /// Update only regimes whose required evidence was observed. Unavailable
    /// readings interrupt both confirmation streaks without clearing an active
    /// regime: losing a sensor is not evidence of recovery. `None` interrupts
    /// every regime, for example when an entire sample could not be collected.
    pub fn update_observed(
        &mut self,
        assessment: Option<&PressureAssessment>,
        is_observed: impl Fn(RegimeKind) -> bool,
    ) -> Vec<(RegimeKind, Severity)> {
        for (kind, tracked) in self.state.iter_mut() {
            let Some(assessment) = assessment.filter(|_| is_observed(*kind)) else {
                tracked.seen = 0;
                tracked.missed = 0;
                continue;
            };
            match assessment.regimes.iter().find(|r| r.kind == *kind) {
                Some(regime) => {
                    tracked.seen = tracked.seen.saturating_add(1);
                    tracked.missed = 0;
                    tracked.severity = regime.severity;
                }
                None => {
                    tracked.missed = tracked.missed.saturating_add(1);
                    tracked.seen = 0;
                }
            }
        }
        for regime in assessment.into_iter().flat_map(|a| &a.regimes) {
            if !is_observed(regime.kind) {
                continue;
            }
            self.state.entry(regime.kind).or_insert(TrackedRegime {
                seen: 1,
                missed: 0,
                severity: regime.severity,
                active: false,
            });
        }
        let (enter_after, exit_after) = (self.enter_after, self.exit_after);
        let mut active = Vec::new();
        self.state.retain(|kind, tracked| {
            if tracked.seen >= enter_after {
                tracked.active = true;
            }
            if tracked.missed >= exit_after {
                // Gone long enough (or never entered and gone): forget it.
                return false;
            }
            if tracked.active {
                active.push((*kind, tracked.severity));
            }
            // A regime seen once and then missing never entered: drop it.
            tracked.active || tracked.missed == 0
        });
        active
    }
}

/// Available disk space usable by this caller. Integer percentages keep
/// boundary decisions exact even on very large filesystems.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DiskPressureConfig {
    pub enabled: bool,
    pub warn_available_percent: u8,
    pub crit_available_percent: u8,
}

impl Default for DiskPressureConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            warn_available_percent: 10,
            crit_available_percent: 5,
        }
    }
}

impl DiskPressureConfig {
    pub fn valid(self) -> bool {
        self.crit_available_percent > 0
            && self.crit_available_percent < self.warn_available_percent
            && self.warn_available_percent < 100
    }

    fn classify(self, mount: &crate::collect::disk::DiskMountObservation) -> Option<Severity> {
        if !self.valid() || mount.validate_capacity().is_err() {
            return None;
        }
        let available = u128::from(mount.available_bytes?) * 100;
        let total = u128::from(mount.total_bytes?);
        Some(
            if available <= total * u128::from(self.crit_available_percent) {
                Severity::Crit
            } else if available <= total * u128::from(self.warn_available_percent) {
                Severity::Warn
            } else {
                Severity::Ok
            },
        )
    }
}

/// A capacity alarm requests investigation of one filesystem. It is never
/// evidence of abandonment or authorization to change files or signal a process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskPressure {
    pub mount: crate::collect::disk::DiskMountObservation,
    pub severity: Severity,
    pub target_available_bytes: u64,
    /// Retained episodes are not current evidence after a restart or missed read.
    #[serde(default, skip_deserializing)]
    pub evidence_current: bool,
}

impl DiskPressure {
    pub fn recovery_goal(&self) -> Option<String> {
        if !self.evidence_current
            || self.severity == Severity::Ok
            || self.mount.validate_capacity().is_err()
            || !std::path::Path::new(&self.mount.mount_point).is_absolute()
        {
            return None;
        }
        let bytes = self
            .target_available_bytes
            .checked_sub(self.mount.available_bytes?)?;
        // Goal amounts use f64. Refuse inexact targets; paths are JSON-quoted
        // for the goal parser and passed as one argv value, never to a shell.
        if bytes == 0 || bytes >= 1u64 << 53 {
            return None;
        }
        Some(format!(
            "free-disk {bytes}B on {}",
            serde_json::json!(self.mount.mount_point)
        ))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiskPressureTransition {
    pub change: String,
    pub pressure: DiskPressure,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DiskPressureReport {
    pub active: Vec<DiskPressure>,
    pub transitions: Vec<DiskPressureTransition>,
    pub complete: bool,
    pub unavailable: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct DiskPressureEpisode {
    active: Option<DiskPressure>,
    announced: Option<Severity>,
    #[serde(skip)]
    pending_severity: Option<Severity>,
    #[serde(skip)]
    confirmation_ticks: u32,
    #[serde(skip)]
    recovery_ticks: u32,
}

/// Independent bounded episodes for each boot/namespace/mount binding. Missing
/// mounts interrupt confirmation and cannot establish recovery.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DiskPressureTracker {
    episodes: std::collections::BTreeMap<String, DiskPressureEpisode>,
    #[serde(skip)]
    settings: Option<(DiskPressureConfig, u32, u32)>,
    #[serde(skip)]
    last_observed_at: Option<std::time::Instant>,
}

impl DiskPressureTracker {
    pub fn interrupt_observations(&mut self) {
        // Interrupt confirmation, not the timestamp high-water mark. A failed
        // read must not make an older or replayed observation fresh again.
        self.episodes.retain(|_, episode| episode.active.is_some());
        for episode in self.episodes.values_mut() {
            episode.confirmation_ticks = 0;
            episode.recovery_ticks = 0;
            episode.pending_severity = None;
            if let Some(active) = &mut episode.active {
                active.evidence_current = false;
            }
        }
    }

    pub fn observe(
        &mut self,
        snapshot: Option<&crate::collect::disk::DiskCapacitySnapshot>,
        observed_at: Option<std::time::Instant>,
        config: DiskPressureConfig,
        enter_after: u32,
        exit_after: u32,
    ) -> DiskPressureReport {
        const MAX_MOUNTS: usize = 128;
        let settings = (config, enter_after.max(1), exit_after.max(1));
        if self.settings != Some(settings) {
            self.interrupt_observations();
            self.settings = Some(settings);
        }
        let mut report = DiskPressureReport::default();
        let current = snapshot
            .zip(observed_at)
            .filter(|(_, at)| self.last_observed_at.is_none_or(|previous| *at > previous));
        if !config.enabled || !config.valid() || current.is_none() {
            self.interrupt_observations();
            if config.enabled {
                report.unavailable.push(if config.valid() {
                    "fresh disk capacity observation unavailable".into()
                } else {
                    "invalid disk pressure thresholds".into()
                });
            }
        } else if let Some((snapshot, at)) = current {
            self.last_observed_at = Some(at);
            report.complete = snapshot.complete;
            report
                .unavailable
                .extend(snapshot.diagnostics.iter().take(32).cloned());
            let mut observed = std::collections::BTreeSet::new();
            let mut duplicate = std::collections::BTreeSet::new();
            for mount in snapshot.mounts.iter().take(MAX_MOUNTS) {
                let key = mount.identity.key();
                if !observed.insert(key.clone()) {
                    duplicate.insert(key);
                }
            }
            // Unconfirmed observations have no active alarm to preserve. Drop
            // vanished mounts before admitting new identities so mount churn
            // cannot consume every slot with abandoned confirmation attempts.
            self.episodes
                .retain(|key, episode| episode.active.is_some() || observed.contains(key));
            observed.clear();
            let mut active_history_full = false;
            for mount in snapshot.mounts.iter().take(MAX_MOUNTS) {
                let key = mount.identity.key();
                let Some(severity) = config.classify(mount).filter(|_| !duplicate.contains(&key))
                else {
                    report.complete = false;
                    continue;
                };
                if !self.episodes.contains_key(&key) && severity == Severity::Ok {
                    continue;
                }
                if !self.episodes.contains_key(&key) && self.episodes.len() >= MAX_MOUNTS {
                    report.complete = false;
                    active_history_full = true;
                    continue;
                }
                observed.insert(key.clone());
                let episode = self.episodes.entry(key.clone()).or_default();
                if severity == Severity::Ok {
                    episode.confirmation_ticks = 0;
                    episode.pending_severity = None;
                    episode.recovery_ticks = episode.recovery_ticks.saturating_add(1);
                    if let Some(active) = &mut episode.active {
                        active.evidence_current = false;
                        if episode.recovery_ticks >= settings.2 {
                            let mut recovered = active.clone();
                            recovered.mount = mount.clone();
                            recovered.severity = Severity::Ok;
                            recovered.evidence_current = true;
                            report.transitions.push(DiskPressureTransition {
                                change: "recovered".into(),
                                pressure: recovered,
                            });
                            self.episodes.remove(&key);
                        }
                    } else {
                        self.episodes.remove(&key);
                    }
                    continue;
                }
                episode.recovery_ticks = 0;
                if episode.pending_severity != Some(severity) {
                    episode.pending_severity = Some(severity);
                    episode.confirmation_ticks = 0;
                }
                episode.confirmation_ticks = episode.confirmation_ticks.saturating_add(1);
                let target = (u128::from(mount.total_bytes.unwrap())
                    * u128::from(config.warn_available_percent)
                    / 100
                    + 1) as u64;
                let confirmed = episode.confirmation_ticks >= settings.1;
                if confirmed
                    && episode
                        .active
                        .as_ref()
                        .is_none_or(|active| active.severity != severity)
                {
                    let pressure = DiskPressure {
                        mount: mount.clone(),
                        severity,
                        target_available_bytes: target,
                        evidence_current: true,
                    };
                    let change = if episode.active.is_none() {
                        "entered"
                    } else {
                        "changed"
                    };
                    report.transitions.push(DiskPressureTransition {
                        change: change.into(),
                        pressure: pressure.clone(),
                    });
                    episode.active = Some(pressure);
                } else if let Some(active) = &mut episode.active {
                    active.mount = mount.clone();
                    active.target_available_bytes = target;
                    active.evidence_current = confirmed && severity == active.severity;
                }
            }
            for (key, episode) in &mut self.episodes {
                if !observed.contains(key) {
                    episode.confirmation_ticks = 0;
                    episode.recovery_ticks = 0;
                    episode.pending_severity = None;
                    if let Some(active) = &mut episode.active {
                        active.evidence_current = false;
                    }
                    report.complete = false;
                }
            }
            self.episodes
                .retain(|key, episode| episode.active.is_some() || observed.contains(key));
            if active_history_full {
                report.unavailable.push("disk pressure episode capacity reached; retained mount history prevents tracking another mount".into());
            }
            if snapshot.mounts.len() > MAX_MOUNTS || !report.complete {
                report.unavailable.push(
                    "disk capacity coverage incomplete; unobserved mounts have not recovered"
                        .into(),
                );
            }
        }
        report.active = self
            .episodes
            .values()
            .filter_map(|episode| episode.active.clone())
            .collect();
        report
    }

    pub fn pending(&self) -> Vec<DiskPressure> {
        let mut pending: Vec<_> = self
            .episodes
            .values()
            .filter_map(|episode| {
                let active = episode.active.as_ref()?;
                (active.recovery_goal().is_some()
                    && episode
                        .announced
                        .is_none_or(|severity| severity < active.severity))
                .then(|| active.clone())
            })
            .collect();
        pending.sort_by(|left, right| {
            right
                .severity
                .cmp(&left.severity)
                .then_with(|| left.mount.identity.key().cmp(&right.mount.identity.key()))
        });
        pending
    }

    /// Only successful review publication acknowledges delivery. A failed or
    /// deferred planner leaves this filesystem's episode pending.
    pub fn acknowledge(&mut self, pressure: &DiskPressure) {
        if let Some(episode) = self.episodes.get_mut(&pressure.mount.identity.key()) {
            if episode.active.as_ref() == Some(pressure) && pressure.recovery_goal().is_some() {
                episode.announced = Some(
                    episode
                        .announced
                        .unwrap_or(Severity::Ok)
                        .max(pressure.severity),
                );
            }
        }
    }
}

#[cfg(test)]
mod disk_pressure_tests {
    use super::*;
    use crate::collect::disk::{DiskCapacitySnapshot, DiskMountIdentity, DiskMountObservation};
    use std::time::{Duration, Instant};

    fn mount(id: u64, available: u64) -> DiskMountObservation {
        DiskMountObservation {
            identity: DiskMountIdentity {
                boot_id: "disk-pressure-test-boot".into(),
                mount_namespace_device: 4,
                mount_namespace_inode: 5,
                mount_id: id,
                device_major: 8,
                device_minor: id as u32,
                filesystem_type: "ext4".into(),
                mount_root_sha256: "a".repeat(64),
                mount_source_sha256: "b".repeat(64),
                mount_options_sha256: "c".repeat(64),
            },
            mount_point: format!("/disk/{id}"),
            total_bytes: Some(1000),
            free_bytes: Some(900),
            available_bytes: Some(available),
            ..Default::default()
        }
    }

    fn observe(
        tracker: &mut DiskPressureTracker,
        started: Instant,
        tick: u64,
        mounts: Vec<DiskMountObservation>,
    ) -> DiskPressureReport {
        tracker.observe(
            Some(&DiskCapacitySnapshot {
                mounts,
                complete: true,
                ..Default::default()
            }),
            Some(started + Duration::from_secs(tick)),
            DiskPressureConfig::default(),
            2,
            2,
        )
    }

    #[test]
    fn disk_pressure_uses_available_bytes_with_exact_threshold_boundaries() {
        let config = DiskPressureConfig::default();
        for (available, severity) in [
            (0, Severity::Crit),
            (50, Severity::Crit),
            (51, Severity::Warn),
            (100, Severity::Warn),
            (101, Severity::Ok),
        ] {
            assert_eq!(config.classify(&mount(1, available)), Some(severity));
        }
        let mut invalid = mount(1, 0);
        invalid.available_bytes = None;
        assert_eq!(config.classify(&invalid), None);
        invalid.available_bytes = Some(1001);
        assert_eq!(config.classify(&invalid), None);
        invalid.available_bytes = Some(0);
        invalid.error = Some("unreadable".into());
        assert_eq!(config.classify(&invalid), None);
        assert_eq!(
            DiskPressureConfig {
                crit_available_percent: 11,
                ..config
            }
            .classify(&mount(1, 0)),
            None
        );

        let mut huge = mount(1, 0);
        huge.total_bytes = Some(u64::MAX);
        huge.free_bytes = Some(u64::MAX);
        huge.available_bytes = Some(u64::MAX / 20);
        assert_eq!(config.classify(&huge), Some(Severity::Crit));
        huge.available_bytes = Some(u64::MAX / 20 + 1);
        assert_eq!(config.classify(&huge), Some(Severity::Warn));
    }

    #[test]
    fn disk_pressure_scopes_delivery_and_recovery_to_each_mount() {
        let started = Instant::now();
        let mut tracker = DiskPressureTracker::default();
        assert!(
            observe(&mut tracker, started, 1, vec![mount(1, 90), mount(2, 40)])
                .active
                .is_empty()
        );
        let report = observe(&mut tracker, started, 2, vec![mount(1, 90), mount(2, 40)]);
        assert_eq!(report.transitions.len(), 2);
        let pending = tracker.pending();
        assert_eq!(pending.len(), 2);
        assert_eq!(pending[0].mount.identity.mount_id, 2);
        tracker.acknowledge(&pending[0]);
        assert_eq!(tracker.pending().len(), 1);

        // Both the pending review and the delivered episode survive restart,
        // but neither can advertise a fresh diagnosis from serialized evidence.
        let json = serde_json::to_string(&tracker).unwrap();
        let mut tracker: DiskPressureTracker = serde_json::from_str(&json).unwrap();
        assert!(tracker.pending().is_empty());
        observe(&mut tracker, started, 3, vec![mount(1, 90), mount(2, 40)]);
        assert!(tracker.pending().is_empty());
        observe(&mut tracker, started, 4, vec![mount(1, 90), mount(2, 40)]);
        assert_eq!(tracker.pending().len(), 1);
        assert_eq!(tracker.pending()[0].mount.identity.mount_id, 1);

        // An absent mount did not recover. Only two observed healthy samples
        // close the other mount, and its reserved/free blocks are irrelevant.
        let first = observe(&mut tracker, started, 5, vec![mount(1, 200)]);
        assert!(first.transitions.is_empty());
        assert!(tracker.pending().is_empty());
        let second = observe(&mut tracker, started, 6, vec![mount(1, 200)]);
        assert_eq!(second.transitions.len(), 1);
        assert_eq!(second.transitions[0].change, "recovered");
        assert_eq!(second.transitions[0].pressure.mount.identity.mount_id, 1);
        assert_eq!(second.active.len(), 1);
        assert_eq!(second.active[0].mount.identity.mount_id, 2);
        assert!(!second.active[0].evidence_current);
        assert!(!second.complete);
    }

    #[test]
    fn disk_pressure_unknown_duplicate_and_lower_severity_break_confirmation() {
        let started = Instant::now();
        let mut tracker = DiskPressureTracker::default();
        observe(&mut tracker, started, 1, vec![mount(1, 40)]);
        observe(&mut tracker, started, 2, vec![mount(1, 40)]);
        assert_eq!(tracker.pending()[0].severity, Severity::Crit);
        observe(&mut tracker, started, 3, vec![mount(1, 90)]);
        assert!(
            tracker.pending().is_empty(),
            "a warning cannot advertise stale critical evidence"
        );
        observe(&mut tracker, started, 4, vec![mount(1, 90)]);
        assert_eq!(tracker.pending()[0].severity, Severity::Warn);
        let report = observe(&mut tracker, started, 5, vec![mount(1, 40), mount(1, 40)]);
        assert!(!report.complete);
        assert!(tracker.pending().is_empty());
        observe(&mut tracker, started, 6, vec![mount(1, 40)]);
        assert!(tracker.pending().is_empty());
        observe(&mut tracker, started, 7, vec![mount(1, 40)]);
        assert_eq!(tracker.pending()[0].severity, Severity::Crit);
        let report = tracker.observe(None, None, DiskPressureConfig::default(), 2, 2);
        assert!(report.transitions.is_empty());
        assert!(!report.active[0].evidence_current);
    }

    #[test]
    fn disk_pressure_interruptions_never_accept_replayed_timestamps() {
        let started = Instant::now();
        let mut tracker = DiskPressureTracker::default();
        observe(&mut tracker, started, 1, vec![mount(1, 40)]);
        observe(&mut tracker, started, 2, vec![mount(1, 40)]);
        assert_eq!(tracker.pending().len(), 1);

        // Reject the duplicate and both older observations. An interruption
        // cannot reset the watermark and let replayed data confirm an alarm.
        for tick in [2, 1, 2] {
            let report = observe(&mut tracker, started, tick, vec![mount(1, 40)]);
            assert!(report.transitions.is_empty());
            assert!(!report.active[0].evidence_current);
            assert!(tracker.pending().is_empty());
        }
        observe(&mut tracker, started, 3, vec![mount(1, 40)]);
        assert!(tracker.pending().is_empty());
        observe(&mut tracker, started, 4, vec![mount(1, 40)]);
        assert_eq!(tracker.pending().len(), 1);

        tracker.observe(None, None, DiskPressureConfig::default(), 2, 2);
        for tick in [3, 4, 5] {
            observe(&mut tracker, started, tick, vec![mount(1, 40)]);
            assert!(tracker.pending().is_empty());
        }
        observe(&mut tracker, started, 6, vec![mount(1, 40)]);
        assert_eq!(tracker.pending().len(), 1);
    }

    #[test]
    fn disk_pressure_unconfirmed_mount_churn_does_not_exhaust_episode_capacity() {
        let started = Instant::now();
        let mut tracker = DiskPressureTracker::default();
        for id in 1..=129 {
            let report = observe(&mut tracker, started, id, vec![mount(id, 40)]);
            assert!(report.active.is_empty());
            assert!(tracker.episodes.len() <= 1);
            assert!(tracker.pending().is_empty());
        }
        observe(&mut tracker, started, 130, vec![mount(129, 40)]);
        assert_eq!(tracker.pending()[0].mount.identity.mount_id, 129);

        // Missing collection also discards incomplete confirmations, while
        // preserving the already-confirmed mount's unfulfilled episode.
        observe(&mut tracker, started, 131, vec![mount(130, 40)]);
        assert_eq!(tracker.episodes.len(), 2);
        tracker.observe(None, None, DiskPressureConfig::default(), 2, 2);
        assert_eq!(tracker.episodes.len(), 1);
        assert!(tracker
            .episodes
            .values()
            .all(|episode| episode.active.is_some()));
    }

    #[test]
    fn disk_pressure_confirmed_history_cap_is_reported_without_losing_alarms() {
        let started = Instant::now();
        let mut tracker = DiskPressureTracker::default();
        let mounts: Vec<_> = (1..=128).map(|id| mount(id, 40)).collect();
        observe(&mut tracker, started, 1, mounts.clone());
        observe(&mut tracker, started, 2, mounts);
        assert_eq!(tracker.pending().len(), 128);

        let report = observe(&mut tracker, started, 3, vec![mount(129, 40)]);
        assert!(!report.complete);
        assert!(report
            .unavailable
            .iter()
            .any(|reason| reason.contains("episode capacity reached")));
        assert_eq!(report.active.len(), 128);
        assert!(report
            .active
            .iter()
            .all(|pressure| !pressure.evidence_current));
        assert!(tracker.pending().is_empty());
        assert_eq!(tracker.episodes.len(), 128);
    }

    #[test]
    fn disk_pressure_goal_quotes_scope_and_only_requests_the_observed_deficit() {
        use crate::decision::goal_parser::{parse_goal, Goal, Metric};
        let started = Instant::now();
        let mut tracker = DiskPressureTracker::default();
        let mut observed = mount(1, 40);
        observed.mount_point = "/build/cache \"nightly\"".into();
        observe(&mut tracker, started, 1, vec![observed.clone()]);
        observe(&mut tracker, started, 2, vec![observed.clone()]);
        let pressure = tracker.pending().pop().unwrap();
        let goal = pressure.recovery_goal().unwrap();
        let Goal::Target(target) = parse_goal(&goal).unwrap() else {
            panic!("expected a disk goal")
        };
        assert_eq!(target.metric, Metric::Disk);
        assert_eq!(target.value, 61.0);
        assert_eq!(
            target.disk_path.as_deref(),
            Some(observed.mount_point.as_str())
        );
        let mut stale = pressure.clone();
        stale.evidence_current = false;
        assert!(stale.recovery_goal().is_none());
        stale = pressure;
        stale.target_available_bytes = 1u64 << 54;
        assert!(stale.recovery_goal().is_none());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collect::pressure::{
        FileHandles, LoadAvg, MemInfo, PsiLine, PsiResource, StallFractions,
    };

    const GB: u64 = 1 << 30;

    fn psi(avg10: f64, avg60: f64) -> Option<PsiResource> {
        Some(PsiResource {
            some: Some(PsiLine {
                avg10,
                avg60,
                avg300: avg60,
                total_us: 0,
            }),
            full: None,
        })
    }

    fn snapshot(cpus: u32, load: f64) -> PressureSnapshot {
        PressureSnapshot {
            sampled_at_ms: 0,
            cpus,
            cpu: psi(0.0, 0.0),
            memory: psi(0.0, 0.0),
            io: psi(0.0, 0.0),
            irq: None,
            load: Some(LoadAvg {
                one: load,
                five: load,
                fifteen: load,
                runnable: Some(1),
                total: Some(100),
            }),
            meminfo: Some(MemInfo {
                total: Some(32 * GB),
                available: Some(24 * GB),
                cached: Some(8 * GB),
                slab: Some(GB),
                swap_total: Some(16 * GB),
                swap_free: Some(16 * GB),
                ..MemInfo::default()
            }),
            vmstat: None,
            file_handles: None,
            unavailable: Vec::new(),
        }
    }

    fn kinds(a: &PressureAssessment) -> Vec<RegimeKind> {
        a.regimes.iter().map(|r| r.kind).collect()
    }

    #[test]
    fn healthy_agent_box_is_healthy() {
        // hetzner1 2026-10-04: load 4.71 on 8 CPUs, PSI cpu some 2.67 %, 23 of 30 GiB available.
        let mut snap = snapshot(8, 4.71);
        snap.cpu = psi(2.67, 3.80);
        let a = assess(
            &snap,
            None,
            Some(&ProcessCensus::default()),
            &PressureThresholds::default(),
        );
        assert_eq!(a.worst, Severity::Ok, "{:?}", a.regimes);
        assert!(a.regimes.is_empty());
        assert_eq!(a.severity, ResourceSeverity::default());
    }

    fn psi_with_full(some: f64, full: f64, total_us: u64) -> Option<PsiResource> {
        let line = |average| PsiLine {
            avg10: average,
            avg60: average,
            avg300: average,
            total_us,
        };
        Some(PsiResource {
            some: Some(line(some)),
            full: Some(line(full)),
        })
    }

    #[test]
    fn full_stalls_raise_resource_pressure_below_some_thresholds_but_exclude_cpu_full() {
        let mut snap = snapshot(8, 0.0);
        snap.cpu = psi_with_full(0.0, 90.0, 0);
        snap.io = psi_with_full(4.0, 2.0, 0);
        snap.memory = psi_with_full(4.0, 2.0, 0);
        let t = PressureThresholds::default();
        let a = assess(&snap, None, None, &t);
        assert_eq!(a.worst, Severity::Warn);
        assert_eq!(
            kinds(&a),
            vec![RegimeKind::IoFullStall, RegimeKind::MemoryFullStall]
        );
        assert_eq!(a.severity.cpu, 0.0, "host CPU full is undefined");
        assert_eq!(a.severity.io, 0.25);
        assert_eq!(a.severity.memory, 0.25);
        assert!(a.regimes.iter().all(|regime| regime.sustained));
        assert!(a
            .regimes
            .iter()
            .all(|regime| regime.explanation.contains("all non-idle")));
        assert_eq!(a.io_some, Some(4.0));
        assert_eq!(a.memory_some, Some(4.0));

        snap.io = psi_with_full(6.0, 5.0, 0);
        snap.memory = psi_with_full(6.0, 5.0, 0);
        let a = assess(&snap, None, None, &t);
        assert_eq!(a.worst, Severity::Crit);
        assert_eq!(a.severity.io, 1.0);
        assert_eq!(a.severity.memory, 1.0);
        for kind in [RegimeKind::IoFullStall, RegimeKind::MemoryFullStall] {
            assert_eq!(
                a.regimes
                    .iter()
                    .find(|regime| regime.kind == kind)
                    .unwrap()
                    .severity,
                Severity::Crit
            );
        }
    }

    #[test]
    fn valid_full_stalls_do_not_require_some_or_meminfo_and_missing_full_is_unknown() {
        let mut snap = snapshot(8, 0.0);
        snap.io = psi_with_full(0.0, 6.0, 0);
        snap.memory = snap.io;
        snap.io.as_mut().unwrap().some = None;
        snap.memory.as_mut().unwrap().some = None;
        snap.meminfo = None;
        let t = PressureThresholds::default();
        let a = assess(&snap, None, None, &t);
        assert_eq!(a.worst, Severity::Crit);
        assert_eq!(
            kinds(&a),
            vec![RegimeKind::IoFullStall, RegimeKind::MemoryFullStall]
        );
        assert_eq!(a.io_some, None);
        assert_eq!(a.memory_some, None);
        for kind in [RegimeKind::IoFullStall, RegimeKind::MemoryFullStall] {
            assert!(regime_evidence_available(
                kind, &snap, None, None, false, false
            ));
        }

        snap.io = psi(20.0, 20.0);
        snap.memory = psi(30.0, 30.0);
        let a = assess(&snap, None, None, &t);
        assert!(kinds(&a).contains(&RegimeKind::IoBound));
        assert!(kinds(&a).contains(&RegimeKind::MemoryExhaustion));
        for kind in [RegimeKind::IoFullStall, RegimeKind::MemoryFullStall] {
            assert!(!kinds(&a).contains(&kind));
            assert!(!regime_evidence_available(
                kind, &snap, None, None, false, false
            ));
        }
    }

    #[test]
    fn full_stall_windows_reject_resets_missing_and_invalid_measurements_without_clearing() {
        let t = PressureThresholds::default();
        let mut before = snapshot(8, 0.0);
        before.io = psi_with_full(0.0, 80.0, 100_000);
        before.io.as_mut().unwrap().some = None;
        before.memory = before.io;
        let hot = assess(&before, None, None, &t);
        assert_eq!(hot.worst, Severity::Crit);
        for invalid in [
            "reset",
            "missing",
            "invalid_line",
            "invalid_fraction",
            "invalid_interval",
        ] {
            let mut after = before.clone();
            after.sampled_at_ms = 1000;
            for resource in [&mut after.io, &mut after.memory] {
                let full = &mut resource.as_mut().unwrap().full;
                match invalid {
                    "reset" => full.as_mut().unwrap().total_us -= 1,
                    "missing" => *full = None,
                    "invalid_line" => full.as_mut().unwrap().avg300 = f64::NAN,
                    _ => {}
                }
            }
            let mut window = crate::collect::pressure::pressure_window(&before, &after).unwrap();
            if invalid == "invalid_fraction" {
                window.io.as_mut().unwrap().full = Some(1.1);
                window.memory.as_mut().unwrap().full = Some(f64::NAN);
            } else if invalid == "invalid_interval" {
                window.seconds = 0.0;
            }
            let unknown = assess(&after, Some(&window), None, &t);
            let mut tracker = RegimeTracker::new(1, 1);
            let active = tracker.update(&hot);
            assert_eq!(active.len(), 2);
            let retained = tracker.update_observed(Some(&unknown), |kind| {
                regime_evidence_available(kind, &after, Some(&window), None, false, false)
            });
            assert_eq!(retained, active, "{invalid}");
            assert_eq!(unknown.severity.io, 0.0, "{invalid}");
            assert_eq!(unknown.severity.memory, 0.0, "{invalid}");
        }

        let mut after = before.clone();
        after.sampled_at_ms = 1000;
        // The exact zero increment proves recovery even while avg10 still
        // remembers the preceding full-stall incident.
        let quiet_window = crate::collect::pressure::pressure_window(&before, &after).unwrap();
        let quiet = assess(&after, Some(&quiet_window), None, &t);
        assert!(quiet.regimes.is_empty());
        let mut tracker = RegimeTracker::new(1, 1);
        tracker.update(&hot);
        assert!(tracker
            .update_observed(Some(&quiet), |kind| {
                regime_evidence_available(kind, &after, Some(&quiet_window), None, false, false)
            })
            .is_empty());

        // Fresh interval totals can also detect full stalls before rolling
        // averages rise. The some-stall interval remains below its warn band.
        before.io = psi_with_full(0.0, 0.0, 0);
        after.io = psi_with_full(0.0, 0.0, 20_000);
        let window = crate::collect::pressure::pressure_window(&before, &after).unwrap();
        let measured = assess(&after, Some(&window), None, &t);
        let io = measured
            .regimes
            .iter()
            .find(|r| r.kind == RegimeKind::IoFullStall)
            .unwrap();
        assert_eq!(io.severity, Severity::Warn);
        assert!(!io.sustained);
        assert_eq!(measured.severity.io, 0.25);
    }

    #[test]
    fn full_stall_thresholds_default_when_absent_and_honor_explicit_policy() {
        let mut legacy = serde_json::to_value(PressureThresholds::default()).unwrap();
        legacy.as_object_mut().unwrap().remove("io_full_psi");
        legacy.as_object_mut().unwrap().remove("memory_full_psi");
        let restored: PressureThresholds = serde_json::from_value(legacy).unwrap();
        assert_eq!(restored, PressureThresholds::default());

        let custom: PressureThresholds = serde_json::from_value(serde_json::json!({
            "io_full_psi": {"warn": 3.0, "crit": 10.0},
            "memory_full_psi": {"warn": 4.0, "crit": 12.0}
        }))
        .unwrap();
        let mut snap = snapshot(8, 0.0);
        snap.io = psi_with_full(4.0, 2.0, 0);
        snap.memory = snap.io;
        assert!(assess(&snap, None, None, &custom).regimes.is_empty());
        assert_eq!(custom.cpu_psi, restored.cpu_psi);
    }

    #[test]
    fn native_macos_memory_pressure_drives_regimes_without_synthetic_psi() {
        let mut snap = snapshot(8, 0.0);
        snap.memory = None;
        snap.meminfo = Some(MemInfo {
            total: Some(16 * GB),
            ..MemInfo::default()
        });
        for (native, expected) in [
            (MacosPressureLevel::Normal, Severity::Ok),
            (MacosPressureLevel::Warning, Severity::Warn),
            (MacosPressureLevel::Critical, Severity::Crit),
        ] {
            snap.meminfo.as_mut().unwrap().macos_pressure = Some(native);
            let assessment = assess(&snap, None, None, &PressureThresholds::default());
            assert_eq!(assessment.worst, expected);
            assert_eq!(assessment.memory_some, None);
            assert_eq!(assessment.memory_used_fraction, None);
            assert_eq!(
                assessment.regimes.len(),
                usize::from(expected != Severity::Ok)
            );
            if expected != Severity::Ok {
                assert_eq!(assessment.regimes[0].kind, RegimeKind::MemoryExhaustion);
                assert!(!assessment.regimes[0].sustained);
                assert!(assessment.regimes[0].explanation.contains("macOS kernel"));
                assert!(assessment.severity.memory > 0.0);
            }
            assert!(regime_evidence_available(
                RegimeKind::MemoryExhaustion,
                &snap,
                None,
                None,
                false,
                false
            ));
            assert!(!regime_evidence_available(
                RegimeKind::CacheBloat,
                &snap,
                None,
                None,
                false,
                false
            ));
        }
        snap.meminfo.as_mut().unwrap().macos_pressure = None;
        assert!(!regime_evidence_available(
            RegimeKind::MemoryExhaustion,
            &snap,
            None,
            None,
            false,
            false
        ));
    }

    #[test]
    fn native_level_does_not_override_observed_linux_memory_stalls() {
        let mut snap = snapshot(8, 0.0);
        snap.memory = psi(30.0, 30.0);
        snap.meminfo.as_mut().unwrap().available = Some(GB);
        snap.meminfo.as_mut().unwrap().macos_pressure = Some(MacosPressureLevel::Normal);
        let assessment = assess(&snap, None, None, &PressureThresholds::default());
        assert_eq!(assessment.worst, Severity::Crit);
        assert_eq!(assessment.memory_some, Some(30.0));
        assert!(assessment.regimes[0].explanation.contains("tasks stalled"));
    }

    #[test]
    fn memory_stalls_remain_observable_without_available_ram_accounting() {
        for meminfo in [
            None,
            Some(MemInfo::default()),
            Some(MemInfo {
                total: Some(32 * GB),
                ..MemInfo::default()
            }),
            Some(MemInfo {
                total: Some(0),
                available: Some(0),
                ..MemInfo::default()
            }),
            Some(MemInfo {
                total: Some(32 * GB),
                available: Some(33 * GB),
                ..MemInfo::default()
            }),
        ] {
            let mut snap = snapshot(8, 0.0);
            snap.memory = psi(30.0, 30.0);
            snap.meminfo = meminfo;
            let assessment = assess(&snap, None, None, &PressureThresholds::default());
            assert_eq!(kinds(&assessment), vec![RegimeKind::MemoryExhaustion]);
            assert_eq!(assessment.worst, Severity::Crit);
            assert_eq!(assessment.memory_some, Some(30.0));
            assert_eq!(assessment.memory_used_fraction, None);
            assert_eq!(assessment.severity.memory, 1.0);
            assert!(assessment.regimes[0]
                .explanation
                .starts_with("Memory pressure:"));
            assert!(regime_evidence_available(
                RegimeKind::MemoryExhaustion,
                &snap,
                None,
                None,
                false,
                false,
            ));
            assert!(!regime_evidence_available(
                RegimeKind::CacheBloat,
                &snap,
                None,
                None,
                false,
                false,
            ));
        }
    }

    #[test]
    fn malformed_psi_cannot_drive_decisions_or_change_observation_source() {
        for invalid in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -0.01, 100.01] {
            for field in 0..3 {
                let mut snap = snapshot(8, 100.0);
                let mut resource = psi(40.0, 40.0).unwrap();
                let line = resource.some.as_mut().unwrap();
                match field {
                    0 => line.avg10 = invalid,
                    1 => line.avg60 = invalid,
                    _ => line.avg300 = invalid,
                }
                snap.cpu = Some(resource);
                snap.memory = Some(resource);
                snap.io = Some(resource);
                snap.meminfo.as_mut().unwrap().macos_pressure = Some(MacosPressureLevel::Critical);
                let assessment = assess(&snap, None, None, &PressureThresholds::default());
                assert!(
                    assessment.regimes.is_empty(),
                    "{invalid}/{field}: {assessment:?}"
                );
                assert_eq!(assessment.severity, ResourceSeverity::default());
                assert_eq!(assessment.cpu_some, None);
                assert_eq!(assessment.memory_some, None);
                assert_eq!(assessment.io_some, None);
                for kind in [
                    RegimeKind::CpuContention,
                    RegimeKind::IoBound,
                    RegimeKind::MemoryExhaustion,
                    RegimeKind::CacheBloat,
                ] {
                    assert!(!regime_evidence_available(
                        kind, &snap, None, None, false, false,
                    ));
                }
            }
        }
    }

    #[test]
    fn invalid_stall_windows_neither_confirm_nor_clear_pressure_episodes() {
        let mut snap = snapshot(8, 100.0);
        snap.cpu = psi(40.0, 40.0);
        snap.memory = psi(40.0, 40.0);
        snap.io = psi(40.0, 40.0);
        snap.meminfo.as_mut().unwrap().available = Some(GB);
        let thresholds = PressureThresholds::default();
        let hot = assess(&snap, None, None, &thresholds);
        let window = |some| PressureWindow {
            seconds: 1.0,
            cpu: Some(StallFractions {
                some: Some(some),
                full: None,
            }),
            memory: Some(StallFractions {
                some: Some(some),
                full: None,
            }),
            io: Some(StallFractions {
                some: Some(some),
                full: None,
            }),
            swap_in_per_s: None,
            swap_out_per_s: None,
            major_faults_per_s: None,
            direct_reclaim_scans_per_s: None,
            alloc_stalls_per_s: None,
            oom_kills: None,
        };
        for invalid in [f64::NAN, f64::INFINITY, -0.01, 1.01] {
            let invalid_window = window(invalid);
            let unknown = assess(&snap, Some(&invalid_window), None, &thresholds);
            assert!(unknown.regimes.is_empty());
            assert_eq!(unknown.severity, ResourceSeverity::default());
            let observed = |kind| {
                regime_evidence_available(kind, &snap, Some(&invalid_window), None, false, false)
            };
            let mut tracker = RegimeTracker::new(1, 1);
            assert!(tracker.update_observed(Some(&unknown), observed).is_empty());
            let active = tracker.update(&hot);
            assert_eq!(active.len(), 3);
            assert_eq!(tracker.update_observed(Some(&unknown), observed), active);

            // A measured zero is available evidence even while avg10 still
            // includes the preceding incident; only this reading can recover.
            let quiet_window = window(0.0);
            let quiet = assess(&snap, Some(&quiet_window), None, &thresholds);
            assert!(tracker
                .update_observed(Some(&quiet), |kind| {
                    regime_evidence_available(kind, &snap, Some(&quiet_window), None, false, false)
                })
                .is_empty());
        }
    }

    #[test]
    fn missing_some_stall_windows_cannot_confirm_or_clear_regimes() {
        let thresholds = PressureThresholds::default();
        for available in [GB, 24 * GB] {
            let mut baseline = snapshot(8, 0.0);
            baseline.meminfo.as_mut().unwrap().available = Some(available);
            for resource in [&mut baseline.cpu, &mut baseline.memory, &mut baseline.io] {
                *resource = psi(40.0, 40.0);
                resource.as_mut().unwrap().some.as_mut().unwrap().total_us = 100_000;
            }
            let hot = assess(&baseline, None, None, &thresholds);
            let expected = vec![
                RegimeKind::CpuContention,
                RegimeKind::IoBound,
                if available == GB {
                    RegimeKind::MemoryExhaustion
                } else {
                    RegimeKind::CacheBloat
                },
            ];
            assert_eq!(kinds(&hot), expected);

            // A missing interval is neither the current average's apparent
            // recovery nor its apparent ongoing incident. Exercise both values
            // through the real snapshot-to-window collector.
            for average in [0.0, 40.0] {
                for gap in [
                    "counter_reset",
                    "baseline_resource",
                    "baseline_some",
                    "current_some",
                ] {
                    let mut before = baseline.clone();
                    let mut after = baseline.clone();
                    after.sampled_at_ms = 1_000;
                    for resource in [&mut after.cpu, &mut after.memory, &mut after.io] {
                        let line = resource.as_mut().unwrap().some.as_mut().unwrap();
                        line.avg10 = average;
                        line.avg60 = average;
                        line.avg300 = average;
                        if gap == "counter_reset" {
                            line.total_us -= 1;
                        } else if gap == "current_some" {
                            resource.as_mut().unwrap().some = None;
                        }
                    }
                    for resource in [&mut before.cpu, &mut before.memory, &mut before.io] {
                        match gap {
                            "baseline_resource" => *resource = None,
                            "baseline_some" => resource.as_mut().unwrap().some = None,
                            _ => {}
                        }
                    }
                    let window =
                        crate::collect::pressure::pressure_window(&before, &after).unwrap();
                    let unknown = assess(&after, Some(&window), None, &thresholds);
                    assert!(unknown.regimes.is_empty(), "{gap}/{average}/{available}");
                    assert_eq!(unknown.severity, ResourceSeverity::default());
                    assert_eq!(unknown.cpu_some, None);
                    assert_eq!(unknown.memory_some, None);
                    assert_eq!(unknown.io_some, None);
                    let observed = |kind| {
                        // This episode was established by PSI. A currently
                        // absent CPU source cannot switch it to load-only data.
                        regime_evidence_available(kind, &after, Some(&window), None, true, false)
                    };
                    for kind in &expected {
                        assert!(!observed(*kind), "{gap}/{average}/{kind:?}");
                    }
                    let mut tracker = RegimeTracker::new(1, 1);
                    assert!(tracker.update_observed(Some(&unknown), observed).is_empty());
                    let active = tracker.update(&hot);
                    assert_eq!(active.len(), expected.len());
                    assert_eq!(tracker.update_observed(Some(&unknown), observed), active);
                }
            }
        }
    }

    #[test]
    fn some_stall_windows_keep_exact_zero_and_interrupt_recovery_across_a_gap() {
        let thresholds = PressureThresholds::default();
        let mut before = snapshot(8, 0.0);
        before.meminfo.as_mut().unwrap().available = Some(GB);
        before.cpu = psi(40.0, 40.0);
        before.memory = before.cpu;
        before.io = before.cpu;
        let hot = assess(&before, None, None, &thresholds);
        let mut after = before.clone();
        after.sampled_at_ms = 1_000;
        let quiet_window = crate::collect::pressure::pressure_window(&before, &after).unwrap();
        let quiet = assess(&after, Some(&quiet_window), None, &thresholds);
        assert!(
            quiet.regimes.is_empty(),
            "unchanged totals are a measured zero"
        );
        assert_eq!(quiet.cpu_some, Some(0.0));
        assert_eq!(quiet.memory_some, Some(0.0));
        assert_eq!(quiet.io_some, Some(0.0));
        let observed_quiet = |kind| {
            regime_evidence_available(kind, &after, Some(&quiet_window), None, true, false)
        };

        let mut tracker = RegimeTracker::new(2, 2);
        assert!(tracker.update(&hot).is_empty());
        let active = tracker.update(&hot);
        assert_eq!(active.len(), 3);
        assert_eq!(tracker.update_observed(Some(&quiet), observed_quiet), active);

        let mut missing = before.clone();
        missing.cpu = None;
        missing.memory = None;
        missing.io = None;
        let missing_window = crate::collect::pressure::pressure_window(&missing, &after).unwrap();
        let unknown = assess(&after, Some(&missing_window), None, &thresholds);
        assert_eq!(
            tracker.update_observed(Some(&unknown), |kind| {
                regime_evidence_available(kind, &after, Some(&missing_window), None, true, false)
            }),
            active
        );
        assert_eq!(tracker.update_observed(Some(&quiet), observed_quiet), active);
        assert!(tracker
            .update_observed(Some(&quiet), observed_quiet)
            .is_empty());

        // Fresh interval totals detect renewed stalls even before avg10 rises.
        for resource in [&mut after.cpu, &mut after.memory, &mut after.io] {
            let line = resource.as_mut().unwrap().some.as_mut().unwrap();
            line.avg10 = 0.0;
            line.avg60 = 0.0;
            line.avg300 = 0.0;
            line.total_us = 400_000;
        }
        let renewed_window = crate::collect::pressure::pressure_window(&before, &after).unwrap();
        let renewed = assess(&after, Some(&renewed_window), None, &thresholds);
        assert_eq!(kinds(&renewed), kinds(&hot));
        assert_eq!(renewed.cpu_some, Some(40.0));
        assert_eq!(renewed.memory_some, Some(40.0));
        assert_eq!(renewed.io_some, Some(40.0));
        assert!(renewed.regimes.iter().all(|regime| !regime.sustained));
        let observed_renewed = |kind| {
            regime_evidence_available(kind, &after, Some(&renewed_window), None, true, false)
        };
        assert!(tracker
            .update_observed(Some(&renewed), observed_renewed)
            .is_empty());
        assert_eq!(
            tracker.update_observed(Some(&renewed), observed_renewed),
            active
        );
    }

    #[test]
    fn invalid_window_intervals_cannot_confirm_or_clear_regimes() {
        let mut snap = snapshot(8, 0.0);
        snap.cpu = psi(40.0, 40.0);
        snap.memory = psi(40.0, 40.0);
        snap.io = psi(40.0, 40.0);
        snap.meminfo.as_mut().unwrap().available = Some(GB);
        let thresholds = PressureThresholds::default();
        let hot = assess(&snap, None, None, &thresholds);

        for seconds in [0.0, -1.0, f64::NAN, f64::INFINITY] {
            for fraction in [0.0, 0.4] {
                let mut window = PressureWindow {
                    seconds,
                    cpu: Some(StallFractions {
                        some: Some(fraction),
                        full: None,
                    }),
                    memory: Some(StallFractions {
                        some: Some(fraction),
                        full: None,
                    }),
                    io: Some(StallFractions {
                        some: Some(fraction),
                        full: None,
                    }),
                    swap_in_per_s: Some(fraction * 50_000.0),
                    swap_out_per_s: Some(0.0),
                    major_faults_per_s: None,
                    direct_reclaim_scans_per_s: None,
                    alloc_stalls_per_s: None,
                    oom_kills: Some(u64::from(fraction > 0.0)),
                };
                let unknown = assess(&snap, Some(&window), None, &thresholds);
                assert!(
                    unknown.regimes.is_empty(),
                    "{seconds}/{fraction}: {unknown:?}"
                );
                assert_eq!(unknown.severity, ResourceSeverity::default());
                assert_eq!(unknown.cpu_some, None);
                assert_eq!(unknown.memory_some, None);
                assert_eq!(unknown.io_some, None);
                for kind in [
                    RegimeKind::CpuContention,
                    RegimeKind::IoBound,
                    RegimeKind::MemoryExhaustion,
                    RegimeKind::CacheBloat,
                    RegimeKind::SwapThrash,
                    RegimeKind::OomKills,
                ] {
                    assert!(!regime_evidence_available(
                        kind,
                        &snap,
                        Some(&window),
                        None,
                        false,
                        false,
                    ));
                }
                let mut tracker = RegimeTracker::new(1, 1);
                let active = tracker.update(&hot);
                assert_eq!(active.len(), 3);
                assert_eq!(
                    tracker.update_observed(Some(&unknown), |kind| {
                        regime_evidence_available(kind, &snap, Some(&window), None, false, false)
                    }),
                    active,
                );

                // The same figures become evidence only with a real interval.
                window.seconds = 1.0;
                let observed = assess(&snap, Some(&window), None, &thresholds);
                let active = tracker.update_observed(Some(&observed), |kind| {
                    regime_evidence_available(kind, &snap, Some(&window), None, false, false)
                });
                assert_eq!(active.is_empty(), fraction == 0.0);
            }
        }
    }

    #[test]
    fn cpu_contention_needs_cpu_stall_not_just_load() {
        let t = PressureThresholds::default();
        let mut snap = snapshot(64, 200.0);
        snap.cpu = psi(57.18, 58.76);
        let a = assess(&snap, None, None, &t);
        assert_eq!(kinds(&a), vec![RegimeKind::CpuContention]);
        assert_eq!(a.worst, Severity::Crit);
        assert!(a.regimes[0].sustained);
        assert_eq!(a.severity.cpu, 1.0);

        // Same load, CPU quiet, IO stalling: I/O bound, said in words.
        snap.cpu = psi(3.0, 3.0);
        snap.io = psi(22.0, 18.0);
        let a = assess(&snap, None, None, &t);
        assert_eq!(kinds(&a), vec![RegimeKind::IoBound]);
        assert!(
            a.regimes[0].explanation.contains("not CPU"),
            "{}",
            a.regimes[0].explanation
        );

        // A momentary spike: avg10 high, avg60 not.
        snap.io = psi(0.0, 0.0);
        snap.cpu = psi(35.0, 4.0);
        let a = assess(&snap, None, None, &t);
        assert!(!a.regimes[0].sustained);
    }

    #[test]
    fn trj_cache_bloat_incident_is_cache_bloat() {
        // trj 2026-02-23 (499 GB btrfs host): memory some avg10 18.78 %, 388 GB page
        // cache + 40 GB slab; RAM was largely reclaimable ("available").
        let mut snap = snapshot(128, 20.0);
        snap.memory = psi(18.78, 16.49);
        snap.meminfo = Some(MemInfo {
            total: Some(499 * GB),
            available: Some(300 * GB),
            cached: Some(388 * GB),
            slab: Some(40 * GB),
            swap_total: Some(0),
            swap_free: Some(0),
            ..MemInfo::default()
        });
        let a = assess(&snap, None, None, &PressureThresholds::default());
        assert_eq!(kinds(&a), vec![RegimeKind::CacheBloat]);
        assert_eq!(a.regimes[0].severity, Severity::Warn);
        assert!(a.regimes[0].explanation.contains("vfs_cache_pressure"));
        assert!(a.severity.memory > 0.8);

        // The same stall with RAM actually gone is exhaustion.
        snap.meminfo.as_mut().unwrap().available = Some(20 * GB);
        let a = assess(&snap, None, None, &PressureThresholds::default());
        assert_eq!(kinds(&a), vec![RegimeKind::MemoryExhaustion]);
    }

    #[test]
    fn swap_paradox_thrash_and_exhaustion() {
        let t = PressureThresholds::default();
        let mut snap = snapshot(16, 1.0);
        snap.meminfo = Some(MemInfo {
            total: Some(256 * GB),
            available: Some(189 * GB),
            swap_total: Some(64 * GB),
            swap_free: Some(34 * GB),
            ..MemInfo::default()
        });
        let a = assess(&snap, None, None, &t);
        assert_eq!(kinds(&a), vec![RegimeKind::SwapParadox]);

        snap.meminfo = Some(MemInfo {
            total: Some(32 * GB),
            available: Some(GB),
            swap_total: Some(16 * GB),
            swap_free: Some(GB / 2),
            ..MemInfo::default()
        });
        let window = PressureWindow {
            seconds: 1.0,
            cpu: None,
            memory: Some(StallFractions {
                some: Some(0.4),
                full: Some(0.2),
            }),
            io: None,
            swap_in_per_s: Some(9_000.0),
            swap_out_per_s: Some(4_000.0),
            major_faults_per_s: None,
            direct_reclaim_scans_per_s: None,
            alloc_stalls_per_s: None,
            oom_kills: Some(2),
        };
        snap.memory = psi(10.0, 10.0);
        let a = assess(&snap, Some(&window), None, &t);
        let k = kinds(&a);
        for expected in [
            RegimeKind::MemoryExhaustion,
            RegimeKind::OomKills,
            RegimeKind::SwapThrash,
            RegimeKind::SwapExhaustion,
        ] {
            assert!(k.contains(&expected), "{expected:?} missing from {k:?}");
        }
        assert!(!k.contains(&RegimeKind::SwapParadox));
        // The window's exact fraction (40 %) wins over avg10 (10 %).
        assert_eq!(a.memory_some, Some(40.0));
        assert_eq!(a.worst, Severity::Crit);
    }

    #[test]
    fn invalid_swap_rates_are_unknown_instead_of_healthy_or_critical() {
        let snap = snapshot(8, 0.0);
        for (input, output) in [
            (f64::NAN, 0.0),
            (0.0, f64::INFINITY),
            (-1.0, 20_000.0),
            (20_000.0, -1.0),
            (f64::MAX, f64::MAX),
        ] {
            let window = PressureWindow {
                seconds: 1.0,
                cpu: None,
                memory: None,
                io: None,
                swap_in_per_s: Some(input),
                swap_out_per_s: Some(output),
                major_faults_per_s: None,
                direct_reclaim_scans_per_s: None,
                alloc_stalls_per_s: None,
                oom_kills: None,
            };
            let assessment = assess(&snap, Some(&window), None, &PressureThresholds::default());
            assert!(assessment.regimes.is_empty());
            assert!(!regime_evidence_available(
                RegimeKind::SwapThrash,
                &snap,
                Some(&window),
                None,
                false,
                false,
            ));
        }
    }

    #[test]
    fn no_psi_falls_back_to_load_and_says_so() {
        let mut snap = snapshot(8, 20.0);
        snap.cpu = None;
        snap.memory = None;
        snap.io = None;
        let a = assess(&snap, None, None, &PressureThresholds::default());
        assert_eq!(kinds(&a), vec![RegimeKind::CpuContention]);
        assert!(a.regimes[0].explanation.contains("no CPU pressure data"));
        assert_eq!(a.cpu_some, None);
    }

    #[test]
    fn load_only_windows_cannot_replace_psi_episode_evidence() {
        let thresholds = PressureThresholds::default();
        let mut before = snapshot(8, 20.0);
        before.cpu = psi(40.0, 40.0);
        let psi_assessment = assess(&before, None, None, &thresholds);
        for missing_resource in [false, true] {
            let mut after = before.clone();
            after.sampled_at_ms = 1_000;
            if missing_resource {
                after.cpu = None;
            } else {
                after.cpu.as_mut().unwrap().some = None;
            }
            let window = crate::collect::pressure::pressure_window(&before, &after).unwrap();
            let load_assessment = assess(&after, Some(&window), None, &thresholds);
            assert_eq!(kinds(&load_assessment), vec![RegimeKind::CpuContention]);
            assert_eq!(load_assessment.cpu_some, None);
            assert!(load_assessment.regimes[0]
                .explanation
                .contains("no CPU pressure data"));
            let observed = |kind, psi_required| {
                regime_evidence_available(
                    kind,
                    &after,
                    Some(&window),
                    None,
                    psi_required,
                    !psi_required,
                )
            };
            assert!(observed(RegimeKind::CpuContention, false));
            assert!(!observed(RegimeKind::CpuContention, true));

            let mut psi_tracker = RegimeTracker::new(1, 1);
            assert!(psi_tracker
                .update_observed(Some(&load_assessment), |kind| observed(kind, true))
                .is_empty());
            let psi_active = psi_tracker.update(&psi_assessment);
            assert_eq!(
                psi_tracker.update_observed(Some(&load_assessment), |kind| observed(kind, true)),
                psi_active
            );
            let mut load_tracker = RegimeTracker::new(1, 1);
            assert_eq!(
                load_tracker.update_observed(Some(&load_assessment), |kind| observed(kind, false)),
                vec![(RegimeKind::CpuContention, Severity::Crit)]
            );

            // Repeated windows also support recovery on hosts without PSI,
            // while quiet load cannot clear an episode established by PSI.
            let mut quiet = after.clone();
            quiet.sampled_at_ms += 1_000;
            quiet.load.as_mut().unwrap().one = 0.0;
            let quiet_window = crate::collect::pressure::pressure_window(&after, &quiet).unwrap();
            let quiet_assessment = assess(&quiet, Some(&quiet_window), None, &thresholds);
            assert!(quiet_assessment.regimes.is_empty());
            let observed_quiet = |kind, psi_required| {
                regime_evidence_available(
                    kind,
                    &quiet,
                    Some(&quiet_window),
                    None,
                    psi_required,
                    !psi_required,
                )
            };
            assert!(load_tracker
                .update_observed(Some(&quiet_assessment), |kind| observed_quiet(kind, false))
                .is_empty());
            assert_eq!(
                psi_tracker
                    .update_observed(Some(&quiet_assessment), |kind| observed_quiet(kind, true)),
                psi_active
            );
        }
    }

    #[test]
    fn fd_and_census_regimes() {
        let mut snap = snapshot(8, 1.0);
        snap.file_handles = Some(FileHandles {
            allocated: 96,
            max: 100,
        });
        let census = ProcessCensus {
            zombies: 25,
            dstate: 20,
        };
        let a = assess(&snap, None, Some(&census), &PressureThresholds::default());
        let k = kinds(&a);
        assert!(k.contains(&RegimeKind::FdExhaustion));
        assert!(k.contains(&RegimeKind::ZombieLeak));
        assert!(k.contains(&RegimeKind::DstateStorm));
        assert_eq!(a.regimes[0].severity, Severity::Crit, "crit sorted first");
    }

    #[test]
    fn tracker_neither_flaps_nor_lingers() {
        let t = PressureThresholds::default();
        let hot = {
            let mut s = snapshot(8, 1.0);
            s.cpu = psi(40.0, 40.0);
            assess(&s, None, None, &t)
        };
        let cool = assess(&snapshot(8, 1.0), None, None, &t);
        let mut tracker = RegimeTracker::new(2, 2);
        assert!(tracker.update(&hot).is_empty(), "one sample is not enough");
        assert_eq!(
            tracker.update(&hot),
            vec![(RegimeKind::CpuContention, Severity::Crit)]
        );
        assert_eq!(tracker.update(&cool).len(), 1, "one quiet sample keeps it");
        assert!(
            tracker.update(&cool).is_empty(),
            "two quiet samples clear it"
        );
        // Oscillating hot/cool never enters.
        let mut tracker = RegimeTracker::new(2, 2);
        for _ in 0..5 {
            assert!(tracker.update(&hot).is_empty());
            assert!(tracker.update(&cool).is_empty());
        }
    }

    #[test]
    fn tracker_missing_evidence_interrupts_confirmation_without_recovery() {
        let thresholds = PressureThresholds::default();
        let mut hot_snapshot = snapshot(8, 1.0);
        hot_snapshot.cpu = psi(40.0, 40.0);
        hot_snapshot.io = psi(20.0, 20.0);
        let hot = assess(&hot_snapshot, None, None, &thresholds);
        let cool = assess(&snapshot(8, 1.0), None, None, &thresholds);
        let mut tracker = RegimeTracker::new(2, 2);

        assert!(tracker.update(&hot).is_empty());
        assert!(tracker.update_observed(None, |_| false).is_empty());
        assert!(tracker.update(&hot).is_empty(), "missing tick breaks entry");
        assert_eq!(tracker.update(&hot).len(), 2);

        assert_eq!(tracker.update(&cool).len(), 2);
        let active = tracker.update_observed(Some(&cool), |kind| kind != RegimeKind::CpuContention);
        assert_eq!(active, vec![(RegimeKind::CpuContention, Severity::Crit)]);
        assert_eq!(
            tracker.update_observed(None, |_| false),
            active,
            "losing the full sample is not recovery"
        );
        assert_eq!(tracker.update(&cool), active, "missing tick breaks exit");
        assert!(tracker.update(&cool).is_empty());
    }
}
