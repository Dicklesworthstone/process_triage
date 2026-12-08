//! Goal parser for resource targets.
//!
//! Parses human-readable goal strings like "free 4GB RAM" or "release port 3000"
//! into structured goal ASTs for the goal-oriented optimizer.

use super::relief::ReliefGoal;
use serde::{Deserialize, Serialize};

/// A parsed resource goal.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Goal {
    /// Choose the least disruptive available tier of pressure remedies.
    /// This is an observed-pressure request, not a quantitative resource target.
    Relieve(ReliefGoal),
    /// An upper bound on a measured host pressure or load metric.
    PressureBelow(PressureTarget),
    /// A single resource target.
    Target(ResourceTarget),
    /// Conjunction: all sub-goals must be met.
    And(Vec<Goal>),
    /// Disjunction: at least one sub-goal must be met.
    Or(Vec<Goal>),
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum PressureTarget {
    // Preserve the wire representation of saved PSI goals.
    Psi {
        scope: ReliefGoal,
        percent: f64,
        inclusive: bool,
    },
    LoadRatio {
        ratio: f64,
        inclusive: bool,
    },
    SwapUsed {
        bytes: u64,
        inclusive: bool,
    },
}

impl PressureTarget {
    pub fn scope(self) -> ReliefGoal {
        match self {
            Self::Psi { scope, .. } => scope,
            Self::LoadRatio { .. } => ReliefGoal::Load,
            Self::SwapUsed { .. } => ReliefGoal::Swap,
        }
    }

    pub fn limit(self) -> f64 {
        match self {
            Self::Psi { percent, .. } => percent,
            Self::LoadRatio { ratio, .. } => ratio,
            Self::SwapUsed { bytes, .. } => bytes as f64,
        }
    }

    fn inclusive(self) -> bool {
        match self {
            Self::Psi { inclusive, .. }
            | Self::LoadRatio { inclusive, .. }
            | Self::SwapUsed { inclusive, .. } => inclusive,
        }
    }

    pub fn comparison(self) -> &'static str {
        if self.inclusive() {
            "<="
        } else {
            "<"
        }
    }

    /// Footprint to cover before waiting for a measured host outcome.
    pub fn required_swap_reduction(self, before: f64) -> Option<u64> {
        let Self::SwapUsed { bytes, inclusive } = self else {
            return None;
        };
        let ceiling = if inclusive {
            bytes
        } else {
            bytes.checked_sub(1)?
        };
        Some((before as u64).saturating_sub(ceiling))
    }

    pub fn meets(self, observed: f64) -> bool {
        if self.inclusive() {
            observed <= self.limit()
        } else {
            observed < self.limit()
        }
    }
}

impl Goal {
    pub fn relief_scope(&self) -> Option<ReliefGoal> {
        match self {
            Self::Relieve(scope) => Some(*scope),
            Self::PressureBelow(target) => Some(target.scope()),
            _ => None,
        }
    }

    /// Disk recovery and verification use one explicitly resolved filesystem.
    /// Validate typed/deserialized goals too, not just the command parser.
    pub fn disk_target(&self) -> Result<Option<&ResourceTarget>, GoalParseError> {
        match self {
            Self::Target(target) => Ok((target.metric == Metric::Disk).then_some(target)),
            Self::Relieve(_) | Self::PressureBelow(_) => Ok(None),
            Self::And(parts) | Self::Or(parts) => disk_target_in(parts),
        }
    }

    /// Each alternative is one complete set of simultaneous requirements.
    /// Expand only the optimizer's working set. Keep the original tree for
    /// evidence, the saved request, and post-apply measurement.
    pub fn resource_alternatives(&self) -> Result<Vec<Vec<&ResourceTarget>>, GoalParseError> {
        // Preserve the size and linear cost of existing flat requests.
        if let Self::And(parts) | Self::Or(parts) = self {
            let flat: Option<Vec<_>> = parts
                .iter()
                .map(|part| match part {
                    Self::Target(target) => Some(target),
                    _ => None,
                })
                .collect();
            if let Some(targets) = flat.filter(|targets| !targets.is_empty()) {
                return Ok(if matches!(self, Self::And(_)) {
                    vec![targets]
                } else {
                    targets.into_iter().map(|target| vec![target]).collect()
                });
            }
        }
        self.expand_alternatives(0)
    }

    fn expand_alternatives(
        &self,
        depth: usize,
    ) -> Result<Vec<Vec<&ResourceTarget>>, GoalParseError> {
        let too_large = || {
            GoalParseError::Ambiguous(
                "Grouped goals support up to 64 alternatives and 512 expanded targets".into(),
            )
        };
        let parts = match self {
            Self::Target(target) => return Ok(vec![vec![target]]),
            Self::And(parts) | Self::Or(parts) if !parts.is_empty() => parts,
            _ => {
                return Err(GoalParseError::UnrecognizedFormat(
                    "expected a resource target".into(),
                ))
            }
        };
        if depth >= MAX_GOAL_DEPTH || parts.len() > 512 {
            return Err(too_large());
        }
        let conjunction = matches!(self, Self::And(_));
        let mut branches = if conjunction {
            vec![Vec::new()]
        } else {
            Vec::new()
        };
        for part in parts {
            let child = part.expand_alternatives(depth + 1)?;
            let terms: usize = branches.iter().map(Vec::len).sum();
            let child_terms: usize = child.iter().map(Vec::len).sum();
            if conjunction {
                if branches.len() * child.len() > 64
                    || terms * child.len() + child_terms * branches.len() > 512
                {
                    return Err(too_large());
                }
                let mut combined = Vec::with_capacity(branches.len() * child.len());
                for prefix in &branches {
                    for suffix in &child {
                        let mut branch = prefix.clone();
                        branch.extend_from_slice(suffix);
                        combined.push(branch);
                    }
                }
                branches = combined;
            } else {
                if branches.len() + child.len() > 64 || terms + child_terms > 512 {
                    return Err(too_large());
                }
                branches.extend(child);
            }
        }
        Ok(branches)
    }

    /// Visit each target once in the order written by the operator.
    pub fn visit_targets(&self, visit: &mut impl FnMut(&ResourceTarget)) {
        match self {
            Self::Target(target) => visit(target),
            Self::And(parts) | Self::Or(parts) => {
                for part in parts {
                    part.visit_targets(visit);
                }
            }
            Self::Relieve(_) | Self::PressureBelow(_) => {}
        }
    }

    /// Canonical string representation for telemetry/caching.
    pub fn canonical(&self) -> String {
        match self {
            Goal::Relieve(scope) => scope.canonical().to_string(),
            Goal::PressureBelow(target) => format!(
                "{} {} {}{}",
                target.scope().canonical(),
                target.comparison(),
                target.limit(),
                match target {
                    PressureTarget::Psi { .. } => "%",
                    PressureTarget::LoadRatio { .. } => "",
                    PressureTarget::SwapUsed { .. } => "B",
                }
            ),
            Goal::Target(t) => t.canonical(),
            Goal::And(goals) => {
                let parts: Vec<String> = goals.iter().map(|g| g.canonical()).collect();
                format!("({})", parts.join(" AND "))
            }
            Goal::Or(goals) => {
                let parts: Vec<String> = goals.iter().map(|g| g.canonical()).collect();
                format!("({})", parts.join(" OR "))
            }
        }
    }
}

/// A single resource target.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResourceTarget {
    /// Type of resource.
    pub metric: Metric,
    /// Target value (in canonical units: bytes, fraction, count).
    pub value: f64,
    /// Comparator (direction of the goal).
    pub comparator: Comparator,
    /// Optional: specific port number for port goals.
    pub port: Option<u16>,
    /// A directory on the filesystem to reclaim. None selects the filesystem
    /// containing the caller's current directory, resolved during observation.
    /// Omit absent fields so older saved goals retain their canonical hashes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_path: Option<String>,
}

impl ResourceTarget {
    pub fn canonical(&self) -> String {
        match self.metric {
            Metric::Memory => format!("memory {} {:.0} bytes", self.comparator, self.value),
            Metric::AvailableMemory => {
                format!("available-mem {} {:.0}B", self.comparator, self.value)
            }
            Metric::Cpu => format!("cpu {} {:.2}%", self.comparator, self.value * 100.0),
            Metric::Port => format!("release port {}", self.port.unwrap_or(0)),
            Metric::FileDescriptors => format!("fds {} {:.0}", self.comparator, self.value),
            Metric::ProcessCount => {
                format!("processes {} {:.0}", self.comparator, self.value)
            }
            Metric::Disk => {
                let scope = self.disk_path.as_ref().map_or_else(String::new, |path| {
                    format!(" on {}", serde_json::Value::String(path.clone()))
                });
                format!("free-disk {:.0}B{scope}", self.value)
            }
        }
    }

    /// Inclusive byte floor for an absolute available-memory request. Keep the
    /// original threshold and comparison in the AST, and convert strict bounds
    /// only when doing arithmetic on the discrete byte measurement. Restrict
    /// inputs to exactly representable integers before feeding the optimizer.
    pub fn available_memory_floor(&self) -> Result<u64, &'static str> {
        if self.metric != Metric::AvailableMemory
            || !self.value.is_finite()
            || self.value < 0.0
            || self.value >= (1_u64 << 53) as f64
            || self.value.fract() != 0.0
            || self.port.is_some()
            || self.disk_path.is_some()
        {
            return Err(
                "available-memory targets require an exact nonnegative byte threshold below 2^53",
            );
        }
        let bytes = self.value as u64;
        match self.comparator {
            Comparator::AtLeast => Ok(bytes),
            Comparator::GreaterThan => bytes
                .checked_add(1)
                .filter(|floor| *floor < 1_u64 << 53)
                .ok_or("strict available-memory target exceeds the exact byte range"),
            _ => Err("available-memory targets require > or >="),
        }
    }
}

/// Resource metric type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Metric {
    Memory,
    /// Host capacity available after actions, rather than a recovery delta.
    AvailableMemory,
    Cpu,
    Port,
    FileDescriptors,
    ProcessCount,
    Disk,
}

/// Goal comparator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Comparator {
    /// Free at least this amount (>=).
    FreeAtLeast,
    /// Reduce below this amount (<=).
    ReduceBelow,
    /// Release (exact match, for ports).
    Release,
    /// An absolute observed amount at least this threshold (>=).
    AtLeast,
    /// An absolute observed amount strictly greater than this threshold (>).
    GreaterThan,
}

impl std::fmt::Display for Comparator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::FreeAtLeast => write!(f, "free>="),
            Self::ReduceBelow => write!(f, "<="),
            Self::Release => write!(f, "release"),
            Self::AtLeast => write!(f, ">="),
            Self::GreaterThan => write!(f, ">"),
        }
    }
}

/// Error from goal parsing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum GoalParseError {
    /// Empty input.
    EmptyInput,
    /// Unrecognized goal format.
    UnrecognizedFormat(String),
    /// Invalid unit.
    InvalidUnit(String),
    /// Invalid number.
    InvalidNumber(String),
    /// Invalid port number.
    InvalidPort(String),
    /// Disk scope is not a valid absolute directory path.
    InvalidDiskPath(String),
    /// Ambiguous input.
    Ambiguous(String),
}

impl std::fmt::Display for GoalParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmptyInput => write!(f, "Empty goal string"),
            Self::UnrecognizedFormat(s) => {
                write!(
                    f,
                    "Unrecognized goal format: \"{}\". Try: \"relieve\", \"cpu-pressure\", \"mem-pressure\", \"io-pressure\", \"free 4GB RAM\", \"available-mem >= 4GB\", \"free-disk 4GB on /data\", \"reduce CPU below 50%\", \"release port 3000\", \"free 100 FDs\", \"free 10 processes\", \"processes < 100\"",
                    s
                )
            }
            Self::InvalidUnit(u) => write!(f, "Invalid unit: \"{}\". Use: B, KB, MB, GB, TB", u),
            Self::InvalidNumber(n) => write!(f, "Invalid number: \"{}\"", n),
            Self::InvalidPort(p) => write!(f, "Invalid port: \"{}\" (must be 1-65535)", p),
            Self::InvalidDiskPath(path) => write!(
                f,
                "Invalid disk path: {path:?}; use an absolute directory path, optionally JSON-quoted"
            ),
            Self::Ambiguous(s) => write!(f, "Ambiguous goal: \"{}\"", s),
        }
    }
}

/// Parse a goal string into a structured Goal.
///
/// Supported formats:
/// - "relieve", "cpu-pressure", "mem-pressure", "io-pressure", "swap"
/// - "cpu-pressure < 5%", "mem-pressure <= 2.5%", "io-pressure < 10%"
/// - "load-ratio < 1" (one-minute host load divided by online logical CPUs)
/// - "swap < 512MiB" or "swap <= 0B" (whole-host used swap)
/// - "free 4GB RAM"
/// - "free 500MB memory"
/// - "available-mem > 4GB" or "available-mem >= 4 GB" (observed host MemAvailable)
/// - "reduce CPU below 50%"
/// - "CPU < 50%" or "CPU <= 50%" (whole-host capacity)
/// - "free 20% CPU"
/// - "release port 3000"
/// - "free port 3000"
/// - "free 100 FDs"
/// - "free 50 file descriptors"
/// - "free 10 processes" (departures from the observed process table)
/// - "processes < 100" or "processes <= 100" (full census, including protected processes)
/// - "reduce processes below 100"
/// - "free-disk 4GB" (filesystem containing the current directory)
/// - "free-disk 4 GB on /data" (one filesystem per goal request)
/// - Composition: "free 4GB RAM AND release port 3000"
///
/// Use parentheses when mixing operators, for example
/// "(free 1GB RAM AND free 20 FDs) OR release port 3000".
/// Unknown qualifiers and ambiguous ungrouped combinations are rejected.
pub fn parse_goal(input: &str) -> Result<Goal, GoalParseError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(GoalParseError::EmptyInput);
    }

    let lower = trimmed.to_ascii_lowercase();
    if lower == "relieve" {
        return Ok(Goal::Relieve(ReliefGoal::All));
    }
    for scope in [
        ReliefGoal::Cpu,
        ReliefGoal::Memory,
        ReliefGoal::Io,
        ReliefGoal::Load,
        ReliefGoal::Swap,
    ] {
        if let Some(rest) = lower.strip_prefix(scope.canonical()) {
            let rest = rest.trim_start();
            if rest.is_empty() && scope != ReliefGoal::Load {
                return Ok(Goal::Relieve(scope));
            }
            let (value, inclusive) = rest
                .strip_prefix("<=")
                .map(|v| (v, true))
                .or_else(|| rest.strip_prefix('<').map(|v| (v, false)))
                .ok_or_else(|| GoalParseError::UnrecognizedFormat(trimmed.into()))?;
            if scope == ReliefGoal::Swap {
                let bytes = parse_exact_bytes(value.trim())?;
                if bytes == 0 && !inclusive {
                    return Err(GoalParseError::InvalidNumber(value.trim().into()));
                }
                return Ok(Goal::PressureBelow(PressureTarget::SwapUsed {
                    bytes,
                    inclusive,
                }));
            }
            if scope == ReliefGoal::Load {
                let ratio = value
                    .trim()
                    .parse::<f64>()
                    .ok()
                    .filter(|v| v.is_finite() && *v >= 0.0)
                    .ok_or_else(|| GoalParseError::InvalidNumber(value.trim().into()))?;
                return Ok(Goal::PressureBelow(PressureTarget::LoadRatio {
                    ratio,
                    inclusive,
                }));
            }
            let percent = value
                .trim()
                .strip_suffix('%')
                .and_then(|v| v.trim().parse::<f64>().ok())
                .filter(|v| (0.0..=100.0).contains(v))
                .ok_or_else(|| GoalParseError::InvalidNumber(value.trim().into()))?;
            return Ok(Goal::PressureBelow(PressureTarget::Psi {
                scope,
                percent,
                inclusive,
            }));
        }
    }

    let goal = parse_resource_expression(trimmed, 0)?;
    goal.disk_target()?;
    // Refuse a combinatorial request at parse time, before collecting evidence.
    if let Goal::And(parts) | Goal::Or(parts) = &goal {
        if parts.iter().any(|part| !matches!(part, Goal::Target(_))) {
            goal.resource_alternatives()?;
        }
    }
    Ok(goal)
}

const MAX_GOAL_DEPTH: usize = 16;

fn disk_target_in(goals: &[Goal]) -> Result<Option<&ResourceTarget>, GoalParseError> {
    let mut found = None;
    for goal in goals {
        if let Some(target) = goal.disk_target()? {
            if found.is_some() {
                return Err(GoalParseError::Ambiguous(
                    "Use one disk target per request so planned and measured recovery share one filesystem"
                        .to_string(),
                ));
            }
            found = Some(target);
        }
    }
    Ok(found)
}

/// Split only at the current grouping level, preserving literal path bytes.
fn parse_resource_expression(input: &str, depth: usize) -> Result<Goal, GoalParseError> {
    if depth > MAX_GOAL_DEPTH {
        return Err(GoalParseError::Ambiguous(
            "Goal nesting exceeds 16 levels".into(),
        ));
    }
    let input = input.trim();
    let bytes = input.as_bytes();
    let mut parts = Vec::new();
    let mut operator = None;
    let mut start = 0;
    let mut nesting = 0;
    let mut wrapped = false;
    let mut quoted = false;
    let mut escaped = false;
    let mut pos = 0;
    while pos < bytes.len() {
        let byte = bytes[pos];
        if escaped {
            escaped = false;
        } else if quoted && byte == b'\\' {
            escaped = true;
        } else if byte == b'"' {
            quoted = !quoted;
        } else if !quoted {
            if byte == b'(' && (nesting != 0 || input[start..pos].trim().is_empty()) {
                nesting += 1;
            } else if byte == b')' && nesting != 0 {
                nesting -= 1;
                wrapped =
                    nesting == 0 && start == 0 && input.starts_with('(') && pos + 1 == bytes.len();
            } else if nesting == 0 && byte == b' ' {
                let rest = &bytes[pos..];
                let separator =
                    [b" AND ".as_slice(), b" OR ".as_slice()]
                        .into_iter()
                        .find(|word| {
                            rest.get(..word.len())
                                .is_some_and(|prefix| prefix.eq_ignore_ascii_case(word))
                        });
                if let Some(word) = separator {
                    let conjunction = word == b" AND ";
                    if operator.is_some_and(|prev| prev != conjunction) {
                        return Err(GoalParseError::Ambiguous(
                            "Use parentheses when combining AND and OR in a goal".into(),
                        ));
                    }
                    operator = Some(conjunction);
                    parts.push(&input[start..pos]);
                    pos += word.len();
                    start = pos;
                    continue;
                }
            }
        }
        pos += 1;
    }
    if nesting != 0 {
        return Err(GoalParseError::UnrecognizedFormat(input.into()));
    }
    if let Some(conjunction) = operator {
        parts.push(&input[start..]);
        let children = parts
            .into_iter()
            .map(|part| parse_resource_expression(part, depth))
            .collect::<Result<_, _>>()?;
        Ok(if conjunction {
            Goal::And(children)
        } else {
            Goal::Or(children)
        })
    } else if wrapped {
        parse_resource_expression(&input[1..input.len() - 1], depth + 1)
    } else {
        parse_single_goal(input).map(Goal::Target)
    }
}

fn parse_single_goal(input: &str) -> Result<ResourceTarget, GoalParseError> {
    if input
        .split_whitespace()
        .next()
        .is_some_and(|word| word.eq_ignore_ascii_case("free-disk"))
    {
        return parse_disk_goal(input);
    }
    let lower = input.to_lowercase();
    let tokens: Vec<&str> = lower.split_whitespace().collect();

    if tokens.is_empty() {
        return Err(GoalParseError::EmptyInput);
    }

    if let Some(rest) = lower.strip_prefix("available-mem") {
        let rest = rest.trim_start();
        let (amount, comparator) = rest
            .strip_prefix(">=")
            .map(|amount| (amount, Comparator::AtLeast))
            .or_else(|| {
                rest.strip_prefix('>')
                    .map(|amount| (amount, Comparator::GreaterThan))
            })
            .ok_or_else(|| GoalParseError::UnrecognizedFormat(input.to_string()))?;
        let target = ResourceTarget {
            metric: Metric::AvailableMemory,
            value: parse_exact_bytes(amount.trim())? as f64,
            comparator,
            port: None,
            disk_path: None,
        };
        target
            .available_memory_floor()
            .map_err(|_| GoalParseError::InvalidNumber(amount.trim().to_string()))?;
        return Ok(target);
    }

    // "release port <N>" / "free port <N>"
    if tokens.len() == 3 && matches!(tokens[0], "release" | "free") && tokens[1] == "port" {
        let port_str = tokens[2];
        let port: u16 = port_str
            .parse()
            .map_err(|_| GoalParseError::InvalidPort(port_str.to_string()))?;
        if port == 0 {
            return Err(GoalParseError::InvalidPort(port_str.to_string()));
        }
        return Ok(ResourceTarget {
            metric: Metric::Port,
            value: port as f64,
            comparator: Comparator::Release,
            port: Some(port),
            disk_path: None,
        });
    }

    // "CPU < <N>%" / "CPU <= <N>%", including compact forms.
    if let Some(rest) = lower.strip_prefix("cpu") {
        let rest = rest.trim_start();
        if let Some(amount) = rest.strip_prefix("<=").or_else(|| rest.strip_prefix('<')) {
            return Ok(ResourceTarget {
                metric: Metric::Cpu,
                value: parse_cpu_fraction(amount.trim())?,
                comparator: Comparator::ReduceBelow,
                port: None,
                disk_path: None,
            });
        }
    }

    // Process counts are discrete: < N means at most N - 1. Preserve that
    // distinction when converting to the optimizer's inclusive upper bound.
    if let Some(rest) = lower.strip_prefix("processes") {
        let rest = rest.trim_start();
        if let Some(amount) = rest.strip_prefix("<=") {
            return process_count_target(amount.trim(), Comparator::ReduceBelow, false);
        }
        if let Some(amount) = rest.strip_prefix('<') {
            return process_count_target(amount.trim(), Comparator::ReduceBelow, true);
        }
    }
    if tokens.len() == 4
        && tokens[0] == "reduce"
        && tokens[1] == "processes"
        && tokens[2] == "below"
    {
        return process_count_target(tokens[3], Comparator::ReduceBelow, true);
    }

    // "reduce CPU below <N>%"
    if tokens.len() == 4 && tokens[0] == "reduce" && tokens[1] == "cpu" && tokens[2] == "below" {
        return Ok(ResourceTarget {
            metric: Metric::Cpu,
            value: parse_cpu_fraction(tokens[3])?,
            comparator: Comparator::ReduceBelow,
            port: None,
            disk_path: None,
        });
    }

    // "free <N><unit> RAM/memory" or "free <N>% CPU" or "free <N> FDs"
    if tokens.len() >= 3 && tokens[0] == "free" {
        let amount_str = tokens[1];

        if tokens.len() == 3 && matches!(tokens[2], "process" | "processes") {
            return process_count_target(amount_str, Comparator::FreeAtLeast, false);
        }

        // CPU percentage: "free 20% CPU"
        if tokens.len() == 3 && amount_str.ends_with('%') && tokens[2] == "cpu" {
            return Ok(ResourceTarget {
                metric: Metric::Cpu,
                value: parse_cpu_fraction(amount_str)?,
                comparator: Comparator::FreeAtLeast,
                port: None,
                disk_path: None,
            });
        }

        // FDs: "free 100 FDs" or "free 100 file descriptors"
        if (tokens.len() == 3 && matches!(tokens[2], "fds" | "fd"))
            || (tokens.len() == 4 && tokens[2] == "file" && tokens[3] == "descriptors")
        {
            let n: f64 = amount_str
                .parse()
                .map_err(|_| GoalParseError::InvalidNumber(amount_str.to_string()))?;
            return Ok(ResourceTarget {
                metric: Metric::FileDescriptors,
                value: n,
                comparator: Comparator::FreeAtLeast,
                port: None,
                disk_path: None,
            });
        }

        // Memory: "free 4GB RAM" or "free 500MB memory"
        if tokens.len() == 3 && matches!(tokens[2], "ram" | "memory" | "mem") {
            let bytes = parse_memory_amount(amount_str)?;
            return Ok(ResourceTarget {
                metric: Metric::Memory,
                value: bytes,
                comparator: Comparator::FreeAtLeast,
                port: None,
                disk_path: None,
            });
        }

        // Try to parse as memory with unit embedded: "free 4gb" (no resource word)
        if let Ok(_bytes) = parse_memory_amount(amount_str) {
            // Ambiguous without resource qualifier — check if there's a trailing qualifier
            return Err(GoalParseError::Ambiguous(format!(
                "\"free {}\" - did you mean \"free {} RAM\" or \"free {} FDs\"?",
                amount_str, amount_str, amount_str
            )));
        }
    }

    Err(GoalParseError::UnrecognizedFormat(input.to_string()))
}

fn process_count_target(
    amount: &str,
    comparator: Comparator,
    strict_upper_bound: bool,
) -> Result<ResourceTarget, GoalParseError> {
    // A process count is an integer bounded by the PID representation; this
    // also rejects NaN, infinity, fractional counts and lossy f64 rounding.
    let invalid = || GoalParseError::InvalidNumber(amount.to_string());
    let count = amount.parse::<u32>().map_err(|_| invalid())?;
    let count = if strict_upper_bound {
        count.checked_sub(1).ok_or_else(invalid)?
    } else {
        count
    };
    Ok(ResourceTarget {
        metric: Metric::ProcessCount,
        value: f64::from(count),
        comparator,
        port: None,
        disk_path: None,
    })
}

fn parse_disk_goal(input: &str) -> Result<ResourceTarget, GoalParseError> {
    let rest = input
        .split_once(char::is_whitespace)
        .map(|(_, rest)| rest.trim())
        .ok_or_else(|| GoalParseError::UnrecognizedFormat(input.to_string()))?;
    let lower = rest.to_ascii_lowercase();
    let (amount, path) = match lower.find(" on ") {
        Some(at) => (&rest[..at], Some(rest[at + 4..].trim())),
        None => (rest, None),
    };
    let words: Vec<_> = amount.split_whitespace().collect();
    if words.is_empty() || words.len() > 2 {
        return Err(GoalParseError::UnrecognizedFormat(input.to_string()));
    }
    if words.len() == 2 && !words[1].bytes().all(|byte| byte.is_ascii_alphabetic()) {
        return Err(GoalParseError::InvalidUnit(words[1].to_string()));
    }
    let amount = words.join("");
    let bytes = parse_memory_amount(&amount)?;
    if !bytes.is_finite() || bytes < 0.0 || bytes >= u64::MAX as f64 {
        return Err(GoalParseError::InvalidNumber(amount));
    }
    let disk_path = path
        .map(|path| {
            let decoded = if path.starts_with('"') {
                serde_json::from_str::<String>(path)
                    .map_err(|_| GoalParseError::InvalidDiskPath(path.to_string()))?
            } else {
                path.to_string()
            };
            if !decoded.starts_with('/')
                || decoded.chars().any(char::is_control)
                || decoded.len() > 4096
            {
                return Err(GoalParseError::InvalidDiskPath(decoded));
            }
            Ok(decoded)
        })
        .transpose()?;
    Ok(ResourceTarget {
        metric: Metric::Disk,
        value: bytes.ceil(),
        comparator: Comparator::FreeAtLeast,
        port: None,
        disk_path,
    })
}

/// CPU goals are fractions of the whole host, not percentages of one core.
fn parse_cpu_fraction(amount: &str) -> Result<f64, GoalParseError> {
    let number = amount.strip_suffix('%').unwrap_or(amount);
    let percent = number
        .parse::<f64>()
        .ok()
        .filter(|value| value.is_finite() && (0.0..=100.0).contains(value))
        .ok_or_else(|| GoalParseError::InvalidNumber(amount.to_string()))?;
    Ok(percent / 100.0)
}

/// Parse an exact byte threshold representable in saved host metric windows.
fn parse_exact_bytes(input: &str) -> Result<u64, GoalParseError> {
    let invalid = || GoalParseError::InvalidNumber(input.to_owned());
    let end = input
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(input.len());
    let (number, unit) = input.split_at(end);
    if number.is_empty() || !unit.trim().bytes().all(|b| b.is_ascii_alphabetic()) {
        return Err(invalid());
    }
    let (whole, fraction) = number.split_once('.').unwrap_or((number, ""));
    let fraction = fraction.trim_end_matches('0');
    let scale = 10u128
        .checked_pow(fraction.len().try_into().map_err(|_| invalid())?)
        .ok_or_else(invalid)?;
    let units = parse_memory_amount(&format!("1{}", unit.trim()))? as u128;
    let digits = format!("{whole}{fraction}")
        .parse::<u128>()
        .map_err(|_| invalid())?;
    let scaled = digits.checked_mul(units).ok_or_else(invalid)?;
    if scaled % scale != 0 || scaled / scale >= 1u128 << 53 {
        return Err(invalid());
    }
    Ok((scaled / scale) as u64)
}

/// Parse a memory amount string like "4GB", "500MB", "1024B" into bytes.
fn parse_memory_amount(s: &str) -> Result<f64, GoalParseError> {
    let s = s.to_lowercase();

    // Find the boundary between number and unit.
    let num_end = s
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(s.len());

    if num_end == 0 {
        return Err(GoalParseError::InvalidNumber(s));
    }

    let num_str = &s[..num_end];
    let unit_str = s[num_end..].trim();

    let num: f64 = num_str
        .parse()
        .map_err(|_| GoalParseError::InvalidNumber(num_str.to_string()))?;

    let multiplier = match unit_str {
        "" | "b" | "bytes" => 1.0,
        "k" | "kb" | "kib" => 1024.0,
        "m" | "mb" | "mib" => 1024.0 * 1024.0,
        "g" | "gb" | "gib" => 1024.0 * 1024.0 * 1024.0,
        "t" | "tb" | "tib" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        _ => return Err(GoalParseError::InvalidUnit(unit_str.to_string())),
    };

    Ok(num * multiplier)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn available_memory_goals_preserve_exact_absolute_bounds_and_compose() {
        for (input, bytes, comparator, floor) in [
            (
                "available-mem > 4GB",
                4_294_967_296_u64,
                Comparator::GreaterThan,
                4_294_967_297_u64,
            ),
            (
                "AVAILABLE-MEM>=1.5 GiB",
                1_610_612_736,
                Comparator::AtLeast,
                1_610_612_736,
            ),
            ("available-mem >= 0B", 0, Comparator::AtLeast, 0),
            ("available-mem > 0B", 0, Comparator::GreaterThan, 1),
            (
                "available-mem >= 9007199254740991B",
                (1_u64 << 53) - 1,
                Comparator::AtLeast,
                (1_u64 << 53) - 1,
            ),
        ] {
            let goal = parse_goal(input).unwrap();
            let Goal::Target(target) = &goal else {
                panic!("absolute target")
            };
            assert_eq!(target.metric, Metric::AvailableMemory);
            assert_eq!(target.value, bytes as f64);
            assert_eq!(target.comparator, comparator);
            assert_eq!(target.available_memory_floor(), Ok(floor));
            assert_eq!(parse_goal(&goal.canonical()).unwrap(), goal);
            assert_eq!(
                serde_json::from_value::<Goal>(serde_json::to_value(&goal).unwrap()).unwrap(),
                goal
            );
        }
        assert!(
            matches!(parse_goal("available-mem >= 4GB AND free port 8080"), Ok(Goal::And(parts)) if parts.len() == 2)
        );
        assert!(
            matches!(parse_goal("free 2 processes OR available-mem > 4GB"), Ok(Goal::Or(parts)) if parts.len() == 2)
        );
    }

    #[test]
    fn available_memory_goals_reject_lossy_and_invalid_thresholds() {
        for input in [
            "available-mem > -1GB",
            "available-mem >= NaNB",
            "available-mem >= infB",
            "available-mem >= 0.1B",
            "available-mem >= 9007199254740992B",
            "available-mem > 9007199254740991B",
            "available-mem >= 18446744073709551616B",
            "available-mem >= 1GB trailing",
            "available-mem <= 1GB",
            "available-memory >= 1GB",
        ] {
            assert!(parse_goal(input).is_err(), "{input}");
        }
        let Goal::Target(mut target) = parse_goal("available-mem >= 1GB").unwrap() else {
            panic!("target")
        };
        for value in [-1.0, f64::NAN, f64::INFINITY, 0.5, (1_u64 << 53) as f64] {
            target.value = value;
            assert!(target.available_memory_floor().is_err());
        }
        target.value = 1.0;
        target.comparator = Comparator::FreeAtLeast;
        assert!(
            target.available_memory_floor().is_err(),
            "typed targets also preserve absolute semantics"
        );
    }

    #[test]
    fn disk_goals_bind_one_preserved_path_and_roundtrip() {
        for (input, expected_bytes, path) in [
            ("free-disk 1.5GB", 1_610_612_736.0, None),
            (
                "FREE-DISK 2 GiB on /Data/Builds",
                2_147_483_648.0,
                Some("/Data/Builds"),
            ),
            ("free-disk 0B on /", 0.0, Some("/")),
            (
                r#"free-disk 1MB on "/dåta/Build AND Cache""#,
                1_048_576.0,
                Some("/dåta/Build AND Cache"),
            ),
        ] {
            let goal = parse_goal(input).unwrap();
            let target = goal.disk_target().unwrap().unwrap();
            assert_eq!(target.metric, Metric::Disk);
            assert_eq!(target.value, expected_bytes);
            assert_eq!(target.disk_path.as_deref(), path);
            assert_eq!(target.port, None);
            assert_eq!(parse_goal(&goal.canonical()).unwrap(), goal);
            assert_eq!(
                serde_json::from_str::<Goal>(&serde_json::to_string(&goal).unwrap()).unwrap(),
                goal
            );
        }
    }

    #[test]
    fn disk_composition_keeps_filesystem_scope_unambiguous() {
        let goal = parse_goal(r#"free-disk 1GB on "/Build AND Cache" AND free 2GB RAM"#).unwrap();
        assert_eq!(
            goal.disk_target().unwrap().unwrap().disk_path.as_deref(),
            Some("/Build AND Cache")
        );
        for input in [
            "free-disk 1GB on /data AND free-disk 2GB on /other",
            "free-disk 1GB OR free-disk 2GB",
            "free-disk -1GB",
            "free-disk NaNGB",
            "free-disk 18446744073709551616B",
            "free-disk 1 2GB",
            "free-disk 1GB on relative",
            "free-disk 1GB on",
            r#"free-disk 1GB on "/data" trailing"#,
            "free-disk 1GB on /bad\npath",
        ] {
            assert!(parse_goal(input).is_err(), "accepted {input:?}");
        }
        let typed = Goal::And(vec![
            parse_goal("free-disk 1GB").unwrap(),
            parse_goal("free-disk 2GB").unwrap(),
        ]);
        assert!(typed.disk_target().is_err());
    }

    #[test]
    fn older_goal_json_does_not_gain_an_empty_disk_scope() {
        let original = serde_json::json!({
            "metric": "Memory", "value": 4096.0,
            "comparator": "FreeAtLeast", "port": null,
        });
        let target: ResourceTarget = serde_json::from_value(original.clone()).unwrap();
        assert_eq!(target.disk_path, None);
        assert_eq!(serde_json::to_value(target).unwrap(), original);
    }

    #[test]
    fn pressure_goals_round_trip_without_implying_resource_targets() {
        for (input, scope) in [
            ("relieve", ReliefGoal::All),
            ("cpu-pressure", ReliefGoal::Cpu),
            ("mem-pressure", ReliefGoal::Memory),
            ("io-pressure", ReliefGoal::Io),
        ] {
            let goal = Goal::Relieve(scope);
            assert_eq!(
                parse_goal(&format!("  {}  ", input.to_ascii_uppercase())),
                Ok(goal.clone())
            );
            assert_eq!(parse_goal(&goal.canonical()), Ok(goal.clone()));
            let encoded = serde_json::to_string(&goal).unwrap();
            assert_eq!(serde_json::from_str::<Goal>(&encoded).unwrap(), goal);
        }
        for input in [
            "relieve AND free 4GB RAM",
            "cpu-pressure OR free 10% CPU",
            "relieve extra",
            "io-pressure 10%",
        ] {
            assert!(parse_goal(input).is_err(), "{input}");
        }
    }

    #[test]
    fn pressure_bounds_round_trip_and_preserve_threshold_equality() {
        for (input, canonical, scope, equal) in [
            (
                "CPU-PRESSURE<5%",
                "cpu-pressure < 5%",
                ReliefGoal::Cpu,
                false,
            ),
            (
                "mem-pressure  <= 2.50 %",
                "mem-pressure <= 2.5%",
                ReliefGoal::Memory,
                true,
            ),
            ("io-pressure<=0%", "io-pressure <= 0%", ReliefGoal::Io, true),
        ] {
            let goal = parse_goal(input).unwrap();
            assert_eq!(goal.canonical(), canonical);
            assert_eq!(parse_goal(canonical).unwrap(), goal);
            assert_eq!(goal.relief_scope(), Some(scope));
            let Goal::PressureBelow(target) = goal else {
                panic!("expected pressure target")
            };
            assert_eq!(target.meets(target.limit()), equal);
        }
        for invalid in [
            "cpu-pressure < 4",
            "io-pressure < -1%",
            "mem-pressure <= 101%",
            "cpu-pressure < NaN%",
            "cpu-pressure < inf%",
            "relieve < 5%",
            "io-pressure > 0%",
            "io-pressure < 5% AND cpu-pressure",
            "cpu-pressure < 2% OR free 1GB RAM",
        ] {
            assert!(parse_goal(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn load_ratio_targets_are_dimensionless_and_preserve_saved_psi_goals() {
        for (input, canonical, equal) in [
            ("LOAD-RATIO<1.250", "load-ratio < 1.25", false),
            ("load-ratio <= 101", "load-ratio <= 101", true),
        ] {
            let goal = parse_goal(input).unwrap();
            assert_eq!(goal.canonical(), canonical);
            assert_eq!(parse_goal(canonical).unwrap(), goal);
            assert_eq!(goal.relief_scope(), Some(ReliefGoal::Load));
            let saved = serde_json::to_value(&goal).unwrap();
            assert_eq!(serde_json::from_value::<Goal>(saved).unwrap(), goal);
            let Goal::PressureBelow(target) = goal else {
                panic!("expected load threshold")
            };
            assert_eq!(target.meets(target.limit()), equal);
        }
        let legacy =
            serde_json::json!({"PressureBelow":{"scope":"cpu","percent":5.0,"inclusive":false}});
        let psi = parse_goal("cpu-pressure < 5%").unwrap();
        assert_eq!(serde_json::from_value::<Goal>(legacy.clone()).unwrap(), psi);
        assert_eq!(serde_json::to_value(psi).unwrap(), legacy);
        for invalid in [
            "load-ratio",
            "load-ratio > 1",
            "load-ratio < 50%",
            "load-ratio < -1",
            "load-ratio < NaN",
            "load-ratio < inf",
            "load-ratio < 1 OR free 1GB RAM",
        ] {
            assert!(parse_goal(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn swap_limits_round_trip_as_exact_bytes_and_respect_equality() {
        let relief = parse_goal("swap").unwrap();
        assert_eq!(relief, Goal::Relieve(ReliefGoal::Swap));
        assert_eq!(parse_goal(&relief.canonical()).unwrap(), relief);
        let goal = parse_goal("SWAP < 0.5 KiB").unwrap();
        assert_eq!(goal.canonical(), "swap < 512B");
        assert_eq!(parse_goal(&goal.canonical()).unwrap(), goal);
        let Goal::PressureBelow(target) = goal else {
            unreachable!()
        };
        assert_eq!(target.required_swap_reduction(512.0), Some(1));
        assert_eq!(target.required_swap_reduction(511.0), Some(0));
        let Goal::PressureBelow(zero) = parse_goal("swap <= 0B").unwrap() else {
            unreachable!()
        };
        assert!(zero.meets(0.0));
        for invalid in [
            "swap < 0B",
            "swap < 3%",
            "swap < 1 2",
            "swap < -3B",
            "swap < .5B",
            "swap < NaN",
            "swap < 9007199254740992B",
        ] {
            assert!(parse_goal(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn test_free_memory() {
        let goal = parse_goal("free 4GB RAM").unwrap();
        if let Goal::Target(t) = goal {
            assert_eq!(t.metric, Metric::Memory);
            assert_eq!(t.comparator, Comparator::FreeAtLeast);
            assert!((t.value - 4.0 * 1024.0 * 1024.0 * 1024.0).abs() < 1.0);
        } else {
            panic!("Expected Target");
        }
    }

    #[test]
    fn test_free_memory_mb() {
        let goal = parse_goal("free 500MB memory").unwrap();
        if let Goal::Target(t) = goal {
            assert_eq!(t.metric, Metric::Memory);
            assert!((t.value - 500.0 * 1024.0 * 1024.0).abs() < 1.0);
        } else {
            panic!("Expected Target");
        }
    }

    #[test]
    fn test_reduce_cpu() {
        let goal = parse_goal("reduce CPU below 50%").unwrap();
        if let Goal::Target(t) = goal {
            assert_eq!(t.metric, Metric::Cpu);
            assert_eq!(t.comparator, Comparator::ReduceBelow);
            assert!((t.value - 0.5).abs() < 0.01);
        } else {
            panic!("Expected Target");
        }
    }

    #[test]
    fn test_free_cpu() {
        let goal = parse_goal("free 20% CPU").unwrap();
        if let Goal::Target(t) = goal {
            assert_eq!(t.metric, Metric::Cpu);
            assert_eq!(t.comparator, Comparator::FreeAtLeast);
            assert!((t.value - 0.2).abs() < 0.01);
        } else {
            panic!("Expected Target");
        }
    }

    #[test]
    fn cpu_threshold_aliases_and_canonical_form_round_trip() {
        let expected = parse_goal("reduce CPU below 50%").unwrap();
        for input in ["CPU < 50%", "cpu<=50%", "CpU <= 50%"] {
            assert_eq!(parse_goal(input).unwrap(), expected, "{input}");
        }
        assert_eq!(parse_goal(&expected.canonical()).unwrap(), expected);
        let combined = parse_goal("CPU < 80% AND free 4GB RAM").unwrap();
        assert!(matches!(combined, Goal::And(parts) if parts.len() == 2));
    }

    #[test]
    fn cpu_targets_are_finite_whole_host_percentages() {
        for amount in ["-1", "100.1", "NaN", "inf", "1e309", "20%", "20 extra"] {
            for input in [
                format!("CPU < {amount}%"),
                format!("reduce CPU below {amount}%"),
                format!("free {amount}% CPU"),
            ] {
                assert!(parse_goal(&input).is_err(), "{input}");
            }
        }
        assert!(parse_goal("CPU <= 0%").is_ok());
        assert!(parse_goal("CPU <= 100%").is_ok());
        assert!(parse_goal("reduce CPU below 50% extra").is_err());
        assert!(parse_goal("free 20% CPU extra").is_err());
    }

    #[test]
    fn test_release_port() {
        let goal = parse_goal("release port 3000").unwrap();
        if let Goal::Target(t) = goal {
            assert_eq!(t.metric, Metric::Port);
            assert_eq!(t.port, Some(3000));
        } else {
            panic!("Expected Target");
        }
    }

    #[test]
    fn free_port_is_the_same_goal_as_release_port() {
        for port in [1, 3000, 65535] {
            assert_eq!(
                parse_goal(&format!("FrEe PoRt {port}")),
                parse_goal(&format!("release port {port}")),
            );
        }
        assert!(parse_goal("free port 0").is_err());
        assert!(parse_goal("free port 65536").is_err());
        assert!(parse_goal("free port 3000 extra").is_err());
        let goal = parse_goal("free 10 FDs AND free port 3000").unwrap();
        assert!(matches!(goal, Goal::And(parts) if parts.len() == 2));
    }

    #[test]
    fn composite_invalid_unicode_does_not_corrupt_byte_offsets() {
        for input in ["ﬃ AND free port 3000", "ſ OR free port 3000"] {
            assert!(parse_goal(input).is_err());
        }
    }

    #[test]
    fn process_count_goals_preserve_discrete_upper_bounds() {
        for (input, comparator, value) in [
            ("free 10 processes", Comparator::FreeAtLeast, 10.0),
            ("FrEe 1 PrOcEsS", Comparator::FreeAtLeast, 1.0),
            ("free 0 processes", Comparator::FreeAtLeast, 0.0),
            ("processes < 100", Comparator::ReduceBelow, 99.0),
            ("processes<=100", Comparator::ReduceBelow, 100.0),
            ("reduce processes below 1", Comparator::ReduceBelow, 0.0),
            ("processes <= 0", Comparator::ReduceBelow, 0.0),
        ] {
            let Goal::Target(target) = parse_goal(input).unwrap() else {
                panic!("expected process-count target for {input}");
            };
            assert_eq!(target.metric, Metric::ProcessCount, "{input}");
            assert_eq!(target.comparator, comparator, "{input}");
            assert_eq!(target.value, value, "{input}");
            assert!(target.port.is_none());
            assert!(target.disk_path.is_none());
        }
        assert_eq!(
            parse_goal("processes < 100").unwrap().canonical(),
            "processes <= 99"
        );
        assert!(matches!(
            parse_goal("free 2 processes AND free 1GB RAM"),
            Ok(Goal::And(parts)) if parts.len() == 2
        ));
        assert!(matches!(
            parse_goal("processes < 100 OR free 20 FDs"),
            Ok(Goal::Or(parts)) if parts.len() == 2
        ));
    }

    #[test]
    fn process_count_goals_reject_impossible_and_inexact_counts() {
        for input in [
            "processes < 0",
            "reduce processes below 0",
            "free -1 processes",
            "free 1.5 processes",
            "free 1e3 processes",
            "free NaN processes",
            "free inf processes",
            "free 4294967296 processes",
            "processes <= -1",
            "processes < 1.5",
            "free 2 processes extra",
            "processes <= 2 extra",
        ] {
            assert!(parse_goal(input).is_err(), "{input}");
        }
        let Goal::Target(target) = parse_goal("free 4294967295 processes").unwrap() else {
            unreachable!();
        };
        assert_eq!(target.value, f64::from(u32::MAX));
    }

    #[test]
    fn test_free_fds() {
        let goal = parse_goal("free 100 FDs").unwrap();
        if let Goal::Target(t) = goal {
            assert_eq!(t.metric, Metric::FileDescriptors);
            assert!((t.value - 100.0).abs() < 0.01);
        } else {
            panic!("Expected Target");
        }
    }

    #[test]
    fn test_free_file_descriptors() {
        let goal = parse_goal("free 50 file descriptors").unwrap();
        if let Goal::Target(t) = goal {
            assert_eq!(t.metric, Metric::FileDescriptors);
            assert!((t.value - 50.0).abs() < 0.01);
        } else {
            panic!("Expected Target");
        }
    }

    #[test]
    fn memory_and_fd_targets_consume_every_token() {
        for target in [
            "free 4GB RAM",
            "free 500MB memory",
            "free 256B mem",
            "free 100 FDs",
            "free 1 fd",
            "free 50 file descriptors",
        ] {
            assert!(parse_goal(target).is_ok(), "valid target: {target}");
            for suffix in [
                " extra",
                " except important workloads",
                " on /data",
                " AND",
                " OR",
                " && release port 3000",
                " || release port 3000",
                "\tAND\trelease port 3000",
            ] {
                let input = format!("{target}{suffix}");
                assert!(parse_goal(&input).is_err(), "accepted {input:?}");
            }
        }

        // Exact matching must retain documented aliases, case folding and
        // whitespace within an individual target.
        let memory = parse_goal("free 4GB RAM").unwrap();
        for input in ["FrEe 4gb MeMoRy", " free\t4GB\tmem "] {
            assert_eq!(parse_goal(input), Ok(memory.clone()), "{input:?}");
        }
        let fds = parse_goal("free 50 FDs").unwrap();
        for input in ["free 50 fd", " FrEe\t50\tFiLe\tDeScRiPtOrS "] {
            assert_eq!(parse_goal(input), Ok(fds.clone()), "{input:?}");
        }
    }

    #[test]
    fn mixed_boolean_goals_never_discard_a_branch() {
        for input in [
            "free 4GB RAM OR release port 3000 AND free 100 FDs",
            "free 50 file descriptors OR free 20% CPU AND free 4GB RAM",
            "release port 3000 AND free 100 FDs OR free 4GB RAM",
            "free 4GB RAM and release port 3000 or free 100 FDs",
        ] {
            assert!(
                matches!(parse_goal(input), Err(GoalParseError::Ambiguous(_))),
                "mixed operators need an explicit refusal: {input}"
            );
        }
    }

    #[test]
    fn flat_compositions_preserve_all_targets_and_quoted_disk_paths() {
        let targets = ["free 4GB RAM", "release port 3000", "free 100 FDs"];
        let expected: Vec<_> = targets
            .iter()
            .map(|input| parse_goal(input).unwrap())
            .collect();
        assert_eq!(
            parse_goal(&targets.join(" AND ")),
            Ok(Goal::And(expected.clone()))
        );
        assert_eq!(parse_goal(&targets.join(" or ")), Ok(Goal::Or(expected)));

        let disk = r#"free-disk 1GB on "/Data/Build AND Cache OR Scratch""#;
        let expected = vec![
            parse_goal(disk).unwrap(),
            parse_goal("free 100 file descriptors").unwrap(),
        ];
        assert_eq!(
            parse_goal(&format!("{disk} AND free 100 file descriptors")),
            Ok(Goal::And(expected.clone()))
        );
        assert_eq!(
            parse_goal(&format!("{disk} OR free 100 file descriptors")),
            Ok(Goal::Or(expected))
        );
    }

    #[test]
    fn malformed_compositions_never_leave_an_executable_prefix() {
        for input in [
            "AND free 4GB RAM",
            "OR free 100 FDs",
            "free 4GB RAM AND AND free 100 FDs",
            "free 100 FDs OR OR free 4GB RAM",
            "free 4GB RAM AND OR release port 3000",
            "free 4GB RAM AND (free 100 FDs",
            "(free 4GB RAM OR free 100 FDs))",
            "(free 4GB RAM) trailing",
            "() OR free 4GB RAM",
            "free 4GB RAM garbage AND free 100 FDs",
            "release port 3000 OR free 100 file descriptors trailing",
        ] {
            assert!(parse_goal(input).is_err(), "accepted {input:?}");
        }
    }

    #[test]
    fn grouped_goals_expand_complete_branches_and_preserve_path_bytes() {
        let disk = r#"free-disk 1GB on "/Data/(Build) OR Cache""#;
        let goal = parse_goal(&format!(
            "(free port 80 OR free port 443) AND ({disk} OR free 2 FDs)"
        ))
        .unwrap();
        let alternatives = goal.resource_alternatives().unwrap();
        assert_eq!(alternatives.len(), 4);
        for (branch, (port, metric)) in alternatives.iter().zip([
            (80, Metric::Disk),
            (80, Metric::FileDescriptors),
            (443, Metric::Disk),
            (443, Metric::FileDescriptors),
        ]) {
            assert_eq!(branch.len(), 2);
            assert_eq!(branch[0].port, Some(port));
            assert_eq!(branch[1].metric, metric);
        }
        assert_eq!(
            goal.disk_target().unwrap().unwrap().disk_path.as_deref(),
            Some("/Data/(Build) OR Cache")
        );
        assert!(parse_goal(&format!("({disk} AND free 1 FD) OR {disk}")).is_err());
        let large = std::iter::repeat_n("(free port 80 OR free port 443)", 7)
            .collect::<Vec<_>>()
            .join(" AND ");
        assert!(matches!(
            parse_goal(&large),
            Err(GoalParseError::Ambiguous(_))
        ));
        let deep = format!("{}free 1 FD{}", "(".repeat(20), ")".repeat(20));
        assert!(parse_goal(&deep).is_err());
    }

    #[test]
    fn test_and_composition() {
        let goal = parse_goal("free 4GB RAM AND release port 3000").unwrap();
        if let Goal::And(goals) = goal {
            assert_eq!(goals.len(), 2);
        } else {
            panic!("Expected And");
        }
    }

    #[test]
    fn test_or_composition() {
        let goal = parse_goal("free 2GB RAM OR free 20% CPU").unwrap();
        if let Goal::Or(goals) = goal {
            assert_eq!(goals.len(), 2);
        } else {
            panic!("Expected Or");
        }
    }

    #[test]
    fn test_invalid_port() {
        let err = parse_goal("release port 0").unwrap_err();
        match err {
            GoalParseError::InvalidPort(_) => {}
            _ => panic!("Expected InvalidPort, got {:?}", err),
        }
    }

    #[test]
    fn test_invalid_unit() {
        let err = parse_goal("free 4XB RAM").unwrap_err();
        match err {
            GoalParseError::InvalidUnit(_) => {}
            _ => panic!("Expected InvalidUnit, got {:?}", err),
        }
    }

    #[test]
    fn test_empty_input() {
        let err = parse_goal("").unwrap_err();
        assert_eq!(err, GoalParseError::EmptyInput);
    }

    #[test]
    fn test_unrecognized_format() {
        let err = parse_goal("do something weird").unwrap_err();
        match err {
            GoalParseError::UnrecognizedFormat(_) => {}
            _ => panic!("Expected UnrecognizedFormat, got {:?}", err),
        }
    }

    #[test]
    fn test_canonical_roundtrip() {
        let goal = parse_goal("free 4GB RAM AND release port 8080").unwrap();
        let canonical = goal.canonical();
        assert!(canonical.contains("AND"));
        assert!(canonical.contains("memory"));
        assert!(canonical.contains("port 8080"));
    }

    #[test]
    fn test_deterministic_parsing() {
        let input = "free 2GB RAM AND reduce CPU below 70%";
        let g1 = parse_goal(input).unwrap();
        let g2 = parse_goal(input).unwrap();
        assert_eq!(g1.canonical(), g2.canonical());
    }

    #[test]
    fn test_case_insensitive() {
        let g1 = parse_goal("Free 4GB RAM").unwrap();
        let g2 = parse_goal("free 4gb ram").unwrap();
        assert_eq!(g1, g2);
    }
}
