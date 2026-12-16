//! Fleet discovery providers and configuration.
//!
//! Provides:
//! - Provider trait + registry with structured per-provider outcomes
//! - Static inventory provider and read-only OpenSSH config provider
//! - Feature-gated DNS discovery provider (SRV + explicit-port non-SRV)
//! - Capability-checked, bounded, paginated AWS, GCP, and Kubernetes providers
//! - Deterministic inventory merging preserving endpoint identity and transport safety

use crate::fleet::inventory::{
    host_patterns_match, AccessMethod, HostRecord, InventoryStatus, INVENTORY_SCHEMA_VERSION,
};
use crate::fleet::inventory::{load_inventory_from_path, FleetInventory, InventoryError};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};
use thiserror::Error;

pub const DISCOVERY_SCHEMA_VERSION: &str = "1.0.0";
pub const DEFAULT_DISCOVERY_TIMEOUT_MS: u64 = 5_000;
pub const DEFAULT_DISCOVERY_MAX_PAGES: usize = 32;
pub const DEFAULT_DISCOVERY_MAX_RECORDS: usize = 10_000;

/// Bounded execution limits enforced by discovery providers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveryBounds {
    pub timeout_ms: u64,
    pub max_pages: usize,
    pub max_records: usize,
}

impl Default for DiscoveryBounds {
    fn default() -> Self {
        Self {
            timeout_ms: DEFAULT_DISCOVERY_TIMEOUT_MS,
            max_pages: DEFAULT_DISCOVERY_MAX_PAGES,
            max_records: DEFAULT_DISCOVERY_MAX_RECORDS,
        }
    }
}

/// Outcome status of a single discovery provider execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderOutcomeStatus {
    Ok,
    Empty,
    Unavailable,
    Denied,
    TimedOut,
    Error,
}

impl ProviderOutcomeStatus {
    pub fn is_complete(self) -> bool {
        matches!(self, Self::Ok | Self::Empty)
    }
}

/// Overall completeness across all configured discovery providers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiscoveryCompleteness {
    /// Every configured provider completed cleanly.
    Complete,
    /// At least one provider completed cleanly, while at least one failed, timed out,
    /// was denied, or was unavailable.
    Partial,
    /// No configured provider completed cleanly.
    Unavailable,
}

/// Per-provider discovery diagnostic outcome (guaranteed credential-free).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderOutcome {
    pub provider: String,
    pub status: ProviderOutcomeStatus,
    pub host_count: usize,
    pub pages_fetched: usize,
    pub truncated: bool,
    pub duration_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Aggregated discovery result preserving inventory, completeness, and per-provider outcomes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveryReport {
    pub inventory: FleetInventory,
    pub completeness: DiscoveryCompleteness,
    pub outcomes: Vec<ProviderOutcome>,
}

/// Structured discovery payload returned by providers that track pagination.
#[derive(Debug, Clone)]
pub struct ProviderDiscoveryResult {
    pub inventory: FleetInventory,
    pub pages_fetched: usize,
    pub truncated: bool,
}

/// One page returned by a paginated inventory adapter.
#[derive(Debug, Clone)]
pub struct InventoryPage<T> {
    pub items: Vec<T>,
    pub next_page_token: Option<String>,
}

/// Errors returned by discovery providers.
#[derive(Debug, Error)]
pub enum DiscoveryError {
    #[error("inventory error: {0}")]
    Inventory(#[from] InventoryError),
    #[error("provider {provider:?} requires capability {capability:?}")]
    CapabilityMissing {
        provider: String,
        capability: String,
    },
    #[error("provider {provider:?} unavailable: {reason}")]
    Unavailable { provider: String, reason: String },
    #[error("provider {provider:?} access denied: {reason}")]
    Denied { provider: String, reason: String },
    #[error("provider {provider:?} timed out after {timeout_ms}ms")]
    TimedOut { provider: String, timeout_ms: u64 },
    #[error("{}", format_partial_discovery_error(report))]
    PartialDiscovery { report: Box<DiscoveryReport> },
    #[error("discovery error: {0}")]
    Other(String),
}

fn format_partial_discovery_error(report: &DiscoveryReport) -> String {
    let label = match report.completeness {
        DiscoveryCompleteness::Partial => "partial fleet discovery",
        DiscoveryCompleteness::Unavailable => "fleet discovery unavailable",
        DiscoveryCompleteness::Complete => "fleet discovery",
    };
    let details: Vec<String> = report
        .outcomes
        .iter()
        .filter(|outcome| !outcome.status.is_complete())
        .map(|outcome| {
            let status = match outcome.status {
                ProviderOutcomeStatus::Unavailable => "unavailable",
                ProviderOutcomeStatus::Denied => "denied",
                ProviderOutcomeStatus::TimedOut => "timed_out",
                ProviderOutcomeStatus::Error => "error",
                ProviderOutcomeStatus::Ok => "ok",
                ProviderOutcomeStatus::Empty => "empty",
            };
            match outcome.detail.as_deref() {
                Some(detail) if !detail.is_empty() => {
                    format!("{} ({status}): {detail}", outcome.provider)
                }
                _ => format!("{} ({status})", outcome.provider),
            }
        })
        .collect();
    if details.is_empty() {
        format!("{label}: discovery did not complete across all providers")
    } else {
        format!("{label}: {}", details.join("; "))
    }
}

/// Strip credential-like tokens, keys, and headers from diagnostic text so
/// provider outcomes and error messages never expose secrets.
pub fn sanitize_diagnostic_detail(raw: &str) -> String {
    const MAX_LEN: usize = 512;
    let collapsed: String = raw
        .chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect();
    let mut sanitized = collapsed.trim().to_string();
    if sanitized.contains("-----BEGIN ") {
        sanitized = redact_pem_blocks(&sanitized);
    }
    let mut out = Vec::new();
    let mut tokens = sanitized.split_whitespace().peekable();
    while let Some(token) = tokens.next() {
        let lower = token.to_ascii_lowercase();
        if lower == "bearer" || lower == "basic" || lower == "authorization:" {
            out.push(token.to_string());
            if tokens.next().is_some() {
                out.push("[REDACTED]".to_string());
            }
            continue;
        }
        if let Some(key) = split_sensitive_kv(token) {
            out.push(format!("{key}=[REDACTED]"));
            continue;
        }
        if looks_like_secret_token(token) {
            out.push("[REDACTED]".to_string());
            continue;
        }
        out.push(token.to_string());
    }
    let joined = out.join(" ");
    if joined.len() > MAX_LEN {
        let mut truncated = String::new();
        for ch in joined.chars() {
            if truncated.len() + ch.len_utf8() > MAX_LEN.saturating_sub(3) {
                break;
            }
            truncated.push(ch);
        }
        truncated.push_str("...");
        truncated
    } else {
        joined
    }
}

fn redact_pem_blocks(input: &str) -> String {
    let mut result = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find("-----BEGIN ") {
        result.push_str(&rest[..start]);
        result.push_str("[REDACTED_PEM]");
        let after = &rest[start + 11..];
        if let Some(end_marker) = after.find("-----END ") {
            let tail = &after[end_marker + 9..];
            if let Some(end_dashes) = tail.find("-----") {
                rest = &tail[end_dashes + 5..];
                continue;
            }
        }
        rest = "";
        break;
    }
    result.push_str(rest);
    result
}

fn split_sensitive_kv(token: &str) -> Option<&str> {
    let sep = token.find(['=', ':'])?;
    let key = token[..sep].trim_matches(|c: char| matches!(c, '"' | '\'' | '{' | ','));
    let val = &token[sep + 1..];
    if key.is_empty() || val.is_empty() {
        return None;
    }
    let lower = key.to_ascii_lowercase();
    let sensitive = [
        "secret",
        "token",
        "password",
        "passwd",
        "api_key",
        "apikey",
        "access_key",
        "private_key",
        "client_secret",
        "authorization",
        "cookie",
        "credential",
        "session_token",
        "x-amz-security-token",
    ]
    .iter()
    .any(|needle| lower.contains(needle));
    sensitive.then_some(key)
}

fn looks_like_secret_token(token: &str) -> bool {
    let cleaned =
        token.trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | ';' | ')' | '(' | ']'));
    if cleaned.starts_with("AKIA")
        || cleaned.starts_with("ASIA")
        || cleaned.starts_with("ya29.")
        || cleaned.starts_with("ghp_")
        || cleaned.starts_with("sk-")
    {
        return cleaned.len() >= 12;
    }
    if cleaned.starts_with("eyJ") && cleaned.matches('.').count() >= 2 && cleaned.len() >= 24 {
        return true;
    }
    false
}

/// Fleet discovery provider interface.
pub trait InventoryProvider {
    /// Provider name used for logs/telemetry.
    fn name(&self) -> &str;
    /// Discover hosts and return a normalized fleet inventory.
    fn discover(&self) -> Result<FleetInventory, DiscoveryError>;
    /// Discover hosts along with pagination metadata.
    fn discover_with_metadata(&self) -> Result<ProviderDiscoveryResult, DiscoveryError> {
        let inventory = self.discover()?;
        Ok(ProviderDiscoveryResult {
            inventory,
            pages_fetched: 1,
            truncated: false,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FleetDiscoveryConfig {
    #[serde(default = "default_schema_version")]
    pub schema_version: String,
    #[serde(default)]
    pub generated_at: Option<String>,
    #[serde(default)]
    pub providers: Vec<ProviderConfig>,
    #[serde(default)]
    pub cache_ttl_secs: Option<u64>,
    #[serde(default)]
    pub refresh_interval_secs: Option<u64>,
    #[serde(default)]
    pub stale_while_revalidate_secs: Option<u64>,
}

fn default_schema_version() -> String {
    DISCOVERY_SCHEMA_VERSION.to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ProviderConfig {
    Static {
        path: String,
    },
    Dns {
        service: String,
        #[serde(default)]
        domain: Option<String>,
        #[serde(default = "default_use_srv")]
        use_srv: bool,
        #[serde(default)]
        port: Option<u16>,
    },
    Aws {
        #[serde(default)]
        region: Option<String>,
        #[serde(default)]
        tag_filters: HashMap<String, String>,
    },
    Gcp {
        #[serde(default)]
        project: Option<String>,
        #[serde(default)]
        labels: HashMap<String, String>,
    },
    K8s {
        #[serde(default)]
        namespace: Option<String>,
        #[serde(default)]
        label_selector: Option<String>,
    },
}

fn default_use_srv() -> bool {
    true
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DiscoveryConfigFormat {
    Toml,
    Yaml,
    Json,
}

impl DiscoveryConfigFormat {
    #[allow(dead_code)]
    fn as_str(&self) -> &'static str {
        match self {
            Self::Toml => "toml",
            Self::Yaml => "yaml",
            Self::Json => "json",
        }
    }
}

impl FleetDiscoveryConfig {
    pub fn load_from_path(path: &Path) -> Result<Self, DiscoveryError> {
        let content = fs::read_to_string(path).map_err(|e| {
            DiscoveryError::Other(format!("failed to read discovery config: {}", e))
        })?;
        let format = detect_format(path)?;
        Self::parse_str(&content, format)
    }

    pub(crate) fn parse_str(
        content: &str,
        format: DiscoveryConfigFormat,
    ) -> Result<Self, DiscoveryError> {
        let config = match format {
            DiscoveryConfigFormat::Toml => toml::from_str(content).map_err(|e| {
                DiscoveryError::Other(format!("failed to parse toml discovery config: {}", e))
            })?,
            DiscoveryConfigFormat::Yaml => yaml_serde::from_str(content).map_err(|e| {
                DiscoveryError::Other(format!("failed to parse yaml discovery config: {}", e))
            })?,
            DiscoveryConfigFormat::Json => serde_json::from_str(content).map_err(|e| {
                DiscoveryError::Other(format!("failed to parse json discovery config: {}", e))
            })?,
        };
        Ok(config)
    }
}

fn detect_format(path: &Path) -> Result<DiscoveryConfigFormat, DiscoveryError> {
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_lowercase();
    match ext.as_str() {
        "toml" => Ok(DiscoveryConfigFormat::Toml),
        "yaml" | "yml" => Ok(DiscoveryConfigFormat::Yaml),
        "json" => Ok(DiscoveryConfigFormat::Json),
        _ => Err(DiscoveryError::Other(format!(
            "unsupported discovery config format: {}",
            ext
        ))),
    }
}

/// Provider registry that aggregates results from configured providers.
#[derive(Default)]
pub struct ProviderRegistry {
    providers: Vec<Box<dyn InventoryProvider>>,
}

impl ProviderRegistry {
    pub fn new() -> Self {
        Self {
            providers: Vec::new(),
        }
    }

    pub fn add_provider(&mut self, provider: Box<dyn InventoryProvider>) {
        self.providers.push(provider);
    }

    pub fn len(&self) -> usize {
        self.providers.len()
    }

    pub fn is_empty(&self) -> bool {
        self.providers.is_empty()
    }

    pub fn from_config(config: &FleetDiscoveryConfig) -> Result<Self, DiscoveryError> {
        if config.providers.is_empty() {
            return Err(DiscoveryError::Other(
                "discovery config has no providers".to_string(),
            ));
        }

        let mut registry = Self::new();
        for provider in &config.providers {
            match provider {
                ProviderConfig::Static { path } => {
                    registry
                        .providers
                        .push(Box::new(StaticInventoryProvider::new(PathBuf::from(path))));
                }
                ProviderConfig::Dns {
                    service,
                    domain,
                    use_srv,
                    port,
                } => {
                    registry.providers.push(Box::new(DnsDiscoveryProvider::new(
                        service,
                        domain.as_deref(),
                        *use_srv,
                        *port,
                    )));
                }
                ProviderConfig::Aws {
                    region,
                    tag_filters,
                } => {
                    registry.providers.push(Box::new(AwsInventoryProvider::new(
                        region.clone(),
                        tag_filters.clone(),
                    )));
                }
                ProviderConfig::Gcp { project, labels } => {
                    registry.providers.push(Box::new(GcpInventoryProvider::new(
                        project.clone(),
                        labels.clone(),
                    )));
                }
                ProviderConfig::K8s {
                    namespace,
                    label_selector,
                } => {
                    registry.providers.push(Box::new(K8sInventoryProvider::new(
                        namespace.clone(),
                        label_selector.clone(),
                    )));
                }
            }
        }

        Ok(registry)
    }

    /// Execute every configured provider and retain structured per-provider
    /// outcomes, explicit completeness status, and deterministically merged
    /// hosts from all completed providers.
    pub fn discover_report(&self) -> DiscoveryReport {
        let mut inventories = Vec::new();
        let mut outcomes = Vec::with_capacity(self.providers.len());
        let mut completed_count = 0usize;
        let mut failed_count = 0usize;

        for provider in &self.providers {
            let started = Instant::now();
            match provider.discover_with_metadata() {
                Ok(result) => {
                    let host_count = result.inventory.hosts.len();
                    let status = if host_count == 0 {
                        ProviderOutcomeStatus::Empty
                    } else {
                        ProviderOutcomeStatus::Ok
                    };
                    completed_count += 1;
                    outcomes.push(ProviderOutcome {
                        provider: provider.name().to_string(),
                        status,
                        host_count,
                        pages_fetched: result.pages_fetched,
                        truncated: result.truncated,
                        duration_ms: started.elapsed().as_millis() as u64,
                        detail: None,
                    });
                    inventories.push(result.inventory);
                }
                Err(error) => {
                    failed_count += 1;
                    let status = match &error {
                        DiscoveryError::CapabilityMissing { .. }
                        | DiscoveryError::Unavailable { .. } => ProviderOutcomeStatus::Unavailable,
                        DiscoveryError::Denied { .. } => ProviderOutcomeStatus::Denied,
                        DiscoveryError::TimedOut { .. } => ProviderOutcomeStatus::TimedOut,
                        DiscoveryError::Inventory(_)
                        | DiscoveryError::PartialDiscovery { .. }
                        | DiscoveryError::Other(_) => ProviderOutcomeStatus::Error,
                    };
                    outcomes.push(ProviderOutcome {
                        provider: provider.name().to_string(),
                        status,
                        host_count: 0,
                        pages_fetched: 0,
                        truncated: false,
                        duration_ms: started.elapsed().as_millis() as u64,
                        detail: Some(sanitize_diagnostic_detail(&error.to_string())),
                    });
                }
            }
        }

        let completeness = if self.providers.is_empty() || completed_count == 0 {
            DiscoveryCompleteness::Unavailable
        } else if failed_count > 0 {
            DiscoveryCompleteness::Partial
        } else {
            DiscoveryCompleteness::Complete
        };

        DiscoveryReport {
            inventory: merge_inventories(&inventories),
            completeness,
            outcomes,
        }
    }

    pub fn discover_all(&self) -> Result<FleetInventory, DiscoveryError> {
        let report = self.discover_report();
        if report.completeness == DiscoveryCompleteness::Complete {
            Ok(report.inventory)
        } else {
            Err(DiscoveryError::PartialDiscovery {
                report: Box::new(report),
            })
        }
    }
}

/// Static inventory provider reading from a config file.
#[derive(Debug, Clone)]
pub struct StaticInventoryProvider {
    path: PathBuf,
}

impl StaticInventoryProvider {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    pub fn from_path(path: &Path) -> Self {
        Self {
            path: path.to_path_buf(),
        }
    }
}

impl InventoryProvider for StaticInventoryProvider {
    fn name(&self) -> &str {
        "static"
    }

    fn discover(&self) -> Result<FleetInventory, DiscoveryError> {
        let mut inventory = load_inventory_from_path(&self.path)?;
        for host in &mut inventory.hosts {
            if host.source.is_none() {
                host.source = Some("static".to_string());
            }
            host.tags
                .entry("inventory_source".to_string())
                .or_insert_with(|| "static".to_string());
        }
        Ok(inventory)
    }
}

/// Read concrete aliases from a user OpenSSH configuration without launching
/// `ssh -G` (which can execute `Match exec`). The alias remains the destination;
/// the transport must use this same file with `ssh -F` so OpenSSH still owns
/// connection details such as ProxyJump and IdentityFile.
///
/// Unconditional Include files support lexical glob order, `~/` and the OpenSSH
/// user-config rule that relative paths start at `~/.ssh`, even with a custom
/// root file. Conditional Includes and token/environment-expanded Include paths
/// are refused rather than returning a misleading partial inventory. Match and
/// canonicalization rules are left to SSH; their presence suppresses the
/// informational HostName/User/Port tags, never executes their conditions.
#[derive(Debug, Clone)]
pub struct SshConfigInventoryProvider {
    path: PathBuf,
}

impl SshConfigInventoryProvider {
    pub fn from_path(path: &Path) -> Self {
        Self { path: path.into() }
    }
}

impl InventoryProvider for SshConfigInventoryProvider {
    fn name(&self) -> &str {
        "ssh_config"
    }

    fn discover(&self) -> Result<FleetInventory, DiscoveryError> {
        let mut parser = SshConfigParser::new(dirs::home_dir());
        parser.read_file(&self.path, false)?;
        parser.inventory()
    }
}

const SSH_CONFIG_MAX_BYTES: usize = 4 * 1024 * 1024;
const SSH_CONFIG_MAX_FILES: usize = 256;
const SSH_CONFIG_MAX_DEPTH: usize = 16;
const SSH_CONFIG_MAX_ALIASES: usize = 4096;
const SSH_CONFIG_MAX_GLOB_ENTRIES: usize = 16_384;

enum SshDirective {
    Host(Vec<String>),
    Value(&'static str, String),
}

struct SshConfigParser {
    home: Option<PathBuf>,
    active_files: Vec<PathBuf>,
    files: usize,
    bytes: usize,
    glob_entries: usize,
    directives: Vec<SshDirective>,
    aliases: Vec<String>,
    seen_aliases: HashSet<String>,
    defer_metadata: bool,
}

fn ssh_config_error(message: impl Into<String>) -> DiscoveryError {
    DiscoveryError::Other(format!("SSH config discovery: {}", message.into()))
}

impl SshConfigParser {
    fn new(home: Option<PathBuf>) -> Self {
        Self {
            home,
            active_files: Vec::new(),
            files: 0,
            bytes: 0,
            glob_entries: 0,
            directives: Vec::new(),
            aliases: Vec::new(),
            seen_aliases: HashSet::new(),
            defer_metadata: false,
        }
    }

    fn read_file(&mut self, path: &Path, included: bool) -> Result<(), DiscoveryError> {
        if self.active_files.len() >= SSH_CONFIG_MAX_DEPTH || self.files >= SSH_CONFIG_MAX_FILES {
            return Err(ssh_config_error(
                "Include depth or file-count limit exceeded",
            ));
        }
        let canonical = match fs::canonicalize(path) {
            Ok(path) => path,
            Err(error) if included && error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => {
                return Err(ssh_config_error(format!(
                    "cannot read {}: {error}",
                    path.display()
                )))
            }
        };
        if self.active_files.contains(&canonical) {
            return Err(ssh_config_error(format!(
                "Include cycle at {}",
                path.display()
            )));
        }
        let mut options = fs::OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NONBLOCK);
        }
        let file = options.open(&canonical).map_err(|error| {
            ssh_config_error(format!("cannot open {}: {error}", path.display()))
        })?;
        if !file
            .metadata()
            .map_err(|error| ssh_config_error(error.to_string()))?
            .is_file()
        {
            return Err(ssh_config_error(format!(
                "{} is not a regular file",
                path.display()
            )));
        }
        let remaining = SSH_CONFIG_MAX_BYTES.saturating_sub(self.bytes);
        let mut contents = String::new();
        file.take(remaining as u64 + 1)
            .read_to_string(&mut contents)
            .map_err(|error| {
                ssh_config_error(format!("cannot read {}: {error}", path.display()))
            })?;
        if contents.len() > remaining {
            return Err(ssh_config_error("total Include byte limit exceeded"));
        }
        self.bytes += contents.len();
        self.files += 1;
        self.active_files.push(canonical);
        let result = self.read_contents(&contents, path);
        self.active_files.pop();
        result
    }

    fn read_contents(&mut self, contents: &str, path: &Path) -> Result<(), DiscoveryError> {
        let mut unconditional = true;
        for (index, line) in contents.lines().enumerate() {
            let fail = |message: &str| {
                ssh_config_error(format!("{}:{}: {message}", path.display(), index + 1))
            };
            if line.len() > 16_384 || line.contains('\0') {
                return Err(fail("invalid or oversized line"));
            }
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let split = line
                .find(|character: char| character.is_ascii_whitespace() || character == '=')
                .unwrap_or(line.len());
            let keyword = line[..split].to_ascii_lowercase();
            let mut values = line[split..].trim_start();
            if let Some(after) = values.strip_prefix('=') {
                values = after.trim_start();
            }
            if !matches!(
                keyword.as_str(),
                "host"
                    | "match"
                    | "include"
                    | "hostname"
                    | "user"
                    | "port"
                    | "canonicalizehostname"
            ) {
                continue;
            }
            if self.directives.len() >= 32_768 {
                return Err(fail("directive limit exceeded"));
            }
            let values = ssh_config_arguments(values).map_err(fail)?;
            if values.is_empty() {
                return Err(fail("missing directive arguments"));
            }
            match keyword.as_str() {
                "host" => {
                    if values
                        .iter()
                        .any(|value| value.is_empty() || value.len() > 1024)
                    {
                        return Err(fail("invalid Host pattern"));
                    }
                    unconditional = values.iter().any(|value| value == "*")
                        && !values.iter().any(|value| value.starts_with('!'));
                    for alias in &values {
                        if alias.starts_with('!')
                            || alias.contains(['*', '?'])
                            || !host_patterns_match(alias, &values, false)
                        {
                            continue;
                        }
                        if self.seen_aliases.insert(alias.clone()) {
                            if self.aliases.len() >= SSH_CONFIG_MAX_ALIASES {
                                return Err(fail("concrete alias limit exceeded"));
                            }
                            self.aliases.push(alias.clone());
                        }
                    }
                    self.directives.push(SshDirective::Host(values));
                }
                "match" => {
                    unconditional = values.len() == 1 && values[0].eq_ignore_ascii_case("all");
                    if !unconditional {
                        self.defer_metadata = true;
                    }
                    self.directives.push(SshDirective::Host(if unconditional {
                        vec!["*".into()]
                    } else {
                        vec![]
                    }));
                }
                "include" => {
                    if !unconditional {
                        return Err(fail("conditional Include cannot be enumerated safely; use an unconditional Include or explicit inventory"));
                    }
                    for value in values {
                        let include = self.include_path(&value)?;
                        for matched in self.expand_include(&include)? {
                            self.read_file(&matched, true)?;
                            // OpenSSH restores the containing file's active
                            // Host/Match state after each included file.
                            self.directives.push(SshDirective::Host(vec!["*".into()]));
                        }
                    }
                }
                "canonicalizehostname" => {
                    if values.len() != 1 || !matches!(values[0].as_str(), "no" | "none") {
                        self.defer_metadata = true;
                    }
                }
                _ => {
                    if values.len() != 1 || values[0].is_empty() {
                        return Err(fail("expected one nonempty directive value"));
                    }
                    let tag = match keyword.as_str() {
                        "hostname" => "ssh_hostname",
                        "user" => "ssh_user",
                        "port" => {
                            if !values[0].bytes().all(|byte| byte.is_ascii_digit())
                                || values[0]
                                    .parse::<u16>()
                                    .ok()
                                    .filter(|port| *port > 0)
                                    .is_none()
                            {
                                return Err(fail("Port must be between 1 and 65535"));
                            }
                            "ssh_port"
                        }
                        _ => unreachable!(),
                    };
                    self.directives
                        .push(SshDirective::Value(tag, values[0].clone()));
                }
            }
        }
        Ok(())
    }

    fn include_path(&self, value: &str) -> Result<PathBuf, DiscoveryError> {
        if value.is_empty() || value.len() > 4096 || value.contains(['%', '$']) {
            return Err(ssh_config_error(
                "Include tokens and environment expansion require explicit inventory",
            ));
        }
        if let Some(suffix) = value.strip_prefix("~/") {
            return self
                .home
                .as_ref()
                .map(|home| home.join(suffix))
                .ok_or_else(|| ssh_config_error("home directory unavailable for Include"));
        }
        if value.starts_with('~') {
            return Err(ssh_config_error(
                "Include supports ~/ but not another user's home directory",
            ));
        }
        let path = PathBuf::from(value);
        if path.is_absolute() {
            Ok(path)
        } else {
            self.home
                .as_ref()
                .map(|home| home.join(".ssh").join(path))
                .ok_or_else(|| ssh_config_error("home directory unavailable for relative Include"))
        }
    }

    fn expand_include(&mut self, pattern: &Path) -> Result<Vec<PathBuf>, DiscoveryError> {
        let mut paths = vec![PathBuf::new()];
        for component in pattern.components() {
            let part = component.as_os_str();
            let has_glob = part.to_string_lossy().contains(['*', '?', '[', '\\']);
            if !has_glob {
                for path in &mut paths {
                    path.push(part);
                }
                continue;
            }
            let mut next = Vec::new();
            for directory in paths {
                let entries = match fs::read_dir(&directory) {
                    Ok(entries) => entries,
                    Err(error)
                        if matches!(
                            error.kind(),
                            std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                        ) =>
                    {
                        continue
                    }
                    Err(error) => {
                        return Err(ssh_config_error(format!(
                            "cannot expand Include in {}: {error}",
                            directory.display()
                        )))
                    }
                };
                for entry in entries {
                    self.glob_entries += 1;
                    if self.glob_entries > SSH_CONFIG_MAX_GLOB_ENTRIES {
                        return Err(ssh_config_error("Include directory-entry limit exceeded"));
                    }
                    let entry = entry.map_err(|error| ssh_config_error(error.to_string()))?;
                    if include_component_matches(part, &entry.file_name())? {
                        next.push(entry.path());
                        if next.len() > SSH_CONFIG_MAX_FILES {
                            return Err(ssh_config_error("Include glob match limit exceeded"));
                        }
                    }
                }
            }
            paths = next;
        }
        paths.sort();
        Ok(paths)
    }

    fn inventory(self) -> Result<FleetInventory, DiscoveryError> {
        if self.aliases.is_empty() {
            return Err(ssh_config_error(
                "no concrete Host aliases found; wildcard-only stanzas do not create hosts",
            ));
        }
        let hosts = self
            .aliases
            .into_iter()
            .map(|hostname| {
                let mut tags = HashMap::new();
                tags.insert("inventory_source".into(), "ssh_config".into());
                tags.insert(
                    "ssh_metadata".into(),
                    if self.defer_metadata {
                        "deferred_to_ssh_match_or_canonicalization"
                    } else {
                        "static_config_only"
                    }
                    .into(),
                );
                if !self.defer_metadata {
                    let mut active = true;
                    for directive in &self.directives {
                        match directive {
                            SshDirective::Host(patterns) => {
                                active = host_patterns_match(&hostname, patterns, false)
                            }
                            SshDirective::Value(tag, value) if active => {
                                tags.entry((*tag).into()).or_insert_with(|| value.clone());
                            }
                            _ => {}
                        }
                    }
                }
                HostRecord {
                    hostname,
                    port: None,
                    source: Some("ssh_config".to_string()),
                    tags,
                    access_method: Some(AccessMethod::Ssh),
                    credentials_ref: None,
                    last_seen: None,
                    status: None,
                }
            })
            .collect();
        Ok(FleetInventory {
            schema_version: INVENTORY_SCHEMA_VERSION.into(),
            generated_at: Utc::now().to_rfc3339(),
            hosts,
        })
    }
}

/// Tokenize only inventory-relevant directives. Commands in other options are
/// opaque; no expansion, process launch or shell evaluation occurs here.
fn ssh_config_arguments(value: &str) -> Result<Vec<String>, &'static str> {
    let mut values = Vec::new();
    let mut chars = value.chars().peekable();
    while chars.peek().is_some() {
        while chars
            .peek()
            .is_some_and(|character| matches!(character, ' ' | '\t'))
        {
            chars.next();
        }
        if chars.peek().is_none_or(|character| *character == '#') {
            break;
        }
        let mut token = String::new();
        let mut quote = None;
        while let Some(character) = chars.next() {
            match character {
                '\\' if chars.peek().is_some_and(|next| {
                    matches!(next, '\'' | '"' | '\\') || (quote.is_none() && *next == ' ')
                }) =>
                {
                    token.push(chars.next().expect("peeked escape"));
                }
                '\'' | '"' if quote.is_none() => quote = Some(character),
                character if quote == Some(character) => quote = None,
                ' ' | '\t' if quote.is_none() => break,
                character => token.push(character),
            }
        }
        if quote.is_some() {
            return Err("unterminated quoted argument");
        }
        values.push(token);
    }
    Ok(values)
}

#[cfg(unix)]
fn include_component_matches(
    pattern: &std::ffi::OsStr,
    name: &std::ffi::OsStr,
) -> Result<bool, DiscoveryError> {
    use std::os::unix::ffi::OsStrExt;
    let pattern = std::ffi::CString::new(pattern.as_bytes())
        .map_err(|_| ssh_config_error("invalid Include pattern"))?;
    let name = std::ffi::CString::new(name.as_bytes())
        .map_err(|_| ssh_config_error("invalid Include entry"))?;
    // SAFETY: both inputs are owned, NUL-terminated strings. fnmatch only reads
    // them; FNM_PERIOD matches glob's rule for hidden path components.
    let result = unsafe { libc::fnmatch(pattern.as_ptr(), name.as_ptr(), libc::FNM_PERIOD) };
    match result {
        0 => Ok(true),
        libc::FNM_NOMATCH => Ok(false),
        _ => Err(ssh_config_error("invalid Include glob")),
    }
}

#[cfg(not(unix))]
fn include_component_matches(
    _pattern: &std::ffi::OsStr,
    _name: &std::ffi::OsStr,
) -> Result<bool, DiscoveryError> {
    Err(ssh_config_error(
        "Include glob discovery requires a Unix platform",
    ))
}

/// One parsed DNS SRV record (RFC 2782).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SrvRecord {
    pub priority: u16,
    pub weight: u16,
    pub port: u16,
    pub target: String,
}

/// DNS SRV resolver interface allowing controlled test answers or system UDP DNS queries.
pub trait DnsResolver: Send + Sync {
    fn lookup_srv(
        &self,
        query_name: &str,
        timeout: Duration,
    ) -> Result<Vec<SrvRecord>, DiscoveryError>;
}

/// System UDP DNS SRV resolver (RFC 1035 / RFC 2782) with bounded read/write timeouts.
#[derive(Debug, Clone, Default)]
pub struct SystemDnsResolver {
    nameservers: Option<Vec<SocketAddr>>,
}

impl SystemDnsResolver {
    pub fn new() -> Self {
        Self { nameservers: None }
    }

    /// Construct a resolver pinned to explicit UDP nameserver endpoints (useful for tests).
    pub fn with_nameservers(nameservers: Vec<SocketAddr>) -> Self {
        Self {
            nameservers: Some(nameservers),
        }
    }

    fn resolve_nameservers(&self) -> Result<Vec<SocketAddr>, DiscoveryError> {
        if let Some(servers) = &self.nameservers {
            if servers.is_empty() {
                return Err(DiscoveryError::Unavailable {
                    provider: "dns".to_string(),
                    reason: "no DNS nameservers configured".to_string(),
                });
            }
            return Ok(servers.clone());
        }
        let content = fs::read_to_string("/etc/resolv.conf").map_err(|error| {
            DiscoveryError::Unavailable {
                provider: "dns".to_string(),
                reason: sanitize_diagnostic_detail(&format!(
                    "cannot read /etc/resolv.conf: {error}"
                )),
            }
        })?;
        let mut servers = Vec::new();
        for line in content.lines() {
            let trimmed = line.split('#').next().unwrap_or("").trim();
            if let Some(rest) = trimmed.strip_prefix("nameserver") {
                if let Some(addr_str) = rest.split_whitespace().next() {
                    if let Ok(ip) = addr_str.parse::<IpAddr>() {
                        servers.push(SocketAddr::new(ip, 53));
                        if servers.len() >= 3 {
                            break;
                        }
                    }
                }
            }
        }
        if servers.is_empty() {
            return Err(DiscoveryError::Unavailable {
                provider: "dns".to_string(),
                reason: "no valid nameserver entries found in /etc/resolv.conf".to_string(),
            });
        }
        Ok(servers)
    }
}

impl DnsResolver for SystemDnsResolver {
    fn lookup_srv(
        &self,
        query_name: &str,
        timeout: Duration,
    ) -> Result<Vec<SrvRecord>, DiscoveryError> {
        let servers = self.resolve_nameservers()?;
        let started = Instant::now();
        let txid: u16 = ((std::process::id() as u16) ^ 0x5A3C).wrapping_add(1);
        let query = encode_dns_srv_query(query_name, txid)?;
        let mut last_error: Option<DiscoveryError> = None;

        for server in servers {
            let remaining = timeout.saturating_sub(started.elapsed());
            if remaining.is_zero() {
                return Err(DiscoveryError::TimedOut {
                    provider: "dns".to_string(),
                    timeout_ms: timeout.as_millis() as u64,
                });
            }
            let bind_addr = if server.is_ipv6() {
                "[::]:0"
            } else {
                "0.0.0.0:0"
            };
            let socket = match UdpSocket::bind(bind_addr) {
                Ok(s) => s,
                Err(error) => {
                    last_error = Some(DiscoveryError::Unavailable {
                        provider: "dns".to_string(),
                        reason: sanitize_diagnostic_detail(&format!("UDP bind failed: {error}")),
                    });
                    continue;
                }
            };
            let _ = socket.set_write_timeout(Some(remaining));
            let _ = socket.set_read_timeout(Some(remaining));
            if let Err(error) = socket.send_to(&query, server) {
                last_error = Some(DiscoveryError::Unavailable {
                    provider: "dns".to_string(),
                    reason: sanitize_diagnostic_detail(&format!("UDP send failed: {error}")),
                });
                continue;
            }
            let mut buf = [0u8; 4096];
            match socket.recv_from(&mut buf) {
                Ok((len, _)) => return decode_dns_srv_response(&buf[..len], txid),
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                    ) =>
                {
                    last_error = Some(DiscoveryError::TimedOut {
                        provider: "dns".to_string(),
                        timeout_ms: timeout.as_millis() as u64,
                    });
                }
                Err(error) => {
                    last_error = Some(DiscoveryError::Unavailable {
                        provider: "dns".to_string(),
                        reason: sanitize_diagnostic_detail(&format!("UDP recv failed: {error}")),
                    });
                }
            }
        }

        Err(last_error.unwrap_or_else(|| DiscoveryError::Unavailable {
            provider: "dns".to_string(),
            reason: "all configured DNS nameservers failed".to_string(),
        }))
    }
}

fn encode_dns_srv_query(name: &str, txid: u16) -> Result<Vec<u8>, DiscoveryError> {
    let trimmed = name.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err(DiscoveryError::Other(format!(
            "invalid DNS query name: {name:?}"
        )));
    }
    let mut packet = Vec::with_capacity(64);
    packet.extend_from_slice(&txid.to_be_bytes());
    packet.extend_from_slice(&0x0100u16.to_be_bytes()); // standard query, RD=1
    packet.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    packet.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
    packet.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    packet.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 || !label.is_ascii() {
            return Err(DiscoveryError::Other(format!(
                "invalid DNS label in query name: {name:?}"
            )));
        }
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.push(0); // root label
    packet.extend_from_slice(&33u16.to_be_bytes()); // QTYPE = SRV
    packet.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN
    Ok(packet)
}

fn decode_dns_name(packet: &[u8], start: usize) -> Result<(String, usize), DiscoveryError> {
    let mut labels = Vec::new();
    let mut offset = start;
    let mut jumped = false;
    let mut next_after = start;
    let mut hops = 0usize;

    loop {
        if offset >= packet.len() {
            return Err(DiscoveryError::Other("truncated DNS name".to_string()));
        }
        let len = packet[offset];
        if len == 0 {
            if !jumped {
                next_after = offset + 1;
            }
            break;
        }
        if (len & 0xC0) == 0xC0 {
            if offset + 1 >= packet.len() {
                return Err(DiscoveryError::Other(
                    "truncated DNS compression pointer".to_string(),
                ));
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (packet[offset + 1] as usize);
            if ptr >= packet.len() {
                return Err(DiscoveryError::Other(
                    "DNS compression pointer out of bounds".to_string(),
                ));
            }
            if !jumped {
                next_after = offset + 2;
                jumped = true;
            }
            hops += 1;
            if hops > 32 {
                return Err(DiscoveryError::Other(
                    "DNS compression pointer cycle detected".to_string(),
                ));
            }
            offset = ptr;
            continue;
        }
        if (len & 0xC0) != 0 {
            return Err(DiscoveryError::Other(
                "unsupported DNS label type".to_string(),
            ));
        }
        let label_len = len as usize;
        offset += 1;
        if offset + label_len > packet.len() {
            return Err(DiscoveryError::Other("truncated DNS label".to_string()));
        }
        let label = std::str::from_utf8(&packet[offset..offset + label_len])
            .map_err(|_| DiscoveryError::Other("non-UTF8 DNS label".to_string()))?;
        labels.push(label.to_string());
        offset += label_len;
        if labels.len() > 128 {
            return Err(DiscoveryError::Other(
                "DNS name exceeds label limit".to_string(),
            ));
        }
    }

    Ok((labels.join("."), next_after))
}

fn decode_dns_srv_response(
    packet: &[u8],
    expected_txid: u16,
) -> Result<Vec<SrvRecord>, DiscoveryError> {
    if packet.len() < 12 {
        return Err(DiscoveryError::Other(
            "truncated DNS response header".to_string(),
        ));
    }
    let txid = u16::from_be_bytes([packet[0], packet[1]]);
    if txid != expected_txid {
        return Err(DiscoveryError::Other(
            "DNS response transaction ID mismatch".to_string(),
        ));
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    if (flags & 0x8000) == 0 {
        return Err(DiscoveryError::Other(
            "DNS packet is not a response".to_string(),
        ));
    }
    let rcode = flags & 0x000F;
    if rcode == 3 {
        // NXDOMAIN -> authoritative empty answer for this service query
        return Ok(Vec::new());
    }
    if rcode != 0 {
        return Err(DiscoveryError::Unavailable {
            provider: "dns".to_string(),
            reason: format!("DNS resolver returned RCODE {rcode}"),
        });
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;

    let mut offset = 12usize;
    for _ in 0..qdcount {
        let (_, next) = decode_dns_name(packet, offset)?;
        if next + 4 > packet.len() {
            return Err(DiscoveryError::Other("truncated DNS question".to_string()));
        }
        offset = next + 4;
    }

    let mut records = Vec::new();
    for _ in 0..ancount {
        let (_, next) = decode_dns_name(packet, offset)?;
        if next + 10 > packet.len() {
            return Err(DiscoveryError::Other(
                "truncated DNS answer header".to_string(),
            ));
        }
        let rtype = u16::from_be_bytes([packet[next], packet[next + 1]]);
        let rclass = u16::from_be_bytes([packet[next + 2], packet[next + 3]]);
        let rdlen = u16::from_be_bytes([packet[next + 8], packet[next + 9]]) as usize;
        let rdata_start = next + 10;
        let rdata_end = rdata_start + rdlen;
        if rdata_end > packet.len() {
            return Err(DiscoveryError::Other(
                "truncated DNS answer rdata".to_string(),
            ));
        }
        if rtype == 33 && rclass == 1 && rdlen >= 7 {
            let priority = u16::from_be_bytes([packet[rdata_start], packet[rdata_start + 1]]);
            let weight = u16::from_be_bytes([packet[rdata_start + 2], packet[rdata_start + 3]]);
            let port = u16::from_be_bytes([packet[rdata_start + 4], packet[rdata_start + 5]]);
            let (target, _) = decode_dns_name(packet, rdata_start + 6)?;
            records.push(SrvRecord {
                priority,
                weight,
                port,
                target,
            });
        }
        offset = rdata_end;
    }

    Ok(records)
}

/// DNS-based discovery provider supporting both SRV and explicit-port non-SRV endpoints.
#[derive(Clone)]
pub struct DnsDiscoveryProvider {
    service: String,
    domain: Option<String>,
    use_srv: bool,
    port: Option<u16>,
    feature_enabled: bool,
    bounds: DiscoveryBounds,
    resolver: Arc<dyn DnsResolver>,
}

impl std::fmt::Debug for DnsDiscoveryProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DnsDiscoveryProvider")
            .field("service", &self.service)
            .field("domain", &self.domain)
            .field("use_srv", &self.use_srv)
            .field("port", &self.port)
            .field("feature_enabled", &self.feature_enabled)
            .field("bounds", &self.bounds)
            .finish()
    }
}

impl DnsDiscoveryProvider {
    pub fn new(service: &str, domain: Option<&str>, use_srv: bool, port: Option<u16>) -> Self {
        Self {
            service: service.to_string(),
            domain: domain.map(|s| s.to_string()),
            use_srv,
            port,
            feature_enabled: cfg!(feature = "fleet-dns"),
            bounds: DiscoveryBounds::default(),
            resolver: Arc::new(SystemDnsResolver::new()),
        }
    }

    pub fn with_resolver(mut self, resolver: Arc<dyn DnsResolver>) -> Self {
        self.resolver = resolver;
        self
    }

    pub fn with_bounds(mut self, bounds: DiscoveryBounds) -> Self {
        self.bounds = bounds;
        self
    }

    pub fn with_feature_enabled(mut self, enabled: bool) -> Self {
        self.feature_enabled = enabled;
        self
    }

    fn query_fqdn(&self) -> Result<String, DiscoveryError> {
        let svc = self.service.trim().trim_end_matches('.');
        if svc.is_empty() {
            return Err(DiscoveryError::Other(
                "dns provider requires a non-empty service name".to_string(),
            ));
        }
        if let Some(domain) = &self.domain {
            let dom = domain.trim().trim_end_matches('.');
            if !dom.is_empty() {
                return Ok(format!("{svc}.{dom}"));
            }
        }
        Ok(svc.to_string())
    }
}

impl InventoryProvider for DnsDiscoveryProvider {
    fn name(&self) -> &str {
        "dns"
    }

    fn discover(&self) -> Result<FleetInventory, DiscoveryError> {
        if !self.feature_enabled {
            return Err(DiscoveryError::CapabilityMissing {
                provider: "dns".to_string(),
                capability: "fleet-dns".to_string(),
            });
        }
        if self.port == Some(0) {
            return Err(DiscoveryError::Other(
                "dns provider port must be between 1 and 65535".to_string(),
            ));
        }

        let fqdn = self.query_fqdn()?;

        if self.use_srv {
            let timeout = Duration::from_millis(self.bounds.timeout_ms.max(1));
            let mut srv_records = self.resolver.lookup_srv(&fqdn, timeout)?;
            srv_records.retain(|record| {
                let target = record.target.trim().trim_end_matches('.');
                !target.is_empty() && record.port > 0
            });
            srv_records.sort_by(|a, b| {
                a.priority
                    .cmp(&b.priority)
                    .then_with(|| b.weight.cmp(&a.weight))
                    .then_with(|| a.target.cmp(&b.target))
                    .then_with(|| a.port.cmp(&b.port))
            });
            if srv_records.len() > self.bounds.max_records {
                return Err(DiscoveryError::Other(format!(
                    "dns SRV discovery exceeded max_records limit ({})",
                    self.bounds.max_records
                )));
            }

            let raw_hosts: Vec<HostRecord> = srv_records
                .into_iter()
                .map(|record| {
                    let target = record.target.trim().trim_end_matches('.').to_string();
                    let mut tags = HashMap::new();
                    tags.insert("inventory_source".to_string(), "dns_srv".to_string());
                    tags.insert("dns_service".to_string(), fqdn.clone());
                    tags.insert("service_port".to_string(), record.port.to_string());
                    tags.insert("dns_srv_priority".to_string(), record.priority.to_string());
                    tags.insert("dns_srv_weight".to_string(), record.weight.to_string());
                    HostRecord {
                        hostname: target,
                        port: Some(record.port),
                        source: Some("dns_srv".to_string()),
                        tags,
                        access_method: Some(AccessMethod::Ssh),
                        credentials_ref: None,
                        last_seen: None,
                        status: Some(InventoryStatus::Active),
                    }
                })
                .collect();

            let inventory = FleetInventory {
                schema_version: INVENTORY_SCHEMA_VERSION.to_string(),
                generated_at: Utc::now().to_rfc3339(),
                hosts: raw_hosts,
            };
            return Ok(merge_inventories(&[inventory]));
        }

        let mut tags = HashMap::new();
        tags.insert("inventory_source".to_string(), "dns".to_string());
        tags.insert("dns_service".to_string(), fqdn.clone());
        if let Some(port) = self.port {
            tags.insert("service_port".to_string(), port.to_string());
        }
        let host = HostRecord {
            hostname: fqdn,
            port: self.port,
            source: Some("dns".to_string()),
            tags,
            access_method: Some(AccessMethod::Ssh),
            credentials_ref: None,
            last_seen: None,
            status: Some(InventoryStatus::Active),
        };

        Ok(FleetInventory {
            schema_version: INVENTORY_SCHEMA_VERSION.to_string(),
            generated_at: Utc::now().to_rfc3339(),
            hosts: vec![host],
        })
    }
}

// ---------------------------------------------------------------------------
// Shared bounded pagination & read-only subprocess capability helpers
// ---------------------------------------------------------------------------

fn binary_in_path(binary: &str) -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(binary);
        if candidate.is_file() {
            return true;
        }
    }
    false
}

fn run_bounded_readonly_command(
    provider: &str,
    program: &str,
    args: &[String],
    timeout: Duration,
) -> Result<String, DiscoveryError> {
    let started = Instant::now();
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| DiscoveryError::Unavailable {
            provider: provider.to_string(),
            reason: sanitize_diagnostic_detail(&format!("failed to execute {program}: {error}")),
        })?;

    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();
    let stdout_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut pipe) = stdout_pipe {
            let _ = pipe.take(8 * 1024 * 1024).read_to_end(&mut buf);
        }
        buf
    });
    let stderr_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut pipe) = stderr_pipe {
            let _ = pipe.take(256 * 1024).read_to_end(&mut buf);
        }
        buf
    });

    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if started.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    return Err(DiscoveryError::TimedOut {
                        provider: provider.to_string(),
                        timeout_ms: timeout.as_millis() as u64,
                    });
                }
                thread::sleep(Duration::from_millis(15));
            }
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(DiscoveryError::Unavailable {
                    provider: provider.to_string(),
                    reason: sanitize_diagnostic_detail(&format!("wait failed: {error}")),
                });
            }
        }
    };

    let stdout = stdout_handle.join().unwrap_or_default();
    let stderr = stderr_handle.join().unwrap_or_default();
    if !status.success() {
        let stderr_text = String::from_utf8_lossy(&stderr);
        let sanitized = sanitize_diagnostic_detail(&stderr_text);
        let lower = stderr_text.to_ascii_lowercase();
        if lower.contains("accessdenied")
            || lower.contains("access denied")
            || lower.contains("unauthorized")
            || lower.contains("permission_denied")
            || lower.contains("permission denied")
            || lower.contains("forbidden")
            || lower.contains("authfailure")
            || lower.contains("403")
            || lower.contains("401")
        {
            return Err(DiscoveryError::Denied {
                provider: provider.to_string(),
                reason: if sanitized.is_empty() {
                    format!("{program} denied read-only inventory request")
                } else {
                    sanitized
                },
            });
        }
        return Err(DiscoveryError::Unavailable {
            provider: provider.to_string(),
            reason: if sanitized.is_empty() {
                format!("{program} exited with status {status}")
            } else {
                sanitized
            },
        });
    }

    String::from_utf8(stdout).map_err(|_| {
        DiscoveryError::Other(format!(
            "{provider} provider returned non-UTF8 inventory output"
        ))
    })
}

fn collect_paginated_inventory<T, FFetch, FMap>(
    provider: &str,
    bounds: DiscoveryBounds,
    mut fetch_page: FFetch,
    mut map_record: FMap,
) -> Result<ProviderDiscoveryResult, DiscoveryError>
where
    FFetch: FnMut(Option<&str>, Duration) -> Result<InventoryPage<T>, DiscoveryError>,
    FMap: FnMut(T) -> Option<HostRecord>,
{
    let timeout = Duration::from_millis(bounds.timeout_ms.max(1));
    let started = Instant::now();
    let max_pages = bounds.max_pages.max(1);
    let mut page_token: Option<String> = None;
    let mut seen_tokens: HashSet<String> = HashSet::new();
    let mut pages_fetched = 0usize;
    let mut raw_hosts = Vec::new();

    loop {
        let remaining = timeout.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            return Err(DiscoveryError::TimedOut {
                provider: provider.to_string(),
                timeout_ms: bounds.timeout_ms,
            });
        }
        if pages_fetched >= max_pages {
            return Err(DiscoveryError::Other(format!(
                "{provider} pagination exceeded max_pages bound ({max_pages})"
            )));
        }

        let page = fetch_page(page_token.as_deref(), remaining).map_err(|err| match err {
            DiscoveryError::Denied { provider, reason } => DiscoveryError::Denied {
                provider,
                reason: sanitize_diagnostic_detail(&reason),
            },
            DiscoveryError::Unavailable { provider, reason } => DiscoveryError::Unavailable {
                provider,
                reason: sanitize_diagnostic_detail(&reason),
            },
            DiscoveryError::Other(msg) => DiscoveryError::Other(sanitize_diagnostic_detail(&msg)),
            other => other,
        })?;
        pages_fetched += 1;

        for item in page.items {
            if let Some(record) = map_record(item) {
                raw_hosts.push(record);
                if raw_hosts.len() > bounds.max_records {
                    return Err(DiscoveryError::Other(format!(
                        "{provider} discovery exceeded max_records bound ({})",
                        bounds.max_records
                    )));
                }
            }
        }

        match page.next_page_token.filter(|token| !token.is_empty()) {
            Some(next) => {
                if !seen_tokens.insert(next.clone()) {
                    return Err(DiscoveryError::Other(format!(
                        "{provider} pagination returned a repeating cursor token"
                    )));
                }
                page_token = Some(next);
            }
            None => break,
        }
    }

    let raw_inventory = FleetInventory {
        schema_version: INVENTORY_SCHEMA_VERSION.to_string(),
        generated_at: Utc::now().to_rfc3339(),
        hosts: raw_hosts,
    };
    Ok(ProviderDiscoveryResult {
        inventory: merge_inventories(&[raw_inventory]),
        pages_fetched,
        truncated: false,
    })
}

// ---------------------------------------------------------------------------
// AWS EC2 inventory provider
// ---------------------------------------------------------------------------

/// One read-only AWS EC2 inventory record returned by an `AwsEc2Adapter`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AwsInstanceRecord {
    pub instance_id: String,
    pub hostname: String,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub region: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub tags: HashMap<String, String>,
    #[serde(default)]
    pub access_method: Option<AccessMethod>,
}

/// Read-only AWS EC2 inventory adapter interface.
pub trait AwsEc2Adapter: Send + Sync {
    fn check_capability(&self, region: Option<&str>) -> Result<(), DiscoveryError>;
    fn fetch_page(
        &self,
        region: Option<&str>,
        tag_filters: &HashMap<String, String>,
        page_token: Option<&str>,
        timeout: Duration,
    ) -> Result<InventoryPage<AwsInstanceRecord>, DiscoveryError>;
}

/// System read-only AWS EC2 adapter backed by `aws ec2 describe-instances`.
#[derive(Debug, Clone, Default)]
pub struct SystemAwsEc2Adapter;

impl AwsEc2Adapter for SystemAwsEc2Adapter {
    fn check_capability(&self, region: Option<&str>) -> Result<(), DiscoveryError> {
        if !binary_in_path("aws") {
            return Err(DiscoveryError::CapabilityMissing {
                provider: "aws".to_string(),
                capability: "aws-cli".to_string(),
            });
        }
        let has_region = region.is_some_and(|r| !r.trim().is_empty())
            || std::env::var_os("AWS_REGION").is_some()
            || std::env::var_os("AWS_DEFAULT_REGION").is_some();
        let has_config_file = dirs::home_dir().is_some_and(|home| {
            home.join(".aws/credentials").is_file() || home.join(".aws/config").is_file()
        });
        let has_auth_env = std::env::var_os("AWS_ACCESS_KEY_ID").is_some()
            || std::env::var_os("AWS_PROFILE").is_some()
            || std::env::var_os("AWS_WEB_IDENTITY_TOKEN_FILE").is_some()
            || std::env::var_os("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI").is_some();
        if !has_region && !has_config_file {
            return Err(DiscoveryError::Unavailable {
                provider: "aws".to_string(),
                reason: "no AWS region or profile configuration detected".to_string(),
            });
        }
        if !has_auth_env && !has_config_file {
            return Err(DiscoveryError::Unavailable {
                provider: "aws".to_string(),
                reason: "no AWS read-only credentials source configured".to_string(),
            });
        }
        Ok(())
    }

    fn fetch_page(
        &self,
        region: Option<&str>,
        tag_filters: &HashMap<String, String>,
        page_token: Option<&str>,
        timeout: Duration,
    ) -> Result<InventoryPage<AwsInstanceRecord>, DiscoveryError> {
        let mut args = vec![
            "ec2".to_string(),
            "describe-instances".to_string(),
            "--output".to_string(),
            "json".to_string(),
            "--max-items".to_string(),
            "100".to_string(),
            "--no-cli-pager".to_string(),
        ];
        if let Some(region) = region.filter(|r| !r.trim().is_empty()) {
            args.push("--region".to_string());
            args.push(region.to_string());
        }
        let mut sorted_filters: Vec<(&String, &String)> = tag_filters.iter().collect();
        sorted_filters.sort_by(|a, b| a.0.cmp(b.0));
        if !sorted_filters.is_empty() {
            args.push("--filters".to_string());
            for (k, v) in sorted_filters {
                args.push(format!("Name=tag:{k},Values={v}"));
            }
        }
        if let Some(token) = page_token {
            args.push("--starting-token".to_string());
            args.push(token.to_string());
        }
        let stdout = run_bounded_readonly_command("aws", "aws", &args, timeout)?;
        let value: serde_json::Value = serde_json::from_str(&stdout).map_err(|error| {
            DiscoveryError::Other(format!("failed to parse AWS EC2 inventory JSON: {error}"))
        })?;
        let mut items = Vec::new();
        if let Some(reservations) = value.get("Reservations").and_then(|v| v.as_array()) {
            for res in reservations {
                let Some(instances) = res.get("Instances").and_then(|v| v.as_array()) else {
                    continue;
                };
                for inst in instances {
                    let hostname = inst
                        .get("PrivateDnsName")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                        .or_else(|| {
                            inst.get("PublicDnsName")
                                .and_then(|v| v.as_str())
                                .filter(|s| !s.is_empty())
                        })
                        .or_else(|| {
                            inst.get("PrivateIpAddress")
                                .and_then(|v| v.as_str())
                                .filter(|s| !s.is_empty())
                        })
                        .or_else(|| {
                            inst.get("PublicIpAddress")
                                .and_then(|v| v.as_str())
                                .filter(|s| !s.is_empty())
                        });
                    let Some(hostname) = hostname else { continue };
                    let instance_id = inst
                        .get("InstanceId")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    let state = inst
                        .get("State")
                        .and_then(|s| s.get("Name"))
                        .and_then(|v| v.as_str())
                        .map(str::to_string);
                    let mut tags = HashMap::new();
                    if let Some(tag_list) = inst.get("Tags").and_then(|v| v.as_array()) {
                        for tag in tag_list {
                            if let (Some(k), Some(v)) = (
                                tag.get("Key").and_then(|x| x.as_str()),
                                tag.get("Value").and_then(|x| x.as_str()),
                            ) {
                                tags.insert(k.to_string(), v.to_string());
                            }
                        }
                    }
                    items.push(AwsInstanceRecord {
                        instance_id,
                        hostname: hostname.to_string(),
                        port: None,
                        region: region.map(str::to_string),
                        state,
                        tags,
                        access_method: Some(AccessMethod::Ssh),
                    });
                }
            }
        }
        let next_page_token = value
            .get("NextToken")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        Ok(InventoryPage {
            items,
            next_page_token,
        })
    }
}

/// AWS EC2 inventory discovery provider.
#[derive(Clone)]
pub struct AwsInventoryProvider {
    region: Option<String>,
    tag_filters: HashMap<String, String>,
    bounds: DiscoveryBounds,
    adapter: Arc<dyn AwsEc2Adapter>,
}

impl std::fmt::Debug for AwsInventoryProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AwsInventoryProvider")
            .field("region", &self.region)
            .field("tag_filters", &self.tag_filters)
            .field("bounds", &self.bounds)
            .finish()
    }
}

impl AwsInventoryProvider {
    pub fn new(region: Option<String>, tag_filters: HashMap<String, String>) -> Self {
        Self {
            region,
            tag_filters,
            bounds: DiscoveryBounds::default(),
            adapter: Arc::new(SystemAwsEc2Adapter),
        }
    }

    pub fn with_adapter(mut self, adapter: Arc<dyn AwsEc2Adapter>) -> Self {
        self.adapter = adapter;
        self
    }

    pub fn with_bounds(mut self, bounds: DiscoveryBounds) -> Self {
        self.bounds = bounds;
        self
    }
}

impl InventoryProvider for AwsInventoryProvider {
    fn name(&self) -> &str {
        "aws"
    }

    fn discover(&self) -> Result<FleetInventory, DiscoveryError> {
        Ok(self.discover_with_metadata()?.inventory)
    }

    fn discover_with_metadata(&self) -> Result<ProviderDiscoveryResult, DiscoveryError> {
        self.adapter.check_capability(self.region.as_deref())?;
        let region = self.region.clone();
        let filters = self.tag_filters.clone();
        let adapter = Arc::clone(&self.adapter);
        collect_paginated_inventory(
            "aws",
            self.bounds,
            |page_token, remaining| {
                adapter.fetch_page(region.as_deref(), &filters, page_token, remaining)
            },
            |record| {
                if !filters
                    .iter()
                    .all(|(k, v)| record.tags.get(k).is_some_and(|val| val == v))
                {
                    return None;
                }
                let hostname = record.hostname.trim().to_string();
                if hostname.is_empty() {
                    return None;
                }
                let mut tags = record.tags;
                tags.insert("inventory_source".to_string(), "aws".to_string());
                if !record.instance_id.is_empty() {
                    tags.insert("aws_instance_id".to_string(), record.instance_id);
                }
                if let Some(reg) = record.region.or_else(|| region.clone()) {
                    tags.insert("aws_region".to_string(), reg);
                }
                if let Some(port) = record.port {
                    tags.insert("service_port".to_string(), port.to_string());
                }
                let status = match record.state.as_deref() {
                    Some("terminated" | "shutting-down" | "excluded") => {
                        Some(InventoryStatus::Excluded)
                    }
                    Some("stopped" | "stopping") => Some(InventoryStatus::Unreachable),
                    _ => Some(InventoryStatus::Active),
                };
                Some(HostRecord {
                    hostname,
                    port: record.port,
                    source: Some("aws".to_string()),
                    tags,
                    access_method: record.access_method.or(Some(AccessMethod::Ssh)),
                    credentials_ref: None,
                    last_seen: None,
                    status,
                })
            },
        )
    }
}

// ---------------------------------------------------------------------------
// GCP Compute Engine inventory provider
// ---------------------------------------------------------------------------

/// One read-only GCP Compute inventory record returned by a `GcpComputeAdapter`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcpInstanceRecord {
    pub name: String,
    pub zone: String,
    pub hostname: String,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub labels: HashMap<String, String>,
    #[serde(default)]
    pub access_method: Option<AccessMethod>,
}

/// Read-only GCP Compute inventory adapter interface.
pub trait GcpComputeAdapter: Send + Sync {
    fn check_capability(&self, project: Option<&str>) -> Result<(), DiscoveryError>;
    fn fetch_page(
        &self,
        project: Option<&str>,
        labels: &HashMap<String, String>,
        page_token: Option<&str>,
        timeout: Duration,
    ) -> Result<InventoryPage<GcpInstanceRecord>, DiscoveryError>;
}

/// System read-only GCP adapter backed by `gcloud compute instances list`.
#[derive(Debug, Clone, Default)]
pub struct SystemGcpComputeAdapter;

impl GcpComputeAdapter for SystemGcpComputeAdapter {
    fn check_capability(&self, project: Option<&str>) -> Result<(), DiscoveryError> {
        if !binary_in_path("gcloud") {
            return Err(DiscoveryError::CapabilityMissing {
                provider: "gcp".to_string(),
                capability: "gcloud-cli".to_string(),
            });
        }
        let has_project = project.is_some_and(|p| !p.trim().is_empty())
            || std::env::var_os("CLOUDSDK_CORE_PROJECT").is_some()
            || std::env::var_os("GOOGLE_CLOUD_PROJECT").is_some();
        let has_gcloud_cfg = dirs::home_dir()
            .is_some_and(|home| home.join(".config/gcloud/credentials.db").is_file());
        let has_adc = std::env::var_os("GOOGLE_APPLICATION_CREDENTIALS").is_some()
            || dirs::home_dir().is_some_and(|home| {
                home.join(".config/gcloud/application_default_credentials.json")
                    .is_file()
            });
        if !has_project && !has_gcloud_cfg {
            return Err(DiscoveryError::Unavailable {
                provider: "gcp".to_string(),
                reason: "no GCP project or gcloud configuration detected".to_string(),
            });
        }
        if !has_gcloud_cfg && !has_adc {
            return Err(DiscoveryError::Unavailable {
                provider: "gcp".to_string(),
                reason: "no GCP read-only credentials source configured".to_string(),
            });
        }
        Ok(())
    }

    fn fetch_page(
        &self,
        project: Option<&str>,
        labels: &HashMap<String, String>,
        _page_token: Option<&str>,
        timeout: Duration,
    ) -> Result<InventoryPage<GcpInstanceRecord>, DiscoveryError> {
        let mut args = vec![
            "compute".to_string(),
            "instances".to_string(),
            "list".to_string(),
            "--format=json".to_string(),
            "--limit=1000".to_string(),
            "--quiet".to_string(),
        ];
        if let Some(project) = project.filter(|p| !p.trim().is_empty()) {
            args.push(format!("--project={project}"));
        }
        let mut sorted_labels: Vec<(&String, &String)> = labels.iter().collect();
        sorted_labels.sort_by(|a, b| a.0.cmp(b.0));
        if !sorted_labels.is_empty() {
            let expr = sorted_labels
                .into_iter()
                .map(|(k, v)| format!("labels.{k}={v}"))
                .collect::<Vec<_>>()
                .join(" AND ");
            args.push(format!("--filter={expr}"));
        }
        let stdout = run_bounded_readonly_command("gcp", "gcloud", &args, timeout)?;
        let value: serde_json::Value = serde_json::from_str(&stdout).map_err(|error| {
            DiscoveryError::Other(format!(
                "failed to parse GCP Compute inventory JSON: {error}"
            ))
        })?;
        let mut items = Vec::new();
        if let Some(arr) = value.as_array() {
            for inst in arr {
                let name = inst
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let zone = inst
                    .get("zone")
                    .and_then(|v| v.as_str())
                    .and_then(|z| z.rsplit('/').next())
                    .unwrap_or("")
                    .to_string();
                let hostname = inst
                    .get("networkInterfaces")
                    .and_then(|v| v.as_array())
                    .and_then(|nics| nics.first())
                    .and_then(|nic| nic.get("networkIP"))
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .or_else(|| (!name.is_empty()).then(|| name.clone()));
                let Some(hostname) = hostname else { continue };
                let status = inst
                    .get("status")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                let mut inst_labels = HashMap::new();
                if let Some(obj) = inst.get("labels").and_then(|v| v.as_object()) {
                    for (k, v) in obj {
                        if let Some(vs) = v.as_str() {
                            inst_labels.insert(k.clone(), vs.to_string());
                        }
                    }
                }
                items.push(GcpInstanceRecord {
                    name,
                    zone,
                    hostname,
                    port: None,
                    status,
                    labels: inst_labels,
                    access_method: Some(AccessMethod::Ssh),
                });
            }
        }
        Ok(InventoryPage {
            items,
            next_page_token: None,
        })
    }
}

/// GCP Compute Engine inventory discovery provider.
#[derive(Clone)]
pub struct GcpInventoryProvider {
    project: Option<String>,
    labels: HashMap<String, String>,
    bounds: DiscoveryBounds,
    adapter: Arc<dyn GcpComputeAdapter>,
}

impl std::fmt::Debug for GcpInventoryProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GcpInventoryProvider")
            .field("project", &self.project)
            .field("labels", &self.labels)
            .field("bounds", &self.bounds)
            .finish()
    }
}

impl GcpInventoryProvider {
    pub fn new(project: Option<String>, labels: HashMap<String, String>) -> Self {
        Self {
            project,
            labels,
            bounds: DiscoveryBounds::default(),
            adapter: Arc::new(SystemGcpComputeAdapter),
        }
    }

    pub fn with_adapter(mut self, adapter: Arc<dyn GcpComputeAdapter>) -> Self {
        self.adapter = adapter;
        self
    }

    pub fn with_bounds(mut self, bounds: DiscoveryBounds) -> Self {
        self.bounds = bounds;
        self
    }
}

impl InventoryProvider for GcpInventoryProvider {
    fn name(&self) -> &str {
        "gcp"
    }

    fn discover(&self) -> Result<FleetInventory, DiscoveryError> {
        Ok(self.discover_with_metadata()?.inventory)
    }

    fn discover_with_metadata(&self) -> Result<ProviderDiscoveryResult, DiscoveryError> {
        self.adapter.check_capability(self.project.as_deref())?;
        let project = self.project.clone();
        let labels = self.labels.clone();
        let adapter = Arc::clone(&self.adapter);
        collect_paginated_inventory(
            "gcp",
            self.bounds,
            |page_token, remaining| {
                adapter.fetch_page(project.as_deref(), &labels, page_token, remaining)
            },
            |record| {
                if !labels
                    .iter()
                    .all(|(k, v)| record.labels.get(k).is_some_and(|val| val == v))
                {
                    return None;
                }
                let hostname = record.hostname.trim().to_string();
                if hostname.is_empty() {
                    return None;
                }
                let mut tags = record.labels;
                tags.insert("inventory_source".to_string(), "gcp".to_string());
                if let Some(proj) = &project {
                    tags.insert("gcp_project".to_string(), proj.clone());
                }
                if !record.zone.is_empty() {
                    tags.insert("gcp_zone".to_string(), record.zone);
                }
                if !record.name.is_empty() {
                    tags.insert("gcp_instance".to_string(), record.name);
                }
                if let Some(port) = record.port {
                    tags.insert("service_port".to_string(), port.to_string());
                }
                let status = match record.status.as_deref() {
                    Some("TERMINATED" | "STOPPED" | "STOPPING") => {
                        Some(InventoryStatus::Unreachable)
                    }
                    Some("EXCLUDED") => Some(InventoryStatus::Excluded),
                    _ => Some(InventoryStatus::Active),
                };
                Some(HostRecord {
                    hostname,
                    port: record.port,
                    source: Some("gcp".to_string()),
                    tags,
                    access_method: record.access_method.or(Some(AccessMethod::Ssh)),
                    credentials_ref: None,
                    last_seen: None,
                    status,
                })
            },
        )
    }
}

// ---------------------------------------------------------------------------
// Kubernetes inventory provider
// ---------------------------------------------------------------------------

/// One read-only Kubernetes inventory record returned by a `K8sInventoryAdapter`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct K8sTargetRecord {
    pub name: String,
    pub namespace: String,
    pub hostname: String,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub phase: Option<String>,
    #[serde(default)]
    pub labels: HashMap<String, String>,
    #[serde(default)]
    pub access_method: Option<AccessMethod>,
}

/// Read-only Kubernetes inventory adapter interface.
pub trait K8sInventoryAdapter: Send + Sync {
    fn check_capability(&self, namespace: Option<&str>) -> Result<(), DiscoveryError>;
    fn fetch_page(
        &self,
        namespace: Option<&str>,
        label_selector: Option<&str>,
        page_token: Option<&str>,
        timeout: Duration,
    ) -> Result<InventoryPage<K8sTargetRecord>, DiscoveryError>;
}

/// System read-only Kubernetes adapter backed by `kubectl get pods`.
#[derive(Debug, Clone, Default)]
pub struct SystemK8sInventoryAdapter;

impl K8sInventoryAdapter for SystemK8sInventoryAdapter {
    fn check_capability(&self, _namespace: Option<&str>) -> Result<(), DiscoveryError> {
        if !binary_in_path("kubectl") {
            return Err(DiscoveryError::CapabilityMissing {
                provider: "k8s".to_string(),
                capability: "kubectl-cli".to_string(),
            });
        }
        let has_kubeconfig = std::env::var_os("KUBECONFIG").is_some()
            || dirs::home_dir().is_some_and(|home| home.join(".kube/config").is_file())
            || Path::new("/var/run/secrets/kubernetes.io/serviceaccount/token").is_file();
        if !has_kubeconfig {
            return Err(DiscoveryError::Unavailable {
                provider: "k8s".to_string(),
                reason: "no kubeconfig or in-cluster service account detected".to_string(),
            });
        }
        Ok(())
    }

    fn fetch_page(
        &self,
        namespace: Option<&str>,
        label_selector: Option<&str>,
        page_token: Option<&str>,
        timeout: Duration,
    ) -> Result<InventoryPage<K8sTargetRecord>, DiscoveryError> {
        let req_timeout_secs = timeout.as_secs().max(1);
        let mut args = vec![
            "get".to_string(),
            "pods".to_string(),
            "-o".to_string(),
            "json".to_string(),
            format!("--request-timeout={req_timeout_secs}s"),
        ];
        if let Some(ns) = namespace.filter(|n| !n.trim().is_empty()) {
            args.push("-n".to_string());
            args.push(ns.to_string());
        } else {
            args.push("--all-namespaces".to_string());
        }
        if let Some(selector) = label_selector.filter(|s| !s.trim().is_empty()) {
            args.push("-l".to_string());
            args.push(selector.to_string());
        }
        if let Some(token) = page_token {
            args.push(format!("--continue={token}"));
        }
        let stdout = run_bounded_readonly_command("k8s", "kubectl", &args, timeout)?;
        let value: serde_json::Value = serde_json::from_str(&stdout).map_err(|error| {
            DiscoveryError::Other(format!(
                "failed to parse Kubernetes inventory JSON: {error}"
            ))
        })?;
        let mut items = Vec::new();
        if let Some(arr) = value.get("items").and_then(|v| v.as_array()) {
            for pod in arr {
                let meta = pod.get("metadata");
                let status_obj = pod.get("status");
                let name = meta
                    .and_then(|m| m.get("name"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let ns = meta
                    .and_then(|m| m.get("namespace"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("default")
                    .to_string();
                let hostname = status_obj
                    .and_then(|s| s.get("podIP"))
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .or_else(|| {
                        pod.get("spec")
                            .and_then(|s| s.get("nodeName"))
                            .and_then(|v| v.as_str())
                            .filter(|s| !s.is_empty())
                    });
                let Some(hostname) = hostname else { continue };
                let phase = status_obj
                    .and_then(|s| s.get("phase"))
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                let mut labels = HashMap::new();
                if let Some(obj) = meta
                    .and_then(|m| m.get("labels"))
                    .and_then(|v| v.as_object())
                {
                    for (k, v) in obj {
                        if let Some(vs) = v.as_str() {
                            labels.insert(k.clone(), vs.to_string());
                        }
                    }
                }
                items.push(K8sTargetRecord {
                    name,
                    namespace: ns,
                    hostname: hostname.to_string(),
                    port: None,
                    phase,
                    labels,
                    access_method: Some(AccessMethod::Api),
                });
            }
        }
        let next_page_token = value
            .get("metadata")
            .and_then(|m| m.get("continue"))
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        Ok(InventoryPage {
            items,
            next_page_token,
        })
    }
}

/// Kubernetes inventory discovery provider.
#[derive(Clone)]
pub struct K8sInventoryProvider {
    namespace: Option<String>,
    label_selector: Option<String>,
    bounds: DiscoveryBounds,
    adapter: Arc<dyn K8sInventoryAdapter>,
}

impl std::fmt::Debug for K8sInventoryProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("K8sInventoryProvider")
            .field("namespace", &self.namespace)
            .field("label_selector", &self.label_selector)
            .field("bounds", &self.bounds)
            .finish()
    }
}

impl K8sInventoryProvider {
    pub fn new(namespace: Option<String>, label_selector: Option<String>) -> Self {
        Self {
            namespace,
            label_selector,
            bounds: DiscoveryBounds::default(),
            adapter: Arc::new(SystemK8sInventoryAdapter),
        }
    }

    pub fn with_adapter(mut self, adapter: Arc<dyn K8sInventoryAdapter>) -> Self {
        self.adapter = adapter;
        self
    }

    pub fn with_bounds(mut self, bounds: DiscoveryBounds) -> Self {
        self.bounds = bounds;
        self
    }
}

fn k8s_label_selector_matches(labels: &HashMap<String, String>, selector: &str) -> bool {
    for clause in selector.split(',').map(str::trim).filter(|c| !c.is_empty()) {
        if let Some((k, v)) = clause.split_once("!=") {
            if labels.get(k.trim()).is_some_and(|val| val == v.trim()) {
                return false;
            }
        } else if let Some((k, v)) = clause.split_once('=') {
            if !labels.get(k.trim()).is_some_and(|val| val == v.trim()) {
                return false;
            }
        } else if !labels.contains_key(clause) {
            return false;
        }
    }
    true
}

impl InventoryProvider for K8sInventoryProvider {
    fn name(&self) -> &str {
        "k8s"
    }

    fn discover(&self) -> Result<FleetInventory, DiscoveryError> {
        Ok(self.discover_with_metadata()?.inventory)
    }

    fn discover_with_metadata(&self) -> Result<ProviderDiscoveryResult, DiscoveryError> {
        self.adapter.check_capability(self.namespace.as_deref())?;
        let namespace = self.namespace.clone();
        let selector = self.label_selector.clone();
        let adapter = Arc::clone(&self.adapter);
        collect_paginated_inventory(
            "k8s",
            self.bounds,
            |page_token, remaining| {
                adapter.fetch_page(
                    namespace.as_deref(),
                    selector.as_deref(),
                    page_token,
                    remaining,
                )
            },
            |record| {
                if let Some(expected_ns) = namespace.as_deref().filter(|n| !n.is_empty()) {
                    if record.namespace != expected_ns {
                        return None;
                    }
                }
                if let Some(sel) = selector.as_deref().filter(|s| !s.is_empty()) {
                    if !k8s_label_selector_matches(&record.labels, sel) {
                        return None;
                    }
                }
                let hostname = record.hostname.trim().to_string();
                if hostname.is_empty() {
                    return None;
                }
                let mut tags = record.labels;
                tags.insert("inventory_source".to_string(), "k8s".to_string());
                if !record.namespace.is_empty() {
                    tags.insert("k8s_namespace".to_string(), record.namespace);
                }
                if !record.name.is_empty() {
                    tags.insert("k8s_name".to_string(), record.name);
                }
                if let Some(port) = record.port {
                    tags.insert("service_port".to_string(), port.to_string());
                }
                let status = match record.phase.as_deref() {
                    Some("Failed" | "Unknown") => Some(InventoryStatus::Unreachable),
                    Some("Excluded") => Some(InventoryStatus::Excluded),
                    _ => Some(InventoryStatus::Active),
                };
                Some(HostRecord {
                    hostname,
                    port: record.port,
                    source: Some("k8s".to_string()),
                    tags,
                    access_method: record.access_method.or(Some(AccessMethod::Api)),
                    credentials_ref: None,
                    last_seen: None,
                    status,
                })
            },
        )
    }
}

// ---------------------------------------------------------------------------
// Deterministic inventory merging
// ---------------------------------------------------------------------------

fn record_primary_source(host: &HostRecord) -> &str {
    host.source
        .as_deref()
        .or_else(|| host.tags.get("inventory_source").map(String::as_str))
        .unwrap_or("")
}

fn source_priority_key(host: &HostRecord) -> (u8, &str, Option<u16>) {
    let src = record_primary_source(host);
    // Static / ssh_config preferences win deterministically on non-security tag collisions,
    // regardless of the order providers ran in.
    let rank = match src {
        "static" => 0,
        "ssh_config" => 1,
        "" => 3,
        _ => 2,
    };
    (rank, src, host.port)
}

fn merge_access_method(
    current: Option<AccessMethod>,
    next: Option<AccessMethod>,
) -> Option<AccessMethod> {
    fn weight(method: Option<AccessMethod>) -> u8 {
        match method {
            // Unsupported transports strictly dominate SSH/None so merging can
            // never hide an unsupported transport; Api > Agent tie-breaks deterministically.
            Some(AccessMethod::Api) => 3,
            Some(AccessMethod::Agent) => 2,
            Some(AccessMethod::Ssh) => 1,
            None => 0,
        }
    }
    if weight(next) > weight(current) {
        next
    } else {
        current
    }
}

fn merge_inventory_status(
    current: Option<InventoryStatus>,
    next: Option<InventoryStatus>,
) -> Option<InventoryStatus> {
    fn weight(status: Option<InventoryStatus>) -> u8 {
        match status {
            Some(InventoryStatus::Excluded) => 3,
            Some(InventoryStatus::Unreachable) => 2,
            Some(InventoryStatus::Active) => 1,
            None => 0,
        }
    }
    if weight(next) > weight(current) {
        next
    } else {
        current
    }
}

fn merge_host_group(
    hostname: String,
    port: Option<u16>,
    mut records: Vec<&HostRecord>,
) -> HostRecord {
    records.sort_by(|a, b| {
        source_priority_key(a)
            .cmp(&source_priority_key(b))
            .then_with(|| a.credentials_ref.cmp(&b.credentials_ref))
            .then_with(|| a.last_seen.cmp(&b.last_seen))
    });

    let mut sources: BTreeSet<String> = BTreeSet::new();
    let mut tags: BTreeMap<String, String> = BTreeMap::new();
    let mut access_method: Option<AccessMethod> = None;
    let mut credentials_ref: Option<String> = None;
    let mut last_seen: Option<String> = None;
    let mut status: Option<InventoryStatus> = None;

    for record in &records {
        if let Some(src) = &record.source {
            for part in src.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                sources.insert(part.to_string());
            }
        }
        if let Some(tag_src) = record.tags.get("inventory_source") {
            for part in tag_src.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                sources.insert(part.to_string());
            }
        }

        let mut sorted_tags: Vec<(&String, &String)> = record.tags.iter().collect();
        sorted_tags.sort_by(|a, b| a.0.cmp(b.0));
        for (k, v) in sorted_tags {
            if k == "inventory_source" {
                continue;
            }
            tags.entry(k.clone()).or_insert_with(|| v.clone());
        }

        access_method = merge_access_method(access_method, record.access_method);
        status = merge_inventory_status(status, record.status);
        if credentials_ref.is_none() {
            credentials_ref = record.credentials_ref.clone();
        }
        if let Some(candidate) = &record.last_seen {
            if last_seen.as_ref().is_none_or(|cur| candidate > cur) {
                last_seen = Some(candidate.clone());
            }
        }
    }

    let merged_source = if sources.is_empty() {
        None
    } else {
        let joined = sources.into_iter().collect::<Vec<_>>().join(",");
        tags.insert("inventory_source".to_string(), joined.clone());
        Some(joined)
    };
    if let Some(p) = port {
        tags.entry("service_port".to_string())
            .or_insert_with(|| p.to_string());
    }

    HostRecord {
        hostname,
        port,
        source: merged_source,
        tags: tags.into_iter().collect(),
        access_method,
        credentials_ref,
        last_seen,
        status,
    }
}

type HostMergeBucket<'a> = (Vec<&'a HostRecord>, BTreeMap<u16, Vec<&'a HostRecord>>);

/// Deterministically merge fleet inventories while preserving host, service port,
/// source attribution, tags, exclusions, and unsupported transport refusal.
pub fn merge_inventories(inventories: &[FleetInventory]) -> FleetInventory {
    let mut by_hostname: BTreeMap<String, HostMergeBucket<'_>> = BTreeMap::new();

    for inventory in inventories {
        for host in &inventory.hosts {
            let entry = by_hostname
                .entry(host.hostname.clone())
                .or_insert_with(|| (Vec::new(), BTreeMap::new()));
            match host.port {
                None => entry.0.push(host),
                Some(port) => entry.1.entry(port).or_default().push(host),
            }
        }
    }

    let mut hosts = Vec::new();
    for (hostname, (portless, by_port)) in by_hostname {
        if by_port.is_empty() {
            hosts.push(merge_host_group(hostname, None, portless));
        } else {
            for (port, mut ported_records) in by_port {
                ported_records.extend(portless.iter().copied());
                hosts.push(merge_host_group(
                    hostname.clone(),
                    Some(port),
                    ported_records,
                ));
            }
        }
    }

    hosts.sort_by(|a, b| {
        a.hostname
            .cmp(&b.hostname)
            .then_with(|| a.port.cmp(&b.port))
    });

    FleetInventory {
        schema_version: INVENTORY_SCHEMA_VERSION.to_string(),
        generated_at: Utc::now().to_rfc3339(),
        hosts,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ssh_fixture(contents: &str) -> (tempfile::TempDir, PathBuf) {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("config");
        fs::write(&path, contents).unwrap();
        (directory, path)
    }

    #[test]
    fn ssh_aliases_keep_connection_names_and_first_applicable_values() {
        let (_directory, path) = ssh_fixture(
            r#"
Host dev-a dev-b
    User build
    Port=2222
Host dev-a
    HostName 192.0.2.10
    User ignored-later-value
Host dev-* !dev-b
    HostName shared.example
Host *
    HostName fallback.example
    User fallback
    Port 22
"#,
        );
        let inventory = SshConfigInventoryProvider::from_path(&path)
            .discover()
            .unwrap();
        assert_eq!(
            inventory
                .hosts
                .iter()
                .map(|host| host.hostname.as_str())
                .collect::<Vec<_>>(),
            vec!["dev-a", "dev-b"]
        );
        let a = &inventory.hosts[0];
        assert_eq!(a.tags["ssh_hostname"], "192.0.2.10");
        assert_eq!(a.tags["ssh_user"], "build");
        assert_eq!(a.tags["ssh_port"], "2222");
        let b = &inventory.hosts[1];
        assert_eq!(b.tags["ssh_hostname"], "fallback.example");
        assert_eq!(b.tags["ssh_port"], "2222");
        assert_eq!(a.access_method, Some(AccessMethod::Ssh));
    }

    #[test]
    fn ssh_global_values_win_and_negated_aliases_do_not_materialize() {
        let (_directory, path) = ssh_fixture("User first\nHost no !no yes\n User later\nHost yes\n Port 2200\nHost *.example ? !never\n");
        let inventory = SshConfigInventoryProvider::from_path(&path)
            .discover()
            .unwrap();
        assert_eq!(inventory.hosts.len(), 1);
        assert_eq!(inventory.hosts[0].hostname, "yes");
        assert_eq!(inventory.hosts[0].tags["ssh_user"], "first");
        assert_eq!(inventory.hosts[0].tags["ssh_port"], "2200");
    }

    #[test]
    fn ssh_include_globs_use_lexical_order_and_restore_outer_scope() {
        let (directory, path) =
            ssh_fixture("Include \"~/configs/[12]-*.conf\"\nHost final\n User final-user\n");
        let fragments = directory.path().join("configs");
        fs::create_dir(&fragments).unwrap();
        fs::write(
            fragments.join("2-default.conf"),
            "Host *\n User fallback\nHost second\n HostName two.example\n",
        )
        .unwrap();
        fs::write(
            fragments.join("1-first.conf"),
            "Host first\n User preferred\n",
        )
        .unwrap();
        fs::write(fragments.join(".hidden.conf"), "Host hidden\n").unwrap();
        let mut parser = SshConfigParser::new(Some(directory.path().into()));
        parser.read_file(&path, false).unwrap();
        let inventory = parser.inventory().unwrap();
        assert_eq!(
            inventory
                .hosts
                .iter()
                .map(|host| host.hostname.as_str())
                .collect::<Vec<_>>(),
            vec!["first", "second", "final"]
        );
        assert_eq!(inventory.hosts[0].tags["ssh_user"], "preferred");
        assert_eq!(inventory.hosts[1].tags["ssh_user"], "fallback");
        // The wildcard in the second include applies before the later explicit
        // stanza, and the first-value rule therefore preserves its value.
        assert_eq!(inventory.hosts[2].tags["ssh_user"], "fallback");
    }

    #[test]
    fn ssh_include_does_not_leak_its_host_state_back_to_parent() {
        let (directory, path) = ssh_fixture("Include ~/fragment\nUser global\nHost other\n");
        fs::write(directory.path().join("fragment"), "Host first\n").unwrap();
        let mut parser = SshConfigParser::new(Some(directory.path().into()));
        parser.read_file(&path, false).unwrap();
        let inventory = parser.inventory().unwrap();
        assert_eq!(inventory.hosts[1].tags["ssh_user"], "global");
    }

    #[test]
    fn ssh_relative_includes_start_at_user_ssh_directory() {
        let (directory, path) = ssh_fixture("Include config.d/*.conf missing.conf\n");
        let fragments = directory.path().join(".ssh/config.d");
        fs::create_dir_all(&fragments).unwrap();
        fs::write(
            fragments.join("worker.conf"),
            "Host worker-1\n HostName worker.example\n",
        )
        .unwrap();
        let mut parser = SshConfigParser::new(Some(directory.path().into()));
        parser.read_file(&path, false).unwrap();
        let inventory = parser.inventory().unwrap();
        assert_eq!(inventory.hosts[0].hostname, "worker-1");
    }

    #[test]
    fn ssh_match_commands_are_never_run_and_metadata_is_not_guessed() {
        let (directory, path) = ssh_fixture("");
        let marker = directory.path().join("must-not-exist");
        fs::write(&path, format!("Host node\n HostName original.example\nMatch exec \"touch {}\"\n User conditional\nMatch all\n User fallback\n", marker.display())).unwrap();
        let inventory = SshConfigInventoryProvider::from_path(&path)
            .discover()
            .unwrap();
        assert_eq!(inventory.hosts[0].hostname, "node");
        assert!(!marker.exists());
        assert!(!inventory.hosts[0].tags.contains_key("ssh_user"));
        assert!(!inventory.hosts[0].tags.contains_key("ssh_hostname"));
        assert_eq!(
            inventory.hosts[0].tags["ssh_metadata"],
            "deferred_to_ssh_match_or_canonicalization"
        );
    }

    #[test]
    fn ssh_conditional_include_and_dynamic_paths_refuse_partial_inventory() {
        for contents in [
            "Host foo\n Include missing\n",
            "Host foo\nMatch exec false\n Include missing\n",
            "Include ${HOME}/config\nHost foo\n",
            "Include ~/.ssh/%h.conf\nHost foo\n",
        ] {
            let (_directory, path) = ssh_fixture(contents);
            assert!(
                SshConfigInventoryProvider::from_path(&path)
                    .discover()
                    .is_err(),
                "{contents}"
            );
        }
    }

    #[test]
    fn ssh_include_cycle_and_depth_are_bounded() {
        let (directory, path) = ssh_fixture("");
        fs::write(&path, format!("Include {}\nHost node\n", path.display())).unwrap();
        let error = SshConfigInventoryProvider::from_path(&path)
            .discover()
            .unwrap_err();
        assert!(error.to_string().contains("cycle"));
        for index in 0..=SSH_CONFIG_MAX_DEPTH {
            let next = directory.path().join(format!("depth-{}", index + 1));
            fs::write(
                directory.path().join(format!("depth-{index}")),
                format!("Include {}\n", next.display()),
            )
            .unwrap();
        }
        let error = SshConfigInventoryProvider::from_path(&directory.path().join("depth-0"))
            .discover()
            .unwrap_err();
        assert!(error.to_string().contains("depth"));
    }

    #[test]
    fn ssh_missing_root_invalid_port_quotes_and_wildcard_only_fail() {
        let (directory, path) = ssh_fixture("Host *\nUser worker\n");
        assert!(SshConfigInventoryProvider::from_path(&path)
            .discover()
            .unwrap_err()
            .to_string()
            .contains("concrete"));
        assert!(
            SshConfigInventoryProvider::from_path(&directory.path().join("missing"))
                .discover()
                .is_err()
        );
        for contents in [
            "Host x\nPort 65536\n",
            "Host x\nPort 0\n",
            "Host \"unfinished\n",
            "Host x\nUser x y\n",
        ] {
            fs::write(&path, contents).unwrap();
            assert!(
                SshConfigInventoryProvider::from_path(&path)
                    .discover()
                    .is_err(),
                "{contents}"
            );
        }
    }

    #[test]
    fn ssh_quoted_values_comments_and_opaque_commands() {
        let (_directory, path) = ssh_fixture("# comment\n hOsT=\"node\" # comment\n User='build-user'\n HostName \"node.example\"\n ProxyCommand sh -c 'an opaque command\n LocalCommand touch /must-not-run\n");
        let inventory = SshConfigInventoryProvider::from_path(&path)
            .discover()
            .unwrap();
        assert_eq!(inventory.hosts[0].tags["ssh_user"], "build-user");
        assert_eq!(inventory.hosts[0].tags["ssh_hostname"], "node.example");
        assert_eq!(
            ssh_config_arguments(r#""a b" plain\ value # ignored"#).unwrap(),
            ["a b", "plain value"]
        );
    }

    #[cfg(unix)]
    #[test]
    fn ssh_includes_refuse_fifo_without_waiting_for_a_writer() {
        use std::os::unix::ffi::OsStrExt;
        let (directory, path) = ssh_fixture("");
        let fifo = directory.path().join("fifo");
        let name = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        // SAFETY: owned NUL-terminated pathname in a private test directory.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        fs::write(&path, format!("Include {}\nHost node\n", fifo.display())).unwrap();
        let error = SshConfigInventoryProvider::from_path(&path)
            .discover()
            .unwrap_err();
        assert!(error.to_string().contains("regular file"));
    }

    #[test]
    fn discovery_merge_cannot_hide_exclusion_or_unsupported_transport() {
        let mut first = crate::fleet::inventory::parse_inventory_str(
            r#"{"hosts":[{"host":"node","access_method":"ssh","status":"active"}]}"#,
            crate::fleet::inventory::InventoryFormat::Json,
        )
        .unwrap();
        let mut second = first.clone();
        second.hosts[0].status = Some(InventoryStatus::Excluded);
        assert_eq!(
            merge_inventories(&[first.clone(), second]).hosts[0].status,
            Some(InventoryStatus::Excluded)
        );
        let mut second = first.clone();
        second.hosts[0].access_method = Some(AccessMethod::Api);
        assert!(crate::fleet::inventory::select_ssh_hosts(
            &merge_inventories(&[first.clone(), second]),
            &[]
        )
        .is_err());
        first.hosts[0].status = Some(InventoryStatus::Excluded);
        assert!(
            crate::fleet::inventory::select_ssh_hosts(&merge_inventories(&[first]), &[]).is_err()
        );
    }

    #[test]
    fn parse_discovery_config_toml_static() {
        let input = r#"
schema_version = "1.0.0"

[[providers]]
type = "static"
path = "fleet.toml"
"#;
        let config = FleetDiscoveryConfig::parse_str(input, DiscoveryConfigFormat::Toml).unwrap();
        assert_eq!(config.providers.len(), 1);
        match &config.providers[0] {
            ProviderConfig::Static { path } => assert_eq!(path, "fleet.toml"),
            _ => panic!("unexpected provider type"),
        }
    }

    #[test]
    fn registry_requires_providers() {
        let config = FleetDiscoveryConfig {
            schema_version: DISCOVERY_SCHEMA_VERSION.to_string(),
            generated_at: None,
            providers: Vec::new(),
            cache_ttl_secs: None,
            refresh_interval_secs: None,
            stale_while_revalidate_secs: None,
        };
        let err = ProviderRegistry::from_config(&config)
            .err()
            .expect("expected error");
        assert!(err.to_string().contains("no providers"));
    }

    // ── DiscoveryConfigFormat ───────────────────────────────────────

    #[test]
    fn config_format_as_str() {
        assert_eq!(DiscoveryConfigFormat::Toml.as_str(), "toml");
        assert_eq!(DiscoveryConfigFormat::Yaml.as_str(), "yaml");
        assert_eq!(DiscoveryConfigFormat::Json.as_str(), "json");
    }

    #[test]
    fn config_format_eq() {
        assert_eq!(DiscoveryConfigFormat::Toml, DiscoveryConfigFormat::Toml);
        assert_ne!(DiscoveryConfigFormat::Toml, DiscoveryConfigFormat::Json);
    }

    // ── detect_format ───────────────────────────────────────────────

    #[test]
    fn detect_format_toml() {
        let fmt = detect_format(Path::new("fleet.toml")).unwrap();
        assert_eq!(fmt, DiscoveryConfigFormat::Toml);
    }

    #[test]
    fn detect_format_yaml() {
        let fmt = detect_format(Path::new("fleet.yaml")).unwrap();
        assert_eq!(fmt, DiscoveryConfigFormat::Yaml);
    }

    #[test]
    fn detect_format_yml() {
        let fmt = detect_format(Path::new("fleet.yml")).unwrap();
        assert_eq!(fmt, DiscoveryConfigFormat::Yaml);
    }

    #[test]
    fn detect_format_json() {
        let fmt = detect_format(Path::new("fleet.json")).unwrap();
        assert_eq!(fmt, DiscoveryConfigFormat::Json);
    }

    #[test]
    fn detect_format_uppercase() {
        let fmt = detect_format(Path::new("fleet.TOML")).unwrap();
        assert_eq!(fmt, DiscoveryConfigFormat::Toml);
    }

    #[test]
    fn detect_format_unknown() {
        let err = detect_format(Path::new("fleet.xml")).unwrap_err();
        assert!(err.to_string().contains("unsupported"));
    }

    #[test]
    fn detect_format_no_extension() {
        let err = detect_format(Path::new("fleet")).unwrap_err();
        assert!(err.to_string().contains("unsupported"));
    }

    // ── parse_str TOML ──────────────────────────────────────────────

    #[test]
    fn parse_toml_dns_provider() {
        let input = r#"
[[providers]]
type = "dns"
service = "myservice"
domain = "example.com"
use_srv = false
port = 8080
"#;
        let config = FleetDiscoveryConfig::parse_str(input, DiscoveryConfigFormat::Toml).unwrap();
        match &config.providers[0] {
            ProviderConfig::Dns {
                service,
                domain,
                use_srv,
                port,
            } => {
                assert_eq!(service, "myservice");
                assert_eq!(domain.as_deref(), Some("example.com"));
                assert!(!use_srv);
                assert_eq!(*port, Some(8080));
            }
            _ => panic!("expected Dns"),
        }
    }

    #[test]
    fn parse_toml_defaults() {
        let input = r#"
[[providers]]
type = "static"
path = "hosts.toml"
"#;
        let config = FleetDiscoveryConfig::parse_str(input, DiscoveryConfigFormat::Toml).unwrap();
        assert_eq!(config.schema_version, DISCOVERY_SCHEMA_VERSION);
        assert!(config.generated_at.is_none());
        assert!(config.cache_ttl_secs.is_none());
    }

    #[test]
    fn parse_toml_with_cache_ttl() {
        let input = r#"
cache_ttl_secs = 300
refresh_interval_secs = 60
stale_while_revalidate_secs = 120

[[providers]]
type = "static"
path = "fleet.toml"
"#;
        let config = FleetDiscoveryConfig::parse_str(input, DiscoveryConfigFormat::Toml).unwrap();
        assert_eq!(config.cache_ttl_secs, Some(300));
        assert_eq!(config.refresh_interval_secs, Some(60));
        assert_eq!(config.stale_while_revalidate_secs, Some(120));
    }

    // ── parse_str JSON ──────────────────────────────────────────────

    #[test]
    fn parse_json_static() {
        let input = r#"{"providers":[{"type":"static","path":"hosts.json"}]}"#;
        let config = FleetDiscoveryConfig::parse_str(input, DiscoveryConfigFormat::Json).unwrap();
        assert_eq!(config.providers.len(), 1);
    }

    #[test]
    fn parse_json_multiple_providers() {
        let input = r#"{
            "providers": [
                {"type": "static", "path": "hosts.json"},
                {"type": "dns", "service": "svc"}
            ]
        }"#;
        let config = FleetDiscoveryConfig::parse_str(input, DiscoveryConfigFormat::Json).unwrap();
        assert_eq!(config.providers.len(), 2);
    }

    #[test]
    fn parse_json_invalid() {
        let result = FleetDiscoveryConfig::parse_str("{bad}", DiscoveryConfigFormat::Json);
        assert!(result.is_err());
    }

    // ── parse_str YAML ──────────────────────────────────────────────

    #[test]
    fn parse_yaml_static() {
        let input = "providers:\n  - type: static\n    path: hosts.yaml\n";
        let config = FleetDiscoveryConfig::parse_str(input, DiscoveryConfigFormat::Yaml).unwrap();
        assert_eq!(config.providers.len(), 1);
        match &config.providers[0] {
            ProviderConfig::Static { path } => assert_eq!(path, "hosts.yaml"),
            other => panic!("expected Static provider, got {other:?}"),
        }
    }

    #[test]
    fn parse_yaml_malformed_is_error() {
        let input = "providers: [{type: static, path: hosts.yaml}";
        let error =
            FleetDiscoveryConfig::parse_str(input, DiscoveryConfigFormat::Yaml).unwrap_err();
        assert!(error
            .to_string()
            .contains("failed to parse yaml discovery config"));
    }

    #[test]
    fn parse_yaml_unknown_provider_is_error() {
        let input = "providers:\n  - type: unknown\n    path: hosts.yaml\n";
        let error =
            FleetDiscoveryConfig::parse_str(input, DiscoveryConfigFormat::Yaml).unwrap_err();
        assert!(error
            .to_string()
            .contains("failed to parse yaml discovery config"));
    }

    #[test]
    fn parse_yaml_missing_static_path_is_error() {
        let input = "providers:\n  - type: static\n";
        let error =
            FleetDiscoveryConfig::parse_str(input, DiscoveryConfigFormat::Yaml).unwrap_err();
        assert!(error
            .to_string()
            .contains("failed to parse yaml discovery config"));
        assert!(error.to_string().contains("path"));
    }

    // ── ProviderConfig serde ────────────────────────────────────────

    #[test]
    fn provider_config_aws_serde() {
        let input =
            r#"{"providers":[{"type":"aws","region":"us-east-1","tag_filters":{"env":"prod"}}]}"#;
        let config = FleetDiscoveryConfig::parse_str(input, DiscoveryConfigFormat::Json).unwrap();
        match &config.providers[0] {
            ProviderConfig::Aws {
                region,
                tag_filters,
            } => {
                assert_eq!(region.as_deref(), Some("us-east-1"));
                assert_eq!(tag_filters.get("env").map(|s| s.as_str()), Some("prod"));
            }
            _ => panic!("expected Aws"),
        }
    }

    #[test]
    fn provider_config_gcp_serde() {
        let input =
            r#"{"providers":[{"type":"gcp","project":"my-proj","labels":{"team":"infra"}}]}"#;
        let config = FleetDiscoveryConfig::parse_str(input, DiscoveryConfigFormat::Json).unwrap();
        match &config.providers[0] {
            ProviderConfig::Gcp { project, labels } => {
                assert_eq!(project.as_deref(), Some("my-proj"));
                assert_eq!(labels.get("team").map(|s| s.as_str()), Some("infra"));
            }
            _ => panic!("expected Gcp"),
        }
    }

    #[test]
    fn provider_config_k8s_serde() {
        let input =
            r#"{"providers":[{"type":"k8s","namespace":"prod","label_selector":"app=web"}]}"#;
        let config = FleetDiscoveryConfig::parse_str(input, DiscoveryConfigFormat::Json).unwrap();
        match &config.providers[0] {
            ProviderConfig::K8s {
                namespace,
                label_selector,
            } => {
                assert_eq!(namespace.as_deref(), Some("prod"));
                assert_eq!(label_selector.as_deref(), Some("app=web"));
            }
            _ => panic!("expected K8s"),
        }
    }

    #[test]
    fn provider_config_dns_defaults() {
        let input = r#"{"providers":[{"type":"dns","service":"svc"}]}"#;
        let config = FleetDiscoveryConfig::parse_str(input, DiscoveryConfigFormat::Json).unwrap();
        match &config.providers[0] {
            ProviderConfig::Dns {
                use_srv,
                domain,
                port,
                ..
            } => {
                assert!(*use_srv); // default_use_srv is true
                assert!(domain.is_none());
                assert!(port.is_none());
            }
            _ => panic!("expected Dns"),
        }
    }

    // ── FleetDiscoveryConfig serde roundtrip ─────────────────────────

    #[test]
    fn discovery_config_serde_roundtrip() {
        let config = FleetDiscoveryConfig {
            schema_version: DISCOVERY_SCHEMA_VERSION.to_string(),
            generated_at: Some("2026-01-15T00:00:00Z".to_string()),
            providers: vec![ProviderConfig::Static {
                path: "fleet.toml".to_string(),
            }],
            cache_ttl_secs: Some(600),
            refresh_interval_secs: None,
            stale_while_revalidate_secs: None,
        };
        let json = serde_json::to_string(&config).unwrap();
        let back: FleetDiscoveryConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(back.schema_version, DISCOVERY_SCHEMA_VERSION);
        assert_eq!(back.providers.len(), 1);
        assert_eq!(back.cache_ttl_secs, Some(600));
    }

    // ── ProviderRegistry from_config ─────────────────────────────────

    #[test]
    fn registry_from_config_static() {
        let config = FleetDiscoveryConfig {
            schema_version: DISCOVERY_SCHEMA_VERSION.to_string(),
            generated_at: None,
            providers: vec![ProviderConfig::Static {
                path: "fleet.toml".to_string(),
            }],
            cache_ttl_secs: None,
            refresh_interval_secs: None,
            stale_while_revalidate_secs: None,
        };
        let registry = ProviderRegistry::from_config(&config).unwrap();
        assert_eq!(registry.providers.len(), 1);
    }

    #[test]
    fn registry_from_config_dns() {
        let config = FleetDiscoveryConfig {
            schema_version: DISCOVERY_SCHEMA_VERSION.to_string(),
            generated_at: None,
            providers: vec![ProviderConfig::Dns {
                service: "svc".to_string(),
                domain: None,
                use_srv: false,
                port: None,
            }],
            cache_ttl_secs: None,
            refresh_interval_secs: None,
            stale_while_revalidate_secs: None,
        };
        let registry = ProviderRegistry::from_config(&config).unwrap();
        assert_eq!(registry.providers.len(), 1);
    }

    #[test]
    fn registry_from_config_accepts_aws_provider() {
        let config = FleetDiscoveryConfig {
            schema_version: DISCOVERY_SCHEMA_VERSION.to_string(),
            generated_at: None,
            providers: vec![ProviderConfig::Aws {
                region: Some("us-east-1".to_string()),
                tag_filters: HashMap::new(),
            }],
            cache_ttl_secs: None,
            refresh_interval_secs: None,
            stale_while_revalidate_secs: None,
        };
        let registry = ProviderRegistry::from_config(&config).unwrap();
        assert_eq!(registry.len(), 1);
    }

    #[test]
    fn registry_from_config_accepts_gcp_provider() {
        let config = FleetDiscoveryConfig {
            schema_version: DISCOVERY_SCHEMA_VERSION.to_string(),
            generated_at: None,
            providers: vec![ProviderConfig::Gcp {
                project: Some("my-proj".to_string()),
                labels: HashMap::new(),
            }],
            cache_ttl_secs: None,
            refresh_interval_secs: None,
            stale_while_revalidate_secs: None,
        };
        let registry = ProviderRegistry::from_config(&config).unwrap();
        assert_eq!(registry.len(), 1);
    }

    #[test]
    fn registry_from_config_accepts_k8s_provider() {
        let config = FleetDiscoveryConfig {
            schema_version: DISCOVERY_SCHEMA_VERSION.to_string(),
            generated_at: None,
            providers: vec![ProviderConfig::K8s {
                namespace: Some("prod".to_string()),
                label_selector: None,
            }],
            cache_ttl_secs: None,
            refresh_interval_secs: None,
            stale_while_revalidate_secs: None,
        };
        let registry = ProviderRegistry::from_config(&config).unwrap();
        assert_eq!(registry.len(), 1);
    }

    // ── StaticInventoryProvider ──────────────────────────────────────

    #[test]
    fn static_provider_name() {
        let p = StaticInventoryProvider::new(PathBuf::from("fleet.toml"));
        assert_eq!(p.name(), "static");
    }

    #[test]
    fn static_provider_from_path() {
        let p = StaticInventoryProvider::from_path(Path::new("/tmp/fleet.toml"));
        assert_eq!(p.path, PathBuf::from("/tmp/fleet.toml"));
    }

    // ── DnsDiscoveryProvider ────────────────────────────────────────

    #[test]
    fn dns_provider_name() {
        let p = DnsDiscoveryProvider::new("svc", None, true, None);
        assert_eq!(p.name(), "dns");
    }

    #[test]
    fn dns_provider_construction() {
        let p = DnsDiscoveryProvider::new("myservice", Some("example.com"), false, Some(8080));
        assert_eq!(p.service, "myservice");
        assert_eq!(p.domain.as_deref(), Some("example.com"));
        assert!(!p.use_srv);
    }

    // ── merge_inventories ───────────────────────────────────────────

    #[test]
    fn merge_inventories_empty() {
        let result = merge_inventories(&[]);
        assert!(result.hosts.is_empty());
    }

    #[test]
    fn merge_inventories_single() {
        let inv = FleetInventory {
            schema_version: INVENTORY_SCHEMA_VERSION.to_string(),
            generated_at: Utc::now().to_rfc3339(),
            hosts: vec![HostRecord {
                hostname: "host1".to_string(),
                port: None,
                source: None,
                tags: HashMap::new(),
                access_method: None,
                credentials_ref: None,
                last_seen: None,
                status: None,
            }],
        };
        let result = merge_inventories(&[inv]);
        assert_eq!(result.hosts.len(), 1);
        assert_eq!(result.hosts[0].hostname, "host1");
    }

    #[test]
    fn merge_inventories_deduplicates_by_hostname() {
        let inv1 = FleetInventory {
            schema_version: INVENTORY_SCHEMA_VERSION.to_string(),
            generated_at: Utc::now().to_rfc3339(),
            hosts: vec![HostRecord {
                hostname: "host1".to_string(),
                port: None,
                source: None,
                tags: HashMap::from([("env".to_string(), "prod".to_string())]),
                access_method: None,
                credentials_ref: None,
                last_seen: None,
                status: None,
            }],
        };
        let inv2 = FleetInventory {
            schema_version: INVENTORY_SCHEMA_VERSION.to_string(),
            generated_at: Utc::now().to_rfc3339(),
            hosts: vec![HostRecord {
                hostname: "host1".to_string(),
                port: None,
                source: None,
                tags: HashMap::from([("role".to_string(), "web".to_string())]),
                access_method: None,
                credentials_ref: None,
                last_seen: Some("2026-01-01".to_string()),
                status: None,
            }],
        };
        let result = merge_inventories(&[inv1, inv2]);
        assert_eq!(result.hosts.len(), 1);
        // Tags merged
        assert_eq!(
            result.hosts[0].tags.get("env").map(|s| s.as_str()),
            Some("prod")
        );
        assert_eq!(
            result.hosts[0].tags.get("role").map(|s| s.as_str()),
            Some("web")
        );
        // last_seen filled from second
        assert!(result.hosts[0].last_seen.is_some());
    }

    #[test]
    fn merge_inventories_sorted_by_hostname() {
        let inv = FleetInventory {
            schema_version: INVENTORY_SCHEMA_VERSION.to_string(),
            generated_at: Utc::now().to_rfc3339(),
            hosts: vec![
                HostRecord {
                    hostname: "charlie".to_string(),
                    port: None,
                    source: None,
                    tags: HashMap::new(),
                    access_method: None,
                    credentials_ref: None,
                    last_seen: None,
                    status: None,
                },
                HostRecord {
                    hostname: "alpha".to_string(),
                    port: None,
                    source: None,
                    tags: HashMap::new(),
                    access_method: None,
                    credentials_ref: None,
                    last_seen: None,
                    status: None,
                },
                HostRecord {
                    hostname: "bravo".to_string(),
                    port: None,
                    source: None,
                    tags: HashMap::new(),
                    access_method: None,
                    credentials_ref: None,
                    last_seen: None,
                    status: None,
                },
            ],
        };
        let result = merge_inventories(&[inv]);
        assert_eq!(result.hosts[0].hostname, "alpha");
        assert_eq!(result.hosts[1].hostname, "bravo");
        assert_eq!(result.hosts[2].hostname, "charlie");
    }

    // ── DiscoveryError ──────────────────────────────────────────────

    #[test]
    fn discovery_error_display() {
        let e = DiscoveryError::Other("test error".to_string());
        assert!(e.to_string().contains("test error"));
    }

    // ── load_from_path with tempfile ─────────────────────────────────

    #[test]
    fn load_from_path_json() {
        let tmp = tempfile::NamedTempFile::with_suffix(".json").unwrap();
        std::fs::write(
            tmp.path(),
            r#"{"providers":[{"type":"static","path":"hosts.json"}]}"#,
        )
        .unwrap();
        let config = FleetDiscoveryConfig::load_from_path(tmp.path()).unwrap();
        assert_eq!(config.providers.len(), 1);
    }

    #[test]
    fn load_from_path_nonexistent() {
        let result = FleetDiscoveryConfig::load_from_path(Path::new(
            "/tmp/nonexistent-pt-discovery-test.json",
        ));
        assert!(result.is_err());
    }

    // ── Acceptance Test 1: DNS SRV (multiple targets, unequal ports, empty),
    //    non-SRV explicit port, disabled feature, downstream endpoint survival ─

    struct ControlledDnsResolver {
        response: Result<Vec<SrvRecord>, String>,
    }

    impl DnsResolver for ControlledDnsResolver {
        fn lookup_srv(
            &self,
            _query_name: &str,
            _timeout: Duration,
        ) -> Result<Vec<SrvRecord>, DiscoveryError> {
            match &self.response {
                Ok(records) => Ok(records.clone()),
                Err(msg) => Err(DiscoveryError::Unavailable {
                    provider: "dns".to_string(),
                    reason: msg.clone(),
                }),
            }
        }
    }

    #[test]
    fn dns_srv_multiple_targets_unequal_ports_survive_downstream_selection() {
        let resolver = Arc::new(ControlledDnsResolver {
            response: Ok(vec![
                SrvRecord {
                    priority: 10,
                    weight: 20,
                    port: 2222,
                    target: "node-a.example.com.".to_string(),
                },
                SrvRecord {
                    priority: 10,
                    weight: 10,
                    port: 2223,
                    target: "node-a.example.com.".to_string(),
                },
                SrvRecord {
                    priority: 20,
                    weight: 5,
                    port: 2200,
                    target: "node-b.example.com.".to_string(),
                },
                // RFC 2782 "." unavailable target must be filtered out.
                SrvRecord {
                    priority: 30,
                    weight: 0,
                    port: 0,
                    target: ".".to_string(),
                },
            ]),
        });
        let provider = DnsDiscoveryProvider::new("_ssh._tcp", Some("example.com"), true, None)
            .with_feature_enabled(true)
            .with_resolver(resolver);
        let mut registry = ProviderRegistry::new();
        registry.add_provider(Box::new(provider));
        let report = registry.discover_report();
        assert_eq!(report.completeness, DiscoveryCompleteness::Complete);
        assert_eq!(report.outcomes.len(), 1);
        assert_eq!(report.outcomes[0].status, ProviderOutcomeStatus::Ok);
        assert_eq!(report.outcomes[0].host_count, 3);

        assert_eq!(report.inventory.hosts.len(), 3);
        let endpoints: Vec<String> = report
            .inventory
            .hosts
            .iter()
            .map(HostRecord::endpoint_id)
            .collect();
        assert_eq!(
            endpoints,
            vec![
                "node-a.example.com:2222",
                "node-a.example.com:2223",
                "node-b.example.com:2200",
            ]
        );
        for host in &report.inventory.hosts {
            assert_eq!(host.source.as_deref(), Some("dns_srv"));
            assert_eq!(
                host.tags.get("dns_service").map(String::as_str),
                Some("_ssh._tcp.example.com")
            );
            assert_eq!(
                host.tags.get("service_port").map(String::as_str),
                Some(host.port.unwrap().to_string().as_str())
            );
        }

        // Downstream SSH selection preserves full host:port endpoint identity.
        let selected = crate::fleet::inventory::select_ssh_hosts(&report.inventory, &[]).unwrap();
        assert_eq!(
            selected,
            vec![
                "node-a.example.com:2222",
                "node-a.example.com:2223",
                "node-b.example.com:2200",
            ]
        );
        // Pattern filtering works by both hostname and host:port.
        let filtered = crate::fleet::inventory::select_ssh_hosts(
            &report.inventory,
            &["node-a.example.com*".to_string(), "!*:2223".to_string()],
        )
        .unwrap();
        assert_eq!(filtered, vec!["node-a.example.com:2222"]);

        // Downstream SSH argv builder routes each endpoint's distinct port to -p.
        let ssh_cfg = crate::fleet::ssh_scan::SshScanConfig::default();
        let args_a = crate::fleet::ssh_scan::build_ssh_command_args(
            &selected[0],
            &ssh_cfg,
            &["pt-core".to_string()],
        )
        .unwrap();
        let p_idx = args_a.iter().position(|a| a == "-p").unwrap();
        assert_eq!(args_a[p_idx + 1], "2222");
        let sep_idx = args_a.iter().position(|a| a == "--").unwrap();
        assert_eq!(args_a[sep_idx + 1], "node-a.example.com");
    }

    #[test]
    fn dns_srv_empty_result_and_non_srv_explicit_port_and_disabled_feature() {
        // 1. Empty SRV answer
        let empty_resolver = Arc::new(ControlledDnsResolver {
            response: Ok(Vec::new()),
        });
        let empty_provider =
            DnsDiscoveryProvider::new("_ssh._tcp", Some("empty.example"), true, None)
                .with_feature_enabled(true)
                .with_resolver(empty_resolver);
        let mut reg = ProviderRegistry::new();
        reg.add_provider(Box::new(empty_provider));
        let report = reg.discover_report();
        assert_eq!(report.completeness, DiscoveryCompleteness::Complete);
        assert_eq!(report.outcomes[0].status, ProviderOutcomeStatus::Empty);
        assert!(report.inventory.hosts.is_empty());
        assert!(matches!(
            crate::fleet::inventory::select_ssh_hosts(&report.inventory, &[]),
            Err(InventoryError::EmptyHosts)
        ));

        // 2. Non-SRV explicit port preserved through discovery and downstream selection
        let non_srv = DnsDiscoveryProvider::new("fleet-gw", Some("example.com"), false, Some(2222))
            .with_feature_enabled(true);
        let inv = non_srv.discover().unwrap();
        assert_eq!(inv.hosts.len(), 1);
        assert_eq!(inv.hosts[0].hostname, "fleet-gw.example.com");
        assert_eq!(inv.hosts[0].port, Some(2222));
        assert_eq!(inv.hosts[0].source.as_deref(), Some("dns"));
        assert_eq!(
            inv.hosts[0].tags.get("service_port").map(String::as_str),
            Some("2222")
        );
        let selected = crate::fleet::inventory::select_ssh_hosts(&inv, &[]).unwrap();
        assert_eq!(selected, vec!["fleet-gw.example.com:2222"]);

        // 3. Disabled feature explicitly refuses and never appears as an empty fleet
        let disabled = DnsDiscoveryProvider::new("_ssh._tcp", Some("example.com"), true, None)
            .with_feature_enabled(false);
        let err = disabled.discover().unwrap_err();
        assert!(matches!(
            err,
            DiscoveryError::CapabilityMissing {
                ref provider,
                ref capability
            } if provider == "dns" && capability == "fleet-dns"
        ));
        let mut disabled_reg = ProviderRegistry::new();
        disabled_reg.add_provider(Box::new(disabled));
        let disabled_report = disabled_reg.discover_report();
        assert_eq!(
            disabled_report.completeness,
            DiscoveryCompleteness::Unavailable
        );
        assert_eq!(
            disabled_report.outcomes[0].status,
            ProviderOutcomeStatus::Unavailable
        );
        assert!(disabled_reg.discover_all().is_err());

        // Compile-time default check when built without `fleet-dns`
        #[cfg(not(feature = "fleet-dns"))]
        {
            let default_dns =
                DnsDiscoveryProvider::new("svc", Some("example.com"), false, Some(22));
            assert!(matches!(
                default_dns.discover(),
                Err(DiscoveryError::CapabilityMissing { .. })
            ));
        }
        #[cfg(feature = "fleet-dns")]
        {
            let default_dns =
                DnsDiscoveryProvider::new("svc", Some("example.com"), false, Some(22));
            let inv = default_dns.discover().unwrap();
            assert_eq!(inv.hosts[0].endpoint_id(), "svc.example.com:22");
        }
    }

    #[test]
    fn dns_srv_system_udp_wire_roundtrip_over_loopback() {
        // Real RFC 1035 / RFC 2782 UDP SRV responder on ephemeral loopback socket.
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = server.local_addr().unwrap();
        server
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();

        let handle = thread::spawn(move || {
            let mut req = [0u8; 512];
            let (len, peer) = server.recv_from(&mut req).unwrap();
            assert!(len >= 12);
            let txid = [req[0], req[1]];
            let mut resp = Vec::new();
            resp.extend_from_slice(&txid);
            resp.extend_from_slice(&0x8180u16.to_be_bytes()); // response, NOERROR
            resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
            resp.extend_from_slice(&2u16.to_be_bytes()); // ANCOUNT=2
            resp.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
            resp.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
                                                         // Echo exact question section
            resp.extend_from_slice(&req[12..len]);

            let push_srv = |out: &mut Vec<u8>, prio: u16, weight: u16, port: u16, target: &str| {
                out.extend_from_slice(&0xC00Cu16.to_be_bytes()); // compression pointer to question name
                out.extend_from_slice(&33u16.to_be_bytes()); // TYPE=SRV
                out.extend_from_slice(&1u16.to_be_bytes()); // CLASS=IN
                out.extend_from_slice(&60u32.to_be_bytes()); // TTL=60
                let mut rdata = Vec::new();
                rdata.extend_from_slice(&prio.to_be_bytes());
                rdata.extend_from_slice(&weight.to_be_bytes());
                rdata.extend_from_slice(&port.to_be_bytes());
                for label in target.split('.') {
                    rdata.push(label.len() as u8);
                    rdata.extend_from_slice(label.as_bytes());
                }
                rdata.push(0);
                out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
                out.extend_from_slice(&rdata);
            };
            push_srv(&mut resp, 10, 50, 2222, "srv-1.internal");
            push_srv(&mut resp, 10, 10, 2224, "srv-2.internal");
            server.send_to(&resp, peer).unwrap();
        });

        let resolver = Arc::new(SystemDnsResolver::with_nameservers(vec![addr]));
        let provider = DnsDiscoveryProvider::new("_ssh._tcp", Some("internal"), true, None)
            .with_feature_enabled(true)
            .with_resolver(resolver);
        let inv = provider.discover().unwrap();
        handle.join().unwrap();
        let selected = crate::fleet::inventory::select_ssh_hosts(&inv, &[]).unwrap();
        assert_eq!(selected, vec!["srv-1.internal:2222", "srv-2.internal:2224"]);
    }

    // ── Acceptance Test 2: AWS, GCP, K8s adapters (pagination, duplicates,
    //    empty page, denied request with credential redaction) ──────────────

    struct FakeAwsAdapter {
        mode: &'static str,
    }

    impl AwsEc2Adapter for FakeAwsAdapter {
        fn check_capability(&self, _region: Option<&str>) -> Result<(), DiscoveryError> {
            Ok(())
        }

        fn fetch_page(
            &self,
            _region: Option<&str>,
            _tag_filters: &HashMap<String, String>,
            page_token: Option<&str>,
            _timeout: Duration,
        ) -> Result<InventoryPage<AwsInstanceRecord>, DiscoveryError> {
            if self.mode == "denied" {
                return Err(DiscoveryError::Denied {
                    provider: "aws".to_string(),
                    reason: "AccessDenied for AKIAIOSFODNN7EXAMPLE aws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.sig".to_string(),
                });
            }
            if self.mode == "empty" {
                return Ok(InventoryPage {
                    items: Vec::new(),
                    next_page_token: None,
                });
            }
            match page_token {
                None => Ok(InventoryPage {
                    items: vec![AwsInstanceRecord {
                        instance_id: "i-001".to_string(),
                        hostname: "ec2-1.internal".to_string(),
                        port: Some(2222),
                        region: Some("us-east-1".to_string()),
                        state: Some("running".to_string()),
                        tags: HashMap::from([
                            ("env".to_string(), "prod".to_string()),
                            ("role".to_string(), "worker".to_string()),
                        ]),
                        access_method: Some(AccessMethod::Ssh),
                    }],
                    next_page_token: Some("page-2".to_string()),
                }),
                Some("page-2") => Ok(InventoryPage {
                    // Explicit empty intermediate page
                    items: Vec::new(),
                    next_page_token: Some("page-3".to_string()),
                }),
                Some("page-3") => Ok(InventoryPage {
                    items: vec![
                        // Duplicate of ec2-1 with extra tag
                        AwsInstanceRecord {
                            instance_id: "i-001".to_string(),
                            hostname: "ec2-1.internal".to_string(),
                            port: Some(2222),
                            region: Some("us-east-1".to_string()),
                            state: Some("running".to_string()),
                            tags: HashMap::from([
                                ("env".to_string(), "prod".to_string()),
                                ("tier".to_string(), "gold".to_string()),
                            ]),
                            access_method: Some(AccessMethod::Ssh),
                        },
                        AwsInstanceRecord {
                            instance_id: "i-002".to_string(),
                            hostname: "ec2-2.internal".to_string(),
                            port: None,
                            region: Some("us-east-1".to_string()),
                            state: Some("running".to_string()),
                            tags: HashMap::from([("env".to_string(), "prod".to_string())]),
                            access_method: Some(AccessMethod::Ssh),
                        },
                    ],
                    next_page_token: None,
                }),
                _ => unreachable!(),
            }
        }
    }

    struct FakeGcpAdapter {
        mode: &'static str,
    }

    impl GcpComputeAdapter for FakeGcpAdapter {
        fn check_capability(&self, _project: Option<&str>) -> Result<(), DiscoveryError> {
            Ok(())
        }

        fn fetch_page(
            &self,
            _project: Option<&str>,
            _labels: &HashMap<String, String>,
            page_token: Option<&str>,
            _timeout: Duration,
        ) -> Result<InventoryPage<GcpInstanceRecord>, DiscoveryError> {
            if self.mode == "denied" {
                return Err(DiscoveryError::Denied {
                    provider: "gcp".to_string(),
                    reason: "PERMISSION_DENIED Authorization: Bearer ya29.a0AfH6SMCsecretTokenValue client_secret=topsecretgcp123".to_string(),
                });
            }
            if self.mode == "empty" {
                return Ok(InventoryPage {
                    items: Vec::new(),
                    next_page_token: None,
                });
            }
            match page_token {
                None => Ok(InventoryPage {
                    items: vec![GcpInstanceRecord {
                        name: "vm-1".to_string(),
                        zone: "us-central1-a".to_string(),
                        hostname: "10.10.0.1".to_string(),
                        port: Some(2200),
                        status: Some("RUNNING".to_string()),
                        labels: HashMap::from([("team".to_string(), "infra".to_string())]),
                        access_method: Some(AccessMethod::Ssh),
                    }],
                    next_page_token: Some("gcp-empty-page".to_string()),
                }),
                Some("gcp-empty-page") => Ok(InventoryPage {
                    items: Vec::new(),
                    next_page_token: Some("gcp-page-3".to_string()),
                }),
                Some("gcp-page-3") => Ok(InventoryPage {
                    items: vec![
                        // Duplicate of vm-1 with extra label
                        GcpInstanceRecord {
                            name: "vm-1".to_string(),
                            zone: "us-central1-a".to_string(),
                            hostname: "10.10.0.1".to_string(),
                            port: Some(2200),
                            status: Some("RUNNING".to_string()),
                            labels: HashMap::from([
                                ("team".to_string(), "infra".to_string()),
                                ("zone_group".to_string(), "a".to_string()),
                            ]),
                            access_method: Some(AccessMethod::Ssh),
                        },
                        GcpInstanceRecord {
                            name: "vm-2".to_string(),
                            zone: "us-central1-b".to_string(),
                            hostname: "10.10.0.2".to_string(),
                            port: None,
                            status: Some("RUNNING".to_string()),
                            labels: HashMap::from([("team".to_string(), "infra".to_string())]),
                            access_method: Some(AccessMethod::Ssh),
                        },
                    ],
                    next_page_token: None,
                }),
                _ => unreachable!(),
            }
        }
    }

    struct FakeK8sAdapter {
        mode: &'static str,
    }

    impl K8sInventoryAdapter for FakeK8sAdapter {
        fn check_capability(&self, _namespace: Option<&str>) -> Result<(), DiscoveryError> {
            Ok(())
        }

        fn fetch_page(
            &self,
            _namespace: Option<&str>,
            _label_selector: Option<&str>,
            page_token: Option<&str>,
            _timeout: Duration,
        ) -> Result<InventoryPage<K8sTargetRecord>, DiscoveryError> {
            if self.mode == "denied" {
                return Err(DiscoveryError::Denied {
                    provider: "k8s".to_string(),
                    reason: "Forbidden token=k8s-secret-token-xyz -----BEGIN PRIVATE KEY----- MIIEvAIBADANBg -----END PRIVATE KEY-----".to_string(),
                });
            }
            if self.mode == "empty" {
                return Ok(InventoryPage {
                    items: Vec::new(),
                    next_page_token: None,
                });
            }
            match page_token {
                None => Ok(InventoryPage {
                    items: vec![K8sTargetRecord {
                        name: "pod-1".to_string(),
                        namespace: "prod".to_string(),
                        hostname: "10.244.0.10".to_string(),
                        port: Some(2222),
                        phase: Some("Running".to_string()),
                        labels: HashMap::from([("app".to_string(), "web".to_string())]),
                        access_method: Some(AccessMethod::Ssh),
                    }],
                    next_page_token: Some("k8s-empty".to_string()),
                }),
                Some("k8s-empty") => Ok(InventoryPage {
                    items: Vec::new(),
                    next_page_token: Some("k8s-page-3".to_string()),
                }),
                Some("k8s-page-3") => Ok(InventoryPage {
                    items: vec![
                        // Duplicate of pod-1
                        K8sTargetRecord {
                            name: "pod-1".to_string(),
                            namespace: "prod".to_string(),
                            hostname: "10.244.0.10".to_string(),
                            port: Some(2222),
                            phase: Some("Running".to_string()),
                            labels: HashMap::from([
                                ("app".to_string(), "web".to_string()),
                                ("canary".to_string(), "true".to_string()),
                            ]),
                            access_method: Some(AccessMethod::Ssh),
                        },
                        K8sTargetRecord {
                            name: "pod-2".to_string(),
                            namespace: "prod".to_string(),
                            hostname: "10.244.0.11".to_string(),
                            port: None,
                            phase: Some("Running".to_string()),
                            labels: HashMap::from([("app".to_string(), "web".to_string())]),
                            access_method: Some(AccessMethod::Ssh),
                        },
                    ],
                    next_page_token: None,
                }),
                _ => unreachable!(),
            }
        }
    }

    #[test]
    fn cloud_and_k8s_adapters_handle_pagination_duplicates_empty_pages_and_denied_without_leaking_credentials(
    ) {
        // AWS: paginated + empty page + duplicate merge
        let aws = AwsInventoryProvider::new(
            Some("us-east-1".to_string()),
            HashMap::from([("env".to_string(), "prod".to_string())]),
        )
        .with_adapter(Arc::new(FakeAwsAdapter { mode: "ok" }));
        let mut aws_reg = ProviderRegistry::new();
        aws_reg.add_provider(Box::new(aws));
        let aws_report = aws_reg.discover_report();
        assert_eq!(aws_report.completeness, DiscoveryCompleteness::Complete);
        assert_eq!(aws_report.outcomes[0].status, ProviderOutcomeStatus::Ok);
        assert_eq!(aws_report.outcomes[0].pages_fetched, 3);
        assert_eq!(aws_report.inventory.hosts.len(), 2);
        assert_eq!(
            aws_report.inventory.hosts[0].endpoint_id(),
            "ec2-1.internal:2222"
        );
        assert_eq!(
            aws_report.inventory.hosts[0]
                .tags
                .get("tier")
                .map(String::as_str),
            Some("gold")
        );
        assert_eq!(
            aws_report.inventory.hosts[0]
                .tags
                .get("role")
                .map(String::as_str),
            Some("worker")
        );
        assert_eq!(aws_report.inventory.hosts[0].source.as_deref(), Some("aws"));

        // GCP: paginated + empty page + duplicate merge
        let gcp = GcpInventoryProvider::new(
            Some("my-proj".to_string()),
            HashMap::from([("team".to_string(), "infra".to_string())]),
        )
        .with_adapter(Arc::new(FakeGcpAdapter { mode: "ok" }));
        let mut gcp_reg = ProviderRegistry::new();
        gcp_reg.add_provider(Box::new(gcp));
        let gcp_report = gcp_reg.discover_report();
        assert_eq!(gcp_report.completeness, DiscoveryCompleteness::Complete);
        assert_eq!(gcp_report.outcomes[0].status, ProviderOutcomeStatus::Ok);
        assert_eq!(gcp_report.outcomes[0].pages_fetched, 3);
        assert_eq!(gcp_report.inventory.hosts.len(), 2);
        assert_eq!(
            gcp_report.inventory.hosts[0].endpoint_id(),
            "10.10.0.1:2200"
        );
        assert_eq!(
            gcp_report.inventory.hosts[0]
                .tags
                .get("zone_group")
                .map(String::as_str),
            Some("a")
        );
        assert_eq!(gcp_report.inventory.hosts[0].source.as_deref(), Some("gcp"));

        // K8s: paginated + empty page + duplicate merge
        let k8s = K8sInventoryProvider::new(Some("prod".to_string()), Some("app=web".to_string()))
            .with_adapter(Arc::new(FakeK8sAdapter { mode: "ok" }));
        let mut k8s_reg = ProviderRegistry::new();
        k8s_reg.add_provider(Box::new(k8s));
        let k8s_report = k8s_reg.discover_report();
        assert_eq!(k8s_report.completeness, DiscoveryCompleteness::Complete);
        assert_eq!(k8s_report.outcomes[0].status, ProviderOutcomeStatus::Ok);
        assert_eq!(k8s_report.outcomes[0].pages_fetched, 3);
        assert_eq!(k8s_report.inventory.hosts.len(), 2);
        assert_eq!(
            k8s_report.inventory.hosts[0].endpoint_id(),
            "10.244.0.10:2222"
        );
        assert_eq!(
            k8s_report.inventory.hosts[0]
                .tags
                .get("canary")
                .map(String::as_str),
            Some("true")
        );
        assert_eq!(k8s_report.inventory.hosts[0].source.as_deref(), Some("k8s"));

        // Empty-only pages across all 3 adapters report explicit Empty status
        let mut empty_reg = ProviderRegistry::new();
        empty_reg.add_provider(Box::new(
            AwsInventoryProvider::new(Some("us-east-1".to_string()), HashMap::new())
                .with_adapter(Arc::new(FakeAwsAdapter { mode: "empty" })),
        ));
        empty_reg.add_provider(Box::new(
            GcpInventoryProvider::new(Some("my-proj".to_string()), HashMap::new())
                .with_adapter(Arc::new(FakeGcpAdapter { mode: "empty" })),
        ));
        empty_reg.add_provider(Box::new(
            K8sInventoryProvider::new(Some("prod".to_string()), None)
                .with_adapter(Arc::new(FakeK8sAdapter { mode: "empty" })),
        ));
        let empty_report = empty_reg.discover_report();
        assert_eq!(empty_report.completeness, DiscoveryCompleteness::Complete);
        assert!(empty_report
            .outcomes
            .iter()
            .all(|o| o.status == ProviderOutcomeStatus::Empty && o.pages_fetched == 1));

        // Denied requests across all 3 adapters preserve per-provider Denied outcomes
        // and scrub every credential/token/key from diagnostics.
        let mut denied_reg = ProviderRegistry::new();
        denied_reg.add_provider(Box::new(
            AwsInventoryProvider::new(Some("us-east-1".to_string()), HashMap::new())
                .with_adapter(Arc::new(FakeAwsAdapter { mode: "denied" })),
        ));
        denied_reg.add_provider(Box::new(
            GcpInventoryProvider::new(Some("my-proj".to_string()), HashMap::new())
                .with_adapter(Arc::new(FakeGcpAdapter { mode: "denied" })),
        ));
        denied_reg.add_provider(Box::new(
            K8sInventoryProvider::new(Some("prod".to_string()), None)
                .with_adapter(Arc::new(FakeK8sAdapter { mode: "denied" })),
        ));
        let denied_report = denied_reg.discover_report();
        assert_eq!(
            denied_report.completeness,
            DiscoveryCompleteness::Unavailable
        );
        assert_eq!(denied_report.outcomes.len(), 3);
        let serialized_report = serde_json::to_string(&denied_report).unwrap();
        let err_display = denied_reg.discover_all().unwrap_err().to_string();
        for outcome in &denied_report.outcomes {
            assert_eq!(outcome.status, ProviderOutcomeStatus::Denied);
        }
        for leaked in [
            "AKIAIOSFODNN7EXAMPLE",
            "wJalrXUtnFEMI",
            "eyJhbGciOiJIUzI1Ni",
            "ya29.a0AfH6SMCsecretTokenValue",
            "topsecretgcp123",
            "k8s-secret-token-xyz",
            "MIIEvAIBADANBg",
        ] {
            assert!(
                !serialized_report.contains(leaked),
                "credential leaked into report: {leaked}"
            );
            assert!(
                !err_display.contains(leaked),
                "credential leaked into error display: {leaked}"
            );
        }
    }

    // ── Acceptance Test 3: Static + dynamic merge with conflicting transports,
    //    deterministic merging, unsupported refusal, and partial timeout status ─

    struct TimedOutProvider;

    impl InventoryProvider for TimedOutProvider {
        fn name(&self) -> &str {
            "aws"
        }

        fn discover(&self) -> Result<FleetInventory, DiscoveryError> {
            Err(DiscoveryError::TimedOut {
                provider: "aws".to_string(),
                timeout_ms: 250,
            })
        }
    }

    struct InMemoryProvider {
        name: &'static str,
        inventory: FleetInventory,
    }

    impl InventoryProvider for InMemoryProvider {
        fn name(&self) -> &str {
            self.name
        }

        fn discover(&self) -> Result<FleetInventory, DiscoveryError> {
            Ok(self.inventory.clone())
        }
    }

    #[test]
    fn static_and_dynamic_merge_is_deterministic_refuses_unsupported_and_reports_partial_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let static_path = dir.path().join("static.json");
        fs::write(
            &static_path,
            r#"{
                "hosts": [
                    {"hostname": "node-1", "access_method": "ssh", "tags": {"env": "prod", "owner": "static-team"}},
                    {"hostname": "node-2", "access_method": "ssh", "tags": {"env": "prod"}}
                ]
            }"#,
        )
        .unwrap();

        let static_inv = StaticInventoryProvider::from_path(&static_path)
            .discover()
            .unwrap();
        let dynamic_inv = FleetInventory {
            schema_version: INVENTORY_SCHEMA_VERSION.to_string(),
            generated_at: Utc::now().to_rfc3339(),
            hosts: vec![
                HostRecord {
                    hostname: "node-1".to_string(),
                    port: Some(8443),
                    source: Some("k8s".to_string()),
                    tags: HashMap::from([
                        ("app".to_string(), "gateway".to_string()),
                        ("owner".to_string(), "dynamic-team".to_string()),
                    ]),
                    access_method: Some(AccessMethod::Api),
                    credentials_ref: None,
                    last_seen: Some("2026-06-01T00:00:00Z".to_string()),
                    status: Some(InventoryStatus::Active),
                },
                HostRecord {
                    hostname: "node-3".to_string(),
                    port: Some(2200),
                    source: Some("k8s".to_string()),
                    tags: HashMap::from([("app".to_string(), "worker".to_string())]),
                    access_method: Some(AccessMethod::Ssh),
                    credentials_ref: None,
                    last_seen: None,
                    status: Some(InventoryStatus::Active),
                },
            ],
        };

        // Merging in either order yields identical host records, sources, ports, tags, and transports.
        let merged_ab = merge_inventories(&[static_inv.clone(), dynamic_inv.clone()]);
        let merged_ba = merge_inventories(&[dynamic_inv.clone(), static_inv.clone()]);
        assert_eq!(merged_ab.hosts.len(), 3);
        assert_eq!(merged_ab.hosts.len(), merged_ba.hosts.len());
        for (left, right) in merged_ab.hosts.iter().zip(merged_ba.hosts.iter()) {
            assert_eq!(left.hostname, right.hostname);
            assert_eq!(left.port, right.port);
            assert_eq!(left.source, right.source);
            assert_eq!(left.tags, right.tags);
            assert_eq!(left.access_method, right.access_method);
            assert_eq!(left.status, right.status);
        }

        let node1 = &merged_ab.hosts[0];
        assert_eq!(node1.hostname, "node-1");
        assert_eq!(node1.port, Some(8443));
        assert_eq!(node1.source.as_deref(), Some("k8s,static"));
        assert_eq!(node1.access_method, Some(AccessMethod::Api));
        assert_eq!(node1.tags.get("env").map(String::as_str), Some("prod"));
        assert_eq!(node1.tags.get("app").map(String::as_str), Some("gateway"));
        assert_eq!(
            node1.tags.get("owner").map(String::as_str),
            Some("static-team")
        );

        // Selecting node-1 must refuse the unsupported Api transport even though static said Ssh.
        assert!(matches!(
            crate::fleet::inventory::select_ssh_hosts(&merged_ab, &["node-1".to_string()]),
            Err(InventoryError::UnsupportedAccess {
                access_method: AccessMethod::Api,
                ..
            })
        ));
        // Excluding node-1 leaves the supported SSH hosts with port identity preserved.
        let eligible =
            crate::fleet::inventory::select_ssh_hosts(&merged_ab, &["!node-1".to_string()])
                .unwrap();
        assert_eq!(eligible, vec!["node-2", "node-3:2200"]);

        // Combining a healthy static provider with a timed-out dynamic provider must
        // report explicit Partial completeness and refuse discover_all().
        let mut partial_reg = ProviderRegistry::new();
        partial_reg.add_provider(Box::new(InMemoryProvider {
            name: "static",
            inventory: static_inv,
        }));
        partial_reg.add_provider(Box::new(TimedOutProvider));

        let report = partial_reg.discover_report();
        assert_eq!(report.completeness, DiscoveryCompleteness::Partial);
        assert_eq!(report.outcomes.len(), 2);
        assert_eq!(report.outcomes[0].provider, "static");
        assert_eq!(report.outcomes[0].status, ProviderOutcomeStatus::Ok);
        assert_eq!(report.outcomes[1].provider, "aws");
        assert_eq!(report.outcomes[1].status, ProviderOutcomeStatus::TimedOut);
        assert_eq!(report.inventory.hosts.len(), 2);

        let err = partial_reg.discover_all().unwrap_err();
        assert!(matches!(err, DiscoveryError::PartialDiscovery { .. }));
        assert!(err.to_string().contains("partial fleet discovery"));
        assert!(err.to_string().contains("timed_out"));
    }

    #[test]
    fn pagination_enforces_max_pages_and_cycle_bounds() {
        struct LoopingAwsAdapter;
        impl AwsEc2Adapter for LoopingAwsAdapter {
            fn check_capability(&self, _region: Option<&str>) -> Result<(), DiscoveryError> {
                Ok(())
            }
            fn fetch_page(
                &self,
                _region: Option<&str>,
                _tag_filters: &HashMap<String, String>,
                _page_token: Option<&str>,
                _timeout: Duration,
            ) -> Result<InventoryPage<AwsInstanceRecord>, DiscoveryError> {
                Ok(InventoryPage {
                    items: Vec::new(),
                    next_page_token: Some("same-cursor".to_string()),
                })
            }
        }
        let looping = AwsInventoryProvider::new(None, HashMap::new())
            .with_adapter(Arc::new(LoopingAwsAdapter));
        let err = looping.discover().unwrap_err();
        assert!(err.to_string().contains("repeating cursor"));

        struct EndlessAwsAdapter;
        impl AwsEc2Adapter for EndlessAwsAdapter {
            fn check_capability(&self, _region: Option<&str>) -> Result<(), DiscoveryError> {
                Ok(())
            }
            fn fetch_page(
                &self,
                _region: Option<&str>,
                _tag_filters: &HashMap<String, String>,
                page_token: Option<&str>,
                _timeout: Duration,
            ) -> Result<InventoryPage<AwsInstanceRecord>, DiscoveryError> {
                let next = page_token
                    .and_then(|t| t.parse::<usize>().ok())
                    .unwrap_or(0)
                    + 1;
                Ok(InventoryPage {
                    items: Vec::new(),
                    next_page_token: Some(next.to_string()),
                })
            }
        }
        let bounded = AwsInventoryProvider::new(None, HashMap::new())
            .with_adapter(Arc::new(EndlessAwsAdapter))
            .with_bounds(DiscoveryBounds {
                timeout_ms: 5_000,
                max_pages: 3,
                max_records: 100,
            });
        let err = bounded.discover().unwrap_err();
        assert!(err.to_string().contains("max_pages"));
    }
}
