//! Bounded read-only expression parser for `pt query "<expr>"`.
//!
//! Expressions map directly onto the existing bounded read-only query engines
//! for `sessions`, `actions`, and `telemetry` (or `telemetry.<table>`):
//!
//! ```text
//! <source> [<field>=<value> ...]
//! ```
//!
//! No mutation, execution, export, or unrestricted scan path is permitted.

use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;

use chrono::{DateTime, Duration, Utc};
use pt_common::SessionId;
use pt_telemetry::TableName;

use crate::session::{SessionMode, SessionState};

/// Maximum accepted byte length of a positional query expression.
pub const MAX_QUERY_EXPR_BYTES: usize = 2048;

/// Maximum number of `field=value` filter clauses in a single expression.
pub const MAX_QUERY_CLAUSES: usize = 16;

/// Maximum rows returned by any query expression (matches named subcommands).
pub const MAX_QUERY_ROWS: u32 = 10_000;

/// Default row limit for `sessions` queries (matches `query sessions --limit 10`).
pub const DEFAULT_SESSIONS_LIMIT: u32 = 10;

/// Default row limit for `actions` queries (matches `query actions --limit 100`).
pub const DEFAULT_ACTIONS_LIMIT: u32 = 100;

/// Default row limit for `telemetry` queries (matches `query telemetry --limit 100`).
pub const DEFAULT_TELEMETRY_LIMIT: u32 = 100;

/// Default lookback window for `telemetry` queries (matches `query telemetry --range 24h`).
pub const DEFAULT_TELEMETRY_RANGE: &str = "24h";

const MUTATING_VERBS: &[&str] = &[
    "delete",
    "drop",
    "insert",
    "update",
    "alter",
    "truncate",
    "create",
    "replace",
    "merge",
    "upsert",
    "write",
    "set",
    "exec",
    "execute",
    "kill",
    "terminate",
    "cleanup",
    "prune",
    "purge",
    "apply",
    "undo",
    "clear",
    "remove",
    "rm",
    "export",
    "redact",
];

const MUTATING_CLAUSE_KEYS: &[&str] = &[
    "delete",
    "drop",
    "insert",
    "update",
    "write",
    "output",
    "export",
    "cleanup",
    "prune",
    "purge",
    "apply",
    "undo",
    "kill",
    "terminate",
    "exec",
    "execute",
    "set",
];

/// Machine-readable error category for invalid or disallowed query expressions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueryExprErrorKind {
    EmptyQuery,
    QueryTooLong,
    TooManyClauses,
    ReadOnlyViolation,
    InvalidSyntax,
    UnknownSource,
    UnknownField,
    InvalidValue,
}

impl QueryExprErrorKind {
    pub fn code(self) -> &'static str {
        match self {
            Self::EmptyQuery => "empty_query",
            Self::QueryTooLong => "query_too_long",
            Self::TooManyClauses => "too_many_clauses",
            Self::ReadOnlyViolation => "read_only_violation",
            Self::InvalidSyntax => "invalid_syntax",
            Self::UnknownSource => "unknown_source",
            Self::UnknownField => "unknown_field",
            Self::InvalidValue => "invalid_value",
        }
    }
}

/// Structured error returned when parsing or validating a query expression.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueryExprError {
    pub kind: QueryExprErrorKind,
    pub message: String,
    pub hint: Option<String>,
}

impl QueryExprError {
    fn new(kind: QueryExprErrorKind, message: impl Into<String>, hint: Option<&str>) -> Self {
        Self {
            kind,
            message: message.into(),
            hint: hint.map(str::to_string),
        }
    }

    pub fn code(&self) -> &'static str {
        self.kind.code()
    }
}

impl fmt::Display for QueryExprError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for QueryExprError {}

/// Parsed read-only sessions query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedSessionsQuery {
    pub limit: u32,
    pub state: Option<SessionState>,
    pub mode: Option<SessionMode>,
    pub session_id: Option<SessionId>,
    pub label: Option<String>,
    pub older_than: Option<Duration>,
    pub since: Option<DateTime<Utc>>,
    pub until: Option<DateTime<Utc>>,
}

/// Parsed read-only actions query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedActionsQuery {
    pub session_id: Option<SessionId>,
    pub limit: u32,
    pub pid: Option<u32>,
    pub status: Option<String>,
    pub action: Option<String>,
}

/// Parsed read-only telemetry query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedTelemetryQuery {
    pub table: TableName,
    pub range: Option<String>,
    pub since: Option<DateTime<Utc>>,
    pub until: Option<DateTime<Utc>>,
    pub session_id: Option<String>,
    pub limit: u32,
}

/// Canonical read-only query plan parsed from a positional `pt query` expression.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedQueryExpr {
    Sessions(ParsedSessionsQuery),
    Actions(ParsedActionsQuery),
    Telemetry(ParsedTelemetryQuery),
}

impl ParsedQueryExpr {
    pub fn source_name(&self) -> &'static str {
        match self {
            Self::Sessions(_) => "sessions",
            Self::Actions(_) => "actions",
            Self::Telemetry(_) => "telemetry",
        }
    }
}

/// Parse a positive duration string like `30m`, `24h`, or `7d`.
pub fn parse_positive_duration(raw: &str) -> Result<Duration, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("duration must not be empty".to_string());
    }
    let (num_str, unit) = if let Some(stripped) = s.strip_suffix('d') {
        (stripped, 'd')
    } else if let Some(stripped) = s.strip_suffix('h') {
        (stripped, 'h')
    } else if let Some(stripped) = s.strip_suffix('m') {
        (stripped, 'm')
    } else {
        return Err(format!(
            "invalid duration '{raw}'; expected positive integer with m, h, or d suffix (e.g. 30m, 24h, 7d)"
        ));
    };

    let num: i64 = num_str.parse().map_err(|_| {
        format!(
            "invalid duration '{raw}'; expected positive integer with m, h, or d suffix (e.g. 30m, 24h, 7d)"
        )
    })?;
    if num <= 0 {
        return Err(format!("duration '{raw}' must be strictly positive"));
    }
    let duration = match unit {
        'd' => Duration::try_days(num),
        'h' => Duration::try_hours(num),
        'm' => Duration::try_minutes(num),
        _ => None,
    }
    .ok_or_else(|| format!("duration '{raw}' is too large"))?;
    Ok(duration)
}

/// Parse a positional `pt query` expression into a bounded read-only query plan.
pub fn parse_query_expr(input: &str) -> Result<ParsedQueryExpr, QueryExprError> {
    parse_query_expr_at(input, Utc::now())
}

/// Deterministic parser entry point parameterized by current UTC timestamp.
pub fn parse_query_expr_at(
    input: &str,
    now: DateTime<Utc>,
) -> Result<ParsedQueryExpr, QueryExprError> {
    if input.len() > MAX_QUERY_EXPR_BYTES {
        return Err(QueryExprError::new(
            QueryExprErrorKind::QueryTooLong,
            format!(
                "query expression length {} exceeds maximum {} bytes",
                input.len(),
                MAX_QUERY_EXPR_BYTES
            ),
            Some("Shorten the expression and use targeted key=value filters."),
        ));
    }
    if input.chars().any(|ch| ch.is_control() && ch != '\t') {
        return Err(QueryExprError::new(
            QueryExprErrorKind::InvalidSyntax,
            "query expression must not contain control or newline characters",
            Some("Pass a single-line expression such as: sessions state=completed limit=10"),
        ));
    }
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(QueryExprError::new(
            QueryExprErrorKind::EmptyQuery,
            "query expression must not be empty",
            Some("Example: sessions limit=10"),
        ));
    }

    let tokens = tokenize(trimmed)?;
    if tokens.is_empty() {
        return Err(QueryExprError::new(
            QueryExprErrorKind::EmptyQuery,
            "query expression must not be empty",
            Some("Example: sessions limit=10"),
        ));
    }

    if tokens[0].contains_unquoted_semicolon {
        return Err(QueryExprError::new(
            QueryExprErrorKind::ReadOnlyViolation,
            "statement chaining with ';' is not permitted in read-only queries",
            Some("Pass a single read-only query expression."),
        ));
    }

    let source_raw = &tokens[0].text;
    let source_lower = source_raw.to_ascii_lowercase();
    if MUTATING_VERBS.contains(&source_lower.as_str()) {
        return Err(QueryExprError::new(
            QueryExprErrorKind::ReadOnlyViolation,
            format!("read-only query engine rejects mutating operation '{source_raw}'"),
            Some("Only read-only queries over sessions, actions, and telemetry are supported."),
        ));
    }

    let clause_tokens = &tokens[1..];
    if clause_tokens.len() > MAX_QUERY_CLAUSES {
        return Err(QueryExprError::new(
            QueryExprErrorKind::TooManyClauses,
            format!(
                "query has {} filter clauses, exceeding the maximum of {}",
                clause_tokens.len(),
                MAX_QUERY_CLAUSES
            ),
            Some("Combine or reduce filter clauses."),
        ));
    }

    let mut clauses = Vec::with_capacity(clause_tokens.len());
    let mut seen_keys = BTreeSet::new();
    for token in clause_tokens {
        if token.contains_unquoted_semicolon {
            return Err(QueryExprError::new(
                QueryExprErrorKind::ReadOnlyViolation,
                "statement chaining with ';' is not permitted in read-only queries",
                Some("Pass a single read-only query expression."),
            ));
        }
        let Some((raw_key, raw_value)) = split_clause(&token.text) else {
            let lower = token.text.to_ascii_lowercase();
            if MUTATING_VERBS.contains(&lower.as_str()) {
                return Err(QueryExprError::new(
                    QueryExprErrorKind::ReadOnlyViolation,
                    format!(
                        "read-only query engine rejects mutating keyword '{}'",
                        token.text
                    ),
                    Some("Only read-only key=value filters are supported."),
                ));
            }
            return Err(QueryExprError::new(
                QueryExprErrorKind::InvalidSyntax,
                format!("expected key=value filter clause, found '{}'", token.text),
                Some("Use `<source> [key=value ...]`, e.g. `sessions state=completed limit=10`."),
            ));
        };
        let key = raw_key.to_ascii_lowercase();
        if key.is_empty() || !key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return Err(QueryExprError::new(
                QueryExprErrorKind::InvalidSyntax,
                format!("invalid filter field name '{raw_key}'"),
                Some("Field names must be non-empty ASCII identifiers."),
            ));
        }
        if raw_value.is_empty() {
            return Err(QueryExprError::new(
                QueryExprErrorKind::InvalidSyntax,
                format!("filter '{key}' requires a non-empty value"),
                Some("Provide a value after `=`, e.g. `limit=10`."),
            ));
        }
        if MUTATING_CLAUSE_KEYS.contains(&key.as_str()) {
            return Err(QueryExprError::new(
                QueryExprErrorKind::ReadOnlyViolation,
                format!("read-only query engine rejects write/action parameter '{key}'"),
                Some("Queries cannot mutate state, execute actions, or write output files."),
            ));
        }
        if !seen_keys.insert(key.clone()) {
            return Err(QueryExprError::new(
                QueryExprErrorKind::InvalidSyntax,
                format!("duplicate filter clause '{key}'"),
                Some("Specify each filter key at most once."),
            ));
        }
        clauses.push((key, raw_value.to_string()));
    }

    if source_lower == "sessions" {
        parse_sessions_clauses(&clauses, now).map(ParsedQueryExpr::Sessions)
    } else if source_lower == "actions" {
        parse_actions_clauses(&clauses).map(ParsedQueryExpr::Actions)
    } else if source_lower == "telemetry" {
        parse_telemetry_clauses(None, &clauses, now).map(ParsedQueryExpr::Telemetry)
    } else if let Some(table_raw) = source_lower.strip_prefix("telemetry.") {
        let table = TableName::from_str(table_raw).map_err(|_| {
            QueryExprError::new(
                QueryExprErrorKind::UnknownSource,
                format!("unknown telemetry table '{table_raw}'"),
                Some(
                    "Supported tables: runs, proc_samples, proc_features, proc_inference, outcomes, audit, signature_matches.",
                ),
            )
        })?;
        parse_telemetry_clauses(Some(table), &clauses, now).map(ParsedQueryExpr::Telemetry)
    } else if source_lower == "select" {
        Err(QueryExprError::new(
            QueryExprErrorKind::InvalidSyntax,
            "SQL syntax is not supported; use `<source> [key=value ...]`",
            Some("Examples: `sessions limit=10`, `actions session=<id> limit=50`, `telemetry.audit range=24h limit=20`."),
        ))
    } else {
        Err(QueryExprError::new(
            QueryExprErrorKind::UnknownSource,
            format!("unknown query source '{source_raw}'"),
            Some("Supported sources: sessions, actions, telemetry (or telemetry.<table>)."),
        ))
    }
}

fn parse_sessions_clauses(
    clauses: &[(String, String)],
    now: DateTime<Utc>,
) -> Result<ParsedSessionsQuery, QueryExprError> {
    let mut limit = DEFAULT_SESSIONS_LIMIT;
    let mut state = None;
    let mut mode = None;
    let mut session_id = None;
    let mut label = None;
    let mut older_than = None;
    let mut range: Option<String> = None;
    let mut since = None;
    let mut until = None;

    for (key, value) in clauses {
        match key.as_str() {
            "limit" => limit = parse_limit(value)?,
            "state" => state = Some(parse_session_state(value)?),
            "mode" => mode = Some(parse_session_mode(value)?),
            "session" => {
                session_id = Some(SessionId::parse(value).ok_or_else(|| {
                    QueryExprError::new(
                        QueryExprErrorKind::InvalidValue,
                        format!("invalid session ID '{value}'"),
                        Some("Expected a session ID like pt-20260101-000000-abcd."),
                    )
                })?);
            }
            "label" => label = Some(value.clone()),
            "older_than" => {
                older_than = Some(parse_positive_duration(value).map_err(|msg| {
                    QueryExprError::new(QueryExprErrorKind::InvalidValue, msg, None)
                })?);
            }
            "range" => {
                let _ = parse_positive_duration(value).map_err(|msg| {
                    QueryExprError::new(QueryExprErrorKind::InvalidValue, msg, None)
                })?;
                range = Some(value.clone());
            }
            "since" => since = Some(parse_timestamp(key, value)?),
            "until" => until = Some(parse_timestamp(key, value)?),
            other => {
                return Err(QueryExprError::new(
                    QueryExprErrorKind::UnknownField,
                    format!("unknown field '{other}' for source 'sessions'"),
                    Some("Available fields for sessions: limit, state, mode, session, label, older_than, range, since, until."),
                ));
            }
        }
    }

    if let Some(range_str) = range {
        if since.is_some() {
            return Err(QueryExprError::new(
                QueryExprErrorKind::InvalidValue,
                "cannot combine 'range' and 'since' in the same sessions query",
                Some("Use either `range=<duration>` or explicit `since=<rfc3339>`."),
            ));
        }
        let duration = parse_positive_duration(&range_str)
            .map_err(|msg| QueryExprError::new(QueryExprErrorKind::InvalidValue, msg, None))?;
        let end = until.unwrap_or(now);
        let start = end.checked_sub_signed(duration).ok_or_else(|| {
            QueryExprError::new(
                QueryExprErrorKind::InvalidValue,
                format!("sessions range '{range_str}' is too large"),
                None,
            )
        })?;
        since = Some(start);
        if until.is_none() {
            until = Some(end);
        }
    }

    if matches!((since, until), (Some(start), Some(end)) if start > end) {
        return Err(QueryExprError::new(
            QueryExprErrorKind::InvalidValue,
            "query time bound 'since' is after 'until'",
            None,
        ));
    }

    Ok(ParsedSessionsQuery {
        limit,
        state,
        mode,
        session_id,
        label,
        older_than,
        since,
        until,
    })
}

fn parse_actions_clauses(
    clauses: &[(String, String)],
) -> Result<ParsedActionsQuery, QueryExprError> {
    let mut session_id = None;
    let mut limit = DEFAULT_ACTIONS_LIMIT;
    let mut pid = None;
    let mut status = None;
    let mut action = None;

    for (key, value) in clauses {
        match key.as_str() {
            "session" => {
                session_id = Some(SessionId::parse(value).ok_or_else(|| {
                    QueryExprError::new(
                        QueryExprErrorKind::InvalidValue,
                        format!("invalid session ID '{value}'"),
                        Some("Expected a session ID like pt-20260101-000000-abcd."),
                    )
                })?);
            }
            "limit" => limit = parse_limit(value)?,
            "pid" => {
                let parsed: u32 = value.parse().map_err(|_| {
                    QueryExprError::new(
                        QueryExprErrorKind::InvalidValue,
                        format!("invalid pid '{value}'; expected unsigned 32-bit integer"),
                        None,
                    )
                })?;
                pid = Some(parsed);
            }
            "status" => status = Some(value.clone()),
            "action" => action = Some(value.clone()),
            other => {
                return Err(QueryExprError::new(
                    QueryExprErrorKind::UnknownField,
                    format!("unknown field '{other}' for source 'actions'"),
                    Some("Available fields for actions: session, limit, pid, status, action."),
                ));
            }
        }
    }

    Ok(ParsedActionsQuery {
        session_id,
        limit,
        pid,
        status,
        action,
    })
}

fn parse_telemetry_clauses(
    source_table: Option<TableName>,
    clauses: &[(String, String)],
    now: DateTime<Utc>,
) -> Result<ParsedTelemetryQuery, QueryExprError> {
    let mut table = source_table;
    let mut range: Option<String> = None;
    let mut since = None;
    let mut until = None;
    let mut session_id = None;
    let mut limit = DEFAULT_TELEMETRY_LIMIT;

    for (key, value) in clauses {
        match key.as_str() {
            "table" => {
                if source_table.is_some() {
                    return Err(QueryExprError::new(
                        QueryExprErrorKind::InvalidSyntax,
                        "table was already specified in the source name (telemetry.<table>)",
                        Some("Specify the table either as `telemetry.<table>` or `telemetry table=<table>`, not both."),
                    ));
                }
                let parsed = TableName::from_str(value).map_err(|_| {
                    QueryExprError::new(
                        QueryExprErrorKind::InvalidValue,
                        format!("unknown telemetry table '{value}'"),
                        Some(
                            "Supported tables: runs, proc_samples, proc_features, proc_inference, outcomes, audit, signature_matches.",
                        ),
                    )
                })?;
                table = Some(parsed);
            }
            "range" => {
                let _ = parse_positive_duration(value).map_err(|msg| {
                    QueryExprError::new(QueryExprErrorKind::InvalidValue, msg, None)
                })?;
                range = Some(value.clone());
            }
            "since" => since = Some(parse_timestamp(key, value)?),
            "until" => until = Some(parse_timestamp(key, value)?),
            "session" => session_id = Some(value.clone()),
            "limit" => limit = parse_limit(value)?,
            other => {
                return Err(QueryExprError::new(
                    QueryExprErrorKind::UnknownField,
                    format!("unknown field '{other}' for source 'telemetry'"),
                    Some("Available fields for telemetry: table, range, since, until, session, limit."),
                ));
            }
        }
    }

    if range.is_some() && since.is_some() {
        return Err(QueryExprError::new(
            QueryExprErrorKind::InvalidValue,
            "cannot combine 'range' and 'since' in the same telemetry query",
            Some("Use either `range=<duration>` or explicit `since=<rfc3339>`."),
        ));
    }

    if range.is_none() && since.is_none() && until.is_none() {
        range = Some(DEFAULT_TELEMETRY_RANGE.to_string());
    }

    if let Some(ref range_str) = range {
        let duration = parse_positive_duration(range_str)
            .map_err(|msg| QueryExprError::new(QueryExprErrorKind::InvalidValue, msg, None))?;
        let end = until.unwrap_or(now);
        let start = end.checked_sub_signed(duration).ok_or_else(|| {
            QueryExprError::new(
                QueryExprErrorKind::InvalidValue,
                format!("telemetry range '{range_str}' is too large"),
                None,
            )
        })?;
        since = Some(start);
        if until.is_none() {
            until = Some(end);
        }
    }

    if matches!((since, until), (Some(start), Some(end)) if start > end) {
        return Err(QueryExprError::new(
            QueryExprErrorKind::InvalidValue,
            "query time bound 'since' is after 'until'",
            None,
        ));
    }

    Ok(ParsedTelemetryQuery {
        table: table.unwrap_or(TableName::Audit),
        range,
        since,
        until,
        session_id,
        limit,
    })
}

fn parse_limit(raw: &str) -> Result<u32, QueryExprError> {
    let limit: u32 = raw.parse().map_err(|_| {
        QueryExprError::new(
            QueryExprErrorKind::InvalidValue,
            format!("invalid limit '{raw}'; expected integer between 1 and {MAX_QUERY_ROWS}"),
            None,
        )
    })?;
    if !(1..=MAX_QUERY_ROWS).contains(&limit) {
        return Err(QueryExprError::new(
            QueryExprErrorKind::InvalidValue,
            format!("limit {limit} is out of range; must be between 1 and {MAX_QUERY_ROWS}"),
            None,
        ));
    }
    Ok(limit)
}

fn parse_timestamp(field: &str, raw: &str) -> Result<DateTime<Utc>, QueryExprError> {
    DateTime::parse_from_rfc3339(raw)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|_| {
            QueryExprError::new(
                QueryExprErrorKind::InvalidValue,
                format!("invalid RFC3339 timestamp for '{field}': '{raw}'"),
                Some("Use an RFC3339 UTC timestamp such as 2026-01-01T00:00:00Z."),
            )
        })
}

fn parse_session_state(raw: &str) -> Result<SessionState, QueryExprError> {
    match raw.to_ascii_lowercase().as_str() {
        "created" => Ok(SessionState::Created),
        "scanning" => Ok(SessionState::Scanning),
        "planned" => Ok(SessionState::Planned),
        "executing" => Ok(SessionState::Executing),
        "completed" => Ok(SessionState::Completed),
        "cancelled" => Ok(SessionState::Cancelled),
        "failed" => Ok(SessionState::Failed),
        "archived" => Ok(SessionState::Archived),
        _ => Err(QueryExprError::new(
            QueryExprErrorKind::InvalidValue,
            format!("invalid session state '{raw}'"),
            Some("Supported states: created, scanning, planned, executing, completed, cancelled, failed, archived."),
        )),
    }
}

fn parse_session_mode(raw: &str) -> Result<SessionMode, QueryExprError> {
    match raw.to_ascii_lowercase().as_str() {
        "interactive" => Ok(SessionMode::Interactive),
        "robot_plan" => Ok(SessionMode::RobotPlan),
        "robot_apply" => Ok(SessionMode::RobotApply),
        "daemon_alert" => Ok(SessionMode::DaemonAlert),
        "scan_only" => Ok(SessionMode::ScanOnly),
        "export" => Ok(SessionMode::Export),
        _ => Err(QueryExprError::new(
            QueryExprErrorKind::InvalidValue,
            format!("invalid session mode '{raw}'"),
            Some("Supported modes: interactive, robot_plan, robot_apply, daemon_alert, scan_only, export."),
        )),
    }
}

struct Token {
    text: String,
    contains_unquoted_semicolon: bool,
}

fn tokenize(input: &str) -> Result<Vec<Token>, QueryExprError> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_quote: Option<char> = None;
    let mut unquoted_semicolon = false;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        match in_quote {
            Some(quote) => {
                if ch == '\\' {
                    let Some(escaped) = chars.next() else {
                        return Err(QueryExprError::new(
                            QueryExprErrorKind::InvalidSyntax,
                            "dangling escape at end of quoted string",
                            None,
                        ));
                    };
                    current.push(escaped);
                } else if ch == quote {
                    in_quote = None;
                } else {
                    current.push(ch);
                }
            }
            None => {
                if ch == '\'' || ch == '"' {
                    in_quote = Some(ch);
                } else if ch.is_ascii_whitespace() {
                    if !current.is_empty() {
                        tokens.push(Token {
                            text: std::mem::take(&mut current),
                            contains_unquoted_semicolon: unquoted_semicolon,
                        });
                        unquoted_semicolon = false;
                    }
                } else {
                    if ch == ';' {
                        unquoted_semicolon = true;
                    }
                    current.push(ch);
                }
            }
        }
    }

    if let Some(quote) = in_quote {
        return Err(QueryExprError::new(
            QueryExprErrorKind::InvalidSyntax,
            format!("unterminated quoted string ({quote})"),
            Some("Close every single- or double-quoted value."),
        ));
    }
    if !current.is_empty() {
        tokens.push(Token {
            text: current,
            contains_unquoted_semicolon: unquoted_semicolon,
        });
    }
    Ok(tokens)
}

fn split_clause(token: &str) -> Option<(&str, &str)> {
    token.split_once('=')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixed_now() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-06-01T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc)
    }

    #[test]
    fn parses_sessions_actions_and_telemetry_expressions() {
        let now = fixed_now();

        let sessions = parse_query_expr_at(
            "sessions state=completed mode=robot_plan limit=25 label=\"night run\"",
            now,
        )
        .unwrap();
        assert_eq!(
            sessions,
            ParsedQueryExpr::Sessions(ParsedSessionsQuery {
                limit: 25,
                state: Some(SessionState::Completed),
                mode: Some(SessionMode::RobotPlan),
                session_id: None,
                label: Some("night run".to_string()),
                older_than: None,
                since: None,
                until: None,
            })
        );

        let sid = "pt-20260101-000000-abcd";
        let actions = parse_query_expr_at(
            &format!("actions session={sid} pid=42 status=failed limit=5"),
            now,
        )
        .unwrap();
        assert_eq!(
            actions,
            ParsedQueryExpr::Actions(ParsedActionsQuery {
                session_id: Some(SessionId::parse(sid).unwrap()),
                limit: 5,
                pid: Some(42),
                status: Some("failed".to_string()),
                action: None,
            })
        );

        let telem = parse_query_expr_at("telemetry.outcomes range=7d session=sess-1 limit=50", now)
            .unwrap();
        match telem {
            ParsedQueryExpr::Telemetry(q) => {
                assert_eq!(q.table, TableName::Outcomes);
                assert_eq!(q.limit, 50);
                assert_eq!(q.session_id.as_deref(), Some("sess-1"));
                assert_eq!(q.until, Some(now));
                assert_eq!(q.since, Some(now - Duration::days(7)));
            }
            other => panic!("expected telemetry query, got {other:?}"),
        }
    }

    #[test]
    fn rejects_read_only_violations_and_invalid_syntax() {
        let now = fixed_now();
        for mutating in [
            "delete sessions",
            "DROP actions",
            "kill pid=123",
            "sessions cleanup=1d",
            "actions; drop sessions",
            "telemetry output=/tmp/out.json",
            "update sessions state=archived",
        ] {
            let err = parse_query_expr_at(mutating, now).unwrap_err();
            assert_eq!(
                err.kind,
                QueryExprErrorKind::ReadOnlyViolation,
                "expected read_only_violation for {mutating:?}, got {err:?}"
            );
        }

        assert_eq!(
            parse_query_expr_at("sessions bogus=1", now)
                .unwrap_err()
                .kind,
            QueryExprErrorKind::UnknownField
        );
        assert_eq!(
            parse_query_expr_at("telemetry.audit table=runs", now)
                .unwrap_err()
                .kind,
            QueryExprErrorKind::InvalidSyntax
        );
        assert_eq!(
            parse_query_expr_at("sessions limit=0", now)
                .unwrap_err()
                .kind,
            QueryExprErrorKind::InvalidValue
        );
        assert_eq!(
            parse_query_expr_at("sessions limit=10001", now)
                .unwrap_err()
                .kind,
            QueryExprErrorKind::InvalidValue
        );
        assert_eq!(
            parse_query_expr_at("SELECT * FROM sessions", now)
                .unwrap_err()
                .kind,
            QueryExprErrorKind::InvalidSyntax
        );
        assert_eq!(
            parse_query_expr_at("sessions state=\"unclosed", now)
                .unwrap_err()
                .kind,
            QueryExprErrorKind::InvalidSyntax
        );
        assert_eq!(
            parse_query_expr_at("sessions limit=1 limit=2", now)
                .unwrap_err()
                .kind,
            QueryExprErrorKind::InvalidSyntax
        );
        let too_long = format!("sessions label={}", "a".repeat(MAX_QUERY_EXPR_BYTES));
        assert_eq!(
            parse_query_expr_at(&too_long, now).unwrap_err().kind,
            QueryExprErrorKind::QueryTooLong
        );
        let many_clauses = format!(
            "sessions {}",
            (0..=MAX_QUERY_CLAUSES)
                .map(|i| format!("k{i}=v"))
                .collect::<Vec<_>>()
                .join(" ")
        );
        assert_eq!(
            parse_query_expr_at(&many_clauses, now).unwrap_err().kind,
            QueryExprErrorKind::TooManyClauses
        );
    }
}
