# CLI Specification

> **Bead**: `process_triage-3mi`
> **Status**: Specification
> **Version**: 1.0.0

## Overview

This document specifies the complete CLI surface for `pt-core`, the Rust monolith that handles all inference, decisioning, telemetry, and UI operations. The CLI is designed with both human users and AI agents as first-class citizens.

### Design Principles

1. **Token-efficient defaults**: Return "just enough" information; deeper details on demand
2. **Stable schemas**: Additive changes only; `schema_version` bumped only when unavoidable
3. **Identity safety**: Every process reference includes `pid` + `start_id` + `uid` for revalidation
4. **Automation-friendly**: Deterministic exit codes, structured outputs, fine-grained control
5. **Progressive disclosure**: Simple commands for common cases, full power for experts

---

## Exit Codes

Exit codes communicate operation outcome without requiring output parsing.

| Code | Name | Meaning |
|------|------|---------|
| 0 | `CLEAN` | Clean / nothing to do |
| 1 | `PLAN_READY` | Candidates exist (plan produced) but no actions executed |
| 2 | `ACTIONS_OK` | Actions executed successfully |
| 3 | `PARTIAL_FAIL` | Partial failure executing actions |
| 4 | `POLICY_BLOCKED` | Blocked by safety gates / policy |
| 5 | `GOAL_UNREACHABLE` | Goal not achievable (insufficient candidates) |
| 6 | `INTERRUPTED` | Session interrupted / resumable |
| 10 | `ARGS_ERROR` | Invalid arguments / command-line usage error |
| 11 | `CAPABILITY_ERROR` | Required capability missing |
| 12 | `PERMISSION_ERROR` | Permission denied |
| 13 | `VERSION_ERROR` | Wrapper/core version mismatch |
| 14 | `LOCK_ERROR` | Lock contention |
| 15 | `SESSION_ERROR` | Session not found or invalid |
| 16 | `IDENTITY_ERROR` | Process identity mismatch |
| 20 | `INTERNAL_ERROR` | Internal error |
| 21 | `IO_ERROR` | I/O error |
| 22 | `TIMEOUT_ERROR` | Operation timed out |

Unknown flags, conflicting selectors and missing required arguments exit with
`ArgsError` (10) and retain the usage diagnostic. Explicit `--help` and `--version`
requests exit 0. Exit 2 is reserved for successfully executed actions.

### Exit Code Modifiers

- `--exit-code always0` - Always exit 0 (for `set -e` workflows that parse JSON)

---

## Output Formats

All commands support multiple output formats via `--format <format>`:

| Format | Description | Use Case |
|--------|-------------|----------|
| `json` | Token-efficient structured JSON | Default; machine consumption, agent integration |
| `md` | Human-readable Markdown | Terminal display, documentation |
| `jsonl` | Streaming JSON Lines | Progress events, real-time integration |
| `summary` | One-line summary | Quick status checks |
| `metrics` | Key=value pairs | Monitoring/alerting systems |
| `slack` | Human-friendly narrative | Chat handoff, notifications |
| `exitcode` | Minimal output | Scripts that only need exit code |
| `prose` | Structured natural language | Agent-to-user communication |

### Output Controls

- `--fields <list>` - Include only specified fields
- `--compact` - Omit optional/verbose fields
- `--limit <N>` - Limit array sizes
- `--only kill|review|all` - Filter candidates by recommendation

### Schema Invariants

Every JSON output includes:
```json
{
  "schema_version": "1.0.0",
  "session_id": "pt-20260115-143022-a7xq",
  "generated_at": "2026-01-15T14:30:22Z",
  "host_id": "devbox1.example.com",
  "summary": { ... }
}
```

---

## Global Flags

These flags apply to most commands:

| Flag | Description |
|------|-------------|
| `--capabilities <path>` | Path to capabilities manifest (from pt wrapper) |
| `--config <path>` | Override config directory |
| `--format <format>` | Output format (see above) |
| `--verbose` / `-v` | Increase verbosity |
| `--quiet` / `-q` | Decrease verbosity |
| `--no-color` | Disable colored output |
| `--timeout <seconds>` | Abort if operation exceeds time limit |

### Mode Flags

| Flag | Description |
|------|-------------|
| `--robot` | Non-interactive mode; execute policy-approved actions automatically |
| `--shadow` | Full pipeline but never execute actions (calibration mode) |
| `--dry-run` | Compute plan only, no execution even with `--robot` |
| `--standalone` | Run without wrapper (uses detected/default capabilities) |

---

## Command Reference

### `pt-core run` (Default Command)

Interactive golden path: scan → infer → plan → TUI approval → staged apply.

```
pt-core run [OPTIONS]
```

| Option | Description |
|--------|-------------|
| `--deep` | Force deep scan with all available probes |
| `--inline` | Render TUI inline (preserve scrollback) instead of alternate screen |
| `--signatures <path>` | Load additional signature patterns |
| `--community-signatures` | Include signed community signatures |
| `--min-age <seconds>` | Only consider processes older than threshold |

---

### `pt-core scan`

Quick multi-sample scan only (no inference or action).

```
pt-core scan [OPTIONS]
```

| Option | Description |
|--------|-------------|
| `--deep` | Force deep scan |
| `--samples <N>` | Number of samples to collect (default: 3) |
| `--interval <ms>` | Interval between samples (default: 500) |

---

### `pt-core deep-scan`

Full deep scan with all available probes.

```
pt-core deep-scan [OPTIONS]
```

| Option | Description |
|--------|-------------|
| `--pids <list>` | Target specific PIDs only |
| `--budget <seconds>` | Maximum time budget for deep scan |

---

### Inference, decision and approval

There are no standalone `infer`, `decide` or `ui` commands. `pt-core run`
performs scan, inference, planning and TUI approval interactively;
`pt-core agent plan` (with `--goal <spec>` for a resource recovery goal)
produces the same plan non-interactively, `pt-core agent explain` shows the
derivation (`--galaxy-brain`), and `pt-core agent apply` executes an approved
plan.

---

## Agent CLI Commands

The `agent` subcommand provides a hyper-ergonomic interface optimized for AI agents.

### `pt-core agent plan`

Create/compute a triage plan.

```
pt-core agent plan [OPTIONS]
```

**Core Options:**

| Option | Description |
|--------|-------------|
| `--deep` | Force deep scan on all candidates |
| `--session <id>` | Reuse existing session snapshot |
| `--signatures <path>` | Load additional signatures |
| `--community-signatures` | Include community signatures |
| `--min-age <seconds>` | Minimum process age filter |
| `--min-posterior <N>` | Minimum posterior probability threshold (default: 0.7). Alias: `--threshold` |
| `--limit <N>` | Limit candidate count in output |
| `--only kill\|review\|all` | Filter by recommendation category |
| `--format <format>` | Output format |

**Differential Mode:** *(Coming in v1.2 - flags are parsed but produce a warning)*

| Option | Description |
|--------|-------------|
| `--since <session-id>` | Compare against prior session |
| `--since-time <ts\|dur>` | Compare against time (e.g., `2h`) |

Differential output will include: `new`, `worsened`, `resolved`, `persistent`

**Goal-Oriented Mode:** *(Coming in v1.2 - flags are parsed but produce a warning)*

| Option | Description |
|--------|-------------|
| `--goal "free <amount> RAM"` | Target memory recovery |
| `--goal "CPU < <percent>"` | Target CPU utilization |
| `--goal "free port <port>"` | Target port recovery |
| `--goal "free <N> processes"` | Reduce process count |

**Predictive Mode:** *(Coming in v1.2 - flags are parsed but produce a warning)*

| Option | Description |
|--------|-------------|
| `--include-predictions` | Add trajectory analysis |

> **Note:** When any of the above future flags are used, the plan is still generated normally but includes a `stub_flags` section in the output warning that the flags are parsed but not yet functional.

---

### `pt-core agent explain`

Drill-down into a specific process.

```
pt-core agent explain --session <id> --pid <pid> [OPTIONS]
```

| Option | Description |
|--------|-------------|
| `--format json\|md` | Output format |
| `--include raw` | Include capped/redacted raw samples |
| `--include ledger` | Include full evidence ledger |
| `--galaxy-brain` | Full mathematical derivation |
| `--show-dependencies` | Show process tree with annotations |
| `--show-blast-radius` | Compute total impact |
| `--show-history` | Reconstruct process lifecycle narrative |
| `--what-if` | Show hypothetical evidence shifts |

---

### `pt-core agent apply`

Execute actions from a plan.

```
pt-core agent apply --session <id> [OPTIONS]
```

**Target Selection:**

| Option | Description |
|--------|-------------|
| `--recommended` | Apply all recommended actions |
| `--pids <list>` | Apply to specific PIDs |
| `--targets <list>` | Explicit identity tuples (`pid:start_id`) |

**Confirmation:**

| Option | Description |
|--------|-------------|
| `--yes` | Required for execution |

**Confidence-Bounded Automation:**

| Option | Description |
|--------|-------------|
| `--min-posterior <threshold>` | Only act above threshold (e.g., `0.99`) |
| `--max-blast-radius <amount>` | Limit total impact (e.g., `2GB`) |
| `--max-kills <N>` | Limit kill actions per run |
| `--require-known-signature` | Only act on pattern library matches |
| `--only-categories <list>` | Only specified categories |
| `--exclude-categories <list>` | Never specified categories |
| `--abort-on-unknown` | Stop on unexpected conditions |

**Resumability:**

| Option | Description |
|--------|-------------|
| `--resume` | Resume interrupted session |

---

### `pt-core agent sessions`

List sessions, or show details for a specific session.

```
pt-core agent sessions [OPTIONS]
pt-core agent sessions --session <id> [--detail]
```

| Option | Description |
|--------|-------------|
| `--session <id>` | Show details for specific session (consolidates `show`/`status`). Aliases: `--status`, `--show` |
| `--detail` | Include full session detail (plan contents, actions taken) |
| `--limit <N>` | Limit results in list mode |
| `--state <state>` | Filter by session state |
| `--format json\|md` | Output format |
| `--cleanup` | Preview eligible session IDs and their total regular-file bytes |
| `--yes` | Confirm a cleanup. The command rechecks age and protection under the execution lock. Global `--dry-run` and `--shadow` always preview. |
| `--older-than <duration>` | For cleanup: age threshold (default: 7d) |

---

### `pt-core agent show` *(Deprecated)*

> **Note**: This command is deprecated. Use `pt-core agent sessions --session <id>` instead.

Show session details.

```
pt-core agent show --session <id> [OPTIONS]
```

| Option | Description |
|--------|-------------|
| `--format json\|md` | Output format |

---

### `pt-core agent status` *(Deprecated)*

> **Note**: This command is deprecated. Use `pt-core agent sessions --session <id>` instead.

Show session status (applied vs pending actions).

```
pt-core agent status --session <id> [OPTIONS]
```

| Option | Description |
|--------|-------------|
| `--format json\|md` | Output format |

---

### `pt-core agent tail`

Stream progress/outcomes.

```
pt-core agent tail --session <id> [OPTIONS]
```

| Option | Description |
|--------|-------------|
| `--format jsonl` | Streaming events |

---

### `pt-core agent verify`

Post-action outcome confirmation.

```
pt-core agent verify --session <id> [OPTIONS]
```

| Option | Description |
|--------|-------------|
| `--session <id>` | Session ID (required) |
| `--wait <seconds>` | Wait for processes to terminate with timeout (default: 0 = no wait) |
| `--check-respawn` | Check if killed processes have respawned (matches command signatures) |
| `--format json\|md` | Output format |

**Action Outcome States:**

| State | Description |
|-------|-------------|
| `confirmed_dead` | Process gone, PID not reused |
| `confirmed_stopped` | Process paused/frozen as intended |
| `still_running` | Action may have failed |
| `respawned` | Process died but restarted (supervised) |
| `pid_reused` | PID exists but different process |
| `cascaded` | Action caused additional deaths |
| `timeout` | Outcome undetermined in time |

---

### `pt-core agent diff`

Before/after comparison.

```
pt-core agent diff --base <id> [OPTIONS]
pt-core agent diff --before <id> --after <id> [OPTIONS]
```

| Option | Description |
|--------|-------------|
| `--base <id>` | Base session (the "before" snapshot). Aliases: `--session`, `--since`, `--before` |
| `--compare <id>` | Compare session (the "after" snapshot, default: latest). Aliases: `--vs`, `--after` |
| `--focus <type>` | Focus output on specific changes: `new`, `removed`, `changed`, `improved`, `persistent`, `all` (default: `all`) |
| `--format json\|md\|prose` | Output format |

Output includes: `new` (processes appearing), `worsened`, `improved`, `resolved` (processes gone), `persistent` (suspicious across sessions).

---

### `pt-core agent export`

Export session bundle. Agent-friendly alias for `pt-core bundle create`.

```
pt-core agent export [OPTIONS]
```

| Option | Description |
|--------|-------------|
| `--session <id>` | Session to export (default: latest) |
| `--out <path>` | Output path for bundle |
| `--profile minimal\|safe\|forensic` | Redaction level (default: safe) |
| `--include-telemetry` | Include raw telemetry data |
| `--include-dumps` | Include full process dumps |
| `--encrypt` | Encrypt bundle with passphrase |
| `--passphrase <text>` | Passphrase for encryption (or use `PT_BUNDLE_PASSPHRASE`) |

---

### `pt-core agent report`

Generate HTML report.

```
pt-core agent report --session <id> --out <path> [OPTIONS]
```

| Option | Description |
|--------|-------------|
| `--profile minimal\|safe\|forensic` | Redaction level |
| `--galaxy-brain` | Include math ledger |
| `--embed-assets` | Inline CDN assets |

---

### `pt-core agent inbox`

List daemon-created sessions pending review.

```
pt-core agent inbox [OPTIONS]
```

| Option | Description |
|--------|-------------|
| `--ack <ID>` | Acknowledge or dismiss a specific inbox item |
| `--clear` | Remove all acknowledged items |
| `--clear-all` | Remove all items, including unread ones |
| `--unread` | Show only unread items |
| `--format <FORMAT>` | Output format (`json`, `toon`, `md`, `jsonl`, `summary`, `metrics`, `slack`, `exitcode`, `prose`) |

---

### `pt-core agent watch`

Background monitoring mode.

```
pt-core agent watch [OPTIONS]
```

| Option | Description |
|--------|-------------|
| `--notify-exec <cmd>` | Execute via shell on threshold crossing |
| `--notify-cmd <cmd>` | Execute directly (no shell) on threshold crossing |
| `--notify-arg <arg>` | Repeatable args for `--notify-cmd` |
| `--format jsonl` | Stream events |
| `--threshold low\|medium\|high\|critical` | Process-candidate trigger sensitivity |
| `--interval <seconds>` | Check frequency (default: 60) |
| `--once` | Observe once and exit; pressure events report single observations |

Notes:

- If both `--notify-cmd` and `--notify-exec` are set, `--notify-cmd` takes precedence.
- System-pressure events use the shared pressure classifier's thresholds and are
  independent of process-candidate sensitivity and minimum age. They are emitted
  even when no process qualifies for a recommendation.

**Events Emitted:**

| Event | Description |
|-------|-------------|
| `candidate_detected` | A newly observed process incarnation crosses the candidate threshold |
| `recommendation_changed` | The same candidate's final action, target, or probability basis changes |
| `candidate_cleared` | Fresh observations remove a candidate, establish a different incarnation, or no longer observe it in a complete scan; this does not prove process exit |
| `candidate_observation_unavailable` | A candidate decision or required census evidence is unavailable; previous advice is withdrawn |
| `candidate_observation_resumed` | Fresh evidence restores observation of the same process incarnation, with its current recommendation |
| `watch_observation_unavailable` | The process census or learned-decision refresh is incomplete |
| `watch_observation_resumed` | The affected watch observation source becomes available again |
| `severity_escalated` | Existing candidate worsens |
| `goal_violated` | Resource target exceeded |
| `baseline_anomaly` | Significant deviation from baseline |
| `pressure_regime_entered` | A pressure regime appears in two consecutive observed samples |
| `pressure_regime_changed` | An active regime's observed severity changes (`warn` or `crit`) |
| `pressure_regime_recovered` | An active regime is absent in two consecutive samples with its required evidence available |
| `pressure_regime_observed` | A single `--once` observation, or a measured kernel OOM-counter increment |
| `memory_limit_diagnostics` | Observed finite cgroup limits enter or leave warning bands, or required evidence becomes unavailable |
| `memory_limit_forecast` | A cgroup memory growth forecast raises or escalates a risk, confirms recovery, changes limits, or loses/restores evidence |

Candidate observation failures carry `stage`, `reason`, and the observed
`source_identity`; their current `recommended_action` and `action_target` are
null. Repeated identical failures remain quiet. A partial census cannot clear
missing or filtered candidates, and unreadable learned decisions suspend candidate
evaluation instead of reusing stale verdicts. Recovery requires fresh evidence of
the same incarnation; PID reuse retires the earlier identity before reporting its
replacement. A successful negative evaluation can then emit `candidate_cleared`
with `observation_resumed: true`. Notification hooks receive the same events and
withdrawn advice as the JSONL stream. `--once` returns exit 3 when the census,
decision refresh, or candidate evaluation is incomplete; a fatal scan failure
emits unavailable events before its nonzero exit.

Pressure events include `regime`, `severity`, `prior_severity`, `confirmation`,
`explanation`, and `evidence`. The evidence contains the sample timestamp, pressure
assessment, available-memory and file-handle observations, process-state census,
and the measured interval between samples when available. PSI counter deltas and
swap rates use that actual interval; the first observation has no interval rate.
The census covers observed non-kernel processes. Parse warnings or unknown process
states make the census unavailable for confirming a regime or its recovery.

Missing readings interrupt confirmation streaks and preserve active regimes;
they never count as healthy samples. CPU contention previously identified using
PSI cannot clear just because PSI disappears and load is low; the converse applies
to missing load after a load-based diagnosis. Hosts without PSI may still use the
classifier's explicitly labeled load fallback. OOM counter increments are reported
immediately with `confirmation: "counter_delta"`; watch does not wait for a second
OOM kill. `--once` reports detected regimes with `confirmation: "single_observation"`
and makes no repeated-sample confirmation claim.

Each pressure event also carries up to three observed workload summaries in
`responsible_units`, with their ranking resource, coverage and limitations. These
are investigation context, not proof that a workload caused the pressure or
authorization for a group action. Existing process, goal and baseline events and
notification hooks continue to operate alongside pressure events.

Memory forecast events include `memory_limit_forecast`, a bounded report for
independently observed `memory.high`, `memory.max`, and `memory.swap.max` controls
on workloads and their visible ancestors. Repeated samples are bound to the
physical cgroup and namespace identities; shared ancestors are counted once.
A ten-minute local-linear forecast requires at least five fresh observations
spanning two minutes, positive growth exceeding two model standard deviations,
and a lower forecast bound crossing the limit. It can warn before the existing
90% usage diagnostic. Actual limit crossings are reported even before a trend
has warmed up. `memory.high` represents reclaim/throttling, not a hard OOM limit.

The report exposes the growth rate, estimated seconds to the limit, nominal
forecast interval, sample count, observation span, active risks and transitions.
Intervals are explicitly uncalibrated and do not predict an oomd decision.
Unavailable, stale or conflicting evidence invalidates the forecast and retains
the episode; three fresh quiet observations are required to confirm recovery
after the trend is ready. Changed limits restart incompatible history. Repeated
unchanged episodes do not emit new notifications; pressure events also include
the current report. `--once` cannot establish a growth trend. These events carry
`automatic_action_authorized: false` and use the same notification hooks without
changing any candidate's posterior, eligibility or action permission.

Memory-limit, memory-forecast and pressure events also attach `oomd_policy`,
collected only when one of those events is emitted and shared across the
iteration. It contains bounded loaded properties for observed cgroup units and
visible ancestors, with the current-user manager queried only after its identity
is verified. The same field is included in full and concise plan/snapshot output.

Policy collection is read-only, limited to 32 units and two seconds, and checks
the cgroup, witness process, boot and namespace identities before accepting a
manager response. Unknown properties remain null with diagnostics; inherited
pressure thresholds/durations remain explicitly inherited. `complete` stays
false because effective global oomd thresholds and custom `OOMRules` evaluation
are unavailable. Static configuration and nominal defaults are not substituted.
No policy observation proves immunity from ancestor selection, predicts an oomd
action, or authorizes execution.

---

### `pt-core agent snapshot`

One-shot comprehensive reconnaissance.

```
pt-core agent snapshot [OPTIONS]
```

| Option | Description |
|--------|-------------|
| `--label <text>` | Label for the snapshot |
| `--top <N>` | Limit to top N processes by resource usage (CPU+memory) |
| `--include-env` | Include environment variable keys (redacted values) |
| `--include-network` | Include network socket counts per process |
| `--format json\|md\|summary` | Output format |

Returns: system state, process census, resource hogs, anomalies, capabilities, session_id.

---

### `pt-core agent capabilities`

Report available capabilities.

```
pt-core agent capabilities [OPTIONS]
```

| Option | Description |
|--------|-------------|
| `--format json\|md` | Output format |
| `--check-action <action>` | Check specific action availability |

Returns: platform info, data sources, supervisors, actions, permissions, limits.

---

### `pt-core agent list-priors`

Show current priors.

```
pt-core agent list-priors [OPTIONS]
```

| Option | Description |
|--------|-------------|
| `--format json\|md` | Output format |

---

### `pt-core agent export-priors`

Export learned priors.

```
pt-core agent export-priors --out <path> [OPTIONS]
```

| Option | Description |
|--------|-------------|
| `--host-profile <name>` | Tag with machine characteristics |

---

### `pt-core agent import-priors`

Import priors from file.

```
pt-core agent import-priors --from <path> [OPTIONS]
```

| Option | Description |
|--------|-------------|
| `--merge` | Merge with existing (default) |
| `--replace` | Replace existing |

---

### `pt-core agent fleet plan`

Fleet-wide planning (multi-host): runs `pt-core --format json agent plan` on each
host over SSH and aggregates the per-host decisions (pooled kill selection by
Bayesian expected FDR over the hosts' posteriors, or e-BY when every candidate
carries an e-value; recurring patterns).

```
pt-core agent fleet plan --hosts <file|list> [OPTIONS]
```

| Option | Description |
|--------|-------------|
| `--hosts <spec>` | Host file or comma-separated list |
| `--inventory <path>` | Inventory file (TOML/YAML/JSON) instead of `--hosts` |
| `--discovery-config <path>` | Discovery config instead of `--hosts` |
| `--parallel <N>` | Concurrent connections (default 10) |
| `--timeout <secs>` | Per-host timeout for the remote plan (default 120) |
| `--remote-binary <cmd>` | Remote pt-core command (default `pt-core` on PATH) |
| `--continue-on-error` | Keep going when a host fails |
| `--max-fdr <alpha>` | Fleet-wide false-discovery budget for kills |
| `--label <text>` | Fleet session label |
| `--host-profile <name>` | Recorded in the output only; not applied to remote plans yet |

---

### `pt-core agent fleet apply`

Preview the exact remote selections from a retained fleet plan. Use `--confirm` to execute them. The default `--max-kills-per-host 1` bounds each host. Optional `--max-total-kills N` also bounds the sum of approved kill and restart actions across the entire selection, including on retries. Exceeding either limit blocks every host before the first remote command.

```
pt-core agent fleet apply --fleet-session <fleet-session-id> [OPTIONS]   # alias: --session
```

---

### `pt-core agent fleet status`

Fleet session status.

```
pt-core agent fleet status --fleet-session <fleet-session-id> [OPTIONS]   # alias: --session
```

---

## Other Commands

### `pt-core query`

Query recorded sessions, action history and Parquet telemetry.

```
pt-core query sessions [--limit <n>]
pt-core query actions [--session <id>] [--limit <n>]
pt-core query telemetry [--table <name>] [--range <range>] [--session <id>] [--limit <n>] [--telemetry-dir <path>]
```

A free-form query expression (`pt-core query "<expr>"`) is not implemented: it
reports `"status": "stub"` and exits with the capability error code (11).

---

### `pt-core shadow`

Manage shadow-mode observation workflows.

```
pt-core shadow <command> [OPTIONS]
```

**Commands:**

| Command | Description |
|---------|-------------|
| `start` | Start the shadow observation loop |
| `stop` | Stop the background observer |
| `status` | Show observer status and storage stats |
| `export` | Export shadow observations |
| `report` | Generate validation report from shadow observations |

**Common Options:**

| Option | Description |
|--------|-------------|
| `--output <path>` | Write output to file (stdout if omitted) |
| `--limit <N>` | Limit observations analyzed/exported |
| `--threshold <0-1>` | Kill threshold used for report metrics |

---

### `pt-core bundle create`

Create `.ptb` session bundle.

```
pt-core bundle create --session <id> --output <path> [OPTIONS]
```

| Option | Description |
|--------|-------------|
| `--profile minimal\|safe\|forensic` | Redaction level |

---

### `pt-core report`

Generate standalone HTML report.

```
pt-core report --session <id> --output <path> [OPTIONS]
```

| Option | Description |
|--------|-------------|
| `--galaxy-brain` | Include math ledger |
| `--embed-assets` | Inline assets for offline |

---

### `pt-core daemon`

Run in dormant/background mode.

```
pt-core daemon [start|stop|status] [OPTIONS]
```

| Option | Description |
|--------|-------------|
| `start` | Start daemon (default behavior if no subcommand) |
| `stop` | Stop daemon |
| `status` | Check daemon status |
| `--foreground` | Run in foreground (default when no subcommand) |

Notes:
- `pt-core daemon` (no subcommand) runs in the foreground.
- `pt-core daemon start` backgrounds by default; use `--foreground` to keep it attached.

On Linux, each tick observes the daemon's own cgroup and its visible ancestors
through a bounded identity-checked collector. This covers a user daemon's parent
slice without a second whole-process census; it does not cover every sibling
workload. `status` exposes `last_memory_forecast` and persistent
`memory_forecast` episode state. Forecasts use the same limits, minimum history,
uncalibrated model and recovery rules as `agent watch`.

A fresh warning or critical cgroup risk requests a `mem-pressure` review plan.
The inbox's `memory_forecasts` retains physical scope/control identity, observed
usage, limit, severity and any current estimate. Urgency is preserved when the
planner finds zero safe candidates. The pending request survives lock contention,
cooldowns, overhead backoff and publication failures; only a verified saved plan
and durable inbox read-back acknowledge delivery. Increased severity can request
a new review. Missing readings, restart and successful configuration reload
invalidate elapsed-time history and estimates without declaring recovery.
Warnings use a normal tick interval of at most 30 seconds and critical risks
at most 10 seconds; configured overhead backoff still takes precedence.

These plans use existing memory-relief selection and all action protections.
They do not establish that a proposed action will relieve the particular cgroup
limit, and never authorize automatic execution or claim to predict oomd's choice.

---

### `pt-core help`

Show help.

```
pt-core help [COMMAND]
```

---

## Prose Output Mode

The `--format prose` option generates structured natural language for agent-to-user communication.

### Prose Sections

| Section | Content |
|---------|---------|
| `executive` | One paragraph overview |
| `actions` | What was done and why |
| `rationale` | Evidence and reasoning |
| `next_steps` | Recommendations |

### Prose Style Controls

| Option | Description |
|--------|-------------|
| `--prose-style terse` | Minimal, bullet-point |
| `--prose-style conversational` | Natural, friendly (default) |
| `--prose-style formal` | Professional report |
| `--prose-style technical` | Include technical details |

### Including Prose in JSON

```
--include-prose
```

Adds `prose_summary` object to JSON output with `executive`, `actions`, `rationale`, `next_steps` fields.

---

## Galaxy-Brain Mode

The `--galaxy-brain` flag enables full mathematical derivation output.

### Galaxy-Brain Schema

```json
{
  "galaxy_brain": {
    "enabled": true,
    "cards": [
      {
        "id": "posterior_core",
        "title": "Posterior Core",
        "equations": ["log P(C|x) = log P(C) + ...", ...],
        "values": { "log_prior_useful": -2.11, ... },
        "intuition": "CPU+TTY dominate; IO softens confidence."
      },
      ...
    ]
  }
}
```

### Standard Card IDs

| ID | Description |
|----|-------------|
| `posterior_core` | Main posterior computation |
| `hazard_time_varying` | Time-varying hazard analysis |
| `conformal_interval` | Conformal prediction intervals |
| `conformal_class` | Conformal class sets |
| `e_fdr` | Anytime-valid FDR control |
| `alpha_investing` | Alpha-investing budget |
| `voi` | Value of Information |

---

## Mandatory Candidate Fields

Every candidate in `pt agent plan` output includes:

| Field | Description |
|-------|-------------|
| `pid` | Process ID |
| `start_id` | Stable start identifier |
| `uid` | User ID |
| `ppid` | Parent PID |
| `cmd_short` | Truncated command |
| `cmd_full` | Full command (may be redacted) |
| `category` | Process category |
| `runtime_seconds` | How long running |
| `rss_mb` | Memory usage |
| `cpu_pct` | CPU percentage |
| `recommendation` | `kill` / `review` / `spare` |
| `posterior_abandoned` | P(abandoned\|evidence) |
| `confidence` | Confidence indicator |
| `evidence_summary` | Key evidence points |
| `matched_signature` | Pattern match (if any) |
| `novel_pattern` | True if no signature match |

---

## Session Lifecycle

```
snapshot → plan → explain → apply → verify → diff → export/report
    ↓        ↓        ↑        ↓        ↑
    └── all share session_id ──┘
```

Sessions are stored in `~/.local/share/process_triage/sessions/<session_id>/`

Default retention: 7 days

---

## Version Information

```
pt-core --version
```

Output: `pt-core 1.0.0 (schema 1.0.0)`
