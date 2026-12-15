# pt

<div align="center">
  <img src="pt_illustration.webp" alt="pt - Bayesian process triage with provenance-aware blast-radius estimation">
</div>

<div align="center">

[![License: MIT](https://img.shields.io/badge/License-MIT%2BOpenAI%2FAnthropic%20Rider-blue.svg)](./LICENSE)

</div>

```bash
curl -fsSL https://raw.githubusercontent.com/Dicklesworthstone/process_triage/main/install.sh | bash
```

**`pt` finds abandoned processes and helps you get rid of them safely.** It scores every process with a Bayesian posterior (CPU, age, orphan status, terminal, state, plus process lineage and shared resources on Linux), refuses to touch live infrastructure (multiplexers, SSH masters, databases, agent sessions, your own shell), and tells you *why* each candidate looks abandoned. It is deliberately conservative: most candidates come back as `review` or `pause`, and a `kill` recommendation needs overwhelming evidence.

---

## The Problem

Development machines accumulate abandoned processes. Stuck `bun test` workers. Forgotten `next dev` servers from last week's branch. Orphaned Claude/Copilot sessions. Build processes that completed but never exited. They silently eat RAM, CPU, and file descriptors until your 64-core workstation grinds to a halt.

Manually hunting them with `ps aux | grep` is tedious, error-prone, and teaches you nothing about whether killing something will break something else.

## The Solution

`pt` automates detection with statistical inference, skips protected processes before scoring, and presents ranked candidates with the evidence behind each score (`pt` opens the TUI; `pt agent plan` gives the same ranking as JSON):

```text
 SCORE  ACTION  PID     AGE    CPU   MEM     COMMAND
   85   pause   412233  260h   0.0%  12MB    python3 -m http.server 61493 --bind 127.0.0.1   (orphan)
   83   review  90121   211h   0.2%  134MB   chrome --headless ...                            (orphan)
   46   review  48758   1h     0.0%  1MB     sleep 8888                                       (orphan)
        spare   1204            protected: builtin.service_daemon (postgres)
```

The score is 100 × P(abandoned or zombie). The action is the one with the lowest expected loss under the policy's loss matrix, which makes `kill` rare by design (see [the 8 actions](#the-8-actions)).

## Why pt?

| Feature | `ps aux \| grep` | `htop` | `pt` |
|---------|:-:|:-:|:-:|
| Finds abandoned processes automatically | - | - | Yes |
| Bayesian confidence scoring | - | - | Yes |
| Explains *why* a process is suspicious | - | - | Yes |
| Estimates blast radius before kill (Linux) | - | - | Yes |
| Learns from your past decisions | - | - | Yes |
| Built-in protection for live infrastructure | - | - | Yes |
| Fleet-wide planning over SSH | - | - | Yes |
| Guardrails for automation (posterior, RSS, kill caps, live pre-checks) | - | - | Yes |
| Safe kill signals (SIGTERM → SIGKILL) | - | - | Yes |
| Interactive TUI | - | Yes | Yes |

---

## Quick Example

```bash
# Install (one-liner)
curl -fsSL https://raw.githubusercontent.com/Dicklesworthstone/process_triage/main/install.sh | bash

# Interactive mode — scan, review, confirm, kill
pt

# Scored candidates without acting (JSON; what agents and scripts use)
pt agent plan --format json

# Raw process snapshot / raw deep /proc records (no scoring)
pt scan
pt deep

# Compare two sessions to see what changed
pt diff --last

# Shadow mode — record recommendations without acting (calibration)
pt shadow start
```

---

## Design Philosophy

**1. Conservative by default.** No process is ever killed without explicit confirmation. Robot mode is off unless enabled in policy, needs `--yes`, a posterior of at least `min_posterior` (0.95) for the event that justifies the action, per-action and total RSS limits, a kill cap, and live pre-checks (identity, protection, session safety, data-loss gate) immediately before acting.

**2. Transparent decisions.** Every recommendation comes with its evidence: which features contributed, how much each shifted the posterior, and the expected loss of every action (`pt agent explain --galaxy-brain`, the TUI detail pane, `pt report --include-ledger`).

**3. Protection before scoring.** Terminal multiplexers, SSH ControlMasters, session infrastructure, interactive shells, database/web servers and their workers, pt's own caller chain, systemd/container-supervised services, and on macOS system and app-bundle processes are never candidates. AI agent CLIs are only ever shown for review.

**4. Real processes in tests.** Parsers, collectors and the action layer are tested against real /proc and real spawned processes; a live read-only fleet gate (`scripts/fleet_reality_e2e.py`) checks plans on real hosts. Some higher-level tests use synthetic process builders.

---

## How It Actually Works

### The Inference Pipeline

Every process on your system passes through a five-stage pipeline:

```
          ┌─────────┐     ┌─────────┐     ┌─────────┐     ┌─────────┐     ┌─────────┐
 /proc ──→│ Collect │────→│  Infer  │────→│ Decide  │────→│   Act   │────→│ Report  │
          └─────────┘     └─────────┘     └─────────┘     └─────────┘     └─────────┘
           25 modules      41 modules      40 modules      13 modules      5 formats
```

**Collect** takes a process snapshot (`ps` plus exact start times from `/proc` or `proc_pidinfo`), cgroup placement, and on Linux process lineage and a shared-resource graph (listeners, sockets, lockfiles).

**Infer** computes a 4-class posterior (useful, useful-but-bad, abandoned, zombie) by naive Bayes over CPU occupancy, age, orphan status, controlling terminal and kernel state, with each term clipped and tempered so no single signal dominates. On Linux, lineage and shared-resource evidence add terms; signature matches and your own past verdicts (`pt agent label`, TUI kills) set the prior. The TUI also uses deep network/I/O evidence when it collects it.

**Decide** picks the action with the lowest expected loss under the policy's loss matrix, among the actions feasible for the process state, then applies protection, supervision and policy enforcement. It evaluates Keep, Renice, Pause, Freeze, Throttle, CapMemory, Quarantine, Restart and Kill.

**Act** re-verifies identity (exact start time; a pidfd on Linux) and runs live pre-checks immediately before each signal, then escalates SIGTERM → SIGKILL. Renice, pause/resume and kill run on Linux and macOS; freeze, throttle and quarantine are Linux-only and refused unless the target owns its cgroup. Failures are reported. New journaled Linux freezes and pauses have an expiry lease; other controls require explicit restoration.

Kill execution always tries `SIGTERM` first. For an individual Linux target, two complete identity-bound observations of `SigIgn` and `SigCgt` can establish that TERM is ignored and skip the otherwise futile grace period. Caught handlers, unavailable or changed evidence, weaker identities, and process-group actions retain the configured grace, bounded by the saved action timeout. The saved `signal_outcome` records successful signal deliveries, the escalation reason, and measured timing; these delivery facts remain separate from verification that the process exited.

**Report** produces JSON, TOON (token-optimized), Markdown, HTML reports, or the interactive TUI, with the evidence ledger and Bayes factors.

### Experimental Library Models

The workspace also ships these models as tested library code. **None of them is wired into `agent plan`, the TUI, or `agent apply` yet**; they are candidates to be added only where they measurably improve decisions:

| Model | What It Detects | How It Works |
|-------|----------------|--------------|
| **BOCPD** | Sudden behavior changes | Bayesian Online Change-Point Detection with run-length recursion |
| **HSMM** | State transitions with duration | Hidden Semi-Markov Model with Gamma-distributed dwell times |
| **IMM** | Regime switching | Interacting Multiple Model filter bank with Markov transitions |
| **Scalar Kalman / RTS** | Trend estimation | Scalar Kalman filter + Rauch-Tung-Striebel backward smoother |
| **CTW** | Sequential prediction | Context Tree Weighting with Krichevsky-Trofimov estimator |
| **Hawkes** | Burst detection | Self-exciting point process (branching ratio n=alpha/beta) |
| **EVT/GPD** | Tail risk | Extreme Value Theory with Generalized Pareto Distribution |
| **Conformal** | Distribution-free coverage | Mondrian split conformal with blocked + adaptive variants |
| **Martingale** | Anytime-valid testing | Azuma-Hoeffding + Freedman/Bernstein bounds |
| **Wasserstein** | Distribution drift | 1D earth-mover's distance for non-stationarity detection |
| **M/M/1 Queue** | Socket stall detection | EWMA-smoothed queue depth with logistic rho estimation |
| **Compound Poisson** | Bursty I/O | Markov-modulated Levy subordinator |
| **Belief Prop** | Hierarchical inference | Message-passing over process lineage trees |
| **Robust Bayes** | Model misspecification | Credal sets + Safe-Bayes eta-tempering |
| **BMA** | Model uncertainty | Bayesian Model Averaging across competing posteriors |
| **Sketches** | Heavy hitters | Count-Min Sketch + T-Digest + Space-Saving for pattern detection |

All computation happens in log-domain using numerically stable log-sum-exp to prevent overflow/underflow.

### The 8 Actions

Most tools only know "kill" or "don't kill." `pt` evaluates 8 possible actions ranked by expected loss:

| Action | Signal/Mechanism | Reversible | Executes on |
|--------|-----------------|:--:|-----------|
| **Keep** | No action | Yes | - |
| **Renice** | lower priority (`nice`), never raises it | Yes | Linux, macOS |
| **Pause** | `SIGSTOP` (resume: `SIGCONT`) | Yes | Linux, macOS |
| **Freeze** | cgroup v2 freezer | Yes | Linux, if the target owns its cgroup |
| **Throttle** | cgroup CPU quota | Durable session receipt on v2 | Linux, in an exclusive leaf |
| **CapMemory** | cgroup v2 `memory.high` soft limit | Durable session receipt | Linux 6.16+, in an existing owned exclusive leaf; agent and TUI workflows |
| **Quarantine** | cpuset controller | Explicit prior metadata | Linux, in an exclusive leaf |
| **Restart** | via the supervisor | Partial | not executable yet (planned, e.g. for a zombie's parent); apply reports it as failed |
| **Kill** | SIGTERM → SIGKILL | No | Linux, macOS |

**Why `kill` is rare.** The default loss matrix makes killing a useful process 500 times worse than leaving an abandoned one paused, so `kill` wins only when P(useful) is below about 0.7% of P(abandoned). The posterior is deliberately conservative, so on real machines idle orphans usually come back as `pause` or `review`. Your own verdicts (`pt agent label --kill`) raise the prior for a command pattern; the loss matrix is configurable in `policy.json`.

### Evidence Collection: What /proc Files Are Parsed

On Linux, `pt deep` reads 12+ files per process (raw records; the TUI turns network/I/O activity into evidence terms, `agent plan` does not yet use them):

| File | Data Extracted |
|------|---------------|
| `/proc/[pid]/stat` | PID, PPID, state, utime, stime, starttime, vsize, rss, num_threads |
| `/proc/[pid]/io` | rchar, wchar, syscr, syscw, read_bytes, write_bytes |
| `/proc/[pid]/fd/` | Open file descriptors with type (socket, pipe, file, device) |
| `/proc/[pid]/schedstat` | CPU time, wait time, timeslices |
| `/proc/[pid]/sched` | Voluntary/involuntary context switches, priority |
| `/proc/[pid]/statm` | Memory pages (size, resident, shared, text, data) |
| `/proc/[pid]/cgroup` | cgroup v1/v2 paths, CPU/memory limits |
| `/proc/[pid]/wchan` | Kernel wait channel (detects D-state processes) |
| `/proc/[pid]/environ` | Environment variables (for workspace/supervisor detection) |
| `/proc/net/tcp` | TCP connections with tx_queue/rx_queue depths |
| `/proc/net/udp` | UDP socket state |
| `/proc/net/unix` | Unix domain sockets with reference counts |

Critical file detection recognizes 20+ patterns: git locks (`.git/index.lock`), package manager locks (dpkg, apt, rpm, npm, pnpm, yarn, cargo), SQLite WAL/journal files, database write handles, and generic `.lock`/`.lck` files. Planning and apply inspect current descriptors bound to the process identity. Hard critical-file rules block destructive actions even if the generic writable-file count gate is disabled or permits some open files. Apply repeats the observation, so a lock acquired after planning still blocks execution. Missing or incomplete descriptor evidence refuses the action.

On Linux, descriptor refusals distinguish an exhausted inspection time budget
from size limits, unavailable evidence, malformed metadata, and a process or
descriptor table that changed during inspection. A time-budget refusal suggests
retrying with a fresh observation after host load settles. Every case still
requires complete, current evidence before an action can proceed.

Anonymous Unix socket peers receive a separate Linux protection check for FUSE
mount servers and protected infrastructure. Missing owner information, changed
endpoints, and exhausted inspection budgets remain unresolved and require review.
Cached peer information can retain a protection refusal, but clearing an anonymous
transport requires a fresh ownership census within the same inspection deadline.
Current kernel evidence can identify ordinary network or named local sockets
without treating an absent peer-table entry as proof of safety.

For standalone Linux and macOS deep scans, `pt deep --budget 5` (or `pt-core deep-scan --budget 5`) enforces a five-second collection deadline. The global `--timeout` also bounds this command; when both are supplied, the shorter duration applies. A deadline expiration, including a zero-second budget, returns exit code **22** without publishing a partial scan unless `--allow-partial` is explicitly supplied. With neither option, deep scanning uses native collection without an overall deadline.

### The TUI

The interactive TUI is built on **ftui** (an Elm-style Model-View-Update framework for terminals):

- **Responsive layout**: adapts to terminal width with breakpoints at 80/120/200 columns (single-panel, two-pane, three-pane)
- **Process table**: sortable by score, age, CPU, memory, with live filtering via search input
- **Detail panel**: expanded evidence view for the selected process including Bayes factors, evidence term glyphs, and decision rationale
- **Plan preview**: the canonical staged remedy, actual target PID, confidence, routing and live prechecks; parent-directed zombie remedies stay attached to the zombie's row
- **Command palette**: fuzzy-searchable action palette for power users
- **Undo controls** (`U`): inspect saved control batches and restore a selected batch after explicit confirmation
- **Pressure and workloads** (`P`): inspect host pressure and responsible process trees from the displayed scan, then filter candidate rows by workload
- **Inline mode** (`pt run --inline`): confines the UI to a bottom region, preserving terminal scrollback above

From source: `cargo run -p pt-core -- run` (the `ui` feature is on by default).

In the undo panel, use `j`/`k` to select a batch, `[`/`]` to scroll its action/PID/state
details, and `r` to reload saved records. `Enter` or `e` opens a confirmation that
defaults to **Cancel**; `U`, `Esc`, or `q` closes the panel. Dry-run and shadow modes
allow inspection only. Restoration rechecks the saved batch and live control ownership,
stops on the first refusal or failure, and shows completed restorations alongside
remaining pending controls. Already settled, unsupported, and unrecorded actions stay
visible; irreversible actions cannot be undone.

The pressure header remains visible without a relief goal. Press `P` to inspect host
measurements and ranked workloads, `j`/`k` to browse, and `[`/`]` to scroll details.
`Enter` filters the process table to that workload's candidate rows; it selects no
actions. `c` clears the workload filter while preserving text search, and a refresh
clears it automatically. Missing measurements and partial coverage stay explicit;
process-tree totals are not exclusive cgroup accounting, and summed RSS can count
shared pages more than once.

### Session Diffing

`pt diff --last` compares two scan snapshots and classifies every process into lifecycle transitions:

| Transition | Meaning |
|------------|---------|
| `Appeared` | New process since last scan |
| `Resolved` | Process exited since last scan |
| `Stable` | Same classification and score |
| `NewlyOrphaned` | Parent died, process adopted by init |
| `Reparented` | Process moved to a new parent |
| `StateChanged` | Classification changed (e.g., Useful → Abandoned) |
| `OwnershipChanged` | User or group changed |

Each delta includes `score_drift` (how much the score changed), `worsened`/`improved` flags, and continuity confidence.

### MCP Server

`pt` includes a Model Context Protocol server for AI agent integration:

```bash
pt-core mcp   # Start JSON-RPC 2.0 server over stdio
```

Available tools:

- `pt_plan`: saves the canonical CLI plan and returns a bounded review summary with exact process identities and decision coverage. Use `detail: "full"` for the complete document or `fields` to request particular evidence.
- `pt_scan`: a process listing with Bayesian suspicion scores and signature matches.
- `pt_explain`: a PID's evidence, including the learned-prior contribution.
- `pt_label`: persist an explicitly user-confirmed kill/spare verdict through the same learning and shadow-label path as `pt agent label`; never sends a signal.
- `pt_history`: recent sessions.
- `pt_signatures`
- `pt_capabilities`

AI agents can use these to query process state, run scans, and make triage decisions without CLI parsing.

`pt_scan` and `pt_plan` accept `probe_budget_ms` (default 3,000; range 0–60,000).
Zero disables optional deep probes, including when `deep: true`. Deep collection
uses the same cancellable worker as the CLI and retains completed observations
after a timeout. `pt_scan` reports `deep_scan.collection` coverage instead of
presenting a partial scan as complete. Retained records must still match the
original process identity. This budget covers deep collection; it is not an
overall scan deadline.

For a resource goal, pass the same `goal` text the CLI accepts, such as `free 4GB RAM`, `free port 3000`, `free 100 FDs`, `free-disk 4GB on /data`, or `relieve`:

```json
{"name":"pt_plan","arguments":{"goal":"free port 3000","include_predictions":true,"prediction_fields":["memory","diagnostics"]}}
```

`pids` is an optional nonempty array of unique process IDs that limits candidate inference; protection and resource ownership still use the complete process census. `max_candidates`, `min_score`, `min_age`, `deep` and `window_ms` control the same planner options as the CLI. To compare with a saved plan, use `since` with its session ID, or `since_time` with a duration such as `2h` or a past RFC3339 timestamp. These comparisons retain the fresh plan and identify any skipped decisions in its summary. `prediction_fields` requires `include_predictions: true`; forecasts still require recorded observations. Invalid types, empty PID selections, conflicting comparison options and unknown arguments are errors rather than silently broadening the scan. Starting the server with `pt-core --robot mcp` preserves robot policy in its planner children. The response includes the saved session ID. Planning leaves the actions available for a separate apply command.

`pt_plan` has a total deadline of 120 seconds, adjustable with `timeout_secs` from 1 to 600. This deadline covers the planner, its probes and output collection. Timeouts, cut-off worker output and inconsistent exit statuses return tool errors. A valid partial decision inventory returns `summary.decision_complete: false` and identifies the skipped decisions, even when no candidate was returned. The child keeps the server's explicit configuration and data directory and acquires the normal planning lock. On Linux and macOS, deadline cleanup also cancels the planner's owned process group.

For feedback, call `pt_label` with exactly one of `pid` or `cmd`, a `verdict` of `"kill"` or `"spare"`, and `confirmed_by_user: true` only after the user explicitly chose that verdict. For example:

```json
{"name":"pt_label","arguments":{"cmd":"node /srv/my-app/server.js","verdict":"spare","confirmed_by_user":true}}
```

To review a process from a saved session after it exits, supply `session` alongside `pid`:

```json
{"name":"pt_label","arguments":{"session":"pt-20260115-143022-a7xq","pid":1234,"verdict":"spare","confirmed_by_user":true}}
```

The verdict updates future recommendations; a kill label does not terminate the process. With `session`, the tool uses the saved process incarnation and command without looking up the live PID. The session must belong to this host and retain its intact inventory, manifest and context; missing, ambiguous, corrupt or redacted evidence is refused. The response's `recorded_source` identifies the session, inventory checksum, observation time, host and recorded process identity. Omit `session` to label a live PID. Both forms record an identity-bound shadow event; command-only labels cannot supply a calibration outcome for a particular process. Model recommendations and defaults accepted in a batch are not human labels. Each successful call adds one learning observation, so do not retry a successful call; repeated judgments of one incarnation still count only once for shadow calibration.

When a command contains a path operand that signature normalization would omit,
learning keeps the complete recorded invocation. For example, a verdict on
`cargo test --manifest-path /srv/old/Cargo.toml` is not an exact-match verdict on
`/srv/live/Cargo.toml`. These invocation identities and their broad grouping keys
are hashed before storage. Broader transfer still requires independently reviewed,
agreeing invocations; historical keys that omitted the paths cannot supply those
votes. Existing records remain stored, and fresh explicit kill and spare labels
continue to work.

### Learning Tutorials

```bash
pt learn list              # Show available tutorials
pt learn show 01           # Read a tutorial
pt learn verify --all      # Verify completion
```

Built-in tutorials cover first-run safety, stuck test runners, port conflicts, agent workflow, fleet operations, shadow mode, and deep scanning. `pt learn verify` smoke-runs each tutorial's commands under a time budget to check they still work.

---

## Installation

### Quick Install (recommended)

```bash
curl -fsSL https://raw.githubusercontent.com/Dicklesworthstone/process_triage/main/install.sh | bash
```

Installs `pt` (bash wrapper) and `pt-core` (Rust engine) to `~/.local/bin/`.

### Package Managers

There is no Homebrew formula, Scoop manifest, or winget package for `pt` yet.
Use the install script above (it works on macOS and Linux, and inside WSL2 on
Windows), or build from source below.

### From Source

```bash
git clone https://github.com/Dicklesworthstone/process_triage.git
cd process_triage
cargo build --release -p pt-core
ln -s "$(pwd)/pt" ~/.local/bin/pt
```

### Verified Install

```bash
# Verify ECDSA signatures + checksums (fail-closed on missing/invalid metadata).
# Pass --verify to bash (a `VERIFY=1 curl ... | bash` prefix only reaches curl).
curl -fsSL https://raw.githubusercontent.com/Dicklesworthstone/process_triage/main/install.sh | bash -s -- --verify
```

Releases up to v2.1.0 were published without signatures, so a verified install of them fails closed ("does not publish release-signing-public.pem") and installs nothing. `pt update` verifies by default and says so when it refuses; `pt update --no-verify` installs unverified on explicit request.

The installer and the `pt` wrapper pin the release-signing key: a verified install or `pt update` accepts a release only if its `release-signing-public.pem` has one of the SHA-256 fingerprints (of the DER public key) listed in `TRUSTED_RELEASE_KEY_FINGERPRINTS`, currently `b5084da80f9652304307fa7c3f965ee7840d3815fd863c2b40f4524e00e2e4ee` (first used for v2.2.0). A release signed with any other key is refused even if its signatures are internally consistent. `PT_RELEASE_PUBLIC_KEY_FINGERPRINT` (comma- or space-separated) or `PT_RELEASE_PUBLIC_KEY_FINGERPRINT_FILE` replaces the built-in list, for example to pin a fork's own key.

**Platforms:** Linux x86_64 (primary), Linux aarch64, macOS x86_64, macOS aarch64, Windows x86_64 (via WSL2 only, using the Linux install)

---

## Quick Start

### 1. Interactive Mode (recommended)

```bash
pt
```

Runs the full triage workflow: **Scan** → **Review** → **Confirm** → **Kill**.

Use `pt run --inline` to preserve terminal scrollback.

### 2. Scored Candidates Without Acting

```bash
pt agent plan --format json                 # ranked candidates, evidence, recommended actions
pt agent explain --session <id> --pids 1234 # why one process scored the way it did
```

`pt scan` and `pt deep` print raw process snapshots (JSON by default), not scores.

### 3. Agent/Robot Mode

```bash
pt agent plan --format json            # Structured JSON plan
pt agent plan --format toon            # Token-optimized output
pt agent plan --pids 1234,5678          # Score selected PIDs with full ancestry/protection checks
pt agent plan --probe-budget-ms 1500   # Spend at most 1.5s collecting worthwhile deep evidence
pt agent plan --deep --probe-budget-ms 10000 # Deep-probe every eligible candidate within 10s
pt agent apply --session <id> --yes    # Execute a plan (needs robot_mode.enabled=true in policy)
pt agent verify --session <id>         # Confirm outcomes
pt query actions --session <id>        # Read every saved attempt, refusal, and retry
pt agent label --pid 1234 --kill       # Teach pt your verdict for this command pattern
pt agent watch --format jsonl          # Stream events
```

Watch hooks use `--notify-cmd PROGRAM` with repeated `--notify-arg` values, or
`--notify-exec` for an explicitly requested shell command. Each hook has a
two-second deadline and a 16 KiB output cap; all hooks in one scan share a
five-second budget. Hook output is captured so stdout remains valid JSONL.
Timeouts, nonzero exits, excessive output, and exhausted budgets produce
`notification_delivery_failed` events and monitoring continues. A failure event
is not sent back to the same hook. Hooks receive the current `PT_WATCH_EVENT`,
`PT_WATCH_EVENT_JSON`, and, for process events, `PT_WATCH_PID`; standard user
home/config/display variables are retained, while other inherited variables are
cleared. Programs needing credentials should load them from their own config.

### 4. Shadow Mode (calibration)

```bash
pt shadow start                   # Observe without acting
pt shadow report -f md            # ASCII calibration report
pt shadow stop                    # Stop observer
```

### Audit a plan against protected processes

Record a private copy of the final plan and its process census in the same invocation. The capture includes the actions that survived routing, goal selection, and policy checks.

```bash
pt agent plan --record-replay plan-capture.json
pt replay label-template --snapshot plan-capture.json --output review.json --host-id workstation
```

In `review.json`, add `"must_not_act": true` to each process that must be protected and fill in its `reviewer`, RFC 3339 `reviewed_at`, and `rationale`. The abandonment `verdict` can stay null. Then run the offline audit.

```bash
pt replay audit-plan --snapshot plan-capture.json --labels review.json --format json
```

A violation identifies the actionable step, its actual target incarnation, and the originating zombie PID for a routed step. Exit 4 reports a violation. Exit 3 reports incomplete scan or decision coverage when no violation was found. Exit 0 means the recorded plan passed for the marked identities. An empty protection review or mismatched capture is rejected. Capture and review files contain private command lines.

To measure kill selection, independently label rows with `"should_kill": true` or `false` and the same review provenance. Protected rows count as unwanted kills. The report counts distinct executable kill targets, gives precision bounds when some targets are unreviewed, and measures recall over all reviewed expected kills in the census. Add `--min-kill-recall 0.8` to require at least 80% recall on that capture. Exit 5 reports recall below the threshold. Exit 3 reports insufficient evidence when a threshold was requested and there are no reviewed positives.

### 5. Fit and Evaluate Reviewed Captures

`pt replay refit --method score-grid` connects independent review to a bounded,
offline model update. The default `counts` method retains its reviewed-label
prevalence fit and priors-only output; `score-grid` optimizes production-score
log loss and saves complete frozen configurations as described below.
Record a training capture and a separate holdout capture with
`pt scan --record-replay <path>`. The complete captures must have disjoint,
boot-bound process identities: ordinary repeated scans of the same boot share
processes and are refused. Use independent hosts or boots, retain every census
row, and keep the holdout out of earlier fitting and learned verdicts.

```bash
pt replay label-template --snapshot training.json --output training-labels.json \
  --host-id training-host --split training
pt replay label-template --snapshot holdout.json --output holdout-labels.json \
  --host-id holdout-host --split holdout

# Independently review the templates before fitting. Keep unknown verdicts null.
pt --config ./current-config replay refit --method score-grid \
  --training-snapshot training.json --training-labels training-labels.json \
  --holdout-snapshot holdout.json --holdout-labels holdout-labels.json \
  --output ./model-version-001 --format json
```

For each reviewed row, provide `verdict` (`useful` or `abandoned`), `reviewer`,
`reviewed_at` and `rationale`. Here `useful` includes useful-but-bad work, and
`abandoned` includes zombies. Each split needs at least five reviewed identities
of each class that the incumbent can score. Labels bind to the capture digest
and exact process identities; missing rows, changed captures, reused births and
incorrect split declarations fail validation. A host name or reviewer field
does not itself prove independence.

The fit changes only the combined prior probability of abandonment or zombie
state, preserving the ratios within the four classes and all feature
distributions. By default it searches 21 training candidates, limiting each
class prior's relative change to 20%. `--max-change-fraction` accepts 0 through
0.5, and `--grid-points` accepts odd values from 3 through 101. Every candidate
uses the production scorer with the same policy, signatures, learned decisions
and evaluation time. The selected candidate is checked once on holdout; it is
accepted only with lower holdout log loss, unchanged scoring coverage and no
newly high-scoring reviewed useful identity at the fixed probability threshold
of 0.5. The report includes Brier score, calibration error, coverage and rejection
reasons. These are probability checks, not a false-kill or fleet FDR guarantee.

For `score-grid`, the new private output directory contains `candidate/` and
`incumbent/`, each
with ordinary loadable priors, policy, signatures and decision memory, plus
`report.json` and the evaluated bundled-signature snapshot. Both configurations
are reloaded and their fingerprints checked before the report is written.
Existing output paths and symlinks are refused. Rejected and unchanged results
are retained for inspection; **the active configuration is never changed**.
Use a new version directory for each run, and do not treat a missing or incomplete
report as a completed artifact. Captures, reviews and model files contain private
process information; new files use mode `0600` and directories `0700` on Unix.

You can inspect the saved candidate through the existing comparison command:

```bash
pt --config ./model-version-001/candidate replay evaluate \
  --snapshot holdout.json --labels holdout-labels.json \
  --baseline-config ./model-version-001/incumbent --top-k 10 --format json
```

The `score_ranking` section shows which PIDs have the highest abandonment
probabilities under each configuration. Equal scores are ordered by PID.
Precision uses the number of PIDs actually returned. If any of them still lack
a verdict, the report gives lower and upper precision bounds. Reviewed recall
uses every labeled abandoned process in the capture, including those excluded
by the configuration. These metrics evaluate suspicion scores before action selection.

The original report preserves the fit's single frozen evaluation time. A later
comparison uses a new evaluation time, so learned-verdict decay may differ.
Keep the same engine build when reproducing the saved model, and reserve new
holdout data before tuning again in response to a rejected candidate.

---

## Command Reference

| Command | Description | Example |
|---------|-------------|---------|
| `pt` | Interactive triage (scan + review + kill) | `pt` |
| `pt run --inline` | Interactive with preserved scrollback | `pt run --inline` |
| `pt scan` | Raw process snapshot (no scoring) | `pt scan` |
| `pt deep` | Raw deep /proc records (Linux) | `pt deep` |
| `pt agent plan` | Scored, ranked candidates + plan | `pt agent plan --format json` |
| `pt agent explain` | Evidence for specific PIDs | `pt agent explain --session <id> --pids 1234` |
| `pt agent label` | Record your kill/spare verdict | `pt agent label --pid 1234 --spare` |
| `pt agent apply` | Execute a plan (robot mode) | `pt agent apply --session <id> --yes` |
| `pt agent undo` | Inspect or restore a recorded pause, priorities, or cgroup controls | `pt agent undo --session <id> --action-id <action-id>` |
| `pt agent verify` | Confirm outcomes | `pt agent verify --session <id>` |
| `pt agent efficacy` | Review observed relief and forecast accuracy | `pt agent efficacy --session <id>` |
| `pt query actions` | Read saved execution history | `pt query actions --session <id> --limit 100` |
| `pt agent watch` | Stream events | `pt agent watch --format jsonl` |
| `pt agent report` | Generate HTML report | `pt agent report --session <id>` |
| `pt diff` | Compare two sessions | `pt diff --last` |
| `pt learn` | Interactive tutorials | `pt learn list` |
| `pt bundle create` | Export session bundle | `pt bundle create --session <id> --output out.ptb` |
| `pt report` | HTML report from session | `pt report --session <id> --output report.html` |
| `pt shadow start` | Start calibration observer | `pt shadow start` |
| `pt replay label-template` | Create a private, complete review census | `pt replay label-template --snapshot capture.json --output labels.json --host-id host-a` |
| `pt replay evaluate` | Compare two configurations on one reviewed capture | `pt replay evaluate --snapshot capture.json --labels labels.json --baseline-config ./incumbent` |
| `pt replay refit` | Fit priors by label counts or bounded score optimization | `pt replay refit --help` |
| `pt doctor` | Read-only host hygiene audit (prints fixes, never runs them) | `pt doctor --format md` |
| `pt config validate` | Validate config files | `pt-core config validate policy.json` |
| `pt --version` | Show version | `pt --version` |
| `pt --help` | Full help | `pt --help` |

`pt query actions` reads execution journals without executing or re-verifying actions.
Without `--session`, it groups records by newest-created session, then shows the
latest journal entries first within each session. Repeated attempts and refusal
details are retained. JSON, JSONL, TOON, and human-readable output are supported;
output is bounded by `--limit` (default 100) and 16 MiB of journal payloads, with
explicit counts and truncation status. Corrupt or unreadable journals produce an
error instead of a successful partial history. Use `pt agent verify --session <id>`
when you need to check the effects that remain in force now.

---

## Core Concepts

### Four-State Classification

Every process is classified into one of four states via Bayesian posterior updates:

| State | Description | Typical Action |
|-------|-------------|----------------|
| **Useful** | Actively doing productive work | Leave alone |
| **Useful-Bad** | Running but stalled, leaking, or deadlocked | Throttle, review |
| **Abandoned** | Was useful, now forgotten | Kill (usually recoverable) |
| **Zombie** | Terminated but not reaped by parent | Clean up |

### Evidence Sources

| Evidence | What It Measures | Impact | Used by |
|----------|------------------|--------|---------|
| CPU activity | Active computation vs idle | Idle + old = suspicious | all |
| Runtime | Age of the process | Old = more suspicious | all |
| Orphan | Reparented to init and lost its session | Orphans are suspicious | all |
| TTY state | Controlling terminal or detached? | Detached old processes = suspicious | all |
| Kernel state | Running, sleeping, zombie, D-state | Zombie = terminal | all |
| Lineage / shared resources | Ownership, listeners, lockfiles, blast radius | Shifts toward useful when others depend on it | `agent plan` (Linux) |
| I/O and network activity | Recent file/network I/O | No I/O for hours = abandoned | TUI deep evidence |
| Network queues | Socket rx/tx queue depth | Deep queues = stalled (useful-bad) | TUI deep evidence |
| Signatures | Test runner, dev server, build tool? | Sets the prior | all |
| Past decisions | Have you killed or spared similar processes? | Sets the prior per pattern | all |

### Confidence Levels

`confidence` in plans labels how peaked the posterior is:

| Level | Posterior | Meaning |
|-------|-----------|------------|
| `very_high` | > 0.99 | Strong evidence |
| `high` | > 0.95 | Clears the default robot `min_posterior` |
| `medium` | > 0.80 | Requires confirmation |
| `low` | < 0.80 | Review only |

Robot eligibility is decided by `robot_mode.min_posterior` against the probability that justifies the action (P(abandoned or zombie) for kill), not by this label.

---

## Safety Model

### Identity Validation

Every kill target is verified by a triple `<boot_id>:<start_time_ticks>:<pid>` that prevents PID-reuse attacks, stale plan execution, and race conditions.

### Protected Processes

Protection has two layers:

- **Policy** (`policy.json` → `guardrails`): protected patterns (defaults `systemd`, `sshd`), protected users (default `root`), protected categories (`database`, `webserver`), PIDs, and children of PID 1.
- **Built-in** (`guardrails.builtin_protection`, on by default):
  - terminal multiplexers (tmux, zellij, screen, wezterm/frankenterm mux servers), SSH ControlMasters (e.g. rch's shared connections), session infrastructure (sshd sessions, `systemd --user`, dbus, pipewire, agents), the display-manager / session-manager process that holds a graphical login (`sddm-helper`, `gdm-session-worker`, `lightdm --session-child`, `greetd`, `uwsm start`, `gnome-session-binary`, `ksmserver`, …), interactive shells, and what is on someone's screen: terminal emulators, display servers/compositors (including kiosk `cage`) and live monitors such as `htop`/`btop` (headless `Xvfb` stays a candidate);
  - `pt` itself and every process that invoked it;
  - database / web / message servers by name, even under rewritten titles (`postgres: … io worker`, `nginx: worker process`; also mysqld/mariadbd, redis/valkey, mongod, memcached, httpd/apache2, caddy, haproxy, traefik, php-fpm, clickhouse, etcd, rabbitmq, mattermost, minio, elasticsearch), **and every descendant of one** (workers, plugins), wherever they run: systemd, docker or a plain shell. `pt agent plan` reports the per-rule counts in `summary.protected_by_rule`;
  - on Linux, anything supervised by systemd (`system.slice/*.service`, user units) or a container runtime, which covers postgres/nginx/mysql workers, docker containers and the like;
  - AI agent CLIs (claude, codex, gemini/agy, …) are never pre-selected or robot-killed; they are shown for manual review.
- On macOS (no cgroups), placement comes from owner and executable: `root` and system role accounts (`_windowserver`, …), Apple platform binaries (`/System`, `/usr/libexec`, `/usr/sbin`, `/sbin`, `/Library/Apple`) and anything inside a `.app` bundle (GUI apps and their helpers) are protected (`builtin.macos_system`). A real user's other processes are evaluated even after being reparented to launchd (PID 1), which is how a dev server orphaned by a closed terminal looks there.
- On Linux, a workload started inside a login session (for example a build running as root over SSH on a build worker, or an orphan reparented to PID 1) is **not** covered by the root-user / PID-1 rules, because it is a candidate rather than a system service.
- Where placement is unknown (Linux without systemd cgroups: cgroup v1 hosts, a container's own root namespace), the root-user and PID-1 rules apply unchanged: root's processes and children of PID 1 stay protected there, so such hosts see fewer candidates. The scan filter and the policy enforcer behind `agent plan` use this one placement rule, so a process the scan evaluates is not downgraded to review afterwards because of where it runs (before, every macOS orphan was).

A terminal pane can inherit its multiplexer's user-service cgroup. On Linux, `pt` evaluates that pane's workloads like a transient scope when it can verify a same-owner ancestry chain with a controlling terminal below the live mux executable. Scan, plan and apply use this shared classification, so a pane workload is not given advice to restart the mux service. The mux itself, agent-mail and `rchd` servers, NTM session monitors and their service children stay protected. Missing or changed evidence retains service protection; a pane adopted by the user manager after losing its mux ancestry also retains protection.
- Desktop applications are evaluated, not protected, but scored as what they are: a process without a terminal in an XDG application unit of the user's systemd manager (`app-*.scope` / `app-*.service`, which is how GNOME, KDE and uwsm launch apps) gets desktop-app ownership evidence toward useful, and its missing TTY is not counted against it. An idle app left open for days is not a candidate; a runaway one still can be. Commands typed into a terminal emulator share its unit but have a TTY, so they are judged on their own evidence. A process in such a unit whose matched signature expects it to be left behind (a jest or pytest that an editor extension started, say) gets no desktop-app credit; plan and explain report this as `desktop_app_credited: false`.

### Staged Kill Signals

1. **SIGTERM** — graceful shutdown request
2. **Wait** — configurable timeout for cleanup
3. **SIGKILL** — forced termination if SIGTERM fails

### Provenance-Aware Blast Radius

On Linux, `pt agent plan` builds a **shared-resource graph** mapping which processes share lockfiles, sockets, listeners, and pidfiles, and estimates each candidate's direct impact (co-holders of shared resources, supervised processes, children). A high estimated blast radius lowers the abandonment posterior; it is evidence, not a hard block. Plans also report each candidate's RSS, CPU and number of direct children. Separately, a process-tree pass never recommends killing a process whose live children would not also be killed, and caps anything under a live agent session at `review`.

### Robot/Agent Safety Gates

All of these apply in `pt agent apply` (robot mode is off by default: `robot_mode.enabled`):

| Gate | Default | Purpose |
|------|---------|---------|
| `robot_mode.min_posterior` | 0.95 | P(abandoned or zombie) for kill/restart, 1 − P(useful) for other actions |
| `robot_mode.max_blast_radius_mb` | 4096 | Per-action RSS limit in MiB |
| `robot_mode.max_total_blast_radius_mb` | unset | Cumulative RSS budget in MiB per apply run. A smaller `--max-total-blast-radius` tightens it. |
| `robot_mode.max_kills` | 5 | Per-run kill limit |
| `robot_mode.require_human_for_supervised` | true | Processes under an agent/IDE/CI need a human (fails closed if unknown) |
| protection rules | on | Built-in + `guardrails.protected_*`, re-checked live before each action |
| live pre-checks | always | Identity, protection, session safety, data-loss gate, supervisor; a plan cannot opt out |

Fleet plans additionally pool kill decisions across hosts, keeping the posterior expected false-discovery proportion of the pooled kill set within `--max-fdr`; single-host plans report the expected false-discovery rate of their kill set.

---

## Architecture

```
pt (Bash wrapper)
 └─ pt-core (Rust binary, 8 crates, 100+ modules)
     ├─ Collect ─────── ps + exact /proc (Linux) / proc_pidinfo (macOS)
     │                  timing, cgroup placement, lineage, shared-resource
     │                  graph (Linux), deep /proc probes via io_uring
     │
     ├─ Infer ──────── 4-class naive-Bayes posterior (log-domain, clipped
     │                  and tempered terms), signature + learned priors,
     │                  provenance terms (Linux)
     │
     ├─ Decide ─────── Expected-loss minimization, protection and policy
     │                  enforcement, process-tree safety, Value of
     │                  Information (deep-scan hint), goal optimizer,
     │                  fleet expected-FDR pooling
     │
     ├─ Act ────────── identity-pinned signals (pidfd on Linux),
     │                  SIGTERM → SIGKILL, renice, pause/resume,
     │                  cgroup freeze/throttle/quarantine (Linux), live
     │                  pre-checks
     │
     └─ Report ─────── JSON/TOON/Markdown/HTML output, evidence ledger,
                        Galaxy-Brain cards, session bundles

 Library-only (tested, not wired into commands yet): BOCPD, HSMM, IMM,
 scalar Kalman/RTS, CTW, Hawkes, EVT, conformal, martingales, CVaR, DRO, Gittins,
 causal snapshots, recovery trees, user-intent, workspace and GPU
 collectors, incremental scanning, OPE, contextual bandits.
```

### Workspace Structure

```
process_triage/
├── Cargo.toml              # Workspace root
├── pt                      # Bash wrapper
├── install.sh              # Installer + ECDSA verification
├── crates/
│   ├── pt-core/            # Main engine (41 inference + 40 decision + 25 collect modules)
│   ├── pt-common/          # Shared types, evidence schemas, provenance IDs
│   ├── pt-config/          # Configuration loading, priors, policy validation
│   ├── pt-math/            # Log-domain arithmetic, numerical stability
│   ├── pt-bundle/          # Session bundles (ZIP + ChaCha20-Poly1305 encryption)
│   ├── pt-redact/          # HMAC hashing, PII scrubbing, redaction profiles
│   ├── pt-telemetry/       # Arrow schemas, Parquet writer, LMAX disruptor
│   └── pt-report/          # HTML report templating (Askama + minify-html)
├── test/                   # BATS test suite
├── docs/                   # User + architecture documentation
│   └── math/PROOFS.md      # Formal mathematical guarantees
├── examples/configs/       # Scenario configurations
├── fuzz/                   # Fuzz testing targets
└── crates/pt-core/benches/ # Criterion benchmarks
```

---

## Configuration

### Directory Layout

```
~/.config/process_triage/
├── decisions.json      # Learned kill/spare verdicts per command pattern
├── signatures.json     # User signatures (`pt-core signature add/import`)
├── priors.json         # Bayesian hyperparameters (optional)
└── policy.json         # Safety policy (optional)

~/.local/share/process_triage/
└── sessions/
    └── pt-20260115-143022-a7xq/
        ├── manifest.json            # Session metadata and state
        ├── context.json             # Host / run context
        ├── scan/inventory.json      # Process identities and commands
        ├── inference/results.json   # Four-class posteriors
        ├── decision/plan.json       # Executable plan and recorded evidence
        ├── action/outcomes.jsonl    # Action outcomes
        └── logs/session.jsonl       # Session event log
```

The config directory is `$XDG_CONFIG_HOME/process_triage` (default `~/.config/process_triage`) on every platform; `--config` / `PT_CONFIG_DIR`, then `PROCESS_TRIAGE_CONFIG`, override it, and every file above (signatures included) follows the override. (Earlier releases kept `signatures.json`, `pattern_stats.json` and the `patterns/` files in `~/Library/Application Support/process_triage` on macOS; without an override pt still reads each one from there until the config directory has its own copy, and the next `signature` change or `agent fleet transfer import` saves the full contents to the config directory.) The data directory defaults to `~/.local/share/process_triage` on Linux and `~/Library/Application Support/process_triage` on macOS; `PROCESS_TRIAGE_DATA` or `XDG_DATA_HOME` override it.

Fleet configuration transfer supports validated JSON and encrypted `.ptb` export,
import and diff. An intact `.ptb` transfer requires explicit `--export-profile forensic`;
Safe and Minimal are redacted sharing profiles and cannot activate configuration.
Import refuses detected credentials and invalid priors or matchers. Import dry runs
show the selected strategy's merged values for the reported prior fields. Baseline
normalization remains unavailable: `--normalize-baseline` refuses until comparable
measured learning observations are wired. A current process count cannot establish
the evidence supporting transferred priors. Multi-file activation is not yet atomic.

### Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `PROCESS_TRIAGE_CONFIG` | `~/.config/process_triage` | Config directory |
| `PROCESS_TRIAGE_DATA` | `~/.local/share/process_triage` | Data/session directory |
| `PT_OUTPUT_FORMAT` | (unset) | Default output format (`json`, `toon`, ...); an explicit `--format` overrides it |
| `NO_COLOR` | (unset) | Disable colored output |
| `PROCESS_TRIAGE_RETENTION` | `7` | Session retention in days (`off` disables the automatic cleanup) |
| `PT_BUNDLE_PASSPHRASE` | (unset) | Default bundle encryption passphrase |

### Priors Configuration (`priors.json`)

```json
{
  "schema_version": "1.0.0",
  "classes": {
    "useful":    { "prior_prob": 0.70, "cpu_beta": {"alpha": 5.0, "beta": 3.0} },
    "useful_bad":{ "prior_prob": 0.05, "cpu_beta": {"alpha": 2.0, "beta": 4.0},
                   "queue_saturation_beta": {"alpha": 6.0, "beta": 1.0} },
    "abandoned": { "prior_prob": 0.15, "cpu_beta": {"alpha": 1.0, "beta": 5.0} },
    "zombie":    { "prior_prob": 0.10, "cpu_beta": {"alpha": 1.0, "beta": 9.0} }
  }
}
```

See [docs/PRIORS_SCHEMA.md](docs/PRIORS_SCHEMA.md) for the full specification.

### Policy Configuration (`policy.json`)

A policy file is a complete document (`schema_version`, `loss_matrix`, `guardrails`, `robot_mode`, `fdr_control`, `data_loss_gates`); start from `pt-core config show` or a preset (`pt-core config export-preset developer --output policy.json`) and edit. The parts you usually change:

```json
{
  "guardrails": {
    "protected_patterns": [{ "pattern": "my-daemon", "kind": "literal", "case_insensitive": true }],
    "min_process_age_seconds": 3600,
    "builtin_protection": true
  },
  "robot_mode": {
    "enabled": false,
    "min_posterior": 0.99,
    "max_blast_radius_mb": 2048,
    "max_kills": 5
  }
}
```

Check a file with `pt-core config validate policy.json`.

#### Kill and supervisor-restart risk limit

New policies and presets use `fdr_control.method: "bayesian"`. This is an
explicit posterior-risk limit for direct kills and supervisor restarts, enforced
by agent planning, watch, snapshots, interactive selection, and both preview and
live execution:

```json
{
  "fdr_control": {
    "enabled": true,
    "method": "bayesian",
    "alpha": 0.05,
    "lfdr_null": ["useful", "useful_bad"]
  }
}
```

Each target must have a valid identity and a normalized, finite posterior whose
probability of belonging to a null class is at most `alpha`. An empty
`lfdr_null` uses `useful` and `useful_bad`. The limit also applies to a single
kill or service restart: `min_candidates` cannot disable it. Rejected targets
become `review`, their parents are rechecked for live children, and resource goals cannot count
the rejected kills. Execution rechecks the actual selected or resumed actions
under **both** the saved policy and the current policy. A paired pause is also
refused when its following destructive action cannot pass the risk gate. A
supervisor restart must carry the exact target's supported service binding and
posterior. Zombie-parent reaping notifications do not stop the parent and remain
outside this destructive-action risk gate.

Explicit `bh`, `by`, or `alpha_investing` policies require statistical evidence
that saved class posteriors do not supply. Direct kills and supervisor restarts
under those methods are refused with an evidence-unavailable explanation. To use
the posterior-based gate, select `bayesian` in your policy and generate a new plan;
editing current policy does not erase the policy already bound to an old plan.
`enabled: false` or `method: "none"` disables this gate, while the other safety
checks continue to apply.

#### Termination cleanup grace

Set `signal.term_grace_ms` in a complete policy to control how long a process may clean up after SIGTERM before escalation to SIGKILL. The default is 5,000 milliseconds; accepted values range from 1 to 300,000 milliseconds. For example:

```json
{
  "signal": {
    "term_grace_ms": 30000
  }
}
```

New kill plans save their selected value in `actions[].timeouts.term_grace_ms` and reserve execution time for the cleanup window. Agent and TUI execution use that immutable saved value. A saved grace above either the recorded or current policy limit is refused and requires replanning; execution never silently shortens an approved cleanup window. Signal outcomes record the effective grace used. A shorter execution deadline reports a timeout instead of accelerating SIGKILL. The existing Linux shortcut still applies when complete identity-bound observations confirm SIGTERM is ignored; a caught handler retains its saved cleanup time. This setting does not change the confirmation or protection rules.

#### Adaptive termination timing

Set `signal.adaptive_term_grace.enabled` to learn a bounded cleanup allowance
for future plans from verified terminations of the exact captured command:

```json
{
  "signal": {
    "term_grace_ms": 30000,
    "adaptive_term_grace": {
      "enabled": true,
      "min_grace_ms": 1000,
      "min_samples": 8
    }
  }
}
```

Learning is disabled by default. The upper bound remains `term_grace_ms`;
the learned minimum defaults to 1,000 ms and is clamped to that upper bound.
At least eight verified outcomes are required (configurable from 8 to 64).
Recommendations use at most the latest 64 matching receipts from the last
30 days. Successful TERM exits retain the slowest observed cleanup time plus
a margin of at least 500 ms or 25%. Repeated full-window escalations can select
the minimum only when enough executions waited at least the current upper
bound. Mixed successes and escalations retain the configured upper bound.

Agent and TUI execution record confirmed outcomes in a private, bounded
`signal-history.json` next to the configuration. Receipts bind the session,
action and full process identity. On Linux, the command key incorporates the
complete NUL-delimited argv read from an identity-checked `/proc/<pid>/cmdline`,
without borrowing display strings or generalized interpreter patterns.
Other platforms retain the configured grace. Replayed receipts do not train
twice, and concurrent writers merge under a lock. Dry runs, unknown effects,
ignored TERM, routed actions and ambiguous identity evidence cannot train
this history. Missing history starts cold;
unreadable or invalid history leaves the configured timing in effect and
reports the learning error. A learning write failure never changes the
reported result of an action that already completed.

Timing is selected when a new plan is built, with recommendation provenance
and a new action ID. Learned timing binds the full command fingerprint into
the saved action; the signal runner rechecks it before TERM and refuses a
changed or unreadable command, even when the PID and start time are unchanged.
Applying a saved plan does not recompute its timeout. This feature does not
learn abandonment labels, relax protection gates, or expand the set of
processes eligible for cleanup.

#### Parallel termination cleanup

`signal.max_parallel_kills` controls how many independent direct kills may wait
for cleanup at once. It defaults to four and accepts values from 1 to 32; use
`1` for sequential execution. Agent apply obeys the lower limit from the current
policy and the policy saved with the approved plan. `--abort-on-unknown` also
forces sequential execution so a failure can stop admission of the next target.

Fresh identity, protection, data-loss, process-tree and budget checks remain
serial. A worker must report its first signal delivery or a pre-signal refusal,
and durable kill accounting must settle, before another target is admitted.
Each worker owns its signal evidence and cleanup deadline. Parent/child targets,
unknown ancestry, stage changes, supervisor routes and non-kill actions wait for
earlier cleanup. Outcomes retain plan order, and every admitted worker is joined
before the execution lock is released. Parallel waits therefore do not increase
the approved kill count or bypass saved grace periods.

#### Pressure-aware decisions

`load_aware.enabled` opts into an additive pressure cost for each observed process:
`base expected loss + kappa × sum(severity × process share × (1 − estimated relief))`.
Pressure can favor a reversible action for useful work that is contributing to
contention without increasing its abandonment probability. Kill or Restart can
compete only if that exact action already won using evidence-only losses, and
existing protection and action feasibility gates still apply.

Add this section to a complete policy to use the default heuristic model:

```json
{
  "load_aware": {
    "enabled": true,
    "pressure": {
      "kappa": 1.0,
      "renice_cpu_relief": 0.5,
      "pause_cpu_relief": 1.0,
      "pause_io_relief": 0.0,
      "throttle_cpu_relief": 0.5,
      "cap_memory_relief": 0.1
    }
  }
}
```

CPU attribution uses a fresh measurement window and the observed online CPU
count. Credit is limited to that process, even if it belongs to a larger agent,
build, or cgroup. RSS/system RAM provides a memory share, not an estimate of
unique reclaimable pages. A feasible, identity-bound `cap_memory` action can
receive the configured memory relief fraction; other reversible actions receive
no memory relief credit.
Per-process CPU occupancy also respects the tightest visible cgroup-v1 or
cgroup-v2 ancestor quota, comparing quota/period ratios and reporting the
controller path that supplies the limit. This is a shared ceiling, not a
guarantee of CPU time for each member. Hidden or unreadable hierarchy levels
retain explicit warnings; host-wide percentages still use host capacity.
For inference, a sampled process's CPU occupancy is its measured cores consumed
divided by the smaller of its observed thread count and effective CPU capacity.
The capacity accounts for online CPUs, the effective affinity of every thread,
and the complete visible quota hierarchy. A process using 10% of one core under
a 0.1-core quota is fully occupied; its displayed `cpu_percent` still reads 10%.
The same thread identities, affinity, cgroup membership and capacity must be
observed at both ends of a completed sampling window. Unreadable, changing or
over-budget capacity leaves CPU evidence unavailable while preserving the raw
CPU and I/O measurements. Saved observations retain the denominator, so replay
never borrows capacity from the machine running it.
I/O attribution uses each process's measured storage-byte rate divided by the
sum of rates from the complete observed process census, including protected and
unselected processes. Every member must have matching identity-bound byte
deltas over a completed window; unreadable, missing or changed samples leave
the denominator unavailable. An entirely idle census supplies no I/O share.
This accounting share excludes kernel I/O and processes outside the census and
can include waited-for children. It does not measure device utilization or
prove responsibility for PSI stalls. Full reports retain the member
measurements in `system_state.io_accounting`; minimal snapshots point to the
saved `scan/system_state.json` instead of repeating the member list.
Missing observations are reported as unavailable, and disabled, zero-pressure,
or wholly unattributable cases preserve the evidence-only decision. Reports
separate base loss, modeled pressure cost, excluded actions, and unavailable
evidence. Relief fractions are explicit policy assumptions, not measured
recovery rates or calibrated performance guarantees.

**Migration:** The `server` and `paranoid` presets already enable `load_aware`, so
they now use this additive model. Legacy `weights`, `multipliers`, and load-score
threshold fields remain parseable for compatibility but no longer tune these
decisions. Use `load_aware.pressure` to tune the new model; set
`load_aware.enabled` to `false` to use evidence-only losses. The default policy
continues to leave load-aware decisions disabled.

#### Snapshot completeness

Both full and minimal `agent snapshot` reports expose `status`, `complete`,
`exit_code`, `scan`, and `errors`. A successful snapshot returns exit code 0;
an incomplete process census or skipped inference returns 3, a collection timeout
returns 22, and an I/O or required artifact-write failure returns 21. The report
retains the original diagnostics and any usable observations. Both modes support
one compact record per invocation with `--format jsonl`, and save their completion
report to `scan/health.json`; a failure to save that report is itself reported
in structured output and through the exit code.

An incomplete census is never published as `scan/inventory.json` or
`inference/results.json`, preventing missing observations from becoming false
process departures in a later diff. A complete census can still produce a valid
inventory when inference fails, but the incomplete inference artifact is withheld
and `inference_skipped_pids` identifies the affected processes. Incomplete
population data also cannot establish zombie/D-state census pressure.

Here, `complete` describes the requested census, inference, and required artifact
writes. Optional probe availability is reported separately, and completion does
not imply that the host is healthy or that every sensor is available.

#### Watch baselines

`agent watch --format jsonl` tracks load and available-memory changes independently. It emits `baseline_anomaly` when load rises above 150% of its reference or available memory falls below 70%; both findings can appear in one tick. Ordinary readings update the reference with a 20% weight per observation. An active anomaly freezes its reference until observed load returns to at most 125%, or available memory to at least 85%, when `baseline_recovered` is emitted. Repeated unchanged incidents do not repeatedly notify.

Missing or invalid readings emit `baseline_observation_unavailable` once and preserve any active incident. Returning observations emit `baseline_observation_resumed`, or the onset/recovery they establish. A first positive observation establishes a reference after an initial missing or zero reading. Zero available memory remains a real observation. Events include numeric or null `baseline` and `current` fields and a boolean `anomaly_active` field. These relative changes do not certify host health; the separate pressure-regime stream continues to report absolute pressure.

#### Responsible workloads

Full `agent plan` and `agent snapshot` reports include a `responsible_units`
table over the observed process census, including protected and young processes.
It attributes each process once to a tool cgroup, an agent tree, a terminal
subtree, a service, a login scope, or an individual process. Separate agent and
terminal trees inside a shared multiplexer service stay separate. Ownership and
birth identities constrain ancestry; reused PIDs and ambiguous duplicate rows
cannot inherit an earlier process's attribution.

The table ranks workloads by the strongest observed CPU, memory, or I/O pressure
and includes measured CPU cores and host-capacity share, resident and swapped
memory, I/O rates, and the top three contributors. It reuses one process sampling
window for the whole census. Each total distinguishes a complete `value` from
the known `observed` subtotal and records member coverage. Missing samples remain
unknown; lifetime CPU is never substituted. RSS sums can count shared pages more
than once and are not a forecast of reclaimable memory.

Candidates and watch events include a compact `responsible_unit` summary; full
membership is emitted only once in the top-level table. Snapshots also retain
the table in `scan/responsible_units.json`. These are workload diagnostics:
single-process actions still receive only their own resource credit and pass
the existing action gates.

On Linux, cgroup-backed units also include `cgroup_usage`: kernel
`memory.current`, `memory.peak`, `memory.swap.current`, cumulative `cpu.stat`
accounting, and CPU/memory/I/O PSI with both `some` and available `full` lines.
These readings cover the **whole cgroup subtree**, including members outside
the scan, and stay separate from the observed-member sums. Subtrees can overlap;
their charged memory is neither additive across units nor an estimate of private
reclaimable memory. A single CPU counter reading is not a CPU rate.

With a nonzero sampling window, `agent plan`, `agent snapshot`, and `agent watch`
also report `cgroup_usage.cpu_rates`. Two reads of the same pinned `cpu.stat`
file bracket the existing shared process-sampling window without another sleep.
The output retains both counter snapshots, the cgroup and process witness,
observed interval bounds, CPU usage/user/system cores, scheduling periods per
second, throttled periods per second, and throttled seconds per second. This
whole-subtree accounting includes work by children that exit between process
censuses. It stays separate from the observed-process totals and does not change
abandonment probabilities or authorize actions on a workload.

One core means one CPU-second per elapsed second; parallel work can exceed one.
Throttled seconds per second can also exceed one and is not a PSI percentage or
a count of idle CPUs. The rate denominator is the midpoint of the monotonic
read-bracket interval bounds, which remain visible in the output. Missing
optional counters remain null, while observed zero remains zero. Counter resets,
short or overlapping intervals, replaced directories or counter files, changed
process identities or placement, changed boot/namespace/mount bindings, and
unreadable evidence make the affected window unavailable with a reason.
Zero-window and unsupported-platform observations have no CPU rate window.

Each collection phase inspects at most 256 distinct cgroups, resolves the visible
cgroup-v2 mount, pins its physical directory, and checks a census process's
birth, owner, placement, and cgroup namespace around the read. The reader's boot
and namespace bindings are retained. Changed identities, ambiguous mounts,
foreign namespaces, missing controllers, and malformed metrics remain unknown
with reasons; observed zero remains zero. Tree-only groups have no exclusive
kernel accounting scope. Verified pane IDs and automatic group actions remain
unimplemented.

#### Agent activity and child work

Plan and snapshot reports include `agent_activity`, a separate review view of
recognized agent CLIs and their observed process trees. It uses the same CPU and
storage-I/O sampling window as the rest of the scan and includes young and
protected processes. Each agent row shows measured activity, member coverage,
observed resource totals, active descendants, known MCP-server descendants, and
nested agents. A nested agent owns its own resources; its work is not also added
to its parent agent's totals.

The states are `activity_observed`, `no_activity_observed_in_window`, and
`unknown`. A quiet half-second window does not establish that an agent has been
idle for hours or is abandoned. Missing samples, uncertain ancestry, incomplete
censuses, and lifetime CPU readings cannot produce a complete quiet-tree claim.
Positive work remains visible when other measurements are unavailable; complete
totals stay null. RSS is an observed sum that may include shared pages, not an
estimate of memory that stopping an agent would reclaim.

Full reports retain every recognized agent. Minimal snapshots and brief/minimal
plans keep the ten largest observed RSS totals with an explicit omission count.
Fleet health retains the remote agent report. Watch emits `agent_activity`
events when activity, membership, child composition, or coverage changes, and
does not repeat events merely because an age or resource counter moved. These
reports do not relax agent protection or authorize group actions.

The shared recommendation path also uses these observations in `agent_liveness`.
An identified agent with recent terminal activity, measured CPU/I/O progress
in its own process or an attributed child, or a recently modified associated session
transcript is retained with a `keep` recommendation and an explanation of the
observation. This includes headless agents whose work happens in child tools.
The assessment is bound to the agent's process identity; it does not give
descendants additional protection.

On Linux, an otherwise eligible direct child of a recognized AI agent remains a
REVIEW item. To request its termination, toggle that individual row and confirm
the TUI action; selecting all rows or accepting recommended selections does not
grant this permission. Confirmation applies only to that exact non-agent child
and direct kill, with the original child and parent identities, commands and
parent relationship revalidated before execution. The agent parent and siblings
are not included. Saved plans, robot/apply commands and later selections do not
inherit confirmation. Protected-process, live-child, session, supervisor,
data-loss, FDR and rate-limit checks can still refuse the action.

On Linux, Codex and Claude can also contribute session-transcript evidence.
Collection inspects recognized transcript files that the agent itself holds open
for writing, checking process identity, descriptor ownership and safe filesystem
placement around the metadata read. Their closed transcripts remain unknown.

Native Pi can contribute evidence from an explicit absolute
`--session /path/to/session.jsonl` argument even after it closes the transcript
between saves. Collection checks the original NUL-delimited arguments, process
identity, filesystem root and exact selected file around the metadata read.
Only understood native invocation forms are accepted; relative paths, session
IDs, positional prompts, ambiguous options and hosted launchers remain unknown.
Path lookup must succeed from the kernel cache without following symlinks, using
Linux `openat2` with `RESOLVE_CACHED` (Linux 5.12 or later). Unsupported kernels,
blocked syscalls, uncached paths, foreign mount namespaces and unsafe filesystems
remain unknown. The explanation calls this a **startup-selected** transcript:
Pi can switch sessions after startup, and this observation does not establish
which conversation is currently active or who wrote the file.

Neither source searches for the newest file in a session directory, reads
transcript contents, or persists transcript paths. Missing, unreadable, replaced,
future-dated or otherwise unsupported transcript evidence remains unknown.

Set `guardrails.agent_session_window_seconds` in `policy.json` to control the
transcript recency window (default `1800`, or 30 minutes). A value of `0` disables
this observation. It is independent of the CPU/I/O sampling window: a verified
recent transcript can retain an otherwise idle headless agent even with
`--window-ms 0`. The metadata summary is saved in
`agent_liveness.activity.session_activity`; positive evidence appears in
`sources` as `recent_session_transcript_activity`. The metadata's `source` is
`held_writable_descriptor` or `explicit_session_argument`; older recordings
without this field retain their original descriptor-based interpretation.

`agent_liveness.live` is `true` for positive activity, `false` for a fully observed
quiet sampling window, and `null` when evidence is incomplete. Its `status`,
`sources`, `reason`, `activity`, and `unavailable` fields explain the result in
plan/explain and MCP output. `terminal_window_seconds` names the terminal recency
threshold; `requested_activity_window_ms` names the separate CPU/I/O sampling
interval. A quiet window never establishes abandonment or authorizes an
automatic kill. Replay captures retain full-census child activity even when the
capture policy excludes those children from independent scoring.

#### Live memory-limit headroom

Linux cgroup diagnostics also read the visible ancestor chain's `memory.high`,
`memory.max`, and `memory.swap.max`, together with **each ancestor's own charged
usage**. This reveals a shared user slice running out of headroom even when an
individual workload and the host's available RAM look comfortable. Numeric
limits, `max` (unlimited), and unavailable readings remain distinct. The full
`cgroup_usage.memory_headroom` includes observed scope identities and per-control
coverage; compact summaries retain the tightest known constraints and warnings.
Hidden ancestors, incomplete walks, and changed bindings prevent a complete
hierarchy claim. Headroom is an observation, not reserved capacity or a forecast
of when an OOM will occur.

Plan and snapshot output include a separate `memory_limits` summary across all
observed workloads before top-workload truncation. It warns at 90% of an observed
finite limit, deduplicates shared ancestor controls, and distinguishes a hard
`memory.max` boundary from `memory.high` reclaim/throttling. Disabled swap with
zero usage is not a warning. `agent watch` emits `memory_limit_diagnostics` when
the warning set or limit band changes; missing evidence cannot establish that a
previous warning cleared. Fleet health preserves these warnings and marks a
host at its observed hard memory limit critical even when its global PSI is
quiet. These diagnostics do not authorize automatic actions.

On Linux cgroup v2, each observed memory scope also reports its cumulative
`memory_events_local` counters. Continuous `agent watch` emits
`cgroup_memory_events` when a counter increases between consecutive observations.
The event includes the cgroup path and per-counter increases. For example,
`high` records throttling and direct reclaim, and `oom_kill` counts killed
processes belonging to that cgroup. This can reveal an OOM kill after memory
usage has already fallen. Shared ancestors appear once. First observations,
missing readings, and counter resets establish a new baseline. A scope that
disappears between scans can leave no readable counter.

Continuous `agent watch` also emits `memory_limit_forecast` when sustained growth
projects a visible leaf or ancestor control crossing within ten minutes. The
local-linear model needs at least five fresh observations spanning two minutes,
with credible positive growth and a lower nominal forecast bound crossing the
limit; it can therefore warn before usage reaches the 90% diagnostic band.
Events include the growth rate, estimated time to the limit, nominal interval,
sample history and control identity. `memory.high`, `memory.max` and
`memory.swap.max` are tracked independently, and shared ancestors are counted
once. Forecast intervals are uncalibrated and do not predict an oomd decision.

Missing or stale evidence withdraws the ETA while retaining the episode. Changed
limits and identities restart trend history; recovery requires three fresh quiet
observations after trend warmup. Notification hooks receive risk, recovery and
evidence transitions, with repeated unchanged episodes kept quiet. Forecasts
reuse the collected cgroup census and never authorize automatic action or alter
process eligibility. A single `--once` scan can report a measured boundary but
cannot infer a growth trend.

The dormant daemon reuses its bounded process census to sample workload cgroups
and their visible ancestors with the same model. It includes its own cgroup first
and can observe sibling workloads whose limits are tighter than a shared user
slice. Collection shares one two-second elapsed-work budget, at most 4,096 PID
selectors and 256 distinct workload groups; shared ancestor accounting is read
once. Each result requires a live process witness and stable namespace and cgroup
identities. Partial census or collection coverage remains explicit, and missing
groups retain their risks with the current ETA withdrawn. A single blocked kernel
read cannot be preempted by this cooperative budget. Fresh warning or critical
episodes request a review plan bound to one physical cgroup and finite control:
`mem-pressure` for resident limits, or `swap` for `memory.swap.max`. The planner
freshly checks each candidate's birth identity, owner, namespaces and physical
ancestor membership. It retains the complete process census for protection and
tree checks. Unrelated workloads receive no scope relief credit. Local occupied
capacity and member footprints supply the memory cost even when host PSI is
quiet; RSS and VmSwap remain demand heuristics, not guaranteed reclaimable bytes.
Existing candidate thresholds, policy opt-ins and the evidence-only kill gate
still apply. The exact control and observation are saved in `memory_scope` and
`goal_summary.memory_scope`; apply rechecks every selected member and the finite
limit before admitting controls. A changed limit, replaced directory, migrated
process or missing observation refuses the affected operation.

The inbox retains the alarm as historical evidence, even when there are no safe
candidates. Distinct memory controls and filesystems receive separate reviews,
with critical alarms preceding warnings. The request stays
pending through locks, cooldowns, overhead backoff and failed publication, and is
acknowledged only after the plan and durable inbox entry are verified. Escalating
severity requests another review. Restart, reload and missing observations retain
the episode but withdraw its ETA until fresh evidence supports a new estimate.
Warnings tighten the normal sampling interval to at most 30 seconds; critical
risks tighten it to 10 seconds, with overhead backoff taking precedence.
`daemon status` includes the latest report and pending/delivered episode state.
These forecasts request advisory memory-relief plans and do not themselves
authorize automatic action. The optional daemon memory-cap policy requires its
own confirmed critical host pressure and execution checks. A scoped review still
cannot guarantee that an action will reduce the affected cgroup's charge.

These live forecasts use the separate two-dimensional calibration Kalman
filter; the scalar Kalman/RTS model listed above remains experimental library code.

Plans and snapshots also expose `oomd_policy`: bounded live properties from the
system manager and, when its identity is verified, the current user's manager.
The report includes loaded `ManagedOOMMemoryPressure` / `ManagedOOMSwap`,
per-unit pressure thresholds and durations, preferences, memory controls,
`OOMPolicy`, `OOMScoreAdjust`, and whether custom `OOMRules` are present.
It checks the observed cgroup and process identities around each manager query,
prioritizes visible ancestors, and limits collection to 32 units and two seconds.
Relevant watch events share one lazily collected policy snapshot per iteration.

A zero pressure limit or an unset duration is reported as inheritance, with no
invented default. The running oomd service's global thresholds and custom-rule
evaluation remain unavailable; static files are not presented as effective
runtime configuration. `auto`, `avoid`, and `omit` do not establish immunity
from an ancestor's policy. The report is explicitly incomplete and advisory,
and collection neither starts oomd nor changes any unit.

#### Duplicate and competing builds

On Linux, full `agent plan` and `agent snapshot` output includes
`system_state.workloads`. It diagnoses repeated independent launches in a
workspace and builds using different explicitly configured target directories.
The collection includes young and protected processes, so filtering the action
list cannot hide the build that owns a lock. It records process identities and
hashes of command, workspace, directory, and selected build configuration;
environment values and directory names are not copied into these diagnostics.

Duplicate groups distinguish the preferred newest launch, observed lock holders,
waiting or older copies, and cases where lock ownership is unknown. With built-in
protection enabled, disruptive recommendations for the retained build or an
uncertain lock holder require review. A duplicate finding does not increase the
abandonment probability or authorize a kill. Existing protection, identity,
process-tree, and data-loss checks still apply to every other member.

Each affected candidate has a `work` field, and its evidence explanation appears
in the TUI and `agent explain`. `agent watch` emits `workload_diagnostics` when
group membership or lock roles change, independently of candidate age and
posterior thresholds. Incomplete observations are reported explicitly and never
treated as proof that contention has cleared. Full plans retain the observation
in `scan/system_state.json`; compact output modes can omit the table.
MCP `pt_scan` and `pt_explain` expose the same census and per-process diagnosis.
Replay captures retain observed roles with the original process identity; replay
does not consult current processes or turn these diagnostics into action permission.

Different target directories are a contention diagnosis to review alongside CPU
and I/O pressure, not evidence that either build is abandoned. The detector does
not infer arbitrary Cargo configuration or rewrite build commands. Unsupported,
unreadable, ambiguous, and over-budget observations remain unknown.

#### Pipe-connected work

On Linux, planning scans collect a bounded census of anonymous-pipe endpoints
after the shared CPU/I/O sampling window. Young and protected processes remain
in that census because they can consume the output of an older candidate.
Each candidate's `pipe_liveness` records verified reader and writer identities,
descriptor numbers, pipe inodes, collection coverage, and any unavailable
observations. These observations also appear in snapshot, watch, and explain
output; captured replay evidence is evaluated without inspecting live processes.

With built-in protection enabled, a verified stdout/stderr path to a process
with positive measured activity changes disruptive advice to review. This
covers termination, restart, pause, freeze, renice, throttling, memory caps, and
quarantine. Paths can span multiple pipeline stages, and the ordinary process
tree checks then retain parents of stages held for review. Keep and recovery
actions remain available.

Protection also follows a waiting reader's stdin upstream. When the shared
sample observes the reader in a kernel pipe-read wait and a verified writer
doing CPU or storage work, `pipe_liveness.upstream` retains the descriptor path,
each reader's wait observation, and the producer's activity sample. Intermediate
stages must also have observed pipe-read waits. This keeps an idle parser or
filter available while its producer is still working, even when that producer
is outside the requested candidate list. Traversal is bounded to 32 links;
unseeded cycles and idle or unobserved writers supply no preservation evidence.

A readable endpoint proves that the other process holds the pipe, and the rate
sample proves recent CPU or storage activity. Neither proves traffic on that
particular pipe, and a pipe-read wait does not identify the descriptor being
read. These facts do not change the abandonment posterior. Missing,
unreadable, replaced, or over-budget observations stay unknown; an empty peer
list never proves abandonment. Collection checks process births, ownership,
boot identity, and endpoint stability, but remains a bounded observation rather
than an atomic kernel snapshot. The census includes worker-task descriptor
tables, but upstream wait evidence currently covers the leader's stdin only.
Named FIFOs and socketpairs are outside this collector's scope. These are
planning-time observations; action prechecks do not repeat the pipe census.

#### Resource trends from saved observations

`pt agent plan --include-predictions` estimates RSS and windowed CPU trends from
previous saved plans for the same process incarnation on the same host. Each
returned candidate now records its measured resource sample even without that
flag, so later plans can use the accumulated history. There is one observation
per plan; this option does not wait for a complete time series.

The reader considers at most 64 recent sessions and 4 MiB per plan. It requires
the current schema, matching host/PID/UID/start identity, and a real boot UUID;
old snapshots, reused PIDs, duplicate timestamps, corrupt records, and lifetime
CPU values do not become trend evidence. Current macOS collectors lack the boot
UUID needed for this cross-session history, so their predictions remain unknown.

Memory estimation requires at least 10 samples over 60 seconds, with the existing
trimming and fit checks potentially requiring more observations. CPU estimation
requires at least five measured windows over 30 seconds. The output reports real
slopes, windows, rising/falling/stable/bursty or unknown trends, and diagnostic
reasons when support is insufficient. Confidence describes model fit and sample
support; `calibrated` remains false. These advisory trends neither authorize
actions nor supply abandonment or resource-exhaustion ETAs.

Use `--prediction-fields memory,cpu,trajectory,diagnostics` to select the sections
you need. Diagnostics also identify the limited candidate-only history: processes
filtered out of earlier plans have no recorded samples in those plans.

#### Durable progress and resume

`agent apply` prepares and synchronizes its outcome journal before execution.
The journal must be a regular file with a single hard link and complete JSONL
records; symlinks, devices, pipes and directories are refused before any selected
control runs. Apply and the TUI retain the opened file and directory identities
through execution, so replacement, truncation or unexpected appends stop further
admissions. Session status, verification, report and bundle readers also refuse
unsafe journal paths without following links or waiting on a pipe.

Immediately before each actual control, `agent apply` and the TUI synchronize an
`execution_started` record containing its exact action, target and execution
evidence. A matching terminal outcome then completes that attempt. Completed
outcomes remain available to `--resume`; admission records are not counted as
completed actions. If a checkpoint cannot be persisted, apply stops before
further actions and retains observed results in its response. It never blindly
retries bytes from a failed write or sync. `summary.selected`, `attempted`, and
`not_attempted` distinguish the selected batch from work reached before stopping.
Admission records remain inspectable in session details and the raw journal;
they do not inflate completed progress or terminal action-query results.

An admission without its matching terminal outcome is explicitly uncertain:
`agent verify` reports `execution_uncertain`, with no confirmed effect or resource
credit. Apply refuses to replay that session, with or without `--resume` and even
when a narrower selection omits the uncertain action. A missing or empty journal
after a session entered execution also blocks replay. Inspect the live state and
create a fresh plan before taking further action. This does not promise exactly-once
execution: an interruption can occur before the operating-system control or after
it, and current process state cannot establish which happened.

A saved approval binds resume to the exact plan, session, host and selected action
identities. If a prior apply only refused targets before admission, a corrected
plan can receive a fresh explicit approval with `--yes` outside `--resume`.
This is allowed only when the saved history contains no control evidence and the
session has no undo receipts. Successful, interrupted or otherwise uncertain
attempts retain their original plan binding and require a new session for a
changed plan; a preview cannot replace the saved approval.

Reapplying a reversible action that still owns an undo receipt is refused before
execution admission. Its original controller state and successful history remain
available to undo, verification and resume. Inspect or undo that action before
trying it again.

#### Measuring relief after apply

`pt agent apply --session <id> --recommended --yes` now records a short baseline
before the action loop and observes the host for 15 seconds after actual action
attempts. `--settle <seconds>` selects a window from 0 through 300 seconds.
`--settle 0` records before/after points without waiting; interval CPU and PSI
rates remain unknown. The remaining global `--timeout` budget can shorten the
observation window, with an explicit reason in the report. Dry runs and shadow runs execute no actions and produce
no measured relief. An entirely blocked run does not wait for a settle interval.

The `resource_delta` report keeps observed CPU busy/idle/iowait/steal percentages,
load averages and load per online CPU, available memory, used swap, allocated
file handles, and CPU/memory/I/O pressure separate from planned resource
footprints. Deltas are **after minus before**: more available memory is an
improvement, while more CPU utilization or pressure is an increase. CPU rates
use counter deltas within independent before/after windows; PSI window rates
use cumulative stall counters over the same intervals. CPU `full` pressure is
undefined at host scope and stays unknown. Counter regressions, changing CPU
capacity, missing sensors, and incomplete windows cannot manufacture relief.
Completing the observation interval does not prove the host has settled, and a
host-wide change does not prove which action caused it.

`resource_delta.processes` adds CPU and RSS observations for the exact target
incarnations actually attempted in that run. CPU uses each process's own
monotonic read interval and reports cores plus the percentage of observed host
capacity. RSS is resident footprint, including shared pages, **not memory freed**.
An exited target, PID reuse, changed UID, unreadable counters, or an incomplete
window leaves the affected after-values and deltas unknown. Repeated action
stages share one process row with their action IDs; service and descendant usage
is not included. Collection is bounded to 32 distinct selected targets; a larger
selection retains host measurements and explicitly marks process evidence
unavailable. Old host-only artifacts remain readable.

Raw samples append to `action/resource_samples.jsonl`, and each apply invocation
retains its own `action/resource_delta-<run-id>.json`. Execution outcomes are
saved before the post-action wait. Storage or sensor failures appear as missing
resource evidence without rewriting the actual action's result.
`agent verify` replays these **historical apply windows** only when the full saved
plan hash, session, action identities, latest execution records, exact execution
clocks, and current boot still match. `resource_runs.reports` preserves distinct
valid runs; `resource_delta` is populated only when exactly one run is valid.
Missing or rejected artifacts do not imply that the action itself failed.

The saved plan's `resource_predictions` binds each forecast to its action ID,
action kind, full target identity, and original observation time. Kill forecasts
retain the measured private-memory counters, process and enclosing host CPU
ticks, and any descriptor census collected during planning. Apply and verify
reuse those exact predictions; they never reconstruct them from RSS, lifetime
CPU percentages, or a fresh reading taken after approval. Older plans without
this evidence keep their predictions unknown.

Each valid run exposes `resource_delta.prediction_comparison`: the expected
recovery for successful, identity-bound executions, the observed host change,
and their difference. Repeated stages for one process incarnation receive
resource credit once. Missing forecasts or an unsupported action kind leave
the complete prediction unknown, with the known Kill subtotal reported
separately. A failed or skipped action contributes no predicted recovery to
that execution window. CPU comparisons use fractions of whole-host capacity;
positive comparison deltas mean improvement. These comparisons describe host
associations and do not establish which action caused the change.

Goal progress also distinguishes unknown measurements and predictions from
observed zero. Missing per-action CPU or exclusive port-ownership forecasts
keep comparisons unavailable while preserving real observations.
Unreadable process or socket censuses cannot appear as freed descriptors or
ports. Descriptor counts cover observed processes, port observations cover the
observer's network namespace, and host allocated file handles are a separate
kernel metric. These observations do not yet train a relief-calibration model.

#### Reviewing relief and forecast accuracy

```bash
pt agent efficacy --session <id>
pt --format json agent efficacy --session <id>
```

`agent efficacy` summarizes the saved apply windows for one session. It reuses
the exact plan, execution, identity and boot checks used by resource replay;
mismatched, stale or malformed evidence cannot enter the statistics as valid
relief.
The report includes accepted runs, rejected artifacts and unavailable evidence
so an empty or incomplete history remains visible. This command reviews
historical measurements from the current boot. Use `agent verify` to inspect
the actions' current postconditions.

For memory and host CPU, the report compares the original forecasts with the
saved host observations. When a session requested descriptor, process-count,
disk or port goals, it also joins the saved goal observations by the exact apply
run. Descriptor and process recovery use the decrease between complete censuses
in the same observer scope. Disk recovery uses the increase in available bytes
on the planned filesystem, with its mount identity and total capacity checked.
The report shows observation coverage separately from forecast comparability;
missing requested artifacts and rejected supplemental history remain explicit
without discarding independent host measurements.

Descriptor, process-count and disk forecasts cover successful direct kills,
counting each process incarnation once across execution stages. Known subtotals
remain visible when a complete forecast is unavailable. Each accepted apply run
contributes its measured change once, even when it contains several actions.
These comparisons describe run-level associations; other workloads can affect
the observed host, process-census and filesystem changes.
Observed-to-predicted ratios and prediction-relative absolute error percentages
require a positive prediction; missing or zero forecasts cannot produce a ratio.
A negative observed recovery remains a deterioration rather than being clipped
to zero. Missing measurements remain unknown, and host file-handle counts remain
separate from process descriptor censuses. Requested ports have separate
before/after occupancy rows: an already free port is not a new release, and a
partial census cannot establish absence. Port transitions have no invented
numerical forecast or per-action release attribution.

Memory-cap rows retain the separately observed local high/OOM events, charged
memory and PSI effects. An engaged `memory.high` cap can increase local stalls;
that evidence does not establish improved host pressure. The command reads
saved evidence without executing actions, changing controls, recording new
verification outcomes or training the planner. Its summaries describe observed
associations and forecast accuracy, with no causal efficacy or calibrated
confidence guarantee.

---

## Telemetry and Data Governance

All data stays local. Nothing is sent anywhere.

| Data | Purpose | Retention |
|------|---------|-----------|
| Process metadata | Classification input | Session lifetime |
| Evidence samples | Audit trail | Configurable (default: 7 days) |
| Kill/spare decisions | Learning | Indefinite (user-controlled) |
| Provenance graphs | Blast-radius estimation | Session lifetime |
| Session directories | Reproducibility | 7 days (`PROCESS_TRIAGE_RETENTION`), cleaned automatically; executing sessions are kept |

### Redaction

Bundles and reports are redacted with one of three profiles: `minimal`, `safe` (default for sharing), `forensic` (full detail, local only).

See [docs/PROVENANCE_PRIVACY_MODEL.md](docs/PROVENANCE_PRIVACY_MODEL.md) and [docs/PROVENANCE_CONTROLS_AND_ROLLOUT.md](docs/PROVENANCE_CONTROLS_AND_ROLLOUT.md).

---

## Session Bundles and Reports

### Encrypted Session Bundles (`.ptb`)

```bash
# Export a session
pt bundle create --session <id> --profile safe --output session.ptb

# With encryption (ChaCha20-Poly1305 + PBKDF2)
pt bundle create --session <id> --encrypt --passphrase "correct horse battery staple"
```

### HTML Reports

```bash
pt report --session <id> --output report.html
pt report --session <id> --output report.html --include-ledger --embed-assets

# Generate a report directly from a portable bundle, without a local session
pt report --bundle session.ptb --output report.html --embed-assets

# For encrypted bundles, set PT_BUNDLE_PASSPHRASE or supply --passphrase
pt agent report --bundle encrypted.ptb --passphrase "correct horse battery staple" --out report.html

# The same bundle supports structured prose and Slack-ready summaries
pt agent report --bundle session.ptb --report-format prose --format json
```

Encrypted reports use the same checksum verification and redaction profiles as
plain bundles. An incorrect or missing passphrase fails before writing the report.

Bundles from `pt agent snapshot` can also produce reports. Safe and forensic
exports retain the recorded census, per-process scores, recommendations, and
available evidence ledgers. The report joins each inference to its inventory
record by PID and process birth identity. Minimal exports retain aggregate counts.

---

## Fleet Mode

`pt` can plan across several hosts over SSH and apply the approved targets through each host's existing safety checks. Each host needs a `pt-core` version that supports the host and plan binding flags, and must retain its saved session between planning and application:

```bash
# Preview SSH aliases locally; reads ~/.ssh/config without connecting
pt-core agent fleet inventory --host-filter 'dev-*,worker-*,!worker-retired'

# Inspect current pressure and workload attribution without creating action plans
pt-core --format json agent fleet health --hosts host-a,host-b,host-c --parallel 4

# Collect host hygiene findings and suggested fixes without executing them
pt-core --format json agent fleet doctor --inventory hosts.toml

# Use the same explicit SSH config for discovery, planning, and saved apply
pt-core agent fleet plan --ssh-config ~/.ssh/config \
  --host-filter 'dev-*,worker-*,!worker-retired' --parallel 10

# Plan across hosts (inventory: TOML, YAML or JSON by extension)
pt-core agent fleet plan --inventory hosts.toml --parallel 10

# Or list hosts directly; kills pooled across hosts within an expected FDR of 5%
pt-core agent fleet plan --hosts host-a,host-b,host-c --max-fdr 0.05

# Ask each host to free the same port using its own policy and live evidence
pt-core agent fleet plan --hosts host-a,host-b --goal 'free port 8080' \
  --min-age 3600 --min-posterior 0.9 --window-ms 1000 --max-candidates 50

# Inspect the saved selection locally; this starts no SSH command
pt-core agent fleet apply --session pt-YYYYMMDD-HHMMSS-xxxx

# Explicitly confirm execution, one host at a time, at most one kill per host
pt-core agent fleet apply --session pt-YYYYMMDD-HHMMSS-xxxx \
  --confirm --parallel 1 --max-kills-per-host 1

# Confirmation plus dry-run still produces only a local preview
pt-core --dry-run agent fleet apply --session pt-YYYYMMDD-HHMMSS-xxxx --confirm
```

`fleet inventory` previews exactly the host selection that `fleet plan` uses. Both accept `--hosts`, `--inventory`, `--discovery-config`, or `--ssh-config` as mutually exclusive sources, plus case-sensitive `--host-filter` patterns (`*`, `?`, and `!` exclusions). The preview defaults to `~/.ssh/config`; planning requires an explicit source. Inventory entries marked `excluded` are never contacted, even if another record names the same alias. Selected non-SSH access methods are rejected instead of being sent through SSH.

`fleet health` and `fleet doctor` use the same host selection and default to `~/.ssh/config` when no source is supplied. Health requests a compact observational snapshot, including system pressure and responsible-unit attribution. Doctor retains each host's findings, evidence, and suggested commands as report data. Neither command applies a remedy or approves a kill set. Snapshot collection may save its ordinary observation session on the remote host. If a remote census or snapshot write fails, fleet health keeps independently measured pressure, includes the remote diagnostics, and counts the host in `summary.partial`. An incomplete census cannot certify a quiet host. A fleet with partial snapshots exits with code 3 and continues inspecting reachable hosts.

Inspections use four concurrent SSH slots by default (`--parallel 1..32`), a 60-second per-host command deadline (`--timeout`), and a separate 10-second connection deadline (`--connect-timeout`). A finished host immediately frees its slot. Three consecutive failed inspections stop new connections by default; `--max-consecutive-failures 0` disables that limit. Already-running inspections are retained, skipped hosts remain in the result, and no host is retried automatically. Doctor's exit code 1 means findings that need attention when its report agrees; it is not treated as an SSH failure. Missing, malformed, timed-out, or truncated observations remain explicitly unavailable. Results put critical and warning hosts first and report coverage and remote version differences; a quiet partial health snapshot or static doctor audit does not establish complete host health.

Fleet planning also compares the host identities returned by the remote planners. If multiple endpoints report the same identity, it excludes all of those aliases from pooled counts and action selection, returns partial coverage, and retains the plans from distinct hosts. Select one alias for each machine and replan before applying.

SSH discovery enumerates concrete `Host` aliases and reads bounded `Include` files; wildcard-only `Host` rules do not create destinations. It never runs `Match exec` or another command during discovery. Conditional includes that cannot be resolved safely are reported as errors. Connections use each original alias with `ssh -F` and the selected config, leaving `HostName`, `User`, `Port`, `ProxyJump`, and credentials to OpenSSH. The absolute config path is retained in the fleet session for apply. Any SSH option tags shown in the inventory are informational observations; conditional SSH settings remain OpenSSH's responsibility.

Fleet planning forwards explicit `--goal`, `--min-age`, `--min-posterior`, `--window-ms`, and `--max-candidates` values to each remote planner. Omitted controls keep that host's defaults. A goal applies independently to every selected host: `free 1GB RAM` requests 1 GiB per host, and a disk path is interpreted on each remote filesystem. The requested controls are validated before connecting and must be acknowledged in the host's saved plan. Hosts that reject, ignore, or cannot report an explicit control fail visibly. `--host-profile` is rejected because it cannot select remote priors; configure each host's priors before planning.

A remote planner can return a valid partial plan (exit 3) when it could not score every process. Fleet planning retains that host’s census, scored candidates, pressure readings, and exact skipped decisions. The fleet plan returns partial status and reports the number of partial hosts. With `--continue-on-error`, it continues to the remaining hosts. Without that flag, it stops starting new scans after a partial result. Saved fleet status and reports expose coverage per host. Hosts with known missing decisions or unavailable plans have unknown risk and are excluded from cross-host outlier comparisons. Older plans are labeled `unreported`.

To verify a subset after a disconnect, run `pt-core agent fleet verify --session "$FLEET_SESSION" --hosts worker-a,worker-b`. Use exact SSH endpoint names from the saved session. The coordinator revalidates the full retained approval and its cross-host dependencies, then queries only the named hosts. The saved verification report lists excluded hosts; its completion status covers the selected hosts.

Goal plans keep independent recommendations visible, but fleet approval includes only the goal-selected direct kills present in that host's executable plan. Unselected kills remain in the retained remote document and cannot expand the approved fleet target set. Pressure-relief goals can also select a reversible remedy. Fleet apply revalidates that selection against the retained host evidence and can dispatch the exact approved remedy.

Each host runs its own `pt-core agent plan`, evaluating protection, cgroup placement and the posterior on that host. Fleet planning requires every direct kill target's recorded `P(useful or useful_bad)` to fit `--max-fdr`. A safer host cannot subsidize a riskier target, so the mean recorded risk stays within the ceiling for any subset left after failed, skipped, or unknown remote actions. The saved fleet session retains complete remote plans, their real session and host identities, the approved process identities and a SHA-256 digest of each plan. Apply recomputes the selection and independently checks the executable actions' normalized class posteriors against the fleet ceiling, even when a remote policy disabled its local FDR gate. Candidate and action evidence must agree. Changed evidence, duplicate host identities, or older selections that no longer meet these checks require a new fleet plan.

Fleet plan, status, and report also show system pressure for each host, independently of its process candidates. The coordinator validates the remote pressure readings and recomputes CPU, memory, I/O, swap occupancy, file-handle, zombie, and D-state diagnoses using the shared classifier. Hosts with missing or malformed sensors retain partial coverage; a quiet partial snapshot is **unknown**, not healthy. The fleet summary counts healthy, warning, critical, and unknown hosts, with separate partial/unavailable counts. Old remote versions and failed SSH connections remain visible as unknown. These observations do not change the pooled kill approval, and one snapshot does not establish swap throughput or new OOM kills.

**Apply defaults to a local preview.** `--confirm` enables execution; global `--dry-run` and `--shadow` still prevent dispatch. The default execution limits are one host at a time and one approved kill per host. `--parallel` accepts 1–32, and `--timeout` bounds each SSH command. Set `--max-total-kills N` to cap the complete selection across all hosts for this invocation. A limit of zero allows reversible pressure remedies while refusing any selected kill or restart. The coordinator counts the full approved selection even on a retry. All retained requests and caps are checked before the first dispatch. Missing or invalid host evidence, or a host exceeding `--max-kills-per-host`, blocks the entire fleet and requires review of the approved operation. `--continue-on-error` does not override these local refusals. Increase a cap explicitly after reviewing the selection. Remote connections require the SSH host key already enrolled during planning.

Confirmed apply passes only exact approved `pid:start_id` targets, with their retained host identity and plan digest, to remote `agent apply --yes --resume --abort-on-unknown`. The remote command checks the current host and saved document before resume or no-action shortcuts, then uses its usual live identity, tree, policy and robot constraints. The remote policy must enable robot execution. Only direct kill sequences and their preceding pause actions are eligible; routed zombie or D-state actions require separate local review. An independent recommendation excluded by fleet pooling is never added back during application.

Before any dispatch, a durable `fleet-apply-<attempt>.jsonl` receipt records the exact intended requests. The coordinator syncs a batch admission record before opening SSH and journals each host’s response as soon as it arrives. After interruption, `agent fleet status` shows hosts in later, unadmitted batches as `not_started`. An admitted host without a result stays `unknown`. These states describe the journal at the time of the read. A running coordinator can still admit later batches. Older journals lack admission records, so their missing results stay `unknown` as well. Per-host responses distinguish applied, blocked, partial, unknown and not-started outcomes, with confirmed action and signal counts. A timeout, lost connection or incomplete response means **unknown remote completion**; stopping the local SSH client does not prove that remote work stopped. Later batches stop on remote failure unless `--continue-on-error` is supplied; receipt-write failure always stops later batches. No command is retried automatically. Inspect the saved remote session and local receipt before deliberately retrying an unknown result. The JSON intent and result describe the per-target risk check as `subset_safe_bayes_expected_fdr`. Its ceiling applies to the mean **recorded model risk** of any execution subset; it does not establish calibration, a frequentist guarantee, observed false-discovery rates, or which unknown remote actions completed.


After an interrupted connection, collect fresh evidence without dispatching an
action:

```bash
pt-core --format json agent fleet verify --session pt-YYYYMMDD-HHMMSS-xxxx \
  --parallel 4 --timeout 120 --wait 10 --check-respawn
```

Fleet verification revalidates the retained approval and runs only the remote
`agent verify` observer. Each host must acknowledge the original machine, session
and complete plan digest while holding its execution lock. Approved actions are
reported individually as `verified`, `unverified` or `missing_execution_evidence`.
A successful response with no recorded actions does not verify an approved
target. Changed plans, mismatched identities, truncated responses, SSH failures
and incompatible remote versions remain unavailable; other hosts are still
checked. The command returns exit 3 if any approved host is incomplete or
unavailable, and exit 0 when all approved actions are verified (or no actions
were approved). The remote binary must support the verification binding flags
and `--observe-only`. SSH uses the previously observed host key.

Local and fleet verification require a successful kill receipt's target birth
to match the boot of the final process census. A reboot or unavailable boot
identity returns exit 3 with `kill_observation_scope_unavailable`. The session
keeps its earlier report and respawn history. On Linux, kill receipts also
record the PID namespace used for execution. Verification checks that namespace
and asks the kernel whether each PID missing from the census still exists.
Linux receipts predating the namespace field remain readable as execution
history and return incomplete for fresh kill verification.

The remote observer takes the usual execution lock and returns its findings to
the coordinator. The host keeps its existing verification report, session state,
respawn history and inbox. Use `pt agent verify --session <id> --observe-only`
to inspect a local session the same way.

Each run saves a separate `fleet-verify-<id>.json` observation. Historical apply
receipts remain unchanged: a fresh verified postcondition does not determine
which coordinator attempt completed an action. Missing evidence or an
interrupted remote execution does not establish permission to retry. Verification
never applies, resumes or undoes a remedy, and does not aggregate host-wide
resource changes as relief caused by the selected actions.

### Observed SSH dependencies

```bash
pt-core --format json agent fleet plan --hosts dev,worker \
  --cross-host-dependencies

```

This opt-in mode captures established SSH endpoints on every selected host before
protection, age and candidate filters. Both ends need an upgraded `pt-core`.
The coordinator pairs exactly reversed client/server endpoints from distinct
recorded host identities, with observation timestamps no more than 120 seconds
apart. Shared descriptors in privilege-separated sshd processes are retained as
multiple owners of the same connection.

A matched pair protects its SSH owners and their recorded census descendants
from fleet interventions. The coordinator downgrades affected advice before
pooling kill decisions, then withholds every action stage for those exact process
incarnations, including reversible pressure remedies. Confirmed fleet apply
recomputes this restriction from the retained remote documents and checks the
saved target selection. A cached report cannot expand execution authority.
Planning output names both hosts and owner PIDs; JSON and saved fleet status also
retain the protected process identities and observation coverage.

Linux capture is restricted to the planning process's pinned network namespace.
It checks the executable and process birth identity, excludes listening sshd
daemons, and bounds process, socket and descendant visits. Other namespaces,
unsupported platforms, unavailable observations and collection limits are
reported. The collector stops admitting processes after its two-second budget;
an individual procfs observation still uses the existing bounded descriptor and
table reads. The same evidence can be captured locally with
`agent plan --capture-ssh-dependencies` using full output.

These are historical positive observations, not a synchronized distributed
snapshot. Missing, stale, ambiguous, unroutable or unobserved peers remain
unknown and never increase kill confidence. Protection can withhold an action;
it does not establish that other cross-host interventions are jointly safe.
General service dependency coordination and Chandy-Lamport consistent cuts
remain library-only. Safe exports hash endpoint evidence and are not executable
fleet plans.

---

## GPU and Container Awareness

### Retaining Partial Deep Evidence

On Linux and macOS, `pt-core deep-scan --budget 5 --allow-partial --pids 1234,5678`
retains completed process records if collection reaches its deadline. A timeout
still returns exit code **22**. Without `--allow-partial`, the existing command
requires a complete scan and publishes no partial result on timeout.

The partial mode requires `--budget` or the global `--timeout`; the shorter
supplied duration wins. A zero budget returns an empty, explicitly incomplete
result without starting probes. JSON, JSONL, and TOON include
`deep_scan.metadata.collection`, reporting completion, timeout, requested and
processed counts, and remaining processes. An unknown inventory stays `null`.
Linux additionally reports the last stage and GPU enrichment coverage: all
basic process records may be present while GPU enrichment is still incomplete,
so check `complete` as well as the counts. Inaccessible or vanished processes
are separately counted skips.

The streaming library runs collection in an owned helper process and cancels its
process group at the deadline, including vendor subprocesses. Linux can defer
termination of a task in uninterruptible kernel I/O; the caller does not wait
for that task to be reaped. Process startup and output delivery remain subject
to operating-system scheduling and caller backpressure.

On macOS, the command collects native process identities, open files and TCP/UDP
sockets from `lsof`, and a shared `launchctl` service snapshot. Native birth and
owner checks bracket each process's probes; evidence is discarded if its
identity changes. `lsof_complete: false` and the record's `unavailable` reasons
mean file and socket evidence is unknown, even when the lists are empty.
`launchd_domain_observed` covers only the collector's bootstrap domain; no
matching service does not establish absence of supervision in another domain.
Collection completion means every inventoried process has an outcome, including
reported skips; it does not make unavailable optional probes complete. A
malformed process inventory fails before claiming census coverage. The CLI
does not collect process environment variables.

### GPU Process Detection

`pt deep` and selected deep probes in agent plans and the TUI collect GPU observations on Linux. One vendor snapshot serves the entire deep scan. The vendor collector has a 10-second deadline and a maximum query timeout of 3 seconds; an outer planning or deep-scan budget can end collection sooner and preserves explicit missing or unfinished GPU evidence. A driver query that remains stuck after termination cannot block the scan: its result stays unknown, and subsequent scans skip new vendor probes while that worker is pending. The collector tries `nvidia-smi` (CUDA), then `rocm-smi` (AMD ROCm) if the NVIDIA inventory is unavailable. The result describes the selected vendor's visible inventory; it is not a complete census of a mixed-vendor host.

| Field Collected | NVIDIA | AMD |
|----------------|:------:|:---:|
| Device name, UUID, index | Yes | Yes |
| Total/used VRAM (MiB) | Yes | Yes |
| Device-wide GPU utilization % | Yes | Yes |
| Temperature | Yes | Yes |
| Driver-reported compute-process memory | Yes | Yes |
| Driver version | Yes | Yes |

Structured deep output includes `deep_scan.gpu`; plans include `gpu_snapshot`. Both retain device and process-query coverage separately, observation time, source and warnings. Missing tools, timeouts, unsupported output and permission failures remain **unknown**, including `has_gpu: null` when the inventory could not be collected. Missing memory is never summed as zero, and an unresolved GPU UUID is never assigned to device zero. ROCm's aggregate process memory remains unassigned to an individual device.

Driver-reported PIDs can belong to the host namespace even when `pt` runs inside a container. They therefore remain explicitly unverified in the vendor snapshot. Per-candidate `gpu` evidence instead records GPU character-device handles from `/proc`, pins each handle with `O_PATH` without initializing the device, and revalidates process identity after collection. Per-process utilization and allocation remain `null` when this evidence cannot establish them. Neither an empty compute-process list nor an absent device handle establishes that a process is idle.

`blast_radius.gpu` reports observed device co-holders among identity-verified deep-scan candidates. It has partial coverage: control interfaces do not stand in for individual GPUs, and sharing a GPU alone does not prove application dependency or harm. These GPU observations do not change Bayesian scores, action selection, or trajectory predictions; new scoring terms still require the held-out ablation evidence specified in the plan.

### Container and Kubernetes Detection

`pt` automatically detects containerized processes through three mechanisms (in priority order):

1. **Cgroup path patterns**: Parses `/proc/[pid]/cgroup` for Docker (`/docker/<64hex>`), Podman (`libpod-<id>`), containerd, LXC, and CRI-O patterns
2. **Marker files**: Checks for `/.dockerenv` (Docker) and `/.containerenv` (Podman)
3. **Environment variables**: Reads `KUBERNETES_SERVICE_HOST`, `POD_NAME`, `POD_NAMESPACE`, `POD_UID` for Kubernetes metadata

For Kubernetes pods, `pt` extracts the QoS class (Guaranteed / Burstable / BestEffort), pod name, namespace, and container name. Processes whose cgroup places them in a container are protected (killing them is futile or harmful when an orchestrator restarts them); stop the container instead.

---

## Daemon Mode (Background Monitoring)

`pt` can run as a persistent background monitor that watches system health and triggers triage when conditions deteriorate:

```bash
pt-core daemon start              # Start background monitor
pt-core daemon status             # Check daemon state
pt-core daemon stop               # Stop monitor
```

`daemon stop` and `shadow stop` report success only after observing the recorded process exit. `--timeout` bounds this wait (five seconds by default); a delivered SIGTERM without confirmed exit returns a failure and preserves the tracking record. JSON distinguishes `signaled`, `stopped`, and `running`. On Linux, stop requires a saved boot, birth and owner identity plus kernel pidfd support, and uses the same pinned descriptor for signaling and exit observation. Missing identity and older birth-only Linux records cannot authorize a signal. macOS retains native birth checks around its signal and exit observations.

`daemon.json` is optional at startup; an absent file selects built-in defaults. An existing unreadable, malformed, or incomplete native configuration prevents startup. The native and older file formats both honor top-level `enabled: false`; controls from the two formats cannot be mixed. `--dry-run` continues to disable automatic mitigation in either format.

SIGHUP applies a valid replacement configuration. An unreadable, invalid, or removed file records `config_reload_rejected` and leaves the active policy and its collection cadence intact. An explicit empty object resets settings to defaults; an explicit `enabled: false` stops the daemon through its normal state-save and cleanup path. `daemon status` keeps saved incident evidence visible when the configuration is invalid, reports `config_error`, and leaves the computed next interval unavailable.

### How It Works

The daemon polls every 60 seconds by default, increasing to 30 seconds under a memory warning and 15 seconds in a memory emergency. It evaluates these trigger conditions:

| Trigger | Default Threshold | Sustained Window |
|---------|------------------|------------------|
| CPU pressure | PSI ≥ 10% warning / ≥ 30% critical | 3 consecutive observed ticks |
| I/O pressure | PSI ≥ 5% warning / ≥ 15% critical | 3 consecutive observed ticks |
| Memory exhaustion / cache pressure | PSI ≥ 5% / ≥ 20%, classified using observed available RAM | 3 consecutive observed ticks |
| Swap thrashing | ≥ 1,000 / ≥ 10,000 pages moved per second | 3 consecutive observed counter intervals |
| Swap or file-handle exhaustion | ≥ 80% / ≥ 95% of observed capacity | 3 consecutive observed ticks |
| Disk exhaustion on a supported writable filesystem | ≤ 10% available warning / ≤ 5% critical | 3 consecutive observed ticks |
| Kernel OOM incident | Positive observed OOM-counter increment | One valid counter interval |
| Load average per observed online CPU (fallback without usable CPU PSI) | > 2.0 | 3 consecutive observed ticks |
| Orphan count | > 20 | 3 consecutive ticks |
| Memory utilization | > 85% used | 3 consecutive ticks |
| Graded memory / PSI pressure | ≥ 80% used or memory PSI ≥ 20%; emergency at ≥ 95% used or PSI ≥ 60% | 2 consecutive observed readings |

When a trigger fires, the daemon requests the normal pressure-conditioned `agent plan` and posts the result to the inbox (`pt-core agent inbox`) and as a desktop notification. Pressure, sustained-load, and graded-memory triggers request `--goal relieve` in both quick and deep planning, limiting executable suggestions to the next eligible remediation tier. An orphan-only trigger retains ordinary triage planning. Simultaneous pressure diagnoses share one planning request. Every request still respects the global action lock and the escalation cooldown (300 seconds by default). Deferred or failed pressure requests remain pending; a pressure episode is acknowledged only after its review request is stored and readable. Execution remains disabled by default; the explicit automatic memory-cap policy below enables one bounded remedy.

Pressure diagnoses retain their kind and severity in the inbox, including when no safe action candidates exist. A delivered warning can escalate to critical once; a deferred critical upgrade is sent only while fresh evidence still supports it. Three consecutive observed recovery readings end an episode. Missing sensors and daemon restarts interrupt confirmation and recovery streaks without declaring recovery. OOM counter increments remain known incidents until delivery, even if the next sensor read fails. Counter resets never become new OOM incidents or evidence of swap recovery.

Confirmed critical pressure also opens a durable incident session before the planner runs. Its `incident.json` retains up to 12 preceding pressure observations, 24 recent observations during the episode, and 8 planner outcomes, including cooldown, lock contention, overhead-budget deferrals and failures. Simultaneous diagnoses share an incident. A completed review plan is linked by session ID and the canonical SHA-256 of its accepted document; this records planning, not action execution. Review and lock-contention inbox items include `incident_session_id` when that evidence has been saved.

Inspect the saved incident through the existing session commands, even when planning was deferred and there is no plan:

```bash
pt agent sessions --session <incident-id>
pt --format json agent sessions --session <incident-id> --detail
pt bundle create --session <incident-id> --output incident.ptb
```

The session view includes an `incident` summary by default; `--detail` also includes `incident_detail` with the retained pressure readings and planner attempts. Incident sessions do not advertise action resumption. Safe and forensic bundles include `incident.json` using the selected profile's normal JSON redaction; the minimal profile remains summary-only. Missing, redirected, malformed, oversized, or mismatched incident evidence fails inspection/export explicitly instead of producing an apparently complete record.

The daemon writes a bounded checkpoint before invoking the planner, so even its first incident survives a crash before the ordinary daemon-state save. Restarts restore that episode without scanning session history; missing sensors and restart gaps cannot establish recovery. `daemon status` exposes `active_incident`, `last_incident`, `incident_storage_error`, and `discarded_incident_archives`. Active incidents remain protected from retention until observed recovery marks them complete. Each incident is capped at 256 KiB, and at most two completed archives await a storage retry; omitted samples, attempts, and dropped retries are counted. Persistent disk failures can leave an earlier active archive conservatively preserved for manual review. This capture path does not enable automatic mitigation.

The native `triggers.pressure_regimes` configuration controls `enabled`, `minimum_severity` (`warn` by default), `exit_after_ticks` (default `3`), and `thresholds` using the pressure classifier's warn/critical bands. `triggers.sustained_ticks` controls episode entry. CPU/I/O rates use live monotonic sampling intervals when valid counters are available; serialized ticks cannot manufacture a live interval. `daemon status` includes the confirmed episodes, pending diagnoses, latest assessment and unavailable-evidence reason. Swap paradox diagnosis is also supported; process-census-only diagnoses are not inferred from missing census data.

### Disk Capacity Monitoring

On Linux, daemon ticks and `agent watch` sample available bytes on supported
writable local persistent mounts without walking process descriptors. The sensor
uses the existing pinned mount and namespace checks, at most 128 mounts, and a
100 ms elapsed-work budget; an individual kernel call cannot be preempted.
Unsupported, unreadable, changed, or omitted mounts remain unavailable. The
threshold uses space available to the caller, including reserved-block accounting,
and does not infer inode exhaustion from byte capacity.

Each mount has its own confirmation, recovery, and delivery state. The daemon
requests a separate `free-disk <bytes>B on "<mount-path>"` plan for the observed
deficit needed to cross the warning boundary. It verifies the original mount
binding around quick and deep planning. Existing pressure and memory-forecast
requests take precedence; other disk requests remain pending, and only a
successfully published review acknowledges the selected mount. Missing readings
and restart gaps retain the episode while requiring fresh confirmation.

The native `triggers.disk_pressure` settings are `enabled` (default `true`),
`warn_available_percent` (default `10`), and `crit_available_percent` (default
`5`), with `0 < critical < warning < 100`. Entry uses
`triggers.sustained_ticks`; recovery uses
`triggers.pressure_regimes.exit_after_ticks`. `daemon status` exposes the last
`disk_pressure` report. Continuous `agent watch` emits `disk_pressure` events
after two matching observations and three healthy recovery observations; `--once`
labels its result as a single observation. Events include current review goals
and unavailable coverage, and use the existing bounded notification hooks.

These observations request the existing disk-recovery planning flow. Candidate
eligibility, complete ownership evidence, policy checks, and explicit execution
authorization still apply; monitoring does not truncate files or automatically
terminate a process.

Without usable CPU PSI, the load fallback uses load and CPU count observed in the same pressure reading. A load of 10 exceeds its default threshold on a 2-CPU machine but stays below it on a 64-CPU machine. With CPU PSI, high load alongside quiet CPU and high I/O pressure is diagnosed as I/O pressure. Missing or invalid load/capacity readings interrupt the sustained window and record an unavailable-evidence reason; they never substitute one CPU or a zero load. Load notifications include the observed CPU count and effective threshold.

In native `daemon.json` configuration, `triggers.load_per_cpu_threshold` sets the ratio (default `2.0`). An explicitly configured `triggers.load_threshold` keeps its existing **absolute** meaning and takes precedence; omit it or set it to `null` to use the ratio. The older `triggers.sustained_load.threshold_multiplier` setting also uses the observed CPU count on each tick.

Desktop notification clients and `notifications.notify_cmd` hooks have a two-second deadline and a 16 KiB cap on each output stream. All notification commands in a tick share a five-second execution budget, so an unavailable desktop bus or stalled hook cannot suspend monitoring or automatic thaw recovery. Command completion and delivery failures appear in `daemon status`'s recent events; a zero exit status confirms command completion, not display or human receipt. The durable inbox remains available when an external notification fails.

Hook arguments are passed literally, with notification metadata in `PT_NOTIFY_LEVEL`, `PT_NOTIFY_SEVERITY`, `PT_NOTIFY_TITLE`, `PT_NOTIFY_BODY`, `PT_NOTIFY_DEDUPE_KEY`, and, when present, `PT_NOTIFY_SESSION_ID`. Hooks inherit `PATH`, home/user and XDG configuration locations, and desktop bus/display variables; unrelated environment values are not forwarded. A hook requiring additional settings can load them from its own configuration. Notification text stays outside shell or AppleScript source, and hook output is never stored in the status history.

### Opt-in Automatic Memory and CPU Caps (Linux)

The daemon can execute an ordinary plan's reversible recommendation when fresh
observations confirm sustained critical pressure:

- `cap_memory` handles **memory exhaustion or memory full stalls** by lowering
  `memory.high`. It requires the same Linux 6.16+ nonblocking controller support
  as manual memory caps. The cap may induce reclaim or throttling; it does not
  guarantee that a particular amount of RAM is freed.
- `throttle` handles **CPU contention confirmed by native CPU PSI** by lowering
  `cpu.max` to 25,000 microseconds per 100,000-microsecond period (one quarter of
  one CPU). It requires a strict reduction from the existing quota. Load alone
  cannot authorize it, and a bandwidth limit does not guarantee a particular
  reduction in host pressure.

Both controls require an existing exclusive delegated cgroup-v2 leaf; automatic
execution does not create a cgroup or move processes. Shared groups, supervised
or protected workloads, agents, retained terminal descriptors, file locks, and
incomplete live safety evidence prevent automatic execution.

Both daemon and action policy must explicitly permit automation. A minimal
memory-only `daemon.json` using the supported compact file format is:

```json
{
  "auto_mitigate": {
    "enabled": true,
    "allowed_actions": ["cap_memory"]
  }
}
```

For an existing native `daemon.json`, set
`escalation.allow_auto_mitigation: true` in that complete document instead; do not
mix native and compact fields. Native pressure-regime monitoring must remain
enabled with valid thresholds.

Merge the following fields into a complete `policy.json`, preserving its existing
guardrails and loss matrix. The loss matrix must provide `cap_memory` costs; the
built-in Rust default policy includes them. Robot mode, built-in protection, and
a positive pressure-loss model are required, and the ordinary planner must still
recommend the cap after its normal gates:

```json
{
  "guardrails": { "builtin_protection": true },
  "robot_mode": { "enabled": true },
  "load_aware": {
    "enabled": true,
    "pressure": { "kappa": 1.0, "cap_memory_relief": 0.1 }
  },
  "pressure": {
    "auto_mitigation": {
      "enabled": true,
      "allowed_actions": ["cap_memory"],
      "max_units_per_hour": 2,
      "max_active": 1,
      "max_affected_memory_bytes": 1073741824,
      "max_affected_memory_fraction": 0.1,
      "sustained_crit_ticks": 3,
      "exit_ticks": 3
    }
  }
}
```

The shown weights and budgets are conservative and can leave the daemon in
observation-only operation: a cap must win the ordinary expected-loss comparison
while fitting the affected-memory budget. Inspect
`pt-core --format json agent plan --goal relieve` and its candidates'
`pressure_decision` before enabling automation. Increasing `load_aware.pressure.kappa`
increases the cost assigned to pressure; for example, `10.0` gives that modeled
cost ten times the default weight. This can favor a reversible remedy for a
smaller contributor, but the tradeoff depends on the posterior, loss matrix,
measured contribution and competing actions. It does not guarantee a cap will be
selected, and the byte/fraction limits and live safety gates still apply.

To enable CPU throttling, explicitly include `"throttle"` in the compact daemon
configuration's `auto_mitigate.allowed_actions` and in the action policy's
`pressure.auto_mitigation.allowed_actions`. An existing `"cap_memory"` permission
does not authorize it. For both controls, use `["cap_memory", "throttle"]` in both
lists. The action policy also needs `throttle` loss-matrix costs and a positive
`load_aware.pressure.throttle_cpu_relief`; the built-in defaults provide both.
Every live reload checks that the compact daemon list contains all automatic
actions allowed by the current action policy. A broader action policy is a
configuration error; changing that policy cannot expand a memory-only daemon
permission. Enabled compact lists must be nonempty and contain no duplicates.
For CPU-only automation, merge these fields into the complete policy alongside
the robot-mode and protection settings above:

```json
{
  "load_aware": {
    "enabled": true,
    "pressure": { "kappa": 1.0, "throttle_cpu_relief": 0.5 }
  },
  "pressure": {
    "auto_mitigation": {
      "enabled": true,
      "allowed_actions": ["throttle"],
      "max_affected_cpu_cores": 1.0,
      "max_affected_cpu_fraction": 0.1
    }
  }
}
```

These memory and CPU budgets are the defaults. Memory admission charges the
target's **entire observed cgroup usage**, enforcing both the byte and host-memory
fraction limits. CPU admission charges the scope's **entire permitted capacity
before throttling**, bounded by the observed online host CPU count. It enforces
both the core and host-capacity fraction limits across outstanding CPU
reservations. An unlimited prior quota charges the whole host, so the default
10% fraction intentionally prevents its automatic admission. Permitting such a
scope requires an explicit fraction of `1.0` and a core budget at least as large
as the host CPU count. Recent CPU use and the size of the proposed quota reduction
do not reduce that charge.

A durable reservation records the charge, exact process and cgroup identities,
plan digests, and incident before execution. CPU reservations also bind the
previous and proposed quota and period; changed controller values invalidate the
admission. Restoring a cap does not refund its hourly admission. Uncertain
execution continues to occupy active capacity; missing or corrupt admission
history inhibits further actions. The complete action policy and the pressure
thresholds used for admission must remain unchanged; a policy change requires a
fresh plan. Each reservation authorizes one direct `cap_memory` or `throttle`
action. Other remedies and multi-stage action sets cannot use this authorization.

Three consecutive fresh critical observations are required by default, in addition
to the normal incident and planning gates. Missing readings, restart gaps and
changed settings break the confirmation streak. Observed recovery requires
`exit_ticks` consecutive healthy readings for the admitted pressure cause.
Memory recovery does not release a CPU-contention reservation, and CPU recovery
does not release a memory-pressure reservation. Recovery, a valid automation
disable, pause, or graceful daemon shutdown requests conditional restoration
through the original action receipt. The same process,
cgroup and controller ownership checks apply to undo; a changed control or
unreadable receipt stays pending for review. A fork that adds another member to
the controlled group, target exit, or cgroup migration prevents automatic
restoration because the original exclusive scope can no longer be established.

```bash
pt-core --format json daemon status       # Permissions, reservations, errors, undo commands
pt-core daemon pause-mitigation           # Persist inhibition and request owned-cap restoration
pt-core daemon resume-mitigation          # Remove inhibition; both policy opt-ins still apply
pt-core agent undo --session <plan-id> --action-id <action-id>  # Inspect the exact receipt
pt-core agent undo --session <plan-id> --action-id <action-id> --confirm
```

`daemon status` exposes `auto_mitigation`; incident summaries retain
`mitigation_admissions` linking to those reservations. Each applied cap also has
the existing fixed **30-minute recovery lease**. After expiry, the daemon or a
later mutating invocation attempts bounded, conditional restoration; this is a
recovery opportunity, not a kernel timer or a guarantee of immediate undo.
`pt-core agent recover` inspects these leases, and `--confirm` attempts due
recovery. Retry backoff and exhausted attempts remain visible. Dry-run and shadow
execution never apply a new automatic cap; pause/resume commands are previews in
those modes.

### Self-Limiting

The daemon enforces overhead budgets on itself:

- **CPU cap**: 2.0% by default (configurable)
- **RSS cap**: 64MB by default (configurable)
- **Event audit ring**: Circular buffer of 100 recent events for debugging

If the daemon itself exceeds its budget, it skips plan generation and doubles its polling interval, up to 300 seconds by default. After three consecutive observed ticks within budget, it halves the delay; further healthy sequences restore normal polling. Missing overhead readings interrupt recovery, and restarting preserves the delay while requiring fresh recovery observations. An active overhead delay takes precedence over the faster memory-pressure cadence. Cheap pressure observations continue, so missing a plan cycle does not erase an ongoing pressure episode.

Configure `overhead_backoff.max_interval_secs` and `overhead_backoff.healthy_ticks_before_recovery` in `daemon.json`. A configured base interval longer than the cap remains the minimum. `daemon status` reports the effective next interval and recovery progress; delay transitions appear in the event audit ring.

---

## Process Signature Database

`pt` ships with a built-in database of known process signatures: command patterns that indicate specific process types (test runners, dev servers, build tools, agents).

```bash
pt-core signature list              # Show all signatures
pt-core signature add herdr-server \
  --category terminal \
  --pattern '^herdr$' \
  --arg-pattern '^server$' \
  --prior useful                    # "this is normal": matching processes score as useful
pt-core signature add stuck-jest \
  --category other \
  --pattern jest \
  --arg-pattern=--runInBand \
  --prior abandoned                 # "usually left behind"
pt-core signature test herdr --cmdline 'herdr server'   # Which signature matches?

pt-core signature export sigs.json  # Export for sharing
pt-core signature import sigs.json  # Import from file
```

Categories: `agent`, `ide`, `ci`, `orchestrator`, `terminal`, `other`. `--pattern` matches the process name, `--arg-pattern` the command line (repeat either; all arg patterns must match). User signatures live in `signatures.json` in the config directory.

Scoring and signature commands also load learned and imported patterns from
`patterns/learned.json` and `patterns/custom.json`. A name has one effective
definition: `signatures.json` overrides custom patterns, then learned patterns,
then the shipped defaults. `patterns/disabled.json` suppresses that name across
all sources; deprecated and removed patterns remain inactive. Stored statistics
do not replace a signature's declared confidence or automatically calibrate it.

`signature list`, `signature show NAME`, and MCP `pt_signatures` expose the
effective source, original provenance, lifecycle, and active/disabled state.
`signature disable NAME` and `signature enable NAME` work for imported patterns
as well as shipped and user signatures. `signature test` uses the same active
matchers as scoring, and `signature validate` checks every configured source.
`signature export` includes only active effective definitions, so a plain JSON
export cannot reactivate disabled or deprecated patterns when imported.
`--user-only` includes learned and imported patterns as well as explicit user
definitions. Live plan, explain, snapshot, watch, TUI, MCP, and replay scoring
refuse unreadable or invalid model inputs instead of silently using a partial
model; recorded session explanations remain independent of current configuration.

Signatures are matched against the process name and command line. A matched signature with priors sets the class prior: `--prior useful` (about 90% useful) or `--prior abandoned` (about 80% abandoned). Built-in test-runner and build-tool signatures (jest, pytest, webpack, ...) lean toward "likely abandoned if old", dev-server signatures toward "likely useful"; their argument patterns match the tool as a command word (`node_modules/.bin/jest`, `python -m pytest`), not any path that contains the name. A signature added without `--prior` only labels its matches. Signature and learned priors apply the same way in `pt agent plan`, the TUI, `pt agent explain`, `snapshot`, `watch` and the MCP tools.

Signature shortcut candidates also pass through ordinary inference, which retains
the current activity/state likelihoods and complete evidence ledger. Agreement on
the most likely class is insufficient to discard a change in its probability.
`inference.fast_path.used` remains false when this verification ran, and the skip
reason explains conflicting, missing, or probability-changing evidence. This also
covers custom policies that lower the shortcut threshold; the default threshold
is unchanged.

---

## Supervision Detection

`pt` detects 8 types of process supervision to avoid killing managed processes (which would just respawn):

| Supervisor | Detection Method | Confidence |
|-----------|-----------------|:----------:|
| **systemd** | Cgroup path + `NOTIFY_SOCKET` env | 0.95 |
| **launchd** | `XPC_SERVICE_NAME` env | 0.95 |
| **Docker/containerd** | Cgroup path patterns, `/.dockerenv` | 0.95 |
| **VS Code** | `VSCODE_PID`, `VSCODE_IPC_HOOK` env | 0.95 |
| **Claude/Codex** | `CLAUDECODE`, `CLAUDE_CODE_SESSION_ID`, `CODEX_SESSION_ID` env | 0.95 |
| **GitHub Actions** | `GITHUB_ACTIONS`, `GITHUB_WORKFLOW` env | 0.95 |
| **tmux/screen** | `TMUX` or `STY` env | 0.30 |

Supervision is reported per candidate in the plan (`supervisor`). System services, container workloads and unsupported user services remain protected. Robot mode requires a human for anything supervised by an agent, IDE or CI job, and refuses when that evidence is unavailable. Verified terminal-pane ancestry is treated as a user workload even inside the mux service's cgroup. A nohup/disown detector (SIGHUP in `SigIgn`, `nohup.out`) exists in the library but is not used in scoring yet.

**Executable user-service restart:** On Linux, planning can select `restart` for an isolated service belonging to the current user's systemd manager. This initial route requires `Type=simple` or `Type=exec`, `DefaultDependencies=no`, `Slice=-.slice`, exactly one live main process, no descendant cgroups, and no dependencies, hooks or manager actions that could expand the operation to other units. The unavoidable root-slice start dependency is checked separately. Ordinary services with broader dependency graphs remain protected.

The plan persists `supervisor_restart` with the target incarnation, unit, cgroup and invocation ID. Apply repeats identity, ownership, policy, session, data-loss, agent/IPC and unit-scope checks, then runs `systemctl --user --no-ask-password --job-mode=fail try-restart -- <unit>` against the explicit current-user bus. Verification requires a new running main process and invocation in that same service; disappearance of the original PID is insufficient. Restarts consume destructive-action budgets, including attempts where a timed-out client may already have submitted a manager job. The TUI shows the service command before execution. Broader systemd units and other supervisor adapters are not executable through this route.

---

## User Intent Detection

> **Status: library-only.** The collector below exists and is tested, but no command uses its score yet. Today, live-use protection comes from the built-in rules (interactive shells, multiplexers, agent sessions) and from session safety at apply time.

The intended design: before flagging a process, check whether a human is actively using it. Nine signal types contribute to a "user intent score" that suppresses false positives:

| Signal | Weight | What It Checks |
|--------|:------:|---------------|
| Foreground job | 0.95 | Process group ID matches TTY foreground group |
| Editor focus | 0.90 | Attached to IDE (VS Code, etc.) |
| tmux session | 0.85 | Running inside tmux |
| screen session | 0.85 | Running inside screen |
| Recent TTY activity | 0.80 | Terminal FD touched within 5 minutes |
| Active repo context | 0.75 | CWD in a git repo with recent activity |
| Active TTY | 0.70 | Has controlling terminal |
| Recent shell activity | 0.65 | Shell parent recently active |
| SSH session | 0.60 | Connected via SSH |

The final score is computed as `1 - product(1 - w_i)` across all detected signals (probabilistic combination). A high intent score suppresses the abandonment posterior; even an old, idle process is safe if someone just switched to its tmux pane.

---

## Incremental Scanning

> **Status: library-only.** Every command currently re-scans and re-scores all processes (a full plan takes about a second on a typical host).

Full re-scans are wasteful when most processes haven't changed. The incremental engine tracks a process inventory across sessions and only re-infers processes with material state changes:

| Change Type | Triggers Re-inference? | Detection |
|-------------|:---------------------:|-----------|
| New process | Yes | Not in previous inventory |
| Process exited | Yes (record departure) | In previous but not current |
| CPU spike (> 5pp) | Yes | `\|current - previous\| > threshold` |
| RSS spike (> 20%) | Yes | `\|delta\| / previous > fraction` |
| Process state change | Yes | State enum comparison |
| Stale entry (> 10 min) | Yes | Forced re-scan |
| Unchanged | No (age-only update) | No material change detected |

Process identity is tracked via a SHA-256 hash of `(pid, uid, comm, cmd)`, producing a stable 16-character hex fingerprint. The inventory supports up to 100,000 entries with LRU eviction.

---

## Respawn Loop Detection

Successful kills observed by `agent apply`, `agent verify`, or interactive execution can now teach later planning runs that a workload keeps returning. History is stored in `respawn_history.json` under the process-triage data directory. An event requires a replacement with the same UID and exact normalized command, a verified live parent incarnation, and a birth after the recorded execution. Failed, skipped and dry-run actions do not teach the tracker. Repeated verification of one execution records it only once.

Two or more replacements born within 30 seconds of their respective kills, during a one-hour history window, establish a loop. Subsequent planning, snapshots, explanations, watch output and TUI refreshes report the loop and named spawner. Another raw child-kill recommendation becomes `review` before the executable plan and resource-goal selection are finalized. This changes action advice without changing the process's class probabilities. New observations also produce an inbox review notice; they do not authorize stopping or disabling a parent or service.

The history summary exposes the loop tracker's utility multiplier for explanation:

```
utility_multiplier = 1.0 - 0.8 * min(loop_count / 5, 1.0)
```

At five loops the reported multiplier is 0.2. The command path conservatively requests spawner review instead of applying that number as a new probability or silently modifying the loss matrix. Parent PID reuse, a different command, an incomplete census or corrupt history cannot supply loop evidence. Interactive execution takes one immediate census and rechecks saved outcomes on refresh; a replacement born after the last observation requires a later refresh or `pt agent verify --session <id> --check-respawn`.

---

## Memory Pressure Response

The Linux daemon uses observed memory availability and Pressure Stall Information to select a monitoring mode. Memory utilization is `1 - MemAvailable / MemTotal`, so reclaimable cache is not counted as unavailable memory.

| Mode | Threshold | Default Poll Interval | Response |
|------|-----------|:-------------:|--------|
| Normal | < 80% used and memory PSI < 20% | 60s | Continue monitoring |
| Warning | ≥ 80% used or memory PSI ≥ 20% | 30s | Generate a triage plan for review |
| Emergency | ≥ 95% used or memory PSI ≥ 60% | 15s | Request an urgent review plan and send a critical notification |

Transitions require 2 consecutive readings, each with a newer sampling timestamp. Recovery requires 2 consecutive normal observations. The current mode survives daemon restarts; observation streaks restart after downtime. Missing or invalid readings break a streak and cannot establish recovery. On hosts where PSI was previously available, losing it still allows escalation based on high observed memory utilization, but recovery waits for PSI to return. Kernels without PSI can use memory utilization alone.

PSI thresholds use the `some avg10` percentage from `/proc/pressure/memory`. The complete pressure snapshot, the retained mode and the current evaluation when available appear in `pt-core --format json daemon status`. An emergency notification remains critical even when the planner finds no processes safe to act on.

The `memory_pressure` section of `daemon.json` configures the thresholds, `transition_count`, and `normal_interval_secs` / `warning_interval_secs` / `emergency_interval_secs`. Polling never becomes slower than `tick_interval_secs` and never uses a zero-second loop. Pressure responses generate plans and notifications only; execution still requires an explicit apply.

On macOS, the shared pressure snapshot collects enabled logical CPUs, physical
RAM, free/speculative and file-backed pages, swap occupancy, cumulative swap
page counters, and the kernel's `normal` / `warning` / `critical` memory-pressure
level. The kernel level feeds the shared memory-pressure diagnosis in plans,
watch, daemon regime triggers, and fleet health. It is stored as
`meminfo.macos_pressure`; it does not manufacture a Linux PSI percentage.
These native probes use 250 ms command deadlines and a shared one-second
probe budget. A failed source stays unavailable while independent readings
remain usable.

Plans, watch, daemon regime triggers, and fleet health also diagnose system-wide
file-handle exhaustion on macOS. They use the open file count (`kern.num_files`)
and the system limit (`kern.maxfiles`), with the same default 80% warning and
95% critical thresholds as Linux.

macOS has no Linux `MemAvailable` equivalent, so `meminfo.available` remains
unknown. Inactive pages, file-backed pages, and compressed memory are not
counted as immediately available RAM. `vm_stat`'s reported page size controls
byte conversion on both Intel and Apple Silicon; swap sizes retain the
precision of `sysctl`'s rounded MiB output. The graded utilization modes in
the table above remain Linux-specific. A normal native memory reading cannot
make missing CPU/I/O PSI or other unavailable sensors into a complete healthy
fleet assessment.

---

## Host Hygiene Audit (`pt doctor`)

Many incidents come from host configuration, not from any one process. `pt doctor` (Linux) reads the machine's settings and reports findings as `ok` / `info` / `warn` / `crit`, each with the observed values, a recommendation, the reason it matters, and the exact commands a person could run. It is **read-only**: it does not execute the suggested remedies (`--fix-script` prints them as a commented shell script for review).

| Check | Flags |
|-------|-------|
| Current pressure regimes | the same PSI / load / memory / file-handle reading as `agent plan` |
| `vm.vfs_cache_pressure` | below 100 (critical on large-RAM btrfs hosts, where it let caches grow to 388 GB and systemd-oomd killed every session); when caches are bloated now, says that dropping caches only treats the symptom |
| `vm.min_free_kbytes` | below the reserve for the machine's RAM (≈256 MB at 16 GB, 512 MB at 32–64 GB, 1 GB at 256 GB, 2 GB at 512 GB) |
| `vm.dirty_ratio` | percentage limits that allow tens of GB of dirty cache |
| Swap | no swap; swap nearly full; zram active but not recreated at boot; swap paradox (swapped pages while available RAM is more than twice the swapped amount) |
| systemd-oomd | whether it runs; final `MemoryMax` / `MemoryHigh` settings for discovered user slices and user managers, including per-user overrides that remove an earlier limit |
| journald | volatile storage or retention under a day (OOM post-mortems lost) |
| File handles / inotify | system file table above 75% (with the largest descriptor holders); `max_user_watches` below 524288 |
| Process table | zombies grouped by parent (a parent with 5+ unreaped children), D-state count |
| Filesystem capacity | available space at or below 10% (warning) or 5% (critical), measured per supported local filesystem; reserved blocks are not counted as available |
| Deleted but open files | allocated blocks held by unlinked regular files, with all observed descriptor or mapping holders and ownership coverage; sparse apparent size does not inflate the estimate |
| pt itself | PSI unavailable (regimes fall back to load and memory); session store past 1000 sessions or 1 GiB, or growing with retention switched off |

The memory-limit audit resolves each discovered `user-UID.slice` and `user@UID.service` separately. Using the standard system load path, it considers the unit fragment, matching instance/template/prefix drop-ins, type-wide defaults, configuration-directory precedence, and masked files. Only the final applicable value determines whether an earlier finite limit was removed; a later finite setting restores protection for this check. Settings in unrelated sections are ignored. Unsupported or unreadable configuration is reported as unavailable. These findings describe on-disk unit configuration; they do not establish which settings the running manager has loaded or the limits inherited from parent cgroups.

Exit code: 0 when nothing needs attention, 1 when there is a warning or critical finding (the severity is in `worst`). Not yet covered: multiplexer hygiene, a policy section for thresholds, macOS.

---

## Pressure Relief Goals

Use a pressure goal to select the next available remediation tier from the final executable recommendations:

```bash
pt agent plan --goal relieve --format json
pt agent plan --goal cpu-pressure --format json
pt agent plan --goal mem-pressure --format json
pt agent plan --goal io-pressure --format json
pt agent plan --goal swap --format json
pt agent plan --goal 'cpu-pressure < 5%' --format json
pt agent plan --goal 'load-ratio < 1.5' --format json
pt agent plan --goal 'swap < 512MiB' --format json
pt run --goal 'mem-pressure <= 2.5%'
pt run --goal relieve
```

For CPU, memory, and I/O pressure, an explicit `<` or `<=` limit compares the host PSI **some avg10** percentage with a threshold from 0 to 100. For `load-ratio`, the reading is the one-minute host load divided by the observed online logical CPU count. A load average of 12 on an eight-CPU host gives a ratio of 1.5. The planner considers remedies with attributed CPU or I/O relief because runnable and uninterruptible work can both contribute to load.

For a swap limit, the baseline is total swap minus free swap, in bytes. A goal of `swap <= 0B` requests empty swap. When the limit is exceeded, the planner considers evidence-authorized terminations with attributed memory relief and a positive Linux `VmSwap` reading for the same process incarnation. It ranks their observed swap footprints relative to expected loss and stops selecting once the footprints cover the requested decrease. Shared pages, concurrent swapping, and respawns can reduce actual recovery. Apply and verify compare measured whole-host swap usage with the original limit. A missing process observation gives that process no swap credit.

Quote the goal to pass the comparison through the shell. If the planning observation already satisfies the limit, the plan selects zero actions. Missing measurements also leave the action set empty and report the unavailable evidence. When a limit is unmet, the planner offers the next eligible remediation tier. Apply and historical verify measure the result against the same threshold. A change in online CPU count during the execution windows leaves the load-ratio verdict unknown.

These goals require `load_aware.enabled: true` in the policy (already enabled by the `server` and `paranoid` presets) and positive, observed process attribution from the pressure model. Existing candidate filters still apply. To also review pressure remedies for useful processes that fall below the usual intervention-probability filter, explicitly add `--min-posterior 0` to `agent plan` or `run`, for example `pt run --goal relieve --min-posterior 0`. Both commands default to `0.7` and accept finite thresholds from zero through one. This changes candidate coverage while preserving action policy, protection, identity, and execution gates; the TUI retains the selected threshold when refreshing.

The selector chooses one tier per plan: **renice/throttle/memory cap**, then **pause/freeze**, then **termination already justified by evidence-only inference**. Within a tier it ranks modeled relief relative to expected loss. Later tiers remain visible as alternatives and require a fresh plan. The saved plan retains the exact original action IDs, full process identities, staged prerequisites, and child-before-parent execution order. A memory cap must also retain the exact proposed limit and original cgroup binding. Tree safety is checked again after narrowing the selection. Missing observations, final policy refusals, unavailable routes, or absent resource-specific relief produce no executable fallback actions.

`goal_summary` identifies the selected tier and PIDs, modeled relief in `heuristic_loss_units`, exclusions, and alternatives. It is included in brief and minimal JSON/TOON output; text and TUI output also show the relief summary. `achievable` and `goal_achievable` are `null`: this model does not establish a physical PSI or resource-recovery target. Memory caps receive only memory relief credit, and unknown I/O attribution cannot support an I/O remedy. No cap is credited toward numeric RAM-recovery goals. Measure the result with the normal verification workflow, then generate a new plan before proceeding to another tier. Pressure goals cannot be combined with numeric resource goals in one expression.

### Reversible I/O pressure relief

Pause and Freeze can receive I/O relief credit when
`load_aware.pressure.pause_io_relief` is explicitly set above its default of
`0.0`. For example, `0.5` models a 50% reduction in the process's new I/O
submissions while stopped. It does not promise a 50% reduction in device load:
already submitted I/O and dirty-page writeback can continue. The value must be
finite and between zero and one.

With a complete, active I/O sample, this setting lets `io-pressure` and `relieve`
goals select an otherwise feasible pause or freeze. The existing writable-file,
protection, identity and action gates still apply. A missing denominator, zero
I/O pressure or an infeasible stop receives no credit; pressure cannot make
Kill or Restart eligible. Keep the default zero if this workload's stop behavior
is not established, and verify actual pressure changes after any action.

### Reversible memory pressure relief

`cap_memory` lowers the existing cgroup-v2 `memory.high` soft limit without
terminating or migrating the process. It requires Linux 6.16 or newer, an
existing leaf owned by the target user, exactly one process in that leaf, and
read/write access to the controller. Unsupported or shared groups remain
unavailable; `pt` does not create a leaf automatically.

The planner saves the full process identity, boot, namespaces, mount and cgroup
directory identity, current charge and protections, original `memory.high`, and
the exact proposed byte limit. The limit is at least 90% of the observed charge,
rounded upward to a page, at least 64 MiB, and never below `memory.low` or
`memory.min`. It must actually tighten the existing limit. Apply refuses a
changed scope, membership, original limit or protections, and refuses charge
growth that would make the planned limit lower than 90% of current charge.

Use the saved agent workflow to review and apply a cap:

```bash
pt agent plan --goal mem-pressure --min-posterior 0 --format json
pt agent apply --session <id> --yes
pt agent verify --session <id>
pt agent undo --session <id> --action-id <action-id> --confirm
```

The policy must enable pressure-aware decisions, and all normal protections and
action gates still apply. The default evidence-only loss matrix does not choose
this new action over Keep. TUI execution does not offer memory caps because it
does not capture the durable, saved-plan receipt required for their restoration.

The write uses `O_NONBLOCK` to avoid synchronous reclaim by the controller writer;
it does not impose a strict deadline on every filesystem or journal operation.
`memory.high` is a soft reclaim/throttling boundary, and memory use can exceed it.
Successful verification confirms the configured limit; it does not imply that
bytes were freed. This action never writes `memory.max`, `memory.low`, or
`memory.min`.

Apply records `memory.current`, the observed `memory.high`, local
`memory.events.local` counters, and cgroup memory PSI around attempted caps.
The cap's full process identity, physical cgroup identity, namespaces and read
interval must remain valid. The structured `resource_delta.memory_caps` report
keeps charged-memory changes, local event increments, and before/after PSI
separate from host-wide resource changes. `planned_limit_observed` requires the
planned limit throughout the after window; `high_throttling_observed` additionally
requires a positive local `high` event increment. Neither establishes that the
cap freed bytes, prevented an OOM, or caused a host pressure improvement. Local
PSI may rise while the workload pays reclaim or throttling costs.

Missing counters, changed process or cgroup identities, and invalid timing
remain unknown rather than zero. A reset event counter invalidates its delta
without discarding independently valid charged-memory or PSI readings.
`--settle 0` can retain point observations and comparable event increments, but
cannot supply before/after PSI window rates. The collector never substitutes
hierarchical `memory.events` for missing local counters.

Later `agent verify` replays the saved measurements under
`resource_runs.reports[].memory_caps`, using the exact saved plan and execution
records. It does not reapply a cap or replace the historical measurements with
current cgroup state. Older artifacts without cap observations report those
measurements as unavailable; live action verification remains a separate result.

## Goal-Based Kill Set Selection

Instead of ranking processes individually, `pt` can optimize kill sets to achieve resource goals:

```bash
pt agent plan --goal "free 4GB memory" --format json
pt agent plan --goal "available-mem >= 4GB" --format json
pt agent plan --goal "release port 8080" --format json
pt agent plan --goal "free port 3000" --format json
pt agent plan --goal "free 100 FDs" --format json
pt agent plan --goal "(free 1GB RAM AND free 20 FDs) OR free port 3000" --format json
pt agent plan --goal "free 10 processes" --format json
pt agent plan --goal "processes < 100" --format json
pt agent plan --goal "free-disk 4GB on /var" --format json
pt agent plan --goal "CPU < 80%" --window-ms 1000 --format json
```

Use parentheses to mix `AND` and `OR`. In the grouped example, freeing port 3000 satisfies the request on its own. The other alternative requires both memory and descriptors. The planner compares complete alternatives under the same action budget. Apply and verify evaluate the original expression using measured outcomes. Grouped requests can expand to at most 64 alternatives and 512 target occurrences.

The optimizer searches for a low-loss combination of eligible actions: bounded branch-and-bound for a single goal, with a greedy fallback when its work budget is exhausted, and greedy selection for combined goals. Final, identity-bound direct `kill` actions can contribute their measured resources; a bound direct CPU `throttle` can contribute only modeled CPU relief. Each option uses its own action's expected loss. Policy refusals, review decisions, and kill budgets are applied before the final goal summary is calculated.

An independently recommended CPU throttle can satisfy a numeric CPU goal when the process occupies an exclusive, delegated cgroup-v2 leaf and its existing quota permits a strict reduction to the default quarter-core cap. Planning saves the exact process, physical cgroup and namespace identities, original and applied quota/period, and observed logical CPU count. Its forecast is `max(measured host fraction - applied quota / period / logical CPUs, 0)`. For example, measured demand of 40% on a four-CPU host with a quarter-core cap models 33.75 percentage points of relief. Demand already below the cap earns zero credit. A throttle never supplies memory, descriptor, process-count, disk, or port recovery.

The selected action ID, saved CPU forecast, apply progress, and later efficacy comparison retain that same binding. Execution rechecks the quota, exclusive membership, physical scope, and CPU count before the write, including after durable receipt preparation. Changed or missing evidence refuses the bound action. Ordinary saved throttles retain their existing undo behavior; a numeric goal does not enable daemon automation or create an automatic recovery lease. Historical CPU comparisons count repeated stages on one process once and leave incompatible windows or capacities unknown. Observed host changes remain associations, without claiming the quota caused them.

CPU goals use **100% for the whole host**, including kernel work and processes outside the candidate list. On Linux, `CPU < 80%`, `CPU <= 80%`, and `reduce CPU below 80%` use an aggregate `/proc/stat` interval around the same sampling window as the process counters. `free 20% CPU` requests 20 percentage points of host capacity. Each candidate's `cpu_host_percent` is its measured CPU tick delta divided by the host's total tick delta; the ordinary `cpu_percent` display still uses 100% per core. The saved `system_state.cpu_usage` contains the host counters, interval, and logical CPU count, and the goal summary states the units and baseline. These are forecasts of recent demand, not a guarantee about future utilization. A zero sampling window, unreadable or reset counters, changed online CPUs, or a missing process interval cannot supply CPU recovery credit. Reduce-below goals require a valid host window; use `--window-ms` greater than zero.

Memory goals use each eligible process's measured **private resident pages**, rather than counting its full RSS as recoverable. On Linux, the collector reads `Private_Clean + Private_Dirty` from `smaps_rollup` through a pinned process directory and verifies PID, start identity, and UID around the read. Shared pages, swap, and private huge-TLB pages receive no ordinary RAM credit. Missing permissions, unavailable kernel data, or a changed process identity leave that candidate's memory contribution unknown and give it no recovery credit; there is no guessed RSS fallback. Per-candidate `goal_resources.private_memory` and `private_memory_bytes` retain the evidence, while the goal summary identifies the basis and any unavailable contributions. Fractional MiB are preserved. This is a private-footprint forecast: cached file pages, later allocations, other workloads, and respawning processes can make the actual change in available RAM smaller. `scan --goal` reports measured inventory separately and does not treat that inventory as a selected or completed recovery plan.

`available-mem >= 4GB` requests at least four GiB of **host available memory** after execution. The planner subtracts the saved `MemAvailable` observation from that absolute threshold and selects eligible kills for the remaining deficit. `available-mem > 4GB` requires one additional byte; byte thresholds must be exact, nonnegative integers below 2^53. Both forms compose with other resource goals using `AND` or `OR`. An already satisfied threshold selects no actions. A missing or inconsistent `MemAvailable`/`MemTotal` reading, or a threshold above total RAM, cannot authorize a memory action; an independent satisfiable `OR` branch remains usable. The saved `goal_summary.resource_observations.available_memory` records the original comparison, observed baseline, required recovery, and whether the target was already met. This uses Linux `MemAvailable`; macOS free-page counts cannot substitute for it.

After execution, available-memory attainment compares the measured endpoint with the original absolute threshold. The report can show the target met even if available memory fell during the execution window, or unmet despite a positive recovery. Apply and historical verify require a valid paired execution window; missing observations and previews leave attainment unknown. The private-page forecast does not guarantee available capacity after execution.

The plan's top-level `recommendations.expected_memory_freed_gb` and narrative use the same private-footprint basis, including when no RAM goal was requested. Only final executable kill targets are counted, with repeated actions for the same process counted once. The legacy field name is retained, but its documented unit is GiB and its value is `null` when any required measurement is unavailable. `recommendations.memory_observations` retains the matched target evidence; none of these estimates guarantees an increase in available RAM.

For `agent plan --goal`, the saved executable plan contains only that selected set and any preceding pause stage for the same identities. `agent apply --recommended`, default resume, and `agent plan --yes` use this restricted set. A goal that is already satisfied produces no executable actions; malformed goals and goals lacking required evidence cannot fall back to unrelated triage actions. The selected subset is checked again for live-child safety. Independent candidate advice remains visible, with `goal_selected` and `plan_action_ids` identifying what this session actually plans to execute.

The interactive `pt run --goal "free 4GB memory"` uses the same executable-action and selected-subset checks. Its default selection and “select recommended” command choose only the goal set, including no actions for a satisfied or invalid goal. Refresh replaces the rows, forecast, and goal ranking together and clears prior selections. You can still select individual rows explicitly; execution requires confirmation and retains the normal identity, policy, and process-tree checks.

Process-count goals use the visible process table before age, protection, candidate, or output filtering. `free 10 processes` requests a reduction of ten entries; `processes < 100` targets at most 99, while `processes <= 100` permits 100. Counts must be nonnegative integers. Each eligible direct kill contributes at most one departure; descendants and zombie-to-parent actions receive no extra count credit. An unavailable or incomplete census cannot establish an absolute count target. Existing safety gates determine which processes are eligible, so a target can remain unachievable even when many processes are visible.

After apply, process-count progress compares complete before/after censuses in the same observation scope. The signed delta preserves increases caused by new work or respawns; missing observations remain unavailable. A process-table change is an observed result, not proof that every departure was caused by the selected actions.

Each candidate's "efficiency" is `contribution / expected_loss`, measuring how much resource it frees per unit of risk. A completed branch-and-bound search proves the minimum cost within the eligible set; bounded and greedy results report their algorithm without claiming a proven optimum.

On Linux, FD goals use measured `/proc/PID/fd` counts bound to the process's PID, start identity, and UID. Port goals inspect TCP and UDP bindings, including IPv6, in the current network namespace. Both `release port N` and `free port N` require **every observed holder** to be eligible for termination: duplicated or inherited sockets and separate `SO_REUSEPORT` sockets must all be accounted for. A protected, filtered, or budget-blocked holder prevents the optimizer from claiming that the port can be released; it does not select a partial set solely for that port goal. An already unbound port requires no action.

Socket ownership includes every observed thread's descriptor table: a worker with a private table can retain a socket after its process leader closes the descriptor. The task identities, task census and descriptor links must agree across two bounded observations. Missing task evidence, concurrent changes or exhausted inspection budgets leave port ownership unavailable. FD quantities still use the leader's descriptor count, so shared thread tables are not counted repeatedly.

The JSON goal summary identifies these observations as a snapshot forecast scoped to the mounted procfs and current network namespace. Port targets and projected recovery use `holder_processes` as the unit, with `requires_all_holders: true`; per-candidate `goal_resources` exposes measured descriptor counts and bound ports. Inaccessible process evidence, a `hidepid` restriction, changed socket bindings or process censuses, and sockets without a discoverable owner produce an explicit unavailable/shortfall result. On macOS, FD goals count open descriptors through the native process table and check the process birth and owner before and after enumeration. A denied, truncated, or over-budget reading gives the candidate no FD credit. Apply-time totals require counts for the entire observed census. Port-goal ownership observations require Linux. Holders outside the visible PID namespace cannot generally be ruled out, and processes can open, transfer, or inherit descriptors after observation, so a forecast is not a guarantee of the port's state after execution.

### Recovering disk space held by processes

On Linux, `free-disk 4GB on /var` requests four GiB of potential recovery on the filesystem containing that directory. An omitted `on /path` selects the filesystem containing the planning command's working directory. Paths must name existing absolute directories without symlink traversal; quote a path containing `AND` or `OR` as a JSON string inside the goal. One request can include only one disk target, optionally combined with memory, CPU, descriptor, or port goals.

The collector identifies unlinked regular files by device and inode and measures allocated 512-byte blocks. Apparent file length does not supply recovery credit. Multiple descriptors and bind-mount aliases do not multiply allocation. Descriptor holders and file-backed memory mappings both count as owners, including protected processes and processes outside the candidate set. A file held by another process contributes zero to an individual candidate; selecting several shared holders does not turn their shared allocation into a summed estimate.

Positive credit requires complete, stable process and ownership observations in a proven host procfs view. Permission failures, restricted visibility, process churn, changed allocations, and inspection limits keep uncertain contributions unavailable. Container-visible ownership alone cannot establish that no process outside the container holds a file. Capacity readings remain useful even when ownership is incomplete. Supported local persistent filesystems include ext2/3/4, XFS, Btrfs, overlayfs, and ZFS; tmpfs, memfd, FUSE, and network filesystems do not supply disk-goal credit.

The existing abandonment, policy, protection, identity, process-tree, and data-loss gates still determine action eligibility. Disk pressure supplies a resource target; it does not authorize termination of a useful process. The tool never truncates held files. `goal_summary.resource_observations.disk` records the chosen filesystem and coverage, and each candidate's `goal_resources.disk` records its exclusive allocation forecast.

After a quantitative goal run, `agent apply` reports `goal_progress.goal_attainment` and saves it in `action/goal_progress.json`. The `met` field compares each requested threshold with the measured host or filesystem change. CPU and process-count upper bounds use the final measured level. A port is free when the comparable endpoint census shows it unoccupied. For an AND goal one measured failure decides the result, and for an OR goal one measured success decides it. If missing evidence could change the answer, `met` is `null`. Each branch includes its observed value or the reason it could not be measured. A no-op or preview reports an unmeasured goal in the response.

`agent verify` replays the original request against each validated apply window and lists the results in `goal_attainment.runs`, alongside the corresponding run and action IDs. The saved host windows retain available memory and interval CPU. Port, process, descriptor and filesystem goals use their separately saved censuses when the exact run, observation scope and filesystem identities validate; missing or incompatible measurements stay unknown. `agent efficacy` uses those same saved observations to compare original forecasts with measured changes. A resumed session can have several windows, each with its own verdict.

For `cpu-pressure`, `mem-pressure`, and `io-pressure`, apply and historical verify report the before and after host PSI **some avg10** percentages for the requested resource. `observed_effect` is improved, unchanged, worsened, or unknown. `relieve` reports each resource and marks opposing changes as mixed. Missing readings leave the combined direction unknown unless opposing changes are already established. These qualitative requests have no numerical pass threshold, so `met` stays null. A goal with an explicit limit also reports `met` from the observed endpoint. For example, falling from 20% to 5% improves CPU pressure, meets `cpu-pressure <= 5%`, and leaves `cpu-pressure < 5%` unmet. Missing or incomparable execution windows leave the verdict unknown. The measurements describe the whole host during the recorded execution window.


`agent apply` retains the saved per-action forecast and measures available space before and after execution on the same saved filesystem identity. The `goal_progress.metrics.disk` report uses bytes and preserves negative changes. Missing or changed mounts, namespaces, boot identities, total capacity, or execution evidence leave the comparison unavailable. Shared extents, snapshots, kernel-held references such as queued socket transfers or registered io_uring files, delayed accounting, and concurrent writers can make observed recovery differ from the allocation forecast; a filesystem-wide change is not proof of an action's causal effect. Dry runs do not report measured goal completion.

---

## Off-Policy Evaluation

> **Status: library-only.** No command exposes these estimators yet.

Before deploying a new triage policy (different thresholds, different priors), `pt` can evaluate it against historical decisions without running it live:

| Estimator | Bias | Variance | When to Use |
|-----------|:----:|:--------:|-------------|
| **IPS** (Inverse Propensity Scoring) | Unbiased | High | Baseline, sufficient data |
| **Doubly Robust** | Unbiased if either model correct | Lower | Preferred when available |

The doubly-robust estimator combines importance weighting with a direct reward model:

```
V_DR = (1/n) * sum[ r_hat(s, pi) + w_i * (r_i - r_hat(s, a_i)) ]
```

where `w_i = min(pi_new(a|s) / pi_old(a|s), 10.0)` is the clipped importance ratio. The effective sample size `ESS = (sum w_i)^2 / sum w_i^2` must exceed 100 for reliable estimates.

Recommendations: **Deploy** if the 95% CI lower bound exceeds the current policy's value. **Hold** if inconclusive. **Unreliable** if ESS is too low.

---

## Wait-Free /proc Probing

Some processes are in **D-state** (uninterruptible sleep), and reading their `/proc` files can block the entire scan. The prober uses Linux `io_uring` for non-blocking reads:

1. Submit all `/proc/[pid]/*` reads as async I/O operations
2. Add a global timeout entry (100ms default)
3. Process completions as they arrive
4. Mark timed-out probes (the process is likely stuck on I/O)

This keeps a single hung NFS mount or frozen block device from stalling `pt deep` and the TUI's deep collection (reads still in flight at the timeout are leaked, never freed, so the kernel can't write into reused memory). Separately, plans give D-state processes low-confidence actions with D-state diagnostics.

---

## The Evidence Ledger

The evidence ledger is the core explainability tool. Every triage candidate gets a detailed breakdown showing exactly how each piece of evidence shifted the posterior:

```
PID 84721 (bun test) — Score: 87 — Classification: Abandoned

  Evidence Ledger:
  🎲 prior         Bayes factor: 1.00   (baseline)
  💻 cpu           Bayes factor: 8.42   decisive → supports abandoned
  ⏱  runtime       Bayes factor: 5.23   strong   → supports abandoned
  👻 orphan        Bayes factor: 3.71   strong   → supports abandoned
  🖥  tty           Bayes factor: 0.89   weak     → supports useful
  🚩 state_flag    Bayes factor: 1.34   weak     → supports abandoned

  Posterior: P(abandoned)=0.87  P(useful)=0.06  P(useful_bad)=0.04  P(zombie)=0.03
  Log-odds (abandoned vs useful): 2.67 bits
```

(`net`, `io_active` and `queue_sat` terms appear in the TUI when it has deep evidence for the process.)

Each evidence term has a glyph, a Bayes factor (ratio of likelihoods), a strength label (decisive/strong/substantial/weak), and a direction (which class it supports). The strength thresholds follow standard Bayesian interpretation: decisive = |delta_bits| > 3.3 (>10:1 odds), strong = > 2.0 (>4:1), substantial = > 1.0 (>2:1).

Access this via `pt agent explain --session <id> --pids <pid> --galaxy-brain`, the TUI detail pane, or `pt report --include-ledger`.

`agent explain` reads the session's saved decision, including its final recommendation,
posterior and exact ledger when recorded. It still works after the process exits or
configuration changes. Snapshot-only and older sessions expose the evidence they
actually saved; a missing ledger remains unavailable. `--target <pid>:<start_id>`
checks the full recorded process identity. Use `--live` explicitly to observe and
score the current process with current configuration instead. The output identifies
recorded versus live evidence and includes the source observation time.

---

## Plan Format and Example Output

When you run `pt agent plan --format json`, the output is a deterministic, resumable plan:

```json
{
  "plan_id": "plan-a7c92e3f1b2d4e5f",
  "session_id": "pt-20260317-150000-a7xq",
  "generated_at": "2026-03-17T15:00:00Z",
  "actions": [
    {
      "action_id": "act-1234567890abcdef",
      "target": {
        "pid": 84721,
        "start_id": "boot-abc123:1234567890:84721"
      },
      "action": "kill",
      "order": 0,
      "stage": 0,
      "timeouts": {
        "preflight_ms": 2000,
        "execute_ms": 10000,
        "verify_ms": 5000
      },
      "pre_checks": [
        "verify_identity",
        "check_not_protected",
        "check_data_loss_gate"
      ],
      "rationale": {
        "expected_loss": 0.05,
        "expected_recovery": 0.95,
        "posterior": {
          "abandoned": 0.87,
          "useful": 0.06,
          "useful_bad": 0.04,
          "zombie": 0.03
        },
        "memory_mb": 1024.5,
        "category": "test_runner"
      },
      "routing": "direct",
      "confidence": "normal"
    }
  ],
  "gates_summary": {
    "total_candidates": 47,
    "blocked_candidates": 8,
    "pre_toggled_actions": 1
  }
}
```

**Key design choices:**
- **IDs are deterministic** (FNV-1a 64-bit hashes, not UUIDs); the same inputs always produce the same plan
- **Zombie routing**: Z-state processes use a separately bound parent-reaping notification and verification. This route is distinct from a service restart and never restarts the parent service merely to reap a child.
- **D-state handling**: Processes in uninterruptible sleep get `confidence: "low"` with diagnostic fields (wchan, I/O counters, D-state duration)
- **Pre-checks**: Every action lists safety checks that must pass before execution (identity verification, protection check, session safety, data-loss gate, supervisor check); `agent apply` always runs at least the checks pt generates for that action type, whatever the plan file says

---

## Session Lifecycle

Commands track session state at runtime (`manifest.json`). A type-state API that would enforce the transitions below at **compile time** exists in the library but the commands do not use it yet:

```
Created ──→ Scanning ──→ Planned ──→ Executing ──→ Completed
   │          │            │          │
   └─→ Failed ←┴────────────┴──────────┘
   └─→ Cancelled
```

Each state is a zero-sized marker type. The method `TypedSession<Scanning>::finish_scan()` returns a `TypedSession<Planned>`. You cannot call `start_execution()` on a session that hasn't been planned yet, because the method doesn't exist on that type. Invalid transitions are caught by the compiler, not by runtime checks.

---

## The Bash Wrapper

The `pt` script is a thin Bash wrapper that locates and execs `pt-core`:

**Binary discovery** (checked in order):
1. `$PT_CORE_PATH` (explicit override)
2. `./pt-core` (same directory)
3. `./target/release/pt-core` (cargo build artifact)
4. `~/.local/bin/pt-core`
5. `/usr/local/bin/pt-core`
6. PATH lookup via `which`

**UI mode**: bare `pt` runs the TUI when it has a terminal; without one (or in robot mode) `pt run` exits 11 and points you to `pt agent plan`. Use `pt scan` or `pt agent plan` for noninteractive output.

**Built-in commands**:
- `pt update` — Fetches the latest version and runs its installer with `--verify` (fails closed on unsigned releases; `--no-verify` overrides); `pt update rollback|list-backups|show-backup|verify-backup|prune-backups` manage pt-core backups
- `pt history` — Shows learned kill/spare verdicts per pattern (requires `jq`)
- `pt clear [TEXT]` — Forgets learned verdicts (only patterns containing TEXT) after confirmation
- `pt deep` — Alias for `deep-scan`
- `pt --version` — Wrapper version plus the pt-core engine it will run

The wrapper is deliberately small (under 500 lines of shellcheck-clean Bash) so the Rust engine can be updated independently.

---

## Shell Completions

Generate completions for your installed version (they cover all subcommands, options and value choices such as `--format` and `--theme`):

```bash
pt-core completions bash > ~/.local/share/bash-completion/completions/pt-core
pt-core completions zsh  > ~/.zfunc/_pt-core
pt-core completions fish > ~/.config/fish/completions/pt-core.fish
```

The checked-in files under `completions/` are snapshots and may lag behind the CLI.

---

## How pt Learns From Your Decisions

`pt` remembers human verdicts, per command pattern, in `decisions.json` in your config directory:

- **Kills you individually select and confirm in the TUI** are recorded once they succeed (dry-run, shadow, failed and blocked actions are not).
- **Spare feedback in the TUI**: individually unselect a process, then press `e` and confirm. With no selected actions, the dialog becomes **Save Feedback** and saves only the reviewed spare judgments. Reselecting a row cancels its pending spare. Bulk selection changes do not create labels, refresh clears pending judgments, and dry-run/shadow previews save no labels.
- **Explicit labels**: `pt agent label --pid 1234 --kill` or `pt agent label --cmd "python3 -m http.server 8000" --spare`.
- **Retrospective labels**: `pt agent label --session pt-20260115-143022-a7xq --pid 1234 --spare` uses the original identity and command saved in that session, including after the process exits. A reused live PID cannot change what is labeled.
- **Robot/agent applies are never recorded**, so the model cannot teach itself its own mistakes.

Retrospective labels require an intact session from the current host and a unique recorded PID with its original birth identity and unredacted command. They do not accept arbitrary file paths, redacted sharing bundles, missing inventories or inconsistent artifacts, and never fall back to inspecting a live process. JSON output includes `recorded_source` with the session ID, inventory checksum and observation time, host ID, PID, start ID and UID. A saved inventory can teach a command pattern without an earlier shadow prediction, but it cannot invent a prediction to calibrate. Session retention still applies; feedback needs the saved artifacts to remain available.

Live-process labels (`agent label --pid`), retrospective labels (`--session --pid`),
and explicit per-row TUI spares/successful direct kills also supply positive/negative
labels to `shadow report`, matched to an earlier observation of the same process
incarnation. Recorded-session and TUI feedback retain the reviewed identity and
command even after exit; repeated CLI/TUI labels cannot count the same incarnation
twice. Command-pattern labels (`--cmd`) update priors only. Shadow calibration
never treats disappearance, successful execution of an action, or a model's own
recommendation as a human judgment. It requires at least five labels of each class
before computing metrics; see [the shadow calibration tutorial](docs/tutorials/06-shadow-calibration.md).

Calibration records carry a separate boot-and-birth identity, so changing a
process title, executing another program, or changing its owner cannot create a
second independent label. A verdict must still match the exact command and owner
of an earlier prediction. Reports expose `excluded_identity_verdicts` and
`excluded_repeat_verdicts` when evidence is withheld. Older records without birth
metadata remain readable, but their verdicts cannot count toward calibration;
they conservatively exclude later verdicts for the same PID, including a possible
PID reuse. Collect fresh observations and independent judgments to build a
birth-verified calibration set.

Shadow reports also break calibration down by the signature category recorded with each prediction. Each category shows kill/spare label counts, unlabeled outcomes, and pending predictions. With at least five independent labels of each class **in that category**, it gains ECE, Brier score, log loss, AUC-ROC, and reliability-curve bins in JSON and the text report. Categories with fewer labels remain explicitly uncalibrated even when the pooled report has enough data. Older predictions without recorded signature metadata stay in `unknown`; a later verdict cannot supply or change the prediction's category or host. These diagnostics do not automatically fit new four-class priors from binary verdicts.

Shadow tracking retains processes that are excluded by PID, age, protection or sampling filters. It uses the full scan to establish continued presence, without copying an old belief into a new prediction. On Linux, an unseen process becomes an unlabeled departure only after repeated checks confirm that its original birth identity is gone; unreadable, weak or unsupported identity evidence stays pending. Empty candidate sets still check tracked processes, and observed zombie exits keep their original prediction identity.

Each verdict is stored at three specificity levels:

| Level | What's Preserved | Example |
|-------|-----------------|---------|
| **Exact** | Full command with specific args | `node /home/user/project/.bin/jest --watch tests/` |
| **Standard** | Generalized paths, preserved flags | `node .*/jest --watch .*` |
| **Broad** | Base command only | `node .*jest.*` |

**Normalization rules** applied automatically:
- Home paths (`/home/user/...`) → `.*`
- Temp paths (`/tmp/...`) → `.*`
- Port numbers (`--port 8080`) → `\d+`
- UUIDs → `[0-9a-f-]+`
- Long numbers (4+ digits) → `\d+`
- Versioned interpreters (`python3.11`) → `python.*`

When a process matches a learned pattern, pt updates its abandonment prior using `(kills + 2·b) / (kills + spares + 2)`. The baseline `b` is the normalized abandoned-plus-zombie probability for that workload, including any age-adjusted signature. A process without a signature uses the global baseline. Each verdict fades with a 180-day half-life. One fresh kill moves a default 0.25 baseline to 0.50, and one spare moves it to about 0.17. As reviews grow old, the estimate returns to the workload’s baseline. Labels can push a prior as low as 0.02 or as high as 0.95. A configured prior already outside those limits can stay there.

`pt agent plan` reports the baseline and updated probabilities in `inference.learned_prior`. The TUI and `pt agent explain` use the same update. The `pt agent label` receipt summarizes the stored pattern against the global baseline. Use `pt agent explain` to see the update for a particular process. `pt history` lists the patterns and raw counts. `pt clear` resets them, and `pt clear TEXT` forgets only patterns containing TEXT.

Direct labels at the most specific level apply immediately. Transferring those labels through a standard fallback or broad pattern requires at least two distinct specific sources with agreeing verdicts and at least half an effective verdict of net support each. A label for `cargo test -p old_job` cannot automatically label `cargo test -p active_job`, even when both share a normalized standard key. Repeated kills of one script plus a spare of another cannot teach an interpreter-wide kill preference. Tied, contradictory, or stale source evidence cannot supply a corroborating vote, and agreement must move the aggregate prior in that same direction. Up to 16 source summaries are retained per pattern; legacy generalized counts without source evidence wait for corroborating labels before transfer resumes. Explanations include `specificity` and `effective_sample_count` so you can see the scope and current strength of the learned evidence.

---

## Critical File Detection

Before killing any process, `pt` checks what files it has open. 20+ detection rules across 9 categories identify files that indicate active work in progress:

| Category | Examples | Strength | Kill Impact |
|----------|----------|:--------:|-------------|
| **SQLite WAL/Journal** | `.sqlite-wal`, `.db-journal` | Hard | Blocks kill — active transaction |
| **Git Locks** | `.git/index.lock`, `packed-refs.lock` | Hard | Blocks kill — repository corruption risk |
| **Git Rebase/Merge** | `rebase-merge/`, `MERGE_HEAD`, `CHERRY_PICK_HEAD` | Hard | Blocks kill — interactive operation |
| **System Package Locks** | `/var/lib/dpkg/lock`, `.rpm.lock`, `pacman/db.lck` | Hard | Blocks kill — package manager transaction |
| **Node Package Locks** | `.package-lock.json`, `.pnpm-lock.yaml` | Hard | Blocks kill — npm/pnpm/yarn install |
| **Cargo Locks** | `.cargo/registry/.package-cache-lock` | Hard | Blocks kill — cargo registry operation |
| **Database Files** | `.db`, `.sqlite3`, `.ldb`, `.mdb` | Soft | Warns — possible data loss |
| **Application Locks** | `.lock`, `.lck`, `/lock/` patterns | Soft | Warns — process may hold coordination lock |
| **Generic Writes** | Any file open for writing | Soft | Noted — contextual evaluation |

The planner, live policy revalidation, and destructive-action prechecks use the same critical-file classifications. A complete descriptor observation supplies both the writable-file count and critical-file findings; it verifies the process identity around the collection. On Linux the observation covers every task's descriptor table and rejects incomplete or changing evidence. On macOS it uses bounded `lsof` output and requires complete descriptor access, type, and name fields. Hard critical files always block Kill and Restart, independently of configurable generic count and advisory-lock gates. Soft classifications remain advisory unless another configured data-loss gate blocks the action. A saved plan never substitutes for the fresh apply-time observation.

---

## Workspace Detection

> **Status: library-only.** The resolver is implemented and tested but not used by plans or scoring yet.

The design: `pt` determines which git repository and worktree each process belongs to, providing project context for triage decisions:

1. Reads `/proc/[pid]/cwd` to get the process's working directory
2. Walks up the directory tree looking for `.git`
3. If `.git` is a file (git worktree), parses the `gitdir:` pointer and resolves back to the main repository root via `commondir`
4. Reads `HEAD` to determine branch status (on branch, detached HEAD, or corrupted)

This means `pt` can tell you "this stuck `cargo build` is in your `feature/auth` worktree of the `backend` repo," instead of just "PID 12345 is running cargo."

A process with a deleted CWD (the directory was removed while the process was running) gets an elevated suspicion score, since it's likely orphaned from a branch that was cleaned up.

---

## cgroup Integration

### CPU Throttling (Instead of Killing)

For processes classified as Useful-Bad (misbehaving but needed), `pt` can throttle CPU usage via cgroup controllers instead of killing:

```
Throttle formula: quota_us = max(target_fraction × period_us, 1000)

Example: 25% throttle = 25,000 µs quota per 100,000 µs period
         2 cores max  = 200,000 µs quota per 100,000 µs period
         Minimum      = 1,000 µs (prevents complete starvation)
```

| Aspect | cgroup v1 | cgroup v2 |
|--------|-----------|-----------|
| **Quota file** | `cpu.cfs_quota_us` + `cpu.cfs_period_us` | `cpu.max` (single file: `"quota period"`) |
| **Weight** | `cpu.shares` (relative) | `cpu.weight` (1-10000) |
| **Memory** | `memory.limit_in_bytes` | `memory.max` + `memory.high` |
| **Write order** | Period must be set before quota | Single atomic write |
| **Detection** | Hierarchy ID != 0 in `/proc/[pid]/cgroup` | Hierarchy ID = 0 |

`pt` detects cgroup v1, v2 and hybrid hierarchies. Mutation currently requires a
readable unified v2 hierarchy, a full matching process identity, the caller's
owner, and an exclusive leaf with no descendants. Direct runners also refuse
PID 1, invoking processes and protected infrastructure. Hybrid v1 fallbacks check
their own controller's leaf separately; pure v1 mutation is refused. Most
shell-launched dev processes share a cgroup and cannot be changed safely here.
These checks are snapshots; automatic creation of a dedicated target leaf is
not implemented.

### Restoring a recorded control

`agent apply` and interactive TUI control batches record durable undo receipts for Linux **Pause**, **Renice** and cgroup-v2
**Freeze, Unfreeze, Throttle, CapMemory, and Quarantine** actions. Each receipt saves the
original state before changing it: the job-control stop state for Pause, every thread's priority for Renice, or the
freezer request, CPU quota and period, memory soft limit, or requested cpuset for cgroup controls.
Receipts are bound to the complete saved plan, action ID and process incarnation. Priority receipts also
bind the PID namespace and each thread's birth time and owner; cgroup receipts
bind the boot, namespaces, mount and cgroup directory identity.

```bash
# Inspect the saved receipt without changing the process.
pt agent undo --session <id> --action-id <action-id>

# Revalidate the live target and restore the recorded value.
pt agent undo --session <id> --action-id <action-id> --confirm

# Select a particular execution attempt when needed.
pt agent undo --session <id> --action-id <action-id> --attempt-id <uuid> --confirm

# Inspect all recorded controls, then restore pending attempts newest first.
pt agent undo --session <id> --all
pt agent undo --session <id> --all --confirm
```

`--all` validates every receipt against the complete saved plan before the first
write and restores pending attempts in reverse execution order. A batch with
more than 64 pending attempts is refused; select individual actions instead. It
stops at the first failed restoration, preserving earlier results and listing
the remaining attempts; it does not claim to roll back a partially completed
batch. Settled receipts are skipped, so a later external stop or control change
cannot reuse old undo authority. Unsupported attempts and actions without
receipts remain explicit in the output. This restores recorded controls only;
it cannot undo termination or reconstruct unrecorded original state.
`--all` cannot be combined with `--action-id` or `--attempt-id`.

`--execute` is an alias for `--confirm`. Global `--dry-run` and `--shadow`
always keep this command read-only. Preview reports saved facts; confirmed
restoration checks current eligibility under the same execution lock as apply.

Restoration requires the original live process to remain identifiable. For
cgroup controls, its exclusive cgroup must also retain the recorded identity.
Undo refuses an unrelated value, changed scope, or a later unresolved control
operation. If the original value is already present, undo verifies it without
another write. Freezer undo also waits for the actual `cgroup.events` frozen
state, including when the request is already correct. A completed receipt cannot
authorize a second write after another actor changes the control again.

Pause restoration is available even after the applying command exits. It uses a
Linux pidfd bound to the original process and checks its PID namespace, birth
identity, owner and current job-control state before sending SIGCONT. If the
process was already stopped before apply, undo preserves that stop and sends no
signal. Tracing stops, missing or changed identities, and unreadable state are
refused. A known failure before signal delivery is recorded as `not_applied`:
its receipt remains inspectable but cannot authorize a resume or retain stop ownership.
An unresolved receipt for a previously running process requires a
currently observed job-control stop: a `prepared` record may precede a still
pending SIGSTOP, so an apparently running process cannot be treated as safely
restored. After a completed undo, a later stop cannot reuse the old receipt to
resume the process again. Explicit Resume actions respect active pause ownership;
use the original pause's `agent undo` command to release it. Staged termination
can still follow its pause and keeps the original receipt for inspection.

Quarantine undo restores the original requested CPU identities, including an
empty assignment that inherits CPUs from the parent. It checks that effective
CPUs remain nonempty and, for an explicit assignment, within the restored set.
It never writes the effective CPU list or replaces inherited intent with a
fixed snapshot of the parent's CPUs.

Memory-cap undo restores the original `memory.high` byte value or `max` only
while the same exclusive scope and expected current limit remain present. A
finite original value must still respect the current `memory.low` and
`memory.min` protections. An unrelated controller change prevents restoration.

Renice restoration checks every live thread against the receipt and restores
each thread's own previous nice value. New or reused threads, unreadable evidence,
or an unexpected priority prevent restoration. Recorded threads that have exited
need no priority change; a PID or thread ID alone cannot authorize restoration.
The kernel may require `CAP_SYS_NICE` or a sufficient `RLIMIT_NICE` allowance to
raise priority again. If it denies restoration, the command reports failure and
retains the receipt and any partial outcome for inspection. It never treats a
permission failure as a successful undo.

An unresolved durable receipt also reserves that physical control across
sessions. A different session, or an unjournaled TUI action, cannot replace it
until it has been restored. Within one session, later control operations must
be undone before earlier ones; undo does not guess the order from wall-clock
timestamps.

Receipts live in `action/reversals/` within the session. Execution state and
individual restoration attempts are retained separately. An interrupted
`prepared` receipt means the write may or may not have happened; it is not
reported as success. Failed post-write checks retain the receipt and report
the incomplete outcome. Missing prior state, old sessions without receipts,
and unsupported controls are refused instead of guessing a restoration value.
Plans with retained receipts keep their original bytes. To plan again, create
a new session by omitting `agent plan --session`; replacing the old plan would
invalidate the evidence needed for undo and verification.

**Inspect or recover controls across sessions.** You can inspect durable recovery
leases without planning another cleanup or starting the daemon:

```bash
pt --format json agent recover
pt --format json agent recover --confirm
```

The first command only reads the retained receipts. Its inventory distinguishes
waiting, due, retry-backoff, restored, previous-boot and blocked leases, with
their original action and process identity, deadlines and attempt counts.
A due lease still has to pass the live identity, isolation and ownership checks
before restoration. Older receipts without a lease remain eligible only for
explicit `agent undo`; inspection does not invent a deadline for them.

`--confirm` (or `--execute`) runs one bounded recovery pass for due controls,
holding the same execution-policy lock as apply and undo. It does not select or
execute new remediation actions. Successful, refused and interrupted restorations
retain the ordinary durable receipts. `--dry-run` and `--shadow` force inspection
even with confirmation, and `--robot` alone grants no restoration authority.

Each pass reports whether its discovery or execution budget was exhausted.
When `budget_exhausted` is true, supply the returned `next_session` as
`--after-session <session>` to continue; if no cursor is returned, retry without
`--after-session`. A partly processed session is retried so remaining controls
cannot be skipped. A complete page with no cursor marks the end of the scan.
Oversized or unreadable journals remain explicit incomplete results; use the
retained session and action IDs for targeted `agent undo` if needed. This command
does not change the daemon/apply continuation cursor. A partial pass, unreadable
journal or refused restoration returns a partial-failure status and preserves
the diagnostics for review.

**Expiring freezes, pauses and memory caps.** A new journaled Linux `Freeze` records a fixed
30-minute lease before changing `cgroup.freeze` from `0` to `1`. A new journaled
Linux `Pause` records the same lease before sending SIGSTOP to a previously
running process. New journaled `CapMemory` actions also record the lease before
lowering `memory.high`, then restore the exact original soft limit after expiry.
This covers interrupted or failed executions that may already have written the
cap. It never changes `memory.max`. The deadline uses the suspend-aware boot clock and records its
time namespace, so wall-clock adjustments cannot bring recovery forward.
Already frozen or stopped targets, old receipts without leases, and unjournaled
TUI actions acquire no automatic recovery authority. Older unleased memory caps
continue to require explicit `agent undo`. A pause known to have
failed before any signal attempt clears its lease; an interrupted or failed
attempt that may have delivered SIGSTOP retains its first recovery opportunity.

The running daemon attempts recovery after expiry, including ticks on which
normal planning is deferred by its overhead budget. Real `agent apply` and
confirmed TUI execution also attempt a bounded recovery pass before executing
their new actions. Agent output includes `freeze_recovery`; the TUI session
retains `action/freeze_recovery.json`. These existing report names cover freeze,
pause and memory-cap recovery. These invocations share an advisory
continuation cursor, so bounded passes advance through session history even
without a daemon. Recovery holds the same
execution lock as apply and undo, checks the original process identity, boot,
namespaces and, for cgroup actions, the isolated cgroup. It refuses conflicting
owners or changed controls. Memory-cap recovery also rechecks current
`memory.low`/`memory.min` protection and uses the same bounded, nonblocking
write as manual undo. Pause recovery requires a current job-control stop and sends SIGCONT
through a pidfd pinned to the original process. The shared recovery deadline
covers signal preflight, delivery and verification. It
retains the exact approved action in the receipt, so later plan-file changes
cannot strand that lease. Successful and refused restorations remain in the
durable journal, and daemon state retains the recovery report and continuation
cursor. Work is bounded per tick; lock contention, budget limits, and failed
identity checks are reported rather than claimed as successful restorations. No
background timer is created by `agent apply`: without a running recovery path,
the deadline alone does not restore a control. Dry-run, shadow,
and read-only inspection paths never perform recovery.

Refused automatic cgroup restorations use persisted exponential backoff, starting at one
minute and capped at one hour, with at most eight automatic attempts per lease.
Manual `agent undo` remains available afterward. Each pass inspects at most 64
sessions and 4,096 receipts, attempts at most 16 restorations, and stops starting
work after two seconds. The existing complete ownership check also has a
4,096-entry session-history ceiling; exceeding it reports an error and requires
attention instead of skipping ownership evidence.

Signal pauses allow at most one recorded automatic restoration attempt. Any
earlier manual or automatic restoration attempt blocks automatic retries: a
failed or interrupted SIGCONT may already have resumed the process, and the
same receipt must not automatically release a later independent stop. Inspect
the retained outcome and use explicit `agent undo` when restoration remains
uncertain. A completed restoration never authorizes another automatic resume.

`agent verify` distinguishes a **confirmed restoration** from a missing
original action effect. After a successful undo, it independently checks the
saved original control and current process/cgroup binding, then reports
`confirmed_restored` and counts that restored action separately. It does not
reapply the control or change either execution history. Pending or failed
attempts, conflicting owners, and missing or changed live evidence cannot earn
restoration credit. An original failed execution remains a failure.

Automatic session retention preserves sessions containing reversal evidence,
including completed restoration histories and incomplete or unreadable
receipts. Cleanup uses the execution lock so it cannot remove a session while
an action is preparing the state needed for undo.

On Linux, automatic retention advances in bounded batches when a session is
created. Each pass inspects at most 128 directory entries and 32 sessions,
visits at most 256 tree nodes, and stops starting work after 50 ms. The time
budget is checked between filesystem operations; it cannot bound a blocked
filesystem call. A durable cursor resumes discovery and partially removed
expired trees across CLI invocations, and the hourly throttle starts only
after a complete pass. Large plans and action journals are not loaded to
decide retention. Executing sessions, reversal evidence, unreadable or missing
manifests, and mounted directories remain preserved. Symlinks are not followed.
`PROCESS_TRIAGE_RETENTION=off` disables automatic retention; explicit manual
cleanup retains its existing behavior.

Each Linux TUI control batch saves an immutable child session before execution.
The TUI displays its undo preview command, and the parent session retains a link
under `action/control_sessions/`. Use that child session ID with `agent undo`
or `agent verify`. Later selections append to the parent's review history while
earlier child plans and receipts remain unchanged. Both sessions retain the
execution outcomes; global action history counts each child execution once.
It verifies the complete ordered records in both journals before omitting a
parent mirror. Missing or inconsistent child history returns an explicit error;
the parent-scoped timeline remains available for inspection.
The same durable workflow enables TUI memory caps when the existing kernel,
identity, controller and exclusive-cgroup checks permit them.

This command currently covers Linux signal pauses, thread priorities and cgroup-v2
freezer, CPU bandwidth, memory soft limits, and cpuset controls from `agent apply`
and TUI control batches. Hybrid v1 throttling and quarantine record that durable
undo is unsupported. Resume, service restart, macOS Pause and macOS Renice do not
capture these receipts. A bare Unquarantine action cannot reconstruct the old CPU
set; restore the recorded Quarantine action with `agent undo`.

### cpuset Quarantine

For extreme cases, `pt` can pin a process to a limited set of CPU cores via the cpuset controller, isolating it from the rest of the system without killing it.

---

## Action Recovery Trees

> **Status: library-only.** `agent apply` reports failed actions with their status; it does not consult these trees or retry automatically yet.

The design: when an action fails, consult a structured recovery tree with diagnosis and fallback options:

```
Kill action failed (Timeout)
 ├─ Diagnosis: "Process did not terminate within grace period"
 ├─ Alternative 1: Escalate to SIGKILL (requirements: process exists)
 ├─ Alternative 2: Investigate D-state (requirements: process in uninterruptible sleep)
 ├─ Alternative 3: Stop supervisor first, then retry kill
 └─ Alternative 4: Escalate to user for manual intervention
```

**Failure categories** with specific recovery strategies:

| Failure | Primary Recovery | Fallback |
|---------|-----------------|----------|
| Permission denied | Retry with elevated privileges | Escalate to user |
| Process not found | Verify goal achieved (may have exited) | Skip |
| Timeout | Escalate signal (SIGTERM → SIGKILL) | Investigate D-state |
| Supervisor conflict | Stop supervisor, mask unit, retry | Check for respawn |
| Identity mismatch | Abort (PID reused; wrong process) | Re-scan and re-plan |
| Resource conflict | Wait and retry with backoff | Skip |

These failure-recovery trees describe escalation and diagnosis. Explicit undo restores recorded controls; lease recovery conditionally releases expired, owned freeze requests and Linux signal pauses.

---

## Querying, Exporting, and Redacting Stored Telemetry

`query telemetry` reads a Parquet telemetry table, filters by event time and
optional session ID, and returns the newest matching rows across its partitions.
The default table is `audit`, the default range is `24h`, and the default limit
is 100 rows (maximum 10,000). The response reports scanned and matched row counts
and whether the result was truncated.

```bash
pt query telemetry --table audit --range 24h --limit 100 --format json
pt query telemetry --table outcomes --session "$SESSION_ID" --range 7d
pt telemetry export --table audit --range 7d --export-format json --output audit.json
pt telemetry export --table proc_samples --export-format parquet --output samples.parquet
pt telemetry redact --all --output ./telemetry-safe
pt telemetry --telemetry-dir ./telemetry-safe export --table audit --export-format json --output audit-safe.json
```

These commands accept `--telemetry-dir`. Available tables are `runs`,
`proc_samples`, `proc_features`, `proc_inference`, `outcomes`, `audit`, and
`signature_matches`. Export streams one table to Parquet, CSV, JSON, or JSONL;
without `--range` it includes all stored rows. Existing output files are
refused, and destinations must be outside the input telemetry directory.
A failed read or write does not publish a partial export.

`telemetry redact --all --output DIR` creates a private, queryable Parquet copy
of all seven tables using the `safe` sharing profile. `--profile minimal` is
also available. Text and embedded JSON pass through the redaction engine;
numeric, boolean, and null values retain their types. One fresh pseudonymization
key is shared across the copy so related identifiers still join within it;
identifier pseudonyms differ between copies. The original lake is unchanged. The output
directory must be new and outside the source lake, and is published only after
every table succeeds. The command reports file, row, and redacted-value counts.

These commands read data already present in the Parquet lake. Normal triage
sessions still use JSON/JSONL artifacts, and shadow observations use their
separate storage; this feature does not enable the library-only recorder below.
Single-table exports preserve the stored values and redaction. To apply a new
sharing profile, first create a redacted copy and export or query that copy.
Use a safe session bundle when sharing session evidence. Arbitrary query
expressions and in-place redaction remain unavailable.

## Telemetry: Lock-Free Event Recording

> **Status: library-only.** The `pt-telemetry` crate contains the disruptor below; shipped commands record sessions as JSON/JSONL files and shadow observations through shadow storage, not through this ring buffer.

The design uses an **LMAX Disruptor**, a lock-free, wait-free ring buffer designed for ultra-low-latency event recording:

```
Producer (triage loop) ──→ [Ring Buffer] ──→ Consumer (Parquet writer)
                               ↑
                        Pre-allocated, fixed-size
                        Cache-line aligned (64 bytes)
                        Power-of-2 capacity
                        Bitmask indexing (no modulo)
```

**Why a disruptor instead of a channel?**
- **Zero allocation**: All event slots are pre-allocated at startup. No heap allocation during triage.
- **No contention**: Producer and consumer sequences are on separate cache lines (64-byte alignment via `#[repr(align(64))]`), eliminating false sharing.
- **Wait-free**: Producer never blocks. If the buffer is full, the event is simply dropped. Telemetry should never slow down triage decisions.
- **Bitmask indexing**: Capacity is always a power of 2, so `index = sequence & (capacity - 1)` avoids expensive modulo operations.

Events are fixed-size structs (timestamp + event type + PID + 128-byte detail buffer) written to Apache Parquet via Arrow schemas for efficient columnar analytics.

---

## Bundle Format Internals

A `.ptb` file is a ZIP archive (optionally encrypted) containing a manifest and session artifacts:

```
session.ptb (ZIP or encrypted envelope)
├── manifest.json       # Bundle metadata + file checksums
├── session/manifest.json       # Session metadata
├── session/context.json        # Host / run context
├── scan/inventory.json         # Redacted process state
├── inference/results.json      # Four-class posteriors
├── plan.json                   # Executable plan and recorded evidence
├── scan/provenance.json        # Process provenance graph, when recorded
├── scan/provenance_audit.json  # Provenance export audit, when recorded
├── logs/outcomes.jsonl         # Recorded action outcomes
└── logs/session.jsonl          # Session event log
```

Safe exports sanitize JSON and JSONL before checksums are computed. Minimal exports
contain only available aggregate counts in `summary.json`. Opaque telemetry and
process dumps require an explicit forensic export until a format-specific sanitizer
is available; safe exports refuse them before creating the destination file.

### Encryption Envelope

When encrypted, the ZIP payload is wrapped in a `PTBENC01` envelope:

```
[8 bytes:  "PTBENC01"]        Magic header
[4 bytes:  KDF iterations]    PBKDF2 iteration count (default 100,000)
[16 bytes: salt]              Random salt for key derivation
[12 bytes: nonce]             Random nonce for ChaCha20
[rest:     ciphertext]        ChaCha20-Poly1305 authenticated ciphertext
```

Key derivation uses PBKDF2-HMAC-SHA256 with 100,000 iterations. The resulting 256-bit key feeds ChaCha20-Poly1305 for authenticated encryption. The 16-byte Poly1305 tag provides tamper detection.

### Integrity Verification

Every file in the bundle has a SHA-256 checksum in the manifest. The reader verifies checksums on load and rejects bundles with mismatched hashes. Maximum bundle size for in-memory reading is 100MB (prevents OOM on malicious files).

---

## Numerical Stability

All Bayesian computation happens in **log-domain** to prevent the floating-point catastrophes that plague naive probability implementations:

**The problem**: Multiplying many small probabilities (e.g., `0.001 * 0.002 * 0.0003 * ...`) underflows to zero in IEEE 754 double precision. Dividing by the sum of such products for normalization produces 0/0 = NaN.

**The solution**: Work with log-probabilities throughout:
- Multiplication becomes addition: `log(a * b) = log(a) + log(b)`
- Normalization uses log-sum-exp: `log(sum(exp(x_i))) = max(x) + log(sum(exp(x_i - max(x))))`
- The max-subtraction trick ensures the largest exponent is `exp(0) = 1`, preventing overflow

The `pt-math` crate provides `log_sum_exp`, `log_beta_pdf`, `log_gamma`, `gamma_log_pdf`, and `normalize_log_probs`, all numerically stable. The implementation has been validated with 21 stress tests covering 1000+ parameter combinations with zero panics.

---

## Mathematical Foundations

The inference engine is backed by formal mathematical guarantees documented in [docs/math/PROOFS.md](docs/math/PROOFS.md):

| Guarantee | Method | Invariant |
|-----------|--------|-----------|
| Posterior sums to 1 | Log-sum-exp normalization | `sum P(C\|x) = 1` |
| FDR control (fleet plans) | Bayesian expected FDR | `E[FDP \| x] <= alpha` (as good as the posterior's calibration) |
| Numerical stability | Log-domain arithmetic | No overflow/underflow |

Library-only (not applied by any command yet): Mondrian conformal coverage, M/M/1 stall probabilities, Chandy-Lamport consistent cuts.

---

## Decision Theory Deep Dive

The decision engine goes far beyond simple threshold-based kill/spare. It implements a full decision-theoretic framework:

### Expected Loss Minimization

For each candidate, `pt` computes the expected loss for all 8 possible actions under the current posterior:

```
E[L(action)] = sum_c P(c | evidence) * L(action, c)
```

The loss matrix encodes domain knowledge. With the defaults, killing a useful process costs 500, keeping an abandoned one costs 5, and killing an abandoned one costs 0.1. Reversible actions (renice/pause/throttle) on an abandoned process cost 3.5–4.5, because they leave its memory, ports and locks held. So Kill wins only when P(useful) is below roughly 0.7%. The action with minimum expected loss wins.

The displayed **score** is `100 × P(abandoned or zombie)`. It measures how suspicious a process is, not how confident the model is about some class.

### Value of Information

Before committing to an action, `pt` evaluates whether gathering more evidence
would improve the decision enough to justify its cost. On Linux, both `agent plan` and the
interactive TUI now collect worthwhile deep evidence automatically, after
protection, process-age, and requested-PID filtering. Probe selection uses the
same process-specific loss model and feasible actions as that workflow.

`--probe-budget-ms` gives the entire selected batch one collection budget
(default **3000 ms**). `--deep` includes every eligible candidate while retaining
that budget; `--probe-budget-ms 0` disables deep probing. The global `--timeout`
can shorten the probe budget. Other planning phases and output are outside this
limit. Empty selections do not start a worker.

Completed records survive a collection timeout, but they enter scoring only
after matching the original process identity and passing fresh revalidation.
Missing network, I/O, queue, and GPU evidence stays unknown. Plans preserve the
collection report in `summary.deep_collection` and identify each candidate's
probe coverage in `deep_probe`. This report also accompanies brief/minimal
structured output. The TUI shows collection caveats for selected rows and saves
the report in `system_state.deep_collection`. Skipped or identity-rejected
processes produce partial coverage, including when every collection attempt
finished; unfinished GPU enrichment is reported separately.

The library framework models 9 probe types:

| Probe | Cost | What It Reveals |
|-------|------|-----------------|
| Wait 5 min | ~5 min | Whether CPU/IO patterns change |
| Wait 15 min | ~15 min | Longer behavioral observation |
| Quick scan | ~1 sec | Basic process state |
| Deep scan | ~30 sec | Full /proc inspection |
| Stack sample | ~2 sec | Thread backtraces |
| Strace | ~5 sec | System call activity |
| Network snapshot | ~3 sec | Socket states and queue depths |
| I/O snapshot | ~2 sec | Read/write rates |
| Cgroup inspect | ~1 sec | Resource limits and usage |

The runtime ledger uses `expected_loss_after_probe - current_expected_loss + probe_cost`,
so a finite **negative** value favors probing. The command batch prioritizes the
most negative deep-scan values and uses PID order to break ties. The library
also exposes cost-aware probe scheduling for its other probe types.

### FDR Control for Multiple Kill Decisions

Single-host plans enforce the configured Bayesian risk limit before selecting
executable kills or supervisor restarts. Each selected target's posterior null
probability must be at most `alpha`, which also bounds the modeled expected false-discovery proportion
of **any subset** of those targets. This conservative rule matters when a target
exits, fails a live safety check, or is omitted by manual selection or resume:
a very low-risk process cannot subsidize a riskier kill that might execute alone.
No independence assumption is needed for this posterior expectation, but its
accuracy still depends on the model and calibration. It is not a frequentist or
anytime-valid statistical guarantee.

The plan's `recommendations.fdr_control` reports the initial candidate gate and
the final executable selection separately, including the method actually
applied (`subset_safe_bayes_expected_fdr`), null classes, per-target decisions,
and expected FDR. `kill_set_fdr_estimate` retains the descriptive mean of
1 − P(abandoned or zombie). Apply reports both policy checks and gives rejected
actions `check: "fdr_control"` outcomes without signalling them.

Fleet planning additionally checks each locally permitted kill against
`--max-fdr`, and fleet apply independently validates the actual action posteriors
before dispatch. A partial remote execution therefore retains the ceiling on
recorded per-target risk. This remains a model estimate and does not confirm
unknown remote outcomes. The e-value library procedures require genuine
e-values; posteriors are never converted into fabricated p-values or e-values.

### Contextual Bandits for Action Selection (library-only)

Not used by any command yet. The design: for processes where the optimal action is uncertain, use a LinUCB contextual bandit with ridge regression per-action models. This balances exploitation (take the action with best historical outcomes) against exploration (try actions we're uncertain about to gather data).

### Gittins Index for Probe Scheduling (library-only)

Not used by any command yet. The Wonham filter (continuous-time Bayesian filter using matrix exponential `exp(Q * dt)`) estimates the current regime, and the Gittins index computes the optimal probe order under discounted rewards. This determines whether to invest time in a deeper scan or commit to an action now.

---

## Fuzz Testing

16 fuzz targets exercise every parser that touches external input:

```bash
# Run a fuzz target (requires cargo-fuzz)
cargo fuzz run fuzz_proc_stat
```

| Target | What It Fuzzes |
|--------|---------------|
| `fuzz_proc_stat` | `/proc/[pid]/stat` parser |
| `fuzz_proc_io` | `/proc/[pid]/io` parser |
| `fuzz_proc_sched` | `/proc/[pid]/sched` parser |
| `fuzz_proc_schedstat` | `/proc/[pid]/schedstat` parser |
| `fuzz_proc_statm` | `/proc/[pid]/statm` parser |
| `fuzz_proc_cgroup` | `/proc/[pid]/cgroup` parser |
| `fuzz_proc_environ` | `/proc/[pid]/environ` parser |
| `fuzz_network_tcp` | `/proc/net/tcp` parser |
| `fuzz_network_udp` | `/proc/net/udp` parser |
| `fuzz_network_unix` | `/proc/net/unix` parser |
| `fuzz_psi` | `/proc/pressure/*` parser (accepted readings hold only valid percentages) |
| `fuzz_meminfo` | `/proc/meminfo` parser |
| `fuzz_vmstat` | `/proc/vmstat` parser |
| `fuzz_bundle_reader` | `.ptb` bundle format parser |
| `fuzz_config_policy` | `policy.json` deserializer |
| `fuzz_config_priors` | `priors.json` deserializer |

Every `/proc` parser must handle arbitrary garbage input without panicking or corrupting state.

---

## Scenario Configurations

Ready-to-use profiles in [examples/configs/](examples/configs/):

| Profile | Use Case | Min Age | Robot Mode | Robot max kills / per-run limit |
|---------|----------|---------|:----------:|-----------|
| `developer.json` | Dev-machine cleanup | 30 min | Off | 15 / 20 |
| `server.json` | Conservative production | 4 hours | Off | 3 / 5 |
| `ci.json` | CI/CD automation | 1 hour | On | 10 / 10 |

`fleet.json` and `fleet.inventory.json` are fleet host-discovery configs, not policies.

```bash
pt-core config validate examples/configs/developer.json --format summary
```

---

## Troubleshooting

### "No candidates found"

Expected on clean systems! `pt` won't invent problems. Check: minimum age threshold is 1 hour by default. To lower it:

```bash
pt agent plan --min-age 60  # 1 minute instead of 1 hour
```

### Permission errors

```bash
sudo setcap cap_sys_ptrace=ep $(which pt-core)  # Grant /proc access
sudo pt deep                                      # Or run elevated
```

### "pt-core not found"

```bash
curl -fsSL https://raw.githubusercontent.com/Dicklesworthstone/process_triage/main/install.sh | bash
ls -la ~/.local/bin/pt-core
```

### TUI won't run

The TUI needs an interactive terminal; in scripts, CI or agent sessions `pt run`
exits with code 11 and points to `pt agent plan`. It also needs the `ui` feature,
which is on by default (only `--no-default-features` builds lack it):

```bash
cargo run -p pt-core -- run
```

---

## Limitations

- **Linux-first**: `/proc` parsing, cgroup limits, io_uring probes and GPU deep evidence require Linux. macOS deep scans collect native identities, open files, TCP/UDP sockets and launchd domain observations, with bounded collection and explicit partial results as described above. Actions on macOS: kill, pause/resume and renice run (identity is revalidated to the microsecond immediately before each signal; there is no pidfd, so a tiny PID-reuse window remains), while freeze/throttle/quarantine need cgroups and are Linux-only. Session safety (same session, session leader, parent shell, SSH chain), the macOS protection model and the data-loss gate (via `lsof`, failing closed) all apply on macOS.
- **No Windows native**: Windows support is via WSL2 only.
- **Uncalibrated posterior**: the posterior is deliberately conservative and not yet calibrated against labeled outcomes, so `kill` recommendations are rare; most candidates come back as `pause` or `review`. Robot mode gates on the posterior only (no conformal gate is applied yet).
- **Cross-host dependencies**: Opt-in SSH endpoint pairing protects observed session owners and their recorded workloads during fleet planning and apply. Missing peers remain unknown. General service dependency coordination and synchronized distributed snapshots are not implemented.
- **No automatic retry or rollback**: `pt` reports failed actions and requires a fresh reviewed action to retry. Explicit restart supports only the isolated current-user systemd services described above. A timed-out manager command may still have an outstanding job; inspect the service before retrying. Other supervised workloads remain protected.
- **Library-only modules**: many advanced models and collectors in the workspace (see [Experimental Library Models](#experimental-library-models)) are tested but not wired into commands yet.

---

## FAQ

**Q: Will `pt` ever kill something it shouldn't?**
It is built to avoid that. Interactive mode always asks for confirmation. Robot mode is off by default and, when enabled, needs `--yes`, 95%+ posterior for the event that justifies the action, RSS and kill-count limits, and live pre-checks (identity, protection, session safety, data-loss gate) immediately before each action. Protected processes are never candidates. It is still software: start with `pt agent plan` and review what it proposes.

**Q: How does it learn from my decisions?**
Successful direct kills you individually select in the TUI, individually unselected rows you confirm as spared, and verdicts you give with `pt agent label --kill|--spare` are saved to `decisions.json`. You can confirm spare feedback with `e` even when no actions are selected. Default recommendations, goal selections, select-all, and bulk confirmation do not become human labels. Refresh clears per-row judgments, and confirmation binds them to that scan's selection. When `pt` sees a similar command pattern again, it replaces the prior with one learned from those counts (see "How pt Learns From Your Decisions"). Robot/agent applies are not learned from.

**Q: Does it phone home?**
No. All data stays on your machine. No telemetry, no analytics, no network calls except `install.sh`/`pt update` downloading releases and SSH to your own hosts in fleet mode.

**Q: Can I use it in CI/CD?**
Yes. `pt agent plan --format json` produces structured output with exit codes. Set `robot_mode.enabled = true` in `policy.json` and configure safety gates appropriately.

**Q: What's the "Galaxy-Brain" mode?**
The evidence ledger's detailed view that shows every Bayes factor, every evidence term contribution, and the full posterior computation. Available via `pt agent explain --session <id> --pids <pid> --galaxy-brain` and in the TUI.

**Q: How is this different from `kill -9`?**
`pt` tells you *what* to kill and *why*, with confidence scores and impact estimates. It also uses staged signals (SIGTERM first), validates process identity to prevent PID-reuse mistakes, and logs everything for audit.

**Q: Why a Bayesian posterior instead of a simple heuristic?**
Simple heuristics work for obvious cases (zombie processes, 0% CPU for hours). The interesting cases are ambiguous: a process using 2% CPU might be doing useful background work or might be a stuck event loop. A posterior combines weak signals consistently, says how uncertain it is, and lets the action choice weigh the cost of being wrong. Richer models (change points, regime switching, queueing) exist in the library and will be wired in only where they measurably improve decisions.

**Q: What happens if `pt` kills a supervised process?**
It won't in normal use: processes classified as systemd services or container workloads are protected, and database/web servers and their workers are protected by name and ancestry. A verified terminal-pane workload inside a mux service is evaluated separately from its protected server. `pt agent verify --check-respawn` reports whether a killed process came back.

**Q: How does provenance-aware blast radius differ from just counting child processes?**
On Linux it also traces *shared resources*: two processes that share a lockfile, a TCP listener on the same port, or a pidfile are connected even without a parent-child relationship, and a large shared footprint lowers the abandonment posterior. Plans also report each candidate's direct child count.

**Q: Can I tune the Bayesian priors?**
Yes. Edit `~/.config/process_triage/priors.json`. Each of the four classes (Useful, Useful-Bad, Abandoned, Zombie) has configurable Beta distribution parameters for CPU, orphan status, TTY, network activity, I/O activity, queue saturation, and runtime (Gamma distribution). The defaults work well for development machines; production servers may want higher `useful.prior_prob`.

**Q: What's TOON output format?**
TOON is a token-optimized structured output format designed for AI agents. It's more compact than JSON (fewer tokens for the same information), making it cheaper to consume in LLM contexts. Use `pt agent plan --format toon` or set `PT_OUTPUT_FORMAT=toon`.

**Q: Does `pt` detect stalled sockets?**
In the TUI, when it collects deep evidence for a candidate: a socket backlog with a high estimated stall probability, more than 4 KB queued, or no I/O becomes a `queue_saturated` evidence term favoring Useful-Bad. `agent plan` does not use it yet. A fuller M/M/1 + EWMA model exists in the library only.

---

## About Contributions

Please don't take this the wrong way, but I do not accept outside contributions for any of my projects. I simply don't have the mental bandwidth to review anything, and it's my name on the thing, so I'm responsible for any problems it causes; thus, the risk-reward is highly asymmetric from my perspective. I'd also have to worry about other "stakeholders," which seems unwise for tools I mostly make for myself for free. Feel free to submit issues, and even PRs if you want to illustrate a proposed fix, but know I won't merge them directly. Instead, I'll have Claude or Codex review submissions via `gh` and independently decide whether and how to address them. Bug reports in particular are welcome. Sorry if this offends, but I want to avoid wasted time and hurt feelings. I understand this isn't in sync with the prevailing open-source ethos that seeks community contributions, but it's the only way I can move at this velocity and keep my sanity.

---

## Origins

Created by **Jeffrey Emanuel** after a session where 23 stuck `bun test` workers and a 31GB Hyprland instance brought a 64-core workstation to its knees. Manual process hunting is tedious; statistical inference should do the work.

---

## License

MIT License (with OpenAI/Anthropic Rider) — see [LICENSE](LICENSE) for details.

---

<div align="center">

Built with Rust, Bash, and hard-won frustration.

[Documentation](docs/) · [Tutorials](docs/tutorials/README.md) · [Architecture](docs/architecture/README.md) · [ADRs](docs/adr/) · [Demos](docs/demos/README.md) · [Agent Guide](docs/AGENT_INTEGRATION_GUIDE.md) · [Math Proofs](docs/math/PROOFS.md) · [Issues](https://github.com/Dicklesworthstone/process_triage/issues)

</div>
