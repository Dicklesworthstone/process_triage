# Fixture Governance

This repo uses deterministic, redacted fixtures for no-mock and E2E tests. Each fixture set lives under
`test/fixtures/<domain>/` and includes a `fixture_manifest.json` with checksums and metadata.

## Layout

```
test/fixtures/
├── config/
│   ├── fixture_manifest.json
│   ├── logs/fixture_capture.jsonl
│   └── *.json
├── pt-core/
│   ├── fixture_manifest.json
│   ├── logs/fixture_capture.jsonl
│   └── *.json
└── manifest_examples/
    ├── fixture_manifest.json
    ├── logs/fixture_capture.jsonl
    └── <suite>/...
```

## Manifest Schema

Schema location:
- `specs/schemas/fixture-manifest.schema.json`

Validation command:
```bash
scripts/validate_fixture_manifest.py test/fixtures/<domain>/fixture_manifest.json
```

## Capture / Refresh

Use the capture script to (re)generate manifests deterministically:

```bash
python3 scripts/fixture_capture.py test/fixtures/config \
  --fixture-id config-YYYYMMDD \
  --domain config \
  --description "Config priors/policy fixtures" \
  --origin manual-copy \
  --command "cp crates/pt-config/tests/fixtures/*.json test/fixtures/config/" \
  --source-path "crates/pt-config/tests/fixtures" \
  --tool-version "pt=$(cat VERSION)" \
  --tool-version "schema=fixture-manifest@1" \
  --redaction-profile safe \
  --exclude "logs/*"
```

A JSONL log entry is appended to `logs/fixture_capture.jsonl` with:
- `event`
- `timestamp`
- `fixture_id`
- `duration_ms`
- `artifacts[]`

## Redaction Rules

The capture tool normalizes common sensitive values in metadata:
- Home paths: `/home/<user>` or `/Users/<user>` → `/home/USER`
- UUIDs: `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx` → `<UUID>`
- Long hex identifiers (>= 32 chars) → `<HEX>`

Fixtures themselves must already be redacted; the manifest validator enforces redaction for
metadata fields (`source.command`, `source.paths`).

## Private live replay recordings and scoring

Record a live census and its scoring observations, then evaluate that recording
without inspecting the replay machine's processes:

```bash
nice -n 19 pt-core scan --format json --record-replay /private/path/scan.json
pt-core scan --replay-scores /private/path/scan.json --format json
```

Recording uses one shared 500 ms activity window by default. Set
`--record-replay-window-ms 0` to use lifetime CPU observations without waiting
for an activity window, or choose a window up to 60,000 ms. This option requires
`--record-replay`. Expensive activity and provenance probes are collected only
for processes eligible under the capture's policy. The complete unfiltered
inventory is retained, including protected, young, and unavailable processes.
Placement and scoring observations are checked against process identities
during capture. Deep scans cannot use this option.

The snapshot contains raw commands, identities, placement, activity, and derived
provenance scoring inputs. It is a **private recording, not a redacted fixture**.
The destination must be new: an existing file or symlink is refused. On Unix it
is created with at most owner read/write permissions. If writing fails, the
command fails and retains any partial file for inspection. Neither recording nor
scoring replay executes process actions.

### What scoring replay evaluates

`--replay-scores` uses the same scorer and protection rules as production, with
the recorded observations supplied explicitly. It does not read live PIDs,
cgroups, service managers, or activity counters. Use `--config DIR` to select
the configuration to evaluate; current priors, signatures, human verdicts, and
their current decay are applied. Historical configuration and the original
evaluation time are not reconstructed.

The JSON report is under `replay`. It includes `population_size`, counts for
`scored`, `protected`, `too_young`, and `unavailable`, and one row in
`processes` for every captured process. Scored rows include the posterior,
evidence ledger, prior source, and matched signature. The four status counts sum
to the retained population. Selecting a broader policy later does not manufacture
observations for processes that were not probed during capture: those rows stay
unavailable when their recorded inputs are insufficient. JSONL emits the full
report as one JSON line.

Replay requires a complete, identity-consistent scoring context from the same
operating system. Inventory-only snapshots still load through `load_snapshot`
and `ReplaySnapshot::to_scan_result`, but are rejected by `--replay-scores`.
Incomplete or mismatched context is rejected rather than replaced by live data.
The `anonymize` helper discards scoring context because hashing commands changes
signature matching and cannot establish faithful scoring equivalence.

### Scope and regression coverage

This command is explicitly **scoring only**. It does not generate action
recommendations, apply tree safety or live execution prechecks, authorize
supervisor restarts, or claim kill/review accuracy. Services still require fresh
live restart eligibility, so replay does not waive their placement protection.
Derived provenance terms are replayed; raw collectors and provenance classifiers
are not rerun.

The CLI regressions in `cli_formats::replay_recording` cover the exact live
inventory, private permissions, existing-file/symlink preservation, offline
scoring, complete population accounting, current-policy reevaluation, JSONL,
and refusal of unsupported or incomplete inputs. Core regressions cover shared
scoring, signature and human-prior precedence, identity matching, and omitted
observations.

Redact and review recordings before sharing or committing them, then use the
manifest and redaction checks above. Raw collector capture/injection, redacted
decision equivalence, and full `agent plan` action parity remain acceptance
work for `bd-l3s5.1` and related replay beads.

## Reviewed captures and paired score evaluation

Create a private review template from a captured census:

```bash
pt-core replay label-template --snapshot /private/path/scan.json \
  --output /private/path/scan.labels.json --host-id dev-box --split holdout
```

The template retains every process identity and leaves every verdict unknown.
Review the capture independently and fill in explicit useful/abandoned judgments
with the required reviewer, timestamp, and rationale. An abandoned judgment here
labels the model's combined abandoned-or-zombie event; it does not authorize an
action. Keep unknown rows in the document. Neither regex matches, current model
recommendations, successful kills, nor disappearing PIDs supply labels.

The review document binds to the complete capture with a stable SHA-256 digest.
Evaluation rejects a different capture, changed identities, duplicate entries,
and missing census rows. Review files contain raw process details and use private,
non-overwriting creation just like captures.

Compare two configurations against the same observations and reviewed labels:

```bash
pt-core --config /private/candidate-config replay evaluate \
  --snapshot /private/path/scan.json --labels /private/path/scan.labels.json \
  --baseline-config /private/incumbent-config --format json
```

Both models use the production scorer in the same invocation. The report keeps
the complete population, label coverage, and both models' protection/unavailable
outcomes. Paired metrics use the same labeled processes scored by both models;
coverage losses remain visible when a changed policy excludes a difficult case.
Unreadable or invalid learned-verdict and user-signature inputs are rejected so
an incomplete model cannot silently replace either configuration.
The existing calibration sample-support requirements remain in force, and
insufficient support is reported without fabricated metrics. Lower Brier score
and log loss indicate better probability predictions on the evaluated labels.

Use `comparison.by_baseline_signature_category` to see where a configuration
change helps or hurts. Each category reports its full census and review coverage,
plus both configurations’ ten-bin reliability curves, expected calibration error
(ECE), Brier score, and log loss when the category has sufficient paired labels
of both classes. The baseline assigns each process to the category of the
signature its scorer matched. `unmatched` contains scored processes without a
matching signature. `unscored` contains processes the baseline could not score,
including protected and too-young processes. Every census row belongs to exactly
one group. A process stays in its baseline group even if the candidate matches
a different category or drops its score. The two category fields on each process
row and its score statuses show those changes. The text report lists category
coverage and ECE. These are descriptive comparisons on the supplied reviews.

The host identifier and training/holdout split are declarations supplied by the
reviewer. A single-capture comparison does not establish that a model's training
data excluded that host. Record the split honestly and retain the model and
capture fingerprints when comparing results across hosts. Both configurations
evaluate learned-prior decay at one shared timestamp. This command does not
reconstruct historical model state or write labels into the learned decision
store.

These are score-level comparisons. They do not measure final KILL/REVIEW
precision, zombie-routing quality, or a false-kill guarantee; those require the
full production decision replay and independent fleet corpus described above.

## Audit final actions over a recorded census

Record the final plan together with the full observed process census, then create
an independent review document from that capture.

```bash
pt-core agent plan --format json --record-replay /private/plan-capture.json
pt-core replay label-template --snapshot /private/plan-capture.json \
  --output /private/plan-labels.json --host-id worker-a --split holdout
pt-core replay audit-plan --snapshot /private/plan-capture.json \
  --labels /private/plan-labels.json --min-parent-routing-recall 1 --format json
```

Review every process using evidence from the capture time. Mark independently
protected processes with `must_not_act`. The audit requires at least one such
review. Optional `should_kill` labels measure final executable kill precision and
recall, including expected kills omitted from the final plan. Set
`--min-kill-precision 0.95` to require at least 95% of selected kill targets
to be independently judged eligible. With outstanding reviews the audit checks
the full range of possible precision. If the lower bound meets the minimum, the
precision requirement passes. If even the upper bound misses, the audit returns
`below_kill_precision` (exit 5). When the reviews could change the outcome or
there are no selected kill targets, it returns `incomplete` (exit 3). A protected
target still triggers a policy violation regardless of the requested floor.

Use `--min-census-kill-recall 0.8` on `replay audit-plan` or `replay audit-corpus`
when both selected and omitted targets have outstanding eligibility reviews.
`--min-kill-recall` measures recall among confirmed eligible targets. The census
floor checks every possible completion of the missing `should_kill` labels.
Reviews that require a parent-directed restart or prohibit disruption establish
that the target is ineligible for direct kill. The lower endpoint treats every
unreviewed omission as a missed eligible kill
and every unreviewed selection as ineligible. The upper endpoint reverses those
assignments. A capture with one confirmed eligible kill selected and nine
unreviewed omissions has reviewed recall 1.0 and census recall bounds [0.1, 1.0].
The audit passes the census floor when the lower endpoint reaches it, returns
`below_census_kill_recall` (exit 5) when the upper endpoint falls short,
and returns `incomplete` (exit 3) when reviews could change the answer.
Without a confirmed eligible target the denominator may be zero, so even a
requested minimum of zero is incomplete. In a corpus the audit pools counts of
process observations before computing bounds. A capture of the same birth at a
later time counts as another reviewed or unreviewed opportunity.

For a zombie that should receive a parent-directed restart, set its
`should_route_parent` to a `ProcessIdentity` object using the parent's census
`pid`, `start_id` and `uid`, with `quality` set to `Full` for a complete kernel
birth identity and the recorded `pgid`/`sid` when available.
Supply the reviewer, timestamp and independent rationale. The expectation must
name that zombie's observed parent incarnation, which must also be present in the
census and eligible for disruption under the independent labels. A routing label
can leave the binary `verdict` null.

Routing recall counts each reviewed zombie once. A correct remedy includes an
executable parent-directed restart and targets the expected parent in every
stage. Blocked or absent remedies count as missing. Direct interventions on the
zombie, wrong parents and incompatible routes count as incorrect. The report
retains these outcomes and action IDs, plus the number of routed zombies with
no independent expectation. Unlabeled zombies stay outside the recall denominator.
The audit verifies both source and target incarnations against the recorded
census without consulting current PIDs.

Incorrect routing or an intervention on a protected process fails the audit.
The optional minimum routing recall also fails when too many expected remedies
are missing. A requested recall floor with no routing labels yields an incomplete
result, as do skipped decisions or scan warnings. The audit describes the saved
decision and does not establish that a parent restart succeeded.

### Audit several recorded censuses together

Use `pt-core replay audit-corpus` to measure a set of plans against their full
captured process inventories. Create a manifest beside the capture and review
files. Relative paths resolve from the manifest directory.

```json
{
  "split": "holdout",
  "captures": [
    {"snapshot": "build-a.json", "labels": "build-a-reviews.json"},
    {"snapshot": "build-b.json", "labels": "build-b-reviews.json"}
  ]
}
```

```bash
pt-core replay audit-corpus --manifest /private/holdout.json \
  --min-kill-precision 0.95 --min-kill-recall 0.8 --format json
```

Each review must match its own capture and the manifest's declared split. Every
capture needs an independently marked protected process. The audit rejects duplicate
captures, repeated sessions on a declared or recorded host and conflicting host
names for a known boot. The machine-readable report retains the findings for each capture.
A protected intervention or wrong parent route anywhere in the corpus fails the
audit. A skipped decision or scan warning in any capture makes the corpus incomplete.

Precision and recall use pooled counts of process observations. A missed kill
on a process omitted from a plan still contributes to the recall denominator.
Unreviewed kill targets widen the precision bounds. A process observed in two
distinct sessions contributes once to each session. Host counts and training or
holdout membership reflect the reviewers' declarations.

### Measure the risk of an unwanted final kill

Both `replay audit-plan` and `replay audit-corpus` accept
`--max-false-kill-risk`. For example, this command checks a 1% ceiling on a
declared holdout corpus.

```bash
pt-core replay audit-corpus --manifest /private/holdout.json \
  --max-false-kill-risk 0.01 --format json
```

The `false_kill_risk` report measures selection for an executable final kill.
Each distinct process birth counts once, including across sessions. Any reviewed
unwanted selection makes that birth an error. If every selection of a birth was
reviewed as appropriate it counts as a success. Other births remain unresolved.

The report uses a uniform Beta(1,1) prior. Given `n` distinct births and `k`
errors, it computes the 95th percentile of Beta(1+k, 1+n-k). Outstanding reviews
produce two possible upper limits by treating all unresolved births as successes
and then as errors. The ceiling passes only when even the higher upper limit
meets it. A crossing range, an empty selection, or an identity that cannot be
bound to a captured boot gives an incomplete result (exit 3). If even the lower
limit exceeds the ceiling, the audit reports `above_false_kill_risk_limit`
(exit 5). Existing protected-process violations still take precedence.

For example, 298 independent, fully reviewed process births with zero errors
put the 95% upper limit just below 1%. Repeating the same 298 targets in another
capture leaves that limit unchanged. The posterior assumes exchangeable trials
and independent reviews. Sampling many processes from a single workload can
limit how well the estimate transfers to other hosts. The audit is offline
and leaves robot thresholds and policies unchanged.

## Independent review of a saved production plan

The fleet harness can measure the final recommendations and executable stages that
`pt-core agent plan` actually produced. Use the full, private session artifact
`decision/plan.json` or the full plan saved by a fleet run. A review belongs to the
exact bytes of one artifact. Keep both the commands and the human evidence on the
machine where review is authorized.

```bash
python3 scripts/fleet_reality_e2e.py --audit-plan "$plan" --write-review-template "$review"
# Edit the review privately using independent evidence from the time of the plan.
python3 scripts/fleet_reality_e2e.py --audit-plan "$plan" --review-labels "$review" --top-k 10
```

Template creation writes a new owner-only file containing identity, command and
empty label fields, in PID order and without scores or recommendations. It covers
returned candidates and the actual targets of unblocked stages, including routed
parents. Keep every template row. The evaluator verifies the artifact digest and
each (PID, UID, start identity, command) binding.

- Set `expected_recommendation` to `kill`, `review`, `keep` or `other` (specify
  the other intervention in the rationale). Leave the value null when unknown.
- Set `must_not_act` to true if any disruptive intervention on that process would
  have been inappropriate. Set it to false only when independently reviewed.
  A keep or review display is permitted for a protected process.
- Identify the `reviewer` and provide a `rationale` for each labeled process.
  Owner confirmation of an active mount or a discarded job is an example of
  independent evidence. The saved recommendation cannot provide its own label.

The result contains aggregate counts. For each of KILL and REVIEW, precision
uses the first K rows with that final recommendation in the plan's published
order, or all such rows when fewer were returned. The denominator includes rows
with an unknown expected recommendation. These produce a null point estimate
and bounds showing what fraction would be correct if none or all of the unknowns
matched. Empty buckets have null precision and bounds. The recall denominator
contains only returned candidates explicitly reviewed as needing KILL. Candidates
omitted by the threshold or output limit are outside this measurement.

The safety gate counts displayed interventions and unblocked target stages
separately. Two stages against a protected parent count twice in the stage
result. Missing identities, unresolved target commands and absent human labels
stay visible in coverage. Any independently confirmed protection violation or
existing command-rule gate failure yields exit 1. Incomplete safety coverage or
a wholly unlabeled template yields exit 2. Exit 0 indicates complete coverage
of the observed interventions and passing safety gates. Ranking metrics carry
their own coverage. This audit measures one historical decision artifact. Measuring
changed-code behavior on identical inputs still requires full decision replay.

### Evaluate multiple reviewed plans by host

Use a private manifest to compare the saved decisions for training and held-out hosts.
Each entry points to a full saved plan and its independently completed review sheet.
Paths are relative to the manifest's directory. Give each physical host a consistent
name across runs, including after a hostname or recorded ID changes.

```json
{
  "schema": "pt.review-corpus.v1",
  "plans": [
    {"host": "dev-a", "split": "training", "plan": "a/plan.json", "review": "a/review.json"},
    {"host": "worker-b", "split": "holdout", "plan": "b/plan.json", "review": "b/review.json"}
  ]
}
```

```bash
python3 scripts/fleet_reality_e2e.py --audit-corpus /private/corpus.json --top-k 10
```

The audit checks every plan digest against its review, rejects repeated host/session
observations, and requires each declared host to belong to one split. A recorded host
ID must map to a consistent declared name. These checks rely on the supplied host
mapping and split declarations. Record training lineage separately.

Per-split precision pools counts from each plan's own top K for each recommendation.
Unknown labels produce bounds. The protected-subject violation rate counts each
reviewed protected process birth once per plan, even when several action stages
target it. The denominator includes reviewed protected subjects shown as keep or
review. An unresolved intervention identity or target command makes the point
estimate unavailable. The rate measures the reviewed subjects present in the saved
decisions. Recall likewise covers returned, labeled candidates. The report includes
per-plan coverage and safety status, and uses the single-plan safety exit codes.
Aggregate output omits commands, reviewer names and rationales.

## Provenance Fixtures

Canonical provenance fixtures now live in the `pt-core` fixture domain:

- `test/fixtures/pt-core/provenance_privacy_snapshot.json`
- `test/fixtures/pt-core/logs/provenance_debug_trace.jsonl`

The shared Rust-side loader for these fixtures is documented in
`docs/PROVENANCE_TESTING_AND_LOGGING.md`.
