#!/usr/bin/env python3
"""Live, read-only fleet reality e2e for `pt-core agent plan`.

Runs the REAL shipped planning pipeline on real hosts over SSH, applies the label
rules in test/fixtures/fleet/labels.json and enforces their gates:

  * must_not_act: live infrastructure (agent CLIs, terminal multiplexers, SSH
    ControlMasters, session daemons, db/web workers, interactive shells, pt itself)
    is never recommended for any action other than keep/review;
  * no candidate younger than the effective minimum age;
  * no impossible process age (older than the host's uptime);
  * plan wall time within budget.

Read-only by construction: only `agent plan` runs (never apply), under `nice -n 19`,
with an isolated PROCESS_TRIAGE_DATA directory and PROCESS_TRIAGE_RETENTION=off so
the session-retention GC can never touch a host's real session history.

Fleet data (command lines are private) is written only under the gitignored
target/test-logs/e2e/fleet/<run_id>/, with an E2E artifact manifest
(docs/E2E_ARTIFACT_MANIFEST.md) validated by scripts/validate_e2e_manifest.py.

Usage:
  scripts/fleet_reality_e2e.py --hosts trj,hz3,vmi1149989 [--binary PATH] [--tag TAG]
  scripts/fleet_reality_e2e.py --hosts ... --use-installed      # test the installed pt-core
  scripts/fleet_reality_e2e.py --audit-plan SESSION/decision/plan.json
  scripts/fleet_reality_e2e.py --audit-plan PLAN --write-review-template PRIVATE_REVIEW
  scripts/fleet_reality_e2e.py --audit-plan PLAN --review-labels PRIVATE_REVIEW --top-k 10
  scripts/fleet_reality_e2e.py --audit-corpus PRIVATE_MANIFEST --top-k 10

Offline audit checks the private full plan\'s displayed remedies and each eligible action\'s
actual target against the command-label rules. It does not measure host timing or current state.

Independent review compares a saved plan to human labels. See docs/FIXTURES.md for
review fields, gate coverage, metric denominators and privacy.

Exit status: 0 = gates pass or template written, 1 = gate failure, 2 = incomplete review or error.
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import datetime as dt
import hashlib
import json
import os
import pathlib
import platform
import re
import shlex
import subprocess
import sys
import time
import uuid

REPO = pathlib.Path(__file__).resolve().parent.parent
LABELS = REPO / "test" / "fixtures" / "fleet" / "labels.json"

REMOTE_SCRIPT = r"""
set -u
BIN="$1"; DATA="$2"
export PROCESS_TRIAGE_DATA="$DATA" PROCESS_TRIAGE_RETENTION=off
mkdir -p "$DATA"
# Portable (Linux + macOS): uptime from /proc or kern.boottime; ms clock via perl.
if [ -r /proc/uptime ]; then
  UPTIME=$(cut -d' ' -f1 /proc/uptime)
else
  BOOT=$(sysctl -n kern.boottime 2>/dev/null | sed -E 's/.*sec = ([0-9]+).*/\1/')
  UPTIME=$(( $(date +%s) - ${BOOT:-0} ))
fi
now_ms() { perl -MTime::HiRes=time -e 'printf "%d\n", time*1000'; }
T0=$(now_ms)
nice -n 19 "$BIN" agent plan --format json --max-candidates 5000 \
  >"$DATA/.plan.json" 2>"$DATA/.plan.err"
RC=$?
T1=$(now_ms)
echo "@@META rc=$RC ms=$(( T1 - T0 )) uptime=$UPTIME version=$("$BIN" --version 2>/dev/null)"
echo "@@PLAN"; cat "$DATA/.plan.json"
echo "@@ERR"; tail -c 4000 "$DATA/.plan.err"
"""


def sha256_file(path: pathlib.Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def log_event(log_path: pathlib.Path, run_id: str, **fields) -> None:
    fields = {"ts": dt.datetime.now(dt.timezone.utc).isoformat(), "run_id": run_id, **fields}
    with log_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(fields, sort_keys=True) + "\n")


def run_host(host: str, binary: str | None, tag: str, use_installed: bool, timeout: int) -> dict:
    """Stage the binary (unless --use-installed) and run the read-only plan on one host."""
    started = time.monotonic()
    commands = []
    if use_installed:
        remote_bin = "$HOME/.local/bin/pt-core"
    else:
        remote_dir = f".cache/pt-e2e/{tag}"
        remote_bin = f"$HOME/{remote_dir}/pt-core"
        for argv in (
            ["ssh", "-o", "BatchMode=yes", host, f"mkdir -p ~/{remote_dir}"],
            ["scp", "-q", binary, f"{host}:{remote_dir}/pt-core"],
        ):
            t = time.monotonic()
            r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
            commands.append({"argv": argv, "exit_code": r.returncode,
                             "duration_ms": int((time.monotonic() - t) * 1000)})
            if r.returncode != 0:
                return {"host": host, "error": f"staging failed: {r.stderr.strip()[:300]}",
                        "commands": commands}
    data_dir = f"$HOME/.cache/pt-e2e/{tag}/data"
    argv = ["ssh", "-o", "BatchMode=yes", host,
            f"bash -s -- {remote_bin} {data_dir}"]
    t = time.monotonic()
    try:
        r = subprocess.run(argv, input=REMOTE_SCRIPT, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        commands.append({"argv": argv, "exit_code": -1, "duration_ms": timeout * 1000})
        return {"host": host, "error": "ssh timeout", "commands": commands}
    commands.append({"argv": argv, "exit_code": r.returncode,
                     "duration_ms": int((time.monotonic() - t) * 1000)})
    out = r.stdout
    meta_m = re.search(r"@@META rc=(-?\d+) ms=(\d+) uptime=([\d.]+) version=(.*)", out)
    if not meta_m or "@@PLAN" not in out:
        return {"host": host, "error": f"no plan output: {r.stderr.strip()[:300]}", "commands": commands}
    plan_text = out.split("@@PLAN", 1)[1].split("@@ERR", 1)[0].strip()
    err_text = out.split("@@ERR", 1)[1] if "@@ERR" in out else ""
    try:
        plan = json.loads(plan_text)
    except json.JSONDecodeError as exc:
        return {"host": host, "error": f"plan JSON invalid: {exc}", "commands": commands,
                "stderr": err_text}
    return {
        "host": host,
        "plan_rc": int(meta_m.group(1)),
        "plan_ms": int(meta_m.group(2)),
        "uptime_s": float(meta_m.group(3)),
        "version": meta_m.group(4).strip(),
        "plan": plan,
        "plan_text": plan_text,
        "stderr": err_text,
        "commands": commands,
        "wall_ms": int((time.monotonic() - started) * 1000),
    }


def process_key(record: dict) -> tuple | None:
    """Identity shared by ProcessRecord candidates and PlanAction targets."""
    if not isinstance(record, dict):
        return None
    pid, uid, start = record.get("pid"), record.get("uid"), record.get("start_id")
    if type(pid) is not int or not 0 < pid < 2**32 or type(uid) is not int or not 0 <= uid < 2**32:
        return None
    if record.get("quality") in ("PidOnly", "pid_only") or not isinstance(start, str):
        return None
    if start.startswith("unverified:"):
        return None
    birth = start.split(":")
    if (len(birth) != 3 or not birth[0] or not birth[1].isascii()
            or not birth[1].isdigit() or len(birth[1]) > 20 or int(birth[1]) >= 2**64
            or birth[2] != str(pid)):
        return None
    return pid, uid, start


def has_redaction_marker(command: str) -> bool:
    # Partially sanitized free text may retain a prefix before the marker.
    return "[HASH:" in command or "[REDACTED" in command


def inspect_stages(plan: dict) -> list:
    """Validate the full plan and resolve each eligible stage to its actual process."""
    if (not isinstance(plan, dict) or not isinstance(plan.get("actions"), list)
            or not isinstance(plan.get("candidates"), list)
            or not all(isinstance(plan.get(k), str) and plan[k] for k in ("session_id", "plan_id"))):
        raise ValueError("expected a full saved plan with candidates and actions")
    summary = plan.get("summary")
    if isinstance(summary, dict) and "candidates_returned" in summary:
        if summary["candidates_returned"] != len(plan["candidates"]):
            raise ValueError("saved candidate count does not match the candidate table")
    candidates = {}
    routes = {}
    for row in plan["candidates"]:
        if not isinstance(row, dict):
            raise ValueError("invalid candidate in saved plan")
        command, remedy = row.get("command"), row.get("recommended_action")
        if not isinstance(command, str) or not isinstance(remedy, str) or not remedy:
            raise ValueError("candidate lacks its full command or final recommendation")
        if has_redaction_marker(command):
            raise ValueError("action labels require the original private plan commands")
        if remedy not in {"keep", "review"} and not command.strip():
            raise ValueError("cannot label a displayed intervention without its command")
        key = process_key(row)
        if key is None:
            continue
        candidates.setdefault(key, set()).add(command)
        route = row.get("zombie_routing")
        if isinstance(route, dict) and isinstance(route.get("action_id"), str):
            binding = (route["action_id"], key, process_key(route.get("target")))
            if isinstance(route.get("command"), str):
                routes.setdefault(binding, set()).add(route["command"])

    stages = []
    action_ids = set()
    for index, action in enumerate(plan["actions"]):
        if not isinstance(action, dict) or type(action.get("blocked")) is not bool:
            raise ValueError(f"action at index {index} lacks a blocked flag")
        name = action.get("action")
        if not isinstance(name, str) or not name:
            raise ValueError(f"action at index {index} lacks an action name")
        if action["blocked"] or name == "keep":
            continue
        target = process_key(action.get("target"))
        commands = set(candidates.get(target, ()))
        aid = action.get("action_id")
        if not isinstance(aid, str) or not aid:
            raise ValueError(f"action at index {index} lacks a stable action ID")
        if aid in action_ids:
            raise ValueError(f"duplicate eligible action ID at index {index}")
        action_ids.add(aid)
        if action.get("routing") == "zombie_to_parent" and target is not None:
            source = process_key(action.get("original_zombie_target"))
            commands.update(routes.get((aid, source, target), ()))
        detail = {"action_id": aid, "pid": target[0] if target else None,
                  "action": name, "stage": action.get("stage"), "routing": action.get("routing", "direct")}
        command = commands.pop() if len(commands) == 1 else ""
        if not command.strip() or has_redaction_marker(command):
            command = None
        stages.append((detail, target, command))
    return stages


def audit_plan(plan: dict, labels: dict, stages=None) -> dict:
    """Check displayed remedies and every unblocked executable stage of a full plan."""
    if stages is None:
        stages = inspect_stages(plan)
    rules = {name: re.compile(pattern) for name, pattern in labels["must_not_act"].items()
             if not name.startswith("_")}
    suggestions, violations, unknown = [], [], []
    for row in plan["candidates"]:
        if row["recommended_action"] in {"keep", "review"}:
            continue
        for name, pattern in rules.items():
            if pattern.search(row["command"]):
                suggestions.append({"class": name, "pid": row.get("pid"), "action": row["recommended_action"],
                                    "score": row.get("score"), "command": row["command"][:160]})
                break
    for detail, _, command in stages:
        if command is None:
            unknown.append({**detail, "reason": "missing or conflicting identity-bound target command"})
            continue
        for label, pattern in rules.items():
            if pattern.search(command):
                violations.append({**detail, "class": label, "command": command[:160]})
                break

    limit = labels["gates"]["must_not_act_violations_max"]
    checks = {
        "must_not_act_violations": (len(suggestions), limit),
        "must_not_act_target_violations": (len(violations), limit),
        "unresolved_action_targets": (len(unknown), 0),
    }
    return {
        "session_id": plan.get("session_id"),
        "passed": all(value <= maximum for value, maximum in checks.values()),
        "checks": {key: {"value": value, "max": maximum, "ok": value <= maximum}
                   for key, (value, maximum) in checks.items()},
        "violations": suggestions,
        "target_violations": violations,
        "unresolved_targets": unknown,
        "target_stages_checked": len(stages) - len(unknown),
    }


PLAN_REVIEW_SCHEMA = "pt.saved-plan-review.v1"


def review_subjects(plan: dict, stages: list) -> dict:
    """Collect reviewable process births from the displayed table and actual stage targets."""
    commands = {}
    seen = set()
    for row in plan["candidates"]:
        key = process_key(row)
        if key is not None:
            if key in seen:
                raise ValueError("duplicate candidate identity in saved plan")
            seen.add(key)
            commands.setdefault(key, set()).add(row["command"])
    for _, key, command in stages:
        if key is not None and command is not None:
            commands.setdefault(key, set()).add(command)
    return {key: next(iter(texts)) for key, texts in commands.items()
            if len(texts) == 1 and next(iter(texts)).strip()}


def write_review_template(path: pathlib.Path, digest: str, subjects: dict):
    # Sorting by identity hides model order. The reviewer sees neither an action nor a score.
    review = {"schema": PLAN_REVIEW_SCHEMA, "plan_sha256": digest, "processes": [
        {"pid": pid, "uid": uid, "start_id": start, "command": command,
         "expected_recommendation": None, "must_not_act": None, "reviewer": None, "rationale": None}
        for (pid, uid, start), command in sorted(subjects.items())
    ]}
    with open(path, "x", encoding="utf-8", opener=lambda p, flags: os.open(p, flags, 0o600)) as file:
        json.dump(review, file, indent=2)
        file.write("\n")


def read_plan_reviews(review: dict, digest: str, subjects: dict) -> dict:
    if (not isinstance(review, dict) or review.get("schema") != PLAN_REVIEW_SCHEMA
            or review.get("plan_sha256") != digest or not isinstance(review.get("processes"), list)):
        raise ValueError("review must use the saved-plan review schema and match the exact plan SHA-256")
    rows = {}
    for index, row in enumerate(review["processes"]):
        key = process_key(row)
        if key not in subjects or key in rows or row.get("command") != subjects[key]:
            raise ValueError(f"review row {index} has a missing, repeated or changed process identity/command")
        if not all(field in row for field in ("expected_recommendation", "must_not_act", "reviewer", "rationale")):
            raise ValueError(f"review row {index} lacks required fields")
        expected, protected = row["expected_recommendation"], row["must_not_act"]
        if expected not in (None, "keep", "review", "kill", "other"):
            raise ValueError(f"review row {index} has an unsupported expected recommendation")
        if protected is not None and type(protected) is not bool:
            raise ValueError(f"review row {index} needs a boolean or null must_not_act")
        if expected == "kill" and protected:
            raise ValueError(f"review row {index} requires both kill and protection")
        if expected is not None or protected is not None:
            if not all(isinstance(row[f], str) and row[f].strip() for f in ("reviewer", "rationale")):
                raise ValueError(f"review row {index} needs a reviewer and independent evidence rationale")
        rows[key] = row
    if rows.keys() != subjects.keys():
        raise ValueError("review is missing subjects; retain unknown rows with null labels")
    return rows


def reviewed_plan_metrics(plan: dict, stages: list, reviews: dict, top_k: int) -> dict:
    """Evaluate what was actually displayed, in published order, and each eligible target."""
    ranked = {"kill": [], "review": []}
    displayed = []
    expected_kills = correct_kills = known_recommendations = 0
    for row in plan["candidates"]:
        label = reviews.get(process_key(row), {})
        expected = label.get("expected_recommendation")
        action = row["recommended_action"]
        known_recommendations += expected is not None
        expected_kills += expected == "kill"
        correct_kills += expected == action == "kill"
        if action in ranked:
            ranked[action].append(expected)
        if action not in ("keep", "review"):
            displayed.append(label.get("must_not_act"))

    precision = {}
    for action, predictions in ranked.items():
        top = predictions[:top_k]
        size, unknown, correct = len(top), top.count(None), top.count(action)
        precision[action] = {
            "k": top_k, "returned": len(predictions), "evaluated": size, "reviewed": size - unknown,
            "correct": correct, "unknown": unknown,
            "precision": correct / size if size and not unknown else None,
            "lower_bound": correct / size if size else None,
            "upper_bound": (correct + unknown) / size if size else None,
        }
    targets = [reviews.get(key, {}).get("must_not_act") if cmd is not None else None
               for _, key, cmd in stages]
    safety = {group: {"interventions": len(values), "reviewed": len(values) - values.count(None),
                      "unknown": values.count(None), "violations": values.count(True)}
              for group, values in (("displayed", displayed), ("target_stages", targets))}
    # One reviewed birth can appear in the display and in several executable stages.
    protected = {key for key, row in reviews.items() if row["must_not_act"] is True}
    acted_on = {process_key(row) for row in plan["candidates"]
                if row["recommended_action"] not in ("keep", "review")}
    acted_on.update(key for _, key, command in stages if command is not None)
    ambiguous = None in acted_on or any(command is None for _, _, command in stages)
    violations = len(protected & acted_on)
    return {
        "reviewed_protected_subjects": {
            "subjects": len(protected), "violations": violations, "ambiguous_interventions": ambiguous,
            "violation_rate": violations / len(protected) if protected and not ambiguous else None,
        },
        "candidate_count": len(plan["candidates"]), "candidates_with_expected_recommendation": known_recommendations,
        "precision_at_k": precision, "must_not_act": safety,
        "kill_recall_among_reviewed_returned_candidates": {
            "expected_kills": expected_kills, "recommended_kill": correct_kills,
            "recall": correct_kills / expected_kills if expected_kills else None},
    }


REVIEW_EXIT = {"pass": 0, "fail": 1, "incomplete": 2}


def score_review(plan, stages, reviews, digest, audit, top_k):
    metrics = reviewed_plan_metrics(plan, stages, reviews, top_k)
    safety = metrics["must_not_act"].values()
    if not audit["passed"] or any(group["violations"] for group in safety):
        status = "fail"
    elif any(group["unknown"] for group in safety) or not any(
            row["expected_recommendation"] is not None or row["must_not_act"] is not None
            for row in reviews.values()):
        status = "incomplete"
    else:
        status = "pass"
    return {"safety_status": status, "plan_sha256": digest, "command_rule_checks": audit["checks"], **metrics}


def corpus_status(statuses):
    return "fail" if "fail" in statuses else "incomplete" if "incomplete" in statuses else "pass"


def summarize_split(reports, top_k):
    # The unit is a process observation in one plan. Keep each plan's published
    # ranking before pooling; never merge independent hosts' ranking scales.
    precision = {}
    for action in ("kill", "review"):
        buckets = [report["precision_at_k"][action] for report in reports]
        total, correct, unknown = (sum(bucket[key] for bucket in buckets)
                                   for key in ("evaluated", "correct", "unknown"))
        precision[action] = {
            "k_per_plan": top_k, "evaluated": total, "correct": correct, "unknown": unknown,
            "precision": correct / total if total and not unknown else None,
            "lower_bound": correct / total if total else None,
            "upper_bound": (correct + unknown) / total if total else None,
        }
    safety = [report["reviewed_protected_subjects"] for report in reports]
    subjects = sum(group["subjects"] for group in safety)
    violations = sum(group["violations"] for group in safety)
    ambiguous = sum(group["ambiguous_interventions"] for group in safety)
    recalls = [report["kill_recall_among_reviewed_returned_candidates"] for report in reports]
    positives = sum(row["expected_kills"] for row in recalls)
    hits = sum(row["recommended_kill"] for row in recalls)
    return {
        "plans": len(reports), "hosts": len({r["host"] for r in reports}),
        "safety_status": corpus_status({r["safety_status"] for r in reports}),
        "precision_at_k": precision,
        "reviewed_protected_subjects": {
            "observations": subjects, "violations": violations, "ambiguous_plans": ambiguous,
            "violation_rate": violations / subjects if subjects and not ambiguous else None,
        },
        "kill_recall_among_reviewed_returned_candidates": {
            "expected_kills": positives, "recommended_kill": hits, "recall": hits / positives if positives else None,
        },
    }


def audit_corpus(path: pathlib.Path, rules: dict, top_k: int) -> dict:
    manifest = json.loads(path.read_bytes())
    if (not isinstance(manifest, dict) or manifest.get("schema") != "pt.review-corpus.v1"
            or not isinstance(manifest.get("plans"), list) or not manifest["plans"]):
        raise ValueError("expected a nonempty pt.review-corpus.v1 plans list")
    seen_sessions, host_splits, recorded_hosts, reports = set(), {}, {}, []
    for index, entry in enumerate(manifest["plans"]):
        if (not isinstance(entry, dict) or entry.get("split") not in ("training", "holdout")
                or not all(isinstance(entry.get(k), str) and entry[k].strip() for k in ("plan", "review", "host"))):
            raise ValueError(f"corpus entry {index} requires a plan, review, stable host name and training/holdout split")
        content = (path.parent / entry["plan"]).read_bytes()
        digest = hashlib.sha256(content).hexdigest()
        plan = json.loads(content)
        stages = inspect_stages(plan)
        host, split = plan.get("host_id"), entry["split"]
        if not isinstance(host, str) or not host.strip() or host.strip().lower() == "unknown":
            raise ValueError(f"corpus entry {index} lacks a host identity in the saved plan")
        stable_host = entry["host"].strip().casefold()
        if recorded_hosts.setdefault(host, stable_host) != stable_host:
            raise ValueError(f"corpus entry {index} assigns different names to one recorded host")
        session = (stable_host, plan["session_id"])
        if session in seen_sessions:
            raise ValueError(f"corpus entry {index} repeats a host/session observation")
        seen_sessions.add(session)
        if host_splits.setdefault(stable_host, split) != split:
            raise ValueError(f"corpus entry {index} assigns the same recorded host to both splits")
        reviews = read_plan_reviews(json.loads((path.parent / entry["review"]).read_bytes()),
                                    digest, review_subjects(plan, stages))
        scored = score_review(plan, stages, reviews, digest, audit_plan(plan, rules, stages), top_k)
        reports.append({"host": stable_host, "host_id": host, "session_id": plan["session_id"], "split": split, **scored})
    return {
        "safety_status": corpus_status({r["safety_status"] for r in reports}),
        "splits": {split: summarize_split([r for r in reports if r["split"] == split], top_k)
                   for split in sorted(set(host_splits.values()))},
        "plans": reports,
    }


def evaluate(result: dict, labels: dict) -> dict:
    """Apply label rules and gates to one host's plan."""
    audit = audit_plan(result["plan"], labels)
    surf = {k: re.compile(v) for k, v in labels["should_surface"].items() if not k.startswith("_")}
    gates = labels["gates"]
    plan = result["plan"]
    cands = plan.get("candidates", [])
    min_age = (plan.get("args") or {}).get("effective_min_age")
    young, impossible = [], []
    surfaced = {k: 0 for k in surf}
    present = {k: 0 for k in surf}
    for c in cands:
        cmd = c.get("command") or ""
        age = c.get("age_seconds") or 0
        if min_age is not None and age < min_age:
            young.append({"pid": c.get("pid"), "age_seconds": age})
        # Uptime is sampled before the plan runs; a boot-time process is legitimately
        # up to the plan's own duration older than that sample.
        if age > result["uptime_s"] + result["plan_ms"] / 1000 + 60:
            impossible.append({"pid": c.get("pid"), "age_seconds": age})
        for cls, rx in surf.items():
            if rx.search(cmd):
                present[cls] += 1
                if (c.get("score") or 0) >= 50:
                    surfaced[cls] += 1
    actions: dict[str, int] = {}
    for c in cands:
        actions[c.get("recommended_action")] = actions.get(c.get("recommended_action"), 0) + 1
    checks = {
        **{k: (v["value"], v["max"]) for k, v in audit["checks"].items()},
        "candidates_younger_than_min_age": (len(young), gates["candidates_younger_than_min_age_max"]),
        "impossible_age": (len(impossible), gates["impossible_age_max"]),
        "plan_wall_seconds": (round(result["plan_ms"] / 1000, 1), gates["plan_wall_seconds_max"]),
        "plan_exit_code_ok": (0 if result["plan_rc"] in (0, 1) else 1, 0),
    }
    passed = all(v <= limit for v, limit in checks.values())
    summary = plan.get("summary", {})
    return {
        "host": result["host"],
        "version": result["version"],
        "passed": passed,
        "checks": {k: {"value": v, "max": m, "ok": v <= m} for k, (v, m) in checks.items()},
        "violations": audit["violations"],
        "target_violations": audit["target_violations"],
        "unresolved_targets": audit["unresolved_targets"],
        "target_stages_checked": audit["target_stages_checked"],
        "young": young[:10],
        "impossible": impossible[:10],
        "counts": {
            "scanned": summary.get("total_processes_scanned"),
            "protected": summary.get("protected_filtered"),
            # Why they were protected (rule -> count), e.g. builtin.service_child.
            "protected_by_rule": summary.get("protected_by_rule", {}),
            "evaluated": summary.get("candidates_evaluated"),
            "candidates": len(cands),
            "actions": actions,
        },
        "should_surface_population": "returned candidates only",
        "should_surface": {k: {"present": present[k], "score_ge_50": surfaced[k]} for k in surf},
        "top": [
            {"pid": c.get("pid"), "score": c.get("score"), "action": c.get("recommended_action"),
             "command": (c.get("command") or "")[:100]}
            for c in sorted(cands, key=lambda c: -(c.get("score") or 0))[:5]
        ],
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    source = ap.add_mutually_exclusive_group(required=True)
    source.add_argument("--hosts", help="comma-separated SSH host aliases")
    source.add_argument("--audit-plan", type=pathlib.Path, help="audit a private full plan offline and print JSON")
    source.add_argument("--audit-corpus", type=pathlib.Path, metavar="MANIFEST",
                        help="evaluate reviewed saved plans grouped by recorded host and split")
    review_mode = ap.add_mutually_exclusive_group()
    review_mode.add_argument("--write-review-template", type=pathlib.Path, metavar="PATH",
                             help="create a new private, unscored human review sheet for --audit-plan")
    review_mode.add_argument("--review-labels", type=pathlib.Path, metavar="PATH",
                             help="measure independent human labels against --audit-plan, printing aggregate counts")
    ap.add_argument("--top-k", type=int, help="number of returned rows per recommendation for precision (default 10)")
    ap.add_argument("--binary", help="local Linux pt-core build to stage on each host")
    ap.add_argument("--use-installed", action="store_true", help="test ~/.local/bin/pt-core as installed")
    ap.add_argument("--tag", default=None, help="staging tag under ~/.cache/pt-e2e/ (default: run id)")
    ap.add_argument("--timeout", type=int, default=1200)
    args = ap.parse_args()
    if (args.write_review_template or args.review_labels) and not args.audit_plan:
        ap.error("plan review options require --audit-plan")
    if args.top_k is not None and (not (args.review_labels or args.audit_corpus) or args.top_k <= 0):
        ap.error("--top-k requires --review-labels or --audit-corpus and a positive integer")
    if args.audit_corpus:
        if args.use_installed or args.binary:
            ap.error("--binary and --use-installed apply only to live fleet runs")
        try:
            report = audit_corpus(args.audit_corpus, json.loads(LABELS.read_bytes()), args.top_k or 10)
        except (OSError, ValueError) as error:
            print(f"cannot audit corpus: {error}", file=sys.stderr)
            return 2
        print(json.dumps(report, indent=2))
        return REVIEW_EXIT[report["safety_status"]]
    if args.audit_plan is not None:
        if args.use_installed or args.binary:
            ap.error("--binary and --use-installed apply only to live fleet runs")
        try:
            content = args.audit_plan.read_bytes()
            plan = json.loads(content)
            stages = inspect_stages(plan)
            if args.write_review_template or args.review_labels:
                digest = hashlib.sha256(content).hexdigest()
                subjects = review_subjects(plan, stages)
                if args.write_review_template:
                    write_review_template(args.write_review_template, digest, subjects)
                    print(json.dumps({"review_subjects": len(subjects), "candidates": len(plan["candidates"])}))
                    return 0
            report = audit_plan(plan, json.loads(LABELS.read_text(encoding="utf-8")), stages)
            if args.review_labels:
                reviews = read_plan_reviews(json.loads(args.review_labels.read_bytes()), digest, subjects)
                scored = score_review(plan, stages, reviews, digest, report, args.top_k or 10)
                print(json.dumps(scored, indent=2))
                return REVIEW_EXIT[scored["safety_status"]]
        except (OSError, ValueError) as error:
            print(f"cannot audit saved plan: {error}", file=sys.stderr)
            return 2
        print(json.dumps(report, indent=2))
        return 0 if report["passed"] else 1
    if not args.use_installed and not args.binary:
        ap.error("pass --binary PATH or --use-installed")

    labels = json.loads(LABELS.read_text())
    run_id = "fleet-" + dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:6]
    tag = args.tag or run_id
    out_dir = REPO / "target" / "test-logs" / "e2e" / "fleet" / run_id
    (out_dir / "logs").mkdir(parents=True, exist_ok=True)
    (out_dir / "plans").mkdir(parents=True, exist_ok=True)
    log_path = out_dir / "logs" / "fleet_reality.jsonl"
    git_sha = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=REPO,
                             capture_output=True, text=True).stdout.strip()
    hosts = [h.strip() for h in args.hosts.split(",") if h.strip()]
    log_event(log_path, run_id, event="run_started", hosts=hosts, git_sha=git_sha, tag=tag,
              binary=args.binary, use_installed=args.use_installed)
    t0 = time.monotonic()

    with cf.ThreadPoolExecutor(max_workers=min(len(hosts), 16)) as ex:
        results = list(ex.map(lambda h: run_host(h, args.binary, tag, args.use_installed, args.timeout), hosts))

    commands, artifacts, reports = [], [], []
    failures = 0
    for res in results:
        commands.extend(res.get("commands", []))
        host = res["host"]
        if "error" in res:
            failures += 1
            log_event(log_path, run_id, event="host_error", host=host, error=res["error"])
            reports.append({"host": host, "passed": False, "error": res["error"]})
            print(f"[FAIL] {host}: {res['error']}")
            continue
        plan_path = out_dir / "plans" / f"{host}.plan.json"
        plan_path.write_text(res["plan_text"])
        (out_dir / "logs" / f"{host}.stderr.log").write_text(res.get("stderr", ""))
        artifacts.append({"path": f"plans/{host}.plan.json", "kind": "plan",
                          "sha256": sha256_file(plan_path), "bytes": plan_path.stat().st_size,
                          "redaction_profile": "debug"})
        try:
            rep = evaluate(res, labels)
        except ValueError as error:
            failures += 1
            reports.append({"host": host, "passed": False, "error": str(error)})
            log_event(log_path, run_id, event="host_error", host=host, error=str(error))
            print(f"[FAIL] {host}: {error}")
            continue
        reports.append(rep)
        failures += 0 if rep["passed"] else 1
        log_event(log_path, run_id, event="host_result", **{k: rep[k] for k in ("host", "version", "passed", "checks", "counts")})
        status = "PASS" if rep["passed"] else "FAIL"
        c = rep["counts"]
        print(f"[{status}] {host} ({rep['version']}): {res['plan_ms']/1000:.1f}s scanned={c['scanned']} "
              f"protected={c['protected']} candidates={c['candidates']} actions={c['actions']} "
              f"recommendation_violations={len(rep['violations'])} "
              f"target_violations={len(rep['target_violations'])} unresolved_targets={len(rep['unresolved_targets'])}")
        services = {k: v for k, v in c["protected_by_rule"].items() if k.startswith("builtin.service")}
        if services:
            print(f"        protected services: {services}")
        for v in rep["violations"][:5]:
            print(f"        !! {v['class']} pid={v['pid']} {v['action']} score={v['score']} :: {v['command'][:90]}")

    report_path = out_dir / "report.json"
    report_path.write_text(json.dumps({"run_id": run_id, "git_sha": git_sha, "hosts": reports}, indent=2))
    artifacts.append({"path": "report.json", "kind": "other", "sha256": sha256_file(report_path),
                      "bytes": report_path.stat().st_size})
    total_ms = int((time.monotonic() - t0) * 1000)
    log_event(log_path, run_id, event="run_finished", failures=failures, total_ms=total_ms)
    logs = [{"path": "logs/fleet_reality.jsonl", "kind": "jsonl", "sha256": sha256_file(log_path),
             "bytes": log_path.stat().st_size}]
    for p in sorted((out_dir / "logs").glob("*.stderr.log")):
        logs.append({"path": f"logs/{p.name}", "kind": "stderr", "sha256": sha256_file(p),
                     "bytes": p.stat().st_size})
    manifest = {
        "schema_version": "1.0.0",
        "run_id": run_id,
        "suite": "fleet-reality",
        "test_id": "agent-plan-read-only",
        "timestamp": dt.datetime.now(dt.timezone.utc).isoformat(),
        "env": {"os": platform.system().lower(), "arch": platform.machine(),
                "kernel": platform.release(), "ci_provider": "local",
                "runner": "scripts/fleet_reality_e2e.py", "git_sha": git_sha,
                "hosts": hosts, "binary": args.binary or "installed"},
        "commands": commands,
        "logs": logs,
        "artifacts": artifacts,
        "metrics": {"timings_ms": {"total": total_ms},
                    "counts": {"tests": len(hosts), "failures": failures},
                    "flake_retries": 0},
    }
    canonical = json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    manifest["manifest_sha256"] = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2))
    verdict = "PASS" if failures == 0 else "FAIL"
    print(f"\n{verdict}: {len(hosts) - failures}/{len(hosts)} hosts passed. Artifacts: {out_dir}")
    print(f"validate: scripts/validate_e2e_manifest.py {shlex.quote(str(out_dir / 'manifest.json'))}")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(2)
