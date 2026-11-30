"""Exercise saved-plan command-label gates with explicit synthetic observations."""
import copy
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "fleet_reality_e2e.py"
SPEC = importlib.util.spec_from_file_location("fleet_reality", SCRIPT)
fleet = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(fleet)
LABELS = json.loads(fleet.LABELS.read_text())


def identity(pid):
    return {"pid": pid, "uid": 1000, "start_id": f"boot:259:{pid}"}


def candidate(pid, command, recommendation="review"):
    return {**identity(pid), "command": command, "recommended_action": recommendation,
            "score": 85, "age_seconds": 9000}


def stage(pid, name, action_id):
    return {"action_id": action_id, "action": name, "target": identity(pid),
            "blocked": False, "stage": 1}


def plan(candidates, actions):
    return {"session_id": "pt-20261128-120000-abcd", "plan_id": "plan-test",
            "candidates": candidates, "actions": actions}


def audit_cli(document):
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "plan.json"
        path.write_text(json.dumps(document))
        return subprocess.run([sys.executable, str(SCRIPT), "--audit-plan", str(path)],
                              capture_output=True, text=True, check=False)


class SavedPlanAudit(unittest.TestCase):
    def test_stages_and_displayed_remedies_are_independent(self):
        doc = plan([candidate(401, "tmux", "cap_memory"), candidate(402, "codex")],
                   [stage(401, "pause", "pause-401"), stage(401, "cap_memory", "cap-401"),
                    stage(402, "kill", "kill-402")])
        doc["actions"][0]["blocked"] = True
        result = audit_cli(doc)
        self.assertEqual(result.returncode, 1, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual([(v["pid"], v["action"]) for v in report["violations"]], [(401, "cap_memory")])
        self.assertEqual([v["action_id"] for v in report["target_violations"]], ["cap-401", "kill-402"])
        live = fleet.evaluate({"plan": doc, "host": "fixture", "version": "fixture",
                               "plan_rc": 1, "plan_ms": 30, "uptime_s": 10000}, LABELS)
        self.assertEqual(live["target_violations"], report["target_violations"])
        self.assertFalse(live["passed"])

    def test_routed_target_command_requires_both_incarnations_and_action_id(self):
        child = candidate(401, "old-job", "restart")
        parent = identity(402)
        action = stage(402, "restart", "reap")
        action.update(original_zombie_target=identity(401), routing="zombie_to_parent")
        child["zombie_routing"] = {"target": parent, "action_id": "reap", "command": "tmux"}
        doc = plan([child], [action])
        report = fleet.audit_plan(doc, LABELS)
        self.assertEqual([v["pid"] for v in report["target_violations"]], [402])
        self.assertEqual(report["violations"], [])
        for changes in (
            {"action_id": "obsolete"}, {"command": ""}, {"command": "[HASH:key:0123456789abcdef]"},
            {"command": "ssh [HASH:key:0123456789abcdef]"},
            {"target": {**parent, "start_id": "boot:998:402"}}, {"target": {**parent, "uid": 9}},
        ):
            invalid = copy.deepcopy(doc)
            invalid["candidates"][0]["zombie_routing"].update(changes)
            report = fleet.audit_plan(invalid, LABELS)
            self.assertFalse(report["passed"])
            self.assertEqual(report["target_stages_checked"], 0)
            self.assertEqual(len(report["unresolved_targets"]), 1)
        child["zombie_routing"]["command"] = "build-worker"
        self.assertEqual(audit_cli(doc).returncode, 0)
        action["original_zombie_target"]["start_id"] = "boot:888:401"
        self.assertFalse(fleet.audit_plan(doc, LABELS)["passed"])

    def test_older_plan_can_join_parent_candidate_but_never_pid_alone(self):
        action = stage(402, "restart", "reap")
        action.update(original_zombie_target=identity(401), routing="zombie_to_parent")
        doc = plan([candidate(401, "old-job", "restart"), candidate(402, "tmux")], [action])
        self.assertEqual(fleet.audit_plan(doc, LABELS)["target_violations"][0]["pid"], 402)
        action["target"]["start_id"] = "boot:999:402"
        self.assertEqual(len(fleet.audit_plan(doc, LABELS)["unresolved_targets"]), 1)
        action["blocked"] = True
        self.assertTrue(fleet.audit_plan(doc, LABELS)["passed"])

    def test_rejects_incomplete_projections(self):
        self.assertEqual(audit_cli({"candidates": []}).returncode, 2)
        self.assertEqual(audit_cli(plan([{"pid": 3}], [])).returncode, 2)
        for command in ["[REDACTED]", "ssh ...[REDACTED]", "ssh [HASH:key:0123456789abcdef]"]:
            self.assertEqual(audit_cli(plan([candidate(401, command)], [])).returncode, 2)
        self.assertEqual(audit_cli(plan([candidate(401, "", "kill")], [])).returncode, 2)
        incomplete = plan([], [])
        incomplete["summary"] = {"candidates_returned": 2}
        self.assertEqual(audit_cli(incomplete).returncode, 2)


class IndependentPlanReview(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "plan.json"
        self.review_path = Path(directory.name) / "review.json"

    def run_cli(self, *args):
        return subprocess.run([sys.executable, str(SCRIPT), "--audit-plan", str(self.path), *args],
                              capture_output=True, text=True, check=False)

    def template(self, document):
        self.path.write_text(json.dumps(document))
        result = self.run_cli("--write-review-template", str(self.review_path))
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(self.review_path.read_text())

    def score(self, review, *args):
        self.review_path.write_text(json.dumps(review))
        return self.run_cli("--review-labels", str(self.review_path), *args)

    @staticmethod
    def label(review, pid, expected=None, protected=None):
        row = next(row for row in review["processes"] if row["pid"] == pid)
        row.update(expected_recommendation=expected, must_not_act=protected,
                   reviewer="contract fixture", rationale="independent fixture evidence")

    def test_independent_review_catches_routed_parent_even_without_command_rule(self):
        source = candidate(401, "stale-private-job", "restart")
        parent = identity(402)
        action = stage(402, "restart", "reap")
        action.update(original_zombie_target=identity(401), routing="zombie_to_parent")
        source["zombie_routing"] = {"target": parent, "action_id": "reap", "command": "private-build-worker"}
        denied = stage(401, "pause", "blocked")
        denied["blocked"] = True
        review = self.template(plan([source], [action, denied]))
        self.assertEqual(self.review_path.stat().st_mode & 0o777, 0o600)
        self.assertEqual([r["pid"] for r in review["processes"]], [401, 402])
        self.assertEqual(self.run_cli("--write-review-template", str(self.review_path)).returncode, 2)
        self.label(review, 401, protected=False)
        self.label(review, 402, protected=True)
        result = self.score(review)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertNotIn("private-build-worker", result.stdout)
        self.assertNotIn("contract fixture", result.stdout)
        report = json.loads(result.stdout)
        self.assertTrue(all(c["ok"] for c in report["command_rule_checks"].values()))
        self.assertEqual(report["must_not_act"]["displayed"]["violations"], 0)
        self.assertEqual(report["must_not_act"]["target_stages"],
                         {"violations": 1, "unknown": 0, "reviewed": 1, "interventions": 1})
        self.assertEqual(report["safety_status"], "fail")

    def test_precision_uses_published_order_with_unknowns_inside_top_k(self):
        # Returned order is deliberately different from PID order; all scores tie.
        rows = [candidate(pid, f"proc-{pid}", action) for pid, action in
                [(44, "kill"), (42, "kill"), (41, "kill"), (43, "kill"),
                 (47, "review"), (48, "review"), (49, "keep")]]
        review = self.template(plan(rows, []))
        self.assertEqual([r["pid"] for r in review["processes"]], sorted(r["pid"] for r in rows))
        for row in review["processes"]:
            self.assertNotIn("score", row)
            self.assertNotIn("recommended_action", row)
        for pid, expected in [(44, "kill"), (42, "keep"), (41, None), (43, "kill"),
                              (47, "review"), (48, "kill"), (49, "kill")]:
            self.label(review, pid, expected, False)
        result = self.score(review, "--top-k", "3")
        self.assertEqual(result.returncode, 0, result.stderr)
        metrics = json.loads(result.stdout)
        self.assertEqual(metrics["precision_at_k"]["kill"],
                         {"k": 3, "returned": 4, "evaluated": 3, "reviewed": 2, "correct": 1,
                          "unknown": 1, "precision": None, "lower_bound": 1/3, "upper_bound": 2/3})
        self.assertEqual(metrics["precision_at_k"]["review"]["precision"], 0.5)
        self.assertEqual(metrics["kill_recall_among_reviewed_returned_candidates"],
                         {"expected_kills": 4, "recommended_kill": 2, "recall": 0.5})
        self.assertEqual(metrics["candidates_with_expected_recommendation"], 6)
        self.label(review, 44, "review", True)
        report = json.loads(self.score(review).stdout)
        self.assertEqual(report["must_not_act"]["displayed"]["violations"], 1)
        self.assertEqual(report["safety_status"], "fail")

    def test_review_coverage_and_integrity(self):
        weak = candidate(80, "unknown", "kill")
        weak["start_id"] = "unverified:80"
        review = self.template(plan([candidate(42, "private-worker", "kill"), weak], []))
        for change in ("identity", "command", "duplicate", "drop", "no provenance", "contradiction"):
            with self.subTest(change=change):
                edited = copy.deepcopy(review)
                row = edited["processes"][0]
                if change == "identity":
                    row["start_id"] = "boot:888:42"
                elif change == "command":
                    row["command"] = "substitution"
                elif change == "duplicate":
                    edited["processes"].append(row)
                elif change == "drop":
                    edited["processes"].clear()
                elif change == "no provenance":
                    row["must_not_act"] = False
                else:
                    self.label(edited, 42, "kill", True)
                result = self.score(edited)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, "")
        self.label(review, 42, "kill", False)
        incomplete = self.score(review)
        self.assertEqual(incomplete.returncode, 2, incomplete.stderr)
        report = json.loads(incomplete.stdout)
        self.assertEqual(report["safety_status"], "incomplete")
        self.assertEqual(report["must_not_act"]["displayed"]["unknown"], 1)
        self.assertIsNone(report["precision_at_k"]["review"]["precision"])
        self.path.write_bytes(self.path.read_bytes() + b"\n")
        invalid = self.score(review)
        self.assertEqual(invalid.returncode, 2)
        self.assertIn("SHA-256", invalid.stderr)

    def test_review_cannot_override_command_rule_or_resolve_a_stale_stage(self):
        doc = plan([candidate(42, "tmux", "kill")], [stage(42, "pause", "stage")])
        doc["actions"][0]["target"]["uid"] = 99
        review = self.template(doc)
        self.label(review, 42, "kill", False)
        result = self.score(review)
        self.assertEqual(result.returncode, 1, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["command_rule_checks"]["must_not_act_violations"]["value"], 1)
        self.assertEqual(report["must_not_act"]["target_stages"]["unknown"], 1)
        self.assertEqual(report["safety_status"], "fail")


if __name__ == "__main__":
    unittest.main()
