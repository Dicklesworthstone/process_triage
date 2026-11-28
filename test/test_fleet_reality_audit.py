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


if __name__ == "__main__":
    unittest.main()
