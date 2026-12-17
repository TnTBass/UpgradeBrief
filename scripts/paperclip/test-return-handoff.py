"""Exercise repeat delivery without calling Paperclip, GitHub, or Orca."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("handoff", Path(__file__).with_name("return-handoff.py"))
relay = importlib.util.module_from_spec(spec)
spec.loader.exec_module(relay)

PARENT = {"parentId": "repo::/parent", "repoId": "repo", "path": "/parent"}
TASK = {
    "identifier": "EXP-42", "id": "task", "createdAt": "2026-12-16T00:00:00Z",
    "title": "UpgradeBrief catalog triage test", "status": "done",
    "description": "Read-only UpgradeBrief catalog alert. https://github.com/TnTBass/UpgradeBrief/issues/54",
    "assigneeAgentId": relay.CHIEF, "createdByUserId": relay.OPERATOR,
}
REPORT = {"authorAgentId": relay.CHIEF, "createdAt": "2026-12-16T00:01:00Z",
          "body": "## Orca handoff\nReview KB4966."}


class RepeatHandoffTest(unittest.TestCase):
    def relay_repeat(self, child_exists, branch_exists=True, issue_state="OPEN", reports=None, task_status="done"):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            (root / "orca-handoff-parent.json").write_text(json.dumps(PARENT))
            (root / "orca-handoff-started").write_text("2026-12-01T00:00:00Z")
            (root / "orca-handoff-state").mkdir()
            receipt = root / "orca-handoff-state/EXP-42.json"
            branch = "refs/heads/retained-repair"
            receipt.write_text(json.dumps({"status": "staged", "worktreeId": "repo::/old",
                                           "branch": branch, "chatSessionId": "old-chat"}))
            repeats = root / "orca-repeat-failures/EXP-42"
            repeats.mkdir(parents=True)
            (repeats / "1234").touch()
            child = {"id": "repo::/old" if child_exists else "repo::/new", "parentWorktreeId": PARENT["parentId"],
                     "repoId": PARENT["repoId"], "branch": branch, "linkedIssue": 54}
            commands = []

            def fake_json(*args, **kwargs):
                if args[0] == "gh":
                    return {"state": issue_state}
                if args[2] == "list":
                    return [{**TASK, "status": task_status}]
                return reports if reports is not None else [REPORT]

            def fake_orca(*args, **kwargs):
                commands.append(args)
                if args[0] == "list":
                    return {"worktrees": [child] if child_exists else []}
                if args[0] == "show":
                    return {"worktree": PARENT}
                if args[0] == "create":
                    return {"worktree": child, "launch": {"outcome": {"kind": "structured", "sessionId": "new-chat"},
                                                          "prompt": {"outcome": "journaled"}}}

            with patch.object(relay, "ROOT", root), patch.object(relay, "run_json", fake_json), \
                 patch.object(relay, "orca", fake_orca), patch.object(relay.subprocess, "run") as git:
                git.return_value.returncode = 0 if branch_exists else 2
                self.assertEqual(relay.main(None), 0)
                delivered = commands.copy()
                self.assertEqual(relay.main(None), 0)
                self.assertEqual(commands, delivered)
            record = json.loads(receipt.read_text())
            self.assertEqual(record["repeatRunIds"], ["1234"])
            return commands, record

    def test_existing_child_keeps_its_chat(self):
        commands, record = self.relay_repeat(child_exists=True, task_status="in_progress")
        self.assertEqual([args[0] for args in commands], ["list", "set"])
        self.assertIn("/actions/runs/1234", commands[-1][commands[-1].index("--comment") + 1])
        self.assertEqual(record["chatSessionId"], "old-chat")

    def test_missing_child_opens_native_chat(self):
        for branch_exists, base in [(True, "refs/heads/retained-repair"), (False, "origin/main")]:
            with self.subTest(base=base):
                commands, record = self.relay_repeat(child_exists=False, branch_exists=branch_exists)
                create = next(args for args in commands if args[0] == "create")
                self.assertEqual(create[create.index("--base-branch") + 1], base)
                self.assertEqual(create[create.index("--surface") + 1], "chat")
                prompt = create[create.index("--prompt") + 1]
                self.assertIn("Start your first reply with **Next action**", prompt)
                self.assertIn("verification path with its expected result", prompt)
                self.assertIn("Review KB4966", prompt)
                self.assertIn("/actions/runs/1234", prompt)
                self.assertEqual(record["chatSessionId"], "new-chat")

    def test_closed_source_stays_closed(self):
        commands, record = self.relay_repeat(child_exists=False, issue_state="CLOSED")
        self.assertEqual(commands, [])
        self.assertEqual(record["status"], "source-closed")
        self.assertEqual(record["chatSessionId"], "old-chat")

    def test_newer_no_action_report_supersedes_old_handoff(self):
        newer = {**REPORT, "createdAt": "2026-12-16T00:02:00Z", "body": "## No Orca handoff"}
        commands, record = self.relay_repeat(child_exists=False, reports=[newer, REPORT])
        self.assertEqual(commands, [])
        self.assertEqual(record["status"], "no-action")
        self.assertEqual(record["branch"], "refs/heads/retained-repair")


if __name__ == "__main__":
    unittest.main()
