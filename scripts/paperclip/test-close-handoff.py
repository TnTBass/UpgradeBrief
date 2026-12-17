"""Check closeout safeguards without mutating live workspaces."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = spec_from_file_location("closeout", Path(__file__).with_name("close-handoff.py"))
closeout = module_from_spec(spec)
spec.loader.exec_module(closeout)


class CloseoutTest(unittest.TestCase):
    def test_requires_matching_github_issue_and_main(self):
        pull = {"baseRefName": "main", "isCrossRepository": False,
                "closingIssuesReferences": [{"url": "https://github.com/TnTBass/UpgradeBrief/issues/64"}]}
        with patch.object(closeout.relay, "run_json", return_value=[{**pull, "baseRefName": "trial"}, pull]):
            self.assertEqual(closeout.matching_pull({"branch": "refs/heads/repair", "issue": 64}), pull)

    def test_worktree_removal_requires_clean_idle_and_saves_evidence(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            path = root / "work"
            (path / "artifacts").mkdir(parents=True)
            (path / "artifacts/report.json").write_text("verification")
            archive = root / "archive/EXP-44"
            archive.mkdir(parents=True)
            dest = {"repoId": "repo", "parentId": "parent", "path": str(root)}
            record = {"worktreeId": "child", "branch": "refs/heads/topic", "issue": 64,
                      "ownsWorktree": True, "recovery": {"head": "merged-head"}}
            row = {"worktreeId": "child", "repoId": "repo", "parentWorktreeId": "parent",
                   "branch": record["branch"], "linkedIssue": 64, "displayName": "paperclip-exp-44",
                   "path": str(path), "agents": [{"state": "working"}]}

            def fake_orca(command, *args, **kwargs):
                if command == "ps":
                    return {"worktrees": [row]}
                self.assertEqual((command, *args), ("rm", "--worktree", "id:child"))
                self.assertEqual(next(archive.glob("artifacts-*/report.json")).read_text(), "verification")
                (path / "artifacts/report.json").unlink()
                (path / "artifacts").rmdir()
                path.rmdir()

            with patch.object(closeout.relay, "ROOT", root), patch.object(closeout.relay, "orca", side_effect=fake_orca) as orca, \
                 patch.object(closeout, "git") as git:
                git.return_value = " M local.txt"
                self.assertIn("untracked changes", closeout.remove_worktree("EXP-44", record, dest, lambda: None))
                git.return_value = ""
                self.assertIn("active agent", closeout.remove_worktree("EXP-44", record, dest, lambda: None))
                self.assertEqual([call.args[0] for call in orca.call_args_list], ["ps", "ps"])
                row["agents"] = [{"state": "idle"}]
                git.side_effect = ["", "merged-head", "", "", "artifacts/\nartifacts/catalog-review/"]
                self.assertEqual(closeout.remove_worktree("EXP-44", record, dest, lambda: None), "removed")


if __name__ == "__main__":
    unittest.main()
