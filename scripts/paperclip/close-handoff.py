#!/usr/bin/env python3
"""Record verified catalog recovery and retire the corresponding Orca handoff."""
import argparse
from datetime import datetime, timezone
import fcntl
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

spec = spec_from_file_location("handoff", Path(__file__).with_name("return-handoff.py"))
relay = module_from_spec(spec)
spec.loader.exec_module(relay)
SHA = re.compile(r"[a-f0-9]{40}")
HOSTS = ("upgradebrief.com", "www.upgradebrief.com")
PR_FIELDS = "number,url,baseRefName,headRefOid,mergeCommit,isCrossRepository,closingIssuesReferences"


def git(path, *args):
    return subprocess.check_output(["git", "-C", str(path), *args], text=True, timeout=45).strip()


def matching_pull(record):
    pulls = relay.run_json("gh", "pr", "list", "-R", relay.REPO, "--state", "merged",
                           "--head", record["branch"].removeprefix("refs/heads/"), "--json", PR_FIELDS)
    issue_url = f"https://github.com/{relay.REPO}/issues/{record['issue']}"
    matches = [pr for pr in pulls if pr["baseRefName"] == "main" and not pr["isCrossRepository"]
               and any(issue["url"] == issue_url for issue in pr["closingIssuesReferences"])]
    if len(matches) > 1:
        raise RuntimeError("Multiple merged pull requests close the linked issue from this branch")
    return matches[0] if matches else None


def recovery_for(pr, retained_path):
    commit = pr["mergeCommit"]["oid"]
    if not SHA.fullmatch(commit):
        raise RuntimeError("Invalid GitHub merge SHA")
    main = git(retained_path, "rev-parse", "refs/remotes/origin/main")
    git(retained_path, "merge-base", "--is-ancestor", commit, main)
    raw = git(retained_path, "show", f"{commit}:src/data/catalog.snapshot.json")
    snapshot = json.loads(raw)
    catalog_hash = subprocess.check_output(
        ["node", "-e", "const fs = require('node:fs'); const crypto = require('node:crypto');"
         "process.stdout.write(crypto.createHash('sha256').update(JSON.stringify(JSON.parse(fs.readFileSync(0)))).digest('hex'));"],
        input=raw, text=True, timeout=15)
    expected = {entry["productId"]: entry["validatedAt"] for entry in snapshot["productValidation"]}
    if not expected or any(entry["state"] != "validated" for entry in snapshot["productValidation"]):
        raise RuntimeError("Merge snapshot contains retained or missing product validation")
    readbacks = {}
    for host in HOSTS:
        url = f"https://{host}/catalog-health.json?commit={commit}"
        output = subprocess.check_output(
            ["curl", "--fail", "--silent", "--show-error", "--location", "--max-redirs", "3",
             "--proto", "=https", "--proto-redir", "=https", "--max-time", "20",
             "--header", "Cache-Control: no-cache", "--write-out", "\n%{url_effective}", url],
            text=True, timeout=25)
        payload, final_url = output.rsplit("\n", 1)
        if final_url not in [f"https://{name}/catalog-health.json?commit={commit}" for name in HOSTS]:
            raise RuntimeError(f"Unexpected catalog health redirect for {host}")
        health = json.loads(payload)
        products = {entry["productId"]: entry["validatedAt"] for entry in health["productValidation"]
                    if entry["state"] == "validated"}
        if health["commit"] != commit or health["catalogHash"] != catalog_hash or products != expected or len(health["productValidation"]) != len(expected):
            raise RuntimeError(f"{host} has not verified the merged catalog")
        readbacks[host] = health
    return {"pr": pr["url"], "commit": commit, "head": pr["headRefOid"],
            "catalogHash": catalog_hash, "verifiedAt": datetime.now(timezone.utc).isoformat(), "readbacks": readbacks}


def ensure_repair(task, identifier, record):
    title = f"UpgradeBrief catalog repair for {identifier}"
    matches = relay.run_json(relay.PAPERCLIP, "issue", "list", "-C", relay.COMPANY, "--match", title, "--json")
    matches = [item for item in matches if item["title"] == title and item.get("parentId") == task["id"]]
    if len(matches) > 1:
        raise RuntimeError("Multiple Paperclip repair tasks match this handoff")
    if matches:
        return matches[0]
    return relay.run_json(
        relay.PAPERCLIP, "issue", "create", "-C", relay.COMPANY, "--title", title,
        "--parent-id", task["id"], "--status", "todo", "--json", "--description",
        f"Repair the catalog failure from {record['paperclip']}. "
        f"GitHub issue: https://github.com/{relay.REPO}/issues/{record['issue']}. "
        f"Orca worktree: {record['worktreeId']}. "
        "Complete after the merged catalog and product validation are confirmed on both production hostnames.")


def remove_worktree(identifier, record, dest, save):
    if not record.get("ownsWorktree"):
        return "retained: shared or unverified worktree ownership"
    result = relay.orca("ps", "--limit", "10000", cwd=dest["path"])
    if result.get("truncated"):
        raise RuntimeError("Cannot prove Orca worktree state from a truncated listing")
    matches = [row for row in result["worktrees"] if row.get("worktreeId") == record["worktreeId"]]
    if not matches and record.get("removalStarted") and not Path(record["removalStarted"]).exists():
        return "removed"
    if len(matches) != 1:
        raise RuntimeError("Cannot identify the exact Orca worktree")
    row = matches[0]
    if (row["repoId"] != dest["repoId"] or row["parentWorktreeId"] != dest["parentId"]
            or row.get("linkedIssue") != record["issue"] or row["displayName"] != f"paperclip-{identifier.lower()}" or row["branch"] != record["branch"]):
        raise RuntimeError("Orca worktree identity or parent changed")
    path = Path(row["path"])
    if path.resolve() == Path(dest["path"]).resolve():
        raise RuntimeError("Refusing to remove the retained workspace")
    if git(path, "status", "--porcelain=v1", "--untracked-files=all"):
        return "retained: staged, unstaged, or untracked changes"
    if (row.get("childWorktreeIds") or row.get("isPinned") or row.get("hasAttachedPty")
            or row.get("liveTerminalCount") or row.get("unverifiableTerminalCount")):
        return "retained: pinned worktree, open terminals, or child worktrees"
    if any(
            agent.get("state") not in {"idle", "completed", "done", "stopped"} for agent in row["agents"]):
        return "retained: active agent"
    if git(path, "rev-parse", "HEAD") != record["recovery"]["head"]:
        return "retained: worktree tip differs from the verified pull request"
    git(dest["path"], "fetch", "origin", "main")
    git(path, "merge-base", "--is-ancestor", "HEAD", "refs/remotes/origin/main")
    ignored = git(path, "ls-files", "--others", "--ignored", "--exclude-standard", "--directory").splitlines()
    if any(not item.startswith(("artifacts/", "node_modules/", "dist/")) for item in ignored):
        return "retained: ignored files outside the known artifact and build directories"
    archive = relay.ROOT / "archive" / identifier
    artifacts = path / "artifacts"
    if artifacts.is_dir():
        with tempfile.TemporaryDirectory(dir=archive) as staging:
            copy = Path(staging) / "artifacts"
            shutil.copytree(artifacts, copy, symlinks=True)
            copy.replace(archive / f"artifacts-{Path(staging).name}")
    record["removalStarted"] = str(path)
    save()
    relay.orca("rm", "--worktree", f"id:{record['worktreeId']}", cwd=dest["path"])
    return "removed" if not path.exists() else "retained: Orca removal has not completed"


def close(identifier, record, dest, save, adopt):
    task = relay.run_json(relay.PAPERCLIP, "issue", "get", identifier, "--json")
    if (task["status"] != "done" or not task["title"].startswith("UpgradeBrief catalog triage ")
            or task.get("createdByUserId") != relay.OPERATOR or task.get("createdByAgentId")):
        return
    if f"https://github.com/{relay.REPO}/issues/{record['issue']}" not in task["description"]:
        raise RuntimeError("Handoff receipt does not match the Paperclip triage issue")
    if adopt:
        worktree = relay.orca("show", "--worktree", f"id:{record['worktreeId']}", cwd=dest["path"])["worktree"]
        if worktree["displayName"] != f"paperclip-{identifier.lower()}" or worktree["parentWorktreeId"] != dest["parentId"]:
            raise RuntimeError("Legacy receipt is not a dedicated handoff child")
        record.update(catalogCloseout=True, ownsWorktree=True)
        save()
    if not record.get("repairId"):
        repair = ensure_repair(task, identifier, record)
        record.update(repairId=repair["id"], repairIdentifier=repair["identifier"])
        save()
    if not record.get("recovery"):
        pr = matching_pull(record)
        if not pr:
            return
        git(dest["path"], "fetch", "origin", "main")
        record["recovery"] = recovery_for(pr, dest["path"])
        save()
    recovery = record["recovery"]
    archive = relay.ROOT / "archive" / identifier
    archive.mkdir(exist_ok=True, parents=True)
    (archive / "recovery.json").write_text(json.dumps(recovery, indent=2) + "\n")
    repair = relay.run_json(relay.PAPERCLIP, "issue", "get", record["repairId"], "--json")
    if repair.get("parentId") != task["id"]:
        raise RuntimeError("Repair task is no longer linked to this triage task")
    if repair["status"] != "done":
        relay.run_json(relay.PAPERCLIP, "issue", "update", repair["id"], "--status", "done", "--json", "--comment",
                       f"Verified recovery on {' and '.join(HOSTS)}. PR: {recovery['pr']}. "
                       f"Deployed commit: {recovery['commit']}. Catalog SHA-256: {recovery['catalogHash']}.")
    for name, issue in (("repairArchived", repair), ("triageArchived", task)):
        if not record.get(name):
            relay.run_json(relay.PAPERCLIP, "issue", "archive", issue["id"], "--json")
            record[name] = True
            save()
    record["cleanup"] = remove_worktree(identifier, record, dest, save)
    record.pop("closeoutError", None)
    save()
    print(f"{identifier} / {repair['identifier']}: recovery verified and archived; worktree {record['cleanup']}")


def main(include):
    dest = json.loads((relay.ROOT / "orca-handoff-parent.json").read_text())
    state_dir = relay.ROOT / "orca-handoff-state"
    failures = False
    if include and (not relay.TASK_ID.fullmatch(include) or not (state_dir / f"{include}.json").is_file()):
        print("No handoff receipt for the selected Paperclip issue", file=sys.stderr)
        return 1
    with (state_dir / "relay.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        for receipt in sorted(state_dir.glob("EXP-*.json")):
            identifier = receipt.stem
            if not relay.TASK_ID.fullmatch(identifier) or (include and identifier != include):
                continue
            record = json.loads(receipt.read_text())
            if record.get("cleanup") == "removed" or not record.get("issue") or not record.get("branch"):
                continue
            adopt = bool(include and not record.get("catalogCloseout"))
            if not adopt and not record.get("catalogCloseout"):
                continue
            try:
                close(identifier, record, dest, lambda: relay.save_receipt(receipt, record, set()), adopt)
            except Exception as error:
                failures = True
                record["closeoutError"] = str(error)
                relay.save_receipt(receipt, record, set())
                print(f"{identifier}: {error}", file=sys.stderr)
    return int(failures)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--include", help="Adopt and test a single existing catalog handoff")
    sys.exit(main(parser.parse_args().include))
