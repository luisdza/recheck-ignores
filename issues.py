"""Keep one GitHub issue per decision that needs another look.

New finding: open an issue. Its triggers change: retitle it and comment. It is no longer
flagged (fixed, or decided again): comment and close it. Issues from a source that could
not be read this run are left alone, so a missing permission never closes anything.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
from typing import Callable

LABEL = "security-recheck"
MARKER = re.compile(r"<!-- recheck: (\S+) (\S+) -->")

Gh = Callable[[list], str]


def run_gh(args: list) -> str:
    env = dict(os.environ)
    if os.environ.get("ISSUES_TOKEN"):   # issues may be written with a different token than the read
        env["GH_TOKEN"] = os.environ["ISSUES_TOKEN"]
    return subprocess.run(["gh", *args], check=True, capture_output=True, text=True,
                          encoding="utf-8", env=env).stdout


def title(d) -> str:
    return f"[{d.id}] {d.subject}: {', '.join(sorted({t for t, _ in d.triggers}))}"[:250]


def body(d, repo: str) -> str:
    who = f"{d.decided_by}, {d.decided_at:%Y-%m-%d}" if d.decided_by else f"nobody; open since {d.decided_at:%Y-%m-%d}"
    return "\n".join([
        f"<!-- recheck: {repo} {d.id} -->",
        f"**{d.subject}** in `{repo}`: {d.url}", "",
        f"- Decided by: {who}",
        f"- Recorded reason: {d.reason}", "",
        "Why it needs another look:", "",
        *[f"- `{t}`: {why}" for t, why in d.triggers], "",
        "Fix it, or record a fresh decision on GitHub (dismiss the alert again with a comment that "
        "says why). This issue closes itself on the next run once nothing is flagged."])


def sync(decisions, repo: str, issues_repo: str, loaded_sources: set, gh: Gh = run_gh) -> dict[str, list]:
    flagged = {d.id: d for d in decisions if d.triggers}
    gh(["label", "create", LABEL, "-R", issues_repo, "--force", "--color", "B60205",
        "--description", "A security decision whose reason may no longer hold"])
    listed = json.loads(gh(["issue", "list", "-R", issues_repo, "--state", "open", "--label", LABEL,
                            "--json", "number,title,body", "--limit", "1000"]))
    existing = {}
    for issue in listed:
        m = MARKER.search(issue.get("body") or "")
        if m and m.group(1) == repo:
            existing[m.group(2)] = issue

    done = {"opened": [], "updated": [], "closed": []}
    for ex_id, d in sorted(flagged.items()):
        issue = existing.get(ex_id)
        if issue is None:
            gh(["issue", "create", "-R", issues_repo, "--title", title(d), "--body", body(d, repo), "--label", LABEL])
            done["opened"].append(ex_id)
        elif issue["title"] != title(d):
            n = str(issue["number"])
            gh(["issue", "edit", n, "-R", issues_repo, "--title", title(d), "--body", body(d, repo)])
            gh(["issue", "comment", n, "-R", issues_repo, "--body", "The triggers changed.\n\n" + body(d, repo)])
            done["updated"].append(ex_id)

    for ex_id, issue in sorted(existing.items()):
        if ex_id in flagged or source_from_id(ex_id) not in loaded_sources:
            continue
        gh(["issue", "close", str(issue["number"]), "-R", issues_repo, "--comment",
            "Nothing is flagged any more: it was fixed, or decided again recently. Closing."])
        done["closed"].append(ex_id)
    return done


PREFIXES = {"dependabot-alert-": "dependabot_alerts", "dependabot-package-": "dependabot_alerts",
            "dependabot-pr-": "dependabot_prs", "code-scanning-": "code_scanning_alerts",
            "secret-scanning-": "secret_scanning_alerts"}


def source_from_id(ex_id: str) -> str:
    return next((s for prefix, s in PREFIXES.items() if ex_id.startswith(prefix)), "")
