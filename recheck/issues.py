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
from collections.abc import Callable
from typing import TYPE_CHECKING, Any
from urllib.parse import quote

if TYPE_CHECKING:
    from analyse import Decision

LABEL = "security-recheck"
MARKER = re.compile(r"<!-- recheck: (\S+) (\S+) -->")

ISSUE_LIST_LIMIT = 1000  # the most `gh issue list` returns; past it, page through the API

Issue = dict[str, Any]
Gh = Callable[[list[str]], str]


def run_gh(args: list[str]) -> str:
    """Run gh with ISSUES_TOKEN when it is set; raise if gh fails."""
    env = dict(os.environ)
    if os.environ.get("ISSUES_TOKEN"):  # issues may be written with a different token than the read
        env["GH_TOKEN"] = os.environ["ISSUES_TOKEN"]
    # gh comes from PATH and gets a list, never a shell string.
    return subprocess.run(  # noqa: S603
        ["gh", *args],  # noqa: S607
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
    ).stdout


def title(d: Decision) -> str:
    """The issue title: the decision's ID and subject, and what flagged it."""
    subject = safe_markdown(d.subject).replace("\n", " ")
    return f"[{d.id}] {subject}: {', '.join(sorted({t for t, _ in d.triggers}))}"[:250]


def body(d: Decision, repo: str) -> str:
    """The issue body, with the marker that ties the issue to its decision."""
    who = (
        f"{safe_markdown(d.decided_by)}, {d.decided_at:%Y-%m-%d}"
        if d.decided_by
        else f"nobody; open since {d.decided_at:%Y-%m-%d}"
    )
    reason = safe_markdown(d.reason)
    subject = safe_markdown(d.subject)
    url = quote(d.url, safe=":/?#[]@!$&'*+,;=%-._~")
    if d.source == "dependabot_prs":
        action = (
            f"[Review the pull request]({url}) and decide whether to update "
            "or record why it remains held back."
        )
    elif d.source == "secret_scanning_alerts":
        action = (
            f"[Review the alert]({url}) and determine whether to revoke the secret "
            "or update its resolution."
        )
    else:
        action = (
            f"[Review the alert]({url}) and decide whether to fix it "
            "or update the recorded decision."
        )
    return "\n".join(
        [
            f"<!-- recheck: {repo} {d.id} -->",
            f"**{subject}** in `{repo}`",
            "",
            "### Decision or status",
            "",
            f"- Recorded by: {who}",
            f"- Recorded reason or status: {reason}",
            "",
            "### Why review?",
            "",
            *[f"- `{t}`: {safe_markdown(why)}" for t, why in d.triggers],
            "",
            "These signals suggest a review; they do not prove a recorded decision is wrong.",
            "",
            "### Next step",
            "",
            action,
            "",
            "This issue closes after a later run finds no triggers, if the source is available.",
        ]
    )


def safe_markdown(text: str) -> str:
    """Limit attacker-controlled text before it enters a GitHub issue body."""
    text = (text or "").replace("\r", " ").replace("\n", " ").replace("\x00", "")
    text = text[:4000]
    return (
        text.replace("\\", "\\\\")
        .replace("`", "\\`")
        .replace("*", "\\*")
        .replace("_", "\\_")
        .replace("#", "\\#")
        .replace("~", "\\~")
        .replace("@", "@\u200b")
        .replace("[", "\\[")
        .replace("]", "\\]")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


def valid_issue_marker(issue: Issue, repo: str) -> str | None:
    """Return the decision ID an issue belongs to, if it is this repository's and untampered."""
    m = MARKER.search(issue.get("body") or "")
    if not m or m.group(1) != repo:
        return None
    ex_id = m.group(2)
    title = issue.get("title") or ""
    if not title.startswith(f"[{ex_id}] "):
        return None
    return ex_id


def paginated_open_issues(gh: Gh, issues_repo: str) -> list[Issue]:
    """Every open issue with the label, even past the `gh issue list` limit."""
    listed: list[Issue] = json.loads(
        gh(
            [
                "issue",
                "list",
                "-R",
                issues_repo,
                "--state",
                "open",
                "--label",
                LABEL,
                "--json",
                "number,title,body",
                "--limit",
                str(ISSUE_LIST_LIMIT),
            ]
        )
    )
    if len(listed) < ISSUE_LIST_LIMIT:
        return listed

    pages = gh(
        [
            "api",
            "--paginate",
            "--slurp",
            f"repos/{issues_repo}/issues?state=open&labels={LABEL}&per_page=100",
        ]
    )
    try:
        api_pages = json.loads(pages)
        if isinstance(api_pages, list) and api_pages and isinstance(api_pages[0], list):
            api_issues = [item for page in api_pages for item in page]
        else:
            api_issues = api_pages if isinstance(api_pages, list) else []
    except json.JSONDecodeError:
        api_issues = []
    merged = {str(i["number"]): i for i in listed}
    for i in api_issues:
        if "pull_request" not in i:
            merged.setdefault(
                str(i["number"]),
                {"number": i["number"], "title": i.get("title") or "", "body": i.get("body") or ""},
            )
    return list(merged.values())


def sync(
    decisions: list[Decision],
    repo: str,
    issues_repo: str,
    loaded_sources: set[str],
    gh: Gh = run_gh,
) -> dict[str, list[str]]:
    """Open, update and close issues so there is one open per flagged decision."""
    flagged = {d.id: d for d in decisions if d.triggers}
    gh(
        [
            "label",
            "create",
            LABEL,
            "-R",
            issues_repo,
            "--force",
            "--color",
            "B60205",
            "--description",
            "A security decision whose reason may no longer hold",
        ]
    )
    listed = paginated_open_issues(gh, issues_repo)
    existing: dict[str, Issue] = {}
    for issue in listed:
        ex_id = valid_issue_marker(issue, repo)
        if ex_id:
            existing[ex_id] = issue

    done: dict[str, list[str]] = {"opened": [], "updated": [], "closed": []}
    for ex_id, d in sorted(flagged.items()):
        current = existing.get(ex_id)
        if current is None:
            gh(
                [
                    "issue",
                    "create",
                    "-R",
                    issues_repo,
                    "--title",
                    title(d),
                    "--body",
                    body(d, repo),
                    "--label",
                    LABEL,
                ]
            )
            done["opened"].append(ex_id)
        elif current["title"] != title(d) or current.get("body") != body(d, repo):
            n = str(current["number"])
            gh(
                [
                    "issue",
                    "edit",
                    n,
                    "-R",
                    issues_repo,
                    "--title",
                    title(d),
                    "--body",
                    body(d, repo),
                ]
            )
            gh(
                [
                    "issue",
                    "comment",
                    n,
                    "-R",
                    issues_repo,
                    "--body",
                    "The review details changed.\n\n" + body(d, repo),
                ]
            )
            done["updated"].append(ex_id)

    for ex_id, issue in sorted(existing.items()):
        if ex_id in flagged or source_from_id(ex_id) not in loaded_sources:
            continue
        gh(
            [
                "issue",
                "close",
                str(issue["number"]),
                "-R",
                issues_repo,
                "--comment",
                "Nothing is flagged any more: it was fixed, or decided again recently. Closing.",
            ]
        )
        done["closed"].append(ex_id)
    return done


PREFIXES = {
    "dependabot-alert-": "dependabot_alerts",
    "dependabot-auto-dismissed-": "dependabot_alerts",
    "dependabot-package-": "dependabot_alerts",
    "dependabot-pr-": "dependabot_prs",
    "code-scanning-": "code_scanning_alerts",
    "secret-scanning-": "secret_scanning_alerts",
}


def source_from_id(ex_id: str) -> str:
    """The source a decision ID came from, or an empty string."""
    return next((s for prefix, s in PREFIXES.items() if ex_id.startswith(prefix)), "")
