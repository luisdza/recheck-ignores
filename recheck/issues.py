"""Keep one GitHub issue per decision that needs another look.

New finding: open an issue. Its details change: edit it, and comment only if that is news,
not ages or EPSS scores drifting. It is no longer flagged (fixed, or decided again): comment
and close it. Issues from a source that could not be read this run are left alone, so a
missing permission never closes anything. Duplicates from overlapping runs are closed.

Each issue keeps a short history: one dated line each time its news changed, saying what changed.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
from collections import defaultdict
from collections.abc import Callable
from datetime import date, datetime, timezone
from typing import TYPE_CHECKING, Any
from urllib.parse import quote

if TYPE_CHECKING:
    from analyse import Decision

LABEL = "security-recheck"
KIND_LABELS = {  # kind -> (label, colour, description); namespaced so no existing label is reused
    "risk_accepted": (
        "recheck: risk accepted",
        "D93F0B",
        "Someone decided not to fix this; its reason is being rechecked",
    ),
    "untriaged": ("recheck: untriaged", "FBCA04", "Left open: nobody has decided about it yet"),
}
KINDS = {"risk_accepted": "risk accepted", "untriaged": "not yet triaged"}
MARKER = re.compile(r"<!-- recheck: (\S+) (\S+) -->")
HISTORY = re.compile(
    r"^- (\d{4}-\d{2}-\d{2}): `([a-z_]+)`(?:, triggered by ((?:`[a-z_]+`(?:, )?)+))?"
    r" \((?:opened|history starts|details changed|(?:(?:was|new|cleared) `[a-z_]+`(?:; )?)+)\)$"
)
# Triggers renamed since issues were first written: old name -> new name. Issues opened under
# the old name are retitled silently, and their fingerprints and histories still match.
RENAMED = {"likely_exploited": "elevated_exploitation_probability"}
HISTORY_KEPT = 20  # the newest lines kept, so a long-lived issue's body stays small
STATE = re.compile(r"<!-- recheck-state: ([0-9a-f]+) -->")
# Trigger text that changes from run to run without anything having happened: ages in days
# and EPSS scores. A change in these alone refreshes an issue without notifying anyone.
VOLATILE = re.compile(r"\b\d+ days\b|\bEPSS \d+%")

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


def body(d: Decision, repo: str, history: list[str] | None = None) -> str:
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
            f"<!-- recheck-state: {state(d)} -->",
            f"**{subject}** in `{repo}`",
            "",
            "### Decision or status",
            "",
            f"- Recorded by: {who}",
            f"- Recorded reason or status: {reason}",
            f"- Kind: {KINDS[d.kind]}",
            f"- State: `{d.state}`",
            "",
            *assumption_lines(d),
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
            *(["", "### History", "", *history[-HISTORY_KEPT:]] if history else []),
        ]
    )


def kind_label_changes(issue: Issue, d: Decision) -> list[str]:
    """The `gh issue edit` flags that give an issue its decision's kind label, and only that."""
    has = {str(label.get("name")) for label in issue.get("labels") or [] if isinstance(label, dict)}
    want = KIND_LABELS[d.kind][0]
    flags = [] if want in has else ["--add-label", want]
    for label, _, _ in KIND_LABELS.values():
        if label != want and label in has:
            flags += ["--remove-label", label]
    return flags


def parse_history(issue_body: str) -> list[str]:
    """The history lines recheck wrote in an issue, oldest first; anything else is ignored."""
    lines, inside = [], False
    for line in issue_body.splitlines():
        if line.startswith("### "):
            inside = line == "### History"
        elif inside and HISTORY.match(line):
            lines.append(line)
    return lines


def history_line(d: Decision, today: date, before: str | None) -> str:
    """One dated line: the decision's state and triggers, and what changed since `before`."""
    names = sorted({t for t, _ in d.triggers})
    line = f"- {today:%Y-%m-%d}: `{d.state}`"
    if names:
        line += ", triggered by " + ", ".join(f"`{t}`" for t in names)
    m = HISTORY.match(before or "")
    if m is None:
        return line + (" (opened)" if before is None else " (history starts)")
    was_state = m.group(2)
    was = {RENAMED.get(t, t) for t in re.findall(r"`([a-z_]+)`", m.group(3) or "")}
    changes = [f"was `{was_state}`"] if was_state != d.state else []
    changes += [f"new `{t}`" for t in names if t not in was]
    changes += [f"cleared `{t}`" for t in sorted(was - set(names))]
    return line + (f" ({'; '.join(changes)})" if changes else " (details changed)")


def assumption_lines(d: Decision) -> list[str]:
    """The assumptions the reason names, as tested; or how to name some."""
    if d.checks:
        return [
            "### Assumptions",
            "",
            *[f"- `{c.name}`: {c.status}, {safe_markdown(c.evidence)}" for c in d.checks],
            *[
                f"- `{name}` is also behind: {', '.join(others)}"
                for name, others in d.shared_with.items()
            ],
            "",
        ]
    if d.decided_by is None:
        return []  # nobody decided, so there is no reason to test
    hint = (
        "Name what this decision assumes in its comment, such as `assumes: dev-only`, and each "
        "run will test it. See the README for the assumptions recheck can test."
    )
    return [hint, ""]


def state(d: Decision) -> str:
    """A fingerprint of what a person would want to hear about: not ages or EPSS drift."""
    old_names = {new: old for old, new in RENAMED.items()}  # hash as before any rename
    triggers = sorted((old_names.get(t, t), VOLATILE.sub("#", why)) for t, why in d.triggers)
    facts = [d.subject, d.url, d.decided_by or "", f"{d.decided_at:%Y-%m-%d}", d.reason, triggers]
    return hashlib.sha256(json.dumps(facts).encode()).hexdigest()[:16]


def worth_a_comment(issue: Issue, d: Decision) -> bool:
    """Whether a change to the issue is news, rather than ages ticking over.

    A new title (subject or trigger names) is news. So is a new fingerprint; an issue from
    before fingerprints has none, and is judged by its title alone.
    """
    m = STATE.search(issue.get("body") or "")
    was = issue.get("title") or ""
    for old, new in RENAMED.items():  # a renamed trigger is not news
        was = re.sub(rf"\b{old}\b", new, was)
    return was != title(d) or (m is not None and m.group(1) != state(d))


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
    if not (issue.get("title") or "").startswith(f"[{ex_id}] "):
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
                "number,title,body,labels",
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
                {
                    "number": i["number"],
                    "title": i.get("title") or "",
                    "body": i.get("body") or "",
                    "labels": i.get("labels") or [],
                },
            )
    return list(merged.values())


def sync(  # noqa: PLR0913 - gh and today are seams for tests
    decisions: list[Decision],
    repo: str,
    issues_repo: str,
    loaded_sources: set[str],
    gh: Gh = run_gh,
    *,
    today: date | None = None,
) -> dict[str, list[str]]:
    """Open, update and close issues so there is one open per flagged decision."""
    today = today or datetime.now(timezone.utc).date()
    flagged = {d.id: d for d in decisions if d.triggers}
    labels = [
        (LABEL, "B60205", "A security decision whose reason may no longer hold"),
        *KIND_LABELS.values(),
    ]
    for name, colour, about in labels:
        gh(
            [
                "label",
                "create",
                name,
                "-R",
                issues_repo,
                "--force",
                "--color",
                colour,
                "--description",
                about,
            ]
        )
    done: dict[str, list[str]] = {
        "opened": [],
        "updated": [],
        "commented": [],
        "closed": [],
        "duplicates": [],
    }
    existing = one_issue_each(gh, repo, issues_repo, done["duplicates"])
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
                    body(d, repo, [history_line(d, today, None)]),
                    "--label",
                    LABEL,
                    "--label",
                    KIND_LABELS[d.kind][0],
                ]
            )
            done["opened"].append(ex_id)
            continue
        # A comment, which notifies, is kept for real news; an edit notifies no one, so ages
        # and EPSS scores stay current without noise. The comment goes first: the edit stores
        # the new fingerprint and history, so if the comment fails, the next run tries again.
        history = parse_history(current.get("body") or "")
        news = worth_a_comment(current, d)
        if news:
            history.append(history_line(d, today, history[-1] if history else ""))
        text = body(d, repo, history)
        relabel = kind_label_changes(current, d)
        if current["title"] != title(d) or current.get("body") != text or relabel:
            n = str(current["number"])
            if news:
                comment = "The review details changed.\n\n" + text
                gh(["issue", "comment", n, "-R", issues_repo, "--body", comment])
                done["commented"].append(ex_id)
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
                    text,
                    *relabel,
                ]
            )
            done["updated"].append(ex_id)

    for ex_id, issue in sorted(existing.items()):
        if ex_id in flagged or source_from_id(ex_id) not in loaded_sources:
            continue
        close(
            gh,
            issues_repo,
            issue,
            "Nothing is flagged any more: it was fixed, or decided again recently. Closing.",
        )
        done["closed"].append(ex_id)
    return done


def one_issue_each(gh: Gh, repo: str, issues_repo: str, closed: list[str]) -> dict[str, Issue]:
    """The open issue for each of the repository's decisions, closing any duplicates.

    The oldest is kept. Others come from overlapping runs, and are safe to close whatever the
    decision's state, since the one kept carries it on.
    """
    matching: defaultdict[str, list[Issue]] = defaultdict(list)
    for issue in paginated_open_issues(gh, issues_repo):
        if ex_id := valid_issue_marker(issue, repo):
            matching[ex_id].append(issue)
    kept = {}
    for ex_id, found in sorted(matching.items()):
        kept[ex_id], *extra = sorted(found, key=lambda i: int(i["number"]))
        for issue in extra:
            close(gh, issues_repo, issue, f"Duplicate of #{kept[ex_id]['number']}. Closing.")
            closed.append(f"{ex_id} #{issue['number']}")
    return kept


def close(gh: Gh, issues_repo: str, issue: Issue, why: str) -> None:
    """Close one issue with a comment saying why."""
    gh(["issue", "close", str(issue["number"]), "-R", issues_repo, "--comment", why])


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
