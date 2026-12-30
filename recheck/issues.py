"""Keep one GitHub issue per decision that needs another look.

New findings can open issues. Material changes update trusted reviews and may post news.
Positive evidence is required to close a review; missing evidence leaves it unresolved.
Identical trusted duplicates may be closed within the run mutation budget.

Each issue keeps a short history: one dated line each time its news changed, saying what changed.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import unicodedata
from collections import defaultdict
from collections.abc import Callable
from datetime import date, datetime, timedelta, timezone
from typing import TYPE_CHECKING, Any
from urllib.parse import quote, unquote, urlsplit

from sbom import timestamp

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
MAX_WRITES = 40
ACTIONS_BOT_ID = 41898282
MANAGEMENT = re.compile(r"^<!-- recheck-management: ([0-9a-f]+) -->$", re.MULTILINE)

Issue = dict[str, Any]
Gh = Callable[[list[str]], str]


def run_gh(args: list[str]) -> str:
    """Run gh with ISSUES_TOKEN when it is set; raise if gh fails."""
    env = dict(os.environ)
    if os.environ.get("ISSUES_TOKEN"):  # issues may be written with a different token than the read
        env["GH_TOKEN"] = os.environ["ISSUES_TOKEN"]
    # gh comes from PATH and gets a list, never a shell string.
    result = subprocess.run(  # noqa: S603
        ["gh", *args],  # noqa: S607
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        env=env,
    )
    if result.returncode:
        raise RuntimeError("GitHub issue operation failed; review remains unresolved")
    return result.stdout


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
    if d.source == "dependabot_prs":
        action = (
            f"{source_link('Review the pull request', d.url, repo)} and decide whether to update "
            "or record why it remains held back."
        )
    elif d.source == "secret_scanning_alerts":
        action = (
            f"{source_link('Review the alert', d.url, repo)} "
            "and determine whether to revoke the secret "
            "or update its resolution."
        )
    else:
        action = (
            f"{source_link('Review the alert', d.url, repo)} and decide whether to fix it "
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
            (
                "This issue closes only with positive evidence of resolution or a fresh decision. "
                "Review remains open if evidence is insufficient."
            ),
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


# Said once in the body, not in the trigger text, so existing issues are edited without a comment.
TITLE_ONLY_DEV_ONLY = (
    "- Note: with no Dependabot alert for the package, `dev-only` rests on Dependabot's title "
    "alone, which can contradict it but never support it. It stays unknown, with "
    "`assumption_unverifiable`, for as long as the hold lasts. That is expected: the trigger "
    "keeps the claim visible, and fires as `assumption_contradicted` if the title says `(deps)` "
    "or an alert shows the package at runtime."
)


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
            *(
                [TITLE_ONLY_DEV_ONLY]
                if any(
                    c.name == "dev-only" and c.status == "unknown" and c.basis == "indirect"
                    for c in d.checks
                )
                else []
            ),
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
    text = "".join(
        " " if unicodedata.category(c).startswith("C") or c in "\u2028\u2029" else c
        for c in (text or "")
    )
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
        .replace("|", "\\|")
        .replace("::", "&#58;&#58;")
        .replace("://", "&#58;//")
    )


def source_link(label: str, url: str, repo: str) -> str:
    """Link only to the source repository on GitHub, without arbitrary external URLs."""
    try:
        parsed = urlsplit(url)
        path = unquote(parsed.path)
        if (
            parsed.scheme == "https"
            and parsed.netloc == "github.com"
            and path.casefold().startswith(f"/{repo.casefold()}/")
            and not (set(path.split("/")) & {".", ".."})
            and "\\" not in path
            and not any(c.isspace() or unicodedata.category(c).startswith("C") for c in url)
        ):
            return f"[{safe_markdown(label)}]({quote(url, safe=':/?&=%-._~#')})"
    except ValueError:
        pass
    return safe_markdown(label) + " on GitHub"


def management(issue: Issue) -> Issue:
    """Read the versioned reconciliation record, or an empty record for a legacy issue."""
    match = MANAGEMENT.search(issue.get("body") or "")
    if match:
        try:
            value = json.loads(bytes.fromhex(match.group(1)))
            if isinstance(value, dict):
                return value
        except (ValueError, UnicodeError):
            pass
    return {}


def managed_body(
    d: Decision, repo: str, history: list[str], context: Issue, *, prior: Issue | None = None
) -> str:
    """Store stable identity, observation time and the exact alert cohort behind a review."""
    text = body(d, repo, history)
    record = {
        **context,
        "decision": d.id,
        "decided_at": d.decided_at.isoformat(),
        "alerts": sorted({a["number"] for a in d.alerts} | set((prior or {}).get("alerts", []))),
        "fingerprint": state(d),
        "content": hashlib.sha256(text.encode()).hexdigest(),
    }
    marker = json.dumps(record, sort_keys=True, separators=(",", ":")).encode().hex()
    return f"<!-- recheck-management: {marker} -->\n" + text


def valid_issue_marker(issue: Issue, repo: str, context: Issue) -> str | None:
    """Verify immutable creator identity and stable repository identity before reconciliation."""
    matches = MARKER.findall(issue.get("body") or "")
    if len(matches) != 1 or (issue.get("user") or {}).get("id") != context["writer"]:
        return None
    name, ex_id = matches[0]
    if not (issue.get("title") or "").startswith(f"[{ex_id}] ") or not source_from_id(ex_id):
        return None
    record = management(issue)
    if record:
        text = MANAGEMENT.sub("", issue.get("body") or "", count=1).lstrip("\n")
        if (
            record.get("repository") != context["repository"]
            or record.get("writer") != context["writer"]
            or record.get("decision") != ex_id
            or timestamp(record.get("observed")) is None
            or not isinstance(record.get("alerts"), list)
            or any(not isinstance(n, int) for n in record["alerts"])
            or record.get("content") != hashlib.sha256(text.encode()).hexdigest()
        ):
            return None
    elif (
        "recheck-management:" in (issue.get("body") or "")
        or name.casefold() != repo.casefold()
        or context["writer"] != ACTIONS_BOT_ID
    ):
        return None
    return str(ex_id)


def _pages(gh: Gh, path: str) -> list[Issue]:
    pages = json.loads(gh(["api", "--paginate", "--slurp", path]))
    if (
        not isinstance(pages, list)
        or not pages
        or any(
            not isinstance(page, list) or any(not isinstance(item, dict) for item in page)
            for page in pages
        )
    ):
        raise RuntimeError("Incomplete GitHub issue listing; no reconciliation attempted")
    return [item for page in pages for item in page if isinstance(item, dict)]


def paginated_open_issues(gh: Gh, issues_repo: str) -> list[Issue]:
    """Read all open labelled issues with their authoritative REST creator IDs."""
    return [
        i
        for i in _pages(gh, f"repos/{issues_repo}/issues?state=open&labels={LABEL}&per_page=100")
        if "pull_request" not in i
    ]


def writer_context(gh: Gh, repo: str, snapshot: Issue) -> Issue:
    """Verify the destination ID and authenticated writer; fail closed on ambiguity."""
    metadata = json.loads(gh(["api", f"repos/{repo}"]))
    repository = metadata.get("id")
    if not isinstance(repository, int) or repository != snapshot.get("repo_id"):
        raise RuntimeError("Source and destination repository identities do not match")
    try:
        writer = json.loads(gh(["api", "user"])).get("id")
    except (RuntimeError, ValueError):
        writer = None
    if (
        writer is None
        and os.environ.get("GITHUB_ACTIONS") == "true"
        and os.environ.get("RECHECK_DEFAULT_WRITER") == "true"
        and os.environ.get("GITHUB_REPOSITORY", "").casefold() == repo.casefold()
    ):
        writer = ACTIONS_BOT_ID
    if not isinstance(writer, int) or timestamp(snapshot.get("pulled_at")) is None:
        raise RuntimeError("Cannot verify issue writer or live observation time")
    return {
        "repository": repository,
        "writer": writer,
        "observed": snapshot.get("started_at", snapshot["pulled_at"]),
    }


def current_issue(gh: Gh, repo: str, issue: Issue, context: Issue) -> bool:
    """Re-read an issue before writes to avoid overwriting a newer or reassigned review."""
    latest = json.loads(gh(["api", f"repos/{repo}/issues/{issue['number']}"]))
    fields = ("body", "title", "user", "state", "updated_at", "labels")
    if any(latest.get(field) != issue.get(field) for field in fields):
        return False
    observed = timestamp(context["observed"])
    prior = timestamp(management(issue).get("observed"))
    updated = timestamp(issue.get("updated_at"))
    return (
        observed is not None
        and updated is not None
        and all(t is None or t <= observed for t in (prior, updated))
    )


def resolution(
    issue: Issue, ex_id: str, snapshot: Issue, decisions: dict[str, Decision]
) -> str | None:
    """Return a positive disposition for this exact review; absence is insufficient."""
    source = source_from_id(ex_id)
    items = snapshot.get(source)
    if not isinstance(items, list):
        return None
    record = management(issue)
    # Exact single-alert IDs can be resolved even for trustworthy legacy bot issues.
    numbers = record.get("alerts") or []
    if ex_id.startswith(("dependabot-alert-", "code-scanning-", "secret-scanning-")):
        suffix = ex_id.rsplit("-", 1)[-1]
        numbers = [int(suffix)] if suffix.isdigit() else []
    by_number = {a.get("number"): a for a in items if isinstance(a, dict)}
    if numbers and all(isinstance(n, int) and n in by_number for n in numbers):
        found = [by_number[n] for n in numbers]
        if source in {"dependabot_alerts", "code_scanning_alerts"} and all(
            a.get("state") == "fixed" for a in found
        ):
            return "GitHub now reports every alert recorded for this review as fixed. Closing."
        if source == "secret_scanning_alerts" and all(
            a.get("state") == "resolved"
            and a.get("resolution") == "revoked"
            and a.get("validity") == "inactive"
            and (validity_time := timestamp(a.get("validity_checked_at"))) is not None
            and (observed := timestamp(snapshot.get("pulled_at"))) is not None
            and timedelta(0)
            <= observed - validity_time
            <= timedelta(days=snapshot.get("evidence_days", 7))
            for a in found
        ):
            return (
                "GitHub reports the secret revoked with a dated inactive validity result. Closing."
            )
    if source == "dependabot_prs":
        suffix = ex_id.rsplit("-", 1)[-1]
        pr = by_number.get(int(suffix)) if suffix.isdigit() else None
        if pr and pr.get("state") == "MERGED" and timestamp(pr.get("mergedAt")):
            return "GitHub reports that this exact pull request was merged. Closing."
    d = decisions.get(ex_id)
    return _new_disposition(ex_id, d, timestamp(record.get("decided_at"))) if d else None


def _new_disposition(ex_id: str, d: Decision, prior: datetime | None) -> str | None:
    """What the decision now says that resolves a review: it was retired, or decided again."""
    if d.retired:
        return (
            f"{safe_markdown(d.retired)}\n\n"
            "The dependency graph lists no held-back package. Closing."
        )
    if (
        ex_id.startswith(("dependabot-alert-", "code-scanning-", "dependabot-pr-"))
        and not d.triggers
        and d.decided_by not in {None, "unknown", "a deleted account"}
        and prior
        and d.decided_at > prior
        and (not d.checks or d.state == "supported")
    ):
        return (
            "A newer recorded decision has no current review triggers. Closing the previous review."
        )
    return None


def sync(  # noqa: PLR0913, C901, PLR0912, PLR0915 - keep the bounded reconciliation sequence together
    decisions: list[Decision],
    repo: str,
    issues_repo: str,
    loaded_sources: set[str],
    gh: Gh = run_gh,
    *,
    today: date | None = None,
    snapshot: Issue | None = None,
) -> dict[str, list[str]]:
    """Reconcile trusted issues under a bounded mutation budget and positive closure rules."""
    if snapshot is None or repo.casefold() != issues_repo.casefold():
        raise RuntimeError("Issue reconciliation requires live, same-repository evidence")
    context = writer_context(gh, issues_repo, snapshot)
    today = today or datetime.now(timezone.utc).date()
    flagged = {d.id: d for d in decisions if d.triggers}
    done: dict[str, list[str]] = {
        k: []
        for k in (
            "opened",
            "updated",
            "commented",
            "closed",
            "duplicates",
            "deferred",
            "ambiguous",
            "unresolved",
        )
    }
    remaining = MAX_WRITES

    def reserve(cost: int, ex_id: str) -> bool:
        nonlocal remaining
        if remaining < cost:
            done["deferred"].append(ex_id)
            return False
        remaining -= cost
        return True

    matching: defaultdict[str, list[Issue]] = defaultdict(list)
    listed = paginated_open_issues(gh, issues_repo)
    for issue in listed:
        if ex_id := valid_issue_marker(issue, repo, context):
            # Legacy bot issues lack an immutable source identity and cohort. Migrate only
            # when the current flagged decision independently reproduces their fingerprint.
            live_decision = flagged.get(ex_id)
            previous = STATE.search(issue.get("body") or "")
            if management(issue) or (
                live_decision and previous and previous.group(1) == state(live_decision)
            ):
                matching[ex_id].append(issue)
                continue
        done["ambiguous"].append(str(issue["number"]))
    blocked = {
        ex_id
        for issue in listed
        if str(issue["number"]) in done["ambiguous"]
        for name, ex_id in MARKER.findall(issue.get("body") or "")
        if name.casefold() == repo.casefold()
        and (issue.get("title") or "").startswith(f"[{ex_id}] ")
    }
    existing = {}
    for ex_id, found in sorted(matching.items()):
        existing[ex_id], *extra = sorted(found, key=lambda i: int(i["number"]))
        for duplicate in extra:
            kept = existing[ex_id]
            if (
                management(duplicate)
                and management(duplicate) == management(kept)
                and current_issue(gh, repo, duplicate, context)
                and reserve(2, ex_id)
            ):
                close(gh, repo, duplicate, f"Duplicate of #{kept['number']}. Closing.")
                done["duplicates"].append(f"{ex_id} #{duplicate['number']}")
            else:
                done["unresolved"].append(f"{ex_id} #{duplicate['number']}")

    if flagged:
        have_labels = {
            label.get("name") for label in _pages(gh, f"repos/{repo}/labels?per_page=100")
        }
        labels = [
            (LABEL, "B60205", "A security decision whose reason may no longer hold"),
            *KIND_LABELS.values(),
        ]
        for name, colour, about in labels:
            if name not in have_labels and reserve(1, name):
                gh(["label", "create", name, "-R", repo, "--color", colour, "--description", about])

    for ex_id, d in sorted(flagged.items()):
        if not re.fullmatch(r"[A-Za-z0-9@._/+:-]+", ex_id):
            done["ambiguous"].append("invalid decision identifier")
            continue
        current = existing.get(ex_id)
        if current is None:
            if ex_id in blocked:
                done["deferred"].append(ex_id)
                continue
            if reserve(3, ex_id):
                gh(
                    [
                        "issue",
                        "create",
                        "-R",
                        repo,
                        "--title",
                        title(d),
                        "--body",
                        managed_body(d, repo, [history_line(d, today, None)], context),
                        "--label",
                        LABEL,
                        "--label",
                        KIND_LABELS[d.kind][0],
                    ]
                )
                done["opened"].append(ex_id)
            continue
        history = parse_history(current.get("body") or "")
        news = worth_a_comment(current, d)
        if news:
            history.append(history_line(d, today, history[-1] if history else ""))
        prior = management(current)
        text = managed_body(d, repo, history, context, prior=prior)
        relabel = kind_label_changes(current, d)
        cohort_changed = not {a["number"] for a in d.alerts}.issubset(prior.get("alerts", []))
        # Material state and cohort changes justify updates; daily ages alone do not.
        if news or not prior or cohort_changed or relabel or current["title"] != title(d):
            if not current_issue(gh, repo, current, context):
                done["deferred"].append(ex_id)
                continue
            if not reserve(1 + len(relabel) // 2 + int(news), ex_id):
                continue
            n = str(current["number"])
            if news:
                gh(
                    [
                        "issue",
                        "comment",
                        n,
                        "-R",
                        repo,
                        "--body",
                        "The review details changed.\n\n" + text,
                    ]
                )
                done["commented"].append(ex_id)
            gh(["issue", "edit", n, "-R", repo, "--title", title(d), "--body", text, *relabel])
            done["updated"].append(ex_id)

    by_id = {d.id: d for d in decisions}
    for ex_id, issue in sorted(existing.items()):
        if ex_id in flagged:
            continue
        why = (
            resolution(issue, ex_id, snapshot, by_id)
            if source_from_id(ex_id) in loaded_sources
            else None
        )
        if not why:
            done["unresolved"].append(ex_id)
        elif current_issue(gh, repo, issue, context) and reserve(2, ex_id):
            close(gh, repo, issue, why)
            done["closed"].append(ex_id)
        else:
            done["deferred"].append(ex_id)
    return done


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
