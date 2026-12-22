"""The worked examples on docs/content/examples.md, run through the real code.

Each function below returns the exact text of one generated block on that page. check_docs.py
compares them with the page, so an example that no longer matches the code fails the docs build.
The examples use the fictional sample pull in tests/sample.py.
"""

from __future__ import annotations

import json
import sys
from datetime import date, datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT / "recheck"), str(ROOT / "tests")]

import analyse  # noqa: E402
import assumptions  # noqa: E402
import evidence  # noqa: E402
import issues  # noqa: E402
import recheck  # noqa: E402
from analyse import Decision, Json  # noqa: E402
from sample import alert, data  # noqa: E402

if TYPE_CHECKING:
    from collections.abc import Callable

REPO = "owner/site"
ALL = {
    "dependabot_alerts",
    "dependabot_prs",
    "code_scanning_alerts",
    "secret_scanning_alerts",
    "sbom",
}
WAF = (
    '{"waf-blocks-admin": {"description": "The WAF blocks /admin from the internet",'
    ' "owner": "platform", "expires": "2026-06-30"}}'
)


class FakeGh:
    """Records the gh calls issues.sync makes, and lists the given open issues."""

    def __init__(self, open_issues: list[Json]) -> None:
        """Answer `gh issue list` with these issues."""
        self.open_issues = [
            {
                "user": {"id": issues.ACTIONS_BOT_ID},
                "state": "open",
                "updated_at": "2026-05-31T00:00:00Z",
                **i,
            }
            for i in open_issues
        ]
        self.calls: list[list[str]] = []

    def __call__(self, args: list[str]) -> str:
        """Record one gh call, and answer it."""
        self.calls.append(args)
        if args == ["api", "user"]:
            return json.dumps({"id": issues.ACTIONS_BOT_ID})
        if args == ["api", f"repos/{REPO}"]:
            return json.dumps({"id": 42})
        if args[:3] == ["api", "--paginate", "--slurp"]:
            return json.dumps([self.open_issues if "/issues?" in args[-1] else []])
        if args[0] == "api" and "/issues/" in args[-1]:
            return json.dumps(
                next(i for i in self.open_issues if i["number"] == int(args[-1].rsplit("/", 1)[1]))
            )
        return ""

    def issue_calls(self) -> list[list[str]]:
        """The calls that change an issue: everything but listing them."""
        return [c for c in self.calls if c[0] == "issue" and c[1] != "list"]


def find(decisions: list[Decision], decision_id: str) -> Decision | None:
    """The decision with this id, or None if the run found no such decision."""
    return next((d for d in decisions if d.id == decision_id), None)


def get(decisions: list[Decision], decision_id: str) -> Decision:
    """The decision with this id; the example is wrong if it is missing."""
    found = find(decisions, decision_id)
    if found is None:
        raise LookupError(f"{decision_id} is not a decision in this example")
    return found


def summary(d: Decision) -> str:
    """One decision, in the plain layout the examples page uses."""
    who = f"{d.decided_by} on {d.decided_at:%Y-%m-%d}" if d.decided_by else "nobody"
    lines = [
        f"{d.id}  {d.subject}",
        f"  decided by {who}, {d.kind.replace('_', ' ')}",
        f"  reason: {d.reason}",
    ]
    lines += [f"  {c.name}: {c.status}, {c.evidence}" for c in d.checks]
    lines.append(f"  state: {d.state}")
    lines += [f"  trigger: {t}  {why}" for t, why in d.triggers] or ["  triggers: none"]
    return "\n".join(lines)


def existing_issue(number: int, d: Decision, today: date) -> Json:
    """An open issue for this decision, as an earlier run would have left it."""
    history = [issues.history_line(d, today, None)]
    return {
        "number": number,
        "title": issues.title(d),
        "body": issues.managed_body(
            d,
            REPO,
            history,
            {"repository": 42, "writer": issues.ACTIONS_BOT_ID, "observed": "2026-06-01T00:00:00Z"},
        ),
        "labels": [{"name": issues.LABEL}, {"name": issues.KIND_LABELS[d.kind][0]}],
    }


def what_sync_did(gh: FakeGh, number: int) -> list[str]:
    """Each change the sync made to one issue, in words."""
    done = []
    for call in gh.issue_calls():
        if call[2] != str(number):
            continue  # another decision in the sample pull; not part of this example
        if call[1] == "close":
            comment = call[call.index("--comment") + 1]
            done.append(f"issue #{number}: closed, with the comment: {comment}")
        else:
            done.append(f"issue #{number}: {call[1]}")
    return done or [f"issue #{number}: left as it was (not edited, commented on or closed)"]


# Example 1: an exception found to be wrong on day two.


def _day_two() -> tuple[Json, Json]:
    d = data()
    a = d["dependabot_alerts"][0]
    a["dismissed_comment"] = "Only used by the test suite. assumes: dev-only"
    a["dependency"]["scope"] = "development"
    a["dismissed_at"] = d["pulled_at"]
    return d, a


def ex1_day0() -> str:
    """Example 1, day 0: the decision, supported."""
    d, _ = _day_two()
    return summary(get(analyse.analyse(d), "dependabot-alert-1"))


def _ex1_day2_decision() -> Decision:
    d, a = _day_two()
    d["pulled_at"] = "2026-06-03T00:00:00+00:00"
    a["dependency"]["scope"] = "runtime"
    return get(analyse.analyse(d), "dependabot-alert-1")


def ex1_day2() -> str:
    """Example 1, day 2: the decision, contradicted."""
    return summary(_ex1_day2_decision())


def ex1_title() -> str:
    """Example 1: the title of the issue that opens on day 2."""
    return issues.title(_ex1_day2_decision())


def ex1_issue() -> str:
    """Example 1: the body of the issue that opens on day 2."""
    x = _ex1_day2_decision()
    return issues.body(x, REPO, [issues.history_line(x, date(2026, 6, 3), None)]).rstrip("\n")


# Example 2: a shared control expires.


def _shared(pulled_at: str) -> tuple[Json, list[Decision]]:
    d = data()
    d["shared_assumptions"] = {"path": assumptions.PATH, "text": WAF}
    d["dependabot_alerts"][0]["dismissed_comment"] = "Admin only. assumes: waf-blocks-admin"
    d["dependabot_alerts"].append(
        alert(
            8,
            "express",
            "dismissed",
            "2026-05-01T00:00:00Z",
            dismissed_at="2026-05-10T00:00:00Z",
            dismissed_by={"login": "bob"},
            dismissed_reason="tolerable_risk",
            dismissed_comment="Behind the WAF. assumes: waf-blocks-admin",
        )
    )
    d["pulled_at"] = pulled_at
    return d, analyse.analyse(d)


def _both(decisions: list[Decision]) -> str:
    return "\n".join(
        summary(get(decisions, i)) for i in ("dependabot-alert-1", "dependabot-alert-8")
    )


def _table(d: Json, decisions: list[Decision]) -> str:
    lines = recheck.shared_section(d, decisions)
    return "\n".join(line for line in lines if line.startswith("|"))


def ex2_before() -> str:
    """Example 2, before expiry: both decisions."""
    return _both(_shared("2026-06-01T00:00:00+00:00")[1])


def ex2_before_table() -> str:
    """Example 2, before expiry: the report's shared-assumptions table."""
    return _table(*_shared("2026-06-01T00:00:00+00:00"))


def ex2_after() -> str:
    """Example 2, after expiry: both decisions."""
    return _both(_shared("2026-07-01T00:00:00+00:00")[1])


def ex2_after_table() -> str:
    """Example 2, after expiry: the report's shared-assumptions table."""
    return _table(*_shared("2026-07-01T00:00:00+00:00"))


def ex2_issue_assumptions() -> str:
    """Example 2: the Assumptions section of one decision's issue."""
    decisions = _shared("2026-07-01T00:00:00+00:00")[1]
    text = issues.body(get(decisions, "dependabot-alert-8"), REPO)
    start = text.index("### Assumptions")
    return text[start : text.index("\n### ", start + 1)].rstrip("\n")


# Example 3: a held-back major version.


def ex3_result() -> str:
    """Example 3: the held-back decision."""
    return summary(get(analyse.analyse(data()), "dependabot-pr-10"))


def ex3_title() -> str:
    """Example 3: its issue's title."""
    return issues.title(get(analyse.analyse(data()), "dependabot-pr-10"))


def _resolution(change: Json) -> str:
    before = get(analyse.analyse(data()), "dependabot-pr-10")
    d = data()
    d["dependabot_prs"][1].update(change)
    d["pulled_at"] = "2026-06-03T00:00:00+00:00"
    after = analyse.analyse(d)
    lines = []
    for i in ("dependabot-pr-10", "dependabot-pr-11"):
        x = find(after, i)
        lines.append(summary(x) if x else f"{i}  not a decision")
    gh = FakeGh([existing_issue(7, before, date(2026, 6, 1))])
    issues.sync(after, REPO, REPO, ALL, gh, today=date(2026, 6, 3), snapshot=d)
    return "\n".join([*lines, *what_sync_did(gh, 7)])


def ex3_resolution_a() -> str:
    """Example 3, resolution A: hold again, with a reason."""
    return _resolution(
        {
            "state": "CLOSED",
            "closedAt": "2026-06-02T00:00:00Z",
            "closedBy": "carol",
            "comments": [
                {
                    "author": "carol",
                    "authorAssociation": "MEMBER",
                    "createdAt": "2026-06-02T00:00:00Z",
                    "body": "6.x still breaks the build; migrating in Q3.",
                }
            ],
        }
    )


def ex3_resolution_b() -> str:
    """Example 3, resolution B: merge the newer update."""
    return _resolution(
        {
            "state": "MERGED",
            "closedAt": "2026-06-02T00:00:00Z",
            "mergedAt": "2026-06-02T00:00:00Z",
            "closedBy": "carol",
        }
    )


# Example 4: a critical alert nobody has decided about.


def ex4_result() -> str:
    """Example 4: the untriaged decision."""
    return summary(get(analyse.analyse(data()), "dependabot-package-npm-tar"))


def ex4_report() -> str:
    """Example 4: the report's two groups, the first cut to one line."""
    d = data()
    text = recheck.report(d, analyse.analyse(d))
    start = text.index("#### Risk accepted")
    section = text[start : text.index("### Every decision")].strip("\n").split("\n")
    # Keep the first accepted risk and the untriaged group; the other accepted risks are elided.
    untriaged = section.index(next(s for s in section if s.startswith("#### Not yet triaged")))
    return "\n".join([*section[:3], "- ...", "", *section[untriaged:]])


# Example 5: a source that cannot be read.


def _unavailable() -> tuple[Json, list[Decision], Decision]:
    before = get(analyse.analyse(data()), "code-scanning-20")
    d = data()
    d["code_scanning_alerts"] = {"unavailable": "Code scanning is not enabled for this repository"}
    return d, analyse.analyse(d), before


def ex5_before() -> str:
    """Example 5: the decision before its source becomes unreadable."""
    return summary(_unavailable()[2])


def ex5_coverage() -> str:
    """Example 5: the report's coverage section."""
    d, decisions, _ = _unavailable()
    text = recheck.report(d, decisions)
    return text[text.index("**Coverage") : text.index("### Needs another look")].strip("\n")


def ex5_sync() -> str:
    """Example 5: what the sync does to the decision's issue."""
    d, decisions, before = _unavailable()
    loaded = {s for s in ALL if analyse.available(d, s)}
    gh = FakeGh([existing_issue(9, before, date(2026, 6, 1))])
    issues.sync(decisions, REPO, REPO, loaded, gh, today=date(2026, 6, 1), snapshot=d)
    still = "a decision" if find(decisions, "code-scanning-20") else "not a decision"
    return "\n".join([f"code-scanning-20  {still} in this run", *what_sync_did(gh, 9)])


# The evidence report: the sample pull, with three decisions that name claims.


def _evidence_example() -> Json:
    d: Json = data()
    a = d["dependabot_alerts"][0]
    a["dismissed_comment"] = "Only used by the test suite. assumes: dev-only"
    a["dependency"]["scope"] = "development"
    d["dependabot_alerts"][1]["dismissed_comment"] = "Waiting on upstream. assumes: no-fix"
    d["code_scanning_alerts"][0]["dismissed_comment"] = "Admin only. assumes: waf-blocks-admin"
    d["shared_assumptions"] = {"path": assumptions.PATH, "text": WAF}
    return d


def sample_report() -> Json:
    """The evidence report for that example, as the code writes it."""
    d = _evidence_example()
    return evidence.build(
        d,
        analyse.analyse(d),
        analyse.Policy(),
        run_at=datetime(2026, 6, 1, tzinfo=timezone.utc),
        engine_version=recheck.__version__,
        action_ref=None,
    )


def _json(value: object) -> str:
    return json.dumps(value, indent=2, sort_keys=True)


def ev1_header() -> str:
    """The evidence report: its sources and policy."""
    report = sample_report()
    return _json({"sources": report["sources"], "policy": report["policy"]})


def ev1_decision() -> str:
    """The evidence report: one decision, from a dismissal that names dev-only."""
    report = sample_report()
    return _json(next(r for r in report["decisions"] if r["id"] == "dependabot-alert-1"))


def ev1_coverage() -> str:
    """The evidence report: its coverage counts."""
    return _json(sample_report()["coverage"])


BLOCKS: dict[str, Callable[[], str]] = {
    name.replace("_", "-"): fn
    for name, fn in sorted(globals().items())
    if name[:2] in {"ex", "ev"} and name[2:3].isdigit() and callable(fn)
}
