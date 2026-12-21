"""Recheck the decisions not to fix in a GitHub repository, and open issues for the ones to review.

Pulls Dependabot alerts and pull requests, code scanning and secret scanning alerts and the
dependency graph from one repository with the GitHub CLI, finds each decision not to fix,
and flags those whose reason may no longer hold. A person decides what to do about them.

    python recheck/recheck.py OWNER/REPO                     # print the report
    python recheck/recheck.py OWNER/REPO --save .data        # also keep what was pulled
    python recheck/recheck.py --load .data/OWNER__REPO.json  # analyse a saved pull again
    python recheck/recheck.py OWNER/REPO --open-issues       # what the workflow runs

Run by the action in action.yml, at the root of https://github.com/luisdza/recheck-ignores.
"""

from __future__ import annotations

__version__ = "2.0.0"

import argparse
import json
import math
import os
import sys
from datetime import date, datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING

# Before the sibling imports below: keep __pycache__ out of the action folder.
sys.dont_write_bytecode = True

import assumptions  # noqa: E402
import github_pull  # noqa: E402
import issues  # noqa: E402
from analyse import Json, Policy, analyse, available, when  # noqa: E402

if TYPE_CHECKING:
    from analyse import Decision

LABELS = {
    "dependabot_alerts": "Dependabot alerts",
    "dependabot_prs": "Dependabot pull requests",
    "code_scanning_alerts": "Code scanning alerts",
    "secret_scanning_alerts": "Secret scanning alerts",
    "sbom": "Dependency graph (SBOM)",
}


def positive_int(value: str) -> int:
    """Argparse type: a whole number of 1 or more."""
    try:
        result = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a positive integer") from exc
    if result < 1:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return result


def probability(value: str) -> float:
    """Argparse type: a number from 0 to 1."""
    try:
        result = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a number between 0 and 1") from exc
    if not math.isfinite(result) or not 0 <= result <= 1:
        raise argparse.ArgumentTypeError("must be a number between 0 and 1")
    return result


def publication_error(data: Json) -> str | None:
    """Refuse to put a private repository's findings in a public workflow run's logs.

    In GitHub Actions the report goes to the log and the job summary, which anyone who can
    see the workflow's repository can read. Outside Actions it goes to a person's terminal.
    """
    workflow_repo = os.environ.get("GITHUB_REPOSITORY")
    if os.environ.get("GITHUB_ACTIONS") != "true" or not workflow_repo:
        return None
    private = (data.get("settings") or {}).get("private")
    if private is False:
        return None  # a public repository's findings: nothing more to hide
    source = "private" if private else github_pull.repository_visibility(data["repo"])
    if source == "public" or github_pull.workflow_visibility(workflow_repo) == "private":
        return None
    if source == "private":
        return (
            f"Refusing to report on private repository {data['repo']} in a workflow run of "
            f"{workflow_repo}, whose logs and job summary are not private"
        )
    return (
        f"Cannot verify that a workflow run of {workflow_repo} keeps the report on "
        f"{data['repo']} private; not reporting"
    )


def shared_section(data: Json, decisions: list[Decision]) -> list[str]:
    """Each assumption the repository defines, and every decision resting on it; failed first."""
    resting: dict[str, list[str]] = {}
    for d in decisions:
        for c in d.checks:
            if c.name not in assumptions.BUILTINS:
                resting.setdefault(c.name, []).append(d.id)
    heading = ["", "### Shared assumptions", ""]
    source = data.get(assumptions.SHARED)
    if not isinstance(source, dict) or "unavailable" in source:
        why = source.get("unavailable") if isinstance(source, dict) else "not in this pull"
        return [*heading, f"`{assumptions.PATH}` could not be read ({why})."] if resting else []
    try:
        defined, errors = assumptions.load_shared(source.get("text"))
    except (TypeError, ValueError) as exc:
        return [*heading, f"`{assumptions.PATH}` cannot be used: {exc}"]
    if not (defined or errors or resting):
        return []
    rows = _shared_rows(defined, errors, resting, when(data["pulled_at"]).date())
    return [
        *heading,
        "| Assumption | Owner | Expires | Status | Decisions resting on it |",
        "|---|---|---|---|---|",
        *[
            f"| `{name}` | {owner} | {until} | {status} | {len(ids)}: {', '.join(ids) or '-'} |"
            for _, name, owner, until, status, ids in sorted(rows)
        ],
    ]


def _shared_rows(
    defined: dict[str, assumptions.Shared],
    errors: dict[str, str],
    resting: dict[str, list[str]],
    today: date,
) -> list[tuple[bool, str, str, str, str, list[str]]]:
    """(holds, name, owner, expires, status, decisions) per assumption; failed ones sort first."""
    rows = []
    for name in {*defined, *errors, *resting}:
        if name in errors:
            status, owner, until = f"defined wrongly: {errors[name]}", "", ""
        elif name not in defined:
            status, owner, until = "not defined", "", ""
        else:
            s = defined[name]
            status = "expired" if s.expires < today else "holds"
            owner, until = s.owner or "", f"{s.expires:%Y-%m-%d}"
        rows.append((status == "holds", name, owner, until, status, resting.get(name, [])))
    return rows


def report(data: Json, decisions: list[Decision]) -> str:
    """The Markdown report: what was read, what needs another look, and every decision."""
    flagged = [d for d in decisions if d.triggers]
    missing = [label for source, label in LABELS.items() if not available(data, source)]
    lines = [
        f"## Security recheck: {data['repo']}",
        "",
        f"Pulled {data['pulled_at']}.",
        "",
        f"**Coverage: {len(LABELS) - len(missing)} of {len(LABELS)} sources checked.**",
        "",
    ]
    if missing:
        lines += [
            (
                f"**Incomplete coverage:** {', '.join(missing)} unavailable. "
                "Results are based only on the sources that were checked."
            ),
            "",
        ]
    lines += ["| Source | State |", "|---|---|"]
    for source, label in LABELS.items():
        value = data.get(source)
        if label in missing:
            reason = value.get("unavailable", "no data") if isinstance(value, dict) else "no data"
            state = f"unavailable ({reason})"
        else:
            state = (
                f"{len(data[source]['packages'])} packages"
                if source == "sbom"
                else f"{len(data[source])} read"
            )
        lines.append(f"| {label} | {state} |")
    lines += ["", f"### Needs another look ({len(flagged)} of {len(decisions)} decisions)", ""]
    if not flagged:
        lines.append("No decisions met the review criteria in the available sources.")
    for kind, heading in (
        ("risk_accepted", "Risk accepted: is the reason still true?"),
        ("untriaged", "Not yet triaged: nobody has decided"),
    ):
        if group := [d for d in flagged if d.kind == kind]:
            lines += [f"#### {heading} ({len(group)})", ""]
            lines += [
                f"- **[{d.id}]({d.url})** {d.subject}: "
                + "; ".join(f"`{t}` {why}" for t, why in d.triggers)
                for d in group
            ]
            lines.append("")
    lines += shared_section(data, decisions)
    if decisions:
        lines += [
            "",
            "### Every decision not to fix",
            "",
            "| Decision | What | Decided by | Since | State | Recorded reason |",
            "|---|---|---|---|---|---|",
        ]
        lines += [
            f"| {d.id} | {d.subject} | {d.decided_by or '*nobody*'} | {d.decided_at:%Y-%m-%d} | "
            f"{d.state} | {d.reason.replace('|', '/').replace(chr(10), ' ')} |"
            for d in decisions
        ]
    return "\n".join(lines) + "\n"


def main() -> None:
    """Pull or load, analyse, report, and optionally sync issues."""
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("repo", nargs="?", help="OWNER/REPO to pull from")
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    ap.add_argument("--load", type=Path, help="analyse a pull saved with --save instead of pulling")
    ap.add_argument("--save", type=Path, help="folder to save the pull in (keep it private)")
    ap.add_argument(
        "--review-days",
        type=positive_int,
        default=Policy.review_days,
        help="recheck every explicit decision after this many days (default: %(default)s)",
    )
    ap.add_argument(
        "--epss",
        type=probability,
        default=Policy.epss,
        help="EPSS probability that counts as likely exploitation (default: %(default)s)",
    )
    ap.add_argument(
        "--evidence-days",
        type=positive_int,
        default=Policy.evidence_days,
        help="evidence older than this cannot support an assumption (default: %(default)s)",
    )
    ap.add_argument(
        "--skip-untriaged",
        action="store_true",
        help="leave out alerts nobody has decided about; report and recheck only decisions",
    )
    ap.add_argument(
        "--open-issues", action="store_true", help="open, update and close issues with gh"
    )
    ap.add_argument(
        "--issues-repo",
        default=os.environ.get("GITHUB_REPOSITORY"),
        help="where to open issues (default: $GITHUB_REPOSITORY, else the pulled repo)",
    )
    args = ap.parse_args()
    if bool(args.repo) == bool(args.load):
        ap.error("give OWNER/REPO or --load, not both")

    if args.load:
        data = json.loads(args.load.read_text(encoding="utf-8"))
    else:
        data = github_pull.pull(args.repo)
        if args.save:
            args.save.mkdir(parents=True, exist_ok=True)
            out = args.save / f"{data['repo'].replace('/', '__')}.json"
            out.write_text(json.dumps(data, indent=2), encoding="utf-8")
            print(f"saved -> {out}")

    if refusal := publication_error(data):  # before anything about the findings is printed
        raise SystemExit(refusal)
    policy = Policy(review_days=args.review_days, epss=args.epss, evidence_days=args.evidence_days)
    decisions = analyse(data, policy, checked_at=datetime.now(timezone.utc))
    if args.skip_untriaged:  # their issues close: they are no longer flagged
        decisions = [d for d in decisions if d.kind != "untriaged"]
    text = report(data, decisions)
    print(text)
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with Path(summary).open("a", encoding="utf-8") as f:
            f.write(text)
    if args.open_issues:
        destination_error = github_pull.check_issue_destination(
            data["repo"], args.issues_repo or data["repo"]
        )
        if destination_error:
            raise SystemExit(destination_error)
        loaded = {s for s in github_pull.SOURCES if available(data, s)}
        done = issues.sync(decisions, data["repo"], args.issues_repo or data["repo"], loaded)
        print(", ".join(f"{k}: {len(v)}" for k, v in done.items()), "issues")


if __name__ == "__main__":
    main()
