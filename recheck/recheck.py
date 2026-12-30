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
import evidence  # noqa: E402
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


def publication_error(data: Json, *, replay: bool = False) -> str | None:
    """Require verified same-repository workflow publication.

    In GitHub Actions the report goes to the log and the job summary, which anyone who can
    see the workflow's repository can read. Outside Actions it goes to a person's terminal.
    """
    workflow_repo = os.environ.get("GITHUB_REPOSITORY")
    if os.environ.get("GITHUB_ACTIONS") != "true":
        return None
    if replay:
        return "Saved evidence cannot establish a workflow publication audience; replay locally"
    if not workflow_repo or workflow_repo.casefold() != str(data.get("repo", "")).casefold():
        return "Refusing cross-repository workflow publication: audience equivalence is unverified"
    workflow_id = os.environ.get("GITHUB_REPOSITORY_ID")
    if not workflow_id or str(data.get("repo_id")) != workflow_id:
        return "Cannot verify workflow repository identity"
    if github_pull.repository_visibility(workflow_repo) == "unavailable":
        return "Cannot verify workflow repository visibility"
    return None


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
        return (
            [
                *heading,
                f"`{assumptions.PATH}` could not be read ({issues.safe_markdown(str(why))}).",
            ]
            if resting
            else []
        )
    try:
        defined, errors = assumptions.load_shared(source.get("text"))
    except (TypeError, ValueError) as exc:
        return [*heading, f"`{assumptions.PATH}` cannot be used: {issues.safe_markdown(str(exc))}"]
    if not (defined or errors or resting):
        return []
    rows = _shared_rows(defined, errors, resting, when(data["pulled_at"]).date())
    return [
        *heading,
        "| Assumption | Owner | Expires | Status | Decisions resting on it |",
        "|---|---|---|---|---|",
        *[
            f"| `{issues.safe_markdown(name)}` | {issues.safe_markdown(owner)} | {until} | "
            f"{issues.safe_markdown(status)} | {len(ids)}: "
            f"{issues.safe_markdown(', '.join(ids)) or '-'} |"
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
            status = "expired" if s.expires < today else "attested (unverified)"
            owner, until = s.owner or "", f"{s.expires:%Y-%m-%d}"
        rows.append(
            (status == "attested (unverified)", name, owner, until, status, resting.get(name, []))
        )
    return rows


def _review(d: Decision) -> str:
    """The report's Review column."""
    if d.retired:
        return "retired"
    return "required" if d.triggers else "no current trigger"


def report(data: Json, decisions: list[Decision]) -> str:
    """The Markdown report: what was read, what needs another look, and every decision."""
    flagged = [d for d in decisions if d.triggers]
    missing = [label for source, label in LABELS.items() if not available(data, source)]
    lines = [
        f"## Security recheck: {issues.safe_markdown(str(data['repo']))}",
        "",
        f"Pulled {issues.safe_markdown(str(data['pulled_at']))}.",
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
            state = f"unavailable ({issues.safe_markdown(str(reason))})"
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
                f"- **{issues.source_link(d.id, d.url, data['repo'])}** "
                f"{issues.safe_markdown(d.subject)}: "
                + "; ".join(f"`{t}` {issues.safe_markdown(why)}" for t, why in d.triggers)
                for d in group
            ]
            lines.append("")
    if retired := [d for d in decisions if d.retired]:
        lines += ["", f"### Retired: dependency removed ({len(retired)})", ""]
        lines += [
            f"- **{issues.source_link(d.id, d.url, data['repo'])}** "
            f"{issues.safe_markdown(d.subject)}: {issues.safe_markdown(d.retired)}"
            for d in retired
        ]
    lines += shared_section(data, decisions)
    if decisions:
        lines += [
            "",
            "### Every decision not to fix",
            "",
            "| Decision | What | Decided by | Since | State | Review | Recorded reason |",
            "|---|---|---|---|---|---|---|",
        ]
        lines += [
            f"| {issues.safe_markdown(d.id)} | {issues.safe_markdown(d.subject)} | "
            f"{issues.safe_markdown(d.decided_by or 'nobody')} | {d.decided_at:%Y-%m-%d} | "
            f"{d.state} | {_review(d)} | "
            f"{issues.safe_markdown(d.reason)} |"
            for d in decisions
        ]
    return "\n".join(lines) + "\n"


def main() -> None:  # noqa: C901, PLR0912, PLR0915 - CLI validation and publication ordering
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
        help="EPSS probability that counts as elevated (default: %(default)s)",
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
        "--evidence-report",
        type=Path,
        help="also write a minimized evidence report, as JSON, to this local file",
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
    if args.load and (args.open_issues or args.save):
        ap.error("--load is read-only and cannot be combined with --open-issues or --save")
    if args.load and os.environ.get("GITHUB_ACTIONS") == "true":
        ap.error("replay saved evidence locally; workflow publication cannot be verified")

    if args.load:
        data = json.loads(args.load.read_text(encoding="utf-8"))
    else:
        data = github_pull.pull(args.repo)
    if refusal := publication_error(data, replay=bool(args.load)):
        raise SystemExit(refusal)
    if args.save:
        if os.environ.get("GITHUB_ACTIONS") == "true":
            ap.error("--save is local only; workflow artifact audiences cannot be verified")
        args.save.mkdir(parents=True, exist_ok=True)
        out = args.save / f"{data['repo'].replace('/', '__')}.json"
        out.write_text(json.dumps(data, indent=2), encoding="utf-8")
        print("Saved security evidence locally.")
    policy = Policy(review_days=args.review_days, epss=args.epss, evidence_days=args.evidence_days)
    decisions = analyse(data, policy, checked_at=datetime.now(timezone.utc))
    if args.skip_untriaged:
        decisions = [d for d in decisions if d.kind != "untriaged"]
    text = report(data, decisions)
    print(text)
    if args.evidence_report:
        evidence_report = evidence.build(
            data,
            decisions,
            policy,
            run_at=datetime.now(timezone.utc),
            engine_version=__version__,
            action_ref=os.environ.get("RECHECK_ACTION_REF"),
            untriaged=not args.skip_untriaged,
        )
        args.evidence_report.parent.mkdir(parents=True, exist_ok=True)
        args.evidence_report.write_text(evidence.dumps(evidence_report), encoding="utf-8")
        print(f"Wrote the evidence report (schema {evidence.SCHEMA_VERSION}) to this runner.\n")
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
        try:
            done = issues.sync(
                decisions,
                data["repo"],
                args.issues_repo or data["repo"],
                loaded,
                snapshot={**data, "evidence_days": policy.evidence_days},
            )
        except (RuntimeError, ValueError, OSError):
            raise SystemExit(
                "Issue reconciliation failed; retry after checking permissions and state"
            ) from None
        lines = ["\n### Issue reconciliation", ", ".join(f"{k}: {len(v)}" for k, v in done.items())]
        lines.extend(
            f"- {kind}: {issues.safe_markdown(', '.join(done[kind]))}"
            for kind in ("deferred", "ambiguous", "unresolved")
            if done[kind]
        )
        result = "\n".join(lines) + "\n"
        print(result)
        if summary:
            with Path(summary).open("a", encoding="utf-8") as f:
                f.write(result)


if __name__ == "__main__":
    main()
