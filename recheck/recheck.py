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
import os
import sys
from pathlib import Path
import math

sys.dont_write_bytecode = True   # keep __pycache__ out of the action folder

import github_pull
import issues
from analyse import Policy, analyse, available

LABELS = {"dependabot_alerts": "Dependabot alerts", "dependabot_prs": "Dependabot pull requests",
          "code_scanning_alerts": "Code scanning alerts", "secret_scanning_alerts": "Secret scanning alerts",
          "sbom": "Dependency graph (SBOM)"}


def positive_int(value: str) -> int:
    try:
        result = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a positive integer") from exc
    if result < 1:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return result


def probability(value: str) -> float:
    try:
        result = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a number between 0 and 1") from exc
    if not math.isfinite(result) or not 0 <= result <= 1:
        raise argparse.ArgumentTypeError("must be a number between 0 and 1")
    return result


def report(data: dict, decisions) -> str:
    flagged = [d for d in decisions if d.triggers]
    lines = [f"## Security recheck: {data['repo']}", "", f"Pulled {data['pulled_at']}.", "",
             "| Source | State |", "|---|---|"]
    for source, label in LABELS.items():
        value = data.get(source)
        state = (f"unavailable ({value['unavailable']})" if isinstance(value, dict) and "unavailable" in value
                 else f"{len(value.get('packages', []))} packages" if source == "sbom" else f"{len(value)} read")
        lines.append(f"| {label} | {state} |")
    lines += ["", f"### Needs another look ({len(flagged)} of {len(decisions)} decisions)", ""]
    lines += [f"- **[{d.id}]({d.url})** {d.subject}: " + "; ".join(f"`{t}` {why}" for t, why in d.triggers)
              for d in flagged] or ["Every decision's reason still holds."]
    if decisions:
        lines += ["", "### Every decision not to fix", "",
                  "| Decision | What | Decided by | Since | Recorded reason |", "|---|---|---|---|---|"]
        lines += [f"| {d.id} | {d.subject} | {d.decided_by or '*nobody*'} | {d.decided_at:%Y-%m-%d} | "
                  f"{d.reason.replace('|', '/').replace(chr(10), ' ')} |" for d in decisions]
    return "\n".join(lines) + "\n"


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("repo", nargs="?", help="OWNER/REPO to pull from")
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    ap.add_argument("--load", type=Path, help="analyse a pull saved with --save instead of pulling")
    ap.add_argument("--save", type=Path, help="folder to save the pull in (keep it private)")
    ap.add_argument("--review-days", type=positive_int, default=Policy.review_days,
                    help="recheck every explicit decision after this many days (default: %(default)s)")
    ap.add_argument("--epss", type=probability, default=Policy.epss,
                    help="EPSS probability that counts as likely exploitation (default: %(default)s)")
    ap.add_argument("--open-issues", action="store_true", help="open, update and close issues with gh")
    ap.add_argument("--issues-repo", default=os.environ.get("GITHUB_REPOSITORY"),
                    help="where to open issues (default: $GITHUB_REPOSITORY, else the pulled repo)")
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

    decisions = analyse(data, Policy(review_days=args.review_days, epss=args.epss))
    text = report(data, decisions)
    print(text)
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a", encoding="utf-8") as f:
            f.write(text)
    if args.open_issues:
        destination_error = github_pull.check_issue_destination(data["repo"], args.issues_repo or data["repo"])
        if destination_error:
            raise SystemExit(destination_error)
        loaded = {s for s in github_pull.SOURCES if available(data, s)}
        done = issues.sync(decisions, data["repo"], args.issues_repo or data["repo"], loaded)
        print(", ".join(f"{k}: {len(v)}" for k, v in done.items()), "issues")


if __name__ == "__main__":
    main()
