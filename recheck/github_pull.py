"""Pull one repository's security data from GitHub with the GitHub CLI.

Runs with whatever token gh has (GH_TOKEN in Actions, `gh auth login` locally); no token
is read or stored here. A source GitHub refuses (not enabled, or the token may not read
it) comes back as {"unavailable": message}, and the analysis skips it.
"""

from __future__ import annotations

import json
import subprocess
from datetime import datetime, timezone
from typing import Any

Json = dict[str, Any]  # one object from a GitHub API response
Unavailable = dict[str, str]  # {"unavailable": why GitHub refused}

SOURCES = (
    "dependabot_alerts",
    "dependabot_prs",
    "code_scanning_alerts",
    "secret_scanning_alerts",
    "sbom",
)

# Search, not pullRequests: it filters by author on the server. It stops at 1000 results.
PRS_QUERY = """
query($q: String!, $endCursor: String) {
  search(query: $q, type: ISSUE, first: 50, after: $endCursor) {
    pageInfo { hasNextPage endCursor }
    nodes {
      ... on PullRequest {
        number title body state url createdAt closedAt mergedAt
        timelineItems(last: 1, itemTypes: [CLOSED_EVENT]) {
          nodes { ... on ClosedEvent { actor { __typename login } } }
        }
        comments(last: 20) { nodes { author { login } createdAt body } }
      }
    }
  }
}
"""


def gh(*args: str) -> tuple[int, str]:
    """Run gh with these arguments; return its exit code, and its output or error."""
    # gh comes from PATH and gets a list, never a shell string; a failure is the caller's to read.
    p = subprocess.run(  # noqa: S603
        ["gh", *args],  # noqa: S607
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    return p.returncode, p.stdout if p.returncode == 0 else (p.stdout or p.stderr)


def error_message(out: str) -> str:
    """Pick GitHub's message out of a failed gh call's output."""
    try:  # with --slurp the error body may arrive wrapped in a list
        body = json.loads(out.split("gh:", maxsplit=1)[0])
        return str((body[0] if isinstance(body, list) else body)["message"])
    except (ValueError, KeyError, IndexError, TypeError):
        return out.strip().splitlines()[-1] if out.strip() else "unknown error"


def api_list(path: str) -> list[Json] | Unavailable:
    """Read every page of a REST list, or say why GitHub refused it."""
    code, out = gh("api", "--paginate", "--slurp", path)
    if code != 0:
        return {"unavailable": error_message(out)}
    return [item for page in json.loads(out) for item in page]


def prs_from_pages(pages: list[Json]) -> list[Json]:
    """Flatten GraphQL search pages into one dict per pull request."""
    prs = []
    for page in pages:
        for n in page["data"]["search"]["nodes"]:
            if not n:
                continue
            closes = n["timelineItems"]["nodes"]
            actor = (closes[-1].get("actor") or {}) if closes else {}
            prs.append(
                {
                    "number": n["number"],
                    "title": n["title"],
                    "body": n.get("body") or "",
                    "state": n["state"],
                    "url": n["url"],
                    "createdAt": n["createdAt"],
                    "closedAt": n["closedAt"],
                    "mergedAt": n["mergedAt"],
                    "closedBy": actor.get("login"),
                    "closedByBot": actor.get("__typename") == "Bot",
                    "comments": [
                        {
                            "author": (c.get("author") or {}).get("login"),
                            "createdAt": c["createdAt"],
                            "body": c["body"],
                        }
                        for c in n["comments"]["nodes"]
                    ],
                }
            )
    return sorted(prs, key=lambda p: p["number"])


def dependabot_prs(repo: str) -> list[Json] | Unavailable:
    """Every pull request Dependabot opened in the repository, open or closed."""
    code, out = gh(
        "api",
        "graphql",
        "--paginate",
        "--slurp",
        "-f",
        f"q=repo:{repo} is:pr author:app/dependabot sort:created-asc",
        "-f",
        f"query={PRS_QUERY}",
    )
    if code != 0:
        return {"unavailable": error_message(out)}
    return prs_from_pages(json.loads(out))


def repository_visibility(repo: str) -> str:
    """Return public/private, or unavailable if the repository cannot be inspected."""
    code, out = gh("api", f"repos/{repo}")
    if code != 0:
        return "unavailable"
    meta = json.loads(out)
    return (
        "private"
        if meta.get("private") or meta.get("visibility") in ("private", "internal")
        else "public"
    )


def check_issue_destination(source_repo: str, issues_repo: str) -> str | None:
    """Refuse to copy private-repository findings into a public issue repository."""
    source = repository_visibility(source_repo)
    destination = repository_visibility(issues_repo)
    if source == "private" and destination == "public":
        return (
            f"Refusing to open issues for private repository {source_repo} in public "
            f"repository {issues_repo}"
        )
    if source == "unavailable" or destination == "unavailable":
        return "Cannot verify repository visibility before opening issues"
    return None


def pull(repo: str) -> Json:
    """Pull every source for one repository; a refused source records why."""
    code, out = gh("api", f"repos/{repo}")
    if code != 0:
        raise SystemExit(f"Cannot read {repo}: {error_message(out)}")
    meta = json.loads(out)
    secrets = api_list(f"repos/{repo}/secret-scanning/alerts?per_page=100")
    if isinstance(secrets, list):  # keep the alert, never the secret itself
        for s in secrets:
            s.pop("secret", None)
    code, out = gh("api", f"repos/{repo}/dependency-graph/sbom")
    return {
        "repo": meta["full_name"],
        "pulled_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "settings": {
            k: meta.get(k) for k in ("private", "default_branch", "security_and_analysis")
        },
        "dependabot_alerts": api_list(f"repos/{repo}/dependabot/alerts?per_page=100"),
        "dependabot_prs": dependabot_prs(repo),
        "code_scanning_alerts": api_list(f"repos/{repo}/code-scanning/alerts?per_page=100"),
        "secret_scanning_alerts": secrets,
        "sbom": json.loads(out).get("sbom", {})
        if code == 0
        else {"unavailable": error_message(out)},
    }
