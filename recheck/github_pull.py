"""Pull one repository's security data from GitHub with the GitHub CLI.

Runs with whatever token gh has (GH_TOKEN in Actions, `gh auth login` locally).
SBOM collection uses a bounded, authenticated HTTPS request and credential-free download.
A source GitHub refuses (not enabled, or the token may not read
it) comes back as {"unavailable": message}, and the analysis skips it.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import sbom

Json = dict[str, Any]  # one object from a GitHub API response
Unavailable = dict[str, str]  # {"unavailable": why GitHub refused}

SOURCES = (
    "dependabot_alerts",
    "dependabot_prs",
    "code_scanning_alerts",
    "secret_scanning_alerts",
    "sbom",
)

SEARCH_LIMIT = 1000  # GitHub Search API hard cap per query
SEARCH_SPLIT_THRESHOLD = 950  # leave headroom against PRs created mid-run
MAX_SEARCH_WINDOWS = 50  # cap API calls on pathological histories

# Search, not pullRequests: it filters by author on the server. It stops at 1000 results,
# so dependabot_prs() checks issueCount and partitions by created: window when needed.
PRS_COUNT_QUERY = """
query($q: String!) {
  search(query: $q, type: ISSUE, first: 1) {
    issueCount
    nodes {
      ... on PullRequest { createdAt }
    }
  }
}
"""

PRS_QUERY = """
query($q: String!, $endCursor: String) {
  search(query: $q, type: ISSUE, first: 50, after: $endCursor) {
    issueCount
    pageInfo { hasNextPage endCursor }
    nodes {
      ... on PullRequest {
        number title body state url headRefName baseRefName createdAt closedAt mergedAt
        timelineItems(last: 1, itemTypes: [CLOSED_EVENT]) {
          nodes { ... on ClosedEvent { createdAt actor { __typename login } } }
        }
        comments(last: 20) {
          totalCount
          nodes {
            author { __typename login }
            authorAssociation
            createdAt
            body
          }
        }
        reviews(last: 20) {
          totalCount
          nodes {
            author { __typename login }
            authorAssociation
            submittedAt
            body
          }
        }
      }
    }
  }
}
"""


def gh(*args: str, token: str | None = None) -> tuple[int, str]:
    """Run gh with these arguments; return its exit code, and its output or error.

    Args:
        args: gh's arguments.
        token: a token to use instead of GH_TOKEN, the read token.
    """
    # gh comes from PATH and gets a list, never a shell string; a failure is the caller's to read.
    p = subprocess.run(  # noqa: S603
        ["gh", *args],  # noqa: S607
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
        env={**os.environ, "GH_TOKEN": token} if token else None,
    )
    return p.returncode, p.stdout if p.returncode == 0 else (p.stdout or p.stderr)


def _error_messages(errors: object) -> list[str]:
    """The messages in a GraphQL `errors` value: a list of objects or strings, or just one."""
    return [
        str(e.get("message", e)) if isinstance(e, dict) else str(e)
        for e in (errors if isinstance(errors, list) else [errors])
        if e
    ]


def error_message(out: str) -> str:
    """Pick GitHub's message out of a failed gh call's output."""
    try:  # with --slurp the error body may arrive wrapped in a list
        body = json.loads(out.split("gh:", maxsplit=1)[0])
    except ValueError:
        body = None
    if isinstance(body, list) and body:
        body = body[0]
    if isinstance(body, dict):
        if msgs := _error_messages(body.get("errors")):
            return "; ".join(msgs)
        if "message" in body:
            return str(body["message"])
    return out.strip().splitlines()[-1] if out.strip() else "unknown error"


def _as_pages(raw: str) -> list[Json]:
    """Normalize a GraphQL JSON response (single object or --slurp array) into a list of pages."""
    parsed = json.loads(raw)
    if isinstance(parsed, list):
        return [p for p in parsed if isinstance(p, dict)]
    if isinstance(parsed, dict):
        return [parsed]
    raise TypeError("unexpected GraphQL response shape")


def _extract_search(page: Json) -> Json:
    """Validate one GraphQL search page (no errors, non-null search) and return its search dict."""
    if errors := page.get("errors"):
        raise ValueError("; ".join(_error_messages(errors)) or "GraphQL returned errors")
    search = (page.get("data") or {}).get("search")
    if not isinstance(search, dict):
        raise TypeError("GraphQL search returned no data")
    return search


def api_list(path: str) -> list[Json] | Unavailable:
    """Read every page of a REST list, or say why GitHub refused it."""
    code, out = gh("api", "--paginate", "--slurp", path)
    if code != 0:
        return {"unavailable": error_message(out)}
    try:
        pages = json.loads(out)
        if (
            not isinstance(pages, list)
            or not pages
            or any(
                not isinstance(page, list) or any(not isinstance(item, dict) for item in page)
                for page in pages
            )
        ):
            return {"unavailable": "malformed list response"}
        return [item for page in pages for item in page]
    except (ValueError, TypeError):
        return {"unavailable": "malformed list response"}


def prs_from_pages(pages: list[Json]) -> list[Json]:
    """Flatten GraphQL search pages into one dict per pull request."""
    prs: list[Json] = []
    for page in pages:
        search = _extract_search(page)
        for n in search.get("nodes") or []:
            if not n or "number" not in n:
                continue
            closes = (n.get("timelineItems") or {}).get("nodes") or []
            actor = (closes[-1].get("actor") or {}) if closes else {}
            comments_conn = n.get("comments") or {}
            comment_nodes = comments_conn.get("nodes") or []
            reviews_conn = n.get("reviews") or {}
            review_nodes = reviews_conn.get("nodes") or []
            prs.append(
                {
                    "number": n["number"],
                    "title": n["title"],
                    "body": n.get("body") or "",
                    "state": n["state"],
                    "url": n["url"],
                    "headRefName": n.get("headRefName"),
                    "baseRefName": n.get("baseRefName"),
                    "createdAt": n["createdAt"],
                    "closedAt": n["closedAt"],
                    "mergedAt": n["mergedAt"],
                    "closedBy": actor.get("login"),
                    "closedByBot": actor.get("__typename") == "Bot",
                    # when the last close happened: on a reopened PR, closedAt is null
                    "lastClosedAt": closes[-1].get("createdAt") if closes else None,
                    "commentCount": comments_conn.get("totalCount", len(comment_nodes)),
                    "comments": [
                        {
                            "author": (c.get("author") or {}).get("login"),
                            "authorIsBot": (c.get("author") or {}).get("__typename") == "Bot",
                            "authorAssociation": c.get("authorAssociation"),
                            "createdAt": c["createdAt"],
                            "body": c["body"],
                        }
                        for c in comment_nodes
                        if c
                    ],
                    "reviewCount": reviews_conn.get("totalCount", len(review_nodes)),
                    "reviews": [
                        {
                            "author": (r.get("author") or {}).get("login"),
                            "authorIsBot": (r.get("author") or {}).get("__typename") == "Bot",
                            "authorAssociation": r.get("authorAssociation"),
                            "createdAt": r.get("submittedAt"),
                            "body": r.get("body") or "",
                        }
                        for r in review_nodes
                        if r
                    ],
                }
            )
    return sorted(prs, key=lambda p: p["number"])


class SearchUnavailableError(Exception):
    """A search whose results cannot be read in full; its message says why."""


def _parse_utc(timestamp: str) -> datetime:
    """Parse an ISO-8601 timestamp to whole-second UTC."""
    parsed = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
    return parsed.astimezone(timezone.utc).replace(microsecond=0)


def _fmt_utc(dt: datetime) -> str:
    """Format a UTC datetime for GitHub Search created: qualifiers."""
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _search_pages(query_str: str, graphql: str, *paginate: str) -> list[Json]:
    """Run one GraphQL search and return its pages, or raise SearchUnavailableError."""
    code, out = gh("api", "graphql", *paginate, "-f", f"q={query_str}", "-f", f"query={graphql}")
    if code != 0:
        raise SearchUnavailableError(error_message(out))
    try:
        pages = _as_pages(out)
    except (ValueError, TypeError) as exc:
        raise SearchUnavailableError(str(exc)) from exc
    if not pages:
        raise SearchUnavailableError("GraphQL search returned no pages")
    return pages


def _search_count(query_str: str) -> tuple[int, str | None]:
    """Return (issueCount, oldest createdAt) for a search query."""
    pages = _search_pages(query_str, PRS_COUNT_QUERY)
    try:
        search = _extract_search(pages[0])
        count = int(search.get("issueCount", 0))
    except (ValueError, TypeError) as exc:
        raise SearchUnavailableError(str(exc)) from exc
    nodes = [n for n in (search.get("nodes") or []) if n and n.get("createdAt")]
    return count, (nodes[0]["createdAt"] if nodes else None)


def _fetch_search_window(query_str: str) -> list[Json]:
    """Fetch all pages of one search window expected to hold fewer than SEARCH_LIMIT PRs."""
    pages = _search_pages(query_str, PRS_QUERY, "--paginate", "--slurp")
    try:
        last_search = _extract_search(pages[-1])
        issue_count = int(last_search.get("issueCount", 0))
        prs = prs_from_pages(pages)
    except (ValueError, KeyError, TypeError) as exc:
        raise SearchUnavailableError(str(exc)) from exc
    has_next = bool((last_search.get("pageInfo") or {}).get("hasNextPage"))
    if (
        issue_count >= SEARCH_LIMIT
        or len(prs) != issue_count
        or len({p["number"] for p in prs}) != len(prs)
        or has_next
    ):
        raise SearchUnavailableError(
            f"search limit reached (issueCount={issue_count}, fetched={len(prs)}, "
            f"hasNextPage={has_next})"
        )
    return prs


def _partitioned_prs(base_q: str, oldest: str | None, total: int) -> list[Json]:
    """Fetch a search too big for one query, halving created: windows until each fits."""
    if not oldest:
        raise SearchUnavailableError(
            f"search limit exceeded ({total} PRs) and oldest PR date unavailable"
        )
    now = datetime.now(timezone.utc).replace(microsecond=0)
    stack = [(_parse_utc(oldest), now + timedelta(seconds=1))]
    windows_checked = 0
    dedup: dict[int, Json] = {}
    while stack:
        lo, hi = stack.pop()
        windows_checked += 1
        if windows_checked > MAX_SEARCH_WINDOWS:
            raise SearchUnavailableError(
                f"search partitioning exceeded {MAX_SEARCH_WINDOWS} windows "
                f"(total reported: {total})"
            )
        window_q = f"{base_q} created:{_fmt_utc(lo)}..{_fmt_utc(hi)}"
        w_total, _ = _search_count(window_q)
        if w_total == 0:
            continue
        if w_total < SEARCH_SPLIT_THRESHOLD:
            dedup.update((pr["number"], pr) for pr in _fetch_search_window(window_q))
            continue
        span_seconds = int((hi - lo).total_seconds())
        if span_seconds <= 0:
            raise SearchUnavailableError(
                f"search limit exceeded ({w_total} PRs in single second {_fmt_utc(lo)})"
            )
        mid = lo + timedelta(seconds=span_seconds // 2)
        # Push right half first so left half is processed chronologically.
        stack.append((mid + timedelta(seconds=1), hi))
        stack.append((lo, mid))
    if len(dedup) != total:
        raise SearchUnavailableError("search count changed or results were incomplete")
    return sorted(dedup.values(), key=lambda p: p["number"])


MAX_FULL_READS = 50  # pull requests whose cut-off comments are read in full, per run


def _rest_comment(c: Json, when_key: str) -> Json:
    """A REST comment or review, in the shape PRS_QUERY gives."""
    user = c.get("user") or {}
    return {
        "author": user.get("login"),
        "authorIsBot": user.get("type") == "Bot",
        "authorAssociation": c.get("author_association"),
        "createdAt": c.get(when_key),
        "body": c.get("body") or "",
    }


def complete_comments(repo: str, prs: list[Json]) -> None:
    """Read in full the comments and reviews of closed, unmerged PRs that PRS_QUERY cut off.

    PRS_QUERY reads the last 20 of each, so 20 comments added after a decider's reason would
    hide it. A PR still cut off after this (past MAX_FULL_READS, or a refused read) keeps its
    counts, and the analysis says its evidence may be truncated.
    """
    cut_off = [
        p
        for p in prs
        if p.get("state") == "CLOSED"
        and not p.get("mergedAt")
        and (
            p.get("commentCount", 0) > len(p.get("comments") or [])
            or p.get("reviewCount", 0) > len(p.get("reviews") or [])
        )
    ]
    for p in cut_off[:MAX_FULL_READS]:
        n = p["number"]
        comments = api_list(f"repos/{repo}/issues/{n}/comments?per_page=100")
        reviews = api_list(f"repos/{repo}/pulls/{n}/reviews?per_page=100")
        if isinstance(comments, list) and len(comments) >= p.get("commentCount", 0):
            p["comments"] = [_rest_comment(c, "created_at") for c in comments]
            p["commentCount"] = len(comments)
        if isinstance(reviews, list) and len(reviews) >= p.get("reviewCount", 0):
            p["reviews"] = [_rest_comment(r, "submitted_at") for r in reviews]
            p["reviewCount"] = len(reviews)


def dependabot_prs(repo: str) -> list[Json] | Unavailable:
    """Every pull request Dependabot opened in the repository, open or closed.

    Search stops at 1000 results, so a repository with SEARCH_SPLIT_THRESHOLD or more
    Dependabot PRs is read in created: date windows. GraphQL errors and windows that cannot be
    split further make the source unavailable rather than silently incomplete. Closed PRs
    whose comments were cut off are then read in full: see complete_comments.
    """
    base_q = f"repo:{repo} is:pr author:app/dependabot sort:created-asc"
    try:
        total, oldest = _search_count(base_q)
        if not total:
            return []
        if total < SEARCH_SPLIT_THRESHOLD:
            prs = _fetch_search_window(base_q)
        else:
            prs = _partitioned_prs(base_q, oldest, total)
    except SearchUnavailableError as exc:
        return {"unavailable": str(exc)}
    complete_comments(repo, prs)
    return prs


def visibility(meta: Json) -> str:
    """Public or private, from a repository object; internal counts as private."""
    if meta.get("private") is True or meta.get("visibility") in {"private", "internal"}:
        return "private"
    if meta.get("private") is False or meta.get("visibility") == "public":
        return "public"
    return "unavailable"


def repository_visibility(repo: str, token: str | None = None) -> str:
    """Return public/private, or unavailable if the repository cannot be inspected."""
    code, out = gh("api", f"repos/{repo}", token=token)
    try:
        return visibility(json.loads(out)) if code == 0 else "unavailable"
    except (ValueError, AttributeError):
        return "unavailable"


def workflow_visibility(workflow_repo: str) -> str:
    """Who can read this workflow run's logs and job summary: its repository's visibility.

    The run's event payload says, when it names the repository; otherwise ask GitHub, with the
    read token and then the issues token, since a token for another repository may not see it.
    """
    try:
        path = os.environ.get("GITHUB_EVENT_PATH") or ""
        event = json.loads(Path(path).read_text(encoding="utf-8")) if path else {}
        repo = event.get("repository") if isinstance(event, dict) else None
        if isinstance(repo, dict) and ("private" in repo or "visibility" in repo):
            return visibility(repo)
    except (OSError, ValueError):
        pass
    return visibility_to_either_token(workflow_repo)


def visibility_to_either_token(repo: str) -> str:
    """A repository's visibility, asked with the read token and then the issues token.

    The two may be scoped to different repositories: a read token for the source alone, and
    the run's own token, which sees the workflow's repository, for the issues.
    """
    found = repository_visibility(repo)
    if found == "unavailable" and os.environ.get("ISSUES_TOKEN"):
        found = repository_visibility(repo, token=os.environ["ISSUES_TOKEN"])
    return found


def check_issue_destination(source_repo: str, issues_repo: str) -> str | None:
    """Require the source repository itself as the publication audience."""
    if source_repo.casefold() != issues_repo.casefold():
        return "Refusing cross-repository issue publication: audience equivalence is unverified"
    source = repository_visibility(source_repo)
    destination = visibility_to_either_token(issues_repo)  # the issues token writes there
    if source == "private" and destination == "public":
        return (
            f"Refusing to open issues for private repository {source_repo} in public "
            f"repository {issues_repo}"
        )
    if source == "unavailable" or destination == "unavailable":
        return "Cannot verify repository visibility before opening issues"
    return None


ASSUMPTIONS_PATH = ".github/recheck-assumptions.json"


def shared_assumptions(repo: str) -> Json:
    """The repository's own assumption definitions, as text; None if it has no such file."""
    code, out = gh(
        "api",
        "-H",
        "Accept: application/vnd.github.raw+json",
        f"repos/{repo}/contents/{ASSUMPTIONS_PATH}",
    )
    if code == 0:
        return {"path": ASSUMPTIONS_PATH, "text": out}
    why = error_message(out)
    if why == "Not Found":  # the file is optional
        return {"path": ASSUMPTIONS_PATH, "text": None}
    return {"unavailable": why}


def pull(repo: str) -> Json:
    """Pull every source for one repository; a refused source records why."""
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo):
        raise SystemExit("Source repository must be OWNER/REPO")
    code, out = gh("api", f"repos/{repo}")
    if code != 0:
        raise SystemExit("Cannot read source repository")
    meta = json.loads(out)
    if not isinstance(meta.get("id"), int) or not re.fullmatch(
        r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", str(meta.get("full_name", ""))
    ):
        raise SystemExit("Cannot verify source repository identity")
    started_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    secrets = api_list(f"repos/{repo}/secret-scanning/alerts?per_page=100")
    if isinstance(secrets, list):  # keep the alert, never the secret itself
        for s in secrets:
            s.pop("secret", None)
    result = {
        "repo": meta["full_name"],
        "repo_id": meta.get("id"),
        "started_at": started_at,
        "settings": {
            k: meta.get(k) for k in ("id", "private", "default_branch", "security_and_analysis")
        },
        "dependabot_alerts": api_list(f"repos/{repo}/dependabot/alerts?per_page=100"),
        "dependabot_prs": dependabot_prs(repo),
        "code_scanning_alerts": api_list(f"repos/{repo}/code-scanning/alerts?per_page=100"),
        "secret_scanning_alerts": secrets,
        "sbom": sbom.collect(meta["full_name"]),
        "shared_assumptions": shared_assumptions(repo),
    }
    result["pulled_at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    return result
