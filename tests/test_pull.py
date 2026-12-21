"""Pulling from GitHub, with gh faked."""

import json

import pytest

import github_pull


def node(number, state, actor=None):
    return {
        "number": number,
        "title": f"Bump a from 1.0.0 to 1.{number}.0",
        "state": state,
        "body": "Updates `a` from 1.0.0 to 1.1.0",
        "url": f"https://example.invalid/pull/{number}",
        "createdAt": "2026-01-01T00:00:00Z",
        "closedAt": None,
        "mergedAt": None,
        "timelineItems": {"nodes": [{"actor": actor}] if actor else []},
        "comments": {
            "nodes": [{"author": None, "createdAt": "2026-01-02T00:00:00Z", "body": "hi"}]
        },
    }


def test_pages_become_one_sorted_list_with_who_closed_each():
    pages = [
        {
            "data": {
                "search": {
                    "nodes": [node(3, "CLOSED", {"__typename": "Bot", "login": "dependabot"})]
                }
            }
        },
        {
            "data": {
                "search": {
                    "nodes": [
                        node(1, "CLOSED", {"__typename": "User", "login": "carol"}),
                        node(2, "OPEN"),
                        {},
                    ]
                }
            }
        },
    ]
    prs = github_pull.prs_from_pages(pages)
    assert [p["number"] for p in prs] == [1, 2, 3]
    assert (prs[0]["closedBy"], prs[0]["closedByBot"]) == ("carol", False)
    assert (prs[2]["closedBy"], prs[2]["closedByBot"]) == ("dependabot", True)
    assert prs[1]["closedBy"] is None
    assert prs[0]["comments"][0]["author"] is None
    assert prs[0]["body"] == "Updates `a` from 1.0.0 to 1.1.0"


def test_private_source_cannot_be_sent_to_public_issue_repo(monkeypatch):
    visibilities = {
        "owner/private": (0, '{"private": true, "visibility": "private"}'),
        "owner/public": (0, '{"private": false, "visibility": "public"}'),
    }
    monkeypatch.setattr(
        github_pull, "gh", lambda *args, **_: visibilities[args[-1].rsplit("repos/", 1)[-1]]
    )
    error = github_pull.check_issue_destination("owner/private", "owner/public")
    assert error is not None
    assert "Refusing" in error


def test_error_message_reads_graphql_errors_given_as_strings_or_objects():
    assert github_pull.error_message('{"errors": ["rate limited"]}') == "rate limited"
    assert github_pull.error_message('[{"errors": [{"message": "bad query"}]}]') == "bad query"
    assert github_pull.error_message('{"message": "Not Found"}') == "Not Found"
    assert github_pull.error_message("gh: plain failure") == "gh: plain failure"


def test_truncated_closed_pr_history_is_recovered(monkeypatch):
    p: github_pull.Json = {
        "number": 10,
        "state": "CLOSED",
        "commentCount": 21,
        "comments": [],
        "reviews": [],
    }
    comment = {
        "user": {"login": "carol", "type": "User"},
        "author_association": "MEMBER",
        "created_at": "2026-01-02T00:00:00Z",
        "body": "Breaks the build.",
    }
    monkeypatch.setattr(
        github_pull, "api_list", lambda endpoint: [comment] if "/comments?" in endpoint else []
    )
    github_pull.complete_comments("owner/site", [p])
    assert p["commentCount"] == 1
    assert p["comments"][0]["body"] == "Breaks the build."
    assert p["comments"][0]["author"] == "carol"


def search_page(nodes):
    return {
        "data": {
            "search": {
                "issueCount": len(nodes),
                "pageInfo": {"hasNextPage": False, "endCursor": None},
                "nodes": nodes,
            }
        }
    }


def test_a_search_over_the_limit_is_read_in_date_windows(monkeypatch):
    created = {1: "2020-01-01T00:00:00Z", 2: "2020-06-01T00:00:00Z"}
    windows = []

    def fake_gh(*args):
        q = next(a[2:] for a in args if a.startswith("q="))
        found = list(created)
        if "created:" in q:
            lo, hi = q.split("created:")[1].split("..")
            windows.append((lo, hi))
            found = [n for n, t in created.items() if lo <= t <= hi]
        if "--paginate" in args:
            nodes = [{**node(n, "OPEN"), "createdAt": created[n]} for n in found]
            return 0, json.dumps([search_page(nodes)])
        return 0, json.dumps(search_page([{"createdAt": created[n]} for n in found]))

    monkeypatch.setattr(github_pull, "gh", fake_gh)
    monkeypatch.setattr(github_pull, "SEARCH_SPLIT_THRESHOLD", 2)
    prs = github_pull.dependabot_prs("owner/site")
    assert isinstance(prs, list), prs
    assert [p["number"] for p in prs] == [1, 2]
    assert len(windows) > 1  # the whole range held too many, so it was split


def test_a_graphql_error_makes_the_search_unavailable(monkeypatch):
    monkeypatch.setattr(
        github_pull, "gh", lambda *_: (0, json.dumps({"errors": [{"message": "timeout"}]}))
    )
    assert github_pull.dependabot_prs("owner/site") == {"unavailable": "timeout"}


ISSUES_TOKEN = "issues-token"  # noqa: S105 - a placeholder, not a secret


def test_the_issue_destination_is_checked_with_the_issues_token_too(monkeypatch):
    # The read token sees only the private source; the issues token sees the private tracker.
    def fake_gh(*args, token=None):
        repo = args[-1].rsplit("repos/", 1)[-1]
        if repo == "owner/source" or (repo == "owner/tracker" and token == ISSUES_TOKEN):
            return 0, '{"private": true, "visibility": "private"}'
        return 1, '{"message": "Not Found"}'

    monkeypatch.setattr(github_pull, "gh", fake_gh)
    monkeypatch.setenv("ISSUES_TOKEN", ISSUES_TOKEN)
    assert github_pull.check_issue_destination("owner/source", "owner/tracker") is None


@pytest.mark.parametrize(
    ("result", "expected"),
    [
        ((0, '{"waf": {}}'), {"path": ".github/recheck-assumptions.json", "text": '{"waf": {}}'}),
        (
            (1, '{"message": "Not Found"}'),
            {"path": ".github/recheck-assumptions.json", "text": None},
        ),
        ((1, '{"message": "Bad credentials"}'), {"unavailable": "Bad credentials"}),
    ],
)
def test_the_shared_assumptions_file_is_optional(monkeypatch, result, expected):
    monkeypatch.setattr(github_pull, "gh", lambda *_, **__: result)
    assert github_pull.shared_assumptions("owner/site") == expected
