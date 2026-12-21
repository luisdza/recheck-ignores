"""Pulling from GitHub, with gh faked."""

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
        github_pull, "gh", lambda *args: visibilities[args[-1].rsplit("repos/", 1)[-1]]
    )
    error = github_pull.check_issue_destination("owner/private", "owner/public")
    assert error is not None
    assert "Refusing" in error
