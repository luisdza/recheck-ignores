"""Flattening the GraphQL pages of Dependabot pull requests. Run: pytest -q"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import github_pull  # noqa: E402


def node(number, state, actor=None):
    return {"number": number, "title": f"Bump a from 1.0.0 to 1.{number}.0", "state": state,
            "url": f"https://example.invalid/pull/{number}", "createdAt": "2026-01-01T00:00:00Z",
            "closedAt": None, "mergedAt": None,
            "timelineItems": {"nodes": [{"actor": actor}] if actor else []},
            "comments": {"nodes": [{"author": None, "createdAt": "2026-01-02T00:00:00Z", "body": "hi"}]}}


def test_pages_become_one_sorted_list_with_who_closed_each():
    pages = [{"data": {"search": {"nodes": [node(3, "CLOSED", {"__typename": "Bot", "login": "dependabot"})]}}},
             {"data": {"search": {"nodes": [node(1, "CLOSED", {"__typename": "User", "login": "carol"}),
                                            node(2, "OPEN"), {}]}}}]
    prs = github_pull.prs_from_pages(pages)
    assert [p["number"] for p in prs] == [1, 2, 3]
    assert (prs[0]["closedBy"], prs[0]["closedByBot"]) == ("carol", False)
    assert (prs[2]["closedBy"], prs[2]["closedByBot"]) == ("dependabot", True)
    assert prs[1]["closedBy"] is None and prs[0]["comments"][0]["author"] is None
