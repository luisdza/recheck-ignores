"""Issue syncing, with gh faked."""

import json

import analyse
import issues
from sample import data, pr

ALL = {
    "dependabot_alerts",
    "dependabot_prs",
    "code_scanning_alerts",
    "secret_scanning_alerts",
    "sbom",
}


class FakeGh:
    def __init__(self, open_issues=()):
        self.open_issues, self.calls = list(open_issues), []

    def __call__(self, args):
        self.calls.append(args)
        return json.dumps(self.open_issues) if args[:2] == ["issue", "list"] else ""

    def did(self, verb):
        return [c for c in self.calls if c[:2] == ["issue", verb]]


def decisions():
    return analyse.analyse(data())


def issue_for(d, number, repo="owner/site", title=None):
    return {"number": number, "title": title or issues.title(d), "body": issues.body(d, repo)}


def test_opens_one_issue_per_flagged_decision():
    gh = FakeGh()
    done = issues.sync(decisions(), "owner/site", "owner/site", ALL, gh)
    assert len(done["opened"]) == 5
    assert len(gh.did("create")) == 5
    assert "dependabot-alert-1" not in done["opened"]  # its reason holds


def test_grouped_pr_has_one_issue_until_all_packages_are_updated():
    d = data()
    p = pr(
        40,
        "Bump the dependencies group with 2 updates",
        "CLOSED",
        "2026-01-01T00:00:00Z",
        "2026-02-01T00:00:00Z",
        "carol",
    )
    p["body"] = "Updates `minimist` from 1.0.0 to 2.0.0\nUpdates `tar` from 3.0.0 to 4.0.0"
    d["dependabot_prs"] = [p]
    d["sbom"] = {
        "packages": [
            {"name": "npm:minimist", "versionInfo": "1.0.0"},
            {"name": "npm:tar", "versionInfo": "3.0.0"},
        ]
    }
    group = next(x for x in analyse.analyse(d) if x.id == "dependabot-pr-40")
    gh = FakeGh()
    assert issues.sync([group], "owner/site", "owner/site", ALL, gh)["opened"] == [
        "dependabot-pr-40"
    ]

    gh = FakeGh([issue_for(group, 1)])
    d["sbom"]["packages"][0]["versionInfo"] = "2.0.0"
    current = [x for x in analyse.analyse(d) if x.id == group.id]
    assert issues.sync(current, "owner/site", "owner/site", ALL, gh)["closed"] == []

    d["sbom"]["packages"][1]["versionInfo"] = "4.0.0"
    current = [x for x in analyse.analyse(d) if x.id == group.id]
    assert issues.sync(current, "owner/site", "owner/site", ALL, gh)["closed"] == [group.id]


def test_issue_brief_shows_decision_evidence_and_action():
    d = next(d for d in decisions() if d.id == "dependabot-alert-2")
    text = issues.body(d, "owner/site")
    assert (
        text.index("### Decision or status")
        < text.index("### Why review?")
        < text.index("### Next step")
    )
    assert "dismissed as tolerable\\_risk: no comment" in text
    assert "`new_advisory`: since then: GHSA-3 (medium)" in text
    assert "do not prove" in text
    assert f"[Review the alert]({d.url})" in text


def test_issue_brief_uses_the_right_action_for_a_held_back_pr():
    d = next(d for d in decisions() if d.id == "dependabot-pr-10")
    text = issues.body(d, "owner/site")
    assert f"[Review the pull request]({d.url})" in text
    assert "dismiss the alert" not in text


def test_secret_issue_links_to_alert_and_mentions_revocation():
    d = next(d for d in decisions() if d.id == "secret-scanning-30")
    text = issues.body(d, "owner/site")
    assert f"[Review the alert]({d.url})" in text
    assert "revoke the secret" in text


def test_leaves_an_unchanged_issue_alone_and_retitles_a_changed_one():
    ds = {d.id: d for d in decisions()}
    gh = FakeGh(
        [
            issue_for(ds["dependabot-pr-10"], 1),
            issue_for(
                ds["dependabot-package-npm-tar"],
                2,
                title="[dependabot-package-npm-tar] tar: past_due",
            ),
        ]
    )
    done = issues.sync(list(ds.values()), "owner/site", "owner/site", ALL, gh)
    assert done["updated"] == ["dependabot-package-npm-tar"]
    assert "dependabot-pr-10" not in done["opened"] + done["updated"]
    assert gh.did("comment")[0][2] == "2"


def test_closes_an_issue_once_nothing_is_flagged():
    ds = {d.id: d for d in decisions()}
    gh = FakeGh([issue_for(ds["dependabot-package-npm-tar"], 3)])
    d = data()
    d["dependabot_alerts"] = [
        a for a in d["dependabot_alerts"] if a["number"] not in (4, 7)
    ]  # fixed since
    done = issues.sync(analyse.analyse(d), "owner/site", "owner/site", ALL, gh)
    assert done["closed"] == ["dependabot-package-npm-tar"]
    assert gh.did("close")[0][2] == "3"


def test_never_closes_an_issue_whose_source_could_not_be_read():
    ds = {d.id: d for d in decisions()}
    gh = FakeGh([issue_for(ds["dependabot-package-npm-tar"], 3)])
    d = data()
    d["dependabot_alerts"] = {"unavailable": "Resource not accessible by integration"}
    done = issues.sync(
        analyse.analyse(d), "owner/site", "owner/site", ALL - {"dependabot_alerts"}, gh
    )
    assert done["closed"] == []


def test_updates_issue_when_body_changes_but_triggers_do_not():
    ds = {d.id: d for d in decisions()}
    d = ds["dependabot-package-npm-tar"]
    old_body = issues.body(d, "owner/site")
    gh = FakeGh(
        [{"number": 3, "title": issues.title(d), "body": old_body.replace("EPSS 42%", "EPSS 41%")}]
    )
    done = issues.sync(decisions(), "owner/site", "owner/site", ALL, gh)
    assert done["updated"] == ["dependabot-package-npm-tar"]


def test_does_not_trust_a_forged_marker_for_a_different_title():
    ds = {d.id: d for d in decisions()}
    d = ds["dependabot-package-npm-tar"]
    forged = {
        "number": 3,
        "title": "[not-this-decision] unrelated",
        "body": issues.body(d, "owner/site"),
    }
    gh = FakeGh([forged])
    done = issues.sync(decisions(), "owner/site", "owner/site", ALL, gh)
    assert "dependabot-package-npm-tar" in done["opened"]
    assert done["closed"] == []


def test_untrusted_comment_text_is_sanitized():
    ds = {d.id: d for d in decisions()}
    d = ds["dependabot-alert-2"]
    d.reason = "@security [click](https://example.invalid)\nsecond line"
    body = issues.body(d, "owner/site")
    assert "@\u200bsecurity" in body
    assert "\\[click" in body
    assert "\nsecond line" not in body


def test_ignores_issues_about_another_repository():
    ds = {d.id: d for d in decisions()}
    gh = FakeGh([issue_for(ds["dependabot-package-npm-tar"], 4, repo="owner/other")])
    done = issues.sync(decisions(), "owner/site", "owner/tracker", ALL, gh)
    assert "dependabot-package-npm-tar" in done["opened"]
    assert done["closed"] == []
    assert all("owner/tracker" in c for c in gh.calls)
