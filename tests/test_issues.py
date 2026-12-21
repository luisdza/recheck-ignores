"""Issue syncing, with gh faked."""

import json
from datetime import date, timedelta

import pytest

import analyse
import github_pull
import issues
from sample import data, pr

ALL = set(github_pull.SOURCES)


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
    labels = [{"name": issues.LABEL}, {"name": issues.KIND_LABELS[d.kind][0]}]
    return {
        "number": number,
        "title": title or issues.title(d),
        "body": issues.body(d, repo),
        "labels": labels,
    }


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
    assert done["commented"] == []  # an EPSS score drifting is not news
    assert gh.did("comment") == []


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


def test_a_day_passing_refreshes_issues_without_commenting():
    d = data()
    today = analyse.when(d["pulled_at"])
    yesterday = [x for x in analyse.analyse(d, now=today - timedelta(days=1)) if x.triggers]
    gh = FakeGh([issue_for(x, n) for n, x in enumerate(yesterday, 1)])
    done = issues.sync(analyse.analyse(d, now=today), "owner/site", "owner/site", ALL, gh)
    assert done["updated"]  # the ages in them moved on a day
    assert done["commented"] == []
    assert gh.did("comment") == []


def test_news_still_comments_on_the_issue():
    ds = {d.id: d for d in decisions()}
    d = ds["dependabot-alert-2"]
    gh = FakeGh([issue_for(d, 1)])
    d.reason = "dismissed as tolerable_risk: reviewed again with the vendor"
    done = issues.sync([d], "owner/site", "owner/site", ALL, gh)
    assert done["commented"] == ["dependabot-alert-2"]
    assert len(gh.did("comment")) == 1


def test_an_issue_from_before_fingerprints_comments_only_on_a_new_title():
    ds = {d.id: d for d in decisions()}
    d = ds["dependabot-alert-2"]
    old = issue_for(d, 1)
    old["body"] = "\n".join(
        line for line in old["body"].splitlines() if "recheck-state" not in line
    )
    done = issues.sync([d], "owner/site", "owner/site", ALL, FakeGh([old]))
    assert done["updated"] == ["dependabot-alert-2"]  # gains its fingerprint
    assert done["commented"] == []


def test_duplicate_issues_are_closed_and_the_oldest_kept():
    ds = {d.id: d for d in decisions()}
    d = ds["dependabot-package-npm-tar"]
    gh = FakeGh([issue_for(d, 8), issue_for(d, 3)])
    done = issues.sync(decisions(), "owner/site", "owner/site", ALL, gh)
    assert done["duplicates"] == ["dependabot-package-npm-tar #8"]
    assert [c[2] for c in gh.did("close")] == ["8"]
    assert "Duplicate of #3" in gh.did("close")[0][-1]
    assert "dependabot-package-npm-tar" not in done["opened"]


def test_duplicates_of_a_resolved_decision_are_all_closed():
    ds = {d.id: d for d in decisions()}
    d = ds["dependabot-package-npm-tar"]
    gh = FakeGh([issue_for(d, 3), issue_for(d, 8)])
    fixed = data()
    fixed["dependabot_alerts"] = [
        a for a in fixed["dependabot_alerts"] if a["number"] not in (4, 7)
    ]
    issues.sync(analyse.analyse(fixed), "owner/site", "owner/site", ALL, gh)
    assert sorted(c[2] for c in gh.did("close")) == ["3", "8"]


def test_news_is_posted_before_the_fingerprint_is_saved():
    ds = {d.id: d for d in decisions()}
    d = ds["dependabot-alert-2"]

    class CommentFails(FakeGh):
        def __call__(self, args):
            if args[:2] == ["issue", "comment"]:
                raise RuntimeError("comment failed")
            return super().__call__(args)

    gh = CommentFails([issue_for(d, 1)])
    d.reason = "dismissed as tolerable_risk: reviewed again with the vendor"
    with pytest.raises(RuntimeError):
        issues.sync([d], "owner/site", "owner/site", ALL, gh)
    assert gh.did("edit") == []  # the old fingerprint stays, so the next run retries the news


def test_upgrading_adds_the_state_to_existing_issues_without_commenting():
    # An issue written before decisions had a state lacks the state line and the hint.
    ds = [d for d in decisions() if d.triggers]
    old = []
    for n, d in enumerate(ds, 1):
        issue = issue_for(d, n)
        lines = issue["body"].splitlines()
        issue["body"] = "\n".join(
            line for line in lines if not line.startswith(("- State:", "Name what this"))
        )
        old.append(issue)
    gh = FakeGh(old)
    done = issues.sync(ds, "owner/site", "owner/site", ALL, gh)
    assert len(done["updated"]) == len(ds)
    assert done["commented"] == []


DAY = date(2026, 6, 1)


def body_of(gh, verb):
    args = gh.did(verb)[-1]
    return args[args.index("--body") + 1]


def test_a_new_issue_starts_its_history():
    d = {x.id: x for x in decisions()}["dependabot-alert-2"]
    gh = FakeGh()
    issues.sync([d], "owner/site", "owner/site", ALL, gh, today=DAY)
    assert body_of(gh, "create").endswith(
        "### History\n\n- 2026-06-01: `unknown`, triggered by `new_advisory`, `no_reason`, "
        "`review_due` (opened)"
    )


def test_news_adds_a_history_line_saying_what_changed():
    d = {x.id: x for x in decisions()}["dependabot-alert-2"]
    opened = FakeGh()
    issues.sync([d], "owner/site", "owner/site", ALL, opened, today=DAY)
    issue = {"number": 1, "title": issues.title(d), "body": body_of(opened, "create")}
    d.triggers = [t for t in d.triggers if t[0] != "new_advisory"]
    gh = FakeGh([issue])
    issues.sync([d], "owner/site", "owner/site", ALL, gh, today=date(2026, 6, 9))
    history = issues.parse_history(body_of(gh, "edit"))
    assert history == [
        "- 2026-06-01: `unknown`, triggered by `new_advisory`, `no_reason`, `review_due` (opened)",
        "- 2026-06-09: `unknown`, triggered by `no_reason`, `review_due` (cleared `new_advisory`)",
    ]
    assert body_of(gh, "comment").endswith(history[-1])


def test_a_day_passing_adds_nothing_to_the_history():
    d = {x.id: x for x in decisions()}["dependabot-alert-2"]
    opened = FakeGh()
    issues.sync([d], "owner/site", "owner/site", ALL, opened, today=DAY)
    issue = {"number": 1, "title": issues.title(d), "body": body_of(opened, "create")}
    later = {x.id: x for x in analyse.analyse(data(), now=analyse.when("2026-06-02T00:00:00Z"))}
    gh = FakeGh([issue])
    issues.sync([later["dependabot-alert-2"]], "owner/site", "owner/site", ALL, gh, today=DAY)
    assert len(issues.parse_history(body_of(gh, "edit"))) == 1


def test_history_starts_on_the_first_news_for_an_older_issue():
    d = {x.id: x for x in decisions()}["dependabot-alert-2"]
    old = issue_for(d, 1)
    d.triggers.pop()
    gh = FakeGh([old])
    issues.sync([d], "owner/site", "owner/site", ALL, gh, today=DAY)
    assert issues.parse_history(body_of(gh, "edit"))[0].endswith("(history starts)")


def test_only_lines_recheck_wrote_are_kept_and_only_the_newest():
    line = "- 2026-01-{:02}: `unknown`, triggered by `no_reason` (details changed)"
    tampered = "\n".join(
        [
            "### History",
            "",
            *[line.format(n) for n in range(1, 26)],
            line.format(27) + " <img src=x onerror=alert(1)>",
            "- not a history line",
        ]
    )
    kept = issues.parse_history(tampered)
    assert len(kept) == 25
    d = {x.id: x for x in decisions()}["dependabot-alert-2"]
    text = issues.body(d, "owner/site", kept)
    assert text.count("(details changed)") == issues.HISTORY_KEPT
    assert "onerror" not in text


def test_issues_are_labelled_by_kind():
    ds = {d.id: d for d in decisions()}
    gh = FakeGh()
    issues.sync(
        [ds["dependabot-alert-2"], ds["dependabot-package-npm-tar"]],
        "owner/site",
        "owner/site",
        ALL,
        gh,
    )
    created = {c[c.index("--title") + 1].split("]")[0]: c for c in gh.did("create")}
    assert "recheck: risk accepted" in created["[dependabot-alert-2"]
    assert "recheck: untriaged" in created["[dependabot-package-npm-tar"]
    assert "- Kind: not yet triaged" in body_of(gh, "create")
    made = [c[2] for c in gh.calls if c[:2] == ["label", "create"]]
    assert made == ["security-recheck", "recheck: risk accepted", "recheck: untriaged"]


def test_an_issue_gets_its_kind_label_once_and_loses_a_stale_one():
    d = {x.id: x for x in decisions()}["dependabot-alert-2"]
    issue = issue_for(d, 1)
    issue["labels"] = [{"name": issues.LABEL}, {"name": "recheck: untriaged"}]
    gh = FakeGh([issue])
    issues.sync([d], "owner/site", "owner/site", ALL, gh)
    edit = gh.did("edit")[0]
    assert edit[-4:] == [
        "--add-label",
        "recheck: risk accepted",
        "--remove-label",
        "recheck: untriaged",
    ]
    assert gh.did("comment") == []  # a label is not news


def test_a_renamed_trigger_retitles_old_issues_without_commenting():
    d = {x.id: x for x in decisions()}["dependabot-package-npm-tar"]
    assert "elevated_exploitation_probability" in {t for t, _ in d.triggers}
    # The issue as the previous version wrote it: old trigger name in title and fingerprint.
    renamed = [
        ("likely_exploited", why) if t.startswith("elevated") else (t, why) for t, why in d.triggers
    ]
    old = analyse.Decision(**{**d.__dict__, "triggers": renamed})
    issue = issue_for(old, 1)
    gh = FakeGh([issue])
    done = issues.sync([d], "owner/site", "owner/site", ALL, gh)
    assert done["updated"] == ["dependabot-package-npm-tar"]
    assert done["commented"] == []
    edit = gh.did("edit")[0]
    assert "elevated_exploitation_probability" in edit[edit.index("--title") + 1]


def test_the_fingerprint_ignores_the_rename():
    d = {x.id: x for x in decisions()}["dependabot-package-npm-tar"]
    renamed = [
        ("likely_exploited", why) if t.startswith("elevated") else (t, why) for t, why in d.triggers
    ]
    assert issues.state(analyse.Decision(**{**d.__dict__, "triggers": renamed})) == issues.state(d)
