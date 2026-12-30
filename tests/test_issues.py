"""Issue syncing, with gh faked."""

import json
from datetime import date, timedelta

import pytest

import analyse
import github_pull
import issues
from sample import data, graph, pr

ALL = set(github_pull.SOURCES)
CONTEXT = {
    "repository": 42,
    "writer": issues.ACTIONS_BOT_ID,
    "observed": "2026-06-01T00:00:00+00:00",
}


def sync(decisions, repo, destination, loaded, gh, *, today=None, snapshot=None):
    return issues.sync(
        decisions, repo, destination, loaded, gh, today=today, snapshot=snapshot or data()
    )


class FakeGh:
    def __init__(self, open_issues=()):
        self.open_issues = [
            {
                "user": {"id": issues.ACTIONS_BOT_ID},
                "state": "open",
                "updated_at": "2026-05-31T00:00:00Z",
                **i,
            }
            for i in open_issues
        ]
        self.calls = []

    def __call__(self, args):
        self.calls.append(args)
        if args == ["api", "user"]:
            return json.dumps({"id": issues.ACTIONS_BOT_ID})
        if args == ["api", "repos/owner/site"]:
            return json.dumps({"id": 42})
        if args[:3] == ["api", "--paginate", "--slurp"]:
            return json.dumps([self.open_issues if "/issues?" in args[-1] else []])
        if args[0] == "api" and "/issues/" in args[-1]:
            return json.dumps(
                next(i for i in self.open_issues if i["number"] == int(args[-1].rsplit("/", 1)[1]))
            )
        return ""

    def did(self, verb):
        return [c for c in self.calls if c[:2] == ["issue", verb]]


def decisions():
    return analyse.analyse(data())


def issue_for(d, number, repo="owner/site", title=None):
    labels = [{"name": issues.LABEL}, {"name": issues.KIND_LABELS[d.kind][0]}]
    return {
        "number": number,
        "title": title or issues.title(d),
        "body": issues.managed_body(d, repo, [], CONTEXT),
        "labels": labels,
    }


def test_opens_one_issue_per_flagged_decision():
    gh = FakeGh()
    done = sync(decisions(), "owner/site", "owner/site", ALL, gh)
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
    d["sbom"] = graph(
        [
            {"name": "npm:minimist", "versionInfo": "1.0.0"},
            {"name": "npm:tar", "versionInfo": "3.0.0"},
        ]
    )
    group = next(x for x in analyse.analyse(d) if x.id == "dependabot-pr-40")
    gh = FakeGh()
    assert sync([group], "owner/site", "owner/site", ALL, gh)["opened"] == ["dependabot-pr-40"]

    gh = FakeGh([issue_for(group, 1)])
    d["sbom"]["packages"][0]["versionInfo"] = "2.0.0"
    current = [x for x in analyse.analyse(d) if x.id == group.id]
    assert sync(current, "owner/site", "owner/site", ALL, gh)["closed"] == []

    d["sbom"]["packages"][1]["versionInfo"] = "4.0.0"
    current = [x for x in analyse.analyse(d) if x.id == group.id]
    # A graph alone does not prove the disposition of this exact closed PR.
    assert sync(current, "owner/site", "owner/site", ALL, gh, snapshot=d)["closed"] == []
    p["state"], p["mergedAt"] = "MERGED", "2026-05-31T00:00:00Z"
    assert sync([], "owner/site", "owner/site", ALL, gh, snapshot=d)["closed"] == [group.id]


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
    done = sync(list(ds.values()), "owner/site", "owner/site", ALL, gh)
    assert done["updated"] == ["dependabot-package-npm-tar"]
    assert "dependabot-pr-10" not in done["opened"] + done["updated"]
    assert gh.did("comment")[0][2] == "2"


def test_closes_an_issue_once_nothing_is_flagged():
    ds = {d.id: d for d in decisions()}
    gh = FakeGh([issue_for(ds["dependabot-package-npm-tar"], 3)])
    d = data()
    for a in d["dependabot_alerts"]:
        if a["number"] in (4, 7):
            a["state"] = "fixed"
    done = sync(analyse.analyse(d), "owner/site", "owner/site", ALL, gh, snapshot=d)
    assert done["closed"] == ["dependabot-package-npm-tar"]
    assert gh.did("close")[0][2] == "3"


def test_never_closes_an_issue_whose_source_could_not_be_read():
    ds = {d.id: d for d in decisions()}
    gh = FakeGh([issue_for(ds["dependabot-package-npm-tar"], 3)])
    d = data()
    d["dependabot_alerts"] = {"unavailable": "Resource not accessible by integration"}
    done = sync(analyse.analyse(d), "owner/site", "owner/site", ALL - {"dependabot_alerts"}, gh)
    assert done["closed"] == []


def test_updates_issue_when_body_changes_but_triggers_do_not():
    ds = {d.id: d for d in decisions()}
    d = ds["dependabot-package-npm-tar"]
    old_body = issues.managed_body(d, "owner/site", [], CONTEXT)
    gh = FakeGh(
        [
            {
                "number": 3,
                "title": issues.title(d),
                "body": old_body.replace("EPSS 42%", "EPSS 41%"),
                "labels": [{"name": issues.KIND_LABELS[d.kind][0]}],
            }
        ]
    )
    done = sync(decisions(), "owner/site", "owner/site", ALL, gh)
    assert done["updated"] == []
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
    done = sync(decisions(), "owner/site", "owner/site", ALL, gh)
    assert "dependabot-package-npm-tar" in done["opened"]
    assert done["closed"] == []


def test_untrusted_comment_text_is_sanitized():
    ds = {d.id: d for d in decisions()}
    d = ds["dependabot-alert-2"]
    d.reason = "@security [click](https://github.com/owner/site)\nsecond line"
    body = issues.body(d, "owner/site")
    assert "@\u200bsecurity" in body
    assert "\\[click" in body
    assert "\nsecond line" not in body


def test_ignores_issues_about_another_repository():
    ds = {d.id: d for d in decisions()}
    gh = FakeGh([issue_for(ds["dependabot-package-npm-tar"], 4, repo="owner/other")])
    with pytest.raises(RuntimeError, match="same-repository"):
        sync(decisions(), "owner/site", "owner/tracker", ALL, gh)
    assert not gh.calls


def test_a_day_passing_refreshes_issues_without_commenting():
    d = data()
    today = analyse.when(d["pulled_at"])
    yesterday = [x for x in analyse.analyse(d, now=today - timedelta(days=1)) if x.triggers]
    gh = FakeGh([issue_for(x, n) for n, x in enumerate(yesterday, 1)])
    done = sync(analyse.analyse(d, now=today), "owner/site", "owner/site", ALL, gh)
    assert not done["updated"]  # daily age drift does not justify a write
    assert done["commented"] == []
    assert gh.did("comment") == []


def test_news_still_comments_on_the_issue():
    ds = {d.id: d for d in decisions()}
    d = ds["dependabot-alert-2"]
    gh = FakeGh([issue_for(d, 1)])
    d.reason = "dismissed as tolerable_risk: reviewed again with the vendor"
    done = sync([d], "owner/site", "owner/site", ALL, gh)
    assert done["commented"] == ["dependabot-alert-2"]
    assert len(gh.did("comment")) == 1


def test_an_issue_from_before_fingerprints_comments_only_on_a_new_title():
    ds = {d.id: d for d in decisions()}
    d = ds["dependabot-alert-2"]
    old = issue_for(d, 1)
    old["body"] = "\n".join(
        line
        for line in old["body"].splitlines()
        if "recheck-state" not in line and "recheck-management" not in line
    )
    done = sync([d], "owner/site", "owner/site", ALL, FakeGh([old]))
    assert done["updated"] == []  # an unverified legacy marker must not be adopted
    assert done["ambiguous"] == ["1"]
    assert done["commented"] == []


def test_duplicate_issues_are_closed_and_the_oldest_kept():
    ds = {d.id: d for d in decisions()}
    d = ds["dependabot-package-npm-tar"]
    gh = FakeGh([issue_for(d, 8), issue_for(d, 3)])
    done = sync(decisions(), "owner/site", "owner/site", ALL, gh)
    assert done["duplicates"] == ["dependabot-package-npm-tar #8"]
    assert [c[2] for c in gh.did("close")] == ["8"]
    assert "Duplicate of #3" in gh.did("close")[0][-1]
    assert "dependabot-package-npm-tar" not in done["opened"]


def test_duplicates_of_a_resolved_decision_are_all_closed():
    ds = {d.id: d for d in decisions()}
    d = ds["dependabot-package-npm-tar"]
    gh = FakeGh([issue_for(d, 3), issue_for(d, 8)])
    fixed = data()
    for a in fixed["dependabot_alerts"]:
        if a["number"] in (4, 7):
            a["state"] = "fixed"
    sync(analyse.analyse(fixed), "owner/site", "owner/site", ALL, gh, snapshot=fixed)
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
        sync([d], "owner/site", "owner/site", ALL, gh)
    assert gh.did("edit") == []  # the old fingerprint stays, so the next run retries the news


def test_upgrading_adds_the_state_to_existing_issues_without_commenting():
    # An issue written before decisions had a state lacks the state line and the hint.
    ds = [d for d in decisions() if d.triggers]
    old = []
    for n, d in enumerate(ds, 1):
        issue = issue_for(d, n)
        lines = issue["body"].splitlines()
        issue["body"] = "\n".join(
            line
            for line in lines
            if not line.startswith(("- State:", "Name what this", "<!-- recheck-management:"))
        )
        old.append(issue)
    gh = FakeGh(old)
    done = sync(ds, "owner/site", "owner/site", ALL, gh)
    assert len(done["updated"]) == len(ds)
    assert done["commented"] == []


DAY = date(2026, 6, 1)


def body_of(gh, verb):
    args = gh.did(verb)[-1]
    return args[args.index("--body") + 1]


def test_a_new_issue_starts_its_history():
    d = {x.id: x for x in decisions()}["dependabot-alert-2"]
    gh = FakeGh()
    sync([d], "owner/site", "owner/site", ALL, gh, today=DAY)
    assert body_of(gh, "create").endswith(
        "### History\n\n- 2026-06-01: `unknown`, triggered by `new_advisory`, `no_reason`, "
        "`review_due` (opened)"
    )


def test_news_adds_a_history_line_saying_what_changed():
    d = {x.id: x for x in decisions()}["dependabot-alert-2"]
    opened = FakeGh()
    sync([d], "owner/site", "owner/site", ALL, opened, today=DAY)
    issue = {
        "number": 1,
        "title": issues.title(d),
        "body": body_of(opened, "create"),
        "labels": [{"name": issues.KIND_LABELS[d.kind][0]}],
    }
    d.triggers = [t for t in d.triggers if t[0] != "new_advisory"]
    gh = FakeGh([issue])
    sync([d], "owner/site", "owner/site", ALL, gh, today=date(2026, 6, 9))
    history = issues.parse_history(body_of(gh, "edit"))
    assert history == [
        "- 2026-06-01: `unknown`, triggered by `new_advisory`, `no_reason`, `review_due` (opened)",
        "- 2026-06-09: `unknown`, triggered by `no_reason`, `review_due` (cleared `new_advisory`)",
    ]
    assert body_of(gh, "comment").endswith(history[-1])


def test_a_day_passing_adds_nothing_to_the_history():
    d = {x.id: x for x in decisions()}["dependabot-alert-2"]
    opened = FakeGh()
    sync([d], "owner/site", "owner/site", ALL, opened, today=DAY)
    issue = {
        "number": 1,
        "title": issues.title(d),
        "body": body_of(opened, "create"),
        "labels": [{"name": issues.KIND_LABELS[d.kind][0]}],
    }
    later = {x.id: x for x in analyse.analyse(data(), now=analyse.when("2026-06-02T00:00:00Z"))}
    gh = FakeGh([issue])
    sync([later["dependabot-alert-2"]], "owner/site", "owner/site", ALL, gh, today=DAY)
    assert not gh.did("edit")


def test_history_starts_on_the_first_news_for_an_older_issue():
    d = {x.id: x for x in decisions()}["dependabot-alert-2"]
    old = issue_for(d, 1)
    d.triggers.pop()
    gh = FakeGh([old])
    sync([d], "owner/site", "owner/site", ALL, gh, today=DAY)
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
    sync(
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
    sync([d], "owner/site", "owner/site", ALL, gh)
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
    done = sync([d], "owner/site", "owner/site", ALL, gh)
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


def test_p0_known_active_revoked_secret_remains_open_on_unknown_validity():
    d = data()
    a = d["secret_scanning_alerts"][0]
    a.update(resolution="revoked", validity="active")
    prior = next(x for x in analyse.analyse(d) if x.id == "secret-scanning-30")
    a["validity"] = "unknown"
    gh = FakeGh([issue_for(prior, 1)])
    done = sync(analyse.analyse(d), "owner/site", "owner/site", ALL, gh, snapshot=d)
    assert not gh.did("close")
    assert prior.id in done["updated"]


def test_p0_empty_success_and_filter_do_not_resolve_reviews():
    d = data()
    prior = next(x for x in analyse.analyse(d) if x.id == "dependabot-package-npm-tar")
    gh = FakeGh([issue_for(prior, 1)])
    d["dependabot_alerts"] = []
    done = sync([], "owner/site", "owner/site", ALL, gh, snapshot=d)
    assert done["unresolved"] == [prior.id]
    assert not gh.did("close")


def test_p0_manual_lookalike_and_modified_managed_body_are_ambiguous():
    d = next(x for x in decisions() if x.id == "dependabot-package-npm-tar")
    manual = issue_for(d, 1)
    manual["user"] = {"id": 9876}
    modified = issue_for(d, 2)
    modified["body"] += "\nHuman notes"
    gh = FakeGh([manual, modified])
    done = sync([d], "owner/site", "owner/site", ALL, gh)
    assert done["ambiguous"] == ["1", "2"]
    assert not gh.did("edit") + gh.did("close") + gh.did("create")


def test_p0_older_observation_cannot_modify_newer_issue():
    d = next(x for x in decisions() if x.id == "dependabot-alert-2")
    issue = issue_for(d, 1)
    issue["updated_at"] = "2026-06-02T00:00:00Z"
    d.reason = "Changed reason"
    gh = FakeGh([issue])
    done = sync([d], "owner/site", "owner/site", ALL, gh)
    assert done["deferred"] == [d.id]
    assert not gh.did("edit")


def test_p0_write_budget_defers_remaining_findings(monkeypatch):
    monkeypatch.setattr(issues, "MAX_WRITES", 6)
    gh = FakeGh()
    done = sync(decisions(), "owner/site", "owner/site", ALL, gh)
    assert len(done["opened"]) == 1
    assert len(done["deferred"]) == 4


def test_closes_the_issue_of_a_retired_decision_and_says_why():
    d = next(x for x in decisions() if x.id == "dependabot-pr-10")
    gh = FakeGh([issue_for(d, 7)])
    d.triggers.clear()
    d.retired = "carol says the dependency was removed: Rewritten, ask @someone."
    done = sync([d], "owner/site", "owner/site", {"dependabot_prs"}, gh)
    assert done["closed"] == ["dependabot-pr-10"]
    args = gh.did("close")[-1]
    comment = args[args.index("--comment") + 1]
    assert "carol says the dependency was removed" in comment
    assert "@someone" not in comment
