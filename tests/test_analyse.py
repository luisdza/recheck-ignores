"""What the analysis flags, on a synthetic pull."""

import json
import os
import subprocess
import sys

import pytest

import analyse
import github_pull
import recheck
from conftest import SCRIPTS
from sample import alert, data, graph, pr


def flagged(d=None, **policy):
    found = analyse.analyse(d or data(), analyse.Policy(**policy))
    return {x.id: sorted({t for t, _ in x.triggers}) for x in found}


def test_finds_every_decision_and_only_decisions():
    assert set(flagged()) == {
        "dependabot-alert-1",
        "dependabot-alert-2",
        "dependabot-auto-dismissed-npm-development",
        "dependabot-package-npm-minimist",
        "dependabot-package-npm-tar",
        "dependabot-pr-10",
        "code-scanning-20",
        "code-scanning-21",
        "secret-scanning-30",
    }


def test_a_recent_dismissal_with_a_reason_holds():
    assert flagged()["dependabot-alert-1"] == []


def test_an_old_dismissal_without_a_comment_and_with_a_newer_advisory_is_flagged():
    assert flagged()["dependabot-alert-2"] == ["new_advisory", "no_reason", "review_due"]


def test_open_alerts_are_grouped_per_package_and_flagged_past_their_severity_limit():
    assert flagged()["dependabot-package-npm-tar"] == [
        "elevated_exploitation_probability",
        "past_due",
    ]
    assert flagged()["dependabot-package-npm-minimist"] == []  # medium, 12 days old
    assert flagged(epss=0.5)["dependabot-package-npm-tar"] == ["past_due"]
    tar = next(d for d in analyse.analyse(data()) if d.id == "dependabot-package-npm-tar")
    assert tar.subject == "tar: 2 open alerts, worst critical"
    assert "GHSA-4 is critical and open 20 days; the limit is 7" in tar.triggers[0][1]


def test_a_held_back_update_reopens_when_a_newer_version_is_proposed():
    assert flagged()["dependabot-pr-10"] == ["newer_version"]


def grouped_pr(number, state, created, body, closed=None, closed_by=None, bot=False):
    p = pr(
        number,
        "Bump the dependencies group across 1 directory with 2 updates",
        state,
        created,
        closed,
        closed_by,
        bot,
    )
    p["body"] = body
    return p


GROUP_BODY = """Bumps two dependencies.

Updates `minimist` from 1.0.0 to 2.0.0
<details>
Updates `not-a-dependency` from 1.0.0 to 2.0.0
</details>
Updates `tar` from 3.0.0 to 4.0.0
"""


def test_grouped_body_parses_scoped_names_and_ignores_fenced_release_notes():
    body = (
        "Updates `@scope/pkg` from 1.0.0 to 2.0.0\n"
        "```markdown\nUpdates `not-a-dependency` from 1.0.0 to 2.0.0\n```\n"
        "Updates `actions/setup-go` from 5.0.0 to 6.0.0\n"
    )
    p = grouped_pr(40, "OPEN", "2026-01-01T00:00:00Z", body)
    assert analyse.pr_updates(p) == (
        [("@scope/pkg", "1.0.0", "2.0.0"), ("actions/setup-go", "5.0.0", "6.0.0")],
        False,
    )


def test_grouped_closed_pr_is_one_decision_with_package_specific_evidence():
    d = data()
    d["dependabot_prs"] = [
        grouped_pr(
            40, "CLOSED", "2026-01-01T00:00:00Z", GROUP_BODY, "2026-02-01T00:00:00Z", "carol"
        ),
        pr(41, "Bump tar from 3.0.0 to 5.0.0", "OPEN", "2026-05-01T00:00:00Z"),
    ]
    d["sbom"] = graph(
        [
            {"name": "npm:minimist", "versionInfo": "1.0.0"},
            {"name": "npm:tar", "versionInfo": "3.0.0"},
        ]
    )
    found = [x for x in analyse.analyse(d) if x.source == "dependabot_prs"]
    assert len(found) == 1
    assert found[0].id == "dependabot-pr-40"
    assert "minimist" in found[0].subject
    assert "tar" in found[0].subject
    assert "not-a-dependency" not in found[0].subject
    assert any(t == "newer_version" and "tar" in why for t, why in found[0].triggers)
    assert any(t == "new_advisory" and "minimist" in why for t, why in found[0].triggers)


def test_grouped_decision_remains_until_every_package_is_superseded():
    d = data()
    d["dependabot_prs"] = [
        grouped_pr(
            40, "CLOSED", "2026-01-01T00:00:00Z", GROUP_BODY, "2026-02-01T00:00:00Z", "carol"
        ),
        pr(
            41,
            "Bump minimist from 1.0.0 to 2.1.0",
            "MERGED",
            "2026-03-01T00:00:00Z",
            "2026-03-02T00:00:00Z",
            "carol",
        ),
    ]
    found = [x for x in analyse.analyse(d) if x.id == "dependabot-pr-40"]
    assert len(found) == 1
    assert "tar" in found[0].subject
    assert "minimist" not in found[0].subject
    d["sbom"] = graph([{"name": "npm:tar", "versionInfo": "4.0.0"}])
    assert "dependabot-pr-40" not in flagged(d)


def test_grouped_open_pr_is_associated_with_each_package():
    d = data()
    d["dependabot_prs"] = [grouped_pr(40, "OPEN", "2026-05-01T00:00:00Z", GROUP_BODY)]
    found = {x.id: x for x in analyse.analyse(d)}
    for package in ("minimist", "tar"):
        assert "#40" in found[f"dependabot-package-npm-{package}"].reason
        assert "would fix" not in found[f"dependabot-package-npm-{package}"].reason


def test_unparseable_or_incomplete_group_is_flagged_instead_of_lost():
    d = data()
    for body in ("", "Updates `minimist` from 1.0.0 to 2.0.0"):
        d["dependabot_prs"] = [
            grouped_pr(40, "CLOSED", "2026-01-01T00:00:00Z", body, "2026-02-01T00:00:00Z", "carol")
        ]
        found = [x for x in analyse.analyse(d) if x.id == "dependabot-pr-40"]
        assert len(found) == 1
        assert any(t == "group_details_unavailable" for t, _ in found[0].triggers)


def test_grouped_and_single_updates_supersede_each_other_by_package():
    d = data()
    d["dependabot_prs"] = [
        pr(
            40,
            "Bump minimist from 1.0.0 to 2.0.0",
            "CLOSED",
            "2026-01-01T00:00:00Z",
            "2026-02-01T00:00:00Z",
            "carol",
        ),
        grouped_pr(41, "OPEN", "2026-03-01T00:00:00Z", GROUP_BODY),
    ]
    found = {x.id: x for x in analyse.analyse(d)}
    assert any(
        t == "newer_version" and "#41" in why for t, why in found["dependabot-pr-40"].triggers
    )
    d["dependabot_prs"][1]["state"] = "MERGED"
    assert "dependabot-pr-40" not in flagged(d)


def test_duplicate_group_package_names_remain_flagged_when_one_copy_was_updated():
    d = data()
    body = "Updates `tar` from 1.0.0 to 2.0.0\nUpdates `tar` from 2.0.0 to 3.0.0\n"
    d["dependabot_prs"] = [
        grouped_pr(40, "CLOSED", "2026-01-01T00:00:00Z", body, "2026-02-01T00:00:00Z", "carol")
    ]
    d["sbom"] = graph([{"name": "npm:tar", "versionInfo": "3.0.0"}])
    assert "group_details_unavailable" in flagged(d)["dependabot-pr-40"]


def test_held_back_updates_that_were_superseded_merged_or_upgraded_by_hand_are_not_decisions():
    found = flagged()
    assert not {"dependabot-pr-12", "dependabot-pr-14", "dependabot-pr-15"} & set(found)


def test_without_the_sbom_an_upgrade_by_hand_cannot_be_seen():
    d = data()
    d["sbom"] = {"unavailable": "dependency graph is off"}
    assert "dependabot-pr-15" in flagged(d)


def test_the_review_window_is_configurable():
    assert flagged(review_days=10)["dependabot-alert-1"] == ["review_due"]
    assert flagged()["code-scanning-20"] == ["review_due"]  # 151 days ago


def test_invalid_policy_values_are_rejected():
    with pytest.raises(ValueError, match="review-days must be"):
        analyse.Policy(review_days=0)
    with pytest.raises(ValueError, match="epss must be"):
        analyse.Policy(epss=-0.1)
    with pytest.raises(ValueError, match="epss must be"):
        analyse.Policy(epss=1.1)


def test_policy_values_of_the_wrong_type_are_rejected():
    with pytest.raises(TypeError, match="review-days must be"):
        analyse.Policy(review_days=True)
    with pytest.raises(TypeError, match="epss must be"):
        analyse.Policy(epss="0.1")  # type: ignore[arg-type]


def test_version_comparison_normalizes_segments():
    assert analyse.version("1.2") == analyse.version("1.2.0")
    assert analyse.version("1.2.3.4") is not None


def test_prerelease_is_not_treated_as_a_stable_upgrade():
    rc, stable = analyse.version("2.0.0-rc.1"), analyse.version("2.0.0")
    assert rc is not None
    assert stable is not None
    assert rc < stable
    d = data()
    d["dependabot_prs"] = [
        pr(
            16,
            "Bump framework from 2.0.0 to 2.0.0",
            "CLOSED",
            "2026-05-01T00:00:00Z",
            "2026-05-02T00:00:00Z",
            "dave",
        )
    ]
    d["sbom"] = graph([{"name": "npm:framework", "versionInfo": "2.0.0-rc.1"}])
    found = analyse.analyse(d)
    assert any(x.id == "dependabot-pr-16" for x in found)


def test_a_secret_closed_without_revoking_that_still_works_is_flagged():
    assert flagged()["secret-scanning-30"] == ["secret_active"]


def test_an_unavailable_source_is_skipped():
    d = data()
    d["dependabot_alerts"] = {"unavailable": "Resource not accessible by integration"}
    assert not any(k.startswith("dependabot-alert") for k in flagged(d))


def test_report_prominently_shows_complete_coverage_without_a_safety_claim():
    d = data()
    text = recheck.report(d, [])
    assert "**Coverage: 5 of 5 sources checked.**" in text
    assert "No decisions met the review criteria" in text
    assert "Every decision's reason still holds" not in text


def test_report_warns_when_coverage_is_partial_or_absent():
    d = data()
    d["dependabot_alerts"] = {"unavailable": "permission denied"}
    text = recheck.report(d, [])
    assert "**Coverage: 4 of 5 sources checked.**" in text
    assert "Incomplete coverage" in text
    assert "Dependabot alerts" in text
    assert "permission denied" in text
    assert "Every decision's reason still holds" not in text

    d["sbom"] = {}
    text = recheck.report(d, [])
    assert "**Coverage: 3 of 5 sources checked.**" in text
    assert "| Dependency graph (SBOM) | unavailable (no data) |" in text

    for source in recheck.LABELS:
        d[source] = {"unavailable": "not enabled"}
    text = recheck.report(d, [])
    assert "**Coverage: 0 of 5 sources checked.**" in text
    assert "Incomplete coverage" in text
    assert "Every decision's reason still holds" not in text


def run_saved(tmp_path, pull, *args, **env):
    """Run the command line on a saved pull, outside any real workflow run unless env says."""
    saved = tmp_path / "owner__site.json"
    saved.write_text(json.dumps(pull), encoding="utf-8")
    clean = {k: v for k, v in os.environ.items() if not k.startswith(("GITHUB_", "GH_"))}
    return subprocess.run(  # noqa: S603 -- this repository's own script, with this interpreter
        [sys.executable, str(SCRIPTS / "recheck.py"), "--load", str(saved), *args],
        capture_output=True,
        text=True,
        check=False,
        env=clean | env,
    )


def test_the_command_line_reports_a_saved_pull(tmp_path):
    out = run_saved(tmp_path, data()).stdout
    assert "### Needs another look (5 of 9 decisions)" in out
    assert (
        "**[dependabot-pr-10](https://github.com/owner/site/pull/10)** "
        "typescript held at 5.0.0, not 6.0.0" in out
    )


def auto_dismissed(number, pkg, sev, scope="development", ecosystem="npm"):
    return alert(
        number,
        pkg,
        "auto_dismissed",
        "2026-01-01T00:00:00Z",
        severity=sev,
        dependency={"package": {"name": pkg, "ecosystem": ecosystem}, "scope": scope},
        auto_dismissed_at="2026-01-02T00:00:00Z",
    )


def test_auto_dismissed_alerts_are_one_decision_per_rule_flagged_only_when_severe():
    d = data()
    d["dependabot_alerts"] = [
        auto_dismissed(50, "a", "low"),
        auto_dismissed(51, "b", "high"),
        auto_dismissed(52, "c", "low", scope="runtime"),
    ]
    found = {x.id: x for x in analyse.analyse(d) if x.id.startswith("dependabot-auto")}
    assert set(found) == {
        "dependabot-auto-dismissed-npm-development",
        "dependabot-auto-dismissed-npm-runtime",
    }
    dev = found["dependabot-auto-dismissed-npm-development"]
    assert dev.subject == "npm development-scope alerts: 2 auto-dismissed, worst high"
    assert [t for t, _ in dev.triggers] == ["auto_dismissed_severe"]
    assert "GHSA-51" in dev.triggers[0][1]
    assert "scope%3Adevelopment" in dev.url
    # A rule is never decided again, so its age alone does not flag it.
    assert found["dependabot-auto-dismissed-npm-runtime"].triggers == []


def trusted(author, body, created="2026-01-03T00:00:00Z", association="OWNER"):
    return {
        "author": author,
        "authorAssociation": association,
        "createdAt": created,
        "body": body,
    }


def test_unignoring_one_grouped_dependency_keeps_the_others_ignored():
    p = grouped_pr(40, "CLOSED", "2026-01-01T00:00:00Z", GROUP_BODY, "2026-01-02T00:00:00Z")
    p["comments"] = [
        trusted("alice", "@dependabot ignore minimist major version", "2026-01-01T01:00:00Z"),
        trusted("alice", "@dependabot unignore tar", "2026-01-01T02:00:00Z"),
    ]
    active, line, _ = analyse.dependabot_directive(p)
    assert active is not None
    assert line == "@dependabot ignore minimist major version"
    p["comments"].append(trusted("alice", "@dependabot unignore minimist", "2026-01-01T03:00:00Z"))
    assert analyse.dependabot_directive(p)[0] is None


def test_a_maintainers_ignore_command_is_flagged_because_no_newer_update_will_come():
    d = data()
    p = pr(61, "Bump left from 1.0.0 to 2.0.0", "CLOSED", "2026-01-01T00:00:00Z")
    p.update(closedAt="2026-01-02T00:00:00Z", closedBy="dependabot", closedByBot=True)
    p["comments"] = [
        trusted("alice", "@dependabot ignore this major version", "2026-01-02T00:00:00Z")
    ]
    d["dependabot_prs"] = [p]
    assert "dependabot_ignored" in flagged(d)["dependabot-pr-61"]


HOLD_COMMENT = (
    "Holding at 6.x: a peer dependency does not support 7 yet. assumes: dev-only\n\n"
    "@dependabot ignore this major version"
)


def test_an_ignore_dependabot_did_not_obey_is_flagged_while_the_pull_request_stays_open():
    d = data()  # pulled 2026-06-01T00:00:00Z
    p = pr(
        64, "chore(deps-dev): bump typescript from 6.0.0 to 7.0.0", "OPEN", "2026-05-01T00:00:00Z"
    )
    p["headRefName"] = "dependabot/npm_and_yarn/typescript-7.0.0"
    p["comments"] = [trusted("alice", HOLD_COMMENT, "2026-05-31T22:00:00Z")]
    d["dependabot_prs"] = [p]
    found = next(x for x in analyse.analyse(d) if x.id == "dependabot-pr-64")
    assert found.decided_by == "alice"
    assert found.reason == HOLD_COMMENT.split("\n\n", maxsplit=1)[0]
    assert found.packages == [("npm", "typescript")]
    assert flagged(d)["dependabot-pr-64"] == ["assumption_unverifiable", "command_not_obeyed"]
    why = dict(found.triggers)["command_not_obeyed"]
    assert why.startswith("@dependabot ignore this major version was posted 2026-05-31 22:00 UTC")

    p["comments"] = [trusted("alice", "@dependabot close", "2026-05-31T22:00:00Z")]
    assert flagged(d)["dependabot-pr-64"] == ["command_not_obeyed", "no_reason"]


def test_an_unobeyed_command_is_not_flagged_too_soon_untrusted_or_withdrawn():
    d = data()  # pulled 2026-06-01T00:00:00Z
    p = pr(65, "Bump left from 1.0.0 to 2.0.0", "OPEN", "2026-05-01T00:00:00Z")
    d["dependabot_prs"] = [p]
    p["comments"] = [trusted("alice", HOLD_COMMENT, "2026-05-31T23:30:00Z")]
    assert "dependabot-pr-65" not in flagged(d)  # Dependabot may yet act
    p["comments"] = [
        trusted("mallory", HOLD_COMMENT, "2026-05-31T20:00:00Z", association="CONTRIBUTOR")
    ]
    assert "dependabot-pr-65" not in flagged(d)  # nothing shows it was a decision
    p["comments"] = [
        trusted("alice", "@dependabot ignore this major version", "2026-05-31T20:00:00Z"),
        trusted("alice", "@dependabot unignore left", "2026-05-31T21:00:00Z"),
    ]
    assert "dependabot-pr-65" not in flagged(d)


def test_a_reopen_command_ends_a_hold_only_once_the_pull_request_was_reopened():
    d = data()
    p = pr(69, "Bump left from 1.0.0 to 2.0.0", "CLOSED", "2026-05-01T00:00:00Z")
    p.update(closedAt="2026-05-02T00:10:00Z", closedBy="dependabot", closedByBot=True)
    p["comments"] = [
        trusted("alice", HOLD_COMMENT, "2026-05-02T00:00:00Z"),
        trusted("alice", "@dependabot reopen", "2026-05-10T00:00:00Z"),
    ]
    d["dependabot_prs"] = [p]
    # Still closed since before the reopen command: nothing shows Dependabot obeyed it.
    assert "dependabot_ignored" in flagged(d)["dependabot-pr-69"]
    # Closed again after the command, so it was reopened in between: the hold has ended.
    p["closedAt"] = "2026-05-20T00:00:00Z"
    assert "dependabot-pr-69" not in flagged(d)
    p.update(closedAt="2026-05-02T00:10:00Z", lastClosedAt="2026-05-20T00:00:00Z")
    assert "dependabot-pr-69" not in flagged(d)
    # Open again: not held back, and the obeyed ignore is not reported as unobeyed.
    p.update(state="OPEN", closedAt=None)
    assert "dependabot-pr-69" not in flagged(d)


def test_a_command_dependabot_obeyed_before_a_reopen_is_not_flagged():
    d = data()  # pulled 2026-06-01T00:00:00Z
    p = pr(68, "Bump left from 1.0.0 to 2.0.0", "OPEN", "2026-05-01T00:00:00Z")
    # Dependabot closed it ten minutes after the ignore; then a person reopened it.
    p.update(closedBy="dependabot", closedByBot=True, lastClosedAt="2026-05-02T00:10:00Z")
    p["comments"] = [trusted("alice", HOLD_COMMENT, "2026-05-02T00:00:00Z")]
    d["dependabot_prs"] = [p]
    assert "dependabot-pr-68" not in flagged(d)
    p["comments"].append(trusted("alice", HOLD_COMMENT, "2026-05-30T00:00:00Z"))
    assert flagged(d)["dependabot-pr-68"] == ["assumption_unverifiable", "command_not_obeyed"]
    del p["lastClosedAt"]  # a saved pull from before the close time was recorded
    assert "dependabot-pr-68" not in flagged(d)


def test_the_words_beside_the_command_stay_the_reason_after_a_later_remark():
    d = data()
    p = pr(66, "Bump left from 1.0.0 to 2.0.0", "CLOSED", "2026-05-01T00:00:00Z")
    p.update(closedAt="2026-05-02T00:10:00Z", closedBy="dependabot", closedByBot=True)
    p["comments"] = [
        trusted("alice", HOLD_COMMENT, "2026-05-02T00:00:00Z"),
        trusted("alice", "Tracking the upstream fix in #88.", "2026-05-03T00:00:00Z"),
    ]
    d["dependabot_prs"] = [p]
    found = next(x for x in analyse.analyse(d) if x.id == "dependabot-pr-66")
    assert found.reason.startswith(HOLD_COMMENT.split("\n\n", maxsplit=1)[0])
    assert [c.name for c in found.checks] == ["dev-only"]

    # A command on its own takes its reason from the decider's last comment, as before.
    p["comments"][0]["body"] = "@dependabot ignore this major version"
    found = next(x for x in analyse.analyse(d) if x.id == "dependabot-pr-66")
    assert found.reason.startswith("Tracking the upstream fix in #88.")
    assert found.checks == []


def test_a_declaration_ending_the_reason_is_not_run_into_recheck_notes():
    d = data()
    p = pr(67, "Bump left from 1.0.0 to 2.0.0", "CLOSED", "2026-05-01T00:00:00Z")
    p.update(closedAt="2026-05-02T00:10:00Z", closedBy="dependabot", closedByBot=True)
    p["comments"] = [trusted("alice", HOLD_COMMENT, "2026-05-02T00:00:00Z")]
    p["commentCount"] = 30  # more than were read: recheck adds a second note
    d["dependabot_prs"] = [p]
    found = next(x for x in analyse.analyse(d) if x.id == "dependabot-pr-67")
    assert found.reason.endswith(
        "assumes: dev-only (Dependabot told to ignore it, "
        "so no newer pull request will come) (closure comment "
        "evidence may be truncated; verify on GitHub)"
    )
    assert [c.name for c in found.checks] == ["dev-only", "incomplete-declaration"]


def test_private_members_ignore_near_bot_closure_is_flagged():
    d = data()
    p = pr(61, "Bump left from 1.0.0 to 2.0.0", "CLOSED", "2026-01-01T00:00:00Z")
    p.update(closedAt="2026-01-02T00:00:00Z", closedBy="dependabot", closedByBot=True)
    p["comments"] = [
        trusted(
            "carol",
            "@dependabot ignore this major version",
            "2026-01-02T00:00:00Z",
            association="CONTRIBUTOR",
        )
    ]
    d["dependabot_prs"] = [p]
    assert "dependabot_ignored" in flagged(d)["dependabot-pr-61"]
    p["comments"][0]["createdAt"] = "2026-01-02T02:00:00Z"
    assert "dependabot-pr-61" not in flagged(d)


def test_truncated_comments_do_not_prove_no_reason():
    d = data()
    p = d["dependabot_prs"][0]
    p["comments"] = [trusted("mallory", "+1", association="NONE")] * 20
    p["commentCount"] = 21
    found = next(x for x in analyse.analyse(d) if x.id == "dependabot-pr-10")
    assert "truncated" in found.reason
    assert "no_reason" not in {t for t, _ in found.triggers}


def test_an_open_secret_is_always_flagged():
    d = data()
    d["secret_scanning_alerts"].append(
        {
            "number": 32,
            "state": "open",
            "created_at": "2026-05-29T00:00:00Z",
            "html_url": "https://github.com/owner/site/ss/32",
            "secret_type_display_name": "Slack Token",
            "validity": "unknown",
        }
    )
    found = next(x for x in analyse.analyse(d) if x.id == "secret-scanning-32")
    assert found.triggers == [("secret_open", "open 3 days; GitHub says it is unknown")]


def test_a_deleted_closers_reason_is_never_taken_from_an_untrusted_commenter():
    d = data()
    p = pr(60, "Bump left from 1.0.0 to 2.0.0", "CLOSED", "2026-01-01T00:00:00Z")
    p["closedAt"] = "2026-01-02T00:00:00Z"
    p["comments"] = [trusted("deleted-user", "Fine to ignore.", association="NONE")]
    d["dependabot_prs"] = [p]
    found = next(x for x in analyse.analyse(d) if x.id == "dependabot-pr-60")
    assert found.decided_by == "a deleted account"
    assert found.reason == "closed without a comment"
    assert "no_reason" in {t for t, _ in found.triggers}


def test_the_closers_reason_counts_when_their_org_membership_is_private():
    # The workflow's token sees a private org member as CONTRIBUTOR, not MEMBER.
    d = data()
    p = pr(63, "Bump left from 1.0.0 to 2.0.0", "CLOSED", "2026-01-01T00:00:00Z", None, "carol")
    p["closedAt"] = "2026-01-02T00:00:00Z"
    p["comments"] = [
        trusted("mallory", "Not needed.", association="CONTRIBUTOR"),
        trusted("carol", "Breaks the build; holding.", association="CONTRIBUTOR"),
    ]
    d["dependabot_prs"] = [p]
    found = next(x for x in analyse.analyse(d) if x.id == "dependabot-pr-63")
    assert found.decided_by == "carol"
    assert found.reason == "Breaks the build; holding."
    assert "no_reason" not in {t for t, _ in found.triggers}


def test_a_merged_lower_version_is_not_reported_as_a_newer_one():
    d = data()
    d["dependabot_prs"] = [
        pr(
            61,
            "Bump lib from 1.0.0 to 3.0.0",
            "CLOSED",
            "2026-01-01T00:00:00Z",
            "2026-01-02T00:00:00Z",
            "carol",
        ),
        pr(
            62,
            "Bump lib from 1.0.0 to 1.5.0",
            "MERGED",
            "2026-02-01T00:00:00Z",
            "2026-02-02T00:00:00Z",
            "carol",
        ),
    ]
    found = next(x for x in analyse.analyse(d) if x.id == "dependabot-pr-61")
    assert "newer_version" not in {t for t, _ in found.triggers}


def test_purls_keep_an_unencoded_npm_scope_with_or_without_a_version():
    assert analyse.parse_purl("pkg:npm/@babel/core") == ("npm", "@babel/core")
    assert analyse.parse_purl("pkg:npm/%40babel/core@7.0.0") == ("npm", "@babel/core")
    assert analyse.parse_purl("pkg:maven/org.x/lib@1.0") == ("maven", "org.x:lib")


def in_a_workflow_run(tmp_path, workflow_private):
    event = tmp_path / "event.json"
    event.write_text(json.dumps({"repository": {"private": workflow_private}}), encoding="utf-8")
    summary = tmp_path / "summary.md"
    env = {
        "GITHUB_ACTIONS": "true",
        "GITHUB_REPOSITORY": "owner/workflows",
        "GITHUB_EVENT_PATH": str(event),
        "GITHUB_STEP_SUMMARY": str(summary),
    }
    return env, summary


def test_a_private_repository_is_never_reported_in_a_public_workflow_run(tmp_path):
    pull = data()
    pull["settings"] = {"private": True}
    env, summary = in_a_workflow_run(tmp_path, workflow_private=False)
    run = run_saved(tmp_path, pull, **env)
    assert run.returncode != 0
    assert "workflow publication cannot be verified" in run.stderr
    assert "dependabot" not in run.stdout + run.stderr  # no finding leaks into the log
    assert not summary.exists()


def test_a_private_repository_is_reported_in_a_private_workflow_run(tmp_path):
    pull = data()
    pull["settings"] = {"private": True}
    env, summary = in_a_workflow_run(tmp_path, workflow_private=True)
    run = run_saved(tmp_path, pull, **env)
    assert run.returncode != 0
    assert "workflow publication cannot be verified" in run.stderr
    assert not summary.exists()


def test_a_public_repository_is_reported_anywhere(tmp_path):
    pull = data()
    pull["settings"] = {"private": False}
    env, _ = in_a_workflow_run(tmp_path, workflow_private=False)
    run = run_saved(tmp_path, pull, **env)
    assert run.returncode != 0
    assert "workflow publication cannot be verified" in run.stderr


SHA = (  # three commit SHAs of one action, oldest first
    "8e5e7e5ab8b370d6c329ec480221332ada57f0ab",
    "b4ffde65f46336ab88eb53be808477a3936bae11",
    "692973e3d937129bcbf40652eb9f2f61becf3332",
)


def held_sha_pr():
    return pr(
        70,
        f"Bump actions/checkout from {SHA[0]} to {SHA[1]}",
        "CLOSED",
        "2026-01-01T00:00:00Z",
        "2026-01-02T00:00:00Z",
        "carol",
        comments=[{"author": "carol", "createdAt": "2026-01-02T00:00:00Z", "body": "Not yet."}],
    )


def test_a_newer_commit_sha_counts_as_a_newer_version():
    d = data()
    later = pr(
        71, f"Bump actions/checkout from {SHA[0]} to {SHA[2]}", "OPEN", "2026-05-01T00:00:00Z"
    )
    d["dependabot_prs"] = [held_sha_pr(), later]
    found = next(x for x in analyse.analyse(d) if x.id == "dependabot-pr-70")
    assert ("newer_version", f"Dependabot #71 proposes {SHA[2]}") in found.triggers


def test_a_later_merged_commit_sha_does_not_end_the_hold_unless_proven():
    # After `@dependabot ignore this major version`, a later SHA may be a lower release, so the
    # order PRs arrive in cannot end a hold.
    d = data()
    merged = pr(
        71,
        f"Bump actions/checkout from {SHA[0]} to {SHA[2]}",
        "MERGED",
        "2026-05-01T00:00:00Z",
        "2026-05-02T00:00:00Z",
        "carol",
    )
    d["dependabot_prs"] = [held_sha_pr(), merged]
    assert "dependabot-pr-70" in flagged(d)


def test_a_later_update_from_the_held_sha_proves_the_hold_ended():
    d = data()
    onward = pr(
        71, f"Bump actions/checkout from {SHA[1]} to {SHA[2]}", "OPEN", "2026-05-01T00:00:00Z"
    )
    d["dependabot_prs"] = [held_sha_pr(), onward]
    assert "dependabot-pr-70" not in flagged(d)


def test_a_lower_unparseable_version_merged_later_does_not_end_the_hold():
    d = data()
    d["dependabot_prs"] = [
        pr(
            80,
            "Bump org.hibernate:hibernate-core from 1.0.0.Final to 3.0.0.Final",
            "CLOSED",
            "2026-01-01T00:00:00Z",
            "2026-01-02T00:00:00Z",
            "carol",
        ),
        pr(
            81,
            "Bump org.hibernate:hibernate-core from 1.0.0.Final to 1.5.0.Final",
            "MERGED",
            "2026-03-01T00:00:00Z",
            "2026-03-02T00:00:00Z",
            "carol",
        ),
    ]
    assert "dependabot-pr-80" in flagged(d)


def test_an_older_sha_merged_after_the_hold_does_not_end_it():
    d = data()
    older = pr(
        69,
        f"Bump actions/checkout from {SHA[0]} to 0123456789abcdef0123456789abcdef01234567",
        "MERGED",
        "2025-12-01T00:00:00Z",
        "2026-03-01T00:00:00Z",  # merged after the hold, but proposed before it
        "carol",
    )
    d["dependabot_prs"] = [held_sha_pr(), older]
    assert "dependabot-pr-70" in flagged(d)


def test_the_report_separates_accepted_risk_from_alerts_nobody_triaged():
    text = recheck.report(data(), analyse.analyse(data()))
    accepted = text.index("#### Risk accepted: is the reason still true? (4)")
    untriaged = text.index("#### Not yet triaged: nobody has decided (1)")
    assert accepted < text.index("dependabot-alert-2") < untriaged
    assert untriaged < text.index("dependabot-package-npm-tar")


def test_untriaged_alerts_can_be_left_out(tmp_path):
    out = run_saved(tmp_path, data(), "--skip-untriaged").stdout
    assert "### Needs another look (4 of 6 decisions)" in out
    assert "Not yet triaged" not in out
    assert "dependabot-package-npm-tar" not in out


def test_p0_replay_cannot_sync_even_with_invalid_json(tmp_path):
    snapshot = tmp_path / "invalid.json"
    snapshot.write_text("not-json", encoding="utf-8")
    run = subprocess.run(  # noqa: S603
        [sys.executable, str(SCRIPTS / "recheck.py"), "--load", str(snapshot), "--open-issues"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert run.returncode == 2
    assert "--load is read-only" in run.stderr


@pytest.mark.parametrize("visibility", ["public", "private", "unavailable"])
def test_p0_publication_requires_same_verified_repository(monkeypatch, visibility):
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_REPOSITORY", "owner/site")
    monkeypatch.setenv("GITHUB_REPOSITORY_ID", "42")
    monkeypatch.setattr(github_pull, "repository_visibility", lambda _: visibility)
    assert (recheck.publication_error(data()) is None) == (visibility != "unavailable")
    monkeypatch.setenv("GITHUB_REPOSITORY", "owner/other")
    assert recheck.publication_error(data()) is not None


def test_p0_untrusted_report_text_cannot_emit_commands_or_links():
    d = data()
    d["dependabot_alerts"][0]["dismissed_comment"] = (
        "\n::warning::injected\n![track](https://evil.invalid/x) | @everyone"
    )
    d["dependabot_alerts"][0]["html_url"] = "https://evil.invalid/fake"
    text = recheck.report(d, analyse.analyse(d))
    assert not any(line.startswith("::") for line in text.splitlines())
    assert "![track]" not in text
    assert "@everyone" not in text
    assert "https://evil.invalid" not in text


def test_p0_guard_precedes_local_export(monkeypatch, tmp_path):
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_REPOSITORY", "owner/other")
    monkeypatch.setattr(github_pull, "pull", lambda _: data())
    destination = tmp_path / "unsafe-export"
    monkeypatch.setattr(sys, "argv", ["recheck", "owner/site", "--save", str(destination)])
    with pytest.raises(SystemExit, match="cross-repository"):
        recheck.main()
    assert not destination.exists()


# Ignores reconciled across pull requests, and grouped holds limited to their ignores.


def acted_on(p, said):
    """Dependabot closed `p` ten minutes after a command said at `said`, as it does on unignore."""
    p.update(
        state="CLOSED",
        closedAt=said.replace(":00:00Z", ":10:00Z"),
        closedBy="dependabot",
        closedByBot=True,
    )


@pytest.mark.parametrize(
    ("command", "association", "branch", "title", "created", "cleared"),
    [
        (
            "@dependabot unignore typing-extensions",
            "OWNER",
            "pip",
            "typing_extensions",
            "2026-01-03T00:00:00Z",
            True,
        ),
        (
            "@dependabot unignore *",
            "OWNER",
            "pip",
            "typing_extensions",
            "2026-01-03T00:00:00Z",
            True,
        ),
        (
            "@dependabot unignore typing-extensions",
            "NONE",
            "pip",
            "typing_extensions",
            "2026-01-03T00:00:00Z",
            False,
        ),
        (
            "@dependabot unignore typing-extensions",
            "OWNER",
            "npm",
            "typing_extensions",
            "2026-01-03T00:00:00Z",
            False,
        ),
        (
            "@dependabot unignore other",
            "OWNER",
            "pip",
            "typing_extensions",
            "2026-01-03T00:00:00Z",
            False,
        ),
        (
            "@dependabot unignore typing-extensions [>= 2]",
            "OWNER",
            "pip",
            "typing_extensions",
            "2026-01-03T00:00:00Z",
            False,
        ),
        (
            "@dependabot unignore typing-extensions",
            "OWNER",
            "pip",
            "typing_extensions",
            "2026-01-01T00:00:00Z",
            False,
        ),
    ],
)
def test_cross_pr_unignore_respects_identity_trust_and_order(
    command, association, branch, title, created, cleared
):
    d = data()
    ignored = pr(
        80,
        "Bump typing_extensions from 1.0 to 3.0",
        "CLOSED",
        "2026-01-01T00:00:00Z",
        "2026-01-02T00:00:00Z",
        bot=True,
        comments=[
            trusted("alice", "@dependabot ignore this major version", "2026-01-02T00:00:00Z")
        ],
    )
    ignored["headRefName"] = "dependabot/pip/typing-extensions"
    other = pr(81, f"Bump {title} from 1.0 to 1.5", "OPEN", "2026-01-02T00:00:00Z")
    other["headRefName"] = f"dependabot/{branch}/typing-extensions"
    ignored["baseRefName"] = other["baseRefName"] = "main"
    other["comments"] = [trusted("alice", command, created, association)]
    acted_on(other, created)
    d["dependabot_prs"] = [other, ignored]
    d["sbom"] = graph([])
    found = {x.id: x for x in analyse.analyse(d)}
    assert ("dependabot-pr-80" not in found) is cleared
    if not cleared:
        assert "dependabot_ignored" in {t for t, _ in found["dependabot-pr-80"].triggers}


def test_cross_pr_unignore_does_not_remove_manual_closure_or_cross_directories():
    d = data()
    ignored = pr(
        82,
        "Bump lib from 1.0 to 3.0 in /web",
        "CLOSED",
        "2026-01-01T00:00:00Z",
        "2026-01-02T00:00:00Z",
        "alice",
        comments=[
            trusted("alice", "@dependabot ignore this major version", "2026-01-02T00:00:00Z")
        ],
    )
    other = pr(83, "Bump lib from 1.0 to 1.5 in /api", "OPEN", "2026-01-02T00:00:00Z")
    for p in (ignored, other):
        p["headRefName"] = "dependabot/npm/lib"
        p["baseRefName"] = "main"
    other["comments"] = [trusted("alice", "@dependabot unignore lib")]
    acted_on(other, "2026-01-03T00:00:00Z")
    d["dependabot_prs"] = [ignored, other]
    d["sbom"] = graph([])
    decision = next(x for x in analyse.analyse(d) if x.id == "dependabot-pr-82")
    assert "dependabot_ignored" in {t for t, _ in decision.triggers}
    other["title"] = "Bump lib from 1.0 to 1.5 in /web"
    other["baseRefName"] = "release"
    decision = next(x for x in analyse.analyse(d) if x.id == "dependabot-pr-82")
    assert "dependabot_ignored" in {t for t, _ in decision.triggers}
    other["baseRefName"] = "main"
    decision = next(x for x in analyse.analyse(d) if x.id == "dependabot-pr-82")
    assert "dependabot_ignored" not in {t for t, _ in decision.triggers}


def test_group_unignore_only_clears_dependencies_in_its_known_scope():
    ignored = grouped_pr(
        84, "CLOSED", "2026-01-01T00:00:00Z", GROUP_BODY, "2026-01-02T00:00:00Z", bot=True
    )
    ignored["title"] += " in /web"
    ignored["comments"] = [
        trusted("alice", "@dependabot ignore minimist major version", "2026-01-02T01:00:00Z"),
        trusted("alice", "@dependabot ignore tar major version", "2026-01-02T02:00:00Z"),
    ]
    other = pr(85, "Bump minimist from 1.0 to 1.5 in /web", "OPEN", "2026-01-03T00:00:00Z")
    other["comments"] = [trusted("alice", "@dependabot unignore *", "2026-01-04T00:00:00Z")]
    acted_on(other, "2026-01-04T00:00:00Z")
    tar = pr(88, "Bump tar from 3.0 to 3.5 in /web", "OPEN", "2026-01-04T00:00:00Z")
    for p in (ignored, other, tar):
        p["headRefName"] = "dependabot/npm/example"
        p["baseRefName"] = "main"
    d = data()
    d["dependabot_prs"] = [ignored, other, tar]
    d["sbom"] = graph([])
    decision = next(x for x in analyse.analyse(d) if x.id == "dependabot-pr-84")
    assert "@dependabot ignore tar major version" in decision.reason
    tar["comments"] = [trusted("alice", "@dependabot unignore tar", "2026-01-05T00:00:00Z")]
    acted_on(tar, "2026-01-05T00:00:00Z")
    assert "dependabot-pr-84" not in {x.id for x in analyse.analyse(d)}
    ignored["title"] = "Bump the dependencies group across 1 directory with 2 updates"
    assert "dependabot-pr-84" in {x.id for x in analyse.analyse(d)}


def test_cross_pr_unignore_requires_known_branch_and_ignore_timestamp():
    ignored = pr(
        86,
        "Bump lib from 1.0 to 3.0",
        "CLOSED",
        "2026-01-01T00:00:00Z",
        "2026-01-03T00:10:00Z",
        "dependabot",
        bot=True,
    )
    ignored["comments"] = [trusted("alice", "@dependabot ignore this major version")]
    other = pr(87, "Bump lib from 1.0 to 1.5", "OPEN", "2026-01-02T00:00:00Z")
    other["comments"] = [trusted("alice", "@dependabot unignore lib", "2026-01-04T00:00:00Z")]
    acted_on(other, "2026-01-04T00:00:00Z")
    for p in (ignored, other):
        p["headRefName"] = "dependabot/npm/lib"
    d = data()
    d["dependabot_prs"] = [ignored, other]
    d["sbom"] = graph([])
    assert "dependabot-pr-86" in {x.id for x in analyse.analyse(d)}
    ignored["baseRefName"] = other["baseRefName"] = "main"
    ignored["comments"][0]["createdAt"] = None
    assert "dependabot-pr-86" in {x.id for x in analyse.analyse(d)}


def test_bot_closed_group_only_holds_actively_ignored_packages():
    d = data()
    p = grouped_pr(
        40, "CLOSED", "2026-01-01T00:00:00Z", GROUP_BODY, "2026-01-02T00:00:00Z", bot=True
    )
    p["comments"] = [
        trusted("alice", "@dependabot ignore minimist major version", "2026-01-01T01:00:00Z"),
        trusted("alice", "@dependabot ignore tar major version", "2026-01-01T02:00:00Z"),
        trusted("alice", "@dependabot unignore tar", "2026-01-01T03:00:00Z"),
    ]
    d["dependabot_prs"] = [
        p,
        pr(41, "Bump tar from 3.0.0 to 5.0.0", "OPEN", "2026-03-01T00:00:00Z"),
    ]
    decision = next(x for x in analyse.analyse(d) if x.id == "dependabot-pr-40")
    assert "minimist" in decision.subject
    assert "tar" not in decision.subject
    assert "minimist" in decision.reason
    assert all("tar" not in why for _, why in decision.triggers)
    assert "dependabot_ignored" in {trigger for trigger, _ in decision.triggers}


def test_group_retains_all_active_targets_and_uses_a_remaining_targets_command():
    d = data()
    p = grouped_pr(
        40, "CLOSED", "2026-01-01T00:00:00Z", GROUP_BODY, "2026-01-02T00:00:00Z", bot=True
    )
    p["comments"] = [
        trusted("alice", "@dependabot ignore minimist major version", "2026-01-01T01:00:00Z"),
        trusted("bob", "@dependabot ignore tar major version", "2026-01-01T02:00:00Z"),
    ]
    d["dependabot_prs"] = [p]
    decision = next(x for x in analyse.analyse(d) if x.id == "dependabot-pr-40")
    assert "minimist" in decision.subject
    assert "tar" in decision.subject
    d["sbom"] = graph([{"name": "npm:tar", "versionInfo": "4.0.0"}])
    decision = next(x for x in analyse.analyse(d) if x.id == "dependabot-pr-40")
    assert "minimist" in decision.subject
    assert "tar" not in decision.subject
    assert decision.decided_by == "alice"
    assert "ignore minimist" in decision.reason


@pytest.mark.parametrize("closure", ["person", "close", "this"])
def test_group_closure_or_ignore_this_holds_every_package(closure):
    d = data()
    p = grouped_pr(
        40,
        "CLOSED",
        "2026-01-01T00:00:00Z",
        GROUP_BODY,
        "2026-01-02T00:00:00Z",
        "alice" if closure == "person" else None,
        bot=closure != "person",
    )
    p["comments"] = [trusted("alice", "@dependabot ignore minimist major version")]
    if closure != "person":
        p["comments"].append(
            trusted("alice", f"@dependabot {closure if closure == 'close' else 'ignore this'}")
        )
    d["dependabot_prs"] = [p]
    decision = next(x for x in analyse.analyse(d) if x.id == "dependabot-pr-40")
    assert "minimist" in decision.subject
    assert "tar" in decision.subject


def test_group_ignore_targets_use_ecosystem_normalization():
    d = data()
    body = "Updates `typing_extensions` from 1.0.0 to 2.0.0\nUpdates `other` from 1.0.0 to 2.0.0\n"
    p = grouped_pr(40, "CLOSED", "2026-01-01T00:00:00Z", body, "2026-01-02T00:00:00Z", bot=True)
    p["headRefName"] = "dependabot/pip/group"
    p["comments"] = [trusted("alice", "@dependabot ignore typing-extensions major version")]
    d["dependabot_prs"] = [p]
    decision = next(x for x in analyse.analyse(d) if x.id == "dependabot-pr-40")
    assert "typing_extensions" in decision.subject
    assert "other" not in decision.subject


@pytest.mark.parametrize(
    ("later_version", "earlier_remains"),
    [("1.5.0", True), ("3.0.0", False), ("4.0.0", False), ("1.5.0.Final", True)],
)
def test_later_closure_only_supersedes_an_ignore_when_it_covers_the_target(
    later_version, earlier_remains
):
    d = data()
    d["dependabot_prs"] = [
        pr(
            60,
            "Bump lib from 1.0.0 to 3.0.0",
            "CLOSED",
            "2026-01-01T00:00:00Z",
            "2026-01-02T00:00:00Z",
            "dependabot",
            bot=True,
            comments=[trusted("alice", "@dependabot ignore this major version")],
        ),
        pr(
            61,
            f"Bump lib from 1.0.0 to {later_version}",
            "CLOSED",
            "2026-02-01T00:00:00Z",
            "2026-02-02T00:00:00Z",
            "carol",
        ),
    ]
    found = flagged(d)
    assert "dependabot-pr-61" in found
    assert ("dependabot-pr-60" in found) is earlier_remains
    if earlier_remains:
        assert "dependabot_ignored" in found["dependabot-pr-60"]


def test_preserved_ignore_is_still_suppressed_by_a_covering_merge_or_installation():
    d = data()
    d["dependabot_prs"] = [
        pr(
            60,
            "Bump lib from 1.0.0 to 3.0.0",
            "CLOSED",
            "2026-01-01T00:00:00Z",
            "2026-01-02T00:00:00Z",
            "dependabot",
            bot=True,
            comments=[trusted("alice", "@dependabot ignore this major version")],
        ),
        pr(
            61,
            "Bump lib from 1.0.0 to 1.5.0",
            "CLOSED",
            "2026-02-01T00:00:00Z",
            "2026-02-02T00:00:00Z",
            "carol",
        ),
    ]
    d["sbom"] = graph([{"name": "npm:lib", "versionInfo": "3.0.0"}])
    assert "dependabot-pr-60" not in flagged(d)
    d["sbom"] = graph([])
    d["dependabot_prs"].append(
        pr(
            62,
            "Bump lib from 1.0.0 to 3.1.0",
            "MERGED",
            "2026-03-01T00:00:00Z",
            "2026-03-02T00:00:00Z",
            "carol",
        )
    )
    assert "dependabot-pr-60" not in flagged(d)


def held_lib_ignore(number=60):
    p = pr(
        number,
        "Bump lib from 1.0.0 to 3.0.0",
        "CLOSED",
        "2026-01-01T00:00:00Z",
        "2026-01-02T00:00:00Z",
        "dependabot",
        bot=True,
        comments=[
            trusted("alice", "@dependabot ignore this major version", "2026-01-02T00:00:00Z")
        ],
    )
    p["headRefName"], p["baseRefName"] = "dependabot/npm_and_yarn/lib", "main"
    return p


@pytest.mark.parametrize("association", ["OWNER", "MEMBER"])
def test_an_unignore_dependabot_did_not_act_on_ends_nothing(association):
    # GitHub documents that an unignore closes the pull request it is posted on. This one is
    # still open, so nothing shows Dependabot obeyed it, whoever wrote it.
    held = held_lib_ignore()
    other = pr(61, "Bump lib from 1.0.0 to 1.5.0", "OPEN", "2026-02-01T00:00:00Z")
    other["headRefName"], other["baseRefName"] = "dependabot/npm_and_yarn/lib", "main"
    other["comments"] = [
        trusted("mallory", "@dependabot unignore lib", "2026-02-02T00:00:00Z", association)
    ]
    d = data()
    d["dependabot_prs"] = [held, other]
    d["sbom"] = graph([])
    assert "dependabot_ignored" in flagged(d)["dependabot-pr-60"]
    acted_on(other, "2026-02-02T00:00:00Z")
    assert "dependabot-pr-60" not in flagged(d)


def test_an_earlier_hold_is_kept_only_for_the_package_its_ignore_names():
    # carol closed a group and ignored tar; she later closed a lower minimist update. The group's
    # tar ignore says nothing about minimist, so minimist is held once, by the later closure.
    group = grouped_pr(
        40, "CLOSED", "2026-01-01T00:00:00Z", GROUP_BODY, "2026-01-02T00:00:00Z", "carol"
    )
    group["comments"] = [
        trusted("carol", "@dependabot ignore tar major version", "2026-01-02T00:00:00Z")
    ]
    later = pr(
        41,
        "Bump minimist from 1.0.0 to 1.5.0",
        "CLOSED",
        "2026-03-01T00:00:00Z",
        "2026-03-02T00:00:00Z",
        "carol",
    )
    d = data()
    d["dependabot_prs"] = [group, later]
    d["sbom"] = graph([])
    found = {x.id: x for x in analyse.analyse(d)}
    assert "minimist" not in found["dependabot-pr-40"].subject
    assert "tar held at 3.0.0, not 4.0.0" in found["dependabot-pr-40"].subject
    assert "minimist held at 1.0.0, not 1.5.0" in found["dependabot-pr-41"].subject


def test_a_bare_unignore_is_not_a_command_and_ends_nothing():
    held = held_lib_ignore(70)
    held["comments"].append(trusted("alice", "@dependabot unignore", "2026-01-03T00:00:00Z"))
    d = data()
    d["dependabot_prs"] = [held]
    d["sbom"] = graph([])
    assert "dependabot_ignored" in flagged(d)["dependabot-pr-70"]
    held["comments"].append(trusted("alice", "@dependabot unignore *", "2026-01-04T00:00:00Z"))
    assert "dependabot-pr-70" not in flagged(d)


def removed_case(body="recheck: removed\nDropped in the rewrite.", packages=(), **comment):
    """An old held-back npm update with one comment, and a graph listing `packages`."""
    said = {
        "author": "alice",
        "authorAssociation": "OWNER",
        "createdAt": "2026-05-30T00:00:00Z",
        "body": body,
        **comment,
    }
    p = pr(
        50,
        "Bump example-lib from 1.0.0 to 1.0.1",
        "CLOSED",
        "2021-02-01T00:00:00Z",
        "2021-02-02T00:00:00Z",
        "alice",
        comments=[said],
    )
    p["headRefName"] = "dependabot/npm_and_yarn/example-lib-1.0.1"
    d = data()
    d["dependabot_prs"] = [p]
    d["sbom"] = graph([{"name": "npm:typescript", "versionInfo": "5.0.0"}, *packages])
    return d


def removed_decision(d):
    return next(x for x in analyse.analyse(d) if x.id == "dependabot-pr-50")


def test_a_removed_dependency_is_retired_when_a_person_says_so_and_the_graph_agrees():
    found = removed_decision(removed_case())
    assert found.triggers == []
    assert found.retired == "alice says the dependency was removed: Dropped in the rewrite."
    report = recheck.report(removed_case(), analyse.analyse(removed_case()))
    assert "### Retired: dependency removed (1)" in report
    assert "| retired |" in report


@pytest.mark.parametrize(
    "body",
    ["recheck: removed - Dropped.", "Recheck:removed: Dropped.", "Dropped.\nrecheck: removed"],
)
def test_the_reason_may_be_on_the_same_line_or_another(body):
    assert removed_decision(removed_case(body)).retired.endswith(": Dropped.")


@pytest.mark.parametrize(
    "body",
    [
        "> recheck: removed\nquoting",
        "```\nrecheck: removed\n```\nThat is the syntax.",
        "Should we say recheck: removed here?",
        "recheck: removed-ish, not sure",
    ],
)
def test_only_a_line_of_its_own_marks_a_dependency_removed(body):
    found = removed_decision(removed_case(body))
    assert not found.retired
    assert "not accepted" not in found.reason


@pytest.mark.parametrize(
    ("case", "why"),
    [
        ({"body": "recheck: removed"}, "it gives no reason"),
        ({"packages": [{"name": "npm:example-lib", "versionInfo": "0.1.0"}]}, "still lists"),
        ({"packages": [{"name": "npm:example-lib"}]}, "still lists"),
        ({"packages": [{"name": "example-lib"}]}, "still lists"),
    ],
)
def test_a_removal_that_is_not_accepted_stays_flagged_and_says_why(case, why):
    found = removed_decision(removed_case(**case))
    assert not found.retired
    assert {"no_reason", "review_due"} <= {t for t, _ in found.triggers}
    assert why in found.reason


@pytest.mark.parametrize("sbom", [{"unavailable": "disabled"}, None, "stale"])
def test_a_removal_needs_a_readable_fresh_graph(sbom):
    d = removed_case()
    if sbom == "stale":
        d["sbom"]["creationInfo"]["created"] = "2026-01-01T00:00:00Z"
    else:
        d["sbom"] = sbom
    found = removed_decision(d)
    assert not found.retired
    assert "no readable, fresh dependency graph" in found.reason


@pytest.mark.parametrize("head", ["dependabot/docker/example-lib-1.0.1", ""])
def test_absence_means_nothing_for_an_ecosystem_the_graph_does_not_read(head):
    d = removed_case()
    d["dependabot_prs"][0]["headRefName"] = head
    assert not removed_decision(d).retired


def test_an_action_is_listed_by_any_action_in_its_repository():
    d = removed_case(packages=[{"name": "actions:github/codeql-action/init"}])
    p = d["dependabot_prs"][0]
    p["title"] = "Bump github/codeql-action from 1.0.0 to 2.0.0"
    p["headRefName"] = "dependabot/github_actions/github/codeql-action-2.0.0"
    assert "still lists" in removed_decision(d).reason


@pytest.mark.parametrize(
    "comment",
    [
        {"author": "mallory", "authorAssociation": "NONE"},
        {"author": "helper[bot]", "authorAssociation": "MEMBER"},
    ],
)
def test_only_a_trusted_person_can_mark_a_dependency_removed(comment):
    assert not removed_decision(removed_case(**comment)).retired


def test_the_closer_is_trusted_on_their_own_pull_request():
    assert removed_decision(removed_case(authorAssociation="CONTRIBUTOR")).retired


def test_a_group_is_retired_only_when_every_held_package_is_gone():
    def group(*names):
        d = removed_case(packages=[{"name": f"npm:{n}"} for n in names])
        p = d["dependabot_prs"][0]
        p["title"] = "Bump the dependencies group across 1 directory with 2 updates"
        p["body"] = GROUP_BODY
        return d

    assert removed_decision(group()).retired
    assert "still lists tar" in removed_decision(group("tar")).reason
    incomplete = group()
    incomplete["dependabot_prs"][0]["body"] = "Updates `tar` from 3.0.0 to 4.0.0"
    assert not removed_decision(incomplete).retired


def test_a_removal_comment_is_not_the_reason_once_the_dependency_returns():
    d = removed_case(packages=[{"name": "npm:example-lib"}])
    assert "no_reason" in {t for t, _ in removed_decision(d).triggers}
