from datetime import timedelta

import pytest

import analyse
import assumptions
import issues
import recheck
from sample import alert, data, graph, pr

LODASH = "dependabot-alert-1"  # dismissed by alice on 2026-05-02, 30 days before the pull


def lodash(d, comment, scope=None, **changes):
    a = d["dependabot_alerts"][0]
    a["dismissed_comment"] = comment
    if scope:
        a["dependency"]["scope"] = scope
    a.update(changes)
    return a


def decision(d, decision_id=LODASH, **kwargs):
    return next(x for x in analyse.analyse(d, **kwargs) if x.id == decision_id)


def triggers(found):
    return {t for t, _ in found.triggers}


@pytest.mark.parametrize(
    ("reason", "names"),
    [
        ("dismissed as tolerable_risk: Test code only. assumes: dev-only", ["dev-only"]),
        ("Assumes: Dev-Only, no-fix", ["dev-only", "no-fix"]),
        ("assume: no-fix; assumes: no-fix, not-installed", ["no-fix", "not-installed"]),
        ("Only in tests.", []),
        ("this assumes nothing", []),
    ],
)
def test_assumptions_are_read_from_anywhere_in_the_reason(reason, names):
    assert assumptions.references(reason) == names


def test_a_decision_without_assumptions_is_unknown_and_unchanged():
    found = decision(data())
    assert found.checks == []
    assert found.state == "unknown"
    assert found.triggers == []


def test_a_development_scoped_alert_supports_dev_only():
    d = data()
    lodash(d, "Test code only. assumes: dev-only", scope="development")
    found = decision(d)
    assert [(c.name, c.status) for c in found.checks] == [("dev-only", "supported")]
    assert found.state == "supported"
    assert found.triggers == []


def test_a_90_day_exception_is_invalidated_on_day_two():
    # Day 0: dismissed as development-only, with 90 days before review_due.
    d = data()
    a = lodash(d, "Test code only. assumes: dev-only", scope="development")
    a["dismissed_at"] = d["pulled_at"]
    assert decision(d).state == "supported"
    # Day 2: the package is now a runtime dependency. The reason is tested, not its age.
    d["pulled_at"] = "2026-06-03T00:00:00+00:00"
    a["dependency"]["scope"] = "runtime"
    found = decision(d)
    assert found.state == "contradicted"
    assert found.triggers == [
        ("assumption_contradicted", "dev-only: lodash is a runtime dependency (GHSA-1)")
    ]


def test_dev_only_on_a_held_back_update_is_judged_by_dependabots_title():
    d = data()
    d["dependabot_prs"] = [
        pr(
            20,
            "build(deps-dev): bump vitest from 1.0.0 to 2.0.0",
            "CLOSED",
            "2026-05-01T00:00:00Z",
            "2026-05-02T00:00:00Z",
            "carol",
            comments=[
                {
                    "author": "carol",
                    "createdAt": "2026-05-02T00:00:00Z",
                    "body": "Test runner only. assumes: dev-only",
                }
            ],
        )
    ]
    found = decision(d, "dependabot-pr-20")
    assert found.state == "unknown"
    assert issues.TITLE_ONLY_DEV_ONLY in issues.body(found, "owner/site")
    d["dependabot_prs"][0]["title"] = "build(deps): bump vitest from 1.0.0 to 2.0.0"
    found = decision(d, "dependabot-pr-20")
    assert found.state == "contradicted"
    assert "production dependency" in found.triggers[-1][1]
    assert issues.TITLE_ONLY_DEV_ONLY not in issues.body(found, "owner/site")


def test_the_title_only_dev_only_note_does_not_change_the_fingerprint():
    d = data()
    d["dependabot_prs"] = [
        pr(
            20,
            "build(deps-dev): bump vitest from 1.0.0 to 2.0.0",
            "CLOSED",
            "2026-05-01T00:00:00Z",
            "2026-05-02T00:00:00Z",
            "carol",
            comments=[
                {
                    "author": "carol",
                    "createdAt": "2026-05-02T00:00:00Z",
                    "body": "Test runner only. assumes: dev-only",
                }
            ],
        )
    ]
    found = decision(d, "dependabot-pr-20")
    before = issues.state(found)
    assert issues.TITLE_ONLY_DEV_ONLY in issues.body(found, "owner/site")
    assert issues.state(found) == before
    assert issues.TITLE_ONLY_DEV_ONLY not in issues.body(decision(d), "owner/site")


def test_an_installed_package_contradicts_not_installed():
    d = data()
    lodash(d, "Removed. assumes: not-installed")
    assert decision(d).state == "unknown"
    d["sbom"] = graph([*d["sbom"]["packages"], {"name": "npm:lodash", "versionInfo": "4.17.0"}])
    found = decision(d)
    assert found.state == "contradicted"
    assert ("assumption_contradicted", "not-installed: lodash 4.17.0 is installed") in (
        found.triggers
    )


def test_an_unreadable_sbom_makes_not_installed_unknown_never_supported():
    d = data()
    lodash(d, "Removed. assumes: not-installed")
    d["sbom"] = {"unavailable": "Not Found"}
    found = decision(d)
    assert found.state == "unknown"
    assert found.triggers == [
        (
            "evidence_unavailable",
            "not-installed: the dependency graph (SBOM) could not be read (Not Found)",
        )
    ]


def test_a_published_fix_contradicts_no_fix():
    d = data()
    lodash(d, "Nothing to upgrade to. assumes: no-fix")
    found = decision(d)
    assert found.state == "contradicted"
    assert "GHSA-1 is fixed in 9.0.0" in found.triggers[-1][1]
    d["dependabot_alerts"][0]["security_vulnerability"]["first_patched_version"] = None
    assert decision(d).state == "supported"


def test_low_exploitation_is_tested_against_the_epss_threshold():
    d = data()
    a = lodash(d, "Unlikely to be attacked. assumes: low-exploitation")
    assert triggers(decision(d)) == {"assumption_unverifiable"}  # GitHub has no score
    a["security_advisory"]["epss"] = {"percentage": 0.02, "updated_at": d["pulled_at"]}
    assert decision(d).state == "supported"
    a["security_advisory"]["epss"] = {"percentage": 0.3, "updated_at": d["pulled_at"]}
    found = decision(d)
    assert found.state == "contradicted"
    assert "EPSS 30%" in found.triggers[-1][1]


def test_a_secret_that_still_works_contradicts_secret_inactive():
    d = data()
    secret = {
        "number": 9,
        "state": "resolved",
        "created_at": "2026-04-01T00:00:00Z",
        "html_url": "https://github.com/owner/site/security/secret-scanning/9",
        "secret_type_display_name": "Test token",
        "resolution": "false_positive",
        "resolution_comment": "Already rotated. assumes: secret-inactive",
        "resolved_at": "2026-05-25T00:00:00Z",
        "resolved_by": {"login": "bob"},
        "validity": "inactive",
    }
    d["secret_scanning_alerts"] = [secret]
    assert decision(d, "secret-scanning-9").state == "unknown"
    secret["validity"] = "active"
    found = decision(d, "secret-scanning-9")
    assert found.state == "contradicted"
    assert "assumption_contradicted" in triggers(found)


def test_an_unknown_or_inapplicable_assumption_is_reported():
    d = data()
    lodash(d, "assumes: waf-blocks-it, secret-inactive")
    found = decision(d)
    assert found.state == "unknown"
    reasons = [why for t, why in found.triggers if t == "assumption_unverifiable"]
    assert reasons[0].startswith("waf-blocks-it: not a known assumption (known: dev-only,")
    assert reasons[1] == "secret-inactive: cannot be tested for a Dependabot alert"


def test_evidence_older_than_the_limit_cannot_support_an_assumption():
    d = data()
    lodash(d, "Test code only. assumes: dev-only", scope="development")
    pulled = analyse.when(d["pulled_at"])
    assert decision(d, checked_at=pulled + timedelta(days=7)).state == "supported"
    found = decision(d, checked_at=pulled + timedelta(days=8))
    assert found.state == "unknown"
    assert found.triggers == [
        (
            "evidence_stale",
            "dev-only: Dependabot alerts is 8 days old; evidence older than 7 days is not trusted",
        )
    ]
    longer = analyse.Policy(evidence_days=30)
    assert decision(d, policy=longer, checked_at=pulled + timedelta(days=8)).state == "supported"


def test_an_old_sbom_is_stale_even_in_a_fresh_pull():
    d = data()
    lodash(d, "Removed. assumes: not-installed")
    d["sbom"]["creationInfo"] = {"created": "2026-05-01T00:00:00Z"}
    assert triggers(decision(d)) == {"evidence_stale"}


def test_contradicted_outranks_unknown_which_outranks_review_due():
    d = data()
    a = lodash(d, "assumes: dev-only, no-fix", scope="development")
    a["dismissed_at"] = "2026-01-01T00:00:00Z"  # past the 90-day review
    assert decision(d).state == "contradicted"  # a fix is published
    a["security_vulnerability"]["first_patched_version"] = None
    assert decision(d).state == "review_due"
    a["dependency"]["scope"] = None
    assert decision(d).state == "unknown"  # nothing says whether it is development-only


def test_evidence_days_must_be_a_positive_integer():
    with pytest.raises(ValueError, match="evidence-days"):
        analyse.Policy(evidence_days=0)
    with pytest.raises(TypeError, match="evidence-days"):
        analyse.Policy(evidence_days=True)


def test_the_issue_shows_the_state_and_each_assumption():
    d = data()
    lodash(d, "assumes: dev-only, no-fix", scope="development")
    text = issues.body(decision(d), "owner/site")
    assert "- State: `contradicted`" in text
    assert "- `dev-only`: supported, every observed alert for it is development-scoped" in text
    assert "- `no-fix`: contradicted, GHSA-1 is fixed in 9.0.0" in text


def test_an_issue_without_assumptions_suggests_naming_them():
    text = issues.body(decision(data(), "dependabot-alert-2"), "owner/site")
    assert "- State: `unknown`" in text
    assert "`assumes: dev-only`" in text


def test_the_report_has_a_state_for_every_decision():
    d = data()
    lodash(d, "assumes: dev-only", scope="development")
    text = recheck.report(d, analyse.analyse(d))
    assert "| Decision | What | Decided by | Since | State | Review | Recorded reason |" in text
    assert "| dependabot-alert-1 | " in text
    assert (
        "| 2026-05-02 | supported | no current trigger | "
        "dismissed as not\\_used: assumes: dev-only |" in text
    )


WAF = (
    '{"waf-blocks-admin": {"description": "The WAF blocks /admin from the internet",'
    ' "owner": "platform", "expires": "2026-06-30"}}'
)


def with_shared(d, text=WAF):
    d["shared_assumptions"] = {"path": assumptions.PATH, "text": text}
    return d


def two_behind_the_waf():
    d = with_shared(data())
    lodash(d, "Admin only. assumes: waf-blocks-admin")
    d["dependabot_alerts"].append(
        alert(
            8,
            "express",
            "dismissed",
            "2026-05-01T00:00:00Z",
            dismissed_at="2026-05-10T00:00:00Z",
            dismissed_by={"login": "bob"},
            dismissed_reason="tolerable_risk",
            dismissed_comment="Behind the WAF. assumes: waf-blocks-admin",
        )
    )
    return d


def test_a_shared_assumption_is_attested_until_it_expires():
    found = decision(two_behind_the_waf())
    assert found.state == "unknown"
    assert triggers(found) == {"assumption_unverifiable"}
    assert "attested, owned by platform, until 2026-06-30; unverified" in found.checks[0].evidence
    assert found.shared_with == {"waf-blocks-admin": ["dependabot-alert-8"]}


def test_one_expired_control_flags_every_decision_resting_on_it_in_one_run():
    d = two_behind_the_waf()
    d["pulled_at"] = "2026-07-01T00:00:00+00:00"
    resting = [x for x in analyse.analyse(d) if x.id in {LODASH, "dependabot-alert-8"}]
    assert [x.state for x in resting] == ["unknown", "unknown"]
    for x in resting:
        assert (
            "review_due",
            (
                "waf-blocks-admin: recorded, owned by platform, until 2026-06-30, "
                "now expired: confirm it still holds"
            ),
        ) in x.triggers
    text = recheck.report(d, analyse.analyse(d))
    assert (
        "| `waf-blocks-admin` | platform | 2026-06-30 | expired | "
        "2: dependabot-alert-1, dependabot-alert-8 |"
    ) in text
    body = issues.body(resting[0], "owner/site")
    assert "- `waf-blocks-admin` is also behind: dependabot-alert-8" in body


@pytest.mark.parametrize(
    ("definition", "error"),
    [
        ('{"Bad Name": {}}', "names are lowercase letters, digits and hyphens"),
        ('{"dev-only": {}}', "this name is built in and cannot be redefined"),
        ('{"waf": "yes"}', "each definition is an object"),
        ('{"waf": {"expires": "2027-01-01"}}', "description is required"),
        ('{"waf": {"description": "x", "expires": "soon"}}', "expires is required, as YYYY-MM-DD"),
        ('{"waf": {"description": "x", "owner": 1, "expires": "2027-01-01"}}', "owner is a string"),
    ],
)
def test_each_wrong_definition_says_what_is_wrong(definition, error):
    defined, errors = assumptions.load_shared(definition)
    assert defined == {}
    assert list(errors.values()) == [error]


def test_a_wrongly_defined_assumption_is_unverifiable():
    d = with_shared(data(), '{"waf": {"description": "x"}}')
    lodash(d, "assumes: waf")
    assert decision(d).triggers == [
        (
            "assumption_unverifiable",
            (
                "waf: defined wrongly in .github/recheck-assumptions.json: "
                "expires is required, as YYYY-MM-DD"
            ),
        )
    ]


def test_a_file_that_will_not_parse_names_the_line():
    # A bare word, not a trailing comma: Python 3.13 moved where it reports a trailing comma.
    d = with_shared(data(), '{\n  "waf": {\n    "description": nope\n  }\n}')
    lodash(d, "assumes: waf")
    found = decision(d)
    assert found.state == "unknown"
    assert found.triggers[0][0] == "evidence_unavailable"
    assert found.triggers[0][1].startswith(
        "waf: .github/recheck-assumptions.json could not be read (line 3: "
    )


def test_an_unreadable_file_makes_its_assumptions_unknown_never_supported():
    d = data()
    d["shared_assumptions"] = {"unavailable": "Resource not accessible by integration"}
    lodash(d, "assumes: waf-blocks-admin")
    assert decision(d).triggers == [
        (
            "evidence_unavailable",
            (
                "waf-blocks-admin: .github/recheck-assumptions.json could not be read "
                "(Resource not accessible by integration)"
            ),
        )
    ]


def test_a_saved_pull_from_before_shared_assumptions_cannot_support_them():
    d = data()
    del d["shared_assumptions"]
    lodash(d, "assumes: waf-blocks-admin")
    assert triggers(decision(d)) == {"evidence_unavailable"}


@pytest.mark.parametrize(
    ("scenario", "expected"),
    [
        ("development-scope", "supported"),
        ("runtime-sibling", "contradicted"),
        ("scope-gap", "unknown"),
        ("malformed-declaration", "unknown"),
        ("trailing-comma", "unknown"),
        ("empty-graph", "unknown"),
        ("wrong-repo-graph", "unknown"),
        ("undated-graph", "unknown"),
        ("absent-package", "unknown"),
        ("installed-package", "contradicted"),
        ("missing-patch-field", "unknown"),
        ("explicit-null-patch", "supported"),
        ("wrong-patch-package", "unknown"),
        ("future-pull", "unknown"),
        ("negative-epss", "unknown"),
        ("out-of-range-epss", "unknown"),
        ("undated-epss", "unknown"),
        ("dated-low-epss", "supported"),
        ("dated-high-epss", "contradicted"),
        ("attested-control", "unknown"),
        ("expired-control", "unknown"),
        ("duplicate-control", "unknown"),
        ("source-unavailable", "unknown"),
    ],
)
def test_p0_labelled_assumption_oracle(scenario, expected):  # noqa: C901, PLR0912 - fixed explicit scenarios
    d = data()
    a = lodash(d, "assumes: dev-only", scope="development")
    checked_at = analyse.when(d["pulled_at"])
    if scenario in {"runtime-sibling", "scope-gap"}:
        sibling = alert(99, "lodash", "open", d["pulled_at"])
        sibling["dependency"]["scope"] = "runtime" if scenario == "runtime-sibling" else None
        d["dependabot_alerts"].append(sibling)
    if scenario in {"malformed-declaration", "trailing-comma"}:
        a["dismissed_comment"] += ", !waf-test" if scenario == "malformed-declaration" else ","
    if scenario in {
        "empty-graph",
        "wrong-repo-graph",
        "undated-graph",
        "absent-package",
        "installed-package",
        "source-unavailable",
    }:
        a["dismissed_comment"] = "assumes: not-installed"
        if scenario == "empty-graph":
            d["sbom"]["packages"] = []
        elif scenario == "wrong-repo-graph":
            d["sbom"]["name"] = "com.github.other/site"
        elif scenario == "undated-graph":
            d["sbom"].pop("creationInfo")
        elif scenario == "installed-package":
            d["sbom"] = graph([{"name": "npm:lodash", "versionInfo": "4.0.0"}])
        elif scenario == "source-unavailable":
            d["sbom"] = {"unavailable": "403"}
    if scenario in {"missing-patch-field", "explicit-null-patch", "wrong-patch-package"}:
        a["dismissed_comment"] = "assumes: no-fix"
        if scenario == "missing-patch-field":
            a["security_vulnerability"].pop("first_patched_version")
        else:
            a["security_vulnerability"]["first_patched_version"] = None
            if scenario == "wrong-patch-package":
                a["security_vulnerability"]["package"]["name"] = "other"
    if scenario == "future-pull":
        checked_at -= timedelta(seconds=1)
    if scenario.endswith("epss"):
        a["dismissed_comment"] = "assumes: low-exploitation"
        score = {"negative-epss": -0.1, "out-of-range-epss": 1.1, "dated-high-epss": 0.5}.get(
            scenario, 0.01
        )
        a["security_advisory"]["epss"] = {"percentage": score}
        if scenario != "undated-epss":
            a["security_advisory"]["epss"]["updated_at"] = d["pulled_at"]
    if scenario.endswith("control"):
        a["dismissed_comment"] = "assumes: waf-blocks-admin"
        d = with_shared(d)
        if scenario == "expired-control":
            d["shared_assumptions"]["text"] = WAF.replace("2026-06-30", "2026-05-01")
        if scenario == "duplicate-control":
            d["shared_assumptions"]["text"] = WAF[:-1] + ', "waf-blocks-admin": {}}'
    assert decision(d, checked_at=checked_at).state == expected


def test_p0_malformed_graph_metadata_is_unknown():
    d = data()
    lodash(d, "assumes: not-installed")
    d["sbom"]["creationInfo"] = "malformed"
    assert decision(d).state == "unknown"


def test_p0_punctuation_cannot_hide_a_malformed_assumption():
    d = data()
    lodash(d, "assumes: dev-only!unexpected", scope="development")
    assert decision(d).state == "unknown"
