from datetime import timedelta

import pytest

import analyse
import assumptions
import issues
import recheck
from sample import data, pr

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
    assert decision(d, "dependabot-pr-20").state == "supported"
    d["dependabot_prs"][0]["title"] = "build(deps): bump vitest from 1.0.0 to 2.0.0"
    found = decision(d, "dependabot-pr-20")
    assert found.state == "contradicted"
    assert "production dependency" in found.triggers[-1][1]


def test_an_installed_package_contradicts_not_installed():
    d = data()
    lodash(d, "Removed. assumes: not-installed")
    assert decision(d).state == "supported"
    d["sbom"]["packages"].append({"name": "npm:lodash", "versionInfo": "4.17.0"})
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
    a["security_advisory"]["epss"] = {"percentage": 0.02}
    assert decision(d).state == "supported"
    a["security_advisory"]["epss"] = {"percentage": 0.3}
    found = decision(d)
    assert found.state == "contradicted"
    assert "EPSS 30%" in found.triggers[-1][1]


def test_a_secret_that_still_works_contradicts_secret_inactive():
    d = data()
    secret = {
        "number": 9,
        "state": "resolved",
        "created_at": "2026-04-01T00:00:00Z",
        "html_url": "https://example.invalid/security/secret-scanning/9",
        "secret_type_display_name": "Test token",
        "resolution": "false_positive",
        "resolution_comment": "Already rotated. assumes: secret-inactive",
        "resolved_at": "2026-05-25T00:00:00Z",
        "resolved_by": {"login": "bob"},
        "validity": "inactive",
    }
    d["secret_scanning_alerts"] = [secret]
    assert decision(d, "secret-scanning-9").state == "supported"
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
    assert "- `dev-only`: supported, every alert for it is development-scoped" in text
    assert "- `no-fix`: contradicted, GHSA-1 is fixed in 9.0.0" in text


def test_an_issue_without_assumptions_suggests_naming_them():
    text = issues.body(decision(data(), "dependabot-alert-2"), "owner/site")
    assert "- State: `unknown`" in text
    assert "`assumes: dev-only`" in text


def test_the_report_has_a_state_for_every_decision():
    d = data()
    lodash(d, "assumes: dev-only", scope="development")
    text = recheck.report(d, analyse.analyse(d))
    assert "| Decision | What | Decided by | Since | State | Recorded reason |" in text
    assert "| dependabot-alert-1 | " in text
    assert "| 2026-05-02 | supported | dismissed as not_used: assumes: dev-only |" in text
