"""What the analysis flags, on a synthetic pull. Run: pytest -q"""
import json
import subprocess
import sys

import analyse
from conftest import SCRIPTS
from sample import data, pr


def flagged(d=None, **policy):
    found = analyse.analyse(d or data(), analyse.Policy(**policy))
    return {x.id: sorted({t for t, _ in x.triggers}) for x in found}


def test_finds_every_decision_and_only_decisions():
    assert set(flagged()) == {
        "dependabot-alert-1", "dependabot-alert-2", "dependabot-package-npm-minimist", "dependabot-package-npm-tar",
        "dependabot-pr-10", "code-scanning-20", "code-scanning-21", "secret-scanning-30"}


def test_a_recent_dismissal_with_a_reason_holds():
    assert flagged()["dependabot-alert-1"] == []


def test_an_old_dismissal_without_a_comment_and_with_a_newer_advisory_is_flagged():
    assert flagged()["dependabot-alert-2"] == ["new_advisory", "no_reason", "review_due"]


def test_open_alerts_are_grouped_per_package_and_flagged_past_their_severity_limit():
    assert flagged()["dependabot-package-npm-tar"] == ["likely_exploited", "past_due"]
    assert flagged()["dependabot-package-npm-minimist"] == []   # medium, 12 days old
    assert flagged(epss=0.5)["dependabot-package-npm-tar"] == ["past_due"]
    tar = next(d for d in analyse.analyse(data()) if d.id == "dependabot-package-npm-tar")
    assert tar.subject == "tar: 2 open alerts, worst critical"
    assert "GHSA-4 is critical and open 20 days; the limit is 7" in tar.triggers[0][1]


def test_a_held_back_update_reopens_when_a_newer_version_is_proposed():
    assert flagged()["dependabot-pr-10"] == ["newer_version"]


def test_held_back_updates_that_were_superseded_merged_or_upgraded_by_hand_are_not_decisions():
    found = flagged()
    assert not {"dependabot-pr-12", "dependabot-pr-14", "dependabot-pr-15"} & set(found)


def test_without_the_sbom_an_upgrade_by_hand_cannot_be_seen():
    d = data()
    d["sbom"] = {"unavailable": "dependency graph is off"}
    assert "dependabot-pr-15" in flagged(d)


def test_the_review_window_is_configurable():
    assert flagged(review_days=10)["dependabot-alert-1"] == ["review_due"]
    assert flagged()["code-scanning-20"] == ["review_due"]   # 151 days ago


def test_invalid_policy_values_are_rejected():
    import pytest
    with pytest.raises(ValueError):
        analyse.Policy(review_days=0)
    with pytest.raises(ValueError):
        analyse.Policy(epss=-0.1)
    with pytest.raises(ValueError):
        analyse.Policy(epss=1.1)


def test_version_comparison_normalizes_segments():
    assert analyse.version("1.2") == analyse.version("1.2.0")
    assert analyse.version("1.2.3.4") is not None


def test_prerelease_is_not_treated_as_a_stable_upgrade():
    assert analyse.version("2.0.0-rc.1") < analyse.version("2.0.0")
    d = data()
    d["dependabot_prs"] = [
        pr(16, "Bump framework from 2.0.0 to 2.0.0", "CLOSED",
           "2026-05-01T00:00:00Z", "2026-05-02T00:00:00Z", "dave")
    ]
    d["sbom"] = {"packages": [{"name": "npm:framework", "versionInfo": "2.0.0-rc.1"}]}
    found = analyse.analyse(d)
    assert any(x.id == "dependabot-pr-16" for x in found)


def test_a_secret_closed_without_revoking_that_still_works_is_flagged():
    assert flagged()["secret-scanning-30"] == ["secret_active"]


def test_an_unavailable_source_is_skipped():
    d = data()
    d["dependabot_alerts"] = {"unavailable": "Resource not accessible by integration"}
    assert not any(k.startswith("dependabot-alert") for k in flagged(d))


def test_the_command_line_reports_a_saved_pull(tmp_path):
    saved = tmp_path / "owner__site.json"
    saved.write_text(json.dumps(data()), encoding="utf-8")
    out = subprocess.run([sys.executable, str(SCRIPTS / "recheck.py"), "--load", str(saved)],
                         capture_output=True, text=True, check=True).stdout
    assert "### Needs another look (5 of 8 decisions)" in out
    assert "**[dependabot-pr-10](https://example.invalid/pull/10)** typescript held at 5.0.0, not 6.0.0" in out
