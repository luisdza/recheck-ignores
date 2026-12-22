"""The evidence report: dispositions, claims, cohorts and coverage, on a synthetic pull.

The labelled table below is written from the rules in design decision 12, not from the code's
output. A row says: change the sample pull this way, and this decision must be classified so.
"""

import json
from datetime import datetime, timezone

import pytest

import analyse
import assumptions
import evidence
from sample import alert, data, pr
from test_analyse import run_saved
from test_assumptions import WAF, lodash, with_shared

RUN_AT = datetime(2026, 6, 1, tzinfo=timezone.utc)
LODASH = "dependabot-alert-1"  # alice dismissed it as not_used, "Only in tests."
TYPESCRIPT_PR = "dependabot-pr-10"  # carol closed it with "Breaks the build."


def report(d, **policy):
    untriaged = policy.pop("untriaged", True)
    decisions = analyse.analyse(d, analyse.Policy(**policy))
    return evidence.build(
        d,
        decisions,
        analyse.Policy(**policy),
        run_at=RUN_AT,
        engine_version="test",
        action_ref=None,
        untriaged=untriaged,
    )


def record(d, decision_id=LODASH, **policy):
    return next(r for r in report(d, **policy)["decisions"] if r["id"] == decision_id)


def outcomes(rec):
    return tuple(c["outcome"] for c in rec["claims"])


def held_back(d, title, comments, **changes):
    p = pr(20, title, "CLOSED", "2026-05-01T00:00:00Z", "2026-05-02T00:00:00Z", "carol")
    p["comments"] = [
        {"author": "carol", "createdAt": "2026-05-02T00:00:00Z", "body": body} for body in comments
    ]
    p.update(changes)
    d["dependabot_prs"] = [p]
    return d


def dismissed_as(reason):
    def change(d):
        d["dependabot_alerts"][0]["dismissed_reason"] = reason

    return change


def claim_on_lodash(text, **kwargs):
    def change(d):
        lodash(d, text, **kwargs)

    return change


def shared_on_lodash(text=WAF, comment="Admin only. assumes: waf-blocks-admin"):
    def change(d):
        lodash(d, comment)
        with_shared(d, text)

    return change


def sbom_made(created):
    def change(d):
        lodash(d, "Removed. assumes: not-installed")
        d["sbom"]["creationInfo"] = {"created": created}

    return change


def sbom_unavailable(d):
    lodash(d, "Removed. assumes: not-installed")
    d["sbom"] = {"unavailable": "Dependency graph is not enabled"}


def code_scanning_reason(reason):
    def change(d):
        d["code_scanning_alerts"][0]["dismissed_reason"] = reason

    return change


def secret_resolution(reason):
    def change(d):
        d["secret_scanning_alerts"][0]["resolution"] = reason

    return change


# (what changes, the decision, then what the rules say it must be)
# disposition, grain, actor, cohort, claim outcomes
LABELLED = [
    pytest.param(
        lambda _d: None,
        LODASH,
        ("not_applicable", "object", "person", "no_assumption", ()),
        id="a dismissal that names no claim",
    ),
    pytest.param(
        dismissed_as("tolerable_risk"),
        LODASH,
        ("recorded_acceptance", "object", "person", "no_assumption", ()),
        id="tolerable_risk is a recorded acceptance",
    ),
    pytest.param(
        dismissed_as("no_bandwidth"),
        LODASH,
        ("deferred", "object", "person", "no_assumption", ()),
        id="no_bandwidth is a deferral",
    ),
    pytest.param(
        dismissed_as("fix_started"),
        LODASH,
        ("deferred", "object", "person", "no_assumption", ()),
        id="fix_started is a deferral",
    ),
    pytest.param(
        dismissed_as("a_reason_github_adds_later"),
        LODASH,
        ("unclassified", "object", "person", "no_assumption", ()),
        id="a reason with no mapping stays unclassified",
    ),
    pytest.param(
        lambda _d: None,
        "dependabot-auto-dismissed-npm-development",
        ("automated", "aggregate", "rule", "no_assumption", ()),
        id="an auto-triage rule is an aggregate, not a person",
    ),
    pytest.param(
        lambda _d: None,
        "dependabot-package-npm-tar",
        ("untriaged", "aggregate", "none", "no_assumption", ()),
        id="open alerts for a package are untriaged",
    ),
    pytest.param(
        lambda _d: None,
        TYPESCRIPT_PR,
        ("deferred", "object", "person", "no_assumption", ()),
        id="a held-back update is a deferral",
    ),
    pytest.param(
        lambda d: d["dependabot_prs"][0].update(closedBy=None, closedByBot=False),
        TYPESCRIPT_PR,
        ("deferred", "object", "deleted", "no_assumption", ()),
        id="a deleted closer is an unknown actor",
    ),
    pytest.param(
        lambda d: d["dependabot_alerts"][0].pop("dismissed_by"),
        LODASH,
        ("not_applicable", "object", "unknown", "no_assumption", ()),
        id="a dismissal with no recorded actor",
    ),
    pytest.param(
        code_scanning_reason("won't fix"),
        "code-scanning-20",
        ("recorded_acceptance", "object", "person", "no_assumption", ()),
        id="code scanning: won't fix",
    ),
    pytest.param(
        code_scanning_reason("false positive"),
        "code-scanning-20",
        ("not_applicable", "object", "person", "no_assumption", ()),
        id="code scanning: false positive",
    ),
    pytest.param(
        lambda _d: None,
        "code-scanning-21",
        ("untriaged", "object", "none", "no_assumption", ()),
        id="an open code scanning alert",
    ),
    pytest.param(
        secret_resolution("wont_fix"),
        "secret-scanning-30",
        ("recorded_acceptance", "object", "person", "no_assumption", ()),
        id="secret scanning: won't fix",
    ),
    pytest.param(
        secret_resolution("revoked"),
        "secret-scanning-30",
        ("claimed_remediated", "object", "person", "no_assumption", ()),
        id="secret scanning: revoked, though GitHub says it works",
    ),
    pytest.param(
        claim_on_lodash("Only in tests. assumes: dev-only", scope="development"),
        LODASH,
        ("not_applicable", "object", "person", "supported", ("supported_by_observation",)),
        id="a claim the evidence supports",
    ),
    pytest.param(
        claim_on_lodash("Only in tests. assumes: dev-only", scope="runtime"),
        LODASH,
        ("not_applicable", "object", "person", "conflicting", ("contradicted_by_observation",)),
        id="a claim the evidence contradicts",
    ),
    pytest.param(
        claim_on_lodash("Removed. assumes: not-installed"),
        LODASH,
        ("not_applicable", "object", "person", "unassessable", ("insufficient_evidence",)),
        id="a graph that lacks a package does not prove it is not deployed",
    ),
    pytest.param(
        sbom_unavailable,
        LODASH,
        ("not_applicable", "object", "person", "missing_source", ("source_unavailable",)),
        id="the source could not be read",
    ),
    pytest.param(
        sbom_made("2026-05-01T00:00:00Z"),
        LODASH,
        ("not_applicable", "object", "person", "partial", ("stale_or_undated",)),
        id="evidence older than allowed",
    ),
    pytest.param(
        sbom_made("2026-07-01T00:00:00Z"),
        LODASH,
        ("not_applicable", "object", "person", "partial", ("stale_or_undated",)),
        id="evidence dated after the pull",
    ),
    pytest.param(
        shared_on_lodash(),
        LODASH,
        ("not_applicable", "object", "person", "attested_only", ("attested_unverified",)),
        id="a repository control, unexpired",
    ),
    pytest.param(
        shared_on_lodash(WAF.replace("2026-06-30", "2026-05-01")),
        LODASH,
        ("not_applicable", "object", "person", "attested_only", ("attestation_expired",)),
        id="a repository control, expired",
    ),
    pytest.param(
        shared_on_lodash(None, "Admin only. assumes: made-up-control"),
        LODASH,
        ("not_applicable", "object", "person", "invalid", ("unknown_assumption",)),
        id="a name nobody defined",
    ),
    pytest.param(
        shared_on_lodash('{"waf-blocks-admin": {"description": "no expiry"}}'),
        LODASH,
        ("not_applicable", "object", "person", "invalid", ("invalid_definition",)),
        id="a definition with no expiry",
    ),
    pytest.param(
        claim_on_lodash("Not a secret. assumes: secret-inactive"),
        LODASH,
        ("not_applicable", "object", "person", "invalid", ("not_applicable",)),
        id="a claim that cannot apply to this kind of decision",
    ),
    pytest.param(
        claim_on_lodash("Only in tests. assumes: dev-only, not a name"),
        LODASH,
        (
            "not_applicable",
            "object",
            "person",
            "invalid",
            ("insufficient_evidence", "invalid_declaration"),
        ),
        id="a malformed declaration beside a claim, which is not read as a claim",
    ),
]


@pytest.mark.parametrize(("change", "decision_id", "expected"), LABELLED)
def test_each_labelled_scenario_is_classified_as_the_rules_say(change, decision_id, expected):
    d = data()
    change(d)
    rec = record(d, decision_id)
    disposition, grain, actor, cohort, claim_outcomes = expected
    assert (rec["disposition"], rec["grain"], rec["actor"], rec["cohort"], outcomes(rec)) == (
        disposition,
        grain,
        actor,
        cohort,
        claim_outcomes,
    )
    assert rec["authorization"] == "not_assessed"


@pytest.mark.parametrize(
    ("change", "decision_id"),
    [pytest.param(*row.values[:2], id=row.id) for row in LABELLED],
)
def test_the_v1_state_and_the_cohort_agree_as_decision_12_says(change, decision_id):
    d = data()
    change(d)
    rec = record(d, decision_id)
    cohort, state = rec["cohort"], rec["state"]
    if cohort == "supported":
        assert state in {"supported", "review_due"}
    if state in {"supported", "review_due"}:
        assert cohort == "supported"
    if cohort == "no_assumption":
        assert state == "unknown"
    if cohort == "conflicting":
        assert state == "contradicted"
    if state == "contradicted":
        assert "contradicted_by_observation" in outcomes(rec)


def test_a_pull_request_title_is_indirect_evidence():
    d = held_back(
        data(), "build(deps): bump vitest from 1.0.0 to 2.0.0", ["Fine. assumes: dev-only"]
    )
    rec = record(d, "dependabot-pr-20")
    claim = rec["claims"][0]
    assert (claim["outcome"], claim["basis"], rec["cohort"]) == (
        "contradicted_by_observation",
        "indirect",
        "conflicting",
    )
    assert {"source": "dependabot_prs", "ids": [20]} in claim["references"]


def test_a_development_title_is_not_enough_to_support_a_claim():
    d = held_back(
        data(), "build(deps-dev): bump vitest from 1.0.0 to 2.0.0", ["x. assumes: dev-only"]
    )
    rec = record(d, "dependabot-pr-20")
    assert (outcomes(rec), rec["claims"][0]["basis"], rec["cohort"]) == (
        ("insufficient_evidence",),
        "indirect",
        "unassessable",
    )


def test_cut_off_comments_leave_the_decision_partial():
    d = held_back(
        data(),
        "build(deps-dev): bump vitest from 1.0.0 to 2.0.0",
        ["Tests only."],
        commentCount=30,
    )
    rec = record(d, "dependabot-pr-20")
    assert outcomes(rec) == ("incomplete_declaration",)
    assert rec["cohort"] == "partial"


def test_a_claim_names_its_evidence_and_never_says_it_is_runtime_assurance():
    d = data()
    lodash(d, "Only in tests. assumes: dev-only", scope="development")
    claim = record(d)["claims"][0]
    assert claim["evidence_is"] == evidence.EVIDENCE_KINDS["dev-only"]
    assert claim["references"] == [{"source": "dependabot_alerts", "ids": [1]}]
    assert claim["observed_at"] == "2026-06-01T00:00:00+00:00"
    assert claim["basis"] == "observed"


def test_a_repository_claim_is_attested_and_points_at_the_file_not_its_text():
    rec = record(shared_on_lodash()(d := data()) or d)
    claim = rec["claims"][0]
    assert claim["basis"] == "attested"
    assert claim["references"] == [{"source": "shared_assumptions", "path": assumptions.PATH}]
    assert "platform" not in json.dumps(rec)


def test_no_decision_is_dropped_from_any_denominator():
    for change in (lambda _d: None, sbom_unavailable, claim_on_lodash("x. assumes: dev-only")):
        d = data()
        change(d)
        rep = report(d)
        cov = rep["coverage"]
        assert cov["in_scope"] == len(rep["decisions"])
        assert sum(cov["by_disposition"].values()) == cov["in_scope"]
        assert sum(cov["by_cohort"].values()) == cov["in_scope"]
        claims = [c for r in rep["decisions"] for c in r["claims"]]
        assert sum(cov["claims_by_outcome"].values()) == len(claims)


def test_every_category_is_reported_even_at_zero():
    cov = report(data())["coverage"]
    assert set(cov["by_disposition"]) == set(evidence.DISPOSITIONS)
    assert set(cov["by_cohort"]) == set(evidence.COHORTS)
    assert set(cov["claims_by_outcome"]) == set(assumptions.OUTCOMES)


def test_coverage_counts_what_the_sample_pull_holds():
    cov = report(data())["coverage"]
    assert cov["in_scope"] == 9
    assert cov["assessable"] == 0  # no decision in the sample names a claim
    assert cov["assessable_ratio"] == 0.0
    assert cov["by_cohort"]["no_assumption"] == 9
    assert cov["by_disposition"] == {
        "recorded_acceptance": 1,
        "not_applicable": 3,
        "deferred": 1,
        "automated": 1,
        "claimed_remediated": 0,
        "untriaged": 3,
        "unclassified": 0,
    }
    assert cov["aggregates"] == 3  # the auto-dismissed group, and two open packages


def test_a_supported_claim_and_a_contradicted_claim_are_both_assessable():
    d = data()
    lodash(d, "Only in tests. assumes: dev-only", scope="development")
    d["dependabot_alerts"][1]["dismissed_comment"] = "Fine. assumes: no-fix"
    cov = report(d)["coverage"]
    assert cov["assessable"] == 2  # alert 1 supported; alert 2 has a published fix, so conflicting
    assert cov["by_cohort"]["supported"] == 1
    assert cov["by_cohort"]["conflicting"] == 1


def test_one_unassessable_claim_keeps_the_decision_out_of_the_numerator():
    d = data()
    lodash(d, "x. assumes: dev-only, not-installed", scope="development")
    rec = record(d)
    assert outcomes(rec) == ("supported_by_observation", "insufficient_evidence")
    assert rec["cohort"] == "unassessable"
    assert report(d)["coverage"]["assessable"] == 0


def test_an_unknown_actor_is_counted_and_never_named():
    d = data()
    d["dependabot_alerts"][0].pop("dismissed_by")
    cov = report(d)["coverage"]
    assert cov["actor_unknown"] == 1
    assert record(d)["field_presence"]["actor"] is False


def test_a_missing_time_is_reported_missing_not_made_up():
    auto = "dependabot-auto-dismissed-npm-development"
    d = data()
    rule_alert = next(a for a in d["dependabot_alerts"] if a["state"] == "auto_dismissed")
    del rule_alert["auto_dismissed_at"]  # recheck falls back to when the alert was opened
    assert record(d, auto)["field_presence"]["time"] is False
    assert record(data(), auto)["field_presence"]["time"] is True


def test_the_same_package_name_in_two_ecosystems_is_two_identities():
    decisions = [
        analyse.Decision(
            f"dependabot-pr-{n}",
            "dependabot_prs",
            "left held",
            "https://example.invalid",
            "carol",
            RUN_AT,
            "x",
            packages=[(eco, "left")],
            prs=[{"number": n}],
        )
        for n, eco in ((1, "npm"), (2, "pip"))
    ]
    got = [evidence.decision_record(d)["packages"] for d in decisions]
    assert got == [
        [{"ecosystem": "npm", "name": "left"}],
        [{"ecosystem": "pip", "name": "left"}],
    ]


def test_a_renamed_repository_keeps_its_identity_and_decision_ids():
    before, after = data(), data()
    before["settings"]["id"] = after["settings"]["id"] = 4242
    after["repo"] = "owner/renamed"
    after["sbom"]["name"] = (
        "com.github.owner/renamed"  # GitHub names the graph after the repository
    )
    a, b = report(before), report(after)
    assert a["repository"]["id"] == b["repository"]["id"] == 4242
    assert (a["repository"]["name"], b["repository"]["name"]) == ("owner/site", "owner/renamed")
    assert [r["id"] for r in a["decisions"]] == [r["id"] for r in b["decisions"]]


def test_an_older_pull_without_a_repository_id_says_so():
    assert report(data())["repository"]["id"] is None


def test_each_source_says_how_it_was_read():
    d = data()
    d["code_scanning_alerts"] = {"unavailable": "Code scanning is not enabled for this repository"}
    sources = report(d)["sources"]
    assert sources["code_scanning_alerts"] == {"status": "unavailable", "count": None}
    assert sources["dependabot_alerts"] == {"status": "read", "count": 7}
    assert sources["sbom"]["generated_at"] == "2026-06-01T00:00:00+00:00"
    assert sources["shared_assumptions"] == {"status": "read", "count": None, "present": False}


def test_the_report_holds_no_comment_text_login_url_or_response_body():
    d = data()
    lodash(d, "Secret plan: Q3 migration. assumes: dev-only", scope="development")
    text = evidence.dumps(report(d))
    for private in (
        "Secret plan",
        "Only in tests",
        "Breaks the build",
        "Fake key in a fixture",
        "alice",
        "bob",
        "carol",
        "example.invalid",
        "AWS Access Key",
    ):
        assert private not in text


def test_the_report_is_the_same_text_for_the_same_pull():
    d = data()
    assert evidence.dumps(report(d)) == evidence.dumps(report(d))


def test_the_policy_digest_changes_with_what_shapes_the_run_and_nothing_else():
    d = data()
    base = report(d)["policy"]["digest"]
    assert report(d)["policy"]["digest"] == base
    assert report(d, review_days=30)["policy"]["digest"] != base
    assert report(d, epss=0.5)["policy"]["digest"] != base
    assert report(d, untriaged=False)["policy"]["digest"] != base
    assert report(with_shared(data()))["policy"]["digest"] != base
    assert (
        report(with_shared(data(), WAF.replace("2026-06-30", "2027-01-01")))["policy"]["digest"]
        != report(with_shared(data()))["policy"]["digest"]
    )


def test_every_decision_state_is_unchanged_by_the_report():
    d = data()
    states = {x.id: x.state for x in analyse.analyse(d)}
    assert {r["id"]: r["state"] for r in report(d)["decisions"]} == states


def test_review_reasons_are_the_trigger_names_only():
    rec = record(data(), "dependabot-alert-2")
    assert rec["review_reasons"] == ["new_advisory", "no_reason", "review_due"]


def test_the_interpretation_notes_say_what_the_report_does_not_establish():
    notes = " ".join(report(data())["interpretation"])
    assert "authorized" in notes
    assert "deployed" in notes
    assert "organization" in notes


def test_the_command_line_writes_the_report_only_when_asked(tmp_path):
    out = tmp_path / "nested" / "evidence.json"
    quiet = run_saved(tmp_path, data())
    assert quiet.returncode == 0
    assert not out.exists()
    loud = run_saved(tmp_path, data(), "--evidence-report", str(out))
    assert loud.returncode == 0
    written = json.loads(out.read_text(encoding="utf-8"))
    assert written["schema_version"] == evidence.SCHEMA_VERSION
    assert written["coverage"]["in_scope"] == 9
    assert written["generated_by"]["action_ref"] is None


def test_the_command_line_records_the_action_ref_it_is_given(tmp_path):
    out = tmp_path / "evidence.json"
    run_saved(tmp_path, data(), "--evidence-report", str(out), RECHECK_ACTION_REF="v1")
    assert json.loads(out.read_text(encoding="utf-8"))["generated_by"]["action_ref"] == "v1"


def test_skipping_untriaged_alerts_leaves_them_out_of_the_report(tmp_path):
    out = tmp_path / "evidence.json"
    run_saved(tmp_path, data(), "--skip-untriaged", "--evidence-report", str(out))
    written = json.loads(out.read_text(encoding="utf-8"))
    assert written["coverage"]["by_disposition"]["untriaged"] == 0
    assert written["policy"]["untriaged"] is False


def test_an_alert_with_no_security_data_does_not_break_the_report():
    d = data()
    d["dependabot_alerts"].append(
        alert(
            9, "left-pad", "dismissed", "2026-05-01T00:00:00Z", dismissed_at="2026-05-02T00:00:00Z"
        )
    )
    assert any(r["id"] == "dependabot-alert-9" for r in report(d)["decisions"])
