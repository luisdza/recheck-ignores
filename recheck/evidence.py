"""The evidence report: what a run read, how each decision was classified, what could be assessed.

recheck observes GitHub. It cannot see what is deployed, whether a control works, or whether a
person was allowed to accept a risk. This report says so in a form a program can count. For each
decision it keeps apart:

- the observed disposition: what GitHub records someone, or a rule, did with the finding;
- the claims the recorded reason makes, each with the evidence read for it and why that evidence
  does or does not settle it;
- the review reasons: the triggers that ask for another look.

A decision's state, `supported` and the like, is unchanged. `supported` means every named claim
held against what was read. It does not mean the risk is acceptable or approved: authorization is
reported as not assessed.

The report is opt-in, written to a local file, and minimized: counts, codes and object ids, with
no comment text, no logins, and no response bodies. Standard library only.
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from typing import TYPE_CHECKING, Any

import assumptions
from analyse import Decision, Policy, available, ts

if TYPE_CHECKING:
    from collections.abc import Iterable
    from datetime import datetime

Json = dict[str, Any]

SCHEMA_VERSION = "1"

# What GitHub records was done with a finding. One per decision.
DISPOSITIONS = {
    "recorded_acceptance": "someone recorded that the risk is tolerated or will not be fixed",
    "not_applicable": "someone recorded that it is a false positive, unused, or only in tests",
    "deferred": "someone put the fix off, or held a dependency update back",
    "automated": "an auto-triage rule dismissed it, and GitHub does not say which rule",
    "claimed_remediated": "someone recorded that it was fixed or revoked",
    "untriaged": "nobody has recorded anything about it",
    "unclassified": "a disposition recheck has no mapping for",
}

# How much of a decision's claims could be assessed, least assessable first. A decision belongs
# to the first of these that any of its claims falls in, so no unknown is dropped.
COHORTS = {
    "no_assumption": "the reason names no claim to test",
    "missing_source": "a source a claim needs could not be read",
    "invalid": "a claim is malformed, unknown, or cannot apply to this kind of decision",
    "partial": "the evidence is incomplete, stale, in the future, or undated",
    "unassessable": "the evidence was read and is current, and does not settle a claim",
    "attested_only": "a claim rests on the repository's own word, which recheck cannot test",
    "conflicting": "current evidence contradicts a claim",
    "supported": "current, applicable evidence supports every claim",
}
ASSESSABLE = ("conflicting", "supported")  # the evidence was enough to judge every claim

OUTCOME_COHORT = {
    "source_unavailable": "missing_source",
    "invalid_definition": "invalid",
    "unknown_assumption": "invalid",
    "not_applicable": "invalid",
    "invalid_declaration": "invalid",
    "incomplete_declaration": "partial",
    "stale_or_undated": "partial",
    "insufficient_evidence": "unassessable",
    "attested_unverified": "attested_only",
    "attestation_expired": "attested_only",
    "contradicted_by_observation": "conflicting",
    "supported_by_observation": "supported",
}

# What each built-in assumption's evidence is. None is runtime assurance.
EVIDENCE_KINDS = {
    "dev-only": "the dependency scope GitHub records on an alert, or Dependabot's title",
    "not-installed": "the repository's dependency graph, which is not what is deployed",
    "no-fix": "the patched version GitHub's advisory records",
    "low-exploitation": "an EPSS forecast, which is a probability and not evidence of exploitation",
    "secret-inactive": "GitHub's validity check of the secret",
}
REPOSITORY_EVIDENCE = "the repository's own definition, recorded and unverified"

# Closing reasons, per source, and the disposition each one records.
DEPENDABOT_REASONS = {
    "tolerable_risk": "recorded_acceptance",
    "not_used": "not_applicable",
    "inaccurate": "not_applicable",
    "no_bandwidth": "deferred",
    "fix_started": "deferred",
}
CODE_SCANNING_REASONS = {
    "won't fix": "recorded_acceptance",
    "false positive": "not_applicable",
    "used in tests": "not_applicable",
}
SECRET_REASONS = {
    "wont_fix": "recorded_acceptance",
    "false_positive": "not_applicable",
    "used_in_tests": "not_applicable",
    "pattern_deleted": "not_applicable",
    "pattern_edited": "not_applicable",
    "revoked": "claimed_remediated",
}

# (decision id prefix, reasons it can be closed with, the field that holds the reason)
CLOSING_REASONS = (
    ("dependabot-alert-", DEPENDABOT_REASONS, "dismissed_reason"),
    ("code-scanning-", CODE_SCANNING_REASONS, "dismissed_reason"),
    ("secret-scanning-", SECRET_REASONS, "resolution"),
)

INTERPRETATION = (
    "A recorded actor is not proof that the person was authorized to accept a risk.",
    "A claim supported by what GitHub reports is not proof about what is deployed or running.",
    "An aggregate, such as auto-dismissed alerts, is an approximation of individual decisions.",
    "A result built only from GitHub does not establish assurance across an organization.",
)


def actor_kind(d: Decision) -> str:
    """Who recorded it, without saying their login: person, rule, deleted, unknown or none."""
    return {
        None: "none",
        "auto-triage rule": "rule",
        "a deleted account": "deleted",
        "unknown": "unknown",
    }.get(d.decided_by, "person")


def disposition(d: Decision) -> tuple[str, str]:
    """(what was recorded, its grain): `object` for one source record, else `aggregate`."""
    first = d.alerts[0] if d.alerts else {}
    if d.id.startswith("dependabot-auto-dismissed-"):
        return "automated", "aggregate"
    if d.id.startswith("dependabot-package-"):
        return "untriaged", "aggregate"
    if d.id.startswith("dependabot-pr-"):
        return "deferred", "object"
    if d.decided_by is None:
        return "untriaged", "object"
    for prefix, table, field in CLOSING_REASONS:
        if d.id.startswith(prefix):
            return table.get(str(first.get(field)), "unclassified"), "object"
    return "unclassified", "object"


def source_objects(d: Decision) -> list[Json]:
    """The records in GitHub this decision is made of."""
    kind = {
        "dependabot_alerts": "dependabot_alert",
        "code_scanning_alerts": "code_scanning_alert",
        "secret_scanning_alerts": "secret_scanning_alert",
    }.get(d.source)
    found = [{"type": kind, "id": a["number"]} for a in d.alerts if kind]
    if d.source == "dependabot_prs" and d.prs:
        found.append({"type": "pull_request", "id": d.prs[0]["number"]})
    return found


def _time_recorded(d: Decision) -> bool:
    """Whether GitHub gave the time of the decision, rather than recheck falling back to another."""
    if d.source == "dependabot_prs":
        return bool(d.prs and d.prs[0].get("closedAt"))
    if d.decided_by is None:
        return all(a.get("created_at") for a in d.alerts)
    keys = ("resolved_at",) if d.source == "secret_scanning_alerts" else ("dismissed_at",)
    return all(any(a.get(k) for k in (*keys, "auto_dismissed_at")) for a in d.alerts)


def _references(name: str, check: assumptions.Check, d: Decision) -> list[Json]:
    """Where to find the evidence for one claim: sources and object ids, never contents."""
    builtin = assumptions.BUILTINS.get(name)
    if builtin is None:
        return [{"source": assumptions.SHARED, "path": assumptions.PATH}]
    needs = builtin.needs or d.source
    if needs == "sbom":
        return [{"source": "sbom"}]
    ids = [a["number"] for a in d.alerts] if needs != "dependabot_prs" else []
    refs = [{"source": needs, "ids": sorted(ids)}]
    if check.basis == "indirect":
        refs.append({"source": "dependabot_prs", "ids": sorted(p["number"] for p in d.prs)})
    return refs


def claim(check: assumptions.Check, d: Decision) -> Json:
    """One claim the reason made, with how it came out and why."""
    name = check.name
    if name in assumptions.BUILTINS:
        kind, what = "builtin", EVIDENCE_KINDS[name]
    elif name in {"invalid-declaration", "incomplete-declaration"}:
        kind, what = "declaration", None
    else:
        kind, what = "repository", REPOSITORY_EVIDENCE
    return {
        "name": name,
        "kind": kind,
        "outcome": check.code,
        "status": check.status,
        "basis": check.basis,
        "evidence_is": what,
        "observed_at": check.observed_at.isoformat() if check.observed_at else None,
        "references": _references(name, check, d),
    }


def cohort(claims: list[Json]) -> str:
    """The least assessable cohort any claim falls in."""
    if not claims:
        return "no_assumption"
    order = list(COHORTS)
    return min((OUTCOME_COHORT[c["outcome"]] for c in claims), key=order.index)


def decision_record(d: Decision) -> Json:
    """One decision, as the report states it."""
    kind, grain = disposition(d)
    claims = [claim(c, d) for c in d.checks]
    return {
        "id": d.id,
        "source": d.source,
        "grain": grain,
        "disposition": kind,
        "kind": d.kind,
        "actor": actor_kind(d),
        "authorization": "not_assessed",
        "decided_at": d.decided_at.isoformat(),
        "field_presence": {
            "actor": actor_kind(d) in {"person", "rule"},
            "time": _time_recorded(d),
            "classification": kind != "unclassified",
        },
        "source_objects": source_objects(d),
        "packages": [{"ecosystem": e, "name": n} for e, n in d.packages],
        "state": d.state,
        "review_reasons": sorted({t for t, _ in d.triggers}),
        "cohort": cohort(claims),
        "claims": claims,
    }


def _source(data: Json, name: str) -> Json:
    """How one source was read: its status and size, and when it was retrieved and generated."""
    value = data.get(name)
    if not available(data, name) or value is None:
        return {"status": "unavailable" if name in data else "not_in_pull", "count": None}
    if name == "sbom":
        creation = value.get("creationInfo") if isinstance(value, dict) else None
        made = ts(creation.get("created")) if isinstance(creation, dict) else None
        return {
            "status": "read",
            "count": len(value.get("packages") or []),
            "generated_at": made.isoformat() if made else None,
        }
    if name == assumptions.SHARED:
        return {"status": "read", "count": None, "present": value.get("text") is not None}
    return {"status": "read", "count": len(value)}


def _policy(data: Json, policy: Policy, *, untriaged: bool) -> Json:
    """The settings and definitions that shaped this run, with a digest of them."""
    values = {
        "review_days": policy.review_days,
        "epss": policy.epss,
        "evidence_days": policy.evidence_days,
        "untriaged": untriaged,
    }
    shared: list[list[str]] = []
    if available(data, assumptions.SHARED):
        try:
            defined, _ = assumptions.load_shared(data[assumptions.SHARED].get("text"))
        except (TypeError, ValueError):
            defined = {}
        shared = sorted(
            [s.name, s.description, s.owner or "", s.expires.isoformat()] for s in defined.values()
        )
    canonical = {**values, "builtins": sorted(assumptions.BUILTINS), "shared": shared}
    digest = hashlib.sha256(json.dumps(canonical, sort_keys=True).encode()).hexdigest()
    return {**values, "digest": f"sha256:{digest}"}


def _counts(keys: Iterable[str], found: Counter[str]) -> dict[str, int]:
    return {k: found.get(k, 0) for k in keys}  # every category, even at zero


def coverage(records: list[Json]) -> Json:
    """Counts and denominators. No decision is dropped from the denominator for being unknown."""
    total = len(records)
    assessable = sum(r["cohort"] in ASSESSABLE for r in records)
    return {
        "in_scope": total,
        "assessable": assessable,
        "assessable_ratio": round(assessable / total, 4) if total else None,
        "by_disposition": _counts(DISPOSITIONS, Counter(r["disposition"] for r in records)),
        "by_cohort": _counts(COHORTS, Counter(r["cohort"] for r in records)),
        "claims_by_outcome": _counts(
            assumptions.OUTCOMES, Counter(c["outcome"] for r in records for c in r["claims"])
        ),
        "actor_unknown": sum(r["actor"] in {"unknown", "deleted"} for r in records),
        "aggregates": sum(r["grain"] == "aggregate" for r in records),
    }


def build(  # noqa: PLR0913 - one report is made from one run's several facts
    data: Json,
    decisions: list[Decision],
    policy: Policy,
    *,
    run_at: datetime,
    engine_version: str,
    action_ref: str | None,
    untriaged: bool = True,
) -> Json:
    """The evidence report for one run."""
    settings = data.get("settings") or {}
    records = [decision_record(d) for d in decisions]
    return {
        "schema_version": SCHEMA_VERSION,
        "generated_by": {"engine_version": engine_version, "action_ref": action_ref or None},
        "run": {"run_at": run_at.isoformat(), "pulled_at": data.get("pulled_at")},
        "repository": {
            "name": data["repo"],
            "id": settings.get("id"),
            "private": settings.get("private"),
        },
        "sources": {name: _source(data, name) for name in assumptions.LABELS},
        "policy": _policy(data, policy, untriaged=untriaged),
        "coverage": coverage(records),
        "decisions": records,
        "interpretation": list(INTERPRETATION),
    }


def dumps(report: Json) -> str:
    """The report as JSON text: sorted keys, so two runs over the same pull compare equal."""
    return json.dumps(report, indent=2, sort_keys=True) + "\n"
