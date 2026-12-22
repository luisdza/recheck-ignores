"""Test the assumptions a decision not to fix rests on, against the evidence one run read.

Whoever dismisses an alert or closes a Dependabot pull request can name what the decision
assumes, anywhere in their comment: `assumes: dev-only, no-fix`. Each run checks every named
assumption and finds it supported, contradicted or unknown. Evidence that could not be read,
or is too old to trust, makes an assumption unknown, never supported.

A repository can also define its own assumptions, such as a compensating control many
exceptions rest on, in `.github/recheck-assumptions.json`. Nothing here can test a control, so
each definition carries an expiry. It remains an unverified attestation; after expiry every
decision that names it is due for review.

This module reads evidence only through `Evidence` and `Covered`, so it does not depend on
where the evidence came from.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from typing import TYPE_CHECKING, Any, NamedTuple, Protocol

from sbom import timestamp

if TYPE_CHECKING:
    from collections.abc import Callable

    Test = Callable[["Covered", "Evidence"], "Finding"]

Json = dict[str, Any]

SUPPORTED, CONTRADICTED, UNKNOWN = "supported", "contradicted", "unknown"

# Why a check came out as it did, as a code a program can count. The evidence report groups
# checks by these.
OUTCOMES = {
    "supported_by_observation": "current, applicable evidence read from GitHub supports the claim",
    "contradicted_by_observation": "current, applicable evidence read from GitHub contradicts it",
    "insufficient_evidence": "the source was read and is current, but does not establish the claim",
    "source_unavailable": "the source the check needs could not be read in this run",
    "stale_or_undated": "the evidence is older than allowed, in the future, or has no date",
    "attested_unverified": "a repository definition says so; recheck cannot test it",
    "attestation_expired": "a repository definition says so, and its expiry has passed",
    "invalid_definition": "the repository's definition of the assumption is wrong",
    "unknown_assumption": "the name is neither built in nor defined by the repository",
    "not_applicable": "the assumption cannot be tested for this kind of decision",
    "invalid_declaration": "the `assumes:` text is malformed or truncated",
    "incomplete_declaration": "the rationale may have been cut off, so a claim may be missing",
}
# How a check's evidence relates to the claim: read from a record, inferred from a title, a
# repository's own word, or nothing.
BASES = ("observed", "indirect", "attested", "absent")
PATH = ".github/recheck-assumptions.json"  # where a repository defines its own assumptions
SHARED = "shared_assumptions"  # the pulled source that holds that file
NAME = re.compile(r"^[a-z0-9][a-z0-9-]*$")
REFERENCE = re.compile(r"\bassumes?\s*:[ \t]*(.*?)(?=[.!?](?=\s|$)|;|\r?\n|$)", re.IGNORECASE)
DEPS_DEV = re.compile(r"\(deps-dev\)", re.IGNORECASE)
DEPS = re.compile(r"\(deps\)", re.IGNORECASE)
LABELS = {
    "dependabot_alerts": "Dependabot alerts",
    "dependabot_prs": "Dependabot pull requests",
    "code_scanning_alerts": "code scanning alerts",
    "secret_scanning_alerts": "secret scanning alerts",
    "sbom": "the dependency graph (SBOM)",
    SHARED: PATH,
}
KINDS = {
    "dependabot_alerts": "a Dependabot alert",
    "dependabot_prs": "a Dependabot pull request",
    "code_scanning_alerts": "a code scanning alert",
    "secret_scanning_alerts": "a secret scanning alert",
}


class Covered(Protocol):
    """What one decision covers, as the checks see it."""

    source: str  # the pulled source the decision came from
    alerts: list[Json]  # the alerts behind it
    packages: list[tuple[str, str]]  # (ecosystem, name) of the packages behind it
    prs: list[Json]  # the pull requests behind it, oldest first


@dataclass(frozen=True)
class Evidence:
    """What one run read, as the checks see it."""

    now: datetime
    max_age_days: int  # evidence older than this is not trusted
    epss_threshold: float
    read_at: dict[str, datetime]  # when each source's evidence was observed
    unavailable: dict[str, str]  # why each source that could not be read was refused
    installed: Callable[[str, str], str | None]  # (ecosystem, name) -> installed version
    alerts_for: Callable[[str, str], list[Json]]  # (ecosystem, name) -> its Dependabot alerts
    epss: Callable[[Json], float | None]  # an alert's EPSS probability, if GitHub has one
    shared: dict[str, Shared] = field(default_factory=dict)  # the repository's own assumptions
    shared_errors: dict[str, str] = field(default_factory=dict)  # names defined wrongly, and why


class Finding(NamedTuple):
    """What one built-in test found."""

    status: str  # supported, contradicted or unknown
    evidence: str  # what was found, in a phrase
    basis: str = "observed"  # one of BASES


@dataclass(frozen=True)
class Check:
    """One assumption, tested."""

    name: str
    status: str  # supported, contradicted or unknown
    evidence: str  # what was found, in a phrase
    trigger: str | None = None  # why it needs another look; None when supported
    code: str = "insufficient_evidence"  # why, as a key of OUTCOMES
    basis: str = "absent"  # how the evidence relates to the claim: one of BASES
    observed_at: datetime | None = None  # when the evidence was observed, if known


@dataclass(frozen=True)
class Shared:
    """An assumption a repository defines for itself, such as a compensating control."""

    name: str
    description: str
    owner: str | None
    expires: date


def _definition(name: str, raw: object) -> Shared:
    """One definition from the file, or a ValueError that says what is wrong with it."""
    if not NAME.match(name):
        raise ValueError("names are lowercase letters, digits and hyphens")
    if name in BUILTINS:
        raise ValueError("this name is built in and cannot be redefined")
    if not isinstance(raw, dict):
        raise TypeError("each definition is an object")
    description, owner, expires = raw.get("description"), raw.get("owner"), raw.get("expires")
    if not isinstance(description, str) or not description.strip():
        raise ValueError("description is required")
    if owner is not None and not isinstance(owner, str):
        raise TypeError("owner is a string")
    try:
        until = date.fromisoformat(str(expires))
    except ValueError:
        raise ValueError("expires is required, as YYYY-MM-DD") from None
    return Shared(name, description.strip(), owner, until)


def load_shared(text: str | None) -> tuple[dict[str, Shared], dict[str, str]]:
    """The repository's definitions, and why any are wrong; a file that won't parse raises.

    No file (None) defines nothing. The file maps each name to a definition:
    `{"waf-blocks-admin": {"description": "...", "owner": "platform", "expires": "2027-03-31"}}`
    """
    if text is None:
        return {}, {}
    try:
        raw = json.loads(text, object_pairs_hook=_unique_fields)
    except json.JSONDecodeError as exc:
        raise ValueError(f"line {exc.lineno}: {exc.msg}") from None
    if not isinstance(raw, dict):
        raise TypeError(f"{PATH} must be a JSON object of name to definition")
    defined: dict[str, Shared] = {}
    errors: dict[str, str] = {}
    for name, definition in raw.items():
        result = _definition_or_error(name, definition)
        if isinstance(result, Shared):
            defined[name] = result
        else:
            errors[name] = result
    return defined, errors


def _unique_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """Reject ambiguous duplicate JSON definitions or properties."""
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate shared assumption definition or field")
        result[key] = value
    return result


def _definition_or_error(name: str, raw: object) -> Shared | str:
    try:
        return _definition(name, raw)
    except (TypeError, ValueError) as exc:
        return str(exc)


@dataclass(frozen=True)
class Builtin:
    """An assumption recheck knows how to test."""

    meaning: str
    applies_to: frozenset[str]  # the sources of the decisions it can be tested for
    needs: str | None  # the source its evidence comes from; None: the decision's own
    test: Test


def references(reason: str) -> list[str]:
    """The assumption names a reason refers to, lowercased, first mention first."""
    names: list[str] = []
    for match in REFERENCE.finditer(reason):
        names += [
            n.strip().lower()
            for n in match.group(1).split(",")
            if NAME.fullmatch(n.strip().lower())
        ]
    return list(dict.fromkeys(names))


def _alert_name(a: Json) -> str:
    adv = a.get("security_advisory") or {}
    return str(adv.get("ghsa_id") or adv.get("cve_id") or f"alert {a.get('number', '?')}")


def _package(a: Json) -> str:
    return str(((a.get("dependency") or {}).get("package") or {}).get("name") or "?")


def _scope(a: Json) -> str | None:
    scope = (a.get("dependency") or {}).get("scope")
    return str(scope).lower() if scope else None


def _dev_only(c: Covered, ev: Evidence) -> Finding:
    packages = _packages(c)
    groups = [ev.alerts_for(eco, name) for eco, name in packages if eco and name != "?"]
    alerts = [*c.alerts, *(a for group in groups for a in group)]
    if alerts:
        runtime = [a for a in alerts if _scope(a) == "runtime"]
        if runtime:
            a = runtime[0]
            return Finding(
                CONTRADICTED, f"{_package(a)} is a runtime dependency ({_alert_name(a)})"
            )
        if (
            c.source == "dependabot_alerts"
            and packages
            and len(groups) == len(packages)
            and all(groups)
            and all(_scope(a) == "development" for a in alerts)
        ):
            return Finding(SUPPORTED, "every observed alert for it is development-scoped")
    for p in reversed(c.prs):  # the newest title is the most current
        title = str(p.get("title") or "")
        if DEPS_DEV.search(title):
            return Finding(
                UNKNOWN,
                (
                    f"Dependabot titled #{p['number']} as a development dependency; "
                    "current scope is unverified"
                ),
                "indirect",
            )
        if DEPS.search(title):
            return Finding(
                CONTRADICTED,
                f"Dependabot titles #{p['number']} as a production dependency",
                "indirect",
            )
    return Finding(UNKNOWN, "nothing read says whether it is a development dependency", "absent")


def _packages(c: Covered) -> list[tuple[str, str]]:
    found = c.packages or [
        (
            str(((a.get("dependency") or {}).get("package") or {}).get("ecosystem") or ""),
            _package(a),
        )
        for a in c.alerts
    ]
    return list(dict.fromkeys(found))


def _not_installed(c: Covered, ev: Evidence) -> Finding:
    packages = _packages(c)
    if not packages:
        return Finding(UNKNOWN, "no package is known for this decision", "absent")
    for eco, name in packages:
        if have := ev.installed(eco, name):
            return Finding(CONTRADICTED, f"{name} {have} is installed")
    return Finding(
        UNKNOWN,
        "the observed dependency graph does not establish absence of "
        + ", ".join(name for _, name in packages),
    )


def _no_fix(c: Covered, ev: Evidence) -> Finding:
    missing = not c.alerts
    for a in c.alerts:
        vulnerability = a.get("security_vulnerability") or {}
        package = (a.get("dependency") or {}).get("package")
        if (
            not package
            or vulnerability.get("package") != package
            or "first_patched_version" not in vulnerability
        ):
            missing = True
            continue
        patch = vulnerability["first_patched_version"]
        fix = patch.get("identifier") if isinstance(patch, dict) else None
        if isinstance(fix, str) and fix.strip():
            return Finding(CONTRADICTED, f"{_alert_name(a)} is fixed in {fix}")
        observed = timestamp((a.get("security_advisory") or {}).get("updated_at"))
        if (
            patch is not None
            or observed is None
            or not timedelta(0) <= ev.now - observed <= timedelta(days=ev.max_age_days)
        ):
            missing = True
    if missing:
        return Finding(UNKNOWN, "applicable patched-version evidence is incomplete")
    return Finding(SUPPORTED, "the applicable advisory records no published fixed version")


def _low_exploitation(c: Covered, ev: Evidence) -> Finding:
    scored = [(ev.epss(a), a) for a in c.alerts]
    top, a = max(((s or 0.0, a) for s, a in scored), key=lambda x: x[0], default=(0.0, None))
    if a is not None and top >= ev.epss_threshold:
        return Finding(
            CONTRADICTED,
            f"{_alert_name(a)}: EPSS {top:.0%}, at or above the {ev.epss_threshold:.0%} threshold",
        )
    if not scored or any(s is None for s, _ in scored):
        return Finding(
            UNKNOWN, "one or more applicable EPSS scores are missing, invalid or undated"
        )
    return Finding(SUPPORTED, f"every EPSS score is below the {ev.epss_threshold:.0%} threshold")


def _secret_inactive(c: Covered, ev: Evidence) -> Finding:
    validity = {str(a.get("validity") or "unknown").lower() for a in c.alerts}
    if "active" in validity:
        return Finding(CONTRADICTED, "GitHub's validity check says it still works")
    if validity == {"inactive"}:
        if all(
            (observed := timestamp(a.get("validity_checked_at"))) is not None
            and timedelta(0) <= ev.now - observed <= timedelta(days=ev.max_age_days)
            for a in c.alerts
        ):
            return Finding(SUPPORTED, "GitHub reports a dated inactive validity observation")
        return Finding(
            UNKNOWN, "GitHub reports inactive validity; the validity observation time is unknown"
        )
    return Finding(UNKNOWN, "GitHub cannot check whether it still works")


DEPENDABOT = frozenset({"dependabot_alerts", "dependabot_prs"})
BUILTINS: dict[str, Builtin] = {
    "dev-only": Builtin(
        "only a development dependency is affected", DEPENDABOT, "dependabot_alerts", _dev_only
    ),
    "not-installed": Builtin("the package is not installed", DEPENDABOT, "sbom", _not_installed),
    "no-fix": Builtin(
        "no fixed version is published", frozenset({"dependabot_alerts"}), None, _no_fix
    ),
    "low-exploitation": Builtin(
        "the EPSS score is below the threshold",
        frozenset({"dependabot_alerts"}),
        None,
        _low_exploitation,
    ),
    "secret-inactive": Builtin(
        "the secret no longer works",
        frozenset({"secret_scanning_alerts"}),
        None,
        _secret_inactive,
    ),
}


def _stale(name: str, needs: str, ev: Evidence) -> Check | None:
    """Unknown, if the evidence a check needs could not be read or is too old to trust."""
    label = LABELS.get(needs, needs)
    if needs in ev.unavailable:
        why = ev.unavailable[needs]
        return Check(
            name,
            UNKNOWN,
            f"{label} could not be read ({why})",
            "evidence_unavailable",
            "source_unavailable",
            "absent",
        )
    read_at = ev.read_at.get(needs)
    elapsed = ev.now - read_at if read_at else None
    age = elapsed.days if elapsed is not None else None
    if elapsed is None or elapsed < timedelta(0) or elapsed > timedelta(days=ev.max_age_days):
        seen = f"is {age} days old" if age is not None else "has no date"
        return Check(
            name,
            UNKNOWN,
            f"{label} {seen}; evidence older than {ev.max_age_days} days is not trusted",
            "evidence_stale",
            "stale_or_undated",
            "observed",
            read_at,
        )
    return None


def check_shared(name: str, ev: Evidence) -> Check:
    """Evaluate the expiry of a recorded, unverified repository assumption."""
    if name in ev.shared_errors:
        why = ev.shared_errors[name]
        return Check(
            name,
            UNKNOWN,
            f"defined wrongly in {PATH}: {why}",
            "assumption_unverifiable",
            "invalid_definition",
            "absent",
        )
    if name not in ev.shared:
        if SHARED in ev.unavailable:
            return _stale(name, SHARED, ev) or Check(name, UNKNOWN, PATH)
        known = ", ".join([*BUILTINS, *sorted(ev.shared)])
        return Check(
            name,
            UNKNOWN,
            f"not a known assumption (known: {known})",
            "assumption_unverifiable",
            "unknown_assumption",
            "absent",
        )
    if stale := _stale(name, SHARED, ev):
        return stale
    s = ev.shared[name]
    owner = f", owned by {s.owner}," if s.owner else ""
    if s.expires < ev.now.date():
        return Check(
            name,
            UNKNOWN,
            f"recorded{owner} until {s.expires:%Y-%m-%d}, now expired: confirm it still holds",
            "review_due",
            "attestation_expired",
            "attested",
            ev.read_at.get(SHARED),
        )
    return Check(
        name,
        UNKNOWN,
        f"{s.description} (attested{owner} until {s.expires:%Y-%m-%d}; unverified)",
        "assumption_unverifiable",
        "attested_unverified",
        "attested",
        ev.read_at.get(SHARED),
    )


def check_one(name: str, c: Covered, ev: Evidence) -> Check:
    """Test one named assumption for one decision."""
    builtin = BUILTINS.get(name)
    if builtin is None:
        return check_shared(name, ev)
    if c.source not in builtin.applies_to:
        kind = KINDS.get(c.source, c.source)
        return Check(
            name,
            UNKNOWN,
            f"cannot be tested for {kind}",
            "assumption_unverifiable",
            "not_applicable",
            "absent",
        )
    if stale := _stale(name, builtin.needs or c.source, ev):
        return stale
    found = builtin.test(c, ev)
    trigger = {CONTRADICTED: "assumption_contradicted", UNKNOWN: "assumption_unverifiable"}
    code = {
        SUPPORTED: "supported_by_observation",
        CONTRADICTED: "contradicted_by_observation",
        UNKNOWN: "insufficient_evidence",
    }[found.status]
    seen = ev.read_at.get(builtin.needs or c.source)
    return Check(
        name, found.status, found.evidence, trigger.get(found.status), code, found.basis, seen
    )


def check(reason: str, c: Covered, ev: Evidence) -> list[Check]:
    """Test every assumption a decision's reason names."""
    checks = [check_one(name, c, ev) for name in references(reason)]
    declarations = [
        part.strip().lower()
        for match in REFERENCE.finditer(reason)
        for part in match.group(1).split(",")
    ]
    if any(not NAME.fullmatch(part) for part in declarations):
        checks.append(
            Check(
                "invalid-declaration",
                UNKNOWN,
                "malformed or truncated assumes declaration",
                "assumption_unverifiable",
                "invalid_declaration",
                "absent",
            )
        )
    return checks
