"""Test the assumptions a decision not to fix rests on, against the evidence one run read.

Whoever dismisses an alert or closes a Dependabot pull request can name what the decision
assumes, anywhere in their comment: `assumes: dev-only, no-fix`. Each run checks every named
assumption and finds it supported, contradicted or unknown. Evidence that could not be read,
or is too old to trust, makes an assumption unknown, never supported.

This module reads evidence only through `Evidence` and `Covered`, so it does not depend on
where the evidence came from.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Protocol

if TYPE_CHECKING:
    from collections.abc import Callable
    from datetime import datetime

    Test = Callable[["Covered", "Evidence"], tuple[str, str]]

Json = dict[str, Any]

SUPPORTED, CONTRADICTED, UNKNOWN = "supported", "contradicted", "unknown"
REFERENCE = re.compile(
    r"\bassumes?\s*:\s*([a-z0-9][a-z0-9-]*(?:\s*,\s*[a-z0-9][a-z0-9-]*)*)", re.IGNORECASE
)
DEPS_DEV = re.compile(r"\(deps-dev\)", re.IGNORECASE)
DEPS = re.compile(r"\(deps\)", re.IGNORECASE)
LABELS = {
    "dependabot_alerts": "Dependabot alerts",
    "dependabot_prs": "Dependabot pull requests",
    "code_scanning_alerts": "code scanning alerts",
    "secret_scanning_alerts": "secret scanning alerts",
    "sbom": "the dependency graph (SBOM)",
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


@dataclass(frozen=True)
class Check:
    """One assumption, tested."""

    name: str
    status: str  # supported, contradicted or unknown
    evidence: str  # what was found, in a phrase
    trigger: str | None = None  # why it needs another look; None when supported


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
        names += [n.strip().lower() for n in match.group(1).split(",")]
    return list(dict.fromkeys(names))


def _alert_name(a: Json) -> str:
    adv = a.get("security_advisory") or {}
    return str(adv.get("ghsa_id") or adv.get("cve_id") or f"alert {a.get('number', '?')}")


def _package(a: Json) -> str:
    return str(((a.get("dependency") or {}).get("package") or {}).get("name") or "?")


def _scope(a: Json) -> str | None:
    scope = (a.get("dependency") or {}).get("scope")
    return str(scope).lower() if scope else None


def _dev_only(c: Covered, ev: Evidence) -> tuple[str, str]:
    alerts = c.alerts or [a for eco, name in c.packages for a in ev.alerts_for(eco, name)]
    if alerts:
        runtime = [a for a in alerts if _scope(a) == "runtime"]
        if runtime:
            a = runtime[0]
            return CONTRADICTED, f"{_package(a)} is a runtime dependency ({_alert_name(a)})"
        if all(_scope(a) == "development" for a in alerts):
            return SUPPORTED, "every alert for it is development-scoped"
    for p in reversed(c.prs):  # the newest title is the most current
        title = str(p.get("title") or "")
        if DEPS_DEV.search(title):
            return SUPPORTED, f"Dependabot titles #{p['number']} as a development dependency"
        if DEPS.search(title):
            return CONTRADICTED, f"Dependabot titles #{p['number']} as a production dependency"
    return UNKNOWN, "nothing read says whether it is a development dependency"


def _packages(c: Covered) -> list[tuple[str, str]]:
    found = c.packages or [
        (
            str(((a.get("dependency") or {}).get("package") or {}).get("ecosystem") or ""),
            _package(a),
        )
        for a in c.alerts
    ]
    return list(dict.fromkeys(found))


def _not_installed(c: Covered, ev: Evidence) -> tuple[str, str]:
    packages = _packages(c)
    if not packages:
        return UNKNOWN, "no package is known for this decision"
    for eco, name in packages:
        if have := ev.installed(eco, name):
            return CONTRADICTED, f"{name} {have} is installed"
    return SUPPORTED, "the SBOM lists none of " + ", ".join(name for _, name in packages)


def _no_fix(c: Covered, _ev: Evidence) -> tuple[str, str]:
    for a in c.alerts:
        fix = ((a.get("security_vulnerability") or {}).get("first_patched_version") or {}).get(
            "identifier"
        )
        if fix:
            return CONTRADICTED, f"{_alert_name(a)} is fixed in {fix}"
    return SUPPORTED, "no fixed version is published"


def _low_exploitation(c: Covered, ev: Evidence) -> tuple[str, str]:
    scored = [(ev.epss(a), a) for a in c.alerts]
    if missing := [a for s, a in scored if s is None]:
        return UNKNOWN, f"GitHub has no EPSS score for {_alert_name(missing[0])}"
    top, a = max(((s or 0.0, a) for s, a in scored), key=lambda x: x[0], default=(0.0, None))
    if a is not None and top >= ev.epss_threshold:
        return CONTRADICTED, (
            f"{_alert_name(a)}: EPSS {top:.0%}, at or above the {ev.epss_threshold:.0%} threshold"
        )
    return SUPPORTED, f"every EPSS score is below the {ev.epss_threshold:.0%} threshold"


def _secret_inactive(c: Covered, _ev: Evidence) -> tuple[str, str]:
    validity = {str(a.get("validity") or "unknown").lower() for a in c.alerts}
    if "active" in validity:
        return CONTRADICTED, "GitHub's validity check says it still works"
    if validity == {"inactive"}:
        return SUPPORTED, "GitHub's validity check says it no longer works"
    return UNKNOWN, "GitHub cannot check whether it still works"


DEPENDABOT = frozenset({"dependabot_alerts", "dependabot_prs"})
BUILTINS: dict[str, Builtin] = {
    "dev-only": Builtin("only a development dependency is affected", DEPENDABOT, None, _dev_only),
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


def check_one(name: str, c: Covered, ev: Evidence) -> Check:
    """Test one named assumption for one decision."""
    builtin = BUILTINS.get(name)
    if builtin is None:
        known = ", ".join(BUILTINS)
        return Check(
            name, UNKNOWN, f"not a known assumption (known: {known})", "assumption_unverifiable"
        )
    if c.source not in builtin.applies_to:
        kind = KINDS.get(c.source, c.source)
        return Check(name, UNKNOWN, f"cannot be tested for {kind}", "assumption_unverifiable")
    needs = builtin.needs or c.source
    label = LABELS.get(needs, needs)
    if needs in ev.unavailable:
        why = ev.unavailable[needs]
        return Check(name, UNKNOWN, f"{label} could not be read ({why})", "evidence_unavailable")
    read_at = ev.read_at.get(needs)
    age = (ev.now - read_at).days if read_at else None
    if age is None or age > ev.max_age_days:
        seen = f"is {age} days old" if age is not None else "has no date"
        return Check(
            name,
            UNKNOWN,
            f"{label} {seen}; evidence older than {ev.max_age_days} days is not trusted",
            "evidence_stale",
        )
    status, evidence = builtin.test(c, ev)
    trigger = {CONTRADICTED: "assumption_contradicted", UNKNOWN: "assumption_unverifiable"}
    return Check(name, status, evidence, trigger.get(status))


def check(reason: str, c: Covered, ev: Evidence) -> list[Check]:
    """Test every assumption a decision's reason names."""
    return [check_one(name, c, ev) for name in references(reason)]
