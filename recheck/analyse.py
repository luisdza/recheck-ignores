"""Find the decisions not to fix in pulled GitHub data, and those whose reason may not hold.

A decision is explicit (a person dismissed an alert, or closed a Dependabot pull request) or
implicit (an alert left open). Each one gets the triggers that ask a person to look again;
nothing here changes anything on GitHub.
"""

from __future__ import annotations

import math
import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any
from urllib.parse import quote

Json = dict[str, Any]  # one object from a GitHub API response
Trigger = tuple[str, str]  # (trigger, explanation)
Update = tuple[str, str, str]  # (package, from version, to version)
VersionKey = tuple[Any, ...]  # sorts like the versions it was parsed from

BUMP = re.compile(r"bump (\S+) from (\S+) to (\S+)", re.IGNORECASE)
GROUP = re.compile(r"\bbump the\b.*\bgroup\b", re.IGNORECASE)
GROUP_COUNT = re.compile(r"\bwith (\d+) updates?\b", re.IGNORECASE)
GROUP_UPDATE = re.compile(r"^Updates `([^`\s]+)` from (\S+) to (\S+)\s*$", re.IGNORECASE)
DETAILS_TAG = re.compile(r"</?details(?:\s[^>]*)?>", re.IGNORECASE)
FENCE = re.compile(r"^(`{3,}|~{3,})")
VERSION = re.compile(
    r"v?(\d+(?:\.\d+){0,4})(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?", re.IGNORECASE
)
SEVERITIES = ("critical", "high", "medium", "low")
COMMENTS_FETCHED = 20  # github_pull.PRS_QUERY reads the last 20 comments of each pull request


@dataclass
class Policy:
    """When a decision asks for another look."""

    review_days: int = 90  # every explicit decision is looked at again after this
    sla_days: dict[str, int] = field(
        default_factory=lambda: {"critical": 7, "high": 30, "medium": 90, "low": 180}
    )
    epss: float = 0.1  # EPSS probability (0-1) that counts as likely exploitation

    def __post_init__(self) -> None:
        """Reject settings that would silently flag everything, or nothing."""
        review_days: object = self.review_days
        threshold: object = self.epss  # not `epss`, which would hide the epss() function
        if isinstance(review_days, bool) or not isinstance(review_days, int):
            raise TypeError("review-days must be a positive integer")
        if review_days < 1:
            raise ValueError("review-days must be a positive integer")
        if isinstance(threshold, bool) or not isinstance(threshold, (int, float)):
            raise TypeError("epss must be a number between 0 and 1")
        if not math.isfinite(threshold) or not 0 <= threshold <= 1:
            raise ValueError("epss must be a number between 0 and 1")


@dataclass
class Decision:
    """One decision not to fix, and why it may need another look."""

    id: str  # stable across runs, e.g. dependabot-alert-12
    source: str  # the pulled source it came from
    subject: str
    url: str
    decided_by: str | None  # None: nobody decided; it was left open
    decided_at: datetime
    reason: str
    triggers: list[Trigger] = field(default_factory=list)


def ts(text: str | None) -> datetime | None:
    """Parse a GitHub timestamp, or None when there is none."""
    return datetime.fromisoformat(text.replace("Z", "+00:00")) if text else None


def when(text: str | None) -> datetime:
    """Parse a timestamp GitHub always sends, and say so plainly if it did not."""
    parsed = ts(text)
    if parsed is None:
        raise ValueError("GitHub sent no timestamp where one is required")
    return parsed


def version(v: str | None) -> VersionKey | None:
    """Return a sortable key for a version like 1.2.3 or v2.0.0-rc.1, or None."""
    m = VERSION.fullmatch((v or "").strip())
    if not m:
        return None
    parts = [int(part) for part in m.group(1).split(".")]
    release = tuple((parts + [0] * 5)[:5])
    if not m.group(2):
        return release, (1, ())
    prerelease = tuple(
        (0, int(part)) if part.isdigit() else (1, part.lower()) for part in m.group(2).split(".")
    )
    return release, (0, prerelease)


def epss(alert: Json) -> float | None:
    """Return the advisory's EPSS probability (0-1), or None if GitHub has none."""
    e = alert["security_advisory"].get("epss")
    e = e[0] if isinstance(e, list) and e else e
    try:
        return float(e["percentage"]) if isinstance(e, dict) else None
    except (KeyError, TypeError, ValueError):
        return None


def severity(alert: Json) -> str:
    """Return the alert's severity in lower case, or an empty string."""
    found = (
        alert["security_vulnerability"].get("severity")
        or alert["security_advisory"].get("severity")
        or ""
    )
    return str(found).lower()


def ghsa(alert: Json) -> str:
    """Return the alert's GitHub advisory ID."""
    return str(alert["security_advisory"]["ghsa_id"])


def group_body_updates(body: str) -> list[Update]:
    """Read the `Updates x from a to b` lines of a grouped pull request's body.

    Lines inside code fences and <details> blocks are skipped: they quote release notes,
    which may contain lines that look like updates.
    """
    updates: list[Update] = []
    details_depth = 0
    fence: str | None = None
    for line in body.splitlines():
        if details_depth == 0 and (marker := FENCE.match(line.strip())):
            token = marker.group(1)
            if fence is None:
                fence = token
            elif token[0] == fence[0] and len(token) >= len(fence):
                fence = None
            continue
        if fence is not None:
            continue
        if details_depth == 0 and (m := GROUP_UPDATE.fullmatch(line)):
            name, old, new = m.groups()
            updates.append((name, old, new))
        for tag in DETAILS_TAG.finditer(line):
            details_depth = max(0, details_depth + (-1 if tag.group().startswith("</") else 1))
    return updates


def pr_updates(pr: Json) -> tuple[list[Update], bool]:
    """Return package updates and whether a grouped PR has incomplete evidence."""
    if m := BUMP.search(pr["title"]):
        name, old, new = m.groups()
        return [(name, old, new)], False
    if not GROUP.search(pr["title"]):
        return [], False

    body = pr.get("body") or ""
    updates = group_body_updates(body)
    count = GROUP_COUNT.search(pr["title"]) or GROUP_COUNT.search(body.split("\n", 1)[0])
    names = [name.lower() for name, _, _ in updates]
    incomplete = count is None or not updates or len(updates) != int(count.group(1))
    return updates, incomplete or len(names) != len(set(names))


def installed_versions(sbom: Json) -> dict[str, str]:
    """Package name -> the oldest installed version, from the dependency graph's SPDX SBOM."""
    found: dict[str, str] = {}
    for p in sbom.get("packages", []):
        name, v = p.get("name", "").split(":")[-1].lower(), p.get("versionInfo")
        if v and (name not in found or (version(v) or ()) < (version(found[name]) or ())):
            found[name] = v
    return found


def available(data: Json, source: str) -> bool:
    """Whether a source was read in this pull, rather than refused or missing."""
    return isinstance(data.get(source), list) or (
        source == "sbom" and "packages" in data.get(source, {})
    )


def closed_by_person(pr: Json) -> bool:
    """Whether a person, not Dependabot, closed the pull request without merging it."""
    return pr["state"] == "CLOSED" and bool(pr["closedBy"]) and not pr["closedByBot"]


class Rules:
    """The triggers, judged as of one moment under one policy."""

    def __init__(self, policy: Policy, now: datetime, alerts: list[Json]) -> None:
        """Index the alerts not yet fixed by package, to spot advisories newer than a decision."""
        self.policy, self.now = policy, now
        self.advisories: defaultdict[str, list[Json]] = defaultdict(list)
        for a in alerts:
            if a["state"] in ("open", "dismissed"):
                self.advisories[a["dependency"]["package"]["name"].lower()].append(a)

    def age(self, since: datetime) -> int:
        """Whole days from `since` to now."""
        return (self.now - since).days

    def review_due(self, d: Decision) -> None:
        """Flag an explicit decision older than the review period."""
        if d.decided_by and self.age(d.decided_at) > self.policy.review_days:
            d.triggers.append(
                (
                    "review_due",
                    (
                        f"decided {self.age(d.decided_at)} days ago; "
                        f"decisions are rechecked every {self.policy.review_days} days"
                    ),
                )
            )

    def no_reason(self, d: Decision, comment: str | None, how: str) -> None:
        """Flag a decision recorded without a comment."""
        if not comment:
            d.triggers.append(("no_reason", f"{how} without a comment"))

    def past_due(self, d: Decision, items: list[tuple[str, str, datetime]]) -> None:
        """Flag the oldest item left open past its severity's limit.

        Args:
            d: the decision to flag.
            items: (what, severity, opened) for each alert behind the decision.
        """
        late = [
            (what, sev, opened)
            for what, sev, opened in items
            if sev in self.policy.sla_days and self.age(opened) > self.policy.sla_days[sev]
        ]
        if late:
            what, sev, opened = min(late, key=lambda i: i[2])
            more = f" ({len(late) - 1} more past their limit)" if len(late) > 1 else ""
            d.triggers.append(
                (
                    "past_due",
                    (
                        f"{what}{sev} and open {self.age(opened)} days; "
                        f"the limit is {self.policy.sla_days[sev]}{more}"
                    ),
                )
            )

    def new_advisory(self, d: Decision, pkg: str, skip: int | None = None) -> None:
        """Flag advisories for the same package that arrived after the decision."""
        newer = [
            a
            for a in self.advisories[pkg.lower()]
            if a["number"] != skip and when(a["created_at"]) > d.decided_at
        ]
        if newer:
            d.triggers.append(
                (
                    "new_advisory",
                    "since then: " + "; ".join(f"{ghsa(a)} ({severity(a)})" for a in newer),
                )
            )

    def likely_exploited(self, d: Decision, alerts: list[Json]) -> None:
        """Flag the alert most likely to be exploited, if any reaches the EPSS threshold."""
        scored = [(s, a) for a in alerts if (s := epss(a)) is not None and s >= self.policy.epss]
        if scored:
            s, a = max(scored, key=lambda x: x[0])
            d.triggers.append(
                ("likely_exploited", f"{ghsa(a)}: EPSS {s:.0%} chance of exploitation in 30 days")
            )


def dismissed_dependabot_alerts(rules: Rules, alerts: list[Json]) -> list[Decision]:
    """One decision per alert a person dismissed."""
    found = []
    for a in sorted(alerts, key=lambda a: a["number"]):
        if a["state"] != "dismissed":
            continue  # auto_dismissed is a Dependabot rule, not a person
        adv, pkg, comment = (
            a["security_advisory"],
            a["dependency"]["package"]["name"],
            a.get("dismissed_comment"),
        )
        d = Decision(
            f"dependabot-alert-{a['number']}",
            "dependabot_alerts",
            f"{pkg} ({adv.get('cve_id') or ghsa(a)}, {severity(a)})",
            a["html_url"],
            (a.get("dismissed_by") or {}).get("login") or "unknown",
            when(a["dismissed_at"]),
            f"dismissed as {a.get('dismissed_reason')}: {comment or 'no comment'}",
        )
        rules.no_reason(d, comment, "dismissed")
        rules.review_due(d)
        rules.new_advisory(d, pkg, skip=a["number"])
        rules.likely_exploited(d, [a])
        found.append(d)
    return found


def open_alerts_reason(pr: Json | None, fix: str | None) -> str:
    """Say what stands between a package's open alerts and a fix."""
    if pr is not None:
        if GROUP.search(pr["title"]):
            return f"open; pull request #{pr['number']} includes this package"
        return f"open; pull request #{pr['number']} would fix it"
    if fix:
        return f"open; no matching pull request identified; all fixed by {fix}"
    return "open; no fixed version is published"


def open_dependabot_alerts(rules: Rules, alerts: list[Json], prs: list[Json]) -> list[Decision]:
    """One decision per package with open alerts: one upgrade usually fixes them all."""
    open_prs = {
        name.lower(): p for p in prs if p["state"] == "OPEN" for name, _, _ in pr_updates(p)[0]
    }
    by_pkg: defaultdict[tuple[str, str], list[Json]] = defaultdict(list)
    for a in alerts:
        if a["state"] == "open":
            package = a["dependency"]["package"]
            by_pkg[package["ecosystem"], package["name"]].append(a)
    found = []
    for (ecosystem, pkg), group in sorted(by_pkg.items()):
        group.sort(key=lambda a: a["created_at"])
        worst = min(
            (severity(a) for a in group),
            key=lambda s: SEVERITIES.index(s) if s in SEVERITIES else len(SEVERITIES),
        )
        fixes = [
            f
            for a in group
            if (
                f := (a["security_vulnerability"].get("first_patched_version") or {}).get(
                    "identifier"
                )
            )
        ]
        fix = max(fixes, key=lambda f: version(f) or ()) if fixes else None
        first_url: str = group[0]["html_url"]
        url = (
            first_url
            if len(group) == 1
            else first_url.rsplit("/", 1)[0] + "?q=" + quote(f"is:open package:{pkg}")
        )
        d = Decision(
            f"dependabot-package-{ecosystem}-{pkg}",
            "dependabot_alerts",
            f"{pkg}: {len(group)} open alert{'s' if len(group) > 1 else ''}, worst {worst}",
            url,
            None,
            when(group[0]["created_at"]),
            open_alerts_reason(open_prs.get(pkg.lower()), fix),
        )
        rules.past_due(d, [(f"{ghsa(a)} is ", severity(a), when(a["created_at"])) for a in group])
        rules.likely_exploited(d, group)
        found.append(d)
    return found


@dataclass
class HeldBack:
    """One package a closed Dependabot pull request held back."""

    name: str
    old: str
    new: str
    have: str | None  # the installed version, from the SBOM
    later: list[tuple[Json, str]]  # (pull request, version it proposes), opened after this one


def held_packages(
    prs: list[Json], installed: dict[str, str]
) -> tuple[defaultdict[int, list[HeldBack]], dict[int, Json]]:
    """Find the packages each person-closed pull request still holds back.

    Only the latest closed pull request per package counts, and only while nothing newer was
    merged and the old version is still installed.

    Returns:
        The held-back packages by pull request number, and the closed grouped pull requests
        whose package details could not be read in full, by number.
    """
    by_pkg: defaultdict[str, list[tuple[Json, str, str, str]]] = defaultdict(list)
    incomplete: dict[int, Json] = {}
    for p in prs:
        updates, missing = pr_updates(p)
        if missing and closed_by_person(p):
            incomplete[p["number"]] = p
        for name, old, new in updates:
            by_pkg[name.lower()].append((p, name, old, new))

    active: defaultdict[int, list[HeldBack]] = defaultdict(list)
    for pkg, items in sorted(by_pkg.items()):
        items.sort(key=lambda i: when(i[0]["createdAt"]))
        held = [i for i in items if closed_by_person(i[0])]
        if not held:
            continue
        p, name, old, new = held[-1]
        later = [(i[0], i[3]) for i in items if when(i[0]["createdAt"]) > when(p["createdAt"])]
        have = installed.get(pkg)
        have_key, new_key = version(have), version(new)
        if any(q["state"] == "MERGED" for q, _ in later) or (
            have_key and new_key and have_key >= new_key
        ):
            continue
        active[p["number"]].append(HeldBack(name, old, new, have, later))
    return active, incomplete


def held_back_decision(
    rules: Rules, p: Json, entries: list[HeldBack], *, grouped_gap: bool
) -> Decision:
    """The decision behind one closed pull request, with its triggers."""
    said = [c["body"].strip() for c in p["comments"] if c["author"] == p["closedBy"]]
    ignored = any(c["body"].lstrip().startswith("@dependabot ignore") for c in p["comments"])
    reason = said[-1] if said else "closed without a comment"
    if ignored:
        reason += " (Dependabot told to ignore it, so no newer pull request will come)"
    if len(p["comments"]) >= COMMENTS_FETCHED:
        reason += " (closure comment evidence may be truncated; verify on GitHub)"
    subjects = [f"{h.name} held at {h.have or h.old}, not {h.new}" for h in entries]
    d = Decision(
        f"dependabot-pr-{p['number']}",
        "dependabot_prs",
        "; ".join(subjects) or "grouped update with unavailable package details",
        p["url"],
        p["closedBy"],
        ts(p["closedAt"]) or when(p["createdAt"]),
        reason,
    )
    rules.no_reason(d, said[-1] if said else None, "closed")
    rules.review_due(d)
    if grouped_gap:
        d.triggers.append(
            (
                "group_details_unavailable",
                (
                    "some grouped update details could not be reliably assessed; "
                    "review the pull request"
                ),
            )
        )
    grouped = bool(GROUP.search(p["title"]))
    for h in entries:
        newer = [(q, v) for q, v in h.later if when(q["createdAt"]) > d.decided_at]
        if newer:
            prefix = f"{h.name}: " if grouped else ""
            q, proposed = newer[-1]
            d.triggers.append(
                ("newer_version", f"{prefix}Dependabot #{q['number']} proposes {proposed}")
            )
        before = len(d.triggers)
        rules.new_advisory(d, h.name)
        if len(d.triggers) > before and grouped:
            trigger, why = d.triggers[-1]
            d.triggers[-1] = (trigger, f"{h.name}: {why}")
    return d


def held_back_updates(rules: Rules, prs: list[Json], installed: dict[str, str]) -> list[Decision]:
    """One decision per Dependabot pull request a person closed that still holds a package back."""
    active, incomplete = held_packages(prs, installed)
    by_number = {p["number"]: p for p in prs}
    return [
        held_back_decision(
            rules, by_number[number], active[number], grouped_gap=number in incomplete
        )
        for number in sorted(active.keys() | incomplete.keys())
    ]


def code_scanning(rules: Rules, alerts: list[Json]) -> list[Decision]:
    """Alerts a person dismissed, and open security alerts."""
    found = []
    for a in sorted(alerts, key=lambda a: a["number"]):
        rule = a.get("rule") or {}
        sev = rule.get("security_severity_level")
        where = ((a.get("most_recent_instance") or {}).get("location") or {}).get("path", "?")
        subject = f"{rule.get('id', '?')} in {where}" + (f" ({sev})" if sev else "")
        if a["state"] == "dismissed":
            comment = a.get("dismissed_comment")
            d = Decision(
                f"code-scanning-{a['number']}",
                "code_scanning_alerts",
                subject,
                a["html_url"],
                (a.get("dismissed_by") or {}).get("login") or "unknown",
                when(a["dismissed_at"]),
                f"dismissed as {a.get('dismissed_reason')}: {comment or 'no comment'}",
            )
            rules.no_reason(d, comment, "dismissed")
            rules.review_due(d)
        elif a["state"] == "open" and sev:
            d = Decision(
                f"code-scanning-{a['number']}",
                "code_scanning_alerts",
                subject,
                a["html_url"],
                None,
                when(a["created_at"]),
                "open",
            )
            rules.past_due(d, [("", sev, d.decided_at)])
        else:
            continue
        found.append(d)
    return found


def secret_scanning(rules: Rules, alerts: list[Json]) -> list[Decision]:
    """Every open alert, and every one closed without revoking the secret."""
    found = []
    for a in sorted(alerts, key=lambda a: a["number"]):
        subject = a.get("secret_type_display_name") or a.get("secret_type", "secret")
        validity = a.get("validity", "unknown")
        if a["state"] == "open":
            d = Decision(
                f"secret-scanning-{a['number']}",
                "secret_scanning_alerts",
                subject,
                a["html_url"],
                None,
                when(a["created_at"]),
                "open",
            )
            d.triggers.append(
                (
                    "secret_open",
                    f"open {rules.age(d.decided_at)} days; GitHub says it is {validity}",
                )
            )
        elif a.get("resolution") != "revoked":
            comment = a.get("resolution_comment")
            d = Decision(
                f"secret-scanning-{a['number']}",
                "secret_scanning_alerts",
                subject,
                a["html_url"],
                (a.get("resolved_by") or {}).get("login") or "unknown",
                when(a["resolved_at"]),
                f"closed as {a.get('resolution')}: {comment or 'no comment'}",
            )
            if validity == "active":
                d.triggers.append(
                    ("secret_active", "closed without revoking, and GitHub says it still works")
                )
            rules.no_reason(d, comment, "closed")
            rules.review_due(d)
        else:
            continue
        found.append(d)
    return found


def analyse(
    data: Json, policy: Policy | None = None, now: datetime | None = None
) -> list[Decision]:
    """Every decision not to fix in one pull; those with triggers need another look."""

    def source(name: str) -> list[Json]:
        found: list[Json] = data[name] if available(data, name) else []
        return found

    alerts, prs = source("dependabot_alerts"), source("dependabot_prs")
    rules = Rules(policy or Policy(), now or when(data["pulled_at"]), alerts)
    installed = installed_versions(data["sbom"]) if available(data, "sbom") else {}
    return (
        dismissed_dependabot_alerts(rules, alerts)
        + open_dependabot_alerts(rules, alerts, prs)
        + held_back_updates(rules, prs, installed)
        + code_scanning(rules, source("code_scanning_alerts"))
        + secret_scanning(rules, source("secret_scanning_alerts"))
    )
