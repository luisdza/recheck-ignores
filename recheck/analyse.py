"""Find the decisions not to fix in pulled GitHub data, and the ones whose reason may no longer hold.

A decision is explicit (a person dismissed an alert, or closed a Dependabot pull request) or
implicit (an alert left open). Each one gets the triggers that ask a person to look again;
nothing here changes anything on GitHub.
"""
from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
import math
from urllib.parse import quote

BUMP = re.compile(r"bump (\S+) from (\S+) to (\S+)", re.IGNORECASE)
SEVERITIES = ("critical", "high", "medium", "low")


@dataclass
class Policy:
    """When a decision asks for another look."""
    review_days: int = 90     # every explicit decision is looked at again after this
    sla_days: dict = field(default_factory=lambda: {"critical": 7, "high": 30, "medium": 90, "low": 180})
    epss: float = 0.1         # EPSS probability (0-1) that counts as likely exploitation

    def __post_init__(self) -> None:
        if isinstance(self.review_days, bool) or not isinstance(self.review_days, int) or self.review_days < 1:
            raise ValueError("review-days must be a positive integer")
        if not isinstance(self.epss, (int, float)) or isinstance(self.epss, bool):
            raise ValueError("epss must be a number between 0 and 1")
        if not math.isfinite(float(self.epss)) or not 0 <= float(self.epss) <= 1:
            raise ValueError("epss must be a number between 0 and 1")


@dataclass
class Decision:
    """One decision not to fix, and why it may need another look."""
    id: str                   # stable across runs, e.g. dependabot-alert-12
    source: str               # the pulled source it came from
    subject: str
    url: str
    decided_by: str | None    # None: nobody decided; it was left open
    decided_at: datetime
    reason: str
    triggers: list = field(default_factory=list)   # [(trigger, explanation)]


def ts(text: str | None) -> datetime | None:
    return datetime.fromisoformat(text.replace("Z", "+00:00")) if text else None


def version(v: str | None) -> tuple | None:
    text = (v or "").strip()
    m = re.fullmatch(
        r"v?(\d+(?:\.\d+){0,4})(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?",
        text,
        re.IGNORECASE,
    )
    if not m:
        return None
    parts = [int(part) for part in m.group(1).split(".")]
    release = tuple((parts + [0] * 5)[:5])
    if not m.group(2):
        return release, (1, ())
    prerelease = tuple(
        (0, int(part)) if part.isdigit() else (1, part.lower())
        for part in m.group(2).split(".")
    )
    return release, (0, prerelease)


def epss(alert: dict) -> float | None:
    e = alert["security_advisory"].get("epss")
    e = e[0] if isinstance(e, list) and e else e
    try:
        return float(e["percentage"]) if isinstance(e, dict) else None
    except (KeyError, TypeError, ValueError):
        return None


def severity(alert: dict) -> str:
    return (alert["security_vulnerability"].get("severity") or alert["security_advisory"].get("severity") or "").lower()


def ghsa(alert: dict) -> str:
    return alert["security_advisory"]["ghsa_id"]


def installed_versions(sbom: dict) -> dict[str, str]:
    """Package name -> the oldest installed version, from the dependency graph's SPDX SBOM."""
    found: dict[str, str] = {}
    for p in sbom.get("packages", []):
        name, v = p.get("name", "").split(":")[-1].lower(), p.get("versionInfo")
        if v and (name not in found or (version(v) or ()) < (version(found[name]) or ())):
            found[name] = v
    return found


def available(data: dict, source: str) -> bool:
    return isinstance(data.get(source), list) or (source == "sbom" and "packages" in data.get(source, {}))


class Rules:
    """The triggers, judged as of one moment under one policy."""

    def __init__(self, policy: Policy, now: datetime, alerts: list):
        self.policy, self.now = policy, now
        self.advisories = defaultdict(list)   # package -> alerts not fixed, to spot newer ones
        for a in alerts:
            if a["state"] in ("open", "dismissed"):
                self.advisories[a["dependency"]["package"]["name"].lower()].append(a)

    def age(self, since: datetime) -> int:
        return (self.now - since).days

    def review_due(self, d: Decision) -> None:
        if d.decided_by and self.age(d.decided_at) > self.policy.review_days:
            d.triggers.append(("review_due", f"decided {self.age(d.decided_at)} days ago; "
                                             f"decisions are rechecked every {self.policy.review_days} days"))

    def no_reason(self, d: Decision, comment: str | None, how: str) -> None:
        if not comment:
            d.triggers.append(("no_reason", f"{how} without a comment"))

    def past_due(self, d: Decision, items: list[tuple[str, str, datetime]]) -> None:
        """items: (what, severity, opened); reports the oldest one past its limit."""
        late = [(what, sev, opened) for what, sev, opened in items
                if sev in self.policy.sla_days and self.age(opened) > self.policy.sla_days[sev]]
        if late:
            what, sev, opened = min(late, key=lambda i: i[2])
            more = f" ({len(late) - 1} more past their limit)" if len(late) > 1 else ""
            d.triggers.append(("past_due", f"{what}{sev} and open {self.age(opened)} days; "
                                           f"the limit is {self.policy.sla_days[sev]}{more}"))

    def new_advisory(self, d: Decision, pkg: str, skip: int | None = None) -> None:
        newer = [a for a in self.advisories[pkg.lower()] if a["number"] != skip and ts(a["created_at"]) > d.decided_at]
        if newer:
            d.triggers.append(("new_advisory", "since then: " + "; ".join(
                f"{ghsa(a)} ({severity(a)})" for a in newer)))

    def likely_exploited(self, d: Decision, alerts: list) -> None:
        scored = [(s, a) for a in alerts if (s := epss(a)) is not None and s >= self.policy.epss]
        if scored:
            s, a = max(scored, key=lambda x: x[0])
            d.triggers.append(("likely_exploited", f"{ghsa(a)}: EPSS {s:.0%} chance of exploitation in 30 days"))


def dismissed_dependabot_alerts(rules: Rules, alerts: list) -> list[Decision]:
    """One decision per alert a person dismissed."""
    found = []
    for a in sorted(alerts, key=lambda a: a["number"]):
        if a["state"] != "dismissed":
            continue   # auto_dismissed is a Dependabot rule, not a person
        adv, pkg, comment = a["security_advisory"], a["dependency"]["package"]["name"], a.get("dismissed_comment")
        d = Decision(f"dependabot-alert-{a['number']}", "dependabot_alerts",
                     f"{pkg} ({adv.get('cve_id') or ghsa(a)}, {severity(a)})", a["html_url"],
                     (a.get("dismissed_by") or {}).get("login") or "unknown", ts(a["dismissed_at"]),
                     f"dismissed as {a.get('dismissed_reason')}: {comment or 'no comment'}")
        rules.no_reason(d, comment, "dismissed")
        rules.review_due(d)
        rules.new_advisory(d, pkg, skip=a["number"])
        rules.likely_exploited(d, [a])
        found.append(d)
    return found


def open_dependabot_alerts(rules: Rules, alerts: list, prs: list) -> list[Decision]:
    """One decision per package with open alerts: one upgrade usually fixes them all."""
    open_prs = {m.group(1).lower(): p for p in prs if p["state"] == "OPEN" and (m := BUMP.search(p["title"]))}
    by_pkg = defaultdict(list)
    for a in alerts:
        if a["state"] == "open":
            by_pkg[(a["dependency"]["package"]["ecosystem"], a["dependency"]["package"]["name"])].append(a)
    found = []
    for (ecosystem, pkg), group in sorted(by_pkg.items()):
        group.sort(key=lambda a: a["created_at"])
        worst = min((severity(a) for a in group), key=lambda s: SEVERITIES.index(s) if s in SEVERITIES else 9)
        fixes = [f for a in group if (f := (a["security_vulnerability"].get("first_patched_version") or {})
                                      .get("identifier"))]
        fix = max(fixes, key=lambda f: version(f) or ()) if fixes else None
        pr = open_prs.get(pkg.lower())
        url = group[0]["html_url"] if len(group) == 1 else (
            group[0]["html_url"].rsplit("/", 1)[0] + "?q=" + quote(f"is:open package:{pkg}"))
        d = Decision(f"dependabot-package-{ecosystem}-{pkg}", "dependabot_alerts",
                     f"{pkg}: {len(group)} open alert{'s' if len(group) > 1 else ''}, worst {worst}", url,
                     None, ts(group[0]["created_at"]),
                     f"open; pull request #{pr['number']} would fix it" if pr else
                     f"open, no pull request fixes it; all fixed by {fix}" if fix else
                     "open; no fixed version is published")
        rules.past_due(d, [(f"{ghsa(a)} is ", severity(a), ts(a["created_at"])) for a in group])
        rules.likely_exploited(d, group)
        found.append(d)
    return found


def held_back_updates(rules: Rules, prs: list, installed: dict[str, str]) -> list[Decision]:
    """Dependabot pull requests a person closed. Only the latest per package counts,
    and only while nothing newer was merged and the old version is still installed."""
    by_pkg = defaultdict(list)
    for p in prs:
        if m := BUMP.search(p["title"]):
            by_pkg[m.group(1).lower()].append((p, *m.groups()))
    found = []
    for pkg, items in sorted(by_pkg.items()):
        items.sort(key=lambda i: ts(i[0]["createdAt"]))
        held = [i for i in items if i[0]["state"] == "CLOSED" and i[0]["closedBy"] and not i[0]["closedByBot"]]
        if not held:
            continue
        p, name, old, new = held[-1]
        later = [i for i in items if ts(i[0]["createdAt"]) > ts(p["createdAt"])]
        have = installed.get(pkg)
        if any(i[0]["state"] == "MERGED" for i in later) or (
                version(have) and version(new) and version(have) >= version(new)):
            continue
        said = [c["body"].strip() for c in p["comments"] if c["author"] == p["closedBy"]]
        ignored = any(c["body"].lstrip().startswith("@dependabot ignore") for c in p["comments"])
        evidence_caveat = (" (closure comment evidence may be truncated; verify on GitHub)"
                           if len(p["comments"]) >= 20 else "")
        d = Decision(f"dependabot-pr-{p['number']}", "dependabot_prs", f"{name} held at {have or old}, not {new}",
                     p["url"], p["closedBy"], ts(p["closedAt"]) or ts(p["createdAt"]),
                     (said[-1] if said else "closed without a comment")
                     + (" (Dependabot told to ignore it, so no newer pull request will come)" if ignored else "")
                     + evidence_caveat)
        rules.no_reason(d, said, "closed")
        newer = [i for i in later if ts(i[0]["createdAt"]) > d.decided_at]
        if newer:
            d.triggers.append(("newer_version", f"Dependabot #{newer[-1][0]['number']} proposes {newer[-1][3]}"))
        rules.review_due(d)
        rules.new_advisory(d, name)
        found.append(d)
    return found


def code_scanning(rules: Rules, alerts: list) -> list[Decision]:
    """Alerts a person dismissed, and open security alerts."""
    found = []
    for a in sorted(alerts, key=lambda a: a["number"]):
        rule = a.get("rule") or {}
        sev = rule.get("security_severity_level")
        where = ((a.get("most_recent_instance") or {}).get("location") or {}).get("path", "?")
        subject = f"{rule.get('id', '?')} in {where}" + (f" ({sev})" if sev else "")
        if a["state"] == "dismissed":
            comment = a.get("dismissed_comment")
            d = Decision(f"code-scanning-{a['number']}", "code_scanning_alerts", subject, a["html_url"],
                         (a.get("dismissed_by") or {}).get("login") or "unknown", ts(a["dismissed_at"]),
                         f"dismissed as {a.get('dismissed_reason')}: {comment or 'no comment'}")
            rules.no_reason(d, comment, "dismissed")
            rules.review_due(d)
        elif a["state"] == "open" and sev:
            d = Decision(f"code-scanning-{a['number']}", "code_scanning_alerts", subject, a["html_url"],
                         None, ts(a["created_at"]), "open")
            rules.past_due(d, [("", sev, d.decided_at)])
        else:
            continue
        found.append(d)
    return found


def secret_scanning(rules: Rules, alerts: list) -> list[Decision]:
    """Every open alert, and every one closed without revoking the secret."""
    found = []
    for a in sorted(alerts, key=lambda a: a["number"]):
        subject = a.get("secret_type_display_name") or a.get("secret_type", "secret")
        validity = a.get("validity", "unknown")
        if a["state"] == "open":
            d = Decision(f"secret-scanning-{a['number']}", "secret_scanning_alerts", subject, a["html_url"],
                         None, ts(a["created_at"]), "open")
            d.triggers.append(("secret_open", f"open {rules.age(d.decided_at)} days; GitHub says it is {validity}"))
        elif a.get("resolution") != "revoked":
            comment = a.get("resolution_comment")
            d = Decision(f"secret-scanning-{a['number']}", "secret_scanning_alerts", subject, a["html_url"],
                         (a.get("resolved_by") or {}).get("login") or "unknown", ts(a["resolved_at"]),
                         f"closed as {a.get('resolution')}: {comment or 'no comment'}")
            if validity == "active":
                d.triggers.append(("secret_active", "closed without revoking, and GitHub says it still works"))
            rules.no_reason(d, comment, "closed")
            rules.review_due(d)
        else:
            continue
        found.append(d)
    return found


def analyse(data: dict, policy: Policy | None = None, now: datetime | None = None) -> list[Decision]:
    """Every decision not to fix in one pull; those with triggers need another look."""
    def source(name: str) -> list:
        return data[name] if available(data, name) else []

    alerts, prs = source("dependabot_alerts"), source("dependabot_prs")
    rules = Rules(policy or Policy(), now or ts(data["pulled_at"]), alerts)
    installed = installed_versions(data["sbom"]) if available(data, "sbom") else {}
    return (dismissed_dependabot_alerts(rules, alerts) + open_dependabot_alerts(rules, alerts, prs)
            + held_back_updates(rules, prs, installed) + code_scanning(rules, source("code_scanning_alerts"))
            + secret_scanning(rules, source("secret_scanning_alerts")))
