"""Find the decisions not to fix in pulled GitHub data, and those whose reason may not hold.

A decision is explicit (a person dismissed an alert, or closed a Dependabot pull request) or
implicit (an alert left open). Each one gets the triggers that ask a person to look again,
and a state that says whether the assumptions its reason names still hold (see assumptions.py).
Nothing here changes anything on GitHub.
"""

from __future__ import annotations

import math
import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import quote, unquote

import assumptions
import sbom as sbom_report
from assumptions import Check

Json = dict[str, Any]  # one object from a GitHub API response
Trigger = tuple[str, str]  # (trigger, explanation)
Update = tuple[str, str, str]  # (package, from version, to version)
VersionKey = tuple[Any, ...]  # sorts like the versions it was parsed from
PkgKey = tuple[str, str]  # (canonical ecosystem or "", normalized package name)

BUMP = re.compile(r"bump (\S+) from (\S+) to (\S+)", re.IGNORECASE)
GROUP = re.compile(r"\bbump the\b.*\bgroup\b", re.IGNORECASE)
GROUP_COUNT = re.compile(r"\bwith (\d+) updates?\b", re.IGNORECASE)
GROUP_UPDATE = re.compile(r"^Updates `([^`\s]+)` from (\S+) to (\S+)\s*$", re.IGNORECASE)
PR_DIR_TITLE = re.compile(r"\bin\s+(/\S+)\s*$", re.IGNORECASE)
GROUP_DIR = re.compile(r"\bin\s+(?:the\s+)?(/\S+)(?:\s+directory)?\b", re.IGNORECASE)
DETAILS_TAG = re.compile(r"</?details(?:\s[^>]*)?>", re.IGNORECASE)
FENCE = re.compile(r"^(`{3,}|~{3,})")
VERSION = re.compile(r"v?(\d+(?:\.\d+)*)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?", re.IGNORECASE)
MAX_VERSION_LENGTH = 200  # longer strings are not versions; don't parse them
DEPENDABOT_COMMAND = re.compile(
    r"^\s*@dependabot\s+"
    r"(ignore|unignore|close|rebase|recreate|merge|squash|reopen|show|cancel)\b",
    re.IGNORECASE,
)
DEPENDABOT_IGNORE = re.compile(r"^\s*@dependabot\s+ignore\b\s*(\S*)", re.IGNORECASE)
DEPENDABOT_UNIGNORE = re.compile(r"^\s*@dependabot\s+unignore\b\s*(\S*)", re.IGNORECASE)
DEPENDABOT_CLOSE = re.compile(r"^\s*@dependabot\s+close\b", re.IGNORECASE)
# A person's statement, on its own line, that a held-back dependency was removed. See _removal.
REMOVED = re.compile(
    r"^ {0,3}recheck:[ \t]*removed(?![\w-])[ \t.,:;\u2013\u2014-]*(.*)$", re.IGNORECASE
)
# Ecosystems GitHub's dependency graph reads, so that a package it does not list means something.
GRAPH_ECOSYSTEMS = frozenset(
    {
        "actions",
        "composer",
        "go",
        "maven",
        "npm",
        "nuget",
        "pip",
        "pub",
        "rubygems",
        "rust",
        "swift",
    }
)
BRANCH_PARTS = 3  # dependabot/<ecosystem>/<rest>
MAVEN_COORDINATES = 2  # group and artifact, the last two purl path segments

TRUSTED_ASSOCIATIONS = frozenset({"OWNER", "MEMBER", "COLLABORATOR"})
SEVERITIES = ("critical", "high", "medium", "low")
DEPENDABOT_ACTS_WITHIN = timedelta(hours=1)  # how soon Dependabot closes a PR on a command
COMMENTS_FETCHED = 20  # github_pull.PRS_QUERY reads the last 20 comments of each pull request

# Map Dependabot branch names, PURL types, and SPDX prefixes to Dependabot alert ecosystems.
ECOSYSTEM_ALIASES: dict[str, str] = {
    "npm": "npm",
    "npm_and_yarn": "npm",
    "bun": "npm",
    "pip": "pip",
    "pypi": "pip",
    "uv": "pip",
    "poetry": "pip",
    "pipenv": "pip",
    "go": "go",
    "golang": "go",
    "go_modules": "go",
    "gomod": "go",
    "rubygems": "rubygems",
    "bundler": "rubygems",
    "gem": "rubygems",
    "maven": "maven",
    "gradle": "maven",
    "nuget": "nuget",
    "cargo": "rust",
    "rust": "rust",
    "composer": "composer",
    "actions": "actions",
    "github_actions": "actions",
    "github-actions": "actions",
    "githubactions": "actions",
    "pub": "pub",
    "swift": "swift",
    "erlang": "erlang",
    "hex": "erlang",
    "docker": "docker",
    "oci": "docker",
    "terraform": "terraform",
}


def norm_ecosystem(raw: str | None) -> str:
    """Map an ecosystem, branch segment, or purl type to a canonical ecosystem string."""
    if not raw:
        return ""
    key = raw.strip().lower()
    return ECOSYSTEM_ALIASES.get(key, key)


def norm_pkg(ecosystem: str, name: str) -> str:
    """Normalize a package name according to its ecosystem's rules."""
    cleaned = name.strip()
    if ecosystem != "maven":
        cleaned = cleaned.lower()
    if ecosystem == "pip":
        return re.sub(r"[-_.]+", "-", cleaned)
    return cleaned


def _pkg_key(ecosystem: str | None, name: str) -> PkgKey:
    eco = norm_ecosystem(ecosystem)
    return eco, norm_pkg(eco, name)


def _format_installed_key(eco: str, name: str) -> str:
    norm = norm_pkg(eco, name)
    return f"{eco}:{norm}" if eco else norm


def pr_ecosystem(pr: Json) -> str:
    """Extract canonical ecosystem from a Dependabot PR's headRefName, if present."""
    head = pr.get("headRefName") or ""
    for separator in ("-", "_"):
        for alias in sorted(ECOSYSTEM_ALIASES, key=len, reverse=True):
            if head.startswith(f"dependabot{separator}{alias}{separator}"):
                return norm_ecosystem(alias)
    if not head.startswith("dependabot/"):
        return ""
    parts = head.split("/")
    if len(parts) < BRANCH_PARTS:
        return ""
    return norm_ecosystem(parts[1])


def pr_directory(pr: Json) -> str:
    """Extract the target manifest directory from a Dependabot PR title/body, else '/'."""
    title = pr.get("title") or ""
    if m := PR_DIR_TITLE.search(title):
        return m.group(1).rstrip("/") or "/"
    if GROUP.search(title):
        first_line = (pr.get("body") or "").split("\n", 1)[0]
        if m := GROUP_DIR.search(title) or GROUP_DIR.search(first_line):
            return m.group(1).rstrip("/") or "/"
    return "/"


def parse_purl(purl: str) -> tuple[str, str] | None:
    """Extract (canonical_ecosystem, name) from a Package URL without turning '+' into space."""
    if not purl.startswith("pkg:"):
        return None
    body = purl[4:].split("#", 1)[0].split("?", 1)[0]
    if "/" not in body:
        return None
    purl_type, rest = body.split("/", 1)
    # Strip a trailing @version: an @ in the last path segment, so an unencoded npm scope
    # (pkg:npm/@babel/core) is kept.
    at = rest.rfind("@")
    if at > rest.rfind("/"):
        rest = rest[:at]
    eco = norm_ecosystem(purl_type)
    segments = [unquote(seg) for seg in rest.split("/") if seg]
    if not segments:
        return None
    if eco == "maven" and len(segments) >= MAVEN_COORDINATES:
        name = f"{segments[-2]}:{segments[-1]}"
    else:
        name = "/".join(segments)
    return eco, norm_pkg(eco, name)


def _sbom_pkg_identity(package: Json) -> tuple[str, str] | None:
    """Return (canonical_ecosystem, normalized_name) for an SPDX SBOM package."""
    for ref in package.get("externalRefs") or []:
        if isinstance(ref, dict) and ref.get("referenceType") == "purl":
            locator = ref.get("referenceLocator")
            if isinstance(locator, str) and (parsed := parse_purl(locator)):
                return parsed
    raw_name = str(package.get("name") or "").strip()
    if not raw_name:
        return None
    if ":" in raw_name:
        prefix, rest = raw_name.split(":", 1)
        if prefix.strip().lower() in ECOSYSTEM_ALIASES:
            eco = norm_ecosystem(prefix)
            return eco, norm_pkg(eco, rest)
    return "", norm_pkg("", raw_name)


@dataclass
class Policy:
    """When a decision asks for another look."""

    review_days: int = 90  # every explicit decision is looked at again after this
    sla_days: dict[str, int] = field(
        default_factory=lambda: {"critical": 7, "high": 30, "medium": 90, "low": 180}
    )
    epss: float = 0.1  # EPSS probability (0-1) that counts as elevated
    evidence_days: int = 7  # evidence older than this cannot support an assumption

    def __post_init__(self) -> None:
        """Reject settings that would silently flag everything, or nothing."""
        threshold: object = self.epss  # not `epss`, which would hide the epss() function
        for name, days in (
            ("review-days", self.review_days),
            ("evidence-days", self.evidence_days),
        ):
            value: object = days
            if isinstance(value, bool) or not isinstance(value, int):
                raise TypeError(f"{name} must be a positive integer")
            if value < 1:
                raise ValueError(f"{name} must be a positive integer")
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
    alerts: list[Json] = field(default_factory=list)  # the alerts behind it
    packages: list[tuple[str, str]] = field(default_factory=list)  # (ecosystem, name) held back
    prs: list[Json] = field(default_factory=list)  # the pull requests behind it, oldest first
    checks: list[Check] = field(default_factory=list)  # the assumptions its reason names, tested
    shared_with: dict[str, list[str]] = field(default_factory=dict)  # assumption -> other decisions
    # The decider's own words, where `assumes:` is read; None: the whole reason. A note recheck
    # adds to the reason would otherwise run into a declaration that ends it.
    stated: str | None = None
    retired: str = ""  # why this needs no more review: its dependency was removed

    @property
    def kind(self) -> str:
        """risk_accepted: a person or a rule decided not to fix it; untriaged: nobody decided."""
        return "risk_accepted" if self.decided_by else "untriaged"

    @property
    def state(self) -> str:
        """Whether the decision's reason holds: contradicted, unknown, review_due or supported.

        A decision whose reason names no assumption is unknown: nothing about it was tested.
        """
        if any(c.status == assumptions.CONTRADICTED for c in self.checks):
            return "contradicted"
        if not self.checks or any(c.status == assumptions.UNKNOWN for c in self.checks):
            return "unknown"
        if any(t == "review_due" for t, _ in self.triggers):
            return "review_due"
        return "supported"


def ts(text: str | None) -> datetime | None:
    """Parse a GitHub timestamp, or None when there is none."""
    return sbom_report.timestamp(text)


def when(text: str | None) -> datetime:
    """Parse a timestamp GitHub always sends, and say so plainly if it did not."""
    parsed = ts(text)
    if parsed is None:
        raise ValueError("GitHub sent no timestamp where one is required")
    return parsed


def version(v: str | None) -> VersionKey | None:
    """Return a sortable key for a version like 1.2.3 or v2.0.0-rc.1, or None."""
    raw = (v or "").strip()
    if not raw or len(raw) > MAX_VERSION_LENGTH:
        return None
    m = VERSION.fullmatch(raw)
    if not m:
        return None
    parts = [int(part) for part in m.group(1).split(".")]
    while len(parts) > 1 and parts[-1] == 0:
        parts.pop()
    release = tuple(parts)
    if not m.group(2):
        return release, (1, ())
    prerelease = tuple(
        (0, int(part)) if part.isdigit() else (1, part.lower()) for part in m.group(2).split(".")
    )
    return release, (0, prerelease)


def epss(alert: Json) -> float | None:
    """Return the advisory's EPSS probability (0-1), or None if GitHub has none."""
    e = (alert.get("security_advisory") or {}).get("epss")
    e = e[0] if isinstance(e, list) and e else e
    try:
        raw = e["percentage"] if isinstance(e, dict) else None
        if isinstance(raw, bool) or not isinstance(raw, (int, float)):
            return None
        val = float(raw)
        return val if math.isfinite(val) and 0 <= val <= 1 else None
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
    """Canonical package key -> oldest installed version, from the dependency graph's SPDX SBOM.

    Keys are formatted as `ecosystem:normalized_name` when ecosystem is available (via PURL
    or SPDX prefix), preventing cross-ecosystem collisions and preserving Maven group IDs.
    Unparseable versions never override valid parsed versions.
    """
    found: dict[str, tuple[str, VersionKey | None]] = {}
    for p in sbom.get("packages", []):
        v = p.get("versionInfo")
        if not v:
            continue
        identity = _sbom_pkg_identity(p)
        if identity is None:
            continue
        eco, norm = identity
        key = _format_installed_key(eco, norm)
        v_key = version(v)
        if key not in found:
            found[key] = (v, v_key)
        elif v_key is not None:
            _, cur_key = found[key]
            if cur_key is None or v_key < cur_key:
                found[key] = (v, v_key)
    return {k: v for k, (v, _) in found.items()}


def _lookup_installed(installed: dict[str, str], ecosystem: str, name: str) -> str | None:
    """Look up a package's installed version without colliding across ecosystems."""
    if ecosystem:
        exact = _format_installed_key(ecosystem, name)
        if exact in installed:
            return installed[exact]
        return None
    norm = norm_pkg("", name)
    if norm in installed:
        return installed[norm]
    matches = [
        val
        for k, val in installed.items()
        if ":" in k
        and k.split(":", 1)[0] in ECOSYSTEM_ALIASES
        and norm_pkg(k.split(":", 1)[0], k.split(":", 1)[1]) == norm_pkg(k.split(":", 1)[0], name)
    ]
    return matches[0] if len(matches) == 1 else None


def available(data: Json, source: str) -> bool:
    """Whether a source was read in this pull, rather than refused or missing."""
    value = data.get(source)
    if source == assumptions.SHARED:
        return isinstance(value, dict) and "unavailable" not in value
    if source == "sbom":
        return sbom_report.graph_valid(value, str(data.get("repo", "")))
    if not isinstance(value, list):
        return False
    return all(_valid_record(item, source) for item in value) and len(
        {item["number"] for item in value}
    ) == len(value)


def _valid_record(item: object, source: str) -> bool:
    if not isinstance(item, dict) or not isinstance(item.get("number"), int):
        return False
    state = item.get("state")
    if source == "dependabot_prs":
        return (
            isinstance(state, str)
            and state in {"OPEN", "CLOSED", "MERGED"}
            and ts(item.get("createdAt")) is not None
            and isinstance(item.get("title"), str)
            and isinstance(item.get("url"), str)
            and (state == "OPEN" or ts(item.get("closedAt")) is not None)
        )
    if (
        not isinstance(state, str)
        or not isinstance(item.get("html_url"), str)
        or ts(item.get("created_at")) is None
    ):
        return False
    if state == "dismissed" and ts(item.get("dismissed_at")) is None:
        return False
    if source == "dependabot_alerts":
        dependency = item.get("dependency")
        package = dependency.get("package") if isinstance(dependency, dict) else None
        return (
            isinstance(package, dict)
            and isinstance(package.get("ecosystem"), str)
            and isinstance(package.get("name"), str)
            and isinstance(item.get("security_vulnerability"), dict)
            and isinstance(item.get("security_advisory"), dict)
            and isinstance(item["security_advisory"].get("ghsa_id"), str)
        )
    return True


def _is_bot_comment(comment: Json) -> bool:
    if comment.get("authorIsBot"):
        return True
    author = str(comment.get("author") or "").lower()
    return author.endswith("[bot]")


def _is_trusted_human(comment: Json, pr: Json) -> bool:
    """Whether a comment was authored by a non-bot maintainer/collaborator."""
    if _is_bot_comment(comment):
        return False
    assoc = comment.get("authorAssociation")
    if assoc is not None:
        return assoc in TRUSTED_ASSOCIATIONS
    # Fallback for older saved pulls that lacked authorAssociation.
    author = comment.get("author")
    return bool(author) and not pr.get("closedByBot") and author == pr.get("closedBy")


def _closes_it(line: str) -> bool:
    """Whether a comment line is a command after which Dependabot closes the pull request."""
    return bool(DEPENDABOT_IGNORE.match(line) or DEPENDABOT_CLOSE.match(line))


def _acted_on(comment: Json, pr: Json) -> bool:
    """Whether Dependabot closed the PR soon after this comment's ignore or close command.

    Timing is evidence of a possible held-back update, even if the token sees the author
    as CONTRIBUTOR. It does not establish the author's permissions or trust their rationale.
    """
    return _closed_by_dependabot_soon_after(comment, pr) and any(
        _closes_it(line) for line in (comment.get("body") or "").splitlines()
    )


def _closed_by_dependabot_soon_after(comment: Json, pr: Json) -> bool:
    """Whether Dependabot closed the PR, unmerged, within DEPENDABOT_ACTS_WITHIN of the comment."""
    closed, said = ts(pr.get("closedAt")), ts(comment.get("createdAt"))
    return (
        not _is_bot_comment(comment)
        and bool(pr.get("closedByBot"))
        and str(pr.get("closedBy") or "").removesuffix("[bot]") == "dependabot"
        and pr.get("state") == "CLOSED"
        and not pr.get("mergedAt")
        and closed is not None
        and said is not None
        and timedelta(0) <= closed - said <= DEPENDABOT_ACTS_WITHIN
    )


def _sorted_comments(pr: Json) -> list[Json]:
    oldest = datetime.min.replace(tzinfo=timezone.utc)
    return sorted(pr.get("comments") or [], key=lambda c: ts(c.get("createdAt")) or oldest)


def _unignore(ignores: dict[str, tuple[Json, str]], target: str, pr: Json) -> None:
    """Apply `@dependabot unignore <target>` to the ignores still in force."""
    if target == "*":
        ignores.clear()
        return
    ignores.pop(target, None)
    # In a single-update PR, its own package is the one `this` ignored.
    title = pr.get("title") or ""
    if (
        (m := BUMP.search(title))
        and not GROUP.search(title)
        and target == norm_pkg(pr_ecosystem(pr), m.group(1))
    ):
        ignores.pop("this", None)


def _unignore_target(line: str, ecosystem: str) -> str | None:
    """The target of an unconditional `@dependabot unignore <dependency>` or `unignore *`, or None.

    A conditional unignore (`@dependabot unignore tar 4.x`) lifts only part of an ignore, which
    recheck cannot tell apart, so it is not applied: the ignore stays, and stays visible. A bare
    `@dependabot unignore` is not a documented command, so it is not applied either.
    """
    m = DEPENDABOT_UNIGNORE.match(line)
    if m and m.group(1) and not line[m.end() :].strip():
        return norm_pkg(ecosystem, m.group(1))
    return None


def _cross_unignore(ignores: dict[str, tuple[Json, str]], target: str, pr: Json) -> None:
    """Apply an unignore from another pull request, only to ignores with a known time."""
    dated = {key: value for key, value in ignores.items() if value[0].get("createdAt")}
    _unignore(dated, target, pr)
    for key in list(ignores):
        if ignores[key][0].get("createdAt") and key not in dated:
            del ignores[key]


def _reopened_after(comment: Json, pr: Json) -> bool:
    """Whether the pull request was reopened after this comment, as a reopen command asks.

    It was if it is open now, or if it was last closed after the comment: it can be closed
    again only once reopened. Otherwise nothing shows Dependabot obeyed the command, and
    applying it would hide a hold that may still be in force.
    """
    if pr.get("state") == "OPEN":
        return True
    closed = ts(pr.get("lastClosedAt")) or ts(pr.get("closedAt"))
    said = ts(comment.get("createdAt"))
    return closed is not None and said is not None and closed > said


def _directive_lines(comment: Json, pr: Json) -> list[str]:
    """Accept all trusted commands, or only possible closure commands from other authors."""
    lines = (comment.get("body") or "").splitlines()
    if _is_trusted_human(comment, pr):
        return lines
    if _acted_on(comment, pr):
        return [line for line in lines if _closes_it(line)]
    return []


def _dependabot_directives(
    pr: Json, external_unignores: list[tuple[Json, str]] | None = None
) -> tuple[dict[str, tuple[Json, str]], Json | None]:
    """Return the ignores still in force, by target, and the close command.

    Ignores are tracked per target (`this`, or a dependency named in a grouped PR), so an
    `@dependabot unignore` of one dependency leaves the others ignored. An ignore or close
    command that Dependabot acted on counts whoever gave it: see _acted_on. Unignores given on
    other pull requests for the same dependency and scope apply in time order.
    """
    ignores: dict[str, tuple[Json, str]] = {}
    close_cmd: Json | None = None
    eco = pr_ecosystem(pr)
    oldest = datetime.min.replace(tzinfo=timezone.utc)
    events: list[tuple[Json, str | None]] = [(c, None) for c in _sorted_comments(pr)]
    events.extend((c, target) for c, target in external_unignores or [])
    events.sort(key=lambda e: (ts(e[0].get("createdAt")) or oldest, e[1] is None))
    for c, external_target in events:
        if external_target is not None:
            _cross_unignore(ignores, external_target, pr)
            continue
        for line in _directive_lines(c, pr):
            if m := DEPENDABOT_IGNORE.match(line):
                target = "this" if m.group(1).lower() == "this" else norm_pkg(eco, m.group(1))
                ignores.pop(target, None)  # re-insert so the latest ignore is last
                ignores[target] = (c, line.strip()[:120])
            elif (unignore := _unignore_target(line, eco)) is not None:
                _unignore(ignores, unignore, pr)
            elif DEPENDABOT_CLOSE.match(line):
                close_cmd = c
            elif (
                (m := DEPENDABOT_COMMAND.match(line))
                and m.group(1).lower() == "reopen"
                and _reopened_after(c, pr)
            ):
                close_cmd = None
                ignores.pop("this", None)
    return ignores, close_cmd


def dependabot_directive(pr: Json) -> tuple[Json | None, str | None, Json | None]:
    """Return (active_ignore_comment, ignore_line, close_comment): see _dependabot_directives."""
    ignores, close_cmd = _dependabot_directives(pr)
    if not ignores:
        return None, None, close_cmd
    active_ignore, ignore_line = next(reversed(ignores.values()))
    return active_ignore, ignore_line, close_cmd


def _update_scope(pr: Json) -> tuple[str, str, str] | None:
    """(ecosystem, directory, target branch) of a pull request, or None when not known.

    A grouped update with no directory in its title or first line has no known scope.
    """
    eco, branch = pr_ecosystem(pr), pr.get("baseRefName")
    if not eco or not branch:
        return None
    first_line = (pr.get("body") or "").split("\n", 1)[0]
    if GROUP.search(pr["title"]) and not (
        GROUP_DIR.search(pr["title"]) or GROUP_DIR.search(first_line)
    ):
        return None
    return eco, pr_directory(pr), str(branch)


def _cross_pr_unignores(prs: list[Json]) -> dict[int, list[tuple[Json, str]]]:
    """Trusted, unconditional unignores given on other PRs in the same known scope.

    GitHub documents that each unignore closes the pull request it is posted on. An unignore
    counts only if Dependabot closed that pull request soon after it: otherwise nothing shows that
    Dependabot obeyed it, and applying it would hide an ignore that may still be in force.
    """
    events: defaultdict[tuple[str, str, str, str], list[tuple[Json, Json, str]]] = defaultdict(list)
    names_by_pr: dict[int, tuple[tuple[str, str, str], set[str]]] = {}
    for pr in prs:
        if not (scope := _update_scope(pr)):
            continue
        names = {norm_pkg(scope[0], name) for name, _, _ in pr_updates(pr)[0]}
        names_by_pr[pr["number"]] = (scope, names)
        for c in _sorted_comments(pr):
            if not _is_trusted_human(c, pr) or not _closed_by_dependabot_soon_after(c, pr):
                continue
            for line in (c.get("body") or "").splitlines():
                target = _unignore_target(line, scope[0])
                if target is None:
                    continue
                for name in names if target == "*" else {target}:
                    events[(scope[0], scope[1], scope[2], name)].append((pr, c, name))
    return {
        number: [
            (comment, name)
            for name in names
            for source, comment, name in events.get((scope[0], scope[1], scope[2], name), [])
            if source["number"] != number
        ]
        for number, (scope, names) in names_by_pr.items()
    }


def closed_by_person(pr: Json) -> bool:
    """Whether a non-bot actor (including a deleted account) closed the PR without merging."""
    return pr.get("state") == "CLOSED" and not pr.get("mergedAt") and not pr.get("closedByBot")


def is_held_back_pr(
    pr: Json, directive: tuple[dict[str, tuple[Json, str]], Json | None] | None = None
) -> bool:
    """Whether a closed unmerged Dependabot PR represents a human decision to hold back."""
    if pr.get("state") != "CLOSED" or pr.get("mergedAt"):
        return False
    if closed_by_person(pr):
        return True
    ignores, close_cmd = directive if directive is not None else _dependabot_directives(pr)
    return bool(ignores) or close_cmd is not None


def _strip_dependabot_commands(body: str) -> str:
    """Drop bare @dependabot command lines to check whether substantive rationale remains."""
    lines = [line for line in body.splitlines() if not DEPENDABOT_COMMAND.match(line)]
    return "\n".join(lines).strip()


class Rules:
    """The triggers, judged as of one moment under one policy."""

    def __init__(self, policy: Policy, now: datetime, alerts: list[Json]) -> None:
        """Index unfixed alerts by (ecosystem, package) to spot advisories newer than decisions."""
        self.policy, self.now = policy, now
        self.advisories: defaultdict[PkgKey, list[Json]] = defaultdict(list)
        for a in sorted(alerts, key=lambda x: x["number"]):
            if a["state"] in ("open", "dismissed", "auto_dismissed"):
                pkg = a["dependency"]["package"]
                self.advisories[_pkg_key(pkg.get("ecosystem"), pkg["name"])].append(a)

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

    def new_advisory(
        self, d: Decision, pkg: str, skip: int | None = None, ecosystem: str | None = None
    ) -> None:
        """Flag advisories for the same package (and ecosystem) that arrived after the decision."""
        eco = norm_ecosystem(ecosystem)
        if eco:
            candidates = self.advisories.get((eco, norm_pkg(eco, pkg)), [])
        else:
            matching_keys = [k for k in self.advisories if k[1] == norm_pkg(k[0], pkg)]
            # Avoid cross-ecosystem collisions when legacy PR data lacks an ecosystem.
            candidates = self.advisories[matching_keys[0]] if len(matching_keys) == 1 else []
        newer = [
            a for a in candidates if a["number"] != skip and when(a["created_at"]) > d.decided_at
        ]
        if newer:
            d.triggers.append(
                (
                    "new_advisory",
                    "since then: " + "; ".join(f"{ghsa(a)} ({severity(a)})" for a in newer),
                )
            )

    def elevated_exploitation_probability(self, d: Decision, alerts: list[Json]) -> None:
        """Flag the alert with the highest EPSS probability, if any reaches the threshold.

        EPSS estimates the chance of exploitation in the next 30 days; it is not evidence that
        an advisory is being exploited, so the trigger does not say so.
        """
        scored = [(s, a) for a in alerts if (s := epss(a)) is not None and s >= self.policy.epss]
        if scored:
            s, a = max(scored, key=lambda x: x[0])
            d.triggers.append(
                (
                    "elevated_exploitation_probability",
                    f"{ghsa(a)}: EPSS {s:.0%} chance of exploitation in 30 days",
                )
            )


def worst_severity(alerts: list[Json]) -> str:
    """The most severe of the alerts' severities; unknown severities rank last."""
    return min(
        (severity(a) for a in alerts),
        key=lambda s: SEVERITIES.index(s) if s in SEVERITIES else len(SEVERITIES),
    )


def dismissed_dependabot_alerts(rules: Rules, alerts: list[Json]) -> list[Decision]:
    """One decision per alert a person dismissed."""
    found = []
    for a in sorted(alerts, key=lambda a: a["number"]):
        if a["state"] != "dismissed":
            continue  # auto_dismissed alerts are grouped by auto_dismissed_dependabot_alerts
        adv = a["security_advisory"]
        package = a["dependency"]["package"]
        pkg, comment = package["name"], a.get("dismissed_comment")
        d = Decision(
            f"dependabot-alert-{a['number']}",
            "dependabot_alerts",
            f"{pkg} ({adv.get('cve_id') or ghsa(a)}, {severity(a)})",
            a["html_url"],
            (a.get("dismissed_by") or {}).get("login") or "unknown",
            when(a["dismissed_at"]),
            f"dismissed as {a.get('dismissed_reason')}: {comment or 'no comment'}",
            alerts=[a],
        )
        rules.no_reason(d, comment, "dismissed")
        rules.review_due(d)
        rules.new_advisory(d, pkg, skip=a["number"], ecosystem=package.get("ecosystem"))
        rules.elevated_exploitation_probability(d, [a])
        found.append(d)
    return found


def auto_dismissed_dependabot_alerts(rules: Rules, alerts: list[Json]) -> list[Decision]:
    """One decision per auto-triage rule, approximated by ecosystem and dependency scope.

    GitHub does not say which rule dismissed an alert, but rules filter mainly on ecosystem
    and scope (the preset one dismisses development-scoped npm alerts). A rule is a standing
    decision that is never made again, so it is flagged only for what it dismissed: a high or
    critical alert, or one with an elevated EPSS probability; not for its age.
    """
    groups: defaultdict[tuple[str, str], list[Json]] = defaultdict(list)
    for a in alerts:
        if a["state"] == "auto_dismissed":
            dependency = a["dependency"]
            ecosystem = str(dependency["package"].get("ecosystem") or "unknown")
            groups[ecosystem, str(dependency.get("scope") or "any")].append(a)

    found = []
    for (ecosystem, scope), group in sorted(groups.items()):
        group.sort(key=lambda a: a["number"])
        dismissed_at = [
            when(a.get("auto_dismissed_at") or a.get("dismissed_at") or a["created_at"])
            for a in group
        ]
        packages = sorted({a["dependency"]["package"]["name"] for a in group})
        shown = ", ".join(packages[:5]) + (f" and {len(packages) - 5} more" if packages[5:] else "")
        query = " ".join(
            ["is:closed", "resolution:auto-dismissed", f"ecosystem:{ecosystem}"]
            + ([f"scope:{scope}"] if scope != "any" else [])
        )
        d = Decision(
            f"dependabot-auto-dismissed-{ecosystem}-{scope}",
            "dependabot_alerts",
            f"{ecosystem} {scope}-scope alerts: {len(group)} auto-dismissed, "
            f"worst {worst_severity(group)}",
            group[0]["html_url"].rsplit("/", 1)[0] + "?q=" + quote(query),
            "auto-triage rule",
            min(dismissed_at),
            f"auto-dismissed by a Dependabot auto-triage rule: {shown}",
            alerts=group,
        )
        serious = [a for a in group if severity(a) in {"critical", "high"}]
        if serious:
            d.triggers.append(
                (
                    "auto_dismissed_severe",
                    (
                        f"{len(serious)} high or critical alert{'s' if len(serious) > 1 else ''} "
                        f"auto-dismissed, e.g. {ghsa(serious[0])}; confirm the rule still applies"
                    ),
                )
            )
        rules.elevated_exploitation_probability(d, group)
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
    """One decision per (ecosystem, package) with open alerts."""
    open_prs: dict[PkgKey, Json] = {}
    bare_open_prs: dict[str, list[Json]] = defaultdict(list)
    for p in prs:
        if p["state"] != "OPEN":
            continue
        eco = pr_ecosystem(p)
        for name, _, _ in pr_updates(p)[0]:
            if eco:
                open_prs[(eco, norm_pkg(eco, name))] = p
            else:
                bare_open_prs[norm_pkg("", name)].append(p)

    grouped: defaultdict[PkgKey, list[Json]] = defaultdict(list)
    display: dict[PkgKey, tuple[str, str]] = {}
    for a in alerts:
        if a["state"] == "open":
            package = a["dependency"]["package"]
            raw_eco, raw_name = package["ecosystem"], package["name"]
            key = _pkg_key(raw_eco, raw_name)
            grouped[key].append(a)
            display.setdefault(key, (raw_eco, raw_name))

    found = []
    for key in sorted(grouped):
        ecosystem, pkg = display[key]
        group = sorted(grouped[key], key=lambda a: a["created_at"])
        worst = worst_severity(group)
        fixes = [
            f
            for a in group
            if (
                f := (a["security_vulnerability"].get("first_patched_version") or {}).get(
                    "identifier"
                )
            )
        ]
        # Parseable versions win over unparseable ones, then the highest parseable wins.
        fix = max(fixes, key=lambda f: (version(f) is not None, version(f) or ()), default=None)
        first_url: str = group[0]["html_url"]
        url = (
            first_url
            if len(group) == 1
            else first_url.rsplit("/", 1)[0] + "?q=" + quote(f"is:open package:{pkg}")
        )
        matching_pr = open_prs.get(key)
        if matching_pr is None:
            bare = bare_open_prs.get(norm_pkg("", pkg), [])
            possible_keys = [k for k in grouped if k[1] == norm_pkg(k[0], pkg)]
            if len(bare) == 1 and len(possible_keys) == 1:
                matching_pr = bare[0]
        d = Decision(
            f"dependabot-package-{ecosystem}-{pkg}",
            "dependabot_alerts",
            f"{pkg}: {len(group)} open alert{'s' if len(group) > 1 else ''}, worst {worst}",
            url,
            None,
            when(group[0]["created_at"]),
            open_alerts_reason(matching_pr, fix),
            alerts=group,
        )
        rules.past_due(d, [(f"{ghsa(a)} is ", severity(a), when(a["created_at"])) for a in group])
        rules.elevated_exploitation_probability(d, group)
        found.append(d)
    return found


@dataclass
class HeldBack:
    """One package a closed Dependabot pull request held back."""

    ecosystem: str
    directory: str
    name: str
    old: str
    new: str
    have: str | None  # the installed version, from the SBOM
    later: list[tuple[Json, str]]  # (pull request, version it proposes), after this one


def _at_or_past(v: str, target: str) -> bool:
    """Whether a version is the target, or provably past it."""
    v_key, target_key = version(v), version(target)
    return v == target or (v_key is not None and target_key is not None and v_key >= target_key)


def _hold_ended(
    p: Json, items: list[tuple[Json, str, str, str]], later: list[tuple[Json, str]], new: str
) -> bool:
    """Whether the pull requests prove the held-back version was reached.

    It was if a later PR was merged at or past it, or if a later PR updates *from* it (or past
    it), which shows it was installed. Versions that cannot be compared, such as commit SHAs or
    `1.0.Final`, must match exactly: the order PRs arrive in proves nothing, since after an
    `@dependabot ignore this major version` Dependabot goes on to propose lower versions.
    """
    if any(q.get("state") == "MERGED" and _at_or_past(v, new) for q, v in later):
        return True
    since = when(p["createdAt"])
    return any(
        q["number"] != p["number"] and when(q["createdAt"]) > since and _at_or_past(old, new)
        for q, _, old, _ in items
    )


def _group_ignore_targets(
    pr: Json, directive: tuple[dict[str, tuple[Json, str]], Json | None] | None
) -> set[str] | None:
    """The dependencies a bot-closed group still holds, or None when it holds them all.

    Dependabot closes a grouped PR after `@dependabot ignore <dependency>`; only the ignored
    dependencies are held. A person closing it, a close command, or `ignore this` holds all.
    """
    if not is_held_back_pr(pr, directive) or not GROUP.search(pr["title"]) or closed_by_person(pr):
        return None
    ignores, close_cmd = directive if directive is not None else _dependabot_directives(pr)
    if close_cmd is not None or "this" in ignores:
        return None
    return set(ignores)


def held_packages(
    prs: list[Json],
    installed: dict[str, str],
    directives: dict[int, tuple[dict[str, tuple[Json, str]], Json | None]] | None = None,
) -> tuple[defaultdict[int, list[HeldBack]], dict[int, Json]]:
    """Find the packages each held-back closed PR still holds back.

    Keys updates by (ecosystem, directory, normalized name) so monorepo directories and
    distinct ecosystems never collide. Suppresses a held-back PR only when a later merged
    PR actually covers its target version or the installed version is already >= target.
    """
    by_pkg: defaultdict[tuple[str, str, str], list[tuple[Json, str, str, str]]] = defaultdict(list)
    incomplete: dict[int, Json] = {}
    directives = directives or {}
    targets = {p["number"]: _group_ignore_targets(p, directives.get(p["number"])) for p in prs}

    def holds(p: Json, norm: str) -> bool:
        allowed = targets[p["number"]]
        return is_held_back_pr(p, directives.get(p["number"])) and (
            allowed is None or norm in allowed
        )

    for p in prs:
        updates, missing = pr_updates(p)
        eco = pr_ecosystem(p)
        directory = pr_directory(p)
        if missing and is_held_back_pr(p, directives.get(p["number"])):
            incomplete[p["number"]] = p
        for name, old, new in updates:
            by_pkg[(eco, directory, norm_pkg(eco, name))].append((p, name, old, new))

    active: defaultdict[int, list[HeldBack]] = defaultdict(list)
    for (eco, directory, _norm), items in sorted(by_pkg.items()):
        items.sort(key=lambda i: when(i[0]["createdAt"]))
        held = [i for i in items if holds(i[0], _norm)]
        if not held:
            continue
        for p, name, old, new in _selected_holds(held, directives):
            later = _later_updates(p, items)
            have = _lookup_installed(installed, eco, name)
            have_key, new_key = version(have), version(new)
            if _hold_ended(p, items, later, new) or (
                have_key is not None and new_key is not None and have_key >= new_key
            ):
                continue
            active[p["number"]].append(HeldBack(eco, directory, name, old, new, have, later))
    return active, incomplete


def _selected_holds(
    held: list[tuple[Json, str, str, str]],
    directives: dict[int, tuple[dict[str, tuple[Json, str]], Json | None]],
) -> list[tuple[Json, str, str, str]]:
    """The latest hold, plus each earlier ignore of this package at a version no hold reaches.

    A later closure at a lower version does not lift an ignore of a higher one, so both stay. Only
    an ignore of this package counts: `ignore this`, or `ignore <dependency>` naming it.
    """
    selected = [held[-1]]
    for item in reversed(held[:-1]):
        p, name = item[0], item[1]
        ignores, _ = directives.get(p["number"]) or _dependabot_directives(p)
        covers = {"this", norm_pkg(pr_ecosystem(p), name)} & set(ignores)
        if covers and not any(_at_or_past(other[3], item[3]) for other in selected):
            selected.append(item)
    return selected


def _later_updates(p: Json, items: list[tuple[Json, str, str, str]]) -> list[tuple[Json, str]]:
    """Updates to the same package opened after `p`, or merged after it was closed."""
    p_created = when(p["createdAt"])
    p_closed = ts(p.get("closedAt"))
    return [
        (i[0], i[3])
        for i in items
        if i[0]["number"] != p["number"]
        and (
            when(i[0]["createdAt"]) > p_created
            or (
                i[0].get("state") == "MERGED"
                and p_closed is not None
                and (merged_at := ts(i[0].get("mergedAt"))) is not None
                and merged_at > p_closed
            )
        )
    ]


def _decider(
    p: Json, active_ignore: Json | None, close_cmd: Json | None
) -> tuple[str | None, datetime]:
    """Who decided to hold the update back, as a login (None if unknown), and when."""
    if closed_by_person(p):
        return p.get("closedBy"), ts(p.get("closedAt")) or when(p["createdAt"])
    cmd = active_ignore or close_cmd
    at = ts(cmd.get("createdAt")) if cmd else None
    return (cmd.get("author") if cmd else None), at or ts(p.get("closedAt")) or when(p["createdAt"])


def _marked_removed(comment: Json) -> str | None:
    """The reason in a `recheck: removed` comment; "" when it gives none, None without the line.

    Lines inside code fences are skipped, so a comment that only shows the syntax says nothing.
    """
    fence: str | None = None
    marked, words = False, []
    for line in (comment.get("body") or "").splitlines():
        if marker := FENCE.match(line.strip()):
            token = marker.group(1)
            if fence is None:
                fence = token
            elif token[0] == fence[0] and len(token) >= len(fence):
                fence = None
        elif fence is None and (found := REMOVED.match(line)):
            marked = True
            words.append(found.group(1))
            continue
        words.append(line)
    return _strip_dependabot_commands("\n".join(words)) if marked else None


def _removal(p: Json) -> tuple[str, str] | None:
    """(who, reason) from the latest trusted `recheck: removed` comment, if there is one.

    The person who closed the pull request is trusted on it, as for their reason: see _rationale.
    """
    for c in reversed(_sorted_comments(p)):
        closer = closed_by_person(p) and c.get("author") == p.get("closedBy")
        if not ((closer and not _is_bot_comment(c)) or _is_trusted_human(c, p)):
            continue
        if (why := _marked_removed(c)) is not None:
            return str(c.get("author")), why
    return None


def _listed(graph: set[PkgKey], ecosystem: str, name: str) -> bool:
    """Whether the dependency graph lists a package, at any version or none.

    It errs towards listed: an entry with no ecosystem matches by name, and an action matches
    any action in its repository, such as `github/codeql-action/init`.
    """
    want = norm_pkg(ecosystem, name)
    for eco, found in graph:
        if eco not in {ecosystem, ""}:
            continue
        have = norm_pkg(ecosystem, found)
        if have == want or (ecosystem == "actions" and have.startswith(f"{want}/")):
            return True
    return False


def _retire(
    d: Decision, p: Json, entries: list[HeldBack], graph: set[PkgKey] | None, *, incomplete: bool
) -> None:
    """Retire a held-back update whose dependency a person says was removed.

    Both are needed: the person's statement, and a fresh dependency graph that lists none of the
    packages still held. The graph alone never retires one, since it may not cover everything
    deployed. Nothing is stored, so the decision returns if a package is listed again.
    """
    if (statement := _removal(p)) is None:
        return
    who, why = statement
    if not why:
        refused = "it gives no reason"
    elif incomplete or not entries:
        refused = "not every package in this group could be read"
    elif graph is None:
        refused = "no readable, fresh dependency graph (SBOM)"
    elif unread := sorted(h.name for h in entries if h.ecosystem not in GRAPH_ECOSYSTEMS):
        refused = f"the dependency graph cannot show the absence of {', '.join(unread)}"
    elif listed := sorted(h.name for h in entries if _listed(graph, h.ecosystem, h.name)):
        refused = f"the dependency graph still lists {', '.join(listed)}"
    else:
        d.retired = f"{who} says the dependency was removed: {why}"
        d.triggers.clear()
        return
    d.reason += f" (`recheck: removed` by {who} not accepted: {refused})"


def _rationale(p: Json, login: str | None, anchor: Json | None = None) -> str | None:
    """The decider's reason: the words beside their command, else their last trusted comment.

    `anchor` is the comment holding the command in force. When it has words besides bot
    commands, they are the reason, so a later remark such as "tracking in #88" does not replace
    it. Without an anchor, or when it holds only commands, the decider's last trusted comment
    (else review) with something besides bot commands is the reason.
    """
    if not login:
        return None  # a deleted account: never match it against another login
    # GitHub let the closer close the PR, which needs triage access, so their own words count
    # even when the token cannot see why: a private org member shows as CONTRIBUTOR or NONE.
    closer = closed_by_person(p) and login == p.get("closedBy")
    for items in (_sorted_comments(p), p.get("reviews") or []):
        said = [
            (c, cleaned)
            for c in items
            if c.get("author") == login
            and _marked_removed(c) is None  # says the hold is obsolete, not why it was made
            and ((closer and not _is_bot_comment(c)) or _is_trusted_human(c, p))
            and (cleaned := _strip_dependabot_commands(c.get("body") or ""))
        ]
        if said:
            return next((text for c, text in said if c is anchor), said[-1][1])
    return None


def _evidence_truncated(p: Json) -> bool:
    """Whether the pull request has more comments or reviews than were fetched."""
    comments = p.get("comments") or []
    comment_count = p.get("commentCount")
    if isinstance(comment_count, int):
        if comment_count > len(comments):
            return True
    elif len(comments) >= COMMENTS_FETCHED:
        return True
    review_count = p.get("reviewCount")
    return isinstance(review_count, int) and review_count > len(p.get("reviews") or [])


def _proposes_newer(q: Json, proposed: str, held: HeldBack) -> bool:
    """Whether a later pull request still offers the held-back version, or a later one.

    The caller passes only PRs opened after the decision. Versions that cannot be compared,
    such as commit SHAs, count, though after an ignore one may be lower: unlike _hold_ended,
    a wrong guess here only asks a person to look again; it never ends a hold.
    """
    if q.get("state") == "MERGED":
        return False  # merged below the held version: it is installed, not on offer
    new_key, proposed_key = version(held.new), version(proposed)
    return new_key is None or proposed_key is None or proposed_key >= new_key


def held_back_decision(
    rules: Rules,
    p: Json,
    entries: list[HeldBack],
    *,
    grouped_gap: bool,
    directive: tuple[dict[str, tuple[Json, str]], Json | None] | None = None,
) -> Decision:
    """The decision behind one closed PR (manual, deleted account, or @dependabot ignore/close)."""
    ignores, close_cmd = directive if directive is not None else _dependabot_directives(p)
    if entries and GROUP.search(p["title"]) and not closed_by_person(p) and close_cmd is None:
        # A bot-closed group: report only the ignores behind the packages it still holds.
        held = {norm_pkg(pr_ecosystem(p), h.name) for h in entries} | {"this"}
        ignores = {target: value for target, value in ignores.items() if target in held}
    active_ignore, ignore_line = next(reversed(ignores.values()), (None, None))
    login, decided_at = _decider(p, active_ignore, close_cmd)
    decided_by = login or ("a deleted account" if closed_by_person(p) else "unknown")

    # Prefer the decider's own words over bare @dependabot commands, and the words beside the
    # command in force over a later remark. A person who closed it gave no command, so their
    # last comment stands.
    anchor = None if closed_by_person(p) else (active_ignore or close_cmd)
    rationale = _rationale(p, login, anchor)
    command = (ignore_line or "@dependabot ignore") if active_ignore is not None else None
    reason = (
        rationale
        or command
        or ("@dependabot close" if close_cmd is not None else "closed without a comment")
    )
    if command is not None:
        reason += " (Dependabot told to ignore it, so no newer pull request will come)"
    truncated = _evidence_truncated(p)
    if truncated:
        reason += " (closure comment evidence may be truncated; verify on GitHub)"

    subjects = [f"{h.name} held at {h.have or h.old}, not {h.new}" for h in entries]
    d = Decision(
        f"dependabot-pr-{p['number']}",
        "dependabot_prs",
        "; ".join(subjects) or "grouped update with unavailable package details",
        p["url"],
        decided_by,
        decided_at,
        reason,
        packages=[(h.ecosystem, h.name) for h in entries],
        prs=[
            p,
            *sorted(
                {q["number"]: q for h in entries for q, _ in h.later}.values(),
                key=lambda q: when(q["createdAt"]),
            ),
        ],
        stated=rationale or "",
    )
    if not truncated:
        rules.no_reason(d, rationale, "closed")
    rules.review_due(d)
    if command is not None:
        d.triggers.append(
            ("dependabot_ignored", f"Dependabot was told to ignore future updates ({command})")
        )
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
        newer = [
            (q, v)
            for q, v in h.later
            if when(q["createdAt"]) > d.decided_at and _proposes_newer(q, v, h)
        ]
        if newer:
            prefix = f"{h.name}: " if grouped else ""
            q, proposed = newer[-1]
            d.triggers.append(
                ("newer_version", f"{prefix}Dependabot #{q['number']} proposes {proposed}")
            )
        before = len(d.triggers)
        rules.new_advisory(d, h.name, ecosystem=h.ecosystem or None)
        if len(d.triggers) > before and grouped:
            trigger, why = d.triggers[-1]
            d.triggers[-1] = (trigger, f"{h.name}: {why}")
    return d


def _unobeyed_command(
    p: Json, directive: tuple[dict[str, tuple[Json, str]], Json | None], now: datetime
) -> tuple[Json, str] | None:
    """The latest trusted ignore or close command Dependabot has not acted on, with its line.

    Dependabot closes a pull request on an ignore or close command. One still open more than
    DEPENDABOT_ACTS_WITHIN after such a command shows Dependabot did not obey it, so the
    decision it records is not in force, and nothing else would show it.
    """
    if p.get("state") != "OPEN":
        return None
    ignores, close_cmd = directive
    commands = [*ignores.values(), *([(close_cmd, "@dependabot close")] if close_cmd else [])]
    if p.get("closedByBot") and str(p.get("closedBy") or "").removesuffix("[bot]") == "dependabot":
        # Dependabot closed it and someone reopened it: a command before that close was obeyed,
        # and reopening lifts what it recorded, as GitHub documents. A saved pull from before
        # the close time was recorded cannot tell, so it says nothing.
        last_close = ts(p.get("lastClosedAt"))
        commands = [
            (c, line)
            for c, line in commands
            if last_close is not None
            and (said := ts(c.get("createdAt"))) is not None
            and said > last_close
        ]
    late = [
        (c, line)
        for c, line in commands
        if (said := ts(c.get("createdAt"))) is not None and now - said > DEPENDABOT_ACTS_WITHIN
    ]
    return max(late, key=lambda cl: when(cl[0]["createdAt"])) if late else None


def unobeyed_command_decision(rules: Rules, p: Json, command: Json, line: str) -> Decision:
    """The decision behind an open pull request whose ignore or close command was not obeyed.

    It has the ID a held-back decision for the same pull request has, so one issue follows it
    once Dependabot closes the pull request.
    """
    login = command.get("author")
    said = when(command["createdAt"])
    rationale = _rationale(p, login, command)
    eco = pr_ecosystem(p)
    updates, _ = pr_updates(p)
    d = Decision(
        f"dependabot-pr-{p['number']}",
        "dependabot_prs",
        f"pull request still open after {line}",
        p["url"],
        login or "unknown",
        said,
        rationale or line,
        packages=[(eco, name) for name, _, _ in updates],
        prs=[p],
    )
    rules.no_reason(d, rationale, "told Dependabot")
    d.triggers.append(
        (
            "command_not_obeyed",
            (
                f"{line} was posted {said:%Y-%m-%d %H:%M} UTC, but Dependabot has not closed "
                "the pull request, so the update is not held back"
            ),
        )
    )
    return d


def held_back_updates(
    rules: Rules, prs: list[Json], installed: dict[str, str], graph: set[PkgKey] | None = None
) -> list[Decision]:
    """One decision per Dependabot pull request held back that still applies.

    Also one per open pull request whose trusted ignore or close command Dependabot did not
    obey: see _unobeyed_command.
    """
    external = _cross_pr_unignores(prs)
    directives = {p["number"]: _dependabot_directives(p, external.get(p["number"])) for p in prs}
    active, incomplete = held_packages(prs, installed, directives)
    by_number = {p["number"]: p for p in prs}
    held = []
    for number in sorted(active.keys() | incomplete.keys()):
        p, entries = by_number[number], active.get(number, [])
        gap = number in incomplete
        d = held_back_decision(rules, p, entries, grouped_gap=gap, directive=directives[number])
        _retire(d, p, entries, graph, incomplete=gap)
        held.append(d)
    unobeyed = [
        unobeyed_command_decision(rules, p, *found)
        for p in prs
        if (found := _unobeyed_command(p, directives[p["number"]], rules.now))
    ]
    return sorted(held + unobeyed, key=lambda d: int(d.id.rsplit("-", 1)[-1]))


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
                alerts=[a],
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
                alerts=[a],
            )
            rules.past_due(d, [("", sev, d.decided_at)])
        else:
            continue
        found.append(d)
    return found


def secret_scanning(rules: Rules, alerts: list[Json]) -> list[Decision]:
    """Every open alert, any closed without revoking, and any marked revoked but still active."""
    found = []
    for a in sorted(alerts, key=lambda a: a["number"]):
        subject = a.get("secret_type_display_name") or a.get("secret_type", "secret")
        validity = str(a.get("validity") or "unknown").lower()
        resolution = a.get("resolution")
        is_revoked = resolution == "revoked"
        if a["state"] == "open":
            d = Decision(
                f"secret-scanning-{a['number']}",
                "secret_scanning_alerts",
                subject,
                a["html_url"],
                None,
                when(a["created_at"]),
                "open",
                alerts=[a],
            )
            d.triggers.append(
                (
                    "secret_open",
                    f"open {rules.age(d.decided_at)} days; GitHub says it is {validity}",
                )
            )
        elif a["state"] == "resolved" and (not is_revoked or validity != "inactive"):
            comment = a.get("resolution_comment")
            d = Decision(
                f"secret-scanning-{a['number']}",
                "secret_scanning_alerts",
                subject,
                a["html_url"],
                (a.get("resolved_by") or {}).get("login") or "unknown",
                when(a.get("resolved_at") or a.get("updated_at") or a.get("created_at")),
                f"closed as {resolution}: {comment or 'no comment'}",
                alerts=[a],
            )
            if validity == "active":
                msg = (
                    "marked revoked, but GitHub says it still works"
                    if is_revoked
                    else "closed without revoking, and GitHub says it still works"
                )
                d.triggers.append(("secret_active", msg))
            elif is_revoked:
                d.triggers.append(
                    (
                        "assumption_unverifiable",
                        "marked revoked; GitHub cannot verify inactive validity",
                    )
                )
            if not is_revoked:
                rules.no_reason(d, comment, "closed")
                rules.review_due(d)
        else:
            continue
        found.append(d)
    return found


def analyse(
    data: Json,
    policy: Policy | None = None,
    now: datetime | None = None,
    checked_at: datetime | None = None,
) -> list[Decision]:
    """Every decision not to fix in one pull; those with triggers need another look.

    Ages are counted to `now`, by default when the data was pulled. Evidence is judged fresh
    or stale as of `checked_at`, by default `now`: a saved pull read again later is not
    evidence that an assumption holds today.
    """

    def source(name: str) -> list[Json]:
        found: list[Json] = data[name] if available(data, name) else []
        return found

    alerts, prs = source("dependabot_alerts"), source("dependabot_prs")
    rules = Rules(policy or Policy(), now or when(data["pulled_at"]), alerts)
    graph = data.get("sbom")
    creation = graph.get("creationInfo") if isinstance(graph, dict) else None
    created = ts(creation.get("created")) if isinstance(creation, dict) else None
    check_time = when(data["pulled_at"])
    fresh_graph = created is not None and timedelta(0) <= check_time - created <= timedelta(
        days=rules.policy.evidence_days
    )
    usable = available(data, "sbom") and fresh_graph
    installed = installed_versions(data["sbom"]) if usable else {}
    listed = (
        {found for p in data["sbom"]["packages"] if (found := _sbom_pkg_identity(p))}
        if usable
        else None
    )
    decisions = (
        dismissed_dependabot_alerts(rules, alerts)
        + auto_dismissed_dependabot_alerts(rules, alerts)
        + open_dependabot_alerts(rules, alerts, prs)
        + held_back_updates(rules, prs, installed, listed)
        + code_scanning(rules, source("code_scanning_alerts"))
        + secret_scanning(rules, source("secret_scanning_alerts"))
    )
    evidence = read_evidence(data, rules, installed, checked_at or rules.now)
    resting_on: defaultdict[str, list[str]] = defaultdict(list)
    for d in decisions:
        if d.retired:
            continue  # nothing left to test, and it rests on no shared assumption
        d.checks = assumptions.check(d.reason if d.stated is None else d.stated, d, evidence)
        if d.source == "dependabot_prs" and d.prs and _evidence_truncated(d.prs[0]):
            d.checks.append(
                Check(
                    "incomplete-declaration",
                    assumptions.UNKNOWN,
                    "decision rationale may be truncated",
                    "assumption_unverifiable",
                    "incomplete_declaration",
                    "absent",
                )
            )
        d.triggers += [(c.trigger, f"{c.name}: {c.evidence}") for c in d.checks if c.trigger]
        for c in d.checks:
            if c.name not in assumptions.BUILTINS:
                resting_on[c.name].append(d.id)
    for d in decisions:  # one failing control flags every decision resting on it
        for c in d.checks:
            if others := [i for i in resting_on.get(c.name, []) if i != d.id]:
                d.shared_with[c.name] = others
    return decisions


def read_evidence(
    data: Json, rules: Rules, installed: dict[str, str], checked_at: datetime
) -> assumptions.Evidence:
    """What this pull read, and when, for testing the assumptions behind decisions."""
    pulled_at = when(data["pulled_at"])
    unavailable = {}
    for name in assumptions.LABELS:
        if not available(data, name):
            value = data.get(name)
            why = value.get("unavailable") if isinstance(value, dict) else None
            unavailable[name] = str(why or "not in this pull")
    read_at = dict.fromkeys(assumptions.LABELS, pulled_at)
    shared: dict[str, assumptions.Shared] = {}
    shared_errors: dict[str, str] = {}
    if available(data, assumptions.SHARED):
        try:
            shared, shared_errors = assumptions.load_shared(data[assumptions.SHARED].get("text"))
        except (TypeError, ValueError) as exc:  # a file that won't parse defines nothing
            unavailable[assumptions.SHARED] = str(exc)
    sbom = data.get("sbom")
    if isinstance(sbom, dict):  # the SBOM says when GitHub generated it
        creation = sbom.get("creationInfo")
        created = ts(creation.get("created")) if isinstance(creation, dict) else None
        if created is None:
            read_at.pop("sbom", None)
        else:
            read_at["sbom"] = created

    def dated_epss(alert: Json) -> float | None:
        score = epss(alert)
        raw = (alert.get("security_advisory") or {}).get("epss")
        raw = raw[0] if isinstance(raw, list) and raw else raw
        observed = ts(raw.get("updated_at")) if isinstance(raw, dict) else None
        if observed is None or not timedelta(0) <= checked_at - observed <= timedelta(
            days=rules.policy.evidence_days
        ):
            return None
        return score

    return assumptions.Evidence(
        now=checked_at,
        max_age_days=rules.policy.evidence_days,
        epss_threshold=rules.policy.epss,
        read_at=read_at,
        unavailable=unavailable,
        installed=lambda eco, name: _lookup_installed(installed, eco, name),
        alerts_for=lambda eco, name: rules.advisories.get(_pkg_key(eco or None, name), []),
        epss=dated_epss,
        shared=shared,
        shared_errors=shared_errors,
    )
