"""A small synthetic pull, shaped like GitHub's responses, pulled on 2026-06-01."""

import copy
from typing import Any


def alert(number, pkg, state, created, severity="high", **extra):
    return {
        "number": number,
        "state": state,
        "created_at": created,
        "html_url": f"https://github.com/owner/site/security/dependabot/{number}",
        "dependency": {"package": {"name": pkg, "ecosystem": "npm"}},
        "security_advisory": {
            "ghsa_id": f"GHSA-{number}",
            "cve_id": f"CVE-2026-{number:04}",
            "summary": "test",
            "updated_at": "2026-06-01T00:00:00Z",
        },
        "security_vulnerability": {
            "severity": severity,
            "first_patched_version": {"identifier": "9.0.0"},
            "package": {"name": pkg, "ecosystem": "npm"},
        },
        **extra,
    }


def pr(number, title, state, created, closed=None, closed_by=None, bot=False, comments=()):
    return {
        "number": number,
        "title": title,
        "state": state,
        "url": f"https://github.com/owner/site/pull/{number}",
        "createdAt": created,
        "closedAt": closed,
        "mergedAt": closed if state == "MERGED" else None,
        "closedBy": closed_by,
        "closedByBot": bot,
        "comments": list(comments),
    }


DATA: dict[str, Any] = {
    "repo": "owner/site",
    "pulled_at": "2026-06-01T00:00:00+00:00",
    "settings": {"private": False},
    "repo_id": 42,
    "dependabot_alerts": [
        # Dismissed with a reason 30 days ago: holds.
        alert(
            1,
            "lodash",
            "dismissed",
            "2026-04-01T00:00:00Z",
            dismissed_at="2026-05-02T00:00:00Z",
            dismissed_by={"login": "alice"},
            dismissed_reason="not_used",
            dismissed_comment="Only in tests.",
        ),
        # Dismissed with no comment, 120 days ago; and a new advisory for the same package since.
        alert(
            2,
            "minimist",
            "dismissed",
            "2026-01-01T00:00:00Z",
            dismissed_at="2026-02-01T00:00:00Z",
            dismissed_by={"login": "bob"},
            dismissed_reason="tolerable_risk",
            dismissed_comment=None,
        ),
        alert(3, "minimist", "open", "2026-05-20T00:00:00Z", severity="medium"),
        # Open and critical for 20 days, no pull request; EPSS high.
        alert(
            4,
            "tar",
            "open",
            "2026-05-12T00:00:00Z",
            severity="critical",
            security_advisory={
                "ghsa_id": "GHSA-4",
                "cve_id": "CVE-2026-0004",
                "summary": "t",
                "epss": {"percentage": 0.42, "percentile": 0.99},
            },
        ),
        # A second, recent and low alert for the same package: grouped with the first.
        alert(7, "tar", "open", "2026-05-30T00:00:00Z", severity="low"),
        # A fixed alert is not a decision.
        alert(5, "axios", "fixed", "2026-01-01T00:00:00Z"),
        # Auto-dismissed alerts are one decision per rule (ecosystem and scope); a low one holds.
        alert(
            6,
            "debug",
            "auto_dismissed",
            "2026-01-01T00:00:00Z",
            severity="low",
            dependency={"package": {"name": "debug", "ecosystem": "npm"}, "scope": "development"},
            auto_dismissed_at="2026-01-01T00:00:00Z",
        ),
    ],
    "dependabot_prs": [
        # Held back by a person, then a newer version proposed.
        pr(
            10,
            "Bump typescript from 5.0.0 to 6.0.0",
            "CLOSED",
            "2026-04-01T00:00:00Z",
            "2026-04-02T00:00:00Z",
            "carol",
            comments=[
                {
                    "author": "carol",
                    "createdAt": "2026-04-02T00:00:00Z",
                    "body": "Breaks the build.",
                }
            ],
        ),
        pr(11, "Bump typescript from 5.0.0 to 6.1.0", "OPEN", "2026-05-15T00:00:00Z"),
        # Held back, but a later update was merged: no longer a decision.
        pr(
            12,
            "build(deps): bump react from 18.0.0 to 19.0.0",
            "CLOSED",
            "2026-03-01T00:00:00Z",
            "2026-03-02T00:00:00Z",
            "carol",
        ),
        pr(
            13,
            "build(deps): bump react from 18.0.0 to 19.1.0",
            "MERGED",
            "2026-04-01T00:00:00Z",
            "2026-04-02T00:00:00Z",
            "carol",
        ),
        # Superseded by Dependabot itself: not a person's decision.
        pr(
            14,
            "Bump vite from 5.0.0 to 5.1.0",
            "CLOSED",
            "2026-05-01T00:00:00Z",
            "2026-05-03T00:00:00Z",
            "dependabot",
            bot=True,
        ),
        # Held back, but the SBOM shows it was upgraded by hand since.
        pr(
            15,
            "Bump eslint from 8.0.0 to 9.0.0",
            "CLOSED",
            "2026-05-01T00:00:00Z",
            "2026-05-02T00:00:00Z",
            "dave",
            comments=[{"author": "dave", "createdAt": "2026-05-02T00:00:00Z", "body": "Later."}],
        ),
    ],
    "code_scanning_alerts": [
        {
            "number": 20,
            "state": "dismissed",
            "created_at": "2025-12-01T00:00:00Z",
            "html_url": "https://github.com/owner/site/cs/20",
            "rule": {"id": "js/sql-injection", "security_severity_level": "high"},
            "most_recent_instance": {"location": {"path": "src/db.js"}},
            "dismissed_at": "2026-01-01T00:00:00Z",
            "dismissed_by": {"login": "alice"},
            "dismissed_reason": "false positive",
            "dismissed_comment": "Input is a constant.",
        },
        {
            "number": 21,
            "state": "open",
            "created_at": "2026-05-25T00:00:00Z",
            "html_url": "https://github.com/owner/site/cs/21",
            "rule": {"id": "js/xss", "security_severity_level": "medium"},
            "most_recent_instance": {"location": {"path": "src/view.js"}},
        },
    ],
    "secret_scanning_alerts": [
        {
            "number": 30,
            "state": "resolved",
            "created_at": "2026-05-01T00:00:00Z",
            "html_url": "https://github.com/owner/site/ss/30",
            "secret_type_display_name": "AWS Access Key ID",
            "resolution": "used_in_tests",
            "resolved_at": "2026-05-02T00:00:00Z",
            "resolved_by": {"login": "bob"},
            "resolution_comment": "Fake key in a fixture.",
            "validity": "active",
        },
        {
            "number": 31,
            "state": "resolved",
            "created_at": "2026-05-01T00:00:00Z",
            "html_url": "https://github.com/owner/site/ss/31",
            "secret_type_display_name": "GitHub Token",
            "resolution": "revoked",
            "resolved_at": "2026-05-02T00:00:00Z",
            "resolved_by": {"login": "bob"},
            "validity": "inactive",
        },
    ],
    "shared_assumptions": {"path": ".github/recheck-assumptions.json", "text": None},
    "sbom": {
        "packages": [
            {"name": "npm:typescript", "versionInfo": "5.0.0"},
            {"name": "npm:eslint", "versionInfo": "9.2.0"},
        ]
    },
}


def graph(packages, created="2026-06-01T00:00:00Z"):
    result = [{**pkg, "SPDXID": f"SPDXRef-pkg-{i}"} for i, pkg in enumerate(packages)]
    return {
        "spdxVersion": "SPDX-2.3",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "com.github.owner/site",
        "creationInfo": {"created": created},
        "packages": result,
        "relationships": [
            {
                "spdxElementId": "SPDXRef-DOCUMENT",
                "relatedSpdxElement": p["SPDXID"],
                "relationshipType": "DESCRIBES",
            }
            for p in result
        ],
    }


def data():
    result = copy.deepcopy(DATA)
    result["sbom"] = graph(result["sbom"]["packages"])
    return result
