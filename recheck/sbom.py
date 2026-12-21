"""Read GitHub's asynchronous SPDX dependency-graph report safely."""

from __future__ import annotations

import json
import re
import subprocess
import time
from datetime import datetime
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

Json = dict[str, Any]
API_HOST = "api.github.com"
DOWNLOAD_HOST = "dgpproduction.blob.core.windows.net"
MAX_BYTES = 32 * 1024 * 1024
POLL_SECONDS = 60
REQUEST_SECONDS = 10
HTTP_CREATED, HTTP_PENDING, HTTP_REDIRECT, HTTP_OK = 201, 202, 302, 200


def timestamp(value: object) -> datetime | None:
    """Parse a timezone-qualified observation timestamp, rejecting ambiguous dates."""
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else None


def graph_valid(graph: object, repo: str) -> bool:  # noqa: PLR0911 - fail closed on each shape check
    """Require repository identity, a dated SPDX graph and consistent relationship references."""
    if not isinstance(graph, dict) or graph.get("unavailable"):
        return False
    if str(graph.get("name", "")).lower() != f"com.github.{repo.lower()}":
        return False
    creation = graph.get("creationInfo")
    if (
        not str(graph.get("spdxVersion", "")).startswith("SPDX-2.")
        or not isinstance(creation, dict)
        or timestamp(creation.get("created")) is None
    ):
        return False
    packages, relationships = graph.get("packages"), graph.get("relationships")
    if not isinstance(packages, list) or not packages or not isinstance(relationships, list):
        return False
    if any(
        not isinstance(p, dict)
        or not isinstance(p.get("SPDXID"), str)
        or not isinstance(p.get("name"), str)
        or not p["name"]
        or ("versionInfo" in p and not isinstance(p["versionInfo"], str))
        or ("externalRefs" in p and not isinstance(p["externalRefs"], list))
        for p in packages
    ):
        return False
    ids = {p["SPDXID"] for p in packages if isinstance(p["SPDXID"], str)}
    if len(ids) != len(packages) or graph.get("SPDXID") != "SPDXRef-DOCUMENT":
        return False
    ids.add("SPDXRef-DOCUMENT")
    return all(
        isinstance(r, dict)
        and isinstance(r.get("spdxElementId"), str)
        and isinstance(r.get("relatedSpdxElement"), str)
        and r["spdxElementId"] in ids
        and r["relatedSpdxElement"] in ids
        and isinstance(r.get("relationshipType"), str)
        for r in relationships
    )


class NoRedirect(HTTPRedirectHandler):
    """Inspect redirects without following them or forwarding credentials."""

    def redirect_request(self, *_args: object, **_kwargs: object) -> None:
        """Leave every redirect for the caller to handle."""


def allowed_url(url: object, host: str) -> bool:
    """Accept an HTTPS URL at one exact host, with no credentials or alternate port."""
    if not isinstance(url, str) or any(c.isspace() or not c.isprintable() for c in url):
        return False
    try:
        parsed = urlsplit(url)
        return parsed.scheme == "https" and parsed.netloc.lower() == host and not parsed.fragment
    except ValueError:
        return False


def request(url: str, token: str | None, timeout: float) -> tuple[int, str | None, bytes]:
    """Read a bounded response using a fresh HTTP handler; never follow a redirect."""
    if not allowed_url(url, API_HOST if token else DOWNLOAD_HOST):
        raise ValueError("unsafe SBOM request destination")
    headers = {"User-Agent": "recheck-ignores", "Accept": "application/vnd.github+json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    opener = build_opener(NoRedirect)
    req = Request(url, headers=headers)  # noqa: S310 - exact HTTPS host checked above
    try:
        response = opener.open(req, timeout=timeout)
    except HTTPError as exc:
        response = exc
    with response:
        raw = response.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raise ValueError("SBOM response exceeds size limit")
        return response.status, response.headers.get("Location"), raw


def collect(repo: str) -> Json:
    """Generate, poll and download a repository report within a bounded polling window."""
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo):
        return {"unavailable": "invalid SBOM repository identity"}
    try:
        token = subprocess.check_output(
            ["gh", "auth", "token", "--hostname", "github.com"],  # noqa: S607
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=REQUEST_SECONDS,
        ).strip()
        if not token:
            return {"unavailable": "SBOM authentication unavailable"}
        return _collect(repo, token)
    except (OSError, subprocess.SubprocessError, URLError, ValueError, TypeError):
        # Neither exception strings nor response bodies are safe: a signed URL may be present.
        return {"unavailable": "SBOM request failed or report was malformed"}


def _collect(repo: str, token: str) -> Json:  # noqa: PLR0911 - distinct failure reasons
    base = f"https://{API_HOST}/repos/{repo}/dependency-graph/sbom/"
    status, _, raw = request(base + "generate-report", token, REQUEST_SECONDS)
    if status != HTTP_CREATED:
        return {"unavailable": f"SBOM generation returned HTTP {status}"}
    payload = json.loads(raw)
    url = payload.get("sbom_url") if isinstance(payload, dict) else None
    if (
        not allowed_url(url, API_HOST)
        or not isinstance(url, str)
        or not re.fullmatch(re.escape(base) + r"fetch-report/[0-9a-fA-F-]+", url, re.IGNORECASE)
    ):
        return {"unavailable": "invalid SBOM report URL"}
    deadline = time.monotonic() + POLL_SECONDS
    delay = 2
    while (remaining := deadline - time.monotonic()) > 0:
        status, location, _ = request(url, token, min(REQUEST_SECONDS, remaining))
        if status == HTTP_REDIRECT:
            if not allowed_url(location, DOWNLOAD_HOST) or not isinstance(location, str):
                return {"unavailable": "untrusted SBOM download destination"}
            status, _, raw = request(location, None, REQUEST_SECONDS)
            if status != HTTP_OK:
                return {"unavailable": f"SBOM download returned HTTP {status}"}
            payload = json.loads(raw)
            graph = payload.get("sbom", payload) if isinstance(payload, dict) else None
            if isinstance(graph, dict) and graph_valid(graph, repo):
                return graph
            return {"unavailable": "invalid or mismatched SBOM graph"}
        if status not in {HTTP_PENDING, 429, 500, 502, 503, 504}:
            return {"unavailable": f"SBOM fetch returned HTTP {status}"}
        time.sleep(min(delay, max(0, deadline - time.monotonic())))
        delay = min(delay * 2, 8)
    return {"unavailable": "SBOM generation timed out"}
