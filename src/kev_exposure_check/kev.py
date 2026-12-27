"""Reading the CISA KEV catalog: from a file, or from the one official URL when the caller asks for it."""
from __future__ import annotations

import hashlib
import http.client
import json
import urllib.parse
import urllib.request

OFFICIAL_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
OFFICIAL_HOST = "www.cisa.gov"
MAX_BYTES = 50 * 1024 * 1024
REQUIRED = ("cveID", "vendorProject", "product")
OPTIONAL_TEXT = ("vulnerabilityName", "dateAdded", "dueDate", "knownRansomwareCampaignUse", "requiredAction")


class _CisaOnlyRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parts = urllib.parse.urlsplit(newurl)
        if parts.scheme != "https" or (parts.hostname or "").lower() != OFFICIAL_HOST or parts.port not in (None, 443):
            raise KevError("refusing redirect outside https://www.cisa.gov/")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class KevError(Exception):
    """The catalog could not be read or is not shaped like a KEV catalog."""


def fetch_official(timeout: float = 60.0) -> bytes:
    parts = urllib.parse.urlsplit(OFFICIAL_URL)
    if parts.scheme != "https" or (parts.hostname or "").lower() != OFFICIAL_HOST:
        raise KevError("refusing non-HTTPS or off-host KEV feed URL")
    req = urllib.request.Request(OFFICIAL_URL, headers={"User-Agent": "kev-exposure-check"})
    opener = urllib.request.build_opener(_CisaOnlyRedirectHandler())
    try:
        with opener.open(req, timeout=timeout) as resp:  # noqa: S310 (fixed https URL, restricted redirects)
            data = resp.read(MAX_BYTES + 1)
    except KevError:
        raise
    except (OSError, ValueError, http.client.HTTPException) as exc:  # ValueError: a malformed redirect address
        raise KevError(f"could not fetch the official KEV feed: {exc}") from exc
    if len(data) > MAX_BYTES:
        raise KevError("KEV feed larger than the 50 MiB safety cap")
    return data


def read_file(path: str) -> bytes:
    try:
        with open(path, "rb") as fh:
            data = fh.read(MAX_BYTES + 1)
    except OSError as exc:
        raise KevError(f"could not read KEV file: {exc}") from exc
    if len(data) > MAX_BYTES:
        raise KevError("KEV file larger than the 50 MiB safety cap")
    return data


def parse(data: bytes) -> tuple[dict, list[dict]]:
    """Return (catalog metadata, entries). The metadata carries the SHA-256 of the exact bytes read."""
    try:
        doc = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise KevError(f"KEV catalog is not valid UTF-8 JSON: {exc}") from exc
    vulns = doc.get("vulnerabilities") if isinstance(doc, dict) else None
    if not isinstance(vulns, list):
        raise KevError("KEV catalog has no 'vulnerabilities' list")
    if any(not isinstance(doc.get(k), (str, type(None))) for k in ("title", "catalogVersion", "dateReleased")):
        raise KevError("KEV catalog title, catalogVersion and dateReleased must be text")
    if not vulns or doc.get("count") not in (None, len(vulns)) or isinstance(doc.get("count"), (bool, float)):
        raise KevError("KEV catalog is incomplete: it has no entries, or its 'count' is not the number of its entries")
    entries = []
    for i, v in enumerate(vulns):
        if not isinstance(v, dict) or any(not isinstance(v.get(k), str) or not v.get(k).strip() for k in REQUIRED):
            raise KevError(f"KEV entry {i} lacks cveID, vendorProject or product")
        for opt in OPTIONAL_TEXT:
            if opt in v and v[opt] is not None and not isinstance(v[opt], str):
                raise KevError(f"KEV entry {i} has non-string {opt}")
        entries.append(v)
    meta = {
        "title": doc.get("title"),
        "catalogVersion": doc.get("catalogVersion"),
        "dateReleased": doc.get("dateReleased"),
        "count": doc.get("count"),
        "entries_read": len(entries),
        "sha256": hashlib.sha256(data).hexdigest(),
    }
    return meta, entries
