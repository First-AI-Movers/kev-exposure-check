"""Report building. The JSON report carries no wall-clock time, so equal inputs give equal bytes."""
from __future__ import annotations

import datetime
import hashlib
import json
import re
from urllib.parse import quote

from . import __version__

LIMITS = [
    "The KEV catalog has no version ranges. A match means the product has at least one KEV entry; it does not mean the "
    "installed version is vulnerable. Check each CVE against the vendor advisory for the version in use.",
    "A missing match is not a clean bill: the inventory name may differ from the catalog name, and KEV lists only "
    "vulnerabilities with known exploitation, not all vulnerabilities.",
    "EXACT = vendor and product both equal after normalization. PRODUCT_ONLY = product equal, vendor absent or different. "
    "FUZZY (opt-in) = one product name's tokens contain the other's, or a vendor-level hit on a catch-all catalog entry.",
    "Of a CycloneDX SBOM the main component, the components and the services are read, not the tools that made the file.",
    "This tool only reads the files you give it (and the official KEV feed if you pass --fetch). It scans no system.",
]

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"


def build(kev_meta: dict, kev_source: str, assets: list, skipped: list, results: list[list[dict]], fuzzy: bool,
          as_of: str | None, inventory_files: list[str]) -> dict:
    rows = []
    counts = {"EXACT": 0, "PRODUCT_ONLY": 0, "FUZZY": 0}
    flagged = 0
    cve_ids: set[str] = set()
    for idx, a in sorted(enumerate(assets), key=lambda t: (t[1].asset, t[1].vendor, t[1].product, t[1].version,
                                                              t[1].source, t[1].line or 0, t[0])):
        exposures = results[idx]
        if as_of:
            for ex in exposures:
                for c in ex["cves"]:
                    c["past_due"] = bool(c["dueDate"]) and c["dueDate"] < as_of
        if exposures:
            flagged += 1
        for ex in exposures:
            counts[ex["confidence"]] += 1
            cve_ids.update(c["cveID"] for c in ex["cves"])
        rows.append({"asset": a.asset, "vendor": a.vendor, "product": a.product, "version": a.version,
                     "source": a.source, "line": a.line, "doubt": a.doubt, "cells": a.cells, "exposures": exposures})
    return {
        "schema": "kev-exposure-report/v1",
        "complete": not (skipped or any(a.doubt for a in assets)),
        "tool": {"name": "kev-exposure-check", "version": __version__},
        "kev": dict(kev_meta, source=kev_source),
        "inventory": {"files": inventory_files, "assets": len(assets), "skipped_rows": skipped},
        "options": {"fuzzy": fuzzy, "as_of": as_of},
        "summary": {"assets_flagged": flagged, "assets_total": len(assets), "exposures_by_confidence": counts,
                    "distinct_cves": len(cve_ids)},
        "limits": LIMITS,
        "assets": rows,
    }


def to_json(report: dict) -> str:
    return json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def to_sarif(report: dict) -> str:
    """Render matched KEV exposures as deterministic SARIF 2.1.0 (no wall-clock time, no absolute host paths).

    It carries every property GitHub code scanning requires. A CSV match points at its line; JSON inventories give no
    line numbers, so their matches point at line 1."""
    level_map = {"EXACT": "error", "PRODUCT_ONLY": "warning", "FUZZY": "note"}
    rules_by_id: dict[str, dict] = {}
    results: list[dict] = []
    for asset in report["assets"]:
        for ex in asset["exposures"]:
            for cve in ex["cves"]:
                cve_id = cve["cveID"]
                if cve_id not in rules_by_id:
                    rules_by_id[cve_id] = {
                        "id": cve_id,
                        "name": cve_id,
                        "shortDescription": {"text": cve["name"] or cve_id},
                        "fullDescription": {"text": f"{cve_id} is in the CISA Known Exploited Vulnerabilities catalog"
                                                    + (f": {cve['name']}" if cve["name"] else "") + "."},
                        "help": {"text": (f"Catalog required action: {cve['requiredAction']} " if cve["requiredAction"] else "")
                                         + LIMITS[0]},
                        "properties": {
                            "knownRansomwareCampaignUse": cve["knownRansomwareCampaignUse"],
                        },
                    }
                due = cve["dueDate"] or "-"
                line = asset["line"] or 1
                past = " (past due)" if cve.get("past_due") else ""
                fp_src = f"{asset['source']}\0{asset['asset']}\0{asset['vendor']}\0{asset['product']}\0{asset['version']}\0{cve_id}"
                fp = hashlib.sha256(fp_src.encode("utf-8")).hexdigest()[:16]
                results.append({
                    "ruleId": cve_id,
                    "level": level_map.get(ex["confidence"], "note"),
                    "message": {
                        "text": (f"{asset['asset']} matched {ex['kev_vendor']} / {ex['kev_product']} "
                                 f"({ex['confidence']}, due {due}{past})"),
                    },
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": {"uri": quote(asset["source"], safe="/")},
                            "region": {"startLine": line, "startColumn": 1, "endLine": line, "endColumn": 2},
                        }
                    }],
                    "partialFingerprints": {
                        "primaryLocationLineHash": fp,
                    },
                    "properties": {
                        "asset": asset["asset"],
                        "confidence": ex["confidence"],
                        "dueDate": cve["dueDate"],
                        "pastDue": bool(cve.get("past_due")),
                        "ransomwareKnown": cve["knownRansomwareCampaignUse"] == "Known",
                    },
                })
    sarif = {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "kev-exposure-check",
                    "version": __version__,
                    "rules": [rules_by_id[k] for k in sorted(rules_by_id)],
                }
            },
            "results": results,
            "properties": {
                "schema": report["schema"],
                "complete": report["complete"],
                "catalogVersion": report["kev"].get("catalogVersion"),
                "catalogSha256": report["kev"].get("sha256"),
                "asOf": report["options"].get("as_of"),
                "fuzzy": report["options"]["fuzzy"],
            },
        }],
    }
    return json.dumps(sarif, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
_MARKUP = re.compile(r"[\\`*\[\]|]")


def _cell(text: str) -> str:
    """Report text as inert Markdown: control characters become spaces, and every character that could start markup,
    the backslash included, is escaped in one pass so that input cannot cancel an escape."""
    s = _CONTROL.sub(" ", str(text)).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return _MARKUP.sub(lambda m: "\\" + m.group(), s)


def _code(text: str) -> str:
    return _CONTROL.sub(" ", str(text)).replace("<", "&lt;").replace(">", "&gt;").replace("`", "'")


def to_markdown(report: dict) -> str:
    k, s = report["kev"], report["summary"]
    out = ["# KEV exposure report", "",
           f"Catalog `{_code(k.get('catalogVersion'))}` released {_cell(k.get('dateReleased'))} ({k.get('entries_read')} entries, "
           f"SHA-256 `{_code(k.get('sha256'))}`, read from {_cell(k.get('source'))}).", "",
           "## Read this first", ""]
    out += [f"- {line}" for line in report["limits"]]
    out += ["", "## Summary", ""]
    if not report["complete"]:
        out.append("- **INCOMPLETE.** Not every entry could be read with certainty, so a match may be missing. See \"Check these entries\".")
    out += [f"- Assets: {s['assets_total']}; flagged: {s['assets_flagged']}; distinct CVEs: {s['distinct_cves']}",
            "- Exposures by confidence: " + ", ".join(f"{t} {n}" for t, n in s["exposures_by_confidence"].items()),
            f"- Fuzzy matching: {'on' if report['options']['fuzzy'] else 'off'}"]
    if report["options"].get("as_of"):
        out.append(f"- As-of date: {report['options']['as_of']}")
    sk = report["inventory"]["skipped_rows"]
    doubtful = [a for a in report["assets"] if a["doubt"]]
    if sk or doubtful:
        out += ["", "## Check these entries", ""]
        for r, what in [(r, f"skipped, {r['reason']}") for r in sk] + [(a, f"read as product `{_code(a['product'])}`, {a['doubt']}") for a in doubtful]:
            place = f", line {r['line']}" if r["line"] else ""
            reason = what if r in doubtful else _cell(what)
            out.append(f"- {_cell(r['source'])}{place}: {reason}; it holds " + (", ".join(f"`{_code(c)}`" for c in r["cells"]) or "nothing"))
    flagged = [a for a in report["assets"] if a["exposures"]]
    if flagged:
        out += ["", "## Flagged assets", ""]
    for a in flagged:
        out += [f"### {_cell(a['asset'])}", "",
                f"Inventory: vendor `{_code(a['vendor'] or '-')}`, product `{_code(a['product'])}`, version `{_code(a['version'] or '-')}`", ""]
        for ex in a["exposures"]:
            ransom = " ransomware use: known;" if ex["ransomware_known"] else ""
            out.append(f"- **{ex['confidence']}** {_cell(ex['kev_vendor'])} / {_cell(ex['kev_product'])}: "
                       f"{ex['cve_count']} CVE(s);{ransom} earliest due {_cell(ex['earliest_due_date'] or '-')}"
                       + (f" ({_cell(ex['note'])})" if ex["note"] else ""))
            out += ["", "  | CVE | Due | Ransomware | Name |", "  |---|---|---|---|"]
            for c in ex["cves"]:
                out.append(f"  | {_cell(c['cveID'])} | {_cell(c['dueDate'] or '-')}{' (past due)' if c.get('past_due') else ''} | "
                           f"{_cell(c['knownRansomwareCampaignUse'])} | {_cell(c['name'])} |")
            actions = sorted({c["requiredAction"] for c in ex["cves"] if c["requiredAction"]})
            if actions:
                out += ["", f"  Required action (catalog): {_cell(actions[0])}"
                        + (f" (+{len(actions) - 1} other wording(s) in the JSON report)" if len(actions) > 1 else "")]
            out.append("")
    if not flagged:
        out += ["", "No asset matched a KEV entry at the selected confidence. See the limits above."
                + ("" if report["complete"] else " **This run is incomplete.**")]
    return "\n".join(out).rstrip() + "\n"


def parse_date(text: str) -> str:
    return datetime.date.fromisoformat(text).isoformat()
