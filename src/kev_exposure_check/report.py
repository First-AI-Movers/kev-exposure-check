"""Report building. The JSON report carries no wall-clock time, so equal inputs give equal bytes."""
from __future__ import annotations

import datetime
import hashlib
import json
import re
from urllib.parse import quote

from . import __version__
from .matcher import RANK

LIMITS = [
    "The KEV catalog has no version ranges. A match means the product has at least one KEV entry; it does not mean the "
    "installed version is vulnerable. Check each CVE against the vendor advisory for the version in use.",
    "A missing match is not a clean bill, and neither is exit code 0: read the assets to check by hand and the skipped rows too. The inventory name may differ from the catalog name, and KEV lists only "
    "vulnerabilities with known exploitation, not all vulnerabilities.",
    "EXACT = vendor and product both equal after normalization. VARIANT = the vendor agrees and the product is the same under another "
    "name, for example without its edition or version, or as one of the names in a catalog product; the note says how. PRODUCT_ONLY = "
    "product equal, vendor absent or different. FUZZY (opt-in) = one product name's tokens contain the other's, or a vendor-level hit on a catch-all catalog entry.",
    "This tool only reads the files you give it (and the official KEV feed if you pass --fetch). It scans no system.",
]

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SHOWN_ROWS = 50  # skipped rows printed in the Markdown report
GITHUB_SHOWN_RESULTS, GITHUB_MAX_RESULTS = 5_000, 25_000  # per run, from GitHub's SARIF documentation


def build(kev_meta: dict, kev_source: str, assets: list, skipped: list, results: list[list[dict]], fuzzy: bool,
          as_of: str | None, inventory_files: list[str], check_by_hand: list[dict] | tuple = ()) -> dict:
    rows = []
    counts = {tag: 0 for tag in RANK}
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
                     "source": a.source, "line": a.line, "exposures": exposures})
    return {
        "schema": "kev-exposure-report/v1",
        "tool": {"name": "kev-exposure-check", "version": __version__},
        "kev": dict(kev_meta, source=kev_source),
        "inventory": {"files": inventory_files, "assets": len(assets), "skipped_rows": skipped},
        "options": {"fuzzy": fuzzy, "as_of": as_of},
        "summary": {"assets_flagged": flagged, "assets_total": len(assets), "exposures_by_confidence": counts,
                    "distinct_cves": len(cve_ids), "check_by_hand": len(check_by_hand), "skipped_rows": len(skipped)},
        "limits": LIMITS,
        "check_by_hand": sorted(check_by_hand, key=lambda h: (h["asset"], h["vendor"], h["product"], h["version"], h["source"], h["line"] or 0)),
        "assets": rows,
    }


def to_json(report: dict) -> str:
    return json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def _rule(rule_id: str, short: str, full: str) -> dict:
    return {"id": rule_id, "name": rule_id, "shortDescription": {"text": short}, "fullDescription": {"text": full}, "help": {"text": full}}


OPEN_POINT_RULES = {r["id"]: r for r in (
    _rule("KEV-CHECK-BY-HAND", "Asset to check by hand",
          "The asset did not match, but the catalog lists its vendor or a similar product. Compare the names with the catalog yourself."),
    _rule("KEV-ROW-NOT-CHECKED", "Inventory row skipped or suspect",
          "The inventory row or value could not be read as an asset, or its columns may be shifted. Correct it and run the check again."),
)}


def _same_names(check_by_hand: list[dict]) -> list[tuple[dict, int]]:
    """(first record, number of assets) for each vendor and product, so that 300 equal hosts are one line."""
    groups: dict[tuple, list] = {}
    for h in check_by_hand:
        groups.setdefault((h["source"], h["vendor"], h["product"]), []).append(h)
    return [(rows[0], len(rows)) for _, rows in sorted(groups.items())]


def _why(h: dict) -> str:
    shown = "; ".join(h["similar"][:5]) + (f"; and {len(h['similar']) - 5} more" if len(h["similar"]) > 5 else "")
    return h["reason"] + (f": {shown}" if shown else "")


def _open_points(report: dict):
    for h, n in _same_names(report["check_by_hand"]):
        name = f"{h['vendor']} / {h['product']}" if h["vendor"] else h["product"]
        yield ("KEV-CHECK-BY-HAND", f"{name} ({n} asset(s), first {h['asset']}): {_why(h)}", f"hand\0{h['source']}\0{h['vendor']}\0{h['product']}",
               h["source"], h["line"] or 1, {"asset": h["asset"], "assets": n, "similar": h["similar"]})
    for row in report["inventory"]["skipped_rows"]:
        yield ("KEV-ROW-NOT-CHECKED", row["reason"], f"row\0{row['source']}\0{row['line']}\0{row['reason']}", row["source"], row["line"] or 1, {})


def to_sarif(report: dict) -> str:
    """Render matched KEV exposures as deterministic SARIF 2.1.0 (no wall-clock time, no absolute host paths).

    It carries every property GitHub code scanning requires. A CSV match points at its line; JSON inventories give no
    line numbers, so their matches point at line 1."""
    level_map = {"EXACT": "error", "VARIANT": "error", "PRODUCT_ONLY": "warning", "FUZZY": "note"}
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
                        "shortDescription": {"text": _plain(cve["name"] or cve_id)},
                        "fullDescription": {"text": _plain(f"{cve_id} is in the CISA Known Exploited Vulnerabilities catalog"
                                                           + (f": {cve['name']}" if cve["name"] else "") + ".")},
                        "help": {"text": _plain((f"Catalog required action: {cve['requiredAction']} " if cve["requiredAction"] else "")
                                                + LIMITS[0])},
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
                        "text": _plain(f"{asset['asset']} matched {ex['kev_vendor']} / {ex['kev_product']} "
                                       f"({ex['confidence']}, due {due}{past})" + (f"; {ex['note']}" if ex["note"] else "")),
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
    for rule_id, text, fingerprint, source, line, properties in _open_points(report):
        rules_by_id.setdefault(rule_id, OPEN_POINT_RULES[rule_id])
        results.append({
            "ruleId": rule_id,
            "level": "note",
            "message": {"text": _plain(text)},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": quote(source, safe="/")},
                                                "region": {"startLine": line, "startColumn": 1, "endLine": line, "endColumn": 2}}}],
            "partialFingerprints": {"primaryLocationLineHash": hashlib.sha256(fingerprint.encode("utf-8")).hexdigest()[:16]},
            "properties": properties,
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
                "catalogVersion": report["kev"].get("catalogVersion"),
                "catalogSha256": report["kev"].get("sha256"),
                "asOf": report["options"].get("as_of"),
                "fuzzy": report["options"]["fuzzy"],
                "checkByHand": report["summary"]["check_by_hand"],
                "skippedRows": report["summary"]["skipped_rows"],
            },
        }],
    }
    return json.dumps(sarif, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
# Markup characters, and the ones GitHub needs to turn a bare address, e-mail address or @name into a link.
_MARKUP = re.compile(r"[\\`*_~\[\]|@]|:(?=//)|(?<=www)\.", re.IGNORECASE)
_SARIF_PLAIN = str.maketrans("[]{}", "()()")


def _plain(text: str) -> str:
    """SARIF message text reads [text](target) as a link and {0} as a placeholder; names keep their exact form in ``properties``."""
    return _CONTROL.sub(" ", text).translate(_SARIF_PLAIN)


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
    out += ["", "## Summary", "",
            f"- Assets: {s['assets_total']}; flagged: {s['assets_flagged']}; distinct CVEs: {s['distinct_cves']}",
            "- Exposures by confidence: " + ", ".join(f"{t} {n}" for t, n in s["exposures_by_confidence"].items()),
            f"- Fuzzy matching: {'on' if report['options']['fuzzy'] else 'off'}"]
    if report["options"].get("as_of"):
        out.append(f"- As-of date: {report['options']['as_of']}")
    out += [f"- To check by hand: {s['check_by_hand']}; skipped or suspect inventory rows: {s['skipped_rows']}"]
    flagged = [a for a in report["assets"] if a["exposures"]]
    # Surest match first, then known ransomware use, then the name.
    flagged.sort(key=lambda a: (min(RANK[e["confidence"]] for e in a["exposures"]), not any(e["ransomware_known"] for e in a["exposures"])))
    groups: dict[tuple[str, str], dict] = {}
    if flagged:
        out += ["", "## Flagged assets", ""]
    for a in flagged:
        out += [f"### {_cell(a['asset'])}", "",
                f"Inventory: vendor `{_code(a['vendor'] or '-')}`, product `{_code(a['product'])}`, version `{_code(a['version'] or '-')}`", ""]
        for ex in a["exposures"]:
            groups.setdefault((ex["kev_vendor"], ex["kev_product"]), ex)
            ransom = " ransomware use: known;" if ex["ransomware_known"] else ""
            late = sum(bool(c.get("past_due")) for c in ex["cves"])
            out.append(f"- **{ex['confidence']}** {_cell(ex['kev_vendor'])} / {_cell(ex['kev_product'])}: "
                       f"{ex['cve_count']} CVE(s);{ransom} due from {_cell(ex['earliest_due_date'] or '-')} to {_cell(ex['latest_due_date'] or '-')}"
                       + (f", {late} past due" if late else "") + (f" ({_cell(ex['note'])})" if ex["note"] else ""))
        out.append("")
    if not flagged:
        out += ["", "No asset matched a KEV entry at the selected confidence. See the limits above."]
    if report["check_by_hand"]:
        out += ["", "## Check by hand", "", "These are not matches. The names come near a catalog entry, or the catalog lists the vendor.", ""]
        out += [f"- `{_code(h['vendor'] or '-')}` / `{_code(h['product'])}` ({n} asset(s), first {_cell(h['asset'])}): {_cell(_why(h))}"
                for h, n in _same_names(report["check_by_hand"])]
    sk = report["inventory"]["skipped_rows"]
    if sk:
        out += ["", "## Skipped or suspect inventory rows", ""]
        out += [f"- {_cell(r['source'])}{', line ' + str(r['line']) if r['line'] else ''}: {_cell(r['reason'])}" for r in sk[:SHOWN_ROWS]]
        if len(sk) > SHOWN_ROWS:
            out.append(f"- and {len(sk) - SHOWN_ROWS} more, listed in the JSON report")
    if groups:
        out += ["", "## CVEs by catalog product", ""]
    for (vendor, product), ex in sorted(groups.items()):
        out += [f"### {_cell(vendor)} / {_cell(product)}", "", "| CVE | Due | Ransomware | Name |", "|---|---|---|---|"]
        for c in ex["cves"]:
            out.append(f"| {_cell(c['cveID'])} | {_cell(c['dueDate'] or '-')}{' (past due)' if c.get('past_due') else ''} | "
                       f"{_cell(c['knownRansomwareCampaignUse'])} | {_cell(c['name'])} |")
        actions = sorted({c["requiredAction"] for c in ex["cves"] if c["requiredAction"]})
        if actions:
            out += ["", f"Required action (catalog): {_cell(actions[0])}"
                    + (f" (+{len(actions) - 1} other wording(s) in the JSON report)" if len(actions) > 1 else "")]
        out.append("")
    return "\n".join(out).rstrip() + "\n"


def parse_date(text: str) -> str:
    if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", text):  # newer Python versions also read other ISO forms
        raise ValueError("not YYYY-MM-DD")
    return datetime.date.fromisoformat(text).isoformat()
