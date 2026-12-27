"""Reading an asset inventory from CSV, JSON or a CycloneDX SBOM. Only files the caller names are read."""
from __future__ import annotations

import csv
import io
import json
import re
from dataclasses import dataclass, field
from pathlib import PurePath
from urllib.parse import unquote

MAX_BYTES = 100 * 1024 * 1024
VENDOR_KEYS = ("vendor", "supplier", "publisher", "manufacturer")
PRODUCT_KEYS = ("product", "software", "application")
ASSET_KEYS = ("asset", "hostname", "host")
UNREAD_KEYS = ("os", "operating system", "operating_system", "firmware", "purl")  # they name something to check, but not in a form read here


class InventoryError(Exception):
    """An inventory file could not be read or parsed."""


@dataclass
class Asset:
    asset: str
    vendor: str
    product: str
    version: str
    source: str
    identities: list[tuple[str, str]] = field(default_factory=list)  # extra (vendor, product), e.g. from a CPE
    line: int | None = None  # the CSV line the row ends on; JSON gives no line numbers

    def all_identities(self) -> list[tuple[str, str]]:
        return [(self.vendor, self.product)] + list(self.identities)


def label(path: str) -> str:
    """How reports name a file: the path as typed when it stays below the current folder, else only the file name,
    so that no absolute host path is written."""
    p = PurePath(path)
    return p.name if p.anchor or p.drive or ".." in p.parts else p.as_posix()


def _first(row: dict, keys) -> str:
    for k in keys:
        v = row.get(k)
        if isinstance(v, (str, int, float)) and str(v).strip():  # an object or a list is no name
            return str(v).strip()
    return ""


def _from_row(row: dict, source: str, ordinal: int, line: int | None = None) -> Asset | None:
    row = {str(k).strip().lower(): v for k, v in row.items() if k is not None}
    product, vendor, cpe = _first(row, PRODUCT_KEYS), _first(row, VENDOR_KEYS), _cpe_identity(_first(row, ("cpe",)))
    if not product and not cpe:
        return None
    asset = _first(row, ASSET_KEYS) or f"{source}#{ordinal}"
    a = Asset(asset, vendor if product else cpe[0], product or cpe[1], _first(row, ("version",)), source, line=line)
    if product and cpe and cpe != (vendor, product):
        a.identities.append(cpe)
    return a


def _purl_vendor(purl) -> str:
    """The namespace of a Maven or Composer package address ('org.apache.struts', 'drupal'). Other types name a distributor or nobody."""
    found = re.match(r"pkg:(?:maven|composer)/([^/@?#]+)/[^/@?#]+", purl, re.IGNORECASE) if isinstance(purl, str) else None
    return unquote(found.group(1)) if found else ""


def _cpe_identity(cpe: str) -> tuple[str, str] | None:
    prefix = cpe[:8].lower()
    if prefix == "cpe:2.3:":
        parts = re.findall(r"(?:^|:)((?:\\.|[^:\\])*)", cpe)  # a backslash escapes exactly the next character
        if len(parts) < 5:
            return None
        vendor, product = (re.sub(r"\\(.)", r"\1", part).replace("_", " ") for part in parts[3:5])
    elif prefix.startswith("cpe:/"):
        parts = cpe.split(":")
        if len(parts) < 4:
            return None
        vendor = unquote(parts[2]).replace("_", " ")
        product = unquote(parts[3]).replace("_", " ")
    else:
        return None
    if vendor in ("*", "-", "") or product in ("*", "-", ""):
        return None
    return vendor, product


def _walk_components(components, source: str, out: list[Asset], skipped: list[dict], counter: list[int]) -> None:
    if not isinstance(components, list):
        return
    if len(counter) > 1 and counter[1] > 100:
        raise InventoryError(f"{source}: CycloneDX components nested too deeply")
    for comp in components:
        if not isinstance(comp, dict):
            continue
        counter[0] += 1
        name = str(comp.get("name") or "").strip()
        supplier = comp.get("supplier") if isinstance(comp.get("supplier"), dict) else {}
        vendor = str(supplier.get("name") or comp.get("group") or _purl_vendor(comp.get("purl"))
                     or comp.get("publisher") or "").strip()
        cpe = _cpe_identity(str(comp.get("cpe") or ""))
        if not name and cpe:
            name = cpe[1]
        if name:
            label = str(comp.get("bom-ref") or f"{name}@{comp.get('version') or ''}")
            a = Asset(label, vendor, name, str(comp.get("version") or "").strip(), source)
            if cpe and cpe != (vendor, name):
                a.identities.append(cpe)
            out.append(a)
        else:
            skipped.append({"source": source, "line": None, "reason": f"component {counter[0]} has no name or cpe"})
        nested = comp.get("components")
        if nested is not None and not isinstance(nested, list):
            skipped.append({"source": source, "line": None,
                            "reason": f"component {counter[0]} has nested 'components' that are not a list; they were not read"})
        elif nested:
            if len(counter) == 1:
                counter.append(1)
            counter[1] += 1
            try:
                _walk_components(nested, source, out, skipped, counter)
            finally:
                counter[1] -= 1


def read(path: str) -> tuple[list[Asset], list[dict]]:
    """Return (assets, skipped). Skipped rows are reported, never silently dropped, and a file without one usable row is an error:
    a report about nothing would look clean."""
    source = label(path)
    assets, skipped = _read(path, source)
    if not assets:
        raise InventoryError(f"{source}: no asset with a product name" + (f"; first of {len(skipped)} skipped: {skipped[0]['reason']}" if skipped else ""))
    return assets, skipped


def _read(path: str, source: str) -> tuple[list[Asset], list[dict]]:
    try:
        with open(path, "rb") as fh:
            raw = fh.read(MAX_BYTES + 1)
    except OSError as exc:
        raise InventoryError(f"{source}: {exc.strerror or exc}") from exc
    if len(raw) > MAX_BYTES:
        raise InventoryError(f"{source}: larger than the 100 MiB safety cap")
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise InventoryError(f"{source}: not UTF-8") from exc
    assets: list[Asset] = []
    skipped: list[dict] = []
    if source.lower().endswith(".csv"):
        try:
            reader = csv.DictReader(io.StringIO(text), strict=True)  # an unclosed quote is an error, not one huge field
            fieldnames = reader.fieldnames
            if not fieldnames:
                raise InventoryError(f"{source}: empty CSV")
            norm_headers = {str(h).strip().lower() for h in fieldnames if h is not None}
            if not (norm_headers & {*PRODUCT_KEYS, "cpe"}):
                raise InventoryError(f"{source}: CSV header must include one of: {', '.join(PRODUCT_KEYS)}, cpe")
            unread = [k for k in UNREAD_KEYS if k in norm_headers]
            if unread:
                skipped.append({"source": source, "line": 1, "reason": f"not read: column {', '.join(unread)}; list what it names as rows of their own"})
            for row in reader:
                line_no = reader.line_num
                if not any((v or "").strip() for v in row.values() if isinstance(v, str)):
                    continue
                if any(str(v).strip() for v in row.get(None) or ()):
                    skipped.append({"source": source, "line": line_no,
                                    "reason": "more fields than the header: its columns may be shifted, check it for an unquoted comma"})
                a = _from_row(row, source, line_no, line_no)
                if a is None:
                    skipped.append({"source": source, "line": line_no, "reason": "no product column value"})
                else:
                    assets.append(a)
        except csv.Error as exc:
            raise InventoryError(f"{source}: malformed CSV: {exc}") from exc
        return assets, skipped
    try:
        doc = json.loads(text)
    except (ValueError, RecursionError) as exc:
        raise InventoryError(f"{source}: not CSV by name and not valid JSON: {exc}") from exc
    if isinstance(doc, dict) and doc.get("bomFormat") == "CycloneDX":
        comps = doc.get("components")
        if comps is not None and not isinstance(comps, list):
            raise InventoryError(f"{source}: CycloneDX 'components' must be a list")
        metadata = doc.get("metadata")
        described = metadata.get("component") if isinstance(metadata, dict) else None  # the product the SBOM is about
        _walk_components(([described] if isinstance(described, dict) else []) + (comps or []), source, assets, skipped, [0])
        return assets, skipped
    rows = doc.get("assets") if isinstance(doc, dict) else doc
    if not isinstance(rows, list):
        raise InventoryError(f"{source}: JSON must be a list of assets, {{'assets': [...]}} or a CycloneDX BOM")
    for ordinal, row in enumerate(rows, start=1):
        a = _from_row(row, source, ordinal) if isinstance(row, dict) else None
        if a is None:
            skipped.append({"source": source, "line": None, "reason": f"item {ordinal} is not an object with a product name"})
        else:
            assets.append(a)
    return assets, skipped
