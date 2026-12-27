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
    doubt: str = ""  # why this entry may have been read wrongly
    cells: list[str] = field(default_factory=list)  # with a doubt: the text of the whole row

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
        if v is not None and str(v).strip():
            return str(v).strip()
    return ""


def _from_row(row: dict, source: str, ordinal: int, line: int | None = None) -> Asset | None:
    row = {str(k).strip().lower(): v for k, v in row.items() if k is not None}
    product = _first(row, PRODUCT_KEYS)
    if not product:
        return None
    asset = _first(row, ASSET_KEYS) or f"{source}#{ordinal}"
    return Asset(asset, _first(row, VENDOR_KEYS), product, _first(row, ("version",)), source, line=line)


def _cpe_identity(cpe: str) -> tuple[str, str] | None:
    if cpe.startswith("cpe:2.3:"):
        parts = re.split(r"(?<!\\):", cpe)
        if len(parts) < 5:
            return None
        vendor = parts[3].replace(r"\:", ":").replace("_", " ")
        product = parts[4].replace(r"\:", ":").replace("_", " ")
    elif cpe.startswith("cpe:/"):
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


def _shown(value) -> list[str]:
    """The content of an entry that was not read, so that the report can name it."""
    return [json.dumps(value, ensure_ascii=False)]


def _row_cells(row: dict) -> list[str]:
    cells = [c for v in row.values() for c in (v if isinstance(v, list) else [v])]
    return [c.strip() for c in cells if c and c.strip()]


#: Places of a CycloneDX file that can hold a component and are not read. ``metadata.tools`` names what made the file.
UNREAD_IN_COMPONENT = ("ancestors", "descendants", "variants")
UNREAD_IN_BOM = ("annotations", "declarations", "formulation")


def _holds_component(value) -> bool:
    if isinstance(value, dict):
        return any(k in ("component", "components", "service", "services") and v or _holds_component(v) for k, v in value.items())
    return isinstance(value, list) and any(_holds_component(v) for v in value)


def _walk_components(components, source: str, out: list[Asset], skipped: list[dict], counter: list[int]) -> None:
    if not isinstance(components, list):
        return
    if len(counter) > 1 and counter[1] > 100:
        raise InventoryError(f"{source}: CycloneDX components nested too deeply")
    for comp in components:
        counter[0] += 1
        if not isinstance(comp, dict):
            skipped.append({"source": source, "line": None, "reason": f"component {counter[0]} is not an object", "cells": _shown(comp)})
            continue
        name = str(comp.get("name") or "").strip()
        maker = comp.get("supplier") or comp.get("provider")  # a service names its provider
        supplier = maker if isinstance(maker, dict) else {}
        vendor = str(supplier.get("name") or comp.get("group") or comp.get("publisher") or "").strip()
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
            skipped.append({"source": source, "line": None, "reason": f"component {counter[0]} has no name or cpe",
                            "cells": _shown({k: v for k, v in comp.items() if k not in ("components", "services")})})
        pedigree = comp.get("pedigree") if isinstance(comp.get("pedigree"), dict) else {}
        for key in UNREAD_IN_COMPONENT:
            if pedigree.get(key):
                skipped.append({"source": source, "line": None, "reason": f"component {counter[0]} has '{key}' in its pedigree; they were not read",
                                "cells": _shown(pedigree[key])})
        if comp.get("services"):
            _walk_components(comp["services"] if isinstance(comp["services"], list) else [comp["services"]], source, out, skipped, counter)
        nested = comp.get("components")
        if nested is not None and not isinstance(nested, list):
            skipped.append({"source": source, "line": None,
                            "reason": f"component {counter[0]} has nested 'components' that are not a list; they were not read",
                            "cells": _shown(nested)})
        elif nested:
            if len(counter) == 1:
                counter.append(1)
            counter[1] += 1
            try:
                _walk_components(nested, source, out, skipped, counter)
            finally:
                counter[1] -= 1


def read(path: str) -> tuple[list[Asset], list[dict]]:
    """Return (assets, skipped). Skipped rows are reported, never silently dropped."""
    source = label(path)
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
            reader = csv.DictReader(io.StringIO(text))
            fieldnames = reader.fieldnames
            if not fieldnames:
                raise InventoryError(f"{source}: empty CSV")
            norm_headers = {str(h).strip().lower() for h in fieldnames if h is not None}
            if not (norm_headers & set(PRODUCT_KEYS)):
                raise InventoryError(f"{source}: CSV header must include one of: {', '.join(PRODUCT_KEYS)}")
            for row in reader:
                line_no = reader.line_num
                if not any((v or "").strip() for v in row.values() if isinstance(v, str)):
                    continue
                a = _from_row(row, source, line_no, line_no)
                if a is None:
                    skipped.append({"source": source, "line": line_no, "reason": "no product column value", "cells": _row_cells(row)})
                else:
                    if None in row or None in row.values():
                        a.doubt, a.cells = "more or fewer cells than the header; check the commas and the quotes in that row", _row_cells(row)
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
        counter = [0]
        metadata = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
        for part in (metadata.get("component"), doc.get("services")):
            if part:
                _walk_components(part if isinstance(part, list) else [part], source, assets, skipped, counter)
        _walk_components(comps, source, assets, skipped, counter)
        for key in UNREAD_IN_BOM:
            if _holds_component(doc.get(key)):
                skipped.append({"source": source, "line": None, "reason": f"components stand under '{key}'; they were not read", "cells": _shown(doc[key])})
        return assets, skipped
    rows = doc.get("assets") if isinstance(doc, dict) else doc
    if not isinstance(rows, list):
        raise InventoryError(f"{source}: JSON must be a list of assets, {{'assets': [...]}} or a CycloneDX BOM")
    for ordinal, row in enumerate(rows, start=1):
        a = _from_row(row, source, ordinal) if isinstance(row, dict) else None
        if a is None:
            skipped.append({"source": source, "line": ordinal, "reason": "not an object with a product", "cells": _shown(row)})
        else:
            assets.append(a)
    return assets, skipped
