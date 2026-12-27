"""Matching assets to KEV entries. Deterministic: no clock, no randomness, no network."""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass

from . import normalize as nz

EXACT, PRODUCT_ONLY, FUZZY = "EXACT", "PRODUCT_ONLY", "FUZZY"
RANK = {EXACT: 0, PRODUCT_ONLY: 1, FUZZY: 2}


@dataclass
class Group:
    """All KEV entries that share one (vendorProject, product) pair."""

    vendor: str
    product: str
    nv: str
    np: str
    tokens: frozenset
    catch_all: bool
    entries: list


class Index:
    def __init__(self, entries: list[dict], aliases: dict[str, str] | None = None):
        self.aliases = aliases or {}
        raw: dict[tuple[str, str], Group] = {}
        for e in entries:
            key = (e["vendorProject"], e["product"])
            g = raw.get(key)
            if g is None:
                np_ = nz.norm_product(e["product"])
                g = raw[key] = Group(
                    e["vendorProject"], e["product"], nz.norm_vendor(e["vendorProject"], self.aliases), np_,
                    nz.product_tokens(np_), nz.is_catch_all(np_), [],
                )
            g.entries.append(e)
        self.groups = sorted(raw.values(), key=lambda g: (g.vendor, g.product))
        for g in self.groups:
            g.entries.sort(key=lambda e: e["cveID"])
        self.by_product: dict[str, list[Group]] = defaultdict(list)
        self.by_vendor: dict[str, list[Group]] = defaultdict(list)
        self.by_token: dict[str, list[Group]] = defaultdict(list)
        for g in self.groups:
            if not g.catch_all:
                self.by_product[g.np].append(g)
            self.by_vendor[g.nv].append(g)
            for t in g.tokens:
                self.by_token[t].append(g)


def match_asset(asset, index: Index, fuzzy: bool = False) -> list[dict]:
    """Return one record per matched KEV group, best confidence kept, ordered by confidence then name."""
    best: dict[int, tuple[int, Group, str]] = {}

    def offer(g: Group, tag: str, note: str) -> None:
        cur = best.get(id(g))
        if cur is None or RANK[tag] < cur[0]:
            best[id(g)] = (RANK[tag], g, tag if not note else f"{tag}|{note}")

    identities = asset.all_identities()
    # Evaluate vendor confirmation across ALL identities of the asset so an EXACT hit
    # on one identity suppresses spurious PRODUCT_ONLY hits on other vendors for the same product.
    confirmed_products: set[str] = set()
    for vendor, product in identities:
        npd = nz.norm_product(product)
        if not npd or not vendor:
            continue
        nv = nz.norm_vendor(vendor, index.aliases)
        if nv and any(g.nv == nv for g in index.by_product.get(npd, ())):
            confirmed_products.add(npd)

    for vendor, product in identities:
        npd = nz.norm_product(product)
        if not npd:
            continue
        nv = nz.norm_vendor(vendor, index.aliases) if vendor else ""
        same_product = index.by_product.get(npd, ())
        vendor_confirmed = npd in confirmed_products
        for g in same_product:
            if nv and nv == g.nv:
                offer(g, EXACT, "")
            elif vendor_confirmed:
                continue  # the vendor is identified; a same-named product of another vendor is noise
            elif nv:
                offer(g, PRODUCT_ONLY, f"vendor differs: inventory '{vendor}' vs catalog '{g.vendor}'")
            else:
                offer(g, PRODUCT_ONLY, "inventory gives no vendor")
        if not fuzzy:
            continue
        ptoks = nz.product_tokens(npd)
        if nv:
            for g in index.by_vendor.get(nv, ()):
                if g.catch_all:
                    offer(g, FUZZY, f"catalog lists this vendor under catch-all product '{g.product}'; vendor-level hit")
                elif g.np != npd and nz.related_by_containment(ptoks, g.tokens, True):
                    offer(g, FUZZY, "product names share tokens by containment")
        else:
            seen: set[int] = set()
            for t in sorted(ptoks):
                for g in index.by_token.get(t, ()):
                    if id(g) in seen or g.catch_all or g.np == npd:  # an equal name was decided above
                        continue
                    seen.add(id(g))
                    if nz.related_by_containment(ptoks, g.tokens, False):
                        offer(g, FUZZY, "inventory gives no vendor; product names share tokens by containment")
    out = []
    for rank, g, tagnote in best.values():
        tag, _, note = tagnote.partition("|")
        out.append((rank, g.vendor, g.product, tag, note, g))
    out.sort(key=lambda r: (r[0], r[1], r[2]))
    return [_exposure(tag, note, g) for _, _, _, tag, note, g in out]


def _exposure(tag: str, note: str, g: Group) -> dict:
    cves = [
        {
            "cveID": e["cveID"],
            "name": e.get("vulnerabilityName") or "",
            "dateAdded": e.get("dateAdded") or "",
            "dueDate": e.get("dueDate") or "",
            "knownRansomwareCampaignUse": e.get("knownRansomwareCampaignUse") or "Unknown",
            "requiredAction": e.get("requiredAction") or "",
        }
        for e in g.entries
    ]
    return {
        "confidence": tag,
        "note": note,
        "kev_vendor": g.vendor,
        "kev_product": g.product,
        "cve_count": len(cves),
        "ransomware_known": any(c["knownRansomwareCampaignUse"] == "Known" for c in cves),
        "earliest_due_date": min((c["dueDate"] for c in cves if c["dueDate"]), default=""),
        "cves": cves,
    }
