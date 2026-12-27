"""Matching assets to KEV entries. Deterministic: no clock, no randomness, no network."""
from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass
from functools import lru_cache

from . import normalize as nz

EXACT, VARIANT, PRODUCT_ONLY, FUZZY = "EXACT", "VARIANT", "PRODUCT_ONLY", "FUZZY"
RANK = {EXACT: 0, VARIANT: 1, PRODUCT_ONLY: 2, FUZZY: 3}
_REVERSE_DOMAIN = re.compile(r"(?:org|com|io|net|dev)[.]([a-z0-9-]+)(?:[.].*)?", re.IGNORECASE)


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
    vendors: frozenset = frozenset()  # every normalized name of the vendor: 'Hewlett Packard (HP)' is also 'HP'


@dataclass(frozen=True)
class Reading:
    """One way to read an asset's name. ``note`` is empty only for the name as the inventory gives it."""

    vendor: str  # as shown
    nv: str
    name: str
    note: str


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
        self.vendor_token: dict[tuple[str, str], list[Group]] = defaultdict(list)
        self.vendor_words: dict[tuple[str, frozenset], list[Group]] = defaultdict(list)
        self.vendor_catch_all: dict[str, list[Group]] = defaultdict(list)
        self.norm_vendor = lru_cache(maxsize=65536)(lambda text: nz.norm_vendor(text, self.aliases))
        self.by_part: dict[str, list[tuple[str, Group]]] = defaultdict(list)  # name inside a product -> (vendor, group)
        for g in self.groups:
            g.vendors = frozenset({g.nv, *self._vendor_pieces(g.vendor)})
            for nv in g.vendors:
                self.by_vendor[nv].append(g)
                if g.catch_all:
                    self.vendor_catch_all[nv].append(g)
                    continue
                self.vendor_words[(nv, g.tokens)].append(g)
                for t in g.tokens:
                    self.vendor_token[(nv, t)].append(g)
            for t in g.tokens:
                self.by_token[t].append(g)
            if g.catch_all:
                continue
            self.by_product[g.np].append(g)
        for g in self.groups:
            if g.catch_all:
                continue
            names = {(nv, n) for n in nz.catalog_names(g.vendor, g.product) for nv in g.vendors}
            for nv, name in list(names):  # 'Broadcom / VMware vCenter Server' is also 'VMware / vCenter Server'
                names |= {(lead, rest) for lead, rest in self.leading_vendors(name) if lead != nv}
            for nv, name in sorted(names | {(nv, n.replace(" ", "")) for nv, n in names}):
                self.by_part[name].append((nv, g))

    def _vendor_pieces(self, vendor: str) -> set[str]:
        """'Hewlett Packard (HP)' is also 'HP', and 'D-Link and TRENDnet' is both."""
        pieces = re.split(r"[()]|\band\b", vendor)
        return {nz.norm_vendor(p, self.aliases) for p in pieces if nz.tokens(p)} if len(pieces) > 1 else set()

    def leading_vendors(self, name: str) -> list[tuple[str, str]]:
        """(vendor, rest) for each catalog vendor the name starts with: 'microsoft windows' -> ('microsoft', 'windows')."""
        toks, out = name.split(), []
        for n in range(1, min(4, len(toks))):
            lead = self.norm_vendor(" ".join(toks[:n]))
            if lead in self.by_vendor:
                out.append((lead, " ".join(toks[n:])))
        return out

    def vendor_readings(self, vendor: str) -> list[tuple[str, str]]:
        """(normalized vendor, note). A vendor the catalog does not know is also read by its leading words or its domain."""
        nv = self.norm_vendor(vendor) if vendor else ""
        out = [(nv, "")]
        if nv and nv not in self.by_vendor:
            domain = _REVERSE_DOMAIN.fullmatch(vendor.strip())
            toks = nz.tokens(domain.group(1)) if domain else nv.split()
            for piece in [toks[:n] for n in range(len(toks), 0, -1)] + [toks[n:] for n in range(1, len(toks))]:  # 'Dell SonicWALL'
                known = self.norm_vendor(" ".join(piece))
                if known in self.by_vendor and known not in [v for v, _ in out]:
                    out.append((known, f"inventory vendor '{vendor}' read as '{known}'"))
        return out


def _readings(asset, index: Index) -> list[Reading]:
    out: list[Reading] = []
    seen: set[tuple[str, str]] = set()

    def add(vendor: str, nv: str, name: str, note: str) -> None:
        if name and (nv, name) not in seen:
            seen.add((nv, name))
            out.append(Reading(vendor, nv, name, note))

    for vendor, product in asset.all_identities():
        whole = nz.norm_product(product)
        names = [(whole, "")] + [(n, f"inventory product read as '{n}'") for n in nz.other_names(product)]
        vendors = index.vendor_readings(vendor)
        for nv, vendor_note in vendors:
            for name, note in names:
                add(vendor, nv, name, vendor_note or note)
        for name, _ in names:
            for lead, rest in index.leading_vendors(name):
                note = f"vendor '{lead}' read from the product name"
                add(lead, lead, rest, note)
                add(lead, lead, name, note)
            if name in index.by_vendor:  # 'Android 13', 'Drupal 10': the product is called like its vendor
                add(name, name, name, f"vendor '{name}' read from the product name")
        for reading in list(out):
            first = reading.name.split()[0]
            target = nz.PRODUCT_ALIASES.get(first if first in nz.MODEL_FAMILIES else reading.name)
            if target and reading.nv in index.by_vendor and reading.nv != target[0]:
                target = None  # another known vendor's product of that name
            for vendor, *products in filter(None, (target, nz.PRODUCT_ALIASES.get(f"{reading.nv} {reading.name}"))):
                for name in products:
                    add(vendor, index.norm_vendor(vendor), name, f"'{reading.name}' read as '{vendor} / {name}'")
    return out


def searchable(assets: list) -> tuple[list, list[dict]]:
    """(assets that can be matched, skipped records for those whose product has no letter or digit to search for)."""
    kept, skipped = [], []
    for a in assets:
        if any(nz.norm_product(product) for _, product in a.all_identities()):
            kept.append(a)
        else:
            skipped.append({"source": a.source, "line": a.line, "reason": f"asset '{a.asset}' product has no searchable characters"})
    return kept, skipped


def _best(asset, index: Index) -> tuple[list[tuple[int, Group, str]], bool]:
    """((rank, group, note) of every group the asset comes near, FUZZY included, best confidence kept; is its vendor in the catalog)."""
    best: dict[int, tuple[int, Group, str]] = {}

    def offer(g: Group, tag: str, note: str) -> None:
        cur = best.get(id(g))
        if cur is None or RANK[tag] < cur[0]:
            best[id(g)] = (RANK[tag], g, note)

    readings = _readings(asset, index)
    given = {vendor for vendor, _ in asset.all_identities()}
    # The vendor agrees: the name as given is EXACT, every other way to the same product is VARIANT and says how.
    for r in readings:
        if not r.nv:
            continue
        for g in index.by_product.get(r.name, ()):
            if r.nv in g.vendors and (not r.note or not nz.is_catch_all(r.name)):
                offer(g, VARIANT if r.note else EXACT, r.note)
        for nv, g in (*index.by_part.get(r.name, ()), *index.by_part.get(r.name.replace(" ", ""), ())):
            if nv == r.nv:
                offer(g, VARIANT, r.note or f"'{r.name}' is one of the names in the catalog product")
        words = nz.product_tokens(r.name)
        if len(words) > 1:
            for g in index.vendor_words.get((r.nv, words), ()):
                offer(g, VARIANT, r.note or "the same words in another order")
    confirmed = bool(best)  # the vendor is identified: a same-named product of another vendor is noise
    for r in readings:
        if confirmed:
            break
        if not r.nv or r.vendor in given:
            differs = f"vendor differs: inventory '{r.vendor}' vs catalog "
            known_other = r.nv in index.by_vendor
            for g in index.by_product.get(r.name, ()):
                if r.nv and nz.is_ambiguous(r.name):
                    offer(g, FUZZY, differs + f"'{g.vendor}', and '{r.name}' alone is an everyday word")
                elif r.note and nz.is_ambiguous(r.name):
                    offer(g, FUZZY, f"inventory gives no vendor, and '{r.name}' alone is an everyday word")
                else:
                    offer(g, PRODUCT_ONLY, (differs + f"'{g.vendor}'" if r.nv else "inventory gives no vendor")
                          + (f"; {r.note}" if r.note else ""))
            if not known_other:
                for _, g in index.by_part.get(r.name, ()):
                    offer(g, FUZZY if nz.is_ambiguous(r.name) else PRODUCT_ONLY,
                          (differs + f"'{g.vendor}'" if r.nv else "inventory gives no vendor")
                          + f"; '{r.name}' is one of the names in the catalog product")
    for r in readings:
        words = nz.product_tokens(r.name)
        if r.nv in index.by_vendor:
            for g in index.vendor_catch_all.get(r.nv, ()):
                offer(g, FUZZY, f"catalog lists this vendor under catch-all product '{g.product}'; vendor-level hit")
            for g in (g for t in words for g in index.vendor_token.get((r.nv, t), ())):
                if g.np != r.name and nz.related_by_containment(words, g.tokens, True):
                    offer(g, FUZZY, "product names share tokens by containment")
        elif not confirmed:
            for g in (g for t in words for g in index.by_token.get(t, ())):
                if g.catch_all or g.np == r.name:
                    continue
                lone = min((words, g.tokens), key=len)
                if nz.related_by_containment(words, g.tokens, not nz.is_ambiguous(" ".join(lone))):
                    offer(g, FUZZY, ("the catalog does not know the inventory's vendor" if r.nv else "inventory gives no vendor")
                          + "; product names share tokens by containment")
    return sorted(best.values(), key=lambda b: (b[0], b[1].vendor, b[1].product)), any(r.nv in index.by_vendor for r in readings)


def match_asset(asset, index: Index, fuzzy: bool = False) -> list[dict]:
    """Return one record per matched KEV group, best confidence kept, ordered by confidence then name."""
    return [_exposure(list(RANK)[rank], note, g) for rank, g, note in _best(asset, index)[0] if fuzzy or rank < RANK[FUZZY]]


def match_all(assets: list, index: Index, fuzzy: bool = False) -> tuple[list[list[dict]], list[dict]]:
    """(matches per asset, the assets to check by hand).

    An asset without a match is never passed over in silence when the catalog knows its vendor or a similar product: it is listed
    with the similar names. That is a question to a person, not a match."""
    results, by_hand = [], []
    known: dict[tuple, tuple[list, list, bool]] = {}
    for a in assets:
        key = tuple(a.all_identities())
        if key not in known:
            near, listed = _best(a, index)
            hits = [b for b in near if fuzzy or b[0] < RANK[FUZZY]]
            similar = [] if hits else [f"{g.vendor} / {g.product}" for _, g, _ in near]
            known[key] = (hits, similar, listed and not hits)
        hits, similar, listed = known[key]
        results.append([_exposure(list(RANK)[rank], note, g) for rank, g, note in hits])
        if similar or listed:
            by_hand.append({"asset": a.asset, "vendor": a.vendor, "product": a.product, "version": a.version, "source": a.source,
                            "line": a.line, "similar": similar,
                            "reason": "the catalog has similar product names" if similar else "the catalog lists this vendor, but no such product"})
    return results, by_hand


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
    due = [c["dueDate"] for c in cves if c["dueDate"]]
    return {
        "confidence": tag,
        "note": note,
        "kev_vendor": g.vendor,
        "kev_product": g.product,
        "cve_count": len(cves),
        "ransomware_known": any(c["knownRansomwareCampaignUse"] == "Known" for c in cves),
        "earliest_due_date": min(due, default=""),
        "latest_due_date": max(due, default=""),
        "cves": cves,
    }
