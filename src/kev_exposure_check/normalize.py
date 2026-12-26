"""Name normalization. One documented rule set, applied identically to the inventory and to the catalog."""
from __future__ import annotations

import re
import unicodedata

# Dropped from the end-of-name noise of a vendor (never from a product).
LEGAL_TOKENS = frozenset(
    {
        "inc", "incorporated", "corp", "corporation", "ltd", "limited", "llc", "gmbh", "co", "company",
        "ag", "sa", "bv", "plc", "lp", "the", "software", "foundation", "systems", "technologies",
        "technology", "group", "international", "holdings",
    }
)
# Ignored when two product names are compared by token containment (FUZZY only).
STOP_TOKENS = frozenset({"and", "the", "of", "for"})
# A single one of these is never enough to call two product names related.
GENERIC_TOKENS = frozenset(
    {
        "server", "core", "client", "agent", "service", "services", "multiple", "products", "product",
        "devices", "device", "software", "platform", "system", "systems", "manager", "management",
        "suite", "kernel", "library", "framework", "application", "applications", "web", "pro",
        "enterprise", "edition", "standard", "cloud", "mobile", "desktop", "network", "security",
    }
)
# Vendor spellings that normalize to a different canonical vendor. Keys and values are already-normalized.
# Extend per inventory with --aliases (a JSON object of {"asset spelling": "catalog spelling"}).
BUILTIN_VENDOR_ALIASES = {
    "ms": "microsoft",
    "msft": "microsoft",
    "oracle america": "oracle",
    "sun microsystems": "oracle",
    "redhat": "red hat",
}
_CATCH_ALL = re.compile(r"^(multiple|various|all)\b")


def tokens(text) -> list[str]:
    """Lowercase ASCII-folded alphanumeric tokens. '&' reads as 'and'; '+' reads as 'plus'; '#' as 'sharp'."""
    if text is None:
        return []
    s = unicodedata.normalize("NFKD", str(text)).encode("ascii", "ignore").decode("ascii").lower()
    s = s.replace("&", " and ").replace("+", " plus ").replace("#", " sharp ")
    return re.findall(r"[a-z0-9]+", s)


def norm_product(text) -> str:
    return " ".join(tokens(text))


def norm_vendor(text, aliases: dict[str, str] | None = None) -> str:
    toks = tokens(text)
    kept = [t for t in toks if t not in LEGAL_TOKENS]
    out = " ".join(kept or toks)
    table = dict(BUILTIN_VENDOR_ALIASES)
    if aliases:
        table.update(aliases)
    return table.get(out, out)


def product_tokens(norm: str) -> frozenset[str]:
    return frozenset(t for t in norm.split() if t not in STOP_TOKENS)


def is_catch_all(norm_prod: str) -> bool:
    """The catalog names some entries 'Multiple Products' or 'Multiple <X> Devices'. Those say nothing about one product."""
    return bool(_CATCH_ALL.match(norm_prod))


def related_by_containment(a: frozenset[str], b: frozenset[str], vendor_known: bool) -> bool:
    """FUZZY rule: one product's tokens contain the other's. A lone generic, short or numeric token never counts."""
    if not a or not b or a == b:
        return False
    small, large = (a, b) if len(a) <= len(b) else (b, a)
    if not small <= large:
        return False
    if len(small) == 1:
        (tok,) = tuple(small)
        if len(tok) < 4 or tok in GENERIC_TOKENS or tok.isdigit():
            return False
        if not vendor_known:
            return False
    return True
