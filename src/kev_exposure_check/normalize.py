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
_CATCH_ALL = re.compile(
    r"^(?:multiple|various)(?:\s+[a-z0-9]+)?\s+(?:products?|devices?|versions?|models?|appliances?|routers?|switches?|systems?|software|platforms?)$"
    r"|^all\s+(?:products?|devices?|versions?|models?)$"
    r"|^(?:multiple|various|all|unspecified|unknown)$"
)


def tokens(text) -> list[str]:
    """Lowercase Unicode-preserving tokens with combining accents folded. '&'->'and', '+'->'plus', '#'->'sharp'."""
    if text is None:
        return []
    decomposed = unicodedata.normalize("NFKD", str(text))
    no_marks = "".join(ch for ch in decomposed if unicodedata.category(ch) != "Mn")
    s = unicodedata.normalize("NFKC", no_marks).casefold()
    s = s.replace("&", " and ").replace("+", " plus ").replace("#", " sharp ")
    return [tok for tok in re.findall(r"[^\W_]+", s, flags=re.UNICODE) if tok]


def norm_product(text) -> str:
    return " ".join(tokens(text))


def norm_vendor_base(text) -> str:
    """Normalize a vendor name (strip legal/filler words) without applying any alias table."""
    toks = tokens(text)
    kept = [t for t in toks if t not in LEGAL_TOKENS]
    return " ".join(kept or toks)


def norm_vendor(text, aliases: dict[str, str] | None = None) -> str:
    out = norm_vendor_base(text)
    # User-supplied aliases take precedence over built-in aliases so e.g. {"MS": "Acme"}
    # does not rewrite the key to "microsoft" or clobber "Microsoft". If the user's target
    # itself is a built-in alias (e.g. {"Foo": "MS"}) and not overridden by the user,
    # canonicalize it so it matches catalog entries.
    if aliases and out in aliases:
        target = aliases[out]
        return target if target in aliases else BUILTIN_VENDOR_ALIASES.get(target, target)
    return BUILTIN_VENDOR_ALIASES.get(out, out)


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
