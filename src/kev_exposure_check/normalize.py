"""Name normalization. One documented rule set, applied identically to the inventory and to the catalog."""
from __future__ import annotations

import re
import unicodedata

# Dropped from the end-of-name noise of a vendor (never from a product).
LEGAL_TOKENS = frozenset(
    {
        "inc", "incorporated", "corp", "corporation", "ltd", "limited", "llc", "gmbh", "co", "company",
        "ag", "sa", "bv", "plc", "lp", "the", "software", "foundation", "systems", "technologies",
        "technology", "group", "international", "holdings", "networks", "labs", "se",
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
    # renamed or bought: the catalog files these products under the name on the right
    "pulse secure": "ivanti",
    "mobileiron": "ivanti",
    "ipswitch": "progress",
    "kemp": "progress",
    "cyberoam": "sophos",
    "bomgar": "beyondtrust",
    "manageengine": "zoho",
    "brocade": "broadcom",
    "netscreen": "juniper",
    "helpsystems": "fortra",
    "strategic cyber": "fortra",
    "netscaler": "citrix",
    "cloud": "citrix",  # "Cloud Software Group" without its filler words
    "zimbra": "synacor",
    "springframework": "vmware",
    "spring": "vmware",
    "pivotal": "vmware",
    "paloaltonetworks": "palo alto",
    "dlink": "d link",
}
# Product names that share too little with the catalog's name for the same thing: name -> (vendor, products), all in the catalog.
# A name that starts with its vendor counts only with that vendor.
_SPRING = ("vmware", "spring framework")
_FORTIOS = ("fortinet", "fortios")
_GLIBC = ("gnu", "gnu c library")
_HTTPD = ("apache", "http server")
_LOG4J = ("apache", "log4j2")
_CHROMIUM = ("google", "chromium")  # CISA files flaws of the shared browser engine under Google
_JAVA = ("oracle", "java se", "java runtime environment")
PRODUCT_ALIASES: dict[str, tuple[str, ...]] = {
    "log4j": _LOG4J, "log4j core": _LOG4J, "struts2 core": ("apache", "struts", "struts 2"), "tomcat embed core": ("apache", "tomcat"),
    "spring core": _SPRING, "spring beans": _SPRING, "spring webmvc": _SPRING, "spring webflux": _SPRING,
    "glibc": _GLIBC, "libc6": _GLIBC, "libssl": ("openssl", "openssl"), "policykit": ("red hat", "polkit"), "httpd": _HTTPD, "apache2": _HTTPD,
    "fortigate": _FORTIOS, "fortiwifi": _FORTIOS, "iphone": ("apple", "ios"), "iphone os": ("apple", "ios"), "ipad": ("apple", "ipados"),
    "mac os x": ("apple", "os x"), "connectwise control": ("connectwise", "screenconnect"), "vm virtualbox": ("oracle", "virtualbox"),
    "java": _JAVA, "java se development kit": _JAVA, "java development kit": _JAVA,
    "365 apps": ("microsoft", "office"), "microsoft 365 apps": ("microsoft", "office"),
    "microsoft edge": _CHROMIUM, "opera": _CHROMIUM, "brave": _CHROMIUM, "vivaldi": _CHROMIUM,
}
MODEL_FAMILIES = ("fortigate", "fortiwifi", "iphone", "ipad")  # every model behind these words runs the product named above
# Words an inventory adds behind a product name: editions, packaging and the word before a version number.
_TAIL_TOKENS = frozenset(
    {
        "server", "pro", "professional", "enterprise", "standard", "datacenter", "home", "ultimate", "essentials", "express",
        "edition", "version", "release", "update", "cumulative", "build", "service", "pack", "patch", "hotfix", "lts", "esr", "dc",
        "bit", "plus", "premium", "community", "client", "software", "application", "app", "apps", "firmware", "os", "subscription",
        "core", "base", "common", "httpd", "smtpd", "ftpd", "daemon", "router", "switch", "appliance", "device",
    }
)
_VERSION_TOKEN = re.compile(r"\d\w*|v\d\w*|(?:r|sp|cu|u|build)\d+|x(?:64|86)")
# Words the catalog adds behind a product name.
_CATALOG_TAIL = frozenset(
    {"software", "server", "device", "devices", "router", "routers", "series", "appliance", "appliances", "switches", "products", "os", "storage"}
)
# Real product names that are also everyday words. Alone, and without the right vendor, they prove nothing.
AMBIGUOUS_TOKENS = GENERIC_TOKENS | frozenset(
    {
        "apache", "backup", "bind", "cli", "cms", "commerce", "compact", "controllers", "defender", "director", "docs", "edge",
        "expedition", "firewall", "firewalls", "forms", "frontend", "gateway", "helpdesk", "microsoft", "office", "orion", "pixel",
        "project", "publisher", "ray", "reader", "receiver", "router", "routers", "runtime", "salt", "sdk", "sense", "sentry",
        "spark", "tools", "viewer", "webmail", "word", "workspace", "workstation", "fusion", "xp",
    }
)
_CATCH_ALL = re.compile(
    r"^(?:multiple|various)\b"
    r"|^all\s+(?:products?|devices?|versions?|models?)$"
    r"|^(?:all|unspecified|unknown)$"
)
_WORD_MARKS = str.maketrans({"\u2122": " ", "\u2120": " "})  # NFKD would turn these signs into the letters TM and SM
_ASIDE = re.compile(r"\([^()]*\)")
_FOR_PLATFORM = re.compile(r"\s+(?:for\s+(?:windows|mac|macos|linux|android|ios|enterprise|business)\b.*|-\s+[a-z]{2}-[a-z]{2}\b.*)$", re.IGNORECASE)
_JOIN = re.compile(r"\s*(?:,|/|&|\band\b)\s*", re.IGNORECASE)
_INITIALS = re.compile(r"\b(?:[^\W_]\.)+[^\W_]\b\.?")


def tokens(text) -> list[str]:
    """Lowercase Unicode-preserving tokens with combining accents folded. '&'->'and', '+'->'plus', '#'->'sharp'."""
    if text is None:
        return []
    decomposed = unicodedata.normalize("NFKD", str(text).translate(_WORD_MARKS))
    no_marks = "".join(ch for ch in decomposed if unicodedata.category(ch) != "Mn")
    s = unicodedata.normalize("NFKC", no_marks).casefold()
    s = s.replace("&", " and ").replace("+", " plus ").replace("#", " sharp ")
    return [tok for tok in re.findall(r"[^\W_]+", s, flags=re.UNICODE) if tok]


def norm_product(text) -> str:
    return " ".join(tokens(text))


def norm_vendor_base(text) -> str:
    """Normalize a vendor name (join dotted initials such as L.L.C., strip legal/filler words) without applying any alias table."""
    toks = tokens(_INITIALS.sub(lambda m: m.group().replace(".", ""), str(text or "")))
    kept = [t for t in toks if t not in LEGAL_TOKENS]
    return " ".join(kept or toks)


def norm_vendor(text, aliases: dict[str, str] | None = None) -> str:
    out = norm_vendor_base(text)
    # Follow aliases to the end of their chain, so {"Foo": "Bar", "Bar": "Baz"} gives "baz" for all three names.
    # At each step a user alias wins over a built-in one. Names that alias to each other in a loop are one vendor;
    # the alphabetically first name of the loop stands for it, whichever name the walk started from.
    walked: list[str] = []
    while out not in walked:
        walked.append(out)
        out = aliases[out] if aliases and out in aliases else BUILTIN_VENDOR_ALIASES.get(out, out)
    return min(walked[walked.index(out):])


def product_tokens(norm: str) -> frozenset[str]:
    return frozenset(t for t in norm.split() if t not in STOP_TOKENS)


def is_catch_all(norm_prod: str) -> bool:
    """The catalog names some entries 'Multiple Products' or 'Multiple <X> Devices'. Those say nothing about one product."""
    return bool(_CATCH_ALL.match(norm_prod))


def other_names(product) -> list[str]:
    """Other ways to read an inventory product: without the edition, version or platform at its end, by the name in brackets
    ('PA firewall (PAN-OS)'), by each side of a slash, and without the library mark of a Linux package ('libfreetype6')."""
    raw = str(product or "")
    texts = [_FOR_PLATFORM.sub("", _ASIDE.sub(" ", raw)), *_ASIDE.findall(raw), *(re.split(r"\s/\s", raw) if " / " in raw else ())]
    whole, out = norm_product(raw), []
    for text in texts:
        for name in [norm_product(text)] + _without_tail(tokens(text)):
            package = re.fullmatch(r"((?:lib)?([a-z]{3,}?))\d*", name)
            for n in (name, *(package.groups() if package else ()), "windows" + name[3:] if name.startswith("win ") else ""):
                if n and n != whole and n not in out:
                    out.append(n)
    return out


def _without_tail(toks: list[str]) -> list[str]:
    out = []
    while len(toks) > 1:
        last = toks[-1]
        model_letter = len(last) == 1 and _VERSION_TOKEN.fullmatch(toks[-2])  # the X of "ASA 5516-X"
        if last not in _TAIL_TOKENS and not _VERSION_TOKEN.fullmatch(last) and not model_letter:
            break
        toks = toks[:-1]
        out.append(" ".join(toks))
    return out


def catalog_names(vendor, product) -> set[str]:
    """Every single name inside one catalog product. Compare them only when the vendor agrees too, or none is given.

    'Adaptive Security Appliance (ASA) and Firepower Threat Defense (FTD)' holds four names, 'IOS, XR, and XE Software' also means
    'IOS XR' and 'IOS XE', and 'DIR-820 Router' is also 'DIR-820'."""
    plain = _ASIDE.sub(" ", product)
    pieces = [norm_product(p) for p in _JOIN.split(plain)]
    names = {norm_product(plain), *pieces, *(norm_product(a) for a in _ASIDE.findall(product))}
    head = next((p.split()[0] for p in pieces if p), "")
    names |= {f"{head} {p}" for p in pieces[1:] if p}
    own = norm_vendor_base(vendor)
    names |= {n[len(own) + 1:] for n in names if n.startswith(own + " ")}
    whole = norm_product(product).removeprefix(own + " ")
    for name in list(names):
        toks = name.split()
        while len(toks) > 1 and toks[-1] in _CATALOG_TAIL:
            toks = toks[:-1]
            names.add(" ".join(toks))
    if head in ("chrome", "chromium") and "android" not in plain.lower():  # one browser, filed under its engine parts
        names |= {"chrome", head}
    if own == "android" or product_tokens(whole) <= GENERIC_TOKENS | {"community", "editions"}:  # 'Drupal / Core' is Drupal
        names.add(own)
    return {n for n in names if n and (n == whole or n not in GENERIC_TOKENS) and not n.isdigit() and n not in ("microsoft", "apache")}


def is_ambiguous(norm_prod: str) -> bool:
    """A lone everyday, short or numeric word, which is never enough to name a product without its vendor."""
    return len(norm_prod.split()) == 1 and (len(norm_prod) < 3 or norm_prod.isdigit() or norm_prod in AMBIGUOUS_TOKENS)


def related_by_containment(a: frozenset[str], b: frozenset[str], vendor_known: bool) -> bool:
    """FUZZY rule: one product's tokens contain, or equal, the other's. A lone generic, short or numeric token never counts.

    Equal token sets are two spellings of one name ('Foo Bar', 'Foo and Bar', 'Bar Foo'); equal names never get here."""
    if not a or not b:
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
