import json
import pathlib

import pytest

from kev_exposure_check import inventory, kev, matcher
from kev_exposure_check import normalize as nz

FIX = pathlib.Path(__file__).parent / "fixtures"


@pytest.fixture(scope="module")
def index():
    _, entries = kev.parse((FIX / "kev_mini.json").read_bytes())
    return matcher.Index(entries)


def asset(vendor, product, version=""):
    return inventory.Asset("a", vendor, product, version, "t")


def tags(index, vendor, product, fuzzy=False):
    return [(m["confidence"], m["kev_vendor"], m["kev_product"]) for m in matcher.match_asset(asset(vendor, product), index, fuzzy)]


def test_normalization_rules():
    assert nz.norm_vendor("Contoso Systems, Inc.") == "contoso"
    assert nz.norm_vendor("Café Works") == nz.norm_vendor("CAFE WORKS")
    assert nz.norm_product("Foo & Bar") == nz.norm_product("foo and bar")
    assert nz.norm_product("C++ Runtime") == "c plus plus runtime"
    assert nz.norm_vendor("Software AG") != ""  # never normalizes to the empty string
    assert nz.is_catch_all("multiple products") and not nz.is_catch_all("widget server")


def test_exact_after_noise(index):
    assert tags(index, "Examplesoft Corporation", "WIDGET  server") == [("EXACT", "Examplesoft", "Widget Server")]
    assert tags(index, "Contoso", "gateway appliance") == [("EXACT", "Contoso Systems", "Gateway Appliance")]
    assert tags(index, "fabrikam", ".NET Thing")[0][0] == "EXACT"
    assert tags(index, "Cafe Works", "Plaza Suite")[0][0] == "EXACT"


def test_product_only_without_or_with_wrong_vendor(index):
    got = tags(index, "", "Widget Server")
    assert got == [("PRODUCT_ONLY", "Examplesoft", "Widget Server"), ("PRODUCT_ONLY", "Initech", "Widget Server")]
    got = tags(index, "Nobody Ltd", "Widget Server")
    assert [g[0] for g in got] == ["PRODUCT_ONLY", "PRODUCT_ONLY"]


def test_fuzzy_is_off_by_default(index):
    assert tags(index, "Globex", "Quasar Mail Enterprise Edition") == []
    assert tags(index, "Globex", "Quasar Mail Enterprise Edition", fuzzy=True) == [("FUZZY", "Globex", "Quasar Mail")]


def test_catch_all_never_exact_and_only_vendor_level_fuzzy(index):
    assert tags(index, "Examplesoft", "Multiple Products") == []
    got = tags(index, "Examplesoft", "Something Else", fuzzy=True)
    assert got == [("FUZZY", "Examplesoft", "Multiple Products")]
    assert tags(index, "", "Something Else", fuzzy=True) == []


def test_lone_generic_token_does_not_relate(index):
    # KEV product 'Core' is a lone generic token: containment must not fire on 'Core Banking Ledger'.
    assert tags(index, "Globex", "Core Banking Ledger", fuzzy=True) == []
    assert tags(index, "Globex", "Core")[0][0] == "EXACT"


def test_best_confidence_wins_per_group(index):
    a = inventory.Asset("a", "Hooli", "nuc", "1", "t", identities=[("hooli", "nucleus")])
    out = matcher.match_asset(a, index)
    assert [(m["confidence"], m["kev_product"]) for m in out] == [("EXACT", "Nucleus")]


def test_cve_grouping_and_flags(index):
    (m,) = matcher.match_asset(asset("Examplesoft", "Widget Server"), index)
    assert [c["cveID"] for c in m["cves"]] == ["CVE-2099-0001", "CVE-2099-0002"]
    assert m["ransomware_known"] is True and m["earliest_due_date"] == "2099-01-22" and m["cve_count"] == 2


def test_inventory_readers():
    csv_assets, skipped = inventory.read(str(FIX / "inventory.csv"))
    assert len(csv_assets) == 12 and len(skipped) == 1 and skipped[0]["line"] == 14
    sbom, sk = inventory.read(str(FIX / "sbom.cdx.json"))
    assert [a.asset for a in sbom] == ["pkg-a", "pkg-b", "left-pad@1.0.0", "Quasar Mail@1"] and len(sk) == 1
    assert sbom[1].identities == [("hooli", "nucleus")] and sbom[3].vendor == "Globex"
    js, sk = inventory.read(str(FIX / "inventory.json"))
    assert len(js) == 1 and len(sk) == 1


def test_bad_inputs_are_typed_errors(tmp_path):
    bad = tmp_path / "x.json"
    bad.write_text("{not json")
    with pytest.raises(inventory.InventoryError):
        inventory.read(str(bad))
    with pytest.raises(kev.KevError):
        kev.parse(b'{"vulnerabilities": [{"cveID": "CVE-2099-1"}]}')
    with pytest.raises(kev.KevError):
        kev.parse(b"[]")
    assert json.loads((FIX / "kev_mini.json").read_text())["count"] == 12


def test_cpe22_four_part_and_malformed_cyclonedx_and_size_cap(tmp_path, monkeypatch):
    assert inventory._cpe_identity("cpe:/a:acme_corp:widget_server") == ("acme corp", "widget server")
    assert inventory._cpe_identity("cpe:2.3:a:*:*:*:*") is None
    bad_cdx = tmp_path / "cdx.json"
    bad_cdx.write_text(json.dumps({"bomFormat": "CycloneDX", "components": "not-a-list"}))
    with pytest.raises(inventory.InventoryError, match="must be a list"):
        inventory.read(str(bad_cdx))
    monkeypatch.setattr(inventory, "MAX_BYTES", 5)
    with pytest.raises(inventory.InventoryError, match="safety cap"):
        inventory.read(str(bad_cdx))


def test_fetch_handles_http_exception(monkeypatch):
    import http.client
    import urllib.request

    def boom(*a, **k):
        raise http.client.IncompleteRead(b"partial")

    monkeypatch.setattr(urllib.request, "urlopen", boom)
    with pytest.raises(kev.KevError, match="could not fetch"):
        kev.fetch_official()
