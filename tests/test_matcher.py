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
    assert tags(index, "Globex", "Quasar Mail Archive Connector") == []
    assert tags(index, "Globex", "Quasar Mail Archive Connector", fuzzy=True) == [("FUZZY", "Globex", "Quasar Mail")]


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
    assert inventory._cpe_identity("cpe:/a:acme%20corp:foo%2Dbar") == ("acme corp", "foo-bar")
    assert inventory._cpe_identity(r"cpe:2.3:a:acme\:labs:my\:tool:1.0:*:*:*:*:*:*:*") == ("acme:labs", "my:tool")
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

    class FakeOpener:
        def open(self, req, timeout=None):
            raise http.client.IncompleteRead(b"partial")

    monkeypatch.setattr(urllib.request, "build_opener", lambda *a: FakeOpener())
    with pytest.raises(kev.KevError, match="could not fetch"):
        kev.fetch_official()


def test_fetch_redirect_handler_refuses_off_host_and_http():
    import urllib.request

    handler = kev._CisaOnlyRedirectHandler()
    req = urllib.request.Request(kev.OFFICIAL_URL)
    with pytest.raises(kev.KevError, match="refusing redirect"):
        handler.redirect_request(req, None, 302, "Found", {}, "https://evil.example/kev.json")
    with pytest.raises(kev.KevError, match="refusing redirect"):
        handler.redirect_request(req, None, 302, "Found", {}, "http://" + "www.cisa.gov/kev.json")


def test_csv_bom_crlf_quoted_commas_and_extra_columns(tmp_path):
    csv_path = tmp_path / "bom.csv"
    content = '\ufeffasset,vendor,product,version\r\nweb-1,"Contoso, Inc.","Gateway Appliance",2.0,extra_val\r\n\r\nweb-2,Acme,,1.0\r\n'
    csv_path.write_bytes(content.encode("utf-8"))
    assets, skipped = inventory.read(str(csv_path))
    assert len(assets) == 1
    assert assets[0].vendor == "Contoso, Inc." and assets[0].product == "Gateway Appliance"
    assert [s["line"] for s in skipped] == [2, 4]  # the row with an extra field is matched and flagged


@pytest.mark.parametrize("raw_bytes", [b"\xff\xfe\x00", b""])
def test_inventory_non_utf8_and_empty_csv_fail_closed(tmp_path, raw_bytes):
    p = tmp_path / "bad.csv"
    p.write_bytes(raw_bytes)
    with pytest.raises(inventory.InventoryError):
        inventory.read(str(p))


def test_inventory_json_shapes_and_negative_cases(tmp_path):
    empty_list = tmp_path / "empty.json"
    empty_list.write_text("[]", encoding="utf-8")
    with pytest.raises(inventory.InventoryError, match="no asset"):
        inventory.read(str(empty_list))

    null_assets = tmp_path / "null.json"
    null_assets.write_text('{"assets": null}', encoding="utf-8")
    with pytest.raises(inventory.InventoryError):
        inventory.read(str(null_assets))

    scalar = tmp_path / "scalar.json"
    scalar.write_text("42", encoding="utf-8")
    with pytest.raises(inventory.InventoryError):
        inventory.read(str(scalar))

    # A header-only CSV is refused too: a report about nothing would look clean
    hdr = tmp_path / "hdr.csv"
    hdr.write_text("asset,vendor,product,version\n", encoding="utf-8")
    with pytest.raises(inventory.InventoryError, match="no asset"):
        inventory.read(str(hdr))


def test_deeply_nested_cyclonedx_with_cpe_fallback_and_non_dict_skipped(tmp_path):
    nested = {
        "bomFormat": "CycloneDX",
        "components": [
            "not-a-dict",
            {
                "name": "outer",
                "supplier": {"name": "VendorA"},
                "components": [{
                    "name": "mid",
                    "components": [{
                        "name": "mid2",
                        "components": [{
                            "name": "mid3",
                            "components": [{
                                "cpe": "cpe:2.3:a:deep_vendor:deep_product:1.2:*:*:*:*:*:*:*",
                                "version": "1.2",
                            }],
                        }],
                    }],
                }],
            },
        ],
    }
    p = tmp_path / "deep.cdx.json"
    p.write_text(json.dumps(nested), encoding="utf-8")
    assets, skipped = inventory.read(str(p))
    assert skipped == []
    assert any(a.product == "deep product" for a in assets)
    assert len(assets) == 5


@pytest.mark.parametrize("bad_kev", [
    b"\xff\xfe",
    b'{"vulnerabilities": "nope"}',
    b'{"vulnerabilities": ["not-a-dict"]}',
    b'{"vulnerabilities": [{"cveID": "CVE-2099-1", "vendorProject": "   ", "product": "P"}]}',
    b'{"vulnerabilities": [{"cveID": "CVE-2099-1", "vendorProject": "V", "product": ""}]}',
])
def test_kev_parse_negative_cases(bad_kev):
    with pytest.raises(kev.KevError):
        kev.parse(bad_kev)


def test_kev_oversized_cap_and_sha256_integrity(tmp_path, monkeypatch):
    raw = (FIX / "kev_mini.json").read_bytes()
    meta, entries = kev.parse(raw)
    import hashlib

    assert meta["sha256"] == hashlib.sha256(raw).hexdigest() and meta["entries_read"] == len(entries)
    monkeypatch.setattr(kev, "MAX_BYTES", 10)
    with pytest.raises(kev.KevError, match="safety cap"):
        kev.read_file(str(FIX / "kev_mini.json"))


def test_normalize_aliases_and_catch_all_variants():
    assert nz.tokens(None) == []
    assert nz.norm_product("C# Tool") == "c sharp tool"
    assert nz.norm_vendor("MS") == "microsoft"
    assert nz.norm_vendor("MSFT Corp.") == "microsoft"
    assert nz.norm_vendor("RedHat") == "red hat"
    assert nz.norm_vendor("Sun Microsystems") == "oracle"
    assert nz.is_catch_all("various products") and nz.is_catch_all("all versions")
    assert not nz.related_by_containment(frozenset({"1234"}), frozenset({"1234", "app"}), True)
    assert not nz.related_by_containment(frozenset({"ab"}), frozenset({"ab", "tool"}), True)
    assert not nz.related_by_containment(frozenset({"widget"}), frozenset({"widget", "pro"}), False)
    assert nz.related_by_containment(frozenset({"widget"}), frozenset({"widget", "pro"}), True)


def test_catch_all_tightened_cross_identity_confirmed_null_fields_and_csv_line_num(tmp_path):
    # 5. Tightened is_catch_all
    assert nz.is_catch_all("multiple products")
    assert nz.is_catch_all("multiple widget devices")
    assert nz.is_catch_all("various products")
    assert nz.is_catch_all("all versions")
    assert not nz.is_catch_all("all in one tool")

    # 7. vendor_confirmed across ALL identities of an asset
    _, entries = kev.parse((FIX / "kev_mini.json").read_bytes())
    idx = matcher.Index(entries)
    # Asset has empty primary vendor + confirmed secondary identity ("Examplesoft", "Widget Server")
    a = inventory.Asset("multi", "", "Widget Server", "1.0", "t", identities=[("Examplesoft", "Widget Server")])
    out = matcher.match_asset(a, idx)
    assert [(m["confidence"], m["kev_vendor"]) for m in out] == [("EXACT", "Examplesoft")]

    # 10. CSV skipped_rows[].line uses actual file line number (including multiline quoted cell)
    csv_path = tmp_path / "ml.csv"
    csv_path.write_text('asset,vendor,product\na1,"Acme\nCorp",Widget\n\na2,NoProd,\n', encoding="utf-8")
    assets, skipped = inventory.read(str(csv_path))
    assert len(assets) == 1 and len(skipped) == 1
    assert skipped[0]["line"] == 5

    # Null optional KEV fields coerce cleanly to defaults instead of None
    _, null_entries = kev.parse(json.dumps({
        "vulnerabilities": [{
            "cveID": "CVE-2099-77",
            "vendorProject": "Acme",
            "product": "Box",
            "vulnerabilityName": None,
            "dateAdded": None,
            "dueDate": None,
            "knownRansomwareCampaignUse": None,
            "requiredAction": None,
        }]
    }).encode("utf-8"))
    null_idx = matcher.Index(null_entries)
    (hit,) = matcher.match_asset(inventory.Asset("a", "Acme", "Box", "1", "t"), null_idx)
    c = hit["cves"][0]
    assert c["name"] == "" and c["dateAdded"] == "" and c["dueDate"] == ""
    assert c["knownRansomwareCampaignUse"] == "Unknown" and c["requiredAction"] == ""


def test_alias_chains_and_loops_give_every_name_one_vendor():
    chain = {"foo": "bar", "bar": "baz"}
    assert {nz.norm_vendor(name, chain) for name in ("Foo", "Bar", "Baz")} == {"baz"}
    loop = {"foo": "bar", "bar": "foo", "in": "foo"}
    assert {nz.norm_vendor(name, loop) for name in ("Foo", "Bar", "In")} == {"bar"}
    # a loop that runs through a built-in alias, a user override of one, and an alias to itself
    assert {nz.norm_vendor(name, {"microsoft": "ms"}) for name in ("MS", "Microsoft", "MSFT")} == {"microsoft"}
    assert nz.norm_vendor("Foo", {"foo": "ms", "ms": "acme"}) == "acme"
    assert nz.norm_vendor("MS", {"ms": "ms"}) == "ms" and nz.norm_vendor("Microsoft", {"ms": "ms"}) == "microsoft"

    _, entries = kev.parse(json.dumps({"vulnerabilities": [{"cveID": "CVE-2099-1", "vendorProject": "Bar", "product": "Box"}]}).encode())
    (hit,) = matcher.match_asset(inventory.Asset("a", "Foo", "Box", "", "t"), matcher.Index(entries, chain))
    assert hit["confidence"] == "EXACT"


def test_equal_words_match_but_not_a_name_already_decided():
    def hits(product, vendor, *catalog, identities=(), fuzzy=True):
        _, entries = kev.parse(json.dumps({"vulnerabilities": [
            {"cveID": f"CVE-2099-{n}", "vendorProject": v, "product": p} for n, (v, p) in enumerate(catalog, 1)]}).encode())
        asset = inventory.Asset("a", vendor, product, "", "t", identities=list(identities))
        return [(m["confidence"], m["kev_vendor"]) for m in matcher.match_asset(asset, matcher.Index(entries), fuzzy)]

    for spelling in ("Foo Bar", "Bar Foo", "The Bar of Foo"):
        assert hits(spelling, "Acme", ("Acme", "Foo and Bar"), fuzzy=False) == [("VARIANT", "Acme")]
        assert hits(spelling, "", ("Acme", "Foo and Bar")) in ([("FUZZY", "Acme")], [("PRODUCT_ONLY", "Acme")])
    assert hits("The Server", "", ("Acme", "Server")) == []  # one generic word is still never enough
    # Vendor known through the CPE: the same-named product of another vendor stays out, with --fuzzy too.
    assert hits("Foo Bar", "", ("Acme", "Foo Bar"), ("Other", "Foo Bar"), identities=[("Acme", "Foo Bar")]) == [("EXACT", "Acme")]


def test_nested_components_that_are_not_a_list_are_recorded(tmp_path):
    p = tmp_path / "b.cdx.json"
    p.write_text(json.dumps({"bomFormat": "CycloneDX", "components": [
        {"name": "outer", "components": {"name": "lost"}}, {"name": "fine", "components": []}, {"name": "none", "components": None}]}))
    assets, skipped = inventory.read(str(p))
    assert [a.product for a in assets] == ["outer", "fine", "none"]
    assert len(skipped) == 1 and "component 1" in skipped[0]["reason"] and "not a list" in skipped[0]["reason"]
