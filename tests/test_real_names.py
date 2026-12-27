"""Names as inventories write them, against names as the catalog writes them. The catalog names below are real; the CVE ids are not."""
import json

import pytest

from kev_exposure_check import cli, inventory, kev, matcher
from kev_exposure_check import normalize as nz

CATALOG = [
    ("Microsoft", "Windows"), ("Microsoft", "Exchange Server"), ("Microsoft", "Office"), ("Microsoft", "SQL Server"), ("Microsoft", "Word"),
    ("Microsoft", "Internet Information Services (IIS)"), ("Linux", "Kernel"), ("Apache", "Log4j2"), ("Apache", "Struts"), ("Apache", "Tomcat"),
    ("Apache", "Apache"), ("VMware", "Spring Framework"), ("VMware", "vCenter Server"), ("Broadcom", "VMware vCenter Server"),
    ("Fortinet", "FortiOS"), ("Fortinet", "FortiOS and FortiProxy"), ("Palo Alto Networks", "PAN-OS"), ("Cisco", "IOS, XR, and XE Software"),
    ("Cisco", "Adaptive Security Appliance (ASA) and Firepower Threat Defense (FTD)"), ("Cisco", "IOS"), ("Apple", "iOS"),
    ("Ivanti", "Connect Secure and Policy Secure"), ("SonicWall", "SMA100 Appliances"), ("Google", "Chromium V8"), ("Mozilla", "Firefox"),
    ("Adobe", "Reader and Acrobat"), ("Atlassian", "Confluence Data Center and Server"), ("Citrix", "NetScaler ADC and NetScaler Gateway"),
    ("D-Link", "DIR-820 Router"), ("Drupal", "Core"), ("Progress", "MOVEit Transfer"), ("Hewlett Packard (HP)", "OpenView"),
    ("Sophos", "Firewall"), ("Zyxel", "Multiple Firewalls"), ("F5", "BIG-IP"), ("7-Zip", "7-Zip"), ("FreeType", "FreeType"),
]


@pytest.fixture(scope="module")
def index():
    entries = [{"cveID": f"CVE-2099-{n:04d}", "vendorProject": v, "product": p} for n, (v, p) in enumerate(CATALOG, 1)]
    return matcher.Index(kev.parse(json.dumps({"vulnerabilities": entries}).encode())[1])


def look(index, vendor, product, cpe=None):
    asset = inventory.Asset("a", vendor, product, "", "t", identities=[inventory._cpe_identity(cpe)] if cpe else [])
    (hits,), by_hand = matcher.match_all([asset], index)
    return {(h["kev_vendor"], h["kev_product"]): h for h in hits}, by_hand


@pytest.mark.parametrize("vendor, product, expected", [
    ("Microsoft", "Windows 10 Pro", "Windows"),
    ("Microsoft Corporation", "Windows Server 2019 Standard", "Windows"),
    ("Microsoft", "Exchange Server 2019 Cumulative Update 14", "Exchange Server"),
    ("Microsoft", "Microsoft Office Professional Plus 2019 - en-us", "Office"),
    ("Microsoft", "Microsoft IIS httpd", "Internet Information Services (IIS)"),
    ("", "Microsoft Windows 11", "Windows"),
    ("Fortinet", "FortiGate 60F", "FortiOS"),
    ("Fortinet", "FortiOS v6.4.11 build2030", "FortiOS and FortiProxy"),
    ("Palo Alto", "PA firewall (PAN OS)", "PAN-OS"),
    ("Cisco Systems, Inc.", "IOS XE", "IOS, XR, and XE Software"),
    ("Cisco", "ASA 5516-X", "Adaptive Security Appliance (ASA) and Firepower Threat Defense (FTD)"),
    ("Ivanti", "Connect Secure", "Connect Secure and Policy Secure"),
    ("Pulse Secure", "Policy Secure", "Connect Secure and Policy Secure"),
    ("SonicWall", "SMA 100", "SMA100 Appliances"),
    ("Dell SonicWALL", "SMA 100", "SMA100 Appliances"),
    ("Google LLC", "Google Chrome", "Chromium V8"),
    ("Microsoft", "Microsoft Edge", "Chromium V8"),
    ("Mozilla", "Mozilla Firefox (x64 en-US)", "Firefox"),
    ("Adobe", "Adobe Acrobat Reader DC", "Reader and Acrobat"),
    ("Atlassian", "Confluence Server 7.4", "Confluence Data Center and Server"),
    ("Cloud Software Group", "NetScaler ADC", "NetScaler ADC and NetScaler Gateway"),
    ("D-Link", "DIR-820", "DIR-820 Router"),
    ("", "Drupal 10", "Core"),
    ("Broadcom", "VMware vCenter Server 8.0", "vCenter Server"),
    ("VMware", "vCenter", "VMware vCenter Server"),
    ("HP", "OpenView", "OpenView"),
    ("Igor Pavlov", "7-Zip 22.01 (x64)", "7-Zip"),  # the product is called like its vendor
    ("Ubuntu", "libfreetype6", "FreeType"),
    ("org.apache.logging.log4j", "log4j-core", "Log4j2"),
    ("org.apache.struts", "struts2-core", "Struts"),
    ("org.springframework", "spring-webmvc", "Spring Framework"),
    ("", "tomcat-embed-core", "Tomcat"),
])
def test_a_real_name_matches_and_the_note_says_how(index, vendor, product, expected):
    hits, by_hand = look(index, vendor, product)
    (hit,) = [h for (_, p), h in hits.items() if p == expected]
    assert (hit["confidence"], bool(hit["note"])) in (("VARIANT", True), ("EXACT", False)) and by_hand == []
    assert hit["confidence"] == "VARIANT" or nz.norm_product(product) == nz.norm_product(expected)


def test_the_standard_cpe_of_the_linux_kernel_matches(index):
    hits, _ = look(index, "", "linux", "cpe:2.3:o:linux:linux_kernel:5.15:*:*:*:*:*:*:*")
    assert ("Linux", "Kernel") in hits


@pytest.mark.parametrize("vendor, product, expected", [("", "Windows 11", "Windows"), ("Oldname", "MOVEit Transfer", "MOVEit Transfer")])
def test_without_the_right_vendor_it_is_product_only(index, vendor, product, expected):
    hits, _ = look(index, vendor, product)
    assert [(p, h["confidence"]) for (_, p), h in hits.items()] == [(expected, "PRODUCT_ONLY")]


@pytest.mark.parametrize("vendor, product, similar", [
    ("Microsoft", "Windows Admin Center", "Microsoft / Windows"), ("Microsoft", "SQL Server Management Studio 19", "Microsoft / SQL Server"),
    ("Microsoft", "Visio", None), ("F5 Networks", "BIG-IP LTM", "F5 / BIG-IP"), ("Zyxel", "USG FLEX 100", "Zyxel / Multiple Firewalls"),
    ("Acme", "Firewall 3000", "Sophos / Firewall"), ("", "Word 2016", "Microsoft / Word"), ("Nobody", "Confluence Migration Kit", None)])
def test_a_near_name_is_never_a_match_and_never_silent(index, vendor, product, similar):
    hits, by_hand = look(index, vendor, product)
    assert hits == {}
    if vendor == "Nobody":
        assert by_hand == []  # neither the vendor nor a whole product name is in the catalog
    else:
        assert by_hand[0]["similar"] == ([similar] if similar else []) and by_hand[0]["reason"]


def test_a_product_named_like_its_foundation_does_not_drag_everything_in(index):
    assert look(index, "Apache", "Apache Maven 3.9")[0] == {}
    assert look(index, "Cisco", "IOS")[0].keys() == {("Cisco", "IOS"), ("Cisco", "IOS, XR, and XE Software")}  # not Apple's


def test_every_alias_leads_to_a_name_and_none_leads_in_a_circle():
    for name, (vendor, *products) in nz.PRODUCT_ALIASES.items():
        assert nz.norm_product(name) == name and vendor == nz.norm_vendor(vendor) and products
        assert all(nz.norm_product(p) == p and p not in nz.PRODUCT_ALIASES for p in products)
    assert all(nz.norm_vendor(v) == v for v in nz.BUILTIN_VENDOR_ALIASES.values())


def run(tmp_path, capsys, name, text, *extra):
    k = tmp_path / "k.json"
    k.write_text(json.dumps({"vulnerabilities": [
        {"cveID": f"CVE-2099-{n:04d}", "vendorProject": v, "product": p, "dueDate": f"2099-01-{n % 28 + 1:02d}"} for n, (v, p) in enumerate(CATALOG, 1)]}))
    inv = tmp_path / name
    inv.write_text(text, encoding="utf-8")
    code = cli.main(["--kev", str(k), "-i", str(inv), *extra])
    cap = capsys.readouterr()
    return code, cap.out, cap.err


NEAR = "asset,vendor,product,os\nh1,Microsoft,Windows Admin Center,x\nh2,Microsoft,Windows Admin Center,x\nh3,Nobody,Zzz,x\n"


def test_check_by_hand_and_skipped_rows_are_in_every_format(tmp_path, capsys):
    code, out, err = run(tmp_path, capsys, "i.csv", NEAR, "--format", "json")
    doc = json.loads(out)
    assert code == 0 and "2 asset(s) did not match but come near" in err  # a question, not a match: the exit code stays 0
    assert doc["summary"]["check_by_hand"] == len(doc["check_by_hand"]) == 2 and doc["summary"]["skipped_rows"] == 1
    assert doc["summary"]["assets_flagged"] == 0

    _, md, _ = run(tmp_path, capsys, "i.csv", NEAR)
    assert "## Check by hand" in md and "(2 asset(s), first h1)" in md and "Microsoft / Windows" in md
    assert "## Skipped or suspect inventory rows" in md and "column os" in md

    _, out, _ = run(tmp_path, capsys, "i.csv", NEAR, "--format", "sarif")
    sarif = json.loads(out)["runs"][0]
    assert (sarif["properties"]["checkByHand"], sarif["properties"]["skippedRows"]) == (2, 1)
    found = {r["ruleId"]: r for r in sarif["results"]}
    assert set(found) == {"KEV-CHECK-BY-HAND", "KEV-ROW-NOT-CHECKED"} == {r["id"] for r in sarif["tool"]["driver"]["rules"]}
    assert found["KEV-CHECK-BY-HAND"]["locations"][0]["physicalLocation"]["region"]["startLine"] == 2
    assert all(r["level"] == "note" and r["partialFingerprints"]["primaryLocationLineHash"] for r in sarif["results"])


def test_surest_match_comes_first_and_a_cve_table_is_printed_once(tmp_path, capsys):
    text = "asset,vendor,product\na1,,Windows 11\nb1,Microsoft,Windows\nc1,Microsoft,Windows 10\n"
    _, md, _ = run(tmp_path, capsys, "i.csv", text)
    assert md.index("### b1") < md.index("### c1") < md.index("### a1") < md.index("## CVEs by catalog product")
    assert md.count("| CVE-2099-0001 |") == 1 and "due from 2099-01-02 to 2099-01-02" in md


def test_cpe_column_and_package_address_are_read(tmp_path, capsys):
    text = "asset,product,cpe\na,,cpe:2.3:o:linux:linux_kernel:5.15:*:*:*:*:*:*:*\nb,Edge box,cpe:/a:hooli:nucleus\n"
    p = tmp_path / "c.csv"
    p.write_text(text)
    a, b = inventory.read(str(p))[0]
    assert (a.vendor, a.product) == ("linux", "linux kernel") and b.identities == [("hooli", "nucleus")]
    bom = {"bomFormat": "CycloneDX", "components": [
        {"name": "struts2-core", "purl": "pkg:maven/org.apache.struts/struts2-core@2.5.0"}, {"name": "bash", "purl": "pkg:deb/debian/bash@5"}]}
    code, out, _ = run(tmp_path, capsys, "b.json", json.dumps(bom), "--format", "json")
    doc = json.loads(out)
    assert code == 1 and {a["product"]: a["vendor"] for a in doc["assets"]} == {"struts2-core": "org.apache.struts", "bash": ""}


@pytest.mark.parametrize("name, text", [("i.csv", "asset,vendor,product\n"), ("i.json", "[]"), ("b.json", '{"bomFormat": "CycloneDX"}'),
                                        ("i.csv", "asset,vendor,product\na,Acme,\n"), ("i.csv", "asset,vendor,product\na,Acme,***\n")])
def test_an_inventory_without_one_usable_row_is_refused(tmp_path, capsys, name, text):
    code, out, err = run(tmp_path, capsys, name, text)
    assert code == 3 and out == "" and "no asset" in err
