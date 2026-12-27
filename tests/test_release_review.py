"""Regression tests for the release review of 1.0.0: missed matches first, then hostile input and output."""
import json
import os
import pathlib
import subprocess
import sys

import pytest

from kev_exposure_check import cli, inventory, kev, matcher, report
from kev_exposure_check import normalize as nz

ROOT = pathlib.Path(__file__).resolve().parents[1]
KEV = str(ROOT / "tests" / "fixtures" / "kev_mini.json")


@pytest.fixture()
def run(tmp_path, capsys):
    def go(name, text, *extra, kev_file=KEV):
        p = tmp_path / name
        p.write_text(text, encoding="utf-8")
        code = cli.main(["--kev", str(kev_file), "-i", str(p), "--format", "json", *extra])
        cap = capsys.readouterr()
        return code, (json.loads(cap.out) if cap.out else None), cap.err
    return go


def catalog(tmp_path, *pairs):
    p = tmp_path / "k.json"
    p.write_text(json.dumps({"vulnerabilities": [
        {"cveID": f"CVE-2099-{n:04d}", "vendorProject": v, "product": q} for n, (v, q) in enumerate(pairs, 1)]}))
    return p


def confidences(doc):
    return [e["confidence"] for a in doc["assets"] for e in a["exposures"]]


@pytest.mark.parametrize("name", ["Widget Server\u2122", "Widget\u2122 Server", "Widget Server\u2120", "Widget\u00ae Server"])
def test_trademark_signs_do_not_change_a_name(run, name):
    assert confidences(run("i.csv", f"asset,vendor,product\na,Examplesoft,{name}\n")[1]) == ["EXACT"]


@pytest.mark.parametrize("form", ["L.L.C.", "B.V.", "S.A.", "A.G.", "LLC"])
def test_dotted_legal_forms(form):
    assert nz.norm_vendor(f"Examplesoft {form}") == "examplesoft"
    assert nz.norm_vendor("J.D. Edwards") == nz.norm_vendor("JD Edwards") == "jd edwards"


@pytest.mark.parametrize("name", ["Multiple Chipsets", "Multiple Firewalls", "Multiple IP Cameras",
                                  "Multiple Network-Attached Storage (NAS) Devices"])
def test_catch_all_nouns(run, tmp_path, name):
    k = catalog(tmp_path, ("Acme", name))
    text = "asset,vendor,product\na,Acme,Falcon 8\n"
    assert confidences(run("i.csv", text, "--fuzzy", kev_file=k)[1]) == ["FUZZY"]
    assert confidences(run("i.csv", text, kev_file=k)[1]) == []


def test_fuzzy_with_a_vendor_the_catalog_does_not_know(run):
    _, doc, _ = run("i.csv", "asset,vendor,product\nm1,Nobody Ltd,Quasar Mail Archive Connector\n", "--fuzzy")
    assert confidences(doc) == ["FUZZY"] and "does not know" in doc["assets"][0]["exposures"][0]["note"]


def test_the_product_an_sbom_describes_is_checked(run):
    bom = {"bomFormat": "CycloneDX", "metadata": {"component": {"name": "Nucleus", "supplier": {"name": "Hooli"}}}}
    assert confidences(run("b.json", json.dumps(bom))[1]) == ["EXACT"]
    for odd in ({"metadata": []}, {"metadata": {"component": "x"}}):
        assert run("b.json", json.dumps({"bomFormat": "CycloneDX", "components": [{"name": "zzz"}], **odd}))[0] == 0


def test_unclosed_quote_fails_closed(run):
    assert run("i.csv", 'asset,vendor,product\nmon,Acme,"Rack Monitor\nweb,Examplesoft,Widget Server\n')[0] == 3
    assert run("i.csv", 'asset,vendor,product\nmon,Acme,5" disk\n')[0] == 0  # a quote inside a plain field is text


def test_row_with_more_fields_than_the_header_is_recorded(run):
    _, doc, err = run("i.csv", "asset,vendor,product,version\ngw,Contoso, Inc.,Gateway Appliance,9.1\nok,Acme,Box,1,,\n")
    assert [s["line"] for s in doc["inventory"]["skipped_rows"]] == [2] and "suspect" in err


def test_a_product_that_is_not_a_plain_value_is_recorded(run):
    _, doc, _ = run("i.json", json.dumps([{"product": {"name": "Widget Server"}}, {"product": ["x"]}, {"product": 7}]))
    assert doc["inventory"]["assets"] == 1
    assert [s["reason"].split(" is ")[0] for s in doc["inventory"]["skipped_rows"]] == ["item 1", "item 2"]
    assert all(s["line"] is None for s in doc["inventory"]["skipped_rows"])


def test_an_unsearchable_product_keeps_its_line(run):
    _, doc, _ = run("i.csv", "asset,vendor,product\na,Acme,---\nb,Acme,Zzz\n")
    assert run("i.csv", "asset,vendor,product\na,Acme,---\n")[0] == 3
    assert doc["inventory"]["assets"] == 1 and doc["inventory"]["skipped_rows"][0]["line"] == 2
    kept, skipped = matcher.searchable([inventory.Asset("a", "", "***", "", "s"), inventory.Asset("b", "", "Box", "", "s")])
    assert [a.asset for a in kept] == ["b"] and len(skipped) == 1


@pytest.mark.parametrize("doc", [
    {"count": 1400, "vulnerabilities": []}, {"vulnerabilities": []}, {"count": 2, "vulnerabilities": 1}, {"count": "1", "vulnerabilities": 1},
    {"count": True, "vulnerabilities": 1}, {"title": ["x"], "vulnerabilities": 1}, {"catalogVersion": 1e999, "vulnerabilities": 1}])
def test_incomplete_or_odd_catalog_fails_closed(doc):
    entry = {"cveID": "CVE-2099-1", "vendorProject": "A", "product": "B"}
    kev.parse(json.dumps({"count": 1, "vulnerabilities": [entry]}).encode())
    if doc["vulnerabilities"] == 1:
        doc = {**doc, "vulnerabilities": [entry]}
    with pytest.raises(kev.KevError):
        kev.parse(json.dumps(doc).encode())


def test_cpe_escapes_and_prefix_case():
    assert inventory._cpe_identity(r"cpe:2.3:a:acme\\:box:1.0:*:*:*:*:*:*:*")[1] == "box"
    assert inventory._cpe_identity(r"cpe:2.3:a:ac\:me:big\.box:1.0:*:*:*:*:*:*:*") == ("ac:me", "big.box")
    assert inventory._cpe_identity("cPe:/a:hooli:nucleus") == ("hooli", "nucleus")


def test_untrusted_text_is_inert_in_markdown_and_sarif(run):
    for text in ("https://evil.example", "www.evil.example", "WWW.evil.example", "me@evil.example", "_x_", "~~x~~"):
        shown = report._cell(text)
        assert shown != text and shown.replace("\\", "") == text
    row = [{"asset": "[Sign in](https://evil.example) {0}", "vendor": "Examplesoft", "product": "Widget Server"}]
    _, doc, _ = run("i.json", json.dumps(row), "--format", "sarif")
    result = doc["runs"][0]["results"][0]
    assert not set("[]{}") & set(result["message"]["text"]) and result["properties"]["asset"] == row[0]["asset"]


def test_sarif_over_the_github_limit_warns(run, tmp_path):
    k = catalog(tmp_path, *[("Acme", "Box")] * 100)
    for assets, warned in ((50, False), (51, True)):
        text = "asset,vendor,product\n" + "".join(f"h{i},Acme,Box\n" for i in range(assets))
        _, doc, err = run("i.csv", text, "--format", "sarif", kev_file=k)
        assert len(doc["runs"][0]["results"]) == assets * 100 and ("5000" in err) is warned


@pytest.mark.parametrize("value", ["", "20261224", "2026-W52-4", "2026-13-01"])
def test_as_of_accepts_only_the_documented_form(run, value):
    assert run("i.csv", "product\nB\n", "--as-of", value)[0] == 2


def test_redirect_port_and_malformed_location(monkeypatch):
    import urllib.request
    req = urllib.request.Request(kev.OFFICIAL_URL)
    handler = kev._CisaOnlyRedirectHandler()
    with pytest.raises(kev.KevError):
        handler.redirect_request(req, None, 302, "Found", {}, "https://www.cisa.gov:8443/x")
    assert handler.redirect_request(req, None, 302, "Found", {}, "https://www.cisa.gov:443/x") is not None

    class Opener:
        def open(self, *a, **k):
            raise ValueError("Invalid IPv6 URL")
    monkeypatch.setattr(urllib.request, "build_opener", lambda *a: Opener())
    with pytest.raises(kev.KevError):
        kev.fetch_official()


def _spawn(inv, stdout, **env):
    return subprocess.run([sys.executable, "-m", "kev_exposure_check", "--kev", KEV, "-i", str(inv), "--format", "json"],
                          stdout=stdout, stderr=subprocess.PIPE, env={**os.environ, "PYTHONPATH": str(ROOT / "src"), **env})


@pytest.mark.skipif(not os.path.exists("/dev/full"), reason="needs /dev/full")
def test_full_disk_on_stdout_is_exit_3(tmp_path):
    inv = tmp_path / "i.csv"
    inv.write_text("product\nUnlisted\n")
    with open("/dev/full", "wb") as full:
        done = _spawn(inv, full)
    assert done.returncode == 3 and b"Traceback" not in done.stderr


def test_stdout_is_utf8_whatever_the_locale(tmp_path):
    inv = tmp_path / "i.csv"
    inv.write_text("asset,product\nCaf\u00e9 \u8def,Unlisted\n", encoding="utf-8")
    done = _spawn(inv, subprocess.PIPE, PYTHONIOENCODING="latin-1")
    assert done.returncode == 0 and "Caf\u00e9 \u8def" in done.stdout.decode("utf-8")


def test_precommit_example_reads_what_it_watches():
    text = (ROOT / "examples" / "adoption.md").read_text(encoding="utf-8")
    entry = next(line for line in text.splitlines() if line.strip().startswith("entry:"))
    assert "-i assets.csv" in entry and "-i sbom.cdx.json" in entry
