import json
import pathlib

import pytest

from kev_exposure_check import cli

FIX = pathlib.Path(__file__).parent / "fixtures"
BASE = ["--kev", str(FIX / "kev_mini.json"), "-i", str(FIX / "inventory.csv"), "-i", str(FIX / "sbom.cdx.json")]


def run(capsys, *extra):
    code = cli.main(BASE + list(extra))
    return code, capsys.readouterr()


def test_exit_codes_and_markdown(capsys):
    code, cap = run(capsys)
    assert code == 1
    assert "## Read this first" in cap.out
    assert "does not mean the installed version is vulnerable" in cap.out
    assert run(capsys, "--exit-zero")[0] == 0


def test_json_report_is_deterministic_and_has_no_clock(capsys):
    a = run(capsys, "--format", "json")[1].out
    b = run(capsys, "--format", "json")[1].out
    assert a == b
    doc = json.loads(a)
    assert doc["schema"] == "kev-exposure-report/v1" and len(doc["kev"]["sha256"]) == 64
    assert [x["asset"] for x in doc["assets"]] == sorted(x["asset"] for x in doc["assets"])
    assert "generated" not in a and doc["options"] == {"fuzzy": False, "as_of": None}
    assert all(path.count("/") == 0 for path in doc["inventory"]["files"])


def test_input_order_does_not_change_report(capsys):
    fwd = run(capsys, "--format", "json")[1].out
    code = cli.main(["--kev", str(FIX / "kev_mini.json"), "-i", str(FIX / "sbom.cdx.json"), "-i", str(FIX / "inventory.csv"),
                     "--format", "json"])
    rev = capsys.readouterr().out
    assert code == 1 and json.loads(fwd)["assets"] == json.loads(rev)["assets"]


def test_fuzzy_adds_only_fuzzy(capsys):
    off = json.loads(run(capsys, "--format", "json")[1].out)["summary"]["exposures_by_confidence"]
    on = json.loads(run(capsys, "--format", "json", "--fuzzy")[1].out)["summary"]["exposures_by_confidence"]
    assert off["FUZZY"] == 0 and on["FUZZY"] > 0
    assert off["EXACT"] == on["EXACT"] and off["PRODUCT_ONLY"] == on["PRODUCT_ONLY"]


def test_as_of_marks_past_due(capsys):
    doc = json.loads(run(capsys, "--format", "json", "--as-of", "2099-02-01")[1].out)
    flags = {c["cveID"]: c["past_due"] for a in doc["assets"] for e in a["exposures"] for c in e["cves"]}
    assert flags["CVE-2099-0001"] is True and flags["CVE-2099-0002"] is False


def test_aliases_file(tmp_path, capsys):
    al = tmp_path / "al.json"
    al.write_text(json.dumps({"Nobody": "Initech"}))
    inv = tmp_path / "i.csv"
    inv.write_text("asset,vendor,product\nx,Nobody Ltd,Widget Server\n")
    code = cli.main(["--kev", str(FIX / "kev_mini.json"), "-i", str(inv), "--aliases", str(al), "--format", "json"])
    doc = json.loads(capsys.readouterr().out)
    kinds = sorted((e["confidence"], e["kev_vendor"]) for e in doc["assets"][0]["exposures"])
    assert code == 1 and kinds == [("EXACT", "Initech")]


def test_usage_and_input_errors(capsys, tmp_path):
    assert cli.main(["--kev", str(FIX / "kev_mini.json"), "-i", str(tmp_path / "missing.csv")]) == 3
    assert cli.main(["--kev", str(tmp_path / "nope.json"), "-i", str(FIX / "inventory.csv")]) == 3
    assert cli.main(BASE + ["--as-of", "yesterday"]) == 2
    assert cli.main(BASE + ["--save-kev", str(tmp_path / "k.json")]) == 2
    with pytest.raises(SystemExit) as exc:
        cli.main(["-i", str(FIX / "inventory.csv")])
    assert exc.value.code == 2
    capsys.readouterr()


def test_output_file_and_no_network_by_default(tmp_path, monkeypatch):
    import urllib.request

    def boom(*a, **k):
        raise AssertionError("network used without --fetch")

    monkeypatch.setattr(urllib.request, "urlopen", boom)
    out = tmp_path / "r.md"
    assert cli.main(BASE + ["-o", str(out)]) == 1
    assert out.read_text().startswith("# KEV exposure report")


def test_fetch_uses_only_the_official_url(monkeypatch, tmp_path):
    import io
    import urllib.request

    seen = []

    class R(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def fake(req, timeout=None):
        seen.append(req.full_url)
        return R((FIX / "kev_mini.json").read_bytes())

    monkeypatch.setattr(urllib.request, "urlopen", fake)
    save = tmp_path / "saved.json"
    code = cli.main(["--fetch", "--save-kev", str(save), "-i", str(FIX / "inventory.csv"), "--format", "json", "-o", str(tmp_path / "o.json")])
    assert code == 1 and seen == ["https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"]
    assert save.read_bytes() == (FIX / "kev_mini.json").read_bytes()


def test_version_and_markdown_as_of_and_backtick_escaping(capsys, tmp_path):
    with pytest.raises(SystemExit) as exc:
        cli.main(["--version"])
    assert exc.value.code == 0 and "1.0.0" in capsys.readouterr().out
    inv = tmp_path / "weird.json"
    inv.write_text(json.dumps([{"asset": "box-1", "vendor": "Example`soft", "product": "Widget Server"}]))
    code = cli.main(["--kev", str(FIX / "kev_mini.json"), "-i", str(inv), "--as-of", "2099-02-01"])
    out = capsys.readouterr().out
    assert code == 1
    assert "- As-of date: 2099-02-01" in out
    assert "`Example'soft`" in out


def test_output_unwritable_and_empty_alias_and_whitespace_kev(capsys, tmp_path):
    bad_out = tmp_path / "missing-dir" / "report.md"
    assert cli.main(BASE + ["-o", str(bad_out)]) == 3
    assert "could not write output" in capsys.readouterr().err
    bad_alias = tmp_path / "alias.json"
    bad_alias.write_text(json.dumps({"  ": "Examplesoft"}))
    assert cli.main(BASE + ["--aliases", str(bad_alias)]) == 3
    assert "empty vendor name" in capsys.readouterr().err
    bad_alias.write_text(json.dumps({"Examplesoft": "   "}))
    assert cli.main(BASE + ["--aliases", str(bad_alias)]) == 3
    bad_kev = tmp_path / "ws.json"
    bad_kev.write_text(json.dumps({"vulnerabilities": [{"cveID": "   ", "vendorProject": "A", "product": "B"}]}))
    assert cli.main(["--kev", str(bad_kev), "-i", str(FIX / "inventory.csv")]) == 3
    assert "lacks cveID" in capsys.readouterr().err


def test_sarif_output_is_valid_and_deterministic(capsys):
    code1, cap1 = run(capsys, "--format", "sarif", "--as-of", "2099-02-01")
    code2, cap2 = run(capsys, "--format", "sarif", "--as-of", "2099-02-01")
    assert code1 == 1 and code2 == 1 and cap1.out == cap2.out
    sarif = json.loads(cap1.out)
    assert sarif["version"] == "2.1.0"
    run_obj = sarif["runs"][0]
    assert run_obj["tool"]["driver"]["name"] == "kev-exposure-check"
    assert run_obj["tool"]["driver"]["version"] == "1.0.0"
    assert run_obj["properties"]["asOf"] == "2099-02-01"
    assert len(run_obj["results"]) > 0
    assert all("/" not in r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in run_obj["results"])
    levels = {r["properties"]["confidence"]: r["level"] for r in run_obj["results"]}
    assert levels["EXACT"] == "error"
    assert all(r["level"] in ("error", "warning", "note") for r in run_obj["results"])
