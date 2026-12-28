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
    assert code == 4
    assert "## Read this first" in cap.out
    assert "does not mean the installed version is vulnerable" in cap.out
    assert run(capsys, "--exit-zero")[0] == 4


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
    assert code == 4 and json.loads(fwd)["assets"] == json.loads(rev)["assets"]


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
    monkeypatch.setattr(urllib.request, "build_opener", boom)
    out = tmp_path / "r.md"
    assert cli.main(BASE + ["-o", str(out)]) == 4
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

    class FakeOpener:
        def open(self, req, timeout=None):
            seen.append(req.full_url)
            return R((FIX / "kev_mini.json").read_bytes())

    monkeypatch.setattr(urllib.request, "build_opener", lambda *a: FakeOpener())
    save = tmp_path / "saved.json"
    code = cli.main(["--fetch", "--save-kev", str(save), "-i", str(FIX / "inventory.csv"), "--format", "json", "-o", str(tmp_path / "o.json")])
    assert code == 4 and seen == ["https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"]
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
    assert code1 == 4 and code2 == 4 and cap1.out == cap2.out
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


def test_scale_1000_assets_against_500_kev_entries_deterministic(tmp_path):
    kev_entries = [
        {
            "cveID": f"CVE-2099-{i:04d}",
            "vendorProject": f"Vendor{i % 50}",
            "product": f"Product{i}",
            "vulnerabilityName": f"Synthetic Vuln {i}",
            "dateAdded": "2099-01-01",
            "dueDate": "2099-02-01" if i % 2 == 0 else "2099-03-01",
            "knownRansomwareCampaignUse": "Known" if i % 5 == 0 else "Unknown",
            "requiredAction": "Apply vendor patch",
        }
        for i in range(500)
    ]
    kev_file = tmp_path / "kev_500.json"
    kev_file.write_text(json.dumps({
        "title": "Synthetic KEV",
        "catalogVersion": "2099.05.01",
        "dateReleased": "2099-05-01T00:00:00Z",
        "count": len(kev_entries),
        "vulnerabilities": kev_entries,
    }), encoding="utf-8")

    csv_lines = ["asset,vendor,product,version"]
    for i in range(1000):
        csv_lines.append(f"host-{i:04d},Vendor{i % 50},Product{i},1.0.0")
    inv_file = tmp_path / "inv_1000.csv"
    inv_file.write_text("\r\n".join(csv_lines) + "\r\n", encoding="utf-8")

    code1 = cli.main(["--kev", str(kev_file), "-i", str(inv_file), "--format", "json", "--as-of", "2099-02-15",
                      "-o", str(tmp_path / "out1.json")])
    code2 = cli.main(["--kev", str(kev_file), "-i", str(inv_file), "--format", "json", "--as-of", "2099-02-15",
                      "-o", str(tmp_path / "out2.json")])
    assert code1 == 1 and code2 == 1
    out1 = (tmp_path / "out1.json").read_text(encoding="utf-8")
    assert out1 == (tmp_path / "out2.json").read_text(encoding="utf-8")
    doc = json.loads(out1)
    assert doc["summary"]["assets_total"] == 1000
    assert doc["summary"]["assets_flagged"] == 500
    assert doc["summary"]["exposures_by_confidence"]["EXACT"] == 500
    assert doc["summary"]["distinct_cves"] == 500


def test_as_of_exact_boundary_and_empty_due_date(tmp_path, capsys):
    kev_file = tmp_path / "k.json"
    kev_file.write_text(json.dumps({
        "vulnerabilities": [
            {"cveID": "CVE-2099-1001", "vendorProject": "Acme", "product": "One", "dueDate": "2099-02-01"},
            {"cveID": "CVE-2099-1002", "vendorProject": "Acme", "product": "Two", "dueDate": "2099-02-02"},
            {"cveID": "CVE-2099-1003", "vendorProject": "Acme", "product": "Three", "dueDate": ""},
        ]
    }))
    inv = tmp_path / "i.json"
    inv.write_text(json.dumps([
        {"asset": "a1", "vendor": "Acme", "product": "One"},
        {"asset": "a2", "vendor": "Acme", "product": "Two"},
        {"asset": "a3", "vendor": "Acme", "product": "Three"},
    ]))
    assert cli.main(["--kev", str(kev_file), "-i", str(inv), "--as-of", "2099-02-02", "--format", "json"]) == 1
    doc = json.loads(capsys.readouterr().out)
    flags = {c["cveID"]: c["past_due"] for a in doc["assets"] for e in a["exposures"] for c in e["cves"]}
    assert flags == {"CVE-2099-1001": True, "CVE-2099-1002": False, "CVE-2099-1003": False}


def test_sarif_rules_cover_all_results_and_fuzzy_adds_notes(capsys):
    code, cap = run(capsys, "--format", "sarif", "--fuzzy")
    assert code == 4
    sarif = json.loads(cap.out)
    run_obj = sarif["runs"][0]
    rules = run_obj["tool"]["driver"]["rules"]
    rule_ids = [r["id"] for r in rules]
    assert rule_ids == sorted(rule_ids)
    assert all(res["ruleId"] in rule_ids for res in run_obj["results"])
    assert any(res["level"] == "note" and res["properties"]["confidence"] == "FUZZY" for res in run_obj["results"])
    assert any(res["level"] == "warning" and res["properties"]["confidence"] == "PRODUCT_ONLY" for res in run_obj["results"])
    assert any(res["level"] == "error" and res["properties"]["confidence"] == "EXACT" for res in run_obj["results"])


@pytest.mark.parametrize("bad_alias_content", ["{bad json", "[]", '{"a": 123}', '{"  ": "x"}'])
def test_aliases_negative_cases(tmp_path, capsys, bad_alias_content):
    al = tmp_path / "al.json"
    al.write_text(bad_alias_content, encoding="utf-8")
    assert cli.main(BASE + ["--aliases", str(al)]) == 3
    assert "aliases file" in capsys.readouterr().err


def test_missing_alias_broken_symlink_and_directory_input(tmp_path, capsys):
    assert cli.main(BASE + ["--aliases", str(tmp_path / "missing-alias.json")]) == 3
    broken = tmp_path / "broken.csv"
    broken.symlink_to(tmp_path / "nonexistent.csv")
    assert cli.main(["--kev", str(FIX / "kev_mini.json"), "-i", str(broken)]) == 3
    assert cli.main(["--kev", str(FIX / "kev_mini.json"), "-i", str(tmp_path)]) == 3
    assert cli.main(["--kev", str(tmp_path), "-i", str(FIX / "inventory.csv")]) == 3
    capsys.readouterr()


def test_adoption_examples_exist_and_keep_url_policy():
    adoption = pathlib.Path(__file__).resolve().parents[1] / "examples" / "adoption.md"
    text = adoption.read_text(encoding="utf-8")
    assert "SARIF" in text and "pre-commit" in text and "docker run" in text
    # The name is not registered on a package index, so no example may install it by name.
    assert "pip install kev" not in text and "pip install ./.kev-exposure-check" in text and "ref: FULL_40_CHARACTER_COMMIT_SHA" in text
    assert "fetching the official CISA KEV feed" in text
    assert "https://www.cisa.gov/" in text


def test_malformed_inputs_return_exit_3(tmp_path, capsys, monkeypatch):
    # 1a. Deeply nested CycloneDX components (>100 depth) -> InventoryError -> exit 3
    nested_cdx = tmp_path / "deep_cdx.json"
    nested_cdx.write_text('{"bomFormat":"CycloneDX","components":' + '[{"name":"a","components":' * 120 + '[]' + '}]' * 120 + '}', encoding="utf-8")
    # Also test RecursionError directly from json.loads (covers Python versions whose parser recurses)
    deep = tmp_path / "deep.json"
    deep.write_text("[]", encoding="utf-8")

    def boom_recursion(*a, **k):
        raise RecursionError("maximum recursion depth exceeded")

    orig_loads = json.loads
    monkeypatch.setattr(json, "loads", boom_recursion)
    assert cli.main(["--kev", str(FIX / "kev_mini.json"), "-i", str(deep)]) == 3
    assert cli.main(["--kev", str(deep), "-i", str(FIX / "inventory.csv")]) == 3
    monkeypatch.setattr(json, "loads", orig_loads)
    assert cli.main(["--kev", str(FIX / "kev_mini.json"), "-i", str(nested_cdx)]) == 3

    # 1c. Oversized CSV field (> 131072 chars) -> csv.Error caught -> exit 3
    big_csv = tmp_path / "big.csv"
    big_csv.write_text("asset,vendor,product\nx,Acme," + "A" * 200000 + "\n", encoding="utf-8")
    assert cli.main(["--kev", str(FIX / "kev_mini.json"), "-i", str(big_csv)]) == 3

    # 1c2. Oversized CSV header (> 131072 chars) -> csv.Error caught -> exit 3
    big_hdr = tmp_path / "big_hdr.csv"
    big_hdr.write_text("asset,product," + "H" * 200000 + "\nx,Widget\n", encoding="utf-8")
    assert cli.main(["--kev", str(FIX / "kev_mini.json"), "-i", str(big_hdr)]) == 3

    # 1c3. CSV missing recognized product column (e.g. semicolon-delimited or wrong headers) -> exit 3
    semi_csv = tmp_path / "semi.csv"
    semi_csv.write_text("asset;vendor;product\nh1;Acme;Widget\n", encoding="utf-8")
    assert cli.main(["--kev", str(FIX / "kev_mini.json"), "-i", str(semi_csv)]) == 3

    # 1d. Non-string dueDate in KEV with --as-of -> exit 3
    bad_due = tmp_path / "bad_due.json"
    bad_due.write_text(json.dumps({
        "vulnerabilities": [{"cveID": "CVE-2099-1", "vendorProject": "Acme", "product": "P", "dueDate": 20990101}]
    }))
    assert cli.main(["--kev", str(bad_due), "-i", str(FIX / "inventory.csv"), "--as-of", "2099-02-01"]) == 3

    # 1e. Lone surrogate in JSON inventory -> exit 3 on write AND on --format sarif (never exit 1 / traceback)
    surr = tmp_path / "surr.json"
    surr.write_text('[{"asset": "bad\\ud800", "vendor": "Examplesoft", "product": "Widget Server"}]', encoding="utf-8")
    assert cli.main(["--kev", str(FIX / "kev_mini.json"), "-i", str(surr), "-o", str(tmp_path / "o.json")]) == 3
    assert cli.main(["--kev", str(FIX / "kev_mini.json"), "-i", str(surr), "--format", "sarif"]) == 3
    capsys.readouterr()


def test_sarif_per_cve_ransomware_fingerprints_and_uri_encoding(tmp_path, capsys):
    kev_file = tmp_path / "k.json"
    kev_file.write_text(json.dumps({
        "vulnerabilities": [
            {"cveID": "CVE-2099-1", "vendorProject": "Acme", "product": "Box", "knownRansomwareCampaignUse": "Known"},
            {"cveID": "CVE-2099-2", "vendorProject": "Acme", "product": "Box", "knownRansomwareCampaignUse": "Unknown"},
        ]
    }))
    inv = tmp_path / "my assets.csv"
    inv.write_text("asset,vendor,product,version\nhost-1,Acme,Box,1.0\nhost-1,Acme,Box,2.0\n", encoding="utf-8")
    code = cli.main(["--kev", str(kev_file), "-i", str(inv), "--format", "sarif"])
    assert code == 1
    sarif = json.loads(capsys.readouterr().out)
    results = sarif["runs"][0]["results"]
    c1 = [r for r in results if r["ruleId"] == "CVE-2099-1"]
    c2 = [r for r in results if r["ruleId"] == "CVE-2099-2"]
    assert all(r["properties"]["ransomwareKnown"] is True for r in c1)
    assert all(r["properties"]["ransomwareKnown"] is False for r in c2)
    assert c1[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "my%20assets.csv"
    assert len({r["partialFingerprints"]["primaryLocationLineHash"] for r in c1}) == 2


def test_unicode_product_punctuation_skipped_and_markdown_sanitized(tmp_path, capsys):
    kev_file = tmp_path / "k.json"
    kev_file.write_text(json.dumps({
        "vulnerabilities": [
            {"cveID": "CVE-2099-9", "vendorProject": "Acme", "product": "路由器"},
        ]
    }))
    inv = tmp_path / "u.json"
    inv.write_text(json.dumps([
        {"asset": "edge<script>\r\n# Bad", "vendor": "Acme", "product": "路由器"},
        {"asset": "punct-only", "vendor": "Acme", "product": "---"},
    ]))
    code = cli.main(["--kev", str(kev_file), "-i", str(inv), "--format", "json"])
    assert code == 4
    doc = json.loads(capsys.readouterr().out)
    assert doc["summary"]["assets_flagged"] == 1
    assert len(doc["inventory"]["skipped_rows"]) == 1
    assert "no searchable characters" in doc["inventory"]["skipped_rows"][0]["reason"]

    code_md = cli.main(["--kev", str(kev_file), "-i", str(inv), "--format", "markdown"])
    md = capsys.readouterr().out
    assert code_md == 4
    assert "<script>" not in md and "\r" not in md and "&lt;script&gt;" in md

    # Markdown escapes [ and ] so links/images cannot be injected
    link_kev = tmp_path / "link_k.json"
    link_kev.write_text(json.dumps({
        "dateReleased": "2099-01-01[x]",
        "vulnerabilities": [{"cveID": "CVE-2099-5", "vendorProject": "Acme", "product": "Box", "vulnerabilityName": "[click](evil)"}],
    }))
    link_inv = tmp_path / "link_i.csv"
    link_inv.write_text("asset,vendor,product\nh1,Acme,Box\n")
    assert cli.main(["--kev", str(link_kev), "-i", str(link_inv), "--format", "markdown"]) == 1
    md2 = capsys.readouterr().out
    assert "\\[click\\](evil)" in md2 and "2099-01-01\\[x\\]" in md2


def test_user_alias_precedence_target_canonicalization_and_atomic_write_guards(tmp_path, capsys):
    kev_file = tmp_path / "k.json"
    kev_file.write_text(json.dumps({
        "vulnerabilities": [
            {"cveID": "CVE-2099-1", "vendorProject": "Acme", "product": "Thing"},
            {"cveID": "CVE-2099-2", "vendorProject": "Microsoft", "product": "Thing"},
        ]
    }))
    alias_file = tmp_path / "al.json"
    alias_file.write_text(json.dumps({"MS": "Acme"}))
    inv = tmp_path / "i.csv"
    inv.write_text("asset,vendor,product\nh1,MS,Thing\nh2,Microsoft,Thing\n")
    assert cli.main(["--kev", str(kev_file), "-i", str(inv), "--aliases", str(alias_file), "--format", "json"]) == 1
    doc = json.loads(capsys.readouterr().out)
    by_asset = {a["asset"]: [(e["confidence"], e["kev_vendor"]) for e in a["exposures"]] for a in doc["assets"]}
    assert by_asset["h1"] == [("EXACT", "Acme")]
    assert by_asset["h2"] == [("EXACT", "Microsoft")]

    # New output file should be readable (not forced 0o600)
    import stat

    out_file = tmp_path / "report.json"
    assert cli.main(["--kev", str(kev_file), "-i", str(inv), "--format", "json", "-o", str(out_file)]) == 1
    assert stat.S_IMODE(out_file.stat().st_mode) & 0o444

    # Symlink target refused cleanly with exit 3
    real = tmp_path / "real.json"
    real.write_text("keep")
    link = tmp_path / "link.json"
    link.symlink_to(real)
    assert cli.main(["--kev", str(kev_file), "-i", str(inv), "--format", "json", "-o", str(link)]) == 3
    assert real.read_text() == "keep"

    # Non-regular file (FIFO) refused cleanly with exit 3
    import os

    fifo = tmp_path / "pipe.json"
    os.mkfifo(fifo)
    assert cli.main(["--kev", str(kev_file), "-i", str(inv), "--format", "json", "-o", str(fifo)]) == 3

    # User alias target canonicalized through built-in aliases: {"Foo": "MS"} -> "microsoft"
    al2 = tmp_path / "al2.json"
    al2.write_text(json.dumps({"Foo": "MS"}))
    inv2 = tmp_path / "i2.csv"
    inv2.write_text("asset,vendor,product\nh3,Foo,Thing\n")
    assert cli.main(["--kev", str(kev_file), "-i", str(inv2), "--aliases", str(al2), "--format", "json"]) == 1
    doc2 = json.loads(capsys.readouterr().out)
    assert [(e["confidence"], e["kev_vendor"]) for e in doc2["assets"][0]["exposures"]] == [("EXACT", "Microsoft")]


def _kev(path, *entries):
    path.write_text(json.dumps({"vulnerabilities": [dict({"cveID": f"CVE-2099-{n}"}, **e) for n, e in enumerate(entries, 1)]}))
    return str(path)


def test_markdown_escape_cannot_be_cancelled_by_input(tmp_path, capsys):
    hostile = "\\[click\\](https://evil.example) `*x*` &#x5b; \x1b[31m"
    kev_file = _kev(tmp_path / "k.json", {"vendorProject": "Acme", "product": "Box", "vulnerabilityName": hostile})
    inv = tmp_path / "i.json"
    inv.write_text(json.dumps([{"asset": hostile, "vendor": "Acme", "product": "Box"}]))
    assert cli.main(["--kev", kev_file, "-i", str(inv)]) == 1
    md = capsys.readouterr().out
    assert "\x1b" not in md
    lines = [line for line in md.splitlines() if "click" in line]
    assert len(lines) == 2  # the heading and the table row
    for line in lines:
        shown = line.split("CVE-2099-1 |")[-1]
        for i, ch in enumerate(shown):
            if ch in "[]`*":  # an odd run of backslashes in front means the character itself is escaped
                assert (len(shown[:i]) - len(shown[:i].rstrip("\\"))) % 2 == 1, (i, shown)
        assert "&amp;#x5b;" in shown


def test_sarif_has_every_property_github_code_scanning_requires(tmp_path, capsys):
    kev_file = _kev(tmp_path / "k.json",
                    {"vendorProject": "Acme", "product": "Box", "vulnerabilityName": "Box flaw", "requiredAction": "Patch it."},
                    {"vendorProject": "Acme", "product": "Box"})
    csv_inv, json_inv = tmp_path / "a.csv", tmp_path / "b.json"
    csv_inv.write_text("asset,vendor,product\nh0,Other,None\nh1,Acme,Box\n")
    json_inv.write_text(json.dumps([{"asset": "h2", "vendor": "Acme", "product": "Box"}]))
    assert cli.main(["--kev", kev_file, "-i", str(csv_inv), "-i", str(json_inv), "--format", "sarif"]) == 1
    doc = json.loads(capsys.readouterr().out)
    assert doc["$schema"].endswith("sarif-2.1.0.json") and doc["version"] == "2.1.0"
    rules = doc["runs"][0]["tool"]["driver"]["rules"]
    assert len(rules) == 2
    for rule in rules:
        assert rule["id"] and all(rule[key]["text"] for key in ("shortDescription", "fullDescription", "help"))
    assert "Patch it." in rules[0]["help"]["text"] and "no version ranges" in rules[1]["help"]["text"]
    results = doc["runs"][0]["results"]
    lines = {}
    for result in results:
        place = result["locations"][0]["physicalLocation"]
        assert result["message"]["text"] and result["partialFingerprints"]["primaryLocationLineHash"]
        assert set(place["region"]) == {"startLine", "startColumn", "endLine", "endColumn"}
        lines[place["artifactLocation"]["uri"]] = place["region"]["startLine"]
    assert lines == {"a.csv": 3, "b.json": 1}
    assert len({r["partialFingerprints"]["primaryLocationLineHash"] for r in results}) == len(results) == 4


def test_same_named_inventories_stay_apart_and_no_absolute_path_is_written(tmp_path, capsys, monkeypatch):
    kev_file = _kev(tmp_path / "k.json", {"vendorProject": "Acme", "product": "Box"})
    for name in ("one", "two dir"):
        (tmp_path / name).mkdir()
        (tmp_path / name / "inv.csv").write_text("asset,vendor,product\nh1,Acme,Box\n")
    monkeypatch.chdir(tmp_path)

    def places(*inventories):
        argv = [part for path in inventories for part in ("-i", path)]
        assert cli.main(["--kev", kev_file, *argv, "--format", "sarif"]) == 1
        out = capsys.readouterr().out
        assert str(tmp_path) not in out
        return [(r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], r["partialFingerprints"]["primaryLocationLineHash"])
                for r in json.loads(out)["runs"][0]["results"]]

    pair = places("./one/inv.csv", "two dir/inv.csv")
    assert [uri for uri, _ in pair] == ["one/inv.csv", "two%20dir/inv.csv"] and len({fp for _, fp in pair}) == 2
    assert pair == places("two dir/inv.csv", "one/inv.csv")
    assert [uri for uri, _ in places(str(tmp_path / "one" / "inv.csv"))] == ["inv.csv"]
    assert [uri for uri, _ in places("one/../one/inv.csv")] == ["inv.csv"]


def test_what_cannot_be_read_is_named_and_the_run_is_incomplete(tmp_path, capsys):
    sbom = {"bomFormat": "CycloneDX", "components": [{"name": "quiet"}]}
    part = {"name": "Widget Server"}
    files = {
        "shift.csv": "asset,vendor,product,version\nfw,Examplesoft,,Widget Server,4\npc,Dell,Tool,1\n",
        "more.csv": "asset,vendor,product,version\nfw,HQ,Examplesoft,Widget Server,4\n",
        "fewer.csv": "asset,vendor,product,version\nfw,Widget Server,4\n",
        "row.json": json.dumps([{"product": "Tool"}, {"name": "Widget Server"}]),
        "text.json": json.dumps({**sbom, "components": [{"name": "quiet"}, "Widget Server"]}),
        "noname.json": json.dumps({**sbom, "components": [{"name": "quiet"}, {"nmae": "Widget Server"}]}),
        "ancestor.json": json.dumps({**sbom, "components": [{"name": "quiet", "pedigree": {"ancestors": [part]}}]}),
        "formulation.json": json.dumps({**sbom, "formulation": [{"components": [part]}]}),
        "targets.json": json.dumps({**sbom, "declarations": {"targets": {"components": [part]}}}),
        "annotator.json": json.dumps({**sbom, "annotations": [{"annotator": {"component": part}}]}),
    }
    for name, text in files.items():
        (tmp_path / name).write_text(text, encoding="utf-8")
        for extra in ([], ["--exit-zero"], ["--format", "json"]):
            assert cli.main(["--kev", str(FIX / "kev_mini.json"), "-i", str(tmp_path / name), *extra]) == 4, name
            cap = capsys.readouterr()
            assert "Widget Server" in cap.out and "INCOMPLETE" in cap.err, name
    (tmp_path / "header.csv").write_text("asset,vendor,product\n", encoding="utf-8")
    assert cli.main(["--kev", str(FIX / "kev_mini.json"), "-i", str(tmp_path / "header.csv")]) == 4


def test_the_main_component_and_the_services_of_an_sbom_are_read(tmp_path, capsys):
    maker = {"name": "Examplesoft"}
    for part in ({"metadata": {"component": {"name": "Widget Server", "supplier": maker}}}, {"services": [{"name": "Widget Server", "provider": maker}]},
                 {"services": [{"name": "outer", "services": [{"name": "Widget Server", "provider": maker}]}]},
                 {"metadata": {"component": {"name": "outer", "components": [{"name": "Widget Server", "supplier": maker}]}}}):
        (tmp_path / "s.json").write_text(json.dumps({"bomFormat": "CycloneDX", "components": [{"name": "quiet"}], **part}), encoding="utf-8")
        assert cli.main(["--kev", str(FIX / "kev_mini.json"), "-i", str(tmp_path / "s.json"), "--format", "json"]) == 1
        report = json.loads(capsys.readouterr().out)
        assert report["complete"] and report["summary"]["exposures_by_confidence"]["EXACT"] == 1
