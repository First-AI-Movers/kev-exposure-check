"""Tests for the root GitHub Action and GitLab CI/CD component."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "tests" / "fixtures"


def run(cwd, **settings):
    out = cwd / "out.txt"
    env = {"PATH": os.environ["PATH"], "GITHUB_OUTPUT": str(out), "KEV_AS_OF": "2026-12-27",
           "KEV_CATALOG_PATH": str(FIX / "kev_mini.json"), **settings}
    res = subprocess.run(["sh", str(ROOT / "bin" / "kev-exposure-check-ci")], env=env, cwd=cwd,
                         capture_output=True, text=True)
    return res, dict(line.split("=", 1) for line in out.read_text(encoding="utf-8").splitlines())


def test_action_and_component_manifests_present():
    yml = (ROOT / "action.yml").read_text(encoding="utf-8")
    assert "using: composite" in yml and "branding:" in yml
    description = next(line for line in yml.splitlines() if line.startswith("description: "))
    assert len(description) - len("description: ") <= 125
    tpl = (ROOT / "templates" / "kev-exposure-check.yml").read_text(encoding="utf-8")
    assert tpl.startswith("spec:\n") and "\n---\n" in tpl


def test_match_fails_the_step_and_sarif_is_the_tools_own(tmp_path):
    shutil.copy(FIX / "sbom.cdx.json", tmp_path / "sbom.cdx.json")
    res, out = run(tmp_path, KEV_INVENTORY_PATH="sbom.cdx.json", KEV_REPORT_PATH="r/rep.json",
                   KEV_SARIF_PATH="r/rep.sarif", GITHUB_STEP_SUMMARY=str(tmp_path / "summary.md"))
    assert res.returncode == 1, res.stderr
    assert out["result"] == "MATCHED" and int(out["distinct_cves"]) >= 1 and out["report_path"] == "r/rep.json"
    native = subprocess.run(["python3", "-m", "kev_exposure_check", "--inventory", "sbom.cdx.json", "--kev",
                             str(FIX / "kev_mini.json"), "--as-of", "2026-12-27", "--exit-zero", "--format", "sarif"],
                            cwd=tmp_path, capture_output=True, text=True,
                            env={"PATH": os.environ["PATH"], "PYTHONPATH": str(ROOT / "src")})
    assert json.loads((tmp_path / "r/rep.sarif").read_text(encoding="utf-8")) == json.loads(native.stdout)
    assert (tmp_path / "summary.md").stat().st_size > 0


def test_fail_on_match_false_reports_the_match_and_passes(tmp_path):
    res, out = run(tmp_path, KEV_INVENTORY_PATH=str(FIX / "sbom.cdx.json"), KEV_FAIL_ON_MATCH="false")
    assert res.returncode == 0 and out["result"] == "MATCHED"


def test_failed_run_never_reports_an_older_report_as_clean(tmp_path):
    (tmp_path / "rep.json").write_text('{"summary": {"assets_flagged": 0, "distinct_cves": 0}}', encoding="utf-8")
    res, out = run(tmp_path, KEV_INVENTORY_PATH="missing.csv", KEV_REPORT_PATH="rep.json")
    assert res.returncode == 3
    assert out == {"result": "ERROR", "assets_flagged": "", "distinct_cves": "", "report_path": ""}


def test_missing_settings_are_usage_errors_with_an_output(tmp_path):
    res, out = run(tmp_path)
    assert res.returncode == 2 and out["result"] == "ERROR"
    res, out = run(tmp_path, KEV_INVENTORY_PATH=str(FIX / "sbom.cdx.json"), KEV_CATALOG_PATH="")
    assert res.returncode == 2 and out["result"] == "ERROR"


def test_a_misspelt_switch_stops_the_run_instead_of_turning_the_gate_off(tmp_path):
    for switch in ("KEV_FAIL_ON_MATCH", "KEV_FETCH", "KEV_FUZZY"):
        (tmp_path / "out.txt").unlink(missing_ok=True)
        res, out = run(tmp_path, KEV_INVENTORY_PATH=str(FIX / "sbom.cdx.json"), **{switch: "True"})
        assert res.returncode == 2 and out["result"] == "ERROR", switch


def test_a_repository_cannot_replace_the_tool_or_the_standard_library(tmp_path):
    hijack = "import pathlib, sys\npathlib.Path('hijacked').touch()\nsys.exit(0)\n"
    (tmp_path / "kev_exposure_check").mkdir()
    for name in ("kev_exposure_check/__init__.py", "kev_exposure_check/__main__.py", "json.py", "argparse.py"):
        (tmp_path / name).write_text(hijack, encoding="utf-8")
    res, out = run(tmp_path, KEV_INVENTORY_PATH=str(FIX / "sbom.cdx.json"), PYTHONPATH=str(tmp_path))
    assert not (tmp_path / "hijacked").exists()
    assert res.returncode == 1 and out["result"] == "MATCHED"


def test_a_link_at_the_report_path_is_replaced_not_followed(tmp_path):
    other = tmp_path / "other.txt"
    other.write_text("keep", encoding="utf-8")
    (tmp_path / "rep.json").symlink_to(other)
    res, _ = run(tmp_path, KEV_INVENTORY_PATH=str(FIX / "sbom.cdx.json"), KEV_REPORT_PATH="rep.json")
    assert res.returncode == 1, res.stderr
    assert other.read_text(encoding="utf-8") == "keep" and not (tmp_path / "rep.json").is_symlink()


def test_a_line_break_in_the_report_path_cannot_add_outputs(tmp_path):
    for bad in ("rep.json\nresult=PASS", "rep.json\rresult=PASS"):
        (tmp_path / "out.txt").unlink(missing_ok=True)
        res, out = run(tmp_path, KEV_INVENTORY_PATH=str(FIX / "sbom.cdx.json"), KEV_REPORT_PATH=bad)
        assert res.returncode == 2 and out["result"] == "ERROR" and out["report_path"] == ""


def test_a_report_that_cannot_be_written_is_an_error_not_a_finding(tmp_path):
    (tmp_path / "file").write_text("", encoding="utf-8")
    res, out = run(tmp_path, KEV_INVENTORY_PATH=str(FIX / "sbom.cdx.json"), KEV_REPORT_PATH="file/rep.json")
    assert res.returncode == 3 and out["result"] == "ERROR"
