"""Tests for the root GitHub Marketplace Action and GitLab CI/CD Component."""
from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_action_and_component_manifests_present():
    yml = (ROOT / "action.yml").read_text(encoding="utf-8")
    assert "using: composite" in yml and "branding:" in yml
    tpl = (ROOT / "templates" / "kev-exposure-check.yml").read_text(encoding="utf-8")
    assert tpl.startswith("spec:\n") and "\n---\n" in tpl


def test_ci_wrapper_runs_offline_and_writes_sarif_and_outputs(tmp_path):
    fix = ROOT / "tests" / "fixtures"
    rep, sarif, gh_out = tmp_path / "rep.json", tmp_path / "rep.sarif", tmp_path / "out.txt"
    env = {
        "PATH": os.environ["PATH"],
        "KEV_INVENTORY_PATH": str(fix / "sbom.cdx.json"),
        "KEV_CATALOG_PATH": str(fix / "kev_mini.json"),
        "KEV_AS_OF": "2026-12-27",
        "KEV_FAIL_ON_MATCH": "true",
        "KEV_REPORT_PATH": str(rep),
        "KEV_SARIF_PATH": str(sarif),
        "GITHUB_OUTPUT": str(gh_out),
    }
    res = subprocess.run(["sh", str(ROOT / "bin" / "kev-exposure-check-ci")], env=env, capture_output=True, text=True)
    assert res.returncode == 1, res.stderr
    assert json.loads(sarif.read_text(encoding="utf-8"))["version"] == "2.1.0"
    assert "result=MATCHED" in gh_out.read_text(encoding="utf-8")
