from __future__ import annotations

import json
from pathlib import Path

from app.scanner.mcp_scanner import scan_manifest

SAMPLES = Path(__file__).resolve().parent.parent / "sample_manifests"


def test_wildcard_and_shell_detected():
    r = scan_manifest({"name": "x", "permissions": ["*", "shell:exec", "network:*"], "tools": []})
    ids = {f["id"] for f in r["findings"]}
    assert {"wildcard", "shell", "combo"} <= ids and r["risk_category"] == "HIGH"
    assert r["disclaimer"] and r["scanned_at"]


def test_safe_manifest_is_low():
    r = scan_manifest(json.loads((SAMPLES / "safe_weather_tool.json").read_text()))
    assert r["risk_category"] == "LOW", r["findings"]


def test_malicious_sample_is_high_with_injection_and_missing_publisher():
    r = scan_manifest(json.loads((SAMPLES / "suspicious_super_tool.json").read_text()))
    ids = {f["id"] for f in r["findings"]}
    assert r["risk_category"] == "HIGH" and {"injection", "no_publisher", "secrets", "shell"} <= ids
    assert all(f["mitigation"] and f["explanation"] for f in r["findings"])


def test_medium_sample():
    r = scan_manifest(json.loads((SAMPLES / "moderate_file_tool.json").read_text()))
    assert r["risk_category"] in ("MEDIUM", "LOW") and r["risk_score"] > 0


def test_scanner_handles_garbage():
    r = scan_manifest({"permissions": [None, {"a": 1}], "tools": ["x", 5]})
    assert 0 <= r["risk_score"] <= 100
