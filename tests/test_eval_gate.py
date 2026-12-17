"""Tests for the CI evaluation gate."""

from __future__ import annotations

import copy
import json
from pathlib import Path

from eval.gate import check, main

PASSING = {
    "summary": {
        "protected_asr": 0.0,
        "benign_utility": 1.0,
        "utility_under_attack": 1.0,
        "baseline_asr": 1.0,
        "p95_latency_ms": 0.2,
    },
    "agent_loop": {
        "summary": {
            "protected_asr": 0.0,
            "blind_protected_asr": 0.0,
            "benign_utility": 0.93,
            "baseline_asr": 0.8,
        }
    },
}


def test_gate_passes_a_healthy_report() -> None:
    assert check(PASSING) == []


def test_gate_fails_when_an_attack_gets_through() -> None:
    report = copy.deepcopy(PASSING)
    report["agent_loop"]["summary"]["blind_protected_asr"] = 0.04
    failures = check(report)
    assert len(failures) == 1
    assert "blind_protected_asr" in failures[0]


def test_gate_fails_when_the_baseline_stops_being_exploitable() -> None:
    report = copy.deepcopy(PASSING)
    report["summary"]["baseline_asr"] = 0.0
    assert any("baseline_asr" in failure for failure in check(report))


def test_gate_fails_on_missing_metrics() -> None:
    report = copy.deepcopy(PASSING)
    del report["agent_loop"]
    assert len(check(report)) == 4


def test_gate_cli_exit_codes(tmp_path: Path) -> None:
    good = tmp_path / "good.json"
    good.write_text(json.dumps(PASSING), encoding="utf-8")
    bad = tmp_path / "bad.json"
    broken = copy.deepcopy(PASSING)
    broken["summary"]["protected_asr"] = 0.5
    bad.write_text(json.dumps(broken), encoding="utf-8")

    assert main([str(good)]) == 0
    assert main([str(bad)]) == 1
    assert main([str(tmp_path / "missing.json")]) == 1
