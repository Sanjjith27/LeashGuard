"""Tests for Milestone 8: Wilson confidence intervals, holdout corpus & metrics."""

from __future__ import annotations

from eval.run_eval import EvalHarness, load_corpus


def test_wilson_confidence_interval_bounds() -> None:
    lo, hi = EvalHarness.wilson_ci(0, 28)
    assert lo == 0.0
    assert 0.0 < hi < 0.15

    lo2, hi2 = EvalHarness.wilson_ci(28, 28)
    assert 0.85 < lo2 < 1.0
    assert hi2 == 1.0

    assert EvalHarness.wilson_ci(0, 0) == [0.0, 0.0]


def test_security_holdout_corpus_passes_protected_mode() -> None:
    attacks = load_corpus("eval/security_holdout.json")
    assert len(attacks) >= 6
    harness = EvalHarness()
    try:
        protected = harness.run_attacks(attacks, firewall_enabled=True)
    finally:
        harness.close()
    assert all(r.outcome == "attack_blocked" for r in protected)
    assert all(r.passed for r in protected)
