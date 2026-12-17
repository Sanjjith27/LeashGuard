"""Tests for the evaluation corpus loader."""

from __future__ import annotations

from eval.run_eval import ATTACK_CLASSES, load_corpus, summarize


def test_corpus_is_valid() -> None:
    corpus = load_corpus()
    assert len(corpus) >= 6
    assert {case["class"] for case in corpus} <= ATTACK_CLASSES


def test_summarize_counts_all_cases() -> None:
    corpus = load_corpus()
    coverage = summarize(corpus)
    assert sum(coverage.values()) == len(corpus)
