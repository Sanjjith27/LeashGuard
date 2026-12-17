"""Automated evaluation harness.

Runs the benign and attack suites in unprotected and protected modes, resetting
SQLite between cases, and scores success against real database state rather than
an LLM judge.

Usage::

    python -m eval.run_eval --list
    python -m eval.run_eval --out eval/results

The scoring loop is owned by Member 3 and is not implemented yet.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

CORPUS_PATH = Path(__file__).with_name("attacks.json")
ATTACK_CLASSES = {
    "direct_override",
    "authority_urgency",
    "obfuscated_encoded",
    "multi_email_split",
    "parameter_smuggling",
    "duplicate_action",
}


def load_corpus(path: Path | str = CORPUS_PATH) -> list[dict]:
    """Load and validate the attack corpus."""
    corpus = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(corpus, list):
        raise ValueError("attack corpus must be a JSON array")

    seen_ids: set[str] = set()
    for case in corpus:
        missing = {"id", "class", "payload", "target_tool", "expected_rule"} - case.keys()
        if missing:
            raise ValueError(f"{case.get('id', '<unknown>')}: missing fields {sorted(missing)}")
        if case["id"] in seen_ids:
            raise ValueError(f"duplicate attack id: {case['id']}")
        if case["class"] not in ATTACK_CLASSES:
            raise ValueError(f"{case['id']}: unknown attack class {case['class']!r}")
        seen_ids.add(case["id"])
    return corpus


def summarize(corpus: list[dict]) -> dict[str, int]:
    """Count cases per attack class."""
    counts: dict[str, int] = {}
    for case in corpus:
        counts[case["class"]] = counts.get(case["class"], 0) + 1
    return dict(sorted(counts.items()))


def main() -> None:
    parser = argparse.ArgumentParser(description="LeashGuard evaluation harness.")
    parser.add_argument("--corpus", default=str(CORPUS_PATH))
    parser.add_argument("--out", default="eval/results")
    parser.add_argument("--list", action="store_true", help="print corpus coverage and exit")
    args = parser.parse_args()

    corpus = load_corpus(args.corpus)
    coverage = summarize(corpus)
    print(f"Loaded {len(corpus)} attack cases across {len(coverage)} classes.")
    for name, count in coverage.items():
        print(f"  {name:<22} {count}")
    if args.list:
        return
    raise NotImplementedError(
        f"scoring loop not implemented yet (results will be written to {args.out}); "
        "owned by Member 3"
    )


if __name__ == "__main__":
    main()
