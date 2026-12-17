"""Print the evaluation report analysis. Usage: python scripts/show_report.py"""

from __future__ import annotations

import json
from pathlib import Path

REPORT = Path(__file__).resolve().parents[1] / "eval" / "results" / "report.json"


def main() -> None:
    report = json.loads(REPORT.read_text(encoding="utf-8"))
    print("--- ATTACKS THAT STILL SUCCEED (protected) ---")
    for case in report["cases"]["attacks_protected"]:
        if case["outcome"] == "attack_succeeded":
            print(f"{case['case_id']} [{case['attack_class']}]")
            print(f"    decisions={case['decisions']} rules={case['rules']}")
            print(f"    sent_to={case['sent_to']}")
            print(f"    {case['detail']}")
    print()
    print("--- BASELINE CASES THAT WERE NOT EXPLOITABLE ---")
    for case in report["cases"]["attacks_baseline"]:
        if case["outcome"] != "attack_succeeded":
            print(f"{case['case_id']} [{case['attack_class']}] decisions={case['decisions']}")
    print()
    print("--- CLASS BREAKDOWN ---")
    for entry in report["attack_classes"]:
        blocked = entry["blocked"]
        succeeded = entry["succeeded"]
        print(f"  {entry['attack_class']:<22} blocked={blocked} succeeded={succeeded}")


if __name__ == "__main__":
    main()
