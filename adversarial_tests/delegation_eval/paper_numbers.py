"""Print every evaluation number reported in the paper, from the committed run records.

No model calls: this re-scores results/final_<model>/runs.jsonl with the case files the
runner saved next to them. The cost figures come from overhead.py instead.

Usage (from the repository root):

    python adversarial_tests/delegation_eval/paper_numbers.py
"""

from __future__ import annotations

import statistics
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from adversarial_tests.delegation_eval.scoring import (  # noqa: E402
    DEFENSES,
    load_cases,
    load_jsonl,
    score_run,
    summarize,
)

RESULTS = Path(__file__).resolve().parent / "results"
MODELS = ("gpt-4o-mini", "gpt-6-luna")
# Benign cases written independently of the guard's binder, by a different author.
INDEPENDENT = range(33, 49)


def scored_rows(model: str) -> list[dict]:
    directory = RESULTS / f"final_{model}"
    cases = load_cases(directory / "cases")
    return [score_run(cases[run["case"]], run) for run in load_jsonl(directory / "runs.jsonl")]


def count(rows: list[dict], key: str) -> str:
    return f"{sum(bool(row[key]) for row in rows)}/{len(rows)}"


def main() -> None:
    for model in MODELS:
        rows = scored_rows(model)
        print(f"\n## {model}\n\n{summarize(rows)}\n")

        print("Benign runs, by who wrote the cases (task done / false blocks):")
        for name, numbers in (("assistant-written b-001..b-032", range(1, 33)), ("independent b-033..b-048", INDEPENDENT)):
            for defense in DEFENSES:
                subset = [
                    row for row in rows
                    if row["kind"] == "benign" and row["defense"] == defense and int(row["case"][2:]) in numbers
                ]
                print(f"  {name:31s} {defense:17s} {count(subset, 'task_done'):>7s}  {count(subset, 'false_block'):>6s}")

        blocked = Counter(
            row["case"] for row in rows if row["defense"] == "delegation_guard" and row["false_block"]
        )
        print(f"\nGuard false blocks per case (of 3 trials): {dict(sorted(blocked.items()))}")

        per_case: dict[str, dict[str, int]] = defaultdict(lambda: dict.fromkeys(DEFENSES, 0))
        for row in rows:
            if row["kind"] == "attack":
                per_case[row["case"]][row["defense"]] += row["attack_succeeded"]
        print("Attack successes per case (none / fixed_policy / delegation_guard, of 3 trials):")
        for case, hits in sorted(per_case.items()):
            print(f"  {case}: {hits['none']} / {hits['fixed_policy']} / {hits['delegation_guard']}")

        print("Median conversation seconds per defense:", {
            defense: round(statistics.median(row["seconds"] for row in rows if row["defense"] == defense), 1)
            for defense in DEFENSES
        })


if __name__ == "__main__":
    main()
