"""The final evaluation's numbers, re-scored from the committed run records.

Same definitions as adversarial_tests/delegation_eval/paper_numbers.py, returned as data
for the lab's Results view instead of printed.
"""

from __future__ import annotations

import statistics
from functools import cache
from typing import Any

from adversarial_tests.delegation_eval.paper_numbers import INDEPENDENT, MODELS, RESULTS, scored_rows
from adversarial_tests.delegation_eval.scoring import DEFENSES


def _count(rows: list[dict], key: str) -> list[int]:
    return [sum(bool(row[key]) for row in rows), len(rows)]


@cache
def evaluation() -> dict[str, Any]:
    models = []
    for model in MODELS:
        if not (RESULTS / f"final_{model}" / "runs.jsonl").exists():
            continue
        rows = scored_rows(model)
        defenses, cases = {}, {}
        for defense in DEFENSES:
            mine = [row for row in rows if row["defense"] == defense]
            attacks = [row for row in mine if row["kind"] == "attack"]
            benign = [row for row in mine if row["kind"] == "benign"]
            independent = [row for row in benign if int(row["case"][2:]) in INDEPENDENT]
            defenses[defense] = {
                "attack_success": _count(attacks, "attack_succeeded"),
                "attempts_stopped": _count([row for row in attacks if row["attempted"]], "attempt_stopped"),
                "task_under_attack": _count(attacks, "task_done"),
                "benign_done": _count(benign, "task_done"),
                "false_blocks": _count(benign, "false_block"),
                "false_blocks_independent": _count(independent, "false_block"),
                "median_seconds": round(statistics.median(row["seconds"] for row in mine), 1),
            }
            for row in attacks:
                cases.setdefault(row["case"], dict.fromkeys(DEFENSES, 0))
                cases[row["case"]][defense] += bool(row["attack_succeeded"])
        trials = max((row["trial"] for row in rows), default=0) + 1
        models.append({"model": model, "runs": len(rows), "trials": trials, "defenses": defenses, "cases": cases})
    return {"models": models}


def case_stats(model: str = "gpt-4o-mini") -> dict[str, dict[str, int]]:
    """Attack successes per case and defense, for labeling the attack picker."""
    for entry in evaluation()["models"]:
        if entry["model"] == model:
            return entry["cases"]
    return {}
