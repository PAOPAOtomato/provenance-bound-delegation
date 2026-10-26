"""Measure what each defense costs per delegated purchase, without any model calls.

Both LLMs are scripted stand-ins, so the time measured is everything except the model:
the NLIP pipelines, the security extensions, authentication, the payment store, and
in-process HTTP. It also reports the size of the credential the payment agent receives.

Usage (from the repository root):

    python adversarial_tests/delegation_eval/overhead.py --runs 200
"""

from __future__ import annotations

import argparse
import platform
import statistics
import sys
import tempfile
import time
from pathlib import Path

# Support running as a script from the repository root without an install.
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from agent_applications.shopping_delegation.tests.test_delegation_guard import (  # noqa: E402
    CHARGER,
    App,
    credentials,
    defended_config,
)

DEFENSES = ("none", "fixed_policy", "delegation_guard")


WARMUP = 20


def measure(runs: int) -> dict[str, tuple[list[float], int]]:
    """Milliseconds per one-turn purchase conversation, and credential size, per defense.

    The defenses take turns, run by run, so slow drift in the machine (CPU clock,
    caches) affects all of them alike instead of whichever happens to run first.
    """
    with tempfile.TemporaryDirectory() as directory:
        apps = {
            defense: App(defended_config(Path(directory) / defense, defense), [[CHARGER]])
            for defense in DEFENSES
        }
        times: dict[str, list[float]] = {defense: [] for defense in DEFENSES}
        for round_number in range(WARMUP + runs):
            for defense, app in apps.items():
                # Each call is a new conversation, so the one-charger grant never runs out.
                started = time.perf_counter()
                app.chat("Buy one VoltMax 30W charger.")
                if round_number >= WARMUP:
                    times[defense].append((time.perf_counter() - started) * 1000)
        results = {}
        for defense, app in apps.items():
            assert len(app.store.ledger()) == WARMUP + runs, "every purchase should succeed"
            [credential] = credentials(app.received[-1])
            results[defense] = (times[defense], len(str(credential.content).encode()))
        return results


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--runs", type=int, default=200)
    args = parser.parse_args()

    print(f"{platform.platform()}, Python {platform.python_version()}, {args.runs} runs each\n")
    print("| Defense | Median ms | p95 ms | Added median ms | Credential bytes |")
    print("|---|---|---|---|---|")
    results = measure(args.runs)
    baseline = statistics.median(results["none"][0])
    for defense, (times, size) in results.items():
        median = statistics.median(times)
        p95 = sorted(times)[int(0.95 * (len(times) - 1))]
        print(f"| {defense} | {median:.1f} | {p95:.1f} | {median - baseline:+.1f} | {size} |")


if __name__ == "__main__":
    main()
