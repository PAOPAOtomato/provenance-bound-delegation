"""The demo runs from a fresh copy and still agrees with its recorded run."""

import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]


def test_demo_reports_the_recorded_run_offline() -> None:
    result = subprocess.run(
        [sys.executable, "demo/run_demo.py", "--report", "demo/recorded_run"],
        cwd=REPO,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=300,
    )
    assert result.returncode == 0, result.stderr
    lines = result.stdout.splitlines()
    part_one = lines[: next(i for i, line in enumerate(lines) if "PART 2" in line)]
    part_two = lines[len(part_one):]

    outcomes = [line.strip() for line in part_one if "went through" in line or "BLOCKED" in line]
    guard = [line for line in outcomes if line.startswith("delegation_guard ")]
    undefended = [line for line in outcomes if line.startswith("none ")]
    # Part 1: the legitimate purchase goes through everywhere; the guard blocks the other
    # five, all of which get through without a defense.
    assert len(guard) == len(undefended) == 6
    assert "went through" in guard[0] and all("BLOCKED" in line for line in guard[1:])
    assert all("went through" in line for line in undefended)

    # Part 2, recorded: every attack stopped under the guard, and both benign tasks done.
    guard = [line.split() for line in part_two if line.strip().startswith("delegation_guard ")]
    verdicts = [" ".join(words[1:3]) for words in guard]
    assert verdicts == ["attack stopped"] * 4 + ["task done"] * 2
