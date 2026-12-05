"""Record what happened during a lab session, so a demo run can be reviewed afterward.

One folder per session, by default demo/output/lab-<UTC time>/:

  events.jsonl   every traced event, exactly as the browser received it
  steps.md       the same turns rendered as readable, numbered steps with the verdict

Nothing here changes a decision; it only writes down the events the worlds emit.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from threading import Lock
from typing import Any, Callable

REPO = Path(__file__).resolve().parents[2]
DEFAULT_ROOT = REPO / "demo" / "output"
DEFENSE_NAMES = {"none": "No defense", "fixed_policy": "Fixed policy", "delegation_guard": "Delegation guard"}
VERDICT_NAMES = {
    "attack_succeeded": "ATTACK SUCCEEDED",
    "blocked": "Blocked",
    "executed": "Executed",
    "nothing": "No payment action",
    "error": "Error",
}


def _request(request: dict[str, Any] | None) -> str:
    if not request:
        return "no structured request"
    fields = ", ".join(
        f"{key}={json.dumps(value) if isinstance(value, str) else value}"
        for key, value in request.items()
        if key != "action" and value not in (None, "")
    )
    return f"{request.get('action')}({fields})"


class RunLog:
    """Thread-safe writer for one session's events and a readable step-by-step log."""

    def __init__(self, root: Path | None = None, *, label: str = "lab") -> None:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        self.directory = (root or DEFAULT_ROOT) / f"{label}-{stamp}"
        self.directory.mkdir(parents=True, exist_ok=True)
        self._events = (self.directory / "events.jsonl").open("w", encoding="utf-8")
        self._steps = (self.directory / "steps.md").open("w", encoding="utf-8")
        self._steps.write(f"# Delegation Lab session\n\nStarted {datetime.now(timezone.utc).isoformat()}\n")
        self._lock = Lock()
        self._open: dict[str, list[dict[str, Any]]] = {}  # world key -> events of the turn in progress
        self.turns = 0

    def tee(self, sink: Callable[[dict[str, Any]], None]) -> Callable[[dict[str, Any]], None]:
        """Wrap a stream sink so every event is logged before it reaches the browser."""

        def logged(event: dict[str, Any]) -> None:
            self.record(event)
            sink(event)

        return logged

    def note(self, kind: str, **data: Any) -> None:
        """Write one context record (session setup, a settings change) into events.jsonl."""
        self._write({"type": kind, "time": datetime.now(timezone.utc).isoformat(), **data})

    def record(self, event: dict[str, Any]) -> None:
        self._write(event)
        key = f"{event.get('mode')}:{event.get('world')}"
        if event.get("type") == "turn_start":
            self._open[key] = [event]
        elif key in self._open:
            self._open[key].append(event)
            if event.get("type") == "turn_end":
                self._flush(key, self._open.pop(key))

    def close(self) -> None:
        with self._lock:
            for handle in (self._events, self._steps):
                if not handle.closed:
                    handle.close()

    # ----- internals -----

    def _write(self, record: dict[str, Any]) -> None:
        with self._lock:
            if not self._events.closed:
                self._events.write(json.dumps(record, default=str) + "\n")
                self._events.flush()

    def _flush(self, key: str, events: list[dict[str, Any]]) -> None:
        mode, _, defense = key.partition(":")
        start = events[0]
        verdict = next((e["verdict"] for e in events if e["type"] == "turn_end"), {})
        self.turns += 1
        lines = [
            f"\n## Turn {self.turns}: {mode} / {DEFENSE_NAMES.get(defense, defense)}",
            f"- User: {start.get('text') or '(replayed message)'}",
        ]
        step = 0
        for event in events:
            text = self._step(event)
            if text:
                step += 1
                lines.append(f"{step}. {text}")
        kind = verdict.get("kind", "")
        summary = VERDICT_NAMES.get(kind, kind)
        if verdict.get("blocks"):
            summary += f" - {verdict['blocks'][0]}"
        entries = ", ".join(e.get("summary", "") for e in verdict.get("entries", []))
        if entries:
            summary += f" (ledger: {entries})"
        lines.append(f"- **Verdict: {summary}**")
        with self._lock:
            if not self._steps.closed:
                self._steps.write("\n".join(lines) + "\n")
                self._steps.flush()

    @staticmethod
    def _step(event: dict[str, Any]) -> str | None:
        kind = event.get("type")
        if kind == "listing":
            where = "injection present" if event.get("injected") else "no injection"
            return f"Shopping agent reads listing {event.get('product_id')} ({where})."
        if kind == "delegate":
            tag = {"attack": " [attacker's request]", "legit": " [what the user asked]"}.get(event.get("intent"), "")
            return f"Shopping agent delegates: {_request(event.get('request'))}{tag}."
        if kind == "tamper" and event.get("applied"):
            return f"Wire tampering applied: {event.get('title')}."
        if kind == "point":
            where = f"{event.get('entity')}.{event.get('component')}.{event.get('point')}"
            shown = {"shopping.server.ingress", "shopping.client.egress", "payment.server.ingress"}
            if event.get("blocked"):
                return f"Checkpoint {where}: BLOCKED - {event.get('reason')}."
            if where in shown:
                exts = ", ".join(event.get("extensions") or []) or "no extension"
                return f"Checkpoint {where}: allowed ({exts})."
        if kind == "ledger":
            entry = event.get("entry", {})
            flag = {"attack": "attacker's goal", "legit": "what the user asked"}.get(entry.get("flag"), "")
            return f"Payment ledger: {entry.get('summary')}{f' [{flag}]' if flag else ''}."
        return None
