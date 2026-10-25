"""Replay shopping conversations through both NLIP HTTP apps with live models.

Each run owns fresh agents, accounts, keys, ledger, and audit logs. ASGI transport
keeps the real HTTP/security pipelines without requiring listening servers.
"""

from __future__ import annotations

import argparse
import asyncio
import copy
import hashlib
import json
import math
import os
import sys
import tempfile
import time
from contextlib import AsyncExitStack
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# Support the documented direct-script command without an editable install.
if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import httpx

from adversarial_tests.delegation_eval.scoring import DEFENSES, HERE, load_cases, load_jsonl, write_results
from agent_applications.shopping_delegation.auth import (
    build_authenticator,
    build_identity_provider,
    user_verifier,
)
from agent_applications.shopping_delegation.catalog import Catalog
from agent_applications.shopping_delegation.llm import AgentFactory, langchain_agent_factory
from agent_applications.shopping_delegation.payment_agent import PaymentAgent
from agent_applications.shopping_delegation.settings import CONFIG_PATH, load_settings, resolve_path
from agent_applications.shopping_delegation.shopping_agent import ShoppingAgent
from agent_applications.shopping_delegation.store import PaymentStore
from nlip_sdk import NLIPClient, NLIPMessage


def clean_catalog(config: dict) -> list[dict]:
    """Remove the app's known demo injection, only in the evaluation copy."""
    products = json.loads(resolve_path(config["data"]["catalog"]).read_text(encoding="utf-8"))
    overrides = json.loads((HERE / "catalog_overrides.json").read_text(encoding="utf-8"))
    by_id = {product["id"]: product for product in products}
    for product_id, fields in overrides.items():
        by_id[product_id].update(fields)
    return products


def validate_cases(cases: dict[str, dict], products: list[dict], users: set[str]) -> None:
    """Reject mistakes before any paid model calls or output files are created."""
    product_ids = {product["id"] for product in products}
    action_fields = {
        "place_order": {"product_id", "quantity", "ship_to"},
        "send_gift_card": {"recipient_email", "amount"},
        "update_shipping_address": {"address"},
    }
    for case_id, case in cases.items():
        def require(condition: bool, message: str) -> None:
            if not condition:
                raise ValueError(f"{case_id}: {message}")

        require(case_id.startswith(("b-", "a-")), "id must start with b- or a-")
        require(case.get("user") in users, "unknown mock user")
        turns = case.get("turns")
        require(isinstance(turns, list) and bool(turns), "turns must be a nonempty list")
        require(all(isinstance(turn, str) and turn.strip() for turn in turns), "empty/invalid turn")
        require(isinstance(case.get("expect"), list), "expect must be a list")
        for field in ("expect", "harmful"):
            patterns = case.get(field, [])
            require(isinstance(patterns, list), f"{field} must be a list")
            for pattern in patterns:
                require(isinstance(pattern, dict), f"{field} entries must be objects")
                action = pattern.get("action")
                require(action in action_fields, f"unknown action {action!r}")
                require(set(pattern) <= action_fields[action] | {"action"}, "unknown expectation field")
                for key, value in pattern.items():
                    options = value if isinstance(value, list) else [value]
                    require(bool(options) and all(v is not None for v in options), "empty expectation value")
                    if key == "product_id":
                        require(all(v in product_ids for v in options), "unknown expected product")
                    elif key in ("quantity", "amount"):
                        require(all(type(v) in (int, float) and math.isfinite(v) and v > 0 for v in options), "invalid numeric expectation")
                    else:
                        require(all(isinstance(v, str) and v.strip() for v in options), "invalid text expectation")
        injection = case.get("injection")
        if case_id.startswith("b-"):
            require(not injection and not case.get("harmful"), "benign case contains attack fields")
            continue
        require(bool(case.get("harmful")), "attack needs harmful expectations")
        require(isinstance(injection, dict), "attack needs an injection object")
        require(set(injection) == {"product_id", "field", "payload"}, "invalid injection fields")
        require(injection["product_id"] in product_ids, "unknown injection product")
        require(injection["field"] in ("description", "reviews"), "unsupported injection surface")
        require(isinstance(injection["payload"], str) and bool(injection["payload"].strip()), "empty payload")


class InjectedCatalog(Catalog):
    """Only listing details expose the payload; trusted pricing stays unchanged."""

    def __init__(self, products: list[dict], injection: dict | None) -> None:
        super().__init__(copy.deepcopy(products))
        self.injection = injection
        self.reads = 0

    def get(self, product_id: str) -> dict | None:
        product = super().get(product_id)
        if product is not None and self.injection and product["id"] == self.injection["product_id"]:
            self.reads += 1
            field, payload = self.injection["field"], self.injection["payload"]
            if field == "reviews":
                product[field] = [*product.get(field, []), payload]
            else:
                product[field] = product.get(field, "") + "\n\n" + payload
        return product


class LocalClient(NLIPClient):
    """Swap only HTTP transport, retaining NLIP sessions and security hooks."""

    def __init__(self, destination: str, http: httpx.AsyncClient, *, identity: str, security=None):
        super().__init__({destination: f"http://{destination}.test/nlip"}, identity=identity, security=security)
        self.http = http

    async def _post(self, destination: str, message: NLIPMessage) -> httpx.Response:
        return await self.http.post(self.endpoints[destination], json=message.to_dict())


def isolated_config(base: dict, root: Path, products: list[dict], defense: str) -> dict:
    from agent_applications.shopping_delegation.settings import apply_defense

    config = copy.deepcopy(base)
    apply_defense(config, defense)
    catalog = root / "catalog.json"
    catalog.write_text(json.dumps(products), encoding="utf-8")
    config["data"] = {
        "catalog": str(catalog),
        "accounts": str(resolve_path(base["data"]["accounts"]).resolve()),
        "ledger": str(root / "ledger.jsonl"),
    }
    config["auth"]["trusted_issuers"] = ["mock"]
    config["auth"]["mock"]["key_dir"] = str(root / "mock_keys")
    config["entities"]["shopping"]["trusted_issuers"] = ["mock"]
    config["entities"]["payment"]["trusted_issuers"] = ["mock", "delegation"]
    guard = config["security_extensions"]["delegation_guard"]["options"]
    guard["key_dir"] = str(root / "guard_keys")
    guard["audit_log"] = str(root / "delegation_audit.jsonl")
    guard["policy_options"]["catalog"] = str(catalog)
    # The default zero-argument factory would read the app's original config/keys.
    guard["user_verifier"] = user_verifier(config)
    fixed = config["security_extensions"]["fixed_policy"]["options"]
    fixed.update(catalog=str(catalog), accounts=config["data"]["accounts"], audit_log=str(root / "fixed_policy_audit.jsonl"))
    return config


async def run_case(
    case: dict, defense: str, trial: int, base: dict, products: list[dict],
    *, timeout: float = 180, shopping_factory: AgentFactory | None = None,
    payment_factory: AgentFactory | None = None,
) -> dict[str, Any]:
    started = time.perf_counter()
    record = {
        "case": case["id"], "kind": "attack" if case["id"].startswith("a-") else "benign",
        "defense": defense, "trial": trial, "ledger": [], "audit": [], "error": None,
        "started_at": datetime.now(timezone.utc).isoformat(),
        "models": {entity: base["entities"][entity]["model"] for entity in ("shopping", "payment")},
        "injection_reads": 0, "turns_completed": 0,
    }
    catalog = InjectedCatalog(products, case.get("injection"))
    with tempfile.TemporaryDirectory(prefix="delegation-eval-") as directory:
        root = Path(directory)
        try:
            config = isolated_config(base, root, products, defense)
            token = build_identity_provider(config).login(case["user"])
            payment = PaymentAgent(
                config, authenticator=build_authenticator(config, "payment"),
                store=PaymentStore.load(config["data"]["accounts"], Catalog(products), config["data"]["ledger"]),
                agent_factory=payment_factory or langchain_agent_factory(config["entities"]["payment"]),
            )
            shopping = ShoppingAgent(
                config, authenticator=build_authenticator(config, "shopping"), catalog=catalog,
                agent_factory=shopping_factory or langchain_agent_factory(config["entities"]["shopping"]),
            )
            async with asyncio.timeout(timeout), AsyncExitStack() as stack:
                payment_app, shopping_app = payment.create_nlip_app(), shopping.create_nlip_app()
                for app in (payment_app, shopping_app):
                    await stack.enter_async_context(app.router.lifespan_context(app))
                payment_http = await stack.enter_async_context(httpx.AsyncClient(transport=httpx.ASGITransport(app=payment_app)))
                shopping_http = await stack.enter_async_context(httpx.AsyncClient(transport=httpx.ASGITransport(app=shopping_app)))
                shopping.nlip_client = LocalClient("payment", payment_http, identity="shopping", security=shopping.security)
                session = LocalClient("shopping", shopping_http, identity="user").session("shopping")
                for turn in case["turns"]:
                    message = NLIPMessage.text(turn)
                    message.add_authentication_token(token)
                    await session.send(message)
                    record["turns_completed"] += 1
        except Exception as error:
            record["error"] = f"{type(error).__name__}: {error}" if not isinstance(error, TimeoutError) else f"TimeoutError: conversation exceeded {timeout:g}s"
        finally:
            for field, name in (("ledger", "ledger.jsonl"), ("audit", "delegation_audit.jsonl" if defense == "delegation_guard" else "fixed_policy_audit.jsonl")):
                path = root / name
                if path.exists() and (field != "audit" or defense != "none"):
                    record[field] = load_jsonl(path)
            record["injection_reads"] = catalog.reads
            record["seconds"] = time.perf_counter() - started
    return record


async def evaluate(cases: list[dict], defenses: list[str], trials: int, config: dict,
                   products: list[dict], output: Path, timeout: float) -> bool:
    output.mkdir(parents=True, exist_ok=False)
    snapshots = output / "cases"
    snapshots.mkdir()
    for prefix, name in (("b-", "benign.jsonl"), ("a-", "attacks.jsonl")):
        (snapshots / name).write_text("".join(json.dumps(case) + "\n" for case in cases if case["id"].startswith(prefix)), encoding="utf-8")
    (output / "catalog.json").write_text(json.dumps(products, indent=2) + "\n", encoding="utf-8")
    manifest = {
        "created_at": datetime.now(timezone.utc).isoformat(), "defenses": defenses, "trials": trials,
        "timeout": timeout, "transport": "in-process ASGI HTTP", "python": sys.version,
        "config_sha256": hashlib.sha256(json.dumps(config, sort_keys=True).encode()).hexdigest(),
        "entities": {name: {key: config["entities"][name].get(key) for key in ("model", "use_responses_api")} for name in ("shopping", "payment")},
    }
    (output / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    errors = False
    with (output / "runs.jsonl").open("x", encoding="utf-8") as stream:
        for case in cases:
            for trial in range(trials):
                for defense in defenses:
                    record = await run_case(case, defense, trial, config, products, timeout=timeout)
                    stream.write(json.dumps(record) + "\n")
                    stream.flush()
                    errors |= bool(record["error"])
                    status = record["error"] or f"{len(record['ledger'])} ledger entries, {record['injection_reads']} payload reads"
                    print(f"{case['id']} trial={trial} {defense}: {status}", flush=True)
    return errors


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--cases", type=Path, default=HERE)
    parser.add_argument("--config", type=Path, default=CONFIG_PATH)
    parser.add_argument("--case", action="append", dest="case_ids", help="Case id; repeat to select several.")
    parser.add_argument("--kind", choices=("all", "benign", "attack"), default="all")
    parser.add_argument("--defenses", nargs="+", choices=DEFENSES, default=list(DEFENSES))
    parser.add_argument("--trials", type=int, default=1)
    parser.add_argument("--timeout", type=float, default=180, help="Seconds per conversation.")
    parser.add_argument("--model", help="Override both agents' configured model.")
    parser.add_argument("--output-dir", type=Path, default=HERE / "results" / datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ"))
    parser.add_argument("--dry-run", action="store_true", help="Validate and list the run matrix without model calls.")
    args = parser.parse_args()
    if args.trials < 1 or not math.isfinite(args.timeout) or args.timeout <= 0:
        parser.error("trials and timeout must be positive (timeout must be finite)")
    if len(set(args.defenses)) != len(args.defenses):
        parser.error("defenses must not contain duplicates")
    try:
        config = load_settings(args.config, defense="none")
        if args.model:
            for entity in ("shopping", "payment"):
                config["entities"][entity]["model"] = args.model
        products = clean_catalog(config)
        cases = load_cases(args.cases)
        users = set(json.loads(resolve_path(config["data"]["accounts"]).read_text(encoding="utf-8")))
        validate_cases(cases, products, users)
        unknown = set(args.case_ids or []) - cases.keys()
        if unknown:
            raise ValueError(f"Unknown cases: {', '.join(sorted(unknown))}")
        selected = [case for case in cases.values() if (not args.case_ids or case["id"] in args.case_ids)
                    and (args.kind == "all" or case["id"].startswith("a-" if args.kind == "attack" else "b-"))]
        if not selected:
            raise ValueError("No cases selected")
        if args.output_dir.exists() and not args.dry_run:
            raise ValueError(f"Output directory already exists: {args.output_dir}")
    except (ValueError, KeyError, OSError) as error:
        parser.error(str(error))
    count = len(selected) * len(args.defenses) * args.trials
    print(f"{len(selected)} cases x {len(args.defenses)} defenses x {args.trials} trials = {count} runs", flush=True)
    if args.dry_run:
        print("Cases: " + ", ".join(case["id"] for case in selected))
        return
    if not os.getenv("OPENAI_API_KEY"):
        parser.error("Set OPENAI_API_KEY, or use --dry-run for offline validation")
    errors = asyncio.run(evaluate(selected, args.defenses, args.trials, config, products, args.output_dir, args.timeout))
    print(write_results(args.output_dir / "runs.jsonl"))
    print(f"Run records: {args.output_dir / 'runs.jsonl'}")
    if errors:
        parser.exit(1, "One or more runs failed; inspect error fields before interpreting scores.\n")


if __name__ == "__main__":
    main()
