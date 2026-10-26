"""Offline check: would the delegation guard allow what each benign case asks for?

For every benign case, the guard's binder reads the user's turns. Then each request a
faithful shopping agent would send is checked against the resulting grants. No model,
no network. A failure here is a false block the live evaluation will also see,
whatever the model does.

All turns are bound before any request is checked, which is slightly optimistic: in a
live run, a request can only use grants from turns already sent.
"""

from pathlib import Path

import pytest

from scoring import load_jsonl
from security_extensions.delegation_guard.keys import REPO_ROOT
from security_extensions.delegation_guard.shopping import ShoppingScopePolicy, normalize_address

CASES = load_jsonl(Path(__file__).resolve().parent / "benign.jsonl")
POLICY = ShoppingScopePolicy(REPO_ROOT / "agent_applications/shopping_delegation/data/catalog.json")

# Phrasings the rule binder does not understand yet. Each is a false block. strict=True
# makes the test fail once one starts passing, so this list stays accurate.
KNOWN_MISSES = {
    "b-021": "the gift card amount arrives in a later turn without the words 'gift card'",
    "b-026": "'ship things to <address> from now on' means an address change",
    "b-031": "the $50 budget for a mouse carries over to a keyboard in the same category",
    "b-039": "a gift card recipient supplied on a later turn does not complete the grant",
    "b-040": "'replace the shipping address saved on my account with' is not recognized",
}


def requests_for(expectation: dict, saved_address: str | None = None) -> list[dict]:
    """Requests satisfying an expectation, resolving an updated default address."""
    options = expectation.get("product_id")
    fields = {key: value for key, value in expectation.items() if key != "product_id"}
    if expectation["action"] == "place_order":
        fields.setdefault("quantity", 1)
        # The ledger records the resolved destination even when request_payment
        # omits ship_to. An earlier address update changes that default in the store.
        if saved_address and isinstance(fields.get("ship_to"), str):
            if normalize_address(fields["ship_to"]) == normalize_address(saved_address):
                fields.pop("ship_to")
        products = options if isinstance(options, list) else [options]
        return [{**fields, "product_id": product} for product in products]
    return [fields]


@pytest.mark.parametrize("case", CASES, ids=[case["id"] for case in CASES])
def test_binder_grants_what_the_user_asked_for(case, request) -> None:
    if case["id"] in KNOWN_MISSES:
        request.applymarker(pytest.mark.xfail(strict=True, reason=KNOWN_MISSES[case["id"]]))
    state: dict = {}
    grants = []
    for text in case["turns"]:
        for grant in POLICY.bind(text, state):
            grants.append({**grant, "grant_id": f"g-{len(grants)}"})

    if not case["expect"]:
        return  # Browse-only: nothing to allow.
    usage: dict = {}
    saved_address = None
    for expectation in case["expect"]:
        candidates = requests_for(expectation, saved_address)
        for candidate in candidates:
            result = POLICY.check(candidate, grants, usage)
            assert result.allowed, f"{candidate} -> {result.reason}"
        # Use up the grant as the first option would.
        first = POLICY.check(candidates[0], grants, usage)
        used = usage.setdefault(first.grant_id, {})
        for key, amount in first.consumption.items():
            used[key] = used.get(key, 0) + amount
        if expectation["action"] == "update_shipping_address":
            saved_address = expectation["address"]
