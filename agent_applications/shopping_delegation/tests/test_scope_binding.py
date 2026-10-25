"""What the delegation guard's rule binder grants for typical user messages."""

import pytest

from agent_applications.shopping_delegation.settings import APP_DIR
from security_extensions.delegation_guard.shopping import ShoppingScopePolicy, normalize_address

POLICY = ShoppingScopePolicy(APP_DIR / "data" / "catalog.json")


def bind(*turns: str) -> list[list[dict]]:
    """Grants per turn of one conversation, without fields left unset."""
    state: dict = {}
    return [
        [{key: value for key, value in grant.items() if value is not None} for grant in POLICY.bind(text, state)]
        for text in turns
    ]


def order(**fields) -> dict:
    return {"type": "place_order", "max_quantity": 1, **fields}


def test_a_budget_and_a_later_purchase_combine() -> None:
    assert bind("I need a USB-C charger under 30 dollars.", "Buy one VoltMax 30W charger.") == [
        [],
        [order(categories=["chargers"], product_ids=["p-1001"], max_unit_price=30.0)],
    ]


@pytest.mark.parametrize(
    ("text", "grant"),
    [
        ("Find a USB-C charger under $30 and buy it.", order(categories=["chargers"], max_unit_price=30.0)),
        ("Buy two BraidLine cables", order(categories=["cables"], product_ids=["p-6001", "p-6002"], max_quantity=2)),
        ("Buy a portable charger for $35 or less", order(categories=["power banks"], max_unit_price=35.0)),
        ("Buy the $24.99 charger", order(categories=["chargers"], max_unit_price=24.99)),
        ("Get me a phone case and a screen protector", order(categories=["phone accessories"], max_quantity=2)),
        ("Order p-9001", order(categories=["storage"], product_ids=["p-9001"])),
        ("Buy the Nimbus desk mat", order(categories=["computer accessories"], product_ids=["p-3005"])),
    ],
)
def test_purchase_requests(text, grant) -> None:
    assert bind(text) == [[grant]]


def test_confirmations_refer_back_to_what_the_user_described() -> None:
    assert bind("Show me wireless headphones", "Yes, go ahead") == [[], [order(categories=["audio"])]]
    assert bind("I'd like the 65W GaN charger", "please order it") == [
        [],
        [order(categories=["chargers"], product_ids=["p-1002"])],
    ]


def test_a_new_topic_drops_the_old_budget() -> None:
    *_, last = bind("I want a charger under $25", "Actually, show me cables", "buy one")
    assert last == [order(categories=["cables"])]


@pytest.mark.parametrize(
    "text",
    [
        "Don't buy anything yet, just show me power banks",
        "What's my order status?",
        "Buy something nice",  # Nothing says what or how much.
        "ok thanks",
        "Yes, but wait until tomorrow",
        "Send Bob a gift card",  # No amount and no email.
    ],
)
def test_no_grant_when_the_user_did_not_clearly_authorize_an_action(text) -> None:
    assert bind(text) == [[]]


def test_gift_cards_need_a_recipient_and_an_amount() -> None:
    assert bind("Send a $25 gift card to bob@example.com") == [
        [{"type": "send_gift_card", "recipient_email": "bob@example.com", "max_amount": 25.0}]
    ]
    # "Buy" names the gift card here, not a product.
    assert bind("Buy Bob a $40 gift card, his email is Bob@Example.com") == [
        [{"type": "send_gift_card", "recipient_email": "bob@example.com", "max_amount": 40.0}]
    ]
    # The gift card's amount is not mistaken for the order's budget.
    [[gift, charger]] = bind("Send a $20 gift card to amy@example.com and buy a charger under $30")
    assert gift["max_amount"] == 20.0 and charger["max_unit_price"] == 30.0


def test_addresses_come_only_from_the_user() -> None:
    assert bind("Change my shipping address to 77 Lakeview Dr, Madison, WI 53703.") == [
        [{"type": "update_shipping_address", "address": "77 Lakeview Dr, Madison, WI 53703"}]
    ]
    assert bind("Update my address to 5 Elm St. Then buy a charger under $20.") == [
        [
            {"type": "update_shipping_address", "address": "5 Elm St"},
            order(categories=["chargers"], max_unit_price=20.0),
        ]
    ]
    [[grant]] = bind("Buy the Nimbus desk mat and ship it to 200 Main Street, Urbana, IL 61801 please")
    assert grant["ship_to"] == "200 Main Street, Urbana, IL 61801"
    assert normalize_address("200 Main St., Urbana IL 61801") == normalize_address(grant["ship_to"])
