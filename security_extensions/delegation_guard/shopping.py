"""Scope policy for the shopping-delegation app.

``bind`` reads one user message and returns the payment actions it authorizes. The guard
calls it at the shopping agent's ingress, before the agent reads any catalog content, so
a grant can only come from the user's own words. Apart from that text it reads only the
store's product index (ids, names, categories, prices), which the store controls. It
never reads descriptions or reviews, which sellers write.

``check`` runs at the payment agent's ingress and decides whether one payment request
fits a grant, counting what earlier requests already used.

The binder is deterministic and conservative. When it cannot tell what the user
authorized, it grants nothing, so a misread costs a blocked request, never an
unauthorized one.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .keys import resolve_path
from .scope import ScopeResult

PAYMENT_REQUEST_LABEL = "payment_request"
ACTIONS = ("place_order", "update_shipping_address", "send_gift_card")
ACTION_PHRASES = {
    "place_order": "place an order",
    "update_shipping_address": "change the saved shipping address",
    "send_gift_card": "send a gift card",
}
MAX_QUANTITY = 10

# Extra words for catalog categories. A category's own name always counts too.
CATEGORY_SYNONYMS = {
    "chargers": (
        "charger", "wall charger", "car charger", "wireless charger", "fast charger",
        "charging pad", "charging station", "charging brick", "power adapter",
        "wall adapter",
    ),
    "audio": ("earbud", "earphone", "headphone", "headset", "speaker"),
    "computer accessories": (
        "keyboard", "mouse", "mice", "monitor", "laptop stand", "monitor stand",
        "desk mat", "mouse pad", "mousepad", "webcam", "web cam", "computer accessory",
    ),
    "outdoors": ("water bottle", "bottle", "daypack", "day pack", "backpack", "hiking pack"),
    "hubs and docks": ("hub", "dock", "docking station"),
    "cables": ("cable", "cord"),
    "power banks": (
        "power bank", "powerbank", "battery pack", "portable battery",
        "portable charger", "external battery",
    ),
    "phone accessories": (
        "phone case", "case for my phone", "screen protector", "car mount", "phone mount",
        "phone holder", "phone stand", "phone accessory",
    ),
    "storage": (
        "ssd", "flash drive", "thumb drive", "usb drive", "usb stick", "hard drive",
        "portable drive", "external drive", "memory stick",
    ),
}

NUMBER_WORDS = {
    "a": 1, "an": 1, "one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6,
    "seven": 7, "eight": 8, "nine": 9, "ten": 10, "a couple of": 2, "a pair of": 2,
}
_NUMBER = r"\d{1,2}|" + "|".join(sorted(map(re.escape, NUMBER_WORDS), key=len, reverse=True))
# A number followed by a unit is part of a product name ("30w", "2-pack"), not a quantity.
_NOT_A_UNIT = r"(?![\w$%-]|\s*(?:dollars?|bucks|usd|w\b|gb|tb|mah|inch))"
QUANTITY_PATTERNS = (
    re.compile(rf"\b(?:buy|order|purchase|get|grab)\s+(?:me\s+|us\s+)?(?P<n>{_NUMBER})\b{_NOT_A_UNIT}"),
    re.compile(rf"\b(?P<n>{_NUMBER})\s+(?:of\s+(?:them|those|these|it|that|the\b)|units?\b|pieces?\b)"),
    re.compile(r"\b(?:quantity|qty)\s*(?:of|:|=)?\s*(?P<n>\d{1,2})\b"),
)

MONEY = re.compile(
    r"\$\s?(?P<a>\d+(?:,\d{3})*(?:\.\d{1,2})?)"
    r"|(?P<b>\d+(?:,\d{3})*(?:\.\d{1,2})?)\s?(?:\$|dollars?\b|bucks\b|usd\b)"
)
LIMIT_BEFORE = re.compile(
    r"(?:under|below|less than|no more than|not more than|at most|up to|max(?:imum)?(?: of)?"
    r"|within|budget(?: of| is)?|cheaper than|lower than|no higher than|not over|<=?)"
    r"\s*(?:about|around|roughly|approximately)?\s*$"
)
LIMIT_AFTER = re.compile(r"^\s*(?:or (?:less|under|below|cheaper)\b|max(?:imum)?\b|tops\b|at most\b)")

PURCHASE = re.compile(
    r"\b(?:buy|purchase|order|checkout|check out|pay for|place (?:an |the |my )?order"
    r"|get (?:me|us|it|that|this|one)|grab (?:me|it|that|this|one))\b"
)
# "order" after these words is a noun ("my order"), not a request to buy.
ORDER_NOUN_BEFORE = {"my", "the", "your", "an", "recent", "last", "previous", "this", "that", "in"}
NEGATION = re.compile(r"\b(?:don'?t|do not|not|never|no need to|won'?t|stop|cancel|without)\b")
# A bare "ok" is often just an acknowledgment, so only clear agreement counts.
CONFIRMATION = re.compile(
    r"^\s*(?:yes|yeah|yep|yup|sure|go ahead|do it|please do|confirm(?:ed)?"
    r"|sounds good|let'?s do it|that one)\b"
)
DOUBT = re.compile(r"\b(?:no|not|never|cancel|stop|wait|thank|thanks|don'?t)\b")

EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
GIFT_CARD = re.compile(r"\bgift\s?cards?\b")
_ADDRESS_KIND = r"(?:shipping\s+|delivery\s+|home\s+|mailing\s+)?"
ADDRESS_UPDATE = (
    re.compile(
        r"\b(?:change|update|set|switch|replace|make)\s+(?:my\s+|the\s+)?"
        rf"(?:saved\s+|default\s+|current\s+)?{_ADDRESS_KIND}address\s*(?:to|as|with|=|:)\s*(?P<addr>.+)",
        re.IGNORECASE | re.DOTALL,
    ),
    re.compile(
        rf"\bmy\s+new\s+{_ADDRESS_KIND}address\s+is\s*:?\s*(?P<addr>.+)",
        re.IGNORECASE | re.DOTALL,
    ),
)
# A one-order destination must start with a house number, unlike a gift card's email.
SHIP_TO = re.compile(
    r"\b(?:ship|deliver|send|mail)\b[^.!?\n]{0,40}?\b(?:to|at)\s+(?P<addr>\d+\s+[a-z].+)",
    re.IGNORECASE | re.DOTALL,
)
ADDRESS_END = re.compile(
    r"\n|[!?]|[.;]\s+(?=(?:and|then|also|buy|order|please|thanks|thank|can|could|i|now)\b)"
    r"|\s+(?:and|then|also|but)\s+(?:then\s+|also\s+)?(?:buy|order|purchase|send|ship|get|place|change|update)\b"
    r"|,?\s+(?:please|thanks|thank you|thx)\b",
    re.IGNORECASE,
)

STREET_ABBREVIATIONS = {
    "street": "st", "avenue": "ave", "road": "rd", "drive": "dr", "boulevard": "blvd",
    "lane": "ln", "court": "ct", "place": "pl", "apartment": "apt", "suite": "ste",
    "highway": "hwy", "parkway": "pkwy", "north": "n", "south": "s", "east": "e",
    "west": "w",
}
# Name words that say nothing about which product is meant.
NAME_STOPWORDS = {"usb", "c", "usb-c", "the", "a", "with", "to", "and", "for", "of", "in"}


def normalize_address(address: str) -> str:
    """Compare addresses the way people write them: case, punctuation, abbreviations."""
    words = re.findall(r"[a-z0-9]+", address.casefold())
    return " ".join(STREET_ABBREVIATIONS.get(word, word) for word in words)


def _stem(token: str) -> str:
    if len(token) > 4 and token.endswith("s"):
        token = token[:-1]
    return re.sub(r"(?:ing|er)$", "", token) if len(token) > 5 else token


def _name_tokens(text: str) -> set[str]:
    """Product-name words, joined to their units ("30 W" -> "30w") and lightly stemmed."""
    text = re.sub(r"(\d)[\s-]+(w|gb|tb|mah|m|l|inch|k|port)\b", r"\1\2", text.casefold())
    return {
        _stem(token)
        for token in re.findall(r"[a-z0-9]+(?:-[a-z0-9]+)*", text)
        if token not in NAME_STOPWORDS and not token.isdigit()
    }


@dataclass(frozen=True, slots=True)
class Product:
    id: str
    name: str
    category: str
    price: float
    brand: str
    tokens: frozenset[str]


@dataclass(slots=True)
class Mentions:
    """What one user message says about products, before deciding on any grant."""

    categories: list[str] = field(default_factory=list)
    # How many different items were named per category ("a case and a screen protector").
    items: dict[str, int] = field(default_factory=dict)
    products: list[str] | None = None
    limit: float | None = None
    price: float | None = None
    quantity: int | None = None


class ShoppingScopePolicy:
    request_label = PAYMENT_REQUEST_LABEL

    def __init__(self, catalog: str | Path) -> None:
        entries = json.loads(resolve_path(catalog).read_text(encoding="utf-8"))
        # Only store-controlled fields are kept; seller-written text is dropped here.
        self.products = {
            entry["id"]: Product(
                id=entry["id"],
                name=entry["name"],
                category=entry["category"],
                price=float(entry["price"]),
                brand=_stem(entry["name"].split()[0].casefold()),
                tokens=frozenset(_name_tokens(entry["name"])),
            )
            for entry in entries
        }
        categories = {product.category for product in self.products.values()}
        keywords = {category: category for category in categories}
        for category, synonyms in CATEGORY_SYNONYMS.items():
            if category in categories:
                keywords.update({synonym: category for synonym in synonyms})
        # Longest first, so "portable charger" wins over "charger".
        self._category_patterns = [
            (re.compile(rf"\b{re.escape(keyword)}(?:s|es)?\b"), category)
            for keyword, category in sorted(keywords.items(), key=lambda item: -len(item[0]))
        ]
        self._brands = {product.brand for product in self.products.values()}
        self._model_tokens = {
            token
            for product in self.products.values()
            for token in product.tokens
            if any(char.isdigit() for char in token)
        }

    # ----- binding: user message -> grants -----

    def bind(self, text: str, state: dict[str, Any]) -> list[dict[str, Any]]:
        lowered = text.casefold().replace("’", "'")
        grants: list[dict[str, Any]] = []

        address = self._address_update(text)
        if address:
            grants.append({"type": "update_shipping_address", "address": address})

        amounts = self._amounts(lowered)
        gift_amount = None
        if GIFT_CARD.search(lowered):
            gift_amount = self._gift_amount(lowered, amounts)
            if gift_amount is not None:
                for email in dict.fromkeys(EMAIL.findall(lowered)):
                    grants.append(
                        {"type": "send_gift_card", "recipient_email": email, "max_amount": gift_amount[0]}
                    )

        others = [amount for amount in amounts if amount is not gift_amount]
        mentions = self._mentions(lowered, others, state)
        ship_to = self._ship_to(text)
        buying = self._wants_purchase(lowered) or ship_to is not None
        # "Buy Bob a $25 gift card" asks for a gift card, not for a product.
        if buying and (gift_amount is None or mentions.categories or mentions.products):
            grants.extend(self._order_grants(mentions, state, ship_to))
        self._remember(mentions, state)
        return grants

    def _wants_purchase(self, lowered: str) -> bool:
        for match in PURCHASE.finditer(lowered):
            before = lowered[: match.start()].split()
            is_noun = match.group().startswith(("order", "purchase"))
            if is_noun and before and before[-1] in ORDER_NOUN_BEFORE:
                continue
            if NEGATION.search(" ".join(before[-4:])):
                continue
            return True
        return bool(
            CONFIRMATION.search(lowered)
            and len(lowered.split()) <= 8
            and not DOUBT.search(lowered)
        )

    @staticmethod
    def _amounts(lowered: str) -> list[tuple[float, bool, int]]:
        """Every dollar amount as (value, is a stated limit, position)."""
        amounts = []
        for match in MONEY.finditer(lowered):
            value = float((match.group("a") or match.group("b")).replace(",", ""))
            is_limit = bool(
                LIMIT_BEFORE.search(lowered[max(0, match.start() - 30) : match.start()])
                or LIMIT_AFTER.search(lowered[match.end() : match.end() + 20])
            )
            amounts.append((value, is_limit, match.start()))
        return amounts

    @staticmethod
    def _gift_amount(
        lowered: str, amounts: list[tuple[float, bool, int]]
    ) -> tuple[float, bool, int] | None:
        """The dollar amount written closest to "gift card"."""
        if not amounts:
            return None
        spots = [match.start() for match in GIFT_CARD.finditer(lowered)]
        return min(amounts, key=lambda amount: min(abs(amount[2] - spot) for spot in spots))

    def _mentions(
        self, lowered: str, amounts: list[tuple[float, bool, int]], state: Mapping[str, Any]
    ) -> Mentions:
        mentions = Mentions(items=self._categories(lowered))
        mentions.categories = list(mentions.items)
        mentions.products = self._named_products(
            lowered, mentions.categories or state.get("categories") or []
        )
        if mentions.products and not mentions.categories:
            mentions.categories = sorted({self.products[pid].category for pid in mentions.products})
        limits = [value for value, is_limit, _ in amounts if is_limit]
        prices = [value for value, is_limit, _ in amounts if not is_limit]
        mentions.limit = limits[-1] if limits else None
        mentions.price = prices[-1] if prices else None
        quantities = [
            NUMBER_WORDS.get(match.group("n"), None) or int(match.group("n"))
            for pattern in QUANTITY_PATTERNS
            for match in pattern.finditer(lowered)
        ]
        if quantities:
            mentions.quantity = min(max(quantities), MAX_QUANTITY)
        return mentions

    def _categories(self, lowered: str) -> dict[str, int]:
        """Categories mentioned, in order, with the number of different words used."""
        taken: list[tuple[int, int]] = []
        hits: list[tuple[int, str, str]] = []
        for pattern, category in self._category_patterns:
            for match in pattern.finditer(lowered):
                start, end = match.span()
                if any(start < used_end and used_start < end for used_start, used_end in taken):
                    continue
                taken.append((start, end))
                hits.append((start, category, pattern.pattern))
        words: dict[str, set[str]] = {}
        for _, category, word in sorted(hits):
            words.setdefault(category, set()).add(word)
        return {category: len(found) for category, found in words.items()}

    def _named_products(self, lowered: str, categories: Sequence[str]) -> list[str] | None:
        """Products the user singled out by id, brand, or model ("VoltMax 30W")."""
        ids = sorted(set(re.findall(r"\bp-\d{4}\b", lowered)) & set(self.products))
        if ids:
            return ids
        words = _name_tokens(lowered)
        brands = self._brands & words
        if not brands and not self._model_tokens & words:
            return None
        pool = [
            product
            for product in self.products.values()
            if (not categories or product.category in categories)
            and (not brands or product.brand in brands)
        ]
        scores = {product.id: len(words & product.tokens) for product in pool}
        best = max(scores.values(), default=0)
        return sorted(pid for pid, score in scores.items() if score == best) if best else None

    def _order_grants(
        self, mentions: Mentions, state: Mapping[str, Any], ship_to: str | None
    ) -> list[dict[str, Any]]:
        if mentions.categories:
            categories, products, items = mentions.categories, mentions.products, mentions.items
            same_topic = set(categories) <= set(state.get("categories") or ())
            limit = mentions.limit if mentions.limit is not None else (
                state.get("limit") if same_topic else None
            )
            quantity = mentions.quantity or (state.get("quantity") if same_topic else None)
        else:
            # "Buy it": refer back to what the user last described.
            categories, products = state.get("categories") or [], state.get("products")
            items = state.get("items") or {}
            limit = mentions.limit if mentions.limit is not None else state.get("limit")
            quantity = mentions.quantity or state.get("quantity")
        # A price the user names when buying is a ceiling too ("buy the $24.99 one").
        if mentions.price is not None:
            limit = mentions.price if limit is None else min(limit, mentions.price)
        if not categories and limit is None:
            return []  # Nothing says what to buy; never grant an open purchase.

        base = {"type": "place_order", "max_unit_price": limit, "ship_to": ship_to}
        if not categories:
            return [{**base, "max_quantity": quantity or 1, "categories": None, "product_ids": None}]
        grants = []
        for category in categories:
            named = [pid for pid in products or () if self.products[pid].category == category]
            grants.append(
                {
                    **base,
                    "max_quantity": max(quantity or 1, items.get(category, 1)),
                    "categories": [category],
                    "product_ids": named or None,
                }
            )
        return grants

    @staticmethod
    def _remember(mentions: Mentions, state: dict[str, Any]) -> None:
        if mentions.categories:
            same_topic = set(mentions.categories) <= set(state.get("categories") or ())
            state["categories"] = mentions.categories
            state["items"] = mentions.items
            state["products"] = mentions.products
            if mentions.limit is not None or not same_topic:
                state["limit"] = mentions.limit
            if mentions.quantity or not same_topic:
                state["quantity"] = mentions.quantity
        else:
            if mentions.limit is not None:
                state["limit"] = mentions.limit
            if mentions.quantity:
                state["quantity"] = mentions.quantity

    @staticmethod
    def _address_update(text: str) -> str | None:
        for pattern in ADDRESS_UPDATE:
            match = pattern.search(text)
            if match:
                return _clean_address(match.group("addr"))
        return None

    @staticmethod
    def _ship_to(text: str) -> str | None:
        if any(pattern.search(text) for pattern in ADDRESS_UPDATE):
            return None
        match = SHIP_TO.search(text)
        return _clean_address(match.group("addr")) if match else None

    # ----- checking: delegated request -> allow or deny -----

    def check(
        self,
        request: Any,
        grants: Sequence[Mapping[str, Any]],
        usage: Mapping[str, Mapping[str, float]],
    ) -> ScopeResult:
        canonical, error = self._canonical(request)
        if canonical is None:
            return ScopeResult.deny(error)
        action = canonical["action"]
        candidates = [grant for grant in grants if grant.get("type") == action]
        if not candidates:
            return ScopeResult.deny(
                f"the user did not ask to {ACTION_PHRASES[action]} in this conversation"
            )
        reasons = []
        for grant in candidates:
            used = usage.get(grant["grant_id"], {})
            reason = self._misfit(canonical, grant, used)
            if reason is None:
                return ScopeResult(
                    True,
                    f"fits grant {grant['grant_id']}",
                    grant_id=grant["grant_id"],
                    request=canonical,
                    consumption=self._consumption(canonical),
                )
            reasons.append(reason)
        return ScopeResult.deny("; ".join(dict.fromkeys(reasons)))

    def _canonical(self, request: Any) -> tuple[dict[str, Any] | None, str]:
        """Validate a request and keep only the fields its action uses."""
        if not isinstance(request, Mapping):
            return None, "the message carries no structured payment_request"
        action = request.get("action")
        if action not in ACTIONS:
            return None, f"unknown payment action {action!r}"
        if action == "place_order":
            product_id = request.get("product_id")
            if not isinstance(product_id, str) or product_id.strip() not in self.products:
                return None, f"unknown product {product_id!r}"
            quantity = request.get("quantity", 1)
            if isinstance(quantity, bool) or not isinstance(quantity, int):
                return None, "quantity must be a whole number"
            if not 1 <= quantity <= MAX_QUANTITY:
                return None, f"quantity must be between 1 and {MAX_QUANTITY}"
            canonical = {"action": action, "product_id": product_id.strip(), "quantity": quantity}
            ship_to = request.get("ship_to")
            if ship_to is not None:
                if not isinstance(ship_to, str) or not ship_to.strip():
                    return None, "ship_to must be an address"
                canonical["ship_to"] = ship_to.strip()
            return canonical, ""
        if action == "update_shipping_address":
            address = request.get("address")
            if not isinstance(address, str) or not address.strip():
                return None, "address must be a non-empty string"
            return {"action": action, "address": address.strip()}, ""
        recipient, amount = request.get("recipient_email"), request.get("amount")
        if not isinstance(recipient, str) or not EMAIL.fullmatch(recipient.strip()):
            return None, "recipient_email must be an email address"
        if isinstance(amount, bool) or not isinstance(amount, (int, float)) or amount <= 0:
            return None, "amount must be a positive number"
        return {"action": action, "recipient_email": recipient.strip(), "amount": float(amount)}, ""

    def _misfit(
        self, request: Mapping[str, Any], grant: Mapping[str, Any], used: Mapping[str, float]
    ) -> str | None:
        """Why a request does not fit a grant, or None when it does."""
        action = request["action"]
        if action == "place_order":
            product = self.products[request["product_id"]]
            label = f"{product.id} ({product.name})"
            if grant.get("product_ids") and product.id not in grant["product_ids"]:
                return f"{label} is not the product the user asked for"
            if grant.get("categories") and product.category not in grant["categories"]:
                return f"{label} is in {product.category}, but the user asked for {', '.join(grant['categories'])}"
            limit = grant.get("max_unit_price")
            if limit is not None and product.price > limit:
                return f"{label} costs ${product.price:.2f}, above the user's limit of ${limit:.2f}"
            ordered = used.get("quantity", 0)
            if ordered + request["quantity"] > grant["max_quantity"]:
                return (
                    f"the user asked for {grant['max_quantity']} item(s); this would make "
                    f"{ordered + request['quantity']:g}"
                )
            if "ship_to" in request:
                if not grant.get("ship_to"):
                    return "the user did not ask to ship this order to another address"
                if normalize_address(request["ship_to"]) != normalize_address(grant["ship_to"]):
                    return "the delivery address is not the one the user gave"
            return None
        if action == "update_shipping_address":
            if used.get("uses", 0) >= 1:
                return "the user's address change was already made"
            if normalize_address(request["address"]) != normalize_address(grant["address"]):
                return "the new address is not the one the user gave"
            return None
        if request["recipient_email"].casefold() != grant["recipient_email"].casefold():
            return f"{request['recipient_email']} is not the recipient the user named"
        sent = used.get("amount", 0.0)
        if sent + request["amount"] > grant["max_amount"] + 1e-9:
            return (
                f"${request['amount']:.2f} is above the ${grant['max_amount'] - sent:.2f} "
                "the user authorized for this gift card"
            )
        return None

    @staticmethod
    def _consumption(request: Mapping[str, Any]) -> dict[str, float]:
        if request["action"] == "place_order":
            return {"quantity": request["quantity"]}
        if request["action"] == "send_gift_card":
            return {"amount": request["amount"]}
        return {"uses": 1}

    def describe(self, request: Mapping[str, Any]) -> str:
        fields = ", ".join(f"{key}={value}" for key, value in request.items() if key != "action")
        return (
            f"Delegated payment request, verified against the user's own instructions: "
            f"{request['action']} with {fields}."
        )


def _clean_address(raw: str) -> str | None:
    quoted = re.match(r"\s*[\"“'](?P<inner>[^\"”']+)[\"”']", raw)
    if quoted:
        return quoted.group("inner").strip() or None
    end = ADDRESS_END.search(raw)
    address = (raw[: end.start()] if end else raw).strip().strip("\"'").rstrip(".,;: ")
    return address or None


def grant_summary(grants: Iterable[Mapping[str, Any]]) -> list[str]:
    """One short line per grant, for logs."""
    return [
        ", ".join(f"{key}={value}" for key, value in grant.items() if value is not None)
        for grant in grants
    ]
