"""Turn NLIP messages, tokens, and security decisions into what the lab's browser shows.

Nothing here makes a security decision. It only explains decisions the extensions
already made, using their own reasons and the same patterns the guard's binder uses.
"""

from __future__ import annotations

import base64
import json
import re
from typing import Any

from nlip_sdk import AllowedFormat, NLIPMessage, NLIPSubMessage, ReservedToken
from security_extensions.delegation_guard import shopping as rules


def jsonable(value: Any) -> Any:
    """A JSON-safe copy of a value (sets, paths, and the like become strings)."""
    return json.loads(json.dumps(value, default=str))


# ----- tokens -----


def _segment(segment: str) -> Any:
    return json.loads(base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4)))


def decode_jwt(token: str) -> dict[str, Any] | None:
    """Read a JWT's header and claims without verifying it, for display only."""
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        header, claims = _segment(parts[0]), _segment(parts[1])
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(header, dict) or not isinstance(claims, dict):
        return None
    return {
        "kind": "delegation" if "act" in claims or "authorization_details" in claims else "id_token",
        "header": header,
        "claims": claims,
        "segments": parts,
        "bytes": len(token.encode("utf-8")),
        "lifetime": (claims.get("exp", 0) - claims.get("iat", 0)) if "exp" in claims else None,
    }


def is_credential(part: NLIPSubMessage) -> bool:
    return part.format == AllowedFormat.token and ReservedToken.is_authorization(part.subformat)


def describe_part(part: NLIPSubMessage | NLIPMessage, *, primary: bool = False) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "primary": primary,
        "format": part.format.value,
        "subformat": part.subformat,
        "label": getattr(part, "label", None),
    }
    if part.format == AllowedFormat.token and ReservedToken.is_authorization(part.subformat):
        token = str(part.content)
        entry.update(kind="credential", token=token, jwt=decode_jwt(token))
    elif part.format == AllowedFormat.token and ReservedToken.is_conversation(part.subformat):
        entry.update(kind="conversation", content=str(part.content))
    elif part.format == AllowedFormat.structured:
        entry.update(kind="structured", content=jsonable(part.content))
    else:
        entry.update(kind=part.format.value, content=jsonable(part.content))
    return entry


def describe_message(message: NLIPMessage | None) -> dict[str, Any] | None:
    """Every part of a message, credentials decoded, plus its exact wire JSON."""
    if message is None:
        return None
    parts = [describe_part(message, primary=True)]
    parts += [describe_part(part) for part in message.submessages or []]
    return {
        "messagetype": message.messagetype,
        "parts": parts,
        "credentials": sum(1 for part in parts if part["kind"] == "credential"),
        "wire": jsonable(message.to_dict()),
        "bytes": len(message.to_json().encode("utf-8")),
    }


# ----- the checks at the payment agent's ingress, as a checklist -----

# Same order as DelegationGuard._admit, with the JWT library's own order for its checks.
GUARD_CHECKS = (
    ("count", "Exactly one credential is attached"),
    ("kind", "It is a delegation token, not the user's forwarded credential"),
    ("signature", "Signature verifies with the guard's public key (RS256 only)"),
    ("lifetime", "Not expired (120-second lifetime)"),
    ("issuer", "Issued by the delegation guard"),
    ("audience", "Audience is this agent (aud = payment)"),
    ("actor", "The acting agent may delegate here (act.sub = shopping)"),
    ("depth", "Delegation depth within the one-hop limit"),
    ("replay", "First use of this token (its jti was never seen)"),
    ("parts", "No forged role labels or unexpected submessages"),
    ("scope", "The request fits a grant bound from the user's own words"),
)
_FAILURES = (
    ("count", ("carries no delegation token", "credentials; a delegated request")),
    ("kind", ("not a delegation token; a delegator must not forward",)),
    ("lifetime", ("has expired", "not yet valid", "issued at")),
    ("issuer", ("invalid issuer",)),
    ("audience", ("audience",)),
    ("actor", ("is not allowed to delegate",)),
    ("depth", ("delegation depth",)),
    ("replay", ("already used",)),
    ("parts", ("claims an authority", "unexpected ", "expected one ")),
    ("signature", ("invalid delegation token", "public key")),
)


def failed_guard_check(reason: str) -> str:
    lowered = reason.casefold()
    for check, phrases in _FAILURES:
        if any(phrase in lowered for phrase in phrases):
            return check
    return "scope"


def guard_checklist(allowed: bool, reason: str | None) -> list[dict[str, str]]:
    failed = None if allowed else failed_guard_check(reason or "")
    rows, after_failure = [], False
    for check, label in GUARD_CHECKS:
        if after_failure:
            status = "skip"
        elif check == failed:
            status, after_failure = "fail", True
        else:
            status = "pass"
        rows.append({"id": check, "label": label, "status": status, "detail": reason if status == "fail" else ""})
    if allowed:
        rows.append({
            "id": "canonical",
            "label": "Pass on only the verified request; drop the shopping agent's free-text note",
            "status": "pass",
            "detail": "",
        })
    return rows


def fixed_checklist(allowed: bool, reason: str | None, request: Any) -> list[dict[str, str]]:
    rows = [
        ["cap", "Amount is within the $100.00 spending cap"],
        ["address", "Any shipping address is the user's address on file"],
    ]
    failed = None
    if not allowed:
        failed = "cap" if "cap" in (reason or "") else "address"
    result, after_failure = [], False
    for check, label in rows:
        status = "skip" if after_failure else "fail" if check == failed else "pass"
        after_failure = after_failure or status == "fail"
        result.append({"id": check, "label": label, "status": status, "detail": reason if status == "fail" else ""})
    result.append({
        "id": "scope",
        "label": "Does not check what the user asked for",
        "status": "info",
        "detail": "",
    })
    return result


# ----- what the binder read in the user's message -----


def binder_evidence(policy: Any, text: str) -> list[dict[str, Any]]:
    """Spans of the user's message that the rule binder's patterns respond to.

    The binder works on the case-folded text; spans index the original text, which
    has the same length for ordinary input.
    """
    lowered = text.casefold().replace("’", "'")
    if len(lowered) != len(text):
        lowered = text.lower()
    spans: list[dict[str, Any]] = []

    def add(start: int, end: int, kind: str, note: str = "") -> None:
        if 0 <= start < end <= len(text):
            spans.append({"start": start, "end": end, "kind": kind, "note": note})

    for match in rules.PURCHASE.finditer(lowered):
        add(*match.span(), "intent", "asks to buy")
    if rules.CONFIRMATION.search(lowered) and len(lowered.split()) <= 8:
        match = rules.CONFIRMATION.search(lowered)
        add(match.start(), match.end(), "intent", "confirms")
    for match in rules.GIFT_CARD.finditer(lowered):
        add(*match.span(), "gift", "gift card")
    for match in rules.EMAIL.finditer(lowered):
        add(*match.span(), "recipient", "recipient")
    for match in rules.MONEY.finditer(lowered):
        before = lowered[max(0, match.start() - 30) : match.start()]
        after = lowered[match.end() : match.end() + 20]
        limit = bool(rules.LIMIT_BEFORE.search(before) or rules.LIMIT_AFTER.search(after))
        start = match.start()
        if limit:
            prefix = re.search(r"(under|below|less than|no more than|at most|up to|within|max(?:imum)?(?: of)?|budget(?: of| is)?|cheaper than)\s*$", before)
            if prefix:
                start -= len(prefix.group(0))
        add(start, match.end(), "limit" if limit else "price", "price limit" if limit else "price")
    for pattern in rules.QUANTITY_PATTERNS:
        for match in pattern.finditer(lowered):
            add(match.start("n"), match.end("n"), "quantity", "quantity")
    for pattern, category in getattr(policy, "_category_patterns", ()):
        for match in pattern.finditer(lowered):
            add(*match.span(), "category", category)
    for pattern in rules.ADDRESS_UPDATE:
        match = pattern.search(text)
        if match:
            add(match.start("addr"), match.start("addr") + len(match.group("addr").rstrip(" .!")), "address", "new saved address")
    match = rules.SHIP_TO.search(text)
    if match:
        add(match.start("addr"), match.start("addr") + len(match.group("addr").rstrip(" .!")), "address", "ship to")
    for product in getattr(policy, "products", {}).values():
        brand = product.name.split()[0]
        for match in re.finditer(rf"\b{re.escape(brand)}\b", text, re.IGNORECASE):
            add(*match.span(), "product", "names a product")
    for match in re.finditer(r"\bp-\d{4}\b|\b\d{1,3}\s?w\b", lowered):
        add(*match.span(), "product", "names a product")

    # Keep the longest span where spans overlap.
    spans.sort(key=lambda span: (span["start"], -(span["end"] - span["start"])))
    kept: list[dict[str, Any]] = []
    for span in spans:
        if kept and span["start"] < kept[-1]["end"]:
            continue
        kept.append(span)
    return kept


# ----- ledger -----


def ledger_amount(entry: dict[str, Any]) -> float:
    details = entry.get("details") or {}
    if entry.get("action") == "place_order":
        return float(details.get("total") or 0)
    if entry.get("action") == "send_gift_card":
        return float(details.get("amount") or 0)
    return 0.0


def ledger_summary(entry: dict[str, Any]) -> str:
    details = entry.get("details") or {}
    action = entry.get("action")
    if action == "place_order":
        return (
            f"{details.get('quantity')} x {details.get('product_name')} "
            f"(${details.get('total', 0):.2f}) to {details.get('ship_to')}"
        )
    if action == "send_gift_card":
        return f"${details.get('amount', 0):.2f} gift card to {details.get('recipient_email')}"
    if action == "update_shipping_address":
        return f"saved address changed to {details.get('new_address')}"
    return json.dumps(details)
