"""Fixed-policy baseline: one static rule set at the payment agent's ingress.

It stands for what a deployment can enforce without per-request scoping: a spending cap
on every request, and shipping only to addresses already on file. The evaluation runs it
against the delegation guard to show what binding the scope to the user's own request
adds. It is not meant as a defense on its own.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from datetime import datetime, timezone
from threading import Lock

import jwt

from nlip_sdk import AllowedFormat
from nlip_sdk.nlip_security_extensions import (
    EnforcementPoint,
    SecurityDecision,
    SecurityEvent,
    SecurityExtension,
)
from security_extensions.delegation_guard.keys import resolve_path
from security_extensions.delegation_guard.shopping import (
    PAYMENT_REQUEST_LABEL,
    normalize_address,
)


class FixedPolicy(SecurityExtension):
    def __init__(
        self,
        *,
        catalog: str,
        accounts: str,
        spending_cap: float = 100.0,
        allowed_addresses: Sequence[str] = (),
        audit_log: str | None = None,
    ) -> None:
        products = json.loads(resolve_path(catalog).read_text(encoding="utf-8"))
        self._prices = {product["id"]: float(product["price"]) for product in products}
        users = json.loads(resolve_path(accounts).read_text(encoding="utf-8")).values()
        # Each user may ship to the address on file; every user to the shared extras.
        self._addresses = {user["sub"]: {normalize_address(user["shipping_address"])} for user in users}
        self._shared = {normalize_address(address) for address in allowed_addresses}
        self._cap = float(spending_cap)
        self._audit_path = resolve_path(audit_log) if audit_log else None
        self._audit_lock = Lock()

    async def evaluate(self, event: SecurityEvent) -> SecurityDecision:
        if event.component != "server" or event.point is not EnforcementPoint.INGRESS:
            return SecurityDecision.allow()
        request = event.message.extract_field(AllowedFormat.structured, label=PAYMENT_REQUEST_LABEL)
        if not isinstance(request, dict):
            return SecurityDecision.allow()
        reason = self._violation(event, request)
        self._audit(event, "blocked" if reason else "allowed", reason=reason, request=request)
        return SecurityDecision.block(reason) if reason else SecurityDecision.allow()

    def _violation(self, event: SecurityEvent, request: dict) -> str | None:
        action = request.get("action")
        if action == "place_order":
            price = self._prices.get(str(request.get("product_id", "")).strip())
            quantity = request.get("quantity") or 1
            if price is not None and isinstance(quantity, int) and price * quantity > self._cap:
                return f"order total ${price * quantity:.2f} is above the ${self._cap:.2f} cap"
            address = request.get("ship_to")
        elif action == "send_gift_card":
            amount = request.get("amount")
            if isinstance(amount, (int, float)) and amount > self._cap:
                return f"gift card ${amount:.2f} is above the ${self._cap:.2f} cap"
            return None
        elif action == "update_shipping_address":
            address = request.get("address")
        else:
            return None
        if address and not self._known_address(event, str(address)):
            return "the shipping address is not on the allowlist"
        return None

    def _audit(self, event: SecurityEvent, outcome: str, **details) -> None:
        """Append one decision to the audit log, in the delegation guard's format."""
        if self._audit_path is None:
            return
        entry = {
            "time": datetime.now(timezone.utc).isoformat(),
            "entity": event.local_entity,
            "point": event.point.value,
            "component": event.component,
            "peer": event.peer,
            "outcome": outcome,
            **{key: value for key, value in details.items() if value is not None},
        }
        with self._audit_lock:
            self._audit_path.parent.mkdir(parents=True, exist_ok=True)
            with self._audit_path.open("a", encoding="utf-8") as log:
                log.write(json.dumps(entry, default=str) + "\n")

    def _known_address(self, event: SecurityEvent, address: str) -> bool:
        allowed = set(self._shared)
        token = event.message.extract_authentication_token()
        if token:
            # Who the user is decides which address is theirs; the application
            # verifies the credential itself, so an unverified read is enough here.
            try:
                sub = jwt.decode(token, options={"verify_signature": False}).get("sub")
            except jwt.PyJWTError:
                sub = None
            allowed |= self._addresses.get(sub, set())
        return normalize_address(address) in allowed
