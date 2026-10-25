"""What a delegation may do: grants bound from the user's words, checked per request.

A grant is one RFC 9396-style authorization detail, for example
``{"type": "place_order", "categories": ["chargers"], "max_unit_price": 30.0}``.
A scope policy knows one application's actions. It turns a user's message into
grants, and later decides whether a delegated request fits one of them.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Protocol


@dataclass(frozen=True, slots=True)
class ScopeResult:
    allowed: bool
    reason: str
    grant_id: str | None = None
    # The request reduced to the fields its action uses; only this reaches the delegatee.
    request: dict[str, Any] | None = None
    # Amounts this request uses up from its grant, such as {"quantity": 1}.
    consumption: dict[str, float] = field(default_factory=dict)

    @classmethod
    def deny(cls, reason: str) -> "ScopeResult":
        return cls(False, reason)


class ScopePolicy(Protocol):
    # Label of the structured submessage that carries the delegated request.
    request_label: str

    def bind(self, text: str, state: dict[str, Any]) -> list[dict[str, Any]]:
        """Return the grants one user message authorizes.

        ``state`` belongs to the conversation and lets a later message refer back to
        an earlier one ("buy it"). It must only ever hold what the user said.
        """
        ...

    def check(
        self,
        request: Any,
        grants: Sequence[Mapping[str, Any]],
        usage: Mapping[str, Mapping[str, float]],
    ) -> ScopeResult:
        """Decide whether a request fits a grant, given what each grant has used."""
        ...

    def describe(self, request: Mapping[str, Any]) -> str:
        """A neutral sentence that replaces the delegator's free-text note."""
        ...
