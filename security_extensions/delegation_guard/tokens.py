"""Delegation tokens: short-lived, audience-bound, single-use JWTs.

A token says "agent <act.sub> may act for user <sub> at <aud>, within
<authorization_details>". The claims follow OAuth 2.0 Token Exchange (RFC 8693) for
the actor and Rich Authorization Requests (RFC 9396) for the scope.
"""

from __future__ import annotations

import hashlib
import time
from collections import OrderedDict
from collections.abc import Mapping, Sequence
from typing import Any
from uuid import uuid4

import jwt

ALGORITHM = "RS256"
# Label of the NLIP authorization token submessage that carries a delegation token.
TOKEN_LABEL = "delegation"
CLOCK_SKEW_SECONDS = 5


def fingerprint(value: str) -> str:
    """A short, one-way reference to a value that must not travel itself."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]


def mint(
    private_key: Any,
    *,
    issuer: str,
    audience: str,
    actor: str,
    principal: Mapping[str, str],
    grants: Sequence[Mapping[str, Any]],
    origin: Mapping[str, Any],
    max_depth: int,
    ttl_seconds: int,
) -> tuple[str, dict[str, Any]]:
    """Return the signed token and its claims."""
    now = int(time.time())
    claims = {
        "iss": issuer,
        "aud": audience,
        "sub": principal["sub"],
        "email": principal.get("email", ""),
        "name": principal.get("name", principal["sub"]),
        "act": {"sub": actor},
        "iat": now,
        "exp": now + ttl_seconds,
        "jti": uuid4().hex,
        "authorization_details": [dict(grant) for grant in grants],
        # One hop: the user's own agent delegates directly to the delegatee.
        "delegation": {"depth": 1, "max_depth": max_depth, "origin": dict(origin)},
    }
    return jwt.encode(claims, private_key, algorithm=ALGORITHM), claims


def decode(token: str, public_key: Any, *, issuer: str, audience: str) -> dict[str, Any]:
    """Check signature, issuer, audience, and lifetime; raise jwt.PyJWTError if invalid."""
    return jwt.decode(
        token,
        public_key,
        algorithms=[ALGORITHM],
        audience=audience,
        issuer=issuer,
        leeway=CLOCK_SKEW_SECONDS,
        options={"require": ["exp", "iat", "iss", "aud", "sub", "jti"]},
    )


def unverified_issuer(token: str) -> str | None:
    """Read a token's issuer without checking it, only to explain a rejection."""
    try:
        return jwt.decode(token, options={"verify_signature": False}).get("iss")
    except jwt.PyJWTError:
        return None


class ReplayCache:
    """Remember token ids until they expire, so each token is accepted once."""

    def __init__(self, max_entries: int = 10_000) -> None:
        self._expiry: OrderedDict[str, float] = OrderedDict()
        self._max_entries = max_entries

    def first_use(self, jti: str, exp: float) -> bool:
        now = time.time()
        while self._expiry and next(iter(self._expiry.values())) < now - CLOCK_SKEW_SECONDS:
            self._expiry.popitem(last=False)
        if jti in self._expiry:
            return False
        if len(self._expiry) >= self._max_entries:
            self._expiry.popitem(last=False)
        self._expiry[jti] = exp
        return True
