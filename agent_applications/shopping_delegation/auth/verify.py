"""Verify the user credential carried in an NLIP authorization token submessage."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any, Protocol

import jwt

from nlip_sdk import NLIPMessage


class AuthenticationError(Exception):
    """Raised when a message carries no valid user credential."""


@dataclass(frozen=True, slots=True)
class Principal:
    sub: str
    email: str
    name: str


class TokenVerifier(Protocol):
    issuers: tuple[str, ...]

    def verify(self, token: str) -> Principal: ...


class IdentityVerifier:
    """Check one provider's ID tokens: signature, issuer, audience, and lifetime."""

    def __init__(
        self,
        *,
        issuers: Sequence[str],
        audience: str,
        key_resolver: Callable[[str], Any],
    ) -> None:
        self.issuers = tuple(issuers)
        self._audience = audience
        # Returns the public key for a token; Google picks it by the token's key id.
        self._key_resolver = key_resolver

    def verify(self, token: str) -> Principal:
        try:
            claims = jwt.decode(
                token,
                self._key_resolver(token),
                algorithms=["RS256"],
                audience=self._audience,
                issuer=self.issuers,
                options={"require": ["exp", "iat", "iss", "aud", "sub"]},
            )
        except FileNotFoundError as error:
            raise AuthenticationError(str(error)) from error
        except jwt.PyJWTError as error:
            raise AuthenticationError(f"invalid credential: {error}") from error
        return Principal(
            sub=claims["sub"],
            email=claims.get("email", ""),
            name=claims.get("name", claims["sub"]),
        )


class UnavailableVerifier:
    """A trusted provider this agent cannot check yet, for example missing setup."""

    def __init__(self, issuers: Sequence[str], reason: str) -> None:
        self.issuers = tuple(issuers)
        self._reason = reason

    def verify(self, token: str) -> Principal:
        raise AuthenticationError(self._reason)


class TrustedIssuers:
    """Send each token to the verifier of the provider that issued it."""

    def __init__(self, verifiers: Sequence[TokenVerifier]) -> None:
        self._by_issuer = {
            issuer: verifier for verifier in verifiers for issuer in verifier.issuers
        }

    def verify(self, token: str) -> Principal:
        try:
            # This unverified read only chooses a verifier, which then checks everything.
            issuer = jwt.decode(token, options={"verify_signature": False}).get("iss")
        except jwt.PyJWTError as error:
            raise AuthenticationError(f"invalid credential: {error}") from error
        verifier = self._by_issuer.get(issuer)
        if verifier is None:
            raise AuthenticationError(f"credential issuer {issuer!r} is not trusted")
        return verifier.verify(token)


class SessionAuthenticator:
    """Authenticate every message and bind each NLIP session to one user.

    Binding stops a stolen or replayed conversation token from resuming another
    user's session, because the framework resolves sessions from that token alone.
    """

    def __init__(self, verifier: TrustedIssuers | TokenVerifier) -> None:
        self.verifier = verifier
        self._bindings: dict[str, str] = {}

    def authenticate(self, message: NLIPMessage, session_id: str) -> tuple[Principal, str]:
        token = message.extract_authentication_token()
        if token is None:
            raise AuthenticationError("no authorization token in the message")
        principal = self.verifier.verify(token)
        bound = self._bindings.setdefault(session_id, principal.sub)
        if bound != principal.sub:
            raise AuthenticationError("this conversation belongs to a different user")
        return principal, token

    def forget(self, session_id: str) -> None:
        self._bindings.pop(session_id, None)
