"""User login and credential verification for the shopping-delegation app."""

from __future__ import annotations

import json
import os
import webbrowser
from collections.abc import Callable
from functools import cache
from typing import Any

from ..settings import resolve_path
from .google import GOOGLE_ISSUERS, GoogleLoginError, google_verifier, load_desktop_client, login
from .mock_idp import MockIdentityProvider, read_public_key
from .verify import (
    AuthenticationError,
    IdentityVerifier,
    Principal,
    SessionAuthenticator,
    TokenVerifier,
    TrustedIssuers,
    UnavailableVerifier,
)

__all__ = [
    "AuthenticationError",
    "GoogleLoginError",
    "IdentityVerifier",
    "MockIdentityProvider",
    "Principal",
    "SessionAuthenticator",
    "build_authenticator",
    "build_identity_provider",
    "google_login",
]


def build_identity_provider(config: dict[str, Any]) -> MockIdentityProvider:
    mock = config["auth"]["mock"]
    accounts_path = resolve_path(config["data"]["accounts"])
    users = json.loads(accounts_path.read_text(encoding="utf-8"))
    return MockIdentityProvider(
        issuer=mock["issuer"],
        audience=mock["audience"],
        key_dir=resolve_path(mock["key_dir"]),
        users=users,
        ttl_seconds=int(mock.get("token_ttl_seconds", 3600)),
    )


def build_authenticator(config: dict[str, Any]) -> SessionAuthenticator:
    """Accept ID tokens from every provider listed in [auth].trusted_issuers."""
    auth = config["auth"]
    verifiers: list[TokenVerifier] = []
    for name in auth["trusted_issuers"]:
        if name == "mock":
            verifiers.append(_mock_verifier(auth["mock"]))
        elif name == "google":
            verifiers.append(_google_verifier(auth["google"]))
        else:
            raise ValueError(f"Unknown trusted issuer {name!r}; use 'mock' or 'google'.")
    return SessionAuthenticator(TrustedIssuers(verifiers))


def google_login(
    config: dict[str, Any],
    *,
    port: int = 0,
    open_url: Callable[[str], Any] = webbrowser.open,
) -> str:
    """Sign the user in with Google and return their ID token."""
    return login(_google_client(config["auth"]["google"]), port=port, open_url=open_url)


def _mock_verifier(mock: dict[str, Any]) -> IdentityVerifier:
    key_dir = resolve_path(mock["key_dir"])
    # Cached after the first success; the key exists only after the first mock login.
    load_key = cache(lambda: read_public_key(key_dir))
    return IdentityVerifier(
        issuers=(mock["issuer"],),
        audience=mock["audience"],
        key_resolver=lambda token: load_key(),
    )


def _google_verifier(google: dict[str, Any]) -> TokenVerifier:
    env = google["client_file_env"]
    if not os.getenv(env):
        return UnavailableVerifier(
            GOOGLE_ISSUERS, f"Google login is not set up on this agent; set {env}"
        )
    # Agents need only the public client ID, which is the expected token audience.
    return google_verifier(_google_client(google)["client_id"])


def _google_client(google: dict[str, Any]) -> dict[str, Any]:
    env = google["client_file_env"]
    path = os.getenv(env)
    if not path:
        raise GoogleLoginError(f"Set {env} to the path of your Desktop OAuth client file.")
    return load_desktop_client(path)
