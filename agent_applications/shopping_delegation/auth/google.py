"""Google login: browser sign-in for the user client, ID-token checks for the agents.

The user client runs the OAuth 2.0 authorization-code flow with PKCE and a loopback
redirect (RFC 8252), which is what Google's "Desktop app" client type is for. The
agents need only the client ID: they check each Google ID token's signature against
Google's published keys, plus its issuer, audience, and expiry.
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import time
import webbrowser
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlencode, urlsplit

import httpx
import jwt

from .verify import IdentityVerifier

GOOGLE_ISSUERS = ("https://accounts.google.com", "accounts.google.com")
GOOGLE_JWKS_URL = "https://www.googleapis.com/oauth2/v3/certs"
GOOGLE_AUTH_URI = "https://accounts.google.com/o/oauth2/auth"
GOOGLE_TOKEN_URI = "https://oauth2.googleapis.com/token"
SCOPES = "openid email profile"


class GoogleLoginError(RuntimeError):
    """Raised when Google sign-in cannot be completed."""


def load_desktop_client(path: str | Path) -> dict[str, Any]:
    """Read a client file downloaded from Google Cloud Console."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    client = data.get("installed")
    if not isinstance(client, dict) or "client_id" not in client:
        found = ", ".join(data) or "nothing"
        raise GoogleLoginError(
            f"{Path(path).name} is not a Desktop OAuth client (found: {found}). "
            "Create a 'Desktop app' client in Google Cloud Console."
        )
    return client


def google_verifier(
    client_id: str, key_resolver: Callable[[str], Any] | None = None
) -> IdentityVerifier:
    """Verify Google ID tokens issued to this app's client."""
    if key_resolver is None:
        # Google rotates its signing keys; the client caches the published set briefly.
        jwks = jwt.PyJWKClient(GOOGLE_JWKS_URL)

        def key_resolver(token: str) -> Any:
            return jwks.get_signing_key_from_jwt(token).key

    return IdentityVerifier(issuers=GOOGLE_ISSUERS, audience=client_id, key_resolver=key_resolver)


def login(
    client: dict[str, Any],
    *,
    port: int = 0,
    timeout_seconds: float = 300,
    open_url: Callable[[str], Any] = webbrowser.open,
    transport: httpx.BaseTransport | None = None,
) -> str:
    """Sign in through the browser and return the user's Google ID token."""
    code_verifier, code_challenge = _pkce_pair()
    state = secrets.token_urlsafe(16)
    server = _CallbackServer(("127.0.0.1", port), _CallbackHandler)
    redirect_uri = f"http://127.0.0.1:{server.server_port}"
    try:
        query = urlencode(
            {
                "client_id": client["client_id"],
                "redirect_uri": redirect_uri,
                "response_type": "code",
                "scope": SCOPES,
                "state": state,
                "code_challenge": code_challenge,
                "code_challenge_method": "S256",
                "prompt": "select_account",
            }
        )
        open_url(f"{client.get('auth_uri', GOOGLE_AUTH_URI)}?{query}")
        deadline = time.monotonic() + timeout_seconds
        while server.callback is None and time.monotonic() < deadline:
            server.handle_request()
    finally:
        server.server_close()

    callback = server.callback
    if callback is None:
        raise GoogleLoginError("Timed out waiting for Google sign-in.")
    if callback.get("state") != state:
        raise GoogleLoginError("The sign-in response did not match this login attempt.")
    if "error" in callback:
        raise GoogleLoginError(f"Google sign-in failed: {callback['error']}.")
    return _exchange_code(client, callback["code"], code_verifier, redirect_uri, transport)


def _pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(64)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return verifier, base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _exchange_code(
    client: dict[str, Any],
    code: str,
    code_verifier: str,
    redirect_uri: str,
    transport: httpx.BaseTransport | None,
) -> str:
    form = {
        "grant_type": "authorization_code",
        "code": code,
        "code_verifier": code_verifier,
        "redirect_uri": redirect_uri,
        "client_id": client["client_id"],
        # Google requires the secret even for Desktop clients; it is not confidential.
        "client_secret": client.get("client_secret", ""),
    }
    with httpx.Client(timeout=30, transport=transport) as http:
        response = http.post(client.get("token_uri", GOOGLE_TOKEN_URI), data=form)
    try:
        body = response.json()
    except ValueError:
        body = {}
    if response.status_code != 200:
        detail = body.get("error_description") or body.get("error") or response.reason_phrase
        raise GoogleLoginError(f"Google rejected the sign-in code: {detail}.")
    id_token = body.get("id_token")
    if not id_token:
        raise GoogleLoginError("Google returned no ID token.")
    return id_token


class _CallbackServer(HTTPServer):
    """Loopback listener that receives Google's redirect after sign-in."""

    timeout = 1  # seconds per handle_request(), so login() can check its deadline

    def __init__(self, *args: Any) -> None:
        super().__init__(*args)
        self.callback: dict[str, str] | None = None


class _CallbackHandler(BaseHTTPRequestHandler):
    server: _CallbackServer

    def do_GET(self) -> None:
        params = {key: values[0] for key, values in parse_qs(urlsplit(self.path).query).items()}
        if "code" in params or "error" in params:
            self.server.callback = params
            body = "Sign-in finished. You can close this tab and return to the terminal."
        else:
            # Browsers also ask for /favicon.ico; ignore anything without a result.
            body = "Waiting for Google sign-in."
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.end_headers()
        self.wfile.write(body.encode("utf-8"))

    def log_message(self, format: str, *args: Any) -> None:
        """Keep request logs out of the chat terminal."""
