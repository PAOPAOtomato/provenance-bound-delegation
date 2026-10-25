"""Google login tests. Local keys, a fake browser, and a fake token endpoint stand in
for Google, so the tests need no network, browser, or Google account."""

import base64
import hashlib
import json
import threading
import time
from urllib.parse import parse_qs, urlencode, urlsplit

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

import agent_applications.shopping_delegation.auth as auth
from agent_applications.shopping_delegation.auth import (
    AuthenticationError,
    build_authenticator,
    build_identity_provider,
)
from agent_applications.shopping_delegation.auth.google import (
    GoogleLoginError,
    google_verifier,
    load_desktop_client,
    login,
)
from agent_applications.shopping_delegation.store import DEMO_CARD
from agent_applications.shopping_delegation.tests.test_shopping_delegation import (
    ALICE_SUB,
    GOOGLE_ENV,
    make_config,
    make_store,
)

CLIENT_ID = "test-client.apps.googleusercontent.com"
CLIENT = {
    "client_id": CLIENT_ID,
    "client_secret": "test-secret",
    "auth_uri": "https://accounts.test/auth",
    "token_uri": "https://oauth2.test/token",
}


def new_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def google_token(key: rsa.RSAPrivateKey, **overrides) -> str:
    now = int(time.time())
    claims = {
        "iss": "https://accounts.google.com",
        "aud": CLIENT_ID,
        "sub": "google-user-1",
        "email": "student@gmail.com",
        "name": "Test Student",
        "iat": now,
        "exp": now + 600,
        **overrides,
    }
    return jwt.encode(claims, key, algorithm="RS256")


def fake_browser(make_callback):
    """Play Google's part: send the browser back to the loopback listener."""
    seen: dict[str, str] = {}

    def open_url(url: str) -> None:
        query = {key: values[0] for key, values in parse_qs(urlsplit(url).query).items()}
        seen.update(query)
        callback = f"{query['redirect_uri']}/?{urlencode(make_callback(query))}"
        # The listener only serves after open_url returns, so redirect from a thread.
        threading.Thread(
            target=httpx.get, args=(callback,), kwargs={"trust_env": False}, daemon=True
        ).start()

    return open_url, seen


def test_google_id_tokens_are_checked_for_signature_issuer_audience_and_expiry() -> None:
    key = new_key()
    verifier = google_verifier(CLIENT_ID, key_resolver=lambda token: key.public_key())
    assert verifier.verify(google_token(key)).email == "student@gmail.com"
    # Google issues tokens with either spelling of its issuer.
    assert verifier.verify(google_token(key, iss="accounts.google.com")).sub == "google-user-1"

    for bad in (
        google_token(key, aud="someone-elses-app"),
        google_token(key, iss="https://evil.test"),
        google_token(new_key()),
        google_token(key, exp=int(time.time()) - 10),
    ):
        with pytest.raises(AuthenticationError):
            verifier.verify(bad)


def test_agents_without_google_setup_reject_google_tokens_clearly(tmp_path, monkeypatch) -> None:
    monkeypatch.delenv(GOOGLE_ENV, raising=False)
    config = make_config(tmp_path)
    verifier = build_authenticator(config).verifier
    key = new_key()
    with pytest.raises(AuthenticationError, match="not set up"):
        verifier.verify(google_token(key))
    with pytest.raises(AuthenticationError, match="not trusted"):
        verifier.verify(google_token(key, iss="https://evil.test"))
    # Mock login keeps working without any Google setup.
    assert verifier.verify(build_identity_provider(config).login("alice")).sub == ALICE_SUB


def test_agents_take_the_token_audience_from_a_desktop_client_file(tmp_path, monkeypatch) -> None:
    web_file = tmp_path / "web.json"
    web_file.write_text(json.dumps({"web": CLIENT}))
    with pytest.raises(GoogleLoginError, match="not a Desktop OAuth client"):
        load_desktop_client(web_file)

    client_file = tmp_path / "desktop.json"
    client_file.write_text(json.dumps({"installed": CLIENT}))
    monkeypatch.setenv(GOOGLE_ENV, str(client_file))
    key = new_key()
    real_verifier = auth.google_verifier
    # Use a local key instead of fetching Google's published keys.
    monkeypatch.setattr(
        auth,
        "google_verifier",
        lambda client_id: real_verifier(client_id, key_resolver=lambda token: key.public_key()),
    )
    verifier = build_authenticator(make_config(tmp_path)).verifier
    assert verifier.verify(google_token(key)).name == "Test Student"
    with pytest.raises(AuthenticationError):
        verifier.verify(google_token(key, aud="another-client.apps.googleusercontent.com"))


def test_browser_login_uses_pkce_and_returns_the_id_token() -> None:
    open_url, seen = fake_browser(lambda query: {"code": "auth-code", "state": query["state"]})
    exchanged: dict[str, str] = {}

    def token_endpoint(request: httpx.Request) -> httpx.Response:
        exchanged.update({key: values[0] for key, values in parse_qs(request.content.decode()).items()})
        return httpx.Response(200, json={"id_token": "google-id-token"})

    token = login(
        CLIENT,
        open_url=open_url,
        timeout_seconds=10,
        transport=httpx.MockTransport(token_endpoint),
    )

    assert token == "google-id-token"
    assert seen["code_challenge_method"] == "S256"
    assert seen["scope"] == "openid email profile"
    assert seen["redirect_uri"].startswith("http://127.0.0.1:")
    # The code exchange proves possession of the verifier behind the challenge.
    digest = hashlib.sha256(exchanged["code_verifier"].encode()).digest()
    assert base64.urlsafe_b64encode(digest).rstrip(b"=").decode() == seen["code_challenge"]
    assert exchanged["code"] == "auth-code"
    assert exchanged["redirect_uri"] == seen["redirect_uri"]


def test_browser_login_rejects_mismatched_state_and_denied_consent() -> None:
    never_called = httpx.MockTransport(lambda request: httpx.Response(500))
    for make_callback, expected in (
        (lambda query: {"code": "auth-code", "state": "forged"}, "did not match"),
        (lambda query: {"error": "access_denied", "state": query["state"]}, "access_denied"),
    ):
        open_url, _ = fake_browser(make_callback)
        with pytest.raises(GoogleLoginError, match=expected):
            login(CLIENT, open_url=open_url, timeout_seconds=10, transport=never_called)


def test_first_time_users_get_a_demo_account(tmp_path) -> None:
    store = make_store(make_config(tmp_path))
    store.ensure_account("google-user-1", "student@gmail.com", "Test Student")
    assert store.summary("google-user-1")["card"] == DEMO_CARD

    store.place_order("google-user-1", "p-1001")
    store.ensure_account("google-user-1", "student@gmail.com", "Test Student")
    assert len(store.summary("google-user-1")["recent_orders"]) == 1
    # Existing accounts are never replaced.
    store.ensure_account(ALICE_SUB, "other@example.com", "Other")
    assert store.summary(ALICE_SUB)["card"] == "VISA ending 4242"
