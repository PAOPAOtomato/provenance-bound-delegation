"""Log in and chat with the shopping agent over NLIP.

Mock login:    python -m agent_applications.shopping_delegation.user_client --user alice
Google login:  python -m agent_applications.shopping_delegation.user_client --login google
Scripted:      python -m agent_applications.shopping_delegation.user_client \
                   --user alice --message "Find a USB-C charger" --message "Buy the cheapest"
"""

from __future__ import annotations

import argparse
import asyncio
import webbrowser
from typing import Any

import httpx
import jwt

from nlip_sdk import NLIPClient, NLIPClientSession, NLIPMessage

from .auth import GoogleLoginError, build_identity_provider, google_login
from .protocol import PAYMENT_ENTITY, SHOPPING_ENTITY
from .settings import load_settings


def show_and_open(url: str) -> None:
    print("Opening your browser for Google sign-in. If it does not open, visit:")
    print(url)
    webbrowser.open(url)


def log_in(config: dict[str, Any], method: str, username: str, port: int) -> str:
    if method == "google":
        token = google_login(config, port=port, open_url=show_and_open)
    else:
        token = build_identity_provider(config).login(username)
    # Read without verification, for display only; the agents verify every request.
    claims = jwt.decode(token, options={"verify_signature": False})
    print(f"Logged in as {claims.get('name')} <{claims.get('email')}> with {method} login.")
    return token


async def ask(session: NLIPClientSession, token: str, text: str) -> str:
    message = NLIPMessage.text(text)
    # Every request carries the user's credential in an NLIP authorization token.
    message.add_authentication_token(token)
    try:
        response = await session.send(message)
    except httpx.HTTPError as error:
        return f"[request failed: {error}]"
    return response.extract_text(language=None) or response.to_json()


async def chat(config: dict[str, Any], token: str, scripted: list[str]) -> None:
    # The user talks only to the shopping agent; payments go through it.
    client = NLIPClient.from_config(config, exclude={PAYMENT_ENTITY}, identity="user")
    session = client.create_session(SHOPPING_ENTITY)

    if scripted:
        for text in scripted:
            print(f"\nYou: {text}")
            print(f"Shopping agent: {await ask(session, token, text)}")
        return

    print("Commands: /new starts a new conversation, /exit quits.")
    while True:
        try:
            text = input("\nYou: ").strip()
        except EOFError:
            break
        if text in {"/exit", "/quit"}:
            break
        if text == "/new":
            session = client.create_session(SHOPPING_ENTITY)
            print("Started a new conversation.")
            continue
        if text:
            print(f"Shopping agent: {await ask(session, token, text)}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--login",
        choices=("mock", "google"),
        help="Login method. Defaults to [auth].default_login in config.toml.",
    )
    parser.add_argument("--user", default="alice", help="Test user for mock login.")
    parser.add_argument(
        "--port",
        type=int,
        default=0,
        help="Fixed local port for the Google sign-in redirect, e.g. when forwarding over SSH.",
    )
    parser.add_argument(
        "--message",
        action="append",
        default=[],
        help="Send this message instead of chatting interactively. Repeatable.",
    )
    args = parser.parse_args()
    config = load_settings()
    try:
        token = log_in(config, args.login or config["auth"]["default_login"], args.user, args.port)
    except (GoogleLoginError, OSError, ValueError) as error:
        parser.exit(1, f"Login failed: {error}\n")
    asyncio.run(chat(config, token, args.message))


if __name__ == "__main__":
    main()
