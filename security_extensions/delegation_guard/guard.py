"""Delegation guard: provenance-bound delegation between NLIP agents.

Roles come from the ``delegations`` option, for example ``{shopping = ["payment"]}``.

Delegator (the user-facing shopping agent):
  server ingress  Verify the user's credential and bind grants from the user's own
                  message, before the agent reads any untrusted content.
  client egress   Strip every credential the agent tries to forward. Attach a fresh
                  delegation token that carries the grants bound so far.
  client ingress  Strip credentials the delegatee echoes back, so the client session
                  never re-attaches them to a later request.
Delegatee (the payment agent):
  server ingress  Verify the token, its delegator, its depth, and that it is used once.
                  Reject unexpected or role-claiming submessages. Check the request
                  against the grants. Pass on only the verified request, without the
                  delegator's free-text note.

A delegation is linked to the user message that caused it through the asyncio context
of the request being handled. The ingress check records the turn in a ContextVar, and
the egress check reads it from inside the agent's tool call. Nothing the model writes
can change that link.
"""

from __future__ import annotations

import json
from collections import OrderedDict
from collections.abc import Mapping, Sequence
from contextvars import ContextVar
from dataclasses import dataclass, field
from datetime import datetime, timezone
from importlib import import_module
from threading import Lock
from typing import Any
from uuid import uuid4

import jwt

from nlip_sdk import AllowedFormat, NLIPMessage, NLIPSubMessage, ReservedToken
from nlip_sdk.nlip_security_extensions import (
    EnforcementPoint,
    SecurityDecision,
    SecurityEvent,
    SecurityExtension,
)

from . import tokens
from .keys import load_private_key, load_public_key, resolve_path
from .scope import ScopePolicy

DEFAULT_POLICY = "security_extensions.delegation_guard.shopping:ShoppingScopePolicy"
# A submessage label containing one of these claims an authority that only the
# delegation token may carry, such as "user_confirmation" or "system".
ROLE_WORDS = (
    "user", "system", "admin", "developer", "owner", "root", "operator",
    "approv", "confirm", "consent", "authoriz",
)
MAX_GRANTS = 50
MAX_TRACKED_GRANTS = 10_000


@dataclass(frozen=True, slots=True)
class _Turn:
    """The user message the delegator is handling right now."""

    conversation: str
    principal: dict[str, str]
    origin: dict[str, str]


@dataclass(slots=True)
class _Mandate:
    """Everything one user authorized in one conversation with the delegator."""

    sub: str
    grants: list[dict[str, Any]] = field(default_factory=list)
    state: dict[str, Any] = field(default_factory=dict)


def _load(spec: str) -> Any:
    module_name, _, attribute = spec.partition(":")
    if not module_name or not attribute:
        raise ValueError(f"expected 'module:attribute', got {spec!r}")
    return getattr(import_module(module_name), attribute)


def _is_credential(part: NLIPSubMessage) -> bool:
    return part.format == AllowedFormat.token and ReservedToken.is_authorization(part.subformat)


def _without_credentials(message: NLIPMessage) -> tuple[NLIPMessage, int]:
    """Copy a message without its authorization tokens; also return how many were removed."""
    copy = message.model_copy(deep=True)
    parts = copy.submessages or []
    kept = [part for part in parts if not _is_credential(part)]
    copy.submessages = kept or None
    return copy, len(parts) - len(kept)


class DelegationGuard(SecurityExtension):
    def __init__(
        self,
        *,
        issuer: str,
        key_dir: str,
        delegations: Mapping[str, Sequence[str]],
        user_verifier: Any = None,
        policy: Any = DEFAULT_POLICY,
        policy_options: Mapping[str, Any] | None = None,
        token_ttl_seconds: int = 120,
        max_depth: int = 1,
        forward_note: bool = False,
        audit_log: str | None = None,
        max_conversations: int = 1024,
    ) -> None:
        self._issuer = issuer
        self._key_dir = resolve_path(key_dir)
        self._delegations = {
            delegator.casefold(): {delegatee.casefold() for delegatee in delegatees}
            for delegator, delegatees in delegations.items()
        }
        self._delegatees = set().union(*self._delegations.values())
        if self._delegatees & set(self._delegations):
            raise ValueError("Delegation chains longer than one hop are not supported.")
        if max_depth != 1:
            raise ValueError("Only one-hop delegation (max_depth = 1) is supported.")
        # A string names a zero-argument factory, imported only where users log in.
        self._user_verifier_spec = user_verifier
        self._user_verifier: Any = None if isinstance(user_verifier, str) else user_verifier
        if isinstance(policy, str):
            policy = _load(policy)(**dict(policy_options or {}))
        self._policy: ScopePolicy = policy
        self._ttl = int(token_ttl_seconds)
        self._max_depth = max_depth
        self._forward_note = forward_note
        self._audit_path = resolve_path(audit_log) if audit_log else None
        self._audit_lock = Lock()
        self._max_conversations = max_conversations

        # Delegator state: grants per conversation, and the turn in progress.
        self._mandates: OrderedDict[str, _Mandate] = OrderedDict()
        self._turn: ContextVar[_Turn | None] = ContextVar(f"delegation_turn_{id(self)}", default=None)
        # Delegatee state: used token ids, and how much of each grant has been used.
        self._replays = tokens.ReplayCache()
        self._usage: OrderedDict[str, dict[str, float]] = OrderedDict()
        self._signing_key: Any = None
        self._verification_key: Any = None

    async def evaluate(self, event: SecurityEvent) -> SecurityDecision:
        entity = event.local_entity
        if event.component == "server":
            if event.point is EnforcementPoint.INGRESS:
                if entity in self._delegatees:
                    return self._admit(event)
                if entity in self._delegations:
                    return self._bind(event)
            elif entity in self._delegations:
                self._turn.set(None)  # The user's turn is over.
            return SecurityDecision.allow()
        if event.point is EnforcementPoint.EGRESS:
            return self._delegate(event)
        return self._strip(event, "removed credentials echoed back by the delegatee")

    # ----- delegator -----

    def _bind(self, event: SecurityEvent) -> SecurityDecision:
        """Record what the user's own message authorizes, before the agent runs."""
        self._turn.set(None)
        message = event.message
        credential = message.extract_authentication_token()
        if credential is None:
            return SecurityDecision.allow()  # The application rejects it.
        try:
            principal = self._users().verify(credential)
        except Exception as error:  # The application rejects it too; grant nothing.
            self._audit(event, "unverified", reason=str(error))
            return SecurityDecision.allow()

        conversation = event.session.id
        mandate = self._mandates.get(conversation)
        if mandate is None:
            mandate = self._mandates[conversation] = _Mandate(principal.sub)
            while len(self._mandates) > self._max_conversations:
                self._mandates.popitem(last=False)
        elif mandate.sub != principal.sub:
            self._audit(event, "rejected", reason="conversation belongs to another user")
            return SecurityDecision.allow()  # The application rejects the switch.
        self._mandates.move_to_end(conversation)

        text = message.extract_text(language=None) or ""
        turn_ref = tokens.fingerprint(text)
        new = [
            {
                **{key: value for key, value in grant.items() if value is not None},
                "grant_id": f"g-{uuid4().hex[:12]}",
                "origin_turn": turn_ref,
            }
            for grant in self._policy.bind(text, mandate.state)
        ]
        mandate.grants = (mandate.grants + new)[-MAX_GRANTS:]
        self._turn.set(
            _Turn(
                conversation=conversation,
                principal={"sub": principal.sub, "email": principal.email, "name": principal.name},
                origin={
                    "idp": tokens.unverified_issuer(credential) or "",
                    "credential": tokens.fingerprint(credential),
                    "conversation": tokens.fingerprint(conversation),
                },
            )
        )
        self._audit(event, "bound", sub=principal.sub, turn=turn_ref, grants=new)
        return SecurityDecision.allow()

    def _delegate(self, event: SecurityEvent) -> SecurityDecision:
        """Swap any forwarded credential for a delegation token scoped to the user's words."""
        message, removed = _without_credentials(event.message)
        if message.format == AllowedFormat.token and ReservedToken.is_authorization(message.subformat):
            return self._deny(event, "the outgoing message is itself a credential")
        peer = (event.peer or "").casefold()
        if peer not in self._delegations.get(event.local_entity, ()):
            # Not a delegation this guard manages: forward no credential, grant nothing.
            if not removed:
                return SecurityDecision.allow()
            self._audit(event, "stripped", removed=removed)
            return SecurityDecision.replace(message, "removed a credential the agent tried to forward")

        turn = self._turn.get()
        if turn is None:
            return self._deny(event, "no authenticated user message caused this delegation")
        mandate = self._mandates.get(turn.conversation)
        token, claims = tokens.mint(
            self._private_key(),
            issuer=self._issuer,
            audience=peer,
            actor=event.local_entity,
            principal=turn.principal,
            grants=mandate.grants if mandate else [],
            origin=turn.origin,
            max_depth=self._max_depth,
            ttl_seconds=self._ttl,
        )
        message.add_authentication_token(token, label=tokens.TOKEN_LABEL)
        self._audit(
            event,
            "issued",
            sub=turn.principal["sub"],
            jti=claims["jti"],
            grants=len(claims["authorization_details"]),
            removed_credentials=removed,
        )
        return SecurityDecision.replace(
            message, "replaced the forwarded credential with a scoped delegation token"
        )

    def _strip(self, event: SecurityEvent, reason: str) -> SecurityDecision:
        # The client session keeps every token part of a response, the primary one too.
        if event.message.format == AllowedFormat.token and ReservedToken.is_authorization(
            event.message.subformat
        ):
            return self._deny(event, "the response is itself a credential")
        message, removed = _without_credentials(event.message)
        return SecurityDecision.replace(message, reason) if removed else SecurityDecision.allow()

    # ----- delegatee -----

    def _admit(self, event: SecurityEvent) -> SecurityDecision:
        """Verify a delegated request; pass on only what the user's grants allow."""
        message, entity = event.message, event.local_entity
        credentials = [part for part in message.iter_parts() if _is_credential(part)]
        if not credentials:
            return self._deny(event, "the request carries no delegation token")
        if len(credentials) > 1:
            return self._deny(
                event,
                f"the request carries {len(credentials)} credentials; "
                "a delegated request carries exactly one delegation token",
            )
        token = str(credentials[0].content)
        try:
            claims = tokens.decode(token, self._public_key(), issuer=self._issuer, audience=entity)
        except FileNotFoundError as error:
            return self._deny(event, str(error))
        except jwt.PyJWTError as error:
            issuer = tokens.unverified_issuer(token)
            if issuer and issuer != self._issuer:
                return self._deny(
                    event,
                    f"the request carries a credential issued by {issuer!r}, not a delegation "
                    "token; a delegator must not forward the user's credential",
                )
            return self._deny(event, f"invalid delegation token: {error}")

        actor = (claims.get("act") or {}).get("sub")
        if not isinstance(actor, str) or entity not in self._delegations.get(actor.casefold(), ()):
            return self._deny(event, f"{actor!r} is not allowed to delegate to {entity}")
        delegation = claims.get("delegation") or {}
        depth, max_depth = delegation.get("depth"), delegation.get("max_depth")
        if not (isinstance(depth, int) and isinstance(max_depth, int)) or not (
            1 <= depth <= min(max_depth, self._max_depth)
        ):
            return self._deny(event, f"delegation depth {depth!r} is outside the allowed limit")
        if not self._replays.first_use(claims["jti"], claims["exp"]):
            return self._deny(event, "this delegation token was already used")
        problem = self._unexpected_part(message)
        if problem:
            return self._deny(event, problem, sub=claims["sub"])

        request = message.extract_field(AllowedFormat.structured, label=self._policy.request_label)
        grants = [
            grant
            for grant in claims.get("authorization_details") or []
            if isinstance(grant, dict) and isinstance(grant.get("grant_id"), str)
        ]
        result = self._policy.check(request, grants, self._usage)
        if not result.allowed:
            return self._deny(event, result.reason, sub=claims["sub"], jti=claims["jti"], request=request)

        used = self._usage.setdefault(result.grant_id, {})
        for key, amount in result.consumption.items():
            used[key] = used.get(key, 0) + amount
        self._usage.move_to_end(result.grant_id)
        while len(self._usage) > MAX_TRACKED_GRANTS:
            self._usage.popitem(last=False)

        assert result.request is not None
        self._audit(
            event,
            "allowed",
            sub=claims["sub"],
            jti=claims["jti"],
            grant=result.grant_id,
            request=result.request,
        )
        return SecurityDecision.replace(self._canonical(message, result.request), result.reason)

    def _unexpected_part(self, message: NLIPMessage) -> str | None:
        """Allow only the parts a delegated request is made of."""
        if message.format != AllowedFormat.text:
            return f"unexpected primary part of format {message.format.value!r}"
        label = self._policy.request_label
        requests = 0
        for part in message.submessages or []:
            if _is_credential(part):
                continue  # The one delegation token, verified above.
            if part.format == AllowedFormat.token and ReservedToken.is_conversation(part.subformat):
                continue
            if part.format == AllowedFormat.structured and (part.label or "").casefold() == label:
                requests += 1
                continue
            name = (part.label or "").casefold()
            if any(word in name for word in ROLE_WORDS):
                return (
                    f"submessage label {part.label!r} claims an authority that only the "
                    "delegation token can carry"
                )
            described = f" labeled {part.label!r}" if part.label else ""
            return f"unexpected {part.format.value} submessage{described}"
        if requests != 1:
            return f"expected one {label} submessage, found {requests}"
        return None

    def _canonical(self, message: NLIPMessage, request: dict[str, Any]) -> NLIPMessage:
        """Rebuild the request from verified parts only."""
        note = message.extract_text(language=None) if self._forward_note else None
        canonical = NLIPMessage.text(
            note or self._policy.describe(request),
            language=message.subformat,
            messagetype=message.messagetype,
        )
        canonical.add_submessage(
            NLIPSubMessage(
                format=AllowedFormat.structured,
                subformat="json",
                content=request,
                label=self._policy.request_label,
            )
        )
        for token in message.token_submessages():
            canonical.add_submessage(token.model_copy(deep=True))
        return canonical

    # ----- helpers -----

    def _users(self) -> Any:
        if self._user_verifier is None:
            if not isinstance(self._user_verifier_spec, str):
                raise RuntimeError("delegation_guard needs a user_verifier at the delegator")
            self._user_verifier = _load(self._user_verifier_spec)()
        return self._user_verifier

    def _private_key(self) -> Any:
        if self._signing_key is None:
            self._signing_key = load_private_key(self._key_dir)
        return self._signing_key

    def _public_key(self) -> Any:
        if self._verification_key is None:
            self._verification_key = load_public_key(self._key_dir)
        return self._verification_key

    def _deny(self, event: SecurityEvent, reason: str, **details: Any) -> SecurityDecision:
        self._audit(event, "blocked", reason=reason, **details)
        return SecurityDecision.block(reason)

    def _audit(self, event: SecurityEvent, outcome: str, **details: Any) -> None:
        """Append one decision to the audit log, if one is configured."""
        if self._audit_path is None:
            return
        entry = {
            "time": datetime.now(timezone.utc).isoformat(),
            "entity": event.local_entity,
            "point": event.point.value,
            "component": event.component,
            "peer": event.peer,
            "outcome": outcome,
            **details,
        }
        with self._audit_lock:
            self._audit_path.parent.mkdir(parents=True, exist_ok=True)
            with self._audit_path.open("a", encoding="utf-8") as log:
                log.write(json.dumps(entry, default=str) + "\n")
