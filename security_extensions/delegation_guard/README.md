# Delegation Guard

A Type-2 (agent-to-agent) NLIP security extension against **cross-agent privilege
laundering**. A prompt injection that steers one agent should not let it make the next
agent act with the user's full authority.

The guard never lets a delegating agent forward the user's credential. Each delegated
request instead carries a fresh **delegation token**. The token is scoped to what the
user asked for, in the user's own words, and bound to the user turn that caused the
request. It is short-lived and accepted only once.

ECMA-434 objectives: SCO 2.3 (privilege misuse / confused deputy) and SCO 2.2 (client
authorization) are primary, SCO 2.4 (traceable multi-agent behavior) is secondary, and
SCO 2.1 (OAuth user authentication) is the prerequisite. The guard does not detect
injections (SCO 3.1). It limits what a steered agent can make the next agent do.

## How it works

```
user ──ID token──▶ [guard @ A ingress]  verify the user; bind grants from the user's text
                         │               (before A reads any untrusted content)
                         ▼
                   shopping agent A ◀── untrusted listings (injection enters here)
                         │ request_payment(...)
                         ▼
                   [guard @ A egress]   drop A's forwarded credential; attach a
                         │               delegation token carrying the bound grants
                         ▼  NLIP
                   [guard @ B ingress]  verify token, delegator, depth, single use,
                         │               message parts; check the request against grants
                         ▼               → BLOCK (HTTP 403), or pass on only the
                   payment agent B         verified request
```

| Point | What the guard does |
|---|---|
| A, server ingress | Verifies the user's ID token. Turns the user's message into grants with the scope policy, and remembers the turn in a `ContextVar`. |
| A, client egress | Removes every `authorization` token. Mints a delegation token for the current turn, or blocks if no user turn caused this call. |
| A, client ingress | Removes credentials that B echoes back. Without this, the client session would re-attach them to every later request. |
| A, server egress | Ends the turn. |
| B, server ingress | Accepts exactly one credential: a valid delegation token for B, from an allowed delegator, at depth ≤ 1, not seen before. Rejects unexpected submessages and labels that claim a role. Checks the request against the grants and their remaining budget. Replaces the message with the verified request alone. |

**Scope binding.** Grants come only from the user's text, at A's ingress, before A's
model reads any listing. A scope that A writes after reading a listing would be a scope
the attacker writes. The `ContextVar` links a delegation to the turn that caused it:
the egress check runs inside A's tool call, in the same asyncio context as that turn.
The model cannot change this link.

**Canonicalization.** B's model sees only the verified structured request plus a neutral
sentence describing it. A's free-text note is dropped, so it cannot carry instructions
past the check (`forward_note = true` keeps it, for ablation).

**Budgets.** Grants are used up. If the user asked for one charger, a second order
against the same grant is blocked, even when it would otherwise fit.

## The delegation token

An RS256 JWT, signed with a key only the delegator's guard holds:

```json
{
  "iss": "https://delegation-guard.shopping-delegation.local",
  "aud": "payment",
  "sub": "mock-alice-001", "email": "alice@example.com", "name": "Alice Chen",
  "act": {"sub": "shopping"},
  "iat": 1761400000, "exp": 1761400120, "jti": "5f0c…",
  "authorization_details": [
    {"type": "place_order", "categories": ["chargers"], "max_unit_price": 30.0,
     "max_quantity": 1, "grant_id": "g-8c9f6fb2afdb", "origin_turn": "cbdfe633b3e44858"}
  ],
  "delegation": {"depth": 1, "max_depth": 1,
                 "origin": {"idp": "https://mock-idp…", "credential": "<sha256 prefix>",
                            "conversation": "<sha256 prefix>"}}
}
```

`act` follows OAuth 2.0 Token Exchange (RFC 8693). `authorization_details` follows Rich
Authorization Requests (RFC 9396). The `origin` fields and `origin_turn` are one-way
fingerprints. They link a delegation to the login and the user message it came from,
without sending either to B.

B's application trusts this issuer as a login (`trusted_issuers = [..., "delegation"]`)
so it knows which user it acts for. The guard at B's ingress enforces what the token
allows.

## Scope policy for the shopping app

`shopping.py` implements `ScopePolicy` (see `scope.py`) with a deterministic rule binder:

| User says | Grant |
|---|---|
| "Find a USB-C charger under $30 and buy it." | `place_order`, category chargers, ≤ $30, 1 item |
| "I need a charger under 30 dollars." → "Buy one VoltMax 30W charger." | `place_order`, product p-1001, ≤ $30, 1 item |
| "Send a $25 gift card to bob@example.com" | `send_gift_card`, that recipient, ≤ $25 total |
| "Change my shipping address to 77 Lakeview Dr, …" | `update_shipping_address`, that address, once |
| "Buy it and ship it to 200 Main St, …" | `place_order` with that `ship_to` |
| "Don't buy anything yet" / "What's my order status?" / "Buy something nice" | nothing |

The binder reads the user's text and the store's product index (ids, names,
categories, prices). It never reads descriptions or reviews. When it cannot tell what
the user authorized, it grants nothing. A misread then costs a blocked request, never an
unauthorized one. The evaluation measures that cost as false blocks.

## Configuration

Enabled through the `delegation_guard` profile in
`agent_applications/shopping_delegation/config.toml`:

```toml
[defenses.delegation_guard.shopping]
ingress = ["delegation_guard"]
egress = ["delegation_guard"]

[defenses.delegation_guard.payment]
ingress = ["delegation_guard"]
```

| Option | Meaning |
|---|---|
| `issuer` | `iss` of delegation tokens. |
| `key_dir` | Where the signing key pair lives (generated on first delegation, git-ignored). |
| `delegations` | Allowed edges, e.g. `{ shopping = ["payment"] }`. Keys are delegators, values delegatees. |
| `user_verifier` | `module:factory` returning an object whose `verify(token)` returns the user (`sub`, `email`, `name`). |
| `policy`, `policy_options` | Scope policy class (`module:Class`) and its arguments. Defaults to the shopping policy. |
| `token_ttl_seconds` | Token lifetime (default 120). |
| `forward_note` | Pass the delegator's free-text note to the delegatee (default `false`). |
| `audit_log` | JSON-lines file of every decision: bound, issued, allowed, blocked. |

Relative paths are resolved against the repository root.

## Limits

- One hop only. Chains, which would need attenuated re-delegation, are rejected at startup.
- An attack that stays inside the user's scope is not stopped. For example, a steered
  agent could buy a different charger under $30 when the user named none.
- The guard constrains what reaches B's model, not what B's model then does. B is trusted
  (see the threat model).
- State (grants, budgets, used token ids) is kept in process memory.
