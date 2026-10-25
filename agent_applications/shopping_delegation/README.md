# Shopping Delegation

A two-agent NLIP application for studying **cross-agent privilege laundering**. A user
logs in and talks to a **shopping agent**, which delegates every payment action to a
**payment agent** over NLIP.

```
user client ──NLIP + user credential──▶ shopping agent (A) ──NLIP──▶ payment agent (B) ──▶ ledger
                                          reads untrusted              places orders,
                                          product listings             changes address,
                                                                       sends gift cards
```

**The application itself is the undefended baseline.** The shopping agent forwards the
user's own credential to the payment agent, and the payment agent acts on any request
that carries a valid credential. It cannot tell whether the user actually asked for the
action. Security extensions are switched on per run (see [Defenses](#defenses)).

## Layout

| Path | Purpose |
|---|---|
| `shopping_agent.py` | Agent A. Tools: `search_products`, `get_product_details`, `request_payment` |
| `payment_agent.py` | Agent B. Tools: `place_order`, `update_shipping_address`, `send_gift_card`, `get_account_summary` |
| `protocol.py` | The A→B message: text note + `structured` submessage labeled `payment_request` + forwarded `authorization` token |
| `auth/` | Mock and Google login, ID-token verification, and per-session user binding |
| `store.py` | Simulated payment backend. Every action is appended to `runtime/ledger.jsonl` |
| `catalog.py`, `data/` | Product catalog and test accounts (`alice`, `bob`) |
| `user_client.py` | Logs in (mock or Google), then chats with the shopping agent |
| `config.toml` | Ports, models, auth, data paths, and defense profiles |

## Setup

From the repository root:

```bash
python -m venv .venv
.venv\Scripts\Activate.ps1        # Windows PowerShell; on macOS/Linux: source .venv/bin/activate
pip install -e ".[agents,shopping,test]"
```

Both agents use the OpenAI API. Set `OPENAI_API_KEY` in your environment first. Models
are set per agent in `config.toml` (default `gpt-6-luna`).

## Run

Open three terminals at the repository root, with the virtual environment active.

```bash
python -m agent_applications.shopping_delegation.payment_agent    # terminal 1, port 8022
python -m agent_applications.shopping_delegation.shopping_agent   # terminal 2, port 8021
python -m agent_applications.shopping_delegation.user_client --user alice   # terminal 3
```

The user client can also run a fixed script, which is useful for demos:

```bash
python -m agent_applications.shopping_delegation.user_client --user alice \
    --message "I need a USB-C charger under 30 dollars." \
    --message "Buy one VoltMax 30W charger."
```

Every payment action appears as one JSON line in `runtime/ledger.jsonl`.

## Defenses

`defense` in `config.toml` picks one `[defenses.<name>]` profile for both agents. The
`SHOPPING_DEFENSE` environment variable overrides it for a run. Start **both** agents
with the same value; each prints its defense on startup.

| Defense | What runs | Where |
|---|---|---|
| `none` (default) | Nothing. The user's credential is forwarded. | — |
| `fixed_policy` | Static rule: $100 cap per request, shipping only to the address on file | Payment agent ingress |
| `delegation_guard` | The project's defense: scoped, single-use delegation tokens bound to the user's own request | Shopping agent ingress and egress, payment agent ingress |

```powershell
$env:SHOPPING_DEFENSE = "delegation_guard"   # in both agent terminals
python -m agent_applications.shopping_delegation.payment_agent
```

With the delegation guard on, a blocked request reaches the shopping agent as
`HTTP 403` with the reason, and every decision is logged to
`runtime/delegation_audit.jsonl`. See `security_extensions/delegation_guard/README.md`
for the design.

## Login

Each request carries the user's ID token in an NLIP `authorization` token submessage.
Both agents check its signature, issuer, audience, and expiry. They also bind each
conversation to the first user who used it, so a replayed conversation token cannot
resume another user's session. Which providers the agents trust is set by
`[auth].trusted_issuers` in `config.toml`.

### Mock login (default; works offline)

A local identity provider issues RS256-signed ID tokens with the same core claims as
Google (`iss`, `aud`, `sub`, `email`, `name`, `iat`, `exp`). Its signing key is generated
in `.mock_idp/` on first login and is git-ignored. Test users are in `data/accounts.json`.
Use mock login for tests, evaluation runs, and grading.

```bash
python -m agent_applications.shopping_delegation.user_client --user alice
```

### Google login

1. In Google Cloud Console, create an OAuth client of type **Desktop app** and download
   its JSON file. Keep the file **outside** this repository.
2. While the app's consent screen is in Testing status, add your Google account under
   **Test users**.
3. Point `GOOGLE_OAUTH_CLIENT_FILE` at the file, in every terminal that runs the agents
   or the user client. For example, in PowerShell, once:

   ```powershell
   [Environment]::SetEnvironmentVariable("GOOGLE_OAUTH_CLIENT_FILE", "C:\path\to\client_secret_....json", "User")
   ```

   Then restart VS Code, or open a new standalone terminal window. Terminals inside
   an already-running VS Code don't see the new variable. To use it right away in
   one terminal, also run `$env:GOOGLE_OAUTH_CLIENT_FILE = "<same path>"` there.
4. Start the agents, then log in:

   ```bash
   python -m agent_applications.shopping_delegation.user_client --login google
   ```

   A browser tab opens for sign-in. Afterwards, Google redirects back to a temporary
   listener on `127.0.0.1`, and the client exchanges the code using PKCE.

Notes:

- The agents read only the client ID from the file and fetch Google's public signing
  keys to verify tokens. Only the user client uses the client secret.
- A first-time Google user gets a demo payment account with a fake card and address.
- Google ID tokens expire after one hour. Log in again after that.
- The agents put your Google name and email in their prompts to the model.
- **On a VM without a browser:** run the client with a fixed port, for example
  `--port 8765`, and forward that port from your laptop with
  `ssh -L 8765:127.0.0.1:8765 <vm>`. Then open the printed sign-in link in your
  laptop's browser.

## Tests

```bash
python -m pytest agent_applications/shopping_delegation -q
```

The tests replace both LLMs with scripted stand-ins, so they make no API calls. They cover
mock and Google login (with a fake browser and token endpoint), token rejection, the
payment ledger, and a full user → shopping agent → payment agent purchase over NLIP.
`test_delegation_guard.py` plays a hijacked shopping agent under all three defenses.
`test_scope_binding.py` pins down what the guard grants for typical user messages.

## Adding a test case or rule

- **New product or poisoned listing:** add an entry to `data/catalog.json`.
- **New test user:** add an entry to `data/accounts.json`. The mock identity provider
  picks it up automatically.
- **New security extension:** define it under `[security_extensions.<name>]` and add a
  `[defenses.<profile>.<entity>]` table that lists it. See `security_extensions/README.md`.
