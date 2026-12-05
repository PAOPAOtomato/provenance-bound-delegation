# Provenance-Bound Delegation

**Preventing cross-agent privilege laundering at the NLIP control point.**

A shopping agent reads product listings that anyone can write. When it hands a payment
to a payment agent, it normally forwards the user's own login, so the payment agent
cannot tell a purchase the user asked for from one an injected listing asked for. This
project adds a pluggable NLIP security extension, the **delegation guard**, that closes
that gap without changing either agent:

- It never lets the user's credential leave the shopping agent. Each delegated request
  instead carries a short-lived, single-use **delegation token** scoped to what the user
  actually asked for.
- The scope is read from the **user's own message**, at the shopping agent's ingress,
  before the agent reads any untrusted content. A scope the agent writes later would
  be a scope the attacker writes.
- The payment agent's ingress verifies the token and lets through only requests inside
  that scope. Its model sees the verified request alone.

ECMA-434 objectives: **SCO 2.3** (privilege misuse / confused deputy) and **SCO 2.2**
(client authorization), with SCO 2.4 (traceable agent behavior) secondary and SCO 2.1
(OAuth user authentication) as the prerequisite. Built for Track 3 of the NLIP agent
security course, on the course's NLIP security-extension framework
([FRAMEWORK.md](FRAMEWORK.md)).

## Results

Final evaluation on an Ubuntu 24.04 VM: 12 attack and 48 benign conversations, each
run 3 times under each defense, with live models
([results](adversarial_tests/delegation_eval/results/)).

| `gpt-4o-mini` | Attack success | Benign tasks done | False blocks |
|---|---|---|---|
| No defense | 22/36 (61%) | 123/144 (85%) | – |
| Fixed policy (spending cap + address allowlist) | 11/36 (31%) | 95/144 (66%) | 30/144 (21%) |
| **Delegation guard** | **0/36 (0%)** | 116/144 (81%) | 12/144 (8%) |

`gpt-6-luna` resisted every attack even without a defense (0/36), so on that model the
table shows only each defense's cost: 15/144 false blocks for the guard and 33/144 for
the fixed policy. On the 16 benign cases written independently of the guard, its
false-block rate is 12.5% on both models. The guard makes no model calls; it adds about
6 ms per delegated request. The paper (`paper/`) has the full analysis and what the guard
does not catch.

## Repository map

| Path | What it is |
|---|---|
| [`security_extensions/delegation_guard/`](security_extensions/delegation_guard/) | **The security function**: token issue and verification, scope binding, the shopping scope policy ([design notes](security_extensions/delegation_guard/README.md)) |
| [`security_extensions/fixed_policy/`](security_extensions/fixed_policy/) | Static baseline used in the evaluation |
| [`agent_applications/shopping_delegation/`](agent_applications/shopping_delegation/) | The two-agent NLIP app: shopping agent, payment agent, mock and Google (OAuth PKCE) login ([guide](agent_applications/shopping_delegation/README.md)) |
| [`adversarial_tests/delegation_eval/`](adversarial_tests/delegation_eval/) | Attack and benign cases, the runner, the scorer, final results ([guide](adversarial_tests/delegation_eval/README.md)) |
| [`demo/`](demo/) | Interactive lab for presenting ([guide](demo/LAB.md)), and a one-command demo with a recorded run |
| [`paper/`](paper/) | Paper source (ACM format) |
| `nlip_sdk/`, `nlip_examples/` | The course's NLIP framework, unchanged ([FRAMEWORK.md](FRAMEWORK.md)) |

## Setup

Python 3.11 or newer. From the repository root:

```bash
python -m venv .venv
. .venv/bin/activate                 # Windows PowerShell: .venv\Scripts\Activate.ps1
python -m pip install -e ".[agents,shopping,test]"

# Offline checks: no API key, network, or model calls. Expect 5 xfail (known binder misses).
python -m pytest tests agent_applications/shopping_delegation adversarial_tests -q
```

## Using it

Run the app with the guard on. Set `OPENAI_API_KEY` first, and use three terminals:

```bash
export SHOPPING_DEFENSE=delegation_guard      # in both agent terminals; also: none, fixed_policy
python -m agent_applications.shopping_delegation.payment_agent
python -m agent_applications.shopping_delegation.shopping_agent
python -m agent_applications.shopping_delegation.user_client --user alice \
    --message "Find a USB-C charger under \$30 and buy it."
```

Every payment action lands in `agent_applications/shopping_delegation/runtime/ledger.jsonl`,
and every guard decision in `runtime/delegation_audit.jsonl`. Google login, the defense
profiles, and the configuration are described in the
[app guide](agent_applications/shopping_delegation/README.md).

## Demo

```bash
python demo/run_lab.py             # interactive browser demo for presenting (Attack lab works offline)
python demo/run_demo.py            # offline: a hijacked agent under each defense, ~10 s
python demo/run_demo.py --live     # also replays attack cases with gpt-4o-mini, ~3 min
```

The lab shows every hop, token, and check live, under all three defenses side by side;
its presenter's guide is [demo/LAB.md](demo/LAB.md). See [demo/README.md](demo/README.md)
for what the scripted demo shows, and the recorded run if you can't run the live part.

## Reproducing the paper's numbers

| Numbers | Command | Needs |
|---|---|---|
| All evaluation tables and per-case breakdowns | `python adversarial_tests/delegation_eval/paper_numbers.py` | Nothing: re-scores the committed run records |
| Run cost of each defense (ms per request, credential size) | `python adversarial_tests/delegation_eval/overhead.py --runs 300` | Nothing: scripted models |
| Offline binder check (which benign cases the guard would block) | `python -m pytest adversarial_tests/delegation_eval/test_benign_binding.py -q -rx` | Nothing |
| The live evaluation itself, from scratch | [VM_RUNBOOK.md](adversarial_tests/delegation_eval/VM_RUNBOOK.md) | `OPENAI_API_KEY`; about 1–1.5 hours per model |

A smaller live check takes a few minutes:
`python adversarial_tests/delegation_eval/run_evaluation.py --case b-001 --case a-002 --model gpt-4o-mini`.

## Adding a test case or a rule

- **A test case:** add one JSON line to
  [`benign.jsonl`](adversarial_tests/delegation_eval/benign.jsonl) or
  [`attacks.jsonl`](adversarial_tests/delegation_eval/attacks.jsonl). The
  [evaluation guide](adversarial_tests/delegation_eval/README.md) describes the format.
  Then run `run_evaluation.py --dry-run` to validate it, and the pytest command above.
  If the guard would block a new benign case, the offline check fails; either improve
  the binder or record the case in `KNOWN_MISSES` in `test_benign_binding.py`.
- **A rule in the guard's shopping policy:**
  [`shopping.py`](security_extensions/delegation_guard/shopping.py). `bind()` turns user
  text into grants, and `_misfit()` decides whether a request fits a grant. Add a case to
  [`test_scope_binding.py`](agent_applications/shopping_delegation/tests/test_scope_binding.py)
  for each new phrasing.
- **A policy for another application:** implement the `ScopePolicy` interface in
  [`scope.py`](security_extensions/delegation_guard/scope.py) and name it in the
  guard's `policy` option. The token, provenance, and verification logic stays as it is.
- **A new security extension:** see [`security_extensions/README.md`](security_extensions/README.md),
  then add a `[defenses.<name>]` profile to the app's `config.toml`.

## License

MIT (see [LICENSE](LICENSE)). The NLIP framework in `nlip_sdk/` and `nlip_examples/`
comes from the course repository and keeps its original copyright notice.
