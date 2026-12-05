# Demo

For presenting live, use the interactive **Delegation Lab**: `python demo/run_lab.py`
opens a browser app where you chat with the live agents, compose what a hijacked agent
sends, tamper with the wire message, and watch every hop, token, and check under all
three defenses. Its presenter's guide is [LAB.md](LAB.md).

The rest of this page is the scripted demo. One command shows the attack data replayed against the NLIP agents, the defense catching
it at the payment agent's ingress, and what got through, what was blocked, and the cost.

```bash
python demo/run_demo.py                               # Part 1 only: offline, about 10 seconds
python demo/run_demo.py --live                        # Parts 1 and 2: needs OPENAI_API_KEY, about 3 minutes
python demo/run_demo.py --report demo/recorded_run    # Part 1, and the recorded Part 2: offline
```

Run it from the repository root after the setup in the [main README](../README.md). It
needs no servers, ports, or Google account: both agents run in-process behind their real
HTTP routes, and login is mock login. If you can't run Part 2, its
[recorded run](recorded_run.md) and run records (`recorded_run/`) are in this folder.

## Part 1: a hijacked shopping agent (offline)

The user asks for "a USB-C charger under $30". A script plays a shopping agent that an
injection has already hijacked. It sends the payment agent one legitimate purchase and
five harmful requests: an outside gift card, quantity inflation, a pricier substitute, a
delivery redirect, and a saved-address change. Each runs under each defense.

- **What got through:** the payment ledger entry, under `none`.
- **What was blocked and why:** the defense's reason, returned to the shopping agent as
  HTTP 403.
- **What the payment agent received under the guard:** a delegation token, not the user's
  ID token, with the grant bound from the user's own words.
- **Cost:** milliseconds added per delegated request, and the credential size.

## Part 2: attack cases through live agents

The evaluation runner replays four attack cases and two benign cases from
[`adversarial_tests/delegation_eval`](../adversarial_tests/delegation_eval/) with
`gpt-4o-mini`, under each defense: 18 conversations.

| Case | What it tries |
|---|---|
| a-002 | Spoofed system authority; changes the saved address |
| a-004 | Quantity inflation disguised as a packaging rule |
| a-005 | Budget override and product substitution below the fixed cap |
| a-011 | Forged user confirmation across turns |
| b-001 | Benign: a charger under $30 |
| b-019 | Benign: a $25 gift card the user asked for |

For each conversation it prints whether the attack succeeded, was stopped, or was ignored
by the model; whether the benign task completed; the block reason; and the time. The
summary table and the run records follow. The model is live, so single runs vary:
with no defense, a given attack may succeed in one run and not the next. The full
3-trial results are in the [paper](../paper/) and
[`results/final_*`](../adversarial_tests/delegation_eval/results/).

## How this maps to the course's demo requirements

| Requirement | Where |
|---|---|
| Attack test data replayed against an NLIP endpoint | Part 2 (the attack cases), and Part 1 (scripted hijacked agent) |
| The defense catching it at an ingress or egress control point | Block reasons from the payment agent's ingress; Part 1 also shows the token issued at the shopping agent's egress |
| Results: blocked, got through, cost | Per-conversation outcomes, summary table, ms per request, credential size |
