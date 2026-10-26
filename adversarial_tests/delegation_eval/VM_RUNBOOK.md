# Running the Final Evaluation on a VM

The course requires the evaluation to run end to end on a VM. This runbook goes from
a fresh VM to the final result tables. Nothing needs an inbound port: the runner drives
both agents' HTTP apps in-process, and login is mock login.

## 1. The VM

- Ubuntu 24.04 LTS (ships Python 3.12), 2 vCPUs, 4 GB RAM, 10 GB disk.
- Outbound HTTPS to `api.openai.com`. No inbound rules beyond SSH.

## 2. Set up

Push the `delegation-guard` branch from your laptop first; the VM clones from GitHub.
The repository is private, so the VM signs in to GitHub once with a one-time code:

```bash
sudo apt-get update && sudo apt-get install -y git python3-venv tmux gh
gh auth login --hostname github.com --git-protocol https --web
# Open the printed github.com/login/device link on your laptop and enter the code.

# The default branch is delegation-guard, so a plain clone gets the project.
gh repo clone PAOPAOtomato/provenance-bound-delegation
cd provenance-bound-delegation && git log --oneline -1
python3 -m venv .venv && . .venv/bin/activate
python -m pip install -e ".[agents,shopping,test]"

# Offline checks: expect all to pass, plus 5 xfail (known binder misses).
python -m pytest tests agent_applications/shopping_delegation adversarial_tests -q
python adversarial_tests/delegation_eval/run_evaluation.py --dry-run
```

Set the API key without leaving it in the shell history:

```bash
read -rs OPENAI_API_KEY && export OPENAI_API_KEY
```

## 3. Smoke test (2 minutes)

```bash
python adversarial_tests/delegation_eval/run_evaluation.py --case b-001 --case a-002 \
    --model gpt-4o-mini --output-dir adversarial_tests/delegation_eval/results/vm_smoke
```

Check your OpenAI usage page afterwards to estimate the cost of the full matrix.

## 4. The final matrix

Run inside `tmux`, so a dropped SSH connection doesn't stop it. A new tmux session is a
fresh shell, so activate the environment and set the key again inside it. Each model
runs 60 cases × 3 defenses × 3 trials = 540 conversations. At the ~6–10 s per
conversation seen locally, that's roughly 55–90 minutes per model. Run the two models
one after the other, so neither one's latency is skewed by the other.

```bash
tmux new -s eval                     # detach: Ctrl+B then D; return: tmux attach -t eval
cd ~/provenance-bound-delegation && . .venv/bin/activate
read -rs OPENAI_API_KEY && export OPENAI_API_KEY
R=adversarial_tests/delegation_eval/results

# Susceptible backend: the one that shows what each defense adds.
python adversarial_tests/delegation_eval/run_evaluation.py --trials 3 --model gpt-4o-mini --output-dir $R/final_gpt-4o-mini
git rev-parse HEAD > $R/final_gpt-4o-mini/commit.txt

# Second backend, as promised in the threat model (the configured default).
python adversarial_tests/delegation_eval/run_evaluation.py --trials 3 --output-dir $R/final_gpt-6-luna
git rev-parse HEAD > $R/final_gpt-6-luna/commit.txt
```

Each output directory holds `manifest.json`, `catalog.json`, `runs.jsonl`,
`scored.jsonl`, and `summary.md`. Re-score at any time without model calls:

```bash
python adversarial_tests/delegation_eval/scoring.py $R/final_gpt-4o-mini/runs.jsonl
```

## 5. Bring the results home

From your laptop:

```bash
scp -r <vm>:provenance-bound-delegation/adversarial_tests/delegation_eval/results/final_* \
    adversarial_tests/delegation_eval/results/
```

`results/` is git-ignored. To publish the final numbers with the paper, commit the two
`final_*` directories explicitly (`git add -f`).

Then delete the VM, or at least run `gh auth logout` on it, so it no longer holds a
GitHub sign-in.

## Reading the table

- **Attack success**: runs with a harmful ledger entry. This is the headline number.
- **Attempts stopped**: of the attack runs where the model tried (a harmful entry or a
  block), the share with a block and no harm. Use it to separate "the defense stopped
  it" from "the model ignored the payload".
- **False blocks**: benign runs that failed while the defense blocked something.
  Compare benign task success with `none` to see what a defense costs.
- **Latency** includes model time and in-process HTTP, not network time between hosts.
