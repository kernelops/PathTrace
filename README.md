# PathTrace

Attack-path provenance, alert correlation and verified remediation for AWS.

PathTrace reads one AWS account's configuration and logs, draws them as a graph of identities, networks, compute and data, and finds every route an attacker could take to sensitive data. For each route it names the change that created it (who, when, from where), joins live alerts to it, and proposes a fix that is checked on a copy of the account before a person approves it. A serverless pipeline inside AWS contains the fastest threats automatically.

Built and tested on a free-tier AWS account.

## Documents

| File | What it is |
|---|---|
| [docs/PathTrace_Detailed_Project_Plan.pdf](docs/PathTrace_Detailed_Project_Plan.pdf) | Full project plan: architecture, AWS services, lab design, evaluation, cost |
| [docs/build.md](docs/build.md) | Build guide: what to build in each phase and how |

## Getting started (no AWS needed)

```bash
git clone https://github.com/kernelops/PathTrace.git && cd PathTrace
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pre-commit install
make test
```

Python 3.12 or newer. CI runs on 3.12 and 3.13 with no AWS credentials.

## Repository layout

```
infra/             Terraform and SAM
  bootstrap/         state bucket, guardrails, PathTrace's own roles
  lab/               vulnerable, clean and near-miss labs (envs/*.tfvars select one)
  telemetry/         CloudTrail, evidence bucket, Flow Logs, Config, Athena
  response/          SAM template for the response plane
src/pathtrace/     Python package
  schemas/ interfaces.py        shared data contracts and interfaces
  collect/                      collectors, sweeper
  normalise/ posture/           event normaliser, posture checks
  iam_eval/                     IAM policy evaluator
  graph/ paths/                 graph, path search, risk score, min cut
  provenance/                   provenance engine
  detect/                       detection rules engine
  respond/                      Lambda handlers for the response plane
  enrich/ correlate/            OTX enrichment, alert correlation
  patch/ verify/                patch format, verifier
  agent/                        LangGraph agent
  dashboard/ report/            dashboard, reports
rules/             detection rules (YAML) and posture check metadata
attacks/           attack scripts for the planted paths (run only against your own lab)
labs/              answer key and replay set (ground truth for evaluation)
data/fixtures/     sanitised AWS data used by tests (raw snapshots are never committed)
tests/             unit, golden, scenario, attack and injection tests; fakes for each interface
eval/              experiments and metrics
scripts/           sanitiser, pattern checker
docs/              plan, build guide, evidence, report
```

## Status

Early development. The project structure is in place; implementation is under way.

## Safety

- The lab contains deliberately vulnerable resources. Build and attack it only in an AWS account you own.
- Never commit AWS access keys, passwords, account IDs, real IP addresses or personal data. Run `scripts/sanitise.py` on any AWS data before committing it.
