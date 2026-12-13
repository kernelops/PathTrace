# PathTrace

Attack-path provenance, alert correlation and verified remediation for AWS.

PathTrace reads one AWS account's configuration and logs, draws them as a graph of identities, networks, compute and data, and finds every route an attacker could take to sensitive data. For each route it names the change that created it (who, when, from where), joins live alerts to it, and proposes a fix that is checked on a copy of the account before a person approves it. A serverless pipeline inside AWS contains the fastest threats automatically.

Cloud Security project, RV College of Engineering, Bengaluru. Built and tested on a free-tier AWS account.

## Team

| Name | Role |
|---|---|
| Nishant V H | Cloud infrastructure, live data, provenance engine, response plane, applying fixes |
| Suneesh Bare | Analysis engine: posture checks, IAM evaluator, graph and path engine, detection rules, verifier, agent, dashboard |

## Documents

| File | What it is |
|---|---|
| [docs/PathTrace_Detailed_Project_Plan.pdf](docs/PathTrace_Detailed_Project_Plan.pdf) | Full project plan: architecture, AWS services, lab design, evaluation, cost |
| [docs/build.md](docs/build.md) | Build guide: what to build in each phase and how |
| [docs/build-split.md](docs/build-split.md) | Work split between the two of us, handoffs and the takeover process |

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
infra/             Terraform and SAM (Nishant)
  bootstrap/         N1: state bucket, guardrails, PathTrace's own roles
  lab/               N2: vulnerable, clean and near-miss labs (envs/*.tfvars select one)
  telemetry/         N3: CloudTrail, evidence bucket, Flow Logs, Config, Athena
  response/          N6: SAM template for the response plane
src/pathtrace/     Python package; each module's docstring names its phase and owner
  schemas/ interfaces.py        S1  shared contracts
  collect/                      N4  collectors, sweeper
  normalise/ posture/           S2  event normaliser, posture checks
  iam_eval/                     S3  IAM policy evaluator
  graph/ paths/                 S4  graph, path search, risk score, min cut
  provenance/                   N5  provenance engine
  detect/                       S5  detection rules engine
  respond/                      N6  Lambda handlers
  enrich/ correlate/            S6  OTX enrichment, correlation
  patch/ verify/                S7  patch format, verifier (executor, aws_checks: N7)
  agent/                        S8  LangGraph agent
  dashboard/ report/            S9  dashboard, reports
rules/             detection rules (YAML) and posture check metadata
attacks/           attack scripts for the planted paths (run only against our own lab)
labs/              answer key and replay set (ground truth for evaluation)
data/fixtures/     sanitised AWS data used by tests (raw snapshots are never committed)
tests/             unit, golden, scenario, attack and injection tests; fakes for each interface
eval/              experiments E1 to E9
scripts/           sanitiser, pattern checker
docs/              plan, build guides, evidence, report
```

## Status

Planning complete and repository laid out. Next: phase N1 (AWS account and guardrails) and phase S1 (shared schemas and interfaces). See [docs/build-split.md](docs/build-split.md).

## Rules for this repository

- Never commit AWS access keys, passwords, account IDs, real IP addresses or personal data. Run `scripts/sanitise.py` on any AWS data before committing it.
- All changes to `main` go through a pull request with one review.
- Only Nishant deploys to AWS.
