# PathTrace

Attack-path provenance, alert correlation and verified remediation for AWS.

Cloud scanners list misconfigurations. PathTrace finds the **routes** an attacker could take to sensitive data by chaining them. It reads one AWS account's configuration and logs, draws them as a graph of identities, networks, compute and data, and finds every route from an entry point (the internet, a leaked key, an outside account) to the data. For each route it:

- names the change that created it: who, when, from where (CloudTrail evidence);
- joins live alerts to it and re-scores it;
- proposes the cheapest fix and **checks it on a copy of the account** before a person approves it (the path is gone, nothing new opens, normal use still works, AWS's own policy checks agree);
- applies the fix as a tightly scoped role, with an undo record saved first.

A serverless pipeline inside AWS (EventBridge, Lambda, Step Functions) contains the fastest threats on its own, within about a minute, behind a kill switch.

Built and tested on a free-tier AWS account (region ap-southeast-2).

## How it fits together

```
 YOUR LAPTOP                                   AWS (ap-southeast-2)
 pathtrace (Python, offline analysis)          bootstrap : roles, guardrails, budgets
   collect    ── read-only role ─────────────▶ lab       : the deliberately vulnerable target (up only while testing)
   provenance ── Athena / CloudTrail ────────▶ telemetry : CloudTrail, Flow Logs, Athena, Config
   apply/undo ── scoped fix role ────────────▶ response  : EventBridge + Step Functions + Lambda, fixes threats on its own
   dashboard  (127.0.0.1 only)
```

The analysis runs on your laptop against saved snapshots. Only the response plane runs in AWS by itself, because it has to react within a minute.

## Documents

| File | What it is |
|---|---|
| [docs/walkthrough.md](docs/walkthrough.md) | **Start here.** What the project is, what runs where, every AWS service and why, every dashboard page, a presentation script |
| [docs/dashboard-guide.md](docs/dashboard-guide.md) | Every dashboard page in plain words, and the order to present them |
| [docs/aws-tour.md](docs/aws-tour.md) | What to open in the AWS console, what to say at each stop, and every AWS configuration |
| [docs/demo.md](docs/demo.md) | Day-before commands and the live demo steps |
| [docs/aws-account-notes.md](docs/aws-account-notes.md) | What the Free plan blocks and what we used instead |
| [docs/PathTrace_Detailed_Project_Plan.pdf](docs/PathTrace_Detailed_Project_Plan.pdf) | Full plan: architecture, AWS services, lab design, evaluation, cost |
| [docs/build.md](docs/build.md) | Build guide: what to build in each phase and how |
| [docs/ownership.md](docs/ownership.md) | Who built which phase |

## Getting started (no AWS needed)

```bash
git clone https://github.com/kernelops/PathTrace.git && cd PathTrace
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev,dashboard]"
make test                  # about 2,400 tests, no AWS, no credentials
make dashboard             # the web dashboard on built-in demo data: http://127.0.0.1:8501 (needs no Node)
```

Python 3.12 or newer. CI runs on 3.12 and 3.13 with no AWS credentials.

The demo data lets you see everything without an AWS account: attack paths, verified fixes, provenance, response runs.

## Running it against AWS

You need an AWS account you own, the AWS CLI, Terraform and SAM. Bootstrap once (`infra/bootstrap/README.md`), then:

```bash
. scripts/deployer_env.sh                 # temporary credentials, asks for your MFA code
make telemetry-up                         # CloudTrail, evidence bucket, Athena
make response-up SAMARGS="--parameter-overrides AlertEmail=you@example.com"
make up ENV=vuln && make seed             # the vulnerable lab (ENV=clean or nearmiss for the controls)

. scripts/reader_env.sh
make collect ENV=vuln                     # snapshot of the account (read-only)
scripts/render_replay.sh                  # normal use of the lab, for the verifier
make fix ENV=vuln                         # verified fixes for the riskiest paths (offline)

. scripts/apply_env.sh
make apply PATCH=data/bundles/<fix>/patch.json     # apply one; make undo UNDO=data/undo/<fix>.json reverses it

make live-dashboard                       # your results in the dashboard: http://127.0.0.1:8501
. scripts/deployer_env.sh && make down ENV=vuln    # tear the lab down when finished
. scripts/reader_env.sh && make sweep              # lists anything still billing
```

Run `make help` for every target. The lab is torn down after each session and rebuilt in about five minutes.

## The dashboard
A React web app with nine pages and a light and a dark theme (the Light, Dark and System switch is at the top right; System, the default, follows your operating system's colour scheme and changes with it while the page is open; your choice is remembered). `make dashboard` opens the demo data, `make live-dashboard` your own results. Both serve **http://127.0.0.1:8501**.
| Page | Shows |
|---|---|
| Overview | counts by severity, score and CIS charts, the riskiest paths, trend across scans, spend |
| Findings | 25 posture checks (15 map to specific CIS AWS Foundations controls), sortable and filterable table with every field, evidence, CSV and JSON export |
| Attack paths | every path merged into one interactive block diagram (drag, zoom, search, filter, click to trace), the ranked list, one path's chain, score and fix |
| Provenance | who made each link of a path possible, the CloudTrail event, and how sure we are |
| Verification | the V0 to V6 checks for a fix, the patch, the path before and after, the evidence bundle |
| Alerts | detection alerts on a timeline, joined to the attack paths they touch, with the before and after path score |
| Response | what the response plane did on its own, MTTD and MTTR distributions, Approve, Deny and Undo |
| Auto-response | the second mechanism drawn as a pipeline: EventBridge, Step Functions and the remediation Lambdas that patch the account on their own, with the timing of each step (medians of all runs, or one chosen run's own times and route), the rules, the safeguards and the approval queue |
| MITRE ATT&CK | the IaaS matrix (ATT&CK v20.1) coloured by what PathTrace detects, checks and finds, coverage, gaps and a drawer per technique with its sources |
The page and the API listen on `127.0.0.1` only. Nothing is loaded from the internet. Account text is always shown as plain text. Approve and Undo are the only buttons that change AWS: each asks for a fresh MFA code and works only as the scoped fix role.
The built app is committed in `src/pathtrace/web/static/`, so `pip install -e ".[dashboard]"` is enough to run it. Node 22 is only needed to change the UI: `make ui-install`, `make ui-dev`, `make ui-build`, `make ui-check` (see `ui/README.md`). The old Streamlit dashboard is still there as `pathtrace dashboard --legacy`.
## Repository layout

```
infra/             Terraform and SAM
  bootstrap/         state bucket, guardrails, PathTrace's own roles, budgets
  lab/               vulnerable, clean and near-miss labs (envs/*.tfvars select one)
  telemetry/         CloudTrail, evidence bucket, Flow Logs, Config, Athena
  response/          SAM template for the response plane
src/pathtrace/     Python package
  schemas/ interfaces.py        shared data contracts and interfaces
  collect/                      collectors (12 services), sweeper
  normalise/ posture/           event normaliser, 25 posture checks
  iam_eval/                     IAM policy evaluator
  graph/ paths/                 graph, path search, risk score, minimum cut
  provenance/                   provenance engine (CloudTrail and Athena)
  detect/                       20 detection rules, compiled to EventBridge patterns
  respond/                      response plane: Lambda handlers, safeguards, undo
  enrich/ correlate/            threat-intelligence enrichment, alert-to-path joining
  patch/ verify/                patch language (14 operations), executor, verifier
  agent/                        LLM agent (Ollama, free APIs, Bedrock); the verifier still decides
  dashboard/ report/            Streamlit dashboard (--legacy), the views the API reuses, HTML and PDF reports
  web/ mitre/                   web API and the built React UI; ATT&CK data, mappings and coverage
ui/                React, Vite and TypeScript source of the dashboard (built into src/pathtrace/web/static/)
rules/             detection rules (YAML), posture check metadata, rules/mitre (ATT&CK data and mappings)
attacks/           attack scripts for the 12 planted paths (run only against your own lab)
labs/              answer key, replay set, assumed-breach list
data/fixtures/     sanitised AWS data used by tests (raw snapshots are never committed)
tests/             unit, golden, scenario, attack and injection tests; fakes for each interface
eval/              experiments and metrics
scripts/           credentials loaders, sanitiser, pattern checker, helpers
docs/              plan, walkthrough, demo and AWS tour, evidence, report
```

## Status

All build phases are implemented and tested offline; the lab, telemetry, collector, provenance, fix application and response plane have been run on a real AWS account. What remains is the evaluation experiments, the comparison with open-source scanners, and the report.

## Safety

- The lab contains deliberately vulnerable resources. Build and attack it only in an AWS account you own.
- Changes to AWS go through one scoped role that can touch only resources tagged `pathtrace:scope=lab`; the response plane starts switched off (kill switch) and every change has an undo record.
- Never commit AWS access keys, passwords, account IDs, real IP addresses or personal data. Run `scripts/sanitise.py` on any AWS data before committing it.
