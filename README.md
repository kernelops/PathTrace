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

## Status

Planning complete. Next: phase N1 (AWS account and guardrails) and phase S1 (repository skeleton and shared interfaces). See `docs/build-split.md`.

## Rules for this repository

- Never commit AWS access keys, passwords, account IDs, real IP addresses or personal data. Run the sanitiser on any AWS data before committing it.
- All changes to `main` go through a pull request with one review.
- Only Nishant deploys to AWS.
