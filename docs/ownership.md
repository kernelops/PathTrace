# Who built what

Updated as phases finish or change hands. The report and viva use it.

| Phase | Planned owner | Built by | Status |
|---|---|---|---|
| N1 Account, repo, guardrails | Nishant | Nishant | Done |
| N2 Lab (vuln, clean, nearmiss + 12 attacks) | Nishant | Nishant | Done, all 12 verified on AWS |
| N3 Telemetry | Nishant | Nishant | Done, trail verified logging on AWS |
| N4 Collectors and live data | Nishant | Nishant | Done: 12 plugins, store, sweeper, sanitiser; 25 paths found on the real vuln account |
| N5 Provenance engine | Nishant | Nishant | Done: resolved real edges to CloudTrail actor+event+time on the live vuln account (P5, P10) |
| N6 Response plane | Nishant | | |
| N7 Applying fixes and AWS checks | Nishant | Nishant | Done: executor (14 ops, apply/undo), Access Analyzer + IAM checks (V5/V6), Bedrock provider, wired into the CLI (`apply`, `verify --aws`) |
| N8 Managed services and tool comparison | Nishant | | dropped on free plan; open-source comparison only |
| N9 Live experiments, report, demo | Nishant | | |
| S1 Repo and contracts | Suneesh | Suneesh | Done |
| S2 Normaliser and posture checks | Suneesh | Suneesh | Done |
| S3 IAM evaluator | Suneesh | Suneesh | Done |
| S4 Graph and path engine | Suneesh | Suneesh | Done |
| S5 Detection rules engine | Suneesh | Suneesh | Done |
| S6 Correlation and threat intel | Suneesh | Suneesh | Done |
| S7 Patch format and verifier | Suneesh | Suneesh | Done |
| S8 Agent | Suneesh | Suneesh | Done |
| S9 Dashboard and reports | Suneesh | Suneesh | Done |
| S10 Evaluation analysis and report | Suneesh | Suneesh | Done |
