# PathTrace: Work Split for Two People

**Nishant V H** owns everything in AWS, plus three core parts of the engine. **Suneesh Bare** owns the rest of the engine and the app, and works only on his laptop with no AWS access.

The work is divided into **phases**. Each phase is one separate part of the project, with its own folder, inputs, outputs and "done" checklist. Phases are built against shared interfaces, so either person can pick up the other's phase without rewriting anything. If Suneesh falls behind, Nishant can take over any of Suneesh's phases, finish it, and tell him it is done (see [Taking over a phase](#taking-over-a-phase)).

Phase names start with the owner's letter (N1 to N9 for Nishant, S1 to S10 for Suneesh) so they are not confused with the phase numbers (0 to 11) in `build.md`. Each phase below says which `build.md` phase and steps it covers.

---

## Contents

- [The split in one minute](#the-split-in-one-minute)
- [Ground rules](#ground-rules)
- [Effort balance](#effort-balance)
- [Schedule](#schedule)
- [Shared interfaces](#shared-interfaces)
- [Nishant's phases](#nishants-phases)
- [Suneesh's phases](#suneeshs-phases)
- [Handoffs between you](#handoffs-between-you)
- [Taking over a phase](#taking-over-a-phase)
- [How Suneesh builds and tests without AWS](#how-suneesh-builds-and-tests-without-aws)
- [How Nishant takes code from GitHub to AWS](#how-nishant-takes-code-from-github-to-aws)
- [GitHub workflow](#github-workflow)
- [Meetings](#meetings)
- [Cutting scope](#cutting-scope)
- [Nishant's AWS learning path](#nishants-aws-learning-path)

---

## The split in one minute

| | Nishant | Suneesh |
|---|---|---|
| **Role** | Cloud, live data, provenance, response, live verification | Analysis engine and app |
| **Phases** | N1 Account, repo, guardrails · N2 Lab · N3 Telemetry · N4 Collectors and live data · **N5 Provenance engine** · **N6 Response plane** · **N7 Applying fixes and AWS checks** · N8 Managed services and tool comparison · N9 Live experiments, report, demo | S1 Repo and contracts · S2 Normaliser and posture checks · **S3 IAM evaluator** · **S4 Graph and path engine** · S5 Detection rules engine · S6 Correlation and threat intel · **S7 Patch format and verifier** · S8 Agent · S9 Dashboard and reports · S10 Evaluation analysis and report |
| **Needs AWS?** | Yes: owns the account and all credentials | No: works from saved data (fixtures) and Moto (an AWS mock) |
| **Effort** | 58.5 points (54%) | 50 points (46%) |

Bold phases are core parts of the project, the ones examiners will ask most about.

**Why it is split this way**

- **Suneesh's phases can all be built and tested from files on a laptop.** They hold most of the algorithm work: the IAM evaluator, graph and path search, the verifier and the agent.
- **Nishant's phases include every part that needs AWS, plus three core parts of the engine:**
  - **N5 Provenance engine:** who made each attack path possible and when. This is one of the project's main contributions, and it sits right next to CloudTrail and Config, which Nishant runs.
  - **N6 Response plane:** real-time detection and containment inside AWS.
  - **N7 Applying fixes and AWS checks:** the only code allowed to change AWS, plus the AWS-side verifier checks.
- **Nishant has more points, and Suneesh has slack.** Nishant said he can take more. Suneesh's lighter load gives him room to absorb delays before a takeover is needed.

---

## Ground rules

1. **Suneesh never gets AWS credentials.** There are no access keys in his environment or in GitHub. CI (GitHub Actions) has no AWS secrets either.
2. **Only Nishant deploys.** That means `terraform apply`, `sam deploy` and anything else that creates, changes or deletes something in AWS.
3. **All data that goes into Git is cleaned first.** Nishant runs the sanitiser (phase N4) before committing any snapshot or event. It replaces the account ID with `111122223333`, replaces real IPs with documentation ranges such as `203.0.113.x`, and removes key IDs. `gitleaks` runs on every commit and in CI.
4. **Build against interfaces, not against unfinished code.** Every phase uses the shared interfaces and the test fakes from S1. If another phase is late, keep working with the fake.
5. **Push work in progress every working day,** to a draft pull request, even if it is unfinished. This is what makes a takeover possible.
6. **One person per phase at a time.** A phase changes owner only through the takeover steps.
7. **Every live bug becomes a test.** When code that passed offline fails on AWS, Nishant saves the cleaned input as a fixture and opens an issue. The phase owner fixes it with a test that uses that fixture.
8. **Teardown every session.** Nishant runs `make down && make sweep` at the end of every AWS session.
9. **Kiro drafts the code.** Ask Kiro by phase or task ID, for example "write S3.1" or "write phase N5". You review it, run it, test it and fix it. You must understand everything you merge, because the viva will test it.

---

## Effort balance

**1 point is about half a day of focused work, assuming Kiro drafts the code** and you review, run, test and fix it. Double the numbers if you write the code from scratch.

| Nishant's phase | Pts | | Suneesh's phase | Pts |
|---|---:|---|---|---:|
| N1 Account, repo, guardrails | 5 | | S1 Repo and contracts | 4 |
| N2 Lab | 10 | | S2 Normaliser and posture checks | 5.5 |
| N3 Telemetry | 3.5 | | S3 IAM evaluator | 6 |
| N4 Collectors and live data | 8 | | S4 Graph and path engine | 7 |
| N5 Provenance engine | 6 | | S5 Detection rules engine | 3.5 |
| N6 Response plane | 9.5 | | S6 Correlation and threat intel | 3 |
| N7 Applying fixes and AWS checks | 5 | | S7 Patch format and verifier | 5.5 |
| N8 Managed services and tool comparison | 3.5 | | S8 Agent | 3.5 |
| N9 Live experiments, report, demo | 5 | | S9 Dashboard and reports | 5 |
| | | | S10 Evaluation analysis and report | 5.5 |
| Reviews and running Suneesh's code live | 3 | | Reviews of Nishant's Python code | 1.5 |
| **Total** | **58.5** | | **Total** | **50** |

**Capacity check.** 58.5 points is about 29 working days for Nishant, and 50 points is about 25 days for Suneesh. Over seven weeks (week 0 plus six), that is about 4 focused days per week for Nishant and 3.5 for Suneesh. A takeover adds load to Nishant, so plan it together with a cut from [Cutting scope](#cutting-scope). If you can only give 2 to 3 days per week, use the core scope, or extend the timeline to about 10 weeks. Decide this with your guide before you start.

---

## Schedule

| Week | Nishant | Suneesh | Handoffs due |
|---|---|---|---|
| **W0** | N1 | S1 | H1 |
| **W1** | N2 | S2 | H2 |
| **W2** | N3, N4 starts | S3 | H3 |
| **W3** | N4 ends, N5 starts | S4 | H4, H5, H6 |
| **W4** | N5 ends, N6 | S5, S6, S9 starts (pages on fixtures) | H7, H8, H11, H12 |
| **W5** | N6 wiring finished, N7, N8 | S7, S8 | H9, H10. **Feature freeze at end of week** |
| **W6** | N9 | S9 ends, S10 | Both: three demo rehearsals |

Each phase has a tracking issue on GitHub with its tasks as checkboxes and a due date. A phase is late when its due date passes with boxes unticked.

---

## Shared interfaces

These are built in phase S1 and merged in week 0 (handoff H1). Every phase is built and tested against them, which is what lets phases be built and taken over independently. Changes need a pull request approved by both of you.

**Data contracts** (pydantic models in `src/pathtrace/schemas/`): `Snapshot`, `Event`, `Finding`, `Graph`, `Path`, `Alert`, `Patch`, and the `Untrusted` string type. They are described in `build.md` (Shared contracts).

**Code interfaces** (Python `Protocol` classes in `src/pathtrace/interfaces.py`), each with a fake in `tests/fakes/`:

| Interface | Main method(s) | Implemented in | Used by |
|---|---|---|---|
| `CollectorPlugin` | `collect(session, region) -> dict` | N4 | N4 snapshot writer |
| `Evaluator` | `decide(principal, action, resource, ctx) -> Decision` | S3 | S4, S7 |
| `PathEngine` | `build(snapshot) -> Graph`, `find_paths(graph) -> list[Path]`, `best_cut(...)` | S4 | N5, S6, S7, S9 |
| `EvidenceSource` | `events_for(resource, event_names, window) -> list[Event]` | N5 (Athena, LookupEvents, Config) | N5 resolver |
| `ProvenanceResolver` | `annotate(paths, source) -> list[Path]`, `match_event_to_edge(event) -> list[EdgeRef]` | N5 | S6, S9 |
| `RulePredicate` | `matches(event: Event) -> bool` | S5 | S5 offline engine, N6 Lambdas |
| `OtxCache` | `get(ip)`, `put(ip, value, ttl_hours)` | S6 (SQLite), N6 (DynamoDB) | S6 OTX client |
| `AwsChecks` | `validate_policy(doc, kind)`, `simulate(...)`, `reachability(...)` | N7 | S7 verifier (V5, V6) |
| `Executor` | `apply(patch) -> UndoRecord`, `undo(record)` | N7 | S9 dashboard Approve button |
| `LlmProvider` | `complete(messages, schema) -> dict` | S8 (Ollama, free API), N7 (Bedrock) | S8 agent |

**Example: how S4 works before S3 is finished.** S4's tests use `tests/fakes/fake_evaluator.py`, which allows exactly the actions listed in a small table. When S3 merges, the same tests also run with the real evaluator.

---

## Nishant's phases

### Phase N1: Account, repo and guardrails

| Weeks | Points | `build.md` |
|---|---|---|
| W0 | 5 | Phase 0, steps 1 to 6 |

**What it is.** A safe AWS account, the tools, the GitHub repository, and PathTrace's own least-privilege roles.

**Tasks**

| ID | Task | Pts |
|---|---|---:|
| N1.1 | Lesson 1: plan type, region, root MFA, budget, `pt-admin` | 1 |
| N1.2 | Lesson 2: install AWS CLI v2, Terraform, SAM CLI; CLI profiles; first command | 1.5 |
| N1.3 | Private GitHub repo, add Suneesh, protect `main`, labels, project board, one tracking issue per phase | 0.5 |
| N1.4 | `infra/bootstrap/`: state bucket, containment boundary, `pt-deployer`, `pt-reader`, `pt-apply`, `pt-attacker`, budget action at $20 | 2 |

**Done when**

- [ ] Root has MFA and no keys; `pt-admin` has MFA.
- [ ] `aws sts get-caller-identity --profile pt-reader` works.
- [ ] `pt-reader` cannot create anything (tested).
- [ ] The repo has branch protection and a tracking issue for every phase in this file.

**Takeover:** AWS. Nishant only.

---

### Phase N2: The lab

| Weeks | Points | `build.md` |
|---|---|---|
| W1 | 10 | Phase 1 |

**What it is.** One Terraform codebase that builds the `vuln`, `clean` and `nearmiss` environments, with 12 attack paths and 6 decoys. It also holds the answer key and the attack scripts.

**Outputs others rely on:** `labs/answer_key.yaml` (H2), and attack scripts that later phases reuse.

**Tasks**

| ID | Task | Pts |
|---|---|---:|
| N2.1 | Network, compute, IAM, data and serverless modules | 4 |
| N2.2 | P1 to P12 and D1 to D6 behind feature flags; three tfvars files | 3 |
| N2.3 | `seed.py`: fake customers into S3 and DynamoDB | 0.5 |
| N2.4 | `attacks/P1.sh` to `P12.sh` | 2 |
| N2.5 | `labs/answer_key.yaml` | 0.5 |

**Done when**

- [ ] All three environments apply and destroy in under 10 minutes.
- [ ] All 12 attack scripts succeed on `vuln` and fail on `clean`.
- [ ] The answer key is complete; `make sweep` is clean after `make down`.

**Takeover:** AWS. Nishant only. Suneesh can review the Terraform and the answer key.

---

### Phase N3: Telemetry

| Weeks | Points | `build.md` |
|---|---|---|
| W2 | 3.5 | Phase 2 |

**What it is.** The evidence the project depends on:

- a CloudTrail trail with log-file validation, plus S3 data events on one bucket;
- a protected evidence bucket;
- VPC Flow Logs;
- an AWS Config recorder you can switch on and off;
- Athena tables over the logs;
- CloudWatch alarms.

**Tasks**

| ID | Task | Pts |
|---|---|---:|
| N3.1 | `infra/telemetry/`: bucket, trail, Flow Logs, Config, CloudWatch | 2.5 |
| N3.2 | Athena workgroup with a scan limit, tables, saved "who changed this" queries | 1 |

**Done when**

- [ ] A lab change shows up in Athena.
- [ ] `validate-logs` passes.
- [ ] Deleting objects from the evidence bucket is denied.
- [ ] Config is off by default.

**Takeover:** AWS. Nishant only.

---

### Phase N4: Collectors and live data

| Weeks | Points | `build.md` |
|---|---|---|
| W2 to W3, then weekly | 8 | Phase 3, steps 1 to 3 and 7; Phase 4, step 2 (simulator runs) |

**What it is.** The code that reads AWS, and the stream of real, cleaned data that feeds Suneesh's phases.

**Inputs:** the `Snapshot` schema and the `CollectorPlugin` interface (H1).

**Outputs others rely on**

- Real snapshots (H3).
- Recorded CloudTrail events (H4).
- Simulator results (H6).
- `pathtrace collect` and `pathtrace sweep`.

**Folders:** `src/pathtrace/collect/`, `scripts/sanitise.py`, `data/fixtures/`.

**Tasks**

| ID | Task | Pts |
|---|---|---:|
| N4.1 | 12 boto3 plugins, event collector, Cloud Control fallback, snapshot writer; Moto tests | 4 |
| N4.2 | Sweeper: list billable leftovers; Moto tests | 1 |
| N4.3 | Sanitiser: replace account IDs, IPs and key IDs; test that none survive | 0.5 |
| N4.4 | Weekly: collect the 3 labs and record events from the attack scripts, clean them, commit as fixtures | 1 |
| N4.5 | Run Suneesh's simulator probe list through `iam:SimulatePrincipalPolicy`; save the results as JSON | 1 |
| N4.6 | One Reachability Analyzer run by hand; optional RDS window for P4 | 0.5 |

**Done when**

- [ ] All plugins run with `pt-reader` only and handle `AccessDenied` visibly.
- [ ] H3, H4 and H6 delivered.
- [ ] The sweeper runs after every `make down`.

**Takeover:** the live runs (N4.4 to N4.6) need AWS, so Nishant only. Suneesh can take over N4.2 (sweeper) and N4.3 (sanitiser), which are tested with Moto and files.

---

### Phase N5: Provenance engine (core)

| Weeks | Points | `build.md` |
|---|---|---|
| W3 to W4 | 6 | Phase 5 |

**What it is.** For every edge on every attack path, this finds the event that created it: actor, source, time, and whether the change came from Terraform, the console or the CLI. It also finds the change that completed the path. This is one of the project's main contributions.

**Inputs**

- The `Event`, `Graph` and `Path` schemas (H1).
- Real or hand-made graph fixtures (from S4, or a hand-made `Path` JSON before S4 merges).
- Nishant's own recorded events.

**Outputs others rely on**

- `Path` objects annotated with provenance, birth time and completing event.
- `edge_events.yaml` and `match_event_to_edge()`, which S6 uses for its `creates-edge` relation (H11).

**Folders:** `src/pathtrace/provenance/`.

**Tasks**

| ID | Task | Pts |
|---|---|---:|
| N5.1 | `sources.py` (Athena, LookupEvents, Config history, each an `EvidenceSource`) and `integrity.py` (the `validate-logs` gate) | 2 |
| N5.2 | `edge_events.yaml`, matcher, latest-event choice, confidence labels, origin, drift detection, birth time and completing change (`resolve.py`, `timeline.py`); unit tests on recorded events | 2.5 |
| N5.3 | Experiment E3: apply P1's edges in different orders as different actors, and record the true completing event | 1.5 |

**Done when**

- [ ] Every edge on every `vuln` path shows an event or a stated reason.
- [ ] E3 gives the correct completing change in every sequence.
- [ ] The integrity gate stops "confirmed" labels when validation fails.
- [ ] H11 delivered.

**Takeover:** N5.1 and N5.3 need AWS, so Nishant only. N5.2 is pure logic over `Event` lists, and Suneesh can take it over using the recorded event fixtures.

---

### Phase N6: Response plane (core)

| Weeks | Points | `build.md` |
|---|---|---|
| W4, wiring finished early W5 | 9.5 | Phase 6 (AWS parts); Phase 7, step 4 (path cache in AWS) |

**What it is.** The real-time pipeline inside AWS. EventBridge rules feed SQS and Lambda, then a Step Functions workflow runs: kill switch, enrichment, correlation, decision, optional human approval, remediation, check, notify. It measures how long detection and response take.

**Inputs**

- S5's compiled patterns and Lambda-safe predicates and normaliser (H7).
- S6's Lambda-safe correlation and OTX modules (H12); a stub until they arrive.

**Folders:** `infra/response/`, `src/pathtrace/respond/`, `scripts/check_patterns.sh`.

**Tasks**

| ID | Task | Pts |
|---|---|---:|
| N6.1 | SAM template: rules, SQS and dead-letter queue, DynamoDB, SNS, state machine, Cognito, API Gateway; `check_patterns.sh` runs `aws events test-event-pattern` on every rule | 3 |
| N6.2 | Lambda handlers: `ingest`, `remediate_*`, `verify_action`, `notify`, `request_approval`, `approve_callback`; kill switch, cooldown, undo store | 3 |
| N6.3 | MTTD and MTTR metrics, X-Ray, SSM Automation version of the security-group fix | 1 |
| N6.4 | Stratus Red Team detonations, EventBridge archive and replay, recorded attack-day and benign-day events (H8) | 1.5 |
| N6.5 | OTX key in Secrets Manager, DynamoDB `OtxCache`, path upload after each scan, S6's modules wired into the Correlate step | 1 |

**Done when**

- [ ] A live world-open SSH rule is closed automatically, with an email.
- [ ] MTTD and MTTR recorded for 10 runs.
- [ ] The approval flow works, including timeout treated as denied.
- [ ] The kill switch and cooldown are tested.

**Takeover:** AWS. Nishant only.

---

### Phase N7: Applying fixes and AWS checks (core)

| Weeks | Points | `build.md` |
|---|---|---|
| W5 | 5 | Phase 8, steps 5 (V5, V6), 7, 8 and 9 (AWS parts) |

**What it is.** The only code allowed to change AWS. It applies an approved patch with an undo record, runs AWS's own engines as the verifier's second opinion, re-runs the attacks, and plants the injection test cases in AWS.

**Inputs**

- S7's patch format, frozen (H9).
- S7's verifier, which calls `AwsChecks`.

**Outputs others rely on**

- The `Executor` and `AwsChecks` implementations.
- The replay set (H10).
- Evidence bundles.

**Folders:** `src/pathtrace/patch/executor.py`, `src/pathtrace/verify/aws_checks.py`, `src/pathtrace/agent/providers/bedrock.py`.

**Tasks**

| ID | Task | Pts |
|---|---|---:|
| N7.1 | `executor.py` (apply and undo for each patch operation, using `pt-apply`) and `aws_checks.py` (V5 Access Analyzer policy validation; V6 policy simulator and Reachability Analyzer) | 2.5 |
| N7.2 | Replay set: Athena query for legitimate past actions, exported as `data/fixtures/replay_set.json` | 0.5 |
| N7.3 | Experiment E6 on P1, P2, P3, P6 and P9: apply, re-attack, V6; plant injection cases I1 to I7 in AWS and record them | 1.5 |
| N7.4 | Bedrock `LlmProvider` using the Converse API | 0.5 |

**Done when**

- [ ] Five live paths fixed and re-attacked, with evidence bundles saved.
- [ ] Every operation has a tested undo.
- [ ] H10 delivered.

**Takeover:** AWS. Nishant only.

---

### Phase N8: Managed services and tool comparison

| Weeks | Points | `build.md` |
|---|---|---|
| W5 to W6 | 3.5 | Phase 9, steps 1 to 3 and 6 |

**What it is.** A comparison of PathTrace with AWS's managed security services (only if your account plan allows them) and with open-source scanners.

**Tasks**

| ID | Task | Pts |
|---|---|---:|
| N8.1 | Managed-service window: GuardDuty, Security Hub, Macie, Inspector, Detective. Importers for their findings; `report/asff.py` export to Security Hub; disable everything afterwards | 2.5 |
| N8.2 | Run Prowler, ScoutSuite, PMapper and Cloudsplaining on the lab; save the outputs for E8 | 1 |

**Done when**

- [ ] The comparison data is saved in `docs/evidence/`.
- [ ] Every managed service is disabled.
- [ ] The sweeper is clean.

**Takeover:** the runs need AWS. Suneesh can take over the importers and the ASFF exporter, which only parse and format saved files.

---

### Phase N9: Live experiments, report and demo

| Weeks | Points | `build.md` |
|---|---|---|
| W6 | 5 | Phase 10 |

**Tasks**

| ID | Task | Pts |
|---|---|---:|
| N9.1 | Run E1, E4, E5 and E6 live; cost statement from Cost Explorer; final teardown | 2 |
| N9.2 | Report chapters: lab, telemetry, provenance, response plane, applying fixes, cost, operations, managed-service comparison | 2 |
| N9.3 | Three demo rehearsals together; record the backup video | 1 |

**Takeover:** AWS and Nishant's own chapters. Nishant only.

---

## Suneesh's phases

Every phase here can be built and tested without AWS. Nishant can take over any of them.

### Phase S1: Repo and contracts

| Weeks | Points | `build.md` |
|---|---|---|
| W0 | 4 | Phase 0, steps 8 and 9; Shared contracts |

**What it is.** The project skeleton, CI, and the shared interfaces that every other phase builds against.

**Outputs others rely on:** everything in [Shared interfaces](#shared-interfaces) (H1).

**Folders:** `pyproject.toml`, `.github/`, `.pre-commit-config.yaml`, `src/pathtrace/schemas/`, `src/pathtrace/interfaces.py`, `tests/fakes/`, `data/fixtures/handmade/`.

**Tasks**

| ID | Task | Pts |
|---|---|---:|
| S1.1 | Skeleton: package layout, `ruff`, `mypy`, `pytest`, pre-commit with `gitleaks`, GitHub Actions on Python 3.12 and 3.13, local Makefile targets | 1 |
| S1.2 | Seven pydantic schemas, `Untrusted` type, sample files, tests | 1.5 |
| S1.3 | Interfaces in `interfaces.py` and one fake per interface | 0.5 |
| S1.4 | Hand-made fixtures shaped like real AWS responses for P1, P6 and D1 (Kiro can draft them from the AWS API documentation) | 0.5 |
| S1.5 | Reading: IAM policy evaluation logic, CloudTrail record contents, EventBridge patterns | 0.5 |

**Done when**

- [ ] CI is green.
- [ ] Every schema and interface is approved by both of you.
- [ ] Every fake has a test.

**Takeover notes:** start with `schemas/` and `interfaces.py`. If this phase is late, everyone is blocked, so take it over after one day, not two.

---

### Phase S2: Normaliser and posture checks

| Weeks | Points | `build.md` |
|---|---|---|
| W1 (finish C16 to C25 by W2) | 5.5 | Phase 3, steps 4 to 6 |

**What it is.** It turns CloudTrail and EventBridge records into `Event` objects, and runs 25 CIS-aligned configuration checks on a snapshot.

**Inputs:** hand-made fixtures (S1); real snapshots (H3) when they arrive.

**Outputs others rely on**

- `normalise.to_event()`, which is Lambda-safe and used by S5, S6, N5 and N6.
- `Finding` objects and the SQLite findings store, used by S9 and S10.

**Folders:** `src/pathtrace/normalise/`, `src/pathtrace/posture/`, `rules/posture/`.

**Tasks**

| ID | Task | Pts |
|---|---|---:|
| S2.1 | Snapshot reader; normaliser for both record shapes; untrusted-field marking. **Lambda-safe** | 1.5 |
| S2.2 | Check engine; C01 to C15, then C16 to C25; one passing and one failing fixture per check; SQLite store; diff between scans | 4 |

**Done when**

- [ ] Every planted posture issue in the answer key is found on the `vuln` fixture.
- [ ] `clean` has at most two documented low-severity findings.
- [ ] The normaliser passes on real recorded events (H4).

**Takeover notes:** checks are independent files under `posture/checks/`. They can be split, for example Nishant takes C16 to C25.

---

### Phase S3: IAM policy evaluator (core)

| Weeks | Points | `build.md` |
|---|---|---|
| W2 (fixes from M3 in W3) | 6 | Phase 4, steps 1 and 2 |

**What it is.** It decides whether a principal may perform an action on a resource, following AWS's same-account evaluation logic, and checks itself against AWS's own policy simulator.

**Inputs:** snapshots (hand-made, then H3); simulator results (H6).

**Outputs others rely on:** the `Evaluator` implementation (S4, S7); the probe list (H5); the M3 agreement report.

**Folders:** `src/pathtrace/iam_eval/`.

**Tasks**

| ID | Task | Pts |
|---|---|---:|
| S3.1 | Evaluator covering: explicit deny, boundaries, resource policies, KMS key policies, wildcards, `NotAction`/`NotResource`, supported conditions, and CONDITIONAL results; 40+ unit cases taken from the AWS documentation | 5 |
| S3.2 | Probe generator (300+ triples), comparison with the simulator results, disagreement report | 1 |

**Done when**

- [ ] All unit cases pass.
- [ ] M3 agreement is 95% or better.
- [ ] Every disagreement is classified (evaluator bug, unsupported feature or simulator limit).

**Takeover notes:** read `build.md` Phase 4, step 1, and the AWS "Policy evaluation logic" page first. The unit cases are the specification; make them pass in order.

---

### Phase S4: Graph and path engine (core)

| Weeks | Points | `build.md` |
|---|---|---|
| W3 | 7 | Phase 4, steps 3 to 8 |

**What it is.** It turns a snapshot into a graph, finds attack paths from entry points to sensitive data, scores them, and computes the cheapest set of fixes.

**Inputs:** snapshots; the `Evaluator` (fake until S3 merges); the answer key (H2).

**Outputs others rely on:** the `PathEngine` implementation, `Graph` and `Path` objects (N5, S6, S7, S9).

**Folders:** `src/pathtrace/graph/`, `src/pathtrace/paths/`.

**Tasks**

| ID | Task | Pts |
|---|---|---:|
| S4.1 | Graph builder with evidence on every node and edge; internet reachability (IGW, routes, stateless NACLs, security groups, public IP); sensitivity classifier; a test that fails if the engine reads `pathtrace:planted` | 3 |
| S4.2 | Escalation rules E1 to E8, checking both sides (D6 must not fire) | 1.5 |
| S4.3 | Path search on a DiGraph projection, risk score (P1 worked example: 43 and 71), min cut, golden tests | 2.5 |

**Done when**

- [ ] P1 to P12 are found on the `vuln` fixture.
- [ ] Zero paths on `clean` and on all six decoys.
- [ ] The best cut for P1 is the SSH rule.

**Takeover notes:** start from the golden test for P1. Network reachability and escalation are separate files and can be split between two people.

---

### Phase S5: Detection rules engine

| Weeks | Points | `build.md` |
|---|---|---|
| W4 (frozen early in the week for H7) | 3.5 | Phase 6, steps 1 and 2 |

**What it is.** Twenty ATT&CK-mapped rules written once in YAML. A compiler turns them into EventBridge patterns (for N6) and Python predicates (for offline runs and the Lambdas).

**Inputs:** the `Event` schema; recorded events (H4, then H8).

**Outputs others rely on:** compiled patterns and Lambda-safe predicates (H7); `Alert` objects.

**Folders:** `rules/detections/`, `src/pathtrace/detect/`.

**Tasks**

| ID | Task | Pts |
|---|---|---:|
| S5.1 | 20 YAML rules; compiler; Lambda-safe predicates; offline engine; a small local pattern matcher (`detect/patterns.py`) for tests | 3.5 |

**Done when**

- [ ] Every rule passes a positive and a negative recorded event.
- [ ] Nishant's `check_patterns.sh` agrees with the local matcher.
- [ ] M6 and M7 can be computed from H8.

**Takeover notes:** each rule is one YAML file plus one predicate function, so the work splits easily by rule.

---

### Phase S6: Correlation and threat intel

| Weeks | Points | `build.md` |
|---|---|---|
| W4 | 3 | Phase 7, steps 1 to 3, 5 and 6 |

**What it is.** It joins alerts to attack paths, adds AlienVault OTX context for public IPs, re-scores paths, and groups events into per-session timelines.

**Inputs:** `Alert` and `Path` objects; `match_event_to_edge()` from N5 (H11; use the fake until then); recorded OTX responses.

**Outputs others rely on:** Lambda-safe `correlate.join` and `enrich` modules (H12); alerts with path links (S9, S10).

**Folders:** `src/pathtrace/enrich/`, `src/pathtrace/correlate/`.

**Tasks**

| ID | Task | Pts |
|---|---|---:|
| S6.1 | IP filter, OTX client with SQLite `OtxCache` and fixture mode, correlator (four relation types), re-scorer, session stitcher. Lambda-safe except the SQLite cache | 3 |

**Done when**

- [ ] The P1 worked example goes from 43 to 71 with the OTX fixture.
- [ ] Every alert in H8 carries path links.
- [ ] Zero OTX pulses never lowers a score.

**Takeover notes:** small and self-contained. The OTX client and the correlator can be split.

---

### Phase S7: Patch format and verifier (core)

| Weeks | Points | `build.md` |
|---|---|---|
| W5 (DSL frozen mid-week for H9) | 5.5 | Phase 8, steps 1 to 5 |

**What it is.** A typed format for fixes; code that applies a fix to a copy of a snapshot; a min-cut patch generator that needs no AI; and the deterministic verifier that decides whether a fix is safe.

**Inputs:** the `PathEngine` and `Evaluator`; the replay set (H10, hand-made until then); `AwsChecks` (fake until N7).

**Outputs others rely on:** the frozen patch format (H9); verifier results and evidence bundles (S8, S9, N7).

**Folders:** `src/pathtrace/patch/` (except `executor.py`), `src/pathtrace/verify/` (except `aws_checks.py`).

**Tasks**

| ID | Task | Pts |
|---|---|---:|
| S7.1 | 14 patch operations as pydantic models; apply each to a snapshot copy | 2.5 |
| S7.2 | Baseline generator: min-cut edges to patch operations | 1 |
| S7.3 | Verifier V1 to V4, plus V5 and V6 through `AwsChecks`; evidence bundle writer | 2 |

**Done when**

- [ ] The baseline produces verified patches for all 12 paths on fixtures.
- [ ] A known-bad patch fails V1, a too-broad one fails V3, and one that opens a new route fails V2.

**Takeover notes:** freeze the patch format first, because N7 waits for it.

---

### Phase S8: Agent

| Weeks | Points | `build.md` |
|---|---|---|
| W5 | 3.5 | Phase 8, steps 6 and 9 (offline parts) |

**What it is.** A LangGraph agent that investigates a path with read-only tools, proposes a patch in the patch format, and retries up to three times when the verifier rejects it. It has no AWS credentials. Also includes the prompt-injection test harness.

**Inputs:** S7's verifier and patch format; fixtures with hostile text.

**Folders:** `src/pathtrace/agent/` (except `providers/bedrock.py`), `tests/injection/`.

**Tasks**

| ID | Task | Pts |
|---|---|---:|
| S8.1 | Agent graph, read-only tools over the snapshot and graph, `LlmProvider` for Ollama and a free API, prompt that quotes untrusted data, test that the agent has no AWS credentials | 3 |
| S8.2 | Injection harness: clean and hostile runs (I1 to I8), patch comparison, canary check | 0.5 |

**Done when**

- [ ] At least one verified patch per path family within three attempts.
- [ ] All eight injection cases pass.

**Takeover notes:** this is the first phase to cut if time is short. The baseline and the verifier still give verified fixes without it.

---

### Phase S9: Dashboard and reports

| Weeks | Points | `build.md` |
|---|---|---|
| W4 to W6 | 5 | Phase 9, steps 4 and 5 |

**What it is.** A Streamlit dashboard with eight pages and an HTML/PDF report per scan. It works fully offline from fixtures.

**Inputs:** outputs of S2, S4, N5, S6, S7; `Executor` (fake until N7) for the Approve button.

**Folders:** `src/pathtrace/dashboard/`, `src/pathtrace/report/` (except `asff.py`).

**Tasks**

| ID | Task | Pts |
|---|---|---:|
| S9.1 | Eight pages: Overview, Findings, Attack paths, Provenance, Alerts, Response, Verification, Hygiene | 3.5 |
| S9.2 | Report generator, HTML and PDF | 1.5 |

**Done when**

- [ ] Every page renders from fixtures.
- [ ] Reports are generated for all three labs.

**Takeover notes:** each page is its own file, so the work splits by page.

---

### Phase S10: Evaluation analysis and report

| Weeks | Points | `build.md` |
|---|---|---|
| W6 | 5.5 | Phase 10 |

**What it is.** Scripts that turn the experiment data into the metrics M1 to M15 and charts. Also Suneesh's report chapters and the demo.

**Tasks**

| ID | Task | Pts |
|---|---|---:|
| S10.1 | Analysis for E1, E2, E3, E7 and E9; synthetic scale generator (M14); weight sensitivity; charts | 2.5 |
| S10.2 | Report chapters: posture, IAM evaluator, graph and paths, detection rules, correlation, verifier and agent, dashboard | 2 |
| S10.3 | Three demo rehearsals together | 1 |

**Takeover notes:** the analysis scripts can move. Report chapters stay with whoever built the phase.

---

## Handoffs between you

These are the only points where one of you waits for the other. Each one is a card on the project board with a due date.

| ID | Due | From → To | What | Phase that waits |
|---|---|---|---|---|
| H1 | End of W0 | Suneesh → Nishant | Schemas, interfaces and fakes | All |
| H2 | End of W1 | Nishant → Suneesh | `answer_key.yaml` | S2, S4, S10 |
| H3 | End of W2 | Nishant → Suneesh | Real cleaned snapshots of the three labs | S2, S3, S4 |
| H4 | Mid W3 | Nishant → Suneesh | Recorded CloudTrail events from the 12 attack scripts | S2, S5 |
| H5 | Mid W3 | Suneesh → Nishant | Simulator probe list | N4.5 |
| H6 | End of W3 | Nishant → Suneesh | Simulator results JSON | S3 |
| H7 | Start of W4 | Suneesh → Nishant | Compiled patterns, Lambda-safe predicates and normaliser (frozen) | N6 |
| H8 | End of W4 | Nishant → Suneesh | Stratus attack-day and benign-day events | S5, S10 |
| H11 | Mid W4 | Nishant → Suneesh | `edge_events.yaml` and `match_event_to_edge()` | S6 |
| H12 | End of W4 | Suneesh → Nishant | Lambda-safe correlation and OTX modules | N6.5 |
| H9 | Mid W5 | Suneesh → Nishant | Patch format frozen | N7 |
| H10 | Mid W5 | Nishant → Suneesh | Replay set JSON | S7 |

If a handoff is late, the receiver keeps working with the fake or the hand-made fixture and swaps in the real thing when it arrives. A handoff more than two working days late is a takeover trigger for the phase that owes it.

---

## Taking over a phase

### When

Nishant takes over a Suneesh phase when any of these happens:

- the phase is two working days past its due date with tasks unticked;
- a handoff the phase owes is two working days late;
- Suneesh asks for it.

S1 is the exception: take it over after **one** day, because everything waits for it.

Suneesh can take over the parts of Nishant's phases that need no AWS: N4.2 (sweeper), N4.3 (sanitiser), N5.2 (provenance resolver logic), and the importer and ASFF code in N8.1.

### Steps

1. **Before any takeover is needed:** the owner pushes work in progress to a draft pull request every working day and keeps the tracking issue's checkboxes current.
2. **Decide:** at the Thursday or Friday meeting, or in a comment on the tracking issue. Say whether it is the whole phase or only some tasks.
3. **Announce:** Nishant comments on the phase's tracking issue, `Taking over phase S6 (all tasks) from <date>`, assigns himself, and adds the `takeover` label.
4. **Hand over:** within one working day, Suneesh pushes everything and replies with a status note (template below). If there is no reply in 24 hours, Nishant continues from the draft pull request.
5. **Finish:** Nishant continues on the same branch, or branches from it. He keeps the interfaces unchanged and works through the phase's "Done when" checklist.
6. **Inform:** Nishant opens or finishes the pull request with Suneesh as reviewer, then comments on the tracking issue: `Phase S6 done in PR #<n>. @suneesh please review and pull main.` He moves the card to Done.
7. **Record it:** add a line to `docs/ownership.md` saying who built which part. The report and viva need this.
8. Suneesh reviews the pull request, pulls `main`, and carries on with his next phase. Nobody works on the same phase at the same time.

### Status note template

Paste this as a comment on the tracking issue:

```markdown
## Handover: phase S6
- Branch / draft PR: s/S6-correlation  (#31)
- Done: IP filter, OTX client, SQLite cache (all tested)
- Not started: correlator, session stitcher
- Known problems: OTX fixture for 198.51.100.7 has no "tags" key; client handles it but no test yet
- Files to read first: src/pathtrace/correlate/README.md, tests/unit/test_otx.py
- Decisions made: severity bump for "adjacent" capped at one band
```

### What each takeover costs

| Phase | Nishant can take it? | Suneesh can take it? | Read first | Note |
|---|---|---|---|---|
| S1 | Yes | | `schemas/`, `interfaces.py` | Blocks everyone; take over after one day |
| S2 | Yes, or only C16 to C25 | | `posture/engine.py`, one check file | Easy to split |
| S3 | Yes | | Unit cases in `tests/unit/iam_eval/` | Hardest phase; read the AWS evaluation-logic page first |
| S4 | Yes, or only network or escalation | | Golden test for P1 | Needs S3 or its fake |
| S5 | Yes, or by rule | | One rule YAML and its predicate | Must be frozen early in W4 |
| S6 | Yes | | `correlate/join.py` | Small |
| S7 | Yes | | `patch/dsl.py` | Freeze the patch format first |
| S8 | Yes, or cut it | | `agent/graph.py` | First phase to cut |
| S9 | Yes, by page | | `dashboard/app.py` | Easy to split |
| S10 | Analysis scripts only | | `eval/` | Chapters stay with the builder |
| N4 | | N4.2, N4.3 only | `collect/sweep.py`, `scripts/sanitise.py` | Tested with Moto and files |
| N5 | | N5.2 only | `provenance/resolve.py` | Uses recorded event fixtures |
| N8 | | Importers and ASFF only | `collect/managed.py`, `report/asff.py` | Parses saved files |

Nishant is already the busier of the two. Whenever he takes over a whole phase, also pick a cut from [Cutting scope](#cutting-scope), so his own phases do not slip.

---

## How Suneesh builds and tests without AWS

**One-time setup**

```bash
git clone git@github.com:<nishant-user>/pathtrace.git && cd pathtrace
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pre-commit install
make test        # runs ruff, mypy and pytest with no AWS access
```

**Three kinds of test data, from simplest to most realistic**

1. **Hand-made fixtures** in `data/fixtures/handmade/`: small JSON files shaped like real AWS responses. Use them in weeks 0 and 1.
2. **Fakes** in `tests/fakes/`: stand-ins for the interfaces that another phase implements, such as `FakeEvaluator` or `FakeAwsChecks`.
3. **Real fixtures** in `data/fixtures/`, which Nishant collects and cleans every week. All golden tests and evaluation scripts use these.

**Moto, for reviewing and testing boto3 code.** Moto imitates AWS inside the test process. It needs fake credentials, which `tests/conftest.py` sets:

```python
# tests/conftest.py
import pytest


@pytest.fixture(autouse=True)
def fake_aws_env(monkeypatch):
    for k in ("AWS_PROFILE", "AWS_SESSION_TOKEN"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
```

**Running the whole engine offline**

```bash
pathtrace scan --from data/fixtures/vuln.json      # findings, graph, paths
pathtrace scan --from data/fixtures/nearmiss.json  # must report 0 paths
make dashboard                                     # Streamlit reads the same files
```

**Lambda-safe modules.** `normalise/`, `detect/predicates.py`, `correlate/join.py`, `enrich/ipfilter.py` and `enrich/otx.py` run inside Nishant's Lambda functions. They must:

- use only the Python standard library (`urllib.request` instead of `requests`);
- run on Python 3.12, which CI tests;
- write files only under `/tmp`.

**Testing the agent.** Run Ollama locally, or use a free API key in a local `.env` file (Git ignores it). A test asserts that the agent process has no AWS credentials.

---

## How Nishant takes code from GitHub to AWS

This is the loop for every session. Kiro will teach each command in the lessons.

```bash
# 1. Get the latest code
git checkout main && git pull
source .venv/bin/activate && pip install -e ".[dev]"

# 2. Run the offline tests first (same as CI). If they fail, fix that before touching AWS.
make test

# 3. Build the lab you need for this session
make up ENV=vuln                 # Terraform creates the lab (about 5 to 10 minutes)

# 4. Run the engine against the live lab
make scan ENV=vuln               # collect, check, graph, paths, provenance

# 5. When Lambda code or rules changed, redeploy the response stack
make response-up                 # sam build + sam deploy

# 6. Live tests
make attack SCENARIO=P1          # does the attack work? Does the alert and auto-fix fire?

# 7. Save new data for Suneesh (weekly, or when something failed)
pathtrace collect --env vuln --out data/snapshots/
python scripts/sanitise.py data/snapshots/<file>.json --out data/fixtures/vuln.json
git checkout -b n/fixtures-w3 && git add data/fixtures && git commit -m "fixtures: vuln week 3"
git push -u origin n/fixtures-w3   # then open a pull request

# 8. Always finish with teardown
make down && make sweep          # sweep must print nothing billable
```

**When something works offline but fails on AWS:**

1. Save the cleaned input that caused it as a fixture.
2. Open an issue labelled `live-bug` on the phase's tracking issue, with the command, the error and the fixture path. Include no real account IDs, IPs or keys.
3. The phase owner writes a test that reproduces it, then fixes it. Nishant re-runs live after the merge.

---

## GitHub workflow

**Repository settings (Nishant, task N1.3)**

- Private repository owned by Nishant; Suneesh added as a collaborator with write access.
- Branch protection on `main`: pull request required, 1 approval, CI must pass, no force push.
- Secret scanning and push protection on (Settings, then Code security).
- No AWS secrets in GitHub Actions. CI is offline only.

**Tracking:** one issue per phase (N1 to N9, S1 to S10), with its tasks as checkboxes, a due date and an assignee. The project board has the columns To do, In progress, In review, Needs live test, Done.

**Labels:** `phase:N1` to `phase:N9` and `phase:S1` to `phase:S10`; `needs-live-test`; `live-bug`; `handoff`; `takeover`; `blocked`.

**Branches:** start with the owner and task ID: `s/S3.1-evaluator`, `n/N5.2-resolver`. After a takeover, keep the original branch name.

**Pull request checklist** (in `.github/pull_request_template.md`):

- [ ] Phase and task ID in the title
- [ ] Tests added or updated; `make test` passes
- [ ] Interfaces unchanged, or the change is approved by both
- [ ] No account IDs, real IPs, keys or personal data
- [ ] Lambda-safe modules still use only the standard library

---

## Meetings

| When | Length | What |
|---|---|---|
| Monday | 20 minutes | Pick the week's tasks; check handoffs due this week |
| Thursday | 15 minutes | Blockers; Nishant reports live results; decide any takeover |
| Friday | 30 minutes | Demo something running; check spend and sweep; decide any cuts |

Between meetings, use issue and pull request comments, so decisions are written down for the report.

---

## Cutting scope

Cut in this order if time runs short, or when a takeover overloads someone:

| Cut | Saves Nishant | Saves Suneesh |
|---|---:|---:|
| Managed-service window (N8.1); keep the open-source comparison | 2.5 | 0 |
| Agent and Bedrock provider (S8, N7.4); keep the baseline and the verifier | 0.5 | 3.5 |
| Extended checks C16 to C25 | 0 | 1.5 |
| 12 detection rules instead of 20 | 0 | 1 |
| Dashboard with 5 pages instead of 8 | 0 | 1 |
| RDS window and SSM Automation comparison | 1 | 0 |
| **Core scope totals** | **54.5** | **43** |

**Never cut:**

- the lab with decoys (N2);
- the collectors (N4);
- the IAM evaluator and graph (S3, S4);
- provenance (N5);
- detection with the response plane (S5, N6);
- the deterministic verifier (S7).

---

## Nishant's AWS learning path

Kiro teaches these as short lessons, one at a time, each tied to a phase. Nishant does the steps and reports back before moving on.

| Lesson | Topic | Phase | Week |
|---|---|---|---|
| 1 | Account, region, root MFA, budget, `pt-admin` | N1 | W0 |
| 2 | Install AWS CLI, Terraform and SAM; first CLI commands; profiles | N1 | W0 |
| 3 | GitHub repo setup; IAM roles, trust policies, MFA-protected role switching | N1 | W0 |
| 4 | Terraform basics: providers, state, plan, apply, destroy; first VPC and EC2 | N2 | W1 |
| 5 | IAM in Terraform; S3, KMS, Secrets Manager; tags; the containment boundary in practice | N2 | W1 |
| 6 | Lambda and API Gateway; running the attack scripts safely | N2 | W1 |
| 7 | CloudTrail, S3 bucket policies, Flow Logs, Config, Athena | N3 | W2 |
| 8 | boto3: sessions, pagination, retries, Moto tests; writing a collector | N4 | W2 |
| 9 | IAM policy simulator, Reachability Analyzer | N4 | W3 |
| 10 | CloudTrail LookupEvents, Config history, log validation; building the provenance engine | N5 | W3 to W4 |
| 11 | SAM: templates, `sam build`, `sam deploy`, logs; EventBridge rules; SQS | N6 | W4 |
| 12 | Step Functions, task tokens, Cognito, SNS; Lambda permissions | N6 | W4 |
| 13 | X-Ray, CloudWatch metrics, SSM Automation, Stratus Red Team | N6 | W4 |
| 14 | Secrets Manager, DynamoDB TTL, applying changes with rollback, Access Analyzer | N6, N7 | W5 |
| 15 | GuardDuty, Security Hub, Macie, Inspector, Detective (if allowed) | N8 | W5 to W6 |
| 16 | Cost Explorer, final teardown, reading the bill | N9 | W6 |

Suneesh does not need these lessons for his phases. Lessons 1 and 9 are useful background for him if he has time.
