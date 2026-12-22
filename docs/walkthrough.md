# PathTrace walkthrough

What the project is, what runs where, every AWS service it uses and why, every dashboard page, and a script
to present it. The short day-of checklist is `docs/demo.md`, and what to show in the AWS console is in
`docs/aws-tour.md`.

## 1. The idea in one paragraph

Cloud scanners list misconfigurations: "SSH is open", "this role has s3:*". They don't say which of those an
attacker can chain together to reach your data. PathTrace reads a real AWS account, builds a graph of who can
reach what, and finds **attack paths**: complete routes from an entry point (the internet, a leaked key, an
outside account) to sensitive data. For each path it says who created each link (from CloudTrail), proposes the
cheapest fix, proves the fix is safe before applying it, and runs an automatic responder in AWS that undoes
dangerous changes within a minute.

## 2. What runs where

```
 YOUR LAPTOP                                        AWS (account in ap-southeast-2, Sydney)
 ─────────────────────────────                      ─────────────────────────────────────────────
 pathtrace (Python)                                  1. Bootstrap  : roles, budget, state bucket   (always on)
   collect  ── reads with pt-reader ──────────────▶  2. Lab        : the vulnerable target         (up only while testing)
   scan / paths / fix / verify   (offline)           3. Telemetry  : CloudTrail, logs, Athena      (always on, ~free)
   provenance ── queries Athena / CloudTrail ─────▶  4. Response  : EventBridge + Step Functions  (always on, ~free)
   apply / undo ── as pt-apply ───────────────────▶        └── watches the lab and fixes it on its own
   dashboard (web UI, 127.0.0.1:8501)
 Terraform / SAM  ── as pt-deployer ──────────────▶  builds and destroys stacks 1-4
```

- **The laptop is the security tool.** The analysis (graph, attack paths, IAM evaluation, verifier, dashboard,
  report) all runs locally on saved files. No server hosts PathTrace.
- **AWS holds the target and the sensors.** The lab is the deliberately vulnerable "company"; telemetry records
  everything that happens in the account; the response plane reacts in real time.
- **The only parts that run in the cloud by themselves** are the response plane's Lambdas and workflow, because
  reacting in under a minute can't wait for your laptop.

## 3. How information gets out of the lab

There are three channels. Each answers a different question.

| Channel | How | Question it answers | Where it lands |
|---|---|---|---|
| **Configuration** | `make collect`: 12 collector plugins call read-only AWS APIs (IAM authorization details, buckets and policies, security groups, instances, snapshots, KMS keys, Lambda, API Gateway, DynamoDB, secrets, SNS/SQS, RDS, logging). Runs as `pt-reader`. | What does the account look like right now? | `data/snapshots/vuln-<time>.json` on the laptop |
| **History** | CloudTrail writes every API call to the evidence bucket. `make provenance` queries it with Athena (and CloudTrail LookupEvents for recent calls). | Who created this weakness, and when? | `data/provenance/vuln.json` |
| **Live events** | CloudTrail sends each API call to EventBridge in the same region, within seconds. IAM calls (recorded in us-east-1) are found by a Lambda that polls CloudTrail every minute. | Is something dangerous happening right now? | The response plane's DynamoDB table; `pathtrace respond export` brings it to the laptop |

Everything after the snapshot is computed offline, so a scan is repeatable and costs nothing.

## 4. The AWS services, their settings, and why

### 4.1 Bootstrap (`infra/bootstrap`, Terraform, built once)

| Service | Configuration | Why it matters |
|---|---|---|
| IAM user `pt-admin` | Access key + virtual MFA device. The only human identity. | The new AWS Free plan has no root user to use day to day. Every other role requires MFA to assume. |
| IAM role `pt-deployer` | Administrator, capped by a **permissions boundary** that denies billing, organizations, editing the core roles, removing boundaries, deleting the state bucket. | Runs Terraform and SAM. Even an admin script can't escalate past the boundary. |
| IAM role `pt-reader` | AWS read-only plus Config, Athena and Cost Explorer reads. | The collector and sweeper. Reading can't break anything. |
| IAM role `pt-apply` | Only the API calls the 14 fix types need, only on resources tagged `pathtrace:scope=lab` or under the IAM path `/pathtrace/`. 1-hour sessions. | The only identity that changes the lab. A wrong fix still can't touch anything outside the lab. |
| IAM role `pt-attacker` + lab containment boundary | Every lab user and role must carry this boundary. | Planted weaknesses stay inside the lab even when exploited. |
| S3 state bucket | Versioned, encrypted, public access blocked, deletion denied. | Holds Terraform state, so lab builds and teardowns are repeatable. |
| AWS Budgets | Monthly budgets of $5, $10 and $20, alerts at 80% and 100%; a budget action at the top one. | Cost guardrail for a student account. |

Region is fixed to **ap-southeast-2** by the Free plan. Several services are blocked by AWS's policy on this plan
(GuardDuty, Security Hub, Macie, Inspector, Detective, Reachability Analyzer); `docs/aws-account-notes.md` has
the list and what we used instead.

### 4.2 The vulnerable lab (`infra/lab`, Terraform, `make up` / `make down`)

About 73 resources. The same code builds three versions:

- `vuln`: all 12 weaknesses planted (`P1` to `P12`);
- `clean`: the same company with none of them, which must produce zero attack paths;
- `nearmiss`: six **decoys** (`D1` to `D6`) that look vulnerable but aren't, to prove PathTrace doesn't cry wolf.

What's in it:

| Part | Configuration |
|---|---|
| Network | One VPC with a public and a private subnet (a second private one only when RDS is on), internet gateway, an S3 gateway endpoint, a network ACL, security group `pt-web` (80 open; 22 open in `vuln`; 8080 open to your IP only for the SSRF demo) |
| Compute | `web-server`: t3.micro, Amazon Linux 2023, instance role `web-role`; IMDSv1 allowed in `vuln`. A backup EBS volume and snapshot. |
| Data | S3 buckets `pt-customer-data-<account>` (synthetic customer records), `pt-public-assets-<account>`, and an empty third bucket used by decoy D2; DynamoDB table `customers` (on demand); Secrets Manager secret `db-creds`; a KMS key; RDS PostgreSQL (off by default to save money) |
| Serverless | `orders-fn` behind an HTTP API (`GET /orders`); `url-fn` with a Lambda function URL |
| Identities | Users `dev-priya`, `ci-bot`, `contractor`, `support-user`; roles `intern-role`, `analyst-role`, `data-role`, `admin-role`, `partner-role`, `dev-fn-role` and others, all under `/pathtrace/` |
| Tags | Everything carries `pathtrace:scope=lab`, which is what `pt-apply` and the response plane check before changing anything |

The 12 planted attack paths (each has a working attack in `attacks/P<n>.sh`):

| | Weakness | Route to data |
|---|---|---|
| P1 | SSH open to the world | internet → web server → web-role → customer data |
| P2 | SSRF bug + IMDSv1 | internet → app fetches the metadata service → steals web-role keys |
| P3 | API route with no authorizer | internet → orders API → customers table |
| P4 | Function URL with no auth | internet → url-fn → reads any secret |
| P5 | Public bucket | internet → public-assets bucket |
| P6 | `iam:PassRole` + `lambda:CreateFunction` | dev-priya → creates a function as an admin role |
| P7 | `iam:CreatePolicyVersion` on own policy | ci-bot → rewrites its own policy to admin |
| P8 | `iam:UpdateAssumeRolePolicy` | contractor → adds itself to admin-role's trust |
| P9 | Role chain | intern-role → analyst-role → data-role → customer data |
| P10 | Snapshot shared with everyone | anyone → copies the backup disk |
| P11 | `ssm:SendCommand` | support-user → runs commands on the web server → its role |
| P12 | Trust with no ExternalId | an outside principal → partner-role → data |

The six decoys: a bucket policy that looks public but only allows the VPC endpoint (D1), `s3:*` blocked by a
boundary (D2), port 443 open on a server nobody can route to (D3), read access to a bucket whose KMS key never
lets you decrypt (D4), `s3:*` with an explicit deny on reads (D5), PassRole only to a role Lambda can't use (D6).

### 4.3 Telemetry (`infra/telemetry`, Terraform, always on)

| Service | Configuration | Why |
|---|---|---|
| CloudTrail | One trail, management events, **global service events included** (IAM, STS), **log file validation on** (SHA-256 digests) | The record of every API call. Provenance and detection both start here. Validation proves the logs weren't edited. |
| S3 evidence bucket | Versioned, encrypted, bucket policy lets only CloudTrail write; objects expire after 90 days | Long-term store for the trail and flow logs |
| CloudWatch Logs + metric filters + alarms | Trail copy kept 30 days. Four CIS alarms: root use, console sign-in without MFA, trail changes, IAM policy changes. SNS email. | The basic alerting AWS's own benchmark asks for |
| VPC Flow Logs | All traffic, 60-second aggregation, 14-day retention | Network evidence: who connected to port 22 |
| Athena + Glue | Workgroup capped at 512 MB scanned per query; Glue tables over the CloudTrail and flow-log files; 4 saved queries | SQL over the logs for provenance, at a few cents at most |
| AWS Config | Recorder **off by default** (`make config-on` / `config-off`, it charges per item), 3 managed rules: incoming SSH disabled, S3 public read prohibited, IAM user MFA | A second opinion on configuration and its history |

### 4.4 The response plane (`infra/response`, SAM, always on)

| Service | Configuration | Why |
|---|---|---|
| EventBridge rules | 14 rules, one per regional detection (the other 6 are IAM events, handled by polling). An archive keeps 7 days of events for replay. | Matches dangerous API calls within seconds |
| Lambda (20 functions) | Python 3.12, shared code layer, 30 s timeout. Ingest, poll (every minute, us-east-1), kill-switch check, enrich, correlate, decide, approval request and callback, verify, notify, and 10 remediation functions | Each workflow step is one function with only the permissions it needs |
| SQS queue + dead-letter queue | Events queue up before the workflow; failures go to the DLQ and raise an alarm | Nothing is lost if a step fails |
| Step Functions | The workflow: CheckKillSwitch → Enrich → Correlate → Decide → (auto: Remediate / human: RequestApproval / notify) → VerifyAction → Notify | The visible, auditable decision path |
| DynamoDB | One table: runs, undo records, cooldowns, uploaded attack-path index | State and the audit trail; MTTD/MTTR come from here |
| SSM Parameter `/pathtrace/response/enabled` | The **kill switch**, `false` at deploy | Nothing changes until you switch it on |
| SNS | Alert and approval emails | Tells a person what happened |
| Cognito + HTTP API (JWT) | Approval links need a sign-in (`scripts/approve.sh`) | A forwarded email can't approve a change |
| Secrets Manager | Optional AlienVault OTX key | Threat-intelligence context for IP addresses |
| CloudWatch alarms | DLQ not empty; workflow failures | Failures reach a person |
| SSM Automation runbook | The same SG revoke as a runbook | For the report's Lambda-vs-runbook comparison |

Safeguards built in: kill switch, only `scope=lab` resources, at most one change per resource per 10 minutes
(cooldown), at most 10 automatic changes an hour (cap), an undo record saved **before** every change, and a
verification step that re-reads the resource afterwards.

The 20 detection rules (mapped to MITRE ATT&CK) and what each does:

| Mode | Rules |
|---|---|
| **auto** (fixes immediately) | D01 CloudTrail stopped → restart; D03 admin port opened to the world → revoke; D04 bucket made public → re-block; D14 snapshot shared → unshare; D17 IMDSv1 re-enabled → enforce IMDSv2; D18 Config recorder stopped → restart |
| **human** (emails an approval link) | D02 flow logs deleted; D05 new access key or user; D06 admin policy attached; D07 widened policy version; D08 trust widened; D11 instance credentials used elsewhere; D13 unusual secret read; D15 KMS key deletion; D16 privileged Lambda; D19 bulk reads; D20 auth removed from an API or function URL |
| **notify** | D09 root use or no-MFA sign-in; D10 address listed by OTX; D12 recon burst |

## 5. What runs on the laptop

| Command | What it does |
|---|---|
| `make collect` | Snapshot of the account (about 3 minutes) |
| `make scan` | 25 posture checks (15 map to specific CIS controls, 6 go beyond CIS) + the attack-path engine |
| `make provenance` | Who created each edge, from CloudTrail via Athena |
| `make fix` | For the riskiest paths: find the cheapest cut, generate a patch, run the verifier, save an evidence bundle |
| `make verify PATCH=...` | Run the verifier on any patch (from the baseline, the AI agent or a person) |
| `make apply` / `make undo` | Apply or reverse a verified patch as `pt-apply` |
| `pathtrace agent` | Ask an LLM (local Ollama, a free API, or Bedrock) to write the patch; the verifier still decides |
| `pathtrace respond export / summary` | Bring the response plane's runs to the laptop; MTTD and MTTR |
| `make sweep SPEND=1` | List anything still billing and this month's spend |
| `pathtrace report` | HTML and PDF report per scan |
| `make dashboard` | The web dashboard on the built-in demo data (`http://127.0.0.1:8501`) |
| `make live-dashboard` | The web dashboard on your real results, with Approve and Undo on live AWS |
| `make ui-build` | Rebuild the dashboard UI after changing `ui/` (needs Node 22; not needed to run it) |

The verifier's checks:

| Check | Question |
|---|---|
| V0 | Does the patch use only the 14 allowed operations, and apply cleanly to a copy of the account? |
| V1 | Is the target path gone? |
| V2 | Did the change open any new path? |
| V3 | Does normal use still work? (the replay set: real actions the app performs) |
| V4 | Is it the smallest change that works? |
| V5 | Does AWS IAM Access Analyzer accept every policy the patch writes? (needs AWS) |
| V6 | Does AWS agree the access is removed? (Access Analyzer + IAM simulator; skipped for network-only fixes) |

## 6. The dashboard, page by page

Nine pages, in a React app with a light and a dark theme. Open it with `make live-dashboard` (your results) or
`make dashboard` (demo data), then **http://127.0.0.1:8501**. It listens on 127.0.0.1 only and loads nothing from
the internet. The sidebar has the page list; the top bar has the **Scan** selector and the theme switch (Light, Dark or
System; System, the default, follows the computer's colour scheme live; the choice is remembered). The Attack paths, Provenance and Verification pages also have an **Attack path**
picker, named by route ("62 internet → s3:pt-customer-data (4 hops)": risk score, start, target, length). Clicking a
row in any path table or a node in the big graph opens it too. The old Streamlit dashboard is still available as
`pathtrace dashboard --legacy`.

| Page | What's on it | What to say |
|---|---|---|
| **Overview** | Findings by severity, definite attack paths by severity, score and CIS charts, the highest-risk paths, the trend across scans, cost this month (after `make sweep SPEND=1`) | "One scan of the lab: this many misconfigurations, and these are the ones that actually form a route to data." |
| **Findings** | Every posture finding in a sortable, filterable table (show or hide any column), the evidence for one finding, a CIS-area and severity heat map, the full catalogue of 25 checks, checks skipped for missing data, CSV and JSON export, MITRE technique chips | "This is what a normal scanner gives you. It's a list without context." |
| **Attack paths** | **Every path merged into one interactive block diagram**, left to right from the entry points, boxes coloured by kind (entry, identity, role, network, server, data), red arrows are the cheapest fixes. Drag to pan, Ctrl+scroll or the buttons to zoom, hover for details, click a box or arrow to highlight and list the paths through it, search, filter by kind and edge type, focus 1 to 3 hops, full screen. A big graph opens at a readable size (text about 9 px) on the boxes that lie on paths; **Fit all** shows the whole of it and **Readable view** goes back. Below: the ranked list, and the selected path with its chain, the score breakdown and the fix | The main idea. Show the big graph first ("this is the whole attack surface"), click the customer-data node, open the top path, follow its chain and point at the red edge. |
| **Provenance** | For each edge of the selected path: who created it, the CloudTrail event, the time, confidence (confirmed, likely, unknown) | "This tells you who to talk to, and whether the change came from our Terraform or from somewhere else." |
| **Verification** | A badge per check V0 to V6, the checks table, then the chain before and after (removed edge dashed), the patch, what changed, candidates tried, the evidence bundle download | "The tool proves a fix is safe before offering it." Switch between paths: each opens instantly. |
| **Alerts** | The detection alerts of a scan (needs the scan's events file) on a timeline, each joined to the attack paths it touches, with the path score before and after | "These are the dangerous changes someone made, and which attack routes each one opened." |
| **Response** | The response plane's runs: rule, severity, resource, action, mode, status; MTTD and MTTR distributions split by delivery and mode; a waterfall of one run's steps; runs waiting for approval with Approve and Deny; Undo for runs that changed something (asks for your MFA code) | "N6 did this on its own: detected, fixed and verified." |
| **Auto-response** | The second mechanism, the one that patches AWS without a person: a diagram of EventBridge, the Step Functions workflow and the 10 remediation Lambdas, the median seconds spent at each step (or, with **Show**, one run's own seconds, its route and its five times; a time the file lacks says so and is never shown as zero), the 20 detection rules, the safeguards (kill switch, cooldown, hourly cap, minimum severity, approval timeout), the 9 record-only actions and the approval queue. It reads saved runs and settings. It cannot call AWS | "Here is what happens in the minute after someone opens SSH, and the limits that stop it going wrong." |
| **MITRE ATT&CK** | The ATT&CK for IaaS matrix (v20.1) with every technique coloured by what PathTrace has for it (detection rule, posture check, graph edge, attack path), coverage by tactic, the gaps, and a drawer per technique with the rules, checks, runs and alerts that use it and where each mapping comes from. Technique chips also appear on Findings, Alerts, Auto-response and the path and run details | "Every finding and alert is mapped to the standard attacker playbook, and here is what we do not cover." |

`make live-dashboard` saves every path's graph and fix first (about 5 minutes the first time after a new
collect, a few seconds when nothing changed). After that every page and path opens in under a second.

## 7. Presentation script (15 to 20 minutes)

Prepare the day before with the commands in `docs/demo.md`, plus `make sweep SPEND=1` (reader credentials) and
`scripts/make_live_workspace.sh`. Keep a terminal next to the browser.

**1. The problem (1 min, no screen).**
"Cloud scanners give you a long list of misconfigurations. Attackers don't think in lists. They chain small
mistakes. I built PathTrace to find those chains in a real AWS account, explain them, fix them safely, and
respond automatically."

**2. The setup (2 min, show section 2's diagram or the AWS console).**
"PathTrace runs on my laptop. In AWS I built a small fake company with Terraform: a web server, buckets with
customer data, an API, a few users and roles. I planted 12 realistic weaknesses. There's also a clean copy with
none, and a copy with six traps that look vulnerable but aren't. CloudTrail records every API call, and a
serverless responder watches the account."
Optionally open the AWS console: EC2 (the web server), S3 (the buckets), CloudTrail (event history), Step
Functions (the workflow graph).

**3. Collect (1 min, terminal, optional).**
Show the start of `make collect` or its saved output: "It reads the account with a read-only role. The result
is one JSON file. Everything after this is offline."

**4. Overview → Findings (2 min).**
"25 checks found this many problems. But which ones matter?"

**5. Attack paths (4 min).**
Select the top path. Walk the graph aloud: "From the internet, port 22 is open on this security group, which
protects this server, which runs as web-role, which can read the customer bucket. Four links. Breaking any one
stops the attack. PathTrace picks the cheapest: close the SSH rule." Then pick an identity path (P7 or P8):
"No network here. ci-bot can rewrite its own policy, so a leaked key becomes admin. PathTrace evaluates IAM
policies the way AWS does, including boundaries and explicit denies. That's why the decoys don't show up."

**6. Provenance (1 min).**
"Each link is traced back to the CloudTrail event that created it: who, what and when."

**7. Verification (2 min).**
"Before a fix is offered, it is applied to a copy of the account and checked: the path is gone, nothing new
opened, normal use still works, and it's the smallest change. Here's the graph before and after."

**8. Live fix with N7 (2 min, terminal).**
Run P1 (open), `make apply`, wait 15 seconds, run P1 again (blocked). "It applied the change as a role that can
only touch lab resources, and saved an undo record first."

**9. Live automatic response with N6 (3 min).**
`make undo` to reopen SSH (this acts as the attacker). Explain the workflow while waiting about a minute. Run
P1: closed again. Show the alert email. Export, rebuild the workspace, reload the Response page: the new run and
its MTTD and MTTR. Remember the 10-minute cooldown between the two SSH demos.

**10. Close (1 min).**
"PathTrace finds attack paths, not just findings; traces who caused them; proves fixes before applying them;
and responds in about a minute, with a kill switch, scoped permissions and undo for every change. It runs on
the AWS Free plan for a few cents."

Questions to expect are listed in `docs/demo.md`.

## 8. If something goes wrong on the day

| Problem | Do this |
|---|---|
| AWS or the Wi-Fi is down | `make dashboard`: the built-in demo workspace, no AWS needed |
| A command says the credentials expired | Load them again: `. scripts/deployer_env.sh` (or `reader_env.sh`, `apply_env.sh`) |
| N6 doesn't close SSH | Check the kill switch is `true`; check the 10-minute cooldown; look at Step Functions in the console |
| P1 still open right after `make apply` | Wait 15 seconds; security-group changes take a moment to reach the network |
| A dashboard page is slow or blank | It's loading (the Stop button at the top right means it's busy). If you skipped `make live-dashboard`, run `pathtrace precompute --workspace data/live` once |
