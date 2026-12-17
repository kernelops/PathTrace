# AWS console tour

What to open if your guide says "show me AWS", what to say at each stop, and every configuration worth
knowing. Region for everything: **ap-southeast-2 (Sydney)**. IAM is global, and CloudTrail's IAM events
are recorded in us-east-1.

Sign in as the `pt-admin` IAM user (the account's sign-in page, not the root user; the Free plan has none).
Switch region to **Asia Pacific (Sydney)** first, and check it again whenever a page looks empty.

## What is up, and what is not

| Stack | Where it comes from | State between demos |
|---|---|---|
| **Bootstrap** | `infra/bootstrap` | Always up |
| **Telemetry** | `infra/telemetry` | Always up |
| **Response plane** | `infra/response` | Always up (kill switch `false` between demos) |
| **Vulnerable lab** | `infra/lab` | **Down** until you run `make up ENV=vuln ...` |

So with the lab down, EC2, the lab buckets, the API and the roles under `/pathtrace/` don't exist. If your guide
wants to see them, bring the lab up before the meeting (about 5 minutes, `docs/demo.md`). Check the state with:

```
. scripts/reader_env.sh
aws cloudformation describe-stacks --stack-name pathtrace-response --query "Stacks[0].StackStatus" --output text
aws ec2 describe-instances --query "Reservations[].Instances[].[InstanceId,State.Name]" --output text
aws ssm get-parameter --name /pathtrace/response/enabled --query Parameter.Value --output text
make sweep
```

## The tour (about 10 minutes)

Do the stops in this order. It follows the story: who is allowed to act, what is the target, what is recorded,
what reacts.

### 1. IAM: who can do what (2 min)

**Console → IAM → Roles.** Search `pt-`.

| Role | What to say | Settings to point at |
|---|---|---|
| `pt-deployer` | "Builds and destroys the stacks. Administrator, but capped." | **Permissions boundary** `pt-deployer-boundary`: denies billing, organizations, changes to the core roles, removing boundaries, deleting the state bucket |
| `pt-reader` | "Read-only. The collector and sweeper use it." | Trust policy: only `pt-admin`, **and only with MFA** (`aws:MultiFactorAuthPresent`) |
| `pt-apply` | "The only identity that can change anything. Only the 14 fix types." | Policy `pt-apply-fixes`: every statement is limited to resources tagged `pathtrace:scope=lab` or under the IAM path `/pathtrace/`. Session at most 1 hour. |
| `pt-attacker` | "A deliberately weak user for attack demos." | Under `/pathtrace/` with the lab containment boundary, no access keys |

**IAM → Users → `pt-admin`:** the one human identity. Show **Security credentials → MFA device assigned**.

Say: "Everything the tool does goes through a role that needs my MFA code, and each role is the narrowest it can
be. A mistaken or malicious patch still can't leave the lab."

### 2. The vulnerable lab (3 min, only when it is up)

**EC2 → Instances:** `web-server`, t3.micro. Open it: **Security → Security groups → `pt-web`**. Show inbound
rules: port 80 from anywhere, port 22 from `0.0.0.0/0` (the planted weakness P1), 8080 from one IP. Under
**Details → Instance metadata options** show IMDSv1 allowed (the SSRF weakness, P2).

**S3:** three buckets. `pt-customer-data-<account>` (synthetic customer data), `pt-public-assets-<account>`
(public on purpose, P5), and an empty one for a decoy. Open the customer bucket → **Permissions** to show the
policy and Block Public Access.

**Lambda:** `orders-fn` and `url-fn`. Open `url-fn → Configuration → Function URL`: **Auth type NONE** (P4).
**API Gateway → `orders`:** route `GET /orders` with no authorizer (P3).

**DynamoDB → `customers`**, **Secrets Manager → `db-creds`**, **KMS:** the table, secret and key the paths end at.

**IAM → Roles → search `web-role`, `admin-role`, `intern-role`:** show the policies behind the identity paths.
**IAM → Users:** `dev-priya`, `ci-bot`, `contractor`, `support-user`.

Say: "Everything has the tag `pathtrace:scope = lab`. That tag is how `pt-apply` and the responder know what they
may touch."

### 3. CloudTrail: the record (1.5 min)

**CloudTrail → Trails → `pt-evidence-trail`.** Settings to show:

- **Log file validation: enabled.** Each hour CloudTrail writes a signed hash of the logs, so an edit is detectable.
- **Apply to all regions: no**, **global service events: yes**. The Free plan limits multi-region features.
  Global (IAM, STS) events are still captured.
- Storage: S3 bucket `pt-evidence-<account>`, plus a copy to CloudWatch Logs `/pathtrace/cloudtrail`.
- **Event selectors:** management events, plus S3 data events on the customer bucket only (to keep cost down).

**CloudTrail → Event history:** filter by event name `RevokeSecurityGroupIngress` or `AuthorizeSecurityGroupIngress`.
That is the event N6 reacted to, and the one provenance looks for.

Say: "This is the evidence. Everything PathTrace says about who changed what comes from here."

### 4. Athena: asking the logs questions (1 min)

**Athena → Query editor.** Workgroup `pathtrace`, database `pathtrace`. Open **Saved queries**:
`who-changed-a-resource`, `what-did-this-principal-do`, `data-events-on-sensitive-bucket`,
`connections-seen-for-a-security-group-rule`. Run `who-changed-a-resource`.

Workgroup setting to mention: a **512 MB scan limit per query**, so a mistake costs cents, not dollars.

### 5. The response plane (3 min): the part to show live

**EventBridge → Rules** (Sydney): about 14 rules named from `PT-D01` to `PT-D20`. Open `PT-D03`:
"Security group opened to 0.0.0.0/0 on an admin port". Show **Event pattern** and **Targets: the ingest queue**.

**Step Functions → State machines → `ResponseSM-...`:** open **Definition** for the workflow graph:
`CheckKillSwitch → Enrich → Correlate → Decide → Remediate → VerifyAction → Notify`. Open **Executions** and click
the latest one: the graph lights up the path that run took, with timings per step.

**Lambda:** about 20 functions named `pathtrace-response-...` (ingest, poll, enrich, remediate-sg and so on).
Open one → **Configuration → Environment variables** (`ALLOWED_SCOPES=lab`, `COOLDOWN_SECONDS=600`,
`ACTION_CAP=10`) and **Permissions** to show it can only touch what its job needs.

**Systems Manager → Parameter Store → `/pathtrace/response/enabled`:** the **kill switch**. `false` means it
records and emails but changes nothing.

**DynamoDB → `pathtrace-response` → Explore items:** one item per run, with times `t0` to `t4` (these give
MTTD and MTTR), the action taken, and the **undo record saved before the change**.

**SNS → Topics, SQS → Queues:** the alert email topic, the ingest queue, and the dead-letter queue (failures
land there and raise an alarm).

**Cognito → User pools:** why approval links need a sign-in.

Say: "Detection to fix in about a minute, nothing running when idle, and every change has a kill switch, a scope
limit, a cooldown, a cap and an undo."

### 6. Cost: the guardrail (30 s)

**Billing and Cost Management → Budgets:** `pt-monthly-5-usd`, `-10-`, `-20-`, alerts at 80% and 100%, and the
budget action `pt-spend-stop` at the top limit. **Cost Explorer:** spend by service for the month.

## Every configuration, in one table

| Area | Setting | Value | Why |
|---|---|---|---|
| Account | Plan, region | Free plan, ap-southeast-2 only | AWS assigns it; several services are blocked |
| Account | Credits | $139.44 until 11 May 2027 | |
| IAM | Human identity | one IAM user `pt-admin`, access key + virtual MFA | No root user on the Free plan |
| IAM | Role trust | `pt-admin` with MFA only | A stolen key alone can't assume a role |
| IAM | Deployer cap | permissions boundary `pt-deployer-boundary` | Even admin scripts can't escalate |
| IAM | Applier scope | tag `pathtrace:scope=lab` or path `/pathtrace/` | A fix can't touch anything else |
| IAM | Lab containment | every lab principal carries `lab-containment` | Weak identities stay inside the lab |
| S3 | State bucket | versioned, encrypted, public access blocked, delete denied | Terraform state |
| S3 | Evidence bucket | versioned, AES256, CloudTrail-only write, 90-day expiry | Logs |
| CloudTrail | Trail `pt-evidence-trail` | validation on, global events on, single region, data events on one bucket | Evidence with tamper detection |
| CloudWatch | Log group `/pathtrace/cloudtrail` | 30-day retention; 4 alarms (root use, console sign-in without MFA, trail changes, IAM policy changes) | CIS alarms |
| VPC | Flow Logs | all traffic, 60 s aggregation, 14-day retention | Network evidence |
| Athena | Workgroup `pathtrace` | 512 MB scan cap, results expire in 14 days, 4 saved queries | Cheap, safe queries |
| Config | Recorder | off by default (`make config-on`), 3 managed rules | It bills per item |
| EventBridge | 14 rules + 7-day archive | patterns compiled from `rules/detections/*.yml` | Real-time detection and replay |
| EventBridge | Poller | every minute, reads CloudTrail in us-east-1 | IAM events are recorded there; EventBridge is blocked there |
| Lambda | 20 functions | Python 3.12, 256 MB, 30 s, shared layer, X-Ray tracing | Each workflow step |
| Step Functions | `ResponseSM` | kill switch → enrich → correlate → decide → act → verify → notify | Auditable flow |
| SQS | ingest queue + DLQ | batch 5, max concurrency 2 | No event is lost |
| DynamoDB | `pathtrace-response` | on demand | Runs, undo records, cooldowns |
| SSM | `/pathtrace/response/enabled` | `false` at deploy | Kill switch |
| Responder | Cooldown / cap | 600 s per resource / 10 changes per hour | The plane and a person can't fight; runaway protection |
| Responder | Approval | 900 s, silence counts as denial; Cognito JWT on the link | Human-in-the-loop rules |
| Budgets | 3 budgets + action | $5, $10, $20 | Cost guardrail |

## What is blocked on this account, and what we did instead

AWS's policy on the Free plan denies **GuardDuty, Security Hub, Macie, Inspector, Detective, Trusted Advisor,
Reachability Analyzer and IAM Identity Center**, and denies most services outside Sydney. Be ready to say so if
your guide asks "why not GuardDuty?":

- Detection is our own: 20 rules compiled to EventBridge patterns, mapped to MITRE ATT&CK.
- Network reachability is computed in our graph; AWS's analyzer isn't available. The verifier's second opinion uses
  IAM Access Analyzer's policy checks and the IAM policy simulator, which are allowed.
- EventBridge doesn't run in us-east-1 here, so IAM events are found by polling CloudTrail each minute, and
  reported separately with their longer detection time.

## If the lab is down when your guide asks

Show stops 1 (IAM), 3 (CloudTrail), 4 (Athena), 5 (response plane) and 6 (cost), which are all up. For the lab
resources, open the Terraform (`infra/lab/*.tf`) and say: "built from this code, torn down after every session to
avoid cost, rebuilt in five minutes." Then offer to rebuild it live: `make up ENV=vuln ...` takes about 5 minutes,
which is a good time to explain the architecture.
