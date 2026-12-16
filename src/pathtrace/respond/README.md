# The response plane (Lambda code)

Phase N6. The code behind `infra/response/`: what runs when a detection rule fires in AWS. Everything here runs
offline under Moto, with a fake Step Functions that executes the real `statemachine.asl.json` on the real
handlers (`tests/fakes/fake_state_machine.py`). What is not tested without AWS is listed at the end.

```
EventBridge rules ──► SQS ──► ingest ─┐                                    ┌─ RecordOnly ──► notify
                                      ├─► Step Functions: kill switch → enrich → correlate → decide ─┤
CloudTrail LookupEvents ──► poll ─────┘                                    ├─ RequestApproval ─► (a person) ─┐
        (us-east-1, every minute)                                          └─ remediate_* ◄──────────────────┘
                                                                                   │
                                                              verify_action ──► notify (email, MTTD, MTTR)
```

## Two doors in

| Door | Events | Delivery | How |
|---|---|---|---|
| EventBridge → SQS → `ingest` | everything recorded in `ap-southeast-2` | `regional` | seconds |
| `poll`, every minute | IAM, global STS and sign-in calls, recorded in `us-east-1` | `global` | minutes: CloudTrail's own lag plus up to a poll interval |

This account cannot run EventBridge in us-east-1 (`docs/aws-account-notes.md`), so the IAM rules (D05 to D08, and
D09 to D11 for the part of their events that is global) are fed by `detect/poll.py` and the `poll` handler. Rules
that both doors can reach (`delivery: both`) are de-duplicated: a run is keyed `<rule>:<event id>` and written
with a condition, so an event that comes in twice makes one run. MTTD and MTTR are reported per delivery.

## The workflow

| Step | Handler | What it does |
|---|---|---|
| 1 | `check_kill_switch` | reads `/pathtrace/response/enabled`. Only the text `true` is on; missing, other text, or an error reading it is off. Off goes straight to `RecordOnly` |
| 2 | `enrich` | OTX for the first public address, cached in DynamoDB. A failure never stops the run |
| 3 | `correlate` | joins the alert to the uploaded attack paths (`PATH#` items), raises severity if it earns it, re-scores the paths |
| 4 | `decide` | `remediate`, `approve` or `record` (`decision.py`) |
| 5 | `request_approval` | `human` rules only. Stores the task token under a random id, emails two links. 15 minutes, silence is a denial |
| 6 | `remediate_*` | one Lambda per action, each allowed one change on lab-scoped resources |
| 7 | `verify_action` | reads the resource again; fails the run if the change is not there |
| 8 | `notify` | saves the run, publishes MTTD and MTTR, emails |

Every Task has a `Catch` into `NotifyFailure`, so a failed step ends in an email and a `FAILED` execution
(and the `WorkflowFailedAlarm`), never in silence. Messages that cannot be ingested go back to the queue and
after three tries to the dead-letter queue (`DeadLetterAlarm`).

## What decides whether the plane acts

`decide` asks, in order, and the first "no" means *record only*:

1. Is the rule's mode `notify`, or its action one with no remediation (`actions.MANUAL`)?
2. Does the event name a **safe target** for the action? Ids are matched against the exact shape AWS uses
   (`sg-` plus hex, a bucket name, an access key id, ...); an event from another region is refused. The event is
   hostile input: an attacker chooses names and ids.
3. Was this resource changed within the cooldown (default 600 s)?
4. `human`: ask. `auto`: act if the correlated severity reaches `AUTO_MIN_SEVERITY` (default `medium`; the build
   plan says high, but rule D17 is medium and `auto`, so the default lets every `auto` rule act).

The remediation then repeats its own checks, because a person may take 15 minutes to approve:

| Safeguard | Where | Effect |
|---|---|---|
| Kill switch, again | `steps.remediate` | switched off while waiting means nothing is changed |
| Scope | `remediations.*.before` and the Lambda's IAM policy | only `pathtrace:scope=lab` resources (the trail also `telemetry`) or IAM under `/pathtrace/`. Out of scope: skipped, no undo, no cooldown |
| Already done | `before` | a rule already gone, a key already inactive: skipped |
| Cooldown | `store.claim_cooldown` | conditional write; one change per action and resource per period |
| Action cap | `store.take_action_slot` | at most `ACTION_CAP` (10) automatic changes per hour in the account |
| Undo first | `run_remediation` | the `UndoRecord` is written before the change, so a change can never lack one |

A remediation that fails leaves its cooldown in place on purpose: a failing action must not be retried in a loop.
The Step Functions retry on a remediation covers only `Lambda.*` errors (before the function ran).

## The ten actions

| Action | Rule | Mode | Does | Undo restores |
|---|---|---|---|---|
| `revoke_sg_rule` | D03 | auto | revokes the exact rule ids the event created (found again by shape if the event has none), only if still open to the world on an admin port | the rule, with its description |
| `start_logging` | D01 | auto | starts a trail stopped by `StopLogging` (`DeleteTrail`, `UpdateTrail`, `PutEventSelectors` are manual) | stopped |
| `reenable_public_access_block` | D04 | auto | all four Block Public Access settings on | the earlier setting, or none |
| `unshare_snapshot` | D14 | auto | removes `all` and the accounts the event added | the grants |
| `enforce_imdsv2` | D17 | auto | `HttpTokens=required` | the earlier value |
| `start_config_recorder` | D18 | auto | starts a recorder named `pt-*` | stopped |
| `disable_access_key` | D05 | human | makes the new key inactive | the earlier status |
| `detach_admin_policy` | D06 | human | detaches `AdministratorAccess` or `IAMFullAccess` | attached |
| `revoke_sessions` | D11 | human | inline deny of every session issued before now (the console's "Revoke active sessions") | the earlier policy, or none |
| `cancel_key_deletion` | D15 | human | cancels deletion and enables the key | disabled, and deletion scheduled again |

Eight actions that rules name have no remediation: `recreate_flow_logs`, `revert_policy_version`,
`restore_trust`, `restore_auth` (the previous settings are not in the event), `review_secret_read`,
`review_function`, `review_bulk_read` (a person judges) and `rescore_paths` (correlation already does it). They
are recorded and emailed. A rule asking for them in `human` mode does not ask for an approval, because there is
nothing to approve.

Undo is deliberate and manual: `pathtrace respond undo <run id>` replays the stored steps backwards with the
credentials in the shell, and marks the run `undone`.

## The table

One on-demand DynamoDB table (`store.py` lists the key prefixes): runs (`ALERT#`), undo records, cooldown locks,
the hourly cap, approvals, the poller's seen ids and watermark, the OTX cache, the uploaded path index and rule
context. Values are JSON text in one attribute, so no float reaches DynamoDB. `ttl` is checked on every read
because DynamoDB deletes late.

## From a laptop

```
pathtrace index --from data/snapshots/vuln/<scan>.json --out index.json
pathtrace respond upload --index index.json --context context.json     # paths and rule context into the table
pathtrace respond export --out responses.json                          # the dashboard's Response page
pathtrace respond summary --from responses.json                        # MTTD and MTTR per delivery and mode (M8)
pathtrace respond undo run-...                                         # put back what a run changed
pathtrace respond template --check                                     # EventBridge block of template.yaml is current
```

All of them take `--profile`, `--region` and `--table` (default `pathtrace-response`).

## Not tested without AWS

Moto is not AWS. These are for the live runs (`infra/response/README.md`, "First deployment"):

* delivery by EventBridge, SQS redelivery, the dead-letter queue, Step Functions retries, timeouts and the real
  15-minute wait, X-Ray traces;
* the IAM policies and their tag conditions (the code checks scope too, the policy is the second lock). Whether
  `cloudtrail:StartLogging` and `config:StartConfigurationRecorder` accept the condition keys used is unconfirmed;
* the Cognito authorizer and the approval links;
* CloudTrail `LookupEvents` delay, throttling and the real shape of the `responseElements` that each remediation
  reads (the samples are hand-made until the recorded events, handoff H8, arrive);
* the layer on Lambda (it is built for Linux and Python 3.12; the import check here runs on the build machine).
