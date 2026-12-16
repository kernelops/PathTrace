# infra/response

Phase N6. The SAM stack of the response plane. Written and checked offline; **not yet deployed**. The code it
runs is `src/pathtrace/respond/` (see its README for how the workflow behaves).

| File | What |
|---|---|
| `template.yaml` | the stack: table, queue and dead-letter queue, topic, kill switch, OTX secret, the Lambdas, the state machine, Cognito, the approval API, alarms, the EventBridge archive, the SSM runbook. The block between `BEGIN GENERATED RULES` and `END GENERATED RULES` is written by `pathtrace respond template` from `detections.json` |
| `statemachine.asl.json` | the workflow (plan section 12, Figure 5) |
| `detections.json` | the compiled rules (`pathtrace rules compile`), also read by the Lambdas as `/opt/detections.json` |
| `samconfig.toml` | stack name, region, capabilities, the tag `pathtrace:scope=response` |
| `build/layer/` | built by `scripts/build_layer.sh`; not committed |

## Checks that need no AWS

```
pathtrace rules compile --check       # detections.json matches rules/detections/
pathtrace respond template --check    # the EventBridge rules in template.yaml match detections.json
pytest tests/unit/test_respond_*.py   # handlers, the real state machine, safeguards, template and script checks
```

The template passes `cfn-lint` and the state machine passes `asl-validator` (neither is a dependency of the
project; run them from a scratch install). Neither proves that a deploy succeeds.

## First deployment (Nishant)

1. `. scripts/deployer_env.sh`, then `make response-up SAMARGS="--parameter-overrides AlertEmail=you@example.com"`.
   This builds the layer, runs `sam build` and `sam deploy`. The plane is deployed **switched off**
   (`KillSwitchInitial=false`): it records and emails, and changes nothing.
2. Confirm the SNS subscription email.
3. `make check-patterns` (or `scripts/check_patterns.sh`): AWS's own matcher must agree with the local one on
   the 28 samples. If it does not, a pattern means something different in AWS than offline; fix the rule.
4. Upload what the Correlate step and the context-hungry rules need, from the last scan:
   `pathtrace index --from <snapshot> --out index.json` then
   `pathtrace respond upload --index index.json --context context.json`.
5. OTX (optional): `aws secretsmanager put-secret-value --secret-id pathtrace/otx-api-key --secret-string '{"api_key":"..."}'`.
   Without it, alerts carry no OTX context and rule D10 is reported as skipped (metric `RulesSkipped`).
6. Approvers: create the users in the pool, then give each a permanent password.
   `aws cognito-idp admin-create-user --user-pool-id <UserPoolId> --username a@example.com --message-action SUPPRESS`
   and `aws cognito-idp admin-set-user-password --permanent ...`.
7. Switch on: `aws ssm put-parameter --name /pathtrace/response/enabled --type String --value true --overwrite`.
8. Open SSH to the world on `pt-web` (`aws ec2 authorize-security-group-ingress ...`). Expect: the rule gone in
   seconds, an email with MTTD and MTTR, and a run in the table. `pathtrace respond export` shows it.

### The exit criteria, and what covers each

| Criterion (build.md Phase 6) | Offline | Live |
|---|---|---|
| 20 rules compile; pattern tests | compiler, local matcher, 28 samples | `scripts/check_patterns.sh` |
| Open SSH closed automatically, 10 runs for M8 | `test_respond_workflow.py` (full flow, ten runs, MTTD and MTTR split by delivery) | step 8 ten times; `pathtrace respond summary` |
| Approval flow including timeout as denied | approve, deny, silence, late, replayed, anonymous, expired | `scripts/approve.sh` against the real API |
| Every action has a stored undo; kill switch and cooldown tested | undo written before the change; kill switch read twice; cooldown and cap | the same on real resources, `pathtrace respond undo` |
| Failures reach the DLQ and send an alert | a failing message is reported alone and the half-made run removed | stop the state machine's role, send an event |

## Things to know

* **Approval links need a sign-in.** The API has a JWT authorizer, as the plan asks, so a link in an email cannot be
  opened by a browser alone. `scripts/approve.sh approve "<link>"` signs in to Cognito and answers. The email says so.
* **IAM events arrive late.** They are found by polling `LookupEvents` in `us-east-1` each minute, so MTTD for
  `global` runs is minutes. Report both (`pathtrace respond summary` does).
* **The plane's own resources are tagged `pathtrace:scope=response`**, so no remediation can ever touch the plane.
  The trail belongs to the telemetry stack (`pathtrace:scope=telemetry`), so the logging function allows `lab` and
  `telemetry`. The Config recorder cannot be tagged, so it is allowed by name (`pt-*`).
* **No reserved concurrency.** A new account's total concurrency is small and a reservation can make the deploy
  fail. The ingest queue limits the function with `MaximumConcurrency: 2` instead.
* **`AUTO_MIN_SEVERITY` is `medium`**, not the plan's high, because D17 is medium and `auto`. Raise it with the
  `AutoMinSeverity` parameter to make `auto` rules wait for a correlated alert.
* **Cost.** Everything is on-demand. The EventBridge archive (7 days), the secret (about 0.4 USD a month) and
  the CloudWatch alarms are the only things that bill at rest.
* **Tear down** with `aws cloudformation delete-stack --stack-name pathtrace-response`. The table has point-in-time
  recovery on; delete its backups too if the run history is not needed.

## N6.3 to N6.5, what is here

| Task | Here | Needs AWS to finish |
|---|---|---|
| N6.3 MTTD and MTTR, X-Ray | `metrics.py`, `pathtrace respond summary`, `Tracing: Active` on every function and the machine | read the trace map for the slowest step |
| N6.3 SSM runbook for the security-group fix | `PathTrace-RevokeSgRule` and its role in the template | start it by hand and compare speed, permissions and failure handling with the Lambda for the report |
| N6.4 Stratus, archive, replay | `scripts/detonate.sh`, `scripts/replay.sh`, `EventArchive`; replayed events are run but kept out of MTTD and MTTR | the detonations, and recording the attack-day and benign-day events (H8) |
| N6.5 OTX, path upload, S6 wired into Correlate | `respond/otx.py` (secret and DynamoDB cache), `pathtrace respond upload`, `steps.correlate_alert` | a real OTX key; an upload after each scan (add it to `make scan` if wanted) |

## For the phase K list (documents)

* `docs/build.md` Phase 6 says deploy the stack in us-east-1 and run IAM rules in EventBridge; here the stack is in
  `ap-southeast-2` and the IAM rules are polled (`delivery: global`).
* `docs/build.md` step 4 says `auto` needs severity high or critical; the stack uses `AutoMinSeverity`.
* `scripts/check_patterns.sh` checks that AWS and the local matcher **agree**; a negative sample is a near miss
  for the predicate and may still pass the coarse pattern (`build-split.md`, the S5 gate, says the same).
* N7 owes `AwsChecks` and `ExecutorBundle(mfa_required=False)`; the response plane's undo (`respond undo`) is separate
  from the patch executor's.
