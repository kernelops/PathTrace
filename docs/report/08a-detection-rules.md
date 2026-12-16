# Detection rules

*Chapter owner: Suneesh (phase S5). Reviewer: Nishant.*

## What the module does

PathTrace ships 20 detection rules, `PT-D01` to `PT-D20`, for the activity that matters in an account like the
lab's: stopping logging (D01, D02, D18), opening a security group or making a bucket public (D03, D04, D20),
creating access for another identity or attaching administrator rights (D05, D06, D07, D08), root use or a
sign-in without MFA (D09), use of instance credentials from outside the instance (D11), reconnaissance
bursts (D12), secrets read by an unusual principal (D13), sharing a snapshot or image outside the account
(D14), disabling a key (D15), creating a privileged Lambda function (D16), weakening IMDS (D17), bulk reads of
a sensitive bucket (D19) and sign-ins from an address that OTX lists (D10). Each rule has a severity, an
ATT&CK technique and the response it asks for.

## One rule, two places

A rule is written once as YAML in `rules/detections/`. It has two parts:

* an **EventBridge pattern**, a coarse pre-filter that is compiled into an AWS rule, and
* a **predicate**, a Python function that makes the exact decision.

The same files run in AWS, where EventBridge applies the pattern and the ingest Lambda applies the predicate,
and offline over saved events (`pathtrace detect`). The pattern only narrows what reaches the predicate. The
compiled form is `infra/response/detections.json`, produced by `pathtrace rules compile` and never edited by
hand. A test fails when it is out of date.

Two rules, D12 (reconnaissance bursts) and D19 (bulk reads), count events over a time window. They have no
EventBridge pattern and run offline over Athena results, because S3 data events and read-only calls are not
delivered to EventBridge by default.

## How the events reach the rules

On a standard account every rule is fed by EventBridge. The project's account is a Free-plan project account
where EventBridge is not allowed in `us-east-1`, the region in which AWS records IAM calls, global STS calls
and console sign-ins (`docs/aws-account-notes.md`). A rule therefore says how its events arrive, with a `delivery`
field in its YAML:

| `delivery` | Events reach the rule by | Rules |
|---|---|---|
| `regional` | EventBridge in the account's own region (`ap-southeast-2`) | D01 to D04, D12 to D20 |
| `global` | polling CloudTrail `LookupEvents` in `us-east-1` | D05, D06, D07, D08 (all IAM calls) |
| `both` | either, because the rule watches calls of every service | D09, D10, D11 |

The compiled file (`infra/response/detections.json`, format version 2) gives a `global` rule no EventBridge pattern,
so no EventBridge rule is built for it, and a `poll.lookups` list of the CloudTrail queries that cover it. A small
Lambda-safe module (`detect/poll.py`) holds the logic of the poller: which queries to make, the time window (it
asks again for the last 15 minutes because CloudTrail can take that long to show an event), dropping events an
earlier poll already returned, and running the rules on the rest. The scheduled Lambda, the boto3 call and the
store of seen ids are N6's.

Polling was chosen over a CloudWatch Logs subscription filter because it is certain to be allowed. A multi-region
trail, which the other option needs, may be blocked on the Free plan and was not tested. The `delivery` field leaves
room to add the filter later.

**Consequence for the evaluation.** An IAM event is detected after CloudTrail's own delay plus up to a minute of
polling, so its MTTD is much longer than a regional event's. (The hand-made demo workspace shows about 3 seconds
for regional runs and about 3 minutes for polled ones. Those are illustrations, not measurements.) M8 is therefore
reported separately for the two kinds.

## Missing facts are reported, not ignored

Some rules need facts about the account that an event does not carry, for example the addresses of an
instance (D11), the principals that normally read secrets (D13), or the OTX pulse count of an address (D10).
These facts are given to the engine as a `Context`. A field left unknown makes the rule **skipped and
reported**, never "no match". An empty set means "known to be empty". This keeps a missing fact from silently
turning a rule off. In the demo workspace, D11 does not fire for the attack on path P1 for exactly this
reason: the lab instance id `i-web` does not match the instance-id format the rule requires, and the report
says so.

## How it was tested

Each rule has a positive and a negative sample event in `data/fixtures/detections/`, in the EventBridge
envelope shape. Tests check that the predicate fires on the positive sample and not on the negative, and that
**whenever the predicate says yes, the pattern says yes too**, which is the property that makes the two-stage
design safe. The compiled file is checked for staleness. The Lambda-safe modules (`runtime.py`, `predicates.py`,
`context.py`) import only the standard library and the shared schemas, and a test checks that.

## Limits

* The samples are hand-made in the documented shapes. Precision (M7) and recall (M6) on real activity come from
  the Stratus Red Team detonations and a benign-day replay in experiment E4, which Nishant runs. Neither number
  exists yet.
* The pattern and the local pattern matcher (`patterns.py`) must agree with real EventBridge. That is checked by
  `scripts/check_patterns.sh` against the live service and has not been run.
* Three rules (D09, D11, D13) need EventBridge's all-management-events state, whose acceptance by CloudFormation
  has to be confirmed in the real stack.
* D09 (root user activity, or a console sign-in without MFA) cannot fire on the project's account, which has no
  root user and no IAM console users. The rule and its samples stay for accounts that have them.
* The polled rules have been tested on samples shaped like `LookupEvents` answers, not on a real one. How long
  CloudTrail takes to show an event in `us-east-1` is a measurement still to be made.
