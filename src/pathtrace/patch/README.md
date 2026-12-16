# Patches and the verifier

Phase S7. A **patch** is a short list of typed operations. Two generators propose them (the min-cut **baseline**,
and the LLM **agent** in S8). One piece of plain code, the **verifier**, decides whether a patch is safe. A person
approves, and N7's executor applies it. The verifier never reads a generator's explanation.

```
pathtrace fix --from data/fixtures/handmade/p1.json            # baseline + verifier, offline
pathtrace fix --from snapshot.json --all --out evidence/       # every path, with an evidence bundle each
pathtrace verify --from snapshot.json --patch patch.json       # verify a patch from anywhere
```

```
path ──► baseline ──┐
                    ├──► Verifier (V0..V6) ──► Verdict ──► human approves ──► executor (N7) ──► re-attack
agent (S8) ─────────┘                              └──► evidence bundle
```

## The patch format (handoff H9)

`TypedPatch` is the shared `Patch` contract with `ops` narrowed to 14 operations, one to five per patch. Validate
anything from outside with `pathtrace.patch.dsl.parse_patch`. Unknown fields, unknown operations and a sixth
operation are refused before the verifier runs.

```json
{"patch_id": "pt-001", "target_path": "path-86003668", "generator": "baseline",
 "rationale": "Close world SSH.",
 "ops": [{"op": "sg.revoke_ingress", "sg": "sg-0a1b2c3d4e5f60718", "protocol": "tcp", "port": 22, "cidr": "0.0.0.0/0"}]}
```

| Operation | Fields | What it does to the snapshot copy |
|---|---|---|
| `sg.revoke_ingress` | `sg`, `protocol` (`tcp` default, `udp`, `-1`), `port`, `to_port?`, `cidr` | removes that CIDR from the matching ingress rule; drops the rule when nothing is left |
| `sg.replace_cidr` | `sg`, `protocol`, `port`, `to_port?`, `old_cidr`, `new_cidr` | swaps a CIDR for a smaller block inside it |
| `iam.policy.remove_statement` | `principal`, `policy`, `sid` or `index`, `actions?` | removes a statement, or only the named `actions` from it |
| `iam.policy.restrict_resource` | `principal`, `policy`, `sid` or `index`, `new_resources` | replaces an Allow statement's `Resource` (never `*`) |
| `iam.role.set_trust` | `role`, `trust_policy` | replaces the trust policy (the whole document, so it can be linted) |
| `iam.role.attach_policy` | `role`, `policy` | attaches a managed policy by name or ARN |
| `iam.boundary.set` | `principal`, `boundary_policy` | sets a permissions boundary on a user or role |
| `s3.set_public_access_block` | `bucket` | turns on all four Block Public Access settings |
| `s3.remove_policy_statement` | `bucket`, `sid` or `index` | removes a bucket-policy statement |
| `ec2.require_imdsv2` | `instance` | `HttpTokens: required` |
| `lambda.url.set_auth` | `function`, `auth_type` (`AWS_IAM` only) | puts the function URL behind IAM |
| `apigw.require_authorizer` | `api`, `route`, `authorization_type` (not `NONE`) | sets the route's authorisation type |
| `ebs.unshare_snapshot` | `resource` (`snap-...` or `ami-...`) | removes the public share |
| `kms.key_policy.remove_statement` | `key`, `sid` or `index` | removes a key-policy statement; never the last |

Things the language cannot say, on purpose: **no operation deletes a resource**, none widens access (the only
way to say "auth none" or "resource `*`" is to not say it), and names are one printable token, so a hostile
string in the account cannot carry a sentence into a patch. `touches()` on each operation names what it changes;
V4 uses it.

## The verifier

`Verifier(snapshot, assumed_breach=..., replay=..., aws_checks=None, live=False).run(patch) -> Verdict`.

| Check | Passes when |
|---|---|
| V0 | the patch is inside the language and every operation finds its target |
| V1 | the target path (matched by id, which hashes its edges) is gone, or only conditional now |
| V2 | no new *definite* path appears (a new conditional one is a warning) |
| V3 | every replay tuple that was allowed is still allowed |
| V4 | every operation names a resource on the path or one of its direct policies |
| V5 | `AwsChecks.validate_policy` finds no `ERROR` or `SECURITY_WARNING` in any document the patch wrote |
| V6 | for the documents the patch wrote: `CheckNoNewAccess` finds no new access, and the simulator and `CheckAccessNotGranted` agree the access the path needs is gone. A network fix has no AWS check (see below) |

`Verdict.passed` needs V0 to V4 to pass. **V5 and V6 need AWS**, so offline they are `skipped`, never `pass`;
`Verdict.complete` says whether anything was skipped. **A network fix (`sg.revoke_ingress`) never completes V6**:
Reachability Analyzer is not available on the Free plan (`docs/aws-account-notes.md`), so AWS has no second opinion
on it, and the V6 reason says that the live re-attack (experiment E6) is the evidence. Every verdict carries the **replay-set size** and how many of its tuples were
allowed before the patch, because a small set makes V3 weak. With no usable replay set V3 is `skipped` and the
patch does not pass. `Verdict.feedback` is the text for a generator's next try; it quotes names from the account, so
it is typed `Untrusted`.

Choices the plan leaves open:

* **V1 asks whether *that route* is gone.** Other routes between the same entry and target are listed as a
  warning (P1 has an SSH route and an IMDS route to the same bucket). A patch for one route is not failed for
  the other's sake, but the warning says the target is still reachable.
* **A new conditional path is a warning, not a failure.** The evaluator returns `CONDITIONAL` for an AWS-managed
  policy whose document is not in the snapshot, so attaching one (the plan's own SSM example) would fail V2 every
  time otherwise.
* **Replay tuples not allowed before the patch are counted and not checked.**

## The baseline

`BaselineGenerator(snapshot, graph, replay).candidates(path)` yields patches cheapest first: the path's removable
edges by fix cost, then distance from the entry, and several ways to remove each. `verify.pipeline.remediate`
verifies them in order and keeps the first that passes. A rejected candidate is not an error; it is the reason the
next cut is tried (the P9 chain falls from the cheap read-permission cut, which breaks `data-role`'s normal use,
to the trust policy of the middle role). Escalation permissions are removed by name from their statement; a
statement that grants them through a wildcard is removed whole; `iam:PassRole`-style grants are narrowed to what
the replay set shows is used when every action of the statement has evidence.

On the synthetic lab (`tests/unit/lab_builder.py`) the baseline verifies a patch for all 24 paths, which cover
P1 to P12. The same run on the `clean` and `near-miss` labs finds no path to fix.

## The replay set

`labs/replay_manual.yaml` (hand-written, N7's file; today an empty `actions: []` stub) plus successful calls from
CloudTrail events (`pathtrace fix --events`), excluding attacker and test identities. The loader reads the stub's
layout (`actions:` list, principals as `role/web-role`) and a `replay:` list, and names resolve against the
snapshot. **Nishant owns that file and has to fill it in** from the real lab: until he does, V3 is `skipped` and no
patch passes. `data/fixtures/replay/lab.yaml` is the list for the synthetic lab that the tests and the examples use.
Keep any list honest: an entry for an action that is really an attack makes the fix for that attack impossible.

## The evidence bundle

`verify.bundle.write_bundle(out, verifier, run)` writes `<out>/<patch_id>/`: `patch.json`, `verdict.json`,
`diff.json`, `graph_before.json`, `graph_after.json`, `paths_before.json`, `paths_after.json`, `replay.json` and
`manifest.json` (SHA-256 of each). Raw evidence JSON and the `planted` tags are left out of the graphs. The agent
transcript, the live re-attack log and the Access Analyzer results are listed in the manifest as `pending`
for S8 and N7 to add. Graph pictures are not drawn here.

## For Nishant: what N7 needs

* **The format is frozen here (H9).** Changing an operation needs both of us.
* **The executor needs `apply()` and `undo()` for each of the 14 operations** with boto3, saving the prior state
  first (`UndoRecord`). `patch/apply_snapshot.py` shows exactly what each operation changes.
* **Decisions the snapshot copy makes that the executor must match:**
  * Removing the last statement of an identity policy leaves one harmless statement (`sts:GetCallerIdentity`),
    because AWS refuses an empty document and deleting the policy would be a deletion.
  * Removing the last statement of a bucket policy leaves no policy (`delete_bucket_policy`). A key policy is never
    left empty.
  * `apigw.require_authorizer` records the authorisation type. A `JWT` or `CUSTOM` type needs an authorizer id
    that the operation does not carry, so the executor should use `AWS_IAM` or be given one.
  * `iam.role.set_trust` may contain a stand-in statement `PathTraceOwnAccount` (the account's own root) when
    everything else was removed.
  * Editing a managed policy changes it for everyone it is attached to. The verifier warns when others hold it.
* **V5 and V6 need `AwsChecks` (N7.x).** `validate_policy(doc, kind)` gets every document an operation wrote
  (`identity` for IAM policies, `resource` for trust, bucket and key policies). For V6:
  * `check_no_new_access(old, new, kind)` (Access Analyzer `CheckNoNewAccess`) gets each document the patch wrote
    and the same document before, for every operation that edits one. Return True for PASS.
  * `simulate(policies, action, resource)` gets the patched policy alone and each (action, resource) the path's
    escalation or read edge needs; the verifier asks that *at least one* needed access is no longer allowed.
  * `check_access_not_granted(doc, [action], kind, [resource])` (Access Analyzer `CheckAccessNotGranted`) is asked
    the same, one needed access at a time. Return True for PASS (not granted). One action at a time, because an
    escalation needs all its permissions, so removing one breaks it.
  * There is no network check. `reachability()` was removed from the interface. `ec2` fixes are evidenced by the
    live re-attack, which N7 writes into the bundle as `reattack.log`; the Access Analyzer answers go in
    `access_analyzer.json`.

## Not done here

* The Terraform hint (`patch/terraform_hint.py`, build.md Phase 8): it is part of the dashboard's approval view,
  and no S7 task covers it.
* Graph pictures (PNG) in the bundle. The JSON has everything the dashboard needs to draw them.
* The agent (S8) and the executor (N7).
