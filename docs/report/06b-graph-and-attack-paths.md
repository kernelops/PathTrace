# The attack graph and attack paths

*Chapter owner: Suneesh (phase S4). Reviewer: Nishant.*

## What the module does

The engine turns a snapshot into a graph and searches it for routes from an attacker's starting point to
sensitive data. Each route is an *attack path* with a score, the evidence for each edge, and the cheapest
single edge that would break it.

## The graph

Nodes are principals (users, roles), compute (instances, Lambda functions, API routes), network objects
(security groups), data (buckets, tables, secrets, snapshots) and two virtual nodes, `internet` and
`external-principal`. Edges have eleven types: `reaches`, `attached-to`, `uses`, `member-of`, `has-policy`,
`can-assume`, `can-access`, `decrypts`, `exposes`, `can-become` and `observed`. Edges that depend on
permissions are decided by the IAM evaluator (chapter 6a). An edge the evaluator could not resolve is marked
conditional.

Privilege escalation is modelled with eight techniques, `E1` to `E8`: creating a policy version, attaching a
policy to oneself, passing a role to a new Lambda function or instance, rewriting a role's trust policy,
creating a key or login profile for another user, replacing a function's code, and running commands through
SSM. Each appears as a `can-become` edge that carries the permissions that made it possible. AWS denies
`CreateLoginProfile` and `UpdateLoginProfile` on the project's account, so an E6 edge whose only usable actions are
those two is kept (organisation policies are not modelled) but carries a note and a `blocked_on_project_accounts`
list in its evidence. An E6 edge through `CreateAccessKey` still works and has no note.

Data counts as a target only when it is classified, by a `data-classification` tag or by a regex sample of its
contents (card numbers that pass the Luhn check, social security number patterns, several different email addresses). Two details
of the plan's decoys are built into the rules. A principal that can only *write* to a bucket is not a path
(D5), and an object encrypted with a customer KMS key also needs `kms:Decrypt` (D4).

## Search and score

Entry points are the internet, an outside AWS account, and a list of identities assumed to be compromised
(`labs/assumed_breach.yaml`). The search finds simple paths of at most 8 hops and stops at the first identity
that can read the target. It runs twice, once over definite edges and once over all edges, and keeps from the
second pass only paths that use a conditional edge.

The score is `100 * min(1, E * I * A * (1 + 0.25 * T + 0.5 * O))`, where E is exposure (1.0 internet, 0.7
outside account, 0.4 assumed breach), I is impact (data sensitivity times privilege), A is ease (the weakest
authentication factor divided by `1 + 0.15 * (hops - 1)`), T is threat intelligence and O is observed use
(both filled in by correlation, chapter 9). Scores map to four bands at 25, 50 and 75. The weights are the
plan's defaults. They are untested assumptions, and the sensitivity analysis in chapter 12b measures how much
the ranking depends on them.

A path's id is the hash of its edges, so unrelated changes in the account do not change it. Each path has a
`best_cut`, the cheapest single edge on it (nearest the entry on a tie). `best_cut` over a set of paths is a
minimum cut that is optimal only for this cost model, in which every removable edge has an integer fix cost.

## How it was tested

The synthetic lab has all twelve planted paths and six decoys (`tests/unit/lab_builder.py`). Tests check that
each planted path is found when it is the only flag set, that the clean lab and the decoy lab give no path,
that the cheapest fix is the one the plan names for each path where the plan names one, and that applying
each path's cut and searching again really removes the path. The golden-file tests fix the graph and paths of
the three labs.

Experiment E1 on the three labs found 12 of 12 planted paths and no path on the clean lab or the decoys
(chapter 12b). The vulnerable lab has 24 paths in total: 14 match a planted path and 10 are other routes from
the assumed-breach users, mostly to the DynamoDB table and the secret that the administrator roles can also reach, and one more
route to the data bucket.

## Limits

* The build step is quadratic. Building the graph asks the evaluator about every principal and target, and the
  escalation step (`derive_escalations`) dominates. The measured exponent is about 1.9 in the number of nodes
  (chapter 12b), so an account of 10,000 nodes is out of reach for the current code and a reader should not
  take the scale target as met.
* The risk score ranks paths. It is not a probability. Its weights are defaults.
* Paths depend on the assumed-breach list. A path that starts from an identity not on the list is not found.
* Everything is computed from a snapshot, so a change made after the snapshot is invisible until the next scan.
* Organisation policies are not modelled (chapter 6a). On the project's account the path for a role that anyone can
  assume (P12) is found but cannot be used from outside the organisation, so it stays a static finding and is left
  out of the live re-attack. E6 through login profiles is found but blocked.
* IAM groups cannot be created on that account, so groups are covered by tests built from snapshots, not by the
  live lab. A user receives the group's policies and a group `Deny`, and the graph follows.
