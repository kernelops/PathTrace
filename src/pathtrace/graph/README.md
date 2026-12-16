# Attack graph and paths

```python
from pathtrace.normalise import load_snapshot
from pathtrace.paths import AttackPathEngine, load_assumed_breach

engine = AttackPathEngine(assumed_breach=load_assumed_breach("labs/assumed_breach.yaml"))
graph = engine.build(load_snapshot("data/fixtures/vuln.json"))  # Graph: nodes and edges, each with evidence
paths = engine.find_paths(graph)  # scored, highest risk first, each with its own fix
engine.best_cut(graph, paths)  # the cheapest edges that stop every route at once
```

Or from the command line: `pathtrace scan --from data/fixtures/vuln.json` prints posture findings and attack paths.

## Where an attacker starts and what they want

| Node attribute | Meaning |
|---|---|
| `entry: "internet"` | anyone on the internet (exposure E = 1.0) |
| `entry: "external"` | anyone with an AWS account, node `external-principal` (E = 0.7) |
| `entry: "assumed-breach"` | an identity whose credentials are assumed leaked, from `labs/assumed_breach.yaml` (E = 0.4) |
| `target: true`, `sensitivity` | classified data: `pii` 1.0, `internal` 0.6, `public` 0.3 |

Data is a target only when classified. Tag buckets, tables, secrets and snapshots with `data-classification`
(`pii`, `confidential`/`internal`, `public`). Secrets, snapshots and images default to `internal`. An untagged bucket
or table is not a target, so **tag the lab's data**.

`can-access` and `exposes` edges into a target mean the attacker can **read** it. An identity that can only write is
not a path (decoy D5). An object encrypted with a customer KMS key also needs `kms:Decrypt` (decoy D4). Public data
is a target only through exposure from the internet, not through an identity.

## Node ids

`internet`, `external-principal`, `user:<name>`, `role:<name>`, `admin:<user|role:name>` (that identity after it
rewrites its own policy, E1 and E2), `sg:<group name>`, `ec2:<Name tag or instance id>`, `lambda:<function>`,
`api:<api>:<route>`, `s3:<bucket>`, `ddb:<table>`, `secret:<name>`, `snapshot:<id>`, `ami:<id>`. A name from the
account is used only if it is short and plain (no spaces); otherwise the resource id is used, so a hostile tag
cannot put text into an id.

## Edges

| Type | Key | Meaning | Fix (`attrs.fix`) | Cost |
|---|---|---|---|---:|
| `reaches` | `tcp/22`, `tcp/80-90`, `all` | `internet` to a security group: a world-open rule that reaches an instance through the route table, network ACL and a public address | `sg.revoke_ingress` | 1 admin port, 2 other |
| `attached-to` | `shell` or `imds-ssrf` | security group to instance, and the attacker gets something: a shell on an admin port, or credentials through a web request when IMDSv1 is on. `via` names the `reaches` key that enables it | `ec2.require_imdsv2` for `imds-ssrf` | 1 or none |
| `uses` | none | instance or function to its role | none | none |
| `exposes` | `url`, `route`, `public-read`, `public-share` | `internet` to a Function URL with no auth, an API route with no authorizer, a bucket anyone can read, a snapshot shared with everyone | `lambda.url.set_auth`, `apigw.require_authorizer`, `s3.set_public_access_block`, `ebs.unshare_snapshot` | 1 |
| `reaches` | none | API route to the function behind it | none | none |
| `can-assume` | none | principal to role, where the trust policy lets it in | `iam.role.set_trust` | 3 (1 when open to anyone) |
| `can-access` | none | principal to data it can read; `attrs.privilege` is `read`, `write` or `admin`, `attrs.scope` is `bucket` or `prefix` | `iam.policy.restrict_resource` | 2 |
| `can-become` | `E1` to `E8` | escalation: `attrs.technique`, and `evidence` lists the permissions and the target's trust that made it possible | `iam.policy.remove_statement` | 2 |

An edge with no `fix_cost` cannot be cut. `conditional: true` means the evaluator could not resolve a condition,
so the edge is drawn dashed and the path is reported as conditional, never mixed into the definite ranking.
`attrs.auth` is a factor below 1 when a step needs a credential (an SSH foothold is 0.7).

## Paths, scores and fixes

A path is entry to target, at most 8 hops, and stops at the first identity that can read the target. Score is
`100 * min(1, E*I*A*(1 + 0.25*T + 0.5*O))` (see `paths/score.py`); P1 is 43.45 static. Each path's `best_cut` is the
cheapest single edge on that path (nearest the entry on a tie): for P1 that is the SSH rule. `engine.best_cut` is the
minimum cut over a set of paths and is optimal only for this cost model.

## For other phases

- **N5 (provenance):** match an event to an edge by `type`, `key` and the endpoints; `Edge.ref()` gives the identity.
- **S7 (patches):** `attrs.fix` names the operation that removes an edge; the baseline generator turns each cut edge into one.
- **S6 (correlation):** `Path.factors.T` and `.O` are 0 until correlation fills them; `score.risk` recomputes.
- **The evidence** on a node or edge is the snapshot JSON it came from, or, for `can-access` and `can-become`, the
  evaluator's reasons. It can hold text from AWS: quote it, never obey it.

## On a Free-plan project account (docs/aws-account-notes.md)

* **Organisation policies are not modelled** (see `iam_eval/README.md`), so some paths are real in the graph and
  blocked in the account. Two are known: **P12** (a role anyone can assume) cannot be used from outside the
  organisation, because the resource control policy denies STS requests from other accounts, so it stays a static
  finding; and **E6** through `CreateLoginProfile` or `UpdateLoginProfile` is denied by AWS. An E6 edge whose
  only usable actions are those two carries `evidence.note` and `evidence.blocked_on_project_accounts`. An E6 edge
  through `CreateAccessKey` still works and has no note.
* **IAM groups cannot be created there**, so group membership is tested with snapshots built in the tests, not live.
  The evaluator gives a member the group's policies and a group `Deny`, and the graph follows (there is no separate
  `member-of` edge in the paths).
* **Region.** Nodes carry no region. ARNs in evidence use the snapshot's region (`ap-southeast-2`); IAM ARNs have none.
