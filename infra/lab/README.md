# infra/lab

The lab PathTrace studies: a small AWS environment with deliberately planted weaknesses, a hardened copy, and a set of decoys. One Terraform codebase builds all three. `envs/*.tfvars` chooses which.

| Environment | `envs/` file | What you get |
|---|---|---|
| `vuln` | `vuln.tfvars` | All twelve planted attack paths (P1 to P12) |
| `clean` | `clean.tfvars` | The same lab with every weakness fixed. PathTrace must report no paths |
| `nearmiss` | `nearmiss.tfvars` | Six decoys (D1 to D6) that look dangerous but are blocked. PathTrace must stay silent |

**Only one environment can exist at a time**: the identities use the same names. Destroy one before building another.

Names and settings follow `tests/unit/lab_builder.py` (the synthetic lab the analysis code is tested on), so the real lab and the test lab match.

## How the flags work

Every planted path has a **weak** form and a **hardened** form. The hardened form is the default. `planted = ["P6"]` swaps in the weak form of path P6. In the Terraform you will see lines like

```hcl
Resource = local.p["P6"] ? "*" : aws_iam_role.low.arn
```

which reads "if P6 is on, allow PassRole on everything, otherwise only on the powerless role". Planted items also carry the tag `pathtrace:planted = P6`. That tag is the answer key. PathTrace's engine must never read it.

## Build slices

| Slice | Files | Covers | Costs money? |
|---|---|---|---|
| **A** (built, tested on `clean`) | `iam.tf`, `data.tf` | P6 to P9, P11, P12 identities, D2, D4 to D6; buckets, table, secret, decoy key; P5 | Almost nothing |
| **B** (written) | `network.tf`, `compute.tf`, `userdata/` | P1, P2, P10, D1, D3; the web server | EC2 and public IPv4, cents per hour |
| **C** (written) | `serverless.tf`, `database.tf`, `functions/` | P3, P4, optional RDS | Cents; RDS about 2 cents per hour |
| **D** (done) | `seed/seed.py`, `attacks/`, `labs/answer_key.yaml` | Fake data, 12 attack scripts, ground truth | none |

## Running it

Credentials first. Terraform cannot ask for an MFA code, so load them into your terminal with the AWS CLI (valid for one hour):

```bash
cd ~/Projects/Cloud-Security-EL
. scripts/deployer_env.sh          # note the leading dot; asks for your MFA code
```

Then:

```bash
make plan ENV=clean      # read the plan. Nothing is created
make up   ENV=clean      # type "yes" to build
make down ENV=clean      # destroy it again when you are done
```

If you see `ExpiredToken`, run `. scripts/deployer_env.sh` again.

## Safety

- All data is synthetic. No real personal data belongs here.
- The weak lab contains deliberately exposed things (a public bucket, a role anyone can assume). It holds only fake data. Build `vuln` only in your own account and destroy it after each session.
- Every lab user and role carries the containment boundary from `infra/bootstrap`, so leaked lab keys cannot reach billing, evidence, Terraform state, or IAM outside `/pathtrace/`.
