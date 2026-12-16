# IAM policy evaluator

`IamEvaluator(snapshot).decide(principal, action, resource, ctx)` returns `Decision.ALLOW`, `EXPLICIT_DENY`,
`IMPLICIT_DENY` or `CONDITIONAL`. `explain(...)` returns the same decision with the reasons and the keys
it could not resolve. `allows(...)` is true only for a definite ALLOW.

```python
from pathtrace.iam_eval import IamEvaluator
from pathtrace.normalise import load_snapshot

ev = IamEvaluator(load_snapshot("data/fixtures/handmade/p6.json"))
ev.decide(
    "arn:aws:iam::111122223333:user/pathtrace/dev-priya",
    "iam:PassRole",
    "arn:aws:iam::111122223333:role/pathtrace/dev-fn-role",
)  # ALLOW
ev.decide(
    "*", "s3:GetObject", "arn:aws:s3:::pt-customer-data-suffix/k", {"aws:SourceVpce": None}
)  # caller is not behind an endpoint
```

## Rules (all for a request inside one account)

1. An explicit Deny in any policy (identity, boundary, resource) wins.
2. Allowed when an identity-based policy allows **and** the permissions boundary allows, or when a
   resource-based policy grants access.
3. A resource policy that names an IAM user or a role-session ARN is not limited by the boundary. One that
   names a role ARN or `*` is. One that names the account (`123456789012` or `...:root`) only delegates, so an
   identity allow is still needed.
4. KMS keys and role trust policies are stricter: the resource policy must grant, directly or by delegating to
   the account (then the identity policy must allow too). A key that is not in a collected snapshot grants nothing.
5. S3 Block Public Access: `RestrictPublicBuckets` ignores public bucket policies for callers outside the
   account; `IgnorePublicAcls` ignores public ACL grants.

## CONDITIONAL, never a silent ALLOW

Plan section 9.2 lists what is not modelled. Where one of these could change the answer, the decision is
CONDITIONAL and `explain().unresolved` says which:

- a condition key the caller did not supply (give it in `ctx`; give `None` for "known to be absent");
- operators other than the string, ARN, IP, Bool and Null families, `ForAnyValue`/`ForAllValues`, and
  policy variables other than `${aws:username}` and `${aws:PrincipalTag/...}`;
- a managed policy or permissions boundary whose document is not in the snapshot;
- a VPC endpoint with a custom policy; service control policies and session policies (never modelled);
- a resource whose service was not collected, or that lives in another account;
- a caller from another account, whose own account policies are not in the snapshot.

Assumed unless `ctx` says otherwise: `aws:SecureTransport` is true and `aws:ViaAWSService` is false.

## Organisation policies are not modelled

Service control policies and resource control policies (RCPs) are not in a snapshot, so the evaluator does not apply
them, and they never make a decision CONDITIONAL. An `ALLOW` means the identity and resource policies allow it. On a
project account created from AWS's new sign-up the managed SCPs and the RCP cannot be edited and deny some actions
outright: `iam:*LoginProfile*`, IAM groups, identity providers and account aliases, and requests from principals
outside the organisation to S3, KMS, SQS, STS, Secrets Manager, DynamoDB and a few more (`docs/aws-account-notes.md`).
Effects on this project: path P12 (a role anyone can assume) is found but cannot be used from outside the
organisation, and escalation E6 through `CreateLoginProfile` is found but blocked. The policy simulator ignores
organisation policies too, so the M3 comparison is not affected.

## The M3 cross-check with the AWS policy simulator

```bash
pathtrace probes --from data/fixtures/vuln.json --out probes.json          # Suneesh -> Nishant (H5)
pathtrace simulate --probes probes.json --out results.json --profile pt-reader   # Nishant, needs AWS (N4.5)
pathtrace crosscheck --from data/fixtures/vuln.json --probes probes.json \
    --results results.json --csv docs/evidence/m3_disagreements.csv         # Suneesh (H6 back)
```

`results.json` holds only probe ids and decisions, so it is safe to commit. `simulate` swaps the real account
id into each call and never writes it down.

`crosscheck` exits 0 when agreement is 95% or better, and 1 otherwise. Agreement counts probes where both
engines gave a definite answer; CONDITIONAL answers are counted and listed separately, not scored.

Each disagreement is classified `evaluator_bug` (fix it), `unsupported_feature` (the evaluator names what it
did not model) or `simulator_limit`. The classification is by rule, so read the CSV and correct it with
`overrides` where the rule is wrong. Known simulator limits: it does not apply KMS key policies or role trust
policies the way the real services do, it needs a user caller to apply a resource policy (so probes for roles
leave the resource policy out and are compared on identity policies alone), and it cannot represent "key
known absent" (such keys are left out of the call).
