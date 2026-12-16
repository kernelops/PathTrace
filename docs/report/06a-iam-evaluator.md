# The IAM policy evaluator

*Chapter owner: Suneesh (phase S3). Reviewer: Nishant.*

## What the module does

`IamEvaluator` answers one question from a saved snapshot: may this principal do this action on this
resource? The answer is one of four values: `ALLOW`, `EXPLICIT_DENY`, `IMPLICIT_DENY` or `CONDITIONAL`.
`explain()` also returns the reasons and the condition keys it could not resolve. The attack-path engine asks
this question for every edge that depends on permissions, so the evaluator decides which paths exist.

## Rules implemented

For a request inside one account:

1. An explicit `Deny` in any policy (identity, permissions boundary, resource) wins.
2. A request is allowed when an identity policy allows it and the permissions boundary allows it, or when a
   resource policy grants it.
3. A resource policy that names an IAM user or a role-session ARN is not limited by the boundary. One that
   names a role ARN or `*` is. One that names only the account delegates, so an identity allow is still needed.
4. KMS keys and role trust policies are stricter: the resource policy must grant access, directly or by
   delegating to the account.
5. S3 Block Public Access settings (`RestrictPublicBuckets`, `IgnorePublicAcls`) override public grants for
   callers outside the account.

## `CONDITIONAL` instead of a guess

The evaluator does not model everything AWS does. Where something it does not model could change the answer,
it returns `CONDITIONAL` and names the cause, and the graph marks the edge as conditional. The causes are a
condition key the caller did not supply, an unsupported condition operator or policy variable, a managed
policy or boundary that is missing from the snapshot, a VPC endpoint with a custom policy, service control
and session policies, a service that was not collected, and a caller from another account. The path engine
reports a path that depends on such an edge separately, as conditional, and does not count it in the severity
totals. This trades some completeness for not stating something false.

## Organisation policies

Nothing in a snapshot describes service control policies (SCPs) or resource control policies (RCPs), so the
evaluator does not apply them, and they never make a decision `CONDITIONAL`. An `ALLOW` means the identity and
resource policies allow the request, not that the organisation does. This matters on the project's account, a Free-plan
project account whose AWS-managed SCPs and RCP cannot be edited (`docs/aws-account-notes.md`). They deny login
profiles, IAM groups, identity providers and account aliases, and requests from principals outside the organisation
to S3, KMS, SQS, STS, Secrets Manager, DynamoDB and a few more. Two consequences are known and are limitations of the
evaluation, not bugs: a role that anyone can assume (P12) is found but cannot be used from outside the organisation,
and escalation through `CreateLoginProfile` is found but blocked. A test pins this behaviour, so a change to it is a
decision and not an accident.

## Checking it against AWS (metric M3)

`pathtrace probes` generates at least 300 deterministic (principal, action, resource) probes, spread across
principals and resource kinds. `pathtrace simulate` sends them to the AWS policy simulator (needs a real
account, phase N4.5) and writes only probe ids and decisions. `pathtrace crosscheck` compares the two engines
and classifies each disagreement as `evaluator_bug`, `unsupported_feature` or `simulator_limit`. Agreement is
counted over probes where both engines gave a definite answer. `CONDITIONAL` answers are counted and listed
but not scored. The target is 95 percent or better, with every miss explained.

## Status of M3

**Not measured.** The simulator's answers come from the real account and have not been produced yet.
Experiment E2 (`eval/e2_evaluator.py`) is written and tested with a stand-in results file, and it refuses to
run without real results, because the evaluator checked against its own output would agree with itself and
prove nothing. The tests check that the agreement, the by-cause breakdown, the 300-probe minimum and the exit
code behave correctly on made-up disagreements.

## Known simulator limits

The simulator ignores organisation policies as well, so the comparison is not distorted by the points above. It does not apply KMS key policies or role trust policies the way the real services do. It needs a
user as the caller to apply a resource policy, so probes whose principal is a role are compared on identity
policies only. It cannot represent a key that is known to be absent. These limits are why some disagreements
will be classified `simulator_limit` and not counted against the evaluator, and the classification is by rule
and must be read, not trusted.
