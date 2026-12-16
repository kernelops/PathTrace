# Posture checks

*Chapter owner: Suneesh (phase S2). Reviewer: Nishant.*

## What the module does

The posture module reads a saved account snapshot and reports configuration problems. It has 25 checks, `C01`
to `C25`. C01 to C15 are core checks and C16 to C25 are extended. Each check is one Python file in
`src/pathtrace/posture/checks/`, and its title, severity, CIS control and fix hint are in
`rules/posture/Cxx.yml`. The engine refuses to run if the registered checks and the YAML metadata disagree.

The checks cover identity (root keys and MFA, console users without MFA, old access keys, `Action: *` on
`Resource: *`), storage (S3 Block Public Access, public bucket policies and ACLs, default encryption, EBS
encryption, public snapshots), network (world-open SSH or RDP, default security groups, flow logs, open
network ACLs), logging (CloudTrail, AWS Config), keys (KMS rotation and wildcard key policies), application
(Function URLs without auth, API routes without an authorizer, secrets in Lambda environment variables,
IMDSv2), trust (role trust for `*` or an outside account without an ExternalId), messaging, DynamoDB backups
and RDS exposure.

## Design decisions

**A check never passes because it could not look.** If a service or key a check needs is missing from the
snapshot, or is marked `{"not_collected": ...}`, the check is skipped and the scan lists it with the reason.
When two scans are compared, a finding whose check was skipped is reported as `not_assessed`, never as
fixed. This matters for the evaluation, in two ways. On the synthetic lab 5 checks cannot run (C03, C11, C12,
C19, C25) because the snapshot has no credential report, flow logs, trails, Config recorders or RDS data.
And two checks, C01 and C02, cannot apply to the project's AWS account at all (next paragraph). Reporting
"18 of 23 applicable checks ran" is the honest form of the result.

**The account type changes what applies.** The project runs on a Free-plan project account created from AWS's
new sign-up (`docs/aws-account-notes.md`). It has no root user, so C01 (root keys and MFA) has nothing to look at
and is skipped with that reason. AWS denies console passwords (login profiles), so C02 (console user without
MFA) can pass only because no such user can exist, and it says nothing about MFA being in use. The answer key
lists both under `not_applicable_checks`, so M1 states how many checks apply. C12 may report a single-region
trail on the lab's own trail, because multi-region trails may be blocked on the Free plan (unconfirmed), and the
finding is accepted with the reason written down. An older IAM user (`dev1`) with EC2 full access will appear as a
finding. The rule files for C01, C02 and C12 carry these notes.

**One finding per resource and check.** A second hit on the same resource is merged into the first as an
`occurrence`, so a finding is a stable key `(check_id, resource_arn)` across scans.

**No account identifiers or secrets in findings.** Account-wide findings use `account:<first 12 characters of
the account hash>`. Check C21 reports the name and length of a secret-like variable, never its value. Age
checks use the snapshot's own `collected_at` as "now", so a saved snapshot always gives the same answer.

**A posture finding is not a path.** C06 flags a public bucket policy even when a `Deny` fences it (decoy D1).
Whether the data can really be reached is decided by the IAM evaluator and the path engine, which is why the
near-miss lab produces a C06 finding and no attack path.

Findings are stored in SQLite (`FindingsStore`), keyed by scan, and a diff gives new, fixed, unchanged and not
assessed findings between two scans.

## How it was tested

Each check has positive and negative cases in `tests/unit/posture_cases.py`. The synthetic lab (a copy of the
plan's twelve planted paths and six decoys, built in `tests/unit/lab_builder.py`) is scanned by experiment E1.
The result is in chapter 12b: all 8 findings that the planted issues should cause were reported, and the clean
lab produced only the builder's four baseline findings (C04, C07, C20, C24).

## Limits

* Only 18 of the 23 applicable checks have been exercised on a full-account snapshot. The other five need data that
  the synthetic lab does not contain, and they run for the first time on the real lab's snapshots. C01 and C02 will
  never run meaningfully on this account.
* The answer key for findings is derived from what each planted flag changes in the builder, then compared with
  the checks' output. It is not an independent test oracle. The real lab's `labs/answer_key.yaml` (N2.5) is the
  stronger one, and E1 accepts it with `--key`.
* The checks look at configuration only. They do not read object contents, so data classification relies on the
  `data-classification` tag.
