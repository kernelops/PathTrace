# Posture checks

25 checks, one file each in `checks/`. Each check's title, severity, CIS control and fix hint are in
`rules/posture/Cxx.yml`. C01 to C15 are core, C16 to C25 extended.

```bash
pathtrace scan --from data/fixtures/handmade/p1.json            # offline, no AWS
pathtrace scan --from snap.json --env vuln --db findings.sqlite  # also saves the scan and diffs against the last one
```

## What a check does when data is missing

A check never passes because it could not look. If a service, or a key a check needs, is absent from
the snapshot, or is marked `{"not_collected": "<reason>"}`, the check is **skipped** and the scan lists
it with the reason. `FindingsStore.diff` treats a finding whose check was skipped as `not_assessed`,
not as fixed.

## What each check reads (for the collectors, phase N4)

Keys use boto3's own field names. "Optional" means the check still runs when the key is absent.

| Service | Keys read | Checks |
|---|---|---|
| `iam` | `credential_report` (CSV text) | C01, C02, C03 |
| | `authorization_details`: `UserDetailList`, `GroupDetailList`, `RoleDetailList`, `Policies` (documents decoded) | C04, C22 |
| `s3` | `buckets[]`: `Name`, `Arn`, `PublicAccessBlockConfiguration`, `Policy` (decoded), `Acl.Grants`, `ServerSideEncryptionConfiguration` | C05, C06, C07 |
| | `account_public_access_block` (optional; `null` means none is set) | C05 |
| `ec2_vpc` | `security_groups[]` with `arn` added | C08, C09 |
| | `vpcs[]`, `flow_logs[]` (`ResourceId`, `FlowLogStatus`) | C11 |
| | `instances[]` with `arn` added, `State`, `MetadataOptions` | C16 |
| | `network_acls[]` (`NetworkAclId`, `Entries`) | C20 |
| `ebs` | `volumes[]` (`VolumeId`, `Encrypted`), `ebs_encryption_by_default` (optional) | C10 |
| | `snapshots[]` with `CreateVolumePermissions` merged in; `images[]` (optional) with `Public` | C17 |
| `kms` | `keys[]`: `KeyId`, `Arn`, `KeyManager`, `KeyState`, `KeySpec`, `KeyRotationEnabled`, `Policy` (decoded) | C13, C18 |
| `lambda` | `functions[]`: `FunctionName`, `FunctionArn`, `Environment.Variables`, `UrlConfigs` (from `list_function_url_configs`) | C14, C21 |
| `apigw` | `apis[]` with `Routes[]` (HTTP/WebSocket) and/or `rest_apis[]` with `resources[]` | C15 |
| `logging` | `trails[]`: `Name`, `TrailARN`, `IsMultiRegionTrail`, `LogFileValidationEnabled`, `IsLogging` | C12 |
| | `config_recorders[]`: `name`, `recording` (from the recorder status) | C19 |
| `messaging` | `queues[]` (`QueueArn`, `Policy`) and/or `topics[]` (`TopicArn`, `Policy`) | C23 |
| `dynamodb` | `tables[]`: `TableName`, `TableArn`, `Tags`, `ContinuousBackups` | C24 |
| `rds` | `instances[]`: `DBInstanceIdentifier`, `DBInstanceArn`, `PubliclyAccessible`, `StorageEncrypted` | C25 |

## Conventions

- Account-wide findings use the resource id `account:<first 12 characters of account_hash>`. The real
  account id is never stored.
- Age checks (C03) use the snapshot's `collected_at` as "now", so a saved snapshot always gives the same answer.
- C21 never stores a secret value, only the variable name and the value's length.
- C06 flags a public Allow even when a Deny fences it (decoy D1). Whether the data is reachable is decided
  by the IAM evaluator and the path engine, not here.

## On a Free-plan project account (docs/aws-account-notes.md)

* **C01 cannot run.** The account has no root user, so the credential report has no root row, and C01 is skipped
  with that reason. It is not counted as a pass. **C02** can pass only because AWS denies login profiles, so there
  are no console users: it says nothing about MFA being in use. Report both as "not applicable on this account
  type" when you state how many checks ran. The answer key lists them under `not_applicable_checks`.
* **C12** may report "trail covers one region only" on the lab's own trail, because multi-region trails may not be
  allowed on the Free plan (unconfirmed). Accept that finding with the reason written down.
* **An older IAM user** (`dev1`, with EC2 full access) will appear as a finding. Delete its keys, or list the
  finding as accepted in the answer key.
* **Region.** Resources live in `ap-southeast-2`. Resource ids and ARNs in findings carry that region, while IAM
  resources have none.
