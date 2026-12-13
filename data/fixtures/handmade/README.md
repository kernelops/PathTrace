# Hand-made fixtures

Small `Snapshot` files shaped like real AWS responses, written by hand (phase S1, task S1.4).
They let S2, S3 and S4 start before Nishant's real snapshots (handoff H3) exist. Every file loads
with `Snapshot.model_validate_json`.

| File | Scenario | Expected result |
|---|---|---|
| `p1.json` | **P1.** `pt-web` allows SSH from `0.0.0.0/0`; the instance runs as `web-role`, which has `s3:*` on `*`; bucket `pt-customer-data-suffix` holds PII | One path: internet, `sg:pt-web`, `ec2:web-server`, `role:web-role`, bucket. Best cut: the SSH rule |
| `p6.json` | **P6.** `dev-priya` has `iam:PassRole` on `*` plus `lambda:CreateFunction` and `lambda:InvokeFunction`; `dev-fn-role` trusts Lambda and has `AdministratorAccess` (still bounded) | A `can-become` path from `dev-priya` to `dev-fn-role`, then to the bucket. Needs `dev-priya` as an assumed-breach entry |
| `d1.json` | **D1 (decoy).** Bucket policy allows `Principal: *` but denies `s3:GetObject` unless `aws:SourceVpce` is the VPC endpoint. Public access block is off | Zero paths from the internet |

## Conventions

- Account `111122223333`, IPs from `203.0.113.0/24`, no keys. All IDs are made up.
- Every lab principal sits under `/pathtrace/` and carries the containment boundary
  (`pt-lab-containment`, build.md Phase 0, step 4).
- Planted resources carry the `pathtrace:planted` tag. The engine must never read it (S4.1).
- Policy documents are already decoded to JSON, as boto3 returns them.

## Shape of each service (assumption)

N4 writes the real collectors. These shapes are my best reading of build.md, so N4 should match them
or tell me where they differ. Keys inside a service use boto3's own field names.

- `iam`: `authorization_details` (`UserDetailList`, `GroupDetailList`, `RoleDetailList`, `Policies`),
  `credential_report` (CSV text), `password_policy` (`null` when none), `summary`.
- `ec2_vpc`: `vpcs`, `subnets`, `internet_gateways`, `route_tables`, `network_acls`, `security_groups`,
  `instances` (flattened out of `Reservations`), `vpc_endpoints`. The collector adds an `arn` to security
  groups, instances and endpoints, because `describe_*` does not return one (build.md check C08 reads it).
- `s3`: `buckets`, one entry per bucket with its policy, public access block, encryption, versioning and
  tags merged in. `Policy` is the decoded document or `null`.
- A service that could not be read holds a marker such as `{"not_collected": "AccessDenied"}`.
