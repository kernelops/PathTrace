# infra/telemetry

The evidence plane: everything PathTrace's provenance engine (phase N5) reads from later. Separate from the lab, so it can stay up across lab rebuilds during a week (it costs almost nothing while Config is off) and is destroyed only at the end of the project.

## What it creates

| File | Creates | Why |
|---|---|---|
| `evidence.tf` | S3 bucket `pt-evidence-<account id>` | Versioned, encrypted, deny-delete. Where CloudTrail and Config write |
| `trail.tf` | CloudTrail trail, CloudWatch Logs delivery, 4 CIS-style alarms + SNS topic | Who changed what, and when; a few mandatory alarms (root use, no-MFA login, logging changes, IAM policy changes) |
| `flowlogs.tf` | VPC Flow Logs (CloudWatch Logs + S3), **only if `lab_vpc_id` is set** | Which network connections actually happened, so a theoretical "reaches" edge can be checked against reality |
| `config.tf` | AWS Config recorder (off by default), 3 managed rules | A configuration timeline with links back to the CloudTrail event that caused each change |
| `athena.tf` | Athena workgroup, Glue database, 2 partition-projected tables, 4 saved queries, results bucket `pt-athena-results-<account id>` | Query the evidence with SQL instead of paging through events by hand |

## Before you start

- [ ] Phase N1 (bootstrap) applied: `pt-deployer`, `pt-reader`, the state bucket.
- [ ] Credentials loaded: `. scripts/deployer_env.sh`

## Steps

```bash
cd infra/telemetry
cp terraform.tfvars.example terraform.tfvars     # put your own alarm email; Git ignores this file
```

```bash
make telemetry-plan      # read it first
make telemetry-up        # apply
```

To also attach Flow Logs (needs a lab currently built):

```bash
make telemetry-up TFARGS="-var lab_vpc_id=$(cd infra/lab && terraform output -raw vpc_id)"
```

Confirm your SNS email subscription (check your inbox) so the CIS alarms can actually reach you.

## Querying the evidence

```bash
aws athena start-query-execution \
  --work-group pathtrace --query-execution-context Database=pathtrace \
  --query-string "SELECT eventtime, eventname, useridentity.arn FROM cloudtrail_logs WHERE date='$(date -u +%Y/%m/%d)' AND region='ap-southeast-2' LIMIT 20"
```

Or open the Athena console, workgroup `pathtrace`, and run the saved queries under "Saved queries". **Narrow the `date`/`region` (and `year`/`month`/`day`/`hour` for flow logs) partitions in every query** — partition projection means an unfiltered query scans every day that has ever existed, which is slow and (past the free allowance) billed.

## AWS Config: use it, then turn it off

```bash
make config-on       # before a provenance session
# ... do the session ...
make config-off       # immediately after
```

Config is the single biggest cost line in the whole project (about $0.003 per configuration item). Every `terraform apply`/`destroy` in the lab creates configuration items while Config is on, so only turn it on for the sessions that specifically need provenance history.

## Checking log integrity

```bash
scripts/validate_logs.sh 2          # last 2 days
```

Run this before trusting any provenance result built from the logs (phase N5 will do this automatically; until then, run it by hand).

## Safety and cost

- The evidence bucket's policy denies deletes from everyone except `pt-deployer`. Nobody (including lab principals) can tamper with or erase the record.
- `telemetry-down` destroys the whole stack, including the evidence bucket. If `force_destroy` matters to you, empty the bucket by hand first; it is left at its default (`false`) on purpose, so a destroy fails loudly rather than silently deleting history.
- Cost while Config is off: the trail's first copy of management events is free; S3 data events are scoped to one bucket; CloudWatch alarms and SNS are inside the always-free allowance at this volume; Athena is billed per byte scanned, capped at 512 MB per query by the workgroup.
- Flow Logs add a small CloudWatch Logs + S3 storage cost while the lab is up. They are skipped entirely (0 resources) when `lab_vpc_id` is empty.
