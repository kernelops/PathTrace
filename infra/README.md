# infra

All Terraform and SAM code. Owner: Nishant. Only Nishant runs `apply` or `deploy`.

| Folder | Phase | What |
|---|---|---|
| `bootstrap/` | N1 | Terraform state bucket, containment boundary, PathTrace's own roles, budget action |
| `lab/` | N2 | The vulnerable, clean and near-miss labs (flat files: iam.tf, data.tf, network.tf, ...) |
| `telemetry/` | N3 (done) | CloudTrail, evidence bucket, Flow Logs (optional), Config (toggle), Athena, CloudWatch alarms |
| `response/` | N6 | SAM template for the real-time response plane |
