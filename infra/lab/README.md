# Lab

One Terraform codebase, three environments, selected by `envs/<env>.tfvars`. Phase N2; see `docs/build.md` Phase 1.

- `modules/`: network, compute, iam, data, serverless
- `planted/`: one file per planted path (`p01.tf` to `p12.tf`) and decoy (`d1.tf` to `d6.tf`)
- `seed/`: synthetic data loader (fake data only)
