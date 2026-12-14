# infra/bootstrap

The first thing built in AWS. It creates the safety net and the identities every later step uses. You run it **once**, as your `pt-admin` user, and rarely touch it again.

## What it creates

| File | Creates | Why |
|---|---|---|
| `state.tf` | S3 bucket `pt-tfstate-<account id>` | Terraform's memory ("state") for every stack. Private, encrypted, versioned |
| `boundaries.tf` | `pt-lab-containment`, `pt-deployer-boundary` | Ceilings that limit what lab identities and the deployer can ever do |
| `roles.tf` | `pt-deployer`, `pt-reader`, `pt-apply` roles; `pt-attacker` user | PathTrace's own least-privilege identities |
| `budgets.tf` | 3 monthly budgets, spend-stop policy and budget action, optional anomaly alert | Warns you about spending and, at the top limit, blocks new billable resources |

About 27 resources in total.

## Ideas you need

- **Terraform** reads `.tf` files that describe what AWS should contain, compares that with what exists, and makes the difference. `plan` shows the difference. `apply` makes it.
- **State** is Terraform's record of what it created. Lose it and Terraform forgets its resources. That is why we keep it in a versioned bucket.
- **Role**: an identity with no password. You *assume* it for a short time and get temporary keys. Which identities may assume it is the **trust policy**. What it may do is its **permission policy**.
- **Permission boundary**: a ceiling. A user or role can do only what its own policies **and** its boundary both allow. A boundary never grants anything by itself.
- **MFA condition**: every role here can be assumed only by `pt-admin`, and only in a session where you entered an MFA code. Stolen keys alone are useless.

## Before you start

- [ ] Lesson 1 done: `pt-admin` exists and has MFA.
- [ ] Access keys created for `pt-admin` and saved with `aws configure --profile pt-admin` (Lesson 2).
- [ ] `aws sts get-caller-identity --profile pt-admin` shows an ARN ending in `user/pt-admin`.
- [ ] Open a **new** terminal so `terraform` and `aws` are on your PATH.

## Steps

All commands run in this folder: `cd infra/bootstrap`.

### 1. Your settings

```bash
cp terraform.tfvars.example terraform.tfvars
nano terraform.tfvars        # put your own email addresses (Git ignores this file)
```

### 2. Choose the identity Terraform acts as

```bash
export AWS_PROFILE=pt-admin
aws sts get-caller-identity
```

Check that the `Arn` ends in `user/pt-admin`. Stay in this terminal for the next steps.

### 3. Initialise

```bash
terraform init
```

Terraform downloads the AWS plugin (called a *provider*). You should see `Terraform has been successfully initialized!`.

### 4. Plan: read before you apply

```bash
terraform plan -out plan.out
```

Nothing is changed yet. Read the output: a green `+` is something that will be created. Expect `Plan: 27 to add, 0 to change, 0 to destroy.` (a few more or fewer is fine). If you see `to destroy`, stop and ask.

Things worth reading:

- the two `aws_iam_policy` blocks in `boundaries.tf`, line by line;
- the `assume_role_policy` of each role: it names `pt-admin` and requires `aws:MultiFactorAuthPresent`.

### 5. Apply

```bash
terraform apply plan.out
```

This takes about a minute. If the budget action step fails with an error about plans or permissions, set `enable_budget_action = false` in `terraform.tfvars`, run `plan` and `apply` again, and tell Kiro.

### 6. Move the state into the bucket

Until now Terraform's state is a file on your laptop. Move it into the bucket you just created:

```bash
../../scripts/tf_backend.sh . bootstrap/terraform.tfstate
cp backend.tf.example backend.tf
terraform init -backend-config=backend.hcl -migrate-state     # answer "yes" to copy the state
terraform plan                                                # must say: No changes.
rm -f terraform.tfstate terraform.tfstate.backup plan.out     # the local copies are no longer needed
```

### 7. Make the CLI profiles for the new roles

```bash
terraform output -raw aws_config_snippet
```

Find your MFA device ARN: console, IAM, Users, `pt-admin`, Security credentials, "Assigned MFA device". Paste the snippet at the end of `~/.aws/config`, replacing `MFA_SERIAL` with that ARN. Do not commit this file.

### 8. Test it (these tests are the exit criteria)

```bash
unset AWS_PROFILE

# 1. The reader role works. The CLI asks for your MFA code once, then caches it.
aws sts get-caller-identity --profile pt-reader
#    -> Arn ends in assumed-role/pt-reader/...

# 2. The reader can look but not touch. This MUST fail with AccessDenied.
aws s3 mb s3://pt-should-fail-$RANDOM --profile pt-reader

# 3. The deployer cannot see or change budgets. This MUST fail with AccessDenied.
aws budgets describe-budgets --account-id "$(aws sts get-caller-identity --query Account --output text --profile pt-admin)" --profile pt-deployer

# 4. The deployer can build things (a harmless read is enough to prove the role works).
aws ec2 describe-vpcs --profile pt-deployer

```

Also check by eye:

- Budgets console: three budgets (`pt-monthly-5-usd`, `10`, `20`), and one action on the $20 budget.
- The S3 console shows `pt-tfstate-<your account id>` with versioning on.
- IAM, Users, `pt-attacker`: no access keys, one permissions boundary.

### 9. Commit what is safe to commit

```bash
git add infra/bootstrap scripts/tf_backend.sh .gitignore
git status        # make sure terraform.tfvars, backend.hcl and backend.tf are NOT listed
```

`.terraform.lock.hcl` **is** committed: it pins the provider version so everyone builds with the same one.

## Done when

- [ ] `terraform plan` says `No changes` with the state in the bucket.
- [ ] `pt-reader` works and cannot create anything.
- [ ] `pt-deployer` works and cannot read budgets.
- [ ] Three budgets and the $20 budget action exist.
- [ ] `terraform.tfvars`, `backend.hcl` and `backend.tf` are not in `git status`.

## Safety notes

- The state bucket has `prevent_destroy`, so `terraform destroy` here fails on purpose. Never delete this bucket by hand.
- The budget action attaches `pt-spend-stop` when the $20 budget is crossed. To release it: IAM, Roles, `pt-deployer`, Permissions, detach `pt-spend-stop`, after you have found out why spending was high.
- Budgets exclude credits on purpose. Otherwise a Free-plan account always shows $0 and no alert would ever fire.
- A budget is an alert, not a cap, and its data is hours old. Tearing the lab down after every session is the real protection.
