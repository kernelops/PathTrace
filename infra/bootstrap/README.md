# infra/bootstrap

The first thing built in AWS. It creates the safety net and the identities every later step uses. Run it **once**, with your own admin sign-in, and rarely touch it again.

This guide is written for AWS's **new simplified experience** (no root user, no IAM console users, sign in with a Builder ID, resources live in a project). Read `docs/aws-account-notes.md` first if you want to know why.

## What it creates

| File | Creates | Why |
|---|---|---|
| `state.tf` | S3 bucket `pt-tfstate-<account id>` | Terraform's memory ("state") for every stack. Private, encrypted, versioned |
| `boundaries.tf` | `pt-lab-containment`, `pt-deployer-boundary` | Ceilings that limit what lab identities and the deployer can ever do |
| `roles.tf` | `pt-deployer`, `pt-reader`, `pt-apply` roles; `pt-attacker` user | PathTrace's own least-privilege identities |
| `budgets.tf` | 3 monthly budgets, spend-stop policy and budget action | Warns you about spending and, at the top limit, blocks new billable resources |

About 26 resources in total.

## Ideas you need

- **Terraform** reads `.tf` files that describe what AWS should contain, compares that with what exists, and makes the difference. `plan` shows the difference. `apply` makes it.
- **State** is Terraform's record of what it created. Lose it and Terraform forgets its resources. That is why we keep it in a versioned bucket.
- **Role**: an identity with no password. You *assume* it for a short time and get temporary keys. Which identities may assume it is its **trust policy**. What it may do is its **permission policy**.
- **Permission boundary**: a ceiling. A user or role can do only what its own policies **and** its boundary both allow. A boundary never grants anything by itself.
- **Your sign-in**: you have no root user and no IAM user. You sign in to the console with your Builder ID (protected by MFA), and `aws login` turns that sign-in into temporary keys for the terminal.

## Before you start

- [ ] You can open the AWS console and see your project.
- [ ] MFA is on for your sign-in (Lesson 1).
- [ ] Your region is known. Open https://settings.aws.com, choose **Project**, then **Overview**, then **Additional info**, and read **Region**. This guide assumes `ap-southeast-2` (Sydney), which AWS assigns to India. If yours differs, use yours everywhere below.
- [ ] A **new** terminal, so `aws`, `terraform` and `sam` are found.

## Steps

### 1. Sign in from the terminal

```bash
aws login --profile pt-login
```

The CLI opens your browser. Choose your project on the **AWS sign-ins** page, then return to the terminal. If it asks for a region, type your project's region (`ap-southeast-2`).

```bash
aws sts get-caller-identity --profile pt-login
```

The `Arn` should look like `arn:aws:sts::<account>:assumed-role/<some role>/<your name>`. That is normal: in this experience your admin access is a role, not a user. The sign-in lasts up to 12 hours; run `aws login --profile pt-login` again when it expires.

**If `aws login` fails** with an access error: tell Kiro the message. The fallback is an IAM user with access keys for the terminal only (allowed in this experience), which we then lock down.

### 2. Make the `pt-admin` profile

Terraform and the role profiles read credentials through a standard "credential process". Add this to the end of `~/.aws/config` (open it with `nano ~/.aws/config`):

```ini
[profile pt-admin]
credential_process = aws configure export-credentials --profile pt-login --format process
region = ap-southeast-2
```

Test it:

```bash
aws sts get-caller-identity --profile pt-admin
```

You should see the same `Arn` as before.

### 3. Your settings

```bash
cd infra/bootstrap
cp terraform.tfvars.example terraform.tfvars
nano terraform.tfvars        # put your own email addresses (Git ignores this file)
```

### 4. Initialise

```bash
export AWS_PROFILE=pt-admin
terraform init
```

Terraform downloads the AWS plugin (called a *provider*). You should see `Terraform has been successfully initialized!`.

### 5. Plan: read before you apply

```bash
terraform plan -out plan.out
```

Nothing is changed yet. A green `+` is something that will be created. Expect `Plan: 26 to add, 0 to change, 0 to destroy.` (a few more or fewer is fine). If you see `to destroy`, stop and ask.

Read these parts:

- the two `aws_iam_policy` blocks in `boundaries.tf`, line by line;
- the `assume_role_policy` of each role: it names your own admin role, and nobody else.

### 6. Apply

```bash
terraform apply plan.out
```

About a minute. Common problems:

- *Budget action rejected:* set `enable_budget_action = false` in `terraform.tfvars`, run `plan` and `apply` again, and tell Kiro.
- *An `AccessDenied` that mentions an "explicit deny in a service control policy":* AWS blocks that action in this experience. Copy the message to Kiro.

### 7. Move the state into the bucket

Until now Terraform's state is a file on your laptop. Move it into the bucket you just created:

```bash
../../scripts/tf_backend.sh . bootstrap/terraform.tfstate
cp backend.tf.example backend.tf
terraform init -backend-config=backend.hcl -migrate-state     # answer "yes" to copy the state
terraform plan                                                # must say: No changes.
rm -f terraform.tfstate terraform.tfstate.backup plan.out     # the local copies are no longer needed
```

### 8. Make the CLI profiles for the new roles

```bash
terraform output -raw aws_config_snippet
```

Paste the output at the end of `~/.aws/config`. Do not commit that file.

### 9. Test it (these tests are the exit criteria)

```bash
unset AWS_PROFILE

# 1. The reader role works.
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

- Billing and Cost Management console, **Budgets**: three budgets (`pt-monthly-5-usd`, `10`, `20`), and one action on the $20 budget. Budget data refreshes only up to three times a day.
- The S3 console shows `pt-tfstate-<your account id>` with versioning on.
- IAM, Users, `pt-attacker`: no access keys, one permissions boundary.

### 10. Commit what is safe to commit

```bash
git add infra/bootstrap scripts/tf_backend.sh .gitignore
git status        # terraform.tfvars, backend.hcl and backend.tf must NOT be listed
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
- On the Free plan you cannot be billed beyond your credits: the account is suspended instead. The risk is losing access, not a surprise bill. Your Free plan also ends on its end date (check the Free Tier credits panel), so keep everything in Git.
- Anyone who can sign in to your project as admin can assume these roles. Protect your Builder ID with MFA and never share the session.
