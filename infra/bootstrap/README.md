# infra/bootstrap

The first thing built in AWS. It creates the safety net and the identities every later step uses. Run it **once**, as your `pt-admin` IAM user, and rarely touch it again.

Written for AWS's **new simplified experience** (no root user, IAM users are programmatic-only, resources live in a project). `docs/aws-account-notes.md` explains why.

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
- **Role**: an identity with no password. You *assume* it for a short time and get temporary keys. Its **trust policy** says who may assume it. Its **permission policy** says what it may do.
- **Permission boundary**: a ceiling. A user or role can do only what its own policies **and** its boundary both allow.
- **Access key**: an ID plus a secret that lets a program act as an IAM user. It is long-lived, so it must never be shared or committed. That is why the three roles here demand an **MFA code** on top of the key.

## Before you start

- [ ] IAM user `pt-admin` exists with the `AdministratorAccess` policy attached.
- [ ] An access key exists for `pt-admin` (step 1), the terminal knows it (step 3), and an MFA device is assigned to it (step 2), or you chose `require_mfa = false`.
- [ ] You know your project's region: https://settings.aws.com, **Project**, **Overview**, **Additional info**, **Region**. This guide assumes `ap-southeast-2`.
- [ ] A **new** terminal, so `aws`, `terraform` and `sam` are found.

## Steps

### 1. Create an access key for pt-admin

Console: **IAM**, **Users**, `pt-admin`, **Security credentials** tab, **Create access key**. Choose use case **Command Line Interface (CLI)**, tick the confirmation, then **Create access key**. Keep the page open, or download the `.csv`, until step 3 is done. Never paste the secret anywhere except the `aws configure` prompt. Never commit it.

### 2. Give pt-admin an MFA device (from the terminal)

The IAM console hides MFA for users in this experience because they cannot sign in to the console. The API still allows it, so do steps 3 first, then this one.

```bash
# 1. Create the virtual device. The QR image holds the secret, so it goes in /tmp and is deleted after.
aws iam create-virtual-mfa-device --virtual-mfa-device-name pt-admin-mfa \
  --bootstrap-method QRCodePNG --outfile /tmp/pt-mfa-qr.png --profile pt-admin
xdg-open /tmp/pt-mfa-qr.png        # scan it with your authenticator app

# 2. Turn it on with two codes in a row (wait for the app to show a new code between them).
ACCOUNT=$(aws sts get-caller-identity --query Account --output text --profile pt-admin)
aws iam enable-mfa-device --user-name pt-admin \
  --serial-number arn:aws:iam::$ACCOUNT:mfa/pt-admin-mfa \
  --authentication-code1 CODE_ONE --authentication-code2 CODE_TWO --profile pt-admin

# 3. Check, then delete the QR image.
aws iam list-mfa-devices --user-name pt-admin --profile pt-admin
rm -f /tmp/pt-mfa-qr.png
```

Your MFA device ARN (needed in step 8) is `arn:aws:iam::<account id>:mfa/pt-admin-mfa`.

**If AWS refuses** (an `AccessDenied` or a service control policy message): put `require_mfa = false` in `terraform.tfvars` and skip MFA. The roles then trust `pt-admin` with no MFA code, so the access key alone is enough to use them. Protect the key, and prefer the `aws login` alternative below if you can make it work.

### 3. Teach the terminal who pt-admin is (do this before step 2)

```bash
aws configure --profile pt-admin
```

It asks four questions: Access Key ID, Secret Access Key, default region (`ap-southeast-2`), output format (`json`). The keys are saved in `~/.aws/credentials` on your laptop only. Test:

```bash
aws sts get-caller-identity --profile pt-admin
```

`Arn` must end in `user/pt-admin`.

### 4. Your settings

```bash
cd infra/bootstrap
cp terraform.tfvars.example terraform.tfvars
nano terraform.tfvars        # put your own email addresses (Git ignores this file)
```

### 5. Initialise and plan

```bash
export AWS_PROFILE=pt-admin
terraform init
terraform plan -out plan.out
```

`init` downloads the AWS plugin (the *provider*). `plan` changes nothing: it lists what would be created. Expect `Plan: 26 to add, 0 to change, 0 to destroy.` (a few more or fewer is fine). If it says `to destroy`, stop and ask.

Read these parts before applying:

- the two policies in `boundaries.tf`, line by line;
- each role's `assume_role_policy`: it names your `pt-admin` user and demands MFA.

### 6. Apply

```bash
terraform apply plan.out
```

About a minute. Common problems:

- *Budget action rejected:* set `enable_budget_action = false` in `terraform.tfvars`, run `plan` and `apply` again, and tell Kiro.
- *`AccessDenied` mentioning "explicit deny in a service control policy":* AWS blocks that action in this experience. Copy the message to Kiro.

### 7. Move the state into the bucket

Until now Terraform's state is a file on your laptop. Move it into the bucket you just created:

```bash
../../scripts/tf_backend.sh . bootstrap/terraform.tfstate
cp backend.tf.example backend.tf
terraform init -backend-config=backend.hcl -migrate-state     # answer "yes" to copy the state
terraform plan                                                # must say: No changes.
rm -f terraform.tfstate terraform.tfstate.backup plan.out     # the local copies are no longer needed
```

### 8. Make the CLI profiles for the roles

```bash
terraform output -raw aws_config_snippet
```

Paste the output at the end of `~/.aws/config` (`nano ~/.aws/config`) and replace every `MFA_SERIAL` with your MFA device ARN from step 2. Do not commit that file.

### 9. Test it (these tests are the exit criteria)

```bash
unset AWS_PROFILE

# 1. The reader role works. The CLI asks for your MFA code, then remembers the session.
aws sts get-caller-identity --profile pt-reader
#    -> Arn ends in assumed-role/pt-reader/...

# 2. The reader can look but not touch. This MUST fail with AccessDenied.
aws s3 mb s3://pt-should-fail-$RANDOM --profile pt-reader

# 3. The deployer cannot see or change budgets. This MUST fail with AccessDenied.
aws budgets describe-budgets --account-id "$(aws sts get-caller-identity --query Account --output text --profile pt-admin)" --profile pt-deployer

# 4. The deployer can read the network (proves the role works).
aws ec2 describe-vpcs --profile pt-deployer
```

Also check by eye:

- Billing and Cost Management, **Budgets**: three budgets (`pt-monthly-5-usd`, `10`, `20`), and one action on the $20 budget. Budget data refreshes only up to three times a day.
- S3 console: `pt-tfstate-<your account id>` with versioning on.
- IAM, Users, `pt-attacker`: no access keys, one permissions boundary.

### 10. Commit what is safe to commit

```bash
git add infra/bootstrap scripts/tf_backend.sh .gitignore
git status        # terraform.tfvars, backend.hcl and backend.tf must NOT be listed
```

`.terraform.lock.hcl` **is** committed: it pins the provider version.

### 11. Optional hardening: make the access key almost useless

After everything works, replace `AdministratorAccess` on `pt-admin` with a policy that allows only `sts:AssumeRole` on `pt-deployer`, `pt-reader` and `pt-apply`, plus managing its own MFA and keys. A leaked key then can do nothing without your MFA code, and day-to-day work goes through the roles. To change bootstrap later, temporarily re-attach `AdministratorAccess`. Ask Kiro for the exact policy when you reach this step.

## Alternative: `aws login` instead of an access key

AWS also lets the terminal borrow your browser sign-in (`aws login --profile pt-login`), which avoids long-lived keys. If it works for you:

1. add this to `~/.aws/config`:
   ```ini
   [profile pt-admin]
   credential_process = aws configure export-credentials --profile pt-login --format process
   region = ap-southeast-2
   ```
2. set `require_mfa = false` in `terraform.tfvars` (your sign-in already uses MFA);
3. skip steps 1 to 3 and carry on from step 4.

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
- On the Free plan you cannot be billed beyond your credits: the account is suspended instead. The risk is losing access, not a surprise bill. The plan also ends on its end date, so keep everything in Git.
- If a key is ever exposed: IAM, Users, `pt-admin`, Security credentials, make the key **Inactive**, then delete it and create a new one.
