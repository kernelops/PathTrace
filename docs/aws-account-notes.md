# AWS account notes: what the new simplified experience means for PathTrace

Read this before building anything in AWS. It records what AWS enforces on our account and the changes to the plan that follow. Facts come from AWS's own documentation (links at the end), checked in December 2026. Where something is unconfirmed it says so.

## The account we have

| Fact | Value | Consequence |
|---|---|---|
| Sign-up type | "Sign up for AWS (new)": a **project** owned by a Builder ID | No root user, no IAM console users |
| Plan | **Free plan**, credits shown in the console | Cannot be billed beyond credits; account suspended at the end date or when credits run out |
| Region | **ap-southeast-2 (Sydney)**, fixed by contact country (India) | All regional resources live there; cannot be changed without activating advanced features |
| Organization | Created and managed by AWS, with AWS-managed SCPs and an RCP | See "Rules AWS enforces" |

## How we sign in

- **Console:** Builder ID sign-in. MFA is set in AWS Settings (Manage security and sign-in), or through Google/GitHub/Apple/Amazon if one of those was used to sign up.
- **Terminal, default:** an IAM user `pt-admin` (programmatic access only, AWS denies console passwords) with an access key and an MFA device. The roles `pt-deployer`, `pt-reader` and `pt-apply` can be assumed only by `pt-admin`, and only with an MFA code. After the bootstrap, `pt-admin` is cut down to "assume those three roles".
- **Terminal, alternative:** `aws login --profile pt-login` turns the browser sign-in into temporary keys (up to 12 hours), with no long-lived key. It needs the browser to complete the new-experience sign-in. See `infra/bootstrap/README.md`.

## Rules AWS enforces on this account (cannot be edited)

**Region rule.** Only the project region (ap-southeast-2) is fully usable. In us-east-1 only a short list of global-style services works (IAM, STS, Budgets, Cost Explorer, CloudFront, WAF, CloudShell, CloudWatch Logs, `cloudtrail:LookupEvents`). In us-west-2 almost nothing. Everything else is denied outside the project region.

**Services.** The Free plan allows only an allow-list of services. We checked the list against our needs:

| Allowed (we use them) | Not allowed on the Free plan |
|---|---|
| IAM, STS, EC2, VPC, EBS, S3, KMS, Lambda, API Gateway, DynamoDB, RDS, Secrets Manager, SSM, CloudTrail, Config, EventBridge, Step Functions, SNS, SQS, Athena, Glue, CloudWatch, X-Ray, Cognito, CloudFormation, Budgets, Cost Explorer, CloudFront, WAF, Bedrock | GuardDuty, Security Hub, Macie, Inspector, Detective, Trusted Advisor, Reachability Analyzer (`tiros`), Cost Anomaly Detection, IAM Identity Center instances |

IAM Access Analyzer allows only policy validation and the `Check*` APIs (`CheckNoNewAccess`, `CheckAccessNotGranted`, `CheckNoPublicAccess`).

**IAM restrictions.** Denied: IAM groups (`CreateGroup`, `AddUserToGroup`, `AttachGroupPolicy`, `PutGroupPolicy`), login profiles, identity providers (SAML/OIDC), account aliases. Roles whose path starts with `/managed/` are protected. Creating roles, users and policies is otherwise allowed.

**Resource control policy (RCP).** For S3, KMS, SQS, STS, Secrets Manager, DynamoDB, Cognito, CloudWatch Logs, ECR and a few more, requests from principals outside our organization are denied, and so are AWS-service requests whose source account is outside it. Anonymous requests (no principal) are not covered, so a public S3 bucket still works.

**Other.** Spend limits exist only on the Paid plan. Activating "advanced features" lifts most of these rules but needs the Paid plan first, cannot be undone, and ends credit earning.

## What changes in the plan

| Area | Before | Now |
|---|---|---|
| Region | us-east-1 | **ap-southeast-2** everywhere (state bucket, trail, lab, response plane) |
| Daily login | IAM user `pt-admin` with MFA | Builder ID for the console; IAM user `pt-admin` (keys + MFA, programmatic only) for the terminal |
| Role trust | `pt-admin` user, MFA required | Same: the identity running the bootstrap (`pt-admin`), MFA required |
| Tier C services (GuardDuty, Security Hub, Macie, Inspector, Detective, Trusted Advisor) | Optional three-to-five-day window | **Not possible** on the Free plan. Drop phase N8.1. Keep the open-source comparison (N8.2) |
| Verifier check V6, network part (Reachability Analyzer) | AWS second opinion on network fixes | **Not available.** V6 uses the IAM policy simulator and `CheckNoNewAccess` / `CheckAccessNotGranted` instead (formal checks, allowed) |
| Cost Anomaly Detection | Optional | Removed. Budgets only |
| IAM groups in the lab | Group edges (`member-of`) | Cannot be created live. Group handling is tested with fixtures only |
| Path P12 (open role trust) | Static only | Still static. The RCP blocks outside accounts from using `sts`, so it is not exploitable here. PathTrace does not model RCPs: list as a limitation |
| Technique E6 `CreateLoginProfile` | Possible | Blocked by AWS. `CreateAccessKey` still works |
| Real-time detection of IAM events | EventBridge in us-east-1 | **EventBridge is not allowed in us-east-1.** See below |
| Reading old events | CloudTrail LookupEvents | Works, including for IAM events through us-east-1 |

### IAM events and real-time detection

IAM calls are recorded in us-east-1, where we cannot run EventBridge. Options, in order of preference (decide in phase N3 and N6, test both):

1. **Multi-region trail with global events**, home region ap-southeast-2, sending to CloudWatch Logs in ap-southeast-2; a subscription filter triggers a Lambda. Delay: CloudTrail delivery, usually a few minutes. Risk: multi-region trails may be blocked by the Free plan ("multi-region features are not supported"); we have not tested it.
2. **Polling:** an EventBridge Scheduler job in ap-southeast-2 starts a Lambda every minute that calls `cloudtrail:LookupEvents` against us-east-1 (allowed). Delay: about a minute plus CloudTrail's own lag. Simple and certain to be allowed.
3. Regional events (EC2, S3, Lambda and so on) keep using EventBridge in ap-southeast-2 as planned.

Measured MTTD and MTTR must be reported separately for regional events and IAM events.

## Account hygiene

- Credits and plan end date are shown in the console's Free Tier credits panel. The plan ends on that date or when credits run out, whichever is first. Export everything (code is in Git; save evidence and results) well before then.
- Bonus credits ($20 each, up to $100) come from console activities: Amplify app, Bedrock playground, Aurora/RDS database, DynamoDB table, AWS Budgets cost budget. Several happen naturally during the build (budgets in bootstrap, a DynamoDB table in the lab). Do them with the console where the activity requires it.
- Budget data refreshes up to three times a day, so a budget alert lags by hours. Tearing down the lab after every session is the real protection.
- An older IAM user (`dev1` with EC2 full access) exists. If it has access keys and nobody uses it, delete the keys or the user. PathTrace will report it as a finding anyway.

## Sources

- Compare sign-up options: https://docs.aws.amazon.com/accounts/latest/reference/sign-up-for-aws.html
- AWS Regions for your projects: https://docs.aws.amazon.com/accounts/latest/reference/project-regions.html
- Supported services: https://docs.aws.amazon.com/accounts/latest/reference/supported-services-sign-up-new.html
- Managed policies for your organization (SCPs and RCP): https://docs.aws.amazon.com/accounts/latest/reference/scps-and-rcps-for-projects.html
- Activate advanced features: https://docs.aws.amazon.com/accounts/latest/reference/activate-advanced-features.html
- Manage MFA in AWS Settings: https://docs.aws.amazon.com/accounts/latest/reference/register-mfa-devices.html
- Billing and Cost Management in the new experience: https://docs.aws.amazon.com/cost-management/latest/userguide/bcm-lite-cost-management.html
- Budgets in the new experience: https://docs.aws.amazon.com/cost-management/latest/userguide/bcm-lite-use-budget.html
- Login with console credentials (aws login): https://docs.aws.amazon.com/cli/latest/userguide/cli-configure-sign-in.html
