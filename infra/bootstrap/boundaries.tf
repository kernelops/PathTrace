# Two permission boundaries.
#
# A permission boundary is a ceiling. A principal can do only what BOTH its own
# policies and its boundary allow, so a boundary can never grant anything by itself.

# ---------------------------------------------------------------------------
# 1. Lab containment: attached to every user and role inside the lab.
#    The lab contains deliberately dangerous identities (a role that can become
#    "admin", an over-broad S3 role). If their keys ever leak, this boundary keeps
#    the damage inside the lab. It is part of the graph PathTrace analyses, not a
#    hidden exception: the evaluator reads it like any other boundary.
# ---------------------------------------------------------------------------
resource "aws_iam_policy" "lab_containment" {
  name        = local.lab_boundary_name
  path        = local.lab_path
  description = "Permission boundary for every lab principal: no billing, IAM only inside /pathtrace/, evidence protected, cheap resources only."

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "AllowWhatTheOtherPoliciesAllow"
        Effect   = "Allow"
        Action   = "*"
        Resource = "*"
      },
      {
        Sid    = "NoAccountOrBilling"
        Effect = "Deny"
        Action = [
          "organizations:*", "account:*", "billing:*", "budgets:*", "ce:*",
          "aws-portal:*", "payments:*", "cur:*",
        ]
        Resource = "*"
      },
      {
        # Any IAM action that does not target an object under /pathtrace/ is denied.
        # This also denies IAM list calls, because they use resource "*".
        Sid    = "IamOnlyInsideLabPath"
        Effect = "Deny"
        Action = "iam:*"
        NotResource = [
          "arn:aws:iam::${local.account_id}:user${local.lab_path}*",
          "arn:aws:iam::${local.account_id}:role${local.lab_path}*",
          "arn:aws:iam::${local.account_id}:policy${local.lab_path}*",
          "arn:aws:iam::${local.account_id}:group${local.lab_path}*",
          "arn:aws:iam::${local.account_id}:instance-profile${local.lab_path}*",
        ]
      },
      {
        Sid    = "CannotChangeOrRemoveBoundaries"
        Effect = "Deny"
        Action = [
          "iam:DeleteUserPermissionsBoundary", "iam:DeleteRolePermissionsBoundary",
          "iam:PutUserPermissionsBoundary", "iam:PutRolePermissionsBoundary",
          "iam:CreatePolicyVersion", "iam:DeletePolicy", "iam:DeletePolicyVersion", "iam:SetDefaultPolicyVersion",
        ]
        Resource = local.lab_boundary_arn
      },
      {
        # Any lab principal that creates a user or role must put the same boundary on it.
        # (When the boundary is missing, StringNotEquals is true, so the request is denied.)
        Sid      = "NewPrincipalsMustCarryTheBoundary"
        Effect   = "Deny"
        Action   = ["iam:CreateUser", "iam:CreateRole"]
        Resource = "*"
        Condition = {
          StringNotEquals = { "iam:PermissionsBoundary" = local.lab_boundary_arn }
        }
      },
      {
        Sid    = "EvidenceAndStateAreOffLimits"
        Effect = "Deny"
        Action = [
          "s3:DeleteBucket", "s3:DeleteBucket*", "s3:PutBucket*", "s3:PutLifecycleConfiguration",
          "s3:PutObject", "s3:DeleteObject", "s3:DeleteObjectVersion", "s3:PutObjectAcl",
        ]
        Resource = [
          "arn:aws:s3:::pt-evidence-*", "arn:aws:s3:::pt-evidence-*/*",
          "arn:aws:s3:::pt-tfstate-*", "arn:aws:s3:::pt-tfstate-*/*",
          "arn:aws:s3:::pt-athena-results-*", "arn:aws:s3:::pt-athena-results-*/*",
        ]
      },
      {
        Sid      = "TerraformStateIsNotReadable"
        Effect   = "Deny"
        Action   = ["s3:GetObject", "s3:GetObjectVersion", "s3:ListBucket"]
        Resource = ["arn:aws:s3:::pt-tfstate-*", "arn:aws:s3:::pt-tfstate-*/*"]
      },
      {
        Sid    = "CannotSwitchOffLogging"
        Effect = "Deny"
        Action = [
          "cloudtrail:StopLogging", "cloudtrail:DeleteTrail", "cloudtrail:UpdateTrail", "cloudtrail:PutEventSelectors",
          "config:StopConfigurationRecorder", "config:DeleteConfigurationRecorder", "config:DeleteDeliveryChannel",
          "ec2:DeleteFlowLogs",
        ]
        Resource = "*"
      },
      {
        Sid    = "NoExpensiveThings"
        Effect = "Deny"
        Action = [
          "ec2:CreateNatGateway", "ec2:AllocateAddress", "ec2:CreateVpcEndpoint",
          "eks:CreateCluster", "ecs:CreateCluster", "kinesis:CreateStream",
          "redshift:CreateCluster", "sagemaker:CreateNotebookInstance", "elasticloadbalancing:CreateLoadBalancer",
          "wafv2:CreateWebACL", "kms:CreateKey", "secretsmanager:CreateSecret", "rds:CreateDBInstance",
        ]
        Resource = "*"
      },
      {
        Sid      = "OnlyTinyInstances"
        Effect   = "Deny"
        Action   = "ec2:RunInstances"
        Resource = "arn:aws:ec2:*:*:instance/*"
        Condition = {
          StringNotEquals = { "ec2:InstanceType" = ["t3.nano", "t3.micro"] }
        }
      },
    ]
  })
}

# ---------------------------------------------------------------------------
# 2. Deployer boundary: pt-deployer builds the lab and telemetry with Terraform.
#    It gets AdministratorAccess, but this boundary stops it from touching money,
#    the organisation, its own permissions, or the lab's containment boundary.
# ---------------------------------------------------------------------------
resource "aws_iam_policy" "deployer_boundary" {
  name        = "pt-deployer-boundary"
  description = "Ceiling for pt-deployer: no billing, no organisation, cannot change core roles, policies or boundaries."

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "AllowWhatTheOtherPoliciesAllow"
        Effect   = "Allow"
        Action   = "*"
        Resource = "*"
      },
      {
        Sid    = "NoAccountOrBilling"
        Effect = "Deny"
        Action = [
          "organizations:*", "account:*", "billing:*", "budgets:*", "aws-portal:*", "payments:*", "cur:*",
          "ce:Create*", "ce:Update*", "ce:Delete*",
        ]
        Resource = "*"
      },
      {
        Sid    = "CannotChangeCoreIdentities"
        Effect = "Deny"
        Action = [
          "iam:AttachRolePolicy", "iam:DetachRolePolicy", "iam:PutRolePolicy", "iam:DeleteRolePolicy",
          "iam:UpdateAssumeRolePolicy", "iam:UpdateRole", "iam:DeleteRole", "iam:TagRole", "iam:UntagRole",
          "iam:PutRolePermissionsBoundary", "iam:DeleteRolePermissionsBoundary",
        ]
        Resource = local.core_role_arns
      },
      {
        Sid    = "CannotChangeCorePolicies"
        Effect = "Deny"
        Action = [
          "iam:CreatePolicyVersion", "iam:DeletePolicy", "iam:DeletePolicyVersion", "iam:SetDefaultPolicyVersion",
        ]
        Resource = concat(local.core_policy_arns, [local.lab_boundary_arn])
      },
      {
        Sid      = "CannotTouchTheAdminIdentity"
        Effect   = "Deny"
        Action   = "iam:*"
        Resource = local.admin_principals
      },
      {
        # Terraform may create lab users and roles, but only with the containment boundary,
        # and it may not swap the boundary afterwards.
        Sid    = "LabPrincipalsMustCarryTheBoundary"
        Effect = "Deny"
        Action = ["iam:CreateUser", "iam:CreateRole"]
        Resource = [
          "arn:aws:iam::${local.account_id}:user${local.lab_path}*",
          "arn:aws:iam::${local.account_id}:role${local.lab_path}*",
        ]
        Condition = {
          StringNotEquals = { "iam:PermissionsBoundary" = local.lab_boundary_arn }
        }
      },
      {
        Sid    = "CannotWeakenLabBoundaries"
        Effect = "Deny"
        Action = [
          "iam:DeleteUserPermissionsBoundary", "iam:DeleteRolePermissionsBoundary",
          "iam:PutUserPermissionsBoundary", "iam:PutRolePermissionsBoundary",
        ]
        Resource = [
          "arn:aws:iam::${local.account_id}:user${local.lab_path}*",
          "arn:aws:iam::${local.account_id}:role${local.lab_path}*",
        ]
        Condition = {
          StringNotEquals = { "iam:PermissionsBoundary" = local.lab_boundary_arn }
        }
      },
      {
        Sid      = "CannotDeleteTheStateBucket"
        Effect   = "Deny"
        Action   = ["s3:DeleteBucket", "s3:PutBucketPolicy", "s3:DeleteBucketPolicy", "s3:PutBucketVersioning"]
        Resource = "arn:aws:s3:::${local.tfstate_bucket}"
      },
    ]
  })
}
