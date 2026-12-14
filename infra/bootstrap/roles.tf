# PathTrace's own identities (plan section 4.3).
#
# Two kinds of IAM policy appear here:
#   trust policy      says WHO may become the role (assume it)
#   permission policy says WHAT the role may do once assumed
#
# Every role below trusts exactly one principal, your pt-admin user, and only when
# that session was authenticated with MFA.

data "aws_iam_user" "admin" {
  user_name = var.admin_user_name # plan fails early with a clear message if Lesson 1 was not done
}

locals {
  trust_pt_admin_with_mfa = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = data.aws_iam_user.admin.arn }
      Action    = "sts:AssumeRole"
      Condition = { Bool = { "aws:MultiFactorAuthPresent" = "true" } }
    }]
  })
}

# ---------------------------------------------------------------------------
# pt-deployer: runs Terraform for the lab and telemetry stacks.
# ---------------------------------------------------------------------------
resource "aws_iam_role" "deployer" {
  name                 = "pt-deployer"
  description          = "Runs terraform apply for lab and telemetry. Administrator access limited by pt-deployer-boundary."
  assume_role_policy   = local.trust_pt_admin_with_mfa
  permissions_boundary = aws_iam_policy.deployer_boundary.arn
  max_session_duration = 3600
}

resource "aws_iam_role_policy_attachment" "deployer_admin" {
  role       = aws_iam_role.deployer.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}

# ---------------------------------------------------------------------------
# pt-reader: the scanner. Read-only on the account, plus Athena on the evidence.
# ---------------------------------------------------------------------------
resource "aws_iam_role" "reader" {
  name                 = "pt-reader"
  description          = "Read-only scanner for PathTrace: SecurityAudit, ViewOnlyAccess and a few extra read calls."
  assume_role_policy   = local.trust_pt_admin_with_mfa
  max_session_duration = 3600
}

resource "aws_iam_role_policy_attachment" "reader_security_audit" {
  role       = aws_iam_role.reader.name
  policy_arn = "arn:aws:iam::aws:policy/SecurityAudit"
}

resource "aws_iam_role_policy_attachment" "reader_view_only" {
  role       = aws_iam_role.reader.name
  policy_arn = "arn:aws:iam::aws:policy/job-function/ViewOnlyAccess"
}

resource "aws_iam_policy" "reader_extra" {
  name        = "pt-reader-extra"
  description = "Extra read calls for pt-reader. The only writes are Athena query results in their own bucket."

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "ReadEventsAndConfigHistory"
        Effect = "Allow"
        Action = [
          "cloudtrail:LookupEvents",
          "config:GetResourceConfigHistory", "config:BatchGetResourceConfig",
          "config:SelectResourceConfig", "config:ListDiscoveredResources",
        ]
        Resource = "*"
      },
      {
        Sid    = "AskAwsWhatIsAllowed"
        Effect = "Allow"
        Action = [
          "iam:SimulatePrincipalPolicy", "iam:SimulateCustomPolicy",
          "iam:GetContextKeysForPrincipalPolicy", "iam:GetContextKeysForCustomPolicy",
          "access-analyzer:ValidatePolicy",
        ]
        Resource = "*"
      },
      {
        Sid      = "ReadSpend"
        Effect   = "Allow"
        Action   = ["ce:GetCostAndUsage", "ce:GetCostForecast"]
        Resource = "*"
      },
      {
        Sid    = "AthenaAndCatalogReads"
        Effect = "Allow"
        Action = [
          "athena:StartQueryExecution", "athena:StopQueryExecution", "athena:GetQueryExecution",
          "athena:GetQueryResults", "athena:GetWorkGroup", "athena:ListWorkGroups",
          "athena:GetNamedQuery", "athena:ListNamedQueries", "athena:BatchGetNamedQuery",
          "glue:GetDatabase", "glue:GetDatabases", "glue:GetTable", "glue:GetTables",
          "glue:GetPartition", "glue:GetPartitions", "glue:BatchGetPartition",
        ]
        Resource = "*"
      },
      {
        Sid    = "ReadEvidenceBucket"
        Effect = "Allow"
        Action = ["s3:GetObject", "s3:ListBucket", "s3:GetBucketLocation"]
        Resource = [
          "arn:aws:s3:::${local.evidence_bucket}", "arn:aws:s3:::${local.evidence_bucket}/*",
          "arn:aws:s3:::${local.athena_results_bucket}", "arn:aws:s3:::${local.athena_results_bucket}/*",
        ]
      },
      {
        Sid      = "WriteAthenaResultsOnly"
        Effect   = "Allow"
        Action   = ["s3:PutObject", "s3:AbortMultipartUpload"]
        Resource = "arn:aws:s3:::${local.athena_results_bucket}/*"
      },
    ]
  })
}

resource "aws_iam_role_policy_attachment" "reader_extra" {
  role       = aws_iam_role.reader.name
  policy_arn = aws_iam_policy.reader_extra.arn
}

# ---------------------------------------------------------------------------
# pt-apply: applies an approved fix. Always assume it for 15 minutes:
#   aws sts assume-role ... --duration-seconds 900     (the shortest AWS allows)
# The role's own maximum is 1 hour, which is the lowest value AWS accepts for roles.
# TODO(N7): tighten this list when the patch format is frozen (handoff H9).
# ---------------------------------------------------------------------------
resource "aws_iam_role" "apply" {
  name                 = "pt-apply"
  description          = "Applies an approved PathTrace patch to lab resources only. Assume for 900 seconds."
  assume_role_policy   = local.trust_pt_admin_with_mfa
  max_session_duration = 3600
}

resource "aws_iam_policy" "apply_fixes" {
  name        = "pt-apply-fixes"
  description = "The API calls the patch format can produce, limited to lab-tagged or /pathtrace/ resources."

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "SecurityGroupFixes"
        Effect = "Allow"
        Action = [
          "ec2:RevokeSecurityGroupIngress", "ec2:AuthorizeSecurityGroupIngress",
          "ec2:ModifySecurityGroupRules", "ec2:UpdateSecurityGroupRuleDescriptionsIngress",
          "ec2:ModifyInstanceMetadataOptions", "ec2:ModifySnapshotAttribute", "ec2:ModifyImageAttribute",
        ]
        Resource = "*"
        Condition = {
          StringEquals = { "aws:ResourceTag/pathtrace:scope" = "lab" }
        }
      },
      {
        Sid    = "IamFixesInsideLabPath"
        Effect = "Allow"
        Action = [
          "iam:PutRolePolicy", "iam:DeleteRolePolicy", "iam:AttachRolePolicy", "iam:DetachRolePolicy",
          "iam:UpdateAssumeRolePolicy", "iam:PutUserPolicy", "iam:DeleteUserPolicy",
          "iam:AttachUserPolicy", "iam:DetachUserPolicy",
          "iam:CreatePolicyVersion", "iam:DeletePolicyVersion", "iam:SetDefaultPolicyVersion",
        ]
        Resource = [
          "arn:aws:iam::${local.account_id}:role${local.lab_path}*",
          "arn:aws:iam::${local.account_id}:user${local.lab_path}*",
          "arn:aws:iam::${local.account_id}:policy${local.lab_path}*",
        ]
      },
      {
        Sid      = "LabBucketFixes"
        Effect   = "Allow"
        Action   = ["s3:PutBucketPublicAccessBlock", "s3:PutBucketPolicy", "s3:DeleteBucketPolicy", "s3:PutBucketAcl"]
        Resource = local.lab_bucket_arns
      },
      {
        Sid      = "LambdaUrlAndKeyPolicyFixes"
        Effect   = "Allow"
        Action   = ["lambda:UpdateFunctionUrlConfig", "kms:PutKeyPolicy"]
        Resource = "*"
        Condition = {
          StringEquals = { "aws:ResourceTag/pathtrace:scope" = "lab" }
        }
      },
      {
        Sid      = "ApiGatewayAuthorizerFixes"
        Effect   = "Allow"
        Action   = ["apigateway:GET", "apigateway:POST", "apigateway:PATCH", "apigateway:PUT"]
        Resource = "arn:aws:apigateway:${var.region}::/apis/*"
      },
      {
        # Needed to read the "before" state so every change can be undone.
        Sid    = "ReadBeforeStateForUndo"
        Effect = "Allow"
        Action = [
          "ec2:DescribeSecurityGroups", "ec2:DescribeSecurityGroupRules", "ec2:DescribeInstances",
          "ec2:DescribeSnapshotAttribute", "ec2:DescribeImageAttribute", "ec2:DescribeSnapshots",
          "iam:GetRole", "iam:GetRolePolicy", "iam:ListRolePolicies", "iam:ListAttachedRolePolicies",
          "iam:GetUserPolicy", "iam:ListUserPolicies", "iam:ListAttachedUserPolicies",
          "iam:GetPolicy", "iam:GetPolicyVersion", "iam:ListPolicyVersions",
          "s3:GetBucketPolicy", "s3:GetBucketPublicAccessBlock", "s3:GetBucketAcl",
          "lambda:GetFunctionUrlConfig", "kms:GetKeyPolicy",
        ]
        Resource = "*"
      },
      {
        # Reachability Analyzer is AWS's second opinion on network fixes (verifier check V6).
        # tiros:* are its service permissions. Confirm the list in the current AWS docs.
        Sid    = "ReachabilityAnalyzer"
        Effect = "Allow"
        Action = [
          "ec2:CreateNetworkInsightsPath", "ec2:DeleteNetworkInsightsPath",
          "ec2:StartNetworkInsightsAnalysis", "ec2:DeleteNetworkInsightsAnalysis",
          "ec2:DescribeNetworkInsightsPaths", "ec2:DescribeNetworkInsightsAnalyses",
          "ec2:CreateTags", "tiros:CreateQuery", "tiros:GetQueryAnswer", "tiros:GetQueryExplanation",
        ]
        Resource = "*"
      },
    ]
  })
}

resource "aws_iam_role_policy_attachment" "apply_fixes" {
  role       = aws_iam_role.apply.name
  policy_arn = aws_iam_policy.apply_fixes.arn
}

# ---------------------------------------------------------------------------
# pt-attacker: a deliberately weak user for demonstrations. Under /pathtrace/ with
# the containment boundary. No policies, and NO access keys: keys are created just
# before a demo and deleted straight after.
# ---------------------------------------------------------------------------
resource "aws_iam_user" "attacker" {
  name                 = "pt-attacker"
  path                 = local.lab_path
  permissions_boundary = aws_iam_policy.lab_containment.arn
}
