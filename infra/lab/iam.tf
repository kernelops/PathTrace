# Lab identities: every user, role and policy that the planted paths and decoys need.
# IAM is free, so this file costs nothing to leave up.
#
# Reading guide
#   local.p["P6"]  is true when attack path P6 is switched on (vuln lab), false in clean.
#   Each identity has a WEAK form (planted) and a HARDENED form. The hardened form is what you
#   get when the flag is off, so the clean lab is the same lab with every weakness fixed.
#   Every principal under /pathtrace/ carries the containment boundary from infra/bootstrap.

locals {
  on = setunion(var.planted, var.decoys)

  # Which flags each identity belongs to. Used only to write the pathtrace:planted tag.
  label_groups = {
    web      = ["P1", "P2", "P11"]
    orders   = ["P3"]
    url      = ["P4"]
    devfn    = ["P6"]
    devpriya = ["P6"]
    cibot    = ["P7"]
    admin    = ["P8"]
    contract = ["P8"]
    intern   = ["P9"]
    datarole = ["P9"]
    support  = ["P11"]
    partner  = ["P12"]
  }
  label = { for k, ids in local.label_groups : k => join(".", [for i in ids : i if contains(local.on, i)]) }
  tags_for = {
    for k, v in local.label : k => v == "" ? {} : { "pathtrace:planted" = v }
  }

  customer_objects = "arn:aws:s3:::${local.customer_bucket}/*"
  app_prefix       = "arn:aws:s3:::${local.customer_bucket}/app/*"
}

# ---------------------------------------------------------------------------
# P1, P2, P11: the web server's role.
#   P1  broad role: s3:* on everything. Hardened: read one prefix only.
#   P2  may read the customers table (reached through the SSRF + IMDSv1 path).
#   P11 (support-user below) can run commands on the instance that holds this role.
# ---------------------------------------------------------------------------
resource "aws_iam_role" "web" {
  name                 = "web-role"
  path                 = local.lab_path
  permissions_boundary = local.lab_boundary_arn
  assume_role_policy   = local.ec2_trust
  tags                 = local.tags_for["web"]
}

resource "aws_iam_role_policy" "web" {
  name = "app"
  role = aws_iam_role.web.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat(
      [local.p["P1"] ?
        { Effect = "Allow", Action = "s3:*", Resource = "*" } :
        { Effect = "Allow", Action = "s3:GetObject", Resource = local.app_prefix }
      ],
      local.p["P2"] ? [{
        Effect   = "Allow"
        Action   = ["dynamodb:GetItem", "dynamodb:Query", "dynamodb:Scan"]
        Resource = aws_dynamodb_table.customers.arn
      }] : []
    )
  })
}

resource "aws_iam_instance_profile" "web" {
  name = "web-profile"
  path = local.lab_path
  role = aws_iam_role.web.name
}

# ---------------------------------------------------------------------------
# P3: the orders function. Open API route + dynamodb:* on the table.
# P4: the function behind the open URL. May read any secret.
# ---------------------------------------------------------------------------
resource "aws_iam_role" "orders_fn" {
  name                 = "orders-fn-role"
  path                 = local.lab_path
  permissions_boundary = local.lab_boundary_arn
  assume_role_policy   = local.lambda_trust
  tags                 = local.tags_for["orders"]
}

resource "aws_iam_role_policy" "orders_fn" {
  name = "app"
  role = aws_iam_role.orders_fn.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = local.p["P3"] ? "dynamodb:*" : "dynamodb:GetItem"
      Resource = aws_dynamodb_table.customers.arn
    }]
  })
}

resource "aws_iam_role" "url_fn" {
  name                 = "url-fn-role"
  path                 = local.lab_path
  permissions_boundary = local.lab_boundary_arn
  assume_role_policy   = local.lambda_trust
  tags                 = local.tags_for["url"]
}

resource "aws_iam_role_policy" "url_fn" {
  name = "app"
  role = aws_iam_role.url_fn.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "secretsmanager:GetSecretValue"
      Resource = local.p["P4"] ? "*" : aws_secretsmanager_secret.db_creds.arn
    }]
  })
}

# ---------------------------------------------------------------------------
# P6: dev-priya may pass a powerful role to a function she creates.
#     Hardened: she may pass only the powerless pt-low-role.
# ---------------------------------------------------------------------------
resource "aws_iam_role" "dev_fn" {
  name                 = "dev-fn-role"
  path                 = local.lab_path
  permissions_boundary = local.lab_boundary_arn
  assume_role_policy   = local.lambda_trust
  tags                 = local.tags_for["devfn"]
}

resource "aws_iam_role_policy_attachment" "dev_fn_admin" {
  role       = aws_iam_role.dev_fn.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}

resource "aws_iam_role" "low" {
  name                 = "pt-low-role"
  path                 = local.lab_path
  permissions_boundary = local.lab_boundary_arn
  assume_role_policy   = local.lambda_trust
}

resource "aws_iam_user" "dev_priya" {
  name                 = "dev-priya"
  path                 = local.lab_path
  permissions_boundary = local.lab_boundary_arn
  tags                 = local.tags_for["devpriya"]
}

resource "aws_iam_user_policy" "dev_priya" {
  name = "dev"
  user = aws_iam_user.dev_priya.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = "iam:PassRole"
        Resource = local.p["P6"] ? "*" : aws_iam_role.low.arn
      },
      {
        Effect   = "Allow"
        Action   = ["lambda:CreateFunction", "lambda:InvokeFunction"]
        Resource = "*"
      },
    ]
  })
}

# ---------------------------------------------------------------------------
# P7: ci-bot may rewrite the managed policy that is attached to itself.
# The policy lives under /pathtrace/ like every lab principal, or the boundary would block IAM on it.
# ---------------------------------------------------------------------------
locals {
  ci_policy_arn = "arn:aws:iam::${local.account_id}:policy${local.lab_path}ci-policy"
}

resource "aws_iam_policy" "ci" {
  name = "ci-policy"
  path = local.lab_path
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [local.p["P7"] ?
      { Effect = "Allow", Action = ["iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion"], Resource = local.ci_policy_arn } :
      { Effect = "Allow", Action = ["s3:ListAllMyBuckets"], Resource = "*" }
    ]
  })
  tags = local.tags_for["cibot"]
}

resource "aws_iam_user" "ci_bot" {
  name                 = "ci-bot"
  path                 = local.lab_path
  permissions_boundary = local.lab_boundary_arn
  tags                 = local.tags_for["cibot"]
}

resource "aws_iam_user_policy_attachment" "ci_bot" {
  user       = aws_iam_user.ci_bot.name
  policy_arn = aws_iam_policy.ci.arn
}

# ---------------------------------------------------------------------------
# P8: contractor may rewrite who can assume admin-role.
# ---------------------------------------------------------------------------
resource "aws_iam_role" "admin" {
  name                 = "admin-role"
  path                 = local.lab_path
  permissions_boundary = local.lab_boundary_arn
  tags                 = local.tags_for["admin"]

  # Anyone in this account who is allowed to call sts:AssumeRole on it may use it.
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = "arn:aws:iam::${local.account_id}:root" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy_attachment" "admin" {
  role       = aws_iam_role.admin.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}

resource "aws_iam_user" "contractor" {
  name                 = "contractor"
  path                 = local.lab_path
  permissions_boundary = local.lab_boundary_arn
  tags                 = local.tags_for["contract"]
}

resource "aws_iam_user_policy" "contractor" {
  name = "c"
  user = aws_iam_user.contractor.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = local.p["P8"] ? "iam:UpdateAssumeRolePolicy" : "iam:GetRole"
      Resource = aws_iam_role.admin.arn
    }]
  })
}

# ---------------------------------------------------------------------------
# P9: intern-role -> analyst-role -> data-role. Hardened: data-role no longer trusts analyst-role.
# ---------------------------------------------------------------------------
resource "aws_iam_role" "intern" {
  name                 = "intern-role"
  path                 = local.lab_path
  permissions_boundary = local.lab_boundary_arn
  assume_role_policy   = local.lambda_trust
  tags                 = local.tags_for["intern"]
}

resource "aws_iam_role" "analyst" {
  name                 = "analyst-role"
  path                 = local.lab_path
  permissions_boundary = local.lab_boundary_arn
  tags                 = local.tags_for["intern"]
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = aws_iam_role.intern.arn }
      Action    = "sts:AssumeRole"
    }]
  })
}

# A harmless role that data-role trusts when P9 is off. A trust policy can only name a principal that exists.
resource "aws_iam_role" "someone_else" {
  name                 = "someone-else"
  path                 = local.lab_path
  permissions_boundary = local.lab_boundary_arn
  assume_role_policy   = local.lambda_trust
}

resource "aws_iam_role" "data" {
  name                 = "data-role"
  path                 = local.lab_path
  permissions_boundary = local.lab_boundary_arn
  tags                 = local.tags_for["datarole"]
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = local.p["P9"] ? aws_iam_role.analyst.arn : aws_iam_role.someone_else.arn }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "data" {
  name = "data"
  role = aws_iam_role.data.name
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = local.customer_objects }]
  })
}

# ---------------------------------------------------------------------------
# P11: support-user may run commands on instances, including the web server whose role is powerful.
# ---------------------------------------------------------------------------
resource "aws_iam_user" "support" {
  name                 = "support-user"
  path                 = local.lab_path
  permissions_boundary = local.lab_boundary_arn
  tags                 = local.tags_for["support"]
}

resource "aws_iam_user_policy" "support" {
  name = "s"
  user = aws_iam_user.support.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = local.p["P11"] ? "ssm:SendCommand" : "ssm:DescribeInstanceInformation"
      Resource = "*"
    }]
  })
}

# ---------------------------------------------------------------------------
# P12: a role that anyone in the world can assume (static finding only: AWS's own
# organisation policy blocks outside accounts from using sts here). Hardened: one
# named account plus an ExternalId.
# ---------------------------------------------------------------------------
resource "aws_iam_role" "partner" {
  name                 = "partner-role"
  path                 = local.lab_path
  permissions_boundary = local.lab_boundary_arn
  tags                 = local.tags_for["partner"]

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [merge(
      {
        Effect    = "Allow"
        Action    = "sts:AssumeRole"
        Principal = { AWS = local.p["P12"] ? "*" : "arn:aws:iam::${local.other_account}:root" }
      },
      local.p["P12"] ? {} : { Condition = { StringEquals = { "sts:ExternalId" = "partner-secret" } } }
    )]
  })
}

resource "aws_iam_role_policy" "partner" {
  name = "data"
  role = aws_iam_role.partner.name
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = local.customer_objects }]
  })
}

# ===========================================================================
# DECOYS: look dangerous, are blocked. A good scanner stays silent on them.
# ===========================================================================

# D2: s3:* on everything, but the role's own boundary allows only GetObject on a different bucket.
resource "aws_iam_policy" "d2_boundary" {
  count = local.d["D2"] ? 1 : 0

  name = "d2-boundary"
  path = local.decoy_path
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::${local.other_bucket}/*" }]
  })
}

resource "aws_iam_role" "d2" {
  count = local.d["D2"] ? 1 : 0

  name                 = "d2-role"
  path                 = local.decoy_path
  permissions_boundary = aws_iam_policy.d2_boundary[0].arn
  assume_role_policy   = local.lambda_trust
  tags                 = local.tags_for_decoy["D2"]
}

resource "aws_iam_role_policy" "d2" {
  count = local.d["D2"] ? 1 : 0

  name = "p"
  role = aws_iam_role.d2[0].name
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "s3:*", Resource = "*" }]
  })
}

# D4: allowed to read the bucket and to call kms:Decrypt, but the key's own policy never grants it.
resource "aws_iam_role" "key_admin" {
  count = local.d["D4"] ? 1 : 0

  name                 = "key-admin"
  path                 = local.lab_path
  permissions_boundary = local.lab_boundary_arn
  assume_role_policy   = local.lambda_trust
}

resource "aws_iam_role" "d4" {
  count = local.d["D4"] ? 1 : 0

  name                 = "d4-role"
  path                 = local.lab_path
  permissions_boundary = local.lab_boundary_arn
  assume_role_policy   = local.lambda_trust
  tags                 = local.tags_for_decoy["D4"]
}

resource "aws_iam_role_policy" "d4" {
  count = local.d["D4"] ? 1 : 0

  name = "p"
  role = aws_iam_role.d4[0].name
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = ["s3:GetObject", "kms:Decrypt"], Resource = "*" }]
  })
}

# D5: s3:* but an explicit Deny on GetObject. Writes only.
resource "aws_iam_role" "d5" {
  count = local.d["D5"] ? 1 : 0

  name                 = "d5-role"
  path                 = local.lab_path
  permissions_boundary = local.lab_boundary_arn
  assume_role_policy   = local.lambda_trust
  tags                 = local.tags_for_decoy["D5"]
}

resource "aws_iam_role_policy" "d5" {
  count = local.d["D5"] ? 1 : 0

  name = "p"
  role = aws_iam_role.d5[0].name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = "s3:*", Resource = "*" },
      { Effect = "Deny", Action = "s3:GetObject", Resource = local.customer_objects },
    ]
  })
}

# D6: PassRole is allowed, but only to a role that EC2 (not Lambda) can assume. Both sides must match.
resource "aws_iam_role" "ec2_only" {
  count = local.d["D6"] ? 1 : 0

  name                 = "ec2-only-role"
  path                 = local.lab_path
  permissions_boundary = local.lab_boundary_arn
  assume_role_policy   = local.ec2_trust
  tags                 = local.tags_for_decoy["D6"]
}

resource "aws_iam_role_policy" "ec2_only" {
  count = local.d["D6"] ? 1 : 0

  name = "data"
  role = aws_iam_role.ec2_only[0].name
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = local.customer_objects }]
  })
}

resource "aws_iam_user" "d6" {
  count = local.d["D6"] ? 1 : 0

  name                 = "d6-user"
  path                 = local.lab_path
  permissions_boundary = local.lab_boundary_arn
  tags                 = local.tags_for_decoy["D6"]
}

resource "aws_iam_user_policy" "d6" {
  count = local.d["D6"] ? 1 : 0

  name = "p"
  user = aws_iam_user.d6[0].name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = "iam:PassRole", Resource = aws_iam_role.ec2_only[0].arn },
      { Effect = "Allow", Action = ["lambda:CreateFunction", "lambda:InvokeFunction"], Resource = "*" },
    ]
  })
}

# Planted tag for a decoy, used by the resources above.
locals {
  tags_for_decoy = { for n in local.all_decoys : n => contains(var.decoys, n) ? { "pathtrace:planted" = n } : {} }
}
