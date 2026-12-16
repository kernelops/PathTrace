# Lab data: the sensitive bucket, the public bucket, the customers table, a secret, and a decoy key.
# All data is synthetic (see seed/seed.py). Nothing here is real.

# ---------------------------------------------------------------------------
# Account-level S3 "Block Public Access". It sits above every bucket's own setting,
# so a bucket can only be public if this is also relaxed. Clean keeps everything blocked.
# P5 (public bucket) and D1 (public-looking policy) both need public POLICIES to be allowed.
# Public ACLs stay blocked in every lab.
# ---------------------------------------------------------------------------
locals {
  public_policies_allowed = local.p["P5"] || local.d["D1"]
}

resource "aws_s3_account_public_access_block" "this" {
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = !local.public_policies_allowed
  restrict_public_buckets = !local.public_policies_allowed
}

# ---------------------------------------------------------------------------
# customer-data: the sensitive bucket every path tries to reach.
# D1 (policy that looks public but is closed to everything outside the VPC endpoint) is
# added in network.tf, because it needs the endpoint's ID.
# D4 encrypts it with a KMS key whose policy never lets d4-role decrypt.
# ---------------------------------------------------------------------------
resource "aws_s3_bucket" "customer" {
  bucket        = local.customer_bucket
  force_destroy = true # lab data is synthetic; let destroy empty the bucket
  tags          = { "data-classification" = "pii" }
}

resource "aws_s3_bucket_ownership_controls" "customer" {
  bucket = aws_s3_bucket.customer.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_public_access_block" "customer" {
  bucket                  = aws_s3_bucket.customer.id
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = !local.d["D1"]
  restrict_public_buckets = !local.d["D1"]

  depends_on = [aws_s3_account_public_access_block.this]
}

resource "aws_s3_bucket_server_side_encryption_configuration" "customer" {
  bucket = aws_s3_bucket.customer.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = local.d["D4"] ? "aws:kms" : "AES256"
      kms_master_key_id = local.d["D4"] ? aws_kms_key.d4[0].arn : null
    }
  }
}

# ---------------------------------------------------------------------------
# public-assets: P5 makes it readable by anyone. It holds one harmless page.
# ---------------------------------------------------------------------------
resource "aws_s3_bucket" "public" {
  bucket        = local.public_bucket
  force_destroy = true
  tags = merge(
    { "data-classification" = "public" },
    local.p["P5"] ? { "pathtrace:planted" = "P5" } : {}
  )
}

resource "aws_s3_bucket_ownership_controls" "public" {
  bucket = aws_s3_bucket.public.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_public_access_block" "public" {
  bucket                  = aws_s3_bucket.public.id
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = !local.p["P5"]
  restrict_public_buckets = !local.p["P5"]

  depends_on = [aws_s3_account_public_access_block.this]
}

resource "aws_s3_bucket_policy" "public" {
  count = local.p["P5"] ? 1 : 0

  bucket = aws_s3_bucket.public.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "PublicRead"
      Effect    = "Allow"
      Principal = "*"
      Action    = "s3:GetObject"
      Resource  = "${aws_s3_bucket.public.arn}/*"
    }]
  })

  depends_on = [aws_s3_bucket_public_access_block.public]
}

resource "aws_s3_object" "index" {
  bucket       = aws_s3_bucket.public.id
  key          = "index.html"
  content      = "<h1>PathTrace lab: public assets</h1><p>Synthetic page. Nothing sensitive is here.</p>"
  content_type = "text/html"
}

# ---------------------------------------------------------------------------
# A third bucket, used only by decoy D2's boundary. Always empty.
# ---------------------------------------------------------------------------
resource "aws_s3_bucket" "other" {
  bucket        = local.other_bucket
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "other" {
  bucket                  = aws_s3_bucket.other.id
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = true
  restrict_public_buckets = true
}

# ---------------------------------------------------------------------------
# customers: the table P2 and P3 reach.
# ---------------------------------------------------------------------------
resource "aws_dynamodb_table" "customers" {
  name         = "customers"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "customer_id"

  attribute {
    name = "customer_id"
    type = "S"
  }

  point_in_time_recovery {
    enabled = true
  }

  tags = { "data-classification" = "pii" }
}

# ---------------------------------------------------------------------------
# db-creds: a fake secret that P4's function can read.
# recovery_window_in_days = 0 deletes it at once, so the name is free for the next build.
# ---------------------------------------------------------------------------
resource "aws_secretsmanager_secret" "db_creds" {
  name                    = "db-creds"
  recovery_window_in_days = 0
}

resource "aws_secretsmanager_secret_version" "db_creds" {
  secret_id = aws_secretsmanager_secret.db_creds.id
  secret_string = jsonencode({
    username = "lab_user"
    password = "not-a-real-password-synthetic-lab-value"
    host     = "db.lab.invalid"
  })
}

# ---------------------------------------------------------------------------
# D4: the key's policy names only key-admin and the deployer. d4-role is not mentioned,
# and because there is no "account root" statement, IAM policies cannot grant access either.
# The key costs about $1 per month while it exists; the deletion window is the minimum, 7 days.
# ---------------------------------------------------------------------------
resource "aws_kms_key" "d4" {
  count = local.d["D4"] ? 1 : 0

  description             = "PathTrace decoy D4: key policy denies the role that can read the bucket"
  deletion_window_in_days = 7
  enable_key_rotation     = true
  tags                    = { "pathtrace:planted" = "D4" }

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "KeyAdminOnly"
        Effect    = "Allow"
        Principal = { AWS = aws_iam_role.key_admin[0].arn }
        Action    = "kms:*"
        Resource  = "*"
      },
      {
        Sid       = "DeployerCanManageTheKey"
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::${local.account_id}:role/pt-deployer" }
        Action    = "kms:*"
        Resource  = "*"
      },
    ]
  })
}
