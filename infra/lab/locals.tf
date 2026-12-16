locals {
  account_id = data.aws_caller_identity.current.account_id

  # Every lab user, role and policy lives under this IAM path. The containment boundary
  # (made in infra/bootstrap) only lets lab principals touch IAM objects under it.
  lab_path         = "/pathtrace/"
  lab_boundary_arn = "arn:aws:iam::${local.account_id}:policy/pathtrace/pt-lab-containment"

  # Decoy principals that carry their OWN boundary live under a different path, because the
  # deployer may only create /pathtrace/ principals with the containment boundary.
  decoy_path = "/pathtrace-decoy/"

  # The one account that partner-role trusts when P12 is off (together with an ExternalId).
  # IAM refuses a trust policy that names an account which does not exist, so an invented number
  # fails with "Invalid principal". We pin it to our own account instead: still a single named
  # account plus ExternalId, which is the hardened form P12 is meant to show.
  other_account = data.aws_caller_identity.current.account_id

  all_paths  = [for i in range(1, 13) : "P${i}"]
  all_decoys = [for i in range(1, 7) : "D${i}"]

  # local.p["P6"] is true when path P6 is switched on. local.d["D2"] likewise for decoys.
  p = { for n in local.all_paths : n => contains(var.planted, n) }
  d = { for n in local.all_decoys : n => contains(var.decoys, n) }

  # Tags that mark a planted item. They are the answer key stored in the account.
  # PathTrace's engine must never read them (a test in the repo enforces that).
  planted_tag = { for n in concat(local.all_paths, local.all_decoys) : n => { "pathtrace:planted" = n } }

  # Names that other files agree on.
  customer_bucket = "pt-customer-data-${local.account_id}"
  public_bucket   = "pt-public-assets-${local.account_id}"
  other_bucket    = "pt-other-bucket-${local.account_id}"

  lambda_trust = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })

  ec2_trust = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}
