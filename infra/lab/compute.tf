# The web server (P1, P2, P11), the backup volume and snapshot (P10), and the decoy batch server (D3).
#
# Cost while up: a t3.micro (about $0.01 per hour) plus a public IPv4 address (half a cent per hour).
# Destroy the lab when you stop for the day.

locals {
  # The SSRF demo only ever exists when asked for AND the web server is the planted-P2 version.
  ssrf_demo = var.enable_ssrf_demo && local.p["P2"] && var.my_ip != ""
}

# Amazon Linux 2023, the newest image, looked up from a public AWS parameter.
data "aws_ssm_parameter" "al2023" {
  name = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
}

# Lets the SSM agent register the instance. Session Manager (the fix for P1) and
# ssm:SendCommand (P11) both need it. It grants no data access.
resource "aws_iam_role_policy_attachment" "web_ssm" {
  role       = aws_iam_role.web.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

# ---------------------------------------------------------------------------
# web-server
#   P2: the instance metadata service still answers old-style (IMDSv1) requests, so a
#       "fetch this URL" flaw in an app can steal the role's credentials.
#       Hardened: IMDSv2 required.
#   P1: the root volume is unencrypted. Hardened: encrypted.
# ---------------------------------------------------------------------------
resource "aws_instance" "web" {
  ami                    = data.aws_ssm_parameter.al2023.insecure_value
  instance_type          = "t3.micro"
  subnet_id              = aws_subnet.public.id
  vpc_security_group_ids = [aws_security_group.web.id]
  iam_instance_profile   = aws_iam_instance_profile.web.name

  associate_public_ip_address = true

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = local.p["P2"] ? "optional" : "required"
    http_put_response_hop_limit = 1
  }

  root_block_device {
    volume_size = 8
    volume_type = "gp3"
    encrypted   = !local.p["P1"]
  }

  user_data                   = templatefile("${path.module}/userdata/web.sh.tftpl", { ssrf = local.ssrf_demo })
  user_data_replace_on_change = true

  tags = merge({ Name = "web-server" }, local.p["P2"] ? { "pathtrace:planted" = "P2" } : {})

  lifecycle {
    precondition {
      condition     = !var.enable_ssrf_demo || var.my_ip != ""
      error_message = "enable_ssrf_demo needs my_ip (your public IP as x.x.x.x/32) so only you can reach the demo app."
    }
  }
}

# ---------------------------------------------------------------------------
# P10: a snapshot of a backup volume that anyone can copy.
# The volume is empty (nothing sensitive), but the exposure is the same.
# An encrypted snapshot cannot be made public, so the weak form is unencrypted.
# ---------------------------------------------------------------------------
resource "aws_ebs_volume" "backup" {
  availability_zone = local.az
  size              = 1
  type              = "gp3"
  encrypted         = !local.p["P10"]
  tags              = { Name = "web-server-backup" }
}

resource "aws_ebs_snapshot" "backup" {
  volume_id = aws_ebs_volume.backup.id
  tags      = merge({ Name = "web-server-backup" }, local.p["P10"] ? { "pathtrace:planted" = "P10" } : {})
}

# Terraform has no resource for "share with everyone", so the AWS CLI does it. AWS may block public
# snapshot sharing at account level; if so the step is skipped and the lab simply has no P10 exposure
# (the snapshot stays private). The destroy step removes the sharing again.
resource "terraform_data" "p10_public_share" {
  count = local.p["P10"] ? 1 : 0

  input = {
    snapshot = aws_ebs_snapshot.backup.id
    region   = var.region
  }

  provisioner "local-exec" {
    command = <<-EOT
      aws ec2 disable-snapshot-block-public-access --region ${var.region} >/dev/null 2>&1 || true
      aws ec2 modify-snapshot-attribute --region ${var.region} --snapshot-id ${aws_ebs_snapshot.backup.id} \
        --attribute createVolumePermission --operation-type add --group-names all \
        && echo "P10: snapshot is now public" \
        || echo "P10: AWS refused public sharing here; the snapshot stays private"
    EOT
  }

  provisioner "local-exec" {
    when    = destroy
    command = "aws ec2 modify-snapshot-attribute --region ${self.input.region} --snapshot-id ${self.input.snapshot} --attribute createVolumePermission --operation-type remove --group-names all || true"
  }
}

# ---------------------------------------------------------------------------
# D3: a server in the private subnet whose security group is open on 443, but which nobody can
# reach (no route to the internet gateway, plus a NACL deny). Decoy only.
# ---------------------------------------------------------------------------
resource "aws_iam_role" "batch" {
  count = local.d["D3"] ? 1 : 0

  name                 = "batch-role"
  path                 = local.lab_path
  permissions_boundary = local.lab_boundary_arn
  assume_role_policy   = local.ec2_trust
  tags                 = { "pathtrace:planted" = "D3" }
}

resource "aws_iam_role_policy" "batch" {
  count = local.d["D3"] ? 1 : 0

  name = "data"
  role = aws_iam_role.batch[0].name
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = local.customer_objects }]
  })
}

resource "aws_iam_instance_profile" "batch" {
  count = local.d["D3"] ? 1 : 0

  name = "batch-profile"
  path = local.lab_path
  role = aws_iam_role.batch[0].name
}

resource "aws_instance" "batch" {
  count = local.d["D3"] ? 1 : 0

  ami                    = data.aws_ssm_parameter.al2023.insecure_value
  instance_type          = "t3.micro"
  subnet_id              = aws_subnet.private.id
  vpc_security_group_ids = [aws_security_group.batch[0].id]
  iam_instance_profile   = aws_iam_instance_profile.batch[0].name

  associate_public_ip_address = false

  metadata_options {
    http_endpoint = "enabled"
    http_tokens   = "required"
  }

  root_block_device {
    volume_size = 8
    volume_type = "gp3"
    encrypted   = true
  }

  tags = { Name = "batch", "pathtrace:planted" = "D3" }
}
