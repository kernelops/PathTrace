# The lab network: one VPC with a public subnet (internet reachable) and a private subnet (not).
# No NAT gateway (about $0.045 per hour) and no interface endpoints (billed hourly). The S3
# gateway endpoint is free.
#
# Cost while up: only the public IPv4 address of the web server, about half a cent per hour.

data "aws_availability_zones" "available" {
  state = "available"
}

locals {
  az = data.aws_availability_zones.available.names[0]
}

resource "aws_vpc" "lab" {
  cidr_block           = "10.0.0.0/16"
  enable_dns_support   = true
  enable_dns_hostnames = true
  tags                 = { Name = "pt-lab" }
}

# The VPC's "default" security group allows traffic between its members out of the box.
# An empty definition removes those rules, so nothing can use it by accident (CIS check C09).
resource "aws_default_security_group" "lab" {
  vpc_id = aws_vpc.lab.id
  tags   = { Name = "pt-default-locked" }
}

resource "aws_internet_gateway" "lab" {
  vpc_id = aws_vpc.lab.id
  tags   = { Name = "pt-lab" }
}

resource "aws_subnet" "public" {
  vpc_id                  = aws_vpc.lab.id
  cidr_block              = "10.0.1.0/24"
  availability_zone       = local.az
  map_public_ip_on_launch = true
  tags                    = { Name = "pt-public" }
}

resource "aws_subnet" "private" {
  vpc_id                  = aws_vpc.lab.id
  cidr_block              = "10.0.2.0/24"
  availability_zone       = local.az
  map_public_ip_on_launch = false
  tags                    = { Name = "pt-private" }
}

# Public route table: a route to the internet gateway is what makes a subnet "public".
resource "aws_route_table" "public" {
  vpc_id = aws_vpc.lab.id
  tags   = { Name = "pt-public" }
}

resource "aws_route" "public_internet" {
  route_table_id         = aws_route_table.public.id
  destination_cidr_block = "0.0.0.0/0"
  gateway_id             = aws_internet_gateway.lab.id
}

resource "aws_route_table_association" "public" {
  subnet_id      = aws_subnet.public.id
  route_table_id = aws_route_table.public.id
}

# Private route table: no route out. Only traffic inside the VPC works.
resource "aws_route_table" "private" {
  vpc_id = aws_vpc.lab.id
  tags   = { Name = "pt-private" }
}

resource "aws_route_table_association" "private" {
  subnet_id      = aws_subnet.private.id
  route_table_id = aws_route_table.private.id
}

# Free gateway endpoint: lets the VPC reach S3 without the internet. D1's bucket policy
# names this endpoint.
resource "aws_vpc_endpoint" "s3" {
  vpc_id            = aws_vpc.lab.id
  service_name      = "com.amazonaws.${var.region}.s3"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = [aws_route_table.public.id, aws_route_table.private.id]
  tags              = { Name = "pt-s3" }
}

# ---------------------------------------------------------------------------
# Security group pt-web.
#   port 80 from the world: a static page, open in every lab
#   P1: port 22 (SSH) from the world. No key pair exists, so nobody can actually log in.
#       Hardened: no SSH at all (administration goes through Session Manager).
# Rules are separate resources, which is the form AWS recommends.
# ---------------------------------------------------------------------------
resource "aws_security_group" "web" {
  name        = "pt-web"
  description = "PathTrace lab web server"
  vpc_id      = aws_vpc.lab.id
  tags        = local.p["P1"] ? { "pathtrace:planted" = "P1" } : {}
}

resource "aws_vpc_security_group_ingress_rule" "web_http" {
  security_group_id = aws_security_group.web.id
  description       = "static web page, open in every lab"
  ip_protocol       = "tcp"
  from_port         = 80
  to_port           = 80
  cidr_ipv4         = "0.0.0.0/0"
}

resource "aws_vpc_security_group_ingress_rule" "web_ssh_world" {
  count = local.p["P1"] ? 1 : 0

  security_group_id = aws_security_group.web.id
  description       = "PLANTED P1: SSH open to the world"
  ip_protocol       = "tcp"
  from_port         = 22
  to_port           = 22
  cidr_ipv4         = "0.0.0.0/0"
}

# Demo only: the SSRF test app on 8080, reachable from your own IP and nobody else.
resource "aws_vpc_security_group_ingress_rule" "web_ssrf_demo" {
  count = local.ssrf_demo ? 1 : 0

  security_group_id = aws_security_group.web.id
  description       = "demo only: SSRF app, your IP only"
  ip_protocol       = "tcp"
  from_port         = 8080
  to_port           = 8080
  cidr_ipv4         = var.my_ip
}

resource "aws_vpc_security_group_egress_rule" "web_all_out" {
  security_group_id = aws_security_group.web.id
  description       = "outbound: package downloads and AWS APIs"
  ip_protocol       = "-1"
  cidr_ipv4         = "0.0.0.0/0"
}

# ---------------------------------------------------------------------------
# D1: a bucket policy that LOOKS public (Principal "*") but denies everything that does not
# come through the VPC endpoint. A scanner that only reads the Principal line cries wolf.
# ---------------------------------------------------------------------------
resource "aws_s3_bucket_policy" "customer_d1" {
  count = local.d["D1"] ? 1 : 0

  bucket = aws_s3_bucket.customer.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "LooksPublic"
        Effect    = "Allow"
        Principal = "*"
        Action    = "s3:GetObject"
        Resource  = "${aws_s3_bucket.customer.arn}/*"
      },
      {
        Sid       = "ButOnlyFromInsideTheVpc"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:GetObject"
        Resource  = "${aws_s3_bucket.customer.arn}/*"
        Condition = { StringNotEquals = { "aws:SourceVpce" = aws_vpc_endpoint.s3.id } }
      },
    ]
  })

  depends_on = [aws_s3_bucket_public_access_block.customer]
}

# ---------------------------------------------------------------------------
# D3 (decoy): port 443 open to the world, but the instance sits in the private subnet
# (no route to the internet gateway) and a network ACL denies 443 as well. Unreachable.
# ---------------------------------------------------------------------------
resource "aws_network_acl" "private" {
  count = local.d["D3"] ? 1 : 0

  vpc_id     = aws_vpc.lab.id
  subnet_ids = [aws_subnet.private.id]
  tags       = { Name = "pt-private", "pathtrace:planted" = "D3" }

  ingress {
    rule_no    = 90
    protocol   = "tcp"
    action     = "deny"
    cidr_block = "0.0.0.0/0"
    from_port  = 443
    to_port    = 443
  }
  ingress {
    rule_no    = 100
    protocol   = "-1"
    action     = "allow"
    cidr_block = "10.0.0.0/16"
    from_port  = 0
    to_port    = 0
  }
  egress {
    rule_no    = 100
    protocol   = "-1"
    action     = "allow"
    cidr_block = "0.0.0.0/0"
    from_port  = 0
    to_port    = 0
  }
}

resource "aws_security_group" "batch" {
  count = local.d["D3"] ? 1 : 0

  name        = "pt-batch"
  description = "PathTrace decoy D3: open on paper, unreachable in practice"
  vpc_id      = aws_vpc.lab.id
  tags        = { "pathtrace:planted" = "D3" }
}

resource "aws_vpc_security_group_ingress_rule" "batch_https" {
  count = local.d["D3"] ? 1 : 0

  security_group_id = aws_security_group.batch[0].id
  description       = "DECOY D3: 443 from the world, but no route and a NACL deny"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
  cidr_ipv4         = "0.0.0.0/0"
}
