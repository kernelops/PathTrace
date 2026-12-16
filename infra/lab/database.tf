# OPTIONAL: a small RDS database, the "target" of path P4 in the plan. Off by default.
#
# Costs about 2 cents per hour plus storage while it exists. Turn it on for a few hours, then turn it
# off again (enable_rds = false and apply). Creating an RDS database is also one of the console
# activities that earns bonus Free Tier credits.
#
# Safety: publicly_accessible only gives the database a public address. Its security group allows the
# VPC only, so nothing on the internet can connect. The password is random and never shown or used.

resource "aws_subnet" "private_b" {
  count = var.enable_rds ? 1 : 0

  vpc_id            = aws_vpc.lab.id
  cidr_block        = "10.0.3.0/24"
  availability_zone = data.aws_availability_zones.available.names[1]
  tags              = { Name = "pt-private-b" }
}

resource "aws_route_table_association" "private_b" {
  count = var.enable_rds ? 1 : 0

  subnet_id      = aws_subnet.private_b[0].id
  route_table_id = aws_route_table.private.id
}

resource "aws_db_subnet_group" "lab" {
  count = var.enable_rds ? 1 : 0

  name       = "pt-lab"
  subnet_ids = [aws_subnet.private.id, aws_subnet.private_b[0].id]
}

resource "aws_security_group" "db" {
  count = var.enable_rds ? 1 : 0

  name        = "pt-db"
  description = "PathTrace lab database: VPC only"
  vpc_id      = aws_vpc.lab.id
}

resource "aws_vpc_security_group_ingress_rule" "db_from_vpc" {
  count = var.enable_rds ? 1 : 0

  security_group_id = aws_security_group.db[0].id
  description       = "PostgreSQL from inside the VPC only"
  ip_protocol       = "tcp"
  from_port         = 5432
  to_port           = 5432
  cidr_ipv4         = aws_vpc.lab.cidr_block
}

resource "random_password" "db" {
  count = var.enable_rds ? 1 : 0

  length  = 28
  special = false
}

resource "aws_db_instance" "lab" {
  count = var.enable_rds ? 1 : 0

  identifier        = "pt-lab-db"
  engine            = "postgres"
  instance_class    = "db.t3.micro"
  allocated_storage = 20
  db_name           = "labdb"
  username          = "labadmin"
  password          = random_password.db[0].result

  db_subnet_group_name   = aws_db_subnet_group.lab[0].name
  vpc_security_group_ids = [aws_security_group.db[0].id]

  # P4's target: weak = public address and no encryption. Hardened = private and encrypted.
  publicly_accessible = local.p["P4"]
  storage_encrypted   = !local.p["P4"]

  backup_retention_period = 0
  skip_final_snapshot     = true
  deletion_protection     = false
  multi_az                = false

  tags = local.p["P4"] ? { "pathtrace:planted" = "P4" } : {}
}
