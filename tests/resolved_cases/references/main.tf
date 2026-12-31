terraform {
  required_providers {
    aws = { source = "hashicorp/aws" }
  }
}

# The plan beside this directory was made without an account: the provider
# skips every call, and its credentials come from the environment.
provider "aws" {
  region                      = "us-east-1"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
  skip_region_validation      = true
}

variable "flag" { default = true }

locals {
  trust     = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "lambda.amazonaws.com" } }] })
  local_arn = aws_iam_role.app.arn
}

resource "aws_iam_role" "app" {
  name               = "app"
  assume_role_policy = local.trust
}

resource "aws_iam_role" "auto" { assume_role_policy = local.trust }

resource "aws_iam_role" "counted" {
  count              = 2
  assume_role_policy = local.trust
}

resource "aws_iam_role" "each" {
  for_each           = toset(["a", "b"])
  assume_role_policy = local.trust
}

resource "aws_iam_role" "single" {
  count              = 1
  assume_role_policy = local.trust
}

resource "aws_lambda_function" "direct" {
  function_name = "direct"
  role          = aws_iam_role.app.arn
  image_uri     = "x"
  package_type  = "Image"
}

resource "aws_lambda_function" "changed" {
  function_name = "changed"
  role          = replace(aws_iam_role.app.arn, "a", "b")
  image_uri     = "x"
  package_type  = "Image"
}

resource "aws_lambda_function" "interp" {
  function_name = "interp"
  role          = "${aws_iam_role.app.arn}-x"
  image_uri     = "x"
  package_type  = "Image"
}

resource "aws_lambda_function" "local" {
  function_name = "local"
  role          = local.local_arn
  image_uri     = "x"
  package_type  = "Image"
}

resource "aws_lambda_function" "choice" {
  function_name = "choice"
  role          = var.flag ? aws_iam_role.app.arn : aws_iam_role.auto.arn
  image_uri     = "x"
  package_type  = "Image"
}

resource "aws_lambda_function" "zero" {
  function_name = "zero"
  role          = aws_iam_role.counted[0].arn
  image_uri     = "x"
  package_type  = "Image"
}

resource "aws_lambda_function" "splat" {
  function_name = "splat"
  role          = one(aws_iam_role.single[*].arn)
  image_uri     = "x"
  package_type  = "Image"
}

resource "aws_lambda_function" "keyed" {
  function_name = "keyed"
  role          = aws_iam_role.each["a"].arn
  image_uri     = "x"
  package_type  = "Image"
}

resource "aws_lambda_function" "each" {
  for_each      = toset(["a", "b"])
  function_name = "each-${each.key}"
  role          = aws_iam_role.each[each.key].arn
  image_uri     = "x"
  package_type  = "Image"
}

resource "aws_lambda_function" "indexed" {
  count         = 2
  function_name = "indexed-${count.index}"
  role          = aws_iam_role.counted[count.index].arn
  image_uri     = "x"
  package_type  = "Image"
}

resource "aws_lambda_function" "output" {
  function_name = "output"
  role          = module.child.role_arn
  image_uri     = "x"
  package_type  = "Image"
}

resource "aws_lambda_function" "whole" {
  function_name = "whole"
  role          = module.child.role.arn
  image_uri     = "x"
  package_type  = "Image"
}

module "child" {
  source   = "./child"
  role_arn = aws_iam_role.app.arn
  group    = aws_security_group.web.id
  trust    = local.trust
}

resource "aws_iam_role_policy_attachment" "a" {
  role       = aws_iam_role.auto.name
  policy_arn = aws_iam_policy.p.arn
}

resource "aws_iam_policy" "p" {
  policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::b/*" }] })
}

resource "aws_iam_role_policy" "inline" {
  role   = aws_iam_role.auto.id
  policy = aws_iam_policy.p.policy
}

resource "aws_iam_instance_profile" "p" { role = aws_iam_role.auto.name }

resource "aws_security_group" "web" {
  name = "web"
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_security_group" "db" {
  name = "db"
  ingress {
    from_port       = 5432
    to_port         = 5432
    protocol        = "tcp"
    security_groups = [aws_security_group.web.id]
  }
  ingress {
    from_port       = 5433
    to_port         = 5433
    protocol        = "tcp"
    security_groups = ["sg-0123", aws_security_group.web.id]
  }
}

resource "aws_security_group_rule" "r" {
  type                     = "ingress"
  from_port                = 1
  to_port                  = 1
  protocol                 = "tcp"
  security_group_id        = aws_security_group.db.id
  source_security_group_id = aws_security_group.web.id
}

resource "aws_vpc_security_group_ingress_rule" "r" {
  security_group_id            = aws_security_group.db.id
  referenced_security_group_id = aws_security_group.web.id
  from_port                    = 2
  to_port                      = 2
  ip_protocol                  = "tcp"
}

resource "aws_redshift_cluster" "one" {
  cluster_identifier     = "one"
  node_type              = "ra3.large"
  master_username        = "u"
  master_password        = "Passw0rd1"
  vpc_security_group_ids = [aws_security_group.db.id]
}

resource "aws_rds_cluster" "mixed" {
  engine                 = "mysql"
  master_username        = "u"
  master_password        = "Passw0rd1"
  vpc_security_group_ids = ["sg-0123", aws_security_group.db.id]
}

resource "aws_rds_cluster" "two" {
  engine                 = "mysql"
  master_username        = "u"
  master_password        = "Passw0rd1"
  vpc_security_group_ids = [aws_security_group.db.id, aws_security_group.web.id]
}

resource "aws_msk_cluster" "nested" {
  cluster_name           = "nested"
  kafka_version          = "3.6.0"
  number_of_broker_nodes = 2
  broker_node_group_info {
    instance_type   = "kafka.m5.large"
    client_subnets  = ["subnet-1", "subnet-2"]
    security_groups = [aws_security_group.db.id]
  }
}

resource "aws_security_group" "generated" {
  name = "generated"
  ingress {
    from_port       = 4
    to_port         = 4
    protocol        = "tcp"
    security_groups = [aws_security_group.web.id]
  }
  dynamic "ingress" {
    for_each = toset(["db"])
    content {
      from_port       = 5
      to_port         = 5
      protocol        = "tcp"
      security_groups = [aws_security_group.db.id]
    }
  }
}
