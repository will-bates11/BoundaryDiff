# Policies of a stack that does not exist yet. The plan beside this
# directory was made from it, without an account.
terraform {
  required_providers {
    aws = {
      source = "hashicorp/aws"
    }
  }
}

provider "aws" {
  region                      = "us-east-1"
  access_key                  = "test"
  secret_key                  = "test"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
  skip_region_validation      = true
}

variable "stage" {
  default = "dev"
}

variable "write" {
  default   = "s3:PutObject"
  sensitive = true
}

locals {
  read = ["s3:GetObject", "s3:ListBucket"]
  data = "${var.stage}/data"
  trust = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { Service = "ec2.amazonaws.com" }
    }]
  })
}

data "aws_partition" "current" {}

resource "aws_s3_bucket" "ledger" {
  bucket_prefix = "ledger-"
}

resource "aws_iam_role" "app" {
  name               = "app"
  assume_role_policy = local.trust

  inline_policy {
    name = "block"
    policy = jsonencode({
      Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "${aws_s3_bucket.ledger.arn}/*" }]
    })
  }
}

resource "aws_iam_policy" "read" {
  name = "read"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = local.read
      Resource = [aws_s3_bucket.ledger.arn, "${aws_s3_bucket.ledger.arn}/${local.data}/*"]
    }]
  })
}

data "aws_iam_policy_document" "write" {
  statement {
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.ledger.arn}/${var.stage}/*"]
  }
  statement {
    actions   = ["s3:GetObject"]
    resources = ["arn:${data.aws_partition.current.partition}:s3:::shared/*"]
  }
}

resource "aws_iam_policy" "write" {
  name   = "write"
  policy = data.aws_iam_policy_document.write.json
}

resource "aws_iam_policy" "text" {
  name   = "text"
  policy = <<-EOT
    {"Statement": [{"Effect": "Allow", "Action": "s3:DeleteObject", "Resource": "${aws_s3_bucket.ledger.arn}/*"}]}
  EOT
}

# An expression that is not read.
resource "aws_iam_policy" "chosen" {
  name = "chosen"
  policy = jsonencode({
    Statement = [{ Effect = "Allow", Action = var.stage == "dev" ? "s3:*" : "s3:GetObject", Resource = aws_s3_bucket.ledger.arn }]
  })
}

# Both hold a sensitive value. The plan marks the first one alone.
resource "aws_iam_role_policy" "secret" {
  name = "secret"
  role = aws_iam_role.app.id
  policy = jsonencode({
    Statement = [{ Effect = "Allow", Action = var.write, Resource = aws_s3_bucket.ledger.arn }]
  })
}

data "aws_iam_policy_document" "secret" {
  statement {
    actions   = [var.write]
    resources = [aws_s3_bucket.ledger.arn]
  }
}

resource "aws_iam_policy" "secret" {
  name   = "secret"
  policy = data.aws_iam_policy_document.secret.json
}

resource "aws_iam_policy" "each" {
  for_each = toset(["a", "b"])
  name     = each.key
  policy = jsonencode({
    Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "${aws_s3_bucket.ledger.arn}/${each.key}/*" }]
  })
}

module "grant" {
  source   = "./modules/grant"
  for_each = toset(["x"])
  bucket   = aws_s3_bucket.ledger.arn
  action   = "s3:DeleteObject"
}

resource "aws_s3_bucket_policy" "ledger" {
  bucket = aws_s3_bucket.ledger.id
  policy = jsonencode({
    Statement = [{ Effect = "Allow", Principal = { AWS = aws_iam_role.app.arn }, Action = "s3:GetObject", Resource = "${aws_s3_bucket.ledger.arn}/*" }]
  })
}

resource "aws_opensearchserverless_collection" "logs" {
  name = "logs"
}

resource "aws_opensearchserverless_vpc_endpoint" "app" {
  name               = "app"
  vpc_id             = "vpc-0123456789abcdef0"
  subnet_ids         = ["subnet-0123456789abcdef0"]
  security_group_ids = [aws_security_group.search.id]
}

resource "aws_security_group" "search" {
  name = "search"
}

resource "aws_opensearchserverless_security_policy" "logs" {
  name = "logs"
  type = "network"
  policy = jsonencode([{
    Rules           = [{ ResourceType = "collection", Resource = ["collection/${aws_opensearchserverless_collection.logs.name}"] }]
    AllowFromPublic = false
    SourceVPCEs     = [aws_opensearchserverless_vpc_endpoint.app.id]
  }])
}

resource "aws_opensearchserverless_access_policy" "logs" {
  name = "logs"
  type = "data"
  policy = jsonencode([{
    Rules     = [{ ResourceType = "index", Resource = ["index/logs/*"], Permission = ["aoss:ReadDocument"] }]
    Principal = [aws_iam_role.app.arn]
  }])
}
