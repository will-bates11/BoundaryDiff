# Roles of a stack that does not exist yet. The plan beside this directory was
# made from it, without an account.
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

locals {
  trust = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { Service = "ec2.amazonaws.com" }
    }]
  })
}

resource "aws_s3_bucket" "b" {
  bucket_prefix = "b-"
}

# Writes no inline policy.
resource "aws_iam_role" "bare" {
  name               = "bare"
  assume_role_policy = local.trust
}

# Writes one for each element of a set that is unknown until apply.
resource "aws_iam_role" "generated" {
  name               = "generated"
  assume_role_policy = local.trust

  dynamic "inline_policy" {
    for_each = toset(split(",", aws_s3_bucket.b.arn))
    content {
      name = "bucket"
      policy = jsonencode({
        Version   = "2012-10-17"
        Statement = [{ Effect = "Allow", Action = "*", Resource = inline_policy.value }]
      })
    }
  }
}

module "iam" {
  source = "./modules/iam"
  trust  = local.trust
  arns   = split(",", aws_s3_bucket.b.arn)
}
