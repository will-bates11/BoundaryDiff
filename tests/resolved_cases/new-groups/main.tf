# Security groups of a stack that does not exist yet. The plan beside this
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

# Writes ingress alone.
resource "aws_security_group" "web" {
  name = "web"
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# Writes no rule.
resource "aws_security_group" "bare" {
  name = "bare"
}

# Its number of egress blocks is unknown until apply.
resource "aws_security_group" "generated" {
  name = "generated"
  dynamic "egress" {
    for_each = aws_security_group.bare.egress
    content {
      from_port   = 443
      to_port     = 443
      protocol    = "tcp"
      cidr_blocks = ["0.0.0.0/0"]
    }
  }
}
