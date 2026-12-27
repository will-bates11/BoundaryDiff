terraform {
  required_providers {
    aws = {
      source = "hashicorp/aws"
    }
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

variable "external_role_arn" {
  type    = string
  default = "arn:aws:iam::123456789012:role/service/external"
}

module "iam" {
  source = "./iam"
}

resource "aws_iam_role" "app" {
  name = "app"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { Service = "lambda.amazonaws.com" }
    }]
  })
  permissions_boundary = "arn:aws:iam::123456789012:policy/boundary"
}

resource "aws_iam_role" "own" {
  name_prefix         = "own-"
  assume_role_policy  = jsonencode({ Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { AWS = "*" } }] })
  managed_policy_arns = ["arn:aws:iam::aws:policy/AmazonS3FullAccess", aws_iam_policy.data.arn]
  inline_policy {
    name   = "everything"
    policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }] })
  }
}

resource "aws_iam_role" "each" {
  count              = 2
  name               = "each-${count.index}"
  assume_role_policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "ec2.amazonaws.com" } }] })
}

resource "aws_iam_policy" "data" {
  name = "data"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["s3:*"]
      Resource = "*"
    }]
  })
}

resource "aws_iam_role_policy" "inline" {
  name = "pass"
  role = aws_iam_role.app.name
  policy = jsonencode({
    Statement = [{ Effect = "Allow", Action = "iam:PassRole", Resource = "*" }]
  })
}

resource "aws_iam_role_policy" "by_id" {
  role   = aws_iam_role.app.id
  policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "logs:*", Resource = "arn:aws:logs:*:*:log-group:$${aws:username}" }] })
}

resource "aws_iam_role_policy_attachment" "admin" {
  role       = module.iam.role_name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}

resource "aws_iam_role_policy_attachment" "own_policy" {
  role       = aws_iam_role.app.name
  policy_arn = aws_iam_policy.data.arn
}

resource "aws_iam_instance_profile" "host" {
  name = "host"
  role = aws_iam_role.app.name
}

resource "aws_instance" "host" {
  ami                  = "ami-12345678"
  instance_type        = "t3.micro"
  iam_instance_profile = aws_iam_instance_profile.host.name
}

resource "aws_instance" "bare" {
  ami           = "ami-12345678"
  instance_type = "t3.micro"
}

resource "aws_lambda_function" "module_role" {
  function_name = "module-role"
  role          = module.iam.role_arn
  filename      = "fn.zip"
  handler       = "index.handler"
  runtime       = "python3.12"
}

resource "aws_lambda_function" "external" {
  function_name = "external"
  role          = var.external_role_arn
  filename      = "fn.zip"
  handler       = "index.handler"
  runtime       = "python3.12"
}

resource "aws_ecs_task_definition" "task" {
  family                = "task"
  container_definitions = jsonencode([{ name = "app", image = "nginx", memory = 128 }])
  task_role_arn         = "arn:aws:iam::123456789012:role/app"
  execution_role_arn    = aws_iam_role.app.arn
}
