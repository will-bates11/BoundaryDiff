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

resource "aws_iam_role" "ops" {
  name = "ops"
  assume_role_policy = jsonencode({
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { AWS = "*" }
    }]
  })
  managed_policy_arns = ["arn:aws:iam::aws:policy/AmazonS3FullAccess"]

  inline_policy {
    name = "everything"
    policy = jsonencode({
      Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]
    })
  }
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

resource "aws_iam_role_policy" "pass" {
  name = "pass"
  role = aws_iam_role.app.name
  policy = jsonencode({
    Statement = [{ Effect = "Allow", Action = "iam:PassRole", Resource = "*" }]
  })
}

resource "aws_iam_role_policy_attachment" "admin" {
  role       = aws_iam_role.app.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}

resource "aws_iam_role_policy_attachment" "data" {
  role       = "app"
  policy_arn = "arn:aws:iam::123456789012:policy/data"
}

# A role and a policy that this configuration names and does not declare.
resource "aws_iam_role_policy_attachment" "outside" {
  role       = "legacy"
  policy_arn = "arn:aws:iam::123456789012:policy/shared/readonly"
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

resource "aws_lambda_function" "fn" {
  function_name = "fn"
  role          = "arn:aws:iam::123456789012:role/app"
  filename      = "fn.zip"
  handler       = "index.handler"
  runtime       = "python3.12"
}

resource "aws_lambda_function" "external" {
  function_name = "external"
  role          = "arn:aws:iam::123456789012:role/service/external"
  filename      = "fn.zip"
  handler       = "index.handler"
  runtime       = "python3.12"
}

resource "aws_ecs_task_definition" "task" {
  family                = "task"
  container_definitions = jsonencode([{ name = "app", image = "nginx", memory = 128 }])
  task_role_arn         = "arn:aws:iam::123456789012:role/app"
  execution_role_arn    = "arn:aws:iam::123456789012:role/ops"
}
