resource "aws_iam_role" "app" {
  name               = "module-app"
  assume_role_policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "ec2.amazonaws.com" } }] })
}

output "role_arn" {
  value = aws_iam_role.app.arn
}

output "role_name" {
  value = aws_iam_role.app.name
}
