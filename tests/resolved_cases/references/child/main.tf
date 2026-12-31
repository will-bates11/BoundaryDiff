variable "role_arn" {}
variable "group" {}
variable "trust" {}
resource "aws_iam_role" "inner" { assume_role_policy = var.trust }
resource "aws_lambda_function" "passed" {
  function_name = "passed"
  role          = var.role_arn
  image_uri     = "x"
  package_type  = "Image"
}

resource "aws_security_group_rule" "in" {
  type                     = "ingress"
  from_port                = 3
  to_port                  = 3
  protocol                 = "tcp"
  security_group_id        = var.group
  source_security_group_id = var.group
}

output "role_arn" { value = aws_iam_role.inner.arn }
output "role" { value = aws_iam_role.inner }
