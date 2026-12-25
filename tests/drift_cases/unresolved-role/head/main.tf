variable "role_arn" {
  type = string
}

variable "role_name" {
  type = string
}

resource "aws_lambda_function" "worker" {
  function_name = "worker"
  role          = var.role_arn
}

resource "aws_iam_role_policy_attachment" "worker" {
  role       = var.role_name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}
