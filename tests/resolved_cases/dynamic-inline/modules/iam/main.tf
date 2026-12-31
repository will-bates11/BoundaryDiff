variable "trust" {
  type = string
}

variable "arns" {
  type = list(string)
}

resource "aws_iam_role" "bare" {
  name               = "module-bare"
  assume_role_policy = var.trust
}

resource "aws_iam_role" "generated" {
  name               = "module-generated"
  assume_role_policy = var.trust

  dynamic "inline_policy" {
    for_each = toset(var.arns)
    content {
      name = "bucket"
      policy = jsonencode({
        Version   = "2012-10-17"
        Statement = [{ Effect = "Allow", Action = "*", Resource = inline_policy.value }]
      })
    }
  }
}
