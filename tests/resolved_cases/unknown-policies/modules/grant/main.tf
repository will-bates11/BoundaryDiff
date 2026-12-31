variable "bucket" {}

variable "action" {}

variable "path" {
  default = "tmp"
}

resource "aws_s3_bucket" "own" {
  bucket_prefix = "own-"
}

resource "aws_iam_policy" "this" {
  name = "module"
  policy = jsonencode({
    Statement = [
      { Effect = "Allow", Action = var.action, Resource = "${var.bucket}/${var.path}/*" },
      { Effect = "Allow", Action = "s3:PutObject", Resource = "${aws_s3_bucket.own.arn}/*" },
    ]
  })
}
