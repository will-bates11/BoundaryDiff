resource "aws_s3_bucket" "ledger" {
  bucket = "example-ledger"
}

resource "aws_iam_policy" "reports" {
  name = "reports"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["s3:GetObject", "s3:PutObject"]
        Resource = "${aws_s3_bucket.ledger.arn}/*"
      },
    ]
  })
}
