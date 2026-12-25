resource "aws_elb" "legacy" {
  name     = "legacy"
  internal = true
}
