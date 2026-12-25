resource "aws_security_group_rule" "frontend" {
  type              = "ingress"
  protocol          = "tcp"
  from_port         = 443
  to_port           = 443
  security_group_id = var.frontend_security_group_id
  cidr_blocks       = ["0.0.0.0/0"]
}
