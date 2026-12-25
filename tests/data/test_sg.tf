resource "aws_security_group" "sg_a" {
  name = "service-a-sg"
}

resource "aws_security_group" "sg_b" {
  name = "service-b-sg"
}

resource "aws_security_group_rule" "allow_a_to_b" {
  type                     = "ingress"
  from_port                = 80
  to_port                  = 80
  protocol                 = "tcp"
  source_security_group_id = aws_security_group.sg_a.id
  security_group_id        = aws_security_group.sg_b.id
}
