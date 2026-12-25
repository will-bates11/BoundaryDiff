resource "aws_security_group" "example" {
  name_prefix = "example"
  ingress {
    from_port   = 80
    to_port     = 80
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_lb" "example" {
  name               = "example"
  internal           = false
  load_balancer_type = "application"
}