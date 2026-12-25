resource "aws_security_group" "app" {
  name = "app"
}

resource "aws_security_group" "ledger" {
  name = "ledger"
}

resource "aws_db_instance" "ledger" {
  identifier             = "ledger"
  engine                 = "postgres"
  instance_class         = "db.t3.micro"
  vpc_security_group_ids = [aws_security_group.ledger.id]
}
