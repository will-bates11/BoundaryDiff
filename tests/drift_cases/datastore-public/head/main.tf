resource "aws_security_group" "db" {
  name = "db"
}

resource "aws_db_instance" "db" {
  identifier             = "db"
  publicly_accessible    = true
  vpc_security_group_ids = [aws_security_group.db.id]
}
