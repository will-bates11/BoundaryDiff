"""An escaped template start, such as the IAM policy variable $${aws:username}.

Terraform gives the text ${aws:username} for it. A source scan records what the
file says, so that the escaped text is not taken for a reference. The versions
of python-hcl2 that the project allows do not hand it on in one form, and these
tests hold with each of them.
"""

import json

import pytest

from boundarydiff.parsers.terraform import (
    _parse_hcl_object,
    parse_terraform_files,
    read_configuration,
)

HOME = "arn:aws:s3:::homes/$${aws:username}/*"
BUCKET = 'resource "aws_s3_bucket" "b" {\n  bucket = "homes"\n}\n'


def policy(value):
    return (
        f'{BUCKET}resource "aws_iam_policy" "home" {{\n  name = "home"\n'
        f"  policy = {value}\n}}\n"
    )


def encoded(resource):
    return policy(
        'jsonencode({ Statement = [{ Effect = "Allow", Action = "s3:GetObject", '
        f'Resource = "{resource}" }}] }})'
    )


def heredoc(resource, start="<<EOT"):
    statement = {"Effect": "Allow", "Action": "s3:GetObject", "Resource": resource}
    return policy(f"{start}\n{json.dumps({'Statement': [statement]})}\nEOT")


def document(resource):
    return (
        'data "aws_iam_policy_document" "home" {\n  statement {\n'
        f'    actions = ["s3:GetObject"]\n    resources = ["{resource}"]\n  }}\n}}\n'
        + policy("data.aws_iam_policy_document.home.json")
    )


def scan(tmp_path, text, name="main.tf"):
    (tmp_path / name).write_text(text, encoding="utf-8")
    return parse_terraform_files(str(tmp_path))


def resources(graph):
    (node,) = [item for item in graph.nodes if item.id == "boundary:iam_policy:home"]
    (statement,) = node.metadata["policy_statements"]
    found = statement["Resource"]
    return found if isinstance(found, list) else [found]


@pytest.mark.parametrize(
    "written",
    [encoded, heredoc, lambda text: heredoc(text, "<<-EOT"), document],
    ids=["jsonencode", "heredoc", "trimmed heredoc", "data source"],
)
@pytest.mark.parametrize("text", [HOME, "arn:aws:s3:::homes/%%{x}/*"])
def test_policy_records_what_the_file_says(tmp_path, written, text):
    graph = scan(tmp_path, written(text))

    assert resources(graph) == [text]
    assert [(e.from_node, e.to_node) for e in graph.edges] == [
        ("boundary:iam_policy:home", "datastore:aws_s3_bucket:b")
    ]


@pytest.mark.parametrize("written", [encoded, heredoc, document])
@pytest.mark.parametrize("name", ["aws_s3_bucket.b.arn", "data.aws_s3_bucket.d.arn"])
def test_escaped_text_is_no_reference(tmp_path, written, name):
    found = 'data "aws_s3_bucket" "d" {\n  bucket = "homes"\n}\n'
    related = scan(tmp_path, found + written(f"${{{name}}}"))
    graph = scan(tmp_path, found + written(f"$${{{name}}}"))

    assert len(related.edges) == 1
    assert resources(graph) == [f"$${{{name}}}"]
    assert graph.edges == []


def test_escaped_text_of_the_json_syntax(tmp_path):
    body = {
        "resource": {
            "aws_iam_policy": {
                "home": {
                    "name": "home",
                    "policy": json.dumps({"Statement": [{"Resource": HOME}]}),
                }
            }
        }
    }

    assert resources(scan(tmp_path, json.dumps(body), "main.tf.json")) == [HOME]


@pytest.mark.parametrize(
    "source, value",
    [
        ('"$${a}"', "$${a}"),
        ('"%%{a}"', "%%{a}"),
        ('"$${a}/${var.b}/%%{c}"', "$${a}/${var.b}/%%{c}"),
        # The first sign is text here, and the other two are the escape.
        ('"$$${a}"', "$$${a}"),
        ('"$$ % $x"', "$$ % $x"),
        # The rest of the escaped text is text like any other.
        ('"$${a\\tb}"', "$${a\tb}"),
        ('"%{ if var.a }$${b}%{ endif }"', "%{ if var.a }$${b}%{ endif }"),
        ('["$${a}", { "$${k}" = "$${v}" }]', ["$${a}", {"$${k}": "$${v}"}]),
        ('upper("$${a}")', '${upper("$${a}")}'),
        ("<<EOT\n$${a}\nEOT", "<<EOT\n$${a}\nEOT"),
        # Characters of a private use area are text of the file.
        ('"\ue000{$${a}\ue001{"', "\ue000{$${a}\ue001{"),
    ],
)
def test_text_is_handed_on_as_it_is_written(source, value):
    assert read_configuration("main.tf", f"a = {source}\n") == {"a": value}
    assert _parse_hcl_object(source) == value


def test_label_of_a_block():
    source = 'resource "x" "$${a}" {\n  # $${b}\n}\n'

    (block,) = read_configuration("main.tf", source)["resource"]
    assert list(block["x"]) == ["$${a}"]


def test_line_of_an_error_is_that_of_the_file():
    with pytest.raises(ValueError, match="^main.tf:3: "):
        read_configuration("main.tf", 'a = "$${b}"\n\nc = = 1\n')
