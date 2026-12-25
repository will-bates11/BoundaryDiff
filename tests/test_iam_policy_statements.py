"""The scan records the statements of an IAM policy document as written."""

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from boundarydiff.cli import app
from boundarydiff.parsers.terraform import parse_terraform_files

CORPUS = Path(__file__).parent / "drift_cases"
BUCKET = "arn:aws:s3:::app/*"


def _policy(body, name="app"):
    return f'resource "aws_iam_policy" "{name}" {{\n  name   = "{name}"\n  policy = {body}\n}}\n'


def _encoded(*statements):
    return "jsonencode({ Statement = [" + ", ".join(statements) + "] })"


def _allow(actions, resource=f'"{BUCKET}"', extra=""):
    listed = ", ".join(f'"{action}"' for action in actions)
    return f'{{ Effect = "Allow", Action = [{listed}], Resource = {resource}{extra} }}'


def _nodes(tmp_path, source):
    tmp_path.mkdir(parents=True, exist_ok=True)
    (tmp_path / "main.tf").write_text(source, encoding="utf-8")
    graph = parse_terraform_files(str(tmp_path))
    return {node.id: node for node in graph.nodes}, graph


def _statements(tmp_path, source, node_id="boundary:iam_policy:app"):
    nodes, _ = _nodes(tmp_path, source)
    return nodes[node_id].metadata.get("policy_statements")


def test_statements_of_an_encoded_policy_are_recorded(tmp_path):
    source = _policy(_encoded(_allow(["s3:GetObject", "s3:PutObject"])))

    assert _statements(tmp_path, source) == [
        {
            "Effect": "Allow",
            "Action": ["s3:GetObject", "s3:PutObject"],
            "Resource": BUCKET,
        }
    ]


def test_statements_of_a_json_policy_are_recorded(tmp_path):
    document = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "Read",
                "Effect": "Allow",
                "Action": "s3:GetObject",
                "Resource": "*",
            },
            {"Effect": "Deny", "Action": "s3:DeleteObject", "Resource": "*"},
        ],
    }
    source = _policy("<<EOT\n" + json.dumps(document, indent=2) + "\nEOT")

    assert _statements(tmp_path, source) == document["Statement"]


def test_single_statement_is_recorded_as_written(tmp_path):
    source = _policy(
        'jsonencode({ Statement = { Effect = "Allow", Action = "a:b", Resource = "*" } })'
    )

    assert _statements(tmp_path, source) == {
        "Effect": "Allow",
        "Action": "a:b",
        "Resource": "*",
    }


def test_statement_with_a_reference_is_recorded_as_written(tmp_path):
    source = _policy(_encoded(_allow(["s3:GetObject"], "aws_s3_bucket.app.arn")))

    assert _statements(tmp_path, source) == [
        {
            "Effect": "Allow",
            "Action": ["s3:GetObject"],
            "Resource": "${aws_s3_bucket.app.arn}",
        }
    ]


def test_trust_policy_of_a_role_is_recorded(tmp_path):
    source = (
        'resource "aws_iam_role" "app" {\n'
        '  name = "app"\n'
        '  assume_role_policy = jsonencode({ Statement = [{ Effect = "Allow", '
        'Action = "sts:AssumeRole", Principal = { Service = "ec2.amazonaws.com" } }] })\n'
        "}\n"
    )

    assert _statements(tmp_path, source, "identity:iam_role:app") == [
        {
            "Effect": "Allow",
            "Action": "sts:AssumeRole",
            "Principal": {"Service": "ec2.amazonaws.com"},
        }
    ]


def test_inline_role_policy_is_recorded(tmp_path):
    source = (
        'resource "aws_iam_role" "app" {\n  name = "app"\n}\n'
        'resource "aws_iam_role_policy" "extra" {\n'
        "  role   = aws_iam_role.app.name\n"
        "  policy = " + _encoded(_allow(["s3:GetObject"])) + "\n}\n"
    )

    assert _statements(tmp_path, source, "boundary:iam_policy_inline:extra") == [
        {"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": BUCKET}
    ]


@pytest.mark.parametrize(
    "body",
    ["var.policy", 'file("policy.json")', "module.policies.app", '"not json"'],
)
def test_document_that_is_not_read_records_no_statements(tmp_path, body):
    nodes, graph = _nodes(tmp_path, _policy(body))

    assert "policy_statements" not in nodes["boundary:iam_policy:app"].metadata
    assert "policy_sha256" in nodes["boundary:iam_policy:app"].metadata
    assert [gap.code for gap in graph.coverage.gaps] == [
        "terraform.iam_policy_unresolved"
    ]


def test_statements_that_cannot_be_recorded_keep_the_privilege_flags(tmp_path):
    nested = "[" * 150 + "]" * 150
    document = (
        '{"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}, '
        '{"Effect": "Deny", "Action": "a:b", "Resource": "*", "Condition": '
        + nested
        + "}]}"
    )

    nodes, graph = _nodes(tmp_path, _policy("<<EOT\n" + document + "\nEOT"))
    metadata = nodes["boundary:iam_policy:app"].metadata

    assert "policy_statements" not in metadata
    assert metadata["privileges"] == ["all_actions"]
    assert [gap.code for gap in graph.coverage.gaps] == [
        "terraform.iam_policy_unresolved"
    ]


def test_document_without_statements_records_none(tmp_path):
    source = _policy('jsonencode({ Version = "2012-10-17" })')

    nodes, _ = _nodes(tmp_path, source)

    assert "policy_statements" not in nodes["boundary:iam_policy:app"].metadata


def test_role_without_a_trust_policy_records_no_statements(tmp_path):
    nodes, _ = _nodes(tmp_path, 'resource "aws_iam_role" "app" {\n  name = "app"\n}\n')

    assert nodes["identity:iam_role:app"].metadata == {}


DATA_SOURCE = """
data "aws_iam_policy_document" "app" {
  statement {
    sid       = "Read"
    actions   = ["s3:GetObject", "s3:ListBucket"]
    resources = ["arn:aws:s3:::app", "arn:aws:s3:::app/*"]
  }
  statement {
    effect        = "Deny"
    not_actions   = ["s3:GetObject"]
    not_resources = ["arn:aws:s3:::app/public/*"]
    principals {
      type        = "AWS"
      identifiers = ["111122223333", "444455556666"]
    }
    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
    principals {
      type        = "AWS"
      identifiers = ["777788889999"]
    }
    not_principals {
      type        = "AWS"
      identifiers = ["000011112222"]
    }
    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}
"""


def test_statements_of_a_data_source_keep_everything_that_decides_access(tmp_path):
    source = DATA_SOURCE + _policy("data.aws_iam_policy_document.app.json")

    assert _statements(tmp_path, source) == [
        {
            "Sid": "Read",
            "Effect": "Allow",
            "Action": ["s3:GetObject", "s3:ListBucket"],
            "Resource": ["arn:aws:s3:::app", "arn:aws:s3:::app/*"],
        },
        {
            "Effect": "Deny",
            "NotAction": ["s3:GetObject"],
            "NotResource": ["arn:aws:s3:::app/public/*"],
            "Principal": {
                "AWS": ["111122223333", "444455556666", "777788889999"],
                "Service": ["ec2.amazonaws.com"],
            },
            "NotPrincipal": {"AWS": ["000011112222"]},
            "Condition": [
                {
                    "test": "Bool",
                    "variable": "aws:SecureTransport",
                    "values": ["false"],
                }
            ],
        },
    ]


def test_data_source_principal_of_everyone_is_recorded_as_a_star(tmp_path):
    source = (
        'data "aws_iam_policy_document" "app" {\n'
        "  statement {\n"
        '    actions = ["sts:AssumeRole"]\n'
        '    principals {\n      type = "*"\n      identifiers = ["*"]\n    }\n'
        "  }\n}\n" + _policy("data.aws_iam_policy_document.app.json")
    )

    nodes, _ = _nodes(tmp_path, source)
    metadata = nodes["boundary:iam_policy:app"].metadata

    assert metadata["policy_statements"] == [
        {"Effect": "Allow", "Action": ["sts:AssumeRole"], "Principal": "*"}
    ]
    assert metadata["privileges"] == ["wildcard_principal"]


def test_data_source_argument_that_is_not_known_is_kept_on_the_statement(tmp_path):
    source = (
        'data "aws_iam_policy_document" "app" {\n'
        "  statement {\n"
        '    actions   = ["a:b"]\n    resources = ["*"]\n    future    = "value"\n'
        "  }\n}\n" + _policy("data.aws_iam_policy_document.app.json")
    )

    assert _statements(tmp_path, source) == [
        {"Effect": "Allow", "Action": ["a:b"], "Resource": ["*"], "future": "value"}
    ]


ROLE = """
resource "aws_iam_role" "app" {{
  name = "app"
  assume_role_policy = jsonencode({{ Statement = [{{ Effect = "Allow", Action = "sts:AssumeRole", Principal = {{ Service = "ec2.amazonaws.com" }} }}] }})
{arguments}}}
"""
ADMIN = '"arn:aws:iam::aws:policy/AdministratorAccess"'
READ = '"arn:aws:iam::aws:policy/ReadOnlyAccess"'


def _role_metadata(tmp_path, arguments):
    nodes, _ = _nodes(tmp_path, ROLE.format(arguments=arguments))
    return nodes["identity:iam_role:app"].metadata


def test_role_without_other_grants_records_no_hash_of_them(tmp_path):
    assert "unmodeled_policies_sha256" not in _role_metadata(tmp_path, "")


@pytest.mark.parametrize(
    "arguments",
    [
        f"  managed_policy_arns = [{READ}]\n",
        f"  permissions_boundary = {READ}\n",
        '  inline_policy {\n    name = "x"\n    policy = "{}"\n  }\n',
    ],
    ids=["managed policies", "permissions boundary", "inline policy"],
)
def test_role_with_grants_that_are_not_modeled_records_a_hash_of_them(
    tmp_path, arguments
):
    metadata = _role_metadata(tmp_path, arguments)

    assert len(metadata["unmodeled_policies_sha256"]) == 64


def test_hash_of_other_grants_follows_their_value(tmp_path):
    read = _role_metadata(tmp_path / "a", f"  managed_policy_arns = [{READ}]\n")
    again = _role_metadata(tmp_path / "b", f"  managed_policy_arns = [{READ}]\n")
    admin = _role_metadata(tmp_path / "c", f"  managed_policy_arns = [{ADMIN}]\n")
    boundary = _role_metadata(tmp_path / "d", f"  permissions_boundary = {READ}\n")

    assert read["unmodeled_policies_sha256"] == again["unmodeled_policies_sha256"]
    assert read["unmodeled_policies_sha256"] != admin["unmodeled_policies_sha256"]
    assert read["unmodeled_policies_sha256"] != boundary["unmodeled_policies_sha256"]
    assert read["policy_sha256"] == admin["policy_sha256"]


def test_cli_scan_writes_the_statements(tmp_path):
    source = tmp_path / "in"
    source.mkdir()
    (source / "main.tf").write_text(
        _policy(_encoded(_allow(["s3:GetObject"]))), encoding="utf-8"
    )

    result = CliRunner().invoke(
        app, ["scan", "--path", str(source), "--out", str(tmp_path / "out")]
    )

    assert result.exit_code == 0, result.output
    artifact = json.loads(
        (tmp_path / "out" / "boundaries.json").read_text(encoding="utf-8")
    )
    (node,) = artifact["nodes"]
    assert node["metadata"]["policy_statements"] == [
        {"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": BUCKET}
    ]


READ_WRITE = _policy(_encoded(_allow(["s3:GetObject", "s3:PutObject"])))
READ_ONLY = _policy(_encoded(_allow(["s3:GetObject"])))
DENY = '{ Effect = "Deny", Action = "s3:DeleteObject", Resource = "*" }'
SECURE = ', Condition = { Bool = { "aws:SecureTransport" = "true" } }'
PLAIN_TEXT = ', Condition = { Bool = { "aws:SecureTransport" = "false" } }'
NARROWED = "node modified: policy_sha256, policy_statements changed, 1 grant removed"
POLICY_CASES = {
    "narrowed passes": (
        READ_WRITE,
        READ_ONLY,
        0,
        f"[LOW score=1] boundary:iam_policy:app (boundary): {NARROWED}",
    ),
    "widened is blocked": (
        READ_ONLY,
        READ_WRITE,
        1,
        "[MEDIUM score=3] boundary:iam_policy:app (boundary): "
        "node modified: policy_sha256, policy_statements changed, 1 grant added",
    ),
    "wildcard replaced by named actions passes": (
        _policy(_encoded(_allow(["s3:*"], '"*"'))),
        _policy(_encoded(_allow(["s3:GetObject", "s3:ListBucket"]))),
        0,
        f"[LOW score=1] boundary:iam_policy:app (boundary): {NARROWED}",
    ),
    "one action swapped for another is blocked": (
        READ_WRITE,
        _policy(_encoded(_allow(["s3:GetObject", "s3:DeleteObject"]))),
        1,
        "[MEDIUM score=3] boundary:iam_policy:app (boundary): node modified: "
        "policy_sha256, policy_statements changed, 1 grant added, 1 grant removed",
    ),
    "narrowed with a deny removed is blocked": (
        _policy(_encoded(_allow(["s3:GetObject", "s3:PutObject"]), DENY)),
        READ_ONLY,
        1,
        "[MEDIUM score=3] boundary:iam_policy:app (boundary): "
        "node modified: policy_sha256, policy_statements changed\n",
    ),
    "narrowed with a deny kept passes": (
        _policy(_encoded(_allow(["s3:GetObject", "s3:PutObject"]), DENY)),
        _policy(_encoded(DENY, _allow(["s3:GetObject"]))),
        0,
        f"[LOW score=1] boundary:iam_policy:app (boundary): {NARROWED}",
    ),
    "narrowed with a changed condition is blocked": (
        _policy(
            _encoded(
                _allow(["s3:GetObject", "s3:PutObject"]),
                _allow(["s3:ListBucket"], extra=SECURE),
            )
        ),
        _policy(
            _encoded(
                _allow(["s3:GetObject"]), _allow(["s3:ListBucket"], extra=PLAIN_TEXT)
            )
        ),
        1,
        "[MEDIUM score=3] boundary:iam_policy:app (boundary): "
        "node modified: policy_sha256, policy_statements changed\n",
    ),
    "narrowed with a reference in the base is blocked": (
        _policy(_encoded(_allow(["s3:GetObject", "s3:PutObject"], "var.bucket"))),
        READ_ONLY,
        1,
        "[MEDIUM score=3] boundary:iam_policy:app (boundary): "
        "node modified: policy_sha256, policy_statements changed\n",
    ),
    "narrowed with a reference in the head is blocked": (
        READ_WRITE,
        _policy(_encoded(_allow(["s3:GetObject"], "var.bucket"))),
        1,
        "[MEDIUM score=3] boundary:iam_policy:app (boundary): "
        "node modified: policy_sha256, policy_statements changed\n",
    ),
    "narrowed with the same reference on both sides is blocked": (
        _policy(_encoded(_allow(["s3:GetObject", "s3:PutObject"], "var.bucket"))),
        _policy(_encoded(_allow(["s3:GetObject"], "var.bucket"))),
        1,
        "[MEDIUM score=3] boundary:iam_policy:app (boundary): "
        "node modified: policy_sha256, policy_statements changed\n",
    ),
    "document that is not read in the head is blocked": (
        READ_WRITE,
        'variable "policy" {\n  type = string\n}\n' + _policy("var.policy"),
        1,
        "[MEDIUM score=3] boundary:iam_policy:app (boundary): "
        "node modified: policy_sha256, policy_statements changed\n",
    ),
}


@pytest.mark.parametrize(
    "base,head,exit_code,line", POLICY_CASES.values(), ids=POLICY_CASES.keys()
)
def test_corpus_policy_decides_an_iam_policy_by_direction(
    tmp_path, base, head, exit_code, line
):
    runner = CliRunner()
    for side, source in (("base", base), ("head", head)):
        (tmp_path / side).mkdir()
        (tmp_path / side / "main.tf").write_text(source, encoding="utf-8")
        scanned = runner.invoke(
            app,
            [
                "scan",
                "--path",
                str(tmp_path / side),
                "--out",
                str(tmp_path / f"{side}-out"),
            ],
        )
        assert scanned.exit_code == 0, scanned.output
    result = runner.invoke(
        app,
        [
            "diff",
            "--base",
            str(tmp_path / "base-out"),
            "--head",
            str(tmp_path / "head-out"),
            "--out",
            str(tmp_path / "diff"),
        ],
    )
    assert result.exit_code == 0, result.output
    artifact = str(tmp_path / "diff" / "diff.json")

    explained = runner.invoke(app, ["explain", "--diff", artifact])
    decision = runner.invoke(
        app, ["policy", "--diff", artifact, "--policy", str(CORPUS / "policy.yaml")]
    )

    assert line in explained.output
    assert decision.exit_code == exit_code, decision.output


def _review(tmp_path, base, head):
    runner = CliRunner()
    for side, source in (("base", base), ("head", head)):
        (tmp_path / side).mkdir()
        (tmp_path / side / "main.tf").write_text(source, encoding="utf-8")
        scanned = runner.invoke(
            app,
            [
                "scan",
                "--path",
                str(tmp_path / side),
                "--out",
                str(tmp_path / f"{side}-out"),
            ],
        )
        assert scanned.exit_code == 0, scanned.output
    result = runner.invoke(
        app,
        [
            "diff",
            "--base",
            str(tmp_path / "base-out"),
            "--head",
            str(tmp_path / "head-out"),
            "--out",
            str(tmp_path / "diff"),
        ],
    )
    assert result.exit_code == 0, result.output
    return (tmp_path / "diff" / "diff.md").read_text(encoding="utf-8")


def test_review_shows_the_statements_before_and_after(tmp_path):
    review = _review(tmp_path, READ_WRITE, READ_ONLY)

    before, after = review.split("  - After: ")
    assert (
        '    - Statement: {"Action": \\["s3:GetObject", "s3:PutObject"\\], '
        '"Effect": "Allow", "Resource": "arn:aws:s3:::app/\\*"}\n' in before
    )
    assert (
        '    - Statement: {"Action": \\["s3:GetObject"\\], '
        '"Effect": "Allow", "Resource": "arn:aws:s3:::app/\\*"}\n' in after
    )
    assert "s3:PutObject" not in after


def test_review_shows_a_single_statement_and_one_that_is_not_a_mapping(tmp_path):
    single = 'jsonencode({ Statement = { Effect = "Allow", Action = "a:b" } })'
    odd = 'jsonencode({ Statement = ["<b>text</b>", 7] })'

    review = _review(tmp_path, _policy(single), _policy(odd))

    assert '    - Statement: {"Action": "a:b", "Effect": "Allow"}\n' in review
    assert '    - Statement: "&lt;b&gt;text&lt;/b&gt;"\n' in review
    assert "    - Statement: 7\n" in review


def test_review_shows_the_hash_of_role_grants_that_are_not_modeled(tmp_path):
    review = _review(
        tmp_path,
        ROLE.format(arguments=f"  managed_policy_arns = [{READ}]\n"),
        ROLE.format(arguments=f"  managed_policy_arns = [{ADMIN}]\n"),
    )

    assert review.count("    - unmodeled_policies_sha256: ") == 2
