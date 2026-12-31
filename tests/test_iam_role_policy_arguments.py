"""The policies that an aws_iam_role names in its own arguments are modeled."""

from pathlib import Path

import pytest
from typer.testing import CliRunner

from boundarydiff.cli import app
from boundarydiff.model.boundary import EdgeType
from boundarydiff.parsers.terraform import parse_terraform_files

CORPUS = Path(__file__).parent / "drift_cases"
ROLE_ID = "identity:iam_role:app"
ADMIN = '"arn:aws:iam::aws:policy/AdministratorAccess"'
READ = '"arn:aws:iam::aws:policy/ReadOnlyAccess"'
TRUST = (
    '  assume_role_policy = jsonencode({ Statement = [{ Effect = "Allow", '
    'Action = "sts:AssumeRole", Principal = { Service = %s } }] })\n'
)
ONE_SERVICE = '"ec2.amazonaws.com"'
TWO_SERVICES = '["ec2.amazonaws.com", "lambda.amazonaws.com"]'
EVERYTHING = (
    'jsonencode({ Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }] })'
)
POLICY = (
    'resource "aws_iam_policy" "uploads" {\n'
    '  name   = "uploads"\n'
    '  policy = jsonencode({ Statement = [{ Effect = "Allow", '
    'Action = "s3:GetObject", Resource = "*" }] })\n'
    "}\n"
)


def _role(arguments="", services=ONE_SERVICE, label="app"):
    return (
        f'resource "aws_iam_role" "{label}" {{\n  name = "{label}"\n'
        + TRUST % services
        + arguments
        + "}\n"
    )


def _inline(name, policy=EVERYTHING):
    named = f"    name   = {name}\n" if name is not None else ""
    return f"  inline_policy {{\n{named}    policy = {policy}\n  }}\n"


def _allow(*actions):
    listed = ", ".join(f'"{action}"' for action in actions)
    return (
        'jsonencode({ Statement = [{ Effect = "Allow", '
        f'Action = [{listed}], Resource = "arn:aws:s3:::app/*" }}] }})'
    )


def _graph(tmp_path, source, directory=""):
    target = tmp_path / directory if directory else tmp_path
    target.mkdir(parents=True, exist_ok=True)
    (target / "main.tf").write_text(source, encoding="utf-8")
    return parse_terraform_files(str(tmp_path))


def _nodes(graph):
    return {node.id: node for node in graph.nodes}


def _edges(graph):
    return sorted(
        (edge.from_node, edge.to_node, edge.type, edge.reason) for edge in graph.edges
    )


def _gaps(graph):
    return sorted((gap.code, gap.resource, gap.message) for gap in graph.coverage.gaps)


def _attached(policy_id):
    return (ROLE_ID, policy_id, EdgeType.CROSSES_BOUNDARY, "IAM role policy attachment")


def _inline_edge(policy_id):
    return (ROLE_ID, policy_id, EdgeType.CROSSES_BOUNDARY, "IAM inline role policy")


def _reads(policy_id):
    """What the document of _allow grants on the bucket that it names."""
    return (
        policy_id,
        "datastore:aws_s3_bucket:app",
        EdgeType.READS,
        "IAM policy allows reading",
    )


# managed_policy_arns


def test_managed_policy_is_attached_to_the_role(tmp_path):
    graph = _graph(tmp_path, _role(f"  managed_policy_arns = [{ADMIN}]\n"))

    assert _edges(graph) == [_attached("boundary:iam_policy:AdministratorAccess")]
    policy = _nodes(graph)["boundary:iam_policy:AdministratorAccess"]
    assert policy.metadata == {"privileges": ["aws_managed_admin"]}
    assert graph.coverage.status == "complete"


def test_attachment_carries_the_role_as_its_evidence(tmp_path):
    graph = _graph(tmp_path, _role(f"  managed_policy_arns = [{READ}]\n"))

    (edge,) = graph.edges
    assert [(item.file, item.resource_name) for item in edge.evidence] == [
        ("main.tf", "app")
    ]


def test_each_managed_policy_is_attached(tmp_path):
    arguments = (
        f"  managed_policy_arns = [{ADMIN}, aws_iam_policy.uploads.arn, "
        '"arn:${data.aws_partition.current.partition}:iam::aws:policy/ReadOnlyAccess"]\n'
    )

    graph = _graph(tmp_path, _role(arguments) + POLICY)

    assert _edges(graph) == [
        _attached("boundary:iam_policy:AdministratorAccess"),
        _attached("boundary:iam_policy:ReadOnlyAccess"),
        _attached("boundary:iam_policy:uploads"),
    ]
    assert _gaps(graph) == []


def test_managed_policy_declared_after_the_role_resolves(tmp_path):
    arguments = "  managed_policy_arns = [aws_iam_policy.uploads.arn]\n"

    graph = _graph(tmp_path, _role(arguments) + POLICY)

    assert _edges(graph) == [_attached("boundary:iam_policy:uploads")]


def test_policy_attached_both_ways_is_one_relationship(tmp_path):
    attachment = (
        'resource "aws_iam_role_policy_attachment" "admin" {\n'
        "  role       = aws_iam_role.app.name\n"
        f"  policy_arn = {ADMIN}\n}}\n"
    )

    graph = _graph(tmp_path, _role(f"  managed_policy_arns = [{ADMIN}]\n") + attachment)

    assert _edges(graph) == [_attached("boundary:iam_policy:AdministratorAccess")]


def test_managed_policy_in_a_directory_is_attached_to_the_role_of_the_directory(
    tmp_path,
):
    arguments = "  managed_policy_arns = [aws_iam_policy.uploads.arn]\n"

    graph = _graph(tmp_path, _role(arguments) + POLICY, "prod")

    assert _edges(graph) == [
        (
            "identity:iam_role:prod/app",
            "boundary:iam_policy:prod/uploads",
            EdgeType.CROSSES_BOUNDARY,
            "IAM role policy attachment",
        )
    ]


@pytest.mark.parametrize(
    "element",
    ["var.policy_arn", "module.policies.arn", "7", "[]", '"${var.prefix}-policy"'],
)
def test_managed_policy_that_does_not_resolve_is_a_gap(tmp_path, element):
    arguments = f"  managed_policy_arns = [{ADMIN}, {element}]\n"

    graph = _graph(tmp_path, _role(arguments))

    assert _edges(graph) == [_attached("boundary:iam_policy:AdministratorAccess")]
    assert _gaps(graph) == [
        (
            "terraform.iam_attachment_unresolved",
            "app",
            "IAM policy attachment policy is unresolved",
        )
    ]
    assert graph.coverage.status == "incomplete"


@pytest.mark.parametrize(
    "value",
    ["var.policy_arns", "concat(var.policy_arns, [aws_iam_policy.uploads.arn])", ADMIN],
)
def test_managed_policies_that_are_not_a_list_are_a_gap(tmp_path, value):
    graph = _graph(tmp_path, _role(f"  managed_policy_arns = {value}\n") + POLICY)

    assert _edges(graph) == []
    assert _gaps(graph) == [
        (
            "terraform.iam_attachment_unresolved",
            "app",
            "IAM role managed_policy_arns cannot be read from source",
        )
    ]
    assert graph.coverage.status == "incomplete"


def test_empty_arguments_add_nothing(tmp_path):
    arguments = "  managed_policy_arns = []\n  inline_policy {}\n"

    graph = _graph(tmp_path, _role(arguments))

    assert list(_nodes(graph)) == [ROLE_ID]
    assert _edges(graph) == [] and _gaps(graph) == []
    assert sorted(_nodes(graph)[ROLE_ID].metadata) == [
        "policy_sha256",
        "policy_statements",
        "role_name",
    ]


# inline_policy


def test_inline_policy_block_is_a_policy_of_the_role(tmp_path):
    graph = _graph(tmp_path, _role(_inline('"everything"')))

    policy_id = "boundary:iam_policy_inline:app:everything"
    assert _edges(graph) == [_inline_edge(policy_id)]
    policy = _nodes(graph)[policy_id]
    assert policy.name == "everything"
    assert policy.metadata["privileges"] == ["all_actions"]
    assert policy.metadata["policy_statements"] == [
        {"Effect": "Allow", "Action": "*", "Resource": "*"}
    ]
    assert graph.coverage.status == "complete"


def test_each_inline_policy_block_is_a_node(tmp_path):
    arguments = _inline('"read"', _allow("s3:GetObject")) + _inline('"everything"')

    graph = _graph(tmp_path, _role(arguments))

    assert _edges(graph) == [
        _reads("boundary:iam_policy_inline:app:read"),
        _inline_edge("boundary:iam_policy_inline:app:everything"),
        _inline_edge("boundary:iam_policy_inline:app:read"),
    ]
    assert "privileges" not in (
        _nodes(graph)["boundary:iam_policy_inline:app:read"].metadata
    )


def test_inline_policy_block_reads_a_data_source_document(tmp_path):
    document = (
        'data "aws_iam_policy_document" "read" {\n  statement {\n'
        '    actions   = ["s3:GetObject"]\n    resources = ["*"]\n  }\n}\n'
    )
    arguments = _inline('"read"', "data.aws_iam_policy_document.read.json")

    graph = _graph(tmp_path, _role(arguments) + document)

    policy = _nodes(graph)["boundary:iam_policy_inline:app:read"]
    assert policy.metadata["policy_statements"] == [
        {"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": ["*"]}
    ]


def test_inline_policy_block_whose_document_is_not_read_is_a_gap(tmp_path):
    graph = _graph(tmp_path, _role(_inline('"passed"', "var.policy")))

    assert _edges(graph) == [_inline_edge("boundary:iam_policy_inline:app:passed")]
    assert _gaps(graph) == [
        (
            "terraform.iam_policy_unresolved",
            "app",
            "IAM policy document cannot be evaluated from source",
        )
    ]


@pytest.mark.parametrize("name", ['"${var.env}-read"', "var.name", None, '""'])
def test_inline_policy_block_without_a_literal_name_is_known_by_its_position(
    tmp_path, name
):
    arguments = _inline('"first"', _allow("s3:GetObject")) + _inline(name)

    graph = _graph(tmp_path, _role(arguments))

    assert _edges(graph) == [
        _reads("boundary:iam_policy_inline:app:first"),
        _inline_edge("boundary:iam_policy_inline:app:#2"),
        _inline_edge("boundary:iam_policy_inline:app:first"),
    ]
    assert _nodes(graph)["boundary:iam_policy_inline:app:#2"].metadata[
        "privileges"
    ] == ["all_actions"]
    assert _gaps(graph) == []


def test_inline_policy_block_and_role_policy_resource_are_separate_nodes(tmp_path):
    resource = (
        'resource "aws_iam_role_policy" "extra" {\n'
        '  name   = "extra"\n  role   = aws_iam_role.app.id\n'
        f"  policy = {_allow('s3:GetObject')}\n}}\n"
    )

    graph = _graph(tmp_path, _role(_inline('"extra"')) + resource)

    assert _edges(graph) == [
        _reads("boundary:iam_policy_inline:extra"),
        _inline_edge("boundary:iam_policy_inline:app:extra"),
        _inline_edge("boundary:iam_policy_inline:extra"),
    ]
    assert _gaps(graph) == []


def test_inline_policy_blocks_of_two_roles_with_one_name_are_separate_nodes(tmp_path):
    source = _role(_inline('"access"')) + _role(
        _inline('"access"', _allow("s3:GetObject")), label="other"
    )

    graph = _graph(tmp_path, source)

    assert sorted(node for node in _nodes(graph) if "inline" in node) == [
        "boundary:iam_policy_inline:app:access",
        "boundary:iam_policy_inline:other:access",
    ]


def test_inline_policy_block_in_a_directory_carries_the_directory(tmp_path):
    graph = _graph(tmp_path, _role(_inline('"everything"')), "prod")

    assert [node for node in _nodes(graph) if "inline" in node] == [
        "boundary:iam_policy_inline:prod/app:everything"
    ]


def test_inline_policy_blocks_with_one_name_are_reported_as_merged(tmp_path):
    arguments = _inline('"same"', _allow("s3:GetObject")) + _inline('"same"')

    graph = _graph(tmp_path, _role(arguments))

    assert [gap for gap in _gaps(graph) if gap[0] == "terraform.node_id_collision"] == [
        (
            "terraform.node_id_collision",
            "aws_iam_role.app",
            "Node boundary:iam_policy_inline:app:same is declared more than once "
            "and is merged",
        )
    ]
    assert graph.coverage.status == "incomplete"


def test_generated_inline_policies_are_a_gap(tmp_path):
    arguments = (
        '  dynamic "inline_policy" {\n    for_each = var.policies\n    content {\n'
        "      name   = inline_policy.key\n      policy = inline_policy.value\n"
        "    }\n  }\n"
    )

    graph = _graph(tmp_path, _role(arguments))

    assert _edges(graph) == []
    assert _gaps(graph) == [
        (
            "terraform.iam_policy_unresolved",
            "app",
            "IAM inline policies of the role are generated and cannot be read "
            "from source",
        )
    ]
    assert graph.coverage.status == "incomplete"


def test_generated_block_of_another_kind_is_not_reported(tmp_path):
    arguments = '  dynamic "other" {\n    for_each = var.x\n    content {}\n  }\n'

    assert _gaps(_graph(tmp_path, _role(arguments))) == []


@pytest.mark.parametrize(
    "arguments",
    [
        '  inline_policy = "text"\n',
        "  inline_policy = [7]\n",
        "  permissions_boundary = " + "[" * 150 + "]" * 150 + "\n",
    ],
    ids=["inline policy text", "inline policy number", "nested boundary"],
)
def test_argument_of_the_wrong_shape_ends_the_scan_and_names_the_file(
    tmp_path, arguments
):
    with pytest.raises(ValueError, match="main.tf: invalid Terraform resource shape"):
        _graph(tmp_path, _role(arguments))


# What a role records about its own arguments.


def _metadata(tmp_path, arguments, extra=""):
    return _nodes(_graph(tmp_path, _role(arguments) + extra))[ROLE_ID].metadata


@pytest.mark.parametrize(
    "written,recorded",
    [
        (READ, "arn:aws:iam::aws:policy/ReadOnlyAccess"),
        ("aws_iam_policy.uploads.arn", "${aws_iam_policy.uploads.arn}"),
        ("var.boundary", "${var.boundary}"),
    ],
)
def test_permissions_boundary_is_recorded_as_written(tmp_path, written, recorded):
    metadata = _metadata(tmp_path, f"  permissions_boundary = {written}\n", POLICY)

    assert metadata["permissions_boundary"] == recorded
    assert "unmodeled_policies_sha256" not in metadata


@pytest.mark.parametrize("arguments", ["", "  permissions_boundary = null\n"])
def test_role_without_a_permissions_boundary_records_none(tmp_path, arguments):
    assert "permissions_boundary" not in _metadata(tmp_path, arguments)


@pytest.mark.parametrize(
    "arguments",
    [
        f"  managed_policy_arns = [{ADMIN}, aws_iam_policy.uploads.arn]\n",
        _inline('"everything"') + _inline("var.name"),
        f"  permissions_boundary = {READ}\n",
        "",
    ],
    ids=["managed policies", "inline policies", "permissions boundary", "none"],
)
def test_role_whose_arguments_are_all_read_records_no_hash(tmp_path, arguments):
    assert "unmodeled_policies_sha256" not in _metadata(tmp_path, arguments, POLICY)


GENERATED = (
    '  dynamic "inline_policy" {\n    for_each = %s\n    content {\n'
    "      name   = inline_policy.key\n      policy = inline_policy.value\n    }\n  }\n"
)
UNREAD = {
    "managed policies that are not a list": (
        "  managed_policy_arns = var.one\n",
        "  managed_policy_arns = var.two\n",
    ),
    "managed policy that does not resolve": (
        f"  managed_policy_arns = [{ADMIN}, var.one]\n",
        f"  managed_policy_arns = [{ADMIN}, var.two]\n",
    ),
    "generated inline policies": (GENERATED % "var.one", GENERATED % "var.two"),
}


@pytest.mark.parametrize("first,second", UNREAD.values(), ids=UNREAD.keys())
def test_role_records_a_hash_of_the_arguments_that_are_not_read(
    tmp_path, first, second
):
    one = _metadata(tmp_path / "a", first)
    again = _metadata(tmp_path / "b", first)
    other = _metadata(tmp_path / "c", second)

    assert len(one["unmodeled_policies_sha256"]) == 64
    assert one["unmodeled_policies_sha256"] == again["unmodeled_policies_sha256"]
    assert one["unmodeled_policies_sha256"] != other["unmodeled_policies_sha256"]
    assert one["policy_sha256"] == other["policy_sha256"]


def test_hash_does_not_follow_the_arguments_that_are_read(tmp_path):
    one = _metadata(tmp_path / "a", f"  managed_policy_arns = [{ADMIN}, var.one]\n")
    other = _metadata(tmp_path / "b", f"  managed_policy_arns = [{READ}, var.one]\n")

    assert one["unmodeled_policies_sha256"] == other["unmodeled_policies_sha256"]


# What a change is reported as.


def _compare(tmp_path, base, head):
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
    findings = [line for line in explained.output.splitlines() if "score=" in line]
    review = (tmp_path / "diff" / "diff.md").read_text(encoding="utf-8")
    return findings, decision.exit_code, review


def test_role_given_administrator_policies_in_its_arguments_is_reported_high(
    tmp_path,
):
    head = _role(f"  managed_policy_arns = [{ADMIN}]\n" + _inline('"everything"'))

    findings, exit_code, _ = _compare(tmp_path, _role(), head)

    assert findings == [
        "[HIGH score=7] identity:iam_role:app -> "
        "boundary:iam_policy:AdministratorAccess (crosses_boundary): "
        "IAM role policy attachment",
        "[HIGH score=7] identity:iam_role:app -> "
        "boundary:iam_policy_inline:app:everything (crosses_boundary): "
        "IAM inline role policy",
        "[HIGH score=6] boundary:iam_policy:AdministratorAccess (boundary): "
        "new node introduced",
        "[HIGH score=6] boundary:iam_policy_inline:app:everything (boundary): "
        "new node introduced",
    ]
    assert exit_code == 1


def test_new_role_with_an_administrator_policy_is_reported_high(tmp_path):
    head = POLICY + _role(f"  managed_policy_arns = [{ADMIN}]\n")

    findings, exit_code, _ = _compare(tmp_path, POLICY, head)

    assert (
        "[HIGH score=7] identity:iam_role:app -> "
        "boundary:iam_policy:AdministratorAccess (crosses_boundary): "
        "IAM role policy attachment"
    ) in findings
    assert exit_code == 1


def test_moving_a_managed_policy_to_an_attachment_resource_changes_nothing(tmp_path):
    attachment = (
        'resource "aws_iam_role_policy_attachment" "read" {\n'
        "  role       = aws_iam_role.app.name\n"
        f"  policy_arn = {READ}\n}}\n"
    )

    findings, exit_code, _ = _compare(
        tmp_path, _role(f"  managed_policy_arns = [{READ}]\n"), _role() + attachment
    )

    assert findings == []
    assert exit_code == 0


def test_removing_a_managed_policy_is_not_a_finding(tmp_path):
    findings, exit_code, _ = _compare(
        tmp_path, _role(f"  managed_policy_arns = [{ADMIN}, {READ}]\n"), _role()
    )

    assert findings == []
    assert exit_code == 0


def test_narrowed_inline_policy_block_scores_low(tmp_path):
    base = _role(_inline('"objects"', _allow("s3:GetObject", "s3:PutObject")))
    head = _role(_inline('"objects"', _allow("s3:GetObject")))

    findings, exit_code, _ = _compare(tmp_path, base, head)

    assert findings == [
        "[LOW score=1] boundary:iam_policy_inline:app:objects (boundary): "
        "node modified: policy_sha256, policy_statements changed, 1 grant removed"
    ]
    assert exit_code == 0


def test_widened_inline_policy_block_keeps_the_head_score(tmp_path):
    base = _role(_inline('"objects"', _allow("s3:GetObject")))
    head = _role(_inline('"objects"', EVERYTHING))

    findings, exit_code, _ = _compare(tmp_path, base, head)

    assert len(findings) == 1
    assert findings[0].startswith(
        "[HIGH score=6] boundary:iam_policy_inline:app:objects (boundary): "
        "node modified: policy_sha256, policy_statements, privileges changed"
    )
    assert exit_code == 1


def test_narrowed_trust_policy_scores_low_when_the_arguments_stay(tmp_path):
    arguments = (
        f"  managed_policy_arns = [{READ}]\n  permissions_boundary = {READ}\n"
        + _inline('"objects"', _allow("s3:GetObject"))
    )

    findings, exit_code, _ = _compare(
        tmp_path, _role(arguments, TWO_SERVICES), _role(arguments, ONE_SERVICE)
    )

    assert findings == [
        "[LOW score=1] identity:iam_role:app (identity): node modified: "
        "policy_sha256, policy_statements changed, 1 grant removed"
    ]
    assert exit_code == 0


BOUNDARY_CASES = {
    "removed": (f"  permissions_boundary = {READ}\n", ""),
    "added": ("", f"  permissions_boundary = {READ}\n"),
    "replaced": (
        f"  permissions_boundary = {READ}\n",
        f"  permissions_boundary = {ADMIN}\n",
    ),
}


@pytest.mark.parametrize(
    "base,head", BOUNDARY_CASES.values(), ids=BOUNDARY_CASES.keys()
)
def test_changed_permissions_boundary_is_reported_with_the_head_score(
    tmp_path, base, head
):
    findings, exit_code, review = _compare(tmp_path, _role(base), _role(head))

    assert findings == [
        "[MEDIUM score=4] identity:iam_role:app (identity): node modified: "
        "permissions_boundary changed, grants unchanged"
    ]
    assert exit_code == 1
    assert review.count("    - permissions_boundary: ") == bool(base) + bool(head)


def test_narrowed_trust_policy_keeps_the_head_score_when_the_boundary_is_removed(
    tmp_path,
):
    base = _role(f"  permissions_boundary = {READ}\n", TWO_SERVICES)

    findings, exit_code, _ = _compare(tmp_path, base, _role())

    assert findings == [
        "[MEDIUM score=4] identity:iam_role:app (identity): node modified: "
        "permissions_boundary, policy_sha256, policy_statements changed, "
        "1 grant removed"
    ]
    assert exit_code == 1


@pytest.mark.parametrize("first,second", UNREAD.values(), ids=UNREAD.keys())
def test_narrowed_trust_policy_keeps_the_head_score_when_unread_arguments_change(
    tmp_path, first, second
):
    findings, _, review = _compare(
        tmp_path, _role(first, TWO_SERVICES), _role(second, ONE_SERVICE)
    )
    gap = (
        "terraform.iam_policy_unresolved"
        if "dynamic" in first
        else "terraform.iam_attachment_unresolved"
    )

    assert findings == [
        "[MEDIUM score=4] identity:iam_role:app (identity): node modified: "
        "policy_sha256, policy_statements, unmodeled_policies_sha256 changed, "
        "1 grant removed",
        "[MEDIUM score=4] scan:changed_gaps: 1 part of the input that "
        f"the scan does not evaluate changed: {gap} in main.tf (app)",
    ]
    assert review.count("    - unmodeled_policies_sha256: ") == 2
