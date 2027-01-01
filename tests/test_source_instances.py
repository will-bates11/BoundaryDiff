"""What source mode reads of constructs that the scanned files write out.

An attachment with a for_each over a literal, a policy document that takes
over others, and a policy file inside of the scan say all that there is to
know. Each gives the graph of the same configuration written without it.
"""

import json
import subprocess
import time

import pytest
from typer.testing import CliRunner

from boundarydiff.cli import _build_graph, app
from boundarydiff.diff.diff import compute_diff
from boundarydiff.parsers import terraform_instances
from boundarydiff.parsers.terraform import parse_terraform_files

ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess"
READ = "arn:aws:iam::aws:policy/ReadOnlyAccess"
ROLE = """
resource "aws_iam_role" "app" {
  name = "app"
}
resource "aws_iam_role" "web" {
  name = "web"
}
"""
GROUP = """
resource "aws_security_group" "web" {
  name = "web"
}
"""


def scan(tmp_path, text, name="a", **files):
    root = tmp_path / name
    for file, content in {"main.tf": text, **files}.items():
        path = root / file.replace("__", "/")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    return parse_terraform_files(str(root))


def same(tmp_path, short, long, **files):
    """Whether two configurations give one graph, and the first has no gap."""
    left = scan(tmp_path, short, "short", **files)
    right = scan(tmp_path, long, "long", **files)
    assert left.coverage.gaps == ()

    def listed(graph):
        edges = {
            (edge.from_node, edge.to_node, edge.type, str(edge.exposure), edge.reason)
            for edge in graph.edges
        }
        nodes = {
            node.id: {
                key: value
                for key, value in (node.metadata or {}).items()
                # The hash is of the text where the source writes it out.
                if key != "policy_sha256"
            }
            for node in graph.nodes
        }
        return edges, nodes

    assert listed(left) == listed(right)
    return left


def targets(graph, source="identity:iam_role:app"):
    return sorted(edge.to_node for edge in graph.edges if edge.from_node == source)


def codes(graph):
    return sorted({gap.code for gap in graph.coverage.gaps})


def attachment(repeat, arn="each.value", role="aws_iam_role.app.name", label="x"):
    return (
        f'resource "aws_iam_role_policy_attachment" "{label}" {{\n'
        f"  {repeat}\n  role       = {role}\n  policy_arn = {arn}\n}}\n"
    )


BOTH = attachment("", f'"{ADMIN}"', label="a") + attachment("", f'"{READ}"', label="b")


# for_each and count.


@pytest.mark.parametrize(
    "repeat,arn,more",
    [
        (f'for_each = toset(["{ADMIN}", "{READ}"])', "each.value", ""),
        (f'for_each = toset(["{ADMIN}", "{READ}"])', "each.key", ""),
        (f'for_each = {{ a = "{ADMIN}", b = "{READ}" }}', "each.value", ""),
        (
            'for_each = toset(["AdministratorAccess", "ReadOnlyAccess"])',
            '"arn:aws:iam::aws:policy/${each.value}"',
            "",
        ),
        (
            "for_each = toset(local.names)",
            '"arn:aws:iam::aws:policy/${each.value}"',
            'locals {\n  names = ["AdministratorAccess", "ReadOnlyAccess"]\n}\n',
        ),
        (
            "for_each = local.all",
            "each.value.arn",
            f'locals {{\n  all = {{ a = {{ arn = "{ADMIN}" }}, '
            f'b = {{ arn = "{READ}" }} }}\n}}\n',
        ),
        (
            "for_each = local.all",
            'each.value["arn"][0]',
            f'locals {{\n  all = {{ a = {{ arn = ["{ADMIN}"] }}, '
            f'b = {{ arn = ["{READ}"] }} }}\n}}\n',
        ),
        (
            'for_each = toset(["a", "b"])',
            "local.all[each.key]",
            f'locals {{\n  all = {{ a = "{ADMIN}", b = "{READ}" }}\n}}\n',
        ),
        (
            "count = 2",
            "local.all[count.index]",
            f'locals {{\n  all = ["{ADMIN}", "{READ}"]\n}}\n',
        ),
        (
            "count = length(local.all)",
            "local.all[count.index]",
            f'locals {{\n  all = ["{ADMIN}", "{READ}"]\n}}\n',
        ),
        ("count = 2", f'count.index == 0 ? "{ADMIN}" : "{READ}"', ""),
    ],
)
def test_attachment_of_each_of_a_literal(tmp_path, repeat, arn, more):
    graph = same(tmp_path, ROLE + more + attachment(repeat, arn), ROLE + more + BOTH)

    assert targets(graph) == [
        "boundary:iam_policy:AdministratorAccess",
        "boundary:iam_policy:ReadOnlyAccess",
    ]


def test_references_of_a_map_are_followed(tmp_path):
    policy = (
        'resource "aws_iam_policy" "own" {\n  name = "own"\n'
        '  policy = jsonencode({ Statement = [{ Effect = "Allow", '
        'Action = "s3:GetObject", Resource = "*" }] })\n}\n'
    )
    repeat = "for_each = { app = aws_iam_role.app.name, web = aws_iam_role.web.name }"
    arn = "aws_iam_policy.own.arn"
    short = attachment(repeat, arn, "each.value")
    long = attachment("", arn, label="a") + attachment(
        "", arn, "aws_iam_role.web.name", "b"
    )

    graph = same(tmp_path, ROLE + policy + short, ROLE + policy + long)

    assert targets(graph) == ["boundary:iam_policy:own"]
    assert targets(graph, "identity:iam_role:web") == ["boundary:iam_policy:own"]


def test_rules_of_a_map_of_objects(tmp_path):
    rules = (
        "locals {\n  rules = {\n"
        '    http = { port = 80, from = ["0.0.0.0/0"] }\n'
        '    ssh  = { port = 22, from = ["10.0.0.0/8"] }\n  }\n}\n'
    )
    short = (
        'resource "aws_security_group_rule" "x" {\n  for_each = local.rules\n'
        '  type = "ingress"\n  security_group_id = aws_security_group.web.id\n'
        "  from_port = each.value.port\n  to_port = each.value.port\n"
        '  protocol = "tcp"\n  cidr_blocks = each.value.from\n}\n'
    )
    long = "".join(
        f'resource "aws_security_group_rule" "{label}" {{\n  type = "ingress"\n'
        "  security_group_id = aws_security_group.web.id\n"
        f"  from_port = {port}\n  to_port = {port}\n"
        f'  protocol = "tcp"\n  cidr_blocks = ["{cidr}"]\n}}\n'
        for label, port, cidr in (("a", 80, "0.0.0.0/0"), ("b", 22, "10.0.0.0/8"))
    )

    graph = same(tmp_path, GROUP + rules + short, GROUP + long)

    assert len(graph.edges) == 2


def test_members_of_a_google_project(tmp_path):
    member = (
        '"principal://iam.googleapis.com/projects/1/locations/global/'
        'workloadIdentityPools/p-1234.svc.id.goog/subject/ns/shop/sa/%s"'
    )
    text = (
        'resource "google_project_iam_member" "x" {\n'
        '  for_each = toset(["roles/owner", "roles/viewer"])\n'
        '  project = "p-1234"\n  role = each.value\n  member = %s\n}\n'
    )
    graph = scan(tmp_path, text % (member % "b"))

    assert len(graph.edges) == 2
    assert graph.coverage.gaps == ()
    assert graph.coverage.unmodeled_resources == 0
    # One instance that is not read in full keeps the gap of the resource.
    custom = (text % (member % "b")).replace("roles/viewer", "projects/p/roles/x")
    partly = scan(tmp_path, custom, "b")
    assert len(partly.edges) == 2
    assert codes(partly) == ["terraform.resource_type_unmodeled"]
    assert partly.coverage.unmodeled_resources == 1


def test_members_of_a_google_service_account(tmp_path):
    (tmp_path / "a.yaml").write_text(
        "".join(
            "---\napiVersion: v1\nkind: ServiceAccount\n"
            f"metadata: {{name: {name}, namespace: shop, annotations: "
            "{iam.gke.io/gcp-service-account: x@p-1234.iam.gserviceaccount.com}}\n"
            for name in ("one", "two")
        )
    )
    text = (
        'resource "google_service_account_iam_member" "x" {\n'
        '  for_each = toset(["one", "%s"])\n'
        '  service_account_id = "x@p-1234.iam.gserviceaccount.com"\n'
        '  role = "roles/iam.workloadIdentityUser"\n'
        '  member = "serviceAccount:p-1234.svc.id.goog[shop/${each.key}]"\n}\n'
    )
    (tmp_path / "main.tf").write_text(text % "two")
    graph = _build_graph(str(tmp_path))

    assert graph.coverage.gaps == ()
    assert graph.coverage.unmodeled_resources == 0
    (tmp_path / "main.tf").write_text(text % "three")
    assert "terraform.resource_type_unmodeled" in codes(_build_graph(str(tmp_path)))


@pytest.mark.parametrize(
    "repeat,name",
    [
        ('for_each = toset(["logs"])', "each.key"),
        ('for_each = { logs = "x" }', "each.key"),
        ("count = 1", 'count.index == 0 ? "logs" : "other"'),
    ],
)
def test_one_instance_of_any_resource_is_written_out(tmp_path, repeat, name):
    """One node stands for all instances, so the values of one can be used."""
    policy = (
        'resource "aws_iam_role_policy" "p" {\n  %s\n  role = aws_iam_role.app.id\n'
        '  policy = jsonencode({ Statement = [{ Effect = "Allow", '
        'Action = "s3:GetObject", Resource = "arn:aws:s3:::${%s}/*" }] })\n}\n'
    )
    bucket = 'resource "aws_s3_bucket" "logs" {\n  bucket = "logs"\n}\n'
    long = (policy % ("", "@")).replace("${@}", "logs")

    short = scan(tmp_path, ROLE + bucket + policy % (repeat, name), "short")
    written = scan(tmp_path, ROLE + bucket + long, "long")

    if "?" in name:
        # A conditional within a document is not worked out.
        assert short.coverage.gaps or targets(short)
    else:
        assert targets(short) == targets(written)
        assert short.coverage.gaps == ()


def test_several_instances_of_a_node_stay_one_node(tmp_path):
    text = (
        'resource "aws_iam_role_policy" "p" {\n'
        '  for_each = toset(["s3:*", "ec2:*"])\n  role = aws_iam_role.app.id\n'
        '  policy = jsonencode({ Statement = [{ Effect = "Allow", '
        'Action = each.value, Resource = "*" }] })\n}\n'
    )
    graph = scan(tmp_path, ROLE + text)

    assert targets(graph) == ["boundary:iam_policy_inline:p"]
    assert codes(graph) == ["terraform.iam_policy_unresolved"]


@pytest.mark.parametrize(
    "repeat,arn,more",
    [
        ("for_each = var.arns", "each.value", 'variable "arns" {}\n'),
        # Another value can be given in place of a default.
        (
            "for_each = toset(var.arns)",
            "each.value",
            f'variable "arns" {{\n  default = ["{ADMIN}"]\n}}\n',
        ),
        (f'for_each = toset(["{ADMIN}", var.arn])', "each.value", ""),
        (f'for_each = {{ a = "{ADMIN}", b = var.arn }}', "each.value", ""),
        ('for_each = { a = { x = "y" } }', "each.value.arn", ""),
        ('for_each = { a = { x = "y" } }', "each.value", ""),
        ('for_each = { a = "x" }', "each.value[var.part]", ""),
        ('for_each = { a = ["x"] }', "each.value.*.y", ""),
        ("for_each = { for k, v in local.all : k => v }", "each.value", ""),
        ("count = var.n", "local.all[count.index]", ""),
        (
            "count = 3",
            "local.all[count.index]",
            f'locals {{\n  all = ["{ADMIN}", "{READ}"]\n}}\n',
        ),
        (f'count = 1\n  for_each = toset(["{ADMIN}"])', "each.value", ""),
        ("count = 2", "each.value", ""),
        (
            'for_each = toset(["a"])',
            'each.key == "a" ? var.arn : "x"',
            f'variable "arn" {{\n  default = "{ADMIN}"\n}}\n',
        ),
    ],
)
def test_collection_that_is_partly_known_keeps_its_gap(tmp_path, repeat, arn, more):
    graph = scan(tmp_path, ROLE + more + attachment(repeat, arn))

    assert codes(graph) == ["terraform.iam_attachment_unresolved"]


@pytest.mark.parametrize(
    "written,read",
    [
        # Text that is no reference, and names that only look like one.
        ('"${f("each.value")}-${each.value}"', '${f("each.value")}-v'),
        ('"$${each.value}-${each.value}"', "$${each.value}-v"),
        ("aws_x.each.value", "${aws_x.each.value}"),
        ('"each.value ${each.key}"', "each.value k"),
        ('f("a\\"${each.value}")', '${f("a\\"v")}'),
        ("{ a = { b = each.value } }", {"a": {"b": "v"}}),
        ("{ (each.key) = 1 }", {"k": 1}),
        ('"%{ if each.key == "k" }x%{ endif }"', '%{ if "k" == "k" }x%{ endif }'),
        ("f({ a = each.value })", '${f({a = "v"})}'),
        ("f(aws_x.y[each.key].arn)", '${f(aws_x.y["k"].arn)}'),
        ('"${ each.key }"', "k"),
        ('each.key == "k" ? "yes" : "no"', "yes"),
    ],
)
def test_place_of_a_reference(written, read):
    from boundarydiff.parsers.terraform import _load_hcl
    from boundarydiff.parsers.terraform_expansion import Values

    content = _load_hcl(
        'resource "aws_instance" "x" {\n  for_each = { k = "v" }\n'
        f"  value = {written}\n}}\n"
    )
    ((_, found),) = terraform_instances.write_out([("m.tf", content)], Values([]))

    assert found["resource"][0]["aws_instance"]["x"]["value"] == read


@pytest.mark.parametrize(
    "value", ['"a\\"b"', '"a\\\\b"', '"a\\nb"', '"a$"', '"a%"', "null", '{ a = "b" }']
)
def test_value_that_could_read_as_something_else_is_left(value):
    from boundarydiff.parsers.terraform import _load_hcl
    from boundarydiff.parsers.terraform_expansion import Values

    content = _load_hcl(
        f'resource "aws_instance" "x" {{\n  for_each = {{ k = {value} }}\n'
        '  value = "${each.value}{var.x}"\n}\n'
    )
    ((_, found),) = terraform_instances.write_out([("m.tf", content)], Values([]))

    body = found["resource"][0]["aws_instance"]["x"]
    assert body["value"] == "${each.value}{var.x}"


def test_collection_above_the_limit_keeps_the_gap(tmp_path):
    def graph(count, name):
        names = ", ".join(
            f'"arn:aws:iam::123456789012:policy/p{i}"' for i in range(count)
        )
        return scan(tmp_path, ROLE + attachment(f"for_each = toset([{names}])"), name)

    limit = terraform_instances.MAX_INSTANCES
    assert len(targets(graph(limit, "a"))) == limit
    above = graph(limit + 1, "b")
    assert targets(above) == []
    assert codes(above) == ["terraform.iam_attachment_unresolved"]


def test_count_without_an_end_is_not_written_out(tmp_path):
    started = time.monotonic()
    graph = scan(tmp_path, ROLE + attachment("count = 1000000000", "count.index"))

    assert codes(graph) == ["terraform.iam_attachment_unresolved"]
    assert time.monotonic() - started < 10


def test_text_that_grows_with_each_instance_is_bounded(tmp_path, monkeypatch):
    monkeypatch.setattr(terraform_instances, "MAX_TEXT", 2_000)
    names = ", ".join(f'"p{i}"' for i in range(100))
    large = '"arn:aws:iam::123456789012:policy/' + "${each.value}" * 20 + '"'
    graph = scan(tmp_path, ROLE + attachment(f"for_each = toset([{names}])", large))

    assert codes(graph) == ["terraform.iam_attachment_unresolved"]


def test_change_of_the_list_names_the_policy(tmp_path):
    def graph(name, arn):
        return scan(tmp_path, ROLE + attachment(f'for_each = toset(["{arn}"])'), name)

    diff = compute_diff(graph("a", READ), graph("b", ADMIN))

    assert [edge.to_node for edge in diff.added_edges] == [
        "boundary:iam_policy:AdministratorAccess"
    ]


def test_part_that_is_null_is_not_set(tmp_path):
    rule = (
        'resource "aws_security_group_rule" "x" {\n  for_each = {\n'
        "    a = { cidr = null, group = aws_security_group.web.id }\n  }\n"
        '  type = "ingress"\n  security_group_id = aws_security_group.web.id\n'
        '  from_port = 1\n  to_port = 1\n  protocol = "tcp"\n'
        "  cidr_blocks = each.value.cidr\n"
        "  source_security_group_id = each.value.group\n}\n"
    )
    graph = scan(tmp_path, GROUP + rule)

    assert graph.coverage.gaps == ()
    assert len(graph.edges) == 1


@pytest.mark.parametrize(
    "collection",
    [
        f'{{ (var.name) = "{ADMIN}" }}',
        f'{{ a = "{ADMIN}", b = var.name }}',
        f'tomap({{ a = "{ADMIN}", b = aws_iam_policy.gone.arn }})',
    ],
)
def test_known_value_beside_one_that_is_not_known_is_read(tmp_path, collection):
    graph = scan(
        tmp_path,
        'variable "name" {}\n' + ROLE + attachment(f"for_each = {collection}"),
    )

    assert targets(graph) == ["boundary:iam_policy:AdministratorAccess"]


def test_json_syntax(tmp_path):
    body = {
        "resource": {
            "aws_iam_role": {"app": {"name": "app"}},
            "aws_iam_role_policy_attachment": {
                "x": {
                    "for_each": {"a": ADMIN, "b": READ},
                    "role": "${aws_iam_role.app.name}",
                    "policy_arn": "${each.value}",
                }
            },
        }
    }
    graph = scan(tmp_path, "", **{"x.tf.json": json.dumps(body)})

    assert len(targets(graph)) == 2
    assert graph.coverage.gaps == ()


def test_instance_switched_on_by_a_default_keeps_its_gap(tmp_path):
    """Another value of the variable can name another policy."""
    text = (
        'variable "wide" {\n  default = true\n}\n'
        + ROLE
        + attachment(f'for_each = var.wide ? toset(["{ADMIN}"]) : toset([])')
    )

    assert codes(scan(tmp_path, text)) == ["terraform.iam_attachment_unresolved"]


def test_block_for_one_instance_of_a_bucket_is_not_one_for_all(tmp_path):
    """The bucket has one node for both, and the other one stays open."""
    text = (
        'resource "aws_s3_bucket" "b" {\n  for_each = toset(["x", "y"])\n'
        "  bucket = each.key\n}\n"
        'resource "aws_s3_bucket_policy" "b" {\n  for_each = aws_s3_bucket.b\n'
        "  bucket = each.value.id\n"
        '  policy = jsonencode({ Statement = [{ Effect = "Allow", Principal = "*", '
        'Action = "s3:GetObject", Resource = "*" }] })\n}\n'
        'resource "aws_s3_bucket_public_access_block" "b" {\n'
        '  for_each = toset(["x"])\n  bucket = aws_s3_bucket.b[each.key].id\n'
        "  restrict_public_buckets = true\n  block_public_policy = true\n"
        "  block_public_acls = true\n  ignore_public_acls = true\n}\n"
    ).replace("each.value.id", "aws_s3_bucket.b[each.key].id")
    graph = scan(tmp_path, text)

    (edge,) = [item for item in graph.edges if item.from_node == "endpoint:public"]
    assert str(edge.exposure) != "private"
    assert graph.coverage.gaps


# Documents that take over others.


def document(name, *statements, **merged):
    lists = "".join(
        f"  {key} = [{', '.join(value)}]\n" for key, value in merged.items()
    )
    blocks = "".join(
        "  statement {\n"
        + (f'    sid = "{sid}"\n' if sid else "")
        + f'    actions = ["{action}"]\n    resources = ["*"]\n  }}\n'
        for sid, action in statements
    )
    return f'data "aws_iam_policy_document" "{name}" {{\n{lists}{blocks}}}\n'


def reference(name):
    return f"data.aws_iam_policy_document.{name}.json"


USE = (
    'resource "aws_iam_policy" "p" {\n  name = "p"\n'
    f"  policy = {reference('all')}\n}}\n"
)


def statements(graph, node="boundary:iam_policy:p"):
    (found,) = [item for item in graph.nodes if item.id == node]
    recorded = (found.metadata or {}).get("policy_statements")
    return recorded and [(item.get("Sid"), item["Action"]) for item in recorded]


def test_source_documents_are_taken_over_and_overridden(tmp_path):
    text = (
        document("one", ("A", "s3:Get*"), (None, "logs:Put*"))
        + document("two", ("B", "ec2:Describe*"))
        + document(
            "all",
            ("A", "s3:List*"),
            ("C", "sqs:Send*"),
            source_policy_documents=[reference("one"), reference("two")],
            override_policy_documents=[reference("last")],
        )
        + document("last", ("C", "iam:PassRole"), (None, "logs:Put*"))
        + USE
    )
    graph = scan(tmp_path, text)

    assert graph.coverage.gaps == ()
    assert statements(graph) == [
        ("A", ["s3:List*"]),
        (None, ["logs:Put*"]),
        ("B", ["ec2:Describe*"]),
        ("C", ["iam:PassRole"]),
        (None, ["logs:Put*"]),
    ]


def test_documents_of_documents_and_written_out_ones(tmp_path):
    text = (
        document("one", ("A", "s3:Get*"))
        + document("two", source_policy_documents=[reference("one")])
        + document(
            "all",
            source_policy_documents=[
                reference("two"),
                'jsonencode({ Statement = { Sid = "J", Effect = "Allow", '
                'Action = "sqs:*", Resource = "*" } })',
                'file("${path.module}/p.json")',
            ],
        )
        + USE
    )
    body = {"Statement": [{"Effect": "Allow", "Action": "sns:*", "Resource": "*"}]}
    graph = scan(tmp_path, text, **{"p.json": json.dumps(body)})

    assert graph.coverage.gaps == ()
    assert statements(graph) == [("A", ["s3:Get*"]), ("J", "sqs:*"), (None, "sns:*")]


def test_change_of_a_document_that_is_taken_over_is_a_change(tmp_path):
    def graph(name, action):
        text = (
            document("one", ("A", action))
            + document("all", source_policy_documents=[reference("one")])
            + USE
        )
        return scan(tmp_path, text, name)

    diff = compute_diff(graph("a", "s3:Get*"), graph("b", "s3:*"))

    assert [node.id for node in diff.added_nodes] == ["boundary:iam_policy:p"]


@pytest.mark.parametrize(
    "text",
    [
        # One that is not in the directory, or that is a variable.
        document("all", source_policy_documents=[reference("gone")]),
        document("all", ("A", "s3:*"), override_policy_documents=["var.more"]),
        document("all", source_policy_documents=["jsonencode([1])"]),
        document("all", source_policy_documents=['jsonencode({ Version = "x" })']),
        # The provider reads the name of an element in any case.
        document(
            "all",
            source_policy_documents=[
                'jsonencode({ Statement = [{ sid = "A", Effect = "Allow" }] })'
            ],
        ),
        document("one", ("B", "s3:*"))
        + document(
            "all",
            ("A", "s3:*"),
            ("A", "ec2:*"),
            source_policy_documents=[reference("one")],
        ),
        # Another value can be given in place of a default.
        'variable "all" {\n  default = [<<EOT\n'
        + json.dumps({"Statement": [{"Effect": "Allow", "Action": "s3:*"}]})
        + "\nEOT\n  ]\n}\n"
        + document("all", ("A", "s3:*")).replace(
            "  statement", "  source_policy_documents = var.all\n  statement", 1
        ),
        document("all", source_policy_documents=["jsonencode({ Statement = [1] })"]),
        document("all", ("A", "s3:*")).replace(
            "  statement", "  source_policy_documents = var.all\n  statement", 1
        ),
        # Each other.
        document("all", source_policy_documents=[reference("one")])
        + document("one", source_policy_documents=[reference("all")]),
        document("all", source_policy_documents=[reference("all")]),
        # Terraform refuses two statements of one name in the sources.
        document("one", ("A", "s3:*"))
        + document("two", ("A", "ec2:*"))
        + document("all", source_policy_documents=[reference("one"), reference("two")]),
        # A name that is not known can be the name of another.
        document("one", ("${var.sid}", "s3:*"))
        + document("all", ("A", "ec2:*"), override_policy_documents=[reference("one")]),
        document("all", source_policy_documents=["module.x.json"]),
    ],
)
def test_document_that_is_partly_known_keeps_its_gap(tmp_path, text):
    graph = scan(tmp_path, text + USE)

    assert codes(graph) == ["terraform.iam_policy_unresolved"]
    assert statements(graph) is None


def test_documents_that_double_each_other_end_in_time(tmp_path):
    text = document("d0", (None, "s3:Get*"))
    for i in range(1, 60):
        before = reference(f"d{i - 1}")
        text += document(f"d{i}", source_policy_documents=[before, before])
    text += document("all", source_policy_documents=[reference("d59")]) + USE
    started = time.monotonic()
    graph = scan(tmp_path, text)

    assert codes(graph) == ["terraform.iam_policy_unresolved"]
    assert time.monotonic() - started < 20


def test_long_chain_of_documents_is_read(tmp_path):
    text = document("d0", (None, "s3:Get*"))
    for i in range(1, 2000):
        text += document(f"d{i}", source_policy_documents=[reference(f"d{i - 1}")])
    text += document("all", source_policy_documents=[reference("d1999")]) + USE

    assert statements(scan(tmp_path, text)) == [(None, ["s3:Get*"])]


# Policy files.

WIDE = {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}


def inline(policy):
    return (
        'resource "aws_iam_role_policy" "p" {\n  role = aws_iam_role.app.id\n'
        f"  policy = {policy}\n}}\n"
    )


@pytest.mark.parametrize("path", ["p.json", "sub/p.json", "./p.json"])
def test_policy_file_is_read(tmp_path, path):
    short = ROLE + inline(f'file("${{path.module}}/{path}")')
    long = ROLE + inline(f"jsonencode({json.dumps(WIDE)})")
    files = {"p.json": json.dumps(WIDE), "sub__p.json": json.dumps(WIDE)}

    graph = same(tmp_path, short, long, **files)

    (node,) = [n for n in graph.nodes if n.id == "boundary:iam_policy_inline:p"]
    assert node.metadata["privileges"] == ["all_actions"]


def test_policy_file_above_its_directory_is_read(tmp_path):
    text = ROLE + inline('file("${path.module}/../../shared/p.json")')
    files = {"stacks__app__main.tf": text, "shared__p.json": json.dumps(WIDE)}
    graph = scan(tmp_path, "", **files)

    assert graph.coverage.gaps == ()


def test_change_of_a_policy_file_is_a_change_of_the_policy(tmp_path):
    text = ROLE + inline('file("${path.module}/p.json")')
    narrow = json.dumps(WIDE).replace('"Action": "*"', '"Action": "s3:Get*"')
    base = scan(tmp_path, text, "a", **{"p.json": narrow})
    head = scan(tmp_path, text, "b", **{"p.json": json.dumps(WIDE)})

    assert [node.id for node in compute_diff(base, head).added_nodes] == [
        "boundary:iam_policy_inline:p"
    ]


def test_change_of_the_rest_of_a_policy_file_is_a_change(tmp_path):
    text = ROLE + inline('file("${path.module}/p.json")')
    hashes = set()
    for version in ("2008-10-17", "2012-10-17"):
        body = json.dumps({"Version": version, **WIDE})
        graph = scan(tmp_path, text, version, **{"p.json": body})
        (node,) = [n for n in graph.nodes if n.id == "boundary:iam_policy_inline:p"]
        hashes.add(node.metadata["policy_sha256"])

    assert len(hashes) == 2


def test_variable_of_iam_in_a_file_is_no_reference(tmp_path):
    """The text of a file is no template, and source writes it with an escape."""
    resource = "arn:aws:s3:::home/%s{aws:username}/*"
    body = json.dumps(WIDE).replace('"Resource": "*"', f'"Resource": "{resource}"')
    short = ROLE + inline('file("${path.module}/p.json")')
    long = ROLE + inline("<<EOT\n" + body % "$$" + "\nEOT")

    same(tmp_path, short, long, **{"p.json": body % "$"})


@pytest.mark.parametrize(
    "policy",
    [
        'file("${path.module}/gone.json")',
        'file("${path.module}/../outside.json")',
        # A way back out of a directory, which can be a link.
        'file("${path.module}/sub/../p.json")',
        'file("${path.module}/bad.json")',
        'file("${path.module}/list.json")',
        # A path from where Terraform runs, which the source does not say.
        'file("p.json")',
        'file("${path.root}/p.json")',
        'file("${path.module}/${var.name}.json")',
        'templatefile("${path.module}/p.json", {})',
        'replace(file("${path.module}/p.json"), "a", "b")',
    ],
)
def test_file_that_is_not_read_keeps_the_gap(tmp_path, policy):
    (tmp_path / "outside.json").write_text(json.dumps(WIDE))
    files = {"p.json": json.dumps(WIDE), "bad.json": "{", "list.json": "[]"}
    graph = scan(tmp_path, ROLE + inline(policy), **files)

    assert codes(graph) == ["terraform.iam_policy_unresolved"]
    (node,) = [n for n in graph.nodes if n.id == "boundary:iam_policy_inline:p"]
    assert set(node.metadata) == {"policy_sha256"}


def test_file_behind_a_link_or_an_excluded_path_is_not_read(tmp_path):
    text = ROLE + inline('file("${path.module}/held/p.json")')
    scan(tmp_path, text, "a", **{"held__p.json": json.dumps(WIDE)})
    out = tmp_path / "out"
    result = CliRunner().invoke(
        app,
        ["scan", "--path", str(tmp_path / "a"), "--out", str(out)]
        + ["--exclude", "held/"],
    )
    assert result.exit_code == 0, result.output
    assert "terraform.iam_policy_unresolved" in (out / "boundaries.json").read_text()

    target = tmp_path / "secret.json"
    target.write_text(json.dumps(WIDE))
    (tmp_path / "b" / "held").mkdir(parents=True)
    try:
        (tmp_path / "b" / "held" / "p.json").symlink_to(target)
    except OSError:
        pytest.skip("links need a right that this user does not have")
    assert "terraform.iam_policy_unresolved" in codes(scan(tmp_path, text, "b"))


def test_policy_file_of_a_commit_is_read(tmp_path):
    root = tmp_path / "a"
    scan(
        tmp_path,
        ROLE + inline('file("${path.module}/p.json")'),
        **{"p.json": json.dumps(WIDE)},
    )

    def git(*arguments):
        subprocess.run(
            ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid"]
            + ["-C", str(root), *arguments],
            check=True,
            capture_output=True,
        )

    git("init", "-q")
    git("add", ".")
    git("commit", "-q", "-m", "x")
    (root / "p.json").write_text("{")
    out = tmp_path / "out"
    result = CliRunner().invoke(
        app, ["scan", "--path", str(root), "--ref", "HEAD", "--out", str(out)]
    )

    assert result.exit_code == 0, result.output
    graph = json.loads((out / "boundaries.json").read_text())
    (node,) = [n for n in graph["nodes"] if n["id"] == "boundary:iam_policy_inline:p"]
    assert node["metadata"]["privileges"] == ["all_actions"]


def test_file_named_by_an_instance(tmp_path):
    text = (
        'resource "aws_iam_role_policy" "p" {\n  for_each = toset(["p"])\n'
        "  role = aws_iam_role.app.id\n"
        '  policy = file("${path.module}/${each.key}.json")\n}\n'
    )
    graph = scan(tmp_path, ROLE + text, **{"p.json": json.dumps(WIDE)})

    assert graph.coverage.gaps == ()
