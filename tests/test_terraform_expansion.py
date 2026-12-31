"""How many of a resource there are, and which ports a rule opens.

A count, a for_each or a port can stand behind a local or a variable. A
change of what they hold is a change of the access that the resource gives.
"""

import time

import pytest

from boundarydiff.diff.diff import compute_diff
from boundarydiff.diff.risk import assess_diff_risk
from boundarydiff.parsers.terraform import parse_terraform_files
from boundarydiff.parsers.terraform_expansion import UNKNOWN, Values

LB = "endpoint:aws_lb:site"
PUBLIC = f"endpoint:public->{LB}:crosses_boundary"
PORTS = "terraform.security_group_ports_unresolved"
PEER = "terraform.security_group_peer_unmodeled"


def scan(tmp_path, text, name="main.tf"):
    tmp_path.mkdir(parents=True, exist_ok=True)
    (tmp_path / name).write_text(text, encoding="utf-8")
    return parse_terraform_files(str(tmp_path))


def findings(base, head):
    risk = assess_diff_risk(compute_diff(base, head), head)
    return {item["id"]: item for item in risk["findings"]}


def balancer(expansion, label="site"):
    return (
        f'resource "aws_lb" "{label}" {{\n  {expansion}\n  name = "site"\n'
        "  internal = false\n}\n"
    )


def ids(graph):
    return {node.id for node in graph.nodes}


def reasons(graph):
    return {edge.reason for edge in graph.edges}


def gaps(graph):
    return [(gap.code, gap.resource) for gap in graph.coverage.gaps]


# The value of an expression.

DECLARED = """
variable "on" { default = true }
variable "off" { default = false }
variable "nothing" { default = null }
variable "required" { type = bool }
variable "env" { default = "dev" }
variable "none" { default = [] }
variable "two" { default = ["a", "b"] }
variable "cfg" { default = { enabled = false, size = 3, "a-b" = { deep = "x" } } }
locals {
  yes = true
  no = !local.yes
  by_variable = var.off
  text = "x${var.env}"
  loop = local.pool
  pool = local.loop
  names = { a = local.no, b = var.off }
}
"""


def value_of(expression):
    from boundarydiff.parsers.terraform import read_configuration

    text = f"{DECLARED}\nlocals {{\n  it = {expression}\n}}\n"
    values = Values([read_configuration("main.tf", text)])
    return values.of("${local.it}")


@pytest.mark.parametrize(
    ("expression", "expected"),
    [
        ("0", 0),
        ("local.yes ? 1 : 0", 1),
        ("local.no ? 1 : 0", 0),
        ("(local.no) ? 1 : (local.yes ? 2 : 3)", 2),
        ("local.no || local.yes ? 1 : 0", 1),
        ("local.yes && !local.no && 2 > 1 ? 1 : 0", 1),
        ('"a" == "b" ? 1 : 0', 0),
        ("1 != 2", True),
        ("true == 1", False),
        ("1 >= 1 && 1 <= 1 && !(1 < 1)", True),
        ("local.names.a ? 1 : 0", 0),
        ('local.names["a"] ? 1 : 0', 0),
        ("length([]) > 0 ? 1 : 0", 0),
        ("length({ a = 1, b = { c = 2 } })", 2),
        ('length(toset(["a", "a"]))', 1),
        ("length(keys({ a = 1 }))", 1),
        ("null == null", True),
        ("length([" + "1, " * 50 + "1])", 51),
        ("[] == null", False),
        ("local.no && data.x.y.on ? 1 : 0", 0),
        ("local.yes || data.x.y.on ? 1 : 0", 1),
        ("data.x.y.on ? 0 : 0", 0),
        ('["a", "b"][1]', "b"),
    ],
)
def test_expression_without_a_variable_is_certain(expression, expected):
    assert value_of(expression) == (expected, True)
    assert type(value_of(expression)[0]) is type(expected)


@pytest.mark.parametrize(
    ("expression", "expected"),
    [
        ("var.on ? 1 : 0", 1),
        ("var.off ? 1 : 0", 0),
        ("local.by_variable ? 1 : 0", 0),
        ("var.nothing != null ? 1 : 0", 0),
        ("local.names.b ? 1 : 0", 0),
        ('var.env == "prod" ? 1 : 0', 0),
        ("length(var.two)", 2),
        ("toset(var.none)", []),
        ("var.cfg.enabled ? 1 : 0", 0),
        ('var.cfg["size"]', 3),
        ('var.cfg["a-b"].deep', "x"),
    ],
)
def test_default_is_followed_and_not_certain(expression, expected):
    assert value_of(expression) == (expected, False)


@pytest.mark.parametrize(
    "expression",
    [
        "var.required ? 1 : 0",
        "var.missing",
        "local.missing",
        "local.loop ? 1 : 0",
        "local.text",
        'local.text == "xdev" ? 1 : 0',
        "data.x.y.on ? 1 : 0",
        "length(data.x.y.ids)",
        "[for name in var.two : name]",
        "{ for name in var.two : name => 1 }",
        "3 - 3",
        "var.cfg.other",
        "var.two[5]",
        "var.two[*]",
        'var.on > "a"',
        '"a" ? 1 : 0',
        "max(1, 2)",
        "length(1)",
        "length([], [])",
        "length()",
        "[] == []",
        "length(toset([data.x.y.a, data.x.y.b]))",
        "var.required == null ? 1 : 0",
        "(" * 60 + "0" + ")" * 60,
    ],
)
def test_other_expression_is_not_known(expression):
    assert value_of(expression)[0] is UNKNOWN


@pytest.mark.parametrize(
    "text", ["${1 ? }", "${)", "${(1}", "${1 1}", "a${1}", "${}", "%{ if true }"]
)
def test_text_that_is_no_expression_is_not_known(text):
    assert Values([]).of(text)[0] is UNKNOWN


def test_repeated_negation():
    # Not every version of the HCL reader takes this in a file.
    values = Values([])
    assert values.of("${!!true}") == values.of("${!!!false}") == (True, True)


def test_long_chain_and_large_expression_are_worked_out_in_time():
    chain = {f"l{n}": f"${{local.l{n + 1}}}" for n in range(3000)}
    loop = {"c": "${local.c || local.c || local.c}"}
    wide = {f"w{n}": f"${{local.w{n + 1} || local.w{n + 1}}}" for n in range(30)}
    values = Values([{"locals": [chain, wide, loop]}])
    started = time.perf_counter()

    assert values.of("${local.l0}")[0] is UNKNOWN
    assert values.of("${local.w0}")[0] is UNKNOWN
    assert values.of("${local.c}")[0] is UNKNOWN
    assert values.of("${" + "!" * 100_000 + "true}")[0] is UNKNOWN
    assert time.perf_counter() - started < 2


def test_name_that_is_declared_twice_has_no_value():
    twice = [{"locals": [{"a": 0}]}, {"locals": [{"a": 1}]}]
    assert Values(twice).of("${local.a}")[0] is UNKNOWN


# Resources that are not there.


@pytest.mark.parametrize(
    "expansion",
    [
        "count = 0",
        'count = "0"',
        "for_each = {}",
        "for_each = toset([])",
        "count = local.on ? 1 : 0",
    ],
)
def test_resource_with_no_instance_is_not_in_the_graph(tmp_path, expansion):
    off = "locals {\n  on = false\n}\n"
    base = scan(tmp_path / "a", off + balancer(expansion))
    head = scan(tmp_path / "b", off + balancer("count = 1"))

    assert ids(base) == set()
    assert gaps(base) == []
    found = findings(base, head)
    assert found[PUBLIC]["change"] == "added"
    assert found[PUBLIC]["score"] >= 6
    assert found[LB]["change"] == "added"


@pytest.mark.parametrize(
    "expansion",
    [
        "",
        "count = 2",
        "count = null",
        'for_each = { a = "b" }',
        "count = -1",
        'for_each = ""',
    ],
)
def test_resource_with_an_instance_is_in_the_graph_as_before(tmp_path, expansion):
    plain = scan(tmp_path / "a", balancer(""))
    graph = scan(tmp_path / "b", balancer(expansion))

    assert reasons(graph) == reasons(plain)
    assert [node.metadata for node in graph.nodes if node.id == LB] == [
        node.metadata for node in plain.nodes if node.id == LB
    ]


def test_attachment_that_is_switched_on_is_a_new_grant(tmp_path):
    def text(count):
        return (
            'resource "aws_iam_role" "app" {\n  name = "app"\n}\n'
            'resource "aws_iam_role_policy_attachment" "admin" {\n'
            f"  count = {count}\n  role = aws_iam_role.app.name\n"
            '  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"\n}\n'
        )

    base, head = scan(tmp_path / "a", text(0)), scan(tmp_path / "b", text(1))

    (edge,) = [
        item
        for name, item in findings(base, head).items()
        if "AdministratorAccess" in name and "->" in name
    ]
    assert "privilege=aws_managed_admin" in edge["signals"]


def test_type_that_is_not_evaluated_is_no_gap_without_an_instance(tmp_path):
    text = 'resource "aws_vpc_security_group_ingress_rule" "x" {\n  count = %s\n}\n'
    assert gaps(scan(tmp_path / "a", text % 0)) == []
    assert gaps(scan(tmp_path / "b", text % 1)) != []


# Resources that the default of a variable leaves out.


def switched(default, expansion="count = var.public ? 1 : 0"):
    return (
        f'variable "public" {{\n  default = {default}\n}}\n'
        + balancer(expansion)
        + 'resource "aws_security_group" "site" {\n'
        "  count = var.public ? 1 : 0\n"
        "  ingress {\n    from_port = 22\n    to_port = 22\n"
        '    protocol = "tcp"\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\n'
    )


def test_default_that_switches_a_resource_on_is_reported(tmp_path):
    base = scan(tmp_path / "a", switched("false"))
    head = scan(tmp_path / "b", switched("true"))

    # Another value can switch it on, so it stays in the graph and says so.
    assert LB in ids(base)
    assert {
        reason.partition(" (off by default: ")[2]
        for reason in reasons(base)
        if "off by default" in reason
    } == {"aws_lb.site, aws_security_group.site)"}
    assert not any("off by default" in reason for reason in reasons(head))
    assert gaps(base) == gaps(head) == []

    found = findings(base, head)
    assert found[PUBLIC]["score"] >= 6
    ssh = found["endpoint:public->boundary:site:crosses_boundary"]
    assert ssh["score"] >= 6
    assert "changed=instances" in found[LB]["signals"]
    assert "changed=instances" in found["boundary:site"]["signals"]


def test_one_of_two_resources_of_a_label_is_told_apart(tmp_path):
    text = switched("false", "count = 1")
    head = switched("false", "count = var.public ? 1 : 0")
    base = scan(tmp_path / "a", head)
    found = findings(base, scan(tmp_path / "b", text))

    assert found[PUBLIC]["score"] >= 6


ROLE = 'resource "aws_iam_role" "app" {\n  name = "app"\n}\n'


def attachment(label, count):
    return (
        f'resource "aws_iam_role_policy_attachment" "{label}" {{\n  count = {count}\n'
        "  role = aws_iam_role.app.name\n"
        '  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"\n}\n'
    )


@pytest.mark.parametrize("name", ["a", "z"])
def test_second_resource_that_is_there_is_not_hidden(tmp_path, name):
    off = 'variable "on" {\n  default = false\n}\n' + ROLE
    off += attachment("m", "var.on ? 1 : 0")
    base = scan(tmp_path / "a", off)
    # The same grant again, before or after the one that is left out.
    if name == "a":
        head = scan(tmp_path / "b", attachment(name, 1) + off)
    else:
        head = scan(tmp_path / "b", off + attachment(name, 1))

    (edge,) = [item for item in findings(base, head).values() if "->" in item["id"]]
    assert edge["reason"] == "IAM role policy attachment"
    assert "privilege=aws_managed_admin" in edge["signals"]


def test_acl_beside_a_policy_that_is_left_out_is_not_hidden(tmp_path):
    text = (
        'variable "open" {\n  default = false\n}\n'
        'resource "aws_s3_bucket" "b" {\n  bucket = "b"\n}\n'
        'resource "aws_s3_bucket_policy" "p" {\n  count = var.open ? 1 : 0\n'
        "  bucket = aws_s3_bucket.b.id\n  policy = jsonencode({ Statement = [{\n"
        '    Effect = "Allow", Principal = "*", Action = "s3:GetObject", '
        'Resource = "*"\n  }] })\n}\n'
    )
    acl = (
        'resource "aws_s3_bucket_acl" "a" {\n  bucket = aws_s3_bucket.b.id\n'
        '  acl = "public-read"\n}\n'
    )
    found = findings(scan(tmp_path / "a", text), scan(tmp_path / "b", text + acl))

    edge = "endpoint:public->datastore:aws_s3_bucket:b:crosses_boundary"
    assert found[edge]["score"] == 10


def test_role_of_another_directory_shows_the_unknown_expression(tmp_path):
    (tmp_path / "roles").mkdir()
    (tmp_path / "roles" / "main.tf").write_text(ROLE, encoding="utf-8")
    text = attachment("x", "var.n").replace("aws_iam_role.app.name", '"deploy"')
    graph = scan(tmp_path, text)

    (role,) = [node for node in graph.nodes if node.id == "identity:iam_role:deploy"]
    assert role.metadata["instances"] == {
        "aws_iam_role_policy_attachment.x": "count = ${var.n}"
    }


def test_switch_of_the_default_keeps_an_unchanged_scan_unchanged(tmp_path):
    first, second = (scan(tmp_path / name, switched("false")) for name in "ab")
    assert findings(first, second) == {}


def test_bucket_policy_that_is_off_by_default_says_so(tmp_path):
    text = (
        'variable "open" {\n  default = false\n}\n'
        'resource "aws_s3_bucket" "b" {\n  bucket = "b"\n}\n'
        'resource "aws_s3_bucket_policy" "b" {\n  count = var.open ? 1 : 0\n'
        "  bucket = aws_s3_bucket.b.id\n  policy = jsonencode({ Statement = [{\n"
        '    Effect = "Allow", Principal = "*", Action = "s3:GetObject", '
        'Resource = "*"\n  }] })\n}\n'
    )
    base = scan(tmp_path / "a", text)
    head = scan(tmp_path / "b", text.replace("false", "true"))

    edge = "endpoint:public->datastore:aws_s3_bucket:b:crosses_boundary"
    assert findings(base, head)[edge]["score"] == 10


# An expression that is not known.


def test_change_of_an_unknown_expression_shows_on_the_node(tmp_path):
    base = scan(tmp_path / "a", balancer("count = var.sites"))
    head = scan(tmp_path / "b", balancer("count = length(data.aws_vpcs.x.ids)"))

    (node,) = [node for node in base.nodes if node.id == LB]
    assert node.metadata["instances"] == {"aws_lb.site": "count = ${var.sites}"}
    assert not any("off by default" in reason for reason in reasons(base))
    assert findings(base, head)[LB]["signals"][-1] == "changed=instances"


@pytest.mark.parametrize("first", ["aws_iam_role.app.name", '"app"'])
def test_unknown_expression_of_a_relationship_shows_on_what_it_starts_from(
    tmp_path, first
):
    text = (
        'resource "aws_iam_role" "app" {\n  name = "app"\n}\n'
        'resource "aws_iam_role_policy_attachment" "x" {\n  for_each = var.%s\n'
        f"  role = {first}\n"
        '  policy_arn = "arn:aws:iam::1:policy/x"\n}\n'
    )
    graph = scan(tmp_path, text % "a")

    (role,) = [node for node in graph.nodes if node.id == "identity:iam_role:app"]
    assert role.metadata["instances"] == {
        "aws_iam_role_policy_attachment.x": "for_each = ${var.a}"
    }


def test_unknown_expression_shows_once_on_a_resource_with_a_node(tmp_path):
    text = ROLE + (
        'resource "aws_iam_role_policy" "p" {\n  count = var.n\n'
        "  role = aws_iam_role.app.id\n  policy = jsonencode({ Statement = [] })\n}\n"
    )
    shown = {
        node.id: node.metadata["instances"]
        for node in scan(tmp_path, text).nodes
        if "instances" in node.metadata
    }

    expression = {"aws_iam_role_policy.p": "count = ${var.n}"}
    assert shown == {"boundary:iam_policy_inline:p": expression}


def test_unknown_expression_of_a_bucket_policy_shows_on_the_bucket(tmp_path):
    text = (
        'resource "aws_s3_bucket" "b" {\n  bucket = "b"\n}\n'
        'resource "aws_s3_bucket_policy" "p" {\n  count = var.n\n'
        "  bucket = aws_s3_bucket.b.id\n  policy = jsonencode({ Statement = [{\n"
        '    Effect = "Allow", Principal = { AWS = "123456789012" }, '
        'Action = "s3:GetObject", Resource = "*"\n  }] })\n}\n'
    )
    shown = [
        node.id for node in scan(tmp_path, text).nodes if "instances" in node.metadata
    ]

    assert shown == ["datastore:aws_s3_bucket:b"]


def test_rule_with_an_unknown_expression_shows_on_its_group(tmp_path):
    text = GROUP + rule(cidr_blocks='["0.0.0.0/0"]', count="var.n")
    graph = scan(tmp_path, text)

    (group,) = [node for node in graph.nodes if node.id == "boundary:app"]
    assert group.metadata["instances"] == {
        "aws_security_group_rule.r": "count = ${var.n}"
    }


# Ports and peers of a security group rule.

GROUP = (
    'resource "aws_security_group" "app" {\n}\n'
    'resource "aws_security_group" "peer" {\n}\n'
)


def rule(**given):
    arguments = {
        "type": '"ingress"',
        "security_group_id": "aws_security_group.app.id",
        "from_port": "443",
        "to_port": "443",
        "protocol": '"tcp"',
    } | given
    body = "".join(f"  {key} = {value}\n" for key, value in arguments.items())
    return f'resource "aws_security_group_rule" "r" {{\n{body}}}\n'


FROM_PEER = {"source_security_group_id": "aws_security_group.peer.id"}


@pytest.mark.parametrize(
    "declared",
    [
        'variable "%s" {\n  default = %s\n}\n',
        "locals {\n  %s = %s\n}\n",
    ],
)
def test_ports_behind_a_name_are_compared(tmp_path, declared):
    kind = "var" if "variable" in declared else "local"

    def text(low, high, protocol):
        return (
            declared % ("low", low)
            + declared % ("high", high)
            + declared % ("protocol", f'"{protocol}"')
            + GROUP
            + rule(
                **FROM_PEER,
                from_port=f"{kind}.low",
                to_port=f"{kind}.high",
                protocol=f"{kind}.protocol",
            )
        )

    base = scan(tmp_path / "a", text(443, 443, "tcp"))
    head = scan(tmp_path / "b", text(0, 65535, "-1"))

    assert reasons(base) == {"Ingress rule ports 443-443 protocol tcp"}
    assert reasons(head) == {"Ingress rule ports 0-65535 protocol -1"}
    assert gaps(base) == gaps(head) == []


@pytest.mark.parametrize("argument", ["from_port", "to_port", "protocol"])
def test_port_that_is_not_known_is_a_gap(tmp_path, argument):
    graph = scan(tmp_path, GROUP + rule(**FROM_PEER, **{argument: "var.x"}))

    assert gaps(graph) == [(PORTS, "r")]
    (reason,) = reasons(graph)
    assert "${var.x}" in reason


def test_ports_that_are_written_or_left_out_are_no_gap(tmp_path):
    graph = scan(tmp_path, GROUP + rule(**FROM_PEER, from_port='"22"', to_port="null"))

    assert gaps(graph) == []
    assert reasons(graph) == {"Ingress rule ports 22-None protocol tcp"}


@pytest.mark.parametrize(
    "peer",
    [
        {"self": "true"},
        {"self": "var.x"},
        {"prefix_list_ids": '["pl-1"]'},
        {"prefix_list_ids": "var.lists"},
    ],
)
def test_peer_beside_a_group_that_is_not_modeled_is_a_gap(tmp_path, peer):
    separate = scan(tmp_path / "a", GROUP + rule(**FROM_PEER, **peer))
    body = "".join(f"    {key} = {value}\n" for key, value in peer.items())
    inline = scan(
        tmp_path / "b",
        'resource "aws_security_group" "peer" {\n}\n'
        'resource "aws_security_group" "app" {\n  ingress {\n    from_port = 1\n'
        '    to_port = 1\n    protocol = "tcp"\n'
        f"    security_groups = [aws_security_group.peer.id]\n{body}  }}\n}}\n",
    )

    assert gaps(separate) == [(PEER, "r")]
    assert gaps(inline) == [(PEER, "app")]
    assert len(separate.edges) == len(inline.edges) == 1


@pytest.mark.parametrize(
    "peer", [{"self": "false"}, {"prefix_list_ids": "[]"}, {"self": "null"}]
)
def test_peer_that_is_switched_off_is_no_gap(tmp_path, peer):
    assert gaps(scan(tmp_path, GROUP + rule(**FROM_PEER, **peer))) == []


def test_rule_with_that_peer_alone_is_one_gap(tmp_path):
    assert gaps(scan(tmp_path, GROUP + rule(self="true"))) == [(PEER, "r")]
