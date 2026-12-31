"""Who a security group rule lets in, and what is in a security group.

Each case is scanned as source and, where a plan says the same, as a plan."""

import json
from pathlib import Path

import pytest

from boundarydiff.diff.diff import compute_diff
from boundarydiff.diff.risk import assess_diff_risk
from boundarydiff.parsers import limits
from boundarydiff.parsers.terraform import parse_terraform_files
from boundarydiff.parsers.terraform_plan import parse_terraform_plan
from boundarydiff.policy.policy import check_policy

EXAMPLE = Path(__file__).parents[1] / "examples" / "policy.yaml"
CIDR = "terraform.security_group_cidr_unmodeled"
TARGET = "terraform.security_group_target_unresolved"
DYNAMIC = "terraform.security_group_dynamic_rule"
UNMODELED = "terraform.resource_type_unmodeled"
MEMBER = "terraform.workload_security_group_unresolved"


def scan(path, text):
    path.mkdir(parents=True, exist_ok=True)
    (path / "main.tf").write_text(text, encoding="utf-8")
    return parse_terraform_files(str(path))


def plan(path, *resources, unknown=None, written=None, sensitive=None):
    """A plan of (type, name, values). unknown and written hold what is not
    known until apply, and the configuration, by address."""
    path.mkdir(parents=True, exist_ok=True)
    planned, changes, configured = [], [], []
    for kind, name, values in resources:
        address = f"{kind}.{name}"
        head = {"address": address, "mode": "managed", "type": kind, "name": name}
        planned.append({**head, "values": values, "sensitive_values": {}})
        after = {
            "actions": ["create"],
            "before": None,
            "after": values,
            "after_unknown": (unknown or {}).get(address, {}),
            "after_sensitive": (sensitive or {}).get(address, {}),
        }
        changes.append({**head, "change": after})
        expressions = (written or {}).get(address, {})
        configured.append({**head, "expressions": expressions})
    data = {
        "format_version": "1.2",
        "planned_values": {"root_module": {"resources": planned}},
        "resource_changes": changes,
        "configuration": {"root_module": {"resources": configured}},
    }
    (path / "plan.json").write_text(json.dumps(data), encoding="utf-8")
    return parse_terraform_plan(path / "plan.json")


def gaps(graph):
    return [(gap.code, gap.resource) for gap in graph.coverage.gaps]


def relations(graph):
    return {
        (e.from_node, e.to_node): e.exposure.state.value if e.exposure else None
        for e in graph.edges
    }


def blocked(base, head):
    diff = compute_diff(base, head)
    return bool(check_policy(diff, str(EXAMPLE), assess_diff_risk(diff, head)))


def rule(*cidrs, port=22, key="cidr_blocks"):
    return {
        "from_port": port,
        "to_port": port,
        "protocol": "tcp",
        "cidr_blocks": [],
        "ipv6_cidr_blocks": [],
        "security_groups": [],
        "prefix_list_ids": [],
        "self": False,
        key: list(cidrs),
    }


def group_text(cidrs, name="web", key="cidr_blocks", extra=""):
    return f"""{extra}
resource "aws_security_group" "{name}" {{
  name = "{name}"
  ingress {{
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    {key} = {cidrs}
  }}
}}
"""


def group(name, *rules):
    values = {"id": f"sg-{name}", "name": name, "ingress": list(rules), "egress": []}
    return ("aws_security_group", name, values)


# Address ranges.

RANGES = [
    (["0.0.0.0/0"], {"endpoint:public": "public"}),
    (["0.0.0.0/1", "128.0.0.0/1"], {"endpoint:public": "public"}),
    (["0.0.0.0/0", "10.0.0.0/8"], {"endpoint:public": "public"}),
    (
        ["64.0.0.0/2", "0.0.0.0/2", "192.0.0.0/2", "128.0.0.0/2"],
        {"endpoint:public": "public"},
    ),
    (["10.0.0.0/8"], {"endpoint:cidr:10.0.0.0/8": "private"}),
    (["203.0.113.7/32"], {"endpoint:cidr:203.0.113.7/32": "unknown"}),
    (["0.0.0.0/1"], {"endpoint:cidr:0.0.0.0/1": "unknown"}),
    (
        ["10.1.0.0/16", "192.168.0.0/24"],
        {
            "endpoint:cidr:10.1.0.0/16": "private",
            "endpoint:cidr:192.168.0.0/24": "private",
        },
    ),
    (["10.0.0.0/25", "10.0.0.128/25"], {"endpoint:cidr:10.0.0.0/24": "private"}),
]


@pytest.mark.parametrize(("cidrs", "sources"), RANGES)
def test_ranges_of_a_rule(tmp_path, cidrs, sources):
    source = scan(tmp_path / "a", group_text(json.dumps(cidrs)))
    planned = plan(tmp_path / "b", group("web", rule(*cidrs)))
    for graph in (source, planned):
        assert relations(graph) == {
            (node, "boundary:web"): state for node, state in sources.items()
        }
        assert gaps(graph) == []


@pytest.mark.parametrize(
    ("cidrs", "sources"),
    [
        (["::/0"], {"endpoint:public": "public"}),
        (["::/1", "8000::/1"], {"endpoint:public": "public"}),
        (["fd00::/8"], {"endpoint:cidr:fd00::/8": "private"}),
        (["2001:db8::/32"], {"endpoint:cidr:2001:db8::/32": "unknown"}),
    ],
)
def test_ranges_of_a_rule_for_ipv6(tmp_path, cidrs, sources):
    key = "ipv6_cidr_blocks"
    source = scan(tmp_path / "a", group_text(json.dumps(cidrs), key=key))
    planned = plan(tmp_path / "b", group("web", rule(*cidrs, key=key)))
    for graph in (source, planned):
        assert relations(graph) == {
            (node, "boundary:web"): state for node, state in sources.items()
        }


def test_both_halves_of_the_internet_are_public_ingress(tmp_path):
    private = scan(tmp_path / "a", group_text('["10.0.0.0/8"]'))
    halves = scan(tmp_path / "b", group_text('["0.0.0.0/1", "128.0.0.0/1"]'))
    whole = scan(tmp_path / "c", group_text('["0.0.0.0/0"]'))
    assert blocked(private, halves)
    assert not blocked(halves, private)
    assert compute_diff(halves, whole).added_edges == []


def test_range_of_an_egress_rule(tmp_path):
    text = group_text('["10.0.0.0/8"]').replace("ingress", "egress")
    graph = scan(tmp_path, text)
    assert relations(graph) == {("boundary:web", "endpoint:cidr:10.0.0.0/8"): None}


@pytest.mark.parametrize(
    ("extra", "written", "source", "uncertain"),
    [
        ('locals { a = ["10.0.0.0/8"] }', "local.a", "10.0.0.0/8", False),
        ('locals { a = ["0.0.0.0/0"] }', "local.a", None, False),
        ('locals { a = "0.0.0.0/0" }', "[local.a]", None, False),
        ('variable "a" { default = ["0.0.0.0/0"] }', "var.a", None, True),
        ('variable "a" { default = ["10.0.0.0/8"] }', "var.a", "10.0.0.0/8", True),
        ('variable "a" { default = "10.0.0.0/8" }', "[var.a]", "10.0.0.0/8", True),
    ],
)
def test_ranges_behind_a_name(tmp_path, extra, written, source, uncertain):
    graph = scan(tmp_path, group_text(written, extra=extra))
    node = f"endpoint:cidr:{source}" if source else "endpoint:public"
    assert set(relations(graph)) == {(node, "boundary:web")}
    # Another value can be given in place of a default.
    assert gaps(graph) == ([(CIDR, "web")] if uncertain else [])


@pytest.mark.parametrize(
    "written", ["var.a", '["${var.a}/32"]', '["10.0.0.0/40"]', '["name"]', "[5]"]
)
def test_range_that_is_not_known_is_a_gap(tmp_path, written):
    extra = 'variable "a" { type = string }'
    graph = scan(tmp_path, group_text(written, extra=extra))
    assert relations(graph) == {} and gaps(graph) == [(CIDR, "web")]


def test_known_range_beside_an_unknown_one_is_kept(tmp_path):
    extra = 'variable "a" { type = string }'
    graph = scan(tmp_path, group_text('[var.a, "0.0.0.0/0"]', extra=extra))
    assert relations(graph) == {("endpoint:public", "boundary:web"): "public"}
    assert gaps(graph) == [(CIDR, "web")]


def test_default_without_a_range_is_one_gap(tmp_path):
    extra = 'variable "a" { default = [] }'
    graph = scan(tmp_path, group_text("var.a", extra=extra))
    assert relations(graph) == {} and gaps(graph) == [(CIDR, "web")]


def test_range_with_host_bits_is_the_range(tmp_path):
    graph = scan(tmp_path, group_text('["10.1.2.3/8"]'))
    assert set(relations(graph)) == {("endpoint:cidr:10.0.0.0/8", "boundary:web")}


def test_ranges_of_many_rules_are_limited(tmp_path, monkeypatch):
    monkeypatch.setattr(limits, "MAX_RELATIONSHIPS", 5)
    listed = json.dumps([f"10.{number}.0.0/24" for number in range(6)])
    with pytest.raises(ValueError, match="main.tf: security group rule web gives"):
        scan(tmp_path, group_text(listed))


# Rules that an expression gives.


@pytest.mark.parametrize("direction", ["ingress", "egress"])
@pytest.mark.parametrize(
    "expression",
    ["var.rules", "local.rules", "[for p in [80] : { from_port = p, to_port = p }]"],
)
def test_expression_for_the_rules_is_a_gap(tmp_path, direction, expression):
    text = f"""
variable "rules" {{ default = [] }}
locals {{ rules = [] }}
resource "aws_security_group" "x" {{
  name = "x"
  {direction} = {expression}
}}
"""
    graph = scan(tmp_path, group_text('["0.0.0.0/0"]') + text)
    assert gaps(graph) == [(DYNAMIC, "aws_security_group.x")]
    assert relations(graph) == {("endpoint:public", "boundary:web"): "public"}


def test_dynamic_rules_are_a_gap(tmp_path):
    text = """
resource "aws_security_group" "x" {
  dynamic "ingress" {
    for_each = [1]
    content { from_port = ingress.value }
  }
}
"""
    assert gaps(scan(tmp_path, text)) == [(DYNAMIC, "aws_security_group.x")]


def test_rules_that_are_a_list_of_objects_are_read(tmp_path):
    text = """
resource "aws_security_group" "x" {
  ingress = [{ from_port = 1, to_port = 1, protocol = "tcp", cidr_blocks = ["::/0"] }]
}
"""
    assert set(relations(scan(tmp_path, text))) == {("endpoint:public", "boundary:x")}


# Rules whose group is not resolved, and rule resources.

VARIABLE = 'variable "sg" { type = string }\n'


def open_rule(cidr, target="var.sg"):
    return f"""{VARIABLE}
resource "aws_security_group_rule" "ssh" {{
  type              = "ingress"
  from_port         = 22
  to_port           = 22
  protocol          = "tcp"
  cidr_blocks       = ["{cidr}"]
  security_group_id = {target}
}}
"""


PLACEHOLDER = "boundary:unresolved_security_group:aws_security_group_rule.ssh"


def test_public_rule_of_an_unresolved_group_is_public_ingress(tmp_path):
    base = scan(tmp_path / "a", VARIABLE)
    head = scan(tmp_path / "b", open_rule("0.0.0.0/0"))
    assert relations(head) == {("endpoint:public", PLACEHOLDER): "public"}
    assert gaps(head) == [(TARGET, "ssh")]
    assert blocked(base, head)

    values = {"type": "ingress", "security_group_id": "sg-other", **rule("0.0.0.0/0")}
    planned = plan(tmp_path / "c", ("aws_security_group_rule", "ssh", values))
    assert relations(planned) == {("endpoint:public", PLACEHOLDER): "public"}
    assert gaps(planned) == [(TARGET, "aws_security_group_rule.ssh")]


@pytest.mark.parametrize("cidr", ["10.0.0.0/8", "203.0.113.0/24"])
def test_other_rule_of_an_unresolved_group_is_a_gap_alone(tmp_path, cidr):
    graph = scan(tmp_path, open_rule(cidr))
    assert graph.nodes == [] and graph.edges == []
    assert gaps(graph) == [(TARGET, "ssh")]


@pytest.mark.parametrize(
    "beside",
    [
        "source_security_group_id = aws_security_group.web.id",
        "source_security_group_id = var.sg",
        "self = true",
        'ipv6_cidr_blocks = ["fd00::/8"]',
        "ipv6_cidr_blocks = [var.sg]",
    ],
)
def test_public_rule_of_an_unresolved_group_has_no_other_peer(tmp_path, beside):
    text = open_rule("0.0.0.0/0").replace("  type ", f"  {beside}\n  type ")
    graph = scan(tmp_path, 'resource "aws_security_group" "web" {}\n' + text)
    assert relations(graph) == {("endpoint:public", PLACEHOLDER): "public"}
    assert gaps(graph) == [(TARGET, "ssh")]


def test_egress_of_an_unresolved_group_is_a_gap_alone(tmp_path):
    graph = scan(tmp_path, open_rule("0.0.0.0/0").replace('"ingress"', '"egress"'))
    assert graph.nodes == [] and gaps(graph) == [(TARGET, "ssh")]


def test_unresolved_groups_of_two_directories_are_two(tmp_path):
    (tmp_path / "prod").mkdir(parents=True)
    (tmp_path / "prod" / "main.tf").write_text(open_rule("0.0.0.0/0"))
    graph = scan(tmp_path, open_rule("0.0.0.0/0"))
    assert {target for _, target in relations(graph)} == {
        PLACEHOLDER,
        "boundary:unresolved_security_group:prod/aws_security_group_rule.ssh",
    }


def rule_resource(direction, body):
    return f"""
resource "aws_security_group" "peer" {{ name = "peer" }}
resource "aws_security_group" "web" {{ name = "web" }}
resource "aws_vpc_security_group_{direction}_rule" "r" {{
  security_group_id = aws_security_group.web.id
  from_port   = 22
  to_port     = 22
  ip_protocol = "tcp"
  {body}
}}
"""


@pytest.mark.parametrize(
    ("body", "peer", "state"),
    [
        ('cidr_ipv4 = "0.0.0.0/0"', "endpoint:public", "public"),
        ('cidr_ipv6 = "::/0"', "endpoint:public", "public"),
        ('cidr_ipv4 = "10.0.0.0/8"', "endpoint:cidr:10.0.0.0/8", "private"),
        (
            "referenced_security_group_id = aws_security_group.peer.id",
            "boundary:peer",
            None,
        ),
    ],
)
def test_rule_resource_of_its_own(tmp_path, body, peer, state):
    ingress = scan(tmp_path / "a", rule_resource("ingress", body))
    assert relations(ingress) == {(peer, "boundary:web"): state}
    assert "ports 22-22 protocol tcp" in ingress.edges[0].reason
    egress = scan(tmp_path / "b", rule_resource("egress", body))
    assert relations(egress) == {("boundary:web", peer): None}
    for graph in (ingress, egress):
        assert gaps(graph) == [] and graph.coverage.unmodeled_resources == 0


def test_rule_resource_with_a_prefix_list_is_a_gap(tmp_path):
    graph = scan(tmp_path, rule_resource("ingress", 'prefix_list_id = "pl-1"'))
    assert gaps(graph) == [("terraform.security_group_peer_unmodeled", "r")]


# Endpoints and groups of which only what is open is read.


def eks(**block):
    lines = "\n".join(f"    {key} = {json.dumps(v)}" for key, v in block.items())
    text = f'resource "aws_eks_cluster" "c" {{\n  vpc_config {{\n{lines}\n  }}\n}}\n'
    return text, ("aws_eks_cluster", "c", {"vpc_config": [block]})


CLUSTER = "endpoint:aws_eks_cluster:c"


@pytest.mark.parametrize(
    ("block", "is_open"),
    [
        ({"endpoint_public_access": True, "public_access_cidrs": ["0.0.0.0/0"]}, True),
        (
            {
                "endpoint_public_access": True,
                "public_access_cidrs": ["0.0.0.0/1", "128.0.0.0/1"],
            },
            True,
        ),
        ({"endpoint_public_access": True}, True),
        ({"endpoint_public_access": True, "public_access_cidrs": []}, True),
        # The default of the provider.
        ({"subnet_ids": ["subnet-1"]}, True),
        (
            {"endpoint_public_access": True, "public_access_cidrs": ["10.0.0.0/8"]},
            False,
        ),
        ({"endpoint_public_access": False}, False),
        ({"endpoint_public_access": "${var.open}"}, False),
        ({"public_access_cidrs": "${var.open}"}, False),
    ],
)
def test_public_endpoint_of_a_cluster(tmp_path, block, is_open):
    text, planned = eks(**block)
    text = text.replace('"${var.open}"', "var.open")
    graphs = [scan(tmp_path / "a", 'variable "open" {}\n' + text)]
    if "${var.open}" not in block.values():
        graphs.append(plan(tmp_path / "b", planned))
    for graph in graphs:
        expected = {("endpoint:public", CLUSTER): "public"} if is_open else {}
        assert relations(graph) == expected
        assert [code for code, _ in gaps(graph)] == [UNMODELED]
        assert graph.coverage.unmodeled_resources == 1


@pytest.mark.parametrize("written", [True, False])
def test_ranges_of_a_new_cluster_that_are_not_known(tmp_path, written):
    """The provider reports the default ranges only once the cluster is there."""
    address = "aws_eks_cluster.c"
    block = {"endpoint_public_access": True}
    expressions = {"public_access_cidrs": {"references": ["x"]}} if written else {}
    graph = plan(
        tmp_path,
        ("aws_eks_cluster", "c", {"vpc_config": [block]}),
        unknown={address: {"vpc_config": [{"public_access_cidrs": True}]}},
        written={address: {"vpc_config": [expressions]}},
    )
    assert (CLUSTER in {node.id for node in graph.nodes}) is not written


@pytest.mark.parametrize(
    ("actions", "unknown", "sensitive"),
    [
        ("create", [{"endpoint_public_access": True}], None),
        ("create", [{"public_access_cidrs": True}], True),
        ("create", True, None),
        # An existing cluster keeps the ranges that it has.
        ("update", [{"public_access_cidrs": True}], None),
    ],
)
def test_cluster_of_which_more_is_not_known(tmp_path, actions, unknown, sensitive):
    values = {"vpc_config": [{}]}
    plan(
        tmp_path,
        ("aws_eks_cluster", "c", values),
        unknown={"aws_eks_cluster.c": {"vpc_config": unknown}},
        sensitive={"aws_eks_cluster.c": {"vpc_config": sensitive}},
        written={"aws_eks_cluster.c": {"vpc_config": [{}]}},
    )
    path = tmp_path / "plan.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["resource_changes"][0]["change"]["actions"] = [actions]
    path.write_text(json.dumps(data), encoding="utf-8")
    graph = parse_terraform_plan(path)
    assert graph.nodes == []
    (gap,) = graph.coverage.gaps
    assert "evaluated only in part" in gap.message


def test_function_url_of_which_the_authorization_is_sensitive(tmp_path):
    url = "aws_lambda_function_url.u"
    graph = plan(
        tmp_path,
        ("aws_lambda_function_url", "u", {"authorization_type": "NONE"}),
        sensitive={url: {"authorization_type": True}},
    )
    assert graph.nodes == []


@pytest.mark.parametrize(
    ("authorization", "is_open"), [("NONE", True), ("AWS_IAM", False)]
)
def test_function_url(tmp_path, authorization, is_open):
    text = f"""resource "aws_lambda_function_url" "u" {{
  function_name      = "admin"
  authorization_type = "{authorization}"
}}
"""
    values = {"function_name": "admin", "authorization_type": authorization}
    url = "endpoint:aws_lambda_function_url:u"
    for graph in (
        scan(tmp_path / "a", text),
        plan(tmp_path / "b", ("aws_lambda_function_url", "u", values)),
    ):
        expected = {("endpoint:public", url): "public"} if is_open else {}
        assert relations(graph) == expected
        assert gaps(graph) == [(UNMODELED, "aws_lambda_function_url.u")]


def test_rules_of_the_default_group(tmp_path):
    text = group_text('["0.0.0.0/0"]').replace(
        '"aws_security_group" "web"', '"aws_default_security_group" "d"'
    )
    _, _, values = group("d", rule("0.0.0.0/0"))
    default = "boundary:default_security_group:d"
    for graph in (
        scan(tmp_path / "a", text),
        plan(tmp_path / "b", ("aws_default_security_group", "d", values)),
    ):
        assert relations(graph) == {("endpoint:public", default): "public"}
        assert gaps(graph) == [(UNMODELED, "aws_default_security_group.d")]


def test_everything_open_blocks(tmp_path):
    base = scan(tmp_path / "a", group_text('["0.0.0.0/0"]'))
    text, _ = eks(endpoint_public_access=True)
    assert blocked(base, scan(tmp_path / "b", group_text('["0.0.0.0/0"]') + text))


# What is in a security group.

GROUPS = group_text('["0.0.0.0/0"]') + group_text('["10.0.0.0/8"]', "internal")
ADMIN = "workload:ec2:admin"
ADDRESS = "associate_public_ip_address"
PUBLIC_ADMIN = ("endpoint:public", ADMIN)


def instance(groups, public="", argument="vpc_security_group_ids"):
    address = f"associate_public_ip_address = {public}" if public else ""
    return f"""
resource "aws_instance" "admin" {{
  ami = "ami-0123"
  {address}
  {argument} = {groups}
}}
"""


WEB = "[aws_security_group.web.id]"
INTERNAL = "[aws_security_group.internal.id]"


def planned_instance(path, group_id, public):
    values = {
        "associate_public_ip_address": public,
        "vpc_security_group_ids": [group_id],
        "iam_instance_profile": "",
    }
    return plan(
        path,
        group("web", rule("0.0.0.0/0")),
        group("internal", rule("10.0.0.0/8")),
        ("aws_instance", "admin", values),
    )


def test_instance_that_becomes_reachable_blocks(tmp_path):
    base = scan(tmp_path / "a", GROUPS + instance(INTERNAL, "false"))
    head = scan(tmp_path / "b", GROUPS + instance(WEB, "true"))
    planned = [
        planned_instance(tmp_path / "c", "sg-internal", False),
        planned_instance(tmp_path / "d", "sg-web", True),
    ]
    for before, after in ((base, head), planned):
        assert relations(before)[("boundary:internal", ADMIN)] is None
        assert PUBLIC_ADMIN not in relations(before)
        assert relations(after)[PUBLIC_ADMIN] == "public"
        assert relations(after)[("boundary:web", ADMIN)] is None
        assert blocked(before, after) and not blocked(after, before)
        assert gaps(after) == []


@pytest.mark.parametrize(
    ("public", "state", "recorded"),
    [
        ("true", "public", "public"),
        ("false", None, None),
        # The subnet decides.
        ("", "unknown", None),
        ("var.open", "unknown", "unknown"),
    ],
)
def test_public_address_of_an_instance(tmp_path, public, state, recorded):
    text = 'variable "open" {}\n' + GROUPS + instance(WEB, public)
    graph = scan(tmp_path, text)
    assert relations(graph).get(PUBLIC_ADMIN) == state
    (node,) = [node for node in graph.nodes if node.id == ADMIN]
    assert node.metadata.get("public_address") == recorded


def test_rule_that_opens_the_group_of_an_instance(tmp_path):
    vm = instance(INTERNAL, "true")
    base = scan(tmp_path / "a", GROUPS + vm)
    assert PUBLIC_ADMIN not in relations(base)
    rule_text = open_rule("0.0.0.0/0", "aws_security_group.internal.id")
    assert PUBLIC_ADMIN in relations(scan(tmp_path / "b", GROUPS + vm + rule_text))


def test_rule_that_is_off_by_default_reaches_no_instance(tmp_path):
    rule_text = open_rule("0.0.0.0/0", "aws_security_group.internal.id").replace(
        "  type  ", "  count = var.on ? 1 : 0\n  type  "
    )
    text = 'variable "on" { default = false }\n' + GROUPS + instance(INTERNAL, "true")
    assert PUBLIC_ADMIN not in relations(scan(tmp_path, text + rule_text))


def test_instance_with_several_open_groups_has_one_public_relationship(tmp_path):
    two = GROUPS + group_text('["::/0"]', "other", "ipv6_cidr_blocks")
    both = "[aws_security_group.web.id, aws_security_group.other.id]"
    graph = scan(tmp_path, two + instance(both, "true"))
    (edge,) = [e for e in graph.edges if (e.from_node, e.to_node) == PUBLIC_ADMIN]
    assert "boundary:other, boundary:web" in edge.reason


@pytest.mark.parametrize(
    "groups", ['["sg-0123"]', "var.groups", "[module.sg.id]", "[data.x.y.id]"]
)
def test_group_that_cannot_be_resolved_is_a_gap(tmp_path, groups):
    text = 'variable "groups" {}\n' + instance(groups)
    assert gaps(scan(tmp_path, text)) == [(MEMBER, "admin")]


def test_planned_group_that_is_not_in_the_plan_is_a_gap(tmp_path):
    graph = planned_instance(tmp_path, "sg-other", True)
    assert gaps(graph) == [(MEMBER, "aws_instance.admin")]


def test_groups_of_a_new_instance_in_a_plan(tmp_path):
    web, vm = "aws_security_group.web", "aws_instance.admin"
    _, _, values = group("web", rule("0.0.0.0/0"))
    values.pop("id")
    resources = [
        ("aws_security_group", "web", values),
        ("aws_instance", "admin", {"associate_public_ip_address": True}),
    ]
    unknown = {
        web: {"id": True},
        vm: {"vpc_security_group_ids": True, "security_groups": True},
    }
    referred = {"references": [f"{web}.id", web]}
    listed = plan(
        tmp_path / "a",
        *resources,
        unknown=unknown,
        written={vm: {"vpc_security_group_ids": referred}},
    )
    assert PUBLIC_ADMIN in relations(listed)
    # One that lists none is in the default group.
    bare = plan(tmp_path / "b", *resources, unknown=unknown)
    assert gaps(bare) == [] and PUBLIC_ADMIN not in relations(bare)


@pytest.mark.parametrize(
    ("written", "state", "recorded"),
    [
        ({}, "unknown", None),
        ({ADDRESS: {"references": ["var.x"]}}, "unknown", "unknown"),
    ],
)
def test_address_of_a_new_instance_in_a_plan(tmp_path, written, state, recorded):
    vm = "aws_instance.admin"
    graph = plan(
        tmp_path,
        group("web", rule("0.0.0.0/0")),
        ("aws_instance", "admin", {"vpc_security_group_ids": ["sg-web"]}),
        unknown={vm: {ADDRESS: True}},
        written={vm: written},
    )
    assert relations(graph)[PUBLIC_ADMIN] == state
    (node,) = [node for node in graph.nodes if node.id == ADMIN]
    assert node.metadata.get("public_address") == recorded


def test_sensitive_groups_are_not_followed(tmp_path):
    vm = "aws_instance.admin"
    hidden = {vm: {"vpc_security_group_ids": True}}
    kind, name, values = group("web", rule("0.0.0.0/0"))
    values.pop("id")
    graph = plan(
        tmp_path,
        (kind, name, values),
        ("aws_instance", "admin", {}),
        unknown={**hidden, "aws_security_group.web": {"id": True}},
        sensitive=hidden,
        written={
            vm: {
                "vpc_security_group_ids": {
                    "references": [
                        "aws_security_group.web.id",
                        "aws_security_group.web",
                    ]
                }
            }
        },
    )
    assert ("boundary:web", ADMIN) not in relations(graph)
    assert gaps(graph) == [("terraform.plan_value_unavailable", vm)]


def test_network_of_a_function_that_is_not_known_is_a_gap(tmp_path):
    job = "aws_lambda_function.job"
    unknown = {job: {"vpc_config": True}}
    graph = plan(tmp_path, ("aws_lambda_function", "job", {}), unknown=unknown)
    assert gaps(graph) == [("terraform.plan_value_unavailable", job)]


def test_planned_instance_that_names_its_groups(tmp_path):
    values = {"security_groups": ["web"], ADDRESS: True}
    graph = plan(
        tmp_path, group("web", rule("0.0.0.0/0")), ("aws_instance", "admin", values)
    )
    assert relations(graph)[PUBLIC_ADMIN] == "public"


def test_group_that_is_listed_twice_is_one_relationship(tmp_path):
    twice = "[aws_security_group.web.id, aws_security_group.web.id]"
    values = {"vpc_security_group_ids": ["sg-web", "sg-web"]}
    for graph in (
        scan(tmp_path / "a", GROUPS + instance(twice)),
        plan(tmp_path / "b", group("web"), ("aws_instance", "admin", values)),
    ):
        ends = [(edge.from_node, edge.to_node) for edge in graph.edges]
        assert ends.count(("boundary:web", ADMIN)) == 1


def test_groups_behind_a_local(tmp_path):
    text = "locals { groups = [aws_security_group.web.id] }\n"
    graph = scan(tmp_path, GROUPS + text + instance("local.groups", "true"))
    assert PUBLIC_ADMIN in relations(graph)
    assert gaps(graph) == []


def test_group_names_that_a_plan_repeats_are_no_gap(tmp_path):
    values = {
        "vpc_security_group_ids": ["sg-web"],
        "security_groups": ["web", "elsewhere"],
    }
    graph = plan(tmp_path, group("web"), ("aws_instance", "admin", values))
    assert gaps(graph) == []
    assert ("boundary:web", ADMIN) in relations(graph)


def test_instance_that_names_its_groups(tmp_path):
    text = GROUPS + instance(
        "[aws_security_group.web.name]", "true", argument="security_groups"
    )
    assert PUBLIC_ADMIN in relations(scan(tmp_path, text))


def test_groups_of_a_load_balancer_and_a_function(tmp_path):
    text = """
resource "aws_lb" "edge" {
  internal        = true
  security_groups = [aws_security_group.web.id]
}
resource "aws_lambda_function" "job" {
  vpc_config {
    subnet_ids         = ["subnet-1"]
    security_group_ids = [aws_security_group.web.id]
  }
}
"""
    planned = [
        group("web", rule("0.0.0.0/0")),
        ("aws_lb", "edge", {"internal": True, "security_groups": ["sg-web"]}),
        (
            "aws_lambda_function",
            "job",
            {"vpc_config": [{"security_group_ids": ["sg-web"]}]},
        ),
    ]
    for graph in (
        scan(tmp_path / "a", GROUPS + text),
        plan(tmp_path / "b", *planned),
    ):
        found = relations(graph)
        assert found[("boundary:web", "endpoint:aws_lb:edge")] is None
        assert found[("boundary:web", "workload:lambda:job")] is None
        assert ("endpoint:public", "workload:lambda:job") not in found
        assert ("endpoint:public", "endpoint:aws_lb:edge") not in found


@pytest.mark.parametrize(
    ("kind", "values"),
    [
        ("aws_lb", {"internal": True, "security_groups": ["sg-other"]}),
        ("aws_alb", {"internal": True, "security_groups": ["sg-other"]}),
        (
            "aws_lambda_function",
            {"vpc_config": [{"security_group_ids": ["sg-other"]}]},
        ),
    ],
)
def test_other_resource_with_a_group_that_is_not_there(tmp_path, kind, values):
    assert gaps(plan(tmp_path, (kind, "x", values))) == [(MEMBER, f"{kind}.x")]


def test_dynamic_network_of_a_function_is_a_gap(tmp_path):
    text = """
variable "vpc" {}
resource "aws_lambda_function" "job" {
  dynamic "vpc_config" {
    for_each = var.vpc
    content { security_group_ids = [vpc_config.value] }
  }
}
"""
    assert gaps(scan(tmp_path, text)) == [(MEMBER, "job")]
