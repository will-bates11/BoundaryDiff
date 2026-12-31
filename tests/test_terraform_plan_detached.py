"""Policies that a plan takes off a role that exists.

The provider records on a role the policies that it had when it was last
read, and a plan carries that record on. It still lists a policy whose own
resource the same plan destroys.

resolved_cases/iam-detached.plan.json was written by Terraform 1.17.3 with
version 6.75.0 of the AWS provider from the directory beside it, against a
state written by hand. In that state the role app has the policies data and
pass from resources that the directory no longer holds, and ReadOnlyAccess
and by-hand from outside of the configuration.
"""

import json
from pathlib import Path

import pytest

from boundarydiff.parsers.terraform_configuration import PlanConfiguration
from boundarydiff.parsers.terraform_plan import parse_terraform_plan

CASES = Path(__file__).resolve().parent / "resolved_cases"
PLAN = CASES / "iam-detached.plan.json"
STACK = CASES / "iam-detached"

ARN = "arn:aws:iam::123456789012:policy/data"
OTHER = "arn:aws:iam::aws:policy/ReadOnlyAccess"
DOCUMENT = json.dumps(
    {"Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}]}
)
ATTACHMENT = "aws_iam_role_policy_attachment"
INLINE = "aws_iam_role_policy"
UNCONFIRMED = "terraform.plan_removal_unconfirmed"


def of_role(graph, role="identity:iam_role:app"):
    return sorted(edge.to_node for edge in graph.edges if edge.from_node == role)


# The plan that Terraform wrote.


def test_detached_policies_are_not_those_of_the_role():
    graph = parse_terraform_plan(PLAN, PlanConfiguration(STACK))

    assert of_role(graph) == [
        "boundary:iam_policy:ReadOnlyAccess",
        "boundary:iam_policy_inline:app:by-hand",
        "boundary:iam_policy_inline:by_id",
    ]
    assert graph.coverage.gaps == ()


def test_plan_alone_does_not_show_who_writes_an_inline_policy():
    """A dynamic block could have taken it over, with the same document. It
    is left out like one that is removed, and a gap says so."""
    graph = parse_terraform_plan(PLAN)

    assert of_role(graph) == [
        "boundary:iam_policy:ReadOnlyAccess",
        "boundary:iam_policy_inline:app:by-hand",
        "boundary:iam_policy_inline:by_id",
    ]
    assert [(gap.code, gap.resource) for gap in graph.coverage.gaps] == [
        (UNCONFIRMED, "aws_iam_role.app")
    ]


# One role and what the plan does to its policies.


def role(name="app", label="app", **written):
    return {
        "address": f"aws_iam_role.{label}",
        "type": "aws_iam_role",
        "name": label,
        "values": {
            "name": name,
            "managed_policy_arns": [ARN, OTHER],
            "inline_policy": [
                {"name": "pass", "policy": DOCUMENT},
                {"name": "by-hand", "policy": DOCUMENT},
            ],
        },
        "expressions": {"name": {"constant_value": name}} | written,
    }


def change(kind, before, actions=("delete",), label="gone", **more):
    return {
        "address": f"{kind}.{label}",
        "type": kind,
        "change": {"actions": list(actions), "before": before},
    } | more


def detached(role="app", arn=ARN, **options):
    return change(ATTACHMENT, {"role": role, "policy_arn": arn}, **options)


def removed(role="app", name="pass", **options):
    return change(INLINE, {"role": role, "name": name}, **options)


SOURCE = 'resource "aws_iam_role" "app" {\n  name = "app"\n%s}\n'


def scan(tmp_path, *changes, roles=None, source=SOURCE % ""):
    roles = [role()] if roles is None else roles
    document = {
        "format_version": "1.2",
        "planned_values": {
            "root_module": {
                "resources": [
                    {key: item[key] for key in ("address", "type", "name", "values")}
                    for item in roles
                ]
            }
        },
        "resource_changes": [
            *(
                {
                    "address": item["address"],
                    "type": item["type"],
                    "change": {"actions": ["no-op"], "before": item["values"]},
                }
                for item in roles
            ),
            *changes,
        ],
        "configuration": {
            "root_module": {
                "resources": [
                    {"address": item["address"], "expressions": item["expressions"]}
                    for item in roles
                ]
            }
        },
    }
    tmp_path.mkdir(exist_ok=True)
    plan = tmp_path / "plan.json"
    plan.write_text(json.dumps(document), encoding="utf-8")
    (tmp_path / "stack").mkdir(parents=True)
    (tmp_path / "stack/main.tf").write_text(source, encoding="utf-8")
    graph = parse_terraform_plan(plan, PlanConfiguration(tmp_path / "stack"))
    return graph


DATA = "boundary:iam_policy:data"
READ_ONLY = "boundary:iam_policy:ReadOnlyAccess"
PASS = "boundary:iam_policy_inline:app:pass"
BY_HAND = "boundary:iam_policy_inline:app:by-hand"
ALL = [READ_ONLY, DATA, BY_HAND, PASS]


@pytest.mark.parametrize(
    ("changes", "expected"),
    [
        ([], ALL),
        ([detached()], [READ_ONLY, BY_HAND, PASS]),
        ([removed()], [READ_ONLY, DATA, BY_HAND]),
        ([detached(), removed()], [READ_ONLY, BY_HAND]),
        ([detached(role="other"), removed(role="other")], ALL),
        ([detached(arn=f"{ARN}-2"), removed(name="pass2")], ALL),
        ([removed(name="data"), detached(arn="pass")], ALL),
    ],
    ids=[
        "nothing",
        "managed",
        "inline",
        "both",
        "other role",
        "other policies",
        "names of the other kind",
    ],
)
def test_role_keeps_what_the_plan_does_not_take_off(tmp_path, changes, expected):
    graph = scan(tmp_path, *changes)

    assert of_role(graph) == expected
    assert {node.id for node in graph.nodes} == {*expected, "identity:iam_role:app"}


@pytest.mark.parametrize(
    "actions",
    [["no-op"], ["update"], ["forget"], []],
)
def test_policy_whose_resource_is_not_only_destroyed_stays(tmp_path, actions):
    """A resource that Terraform forgets leaves its policy on the role."""
    graph = scan(tmp_path, detached(actions=actions), removed(actions=actions))

    assert of_role(graph) == ALL


@pytest.mark.parametrize("actions", [["delete", "create"], ["create", "delete"]])
def test_replaced_resource_counts_by_what_it_is_now(tmp_path, actions):
    """An attachment cannot be edited: another policy replaces the resource."""
    now = {
        "address": f"{ATTACHMENT}.gone",
        "type": ATTACHMENT,
        "name": "gone",
        "values": {"role": "app", "policy_arn": OTHER},
        "expressions": {"role": {}, "policy_arn": {}},
    }
    graph = scan(tmp_path, detached(actions=actions, label="x"), roles=[role(), now])

    assert of_role(graph) == [READ_ONLY, BY_HAND, PASS]


@pytest.mark.parametrize(
    ("policy", "stays"),
    [
        (DOCUMENT, False),
        (json.dumps(json.loads(DOCUMENT), indent=2), False),
        (DOCUMENT.replace("GetObject", "PutObject"), True),
        (None, True),
        (7, True),
    ],
)
def test_inline_policy_without_the_configuration(tmp_path, policy, stays):
    """Only the same document can be left out unseen: another one is what a
    dynamic block grants now."""
    gone = change(INLINE, {"role": "app", "name": "pass", "policy": policy})
    scan(tmp_path, gone)
    graph = parse_terraform_plan(tmp_path / "plan.json")

    assert (PASS in of_role(graph)) is stays
    assert [gap.code for gap in graph.coverage.gaps] == ([] if stays else [UNCONFIRMED])


def test_inline_policy_that_is_withheld_stays(tmp_path):
    """Neither side shows its document, so nothing shows that they agree."""
    held = role()
    held["values"]["inline_policy"] = [{"name": "pass", "policy": DOCUMENT}]
    scan(tmp_path, change(INLINE, {"role": "app", "name": "pass"}), roles=[held])
    data = json.loads((tmp_path / "plan.json").read_text(encoding="utf-8"))
    data["resource_changes"][0]["change"]["after_sensitive"] = {
        "inline_policy": [{"policy": True}]
    }
    (tmp_path / "plan.json").write_text(json.dumps(data), encoding="utf-8")

    assert PASS in of_role(parse_terraform_plan(tmp_path / "plan.json"))


def test_deposed_object_of_a_replacement_takes_nothing_off(tmp_path):
    graph = scan(tmp_path, detached(deposed="a1b2"), removed(deposed="a1b2"))

    assert of_role(graph) == ALL


@pytest.mark.parametrize(
    "before", [None, [], {}, {"role": 7, "policy_arn": [ARN], "name": ["pass"]}]
)
def test_destroyed_resource_without_its_values_takes_nothing_off(tmp_path, before):
    changes = [change(ATTACHMENT, before), change(INLINE, before)]

    assert of_role(scan(tmp_path, *changes)) == ALL


def test_policy_that_the_role_writes_itself_stays(tmp_path):
    """It moved from its own resource into the arguments of the role."""
    written = role(
        managed_policy_arns={"references": ["aws_iam_policy.data.arn"]},
        inline_policy=[{"name": {"constant_value": "pass"}}],
    )

    assert of_role(scan(tmp_path, detached(), removed(), roles=[written])) == ALL


def test_inline_policy_that_moves_into_a_dynamic_block_stays(tmp_path):
    source = SOURCE % '  dynamic "inline_policy" {\n    for_each = ["pass"]\n  }\n'
    gone = change(INLINE, {"role": "app", "name": "pass", "policy": DOCUMENT})

    assert of_role(scan(tmp_path, detached(), gone, source=source)) == [
        READ_ONLY,
        BY_HAND,
        PASS,
    ]


def test_inline_policy_of_a_role_that_the_directory_lacks_stays(tmp_path):
    source = SOURCE.replace('"app" {', '"other" {') % ""

    assert PASS in of_role(scan(tmp_path, removed(), source=source))


def test_policy_that_another_resource_attaches_is_still_related(tmp_path):
    """The resource was renamed. Its new name attaches the same policy."""
    renamed = {
        "address": f"{ATTACHMENT}.new",
        "type": ATTACHMENT,
        "name": "new",
        "values": {"role": "app", "policy_arn": ARN},
        "expressions": {"role": {}, "policy_arn": {}},
    }
    graph = scan(tmp_path, detached(), roles=[role(), renamed])

    (edge,) = [edge for edge in graph.edges if edge.to_node == DATA]
    assert [item.resource_name for item in edge.evidence] == [f"{ATTACHMENT}.new"]


def test_role_whose_name_the_plan_holds_twice_keeps_its_policies(tmp_path):
    """Two accounts can each have a role of that name."""
    graph = scan(tmp_path, detached(), removed(), roles=[role(), role(label="second")])

    assert DATA in of_role(graph)
    assert DATA in of_role(graph, "identity:iam_role:second")
    assert PASS in of_role(graph)


def test_role_that_is_named_like_a_destroyed_one_keeps_its_policies(tmp_path):
    gone = change("aws_iam_role", {"name": "app"}, label="second")

    assert of_role(scan(tmp_path, detached(), removed(), gone)) == ALL


def test_change_of_another_shape_takes_nothing_off(tmp_path):
    odd = detached() | {"type": ["aws_iam_role_policy_attachment"]}

    assert of_role(scan(tmp_path, odd)) == ALL


@pytest.mark.parametrize("name", [None, ["app"]])
def test_role_without_a_known_name_keeps_its_policies(tmp_path, name):
    unnamed = role()
    unnamed["values"]["name"] = name

    assert of_role(scan(tmp_path, detached(), removed(), roles=[unnamed])) == ALL


# The rules of a security group.

RULE = "aws_security_group_rule"
INGRESS = "aws_vpc_security_group_ingress_rule"
EGRESS = "aws_vpc_security_group_egress_rule"
PUBLIC = "0.0.0.0/0"


def inline(port=443, protocol="tcp", **peers):
    return {
        "from_port": port,
        "to_port": port,
        "protocol": protocol,
        "cidr_blocks": [],
        "ipv6_cidr_blocks": [],
        "security_groups": [],
        "prefix_list_ids": [],
        "self": False,
        "description": "",
    } | peers


def group(ingress=(), egress=(), written=None):
    return {
        "address": "aws_security_group.web",
        "type": "aws_security_group",
        "name": "web",
        "values": {
            "id": "sg-web",
            "name": "web",
            "ingress": list(ingress),
            "egress": list(egress),
        },
        "expressions": {"name": {"constant_value": "web"}} | (written or {}),
    }


def rule(kind="ingress", port=443, protocol="tcp", **peers):
    return {
        "type": kind,
        "security_group_id": "sg-web",
        "from_port": port,
        "to_port": port,
        "protocol": protocol,
        "cidr_blocks": None,
        "ipv6_cidr_blocks": None,
        "prefix_list_ids": None,
        "source_security_group_id": None,
        "self": False,
    } | peers


def single(port=443, protocol="tcp", **peers):
    return {
        "security_group_id": "sg-web",
        "from_port": port,
        "to_port": port,
        "ip_protocol": protocol,
        "cidr_ipv4": None,
        "cidr_ipv6": None,
        "prefix_list_id": None,
        "referenced_security_group_id": None,
    } | peers


STACKED = 'resource "aws_security_group" "web" {\n  name = "web"\n%s}\n'


def reasons(graph):
    return sorted(
        edge.reason
        for edge in graph.edges
        if "endpoint:public" in (edge.from_node, edge.to_node)
    )


@pytest.mark.parametrize(
    ("block", "gone"),
    [
        (inline(cidr_blocks=[PUBLIC]), change(RULE, rule(cidr_blocks=[PUBLIC]))),
        (inline(ipv6_cidr_blocks=["::/0"]), change(INGRESS, single(cidr_ipv6="::/0"))),
        (inline(cidr_blocks=[PUBLIC]), change(INGRESS, single(cidr_ipv4=PUBLIC))),
        (
            inline(0, "-1", cidr_blocks=[PUBLIC]),
            change(INGRESS, single(None, "-1", cidr_ipv4=PUBLIC)),
        ),
        (
            inline(cidr_blocks=[PUBLIC]),
            change(RULE, rule(cidr_blocks=[PUBLIC]), actions=["delete", "create"]),
        ),
        (
            inline(cidr_blocks=[PUBLIC]),
            change(INGRESS, single(cidr_ipv4=PUBLIC), actions=["update"]),
        ),
        # Rules of one port are one block.
        (
            inline(cidr_blocks=[PUBLIC], ipv6_cidr_blocks=["::/0"]),
            change(RULE, rule(cidr_blocks=[PUBLIC], ipv6_cidr_blocks=["::/0"])),
        ),
    ],
)
def test_rule_whose_resource_is_destroyed_is_gone(tmp_path, block, gone):
    source = STACKED % ""
    kept = scan(tmp_path / "a", roles=[group([block])], source=source)
    assert reasons(kept)
    graph = scan(tmp_path / "b", gone, roles=[group([block])], source=source)
    assert reasons(graph) == []
    assert graph.coverage.gaps == ()


@pytest.mark.parametrize(
    "gone",
    [
        change(RULE, rule(port=22, cidr_blocks=[PUBLIC])),
        change(RULE, rule(protocol="udp", cidr_blocks=[PUBLIC])),
        change(RULE, rule("egress", cidr_blocks=[PUBLIC])),
        change(EGRESS, single(cidr_ipv4=PUBLIC)),
        change(RULE, rule(cidr_blocks=["10.0.0.0/8"])),
        change(RULE, rule(cidr_blocks=[PUBLIC], security_group_id="sg-other")),
        change(RULE, rule(cidr_blocks=[PUBLIC]), actions=["forget"]),
        change(RULE, rule(cidr_blocks=[PUBLIC]), actions=["no-op"]),
        change(RULE, rule(cidr_blocks=[PUBLIC]), deposed="a1"),
        change(RULE, None),
        change(RULE, {"type": "ingress"}),
        change(RULE, rule(["ingress"], cidr_blocks=[PUBLIC])),
        change(RULE, rule(cidr_blocks=PUBLIC)),
        change(RULE, rule(cidr_blocks=[[PUBLIC], 7])),
        change(RULE, rule(port=[443], cidr_blocks=[PUBLIC])),
        change("aws_instance", rule(cidr_blocks=[PUBLIC])),
    ],
)
def test_rule_that_the_plan_does_not_take_off_stays(tmp_path, gone):
    block = inline(cidr_blocks=[PUBLIC])
    graph = scan(tmp_path, gone, roles=[group([block])], source=STACKED % "")
    assert len(reasons(graph)) == 1


def test_what_the_rest_of_the_block_lets_in_stays(tmp_path):
    block = inline(
        cidr_blocks=[PUBLIC, "10.0.0.0/8"], security_groups=["sg-web"], self=True
    )
    gone = change(RULE, rule(cidr_blocks=[PUBLIC]))
    graph = scan(tmp_path, gone, roles=[group([block])], source=STACKED % "")
    assert reasons(graph) == []
    assert ("boundary:web", "boundary:web") in [
        (edge.from_node, edge.to_node) for edge in graph.edges
    ]


@pytest.mark.parametrize(
    ("rest", "code"),
    [
        ({"prefix_list_ids": ["pl-1"]}, "terraform.plan_peer_unmodeled"),
        ({"security_groups": ["sg-a"]}, "terraform.security_group_peer_unresolved"),
        ({"self": True}, "terraform.plan_peer_unmodeled"),
    ],
)
def test_peer_that_the_scan_does_not_read_stays_a_gap(tmp_path, rest, code):
    block = inline(cidr_blocks=[PUBLIC], **rest)
    gone = change(RULE, rule(cidr_blocks=[PUBLIC]))
    graph = scan(tmp_path, gone, roles=[group([block])], source=STACKED % "")
    assert reasons(graph) == []
    assert code in {gap.code for gap in graph.coverage.gaps}


@pytest.mark.parametrize(
    "gone",
    [
        change(RULE, rule(self=True)),
        change(RULE, rule(source_security_group_id="sg-web")),
        change(INGRESS, single(referenced_security_group_id="sg-web")),
    ],
)
def test_rule_for_the_group_itself_is_gone(tmp_path, gone):
    """The provider writes it as self, whichever way it was made."""
    roles = [group([inline(self=True)])]
    source = STACKED % ""
    kept = scan(tmp_path / "a", roles=roles, source=source)
    assert "terraform.plan_peer_unmodeled" in {gap.code for gap in kept.coverage.gaps}
    graph = scan(tmp_path / "b", gone, roles=roles, source=source)
    assert graph.coverage.gaps == ()


def test_rule_for_another_group_or_a_prefix_list_is_gone(tmp_path):
    block = inline(security_groups=["sg-a"], prefix_list_ids=["pl-1"])
    changes = [
        change(RULE, rule(source_security_group_id="sg-a")),
        change(INGRESS, single(prefix_list_id="pl-1")),
    ]
    graph = scan(tmp_path, *changes, roles=[group([block])], source=STACKED % "")
    assert (graph.edges, graph.coverage.gaps) == ([], ())


def test_rule_that_the_group_writes_itself_stays(tmp_path):
    written = group(
        [inline(cidr_blocks=[PUBLIC])], written={"ingress": [{"from_port": {}}]}
    )
    gone = change(RULE, rule(cidr_blocks=[PUBLIC]))
    assert len(reasons(scan(tmp_path, gone, roles=[written], source=STACKED % ""))) == 1


def test_rule_that_a_dynamic_block_writes_stays(tmp_path):
    source = STACKED % '  dynamic "ingress" {\n    for_each = [443]\n  }\n'
    gone = change(RULE, rule(cidr_blocks=[PUBLIC]))
    graph = scan(
        tmp_path, gone, roles=[group([inline(cidr_blocks=[PUBLIC])])], source=source
    )
    assert len(reasons(graph)) == 1


def test_destroyed_rule_without_the_configuration_is_a_gap(tmp_path):
    gone = change(RULE, rule(cidr_blocks=[PUBLIC]))
    scan(tmp_path, gone, roles=[group([inline(cidr_blocks=[PUBLIC])])])
    graph = parse_terraform_plan(tmp_path / "plan.json")
    assert reasons(graph) == []
    assert [(gap.code, gap.resource) for gap in graph.coverage.gaps] == [
        (UNCONFIRMED, "aws_security_group.web")
    ]


# A plan without changes.


@pytest.mark.parametrize(
    "root", [{}, {"resources": []}, {"child_modules": [{"address": "module.a"}]}]
)
def test_plan_of_an_empty_configuration_is_empty(tmp_path, root):
    document = {
        "format_version": "1.2",
        "planned_values": {"root_module": root},
        "configuration": {"root_module": {}},
    }
    (tmp_path / "plan.json").write_text(json.dumps(document), encoding="utf-8")
    graph = parse_terraform_plan(tmp_path / "plan.json")
    assert (graph.nodes, graph.edges, graph.coverage.gaps) == ([], [], ())
    assert graph.coverage.status == "complete"


@pytest.mark.parametrize(
    "document",
    [
        {"format_version": "1.2"},
        {"format_version": "1.0", "values": {"root_module": {}}},
        {"format_version": "1.2", "planned_values": {}},
        {"format_version": "1.2", "planned_values": {"root_module": []}},
        {
            "format_version": "1.2",
            "planned_values": {
                "root_module": {
                    "resources": [{"address": "a.b", "type": "a", "name": "b"}]
                }
            },
        },
        {"format_version": "1.2", "resource_changes": []},
    ],
)
def test_file_that_is_no_whole_plan_is_refused(tmp_path, document):
    (tmp_path / "plan.json").write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(ValueError, match="Expected a Terraform plan"):
        parse_terraform_plan(tmp_path / "plan.json")
