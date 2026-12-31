"""A resource that only gets another address is the same resource."""

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from boundarydiff.cli import app, merge_graphs
from boundarydiff.diff.diff import compute_diff
from boundarydiff.diff.risk import assess_diff_risk
from boundarydiff.model.artifacts import load_object, read_diff, read_graph
from boundarydiff.model.boundary import (
    BoundaryGraph,
    Edge,
    EdgeType,
    Moved,
    Node,
    NodeType,
)
from boundarydiff.parsers.terraform import parse_terraform_files
from boundarydiff.parsers.terraform_plan import parse_terraform_plan
from boundarydiff.render.json import render_json

EXAMPLE_POLICY = Path(__file__).resolve().parents[1] / "examples" / "policy.yaml"
GROUP = """
resource "aws_security_group" "%s" {
  name = "web"
  ingress {
    from_port   = %d
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["%s"]
  }
}
"""
MOVED = "moved {\n  from = %s\n  to   = %s\n}\n"
WEB_TO_EDGE = MOVED % ("aws_security_group.web", "aws_security_group.edge")


def group(label="web", port=22, source="0.0.0.0/0"):
    return GROUP % (label, port, source)


def scan(root, files):
    if isinstance(files, str):
        files = {"main.tf": files}
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return merge_graphs([parse_terraform_files(str(root))])


def compared(tmp_path, base, head):
    return compute_diff(scan(tmp_path / "base", base), scan(tmp_path / "head", head))


def changes(diff):
    nodes = diff.added_nodes + diff.removed_nodes
    edges = diff.added_edges + diff.removed_edges
    return sorted(
        {node.id for node in nodes}
        | {f"{edge.from_node}->{edge.to_node}" for edge in edges}
    )


def renames(diff):
    return [(item.from_node, item.to_node) for item in diff.moved]


def test_group_with_another_label_is_no_change(tmp_path):
    diff = compared(tmp_path, group(), group("edge") + WEB_TO_EDGE)

    assert changes(diff) == []
    (item,) = diff.moved
    assert (item.from_address, item.to_address) == (
        "aws_security_group.web",
        "aws_security_group.edge",
    )
    assert renames(diff) == [("boundary:web", "boundary:edge")]
    assert assess_diff_risk(diff)["findings"] == []


def test_without_a_moved_block_it_is_another_group(tmp_path):
    diff = compared(tmp_path, group(), group("edge"))

    assert "boundary:edge" in changes(diff) and "boundary:web" in changes(diff)
    assert diff.moved == []


def test_rename_that_widens_access_is_a_finding(tmp_path):
    base = group(source="10.0.0.0/8")
    diff = compared(tmp_path, base, group("edge") + WEB_TO_EDGE)

    added = [(edge.from_node, edge.to_node) for edge in diff.added_edges]
    assert ("endpoint:public", "boundary:edge") in added
    assert "boundary:edge" not in {node.id for node in diff.added_nodes}
    assert any(
        finding["severity"] == "critical"
        for finding in assess_diff_risk(diff)["findings"]
    )


@pytest.mark.parametrize(
    ("base", "head"),
    [
        # The old one is still there, so the new one is another one.
        (group(), group() + group("edge") + WEB_TO_EDGE),
        (group(), {"a.tf": group("edge") + WEB_TO_EDGE, "b.tf": group()}),
        # What still has a block without an instance is not moved either.
        (
            group(),
            group("edge")
            + WEB_TO_EDGE
            + 'resource "aws_security_group" "web" {\n  count = 0\n}\n',
        ),
        # The base has nothing under the old address.
        (group("other"), group("other") + group("edge") + WEB_TO_EDGE),
        # Nothing says which of the two the old one became.
        (
            group(),
            group("edge")
            + group("edge2")
            + WEB_TO_EDGE
            + MOVED % ("aws_security_group.web", "aws_security_group.edge2"),
        ),
        # Another type is another resource.
        (group(), group("edge") + MOVED % ("aws_vpc.web", "aws_security_group.edge")),
        (group(), group("edge") + MOVED % ("var.web", "aws_security_group.edge")),
        (group(), group("edge") + "moved {\n  to = aws_security_group.edge\n}\n"),
        # The addresses of another directory.
        (group(), {"main.tf": group("edge"), "m/main.tf": WEB_TO_EDGE}),
    ],
)
def test_block_that_does_not_show_a_rename_hides_nothing(tmp_path, base, head):
    diff = compared(tmp_path, base, head)

    assert "endpoint:public->boundary:edge" in changes(diff)
    assert diff.moved == []


def test_two_into_one_hide_nothing(tmp_path):
    head = (
        group("edge")
        + WEB_TO_EDGE
        + MOVED % ("aws_security_group.old", "aws_security_group.edge")
    )
    diff = compared(tmp_path, group() + group("old"), head)

    assert diff.moved == []
    assert "endpoint:public->boundary:edge" in changes(diff)


def test_block_that_stays_in_the_files_changes_nothing_later(tmp_path):
    head = group("edge") + WEB_TO_EDGE
    diff = compared(tmp_path, head, head)

    assert changes(diff) == [] and diff.moved == []


def test_address_that_is_used_again_after_a_move(tmp_path):
    """A later group under the old label is a new one."""
    head = group("edge") + group() + WEB_TO_EDGE
    diff = compared(tmp_path, group("edge") + WEB_TO_EDGE, head)

    assert "endpoint:public->boundary:web" in changes(diff)


@pytest.mark.parametrize("known", ["a", "b"])
def test_chain_of_moves(tmp_path, known):
    chain = "".join(
        MOVED % (f"aws_security_group.{one}", f"aws_security_group.{two}")
        for one, two in ("ab", "bc")
    )
    diff = compared(tmp_path, group(known), group("c") + chain)

    assert changes(diff) == []
    assert renames(diff) == [(f"boundary:{known}", "boundary:c")]


def test_circle_of_moves_ends(tmp_path):
    circle = "".join(
        MOVED % (f"aws_security_group.{one}", f"aws_security_group.{two}")
        for one, two in ("ab", "bc", "ca")
    )
    diff = compared(tmp_path, group("x"), group("c") + circle)
    assert "endpoint:public->boundary:c" in changes(diff)


@pytest.mark.parametrize(
    ("before", "after"),
    [
        ("aws_security_group.web[0]", "aws_security_group.edge"),
        ("aws_security_group.web", 'aws_security_group.edge["a.b"]'),
    ],
)
def test_instance_keys(tmp_path, before, after):
    diff = compared(tmp_path, group(), group("edge") + MOVED % (before, after))
    assert changes(diff) == []


def test_json_syntax(tmp_path):
    body = {
        "resource": {"aws_security_group": {"edge": {"name": "web"}}},
        "moved": [{"from": "aws_security_group.web", "to": "aws_security_group.edge"}],
    }
    base = 'resource "aws_security_group" "web" {\n  name = "web"\n}\n'
    diff = compared(tmp_path, base, {"main.tf.json": json.dumps(body)})

    assert changes(diff) == []
    assert renames(diff) == [("boundary:web", "boundary:edge")]


ROLE = """
resource "aws_iam_role" "%(role)s" {
  name               = "app"
  assume_role_policy = jsonencode({ Statement = [{
    Effect = "Allow", Action = "sts:AssumeRole", Principal = { AWS = "*" } }] })
  inline_policy {
    name   = "pass"
    policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }] })
  }
}
resource "aws_iam_policy" "%(policy)s" {
  name   = "p"
  policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "s3:*", Resource = "*" }] })
}
resource "aws_iam_role_policy_attachment" "a" {
  role       = aws_iam_role.%(role)s.name
  policy_arn = aws_iam_policy.%(policy)s.arn
}
resource "aws_iam_role_policy" "%(own)s" {
  role   = aws_iam_role.%(role)s.id
  policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "iam:*", Resource = "*" }] })
}
resource "aws_iam_instance_profile" "%(profile)s" {
  role = aws_iam_role.%(role)s.name
}
resource "aws_instance" "%(vm)s" {
  iam_instance_profile        = aws_iam_instance_profile.%(profile)s.name
  vpc_security_group_ids      = [aws_security_group.%(group)s.id]
  associate_public_ip_address = true
}
resource "aws_lambda_function" "%(fn)s" {
  role = aws_iam_role.%(role)s.arn
}
resource "aws_ecs_task_definition" "%(task)s" {
  task_role_arn = aws_iam_role.%(role)s.arn
}
resource "aws_s3_bucket" "%(bucket)s" {
  bucket = "ledger"
}
resource "aws_db_instance" "%(db)s" {
  publicly_accessible    = true
  vpc_security_group_ids = [aws_security_group.%(group)s.id]
}
resource "aws_lb" "%(lb)s" {
  security_groups = [aws_security_group.%(group)s.id]
}
"""
TYPES = {
    "role": "aws_iam_role",
    "policy": "aws_iam_policy",
    "own": "aws_iam_role_policy",
    "profile": "aws_iam_instance_profile",
    "vm": "aws_instance",
    "fn": "aws_lambda_function",
    "task": "aws_ecs_task_definition",
    "bucket": "aws_s3_bucket",
    "db": "aws_db_instance",
    "lb": "aws_lb",
    "group": "aws_security_group",
}


def everything(prefix=""):
    labels = {key: f"{prefix}{key}" for key in TYPES}
    # AWS has a managed policy of this name, which gives the node another ID.
    labels["policy"] = "AdministratorAccess" if prefix else "policy"
    return ROLE % labels + group(labels["group"])


def every_move(prefix):
    names = {key: f"{prefix}{key}" for key in TYPES} | {"policy": "AdministratorAccess"}
    return "".join(
        MOVED % (f"{kind}.{key}", f"{kind}.{names[key]}") for key, kind in TYPES.items()
    )


def test_every_type_keeps_what_it_is_related_to(tmp_path):
    base = scan(tmp_path / "base", everything())
    head = scan(tmp_path / "head", everything("new_") + every_move("new_"))
    diff = compute_diff(base, head)

    assert changes(diff) == []
    assert {kind for kind in TYPES} <= {
        item.from_address.partition(".")[2] for item in diff.moved
    }
    # And back, which has the other policy name on the other side.
    back = "".join(
        MOVED % (f"{kind}.{new}", f"{kind}.{key}")
        for key, kind in TYPES.items()
        for new in ["AdministratorAccess" if key == "policy" else f"new_{key}"]
    )
    returned = scan(tmp_path / "back", everything() + back)
    assert changes(compute_diff(head, returned)) == []


@pytest.mark.parametrize("name", ["role", "group", "vm", "db"])
def test_each_type_without_its_block_shows(tmp_path, name):
    moves = every_move("new_").split("moved {")
    left = "moved {".join(
        part for part in moves if f"{TYPES[name]}.{name}\n" not in part
    )
    diff = compared(tmp_path, everything(), everything("new_") + left)
    assert changes(diff)


CALL = 'module "%s" {\n  source = "%s"\n}\n'


@pytest.mark.parametrize(
    ("base", "head", "expected"),
    [
        # Into a module, out of it, and from one module to another.
        (
            {"main.tf": group()},
            {
                "main.tf": CALL % ("net", "./modules/net")
                + MOVED
                % ("aws_security_group.web", "module.net.aws_security_group.web"),
                "modules/net/main.tf": group(),
            },
            ("boundary:web", "boundary:modules/net/web"),
        ),
        (
            {"main.tf": CALL % ("net", "./net"), "net/main.tf": group()},
            {
                "main.tf": CALL % ("net", "./net")
                + group("edge")
                + MOVED
                % ('module.net["a"].aws_security_group.web', "aws_security_group.edge"),
                "net/main.tf": 'variable "x" {}\n',
            },
            ("boundary:net/web", "boundary:edge"),
        ),
        # Within a module that the root calls.
        (
            {"net/main.tf": group()},
            {"net/main.tf": group("edge") + WEB_TO_EDGE},
            ("boundary:net/web", "boundary:net/edge"),
        ),
    ],
)
def test_moves_between_directories(tmp_path, base, head, expected):
    diff = compared(tmp_path, base, head)
    assert changes(diff) == []
    assert renames(diff) == [expected]


@pytest.mark.parametrize(
    "call",
    [
        "",
        CALL % ("net", "terraform-aws-modules/net/aws"),
        CALL % ("net", "../../outside"),
        'module "net" {\n  version = "1"\n}\n',
    ],
)
def test_module_that_is_not_in_the_scan(tmp_path, call):
    head = {
        "main.tf": call
        + MOVED % ("aws_security_group.web", "module.net.aws_security_group.web"),
        "net/main.tf": group(),
    }
    diff = compared(tmp_path, {"main.tf": group()}, head)
    assert "endpoint:public->boundary:net/web" in changes(diff)


def test_name_that_changes_with_the_label_is_a_change(tmp_path):
    """The name of an inline policy is not its label."""
    text = (
        'resource "aws_iam_role" "r" {\n  name = "r"\n}\n'
        'resource "aws_iam_role_policy" "%s" {\n  name = "%s"\n'
        "  role = aws_iam_role.r.id\n  policy = jsonencode({ Statement = [] })\n}\n"
    )
    moved = MOVED % ("aws_iam_role_policy.a", "aws_iam_role_policy.b")
    base = text % ("a", "one")
    same = compared(tmp_path / "x", base, text % ("b", "one") + moved)
    other = compared(tmp_path / "y", base, text % ("b", "two") + moved)

    assert changes(same) == []
    assert changes(other) == ["boundary:iam_policy_inline:b"]


def test_condition_of_a_renamed_resource(tmp_path):
    def optional(label):
        return 'variable "on" {\n  default = false\n}\n' + group(label).replace(
            'name = "web"', "count = var.on ? 1 : 0"
        )

    diff = compared(tmp_path, optional("web"), optional("edge") + WEB_TO_EDGE)
    assert changes(diff) == []


def test_group_lists_follow_a_rename(tmp_path):
    """What names a renamed group is related to it as before."""
    text = (
        'resource "aws_instance" "vm" {\n  associate_public_ip_address = true\n'
        "  vpc_security_group_ids = [aws_security_group.%s.id]\n}\n"
    )
    diff = compared(
        tmp_path, group() + text % "web", group("edge") + text % "edge" + WEB_TO_EDGE
    )
    assert changes(diff) == []


@pytest.mark.parametrize(
    ("files", "moved"),
    [
        # A module that is gone from the files is in no known directory.
        (
            {
                "main.tf": group("edge")
                + MOVED % ("module.x.aws_security_group.web", "aws_security_group.edge")
            },
            [],
        ),
        # A registry module is not the directory that is named like it.
        (
            {
                "main.tf": CALL % ("x", "a/b/c")
                + group("edge")
                + MOVED
                % ("module.x.aws_security_group.web", "aws_security_group.edge"),
                "a/b/c/main.tf": group("other"),
            },
            [],
        ),
        (
            {
                "main.tf": group("edge"),
                "sub/main.tf": CALL % ("up", "../")
                + MOVED
                % ("aws_security_group.web", 'module.up["k"].aws_security_group.edge'),
            },
            [
                Moved(
                    "boundary:sub/web",
                    "boundary:edge",
                    "aws_security_group.web",
                    "module.up.aws_security_group.edge",
                )
            ],
        ),
        # Nothing was itself before.
        (
            group("edge")
            + MOVED % ("aws_security_group.edge[0]", "aws_security_group.edge"),
            [],
        ),
        ({"main.tf": group("edge"), "m.tf": 'moved {\n  from = "x"\n}\n'}, []),
    ],
)
def test_what_a_scan_records(tmp_path, files, moved):
    assert scan(tmp_path, files).moved == moved


# The comparison.

GROUP_A, GROUP_B = "boundary:a", "boundary:b"
A_TO_B = Moved(GROUP_A, GROUP_B, "aws_security_group.a", "aws_security_group.b")


def node(node_id, name=None, **metadata):
    return Node(
        node_id, NodeType.BOUNDARY, name or node_id.rpartition(":")[2], metadata
    )


def graph_of(*nodes, edges=(), moved=()):
    return BoundaryGraph(list(nodes), list(edges), moved=list(moved))


@pytest.mark.parametrize(
    ("before", "after", "same"),
    [
        ({"text": GROUP_A}, {"text": GROUP_B}, True),
        ({"text": f"x ({GROUP_A}, y)"}, {"text": f"x ({GROUP_B}, y)"}, True),
        (
            {"text": "off: aws_security_group.a"},
            {"text": "off: aws_security_group.b"},
            True,
        ),
        ({"text": f"{GROUP_A}x"}, {"text": f"{GROUP_B}x"}, False),
        (
            {"instances": {"aws_security_group.a": 1}},
            {"instances": {"aws_security_group.b": 1}},
            True,
        ),
        # A list in order stays in order, and any other keeps its own.
        ({"ids": [GROUP_A, "boundary:az"]}, {"ids": ["boundary:az", GROUP_B]}, True),
        ({"ids": ["z", GROUP_A, "c"]}, {"ids": ["z", GROUP_B, "c"]}, True),
        ({"ids": ["z", GROUP_A, "c"]}, {"ids": [GROUP_B, "c", "z"]}, False),
        (
            {"ids": [{"id": GROUP_A}, 1, None]},
            {"ids": [{"id": GROUP_B}, 1, None]},
            True,
        ),
        ({"count": 1}, {"count": 2}, False),
    ],
)
def test_names_in_what_a_node_records(before, after, same):
    base = graph_of(node(GROUP_A, **before))
    head = graph_of(node(GROUP_B, **after), moved=[A_TO_B])
    assert (changes(compute_diff(base, head)) == []) is same


def test_id_with_a_space_in_it():
    move = Moved('boundary:x["a b"]', GROUP_B, "x", "y")
    base = graph_of(node(move.from_node, "n", of=move.from_node))
    head = graph_of(node(GROUP_B, "n", of=GROUP_B), moved=[move])
    assert changes(compute_diff(base, head)) == []


@pytest.mark.parametrize(
    ("old", "new", "same"),
    [("a", "b", True), ("one", "one", True), ("one", "b", False), ("a", "two", False)],
)
def test_name_is_the_new_one_only_where_it_is_the_label(old, new, same):
    base = graph_of(node(GROUP_A, old))
    head = graph_of(node(GROUP_B, new), moved=[A_TO_B])
    assert (changes(compute_diff(base, head)) == []) is same


def test_relationship_with_a_boundary_of_its_own():
    def related(name):
        return Edge(
            "endpoint:public",
            name,
            EdgeType.CROSSES_BOUNDARY,
            [],
            from_boundary=name,
            to_boundary=name,
            reason=f"through {name}",
        )

    base = graph_of(node(GROUP_A), edges=[related(GROUP_A)])
    head = graph_of(node(GROUP_B), edges=[related(GROUP_B)], moved=[A_TO_B])
    assert changes(compute_diff(base, head)) == []


A_TO_C = Moved(GROUP_A, "boundary:c", "aws_security_group.a", "aws_security_group.c")


@pytest.mark.parametrize(
    ("before", "after", "moved"),
    [
        ("a", "ab", [A_TO_B]),
        ("ab", "b", [A_TO_B]),
        ("x", "xb", [A_TO_B]),
        ("a", "x", [A_TO_B]),
        ("a", "bc", [A_TO_B, A_TO_C]),
        ("ad", "b", [A_TO_B, Moved("boundary:d", GROUP_B, "d", "b")]),
    ],
)
def test_move_that_does_not_fit_the_two_graphs(before, after, moved):
    base = graph_of(*(node(f"boundary:{name}") for name in before))
    head = graph_of(*(node(f"boundary:{name}") for name in after), moved=moved)
    diff = compute_diff(base, head)

    assert diff.moved == []
    assert changes(diff) == sorted(
        f"boundary:{name}" for name in set(before) ^ set(after)
    )


# Plans.


def planned(label, source="0.0.0.0/0", module="", kind="aws_security_group"):
    address = f"{module}{kind}.{label}"
    return {
        "address": address,
        "mode": "managed",
        "type": kind,
        "name": label.partition("[")[0],
        "values": {
            "name": "web",
            "ingress": [
                {
                    "from_port": 22,
                    "to_port": 22,
                    "protocol": "tcp",
                    "cidr_blocks": [source],
                }
            ],
            "egress": [],
        },
    }


def plan(tmp_path, *resources, previous=()):
    tmp_path.mkdir(parents=True, exist_ok=True)
    previous = dict(previous)
    document = {
        "format_version": "1.2",
        "planned_values": {"root_module": {"resources": list(resources)}},
        "resource_changes": [
            {
                "address": item["address"],
                "type": item["type"],
                "change": {"actions": ["no-op"], "after_unknown": {}},
            }
            | (
                {"previous_address": previous[item["address"]]}
                if item["address"] in previous
                else {}
            )
            for item in resources
        ],
    }
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    return merge_graphs([parse_terraform_plan(path)])


@pytest.mark.parametrize(
    ("before", "after"),
    [
        (planned("web"), planned("edge")),
        (planned("web"), planned("web", module="module.net.")),
        (planned("web[0]"), planned('web["a"]')),
        (planned("web", module="module.a."), planned("web", module="module.b[0].")),
    ],
)
def test_plan_names_the_previous_address(tmp_path, before, after):
    base = plan(tmp_path / "base", before)
    moved = {after["address"]: before["address"]}
    diff = compute_diff(base, plan(tmp_path / "head", after, previous=moved))

    assert changes(diff) == []
    (item,) = diff.moved
    assert (item.from_address, item.to_address) == (before["address"], after["address"])
    assert changes(compute_diff(base, plan(tmp_path / "other", after)))


def test_plan_that_moves_and_widens(tmp_path):
    base = plan(tmp_path / "base", planned("web", "10.0.0.0/8"))
    head = plan(
        tmp_path / "head",
        planned("edge"),
        previous={"aws_security_group.edge": "aws_security_group.web"},
    )
    assert "endpoint:public->boundary:edge" in changes(compute_diff(base, head))


def test_plan_role_takes_its_policies_along(tmp_path):
    text = json.dumps(
        {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
    )

    def role(label):
        return {
            "address": f"aws_iam_role.{label}",
            "mode": "managed",
            "type": "aws_iam_role",
            "name": label,
            "values": {
                "name": "app",
                "assume_role_policy": text,
                "inline_policy": [{"name": "pass", "policy": text}],
            },
        }

    base = plan(tmp_path / "base", role("a"))
    head = plan(
        tmp_path / "head", role("b"), previous={"aws_iam_role.b": "aws_iam_role.a"}
    )
    assert changes(compute_diff(base, head)) == []


@pytest.mark.parametrize("previous", [None, 5, "", "aws_vpc.web", "aws_security_group"])
def test_previous_address_that_is_not_one(tmp_path, previous):
    base = plan(tmp_path / "base", planned("web"))
    head = plan(
        tmp_path / "head",
        planned("edge"),
        previous={"aws_security_group.edge": previous},
    )
    assert "endpoint:public->boundary:edge" in changes(compute_diff(base, head))


def test_plan_that_still_has_the_previous_address(tmp_path):
    moved = {"aws_security_group.edge": "aws_security_group.web"}
    graph = plan(tmp_path, planned("web"), planned("edge"), previous=moved)
    assert graph.moved == []


def test_previous_address_of_a_deposed_object(tmp_path):
    plan(tmp_path, planned("edge"))
    path = tmp_path / "plan.json"
    data = json.loads(path.read_text())
    (record,) = data["resource_changes"]
    previous = {"previous_address": "aws_security_group.web"}
    data["resource_changes"].append(record | previous | {"deposed": "a1b2"})
    path.write_text(json.dumps(data))
    assert parse_terraform_plan(path).moved == []


# Artifacts and commands.


def test_command_line(tmp_path):
    runner = CliRunner()
    for side, text in (("base", group()), ("head", group("edge") + WEB_TO_EDGE)):
        scan(tmp_path / side, text)
        source, out = str(tmp_path / side), str(tmp_path / f"{side}-out")
        assert (
            runner.invoke(app, ["scan", "--path", source, "--out", out]).exit_code == 0
        )
    base, head, out = (tmp_path / name for name in ("base-out", "head-out", "out"))
    arguments = ["diff", "--base", str(base), "--head", str(head), "--out", str(out)]
    assert runner.invoke(app, arguments).exit_code == 0

    record = {
        "from_address": "aws_security_group.web",
        "from_node": "boundary:web",
        "to_address": "aws_security_group.edge",
        "to_node": "boundary:edge",
    }
    assert "moved" not in json.loads((base / "boundaries.json").read_text())
    assert json.loads((head / "boundaries.json").read_text())["moved"] == [record]
    assert json.loads((out / "diff.json").read_text())["moved"] == [record]
    review = (out / "diff.md").read_text(encoding="utf-8")
    assert "## Renamed Resources" in review
    assert "aws\\_security\\_group.web is now aws\\_security\\_group.edge" in review

    policy = [
        "policy",
        "--diff",
        str(out / "diff.json"),
        "--policy",
        str(EXAMPLE_POLICY),
        "--base-snapshot",
        str(base / "boundaries.json"),
        "--head-snapshot",
        str(head / "boundaries.json"),
    ]
    result = runner.invoke(app, policy)
    assert result.exit_code == 0, result.output

    # A diff that claims another rename than the snapshots show is refused.
    data = json.loads((out / "diff.json").read_text())
    data["moved"][0]["from_node"] = "boundary:other"
    (out / "diff.json").write_text(json.dumps(data))
    result = runner.invoke(app, policy)
    assert result.exit_code == 1
    assert "Diff moved does not match the supplied snapshots" in result.output


def test_no_rename_leaves_the_review_and_the_diff_as_they_were(tmp_path):
    runner = CliRunner()
    scan(tmp_path / "in", group())
    out = str(tmp_path / "out")
    runner.invoke(app, ["scan", "--path", str(tmp_path / "in"), "--out", out])
    arguments = ["diff", "--base", out, "--head", out, "--out", out]
    assert runner.invoke(app, arguments).exit_code == 0
    assert "moved" not in json.loads((tmp_path / "out/diff.json").read_text())
    assert "Renamed" not in (tmp_path / "out/diff.md").read_text(encoding="utf-8")


@pytest.mark.parametrize(
    "moved",
    [
        {},
        ["x"],
        [{}],
        [{"from_node": "a", "to_node": "b", "from_address": "c"}],
        [{"from_node": "a", "to_node": "b", "from_address": "c", "to_address": 1}],
        [{"from_node": "a", "to_node": "", "from_address": "c", "to_address": "d"}],
    ],
)
def test_record_of_another_shape_is_refused(tmp_path, moved):
    render_json(scan(tmp_path / "in", group()), str(tmp_path))
    path = tmp_path / "boundaries.json"
    data = json.loads(path.read_text())
    path.write_text(json.dumps(data | {"moved": moved}))
    with pytest.raises(ValueError, match="moved|_node|_address"):
        read_graph(path)
    fields = ("added_nodes", "removed_nodes", "added_edges", "removed_edges")
    empty = {field: [] for field in fields}
    with pytest.raises(ValueError, match="moved|_node|_address"):
        read_diff(empty | {"moved": moved})


def test_artifact_keeps_the_record(tmp_path):
    graph = scan(tmp_path / "in", group("edge") + WEB_TO_EDGE)
    render_json(graph, str(tmp_path))
    assert load_object(tmp_path / "boundaries.json")["moved"]
    assert read_graph(tmp_path / "boundaries.json").moved == graph.moved
