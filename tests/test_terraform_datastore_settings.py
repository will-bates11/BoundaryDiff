"""Datastores whose groups are in a nested block, and other public settings.

An MSK cluster takes its security groups in a nested block, and is inside a
VPC whatever the block says. An MSK cluster and a serverless cache have no
publicly_accessible argument: another setting puts them on the internet.
"""

import json
import textwrap

import pytest

from boundarydiff.diff.diff import compute_diff
from boundarydiff.diff.risk import assess_diff_risk
from boundarydiff.model.boundary import NodeType
from boundarydiff.parsers.terraform import parse_terraform_files
from boundarydiff.parsers.terraform_plan import parse_terraform_plan
from boundarydiff.policy.policy import check_policy

CACHE = "aws_elasticache_serverless_cache"
MSK = "aws_msk_cluster"
SERVERLESS = "aws_msk_serverless_cluster"
# Type -> the block and the argument in it that lists the security groups.
BLOCKS = {
    MSK: ("broker_node_group_info", "security_groups"),
    SERVERLESS: ("vpc_config", "security_group_ids"),
    "aws_opensearch_vpc_endpoint": ("vpc_options", "security_group_ids"),
    "aws_elasticsearch_vpc_endpoint": ("vpc_options", "security_group_ids"),
    "aws_finspace_kx_cluster": ("vpc_configuration", "security_group_ids"),
}
GRAPH = "aws_neptunegraph_graph"
# The types whose default a plan leaves null or unknown.
FILLED = [
    "aws_redshiftserverless_workgroup",
    "aws_timestreaminfluxdb_db_cluster",
    "aws_timestreaminfluxdb_db_instance",
]
DEFAULT = "terraform.datastore_security_group_default"
UNRESOLVED = "terraform.datastore_security_group_unresolved"
PUBLIC_UNRESOLVED = "terraform.datastore_public_access_unresolved"
UNAVAILABLE = "terraform.plan_value_unavailable"
UNMODELED = "terraform.plan_value_unmodeled"
PUBLIC_TYPE = "broker_node_group_info.connectivity_info.public_access.type"
EIPS = "SERVICE_PROVIDED_EIPS"
GROUPS = 'resource "aws_security_group" "a" {}\nresource "aws_security_group" "b" {}\n'
REPRODUCTION = """
resource "aws_security_group" "app" {
  name = "app"
}

resource "aws_security_group" "cache" {
  name = "cache"
%s}

resource "aws_elasticache_serverless_cache" "cache" {
  name               = "cache"
  engine             = "valkey"
  security_group_ids = [aws_security_group.cache.id]
}
"""
RULE = """  ingress {
    from_port       = 6379
    to_port         = 6379
    protocol        = "tcp"
    security_groups = [aws_security_group.app.id]
  }
"""


def source(tmp_path, text, name="main.tf"):
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(textwrap.dedent(text).encode("utf-8"))
    return parse_terraform_files(str(tmp_path))


def gaps(graph):
    return [(gap.code, gap.resource) for gap in graph.coverage.gaps]


def messages(graph):
    return [gap.message for gap in graph.coverage.gaps]


def edges(graph):
    return sorted(
        (
            edge.from_node,
            edge.to_node,
            edge.exposure.state.value if edge.exposure else None,
        )
        for edge in graph.edges
    )


def exposure(graph):
    """State and basis of the relationship from the internet, if any."""
    found = [edge.exposure for edge in graph.edges if edge.exposure is not None]
    assert len(found) <= 1
    return (found[0].state.value, found[0].basis) if found else None


# The reproduction of the issue.


def test_reproduction_relates_the_cache_to_its_group(tmp_path):
    graph = source(tmp_path, REPRODUCTION % RULE)

    assert {node.id: node.type for node in graph.nodes}[f"datastore:{CACHE}:cache"] == (
        NodeType.DATASTORE
    )
    assert edges(graph) == [
        ("boundary:app", "boundary:cache", None),
        ("boundary:cache", f"datastore:{CACHE}:cache", None),
    ]
    assert gaps(graph) == []
    assert graph.coverage.unmodeled_resources == 0


def test_reproduction_scores_the_rule_as_a_path_to_a_datastore(tmp_path):
    base = source(tmp_path / "base", REPRODUCTION % "")
    head = source(tmp_path / "head", REPRODUCTION % RULE)

    report = assess_diff_risk(compute_diff(base, head), head)

    (finding,) = [
        item for item in report["findings"] if "boundary:app" in str(item["id"])
    ]
    assert "sensitive_destination" in finding["signals"]
    assert (finding["score"], finding["severity"]) == (8, "high")


# Source mode: security groups in a nested block.


@pytest.mark.parametrize("kind", sorted(BLOCKS))
def test_groups_of_the_block_are_related(tmp_path, kind):
    block, argument = BLOCKS[kind]
    graph = source(
        tmp_path,
        GROUPS + f'resource "{kind}" "x" {{\n  {block} {{\n    {argument} = '
        "[aws_security_group.b.id, aws_security_group.a.id]\n  }\n}\n",
    )

    assert edges(graph) == [
        (f"boundary:{name}", f"datastore:{kind}:x", None) for name in ("a", "b")
    ]
    assert gaps(graph) == []


def test_groups_of_every_block_are_related(tmp_path):
    """A serverless cluster has one block for each VPC that it is in."""
    graph = source(
        tmp_path,
        GROUPS
        + f'resource "{SERVERLESS}" "x" {{\n'
        + "".join(
            f"  vpc_config {{\n    security_group_ids = [aws_security_group.{name}.id]"
            "\n  }\n"
            for name in ("a", "b")
        )
        + "}\n",
    )

    assert edges(graph) == [
        (f"boundary:{name}", f"datastore:{SERVERLESS}:x", None) for name in ("a", "b")
    ]


@pytest.mark.parametrize("kind", sorted(BLOCKS))
def test_groups_outside_the_block_are_not_read(tmp_path, kind):
    block, argument = BLOCKS[kind]
    graph = source(
        tmp_path,
        GROUPS + f'resource "{kind}" "x" {{\n'
        f"  {argument} = [aws_security_group.a.id]\n  {block} {{}}\n}}\n",
    )

    assert edges(graph) == []
    assert gaps(graph) == [(DEFAULT, "x")]


@pytest.mark.parametrize("kind", sorted(BLOCKS))
@pytest.mark.parametrize(
    "body", ["", "{block} {{}}", "{block} {{\n{argument} = []\n}}"]
)
def test_block_that_names_no_group_is_a_gap_and_not_public(tmp_path, kind, body):
    """Unlike a domain, a cluster without the block is not on the internet."""
    block, argument = BLOCKS[kind]
    body = body.format(block=block, argument=argument)
    graph = source(tmp_path, f'resource "{kind}" "x" {{\n{body}\n}}\n')

    assert edges(graph) == []
    assert gaps(graph) == [(DEFAULT, "x")]


@pytest.mark.parametrize("kind", sorted(BLOCKS))
def test_group_of_a_block_that_does_not_resolve_is_a_gap(tmp_path, kind):
    block, argument = BLOCKS[kind]
    graph = source(
        tmp_path,
        f'resource "{kind}" "x" {{\n  {block} {{\n    {argument} = [var.g]\n  }}\n}}\n',
    )

    assert edges(graph) == []
    assert gaps(graph) == [(UNRESOLVED, "x")]


def test_generated_block_leaves_the_groups_unresolved(tmp_path):
    graph = source(
        tmp_path,
        GROUPS + f"""
        resource "{SERVERLESS}" "x" {{
          vpc_config {{
            security_group_ids = [aws_security_group.a.id]
          }}
          dynamic "vpc_config" {{
            for_each = var.networks
            content {{
              security_group_ids = vpc_config.value
            }}
          }}
        }}
        """,
    )

    assert edges(graph) == [("boundary:a", f"datastore:{SERVERLESS}:x", None)]
    assert gaps(graph) == [(UNRESOLVED, "x")]
    assert messages(graph) == [
        "Datastore vpc_config block is generated or is not a block, so its "
        "security groups are not known"
    ]


def test_generated_block_of_an_msk_cluster_hides_its_public_access_too(tmp_path):
    graph = source(
        tmp_path,
        f"""
        resource "{MSK}" "x" {{
          dynamic "broker_node_group_info" {{
            for_each = var.networks
            content {{}}
          }}
        }}
        """,
    )

    assert exposure(graph) == ("unknown", "Terraform public_access type unresolved")
    assert sorted(gaps(graph)) == [(PUBLIC_UNRESOLVED, "x"), (UNRESOLVED, "x")]


@pytest.mark.parametrize("block", ["eu", 7, ["eu"], [{"subnet_ids": []}, 7]])
def test_block_that_is_no_block_in_the_json_syntax_is_a_gap(tmp_path, block):
    text = json.dumps({"resource": {SERVERLESS: {"x": {"vpc_config": block}}}})
    graph = source(tmp_path, text, "main.tf.json")

    assert edges(graph) == []
    assert gaps(graph) == [(UNRESOLVED, "x")]


# Source mode: the settings that put a datastore on the internet.


def cache(body=""):
    return f'resource "{CACHE}" "x" {{\n  engine = "valkey"\n{body}}}\n'


def msk(body=""):
    return (
        GROUPS + f'resource "{MSK}" "x" {{\n  broker_node_group_info {{\n'
        f"    security_groups = [aws_security_group.a.id]\n{body}  }}\n}}\n"
    )


def public_access(body):
    return msk(f"connectivity_info {{\n public_access {{\n {body}\n }}\n}}\n")


def test_public_connection_type_puts_a_cache_on_the_internet(tmp_path):
    """Such a cache is in no VPC, so it is not in a default group either."""
    graph = source(tmp_path, cache('  connection_type = "public"\n'))

    assert edges(graph) == [("endpoint:public", f"datastore:{CACHE}:x", "public")]
    assert exposure(graph) == ("public", "Terraform connection_type public")
    (edge,) = graph.edges
    assert edge.reason == "Datastore is publicly accessible"
    assert [(item.file, item.resource_name) for item in edge.evidence] == [
        ("main.tf", "x")
    ]
    assert gaps(graph) == []


@pytest.mark.parametrize(
    "body", ["", '  connection_type = "vpc"\n', "  connection_type = null\n"]
)
def test_cache_in_a_vpc_is_not_on_the_internet(tmp_path, body):
    graph = source(tmp_path, cache(body))

    assert edges(graph) == []
    assert gaps(graph) == [(DEFAULT, "x")]


@pytest.mark.parametrize(
    "value", ["var.type", '"${var.type}"', '"PUBLIC"', '""', "true", '["public"]']
)
def test_connection_type_that_cannot_be_told_is_unknown(tmp_path, value):
    graph = source(
        tmp_path,
        GROUPS
        + cache(
            f"  connection_type = {value}\n"
            "  security_group_ids = [aws_security_group.a.id]\n"
        ),
    )

    assert exposure(graph) == ("unknown", "Terraform connection_type unresolved")
    assert gaps(graph) == [(PUBLIC_UNRESOLVED, "x")]
    assert messages(graph) == [
        "Datastore connection_type is not a literal that says whether it is public"
    ]


def test_public_access_of_an_msk_cluster_puts_it_on_the_internet(tmp_path):
    graph = source(tmp_path, public_access(f'type = "{EIPS}"'))

    assert edges(graph) == [
        ("boundary:a", f"datastore:{MSK}:x", None),
        ("endpoint:public", f"datastore:{MSK}:x", "public"),
    ]
    assert exposure(graph) == ("public", f"Terraform public_access type {EIPS}")
    assert gaps(graph) == []


@pytest.mark.parametrize(
    "text",
    [
        msk(),
        msk("connectivity_info {}\n"),
        msk("connectivity_info {\n vpc_connectivity {}\n}\n"),
        public_access(""),
        public_access('type = "DISABLED"'),
        public_access("type = null"),
    ],
    ids=["none", "empty", "private link", "no type", "disabled", "null"],
)
def test_msk_cluster_without_public_access_is_not_on_the_internet(tmp_path, text):
    graph = source(tmp_path, text)

    assert edges(graph) == [("boundary:a", f"datastore:{MSK}:x", None)]
    assert gaps(graph) == []


@pytest.mark.parametrize(
    "text",
    [
        public_access("type = var.type"),
        public_access('type = "service_provided_eips"'),
        msk('dynamic "connectivity_info" {\n for_each = var.c\n content {}\n}\n'),
        msk(
            'connectivity_info {\n dynamic "public_access" {\n for_each = var.c\n'
            " content {}\n }\n}\n"
        ),
    ],
    ids=["variable", "other", "generated", "generated inside"],
)
def test_public_access_of_an_msk_cluster_that_cannot_be_told(tmp_path, text):
    graph = source(tmp_path, text)

    assert exposure(graph) == ("unknown", "Terraform public_access type unresolved")
    assert gaps(graph) == [(PUBLIC_UNRESOLVED, "x")]
    assert messages(graph) == [
        f"Datastore {PUBLIC_TYPE} is not a literal that says whether it is public"
    ]


def test_generated_block_of_another_name_hides_nothing(tmp_path):
    graph = source(
        tmp_path,
        msk('dynamic "storage_info" {\n for_each = var.c\n content {}\n}\n'),
    )

    assert exposure(graph) is None
    assert gaps(graph) == []


@pytest.mark.parametrize("info", ["on", [7]])
def test_connectivity_that_is_no_block_is_unknown(tmp_path, info):
    values = {"broker_node_group_info": {"connectivity_info": info}}
    text = json.dumps({"resource": {MSK: {"x": values}}})
    graph = source(tmp_path, text, "main.tf.json")

    assert exposure(graph)[0] == "unknown"
    assert (PUBLIC_UNRESOLVED, "x") in gaps(graph)


def test_public_block_decides_beside_one_that_cannot_be_told(tmp_path):
    graph = source(
        tmp_path,
        msk(
            f'connectivity_info {{\n public_access {{\n type = "{EIPS}"\n }}\n}}\n'
            'dynamic "connectivity_info" {\n for_each = var.c\n content {}\n}\n'
        ),
    )

    assert exposure(graph)[0] == "public"
    assert gaps(graph) == []


def test_private_block_does_not_decide_beside_one_that_cannot_be_told(tmp_path):
    graph = source(
        tmp_path,
        msk(
            'connectivity_info {\n public_access {\n type = "DISABLED"\n }\n}\n'
            'dynamic "connectivity_info" {\n for_each = var.c\n content {}\n}\n'
        ),
    )

    assert exposure(graph)[0] == "unknown"
    assert gaps(graph) == [(PUBLIC_UNRESOLVED, "x")]


@pytest.mark.parametrize("kind", ["aws_db_instance", "aws_mq_broker"])
def test_public_datastore_in_a_vpc_is_still_in_the_default_group(tmp_path, kind):
    body = f'resource "{kind}" "x" {{\n  publicly_accessible = true\n}}\n'

    for graph in (
        source(tmp_path, body),
        plan(tmp_path, [planned(kind, {"publicly_accessible": True})]),
    ):
        assert exposure(graph)[0] == "public"
        assert [code for code, _ in gaps(graph)] == [DEFAULT]


def test_policy_blocks_a_cache_that_becomes_public(tmp_path):
    base = source(tmp_path / "base", cache())
    head = source(tmp_path / "head", cache('  connection_type = "public"\n'))
    diff = compute_diff(base, head)

    (finding,) = [
        item
        for item in assess_diff_risk(diff, head)["findings"]
        if "endpoint:public" in str(item["id"]) and item["score"] == 10
    ]
    assert finding["severity"] == "critical"
    policy = tmp_path / "policy.yaml"
    policy.write_text("rules:\n  - type: no_new_public_ingress\n", encoding="utf-8")
    assert len(check_policy(diff, str(policy))) == 1


# Plan mode.


def planned(kind, values, name="x"):
    return {
        "address": f"{kind}.{name}",
        "mode": "managed",
        "type": kind,
        "name": name,
        "values": values,
    }


def plan(tmp_path, resources, change=None, written=...):
    """written: the expressions of every resource, or none in the plan."""
    document = {
        "format_version": "1.2",
        "complete": True,
        "planned_values": {"root_module": {"resources": resources}},
        "resource_changes": [
            {
                "address": resource["address"],
                "change": {"actions": ["create"], **(change or {})},
            }
            for resource in resources
        ],
    }
    if written is not ...:
        document["configuration"] = {
            "root_module": {
                "resources": [
                    {"address": resource["address"], "expressions": written}
                    for resource in resources
                ]
            }
        }
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    return parse_terraform_plan(path)


A = planned("aws_security_group", {"id": "sg-1", "ingress": [], "egress": []}, "a")
B = planned("aws_security_group", {"id": "sg-2", "ingress": [], "egress": []}, "b")
VAR = {"references": ["var.x"]}


def brokers(**info):
    return planned(
        MSK, {"broker_node_group_info": [{"security_groups": ["sg-1"], **info}]}
    )


def connectivity(value):
    return {"broker_node_group_info": [{"connectivity_info": value}]}


@pytest.mark.parametrize("kind", sorted(BLOCKS))
def test_plan_groups_of_the_block_are_related(tmp_path, kind):
    block, argument = BLOCKS[kind]
    blocks = [{argument: ["sg-1"]}, {argument: ["sg-2"]}]

    graph = plan(tmp_path, [A, B, planned(kind, {block: blocks})])

    assert edges(graph) == [
        (f"boundary:{name}", f"datastore:{kind}:x", None) for name in ("a", "b")
    ]
    assert gaps(graph) == []


@pytest.mark.parametrize("kind", sorted(BLOCKS))
@pytest.mark.parametrize("blocks", [[], [{}], [{"{argument}": []}]])
def test_plan_block_that_names_no_group_is_a_gap_and_not_public(tmp_path, kind, blocks):
    block, argument = BLOCKS[kind]
    blocks = [{argument: [] for _ in item} for item in blocks]

    graph = plan(tmp_path, [planned(kind, {block: blocks})])

    assert edges(graph) == []
    assert gaps(graph) == [(DEFAULT, f"{kind}.x")]


@pytest.mark.parametrize(
    ("value", "code", "cause"),
    [
        (..., UNAVAILABLE, "absent"),
        (None, UNAVAILABLE, "absent"),
        ("x", UNMODELED, "not a list of blocks"),
        ([7], UNMODELED, "not a list of blocks"),
    ],
)
def test_plan_block_that_cannot_be_read_is_a_gap(tmp_path, value, code, cause):
    values = {} if value is ... else {"vpc_config": value}

    graph = plan(tmp_path, [planned(SERVERLESS, values)])

    assert edges(graph) == []
    assert gaps(graph) == [(code, f"{SERVERLESS}.x")]
    assert messages(graph) == [f"Planned field vpc_config is {cause}"]


def test_plan_groups_of_a_block_that_are_unknown_are_a_gap(tmp_path):
    graph = plan(
        tmp_path,
        [planned(SERVERLESS, {"vpc_config": [{"subnet_ids": []}]})],
        {"after_unknown": {"vpc_config": [{"security_group_ids": True}]}},
    )

    assert edges(graph) == []
    assert gaps(graph) == [(UNAVAILABLE, f"{SERVERLESS}.x")]
    assert messages(graph) == [
        "Planned field vpc_config.security_group_ids is unknown or sensitive"
    ]


def test_plan_public_cache_is_on_the_internet_and_in_no_group(tmp_path):
    graph = plan(tmp_path, [planned(CACHE, {"connection_type": "public"})])

    assert edges(graph) == [("endpoint:public", f"datastore:{CACHE}:x", "public")]
    assert exposure(graph) == ("public", "Terraform connection_type public")
    assert gaps(graph) == []


@pytest.mark.parametrize(
    "values", [{}, {"connection_type": None}, {"connection_type": "vpc"}]
)
def test_plan_cache_in_a_vpc_is_not_on_the_internet(tmp_path, values):
    """A provider before 6.73 has no connection_type and plans none."""
    graph = plan(
        tmp_path, [A, planned(CACHE, {"security_group_ids": ["sg-1"], **values})]
    )

    assert edges(graph) == [("boundary:a", f"datastore:{CACHE}:x", None)]
    assert gaps(graph) == []


@pytest.mark.parametrize(
    ("written", "expected"),
    [
        ({}, []),
        ({"security_group_ids": VAR}, [(UNAVAILABLE, f"{CACHE}.x")]),
    ],
    ids=["unwritten", "written"],
)
def test_plan_new_public_cache_that_writes_no_group_is_in_none(
    tmp_path, written, expected
):
    graph = plan(
        tmp_path,
        [planned(CACHE, {"connection_type": "public"})],
        {"after_unknown": {"security_group_ids": True}},
        written,
    )

    assert exposure(graph)[0] == "public"
    assert gaps(graph) == expected


def test_plan_new_cache_in_a_vpc_that_writes_no_group_is_a_gap(tmp_path):
    graph = plan(
        tmp_path,
        [planned(CACHE, {"connection_type": "vpc"})],
        {"after_unknown": {"security_group_ids": True}},
        {},
    )

    assert gaps(graph) == [(UNAVAILABLE, f"{CACHE}.x")]


def grouped_cache():
    return planned(CACHE, {"security_group_ids": ["sg-1"]})


def test_plan_new_cache_that_writes_no_connection_type_is_in_a_vpc(tmp_path):
    change = {"after_unknown": {"connection_type": True}}

    graph = plan(tmp_path, [A, grouped_cache()], change, written={})

    assert exposure(graph) is None
    assert gaps(graph) == []


@pytest.mark.parametrize(
    ("change", "written"),
    [
        ({"after_unknown": {"connection_type": True}}, {"connection_type": VAR}),
        ({"after_unknown": {"connection_type": True}}, ...),
        # An update can keep what was set before and is no longer written.
        ({"actions": ["update"], "after_unknown": {"connection_type": True}}, {}),
        ({"after_sensitive": {"connection_type": True}}, {}),
        (
            {
                "after_unknown": {"connection_type": True},
                "after_sensitive": {"connection_type": True},
            },
            {},
        ),
    ],
    ids=["written", "no configuration", "update", "sensitive", "both"],
)
def test_plan_connection_type_that_is_not_known_is_unknown(tmp_path, change, written):
    graph = plan(tmp_path, [grouped_cache()], change, written)

    assert exposure(graph) == ("unknown", "Terraform connection_type unresolved")
    assert (UNAVAILABLE, f"{CACHE}.x") in gaps(graph)
    assert "Planned field connection_type is unknown or sensitive" in messages(graph)


@pytest.mark.parametrize("value", ["PUBLIC", "", 7, ["public"], {}])
def test_plan_connection_type_of_another_value_is_unknown(tmp_path, value):
    values = {"security_group_ids": ["sg-1"], "connection_type": value}

    graph = plan(tmp_path, [A, planned(CACHE, values)])

    assert exposure(graph)[0] == "unknown"
    assert gaps(graph) == [(UNMODELED, f"{CACHE}.x")]
    assert messages(graph) == [
        "Planned field connection_type does not say whether the datastore is public"
    ]


@pytest.mark.parametrize("actions", [["create"], ["update"], ["no-op"]])
def test_plan_public_msk_cluster_is_on_the_internet(tmp_path, actions):
    info = [{"public_access": [{"type": EIPS}]}]
    unknown = connectivity([{"network_type": True, "public_access": [{}]}])

    graph = plan(
        tmp_path,
        [A, brokers(connectivity_info=info)],
        {"actions": actions, "after_unknown": unknown},
    )

    assert exposure(graph) == ("public", f"Terraform public_access type {EIPS}")
    assert ("boundary:a", f"datastore:{MSK}:x", None) in edges(graph)
    assert gaps(graph) == []


@pytest.mark.parametrize(
    "info",
    [
        {},
        {"connectivity_info": []},
        {"connectivity_info": [{"public_access": []}]},
        {"connectivity_info": [{"public_access": [{"type": None}]}]},
        {"connectivity_info": [{"public_access": [{"type": "DISABLED"}]}]},
    ],
)
def test_plan_msk_cluster_without_public_access(tmp_path, info):
    graph = plan(tmp_path, [A, brokers(**info)], {"actions": ["update"]})

    assert edges(graph) == [("boundary:a", f"datastore:{MSK}:x", None)]
    assert gaps(graph) == []


UNKNOWN_CONNECTIVITY = [
    connectivity(True),
    connectivity([{"public_access": True}]),
    connectivity([{"public_access": [{"type": True}]}]),
]


@pytest.mark.parametrize("unknown", UNKNOWN_CONNECTIVITY)
@pytest.mark.parametrize("actions", [["create"], ["delete", "create"]])
def test_plan_new_msk_cluster_with_unknown_connectivity_is_not_public(
    tmp_path, unknown, actions
):
    """MSK does not turn on public access while it creates a cluster."""
    graph = plan(
        tmp_path,
        [A, brokers(connectivity_info=[{"public_access": [{}]}])],
        {"actions": actions, "after_unknown": unknown},
    )

    assert edges(graph) == [("boundary:a", f"datastore:{MSK}:x", None)]
    assert gaps(graph) == []


@pytest.mark.parametrize("marks", UNKNOWN_CONNECTIVITY)
@pytest.mark.parametrize(
    ("mask", "actions"),
    [("after_unknown", ["update"]), ("after_sensitive", ["create"])],
)
def test_plan_connectivity_that_is_not_known_is_unknown(tmp_path, marks, mask, actions):
    graph = plan(
        tmp_path,
        [brokers(connectivity_info=[{"public_access": [{"type": EIPS}]}])],
        {"actions": actions, mask: marks},
    )

    assert exposure(graph) == ("unknown", "Terraform public_access type unresolved")
    assert (UNAVAILABLE, f"{MSK}.x") in gaps(graph)
    assert f"Planned field {PUBLIC_TYPE} is unknown or sensitive" in messages(graph)


@pytest.mark.parametrize(
    "info",
    ["on", [7], [{"public_access": "on"}], [{"public_access": [{"type": "ON"}]}]],
)
def test_plan_connectivity_of_another_shape_is_unknown(tmp_path, info):
    graph = plan(tmp_path, [A, brokers(connectivity_info=info)])

    assert exposure(graph)[0] == "unknown"
    assert gaps(graph) == [(UNMODELED, f"{MSK}.x")]


@pytest.mark.parametrize(
    ("info", "marks"),
    [
        ({}, [{"public_access": True}]),
        ({"connectivity_info": []}, [{"public_access": True}]),
        ({"connectivity_info": [{}]}, [{}, {"public_access": True}]),
        ({"connectivity_info": [{}]}, [{"public_access": [{"type": True}]}]),
        ({"connectivity_info": [{}]}, {"public_access": True}),
    ],
    ids=["absent", "empty", "second", "inner", "mapping"],
)
def test_plan_marks_of_a_block_that_is_not_planned_are_read(tmp_path, info, marks):
    """What is unknown is left out of the values, and only its mark says so."""
    graph = plan(
        tmp_path,
        [A, brokers(**info)],
        {"actions": ["update"], "after_unknown": connectivity(marks)},
    )

    assert exposure(graph)[0] == "unknown"
    assert gaps(graph) == [(UNAVAILABLE, f"{MSK}.x")]


def test_plan_unknown_block_does_not_hide_one_that_cannot_be_read(tmp_path):
    info = [{}, {"public_access": [{"type": "ON"}]}]
    unknown = connectivity([{"public_access": True}, {}])

    graph = plan(
        tmp_path, [A, brokers(connectivity_info=info)], {"after_unknown": unknown}
    )

    assert exposure(graph)[0] == "unknown"
    assert gaps(graph) == [(UNMODELED, f"{MSK}.x")]


# Plan mode: a default that the plan does not show.


@pytest.mark.parametrize("kind", FILLED)
def test_plan_null_public_access_is_the_default_of_false(tmp_path, kind):
    graph = plan(tmp_path, [planned(kind, {"publicly_accessible": None})])

    assert exposure(graph) is None
    assert gaps(graph) == [(DEFAULT, f"{kind}.x")]


@pytest.mark.parametrize("kind", FILLED)
def test_plan_new_datastore_that_writes_no_public_access_has_none(tmp_path, kind):
    change = {"after_unknown": {"publicly_accessible": True}}

    graph = plan(tmp_path, [planned(kind, {})], change, written={})

    assert exposure(graph) is None
    assert gaps(graph) == [(DEFAULT, f"{kind}.x")]


@pytest.mark.parametrize("kind", FILLED)
@pytest.mark.parametrize(
    ("change", "written"),
    [
        (
            {"after_unknown": {"publicly_accessible": True}},
            {"publicly_accessible": VAR},
        ),
        ({"after_unknown": {"publicly_accessible": True}}, ...),
        ({"actions": ["update"], "after_unknown": {"publicly_accessible": True}}, {}),
        ({"after_sensitive": {"publicly_accessible": True}}, {}),
        (
            {
                "after_unknown": {"publicly_accessible": True},
                "after_sensitive": {"publicly_accessible": True},
            },
            {},
        ),
    ],
    ids=["written", "no configuration", "update", "sensitive", "both"],
)
def test_plan_public_access_that_is_not_known_is_unknown(
    tmp_path, kind, change, written
):
    graph = plan(
        tmp_path, [planned(kind, {"publicly_accessible": None})], change, written
    )

    assert exposure(graph) == ("unknown", "Terraform publicly_accessible unresolved")
    assert (UNAVAILABLE, f"{kind}.x") in gaps(graph)


# Plan mode: an instance decides the public access of its Aurora cluster.

INSTANCE = "aws_rds_cluster_instance"
ENGINES = ["aurora-postgresql", "aurora-mysql", "aurora", "postgres"]


@pytest.mark.parametrize("engine", ENGINES)
@pytest.mark.parametrize("kind", [INSTANCE, "aws_db_instance"])
@pytest.mark.parametrize(
    ("change", "written"),
    [
        (
            {"after_unknown": {"publicly_accessible": True}},
            {"publicly_accessible": VAR},
        ),
        ({"after_unknown": {"publicly_accessible": True}}, ...),
        ({"actions": ["update"], "after_unknown": {"publicly_accessible": True}}, {}),
        ({"after_sensitive": {"publicly_accessible": True}}, {}),
    ],
    ids=["written", "no configuration", "update", "sensitive"],
)
def test_plan_public_access_of_an_instance_that_is_not_known_is_unknown(
    tmp_path, engine, kind, change, written
):
    graph = plan(tmp_path, [planned(kind, {"engine": engine})], change, written)

    assert exposure(graph) == ("unknown", "Terraform publicly_accessible unresolved")
    assert (UNAVAILABLE, f"{kind}.x") in gaps(graph)
    assert "Planned field publicly_accessible is unknown or sensitive" in messages(
        graph
    )


@pytest.mark.parametrize("engine", ENGINES)
@pytest.mark.parametrize(
    ("values", "change"),
    [
        ({}, {"after_unknown": {"publicly_accessible": True}}),
        ({"publicly_accessible": None}, {}),
        ({"publicly_accessible": False}, {}),
    ],
    ids=["unknown", "null", "false"],
)
def test_plan_instance_that_writes_no_public_access_has_none(
    tmp_path, engine, values, change
):
    values = {"engine": engine, **values}

    graph = plan(tmp_path, [planned(INSTANCE, values)], change, written={})

    assert edges(graph) == []
    assert gaps(graph) == []


@pytest.mark.parametrize("value", [..., "true", 1])
def test_plan_public_access_of_an_aurora_instance_that_cannot_be_read(tmp_path, value):
    values = {"engine": "aurora-mysql"}
    if value is not ...:
        values["publicly_accessible"] = value

    graph = plan(tmp_path, [planned(INSTANCE, values)])

    assert exposure(graph)[0] == "unknown"
    assert gaps(graph) == [
        (UNAVAILABLE if value is ... else UNMODELED, f"{INSTANCE}.x")
    ]


def test_policy_blocks_an_aurora_instance_whose_public_access_is_unknown(tmp_path):
    resource = planned(INSTANCE, {"engine": "aurora-postgresql"})
    for side in ("base", "head"):
        (tmp_path / side).mkdir()
    base = plan(tmp_path / "base", [])
    head = plan(
        tmp_path / "head",
        [resource],
        {"after_unknown": {"publicly_accessible": True}},
        {"publicly_accessible": VAR},
    )
    policy = tmp_path / "policy.yaml"
    policy.write_text("rules:\n  - type: no_new_public_ingress\n", encoding="utf-8")

    assert len(check_policy(compute_diff(base, head), str(policy))) == 1


# A graph, whose setting is a boolean, and that takes no security group.


def graph_source(tmp_path, body=""):
    return source(tmp_path, f'resource "{GRAPH}" "x" {{\n{body}}}\n')


def test_public_connectivity_puts_a_graph_on_the_internet(tmp_path):
    graph = graph_source(tmp_path, "  public_connectivity = true\n")

    assert edges(graph) == [("endpoint:public", f"datastore:{GRAPH}:x", "public")]
    assert exposure(graph) == ("public", "Terraform public_connectivity true")
    assert gaps(graph) == []


@pytest.mark.parametrize("value", [None, "false", "null"])
def test_graph_without_public_connectivity_is_private(tmp_path, value):
    body = f"  public_connectivity = {value}\n" if value else ""

    graph = graph_source(tmp_path, body)

    assert {node.id: node.type for node in graph.nodes} == {
        f"datastore:{GRAPH}:x": NodeType.DATASTORE
    }
    assert edges(graph) == []
    assert gaps(graph) == []


@pytest.mark.parametrize(
    "value", ["var.public", "1", "0", '"true"', '"false"', "[true]"]
)
def test_public_connectivity_that_cannot_be_told_is_unknown(tmp_path, value):
    """A number is no boolean, although Python takes 0 and False as equal."""
    graph = graph_source(tmp_path, f"  public_connectivity = {value}\n")

    assert exposure(graph) == ("unknown", "Terraform public_connectivity unresolved")
    assert gaps(graph) == [(PUBLIC_UNRESOLVED, "x")]


@pytest.mark.parametrize(
    ("value", "state", "expected"),
    [
        (True, ("public", "Terraform public_connectivity true"), []),
        (False, None, []),
        (None, None, []),
        *[
            (
                value,
                ("unknown", "Terraform public_connectivity unresolved"),
                [(UNMODELED, f"{GRAPH}.x")],
            )
            for value in (1, 0, 1.0, 0.0, "true", "false", [])
        ],
    ],
)
def test_plan_public_connectivity(tmp_path, value, state, expected):
    graph = plan(tmp_path, [planned(GRAPH, {"public_connectivity": value})])

    assert exposure(graph) == state
    assert gaps(graph) == expected


@pytest.mark.parametrize(
    ("change", "written", "state"),
    [
        ({}, {}, None),
        ({}, {"public_connectivity": VAR}, "unknown"),
        ({}, ..., "unknown"),
        ({"actions": ["update"]}, {}, "unknown"),
    ],
    ids=["unwritten", "written", "no configuration", "update"],
)
def test_plan_public_connectivity_that_is_not_known(tmp_path, change, written, state):
    change = {"after_unknown": {"public_connectivity": True}, **change}

    graph = plan(tmp_path, [planned(GRAPH, {})], change, written)

    assert (exposure(graph) or [None])[0] == state
    assert gaps(graph) == ([(UNAVAILABLE, f"{GRAPH}.x")] if state else [])


# A shard group, whose default no scan can tell.


def test_plan_new_shard_group_that_writes_no_public_access_is_unknown(tmp_path):
    kind = "aws_rds_shard_group"
    change = {"after_unknown": {"publicly_accessible": True}}

    graph = plan(tmp_path, [planned(kind, {})], change, written={})

    assert exposure(graph) == ("unknown", "Terraform publicly_accessible unresolved")
    assert gaps(graph) == [(UNAVAILABLE, f"{kind}.x")]


# What stands in front of a datastore.

PROXY = """
resource "aws_security_group" "app" {}
resource "aws_security_group" "proxy" {
%s}
resource "aws_db_proxy" "ledger" {
  name                   = "ledger"
  engine_family          = "POSTGRESQL"
  vpc_security_group_ids = [aws_security_group.proxy.id]
}
"""


def test_rule_into_the_group_of_a_proxy_is_a_path_to_a_datastore(tmp_path):
    base = source(tmp_path / "base", PROXY % "")
    head = source(tmp_path / "head", PROXY % RULE)

    (finding,) = assess_diff_risk(compute_diff(base, head), head)["findings"]

    assert "sensitive_destination" in finding["signals"]
    assert (finding["score"], finding["severity"]) == (8, "high")


def test_public_lightsail_database_is_a_critical_finding(tmp_path):
    """The reproduction of the issue."""
    text = 'resource "aws_lightsail_database" "shop" {\n%s}\n'
    base = source(tmp_path / "base", text % "")
    head = source(tmp_path / "head", text % "  publicly_accessible = true\n")

    assert base.coverage.status == "complete"
    assert base.coverage.unmodeled_resources == 0
    finding, _ = assess_diff_risk(compute_diff(base, head), head)["findings"]
    assert (finding["score"], finding["severity"]) == (10, "critical")
    assert "datastore:aws_lightsail_database:shop" in str(finding["id"])
