"""OpenSearch Serverless collections and the policies that name them.

A collection is in no security group. A network policy that names it says
whether its endpoint is on the internet, and a data access policy names the
IAM principals and SAML identities that it lets in.
"""

import json

import pytest

from boundarydiff.diff.diff import compute_diff
from boundarydiff.diff.risk import assess_diff_risk
from boundarydiff.model.boundary import BoundaryGraph
from boundarydiff.parsers.collection_access import written_out
from boundarydiff.parsers.terraform import parse_terraform_files
from boundarydiff.parsers.terraform_plan import parse_terraform_plan

COLLECTION = "aws_opensearchserverless_collection"
SECURITY = "aws_opensearchserverless_security_policy"
ACCESS = "aws_opensearchserverless_access_policy"
NODE = f"datastore:{COLLECTION}:logs"
REASON = "Datastore endpoint is public and admits IAM principals alone"
UNRESOLVED = "Datastore public access is unresolved"
BASIS = "Terraform network policy with AllowFromPublic"
UNRESOLVED_BASIS = "Terraform collection network policy unresolved"

PUBLIC_GAP = "terraform.datastore_public_access_unresolved"
POLICY_GAP = "terraform.collection_policy_unresolved"
UNAVAILABLE = "terraform.plan_value_unavailable"
NOT_WRITTEN = "Network policy is not written out"
SHAPE = "Network policy has a part that cannot be read"
RESOURCE = "Network policy has a Resource that may name a collection of the scan"
ALLOW = "Network policy has an AllowFromPublic that is not a literal boolean"
NO_POLICY = (
    "No network policy that was read names this collection, so whether it is "
    "on the internet is not known"
)
NO_COLLECTION = "This policy names no collection that is declared with it"

PUBLIC = [(NODE, "public", "principals", REASON)]
UNKNOWN = [(NODE, "unknown", None, UNRESOLVED)]


def collection(name='"logs"', label="logs"):
    return f'resource "{COLLECTION}" "{label}" {{\n  name = {name}\n}}\n'


def rule(resource='"collection/logs"', kind='"collection"'):
    return f"{{ ResourceType = {kind}, Resource = [{resource}] }}"


def entry(rules=None, public="true", more=""):
    allow = f"AllowFromPublic = {public}" if public is not None else ""
    return f"{{ Rules = [{rules or rule()}]\n {allow}\n {more} }}"


def network(*entries, label="network", kind='"network"'):
    return (
        f'resource "{SECURITY}" "{label}" {{\n  name = "x"\n  type = {kind}\n'
        f"  policy = jsonencode([{', '.join(entries)}])\n}}\n"
    )


def access(resource='"index/logs/*"', role="app", label="data"):
    return (
        f'resource "{ACCESS}" "{label}" {{\n  name = "x"\n  type = "data"\n'
        "  policy = jsonencode([{\n"
        f'    Rules = [{{ ResourceType = "index", Resource = [{resource}], '
        'Permission = ["aoss:ReadDocument"] }]\n'
        f'    Principal = ["arn:aws:iam::123456789012:role/{role}"]\n  }}])\n}}\n'
    )


ENDPOINTS = 'SourceVPCEs = ["vpce-1"]'
PRIVATE = entry(public="false", more=ENDPOINTS)


def source(tmp_path, text, name="main.tf"):
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode("utf-8"))
    return parse_terraform_files(str(tmp_path))


def reached(graph):
    return sorted(
        (
            edge.to_node,
            edge.exposure.state.value,
            edge.admits.value if edge.admits else None,
            edge.reason,
        )
        for edge in graph.edges
        if edge.from_node == "endpoint:public"
    )


def gaps(graph):
    return sorted((gap.code, gap.resource, gap.message) for gap in graph.coverage.gaps)


def node(graph, node_id=NODE):
    (found,) = [item for item in graph.nodes if item.id == node_id]
    return found


# Source mode.


def test_reproduction(tmp_path):
    graph = source(tmp_path, collection() + network(entry()))

    assert reached(graph) == PUBLIC
    (edge,) = graph.edges
    assert edge.exposure.basis == BASIS
    assert [(item.file, item.resource_name) for item in edge.evidence] == [
        ("main.tf", "logs")
    ]
    assert node(graph).type.value == "datastore"
    assert gaps(graph) == []
    assert graph.coverage.unmodeled_resources == 0


def test_policy_for_vpc_endpoints_alone_gives_no_public_exposure(tmp_path):
    graph = source(tmp_path, collection() + network(PRIVATE))

    assert reached(graph) == []
    assert gaps(graph) == []


@pytest.mark.parametrize("kind", ["collection", "dashboard"])
def test_endpoint_and_dashboard_are_both_the_datastore(tmp_path, kind):
    graph = source(
        tmp_path,
        collection() + network(PRIVATE, entry(rule(kind=f'"{kind}"'))),
    )

    assert reached(graph) == PUBLIC


@pytest.mark.parametrize("order", [1, -1])
def test_public_entry_decides_over_a_private_one(tmp_path, order):
    policies = [network(PRIVATE, label="a"), network(entry(), label="b")][::order]
    graph = source(tmp_path, "".join(policies) + collection())

    assert reached(graph) == PUBLIC


@pytest.mark.parametrize(
    "resource, public",
    [
        ("collection/logs", True),
        ("collection/log*", True),
        ("collection/logs*", True),
        ("collection/*", True),
        ("collection/log", False),
        ("collection/logs-a", False),
        ("collection/other*", False),
        ("collection/", False),
        # A star is a wildcard at the end alone.
        ("collection/*gs", False),
        ("index/logs/x", False),
        ("logs", False),
    ],
)
def test_pattern_of_a_rule(tmp_path, resource, public):
    graph = source(
        tmp_path,
        collection() + network(entry(rule(f'"{resource}"')), PRIVATE),
    )

    assert reached(graph) == (PUBLIC if public else [])
    assert gaps(graph) == []


def test_each_collection_has_its_own_state(tmp_path):
    graph = source(
        tmp_path,
        collection()
        + collection('"sales"', "sales")
        + network(
            entry(),
            entry(rule('"collection/sales"'), "false", ENDPOINTS),
        ),
    )

    assert reached(graph) == PUBLIC
    assert gaps(graph) == []


def test_encryption_policy_is_no_gap(tmp_path):
    graph = source(
        tmp_path,
        collection()
        + network(PRIVATE)
        + f'resource "{SECURITY}" "keys" {{\n  name = "x"\n  type = "encryption"\n'
        + "  policy = var.policy\n}\n",
    )

    assert reached(graph) == []
    assert gaps(graph) == []


def test_policy_as_a_heredoc_or_one_object(tmp_path):
    text = json.dumps(
        {
            "Rules": [{"ResourceType": "collection", "Resource": ["collection/logs"]}],
            "AllowFromPublic": True,
        }
    )
    graph = source(
        tmp_path,
        collection()
        + f'resource "{SECURITY}" "n" {{\n  name = "x"\n  type = "network"\n'
        + f"  policy = <<EOT\n{text}\nEOT\n}}\n",
    )

    assert reached(graph) == PUBLIC


# Names that Terraform fills in.


@pytest.mark.parametrize(
    "name, resource, public",
    [
        ("var.name", "${var.name}", True),
        ("var.name", f"${{{COLLECTION}.logs.name}}", True),
        ('"logs"', f"${{{COLLECTION}.logs.name}}", True),
        ("local.name", "logs", True),
        ('"logs"', "${local.name}", True),
        ("local.name", "${local.name}", True),
        ('"${var.env}-logs"', "${var.env}-logs", True),
        ('"${var.env}-logs"', "${var.env}-*", True),
        ('"${var.env}-logs"', "*", True),
        ("var.name", "*", True),
        ('"${var.env}-logs"', "${var.env}-traces", False),
        ('"${var.env}-logs"', "${var.env}-logs-old", False),
        ('"${var.env}-logs"', "${var.env}", False),
        ('"logs-${var.env}"', "traces-${var.env}", False),
        ('"logs-${var.env}"', "traces*", False),
    ],
)
def test_names_that_are_written_alike(tmp_path, name, resource, public):
    graph = source(
        tmp_path,
        'locals {\n  name = "logs"\n}\n'
        + collection(name)
        + network(
            entry(rule(f'"collection/{resource}"')),
            entry(rule('"collection/*"'), "false", ENDPOINTS),
        ),
    )

    assert reached(graph) == (PUBLIC if public else [])
    assert gaps(graph) == []


@pytest.mark.parametrize(
    "name, resource",
    [
        ('"logs"', '"collection/${var.name}"'),
        ("var.name", '"collection/logs"'),
        ("var.name", '"collection/${var.other}"'),
        ('"${var.a}-logs"', '"collection/${var.b}-logs"'),
        ('"logs"', '"collection/logs${var.suffix}"'),
        ('"${var.env}logs"', '"collection/${var.env}${var.name}"'),
        ('"logs"', '"${var.resource}"'),
        ('"logs"', '"collection/${lower("${var.name}")}"'),
        ('"logs"', "var.resource"),
    ],
)
def test_name_that_may_be_the_one_is_unknown_exposure(tmp_path, name, resource):
    graph = source(tmp_path, collection(name) + network(entry(rule(resource))))

    assert reached(graph) == UNKNOWN
    (edge,) = graph.edges
    assert edge.exposure.basis == UNRESOLVED_BASIS
    assert gaps(graph) == [(PUBLIC_GAP, "network", RESOURCE)]


def test_private_policy_that_may_name_the_collection_says_nothing(tmp_path):
    maybe = entry(rule('"collection/${var.name}"'), "false", ENDPOINTS)
    named = source(tmp_path / "a", collection() + network(maybe, PRIVATE))
    alone = source(tmp_path / "b", collection() + network(maybe))

    assert reached(named) == [] and gaps(named) == []
    assert reached(alone) == UNKNOWN
    assert gaps(alone) == [(PUBLIC_GAP, "logs", NO_POLICY)]


def test_local_that_grows_without_end_is_left_alone(tmp_path):
    lines = "\n".join(
        f'  n{index} = "${{local.n{index + 1}}}${{local.n{index + 1}}}"'
        for index in range(60)
    )
    graph = source(
        tmp_path,
        f"locals {{\n{lines}\n}}\n"
        + collection()
        + network(entry(rule('"collection/${local.n0}"'))),
    )

    assert reached(graph) == UNKNOWN


@pytest.mark.parametrize(
    "values",
    [
        {"${a}": "${b}" * 20, "${b}": "x" * 100},
        {"${a}": "x" * 1025},
        {"${a}": 7},
    ],
)
def test_name_that_is_too_long_is_not_written_out(values):
    assert written_out("${a}", values.get) == "${a}"


def test_policy_and_type_in_a_local(tmp_path):
    graph = source(
        tmp_path,
        "locals {\n"
        f"  policy = jsonencode([{PRIVATE}])\n"
        '  keys   = "encryption"\n}\n'
        + collection()
        + f'resource "{SECURITY}" "network" {{\n  name = "x"\n  type = "network"\n'
        + "  policy = local.policy\n}\n"
        + f'resource "{SECURITY}" "keys" {{\n  name = "x"\n  type = local.keys\n'
        + "  policy = var.policy\n}\n",
    )

    assert reached(graph) == []
    assert gaps(graph) == []


def test_policy_of_two_collections_is_one_gap(tmp_path):
    graph = source(
        tmp_path,
        collection()
        + collection('"sales"', "sales")
        + network(entry(public="var.public"), label="a")
        + network(entry(rule('"collection/sales"'), "var.public"), label="b")
        + network(entry(rule('"collection/*"'), "var.public"), label="c"),
    )

    assert gaps(graph) == [
        (PUBLIC_GAP, "a", ALLOW),
        (PUBLIC_GAP, "b", ALLOW),
        (PUBLIC_GAP, "c", ALLOW),
    ]


# What cannot be decided.


@pytest.mark.parametrize(
    "policy, message",
    [
        ("var.policy", NOT_WRITTEN),
        ('file("network.json")', NOT_WRITTEN),
        ('"text"', NOT_WRITTEN),
        ("jsonencode([for n in var.names : { AllowFromPublic = true }])", NOT_WRITTEN),
        ("jsonencode(7)", NOT_WRITTEN),
        ('jsonencode(["text"])', SHAPE),
        ("jsonencode([{ AllowFromPublic = true }])", SHAPE),
        ("jsonencode([{ Rules = [], AllowFromPublic = true }])", SHAPE),
        ('jsonencode([{ Rules = "x", AllowFromPublic = true }])', SHAPE),
        ('jsonencode([{ Rules = ["x"], AllowFromPublic = true }])', SHAPE),
        (
            'jsonencode([{ Rules = [{ ResourceType = "collection" }], '
            "AllowFromPublic = true }])",
            SHAPE,
        ),
        (
            'jsonencode([{ Rules = [{ ResourceType = "collection", Resource = [7] }], '
            "AllowFromPublic = true }])",
            SHAPE,
        ),
        (f"jsonencode([{entry(public='var.public')}])", ALLOW),
        (f"jsonencode([{entry(public=None)}])", ALLOW),
        (f"""jsonencode([{entry(public='"true"')}])""", ALLOW),
    ],
)
def test_policy_that_cannot_be_read_is_unknown_exposure(tmp_path, policy, message):
    graph = source(
        tmp_path,
        collection()
        + f'resource "{SECURITY}" "network" {{\n  name = "x"\n  type = "network"\n'
        + f"  policy = {policy}\n}}\n",
    )

    assert reached(graph) == UNKNOWN
    assert gaps(graph) == [(PUBLIC_GAP, "network", message)]


def test_policy_that_cannot_be_read_does_not_matter_beside_a_public_one(tmp_path):
    graph = source(
        tmp_path,
        collection()
        + network(entry())
        + f'resource "{SECURITY}" "other" {{\n  name = "y"\n  type = "network"\n'
        + "  policy = var.policy\n}\n",
    )

    assert reached(graph) == PUBLIC


def test_policy_that_cannot_be_read_matters_beside_a_private_one(tmp_path):
    graph = source(
        tmp_path,
        collection()
        + network(PRIVATE)
        + f'resource "{SECURITY}" "other" {{\n  name = "y"\n  type = "network"\n'
        + "  policy = var.policy\n}\n",
    )

    assert reached(graph) == UNKNOWN
    assert gaps(graph) == [(PUBLIC_GAP, "other", NOT_WRITTEN)]


def test_type_that_is_not_written_out_may_be_a_network_policy(tmp_path):
    public = source(tmp_path / "a", collection() + network(entry(), kind="var.type"))
    private = source(
        tmp_path / "b",
        collection() + network(PRIVATE) + network(PRIVATE, label="o", kind="var.type"),
    )

    # Read as a network policy, which shows no less than there is.
    assert reached(public) == PUBLIC
    assert reached(private) == []


def test_collection_without_a_network_policy_is_unknown(tmp_path):
    graph = source(tmp_path, collection())

    assert reached(graph) == UNKNOWN
    assert gaps(graph) == [(PUBLIC_GAP, "logs", NO_POLICY)]


@pytest.mark.parametrize("text", [network(entry()), access(), network(PRIVATE)])
def test_policy_without_a_collection_is_a_gap(tmp_path, text):
    graph = source(
        tmp_path,
        collection('"other"', "other")
        + network(entry(rule('"collection/other"'), "false", ENDPOINTS), label="own")
        + text,
    )

    (gap,) = gaps(graph)
    assert (gap[0], gap[2]) == (POLICY_GAP, NO_COLLECTION)


# The data access policy.


def test_change_of_a_data_access_policy_is_a_change_of_the_collection(tmp_path):
    base = source(tmp_path / "a", collection() + network(PRIVATE) + access())
    head = source(
        tmp_path / "b", collection() + network(PRIVATE) + access(role="other")
    )
    same = source(tmp_path / "c", access() + network(PRIVATE, label="n") + collection())

    assert gaps(base) == []
    assert len(node(base).metadata["access_policy_sha256"]) == 64
    assert node(base).metadata == node(same).metadata
    diff = compute_diff(base, head)
    assert {item.id for item in diff.added_nodes} == {NODE, "identity:iam_role:other"}
    (added,) = diff.added_edges
    assert (added.from_node, added.type.value) == ("identity:iam_role:other", "reads")


def test_change_of_the_vpc_endpoints_is_a_change_of_the_collection(tmp_path):
    base = source(tmp_path / "a", collection() + network(PRIVATE))
    head = source(
        tmp_path / "b",
        collection()
        + network(entry(public="false", more='SourceVPCEs = ["vpce-1", "vpce-2"]')),
    )

    assert set(node(base).metadata) == {"network_policy_sha256"}
    assert node(base).metadata != node(head).metadata


def test_policies_of_other_collections_do_not_count(tmp_path):
    other = collection('"other"', "other") + network(
        entry(rule('"collection/other"'), "false", ENDPOINTS), label="o"
    )
    alone = source(tmp_path / "a", collection() + network(PRIVATE) + other)
    more = source(
        tmp_path / "b",
        collection()
        + network(PRIVATE)
        + other
        + access('"index/other/*", "collection/other", "model/other/x"'),
    )

    assert node(alone).metadata == node(more).metadata
    changed = node(more, f"datastore:{COLLECTION}:other").metadata
    assert set(changed) == {"access_policy_sha256", "network_policy_sha256"}


@pytest.mark.parametrize(
    "resource",
    [
        "index/logs/x",
        "index/lo*/*",
        "collection/logs",
        "model/logs/*",
        "index/*/*",
    ],
)
def test_data_access_policy_that_names_the_collection(tmp_path, resource):
    graph = source(tmp_path, collection() + network(PRIVATE) + access(f'"{resource}"'))

    assert "access_policy_sha256" in node(graph).metadata
    assert gaps(graph) == []


def test_data_access_policy_that_cannot_be_read_is_a_gap(tmp_path):
    graph = source(
        tmp_path,
        collection()
        + network(PRIVATE)
        + f'resource "{ACCESS}" "data" {{\n  name = "x"\n  type = "data"\n'
        + "  policy = var.policy\n}\n",
    )

    assert gaps(graph) == [
        (POLICY_GAP, "data", "Data access policy is not written out")
    ]
    assert "access_policy_sha256" in node(graph).metadata


def test_empty_policies_name_no_collection(tmp_path):
    graph = source(
        tmp_path,
        collection()
        + network(PRIVATE)
        + network(label="none")
        + f'resource "{ACCESS}" "data" {{\n  name = "x"\n  type = "data"\n'
        + '  policy = "[]"\n}\n',
    )

    assert "access_policy_sha256" not in node(graph).metadata
    assert gaps(graph) == [
        (POLICY_GAP, "data", NO_COLLECTION),
        (POLICY_GAP, "none", NO_COLLECTION),
    ]


# What a review sees.


def test_new_public_collection_is_a_high_finding(tmp_path):
    graph = source(tmp_path, collection() + network(entry()))
    risk = assess_diff_risk(compute_diff(BoundaryGraph([], []), graph), graph)
    (found,) = [
        item for item in risk["findings"] if item["id"].startswith("endpoint:public->")
    ]

    assert (found["score"], found["severity"]) == (7, "high")


def test_collection_that_becomes_public_is_a_finding(tmp_path):
    base = source(tmp_path / "a", collection() + network(PRIVATE))
    head = source(tmp_path / "b", collection() + network(entry()))

    (added,) = compute_diff(base, head).added_edges
    assert (added.to_node, added.reason) == (NODE, REASON)


# Plan mode.


def planned(kind, label, **values):
    return {
        "address": f"{kind}.{label}",
        "mode": "managed",
        "type": kind,
        "name": label,
        "values": values,
    }


def plan(tmp_path, *resources, unknown=None, sensitive=None):
    tmp_path.mkdir(parents=True, exist_ok=True)
    path = tmp_path / "plan.json"
    path.write_text(
        json.dumps(
            {
                "format_version": "1.2",
                "complete": True,
                "planned_values": {"root_module": {"resources": list(resources)}},
                "resource_changes": [
                    {
                        "address": item["address"],
                        "change": {
                            "actions": ["create"],
                            "after_unknown": (unknown or {}).get(item["address"], {}),
                            "after_sensitive": (sensitive or {}).get(
                                item["address"], {}
                            ),
                        },
                    }
                    for item in resources
                ],
            }
        ),
        encoding="utf-8",
    )
    return parse_terraform_plan(path)


def written(resource="collection/logs", public=True, **more):
    return json.dumps(
        [
            {
                "Rules": [{"ResourceType": "collection", "Resource": [resource]}],
                "AllowFromPublic": public,
                **more,
            }
        ]
    )


LOGS = planned(COLLECTION, "logs", name="logs")


def planned_network(policy, label="network", kind="network"):
    return planned(SECURITY, label, name="x", type=kind, policy=policy)


def test_plan_reproduction(tmp_path):
    graph = plan(tmp_path, planned_network(written()), LOGS)

    assert reached(graph) == PUBLIC
    assert gaps(graph) == []
    assert graph.coverage.unmodeled_resources == 0


def test_plan_of_a_private_collection(tmp_path):
    graph = plan(
        tmp_path,
        LOGS,
        planned_network(written("collection/lo*", False, SourceVPCEs=["vpce-1"])),
        planned_network("[]", "keys", "encryption"),
    )

    assert reached(graph) == []
    assert gaps(graph) == []


@pytest.mark.parametrize("mask", ["unknown", "sensitive"])
def test_plan_network_policy_that_is_withheld(tmp_path, mask):
    graph = plan(
        tmp_path,
        LOGS,
        planned_network(None),
        **{mask: {f"{SECURITY}.network": {"policy": True}}},
    )

    assert reached(graph) == UNKNOWN
    assert gaps(graph) == [
        (
            UNAVAILABLE,
            f"{SECURITY}.network",
            "Planned field policy is unknown or sensitive",
        )
    ]


def test_plan_encryption_policy_that_is_withheld_is_no_gap(tmp_path):
    graph = plan(
        tmp_path,
        LOGS,
        planned_network(written(public=False)),
        planned_network(None, "keys", "encryption"),
        unknown={f"{SECURITY}.keys": {"policy": True}},
    )

    assert gaps(graph) == []


@pytest.mark.parametrize(
    "pattern, expected", [("collection/logs", UNKNOWN), ("collection/*", PUBLIC)]
)
def test_plan_collection_whose_name_is_unknown(tmp_path, pattern, expected):
    graph = plan(
        tmp_path,
        planned(COLLECTION, "logs"),
        planned_network(written(pattern)),
        unknown={f"{COLLECTION}.logs": {"name": True}},
    )

    assert reached(graph) == expected
    unavailable = (
        UNAVAILABLE,
        f"{COLLECTION}.logs",
        "Planned field name is unknown or sensitive",
    )
    assert gaps(graph) == ([unavailable] if expected == UNKNOWN else [])


def test_plan_policy_that_is_no_json(tmp_path):
    graph = plan(tmp_path, LOGS, planned_network("text"))

    assert reached(graph) == UNKNOWN
    assert gaps(graph) == [(PUBLIC_GAP, f"{SECURITY}.network", NOT_WRITTEN)]


def test_plan_data_access_policy(tmp_path):
    policy = json.dumps(
        [
            {
                "Rules": [
                    {
                        "ResourceType": "index",
                        "Resource": ["index/logs/*"],
                        "Permission": ["aoss:*"],
                    }
                ],
                "Principal": ["arn:aws:iam::123456789012:role/app"],
            }
        ]
    )
    own = planned(ACCESS, "data", name="x", type="data", policy=policy)
    graph = plan(tmp_path / "a", LOGS, planned_network(written(public=False)), own)
    withheld = plan(
        tmp_path / "b",
        LOGS,
        planned_network(written(public=False)),
        own,
        unknown={f"{ACCESS}.data": {"policy": True}},
    )

    assert "access_policy_sha256" in node(graph).metadata
    assert gaps(graph) == []
    assert [code for code, _, _ in gaps(withheld)] == [UNAVAILABLE]


# Whom a data access policy lets in.

READING = "Data access policy allows reading"
WRITING = "Data access policy allows writing"
ROLE = 'resource "aws_iam_role" "app" {\n  name = "app"\n}\n'
MAY_NAME = "Data access policy has a Resource that may name a collection of the scan"
ACCESS_SHAPE = "Data access policy has a part that cannot be read"
WHO = "Data access policy has a principal that is not written out"


def data(
    principals="aws_iam_role.app.arn",
    permissions='"aoss:ReadDocument"',
    resource='"index/logs/*"',
    more="",
):
    return (
        f'resource "{ACCESS}" "data" {{\n  name = "x"\n  type = "data"\n'
        "  policy = jsonencode([{\n"
        f'    Rules = [{{ ResourceType = "index", Resource = [{resource}], '
        f"Permission = [{permissions}] }}{more}]\n"
        f"    Principal = [{principals}]\n  }}])\n}}\n"
    )


def users(graph):
    return sorted(
        (edge.from_node, edge.to_node, edge.type.value, edge.reason)
        for edge in graph.edges
        if edge.type.value in ("reads", "writes")
    )


def test_principal_of_a_data_access_policy(tmp_path):
    permissions = '"aoss:ReadDocument", "aoss:WriteDocument"'
    graph = source(
        tmp_path, ROLE + collection() + network(PRIVATE) + data(permissions=permissions)
    )

    assert users(graph) == [
        ("identity:iam_role:app", NODE, "reads", READING),
        ("identity:iam_role:app", NODE, "writes", WRITING),
    ]
    assert {
        (item.file, item.resource_name)
        for edge in graph.edges
        for item in edge.evidence
    } == {("main.tf", "data")}
    assert gaps(graph) == []


@pytest.mark.parametrize(
    "permission, kinds",
    [
        ("aoss:ReadDocument", ["reads"]),
        ("aoss:DescribeIndex", ["reads"]),
        ("aoss:DescribeCollectionItems", ["reads"]),
        ("aoss:WriteDocument", ["writes"]),
        ("aoss:CreateIndex", ["writes"]),
        ("aoss:DeleteIndex", ["writes"]),
        ("aoss:UpdateIndex", ["writes"]),
        ("aoss:*", ["reads", "writes"]),
        ("es:ESHttpGet", []),
    ],
)
def test_what_a_permission_allows(tmp_path, permission, kinds):
    graph = source(
        tmp_path,
        ROLE + collection() + network(PRIVATE) + data(permissions=f'"{permission}"'),
    )

    assert [kind for _, _, kind, _ in users(graph)] == kinds
    assert gaps(graph) == []


@pytest.mark.parametrize(
    "principal, who",
    [
        ('"arn:aws:iam::123456789012:role/app"', ["identity:iam_role:app"]),
        ('"arn:aws:iam::123456789012:role/other"', ["identity:iam_role:other"]),
        ("local.app", ["identity:iam_role:app"]),
        (
            '"arn:aws:iam::123456789012:user/jane"',
            ["identity:aws_principal:arn:aws:iam::123456789012:user/jane"],
        ),
        (
            '"saml/123456789012/okta/group/admins"',
            ["identity:aws_principal:saml/123456789012/okta/group/admins"],
        ),
        (
            'aws_iam_role.app.arn, "saml/123456789012/okta/user/jane"',
            [
                "identity:iam_role:app",
                "identity:aws_principal:saml/123456789012/okta/user/jane",
            ],
        ),
    ],
)
def test_who_a_data_access_policy_names(tmp_path, principal, who):
    graph = source(
        tmp_path,
        "locals {\n  app = aws_iam_role.app.arn\n}\n"
        + ROLE
        + collection()
        + network(PRIVATE)
        + data(principal),
    )

    assert [item for item, _, _, _ in users(graph)] == sorted(who)
    assert gaps(graph) == []
    assert all(node(graph, item) for item in who)


def test_each_rule_counts_for_the_collections_that_it_names(tmp_path):
    second = (
        ', { ResourceType = "index", Resource = ["index/sales/*"], '
        'Permission = ["aoss:WriteDocument"] }'
    )
    graph = source(
        tmp_path,
        ROLE
        + collection()
        + collection('"sales"', "sales")
        + network(entry(rule('"collection/*"'), "false", ENDPOINTS))
        + data(more=second),
    )

    assert [(to, kind) for _, to, kind, _ in users(graph)] == [
        (NODE, "reads"),
        (f"datastore:{COLLECTION}:sales", "writes"),
    ]


@pytest.mark.parametrize(
    "policy, message",
    [
        (data(resource='"index/${var.name}/*"'), MAY_NAME),
        (data("var.role"), WHO),
        (data('"arn:aws:iam::${var.account}:user/jane"'), WHO),
        (data(permissions="var.permission"), ACCESS_SHAPE),
        (data(permissions='"aoss:${var.verb}Document"'), ACCESS_SHAPE),
        (data(permissions="7"), ACCESS_SHAPE),
        (
            data().replace("[aws_iam_role.app.arn]", "var.principals"),
            ACCESS_SHAPE,
        ),
        (data().replace("Principal =", "Principals ="), ACCESS_SHAPE),
        (data().replace("Rules =", "Rule ="), ACCESS_SHAPE),
        (data().replace("Permission =", "Permissions ="), ACCESS_SHAPE),
    ],
)
def test_data_access_policy_that_is_read_in_part_is_a_gap(tmp_path, policy, message):
    graph = source(tmp_path, ROLE + collection() + network(PRIVATE) + policy)

    assert users(graph) == []
    assert gaps(graph) == [(POLICY_GAP, "data", message)]


def test_principal_beside_one_that_is_not_written_out(tmp_path):
    graph = source(
        tmp_path,
        ROLE
        + collection()
        + network(PRIVATE)
        + data("var.role, aws_iam_role.app.arn", '"aoss:ReadDocument", var.more'),
    )

    assert [(who, kind) for who, _, kind, _ in users(graph)] == [
        ("identity:iam_role:app", "reads")
    ]
    assert gaps(graph) == [
        (POLICY_GAP, "data", ACCESS_SHAPE),
        (POLICY_GAP, "data", WHO),
    ]


def test_policy_of_another_collection_is_not_read(tmp_path):
    graph = source(
        tmp_path,
        ROLE
        + collection()
        + collection('"other"', "other")
        + network(entry(rule('"collection/*"'), "false", ENDPOINTS))
        + data(resource='"index/other/*"'),
    )

    assert {to for _, to, _, _ in users(graph)} == {f"datastore:{COLLECTION}:other"}


def test_new_principal_is_a_high_finding(tmp_path):
    text = ROLE + collection() + network(PRIVATE)
    other = 'aws_iam_role.app.arn, "arn:aws:iam::123456789012:role/other"'
    base = source(tmp_path / "a", text + data())
    head = source(tmp_path / "b", text + data(other))
    risk = assess_diff_risk(compute_diff(base, head), head)
    scores = {item["id"]: item["score"] for item in risk["findings"]}

    assert scores[f"identity:iam_role:other->{NODE}:reads"] == 6


# The VPC endpoints of a network policy.

ENDPOINT = "aws_opensearchserverless_vpc_endpoint"
IN_GROUP = "Datastore is in security group"


def endpoint(groups="aws_security_group.search.id", label="app"):
    return (
        f'resource "{ENDPOINT}" "{label}" {{\n  name = "{label}"\n'
        '  vpc_id = "vpc-1"\n  subnet_ids = ["subnet-1"]\n'
        f"  security_group_ids = [{groups}]\n}}\n"
    )


def group(label="search"):
    return f'resource "aws_security_group" "{label}" {{\n  name = "{label}"\n}}\n'


def through(value=f"{ENDPOINT}.app.id", public="false"):
    return network(entry(public=public, more=f"SourceVPCEs = [{value}]"))


def members(graph, node_id=NODE):
    return sorted(
        (edge.from_node, edge.type.value, edge.reason)
        for edge in graph.edges
        if edge.to_node == node_id and edge.from_node.startswith("boundary:")
    )


def test_collection_is_in_the_groups_of_its_endpoint(tmp_path):
    groups = "aws_security_group.search.id, aws_security_group.admin.id"
    graph = source(
        tmp_path,
        group() + group("admin") + endpoint(groups) + collection() + through(),
    )

    found = members(graph)
    assert [reason for _, _, reason in found] == [IN_GROUP, IN_GROUP]
    assert found == members(graph, f"datastore:{ENDPOINT}:app")
    assert gaps(graph) == []


@pytest.mark.parametrize(
    "value, count",
    [
        ("local.endpoint", 1),
        (f"{ENDPOINT}.app.id, {ENDPOINT}.app.id", 1),
        # One of another stack. The scan has no rules for it.
        ('"vpce-1"', 0),
    ],
)
def test_endpoint_of_a_network_policy(tmp_path, value, count):
    graph = source(
        tmp_path,
        f"locals {{\n  endpoint = {ENDPOINT}.app.id\n}}\n"
        + group()
        + endpoint()
        + collection()
        + through(value),
    )

    assert len(members(graph)) == count
    assert gaps(graph) == []


@pytest.mark.parametrize(
    "policy",
    [
        through("var.endpoint"),
        through(f"{ENDPOINT}.other.id"),
        through("aws_security_group.search.id"),
        network(entry(public="false", more="SourceVPCEs = var.endpoints")),
        through("7"),
    ],
)
def test_endpoint_that_is_not_known_is_a_gap(tmp_path, policy):
    graph = source(tmp_path, group() + endpoint() + collection() + policy)

    assert members(graph) == []
    assert gaps(graph) == [
        (
            POLICY_GAP,
            "network",
            "Network policy has a VPC endpoint that cannot be resolved",
        )
    ]


@pytest.mark.parametrize("more", ["", "SourceVPCEs = null", "SourceVPCEs = []"])
def test_policy_without_an_endpoint(tmp_path, more):
    # Services alone reach the collection.
    graph = source(tmp_path, collection() + network(entry(public="false", more=more)))

    assert graph.edges == []
    assert gaps(graph) == []


def test_endpoints_beside_public_access_do_not_count(tmp_path):
    graph = source(
        tmp_path, group() + endpoint() + collection() + through(public="true")
    )

    assert members(graph) == []
    assert reached(graph) == PUBLIC


def test_endpoint_of_another_collection_does_not_count(tmp_path):
    graph = source(
        tmp_path,
        group()
        + endpoint()
        + collection()
        + collection('"other"', "other")
        + through()
        + network(entry(rule('"collection/other"'), "false"), label="other"),
    )

    assert members(graph, f"datastore:{COLLECTION}:other") == []
    assert len(members(graph)) == 1


def test_groups_of_another_endpoint_do_not_count(tmp_path):
    graph = source(
        tmp_path,
        group()
        + group("admin")
        + endpoint()
        + endpoint("aws_security_group.admin.id", "ops")
        + collection()
        + through(),
    )

    assert members(graph) == members(graph, f"datastore:{ENDPOINT}:app")


def test_endpoint_that_a_policy_adds_is_a_new_relationship(tmp_path):
    text = group() + endpoint() + collection()
    base = source(tmp_path / "a", text + network(PRIVATE))
    head = source(tmp_path / "b", text + through())
    (added,) = compute_diff(base, head).added_edges

    assert (added.to_node, added.reason) == (NODE, IN_GROUP)
    assert [item.resource_name for item in added.evidence] == ["network"]


def planned_access(*principals, label="data"):
    policy = [
        {
            "Rules": [
                {
                    "ResourceType": "index",
                    "Resource": ["index/logs/*"],
                    "Permission": ["aoss:*"],
                }
            ],
            "Principal": list(principals),
        }
    ]
    return planned(ACCESS, label, name="x", type="data", policy=json.dumps(policy))


def test_plan_principals(tmp_path):
    graph = plan(
        tmp_path,
        LOGS,
        planned_network(written(public=False)),
        planned("aws_iam_role", "app", name="app-role"),
        planned_access(
            "arn:aws:iam::123456789012:role/app-role",
            "saml/123456789012/okta/user/jane",
        ),
    )

    saml = "identity:aws_principal:saml/123456789012/okta/user/jane"
    assert users(graph) == [
        (saml, NODE, "reads", READING),
        (saml, NODE, "writes", WRITING),
        ("identity:iam_role:app", NODE, "reads", READING),
        ("identity:iam_role:app", NODE, "writes", WRITING),
    ]
    assert gaps(graph) == []


def test_plan_principal_of_a_collection_whose_name_is_unknown(tmp_path):
    graph = plan(
        tmp_path,
        planned(COLLECTION, "logs"),
        planned_network(written("collection/*", False)),
        planned_access("arn:aws:iam::123456789012:role/app"),
        unknown={f"{COLLECTION}.logs": {"name": True}},
    )

    assert users(graph) == []
    assert gaps(graph) == [
        (
            UNAVAILABLE,
            f"{COLLECTION}.logs",
            "Planned field name is unknown or sensitive",
        )
    ]


@pytest.mark.parametrize("value, count", [("vpce-1", 1), ("vpce-2", 0)])
def test_plan_endpoint(tmp_path, value, count):
    graph = plan(
        tmp_path,
        planned("aws_security_group", "search", id="sg-1", name="search"),
        planned(ENDPOINT, "app", id="vpce-1", security_group_ids=["sg-1"]),
        LOGS,
        planned_network(written(public=False, SourceVPCEs=[value])),
    )

    assert len(members(graph)) == count
    assert len(members(graph, f"datastore:{ENDPOINT}:app")) == 1
