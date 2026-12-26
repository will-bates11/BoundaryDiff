"""The network rule signal comes from what a relationship is.

A relationship that an Ingress rule, a Gateway API route, a NetworkPolicy
rule, or a security group rule declares says so in a field of its own. Risk
scoring reads that field and never the words of a reason, which hold names
from the scanned input.
"""

import json
import textwrap

import pytest
from typer.testing import CliRunner

from boundarydiff.cli import app
from boundarydiff.diff.diff import compute_diff
from boundarydiff.diff.risk import assess_diff_risk, score_edge
from boundarydiff.model.artifacts import read_diff, read_graph
from boundarydiff.model.boundary import (
    BoundaryGraph,
    Edge,
    EdgeType,
    Exposure,
    ExposureState,
    NetworkRule,
)
from boundarydiff.parsers.k8s import parse_k8s_manifests
from boundarydiff.parsers.terraform import parse_terraform_files
from boundarydiff.parsers.terraform_plan import parse_terraform_plan
from boundarydiff.render.json import edge_to_dict, render_json

SIGNAL = "network_exposure_rule"
EMPTY = BoundaryGraph([], [])
# Names that hold the words the signal was once read from.
WORDS = ["ingress", "egress", "ingress-egress"]

# Every kind of relationship a Kubernetes scan writes, with one name in every
# place a manifest can put one.
KUBERNETES = """
apiVersion: v1
kind: Service
metadata: {{name: {n}-api, namespace: {n}}}
spec: {{ports: [{{port: 80}}]}}
---
apiVersion: v1
kind: Service
metadata: {{name: {n}-lb, namespace: {n}}}
spec: {{type: LoadBalancer, ports: [{{port: 443}}]}}
---
apiVersion: v1
kind: ServiceAccount
metadata: {{name: {n}-account, namespace: {n}}}
---
apiVersion: apps/v1
kind: Deployment
metadata: {{name: {n}-web, namespace: {n}}}
spec:
  selector: {{matchLabels: {{app: {n}-web}}}}
  template:
    metadata: {{labels: {{app: {n}-web}}}}
    spec:
      serviceAccountName: {n}-account
      containers:
        - name: {n}
          image: example.invalid/{n}:1
          env: [{{name: {upper}_PROXY, value: {n}-api}}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {{name: {n}-reader, namespace: {n}}}
rules: [{{apiGroups: [""], resources: [configmaps], verbs: [get]}}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {{name: {n}-binding, namespace: {n}}}
roleRef: {{apiGroup: rbac.authorization.k8s.io, kind: Role, name: {n}-reader}}
subjects: [{{kind: ServiceAccount, name: {n}-account, namespace: {n}}}]
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata: {{name: {n}-in, namespace: {n}}}
spec:
  ingressClassName: {n}
  rules:
    - host: {n}.example.test
      http:
        paths:
          - path: /{n}
            pathType: Prefix
            backend: {{service: {{name: {n}-api, port: {{number: 80}}}}}}
---
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata: {{name: {n}-gateway, namespace: {n}}}
spec:
  gatewayClassName: {n}
  listeners: [{{name: {n}, port: 80, protocol: HTTP}}]
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: {{name: {n}-route, namespace: {n}}}
spec:
  parentRefs: [{{name: {n}-gateway}}]
  hostnames: [{n}-route.example.test]
  rules:
    - backendRefs: [{{name: {n}-api, port: 80}}]
---
apiVersion: gateway.networking.k8s.io/v1
kind: GRPCRoute
metadata: {{name: {n}-grpc, namespace: {n}}}
spec:
  parentRefs: [{{name: {n}-gateway}}]
  hostnames: [{n}-grpc.example.test]
  rules:
    - backendRefs: [{{name: {n}-api, port: 80}}]
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {{name: {n}-policy, namespace: {n}}}
spec:
  podSelector: {{matchLabels: {{app: {n}-web}}}}
  policyTypes: [Ingress, Egress]
  ingress:
    - from: [{{ipBlock: {{cidr: 10.0.0.0/8}}}}]
  egress:
    - to: [{{ipBlock: {{cidr: 10.0.0.0/8}}}}]
"""

# Every kind of relationship a Terraform scan writes.
TERRAFORM = """
resource "aws_security_group" "{n}_app" {{
  name = "{n}-app"
}}

resource "aws_security_group" "{n}_store" {{
  name = "{n}-store"

  ingress {{
    from_port       = 5432
    to_port         = 5432
    protocol        = "tcp"
    security_groups = [aws_security_group.{n}_app.id]
  }}
  ingress {{
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }}
  egress {{
    from_port       = 8080
    to_port         = 8080
    protocol        = "tcp"
    security_groups = [aws_security_group.{n}_app.id]
  }}
  egress {{
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }}
}}

resource "aws_lb" "{n}_balancer" {{
  name     = "{n}-balancer"
  internal = true
}}

resource "aws_db_instance" "{n}_ledger" {{
  identifier             = "{n}-ledger"
  engine                 = "postgres"
  instance_class         = "db.t3.micro"
  publicly_accessible    = true
  vpc_security_group_ids = [aws_security_group.{n}_store.id]
}}

resource "aws_iam_role" "{n}_role" {{
  name = "{n}-role"
}}

resource "aws_lambda_function" "{n}_task" {{
  function_name = "{n}-task"
  role          = aws_iam_role.{n}_role.arn
}}
"""


def _kubernetes(tmp_path, name):
    tmp_path.mkdir(parents=True, exist_ok=True)
    text = KUBERNETES.format(n=name, upper=name.upper().replace("-", "_"))
    (tmp_path / "app.yaml").write_bytes(text.encode("utf-8"))
    return parse_k8s_manifests(str(tmp_path))


def _terraform(tmp_path, name):
    tmp_path.mkdir(parents=True, exist_ok=True)
    text = TERRAFORM.format(n=name.replace("-", "_"))
    (tmp_path / "main.tf").write_bytes(text.encode("utf-8"))
    return parse_terraform_files(str(tmp_path))


def _manifests(tmp_path, text):
    tmp_path.mkdir(parents=True, exist_ok=True)
    (tmp_path / "app.yaml").write_bytes(textwrap.dedent(text).encode("utf-8"))
    return parse_k8s_manifests(str(tmp_path))


def _rule(edge):
    return edge.network_rule.value if edge.network_rule else None


def _scored(graph):
    """Each relationship of a graph as a change would score it, without names."""
    report = assess_diff_risk(compute_diff(EMPTY, graph), graph)
    scores = {
        (item["id"], item["reason"]): (item["score"], tuple(item["signals"]))
        for item in report["findings"]
        if item["kind"] == "edge"
    }
    rows = [
        (
            edge.type.value,
            _rule(edge),
            *scores[
                (f"{edge.from_node}->{edge.to_node}:{edge.type.value}", edge.reason)
            ],
        )
        for edge in graph.edges
    ]
    # A direction and no direction do not compare, so order by the text.
    return sorted(rows, key=repr)


def _rules(graph):
    return sorted(
        (edge.type.value, edge.reason.split(" ")[0], _rule(edge))
        for edge in graph.edges
        if edge.network_rule is not None
    )


def _edge(reason=None, rule=None, kind=EdgeType.CALLS, exposure=None):
    return Edge(
        "workload:shop:web",
        "workload:shop:api",
        kind,
        [],
        reason=reason,
        exposure=exposure,
        network_rule=rule,
    )


# A name cannot add or remove the signal


@pytest.mark.parametrize("word", WORDS)
@pytest.mark.parametrize("scan", [_kubernetes, _terraform])
def test_names_in_the_input_do_not_change_what_a_relationship_scores(
    tmp_path, scan, word
):
    plain = _scored(scan(tmp_path / "plain", "alpha"))

    assert _scored(scan(tmp_path / "named", word)) == plain
    assert any(SIGNAL in signals for *_, signals in plain)
    assert any(SIGNAL not in signals for *_, signals in plain)


@pytest.mark.parametrize("name", ["alpha", *WORDS])
@pytest.mark.parametrize("scan", [_kubernetes, _terraform])
def test_signal_is_on_the_relationships_of_rules_and_on_no_other(tmp_path, scan, name):
    for _, rule, _, signals in _scored(scan(tmp_path, name)):
        assert (SIGNAL in signals) == (rule is not None)


@pytest.mark.parametrize("variable", ["UPSTREAM", "EGRESS_PROXY", "INGRESS_URL"])
def test_environment_variable_name_does_not_score_a_call(tmp_path, variable):
    graph = _manifests(
        tmp_path,
        f"""
        apiVersion: v1
        kind: Service
        metadata: {{name: proxy, namespace: shop}}
        spec: {{ports: [{{port: 80}}]}}
        ---
        apiVersion: apps/v1
        kind: Deployment
        metadata: {{name: web, namespace: shop}}
        spec:
          selector: {{matchLabels: {{app: web}}}}
          template:
            metadata: {{labels: {{app: web}}}}
            spec:
              containers:
                - name: web
                  image: example.invalid/web:1
                  env: [{{name: {variable}, value: proxy}}]
        """,
    )

    (call,) = [edge for edge in graph.edges if edge.type == EdgeType.CALLS]
    assert call.reason == f"Env var {variable} points to Service proxy"
    assert call.network_rule is None
    assert score_edge(call, {}) == (2, ["edge_type=calls"])


@pytest.mark.parametrize("name", ["nginx", "ingress-nginx"])
def test_service_and_account_names_do_not_score_a_relationship(tmp_path, name):
    graph = _manifests(
        tmp_path,
        f"""
        apiVersion: v1
        kind: Service
        metadata: {{name: {name}-controller, namespace: shop}}
        spec: {{ports: [{{port: 80}}]}}
        ---
        apiVersion: v1
        kind: ServiceAccount
        metadata: {{name: {name}, namespace: shop}}
        ---
        apiVersion: apps/v1
        kind: Deployment
        metadata: {{name: web, namespace: shop}}
        spec:
          selector: {{matchLabels: {{app: web}}}}
          template:
            metadata: {{labels: {{app: web}}}}
            spec:
              serviceAccountName: {name}
              containers:
                - name: web
                  image: example.invalid/web:1
                  env: [{{name: UPSTREAM, value: {name}-controller}}]
        """,
    )

    assert sorted(
        (edge.type.value, _rule(edge), *score_edge(edge, {})) for edge in graph.edges
    ) == [
        (
            "assumes_identity",
            None,
            6,
            ["edge_type=assumes_identity", "identity_assumption"],
        ),
        ("calls", None, 2, ["edge_type=calls"]),
    ]


# What scoring reads


@pytest.mark.parametrize(
    "reason",
    [
        "Ingress rule ports 443-443 protocol tcp",
        "Egress rule ports 0-0 protocol -1",
        "NetworkPolicy ingress on all ports with peer selected workload",
        "Ingress route shop.example.com/ (Prefix) to port 80; class nginx",
        "HTTPRoute ingress path / (PathPrefix) to port 80; Gateway shop/edge class nginx",
        "INGRESS",
    ],
)
def test_words_of_a_reason_do_not_give_the_signal(reason):
    assert score_edge(_edge(reason), {}) == (2, ["edge_type=calls"])


@pytest.mark.parametrize("rule", list(NetworkRule))
@pytest.mark.parametrize("reason", [None, "", "Allows the mesh", "Ingress rule"])
def test_field_gives_the_signal_whatever_the_reason_says(rule, reason):
    assert score_edge(_edge(reason, rule), {}) == (3, ["edge_type=calls", SIGNAL])


def test_signal_is_one_point_after_the_other_signals():
    edge = _edge(
        "Ingress rule",
        NetworkRule.INGRESS,
        EdgeType.CROSSES_BOUNDARY,
        Exposure(ExposureState.PUBLIC, "Terraform ingress world CIDR"),
    )
    without = _edge(
        "Ingress rule",
        None,
        EdgeType.CROSSES_BOUNDARY,
        Exposure(ExposureState.PUBLIC, "Terraform ingress world CIDR"),
    )

    assert score_edge(without, {}) == (
        8,
        ["edge_type=crosses_boundary", "exposure=public", "public_source"],
    )
    assert score_edge(edge, {}) == (
        9,
        ["edge_type=crosses_boundary", "exposure=public", "public_source", SIGNAL],
    )


def test_rule_values_are_the_two_directions():
    assert [rule.value for rule in NetworkRule] == ["ingress", "egress"]


# What each parser marks


def test_kubernetes_rules_are_marked_with_their_direction(tmp_path):
    assert _rules(_kubernetes(tmp_path, "alpha")) == [
        ("calls", "GRPCRoute", "ingress"),
        ("calls", "HTTPRoute", "ingress"),
        ("calls", "Ingress", "ingress"),
        ("crosses_boundary", "NetworkPolicy", "egress"),
        ("crosses_boundary", "NetworkPolicy", "ingress"),
    ]


def test_network_policy_direction_follows_the_rule(tmp_path):
    graph = _kubernetes(tmp_path, "alpha")

    assert sorted(
        (edge.reason.split(" on ")[0], _rule(edge))
        for edge in graph.edges
        if edge.reason.startswith("NetworkPolicy")
    ) == [("NetworkPolicy egress", "egress"), ("NetworkPolicy ingress", "ingress")]


def test_terraform_rules_are_marked_with_their_direction(tmp_path):
    graph = _terraform(tmp_path, "alpha")

    assert sorted(
        (edge.reason.split(" ports ")[0], _rule(edge))
        for edge in graph.edges
        if edge.network_rule is not None
    ) == [
        ("Egress rule", "egress"),
        ("Egress rule open to public internet (0.0.0.0/0)", "egress"),
        ("Ingress rule", "ingress"),
        ("Ingress rule open to public internet (0.0.0.0/0)", "ingress"),
    ]


def test_relationships_that_are_not_rules_are_not_marked(tmp_path):
    unmarked = sorted(
        edge.reason.split(" ")[0]
        for scan in (_kubernetes, _terraform)
        for edge in scan(tmp_path / scan.__name__, "alpha").edges
        if edge.network_rule is None
    )

    assert unmarked == [
        "Datastore",  # in its security group
        "Datastore",  # publicly accessible
        "Deployment",  # uses a service account
        "Env",  # names a Service
        "Lambda",  # assumes a role
        "Load",  # balancer scheme
        "RoleBinding",
        "Service",  # of type LoadBalancer
    ]


def test_plan_rules_are_marked_with_their_direction(tmp_path):
    def group(name, **rules):
        return {
            "address": f"aws_security_group.{name}",
            "mode": "managed",
            "type": "aws_security_group",
            "name": name,
            "values": {"id": f"sg-{name}", "ingress": [], "egress": [], **rules},
        }

    def rule(port, **peer):
        return {
            "from_port": port,
            "to_port": port,
            "protocol": "tcp",
            "cidr_blocks": [],
            "ipv6_cidr_blocks": [],
            "security_groups": [],
            "prefix_list_ids": [],
            "self": False,
            "description": "",
            **peer,
        }

    resources = [
        group("app"),
        group(
            "store",
            ingress=[rule(5432, security_groups=["sg-app"])],
            egress=[rule(443, cidr_blocks=["0.0.0.0/0"])],
        ),
    ]
    plan = {
        "format_version": "1.2",
        "complete": True,
        "planned_values": {"root_module": {"resources": resources}},
        "resource_changes": [
            {"address": item["address"], "change": {"actions": ["create"]}}
            for item in resources
        ],
    }
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(plan), encoding="utf-8")

    graph = parse_terraform_plan(path)

    assert sorted((edge.reason.split(" ")[0], _rule(edge)) for edge in graph.edges) == [
        ("Egress", "egress"),
        ("Ingress", "ingress"),
    ]


# The artifact


def test_field_is_written_only_for_a_rule():
    assert edge_to_dict(_edge("r", NetworkRule.EGRESS))["network_rule"] == "egress"
    assert edge_to_dict(_edge("r", NetworkRule.INGRESS))["network_rule"] == "ingress"
    assert "network_rule" not in edge_to_dict(_edge("r"))


@pytest.mark.parametrize("scan", [_kubernetes, _terraform])
def test_snapshot_keeps_the_field(tmp_path, scan):
    graph = scan(tmp_path / "source", "alpha")
    (tmp_path / "out").mkdir()
    render_json(graph, str(tmp_path / "out"))

    loaded = read_graph(tmp_path / "out" / "boundaries.json")

    assert [edge.network_rule for edge in loaded.edges] == [
        edge.network_rule for edge in graph.edges
    ]
    assert _scored(loaded) == _scored(graph)
    assert _rules(loaded)


def _record(**fields):
    return {
        "from_node": "boundary:app",
        "to_node": "boundary:store",
        "type": "crosses_boundary",
        "evidence": [],
        "from_boundary": None,
        "to_boundary": None,
        "reason": "Ingress rule ports 5432-5432 protocol tcp",
        **fields,
    }


def _diff(*records):
    return {
        "added_nodes": [],
        "removed_nodes": [],
        "added_edges": list(records),
        "removed_edges": [],
    }


@pytest.mark.parametrize("value", ["ingress", "egress"])
def test_diff_keeps_the_field(value):
    (edge,) = read_diff(_diff(_record(network_rule=value))).added_edges

    assert edge.network_rule == NetworkRule(value)


@pytest.mark.parametrize(
    "value",
    ["Ingress", "both", "", None, True, 1, ["ingress"], {"direction": "ingress"}],
)
def test_unknown_rule_value_is_rejected(value):
    with pytest.raises(ValueError, match="network_rule must be ingress or egress"):
        read_diff(_diff(_record(network_rule=value)))


def test_artifact_without_the_field_has_no_signal():
    """An artifact of an earlier version is not scored by the words it holds."""
    diff = read_diff(_diff(_record()))

    (edge,) = diff.added_edges
    assert edge.network_rule is None
    (finding,) = assess_diff_risk(diff)["findings"]
    assert (finding["score"], finding["signals"]) == (4, ["edge_type=crosses_boundary"])


def test_artifact_with_the_field_has_the_signal():
    (finding,) = assess_diff_risk(read_diff(_diff(_record(network_rule="ingress"))))[
        "findings"
    ]

    assert (finding["score"], finding["signals"]) == (
        5,
        ["edge_type=crosses_boundary", SIGNAL],
    )


def test_one_relationship_cannot_be_recorded_with_and_without_the_field():
    with pytest.raises(ValueError, match="duplicate relationships"):
        read_diff(_diff(_record(), _record(network_rule="ingress")))


# Comparisons


def test_field_is_not_part_of_what_a_relationship_is(tmp_path):
    """A snapshot of an earlier version compares equal to one of this version."""
    graph = _terraform(tmp_path, "alpha")
    earlier = BoundaryGraph(
        graph.nodes,
        [
            Edge(
                edge.from_node,
                edge.to_node,
                edge.type,
                edge.evidence,
                reason=edge.reason,
                exposure=edge.exposure,
            )
            for edge in graph.edges
        ],
    )

    for base, head in ((earlier, graph), (graph, earlier)):
        diff = compute_diff(base, head)
        assert diff.added_edges == [] and diff.removed_edges == []


def test_new_rule_carries_the_field_through_diff_and_policy(tmp_path):
    runner = CliRunner()
    for side, rules in (
        ("base", ""),
        (
            "head",
            'ingress { from_port = 5432\n to_port = 5432\n protocol = "tcp"\n security_groups = [aws_security_group.app.id] }',
        ),
    ):
        source = tmp_path / f"{side}-src"
        source.mkdir()
        (source / "main.tf").write_text(
            'resource "aws_security_group" "app" {\n  name = "app"\n}\n'
            'resource "aws_security_group" "store" {\n  name = "store"\n'
            f"  {rules}\n}}\n",
            encoding="utf-8",
        )
        scan = runner.invoke(
            app, ["scan", "--path", str(source), "--out", str(tmp_path / side)]
        )
        assert scan.exit_code == 0, scan.output
    result = runner.invoke(
        app,
        [
            "diff",
            "--base",
            str(tmp_path / "base"),
            "--head",
            str(tmp_path / "head"),
            "--out",
            str(tmp_path / "diff"),
        ],
    )
    assert result.exit_code == 0, result.output

    data = json.loads((tmp_path / "diff" / "diff.json").read_text(encoding="utf-8"))

    (added,) = data["added_edges"]
    assert added["network_rule"] == "ingress"
    (finding,) = [
        item
        for item in assess_diff_risk(read_diff(data))["findings"]
        if item["kind"] == "edge"
    ]
    assert (finding["score"], finding["signals"]) == (
        5,
        ["edge_type=crosses_boundary", SIGNAL],
    )
