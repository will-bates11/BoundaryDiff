import json

import pytest

from boundarydiff.diff.diff import compute_diff
from boundarydiff.model.artifacts import read_graph
from boundarydiff.model.boundary import BoundaryGraph, ExposureState
from boundarydiff.parsers.k8s import parse_k8s_manifests
from boundarydiff.policy.policy import check_policy
from boundarydiff.render.json import render_json

ALB_INGRESS = """\
kind: IngressClass
metadata: {name: application}
spec: {controller: ingress.k8s.aws/alb}
---
kind: Ingress
metadata:
  name: frontend
  annotations:
    alb.ingress.kubernetes.io/scheme: {scheme}
spec:
  ingressClassName: application
  rules:
    - host: public.example.test
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service:
                name: frontend
                port: {number: 80}
"""


@pytest.mark.parametrize(
    "scheme,state",
    [
        ("internet-facing", ExposureState.PUBLIC),
        ("internal", ExposureState.PRIVATE),
        ("unrecognized", ExposureState.UNKNOWN),
    ],
)
def test_ingress_uses_controller_evidence(tmp_path, scheme, state):
    manifest = tmp_path / "ingress.yml"
    manifest.write_text(ALB_INGRESS.replace("{scheme}", scheme), encoding="utf-8")
    graph = parse_k8s_manifests(str(tmp_path))
    exposure = graph.edges[0].exposure
    assert exposure.state == state
    assert "ALB ingress scheme" in exposure.basis
    render_json(graph, str(tmp_path))
    recovered = read_graph(tmp_path / "boundaries.json")
    assert recovered.edges[0].exposure == exposure


@pytest.mark.parametrize(
    "handling,blocks", [("block", True), ("allow", False), ("warn", False)]
)
def test_unknown_ingress_policy(tmp_path, handling, blocks):
    manifest = tmp_path / "ingress.yml"
    manifest.write_text(
        ALB_INGRESS.replace("{scheme}", "internet-facing").replace(
            "ingress.k8s.aws/alb", "example.test/controller"
        ),
        encoding="utf-8",
    )
    graph = parse_k8s_manifests(str(tmp_path))
    assert graph.edges[0].exposure.state == ExposureState.UNKNOWN
    policy = tmp_path / "rule.yaml"
    policy.write_text(
        "rules:\n"
        "  - type: no_new_public_ingress\n"
        f"    unknown_exposure: {handling}\n",
        encoding="utf-8",
    )
    diff = compute_diff(BoundaryGraph([], []), graph)
    if handling == "warn":
        with pytest.warns(UserWarning, match="Unknown ingress exposure"):
            violations = check_policy(diff, str(policy))
    else:
        violations = check_policy(diff, str(policy))
    assert bool(violations) is blocks


def test_private_ingress_uses_evidence_before_legacy_markers(tmp_path):
    manifest = tmp_path / "ingress.yaml"
    manifest.write_text(ALB_INGRESS.replace("{scheme}", "internal"), encoding="utf-8")
    graph = parse_k8s_manifests(str(tmp_path))
    policy = tmp_path / "rule.yaml"
    policy.write_text("rules: [{type: no_new_public_ingress}]\n", encoding="utf-8")
    assert check_policy(compute_diff(BoundaryGraph([], []), graph), str(policy)) == []


def test_network_policy_models_namespace_expressions_cidrs_and_egress(tmp_path):
    data = [
        {
            "kind": "Namespace",
            "metadata": {"name": "clients", "labels": {"team": "web"}},
        },
        {"kind": "Namespace", "metadata": {"name": "other", "labels": {"team": "ops"}}},
    ]
    for namespace, name, labels in [
        ("default", "api", {"app": "api"}),
        ("clients", "frontend", {"role": "frontend", "enabled": "yes"}),
        ("clients", "disabled", {"role": "frontend"}),
        ("other", "frontend", {"role": "frontend", "enabled": "yes"}),
    ]:
        data.append(
            {
                "kind": "Deployment",
                "metadata": {"name": name, "namespace": namespace},
                "spec": {"template": {"metadata": {"labels": labels}}},
            }
        )
    selected_peer = {
        "namespaceSelector": {"matchLabels": {"team": "web"}},
        "podSelector": {
            "matchExpressions": [
                {"key": "role", "operator": "In", "values": ["frontend"]},
                {"key": "enabled", "operator": "Exists"},
            ]
        },
    }
    data.append(
        {
            "kind": "NetworkPolicy",
            "metadata": {"name": "api-access"},
            "spec": {
                "podSelector": {"matchLabels": {"app": "api"}},
                "policyTypes": ["Ingress", "Egress"],
                "ingress": [
                    {"from": [selected_peer]},
                    {
                        "from": [
                            {
                                "ipBlock": {
                                    "cidr": "0.0.0.0/0",
                                    "except": ["192.0.2.0/24"],
                                }
                            }
                        ]
                    },
                ],
                "egress": [{"to": [{"ipBlock": {"cidr": "10.10.0.0/24"}}]}],
            },
        }
    )
    (tmp_path / "policy.yaml").write_text(
        "\n---\n".join(json.dumps(resource) for resource in data), encoding="utf-8"
    )
    graph = parse_k8s_manifests(str(tmp_path))
    connections = {
        (edge.from_node, edge.to_node): edge
        for edge in graph.edges
        if edge.reason.startswith("NetworkPolicy")
    }
    assert set(connections) == {
        ("workload:clients:frontend", "workload:default:api"),
        ("endpoint:cidr:0.0.0.0/0", "workload:default:api"),
        ("workload:default:api", "endpoint:cidr:10.10.0.0/24"),
    }
    world = connections[("endpoint:cidr:0.0.0.0/0", "workload:default:api")]
    assert world.exposure.state == ExposureState.PUBLIC
    assert "except 192.0.2.0/24" in world.reason
