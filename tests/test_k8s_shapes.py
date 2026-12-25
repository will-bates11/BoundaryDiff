"""Kubernetes manifests with unusual but valid shapes, and invalid ones."""

import textwrap

import pytest

from boundarydiff.model.boundary import EdgeType
from boundarydiff.parsers.k8s import parse_k8s_manifests

SERVICES = """
apiVersion: v1
kind: Service
metadata: {name: backend, namespace: team-a}
spec: {selector: {app: backend}, ports: [{port: 80}]}
---
apiVersion: v1
kind: Service
metadata: {name: backend, namespace: team-b}
spec: {selector: {app: backend}, ports: [{port: 80}]}
"""


def _deployment(value: str) -> str:
    return textwrap.dedent(f"""
        ---
        apiVersion: apps/v1
        kind: Deployment
        metadata: {{name: web, namespace: team-a}}
        spec:
          template:
            metadata: {{labels: {{app: web}}}}
            spec:
              containers:
                - name: web
                  image: nginx
                  env:
                    - name: TARGET
                      value: '{value}'
        """)


def _calls(tmp_path, value):
    (tmp_path / "app.yaml").write_text(SERVICES + _deployment(value), encoding="utf-8")
    graph = parse_k8s_manifests(str(tmp_path))
    return [edge.to_node for edge in graph.edges if edge.type == EdgeType.CALLS]


@pytest.mark.parametrize(
    ("value", "targets"),
    [
        ("backend", ["workload:team-a:backend"]),
        ("http://backend:8080/api", ["workload:team-a:backend"]),
        ("backend.team-b", ["workload:team-b:backend"]),
        ("http://backend.team-b.svc.cluster.local:8080", ["workload:team-b:backend"]),
        ("backend.team-a.svc", ["workload:team-a:backend"]),
        # An external host that happens to start with a Service name.
        ("https://backend.example.com", []),
        ("backend.missing.svc.cluster.local", []),
    ],
)
def test_env_value_resolves_service_in_the_named_namespace(tmp_path, value, targets):
    assert _calls(tmp_path, value) == targets


@pytest.mark.parametrize(
    "value",
    ['["a.example.com","b.example.com"]', "[::1", "http://[bad", "{}", "a b c"],
)
def test_env_value_that_is_not_a_url_is_not_an_error(tmp_path, value):
    assert _calls(tmp_path, value) == []


@pytest.mark.parametrize(
    "manifest",
    [
        "kind: Ingress\nmetadata: {name: web}\nspec:\n  rules:\n",
        "kind: Ingress\nmetadata: {name: web}\nspec:\n  rules:\n    - host: a\n      http:\n",
        "kind: RoleBinding\nmetadata: {name: rb}\nsubjects:\nroleRef: {kind: Role, name: r}\n",
        "kind: ClusterRoleBinding\nmetadata: {name: rb}\nsubjects:\nroleRef:\n",
        "kind: Deployment\nmetadata: {name: d}\nspec:\n  template:\n    spec:\n      containers:\n",
        "kind: Deployment\nmetadata: {name: d}\nspec:\n  template:\n    spec:\n"
        "      containers:\n        - name: c\n          env:\n",
    ],
)
def test_null_collections_are_empty(tmp_path, manifest):
    (tmp_path / "resource.yaml").write_text(manifest, encoding="utf-8")
    graph = parse_k8s_manifests(str(tmp_path))
    assert graph.coverage.inputs == ("resource.yaml",)


@pytest.mark.parametrize(
    "manifest",
    [
        "kind: Ingress\nmetadata: {name: web}\nspec:\n  rules: [text]\n",
        "kind: RoleBinding\nmetadata: {name: rb}\nsubjects: [text]\n"
        "roleRef: {kind: Role, name: r}\n",
        "kind: Deployment\nmetadata: {name: d}\nspec:\n  template:\n    spec:\n"
        "      containers: [text]\n",
    ],
)
def test_invalid_relationship_shape_names_the_manifest(tmp_path, manifest):
    (tmp_path / "broken.yaml").write_text(manifest, encoding="utf-8")
    with pytest.raises(ValueError, match="broken.yaml: invalid Kubernetes resource"):
        parse_k8s_manifests(str(tmp_path))
