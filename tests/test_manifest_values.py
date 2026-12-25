"""A manifest value that JSON cannot hold does not break the scan output."""

import json
import math

import pytest
from typer.testing import CliRunner

from boundarydiff.cli import app
from boundarydiff.diff.risk import _rbac_privileges
from boundarydiff.parsers.k8s import parse_k8s_manifests
from boundarydiff.parsers.plain import plain

ROLE = """\
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {{name: reader, namespace: default}}
rules:
  - apiGroups: [""]
    resources: {resources}
    verbs: {verbs}
"""
INGRESS = """\
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata: {{name: web, namespace: default}}
spec:
  rules:
    - host: {value}
      http:
        paths:
          - path: /
            pathType: Prefix
            backend: {{service: {{name: web, port: {{number: 80}}}}}}
"""
DEPLOYMENT = """\
apiVersion: apps/v1
kind: Deployment
metadata: {{name: web, namespace: default}}
spec:
  template:
    metadata: {{labels: {{app: web}}}}
    spec: {{serviceAccountName: {value}, containers: [{{name: c, image: nginx}}]}}
"""
BINDING = """\
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {{name: grant, namespace: default}}
subjects: [{{kind: User, name: {subject}}}]
roleRef: {{kind: Role, name: {role}}}
"""


NAMED_ROLE = """\
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {{name: reader, namespace: default}}
rules:
  - apiGroups: [""]
    resources: [configmaps]
    resourceNames:
      - {value}
    verbs: [get]
"""
SERVICE_ACCOUNT = """\
apiVersion: v1
kind: ServiceAccount
metadata:
  name: {name}
  namespace: {namespace}
"""
SELECTED = """\
apiVersion: apps/v1
kind: Deployment
metadata: {{name: web, namespace: default}}
spec:
  template:
    metadata:
      labels:
        release: {label}
    spec: {{containers: [{{name: c, image: nginx}}]}}
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {{name: deny, namespace: default}}
spec:
  podSelector:
    matchLabels:
      release: {selector}
  policyTypes: [Ingress]
"""


def _strict(text):
    def reject(constant):
        raise ValueError(f"{constant} is not JSON")

    return json.loads(text, parse_constant=reject)


def _scan(tmp_path, manifest, expected=0):
    """Scan one manifest, then read the artifact back the way a diff does."""
    source = tmp_path / "in"
    source.mkdir()
    (source / "manifest.yaml").write_text(manifest, encoding="utf-8")
    runner = CliRunner()
    out = tmp_path / "out"
    result = runner.invoke(app, ["scan", "--path", str(source), "--out", str(out)])
    assert result.exit_code == expected, result.output
    if expected:
        return result.output
    artifact = _strict((out / "boundaries.json").read_text(encoding="utf-8"))
    compared = runner.invoke(
        app,
        ["diff", "--base", str(out), "--head", str(out), "--out", str(tmp_path / "d")],
    )
    assert compared.exit_code == 0, compared.output
    return {node["id"]: node for node in artifact["nodes"]}


def _rules(nodes):
    return nodes["boundary:rbac_role:default:reader"]["metadata"]["rules"]


def test_date_in_role_rules_is_recorded_as_text(tmp_path):
    nodes = _scan(tmp_path, ROLE.format(resources="[configmaps]", verbs="[2001-01-01]"))

    assert _rules(nodes) == [
        {"apiGroups": [""], "resources": ["configmaps"], "verbs": ["2001-01-01"]}
    ]


def test_timestamp_in_role_rules_is_recorded_as_text(tmp_path):
    nodes = _scan(
        tmp_path,
        ROLE.format(resources="[configmaps]", verbs="[2001-01-01T10:20:30Z]"),
    )

    assert _rules(nodes)[0]["verbs"] == ["2001-01-01T10:20:30Z"]


# Kubernetes reads each of these as text. YAML 1.1 reads a timestamp, a
# number in base 60, and a value that PyYAML cannot construct at all.
@pytest.mark.parametrize(
    "value",
    [
        "2001-01-01",
        "2001-1-1",
        "2001-01-01T10:20:30Z",
        "2001-01-01T10:20:30",
        "2001-01-01 10:20:30",
        "2001-01-01t10:20:30.5+02:00",
        "12:30",
        "1:30:00",
        "-1:30",
        "+1:5",
        "190:20:30.15",
        "=",
    ],
)
def test_value_that_kubernetes_reads_as_text_is_recorded_as_written(tmp_path, value):
    nodes = _scan(tmp_path, NAMED_ROLE.format(value=value))

    assert _rules(nodes)[0]["resourceNames"] == [value]


@pytest.mark.parametrize(
    "value,expected",
    [
        ("yes", True),
        ("Off", False),
        ("true", True),
        ("~", None),
        ("null", None),
        ("7", 7),
        ("-7", -7),
        ("010", 8),
        ("0x1F", 31),
        ("0b101", 5),
        ("1_000", 1000),
        ("1.5", 1.5),
        (".5", 0.5),
        ("1.5e+3", 1500.0),
        ("685_230.15", 685230.15),
    ],
)
def test_value_that_kubernetes_reads_as_another_type_is_not_text(
    tmp_path, value, expected
):
    nodes = _scan(tmp_path, NAMED_ROLE.format(value=value))

    recorded = _rules(nodes)[0]["resourceNames"]
    assert recorded == [expected]
    assert type(recorded[0]) is type(expected)


def test_value_tagged_as_a_timestamp_is_recorded_in_iso_form(tmp_path):
    nodes = _scan(tmp_path, NAMED_ROLE.format(value="!!timestamp 2001-01-01T10:20:30Z"))

    assert _rules(nodes)[0]["resourceNames"] == ["2001-01-01T10:20:30+00:00"]


@pytest.mark.parametrize(
    "name,namespace",
    [
        ("2001-01-01", "default"),
        ("app", "2001-01-01"),
        ("2001-01-01", "2002-02-02"),
        ("12:30", "default"),
    ],
    ids=["name", "namespace", "both", "base 60 name"],
)
def test_resource_named_like_a_date_is_scanned(tmp_path, name, namespace):
    nodes = _scan(tmp_path, SERVICE_ACCOUNT.format(name=name, namespace=namespace))

    assert nodes[f"identity:sa:{namespace}:{name}"]["name"] == name


@pytest.mark.parametrize(
    "label,selector",
    [
        ("2001-01-01", "2001-01-01"),
        ('"2001-01-01"', "2001-01-01"),
        ("2001-01-01", '"2001-01-01"'),
        ("2001-01-01T10:20:30Z", "'2001-01-01T10:20:30Z'"),
        ("12:30", '"12:30"'),
    ],
    ids=["both bare", "label quoted", "selector quoted", "timestamp", "base 60"],
)
def test_selector_written_like_a_date_matches_the_same_label(tmp_path, label, selector):
    (tmp_path / "manifest.yaml").write_text(
        SELECTED.format(label=label, selector=selector), encoding="utf-8"
    )

    graph = parse_k8s_manifests(str(tmp_path))

    nodes = {node.id: node for node in graph.nodes}
    assert nodes["workload:default:web"].metadata["network_isolation"] == {
        "ingress": "isolated",
        "egress": "unrestricted",
    }


def test_selector_written_like_a_date_does_not_match_another_spelling(tmp_path):
    (tmp_path / "manifest.yaml").write_text(
        SELECTED.format(
            label="2001-01-01T10:20:30Z", selector="2001-01-01T10:20:30+00:00"
        ),
        encoding="utf-8",
    )

    with pytest.warns(UserWarning, match="matched no modeled workloads"):
        graph = parse_k8s_manifests(str(tmp_path))

    nodes = {node.id: node for node in graph.nodes}
    assert nodes["workload:default:web"].metadata["network_isolation"] == {
        "ingress": "unrestricted",
        "egress": "unrestricted",
    }


def test_set_in_role_rules_is_recorded_as_a_mapping(tmp_path):
    # YAML reads a set as a mapping of its members to null.
    nodes = _scan(
        tmp_path,
        ROLE.format(resources="!!set {pods: null, secrets: null}", verbs="[get]"),
    )

    assert _rules(nodes)[0]["resources"] == {"pods": None, "secrets": None}


def test_number_that_is_not_finite_in_role_rules_is_recorded_as_text(tmp_path):
    nodes = _scan(
        tmp_path,
        ROLE.format(resources="[configmaps]", verbs="[get, .nan, .inf, -.inf, 1.5]"),
    )

    assert _rules(nodes)[0]["verbs"] == ["get", "nan", "inf", "-inf", 1.5]


def test_binary_in_role_rules_is_recorded_as_text(tmp_path):
    nodes = _scan(
        tmp_path, ROLE.format(resources="[configmaps]", verbs="[!!binary Z2V0]")
    )

    assert _rules(nodes)[0]["verbs"] == ["get"]


def test_keys_that_are_not_text_are_recorded_as_json_would_write_them(tmp_path):
    manifest = ROLE.format(resources="[configmaps]", verbs="[get]") + (
        "    2: two\n    true: yes\n    null: none\n    2001-01-01: date\n"
    )

    nodes = _scan(tmp_path, manifest)

    rule = _rules(nodes)[0]
    assert {key: rule[key] for key in ("2", "true", "null", "2001-01-01")} == {
        "2": "two",
        "true": True,
        "null": "none",
        "2001-01-01": "date",
    }


def test_rule_with_an_odd_value_keeps_its_other_values_and_flags(tmp_path):
    source = tmp_path / "in"
    source.mkdir()
    (source / "role.yaml").write_text(
        ROLE.format(resources='["*"]', verbs='["*", .nan]'), encoding="utf-8"
    )

    graph = parse_k8s_manifests(str(source))

    rules = graph.nodes[0].metadata["rules"]
    assert rules[0]["verbs"] == ["*", "nan"]
    assert _rbac_privileges(rules) == {
        "rbac_wildcard_verbs",
        "rbac_wildcard_resources",
    }


@pytest.mark.parametrize(
    "manifest,node_id,name",
    [
        (INGRESS.format(value="2001-01-01"), "endpoint:2001-01-01", "2001-01-01"),
        (INGRESS.format(value="123"), "endpoint:123", "123"),
        (INGRESS.format(value="1.5"), "endpoint:1.5", "1.5"),
        (
            DEPLOYMENT.format(value="2001-01-01"),
            "identity:sa:default:2001-01-01",
            "2001-01-01",
        ),
        (DEPLOYMENT.format(value="7"), "identity:sa:default:7", "7"),
        (
            BINDING.format(subject="2001-01-01", role="reader"),
            "identity:user:2001-01-01",
            "2001-01-01",
        ),
        (BINDING.format(subject="5", role="reader"), "identity:user:5", "5"),
        (
            BINDING.format(subject="ann", role="2002-02-02"),
            "boundary:rbac_role:default:2002-02-02",
            "2002-02-02",
        ),
        (
            BINDING.format(subject="ann", role="true"),
            "boundary:rbac_role:default:True",
            "True",
        ),
    ],
    ids=[
        "ingress host date",
        "ingress host number",
        "ingress host decimal",
        "service account date",
        "service account number",
        "subject date",
        "subject number",
        "role reference date",
        "role reference boolean",
    ],
)
def test_name_that_is_not_text_is_recorded_as_text(tmp_path, manifest, node_id, name):
    nodes = _scan(tmp_path, manifest)

    assert nodes[node_id]["name"] == name


@pytest.mark.parametrize(
    "manifest",
    [
        INGRESS.format(value="[a, b]"),
        INGRESS.format(value="{a: b}"),
        DEPLOYMENT.format(value="[a]"),
        BINDING.format(subject="[ann]", role="reader"),
        BINDING.format(subject="ann", role="{a: b}"),
    ],
    ids=["host list", "host mapping", "account list", "subject list", "role mapping"],
)
def test_name_that_is_not_one_value_is_rejected_by_file_name(tmp_path, manifest):
    output = _scan(tmp_path, manifest, expected=1)

    assert "manifest.yaml: invalid Kubernetes resource shape" in output
    assert not (tmp_path / "out" / "boundaries.json").exists()


def test_two_scans_of_a_set_write_the_same_artifact(tmp_path):
    members = ", ".join(f"r{index}: null" for index in range(40))
    manifest = ROLE.format(resources=f"!!set {{{members}}}", verbs="[get]")
    for side in ("a", "b"):
        (tmp_path / side).mkdir()
        _scan(tmp_path / side, manifest)

    first, second = (
        (tmp_path / side / "out" / "boundaries.json").read_text(encoding="utf-8")
        for side in ("a", "b")
    )

    assert first == second


def test_values_shared_through_an_anchor_are_read(tmp_path):
    manifest = (
        "apiVersion: rbac.authorization.k8s.io/v1\n"
        "kind: Role\n"
        "metadata: {name: reader, namespace: default}\n"
        "rules:\n"
        "  - &rule {apiGroups: [''], resources: &names [configmaps], verbs: [get]}\n"
        "  - *rule\n"
        "  - {apiGroups: [apps], resources: *names, verbs: [get]}\n"
        "  - {<<: *rule, verbs: [list]}\n"
    )

    nodes = _scan(tmp_path, manifest)

    assert [rule["verbs"] for rule in _rules(nodes)] == [
        ["get"],
        ["get"],
        ["get"],
        ["list"],
    ]


def test_document_that_contains_itself_is_rejected_by_file_name(tmp_path):
    manifest = (
        "apiVersion: rbac.authorization.k8s.io/v1\n"
        "kind: Role\n"
        "metadata: {name: reader, namespace: default}\n"
        "rules: &rules\n"
        "  - {apiGroups: [''], resources: [configmaps], verbs: *rules}\n"
    )

    output = _scan(tmp_path, manifest, expected=1)

    assert "manifest.yaml: invalid Kubernetes resource shape" in output
    assert not (tmp_path / "out" / "boundaries.json").exists()


def test_manifest_nested_beyond_what_the_loader_reads_is_rejected_by_file_name(
    tmp_path,
):
    manifest = ROLE.format(resources="[configmaps]", verbs="[" * 5000 + "]" * 5000)

    output = _scan(tmp_path, manifest, expected=1)

    assert "manifest.yaml: YAML is nested too deeply" in output
    assert not (tmp_path / "out" / "boundaries.json").exists()


def test_rules_nested_beyond_what_is_recorded_are_rejected_by_file_name(tmp_path):
    manifest = ROLE.format(resources="[configmaps]", verbs="[" * 150 + "]" * 150)

    output = _scan(tmp_path, manifest, expected=1)

    assert "manifest.yaml: invalid Kubernetes resource shape" in output
    assert not (tmp_path / "out" / "boundaries.json").exists()


def test_document_of_another_kind_is_not_read_for_values(tmp_path):
    manifest = "kind: Other\nvalues: &values\n  - *values\n  - .nan\n"

    assert _scan(tmp_path, manifest) == {}


def test_plain_keeps_what_json_holds():
    value = {"a": [1, 1.5, True, None, "x"], "b": {"c": []}}

    assert plain(value) == value
    assert plain(value) is not value


def test_plain_converts_what_json_does_not_hold():
    import datetime

    converted = plain(
        {
            1: datetime.date(2001, 1, 1),
            False: datetime.datetime(2001, 1, 1, 10, 20, 30),
            None: {"b", "a"},
            1.5: (1, 2),
            "nan": math.nan,
            "inf": -math.inf,
            "bytes": b"get\xff",
            "other": object,
        }
    )

    assert converted == {
        "1": "2001-01-01",
        "false": "2001-01-01T10:20:30",
        "null": {"a": None, "b": None},
        "1.5": [1, 2],
        "nan": "nan",
        "inf": "-inf",
        "bytes": "get\ufffd",
        "other": "<class 'object'>",
    }
    assert _strict(json.dumps(converted, allow_nan=False)) == converted


def test_plain_rejects_a_value_that_contains_itself():
    value: list = [1]
    value.append({"again": value})

    with pytest.raises(ValueError, match="contains itself"):
        plain(value)


def test_plain_accepts_a_value_that_is_shared_and_not_nested_in_itself():
    shared = ["a"]

    assert plain({"x": shared, "y": [shared, shared]}) == {
        "x": ["a"],
        "y": [["a"], ["a"]],
    }


def test_plain_rejects_a_value_that_is_nested_too_deeply():
    value: list = []
    for _ in range(100_000):
        value = [value]

    with pytest.raises(ValueError, match="nested too deeply"):
        plain(value)
