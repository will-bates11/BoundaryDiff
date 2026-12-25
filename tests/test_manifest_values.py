"""A manifest value that JSON cannot hold does not break the scan output."""

import json
import math
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from boundarydiff.cli import app
from boundarydiff.diff.risk import _rbac_privileges
from boundarydiff.parsers.k8s import parse_k8s_manifests
from boundarydiff.parsers.manifest_yaml import ManifestLoader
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
        ("1.5e+3", 1500),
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


# What Kubernetes reads, recorded from the library that converts a manifest
# to JSON before the API server sees it.

READINGS = Path(__file__).parent / "kubernetes_yaml" / "readings.tsv"


def _readings():
    for line in READINGS.read_text(encoding="utf-8").splitlines():
        if line and not line.startswith("#"):
            document, reading = line.split("\t")
            yield document, json.loads(reading)


def _same(ours, theirs):
    """Whether a value is the one that the JSON of Kubernetes holds."""
    if isinstance(theirs, dict):
        return (
            isinstance(ours, dict)
            and list(ours) == list(theirs)
            and all(_same(ours[key], theirs[key]) for key in theirs)
        )
    if isinstance(theirs, list):
        return (
            isinstance(ours, list)
            and len(ours) == len(theirs)
            and all(map(_same, ours, theirs))
        )
    if isinstance(theirs, (int, float)) and not isinstance(theirs, bool):
        if isinstance(ours, bool) or not isinstance(ours, (int, float)):
            return False
        # Past 64 bits a JSON reader holds a number as a float either way.
        whole = abs(theirs) >= 2**63 or isinstance(ours, int) == isinstance(theirs, int)
        return float(ours) == float(theirs) and whole
    return type(ours) is type(theirs) and ours == theirs


def test_recorded_readings_cover_every_kind_of_value():
    readings = dict(_readings())

    assert len(readings) > 1500
    for document, reading in (
        ("v: y", True),
        ("v: N", False),
        ("v: 0o10", 8),
        ("v: 08", 8),
        ("v: 1e3", 1000),
        ("v: 1.5e3", 1500),
        ("v: 2001-01-01", "2001-01-01"),
        ("v: 12:30", "12:30"),
        ("v: =", "="),
    ):
        assert readings[document] == {"v": reading}


def test_every_recorded_value_is_read_as_kubernetes_reads_it():
    different = []
    for document, theirs in _readings():
        try:
            ours = yaml.load(document, Loader=ManifestLoader)
        except yaml.YAMLError as exc:
            ours = exc
        if not _same(ours, theirs):
            different.append((document, ours, theirs))

    assert different == []


@pytest.mark.parametrize(
    "value,expected",
    [
        ("y", True),
        ("Y", True),
        ("n", False),
        ("N", False),
        ("0o10", 8),
        ("0O10", 8),
        ("-0o10", -8),
        ("0X1F", 31),
        ("08", 8),
        ("1e3", 1000),
        ("1.5e3", 1500),
        ("1E3", 1000),
        ("-.5", -0.5),
        ("+.5", 0.5),
        ("1e-3", 0.001),
        ("80.0", 80),
        ("-0.0", 0),
        # Too large for a 64 bit integer, so it stays a decimal.
        ("1e30", 1e30),
        ("-1e30", -1e30),
        ("18446744073709551615", 18446744073709551615),
    ],
)
def test_value_that_kubernetes_reads_as_a_boolean_or_a_number_is_one(
    tmp_path, value, expected
):
    nodes = _scan(tmp_path, NAMED_ROLE.format(value=value))

    recorded = _rules(nodes)[0]["resourceNames"]
    assert recorded == [expected]
    assert type(recorded[0]) is type(expected)


# Each of these looks like a number or a word that YAML reads, and is text.
@pytest.mark.parametrize(
    "value",
    [
        "yEs",
        "tRUE",
        "t",
        "Inf",
        "nan",
        "0o18",
        "0b102",
        "0xG",
        "1e",
        "1e3.5",
        "1e999",
        "1.5.3",
        "0x1p-2",
        "+0xFFFFFFFFFFFFFFFF",
        "1,000",
        "v1",
    ],
)
def test_value_that_only_resembles_a_number_or_a_boolean_is_text(tmp_path, value):
    nodes = _scan(tmp_path, NAMED_ROLE.format(value=value))

    assert _rules(nodes)[0]["resourceNames"] == [value]


@pytest.mark.parametrize(
    "value,expected",
    [
        ('"y"', "y"),
        ("'n'", "n"),
        ('"1e3"', "1e3"),
        ("'08'", "08"),
        ("!!str y", "y"),
        ("!!str 0o10", "0o10"),
        ("!!int 0o10", 8),
        ('!!int "12"', 12),
        ("!!float 1", 1),
        ("!!bool y", True),
        ('!!bool "no"', False),
        ("!!null ~", None),
    ],
)
def test_quoted_or_tagged_value_is_read_as_kubernetes_reads_it(
    tmp_path, value, expected
):
    nodes = _scan(tmp_path, NAMED_ROLE.format(value=value))

    recorded = _rules(nodes)[0]["resourceNames"]
    assert recorded == [expected]
    assert type(recorded[0]) is type(expected)


@pytest.mark.parametrize(
    "value",
    [
        "!!int 08",
        "!!int 1e3",
        "!!int 1.0",
        "!!int abc",
        "!!int",
        "!!float abc",
        "!!bool maybe",
        "!!null x",
    ],
)
def test_value_that_does_not_fit_its_tag_is_invalid_yaml(tmp_path, value):
    """Kubernetes rejects the manifest, and the scan names the file and line."""
    output = _scan(tmp_path, NAMED_ROLE.format(value=value), expected=1)

    assert "manifest.yaml:8: invalid YAML" in output
    assert "Traceback" not in output


def test_ports_are_read_as_the_numbers_that_kubernetes_reads(tmp_path):
    (tmp_path / "service.yaml").write_text(
        """\
apiVersion: v1
kind: Service
metadata: {name: web, namespace: default}
spec:
  type: LoadBalancer
  selector: {app: web}
  ports:
    - port: 1e3
    - port: 0o10
    - port: 08
    - port: 443.0
""",
        encoding="utf-8",
    )

    graph = parse_k8s_manifests(str(tmp_path))

    assert [edge.reason for edge in graph.edges] == [
        "Service type LoadBalancer exposes ports 1000/TCP, 443/TCP, 8/TCP, 8/TCP"
    ]


@pytest.mark.parametrize(
    "name,namespace",
    [("y", "default"), ("N", "default"), ("app", "n"), ("08", "default")],
)
def test_resource_whose_name_kubernetes_reads_as_another_type_is_rejected(
    tmp_path, name, namespace
):
    """The API server rejects it, like any other name that is not text."""
    output = _scan(
        tmp_path, SERVICE_ACCOUNT.format(name=name, namespace=namespace), expected=1
    )

    assert "manifest.yaml: invalid Kubernetes resource shape" in output


@pytest.mark.parametrize("name", ['"y"', "'N'", '"08"', "yy", "no1"])
def test_resource_whose_name_is_text_is_scanned(tmp_path, name):
    nodes = _scan(tmp_path, SERVICE_ACCOUNT.format(name=name, namespace="default"))

    assert f"identity:sa:default:{name.strip(chr(34) + chr(39))}" in nodes


KEYED = """\
apiVersion: apps/v1
kind: Deployment
metadata: {{name: web, namespace: default}}
spec:
  template:
    metadata:
      labels: {{{label}: a}}
    spec: {{containers: [{{name: c, image: nginx}}]}}
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {{name: deny, namespace: default}}
spec:
  podSelector:
    matchLabels: {{{selector}: a}}
  policyTypes: [Ingress]
"""


@pytest.mark.parametrize(
    "label,selector",
    [
        ("y", '"true"'),
        ("yes", "on"),
        ("N", '"false"'),
        ("08", '"8"'),
        ("1e3", "1000"),
        ("0x1F", '"31"'),
        ("7", '"7"'),
        ("1.5", '"1.5"'),
    ],
)
def test_label_key_is_the_text_that_kubernetes_makes_of_it(tmp_path, label, selector):
    """A key of a JSON object is text, whatever YAML reads it as."""
    (tmp_path / "manifest.yaml").write_text(
        KEYED.format(label=label, selector=selector), encoding="utf-8"
    )

    graph = parse_k8s_manifests(str(tmp_path))

    nodes = {node.id: node for node in graph.nodes}
    assert nodes["workload:default:web"].metadata["network_isolation"] == {
        "ingress": "isolated",
        "egress": "unrestricted",
    }


@pytest.mark.parametrize(
    "label,selector", [("y", '"y"'), ('"y"', "y"), ("08", '"08"'), ("yes", '"yes"')]
)
def test_label_key_that_kubernetes_reads_differently_does_not_match(
    tmp_path, label, selector
):
    (tmp_path / "manifest.yaml").write_text(
        KEYED.format(label=label, selector=selector), encoding="utf-8"
    )

    with pytest.warns(UserWarning, match="matched no modeled workloads"):
        graph = parse_k8s_manifests(str(tmp_path))

    nodes = {node.id: node for node in graph.nodes}
    assert nodes["workload:default:web"].metadata["network_isolation"] == {
        "ingress": "unrestricted",
        "egress": "unrestricted",
    }


def test_keys_are_recorded_as_the_text_that_kubernetes_makes_of_them(tmp_path):
    manifest = ROLE.format(resources="[configmaps]", verbs="[get]") + (
        "    y: 1\n    N: 2\n    08: 3\n    1e3: 4\n    0o10: 5\n    .5: 6\n"
        "    .inf: 7\n    -.inf: 8\n    .nan: 9\n"
    )

    nodes = _scan(tmp_path, manifest)

    rule = _rules(nodes)[0]
    assert {key: rule[key] for key in rule if isinstance(rule[key], int)} == {
        "true": 1,
        "false": 2,
        "8": 5,
        "1000": 4,
        "0.5": 6,
        ".inf": 7,
        "-.inf": 8,
        ".nan": 9,
    }


@pytest.mark.parametrize("value", [".inf", "+.inf", "+.Inf", "+.INF"])
def test_infinity_with_or_without_a_sign_is_recorded_alike(tmp_path, value):
    nodes = _scan(tmp_path, NAMED_ROLE.format(value=value))

    assert _rules(nodes)[0]["resourceNames"] == ["inf"]


def test_merge_key_still_merges_a_mapping(tmp_path):
    manifest = """\
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: reader, namespace: default}
rules:
  - &rule
    apiGroups: [""]
    resources: [configmaps]
    verbs: [get]
  - <<: *rule
    resources: [secrets]
"""

    nodes = _scan(tmp_path, manifest)

    assert _rules(nodes) == [
        {"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get"]},
        {"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"]},
    ]


def test_merge_sign_as_a_value_is_text(tmp_path):
    nodes = _scan(tmp_path, NAMED_ROLE.format(value="<<"))

    assert _rules(nodes)[0]["resourceNames"] == ["<<"]
