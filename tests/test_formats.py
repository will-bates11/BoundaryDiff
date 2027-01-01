"""The reference for boundaries.json and diff.json, held to the code.

docs/formats.md and the two JSON Schemas describe what the writers produce.
The schemas are closed, so these tests fail when a writer gains a field that
the schemas do not have, when a schema has a field the reference does not
name, and when a gap code, a risk signal, or a type value is missing from
the reference.
"""

import json
import os
import re
import shutil
import tomllib
from dataclasses import replace
from pathlib import Path

import fastjsonschema
import pytest
from typer.testing import CliRunner

from boundarydiff.cli import _diff_payload, app
from boundarydiff.diff.diff import compute_diff
from boundarydiff.diff.risk import (
    EDGE_BASE_SCORE,
    assess_diff_risk,
    severity_from_score,
)
from boundarydiff.model.boundary import (
    Admits,
    BoundaryGraph,
    Edge,
    EdgeType,
    Evidence,
    Exposure,
    ExposureState,
    Moved,
    NetworkRule,
    Node,
    NodeType,
    Traffic,
)
from boundarydiff.model.coverage import CoverageGap, ScanCoverage
from boundarydiff.model.generator import _TOKEN, Generator, generator_to_dict
from boundarydiff.parsers.resource_policy import LIMITED_TO
from boundarydiff.policy.opa import check_policy_opa
from boundarydiff.render.json import (
    coverage_to_dict,
    edge_to_dict,
    node_to_dict,
    render_json,
)

ROOT = Path(__file__).parent.parent
REFERENCE = (ROOT / "docs" / "formats.md").read_text(encoding="utf-8")
SCHEMAS = {
    name: json.loads(
        (ROOT / "docs" / "schemas" / f"{name}.schema.json").read_text(encoding="utf-8")
    )
    for name in ("boundaries", "diff")
}
# Compiling resolves the references of a schema in place, so each validator
# gets a copy and SCHEMAS stays as the files are.
VALID = {
    name: fastjsonschema.compile(json.loads(json.dumps(schema)))
    for name, schema in SCHEMAS.items()
}
SHARED = (
    "generator",
    "evidence",
    "exposure",
    "node",
    "edge",
    "gap",
    "coverage",
    "moved",
)
RISK_FIELDS = {"risk_score", "severity", "signals"}
SEVERITIES = ["low", "medium", "high", "critical"]

EVIDENCE = Evidence("k8s.yaml", None, "web")
GENERATOR = Generator("boundarydiff", "0.0.1")
WHOLE_COVERAGE = ScanCoverage.collect(
    ["k8s.yaml"],
    [CoverageGap("a.b", "k8s.yaml", "web", "Unknown", "sha256:" + "1" * 64)],
    ["kubernetes-source"],
    2,
    ["vendor/"],
    ["vendor/bad.yaml"],
)
# A base that read one more file and lists nothing under the excluded path.
EARLIER_COVERAGE = ScanCoverage.collect(
    ["k8s.yaml", "old.yaml"],
    # The same gap with something else behind it.
    [replace(WHOLE_COVERAGE.gaps[0], content="sha256:" + "0" * 64)],
    ["kubernetes-source"],
    2,
    ["vendor/"],
)
PUBLIC = Node("endpoint:public", NodeType.ENDPOINT, "public", {}, [EVIDENCE])
WEB = Node("workload:shop:web", NodeType.WORKLOAD, "web", {"host_network": True})
WHOLE_EDGE = Edge(
    PUBLIC.id,
    WEB.id,
    EdgeType.CALLS,
    [EVIDENCE],
    reason="Service type LoadBalancer exposes ports 80/TCP",
    exposure=Exposure(ExposureState.PUBLIC, "Service load balancer"),
    network_rule=NetworkRule.INGRESS,
    admits=Admits.ANYONE,
    to_boundary="cluster",
    restrictions=("TLS Terminate",),
    traffic=Traffic(("TCP 443",), ("0.0.0.0/0",)),
)
MOVE = Moved("workload:shop:old", WEB.id, "aws_lb.old", "aws_lb.web")
BARE_EDGE = Edge(PUBLIC.id, WEB.id, EdgeType.CALLS, [])


def definition(schema, name):
    return SCHEMAS[schema]["definitions"][name]


def table(heading):
    """The first cell of each row of the table under a heading of the
    reference, without its backticks."""
    section = REFERENCE.split(f"\n{heading}\n", 1)[1]
    section = re.split(r"\n#{1,6} ", section, maxsplit=1)[0]
    return re.findall(r"^\| `([^`]+)` \|", section, flags=re.MULTILINE)


def rows(heading):
    """The cells of each row of the table under a heading of the reference."""
    section = REFERENCE.split(f"\n{heading}\n", 1)[1]
    section = re.split(r"\n#{1,6} ", section, maxsplit=1)[0]
    lines = [line for line in section.splitlines() if line.startswith("| `")]
    return [[cell.strip() for cell in line.strip("|").split(" | ")] for line in lines]


def properties(schema):
    """Every property name anywhere in a schema."""
    names = set()
    if isinstance(schema, dict):
        names.update(schema.get("properties", {}))
        for value in schema.values():
            names |= properties(value)
    elif isinstance(schema, list):
        for value in schema:
            names |= properties(value)
    return names


# The schemas.


# The keywords the schemas are written in. One that is not here could let
# through a field that no table of the reference names.
KEYWORDS = {
    "$id",
    "$ref",
    "$schema",
    "additionalProperties",
    "const",
    "definitions",
    "description",
    "enum",
    "items",
    "minItems",
    "minimum",
    "oneOf",
    "pattern",
    "properties",
    "required",
    "title",
    "type",
}


@pytest.mark.parametrize("name", sorted(SCHEMAS))
def test_schema_is_a_closed_draft_7_schema(name):
    schema = SCHEMAS[name]
    assert schema["$schema"] == "http://json-schema.org/draft-07/schema#"
    seen = []

    def closed(value):
        assert set(value) <= KEYWORDS, sorted(set(value) - KEYWORDS)
        if "properties" in value or value.get("type") == "object":
            assert value["additionalProperties"] is False, value
            assert set(value["required"]) <= set(value["properties"])
            seen.append(value)
        for key in ("properties", "definitions"):
            for inner in value.get(key, {}).values():
                closed(inner)
        if "items" in value:
            closed(value["items"])
        for inner in value.get("oneOf", []):
            closed(inner)

    closed(schema)
    assert len(seen) >= 7


@pytest.mark.parametrize("name", SHARED)
def test_shared_definition_is_the_same_in_both_schemas(name):
    assert definition("boundaries", name) == definition("diff", name)


@pytest.mark.parametrize("kind", ["node", "edge"])
def test_added_record_of_a_diff_is_the_record_with_its_risk(kind):
    plain = definition("diff", kind)
    added = definition("diff", f"added_{kind}")
    assert set(added["properties"]) == set(plain["properties"]) | RISK_FIELDS
    assert added["required"] == plain["required"]
    for name, value in plain["properties"].items():
        assert added["properties"][name] == value


def test_schema_values_are_those_of_the_code():
    node = definition("boundaries", "node")["properties"]
    edge = definition("boundaries", "edge")["properties"]
    assert node["type"]["enum"] == [item.value for item in NodeType]
    assert edge["type"]["enum"] == [item.value for item in EdgeType]
    assert edge["network_rule"]["enum"] == [item.value for item in NetworkRule]
    assert edge["admits"]["enum"] == [item.value for item in Admits]
    assert definition("boundaries", "exposure")["properties"]["state"]["enum"] == [
        item.value for item in ExposureState
    ]
    assert definition("boundaries", "coverage")["properties"]["status"]["enum"] == [
        "complete",
        "incomplete",
        "empty",
    ]
    assert definition("diff", "severity")["enum"] == SEVERITIES
    assert BoundaryGraph([], []).version == (
        SCHEMAS["boundaries"]["properties"]["version"]["const"]
    )
    # What the reader of a generator record accepts is what the schema allows.
    for field in definition("boundaries", "generator")["properties"].values():
        assert field["pattern"] == f"^{_TOKEN.pattern}$"


# What the writers produce.


def written(record, schema):
    """Whether a record has every required field and no unknown one."""
    assert set(schema["required"]) <= set(record) <= set(schema["properties"])
    return set(record)


def test_node_writer_and_schema_have_the_same_fields():
    schema = definition("boundaries", "node")
    assert written(node_to_dict(PUBLIC), schema) == set(schema["properties"])
    assert written(node_to_dict(WEB), schema) == set(schema["required"])


def test_edge_writer_and_schema_have_the_same_fields():
    schema = definition("boundaries", "edge")
    assert written(edge_to_dict(WHOLE_EDGE), schema) == set(schema["properties"])
    assert written(edge_to_dict(BARE_EDGE), schema) == set(schema["required"])
    evidence = definition("boundaries", "evidence")
    assert set(edge_to_dict(WHOLE_EDGE)["evidence"][0]) == set(evidence["required"])
    assert set(evidence["required"]) == set(evidence["properties"])
    assert set(node_to_dict(PUBLIC)["evidence"][0]) == set(evidence["required"])
    exposure = definition("boundaries", "exposure")
    assert set(edge_to_dict(WHOLE_EDGE)["exposure"]) == set(exposure["required"])
    assert set(exposure["required"]) == set(exposure["properties"])


def test_coverage_writer_and_schema_have_the_same_fields():
    schema = definition("boundaries", "coverage")
    whole = coverage_to_dict(WHOLE_COVERAGE)
    assert written(whole, schema) == set(schema["properties"])
    bare = coverage_to_dict(ScanCoverage.collect([], []))
    assert written(bare, schema) == set(schema["required"])
    gap = definition("boundaries", "gap")
    assert set(whole["gaps"][0]) == set(gap["properties"])
    assert set(gap["properties"]) - set(gap["required"]) == {"content"}


def test_generator_writer_and_schema_have_the_same_fields():
    schema = definition("boundaries", "generator")
    assert set(generator_to_dict(GENERATOR)) == set(schema["required"])
    assert set(schema["required"]) == set(schema["properties"])


def test_graph_writer_and_schema_have_the_same_fields(tmp_path):
    schema = SCHEMAS["boundaries"]
    whole = BoundaryGraph(
        [PUBLIC, WEB],
        [WHOLE_EDGE],
        "1.0",
        WHOLE_COVERAGE,
        GENERATOR,
        moved=[MOVE],
    )
    render_json(whole, str(tmp_path))
    record = json.loads((tmp_path / "boundaries.json").read_text(encoding="utf-8"))
    assert written(record, schema) == set(schema["properties"])
    VALID["boundaries"](record)
    render_json(BoundaryGraph([], []), str(tmp_path))
    record = json.loads((tmp_path / "boundaries.json").read_text(encoding="utf-8"))
    assert written(record, schema) == set(schema["required"])
    VALID["boundaries"](record)


def _payload(base, head):
    diff = compute_diff(base, head)
    return _diff_payload(diff, assess_diff_risk(diff, head_graph=head))


def test_diff_writer_and_schema_have_the_same_fields():
    schema = SCHEMAS["diff"]
    base = BoundaryGraph([], [], "1.0", EARLIER_COVERAGE, GENERATOR)
    head = BoundaryGraph([PUBLIC, WEB], [WHOLE_EDGE], "1.0", WHOLE_COVERAGE, GENERATOR)
    whole = _payload(base, head)
    assert written(whole, schema) == set(schema["properties"]) - {"moved"}
    base = replace(base, nodes=[replace(WEB, id=MOVE.from_node)])
    renamed = _payload(base, replace(head, moved=[MOVE]))
    assert written(renamed, schema) == set(schema["properties"])
    VALID["diff"](renamed)
    move = definition("diff", "moved")
    assert set(renamed["moved"][0]) == set(move["required"]) == set(move["properties"])
    VALID["diff"](whole)
    assert set(whole["added_nodes"][0]) == set(
        definition("diff", "added_node")["properties"]
    )
    assert set(whole["added_edges"][0]) == set(
        definition("diff", "added_edge")["properties"]
    )
    risk = definition("diff", "risk")
    assert set(whole["risk"]) == set(risk["required"]) == set(risk["properties"])
    summary = risk["properties"]["summary"]
    assert set(whole["risk"]["summary"]) == set(summary["required"])
    assert set(summary["required"]) == set(summary["properties"])
    assert sorted(whole["risk"]["summary"]["counts"]) == sorted(SEVERITIES)
    findings = {item["kind"]: item for item in whole["risk"]["findings"]}
    for kind in ("node", "edge", "inputs", "coverage"):
        finding = definition("diff", f"{kind}_finding")
        assert written(findings[kind], finding) == set(finding["properties"])
    inputs = definition("diff", "inputs_finding")
    assert set(inputs["required"]) == set(inputs["properties"])
    coverage = definition("diff", "coverage_finding")
    assert set(coverage["required"]) == set(coverage["properties"])
    # Removed records carry no risk, and a diff of graphs that no scan
    # command built has neither coverage nor a generator of its own scans.
    bare = _payload(head, BoundaryGraph([], []))
    VALID["diff"](bare)
    assert set(bare["removed_nodes"][0]) <= set(
        definition("diff", "node")["properties"]
    )
    assert not RISK_FIELDS & set(bare["removed_edges"][0])
    edge = definition("diff", "edge_finding")
    plain = _payload(
        BoundaryGraph([PUBLIC, WEB], []), BoundaryGraph([PUBLIC, WEB], [BARE_EDGE])
    )
    (finding,) = plain["risk"]["findings"]
    assert written(finding, edge) == set(edge["required"])


# Real output.

SERVICE = """apiVersion: v1
kind: Service
metadata:
  name: ledger
  namespace: shop
spec:
  type: {kind}
  selector:
    app: ledger
  ports:
    - port: 5432
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: ledger
  namespace: shop
  annotations:
    boundarydiff/datastore: "true"
spec:
  selector:
    matchLabels:
      app: ledger
  template:
    metadata:
      labels:
        app: ledger
    spec:
      serviceAccountName: ledger
      containers:
        - name: ledger
          image: example.invalid/ledger
"""
ROLE = """apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: reader
rules:
  - apiGroups: [""]
    resources: ["secrets"]
    verbs: ["get"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: reader
subjects:
  - kind: ServiceAccount
    name: ledger
    namespace: shop
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: reader
"""


def _tree(root, kind):
    (root / "vendor").mkdir(parents=True)
    (root / "svc.yaml").write_text(SERVICE.format(kind=kind), encoding="utf-8")
    (root / "rbac.yaml").write_text(ROLE, encoding="utf-8")
    (root / "main.tf").write_text(
        f'module "a" {{\n  source = "./{kind}"\n}}\n', encoding="utf-8"
    )
    (root / "vendor" / "bad.yaml").write_text("a: {{ b }}\n", encoding="utf-8")
    return root


def _scan(source, out, *options):
    result = CliRunner().invoke(
        app, ["scan", "--path", str(source), "--out", str(out), *options]
    )
    assert result.exit_code == 0, result.output
    return json.loads((out / "boundaries.json").read_text(encoding="utf-8"))


def _inputs_finding(diff):
    (finding,) = [item for item in diff["risk"]["findings"] if item["kind"] == "inputs"]
    return finding


@pytest.fixture(scope="module")
def outputs(tmp_path_factory):
    """Scans of the bundled example and of two states of a small cluster,
    and the diff of those two."""
    root = tmp_path_factory.mktemp("formats")
    # The head stops reading one file and has one more under the excluded
    # path, so that the diff holds a finding of every kind.
    _tree(root / "a", "ClusterIP")
    (root / "a" / "old.yaml").write_text(ROLE.replace("name: reader", "name: old"))
    _tree(root / "b", "LoadBalancer")
    (root / "b" / "vendor" / "old.yaml").write_text("a: {{ b }}\n")
    graphs = {
        "example": _scan(ROOT / "examples", root / "example"),
        "base": _scan(root / "a", root / "base", "--exclude", "vendor"),
        "head": _scan(root / "b", root / "head", "--exclude", "vendor"),
    }
    result = CliRunner().invoke(
        app,
        ["diff", "--base", str(root / "base"), "--head", str(root / "head")]
        + ["--out", str(root / "diff")],
    )
    assert result.exit_code == 0, result.output
    diff = json.loads((root / "diff" / "diff.json").read_text(encoding="utf-8"))
    return graphs, diff


def test_real_scans_satisfy_the_schema(outputs):
    graphs, _ = outputs
    for graph in graphs.values():
        VALID["boundaries"](graph)
    assert graphs["head"]["coverage"]["excluded"] == ["vendor/"]
    assert graphs["head"]["coverage"]["excluded_inputs"] == [
        "vendor/bad.yaml",
        "vendor/old.yaml",
    ]
    assert graphs["example"]["coverage"]["gaps"]


def test_real_diff_satisfies_the_schema(outputs):
    _, diff = outputs
    VALID["diff"](diff)
    assert diff["added_edges"] and diff["risk"]["findings"]
    kinds = {item["kind"] for item in diff["risk"]["findings"]}
    assert kinds == {"node", "edge", "inputs", "coverage"}
    assert diff["snapshot_generators"]["base"] == diff["generator"]


@pytest.mark.parametrize(
    "change",
    [
        lambda graph: graph.update(extra=1),
        lambda graph: graph.update(version="2.0"),
        lambda graph: graph["nodes"][0].update(type="service"),
        lambda graph: graph["nodes"][0].update(labels={}),
        lambda graph: graph["nodes"][0].pop("metadata"),
        lambda graph: graph["edges"][0].update(type="talks_to"),
        lambda graph: graph["edges"][0].update(evidence=None),
        lambda graph: graph["edges"][0]["evidence"][0].update(line=1),
        lambda graph: graph["coverage"].update(status="partial"),
        lambda graph: graph["coverage"].update(unmodeled_resources=0),
        lambda graph: graph["coverage"].update(excluded_inputs="vendor/a.yaml"),
        lambda graph: graph["coverage"].update(excluded_inputs=[1]),
        lambda graph: graph["coverage"]["gaps"][0].pop("code"),
        lambda graph: graph["generator"].update(version="0.0.1 beta"),
        lambda graph: graph.pop("nodes"),
    ],
)
def test_schema_refuses_a_scan_that_the_writer_cannot_produce(outputs, change):
    graph = json.loads(json.dumps(outputs[0]["example"]))
    change(graph)
    with pytest.raises(fastjsonschema.JsonSchemaException):
        VALID["boundaries"](graph)


@pytest.mark.parametrize(
    "change",
    [
        lambda diff: diff.update(extra=1),
        lambda diff: diff.pop("risk"),
        lambda diff: diff["risk"]["summary"].update(max_severity="severe"),
        lambda diff: diff["risk"]["findings"][0].update(kind="graph"),
        lambda diff: diff["risk"]["findings"][0].update(change="excluded"),
        lambda diff: _inputs_finding(diff).update(change="added"),
        lambda diff: _inputs_finding(diff).update(id="scan:inputs"),
        lambda diff: _inputs_finding(diff).update(removed_inputs=[]),
        lambda diff: _inputs_finding(diff).update(excluded_inputs=[]),
        lambda diff: _inputs_finding(diff).pop("removed_inputs"),
        lambda diff: _inputs_finding(diff).update(node_type="workload"),
        lambda diff: diff["coverage"]["head"].update(excluded_inputs=None),
        lambda diff: diff["removed_nodes"].append({"id": "x"}),
        lambda diff: diff["added_edges"][0].update(risk_score="12"),
        lambda diff: diff["snapshot_generators"].pop("head"),
        lambda diff: diff["coverage"].pop("base"),
    ],
)
def test_schema_refuses_a_diff_that_the_writer_cannot_produce(outputs, change):
    assert _inputs_finding(outputs[1])["removed_inputs"] == ["old.yaml"]
    diff = json.loads(json.dumps(outputs[1]))
    change(diff)
    with pytest.raises(fastjsonschema.JsonSchemaException):
        VALID["diff"](diff)


# The reference.


def test_examples_in_the_reference_satisfy_the_schemas():
    blocks = re.findall(r"```json\n(.*?)```", REFERENCE, flags=re.DOTALL)
    assert len(blocks) == 2
    VALID["boundaries"](json.loads(blocks[0]))
    VALID["diff"](json.loads(blocks[1]))


@pytest.mark.parametrize("name", sorted(SCHEMAS))
def test_reference_names_every_field_of_the_schema(name):
    missing = sorted(
        field for field in properties(SCHEMAS[name]) if f"`{field}`" not in REFERENCE
    )
    assert not missing


def test_reference_lists_the_type_values():
    assert table("### Node types") == [item.value for item in NodeType]
    assert table("### Relationship types") == [item.value for item in EdgeType]


def test_reference_lists_every_gap_code():
    source = "\n".join(
        path.read_text(encoding="utf-8")
        for path in sorted((ROOT / "boundarydiff").rglob("*.py"))
    )
    codes = set(re.findall(r'"((?:k8s|terraform|scan)\.[a-z0-9_]+)"', source))
    assert len(codes) >= 40
    listed = table("## Coverage gap codes")
    assert sorted(listed) == sorted(codes)
    assert listed == sorted(listed)


def test_reference_lists_every_risk_signal():
    source = (ROOT / "boundarydiff" / "diff" / "risk.py").read_text(encoding="utf-8")
    names = set()
    for line in source.splitlines():
        if not re.search(r"signals(\.append\(|\.extend\(|: List\[str\] = )", line):
            continue
        for text in re.findall(r'f?"([a-z_{}]+)(?:=\{[^"]*)?"', line):
            if text.startswith("{state}_"):
                names |= {f"new_{text[8:]}", f"modified_{text[8:]}"}
            elif "{" not in text:
                names.add(text)
    assert {"public_source", "new_endpoint", "modified_identity", "changed"} <= names
    assert sorted(table("## Risk signals")) == sorted(names)


def test_reference_lists_the_input_origins(outputs):
    listed = table("### Input origins")
    assert listed == [
        "kubernetes-source",
        "kubernetes-rendered:helm",
        "kubernetes-rendered:kustomize",
        "terraform-source",
        "terraform-plan",
    ]
    for graph in outputs[0].values():
        assert set(graph["coverage"]["origins"]) <= set(listed)


def test_node_ids_of_real_scans_have_a_documented_form(outputs):
    # A part in angle brackets stands for any text, colons included.
    forms = [
        re.compile(".+".join(map(re.escape, re.split(r"<[a-z]+>", form))))
        for form in table("## Node IDs")
    ]
    assert len(forms) >= 20
    for graph in outputs[0].values():
        for node in graph["nodes"]:
            assert any(form.fullmatch(node["id"]) for form in forms), node["id"]


def _anchors(text):
    """The anchors GitHub gives the headings of a Markdown text."""
    text = re.sub(r"```.*?```", "", text, flags=re.DOTALL)
    found = []
    for heading in re.findall(r"^#{1,6} (.+)$", text, flags=re.MULTILINE):
        slug = re.sub(r"[^a-z0-9 _-]", "", heading.lower()).replace(" ", "-")
        found.append(slug)
    return found


def test_reference_lists_what_a_condition_of_a_resource_policy_names():
    for kind in LIMITED_TO.values():
        assert f"| `identity:{kind}:<" in REFERENCE, kind


def test_links_of_the_reference_resolve():
    links = re.findall(r"\]\(([^)#]*)(?:#([^)]+))?\)", REFERENCE)
    assert len(links) >= 20
    for target, anchor in links:
        path = (
            (ROOT / "docs" / target).resolve() if target else ROOT / "docs/formats.md"
        )
        assert path.is_file(), target
        assert ROOT in path.parents
        if anchor:
            assert anchor in _anchors(path.read_text(encoding="utf-8")), anchor


def test_unmodeled_resource_count_includes_the_resources_that_are_gaps(tmp_path):
    # The reference says so of coverage.unmodeled_resources.
    (tmp_path / "tf").mkdir()
    (tmp_path / "tf" / "main.tf").write_text(
        'resource "aws_cloudwatch_log_group" "a" {\n  name = "a"\n}\n\n'
        'resource "google_compute_firewall" "b" {\n  name = "b"\n}\n',
        encoding="utf-8",
    )
    coverage = _scan(tmp_path / "tf", tmp_path / "out")["coverage"]
    assert coverage["unmodeled_resources"] == 2
    assert [gap["code"] for gap in coverage["gaps"]] == [
        "terraform.resource_type_unmodeled"
    ]
    VALID["boundaries"](_scan(tmp_path / "tf", tmp_path / "out"))


def test_readme_points_to_the_reference():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "(docs/formats.md)" in readme
    for name in SCHEMAS:
        assert f"schemas/{name}.schema.json" in REFERENCE


# The documented points, held to the scores that are written.

NAMESPACED = """apiVersion: v1
kind: ServiceAccount
metadata:
  name: ledger
  namespace: shop
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: operator
  namespace: shop
rules:
  - apiGroups: [""]
    resources: ["configmaps"]
    verbs: ["get"]
{rule}"""
SECOND_RULE = """  - apiGroups: [""]
    resources: ["pods"]
    verbs: ["list"]
"""
EVERYONE = """apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: everything
rules:
  - apiGroups: ["*"]
    resources: ["*"]
    verbs: ["*"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: everyone
subjects:
  - kind: Group
    name: system:authenticated
    apiGroup: rbac.authorization.k8s.io
  - kind: ServiceAccount
    name: ledger
    namespace: shop
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: everything
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: viewer
rules:
  - apiGroups: [""]
    resources: ["configmaps"]
    verbs: ["get"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: viewers
subjects:
  - kind: Group
    name: system:authenticated
    apiGroup: rbac.authorization.k8s.io
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: viewer
"""
ISOLATED = """apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: ledger
  namespace: shop
spec:
  podSelector:
    matchLabels:
      app: ledger
  policyTypes: ["Ingress", "Egress"]
  ingress:
    - from:
        - ipBlock:
            cidr: 10.0.0.0/8
"""
DEFAULT_DENY = """apiVersion: policy.networking.k8s.io/v1alpha1
kind: BaselineAdminNetworkPolicy
metadata:
  name: default
spec:
  subject:
    namespaces: {{}}
  ingress:
    - action: Deny
      from:
        - namespaces: {peers}
  egress:
    - action: Deny
      to:
        - namespaces: {{}}
"""
PLAIN = SERVICE.replace('  annotations:\n    boundarydiff/datastore: "true"\n', "")
STATES = {
    "nothing": {"rbac.yaml": NAMESPACED.format(rule="")},
    "cluster_ip": {"svc.yaml": SERVICE.format(kind="ClusterIP")},
    "load_balancer": {"svc.yaml": SERVICE.format(kind="LoadBalancer")},
    "not_a_datastore": {"svc.yaml": PLAIN.format(kind="ClusterIP")},
    "isolated": {"svc.yaml": SERVICE.format(kind="ClusterIP"), "np.yaml": ISOLATED},
    "default_deny": {
        "svc.yaml": SERVICE.format(kind="ClusterIP"),
        "deny.yaml": DEFAULT_DENY.format(peers="{}"),
    },
    "partial_deny": {
        "svc.yaml": SERVICE.format(kind="ClusterIP"),
        "deny.yaml": DEFAULT_DENY.format(peers="{matchLabels: {team: ops}}"),
    },
    "two_rules": {"rbac.yaml": NAMESPACED.format(rule=SECOND_RULE)},
    "granted_to_everyone": {
        "svc.yaml": SERVICE.format(kind="ClusterIP"),
        "rbac.yaml": NAMESPACED.format(rule="") + "---\n" + EVERYONE,
    },
}
CHANGES = [
    ("nothing", "load_balancer"),
    ("cluster_ip", "load_balancer"),
    ("cluster_ip", "not_a_datastore"),
    ("cluster_ip", "isolated"),
    ("isolated", "cluster_ip"),
    ("default_deny", "partial_deny"),
    ("default_deny", "cluster_ip"),
    ("two_rules", "nothing"),
    ("nothing", "two_rules"),
    ("nothing", "granted_to_everyone"),
    ("cluster_ip", "granted_to_everyone"),
]
# What these changes have to show, so that the comparison below is of scores
# with points in them and not of base scores alone.
SCORED = {
    "access_not_widened",
    "broad_subject",
    "cluster_network_deny_reduced",
    "cluster_network_deny_removed",
    "cluster_scope",
    "datastore_retyped",
    "identity_assumption",
    "network_exposure_rule",
    "network_isolation_removed",
    "privilege",
    "privileged_identity",
    "public_endpoint",
    "public_source",
    "sensitive_destination",
}


@pytest.fixture(scope="module")
def findings(tmp_path_factory):
    """The findings of each change of CHANGES, from the commands."""
    root = tmp_path_factory.mktemp("points")
    for name, files in STATES.items():
        (root / name).mkdir()
        for file, text in files.items():
            (root / name / file).write_text(text, encoding="utf-8")
        _scan(root / name, root / f"{name}.scan")
    found = []
    for base, head in CHANGES:
        out = root / f"{base}-{head}"
        result = CliRunner().invoke(
            app,
            ["diff", "--base", str(root / f"{base}.scan")]
            + ["--head", str(root / f"{head}.scan"), "--out", str(out)],
        )
        assert result.exit_code == 0, result.output
        diff = json.loads((out / "diff.json").read_text(encoding="utf-8"))
        VALID["diff"](diff)
        found.extend(diff["risk"]["findings"])
    return found


def documented_score(finding):
    """The score of a finding by the tables of the reference alone."""
    base = {row[0].strip("`"): int(row[1]) for row in rows("### Base scores")}
    points = {row[0].strip("`"): row[2] for row in rows("## Risk signals")}
    # A finding about the scan has no base score.
    score = (
        0
        if finding["kind"] in ("inputs", "coverage")
        else base[finding.get("edge_type") or finding["node_type"]]
    )
    counted = set()
    for signal in finding["signals"]:
        name, _, value = signal.partition("=")
        worth = points[name]
        if name in counted and name == "privilege":
            # The reference says these points are added once.
            continue
        counted.add(name)
        if worth == "base":
            continue
        if worth.startswith("sets "):
            score = int(worth.removeprefix("sets "))
        elif " for " in worth:
            by_value = {
                key: int(number)
                for number, key in re.findall(r"(\d+) for `(\w+)`", worth)
            }
            score += by_value[value]
        else:
            score += int(worth)
    return min(score, 10)


def test_documented_points_give_the_scores_that_are_written(findings):
    seen = {signal.partition("=")[0] for item in findings for signal in item["signals"]}
    assert SCORED <= seen, sorted(SCORED - seen)
    # A score at the limit hides a point more or less, so each kind of
    # points is also in a finding below it.
    assert any(item["score"] == 10 for item in findings)
    below = {
        signal.partition("=")[0]
        for item in findings
        if item["score"] < 10
        for signal in item["signals"]
    }
    assert SCORED - {"network_isolation_removed"} <= below, sorted(SCORED - below)
    for finding in findings:
        assert finding["score"] == documented_score(finding), finding


def test_documented_points_give_the_score_of_an_inputs_finding(outputs):
    finding = _inputs_finding(outputs[1])
    assert finding["signals"] == ["inputs_removed=1", "excluded_inputs_added=1"]
    assert finding["score"] == documented_score(finding) == 5
    assert finding["severity"] == "medium"


def test_documented_base_scores_are_those_of_the_code():
    base = {row[0].strip("`"): int(row[1]) for row in rows("### Base scores")}
    assert list(base) == [item.value for item in EdgeType] + [
        "endpoint",
        "identity",
        "boundary",
        "workload",
        "datastore",
    ]
    for edge_type, score in EDGE_BASE_SCORE.items():
        assert base[edge_type.value] == score


def test_documented_severities_are_those_of_the_code():
    floors = [(row[0].strip("`"), int(row[1])) for row in rows("### Severities")]
    assert [name for name, _ in floors] == SEVERITIES
    for score in range(0, 11):
        documented = [name for name, floor in floors if score >= floor][-1]
        assert severity_from_score(score) == documented


# The example Rego policy.

POLICY = ROOT / "examples" / "policies" / "no_public_db.rego"
NEW_DATASTORE = "Datastore 'workload:shop:ledger' is reachable from 'endpoint:public'"


@pytest.fixture
def opa():
    if not shutil.which("opa"):
        if os.environ.get("BOUNDARYDIFF_REQUIRE_OPA") == "1":
            pytest.fail("OPA is required by this validation run")
        pytest.skip("OPA executable not found")


@pytest.fixture
def new_datastore(tmp_path):
    """The diff of a change that adds a datastore behind a public Service."""
    (tmp_path / "a").mkdir()
    (tmp_path / "a" / "rbac.yaml").write_text(ROLE, encoding="utf-8")
    base = tmp_path / "base"
    _scan(tmp_path / "a", base)
    head = tmp_path / "head"
    _scan(_tree(tmp_path / "b", "LoadBalancer"), head, "--exclude", "vendor")
    out = tmp_path / "diff"
    result = CliRunner().invoke(
        app, ["diff", "--base", str(base), "--head", str(head), "--out", str(out)]
    )
    assert result.exit_code == 0, result.output
    diff = json.loads((out / "diff.json").read_text(encoding="utf-8"))
    VALID["diff"](diff)
    return diff


def test_reference_shows_the_rule_of_the_example_policy():
    (rule,) = re.findall(r"```rego\n(.*?)```", REFERENCE, flags=re.DOTALL)
    assert rule in POLICY.read_text(encoding="utf-8")
    assert "added_nodes" in rule and "exposure.state" in rule


def test_example_policy_denies_a_new_datastore_behind_a_public_source(
    opa, new_datastore
):
    assert check_policy_opa(new_datastore, str(POLICY)) == [f"{NEW_DATASTORE} (public)"]


def test_example_policy_denies_a_new_datastore_behind_an_unknown_source(
    opa, new_datastore
):
    (edge,) = [item for item in new_datastore["added_edges"] if "exposure" in item]
    edge["exposure"]["state"] = "unknown"
    assert check_policy_opa(new_datastore, str(POLICY)) == [
        f"{NEW_DATASTORE} (unknown)"
    ]


@pytest.mark.parametrize(
    "change",
    [
        # A source that the scan established as private.
        lambda edge, node: edge["exposure"].update(state="private"),
        # A relationship without exposure says nothing about its source.
        lambda edge, node: edge.pop("exposure"),
        # The target is no datastore.
        lambda edge, node: node.update(type="workload"),
        # The relationship reaches another node.
        lambda edge, node: edge.update(to_node="workload:shop:other"),
    ],
)
def test_example_policy_allows_what_its_second_rule_does_not_name(
    opa, new_datastore, change
):
    (edge,) = [item for item in new_datastore["added_edges"] if "exposure" in item]
    (node,) = [
        item for item in new_datastore["added_nodes"] if item["type"] == "datastore"
    ]
    change(edge, node)
    assert check_policy_opa(new_datastore, str(POLICY)) == []


def test_example_policy_leaves_an_unchanged_datastore_to_other_rules(opa, outputs):
    # The datastore is on both sides, so it is not in added_nodes, which the
    # reference says of this rule.
    _, diff = outputs
    assert any(edge.get("exposure") for edge in diff["added_edges"])
    assert check_policy_opa(diff, str(POLICY)) == []


def test_example_policy_still_matches_on_names(opa):
    diff = {
        "added_nodes": [],
        "added_edges": [
            {"from_node": "endpoint:public", "to_node": "workload:shop:user-db"},
            {"from_node": "endpoint:private", "to_node": "workload:shop:user-db"},
            {"from_node": "endpoint:public", "to_node": "workload:shop:web"},
        ],
    }
    assert check_policy_opa(diff, str(POLICY)) == [
        "Violation: Public endpoint 'endpoint:public' connects to database "
        "'workload:shop:user-db'"
    ]


def test_documents_name_the_version_of_the_package():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    version = project["project"]["version"]
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert re.findall(r"alpha software \(([^)]*)\)", readme) == [version]
    for path in [
        ROOT / "README.md",
        ROOT / "examples" / "ci" / "github-action.yml",
        ROOT / "examples" / "ci" / "gitlab-ci.yml",
    ]:
        named = re.findall(
            r"BoundaryDiff@v([0-9.]+[0-9])", path.read_text(encoding="utf-8")
        )
        assert named == [version], path.name
