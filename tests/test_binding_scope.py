"""Where an RBAC binding grants its role is part of the relationship.

The same ServiceAccount and ClusterRole can be bound in one namespace, in
several, or in the whole cluster. Each is a grant of its own, for the diff,
for the score, and for a reviewed exception.
"""

import datetime
import textwrap

import pytest

from boundarydiff.diff.diff import compute_diff
from boundarydiff.diff.risk import assess_diff_risk
from boundarydiff.parsers.k8s import parse_k8s_manifests
from boundarydiff.policy.policy import check_policy
from boundarydiff.render.review import exception_line, write_review

TODAY = datetime.date(2027, 3, 15)
RULES = """\
rules:
  - type: block_severity_at_or_above
    severity: high
"""
EXCEPTION = """\
exceptions:
  - from_node: identity:sa:dev:ci
    to_node: boundary:rbac_cluster_role:admin
    type: crosses_boundary
    reason: CI deploys to its own namespace
"""


def binding(namespace=None, role="admin", subject=None, name="ci"):
    kind = "RoleBinding" if namespace else "ClusterRoleBinding"
    where = f", namespace: {namespace}" if namespace else ""
    subject = subject or "{kind: ServiceAccount, name: ci, namespace: dev}"
    return textwrap.dedent(f"""\
        ---
        apiVersion: rbac.authorization.k8s.io/v1
        kind: {kind}
        metadata: {{name: {name}{where}}}
        subjects: [{subject}]
        roleRef: {{apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: {role}}}
        """)


def cluster_role(rules, name="viewer", extra=""):
    return textwrap.dedent(f"""\
        ---
        apiVersion: rbac.authorization.k8s.io/v1
        kind: ClusterRole
        metadata: {{name: {name}}}
        rules: {rules}
        """) + extra


@pytest.fixture
def scan(tmp_path):
    def run(side, *documents):
        root = tmp_path / side
        root.mkdir(exist_ok=True)
        (root / "rbac.yaml").write_text("".join(documents), encoding="utf-8")
        return parse_k8s_manifests(str(root))

    return run


def assess(base, head):
    diff = compute_diff(base, head)
    return diff, assess_diff_risk(diff, head)


def decide(tmp_path, base, head, policy):
    path = tmp_path / "policy.yaml"
    path.write_text(policy, encoding="utf-8")
    diff, risk = assess(base, head)
    exceptions = []
    violations = check_policy(diff, str(path), risk, exceptions=exceptions, today=TODAY)
    return violations, exceptions, diff, risk


def test_a_binding_records_where_it_grants_its_role(scan):
    graph = scan("a", binding("dev"), binding())
    assert {(edge.to_boundary, edge.reason) for edge in graph.edges} == {
        ("namespace:dev", "RoleBinding grants permissions in namespace dev"),
        ("cluster", "ClusterRoleBinding grants permissions"),
    }


@pytest.mark.parametrize("kept", [True, False], ids=["added", "moved"])
def test_the_same_binding_in_another_namespace_is_a_new_grant(scan, kept):
    base = scan("base", binding("dev"))
    head = scan("head", binding("dev") if kept else "", binding("kube-system"))
    _, risk = assess(base, head)
    (finding,) = risk["findings"]
    assert finding["id"] == (
        "identity:sa:dev:ci->boundary:rbac_cluster_role:admin:crosses_boundary"
    )
    assert finding["severity"] == "high"
    assert finding["change"] == ("added" if kept else "modified")
    assert finding["reason"].endswith("in namespace kube-system")
    assert finding["to_boundary"] == "namespace:kube-system"


def test_another_binding_of_the_same_namespace_is_no_change(scan):
    base = scan("base", binding("dev"))
    head = scan("head", binding("dev", name="renamed"))
    assert assess(base, head)[1]["findings"] == []


@pytest.mark.parametrize("namespace", ["kube-system", None], ids=["other", "cluster"])
def test_an_exception_covers_the_scope_it_names_alone(tmp_path, scan, namespace):
    base = scan("base", binding("dev"))
    head = scan("head", binding("dev"), binding(namespace))
    policy = RULES + EXCEPTION + "    scope: namespace:dev\n"
    violations, exceptions, _, _ = decide(tmp_path, base, head, policy)
    assert violations and not exceptions
    scope = f"namespace:{namespace}" if namespace else "cluster"
    policy = RULES + EXCEPTION + f"    scope: {scope}\n"
    violations, exceptions, _, _ = decide(tmp_path, base, head, policy)
    assert not violations
    assert [item["status"] for item in exceptions] == ["applied"]
    assert f"(crosses_boundary, {scope})" in exceptions[0]["subject"]


def test_an_exception_without_a_scope_covers_no_binding_and_says_so(tmp_path, scan):
    head = scan("head", binding("dev"), binding())
    violations, exceptions, diff, risk = decide(
        tmp_path, scan("base"), head, RULES + EXCEPTION
    )
    assert violations
    assert [item["status"] for item in exceptions] == ["needs_scope"]
    line = exception_line(exceptions[0])
    assert line.startswith("Exception not applied, it names no scope")
    assert "cluster, namespace:dev" in line
    report = tmp_path / "policy.md"
    write_review(report, diff, risk, violations, [], exceptions)
    assert "names no scope" in report.read_text(encoding="utf-8")


def test_exceptions_for_two_scopes_of_one_pair_are_two_entries(tmp_path, scan):
    base = scan("base", binding("staging"))
    head = scan("head", binding("dev"), binding("prod"))
    entry = EXCEPTION.split("\n", 1)[1]
    policy = (
        RULES
        + EXCEPTION
        + "    scope: namespace:dev\n"
        + entry
        + "    scope: namespace:prod\n"
    )
    violations, exceptions, _, _ = decide(tmp_path, base, head, policy)
    assert not violations and len(exceptions) == 2
    with pytest.raises(ValueError, match="repeats exception 1"):
        decide(tmp_path, base, head, policy.replace("space:prod", "space:dev"))


@pytest.mark.parametrize("scope", ["dev", "''", "'namespace:'", "[cluster]", "Cluster"])
def test_a_scope_that_names_nothing_is_refused(tmp_path, scan, scope):
    graph = scan("a", binding("dev"))
    with pytest.raises(ValueError, match="scope must be cluster or namespace:<name>"):
        decide(tmp_path, graph, graph, RULES + EXCEPTION + f"    scope: {scope}\n")


def test_a_scope_belongs_to_a_relationship(tmp_path, scan):
    graph = scan("a", binding("dev"))
    policy = RULES + "exceptions:\n  - {node: a, reason: b, scope: cluster}\n"
    with pytest.raises(ValueError, match="scope applies to a relationship"):
        decide(tmp_path, graph, graph, policy)


EVERYONE = "{kind: Group, name: system:unauthenticated}"
READ_HEALTH = "[{apiGroups: [''], resources: [configmaps], verbs: [get]}]"
READ_PODS = "[{apiGroups: [''], resources: [configmaps, pods], verbs: [get]}]"


@pytest.mark.parametrize("namespace", ["dev", None])
def test_widening_a_role_that_everyone_holds_is_high(scan, namespace):
    bound = binding(namespace, "viewer", EVERYONE)
    base = scan("base", cluster_role(READ_HEALTH), bound)
    head = scan("head", cluster_role(READ_PODS), bound)
    (finding,) = assess(base, head)[1]["findings"]
    assert "broad_subject" in finding["signals"]
    assert finding["severity"] == "high"


def test_narrowing_a_role_that_everyone_holds_stays_low(scan):
    bound = binding(None, "viewer", EVERYONE)
    base = scan("base", cluster_role(READ_PODS), bound)
    head = scan("head", cluster_role(READ_HEALTH), bound)
    (finding,) = assess(base, head)[1]["findings"]
    assert "access_not_widened" in finding["signals"]
    assert finding["severity"] == "low"


def test_widening_a_role_with_a_named_subject_scores_as_before(scan):
    bound = binding(None, "viewer")
    base = scan("base", cluster_role(READ_HEALTH), bound)
    head = scan("head", cluster_role(READ_PODS), bound)
    (finding,) = assess(base, head)[1]["findings"]
    assert "broad_subject" not in finding["signals"]
    assert finding["score"] == 3


def test_a_new_role_for_everyone_counts_the_subject_once(scan):
    head = scan("head", cluster_role(READ_HEALTH), binding(None, "viewer", EVERYONE))
    findings = assess(scan("base"), head)[1]["findings"]
    assert sum("broad_subject" in item["signals"] for item in findings) == 1


@pytest.mark.parametrize(
    "resource, verb, flagged",
    [
        ("'*/exec'", "create", True),
        ("'*/attach'", "get", True),
        ("pods/exec", "create", True),
        ("'*/exec'", "list", False),
        ("'*/log'", "get", False),
        ("'pods/*'", "create", False),
    ],
)
def test_exec_is_flagged_through_a_wildcard_as_rbac_matches_it(
    scan, resource, verb, flagged
):
    rules = f"[{{apiGroups: [''], resources: [{resource}], verbs: [{verb}]}}]"
    head = scan("head", cluster_role(rules))
    findings = assess(scan("base"), head)[1]["findings"]
    (role,) = [item for item in findings if item["kind"] == "node"]
    assert ("privilege=rbac_exec" in role["signals"]) is flagged
