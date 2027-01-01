"""A Google project that grants a role to a Kubernetes service account.

The pods of a cluster with workload identity can be members of an IAM binding
themselves, without a Google service account and without an annotation. Such a
binding of the owner role makes a workload the owner of the project.
"""

import json
from pathlib import Path

import pytest
from test_identity_bindings import (
    PRINCIPAL,
    UNMODELED,
    account,
    deployment,
    gaps,
    joined,
    planned,
    scan,
)

from boundarydiff.cli import _build_graph
from boundarydiff.diff.diff import compute_diff
from boundarydiff.diff.risk import assess_diff_risk
from boundarydiff.policy.policy import check_policy

POLICY = str(Path(__file__).resolve().parents[1] / "examples" / "policy.yaml")
MEMBER = "google_project_iam_member"
BINDING = "google_project_iam_binding"
PROJECT_POLICY = "google_project_iam_policy"
ACCOUNT = "identity:sa:shop:uploader"
WEB = "workload:shop:web"
MINE = f"principal://{PRINCIPAL}/subject/ns/shop/sa/uploader"
LEGACY = "serviceAccount:shop-prod.svc.id.goog[shop/uploader]"
OTHER = f"principal://{PRINCIPAL}/subject/ns/billing/sa/reports"
REASON = "Google project IAM role"


def role_node(role="roles/owner", project="shop-prod"):
    return f"boundary:google_project_role:{project}:{role}"


def member(who=MINE, role="roles/owner", project="shop-prod", extra="", label="m"):
    return (
        f'resource "{MEMBER}" "{label}" {{\n  project = "{project}"\n'
        f'  role = "{role}"\n  member = "{who}"\n{extra}}}\n'
    )


def plain():
    return {
        "apiVersion": "v1",
        "kind": "ServiceAccount",
        "metadata": {"name": "uploader", "namespace": "shop"},
    }


def grants(graph):
    return sorted(
        (edge.from_node, edge.to_node)
        for edge in graph.edges
        if edge.to_node.startswith("boundary:google_project_role:")
    )


def flags(graph, role="roles/owner", project="shop-prod"):
    (node,) = [n for n in graph.nodes if n.id == role_node(role, project)]
    return (node.metadata or {}).get("privileges")


def judged(base, head):
    diff = compute_diff(base, head)
    risk = assess_diff_risk(diff, head)
    return risk, check_policy(diff, POLICY, risk)


@pytest.mark.parametrize("who", [MINE, LEGACY])
def test_owner_role_of_a_service_account_is_a_relationship(tmp_path, who):
    graph = scan(tmp_path, member(who), plain(), deployment())

    assert grants(graph) == [(ACCOUNT, role_node())]
    assert flags(graph) == ["google_basic_role"]
    assert gaps(graph) == []
    assert graph.coverage.unmodeled_resources == 0
    (edge,) = [edge for edge in graph.edges if edge.to_node == role_node()]
    assert (edge.type.value, edge.reason) == ("crosses_boundary", REASON)
    assert [item.resource_name for item in edge.evidence] == ["m"]


def test_workload_that_becomes_owner_of_a_project_is_blocked(tmp_path):
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    base = scan(tmp_path / "a", "locals {}\n", plain(), deployment())
    head = scan(tmp_path / "b", member(), plain(), deployment())

    risk, violations = judged(base, head)

    assert violations
    (edge,) = [item for item in risk["findings"] if item["kind"] == "edge"]
    assert edge["severity"] == "high"


@pytest.mark.parametrize(
    "role,expected",
    [
        ("roles/owner", ["google_basic_role"]),
        ("roles/editor", ["google_basic_role"]),
        ("roles/viewer", None),
        ("roles/storage.objectViewer", None),
        # These let a member give itself another role or act as an account.
        ("roles/resourcemanager.projectIamAdmin", ["iam_escalation"]),
        ("roles/iam.securityAdmin", ["iam_escalation"]),
        ("roles/iam.serviceAccountTokenCreator", ["iam_escalation"]),
        ("roles/iam.workloadIdentityUser", ["iam_escalation"]),
        ("roles/secretmanager.secretAccessor", ["iam_secrets"]),
    ],
)
def test_role_that_leads_to_more_is_flagged(tmp_path, role, expected):
    graph = scan(tmp_path, member(role=role), plain())

    assert grants(graph) == [(ACCOUNT, role_node(role))]
    assert flags(graph, role) == expected
    assert gaps(graph) == []


@pytest.mark.parametrize(
    "changes,node",
    [
        # What a custom role holds is not in its name.
        (
            {"role": "projects/shop-prod/roles/app"},
            role_node("projects/shop-prod/roles/app"),
        ),
        ({"project": "${var.project}"}, role_node(project="(unknown)")),
        ({"project": "projects/shop-prod/x"}, role_node(project="(unknown)")),
        (
            {"extra": '  condition {\n    title = "t"\n    expression = "e"\n  }\n'},
            role_node(),
        ),
    ],
)
def test_grant_that_is_not_read_in_full_stays_a_gap(tmp_path, changes, node):
    graph = scan(tmp_path, member(**changes), plain())

    assert grants(graph) == [(ACCOUNT, node)]
    assert gaps(graph) == [(UNMODELED, f"{MEMBER}.m")]
    assert graph.coverage.unmodeled_resources == 1


@pytest.mark.parametrize(
    "changes",
    [
        {"role": "${var.role}"},
        {"who": "user:a@example.com"},
        {"who": "allUsers"},
        {"who": "${var.member}"},
        {"who": MINE.replace("uploader", "${var.name}")},
        {"who": MINE.replace("shop/sa", "Shop/sa")},
        {"who": MINE.replace("uploader", "Uploader")},
        # Every service account of a namespace or of the cluster.
        {"who": f"principalSet://{PRINCIPAL}/namespace/shop"},
        {"who": f"principalSet://{PRINCIPAL}/*"},
    ],
)
def test_binding_that_names_no_single_account_is_only_a_gap(tmp_path, changes):
    graph = scan(tmp_path, member(**changes), plain())

    assert grants(graph) == []
    assert gaps(graph) == [(UNMODELED, f"{MEMBER}.m")]


def test_project_written_as_a_path_is_the_same_project(tmp_path):
    graph = scan(tmp_path, member(project="projects/shop-prod"), plain())

    assert grants(graph) == [(ACCOUNT, role_node())]
    assert gaps(graph) == []


@pytest.mark.parametrize(
    "members,settled",
    [([MINE, OTHER], True), ([MINE, "user:a@example.com"], False)],
)
def test_binding_with_a_list(tmp_path, members, settled):
    text = (
        f'resource "{BINDING}" "b" {{\n  project = "shop-prod"\n'
        f'  role = "roles/editor"\n  members = {json.dumps(members)}\n}}\n'
    )
    graph = scan(tmp_path, text, plain())

    others = [("identity:sa:billing:reports", role_node("roles/editor"))]
    assert grants(graph) == (others if settled else []) + [
        (ACCOUNT, role_node("roles/editor"))
    ]
    assert (gaps(graph) == []) is settled


def test_policy_of_a_project(tmp_path):
    text = (
        f'data "google_iam_policy" "p" {{\n  binding {{\n    role = "roles/owner"\n'
        f'    members = ["{MINE}"]\n  }}\n'
        f'  binding {{\n    role = "roles/viewer"\n    members = ["{OTHER}"]\n  }}\n}}\n'
        f'resource "{PROJECT_POLICY}" "b" {{\n  project = "shop-prod"\n'
        "  policy_data = data.google_iam_policy.p.policy_data\n}\n"
    )
    graph = scan(tmp_path, text, plain())

    assert grants(graph) == [
        ("identity:sa:billing:reports", role_node("roles/viewer")),
        (ACCOUNT, role_node()),
    ]
    assert gaps(graph) == []


def test_policy_that_is_not_read_is_a_gap(tmp_path):
    text = (
        f'resource "{PROJECT_POLICY}" "b" {{\n  project = "shop-prod"\n'
        "  policy_data = var.policy\n}\n"
    )
    graph = scan(tmp_path, text, plain())

    assert grants(graph) == []
    assert gaps(graph) == [(UNMODELED, f"{PROJECT_POLICY}.b")]


def test_pods_without_a_token_hold_the_role_as_well(tmp_path):
    """The metadata server of the cluster gives them their Google token."""
    pods = deployment(automountServiceAccountToken=False)
    graph = scan(tmp_path, member(), plain(), pods)

    assert grants(graph) == [(ACCOUNT, role_node()), (WEB, role_node())]
    (edge,) = [edge for edge in graph.edges if edge.from_node == WEB]
    assert edge.type.value == "crosses_boundary"
    assert edge.reason.endswith(f", which has a {REASON}")


def test_account_of_several_environments_is_a_gap(tmp_path):
    for side in ("dev", "prod"):
        (tmp_path / side).mkdir()
        (tmp_path / side / "a.yaml").write_text(json.dumps(plain()))
    (tmp_path / "main.tf").write_text(member())
    graph = _build_graph(str(tmp_path), environments=["dev", "prod"])

    (gap,) = graph.coverage.gaps
    assert gap.code == "terraform.service_account_ambiguous"
    assert "association" not in gap.message


def test_resource_that_a_default_leaves_out_says_so(tmp_path):
    text = 'variable "on" {\n  default = false\n}\n' + member(
        extra="  count = var.on ? 1 : 0\n"
    )
    graph = scan(tmp_path, text, plain())

    (edge,) = [edge for edge in graph.edges if edge.to_node == role_node()]
    assert "(off by default: " in edge.reason


def test_two_directories_with_one_name_are_told_apart(tmp_path):
    files = {"a/main.tf": member(), "b/main.tf": member(role="${var.role}")}
    graph = scan(tmp_path, files, plain())

    assert grants(graph) == [(ACCOUNT, role_node())]
    (gap,) = graph.coverage.gaps
    assert gap.file.replace("\\", "/").endswith("b/main.tf")


def test_body_of_another_shape_does_not_end_the_scan(tmp_path):
    text = (
        f'resource "{MEMBER}" "a" {{\n  role = ["x"]\n  member = {{}}\n}}\n'
        f'resource "{BINDING}" "b" {{\n  project = 1\n  members = "x"\n}}\n'
    )
    graph = scan(tmp_path, text, plain())

    assert grants(graph) == []
    assert len(gaps(graph)) == 2


# The same from a plan.


def values(who=MINE, role="roles/owner", **more):
    return {
        "project": "shop-prod",
        "role": role,
        "member": who,
        "condition": [],
    } | more


def test_member_of_a_plan(tmp_path):
    graph = joined(tmp_path, [plain(), deployment()], (f"{MEMBER}.m", values()))

    assert grants(graph) == [(ACCOUNT, role_node())]
    assert flags(graph) == ["google_basic_role"]
    assert gaps(graph) == []
    assert graph.coverage.unmodeled_resources == 0


def test_binding_and_policy_of_a_plan(tmp_path):
    data = {"bindings": [{"role": "roles/editor", "members": [OTHER]}]}
    graph = planned(
        tmp_path,
        (f"{BINDING}.b", {"members": [MINE]} | values(None)),
        (
            f"{PROJECT_POLICY}.p",
            {"project": "shop-prod", "policy_data": json.dumps(data)},
        ),
    )

    assert grants(graph) == [
        ("identity:sa:billing:reports", role_node("roles/editor")),
        (ACCOUNT, role_node()),
    ]
    assert gaps(graph) == []


@pytest.mark.parametrize(
    "more,unknown,node",
    [
        ({"project": None}, {"project": True}, role_node(project="(unknown)")),
        ({"role": None}, {"role": True}, None),
        ({"member": None}, {"member": True}, None),
        ({"condition": [{"expression": "e"}]}, {}, role_node()),
        ({}, {"condition": True}, role_node()),
    ],
)
def test_value_of_a_plan_that_is_not_known_is_a_gap(tmp_path, more, unknown, node):
    graph = joined(tmp_path, [plain()], (f"{MEMBER}.m", values() | more, unknown, {}))

    assert grants(graph) == ([(ACCOUNT, node)] if node else [])
    assert gaps(graph) == [(UNMODELED, f"{MEMBER}.m")]


def test_annotated_account_keeps_its_identity(tmp_path):
    graph = scan(tmp_path, member(), account(), deployment())

    assert {edge.to_node for edge in graph.edges if edge.from_node == ACCOUNT} == {
        role_node(),
        "identity:gcp_service_account:uploader@shop-prod.iam.gserviceaccount.com",
    }
