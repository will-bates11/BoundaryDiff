"""The cloud identity that an annotation gives a Kubernetes service account.

On EKS, GKE and AKS an annotation of a ServiceAccount lets its pods act as an
IAM role, a Google service account or an Azure identity. The service account
is related to that identity, and to the Terraform role of that name when the
scan declares exactly one.
"""

import json
import textwrap
from dataclasses import replace
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from boundarydiff.cli import _build_graph, app
from boundarydiff.diff.diff import compute_diff
from boundarydiff.diff.risk import assess_diff_risk
from boundarydiff.model.boundary import NodeType
from boundarydiff.parsers.cloud_identity import match_declared_roles
from boundarydiff.parsers.environments import parse_k8s_environments
from boundarydiff.parsers.k8s import parse_k8s_manifests
from boundarydiff.parsers.terraform import parse_terraform_files

ROOT = Path(__file__).resolve().parents[1]
EKS = "eks.amazonaws.com/role-arn"
GKE = "iam.gke.io/gcp-service-account"
AKS = "azure.workload.identity/client-id"
ARN = "arn:aws:iam::111122223333:role/uploader"
EMAIL = "uploader@shop-prod.iam.gserviceaccount.com"
CLIENT = "0f8fad5b-d9cb-469f-a165-70867728950e"
ACCOUNT = "identity:sa:shop:uploader"
WEB = "workload:shop:web"
ROLE = "identity:iam_role:uploader"
GOOGLE = f"identity:gcp_service_account:{EMAIL}"
AZURE = f"identity:azure_identity:{CLIENT}"
# Annotation -> a value of it, and the node that the value names.
NAMED = {EKS: (ARN, ROLE), GKE: (EMAIL, GOOGLE), AKS: (CLIENT, AZURE)}
UNRESOLVED = "k8s.service_account_identity_unresolved"
AMBIGUOUS = "k8s.service_account_role_ambiguous"
ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess"


def account(annotations=None, name="uploader", namespace="shop", **fields):
    metadata = {"name": name, "namespace": namespace}
    if annotations is not None:
        metadata["annotations"] = annotations
    return {
        "apiVersion": "v1",
        "kind": "ServiceAccount",
        "metadata": metadata,
        **fields,
    }


def deployment(name="web", namespace="shop", uses="uploader", **pod):
    return {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": name, "namespace": namespace},
        "spec": {
            "template": {
                "metadata": {"labels": {"app": name}},
                "spec": {
                    "serviceAccountName": uses,
                    "containers": [{"name": name, "image": "example.invalid/web:1"}],
                    **pod,
                },
            }
        },
    }


# A trust policy that lets the service account in.
TRUST = json.dumps(
    {
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {
                    "Federated": "arn:aws:iam::111122223333:oidc-provider/example"
                },
                "Action": "sts:AssumeRoleWithWebIdentity",
                "Condition": {
                    "StringEquals": {
                        "example:sub": "system:serviceaccount:shop:uploader"
                    }
                },
            }
        ]
    }
)


def role(label="uploader", name='"uploader"', attached=ADMIN):
    text = f'resource "aws_iam_role" "{label}" {{\n'
    if name is not None:
        text += f"  name = {name}\n"
    text += f"  assume_role_policy = <<-EOT\n{TRUST}\nEOT\n}}\n"
    if attached:
        text += (
            f'resource "aws_iam_role_policy_attachment" "{label}" {{\n'
            f"  role       = aws_iam_role.{label}.name\n"
            f'  policy_arn = "{attached}"\n}}\n'
        )
    return text


def write(root, files):
    for name, content in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if not isinstance(content, str):
            content = yaml.safe_dump_all(content)
        path.write_bytes(textwrap.dedent(content).encode("utf-8"))
    return str(root)


def manifests(tmp_path, *documents):
    return parse_k8s_manifests(write(tmp_path, {"app.yaml": list(documents)}))


def scan(tmp_path, files):
    return _build_graph(write(tmp_path, files))


def edges(graph):
    return sorted(
        (edge.from_node, edge.to_node, edge.type.value) for edge in graph.edges
    )


def gaps(graph):
    return [(gap.code, gap.resource) for gap in graph.coverage.gaps]


def node(graph, node_id):
    (found,) = [item for item in graph.nodes if item.id == node_id]
    return found


def ids(graph):
    return sorted(item.id for item in graph.nodes)


def findings(report):
    return {
        item["id"]: (item["score"], item["severity"], item["signals"])
        for item in report["findings"]
    }


# The annotations, in a scan of manifests.


@pytest.mark.parametrize("annotation", sorted(NAMED))
def test_annotated_service_account_assumes_the_cloud_identity(tmp_path, annotation):
    value, identity = NAMED[annotation]

    graph = manifests(tmp_path, account({annotation: value}))

    assert ids(graph) == sorted([ACCOUNT, identity])
    assert edges(graph) == [(ACCOUNT, identity, "assumes_identity")]
    (edge,) = graph.edges
    assert edge.reason == f"ServiceAccount annotation {annotation}"
    assert [(item.file, item.resource_name) for item in edge.evidence] == [
        ("app.yaml", "uploader")
    ]
    assert node(graph, identity).type == NodeType.IDENTITY
    assert gaps(graph) == []


def test_cloud_identity_is_named_as_its_annotation_names_it(tmp_path):
    graph = manifests(tmp_path, account({EKS: ARN, GKE: EMAIL, AKS: CLIENT.upper()}))

    assert node(graph, ROLE).name == "uploader"
    assert node(graph, GOOGLE).name == EMAIL
    # A client ID is not case-sensitive, so one identity has one node.
    assert node(graph, AZURE).name == CLIENT
    assert edges(graph) == [
        (ACCOUNT, AZURE, "assumes_identity"),
        (ACCOUNT, GOOGLE, "assumes_identity"),
        (ACCOUNT, ROLE, "assumes_identity"),
    ]
    assert gaps(graph) == []


@pytest.mark.parametrize(
    "arn",
    [
        "arn:aws-cn:iam::111122223333:role/uploader",
        "arn:aws-us-gov:iam::111122223333:role/uploader",
        # A role is named by what follows its path.
        "arn:aws:iam::111122223333:role/team/eks/uploader",
        # The account is often filled in when the manifests are applied.
        "arn:aws:iam::${ACCOUNT_ID}:role/uploader",
        "arn:aws:iam:::role/uploader",
    ],
)
def test_role_is_named_by_the_last_part_of_its_arn(tmp_path, arn):
    graph = manifests(tmp_path, account({EKS: arn}))

    assert edges(graph) == [(ACCOUNT, ROLE, "assumes_identity")]
    assert gaps(graph) == []


@pytest.mark.parametrize(
    "value",
    [
        "",
        "uploader",
        " " + ARN,
        ARN + "\n",
        "arn:aws:iam::111122223333:user/uploader",
        "arn:aws:iam::111122223333:role/",
        "arn:aws:iam::111122223333:role/${ROLE}",
        "arn:aws:iam::111122223333:role/up loader",
        "arn:aws:iam::111122223333:role/te am/uploader",
        "arn:aws:iam::111122223333:role/" + "a" * 65,
        "arn:aws:sts::111122223333:role/uploader",
        "arn:aws:iam::1111:2222:role/uploader",
        "x" + ARN,
        123,
        True,
        [ARN],
        {"arn": ARN},
        None,
    ],
)
def test_role_annotation_that_names_no_role_is_a_gap(tmp_path, value):
    graph = manifests(tmp_path, account({EKS: value}))

    assert ids(graph) == [ACCOUNT]
    assert edges(graph) == []
    assert gaps(graph) == [(UNRESOLVED, "uploader")]
    (gap,) = graph.coverage.gaps
    assert gap.file == "app.yaml"
    assert gap.message == f"Annotation {EKS} does not name a cloud identity"


@pytest.mark.parametrize(
    "value",
    [
        "123456789012-compute@developer.gserviceaccount.com",
        "shop-prod@appspot.gserviceaccount.com",
        "uploader@shop.example.com.iam.gserviceaccount.com",
    ],
)
def test_google_service_account_is_named_by_its_address(tmp_path, value):
    graph = manifests(tmp_path, account({GKE: value}))

    assert edges(graph) == [
        (ACCOUNT, f"identity:gcp_service_account:{value}", "assumes_identity")
    ]
    assert gaps(graph) == []


@pytest.mark.parametrize(
    "value",
    [
        "",
        "uploader",
        "uploader@example.com",
        "uploader@gserviceaccount.com",
        "uploader@evilgserviceaccount.com",
        "uploader@shop.iam.gserviceaccount-com",
        "@shop.iam.gserviceaccount.com",
        "Uploader@shop.iam.gserviceaccount.com",
        "up loader@shop.iam.gserviceaccount.com",
        "a:b@shop.iam.gserviceaccount.com",
        EMAIL + ".evil.example",
        "x@y@shop.iam.gserviceaccount.com",
        "${GSA}@shop.iam.gserviceaccount.com",
        " " + EMAIL,
        7,
        None,
    ],
)
def test_google_annotation_that_names_no_service_account_is_a_gap(tmp_path, value):
    graph = manifests(tmp_path, account({GKE: value}))

    assert ids(graph) == [ACCOUNT]
    assert gaps(graph) == [(UNRESOLVED, "uploader")]
    (gap,) = graph.coverage.gaps
    assert gap.message == f"Annotation {GKE} does not name a cloud identity"


@pytest.mark.parametrize(
    "value",
    [
        "",
        "uploader",
        CLIENT[:-1],
        CLIENT + "0",
        CLIENT.replace("-", ""),
        "{" + CLIENT + "}",
        "0f8fad5b-d9cb-469f-70867728950e",
        "0f8fad5bd9cb469fa165-70867728950e",
        "gf8fad5b-d9cb-469f-a165-70867728950e",
        "0f8fad5b-d9cb-g69f-a165-70867728950e",
        "0f8fad5b-d9cb-469f-a165-7086772895ge",
        "${CLIENT_ID}",
        " " + CLIENT,
        7,
        None,
    ],
)
def test_azure_annotation_that_names_no_client_is_a_gap(tmp_path, value):
    graph = manifests(tmp_path, account({AKS: value}))

    assert ids(graph) == [ACCOUNT]
    assert gaps(graph) == [(UNRESOLVED, "uploader")]
    (gap,) = graph.coverage.gaps
    assert gap.message == f"Annotation {AKS} does not name a cloud identity"


@pytest.mark.parametrize(
    "annotations",
    [None, {}, {"example.invalid/role-arn": ARN}, {"eks.amazonaws.com/role": ARN}],
)
def test_service_account_without_the_annotations_has_no_cloud_identity(
    tmp_path, annotations
):
    graph = manifests(tmp_path, account(annotations))

    assert ids(graph) == [ACCOUNT]
    assert edges(graph) == []
    assert gaps(graph) == []


@pytest.mark.parametrize("annotations", [[EKS], EKS, 7])
def test_annotations_that_are_no_mapping_name_nothing(tmp_path, annotations):
    """A cluster refuses such a ServiceAccount, so it has no identity."""
    graph = manifests(tmp_path, account(annotations))

    assert ids(graph) == [ACCOUNT]
    assert edges(graph) == []
    assert gaps(graph) == []


def test_annotations_of_another_kind_are_not_read(tmp_path):
    workload = deployment()
    workload["metadata"]["annotations"] = {EKS: ARN}
    workload["spec"]["template"]["metadata"]["annotations"] = {EKS: ARN, GKE: EMAIL}

    graph = manifests(tmp_path, workload, account())

    assert ids(graph) == sorted([ACCOUNT, WEB])
    assert edges(graph) == [(WEB, ACCOUNT, "assumes_identity")]
    assert gaps(graph) == []


def test_service_account_declared_twice_has_the_identities_of_both(tmp_path):
    other = "arn:aws:iam::111122223333:role/reader"

    graph = manifests(
        tmp_path, account({EKS: ARN}), account({EKS: other}), account({EKS: ARN})
    )

    assert edges(graph) == [
        (ACCOUNT, "identity:iam_role:reader", "assumes_identity"),
        (ACCOUNT, ROLE, "assumes_identity"),
    ]


def test_two_service_accounts_share_the_node_of_one_role(tmp_path):
    graph = manifests(
        tmp_path, account({EKS: ARN}), account({EKS: ARN}, name="other", namespace="b")
    )

    assert ids(graph) == sorted([ACCOUNT, "identity:sa:b:other", ROLE])
    assert edges(graph) == [
        ("identity:sa:b:other", ROLE, "assumes_identity"),
        (ACCOUNT, ROLE, "assumes_identity"),
    ]


# The workloads of an annotated service account.


def test_workload_reaches_the_identity_through_its_service_account(tmp_path):
    graph = manifests(tmp_path, account({EKS: ARN}), deployment())

    assert edges(graph) == [
        (ACCOUNT, ROLE, "assumes_identity"),
        (WEB, ACCOUNT, "assumes_identity"),
    ]
    assert gaps(graph) == []


@pytest.mark.parametrize("annotation", sorted(NAMED))
@pytest.mark.parametrize("where", ["pod", "account"])
def test_workload_without_a_token_still_assumes_the_identity(
    tmp_path, annotation, where
):
    """The cloud token does not come from the mounted service account token."""
    value, identity = NAMED[annotation]
    off = {"automountServiceAccountToken": False}
    documents = (
        [account({annotation: value}), deployment(**off)]
        if where == "pod"
        else [account({annotation: value}, **off), deployment()]
    )

    graph = manifests(tmp_path, *documents)

    assert edges(graph) == [
        (ACCOUNT, identity, "assumes_identity"),
        (WEB, identity, "assumes_identity"),
    ]
    (edge,) = [item for item in graph.edges if item.from_node == WEB]
    assert edge.reason == (
        f"Deployment uses ServiceAccount uploader, annotated with {annotation}"
    )
    assert [(item.file, item.resource_name) for item in edge.evidence] == [
        ("app.yaml", "web")
    ]
    assert gaps(graph) == []


def test_workload_without_a_token_assumes_every_identity_of_the_account(tmp_path):
    graph = manifests(
        tmp_path,
        account({EKS: ARN, GKE: EMAIL}),
        deployment(automountServiceAccountToken=False),
    )

    assert [edge for edge in edges(graph) if edge[0] == WEB] == [
        (WEB, GOOGLE, "assumes_identity"),
        (WEB, ROLE, "assumes_identity"),
    ]


def test_workload_without_a_token_declared_before_its_service_account(tmp_path):
    graph = manifests(
        tmp_path, deployment(automountServiceAccountToken=False), account({EKS: ARN})
    )

    assert (WEB, ROLE, "assumes_identity") in edges(graph)


@pytest.mark.parametrize(
    "other",
    [
        account({EKS: ARN}, namespace="other"),
        account({EKS: ARN}, name="reader"),
        account(),
        account({EKS: "uploader"}),
    ],
    ids=["other namespace", "other name", "not annotated", "names no role"],
)
def test_workload_without_a_token_assumes_only_what_its_account_names(tmp_path, other):
    graph = manifests(tmp_path, other, deployment(automountServiceAccountToken=False))

    assert [edge for edge in edges(graph) if edge[0] == WEB] == []


@pytest.mark.parametrize(
    "workload",
    [{"namespace": "other"}, {"uses": "reader"}],
    ids=["other namespace", "other account"],
)
def test_workload_without_a_token_of_another_account_assumes_nothing(
    tmp_path, workload
):
    graph = manifests(
        tmp_path,
        account({EKS: ARN}),
        deployment(automountServiceAccountToken=False, **workload),
    )

    assert edges(graph) == [(ACCOUNT, ROLE, "assumes_identity")]


def test_workload_with_a_token_has_no_relationship_of_its_own(tmp_path):
    graph = manifests(
        tmp_path,
        account({EKS: ARN}, automountServiceAccountToken=False),
        deployment(automountServiceAccountToken=True),
    )

    assert [edge for edge in edges(graph) if edge[0] == WEB] == [
        (WEB, ACCOUNT, "assumes_identity")
    ]


# Environments.


def test_environments_share_the_node_of_a_cloud_identity(tmp_path):
    path = write(
        tmp_path,
        {
            "overlays/prod/app.yaml": [account({EKS: ARN, GKE: EMAIL, AKS: CLIENT})],
            "overlays/staging/app.yaml": [
                account({EKS: ARN}),
                deployment(automountServiceAccountToken=False),
            ],
        },
    )

    graph = parse_k8s_environments(path, ["overlays/prod", "overlays/staging"])

    prod = "identity:sa:overlays/prod/shop:uploader"
    staging = "identity:sa:overlays/staging/shop:uploader"
    assert ids(graph) == sorted(
        [prod, staging, "workload:overlays/staging/shop:web", ROLE, GOOGLE, AZURE]
    )
    assert edges(graph) == [
        (prod, AZURE, "assumes_identity"),
        (prod, GOOGLE, "assumes_identity"),
        (prod, ROLE, "assumes_identity"),
        (staging, ROLE, "assumes_identity"),
        ("workload:overlays/staging/shop:web", ROLE, "assumes_identity"),
    ]
    assert gaps(graph) == []


# The Terraform role of that name.


REPRODUCTION = {
    "k8s/app.yaml": [account({EKS: ARN}), deployment()],
    "main.tf": role(),
}
POLICY = "boundary:iam_policy:AdministratorAccess"


def test_reproduction_relates_the_service_account_to_the_declared_role(tmp_path):
    graph = scan(tmp_path, REPRODUCTION)

    assert ids(graph) == sorted([ACCOUNT, WEB, ROLE, POLICY])
    assert edges(graph) == [
        (ROLE, POLICY, "crosses_boundary"),
        (ACCOUNT, ROLE, "assumes_identity"),
        (WEB, ACCOUNT, "assumes_identity"),
    ]
    assert gaps(graph) == []
    assert graph.coverage.status == "complete"
    # The node is the declared role, not a role known by name alone.
    assert [(item.file, item.resource_name) for item in node(graph, ROLE).evidence] == [
        ("main.tf", "uploader")
    ]


def test_adding_the_annotation_is_scored_with_the_privileges_of_the_role(tmp_path):
    base = scan(
        tmp_path / "base", {**REPRODUCTION, "k8s/app.yaml": [account(), deployment()]}
    )
    head = scan(tmp_path / "head", REPRODUCTION)

    diff = compute_diff(base, head)
    found = findings(assess_diff_risk(diff, head))

    assert [(edge.from_node, edge.to_node) for edge in diff.added_edges] == [
        (ACCOUNT, ROLE)
    ]
    score, severity, signals = found[f"{ACCOUNT}->{ROLE}:assumes_identity"]
    assert (score, severity) == (9, "critical")
    assert "identity_privilege=aws_managed_admin" in signals


def test_attaching_a_policy_to_the_role_is_scored_for_the_workload(tmp_path):
    """A workload that starts to use the account then reaches the new grant."""
    files = {**REPRODUCTION, "k8s/app.yaml": [account({EKS: ARN})]}
    base = scan(tmp_path / "base", {**files, "main.tf": role(attached="")})
    head = scan(tmp_path / "head", REPRODUCTION)

    found = findings(assess_diff_risk(compute_diff(base, head), head))

    score, _, signals = found[f"{WEB}->{ACCOUNT}:assumes_identity"]
    assert score == 9
    assert "identity_privilege=aws_managed_admin" in signals


def test_workload_without_a_token_is_scored_with_the_privileges_of_the_role(tmp_path):
    workload = deployment(automountServiceAccountToken=False)
    base = scan(
        tmp_path / "base", {**REPRODUCTION, "k8s/app.yaml": [account({EKS: ARN})]}
    )
    head = scan(
        tmp_path / "head",
        {**REPRODUCTION, "k8s/app.yaml": [account({EKS: ARN}), workload]},
    )

    found = findings(assess_diff_risk(compute_diff(base, head), head))

    score, _, signals = found[f"{WEB}->{ROLE}:assumes_identity"]
    assert score == 9
    assert "identity_privilege=aws_managed_admin" in signals


def test_role_is_matched_by_its_name_and_not_by_its_label(tmp_path):
    graph = scan(
        tmp_path,
        {
            "k8s/app.yaml": [
                account({EKS: ARN}),
                deployment(automountServiceAccountToken=False),
            ],
            "infra/iam.tf": role(label="this"),
            "infra/other.tf": role(label="uploader", name='"reader"', attached=""),
        },
    )

    declared = "identity:iam_role:infra/this"
    assert ROLE not in ids(graph)
    assert [edge for edge in edges(graph) if edge[2] == "assumes_identity"] == [
        (ACCOUNT, declared, "assumes_identity"),
        (WEB, declared, "assumes_identity"),
    ]
    assert gaps(graph) == []


def test_role_that_the_scan_does_not_declare_is_known_by_name(tmp_path):
    graph = scan(
        tmp_path,
        {"k8s/app.yaml": [account({EKS: ARN})], "infra/iam.tf": role(name='"reader"')},
    )

    assert (ACCOUNT, ROLE, "assumes_identity") in edges(graph)
    assert node(graph, ROLE).evidence == []
    assert gaps(graph) == []


@pytest.mark.parametrize(
    "name",
    ["var.name", '"${var.env}-uploader"', None, '"Uploader"', '"uploader "'],
    ids=["variable", "interpolated", "unset", "other case", "trailing space"],
)
def test_role_whose_name_is_not_that_literal_is_not_matched(tmp_path, name):
    graph = scan(
        tmp_path,
        {
            "k8s/app.yaml": [account({EKS: ARN})],
            "infra/iam.tf": role(label="this", name=name),
        },
    )

    assert (ACCOUNT, ROLE, "assumes_identity") in edges(graph)
    assert gaps(graph) == []


def test_name_prefix_of_a_role_is_not_its_name(tmp_path):
    graph = scan(
        tmp_path,
        {
            "k8s/app.yaml": [account({EKS: ARN})],
            "infra/iam.tf": 'resource "aws_iam_role" "this" {\n'
            '  name_prefix = "uploader"\n  assume_role_policy = "{}"\n}\n',
        },
    )

    assert (ACCOUNT, ROLE, "assumes_identity") in edges(graph)


def test_role_name_that_several_roles_carry_is_a_gap(tmp_path):
    graph = scan(
        tmp_path,
        {
            "k8s/app.yaml": [
                account({EKS: ARN}),
                account({EKS: ARN}, name="second"),
                deployment(automountServiceAccountToken=False),
            ],
            "envs/prod/iam.tf": role(label="this"),
            "envs/staging/iam.tf": role(label="this"),
        },
    )

    assert [edge for edge in edges(graph) if edge[2] == "assumes_identity"] == [
        ("identity:sa:shop:second", ROLE, "assumes_identity"),
        (ACCOUNT, ROLE, "assumes_identity"),
        (WEB, ROLE, "assumes_identity"),
    ]
    assert node(graph, ROLE).evidence == []
    assert gaps(graph) == [(AMBIGUOUS, "second"), (AMBIGUOUS, "uploader")]
    gap = graph.coverage.gaps[0]
    assert gap.file == "k8s/app.yaml"
    assert gap.message == (
        "Annotation eks.amazonaws.com/role-arn names the role uploader, and 2 "
        "roles of the scan carry that name"
    )
    assert graph.coverage.status == "incomplete"


def test_ambiguous_role_keeps_the_other_gaps_of_the_scan(tmp_path):
    graph = scan(
        tmp_path,
        {
            "k8s/app.yaml": [
                account({EKS: ARN}),
                account({GKE: "uploader"}, name="other"),
            ],
            "envs/prod/iam.tf": role(label="this"),
            "envs/staging/iam.tf": role(label="this"),
        },
    )

    assert gaps(graph) == [(UNRESOLVED, "other"), (AMBIGUOUS, "uploader")]


def test_ambiguous_role_whose_label_is_the_name_is_also_a_collision(tmp_path):
    """The node known by name is then the node of one of the declared roles."""
    graph = scan(
        tmp_path,
        {
            "k8s/app.yaml": [account({EKS: ARN})],
            "main.tf": role(attached=""),
            "envs/staging/iam.tf": role(attached=""),
        },
    )

    assert (ACCOUNT, ROLE, "assumes_identity") in edges(graph)
    assert gaps(graph) == [(AMBIGUOUS, "uploader"), ("scan.node_id_collision", ROLE)]


def test_graph_without_a_coverage_report_is_matched_without_one(tmp_path):
    kubernetes = manifests(tmp_path / "k8s", account({EKS: ARN}))
    terraform = parse_terraform_files(
        write(tmp_path / "tf", {"a/iam.tf": role(), "b/iam.tf": role()})
    )

    matched = match_declared_roles(replace(kubernetes, coverage=None), terraform)

    assert matched.coverage is None
    assert edges(matched) == [(ACCOUNT, ROLE, "assumes_identity")]
    with_report = match_declared_roles(kubernetes, terraform)
    assert gaps(with_report) == [(AMBIGUOUS, "uploader")]
    # What the Terraform scan found stays with the Terraform graph.
    assert with_report.coverage.inputs == kubernetes.coverage.inputs


def test_role_that_terraform_names_by_arn_is_the_same_node(tmp_path):
    graph = scan(
        tmp_path,
        {
            "k8s/app.yaml": [account({EKS: ARN})],
            "main.tf": 'resource "aws_lambda_function" "fn" {\n'
            f'  function_name = "fn"\n  role = "{ARN}"\n}}\n',
        },
    )

    assert edges(graph) == [
        (ACCOUNT, ROLE, "assumes_identity"),
        ("workload:lambda:fn", ROLE, "assumes_identity"),
    ]
    assert gaps(graph) == []


@pytest.mark.parametrize("name", ['"reader"', "var.name", None])
def test_role_whose_label_alone_is_the_name_cannot_be_told_apart(tmp_path, name):
    """Its node ID is that of a role known by name, and it may be another role."""
    graph = scan(
        tmp_path,
        {
            "k8s/app.yaml": [account({EKS: ARN})],
            "main.tf": role(name=name, attached=""),
        },
    )

    assert gaps(graph) == [("scan.node_id_collision", ROLE)]


def test_other_cloud_identities_are_not_matched_to_a_role(tmp_path):
    graph = scan(
        tmp_path,
        {
            "k8s/app.yaml": [account({GKE: EMAIL, AKS: CLIENT})],
            "main.tf": role(label="this", name=f'"{EMAIL}"', attached=""),
        },
    )

    assert edges(graph) == [
        (ACCOUNT, AZURE, "assumes_identity"),
        (ACCOUNT, GOOGLE, "assumes_identity"),
    ]
    assert gaps(graph) == []


def test_environments_are_matched_to_one_declared_role(tmp_path):
    path = write(
        tmp_path,
        {
            "overlays/prod/app.yaml": [account({EKS: ARN})],
            "overlays/staging/app.yaml": [account({EKS: ARN})],
            "infra/iam.tf": role(label="this"),
        },
    )

    graph = _build_graph(path, environments=["overlays/prod", "overlays/staging"])

    declared = "identity:iam_role:infra/this"
    assert [edge for edge in edges(graph) if edge[2] == "assumes_identity"] == [
        ("identity:sa:overlays/prod/shop:uploader", declared, "assumes_identity"),
        ("identity:sa:overlays/staging/shop:uploader", declared, "assumes_identity"),
    ]
    assert ROLE not in ids(graph)
    assert gaps(graph) == []


# The name of a declared role.


@pytest.mark.parametrize(
    ("name", "recorded"),
    [
        ('"uploader"', "uploader"),
        ('"team.uploader+x"', "team.uploader+x"),
        ("var.name", None),
        ('"${var.env}-uploader"', None),
        ("null", None),
        ('""', None),
        ("7", None),
        ('["uploader"]', None),
        (None, None),
    ],
)
def test_declared_role_records_its_literal_name(tmp_path, name, recorded):
    graph = parse_terraform_files(write(tmp_path, {"main.tf": role(name=name)}))

    assert (node(graph, ROLE).metadata or {}).get("role_name") == recorded
    assert ("role_name" in (node(graph, ROLE).metadata or {})) == (recorded is not None)


def test_role_known_by_name_records_no_name(tmp_path):
    graph = parse_terraform_files(
        write(
            tmp_path,
            {
                "main.tf": 'resource "aws_lambda_function" "fn" {\n'
                f'  function_name = "fn"\n  role = "{ARN}"\n}}\n'
            },
        )
    )

    assert "role_name" not in (node(graph, ROLE).metadata or {})


# The command, and the documentation.


def test_reproduction_is_complete_for_the_command(tmp_path):
    write(tmp_path / "src", REPRODUCTION)

    result = CliRunner().invoke(
        app,
        [
            "scan",
            "--path",
            str(tmp_path / "src"),
            "--out",
            str(tmp_path / "out"),
            "--require-complete",
        ],
    )

    assert result.exit_code == 0, result.output
    written = json.loads((tmp_path / "out" / "boundaries.json").read_text("utf-8"))
    assert {"from_node": ACCOUNT, "to_node": ROLE} in [
        {"from_node": edge["from_node"], "to_node": edge["to_node"]}
        for edge in written["edges"]
    ]
    (declared,) = [item for item in written["nodes"] if item["id"] == ROLE]
    assert declared["metadata"]["role_name"] == "uploader"


def test_documentation_names_the_annotations_and_the_node_ids():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    formats = (ROOT / "docs" / "formats.md").read_text(encoding="utf-8")

    for annotation in NAMED:
        assert f"`{annotation}`" in readme, annotation
    assert "BoundaryDiff/issues/44)" not in readme
    for form in (
        "`identity:gcp_service_account:<address>`",
        "`identity:azure_identity:<client ID>`",
        "| `role_name` |",
    ):
        assert form in formats, form
