"""Which Kubernetes service accounts an IAM role lets in.

The annotation of a service account asks for a role. The trust policy of the
role decides: it allows sts:AssumeRoleWithWebIdentity for the OIDC provider of
the cluster, and its condition on the subject names the service account. An
aws_eks_pod_identity_association gives a role without an annotation.
"""

import json

import pytest
import yaml

from boundarydiff.cli import _build_graph, merge_graphs
from boundarydiff.diff.diff import compute_diff
from boundarydiff.diff.risk import assess_diff_risk
from boundarydiff.parsers.cloud_identity import relate_cloud_identities
from boundarydiff.parsers.environments import parse_k8s_environments
from boundarydiff.parsers.iam_policy import policy_privileges
from boundarydiff.parsers.terraform import parse_terraform_files
from boundarydiff.parsers.terraform_plan import parse_terraform_plan
from boundarydiff.parsers.web_identity import trusts

ARN = "arn:aws:iam::111122223333:role/uploader"
ISSUER = "oidc.eks.eu-west-1.amazonaws.com/id/EXAMPLE"
PROVIDER = f"arn:aws:iam::111122223333:oidc-provider/{ISSUER}"
SUB = f"{ISSUER}:sub"
AUD = f"{ISSUER}:aud"
WEB_IDENTITY = "sts:AssumeRoleWithWebIdentity"
SUBJECT = "system:serviceaccount:shop:uploader"
OTHER = "system:serviceaccount:billing:reports"
ACCOUNT = "identity:sa:shop:uploader"
ROLE = "identity:iam_role:uploader"
WEB = "workload:shop:web"
UNREADABLE = "k8s.service_account_trust_unresolved"
UNRESOLVED = "terraform.service_account_unresolved"
AMBIGUOUS = "terraform.service_account_ambiguous"


def statement(condition=None, **changes):
    """A statement of a trust policy. A change to None drops the element."""
    result = {
        "Effect": "Allow",
        "Principal": {"Federated": PROVIDER},
        "Action": WEB_IDENTITY,
        "Condition": {"StringEquals": {SUB: SUBJECT, AUD: "sts.amazonaws.com"}},
    }
    if condition is not None:
        result["Condition"] = condition
    result.update(changes)
    return {key: value for key, value in result.items() if value is not None}


def subject(value, operator="StringEquals", key=SUB):
    return {operator: {key: value}}


# One trust policy and one service account.


@pytest.mark.parametrize(
    "allowed",
    [
        statement(),
        statement(subject([OTHER, SUBJECT])),
        statement(subject("system:serviceaccount:shop:*", "StringLike")),
        statement(subject("system:serviceaccount:*:uploader", "StringLike")),
        statement(subject("system:serviceaccount:shop:upload??", "StringLike")),
        statement(subject("*", "StringLike")),
        statement(subject(SUBJECT, "ForAnyValue:StringEquals")),
        statement(subject(SUBJECT, "StringEqualsIfExists")),
        statement(subject(SUBJECT.upper(), "StringEqualsIgnoreCase")),
        statement(subject(SUBJECT, key=SUB.upper())),
        statement({"StringEquals": {AUD: "sts.amazonaws.com"}}),
        statement(Condition=None),
        statement(Action=["sts:AssumeRole", WEB_IDENTITY]),
        statement(Action="sts:*"),
        statement(Action="*"),
        statement(Action="STS:assumerolewithwebidentity"),
        statement(Principal="*"),
        statement(Principal={"AWS": "*"}),
        statement(Principal={"Federated": ["accounts.google.com", PROVIDER]}),
        # The usual form in Terraform: the provider is another resource.
        statement(
            subject(SUBJECT, key="${local.issuer}:sub"),
            Principal={"Federated": "${aws_iam_openid_connect_provider.eks.arn}"},
        ),
        # As aws_iam_policy_document writes conditions.
        statement(
            [
                {"test": "StringLike", "variable": SUB, "values": [SUBJECT]},
                {"test": "StringEquals", "variable": AUD, "values": ["x"]},
            ]
        ),
        # Any other condition can only narrow, and is not evaluated.
        statement({**subject(SUBJECT), "IpAddress": {"aws:SourceIp": "192.0.2.0/24"}}),
    ],
)
def test_policy_that_names_the_service_account_trusts_it(allowed):
    assert trusts([allowed], "shop", "uploader") is True
    assert trusts([statement(subject(OTHER)), allowed], "shop", "uploader") is True
    # One statement may be written without the list.
    assert trusts(allowed, "shop", "uploader") is True


@pytest.mark.parametrize(
    "refused",
    [
        statement(subject(OTHER)),
        statement(subject(OTHER, key=SUB.upper())),
        statement(subject([OTHER, f"{SUBJECT}2"])),
        statement(subject("system:serviceaccount:shop:*")),
        statement(subject("system:serviceaccount:billing:*", "StringLike")),
        statement(subject("system:serviceaccount:shop:[a-z]*", "StringLike")),
        statement(subject(SUBJECT.upper())),
        statement(subject([])),
        statement({"StringEquals": {SUB: SUBJECT}, "StringLike": {SUB: OTHER}}),
        statement(subject("repo:shop/web:*", "StringLike")),
        statement(Effect="Deny"),
        statement(Action="sts:AssumeRole"),
        statement(Action="sts:AssumeRoleWithSAML"),
        statement(Principal={"Service": "ec2.amazonaws.com"}),
        statement(Principal={"AWS": "arn:aws:iam::111122223333:root"}),
        statement(Principal={"Federated": "cognito-identity.amazonaws.com"}),
        statement(
            Principal={"Federated": "arn:aws:iam::111122223333:saml-provider/idp"}
        ),
        statement([{"test": "StringEquals", "variable": SUB, "values": [OTHER]}]),
        statement(
            subject(OTHER, key="${local.issuer}:sub"),
            Principal={"Federated": "${aws_iam_openid_connect_provider.eks.arn}"},
        ),
    ],
)
def test_policy_that_names_others_does_not_trust_the_service_account(refused):
    assert trusts([refused], "shop", "uploader") is False


def test_policy_without_statements_trusts_nobody():
    assert trusts([], "shop", "uploader") is False


@pytest.mark.parametrize(
    "unread",
    [
        "text",
        7,
        statement(Effect="${var.effect}"),
        statement(Action="${var.action}"),
        statement(Action=None),
        statement(Action=[7]),
        statement(Action=None, NotAction="s3:*"),
        statement(Principal=None),
        statement(Principal=None, NotPrincipal={"AWS": "*"}),
        statement(Principal="${var.principal}"),
        statement(Principal={"Federated": 7}),
        statement(subject("system:serviceaccount:${var.namespace}:uploader")),
        statement(subject([OTHER, "${local.subject}"])),
        statement(subject(7)),
        statement(subject(OTHER, "StringNotEquals")),
        statement(subject(OTHER, "StringNotLike")),
        statement({"Null": {SUB: "false"}}),
        statement(subject(SUBJECT, key="${local.key}")),
        statement({"StringEquals": SUB}),
        statement("text"),
        statement([{"test": "StringEquals", "variable": 7, "values": [OTHER]}]),
        statement(["text"]),
    ],
)
def test_policy_that_cannot_be_read_is_not_decided(unread):
    assert trusts([unread], "shop", "uploader") is None
    assert trusts([statement(subject(OTHER)), unread], "shop", "uploader") is None
    # Another statement lets the service account in whatever this one says.
    assert trusts([unread, statement()], "shop", "uploader") is True


@pytest.mark.parametrize("unread", [None, "text", 7])
def test_statements_of_another_shape_are_not_decided(unread):
    assert trusts(unread, "shop", "uploader") is None


def test_condition_that_refuses_decides_beside_one_that_cannot_be_read():
    condition = {"StringLike": {SUB: OTHER}, "StringEquals": {SUB: "${local.subject}"}}

    assert trusts([statement(condition)], "shop", "uploader") is False


@pytest.mark.parametrize(
    ("operator", "value", "expected"),
    [
        ("StringEquals", SUBJECT, True),
        ("StringLike", "system:serviceaccount:shop:*", True),
        ("StringLike", "system:serviceaccount:*", True),
        ("StringLike", "system:*uploader", True),
        ("StringEquals", OTHER, False),
        ("StringLike", "system:serviceaccount:shop:web-*", False),
        ("StringEquals", "repo:shop/web:uploader", False),
    ],
)
def test_namespace_that_is_not_known_is_not_compared(operator, value, expected):
    policy = [statement(subject(value, operator))]

    assert trusts(policy, None, "uploader") is expected


def test_long_pattern_is_matched_in_time():
    pattern = "system:serviceaccount:" + "*a" * 5000 + ":uploader"

    policy = [statement(subject(pattern, "StringLike"))]

    assert trusts(policy, "a" * 63, "uploader") is False


# The flag of a role that lets every subject in.


@pytest.mark.parametrize(
    "open_to_all",
    [
        statement(subject("system:serviceaccount:*:*", "StringLike")),
        statement(subject("system:serviceaccount:*", "StringLike")),
        statement(subject([SUBJECT, "*"], "StringLike")),
        statement({"StringEquals": {AUD: "sts.amazonaws.com"}}),
        statement(Condition=None),
        statement(
            Condition=None,
            Principal={"Federated": "${aws_iam_openid_connect_provider.eks.arn}"},
        ),
        statement(
            [
                {
                    "test": "StringLike",
                    "variable": SUB,
                    "values": ["system:serviceaccount:*:*"],
                }
            ]
        ),
    ],
)
def test_role_that_every_service_account_can_assume_is_flagged(open_to_all):
    assert policy_privileges({"Statement": [open_to_all]})[0] == ["wildcard_subject"]


@pytest.mark.parametrize(
    "narrower",
    [
        statement(),
        statement(subject("system:serviceaccount:shop:*", "StringLike")),
        statement(subject("system:serviceaccount:*:*")),
        statement(subject("${local.subject}", "StringLike")),
        statement(
            {
                **subject("*", "StringLike"),
                "StringEquals": {"aws:SourceVpc": "vpc-1"},
            }
        ),
        statement({"StringLike": {SUB: "*"}, "StringEquals": {SUB: SUBJECT}}),
        statement({"StringEquals": {f"{ISSUER}:repository": "shop/web"}}),
        statement({"StringLike": {"aws:PrincipalOrgID": "*"}}),
        statement(subject(OTHER, "StringNotEquals")),
        statement("text"),
        statement(Condition=None, Effect="Deny"),
        statement(Condition=None, Action="sts:AssumeRole"),
        statement(
            Condition=None, Principal={"Federated": "cognito-identity.amazonaws.com"}
        ),
        statement(Condition=None, Principal={"Service": "ec2.amazonaws.com"}),
    ],
)
def test_role_with_a_narrower_trust_policy_is_not_flagged(narrower):
    assert "wildcard_subject" not in policy_privileges({"Statement": [narrower]})[0]


def test_wildcard_principal_has_its_own_flag():
    document = {"Statement": [statement(Condition=None, Principal="*")]}

    assert policy_privileges(document)[0] == ["wildcard_principal"]


# A scan of manifests and Terraform.


def account(name="uploader", namespace="shop", annotated=True, **fields):
    metadata = {"name": name}
    if namespace:
        metadata["namespace"] = namespace
    if annotated:
        metadata["annotations"] = {"eks.amazonaws.com/role-arn": ARN}
    return {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": metadata} | fields


def deployment(name="web", namespace="shop", uses="uploader", **pod):
    containers = [{"name": name, "image": "example.invalid/web:1"}]
    return {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": name, "namespace": namespace},
        "spec": {
            "template": {
                "metadata": {"labels": {"app": name}},
                "spec": {"serviceAccountName": uses, "containers": containers, **pod},
            }
        },
    }


def role(*statements, name="uploader", label="uploader"):
    document = json.dumps({"Statement": list(statements)})
    return (
        f'resource "aws_iam_role" "{label}" {{\n  name = "{name}"\n'
        f"  assume_role_policy = <<-EOT\n{document}\nEOT\n}}\n"
    )


def write(root, files):
    for name, content in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if not isinstance(content, str):
            content = yaml.safe_dump_all(content)
        path.write_bytes(content.encode("utf-8"))
    return str(root)


def scan(root, documents, terraform, **options):
    path = write(root, {"k8s/app.yaml": documents, "main.tf": terraform})
    return _build_graph(path, **options)


def edges(graph):
    return sorted(
        (edge.from_node, edge.to_node)
        for edge in graph.edges
        if edge.type.value == "assumes_identity"
    )


def gaps(graph):
    return [(gap.code, gap.resource) for gap in graph.coverage.gaps]


def node(graph, node_id):
    (found,) = [item for item in graph.nodes if item.id == node_id]
    return found


def test_reproduction_reports_a_role_that_does_not_trust_the_account(tmp_path):
    graph = scan(tmp_path, [account(), deployment()], role(statement(subject(OTHER))))

    assert edges(graph) == [(WEB, ACCOUNT)]
    assert node(graph, ACCOUNT).metadata == {"not_trusted_by": [ROLE]}
    # The role stays in the graph, as Terraform declares it.
    assert node(graph, ROLE).evidence
    assert gaps(graph) == []
    assert graph.coverage.status == "complete"


def test_role_that_trusts_the_account_is_related_without_a_gap(tmp_path):
    graph = scan(tmp_path, [account(), deployment()], role(statement()))

    assert edges(graph) == [(ACCOUNT, ROLE), (WEB, ACCOUNT)]
    assert node(graph, ACCOUNT).metadata == {}
    assert gaps(graph) == []


def test_trust_policy_that_cannot_be_read_keeps_the_relationship_with_a_gap(tmp_path):
    unread = statement(subject("${local.subject}"))
    graph = scan(tmp_path, [account()], role(unread))

    assert (ACCOUNT, ROLE) in edges(graph)
    assert node(graph, ACCOUNT).metadata == {}
    assert (UNREADABLE, "uploader") in gaps(graph)
    (gap,) = [item for item in graph.coverage.gaps if item.code == UNREADABLE]
    assert gap.file == "k8s/app.yaml"
    assert gap.message == (
        "Whether the trust policy of the role uploader allows the service "
        "account shop/uploader cannot be read"
    )


def test_role_without_a_recorded_trust_policy_keeps_the_relationship(tmp_path):
    text = 'resource "aws_iam_role" "uploader" {\n  name = "uploader"\n}\n'
    graph = scan(tmp_path, [account()], text)

    assert edges(graph) == [(ACCOUNT, ROLE)]
    assert gaps(graph) == [(UNREADABLE, "uploader")]


def test_role_that_the_scan_only_knows_by_name_is_not_checked(tmp_path):
    graph = scan(tmp_path, [account()], role(statement(), name="reader", label="r"))

    assert edges(graph) == [(ACCOUNT, ROLE)]
    assert gaps(graph) == []


def test_account_without_a_namespace_is_compared_by_its_name(tmp_path):
    """The namespace is often set when the manifests are applied."""
    named = scan(tmp_path / "a", [account(namespace=None)], role(statement()))
    other = scan(
        tmp_path / "b", [account(namespace=None)], role(statement(subject(OTHER)))
    )

    assert edges(named) == [("identity:sa:default:uploader", ROLE)]
    assert edges(other) == []


def test_workload_without_a_token_loses_the_role_as_well(tmp_path):
    """Its own relationship to the role comes from the same annotation."""
    pods = deployment(automountServiceAccountToken=False)
    trusted = scan(tmp_path / "a", [account(), pods], role(statement()))
    refused = scan(tmp_path / "b", [account(), pods], role(statement(subject(OTHER))))

    assert edges(trusted) == [(ACCOUNT, ROLE), (WEB, ROLE)]
    assert edges(refused) == []


def test_only_the_account_that_is_refused_loses_the_role(tmp_path):
    graph = scan(
        tmp_path,
        [
            account(),
            account("reports", "billing"),
            deployment(automountServiceAccountToken=False),
            deployment(
                "jobs", "billing", "reports", automountServiceAccountToken=False
            ),
        ],
        role(statement(subject(OTHER))),
    )

    assert edges(graph) == [
        ("identity:sa:billing:reports", ROLE),
        ("workload:billing:jobs", ROLE),
    ]
    assert node(graph, "identity:sa:billing:reports").metadata == {}


def test_accounts_of_environments_are_compared_without_the_environment(tmp_path):
    path = write(
        tmp_path,
        {
            "overlays/prod/app.yaml": [account()],
            "overlays/staging/app.yaml": [
                account("reports", "billing"),
                deployment(
                    "jobs", "billing", "reports", automountServiceAccountToken=False
                ),
            ],
            "main.tf": role(statement()),
        },
    )
    graph = _build_graph(path, environments=["overlays/prod", "overlays/staging"])

    assert edges(graph) == [("identity:sa:overlays/prod/shop:uploader", ROLE)]
    refused = node(graph, "identity:sa:overlays/staging/billing:reports")
    assert refused.metadata == {"not_trusted_by": [ROLE]}


def test_trust_that_is_given_to_the_account_is_a_scored_change(tmp_path):
    documents = [account(), deployment()]
    base = scan(tmp_path / "base", documents, role(statement(subject(OTHER))))
    head = scan(tmp_path / "head", documents, role(statement()))

    report = assess_diff_risk(compute_diff(base, head), head)
    found = {item["id"]: item for item in report["findings"]}

    assert found[f"{ACCOUNT}->{ROLE}:assumes_identity"]["severity"] == "high"
    assert "changed=not_trusted_by" in found[ACCOUNT]["signals"]


def test_role_that_starts_to_trust_every_account_is_a_scored_change(tmp_path):
    everyone = statement(subject("system:serviceaccount:*:*", "StringLike"))
    base = scan(tmp_path / "base", [account()], role(statement()))
    head = scan(tmp_path / "head", [account()], role(everyone))

    report = assess_diff_risk(compute_diff(base, head), head)
    found = {item["id"]: item for item in report["findings"]}

    assert "privilege_added=wildcard_subject" in found[ROLE]["signals"]


def test_flag_of_a_trust_policy_is_not_passed_on_to_the_account(tmp_path):
    """It says who may use the role, wherever the statement stands."""
    everyone = statement(subject("*", "StringLike"))
    document = json.dumps({"Statement": [everyone]})
    terraform = role(statement()) + (
        'resource "aws_iam_role_policy" "p" {\n'
        "  role   = aws_iam_role.uploader.name\n"
        f"  policy = <<-EOT\n{document}\nEOT\n}}\n"
    )
    base = scan(tmp_path / "base", [account(annotated=False)], terraform)
    head = scan(tmp_path / "head", [account()], terraform)

    report = assess_diff_risk(compute_diff(base, head), head)
    (found,) = [
        item
        for item in report["findings"]
        if item["id"] == f"{ACCOUNT}->{ROLE}:assumes_identity"
    ]

    policy = node(head, "boundary:iam_policy_inline:p")
    assert policy.metadata["privileges"] == ["wildcard_subject"]
    assert found["signals"] == ["edge_type=assumes_identity", "identity_assumption"]


# aws_eks_pod_identity_association.

PODS = statement(
    Condition=None,
    Principal={"Service": "pods.eks.amazonaws.com"},
    Action=["sts:AssumeRole", "sts:TagSession"],
)


def association(label="a", more="", **changes):
    arguments = {
        "cluster_name": '"shop"',
        "namespace": '"shop"',
        "service_account": '"uploader"',
        "role_arn": "aws_iam_role.uploader.arn",
    } | changes
    body = "".join(
        f"  {key} = {value}\n" for key, value in arguments.items() if value is not None
    )
    return f'resource "aws_eks_pod_identity_association" "{label}" {{\n{body}{more}}}\n'


def test_association_gives_the_account_the_role(tmp_path):
    graph = scan(
        tmp_path,
        [account(annotated=False), deployment()],
        role(PODS) + association(),
    )

    assert edges(graph) == [(ACCOUNT, ROLE), (WEB, ACCOUNT)]
    (edge,) = [edge for edge in graph.edges if edge.from_node == ACCOUNT]
    assert edge.reason == "EKS Pod Identity association"
    assert [(item.file, item.resource_name) for item in edge.evidence] == [
        ("main.tf", "a")
    ]
    # One node, that of the manifest.
    assert [item.file for item in node(graph, ACCOUNT).evidence] == ["k8s/app.yaml"]
    assert gaps(graph) == []


def test_association_alone_names_the_account(tmp_path):
    graph = parse_terraform_files(
        write(tmp_path, {"main.tf": role(PODS) + association()})
    )

    assert edges(graph) == [(ACCOUNT, ROLE)]
    assert node(graph, ACCOUNT).evidence == []
    assert graph.coverage.unmodeled_resources == 0


def test_association_works_for_pods_without_a_token(tmp_path):
    """EKS mounts a token of its own for it."""
    graph = scan(
        tmp_path,
        [
            account(annotated=False),
            deployment(automountServiceAccountToken=False),
            deployment("other", uses="reader", automountServiceAccountToken=False),
        ],
        role(PODS) + association(),
    )

    assert edges(graph) == [(ACCOUNT, ROLE), (WEB, ROLE)]
    (edge,) = [edge for edge in graph.edges if edge.from_node == WEB]
    assert edge.reason == (
        "Deployment uses ServiceAccount uploader, which has an EKS Pod Identity "
        "association"
    )
    assert [item.file for item in edge.evidence] == ["k8s/app.yaml"]


def test_association_of_an_account_that_no_manifest_declares(tmp_path):
    graph = scan(tmp_path, [deployment()], role(PODS) + association())

    assert edges(graph) == [(ACCOUNT, ROLE), (WEB, ACCOUNT)]
    assert gaps(graph) == []


def test_association_holds_beside_a_refused_annotation(tmp_path):
    """The role trusts EKS Pod Identity, and not the OIDC provider."""
    pods = deployment(automountServiceAccountToken=False)
    graph = scan(tmp_path, [account(), pods], role(PODS) + association())

    assert edges(graph) == [(ACCOUNT, ROLE), (WEB, ROLE)]
    assert node(graph, ACCOUNT).metadata == {"not_trusted_by": [ROLE]}


def test_association_relates_the_target_role_as_well(tmp_path):
    graph = scan(
        tmp_path,
        [account(annotated=False)],
        role(PODS)
        + role(PODS, name="target", label="target")
        + association(target_role_arn="aws_iam_role.target.arn"),
    )

    assert edges(graph) == [(ACCOUNT, "identity:iam_role:target"), (ACCOUNT, ROLE)]


@pytest.mark.parametrize(
    "changes",
    [
        {"namespace": "var.namespace"},
        {"service_account": "var.name"},
        {"service_account": '"${var.prefix}-uploader"'},
        {"service_account": None},
        {"namespace": '"shop:x"'},
        {"service_account": '"prod/uploader"'},
        {"namespace": '""'},
        {"namespace": '["shop"]'},
    ],
)
def test_association_of_an_unknown_account_is_a_gap(tmp_path, changes):
    text = role(PODS) + association(**changes)
    graph = parse_terraform_files(write(tmp_path, {"main.tf": text}))

    assert edges(graph) == []
    assert gaps(graph) == [(UNRESOLVED, "a")]
    assert not [item for item in graph.nodes if item.id.startswith("identity:sa:")]


def test_association_of_an_unknown_role_is_a_gap(tmp_path):
    text = association(role_arn="var.role")
    graph = parse_terraform_files(write(tmp_path, {"main.tf": text}))

    assert edges(graph) == []
    assert gaps(graph) == [("terraform.workload_role_unresolved", "a")]


def test_association_finds_the_account_in_the_one_environment_that_has_it(tmp_path):
    path = write(
        tmp_path,
        {
            "overlays/prod/app.yaml": [
                account(annotated=False),
                deployment(automountServiceAccountToken=False),
            ],
            "overlays/staging/app.yaml": [account("other", annotated=False)],
            "main.tf": role(PODS) + association(),
        },
    )
    graph = _build_graph(path, environments=["overlays/prod", "overlays/staging"])

    assert edges(graph) == [
        ("identity:sa:overlays/prod/shop:uploader", ROLE),
        ("workload:overlays/prod/shop:web", ROLE),
    ]
    assert ACCOUNT not in {item.id for item in graph.nodes}
    assert gaps(graph) == []


def test_association_that_could_be_of_several_environments_is_a_gap(tmp_path):
    path = write(
        tmp_path,
        {
            "overlays/prod/app.yaml": [account(annotated=False)],
            "overlays/staging/app.yaml": [account(annotated=False)],
            "main.tf": role(PODS) + association(),
        },
    )
    graph = _build_graph(path, environments=["overlays/prod", "overlays/staging"])

    assert edges(graph) == [(ACCOUNT, ROLE)]
    assert gaps(graph) == [(AMBIGUOUS, "a")]
    assert graph.coverage.gaps[0].message == (
        "2 environments of the scan have the service account shop/uploader, and "
        "the cluster of the association does not say which one is meant"
    )


# The same from a plan.


def planned(tmp_path, statements, association=None, unknown=None):
    resources = [
        {
            "address": "aws_iam_role.uploader",
            "type": "aws_iam_role",
            "name": "uploader",
            "values": {
                "name": "uploader",
                "assume_role_policy": json.dumps({"Statement": statements}),
            },
        }
    ]
    if association is not None:
        resources.append(
            {
                "address": "aws_eks_pod_identity_association.a",
                "type": "aws_eks_pod_identity_association",
                "name": "a",
                "values": association,
            }
        )
    plan = {
        "format_version": "1.2",
        "planned_values": {"root_module": {"resources": resources}},
        "resource_changes": [
            {
                "address": item["address"],
                "type": item["type"],
                "change": {
                    "actions": ["create"],
                    "after_unknown": (
                        unknown or {} if item["address"].endswith(".a") else {}
                    ),
                },
            }
            for item in resources
        ],
    }
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(plan), encoding="utf-8")
    return parse_terraform_plan(path)


def rendered(tmp_path, *documents):
    return parse_k8s_environments(write(tmp_path / "k8s", {"app.yaml": documents}))


def joined(kubernetes, terraform):
    return merge_graphs(relate_cloud_identities(kubernetes, terraform))


def test_trust_policy_of_a_plan_is_compared(tmp_path):
    kubernetes = rendered(tmp_path, account())

    refused = joined(kubernetes, planned(tmp_path, [statement(subject(OTHER))]))
    trusted = joined(kubernetes, planned(tmp_path, [statement()]))

    assert edges(refused) == []
    assert node(refused, ACCOUNT).metadata == {"not_trusted_by": [ROLE]}
    assert edges(trusted) == [(ACCOUNT, ROLE)]
    assert gaps(trusted) == []


VALUES = {
    "cluster_name": "shop",
    "namespace": "shop",
    "service_account": "uploader",
    "role_arn": ARN,
}


def test_association_of_a_plan_gives_the_account_the_role(tmp_path):
    pods = deployment(automountServiceAccountToken=False)
    kubernetes = rendered(tmp_path, account(annotated=False), pods)
    values = {**VALUES, "target_role_arn": ARN.replace("uploader", "target")}

    graph = joined(kubernetes, planned(tmp_path, [PODS], values))

    target = "identity:iam_role:target"
    assert edges(graph) == [
        (ACCOUNT, target),
        (ACCOUNT, ROLE),
        (WEB, target),
        (WEB, ROLE),
    ]
    assert gaps(graph) == []


def test_association_of_a_plan_without_a_target_role(tmp_path):
    graph = planned(tmp_path, [PODS], {**VALUES, "target_role_arn": None})

    assert edges(graph) == [(ACCOUNT, ROLE)]
    assert gaps(graph) == []


def test_association_of_a_plan_with_unknown_values_is_a_gap(tmp_path):
    values = {key: value for key, value in VALUES.items() if key != "namespace"}
    graph = planned(tmp_path, [PODS], values, {"namespace": True})

    assert edges(graph) == []
    assert gaps(graph) == [
        ("terraform.plan_value_unavailable", "aws_eks_pod_identity_association.a")
    ]


def test_association_of_a_plan_with_another_name_is_a_gap(tmp_path):
    graph = planned(tmp_path, [PODS], {**VALUES, "service_account": "a/b"})

    assert edges(graph) == []
    assert gaps(graph) == [(UNRESOLVED, "aws_eks_pod_identity_association.a")]
