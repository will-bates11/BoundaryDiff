"""Which Kubernetes service accounts a Google or an Azure identity lets in.

An annotation asks for the identity. A Google service account lets a
Kubernetes service account in with an IAM binding of the role
roles/iam.workloadIdentityUser, and an Azure identity with a federated
credential whose subject is the service account.
"""

import json

import pytest
import yaml

from boundarydiff.cli import _build_graph, merge_graphs
from boundarydiff.parsers.cloud_identity import relate_cloud_identities
from boundarydiff.parsers.environments import parse_k8s_environments
from boundarydiff.parsers.terraform_plan import parse_terraform_plan

GKE = "iam.gke.io/gcp-service-account"
AKS = "azure.workload.identity/client-id"
EMAIL = "uploader@shop-prod.iam.gserviceaccount.com"
FULL = f"projects/shop-prod/serviceAccounts/{EMAIL}"
CLIENT = "0f8fad5b-d9cb-469f-a165-70867728950e"
ACCOUNT = "identity:sa:shop:uploader"
GOOGLE = f"identity:gcp_service_account:{EMAIL}"
AZURE = f"identity:azure_identity:{CLIENT}"
WEB = "workload:shop:web"
USER = "roles/iam.workloadIdentityUser"
POOL = "serviceAccount:shop-prod.svc.id.goog"
MINE = f"{POOL}[shop/uploader]"
OTHER = f"{POOL}[billing/reports]"
PRINCIPAL = (
    "iam.googleapis.com/projects/123456789012/locations/global/"
    "workloadIdentityPools/shop-prod.svc.id.goog"
)
UNREADABLE = "k8s.service_account_trust_unresolved"
UNMODELED = "terraform.resource_type_unmodeled"
MEMBER = "google_service_account_iam_member"
BINDING = "google_service_account_iam_binding"
POLICY = "google_service_account_iam_policy"
CREDENTIAL = "azurerm_federated_identity_credential"


def account(name="uploader", namespace="shop", key=GKE, value=EMAIL):
    metadata = {"name": name, "annotations": {key: value}}
    if namespace is not None:
        metadata["namespace"] = namespace
    return {"apiVersion": "v1", "kind": "ServiceAccount", "metadata": metadata}


def deployment(**pod):
    return {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": "web", "namespace": "shop"},
        "spec": {
            "template": {
                "metadata": {"labels": {"app": "web"}},
                "spec": {
                    "serviceAccountName": "uploader",
                    "containers": [{"name": "web", "image": "example.invalid/web:1"}],
                    **pod,
                },
            }
        },
    }


def member(who=MINE, role=USER, identity=FULL, label="m"):
    return (
        f'resource "{MEMBER}" "{label}" {{\n  service_account_id = "{identity}"\n'
        f'  role = "{role}"\n  member = "{who}"\n}}\n'
    )


def sole(who=OTHER, identity=FULL, label="m"):
    """A binding that leaves no other member of the role."""
    return (
        f'resource "{BINDING}" "{label}" {{\n  service_account_id = "{identity}"\n'
        f'  role = "{USER}"\n  members = ["{who}"]\n}}\n'
    )


def scan(tmp_path, terraform, *documents, **options):
    (tmp_path / "app.yaml").write_text(
        yaml.safe_dump_all(documents or [account()]), encoding="utf-8"
    )
    files = {"main.tf": terraform} if isinstance(terraform, str) else terraform
    for name, text in files.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text, encoding="utf-8")
    return _build_graph(str(tmp_path), **options)


def edges(graph):
    return sorted((edge.from_node, edge.to_node) for edge in graph.edges)


def gaps(graph):
    return sorted((gap.code, gap.resource) for gap in graph.coverage.gaps)


def refused(graph, node_id=ACCOUNT):
    (found,) = [node for node in graph.nodes if node.id == node_id]
    return (found.metadata or {}).get("not_trusted_by")


TRUSTED = [(ACCOUNT, GOOGLE)]


# A binding of a Google service account.


def test_binding_that_names_the_account(tmp_path):
    graph = scan(tmp_path, member())

    assert edges(graph) == TRUSTED
    assert refused(graph) is None
    assert gaps(graph) == []
    assert graph.coverage.unmodeled_resources == 0


def test_binding_that_names_another_account(tmp_path):
    graph = scan(tmp_path, sole())

    assert edges(graph) == []
    assert refused(graph) == [GOOGLE]
    # What the binding does for the other account is not in the graph.
    assert gaps(graph) == [(UNMODELED, f"{BINDING}.m")]
    assert graph.coverage.unmodeled_resources == 1


@pytest.mark.parametrize(
    "others",
    [
        member(OTHER),
        member(OTHER, label="a") + member(f"{POOL}[shop/other]", label="b"),
        # Terraform keeps the members that another repository gives the role
        # without the condition, or the other role that lets a member in.
        sole().replace("}\n", '  condition {\n    title = "t"\n  }\n}\n'),
        sole().replace("}\n", '  dynamic "condition" {\n    for_each = []\n  }\n}\n'),
        sole().replace(USER, "roles/iam.serviceAccountTokenCreator"),
    ],
)
def test_member_that_is_added_beside_others_refuses_nobody(tmp_path, others):
    """The binding of the account can be in another repository."""
    graph = scan(tmp_path, others)

    assert edges(graph) == TRUSTED
    assert refused(graph) is None
    assert (UNREADABLE, "uploader") in gaps(graph)


@pytest.mark.parametrize("who, asked", [(MINE, True), (OTHER, False)])
def test_project_that_lets_a_member_into_every_account(tmp_path, who, asked):
    """A role that the project gives holds for each of its accounts."""
    project = (
        'resource "google_project_iam_member" "p" {\n  project = "shop-prod"\n'
        f'  role = "{USER}"\n  member = "{who}"\n}}\n'
    )
    graph = scan(tmp_path, sole() + project)

    assert (refused(graph) is None) == asked
    assert ((UNREADABLE, "uploader") in gaps(graph)) == asked


@pytest.mark.parametrize("first, second", [("a", "b"), ("b", "a")])
def test_complete_binding_counts_in_any_order(tmp_path, first, second):
    files = {f"{first}/main.tf": sole(), f"{second}/main.tf": member(OTHER)}

    assert refused(scan(tmp_path, files)) == [GOOGLE]


def test_one_complete_binding_settles_who_is_let_in(tmp_path):
    graph = scan(tmp_path, member(f"{POOL}[shop/other]", label="a") + sole())

    assert edges(graph) == []
    assert refused(graph) == [GOOGLE]


def test_identity_without_a_binding_keeps_the_relationship(tmp_path):
    other = member(OTHER, identity=FULL.replace("uploader", "other"))

    assert edges(scan(tmp_path, "locals {}\n")) == TRUSTED
    assert edges(scan(tmp_path, other)) == TRUSTED


def test_workload_without_a_token_loses_a_refused_identity(tmp_path):
    pods = deployment(automountServiceAccountToken=False)

    assert edges(scan(tmp_path, member(), account(), pods)) == [
        (ACCOUNT, GOOGLE),
        (WEB, GOOGLE),
    ]
    assert edges(scan(tmp_path, sole(), account(), pods)) == []


def test_one_of_several_bindings_is_enough(tmp_path):
    graph = scan(tmp_path, member(OTHER, label="a") + member(MINE, label="b"))

    assert edges(graph) == TRUSTED
    assert gaps(graph) == [(UNMODELED, f"{MEMBER}.a")]


def test_bindings_of_every_directory_count(tmp_path):
    files = {"a/main.tf": member(OTHER), "b/main.tf": member(MINE)}

    assert edges(scan(tmp_path, files)) == TRUSTED


@pytest.mark.parametrize(
    "identity",
    [
        FULL,
        EMAIL,
        FULL.replace("projects/shop-prod", "projects/-"),
        FULL.replace("projects/shop-prod", "projects/${var.project}"),
        "${google_service_account.g.name}",
        "${google_service_account.g.id}",
        "${google_service_account.g[0].name}",
        "projects/shop-prod/serviceAccounts/${google_service_account.g.email}",
        "${data.google_service_account.d.name}",
        "${data.google_service_account.whole.name}",
        "${local.identity}",
    ],
)
def test_identity_of_a_binding(tmp_path, identity):
    declared = (
        'resource "google_service_account" "g" {\n  account_id = local.id\n'
        '  project = "shop-prod"\n}\n'
        'data "google_service_account" "d" {\n  account_id = "uploader"\n'
        '  project = "shop-prod"\n}\n'
        f'data "google_service_account" "whole" {{\n  account_id = "{EMAIL}"\n}}\n'
        'locals {\n  id = "uploader"\n  identity = google_service_account.g.name\n}\n'
    )
    graph = scan(tmp_path, declared + sole(identity=identity))

    assert refused(graph) == [GOOGLE]


@pytest.mark.parametrize(
    "identity",
    [
        "${var.identity}",
        "123456789012345678901",
        "${google_service_account.missing.name}",
        "${google_service_account.open.name}",
        "${google_service_account.twice.name}",
        "${google_service_account.again.name}",
        "${google_service_account.g.unique_id}",
        "${google_service_account.scoped.name}",
    ],
)
@pytest.mark.parametrize("who", [MINE, OTHER])
def test_identity_that_is_not_known_refuses_nothing(tmp_path, identity, who):
    declared = "".join(
        f'resource "google_service_account" "{label}" {{\n'
        f'  account_id = "uploader"\n{project}}}\n'
        for label, project in (
            ("open", ""),
            ("twice", '  project = "shop-prod"\n'),
            ("twice", '  project = "other"\n'),
            ("again", '  project = "other"\n'),
            ("again", '  project = "shop-prod"\n'),
            ("g", '  project = "shop-prod"\n'),
            ("scoped", '  project = "example.com:shop"\n'),
        )
    )
    graph = scan(tmp_path, declared + member(who, identity=identity))

    assert edges(graph) == TRUSTED
    assert (UNMODELED, f"{MEMBER}.m") in gaps(graph)
    assert UNREADABLE not in dict(gaps(graph))


@pytest.mark.parametrize(
    "who, asked", [(MINE, True), ("${var.member}", True), (OTHER, False)]
)
def test_binding_of_an_unknown_identity_can_be_the_one_that_is_missing(
    tmp_path, who, asked
):
    """One binding refuses the account, and one of no known identity may not."""
    unknown = member(who, identity="${var.identity}", label="b")
    graph = scan(tmp_path, sole(label="a") + unknown)

    assert edges(graph) == (TRUSTED if asked else [])
    assert ((UNREADABLE, "uploader") in gaps(graph)) == asked


@pytest.mark.parametrize(
    "who",
    [
        "serviceAccount:${var.project}.svc.id.goog[shop/uploader]",
        "serviceAccount:${google_container_cluster.c.workload_identity_config[0]"
        ".workload_pool}[shop/uploader]",
        f"{POOL}[${{local.space}}/uploader]",
        f"principal://{PRINCIPAL}/subject/ns/shop/sa/uploader",
    ],
)
def test_member_that_is_the_account(tmp_path, who):
    graph = scan(tmp_path, 'locals {\n  space = "shop"\n}\n' + member(who))

    assert edges(graph) == TRUSTED
    assert gaps(graph) == []


@pytest.mark.parametrize(
    "who",
    [
        f"principalSet://{PRINCIPAL}/namespace/shop",
        f"principalSet://{PRINCIPAL}/*",
        "allUsers",
        "allAuthenticatedUsers",
    ],
)
def test_member_that_covers_more_than_the_account_stays_a_gap(tmp_path, who):
    graph = scan(tmp_path, member(who))

    assert edges(graph) == TRUSTED
    assert gaps(graph) == [(UNMODELED, f"{MEMBER}.m")]


@pytest.mark.parametrize(
    "who",
    [
        f"{POOL}[shop/other]",
        f"{POOL}[other/uploader]",
        f"{POOL}[${{var.space}}/other]",
        f"{POOL}[Shop/uploader]",
        f"principal://{PRINCIPAL}/subject/ns/shop/sa/other",
        f"principalSet://{PRINCIPAL}/namespace/billing",
    ],
)
def test_member_that_is_not_the_account(tmp_path, who):
    graph = scan(tmp_path, sole(who))

    assert edges(graph) == []
    assert refused(graph) == [GOOGLE]


@pytest.mark.parametrize(
    "who",
    [
        "${var.member}",
        "${each.value}",
        f"{POOL}[${{var.space}}/uploader]",
        f"{POOL}[shop/${{var.name}}]",
        f"{POOL}[${{var.both}}]",
        f"{POOL}[${{f({{a = 1}})}}/uploader]",
        f"principal://{PRINCIPAL}/subject/ns/${{f({{a = 1}})}}/sa/uploader",
        "${f({a = 1})}",
        f"principalSet://{PRINCIPAL}/kubernetes.cluster/x",
    ],
)
def test_member_that_is_not_written_out_is_a_gap(tmp_path, who):
    text = member(OTHER, label="a") + member(who)
    graph = scan(tmp_path, text)

    assert edges(graph) == TRUSTED
    assert (UNREADABLE, "uploader") in gaps(graph)
    assert (UNMODELED, f"{MEMBER}.m") in gaps(graph)


@pytest.mark.parametrize(
    "who, role",
    [
        ("user:someone@example.com", USER),
        ("serviceAccount:ci@shop-prod.iam.gserviceaccount.com", USER),
        (
            "principalSet://iam.googleapis.com/projects/1/locations/global/"
            "workloadIdentityPools/github/attribute.repository/a/b",
            USER,
        ),
        (OTHER, "roles/iam.serviceAccountUser"),
        (OTHER, "roles/iam.serviceAccountViewer"),
        (OTHER, "projects/shop-prod/roles/custom"),
        (OTHER, "${var.role}"),
        ("${var.member}", USER),
    ],
)
def test_binding_that_is_not_for_a_cluster_refuses_nothing(tmp_path, who, role):
    graph = scan(tmp_path, member(who, role=role))

    assert edges(graph) == TRUSTED
    assert (UNMODELED, f"{MEMBER}.m") in gaps(graph)


def test_role_that_may_let_the_account_in(tmp_path):
    """A custom role can hold the permission."""
    custom = member(MINE, role="projects/shop-prod/roles/custom", label="b")
    creator = member(MINE, role="roles/iam.serviceAccountTokenCreator", label="b")
    other = member(OTHER, label="a")

    unclear = scan(tmp_path, other + custom)
    assert edges(unclear) == TRUSTED
    assert (UNREADABLE, "uploader") in gaps(unclear)
    clear = scan(tmp_path, other + creator)
    assert edges(clear) == TRUSTED
    assert (UNREADABLE, "uploader") not in gaps(clear)


def test_role_that_does_not_let_the_account_in(tmp_path):
    """Acting as the identity is another permission than having its token."""
    user = member(MINE, role="roles/iam.serviceAccountUser", label="b")
    graph = scan(tmp_path, sole(label="a") + user)

    assert refused(graph) == [GOOGLE]
    assert UNREADABLE not in dict(gaps(graph))


def test_policy_that_is_not_read_can_let_the_account_in(tmp_path):
    policy = POLICY_DATA % (USER, OTHER, FULL, "var.policy")
    graph = scan(tmp_path, member(OTHER) + policy)

    assert edges(graph) == TRUSTED
    assert (UNREADABLE, "uploader") in gaps(graph)


def binding(members, label="b"):
    return (
        f'resource "{BINDING}" "{label}" {{\n  service_account_id = "{FULL}"\n'
        f'  role = "{USER}"\n  members = {members}\n}}\n'
    )


@pytest.mark.parametrize(
    "members, related, settled",
    [
        (f'["{MINE}"]', True, True),
        (f'["{OTHER}", "{MINE}"]', True, False),
        (f'["{MINE}", "user:someone@example.com"]', True, False),
        (f'["{OTHER}"]', False, False),
        ("var.members", True, False),
        ("[]", True, False),
    ],
)
def test_binding_with_a_list(tmp_path, members, related, settled):
    graph = scan(tmp_path, binding(members))

    assert edges(graph) == (TRUSTED if related else [])
    assert gaps(graph) == ([] if settled else [(UNMODELED, f"{BINDING}.b")])


def test_binding_of_two_scanned_accounts_is_settled(tmp_path):
    graph = scan(
        tmp_path,
        binding(f'["{OTHER}", "{MINE}"]'),
        account(),
        account("reports", "billing"),
    )

    assert edges(graph) == [("identity:sa:billing:reports", GOOGLE), *TRUSTED]
    assert gaps(graph) == []


POLICY_DATA = """data "google_iam_policy" "p" {
  binding {
    role    = "%s"
    members = ["%s"]
  }
  binding {
    role    = "roles/iam.serviceAccountUser"
    members = ["user:someone@example.com"]
  }
}
resource "google_service_account_iam_policy" "p" {
  service_account_id = "%s"
  policy_data        = %s
}
"""
DATA = "data.google_iam_policy.p.policy_data"


@pytest.mark.parametrize(
    "who, data, related",
    [(MINE, DATA, True), (OTHER, DATA, False), (OTHER, "var.policy", True)],
)
def test_policy(tmp_path, who, data, related):
    graph = scan(tmp_path, POLICY_DATA % (USER, who, FULL, data))

    assert edges(graph) == (TRUSTED if related else [])
    # The other binding of the policy is not in the graph.
    assert gaps(graph) == [(UNMODELED, f"{POLICY}.p")]


@pytest.mark.parametrize("block", ["condition", 'dynamic "condition"'])
def test_binding_with_a_condition_stays_a_gap(tmp_path, block):
    """The relationship is reported, and not what limits it."""
    text = member().replace("}\n", f"  {block} {{\n    title = 1\n  }}\n}}\n")
    graph = scan(tmp_path, text)

    assert edges(graph) == TRUSTED
    assert gaps(graph) == [(UNMODELED, f"{MEMBER}.m")]


def test_policy_with_generated_bindings_refuses_nothing(tmp_path):
    text = POLICY_DATA % (USER, OTHER, FULL, DATA)
    generated = '  dynamic "binding" {\n    for_each = var.all\n  }\n'
    text = text.replace('"p" {\n  binding', f'"p" {{\n{generated}  binding', 1)
    graph = scan(tmp_path, text)

    assert edges(graph) == TRUSTED


def test_account_without_a_namespace_is_compared_by_its_name(tmp_path):
    named = scan(tmp_path, member(), account(namespace=None))
    other = scan(tmp_path, sole(), account(namespace=None))

    assert edges(named) == [("identity:sa:default:uploader", GOOGLE)]
    assert edges(other) == []


def test_account_of_an_environment(tmp_path):
    (tmp_path / "prod").mkdir()
    (tmp_path / "prod" / "sa.yaml").write_text(yaml.safe_dump(account()))
    (tmp_path / "main.tf").write_text(member())
    graph = _build_graph(str(tmp_path), environments=["prod"])

    assert edges(graph) == [("identity:sa:prod/shop:uploader", GOOGLE)]
    assert gaps(graph) == []


def test_body_of_another_shape_does_not_end_the_scan(tmp_path):
    body = {
        "resource": {
            MEMBER: {"m": {"service_account_id": 1, "role": [], "member": {}}},
            BINDING: {"b": {"service_account_id": FULL, "role": USER, "members": 7}},
            POLICY: {"p": {"service_account_id": FULL, "policy_data": 7}},
        },
        "data": {"google_iam_policy": {"p": {"binding": 7}}},
    }
    graph = scan(tmp_path, {"main.tf.json": json.dumps(body)})

    assert edges(graph) == TRUSTED
    assert len(gaps(graph)) == 3


# The same from a plan.


def planned(tmp_path, *resources):
    """Each resource as (address, values, unknown, references)."""
    records = [
        {
            "address": address,
            "mode": "managed",
            "type": address.split(".")[0],
            "name": address.split(".")[1],
            "values": values,
        }
        for address, values, *_ in resources
    ]
    rest = {address: [*more, {}, {}, {}] for address, _, *more in resources}
    path = tmp_path / "plan.json"
    path.write_text(
        json.dumps(
            {
                "format_version": "1.2",
                "planned_values": {"root_module": {"resources": records}},
                "resource_changes": [
                    {
                        "address": address,
                        "change": {
                            "actions": ["create"],
                            "after_unknown": more[0],
                            "after_sensitive": more[2],
                        },
                    }
                    for address, more in rest.items()
                ],
                "configuration": {
                    "root_module": {
                        "resources": [
                            {
                                "address": address,
                                "expressions": {
                                    name: {"references": texts}
                                    for name, texts in more[1].items()
                                },
                            }
                            for address, more in rest.items()
                        ]
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    return parse_terraform_plan(path)


def joined(tmp_path, documents, *resources):
    (tmp_path / "k8s").mkdir(exist_ok=True)
    (tmp_path / "k8s" / "app.yaml").write_text(yaml.safe_dump_all(documents))
    kubernetes = parse_k8s_environments(str(tmp_path / "k8s"))
    return merge_graphs(
        relate_cloud_identities(kubernetes, planned(tmp_path, *resources))
    )


def values(who, identity=FULL):
    return {
        "service_account_id": identity,
        "role": USER,
        "member": who,
        "condition": [],
    }


def test_binding_of_a_plan(tmp_path):
    trusted = joined(tmp_path, [account()], (f"{MEMBER}.m", values(MINE)))
    only = values(None) | {"members": [OTHER]}
    other = joined(tmp_path, [account()], (f"{BINDING}.m", only))
    added = joined(tmp_path, [account()], (f"{MEMBER}.m", values(OTHER)))

    assert edges(trusted) == TRUSTED
    assert gaps(trusted) == []
    assert trusted.coverage.unmodeled_resources == 0
    assert refused(other) == [GOOGLE]
    assert gaps(other) == [(UNMODELED, f"{BINDING}.m")]
    assert edges(added) == TRUSTED
    assert (UNREADABLE, "uploader") in gaps(added)


def test_policy_of_a_plan_is_json(tmp_path):
    data = json.dumps({"bindings": [{"role": USER, "members": [MINE]}]})
    resource = f"{POLICY}.p", {"service_account_id": FULL, "policy_data": data}
    graph = joined(tmp_path, [account()], resource)

    assert edges(graph) == TRUSTED
    assert gaps(graph) == []
    other = json.dumps({"bindings": [{"role": USER, "members": [OTHER]}]})
    resource[1]["policy_data"] = other
    assert refused(joined(tmp_path, [account()], resource)) == [GOOGLE]


@pytest.mark.parametrize("place", ["value", "unknown", "policy"])
def test_condition_of_a_plan_stays_a_gap(tmp_path, place):
    condition = {"title": "office hours", "expression": "false"}
    address, held, unknown = f"{MEMBER}.m", values(MINE), {}
    if place == "value":
        held["condition"] = [condition]
    elif place == "unknown":
        held["condition"], unknown = [{}], {"condition": [{"expression": True}]}
    else:
        item = {"role": USER, "members": [MINE], "condition": condition}
        address = f"{POLICY}.p"
        held = {
            "service_account_id": FULL,
            "policy_data": json.dumps({"bindings": [item]}),
        }
    graph = joined(tmp_path, [account()], (address, held, unknown))

    assert edges(graph) == TRUSTED
    assert gaps(graph) == [(UNMODELED, address)]


@pytest.mark.parametrize("data", ["text", "[]", "7", '{"bindings": 7}', None])
def test_policy_of_a_plan_that_is_no_policy(tmp_path, data):
    resource = f"{POLICY}.p", {"service_account_id": FULL, "policy_data": data}
    graph = joined(tmp_path, [account()], resource)

    assert edges(graph) == TRUSTED
    assert gaps(graph) == [(UNMODELED, f"{POLICY}.p")]


@pytest.mark.parametrize(
    "held, known",
    [
        ({"account_id": "uploader", "project": "shop-prod"}, True),
        ({"account_id": "x", "project": "y", "email": EMAIL}, True),
        ({"account_id": "uploader"}, False),
    ],
)
def test_new_google_account_is_found_by_reference(tmp_path, held, known):
    graph = joined(
        tmp_path,
        [account()],
        ("google_service_account.g", held, {"name": True, "id": True}),
        (
            f"{BINDING}.m",
            {"role": USER, "members": [OTHER], "condition": []},
            {"service_account_id": True},
            {
                "service_account_id": [
                    "google_service_account.g.name",
                    "google_service_account.g",
                ]
            },
        ),
    )

    assert edges(graph) == ([] if known else TRUSTED)


@pytest.mark.parametrize("field", ["member", "role", "service_account_id"])
@pytest.mark.parametrize("place", ["unknown", "sensitive"])
def test_withheld_value_of_a_plan_refuses_nothing(tmp_path, field, place):
    marks = [{field: True}, {}, {}] if place == "unknown" else [{}, {}, {field: True}]
    graph = joined(tmp_path, [account()], (f"{MEMBER}.m", values(OTHER), *marks))

    assert edges(graph) == TRUSTED
    assert gaps(graph) == [(UNMODELED, f"{MEMBER}.m")]


RESOURCE_ID = "/subscriptions/s/resourceGroups/g/providers/x/userAssignedIdentities/u"
IDENTITY = (
    "azurerm_user_assigned_identity.u",
    {"id": RESOURCE_ID, "client_id": CLIENT.upper()},
)


def credential(subject, argument="user_assigned_identity_id", identity=RESOURCE_ID):
    return f"{CREDENTIAL}.c", {argument: identity, "subject": subject}


def azure(name="uploader"):
    return account(name, key=AKS, value=CLIENT)


SUBJECT = "system:serviceaccount:shop:uploader"


@pytest.mark.parametrize("argument", ["user_assigned_identity_id", "parent_id"])
@pytest.mark.parametrize(
    "subject, related",
    [
        (SUBJECT, True),
        ("system:serviceaccount:billing:reports", False),
        ("system:serviceaccount:shop:other", False),
        # A credential of another platform says nothing about a cluster.
        ("repo:shop/app:ref:refs/heads/main", True),
        ("system:serviceaccount:shop", True),
    ],
)
def test_credential_of_an_azure_identity(tmp_path, argument, subject, related):
    resource = credential(subject, argument, RESOURCE_ID.lower())
    graph = joined(tmp_path, [azure()], IDENTITY, resource)

    assert edges(graph) == ([(ACCOUNT, AZURE)] if related else [])
    assert refused(graph) == (None if related else [AZURE])
    assert gaps(graph) == []


@pytest.mark.parametrize(
    "resources",
    [
        [],
        [IDENTITY],
        [credential(SUBJECT.replace("shop", "x"))],
        [IDENTITY, credential(SUBJECT.replace("shop", "x"), identity="other")],
        [
            (IDENTITY[0], {"id": RESOURCE_ID}, {"client_id": True}),
            credential(SUBJECT.replace("shop", "x")),
        ],
    ],
)
def test_azure_identity_that_is_not_known_refuses_nothing(tmp_path, resources):
    graph = joined(tmp_path, [azure()], *resources)

    assert edges(graph) == [(ACCOUNT, AZURE)]
    assert UNREADABLE not in dict(gaps(graph))


def test_unknown_subject_of_a_credential_is_a_gap(tmp_path):
    other = credential(SUBJECT.replace("shop", "x"))
    open_one = (
        f"{CREDENTIAL}.d",
        {"parent_id": RESOURCE_ID},
        {"subject": True},
    )
    graph = joined(tmp_path, [azure()], IDENTITY, other, open_one)

    assert edges(graph) == [(ACCOUNT, AZURE)]
    assert gaps(graph) == [(UNREADABLE, "uploader")]


@pytest.mark.parametrize("labels", [{}, {"azure.workload.identity/use": "true"}])
def test_label_of_an_azure_pod_is_not_asked_for(tmp_path, labels):
    """A pod can project the token itself, which needs no label."""
    pods = deployment(automountServiceAccountToken=False)
    pods["spec"]["template"]["metadata"]["labels"].update(labels)
    graph = joined(tmp_path, [azure(), pods], IDENTITY, credential(SUBJECT))

    assert edges(graph) == [(ACCOUNT, AZURE), (WEB, AZURE)]
    assert gaps(graph) == []


def test_google_binding_does_not_refuse_an_azure_identity(tmp_path):
    graph = scan(tmp_path, member(OTHER), azure())

    assert edges(graph) == [(ACCOUNT, AZURE)]
