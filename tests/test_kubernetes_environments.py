"""Several Kubernetes environments in one scan.

A directory named with --kubernetes-environment is scanned as a cluster of
its own. Its resources carry the directory in front of the namespace, or of
the name where there is no namespace, and relate to nothing outside it.
"""

import json
import re
import shutil
import subprocess
import textwrap
from pathlib import Path

import pytest
from typer.testing import CliRunner

from boundarydiff.cli import app
from boundarydiff.diff.diff import compute_diff
from boundarydiff.diff.risk import assess_diff_risk, isolation_namespace, merged_roles
from boundarydiff.model.boundary import BoundaryGraph, Node, NodeType
from boundarydiff.model.environment import named_environments, scoped_id
from boundarydiff.parsers.environments import parse_k8s_environments
from boundarydiff.parsers.k8s import parse_k8s_manifests
from boundarydiff.parsers.source import PathExclusions
from boundarydiff.policy.policy import check_policy

ROOT = Path(__file__).parent.parent
EMPTY = BoundaryGraph([], [])
DEV = "overlays/dev"
PROD = "overlays/prod"
WEB = """\
apiVersion: apps/v1
kind: Deployment
metadata: {{name: web, namespace: shop}}
spec:
  selector: {{matchLabels: {{app: web}}}}
  template:
    metadata: {{labels: {{app: web}}}}
    spec:
      serviceAccountName: {account}
      containers: [{{name: web, image: nginx}}]
"""
# One of every kind of node that a Kubernetes scan builds.
EVERYTHING = WEB.format(account="app") + """\
---
apiVersion: v1
kind: Service
metadata: {name: web, namespace: shop}
spec: {type: LoadBalancer, selector: {app: web}, ports: [{port: 80}]}
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata: {name: site, namespace: shop}
spec:
  ingressClassName: nginx
  rules:
    - host: www.example.com
      http: {paths: [{path: /, pathType: Prefix, backend: {service: {name: web, port: {number: 80}}}}]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: reader, namespace: shop}
rules: [{apiGroups: [""], resources: [secrets], verbs: [get]}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: viewer}
rules: [{apiGroups: [""], resources: [pods], verbs: [get]}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: grant, namespace: shop}
subjects:
  - {kind: ServiceAccount, name: app, namespace: shop}
  - {kind: User, name: alice}
  - {kind: Group, name: "org/team"}
roleRef: {kind: Role, name: reader}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: view}
subjects: [{kind: Group, name: "system:serviceaccounts:shop"}]
roleRef: {kind: ClusterRole, name: viewer}
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: allow, namespace: shop}
spec:
  podSelector: {}
  policyTypes: [Ingress, Egress]
  ingress: [{}]
  egress: [{to: [{ipBlock: {cidr: 10.0.0.0/8}}]}]
"""
GROUP_ADMIN = """\
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: grant}
subjects: [{kind: Group, name: "system:serviceaccounts:shop"}]
roleRef: {kind: ClusterRole, name: cluster-admin}
"""
ISOLATE = """\
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: closed, namespace: shop}
spec: {podSelector: {}, policyTypes: [Ingress, Egress]}
"""
ASSUMED = ["edge_type=assumes_identity", "identity_assumption"]
PRIVILEGED = [*ASSUMED, "privileged_identity", "identity_privilege=rbac_builtin_admin"]


def write(root, files):
    for relative, source in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(textwrap.dedent(source).encode("utf-8"))
    return root


def scan(root, files, environments=(DEV, PROD), **options):
    return parse_k8s_environments(str(write(root, files)), environments, **options)


def overlays(dev="dev", prod="prod"):
    return {
        f"{DEV}/web.yaml": WEB.format(account=dev),
        f"{PROD}/web.yaml": WEB.format(account=prod),
    }


def ids(graph):
    return sorted(node.id for node in graph.nodes)


def edges(graph):
    return sorted((edge.from_node, edge.to_node) for edge in graph.edges)


def collisions(graph):
    return sorted(
        (gap.file, gap.resource)
        for gap in graph.coverage.gaps
        if gap.code == "k8s.node_id_collision"
    )


def findings(graph, base=EMPTY):
    risk = assess_diff_risk(compute_diff(base, graph), graph)
    return {item["id"]: item for item in risk["findings"]}


# The case of the issue.


def test_overlays_merge_and_are_a_gap_without_the_option(tmp_path):
    graph = scan(tmp_path, overlays(), environments=())
    assert ids(graph) == [
        "identity:sa:shop:dev",
        "identity:sa:shop:prod",
        "workload:shop:web",
    ]
    assert collisions(graph) == [
        (f"{DEV}/web.yaml", "Deployment shop/web"),
        (f"{PROD}/web.yaml", "Deployment shop/web"),
    ]
    # Without the option nothing differs from the scan as it was.
    plain = parse_k8s_manifests(str(tmp_path))
    assert (graph.nodes, graph.edges, graph.coverage) == (
        plain.nodes,
        plain.edges,
        plain.coverage,
    )


def test_each_environment_keeps_its_own_resources(tmp_path):
    graph = scan(tmp_path, overlays())
    assert ids(graph) == [
        "identity:sa:overlays/dev/shop:dev",
        "identity:sa:overlays/prod/shop:prod",
        "workload:overlays/dev/shop:web",
        "workload:overlays/prod/shop:web",
    ]
    assert edges(graph) == [
        ("workload:overlays/dev/shop:web", "identity:sa:overlays/dev/shop:dev"),
        ("workload:overlays/prod/shop:web", "identity:sa:overlays/prod/shop:prod"),
    ]
    assert graph.coverage.gaps == ()
    assert graph.coverage.status == "complete"
    assert graph.coverage.inputs == (f"{DEV}/web.yaml", f"{PROD}/web.yaml")
    # The directory qualifies the ID only. The name stays that of the resource,
    # and the evidence is the path below the scan root.
    assert {node.name for node in graph.nodes} == {"web", "dev", "prod"}
    by_id = {node.id: node for node in graph.nodes}
    assert [
        item.file for item in by_id["workload:overlays/prod/shop:web"].evidence
    ] == [f"{PROD}/web.yaml"]


def test_change_to_one_environment_is_reported_for_it_alone(tmp_path):
    base = scan(tmp_path / "base", overlays())
    head = scan(tmp_path / "head", overlays(prod="admin"))
    diff = compute_diff(base, head)
    assert [node.id for node in diff.added_nodes] == [
        "identity:sa:overlays/prod/shop:admin"
    ]
    assert [node.id for node in diff.removed_nodes] == [
        "identity:sa:overlays/prod/shop:prod"
    ]
    assert [(edge.from_node, edge.to_node) for edge in diff.added_edges] == [
        ("workload:overlays/prod/shop:web", "identity:sa:overlays/prod/shop:admin")
    ]
    assert [(edge.from_node, edge.to_node) for edge in diff.removed_edges] == [
        ("workload:overlays/prod/shop:web", "identity:sa:overlays/prod/shop:prod")
    ]
    risk = assess_diff_risk(diff, head)
    assert all("overlays/prod/" in item["id"] for item in risk["findings"])
    assert risk["findings"]


# How an ID is written.


def test_every_kind_of_node_carries_its_environment(tmp_path):
    graph = scan(tmp_path, {f"{PROD}/all.yaml": EVERYTHING})
    assert ids(graph) == [
        "boundary:rbac_cluster_role:overlays/prod/viewer",
        "boundary:rbac_role:overlays/prod/shop:reader",
        # A block of addresses and the reserved endpoints stand for the same
        # thing in every environment.
        "endpoint:cidr:10.0.0.0/8",
        "endpoint:network:any",
        "endpoint:overlays/prod/www.example.com",
        "endpoint:public",
        "identity:group:overlays/prod/org/team",
        "identity:group:overlays/prod/system:serviceaccounts:shop",
        "identity:sa:overlays/prod/shop:app",
        "identity:user:overlays/prod/alice",
        "workload:overlays/prod/shop:web",
    ]
    assert edges(graph) == [
        (
            "endpoint:network:any",
            "workload:overlays/prod/shop:web",
        ),
        (
            "endpoint:overlays/prod/www.example.com",
            "workload:overlays/prod/shop:web",
        ),
        ("endpoint:public", "workload:overlays/prod/shop:web"),
        (
            "identity:group:overlays/prod/org/team",
            "boundary:rbac_role:overlays/prod/shop:reader",
        ),
        (
            "identity:group:overlays/prod/system:serviceaccounts:shop",
            "boundary:rbac_cluster_role:overlays/prod/viewer",
        ),
        (
            "identity:sa:overlays/prod/shop:app",
            "boundary:rbac_role:overlays/prod/shop:reader",
        ),
        (
            "identity:user:overlays/prod/alice",
            "boundary:rbac_role:overlays/prod/shop:reader",
        ),
        ("workload:overlays/prod/shop:web", "endpoint:cidr:10.0.0.0/8"),
        ("workload:overlays/prod/shop:web", "identity:sa:overlays/prod/shop:app"),
    ]


def test_scoped_scan_is_the_plain_scan_with_other_ids(tmp_path):
    """Nothing but the IDs differs from a scan of the directory on its own."""
    write(tmp_path, {f"{PROD}/all.yaml": EVERYTHING})
    scoped = parse_k8s_environments(str(tmp_path), (PROD,))
    plain = parse_k8s_manifests(str(tmp_path / PROD))
    assert len(scoped.nodes) == len(plain.nodes)
    assert len(scoped.edges) == len(plain.edges)
    renamed = {scoped_id(node.id, PROD): node for node in plain.nodes}
    for node in scoped.nodes:
        before = renamed[node.id]
        assert (node.type, node.name, node.metadata) == (
            before.type,
            before.name,
            before.metadata,
        )
    assert [gap.code for gap in scoped.coverage.gaps] == [
        gap.code for gap in plain.coverage.gaps
    ]
    assert [gap.file for gap in scoped.coverage.gaps] == [f"{PROD}/all.yaml"]


@pytest.mark.parametrize(
    "node_id,scoped",
    [
        ("workload:shop:web", "workload:overlays/prod/shop:web"),
        ("identity:sa:shop:app", "identity:sa:overlays/prod/shop:app"),
        ("identity:user:alice", "identity:user:overlays/prod/alice"),
        (
            "identity:user:arn:aws:iam::1:role/ops",
            "identity:user:overlays/prod/arn:aws:iam::1:role/ops",
        ),
        ("identity:group:org/team", "identity:group:overlays/prod/org/team"),
        (
            "identity:group:system:authenticated",
            "identity:group:overlays/prod/system:authenticated",
        ),
        (
            "boundary:rbac_role:shop:reader",
            "boundary:rbac_role:overlays/prod/shop:reader",
        ),
        (
            "boundary:rbac_cluster_role:system:node",
            "boundary:rbac_cluster_role:overlays/prod/system:node",
        ),
        ("endpoint:www.example.com", "endpoint:overlays/prod/www.example.com"),
        ("endpoint:*", "endpoint:overlays/prod/*"),
        ("endpoint:public", "endpoint:public"),
        ("endpoint:private", "endpoint:private"),
        ("endpoint:network:any", "endpoint:network:any"),
        ("endpoint:cidr:10.0.0.0/8", "endpoint:cidr:10.0.0.0/8"),
        ("endpoint:cidr:::/0", "endpoint:cidr:::/0"),
        # A cloud identity that an annotation of a ServiceAccount names.
        ("identity:iam_role:app", "identity:iam_role:app"),
        (
            "identity:gcp_service_account:app@shop.iam.gserviceaccount.com",
            "identity:gcp_service_account:app@shop.iam.gserviceaccount.com",
        ),
        (
            "identity:azure_identity:0f8fad5b-d9cb-469f-a165-70867728950e",
            "identity:azure_identity:0f8fad5b-d9cb-469f-a165-70867728950e",
        ),
    ],
)
def test_form_of_a_scoped_id(node_id, scoped):
    assert scoped_id(node_id, PROD) == scoped


@pytest.mark.parametrize(
    "node_id",
    [
        "datastore:aws_db_instance:ledger",
        "boundary:web",
        "identity:iam_profile:app",
        "",
    ],
)
def test_id_of_no_kubernetes_form_is_not_scoped(node_id):
    # A form the scan does not know would otherwise stay shared unnoticed.
    with pytest.raises(ValueError, match="not a Kubernetes node ID"):
        scoped_id(node_id, PROD)


# An environment is a cluster of its own.


def test_binding_of_one_environment_grants_nothing_in_another(tmp_path):
    graph = scan(
        tmp_path,
        {
            f"{DEV}/all.yaml": EVERYTHING,
            f"{PROD}/web.yaml": WEB.format(account="app"),
        },
    )
    granted = [target for source, target in edges(graph) if "overlays/prod/" in source]
    assert granted == ["identity:sa:overlays/prod/shop:app"]
    by_id = {node.id: node for node in graph.nodes}
    # The NetworkPolicy of dev selects the pods of dev.
    assert by_id["workload:overlays/dev/shop:web"].metadata["network_isolation"] == {
        "ingress": "isolated",
        "egress": "isolated",
    }
    assert by_id["workload:overlays/prod/shop:web"].metadata["network_isolation"] == {
        "ingress": "unrestricted",
        "egress": "unrestricted",
    }
    # Its Service and its Ingress reach the workload of dev.
    assert [
        source for source, target in edges(graph) if target.endswith("prod/shop:web")
    ] == []


@pytest.mark.parametrize(
    "group",
    ["system:serviceaccounts:shop", "system:serviceaccounts", "system:authenticated"],
)
def test_service_account_holds_the_grants_of_its_groups_in_its_environment(
    tmp_path, group
):
    grant = GROUP_ADMIN.replace("system:serviceaccounts:shop", group)
    found = findings(
        scan(
            tmp_path,
            {
                f"{DEV}/web.yaml": WEB.format(account="app"),
                f"{PROD}/web.yaml": WEB.format(account="app") + grant,
            },
        )
    )
    prod = "workload:overlays/prod/shop:web->identity:sa:overlays/prod/shop:app:assumes_identity"
    dev = "workload:overlays/dev/shop:web->identity:sa:overlays/dev/shop:app:assumes_identity"
    assert found[prod]["signals"] == PRIVILEGED
    assert found[dev]["signals"] == ASSUMED


def test_group_grant_outside_the_environments_stays_outside(tmp_path):
    found = findings(
        scan(
            tmp_path,
            {
                "cluster/web.yaml": WEB.format(account="app") + GROUP_ADMIN,
                f"{PROD}/web.yaml": WEB.format(account="app"),
            },
        )
    )
    assert (
        found["workload:shop:web->identity:sa:shop:app:assumes_identity"]["signals"]
        == PRIVILEGED
    )
    scoped = "workload:overlays/prod/shop:web->identity:sa:overlays/prod/shop:app:assumes_identity"
    assert found[scoped]["signals"] == ASSUMED


AGGREGATED = """\
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: ops}
aggregationRule:
  clusterRoleSelectors: [{matchLabels: {rbac.example.com/aggregate-to-ops: "true"}}]
rules: []
"""
SECRETS = """\
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: secrets, labels: {rbac.example.com/aggregate-to-ops: "true"}}
rules: [{apiGroups: [""], resources: [secrets], verbs: [get]}]
"""


def test_aggregation_does_not_reach_into_another_environment(tmp_path):
    # Both environments aggregate on the label, so both record it. Only prod
    # holds a role that carries it.
    apart = findings(
        scan(
            tmp_path / "apart",
            {
                f"{DEV}/ops.yaml": AGGREGATED,
                f"{PROD}/ops.yaml": AGGREGATED,
                f"{PROD}/secrets.yaml": SECRETS,
            },
        )
    )
    assert "privilege=rbac_secrets" not in (
        apart["boundary:rbac_cluster_role:overlays/dev/ops"]["signals"]
    )
    assert "privilege=rbac_secrets" in (
        apart["boundary:rbac_cluster_role:overlays/prod/ops"]["signals"]
    )
    together = findings(
        scan(
            tmp_path / "together",
            {f"{DEV}/ops.yaml": AGGREGATED, f"{DEV}/secrets.yaml": SECRETS},
        )
    )
    assert "privilege=rbac_secrets" in (
        together["boundary:rbac_cluster_role:overlays/dev/ops"]["signals"]
    )


SUBJECT_BINDING = """\
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {{name: grant}}
subjects: [{{kind: {kind}, name: "{name}"}}]
roleRef: {{kind: ClusterRole, name: {role}}}
"""


@pytest.mark.parametrize(
    "kind,name,broad",
    [
        ("Group", "system:authenticated", True),
        ("Group", "system:serviceaccounts", True),
        ("Group", "system:unauthenticated", True),
        ("User", "system:anonymous", True),
        ("Group", "system:masters", False),
        ("User", "alice", False),
    ],
)
def test_subject_that_is_everyone_is_broad_in_an_environment(
    tmp_path, kind, name, broad
):
    binding = SUBJECT_BINDING.format(kind=kind, name=name, role="viewer")
    found = findings(scan(tmp_path, {f"{PROD}/grant.yaml": binding}))
    subject = f"identity:{kind.lower()}:overlays/prod/{name}"
    edge = (
        f"{subject}->boundary:rbac_cluster_role:overlays/prod/viewer:crosses_boundary"
    )
    assert ("broad_subject" in found[edge]["signals"]) is broad
    plain = findings(scan(tmp_path, {f"{PROD}/grant.yaml": binding}, environments=()))
    unscoped = f"identity:{kind.lower()}:{name}->boundary:rbac_cluster_role:viewer:crosses_boundary"
    assert found[edge]["score"] == plain[unscoped]["score"]


@pytest.mark.parametrize(
    "role,admin", [("cluster-admin", True), ("admin", True), ("viewer", False)]
)
def test_built_in_admin_role_is_known_in_an_environment(tmp_path, role, admin):
    binding = SUBJECT_BINDING.format(kind="User", name="alice", role=role)
    found = findings(scan(tmp_path, {f"{PROD}/grant.yaml": binding}))
    edge = (
        "identity:user:overlays/prod/alice->"
        f"boundary:rbac_cluster_role:overlays/prod/{role}:crosses_boundary"
    )
    assert ("privilege=rbac_builtin_admin" in found[edge]["signals"]) is admin


def test_name_with_a_slash_is_read_as_one_in_an_environment(tmp_path):
    """Outside an environment too, as an ID does not say which it is."""
    binding = SUBJECT_BINDING.format(
        kind="Group", name="team/system:authenticated", role="viewer"
    )
    found = findings(scan(tmp_path / "broad", {"grant.yaml": binding}, ()))
    edge = (
        "identity:group:team/system:authenticated->"
        "boundary:rbac_cluster_role:viewer:crosses_boundary"
    )
    assert "broad_subject" in found[edge]["signals"]

    web = WEB.format(account="app").replace("namespace: shop", 'namespace: "team/shop"')
    edge = "workload:team/shop:web->identity:sa:team/shop:app:assumes_identity"
    for group, signals in [
        ("team/system:serviceaccounts:shop", PRIVILEGED),
        ("system:serviceaccounts:team/shop", ASSUMED),
    ]:
        grant = SUBJECT_BINDING.format(kind="Group", name=group, role="cluster-admin")
        manifests = {"web.yaml": web + "---\n" + grant}
        found = findings(scan(tmp_path / group.replace(":", "-"), manifests, ()))
        assert found[edge]["signals"] == signals


def test_resources_outside_the_environments_are_scanned_as_before(tmp_path):
    files = {**overlays(), "cluster/tools.yaml": WEB.format(account="tools")}
    graph = scan(tmp_path, files)
    assert [item for item in ids(graph) if "overlays/" not in item] == [
        "identity:sa:shop:tools",
        "workload:shop:web",
    ]
    assert graph.coverage.gaps == ()
    assert graph.coverage.inputs == (
        "cluster/tools.yaml",
        f"{DEV}/web.yaml",
        f"{PROD}/web.yaml",
    )
    alone = parse_k8s_manifests(str(tmp_path / "cluster"))
    assert ids(alone) == ["identity:sa:shop:tools", "workload:shop:web"]


def test_environment_without_a_directory_is_empty(tmp_path):
    # A change can add an environment, so the base of a comparison may not
    # hold the directory yet.
    graph = scan(tmp_path, {f"{DEV}/web.yaml": WEB.format(account="dev")})
    assert ids(graph) == [
        "identity:sa:overlays/dev/shop:dev",
        "workload:overlays/dev/shop:web",
    ]
    assert graph.coverage.gaps == ()


# A merge is still never silent.


def test_resource_declared_twice_in_one_environment_is_a_gap(tmp_path):
    files = {**overlays(), f"{PROD}/again.yaml": WEB.format(account="prod")}
    graph = scan(tmp_path, files)
    assert collisions(graph) == [
        (f"{PROD}/again.yaml", "Deployment overlays/prod/shop/web"),
        (f"{PROD}/web.yaml", "Deployment overlays/prod/shop/web"),
    ]
    assert graph.coverage.status == "incomplete"


ROLE = """\
apiVersion: rbac.authorization.k8s.io/v1
kind: {kind}
metadata: {{name: admin{namespace}}}
rules: [{{apiGroups: [""], resources: [{resource}], verbs: [get]}}]
"""


BACKUP = """\
apiVersion: batch/v1
kind: {kind}
metadata: {{name: backup, namespace: shop}}
spec:
  {template}
"""


def test_workloads_of_two_kinds_with_one_name_are_a_gap_in_their_environment(tmp_path):
    pod = "template: {spec: {restartPolicy: Never, containers: [{name: b, image: b}]}}"
    job = BACKUP.format(kind="Job", template=pod)
    cron = BACKUP.format(
        kind="CronJob",
        template='schedule: "0 0 * * *"\n  jobTemplate: {spec: {%s}}' % pod,
    )
    graph = scan(tmp_path, {f"{PROD}/job.yaml": job, f"{PROD}/cron.yaml": cron})
    assert collisions(graph) == [
        (f"{PROD}/cron.yaml", "CronJob overlays/prod/shop/backup"),
        (f"{PROD}/job.yaml", "Job overlays/prod/shop/backup"),
    ]
    assert ids(graph).count("workload:overlays/prod/shop:backup") == 1


def test_role_declared_twice_in_an_environment_is_known_as_merged(tmp_path):
    def roles(resource):
        return (
            ROLE.format(kind="Role", namespace=", namespace: shop", resource=resource)
            + "---\n"
            + ROLE.format(kind="ClusterRole", namespace="", resource=resource)
        )

    graph = scan(
        tmp_path,
        {f"{PROD}/one.yaml": roles("secrets"), f"{PROD}/two.yaml": roles("pods")},
    )
    assert collisions(graph) == [
        (f"{PROD}/one.yaml", "ClusterRole overlays/prod/admin"),
        (f"{PROD}/one.yaml", "Role overlays/prod/shop/admin"),
        (f"{PROD}/two.yaml", "ClusterRole overlays/prod/admin"),
        (f"{PROD}/two.yaml", "Role overlays/prod/shop/admin"),
    ]
    merged = merged_roles(compute_diff(EMPTY, graph))
    assert {
        "boundary:rbac_role:overlays/prod/shop:admin",
        "boundary:rbac_cluster_role:overlays/prod/admin",
    } <= merged
    assert merged & set(ids(graph)) == {
        "boundary:rbac_role:overlays/prod/shop:admin",
        "boundary:rbac_cluster_role:overlays/prod/admin",
    }


def test_unscoped_merged_role_is_still_known(tmp_path):
    graph = scan(
        tmp_path,
        {
            "a.yaml": ROLE.format(
                kind="Role", namespace=", namespace: shop", resource="secrets"
            ),
            "b.yaml": ROLE.format(
                kind="Role", namespace=", namespace: shop", resource="pods"
            ),
        },
    )
    assert "boundary:rbac_role:shop:admin" in merged_roles(compute_diff(EMPTY, graph))


def test_resource_outside_that_imitates_a_scoped_id_is_a_gap(tmp_path):
    imitation = WEB.format(account="prod").replace(
        "namespace: shop", 'namespace: "overlays/prod/shop"'
    )
    graph = scan(tmp_path, {**overlays(), "cluster/web.yaml": imitation})
    assert ids(graph).count("workload:overlays/prod/shop:web") == 1
    gaps = [
        (gap.code, gap.resource)
        for gap in graph.coverage.gaps
        if gap.code == "k8s.node_id_collision"
    ]
    assert ("k8s.node_id_collision", "workload:overlays/prod/shop:web") in gaps
    assert ("k8s.node_id_collision", "identity:sa:overlays/prod/shop:prod") in gaps
    assert graph.coverage.status == "incomplete"


def test_shared_endpoints_are_not_collisions(tmp_path):
    graph = scan(
        tmp_path, {f"{DEV}/all.yaml": EVERYTHING, f"{PROD}/all.yaml": EVERYTHING}
    )
    assert collisions(graph) == []
    assert ids(graph).count("endpoint:public") == 1
    assert ids(graph).count("endpoint:cidr:10.0.0.0/8") == 1
    assert sorted(
        target for source, target in edges(graph) if source == "endpoint:public"
    ) == [
        "workload:overlays/dev/shop:web",
        "workload:overlays/prod/shop:web",
    ]


# Naming the environments.


@pytest.mark.parametrize(
    "given,roots",
    [
        ([], ()),
        ([PROD], (PROD,)),
        ([PROD, DEV], (DEV, PROD)),
        ([PROD + "/"], (PROD,)),
        ([PROD, PROD + "/"], (PROD,)),
        (["prod", "dev", "prod"], ("dev", "prod")),
        (["a/b", "a/c", "ab"], ("a/b", "a/c", "ab")),
        (["ab", "a"], ("a", "ab")),
    ],
)
def test_environments_are_named_once_and_in_order(given, roots):
    assert named_environments(given) == roots


@pytest.mark.parametrize(
    "value",
    [
        "",
        "/",
        ".",
        "./prod",
        "..",
        "../prod",
        "overlays/../prod",
        "overlays//prod",
        "/overlays/prod",
        "overlays\\prod",
        "C:/overlays/prod",
        "overlays/pr:od",
        "overlays/*",
        "overlays/pro?",
        " prod",
        "prod ",
        "pr\nod",
        "prod//",
    ],
)
def test_environment_that_is_no_directory_below_the_root_is_refused(value):
    with pytest.raises(ValueError, match="--kubernetes-environment"):
        named_environments([value])


@pytest.mark.parametrize(
    "roots", [["overlays", PROD], [PROD, "overlays"], ["a/b/c", "a"], ["a", "a/b"]]
)
def test_environment_inside_another_is_refused(roots):
    with pytest.raises(ValueError, match="is inside"):
        named_environments(roots)


def test_exclusions_apply_inside_an_environment(tmp_path):
    files = {**overlays(), f"{PROD}/skip/web.yaml": WEB.format(account="skipped")}
    assert len(collisions(scan(tmp_path, files))) == 2

    graph = parse_k8s_environments(
        str(tmp_path), (DEV, PROD), exclusions=PathExclusions([f"{PROD}/skip"])
    )
    assert collisions(graph) == []
    assert "identity:sa:overlays/prod/shop:skipped" not in ids(graph)


INTERNAL_SERVICE = """\
apiVersion: v1
kind: Service
metadata:
  name: web
  namespace: shop
  annotations: {service.beta.kubernetes.io/azure-load-balancer-internal: "true"}
spec: {type: LoadBalancer, selector: {app: web}, ports: [{port: 80}]}
"""


def test_scan_options_apply_to_every_environment(tmp_path):
    files = {f"{DEV}/web.yaml": INTERNAL_SERVICE, f"{PROD}/web.yaml": INTERNAL_SERVICE}
    # The annotation of another provider says nothing on an AWS cluster.
    unsettled = scan(tmp_path, files, rendered_by="helm")
    assert unsettled.coverage.origins == ("kubernetes-rendered:helm",)
    assert [source for source, _ in edges(unsettled)] == ["endpoint:private"] * 2

    settled = scan(tmp_path, files, provider="aws")
    assert edges(settled) == [
        ("endpoint:public", "workload:overlays/dev/shop:web"),
        ("endpoint:public", "workload:overlays/prod/shop:web"),
    ]
    assert settled.coverage.origins == ("kubernetes-source",)
    with pytest.raises(ValueError, match="Unknown Kubernetes provider"):
        scan(tmp_path, files, provider="other")


def test_directory_is_matched_by_whole_path_parts(tmp_path):
    graph = scan(
        tmp_path,
        {
            f"{PROD}/web.yaml": WEB.format(account="prod"),
            f"{PROD}-eu/web.yaml": WEB.format(account="eu"),
            f"{PROD}.yaml": WEB.format(account="file").replace("shop", "tools"),
        },
        environments=(PROD,),
    )
    assert ids(graph) == [
        "identity:sa:overlays/prod/shop:prod",
        "identity:sa:shop:eu",
        "identity:sa:tools:file",
        "workload:overlays/prod/shop:web",
        "workload:shop:web",
        "workload:tools:web",
    ]
    assert graph.coverage.gaps == ()


def test_one_rendered_file_is_scanned_as_before_without_environments(tmp_path):
    write(tmp_path, {"all.yaml": WEB.format(account="app")})
    graph = parse_k8s_environments(str(tmp_path / "all.yaml"), (), rendered_by="helm")
    assert ids(graph) == ["identity:sa:shop:app", "workload:shop:web"]
    assert graph.coverage.inputs == ("all.yaml",)


# The commands.


def run(*arguments):
    return CliRunner().invoke(app, [str(item) for item in arguments])


def nodes_of(directory):
    graph = json.loads((directory / "boundaries.json").read_text(encoding="utf-8"))
    return sorted(node["id"] for node in graph["nodes"])


def test_scan_command_covers_both_environments_completely(tmp_path):
    source = write(tmp_path / "repo", overlays())
    plain = run(
        "scan", "--path", source, "--out", tmp_path / "plain", "--require-complete"
    )
    assert plain.exit_code == 1
    assert "incomplete (2 inputs, 2 gaps)" in plain.output

    result = run(
        "scan",
        "--path",
        source,
        "--out",
        tmp_path / "out",
        "--require-complete",
        "--kubernetes-environment",
        DEV,
        "--kubernetes-environment",
        PROD,
    )
    assert result.exit_code == 0, result.output
    assert "Scan coverage: complete (2 inputs, 0 gaps)" in result.output
    assert nodes_of(tmp_path / "out") == [
        "identity:sa:overlays/dev/shop:dev",
        "identity:sa:overlays/prod/shop:prod",
        "workload:overlays/dev/shop:web",
        "workload:overlays/prod/shop:web",
    ]


def test_scan_command_accepts_rendered_environments(tmp_path):
    source = write(tmp_path / "rendered", overlays())
    result = run(
        "scan",
        "--rendered-kubernetes",
        source,
        "--rendered-by",
        "kustomize",
        "--out",
        tmp_path / "out",
        "--require-complete",
        "--kubernetes-environment",
        DEV,
        "--kubernetes-environment",
        PROD,
    )
    assert result.exit_code == 0, result.output
    assert "workload:overlays/prod/shop:web" in nodes_of(tmp_path / "out")


@pytest.mark.parametrize(
    "arguments,error",
    [
        (["--kubernetes-environment", "../prod"], "--kubernetes-environment '../prod'"),
        (
            ["--kubernetes-environment", "a", "--kubernetes-environment", "a/b"],
            "is inside",
        ),
    ],
)
def test_scan_command_refuses_a_bad_environment(tmp_path, arguments, error):
    source = write(tmp_path / "repo", overlays())
    result = run("scan", "--path", source, "--out", tmp_path / "out", *arguments)
    assert result.exit_code == 1
    assert error in result.output
    assert not (tmp_path / "out").exists()


def test_environments_need_a_directory_of_manifests(tmp_path):
    source = write(tmp_path / "rendered", overlays())
    one_file = run(
        "scan",
        "--rendered-kubernetes",
        source / DEV / "web.yaml",
        "--rendered-by",
        "kustomize",
        "--out",
        tmp_path / "out",
        "--kubernetes-environment",
        DEV,
    )
    assert one_file.exit_code == 1
    assert "--kubernetes-environment applies to a directory" in one_file.output
    plan = tmp_path / "plan.json"
    plan.write_text('{"format_version": "1.2", "planned_values": {}}', encoding="utf-8")
    only_plan = run(
        "scan",
        "--terraform-plan",
        plan,
        "--out",
        tmp_path / "out",
        "--kubernetes-environment",
        DEV,
    )
    assert only_plan.exit_code == 1
    assert "--kubernetes-environment applies to a directory" in only_plan.output


def git(repo, *arguments):
    subprocess.run(
        ["git", "-C", str(repo), *arguments],
        check=True,
        capture_output=True,
        env={
            "GIT_AUTHOR_NAME": "t",
            "GIT_AUTHOR_EMAIL": "t@example.invalid",
            "GIT_COMMITTER_NAME": "t",
            "GIT_COMMITTER_EMAIL": "t@example.invalid",
            "GIT_CONFIG_GLOBAL": "",
            "GIT_CONFIG_NOSYSTEM": "1",
            "PATH": __import__("os").environ["PATH"],
            "SYSTEMROOT": __import__("os").environ.get("SYSTEMROOT", ""),
        },
    )


@pytest.fixture
def repository(tmp_path):
    """A repository whose second commit changes prod and adds an environment."""
    if not shutil.which("git"):
        pytest.skip("git executable not found")
    repo = write(tmp_path / "repo", overlays())
    git(repo, "init", "-q", "-b", "main")
    git(repo, "add", ".")
    git(repo, "commit", "-q", "-m", "base")
    write(
        repo,
        {
            f"{PROD}/web.yaml": WEB.format(account="admin"),
            "overlays/stage/web.yaml": WEB.format(account="stage"),
        },
    )
    git(repo, "add", ".")
    git(repo, "commit", "-q", "-m", "head")
    return repo


def test_pr_diff_compares_each_environment_with_itself(repository, tmp_path):
    out = tmp_path / "out"
    result = run(
        "pr-diff",
        "--repo",
        repository,
        "--base-ref",
        "HEAD~1",
        "--head-ref",
        "HEAD",
        "--out",
        out,
        "--kubernetes-environment",
        DEV,
        "--kubernetes-environment",
        PROD,
        "--kubernetes-environment",
        "overlays/stage",
    )
    assert result.exit_code == 0, result.output
    diff = json.loads((out / "diff.json").read_text(encoding="utf-8"))
    assert sorted(node["id"] for node in diff["added_nodes"]) == [
        "identity:sa:overlays/prod/shop:admin",
        "identity:sa:overlays/stage/shop:stage",
        "workload:overlays/stage/shop:web",
    ]
    assert [node["id"] for node in diff["removed_nodes"]] == [
        "identity:sa:overlays/prod/shop:prod"
    ]
    # The base does not hold the new environment yet, and is complete.
    assert diff["coverage"]["base"]["status"] == "complete"
    assert diff["coverage"]["head"]["status"] == "complete"


def test_pr_diff_refuses_a_bad_environment(repository, tmp_path):
    result = run(
        "pr-diff",
        "--repo",
        repository,
        "--base-ref",
        "HEAD~1",
        "--head-ref",
        "HEAD",
        "--out",
        tmp_path / "out",
        "--kubernetes-environment",
        "overlays/*",
    )
    assert result.exit_code == 1
    assert "--kubernetes-environment 'overlays/*'" in result.output
    assert not (tmp_path / "out").exists()


def test_scan_of_a_revision_takes_the_environments(repository, tmp_path):
    result = run(
        "scan",
        "--path",
        repository,
        "--ref",
        "HEAD~1",
        "--out",
        tmp_path / "out",
        "--require-complete",
        "--kubernetes-environment",
        DEV,
        "--kubernetes-environment",
        PROD,
    )
    assert result.exit_code == 0, result.output
    assert "workload:overlays/prod/shop:web" in nodes_of(tmp_path / "out")


# Rules and scores that read an ID.


def test_namespace_of_a_scoped_workload_is_its_namespace():
    isolation = {"network_isolation": {"ingress": "unrestricted", "egress": "isolated"}}
    scoped = Node(
        "workload:overlays/prod/shop:web", NodeType.WORKLOAD, "web", isolation
    )
    plain = Node("workload:shop:web", NodeType.WORKLOAD, "web", isolation)
    assert isolation_namespace(scoped) == "shop"
    assert isolation_namespace(plain) == "shop"


@pytest.mark.parametrize(
    "namespaces,blocked", [("[shop]", 2), ("[other]", 0), (None, 2)]
)
def test_isolation_rule_names_namespaces_of_every_environment(
    tmp_path, namespaces, blocked
):
    head = scan(tmp_path / "head", overlays())
    policy = tmp_path / "policy.yaml"
    setting = f"    namespaces: {namespaces}\n" if namespaces else ""
    policy.write_text(
        "rules:\n  - type: require_network_isolation\n" + setting, encoding="utf-8"
    )
    violations = check_policy(compute_diff(EMPTY, head), str(policy))
    assert len(violations) == blocked
    if blocked:
        assert any(
            "workload:overlays/prod/shop:web" in item["message"] for item in violations
        )


def test_isolation_lost_in_one_environment_is_not_hidden_by_another(tmp_path):
    """A workload that replaces an isolated one is compared within its environment."""
    base = scan(
        tmp_path / "base",
        {
            f"{DEV}/web.yaml": WEB.format(account="dev") + ISOLATE,
            f"{PROD}/web.yaml": WEB.format(account="prod") + ISOLATE,
        },
    )
    renamed = WEB.format(account="prod").replace("name: web,", "name: shopfront,")
    head = scan(
        tmp_path / "head",
        {
            f"{DEV}/web.yaml": WEB.format(account="dev") + ISOLATE,
            f"{PROD}/web.yaml": renamed,
        },
    )
    found = findings(head, base)
    signals = found["workload:overlays/prod/shop:shopfront"]["signals"]
    assert any(signal.startswith("network_isolation") for signal in signals), signals

    # The same rename in prod while the isolated workload of dev goes away:
    # the open workload of prod replaces nothing that was isolated in prod.
    base = scan(
        tmp_path / "base2",
        {
            f"{DEV}/web.yaml": WEB.format(account="dev") + ISOLATE,
            f"{PROD}/web.yaml": WEB.format(account="prod"),
        },
    )
    head = scan(
        tmp_path / "head2",
        {f"{PROD}/web.yaml": renamed},
    )
    found = findings(head, base)
    signals = found["workload:overlays/prod/shop:shopfront"]["signals"]
    assert not any(
        signal.startswith("network_isolation") for signal in signals
    ), signals


# Every labeled change of the corpus, as a change to one environment.

CORPUS = Path(__file__).parent / "drift_cases"
CASES = sorted(item.name for item in CORPUS.iterdir() if (item / "head").is_dir())
ONE = "clusters/one"


def judged(base, head):
    """The risk report and the policy violations of a change, findings by ID."""
    diff = compute_diff(base, head)
    risk = assess_diff_risk(diff, head)
    violations = check_policy(diff, str(CORPUS / "policy.yaml"), risk)
    return json.loads(json.dumps({"risk": risk, "violations": violations}))


def unscoped(value):
    """A report as it reads once the environment is taken out of it."""
    plain = json.loads(json.dumps(value).replace(f"{ONE}/", ""))
    for part in (plain["risk"]["findings"], plain["violations"]):
        part.sort(key=lambda item: json.dumps(item, sort_keys=True))
    return plain


@pytest.mark.parametrize("case", CASES)
def test_environment_is_judged_as_the_same_cluster_scanned_alone(tmp_path, case):
    """No score, signal or rule reads an ID in a way that the environment breaks."""
    graphs = {}
    for side in ("base", "head"):
        source = CORPUS / case / side
        shutil.copytree(source, tmp_path / side / ONE)
        graphs[side] = (
            parse_k8s_manifests(str(source)),
            parse_k8s_environments(str(tmp_path / side), (ONE,)),
        )
    plain = judged(graphs["base"][0], graphs["head"][0])
    scoped = judged(graphs["base"][1], graphs["head"][1])
    assert unscoped(scoped) == unscoped(plain)
    if graphs["head"][0].nodes:
        kubernetes = [
            node.id
            for node in graphs["head"][1].nodes
            if node.id != scoped_id(node.id, "x")
        ]
        assert all(f":{ONE}/" in node_id for node_id in kubernetes)


# The documentation.


def test_reference_documents_the_scoped_forms():
    text = (ROOT / "docs" / "formats.md").read_text(encoding="utf-8")
    section = text.split("## Node IDs", 1)[1].split("\n## ", 1)[0]
    assert "--kubernetes-environment" in section
    assert "`workload:overlays/prod/shop:web`" in section
    assert "`boundary:rbac_cluster_role:overlays/prod/admin`" in section


def test_readme_documents_the_option_and_the_ids():
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    section = text.split("### Node identity", 1)[1].split("\n### ", 1)[0]
    assert "--kubernetes-environment" in section
    assert "`workload:overlays/prod/shop:web`" in section
    # The limitation that the option lifts is no longer listed as open.
    assert "issues/23" not in text
    commands = re.findall(r"--kubernetes-environment [\w/.-]+", text)
    assert commands, "the README shows the option in a command"
