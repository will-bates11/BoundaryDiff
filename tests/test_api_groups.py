"""A kind is the built-in one only in the API group that serves it.

Operators and platforms define resources named Role, NetworkPolicy, Ingress,
or Service in their own API groups, with their own fields and meaning. Such a
resource is not read as the built-in kind, and the scan says that it holds
one.
"""

import pytest
import yaml

from boundarydiff.model.boundary import NodeType
from boundarydiff.parsers.k8s import parse_k8s_manifests

CORE = ["v1"]
APPS = ["apps/v1", "apps/v1beta2", "apps/v1beta1"]
LEGACY = ["extensions/v1beta1"]
BATCH = ["batch/v1", "batch/v1beta1"]
NETWORKING = ["networking.k8s.io/v1", "networking.k8s.io/v1beta1"]
RBAC = ["rbac.authorization.k8s.io/v1", "rbac.authorization.k8s.io/v1beta1"]
# Every API version that has served each kind the scan reads.
VERSIONS = {
    "Service": CORE,
    "Pod": CORE,
    "ServiceAccount": CORE,
    "Namespace": CORE,
    "ReplicationController": CORE,
    "Deployment": APPS + LEGACY,
    "DaemonSet": APPS + LEGACY,
    "ReplicaSet": APPS + LEGACY,
    "StatefulSet": APPS,
    "Job": BATCH,
    "CronJob": BATCH,
    "Ingress": NETWORKING + LEGACY,
    "NetworkPolicy": NETWORKING + LEGACY,
    "IngressClass": NETWORKING,
    "Role": RBAC,
    "ClusterRole": RBAC,
    "RoleBinding": RBAC,
    "ClusterRoleBinding": RBAC,
}
KINDS = list(VERSIONS)
SERVED = [
    (kind, version) for kind, versions in VERSIONS.items() for version in versions
]
UNMODELED = "k8s.resource_kind_unmodeled"


def _doc(kind, api=None, name="reader"):
    doc = {"kind": kind, "metadata": {"name": name, "namespace": "shop"}}
    if api is not None:
        doc = {"apiVersion": api, **doc}
    if kind == "NetworkPolicy":
        doc["spec"] = {"podSelector": {}, "policyTypes": ["Ingress"]}
    if kind in ("Role", "ClusterRole"):
        doc["rules"] = [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}]
    if kind in ("RoleBinding", "ClusterRoleBinding"):
        doc["roleRef"] = {"kind": "ClusterRole", "name": "admin"}
        doc["subjects"] = [{"kind": "User", "name": "dana"}]
    return doc


def _scan(tmp_path, *docs):
    (tmp_path / "app.yaml").write_text(yaml.safe_dump_all(docs), encoding="utf-8")
    return parse_k8s_manifests(str(tmp_path))


def _unmodeled(graph):
    return [
        (gap.resource, gap.message)
        for gap in graph.coverage.gaps
        if gap.code == UNMODELED
    ]


WORKLOAD = {
    "apiVersion": "apps/v1",
    "kind": "Deployment",
    "metadata": {"name": "web", "namespace": "shop"},
    "spec": {"template": {"metadata": {"labels": {"app": "web"}}}},
}
# What the scan holds when it reads nothing but the workload.
ALONE = {
    "workload:shop:web": {
        "network_isolation": {"ingress": "unrestricted", "egress": "unrestricted"}
    },
    "identity:sa:shop:default": {},
}


def _metadata(graph):
    """What the nodes record, but those that stand for a policy that is not
    read."""
    return {
        node.id: node.metadata
        for node in graph.nodes
        if not node.id.startswith("boundary:unevaluated_policy:")
    }


@pytest.mark.parametrize(("kind", "version"), SERVED)
def test_kind_is_read_in_every_version_that_served_it(tmp_path, kind, version):
    graph = _scan(tmp_path, WORKLOAD, _doc(kind, version))

    assert _unmodeled(graph) == []
    # These three add nothing to a graph by themselves.
    assert _metadata(graph) != ALONE or kind in ("Namespace", "IngressClass", "Ingress")


@pytest.mark.parametrize("kind", KINDS)
def test_kind_of_another_group_is_not_the_built_in_one(tmp_path, kind):
    graph = _scan(tmp_path, WORKLOAD, _doc(kind, "example.invalid/v1"))

    assert _metadata(graph) == ALONE
    assert len(graph.edges) == 1
    assert _unmodeled(graph) == [
        ("reader", f"Resource kind {kind} of example.invalid is not modeled")
    ]
    assert graph.coverage.inputs == ("app.yaml",)


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("api", [None, "", 7, ["apps/v1"], {"a": 1}])
def test_kind_without_a_readable_version_is_the_built_in_one(tmp_path, kind, api):
    graph = _scan(tmp_path, WORKLOAD, _doc(kind, api))

    assert _unmodeled(graph) == []
    assert graph.coverage.inputs == ("app.yaml",)


@pytest.mark.parametrize("kind", [kind for kind in KINDS if VERSIONS[kind] != CORE])
def test_version_without_a_group_is_of_the_core_group(tmp_path, kind):
    graph = _scan(tmp_path, WORKLOAD, _doc(kind, "v1"))

    assert _metadata(graph) == ALONE
    assert _unmodeled(graph) == [
        ("reader", f"Resource kind {kind} of the core API group is not modeled")
    ]


@pytest.mark.parametrize("kind", [kind for kind in KINDS if VERSIONS[kind] == CORE])
@pytest.mark.parametrize("api", ["apps/v1", "core/v1"])
def test_core_kind_is_not_served_by_a_named_group(tmp_path, kind, api):
    graph = _scan(tmp_path, WORKLOAD, _doc(kind, api))

    assert _metadata(graph) == ALONE
    assert [resource for resource, _ in _unmodeled(graph)] == ["reader"]


@pytest.mark.parametrize(
    ("kind", "api"),
    [
        ("StatefulSet", "extensions/v1beta1"),
        ("IngressClass", "extensions/v1beta1"),
        ("Job", "extensions/v1beta1"),
        ("Role", "extensions/v1beta1"),
        ("Deployment", "batch/v1"),
        ("CronJob", "apps/v1"),
        ("Ingress", "apps/v1"),
        ("NetworkPolicy", "rbac.authorization.k8s.io/v1"),
        ("RoleBinding", "networking.k8s.io/v1"),
    ],
)
def test_built_in_group_that_never_served_the_kind_is_another_group(
    tmp_path, kind, api
):
    graph = _scan(tmp_path, WORKLOAD, _doc(kind, api))

    assert _metadata(graph) == ALONE
    group = api.split("/")[0]
    assert _unmodeled(graph) == [
        ("reader", f"Resource kind {kind} of {group} is not modeled")
    ]


def test_group_is_compared_exactly(tmp_path):
    graph = _scan(
        tmp_path,
        _doc("Role", "RBAC.authorization.k8s.io/v1", name="a"),
        _doc("Role", "rbac.authorization.k8s.io.example.invalid/v1", name="b"),
        _doc("Role", "x.rbac.authorization.k8s.io/v1", name="c"),
    )

    assert graph.nodes == []
    assert [resource for resource, _ in _unmodeled(graph)] == ["a", "b", "c"]


def test_custom_role_adds_no_rbac_node(tmp_path):
    graph = _scan(tmp_path, _doc("Role", "example.invalid/v1"))

    assert graph.nodes == []
    assert _unmodeled(graph) == [
        ("reader", "Resource kind Role of example.invalid is not modeled")
    ]


def test_calico_network_policy_isolates_nothing(tmp_path):
    policy = {
        "apiVersion": "projectcalico.org/v3",
        "kind": "NetworkPolicy",
        "metadata": {"name": "deny", "namespace": "shop"},
        "spec": {"selector": "all()", "types": ["Ingress"]},
    }

    graph = _scan(tmp_path, WORKLOAD, policy)

    assert _metadata(graph) == ALONE
    assert _unmodeled(graph) == [
        ("deny", "Resource kind NetworkPolicy of projectcalico.org is not modeled")
    ]


def test_openshift_role_binding_grants_nothing_in_the_graph(tmp_path):
    binding = _doc("RoleBinding", "authorization.openshift.io/v1", name="admins")

    graph = _scan(tmp_path, binding)

    assert graph.nodes == [] and graph.edges == []
    assert _unmodeled(graph) == [
        (
            "admins",
            "Resource kind RoleBinding of authorization.openshift.io is not modeled",
        )
    ]


def test_built_in_and_custom_resource_of_one_name_do_not_collide(tmp_path):
    graph = _scan(
        tmp_path,
        _doc("Role", "rbac.authorization.k8s.io/v1"),
        _doc("Role", "example.invalid/v1"),
    )

    assert [node.id for node in graph.nodes] == ["boundary:rbac_role:shop:reader"]
    assert [node.type for node in graph.nodes] == [NodeType.BOUNDARY]
    assert [gap.code for gap in graph.coverage.gaps] == [UNMODELED]


@pytest.mark.parametrize(
    "doc",
    [
        {"apiVersion": "example.invalid/v1", "kind": "Role"},
        {"apiVersion": "example.invalid/v1", "kind": "Role", "metadata": None},
        {
            "apiVersion": "example.invalid/v1",
            "kind": "Role",
            "metadata": {"name": ["a"]},
        },
        {"apiVersion": "example.invalid/v1", "kind": "Service", "spec": "text"},
        {"apiVersion": "example.invalid/v1", "kind": "Pod", "spec": ["a"]},
    ],
)
def test_custom_resource_is_not_held_to_the_shape_of_the_built_in_kind(tmp_path, doc):
    graph = _scan(tmp_path, doc)

    assert graph.nodes == []
    assert [gap.code for gap in graph.coverage.gaps] == [UNMODELED]


def test_custom_resource_without_a_name_is_named_by_its_kind(tmp_path):
    graph = _scan(tmp_path, {"apiVersion": "example.invalid/v1", "kind": "Role"})

    assert _unmodeled(graph) == [
        ("Role", "Resource kind Role of example.invalid is not modeled")
    ]


@pytest.mark.parametrize("kind", [["Role"], {"a": 1}, 7, None])
def test_kind_that_is_not_text_is_not_read(tmp_path, kind):
    graph = _scan(
        tmp_path,
        {"apiVersion": "example.invalid/v1", "kind": kind, "metadata": {"name": "x"}},
    )

    assert graph.nodes == []
    assert graph.coverage.gaps == ()


def test_group_of_a_known_resource_does_not_make_every_kind_a_gap(tmp_path):
    graph = _scan(
        tmp_path,
        {
            "apiVersion": "serving.knative.dev/v1",
            "kind": "Widget",
            "metadata": {"name": "x"},
        },
    )

    assert graph.coverage.gaps == ()
    assert graph.coverage.inputs == ()


def test_kind_the_scan_does_not_know_is_not_read_in_any_group(tmp_path):
    graph = _scan(
        tmp_path,
        {
            "apiVersion": "example.invalid/v1",
            "kind": "Widget",
            "metadata": {"name": "x"},
        },
        {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "x"}},
    )

    assert graph.nodes == []
    assert graph.coverage.gaps == ()
    assert graph.coverage.inputs == ()
