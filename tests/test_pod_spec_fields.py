"""Pod spec fields that change the identity or the isolation of a workload.

A pod on the host network is outside NetworkPolicy in most clusters, a pod
without a mounted token cannot act as its service account, and a container
that runs before or beside the main ones calls Services like they do.
"""

import pytest
import yaml

from boundarydiff.diff.diff import compute_diff
from boundarydiff.diff.risk import assess_diff_risk
from boundarydiff.model.boundary import EdgeType, NodeType
from boundarydiff.parsers.k8s import parse_k8s_manifests

# One kind for each place a pod template can be.
KINDS = ["Deployment", "CronJob", "Pod"]
API = {"Deployment": "apps/v1", "CronJob": "batch/v1", "Pod": "v1"}
APP = "workload:shop:app"
ACCOUNT = "identity:sa:shop:runner"
CONTAINERS = [{"name": "app", "image": "example.invalid/app:1"}]
ISOLATED = {"ingress": "isolated", "egress": "isolated"}
# What a workload records that is isolated by a policy without a rule.
CLOSED = {
    "network_isolation": ISOLATED,
    "network_peers": {"ingress": [], "egress": []},
}
UNKNOWN = {"ingress": "unknown", "egress": "unknown"}
OPEN = {"ingress": "unrestricted", "egress": "unrestricted"}
UNSET = object()


def _workload(kind, name="app", labels=UNSET, selector=None, **pod_fields):
    labels = {"app": name} if labels is UNSET else labels
    pod_spec = {"containers": CONTAINERS, **pod_fields}
    metadata = {"name": name, "namespace": "shop"}
    pod_metadata = {} if labels is None else {"labels": labels}
    if kind == "Pod":
        return {
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {**metadata, **pod_metadata},
            "spec": pod_spec,
        }
    spec = {"template": {"metadata": pod_metadata, "spec": pod_spec}}
    if selector is not None:
        spec["selector"] = selector
    if kind == "CronJob":
        spec = {"schedule": "0 * * * *", "jobTemplate": {"spec": spec}}
    return {"apiVersion": API[kind], "kind": kind, "metadata": metadata, "spec": spec}


def _service(name, selector=None):
    spec = {"ports": [{"port": 80}]}
    if selector:
        spec["selector"] = selector
    return {
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": {"name": name, "namespace": "shop"},
        "spec": spec,
    }


def _account(name="runner", namespace="shop", **fields):
    return {
        "apiVersion": "v1",
        "kind": "ServiceAccount",
        "metadata": {"name": name, "namespace": namespace},
        **fields,
    }


def _policy(pod_selector, types=("Ingress", "Egress")):
    return {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": "policy", "namespace": "shop"},
        "spec": {
            "podSelector": {"matchLabels": pod_selector},
            "policyTypes": list(types),
        },
    }


def _scan(tmp_path, *docs, name="app.yaml"):
    (tmp_path / name).write_text(yaml.safe_dump_all(docs), encoding="utf-8")
    return parse_k8s_manifests(str(tmp_path))


def _node(graph, node_id=APP):
    return next(node for node in graph.nodes if node.id == node_id)


def _gaps(graph):
    return sorted((gap.code, gap.resource) for gap in graph.coverage.gaps)


def _edges(graph, edge_type):
    return sorted(
        (edge.from_node, edge.to_node) for edge in graph.edges if edge.type == edge_type
    )


# The host network.


@pytest.mark.parametrize("kind", KINDS)
def test_selected_pod_on_the_host_network_is_not_isolated(tmp_path, kind):
    graph = _scan(tmp_path, _workload(kind, hostNetwork=True), _policy({"app": "app"}))

    assert _node(graph).metadata == {"host_network": True, "network_isolation": UNKNOWN}
    assert _gaps(graph) == []


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("fields", [{}, {"hostNetwork": False}, {"hostNetwork": None}])
def test_selected_pod_on_the_pod_network_is_isolated(tmp_path, kind, fields):
    graph = _scan(tmp_path, _workload(kind, **fields), _policy({"app": "app"}))

    assert _node(graph).metadata == CLOSED


def test_host_network_pod_that_no_policy_selects_is_unrestricted(tmp_path):
    graph = _scan(
        tmp_path,
        _workload("Deployment", hostNetwork=True),
        _workload("Deployment", name="web"),
        _policy({"app": "web"}),
    )

    assert _node(graph).metadata == {"host_network": True, "network_isolation": OPEN}
    assert _node(graph, "workload:shop:web").metadata == CLOSED


def test_host_network_changes_only_the_directions_a_policy_isolates(tmp_path):
    graph = _scan(
        tmp_path,
        _workload("Deployment", hostNetwork=True),
        _policy({"app": "app"}, types=["Ingress"]),
    )

    assert _node(graph).metadata["network_isolation"] == {
        "ingress": "unknown",
        "egress": "unrestricted",
    }


def test_host_network_without_any_policy_is_recorded(tmp_path):
    graph = _scan(tmp_path, _workload("Deployment", hostNetwork=True))

    assert _node(graph).metadata == {"host_network": True, "network_isolation": OPEN}


# Anything but false is taken as set, so a value that the scan cannot read
# as a boolean does not pass as isolation.
@pytest.mark.parametrize("value", ["true", "false", 1, ["x"]])
def test_host_network_value_that_is_not_false_counts(tmp_path, value):
    graph = _scan(
        tmp_path, _workload("Pod", hostNetwork=value), _policy({"app": "app"})
    )

    assert _node(graph).metadata == {"host_network": True, "network_isolation": UNKNOWN}


def test_service_in_front_of_host_network_pods_is_not_isolated(tmp_path):
    graph = _scan(
        tmp_path,
        _workload("Deployment", hostNetwork=True),
        _workload("Deployment", name="web"),
        _service("front", selector={"app": "app"}),
        _service("other", selector={"app": "web"}),
        _policy({}),
    )

    front = _node(graph, "workload:shop:front").metadata
    assert (front["host_network"], front["network_isolation"]) == (True, UNKNOWN)
    other = _node(graph, "workload:shop:other").metadata
    assert {key: other[key] for key in CLOSED} == CLOSED
    assert "host_network" not in other
    assert _node(graph, "workload:shop:web").metadata == CLOSED


def test_service_in_another_namespace_is_not_in_front_of_the_pods(tmp_path):
    front = _service("front", selector={"app": "app"})
    front["metadata"]["namespace"] = "other"

    graph = _scan(tmp_path, _workload("Deployment", hostNetwork=True), front)

    assert "host_network" not in _node(graph, "workload:other:front").metadata


def test_service_and_workload_of_one_name_share_the_record(tmp_path):
    graph = _scan(
        tmp_path,
        _workload("Deployment", hostNetwork=True),
        _service("app", selector={"app": "app"}),
        _policy({}),
    )

    held = _node(graph).metadata
    assert (held["host_network"], held["network_isolation"]) == (True, UNKNOWN)


@pytest.mark.filterwarnings("ignore:.*incomplete pod labels")
def test_service_is_related_through_template_labels_only(tmp_path):
    graph = _scan(
        tmp_path,
        _workload(
            "Deployment",
            labels=None,
            selector={"matchLabels": {"app": "app"}},
            hostNetwork=True,
        ),
        _service("front", selector={"app": "app"}),
        _policy({}),
    )

    assert _node(graph).metadata == {"host_network": True, "network_isolation": UNKNOWN}
    front = _node(graph, "workload:shop:front").metadata
    assert {key: front[key] for key in CLOSED} == CLOSED
    assert "host_network" not in front


def _risk(tmp_path, base_docs, head_docs):
    graphs = []
    for side, docs in (("base", base_docs), ("head", head_docs)):
        (tmp_path / side).mkdir(parents=True)
        graphs.append(_scan(tmp_path / side, *docs))
    diff = compute_diff(*graphs)
    risk = assess_diff_risk(diff, head_graph=graphs[1])
    return diff, {finding["id"]: finding for finding in risk["findings"]}


def test_moving_an_isolated_workload_to_the_host_network_is_a_finding(tmp_path):
    policy = _policy({"app": "app"})

    _, findings = _risk(
        tmp_path,
        [_workload("Deployment"), policy],
        [_workload("Deployment", hostNetwork=True), policy],
    )

    finding = findings[APP]
    assert (finding["score"], finding["severity"]) == (10, "critical")
    assert finding["signals"] == [
        "node_type=workload",
        "network_isolation_removed=ingress",
        "network_isolation_removed=egress",
        "changed=host_network",
        "changed=network_isolation",
        "changed=network_peers",
    ]


def test_moving_an_open_workload_to_the_host_network_is_a_modified_node(tmp_path):
    _, findings = _risk(
        tmp_path,
        [_workload("Deployment")],
        [_workload("Deployment", hostNetwork=True)],
    )

    finding = findings[APP]
    assert (finding["score"], finding["severity"]) == (1, "low")
    assert finding["signals"] == ["node_type=workload", "changed=host_network"]


def test_leaving_the_host_network_under_a_policy_is_not_a_loss(tmp_path):
    policy = _policy({"app": "app"})

    _, findings = _risk(
        tmp_path,
        [_workload("Deployment", hostNetwork=True), policy],
        [_workload("Deployment"), policy],
    )

    assert findings[APP]["score"] == 1


# The token of the service account.


@pytest.mark.parametrize("kind", KINDS)
def test_pod_that_mounts_no_token_does_not_assume_the_identity(tmp_path, kind):
    graph = _scan(
        tmp_path,
        _workload(
            kind, serviceAccountName="runner", automountServiceAccountToken=False
        ),
    )

    assert _edges(graph, EdgeType.ASSUMES_IDENTITY) == []
    assert [node.id for node in graph.nodes] == [APP]
    assert _gaps(graph) == []


def test_declared_service_account_stays_a_node_without_the_relationship(tmp_path):
    graph = _scan(
        tmp_path,
        _account(),
        _workload(
            "Deployment",
            serviceAccountName="runner",
            automountServiceAccountToken=False,
        ),
    )

    assert _node(graph, ACCOUNT).type == NodeType.IDENTITY
    assert _edges(graph, EdgeType.ASSUMES_IDENTITY) == []


def test_default_service_account_is_not_assumed_without_a_token(tmp_path):
    graph = _scan(tmp_path, _workload("Deployment", automountServiceAccountToken=False))

    assert [node.id for node in graph.nodes] == [APP]


@pytest.mark.parametrize("value", [True, None, "false", "False", 0, "no"])
def test_only_a_literal_false_on_the_pod_drops_the_token(tmp_path, value):
    graph = _scan(
        tmp_path,
        _workload(
            "Deployment",
            serviceAccountName="runner",
            automountServiceAccountToken=value,
        ),
    )

    assert _edges(graph, EdgeType.ASSUMES_IDENTITY) == [(APP, ACCOUNT)]


@pytest.mark.parametrize("kind", KINDS)
def test_service_account_that_mounts_no_token_is_not_assumed(tmp_path, kind):
    graph = _scan(
        tmp_path,
        _workload(kind, serviceAccountName="runner"),
        _account(automountServiceAccountToken=False),
    )

    assert _edges(graph, EdgeType.ASSUMES_IDENTITY) == []
    assert _node(graph, ACCOUNT).type == NodeType.IDENTITY


def test_default_service_account_can_drop_the_token(tmp_path):
    graph = _scan(
        tmp_path,
        _workload("Deployment"),
        _account("default", automountServiceAccountToken=False),
    )

    assert _edges(graph, EdgeType.ASSUMES_IDENTITY) == []


@pytest.mark.parametrize("value", [True, "true", 1])
def test_pod_spec_overrides_its_service_account(tmp_path, value):
    graph = _scan(
        tmp_path,
        _workload(
            "Deployment",
            serviceAccountName="runner",
            automountServiceAccountToken=value,
        ),
        _account(automountServiceAccountToken=False),
    )

    assert _edges(graph, EdgeType.ASSUMES_IDENTITY) == [(APP, ACCOUNT)]


def test_pod_spec_drops_the_token_its_service_account_mounts(tmp_path):
    graph = _scan(
        tmp_path,
        _workload(
            "Deployment",
            serviceAccountName="runner",
            automountServiceAccountToken=False,
        ),
        _account(automountServiceAccountToken=True),
    )

    assert _edges(graph, EdgeType.ASSUMES_IDENTITY) == []


@pytest.mark.parametrize(
    "account",
    [
        _account(),
        _account(automountServiceAccountToken=True),
        _account(automountServiceAccountToken=None),
        _account(automountServiceAccountToken="false"),
        _account(automountServiceAccountToken=0),
        _account("other", automountServiceAccountToken=False),
        _account(namespace="other", automountServiceAccountToken=False),
    ],
)
def test_service_account_that_does_not_say_false_mounts_the_token(tmp_path, account):
    graph = _scan(
        tmp_path, _workload("Deployment", serviceAccountName="runner"), account
    )

    assert _edges(graph, EdgeType.ASSUMES_IDENTITY) == [(APP, ACCOUNT)]


@pytest.mark.parametrize("order", [(False, None), (None, False)])
def test_service_account_declared_twice_mounts_if_either_does(tmp_path, order):
    for name, value in zip(("a.yaml", "b.yaml"), order):
        fields = {} if value is None else {"automountServiceAccountToken": value}
        (tmp_path / name).write_text(
            yaml.safe_dump(_account(**fields)), encoding="utf-8"
        )

    graph = _scan(
        tmp_path, _workload("Deployment", serviceAccountName="runner"), name="app.yaml"
    )

    assert _edges(graph, EdgeType.ASSUMES_IDENTITY) == [(APP, ACCOUNT)]
    assert {gap.code for gap in graph.coverage.gaps} == {"k8s.node_id_collision"}


def _projected(*sources):
    return [{"name": "token", "projected": {"sources": list(sources)}}]


@pytest.mark.parametrize("kind", KINDS)
def test_projected_token_volume_is_a_mounted_token(tmp_path, kind):
    volumes = _projected(
        {"configMap": {"name": "ca"}},
        {"serviceAccountToken": {"path": "token", "audience": "vault"}},
    )

    graph = _scan(
        tmp_path,
        _workload(
            kind,
            serviceAccountName="runner",
            automountServiceAccountToken=False,
            volumes=volumes,
        ),
    )

    assert _edges(graph, EdgeType.ASSUMES_IDENTITY) == [(APP, ACCOUNT)]


def test_projected_token_volume_outweighs_the_service_account(tmp_path):
    graph = _scan(
        tmp_path,
        _workload(
            "Deployment",
            serviceAccountName="runner",
            volumes=_projected({"serviceAccountToken": {}}),
        ),
        _account(automountServiceAccountToken=False),
    )

    assert _edges(graph, EdgeType.ASSUMES_IDENTITY) == [(APP, ACCOUNT)]


@pytest.mark.parametrize(
    "volumes",
    [
        None,
        [],
        [{"name": "data", "emptyDir": {}}],
        [{"name": "token", "projected": None}],
        [{"name": "token", "projected": {"sources": None}}],
        _projected({"configMap": {"name": "ca"}}),
        _projected(None),
        _projected({"serviceAccountToken": None}),
        [{"name": "token", "secret": {"secretName": "runner-token"}}],
    ],
)
def test_other_volumes_mount_no_token(tmp_path, volumes):
    graph = _scan(
        tmp_path,
        _workload(
            "Deployment",
            serviceAccountName="runner",
            automountServiceAccountToken=False,
            volumes=volumes,
        ),
    )

    assert _edges(graph, EdgeType.ASSUMES_IDENTITY) == []


def test_dropping_the_token_removes_the_relationship_from_a_diff(tmp_path):
    binding = {
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "ClusterRoleBinding",
        "metadata": {"name": "admin"},
        "roleRef": {"kind": "ClusterRole", "name": "cluster-admin"},
        "subjects": [{"kind": "ServiceAccount", "name": "runner", "namespace": "shop"}],
    }
    mounted = _workload("Deployment", serviceAccountName="runner")
    dropped = _workload(
        "Deployment", serviceAccountName="runner", automountServiceAccountToken=False
    )

    removed, _ = _risk(
        tmp_path / "off", [_account(), binding, mounted], [_account(), binding, dropped]
    )
    added, findings = _risk(
        tmp_path / "on", [_account(), binding, dropped], [_account(), binding, mounted]
    )

    assert [(edge.from_node, edge.to_node) for edge in removed.removed_edges] == [
        (APP, ACCOUNT)
    ]
    assert removed.added_edges == []
    assert [(edge.from_node, edge.to_node) for edge in added.added_edges] == [
        (APP, ACCOUNT)
    ]
    assert findings[f"{APP}->{ACCOUNT}:assumes_identity"]["severity"] in (
        "high",
        "critical",
    )


# The deprecated name of the field.


@pytest.mark.parametrize("kind", KINDS)
def test_deprecated_service_account_field_is_read(tmp_path, kind):
    graph = _scan(tmp_path, _workload(kind, serviceAccount="runner"))

    assert _edges(graph, EdgeType.ASSUMES_IDENTITY) == [(APP, ACCOUNT)]


@pytest.mark.parametrize("name", [None, ""])
def test_deprecated_field_stands_in_for_an_empty_name(tmp_path, name):
    graph = _scan(
        tmp_path,
        _workload("Deployment", serviceAccountName=name, serviceAccount="runner"),
    )

    assert _edges(graph, EdgeType.ASSUMES_IDENTITY) == [(APP, ACCOUNT)]


def test_service_account_name_outweighs_the_deprecated_field(tmp_path):
    graph = _scan(
        tmp_path,
        _workload("Deployment", serviceAccountName="runner", serviceAccount="legacy"),
    )

    assert _edges(graph, EdgeType.ASSUMES_IDENTITY) == [(APP, ACCOUNT)]


def test_deprecated_field_names_the_account_whose_setting_applies(tmp_path):
    graph = _scan(
        tmp_path,
        _workload("Deployment", serviceAccount="runner"),
        _account(automountServiceAccountToken=False),
    )

    assert _edges(graph, EdgeType.ASSUMES_IDENTITY) == []


# Containers beside the main ones.


def _calling(name="init"):
    return [
        {"name": name, "image": "x", "env": [{"name": "LEDGER", "value": "ledger"}]}
    ]


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("field", ["initContainers", "ephemeralContainers"])
def test_env_value_of_another_container_list_is_a_call(tmp_path, kind, field):
    graph = _scan(tmp_path, _service("ledger"), _workload(kind, **{field: _calling()}))

    assert _edges(graph, EdgeType.CALLS) == [(APP, "workload:shop:ledger")]


def test_calls_of_every_container_list_are_read(tmp_path):
    def calling(service):
        return [{"name": "c", "image": "x", "env": [{"name": "T", "value": service}]}]

    doc = _workload(
        "Pod", initContainers=calling("one"), ephemeralContainers=calling("three")
    )
    doc["spec"]["containers"] = calling("two")

    graph = _scan(tmp_path, _service("one"), _service("two"), _service("three"), doc)

    assert _edges(graph, EdgeType.CALLS) == [
        (APP, "workload:shop:one"),
        (APP, "workload:shop:three"),
        (APP, "workload:shop:two"),
    ]


@pytest.mark.parametrize("field", ["initContainers", "ephemeralContainers"])
def test_datastore_image_of_another_container_list_is_its_client(tmp_path, field):
    containers = [{"name": "migrate", "image": "postgres:16"}]

    graph = _scan(tmp_path, _workload("Deployment", **{field: containers}))

    assert _node(graph).type == NodeType.WORKLOAD


@pytest.mark.parametrize("field", ["initContainers", "ephemeralContainers", "volumes"])
def test_null_list_of_the_pod_spec_is_empty(tmp_path, field):
    graph = _scan(tmp_path, _workload("Deployment", **{field: None}))

    assert _edges(graph, EdgeType.ASSUMES_IDENTITY) == [
        (APP, "identity:sa:shop:default")
    ]


@pytest.mark.parametrize(
    "fields",
    [
        {"initContainers": ["text"]},
        {"ephemeralContainers": ["text"]},
        {"initContainers": [{"name": "c", "env": ["text"]}]},
        {"volumes": ["text"]},
        {"volumes": [{"projected": "text"}]},
        {"volumes": [{"projected": {"sources": ["text"]}}]},
        {"volumes": "text"},
        {"serviceAccountName": ["a"]},
        {"serviceAccount": {"a": 1}},
    ],
)
def test_invalid_pod_spec_shape_names_the_manifest(tmp_path, fields):
    (tmp_path / "broken.yaml").write_text(
        yaml.safe_dump(_workload("Deployment", **fields)), encoding="utf-8"
    )

    with pytest.raises(ValueError, match="broken.yaml: invalid Kubernetes resource"):
        parse_k8s_manifests(str(tmp_path))
