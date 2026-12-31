"""Every kind that carries a pod template is a workload, not only a Deployment.

A StatefulSet, DaemonSet, ReplicaSet, ReplicationController, Job, CronJob, or
bare Pod runs pods with a service account, environment, and labels like a
Deployment does, so each is the same kind of node with the same relationships.
"""

import pytest
import yaml

from boundarydiff.diff.diff import compute_diff
from boundarydiff.model.boundary import EdgeType, NodeType
from boundarydiff.parsers.k8s import parse_k8s_manifests

API = {
    "Deployment": "apps/v1",
    "StatefulSet": "apps/v1",
    "DaemonSet": "apps/v1",
    "ReplicaSet": "apps/v1",
    "ReplicationController": "v1",
    "Job": "batch/v1",
    "CronJob": "batch/v1",
    "Pod": "v1",
}
KINDS = list(API)
NEW_KINDS = KINDS[1:]
# A Job and a CronJob run to completion, and commonly run the client of a
# datastore from the image of that datastore.
RUN_TO_COMPLETION = ["Job", "CronJob"]
LONG_RUNNING = [kind for kind in KINDS if kind not in RUN_TO_COMPLETION]
TEMPLATED = [kind for kind in KINDS if kind != "Pod"]

APP = "workload:shop:app"
CONTAINERS = [{"name": "app", "image": "example.invalid/app:1"}]
UNSET = object()


def _datastore_pod(image="postgres:16"):
    return {"containers": [{"name": "db", "image": image}]}


def _workload(
    kind,
    name="app",
    namespace="shop",
    labels=UNSET,
    pod_spec=None,
    annotations=None,
    selector=None,
):
    labels = {"app": name} if labels is UNSET else labels
    pod_spec = {"containers": CONTAINERS} if pod_spec is None else pod_spec
    metadata = {"name": name, "namespace": namespace}
    if annotations:
        metadata["annotations"] = annotations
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


def _service(name, selector=None, namespace="shop"):
    spec = {"ports": [{"port": 80}]}
    if selector:
        spec["selector"] = selector
    return {
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": {"name": name, "namespace": namespace},
        "spec": spec,
    }


def _policy(pod_selector, peer=None):
    spec = {"podSelector": {"matchLabels": pod_selector}, "policyTypes": ["Ingress"]}
    if peer:
        spec["ingress"] = [{"from": [{"podSelector": {"matchLabels": peer}}]}]
    return {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": "policy", "namespace": "shop"},
        "spec": spec,
    }


def _scan(tmp_path, *docs, name="app.yaml"):
    (tmp_path / name).write_text(yaml.safe_dump_all(docs), encoding="utf-8")
    return parse_k8s_manifests(str(tmp_path))


def _types(graph):
    return {node.id: node.type for node in graph.nodes}


def _gaps(graph):
    return sorted((gap.code, gap.resource) for gap in graph.coverage.gaps)


def _edges(graph, edge_type):
    return sorted(
        (edge.from_node, edge.to_node, edge.reason)
        for edge in graph.edges
        if edge.type == edge_type
    )


def _isolation(graph, node_id=APP):
    node = next(node for node in graph.nodes if node.id == node_id)
    return node.metadata.get("network_isolation")


# The workload and its identity.


@pytest.mark.parametrize("kind", KINDS)
def test_kind_is_a_workload_node(tmp_path, kind):
    graph = _scan(tmp_path, _workload(kind))

    assert _types(graph) == {
        APP: NodeType.WORKLOAD,
        "identity:sa:shop:default": NodeType.IDENTITY,
    }
    assert _gaps(graph) == []
    assert graph.coverage.inputs == ("app.yaml",)


@pytest.mark.parametrize("kind", KINDS)
def test_node_records_the_manifest_as_evidence(tmp_path, kind):
    graph = _scan(tmp_path, _workload(kind))

    node = next(node for node in graph.nodes if node.id == APP)
    assert [(item.file, item.resource_name) for item in node.evidence] == [
        ("app.yaml", "app")
    ]


@pytest.mark.parametrize("kind", KINDS)
def test_kind_assumes_the_service_account_of_its_pods(tmp_path, kind):
    pod_spec = {"serviceAccountName": "runner", "containers": CONTAINERS}

    graph = _scan(tmp_path, _workload(kind, pod_spec=pod_spec))

    assert _edges(graph, EdgeType.ASSUMES_IDENTITY) == [
        (APP, "identity:sa:shop:runner", f"{kind} uses ServiceAccount runner")
    ]


@pytest.mark.parametrize("kind", KINDS)
def test_kind_without_a_service_account_assumes_the_default_one(tmp_path, kind):
    graph = _scan(tmp_path, _workload(kind))

    assert _edges(graph, EdgeType.ASSUMES_IDENTITY) == [
        (APP, "identity:sa:shop:default", f"{kind} uses ServiceAccount default")
    ]


def test_namespace_defaults_like_any_resource(tmp_path):
    doc = _workload("StatefulSet")
    del doc["metadata"]["namespace"]

    graph = _scan(tmp_path, doc)

    assert "workload:default:app" in _types(graph)


# Calls read from the environment.


@pytest.mark.parametrize("kind", KINDS)
def test_env_value_of_kind_calls_the_service_it_names(tmp_path, kind):
    containers = [
        {"name": "app", "image": "x", "env": [{"name": "LEDGER", "value": "ledger"}]}
    ]

    graph = _scan(
        tmp_path,
        _service("ledger"),
        _workload(kind, pod_spec={"containers": containers}),
    )

    assert _edges(graph, EdgeType.CALLS) == [
        (APP, "workload:shop:ledger", "Env var LEDGER points to Service ledger")
    ]


def test_every_container_of_the_pod_is_read(tmp_path):
    containers = [
        {"name": "a", "image": "x"},
        {"name": "b", "image": "x", "env": [{"name": "LEDGER", "value": "ledger"}]},
    ]

    graph = _scan(
        tmp_path,
        _service("ledger"),
        _workload("CronJob", pod_spec={"containers": containers}),
    )

    assert [edge[:2] for edge in _edges(graph, EdgeType.CALLS)] == [
        (APP, "workload:shop:ledger")
    ]


# NetworkPolicy selection.


@pytest.mark.parametrize("kind", KINDS)
def test_network_policy_selects_the_pods_of_kind(tmp_path, kind):
    graph = _scan(
        tmp_path,
        _workload(kind),
        _workload("Deployment", name="web"),
        _policy({"app": "app"}, peer={"app": "web"}),
    )

    assert _isolation(graph) == {"ingress": "isolated", "egress": "unrestricted"}
    assert [
        (edge.from_node, edge.to_node)
        for edge in graph.edges
        if edge.type not in (EdgeType.ASSUMES_IDENTITY,)
    ] == [("workload:shop:web", APP)]
    assert _gaps(graph) == []


@pytest.mark.parametrize("kind", KINDS)
def test_pods_of_kind_are_a_peer_of_a_network_policy(tmp_path, kind):
    graph = _scan(
        tmp_path,
        _workload(kind),
        _workload("Deployment", name="web"),
        _policy({"app": "web"}, peer={"app": "app"}),
    )

    assert _isolation(graph) == {"ingress": "unrestricted", "egress": "unrestricted"}
    assert [
        (edge.from_node, edge.to_node)
        for edge in graph.edges
        if edge.type not in (EdgeType.ASSUMES_IDENTITY,)
    ] == [(APP, "workload:shop:web")]


@pytest.mark.parametrize("kind", KINDS)
def test_policy_for_other_labels_does_not_select_kind(tmp_path, kind):
    graph = _scan(
        tmp_path,
        _workload(kind),
        _workload("Deployment", name="web"),
        _policy({"app": "web"}),
    )

    assert _isolation(graph) == {"ingress": "unrestricted", "egress": "unrestricted"}


@pytest.mark.filterwarnings("ignore:.*matched no modeled workloads")
@pytest.mark.parametrize("kind", TEMPLATED)
def test_selector_stands_in_for_labels_the_template_does_not_show(tmp_path, kind):
    labels = {"app": "app"}
    selector = labels if kind == "ReplicationController" else {"matchLabels": labels}

    with pytest.warns(UserWarning, match="incomplete pod labels"):
        graph = _scan(
            tmp_path,
            _workload(kind, labels=None, selector=selector),
            # The pods carry the labels of the selector and possibly more, so
            # a policy that asks for one more label may or may not select them.
            _policy({"app": "app", "tier": "data"}),
        )

    assert _isolation(graph) == {"ingress": "unknown", "egress": "unrestricted"}
    assert ("k8s.network_policy_unresolved", "policy") in _gaps(graph)


@pytest.mark.parametrize("kind", TEMPLATED)
def test_selector_labels_rule_out_a_policy_for_other_values(tmp_path, kind):
    labels = {"app": "app"}
    selector = labels if kind == "ReplicationController" else {"matchLabels": labels}

    graph = _scan(
        tmp_path,
        _workload(kind, labels=None, selector=selector),
        _workload("Deployment", name="web"),
        _policy({"app": "web"}),
    )

    assert _isolation(graph) == {"ingress": "unrestricted", "egress": "unrestricted"}
    assert _gaps(graph) == []


@pytest.mark.parametrize("kind", LONG_RUNNING[:-1])
def test_service_is_typed_through_template_labels_only(tmp_path, kind):
    labels = {"app": "app"}
    selector = labels if kind == "ReplicationController" else {"matchLabels": labels}

    graph = _scan(
        tmp_path,
        _workload(kind, labels=None, selector=selector, pod_spec=_datastore_pod()),
        _service("front", selector=labels),
    )

    assert _types(graph)[APP] == NodeType.DATASTORE
    assert _types(graph)["workload:shop:front"] == NodeType.WORKLOAD


@pytest.mark.parametrize("kind", TEMPLATED)
def test_template_labels_are_the_whole_set(tmp_path, kind):
    graph = _scan(
        tmp_path,
        _workload(kind),
        _workload("Deployment", name="data", labels={"app": "app", "tier": "data"}),
        _policy({"app": "app", "tier": "data"}),
    )

    assert _isolation(graph) == {"ingress": "unrestricted", "egress": "unrestricted"}
    assert _gaps(graph) == []


def test_pod_without_labels_has_none(tmp_path):
    # Nothing adds labels to a bare Pod, so what the manifest shows is all.
    graph = _scan(
        tmp_path,
        _workload("Pod", labels=None),
        _workload("Deployment", name="web"),
        _policy({"app": "web"}),
    )

    assert _isolation(graph) == {"ingress": "unrestricted", "egress": "unrestricted"}
    assert _gaps(graph) == []


def test_policy_that_selects_every_pod_selects_each_kind(tmp_path):
    graph = _scan(
        tmp_path,
        *(_workload(kind, name=kind.lower()) for kind in KINDS),
        _policy({}),
    )

    assert {
        node.id: node.metadata["network_isolation"]["ingress"]
        for node in graph.nodes
        if node.type == NodeType.WORKLOAD
    } == {f"workload:shop:{kind.lower()}": "isolated" for kind in KINDS}


# Datastores.


@pytest.mark.parametrize("kind", LONG_RUNNING)
def test_long_running_kind_with_a_datastore_image_is_a_datastore(tmp_path, kind):
    graph = _scan(tmp_path, _workload(kind, pod_spec=_datastore_pod()))

    assert _types(graph)[APP] == NodeType.DATASTORE


@pytest.mark.parametrize("kind", RUN_TO_COMPLETION)
def test_job_with_a_datastore_image_runs_its_client(tmp_path, kind):
    graph = _scan(
        tmp_path,
        _workload(kind, pod_spec=_datastore_pod()),
        _service("backup", selector={"app": "app"}),
    )

    assert _types(graph)[APP] == NodeType.WORKLOAD
    assert _types(graph)["workload:shop:backup"] == NodeType.WORKLOAD


@pytest.mark.parametrize("kind", KINDS)
def test_annotation_declares_kind_a_datastore(tmp_path, kind):
    annotations = {"boundarydiff/datastore": "true"}

    graph = _scan(
        tmp_path,
        _workload(kind, annotations=annotations),
        _service("front", selector={"app": "app"}),
    )

    assert _types(graph)[APP] == NodeType.DATASTORE
    assert _types(graph)["workload:shop:front"] == NodeType.DATASTORE
    assert _gaps(graph) == []


@pytest.mark.parametrize("kind", LONG_RUNNING)
def test_annotation_declares_kind_not_a_datastore(tmp_path, kind):
    annotations = {"boundarydiff/datastore": "false"}

    graph = _scan(
        tmp_path,
        _workload(kind, pod_spec=_datastore_pod(), annotations=annotations),
        _service("front", selector={"app": "app"}),
    )

    assert _types(graph)[APP] == NodeType.WORKLOAD
    assert _types(graph)["workload:shop:front"] == NodeType.WORKLOAD


@pytest.mark.parametrize("kind", NEW_KINDS)
def test_annotation_that_is_not_true_or_false_is_a_gap(tmp_path, kind):
    annotations = {"boundarydiff/datastore": "yes"}

    graph = _scan(tmp_path, _workload(kind, annotations=annotations))

    assert _types(graph)[APP] == NodeType.WORKLOAD
    assert _gaps(graph) == [("k8s.datastore_annotation_invalid", "app")]


@pytest.mark.parametrize("kind", LONG_RUNNING)
def test_service_in_front_of_a_datastore_of_kind_is_a_datastore(tmp_path, kind):
    graph = _scan(
        tmp_path,
        _workload(kind, pod_spec=_datastore_pod()),
        _service("ledger", selector={"app": "app"}),
        _service("other", selector={"app": "web"}),
    )

    assert _types(graph)["workload:shop:ledger"] == NodeType.DATASTORE
    assert _types(graph)["workload:shop:other"] == NodeType.WORKLOAD


def test_annotation_on_a_pod_template_is_not_read(tmp_path):
    doc = _workload("StatefulSet")
    doc["spec"]["template"]["metadata"]["annotations"] = {
        "boundarydiff/datastore": "true"
    }

    graph = _scan(tmp_path, doc)

    assert _types(graph)[APP] == NodeType.WORKLOAD


def test_statefulset_and_its_service_of_one_name_are_one_datastore(tmp_path):
    graph = _scan(
        tmp_path,
        _workload("StatefulSet", name="ledger", pod_spec=_datastore_pod()),
        _service("ledger", selector={"app": "ledger"}),
        _workload(
            "Deployment",
            name="web",
            pod_spec={
                "containers": [
                    {
                        "name": "web",
                        "image": "x",
                        "env": [{"name": "DB", "value": "ledger"}],
                    }
                ]
            },
        ),
    )

    assert _types(graph)["workload:shop:ledger"] == NodeType.DATASTORE
    assert [edge[:2] for edge in _edges(graph, EdgeType.CALLS)] == [
        ("workload:shop:web", "workload:shop:ledger")
    ]
    assert _gaps(graph) == []


# One ID for one resource.


@pytest.mark.parametrize(
    ("first", "second"),
    [
        ("Deployment", "StatefulSet"),
        ("CronJob", "Job"),
        ("Pod", "DaemonSet"),
        ("ReplicaSet", "ReplicationController"),
    ],
)
def test_two_kinds_of_one_name_are_merged_with_a_gap(tmp_path, first, second):
    graph = _scan(tmp_path, _workload(first), _workload(second))

    assert [node_id for node_id in _types(graph) if node_id.startswith("workload")] == [
        APP
    ]
    assert _gaps(graph) == sorted(
        [
            ("k8s.node_id_collision", f"{first} shop/app"),
            ("k8s.node_id_collision", f"{second} shop/app"),
        ]
    )
    assert {gap.message for gap in graph.coverage.gaps} == {
        "Workloads of different kinds share a namespace and name and are merged"
    }


def test_collision_names_the_file_of_each_kind(tmp_path):
    (tmp_path / "a.yaml").write_text(
        yaml.safe_dump(_workload("Deployment")), encoding="utf-8"
    )
    (tmp_path / "b.yaml").write_text(
        yaml.safe_dump(_workload("StatefulSet")), encoding="utf-8"
    )

    graph = parse_k8s_manifests(str(tmp_path))

    assert sorted((gap.file, gap.resource) for gap in graph.coverage.gaps) == [
        ("a.yaml", "Deployment shop/app"),
        ("b.yaml", "StatefulSet shop/app"),
    ]


@pytest.mark.parametrize("kind", KINDS)
def test_kind_and_a_service_of_one_name_are_one_node_without_a_gap(tmp_path, kind):
    graph = _scan(tmp_path, _workload(kind), _service("app", selector={"app": "app"}))

    assert [node_id for node_id in _types(graph) if node_id.startswith("workload")] == [
        APP
    ]
    assert _gaps(graph) == []


def test_kinds_of_one_name_in_two_namespaces_are_two_nodes(tmp_path):
    graph = _scan(
        tmp_path,
        _workload("Deployment"),
        _workload("StatefulSet", namespace="other"),
    )

    assert {APP, "workload:other:app"} <= set(_types(graph))
    assert _gaps(graph) == []


@pytest.mark.parametrize("kind", NEW_KINDS)
def test_kind_declared_twice_is_the_collision_of_any_resource(tmp_path, kind):
    for name in ("a.yaml", "b.yaml"):
        (tmp_path / name).write_text(yaml.safe_dump(_workload(kind)), encoding="utf-8")

    graph = parse_k8s_manifests(str(tmp_path))

    assert sorted(
        (gap.file, gap.resource, gap.message) for gap in graph.coverage.gaps
    ) == [
        (name, f"{kind} shop/app", "Resource is declared more than once and is merged")
        for name in ("a.yaml", "b.yaml")
    ]


def test_changing_the_kind_of_a_workload_changes_its_identity_relationship(tmp_path):
    (tmp_path / "base").mkdir()
    (tmp_path / "head").mkdir()
    base = _scan(tmp_path / "base", _workload("Deployment"))
    head = _scan(tmp_path / "head", _workload("StatefulSet"))

    diff = compute_diff(base, head)

    assert diff.added_nodes == [] and diff.removed_nodes == []
    assert [edge.reason for edge in diff.removed_edges] == [
        "Deployment uses ServiceAccount default"
    ]
    assert [edge.reason for edge in diff.added_edges] == [
        "StatefulSet uses ServiceAccount default"
    ]


# Kinds that are not modeled.

THIRD_PARTY = [
    ("argoproj.io/v1alpha1", "Rollout"),
    ("apps.openshift.io/v1", "DeploymentConfig"),
    ("apps.kruise.io/v1alpha1", "CloneSet"),
    ("keda.sh/v1alpha1", "ScaledJob"),
]


@pytest.mark.parametrize(("api", "kind"), THIRD_PARTY)
def test_third_party_workload_kind_is_a_gap(tmp_path, api, kind):
    doc = {**_workload("Deployment"), "apiVersion": api, "kind": kind}

    graph = _scan(tmp_path, doc)

    assert _types(graph) == {}
    assert [(gap.code, gap.resource, gap.message) for gap in graph.coverage.gaps] == [
        ("k8s.resource_kind_unmodeled", "app", f"Resource kind {kind} is not modeled")
    ]
    assert graph.coverage.inputs == ("app.yaml",)


@pytest.mark.parametrize("kind", ["Service", "Configuration", "Revision"])
@pytest.mark.parametrize("version", ["v1", "v1beta1"])
def test_knative_serving_kind_is_a_gap(tmp_path, kind, version):
    doc = {
        **_workload("Deployment"),
        "apiVersion": f"serving.knative.dev/{version}",
        "kind": kind,
    }

    graph = _scan(tmp_path, doc)

    # One that a client reaches is an endpoint, and none is a workload.
    entry = f"endpoint:unread:{kind}.serving.knative.dev:"
    assert all(node_id.startswith(entry) for node_id in _types(graph))
    assert len(_types(graph)) == (kind in ("Route", "Service"))
    assert [(gap.code, gap.resource, gap.message) for gap in graph.coverage.gaps] == [
        (
            "k8s.resource_kind_unmodeled",
            "app",
            f"Resource kind {kind} of serving.knative.dev is not modeled",
        )
    ]
    assert graph.coverage.inputs == ("app.yaml",)


# A version without a slash is of the core group, whatever it spells.
@pytest.mark.parametrize("api", ["v1", None, "serving.knative.dev"])
def test_core_service_is_a_service(tmp_path, api):
    doc = _service("ledger", {"app": "ledger"})
    if api is None:
        del doc["apiVersion"]
    else:
        doc["apiVersion"] = api

    graph = _scan(tmp_path, doc)

    assert _types(graph) == {"workload:shop:ledger": NodeType.WORKLOAD}
    assert _gaps(graph) == []


@pytest.mark.parametrize("kind", ["Configuration", "Revision"])
def test_kind_named_like_a_knative_one_in_another_group_is_not_read(tmp_path, kind):
    doc = {"apiVersion": "example.invalid/v1", "kind": kind, "metadata": {"name": "x"}}

    graph = _scan(tmp_path, doc)

    assert _types(graph) == {}
    assert _gaps(graph) == []


@pytest.mark.parametrize("api", [7, ["serving.knative.dev/v1"], {"a": 1}])
def test_api_version_that_is_not_text_is_not_knative(tmp_path, api):
    doc = {**_service("ledger"), "apiVersion": api}

    graph = _scan(tmp_path, doc)

    assert _types(graph) == {"workload:shop:ledger": NodeType.WORKLOAD}


def test_listener_set_of_the_experimental_channel_stays_a_gap(tmp_path):
    doc = {
        "apiVersion": "gateway.networking.x-k8s.io/v1alpha1",
        "kind": "XListenerSet",
        "metadata": {"name": "edge"},
    }

    graph = _scan(tmp_path, doc)

    assert _gaps(graph) == [("k8s.resource_kind_unmodeled", "edge")]


# Shapes.


@pytest.mark.parametrize(
    "manifest",
    [
        "kind: StatefulSet\nmetadata: {name: d}\nspec:\n  template:\n",
        "kind: DaemonSet\nmetadata: {name: d}\nspec:\n  template:\n    spec:\n",
        "kind: Job\nmetadata: {name: d}\nspec:\n  template:\n    metadata:\n",
        "kind: Job\nmetadata: {name: d}\nspec:\n  template:\n    spec:\n      containers:\n",
        "kind: CronJob\nmetadata: {name: d}\nspec:\n  jobTemplate:\n",
        "kind: CronJob\nmetadata: {name: d}\nspec:\n  jobTemplate:\n    spec:\n",
        "kind: CronJob\nmetadata: {name: d}\n",
        "kind: Pod\nmetadata: {name: d}\n",
        "kind: Pod\nmetadata: {name: d}\nspec:\n  containers:\n",
        "kind: Pod\nmetadata: {name: d}\nspec:\n  containers:\n    - name: c\n      env:\n",
        "kind: ReplicationController\nmetadata: {name: d}\nspec:\n  selector:\n",
        "kind: ReplicaSet\nmetadata: {name: d}\nspec:\n  selector:\n",
        "kind: Deployment\nmetadata: {name: d}\nspec:\n  template:\n",
    ],
)
def test_null_parts_of_a_workload_are_empty(tmp_path, manifest):
    (tmp_path / "resource.yaml").write_text(manifest, encoding="utf-8")

    graph = parse_k8s_manifests(str(tmp_path))

    assert _types(graph) == {
        "workload:default:d": NodeType.WORKLOAD,
        "identity:sa:default:default": NodeType.IDENTITY,
    }
    assert _gaps(graph) == []


@pytest.mark.parametrize(
    "manifest",
    [
        "kind: StatefulSet\nmetadata: {name: d}\nspec:\n  template: text\n",
        "kind: StatefulSet\nmetadata: {name: d}\nspec:\n  template:\n    spec: [a]\n",
        "kind: DaemonSet\nmetadata: {name: d}\nspec:\n  template:\n    metadata: text\n",
        "kind: Job\nmetadata: {name: d}\nspec:\n  template:\n    spec:\n"
        "      containers: [text]\n",
        "kind: CronJob\nmetadata: {name: d}\nspec:\n  jobTemplate: [a]\n",
        "kind: CronJob\nmetadata: {name: d}\nspec:\n  jobTemplate:\n    spec: text\n",
        "kind: Pod\nmetadata: {name: d}\nspec: text\n",
        "kind: Pod\nmetadata: {name: d}\nspec:\n  containers: [text]\n",
        "kind: Pod\nmetadata: {name: d}\nspec:\n  containers:\n    - env: [text]\n",
        "kind: ReplicaSet\nmetadata: {name: d}\nspec:\n  selector: text\n",
        "kind: ReplicaSet\nmetadata: {name: d}\nspec:\n  selector:\n"
        "    matchLabels: text\n",
        "kind: ReplicationController\nmetadata: {name: d}\nspec:\n  selector: text\n",
        "kind: Pod\nmetadata: {name: [a]}\n",
        "kind: StatefulSet\nmetadata: {name: d, namespace: [a]}\n",
    ],
)
def test_invalid_workload_shape_names_the_manifest(tmp_path, manifest):
    (tmp_path / "broken.yaml").write_text(manifest, encoding="utf-8")

    with pytest.raises(ValueError, match="broken.yaml: invalid Kubernetes resource"):
        parse_k8s_manifests(str(tmp_path))
