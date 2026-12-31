"""Network policies that the scan does not evaluate.

Kubernetes NetworkPolicy is not the only resource that decides which traffic
a pod accepts. An AdminNetworkPolicy is decided before any NetworkPolicy, and
the policies of Cilium, Calico, and Antrea can allow what a NetworkPolicy
would drop. Where the scan does not evaluate one, it says that it holds it
and stops calling the workloads in its reach isolated.

The cluster-wide kinds of policy.networking.k8s.io are evaluated in some
versions, see test_cluster_network_policy.py. A resource of one of those
kinds in any other group is one of these.
"""

import pytest
import yaml

from boundarydiff.diff.diff import compute_diff
from boundarydiff.diff.risk import assess_diff_risk
from boundarydiff.parsers.k8s import parse_k8s_manifests

UNMODELED = "k8s.resource_kind_unmodeled"
# Cluster-scoped kinds, with a group that serves each.
CLUSTER_WIDE = {
    "AdminNetworkPolicy": "policy.example.io/v1alpha1",
    "BaselineAdminNetworkPolicy": "policy.example.io/v1alpha1",
    "ClusterNetworkPolicy": "crd.antrea.io/v1beta1",
    "CiliumClusterwideNetworkPolicy": "cilium.io/v2",
    "GlobalNetworkPolicy": "projectcalico.org/v3",
}
# Kinds that belong to a namespace. NetworkPolicy is one in any group but the
# built-in ones.
NAMESPACED = [
    ("CiliumNetworkPolicy", "cilium.io/v2"),
    ("NetworkPolicy", "projectcalico.org/v3"),
    ("NetworkPolicy", "crd.antrea.io/v1beta1"),
]
EVERY = [*CLUSTER_WIDE.items(), *NAMESPACED]
ISOLATED = {"ingress": "isolated", "egress": "isolated"}
UNKNOWN = {"ingress": "unknown", "egress": "unknown"}
OPEN = {"ingress": "unrestricted", "egress": "unrestricted"}


def _workload(namespace="shop", name="web", **pod_fields):
    return {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": name, "namespace": namespace},
        "spec": {
            "template": {
                "metadata": {"labels": {"app": name}},
                "spec": {
                    "containers": [{"name": "c", "image": "example.invalid/c:1"}],
                    **pod_fields,
                },
            }
        },
    }


def _deny(namespace="shop", types=("Ingress", "Egress")):
    return {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": "deny", "namespace": namespace},
        "spec": {"podSelector": {}, "policyTypes": list(types)},
    }


def _other(kind, api, namespace="shop", name="other"):
    metadata = {"name": name}
    if kind not in CLUSTER_WIDE:
        metadata["namespace"] = namespace
    doc = {"kind": kind, "metadata": metadata, "spec": {"ingress": [{"x": 1}]}}
    return doc if api is None else {"apiVersion": api, **doc}


def _scan(tmp_path, *docs):
    (tmp_path / "app.yaml").write_text(yaml.safe_dump_all(docs), encoding="utf-8")
    return parse_k8s_manifests(str(tmp_path))


def _isolation(graph):
    return {
        node.id: node.metadata["network_isolation"]
        for node in graph.nodes
        if "network_isolation" in node.metadata
    }


def _gaps(graph):
    return [(gap.code, gap.resource, gap.message) for gap in graph.coverage.gaps]


@pytest.mark.parametrize(("kind", "api"), EVERY)
def test_policy_of_another_kind_is_a_gap_that_names_its_group(tmp_path, kind, api):
    graph = _scan(tmp_path, _other(kind, api))

    group = api.split("/")[0]
    assert _gaps(graph) == [
        (UNMODELED, "other", f"Resource kind {kind} of {group} is not modeled")
    ]
    (node,) = graph.nodes
    assert node.id.startswith(f"boundary:unevaluated_policy:{kind}.{group}:")
    assert graph.edges == []
    assert graph.coverage.inputs == ("app.yaml",)


@pytest.mark.parametrize("kind", [*CLUSTER_WIDE, "CiliumNetworkPolicy"])
def test_policy_kind_is_a_gap_in_any_group(tmp_path, kind):
    graph = _scan(tmp_path, _other(kind, "example.invalid/v1"))

    assert _gaps(graph) == [
        (UNMODELED, "other", f"Resource kind {kind} of example.invalid is not modeled")
    ]


@pytest.mark.parametrize("kind", [*CLUSTER_WIDE, "CiliumNetworkPolicy"])
def test_policy_kind_without_a_version_is_a_gap_without_a_group(tmp_path, kind):
    graph = _scan(tmp_path, _other(kind, None))

    assert _gaps(graph) == [
        (UNMODELED, "other", f"Resource kind {kind} is not modeled")
    ]


def test_upstream_policy_of_another_version_is_a_gap_that_names_it(tmp_path):
    graph = _scan(
        tmp_path, _other("ClusterNetworkPolicy", "policy.networking.k8s.io/v1alpha1")
    )

    assert [message for _, _, message in _gaps(graph)] == [
        "Resource kind ClusterNetworkPolicy of policy.networking.k8s.io is not "
        "modeled in version v1alpha1"
    ]


@pytest.mark.parametrize(("kind", "api"), EVERY)
def test_isolated_workload_in_reach_of_the_policy_is_unknown(tmp_path, kind, api):
    graph = _scan(tmp_path, _workload(), _deny(), _other(kind, api))

    assert _isolation(graph) == {"workload:shop:web": UNKNOWN}


@pytest.mark.parametrize(("kind", "api"), EVERY)
def test_workload_that_no_policy_selects_stays_unrestricted(tmp_path, kind, api):
    graph = _scan(tmp_path, _workload(), _other(kind, api))

    assert _isolation(graph) == {"workload:shop:web": OPEN}


@pytest.mark.parametrize(("kind", "api"), EVERY)
@pytest.mark.parametrize(
    ("types", "expected"),
    [
        (("Ingress",), {"ingress": "unknown", "egress": "unrestricted"}),
        (("Egress",), {"ingress": "unrestricted", "egress": "unknown"}),
    ],
)
def test_only_an_isolated_direction_becomes_unknown(
    tmp_path, kind, api, types, expected
):
    graph = _scan(tmp_path, _workload(), _deny(types=types), _other(kind, api))

    assert _isolation(graph) == {"workload:shop:web": expected}


@pytest.mark.parametrize(("kind", "api"), CLUSTER_WIDE.items())
def test_cluster_wide_policy_reaches_every_namespace(tmp_path, kind, api):
    graph = _scan(
        tmp_path,
        _workload("shop"),
        _deny("shop"),
        _workload("bank"),
        _deny("bank"),
        _other(kind, api),
    )

    assert _isolation(graph) == {
        "workload:shop:web": UNKNOWN,
        "workload:bank:web": UNKNOWN,
    }


@pytest.mark.parametrize(("kind", "api"), CLUSTER_WIDE.items())
def test_namespace_on_a_cluster_wide_policy_does_not_narrow_it(tmp_path, kind, api):
    policy = _other(kind, api)
    policy["metadata"]["namespace"] = "bank"

    graph = _scan(tmp_path, _workload("shop"), _deny("shop"), policy)

    assert _isolation(graph) == {"workload:shop:web": UNKNOWN}


@pytest.mark.parametrize(("kind", "api"), NAMESPACED)
def test_namespaced_policy_reaches_its_namespace_only(tmp_path, kind, api):
    graph = _scan(
        tmp_path,
        _workload("shop"),
        _deny("shop"),
        _workload("bank"),
        _deny("bank"),
        _other(kind, api, namespace="bank"),
    )

    assert _isolation(graph) == {
        "workload:shop:web": ISOLATED,
        "workload:bank:web": UNKNOWN,
    }


@pytest.mark.parametrize(("kind", "api"), NAMESPACED)
@pytest.mark.parametrize("metadata", [{"name": "other"}, None, {"namespace": None}])
def test_namespaced_policy_without_a_namespace_is_in_default(
    tmp_path, kind, api, metadata
):
    policy = {"apiVersion": api, "kind": kind, "metadata": metadata}

    graph = _scan(
        tmp_path,
        _workload("default"),
        _deny("default"),
        _workload("shop"),
        _deny("shop"),
        policy,
    )

    assert _isolation(graph) == {
        "workload:default:web": UNKNOWN,
        "workload:shop:web": ISOLATED,
    }


@pytest.mark.parametrize(("kind", "api"), NAMESPACED)
@pytest.mark.parametrize("namespace", [["shop"], {"a": 1}, 7])
def test_namespace_that_is_not_text_reaches_every_workload(
    tmp_path, kind, api, namespace
):
    policy = {"apiVersion": api, "kind": kind, "metadata": {"namespace": namespace}}

    graph = _scan(
        tmp_path,
        _workload("shop"),
        _deny("shop"),
        _workload("bank"),
        _deny("bank"),
        policy,
    )

    assert _isolation(graph) == {
        "workload:shop:web": UNKNOWN,
        "workload:bank:web": UNKNOWN,
    }


@pytest.mark.parametrize(("kind", "api"), NAMESPACED)
@pytest.mark.parametrize("metadata", [["a"], "text", 7])
def test_metadata_that_is_not_a_mapping_reaches_every_workload(
    tmp_path, kind, api, metadata
):
    policy = {"apiVersion": api, "kind": kind, "metadata": metadata}

    graph = _scan(tmp_path, _workload("shop"), _deny("shop"), policy)

    assert _isolation(graph) == {"workload:shop:web": UNKNOWN}
    assert [code for code, _, _ in _gaps(graph)] == [UNMODELED]


def test_built_in_network_policy_leaves_the_state_isolated(tmp_path):
    graph = _scan(tmp_path, _workload(), _deny())

    assert _isolation(graph) == {"workload:shop:web": ISOLATED}
    assert _gaps(graph) == []


@pytest.mark.parametrize(
    "api", ["extensions/v1beta1", "networking.k8s.io/v1beta1", None]
)
def test_network_policy_of_a_built_in_group_is_evaluated(tmp_path, api):
    policy = _deny()
    del policy["apiVersion"]
    if api is not None:
        policy = {"apiVersion": api, **policy}

    graph = _scan(tmp_path, _workload(), policy)

    assert _isolation(graph) == {"workload:shop:web": ISOLATED}
    assert _gaps(graph) == []


@pytest.mark.parametrize(
    ("kind", "api"),
    [
        ("Role", "example.invalid/v1"),
        ("Service", "serving.knative.dev/v1"),
        ("Ingress", "example.invalid/v1"),
        ("XListenerSet", "gateway.networking.x-k8s.io/v1alpha1"),
        ("Rollout", "argoproj.io/v1alpha1"),
    ],
)
def test_other_unmodeled_kinds_leave_isolation_alone(tmp_path, kind, api):
    other = {
        "apiVersion": api,
        "kind": kind,
        "metadata": {"name": "other", "namespace": "shop"},
    }

    graph = _scan(tmp_path, _workload(), _deny(), other)

    assert _isolation(graph)["workload:shop:web"] == ISOLATED
    assert [code for code, _, _ in _gaps(graph)] == [UNMODELED]


@pytest.mark.parametrize(
    "kind",
    [
        "CiliumEgressGatewayPolicy",
        "GlobalNetworkSet",
        "NetworkSet",
        "StagedNetworkPolicy",
        "adminnetworkpolicy",
        "CiliumNetworkPolicyList",
    ],
)
def test_kind_with_a_similar_name_is_not_a_policy(tmp_path, kind):
    other = {
        "apiVersion": "example.invalid/v1",
        "kind": kind,
        "metadata": {"name": "other", "namespace": "shop"},
    }

    graph = _scan(tmp_path, _workload(), _deny(), other)

    assert _isolation(graph) == {"workload:shop:web": ISOLATED}
    assert _gaps(graph) == []


def test_state_that_is_already_unknown_stays_unknown(tmp_path):
    workload = _workload()
    del workload["spec"]["template"]["metadata"]["labels"]
    policy = _deny()
    policy["spec"]["podSelector"] = {"matchLabels": {"app": "web"}}

    with pytest.warns(UserWarning):
        graph = _scan(
            tmp_path, workload, policy, _other("CiliumNetworkPolicy", "cilium.io/v2")
        )

    assert _isolation(graph) == {"workload:shop:web": UNKNOWN}


def test_host_network_and_a_policy_of_another_kind_are_unknown_once(tmp_path):
    graph = _scan(
        tmp_path,
        _workload(hostNetwork=True),
        _deny(),
        _other("AdminNetworkPolicy", "policy.networking.k8s.io/v1alpha1"),
    )

    assert _isolation(graph) == {"workload:shop:web": UNKNOWN}


def test_each_policy_is_a_gap_of_its_own(tmp_path):
    graph = _scan(
        tmp_path,
        _other("CiliumNetworkPolicy", "cilium.io/v2", name="a"),
        _other("CiliumNetworkPolicy", "cilium.io/v2", name="b"),
        _other("AdminNetworkPolicy", "policy.networking.k8s.io/v1alpha2", name="c"),
    )

    assert [resource for _, resource, _ in _gaps(graph)] == ["a", "b", "c"]


def test_policy_in_another_file_reaches_the_workload(tmp_path):
    (tmp_path / "a-policy.yaml").write_text(
        yaml.safe_dump(_other("CiliumNetworkPolicy", "cilium.io/v2")), encoding="utf-8"
    )
    (tmp_path / "b-app.yaml").write_text(
        yaml.safe_dump_all([_workload(), _deny()]), encoding="utf-8"
    )

    graph = parse_k8s_manifests(str(tmp_path))

    assert _isolation(graph) == {"workload:shop:web": UNKNOWN}
    assert graph.coverage.inputs == ("a-policy.yaml", "b-app.yaml")


def _risk(tmp_path, base_docs, head_docs):
    graphs = []
    for side, docs in (("base", base_docs), ("head", head_docs)):
        (tmp_path / side).mkdir(parents=True)
        graphs.append(_scan(tmp_path / side, *docs))
    diff = compute_diff(*graphs)
    risk = assess_diff_risk(diff, head_graph=graphs[1])
    return {finding["id"]: finding for finding in risk["findings"]}


def test_adding_a_cluster_wide_policy_over_an_isolated_workload_is_a_finding(tmp_path):
    base = [_workload(), _deny()]
    policy = _other("AdminNetworkPolicy", "policy.networking.k8s.io/v1alpha1")

    findings = _risk(tmp_path, base, [*base, policy])

    finding = findings["workload:shop:web"]
    assert (finding["score"], finding["severity"]) == (10, "critical")
    assert finding["signals"] == [
        "node_type=workload",
        "network_isolation_removed=ingress",
        "network_isolation_removed=egress",
        # What a Deny of such a policy covers is not known either.
        "changed=cluster_network_deny",
        "changed=network_isolation",
    ]


def test_adding_a_namespaced_policy_over_ingress_isolation_is_a_high_finding(tmp_path):
    base = [_workload(), _deny(types=("Ingress",))]
    policy = _other("CiliumNetworkPolicy", "cilium.io/v2")

    findings = _risk(tmp_path, base, [*base, policy])

    finding = findings["workload:shop:web"]
    assert (finding["score"], finding["severity"]) == (7, "high")
    assert finding["signals"] == [
        "node_type=workload",
        "network_isolation_removed=ingress",
        "changed=network_isolation",
    ]


def test_adding_a_policy_where_nothing_is_isolated_changes_no_node(tmp_path):
    base = [_workload()]
    policy = _other("CiliumNetworkPolicy", "cilium.io/v2")

    findings = _risk(tmp_path, base, [*base, policy])

    assert findings == {}


def test_adding_a_policy_in_another_namespace_changes_no_node(tmp_path):
    base = [_workload(), _deny()]
    policy = _other("CiliumNetworkPolicy", "cilium.io/v2", namespace="bank")

    findings = _risk(tmp_path, base, [*base, policy])

    assert findings == {}
