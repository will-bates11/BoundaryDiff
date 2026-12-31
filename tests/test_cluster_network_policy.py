"""The cluster-wide policies of the Kubernetes network policy API.

AdminNetworkPolicy and BaselineAdminNetworkPolicy (v1alpha1) and
ClusterNetworkPolicy (v1alpha2, v1beta1) of policy.networking.k8s.io are
decided around NetworkPolicy: the admin tier before it, and the baseline tier
only for a pod that no NetworkPolicy selects. An Allow rule of the admin tier
is a relationship that no NetworkPolicy can take away, and a Deny rule takes
away what a NetworkPolicy allows.
"""

import copy

import pytest
import yaml
from typer.testing import CliRunner

from boundarydiff.cli import app
from boundarydiff.diff.diff import compute_diff
from boundarydiff.parsers.k8s import parse_k8s_manifests

# Each diagnostic of a policy is also a warning. The tests read the coverage
# gap, and two of them the warning itself.
pytestmark = pytest.mark.filterwarnings("ignore:.*NetworkPolicy .*:UserWarning")

GROUP = "policy.networking.k8s.io"
NAME_LABEL = "kubernetes.io/metadata.name"
UNRESOLVED = "k8s.network_policy_unresolved"
UNMODELED = "k8s.resource_kind_unmodeled"
GENERATIONS = ["anp", "cnp", "cnp-beta"]
KINDS = {
    "anp": "AdminNetworkPolicy",
    "cnp": "ClusterNetworkPolicy",
    "cnp-beta": "ClusterNetworkPolicy",
}
VERSIONS = {"anp": "v1alpha1", "cnp": "v1alpha2", "cnp-beta": "v1beta1"}
ALLOW, DENY, PASS = "allow", "deny", "pass"
EVERY_POD = {"namespaces": {}}
# No Namespace manifest shows whether a namespace carries this label.
MAYBE = {"namespaces": {"matchLabels": {"team": "ops"}}}
WEB = "workload:shop:web"
PROBE = "workload:monitoring:probe"
API = "workload:shop:api"


def _in(namespace):
    return {"namespaces": {"matchLabels": {NAME_LABEL: namespace}}}


def _pods(namespace, name):
    return {
        "pods": {
            "namespaceSelector": {"matchLabels": {NAME_LABEL: namespace}},
            "podSelector": {"matchLabels": {"app": name}},
        }
    }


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


WORKLOADS = [_workload(), _workload("monitoring", "probe")]


def _network_policy(ingress=None, egress=None, namespace="shop", name="deny"):
    """A NetworkPolicy that selects every pod of its namespace."""
    spec = {"podSelector": {}, "policyTypes": []}
    if ingress is not None:
        spec["policyTypes"].append("Ingress")
        spec["ingress"] = ingress
    if egress is not None:
        spec["policyTypes"].append("Egress")
        spec["egress"] = egress
    return {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": name, "namespace": namespace},
        "spec": spec,
    }


def _from_monitoring():
    """NetworkPolicy peers: the pods of the monitoring namespace."""
    return [{"namespaceSelector": {"matchLabels": {NAME_LABEL: "monitoring"}}}]


def _rule(generation, direction, action, peers, ports=None):
    """A rule in the shape of its API version. ports are TCP port numbers."""
    rule = {"from" if direction == "ingress" else "to": list(peers)}
    if generation == "anp":
        rule["action"] = {ALLOW: "Allow", DENY: "Deny", PASS: "Pass"}[action]
        if ports is not None:
            rule["ports"] = [
                {"portNumber": {"protocol": "TCP", "port": port}} for port in ports
            ]
    else:
        rule["action"] = {ALLOW: "Accept", DENY: "Deny", PASS: "Pass"}[action]
        if ports is not None:
            rule["protocols"] = [
                {"tcp": {"destinationPort": {"number": port}}} for port in ports
            ]
    return rule


def _policy(
    generation,
    ingress=(),
    egress=(),
    name="admin",
    priority=10,
    subject=None,
    tier="Admin",
):
    """A policy of the admin tier, or of the baseline tier, whose rules are
    (action, peers) or (action, peers, ports). Its subject is the pods of the
    shop namespace unless another is given."""
    spec = {"subject": _in("shop") if subject is None else subject}
    for direction, rules in (("ingress", ingress), ("egress", egress)):
        if rules:
            spec[direction] = [_rule(generation, direction, *rule) for rule in rules]
    kind = KINDS[generation]
    if generation == "anp":
        if tier == "Baseline":
            kind, name = "BaselineAdminNetworkPolicy", "default"
        else:
            spec["priority"] = priority
    else:
        spec["tier"] = tier
        spec["priority"] = priority
    return {
        "apiVersion": f"{GROUP}/{VERSIONS[generation]}",
        "kind": kind,
        "metadata": {"name": name},
        "spec": spec,
    }


def _scan(tmp_path, *docs):
    tmp_path.mkdir(parents=True, exist_ok=True)
    (tmp_path / "app.yaml").write_text(yaml.safe_dump_all(list(docs)), encoding="utf-8")
    return parse_k8s_manifests(str(tmp_path))


def _relationships(graph):
    """(kind of the policy, from, to, direction) of each network rule."""
    return sorted(
        (edge.reason.split(" ")[0], edge.from_node, edge.to_node, edge.network_rule)
        for edge in graph.edges
        if edge.network_rule is not None
    )


def _isolation(graph, node_id=WEB):
    (node,) = [node for node in graph.nodes if node.id == node_id]
    return node.metadata["network_isolation"]


def _gaps(graph):
    return [(gap.code, gap.resource, gap.message) for gap in graph.coverage.gaps]


def _admitted(generation, source=PROBE, target=WEB, direction="ingress"):
    return (KINDS[generation], source, target, direction)


# The reproduction of the issue


@pytest.mark.parametrize("generation", GENERATIONS)
def test_allow_over_an_isolated_workload_is_a_relationship(tmp_path, generation):
    graph = _scan(
        tmp_path,
        *WORKLOADS,
        _network_policy(ingress=[]),
        _policy(generation, ingress=[(ALLOW, [_in("monitoring")])]),
    )

    assert _relationships(graph) == [_admitted(generation)]
    assert _isolation(graph) == {"ingress": "isolated", "egress": "unrestricted"}
    assert _gaps(graph) == []
    (edge,) = [edge for edge in graph.edges if edge.network_rule is not None]
    kind = KINDS[generation]
    assert edge.reason == f"{kind} ingress on all ports with peer selected workload"
    assert (edge.exposure.state.value, edge.exposure.basis) == (
        "private",
        f"{kind} selects cluster workloads",
    )
    assert [(item.file, item.resource_name) for item in edge.evidence] == [
        ("app.yaml", "admin")
    ]


def test_namespace_without_a_modeled_workload_is_a_peer_of_its_own(tmp_path):
    """As for a NetworkPolicy, a peer that selects no workload of the scan is
    a node that stands for its pods."""
    graph = _scan(
        tmp_path,
        _workload(),
        _network_policy(ingress=[]),
        _policy("anp", ingress=[(ALLOW, [_in("monitoring")])]),
    )

    assert _relationships(graph) == [
        _admitted("anp", source="endpoint:namespace:monitoring")
    ]
    assert _isolation(graph)["ingress"] == "isolated"
    assert _gaps(graph) == []


@pytest.mark.parametrize("generation", GENERATIONS)
def test_allow_is_a_relationship_of_a_workload_that_nothing_isolates(
    tmp_path, generation
):
    graph = _scan(
        tmp_path,
        *WORKLOADS,
        _policy(generation, ingress=[(ALLOW, [_in("monitoring")])]),
    )

    assert _relationships(graph) == [_admitted(generation)]
    assert _isolation(graph) == {"ingress": "unrestricted", "egress": "unrestricted"}
    assert _gaps(graph) == []


def test_ports_of_a_rule_are_named_in_the_reason(tmp_path):
    anp = _policy("anp", ingress=[(ALLOW, [_in("monitoring")])])
    anp["spec"]["ingress"][0]["ports"] = [
        {"portNumber": {"protocol": "UDP", "port": 53}},
        {"portRange": {"protocol": "TCP", "start": 8000, "end": 8080}},
        {"namedPort": "metrics"},
        {"portNumber": {"port": 443}},
    ]
    cnp = _policy("cnp", ingress=[(ALLOW, [_in("monitoring")])])
    cnp["spec"]["ingress"][0]["protocols"] = [
        {"udp": {"destinationPort": {"number": 53}}},
        {"tcp": {"destinationPort": {"range": {"start": 8000, "end": 8080}}}},
        {"destinationNamedPort": "metrics"},
        {"sctp": {"destinationPort": {"number": 443}}},
    ]

    reasons = [
        [
            edge.reason
            for edge in _scan(tmp_path / name, *WORKLOADS, policy).edges
            if edge.network_rule is not None
        ]
        for name, policy in (("anp", anp), ("cnp", cnp))
    ]

    assert reasons == [
        [
            "AdminNetworkPolicy ingress on TCP 443, TCP 8000-8080, UDP 53, "
            "named metrics with peer selected workload"
        ],
        [
            "ClusterNetworkPolicy ingress on SCTP 443, TCP 8000-8080, UDP 53, "
            "named metrics with peer selected workload"
        ],
    ]


# The subject and the peers


def test_subject_selects_by_namespace(tmp_path):
    docs = [*WORKLOADS, _workload("pay", "ledger")]
    policy = _policy("anp", subject=_in("pay"), ingress=[(ALLOW, [_in("monitoring")])])

    graph = _scan(tmp_path, *docs, policy)

    assert _relationships(graph) == [_admitted("anp", target="workload:pay:ledger")]


def test_subject_selects_pods_in_namespaces(tmp_path):
    docs = [*WORKLOADS, _workload(name="api"), _workload("pay", "web")]
    policy = _policy(
        "anp", subject=_pods("shop", "web"), ingress=[(ALLOW, [_in("monitoring")])]
    )

    graph = _scan(tmp_path, *docs, policy)

    assert _relationships(graph) == [_admitted("anp")]


def test_peer_selects_pods_in_namespaces(tmp_path):
    docs = [*WORKLOADS, _workload("monitoring", "other")]
    policy = _policy(
        "anp", subject=_in("shop"), ingress=[(ALLOW, [_pods("monitoring", "probe")])]
    )

    graph = _scan(tmp_path, *docs, policy)

    assert _relationships(graph) == [_admitted("anp")]


def test_cluster_network_policy_pods_can_leave_the_namespaces_out(tmp_path):
    """Its namespaceSelector is optional, and stands for every namespace."""
    docs = [*WORKLOADS, _workload("pay", "web")]
    subject = {"pods": {"podSelector": {"matchLabels": {"app": "web"}}}}
    peers = [{"pods": {"podSelector": {"matchLabels": {"app": "probe"}}}}]
    policy = _policy("cnp", subject=subject, ingress=[(ALLOW, peers)])

    graph = _scan(tmp_path, *docs, policy)

    assert _relationships(graph) == [
        _admitted("cnp", target="workload:pay:web"),
        _admitted("cnp"),
    ]
    assert _gaps(graph) == []


def test_workload_with_labels_that_are_no_mapping_may_be_selected(tmp_path):
    workload = _workload()
    workload["spec"]["template"]["metadata"]["labels"] = ["app"]
    policy = _policy("anp", ingress=[(ALLOW, [_in("monitoring")])])

    graph = _scan(tmp_path, workload, _workload("monitoring", "probe"), policy)

    assert _relationships(graph) == []
    assert _gaps(graph) == [
        (
            UNRESOLVED,
            "admin",
            "subject selector has incomplete namespace or pod labels",
        ),
        (UNRESOLVED, "admin", "subject selector matched no modeled workloads"),
    ]


def test_peer_of_every_pod_is_every_workload_of_the_scan(tmp_path):
    policy = _policy("anp", subject=_in("shop"), ingress=[(ALLOW, [EVERY_POD])])

    graph = _scan(tmp_path, *WORKLOADS, policy)

    assert _relationships(graph) == [
        _admitted("anp"),
        _admitted("anp", source=WEB),
    ]


def test_namespace_labels_are_read_from_the_namespace(tmp_path):
    namespaces = [
        {
            "apiVersion": "v1",
            "kind": "Namespace",
            "metadata": {"name": name, "labels": {"team": team}},
        }
        for name, team in (("monitoring", "ops"), ("shop", "retail"))
    ]
    peers = [{"namespaces": {"matchLabels": {"team": "ops"}}}]
    policy = _policy("anp", subject=_in("shop"), ingress=[(ALLOW, peers)])

    graph = _scan(tmp_path, *WORKLOADS, *namespaces, policy)

    assert _relationships(graph) == [_admitted("anp")]
    assert _gaps(graph) == []


def test_every_peer_of_a_rule_is_read(tmp_path):
    policy = _policy("anp", ingress=[(ALLOW, [_in("pay"), _in("monitoring")])])

    assert _relationships(_scan(tmp_path, *WORKLOADS, policy)) == [
        # No workload of the scan is in pay.
        _admitted("anp", source="endpoint:namespace:pay"),
        _admitted("anp"),
    ]


# The order of the rules and of the policies


@pytest.mark.parametrize("generation", GENERATIONS)
@pytest.mark.parametrize("first", [DENY, PASS])
def test_rule_before_an_allow_decides(tmp_path, generation, first):
    peers = [_in("monitoring")]
    policy = _policy(generation, ingress=[(first, peers), (ALLOW, peers)])

    assert _relationships(_scan(tmp_path, *WORKLOADS, policy)) == []


@pytest.mark.parametrize("generation", GENERATIONS)
@pytest.mark.parametrize("later", [DENY, PASS])
def test_rule_after_an_allow_does_not_decide(tmp_path, generation, later):
    peers = [_in("monitoring")]
    policy = _policy(generation, ingress=[(ALLOW, peers), (later, peers)])

    assert _relationships(_scan(tmp_path, *WORKLOADS, policy)) == [
        _admitted(generation)
    ]


def test_earlier_rule_decides_only_for_the_peers_it_names(tmp_path):
    docs = [*WORKLOADS, _workload(name="api")]
    policy = _policy(
        "anp",
        subject=_pods("shop", "web"),
        ingress=[(DENY, [_in("monitoring")]), (ALLOW, [EVERY_POD])],
    )

    graph = _scan(tmp_path, *docs, policy)

    assert _relationships(graph) == [
        _admitted("anp", source=API),
        _admitted("anp", source=WEB),
    ]


@pytest.mark.parametrize("first", [DENY, PASS])
def test_rule_for_some_ports_does_not_hide_a_later_rule(tmp_path, first):
    """Ports are named and not compared, so the later rule may still apply."""
    peers = [_in("monitoring")]
    policy = _policy("anp", ingress=[(first, peers, [80]), (ALLOW, peers)])

    assert _relationships(_scan(tmp_path, *WORKLOADS, policy)) == [_admitted("anp")]


@pytest.mark.parametrize("generation", GENERATIONS)
@pytest.mark.parametrize(
    ("deny", "allow", "expected"), [(5, 10, False), (10, 5, True), (0, 1000, False)]
)
def test_policy_with_the_lower_priority_number_is_decided_first(
    tmp_path, generation, deny, allow, expected
):
    peers = [_in("monitoring")]
    policies = [
        _policy(generation, name="allow", priority=allow, ingress=[(ALLOW, peers)]),
        _policy(generation, name="deny", priority=deny, ingress=[(DENY, peers)]),
    ]

    for order, docs in (("a", policies), ("b", policies[::-1])):
        graph = _scan(tmp_path / order, *WORKLOADS, *docs)
        assert _relationships(graph) == ([_admitted(generation)] if expected else [])
        assert _gaps(graph) == []


def test_policies_of_one_priority_can_be_applied_in_either_order(tmp_path):
    """The API leaves the order open, so the Allow may be the one applied."""
    peers = [_in("monitoring")]
    policies = [
        _policy("anp", name="allow", ingress=[(ALLOW, peers)]),
        _policy("anp", name="deny", ingress=[(DENY, peers)]),
    ]

    for order, docs in (("a", policies), ("b", policies[::-1])):
        graph = _scan(
            tmp_path / order,
            *WORKLOADS,
            _network_policy(ingress=[{"from": _from_monitoring()}]),
            *docs,
        )
        assert _relationships(graph) == [
            _admitted("anp"),
            ("NetworkPolicy", PROBE, WEB, "ingress"),
        ]


def test_policies_of_one_priority_decide_for_those_after_them(tmp_path):
    """Whichever of the two is applied first, a peer that one of them
    decides does not reach a policy of a later priority."""
    peers = [_in("monitoring")]
    policies = [
        _policy("anp", name="a", ingress=[(PASS, peers)]),
        _policy("anp", name="b", ingress=[(DENY, [_in("pay")])]),
        _policy("anp", name="late", priority=20, ingress=[(ALLOW, peers)]),
    ]

    assert _relationships(_scan(tmp_path, *WORKLOADS, *policies)) == []


def test_tiers_are_ordered_before_priorities(tmp_path):
    """A baseline policy with a lower number is still decided last."""
    peers = [_in("monitoring")]
    policies = [
        _policy(
            "cnp", name="base", tier="Baseline", priority=0, ingress=[(DENY, peers)]
        ),
        _policy("cnp", name="admin", priority=1000, ingress=[(ALLOW, peers)]),
    ]

    assert _relationships(_scan(tmp_path, *WORKLOADS, *policies)) == [_admitted("cnp")]


# What a Deny takes away from a NetworkPolicy


@pytest.mark.parametrize("generation", GENERATIONS)
def test_deny_takes_away_what_a_network_policy_allows(tmp_path, generation):
    docs = [*WORKLOADS, _network_policy(ingress=[{"from": _from_monitoring()}])]
    allowed = _scan(tmp_path / "before", *docs)
    denied = _scan(
        tmp_path / "after",
        *docs,
        _policy(generation, ingress=[(DENY, [_in("monitoring")])]),
    )

    assert _relationships(allowed) == [("NetworkPolicy", PROBE, WEB, "ingress")]
    assert _relationships(denied) == []
    assert _isolation(denied)["ingress"] == "isolated"
    assert _gaps(denied) == []


@pytest.mark.parametrize("action", [PASS, ALLOW])
def test_other_actions_leave_the_network_policy_relationship(tmp_path, action):
    graph = _scan(
        tmp_path,
        *WORKLOADS,
        _network_policy(ingress=[{"from": _from_monitoring()}]),
        _policy("anp", ingress=[(action, [_in("monitoring")])]),
    )

    expected = [("NetworkPolicy", PROBE, WEB, "ingress")]
    if action == ALLOW:
        expected.insert(0, _admitted("anp"))
    assert _relationships(graph) == expected


def test_deny_for_some_ports_takes_nothing_away(tmp_path):
    graph = _scan(
        tmp_path,
        *WORKLOADS,
        _network_policy(ingress=[{"from": _from_monitoring()}]),
        _policy("anp", ingress=[(DENY, [_in("monitoring")], [80])]),
    )

    assert _relationships(graph) == [("NetworkPolicy", PROBE, WEB, "ingress")]


@pytest.mark.parametrize("first", [ALLOW, PASS])
def test_deny_after_another_rule_for_the_peer_takes_nothing_away(tmp_path, first):
    peers = [_in("monitoring")]
    graph = _scan(
        tmp_path,
        *WORKLOADS,
        _network_policy(ingress=[{"from": _from_monitoring()}]),
        _policy("anp", ingress=[(first, peers), (DENY, peers)]),
    )

    assert ("NetworkPolicy", PROBE, WEB, "ingress") in _relationships(graph)


def test_deny_after_a_pass_for_some_ports_takes_nothing_away(tmp_path):
    """A NetworkPolicy still decides for the ports that were passed on."""
    peers = [_in("monitoring")]
    graph = _scan(
        tmp_path,
        *WORKLOADS,
        _network_policy(ingress=[{"from": _from_monitoring()}]),
        _policy("anp", ingress=[(PASS, peers, [80]), (DENY, peers)]),
    )

    assert _relationships(graph) == [("NetworkPolicy", PROBE, WEB, "ingress")]


def test_deny_after_a_pass_of_an_earlier_policy_takes_nothing_away(tmp_path):
    peers = [_in("monitoring")]
    graph = _scan(
        tmp_path,
        *WORKLOADS,
        _network_policy(ingress=[{"from": _from_monitoring()}]),
        _policy("anp", name="first", priority=1, ingress=[(PASS, peers, [80])]),
        _policy("anp", name="second", ingress=[(DENY, peers)]),
    )

    assert _relationships(graph) == [("NetworkPolicy", PROBE, WEB, "ingress")]


def test_deny_takes_away_only_from_the_peers_and_subjects_it_names(tmp_path):
    docs = [
        *WORKLOADS,
        _workload(name="api"),
        _network_policy(ingress=[{"from": [{"namespaceSelector": {}}]}]),
        _policy(
            "anp", subject=_pods("shop", "web"), ingress=[(DENY, [_in("monitoring")])]
        ),
    ]

    relationships = _relationships(_scan(tmp_path, *docs))

    assert ("NetworkPolicy", PROBE, WEB, "ingress") not in relationships
    assert ("NetworkPolicy", PROBE, API, "ingress") in relationships
    assert ("NetworkPolicy", API, WEB, "ingress") in relationships


def test_deny_of_ingress_leaves_the_egress_of_the_peer(tmp_path):
    """Each direction is the rule of one side, and they are not combined."""
    graph = _scan(
        tmp_path,
        *WORKLOADS,
        _network_policy(
            egress=[{"to": [{"namespaceSelector": {}}]}],
            namespace="monitoring",
            name="out",
        ),
        _policy("anp", subject=_in("shop"), ingress=[(DENY, [_in("monitoring")])]),
    )

    assert ("NetworkPolicy", PROBE, WEB, "egress") in _relationships(graph)


def test_deny_does_not_take_away_a_relationship_of_another_source(tmp_path):
    """Its peers are pods, so an address range or any peer stays allowed."""
    rules = [{"from": [{"ipBlock": {"cidr": "10.0.0.0/8"}}]}, {}]
    graph = _scan(
        tmp_path,
        *WORKLOADS,
        _network_policy(ingress=rules),
        _policy("anp", ingress=[(DENY, [EVERY_POD])]),
    )

    assert [(source, target) for _, source, target, _ in _relationships(graph)] == [
        ("endpoint:cidr:10.0.0.0/8", WEB),
        ("endpoint:network:any", WEB),
    ]


def test_denies_of_one_priority_take_away_together(tmp_path):
    peers = [_in("monitoring")]
    graph = _scan(
        tmp_path,
        *WORKLOADS,
        _network_policy(ingress=[{"from": _from_monitoring()}]),
        _policy("anp", name="a", ingress=[(DENY, peers)]),
        _policy("anp", name="b", ingress=[(DENY, peers)]),
    )

    assert _relationships(graph) == []


# Egress


@pytest.mark.parametrize("generation", GENERATIONS)
def test_egress_allow_is_a_relationship_from_the_subject(tmp_path, generation):
    policy = _policy(
        generation, subject=_in("shop"), egress=[(ALLOW, [_in("monitoring")])]
    )

    graph = _scan(tmp_path, *WORKLOADS, policy)

    assert _relationships(graph) == [
        _admitted(generation, source=WEB, target=PROBE, direction="egress")
    ]
    (edge,) = [edge for edge in graph.edges if edge.network_rule is not None]
    assert (edge.exposure.state.value, edge.exposure.basis) == (
        "private",
        f"{KINDS[generation]} egress originates from selected workloads",
    )


@pytest.mark.parametrize("generation", GENERATIONS)
def test_egress_allow_to_networks_is_a_relationship_to_each_range(tmp_path, generation):
    peers = [{"networks": ["0.0.0.0/0", "10.1.0.0/16"]}]
    policy = _policy(generation, subject=_in("shop"), egress=[(ALLOW, peers)])

    graph = _scan(tmp_path, *WORKLOADS, policy)

    kind = KINDS[generation]
    assert _relationships(graph) == [
        (kind, WEB, "endpoint:cidr:0.0.0.0/0", "egress"),
        (kind, WEB, "endpoint:cidr:10.1.0.0/16", "egress"),
    ]
    nodes = {node.id: node.type.value for node in graph.nodes}
    assert nodes["endpoint:cidr:0.0.0.0/0"] == "endpoint"
    reasons = sorted(edge.reason for edge in graph.edges if edge.network_rule)
    assert reasons[0] == f"{kind} egress on all ports with peer 0.0.0.0/0"
    assert _gaps(graph) == []


def test_egress_deny_takes_away_what_a_network_policy_allows(tmp_path):
    docs = [
        *WORKLOADS,
        _network_policy(egress=[{"to": _from_monitoring()}]),
        _policy("anp", subject=_in("shop"), egress=[(DENY, [_in("monitoring")])]),
    ]

    assert _relationships(_scan(tmp_path, *docs)) == []


def test_networks_rule_decides_for_no_workload(tmp_path):
    """The addresses of the pods are not in the manifests, so a rule for a
    range neither hides a later rule nor takes a relationship away."""
    docs = [
        *WORKLOADS,
        _network_policy(egress=[{"to": _from_monitoring()}]),
        _policy(
            "anp",
            subject=_in("shop"),
            egress=[
                (DENY, [{"networks": ["0.0.0.0/0"]}]),
                (ALLOW, [_in("monitoring")]),
            ],
        ),
    ]

    assert _relationships(_scan(tmp_path, *docs)) == [
        _admitted("anp", source=WEB, target=PROBE, direction="egress"),
        ("NetworkPolicy", WEB, PROBE, "egress"),
    ]


@pytest.mark.parametrize("first", [ALLOW, PASS])
@pytest.mark.parametrize("ports", [None, [80]])
def test_deny_after_a_rule_for_a_range_takes_nothing_away(tmp_path, first, ports):
    """The range may hold the address of the pod, and its rule comes first."""
    docs = [
        *WORKLOADS,
        _network_policy(egress=[{"to": _from_monitoring()}]),
        _policy(
            "anp",
            egress=[
                (first, [{"networks": ["10.0.0.0/8"]}], ports),
                (DENY, [_in("monitoring")]),
            ],
        ),
    ]

    assert ("NetworkPolicy", WEB, PROBE, "egress") in _relationships(
        _scan(tmp_path, *docs)
    )


def test_deny_after_a_deny_for_a_range_takes_away(tmp_path):
    """Whether or not the range holds the address of the pod, it is dropped."""
    docs = [
        *WORKLOADS,
        _network_policy(egress=[{"to": _from_monitoring()}]),
        _policy(
            "anp",
            egress=[
                (DENY, [{"networks": ["10.0.0.0/8"]}]),
                (DENY, [_in("monitoring")]),
            ],
        ),
    ]

    assert _relationships(_scan(tmp_path, *docs)) == []


@pytest.mark.parametrize("priority", [1, 10])
def test_deny_takes_nothing_away_where_another_policy_admits_a_range_first(
    tmp_path, priority
):
    """The other policy comes first, or can be the one that is applied first."""
    policies = [
        _policy(
            "anp",
            name="range",
            priority=priority,
            egress=[(ALLOW, [{"networks": ["10.0.0.0/8"]}])],
        ),
        _policy("anp", name="deny", egress=[(DENY, [_in("monitoring")])]),
    ]

    for order, docs in (("a", policies), ("b", policies[::-1])):
        graph = _scan(
            tmp_path / order,
            *WORKLOADS,
            _network_policy(egress=[{"to": _from_monitoring()}]),
            *docs,
        )
        assert ("NetworkPolicy", WEB, PROBE, "egress") in _relationships(graph)


# Pods on the host network


def test_policy_does_not_apply_to_a_subject_on_the_host_network(tmp_path):
    graph = _scan(
        tmp_path,
        _workload(hostNetwork=True),
        _workload("monitoring", "probe"),
        _network_policy(ingress=[{"from": _from_monitoring()}]),
        _policy("anp", name="deny", priority=1, ingress=[(DENY, [_in("monitoring")])]),
        _policy("anp", name="allow", ingress=[(ALLOW, [_in("monitoring")])]),
    )

    assert _relationships(graph) == [("NetworkPolicy", PROBE, WEB, "ingress")]
    assert _gaps(graph) == [
        (UNRESOLVED, name, "subject selector matched no modeled workloads")
        for name in ("allow", "deny")
    ]


def test_peer_on_the_host_network_is_not_selected(tmp_path):
    graph = _scan(
        tmp_path,
        _workload(),
        _workload("monitoring", "probe", hostNetwork=True),
        _workload("monitoring", "other"),
        _network_policy(ingress=[{"from": _from_monitoring()}]),
        _policy(
            "anp",
            name="deny",
            priority=1,
            ingress=[(DENY, [_pods("monitoring", "probe")])],
        ),
        _policy("anp", subject=_in("shop"), ingress=[(ALLOW, [_in("monitoring")])]),
    )

    assert _relationships(graph) == [
        _admitted("anp", source="workload:monitoring:other"),
        ("NetworkPolicy", "workload:monitoring:other", WEB, "ingress"),
        ("NetworkPolicy", PROBE, WEB, "ingress"),
    ]


def test_only_host_network_subjects_is_no_subject(tmp_path):
    graph = _scan(
        tmp_path,
        _workload(hostNetwork=True),
        _policy("anp", ingress=[(ALLOW, [EVERY_POD])]),
    )

    assert _relationships(graph) == []
    assert _gaps(graph) == [
        (UNRESOLVED, "admin", "subject selector matched no modeled workloads")
    ]


# Labels the manifests do not show


def test_subject_with_labels_the_manifests_do_not_show_is_a_gap(tmp_path):
    policy = _policy(
        "anp",
        subject={"namespaces": {"matchLabels": {"team": "shop"}}},
        ingress=[(ALLOW, [_in("monitoring")])],
    )

    with pytest.warns(UserWarning, match="AdminNetworkPolicy admin: subject selector"):
        graph = _scan(tmp_path, *WORKLOADS, policy)

    assert _relationships(graph) == []
    assert _gaps(graph) == [
        (
            UNRESOLVED,
            "admin",
            "subject selector has incomplete namespace or pod labels",
        ),
        (UNRESOLVED, "admin", "subject selector matched no modeled workloads"),
    ]


def test_peer_with_labels_the_manifests_do_not_show_is_a_gap(tmp_path):
    peers = [{"namespaces": {"matchLabels": {"team": "ops"}}}]
    policy = _policy("anp", subject=_in("shop"), ingress=[(ALLOW, peers)])

    with pytest.warns(UserWarning, match="peer selector has incomplete"):
        graph = _scan(tmp_path, *WORKLOADS, policy)

    assert _relationships(graph) == []
    assert _gaps(graph) == [
        (UNRESOLVED, "admin", "peer selector has incomplete namespace or pod labels")
    ]


def test_deny_that_may_name_the_peer_takes_nothing_away(tmp_path):
    peers = [{"namespaces": {"matchLabels": {"team": "ops"}}}]
    graph = _scan(
        tmp_path,
        *WORKLOADS,
        _network_policy(ingress=[{"from": _from_monitoring()}]),
        _policy("anp", subject=_in("shop"), ingress=[(DENY, peers)]),
    )

    assert _relationships(graph) == [("NetworkPolicy", PROBE, WEB, "ingress")]
    assert _gaps(graph) == [
        (UNRESOLVED, "admin", "peer selector has incomplete namespace or pod labels")
    ]


@pytest.mark.parametrize("first", [ALLOW, PASS])
def test_deny_after_a_rule_for_some_ports_that_may_name_the_peer_takes_nothing_away(
    tmp_path, first
):
    """The earlier rule may admit the peer on its ports, or hand it on, and
    it has no relationship of its own to show that."""
    maybe = [{"namespaces": {"matchLabels": {"team": "ops"}}}]
    graph = _scan(
        tmp_path,
        *WORKLOADS,
        _network_policy(ingress=[{"from": _from_monitoring()}]),
        _policy("anp", ingress=[(first, maybe, [80]), (DENY, [_in("monitoring")])]),
    )

    assert _relationships(graph) == [("NetworkPolicy", PROBE, WEB, "ingress")]
    assert _gaps(graph) == [
        (UNRESOLVED, "admin", "peer selector has incomplete namespace or pod labels")
    ]


def test_deny_after_a_deny_for_some_ports_that_may_name_the_peer_takes_away(tmp_path):
    """Whether or not the first rule names the peer, the traffic is dropped."""
    maybe = [{"namespaces": {"matchLabels": {"team": "ops"}}}]
    graph = _scan(
        tmp_path,
        *WORKLOADS,
        _network_policy(ingress=[{"from": _from_monitoring()}]),
        _policy("anp", ingress=[(DENY, maybe, [80]), (DENY, [_in("monitoring")])]),
    )

    assert _relationships(graph) == []


def test_deny_after_an_allow_for_some_ports_takes_away(tmp_path):
    """What the Allow admits on its ports is its own relationship, and the
    Deny drops the rest, so no NetworkPolicy decides for the peer."""
    peers = [_in("monitoring")]
    graph = _scan(
        tmp_path,
        *WORKLOADS,
        _network_policy(ingress=[{"from": _from_monitoring()}]),
        _policy("anp", ingress=[(ALLOW, peers, [80]), (DENY, peers)]),
    )

    assert _relationships(graph) == [_admitted("anp")]


@pytest.mark.parametrize("first", [DENY, PASS])
def test_allow_after_a_rule_that_may_name_the_peer_is_not_established(tmp_path, first):
    maybe = [{"namespaces": {"matchLabels": {"team": "ops"}}}]
    policy = _policy(
        "anp",
        subject=_in("shop"),
        ingress=[(first, maybe), (ALLOW, [_in("monitoring")])],
    )

    graph = _scan(tmp_path, *WORKLOADS, policy)

    assert _relationships(graph) == []
    assert _gaps(graph) == [
        (UNRESOLVED, "admin", "peer selector has incomplete namespace or pod labels")
    ]


def test_policy_that_may_select_the_subject_stops_what_follows_it(tmp_path):
    """Its rules may decide first, so a later policy establishes nothing for
    that workload. An earlier policy still does."""
    peers = [_in("monitoring")]
    maybe = {"namespaces": {"matchLabels": {"team": "shop"}}}
    policies = [
        _policy(
            "anp",
            name="first",
            priority=1,
            subject=EVERY_POD,
            ingress=[(ALLOW, [_in("shop")])],
        ),
        _policy(
            "anp", name="maybe", priority=5, subject=maybe, ingress=[(DENY, peers)]
        ),
        _policy(
            "anp",
            name="late",
            priority=9,
            subject=_in("shop"),
            ingress=[(ALLOW, peers)],
        ),
    ]

    graph = _scan(
        tmp_path,
        *WORKLOADS,
        _network_policy(ingress=[{"from": _from_monitoring()}]),
        *policies,
    )

    assert _relationships(graph) == [
        ("AdminNetworkPolicy", WEB, PROBE, "ingress"),
        ("AdminNetworkPolicy", WEB, WEB, "ingress"),
        ("NetworkPolicy", PROBE, WEB, "ingress"),
    ]
    assert (
        UNRESOLVED,
        "maybe",
        "subject selector has incomplete namespace or pod labels",
    ) in _gaps(graph)


@pytest.mark.parametrize("later", [ALLOW, DENY])
def test_earlier_policy_that_may_name_the_peer_stops_a_later_policy(tmp_path, later):
    graph = _scan(
        tmp_path,
        *WORKLOADS,
        _network_policy(ingress=[{"from": _from_monitoring()}]),
        _policy("anp", name="first", priority=1, ingress=[(PASS, [MAYBE])]),
        _policy("anp", name="second", ingress=[(later, [_in("monitoring")])]),
    )

    assert _relationships(graph) == [("NetworkPolicy", PROBE, WEB, "ingress")]
    assert _gaps(graph) == [
        (UNRESOLVED, name, "peer selector has incomplete namespace or pod labels")
        for name in (["first", "second"] if later == ALLOW else ["first"])
    ]


def test_tied_policy_that_may_hand_the_peer_on_keeps_the_relationship(tmp_path):
    policies = [
        _policy("anp", name="deny", ingress=[(DENY, [_in("monitoring")])]),
        _policy("anp", name="pass", ingress=[(PASS, [MAYBE])]),
    ]

    for order, docs in (("a", policies), ("b", policies[::-1])):
        graph = _scan(
            tmp_path / order,
            *WORKLOADS,
            _network_policy(ingress=[{"from": _from_monitoring()}]),
            *docs,
        )
        assert _relationships(graph) == [("NetworkPolicy", PROBE, WEB, "ingress")]


def test_policy_that_may_select_stops_only_a_direction_it_has_rules_for(tmp_path):
    maybe = {"namespaces": {"matchLabels": {"team": "shop"}}}
    policies = [
        _policy(
            "anp", name="maybe", priority=1, subject=maybe, egress=[(DENY, [EVERY_POD])]
        ),
        _policy("anp", name="late", ingress=[(ALLOW, [_in("monitoring")])]),
    ]

    graph = _scan(tmp_path, *WORKLOADS, *policies)

    assert _relationships(graph) == [_admitted("anp")]
    assert [resource for _, resource, _ in _gaps(graph)] == ["maybe", "maybe"]


def test_rule_that_may_name_a_peer_decided_earlier_is_no_gap(tmp_path):
    policy = _policy("anp", ingress=[(ALLOW, [EVERY_POD]), (DENY, [MAYBE])])

    graph = _scan(tmp_path, *WORKLOADS, policy)

    assert _relationships(graph) == [_admitted("anp"), _admitted("anp", source=WEB)]
    assert _gaps(graph) == []


def test_peer_that_one_selector_of_a_rule_names_is_not_in_doubt(tmp_path):
    policy = _policy("anp", ingress=[(ALLOW, [MAYBE, EVERY_POD])])

    graph = _scan(tmp_path, *WORKLOADS, policy)

    assert _relationships(graph) == [_admitted("anp"), _admitted("anp", source=WEB)]
    assert _gaps(graph) == []


def test_workload_whose_pod_labels_are_not_all_shown_may_be_selected(tmp_path):
    """Without labels on its pod template, the pods carry at least the labels
    of the selector, and may carry more."""
    workload = _workload()
    del workload["spec"]["template"]["metadata"]
    workload["spec"]["selector"] = {"matchLabels": {"app": "web"}}
    subject = {
        "pods": {
            "namespaceSelector": {},
            "podSelector": {"matchLabels": {"tier": "front"}},
        }
    }
    policy = _policy("anp", subject=subject, ingress=[(ALLOW, [_in("monitoring")])])

    graph = _scan(tmp_path, workload, _workload("monitoring", "probe"), policy)

    assert _relationships(graph) == []
    assert _gaps(graph) == [
        (
            UNRESOLVED,
            "admin",
            "subject selector has incomplete namespace or pod labels",
        ),
        (UNRESOLVED, "admin", "subject selector matched no modeled workloads"),
    ]


def test_subject_that_matches_no_workload_is_a_gap(tmp_path):
    policy = _policy("anp", subject=_in("pay"), ingress=[(ALLOW, [EVERY_POD])])

    graph = _scan(tmp_path, *WORKLOADS, policy)

    assert _relationships(graph) == []
    assert _gaps(graph) == [
        (UNRESOLVED, "admin", "subject selector matched no modeled workloads")
    ]


# The baseline tier


@pytest.mark.parametrize("generation", GENERATIONS)
@pytest.mark.parametrize("action", [ALLOW, DENY])
def test_baseline_tier_adds_no_relationship(tmp_path, generation, action):
    """It applies only where no NetworkPolicy selects the pod, and such a
    workload is unrestricted already. What a Deny covers there is recorded
    as cluster_network_deny (see test_cluster_network_deny.py)."""
    baseline = _policy(
        generation,
        tier="Baseline",
        ingress=[(action, [EVERY_POD])],
        egress=[(action, [EVERY_POD])],
    )
    docs = [
        *WORKLOADS,
        _network_policy(ingress=[{"from": _from_monitoring()}]),
        baseline,
    ]

    graph = _scan(tmp_path, *docs)

    assert _relationships(graph) == [("NetworkPolicy", PROBE, WEB, "ingress")]
    assert _isolation(graph) == {"ingress": "isolated", "egress": "unrestricted"}
    assert _isolation(graph, PROBE) == {
        "ingress": "unrestricted",
        "egress": "unrestricted",
    }
    assert _gaps(graph) == []


def test_baseline_allow_with_a_subject_that_matches_nothing_is_no_gap(tmp_path):
    baseline = _policy(
        "anp",
        tier="Baseline",
        subject={"namespaces": {"matchLabels": {"team": "none"}}},
        ingress=[(ALLOW, [EVERY_POD])],
    )

    assert _gaps(_scan(tmp_path, *WORKLOADS, baseline)) == []


def test_baseline_deny_with_a_subject_that_may_match_is_a_gap(tmp_path):
    """No Namespace manifest shows the label, so what the Deny covers on
    each workload is not known."""
    baseline = _policy(
        "anp",
        tier="Baseline",
        subject={"namespaces": {"matchLabels": {"team": "none"}}},
        ingress=[(DENY, [EVERY_POD])],
    )

    assert _gaps(_scan(tmp_path, *WORKLOADS, baseline)) == [
        (
            UNRESOLVED,
            "default",
            "subject selector has incomplete namespace or pod labels",
        )
    ]


# Versions and fields that are not evaluated


@pytest.mark.parametrize(
    ("kind", "version"),
    [
        ("AdminNetworkPolicy", "v1alpha2"),
        ("AdminNetworkPolicy", "v1"),
        ("BaselineAdminNetworkPolicy", "v1beta1"),
        ("ClusterNetworkPolicy", "v1alpha1"),
        ("ClusterNetworkPolicy", "v1"),
    ],
)
def test_version_that_is_not_evaluated_is_a_gap(tmp_path, kind, version):
    policy = _policy("anp", ingress=[(ALLOW, [_in("monitoring")])])
    policy.update(kind=kind, apiVersion=f"{GROUP}/{version}")

    graph = _scan(tmp_path, *WORKLOADS, _network_policy(ingress=[]), policy)

    assert _relationships(graph) == []
    assert _isolation(graph)["ingress"] == "unknown"
    assert _gaps(graph) == [
        (
            UNMODELED,
            "admin",
            f"Resource kind {kind} of {GROUP} is not modeled in version {version}",
        )
    ]


@pytest.mark.parametrize("api", ["crd.antrea.io/v1beta1", "example.com/v1alpha2"])
def test_kind_of_another_group_is_a_gap(tmp_path, api):
    policy = _policy("cnp", ingress=[(ALLOW, [_in("monitoring")])])
    policy["apiVersion"] = api

    graph = _scan(tmp_path, *WORKLOADS, _network_policy(ingress=[]), policy)

    assert _relationships(graph) == []
    assert _isolation(graph)["ingress"] == "unknown"
    assert _gaps(graph) == [
        (
            UNMODELED,
            "admin",
            f"Resource kind ClusterNetworkPolicy of {api.split('/')[0]} is not modeled",
        )
    ]


def _changed(generation, path, value):
    """A policy with one part replaced. A value of None takes the part out."""
    policy = _policy(
        generation,
        ingress=[(ALLOW, [_in("monitoring")], [80])],
        egress=[(ALLOW, [_in("monitoring")])],
    )
    node = policy
    for key in path[:-1]:
        node = node[key]
    if value is None:
        del node[path[-1]]
    else:
        node[path[-1]] = copy.deepcopy(value)
    return policy


INGRESS = ("spec", "ingress", 0)
EGRESS = ("spec", "egress", 0)
SELECTOR = {"matchExpressions": [{"key": "a", "operator": "Near", "values": ["b"]}]}
UNREAD = [
    # The policy
    ("anp", ("spec",), "x"),
    ("anp", ("spec", "priority"), None),
    ("anp", ("spec", "priority"), "10"),
    ("anp", ("spec", "priority"), True),
    ("anp", ("spec", "priority"), -1),
    ("anp", ("spec", "priority"), 1001),
    ("anp", ("spec", "priority"), 1.5),
    ("anp", ("spec", "tier"), "Admin"),
    ("anp", ("spec", "other"), {}),
    ("cnp", ("spec", "tier"), None),
    ("cnp", ("spec", "tier"), "Platform"),
    ("cnp", ("spec", "tier"), "admin"),
    ("cnp", ("spec", "priority"), None),
    ("cnp", ("spec", "ingress"), {}),
    ("cnp", ("spec", "egress"), "x"),
    # The subject
    ("anp", ("spec", "subject"), None),
    ("anp", ("spec", "subject"), {}),
    ("anp", ("spec", "subject"), []),
    ("anp", ("spec", "subject"), {"namespaces": {}, "pods": {"podSelector": {}}}),
    ("anp", ("spec", "subject"), {"nodes": {}}),
    ("anp", ("spec", "subject"), {"namespaces": None}),
    ("anp", ("spec", "subject"), {"namespaces": {"matchLabels": {"a": 1}}}),
    ("anp", ("spec", "subject"), {"namespaces": {"matchLabels": ["a"]}}),
    ("anp", ("spec", "subject"), {"namespaces": {"matchLabels": {None: "a"}}}),
    ("anp", ("spec", "subject"), {"namespaces": {"selector": {}}}),
    ("anp", ("spec", "subject"), {"namespaces": SELECTOR}),
    ("anp", ("spec", "subject"), {"pods": {"namespaces": {}, "podSelector": {}}}),
    ("anp", ("spec", "subject"), {"pods": {"namespaceSelector": {}}}),
    ("cnp", ("spec", "subject"), {"pods": {"namespaceSelector": {}}}),
    ("anp", ("spec", "subject"), {"pods": {"podSelector": {}}}),
    (
        "cnp",
        ("spec", "subject"),
        {"pods": {"namespaceSelector": None, "podSelector": {}}},
    ),
    ("anp", ("spec", "subject"), {"pods": {"namespaceSelector": 1, "podSelector": {}}}),
    ("cnp", ("spec", "subject"), {"pods": []}),
    (
        "anp",
        ("spec", "subject"),
        {"nodes": {"namespaceSelector": {}, "podSelector": {}}},
    ),
    ("anp", ("spec", "subject"), {"namespaces": {"matchExpressions": "x"}}),
    (
        "anp",
        ("spec", "subject"),
        {"namespaces": {"matchExpressions": [{"key": "a", "operator": "In"}]}},
    ),
    (
        "anp",
        ("spec", "subject"),
        {
            "namespaces": {
                "matchExpressions": [
                    {"key": "a", "operator": "Exists", "values": ["b"]}
                ]
            }
        },
    ),
    (
        "anp",
        ("spec", "subject"),
        {
            "namespaces": {
                "matchExpressions": [{"key": "a", "operator": "In", "values": [1]}]
            }
        },
    ),
    (
        "anp",
        ("spec", "subject"),
        {"namespaces": {"matchExpressions": [{"key": 1, "operator": "Exists"}]}},
    ),
    (
        "anp",
        ("spec", "subject"),
        {
            "namespaces": {
                "matchExpressions": [{"key": "a", "operator": "Exists", "extra": 1}]
            }
        },
    ),
    # The rules
    ("anp", INGRESS, "x"),
    ("anp", (*INGRESS, "action"), None),
    ("anp", (*INGRESS, "action"), "Accept"),
    ("anp", (*INGRESS, "action"), "allow"),
    ("cnp", (*INGRESS, "action"), "Allow"),
    ("cnp", (*EGRESS, "action"), 1),
    ("anp", (*INGRESS, "name"), 5),
    ("anp", (*INGRESS, "to"), [EVERY_POD]),
    ("anp", (*EGRESS, "from"), [EVERY_POD]),
    ("anp", (*INGRESS, "other"), 1),
    ("anp", (*INGRESS, "protocols"), [{"tcp": {"destinationPort": {"number": 80}}}]),
    ("cnp", (*INGRESS, "ports"), [{"portNumber": {"protocol": "TCP", "port": 80}}]),
    # The peers
    ("anp", (*INGRESS, "from"), None),
    ("anp", (*INGRESS, "from"), []),
    ("anp", (*INGRESS, "from"), {}),
    ("anp", (*INGRESS, "from"), [{}]),
    ("anp", (*INGRESS, "from"), ["x"]),
    ("anp", (*INGRESS, "from"), [{"namespaces": {}, "pods": {"podSelector": {}}}]),
    ("anp", (*INGRESS, "from"), [{"networks": ["10.0.0.0/8"]}]),
    ("anp", (*INGRESS, "from"), [{"nodes": {}}]),
    # The shape of the peers before release 0.1.7 of the API
    ("anp", (*INGRESS, "from"), [{"namespaces": {"namespaceSelector": {}}}]),
    ("anp", (*INGRESS, "from"), [{"namespaces": {"sameLabels": ["team"]}}]),
    (
        "anp",
        (*INGRESS, "from"),
        [{"pods": {"namespaces": {"namespaceSelector": {}}, "podSelector": {}}}],
    ),
    ("anp", (*EGRESS, "to"), [{"nodes": {}}]),
    ("anp", (*EGRESS, "to"), [{"domainNames": ["example.com"]}]),
    ("cnp", (*EGRESS, "to"), [{"domainNames": ["example.com"]}]),
    ("anp", (*EGRESS, "to"), [{"networks": []}]),
    ("anp", (*EGRESS, "to"), [{"networks": "10.0.0.0/8"}]),
    ("anp", (*EGRESS, "to"), [{"networks": ["10.0.0.1/8"]}]),
    ("anp", (*EGRESS, "to"), [{"networks": ["example.com"]}]),
    ("anp", (*EGRESS, "to"), [{"networks": ["10.0.0.1"]}]),
    ("anp", (*EGRESS, "to"), [{"networks": [10]}]),
    ("cnp", (*EGRESS, "to"), [{"namespaces": SELECTOR}]),
    # The ports
    ("anp", (*INGRESS, "ports"), []),
    ("anp", (*INGRESS, "ports"), {}),
    ("anp", (*INGRESS, "ports"), [{}]),
    ("anp", (*INGRESS, "ports"), [{"portNumber": {"port": "http"}}]),
    ("anp", (*INGRESS, "ports"), [{"portNumber": {"port": 0}}]),
    ("anp", (*INGRESS, "ports"), [{"portNumber": {"port": 65536}}]),
    ("anp", (*INGRESS, "ports"), [{"portNumber": {"port": 80, "protocol": "ICMP"}}]),
    ("anp", (*INGRESS, "ports"), [{"portNumber": {"port": 80}, "namedPort": "a"}]),
    ("anp", (*INGRESS, "ports"), [{"portRange": {"start": 80}}]),
    ("anp", (*INGRESS, "ports"), [{"portRange": {"start": 90, "end": 80}}]),
    ("anp", (*INGRESS, "ports"), [{"namedPort": 80}]),
    ("anp", (*INGRESS, "ports"), [{"port": 80}]),
    ("cnp", (*INGRESS, "protocols"), []),
    ("cnp", (*INGRESS, "protocols"), [{}]),
    ("cnp", (*INGRESS, "protocols"), [{"tcp": {}}]),
    ("cnp", (*INGRESS, "protocols"), [{"icmp": {}}]),
    ("cnp", (*INGRESS, "protocols"), [{"tcp": {"sourcePort": {"number": 80}}}]),
    ("cnp", (*INGRESS, "protocols"), [{"tcp": {"destinationPort": {}}}]),
    ("cnp", (*INGRESS, "protocols"), [{"tcp": {"destinationPort": {"number": 0}}}]),
    (
        "cnp",
        (*INGRESS, "protocols"),
        [{"tcp": {"destinationPort": {"number": 80, "range": {"start": 1, "end": 2}}}}],
    ),
    (
        "cnp",
        (*INGRESS, "protocols"),
        [{"udp": {"destinationPort": {"range": {"start": 5, "end": 5}}}}],
    ),
    ("cnp", (*INGRESS, "protocols"), [{"destinationNamedPort": ""}]),
    ("anp", (*INGRESS, "ports"), [{"portNumber": {"port": True}}]),
    ("anp", (*INGRESS, "ports"), [{"portNumber": {"port": 80, "extra": 1}}]),
    ("cnp", (*INGRESS, "protocols"), [{"TCP": {"destinationPort": {"number": 80}}}]),
    ("cnp", (*INGRESS, "protocols"), [{"tcp": {"destinationPort": {"port": 80}}}]),
    (
        "cnp",
        (*INGRESS, "protocols"),
        [{"tcp": {"destinationPort": {"number": 80}, "sourcePort": {"number": 1}}}],
    ),
]


@pytest.mark.parametrize(("generation", "path", "value"), UNREAD)
def test_part_that_is_not_read_keeps_the_policy_from_being_evaluated(
    tmp_path, generation, path, value
):
    policy = _changed(generation, path, value)

    graph = _scan(tmp_path, *WORKLOADS, _network_policy(ingress=[]), policy)

    assert _relationships(graph) == []
    assert _isolation(graph)["ingress"] == "unknown"
    ((code, resource, message),) = _gaps(graph)
    assert (code, resource) == (UNRESOLVED, "admin")
    assert message.startswith(f"{KINDS[generation]} is not evaluated: ")


def test_reason_names_the_part_that_is_not_read(tmp_path):
    policy = _changed("anp", (*EGRESS, "to"), [{"nodes": {}}])

    assert _gaps(_scan(tmp_path, *WORKLOADS, policy)) == [
        (
            UNRESOLVED,
            "admin",
            "AdminNetworkPolicy is not evaluated: egress rule 1 has a peer with nodes",
        )
    ]


@pytest.mark.parametrize(
    ("path", "value"),
    [
        (("status",), {"conditions": []}),
        (("metadata", "labels"), {"team": "platform"}),
        ((*INGRESS, "name"), "scrape"),
        (("spec", "ingress"), None),
        (("spec", "egress"), []),
    ],
)
def test_part_that_changes_no_decision_is_read(tmp_path, path, value):
    policy = _changed("anp", path, value)

    graph = _scan(tmp_path, *WORKLOADS, policy)

    assert _gaps(graph) == []


def test_baseline_policy_has_to_be_the_one_named_default(tmp_path):
    baseline = _policy("anp", tier="Baseline", ingress=[(DENY, [EVERY_POD])])
    baseline["metadata"]["name"] = "second"

    graph = _scan(tmp_path, *WORKLOADS, _network_policy(ingress=[]), baseline)

    assert _isolation(graph)["ingress"] == "unknown"
    ((code, resource, message),) = _gaps(graph)
    assert (code, resource) == (UNRESOLVED, "second")
    assert message.startswith("BaselineAdminNetworkPolicy is not evaluated: ")


def test_baseline_policy_of_v1alpha1_has_no_priority(tmp_path):
    baseline = _policy("anp", tier="Baseline", ingress=[(DENY, [EVERY_POD])])
    baseline["spec"]["priority"] = 5

    ((code, _, message),) = _gaps(_scan(tmp_path, *WORKLOADS, baseline))

    assert code == UNRESOLVED
    assert message == (
        "BaselineAdminNetworkPolicy is not evaluated: the spec has the field priority"
    )


def test_baseline_policy_with_a_part_that_is_not_read_is_not_evaluated(tmp_path):
    baseline = _policy("anp", tier="Baseline", ingress=[(DENY, [EVERY_POD])])
    baseline["spec"]["ingress"][0]["action"] = "Pass"

    graph = _scan(tmp_path, *WORKLOADS, _network_policy(ingress=[]), baseline)

    assert _isolation(graph)["ingress"] == "unknown"
    assert [code for code, _, _ in _gaps(graph)] == [UNRESOLVED]


def test_policy_of_another_version_keeps_the_others_from_deciding(tmp_path):
    other = _policy("anp", name="other", ingress=[(DENY, [EVERY_POD])])
    other["apiVersion"] = f"{GROUP}/v1alpha2"

    graph = _scan(
        tmp_path,
        *WORKLOADS,
        _network_policy(ingress=[]),
        other,
        _policy("anp", ingress=[(ALLOW, [_in("monitoring")])]),
    )

    assert _relationships(graph) == []
    assert _isolation(graph)["ingress"] == "unknown"
    assert [(code, resource) for code, resource, _ in _gaps(graph)] == [
        (UNMODELED, "other")
    ]


def test_policy_that_is_not_evaluated_keeps_the_others_from_deciding(tmp_path):
    """Its rules may come first, so no relationship is taken from the rest."""
    peers = [_in("monitoring")]
    unread = _changed("anp", (*EGRESS, "to"), [{"nodes": {}}])
    unread["metadata"]["name"] = "unread"

    graph = _scan(
        tmp_path, *WORKLOADS, unread, _policy("anp", ingress=[(ALLOW, peers)])
    )

    assert _relationships(graph) == []
    assert [resource for _, resource, _ in _gaps(graph)] == ["unread"]


def test_both_generations_in_one_scan_are_not_evaluated(tmp_path):
    """Nothing orders an AdminNetworkPolicy against a ClusterNetworkPolicy."""
    peers = [_in("monitoring")]
    graph = _scan(
        tmp_path,
        *WORKLOADS,
        _network_policy(ingress=[]),
        _policy("anp", name="old", ingress=[(ALLOW, peers)]),
        _policy("cnp", name="new", ingress=[(ALLOW, peers)]),
    )

    assert _relationships(graph) == []
    assert _isolation(graph)["ingress"] == "unknown"
    assert [(code, resource) for code, resource, _ in _gaps(graph)] == [
        (UNRESOLVED, "new"),
        (UNRESOLVED, "old"),
    ]
    assert all("order is not defined" in message for _, _, message in _gaps(graph))


def test_both_versions_of_one_kind_are_evaluated_together(tmp_path):
    peers = [_in("monitoring")]
    graph = _scan(
        tmp_path,
        *WORKLOADS,
        _policy("cnp", name="deny", priority=1, ingress=[(DENY, peers)]),
        _policy("cnp-beta", name="allow", ingress=[(ALLOW, peers)]),
    )

    assert _relationships(graph) == []
    assert _gaps(graph) == []


def test_policy_that_two_manifests_declare_is_not_evaluated(tmp_path):
    """Either can be the one that is applied."""
    peers = [_in("monitoring")]
    graph = _scan(
        tmp_path,
        *WORKLOADS,
        _network_policy(ingress=[]),
        _policy("anp", ingress=[(ALLOW, peers)]),
        _policy("anp", ingress=[(DENY, peers)]),
    )

    assert _relationships(graph) == []
    assert _isolation(graph)["ingress"] == "unknown"
    assert {(code, resource) for code, resource, _ in _gaps(graph)} == {
        (UNRESOLVED, "admin")
    }
    assert all("more than once" in message for _, _, message in _gaps(graph))


def test_policy_of_another_version_without_a_name_is_still_a_gap(tmp_path):
    policy = _policy("anp", ingress=[(ALLOW, [EVERY_POD])])
    policy["apiVersion"] = f"{GROUP}/v1"
    del policy["metadata"]["name"]

    assert _gaps(_scan(tmp_path, *WORKLOADS, policy)) == [
        (
            UNMODELED,
            "AdminNetworkPolicy",
            f"Resource kind AdminNetworkPolicy of {GROUP} is not modeled in version v1",
        )
    ]


def test_policy_without_a_name_is_an_error(tmp_path):
    policy = _policy("anp", ingress=[(ALLOW, [EVERY_POD])])
    del policy["metadata"]["name"]

    with pytest.raises(ValueError, match="app.yaml"):
        _scan(tmp_path, *WORKLOADS, policy)


# The command line and a comparison


def test_scan_of_the_reproduction_is_complete(tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    docs = [
        *WORKLOADS,
        _network_policy(ingress=[]),
        _policy("anp", ingress=[(ALLOW, [_in("monitoring")])]),
    ]
    (source / "app.yaml").write_text(yaml.safe_dump_all(docs), encoding="utf-8")

    result = CliRunner().invoke(
        app,
        [
            "scan",
            "--path",
            str(source),
            "--out",
            str(tmp_path / "out"),
            "--require-complete",
        ],
    )

    assert result.exit_code == 0, result.output


def test_adding_an_allow_shows_as_a_new_relationship(tmp_path):
    docs = [*WORKLOADS, _network_policy(ingress=[])]
    base = _scan(tmp_path / "base", *docs)
    head = _scan(
        tmp_path / "head", *docs, _policy("anp", ingress=[(ALLOW, [_in("monitoring")])])
    )

    diff = compute_diff(base, head)

    assert [(edge.from_node, edge.to_node) for edge in diff.added_edges] == [
        (PROBE, WEB)
    ]
    assert diff.removed_edges == []
    # The workload records the selector, which takes other pods as well.
    assert [node.id for node in diff.added_nodes] == [WEB]


def test_removing_a_deny_shows_the_relationship_it_blocked(tmp_path):
    docs = [*WORKLOADS, _network_policy(ingress=[{"from": _from_monitoring()}])]
    base = _scan(
        tmp_path / "base", *docs, _policy("anp", ingress=[(DENY, [_in("monitoring")])])
    )
    head = _scan(tmp_path / "head", *docs)

    diff = compute_diff(base, head)

    assert [(edge.from_node, edge.to_node) for edge in diff.added_edges] == [
        (PROBE, WEB)
    ]
    assert diff.removed_edges == []
