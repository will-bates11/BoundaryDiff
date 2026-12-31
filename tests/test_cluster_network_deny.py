"""What a cluster-wide Deny restricts on a workload.

A Deny rule of the baseline tier applies only to pods that no NetworkPolicy
selects, and a Deny rule of the admin tier over such pods takes away no
relationship, since there is none. Both are recorded on the workload as
cluster_network_deny, so that removing the default deny of a cluster is a
finding.
"""

from pathlib import Path

import pytest
import yaml

from boundarydiff.diff.diff import compute_diff
from boundarydiff.diff.risk import assess_diff_risk, lost_cluster_deny
from boundarydiff.model.boundary import BoundaryGraph, Node, NodeType
from boundarydiff.parsers.environments import parse_k8s_environments
from boundarydiff.parsers.k8s import parse_k8s_manifests
from boundarydiff.policy.policy import check_policy

pytestmark = pytest.mark.filterwarnings("ignore:.*NetworkPolicy .*:UserWarning")

ROOT = Path(__file__).resolve().parents[1]
GROUP = "policy.networking.k8s.io"
NAME_LABEL = "kubernetes.io/metadata.name"
GENERATIONS = ["anp", "cnp", "cnp-beta"]
KINDS = {
    "anp": "AdminNetworkPolicy",
    "cnp": "ClusterNetworkPolicy",
    "cnp-beta": "ClusterNetworkPolicy",
}
VERSIONS = {"anp": "v1alpha1", "cnp": "v1alpha2", "cnp-beta": "v1beta1"}
TIERS = ["Admin", "Baseline"]
DIRECTIONS = ["ingress", "egress"]
ALLOW, DENY, PASS = "allow", "deny", "pass"
EVERY_POD = {"namespaces": {}}
# No Namespace manifest shows whether a namespace carries this label.
MAYBE = {"namespaces": {"matchLabels": {"team": "ops"}}}
WEB = "workload:shop:web"
PROBE = "workload:monitoring:probe"
FIELD = "cluster_network_deny"
OPEN = {"ingress": "unrestricted", "egress": "unrestricted"}
# The actions that are no Deny. The baseline tier has no Pass.
ADMITTING = [("Admin", ALLOW), ("Admin", PASS), ("Baseline", ALLOW)]


def _in(namespace):
    return {"namespaces": {"matchLabels": {NAME_LABEL: namespace}}}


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


def _network_policy(*types, selector=None):
    """A NetworkPolicy of the shop namespace that allows nothing."""
    return {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": "deny", "namespace": "shop"},
        "spec": {"podSelector": selector or {}, "policyTypes": list(types)},
    }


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
    generation="cnp",
    tier="Baseline",
    ingress=(),
    egress=(),
    name="default",
    priority=10,
    subject=None,
):
    """A policy whose rules are (action, peers) or (action, peers, ports).
    Its subject is the pods of the shop namespace unless another is given."""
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


def _deny(direction="ingress", peers=(EVERY_POD,), ports=None, **policy):
    """A policy with one Deny rule, for every pod unless peers are given."""
    rule = (DENY, list(peers)) if ports is None else (DENY, list(peers), ports)
    return _policy(**{direction: [rule]}, **policy)


def _scan(tmp_path, *docs):
    tmp_path.mkdir(parents=True, exist_ok=True)
    (tmp_path / "app.yaml").write_text(yaml.safe_dump_all(list(docs)), encoding="utf-8")
    return parse_k8s_manifests(str(tmp_path))


def _node(graph, node_id=WEB):
    (node,) = [node for node in graph.nodes if node.id == node_id]
    return node


def _denied(graph, node_id=WEB):
    return _node(graph, node_id).metadata.get(FIELD)


def _state(graph, direction="ingress", node_id=WEB):
    return (_denied(graph, node_id) or {}).get(direction, "none")


def _gaps(graph):
    return [(gap.code, gap.resource) for gap in graph.coverage.gaps]


def _finding(base, head, node_id=WEB):
    risk = assess_diff_risk(compute_diff(base, head), head_graph=head)
    matches = [item for item in risk["findings"] if item["id"] == node_id]
    assert len(matches) <= 1
    return matches[0] if matches else None


# The reproduction of the issue


BASELINE_DENY = {
    "apiVersion": f"{GROUP}/v1alpha1",
    "kind": "BaselineAdminNetworkPolicy",
    "metadata": {"name": "default"},
    "spec": {
        "subject": {"namespaces": {}},
        "ingress": [{"action": "Deny", "from": [{"namespaces": {}}]}],
    },
}


def test_baseline_deny_of_every_pod_is_recorded_on_the_workload(tmp_path):
    graph = _scan(tmp_path, _workload(), BASELINE_DENY)

    assert _denied(graph) == {"ingress": "all_pods", "egress": "none"}
    # No NetworkPolicy selects the pods, which is what this state says.
    assert _node(graph).metadata["network_isolation"] == OPEN
    assert [edge for edge in graph.edges if edge.network_rule is not None] == []
    assert _gaps(graph) == []
    assert graph.coverage.status == "complete"


def test_removing_the_baseline_deny_is_a_high_finding(tmp_path):
    base = _scan(tmp_path / "base", _workload(), BASELINE_DENY)
    head = _scan(tmp_path / "head", _workload())

    finding = _finding(base, head)

    assert (finding["score"], finding["severity"]) == (7, "high")
    assert finding["reason"] == (
        "Cluster-wide network deny reduced: ingress was all_pods and is now none"
    )
    assert [
        signal for signal in finding["signals"] if signal.startswith("cluster_")
    ] == [
        "cluster_network_deny_reduced=ingress",
        "cluster_network_deny_removed=ingress",
    ]
    assert "changed=cluster_network_deny" in finding["signals"]


def test_unchanged_baseline_deny_is_no_finding(tmp_path):
    base = _scan(tmp_path / "base", _workload(), BASELINE_DENY)
    head = _scan(tmp_path / "head", _workload(), BASELINE_DENY)

    assert assess_diff_risk(compute_diff(base, head), head_graph=head)["findings"] == []


def test_policy_blocks_the_removal_by_its_severity(tmp_path):
    base = _scan(tmp_path / "base", _workload(), BASELINE_DENY)
    head = _scan(tmp_path / "head", _workload())
    policy = tmp_path / "policy.yaml"
    policy.write_text(
        "rules:\n  - type: block_severity_at_or_above\n    severity: high\n",
        encoding="utf-8",
    )
    diff = compute_diff(base, head)

    violations = check_policy(
        diff, str(policy), assess_diff_risk(diff, head_graph=head)
    )

    assert [item["rule"] for item in violations] == ["block_severity_at_or_above"]


# What is recorded


def test_scan_without_a_cluster_wide_policy_records_nothing(tmp_path):
    graph = _scan(tmp_path, *WORKLOADS, _network_policy("Ingress"))

    assert FIELD not in _node(graph).metadata
    assert FIELD not in _node(graph, PROBE).metadata


@pytest.mark.parametrize("generation", GENERATIONS)
@pytest.mark.parametrize("tier", TIERS)
@pytest.mark.parametrize("direction", DIRECTIONS)
def test_deny_of_every_pod_is_all_pods(tmp_path, generation, tier, direction):
    other = "egress" if direction == "ingress" else "ingress"

    graph = _scan(
        tmp_path, *WORKLOADS, _deny(direction, generation=generation, tier=tier)
    )

    assert _denied(graph) == {direction: "all_pods", other: "none"}
    # The pods of the monitoring namespace are no subject of the policy.
    assert FIELD not in _node(graph, PROBE).metadata
    assert _node(graph).metadata["network_isolation"] == OPEN
    assert _gaps(graph) == []


@pytest.mark.parametrize(("tier", "action"), ADMITTING)
def test_policy_without_a_deny_records_nothing(tmp_path, tier, action):
    policy = _policy(tier=tier, ingress=[(action, [EVERY_POD])])

    graph = _scan(tmp_path, *WORKLOADS, policy)

    assert FIELD not in _node(graph).metadata


@pytest.mark.parametrize("generation", GENERATIONS)
def test_pods_peer_without_a_selector_is_every_pod(tmp_path, generation):
    peer = {"pods": {"namespaceSelector": {}, "podSelector": {}}}

    graph = _scan(tmp_path, *WORKLOADS, _deny(peers=[peer], generation=generation))

    assert _state(graph) == "all_pods"


def test_pods_peer_of_a_cluster_policy_without_namespaces_is_every_pod(tmp_path):
    graph = _scan(tmp_path, *WORKLOADS, _deny(peers=[{"pods": {"podSelector": {}}}]))

    assert _state(graph) == "all_pods"


@pytest.mark.parametrize(
    "peer",
    [
        _in("monitoring"),
        {"namespaces": {"matchLabels": {"team": "ops"}}},
        {"namespaces": {"matchExpressions": [{"key": "team", "operator": "Exists"}]}},
        {"pods": {"namespaceSelector": {}, "podSelector": {"matchLabels": {"a": "b"}}}},
        {
            "pods": {
                "namespaceSelector": {"matchLabels": {"team": "ops"}},
                "podSelector": {},
            }
        },
        # No workload of the scan is in this namespace.
        _in("elsewhere"),
    ],
    ids=["namespace", "label", "expression", "pod label", "pods of a label", "none"],
)
@pytest.mark.parametrize("tier", TIERS)
def test_deny_of_some_pods_is_some(tmp_path, tier, peer):
    graph = _scan(tmp_path, *WORKLOADS, _deny(peers=[peer], tier=tier))

    assert _denied(graph) == {"ingress": "some", "egress": "none"}


def test_deny_with_one_peer_that_is_every_pod_is_all_pods(tmp_path):
    graph = _scan(tmp_path, *WORKLOADS, _deny(peers=[_in("monitoring"), EVERY_POD]))

    assert _state(graph) == "all_pods"


@pytest.mark.parametrize("generation", GENERATIONS)
@pytest.mark.parametrize("tier", TIERS)
def test_deny_limited_to_ports_is_some(tmp_path, generation, tier):
    policy = _deny(ports=[443], generation=generation, tier=tier)

    graph = _scan(tmp_path, *WORKLOADS, policy)

    assert _denied(graph) == {"ingress": "some", "egress": "none"}


@pytest.mark.parametrize("tier", TIERS)
def test_deny_of_an_address_range_is_some(tmp_path, tier):
    policy = _deny("egress", peers=[{"networks": ["0.0.0.0/0"]}], tier=tier)

    graph = _scan(tmp_path, *WORKLOADS, policy)

    assert _denied(graph) == {"ingress": "none", "egress": "some"}


@pytest.mark.parametrize(("tier", "action"), ADMITTING)
@pytest.mark.parametrize("ports", [None, [443]])
def test_rule_that_may_admit_a_pod_before_the_deny_leaves_some(
    tmp_path, tier, action, ports
):
    first = (
        (action, [_in("monitoring")], ports) if ports else (action, [_in("monitoring")])
    )
    policy = _policy(tier=tier, ingress=[first, (DENY, [EVERY_POD])])

    graph = _scan(tmp_path, *WORKLOADS, policy)

    assert _state(graph) == "some"


def test_address_range_that_is_admitted_before_the_deny_leaves_some(tmp_path):
    """The range may hold the address of any pod."""
    policy = _policy(
        tier="Admin",
        egress=[(ALLOW, [{"networks": ["10.0.0.0/8"]}]), (DENY, [EVERY_POD])],
    )

    graph = _scan(tmp_path, *WORKLOADS, policy)

    assert _state(graph, "egress") == "some"


@pytest.mark.parametrize("tier", TIERS)
def test_rule_after_the_deny_of_every_pod_changes_nothing(tmp_path, tier):
    policy = _policy(
        tier=tier, ingress=[(DENY, [EVERY_POD]), (ALLOW, [_in("monitoring")])]
    )

    graph = _scan(tmp_path, *WORKLOADS, policy)

    assert _state(graph) == "all_pods"


def test_deny_of_some_pods_before_the_deny_of_every_pod_is_all_pods(tmp_path):
    policy = _policy(ingress=[(DENY, [_in("monitoring")]), (DENY, [EVERY_POD])])

    assert _state(_scan(tmp_path, *WORKLOADS, policy)) == "all_pods"


def test_deny_of_every_pod_on_some_ports_then_on_all_is_all_pods(tmp_path):
    policy = _policy(ingress=[(DENY, [EVERY_POD], [443]), (DENY, [EVERY_POD])])

    assert _state(_scan(tmp_path, *WORKLOADS, policy)) == "all_pods"


# The order of the policies


@pytest.mark.parametrize(
    ("allow", "deny", "state"), [(5, 10, "some"), (10, 5, "all_pods")]
)
def test_policy_of_the_lower_priority_number_is_read_first(
    tmp_path, allow, deny, state
):
    graph = _scan(
        tmp_path,
        *WORKLOADS,
        _policy(
            tier="Admin",
            name="allow",
            priority=allow,
            ingress=[(ALLOW, [_in("monitoring")])],
        ),
        _deny(tier="Admin", name="deny", priority=deny),
    )

    assert _state(graph) == state


def test_admin_tier_is_read_before_the_baseline_tier(tmp_path):
    """Whatever the numbers say: a baseline policy is decided last."""
    graph = _scan(
        tmp_path,
        *WORKLOADS,
        _policy(
            tier="Admin",
            name="allow",
            priority=900,
            ingress=[(ALLOW, [_in("monitoring")])],
        ),
        _deny(tier="Baseline", name="base", priority=0),
    )

    assert _state(graph) == "some"


def test_admin_deny_of_every_pod_decides_before_a_baseline_allow(tmp_path):
    graph = _scan(
        tmp_path,
        *WORKLOADS,
        _deny(tier="Admin", name="deny", priority=900),
        _policy(name="base", priority=0, ingress=[(ALLOW, [EVERY_POD])]),
    )

    assert _state(graph) == "all_pods"


def test_admin_deny_of_some_then_baseline_deny_of_every_pod_is_all_pods(tmp_path):
    graph = _scan(
        tmp_path,
        *WORKLOADS,
        _deny(tier="Admin", name="deny", peers=[_in("monitoring")]),
        _deny(name="base"),
    )

    assert _state(graph) == "all_pods"


@pytest.mark.parametrize(
    ("other", "state"),
    [
        ([(ALLOW, [_in("monitoring")])], "some"),
        ([(PASS, [_in("monitoring")])], "some"),
        ([(ALLOW, [_in("monitoring")]), (DENY, [EVERY_POD])], "some"),
        ([(DENY, [_in("monitoring")])], "all_pods"),
        ([(DENY, [EVERY_POD]), (ALLOW, [_in("monitoring")])], "all_pods"),
    ],
    ids=["allow", "pass", "allow then deny", "deny", "deny then allow"],
)
@pytest.mark.parametrize("first", ["deny", "other"])
def test_policies_of_one_priority_are_each_read_as_the_first(
    tmp_path, other, state, first
):
    """The API leaves open which of them is applied first."""
    policies = {
        "deny": _deny(tier="Admin", name="deny"),
        "other": _policy(tier="Admin", name="other", ingress=other),
    }
    second = "other" if first == "deny" else "deny"

    graph = _scan(tmp_path, *WORKLOADS, policies[first], policies[second])

    assert _state(graph) == state


def test_deny_of_an_earlier_policy_stays_after_a_policy_that_admits(tmp_path):
    graph = _scan(
        tmp_path,
        *WORKLOADS,
        _deny(tier="Admin", name="deny", priority=5, peers=[_in("monitoring")]),
        _policy(
            tier="Admin", name="allow", priority=10, ingress=[(ALLOW, [EVERY_POD])]
        ),
    )

    assert _state(graph) == "some"


def test_rule_that_admits_is_remembered_across_later_policies(tmp_path):
    graph = _scan(
        tmp_path,
        *WORKLOADS,
        _policy(
            tier="Admin",
            name="allow",
            priority=5,
            ingress=[(ALLOW, [_in("monitoring")])],
        ),
        _deny(tier="Admin", name="some", priority=7, peers=[_in("monitoring")]),
        _deny(tier="Admin", name="every", priority=10),
    )

    assert _state(graph) == "some"


# NetworkPolicy


@pytest.mark.parametrize("generation", GENERATIONS)
def test_baseline_deny_does_not_apply_where_a_network_policy_selects(
    tmp_path, generation
):
    baseline = _policy(
        generation, ingress=[(DENY, [EVERY_POD])], egress=[(DENY, [EVERY_POD])]
    )

    graph = _scan(tmp_path, *WORKLOADS, _network_policy("Ingress"), baseline)

    assert _node(graph).metadata["network_isolation"] == {
        "ingress": "isolated",
        "egress": "unrestricted",
    }
    assert _denied(graph) == {"ingress": "none", "egress": "all_pods"}


def test_baseline_deny_of_a_selected_workload_in_both_directions_records_nothing(
    tmp_path,
):
    baseline = _policy(ingress=[(DENY, [EVERY_POD])], egress=[(DENY, [EVERY_POD])])

    graph = _scan(tmp_path, *WORKLOADS, _network_policy("Ingress", "Egress"), baseline)

    assert FIELD not in _node(graph).metadata


@pytest.mark.parametrize("generation", GENERATIONS)
def test_admin_deny_is_recorded_whatever_a_network_policy_selects(tmp_path, generation):
    admin = _deny(generation=generation, tier="Admin", name="deny")

    graph = _scan(tmp_path, *WORKLOADS, _network_policy("Ingress"), admin)

    assert _node(graph).metadata["network_isolation"]["ingress"] == "isolated"
    assert _denied(graph) == {"ingress": "all_pods", "egress": "none"}


def test_admin_deny_of_some_is_not_completed_by_a_baseline_that_does_not_apply(
    tmp_path,
):
    graph = _scan(
        tmp_path,
        *WORKLOADS,
        _network_policy("Ingress"),
        _deny(tier="Admin", name="deny", peers=[_in("monitoring")]),
        _deny(name="base"),
    )

    assert _state(graph) == "some"


SERVICE = {
    "apiVersion": "v1",
    "kind": "Service",
    "metadata": {"name": "api", "namespace": "shop"},
    "spec": {"selector": {"app": "api"}},
}
API = "workload:shop:api"
# The Service shows one label of its pods, and not this one.
BY_TIER = {"matchLabels": {"tier": "backend"}}


@pytest.mark.filterwarnings("ignore:.*matched no modeled workloads")
def test_baseline_deny_is_unknown_where_a_network_policy_may_select(tmp_path):
    graph = _scan(
        tmp_path, SERVICE, _network_policy("Ingress", selector=BY_TIER), _deny()
    )

    assert _node(graph, API).metadata["network_isolation"]["ingress"] == "unknown"
    assert _denied(graph, API) == {"ingress": "unknown", "egress": "none"}


@pytest.mark.filterwarnings("ignore:.*matched no modeled workloads")
def test_admin_deny_is_established_where_a_network_policy_may_select(tmp_path):
    graph = _scan(
        tmp_path,
        SERVICE,
        _network_policy("Ingress", selector=BY_TIER),
        _deny(tier="Admin", name="deny"),
    )

    assert _state(graph, node_id=API) == "all_pods"


@pytest.mark.filterwarnings("ignore:.*matched no modeled workloads")
def test_baseline_allow_where_a_network_policy_may_select_is_not_unknown(tmp_path):
    graph = _scan(
        tmp_path,
        SERVICE,
        _network_policy("Ingress", selector=BY_TIER),
        _policy(ingress=[(ALLOW, [EVERY_POD])]),
    )

    assert FIELD not in _node(graph, API).metadata


# A subject that the manifests do not settle


@pytest.mark.parametrize("tier", TIERS)
def test_deny_of_a_policy_that_may_select_the_workload_is_unknown(tmp_path, tier):
    graph = _scan(tmp_path, *WORKLOADS, _deny(tier=tier, subject=MAYBE))

    assert _denied(graph) == {"ingress": "unknown", "egress": "none"}
    (gap,) = [gap for gap in graph.coverage.gaps if "incomplete" in gap.message]
    assert (gap.code, gap.resource, gap.message) == (
        "k8s.network_policy_unresolved",
        "default",
        "subject selector has incomplete namespace or pod labels",
    )


def test_baseline_allow_that_may_select_the_workload_is_no_gap(tmp_path):
    """It records nothing wherever it applies."""
    policy = _policy(subject=MAYBE, ingress=[(ALLOW, [EVERY_POD])])

    graph = _scan(tmp_path, *WORKLOADS, policy)

    assert FIELD not in _node(graph).metadata
    assert _gaps(graph) == []


def test_baseline_deny_of_egress_that_may_select_the_workload_is_a_gap(tmp_path):
    graph = _scan(tmp_path, *WORKLOADS, _deny("egress", subject=MAYBE))

    assert _denied(graph) == {"ingress": "none", "egress": "unknown"}
    assert _gaps(graph) == [("k8s.network_policy_unresolved", "default")]


def test_allow_of_a_policy_that_may_select_the_workload_records_nothing(tmp_path):
    policy = _policy(tier="Admin", subject=MAYBE, ingress=[(ALLOW, [EVERY_POD])])

    assert FIELD not in _node(_scan(tmp_path, *WORKLOADS, policy)).metadata


def test_deny_that_may_apply_stays_unknown_after_a_policy_that_admits(tmp_path):
    graph = _scan(
        tmp_path,
        *WORKLOADS,
        _deny(tier="Admin", name="may", priority=5, subject=MAYBE),
        _policy(
            tier="Admin", name="allow", priority=10, ingress=[(ALLOW, [EVERY_POD])]
        ),
    )

    assert _state(graph) == "unknown"


def test_deny_that_may_apply_stays_unknown_after_another_policy_that_may(tmp_path):
    graph = _scan(
        tmp_path,
        *WORKLOADS,
        _deny(tier="Admin", name="may", priority=5, subject=MAYBE),
        _policy(
            tier="Admin",
            name="allow",
            priority=10,
            subject=MAYBE,
            ingress=[(ALLOW, [EVERY_POD])],
        ),
    )

    assert _state(graph) == "unknown"


def test_deny_that_applies_stays_some_beside_one_that_may(tmp_path):
    graph = _scan(
        tmp_path,
        *WORKLOADS,
        _deny(tier="Admin", name="may", priority=5, subject=MAYBE),
        _deny(tier="Admin", name="does", priority=10, peers=[_in("monitoring")]),
    )

    assert _state(graph) == "some"


@pytest.mark.parametrize(
    ("rules", "state"),
    [
        ([(DENY, [_in("monitoring")])], "all_pods"),
        ([(ALLOW, [_in("monitoring")])], "some"),
        ([(PASS, [_in("monitoring")])], "some"),
    ],
    ids=["deny", "allow", "pass"],
)
@pytest.mark.parametrize("priority", [5, 10])
def test_policy_that_may_select_the_workload_before_a_deny_of_every_pod(
    tmp_path, rules, state, priority
):
    """It can only have admitted a pod if it has a rule that admits one. At
    the priority of the Deny it may be the one that is applied first."""
    graph = _scan(
        tmp_path,
        *WORKLOADS,
        _policy(
            tier="Admin", name="may", priority=priority, subject=MAYBE, ingress=rules
        ),
        _deny(tier="Admin", name="does", priority=10),
    )

    assert _state(graph) == state


def test_policy_that_may_select_the_workload_after_the_deny_of_every_pod(tmp_path):
    graph = _scan(
        tmp_path,
        *WORKLOADS,
        _deny(tier="Admin", name="does", priority=5),
        _policy(
            tier="Admin",
            name="may",
            priority=10,
            subject=MAYBE,
            ingress=[(ALLOW, [EVERY_POD])],
        ),
    )

    assert _state(graph) == "all_pods"


def test_peer_that_the_manifests_do_not_settle_is_a_deny_of_some(tmp_path):
    graph = _scan(tmp_path, *WORKLOADS, _deny(peers=[MAYBE]))

    assert _state(graph) == "some"


# What the policies do not apply to, and what is not evaluated


def test_workload_on_the_host_network_records_nothing(tmp_path):
    graph = _scan(tmp_path, _workload(hostNetwork=True), _deny())

    assert FIELD not in _node(graph).metadata


@pytest.mark.parametrize("tier", TIERS)
def test_policy_with_a_part_that_is_not_read_leaves_every_workload_unknown(
    tmp_path, tier
):
    policy = _deny(tier=tier, name="default")
    policy["spec"]["ingress"][0]["from"] = [{"nodes": {}}]

    graph = _scan(
        tmp_path, *WORKLOADS, _workload("shop", "host", hostNetwork=True), policy
    )

    unknown = {"ingress": "unknown", "egress": "unknown"}
    assert _denied(graph) == unknown
    # Its subject is not read either, so it may be any workload.
    assert _denied(graph, PROBE) == unknown
    assert FIELD not in _node(graph, "workload:shop:host").metadata
    assert _gaps(graph) == [("k8s.network_policy_unresolved", "default")]


def test_policy_of_a_version_that_is_not_evaluated_leaves_every_workload_unknown(
    tmp_path,
):
    policy = _deny(tier="Admin", name="deny")
    policy["apiVersion"] = f"{GROUP}/v1"

    graph = _scan(tmp_path, *WORKLOADS, policy)

    assert _denied(graph) == {"ingress": "unknown", "egress": "unknown"}


def test_environments_record_their_own_policies(tmp_path):
    for environment, docs in (
        ("overlays/prod", [_workload(), _deny()]),
        ("overlays/staging", [_workload()]),
    ):
        directory = tmp_path / environment
        directory.mkdir(parents=True)
        (directory / "app.yaml").write_text(yaml.safe_dump_all(docs), encoding="utf-8")

    graph = parse_k8s_environments(str(tmp_path), ["overlays/prod", "overlays/staging"])

    assert _denied(graph, "workload:overlays/prod/shop:web") == {
        "ingress": "all_pods",
        "egress": "none",
    }
    assert FIELD not in _node(graph, "workload:overlays/staging/shop:web").metadata


# The findings of a diff


def _graph(deny=None, isolation=None, node_id=WEB, **metadata):
    """A graph of one workload with the given record."""
    if deny is not None:
        metadata[FIELD] = deny
    metadata["network_isolation"] = isolation or OPEN
    return BoundaryGraph([Node(node_id, NodeType.WORKLOAD, "web", metadata)], [])


def _both(ingress="none", egress="none"):
    return {"ingress": ingress, "egress": egress}


def _signals(finding):
    return [signal for signal in finding["signals"] if signal.startswith("cluster_")]


@pytest.mark.parametrize(
    ("direction", "before", "after", "points", "signals"),
    [
        ("ingress", "all_pods", "none", 6, ["reduced", "removed"]),
        ("ingress", "all_pods", "unknown", 6, ["reduced", "removed"]),
        ("ingress", "all_pods", "some", 3, ["reduced"]),
        ("ingress", "some", "none", 3, ["removed"]),
        ("ingress", "some", "unknown", 3, ["removed"]),
        ("egress", "all_pods", "none", 2, ["reduced", "removed"]),
        ("egress", "all_pods", "some", 1, ["reduced"]),
        ("egress", "some", "none", 1, ["removed"]),
    ],
)
def test_score_of_a_deny_that_covers_less(direction, before, after, points, signals):
    base = _graph(_both(**{direction: before}))
    head = _graph(_both(**{direction: after}))

    finding = _finding(base, head)

    # A modified workload has a base score of 1.
    assert finding["score"] == 1 + points
    assert _signals(finding) == [
        f"cluster_network_deny_{signal}={direction}" for signal in signals
    ]
    assert finding["reason"] == (
        f"Cluster-wide network deny reduced: {direction} was {before} and is now {after}"
    )


@pytest.mark.parametrize(
    ("before", "after"),
    [
        ("none", "some"),
        ("none", "all_pods"),
        ("some", "all_pods"),
        ("unknown", "none"),
        ("unknown", "some"),
        ("none", "unknown"),
    ],
)
def test_deny_that_covers_no_less_adds_no_points(before, after):
    finding = _finding(_graph(_both(before)), _graph(_both(after)))

    assert finding["score"] == 1
    assert _signals(finding) == []
    assert finding["reason"] == "node modified: cluster_network_deny changed"


def test_both_directions_are_scored_and_named():
    base = _graph(_both("all_pods", "some"))

    finding = _finding(base, _graph())

    assert finding["score"] == 1 + 6 + 1
    assert _signals(finding) == [
        "cluster_network_deny_reduced=ingress",
        "cluster_network_deny_removed=ingress",
        "cluster_network_deny_removed=egress",
    ]
    assert finding["reason"] == (
        "Cluster-wide network deny reduced: ingress was all_pods and is now none, "
        "egress was some and is now none"
    )


@pytest.mark.parametrize(
    "head",
    [
        None,
        {},
        {"ingress": "none"},
        {"egress": "all_pods"},
    ],
)
def test_record_that_the_head_lacks_reads_as_none(head):
    base = _graph(_both("all_pods"))

    assert lost_cluster_deny(_node(base), _node(_graph(head))) == [
        ("ingress", "all_pods", "none")
    ]


@pytest.mark.parametrize(
    "head",
    [
        "all_pods",
        ["all_pods"],
        7,
        {"ingress": ["all_pods"]},
        {"ingress": {"all_pods": True}},
        {"ingress": 2},
        {"ingress": "ALL_PODS"},
        {"ingress": "isolated"},
        {"ingress": True},
    ],
)
def test_malformed_record_of_the_head_cannot_hide_a_removal(head):
    """Artifacts are untrusted input."""
    base = _graph(_both("all_pods"))

    assert lost_cluster_deny(_node(base), _node(_graph(head))) == [
        ("ingress", "all_pods", "unknown")
    ]
    assert _finding(base, _graph(head))["score"] == 7


@pytest.mark.parametrize(
    "base",
    [
        None,
        "all_pods",
        ["all_pods"],
        {"ingress": ["all_pods"]},
        {"ingress": 2},
        {"ingress": "isolated"},
        {"ingress": "unknown"},
        {"ingress": "none"},
    ],
)
def test_record_of_the_base_that_establishes_no_deny_loses_nothing(base):
    assert lost_cluster_deny(_node(_graph(base)), _node(_graph())) == []


def test_added_workload_has_lost_nothing():
    assert lost_cluster_deny(None, _node(_graph(_both("all_pods")))) == []
    assert lost_cluster_deny(None, _node(_graph())) == []


def test_lost_network_policy_isolation_is_the_reason_that_is_named():
    closed = {"ingress": "isolated", "egress": "unrestricted"}
    base = _graph(_both("all_pods"), isolation=closed)

    finding = _finding(base, _graph())

    assert finding["score"] == 10
    assert finding["reason"] == (
        "NetworkPolicy isolation removed: ingress is now unrestricted"
    )
    assert "network_isolation_removed=ingress" in finding["signals"]
    assert _signals(finding) == [
        "cluster_network_deny_reduced=ingress",
        "cluster_network_deny_removed=ingress",
    ]


def test_node_without_the_record_on_either_side_is_unchanged():
    assert _finding(_graph(), _graph()) is None


# The policy rule for NetworkPolicy isolation


def test_cluster_wide_deny_is_not_network_policy_isolation(tmp_path):
    """Its peers are pods, and the baseline tier stops applying to a pod once
    a NetworkPolicy selects it."""
    base = _scan(tmp_path / "base", _workload())
    head = _scan(tmp_path / "head", _workload(), _workload("shop", "new"), _deny())
    policy = tmp_path / "policy.yaml"
    policy.write_text("rules:\n  - type: require_network_isolation\n", encoding="utf-8")
    diff = compute_diff(base, head)

    violations = check_policy(
        diff, str(policy), assess_diff_risk(diff, head_graph=head)
    )

    assert _denied(head, "workload:shop:new") == {
        "ingress": "all_pods",
        "egress": "none",
    }
    assert [item["rule"] for item in violations] == ["require_network_isolation"]
    assert "workload:shop:new" in violations[0]["message"]


# The documentation


def test_documentation_describes_the_record():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    formats = (ROOT / "docs" / "formats.md").read_text(encoding="utf-8")

    assert "BoundaryDiff/issues/55)" not in readme
    for text in ("`cluster_network_deny`", "`all_pods`", "`some`"):
        assert text in readme, text
    for row in (
        "| `cluster_network_deny` | Kubernetes workload, cluster-wide network policy |",
        "| `cluster_network_deny_reduced` | node | 3 for `ingress`, 1 for `egress` |",
        "| `cluster_network_deny_removed` | node | 3 for `ingress`, 1 for `egress` |",
    ):
        assert row in formats, row
