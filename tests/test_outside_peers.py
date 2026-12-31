"""A network policy peer that selects no workload of the scan.

The pods that such a peer names are deployed from somewhere else, so the
scan holds no node for them. The relationship is recorded with a node that
stands for the peer: the namespace, where the peer is every pod of namespaces
it names, and the selector otherwise.
"""

from pathlib import Path

import pytest
import yaml

from boundarydiff.diff.diff import compute_diff
from boundarydiff.diff.risk import assess_diff_risk
from boundarydiff.model.boundary import ExposureState, NetworkRule, NodeType
from boundarydiff.model.environment import scoped_id
from boundarydiff.parsers.environments import parse_k8s_environments
from boundarydiff.parsers.k8s import parse_k8s_manifests
from boundarydiff.render.dot import render_dot
from boundarydiff.render.json import render_json

pytestmark = pytest.mark.filterwarnings("ignore:.*NetworkPolicy .*:UserWarning")

ROOT = Path(__file__).resolve().parents[1]
GROUP = "policy.networking.k8s.io"
NAME_LABEL = "kubernetes.io/metadata.name"
WEB = "workload:shop:web"
PROBE = "workload:monitoring:probe"
MONITORING = "endpoint:namespace:monitoring"
GENERATIONS = ["anp", "cnp", "cnp-beta"]
KINDS = {
    "anp": "AdminNetworkPolicy",
    "cnp": "ClusterNetworkPolicy",
    "cnp-beta": "ClusterNetworkPolicy",
}
VERSIONS = {"anp": "v1alpha1", "cnp": "v1alpha2", "cnp-beta": "v1beta1"}
ALLOW, DENY, PASS = "allow", "deny", "pass"
UNRESOLVED = "k8s.network_policy_unresolved"


def _named(*namespaces):
    """A selector for the namespaces of these names."""
    if len(namespaces) == 1:
        return {"matchLabels": {NAME_LABEL: namespaces[0]}}
    return {
        "matchExpressions": [
            {"key": NAME_LABEL, "operator": "In", "values": list(namespaces)}
        ]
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


def _namespace(name, **labels):
    return {
        "apiVersion": "v1",
        "kind": "Namespace",
        "metadata": {"name": name, "labels": labels},
    }


def _network_policy(*peers, direction="ingress", ports=None, name="web"):
    """A NetworkPolicy over the pods of the shop namespace with one rule for
    these peers, and with no rule when there are none."""
    key = "from" if direction == "ingress" else "to"
    spec = {"podSelector": {}, "policyTypes": [direction.capitalize()]}
    if peers:
        rule = {key: list(peers)}
        if ports:
            rule["ports"] = [{"port": port} for port in ports]
        spec[direction] = [rule]
    return {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": name, "namespace": "shop"},
        "spec": spec,
    }


def _from(namespaces=None, pods=None):
    """A peer of a NetworkPolicy."""
    peer = {}
    if namespaces is not None:
        peer["namespaceSelector"] = namespaces
    if pods is not None:
        peer["podSelector"] = pods
    return peer


def _rule(generation, direction, action, peers, ports=None):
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


def _cluster_policy(
    *rules,
    generation="anp",
    direction="ingress",
    name="platform",
    priority=10,
    tier="Admin",
    subject=None,
):
    """A cluster-wide policy over the pods of the shop namespace. Its rules
    are (action, peers) or (action, peers, ports)."""
    spec = {
        "subject": {"namespaces": _named("shop")} if subject is None else subject,
        direction: [_rule(generation, direction, *rule) for rule in rules],
    }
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


def _of(*namespaces):
    """A peer of a cluster-wide policy: every pod of these namespaces."""
    return {"namespaces": _named(*namespaces)}


EVERY_POD = {"namespaces": {}}


def _scan(tmp_path, *docs):
    tmp_path.mkdir(parents=True, exist_ok=True)
    (tmp_path / "app.yaml").write_text(yaml.safe_dump_all(list(docs)), encoding="utf-8")
    return parse_k8s_manifests(str(tmp_path))


def _network(graph):
    """The relationships that network policy rules declare."""
    return sorted(
        (edge.from_node, edge.to_node)
        for edge in graph.edges
        if edge.network_rule is not None
    )


def _peers(graph):
    """The nodes that stand for pods outside the scan."""
    return sorted(
        node.id
        for node in graph.nodes
        if node.id.startswith(("endpoint:namespace:", "endpoint:pods:"))
    )


def _gaps(graph):
    return sorted((gap.code, gap.message) for gap in graph.coverage.gaps)


def _findings(base, head):
    risk = assess_diff_risk(compute_diff(base, head), head_graph=head)
    return {item["id"]: item for item in risk["findings"]}


# The reproductions of the issue


def test_network_policy_peer_of_a_namespace_outside_the_scan_is_a_node(tmp_path):
    graph = _scan(tmp_path, _workload(), _network_policy(_from(_named("monitoring"))))

    assert _network(graph) == [(MONITORING, WEB)]
    (node,) = [node for node in graph.nodes if node.id == MONITORING]
    assert (node.type, node.name) == (NodeType.ENDPOINT, "namespace monitoring")
    (edge,) = [edge for edge in graph.edges if edge.network_rule is not None]
    assert edge.network_rule is NetworkRule.INGRESS
    assert edge.reason == (
        "NetworkPolicy ingress on all ports with peer namespace monitoring"
    )
    # The pods of a namespace are inside the cluster.
    assert edge.exposure.state is ExposureState.PRIVATE
    assert edge.exposure.basis == "NetworkPolicy selects pods outside the scan"
    assert graph.coverage.status == "complete"


def test_adding_such_a_rule_to_a_network_policy_is_a_finding(tmp_path):
    base = _scan(tmp_path / "base", _workload(), _network_policy())
    head = _scan(
        tmp_path / "head", _workload(), _network_policy(_from(_named("monitoring")))
    )

    assert _network(base) == []
    findings = _findings(base, head)

    finding = findings[f"{MONITORING}->{WEB}:crosses_boundary"]
    assert "network_exposure_rule" in finding["signals"]
    assert finding["score"] > 0
    assert _findings(head, head) == {}


@pytest.mark.parametrize("generation", GENERATIONS)
def test_admin_allow_from_a_namespace_outside_the_scan_is_a_node(tmp_path, generation):
    policy = _cluster_policy((ALLOW, [_of("monitoring")]), generation=generation)
    graph = _scan(tmp_path, _workload(), policy)

    assert _network(graph) == [(MONITORING, WEB)]
    (node,) = [node for node in graph.nodes if node.id == MONITORING]
    assert (node.type, node.name) == (NodeType.ENDPOINT, "namespace monitoring")
    (edge,) = [edge for edge in graph.edges if edge.network_rule is not None]
    kind = KINDS[generation]
    assert edge.reason == f"{kind} ingress on all ports with peer namespace monitoring"
    assert edge.exposure.state is ExposureState.PRIVATE
    assert edge.exposure.basis == f"{kind} selects pods outside the scan"
    assert graph.coverage.status == "complete"


def test_adding_such_a_cluster_wide_policy_is_a_finding(tmp_path):
    base = _scan(tmp_path / "base", _workload(), _network_policy())
    head = _scan(
        tmp_path / "head",
        _workload(),
        _network_policy(),
        _cluster_policy((ALLOW, [_of("monitoring")])),
    )

    findings = _findings(base, head)

    assert (
        "network_exposure_rule"
        in findings[f"{MONITORING}->{WEB}:crosses_boundary"]["signals"]
    )


def test_new_relationship_scores_as_one_from_a_workload_of_the_scan(tmp_path):
    """Whether the pods are deployed from this repository changes nothing
    about what the rule admits."""
    base = _scan(tmp_path / "base", _workload(), _network_policy())
    outside = _scan(
        tmp_path / "outside",
        _workload(),
        _network_policy(_from(_named("monitoring"))),
    )
    base_inside = _scan(
        tmp_path / "base-inside",
        _workload(),
        _workload("monitoring", "probe"),
        _network_policy(),
    )
    inside = _scan(
        tmp_path / "inside",
        _workload(),
        _workload("monitoring", "probe"),
        _network_policy(_from(_named("monitoring"))),
    )

    of_node = _findings(base, outside)[f"{MONITORING}->{WEB}:crosses_boundary"]
    of_workload = _findings(base_inside, inside)[f"{PROBE}->{WEB}:crosses_boundary"]

    assert of_node["score"] == of_workload["score"]
    assert of_node["severity"] == of_workload["severity"]


# Egress


def test_network_policy_egress_to_a_namespace_outside_the_scan(tmp_path):
    graph = _scan(
        tmp_path,
        _workload(),
        _network_policy(_from(_named("monitoring")), direction="egress"),
    )

    assert _network(graph) == [(WEB, MONITORING)]
    (edge,) = [edge for edge in graph.edges if edge.network_rule is not None]
    assert edge.network_rule is NetworkRule.EGRESS
    assert edge.reason == (
        "NetworkPolicy egress on all ports with peer namespace monitoring"
    )


@pytest.mark.parametrize("generation", GENERATIONS)
def test_admin_allow_to_a_namespace_outside_the_scan(tmp_path, generation):
    policy = _cluster_policy(
        (ALLOW, [_of("monitoring")]), generation=generation, direction="egress"
    )
    graph = _scan(tmp_path, _workload(), policy)

    assert _network(graph) == [(WEB, MONITORING)]
    (edge,) = [edge for edge in graph.edges if edge.network_rule is not None]
    assert edge.network_rule is NetworkRule.EGRESS


# A selector that selects workloads of the scan


def test_selector_that_selects_a_workload_keeps_its_relationship(tmp_path):
    graph = _scan(
        tmp_path,
        _workload(),
        _workload("monitoring", "probe"),
        _network_policy(_from(_named("monitoring"))),
    )

    assert _network(graph) == [(PROBE, WEB)]
    assert _peers(graph) == []


def test_admin_selector_that_selects_a_workload_keeps_its_relationship(tmp_path):
    graph = _scan(
        tmp_path,
        _workload(),
        _workload("monitoring", "probe"),
        _cluster_policy((ALLOW, [_of("monitoring")])),
    )

    assert _network(graph) == [(PROBE, WEB)]
    assert _peers(graph) == []


def test_selector_of_every_namespace_adds_no_node(tmp_path):
    graph = _scan(tmp_path, _workload(), _network_policy(_from({})))

    assert _network(graph) == [(WEB, WEB)]
    assert _peers(graph) == []


def test_each_named_namespace_is_decided_on_its_own(tmp_path):
    """A peer that names its namespaces is read namespace by namespace, so
    naming one more namespace shows although the selector already selected a
    workload."""
    graph = _scan(
        tmp_path,
        _workload(),
        _workload("monitoring", "probe"),
        _network_policy(_from(_named("monitoring", "logging", "tracing"))),
    )

    assert _network(graph) == [
        ("endpoint:namespace:logging", WEB),
        ("endpoint:namespace:tracing", WEB),
        (PROBE, WEB),
    ]


@pytest.mark.parametrize("direction", ["ingress", "egress"])
def test_every_peer_of_an_admin_rule_gets_its_node(tmp_path, direction):
    graph = _scan(
        tmp_path,
        _workload(),
        _cluster_policy(
            (ALLOW, [_of("monitoring"), _of("logging")]), direction=direction
        ),
    )

    assert _peers(graph) == ["endpoint:namespace:logging", MONITORING]
    assert len(_network(graph)) == 2


def test_admin_peer_names_its_namespaces_one_by_one(tmp_path):
    graph = _scan(
        tmp_path,
        _workload(),
        _workload("monitoring", "probe"),
        _cluster_policy((ALLOW, [_of("monitoring", "logging")])),
    )

    assert _network(graph) == [("endpoint:namespace:logging", WEB), (PROBE, WEB)]


def test_two_policies_share_the_node_of_a_namespace(tmp_path):
    graph = _scan(
        tmp_path,
        _workload(),
        _network_policy(_from(_named("monitoring")), name="first"),
        _network_policy(_from(_named("monitoring")), name="second", ports=[443]),
    )

    assert _peers(graph) == [MONITORING]
    assert _network(graph) == [(MONITORING, WEB), (MONITORING, WEB)]


def test_policy_without_a_target_adds_no_node(tmp_path):
    policy = _network_policy(_from(_named("monitoring")))
    policy["spec"]["podSelector"] = {"matchLabels": {"app": "absent"}}
    graph = _scan(tmp_path, _workload(), policy)

    assert _network(graph) == []
    assert _peers(graph) == []


# How a peer is identified


NAMED_SHOP = f"{NAME_LABEL}=shop"


@pytest.mark.parametrize(
    "peer,node_id,name",
    [
        # Every pod of namespaces that are named.
        (_from(_named("monitoring")), MONITORING, "namespace monitoring"),
        (
            _from(
                {
                    "matchLabels": {NAME_LABEL: "monitoring"},
                    "matchExpressions": [
                        {
                            "key": NAME_LABEL,
                            "operator": "In",
                            "values": ["monitoring", "logging"],
                        }
                    ],
                }
            ),
            MONITORING,
            "namespace monitoring",
        ),
        (_from(_named("monitoring"), {}), MONITORING, "namespace monitoring"),
        # Pods of the namespace of the policy.
        (
            _from(pods={"matchLabels": {"app": "db"}}),
            f"endpoint:pods:{NAMED_SHOP}:app=db",
            f"pods {NAMED_SHOP}:app=db",
        ),
        # Some pods of a named namespace.
        (
            _from(_named("monitoring"), {"matchLabels": {"app": "scraper"}}),
            f"endpoint:pods:{NAME_LABEL}=monitoring:app=scraper",
            f"pods {NAME_LABEL}=monitoring:app=scraper",
        ),
        # A namespace selector that names no namespace.
        (
            _from({"matchLabels": {"team": "ops"}}),
            "endpoint:pods:team=ops:",
            "pods team=ops:",
        ),
        (
            _from({"matchLabels": {"team": "ops"}}, {"matchLabels": {"app": "x"}}),
            "endpoint:pods:team=ops:app=x",
            "pods team=ops:app=x",
        ),
        # A name beside another label does not name the namespace alone.
        (
            _from({"matchLabels": {NAME_LABEL: "monitoring", "team": "ops"}}),
            f"endpoint:pods:{NAME_LABEL}=monitoring,team=ops:",
            f"pods {NAME_LABEL}=monitoring,team=ops:",
        ),
        (
            _from(
                {
                    "matchExpressions": [
                        {"key": NAME_LABEL, "operator": "NotIn", "values": ["shop"]}
                    ]
                }
            ),
            f"endpoint:pods:{NAME_LABEL} notin (shop):",
            f"pods {NAME_LABEL} notin (shop):",
        ),
    ],
)
def test_form_of_a_peer_node(tmp_path, peer, node_id, name):
    # Declared, so that its labels are known and no selector is left open.
    graph = _scan(tmp_path, _namespace("shop"), _workload(), _network_policy(peer))

    assert _network(graph) == [(node_id, WEB)]
    (node,) = [node for node in graph.nodes if node.id == node_id]
    assert (node.type, node.name) == (NodeType.ENDPOINT, name)
    (edge,) = [edge for edge in graph.edges if edge.network_rule is not None]
    assert edge.reason == f"NetworkPolicy ingress on all ports with peer {name}"
    assert graph.coverage.status == "complete"


def _expression(key, operator, *values):
    return {"key": key, "operator": operator, "values": list(values)}


@pytest.mark.parametrize(
    "selector,text",
    [
        ({"matchLabels": {"app": "db"}}, "app=db"),
        ({"matchLabels": {"tier": "data", "app": "db"}}, "app=db,tier=data"),
        ({"matchExpressions": [_expression("app", "In", "db")]}, "app=db"),
        (
            {"matchExpressions": [_expression("app", "In", "db", "cache", "db")]},
            "app in (cache,db)",
        ),
        (
            {"matchExpressions": [_expression("app", "NotIn", "web", "api")]},
            "app notin (api,web)",
        ),
        ({"matchExpressions": [{"key": "legacy", "operator": "Exists"}]}, "legacy"),
        (
            {"matchExpressions": [{"key": "legacy", "operator": "DoesNotExist"}]},
            "!legacy",
        ),
        # Written twice, a requirement is one requirement.
        (
            {
                "matchLabels": {"app": "db"},
                "matchExpressions": [_expression("app", "In", "db")],
            },
            "app=db",
        ),
        (
            {
                "matchLabels": {"tier": "data"},
                "matchExpressions": [
                    {"key": "legacy", "operator": "DoesNotExist"},
                    _expression("app", "In", "db", "cache"),
                ],
            },
            "!legacy,app in (cache,db),tier=data",
        ),
    ],
)
def test_selector_is_written_in_one_form(tmp_path, selector, text):
    # Of another namespace, so that no selector selects the workload.
    peer = _from(_named("monitoring"), selector)
    graph = _scan(tmp_path, _workload(), _network_policy(peer))

    assert _peers(graph) == [f"endpoint:pods:{NAME_LABEL}=monitoring:{text}"]


def test_two_spellings_of_one_selector_are_one_node(tmp_path):
    graph = _scan(
        tmp_path,
        _workload(),
        _network_policy(_from(_named("monitoring")), name="labels"),
        _network_policy(
            _from({"matchExpressions": [_expression(NAME_LABEL, "In", "monitoring")]}),
            name="expression",
        ),
        _cluster_policy(
            (
                ALLOW,
                [
                    {
                        "pods": {
                            "namespaceSelector": _named("monitoring"),
                            "podSelector": {},
                        }
                    }
                ],
            ),
            generation="cnp",
        ),
    )

    assert _peers(graph) == [MONITORING]


def test_admin_peer_with_a_pod_selector_is_a_selector_node(tmp_path):
    peer = {
        "pods": {
            "namespaceSelector": {"matchLabels": {"team": "ops"}},
            "podSelector": {"matchLabels": {"app": "scraper"}},
        }
    }
    graph = _scan(
        tmp_path, _namespace("shop"), _workload(), _cluster_policy((ALLOW, [peer]))
    )

    assert _network(graph) == [("endpoint:pods:team=ops:app=scraper", WEB)]
    assert graph.coverage.status == "complete"


def test_namespace_with_a_workload_that_the_pod_selector_misses(tmp_path):
    graph = _scan(
        tmp_path,
        _workload(),
        _workload("monitoring", "probe"),
        _network_policy(
            _from(_named("monitoring"), {"matchLabels": {"app": "scraper"}})
        ),
    )

    assert _network(graph) == [
        (f"endpoint:pods:{NAME_LABEL}=monitoring:app=scraper", WEB)
    ]


# Labels that the manifests do not show


def test_selector_that_may_select_a_workload_stays_a_gap(tmp_path):
    """No Namespace manifest shows whether monitoring carries the label."""
    graph = _scan(
        tmp_path,
        _namespace("shop"),
        _workload(),
        _workload("monitoring", "probe"),
        _network_policy(_from({"matchLabels": {"team": "ops"}})),
    )

    assert _network(graph) == []
    assert _peers(graph) == []
    assert _gaps(graph) == [
        (UNRESOLVED, "peer selector has incomplete namespace or pod labels")
    ]


def test_named_namespace_with_pods_that_may_match_stays_a_gap(tmp_path):
    """A Service shows only some labels of the pods behind it."""
    service = {
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": {"name": "scraper", "namespace": "monitoring"},
        "spec": {"selector": {"app": "scraper"}, "ports": [{"port": 80}]},
    }
    graph = _scan(
        tmp_path,
        _workload(),
        service,
        _network_policy(
            _from(_named("monitoring", "logging"), {"matchLabels": {"tier": "x"}})
        ),
    )

    # The namespace that holds nothing of the scan is still decided.
    assert _network(graph) == [(f"endpoint:pods:{NAME_LABEL}=logging:tier=x", WEB)]
    assert _gaps(graph) == [
        (UNRESOLVED, "peer selector has incomplete namespace or pod labels")
    ]


def test_admin_selector_that_may_select_a_workload_stays_a_gap(tmp_path):
    graph = _scan(
        tmp_path,
        _namespace("shop"),
        _workload(),
        _workload("monitoring", "probe"),
        _cluster_policy((ALLOW, [{"namespaces": {"matchLabels": {"team": "ops"}}}])),
    )

    assert _network(graph) == []
    assert _peers(graph) == []
    assert _gaps(graph) == [
        (UNRESOLVED, "peer selector has incomplete namespace or pod labels")
    ]


# Malformed selectors


@pytest.mark.parametrize(
    "expression",
    [
        {"key": "app", "operator": "Near", "values": ["db"]},
        {"key": "app", "operator": "In", "values": [1]},
        {"key": "app", "operator": "In", "values": "db"},
        {"key": "app", "operator": "In"},
        {"key": "app", "operator": "NotIn", "values": []},
        {"key": "app", "operator": "Exists", "values": ["x"]},
        {"key": "app", "operator": "DoesNotExist", "values": ["x"]},
        {"key": 1, "operator": "In", "values": ["db"]},
    ],
)
@pytest.mark.parametrize("part", ["namespaceSelector", "podSelector"])
def test_expression_that_cannot_be_written_stops_the_scan(tmp_path, expression, part):
    """No node can stand for a selector that the API would not accept. The
    label keeps the workload of the scan from being compared with the
    expression, which is how such a selector went unnoticed."""
    selector = {"matchLabels": {"app": "absent"}, "matchExpressions": [expression]}
    peer = {
        "namespaceSelector": _named("monitoring"),
        "podSelector": {},
        part: selector,
    }

    with pytest.raises(ValueError, match="invalid NetworkPolicy web"):
        _scan(tmp_path, _workload(), _network_policy(peer))


def test_expression_key_that_is_no_text_stops_the_scan(tmp_path):
    selector = {"matchExpressions": [{"key": 1, "operator": "In", "values": ["x"]}]}
    peer = _from(_named("monitoring"), selector)

    with pytest.raises(ValueError, match="invalid NetworkPolicy web"):
        _scan(tmp_path, _workload(), _network_policy(peer))


@pytest.mark.parametrize("labels", [{"app": 1}, {"app": ["a"]}, ["app"], "app"])
def test_labels_that_cannot_be_written_stop_the_scan(tmp_path, labels):
    peer = _from(_named("monitoring"), {"matchLabels": labels})

    with pytest.raises(ValueError, match="invalid NetworkPolicy web"):
        _scan(tmp_path, _workload(), _network_policy(peer))


# The admin tier is read in order


def test_earlier_deny_of_every_pod_leaves_no_relationship(tmp_path):
    graph = _scan(
        tmp_path,
        _workload(),
        _cluster_policy((DENY, [EVERY_POD]), name="lockdown", priority=5),
        _cluster_policy((ALLOW, [_of("monitoring")]), priority=10),
    )

    assert _network(graph) == []
    assert _peers(graph) == []
    assert graph.coverage.status == "complete"


def test_earlier_deny_of_the_same_namespace_leaves_no_relationship(tmp_path):
    graph = _scan(
        tmp_path,
        _workload(),
        _cluster_policy(
            (DENY, [_of("monitoring", "logging")]), (ALLOW, [_of("monitoring")])
        ),
    )

    assert _network(graph) == []


def test_later_deny_leaves_the_relationship(tmp_path):
    graph = _scan(
        tmp_path,
        _workload(),
        _cluster_policy((ALLOW, [_of("monitoring")]), (DENY, [EVERY_POD])),
    )

    assert _network(graph) == [(MONITORING, WEB)]


def test_earlier_pass_leaves_no_relationship_of_the_admin_tier(tmp_path):
    graph = _scan(
        tmp_path,
        _workload(),
        _cluster_policy((PASS, [EVERY_POD]), (ALLOW, [_of("monitoring")])),
    )

    assert _network(graph) == []


def test_earlier_deny_on_some_ports_leaves_the_relationship(tmp_path):
    graph = _scan(
        tmp_path,
        _workload(),
        _cluster_policy((DENY, [EVERY_POD], [443]), (ALLOW, [_of("monitoring")])),
    )

    assert _network(graph) == [(MONITORING, WEB)]


def test_earlier_deny_that_may_cover_the_namespace_leaves_the_relationship(tmp_path):
    """No manifest shows the labels of monitoring, so the Deny is not known
    to take every pod of it."""
    graph = _scan(
        tmp_path,
        _namespace("shop"),
        _workload(),
        _cluster_policy(
            (DENY, [{"namespaces": {"matchLabels": {"team": "ops"}}}]),
            (ALLOW, [_of("monitoring")]),
        ),
    )

    assert _network(graph) == [(MONITORING, WEB)]
    assert graph.coverage.status == "complete"


def test_earlier_deny_by_a_label_the_namespace_declares(tmp_path):
    graph = _scan(
        tmp_path,
        _namespace("shop"),
        _namespace("monitoring", team="ops"),
        _workload(),
        _cluster_policy(
            (DENY, [{"namespaces": {"matchLabels": {"team": "ops"}}}]),
            (ALLOW, [_of("monitoring")]),
        ),
    )

    assert _network(graph) == []


def test_earlier_deny_by_a_label_the_namespace_does_not_carry(tmp_path):
    graph = _scan(
        tmp_path,
        _namespace("shop"),
        _namespace("monitoring", team="dev"),
        _workload(),
        _cluster_policy(
            (DENY, [{"namespaces": {"matchLabels": {"team": "ops"}}}]),
            (ALLOW, [_of("monitoring")]),
        ),
    )

    assert _network(graph) == [(MONITORING, WEB)]


def _pods(namespaces, pods):
    return {"pods": {"namespaceSelector": namespaces, "podSelector": pods}}


@pytest.mark.parametrize(
    "denied,stands",
    [
        # The same pods, and a selector that asks for less.
        (_pods(_named("monitoring"), {"matchLabels": {"app": "scraper"}}), False),
        (_pods(_named("monitoring"), {}), False),
        (_pods({}, {"matchLabels": {"app": "scraper"}}), False),
        (
            _pods({}, {"matchExpressions": [_expression("app", "NotIn", "web")]}),
            False,
        ),
        # Other pods, and a selector that asks for more.
        (_pods(_named("monitoring"), {"matchLabels": {"app": "other"}}), True),
        (_pods(_named("logging"), {"matchLabels": {"app": "scraper"}}), True),
        (
            _pods(
                _named("monitoring"), {"matchLabels": {"app": "scraper", "tier": "x"}}
            ),
            True,
        ),
        # Nothing says that the pods carry no such label.
        (
            _pods(
                _named("monitoring"),
                {"matchExpressions": [{"key": "tier", "operator": "DoesNotExist"}]},
            ),
            True,
        ),
    ],
)
def test_earlier_deny_closes_only_what_it_certainly_covers(tmp_path, denied, stands):
    allowed = _pods(_named("monitoring"), {"matchLabels": {"app": "scraper"}})
    graph = _scan(
        tmp_path,
        _workload(),
        _cluster_policy((DENY, [denied]), (ALLOW, [allowed]), generation="cnp"),
    )

    node = f"endpoint:pods:{NAME_LABEL}=monitoring:app=scraper"
    assert _network(graph) == ([(node, WEB)] if stands else [])


@pytest.mark.parametrize(
    "allowed,denied",
    [
        # One of two values, and the value that the peer leaves out.
        (_expression("app", "In", "cache", "db"), {"matchLabels": {"app": "cache"}}),
        (_expression("app", "NotIn", "web"), {"matchLabels": {"app": "web"}}),
    ],
)
def test_only_a_label_with_one_value_is_known_of_the_pods(tmp_path, allowed, denied):
    peer = _pods(_named("monitoring"), {"matchExpressions": [allowed]})
    graph = _scan(
        tmp_path,
        _workload(),
        _cluster_policy(
            (DENY, [_pods(_named("monitoring"), denied)]),
            (ALLOW, [peer]),
            generation="cnp",
        ),
    )

    assert len(_network(graph)) == 1


ABSENT_TEAM = {"matchExpressions": [{"key": "team", "operator": "DoesNotExist"}]}


@pytest.mark.parametrize("declared", [True, False])
def test_deny_of_namespaces_without_a_label(tmp_path, declared):
    """Only a Namespace manifest shows that monitoring carries no such
    label."""
    graph = _scan(
        tmp_path,
        _namespace("shop", team="shop"),
        *([_namespace("monitoring")] if declared else []),
        _workload(),
        _cluster_policy(
            (DENY, [{"namespaces": ABSENT_TEAM}]), (ALLOW, [_of("monitoring")])
        ),
    )

    assert _network(graph) == ([] if declared else [(MONITORING, WEB)])


@pytest.mark.parametrize(
    "denied,stands",
    [
        # Every namespace of the peer carries team=ops.
        ({"matchExpressions": [_expression("team", "In", "ops", "dev")]}, False),
        ({"matchLabels": {"team": "dev"}}, True),
        # Nothing says that they carry no other label.
        ({"matchExpressions": [{"key": "env", "operator": "DoesNotExist"}]}, True),
    ],
)
def test_deny_before_a_peer_that_names_no_namespace(tmp_path, denied, stands):
    graph = _scan(
        tmp_path,
        _namespace("shop", team="shop", env="prod"),
        _workload(),
        _cluster_policy(
            (DENY, [{"namespaces": denied}]),
            (ALLOW, [{"namespaces": {"matchLabels": {"team": "ops"}}}]),
        ),
    )

    assert _network(graph) == ([("endpoint:pods:team=ops:", WEB)] if stands else [])


def test_deny_with_the_selector_of_the_node_covers_it(tmp_path):
    """Written the same way, a selector covers itself whatever it asks."""
    selector = {"matchExpressions": [{"key": "legacy", "operator": "Exists"}]}
    graph = _scan(
        tmp_path,
        _namespace("shop"),
        _workload(),
        _cluster_policy(
            (DENY, [_pods(selector, selector)]),
            (ALLOW, [_pods(selector, selector)]),
            generation="cnp",
        ),
    )

    assert _network(graph) == []


def test_policies_of_one_priority_leave_the_relationship(tmp_path):
    """Either can be read first."""
    graph = _scan(
        tmp_path,
        _workload(),
        _cluster_policy((DENY, [_of("monitoring")]), name="deny"),
        _cluster_policy((ALLOW, [_of("monitoring")]), name="allow"),
    )

    assert _network(graph) == [(MONITORING, WEB)]


def test_allow_of_every_pod_adds_no_node_that_another_policy_names(tmp_path):
    """A selector that selects workloads of the scan records those alone."""
    graph = _scan(
        tmp_path,
        _workload(),
        _workload("billing", "api"),
        _cluster_policy((ALLOW, [EVERY_POD])),
        _cluster_policy(
            (ALLOW, [_of("monitoring")]),
            name="billing",
            priority=20,
            subject={"namespaces": _named("billing")},
        ),
    )

    assert _network(graph) == [
        (MONITORING, "workload:billing:api"),
        ("workload:billing:api", WEB),
        (WEB, WEB),
    ]


def test_baseline_allow_adds_no_relationship(tmp_path):
    graph = _scan(
        tmp_path,
        _workload(),
        _cluster_policy((ALLOW, [_of("monitoring")]), tier="Baseline"),
    )

    assert _network(graph) == []
    assert _peers(graph) == []


def test_subject_that_may_be_selected_gets_no_relationship(tmp_path):
    graph = _scan(
        tmp_path,
        _workload(),
        _cluster_policy(
            (ALLOW, [_of("monitoring")]),
            subject={"namespaces": {"matchLabels": {"team": "shop"}}},
        ),
    )

    assert _network(graph) == []
    assert _peers(graph) == []
    assert graph.coverage.status == "incomplete"


# A NetworkPolicy relationship behind the admin tier


def test_admin_deny_of_every_pod_drops_the_relationship_of_a_network_policy(tmp_path):
    graph = _scan(
        tmp_path,
        _workload(),
        _network_policy(_from(_named("monitoring"))),
        _cluster_policy((DENY, [EVERY_POD])),
    )

    assert _network(graph) == []
    # The node stands for its relationships alone.
    assert _peers(graph) == []
    assert graph.coverage.status == "complete"


def test_admin_deny_of_the_namespace_drops_the_relationship_of_a_network_policy(
    tmp_path,
):
    graph = _scan(
        tmp_path,
        _workload(),
        _network_policy(_from(_named("monitoring")), direction="egress"),
        _cluster_policy((DENY, [_of("monitoring")]), direction="egress"),
    )

    assert _network(graph) == []
    assert _peers(graph) == []


def test_node_stays_for_the_relationship_that_the_admin_tier_leaves(tmp_path):
    """The Deny is for ingress, and the policy also lets the pods out."""
    policy = _network_policy(_from(_named("monitoring")))
    policy["spec"]["policyTypes"] = ["Ingress", "Egress"]
    policy["spec"]["egress"] = [{"to": [_from(_named("monitoring"))]}]
    graph = _scan(
        tmp_path, _workload(), policy, _cluster_policy((DENY, [_of("monitoring")]))
    )

    assert _network(graph) == [(WEB, MONITORING)]
    assert _peers(graph) == [MONITORING]


def test_adding_a_rule_that_the_admin_tier_denies_is_no_finding(tmp_path):
    lockdown = _cluster_policy((DENY, [EVERY_POD]))
    base = _scan(tmp_path / "base", _workload(), _network_policy(), lockdown)
    head = _scan(
        tmp_path / "head",
        _workload(),
        _network_policy(_from(_named("monitoring"))),
        lockdown,
    )

    assert _findings(base, head) == {}


def test_block_of_addresses_keeps_its_node_without_a_target(tmp_path):
    """Only the nodes of peers outside the scan depend on a relationship."""
    policy = _network_policy({"ipBlock": {"cidr": "10.0.0.0/8"}})
    policy["spec"]["podSelector"] = {"matchLabels": {"app": "absent"}}
    graph = _scan(tmp_path, _workload(), policy)

    assert "endpoint:cidr:10.0.0.0/8" in {node.id for node in graph.nodes}


def test_admin_deny_of_another_namespace_keeps_the_relationship(tmp_path):
    graph = _scan(
        tmp_path,
        _workload(),
        _network_policy(_from(_named("monitoring"))),
        _cluster_policy((DENY, [_of("logging")])),
    )

    assert _network(graph) == [(MONITORING, WEB)]


def test_admin_pass_keeps_the_relationship_of_a_network_policy(tmp_path):
    graph = _scan(
        tmp_path,
        _workload(),
        _network_policy(_from(_named("monitoring"))),
        _cluster_policy((PASS, [EVERY_POD]), (DENY, [EVERY_POD])),
    )

    assert _network(graph) == [(MONITORING, WEB)]


def test_admin_deny_of_another_subject_keeps_the_relationship(tmp_path):
    graph = _scan(
        tmp_path,
        _workload(),
        _workload("billing", "api"),
        _network_policy(_from(_named("monitoring"))),
        _cluster_policy((DENY, [EVERY_POD]), subject={"namespaces": _named("billing")}),
    )

    assert _network(graph) == [(MONITORING, WEB)]


# The host network


def test_namespace_whose_only_workload_is_on_the_host_network(tmp_path):
    """The scan holds a workload of the namespace, so the namespace is not
    outside it. A cluster-wide policy does not apply to those pods, and
    records nothing for them, as before."""
    graph = _scan(
        tmp_path,
        _workload(),
        _workload("monitoring", "probe", hostNetwork=True),
        _cluster_policy((ALLOW, [_of("monitoring")])),
    )

    assert _network(graph) == []
    assert _peers(graph) == []


# Kubernetes environments


PROD = "overlays/prod"


def test_peer_node_carries_its_environment(tmp_path):
    directory = tmp_path / PROD
    directory.mkdir(parents=True)
    docs = [
        _namespace("shop"),
        _workload(),
        _network_policy(
            _from(_named("monitoring")), _from({"matchLabels": {"team": "ops"}})
        ),
    ]
    (directory / "app.yaml").write_text(yaml.safe_dump_all(docs), encoding="utf-8")

    graph = parse_k8s_environments(str(tmp_path), (PROD,))

    assert _network(graph) == [
        (f"endpoint:namespace:{PROD}/monitoring", f"workload:{PROD}/shop:web"),
        (f"endpoint:pods:{PROD}/team=ops:", f"workload:{PROD}/shop:web"),
    ]


@pytest.mark.parametrize(
    "node_id,scoped",
    [
        ("endpoint:namespace:monitoring", f"endpoint:namespace:{PROD}/monitoring"),
        ("endpoint:pods:team=ops:app=x", f"endpoint:pods:{PROD}/team=ops:app=x"),
        (
            f"endpoint:pods:{NAME_LABEL}=shop:app=db",
            f"endpoint:pods:{PROD}/{NAME_LABEL}=shop:app=db",
        ),
        ("endpoint:pods::app=x", f"endpoint:pods:{PROD}/:app=x"),
    ],
)
def test_form_of_a_scoped_peer_node(node_id, scoped):
    assert scoped_id(node_id, PROD) == scoped


# The artifacts


def test_peer_node_is_written_and_drawn(tmp_path):
    selector = {"matchExpressions": [_expression("app", "In", "a b", 'c"d')]}
    graph = _scan(tmp_path / "in", _workload(), _network_policy(_from(pods=selector)))
    out = tmp_path / "out"
    out.mkdir()

    render_json(graph, str(out))
    render_dot(graph, str(out))

    node_id = f'endpoint:pods:{NAMED_SHOP}:app in (a b,c"d)'
    assert _peers(graph) == [node_id]
    written = (out / "boundaries.json").read_text(encoding="utf-8")
    assert node_id in {edge["from_node"] for edge in yaml.safe_load(written)["edges"]}
    assert (out / "boundaries.dot").read_text(encoding="utf-8").count("app in") >= 2


def test_documentation_describes_the_peer_nodes():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    formats = (ROOT / "docs" / "formats.md").read_text(encoding="utf-8")
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")

    assert "`endpoint:namespace:monitoring`" in readme
    assert "`endpoint:pods:" in readme
    assert "BoundaryDiff/issues/56)" not in readme
    assert "| `endpoint:namespace:<namespace>` | `endpoint` |" in formats
    assert (
        "| `endpoint:pods:<namespace selector>:<pod selector>` | `endpoint` |"
        in formats
    )
    assert "`endpoint:namespace:<namespace>`" in changelog
