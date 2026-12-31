"""What the network policies of a workload select, recorded on its node.

A relationship shows the workloads of the scan that a peer selects, and not
the pods that the same selector takes elsewhere. network_peers records the
selectors that admit, and cluster_network_rules the rules in and around a
cluster-wide Deny that does not cover every pod. A change of either that is
not shown to admit no more is a finding.
"""

from pathlib import Path

import pytest
import yaml

from boundarydiff.diff.diff import compute_diff
from boundarydiff.diff.network_peers import admits_no_more, denies_kept
from boundarydiff.diff.risk import assess_diff_risk
from boundarydiff.model.boundary import BoundaryGraph, Node, NodeType
from boundarydiff.parsers.environments import parse_k8s_environments

pytestmark = pytest.mark.filterwarnings("ignore:.*NetworkPolicy .*:UserWarning")

ROOT = Path(__file__).resolve().parents[1]
WEB = "workload:shop:web"
PROBE = "workload:monitoring:probe"
NAME = "kubernetes.io/metadata.name"
WIDENED = "network_peers_widened"
NARROWED = "cluster_network_deny_narrowed"


def workload(namespace, name, **labels):
    return {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": name, "namespace": namespace},
        "spec": {
            "template": {
                "metadata": {"labels": {"app": name, **labels}},
                "spec": {"containers": [{"name": "c", "image": "example.invalid/c:1"}]},
            }
        },
    }


def namespace(name, **labels):
    return {
        "apiVersion": "v1",
        "kind": "Namespace",
        "metadata": {"name": name, "labels": labels},
    }


CLUSTER = [
    namespace("shop"),
    namespace("monitoring", team="ops"),
    workload("shop", "web"),
    workload("monitoring", "probe"),
]


def policy(*rules, direction="Ingress", name="web"):
    """A NetworkPolicy of the shop namespace. A rule is (peers, ports)."""
    key = "from" if direction == "Ingress" else "to"
    spec = {"podSelector": {}, "policyTypes": [direction]}
    spec[direction.lower()] = [
        ({key: peers} if peers is not None else {})
        | ({"ports": ports} if ports else {})
        for peers, ports in rules
    ]
    return {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {"name": name, "namespace": "shop"},
        "spec": spec,
    }


def team(*names, operator="In"):
    expression = {"key": "team", "operator": operator}
    if names:
        expression["values"] = list(names)
    return {"matchExpressions": [expression]}


def in_namespaces(selector, pods=None):
    peer = {"namespaceSelector": selector}
    return peer if pods is None else {**peer, "podSelector": pods}


def app(*names):
    return {"matchExpressions": [{"key": "app", "operator": "In", "values": [*names]}]}


def scan(root, *documents, **options):
    root.mkdir(parents=True, exist_ok=True)
    (root / "app.yaml").write_text(yaml.safe_dump_all(documents), encoding="utf-8")
    return parse_k8s_environments(str(root), **options)


def node(graph, node_id=WEB):
    (found,) = [item for item in graph.nodes if item.id == node_id]
    return found


def findings(base, head):
    report = assess_diff_risk(compute_diff(base, head), head)
    return {item["id"]: item for item in report["findings"]}


def compared(tmp_path, before, after, cluster=CLUSTER):
    """The findings of a change from one list of policies to another."""
    return findings(
        scan(tmp_path / "base", *cluster, *before),
        scan(tmp_path / "head", *cluster, *after),
    )


def signals(found, prefix, node_id=WEB):
    return [
        signal
        for signal in found.get(node_id, {"signals": []})["signals"]
        if signal.startswith(prefix)
    ]


# The selectors that admit.


def test_reproduction_of_a_widened_selector_is_a_finding(tmp_path):
    found = compared(
        tmp_path,
        [policy(([in_namespaces({"matchLabels": {"team": "ops"}})], None))],
        [policy(([in_namespaces(team("ops", "partners"))], None))],
    )

    assert list(found) == [WEB]
    assert (found[WEB]["score"], found[WEB]["severity"]) == (4, "medium")
    assert found[WEB]["signals"] == [
        "node_type=workload",
        f"{WIDENED}=ingress",
        "changed=network_peers",
    ]
    assert found[WEB]["reason"] == (
        "Network policy peers widened: ingress admits pods that the base did not "
        "show as admitted"
    )


def test_unchanged_policy_is_no_finding(tmp_path):
    policies = [policy(([in_namespaces(team("ops", "partners"))], None))]

    assert compared(tmp_path, policies, policies) == {}


def test_narrowed_selector_does_not_read_as_wider_access(tmp_path):
    found = compared(
        tmp_path,
        [policy(([in_namespaces(team("ops", "partners"))], None))],
        [policy(([in_namespaces(team("ops"))], None))],
    )

    assert list(found) == [WEB]
    assert found[WEB]["score"] == 1
    assert found[WEB]["signals"] == ["node_type=workload", "changed=network_peers"]


def test_selector_of_every_namespace_in_place_of_named_ones_is_a_finding(tmp_path):
    named = {
        "matchExpressions": [
            {"key": NAME, "operator": "In", "values": ["shop", "monitoring"]}
        ]
    }
    found = compared(
        tmp_path,
        [policy(([in_namespaces(named)], None))],
        [policy(([in_namespaces({})], None))],
    )

    assert signals(found, WIDENED) == [f"{WIDENED}=ingress"]


def test_pod_selector_that_is_widened_past_the_scan_is_a_finding(tmp_path):
    peer = {"matchLabels": {NAME: "monitoring"}}
    found = compared(
        tmp_path,
        [policy(([in_namespaces(peer, app("probe"))], None))],
        [policy(([in_namespaces(peer, app("probe", "agent"))], None))],
    )

    assert signals(found, WIDENED) == [f"{WIDENED}=ingress"]


def test_widened_egress_weighs_less(tmp_path):
    found = compared(
        tmp_path,
        [policy(([in_namespaces(team("ops"))], None), direction="Egress")],
        [policy(([in_namespaces(team("ops", "partners"))], None), direction="Egress")],
    )

    assert signals(found, WIDENED) == [f"{WIDENED}=egress"]
    assert found[WEB]["score"] == 2


def test_narrowed_selector_that_leaves_the_scan_is_not_a_new_access(tmp_path):
    """It selected probe, and what is left of it has a node of its own."""
    found = compared(
        tmp_path,
        [policy(([in_namespaces(team("ops", "partners"))], None))],
        [policy(([in_namespaces(team("partners"))], None))],
    )

    edge = found[f"endpoint:pods:team=partners:->{WEB}:crosses_boundary"]
    assert edge["score"] == 1
    assert edge["signals"] == ["edge_type=crosses_boundary", "access_not_widened"]
    assert signals(found, WIDENED) == []


def test_new_peer_outside_the_scan_keeps_its_score(tmp_path):
    """Its relationship shows it, so the workload does not repeat it."""
    ops = [in_namespaces(team("ops"))]
    found = compared(
        tmp_path,
        [policy((ops, None))],
        [policy((ops, None), ([in_namespaces(team("partners"))], None))],
    )

    edge = found[f"endpoint:pods:team=partners:->{WEB}:crosses_boundary"]
    assert "access_not_widened" not in edge["signals"]
    assert edge["score"] > 1
    assert signals(found, WIDENED) == []


def test_policy_that_isolates_a_workload_widens_nothing(tmp_path):
    """Before it, every peer was admitted."""
    found = compared(tmp_path, [], [policy(([in_namespaces({})], None))])

    assert signals(found, WIDENED) == []


def test_lost_isolation_is_reported_as_such(tmp_path):
    found = compared(tmp_path, [policy(([in_namespaces(team("ops"))], None))], [])

    assert signals(found, WIDENED) == []
    assert signals(found, "network_isolation") == ["network_isolation_removed=ingress"]


def test_record_of_a_workload(tmp_path):
    ports = [
        {"port": 443},
        {"protocol": "UDP", "port": 8000, "endPort": 8100},
        {"port": "http"},
        {"protocol": "SCTP"},
    ]
    graph = scan(
        tmp_path,
        *CLUSTER,
        policy(
            ([in_namespaces(team("ops"), app("probe")), {"podSelector": {}}], ports),
            ([in_namespaces(team("partners"))], None),
            ([{"ipBlock": {"cidr": "10.0.0.0/8"}}], None),
        ),
    )

    texts = ["SCTP", "TCP 443", "TCP http", "UDP 8000-8100"]
    assert node(graph).metadata["network_peers"] == {
        "ingress": [
            {
                "namespaces": [[NAME, "In", ["shop"]]],
                "pods": [],
                "ports": texts,
                "in_scan": True,
            },
            {
                "namespaces": [["team", "In", ["ops"]]],
                "pods": [["app", "In", ["probe"]]],
                "ports": texts,
                "in_scan": True,
            },
            {
                "namespaces": [["team", "In", ["partners"]]],
                "pods": [],
                "ports": [],
                "in_scan": False,
            },
        ]
    }
    assert "network_peers" not in node(graph, PROBE).metadata


def test_isolated_workload_without_a_peer_records_an_empty_list(tmp_path):
    graph = scan(tmp_path, *CLUSTER, policy())

    assert node(graph).metadata["network_peers"] == {"ingress": []}


def test_rule_without_peers_admits_every_pod(tmp_path):
    graph = scan(tmp_path, *CLUSTER, policy((None, [{"port": 443}])))

    assert node(graph).metadata["network_peers"] == {
        "ingress": [
            {"namespaces": [], "pods": [], "ports": ["TCP 443"], "in_scan": False}
        ]
    }


def test_two_policies_are_recorded_together_and_once(tmp_path):
    ops = ([in_namespaces(team("ops"))], None)
    graph = scan(tmp_path, *CLUSTER, policy(ops), policy(ops, name="second"))

    assert len(node(graph).metadata["network_peers"]["ingress"]) == 1


def test_order_of_the_rules_changes_nothing(tmp_path):
    ops, shop = ([in_namespaces(team("ops"))], None), ([{"podSelector": {}}], None)

    assert compared(tmp_path, [policy(ops, shop)], [policy(shop, ops)]) == {}


def test_moved_rule_between_policies_changes_nothing(tmp_path):
    ops, shop = ([in_namespaces(team("ops"))], None), ([{"podSelector": {}}], None)
    found = compared(
        tmp_path, [policy(ops, shop)], [policy(ops), policy(shop, name="second")]
    )

    assert found == {}


def test_workload_that_may_be_isolated_records_no_peers(tmp_path):
    """Whether the policy selects it hangs on labels that nothing shows."""
    unlabeled = workload("shop", "web")
    del unlabeled["spec"]["template"]["metadata"]
    graph = scan(
        tmp_path,
        namespace("shop"),
        unlabeled,
        {
            **policy(([in_namespaces({})], None)),
            "spec": {
                "podSelector": {"matchLabels": {"app": "web"}},
                "ingress": [{"from": [in_namespaces({})]}],
            },
        },
    )

    assert "network_peers" not in node(graph).metadata


# Rules of the cluster-wide policies.


def cluster_policy(*rules, tier="Admin", priority=10, name="platform", subject=None):
    """A ClusterNetworkPolicy over the shop namespace. A rule is (action,
    peers) or (action, peers, port)."""
    written = []
    for action, peers, *port in rules:
        rule = {"action": action, "from": peers}
        if port:
            rule["protocols"] = [{"tcp": {"destinationPort": {"number": port[0]}}}]
        written.append(rule)
    return {
        "apiVersion": "policy.networking.k8s.io/v1beta1",
        "kind": "ClusterNetworkPolicy",
        "metadata": {"name": name},
        "spec": {
            "tier": tier,
            "priority": priority,
            "subject": subject or {"namespaces": {"matchLabels": {NAME: "shop"}}},
            "ingress": written,
        },
    }


def of(*names):
    return [{"namespaces": {"matchLabels": {NAME: name}}} for name in names]


def labeled(*names):
    return [{"namespaces": team(*names)}]


EVERY = [{"namespaces": {}}]


def baseline(*rules, **options):
    return cluster_policy(*rules, tier="Baseline", name="baseline", **options)


def test_widened_allow_of_the_admin_tier_is_a_finding(tmp_path):
    closed = policy()
    found = compared(
        tmp_path,
        [closed, cluster_policy(("Accept", labeled("ops")))],
        [closed, cluster_policy(("Accept", labeled("ops", "partners")))],
    )

    assert signals(found, WIDENED) == [f"{WIDENED}=ingress"]


def test_reproduction_of_a_narrowed_deny_is_a_finding(tmp_path):
    found = compared(
        tmp_path,
        [baseline(("Deny", of("a", "b")))],
        [baseline(("Deny", of("a")))],
    )

    assert list(found) == [WEB]
    assert (found[WEB]["score"], found[WEB]["severity"]) == (4, "medium")
    assert signals(found, NARROWED) == [f"{NARROWED}=ingress"]
    assert found[WEB]["reason"] == (
        "Cluster-wide network deny changed: ingress is not shown to deny what "
        "the base denied"
    )


@pytest.mark.parametrize(
    ("before", "after"),
    [
        # Fewer ports.
        ([("Deny", of("a"))], [("Deny", of("a"), 443)]),
        (
            [("Accept", of("x")), ("Deny", EVERY)],
            [("Accept", of("z")), ("Deny", EVERY)],
        ),
        (
            [("Accept", of("x")), ("Deny", EVERY)],
            [("Accept", of("x", "z")), ("Deny", EVERY)],
        ),
        # An Allow in front of a partial Deny.
        ([("Deny", of("a"))], [("Accept", of("a")), ("Deny", of("a"))]),
        ([("Deny", of("a"))], [("Pass", of("a")), ("Deny", of("a"))]),
        (
            [("Deny", of("a")), ("Accept", of("a")), ("Deny", of("b"))],
            [("Accept", of("a")), ("Deny", of("a")), ("Deny", of("b"))],
        ),
        ([("Deny", labeled("ops", "x"))], [("Deny", labeled("ops"))]),
        ([("Deny", of("a"))], [("Deny", of("b"))]),
    ],
)
@pytest.mark.parametrize("tier", ["Admin", "Baseline"])
def test_deny_that_may_cover_less_is_a_finding(tmp_path, tier, before, after):
    found = compared(
        tmp_path,
        [cluster_policy(*before, tier=tier)],
        [cluster_policy(*after, tier=tier)],
    )

    assert signals(found, NARROWED) == [f"{NARROWED}=ingress"]


@pytest.mark.parametrize(
    ("before", "after"),
    [
        ([("Deny", of("a"))], [("Deny", of("a", "b"))]),
        ([("Deny", of("a"), 443)], [("Deny", of("a"))]),
        ([("Deny", of("a"), 443)], [("Deny", of("a", "b"), 443)]),
        (
            [("Accept", of("x", "z"), 443), ("Deny", EVERY)],
            [("Accept", of("x"), 443), ("Deny", EVERY)],
        ),
        ([("Deny", labeled("ops"))], [("Deny", labeled("ops", "x"))]),
        (
            [("Accept", of("x", "z")), ("Deny", EVERY)],
            [("Accept", of("x")), ("Deny", EVERY)],
        ),
        ([("Accept", of("x")), ("Deny", of("a"))], [("Deny", of("a"))]),
        ([("Deny", of("a", "b"))], [("Deny", of("b")), ("Deny", of("a"))]),
        ([("Deny", of("a"))], [("Deny", of("a")), ("Accept", of("b"))]),
    ],
)
@pytest.mark.parametrize("tier", ["Admin", "Baseline"])
def test_deny_that_covers_no_less_adds_no_points(tmp_path, tier, before, after):
    found = compared(
        tmp_path,
        [cluster_policy(*before, tier=tier)],
        [cluster_policy(*after, tier=tier)],
    )

    assert signals(found, NARROWED) == []
    assert found.get(WEB, {"score": 1})["score"] == 1


def test_priority_that_keeps_the_order_changes_nothing(tmp_path):
    def policies(first, second):
        return [
            cluster_policy(("Accept", of("x")), priority=first, name="a"),
            cluster_policy(("Deny", of("a")), priority=second, name="b"),
        ]

    assert compared(tmp_path / "same", policies(1, 2), policies(5, 9)) == {}
    swapped = compared(tmp_path / "swapped", policies(2, 1), policies(1, 2))
    assert signals(swapped, NARROWED) == [f"{NARROWED}=ingress"]


def test_tied_policy_may_come_before_the_deny(tmp_path):
    deny = cluster_policy(("Deny", of("a")), name="b")
    found = compared(
        tmp_path, [deny], [deny, cluster_policy(("Accept", of("a")), name="z")]
    )

    assert signals(found, NARROWED) == [f"{NARROWED}=ingress"]


def test_tied_policy_of_the_base_does_not_excuse_an_allow(tmp_path):
    """It may have come after the Deny, which then held."""
    deny = cluster_policy(("Deny", of("a")), name="b", priority=5)
    found = compared(
        tmp_path,
        [deny, cluster_policy(("Accept", of("a")), name="a", priority=5)],
        [deny, cluster_policy(("Accept", of("a")), name="a", priority=1)],
    )

    assert signals(found, NARROWED) == [f"{NARROWED}=ingress"]


def test_allow_behind_a_pass_does_not_excuse_one_that_is_reached(tmp_path):
    """The Pass took the traffic to the baseline tier, which denied it."""
    denied = baseline(("Deny", of("a")))
    found = compared(
        tmp_path,
        [cluster_policy(("Pass", of("a")), ("Accept", of("a"))), denied],
        [cluster_policy(("Accept", of("a"))), denied],
    )

    assert signals(found, NARROWED) == [f"{NARROWED}=ingress"]


def test_pass_does_not_stand_before_a_baseline_deny(tmp_path):
    denied = baseline(("Deny", of("a")))
    found = compared(tmp_path, [denied], [cluster_policy(("Pass", of("a"))), denied])

    assert signals(found, NARROWED) == []


def test_partial_deny_that_goes_is_reported_as_removed(tmp_path):
    found = compared(tmp_path, [baseline(("Deny", of("a")))], [])

    assert signals(found, NARROWED) == []
    assert signals(found, "cluster_network_deny") == [
        "cluster_network_deny_removed=ingress"
    ]


def test_record_of_the_rules_ends_with_the_last_deny(tmp_path):
    graph = scan(
        tmp_path,
        *CLUSTER,
        cluster_policy(("Pass", of("x"), 443), ("Deny", of("a"))),
        baseline(("Deny", labeled("ops")), ("Accept", of("b"))),
    )

    def peer(key, value):
        return {"namespaces": [[key, "In", [value]]], "pods": []}

    assert node(graph).metadata["cluster_network_rules"] == {
        "ingress": [
            {
                "action": "pass",
                "tier": "admin",
                "order": [0, 0],
                "peers": [peer(NAME, "x")],
                "ports": ["TCP 443"],
            },
            {
                "action": "deny",
                "tier": "admin",
                "order": [0, 0],
                "peers": [peer(NAME, "a")],
                "ports": [],
            },
            {
                "action": "deny",
                "tier": "baseline",
                "order": [1, 0],
                "peers": [peer("team", "ops")],
                "ports": [],
            },
        ]
    }


@pytest.mark.parametrize(
    "policies",
    [
        [],
        [baseline(("Deny", EVERY))],
        [baseline(("Accept", of("a")))],
        # Whether it applies is not known, and is a gap of the scan.
        [baseline(("Deny", of("a")), subject={"namespaces": team("shop")})],
        # The NetworkPolicy ends the baseline tier for the workload.
        [policy(), baseline(("Deny", of("a")))],
    ],
)
def test_rules_are_recorded_for_a_partial_deny_only(tmp_path, policies):
    cluster = [workload("shop", "web")]
    graph = scan(tmp_path, *cluster, *policies)

    assert "cluster_network_rules" not in node(graph).metadata


def test_policy_that_may_apply_leaves_no_record_of_the_rules(tmp_path):
    graph = scan(
        tmp_path,
        workload("shop", "web"),
        cluster_policy(("Deny", of("a"))),
        cluster_policy(
            ("Accept", of("a")),
            name="maybe",
            priority=1,
            subject={"namespaces": team("shop")},
        ),
    )

    assert node(graph).metadata["cluster_network_deny"]["ingress"] == "some"
    assert "cluster_network_rules" not in node(graph).metadata


# A Pass of the admin tier hands on to the baseline tier.


@pytest.mark.parametrize(
    ("policies", "state"),
    [
        ([cluster_policy(("Pass", of("x"))), baseline(("Deny", EVERY))], "all_pods"),
        (
            [
                cluster_policy(("Pass", of("x")), ("Deny", EVERY)),
                baseline(("Deny", EVERY)),
            ],
            "all_pods",
        ),
        ([cluster_policy(("Pass", of("x")), ("Deny", EVERY))], "some"),
        (
            [cluster_policy(("Accept", of("x"))), baseline(("Deny", EVERY))],
            "some",
        ),
        (
            [
                cluster_policy(("Pass", of("x"))),
                baseline(("Accept", of("x")), ("Deny", EVERY)),
            ],
            "some",
        ),
        (
            [
                cluster_policy(("Pass", of("x"))),
                baseline(("Pass", of("x")), ("Deny", EVERY)),
            ],
            "some",
        ),
        # Nothing reaches an Allow behind a Deny of every pod.
        (
            [
                cluster_policy(("Pass", of("x")), ("Deny", EVERY)),
                cluster_policy(("Accept", of("x")), priority=20, name="later"),
                baseline(("Deny", EVERY)),
            ],
            "all_pods",
        ),
        (
            [
                cluster_policy(("Pass", of("x"))),
                cluster_policy(("Accept", of("x")), priority=20, name="later"),
                baseline(("Deny", EVERY)),
            ],
            "some",
        ),
        # A NetworkPolicy decides for what is handed on, and not the baseline.
        (
            [
                policy(),
                cluster_policy(("Pass", of("x")), ("Deny", EVERY)),
                baseline(("Deny", EVERY)),
            ],
            "some",
        ),
    ],
)
def test_pass_of_the_admin_tier_leads_to_the_baseline_tier(tmp_path, policies, state):
    graph = scan(tmp_path, *CLUSTER, *policies)

    assert node(graph).metadata["cluster_network_deny"]["ingress"] == state


def test_peers_behind_a_deny_of_every_pod_are_not_recorded(tmp_path):
    ops = policy(([in_namespaces(team("ops"))], None))
    wide = policy(([in_namespaces({})], None))
    closed = cluster_policy(("Deny", EVERY))

    assert compared(tmp_path / "closed", [ops, closed], [wide, closed]) == {}
    # The Deny is all that the change adds: nothing is admitted any more.
    found = compared(tmp_path / "added", [ops], [wide, closed])
    assert signals(found, WIDENED) == []
    found = compared(tmp_path / "removed", [ops, closed], [wide])
    assert "cluster_network_deny_removed=ingress" in found[WEB]["signals"]


def test_deny_that_kept_an_outside_peer_out_is_lost_with_a_narrower_selector(
    tmp_path,
):
    """The relationship is new because the Deny is gone, and is no access
    that the base granted."""
    peers = policy(([in_namespaces(team("ops", "partners"))], None))
    partners = policy(([in_namespaces(team("partners"))], None))
    denied = cluster_policy(("Deny", labeled("partners")))
    found = compared(tmp_path, [peers, denied], [partners])

    edge = found[f"endpoint:pods:team=partners:->{WEB}:crosses_boundary"]
    assert "access_not_widened" not in edge["signals"]


def test_deny_that_covers_less_leaves_a_narrower_selector_a_new_access(tmp_path):
    peers = policy(([in_namespaces(team("ops", "partners"))], None))
    partners = policy(([in_namespaces(team("partners"))], None))
    found = compared(
        tmp_path,
        [peers, cluster_policy(("Deny", labeled("partners") + of("a")))],
        [partners, cluster_policy(("Deny", of("a")))],
    )

    edge = found[f"endpoint:pods:team=partners:->{WEB}:crosses_boundary"]
    assert "access_not_widened" not in edge["signals"]
    assert signals(found, NARROWED) == [f"{NARROWED}=ingress"]


def test_new_address_range_beside_a_narrower_selector_keeps_its_score(tmp_path):
    """An address range is in no record, so no record can excuse it."""
    block = {"ipBlock": {"cidr": "0.0.0.0/0"}}
    found = compared(
        tmp_path,
        [policy(([in_namespaces(team("ops", "partners"))], None))],
        [policy(([in_namespaces(team("ops")), block], None))],
    )

    edge = found[f"endpoint:cidr:0.0.0.0/0->{WEB}:crosses_boundary"]
    assert "access_not_widened" not in edge["signals"]
    assert edge["score"] > 1


def test_admin_rule_that_does_not_admit_is_not_a_recorded_peer(tmp_path):
    graph = scan(
        tmp_path,
        *CLUSTER,
        policy(),
        cluster_policy(("Deny", of("a")), ("Pass", of("b")), ("Accept", of("c"))),
    )

    (peer,) = node(graph).metadata["network_peers"]["ingress"]
    assert peer["namespaces"] == [[NAME, "In", ["c"]]]


def test_baseline_rules_of_an_isolated_workload_are_not_recorded(tmp_path):
    graph = scan(
        tmp_path,
        *CLUSTER,
        policy(),
        cluster_policy(("Deny", of("a"))),
        baseline(("Deny", of("b"))),
    )

    (rule_,) = node(graph).metadata["cluster_network_rules"]["ingress"]
    assert rule_["tier"] == "admin"


def many(count, *names):
    return policy(
        *(([in_namespaces(team(f"t{number}"))], None) for number in range(count)),
        ([in_namespaces(team(*names))], None),
    )


def test_long_record_is_a_digest_and_any_change_of_it_is_a_finding(tmp_path):
    graph = scan(tmp_path / "one", *CLUSTER, many(300, "ops"))
    digest = node(graph).metadata["network_peers"]["ingress"]

    assert digest.startswith("sha256:") and len(digest) == 71
    unchanged = compared(tmp_path / "two", [many(300, "ops")], [many(300, "ops")])
    assert unchanged == {}
    found = compared(tmp_path / "three", [many(300, "ops")], [many(299, "ops")])
    assert signals(found, WIDENED) == [f"{WIDENED}=ingress"]


def test_long_record_of_rules_is_a_digest(tmp_path):
    def denies(count):
        return cluster_policy(("Deny", of(*(f"n{item}" for item in range(count)))))

    graph = scan(tmp_path / "one", *CLUSTER, denies(300))
    digest = node(graph).metadata["cluster_network_rules"]["ingress"]

    assert digest.startswith("sha256:") and len(digest) == 71
    assert compared(tmp_path / "two", [denies(300)], [denies(300)]) == {}
    found = compared(tmp_path / "three", [denies(300)], [denies(299)])
    assert signals(found, NARROWED) == [f"{NARROWED}=ingress"]


def test_named_namespaces_are_recorded_one_by_one(tmp_path):
    """Two peers that become one selector with both names admit the same."""
    both = {"matchExpressions": [{"key": NAME, "operator": "In", "values": ["b", "a"]}]}

    def named(name):
        return in_namespaces({"matchLabels": {NAME: name}})

    found = compared(
        tmp_path,
        [policy(([named("a"), named("b")], None))],
        [policy(([in_namespaces(both)], None))],
    )
    assert found == {}


# Artifacts, which are untrusted input.


def record(peers=None, rules=None, isolation="isolated", deny="none"):
    metadata = {
        "network_isolation": {"ingress": isolation, "egress": "unrestricted"},
        "cluster_network_deny": {"ingress": deny, "egress": "none"},
    }
    if peers is not None:
        metadata["network_peers"] = peers
    if rules is not None:
        metadata["cluster_network_rules"] = rules
    return BoundaryGraph([Node(WEB, NodeType.WORKLOAD, "web", metadata)], [])


NONE: list = []


def entry(namespaces=NONE, pods=NONE, ports=NONE, in_scan=True):

    return {
        "namespaces": namespaces,
        "pods": pods,
        "ports": ports,
        "in_scan": in_scan,
    }


def rule(action="deny", tier="baseline", order=(0, 0), peers=None, ports=()):
    return {
        "action": action,
        "tier": tier,
        "order": list(order),
        "peers": (
            [{"namespaces": [["a", "Exists", []]], "pods": []}]
            if peers is None
            else peers
        ),
        "ports": list(ports),
    }


@pytest.mark.parametrize("head", [None, [], {}, {"ingress": "x"}, {"ingress": [7]}])
def test_head_without_a_readable_record_of_peers_counts_as_wider(head):
    found = findings(record({"ingress": []}), record(head))

    assert signals(found, WIDENED) == [f"{WIDENED}=ingress"]


@pytest.mark.parametrize("base", [None, [], {}, {"ingress": "x"}])
def test_base_without_a_record_of_peers_says_nothing(base):
    """A snapshot of an earlier version has none."""
    found = findings(record(base), record({"ingress": [entry()]}))

    assert signals(found, WIDENED) == []
    assert found[WEB]["score"] == 1


@pytest.mark.parametrize("head", [None, [], {}, {"ingress": "x"}, {"ingress": [7]}])
def test_head_without_a_readable_record_of_rules_counts_as_narrower(head):
    found = findings(
        record(rules={"ingress": [rule()]}, deny="some"),
        record(rules=head, deny="some"),
    )

    assert signals(found, NARROWED) == [f"{NARROWED}=ingress"]


@pytest.mark.parametrize("base", [None, [], {}, {"ingress": "x"}])
def test_base_without_a_record_of_rules_says_nothing(base):
    found = findings(
        record(rules=base, deny="some"), record(rules={"ingress": []}, deny="some")
    )

    assert signals(found, NARROWED) == []


# Whether one selector takes everything that another does.

OPS = ["team", "In", ["ops"]]


@pytest.mark.parametrize(
    ("base", "head", "expected"),
    [
        ([], [OPS], True),
        ([OPS], [], False),
        ([OPS], [OPS, ["tier", "Exists", []]], True),
        ([["team", "In", ["ops", "x"]]], [OPS], True),
        ([OPS], [["team", "In", ["ops", "x"]]], False),
        ([OPS], [["team", "In", ["ops", "x"]], ["team", "In", ["ops", "y"]]], True),
        ([["team", "Exists", []]], [OPS], True),
        ([["team", "Exists", []]], [["team", "NotIn", ["x"]]], False),
        ([["team", "DoesNotExist", []]], [["team", "DoesNotExist", []]], True),
        ([["team", "DoesNotExist", []]], [["team", "NotIn", ["x"]]], False),
        ([["team", "NotIn", ["x"]]], [OPS], True),
        ([["team", "NotIn", ["ops"]]], [OPS], False),
        ([["team", "NotIn", ["x"]]], [["team", "DoesNotExist", []]], True),
        ([["team", "NotIn", ["x"]]], [["team", "NotIn", ["x", "y"]]], True),
        ([["team", "NotIn", ["x", "y"]]], [["team", "NotIn", ["x"]]], False),
        (
            [["team", "NotIn", ["x", "y"]]],
            [["team", "NotIn", ["x"]], ["team", "NotIn", ["y"]]],
            True,
        ),
        ([["team", "NotIn", ["x"]]], [["other", "Exists", []]], False),
        ([], [["team", "Near", ["x"]]], False),
        ([["team", "Near", ["x"]]], [OPS], False),
        ([], [["team", "In"]], False),
        ([], [["team", "In", []]], False),
        ([], [["team", "Exists", ["x"]]], False),
        ([], [["team", "In", [7]]], False),
        ([], "text", False),
        ("text", [OPS], False),
    ],
)
def test_selector_covers_another(base, head, expected):
    assert admits_no_more([entry(base)], [entry(head)]) is expected
    assert admits_no_more([entry(pods=base)], [entry(pods=head)]) is expected


@pytest.mark.parametrize(
    ("base", "head", "expected"),
    [
        ([], [], True),
        ([], ["TCP 443"], True),
        (["TCP 443"], [], False),
        (["TCP 443", "TCP 80"], ["TCP 443"], True),
        (["TCP 443"], ["TCP 443", "TCP 80"], False),
        (["TCP"], ["TCP 443"], True),
        (["TCP"], ["UDP 443"], False),
        (["TCP 443"], ["TCP"], False),
        (["TCP 400-500"], ["TCP 443"], True),
        (["TCP 400-500"], ["TCP 400-450"], True),
        (["TCP 400-500"], ["TCP 450-501"], False),
        (["TCP 400-500"], ["UDP 443"], False),
        (["TCP http"], ["TCP http"], True),
        (["TCP 80"], ["TCP http"], False),
        (["named http"], ["named http"], True),
        ("text", ["TCP 443"], False),
    ],
)
def test_ports_cover_others(base, head, expected):
    assert admits_no_more([entry(ports=base)], [entry(ports=head)]) is expected


def test_peer_is_not_covered_by_two_that_each_take_a_part():
    either = entry([["team", "In", ["a", "b"]]])

    assert not admits_no_more(
        [entry([["team", "In", ["a"]]]), entry([["team", "In", ["b"]]])], [either]
    )


@pytest.mark.parametrize(
    ("base", "head", "expected"),
    [
        ("10.0.0.0/8", "10.0.0.0/8", True),
        ("10.1.0.0/16", "10.0.0.0/8", True),
        ("10.0.0.0/8", "10.1.0.0/16", False),
        ("10.0.0.0/8", "2001:db8::/32", False),
        ("x", "10.0.0.0/8", False),
        ("10.0.0.0/8", "x", False),
        ("10.0.0.0/8", 7, False),
        (7, "0.0.0.0/0", False),
    ],
)
def test_deny_of_an_address_range_covers_another(base, head, expected):
    before = [rule(peers=[{"network": base}])]

    assert denies_kept(before, [rule(peers=[{"network": head}])]) is expected


def test_deny_of_pods_does_not_cover_a_deny_of_addresses():
    addresses = rule(peers=[{"network": "10.0.0.0/8"}])
    pods = rule(peers=[{"namespaces": [], "pods": []}])

    assert not denies_kept([addresses], [pods])
    assert not denies_kept([pods], [addresses])


@pytest.mark.parametrize(
    "changes",
    [
        {"action": "drop"},
        {"tier": "other"},
        {"order": [0]},
        {"order": "ab"},
        {"order": [True, 0]},
        {"peers": 7},
        {"peers": [7]},
        {"ports": 7},
        {"ports": [7]},
    ],
)
def test_malformed_rule_of_the_head_shows_nothing(changes):
    assert not denies_kept([rule()], [rule(), rule() | changes])


def test_comparison_of_many_rules_ends():
    """Without a limit this would compare for hours."""
    many = [
        item
        for number in range(400)
        for item in (
            rule("allow", peers=[{"network": f"10.{number % 250}.0.0/16"}]),
            rule(peers=[{"namespaces": [[f"k{number}", "Exists", []]], "pods": []}]),
        )
    ]

    assert denies_kept(many, [*many, rule()]) is False


def test_environments_record_their_own_peers(tmp_path):
    for name, selector in (("prod", team("ops")), ("staging", {})):
        scan(
            tmp_path / name,
            *CLUSTER,
            policy(([in_namespaces(selector)], None)),
        )
    graph = parse_k8s_environments(str(tmp_path), ["prod", "staging"])

    def namespaces(name):
        found = node(graph, f"workload:{name}/shop:web").metadata["network_peers"]
        return [item["namespaces"] for item in found["ingress"]]

    assert namespaces("prod") == [[["team", "In", ["ops"]]]]
    assert namespaces("staging") == [[]]


def test_documentation_describes_the_records():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    formats = (ROOT / "docs" / "formats.md").read_text(encoding="utf-8")

    for name in ("network_peers", "cluster_network_rules", WIDENED, NARROWED):
        assert f"`{name}`" in readme, name
        assert f"`{name}`" in formats, name
