"""Changes to network policies that widen access and add no relationship."""

import json

import pytest

from boundarydiff.diff.diff import compute_diff
from boundarydiff.diff.network_peers import admits_no_more
from boundarydiff.diff.risk import assess_diff_risk
from boundarydiff.parsers.environments import parse_k8s_environments
from boundarydiff.parsers.k8s import parse_k8s_manifests
from boundarydiff.policy.policy import check_policy

pytestmark = pytest.mark.filterwarnings("ignore:.*NetworkPolicy .*:UserWarning")

WEB = "workload:shop:web"
NAME = "kubernetes.io/metadata.name"
SHOP = "boundary:network_policy:shop:p"
GENERATED = "k8s.network_policy_unresolved"


def deployment(name="web", labels="app: web", kind="Deployment", spec=""):
    return (
        f"apiVersion: apps/v1\nkind: {kind}\n"
        f"metadata: {{name: {name}, namespace: shop}}\n"
        f"spec: {{template: {{metadata: {{labels: {{{labels}}}}},"
        f" spec: {{{spec}containers: [{{name: c, image: x/app:1}}]}}}}}}\n"
    )


def service(name="web", selector="app: web"):
    return (
        "apiVersion: v1\nkind: Service\n"
        f"metadata: {{name: {name}, namespace: shop}}\n"
        f"spec: {{type: ClusterIP, selector: {{{selector}}}, ports: [{{port: 80}}]}}\n"
    )


def policy(spec, name="p", namespace="shop"):
    return (
        "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\n"
        f"metadata: {{name: {name}, namespace: {namespace}}}\nspec: {{{spec}}}\n"
    )


def namespace(name, labels):
    return f"apiVersion: v1\nkind: Namespace\nmetadata: {{name: {name}, labels: {{{labels}}}}}\n"


def admin(rules, subject="namespaces: {}", priority=10, name="gate"):
    return (
        "apiVersion: policy.networking.k8s.io/v1alpha1\nkind: AdminNetworkPolicy\n"
        f"metadata: {{name: {name}}}\n"
        f"spec: {{priority: {priority}, subject: {{{subject}}}, ingress: [{rules}]}}\n"
    )


def baseline(rules, subject="namespaces: {}"):
    return (
        "apiVersion: policy.networking.k8s.io/v1alpha1\n"
        "kind: BaselineAdminNetworkPolicy\nmetadata: {name: default}\n"
        f"spec: {{subject: {{{subject}}}, ingress: [{rules}]}}\n"
    )


CILIUM = (
    "apiVersion: cilium.io/v2\nkind: CiliumNetworkPolicy\n"
    "metadata: {name: l7, namespace: shop}\n"
    "spec: {endpointSelector: {matchLabels: {app: web}}}\n"
)
CALICO = (
    "apiVersion: projectcalico.org/v3\nkind: GlobalNetworkPolicy\n"
    "metadata: {name: dns}\nspec: {selector: all()}\n"
)
DENY_ALL = "podSelector: {}, policyTypes: [Ingress, Egress]"
ONLY_WEB = "podSelector: {matchLabels: {app: web}}, policyTypes: [Ingress]"


def scan(path, *documents):
    path.mkdir(parents=True, exist_ok=True)
    (path / "m.yaml").write_text("---\n".join(documents), encoding="utf-8")
    return parse_k8s_manifests(str(path))


def compared(tmp_path, base, head):
    before = scan(tmp_path / "base", *base)
    after = scan(tmp_path / "head", *head)
    diff = compute_diff(before, after)
    risk = assess_diff_risk(diff, after)
    return before, after, diff, risk


def findings(tmp_path, base, head):
    risk = compared(tmp_path, base, head)[3]
    return {item["id"]: item for item in risk["findings"]}


def blocked(tmp_path, diff, rules):
    path = tmp_path / "policy.yaml"
    path.write_text(f"rules:\n{rules}", encoding="utf-8")
    return check_policy(diff, str(path))


def node(graph, node_id):
    return next((item for item in graph.nodes if item.id == node_id), None)


# A policy of another project that the scan does not read.


@pytest.mark.parametrize("foreign", [CILIUM, CALICO])
def test_a_default_deny_removed_beside_a_foreign_policy_is_reported(tmp_path, foreign):
    base = [deployment(), foreign, policy(DENY_ALL)]
    _, _, diff, risk = compared(tmp_path, base, base[:2])
    (finding,) = [item for item in risk["findings"] if item["id"] == WEB]
    assert finding["score"] == 10
    assert finding["reason"] == (
        "NetworkPolicy isolation removed: ingress is now unrestricted, "
        "egress is now unrestricted"
    )
    (violation,) = blocked(tmp_path, diff, "  - type: require_network_isolation\n")
    assert violation["context"]["node"] == WEB


@pytest.mark.parametrize("foreign", [CILIUM, CALICO])
def test_a_workload_renamed_out_of_its_policy_beside_a_foreign_one(tmp_path, foreign):
    base = [deployment(), foreign, policy(ONLY_WEB)]
    head = [deployment("api", "app: api"), foreign, policy(ONLY_WEB)]
    found = findings(tmp_path, base, head)["workload:shop:api"]
    assert "network_isolation_not_replaced=ingress" in found["signals"]


def test_a_foreign_policy_that_is_added_is_reported_once_for_each_direction(tmp_path):
    base = [deployment(), policy(DENY_ALL)]
    found = findings(tmp_path, base, [*base, CILIUM])[WEB]
    assert "ingress is now unknown" in found["reason"]
    assert not any("peers_widened" in signal for signal in found["signals"])


def test_peers_widened_beside_a_foreign_policy_are_reported(tmp_path):
    def allows(team):
        peer = f"[{{from: [{{namespaceSelector: {{matchLabels: {{{team}}}}}}}]}}]"
        return [deployment(), CILIUM, policy(f"{ONLY_WEB}, ingress: {peer}")]

    # Both selectors take the pods of a workload, so no relationship differs.
    other = deployment("ops", "app: ops").replace("namespace: shop", "namespace: ops")
    space = namespace("ops", "team: ops, tier: tools")
    found = findings(
        tmp_path,
        [*allows("team: ops, tier: tools"), other, space],
        [*allows("team: ops"), other, space],
    )
    assert found[WEB]["signals"].count("network_peers_widened=ingress") == 1


def test_pods_on_the_host_network_lose_nothing_with_a_policy(tmp_path):
    workload = deployment(spec="hostNetwork: true, ")
    found = findings(tmp_path, [workload, policy(DENY_ALL)], [workload])[WEB]
    assert found["score"] == 1


# A Service and the pods behind it.


def test_the_state_of_a_workload_is_not_that_of_a_service_of_its_name(tmp_path):
    rest = [
        deployment("web-green", "app: web, color: green"),
        service(selector="app: web, color: green"),
        policy(ONLY_WEB),
    ]
    found = findings(
        tmp_path,
        [deployment(labels="app: web, color: blue"), *rest],
        [deployment(labels="app: old, color: blue"), *rest],
    )
    assert "ingress is now unrestricted" in found[WEB]["reason"]


def test_a_service_has_the_labels_of_the_pods_it_selects(tmp_path):
    documents = [
        deployment("api", "app: api, tier: be"),
        service("api-svc", "app: api"),
        policy("podSelector: {matchLabels: {tier: be}}, policyTypes: [Ingress]"),
    ]
    graph = scan(tmp_path, *documents)
    assert not graph.coverage.gaps
    state = node(graph, "workload:shop:api-svc").metadata["network_isolation"]
    assert state == {"ingress": "isolated", "egress": "unrestricted"}


@pytest.mark.parametrize(
    "others, state",
    [
        # Every pod behind the Service carries the label.
        (["app: api, tier: be, color: green"], "isolated"),
        # Some of them do not.
        (["app: api, tier: fe"], "unknown"),
        (["app: api"], "unknown"),
    ],
)
def test_a_service_over_several_workloads_is_as_isolated_as_all_of_them(
    tmp_path, others, state
):
    graph = scan(
        tmp_path,
        deployment("api", "app: api, tier: be"),
        *(deployment(f"api-{n}", labels) for n, labels in enumerate(others)),
        service("api-svc", "app: api"),
        policy("podSelector: {matchLabels: {tier: be}}, policyTypes: [Ingress]"),
    )
    found = node(graph, "workload:shop:api-svc").metadata["network_isolation"]
    assert found["ingress"] == state
    assert (not graph.coverage.gaps) is (state == "isolated")


def test_a_service_whose_pods_are_not_in_the_scan_stays_a_gap(tmp_path):
    graph = scan(
        tmp_path,
        service("api-svc", "app: api"),
        policy("podSelector: {matchLabels: {tier: be}}, policyTypes: [Ingress]"),
    )
    assert GENERATED in {gap.code for gap in graph.coverage.gaps}
    state = node(graph, "workload:shop:api-svc").metadata["network_isolation"]
    assert state["ingress"] == "unknown"


def test_two_workloads_of_one_name_are_as_isolated_as_the_open_one(tmp_path):
    graph = scan(
        tmp_path,
        deployment(labels="app: web"),
        deployment(labels="app: other", kind="StatefulSet"),
        policy(ONLY_WEB),
    )
    assert node(graph, WEB).metadata["network_isolation"]["ingress"] == "unrestricted"


# An empty policyTypes is filled in by the API server like an absent one.


def test_an_empty_list_of_policy_types_is_an_absent_one(tmp_path):
    def spec(types, rules):
        return f"podSelector: {{}}, {types}{rules}"

    anyone = "ingress: [{from: [{ipBlock: {cidr: 0.0.0.0/0}}]}]"
    egress = "egress: [{to: [{podSelector: {}}]}]"
    for number, rules in enumerate(("ingress: []", anyone, egress)):
        absent = scan(
            tmp_path / f"a{number}", deployment(), policy(spec("", f"{rules}"))
        )
        empty = scan(
            tmp_path / f"e{number}",
            deployment(),
            policy(spec("policyTypes: [], ", rules)),
        )
        assert compute_diff(absent, empty) == compute_diff(empty, absent)
        assert empty.nodes == absent.nodes
    assert (
        findings(
            tmp_path,
            [deployment(), policy(spec("policyTypes: [], ", "ingress: []"))],
            [deployment(), policy(spec("policyTypes: [], ", anyone))],
        )[f"endpoint:cidr:0.0.0.0/0->{WEB}:crosses_boundary"]["severity"]
        == "critical"
    )


# Policies in a scan without the workloads that they select.

INFRA = namespace("infra", "a: b")
DENY = "{name: deny, action: Deny, from: [{namespaces: {}}]}"
ALLOW = "{name: deny, action: Allow, from: [{namespaces: {}}]}"


@pytest.mark.parametrize(
    "document, node_id",
    [
        (policy(DENY_ALL), SHOP),
        (admin(DENY), "boundary:cluster_network_policy:AdminNetworkPolicy:gate"),
        (
            baseline(DENY),
            "boundary:cluster_network_policy:BaselineAdminNetworkPolicy:default",
        ),
    ],
)
def test_a_deny_without_a_workload_is_a_gap_and_shows_when_it_goes(
    tmp_path, document, node_id
):
    before, after, diff, risk = compared(tmp_path, [INFRA, document], [INFRA])
    (gap,) = before.coverage.gaps
    assert gap.code == GENERATED
    assert "matched no modeled workloads" in gap.message
    assert [item.id for item in diff.removed_nodes] == [node_id]
    (finding,) = risk["findings"]
    assert (finding["kind"], finding["change"]) == ("node", "removed")
    assert finding["id"] == node_id
    assert finding["severity"] == "high" or finding["severity"] == "critical"
    assert "network_policy_removed=ingress" in finding["signals"]
    rule = "  - {type: block_severity_at_or_above, severity: high}\n"
    assert blocked(tmp_path, diff, rule)
    accepted = f"exceptions:\n  - {{node: '{node_id}', reason: moved}}\n"
    assert not blocked(tmp_path, diff, rule + accepted)


def test_a_baseline_deny_without_a_workload_that_becomes_an_allow(tmp_path):
    found = findings(tmp_path, [INFRA, baseline(DENY)], [INFRA, baseline(ALLOW)])
    (finding,) = found.values()
    assert finding["change"] == "modified"
    assert "cluster_network_deny_removed=ingress" in finding["signals"]
    assert finding["severity"] == "high"


def test_a_subject_without_a_workload_that_is_narrowed(tmp_path):
    narrow = "namespaces: {matchLabels: {team: shop}}"
    found = findings(tmp_path, [INFRA, baseline(DENY)], [INFRA, baseline(DENY, narrow)])
    (finding,) = found.values()
    assert "subject_narrowed" in finding["signals"]
    assert finding["severity"] == "high"
    (back,) = findings(
        tmp_path / "back", [INFRA, baseline(DENY, narrow)], [INFRA, baseline(DENY)]
    ).values()
    assert back["severity"] == "low"


@pytest.mark.parametrize(
    "base, head, signal",
    [
        # One direction is given up.
        (
            "podSelector: {}, policyTypes: [Ingress, Egress]",
            "podSelector: {}, policyTypes: [Egress]",
            "network_isolation_removed=ingress",
        ),
        # A rule is added.
        (
            "podSelector: {}, policyTypes: [Ingress]",
            "podSelector: {}, policyTypes: [Ingress],"
            " ingress: [{from: [{namespaceSelector: {}}]}]",
            "network_peers_widened=ingress",
        ),
        (
            "podSelector: {}, policyTypes: [Ingress]",
            "podSelector: {}, policyTypes: [Ingress], ingress: [{}]",
            "network_peers_widened=ingress",
        ),
        # An exception of a range is dropped.
        (
            "podSelector: {}, policyTypes: [Ingress], ingress:"
            " [{from: [{ipBlock: {cidr: 10.0.0.0/8, except: [10.1.0.0/16]}}]}]",
            "podSelector: {}, policyTypes: [Ingress], ingress:"
            " [{from: [{ipBlock: {cidr: 10.0.0.0/8}}]}]",
            "network_peers_widened=ingress",
        ),
        # Fewer pods are isolated.
        (
            "podSelector: {}, policyTypes: [Ingress]",
            "podSelector: {matchLabels: {app: web}}, policyTypes: [Ingress]",
            "subject_narrowed",
        ),
    ],
)
def test_a_network_policy_without_a_workload_that_is_widened(
    tmp_path, base, head, signal
):
    finding = findings(tmp_path / "wide", [policy(base)], [policy(head)])[SHOP]
    assert finding["change"] == "modified"
    assert signal in finding["signals"]
    assert finding["score"] >= 4
    back = findings(tmp_path / "back", [policy(head)], [policy(base)])[SHOP]
    assert back["score"] == 1 or "subject" in signal


def test_a_policy_that_gets_a_workload_is_not_a_removed_one(tmp_path):
    base = [policy(DENY_ALL)]
    found = findings(tmp_path, base, [*base, deployment()])
    assert found[SHOP]["severity"] == "low"
    assert "network_policy_replaced" in found[SHOP]["signals"]
    # A workload that nothing isolates replaces nothing.
    gone = findings(tmp_path / "gone", base, [deployment()])
    assert gone[SHOP]["severity"] == "critical"


def test_a_cluster_wide_policy_that_gets_a_workload_is_not_a_removed_one(tmp_path):
    base = [admin(DENY)]
    found = findings(tmp_path, base, [*base, deployment()])
    node_id = "boundary:cluster_network_policy:AdminNetworkPolicy:gate"
    assert found[node_id]["severity"] == "low"
    gone = findings(tmp_path / "gone", base, [deployment()])
    assert gone[node_id]["severity"] == "high"


def test_a_policy_under_a_new_name_is_replaced(tmp_path):
    found = findings(tmp_path, [policy(DENY_ALL)], [policy(DENY_ALL, name="q")])
    assert found[SHOP]["severity"] == "low"
    # Another one that admits more does not replace it.
    wider = policy(DENY_ALL + ", ingress: [{}]", name="q")
    assert (
        findings(tmp_path / "wider", [policy(DENY_ALL)], [wider])[SHOP]["severity"]
        == "critical"
    )


def test_a_policy_with_a_workload_has_no_node_of_its_own(tmp_path):
    graph = scan(tmp_path, deployment(), policy(DENY_ALL), admin(DENY), baseline(DENY))
    assert not [item.id for item in graph.nodes if "network_policy" in item.id]


def test_a_policy_node_belongs_to_its_environment(tmp_path):
    (tmp_path / "prod").mkdir()
    (tmp_path / "prod" / "p.yaml").write_text(policy(DENY_ALL) + "---\n" + admin(DENY))
    graph = parse_k8s_environments(str(tmp_path), ["prod"])
    assert {item.id for item in graph.nodes} == {
        "boundary:network_policy:prod/shop:p",
        "boundary:cluster_network_policy:prod/AdminNetworkPolicy:gate",
    }


# A declared namespace that a selector takes and that holds no workload.


def test_a_namespace_that_gains_the_label_of_a_peer_is_reported(tmp_path):
    peers = "ingress: [{from: [{namespaceSelector: {matchLabels: {team: ops}}}]}]"
    rest = [deployment(), policy(f"{ONLY_WEB}, {peers}"), namespace("ops", "team: ops")]
    found = findings(
        tmp_path,
        [*rest, namespace("partners", "team: partners")],
        [*rest, namespace("partners", "team: ops")],
    )
    edge = found[f"endpoint:namespace:partners->{WEB}:crosses_boundary"]
    assert edge["severity"] == "medium"


def test_such_a_namespace_shows_beside_one_with_a_workload(tmp_path):
    peers = "ingress: [{from: [{namespaceSelector: {matchLabels: {team: ops}}}]}]"
    probe = deployment("probe", "app: probe").replace("space: shop", "space: ops")
    rest = [deployment(), policy(f"{ONLY_WEB}, {peers}"), namespace("ops", "team: ops")]
    found = findings(
        tmp_path,
        [*rest, probe, namespace("partners", "team: partners")],
        [*rest, probe, namespace("partners", "team: ops")],
    )
    assert f"endpoint:namespace:partners->{WEB}:crosses_boundary" in found
    graph = scan(tmp_path / "ops", *rest, probe)
    assert node(graph, "endpoint:namespace:ops") is None


def test_the_selector_of_every_namespace_names_none_of_them(tmp_path):
    peers = "ingress: [{from: [{namespaceSelector: {}}]}]"
    graph = scan(
        tmp_path,
        deployment(),
        policy(f"{ONLY_WEB}, {peers}"),
        *(namespace(f"n{number}", "a: b") for number in range(3)),
    )
    assert not [item.id for item in graph.nodes if item.id.startswith("endpoint:name")]


# A Pass of the admin tier in front of another rule.

MONITORING = f"namespaces: {{matchLabels: {{{NAME}: monitoring}}}}"
SPACES = [namespace("shop", "team: shop"), namespace("monitoring", "team: ops")]
TCP_80 = "ports: [{portNumber: {protocol: TCP, port: 80}}]"


@pytest.mark.parametrize("ports", ["", f", {TCP_80}"])
def test_a_pass_of_part_of_a_peer_leaves_its_relationship(tmp_path, ports):
    gate = admin(
        f"{{action: Pass, from: [{{{MONITORING}}}]{ports}}},"
        " {action: Deny, from: [{namespaces: {}}]}"
    )
    peers = "[{from: [{namespaceSelector: {matchLabels: {team: ops}}}]}]"
    rest = [deployment(), *SPACES, gate]
    found = findings(
        tmp_path,
        [*rest, policy(f"{ONLY_WEB}, ingress: []")],
        [*rest, policy(f"{ONLY_WEB}, ingress: {peers}")],
    )
    edge = found[f"endpoint:pods:team=ops:->{WEB}:crosses_boundary"]
    assert edge["severity"] == "medium"


@pytest.mark.parametrize(
    "passed, stands",
    [
        # Another namespace, so nothing of the peer.
        (f"namespaces: {{matchLabels: {{{NAME}: batch}}}}", False),
        ("namespaces: {matchLabels: {tier: tools}}", True),
        ("pods: {namespaceSelector: {}, podSelector: {matchLabels: {a: b}}}", True),
    ],
)
def test_a_pass_that_cannot_take_a_peer_leaves_the_deny(tmp_path, passed, stands):
    peers = f"[{{from: [{{namespaceSelector: {{matchLabels: {{{NAME}: far}}}}}}]}}]"
    graph = scan(
        tmp_path,
        deployment(),
        policy(f"{ONLY_WEB}, ingress: {peers}"),
        admin(
            f"{{action: Pass, from: [{{{passed}}}]}},"
            " {action: Deny, from: [{namespaces: {}}]}"
        ),
    )
    assert bool(graph_edges(graph)) is stands


def graph_edges(graph):
    return [edge for edge in graph.edges if edge.network_rule is not None]


@pytest.mark.parametrize("ports", ["", f", {TCP_80}"])
def test_a_pass_in_front_of_an_allow_that_is_removed_is_reported(tmp_path, ports):
    allow = f"{{action: Allow, from: [{{{MONITORING}}}]}}"
    passed = f"{{action: Pass, from: [{{{MONITORING}}}]{ports}}}"
    peers = "[{from: [{namespaceSelector: {matchLabels: {team: batch}}}]}]"
    spaces = [*SPACES, namespace("batch", "team: batch")]
    for name, rules in (("same", "[]"), ("masked", peers)):
        found = findings(
            tmp_path / name,
            [
                deployment(),
                *spaces,
                policy(f"{ONLY_WEB}, ingress: {rules}"),
                admin(f"{passed}, {allow}"),
            ],
            [
                deployment(),
                *spaces,
                policy(f"{ONLY_WEB}, ingress: []"),
                admin(allow),
            ],
        )
        assert max(item["score"] for item in found.values()) >= 4
        edge = found.get(f"endpoint:namespace:monitoring->{WEB}:crosses_boundary")
        assert edge is None or "access_not_widened" not in edge["signals"]


def test_a_pass_that_is_put_in_front_of_an_allow_widens_nothing(tmp_path):
    allow = f"{{action: Allow, from: [{{{MONITORING}}}]}}"
    passed = f"{{action: Pass, from: [{{{MONITORING}}}], {TCP_80}}}"
    rest = [deployment(), *SPACES, policy(f"{ONLY_WEB}, ingress: []")]
    found = findings(
        tmp_path, [*rest, admin(allow)], [*rest, admin(f"{passed}, {allow}")]
    )
    assert found[WEB]["score"] == 1


def _entry(name, ports=(), pods=(), **more):
    spaces = [[NAME, "In", [name]]]
    return {"namespaces": spaces, "pods": list(pods), "ports": list(ports), **more}


def _pass(name, ports=()):
    return _entry(name, ports)


@pytest.mark.parametrize(
    "base, head, kept",
    [
        ([_entry("a", after_pass=[_pass("a")])], [_entry("a")], False),
        (
            [_entry("a", after_pass=[_pass("a")])],
            [_entry("a", after_pass=[_pass("a")])],
            True,
        ),
        # One that hands on more leaves less to the Allow.
        (
            [_entry("a", after_pass=[_pass("a", ["TCP 80"])])],
            [_entry("a", after_pass=[_pass("a")])],
            True,
        ),
        (
            [_entry("a", after_pass=[_pass("a")])],
            [_entry("a", after_pass=[_pass("a", ["TCP 80"])])],
            False,
        ),
        # A Pass of other pods took nothing from it.
        ([_entry("a", after_pass=[_pass("b")])], [_entry("a")], True),
        ([_entry("a", after_pass="x")], [_entry("a")], False),
        ([_entry("a", after_pass=["x"])], [_entry("a")], False),
        # What cannot be read in the head takes nothing away.
        (
            [_entry("a", after_pass=[_pass("a")])],
            [_entry("a", after_pass=["x"])],
            False,
        ),
    ],
)
def test_what_a_pass_took_before_an_allow_is_compared(base, head, kept):
    head = json.loads(json.dumps([*head, _entry("c")]))
    base = json.loads(json.dumps([*base, _entry("c")]))
    assert admits_no_more(base, head) is kept


GATE = "boundary:cluster_network_policy:AdminNetworkPolicy:gate"
DENY_SOME = "{action: Deny, from: [{namespaces: {matchLabels: {team: ops}}}]}"
ALLOW_OPS = "{action: Allow, from: [{namespaces: {matchLabels: {team: ops}}}]}"


def test_a_policy_that_is_read_later_or_admits_to_more_pods_is_reported(tmp_path):
    shop = "namespaces: {matchLabels: {team: shop}}"
    later = findings(tmp_path / "a", [admin(DENY)], [admin(DENY, priority=20)])[GATE]
    assert "policy_order_changed" in later["signals"]
    assert (later["score"], later["severity"]) == (4, "medium")
    wider = findings(tmp_path / "b", [admin(ALLOW_OPS, shop)], [admin(ALLOW_OPS)])
    assert "subject_widened" in wider[GATE]["signals"]
    assert wider[GATE]["score"] == 4
    # A Deny for more pods admits nothing.
    more = findings(tmp_path / "c", [admin(DENY, shop)], [admin(DENY)])[GATE]
    assert more["score"] == 1


def test_an_address_range_that_a_cluster_wide_policy_admits_is_recorded(tmp_path):
    def egress(network):
        rule = f"{{action: Allow, to: [{{networks: ['{network}']}}]}}"
        return admin("").replace("ingress: []", f"egress: [{rule}]")

    found = findings(tmp_path, [egress("10.1.0.0/16")], [egress("10.0.0.0/8")])[GATE]
    assert "network_peers_widened=egress" in found["signals"]


@pytest.mark.parametrize(
    "base, head",
    [
        # Each gives less than the policy that it takes the place of.
        (admin(DENY), admin(DENY_SOME, name="b")),
        (admin(DENY_SOME), admin(ALLOW_OPS, name="b")),
        (
            admin(DENY_SOME),
            admin(DENY_SOME.replace("ops", "far"), name="b"),
        ),
        (admin(DENY), admin(DENY, "namespaces: {matchLabels: {a: b}}", name="b")),
        (admin(DENY), policy(DENY_ALL)),
        (policy(DENY_ALL), policy(DENY_ALL, namespace="other")),
        (policy(DENY_ALL), policy("podSelector: {}, policyTypes: [Ingress]", "b")),
    ],
)
def test_a_policy_that_gives_less_replaces_no_other(tmp_path, base, head):
    risk = compared(tmp_path, [base], [head])[3]
    (removed,) = [item for item in risk["findings"] if item["change"] == "removed"]
    assert "network_policy_replaced" not in removed["signals"]
    assert removed["score"] > 1


def test_a_workload_of_another_namespace_or_policy_replaces_no_policy(tmp_path):
    peers = "ingress: [{from: [{namespaceSelector: {matchLabels: {team: ops}}}]}]"
    base = [policy(f"{ONLY_WEB}, {peers}")]
    other = [
        deployment().replace("space: shop", "space: far"),
        policy(ONLY_WEB, "q", "far"),
    ]
    assert findings(tmp_path / "a", base, other)[SHOP]["score"] == 7
    everywhere = [deployment().replace("space: shop", "space: far")]
    everywhere.append(policy(DENY_ALL, "q", "far"))
    gone = findings(tmp_path / "d", [policy(DENY_ALL)], everywhere)
    assert gone[SHOP]["score"] == 10
    # Isolated by a policy that does not admit what the removed one did.
    mine = [deployment(), policy(ONLY_WEB, "q")]
    assert findings(tmp_path / "b", base, mine)[SHOP]["score"] == 7
    # A cluster-wide Deny is replaced by a workload under one only.
    alone = findings(tmp_path / "c", [admin(DENY)], [deployment()])[GATE]
    assert alone["score"] == 7


def test_a_workload_replaces_no_policy_of_another_environment(tmp_path):
    def side(name, files):
        for file, text in files.items():
            path = tmp_path / name / file
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        return parse_k8s_environments(str(tmp_path / name), ["dev", "prod"])

    both = {"dev/w.yaml": deployment() + "---\n" + admin(DENY)}
    base = side("base", {"prod/p.yaml": admin(DENY)})
    alone = {"dev/w.yaml": admin(DENY)}
    for name, files in (("head", both), ("alone", alone)):
        head = side(name, files)
        risk = assess_diff_risk(compute_diff(base, head), head)
        (removed,) = [item for item in risk["findings"] if item["change"] == "removed"]
        assert removed["score"] == 7


def test_a_policy_that_may_select_a_workload_has_no_node(tmp_path):
    unknown = deployment().replace("metadata: {labels: {app: web}}, ", "")
    graph = scan(tmp_path, unknown, policy(ONLY_WEB))
    assert node(graph, SHOP) is None
    assert node(graph, WEB).metadata["network_isolation"]["ingress"] == "unknown"


def test_isolation_that_becomes_unknown_is_reported_once(tmp_path):
    unknown = deployment().replace("metadata: {labels: {app: web}}, ", "")
    found = findings(
        tmp_path, [deployment(), policy(ONLY_WEB)], [unknown, policy(ONLY_WEB)]
    )[WEB]
    assert "network_isolation_removed=ingress" in found["signals"]
    assert "network_peers_widened=ingress" not in found["signals"]


def test_a_baseline_deny_that_may_select_a_workload_is_one_gap(tmp_path):
    subject = "namespaces: {matchLabels: {team: none}}"
    graph = scan(tmp_path, deployment(), baseline(DENY, subject))
    assert [gap.message for gap in graph.coverage.gaps] == [
        "subject selector has incomplete namespace or pod labels"
    ]


def test_a_service_that_may_select_pods_without_labels_stays_undecided(tmp_path):
    unknown = deployment("old").replace("metadata: {labels: {app: web}}, ", "")
    graph = scan(
        tmp_path,
        deployment("api", "app: web, tier: be"),
        unknown,
        service("svc"),
        policy("podSelector: {matchLabels: {tier: be}}, policyTypes: [Ingress]"),
    )
    state = node(graph, "workload:shop:svc").metadata["network_isolation"]
    assert state["ingress"] == "unknown"


def test_pods_on_the_host_network_have_no_record_of_peers(tmp_path):
    graph = scan(tmp_path, deployment(spec="hostNetwork: true, "), policy(DENY_ALL))
    assert "network_peers" not in node(graph, WEB).metadata


def test_a_pass_of_a_policy_of_the_same_priority_may_come_first(tmp_path):
    graph = scan(
        tmp_path,
        deployment(),
        policy(ONLY_WEB),
        admin(f"{{action: Allow, from: [{{{MONITORING}}}]}}", name="a"),
        admin(f"{{action: Pass, from: [{{{MONITORING}}}]}}", name="b"),
    )
    (entry,) = node(graph, WEB).metadata["network_peers"]["ingress"]
    assert [item["ports"] for item in entry["after_pass"]] == [[]]


def test_many_pass_rules_before_an_allow_are_a_digest(tmp_path):
    def rules(count):
        spaces = "{{namespaces: {{matchLabels: {{team: t{}}}}}}}"
        passed = ", ".join(
            f"{{action: Pass, from: [{spaces.format(number)}]}}"
            for number in range(count)
        )
        return [deployment(), policy(ONLY_WEB), admin(f"{passed}, {ALLOW_OPS}")]

    (entry,) = node(scan(tmp_path / "a", *rules(50)), WEB).metadata["network_peers"][
        "ingress"
    ]
    assert len(entry["after_pass"]) == 50
    (entry,) = node(scan(tmp_path / "b", *rules(51)), WEB).metadata["network_peers"][
        "ingress"
    ]
    assert entry["after_pass"].startswith("sha256:")
    # What cannot be compared in parts is reported when it differs.
    found = findings(tmp_path / "c", rules(52), rules(51))[WEB]
    assert "network_peers_widened=ingress" in found["signals"]


@pytest.mark.parametrize(
    "base, head, kept",
    [
        # Written alike beside a change, but not compared in parts.
        ({"network": "10.0.0.0/8", "except": ["10.1.0.0/16"]}, None, True),
        (
            {"network": "10.0.0.0/8", "except": ["10.1.0.0/16"]},
            {"network": "10.0.0.0/8", "except": ["10.2.0.0/16"]},
            False,
        ),
        # The Pass of the head takes all of the entry, that of the base more.
        (
            _entry("a", after_pass=[{"namespaces": [], "pods": [], "ports": []}]),
            _entry("a", after_pass=[_pass("a")]),
            True,
        ),
        # Both selectors may take one pod.
        (
            _entry("a", after_pass=[_entry("a", pods=[["b", "Exists", []]])]),
            _entry("a", pods=[["c", "Exists", []]]),
            False,
        ),
        (
            _entry("a", after_pass=[_entry("a", pods=[["b", "Exists", []]])]),
            _entry("a", pods=[["b", "DoesNotExist", []]]),
            True,
        ),
        (
            _entry("a", after_pass=[_entry("a", pods=[["b", "In", ["x", "y"]]])]),
            _entry("a", pods=[["b", "In", ["y", "z"]]]),
            False,
        ),
    ],
)
def test_parts_of_a_record_are_compared(base, head, kept):
    base = {"ports": [], **base}
    head = {"ports": [], **(head or base)}
    assert admits_no_more([base, _entry("c")], [head]) is kept
