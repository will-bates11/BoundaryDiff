"""A rule or a Service that lets through less than it did is a narrowing."""

import json
import re
from pathlib import Path

import pytest
from test_datastore_fronts import plan
from test_datastore_fronts import planned as planned_resource

from boundarydiff.diff import traffic
from boundarydiff.diff.diff import compute_diff
from boundarydiff.diff.risk import assess_diff_risk
from boundarydiff.model.artifacts import read_graph
from boundarydiff.model.boundary import (
    Edge,
    EdgeType,
    Exposure,
    ExposureState,
    NetworkRule,
    Traffic,
)
from boundarydiff.parsers.k8s import parse_k8s_manifests
from boundarydiff.parsers.rule_ports import rule_ports
from boundarydiff.parsers.terraform import parse_terraform_files
from boundarydiff.policy.policy import check_policy
from boundarydiff.render.json import render_json

POLICY = Path(__file__).resolve().parents[1] / "examples" / "policy.yaml"
WORLD = 'cidr_blocks = ["0.0.0.0/0"]'
BOTH = WORLD + '\n    ipv6_cidr_blocks = ["::/0"]'


def rule(ports="443-443", ranges=WORLD, protocol="tcp", kind="ingress"):
    first, last = re.fullmatch(r"(.+?)-(-?\w+)", ports).groups()
    return (
        f"  {kind} {{\n    from_port = {first}\n    to_port = {last}\n"
        f'    protocol = "{protocol}"\n    {ranges}\n  }}\n'
    )


def group(*rules, extra=""):
    body = "".join(rules)
    return f'resource "aws_security_group" "web" {{\n  name = "web"\n{body}}}\n{extra}'


def service(ports=(80, 443), **spec):
    return json.dumps(
        {
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {
                "name": "web",
                "namespace": "shop",
                "annotations": spec.pop("annotations", {}),
            },
            "spec": {
                "type": "LoadBalancer",
                "ports": [
                    (
                        port
                        if isinstance(port, dict)
                        else {"name": f"p{port}", "port": port}
                    )
                    for port in ports
                ],
                **spec,
            },
        }
    )


def scan(tmp_path, side, text):
    path = tmp_path / side
    path.mkdir()
    if text.startswith("{"):
        (path / "service.yaml").write_text(text, encoding="utf-8")
        graph = parse_k8s_manifests(str(path))
    else:
        (path / "main.tf").write_text(text, encoding="utf-8")
        graph = parse_terraform_files(str(path))
    # Each side is read back from its artifact, as the command does.
    render_json(graph, str(path))
    return read_graph(path / "boundaries.json")


def changed(tmp_path, change):
    """The artifact of the base with something else in it, read back."""
    path = tmp_path / "base" / "boundaries.json"
    record = json.loads(path.read_text(encoding="utf-8"))
    for edge in record["edges"]:
        change(edge)
    path.write_text(json.dumps(record), encoding="utf-8")
    return read_graph(path)


def result(tmp_path, base, head):
    """The scores of the relationships, and whether the policy blocks."""
    diff = compute_diff(scan(tmp_path, "base", base), scan(tmp_path, "head", head))
    risk = assess_diff_risk(diff)
    found = [item for item in risk["findings"] if item["kind"] == "edge"]
    for item in found:
        assert (item["score"] == 1) is ("access_not_widened" in item["signals"])
    return [item["score"] for item in found], bool(check_policy(diff, POLICY, risk))


NARROWED = {
    "fewer ports": (group(rule("0-65535")), group(rule())),
    "one version": (group(rule(ranges=BOTH)), group(rule())),
    "every protocol to one": (group(rule("0-0", protocol="-1")), group(rule())),
    "protocol by number": (group(rule("0-100", protocol="6")), group(rule("80-80"))),
    "the internet to a range": (
        group(rule()),
        group(rule(ranges='cidr_blocks = ["203.0.113.0/24"]')),
    ),
    "a range to a part": (
        group(rule(ranges='cidr_blocks = ["203.0.113.0/24"]')),
        group(rule(ranges='cidr_blocks = ["203.0.113.0/25"]')),
    ),
    "icmp types": (
        group(rule("-1--1", protocol="icmp")),
        group(rule("8-0", protocol="icmp")),
    ),
    "service ports": (service(), service([443])),
    "service ranges": (
        service(),
        service([443], loadBalancerSourceRanges=["203.0.113.0/24"]),
    ),
    "service made internal": (
        service(),
        service(
            annotations={
                "service.beta.kubernetes.io/aws-load-balancer-internal": "true"
            }
        ),
    ),
    "node ports": (service(type="NodePort"), service([443], type="NodePort")),
}


@pytest.mark.parametrize("name", NARROWED)
def test_change_that_lets_through_less_passes(tmp_path, name):
    scores, blocks = result(tmp_path, *NARROWED[name])

    assert scores == [1]
    assert not blocks


def test_rule_that_is_split_into_parts_passes(tmp_path):
    scores, blocks = result(
        tmp_path, group(rule("0-1000")), group(rule("80-80"), rule("443-443"))
    )

    assert scores == [1, 1]
    assert not blocks


WIDENED = {
    "ports narrowed and range widened": (
        group(rule("0-65535")),
        group(rule(ranges=BOTH)),
    ),
    "range narrowed and ports widened": (
        group(rule(ranges=BOTH)),
        group(rule("443-444")),
    ),
    "ports below": (group(rule("443-500")), group(rule("442-500"))),
    "other protocol": (group(rule("0-65535")), group(rule(protocol="udp"))),
    "every protocol": (group(rule("0-65535")), group(rule("0-0", protocol="-1"))),
    "a range to the internet": (
        group(rule(ranges='cidr_blocks = ["203.0.113.0/24"]')),
        group(rule()),
    ),
    "icmp types": (
        group(rule("8-0", protocol="icmp")),
        group(rule("3-0", protocol="icmp")),
    ),
    "icmp type is no port": (
        group(rule("3-8", protocol="icmp")),
        group(rule("4-5", protocol="icmp")),
    ),
    "gap between rules": (
        group(rule("80-80"), rule("443-443")),
        group(rule("80-443")),
    ),
    "service port": (service([80, 443]), service([443, 8080])),
    "service protocol": (
        service([53]),
        service([{"port": 53, "protocol": "UDP"}]),
    ),
    "service made public": (
        service(
            annotations={
                "service.beta.kubernetes.io/aws-load-balancer-internal": "true"
            }
        ),
        service([443]),
    ),
    "node ports to a balancer": (service(type="NodePort"), service([443])),
}


@pytest.mark.parametrize("name", WIDENED)
def test_change_that_lets_through_more_blocks(tmp_path, name):
    scores, blocks = result(tmp_path, *WIDENED[name])

    assert max(scores) >= 6 or name == "service protocol"
    assert blocks


OPEN = 'variable "open" {\n  default = "0.0.0.0/0"\n}\n'
VARIABLE = 'variable "p" {\n  default = 0\n}\n'


@pytest.mark.parametrize(
    "base,head",
    [
        # The default of a variable may not be what is deployed.
        (group(rule("var.p-65535"), extra=VARIABLE), group(rule())),
        (group(rule("var.gone-65535")), group(rule())),
        (
            group(rule("0-65535", "cidr_blocks = [var.open]"), extra=OPEN),
            group(rule()),
        ),
        (group(rule("0-65535", protocol="${var.gone}")), group(rule())),
        (
            group(rule("0-65535")),
            group(rule(ranges='cidr_blocks = concat(var.c, ["0.0.0.0/0"])')),
        ),
        (group(rule("0-65535")), group(rule("500-400"))),
        (group(rule("0-65535")), group(rule("0-70000"))),
    ],
)
def test_value_that_is_not_known_keeps_the_score(tmp_path, base, head):
    scores, blocks = result(tmp_path, base, head)

    assert all(score > 1 for score in scores)
    assert blocks or not scores


def test_rule_of_a_group_that_does_not_resolve_is_not_compared(tmp_path):
    def loose(ports, of):
        first, _, last = ports.partition("-")
        return (
            'resource "aws_security_group_rule" "r" {\n  type = "ingress"\n'
            f"  security_group_id = {of}\n  from_port = {first}\n"
            f'  to_port = {last}\n  protocol = "tcp"\n  {WORLD}\n}}\n'
        )

    scores, blocks = result(
        tmp_path, loose("0-65535", '"sg-1"'), loose("443-443", '"sg-2"')
    )

    assert scores[0] > 1
    assert blocks


def test_rule_of_another_group_is_not_compared(tmp_path):
    other = group(rule()).replace('"web"', '"db"')
    scores, blocks = result(tmp_path, group(rule("0-65535")), other)

    assert scores[0] > 1
    assert blocks


def test_peer_group_and_egress_are_compared(tmp_path):
    peer = 'resource "aws_security_group" "app" {}\n'
    by_group = "security_groups = [aws_security_group.app.id]"
    base = group(rule("0-9000", by_group), rule("0-9000", kind="egress"), extra=peer)
    head = group(rule("80-80", by_group), rule("80-80", kind="egress"), extra=peer)

    assert result(tmp_path, base, head) == ([1, 1], False)


def test_ingress_is_not_compared_with_egress(tmp_path):
    peer = 'resource "aws_security_group" "app" {}\n'
    by_group = "security_groups = [aws_security_group.app.id]"
    scores, _ = result(
        tmp_path,
        group(rule("0-9000", kind="egress")),
        group(rule("80-80", by_group), extra=peer),
    )

    assert scores[0] > 1


def test_fields_of_the_relationships(tmp_path):
    graph = scan(
        tmp_path, "a", group(rule("0-65535", BOTH), rule("0-0", protocol="-1"))
    )
    assert {edge.traffic for edge in graph.edges} == {
        Traffic(("TCP 0-65535",), ("0.0.0.0/0", "::/0")),
        Traffic(("ALL",), ("0.0.0.0/0",)),
    }

    graph = scan(tmp_path, "b", service([443, 80]))
    assert [edge.traffic for edge in graph.edges if edge.exposure] == [
        Traffic(("TCP 443", "TCP 80"), ("0.0.0.0/0", "::/0"))
    ]


def test_planned_rule_that_is_narrowed_passes(tmp_path):
    def planned(side, first, last):
        rules = {
            "from_port": first,
            "to_port": last,
            "protocol": "tcp",
            "cidr_blocks": ["0.0.0.0/0"],
        }
        return plan(
            tmp_path / side,
            planned_resource("aws_security_group", "web", {"ingress": [rules]}),
        )

    for side in ("a", "b"):
        (tmp_path / side).mkdir()
    diff = compute_diff(planned("a", 0, 65535), planned("b", 443, 443))
    risk = assess_diff_risk(diff)

    assert [item["score"] for item in risk["findings"]] == [1]
    assert not check_policy(diff, POLICY, risk)


def test_resource_that_was_off_by_default_is_new(tmp_path):
    switched = """
variable "on" {
  default = %s
}
resource "aws_security_group" "web" {
  count = var.on ? 1 : 0
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
"""
    scores, blocks = result(tmp_path, switched % "false", switched % "true")

    assert max(scores) >= 6
    assert blocks


def test_older_artifact_keeps_the_score(tmp_path):
    scan(tmp_path, "base", group(rule("0-65535")))
    base = changed(tmp_path, lambda edge: edge.pop("traffic"))
    head = scan(tmp_path, "head", group(rule()))
    diff = compute_diff(base, head)

    assert assess_diff_risk(diff)["findings"][0]["score"] == 9
    # The field adds no difference of its own.
    same = scan(tmp_path, "same", group(rule("0-65535")))
    assert compute_diff(base, same).added_edges == []


@pytest.mark.parametrize(
    "value",
    [
        None,
        [],
        {},
        {"ports": []},
        {"ports": ["TCP 1"]},
        {"ports": [], "ranges": []},
        {"ports": [1], "ranges": []},
        {"ports": ["TCP 1"], "ranges": "0.0.0.0/0"},
        {"ports": ["TCP 1"], "ranges": [], "more": []},
    ],
)
def test_artifact_with_a_malformed_field_is_refused(tmp_path, value):
    scan(tmp_path, "base", group(rule()))

    with pytest.raises(ValueError, match="traffic"):
        changed(tmp_path, lambda edge: edge.update(traffic=value))


@pytest.mark.parametrize("held", [("x",), ("300.0.0.0/0",), ("10.0.0.1/8",)])
def test_range_that_cannot_be_read_covers_nothing(tmp_path, held):
    base = scan(tmp_path, "base", group(rule("0-65535")))
    head = scan(tmp_path, "head", group(rule()))
    base.edges[0].traffic = Traffic(("TCP 0-65535",), held)

    assert assess_diff_risk(compute_diff(base, head))["findings"][0]["score"] == 9


def test_comparison_is_limited(tmp_path, monkeypatch):
    monkeypatch.setattr(traffic, "MAX_STEPS", 3)
    many = [rule(f"{port}-{port}") for port in range(80, 90)]
    scores, blocks = result(tmp_path, group(rule("0-65535")), group(*many))

    assert max(scores) == 9
    assert blocks


@pytest.mark.parametrize(
    "first,last,protocol,ports",
    [
        (443, 443, "tcp", ("TCP 443",)),
        ("0", "1023", "UDP", ("UDP 0-1023",)),
        (80, 80, 6, ("TCP 80",)),
        (0, 0, "-1", ("ALL",)),
        (None, None, "all", ("ALL",)),
        (0, 0, -1, ("ALL",)),
        # AWS does not read the ports of any other protocol.
        (1, 2, "50", ("50",)),
        (-1, -1, "icmp", ("ICMP",)),
        (8, -1, "1", ("ICMP type 8",)),
        (8, 0, "icmpv6", ("ICMPV6 type 8 code 0",)),
        (0, 65535, "tcp", ("TCP 0-65535",)),
        (0, 65536, "tcp", ()),
        (-1, 443, "tcp", ()),
        (443, 80, "tcp", ()),
        (True, True, "tcp", ()),
        (80.5, 90, "tcp", ()),
        ("80 ", 90, "tcp", ()),
        (None, 443, "tcp", ()),
        (80, 80, "${var.p}", ()),
        (80, 80, None, ()),
        (80, 80, ["tcp"], ()),
    ],
)
def test_ports_of_a_rule(first, last, protocol, ports):
    assert rule_ports(first, last, protocol) == ports


def opened(ranges=("0.0.0.0/0",), ports=("TCP 443",), **changes):
    values = {
        "from_node": "endpoint:public",
        "to_node": "boundary:web",
        "type": EdgeType.CROSSES_BOUNDARY,
        "evidence": [],
        "exposure": Exposure(ExposureState.PUBLIC, "a"),
        "network_rule": NetworkRule.INGRESS,
        "traffic": Traffic(ports, ranges),
    }
    return Edge(**(values | changes))


PRIVATE = Exposure(ExposureState.PRIVATE, "a")


@pytest.mark.parametrize(
    "before,after,covered",
    [
        (opened(), opened(), True),
        (opened(from_node="endpoint:a"), opened(from_node="endpoint:b"), True),
        (opened(), opened(to_node="boundary:db"), False),
        (opened(), opened(network_rule=NetworkRule.EGRESS), False),
        (opened(), opened(type=EdgeType.CALLS), False),
        (opened(("10.0.0.0/9",)), opened(("10.0.0.0/8",)), False),
        (opened(("10.0.0.0/8",)), opened(("10.0.0.0/9",)), True),
        (opened(("::/0",)), opened(("10.0.0.0/8",)), False),
        (opened(exposure=PRIVATE), opened(), False),
        (opened(), opened(exposure=PRIVATE), True),
        (opened(), opened(("10.0.0.1/8",)), False),
        (opened(), opened(("x",)), False),
        # Each end counts where the ranges are not known.
        (opened(()), opened(()), True),
        (opened((), from_node="a"), opened((), from_node="b"), False),
        (opened(()), opened((), exposure=PRIVATE), False),
        (opened(()), opened(), False),
        (opened(from_node=""), opened((), from_node=""), False),
        (opened(), opened(restrictions=("TLS",)), True),
        (opened(restrictions=("TLS",)), opened(), False),
        (opened(traffic=None), opened(), False),
        (opened(), opened(traffic=None), False),
    ],
)
def test_relationship_is_within_another(before, after, covered):
    assert bool(traffic.covered_edges([before], [after])) is covered


def test_egress_is_compared_by_its_source():
    rule = {"network_rule": NetworkRule.EGRESS, "exposure": None}
    before = opened(from_node="boundary:web", to_node="endpoint:public", **rule)
    moved = opened(from_node="boundary:db", to_node="endpoint:public", **rule)
    part = opened(("10.0.0.0/8",), from_node="boundary:web", to_node="x", **rule)

    assert traffic.covered_edges([before], [moved, part]) == [part]


@pytest.mark.parametrize("port", [{"port": "http"}, {"port": 80, "protocol": 6}])
def test_service_port_that_is_not_known_records_nothing(tmp_path, port):
    graph = scan(tmp_path, "a", service([443, port]))

    assert [edge.traffic for edge in graph.edges if edge.exposure] == [None]
