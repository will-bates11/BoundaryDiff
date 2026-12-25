"""A change cannot retype a datastore and lower its own score.

The type of a node is read from the scanned source, which the author of a
change controls: an image, or the boundarydiff/datastore annotation. What the
base called a datastore stays one for the change that says otherwise, and the
retyping is a finding of its own.
"""

import pytest

from boundarydiff.diff.diff import Diff, compute_diff
from boundarydiff.diff.risk import assess_diff_risk, score_edge, score_node
from boundarydiff.model.boundary import BoundaryGraph, Edge, EdgeType, Node, NodeType
from boundarydiff.parsers.k8s import parse_k8s_manifests

LEDGER = "workload:shop:ledger"
WEB = "workload:shop:web"
CALL = f"{WEB}->{LEDGER}:calls"
RETYPED = (4, "medium", ["node_type=workload", "changed=type", "datastore_retyped"])
SENSITIVE_CALL = (5, "medium", ["edge_type=calls", "sensitive_destination"])


def _node(node_type, metadata=None, node_id=LEDGER):
    return Node(node_id, node_type, node_id.rsplit(":", 1)[-1], metadata or {})


def test_datastore_retyped_as_a_workload_is_a_medium_finding():
    score, signals = score_node(
        _node(NodeType.WORKLOAD), previous=_node(NodeType.DATASTORE)
    )

    assert (score, signals) == (
        4,
        ["node_type=workload", "changed=type", "datastore_retyped"],
    )


@pytest.mark.parametrize(
    ("previous", "node", "expected"),
    [
        # Declaring a workload a datastore raises scores and costs nothing.
        (
            _node(NodeType.WORKLOAD),
            _node(NodeType.DATASTORE),
            (1, ["node_type=datastore", "changed=type"]),
        ),
        (
            _node(NodeType.DATASTORE, {"note": "a"}),
            _node(NodeType.DATASTORE, {"note": "b"}),
            (1, ["node_type=datastore", "changed=note"]),
        ),
        (
            _node(NodeType.WORKLOAD, {"note": "a"}),
            _node(NodeType.WORKLOAD, {"note": "b"}),
            (1, ["node_type=workload", "changed=note"]),
        ),
        (None, _node(NodeType.WORKLOAD), (1, ["node_type=workload"])),
        (None, _node(NodeType.DATASTORE), (1, ["node_type=datastore"])),
    ],
)
def test_other_changes_are_not_a_retyping(previous, node, expected):
    assert score_node(node, previous=previous) == expected


def test_retyping_adds_to_a_loss_of_isolation():
    isolated = {"network_isolation": {"ingress": "isolated", "egress": "isolated"}}
    open_ = {"network_isolation": {"ingress": "open", "egress": "isolated"}}

    score, signals = score_node(
        _node(NodeType.WORKLOAD, open_), previous=_node(NodeType.DATASTORE, isolated)
    )

    assert score == 10
    assert "network_isolation_removed=ingress" in signals
    assert signals[-1] == "datastore_retyped"


def _call():
    return Edge(WEB, LEDGER, EdgeType.CALLS, [])


def test_call_to_a_node_that_was_a_datastore_is_a_sensitive_destination():
    head = {LEDGER: _node(NodeType.WORKLOAD)}
    base = {LEDGER: _node(NodeType.DATASTORE)}

    assert score_edge(_call(), head, previous_nodes=base) == (
        5,
        ["edge_type=calls", "sensitive_destination"],
    )


@pytest.mark.parametrize(
    "base",
    [
        None,
        {},
        {LEDGER: _node(NodeType.WORKLOAD)},
        {WEB: _node(NodeType.DATASTORE, node_id=WEB)},
    ],
)
def test_call_to_a_node_that_was_never_a_datastore_is_an_ordinary_call(base):
    head = {LEDGER: _node(NodeType.WORKLOAD)}

    assert score_edge(_call(), head, previous_nodes=base) == (2, ["edge_type=calls"])


def test_sensitive_destination_is_counted_once():
    both = {LEDGER: _node(NodeType.DATASTORE)}

    assert score_edge(_call(), both, previous_nodes=both) == (
        5,
        ["edge_type=calls", "sensitive_destination"],
    )


DEPLOYMENT = """
apiVersion: apps/v1
kind: Deployment
metadata:
  name: {name}
  namespace: shop
{annotations}spec:
  selector:
    matchLabels: {{app: {name}}}
  template:
    metadata:
      labels: {{app: {name}}}
    spec:
      containers:
        - name: main
          image: {image}
{env}"""
SERVICE = """
apiVersion: v1
kind: Service
metadata:
  name: {name}
  namespace: shop
spec:
  selector: {{app: {selects}}}
  ports:
    - port: 5432
"""


def _deployment(name, image, declared=None, calls=None):
    annotations = (
        f'  annotations:\n    boundarydiff/datastore: "{declared}"\n'
        if declared
        else ""
    )
    env = (
        f"          env:\n            - name: TARGET\n              value: {calls}\n"
        if calls
        else ""
    )
    return DEPLOYMENT.format(name=name, image=image, annotations=annotations, env=env)


def _scan(path, *documents):
    path.mkdir(parents=True)
    (path / "app.yaml").write_bytes("\n---\n".join(documents).encode("utf-8"))
    return parse_k8s_manifests(str(path))


def _findings(report):
    return {
        item["id"]: (item["score"], item["severity"], item["signals"])
        for item in report["findings"]
    }


WEB_APP = "example.test/web:1"
SERVICE_LEDGER = SERVICE.format(name="ledger", selects="ledger")


def _retyping(tmp_path, head_ledger, calls="ledger"):
    base = _scan(
        tmp_path / "base",
        _deployment("ledger", "postgres:16"),
        SERVICE_LEDGER,
        _deployment("web", WEB_APP),
    )
    head = _scan(
        tmp_path / "head",
        head_ledger,
        SERVICE_LEDGER,
        _deployment("web", WEB_APP, calls=calls),
    )
    return compute_diff(base, head), head


@pytest.mark.parametrize(
    "head_ledger",
    [
        _deployment("ledger", "postgres:16", declared="false"),
        _deployment("ledger", "example.test/pg:16"),
    ],
    ids=["annotation", "image"],
)
@pytest.mark.parametrize("with_head_graph", [True, False])
def test_change_that_retypes_a_datastore_and_calls_it(
    tmp_path, head_ledger, with_head_graph
):
    """Scored the same from the diff alone, as the policy command may do."""
    diff, head = _retyping(tmp_path, head_ledger)

    report = assess_diff_risk(diff, head if with_head_graph else None)

    assert _findings(report) == {CALL: SENSITIVE_CALL, LEDGER: RETYPED}
    assert report["summary"]["total_score"] == 9
    assert report["summary"]["max_severity"] == "medium"


def test_change_that_only_retypes_a_datastore_is_a_medium_finding(tmp_path):
    diff, head = _retyping(
        tmp_path, _deployment("ledger", "postgres:16", declared="false"), calls=None
    )

    assert _findings(assess_diff_risk(diff, head)) == {LEDGER: RETYPED}


def test_service_in_front_of_a_retyped_datastore_is_retyped_with_it(tmp_path):
    pg = SERVICE.format(name="pg", selects="ledger")
    base = _scan(
        tmp_path / "base",
        _deployment("ledger", "postgres:16"),
        pg,
        _deployment("web", WEB_APP),
    )
    head = _scan(
        tmp_path / "head",
        _deployment("ledger", "postgres:16", declared="false"),
        pg,
        _deployment("web", WEB_APP, calls="pg"),
    )

    findings = _findings(assess_diff_risk(compute_diff(base, head), head))

    assert findings == {
        f"{WEB}->workload:shop:pg:calls": SENSITIVE_CALL,
        LEDGER: RETYPED,
        "workload:shop:pg": RETYPED,
    }


def test_declaring_a_workload_a_datastore_is_not_penalized(tmp_path):
    base = _scan(
        tmp_path / "base",
        _deployment("ledger", "example.test/pg:16"),
        SERVICE_LEDGER,
        _deployment("web", WEB_APP),
    )
    head = _scan(
        tmp_path / "head",
        _deployment("ledger", "example.test/pg:16", declared="true"),
        SERVICE_LEDGER,
        _deployment("web", WEB_APP),
    )

    report = assess_diff_risk(compute_diff(base, head), head)

    assert _findings(report) == {
        LEDGER: (1, "low", ["node_type=datastore", "changed=type"])
    }


def test_call_added_after_the_retyping_was_accepted_is_an_ordinary_call(tmp_path):
    """The retyping is the finding to gate. Once it is in the base, it holds."""
    declared = _deployment("ledger", "postgres:16", declared="false")
    base = _scan(
        tmp_path / "base", declared, SERVICE_LEDGER, _deployment("web", WEB_APP)
    )
    head = _scan(
        tmp_path / "head",
        declared,
        SERVICE_LEDGER,
        _deployment("web", WEB_APP, calls="ledger"),
    )

    findings = _findings(assess_diff_risk(compute_diff(base, head), head))

    assert findings == {CALL: (2, "low", ["edge_type=calls"])}


def test_diff_that_removes_a_datastore_and_adds_a_call_to_it_fails_closed():
    """A diff file is untrusted, and this one names no head node for the call."""
    diff = Diff([], [_node(NodeType.DATASTORE)], [_call()], [])

    assert _findings(assess_diff_risk(diff)) == {CALL: SENSITIVE_CALL}


def test_graphs_built_by_hand_score_like_scanned_ones():
    web = _node(NodeType.WORKLOAD, node_id=WEB)
    base = BoundaryGraph([_node(NodeType.DATASTORE), web], [])
    head = BoundaryGraph([_node(NodeType.WORKLOAD), web], [_call()])

    report = assess_diff_risk(compute_diff(base, head), head)

    assert _findings(report) == {CALL: SENSITIVE_CALL, LEDGER: RETYPED}
