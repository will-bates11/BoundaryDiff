"""Name markers match whole words of a node's own name, and datastores are typed."""

import textwrap

import pytest

from boundarydiff.diff.diff import Diff, compute_diff
from boundarydiff.diff.risk import assess_diff_risk, score_edge, score_node
from boundarydiff.model.boundary import BoundaryGraph, Edge, EdgeType, Node, NodeType
from boundarydiff.parsers.k8s import parse_k8s_manifests
from boundarydiff.parsers.terraform import parse_terraform_files
from boundarydiff.policy.policy import check_policy


def _call(source, destination, reason=None):
    return Edge(source, destination, EdgeType.CALLS, [], reason=reason)


def _score(edge, nodes=()):
    return score_edge(edge, {node.id: node for node in nodes})


@pytest.mark.parametrize(
    ("source", "destination"),
    [
        ("workload:default:web", "workload:default:feedback"),
        ("workload:default:web", "workload:default:keyboards"),
        ("workload:default:republic-api", "workload:default:web"),
        ("workload:default:internetwork", "workload:default:web"),
        ("workload:default:web", "workload:default:secretary"),
        ("workload:default:web", "workload:default:nosqlite"),
        ("workload:default:web", "workload:default:s3fs-mounter"),
        ("workload:default:web", "workload:default:bucketeer"),
    ],
)
def test_marker_inside_a_longer_word_is_an_ordinary_call(source, destination):
    assert _score(_call(source, destination)) == (2, ["edge_type=calls"])


@pytest.mark.parametrize(
    "destination",
    [
        "workload:default:db",
        "workload:default:orders-db",
        "workload:default:user_db",
        "workload:default:payments.postgres",
        "workload:default:redis-cache",
        "workload:default:app-secrets",
        "workload:default:Orders-DB",
        "boundary:rbac_role:default:secret-reader",
        "boundary:iam_policy:s3-read",
        "workload:default:mongodb",
        "workload:default:postgresql-primary",
    ],
)
def test_marker_as_a_whole_word_marks_a_sensitive_destination(destination):
    score, signals = _score(_call("workload:default:web", destination))

    assert "sensitive_destination" in signals
    assert score == 5


@pytest.mark.parametrize(
    "source",
    [
        "endpoint:public",
        "workload:default:public-api",
        "workload:default:internet_gateway",
        "endpoint:public.example.com",
        "endpoint:cidr:0.0.0.0/0",
        "endpoint:cidr:::/0",
        "endpoint:0.0.0.0/0",
    ],
)
def test_marker_as_a_whole_word_marks_a_public_source(source):
    assert _score(_call(source, "workload:default:web")) == (
        6,
        ["edge_type=calls", "public_source"],
    )


@pytest.mark.parametrize(
    "source",
    [
        # A CIDR marker names the whole range, not the end of another one.
        "endpoint:cidr:10.0.0.0/0",
        "endpoint:cidr:fd00::/0",
        "workload:default:not-0.0.0.0/0-really",
    ],
)
def test_cidr_marker_matches_the_whole_name_only(source):
    assert _score(_call(source, "workload:default:web")) == (2, ["edge_type=calls"])


def test_terraform_directory_is_not_part_of_the_name():
    edge = Edge(
        "boundary:public-zone/app",
        "boundary:rds/cache",
        EdgeType.CROSSES_BOUNDARY,
        [],
        reason="Ingress rule ports 6379-6379 protocol tcp",
    )

    assert _score(edge) == (
        5,
        ["edge_type=crosses_boundary", "network_exposure_rule"],
    )


def test_terraform_resource_label_is_still_matched():
    edge = Edge(
        "boundary:net/public-web",
        "boundary:stacks/orders-db",
        EdgeType.CROSSES_BOUNDARY,
        [],
    )

    assert _score(edge) == (
        10,
        ["edge_type=crosses_boundary", "public_source", "sensitive_destination"],
    )


def test_scanned_directory_named_like_a_marker_does_not_raise_scores(tmp_path):
    source = textwrap.dedent("""
        resource "aws_security_group" "app" {
          name = "app"
        }
        resource "aws_security_group" "cache" {
          name = "cache"
          ingress {
            from_port       = 6379
            to_port         = 6379
            protocol        = "tcp"
            security_groups = [aws_security_group.app.id]
          }
        }
        """)
    scores = {}
    for directory in ("public-zone", "stack"):
        root = tmp_path / directory
        (root / directory).mkdir(parents=True)
        (root / directory / "main.tf").write_bytes(source.encode("utf-8"))
        graph = parse_terraform_files(str(root))
        findings = assess_diff_risk(compute_diff(BoundaryGraph([], []), graph), graph)
        scores[directory] = sorted(
            (finding["score"], finding["signals"])
            for finding in findings["findings"]
            if finding["kind"] == "edge"
        )

    assert scores["public-zone"] == scores["stack"]
    assert scores["stack"] == [
        (5, ["edge_type=crosses_boundary", "network_exposure_rule"])
    ]


def test_kubernetes_namespace_is_not_part_of_the_name():
    # kube-public is a namespace that every cluster has.
    edge = _call("workload:kube-public:config", "workload:db:api")

    assert _score(edge) == (2, ["edge_type=calls"])


@pytest.mark.parametrize(
    ("node_id", "name", "score"),
    [
        ("endpoint:republic.example.com", "republic.example.com", 3),
        ("endpoint:public.example.com", "public.example.com", 6),
        ("endpoint:public", "public", 6),
    ],
)
def test_new_endpoint_without_exposure_uses_whole_words(node_id, name, score):
    assert score_node(Node(node_id, NodeType.ENDPOINT, name))[0] == score


def _policy(tmp_path, markers=None):
    path = tmp_path / "policy.yaml"
    setting = f"\n    public_markers: {markers}" if markers is not None else ""
    path.write_text(
        f"rules:\n  - type: no_new_public_ingress{setting}\n", encoding="utf-8"
    )
    return str(path)


def _ingress_violations(tmp_path, source, markers=None):
    diff = Diff([], [], [_call(source, "workload:default:web")], [])
    return [
        violation["message"]
        for violation in check_policy(diff, _policy(tmp_path, markers))
    ]


@pytest.mark.parametrize(
    "source",
    [
        "workload:default:republic-api",
        "workload:default:internetwork",
        "boundary:public-zone/app",
        "workload:kube-public:config",
        "endpoint:cidr:10.0.0.0/0",
    ],
)
def test_policy_fallback_does_not_match_inside_a_word_or_a_scope(tmp_path, source):
    assert _ingress_violations(tmp_path, source) == []


@pytest.mark.parametrize(
    "source",
    [
        "endpoint:public",
        "workload:default:public-api",
        "endpoint:cidr:0.0.0.0/0",
        "endpoint:cidr:::/0",
    ],
)
def test_policy_fallback_matches_whole_words(tmp_path, source):
    assert _ingress_violations(tmp_path, source) == [
        f"New public ingress: {source} -> workload:default:web"
    ]


@pytest.mark.parametrize(
    ("markers", "source", "blocked"),
    [
        ('["dmz"]', "workload:default:dmz-proxy", True),
        ('["DMZ"]', "workload:default:dmz-proxy", True),
        ('["dmz"]', "workload:default:admz", False),
        # A marker with punctuation has to be the whole name.
        ('["edge-proxy"]', "workload:default:edge-proxy", True),
        ('["edge-proxy"]', "workload:default:edge-proxy-v2", False),
        ('["192.0.2.0/24"]', "endpoint:cidr:192.0.2.0/24", True),
        # Custom markers replace the defaults.
        ('["dmz"]', "workload:default:public-api", False),
    ],
)
def test_custom_public_markers_follow_the_same_matching(
    tmp_path, markers, source, blocked
):
    assert bool(_ingress_violations(tmp_path, source, markers)) is blocked


DEPLOYMENT = """
apiVersion: apps/v1
kind: Deployment
metadata:
  name: {name}
  namespace: shop
spec:
  selector:
    matchLabels: {{app: {name}}}
  template:
    metadata:
      labels: {{app: {name}}}
    spec:
      containers:
        - name: main
          image: {image}
{extra}
---
apiVersion: v1
kind: Service
metadata:
  name: {name}
  namespace: shop
spec:
  selector: {{app: {name}}}
  ports:
    - port: 80
"""


def _kubernetes(tmp_path, *documents):
    tmp_path.mkdir(parents=True, exist_ok=True)
    (tmp_path / "app.yaml").write_bytes("\n---\n".join(documents).encode("utf-8"))
    return parse_k8s_manifests(str(tmp_path))


def _types(graph):
    return {node.id: node.type for node in graph.nodes if node.id.startswith("work")}


@pytest.mark.parametrize(
    "image",
    [
        "postgres:16",
        "docker.io/library/redis:7",
        "registry.example.test:5000/bitnami/postgresql@sha256:" + "a" * 64,
        "mongo",
        "quay.io/minio/minio:latest",
        "localhost:5000/mysql",
        "MariaDB:11",
    ],
)
def test_deployment_that_runs_a_datastore_image_is_a_datastore(tmp_path, image):
    graph = _kubernetes(
        tmp_path, DEPLOYMENT.format(name="ledger", image=image, extra="")
    )

    assert _types(graph) == {"workload:shop:ledger": NodeType.DATASTORE}


@pytest.mark.parametrize(
    "image",
    [
        "example.test/web:1",
        "example.test/postgres-exporter:1",
        "rediscommander/redis-commander",
        "example.test/team/redis/proxy:1",
        "example.test/mysql.backup:1",
        "7",
        "null",
        "[postgres]",
    ],
)
def test_other_images_stay_workloads(tmp_path, image):
    graph = _kubernetes(
        tmp_path, DEPLOYMENT.format(name="ledger", image=image, extra="")
    )

    assert _types(graph) == {"workload:shop:ledger": NodeType.WORKLOAD}


def test_any_container_of_the_pod_can_be_the_datastore(tmp_path):
    graph = _kubernetes(
        tmp_path,
        DEPLOYMENT.format(
            name="ledger",
            image="example.test/app:1",
            extra="        - name: cache\n          image: redis:7",
        ),
    )

    assert _types(graph) == {"workload:shop:ledger": NodeType.DATASTORE}


def test_datastore_type_holds_when_the_service_is_declared_first(tmp_path):
    deployment, service = DEPLOYMENT.format(
        name="ledger", image="postgres:16", extra=""
    ).split("\n---\n")

    graph = _kubernetes(tmp_path, service, deployment)

    assert _types(graph) == {"workload:shop:ledger": NodeType.DATASTORE}


def _service(name, namespace, selector):
    return (
        "apiVersion: v1\nkind: Service\nmetadata:\n"
        f"  name: {name}\n  namespace: {namespace}\n"
        f"spec:\n  selector: {selector}\n  ports:\n    - port: 5432\n"
    )


def test_service_that_selects_a_datastore_is_a_datastore(tmp_path):
    ledger = DEPLOYMENT.format(name="ledger", image="postgres:16", extra="")

    graph = _kubernetes(tmp_path, _service("pg", "shop", "{app: ledger}"), ledger)

    assert _types(graph)["workload:shop:pg"] == NodeType.DATASTORE


@pytest.mark.parametrize(
    ("namespace", "selector"),
    [
        ("shop", "{app: web}"),
        ("shop", "{app: ledger, tier: cache}"),
        ("other", "{app: ledger}"),
        ("shop", "{}"),
    ],
)
def test_service_that_does_not_select_the_datastore_stays_a_workload(
    tmp_path, namespace, selector
):
    ledger = DEPLOYMENT.format(name="ledger", image="postgres:16", extra="")

    graph = _kubernetes(tmp_path, _service("pg", namespace, selector), ledger)

    assert _types(graph)[f"workload:{namespace}:pg"] == NodeType.WORKLOAD


def test_call_to_a_datastore_is_a_sensitive_destination_whatever_its_name(tmp_path):
    ledger = DEPLOYMENT.format(name="ledger", image="postgres:16", extra="")
    web = DEPLOYMENT.format(name="web", image="example.test/web:1", extra="")
    caller = DEPLOYMENT.format(
        name="web",
        image="example.test/web:1",
        extra="          env:\n            - name: LEDGER_URL\n              value: http://ledger",
    )
    base = _kubernetes(tmp_path / "base", ledger, web)
    head = _kubernetes(tmp_path / "head", ledger, caller)

    findings = assess_diff_risk(compute_diff(base, head), head)["findings"]

    assert [(item["id"], item["score"], item["signals"]) for item in findings] == [
        (
            "workload:shop:web->workload:shop:ledger:calls",
            5,
            ["edge_type=calls", "sensitive_destination"],
        )
    ]


def test_call_to_an_ordinary_workload_named_feedback_stays_low(tmp_path):
    feedback = DEPLOYMENT.format(name="feedback", image="example.test/fb:1", extra="")
    web = DEPLOYMENT.format(name="web", image="example.test/web:1", extra="")
    caller = DEPLOYMENT.format(
        name="web",
        image="example.test/web:1",
        extra="          env:\n            - name: FEEDBACK_URL\n              value: http://feedback",
    )
    base = _kubernetes(tmp_path / "base", feedback, web)
    head = _kubernetes(tmp_path / "head", feedback, caller)

    report = assess_diff_risk(compute_diff(base, head), head)

    assert [(item["score"], item["signals"]) for item in report["findings"]] == [
        (2, ["edge_type=calls"])
    ]
    assert report["summary"]["max_severity"] == "low"
