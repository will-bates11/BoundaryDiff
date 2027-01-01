"""What a name decides, and what only evidence or a declaration does.

A public source comes from exposure evidence or from a node that only a scan
creates, never from a name. A sensitive destination is a datastore, or a node
whose own name carries a marker as a whole word.
"""

import json
import textwrap
from pathlib import Path

import pytest

from boundarydiff.diff.diff import Diff, compute_diff
from boundarydiff.diff.risk import assess_diff_risk, score_edge, score_node
from boundarydiff.model.boundary import (
    BoundaryGraph,
    Edge,
    EdgeType,
    Exposure,
    ExposureState,
    NetworkRule,
    Node,
    NodeType,
)
from boundarydiff.parsers.k8s import parse_k8s_manifests
from boundarydiff.parsers.terraform import parse_terraform_files
from boundarydiff.policy.policy import check_policy

EXAMPLE_POLICY = Path(__file__).resolve().parents[1] / "examples" / "policy.yaml"
RESERVED_PUBLIC = ["endpoint:public", "endpoint:cidr:0.0.0.0/0", "endpoint:cidr:::/0"]
# Names that read as public and are not evidence of anything.
NAMED_PUBLIC = [
    "workload:default:public-holidays-api",
    "workload:default:public-api",
    "workload:default:public",
    "workload:default:internet_gateway",
    "boundary:net/public-web",
    "endpoint:public.example.com",
    "endpoint:internet",
    # Not the IDs that a scan gives the internet and the world CIDRs.
    "endpoint:Public",
    "endpoint:0.0.0.0/0",
    "endpoint:cidr:0.0.0.0/00",
    "workload:default:endpoint:public",
    "endpoint:public ",
]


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


@pytest.mark.parametrize("source", RESERVED_PUBLIC)
def test_reserved_public_node_is_a_public_source_without_exposure(source):
    """An artifact of an older version has these relationships without exposure."""
    assert _score(_call(source, "workload:default:web")) == (
        6,
        ["edge_type=calls", "public_source"],
    )


@pytest.mark.parametrize("source", NAMED_PUBLIC)
def test_name_does_not_make_a_public_source(source):
    assert _score(_call(source, "workload:default:web")) == (2, ["edge_type=calls"])


def test_call_from_a_workload_named_public_is_a_low_finding():
    edge = _call("workload:default:public-holidays-api", "workload:default:web")
    graph = BoundaryGraph(
        [
            Node(edge.from_node, NodeType.WORKLOAD, "public-holidays-api"),
            Node(edge.to_node, NodeType.WORKLOAD, "web"),
        ],
        [edge],
    )

    report = assess_diff_risk(Diff([], [], [edge], []), graph)

    assert [
        (item["score"], item["severity"], item["signals"])
        for item in report["findings"]
    ] == [(2, "low", ["edge_type=calls"])]


@pytest.mark.parametrize(
    ("state", "signals"),
    [
        (ExposureState.PUBLIC, ["edge_type=calls", "exposure=public", "public_source"]),
        (ExposureState.PRIVATE, ["edge_type=calls", "exposure=private"]),
        (ExposureState.UNKNOWN, ["edge_type=calls", "exposure=unknown"]),
    ],
)
@pytest.mark.parametrize("source", ["endpoint:public", "workload:default:web"])
def test_exposure_evidence_decides_whatever_the_source_is(source, state, signals):
    edge = Edge(
        source,
        "workload:default:api",
        EdgeType.CALLS,
        [],
        exposure=Exposure(state, "declared"),
    )

    assert _score(edge)[1] == signals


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
        network_rule=NetworkRule.INGRESS,
    )

    assert _score(edge) == (
        5,
        ["edge_type=crosses_boundary", "network_exposure_rule"],
    )


def test_terraform_resource_label_is_matched_for_the_destination_only():
    edge = Edge(
        "boundary:net/public-web",
        "boundary:stacks/orders-db",
        EdgeType.CROSSES_BOUNDARY,
        [],
    )

    assert _score(edge) == (
        7,
        ["edge_type=crosses_boundary", "sensitive_destination"],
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
        ("endpoint:public.example.com", "public.example.com", 3),
        ("endpoint:aws_lb:public", "public", 3),
        ("endpoint:private", "private", 3),
        ("endpoint:cidr:10.0.0.0/8", "10.0.0.0/8", 3),
        ("endpoint:public", "public", 6),
        ("endpoint:cidr:0.0.0.0/0", "0.0.0.0/0", 6),
        ("endpoint:cidr:::/0", "::/0", 6),
    ],
)
def test_new_endpoint_without_exposure_is_public_only_when_reserved(
    node_id, name, score
):
    signals = score_node(Node(node_id, NodeType.ENDPOINT, name))[1]

    assert score_node(Node(node_id, NodeType.ENDPOINT, name))[0] == score
    assert ("public_endpoint" in signals) is (score == 6)


def test_endpoint_with_exposure_evidence_is_not_read_from_its_id():
    node = Node("endpoint:public", NodeType.ENDPOINT, "public")

    assert score_node(node, {ExposureState.UNKNOWN})[0] == 3
    assert score_node(node, {ExposureState.PUBLIC})[0] == 6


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


@pytest.mark.parametrize("source", RESERVED_PUBLIC)
def test_policy_blocks_a_reserved_public_node_without_exposure(tmp_path, source):
    assert _ingress_violations(tmp_path, source) == [
        f"New public ingress: {source} -> workload:default:web"
    ]


@pytest.mark.parametrize("source", NAMED_PUBLIC)
def test_policy_does_not_read_a_public_source_from_a_name_by_default(tmp_path, source):
    assert _ingress_violations(tmp_path, source) == []


@pytest.mark.parametrize("source", NAMED_PUBLIC)
def test_example_policy_does_not_read_a_public_source_from_a_name(source):
    edge = _call(source, "workload:default:web")

    assert check_policy(Diff([], [], [edge], []), str(EXAMPLE_POLICY)) == []


@pytest.mark.parametrize(
    "source",
    [
        "workload:default:public-holidays-api",
        "workload:default:public-api",
        "workload:default:internet_gateway",
        "endpoint:public.example.com",
        "endpoint:0.0.0.0/0",
    ],
)
def test_policy_that_names_public_markers_matches_them_as_whole_words(tmp_path, source):
    markers = '["public", "internet", "0.0.0.0/0", "::/0"]'

    assert _ingress_violations(tmp_path, source, markers) == [
        f"New public ingress: {source} -> workload:default:web"
    ]


def test_empty_public_markers_are_still_rejected(tmp_path):
    """Leaving the setting out is how a rule asks for no name matching."""
    with pytest.raises(ValueError, match="public_markers must have nonempty text"):
        _ingress_violations(tmp_path, "workload:default:public-api", "[]")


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
        # Only the markers that the rule names are matched.
        ('["dmz"]', "workload:default:public-api", False),
        # A reserved node is public whatever the markers are.
        ('["dmz"]', "endpoint:public", True),
        ('["dmz"]', "endpoint:cidr:::/0", True),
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
        # A broker holds the messages of its clients.
        "apache/kafka:3.9.0",
        "apache/kafka-native:3.9.0",
        "confluentinc/cp-kafka:7.8.0",
        "confluentinc/cp-server:7.8.0",
        "rabbitmq:4-management",
        "docker.redpanda.com/redpandadata/redpanda:v24.3.1",
        "apachepulsar/pulsar:4.0.1",
        "apachepulsar/pulsar-all:4.0.1",
        "example.test/activemq:5",
        "apache/activemq-classic:6.1.4",
        "apache/activemq-artemis:2.39.0",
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
        # What reads from a broker, copies from it, or shows it.
        "danielqsj/kafka-exporter:v1.8.0",
        "provectuslabs/kafka-ui:latest",
        "confluentinc/cp-kafka-connect:7.8.0",
        "confluentinc/cp-kafkacat:7.1.0",
        "confluentinc/cp-schema-registry:7.8.0",
        "kbudde/rabbitmq-exporter:1.0.0",
        "docker.redpanda.com/redpandadata/console:v2.8.0",
        "apachepulsar/pulsar-manager:v0.4.0",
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


# A workload is declared a datastore, or declared not to be one.

ANNOTATED = """
apiVersion: apps/v1
kind: Deployment
metadata:
  name: {name}
  namespace: shop
  annotations:
    boundarydiff/datastore: {value}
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
"""
ORDINARY = "example.test/ledger-postgres:1"


def _annotated_service(name, selector, value):
    return (
        "apiVersion: v1\nkind: Service\nmetadata:\n"
        f"  name: {name}\n  namespace: shop\n"
        f"  annotations:\n    boundarydiff/datastore: {value}\n"
        f"spec:\n  selector: {selector}\n  ports:\n    - port: 5432\n"
    )


def _gaps(graph):
    return [(gap.code, gap.file, gap.resource) for gap in graph.coverage.gaps]


@pytest.mark.parametrize("value", ['"true"', "'True'", '" TRUE "', "true", "yes"])
def test_deployment_declared_a_datastore_is_one_whatever_it_runs(tmp_path, value):
    """An unquoted true or yes is the boolean, which reads the same way."""
    graph = _kubernetes(
        tmp_path, ANNOTATED.format(name="ledger", image=ORDINARY, value=value)
    )

    assert _types(graph) == {"workload:shop:ledger": NodeType.DATASTORE}
    assert _gaps(graph) == []


@pytest.mark.parametrize("value", ['"false"', "'False'", '" FALSE "', "false", "no"])
def test_deployment_declared_not_a_datastore_is_a_workload(tmp_path, value):
    graph = _kubernetes(
        tmp_path, ANNOTATED.format(name="ledger", image="postgres:16", value=value)
    )

    assert _types(graph) == {"workload:shop:ledger": NodeType.WORKLOAD}
    assert _gaps(graph) == []


@pytest.mark.parametrize(
    "value", ['"yes"', '"1"', '""', '"maybe"', "1", '"truthy"', '"true false"']
)
@pytest.mark.parametrize(
    ("image", "expected"),
    [(ORDINARY, NodeType.WORKLOAD), ("postgres:16", NodeType.DATASTORE)],
)
def test_unreadable_declaration_is_a_coverage_gap_and_decides_nothing(
    tmp_path, value, image, expected
):
    graph = _kubernetes(
        tmp_path, ANNOTATED.format(name="ledger", image=image, value=value)
    )

    assert _types(graph) == {"workload:shop:ledger": expected}
    assert _gaps(graph) == [("k8s.datastore_annotation_invalid", "app.yaml", "ledger")]
    (gap,) = graph.coverage.gaps
    assert gap.message == "Annotation boundarydiff/datastore is not true or false"


@pytest.mark.parametrize("value", ["null", "~"])
def test_declaration_without_a_value_is_no_declaration(tmp_path, value):
    graph = _kubernetes(
        tmp_path, ANNOTATED.format(name="ledger", image="postgres:16", value=value)
    )

    assert _types(graph) == {"workload:shop:ledger": NodeType.DATASTORE}
    assert _gaps(graph) == []


def test_declaration_in_annotations_that_are_not_a_mapping_is_an_invalid_manifest(
    tmp_path,
):
    manifest = ANNOTATED.format(name="ledger", image=ORDINARY, value="x").replace(
        "  annotations:\n    boundarydiff/datastore: x\n",
        "  annotations: [boundarydiff/datastore]\n",
    )
    assert "annotations: [" in manifest

    with pytest.raises(ValueError, match="app.yaml: invalid Kubernetes resource shape"):
        _kubernetes(tmp_path, manifest)


def test_service_that_selects_a_declared_datastore_is_a_datastore(tmp_path):
    ledger = ANNOTATED.format(name="ledger", image=ORDINARY, value='"true"')

    graph = _kubernetes(tmp_path, _service("pg", "shop", "{app: ledger}"), ledger)

    assert _types(graph) == {
        "workload:shop:ledger": NodeType.DATASTORE,
        "workload:shop:pg": NodeType.DATASTORE,
    }


def test_service_that_selects_a_deployment_declared_not_a_datastore_is_a_workload(
    tmp_path,
):
    ledger = ANNOTATED.format(name="ledger", image="postgres:16", value='"false"')

    graph = _kubernetes(tmp_path, _service("pg", "shop", "{app: ledger}"), ledger)

    assert _types(graph) == {
        "workload:shop:ledger": NodeType.WORKLOAD,
        "workload:shop:pg": NodeType.WORKLOAD,
    }


def test_service_declared_a_datastore_is_one_whatever_it_selects(tmp_path):
    web = DEPLOYMENT.format(name="web", image="example.test/web:1", extra="").split(
        "\n---\n"
    )[0]

    graph = _kubernetes(
        tmp_path, web, _annotated_service("vault", "{app: web}", '"true"')
    )

    assert _types(graph) == {
        "workload:shop:web": NodeType.WORKLOAD,
        "workload:shop:vault": NodeType.DATASTORE,
    }


def test_service_declared_not_a_datastore_is_a_workload_in_front_of_one(tmp_path):
    ledger = DEPLOYMENT.format(name="ledger", image="postgres:16", extra="").split(
        "\n---\n"
    )[0]

    graph = _kubernetes(
        tmp_path, ledger, _annotated_service("proxy", "{app: ledger}", '"false"')
    )

    assert _types(graph) == {
        "workload:shop:ledger": NodeType.DATASTORE,
        "workload:shop:proxy": NodeType.WORKLOAD,
    }


@pytest.mark.parametrize("service_first", [False, True])
@pytest.mark.parametrize(
    ("deployment", "service", "expected"),
    [
        # A Deployment and a Service of one name are one node. A declaration
        # on either decides, and one that says datastore wins over one that
        # says it is not.
        ('"true"', '"false"', NodeType.DATASTORE),
        ('"false"', '"true"', NodeType.DATASTORE),
        ('"false"', '"false"', NodeType.WORKLOAD),
        ('"true"', '"true"', NodeType.DATASTORE),
    ],
)
def test_declarations_on_a_deployment_and_its_service_of_one_name(
    tmp_path, deployment, service, expected, service_first
):
    documents = [
        ANNOTATED.format(name="ledger", image="postgres:16", value=deployment),
        _annotated_service("ledger", "{app: ledger}", service),
    ]

    graph = _kubernetes(
        tmp_path, *(reversed(documents) if service_first else documents)
    )

    assert _types(graph) == {"workload:shop:ledger": expected}
    assert _gaps(graph) == []


def test_service_declaration_decides_for_a_deployment_of_the_same_name(tmp_path):
    ledger = DEPLOYMENT.format(name="ledger", image="postgres:16", extra="").split(
        "\n---\n"
    )[0]

    graph = _kubernetes(
        tmp_path, ledger, _annotated_service("ledger", "{app: ledger}", '"false"')
    )

    assert _types(graph) == {"workload:shop:ledger": NodeType.WORKLOAD}


def test_declaration_on_the_pod_template_is_not_read(tmp_path):
    manifest = DEPLOYMENT.format(name="ledger", image=ORDINARY, extra="").replace(
        "      labels: {app: ledger}\n",
        '      labels: {app: ledger}\n      annotations: {boundarydiff/datastore: "true"}\n',
    )
    assert "annotations" in manifest

    graph = _kubernetes(tmp_path, manifest)

    assert _types(graph) == {"workload:shop:ledger": NodeType.WORKLOAD}
    assert _gaps(graph) == []


def test_another_annotation_declares_nothing(tmp_path):
    manifest = ANNOTATED.format(name="ledger", image=ORDINARY, value='"true"').replace(
        "boundarydiff/datastore", "example.test/datastore"
    )

    graph = _kubernetes(tmp_path, manifest)

    assert _types(graph) == {"workload:shop:ledger": NodeType.WORKLOAD}


def test_call_to_a_declared_datastore_is_a_sensitive_destination(tmp_path):
    ledger = ANNOTATED.format(name="ledger", image=ORDINARY, value='"true"')
    plain_ledger = DEPLOYMENT.format(name="ledger", image=ORDINARY, extra="").split(
        "\n---\n"
    )[0]
    web = DEPLOYMENT.format(name="web", image="example.test/web:1", extra="")
    caller = DEPLOYMENT.format(
        name="web",
        image="example.test/web:1",
        extra="          env:\n            - name: LEDGER_URL\n              value: http://ledger",
    )
    service = _service("ledger", "shop", "{app: ledger}")
    scored = {}
    for label, target in (("declared", ledger), ("plain", plain_ledger)):
        base = _kubernetes(tmp_path / label / "base", target, service, web)
        head = _kubernetes(tmp_path / label / "head", target, service, caller)
        findings = assess_diff_risk(compute_diff(base, head), head)["findings"]
        scored[label] = [
            (item["id"], item["score"], item["signals"]) for item in findings
        ]

    call = "workload:shop:web->workload:shop:ledger:calls"
    assert scored["declared"] == [
        (call, 5, ["edge_type=calls", "sensitive_destination"])
    ]
    assert scored["plain"] == [(call, 2, ["edge_type=calls"])]


def test_declaring_an_existing_workload_a_datastore_is_a_visible_change(tmp_path):
    plain = DEPLOYMENT.format(name="ledger", image=ORDINARY, extra="").split("\n---\n")[
        0
    ]
    declared = ANNOTATED.format(name="ledger", image=ORDINARY, value='"true"')
    base = _kubernetes(tmp_path / "base", plain)
    head = _kubernetes(tmp_path / "head", declared)

    diff = compute_diff(base, head)

    assert [(node.id, node.type) for node in diff.removed_nodes] == [
        ("workload:shop:ledger", NodeType.WORKLOAD)
    ]
    assert [(node.id, node.type) for node in diff.added_nodes] == [
        ("workload:shop:ledger", NodeType.DATASTORE)
    ]


# What was read decides, and not the name.

ROLE = """
resource "aws_iam_role" "%s" {
  name = "%s"
  assume_role_policy = jsonencode({
    Statement = [{
      Effect = "Allow", Action = "sts:AssumeRole"
      Principal = { Service = "ec2.amazonaws.com" }
    }]
  })
}
"""


def _inline(name, action="cloudwatch:PutMetricData", role="app", **more):
    statement = {"Effect": "Allow", "Action": action, "Resource": "*"} | more
    document = json.dumps({"Statement": [statement]})
    return (
        f'resource "aws_iam_role_policy" "{name}" {{\n  name = "{name}"\n'
        f"  role = aws_iam_role.{role}.id\n  policy = <<EOT\n{document}\nEOT\n}}\n"
    )


def _change(tmp_path, base, head, parse=parse_terraform_files, name="main.tf"):
    graphs = []
    for side, text in (("base", base), ("head", head)):
        (tmp_path / side).mkdir()
        (tmp_path / side / name).write_text(text, encoding="utf-8")
        graphs.append(parse(str(tmp_path / side)))
    diff = compute_diff(*graphs)
    risk = assess_diff_risk(diff, graphs[1])
    edges = [item for item in risk["findings"] if item["kind"] == "edge"]
    return edges, bool(check_policy(diff, EXAMPLE_POLICY, risk))


@pytest.mark.parametrize("name", ["s3_metrics", "app_metrics"])
def test_name_of_a_policy_that_was_read_decides_nothing(tmp_path, name):
    role = ROLE % ("app", "app")
    (edge,), blocks = _change(tmp_path, role, role + _inline(name))

    assert edge["score"] == 4
    assert "sensitive_destination" not in edge["signals"]
    assert not blocks


@pytest.mark.parametrize(
    "policy",
    [
        # Nothing of the scan is related to it, and it is about a datastore.
        _inline("s3_logs", "s3:GetObject", Resource="arn:aws:s3:::logs-*"),
        _inline("db_tokens", "rds:DescribeDBInstances"),
        _inline("db_tokens", ["logs:PutLogEvents", "redshift-data:*"]),
        # The document says less than all.
        _inline("s3_metrics", "${var.action}"),
        _inline("s3_metrics", None, NotAction="iam:*"),
        'resource "aws_iam_role_policy" "s3_metrics" {\n'
        '  name = "s3_metrics"\n  role = aws_iam_role.app.id\n  policy = var.p\n}\n',
        'resource "aws_iam_role_policy_attachment" "a" {\n'
        "  role = aws_iam_role.app.name\n"
        '  policy_arn = "arn:aws:iam::123456789012:policy/s3-metrics"\n}\n',
    ],
)
def test_name_of_a_policy_that_was_not_read_in_full_still_counts(tmp_path, policy):
    role = ROLE % ("app", "app")
    (edge,), _ = _change(tmp_path, role, role + policy)

    assert "sensitive_destination" in edge["signals"]


def test_deny_about_a_datastore_is_no_access_to_it(tmp_path):
    role = ROLE % ("app", "app")
    policy = _inline("s3_deny", "s3:*", Effect="Deny")
    (edge,), _ = _change(tmp_path, role, role + policy)

    assert "sensitive_destination" not in edge["signals"]


FUNCTION = """
resource "aws_lambda_function" "f" {
  function_name = "f"
  role          = aws_iam_role.db.arn
}
"""


@pytest.mark.parametrize(
    "policies,counts",
    [
        (_inline("metrics", role="db"), False),
        # What the role may do is not in the scan, or not all of it.
        ("", True),
        (_inline("tables", "dynamodb:GetItem", role="db"), True),
        (_inline("metrics", role="db") + _inline("more", "${var.a}", "db"), True),
        (
            _inline("metrics", role="db")
            + 'resource "aws_iam_role_policy_attachment" "a" {\n'
            "  role = aws_iam_role.db.name\n"
            '  policy_arn = "arn:aws:iam::123456789012:policy/x"\n}\n',
            True,
        ),
    ],
)
def test_name_of_a_role_counts_unless_its_policies_were_read(
    tmp_path, policies, counts
):
    base = ROLE % ("db", "db") + policies
    edges, _ = _change(tmp_path, base, base + FUNCTION)

    (edge,) = [item for item in edges if item["to_node"] == "identity:iam_role:db"]
    assert ("sensitive_destination" in edge["signals"]) is counts


RBAC = """
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: db-metrics}
%s
"""
BINDING = """
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: b, namespace: shop}
roleRef: {kind: ClusterRole, name: db-metrics, apiGroup: rbac.authorization.k8s.io}
subjects: [{kind: ServiceAccount, name: app, namespace: shop}]
"""


@pytest.mark.parametrize(
    "role,counts",
    [
        (RBAC % 'rules: [{apiGroups: [""], resources: [pods], verbs: [get]}]', False),
        (RBAC % "rules: []", False),
        # Its rules are those of roles that a scan may not hold.
        (
            RBAC % "aggregationRule: {clusterRoleSelectors: [{matchLabels: {a: b}}]}",
            True,
        ),
        ("", True),
    ],
)
def test_name_of_an_rbac_role_counts_unless_its_rules_were_read(tmp_path, role, counts):
    edges, _ = _change(
        tmp_path, role or RBAC % "", role + BINDING, parse_k8s_manifests, "m.yaml"
    )

    (edge,) = [item for item in edges if item["to_node"].endswith(":db-metrics")]
    assert ("sensitive_destination" in edge["signals"]) is counts
