"""Separate resources keep separate node IDs, and a collision is a coverage gap."""

import json
import textwrap
from pathlib import Path

import pytest
from typer.testing import CliRunner

from boundarydiff.cli import app
from boundarydiff.diff.diff import compute_diff
from boundarydiff.parsers.k8s import parse_k8s_manifests
from boundarydiff.parsers.terraform import parse_terraform_files
from boundarydiff.parsers.terraform_plan import parse_terraform_plan

EXAMPLE_POLICY = Path(__file__).resolve().parents[1] / "examples" / "policy.yaml"

OPEN_GROUP = """
resource "aws_security_group" "web" {
  name = "web"
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
"""
CLOSED_GROUP = """
resource "aws_security_group" "web" {
  name = "web"
}
"""


def _write(root, files):
    for relative, source in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(textwrap.dedent(source).encode("utf-8"))
    return root


def _terraform(tmp_path, files):
    return parse_terraform_files(str(_write(tmp_path, files)))


def _kubernetes(tmp_path, files):
    return parse_k8s_manifests(str(_write(tmp_path, files)))


def _ids(graph):
    return sorted(node.id for node in graph.nodes)


def _edges(graph):
    return sorted((edge.from_node, edge.to_node) for edge in graph.edges)


def _gaps(graph, code):
    return sorted(
        (gap.file, gap.resource) for gap in graph.coverage.gaps if gap.code == code
    )


def test_terraform_directories_are_separate_identity_scopes(tmp_path):
    graph = _terraform(
        tmp_path, {"dev/main.tf": OPEN_GROUP, "prod/main.tf": CLOSED_GROUP}
    )

    assert _ids(graph) == ["boundary:dev/web", "boundary:prod/web", "endpoint:public"]
    assert _edges(graph) == [("endpoint:public", "boundary:dev/web")]
    assert graph.coverage.gaps == ()
    # The directory qualifies the ID only. The name stays the resource label.
    assert {node.name for node in graph.nodes} == {"web", "public"}


def test_opening_one_directory_is_reported_when_another_is_already_open(tmp_path):
    base = _terraform(
        tmp_path / "base", {"dev/main.tf": OPEN_GROUP, "prod/main.tf": CLOSED_GROUP}
    )
    head = _terraform(
        tmp_path / "head", {"dev/main.tf": OPEN_GROUP, "prod/main.tf": OPEN_GROUP}
    )

    diff = compute_diff(base, head)

    assert [(edge.from_node, edge.to_node) for edge in diff.added_edges] == [
        ("endpoint:public", "boundary:prod/web")
    ]
    assert diff.removed_edges == []


def test_example_policy_blocks_opening_one_directory(tmp_path):
    runner = CliRunner()
    _write(tmp_path / "base", {"dev/main.tf": OPEN_GROUP, "prod/main.tf": CLOSED_GROUP})
    _write(tmp_path / "head", {"dev/main.tf": OPEN_GROUP, "prod/main.tf": OPEN_GROUP})
    for side in ("base", "head"):
        scan = runner.invoke(
            app,
            ["scan", "--path", str(tmp_path / side), "--out", str(tmp_path / side[0])],
        )
        assert scan.exit_code == 0, scan.output
    diff = runner.invoke(
        app,
        [
            "diff",
            "--base",
            str(tmp_path / "b"),
            "--head",
            str(tmp_path / "h"),
            "--out",
            str(tmp_path / "d"),
        ],
    )
    assert diff.exit_code == 0, diff.output

    result = runner.invoke(
        app,
        [
            "policy",
            "--diff",
            str(tmp_path / "d" / "diff.json"),
            "--policy",
            str(EXAMPLE_POLICY),
            "--base-snapshot",
            str(tmp_path / "b" / "boundaries.json"),
            "--head-snapshot",
            str(tmp_path / "h" / "boundaries.json"),
        ],
    )

    assert result.exit_code == 1
    assert "New public ingress: endpoint:public -> boundary:prod/web" in result.output


def test_terraform_scan_root_keeps_unqualified_ids(tmp_path):
    graph = _terraform(tmp_path, {"main.tf": OPEN_GROUP})

    assert _ids(graph) == ["boundary:web", "endpoint:public"]


def test_nested_directory_scope_uses_forward_slashes(tmp_path):
    graph = _terraform(tmp_path, {"envs/prod/network/main.tf": CLOSED_GROUP})

    assert _ids(graph) == ["boundary:envs/prod/network/web"]


def test_moving_a_resource_between_files_of_one_directory_keeps_its_id(tmp_path):
    role = """
    resource "aws_iam_role" "app" {
      name = "app"
    }
    """
    together = _terraform(tmp_path / "a", {"prod/main.tf": CLOSED_GROUP + role})
    split = _terraform(
        tmp_path / "b", {"prod/network.tf": CLOSED_GROUP, "prod/iam.tf": role}
    )

    assert (
        _ids(together)
        == _ids(split)
        == ["boundary:prod/web", "identity:iam_role:prod/app"]
    )
    diff = compute_diff(together, split)
    assert (diff.added_nodes, diff.removed_nodes) == ([], [])


def test_every_declared_terraform_node_is_qualified_by_its_directory(tmp_path):
    graph = _terraform(
        tmp_path,
        {"prod/main.tf": """
            resource "aws_security_group" "web" {
              name = "web"
            }
            resource "aws_lb" "edge" {
              name     = "edge"
              internal = true
            }
            resource "aws_iam_role" "app" {
              name = "app"
            }
            resource "aws_iam_policy" "read" {
              name   = "read"
              policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "*" }] })
            }
            resource "aws_iam_role_policy_attachment" "read" {
              role       = aws_iam_role.app.name
              policy_arn = aws_iam_policy.read.arn
            }
            resource "aws_iam_role_policy" "inline" {
              name   = "inline"
              role   = aws_iam_role.app.id
              policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "*" }] })
            }
            resource "aws_iam_instance_profile" "app" {
              name = "app"
              role = aws_iam_role.app.name
            }
            resource "aws_instance" "vm" {
              iam_instance_profile = aws_iam_instance_profile.app.name
            }
            resource "aws_lambda_function" "fn" {
              function_name = "fn"
              role          = aws_iam_role.app.arn
            }
            resource "aws_ecs_task_definition" "task" {
              family        = "task"
              task_role_arn = aws_iam_role.app.arn
            }
            """},
    )

    assert _ids(graph) == [
        "boundary:iam_policy:prod/read",
        "boundary:iam_policy_inline:prod/inline",
        "boundary:prod/web",
        "endpoint:aws_lb:prod/edge",
        "endpoint:private",
        "identity:iam_profile:prod/app",
        "identity:iam_role:prod/app",
        "workload:ec2:prod/vm",
        "workload:ecs_task:prod/task",
        "workload:lambda:prod/fn",
    ]
    assert _edges(graph) == [
        ("endpoint:private", "endpoint:aws_lb:prod/edge"),
        ("identity:iam_role:prod/app", "boundary:iam_policy:prod/read"),
        ("identity:iam_role:prod/app", "boundary:iam_policy_inline:prod/inline"),
        ("workload:ec2:prod/vm", "identity:iam_role:prod/app"),
        ("workload:ecs_task:prod/task", "identity:iam_role:prod/app"),
        ("workload:lambda:prod/fn", "identity:iam_role:prod/app"),
    ]
    assert graph.coverage.gaps == ()


def test_a_reference_does_not_resolve_into_another_directory(tmp_path):
    graph = _terraform(
        tmp_path,
        {
            "dev/main.tf": """
            resource "aws_security_group" "web" {
              name = "web"
            }
            resource "aws_security_group_rule" "from_db" {
              type                     = "ingress"
              from_port                = 443
              to_port                  = 443
              protocol                 = "tcp"
              security_group_id        = aws_security_group.web.id
              source_security_group_id = aws_security_group.db.id
            }
            """,
            "prod/main.tf": """
            resource "aws_security_group" "db" {
              name = "db"
            }
            """,
        },
    )

    assert _edges(graph) == []
    assert _gaps(graph, "terraform.security_group_peer_unresolved") == [
        ("dev/main.tf", "from_db")
    ]


def test_policy_documents_are_resolved_within_their_directory(tmp_path):
    def stack(action):
        return f"""
        data "aws_iam_policy_document" "doc" {{
          statement {{
            actions   = ["{action}"]
            resources = ["*"]
          }}
        }}
        resource "aws_iam_policy" "p" {{
          name   = "p"
          policy = data.aws_iam_policy_document.doc.json
        }}
        """

    graph = _terraform(
        tmp_path, {"dev/main.tf": stack("*"), "prod/main.tf": stack("s3:GetObject")}
    )

    privileges = {node.id: node.metadata.get("privileges") for node in graph.nodes}
    assert privileges == {
        "boundary:iam_policy:dev/p": ["all_actions"],
        "boundary:iam_policy:prod/p": None,
    }
    assert graph.coverage.gaps == ()


def test_load_balancer_named_public_is_not_the_internet(tmp_path):
    graph = _terraform(
        tmp_path,
        {
            "main.tf": OPEN_GROUP
            + """
            resource "aws_lb" "public" {
              name     = "public"
              internal = true
            }
            """
        },
    )

    nodes = {node.id: node for node in graph.nodes}
    assert sorted(nodes) == [
        "boundary:web",
        "endpoint:aws_lb:public",
        "endpoint:private",
        "endpoint:public",
    ]
    assert nodes["endpoint:aws_lb:public"].metadata == {"declared_scheme": "internal"}
    assert nodes["endpoint:public"].metadata == {}
    assert _edges(graph) == [
        ("endpoint:private", "endpoint:aws_lb:public"),
        ("endpoint:public", "boundary:web"),
    ]


def test_load_balancer_named_private_is_not_the_private_network(tmp_path):
    graph = _terraform(
        tmp_path,
        {"main.tf": """
            resource "aws_lb" "private" {
              name     = "private"
              internal = true
            }
            """},
    )

    nodes = {node.id: node for node in graph.nodes}
    assert sorted(nodes) == ["endpoint:aws_lb:private", "endpoint:private"]
    assert nodes["endpoint:aws_lb:private"].metadata == {"declared_scheme": "internal"}
    assert nodes["endpoint:private"].metadata == {}
    assert _edges(graph) == [("endpoint:private", "endpoint:aws_lb:private")]
    assert graph.coverage.gaps == ()


def test_load_balancers_of_both_resource_types_with_one_name_are_separate(tmp_path):
    graph = _terraform(
        tmp_path,
        {"main.tf": """
            resource "aws_lb" "web" {
              name     = "web"
              internal = true
            }
            resource "aws_alb" "web" {
              name     = "web-legacy"
              internal = false
            }
            """},
    )

    assert _ids(graph) == [
        "endpoint:aws_alb:web",
        "endpoint:aws_lb:web",
        "endpoint:private",
        "endpoint:public",
    ]
    assert _edges(graph) == [
        ("endpoint:private", "endpoint:aws_lb:web"),
        ("endpoint:public", "endpoint:aws_alb:web"),
    ]
    assert graph.coverage.gaps == ()


def test_inline_policies_that_share_a_name_are_separate_nodes(tmp_path):
    graph = _terraform(
        tmp_path,
        {"main.tf": """
            resource "aws_iam_role" "reader" {
              name = "reader"
            }
            resource "aws_iam_role" "admin" {
              name = "admin"
            }
            resource "aws_iam_role_policy" "reader" {
              name   = "access"
              role   = aws_iam_role.reader.id
              policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "*" }] })
            }
            resource "aws_iam_role_policy" "admin" {
              name   = "access"
              role   = aws_iam_role.admin.id
              policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }] })
            }
            """},
    )

    inline = {
        node.id: (node.name, node.metadata.get("privileges"))
        for node in graph.nodes
        if node.id.startswith("boundary:iam_policy_inline:")
    }
    assert inline == {
        "boundary:iam_policy_inline:reader": ("access", None),
        "boundary:iam_policy_inline:admin": ("access", ["all_actions"]),
    }
    assert ("identity:iam_role:admin", "boundary:iam_policy_inline:admin") in _edges(
        graph
    )


def test_resource_declared_twice_in_one_directory_is_a_coverage_gap(tmp_path):
    graph = _terraform(
        tmp_path, {"prod/main.tf": CLOSED_GROUP, "prod/override.tf": OPEN_GROUP}
    )

    assert _gaps(graph, "terraform.node_id_collision") == [
        ("prod/main.tf", "aws_security_group.web"),
        ("prod/override.tf", "aws_security_group.web"),
    ]
    assert graph.coverage.status == "incomplete"


def test_directory_name_cannot_merge_two_resource_types_unnoticed(tmp_path):
    # A directory named like an ID segment makes a security group and an IAM
    # policy of another directory share one ID.
    graph = (
        _terraform(
            tmp_path,
            {
                "iam_policy:x/main.tf": CLOSED_GROUP,
                "x/main.tf": """
            resource "aws_iam_policy" "web" {
              name   = "web"
              policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }] })
            }
            """,
            },
        )
        if _colon_directories_supported(tmp_path)
        else None
    )
    if graph is None:
        pytest.skip("this filesystem does not allow a colon in a directory name")

    assert _gaps(graph, "terraform.node_id_collision") == [
        ("iam_policy:x/main.tf", "aws_security_group.web"),
        ("x/main.tf", "aws_iam_policy.web"),
    ]


def _colon_directories_supported(tmp_path):
    try:
        (tmp_path / "probe:x").mkdir()
    except (OSError, ValueError):
        return False
    supported = (tmp_path / "probe:x").is_dir() and any(
        entry.name == "probe:x" for entry in tmp_path.iterdir()
    )
    (tmp_path / "probe:x").rmdir()
    return supported


def _plan(tmp_path, resources):
    plan = {
        "format_version": "1.2",
        "complete": True,
        "planned_values": {"root_module": {"resources": resources}},
        "resource_changes": [
            {"address": item["address"], "change": {"actions": ["create"]}}
            for item in resources
        ],
    }
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(plan), encoding="utf-8")
    return parse_terraform_plan(path)


def test_plan_load_balancer_named_public_is_not_the_internet(tmp_path):
    graph = _plan(
        tmp_path,
        [
            {
                "address": "aws_lb.public",
                "mode": "managed",
                "type": "aws_lb",
                "name": "public",
                "values": {"internal": True, "load_balancer_type": "application"},
            },
            {
                "address": "aws_alb.public",
                "mode": "managed",
                "type": "aws_alb",
                "name": "public",
                "values": {"internal": False, "load_balancer_type": "application"},
            },
        ],
    )

    assert _ids(graph) == [
        "endpoint:aws_alb:public",
        "endpoint:aws_lb:public",
        "endpoint:private",
        "endpoint:public",
    ]
    assert _edges(graph) == [
        ("endpoint:private", "endpoint:aws_lb:public"),
        ("endpoint:public", "endpoint:aws_alb:public"),
    ]


DEPLOYMENT = """
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: {namespace}
spec:
  selector:
    matchLabels: {{app: web}}
  template:
    metadata:
      labels: {{app: web}}
    spec:
      serviceAccountName: {account}
      containers:
        - name: web
          image: example.test/web:1
"""


def test_kubernetes_resource_declared_in_two_files_is_a_coverage_gap(tmp_path):
    graph = _kubernetes(
        tmp_path,
        {
            "overlays/dev/web.yaml": DEPLOYMENT.format(namespace="shop", account="dev"),
            "overlays/prod/web.yaml": DEPLOYMENT.format(
                namespace="shop", account="prod"
            ),
        },
    )

    assert _gaps(graph, "k8s.node_id_collision") == [
        ("overlays/dev/web.yaml", "Deployment shop/web"),
        ("overlays/prod/web.yaml", "Deployment shop/web"),
    ]
    assert graph.coverage.status == "incomplete"


def test_kubernetes_resource_repeated_in_one_file_is_a_coverage_gap(tmp_path):
    document = DEPLOYMENT.format(namespace="shop", account="default")
    graph = _kubernetes(tmp_path, {"web.yaml": document + "---" + document})

    assert _gaps(graph, "k8s.node_id_collision") == [
        ("web.yaml", "Deployment shop/web")
    ]


def test_kubernetes_cluster_scoped_duplicate_is_a_coverage_gap(tmp_path):
    role = """
    apiVersion: rbac.authorization.k8s.io/v1
    kind: ClusterRole
    metadata:
      name: viewer
    rules:
      - apiGroups: [""]
        resources: ["{resource}"]
        verbs: ["get"]
    """
    graph = _kubernetes(
        tmp_path,
        {
            "a.yaml": role.format(resource="configmaps"),
            "b.yaml": role.format(resource="secrets"),
        },
    )

    assert _gaps(graph, "k8s.node_id_collision") == [
        ("a.yaml", "ClusterRole viewer"),
        ("b.yaml", "ClusterRole viewer"),
    ]


def test_kubernetes_distinct_resources_are_not_collisions(tmp_path):
    service = """
    apiVersion: v1
    kind: Service
    metadata:
      name: web
      namespace: shop
    spec:
      selector: {app: web}
      ports:
        - port: 80
    """
    graph = _kubernetes(
        tmp_path,
        {
            # A Service and the Deployment behind it share a workload node.
            "shop/web.yaml": DEPLOYMENT.format(namespace="shop", account="default"),
            "shop/service.yaml": service,
            # The same name in another namespace is another resource.
            "blog/web.yaml": DEPLOYMENT.format(namespace="blog", account="default"),
        },
    )

    assert _gaps(graph, "k8s.node_id_collision") == []
    assert graph.coverage.gaps == ()


def test_ingress_host_named_public_is_a_coverage_gap(tmp_path):
    graph = _kubernetes(
        tmp_path,
        {"ingress.yaml": """
            apiVersion: networking.k8s.io/v1
            kind: Ingress
            metadata:
              name: site
              namespace: shop
            spec:
              rules:
                - host: public
                  http:
                    paths:
                      - path: /
                        pathType: Prefix
                        backend:
                          service:
                            name: web
                            port:
                              number: 80
            """},
    )

    assert _gaps(graph, "k8s.node_id_collision") == [("ingress.yaml", "site")]


def test_kubernetes_and_terraform_nodes_with_one_id_are_a_coverage_gap(tmp_path):
    _write(
        tmp_path / "src",
        {
            # A namespace named like a Terraform workload kind.
            "k8s/app.yaml": DEPLOYMENT.format(namespace="lambda", account="default"),
            "main.tf": """
            resource "aws_iam_role" "web" {
              name = "web"
            }
            resource "aws_lambda_function" "web" {
              function_name = "web"
              role          = aws_iam_role.web.arn
            }
            """,
        },
    )

    result = CliRunner().invoke(
        app, ["scan", "--path", str(tmp_path / "src"), "--out", str(tmp_path / "out")]
    )

    assert result.exit_code == 0, result.output
    coverage = json.loads((tmp_path / "out" / "boundaries.json").read_text("utf-8"))[
        "coverage"
    ]
    assert coverage["status"] == "incomplete"
    assert [
        (gap["code"], gap["resource"])
        for gap in coverage["gaps"]
        if gap["code"].endswith("node_id_collision")
    ] == [("scan.node_id_collision", "workload:lambda:web")]


def test_shared_endpoints_of_both_parsers_are_not_collisions(tmp_path):
    _write(
        tmp_path / "src",
        {
            "k8s/service.yaml": """
            apiVersion: v1
            kind: Service
            metadata:
              name: web
              namespace: shop
            spec:
              type: LoadBalancer
              selector: {app: web}
              ports:
                - port: 443
            """,
            "main.tf": OPEN_GROUP,
        },
    )

    result = CliRunner().invoke(
        app, ["scan", "--path", str(tmp_path / "src"), "--out", str(tmp_path / "out")]
    )

    assert result.exit_code == 0, result.output
    assert "Scan coverage: complete (2 inputs, 0 gaps)" in result.output


def test_ingress_host_named_private_is_a_coverage_gap(tmp_path):
    """endpoint:private stands for the network around the cluster."""
    graph = _kubernetes(
        tmp_path,
        {"ingress.yaml": """
            apiVersion: networking.k8s.io/v1
            kind: Ingress
            metadata:
              name: site
              namespace: shop
            spec:
              rules:
                - host: private
                  http:
                    paths:
                      - path: /
                        pathType: Prefix
                        backend:
                          service:
                            name: web
                            port:
                              number: 80
            """},
    )

    assert _gaps(graph, "k8s.node_id_collision") == [("ingress.yaml", "site")]
