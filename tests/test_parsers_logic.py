import os
import textwrap

from boundarydiff.model.boundary import EdgeType
from boundarydiff.parsers.k8s import parse_k8s_manifests
from boundarydiff.parsers.terraform import parse_terraform_files

DATA_DIR = os.path.join(os.path.dirname(__file__), "data")


def test_terraform_sg_edges():
    graph = parse_terraform_files(DATA_DIR)

    # Check nodes exist
    node_ids = [n.id for n in graph.nodes]
    assert "boundary:sg_a" in node_ids
    assert "boundary:sg_b" in node_ids

    # Check edge exists (A -> B)
    # The rule allows A to access B (ingress on B from A)
    found_edge = False
    for edge in graph.edges:
        if (
            edge.from_node == "boundary:sg_a"
            and edge.to_node == "boundary:sg_b"
            and edge.type == EdgeType.CROSSES_BOUNDARY
        ):
            found_edge = True
            break

    assert found_edge, "Edge from SG A to SG B not found"


def test_k8s_ingress_edge():
    graph = parse_k8s_manifests(DATA_DIR)

    # Check nodes
    node_ids = [n.id for n in graph.nodes]
    assert "workload:default:frontend-svc" in node_ids
    assert "endpoint:example.com" in node_ids

    # Check edge (Ingress -> Service)
    found_edge = False
    for edge in graph.edges:
        if (
            edge.from_node == "endpoint:example.com"
            and edge.to_node == "workload:default:frontend-svc"
            and edge.type == EdgeType.CALLS
        ):
            found_edge = True
            break

    assert found_edge, "Edge from Ingress to Service not found"


def test_k8s_network_policy_edge():
    graph = parse_k8s_manifests(DATA_DIR)

    # Check backend node exists (via Service or inferred from Deployment?)
    # Current parser only creates workload nodes from Services.
    # But NetworkPolicy selects Pods.
    # The parser needs to link Policy -> Pod Selector -> Service/Workload.

    # In this test case, we have:
    # 1. frontend-svc (workload:default:frontend-svc) -> selects app:frontend
    # 2. backend-svc (workload:default:backend-svc) -> selects app:backend
    # 3. NetworkPolicy selects app:backend (Target), allows from app:frontend (Source)

    # Ideally, we should detect an edge from frontend-svc to backend-svc

    node_ids = [n.id for n in graph.nodes]
    assert "workload:default:backend-svc" in node_ids

    found_edge = False
    for edge in graph.edges:
        # Edge from Frontend to Backend
        if (
            edge.from_node == "workload:default:frontend-svc"
            and edge.to_node == "workload:default:backend-svc"
            and edge.type == EdgeType.CROSSES_BOUNDARY
        ):
            found_edge = True
            break

    assert found_edge, "Edge from Frontend to Backend (NetworkPolicy) not found"


def test_k8s_env_var_edge():
    # Test implicit dependency via Env Vars
    # test_k8s_env.yaml has:
    # - Deployment 'frontend' with env BACKEND_URL="backend-svc"
    # - Service 'backend-svc'

    # The frontend deployment doesn't have a Service in front of it in this specific file,
    # but we should infer a workload node from the Deployment itself if we want to map it.
    # OR, if we stick to Service-based workloads, we might need to add a Service for the frontend
    # to this test file.

    # Let's assume for now we want to link Deployment -> Service.
    # If the parser only creates nodes for Services, we might miss the source node (Frontend Deployment).
    # Plan: Update parser to creates Workload nodes for Deployments too/instead?
    # Or just add a dummy service for frontend to the test file to make it "legal" in current model.
    # Let's assume the parser will be updated to create nodes for Deployments if they don't exist?
    # Actually, simplifying: let's verify if 'backend-svc' is found as a target.

    graph = parse_k8s_manifests(DATA_DIR)

    # We expect an edge from "workload:default:frontend" (deployment) to "workload:default:backend-svc" (service)
    # Note: Deployment name is 'frontend'. Service name is 'backend-svc'.

    found_edge = False
    for edge in graph.edges:
        # Check for inferred edge
        if (
            edge.to_node == "workload:default:backend-svc"
            and edge.type == EdgeType.CALLS  # Or IMPLICIT_CALL if we add it
            and "frontend" in edge.from_node
        ):  # Heuristic check since we haven't defined Deployment ID format yet
            found_edge = True
            break

    assert (
        found_edge
    ), "Implicit edge from Frontend (Env Var) to Backend Service not found"


def test_k8s_yml_manifest_support(tmp_path):
    manifest = textwrap.dedent("""
        apiVersion: v1
        kind: Service
        metadata:
          name: yml-service
          namespace: default
        spec:
          selector:
            app: yml-service
          ports:
            - port: 80
        ---
        apiVersion: networking.k8s.io/v1
        kind: Ingress
        metadata:
          name: yml-ingress
          namespace: default
        spec:
          rules:
          - host: yml.example.com
            http:
              paths:
              - path: /
                pathType: Prefix
                backend:
                  service:
                    name: yml-service
                    port:
                      number: 80
        """).strip()
    (tmp_path / "manifest.yml").write_text(manifest, encoding="utf-8")

    graph = parse_k8s_manifests(str(tmp_path))
    node_ids = [n.id for n in graph.nodes]

    assert "workload:default:yml-service" in node_ids
    assert "endpoint:yml.example.com" in node_ids
    assert any(
        edge.from_node == "endpoint:yml.example.com"
        and edge.to_node == "workload:default:yml-service"
        and edge.type == EdgeType.CALLS
        for edge in graph.edges
    )


def test_terraform_public_ingress_edge(tmp_path):
    terraform = textwrap.dedent("""
        resource "aws_security_group" "public_sg" {
          name = "public-sg"
        }

        resource "aws_security_group_rule" "allow_public_http" {
          type              = "ingress"
          from_port         = 80
          to_port           = 80
          protocol          = "tcp"
          cidr_blocks       = ["0.0.0.0/0"]
          security_group_id = aws_security_group.public_sg.id
        }
        """).strip()
    (tmp_path / "main.tf").write_text(terraform, encoding="utf-8")

    graph = parse_terraform_files(str(tmp_path))
    node_ids = [n.id for n in graph.nodes]

    assert "boundary:public_sg" in node_ids
    assert "endpoint:public" in node_ids
    assert any(
        edge.from_node == "endpoint:public"
        and edge.to_node == "boundary:public_sg"
        and edge.type == EdgeType.CROSSES_BOUNDARY
        for edge in graph.edges
    )


def test_terraform_egress_edge(tmp_path):
    terraform = textwrap.dedent("""
        resource "aws_security_group" "sg_a" {
          name = "a"
        }

        resource "aws_security_group" "sg_b" {
          name = "b"
        }

        resource "aws_security_group_rule" "allow_a_to_b_egress" {
          type                     = "egress"
          from_port                = 443
          to_port                  = 443
          protocol                 = "tcp"
          source_security_group_id = aws_security_group.sg_b.id
          security_group_id        = aws_security_group.sg_a.id
        }
        """).strip()
    (tmp_path / "main.tf").write_text(terraform, encoding="utf-8")

    graph = parse_terraform_files(str(tmp_path))
    assert any(
        edge.from_node == "boundary:sg_a"
        and edge.to_node == "boundary:sg_b"
        and edge.type == EdgeType.CROSSES_BOUNDARY
        for edge in graph.edges
    )


def test_terraform_iam_assumption_edges(tmp_path):
    terraform = textwrap.dedent("""
        resource "aws_iam_role" "lambda_exec" {
          name = "lambda_exec"
          assume_role_policy = "{}"
        }

        resource "aws_lambda_function" "app" {
          function_name = "app"
          role          = aws_iam_role.lambda_exec.arn
          handler       = "index.handler"
          runtime       = "python3.11"
          filename      = "app.zip"
        }
        """).strip()
    (tmp_path / "main.tf").write_text(terraform, encoding="utf-8")

    graph = parse_terraform_files(str(tmp_path))
    node_ids = [node.id for node in graph.nodes]
    assert "identity:iam_role:lambda_exec" in node_ids
    assert "workload:lambda:app" in node_ids
    assert any(
        edge.from_node == "workload:lambda:app"
        and edge.to_node == "identity:iam_role:lambda_exec"
        and edge.type == EdgeType.ASSUMES_IDENTITY
        for edge in graph.edges
    )


def test_k8s_serviceaccount_and_rbac_edges(tmp_path):
    manifest = textwrap.dedent("""
        apiVersion: v1
        kind: ServiceAccount
        metadata:
          name: app-sa
          namespace: default
        ---
        apiVersion: rbac.authorization.k8s.io/v1
        kind: Role
        metadata:
          name: pod-reader
          namespace: default
        rules:
        - apiGroups: [""]
          resources: ["pods"]
          verbs: ["get", "list"]
        ---
        apiVersion: rbac.authorization.k8s.io/v1
        kind: RoleBinding
        metadata:
          name: read-pods
          namespace: default
        subjects:
        - kind: ServiceAccount
          name: app-sa
          namespace: default
        roleRef:
          apiGroup: rbac.authorization.k8s.io
          kind: Role
          name: pod-reader
        ---
        apiVersion: apps/v1
        kind: Deployment
        metadata:
          name: app
          namespace: default
        spec:
          selector:
            matchLabels:
              app: app
          template:
            metadata:
              labels:
                app: app
            spec:
              serviceAccountName: app-sa
              containers:
              - name: app
                image: nginx
        """).strip()
    (tmp_path / "rbac.yaml").write_text(manifest, encoding="utf-8")

    graph = parse_k8s_manifests(str(tmp_path))
    node_ids = [node.id for node in graph.nodes]

    assert "identity:sa:default:app-sa" in node_ids
    assert "boundary:rbac_role:default:pod-reader" in node_ids
    assert any(
        edge.from_node == "workload:default:app"
        and edge.to_node == "identity:sa:default:app-sa"
        and edge.type == EdgeType.ASSUMES_IDENTITY
        for edge in graph.edges
    )
    assert any(
        edge.from_node == "identity:sa:default:app-sa"
        and edge.to_node == "boundary:rbac_role:default:pod-reader"
        and edge.type == EdgeType.CROSSES_BOUNDARY
        for edge in graph.edges
    )
