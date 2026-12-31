"""Coverage says which Terraform resources were evaluated and which were not."""

import json
import textwrap

import pytest
from typer.testing import CliRunner

from boundarydiff.cli import app
from boundarydiff.model.artifacts import read_coverage
from boundarydiff.model.coverage import CoverageGap, ScanCoverage
from boundarydiff.parsers.terraform import parse_terraform_files
from boundarydiff.parsers.terraform_plan import parse_terraform_plan
from boundarydiff.parsers.terraform_types import PLAN_TYPES, SOURCE_TYPES
from boundarydiff.render.json import coverage_to_dict
from boundarydiff.render.review import coverage_summary

UNMODELED = "terraform.resource_type_unmodeled"


def _write(root, files):
    for relative, source in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(textwrap.dedent(source).encode("utf-8"))
    return root


def _terraform(tmp_path, source):
    return parse_terraform_files(str(_write(tmp_path, {"main.tf": source})))


def _resource(resource_type):
    return f'resource "{resource_type}" "x" {{\n}}\n'


def _gaps(graph, code=UNMODELED):
    return sorted(
        (gap.file, gap.resource) for gap in graph.coverage.gaps if gap.code == code
    )


def test_unevaluated_access_resources_are_not_complete_coverage(tmp_path):
    graph = _terraform(
        tmp_path,
        """
        resource "google_compute_firewall" "open" {
          name          = "open"
          network       = "default"
          source_ranges = ["0.0.0.0/0"]
          allow {
            protocol = "tcp"
            ports    = ["22"]
          }
        }

        resource "aws_cloudfront_distribution" "site" {
          enabled = true
        }
        """,
    )

    assert graph.coverage.status == "incomplete"
    assert _gaps(graph) == [
        ("main.tf", "aws_cloudfront_distribution.site"),
        ("main.tf", "google_compute_firewall.open"),
    ]
    assert graph.coverage.unmodeled_resources == 2


def test_require_complete_refuses_unevaluated_access_resources(tmp_path):
    _write(tmp_path / "src", {"main.tf": _resource("aws_cloudfront_distribution")})

    result = CliRunner().invoke(
        app,
        [
            "scan",
            "--path",
            str(tmp_path / "src"),
            "--out",
            str(tmp_path / "out"),
            "--require-complete",
        ],
    )

    assert result.exit_code == 1
    assert (
        "Scan coverage: incomplete (1 inputs, 1 gaps, 1 resource not modeled)"
        in result.output
    )


@pytest.mark.parametrize(
    "resource_type",
    [
        # Network access rules.
        "aws_network_acl",
        "aws_network_acl_rule",
        # Endpoints that can be reachable from the internet.
        "aws_elb",
        "aws_api_gateway_rest_api",
        "aws_apigatewayv2_api",
        "aws_lambda_function_url",
        "aws_cloudfront_distribution",
        "aws_eks_cluster",
        # Grants.
        "aws_iam_user_policy",
        "aws_iam_policy_attachment",
        "aws_iam_group_policy_attachment",
        "aws_lambda_permission",
        "aws_kms_key_policy",
        "aws_sqs_queue_policy",
        "aws_eks_access_entry",
        # Workloads that carry an identity.
        "aws_launch_template",
        "aws_eks_node_group",
        # Other providers are not modeled at all.
        "google_compute_firewall",
        "google_project_iam_member",
        "azurerm_network_security_rule",
        "azurerm_role_assignment",
        "azurerm_public_ip",
        "azurerm_lb",
        "digitalocean_loadbalancer",
        "cloudflare_access_policy",
        # Providers that deploy workloads and their access rules.
        "kubernetes_deployment",
        "kubernetes_cluster_role_binding",
        "kubectl_manifest",
        "helm_release",
    ],
)
def test_access_relevant_unmodeled_type_is_a_coverage_gap(tmp_path, resource_type):
    graph = _terraform(tmp_path, _resource(resource_type))

    assert _gaps(graph) == [("main.tf", f"{resource_type}.x")]
    assert graph.coverage.status == "incomplete"
    assert graph.nodes == []


@pytest.mark.parametrize(
    "resource_type",
    [
        "aws_cloudwatch_log_group",
        "aws_sqs_queue",
        "aws_s3_bucket_versioning",
        "aws_lb_target_group",
        "aws_autoscaling_policy",
        "aws_route53_record",
        # Containers of clusters that are typed themselves.
        "aws_rds_global_cluster",
        "aws_docdb_global_cluster",
        "aws_neptune_global_cluster",
        "aws_memorydb_multi_region_cluster",
        "aws_elasticache_global_replication_group",
        "aws_sns_topic",
        "random_id",
        "null_resource",
        "datadog_monitor",
        "github_repository",
        "google_storage_bucket",
        "azurerm_resource_group",
    ],
)
def test_other_unmodeled_type_is_counted_without_a_gap(tmp_path, resource_type):
    graph = _terraform(tmp_path, _resource(resource_type))

    assert graph.coverage.gaps == ()
    assert graph.coverage.status == "complete"
    assert graph.coverage.unmodeled_resources == 1


def test_evaluated_types_are_not_counted_as_unmodeled(tmp_path):
    graph = _terraform(
        tmp_path,
        """
        resource "aws_security_group" "web" {
          name = "web"
        }
        resource "aws_security_group_rule" "in" {
          type              = "ingress"
          from_port         = 443
          to_port           = 443
          protocol          = "tcp"
          cidr_blocks       = ["0.0.0.0/0"]
          security_group_id = aws_security_group.web.id
        }
        resource "aws_lb" "edge" {
          internal = true
        }
        resource "aws_alb" "legacy" {
          internal = true
        }
        resource "aws_iam_role" "app" {
          name = "app"
        }
        resource "aws_iam_policy" "p" {
          name   = "p"
          policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "*" }] })
        }
        resource "aws_iam_role_policy_attachment" "p" {
          role       = aws_iam_role.app.name
          policy_arn = aws_iam_policy.p.arn
        }
        resource "aws_iam_role_policy" "inline" {
          role   = aws_iam_role.app.id
          policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "s3:GetObject", Resource = "*" }] })
        }
        resource "aws_iam_instance_profile" "app" {
          role = aws_iam_role.app.name
        }
        resource "aws_instance" "vm" {
          iam_instance_profile = aws_iam_instance_profile.app.name
        }
        resource "aws_lambda_function" "fn" {
          role = aws_iam_role.app.arn
        }
        resource "aws_ecs_task_definition" "task" {
          task_role_arn = aws_iam_role.app.arn
        }
        """,
    )

    assert graph.coverage.gaps == ()
    assert graph.coverage.unmodeled_resources == 0


def test_data_sources_are_not_counted(tmp_path):
    graph = _terraform(
        tmp_path,
        """
        data "aws_caller_identity" "current" {}
        data "google_iam_policy" "admin" {}
        """,
    )

    assert graph.coverage.gaps == ()
    assert graph.coverage.unmodeled_resources == 0


def test_unmodeled_resources_are_counted_across_files_and_directories(tmp_path):
    graph = parse_terraform_files(
        str(
            _write(
                tmp_path,
                {
                    "main.tf": _resource("aws_sqs_queue")
                    + 'resource "aws_sqs_queue" "y" {\n}\n',
                    "prod/main.tf": _resource("aws_cloudfront_distribution"),
                },
            )
        )
    )

    assert graph.coverage.unmodeled_resources == 3
    assert _gaps(graph) == [("prod/main.tf", "aws_cloudfront_distribution.x")]


@pytest.mark.parametrize(
    ("count", "gaps", "expected"),
    [
        (0, 0, "complete (1 inputs, 0 gaps)"),
        (1, 0, "complete (1 inputs, 0 gaps, 1 resource not modeled)"),
        (12, 0, "complete (1 inputs, 0 gaps, 12 resources not modeled)"),
        (3, 1, "incomplete (1 inputs, 1 gaps, 3 resources not modeled)"),
    ],
)
def test_coverage_summary_reports_unmodeled_resources(count, gaps, expected):
    report = ScanCoverage.collect(
        ["main.tf"],
        [CoverageGap(UNMODELED, "main.tf", "aws_elb.x", "m")] * gaps,
        unmodeled_resources=count,
    )

    assert coverage_summary(report) == expected


def test_unmodeled_count_round_trips_through_an_artifact():
    report = ScanCoverage.collect(["main.tf"], [], ["terraform-source"], 4)

    record = coverage_to_dict(report)

    assert record["unmodeled_resources"] == 4
    assert read_coverage(record) == report


def test_artifact_without_a_count_reads_as_zero_and_writes_no_key():
    report = read_coverage({"status": "complete", "inputs": ["main.tf"], "gaps": []})

    assert report.unmodeled_resources == 0
    assert "unmodeled_resources" not in coverage_to_dict(report)


@pytest.mark.parametrize("value", [-1, True, "3", 1.5, None, [2]])
def test_artifact_with_an_invalid_count_is_rejected(value):
    with pytest.raises(ValueError, match="unmodeled_resources"):
        read_coverage(
            {
                "status": "complete",
                "inputs": ["main.tf"],
                "gaps": [],
                "unmodeled_resources": value,
            }
        )


def test_snapshot_and_diff_carry_the_count_through_the_policy_gate(tmp_path):
    runner = CliRunner()
    _write(tmp_path / "base", {"main.tf": _resource("aws_sqs_queue")})
    _write(
        tmp_path / "head",
        {"main.tf": _resource("aws_sqs_queue") + _resource("aws_sns_topic")},
    )
    policy = tmp_path / "policy.yaml"
    policy.write_text("rules:\n  - type: require_complete_coverage\n", "utf-8")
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
    assert (
        "Scan coverage: base complete (1 inputs, 0 gaps, 1 resource not modeled); "
        "head complete (1 inputs, 0 gaps, 2 resources not modeled)" in diff.output
    )
    data = json.loads((tmp_path / "d" / "diff.json").read_text("utf-8"))
    assert data["coverage"]["head"]["unmodeled_resources"] == 2

    result = runner.invoke(
        app,
        [
            "policy",
            "--diff",
            str(tmp_path / "d" / "diff.json"),
            "--policy",
            str(policy),
            "--base-snapshot",
            str(tmp_path / "b" / "boundaries.json"),
            "--head-snapshot",
            str(tmp_path / "h" / "boundaries.json"),
        ],
    )
    assert result.exit_code == 0, result.output
    assert "2 resources not modeled" in (tmp_path / "d" / "diff.md").read_text("utf-8")


def test_diff_with_a_tampered_count_does_not_match_its_snapshots(tmp_path):
    runner = CliRunner()
    for side in ("base", "head"):
        _write(tmp_path / side, {"main.tf": _resource("aws_sqs_queue")})
        runner.invoke(
            app,
            ["scan", "--path", str(tmp_path / side), "--out", str(tmp_path / side[0])],
        )
    runner.invoke(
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
    path = tmp_path / "d" / "diff.json"
    data = json.loads(path.read_text("utf-8"))
    del data["coverage"]["head"]["unmodeled_resources"]
    path.write_text(json.dumps(data), "utf-8")
    policy = tmp_path / "policy.yaml"
    policy.write_text("rules:\n  - type: require_complete_coverage\n", "utf-8")

    result = runner.invoke(
        app,
        [
            "policy",
            "--diff",
            str(path),
            "--policy",
            str(policy),
            "--base-snapshot",
            str(tmp_path / "b" / "boundaries.json"),
            "--head-snapshot",
            str(tmp_path / "h" / "boundaries.json"),
        ],
    )

    assert result.exit_code != 0
    assert "coverage does not match" in result.output


def test_kubernetes_and_terraform_coverage_are_merged_with_the_count(tmp_path):
    _write(
        tmp_path / "src",
        {
            "main.tf": _resource("aws_sqs_queue"),
            "sa.yaml": """
            apiVersion: v1
            kind: ServiceAccount
            metadata:
              name: app
              namespace: shop
            """,
        },
    )

    result = CliRunner().invoke(
        app, ["scan", "--path", str(tmp_path / "src"), "--out", str(tmp_path / "out")]
    )

    assert result.exit_code == 0, result.output
    assert (
        "Scan coverage: complete (2 inputs, 0 gaps, 1 resource not modeled)"
        in result.output
    )


@pytest.mark.parametrize(
    "name,source",
    [("main.tf.json", "{}\n"), ("main.tofu", "\n"), ("net/extra.tofu.json", "{}\n")],
)
def test_terraform_file_of_every_format_is_an_input(tmp_path, name, source):
    graph = parse_terraform_files(str(_write(tmp_path, {name: source})))

    assert graph.coverage.gaps == ()
    assert graph.coverage.status == "complete"
    assert graph.coverage.inputs == (name,)


@pytest.mark.parametrize("name", ["package.json", "terraform.tfvars", "notes.tofu.md"])
def test_unrelated_file_is_not_a_coverage_gap(tmp_path, name):
    graph = parse_terraform_files(str(_write(tmp_path, {name: "{}\n"})))

    assert graph.coverage.gaps == ()
    assert graph.coverage.status == "empty"


def test_json_file_that_is_no_configuration_is_a_gap_and_no_input(tmp_path):
    graph = parse_terraform_files(str(_write(tmp_path, {"main.tf.json": "[]\n"})))

    assert _gaps(graph, "terraform.file_format_unsupported") == [
        ("main.tf.json", "main.tf.json")
    ]
    assert graph.coverage.status == "incomplete"
    # The file was not evaluated, so it is not an input.
    assert graph.coverage.inputs == ()


def _plan(tmp_path, resources):
    plan = {
        "format_version": "1.2",
        "complete": True,
        "planned_values": {"root_module": {"resources": resources}},
        "resource_changes": [
            {"address": item["address"], "change": {"actions": ["create"]}}
            for item in resources
            if item["mode"] == "managed"
        ],
    }
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(plan), encoding="utf-8")
    return parse_terraform_plan(path)


def _planned(resource_type, mode="managed"):
    prefix = "data." if mode == "data" else ""
    return {
        "address": f"{prefix}{resource_type}.x",
        "mode": mode,
        "type": resource_type,
        "name": "x",
        "values": {},
    }


def test_plan_reports_unevaluated_access_resources(tmp_path):
    graph = _plan(
        tmp_path,
        [
            _planned("aws_cloudfront_distribution"),
            _planned("google_compute_firewall"),
            _planned("aws_sqs_queue"),
            _planned("aws_caller_identity", mode="data"),
        ],
    )

    assert _gaps(graph) == [
        ("plan.json", "aws_cloudfront_distribution.x"),
        ("plan.json", "google_compute_firewall.x"),
    ]
    assert graph.coverage.unmodeled_resources == 3
    assert graph.coverage.status == "incomplete"


def test_plan_evaluates_every_type_that_source_mode_evaluates(tmp_path):
    assert SOURCE_TYPES <= PLAN_TYPES

    graph = _plan(tmp_path, [_planned("aws_iam_role"), _planned("aws_instance")])

    assert graph.coverage.gaps == ()
    assert graph.coverage.unmodeled_resources == 0
    assert sorted(node.id for node in graph.nodes) == [
        "identity:iam_role:x",
        "workload:ec2:x",
    ]


def test_plan_keeps_its_own_gap_for_the_iam_types_that_it_does_not_evaluate(tmp_path):
    graph = _plan(tmp_path, [_planned("aws_iam_user"), _planned("aws_iam_group")])

    assert (
        sorted((gap.code, gap.message) for gap in graph.coverage.gaps)
        == [
            (
                "terraform.plan_resource_unmodeled",
                "This resource type is not evaluated in a plan",
            ),
        ]
        * 2
    )
    assert graph.coverage.unmodeled_resources == 2


def test_plan_with_only_evaluated_types_counts_nothing(tmp_path):
    graph = _plan(
        tmp_path,
        [
            {
                "address": "aws_security_group.x",
                "mode": "managed",
                "type": "aws_security_group",
                "name": "x",
                "values": {"id": "sg-1", "ingress": [], "egress": []},
            }
        ],
    )

    assert graph.coverage.gaps == ()
    assert graph.coverage.unmodeled_resources == 0


# Policies that a resource writes, and other types that grant access.

EVERYONE = (
    'jsonencode({ Statement = [{ Effect = "Allow", Principal = "*", Action = "*" }] })'
)


@pytest.mark.parametrize(
    ("resource_type", "argument"),
    [
        ("aws_kms_key", "policy"),
        ("aws_sqs_queue", "policy"),
        ("aws_sns_topic", "policy"),
        ("aws_secretsmanager_secret", "policy"),
        ("aws_vpc_endpoint", "policy"),
        ("example_store", "access_policy"),
    ],
)
def test_policy_that_a_resource_writes_is_a_gap(tmp_path, resource_type, argument):
    def resource(value):
        body = f"  {argument} = {value}\n" if value else ""
        return f'resource "{resource_type}" "x" {{\n  name = "x"\n{body}}}\n'

    named = [("main.tf", f"{resource_type}.x")]
    assert _gaps(_terraform(tmp_path / "a", resource(EVERYONE))) == named
    assert _gaps(_terraform(tmp_path / "b", resource("var.policy"))) == named
    for nothing in ("", "null", '""'):
        graph = _terraform(tmp_path / f"c{nothing.strip(chr(34))}", resource(nothing))
        assert graph.coverage.gaps == () and graph.coverage.unmodeled_resources == 1


def test_policy_block_is_a_policy(tmp_path):
    graph = _terraform(
        tmp_path,
        'resource "azurerm_key_vault" "v" {\n  access_policy {\n    object_id = "a"\n  }\n}\n',
    )
    assert _gaps(graph) == [("main.tf", "azurerm_key_vault.v")]


def test_lifecycle_policy_grants_nothing(tmp_path):
    graph = _terraform(
        tmp_path, 'resource "aws_ecr_lifecycle_policy" "p" {\n  policy = "{}"\n}\n'
    )
    assert graph.coverage.gaps == ()


@pytest.mark.parametrize(
    "resource_type",
    [
        "aws_ssoadmin_managed_policy_attachment",
        "aws_ssoadmin_customer_managed_policy_attachment",
        "aws_ssoadmin_account_assignment",
        "aws_ssoadmin_permission_set_inline_policy",
        "aws_lb_listener",
        "aws_lb_listener_rule",
        "aws_network_interface_sg_attachment",
        "aws_s3_access_point",
        "aws_s3control_access_point_policy",
        "aws_ecr_registry_policy",
        "aws_lambda_layer_version_permission",
        "aws_cloudwatch_event_permission",
        "aws_efs_file_system_policy",
        "aws_glue_resource_policy",
        "aws_backup_vault_policy",
        "aws_ram_principal_association",
        "aws_lakeformation_permissions",
        "aws_organizations_policy_attachment",
        "aws_cognito_identity_pool_roles_attachment",
        "azurerm_role_definition",
        "google_bigquery_dataset_access",
        "google_service_account_key",
    ],
)
def test_type_that_grants_access_is_a_gap(tmp_path, resource_type):
    graph = _terraform(tmp_path, _resource(resource_type))
    assert _gaps(graph) == [("main.tf", f"{resource_type}.x")]


@pytest.mark.parametrize(
    ("expressions", "values", "unknown", "is_gap"),
    [
        ({"policy": {"constant_value": "{}"}}, {"policy": "{}"}, {}, True),
        ({"policy": {"references": ["data.x"]}}, {}, {"policy": True}, True),
        # AWS gives a key a policy, and nobody wrote it.
        ({}, {"policy": "{}"}, {}, False),
        ({}, {}, {"policy": True}, False),
        ({"policy": {"constant_value": ""}}, {"policy": ""}, {}, False),
        # The plan does not say what the configuration writes.
        (None, {"policy": "{}"}, {}, True),
        (None, {}, {"policy": True}, True),
        (None, {"policy": ""}, {}, False),
        (None, None, {}, False),
    ],
)
def test_planned_policy_that_a_resource_writes(
    tmp_path, expressions, values, unknown, is_gap
):
    head = {"address": "aws_kms_key.x", "mode": "managed", "type": "aws_kms_key"}
    head["name"] = "x"
    configured = {"resources": [{**head, "expressions": expressions}]}
    data = {
        "format_version": "1.2",
        "planned_values": {"root_module": {"resources": [{**head, "values": values}]}},
        "resource_changes": [
            {**head, "change": {"actions": ["update"], "after_unknown": unknown}}
        ],
        **(
            {}
            if expressions is None
            else {"configuration": {"root_module": configured}}
        ),
    }
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    graph = parse_terraform_plan(path)
    assert _gaps(graph) == ([("plan.json", "aws_kms_key.x")] if is_gap else [])
    assert graph.coverage.unmodeled_resources == 1
