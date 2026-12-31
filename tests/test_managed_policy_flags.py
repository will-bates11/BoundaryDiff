"""AWS managed policies that are attached by ARN.

The document of an AWS managed policy is not in the scanned source, so the
policies that allow every action of a sensitive service are known by name.
"""

import textwrap

import pytest
from typer.testing import CliRunner

from boundarydiff.cli import app
from boundarydiff.diff.diff import compute_diff
from boundarydiff.diff.risk import assess_diff_risk
from boundarydiff.model.boundary import BoundaryGraph, Node, NodeType
from boundarydiff.parsers.iam_policy import MANAGED_NAMES, SENSITIVE_SERVICES
from boundarydiff.parsers.terraform import parse_terraform_files

EMPTY = BoundaryGraph([], [])
SERVICE_WILDCARD = {
    "AmazonS3FullAccess": "s3",
    "AmazonEC2FullAccess": "ec2",
    "AmazonDynamoDBFullAccess": "dynamodb",
    "AmazonDynamoDBFullAccess_v2": "dynamodb",
    "AmazonRDSFullAccess": "rds",
    "AWSLambda_FullAccess": "lambda",
    "AWSLambdaFullAccess": "lambda",
    "SecretsManagerReadWrite": "secretsmanager",
    "AmazonSSMFullAccess": "ssm",
    "AmazonECS_FullAccess": "ecs",
    "AWSCloudFormationFullAccess": "cloudformation",
    "AWSOrganizationsFullAccess": "organizations",
}
ROLE = """
resource "aws_iam_role" "app" {
  name               = "app"
  assume_role_policy = "{}"
%s}
"""
ATTACHMENT = """
resource "aws_iam_role_policy_attachment" "grant" {
  role       = aws_iam_role.app.name
  policy_arn = "%s"
}
"""
LAMBDA = """
resource "aws_lambda_function" "app" {
  function_name = "app"
  role          = aws_iam_role.app.arn
}
"""


def _arn(name, partition="aws"):
    return f"arn:{partition}:iam::aws:policy/{name}"


def _attached(tmp_path, arn, extra="", directory="head"):
    path = tmp_path / directory
    path.mkdir()
    source = ROLE % "" + ATTACHMENT % arn + extra
    (path / "main.tf").write_text(textwrap.dedent(source), encoding="utf-8")
    return parse_terraform_files(str(path))


def _findings(graph, base=EMPTY):
    risk = assess_diff_risk(compute_diff(base, graph), graph)
    return {item["id"]: item for item in risk["findings"]}


def _policy(graph, name):
    return {node.id: node for node in graph.nodes}[f"boundary:iam_policy:{name}"]


def _grant(name):
    return f"identity:iam_role:app->boundary:iam_policy:{name}:crosses_boundary"


def test_every_listed_service_is_one_that_a_written_wildcard_is_flagged_for():
    assert set(SERVICE_WILDCARD.values()) <= SENSITIVE_SERVICES


@pytest.mark.parametrize("name", sorted(SERVICE_WILDCARD))
def test_managed_full_access_policy_carries_the_service_wildcard_flag(tmp_path, name):
    graph = _attached(tmp_path, _arn(name))
    findings = _findings(graph)

    assert _policy(graph, name).metadata == {"privileges": ["service_wildcard"]}
    assert findings[_grant(name)]["score"] == 7
    assert findings[_grant(name)]["signals"] == [
        "edge_type=crosses_boundary",
        "privilege=service_wildcard",
    ]
    node = findings[f"boundary:iam_policy:{name}"]
    assert node["score"] == 6
    assert "privilege=service_wildcard" in node["signals"]


@pytest.mark.parametrize(
    "path",
    [
        "job-function/DataScientist",
        "job-function/DatabaseAdministrator",
        "service-role/AmazonElasticMapReduceforEC2Role",
    ],
)
def test_policy_whose_access_is_known_carries_the_flag_of_it(tmp_path, path):
    graph = _attached(tmp_path, _arn(path))
    name = path.partition("/")[2]

    assert _policy(graph, name).metadata == {"privileges": ["service_wildcard"]}
    assert _findings(graph)[_grant(name)]["score"] == 7


NOT_IN_SCAN = {"policy_not_in_scan": True}


@pytest.mark.parametrize(
    "arn,name",
    [
        ("arn:aws:iam::123456789012:policy/deploy", "deploy"),
        ("arn:aws:iam::123456789012:policy/team/deploy", "deploy"),
        (_arn("AmazonAthenaFullAccess"), "AmazonAthenaFullAccess"),
        # A policy of the account with the name of one that is known.
        (
            "arn:aws:iam::123456789012:policy/ReadOnlyAccess",
            "customer:ReadOnlyAccess",
        ),
        (
            "arn:aws:iam::123456789012:policy/AWSLambdaBasicExecutionRole",
            "customer:AWSLambdaBasicExecutionRole",
        ),
    ],
)
def test_policy_whose_document_is_not_known_says_so(tmp_path, arn, name):
    graph = _attached(tmp_path, arn)
    findings = _findings(graph)

    assert _policy(graph, name).metadata == NOT_IN_SCAN
    assert graph.coverage.gaps == ()
    node, grant = findings[f"boundary:iam_policy:{name}"], findings[_grant(name)]
    assert (node["score"], grant["score"]) == (3, 4)
    assert "policy_not_in_scan" in node["signals"]
    assert "policy_not_in_scan" in grant["signals"]
    assert node["reason"].endswith("its statements are not in the scan")


@pytest.mark.parametrize(
    "path",
    [
        "service-role/AWSLambdaBasicExecutionRole",
        "service-role/AWSLambdaBasicExecutionRole ",
        "AmazonS3ReadOnlyAccess",
        "ReadOnlyAccess",
        "AmazonS3FullAccess",
        "AdministratorAccess",
    ],
)
def test_policy_that_is_known_by_name_records_nothing_new(tmp_path, path):
    graph = _attached(tmp_path, _arn(path))

    name = path.strip().rpartition("/")[2]
    assert "policy_not_in_scan" not in (_policy(graph, name).metadata or {})
    for finding in _findings(graph).values():
        assert "policy_not_in_scan" not in finding["signals"]


def test_managed_full_access_policy_scores_like_the_statement_written_out(tmp_path):
    managed = _findings(_attached(tmp_path, _arn("AmazonS3FullAccess")))
    path = tmp_path / "written"
    path.mkdir()
    (path / "main.tf").write_text(
        ROLE % "" + """
resource "aws_iam_policy" "storage" {
  name   = "storage"
  policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "s3:*", Resource = "*" }] })
}
""" + ATTACHMENT % "${aws_iam_policy.storage.arn}",
        encoding="utf-8",
    )
    written = _findings(parse_terraform_files(str(path)))

    assert (
        managed[_grant("AmazonS3FullAccess")]["score"]
        == written[_grant("storage")]["score"]
    )
    assert (
        managed["boundary:iam_policy:AmazonS3FullAccess"]["score"]
        == written["boundary:iam_policy:storage"]["score"]
    )


@pytest.mark.parametrize(
    "partition",
    [
        "aws",
        "aws-cn",
        "aws-us-gov",
        "aws-iso",
        "${data.aws_partition.current.partition}",
    ],
)
def test_managed_full_access_policy_is_known_in_every_partition(tmp_path, partition):
    graph = _attached(tmp_path, _arn("AmazonRDSFullAccess", partition))

    assert _policy(graph, "AmazonRDSFullAccess").metadata == {
        "privileges": ["service_wildcard"]
    }


def test_managed_full_access_policy_that_a_role_names_itself_is_flagged(tmp_path):
    path = tmp_path / "head"
    path.mkdir()
    listed = f'  managed_policy_arns = ["{_arn("AmazonEC2FullAccess")}"]\n'
    (path / "main.tf").write_text(ROLE % listed, encoding="utf-8")
    graph = parse_terraform_files(str(path))
    findings = _findings(graph)

    assert _policy(graph, "AmazonEC2FullAccess").metadata == {
        "privileges": ["service_wildcard"]
    }
    assert "privilege=service_wildcard" in (
        findings[_grant("AmazonEC2FullAccess")]["signals"]
    )


def test_workload_whose_role_has_a_managed_full_access_policy_is_critical(tmp_path):
    findings = _findings(_attached(tmp_path, _arn("SecretsManagerReadWrite"), LAMBDA))
    assumed = findings["workload:lambda:app->identity:iam_role:app:assumes_identity"]

    assert assumed["score"] == 9
    assert assumed["signals"] == [
        "edge_type=assumes_identity",
        "identity_assumption",
        "privileged_identity",
        "identity_privilege=service_wildcard",
    ]


@pytest.mark.parametrize(
    "name",
    [
        "ReadOnlyAccess",
        "AmazonS3ReadOnlyAccess",
        "AmazonEC2ReadOnlyAccess",
        "AmazonDynamoDBReadOnlyAccess",
        "AmazonRDSReadOnlyAccess",
        "AWSLambda_ReadOnlyAccess",
        "AmazonSSMReadOnlyAccess",
        "AWSCloudFormationReadOnlyAccess",
        "AWSOrganizationsReadOnlyAccess",
        # Named actions of a sensitive service, and no wildcard for it.
        "AWSKeyManagementServicePowerUser",
        "AmazonEKSClusterPolicy",
        "AmazonEKSServicePolicy",
        # Every action of a service that a written wildcard is not flagged for.
        "CloudWatchLogsFullAccess",
        "AmazonSQSFullAccess",
    ],
)
def test_other_managed_policy_keeps_its_score(tmp_path, name):
    graph = _attached(tmp_path, _arn(name), LAMBDA)
    findings = _findings(graph)

    known = name in MANAGED_NAMES
    assert _policy(graph, name).metadata == ({} if known else NOT_IN_SCAN)
    assert findings[_grant(name)]["score"] == 4
    assert findings[_grant(name)]["signals"] == ["edge_type=crosses_boundary"] + (
        [] if known else ["policy_not_in_scan"]
    )
    assert findings[f"boundary:iam_policy:{name}"]["score"] == 3
    assumed = findings["workload:lambda:app->identity:iam_role:app:assumes_identity"]
    assert assumed["score"] == 6
    assert "privileged_identity" not in assumed["signals"]


@pytest.mark.parametrize(
    "arn",
    [
        # A customer managed policy may have any name.
        "arn:aws:iam::123456789012:policy/AmazonS3FullAccess",
        "arn:aws:iam::123456789012:policy/team/AmazonS3FullAccess",
        "arn:aws:iam::aws:policy/service-role/AmazonS3FullAccess",
        "arn:aws:iam::aws:policy/AmazonS3FullAccessX",
        "arn:aws:iam::aws:policy/XAmazonS3FullAccess",
        "arn:aws:iam::aws:policy/AmazonS3FullAccess/extra",
        "arn:aws:iam::aws:policy/amazons3fullaccess",
        "arn:aws:s3:::aws:policy/AmazonS3FullAccess",
        "xarn:aws:iam::aws:policy/AmazonS3FullAccess",
        "AmazonS3FullAccess",
    ],
)
def test_policy_that_only_resembles_a_managed_full_access_policy_is_not_flagged(
    tmp_path, arn
):
    graph = _attached(tmp_path, arn)

    for node in graph.nodes:
        assert "privileges" not in node.metadata, node.id
    for finding in _findings(graph).values():
        assert not [s for s in finding["signals"] if s.startswith("privilege")]


@pytest.mark.parametrize(
    "name", ["AdministratorAccess", "PowerUserAccess", "IAMFullAccess"]
)
def test_managed_administrator_policy_keeps_its_own_flag(tmp_path, name):
    graph = _attached(tmp_path, _arn(name))

    assert _policy(graph, name).metadata == {"privileges": ["aws_managed_admin"]}


def test_policy_from_an_artifact_without_the_flag_is_reported_once_as_modified(
    tmp_path,
):
    """An artifact written before the flag existed records the policy bare."""
    graph = _attached(tmp_path, _arn("AmazonS3FullAccess"))
    name = "boundary:iam_policy:AmazonS3FullAccess"
    before = BoundaryGraph(
        [
            (
                Node(name, NodeType.BOUNDARY, "AmazonS3FullAccess", {})
                if node.id == name
                else node
            )
            for node in graph.nodes
        ],
        graph.edges,
    )

    findings = _findings(graph, before)

    assert list(findings) == [name]
    assert findings[name]["score"] == 6
    assert "privilege_added=service_wildcard" in findings[name]["signals"]
    assert _findings(graph, graph) == {}


def test_cli_reports_an_attached_managed_full_access_policy(tmp_path):
    runner = CliRunner()
    for side in ("base", "head"):
        (tmp_path / side).mkdir()
    (tmp_path / "head" / "main.tf").write_text(
        ROLE % "" + ATTACHMENT % _arn("AmazonS3FullAccess"), encoding="utf-8"
    )
    for side in ("base", "head"):
        scanned = runner.invoke(
            app,
            [
                "scan",
                "--path",
                str(tmp_path / side),
                "--out",
                str(tmp_path / f"{side}-out"),
            ],
        )
        assert scanned.exit_code == 0, scanned.output
    compared = runner.invoke(
        app,
        ["diff", "--base", str(tmp_path / "base-out")]
        + ["--head", str(tmp_path / "head-out"), "--out", str(tmp_path / "diff")],
    )
    assert compared.exit_code == 0, compared.output

    explained = runner.invoke(
        app, ["explain", "--diff", str(tmp_path / "diff" / "diff.json")]
    )

    assert explained.exit_code == 0, explained.output
    for line in (
        "[HIGH score=7] identity:iam_role:app -> "
        "boundary:iam_policy:AmazonS3FullAccess (crosses_boundary)",
        "[HIGH score=6] boundary:iam_policy:AmazonS3FullAccess (boundary)",
    ):
        assert line in explained.output
    report = (tmp_path / "diff" / "diff.md").read_text(encoding="utf-8")
    assert "privilege=service\\_wildcard" in report
