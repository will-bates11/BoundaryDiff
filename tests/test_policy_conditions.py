"""The conditions that keep a policy for every principal from being public.

AWS lists condition keys with which a policy that names everyone is not
public, as long as each value is fixed. The organization, the account, the
VPC or the VPC endpoint of such a condition is let in, and nobody else is.
"""

import json

import pytest

from boundarydiff.diff.diff import compute_diff
from boundarydiff.diff.risk import assess_diff_risk
from boundarydiff.parsers.terraform import parse_terraform_files
from boundarydiff.parsers.terraform_plan import parse_terraform_plan

BUCKET = "datastore:aws_s3_bucket:ledger"
PUBLIC_GAP = "terraform.datastore_public_access_unresolved"
CONDITION = "Resource policy has a Condition that is not evaluated"
LEDGER = 'resource "aws_s3_bucket" "ledger" {\n  bucket = "ledger"\n}\n'
POINT = "arn:aws:s3:us-west-2:123456789012:accesspoint"

# The key, its value, and the node that is let in.
KEYS = [
    ("aws:PrincipalOrgID", "o-exampleorgid", "aws_organization:o-exampleorgid"),
    ("aws:PrincipalAccount", "123456789012", "aws_account:123456789012"),
    (
        "aws:PrincipalArn",
        "arn:aws:iam::123456789012:user/jane",
        "aws_principal:arn:aws:iam::123456789012:user/jane",
    ),
    ("aws:SourceVpc", "vpc-91237329", "aws_vpc:vpc-91237329"),
    ("aws:SourceVpce", "vpce-1a2b3c4d", "aws_vpc_endpoint:vpce-1a2b3c4d"),
    ("aws:SourceAccount", "123456789012", "aws_account:123456789012"),
    ("aws:SourceOwner", "123456789012", "aws_account:123456789012"),
    (
        "aws:SourceArn",
        "arn:aws:sns:us-east-1:123456789012:orders",
        "aws_resource:arn:aws:sns:us-east-1:123456789012:orders",
    ),
    ("s3:DataAccessPointAccount", "123456789012", "aws_account:123456789012"),
    ("s3:DataAccessPointArn", f"{POINT}/reports", "aws_account:123456789012"),
]


def statement(condition=None, principal="*", element="Principal", **more):
    return {
        "Effect": "Allow",
        element: principal,
        "Action": "s3:GetObject",
        "Resource": "arn:aws:s3:::ledger/*",
        **({} if condition is None else {"Condition": condition}),
        **more,
    }


def policy(*statements):
    text = json.dumps({"Statement": list(statements)})
    return (
        'resource "aws_s3_bucket_policy" "ledger" {\n'
        f"  bucket = aws_s3_bucket.ledger.id\n  policy = jsonencode({text})\n}}\n"
    )


def source(tmp_path, text):
    tmp_path.mkdir(parents=True, exist_ok=True)
    (tmp_path / "main.tf").write_bytes(text.encode("utf-8"))
    return parse_terraform_files(str(tmp_path))


def related(graph):
    """Who is let into the bucket, without what they may do."""
    return sorted(
        {
            edge.from_node.removeprefix("identity:")
            for edge in graph.edges
            if edge.to_node == BUCKET and edge.exposure is None
        }
    )


def exposed(graph):
    return [
        (edge.exposure.state.value, edge.admits.value if edge.admits else None)
        for edge in graph.edges
        if edge.from_node == "endpoint:public"
    ]


def gaps(graph):
    return [(gap.code, gap.message) for gap in graph.coverage.gaps]


def test_reproduction(tmp_path):
    graph = source(
        tmp_path,
        """
resource "aws_s3_bucket" "ledger" {
  bucket = "ledger"
}

resource "aws_s3_bucket_policy" "ledger" {
  bucket = aws_s3_bucket.ledger.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = "*"
      Action    = "s3:GetObject"
      Resource  = "arn:aws:s3:::ledger/*"
      Condition = { StringEquals = { "aws:PrincipalOrgID" = "o-exampleorgid" } }
    }]
  })
}
""",
    )

    assert [(e.from_node, e.to_node, e.type.value, e.reason) for e in graph.edges] == [
        (
            "identity:aws_organization:o-exampleorgid",
            BUCKET,
            "reads",
            "Resource policy allows reading",
        )
    ]
    assert gaps(graph) == []


@pytest.mark.parametrize("key, value, who", KEYS)
def test_each_key_with_a_fixed_value(tmp_path, key, value, who):
    graph = source(tmp_path, LEDGER + policy(statement({"StringEquals": {key: value}})))

    assert related(graph) == [who]
    assert exposed(graph) == []
    assert gaps(graph) == []


@pytest.mark.parametrize("key, value, who", KEYS)
@pytest.mark.parametrize("change", ["*", "${var.x}", "$${aws:username}", "&{x}", "?"])
def test_value_that_is_not_fixed(tmp_path, key, value, who, change):
    # In the account, so that no part of the value keeps the others out.
    open_value = value[:3] + change + value[4:]
    graph = source(
        tmp_path, LEDGER + policy(statement({"StringLike": {key: open_value}}))
    )

    assert related(graph) == []
    assert exposed(graph) == [("unknown", None)]
    assert gaps(graph) == [(PUBLIC_GAP, CONDITION)]


@pytest.mark.parametrize(
    "operator",
    ["StringEquals", "StringEqualsIgnoreCase", "StringLike", "ArnEquals", "ArnLike"],
)
def test_operator_that_asks_for_a_value(tmp_path, operator):
    condition = {operator: {"aws:PrincipalArn": KEYS[2][1]}}
    graph = source(tmp_path, LEDGER + policy(statement(condition)))

    assert related(graph) == [KEYS[2][2]]
    assert exposed(graph) == []


@pytest.mark.parametrize(
    "operator",
    [
        "StringNotEquals",
        "StringEqualsIfExists",
        "ForAllValues:StringEquals",
        "ForAnyValue:StringEquals",
        "Null",
        "stringequals",
    ],
)
def test_operator_that_is_not_evaluated(tmp_path, operator):
    condition = {operator: {"aws:SourceVpce": "vpce-1"}}
    graph = source(tmp_path, LEDGER + policy(statement(condition)))

    assert related(graph) == []
    assert exposed(graph) == [("unknown", None)]
    assert gaps(graph) == [(PUBLIC_GAP, CONDITION)]


@pytest.mark.parametrize(
    "key, value",
    [
        ("aws:PrincipalTag/team", "ledger"),
        ("aws:PrincipalOrgPaths", "o-1/r-1/ou-1/"),
        ("aws:SourceOrgID", "o-1"),
        ("aws:Referer", "https://shop.example"),
        ("aws:userid", "AROAEXAMPLE:jane"),
        # The account of a request that nobody signed.
        ("aws:PrincipalAccount", "anonymous"),
        ("aws:SourceAccount", "shop"),
        ("aws:SourceVpce", ""),
        ("aws:SourceVpce", []),
        ("aws:SourceVpce", None),
        ("aws:SourceVpce", 7),
        ("aws:SourceVpce", {"vpce-1": "vpce-1"}),
        ("aws:SourceVpce", ["vpce-1", "vpce-*"]),
        ("s3:DataAccessPointArn", f"{POINT[:-24]}*:accesspoint/reports"),
    ],
)
def test_key_or_value_that_is_not_evaluated(tmp_path, key, value):
    graph = source(tmp_path, LEDGER + policy(statement({"StringLike": {key: value}})))

    assert related(graph) == []
    assert exposed(graph) == [("unknown", None)]
    assert gaps(graph) == [(PUBLIC_GAP, CONDITION)]


@pytest.mark.parametrize("condition", ["x", [], {"StringEquals": "x"}, [["x"]], 7])
def test_condition_of_another_shape(tmp_path, condition):
    graph = source(tmp_path, LEDGER + policy(statement(condition)))

    expected = ("public", "anyone") if condition == [] else ("unknown", None)
    assert exposed(graph) == [expected]


@pytest.mark.parametrize("name", ["*", "team-*", "${var.point}"])
def test_every_access_point_of_an_account(tmp_path, name):
    # AWS does not call this one public: the account is fixed.
    condition = {"ArnLike": {"s3:DataAccessPointArn": f"{POINT}/{name}"}}
    graph = source(tmp_path, LEDGER + policy(statement(condition)))

    assert related(graph) == ["aws_account:123456789012"]
    assert exposed(graph) == []


def test_name_of_a_key_in_any_case(tmp_path):
    condition = {"StringEquals": {"AWS:sourcevpce": "vpce-1"}}
    graph = source(tmp_path, LEDGER + policy(statement(condition)))

    assert related(graph) == ["aws_vpc_endpoint:vpce-1"]


def test_each_value_is_let_in(tmp_path):
    condition = {"StringEquals": {"aws:SourceVpc": ["vpc-1", "vpc-2"]}}
    graph = source(tmp_path, LEDGER + policy(statement(condition)))

    assert related(graph) == ["aws_vpc:vpc-1", "aws_vpc:vpc-2"]


def test_one_key_that_is_evaluated_is_enough(tmp_path):
    # Every test of a Condition has to hold, so another one lets in fewer.
    condition = {
        "Bool": {"aws:SecureTransport": "true"},
        "StringEquals": {"aws:SourceVpce": "vpce-1", "aws:PrincipalTag/a": "b"},
        "IpAddress": {"aws:SourceIp": "203.0.113.0/24"},
    }
    graph = source(tmp_path, LEDGER + policy(statement(condition)))

    assert related(graph) == ["aws_vpc_endpoint:vpce-1"]
    assert exposed(graph) == []
    assert gaps(graph) == []


def test_other_statement_for_everyone_stays_public(tmp_path):
    limited = statement({"StringEquals": {"aws:SourceVpce": "vpce-1"}})
    graph = source(tmp_path, LEDGER + policy(limited, statement()))

    assert related(graph) == ["aws_vpc_endpoint:vpce-1"]
    assert exposed(graph) == [("public", "anyone")]


def test_statement_with_not_principal(tmp_path):
    condition = {"StringEquals": {"aws:PrincipalOrgID": "o-1"}}
    graph = source(
        tmp_path,
        LEDGER + policy(statement(condition, {"AWS": KEYS[2][1]}, "NotPrincipal")),
    )

    assert related(graph) == ["aws_organization:o-1"]
    assert exposed(graph) == []


def test_named_principal_with_a_condition(tmp_path):
    # The Condition only narrows who is named, and it is not evaluated.
    condition = {"StringEquals": {"aws:PrincipalOrgID": "o-1"}}
    who = {"AWS": "arn:aws:iam::123456789012:root"}
    graph = source(tmp_path, LEDGER + policy(statement(condition, who)))

    assert related(graph) == ["aws_account:123456789012"]


def test_action_of_another_service(tmp_path):
    condition = {"StringEquals": {"aws:PrincipalOrgID": "o-1"}}
    graph = source(
        tmp_path, LEDGER + policy(statement(condition, Action="sqs:SendMessage"))
    )

    assert graph.edges == []


def test_role_that_a_condition_names(tmp_path):
    role = 'resource "aws_iam_role" "app" {\n  name = "app"\n}\n'
    arn = "arn:aws:iam::123456789012:role/app"
    condition = {"ArnEquals": {"aws:PrincipalArn": arn}}
    graph = source(tmp_path, role + LEDGER + policy(statement(condition)))

    assert related(graph) == ["iam_role:app"]


BLOCK = """
      condition {
        test     = "%s"
        variable = "%s"
        values   = [%s]
      }
"""


@pytest.mark.parametrize(
    "blocks, who",
    [
        (
            [("StringEquals", "aws:SourceVpce", '"vpce-1"')],
            ["aws_vpc_endpoint:vpce-1"],
        ),
        (
            [
                ("Bool", "aws:SecureTransport", '"true"'),
                ("StringEquals", "aws:SourceVpce", '"vpce-1"'),
            ],
            ["aws_vpc_endpoint:vpce-1"],
        ),
        # The provider writes the values of one test and key together.
        (
            [
                ("StringLike", "aws:SourceVpce", '"vpce-1"'),
                ("StringLike", "aws:SourceVpce", '"vpce-*"'),
            ],
            [],
        ),
        ([("StringEquals", "aws:SourceVpce", "var.endpoint")], []),
    ],
)
def test_condition_of_a_data_source(tmp_path, blocks, who):
    graph = source(
        tmp_path,
        LEDGER
        + 'data "aws_iam_policy_document" "d" {\n  statement {\n'
        + '    actions   = ["s3:GetObject"]\n    resources = ["*"]\n'
        + '    principals {\n      type = "*"\n      identifiers = ["*"]\n    }\n'
        + "".join(BLOCK % block for block in blocks)
        + "  }\n}\n"
        + 'resource "aws_s3_bucket_policy" "ledger" {\n  bucket = "ledger"\n'
        + "  policy = data.aws_iam_policy_document.d.json\n}\n",
    )

    assert related(graph) == who
    assert exposed(graph) == ([] if who else [("unknown", None)])


def test_table_policy(tmp_path):
    text = json.dumps(
        {
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "dynamodb:PutItem",
                    "Resource": "*",
                    "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-1"}},
                }
            ]
        }
    )
    graph = source(
        tmp_path,
        'resource "aws_dynamodb_table" "t" {\n  name = "t"\n}\n'
        'resource "aws_dynamodb_resource_policy" "t" {\n'
        f"  resource_arn = aws_dynamodb_table.t.arn\n  policy = jsonencode({text})\n}}\n",
    )

    assert [(e.from_node, e.to_node, e.type.value) for e in graph.edges] == [
        ("identity:aws_organization:o-1", "datastore:aws_dynamodb_table:t", "writes")
    ]


def test_new_organization_is_a_finding(tmp_path):
    def limited(organization):
        condition = {"StringEquals": {"aws:PrincipalOrgID": organization}}
        return LEDGER + policy(statement(condition))

    base = source(tmp_path / "a", limited("o-1"))
    head = source(tmp_path / "b", limited("o-2"))
    risk = assess_diff_risk(compute_diff(base, head), head)
    scores = {item["id"]: item["score"] for item in risk["findings"]}

    assert scores[f"identity:aws_organization:o-2->{BUCKET}:reads"] == 6


@pytest.mark.parametrize(
    "condition, expected",
    [
        ({"StringEquals": {"aws:PrincipalOrgID": "o-1"}}, ("public", "principals")),
        ({"StringLike": {"aws:PrincipalOrgID": "o-*"}}, ("unknown", None)),
    ],
)
def test_domain_outside_a_vpc(tmp_path, condition, expected):
    document_ = json.dumps(
        {
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "es:ESHttpGet",
                    "Resource": "*",
                    "Condition": condition,
                }
            ]
        }
    )
    graph = source(
        tmp_path,
        'resource "aws_opensearch_domain" "x" {\n  domain_name = "x"\n'
        f"  access_policies = jsonencode({document_})\n}}\n",
    )

    assert exposed(graph) == [expected]
    assert len(gaps(graph)) == (0 if expected[1] else 1)


@pytest.mark.parametrize(
    "value, who", [("vpce-1", ["aws_vpc_endpoint:vpce-1"]), ("${aws:SourceVpce}", [])]
)
def test_plan(tmp_path, value, who):
    condition = {"StringEquals": {"aws:SourceVpce": value}}
    path = tmp_path / "plan.json"
    items = [
        ("aws_s3_bucket", {"bucket": "ledger"}),
        (
            "aws_s3_bucket_policy",
            {
                "bucket": "ledger",
                "policy": json.dumps({"Statement": [statement(condition)]}),
            },
        ),
    ]
    path.write_text(
        json.dumps(
            {
                "format_version": "1.2",
                "complete": True,
                "planned_values": {
                    "root_module": {
                        "resources": [
                            {
                                "address": f"{kind}.ledger",
                                "mode": "managed",
                                "type": kind,
                                "name": "ledger",
                                "values": values,
                            }
                            for kind, values in items
                        ]
                    }
                },
                "resource_changes": [],
            }
        ),
        encoding="utf-8",
    )
    graph = parse_terraform_plan(path)

    assert related(graph) == who
    assert exposed(graph) == ([] if who else [("unknown", None)])
