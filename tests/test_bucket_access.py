"""Who a bucket policy, an ACL and a table policy let in.

The policy of a bucket, its ACL, and the public access blocks of the bucket
and of the account decide together whether a bucket is public. A statement
that names a role or another account relates it to the bucket.
"""

import json

import pytest

from boundarydiff.diff.diff import compute_diff
from boundarydiff.diff.risk import OPEN_POLICY_BASIS, assess_diff_risk
from boundarydiff.model.boundary import BoundaryGraph
from boundarydiff.parsers.resource_policy import FOR_SOME
from boundarydiff.parsers.terraform import parse_terraform_files
from boundarydiff.parsers.terraform_plan import parse_terraform_plan
from boundarydiff.render.review import write_review

BUCKET = "datastore:aws_s3_bucket:ledger"
TABLE = "datastore:aws_dynamodb_table:orders"
PUBLIC_REASON = "Datastore is publicly accessible"
ADDRESSES_REASON = "Datastore endpoint is public and admits listed addresses alone"
UNKNOWN_REASON = "Datastore public access is unresolved"
POLICY_BASIS = "Terraform resource policy that lets everyone in"
ACL_BASIS = "Terraform bucket ACL that lets everyone in"
UNRESOLVED_BASIS = "Terraform bucket access unresolved"

PUBLIC_GAP = "terraform.datastore_public_access_unresolved"
POLICY_GAP = "terraform.resource_policy_unresolved"
UNAVAILABLE = "terraform.plan_value_unavailable"
UNMODELED = "terraform.resource_type_unmodeled"
NOT_WRITTEN = "Resource policy is not written out"
PRINCIPAL = "Resource policy has a principal that is not written out"
CONDITION = "Resource policy has a Condition that is not evaluated"
TARGET = "The datastore of this resource is not known"

PUBLIC = [(BUCKET, "public", "anyone", PUBLIC_REASON)]
ADDRESSES = [(BUCKET, "public", "addresses", ADDRESSES_REASON)]
UNKNOWN = [(BUCKET, "unknown", None, UNKNOWN_REASON)]

LEDGER = 'resource "aws_s3_bucket" "ledger" {\n  bucket = "ledger"\n}\n'
ACCOUNT = "arn:aws:iam::123456789012:root"
TAG = 'Condition = { StringEquals = { "aws:PrincipalTag/team" = "x" } }'
SOURCE_IP = 'Condition = { IpAddress = { "aws:SourceIp" = "203.0.113.0/24" } }'


def allow(principal='"*"', action='"s3:GetObject"', more="", effect='"Allow"'):
    return (
        f"{{\n Effect = {effect}\n Principal = {principal}\n Action = {action}\n"
        f' Resource = "arn:aws:s3:::ledger/*"\n {more}\n}}'
    )


def policy(*statements, bucket="aws_s3_bucket.ledger.id", label="ledger", more=""):
    return (
        f'resource "aws_s3_bucket_policy" "{label}" {{\n  bucket = {bucket}\n'
        f"  policy = jsonencode({{ Statement = [{', '.join(statements)}] }})\n"
        f"  {more}\n}}\n"
    )


def block(
    bucket="aws_s3_bucket.ledger.id", label="ledger", more="", kind="bucket", **values
):
    target = f"  bucket = {bucket}\n" if kind == "bucket" else ""
    lines = "".join(f"  {key} = {value}\n" for key, value in values.items())
    return (
        f'resource "aws_s3_{kind}_public_access_block" "{label}" {{\n'
        f"{target}{lines}  {more}\n}}\n"
    )


def acl(value='"public-read"', bucket="aws_s3_bucket.ledger.id", label="ledger"):
    return (
        f'resource "aws_s3_bucket_acl" "{label}" {{\n  bucket = {bucket}\n'
        f"  acl = {value}\n}}\n"
    )


def grants(uri):
    return (
        'resource "aws_s3_bucket_acl" "ledger" {\n  bucket = aws_s3_bucket.ledger.id\n'
        '  access_control_policy {\n    owner {\n      id = "x"\n    }\n'
        '    grant {\n      permission = "READ"\n      grantee {\n'
        f'        type = "Group"\n        uri  = {uri}\n      }}\n    }}\n  }}\n}}\n'
    )


def source(tmp_path, text, **others):
    tmp_path.mkdir(parents=True, exist_ok=True)
    (tmp_path / "main.tf").write_bytes(text.encode("utf-8"))
    for name, content in others.items():
        (tmp_path / name).mkdir()
        (tmp_path / name / "main.tf").write_bytes(content.encode("utf-8"))
    return parse_terraform_files(str(tmp_path))


def reached(graph):
    return sorted(
        (
            edge.to_node,
            edge.exposure.state.value,
            edge.admits.value if edge.admits else None,
            edge.reason,
        )
        for edge in graph.edges
        if edge.from_node == "endpoint:public"
    )


def related(graph):
    return sorted(
        (edge.from_node, edge.to_node, edge.type.value)
        for edge in graph.edges
        if edge.from_node.startswith("identity:")
        and edge.to_node.startswith("datastore:")
    )


def gaps(graph):
    return sorted((gap.code, gap.resource, gap.message) for gap in graph.coverage.gaps)


def node(graph, node_id=BUCKET):
    (found,) = [item for item in graph.nodes if item.id == node_id]
    return found


# A public policy.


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
      Resource  = "${aws_s3_bucket.ledger.arn}/*"
    }]
  })
}
""",
    )

    assert reached(graph) == PUBLIC
    (edge,) = graph.edges
    assert edge.exposure.basis == POLICY_BASIS
    assert [(item.file, item.resource_name) for item in edge.evidence] == [
        ("main.tf", "ledger")
    ]
    assert gaps(graph) == []
    assert graph.coverage.unmodeled_resources == 0


@pytest.mark.parametrize(
    "statement, expected",
    [
        (allow('{ AWS = "*" }'), PUBLIC),
        (allow('{ AWS = ["arn:aws:iam::123456789012:root", "*"] }'), PUBLIC),
        (allow(action='"s3:*"'), PUBLIC),
        (allow(action='"dynamodb:GetItem"'), []),
        (allow(effect='"Deny"'), []),
        (allow(more=SOURCE_IP), ADDRESSES),
        (allow('{ Service = "cloudfront.amazonaws.com" }'), []),
        (allow(f'{{ AWS = "{ACCOUNT}" }}'), []),
    ],
)
def test_who_a_statement_lets_in(tmp_path, statement, expected):
    graph = source(tmp_path, LEDGER + policy(statement))

    assert reached(graph) == expected
    assert gaps(graph) == []


def test_statement_with_not_principal_lets_everyone_else_in(tmp_path):
    statement = (
        allow().replace("Principal", "NotPrincipal").replace('"*"', '{ AWS = "x" }')
    )
    graph = source(tmp_path, LEDGER + policy(statement))

    assert reached(graph) == PUBLIC


def test_condition_that_is_not_evaluated_is_unknown_exposure(tmp_path):
    graph = source(tmp_path, LEDGER + policy(allow(more=TAG)))

    assert reached(graph) == UNKNOWN
    (edge,) = graph.edges
    assert edge.exposure.basis == UNRESOLVED_BASIS
    assert gaps(graph) == [(PUBLIC_GAP, "ledger", CONDITION)]


def test_policy_that_is_not_written_out_is_unknown_exposure(tmp_path):
    text = 'resource "aws_s3_bucket_policy" "p" {\n  bucket = "ledger"\n  policy = var.p\n}\n'
    open_ = source(tmp_path / "a", LEDGER + text)
    closed = source(
        tmp_path / "b", LEDGER + text + block(restrict_public_buckets="true")
    )

    assert reached(open_) == UNKNOWN
    assert reached(closed) == []
    # Which principals it names is not known either way.
    assert gaps(open_) == gaps(closed) == [(POLICY_GAP, "p", NOT_WRITTEN)]


@pytest.mark.parametrize("extra, count", [("", 1), (acl(), 2)])
def test_policy_document_data_source_and_acl_beside_it(tmp_path, extra, count):
    graph = source(
        tmp_path,
        LEDGER
        + extra
        + 'data "aws_iam_policy_document" "d" {\n  statement {\n'
        + '    actions = ["s3:GetObject"]\n    resources = ["arn:aws:s3:::ledger/*"]\n'
        + '    principals {\n      type = "AWS"\n      identifiers = ["*"]\n    }\n'
        + "  }\n}\n"
        + 'resource "aws_s3_bucket_policy" "ledger" {\n  bucket = "ledger"\n'
        + "  policy = data.aws_iam_policy_document.d.json\n}\n",
    )

    assert reached(graph) == PUBLIC
    assert len(node(graph).metadata) == count + 1


# The public access blocks.


@pytest.mark.parametrize(
    "values, expected",
    [
        ({"restrict_public_buckets": "true"}, []),
        ({"restrict_public_buckets": "false"}, PUBLIC),
        ({}, PUBLIC),
        # It refuses a new public policy, and one that is there stays public.
        ({"block_public_policy": "true"}, PUBLIC),
        ({"ignore_public_acls": "true", "block_public_acls": "true"}, PUBLIC),
    ],
)
@pytest.mark.parametrize("kind", ["bucket", "account"])
def test_block_that_restricts_a_public_policy(tmp_path, kind, values, expected):
    graph = source(
        tmp_path,
        LEDGER + policy(allow()) + block(kind=kind, **values),
    )

    assert reached(graph) == expected
    assert gaps(graph) == []


def test_any_block_that_restricts_decides(tmp_path):
    graph = source(
        tmp_path,
        LEDGER
        + policy(allow())
        + block(restrict_public_buckets="var.on")
        + block(kind="account", restrict_public_buckets="true"),
    )

    assert reached(graph) == []
    assert gaps(graph) == []


@pytest.mark.parametrize("kind", ["bucket", "account"])
def test_block_that_is_no_literal_is_unknown_exposure(tmp_path, kind):
    text = LEDGER + block(kind=kind, label="b", restrict_public_buckets="var.on")
    graph = source(tmp_path / "a", text + policy(allow()))
    private = source(tmp_path / "b", text + policy(allow(f'{{ AWS = "{ACCOUNT}" }}')))

    assert reached(graph) == UNKNOWN
    assert gaps(graph) == [
        (PUBLIC_GAP, "b", "restrict_public_buckets is not a literal boolean")
    ]
    assert reached(private) == [] and gaps(private) == []


@pytest.mark.parametrize(
    "kind, more, expected",
    [
        ("bucket", "count = var.on ? 1 : 0", UNKNOWN),
        ("bucket", "count = 1", []),
        ("bucket", "count = 0", PUBLIC),
        ("bucket", "for_each = var.guarded", UNKNOWN),
        ("account", "for_each = var.guarded", UNKNOWN),
        ("account", 'account_id = "210987654321"', UNKNOWN),
        ("account", "account_id = data.aws_caller_identity.current.account_id", []),
        # A block of another provider is one of another account.
        ("account", "provider = aws.other", PUBLIC),
    ],
)
def test_block_that_may_not_be_there(tmp_path, kind, more, expected):
    graph = source(
        tmp_path,
        LEDGER
        + policy(allow())
        + block(kind=kind, label="b", more=more, restrict_public_buckets="true"),
    )

    assert reached(graph) == expected
    assert [code for code, _, _ in gaps(graph)] == [PUBLIC_GAP] * (expected == UNKNOWN)


@pytest.mark.parametrize(
    "expansion, other, expected",
    [
        ("count = var.on ? 1 : 0", "count = var.on ? 1 : 0", []),
        ("count = var.on ? 1 : 0", "count = var.off ? 1 : 0", UNKNOWN),
        ("for_each = var.names", "for_each = var.names", []),
        ("for_each = var.names", "for_each = var.guarded", UNKNOWN),
    ],
)
def test_block_that_is_there_whenever_its_bucket_is(
    tmp_path, expansion, other, expected
):
    graph = source(
        tmp_path,
        LEDGER.replace("}", f"  {expansion}\n}}")
        + policy(allow())
        + block(more=other, restrict_public_buckets="true"),
    )

    assert reached(graph) == expected


@pytest.mark.parametrize(
    "expansion, bucket, more, expected",
    [
        ('for_each = toset(["x", "y"])', '["x"]', "", UNKNOWN),
        ('for_each = toset(["x", "y"])', '["x"]', "count = 1", UNKNOWN),
        ("count = 2", "[0]", "", UNKNOWN),
        ("count = var.many", "[0]", "", UNKNOWN),
        ("for_each = var.names", '["x"]', "", UNKNOWN),
        # Another value can be given in place of a default.
        ("count = var.one", "[0]", "", UNKNOWN),
        # There is no other instance.
        ('for_each = toset(["x"])', '["x"]', "", []),
        ("count = 1", "[0]", "", []),
        ("count = 2", "[count.index]", "count = 2", []),
    ],
)
def test_block_for_one_of_the_instances_of_a_bucket(
    tmp_path, expansion, bucket, more, expected
):
    """One node stands for every instance, and one without a block is open."""
    graph = source(
        tmp_path,
        LEDGER.replace("}", f"  {expansion}\n}}")
        + 'variable "one" {\n  default = 1\n}\n'
        + policy(allow())
        + block(
            bucket=f"aws_s3_bucket.ledger{bucket}.id",
            more=more,
            restrict_public_buckets="true",
        ),
    )

    assert reached(graph) == expected
    assert gaps(graph) == [(PUBLIC_GAP, "ledger", FOR_SOME)] * (expected == UNKNOWN)


def test_restricted_policy_still_lets_listed_addresses_in(tmp_path):
    # AWS does not count a policy with a narrow source address as public.
    graph = source(
        tmp_path,
        LEDGER + policy(allow(more=SOURCE_IP)) + block(restrict_public_buckets="true"),
    )

    assert reached(graph) == ADDRESSES


def test_restricted_policy_with_a_condition_is_not_public(tmp_path):
    graph = source(
        tmp_path,
        LEDGER + policy(allow(more=TAG)) + block(restrict_public_buckets="true"),
    )

    assert reached(graph) == []
    assert gaps(graph) == []


def test_block_of_another_bucket_or_directory_does_not_count(tmp_path):
    graph = source(
        tmp_path,
        LEDGER
        + 'resource "aws_s3_bucket" "other" {\n  bucket = "other"\n}\n'
        + policy(allow())
        + block(bucket="aws_s3_bucket.other.id", restrict_public_buckets="true"),
        apart=block(kind="account", restrict_public_buckets="true"),
    )

    assert reached(graph) == PUBLIC


# The ACL.


@pytest.mark.parametrize(
    "value, public",
    [
        ('"public-read"', True),
        ('"public-read-write"', True),
        ('"authenticated-read"', True),
        ('"private"', False),
        ('"bucket-owner-full-control"', False),
        ('"log-delivery-write"', False),
        ("local.acl", True),
    ],
)
def test_canned_acl(tmp_path, value, public):
    graph = source(
        tmp_path, 'locals {\n  acl = "public-read"\n}\n' + LEDGER + acl(value)
    )

    assert reached(graph) == (PUBLIC if public else [])
    assert [edge.exposure.basis for edge in graph.edges] == [ACL_BASIS] * public
    assert gaps(graph) == []


@pytest.mark.parametrize(
    "uri, public",
    [
        ('"http://acs.amazonaws.com/groups/global/AllUsers"', True),
        ('"http://acs.amazonaws.com/groups/global/AuthenticatedUsers"', True),
        ('"http://acs.amazonaws.com/groups/s3/LogDelivery"', False),
    ],
)
def test_grants_of_an_acl(tmp_path, uri, public):
    graph = source(tmp_path, LEDGER + grants(uri))

    assert reached(graph) == (PUBLIC if public else [])
    assert gaps(graph) == []


@pytest.mark.parametrize("text", [acl("var.acl"), grants("var.uri")])
def test_acl_that_is_no_literal(tmp_path, text):
    graph = source(tmp_path / "a", LEDGER + text)
    ignored = source(tmp_path / "b", LEDGER + text + block(ignore_public_acls="true"))

    assert reached(graph) == UNKNOWN
    assert gaps(graph) == [(PUBLIC_GAP, "ledger", "Bucket ACL is not written out")]
    assert reached(ignored) == [] and gaps(ignored) == []


@pytest.mark.parametrize(
    "values, expected",
    [
        ({"ignore_public_acls": "true"}, []),
        ({"ignore_public_acls": "var.on"}, UNKNOWN),
        ({"block_public_acls": "true"}, PUBLIC),
        ({"restrict_public_buckets": "true"}, PUBLIC),
    ],
)
def test_block_that_ignores_public_acls(tmp_path, values, expected):
    graph = source(tmp_path, LEDGER + acl() + block(**values))

    assert reached(graph) == expected


@pytest.mark.parametrize(
    "argument",
    [
        'acl = "public-read"',
        f"policy = jsonencode({{ Statement = [{allow()}] }})",
        'grant {\n type = "Group"\n permissions = ["READ"]\n'
        ' uri = "http://acs.amazonaws.com/groups/global/AllUsers"\n}',
    ],
)
def test_arguments_of_the_bucket_itself(tmp_path, argument):
    graph = source(
        tmp_path,
        f'resource "aws_s3_bucket" "ledger" {{\n  bucket = "ledger"\n  {argument}\n}}\n',
    )

    assert reached(graph) == PUBLIC


def test_public_policy_decides_beside_an_acl_that_is_unknown(tmp_path):
    graph = source(tmp_path, LEDGER + policy(allow()) + acl("var.acl"))

    assert reached(graph) == PUBLIC
    assert gaps(graph) == []


# The principals.


@pytest.mark.parametrize(
    "principal, expected",
    [
        (f'"{ACCOUNT}"', "identity:aws_account:210987654321"),
        ('"210987654321"', "identity:aws_account:210987654321"),
        ('"arn:aws:iam::210987654321:role/team/app"', "identity:iam_role:app"),
        ("aws_iam_role.reader.arn", "identity:iam_role:reader"),
        ("local.reader", "identity:iam_role:reader"),
        (
            '"arn:aws:iam::210987654321:user/ada"',
            "identity:aws_principal:arn:aws:iam::210987654321:user/ada",
        ),
    ],
)
def test_principal_is_related_to_the_bucket(tmp_path, principal, expected):
    principal = principal.replace("123456789012", "210987654321")
    graph = source(
        tmp_path,
        'resource "aws_iam_role" "reader" {\n  name = "reader"\n}\n'
        + "locals {\n  reader = aws_iam_role.reader.arn\n}\n"
        + LEDGER
        + policy(allow(f"{{ AWS = {principal} }}")),
    )

    assert related(graph) == [(expected, BUCKET, "reads")]
    assert node(graph, expected).type.value == "identity"
    assert reached(graph) == [] and gaps(graph) == []


@pytest.mark.parametrize(
    "action, kinds",
    [
        ('"s3:PutObject"', ["writes"]),
        ('["s3:GetObject", "s3:PutObject"]', ["reads", "writes"]),
        ('"s3:*"', ["reads", "writes"]),
        ('"sqs:SendMessage"', []),
    ],
)
def test_kind_of_access_of_a_principal(tmp_path, action, kinds):
    graph = source(tmp_path, LEDGER + policy(allow(f'{{ AWS = "{ACCOUNT}" }}', action)))

    assert [kind for _, _, kind in related(graph)] == kinds
    assert {
        edge.reason for edge in graph.edges if edge.from_node.startswith("identity:")
    } <= {"Resource policy allows reading", "Resource policy allows writing"}


@pytest.mark.parametrize(
    "principal",
    [
        '{ AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root" }',
        '{ AWS = "arn:${data.aws_partition.p.partition}:iam::'
        '${data.aws_caller_identity.current.account_id}:root" }',
        "{ AWS = data.aws_caller_identity.current.account_id }",
        '{ Service = "logging.s3.amazonaws.com" }',
        '{ CanonicalUser = "79a5" }',
    ],
)
def test_principal_that_is_not_related(tmp_path, principal):
    graph = source(tmp_path, LEDGER + policy(allow(principal)))

    assert graph.edges == []
    assert gaps(graph) == []


@pytest.mark.parametrize(
    "principal, exposure",
    [
        ('{ AWS = "arn:aws:iam::${var.account}:root" }', []),
        ("{ AWS = aws_iam_role.missing.arn }", []),
        ("{ AWS = var.principal }", UNKNOWN),
        ("var.principal", UNKNOWN),
    ],
)
def test_principal_that_is_not_written_out(tmp_path, principal, exposure):
    graph = source(tmp_path, LEDGER + policy(allow(principal)))

    assert reached(graph) == exposure
    assert related(graph) == []
    assert gaps(graph) == [(POLICY_GAP, "ledger", PRINCIPAL)]


def test_principal_of_another_service_is_no_gap(tmp_path):
    who = '{ AWS = "arn:aws:iam::${var.account}:root" }'
    graph = source(tmp_path, LEDGER + policy(allow(who, '"sqs:SendMessage"')))

    assert graph.edges == []
    assert gaps(graph) == []


def test_deny_names_nobody_that_gets_in(tmp_path):
    graph = source(
        tmp_path, LEDGER + policy(allow(f'{{ AWS = "{ACCOUNT}" }}', effect='"Deny"'))
    )

    assert graph.edges == []


# Which bucket.


@pytest.mark.parametrize(
    "bucket, argument",
    [
        ("aws_s3_bucket.ledger.id", '"ledger"'),
        ("aws_s3_bucket.ledger.bucket", "var.name"),
        ("aws_s3_bucket.ledger[0].id", "var.name"),
        ("local.bucket", "var.name"),
        ('"ledger"', '"ledger"'),
        ("data.aws_s3_bucket.ledger.id", '"ledger"'),
        ("var.name", "var.name"),
        ('"${var.env}-ledger"', '"${var.env}-ledger"'),
    ],
)
def test_bucket_that_a_policy_names(tmp_path, bucket, argument):
    graph = source(
        tmp_path,
        "locals {\n  bucket = aws_s3_bucket.ledger.id\n}\n"
        + 'data "aws_s3_bucket" "ledger" {\n  bucket = "ledger"\n}\n'
        + f'resource "aws_s3_bucket" "ledger" {{\n  bucket = {argument}\n}}\n'
        + policy(allow(), bucket=bucket),
    )

    assert reached(graph) == PUBLIC
    assert gaps(graph) == []


@pytest.mark.parametrize("bucket", ["var.other", "aws_s3_bucket.missing.id", "[1]"])
@pytest.mark.parametrize("make", [policy, acl, block])
def test_bucket_that_is_not_known_is_a_gap(tmp_path, bucket, make):
    text = make(allow(), bucket=bucket) if make is policy else make(bucket=bucket)
    graph = source(tmp_path, LEDGER + text)

    assert graph.edges == []
    assert gaps(graph) == [(POLICY_GAP, "ledger", TARGET)]


def test_bucket_of_another_directory(tmp_path):
    graph = source(
        tmp_path,
        policy(allow(), bucket='"ledger"'),
        store=LEDGER,
        guard=block(bucket='"ledger"', ignore_public_acls="true"),
    )

    declared = "datastore:aws_s3_bucket:store/ledger"
    assert [item[0] for item in reached(graph)] == [declared]
    assert set(node(graph, declared).metadata) == {
        "policy_sha256",
        "policy_statements",
        "public_access_block",
    }


def test_bucket_outside_the_scan_is_a_node_by_name(tmp_path):
    graph = source(tmp_path, policy(allow(), bucket='"shared"'))

    found = node(graph, "datastore:aws_s3_bucket:shared")
    assert (found.name, found.evidence) == ("shared", [])
    assert [item[0] for item in reached(graph)] == [found.id]


def test_name_that_is_the_label_of_another_bucket_is_a_gap(tmp_path):
    graph = source(
        tmp_path,
        'resource "aws_s3_bucket" "ledger" {\n  bucket = "other"\n}\n'
        + policy(allow(), bucket='"ledger"'),
    )

    assert graph.edges == []
    assert gaps(graph) == [(POLICY_GAP, "ledger", TARGET)]


def test_name_that_is_the_label_of_a_bucket_of_another_directory(tmp_path):
    graph = source(
        tmp_path,
        'resource "aws_s3_bucket" "ledger" {\n  bucket = "other"\n}\n',
        apart=policy(allow(), bucket='"ledger"'),
    )

    assert graph.edges == []
    assert gaps(graph) == [(POLICY_GAP, "ledger", TARGET)]


def test_data_source_of_another_type_is_no_bucket(tmp_path):
    graph = source(
        tmp_path,
        'data "aws_dynamodb_table" "ledger" {\n  name = "ledger"\n}\n'
        + 'data "aws_s3_bucket" "ledger" {\n  bucket = "ledger"\n}\n'
        + LEDGER
        + policy(allow(), bucket="data.aws_dynamodb_table.ledger.id"),
    )

    assert graph.edges == []
    assert gaps(graph) == [(POLICY_GAP, "ledger", TARGET)]


# The policy of a table.


def table_policy(principal, arn="aws_dynamodb_table.orders.arn", more=""):
    return (
        'resource "aws_dynamodb_table" "orders" {\n  name = "orders"\n}\n'
        f'resource "aws_dynamodb_resource_policy" "orders" {{\n  resource_arn = {arn}\n'
        "  policy = jsonencode({ Statement = "
        f"[{allow(principal, chr(34) + 'dynamodb:GetItem' + chr(34), more)}] }})\n}}\n"
    )


@pytest.mark.parametrize(
    "arn",
    [
        "aws_dynamodb_table.orders.arn",
        '"arn:aws:dynamodb:us-east-1:123456789012:table/orders"',
        '"arn:aws:dynamodb:us-east-1:123456789012:table/orders/stream/2026"',
    ],
)
def test_principal_of_a_table_policy(tmp_path, arn):
    graph = source(tmp_path, table_policy(f'{{ AWS = "{ACCOUNT}" }}', arn))

    assert related(graph) == [("identity:aws_account:123456789012", TABLE, "reads")]
    assert gaps(graph) == []


@pytest.mark.parametrize("more, count", [("", 0), (TAG, 0), (SOURCE_IP, 1)])
def test_table_policy_is_never_public(tmp_path, more, count):
    # AWS refuses a policy that is, when it is written and when it changes.
    graph = source(tmp_path, table_policy('"*"', more=more))

    assert [item[2] for item in reached(graph)] == ["addresses"] * count
    assert gaps(graph) == []
    assert "policy_statements" in node(graph, TABLE).metadata


# What a review sees.


def test_metadata_of_the_bucket(tmp_path):
    graph = source(
        tmp_path,
        LEDGER
        + policy(allow())
        + acl('"private"')
        + block(block_public_policy="true", ignore_public_acls="var.on"),
    )

    metadata = node(graph).metadata
    assert set(metadata) == {
        "acl_sha256",
        "policy_sha256",
        "policy_statements",
        "public_access_block",
    }
    assert metadata["public_access_block"] == {
        "block_public_policy": True,
        "ignore_public_acls": "${var.on}",
    }


def test_two_policies_of_a_bucket_are_not_compared(tmp_path):
    graph = source(
        tmp_path,
        LEDGER + policy(allow()) + policy(allow(effect='"Deny"'), label="more"),
    )

    assert set(node(graph).metadata) == {"policy_sha256"}


def findings(base, head):
    risk = assess_diff_risk(compute_diff(base, head), head)
    return {item["id"]: item for item in risk["findings"]}


def bucket_with(tmp_path, *statements):
    return source(tmp_path, LEDGER + (policy(*statements) if statements else ""))


def test_new_public_bucket_is_a_critical_finding(tmp_path):
    graph = bucket_with(tmp_path, allow())
    found = findings(BoundaryGraph([], []), graph)
    edge = found[f"endpoint:public->{BUCKET}:crosses_boundary"]

    assert (edge["score"], edge["severity"]) == (10, "critical")


def test_new_account_is_a_high_finding(tmp_path):
    found = findings(
        bucket_with(tmp_path / "a"),
        bucket_with(tmp_path / "b", allow(f'{{ AWS = "{ACCOUNT}" }}')),
    )

    edge = found[f"identity:aws_account:123456789012->{BUCKET}:reads"]
    assert (edge["score"], edge["severity"]) == (6, "high")


def test_widened_policy_scores_like_a_widened_iam_policy(tmp_path):
    who = f'{{ AWS = "{ACCOUNT}" }}'
    found = findings(
        bucket_with(tmp_path / "a", allow(who)),
        bucket_with(tmp_path / "b", allow(who, '["s3:GetObject", "s3:ListBucket"]')),
    )

    assert found[BUCKET]["score"] == 3
    assert "grants_added=1" in found[BUCKET]["signals"]
    assert "resource_policy" in found[BUCKET]["signals"]


def test_narrowed_policy_is_no_widening(tmp_path):
    found = findings(
        bucket_with(tmp_path / "a", allow('{ AWS = "*" }', '"s3:*"')),
        bucket_with(tmp_path / "b", allow(f'{{ AWS = "{ACCOUNT}" }}')),
    )

    # The account could read before, as everyone could.
    edge = found[f"identity:aws_account:123456789012->{BUCKET}:reads"]
    assert found[BUCKET]["score"] == edge["score"] == 1
    assert "access_not_widened" in found[BUCKET]["signals"]
    assert "access_not_widened" in edge["signals"]


def test_policy_that_is_removed_or_not_compared_keeps_its_score(tmp_path):
    deny = allow(effect='"Deny"')
    found = findings(bucket_with(tmp_path / "a", deny), bucket_with(tmp_path / "b"))

    # What the Deny took away is open again.
    assert found[BUCKET]["score"] == 3


def test_change_of_a_block_alone_is_a_low_finding(tmp_path):
    base = source(tmp_path / "a", LEDGER + block(restrict_public_buckets="true"))
    head = source(tmp_path / "b", LEDGER + block(restrict_public_buckets="false"))
    found = findings(base, head)

    assert found[BUCKET]["score"] == 1
    assert "changed=public_access_block" in found[BUCKET]["signals"]


def test_review_shows_the_block_and_the_acl(tmp_path):
    base = source(tmp_path / "a", LEDGER + block(restrict_public_buckets="true"))
    head = source(
        tmp_path / "b",
        LEDGER + acl('"private"') + block(restrict_public_buckets="false"),
    )
    diff = compute_diff(base, head)
    write_review(tmp_path / "diff.md", diff, assess_diff_risk(diff, head))
    shown = (tmp_path / "diff.md").read_text(encoding="utf-8")

    assert "Public access block" in shown
    assert "acl_sha256" in shown


# Plan mode.


def planned(kind, label="ledger", refs=None, unknown=(), sensitive=(), **values):
    """One planned resource: what the plan holds and what the files say."""
    return {
        "address": f"{kind}.{label}",
        "type": kind,
        "name": label,
        "values": values,
        "unknown": {key: True for key in unknown},
        "sensitive": {key: True for key in sensitive},
        "expressions": {
            **{key: {"constant_value": value} for key, value in values.items()},
            **(refs or {}),
        },
    }


def plan(tmp_path, *resources, written=True):
    tmp_path.mkdir(parents=True, exist_ok=True)
    path = tmp_path / "plan.json"
    document = {
        "format_version": "1.2",
        "complete": True,
        "planned_values": {
            "root_module": {
                "resources": [
                    {
                        "mode": "managed",
                        **{
                            key: item[key]
                            for key in ("address", "type", "name", "values")
                        },
                    }
                    for item in resources
                ]
            }
        },
        "resource_changes": [
            {
                "address": item["address"],
                "change": {
                    "actions": ["create"],
                    "after_unknown": item["unknown"],
                    "after_sensitive": item["sensitive"],
                },
            }
            for item in resources
        ],
    }
    if written:
        document["configuration"] = {
            "root_module": {
                "resources": [
                    {
                        "address": item["address"],
                        "provider_config_key": item.get("provider", "aws"),
                        "expressions": item["expressions"],
                    }
                    for item in resources
                ]
            }
        }
    path.write_text(json.dumps(document), encoding="utf-8")
    return parse_terraform_plan(path)


def text(principal="*", action="s3:GetObject", **more):
    return json.dumps(
        {
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": principal,
                    "Action": action,
                    "Resource": "arn:aws:s3:::ledger/*",
                    **more,
                }
            ]
        }
    )


NEW = planned(
    "aws_s3_bucket", bucket="ledger", unknown=("id", "arn", "acl", "policy", "grant")
)
REF = {"bucket": {"references": ["aws_s3_bucket.ledger.id", "aws_s3_bucket.ledger"]}}


def of_bucket(kind, unknown=(), **values):
    return planned(kind, refs=REF, unknown=("bucket", "id", *unknown), **values)


def test_plan_of_a_public_policy(tmp_path):
    graph = plan(tmp_path, of_bucket("aws_s3_bucket_policy", policy=text()), NEW)

    assert reached(graph) == PUBLIC
    (edge,) = graph.edges
    assert [item.resource_name for item in edge.evidence] == [
        "aws_s3_bucket_policy.ledger"
    ]
    assert gaps(graph) == []
    assert graph.coverage.unmodeled_resources == 0


@pytest.mark.parametrize("kind", ["bucket", "account"])
@pytest.mark.parametrize(
    "on, unknown, expected",
    [
        (True, (), []),
        (False, (), PUBLIC),
        (None, ("restrict_public_buckets",), UNKNOWN),
    ],
)
def test_plan_with_a_block(tmp_path, kind, on, unknown, expected):
    values = {} if on is None else {"restrict_public_buckets": on}
    name = f"aws_s3_{kind}_public_access_block"
    guard = (
        of_bucket(name, unknown=unknown, **values)
        if kind == "bucket"
        else planned(name, unknown=("account_id", "id", *unknown), **values)
    )
    graph = plan(tmp_path, NEW, of_bucket("aws_s3_bucket_policy", policy=text()), guard)

    assert reached(graph) == expected
    assert [code for code, _, _ in gaps(graph)] == [UNAVAILABLE] * len(unknown)


@pytest.mark.parametrize(
    "change, expected",
    [
        ({"provider": "aws.other"}, PUBLIC),
        (
            {"expressions": {"account_id": {"constant_value": "210987654321"}}},
            UNKNOWN,
        ),
    ],
)
def test_plan_with_a_block_of_another_account(tmp_path, change, expected):
    guard = planned(
        "aws_s3_account_public_access_block",
        account_id="210987654321",
        restrict_public_buckets=True,
        refs={"account_id": {}},
    )
    guard["expressions"].pop("account_id")
    graph = plan(
        tmp_path,
        NEW,
        of_bucket("aws_s3_bucket_policy", policy=text()),
        {**guard, **change},
    )

    assert reached(graph) == expected


def test_plan_with_a_block_that_is_not_boolean(tmp_path):
    guard = of_bucket(
        "aws_s3_bucket_public_access_block", restrict_public_buckets="yes"
    )
    graph = plan(tmp_path, NEW, of_bucket("aws_s3_bucket_policy", policy=text()), guard)

    assert reached(graph) == UNKNOWN
    assert [code for code, _, _ in gaps(graph)] == ["terraform.plan_value_unmodeled"]


def test_plan_policy_has_no_privilege_flags(tmp_path):
    # The flags say what a role may do, and a bucket is no role.
    item = of_bucket("aws_s3_bucket_policy", policy=text({"AWS": ACCOUNT}, "*"))
    graph = plan(tmp_path, NEW, item)

    assert set(node(graph).metadata) == {"policy_sha256", "policy_statements"}


def test_plan_of_an_acl(tmp_path):
    canned = of_bucket(
        "aws_s3_bucket_acl", unknown=("access_control_policy",), acl="public-read"
    )
    private = of_bucket(
        "aws_s3_bucket_acl", unknown=("access_control_policy",), acl="private"
    )
    grant = {
        "grantee": [
            {"type": "Group", "uri": "http://acs.amazonaws.com/groups/global/AllUsers"}
        ],
        "permission": "READ",
    }
    granting = of_bucket(
        "aws_s3_bucket_acl", access_control_policy=[{"grant": [grant]}]
    )
    withheld = of_bucket("aws_s3_bucket_acl", unknown=("acl",))
    withheld["expressions"]["acl"] = {"references": ["var.acl"]}

    assert reached(plan(tmp_path / "a", NEW, canned)) == PUBLIC
    assert reached(plan(tmp_path / "b", NEW, private)) == []
    assert reached(plan(tmp_path / "c", NEW, granting)) == PUBLIC
    unknown = plan(tmp_path / "d", NEW, withheld)
    assert reached(unknown) == UNKNOWN
    assert [code for code, _, _ in gaps(unknown)] == [UNAVAILABLE]


def test_plan_reads_what_the_bucket_itself_writes(tmp_path):
    written = planned("aws_s3_bucket", bucket="ledger", acl="public-read")
    # The provider reads back the ACL and the policy of a bucket that exists.
    computed = planned("aws_s3_bucket", bucket="ledger", policy=text(), acl="private")
    computed["expressions"].pop("policy")
    computed["expressions"].pop("acl")

    assert reached(plan(tmp_path / "a", written)) == PUBLIC
    assert reached(plan(tmp_path / "b", computed)) == []


def test_plan_policy_that_is_unknown(tmp_path):
    withheld = of_bucket("aws_s3_bucket_policy", unknown=("policy",))
    guard = of_bucket("aws_s3_bucket_public_access_block", restrict_public_buckets=True)
    graph = plan(tmp_path / "a", NEW, withheld)
    guarded = plan(tmp_path / "b", NEW, withheld, guard)
    gap = (
        UNAVAILABLE,
        "aws_s3_bucket_policy.ledger",
        "Planned field policy is unknown or sensitive",
    )

    assert reached(graph) == UNKNOWN and gaps(graph) == [gap]
    assert reached(guarded) == [] and gaps(guarded) == [gap]


def test_plan_principals(tmp_path):
    role = planned("aws_iam_role", "app", name="application")
    who = {"AWS": ["arn:aws:iam::123456789012:role/application", ACCOUNT]}
    graph = plan(
        tmp_path,
        of_bucket("aws_s3_bucket_policy", policy=text(who, "s3:PutObject")),
        NEW,
        role,
    )

    assert related(graph) == [
        ("identity:aws_account:123456789012", BUCKET, "writes"),
        ("identity:iam_role:app", BUCKET, "writes"),
    ]
    assert gaps(graph) == []


def test_plan_bucket_by_name(tmp_path):
    def named(bucket):
        return planned("aws_s3_bucket_policy", bucket=bucket, policy=text())

    own = plan(tmp_path / "a", named("ledger"), NEW)
    outside = plan(tmp_path / "b", named("shared"), NEW)
    clash = plan(
        tmp_path / "c", named("ledger"), planned("aws_s3_bucket", bucket="other")
    )
    withheld = plan(
        tmp_path / "d",
        planned("aws_s3_bucket_policy", policy=text(), unknown=("bucket",)),
        NEW,
    )

    assert reached(own) == PUBLIC
    assert [item[0] for item in reached(outside)] == ["datastore:aws_s3_bucket:shared"]
    assert clash.edges == withheld.edges == []
    assert [code for code, _, _ in gaps(clash)] == [POLICY_GAP]
    assert [code for code, _, _ in gaps(withheld)] == [UNAVAILABLE]


def test_plan_table_policy(tmp_path):
    table = planned("aws_dynamodb_table", "orders", name="orders", unknown=("arn",))
    refs = {
        "resource_arn": {
            "references": ["aws_dynamodb_table.orders.arn", "aws_dynamodb_table.orders"]
        }
    }
    policy_text = text({"AWS": ACCOUNT}, "dynamodb:PutItem")
    new = planned(
        "aws_dynamodb_resource_policy",
        "p",
        refs=refs,
        unknown=("resource_arn",),
        policy=policy_text,
    )
    known = planned(
        "aws_dynamodb_resource_policy",
        "p",
        resource_arn="arn:aws:dynamodb:us-east-1:123456789012:table/orders",
        policy=policy_text,
    )

    for index, item in enumerate((new, known)):
        graph = plan(tmp_path / str(index), table, item)
        assert related(graph) == [
            ("identity:aws_account:123456789012", TABLE, "writes")
        ]
        assert gaps(graph) == []


# A policy for everyone that a block takes out of effect.

FOREIGN = '{ AWS = "arn:aws:iam::999999999999:root" }'
FOREIGN_EDGE = f"identity:aws_account:999999999999->{BUCKET}:reads"
RESTRICTED = block(restrict_public_buckets="true")


@pytest.mark.parametrize(
    "restriction",
    [
        RESTRICTED,
        block(kind="account", restrict_public_buckets="true"),
        block(restrict_public_buckets="var.restricted"),
    ],
)
@pytest.mark.parametrize("everyone", ['"*"', '{ AWS = "*" }'])
def test_account_in_place_of_everyone_is_new_where_nobody_was_let_in(
    tmp_path, restriction, everyone
):
    found = findings(
        source(tmp_path / "a", LEDGER + restriction + policy(allow(everyone))),
        source(tmp_path / "b", LEDGER + restriction + policy(allow(FOREIGN))),
    )

    assert found[FOREIGN_EDGE]["score"] == 6
    assert found[BUCKET]["score"] == 3
    assert "access_not_widened" not in found[BUCKET]["signals"]
    assert "grants_added=1" in found[BUCKET]["signals"]


def test_without_the_head_graph_no_policy_is_taken_to_be_in_effect(tmp_path):
    base = source(tmp_path / "a", LEDGER + policy(allow()))
    head = source(tmp_path / "b", LEDGER + policy(allow(), allow(FOREIGN)))
    risk = assess_diff_risk(compute_diff(base, head))

    found = {item["id"]: item for item in risk["findings"]}
    assert found[FOREIGN_EDGE]["score"] == 6
    assert "grants_added=2" in found[BUCKET]["signals"]


def test_risk_knows_the_basis_that_the_scan_records():
    assert OPEN_POLICY_BASIS == POLICY_BASIS


def test_public_acl_does_not_stand_in_for_the_policy(tmp_path):
    rest = LEDGER + RESTRICTED + acl()
    write = '"s3:PutObject"'
    found = findings(
        source(tmp_path / "a", rest + policy(allow(action=write))),
        source(tmp_path / "b", rest + policy(allow(FOREIGN, write))),
    )

    assert found[FOREIGN_EDGE.replace("reads", "writes")]["score"] == 6


def test_account_named_while_everyone_stays_let_in_is_not_new(tmp_path):
    both = policy(allow(), allow(FOREIGN))
    found = findings(
        source(tmp_path / "a", LEDGER + policy(allow())),
        source(tmp_path / "b", LEDGER + both),
    )

    assert found[FOREIGN_EDGE]["score"] == found[BUCKET]["score"] == 1


def test_statement_for_everyone_without_effect_is_no_new_grant(tmp_path):
    role = '{ AWS = "arn:aws:iam::123456789012:role/app" }'
    rest = LEDGER + RESTRICTED
    found = findings(
        source(tmp_path / "a", rest + policy(allow(role), allow())),
        source(tmp_path / "b", rest + policy(allow('"*"'), allow())),
    )

    assert found[BUCKET]["score"] == 1
    assert "grants_removed=1" in found[BUCKET]["signals"]


def test_policy_that_the_same_change_puts_in_effect_was_not_before(tmp_path):
    both = policy(allow(), allow(FOREIGN))
    # The node of the bucket does not show a block of the account.
    restriction = block(kind="account", restrict_public_buckets="true")
    found = findings(
        source(tmp_path / "a", LEDGER + restriction + policy(allow())),
        source(tmp_path / "b", LEDGER + both),
    )

    assert found[FOREIGN_EDGE]["score"] == 6


def test_condition_that_may_keep_a_policy_in_effect_is_no_narrowing(tmp_path):
    # The base may let nobody in, and the head lets one role in.
    role = allow('{ AWS = "arn:aws:iam::123456789012:role/app" }', more=TAG)
    rest = LEDGER + RESTRICTED
    found = findings(
        source(tmp_path / "a", rest + policy(allow(more=TAG))),
        source(tmp_path / "b", rest + policy(role)),
    )

    assert found[BUCKET]["score"] == 3


def test_statement_for_everyone_with_a_condition_counts_in_the_head(tmp_path):
    role = allow('{ AWS = "arn:aws:iam::123456789012:role/app" }')
    rest = LEDGER + RESTRICTED
    found = findings(
        source(tmp_path / "a", rest + policy(role)),
        source(tmp_path / "b", rest + policy(role, allow(more=TAG))),
    )

    assert found[BUCKET]["score"] == 3


def test_statement_with_a_condition_that_goes_is_a_narrowing(tmp_path):
    role = allow('{ AWS = "arn:aws:iam::123456789012:role/app" }')
    rest = LEDGER + RESTRICTED
    found = findings(
        source(tmp_path / "a", rest + policy(role, allow(more=TAG))),
        source(tmp_path / "b", rest + policy(role)),
    )

    assert found[BUCKET]["score"] == 1


def test_other_principals_beside_everyone_are_compared(tmp_path):
    rest = LEDGER + RESTRICTED
    named = '{ AWS = ["*", "arn:aws:iam::999999999999:root"] }'
    found = findings(
        source(tmp_path / "a", rest + policy(allow(named))),
        source(tmp_path / "b", rest + policy(allow(FOREIGN))),
    )

    assert found[BUCKET]["score"] == 1


# The account of another provider.

PARTNER = (
    'provider "aws" {\n  region = "us-east-1"\n}\n'
    'provider "aws" {\n  alias = "partner"\n  region = "us-east-1"\n}\n'
    'data "aws_caller_identity" "partner" {\n  provider = aws.partner\n}\n'
    'data "aws_caller_identity" "own" {\n}\n'
)


def caller(name, form="arn:aws:iam::%s:root"):
    return '{ AWS = "%s" }' % (
        form % f"${{data.aws_caller_identity.{name}.account_id}}"
    )


@pytest.mark.parametrize("form", ["arn:aws:iam::%s:root", "%s"])
def test_account_of_another_provider_is_not_the_own_one(tmp_path, form):
    graph = source(tmp_path, PARTNER + LEDGER + policy(allow(caller("partner", form))))

    assert gaps(graph) == [(POLICY_GAP, "ledger", PRINCIPAL)]


def test_account_of_the_same_provider_is_the_own_one(tmp_path):
    here = policy(allow(caller("own")))
    there = policy(
        allow(caller("partner")), label="other", more="provider = aws.partner"
    )
    assert gaps(source(tmp_path / "a", PARTNER + LEDGER + here)) == []
    assert gaps(source(tmp_path / "b", PARTNER + LEDGER + there)) == []
    quoted = PARTNER.replace("provider = aws.partner", 'provider = "aws.partner"')
    assert gaps(source(tmp_path / "d", quoted + LEDGER + there)) == []
    default = PARTNER.replace('"own" {\n', '"own" {\n  provider = aws\n')
    assert gaps(source(tmp_path / "c", default + LEDGER + here)) == []


def test_account_block_of_another_account_may_not_apply(tmp_path):
    restriction = block(
        kind="account",
        more="account_id = data.aws_caller_identity.%s.account_id",
        restrict_public_buckets="true",
    )
    rest = PARTNER + LEDGER + policy(allow())
    assert reached(source(tmp_path / "a", rest + restriction % "own")) == []
    assert reached(source(tmp_path / "b", rest + restriction % "partner")) == UNKNOWN
