"""A modified IAM role or policy is scored by the direction of the change."""

import pytest

from boundarydiff.diff.diff import Diff
from boundarydiff.diff.iam_grants import (
    MAX_GRANTS,
    MAX_PATTERN,
    MAX_PATTERN_CHECKS,
    grant_changes,
)
from boundarydiff.diff.risk import assess_diff_risk
from boundarydiff.model.boundary import Evidence, Node, NodeType
from boundarydiff.model.coverage import CoverageGap, ScanCoverage

BUCKET = "arn:aws:s3:::app/*"
POLICY = "boundary:iam_policy:app"
INLINE = "boundary:iam_policy_inline:app"
ROLE = "identity:iam_role:app"


def _allow(actions, resources=BUCKET, **extra):
    statement = {"Effect": "Allow", "Action": actions}
    if resources is not None:
        statement["Resource"] = resources
    statement.update(extra)
    return statement


def _trust(principal, actions="sts:AssumeRole", **extra):
    return {"Effect": "Allow", "Action": actions, "Principal": principal, **extra}


def _deny(actions, resources="*", **extra):
    statement = {"Effect": "Deny", "Resource": resources, **extra}
    return statement if actions is None else {**statement, "Action": actions}


TLS = {"Bool": {"aws:SecureTransport": "true"}}


# What a change does to the grants of a document.


def test_removed_action_is_one_grant_removed():
    before = [_allow(["s3:GetObject", "s3:PutObject"])]
    after = [_allow(["s3:GetObject"])]

    assert grant_changes(before, after) == (0, 1)


def test_added_action_is_one_grant_added():
    before = [_allow(["s3:GetObject"])]
    after = [_allow(["s3:GetObject", "s3:PutObject"])]

    assert grant_changes(before, after) == (1, 0)


def test_swapped_action_is_added_and_removed():
    assert grant_changes([_allow("s3:GetObject")], [_allow("s3:PutObject")]) == (1, 1)


def test_grants_are_counted_per_action_and_resource():
    before = [_allow(["s3:GetObject", "s3:PutObject"], [BUCKET, "arn:aws:s3:::b/*"])]
    after = [_allow(["s3:GetObject"], [BUCKET])]

    assert grant_changes(before, after) == (0, 3)


@pytest.mark.parametrize(
    "before,after",
    [
        ([_allow(["s3:GetObject"])], [_allow("s3:GetObject")]),
        ([_allow(["s3:GetObject"])], _allow(["s3:GetObject"])),
        ([_allow(["a:b", "a:c"])], [_allow("a:c"), _allow("a:b")]),
        ([_allow(["a:b", "a:b"])], [_allow("a:b")]),
        ([_allow("s3:GetObject")], [_allow("S3:getobject")]),
        ([_allow("a:b", Sid="One")], [_allow("a:b", Sid="Two")]),
        ([_allow("a:b")], [_allow("a:b", Sid="Named")]),
        ([], []),
    ],
    ids=[
        "text or list",
        "one statement or a list",
        "split and reordered",
        "repeated",
        "action case",
        "renamed",
        "named",
        "empty",
    ],
)
def test_documents_written_differently_grant_the_same(before, after):
    assert grant_changes(before, after) == (0, 0)


def test_resource_is_compared_as_written():
    before = [_allow("a:b", "arn:aws:s3:::App")]
    after = [_allow("a:b", "arn:aws:s3:::app")]

    assert grant_changes(before, after) == (1, 1)


def test_emptied_document_only_removes():
    assert grant_changes([_allow(["a:b", "a:c"])], []) == (0, 2)


@pytest.mark.parametrize(
    "wide,narrow",
    [
        ("*", "s3:GetObject"),
        ("s3:*", "s3:GetObject"),
        ("s3:Get*", "s3:GetObject"),
        ("s3:Get?bject", "s3:GetObject"),
        ("s3:*", "s3:Get*"),
        ("s3:*Object", "s3:Get*Object"),
        ("s3:*", "s3:Get?bject"),
        ("s3:G??Object", "s3:G?tObject"),
        ("S3:*", "s3:getobject"),
        ("s*:*", "s*:Get*"),
    ],
)
def test_action_pattern_covers_a_narrower_action(wide, narrow):
    assert grant_changes([_allow(wide)], [_allow(narrow)]) == (0, 1)
    assert grant_changes([_allow(narrow)], [_allow(wide)]) == (1, 0)


@pytest.mark.parametrize(
    "first,second",
    [
        ("s3:Get*", "s3:Put*"),
        ("s3:Get*", "s3:*Object"),
        ("s3:Get?", "s3:Get??"),
        ("s3:a*b", "s3:a*c"),
        ("ec2:*", "s3:GetObject"),
        ("s3:GetObject", "s3:GetObjectAcl"),
        # A wildcard is matched in the name of an action only. Whether one in
        # the service prefix, or one that spans the colon, matches anything
        # is not assumed.
        ("*:*", "s3:GetObject"),
        ("s*:GetObject", "s3:GetObject"),
        ("s?:GetObject", "s3:GetObject"),
        ("s3*", "s3:GetObject"),
        ("*GetObject", "s3:GetObject"),
        ("s3:*", "s3"),
    ],
)
def test_action_patterns_that_neither_cover_the_other_are_added_and_removed(
    first, second
):
    assert grant_changes([_allow(first)], [_allow(second)]) == (1, 1)


def test_patterns_that_match_the_same_actions_grant_the_same():
    assert grant_changes([_allow("s3:**")], [_allow("s3:*")]) == (0, 0)


def test_one_character_pattern_does_not_cover_a_star():
    assert grant_changes([_allow("s3:Get?")], [_allow("s3:Get*")]) == (1, 0)


@pytest.mark.parametrize(
    "wide,narrow",
    [
        ("*", BUCKET),
        ("arn:aws:s3:::app/*", "arn:aws:s3:::app/logs/*"),
        ("arn:aws:s3:::*", "arn:aws:s3:::app"),
        ("arn:aws:iam::*:role/app-*", "arn:aws:iam::111122223333:role/app-web"),
        ("arn:aws:s3:::app/?", "arn:aws:s3:::app/a"),
        ("arn:aws:sqs:*:*:jobs", "arn:aws:sqs:eu-west-1:111122223333:jobs"),
        ("arn:*:s3:::app", "arn:aws:s3:::app"),
        # The last part of an ARN can hold colons, and a wildcard spans them.
        (
            "arn:aws:logs:eu-west-1:111122223333:log-group:*",
            "arn:aws:logs:eu-west-1:111122223333:log-group:/app:log-stream:a",
        ),
    ],
)
def test_resource_pattern_covers_a_narrower_resource(wide, narrow):
    assert grant_changes([_allow("a:b", wide)], [_allow("a:b", narrow)]) == (0, 1)
    assert grant_changes([_allow("a:b", narrow)], [_allow("a:b", wide)]) == (1, 0)


@pytest.mark.parametrize(
    "first,second",
    [
        # Each of the first five parts of an ARN is matched on its own. A
        # pattern with too few parts may match nothing, so replacing it with
        # a full ARN is not known to add nothing.
        ("arn:aws:sqs:*:jobs", "arn:aws:sqs:eu-west-1:111122223333:jobs"),
        ("arn:aws:s3:*", "arn:aws:s3:::app"),
        ("arn:*", BUCKET),
        ("arn:aws:s3*:app", "arn:aws:s3:::app"),
        ("a*", "ab"),
        ("arn:aws:s3:::app", "arn:aws:s3:::other"),
        ("arn:aws:s3:::app/*", "arn:aws:s3:::other/*"),
    ],
)
def test_resource_patterns_that_are_not_known_to_cover_are_added_and_removed(
    first, second
):
    assert grant_changes([_allow("a:b", first)], [_allow("a:b", second)]) == (1, 1)


def test_narrowing_action_and_resource_together_adds_nothing():
    before = [_allow("s3:*", "*")]
    after = [_allow(["s3:GetObject", "s3:ListBucket"], [BUCKET, "arn:aws:s3:::app"])]

    assert grant_changes(before, after) == (0, 1)


def test_narrower_action_on_a_wider_resource_is_added():
    before = [_allow("s3:*", BUCKET)]
    after = [_allow("s3:GetObject", "*")]

    assert grant_changes(before, after) == (1, 1)


def test_pattern_longer_than_the_limit_covers_only_itself():
    long_pattern = "arn:aws:s3:::" + "a" * MAX_PATTERN + "*"

    assert grant_changes(
        [_allow("a:b", long_pattern)], [_allow("a:b", long_pattern)]
    ) == (0, 0)
    assert grant_changes(
        [_allow("a:b", long_pattern)],
        [_allow("a:b", long_pattern[:-1] + "b")],
    ) == (1, 1)


# Principals, as in the trust policy of a role.


def test_removed_principal_is_one_grant_removed():
    before = [_trust({"Service": ["ec2.amazonaws.com", "lambda.amazonaws.com"]})]
    after = [_trust({"Service": "ec2.amazonaws.com"})]

    assert grant_changes(before, after) == (0, 1)


def test_added_principal_is_one_grant_added():
    before = [_trust({"Service": "ec2.amazonaws.com"})]
    after = [_trust({"Service": "ec2.amazonaws.com", "AWS": "111122223333"})]

    assert grant_changes(before, after) == (1, 0)


@pytest.mark.parametrize(
    "narrow", [{"AWS": "arn:aws:iam::111122223333:root"}, {"AWS": "*"}]
)
def test_anyone_covers_an_aws_principal(narrow):
    assert grant_changes([_trust("*")], [_trust(narrow)]) == (0, 1)
    assert grant_changes([_trust(narrow)], [_trust("*")]) == (1, 0)


@pytest.mark.parametrize(
    "other",
    [
        {"Service": "ec2.amazonaws.com"},
        {"Federated": "cognito-identity.amazonaws.com"},
        {"CanonicalUser": "79a59df900b949e55d96a1e698fbaced"},
    ],
)
def test_anyone_is_not_assumed_to_cover_a_principal_of_another_type(other):
    assert grant_changes([_trust("*")], [_trust(other)]) == (1, 1)
    assert grant_changes([_trust({"AWS": "*"})], [_trust(other)]) == (1, 1)


def test_star_of_a_type_other_than_aws_covers_only_itself():
    before = [_trust({"Service": "*"})]
    after = [_trust({"Service": "ec2.amazonaws.com"})]

    assert grant_changes(before, after) == (1, 1)
    assert grant_changes(before, before) == (0, 0)


def test_any_aws_principal_covers_one_aws_principal():
    before = [_trust({"AWS": "*"})]
    after = [_trust({"AWS": "arn:aws:iam::111122223333:role/ci"})]

    assert grant_changes(before, after) == (0, 1)


def test_any_aws_principal_does_not_cover_a_service():
    before = [_trust({"AWS": "*"})]
    after = [_trust({"Service": "ec2.amazonaws.com"})]

    assert grant_changes(before, after) == (1, 1)


def test_principal_of_another_type_is_another_grant():
    before = [_trust({"AWS": "example"})]
    after = [_trust({"Service": "example"})]

    assert grant_changes(before, after) == (1, 1)


def test_account_and_one_of_its_roles_are_compared_as_written():
    # Narrowing from an account to a role in it is not proven here.
    before = [_trust({"AWS": "arn:aws:iam::111122223333:root"})]
    after = [_trust({"AWS": "arn:aws:iam::111122223333:role/ci"})]

    assert grant_changes(before, after) == (1, 1)


def test_statement_without_a_principal_is_not_covered_by_anyone():
    assert grant_changes([_trust("*")], [_allow("sts:AssumeRole", None)]) == (1, 1)


def test_statement_without_a_resource_and_one_with_a_resource_are_other_grants():
    before = [_allow("sts:AssumeRole", "*")]
    after = [_allow("sts:AssumeRole", None)]

    assert grant_changes(before, after) == (1, 1)
    assert grant_changes(after, before) == (1, 1)


def test_resource_policy_statement_counts_principal_action_and_resource():
    before = [_allow(["a:b", "a:c"], [BUCKET], Principal={"AWS": ["x", "y"]})]
    after = [_allow(["a:b"], [BUCKET], Principal={"AWS": ["x"]})]

    assert grant_changes(before, after) == (0, 3)


# Statements that are not a plain Allow have to be the same on both sides.


@pytest.mark.parametrize(
    "other",
    [
        _deny("s3:DeleteObject"),
        _allow("a:x", Condition={"Bool": {"aws:SecureTransport": "true"}}),
        {"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"},
        {"Effect": "Allow", "Action": "a:x", "NotResource": BUCKET},
        {"Effect": "Allow", "Action": "a:x", "NotPrincipal": {"AWS": "x"}},
        {"Effect": "Allow", "Action": "a:x", "Resource": "*", "Unknown": 1},
        {"Effect": "allow", "Action": "a:x", "Resource": "*"},
        {"Action": "a:x", "Resource": "*"},
        {"Effect": "Allow", "Action": [], "Resource": "*"},
        {"Effect": "Allow", "Action": 7, "Resource": "*"},
        {"Effect": "Allow", "Action": ["a:x", 7], "Resource": "*"},
        {"Effect": "Allow", "Action": "a:x", "Resource": []},
        {"Effect": "Allow", "Action": "a:x", "Resource": {"a": "b"}},
        {"Effect": "Allow", "Action": "a:x", "Principal": {}},
        {"Effect": "Allow", "Action": "a:x", "Principal": {"AWS": []}},
        {"Effect": "Allow", "Action": "a:x", "Principal": "someone"},
        {"Effect": "Allow", "Action": "a:x", "Principal": ["*"]},
        {"Effect": "Allow", "Action": "a:x", "Principal": {"AWS": 7}},
        {"Effect": "Allow", "Resource": "*"},
        "text",
        7,
        None,
        ["a"],
    ],
)
def test_other_statement_that_is_unchanged_leaves_the_rest_compared(other):
    before = [_allow(["a:b", "a:c"]), other]
    after = [other, _allow(["a:b"])]

    assert grant_changes(before, after) == (0, 1)


@pytest.mark.parametrize(
    "before,after",
    [
        ([_deny("a:x")], []),
        ([_deny(["a:x", "a:y"])], [_deny(["a:x"])]),
        ([_deny("a:x")], [_deny("a:x", Condition=TLS)]),
        ([_deny(None, NotAction="a:x")], [_deny(None, NotAction=["a:x", "a:y"])]),
        (
            [{"Effect": "Allow", "NotAction": ["iam:*", "s3:*"], "Resource": "*"}],
            [{"Effect": "Allow", "NotAction": ["iam:*"], "Resource": "*"}],
        ),
        ([], [_allow("s3:x") | {"Effect": "allow"}]),
    ],
    ids=[
        "deny removed",
        "deny narrowed",
        "deny with a condition",
        "deny of all but more",
        "not action changed",
        "no effect that IAM has",
    ],
)
def test_changed_other_statement_leaves_the_direction_unknown(before, after):
    plain = _allow(["a:b", "a:c"])

    assert grant_changes([plain, *before], [_allow("a:b"), *after]) is None


@pytest.mark.parametrize(
    "before,after",
    [
        ([], [_deny("a:x")]),
        ([_deny("a:x")], [_deny(["a:x", "a:y"])]),
        ([_deny("a:x", Condition=TLS)], [_deny("a:x")]),
        ([_deny("a:x", Sid="One")], [_deny("a:x", Sid="Two")]),
        ([_deny("a:x"), _deny("a:x")], [_deny("a:x")]),
        ([], [_deny(None, NotAction="a:x")]),
        ([_deny(None, NotAction="a:x")], [_deny(None, NotAction="a:x", Sid="Two")]),
    ],
    ids=[
        "deny added",
        "deny widened",
        "deny without its condition",
        "deny renamed",
        "deny no longer repeated",
        "deny of all but one added",
        "deny of all but one renamed",
    ],
)
def test_change_that_denies_no_less_leaves_the_rest_compared(before, after):
    plain = _allow(["a:b", "a:c"])

    assert grant_changes([plain, *before], [_allow("a:b"), *after]) == (0, 1)


# A condition is part of what a statement grants.


def _when(operator, key, values, **more):
    return _allow("a:x", Condition={operator: {key: values}, **more})


@pytest.mark.parametrize(
    "before,after,changes",
    [
        (_allow("a:x"), _allow("a:x", Condition=TLS), (0, 1)),
        (_allow("a:x", Condition=TLS), _allow("a:x"), (1, 0)),
        (_allow("a:x"), _allow("a:x", Condition={}), (0, 0)),
        (_allow("a:*"), _allow("a:x", Condition=TLS), (0, 1)),
        (_allow("a:x", Condition=TLS), _allow("a:x", Condition=TLS), (0, 0)),
        (_when("StringEquals", "k", "v"), _when("StringEquals", "k", ["v"]), (0, 0)),
        (
            _when("StringEquals", "k", ["v", "w"]),
            _when("StringEquals", "k", ["w", "v"]),
            (0, 0),
        ),
        (
            _when("StringEquals", "k", "v"),
            _when("StringEquals", "k", "v", Bool={"b": True}),
            (0, 1),
        ),
        (_when("Bool", "b", True), _when("Bool", "b", "true"), (0, 0)),
        (
            _when("StringEquals", "k", ["v", "w"]),
            _when("StringEquals", "k", "v"),
            (0, 1),
        ),
        (
            _when("StringEquals", "k", "v"),
            _when("StringEquals", "k", ["v", "w"]),
            (1, 0),
        ),
        (_when("StringLike", "k", "a/*"), _when("StringLike", "k", "a/b"), (0, 1)),
        (_when("StringEquals", "k", "a/*"), _when("StringEquals", "k", "a/b"), (1, 1)),
        (_when("StringEquals", "k", "v"), _when("StringEquals", "l", "v"), (1, 1)),
        (_when("StringEquals", "k", "v"), _when("StringLike", "k", "v"), (1, 1)),
        (
            _when("ForAnyValue:StringLike", "k", "a/*"),
            _when("ForAnyValue:StringLike", "k", ["a/b", "a/c"]),
            (0, 1),
        ),
        (
            _when("StringEqualsIfExists", "k", ["v", "w"]),
            _when("StringEqualsIfExists", "k", "v"),
            (0, 1),
        ),
        # Every value of such an operator takes something away.
        (
            _when("StringNotEquals", "k", ["v", "w"]),
            _when("StringNotEquals", "k", "v"),
            (1, 1),
        ),
        (
            _when("IpAddress", "aws:SourceIp", "10.0.0.0/8"),
            _when("IpAddress", "aws:SourceIp", "0.0.0.0/0"),
            (1, 1),
        ),
    ],
)
def test_condition_is_compared_with_the_grant(before, after, changes):
    assert grant_changes([before], [after]) == changes


def test_conditions_of_a_data_source_are_compared_like_those_of_a_document():
    block = {"test": "Bool", "variable": "aws:SecureTransport", "values": ["true"]}

    assert grant_changes(
        [_allow("a:x", Condition=TLS)], [_allow("a:x", Condition=[block])]
    ) == (0, 0)
    assert grant_changes([_allow("a:x")], [_allow("a:x", Condition=[block])]) == (0, 1)


@pytest.mark.parametrize(
    "condition",
    [
        None,
        "text",
        {"Bool": "text"},
        {"Bool": {"b": []}},
        {"Bool": {"b": [{}]}},
        {"Bool": {"b": None}},
        ["text"],
        [{"test": "Bool", "variable": "b"}],
        [{"test": 1, "variable": "b", "values": ["true"]}],
        [{"test": "Bool", "variable": "b", "values": ["true"], "other": 1}],
        [{"test": "Bool", "variable": "b", "values": [value]} for value in "xy"],
    ],
)
def test_condition_that_is_not_read_has_to_be_the_same(condition):
    odd = _allow("a:x", Condition=condition)

    assert grant_changes([odd, _allow(["a:b", "a:c"])], [odd, _allow("a:b")]) == (0, 1)
    assert grant_changes([_allow("a:x")], [odd]) is None
    assert grant_changes([odd], [_allow("a:x")]) is None


def test_many_grants_that_gain_a_condition_are_compared():
    actions = [f"a:action{number}" for number in range(MAX_GRANTS)]
    before = [_allow(actions, "arn:aws:s3:::app")]
    after = [_allow(actions, "arn:aws:s3:::app", Condition=TLS)]

    assert grant_changes(before, after) == (0, MAX_GRANTS)


# A role that Terraform declares is known by its address.


@pytest.mark.parametrize(
    "role",
    [
        "${aws_iam_role.ci.arn}",
        "${ aws_iam_role.ci[0].arn }",
        '${aws_iam_role.ci["a"].arn}',
        '${module.iam["k"].module.x.aws_iam_role.ci.arn}',
    ],
)
def test_principal_that_refers_to_a_role_is_a_known_one(role):
    named = _trust({"AWS": role})
    other = _trust({"Service": "ec2.amazonaws.com"})

    assert grant_changes([named, other], [named]) == (0, 1)
    assert grant_changes([other], [named, other]) == (1, 0)
    both = _trust({"AWS": [role, "${aws_iam_role.b.arn}"]})
    assert grant_changes([both], [named]) == (0, 1)
    # What it is written like is no principal.
    text = _trust({"AWS": role.strip("${ }")})
    assert grant_changes([text], [named]) == (1, 1)


@pytest.mark.parametrize(
    "statement",
    [
        _trust({"AWS": "${aws_iam_role.ci[var.x].arn}"}),
        _trust({"AWS": "${aws_iam_role.ci.arn}-x"}),
        _trust({"AWS": "${aws_iam_user.ci.arn}"}),
        _trust({"AWS": "${data.aws_iam_role.ci.arn}"}),
        _allow("a:b", "${aws_iam_role.ci.arn}"),
    ],
)
def test_other_reference_in_a_statement_is_not_known(statement):
    assert grant_changes([statement, _allow("a:x")], [statement]) is None


def test_other_statement_is_compared_whatever_the_order_of_its_keys():
    before = [{"Effect": "Deny", "Action": "a:x", "Resource": "*"}, _allow("a:b")]
    after = [{"Resource": "*", "Action": "a:x", "Effect": "Deny"}]

    assert grant_changes(before, after) == (0, 1)


# A value that refers to something else is not a known grant.


@pytest.mark.parametrize(
    "statement",
    [
        _allow("${var.action}"),
        _allow(["a:b", "${local.actions}"]),
        _allow("a:b", "${aws_s3_bucket.app.arn}/*"),
        _allow("a:b", "arn:aws:s3:::app/$${aws:username}/*"),
        _allow("a:b", "arn:aws:s3:::%{ if var.x }a%{ endif }"),
        _trust({"AWS": "${var.account}"}),
        _trust({"${var.kind}": "x"}),
        _deny("${var.action}"),
        _allow("a:b", Condition={"StringEquals": {"aws:PrincipalOrgID": "${var.o}"}}),
        _allow("a:b", Sid="${var.sid}"),
        "${local.statement}",
    ],
)
def test_reference_on_either_side_leaves_the_direction_unknown(statement):
    literal = [_allow(["a:b", "a:c"])]

    assert grant_changes([statement, *literal], [statement, _allow("a:b")]) is None
    assert grant_changes(literal, [statement]) is None
    assert grant_changes([statement], literal) is None


@pytest.mark.parametrize(
    "statements",
    [None, "text", 7, True, "${concat(local.a, local.b)}", {"a": {"b": object()}}],
)
def test_statements_that_are_not_read_leave_the_direction_unknown(statements):
    literal = [_allow("a:b")]

    assert grant_changes(statements, literal) is None
    assert grant_changes(literal, statements) is None


def test_more_grants_than_the_limit_leave_the_direction_unknown():
    actions = [f"a:action{number}" for number in range(MAX_GRANTS + 1)]

    assert grant_changes([_allow(actions)], [_allow(actions[:1])]) is None
    assert grant_changes([_allow(actions[:1])], [_allow(actions)]) is None


def test_grants_at_the_limit_are_compared():
    actions = [f"a:action{number}" for number in range(MAX_GRANTS)]

    assert grant_changes([_allow(actions)], [_allow(actions[:1])]) == (
        0,
        MAX_GRANTS - 1,
    )


def test_limit_counts_the_product_of_a_statement_before_it_is_built():
    values = [f"v{number}" for number in range(1000)]
    statement = _allow(values, values, Principal={"AWS": values})

    assert grant_changes([statement], [_allow("a:b")]) is None


def test_more_pattern_comparisons_than_the_limit_leave_the_direction_unknown():
    count = int(MAX_PATTERN_CHECKS**0.5) + 2
    before = [_allow([f"a:b{number}*" for number in range(count)])]
    after = [_allow([f"a:c{number}" for number in range(count)])]

    assert grant_changes(before, after) is None


def test_deeply_nested_statement_does_not_end_the_comparison():
    nested: list = []
    for _ in range(100_000):
        nested = [nested]
    statement = _allow("a:x", Condition=nested)

    assert grant_changes([statement], [statement]) is None


# The finding of a modified node.


def _node(statements, node_id=POLICY, evidence=1, **metadata):
    node_type = NodeType.IDENTITY if node_id == ROLE else NodeType.BOUNDARY
    record = {"policy_sha256": str(hash(repr(statements))), **metadata}
    if statements is not None:
        record["policy_statements"] = statements
    return Node(
        node_id,
        node_type,
        "app",
        record,
        [
            Evidence(file=f"main{index}.tf", resource_name="app")
            for index in range(evidence)
        ],
    )


def _finding(before, after, base_gaps=(), head_gaps=()):
    diff = Diff(
        [after],
        [before],
        [],
        [],
        ScanCoverage.collect(["main.tf"], list(base_gaps), ("terraform-source",)),
        ScanCoverage.collect(["main.tf"], list(head_gaps), ("terraform-source",)),
    )
    findings = assess_diff_risk(diff)["findings"]
    assert len(findings) == 1
    return findings[0]


def _grant_signals(finding):
    return [
        signal
        for signal in finding["signals"]
        if signal.startswith(("grants_", "access_not_widened"))
    ]


@pytest.mark.parametrize("node_id", [POLICY, INLINE])
def test_policy_that_loses_an_action_scores_low(node_id):
    before = _node([_allow(["s3:GetObject", "s3:PutObject"])], node_id)
    after = _node([_allow(["s3:GetObject"])], node_id)

    finding = _finding(before, after)

    assert (finding["score"], finding["severity"]) == (1, "low")
    assert finding["reason"] == (
        "node modified: policy_sha256, policy_statements changed, 1 grant removed"
    )
    assert _grant_signals(finding) == ["grants_removed=1", "access_not_widened"]
    assert finding["change"] == "modified"


def test_policy_that_gains_an_action_keeps_the_head_score():
    before = _node([_allow(["s3:GetObject"])])
    after = _node([_allow(["s3:GetObject", "s3:PutObject"])])

    finding = _finding(before, after)

    assert (finding["score"], finding["severity"]) == (3, "medium")
    assert finding["reason"] == (
        "node modified: policy_sha256, policy_statements changed, 1 grant added"
    )
    assert _grant_signals(finding) == ["grants_added=1"]


def test_policy_that_swaps_an_action_keeps_the_head_score():
    finding = _finding(_node([_allow("a:b")]), _node([_allow("a:c")]))

    assert finding["score"] == 3
    assert _grant_signals(finding) == ["grants_added=1", "grants_removed=1"]
    assert finding["reason"].endswith("1 grant added, 1 grant removed")


def test_policy_that_drops_its_wildcard_scores_low_and_says_what_it_keeps():
    before = _node([_allow("*", "*")], privileges=["all_actions"])
    after = _node([_allow("s3:GetObject")])

    finding = _finding(before, after)

    assert finding["score"] == 1
    assert finding["reason"] == (
        "node modified: policy_sha256, policy_statements, privileges changed, "
        "1 grant removed"
    )
    assert _grant_signals(finding) == ["grants_removed=1", "access_not_widened"]


def test_narrowed_policy_that_keeps_a_privilege_scores_low_and_reports_it():
    before = _node([_allow(["*", "a:b"], "*")], privileges=["all_actions"])
    after = _node([_allow("*", "*")], privileges=["all_actions"])

    finding = _finding(before, after)

    assert finding["score"] == 1
    assert "privilege=all_actions" in finding["signals"]


def test_policy_that_gains_a_privilege_flag_keeps_the_head_score():
    # The flags are a second reading of the document. If they disagree with
    # the grants, the grants are not trusted.
    before = _node([_allow(["a:b", "a:c"])])
    after = _node([_allow(["a:b"])], privileges=["all_actions"])

    finding = _finding(before, after)

    assert finding["score"] == 6
    assert "privilege_added=all_actions" in finding["signals"]
    assert "access_not_widened" not in finding["signals"]


def test_role_whose_trust_policy_loses_a_principal_scores_low():
    services = ["ec2.amazonaws.com", "lambda.amazonaws.com"]
    before = _node([_trust({"Service": services})], ROLE)
    after = _node([_trust({"Service": services[:1]})], ROLE)

    finding = _finding(before, after)

    assert (finding["score"], finding["severity"]) == (1, "low")
    assert _grant_signals(finding) == ["grants_removed=1", "access_not_widened"]


def test_role_whose_trust_policy_gains_a_principal_keeps_the_head_score():
    before = _node([_trust({"Service": "ec2.amazonaws.com"})], ROLE)
    after = _node([_trust({"Service": "ec2.amazonaws.com", "AWS": "*"})], ROLE)

    finding = _finding(before, after)

    assert (finding["score"], finding["severity"]) == (4, "medium")
    assert _grant_signals(finding) == ["grants_added=1"]


def test_role_whose_other_grants_change_keeps_the_head_score():
    services = ["ec2.amazonaws.com", "lambda.amazonaws.com"]
    before = _node([_trust({"Service": services})], ROLE, unmodeled_policies_sha256="a")
    after = _node(
        [_trust({"Service": services[:1]})], ROLE, unmodeled_policies_sha256="b"
    )

    finding = _finding(before, after)

    assert finding["score"] == 4
    assert finding["reason"] == (
        "node modified: policy_sha256, policy_statements, unmodeled_policies_sha256 "
        "changed, 1 grant removed"
    )
    assert _grant_signals(finding) == ["grants_removed=1"]


def test_role_that_gains_other_grants_keeps_the_head_score():
    services = ["ec2.amazonaws.com", "lambda.amazonaws.com"]
    before = _node([_trust({"Service": services})], ROLE)
    after = _node(
        [_trust({"Service": services[:1]})], ROLE, unmodeled_policies_sha256="b"
    )

    assert _finding(before, after)["score"] == 4


@pytest.mark.parametrize(
    "before,after",
    [("a", "b"), ("a", None), (None, "b")],
    ids=["replaced", "removed", "added"],
)
def test_role_whose_permissions_boundary_changes_keeps_the_head_score(before, after):
    services = ["ec2.amazonaws.com", "lambda.amazonaws.com"]
    base = {"permissions_boundary": before} if before else {}
    head = {"permissions_boundary": after} if after else {}

    finding = _finding(
        _node([_trust({"Service": services})], ROLE, **base),
        _node([_trust({"Service": services[:1]})], ROLE, **head),
    )

    assert finding["score"] == 4
    assert _grant_signals(finding) == ["grants_removed=1"]
    assert "changed=permissions_boundary" in finding["signals"]


def test_role_whose_other_grants_stay_scores_low():
    services = ["ec2.amazonaws.com", "lambda.amazonaws.com"]
    before = _node([_trust({"Service": services})], ROLE, unmodeled_policies_sha256="a")
    after = _node(
        [_trust({"Service": services[:1]})], ROLE, unmodeled_policies_sha256="a"
    )

    assert _finding(before, after)["score"] == 1


def test_document_rewritten_with_the_same_statements_scores_low():
    statements = [_allow("s3:GetObject")]
    before = _node(statements, policy_sha256="a")
    after = _node(statements, policy_sha256="b")

    finding = _finding(before, after)

    assert finding["score"] == 1
    assert finding["reason"] == "node modified: policy_sha256 changed, grants unchanged"
    assert _grant_signals(finding) == ["access_not_widened"]


@pytest.mark.parametrize(
    "before,after",
    [
        (None, [_allow("a:b")]),
        ([_allow(["a:b", "a:c"])], None),
        (None, None),
    ],
    ids=["base", "head", "both"],
)
def test_node_without_recorded_statements_is_not_compared(before, after):
    finding = _finding(_node(before), _node(after))

    assert finding["score"] == 3
    assert _grant_signals(finding) == []


def test_policy_with_a_changed_deny_keeps_the_head_score():
    before = _node([_allow(["a:b", "a:c"]), _deny("a:x")])
    after = _node([_allow(["a:b"])])

    finding = _finding(before, after)

    assert finding["score"] == 3
    assert finding["reason"] == (
        "node modified: policy_sha256, policy_statements changed, a Deny is gone"
    )
    assert _grant_signals(finding) == []
    assert "denial_removed" in finding["signals"]


def test_policy_with_a_reference_keeps_the_head_score():
    before = _node([_allow(["a:b", "a:c"], "${aws_s3_bucket.app.arn}")])
    after = _node([_allow(["a:b"], "${aws_s3_bucket.app.arn}")])

    finding = _finding(before, after)

    assert finding["score"] == 3
    assert _grant_signals(finding) == []


@pytest.mark.parametrize("before,after", [(2, 1), (1, 2), (2, 2)])
def test_policy_declared_more_than_once_is_not_compared(before, after):
    finding = _finding(
        _node([_allow(["a:b", "a:c"])], evidence=before),
        _node([_allow(["a:b"])], evidence=after),
    )

    assert finding["score"] == 3
    assert _grant_signals(finding) == []


@pytest.mark.parametrize("side", ["base", "head"])
@pytest.mark.parametrize(
    "address",
    ["aws_iam_policy.app", "aws_iam_role_policy.other", "aws_iam_role.x"],
)
def test_merged_iam_declaration_in_either_scan_stops_the_comparison(side, address):
    # An inline policy node has no evidence, so only the gap shows the merge.
    gap = CoverageGap(
        "terraform.node_id_collision",
        "main.tf",
        address,
        "Node boundary:iam_policy_inline:app is declared more than once and is merged",
    )
    before = _node([_allow(["a:b", "a:c"])], INLINE, evidence=0)
    after = _node([_allow(["a:b"])], INLINE, evidence=0)

    finding = _finding(before, after, **{f"{side}_gaps": [gap]})

    assert finding["score"] == 3
    assert _grant_signals(finding) == []


@pytest.mark.parametrize(
    "gap",
    [
        CoverageGap("terraform.node_id_collision", "main.tf", "aws_instance.web", "x"),
        CoverageGap("terraform.iam_policy_unresolved", "main.tf", "other", "x"),
        CoverageGap("k8s.node_id_collision", "a.yaml", "Role default/app", "x"),
    ],
)
def test_gap_about_something_else_does_not_stop_the_comparison(gap):
    before = _node([_allow(["a:b", "a:c"])])
    after = _node([_allow(["a:b"])])

    assert _finding(before, after, head_gaps=[gap])["score"] == 1


@pytest.mark.parametrize(
    "node_id",
    [
        "boundary:rbac_role:default:app",
        "boundary:rbac_cluster_role:app",
        "boundary:security_group:app",
        "boundary:iam_policy",
        "workload:ec2:app",
    ],
)
def test_node_that_is_not_an_iam_role_or_policy_is_not_compared(node_id):
    before = _node([_allow(["a:b", "a:c"])], node_id)
    after = _node([_allow(["a:b"])], node_id)

    finding = _finding(before, after)

    assert _grant_signals(finding) == []


def test_new_policy_is_not_compared():
    finding = assess_diff_risk(Diff([_node([_allow("a:b")])], [], [], []))["findings"][
        0
    ]

    assert (finding["score"], finding["reason"]) == (3, "new node introduced")
    assert _grant_signals(finding) == []


@pytest.mark.parametrize(
    "statements",
    [7, "text", {"Effect": 1}, [[[]]], [{"Effect": "Allow", "Action": {"a": 1}}]],
)
def test_malformed_recorded_statements_do_not_end_the_assessment(statements):
    finding = _finding(_node(statements), _node([_allow("a:b")]))

    assert finding["score"] == 3
