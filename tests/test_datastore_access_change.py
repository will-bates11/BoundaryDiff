"""Changes of an IAM policy that already reaches a datastore."""

import json

import pytest

from boundarydiff.diff.diff import compute_diff
from boundarydiff.diff.iam_grants import access_may_widen
from boundarydiff.diff.risk import (
    DATASTORE_SERVICES,
    assess_diff_risk,
    datastore_access_widened,
)
from boundarydiff.model.boundary import Node, NodeType
from boundarydiff.parsers.iam_datastores import GRANTED_TYPES
from boundarydiff.parsers.terraform import parse_terraform_files
from boundarydiff.policy.policy import check_policy

POLICY = "examples/policy.yaml"
NODE = "boundary:iam_policy_inline:p"
SIGNAL = "datastore_access_widened"
VPCE = {"StringEquals": {"aws:SourceVpce": "vpce-1"}}
LOGS = {"Effect": "Allow", "Action": "logs:PutLogEvents", "Resource": "*"}


def allow(resource="arn:aws:s3:::ledger/*", action="s3:GetObject", **more):
    return {"Effect": "Allow", "Action": action, "Resource": resource} | more


def scan(tmp_path, side, statements, store='resource "aws_s3_bucket" "b" {\n'):
    directory = tmp_path / side
    directory.mkdir(parents=True)
    text = json.dumps({"Statement": statements})
    (directory / "main.tf").write_text(
        store + '  bucket = "ledger"\n}\n'
        'resource "aws_iam_role" "app" {\n  name = "app"\n}\n'
        'resource "aws_iam_role_policy" "p" {\n'
        f"  role   = aws_iam_role.app.id\n  policy = <<EOT\n{text}\nEOT\n}}\n",
        encoding="utf-8",
    )
    return parse_terraform_files(str(directory))


def finding(tmp_path, before, after):
    base, head = scan(tmp_path, "base", before), scan(tmp_path, "head", after)
    diff = compute_diff(base, head)
    risk = assess_diff_risk(diff, head)
    (found,) = [item for item in risk["findings"] if item["id"] == NODE]
    return found, bool(check_policy(diff, POLICY, risk))


OWN = "${aws_s3_bucket.b.arn}/*"
WIDENED = {
    "condition removed": (allow(Condition=VPCE), allow()),
    "prefix widened": (allow("arn:aws:s3:::ledger/public/*"), allow()),
    "condition of a reference removed": (allow(OWN, Condition=VPCE), allow(OWN)),
    "action added": (allow(), allow(action=["s3:GetObject", "s3:GetObjectAcl"])),
}


@pytest.mark.parametrize("case", WIDENED)
def test_wider_access_to_a_datastore_blocks(tmp_path, case):
    before, after = WIDENED[case]
    found, blocks = finding(tmp_path, [before, LOGS], [after, LOGS])

    assert (found["score"], found["severity"], blocks) == (6, "high", True)
    assert SIGNAL in found["signals"]
    assert found["reason"].endswith(
        ", access to a datastore that it reaches may be wider"
    )


@pytest.mark.parametrize("case", [name for name in WIDENED if "reference" not in name])
def test_the_reverse_is_a_narrowing(tmp_path, case):
    after, before = WIDENED[case]
    found, blocks = finding(tmp_path, [before], [after])

    assert (found["score"], blocks) == (1, False)
    assert SIGNAL not in found["signals"]


def test_condition_that_is_added_to_a_reference_is_not_wider(tmp_path):
    found, blocks = finding(tmp_path, [allow(OWN)], [allow(OWN, Condition=VPCE)])

    assert (found["score"], blocks) == (3, False)
    assert SIGNAL not in found["signals"]


def test_change_about_another_service_keeps_its_score(tmp_path):
    found, blocks = finding(tmp_path, [allow(OWN)], [allow(OWN), LOGS])

    assert (found["score"], blocks) == (3, False)
    assert SIGNAL not in found["signals"]


def test_policy_that_reaches_no_datastore_keeps_its_score(tmp_path):
    found, blocks = finding(
        tmp_path, [LOGS], [LOGS | {"Action": ["logs:PutLogEvents", "sqs:*"]}]
    )

    assert (found["score"], blocks) == (3, False)
    assert SIGNAL not in found["signals"]


def test_every_type_that_a_policy_reaches_has_its_service():
    assert {
        name: frozenset({kind.service}) for name, kind in GRANTED_TYPES.items()
    }.items() <= DATASTORE_SERVICES.items()


def test_new_relationship_to_a_datastore_is_scored_by_itself(tmp_path):
    found, _ = finding(tmp_path, [LOGS], [LOGS, allow()])

    assert found["score"] == 3
    assert SIGNAL not in found["signals"]


def test_each_datastore_that_a_policy_reaches_counts(tmp_path):
    table = allow("arn:aws:dynamodb:*:*:table/orders", "dynamodb:GetItem")
    for number, wider in enumerate(
        (allow(action="s3:Get*"), table | {"Action": "dynamodb:Get*"})
    ):
        found, blocks = finding(
            tmp_path / str(number), [allow(), table], [allow(), table, wider]
        )
        assert blocks and SIGNAL in found["signals"]


def policy_node(node_id=NODE, **metadata):
    return Node(node_id, NodeType.BOUNDARY, "p", metadata)


def test_only_the_document_of_a_policy_counts():
    unread = policy_node(policy_sha256="1")
    assert datastore_access_widened(unread, policy_node(policy_sha256="2"), S3)
    assert not datastore_access_widened(
        unread, policy_node(policy_sha256="1", privileges=["all_actions"]), S3
    )
    # The statements of a role say who may assume it.
    role = "identity:iam_role:app"
    assert not datastore_access_widened(
        policy_node(role, policy_sha256="1"), policy_node(role, policy_sha256="2"), S3
    )


S3 = frozenset({"s3"})
EXCEPT = {"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}
DENY = {"Effect": "Deny", "Action": "s3:*", "Resource": "*"}


@pytest.mark.parametrize(
    "before,after,widened",
    [
        ([allow()], [allow()], False),
        ([allow()], [allow(Sid="Renamed")], False),
        ([allow()], [], False),
        ([allow()], [allow(), allow("*", "dynamodb:*")], False),
        ([allow()], [allow(), allow("*", "*")], True),
        ([allow()], [allow(), allow("*", "s*:Get*")], True),
        ([allow()], [allow(), allow("*", "S3:PutObject")], True),
        ([allow()], [allow(), allow("*", "${var.action}")], True),
        ([allow()], [allow(), allow("*", ["logs:x", "s3:PutObject"])], True),
        ([allow()], [allow(action=["s3:GetObject", "logs:x"])], False),
        ([allow()], [allow(), {"Effect": "Allow", "NotAction": "a:b"}], True),
        ([allow(), DENY], [allow()], True),
        ([allow(), DENY | {"Action": "iam:*"}], [allow()], False),
        ([allow()], [allow(), DENY], False),
        ([allow("arn:aws:s3:::a/${x}/b")], [allow("arn:aws:s3:::a/*")], True),
        ([allow("arn:aws:s3:::a/*")], [allow("arn:aws:s3:::a/${x}/b")], False),
        ([allow("arn:aws:s3:::a/${x}*")], [allow("arn:aws:s3:::a/${x}/b")], True),
        ([allow(OWN)], [allow(OWN), allow(OWN, Condition=VPCE)], False),
        (
            [allow(OWN, Condition={"StringLike": {"a": "b/${x}*"}})],
            [allow(OWN, Condition={"StringLike": {"a": "b/${x}/c"}})],
            True,
        ),
        ([allow()], [allow(), allow("*", "${var.service}:Get*")], True),
        # What is not read counts where it is new and about the service.
        ([allow()], [allow(), LOGS | {"Condition": "text"}], False),
        ([EXCEPT], [EXCEPT, LOGS], False),
        (None, [allow()], True),
        ([allow()], None, True),
        ([allow()], "text", True),
    ],
)
def test_what_may_widen_the_access_to_a_service(before, after, widened):
    assert access_may_widen(before, after, S3) is widened
