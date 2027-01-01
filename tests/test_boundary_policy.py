"""An edit of the policy that serves as the permissions boundary of a role.

A boundary takes away from what the policies of a role allow. One that lets
more through gives a role that holds a privilege as much as a boundary that is
replaced, so its policy scores like one.
"""

import json
from dataclasses import replace

import pytest

from boundarydiff.diff.diff import compute_diff
from boundarydiff.diff.risk import assess_diff_risk
from boundarydiff.parsers.terraform import parse_terraform_files
from boundarydiff.parsers.terraform_plan import parse_terraform_plan
from boundarydiff.policy.policy import check_policy

APP = "identity:iam_role:app"
LIMITS = "boundary:iam_policy:limits"
ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess"
PLAIN = "arn:aws:iam::aws:policy/AmazonRoute53ReadOnlyAccess"
ARN = "arn:aws:iam::123456789012:policy/limits"
SIGNAL = "permissions_boundary_widened"


def allow(*actions, resource="*", effect="Allow"):
    return {"Effect": effect, "Action": list(actions), "Resource": resource}


LOGS = allow("logs:PutLogEvents", "s3:GetObject")
ROLES = allow("iam:CreateRole", "iam:PutRolePolicy", resource="arn:aws:iam::*:role/a-*")


def policy(*statements, name="limits"):
    document = json.dumps({"Statement": list(statements)})
    return (
        f'resource "aws_iam_policy" "{name}" {{\n  name = "{name}"\n'
        f"  policy = jsonencode({document})\n}}\n"
    )


def role(boundary="aws_iam_policy.limits.arn", name="app", held=ADMIN):
    limit = f"  permissions_boundary = {boundary}\n" if boundary else ""
    return (
        f'resource "aws_iam_role" "{name}" {{\n  name = "{name}"\n{limit}}}\n'
        f'resource "aws_iam_role_policy_attachment" "{name}" {{\n'
        f'  role = aws_iam_role.{name}.name\n  policy_arn = "{held}"\n}}\n'
    )


def scan(tmp_path, side, text):
    (tmp_path / side).mkdir()
    (tmp_path / side / "main.tf").write_text(text, encoding="utf-8")
    return parse_terraform_files(str(tmp_path / side))


def assess(base, head):
    diff = compute_diff(base, head)
    risk = assess_diff_risk(diff, head)
    blocks = bool(check_policy(diff, "examples/policy.yaml", risk))
    return {item["id"]: item for item in risk["findings"]}, blocks


def change(tmp_path, before, after):
    return assess(scan(tmp_path, "base", before), scan(tmp_path, "head", after))


@pytest.mark.parametrize(
    "boundary",
    [
        "aws_iam_policy.limits.arn",
        "local.limit",
        f'"{ARN}"',
        '"arn:aws:iam::${data.aws_caller_identity.me.account_id}:policy/limits"',
    ],
)
def test_wider_boundary_of_a_privileged_role_blocks(tmp_path, boundary):
    rest = "locals {\n  limit = aws_iam_policy.limits.arn\n}\n" + role(boundary)
    findings, blocks = change(tmp_path, policy(LOGS) + rest, policy(LOGS, ROLES) + rest)

    assert list(findings) == [LIMITS]
    finding = findings[LIMITS]
    assert (finding["score"], finding["severity"]) == (7, "high")
    assert {SIGNAL, "privileged_identity", "identity_privilege=aws_managed_admin"} <= {
        *finding["signals"]
    }
    assert APP in finding["reason"]
    assert blocks


WIDER = {
    "deny removed": ((allow("*"), allow("iam:*", effect="Deny")), (allow("*"),)),
    "not comparable": (
        (LOGS,),
        ({"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"},),
    ),
}


@pytest.mark.parametrize("case", WIDER)
def test_boundary_that_is_not_shown_to_be_narrower_blocks(tmp_path, case):
    before, after = WIDER[case]
    findings, blocks = change(
        tmp_path, policy(*before) + role(), policy(*after) + role()
    )

    assert findings[LIMITS]["score"] >= 7
    assert SIGNAL in findings[LIMITS]["signals"]
    assert blocks


def test_document_that_can_no_longer_be_read_blocks(tmp_path):
    unread = 'resource "aws_iam_policy" "limits" {\n  policy = var.limits\n}\n'
    findings, _ = change(tmp_path, policy(LOGS) + role(), unread + role())

    assert findings[LIMITS]["score"] == 7


@pytest.mark.parametrize(
    "after, rest",
    [
        # Narrower, and a role without a privilege or a boundary of the scan.
        ((allow("s3:GetObject"),), role()),
        ((LOGS, ROLES), role(held=PLAIN)),
        ((LOGS, ROLES), role('"arn:aws:iam::123456789012:policy/other"')),
        ((LOGS, ROLES), role('"arn:aws:iam::aws:policy/limits"')),
        ((LOGS, ROLES), role("var.limits")),
        ((LOGS, ROLES), role("")),
    ],
)
def test_other_edit_keeps_its_score(tmp_path, after, rest):
    findings, blocks = change(tmp_path, policy(LOGS) + rest, policy(*after) + rest)

    assert findings[LIMITS]["score"] <= 3
    assert SIGNAL not in findings[LIMITS]["signals"]
    assert not blocks


def test_role_that_gets_the_boundary_with_the_edit_is_no_wider(tmp_path):
    findings, _ = change(
        tmp_path, policy(LOGS) + role(""), policy(LOGS, ROLES) + role()
    )

    assert SIGNAL not in findings[LIMITS]["signals"]


def test_new_role_is_no_role_whose_boundary_is_wider(tmp_path):
    findings, _ = change(tmp_path, policy(LOGS), policy(LOGS, ROLES) + role())

    assert SIGNAL not in findings[LIMITS]["signals"]


def test_policy_that_is_held_and_a_boundary_is_scored_for_both(tmp_path):
    rest = role() + (
        'resource "aws_iam_role" "web" {\n  name = "web"\n}\n'
        'resource "aws_iam_role_policy_attachment" "web" {\n'
        "  role = aws_iam_role.web.name\n  policy_arn = aws_iam_policy.limits.arn\n}\n"
    )
    findings, _ = change(tmp_path, policy(LOGS) + rest, policy(LOGS, allow("*")) + rest)

    signals = findings[LIMITS]["signals"]
    assert "privilege=all_actions" in signals or "privilege_added" in str(signals)
    assert SIGNAL in signals
    assert findings[LIMITS]["score"] == 9


def test_reason_names_a_few_of_many_roles(tmp_path):
    rest = "".join(role(name=f"r{i}") for i in range(20))
    findings, _ = change(tmp_path, policy(LOGS) + rest, policy(LOGS, ROLES) + rest)

    assert list(findings) == [LIMITS]
    assert len(findings[LIMITS]["reason"]) < 500


def test_artifact_of_an_earlier_version_is_read(tmp_path):
    """It records the boundary as written and not the policy."""
    base = scan(tmp_path, "base", policy(LOGS) + role())
    head = scan(tmp_path, "head", policy(LOGS, ROLES) + role())
    older = replace(
        base,
        nodes=[
            replace(
                node,
                metadata={
                    key: value
                    for key, value in (node.metadata or {}).items()
                    if key != "permissions_boundary_policy"
                },
            )
            for node in base.nodes
        ],
    )
    findings, _ = assess(older, head)

    assert findings[LIMITS]["score"] == 7
    # The role shows once, and as no role whose boundary is another one.
    assert findings[APP]["score"] == 4


def test_policy_is_recorded_by_its_node(tmp_path):
    graph = scan(tmp_path, "a", policy(LOGS) + role())
    (found,) = [node for node in graph.nodes if node.id == APP]

    assert found.metadata["permissions_boundary_policy"] == LIMITS
    assert found.metadata["permissions_boundary"] == "${aws_iam_policy.limits.arn}"


def test_two_policies_of_one_name_are_not_told_apart(tmp_path):
    other = policy(LOGS, name="other").replace('name = "other"', 'name = "limits"')
    graph = scan(tmp_path, "a", policy(LOGS) + other + role(f'"{ARN}"'))
    (found,) = [node for node in graph.nodes if node.id == APP]

    assert "permissions_boundary_policy" not in found.metadata


def test_boundary_that_is_no_policy_of_the_scan_is_not_recorded(tmp_path):
    bucket = 'resource "aws_s3_bucket" "limits" {\n  bucket = "limits"\n}\n'
    graph = scan(tmp_path, "a", bucket + role("aws_s3_bucket.limits.arn"))
    (found,) = [node for node in graph.nodes if node.id == APP]

    assert "permissions_boundary_policy" not in found.metadata


def test_name_of_the_policy_can_be_a_local(tmp_path):
    text = policy(LOGS).replace('name = "limits"', "name = local.name")
    names = 'locals {\n  name = "limits"\n}\n'
    graph = scan(tmp_path, "a", names + text + role(f'"{ARN}"'))
    (found,) = [node for node in graph.nodes if node.id == APP]

    assert found.metadata["permissions_boundary_policy"] == LIMITS


def test_roles_are_named_in_order(tmp_path):
    rest = role(name="web") + role()
    findings, _ = change(tmp_path, policy(LOGS) + rest, policy(LOGS, ROLES) + rest)

    reason = findings[LIMITS]["reason"]
    assert 0 < reason.index(APP) < reason.index("identity:iam_role:web")


def test_replaced_boundary_is_scored_for_the_role_alone(tmp_path):
    other = policy(LOGS, name="other")
    findings, _ = change(
        tmp_path,
        policy(LOGS) + other + role("aws_iam_policy.other.arn"),
        policy(LOGS, ROLES) + other + role(),
    )

    assert findings[APP]["score"] == 7
    assert SIGNAL not in findings[LIMITS]["signals"]


def test_edit_that_leaves_the_document_alone_is_no_wider_boundary(tmp_path):
    # A document that could not be read has no statements to compare.
    unread = 'resource "aws_iam_policy" "limits" {\n  policy = var.limits\n}\n'
    base = scan(tmp_path, "base", unread + role())
    head = replace(
        base,
        nodes=[
            replace(node, name="renamed") if node.id == LIMITS else node
            for node in base.nodes
        ],
    )
    findings, _ = assess(base, head)

    assert SIGNAL not in findings[LIMITS]["signals"]


def test_malformed_record_of_the_policy_names_none(tmp_path):
    def broken(graph):
        return replace(
            graph,
            nodes=[
                (
                    replace(
                        node,
                        metadata=node.metadata
                        | {"permissions_boundary_policy": [LIMITS]},
                    )
                    if node.id == APP
                    else node
                )
                for node in graph.nodes
            ],
        )

    findings, _ = assess(
        broken(scan(tmp_path, "base", policy(LOGS) + role())),
        broken(scan(tmp_path, "head", policy(LOGS, ROLES) + role())),
    )

    assert SIGNAL not in findings[LIMITS]["signals"]


def test_policy_that_is_renamed_by_moved_is_the_same_boundary(tmp_path):
    after = (policy(LOGS, ROLES) + role()).replace(
        "aws_iam_policy.limits", "aws_iam_policy.cap"
    )
    after = after.replace('"aws_iam_policy" "limits"', '"aws_iam_policy" "cap"')
    moved = "moved {\n  from = aws_iam_policy.limits\n  to = aws_iam_policy.cap\n}\n"
    findings, blocks = change(tmp_path, policy(LOGS) + role(), after + moved)

    assert findings["boundary:iam_policy:cap"]["score"] == 7
    # The reference on the role is another text, and the boundary is the same.
    assert findings[APP]["score"] == 4
    assert blocks


# Plans.


def plan(tmp_path, name, *statements, known=True, boundary="limits"):
    document = json.dumps({"Statement": list(statements)})
    arn = f"arn:aws:iam::123456789012:policy/{boundary}"

    def resource(kind, label, values, unknown=()):
        return (
            {
                "address": f"{kind}.{label}",
                "mode": "managed",
                "type": kind,
                "name": label,
                "values": values,
            },
            {
                "address": f"{kind}.{label}",
                "change": {
                    "actions": ["update"],
                    "after_unknown": {key: True for key in unknown},
                    "after_sensitive": {},
                },
            },
        )

    resources = [
        resource(
            "aws_iam_policy",
            label,
            {"name": label, "policy": document}
            | ({"arn": f"arn:aws:iam::123456789012:policy/{label}"} if known else {}),
            () if known else ("arn",),
        )
        for label in ("limits", "other")
    ]
    resources.append(
        resource(
            "aws_iam_role",
            "app",
            {"name": "app", "arn": "arn:aws:iam::123456789012:role/app"}
            | ({"permissions_boundary": arn} if known and boundary else {}),
            () if known or not boundary else ("permissions_boundary",),
        )
    )
    resources.append(
        resource(
            "aws_iam_role_policy_attachment", "a", {"role": "app", "policy_arn": ADMIN}
        )
    )
    written = [
        {
            "address": item["address"],
            "mode": "managed",
            "type": item["type"],
            "name": item["name"],
            "expressions": (
                {
                    "permissions_boundary": {
                        "references": [
                            f"aws_iam_policy.{boundary}.arn",
                            f"aws_iam_policy.{boundary}",
                        ]
                    }
                }
                if item["type"] == "aws_iam_role" and boundary
                else {}
            ),
        }
        for item, _ in resources
    ]
    path = tmp_path / f"{name}.json"
    path.write_text(
        json.dumps(
            {
                "format_version": "1.2",
                "planned_values": {
                    "root_module": {"resources": [item for item, _ in resources]}
                },
                "resource_changes": [entry for _, entry in resources],
                "configuration": {"root_module": {"resources": written}},
            }
        )
    )
    return parse_terraform_plan(path)


@pytest.mark.parametrize("known", [True, False])
def test_wider_boundary_in_a_plan_blocks(tmp_path, known):
    findings, blocks = assess(
        plan(tmp_path, "base", LOGS, known=known),
        plan(tmp_path, "head", LOGS, ROLES, known=known),
    )

    assert findings[LIMITS]["score"] == 7
    assert APP in findings[LIMITS]["reason"]
    assert blocks
    # No role has the other one.
    assert SIGNAL not in findings["boundary:iam_policy:other"]["signals"]


@pytest.mark.parametrize("known", [True, False])
@pytest.mark.parametrize("after", ["other", ""])
def test_boundary_that_is_replaced_or_removed_in_a_plan(tmp_path, known, after):
    findings, _ = assess(
        plan(tmp_path, "base", LOGS, known=known),
        plan(tmp_path, "head", LOGS, known=known, boundary=after),
    )

    assert findings[APP]["score"] == 7


def test_unknown_boundary_whose_policy_the_plan_lacks_is_a_gap(tmp_path):
    graph = plan(tmp_path, "a", LOGS, known=False, boundary="elsewhere")
    (found,) = [node for node in graph.nodes if node.id == APP]

    assert not {key for key in found.metadata if key.startswith("permissions")}
    assert ("aws_iam_role.app", "terraform.plan_value_unavailable") in {
        (gap.resource, gap.code) for gap in graph.coverage.gaps
    }


def test_unknown_boundary_whose_policy_has_no_values_is_a_gap(tmp_path):
    plan(tmp_path, "a", LOGS, known=False)
    path = tmp_path / "a.json"
    data = json.loads(path.read_text())
    del data["planned_values"]["root_module"]["resources"][0]["values"]
    path.write_text(json.dumps(data))
    graph = parse_terraform_plan(path)
    (found,) = [node for node in graph.nodes if node.id == APP]

    assert not {key for key in found.metadata if key.startswith("permissions")}
    assert (
        "aws_iam_role.app",
        "Planned field permissions_boundary is unknown or sensitive",
    ) in {(gap.resource, gap.message) for gap in graph.coverage.gaps}


def test_policy_that_gets_another_arn_is_the_same_boundary(tmp_path):
    findings, _ = assess(
        plan(tmp_path, "base", LOGS), plan(tmp_path, "head", LOGS, known=False)
    )

    assert findings[APP]["score"] == 4
