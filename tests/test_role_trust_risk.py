"""Who may use an IAM role, and what is denied to it, scored by what it holds."""

import textwrap

import pytest

from boundarydiff.diff.diff import compute_diff
from boundarydiff.diff.risk import assess_diff_risk
from boundarydiff.model.boundary import EdgeType
from boundarydiff.parsers.terraform import parse_terraform_files
from boundarydiff.policy.policy import check_policy

POLICY = "examples/policy.yaml"
APP = "identity:iam_role:app"
LAMBDA = '{ Service = "lambda.amazonaws.com" }'
ACCOUNT = '{ AWS = "arn:aws:iam::999999999999:root" }'
ADMIN = 'policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"'
PLAIN = 'policy_arn = "arn:aws:iam::aws:policy/AmazonRoute53ReadOnlyAccess"'
UNRESOLVED = "terraform.iam_policy_unresolved"


def _allow(principal, extra=""):
    return (
        '{ Effect = "Allow", Action = "sts:AssumeRole", '
        f"Principal = {principal}{extra} }}"
    )


def _role(*statements, boundary="", name="app"):
    return f"""
resource "aws_iam_role" "{name}" {{
  name = "{name}"
  assume_role_policy = jsonencode({{ Statement = [{", ".join(statements)}] }})
  {boundary}
}}
"""


def _attach(policy, label="held", role="app"):
    return f"""
resource "aws_iam_role_policy_attachment" "{label}" {{
  role = aws_iam_role.{role}.name
  {policy}
}}
"""


def _scan(tmp_path, side, source):
    directory = tmp_path / side
    directory.mkdir()
    (directory / "main.tf").write_text(textwrap.dedent(source), encoding="utf-8")
    return parse_terraform_files(str(directory))


class Change:
    def __init__(self, tmp_path, before, after):
        self.base = _scan(tmp_path, "base", before)
        self.head = _scan(tmp_path, "head", after)
        self.diff = compute_diff(self.base, self.head)
        self.risk = assess_diff_risk(self.diff, self.head)
        self.findings = {item["id"]: item for item in self.risk["findings"]}
        self.blocks = bool(check_policy(self.diff, POLICY, self.risk))

    def score(self, finding_id):
        return self.findings[finding_id]["score"]

    def codes(self):
        return [gap.code for gap in self.head.coverage.gaps]


ONE = _allow(LAMBDA)
EXTERNAL = ', Condition = { StringEquals = { "sts:ExternalId" = "s3cr" } }'
SECURE = ', Condition = { Bool = { "aws:SecureTransport" = "true" } }'
BOUNDARY = 'permissions_boundary = "arn:aws:iam::123456789012:policy/limits"'
OTHER_BOUNDARY = 'permissions_boundary = "arn:aws:iam::123456789012:policy/more"'

WIDENED = {
    "another account": (_role(ONE), _role(ONE, _allow(ACCOUNT))),
    "condition removed": (
        _role(_allow(ACCOUNT, EXTERNAL)),
        _role(_allow(ACCOUNT)),
    ),
    "everyone over TLS": (_role(ONE), _role(ONE, _allow('"*"', SECURE))),
    "boundary removed": (_role(ONE, boundary=BOUNDARY), _role(ONE)),
    "boundary replaced": (
        _role(ONE, boundary=BOUNDARY),
        _role(ONE, boundary=OTHER_BOUNDARY),
    ),
}
NARROWED = {
    "principal removed": (_role(ONE, _allow(ACCOUNT)), _role(ONE)),
    "condition added": (_role(_allow(ACCOUNT)), _role(_allow(ACCOUNT, EXTERNAL))),
    "boundary added": (_role(ONE), _role(ONE, boundary=BOUNDARY)),
    "deny added": (
        _role(ONE),
        _role(ONE, _allow(ACCOUNT).replace('"Allow"', '"Deny"')),
    ),
    "one of two subjects removed": (
        _role(
            _allow(
                ACCOUNT, ', Condition = { StringLike = { "x:sub" = ["a/*", "b/*"] } }'
            )
        ),
        _role(_allow(ACCOUNT, ', Condition = { StringLike = { "x:sub" = "a/c" } }')),
    ),
}


@pytest.mark.parametrize("case", WIDENED)
def test_widened_trust_of_a_privileged_role_blocks(tmp_path, case):
    change = Change(tmp_path, *(side + _attach(ADMIN) for side in WIDENED[case]))

    finding = change.findings[APP]
    assert (finding["score"], finding["severity"]) == (7, "high")
    assert "privileged_identity" in finding["signals"]
    assert "identity_privilege=aws_managed_admin" in finding["signals"]
    assert change.blocks


@pytest.mark.parametrize("case", WIDENED)
def test_widened_trust_of_any_other_role_scores_as_a_modified_identity(tmp_path, case):
    change = Change(tmp_path, *(side + _attach(PLAIN) for side in WIDENED[case]))

    assert list(change.findings) == [APP]
    assert change.score(APP) == 4
    assert "privileged_identity" not in change.findings[APP]["signals"]
    assert not change.blocks


@pytest.mark.parametrize("case", NARROWED)
def test_narrowed_trust_of_a_privileged_role_does_not_block(tmp_path, case):
    change = Change(tmp_path, *(side + _attach(ADMIN) for side in NARROWED[case]))

    assert change.score(APP) <= 4
    assert "privileged_identity" not in change.findings[APP]["signals"]
    assert not change.blocks


def test_trust_that_is_narrowed_while_the_boundary_goes_blocks(tmp_path):
    change = Change(
        tmp_path,
        _role(ONE, _allow(ACCOUNT), boundary=BOUNDARY) + _attach(ADMIN),
        _role(ONE) + _attach(ADMIN),
    )

    assert change.score(APP) == 7


def test_boundary_that_is_added_does_not_excuse_a_wider_trust(tmp_path):
    change = Change(
        tmp_path,
        _role(ONE) + _attach(ADMIN),
        _role(ONE, _allow(ACCOUNT), boundary=BOUNDARY) + _attach(ADMIN),
    )

    assert change.score(APP) == 7


def test_other_change_of_a_privileged_role_keeps_its_score(tmp_path):
    before = _role(ONE) + _attach(ADMIN)
    change = Change(tmp_path, before, before.replace('name = "app"', 'name = "b"'))

    assert change.score(APP) == 4


def test_role_that_loses_its_privilege_in_the_same_change_is_no_privileged_one(
    tmp_path,
):
    before, after = WIDENED["another account"]
    change = Change(tmp_path, before + _attach(ADMIN), after)

    assert change.score(APP) == 4


# The roles of the scan that a trust policy names.

CI = "{ AWS = aws_iam_role.ci.arn }"
CI_EDGE = f"identity:iam_role:ci->{APP}:assumes_identity"
CI_ROLE = _role(ONE, name="ci")


def _trusts(graph):
    return {
        (edge.from_node, edge.to_node)
        for edge in graph.edges
        if edge.type == EdgeType.ASSUMES_IDENTITY
    }


def test_role_that_trusts_a_role_of_the_directory_is_related_to_it(tmp_path):
    change = Change(
        tmp_path,
        _role(ONE) + CI_ROLE + _attach(ADMIN),
        _role(ONE, _allow(CI)) + CI_ROLE + _attach(ADMIN),
    )

    assert change.codes() == []
    finding = change.findings[CI_EDGE]
    assert (finding["score"], finding["severity"]) == (9, "critical")
    assert finding["reason"] == "IAM trust policy names the role"
    assert change.blocks
    edge = next(edge for edge in change.head.edges if edge.to_node == APP)
    assert edge.evidence[0].resource_name == "app"


@pytest.mark.parametrize(
    "principal,extra",
    [
        ("{ AWS = [aws_iam_role.ci.arn, aws_iam_role.ci.arn] }", ""),
        ("{ AWS = local.ci }", "locals { ci = aws_iam_role.ci.arn }"),
        ("{ AWS = aws_iam_role.ci[0].arn }", ""),
        ('{ AWS = "${aws_iam_role.ci.arn}" }', ""),
    ],
)
def test_reference_to_a_role_is_read_as_it_is_for_an_attachment(
    tmp_path, principal, extra
):
    graph = _scan(tmp_path, "head", _role(_allow(principal)) + CI_ROLE + extra)

    assert graph.coverage.gaps == ()
    assert _trusts(graph) == {("identity:iam_role:ci", APP)}
    assert len(graph.edges) == 1


def test_trust_of_a_data_source_document_names_the_role_too(tmp_path):
    graph = _scan(
        tmp_path,
        "head",
        """
        data "aws_iam_policy_document" "trust" {
          statement {
            actions = ["sts:AssumeRole"]
            principals {
              type        = "AWS"
              identifiers = [aws_iam_role.ci.arn]
            }
          }
        }
        resource "aws_iam_role" "app" {
          assume_role_policy = data.aws_iam_policy_document.trust.json
        }
        """ + CI_ROLE,
    )

    assert graph.coverage.gaps == ()
    assert _trusts(graph) == {("identity:iam_role:ci", APP)}


@pytest.mark.parametrize(
    "principal",
    [
        "{ AWS = aws_iam_role.elsewhere.arn }",
        "{ AWS = module.ci.role_arn }",
        "{ AWS = var.ci }",
        "{ AWS = [aws_iam_role.ci.arn, var.ci] }",
        '{ AWS = "${aws_iam_role.ci.arn}-x" }',
        "{ AWS = data.terraform_remote_state.ci.outputs.role }",
    ],
)
def test_reference_to_anything_else_stays_a_gap(tmp_path, principal):
    graph = _scan(tmp_path, "head", _role(_allow(principal)) + CI_ROLE)

    assert [gap.code for gap in graph.coverage.gaps] == [UNRESOLVED]


def test_role_of_another_directory_stays_a_gap(tmp_path):
    for name, text in (("a", _role(_allow(CI))), ("b", CI_ROLE)):
        (tmp_path / name).mkdir()
        (tmp_path / name / "main.tf").write_text(text, encoding="utf-8")
    graph = parse_terraform_files(str(tmp_path))

    assert [gap.code for gap in graph.coverage.gaps] == [UNRESOLVED]
    assert _trusts(graph) == set()


@pytest.mark.parametrize(
    "statement",
    [
        _allow(CI).replace('"Allow"', '"Deny"'),
        _allow(CI).replace("sts:AssumeRole", "sts:TagSession"),
        _allow(ACCOUNT),
        _allow("{ AWS = aws_iam_role.app.arn }"),
        _allow("{ Federated = aws_iam_role.ci.arn }"),
    ],
    ids=["deny", "another action", "an account", "itself", "another type"],
)
def test_statement_that_lets_no_other_role_in_adds_no_relationship(tmp_path, statement):
    graph = _scan(tmp_path, "head", _role(ONE, statement) + CI_ROLE)

    assert _trusts(graph) == set()


@pytest.mark.parametrize("action", ['"sts:*"', '"*"', '["a:b", "STS:assumerole"]'])
def test_action_that_covers_assuming_the_role_relates_it(tmp_path, action):
    statement = _allow(CI).replace('"sts:AssumeRole"', action)
    graph = _scan(tmp_path, "head", _role(ONE, statement) + CI_ROLE)

    assert _trusts(graph) == {("identity:iam_role:ci", APP)}


def test_every_action_but_some_relates_the_role(tmp_path):
    allowed = _allow(CI).replace("Action", "NotAction").replace("sts:A", "iam:A")
    graph = _scan(tmp_path, "head", _role(allowed, allowed) + CI_ROLE)

    assert _trusts(graph) == {("identity:iam_role:ci", APP)}
    assert sum(edge.to_node == APP for edge in graph.edges) == 1


def test_trust_policy_that_names_a_role_is_compared(tmp_path):
    change = Change(
        tmp_path,
        _role(ONE, _allow(CI)) + CI_ROLE + _attach(ADMIN),
        _role(_allow(CI)) + CI_ROLE + _attach(ADMIN),
    )

    assert change.score(APP) == 1
    assert "grants_removed=1" in change.findings[APP]["signals"]


# What is no longer denied.

GUARD = '{ Effect = "Deny", Action = ["iam:*", "organizations:*"], Resource = "*" }'
LOGS = '{ Effect = "Allow", Action = "logs:PutLogEvents", Resource = "*" }'
INLINE = "boundary:iam_policy_inline:guard"
MANAGED = "boundary:iam_policy:guard"


def _inline(*statements, label="guard", document=""):
    document = document or f"jsonencode({{ Statement = [{', '.join(statements)}] }})"
    return f"""
resource "aws_iam_role_policy" "{label}" {{
  name   = "{label}"
  role   = aws_iam_role.app.id
  policy = {document}
}}
"""


def _managed(*statements, label="guard"):
    return f"""
resource "aws_iam_policy" "{label}" {{
  name   = "{label}"
  policy = jsonencode({{ Statement = [{", ".join(statements)}] }})
}}
"""


GUARD_ATTACHED = _attach("policy_arn = aws_iam_policy.guard.arn", "guard")
DETACHED = f"{APP}->{MANAGED}:crosses_boundary"
PRIVILEGED = _role(ONE) + _attach(ADMIN)
ORDINARY = _role(ONE) + _attach(PLAIN)


@pytest.mark.parametrize("role,score", [(PRIVILEGED, 6), (ORDINARY, 3)])
def test_deleted_policy_with_a_deny_is_a_finding(tmp_path, role, score):
    change = Change(tmp_path, role + _inline(GUARD, LOGS), role)

    finding = change.findings[INLINE]
    assert (finding["kind"], finding["change"]) == ("node", "removed")
    assert finding["score"] == score
    assert finding["reason"] == f"IAM policy removed: it held a Deny for {APP}"
    assert "denial_removed" in finding["signals"]
    assert change.blocks == (score == 6)


@pytest.mark.parametrize("role,score", [(PRIVILEGED, 7), (ORDINARY, 4)])
def test_detached_policy_with_a_deny_is_a_finding(tmp_path, role, score):
    policy = _managed(GUARD)
    change = Change(tmp_path, role + policy + GUARD_ATTACHED, role + policy)

    finding = change.findings[DETACHED]
    assert (finding["kind"], finding["change"]) == ("edge", "removed")
    assert finding["score"] == score
    assert finding["reason"] == f"IAM policy detached: it held a Deny for {APP}"
    assert change.blocks == (score == 7)


@pytest.mark.parametrize("role,score", [(PRIVILEGED, 6), (ORDINARY, 3)])
def test_deny_that_leaves_a_policy_that_stays_is_scored(tmp_path, role, score):
    change = Change(tmp_path, role + _inline(GUARD, LOGS), role + _inline(LOGS))

    finding = change.findings[INLINE]
    assert finding["change"] == "modified"
    assert finding["score"] == score
    assert "denial_removed" in finding["signals"]
    assert finding["reason"].endswith(", a Deny is gone")


def test_policy_that_is_deleted_with_its_attachment_is_one_finding(tmp_path):
    change = Change(tmp_path, PRIVILEGED + _managed(GUARD) + GUARD_ATTACHED, PRIVILEGED)

    assert list(change.findings) == [MANAGED]
    assert change.score(MANAGED) == 6


def test_policy_that_could_not_be_read_is_a_finding_when_it_goes(tmp_path):
    change = Change(
        tmp_path, PRIVILEGED + _inline(document='file("guard.json")'), PRIVILEGED
    )

    assert change.score(INLINE) == 6
    assert change.findings[INLINE]["reason"] == (
        f"IAM policy removed: its statements were not read, and {APP} had it"
    )


def test_removed_policy_of_allow_statements_is_no_finding(tmp_path):
    policy = _managed(LOGS) + GUARD_ATTACHED
    change = Change(tmp_path, PRIVILEGED + policy + _inline(LOGS), PRIVILEGED)

    assert change.findings == {}


def test_statement_that_is_no_list_is_read(tmp_path):
    single = "jsonencode({ Statement = %s })"
    change = Change(
        tmp_path,
        PRIVILEGED
        + _inline(document=single % GUARD)
        + _inline(document=single % LOGS, label="logs"),
        PRIVILEGED,
    )

    assert list(change.findings) == [INLINE]


def test_detached_policy_of_allow_statements_is_no_finding(tmp_path):
    policy = _managed(LOGS)
    change = Change(tmp_path, PRIVILEGED + policy + GUARD_ATTACHED, PRIVILEGED + policy)

    assert change.findings == {}


def test_role_that_goes_with_its_policies_is_no_finding(tmp_path):
    change = Change(
        tmp_path,
        PRIVILEGED + _inline(GUARD, label="own") + _managed(GUARD) + GUARD_ATTACHED,
        _managed(GUARD),
    )

    assert change.findings == {}


def test_policy_without_a_holder_is_a_finding_without_a_privilege(tmp_path):
    change = Change(tmp_path, PRIVILEGED + _managed(GUARD), PRIVILEGED)

    assert change.score(MANAGED) == 3
    assert change.findings[MANAGED]["reason"] == "IAM policy removed: it held a Deny"


def test_policy_that_was_read_is_kept_by_one_with_the_same_unread_document(tmp_path):
    unread = 'file("guard.json")'
    change = Change(
        tmp_path,
        PRIVILEGED + _inline(document=unread),
        PRIVILEGED + _inline(document=unread, label="moved"),
    )

    assert INLINE not in change.findings


def test_policy_that_could_not_be_read_before_lost_nothing_that_is_known(tmp_path):
    change = Change(
        tmp_path,
        PRIVILEGED + _inline(document='file("guard.json")'),
        PRIVILEGED + _inline(LOGS),
    )

    assert "denial_removed" not in change.findings[INLINE]["signals"]


def test_deny_of_a_trust_policy_is_not_one_of_a_policy(tmp_path):
    """It says who may assume the role, and goes with the role."""
    deny = '{ Effect = "Deny", Action = "sts:AssumeRole", Principal = "*" }'
    guarded = _role(ONE, deny) + _role(ONE, deny, name="other")
    change = Change(tmp_path, guarded, _role(ONE))

    assert list(change.findings) == [APP]
    assert "denial_removed" not in change.findings[APP]["signals"]


BROADER = GUARD.replace('"iam:*"', '"iam:*", "sts:*"')
SAME_WITH_SID = GUARD.replace("{ Effect", '{ Sid = "Guard", Effect')


@pytest.mark.parametrize(
    "statement", [GUARD, BROADER, SAME_WITH_SID], ids=["same", "broader", "renamed"]
)
def test_deny_that_another_policy_of_the_role_holds_is_not_gone(tmp_path, statement):
    change = Change(
        tmp_path,
        PRIVILEGED + _inline(GUARD),
        PRIVILEGED + _inline(statement, label="moved"),
    )

    assert list(change.findings) == [
        f"{APP}->boundary:iam_policy_inline:moved:crosses_boundary",
        "boundary:iam_policy_inline:moved",
    ]
    assert not change.blocks


def test_deny_that_moves_to_another_policy_of_the_role_is_not_gone(tmp_path):
    change = Change(
        tmp_path,
        PRIVILEGED + _inline(GUARD, LOGS),
        PRIVILEGED + _inline(LOGS) + _inline(GUARD, label="moved"),
    )

    assert "denial_removed" not in change.findings[INLINE]["signals"]


def test_detached_policy_whose_deny_another_one_holds_is_no_finding(tmp_path):
    policy = _managed(GUARD) + _inline(GUARD, label="own")
    change = Change(tmp_path, PRIVILEGED + policy + GUARD_ATTACHED, PRIVILEGED + policy)

    assert change.findings == {}


def test_deny_that_stays_in_a_policy_without_a_holder_is_not_gone(tmp_path):
    change = Change(tmp_path, _managed(GUARD), _managed(GUARD, LOGS))

    assert "denial_removed" not in change.findings[MANAGED]["signals"]


NARROWER = GUARD.replace(', "organizations:*"', "")
CONDITIONAL = GUARD.replace(
    " }", ', Condition = { Bool = { "aws:MultiFactorAuthPresent" = "false" } } }'
)


@pytest.mark.parametrize(
    "statement", [NARROWER, CONDITIONAL], ids=["less", "condition"]
)
def test_deny_that_covers_less_elsewhere_is_gone(tmp_path, statement):
    change = Change(
        tmp_path,
        PRIVILEGED + _inline(GUARD),
        PRIVILEGED + _inline(statement, label="moved"),
    )

    assert change.score(INLINE) == 6


def test_deny_that_only_another_role_holds_is_gone(tmp_path):
    other = _role(ONE, name="other") + _managed(GUARD, label="kept")
    other += _attach("policy_arn = aws_iam_policy.kept.arn", "kept", "other")
    change = Change(tmp_path, PRIVILEGED + other + _inline(GUARD), PRIVILEGED + other)

    assert change.score(INLINE) == 6


REFERS = GUARD.replace('"*" }', '"${aws_s3_bucket.x.arn}/*" }')


LIKE = GUARD.replace(" }", ', Condition = { StringLike = { "aws:x" = "%s" } } }')


def test_deny_with_a_reference_that_stays_is_not_gone(tmp_path):
    change = Change(
        tmp_path,
        PRIVILEGED + _inline(REFERS),
        PRIVILEGED + _inline(REFERS, LOGS),
    )

    assert change.score(INLINE) == 3
    assert "denial_removed" not in change.findings[INLINE]["signals"]


@pytest.mark.parametrize(
    "before,after,gone",
    [
        # Everything is denied, whatever the reference stands for.
        (REFERS, GUARD, False),
        # What a pattern with a reference covers is not known.
        ("arn:aws:s3:::a/b/*", "arn:aws:s3:::a/${var.x}*", True),
        ("arn:aws:s3:::a/${var.x}/b", "arn:aws:s3:::a/${var.x}*", True),
        (LIKE % "a/b", LIKE % "a/*", False),
        (LIKE % "a/${var.x}/b", LIKE % "a/${var.x}*", True),
        (GUARD, GUARD.replace("Deny", "deny"), True),
    ],
)
def test_deny_with_a_reference_is_kept_by_what_is_known(tmp_path, before, after, gone):
    before, after = (
        text if "Effect" in text else GUARD.replace('"*" }', f'"{text}" }}')
        for text in (before, after)
    )
    change = Change(tmp_path, PRIVILEGED + _inline(before), PRIVILEGED + _inline(after))

    assert ("denial_removed" in change.findings[INLINE]["signals"]) is gone


def test_exception_accepts_a_detached_policy(tmp_path):
    policy = _managed(GUARD)
    change = Change(tmp_path, PRIVILEGED + policy + GUARD_ATTACHED, PRIVILEGED + policy)
    rules = tmp_path / "policy.yaml"
    rules.write_text(
        f"""
rules:
  - type: block_severity_at_or_above
    severity: high
exceptions:
  - from_node: "{APP}"
    to_node: "{MANAGED}"
    type: crosses_boundary
    reason: replaced by a service control policy
""",
        encoding="utf-8",
    )

    found = []
    assert not check_policy(change.diff, str(rules), change.risk, exceptions=found)
    assert [item["status"] for item in found] == ["applied"]
