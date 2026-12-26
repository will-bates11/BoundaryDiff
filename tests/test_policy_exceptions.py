"""Reviewed exceptions in a YAML policy.

An exception names one relationship or one node and says why it is
accepted. While it applies, no rule evaluates what it names, and the
report says that it was applied.
"""

import datetime
import re
import textwrap
import warnings
from pathlib import Path

import pytest
from typer.testing import CliRunner

from boundarydiff.cli import app
from boundarydiff.diff.diff import Diff
from boundarydiff.model.boundary import (
    BoundaryGraph,
    Edge,
    EdgeType,
    Exposure,
    ExposureState,
    Node,
    NodeType,
)
from boundarydiff.model.coverage import CoverageGap, ScanCoverage
from boundarydiff.model.generator import Generator
from boundarydiff.policy.policy import check_policy
from boundarydiff.render.json import render_json

TODAY = datetime.date(2027, 3, 15)
PUBLIC = Exposure(ExposureState.PUBLIC, "ALB ingress scheme internet-facing")
UNKNOWN = Exposure(ExposureState.UNKNOWN, "Ingress controller not established")
SITE_HOST = Node("endpoint:www.example.com", NodeType.ENDPOINT, "www.example.com")
ADMIN_HOST = Node("endpoint:admin.example.com", NodeType.ENDPOINT, "admin.example.com")
SITE = Node("workload:web:site", NodeType.WORKLOAD, "site")
ADMIN = Node("workload:web:admin", NodeType.WORKLOAD, "admin")
SITE_INGRESS = Edge(
    SITE_HOST.id, SITE.id, EdgeType.CALLS, [], reason="Ingress /", exposure=PUBLIC
)
ADMIN_INGRESS = Edge(
    ADMIN_HOST.id, ADMIN.id, EdgeType.CALLS, [], reason="Ingress /", exposure=PUBLIC
)
RULES = """\
rules:
  - type: no_new_public_ingress
"""
SITE_EXCEPTION = """\
  - from_node: endpoint:www.example.com
    to_node: workload:web:site
    type: calls
    reason: Public website, reviewed in SEC-123
"""
HOST_EXCEPTION = """\
  - node: endpoint:www.example.com
    reason: Hostname of the public website
"""


def diff_of(edges=(), nodes=(), removed_edges=(), removed_nodes=()):
    return Diff(list(nodes), list(removed_nodes), list(edges), list(removed_edges))


def decide(tmp_path, policy, diff, today=TODAY):
    """The violations, the warnings and the exceptions of one decision."""
    path = tmp_path / "policy.yaml"
    path.write_text(textwrap.dedent(policy), encoding="utf-8")
    notices, exceptions = [], []
    with warnings.catch_warnings():
        # A rule that warns also collects the warning in notices.
        warnings.simplefilter("ignore")
        violations = check_policy(
            diff, str(path), notices=notices, exceptions=exceptions, today=today
        )
    return violations, notices, exceptions


def messages(violations):
    return [item["message"] for item in violations]


# The acceptance criteria.


def test_exception_allows_one_relationship_and_a_second_is_still_blocked(tmp_path):
    diff = diff_of([SITE_INGRESS, ADMIN_INGRESS])
    blocked, _, none = decide(tmp_path, RULES, diff)
    assert messages(blocked) == [
        "New public ingress: endpoint:www.example.com -> workload:web:site",
        "New public ingress: endpoint:admin.example.com -> workload:web:admin",
    ]
    assert none == []

    violations, _, exceptions = decide(
        tmp_path, RULES + "exceptions:\n" + SITE_EXCEPTION, diff
    )
    assert messages(violations) == [
        "New public ingress: endpoint:admin.example.com -> workload:web:admin"
    ]
    assert exceptions == [
        {
            "status": "applied",
            "kind": "relationship",
            "subject": "endpoint:www.example.com -> workload:web:site (calls)",
            "reason": "Public website, reviewed in SEC-123",
            "expires": None,
        }
    ]


@pytest.mark.parametrize(
    "expires,today,applies",
    [
        ("2027-03-16", TODAY, True),
        # An exception applies through the day it names.
        ("2027-03-15", TODAY, True),
        ("2027-03-14", TODAY, False),
        ("2026-12-31", TODAY, False),
        ("2027-03-15", datetime.date(2027, 3, 16), False),
        ("2027-03-15", datetime.date(2028, 1, 1), False),
        ("2027-12-31", datetime.date(2027, 12, 31), True),
    ],
)
@pytest.mark.parametrize("quote", ["", '"'])
def test_expired_exception_blocks_again(tmp_path, expires, today, applies, quote):
    policy = (
        RULES
        + "exceptions:\n"
        + SITE_EXCEPTION
        + f"    expires: {quote}{expires}{quote}\n"
    )
    violations, _, exceptions = decide(tmp_path, policy, diff_of([SITE_INGRESS]), today)
    assert bool(violations) is not applies
    assert exceptions == [
        {
            "status": "applied" if applies else "expired",
            "kind": "relationship",
            "subject": "endpoint:www.example.com -> workload:web:site (calls)",
            "reason": "Public website, reviewed in SEC-123",
            "expires": expires,
        }
    ]
    if not applies:
        assert messages(violations) == [
            "New public ingress: endpoint:www.example.com -> workload:web:site"
        ]


@pytest.mark.parametrize(
    "extra",
    [
        "    approved_by: ann\n",
        "    severity: low\n",
        "    expire: 2027-06-30\n",
        "    description: The website\n",
        "    rule: no_new_public_ingress\n",
        "    reason_code: 1\n",
    ],
)
@pytest.mark.parametrize("entry", [SITE_EXCEPTION, HOST_EXCEPTION])
def test_unknown_field_in_an_exception_is_rejected(tmp_path, entry, extra):
    with pytest.raises(ValueError, match="Exception 1 has unknown settings"):
        decide(tmp_path, RULES + "exceptions:\n" + entry + extra, diff_of())


# What an exception covers.


def test_exception_without_an_expiry_applies_on_any_day(tmp_path):
    policy = RULES + "exceptions:\n" + SITE_EXCEPTION
    for today in (datetime.date(2000, 1, 1), datetime.date(9999, 12, 31), None):
        assert decide(tmp_path, policy, diff_of([SITE_INGRESS]), today)[0] == []


def test_the_day_is_today_when_none_is_given(tmp_path):
    policy = RULES + "exceptions:\n" + SITE_EXCEPTION
    past = decide(
        tmp_path, policy + "    expires: 2000-01-01\n", diff_of([SITE_INGRESS]), None
    )
    future = decide(
        tmp_path, policy + "    expires: 9999-12-31\n", diff_of([SITE_INGRESS]), None
    )
    assert past[2][0]["status"] == "expired" and past[0]
    assert future[2][0]["status"] == "applied" and not future[0]


def test_the_day_is_the_day_in_utc(tmp_path, monkeypatch):
    class Clock(datetime.datetime):
        """Half past midnight in UTC, and the evening before further west."""

        @classmethod
        def now(cls, tz=None):
            if tz is datetime.timezone.utc:
                return cls(2027, 3, 16, 0, 30, tzinfo=tz)
            return cls(2027, 3, 15, 19, 30)

    monkeypatch.setattr(datetime, "datetime", Clock)
    policy = RULES + "exceptions:\n" + SITE_EXCEPTION
    last = decide(
        tmp_path, policy + "    expires: 2027-03-15\n", diff_of([SITE_INGRESS]), None
    )
    assert last[2][0]["status"] == "expired" and last[0]
    next_day = decide(
        tmp_path, policy + "    expires: 2027-03-16\n", diff_of([SITE_INGRESS]), None
    )
    assert next_day[2][0]["status"] == "applied" and not next_day[0]


@pytest.mark.parametrize(
    "entry",
    [
        # Another type, the other direction, and IDs that only resemble it.
        SITE_EXCEPTION.replace("type: calls", "type: crosses_boundary"),
        "  - from_node: workload:web:site\n    to_node: endpoint:www.example.com\n"
        "    type: calls\n    reason: x\n",
        SITE_EXCEPTION.replace("workload:web:site", "workload:web:sit"),
        SITE_EXCEPTION.replace("workload:web:site", "workload:web:site2"),
        SITE_EXCEPTION.replace("endpoint:www.example.com", "endpoint:WWW.example.com"),
        SITE_EXCEPTION.replace("endpoint:www.example.com", "endpoint:*"),
        SITE_EXCEPTION.replace("workload:web:site", "workload:web:.*"),
        # A node entry is no relationship entry.
        HOST_EXCEPTION,
        "  - node: workload:web:site\n    reason: x\n",
    ],
)
def test_exception_covers_the_exact_relationship_only(tmp_path, entry):
    violations, _, exceptions = decide(
        tmp_path, RULES + "exceptions:\n" + entry, diff_of([SITE_INGRESS])
    )
    assert messages(violations) == [
        "New public ingress: endpoint:www.example.com -> workload:web:site"
    ]
    assert exceptions == []


def test_exception_covers_every_added_relationship_between_its_nodes(tmp_path):
    # A relationship that differs is removed and added again, and two rules
    # of one Ingress are two relationships of one type between two nodes.
    other = Edge(
        SITE_HOST.id,
        SITE.id,
        EdgeType.CALLS,
        [],
        reason="Ingress /api",
        exposure=PUBLIC,
    )
    before = Edge(
        SITE_HOST.id,
        SITE.id,
        EdgeType.CALLS,
        [],
        reason="Ingress /old",
        exposure=PUBLIC,
    )
    diff = diff_of([SITE_INGRESS, other], removed_edges=[before])
    assert len(decide(tmp_path, RULES, diff)[0]) == 2
    violations, _, exceptions = decide(
        tmp_path, RULES + "exceptions:\n" + SITE_EXCEPTION, diff
    )
    assert violations == []
    assert len(exceptions) == 1


@pytest.mark.parametrize("handling", ["block", "warn"])
def test_exception_covers_a_relationship_of_unknown_exposure(tmp_path, handling):
    edge = Edge(SITE_HOST.id, SITE.id, EdgeType.CALLS, [], exposure=UNKNOWN)
    rules = (
        f"rules:\n  - type: no_new_public_ingress\n    unknown_exposure: {handling}\n"
    )
    violations, notices, _ = decide(tmp_path, rules, diff_of([edge]))
    assert bool(violations) is (handling == "block")
    assert bool(notices) is (handling == "warn")
    violations, notices, exceptions = decide(
        tmp_path, rules + "exceptions:\n" + SITE_EXCEPTION, diff_of([edge])
    )
    assert violations == [] and notices == []
    assert [item["status"] for item in exceptions] == ["applied"]


SCORE_RULES = [
    ("  - type: max_total_risk_score\n    threshold: 0\n", "Total risk score"),
    (
        "  - type: block_severity_at_or_above\n    severity: high\n",
        "Detected 1 findings",
    ),
    (
        "  - type: max_findings_at_or_above\n    count: 0\n    severity: high\n",
        "Findings at or above 'high' are 1",
    ),
]


@pytest.mark.parametrize("rule,message", SCORE_RULES)
def test_finding_of_an_excepted_relationship_is_not_counted(tmp_path, rule, message):
    diff = diff_of([SITE_INGRESS])
    (blocked,) = decide(tmp_path, "rules:\n" + rule, diff)[0]
    assert message in blocked["message"]
    violations, _, exceptions = decide(
        tmp_path, "rules:\n" + rule + "exceptions:\n" + SITE_EXCEPTION, diff
    )
    assert violations == []
    assert [item["status"] for item in exceptions] == ["applied"]


@pytest.mark.parametrize("rule,message", SCORE_RULES)
def test_finding_of_an_excepted_node_is_not_counted(tmp_path, rule, message):
    # The host of a public ingress is a finding of its own, and it is high
    # because the ingress is public. The relationship is excepted throughout.
    diff = diff_of([SITE_INGRESS], [SITE_HOST])
    relationship = "rules:\n" + rule + "exceptions:\n" + SITE_EXCEPTION
    (blocked,) = decide(tmp_path, relationship, diff)[0]
    assert message in blocked["message"]
    assert [item["id"] for item in blocked["context"]["findings"]] == [SITE_HOST.id]
    violations, _, exceptions = decide(tmp_path, relationship + HOST_EXCEPTION, diff)
    assert violations == []
    assert exceptions[1] == {
        "status": "applied",
        "kind": "node",
        "subject": "endpoint:www.example.com",
        "reason": "Hostname of the public website",
        "expires": None,
    }
    assert len(exceptions) == 2


def test_relationship_and_node_are_excepted_apart(tmp_path):
    diff = diff_of([SITE_INGRESS], [SITE_HOST])
    rules = (
        "rules:\n  - type: max_findings_at_or_above\n    count: 0\n    severity: high\n"
    )
    counts = {
        "": 2,
        "exceptions:\n" + SITE_EXCEPTION: 1,
        "exceptions:\n" + HOST_EXCEPTION: 1,
    }
    for exceptions, count in counts.items():
        (violation,) = decide(tmp_path, rules + exceptions, diff)[0]
        assert violation["context"]["count"] == count
    assert (
        decide(
            tmp_path, rules + "exceptions:\n" + SITE_EXCEPTION + HOST_EXCEPTION, diff
        )[0]
        == []
    )


def test_finding_of_another_type_between_the_same_nodes_is_counted(tmp_path):
    crossing = Edge(
        SITE_HOST.id, SITE.id, EdgeType.CROSSES_BOUNDARY, [], exposure=PUBLIC
    )
    rules = (
        "rules:\n  - type: max_findings_at_or_above\n    count: 0\n    severity: low\n"
    )
    diff = diff_of([SITE_INGRESS, crossing])
    (before,) = decide(tmp_path, rules, diff)[0]
    assert before["context"]["count"] == 2
    (after,) = decide(tmp_path, rules + "exceptions:\n" + SITE_EXCEPTION, diff)[0]
    assert [item["id"] for item in after["context"]["findings"]] == [
        "endpoint:www.example.com->workload:web:site:crosses_boundary"
    ]
    # The other rule reads the relationship itself and agrees.
    violations, _, _ = decide(tmp_path, RULES + "exceptions:\n" + SITE_EXCEPTION, diff)
    assert messages(violations) == [
        "New public ingress: endpoint:www.example.com -> workload:web:site"
    ]


def test_total_score_counts_what_is_not_excepted(tmp_path):
    diff = diff_of([SITE_INGRESS, ADMIN_INGRESS])
    rules = "rules:\n  - type: max_total_risk_score\n    threshold: 5\n"
    (before,) = decide(tmp_path, rules, diff)[0]
    assert before["message"] == "Total risk score 12 exceeds threshold 5"
    (after,) = decide(tmp_path, rules + "exceptions:\n" + SITE_EXCEPTION, diff)[0]
    assert after["message"] == "Total risk score 6 exceeds threshold 5"
    assert after["score"] == 6
    assert [item["id"] for item in after["context"]["findings"]] == [
        "endpoint:admin.example.com->workload:web:admin:calls"
    ]


def test_excepted_node_is_not_held_to_network_isolation(tmp_path):
    open_workload = Node(
        "workload:web:site",
        NodeType.WORKLOAD,
        "site",
        {"network_isolation": {"ingress": "unrestricted", "egress": "unrestricted"}},
    )
    rules = "rules:\n  - type: require_network_isolation\n"
    (blocked,) = decide(tmp_path, rules, diff_of([], [open_workload]))[0]
    assert "Workload without NetworkPolicy isolation" in blocked["message"]
    excepted = (
        rules
        + "exceptions:\n  - node: workload:web:site\n    reason: Ingress controller\n"
    )
    violations, _, exceptions = decide(tmp_path, excepted, diff_of([], [open_workload]))
    assert violations == []
    assert [item["subject"] for item in exceptions] == ["workload:web:site"]
    # A relationship entry does not name the workload.
    other = rules + "exceptions:\n" + SITE_EXCEPTION
    assert len(decide(tmp_path, other, diff_of([], [open_workload]))[0]) == 1


def test_exceptions_do_not_reach_the_rules_about_the_scans(tmp_path):
    gap = CoverageGap("k8s.ingress_exposure_unknown", "k8s.yaml", "site", "Unknown")
    diff = Diff(
        [SITE_HOST],
        [],
        [SITE_INGRESS],
        [],
        ScanCoverage.collect(["k8s.yaml"], [gap]),
        ScanCoverage.collect(["k8s.yaml"], []),
        Generator("boundarydiff", "0.0.1"),
        None,
    )
    rules = (
        "rules:\n  - type: require_complete_coverage\n  - type: require_same_version\n"
    )
    policy = rules + "exceptions:\n" + SITE_EXCEPTION + HOST_EXCEPTION
    assert len(decide(tmp_path, policy, diff)[0]) == 2
    assert len(decide(tmp_path, rules, diff)[0]) == 2


def test_only_exceptions_that_meet_the_diff_are_reported(tmp_path):
    policy = (
        RULES
        + "exceptions:\n"
        + SITE_EXCEPTION
        + HOST_EXCEPTION
        + "  - node: workload:web:other\n    reason: Not in this diff\n"
        + "  - node: workload:web:gone\n    reason: Old\n    expires: 2001-01-01\n"
    )
    _, _, exceptions = decide(tmp_path, policy, diff_of([SITE_INGRESS]))
    assert [item["subject"] for item in exceptions] == [
        "endpoint:www.example.com -> workload:web:site (calls)"
    ]
    # A removal is not something a rule evaluates.
    _, _, exceptions = decide(
        tmp_path,
        policy,
        diff_of(removed_edges=[SITE_INGRESS], removed_nodes=[SITE_HOST]),
    )
    assert exceptions == []


def test_expired_node_exception_is_reported_and_counts_again(tmp_path):
    rules = "rules:\n  - type: block_severity_at_or_above\n    severity: medium\n"
    policy = rules + "exceptions:\n" + HOST_EXCEPTION + "    expires: 2027-01-31\n"
    violations, _, exceptions = decide(tmp_path, policy, diff_of([], [SITE_HOST]))
    assert len(violations) == 1
    assert exceptions == [
        {
            "status": "expired",
            "kind": "node",
            "subject": "endpoint:www.example.com",
            "reason": "Hostname of the public website",
            "expires": "2027-01-31",
        }
    ]


def test_policy_without_exceptions_decides_as_before(tmp_path):
    diff = diff_of([SITE_INGRESS, ADMIN_INGRESS], [SITE_HOST])
    rules = RULES + "  - type: max_total_risk_score\n    threshold: 1\n"
    plain = decide(tmp_path, rules, diff)
    empty = decide(tmp_path, rules + "exceptions: []\n", diff)
    assert plain == empty
    assert len(plain[0]) == 3 and plain[2] == []


def test_reason_is_reported_on_one_line(tmp_path):
    entry = (
        "  - node: endpoint:www.example.com\n"
        "    reason: |\n      Public website.\n\n      Reviewed   in SEC-123.\n"
    )
    _, _, exceptions = decide(
        tmp_path, RULES + "exceptions:\n" + entry, diff_of([], [SITE_HOST])
    )
    assert exceptions[0]["reason"] == "Public website. Reviewed in SEC-123."


# What the policy reader refuses.


@pytest.mark.parametrize(
    "exceptions,error",
    [
        ("exceptions: {}\n", "Policy exceptions must be a list"),
        ("exceptions: none\n", "Policy exceptions must be a list"),
        ("exceptions:\n", "Policy exceptions must be a list"),
        ("exceptions:\n  - endpoint:public\n", "Exception 1 must be a mapping"),
        ("exceptions:\n  - [a, b]\n", "Exception 1 must be a mapping"),
        (
            "exceptions:\n" + HOST_EXCEPTION + "  - reason: x\n",
            "Exception 2 must name a node, or a relationship",
        ),
        (
            "exceptions:\n" + SITE_EXCEPTION + "    node: workload:web:site\n",
            "Exception 1 must name a node, or a relationship",
        ),
        (
            "exceptions:\n  - from_node: a\n    to_node: b\n    reason: x\n",
            "Exception 1 must name a node, or a relationship",
        ),
        (
            "exceptions:\n  - from_node: a\n    type: calls\n    reason: x\n",
            "Exception 1 must name a node, or a relationship",
        ),
        (
            "exceptions:\n  - to_node: b\n    type: calls\n    reason: x\n",
            "Exception 1 must name a node, or a relationship",
        ),
        (
            "exceptions:\n  - node: a\n    type: calls\n    reason: x\n",
            "Exception 1 must name a node, or a relationship",
        ),
        ("exceptions:\n  - node: workload:a\n", "Exception 1 requires a reason"),
        (
            "exceptions:\n  - node: workload:a\n    reason: ''\n",
            "Exception 1 requires a reason",
        ),
        (
            "exceptions:\n  - node: workload:a\n    reason: '  '\n",
            "Exception 1 requires a reason",
        ),
        (
            "exceptions:\n  - node: workload:a\n    reason: 7\n",
            "Exception 1 requires a reason",
        ),
        (
            "exceptions:\n  - node: workload:a\n    reason: [x]\n",
            "Exception 1 requires a reason",
        ),
        (
            "exceptions:\n  - node: workload:a\n    reason:\n",
            "Exception 1 requires a reason",
        ),
        (
            "exceptions:\n  - node: ''\n    reason: x\n",
            "Exception 1 node must be nonempty text",
        ),
        (
            "exceptions:\n  - node: 7\n    reason: x\n",
            "Exception 1 node must be nonempty text",
        ),
        (
            "exceptions:\n  - node: [a]\n    reason: x\n",
            "Exception 1 node must be nonempty text",
        ),
        (
            "exceptions:\n  - node:\n    reason: x\n",
            "Exception 1 node must be nonempty text",
        ),
        (
            "exceptions:\n  - from_node: ''\n    to_node: b\n    type: calls\n    reason: x\n",
            "Exception 1 from_node must be nonempty text",
        ),
        (
            "exceptions:\n  - from_node: a\n    to_node: 3\n    type: calls\n    reason: x\n",
            "Exception 1 to_node must be nonempty text",
        ),
        (
            "exceptions:\n  - from_node: a\n    to_node: b\n    type: talks\n    reason: x\n",
            "Exception 1 includes an unsupported edge type",
        ),
        (
            "exceptions:\n  - from_node: a\n    to_node: b\n    type: [calls]\n    reason: x\n",
            "Exception 1 includes an unsupported edge type",
        ),
        (
            "exceptions:\n  - from_node: a\n    to_node: b\n    type: CALLS\n    reason: x\n",
            "Exception 1 includes an unsupported edge type",
        ),
        (
            "exceptions:\n" + HOST_EXCEPTION + HOST_EXCEPTION,
            "Exception 2 repeats exception 1",
        ),
        (
            "exceptions:\n" + SITE_EXCEPTION + HOST_EXCEPTION + SITE_EXCEPTION,
            "Exception 3 repeats exception 1",
        ),
        (
            "exceptions:\n"
            + HOST_EXCEPTION
            + HOST_EXCEPTION.replace("Hostname", "Other"),
            "Exception 2 repeats exception 1",
        ),
    ],
)
def test_malformed_exceptions_are_rejected(tmp_path, exceptions, error):
    with pytest.raises(ValueError, match=error):
        decide(tmp_path, RULES + exceptions, diff_of([SITE_INGRESS]))


@pytest.mark.parametrize(
    "expires",
    [
        "tomorrow",
        "2027-6-30",
        "20270630",
        "2027-02-30",
        "2027-13-01",
        "30-06-2027",
        "2027-06-30T00:00:00Z",
        "2027-06-30 12:00:00",
        "'2027-06-30T00:00:00'",
        "' 2027-06-30'",
        "2027",
        "true",
        "[2027-06-30]",
        "''",
        "",
        "2027-W26-3",
    ],
)
def test_expiry_that_is_not_a_date_is_rejected(tmp_path, expires):
    policy = RULES + "exceptions:\n" + HOST_EXCEPTION + f"    expires: {expires}\n"
    with pytest.raises(ValueError, match="Exception 1 expires must be a date"):
        decide(tmp_path, policy, diff_of())


@pytest.mark.parametrize(
    "policy,error",
    [
        (
            "exceptions:\n" + HOST_EXCEPTION,
            "Policy must be a mapping with a rules list",
        ),
        (
            RULES + "exception:\n" + HOST_EXCEPTION,
            "Policy must be a mapping with a rules list",
        ),
        (
            RULES + "allow:\n" + HOST_EXCEPTION,
            "Policy must be a mapping with a rules list",
        ),
        (
            RULES + "exceptions:\n" + HOST_EXCEPTION + "exceptions: []\n",
            "Policy mappings require unique string keys",
        ),
        (
            RULES + "exceptions:\n" + HOST_EXCEPTION + "    reason: again\n",
            "Policy mappings require unique string keys",
        ),
    ],
)
def test_policy_shape_is_still_checked(tmp_path, policy, error):
    with pytest.raises(ValueError, match=error):
        decide(tmp_path, policy, diff_of())


def test_exceptions_on_a_rule_are_rejected(tmp_path):
    # Exceptions are for the whole policy. A rule does not take its own.
    policy = (
        RULES + "    exceptions:\n    " + HOST_EXCEPTION.replace("\n    ", "\n        ")
    )
    with pytest.raises(ValueError, match="Rule 1 has unknown settings"):
        decide(tmp_path, policy, diff_of())


# The command and its report.


@pytest.fixture
def scans(tmp_path):
    """A diff file of a change that adds the two public ingresses."""
    coverage = ScanCoverage.collect(["k8s.yaml"], [])
    base, head = tmp_path / "base", tmp_path / "head"
    base.mkdir()
    head.mkdir()
    nodes = [SITE, ADMIN]
    render_json(BoundaryGraph(nodes, [], "1.0", coverage), str(base))
    render_json(
        BoundaryGraph(
            nodes + [SITE_HOST, ADMIN_HOST],
            [SITE_INGRESS, ADMIN_INGRESS],
            "1.0",
            coverage,
        ),
        str(head),
    )
    out = tmp_path / "out"
    result = CliRunner().invoke(
        app, ["diff", "--base", str(base), "--head", str(head), "--out", str(out)]
    )
    assert result.exit_code == 0, result.output
    return out / "diff.json"


def run_policy(tmp_path, diff_file, policy):
    path = tmp_path / "policy.yaml"
    path.write_text(policy, encoding="utf-8")
    report = tmp_path / "policy.md"
    result = CliRunner().invoke(
        app,
        ["policy", "--diff", str(diff_file), "--policy", str(path)]
        + ["--report", str(report)],
    )
    return result, report.read_text(encoding="utf-8") if report.exists() else ""


ALL_FOUR = (
    "exceptions:\n"
    + SITE_EXCEPTION
    + "    expires: 9999-12-31\n"
    + HOST_EXCEPTION
    + "  - from_node: endpoint:admin.example.com\n    to_node: workload:web:admin\n"
    + "    type: calls\n    reason: Admin console behind SSO\n"
    + "  - node: endpoint:admin.example.com\n    reason: Hostname of the console\n"
)
STRICT = (
    RULES
    + "  - type: block_severity_at_or_above\n    severity: high\n"
    + "  - type: max_total_risk_score\n    threshold: 0\n"
)


def test_command_passes_and_says_which_exceptions_it_applied(tmp_path, scans):
    blocked, _ = run_policy(tmp_path, scans, STRICT)
    assert blocked.exit_code == 1
    result, report = run_policy(tmp_path, scans, STRICT + ALL_FOUR)
    assert result.exit_code == 0, result.output
    assert "No policy violations" in result.output
    assert (
        "Exception applied: endpoint:www.example.com -> workload:web:site (calls), "
        "expires 9999-12-31: Public website, reviewed in SEC-123"
    ) in result.output
    assert (
        "Exception applied: endpoint:admin.example.com: Hostname of the console"
        in result.output
    )
    assert result.output.count("Exception applied: ") == 4
    assert "Passed." in report
    assert "## Exceptions" in report
    assert report.count("- Applied: ") == 4
    assert "Public website, reviewed in SEC-123" in report
    assert "expires 9999-12-31" in report


def test_command_blocks_what_is_not_excepted_and_reports_both(tmp_path, scans):
    result, report = run_policy(
        tmp_path, scans, RULES + "exceptions:\n" + SITE_EXCEPTION
    )
    assert result.exit_code == 1
    assert "New public ingress: endpoint:admin.example.com -> workload:web:admin" in (
        result.output
    )
    assert "New public ingress: endpoint:www.example.com" not in result.output
    assert result.output.count("Exception applied: ") == 1
    assert "Blocked." in report and report.count("- Applied: ") == 1


def test_command_reports_an_expired_exception_and_blocks(tmp_path, scans):
    policy = RULES + "exceptions:\n" + SITE_EXCEPTION + "    expires: 2001-02-03\n"
    result, report = run_policy(tmp_path, scans, policy)
    assert result.exit_code == 1
    assert (
        "Exception expired on 2001-02-03, not applied: "
        "endpoint:www.example.com -> workload:web:site (calls)"
    ) in result.output
    assert "New public ingress: endpoint:www.example.com -> workload:web:site" in (
        result.output
    )
    assert "- Expired on 2001-02-03, not applied: " in report
    assert "- Applied: " not in report


def test_report_has_no_exceptions_section_without_any(tmp_path, scans):
    result, report = run_policy(tmp_path, scans, RULES)
    assert result.exit_code == 1
    assert "Exception" not in result.output
    assert "## Exceptions" not in report


def test_command_refuses_a_malformed_exception(tmp_path, scans):
    result, report = run_policy(
        tmp_path, scans, RULES + "exceptions:\n" + SITE_EXCEPTION + "    until: 2030\n"
    )
    assert result.exit_code == 1
    assert "Exception 1 has unknown settings" in result.output
    assert report == ""


def test_report_escapes_the_text_of_an_exception(tmp_path, scans):
    entry = (
        "  - node: endpoint:www.example.com\n"
        "    reason: 'See [the review](https://example.invalid) <b>now</b> | done'\n"
    )
    _, report = run_policy(tmp_path, scans, RULES + "exceptions:\n" + entry)
    line = next(line for line in report.splitlines() if line.startswith("- Applied: "))
    assert "\\[the review\\](https://example.invalid)" in line
    assert "&lt;b&gt;now&lt;/b&gt; \\| done" in line


def test_snapshots_and_exceptions_decide_together(tmp_path, scans):
    path = tmp_path / "policy.yaml"
    path.write_text(STRICT + ALL_FOUR, encoding="utf-8")
    result = CliRunner().invoke(
        app,
        ["policy", "--diff", str(scans), "--policy", str(path)]
        + ["--base-snapshot", str(tmp_path / "base" / "boundaries.json")]
        + ["--head-snapshot", str(tmp_path / "head" / "boundaries.json")],
    )
    assert result.exit_code == 0, result.output
    assert result.output.count("Exception applied: ") == 4


# The documentation.

ROOT = Path(__file__).parent.parent


def readme_example():
    section = (ROOT / "README.md").read_text(encoding="utf-8")
    section = section.split("\n### Exceptions\n", 1)[1]
    return re.search(r"```yaml\n(.*?)```", section, flags=re.DOTALL).group(1)


def test_readme_example_accepts_the_website_and_blocks_the_rest(tmp_path):
    website = diff_of([SITE_INGRESS], [SITE_HOST])
    last_day = datetime.date(2027, 6, 30)
    violations, _, exceptions = decide(tmp_path, readme_example(), website, last_day)
    assert violations == []
    assert [item["status"] for item in exceptions] == ["applied", "applied"]

    both = diff_of([SITE_INGRESS, ADMIN_INGRESS], [SITE_HOST, ADMIN_HOST])
    violations, _, _ = decide(tmp_path, readme_example(), both, last_day)
    assert messages(violations) == [
        "New public ingress: endpoint:admin.example.com -> workload:web:admin",
        "Detected 2 findings at or above severity 'high'",
    ]

    # The day after the one it names, the relationship is evaluated again.
    # The entry for the hostname has no expiry and still applies.
    violations, _, exceptions = decide(
        tmp_path, readme_example(), website, datetime.date(2027, 7, 1)
    )
    assert messages(violations) == [
        "New public ingress: endpoint:www.example.com -> workload:web:site",
        "Detected 1 findings at or above severity 'high'",
    ]
    assert [item["status"] for item in exceptions] == ["expired", "applied"]


def test_readme_is_right_about_the_first_entry_alone(tmp_path):
    example = readme_example()
    first = example[: example.index("  - node:")]
    assert first != example and "from_node" in first
    violations, _, _ = decide(
        tmp_path, first, diff_of([SITE_INGRESS], [SITE_HOST]), TODAY
    )
    (blocked,) = violations
    assert blocked["rule"] == "block_severity_at_or_above"
    assert [item["id"] for item in blocked["context"]["findings"]] == [SITE_HOST.id]


def test_commented_exceptions_of_the_example_policy_are_a_valid_policy(tmp_path):
    lines = (ROOT / "examples" / "policy.yaml").read_text(encoding="utf-8").splitlines()
    start = lines.index("# exceptions:")
    policy = "\n".join(
        lines[:start] + [line.removeprefix("# ") for line in lines[start:]]
    )
    violations, _, exceptions = decide(
        tmp_path, policy + "\n", diff_of([SITE_INGRESS], [SITE_HOST]), TODAY
    )
    assert violations == []
    assert len(exceptions) == 2


def test_rule_setting_written_as_a_date_is_text(tmp_path):
    # The policy reader keeps a date as the text that was written.
    policy = "rules:\n  - type: no_new_public_ingress\n    description: 2027-01-01\n"
    assert decide(tmp_path, policy, diff_of())[0] == []
