"""A policy exception for a reviewed file under an excluded path.

It names one file as the coverage of the head lists it. While it applies,
neither no_new_excluded_inputs nor the finding scan:excluded_inputs counts
that file.
"""

import datetime
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from boundarydiff.cli import app
from boundarydiff.diff.diff import Diff
from boundarydiff.diff.risk import assess_diff_risk
from boundarydiff.model.boundary import Node, NodeType
from boundarydiff.model.coverage import ScanCoverage
from boundarydiff.policy.policy import check_policy

ROOT = Path(__file__).resolve().parents[1]
TODAY = datetime.date(2027, 1, 15)
WEB = "chart/templates/web.yaml"
DB = "chart/templates/db.yaml"
NO_NEW = {"type": "no_new_excluded_inputs"}
COUNTING = [
    {"type": "max_total_risk_score", "threshold": 0},
    {"type": "block_severity_at_or_above", "severity": "medium"},
    {"type": "max_findings_at_or_above", "severity": "medium", "count": 0},
]


def reviewed(name=WEB, **fields):
    return {"excluded_input": name, "reason": "Reviewed in the chart move", **fields}


def moved(*names, removed=("web.yaml",), nodes=()):
    """A change that removes inputs while files appear in a chart."""
    coverage = [
        ScanCoverage.collect(
            inputs, (), excluded=("chart/templates",), excluded_inputs=files
        )
        for inputs, files in ((("app.yaml", *removed), ()), (("app.yaml",), names))
    ]
    return Diff(
        added_nodes=list(nodes),
        removed_nodes=[],
        added_edges=[],
        removed_edges=[],
        base_coverage=coverage[0],
        head_coverage=coverage[1],
    )


def decide(tmp_path, rules, exceptions, diff, today=TODAY):
    policy = tmp_path / "policy.yaml"
    policy.write_text(
        yaml.safe_dump({"rules": rules, "exceptions": exceptions}), encoding="utf-8"
    )
    used = []
    violations = check_policy(diff, str(policy), exceptions=used, today=today)
    return violations, used


def test_rule_passes_for_the_reviewed_file(tmp_path):
    violations, used = decide(tmp_path, [NO_NEW], [reviewed()], moved(WEB))

    assert violations == []
    assert used == [
        {
            "status": "applied",
            "kind": "excluded_input",
            "subject": WEB,
            "reason": "Reviewed in the chart move",
            "expires": None,
        }
    ]


def test_rule_still_blocks_another_new_file(tmp_path):
    (violation,), _ = decide(tmp_path, [NO_NEW], [reviewed()], moved(WEB, DB))

    assert violation["message"] == f"1 file is new under an excluded path: {DB}"
    assert violation["context"]["excluded_inputs"] == [DB]


@pytest.mark.parametrize("rule", COUNTING, ids=lambda rule: rule["type"])
def test_finding_is_not_counted_when_every_new_file_is_reviewed(tmp_path, rule):
    diff = moved(WEB, DB)

    assert decide(tmp_path, [rule], [reviewed(), reviewed(DB)], diff)[0] == []
    (violation,), _ = decide(tmp_path, [rule], [reviewed()], diff)
    assert violation["score"] == 5


def test_finding_that_is_left_names_what_was_not_reviewed(tmp_path):
    rule = {"type": "block_severity_at_or_above", "severity": "medium"}
    diff = moved(WEB, DB)
    report = assess_diff_risk(diff)
    (violation,), _ = decide(tmp_path, [rule], [reviewed()], diff)

    (finding,) = violation["context"]["findings"]
    assert finding["excluded_inputs"] == [DB]
    assert WEB not in finding["reason"]
    assert "excluded_inputs_added=1" in finding["signals"]
    # The report of the diff is about the change and not about the policy.
    assert assess_diff_risk(diff) == report


def test_other_findings_stay_counted(tmp_path):
    rule = {"type": "max_total_risk_score", "threshold": 0}
    diff = moved(WEB, nodes=[Node("workload:shop:x", NodeType.WORKLOAD, "x")])
    (violation,), _ = decide(tmp_path, [rule], [reviewed()], diff)

    assert violation["score"] == 1


@pytest.mark.parametrize(
    ("today", "status", "blocked"),
    [
        (datetime.date(2027, 3, 31), "applied", False),
        (datetime.date(2027, 4, 1), "expired", True),
    ],
)
def test_expiry(tmp_path, today, status, blocked):
    violations, used = decide(
        tmp_path,
        [NO_NEW, *COUNTING],
        [reviewed(expires="2027-03-31")],
        moved(WEB),
        today,
    )

    assert [item["status"] for item in used] == [status]
    assert len(violations) == (4 if blocked else 0)


@pytest.mark.parametrize(
    "name",
    [
        DB,
        "chart/templates",
        "chart/templates/*",
        "chart/templates/WEB.yaml",
        "./chart/templates/web.yaml",
        "chart\\templates\\web.yaml",
        "web.yaml",
    ],
)
def test_name_is_compared_as_written(tmp_path, name):
    violations, used = decide(tmp_path, [NO_NEW], [reviewed(name)], moved(WEB))

    assert len(violations) == 1
    assert used == []


def test_file_that_is_not_new_is_not_reported(tmp_path):
    diff = moved(WEB)
    diff.base_coverage = diff.head_coverage

    assert decide(tmp_path, [NO_NEW], [reviewed()], diff) == ([], [])


def test_side_that_records_no_files_blocks_in_any_case(tmp_path):
    diff = moved(WEB)
    diff.base_coverage = ScanCoverage.collect(
        ("app.yaml",), (), excluded=("chart/templates",), excluded_inputs=None
    )
    violations, used = decide(tmp_path, [NO_NEW], [reviewed()], diff)

    assert len(violations) == 1
    assert used == []


def test_exception_for_a_node_of_the_same_name_is_another_thing(tmp_path):
    node = {"node": WEB, "reason": "A node"}
    violations, _ = decide(tmp_path, [NO_NEW], [node, reviewed()], moved(WEB))
    assert violations == []
    violations, _ = decide(tmp_path, [NO_NEW], [node], moved(WEB))
    assert len(violations) == 1


@pytest.mark.parametrize(
    ("entries", "error"),
    [
        ([reviewed(), reviewed()], "Exception 2 repeats exception 1"),
        ([reviewed(node="x")], "Exception 1 must name a node, or a relationship"),
        ([reviewed(type="calls")], "Exception 1 must name a node, or a relationship"),
        ([reviewed("")], "Exception 1 excluded_input must be nonempty text"),
        ([reviewed(["a"])], "Exception 1 excluded_input must be nonempty text"),
        ([{"excluded_input": WEB}], "Exception 1 requires a reason"),
        ([reviewed(expires="soon")], "Exception 1 expires must be a date"),
    ],
)
def test_malformed_exception_is_rejected(tmp_path, entries, error):
    with pytest.raises(ValueError, match=error):
        decide(tmp_path, [NO_NEW], entries, moved(WEB))


def test_commands_pass_and_report_the_exception(tmp_path):
    """The change of the README: a manifest becomes a template of a chart."""
    service = (
        "apiVersion: v1\nkind: Service\nmetadata: {name: web, namespace: shop}\n"
        "spec: {ports: [{port: 80}]}\n"
    )
    for side, name, text in (
        ("base", "web.yaml", service),
        ("head", WEB, "kind: Service\nmetadata:\n  name: {{ .Release.Name }}\n"),
    ):
        target = tmp_path / side / name
        target.parent.mkdir(parents=True)
        target.write_text(text, encoding="utf-8")

    def run(*arguments):
        return CliRunner().invoke(app, [str(item) for item in arguments])

    for side in ("base", "head"):
        scan = ["scan", "--path", tmp_path / side, "--out", tmp_path / f"{side}.scan"]
        assert run(*scan, "--exclude", "chart/templates").exit_code == 0
    sides = ["--base", tmp_path / "base.scan", "--head", tmp_path / "head.scan"]
    assert run("diff", *sides, "--out", tmp_path / "diff").exit_code == 0

    policy = tmp_path / "policy.yaml"
    rules = [NO_NEW, {"type": "block_severity_at_or_above", "severity": "medium"}]
    command = ["policy", "--diff", tmp_path / "diff" / "diff.json", "--policy", policy]
    policy.write_text(yaml.safe_dump({"rules": rules}), encoding="utf-8")
    assert run(*command).exit_code == 1
    policy.write_text(
        yaml.safe_dump({"rules": rules, "exceptions": [reviewed()]}), encoding="utf-8"
    )
    result = run(*command, "--report", tmp_path / "review.md")

    assert result.exit_code == 0, result.output
    assert f"Exception applied: {WEB}: Reviewed in the chart move" in result.output
    assert "Reviewed in the chart move" in (tmp_path / "review.md").read_text(
        encoding="utf-8"
    )


def test_readme_describes_the_form():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")

    assert f"  - excluded_input: {WEB}\n" in readme
    assert "| `excluded_input` |" in readme
    assert "issues/74" not in readme
