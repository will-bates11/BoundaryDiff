"""explain scores a diff with the graphs it was computed from.

A diff file holds only the change. A score that depends on a node or a
relationship outside the change needs the head graph, which explain reads
from the snapshots, as policy does.
"""

import json
import shutil
from pathlib import Path

import pytest
from typer.testing import CliRunner

from boundarydiff.cli import app

CASES = Path(__file__).parent / "drift_cases"
NOTE = "Note: scored from the diff file alone."
ASSUMES = "workload:lambda:deploy -> identity:iam_role:deploy (assumes_identity)"
BINDS = "identity:sa:build:ci -> boundary:rbac_cluster_role:operator (crosses_boundary)"

runner = CliRunner()


def _compare(tmp_path, case):
    """Scan both sides of a drift case and diff them, as a pipeline does."""
    for side in ("base", "head"):
        scanned = runner.invoke(
            app,
            ["scan", "--path", str(CASES / case / side), "--out", str(tmp_path / side)],
        )
        assert scanned.exit_code == 0, scanned.output
    compared = runner.invoke(
        app,
        [
            "diff",
            "--base",
            str(tmp_path / "base"),
            "--head",
            str(tmp_path / "head"),
            "--out",
            str(tmp_path / "diff"),
        ],
    )
    assert compared.exit_code == 0, compared.output
    return ["explain", "--diff", str(tmp_path / "diff" / "diff.json")]


def _snapshots(tmp_path, base="base", head="head"):
    return [
        "--base-snapshot",
        str(tmp_path / base / "boundaries.json"),
        "--head-snapshot",
        str(tmp_path / head / "boundaries.json"),
    ]


@pytest.mark.parametrize(
    ("case", "with_graph", "alone"),
    [
        (
            "workload-privileged-role",
            f"[CRITICAL score=9] {ASSUMES}",
            f"[HIGH score=6] {ASSUMES}",
        ),
        (
            "aggregated-role-binding",
            f"[HIGH score=8] {BINDS}",
            f"[MEDIUM score=5] {BINDS}",
        ),
    ],
)
def test_explain_with_snapshots_reports_the_scores_of_the_diff_report(
    tmp_path, case, with_graph, alone
):
    explain = _compare(tmp_path, case)
    stored = json.loads((tmp_path / "diff" / "diff.json").read_text(encoding="utf-8"))
    top = max(finding["score"] for finding in stored["risk"]["findings"])

    explained = runner.invoke(app, explain + _snapshots(tmp_path))

    assert explained.exit_code == 0, explained.output
    assert with_graph in explained.output
    assert alone not in explained.output
    assert f"score={top}]" in explained.output
    assert NOTE not in explained.output


@pytest.mark.parametrize(
    ("case", "alone"),
    [
        ("workload-privileged-role", f"[HIGH score=6] {ASSUMES}"),
        ("aggregated-role-binding", f"[MEDIUM score=5] {BINDS}"),
    ],
)
def test_explain_of_a_diff_file_alone_says_that_context_was_not_counted(
    tmp_path, case, alone
):
    explained = runner.invoke(app, _compare(tmp_path, case))

    assert explained.exit_code == 0, explained.output
    assert alone in explained.output
    assert NOTE in explained.output
    assert "--base-snapshot and --head-snapshot" in explained.output
    assert explained.output.index(NOTE) > explained.output.index(alone)


def test_explain_of_a_diff_whose_scores_need_no_context_adds_no_note(tmp_path):
    """The recorded scores are the ones explain computes, so nothing is missed."""
    explained = runner.invoke(app, _compare(tmp_path, "terraform-public"))

    assert explained.exit_code == 0, explained.output
    assert "score=" in explained.output
    assert NOTE not in explained.output


def test_explain_of_a_diff_without_recorded_scores_adds_the_note(tmp_path):
    explain = _compare(tmp_path, "terraform-public")
    path = tmp_path / "diff" / "diff.json"
    document = json.loads(path.read_text(encoding="utf-8"))
    del document["risk"]
    path.write_text(json.dumps(document), encoding="utf-8")

    explained = runner.invoke(app, explain)

    assert explained.exit_code == 0, explained.output
    assert NOTE in explained.output


@pytest.mark.parametrize("recorded", [None, [], "high", {"findings": "none"}, 7])
def test_recorded_scores_that_are_not_a_risk_report_add_the_note(tmp_path, recorded):
    """The diff file is untrusted input: a malformed record must not crash."""
    explain = _compare(tmp_path, "terraform-public")
    path = tmp_path / "diff" / "diff.json"
    document = json.loads(path.read_text(encoding="utf-8"))
    document["risk"] = recorded
    path.write_text(json.dumps(document), encoding="utf-8")

    explained = runner.invoke(app, explain)

    assert explained.exit_code == 0, explained.output
    assert NOTE in explained.output


def test_explain_of_an_empty_diff_adds_no_note(tmp_path):
    for side in ("base", "head"):
        shutil.copytree(CASES / "terraform-public" / "base", tmp_path / f"{side}-in")
        scanned = runner.invoke(
            app,
            [
                "scan",
                "--path",
                str(tmp_path / f"{side}-in"),
                "--out",
                str(tmp_path / side),
            ],
        )
        assert scanned.exit_code == 0, scanned.output
    out = tmp_path / "diff"
    compared = runner.invoke(
        app,
        ["diff", "--base", str(tmp_path / "base"), "--head", str(tmp_path / "head")]
        + ["--out", str(out)],
    )
    assert compared.exit_code == 0, compared.output
    explain = ["explain", "--diff", str(out / "diff.json")]

    for arguments in (explain, explain + _snapshots(tmp_path)):
        explained = runner.invoke(app, arguments)
        assert explained.exit_code == 0, explained.output
        assert "No risk findings." in explained.output
        assert NOTE not in explained.output

    # Without recorded scores there is still nothing that a score could miss.
    document = json.loads((out / "diff.json").read_text(encoding="utf-8"))
    del document["risk"]
    (out / "diff.json").write_text(json.dumps(document), encoding="utf-8")
    explained = runner.invoke(app, explain)
    assert explained.exit_code == 0, explained.output
    assert "No risk findings." in explained.output
    assert NOTE not in explained.output


@pytest.mark.parametrize("recorded", ["absent", "edited"])
def test_explain_with_snapshots_does_not_depend_on_the_recorded_scores(
    tmp_path, recorded
):
    """The scores come from the snapshots, so the note would be untrue."""
    explain = _compare(tmp_path, "workload-privileged-role")
    path = tmp_path / "diff" / "diff.json"
    document = json.loads(path.read_text(encoding="utf-8"))
    if recorded == "absent":
        del document["risk"]
    else:
        document["risk"]["findings"] = []
    path.write_text(json.dumps(document), encoding="utf-8")

    explained = runner.invoke(app, explain + _snapshots(tmp_path))

    assert explained.exit_code == 0, explained.output
    assert f"[CRITICAL score=9] {ASSUMES}" in explained.output
    assert NOTE not in explained.output


@pytest.mark.parametrize("option", ["--base-snapshot", "--head-snapshot"])
def test_explain_needs_both_snapshots_or_neither(tmp_path, option):
    explain = _compare(tmp_path, "workload-privileged-role")

    explained = runner.invoke(
        app, explain + [option, str(tmp_path / "head" / "boundaries.json")]
    )

    assert explained.exit_code == 1
    assert "Supply both --base-snapshot and --head-snapshot" in explained.output
    assert "score=" not in explained.output


@pytest.mark.parametrize(
    ("base", "head", "message"),
    [
        ("base", "base", "Diff added_nodes does not match the supplied snapshots"),
        ("head", "head", "Diff added_nodes does not match the supplied snapshots"),
        ("head", "base", "Diff added_nodes does not match the supplied snapshots"),
    ],
)
def test_explain_rejects_snapshots_that_the_diff_was_not_computed_from(
    tmp_path, base, head, message
):
    explain = _compare(tmp_path, "workload-privileged-role")

    explained = runner.invoke(app, explain + _snapshots(tmp_path, base, head))

    assert explained.exit_code == 1
    assert message in explained.output
    assert "score=" not in explained.output


def test_explain_rejects_snapshots_of_another_change(tmp_path):
    explain = _compare(tmp_path, "workload-privileged-role")
    other = tmp_path / "other"
    other.mkdir()
    _compare(other, "aggregated-role-binding")

    explained = runner.invoke(app, explain + _snapshots(other))

    assert explained.exit_code == 1
    assert "does not match the supplied snapshots" in explained.output
    assert "score=" not in explained.output


@pytest.mark.parametrize(
    "content",
    [None, "", "{", "[]", '{"nodes": 7}', '{"schema_version": "9.9"}'],
    ids=["missing", "empty", "truncated", "list", "wrong shape", "unknown version"],
)
@pytest.mark.parametrize("side", ["base", "head"])
def test_explain_reports_a_snapshot_that_cannot_be_read(tmp_path, side, content):
    explain = _compare(tmp_path, "workload-privileged-role")
    snapshot = tmp_path / side / "boundaries.json"
    if content is None:
        snapshot.unlink()
    else:
        snapshot.write_text(content, encoding="utf-8")

    explained = runner.invoke(app, explain + _snapshots(tmp_path))

    assert explained.exit_code == 1
    assert explained.exception is None or isinstance(explained.exception, SystemExit)
    assert "Error explaining diff:" in explained.output
    assert "Traceback" not in explained.output
    assert "score=" not in explained.output


def test_explain_reports_a_diff_file_that_cannot_be_read(tmp_path):
    path = tmp_path / "diff.json"
    path.write_text("{", encoding="utf-8")

    explained = runner.invoke(app, ["explain", "--diff", str(path)])

    assert explained.exit_code == 1
    assert "Error explaining diff:" in explained.output


def test_explain_with_snapshots_reads_the_change_from_the_snapshots(tmp_path):
    """A finding edited out of the diff file fails the check, as in policy."""
    explain = _compare(tmp_path, "workload-privileged-role")
    path = tmp_path / "diff" / "diff.json"
    document = json.loads(path.read_text(encoding="utf-8"))
    assert document["added_edges"]
    document["added_edges"] = []
    path.write_text(json.dumps(document), encoding="utf-8")

    explained = runner.invoke(app, explain + _snapshots(tmp_path))

    assert explained.exit_code == 1
    assert "Diff added_edges does not match the supplied snapshots" in explained.output


# policy reads the same diff file, and fails closed where explain adds a note.

HINT = "supply --base-snapshot and --head-snapshot"


def _policy(tmp_path, *extra):
    return runner.invoke(
        app,
        ["policy", "--diff", str(tmp_path / "diff" / "diff.json")]
        + ["--policy", str(CASES / "policy.yaml"), *extra],
    )


def test_policy_without_snapshots_says_how_to_check_scores_that_need_context(tmp_path):
    _compare(tmp_path, "workload-privileged-role")

    checked = _policy(tmp_path)

    assert checked.exit_code == 1
    assert "Risk report does not match the validated diff" in checked.output
    assert HINT in checked.output
    assert "Violation" not in checked.output


def test_policy_with_snapshots_checks_the_scores_of_the_diff_report(tmp_path):
    _compare(tmp_path, "workload-privileged-role")

    checked = _policy(tmp_path, *_snapshots(tmp_path))

    assert checked.exit_code == 1
    assert "Risk report does not match" not in checked.output
    assert "max_findings_at_or_above" in checked.output


def test_policy_with_snapshots_rejects_edited_scores_without_the_hint(tmp_path):
    _compare(tmp_path, "workload-privileged-role")
    path = tmp_path / "diff" / "diff.json"
    document = json.loads(path.read_text(encoding="utf-8"))
    document["risk"]["findings"] = []
    path.write_text(json.dumps(document), encoding="utf-8")

    checked = _policy(tmp_path, *_snapshots(tmp_path))

    assert checked.exit_code == 1
    assert "Risk report does not match the validated diff" in checked.output
    assert HINT not in checked.output
