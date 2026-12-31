"""The BoundaryDiff version that wrote an artifact.

How a resource is classified changes between versions, so two scans written
by different versions differ where the infrastructure does not. Each artifact
records the version that wrote it, a diff reports two scans that do not come
from one version, and a flag and a policy rule turn that into a failure. A
scan with no record, as every artifact of an earlier release is, is not known
to match anything.
"""

import json
import shutil
import subprocess
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

import pytest
from typer.testing import CliRunner

from boundarydiff.cli import app
from boundarydiff.model import generator
from boundarydiff.model.generator import Generator, mismatches, read_generator

THIS = {"name": "boundarydiff", "version": version("boundarydiff")}
# A version that no installation has.
OLD = {"name": "boundarydiff", "version": "0.0.1"}
DIFFERENT = "The base and head scans were written by different versions"
SERVICE = """apiVersion: v1
kind: Service
metadata:
  name: web
  namespace: shop
spec:
  type: {}
  selector: {{app: web}}
  ports:
    - port: 80
"""
MALFORMED = [
    "boundarydiff 0.0.1",
    [],
    {},
    {"name": "boundarydiff"},
    {"version": "0.0.1"},
    {"name": "", "version": "0.0.1"},
    {"name": "boundarydiff", "version": ""},
    {"name": 1, "version": "0.0.1"},
    {"name": "boundarydiff", "version": 0.1},
    {"name": "boundarydiff", "version": None},
    {"name": "boundarydiff", "version": "0.0.1\n0.0.2"},
    {"name": "boundary diff", "version": "0.0.1"},
    {"name": "boundarydiff", "version": "0" * 65},
    {"name": "b" * 65, "version": "0.0.1"},
]


def _load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def _scan(tmp_path, name, kind="ClusterIP", record=THIS):
    """A scan output whose record of the generator is as given. None is a
    scan without a record."""
    source = tmp_path / f"source-{name}"
    source.mkdir()
    (source / "svc.yaml").write_text(SERVICE.format(kind), encoding="utf-8")
    out = tmp_path / name
    result = CliRunner().invoke(app, ["scan", "--path", str(source), "--out", str(out)])
    assert result.exit_code == 0, result.output
    graph = _load(out / "boundaries.json")
    assert graph["generator"] == THIS
    if record is None:
        del graph["generator"]
    else:
        graph["generator"] = record
    (out / "boundaries.json").write_text(json.dumps(graph), encoding="utf-8")
    return out


def _diff(tmp_path, base, head, *options):
    return CliRunner().invoke(
        app,
        ["diff", "--base", str(base), "--head", str(head)]
        + ["--out", str(tmp_path / "diff"), *options],
    )


def _policy(tmp_path, *options, rules="rules: [{type: require_same_version}]\n"):
    policy = tmp_path / "policy.yaml"
    policy.write_text(rules, encoding="utf-8")
    return CliRunner().invoke(
        app,
        ["policy", "--diff", str(tmp_path / "diff" / "diff.json")]
        + ["--policy", str(policy), *options],
    )


def _snapshots(base, head):
    return ["--base-snapshot", str(base / "boundaries.json")] + [
        "--head-snapshot",
        str(head / "boundaries.json"),
    ]


# What is recorded.


def test_source_scan_records_the_installed_version(tmp_path):
    out = _scan(tmp_path, "scan")
    assert _load(out / "boundaries.json")["generator"] == THIS


def test_scan_of_rendered_manifests_records_the_installed_version(tmp_path):
    rendered = tmp_path / "rendered.yaml"
    rendered.write_text(SERVICE.format("ClusterIP"), encoding="utf-8")
    out = tmp_path / "out"
    result = CliRunner().invoke(
        app,
        ["scan", "--rendered-kubernetes", str(rendered), "--rendered-by", "helm"]
        + ["--out", str(out)],
    )
    assert result.exit_code == 0, result.output
    assert _load(out / "boundaries.json")["generator"] == THIS


def test_scan_without_package_metadata_records_nothing(tmp_path, monkeypatch):
    def missing(name):
        raise PackageNotFoundError(name)

    monkeypatch.setattr(generator, "version", missing)
    source = tmp_path / "source"
    source.mkdir()
    (source / "svc.yaml").write_text(SERVICE.format("ClusterIP"), encoding="utf-8")
    out = tmp_path / "out"
    result = CliRunner().invoke(app, ["scan", "--path", str(source), "--out", str(out)])
    assert result.exit_code == 0, result.output
    assert "generator" not in _load(out / "boundaries.json")


def test_diff_records_its_own_version_and_that_of_each_scan(tmp_path):
    base = _scan(tmp_path, "base", record=OLD)
    head = _scan(tmp_path, "head", "LoadBalancer")
    assert _diff(tmp_path, base, head).exit_code == 0
    diff = _load(tmp_path / "diff" / "diff.json")
    assert diff["generator"] == THIS
    assert diff["snapshot_generators"] == {"base": OLD, "head": THIS}


def test_scan_without_a_record_is_read_and_recorded_as_unknown(tmp_path):
    base = _scan(tmp_path, "base", record=None)
    head = _scan(tmp_path, "head", "LoadBalancer")
    result = _diff(tmp_path, base, head)
    assert result.exit_code == 0, result.output
    diff = _load(tmp_path / "diff" / "diff.json")
    assert diff["snapshot_generators"] == {"base": None, "head": THIS}
    assert len(diff["added_edges"]) == 1


@pytest.fixture
def repo(tmp_path):
    if not shutil.which("git"):
        pytest.skip("git executable not found")
    path = tmp_path / "repo"
    path.mkdir()

    def git(*args):
        subprocess.run(["git", "-C", str(path), *args], check=True, capture_output=True)

    git("init")
    git("config", "user.email", "test@example.com")
    git("config", "user.name", "BoundaryDiff Test")
    for kind in ("ClusterIP", "LoadBalancer"):
        (path / "svc.yaml").write_text(SERVICE.format(kind), encoding="utf-8")
        git("add", "--all")
        git("commit", "-m", kind)
    return path


def test_pr_diff_records_one_version_for_both_sides(repo, tmp_path):
    out = tmp_path / "diff"
    result = CliRunner().invoke(
        app,
        ["pr-diff", "--repo", str(repo), "--base-ref", "HEAD~1", "--out", str(out)]
        + ["--keep-scan-outputs"],
    )
    assert result.exit_code == 0, result.output
    assert "Warning" not in result.output
    diff = _load(out / "diff.json")
    assert diff["generator"] == THIS
    assert diff["snapshot_generators"] == {"base": THIS, "head": THIS}
    assert _load(out / "base" / "boundaries.json")["generator"] == THIS
    assert _load(out / "head" / "boundaries.json")["generator"] == THIS


def test_scan_of_a_commit_records_the_installed_version(repo, tmp_path):
    out = tmp_path / "out"
    result = CliRunner().invoke(
        app, ["scan", "--path", str(repo), "--ref", "HEAD", "--out", str(out)]
    )
    assert result.exit_code == 0, result.output
    assert _load(out / "boundaries.json")["generator"] == THIS


# What counts as one version.


@pytest.mark.parametrize(
    "base,head,expected",
    [
        (Generator("boundarydiff", "0.30.0"), Generator("boundarydiff", "0.30.0"), []),
        (
            Generator("boundarydiff", "0.28.0"),
            Generator("boundarydiff", "0.30.0"),
            [
                "The base and head scans were written by different versions: "
                "boundarydiff 0.28.0 and boundarydiff 0.30.0"
            ],
        ),
        (
            Generator("other", "0.30.0"),
            Generator("boundarydiff", "0.30.0"),
            [
                "The base and head scans were written by different versions: "
                "other 0.30.0 and boundarydiff 0.30.0"
            ],
        ),
        (
            None,
            Generator("boundarydiff", "0.30.0"),
            ["The base scan does not record the version that wrote it"],
        ),
        (
            Generator("boundarydiff", "0.30.0"),
            None,
            ["The head scan does not record the version that wrote it"],
        ),
        (
            None,
            None,
            [
                "The base scan does not record the version that wrote it",
                "The head scan does not record the version that wrote it",
            ],
        ),
    ],
)
def test_mismatches(base, head, expected):
    assert mismatches(base, head) == expected


def test_readme_quotes_the_warning_as_it_is_printed():
    readme = (Path(__file__).parent.parent / "README.md").read_text(encoding="utf-8")
    (message,) = mismatches(
        Generator("boundarydiff", "0.28.1"), Generator("boundarydiff", "0.30.0")
    )
    assert f"```text\nWarning: {message}\n```" in readme


def test_versions_are_compared_as_written():
    # 0.30 and 0.30.0 may be one release, but nothing here decides that.
    assert mismatches(
        Generator("boundarydiff", "0.30"), Generator("boundarydiff", "0.30.0")
    )


# The diff command.


def test_diff_of_one_version_says_nothing(tmp_path):
    base = _scan(tmp_path, "base")
    head = _scan(tmp_path, "head", "LoadBalancer")
    result = _diff(tmp_path, base, head, "--require-same-version")
    assert result.exit_code == 0, result.output
    assert "Warning" not in result.output
    assert "written by" not in result.output
    assert "does not record" not in result.output
    report = (tmp_path / "diff" / "diff.md").read_text(encoding="utf-8")
    assert report.count(f"  - Written by: boundarydiff {THIS['version']}\n") == 2
    assert "different versions" not in report


def test_diff_of_two_versions_warns_and_succeeds(tmp_path):
    base = _scan(tmp_path, "base", record=OLD)
    head = _scan(tmp_path, "head", "LoadBalancer")
    result = _diff(tmp_path, base, head)
    assert result.exit_code == 0, result.output
    assert (
        "Warning: The base and head scans were written by different versions: "
        f"boundarydiff 0.0.1 and boundarydiff {THIS['version']}" in result.output
    )
    assert "Diffed" in result.output
    report = (tmp_path / "diff" / "diff.md").read_text(encoding="utf-8")
    summary = "complete (1 inputs, 0 gaps)"
    assert f"- Base: {summary}\n  - Written by: boundarydiff 0.0.1\n" in report
    assert (
        f"- Head: {summary}\n  - Written by: boundarydiff {THIS['version']}\n" in report
    )
    assert "written by different versions" in report


def test_diff_of_a_scan_without_a_record_warns_and_succeeds(tmp_path):
    base = _scan(tmp_path, "base")
    head = _scan(tmp_path, "head", "LoadBalancer", record=None)
    result = _diff(tmp_path, base, head)
    assert result.exit_code == 0, result.output
    assert "Warning: The head scan does not record the version" in result.output
    assert "base scan" not in result.output
    report = (tmp_path / "diff" / "diff.md").read_text(encoding="utf-8")
    assert "  - Written by: not recorded\n" in report


@pytest.mark.parametrize(
    "base,head,message",
    [
        (OLD, THIS, f"{DIFFERENT}: boundarydiff 0.0.1 and"),
        (THIS, OLD, f"{DIFFERENT}: boundarydiff"),
        ({**THIS, "name": "fork"}, THIS, f"{DIFFERENT}: fork"),
        (None, THIS, "The base scan does not record the version"),
        (THIS, None, "The head scan does not record the version"),
        (None, None, "The head scan does not record the version"),
    ],
)
def test_required_same_version_fails_after_writing_the_diff(
    tmp_path, base, head, message
):
    result = _diff(
        tmp_path,
        _scan(tmp_path, "base", record=base),
        _scan(tmp_path, "head", "LoadBalancer", record=head),
        "--require-same-version",
    )
    assert result.exit_code == 1
    assert f"Error: {message}" in result.output
    assert "Warning" not in result.output
    # As with an incomplete scan, the output is written for diagnosis.
    assert len(_load(tmp_path / "diff" / "diff.json")["added_edges"]) == 1


@pytest.mark.parametrize("record", MALFORMED)
def test_malformed_record_in_a_scan_is_refused(tmp_path, record):
    with pytest.raises(ValueError, match="generator must name"):
        read_generator(record)
    base = _scan(tmp_path, "base")
    head = _scan(tmp_path, "head", record=record)
    result = _diff(tmp_path, base, head)
    assert result.exit_code == 1
    assert "generator must name a tool and its version" in result.output
    assert not (tmp_path / "diff").exists()


def test_null_record_in_a_scan_is_refused(tmp_path):
    base = _scan(tmp_path, "base")
    head = _scan(tmp_path, "head")
    graph = _load(head / "boundaries.json")
    graph["generator"] = None
    (head / "boundaries.json").write_text(json.dumps(graph), encoding="utf-8")
    result = _diff(tmp_path, base, head)
    assert result.exit_code == 1
    assert "generator must name a tool and its version" in result.output


# The policy rule.


def test_rule_passes_scans_of_one_version(tmp_path):
    base = _scan(tmp_path, "base")
    head = _scan(tmp_path, "head", "LoadBalancer")
    assert _diff(tmp_path, base, head).exit_code == 0
    result = _policy(tmp_path)
    assert result.exit_code == 0, result.output
    assert "No policy violations" in result.output


@pytest.mark.parametrize(
    "base,head,messages",
    [
        (OLD, THIS, [f"{DIFFERENT}: boundarydiff 0.0.1 and"]),
        (None, THIS, ["The base scan does not record the version"]),
        (
            None,
            None,
            [
                "The base scan does not record the version",
                "The head scan does not record the version",
            ],
        ),
    ],
)
def test_rule_blocks_scans_not_known_to_be_of_one_version(
    tmp_path, base, head, messages
):
    base = _scan(tmp_path, "base", record=base)
    head = _scan(tmp_path, "head", "LoadBalancer", record=head)
    assert _diff(tmp_path, base, head).exit_code == 0
    report = tmp_path / "policy.md"
    for options in ([], _snapshots(base, head)):
        result = _policy(tmp_path, *options, "--report", str(report))
        assert result.exit_code == 1
        assert result.output.count("(rule require_same_version)") == len(messages)
        for message in messages:
            assert f"Violation [HIGH score=7] {message}" in result.output
        assert "Blocked." in report.read_text(encoding="utf-8")
        assert "- Block, rule `require_same_version`: " in report.read_text(
            encoding="utf-8"
        )


def test_policy_without_the_rule_does_not_block_two_versions(tmp_path):
    base = _scan(tmp_path, "base", record=OLD)
    head = _scan(tmp_path, "head")
    assert _diff(tmp_path, base, head).exit_code == 0
    result = _policy(tmp_path, rules="rules: [{type: require_complete_coverage}]\n")
    assert result.exit_code == 0, result.output


def test_rule_takes_no_settings(tmp_path):
    base = _scan(tmp_path, "base")
    assert _diff(tmp_path, base, base).exit_code == 0
    result = _policy(
        tmp_path, rules="rules: [{type: require_same_version, version: '0.0.1'}]\n"
    )
    assert result.exit_code == 1
    assert "No policy violations" not in result.output


def test_diff_written_before_the_record_is_blocked_by_the_rule(tmp_path):
    base = _scan(tmp_path, "base")
    head = _scan(tmp_path, "head", "LoadBalancer")
    assert _diff(tmp_path, base, head).exit_code == 0
    path = tmp_path / "diff" / "diff.json"
    diff = _load(path)
    del diff["generator"]
    del diff["snapshot_generators"]
    path.write_text(json.dumps(diff), encoding="utf-8")
    result = _policy(tmp_path)
    assert result.exit_code == 1
    assert "The base scan does not record the version" in result.output
    assert "The head scan does not record the version" in result.output
    # Another rule still reads the older diff.
    result = _policy(tmp_path, rules="rules: [{type: require_complete_coverage}]\n")
    assert result.exit_code == 0, result.output
    # The snapshots say what the diff does not.
    result = _policy(tmp_path, *_snapshots(base, head))
    assert result.exit_code == 0, result.output


@pytest.mark.parametrize("side,records", [("base", (OLD, THIS)), ("head", (THIS, OLD))])
def test_edited_record_in_a_diff_is_refused_against_the_snapshots(
    tmp_path, side, records
):
    base = _scan(tmp_path, "base", record=records[0])
    head = _scan(tmp_path, "head", "LoadBalancer", record=records[1])
    assert _diff(tmp_path, base, head).exit_code == 0
    path = tmp_path / "diff" / "diff.json"
    diff = _load(path)
    diff["snapshot_generators"][side] = THIS
    path.write_text(json.dumps(diff), encoding="utf-8")
    # Alone, the diff is taken at its word.
    assert _policy(tmp_path).exit_code == 0
    result = _policy(tmp_path, *_snapshots(base, head))
    assert result.exit_code == 1
    assert "Diff snapshot_generators does not match the supplied snapshots" in (
        result.output
    )


@pytest.mark.parametrize(
    "record",
    [
        None,
        [],
        "x",
        {},
        {"base": THIS},
        {"head": THIS},
        {"base": THIS, "head": THIS, "other": THIS},
        {"base": THIS, "head": "boundarydiff 0.0.1"},
        {"base": {"name": "boundarydiff"}, "head": THIS},
    ],
)
def test_malformed_record_of_the_scans_in_a_diff_is_refused(tmp_path, record):
    base = _scan(tmp_path, "base")
    assert _diff(tmp_path, base, base).exit_code == 0
    path = tmp_path / "diff" / "diff.json"
    diff = _load(path)
    diff["snapshot_generators"] = record
    path.write_text(json.dumps(diff), encoding="utf-8")
    result = _policy(tmp_path)
    assert result.exit_code == 1
    assert "Error checking policy" in result.output
    assert "generator" in result.output


@pytest.mark.parametrize("record", MALFORMED + [None])
def test_malformed_record_of_the_diff_itself_is_refused(tmp_path, record):
    base = _scan(tmp_path, "base")
    assert _diff(tmp_path, base, base).exit_code == 0
    path = tmp_path / "diff" / "diff.json"
    diff = _load(path)
    diff["generator"] = record
    path.write_text(json.dumps(diff), encoding="utf-8")
    result = _policy(tmp_path)
    assert result.exit_code == 1
    assert "generator must name a tool and its version" in result.output


def test_explain_reads_a_diff_with_the_records(tmp_path):
    base = _scan(tmp_path, "base", record=OLD)
    head = _scan(tmp_path, "head", "LoadBalancer")
    assert _diff(tmp_path, base, head).exit_code == 0
    result = CliRunner().invoke(
        app, ["explain", "--diff", str(tmp_path / "diff" / "diff.json")]
    )
    assert result.exit_code == 0, result.output
