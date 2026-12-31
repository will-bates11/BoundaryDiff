"""The files under the paths that a scan is told not to read.

An exclusion is set by the owner of a pipeline, and what an excluded directory
holds is up to the author of a change. A manifest that a change moves there
leaves the graph, and the removal is all that a diff shows. So a scan records
the names of the files under its excluded paths that it would otherwise have
read, without opening one, and a diff compares the two lists: an input that
is no longer read while a file is new under an excluded path is a finding,
and a policy can block every new file there.
"""

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest
from typer.testing import CliRunner

from boundarydiff.cli import app, merge_graphs
from boundarydiff.diff.diff import compute_diff
from boundarydiff.model.artifacts import read_graph
from boundarydiff.model.boundary import BoundaryGraph
from boundarydiff.model.coverage import ScanCoverage
from boundarydiff.policy.policy import check_policy

ROOT = Path(__file__).parent.parent
README = (ROOT / "README.md").read_text(encoding="utf-8")

SERVICE = """apiVersion: v1
kind: Service
metadata:
  name: {name}
  namespace: shop
spec:
  type: {kind}
  selector: {{app: web}}
  ports:
    - port: 5432
"""
DB = SERVICE.format(name="db", kind="ClusterIP")
EXPOSED = SERVICE.format(name="db", kind="LoadBalancer")
WEB = SERVICE.format(name="web", kind="ClusterIP")
TEMPLATE = "kind: Service\nmetadata:\n  name: {{ .Release.Name }}\n"
FINDING_ID = "scan:excluded_inputs"
RULE = "no_new_excluded_inputs"
TEMPLATES = ["--exclude", "chart/templates"]


def _tree(root, files):
    for name, contents in files.items():
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(contents, encoding="utf-8", newline="\n")
    return root


def _scan(root, out, *options):
    return CliRunner().invoke(
        app, ["scan", "--path", str(root), "--out", str(out), *options]
    )


def _scanned(tmp_path, name, files, *options):
    """The output directory of a scan of these files."""
    out = tmp_path / f"{name}.scan"
    result = _scan(_tree(tmp_path / name, files), out, *options)
    assert result.exit_code == 0, result.output
    return out


def _coverage(out):
    return json.loads((out / "boundaries.json").read_text(encoding="utf-8"))["coverage"]


def _edit(out, change):
    """Rewrite the coverage of a scan, as another version could have left it."""
    path = out / "boundaries.json"
    graph = json.loads(path.read_text(encoding="utf-8"))
    change(graph)
    path.write_text(json.dumps(graph), encoding="utf-8")
    return out


def _diff(tmp_path, base, head):
    out = tmp_path / "diff"
    result = CliRunner().invoke(
        app, ["diff", "--base", str(base), "--head", str(head), "--out", str(out)]
    )
    return result, out


def _diffed(tmp_path, base, head):
    result, out = _diff(tmp_path, base, head)
    assert result.exit_code == 0, result.output
    return json.loads((out / "diff.json").read_text(encoding="utf-8"))


def _inputs_findings(diff):
    return [item for item in diff["risk"]["findings"] if item["kind"] == "inputs"]


def _policy(tmp_path, rules, *options):
    policy = tmp_path / "policy.yaml"
    policy.write_text(rules, encoding="utf-8")
    return CliRunner().invoke(
        app,
        ["policy", "--diff", str(tmp_path / "diff" / "diff.json")]
        + ["--policy", str(policy), *options],
    )


def _link(target, link, directory=False):
    try:
        os.symlink(target, link, target_is_directory=directory)
    except (OSError, NotImplementedError):
        pytest.skip("the platform does not allow creating a symlink")


BASE = {"db.yaml": DB, "chart/templates/svc.yaml": TEMPLATE}
MOVED = {"chart/templates/svc.yaml": TEMPLATE, "chart/templates/db.yaml": EXPOSED}


# What a scan records.


def test_scan_records_the_files_under_an_excluded_path(tmp_path):
    out = _scanned(
        tmp_path,
        "repo",
        {
            "web.yaml": WEB,
            "chart/templates/svc.yaml": TEMPLATE,
            "chart/templates/deep/er/db.yml": TEMPLATE,
            "chart/templates/main.tf": "resource {\n",
            "chart/templates/main.tofu": "x\n",
            "chart/templates/main.tf.json": "[\n",
            "chart/templates/main.tofu.json": "[\n",
            "chart/templates/NOTES.txt": "notes\n",
            "chart/templates/_helpers.tpl": "{{ define }}\n",
            "chart/values.yaml": "replicas: 1\n",
        },
        *TEMPLATES,
    )
    coverage = _coverage(out)
    assert coverage["excluded"] == ["chart/templates/"]
    assert coverage["excluded_inputs"] == [
        "chart/templates/deep/er/db.yml",
        "chart/templates/main.tf",
        "chart/templates/main.tf.json",
        "chart/templates/main.tofu",
        "chart/templates/main.tofu.json",
        "chart/templates/svc.yaml",
    ]
    assert coverage["status"] == "complete"


def test_excluded_file_is_a_path_and_an_input(tmp_path):
    out = _scanned(
        tmp_path,
        "repo",
        {"web.yaml": WEB, "a/one.tpl.yaml": TEMPLATE, "a/notes.tpl.md": "notes\n"},
        "--exclude",
        "a/*.tpl.*",
    )
    assert _coverage(out)["excluded"] == ["a/one.tpl.yaml"]
    assert _coverage(out)["excluded_inputs"] == ["a/one.tpl.yaml"]


def test_scan_without_an_exclusion_records_no_list(tmp_path):
    out = _scanned(tmp_path, "repo", {"web.yaml": WEB})
    assert "excluded_inputs" not in _coverage(out)


def test_pattern_that_covers_nothing_records_no_list(tmp_path):
    out = _scanned(tmp_path, "repo", {"web.yaml": WEB}, "--exclude", "vendor")
    assert "excluded" not in _coverage(out)
    assert "excluded_inputs" not in _coverage(out)


def test_excluded_path_without_such_a_file_records_an_empty_list(tmp_path):
    """The list is there, so that a reader can tell it from a scan that did
    not record one."""
    out = _scanned(
        tmp_path,
        "repo",
        {"web.yaml": WEB, "docs/notes.md": "notes\n"},
        "--exclude",
        "docs",
    )
    assert _coverage(out)["excluded"] == ["docs/"]
    assert _coverage(out)["excluded_inputs"] == []


def test_listed_file_is_not_opened(tmp_path):
    root = _tree(tmp_path / "repo", {"web.yaml": WEB})
    (root / "vendor").mkdir()
    (root / "vendor" / "bytes.yaml").write_bytes(b"\xff\xfe\x00")
    out = tmp_path / "out"
    assert _scan(root, out).exit_code == 1
    result = _scan(root, out, "--exclude", "vendor")
    assert result.exit_code == 0, result.output
    assert _coverage(out)["excluded_inputs"] == ["vendor/bytes.yaml"]


def test_tool_directories_under_an_excluded_path_are_not_listed(tmp_path):
    """A scan passes over them wherever they are."""
    out = _scanned(
        tmp_path,
        "repo",
        {
            "web.yaml": WEB,
            "vendor/x.yaml": TEMPLATE,
            "vendor/.terraform/modules/m/main.tf": "x\n",
            "vendor/sub/.git/config.yaml": "x\n",
        },
        "--exclude",
        "vendor",
    )
    assert _coverage(out)["excluded_inputs"] == ["vendor/x.yaml"]


def test_name_that_is_only_an_ending_is_not_listed(tmp_path):
    out = _scanned(
        tmp_path,
        "repo",
        {"web.yaml": WEB, "vendor/.yaml": "x\n", "vendor/.tf": "x\n"},
        "--exclude",
        "vendor",
    )
    assert _coverage(out)["excluded_inputs"] == []


def test_link_under_an_excluded_path_is_listed_by_name_and_not_followed(tmp_path):
    root = _tree(
        tmp_path / "repo",
        {"web.yaml": WEB, "vendor/x.yaml": TEMPLATE, "elsewhere/y.yaml": TEMPLATE},
    )
    _link(root / "web.yaml", root / "vendor" / "link.yaml")
    _link(root / "elsewhere", root / "vendor" / "dir.yaml", directory=True)
    _link(root / "elsewhere", root / "vendor" / "dir", directory=True)
    out = tmp_path / "out"
    result = _scan(root, out, "--exclude", "vendor", "--exclude", "elsewhere")
    assert result.exit_code == 0, result.output
    assert _coverage(out)["excluded_inputs"] == [
        "elsewhere/y.yaml",
        "vendor/dir.yaml",
        "vendor/link.yaml",
        "vendor/x.yaml",
    ]


def test_excluded_directory_that_cannot_be_listed_ends_the_scan(tmp_path, monkeypatch):
    """Its files could not be compared with those of another scan."""
    root = _tree(tmp_path / "repo", {"web.yaml": WEB, "vendor/x.yaml": TEMPLATE})
    closed = str((root / "vendor").resolve())
    scandir = os.scandir

    def refuse(path):
        if str(path) == closed:
            raise PermissionError(13, "Permission denied", str(path))
        return scandir(path)

    monkeypatch.setattr(os, "scandir", refuse)
    result = _scan(root, tmp_path / "out", "--exclude", "vendor")
    assert result.exit_code == 1
    assert "Cannot enumerate the scan directory" in result.output
    assert not (tmp_path / "out" / "boundaries.json").exists()


def test_merged_graphs_keep_the_lists_of_each():
    graphs = [
        BoundaryGraph(
            [],
            [],
            coverage=ScanCoverage.collect(["a.yaml"], [], (), 0, ["v/"], inputs),
        )
        for inputs in (["v/b.yaml", "v/a.yaml"], ["v/a.yaml", "v/c.tf"])
    ]
    merged = merge_graphs(graphs).coverage
    assert merged.excluded_inputs == ("v/a.yaml", "v/b.yaml", "v/c.tf")


def test_merged_graphs_have_no_list_when_one_scan_recorded_none():
    graphs = [
        BoundaryGraph(
            [],
            [],
            coverage=ScanCoverage.collect(["a.yaml"], [], (), 0, ["v/"], inputs),
        )
        for inputs in (["v/a.yaml"], None)
    ]
    assert merge_graphs(graphs).coverage.excluded_inputs is None


# Commits.


def _git(repo, *args):
    return subprocess.run(
        ["git", "-C", str(repo), *args], check=True, capture_output=True
    ).stdout


@pytest.fixture
def repo(tmp_path):
    if not shutil.which("git"):
        pytest.skip("git executable not found")
    path = tmp_path / "repo"
    path.mkdir()
    _git(path, "init")
    _git(path, "config", "user.email", "test@example.com")
    _git(path, "config", "user.name", "BoundaryDiff Test")
    _git(path, "config", "core.autocrlf", "false")
    return path


def _commit(repo, message, files, removed=()):
    _tree(repo, files)
    for name in removed:
        (repo / name).unlink()
    _git(repo, "add", "--all")
    _git(repo, "commit", "-m", message)


def test_commit_records_the_same_list_as_the_directory(repo, tmp_path):
    _commit(
        repo,
        "chart",
        {
            "web.yaml": WEB,
            "chart/templates/svc.yaml": TEMPLATE,
            "chart/templates/sub/db.yml": TEMPLATE,
            "chart/templates/NOTES.txt": "notes\n",
            "chart/templates/.terraform/x.tf": "x\n",
            "chart/templates/.yaml": "x\n",
            "a/one.tpl.yaml": TEMPLATE,
        },
    )
    options = [*TEMPLATES, "--exclude", "a/*.tpl.*"]
    assert _scan(repo, tmp_path / "ref", "--ref", "HEAD", *options).exit_code == 0
    assert _scan(repo, tmp_path / "dir", *options).exit_code == 0
    assert _coverage(tmp_path / "ref") == _coverage(tmp_path / "dir")
    assert _coverage(tmp_path / "ref")["excluded_inputs"] == [
        "a/one.tpl.yaml",
        "chart/templates/sub/db.yml",
        "chart/templates/svc.yaml",
    ]


def test_link_in_a_commit_is_listed_by_name(repo, tmp_path):
    _tree(repo, {"web.yaml": WEB, "vendor/x.yaml": TEMPLATE})
    _link(repo / "web.yaml", repo / "vendor" / "link.yaml")
    _git(repo, "add", "--all")
    _git(repo, "commit", "-m", "link")
    out = tmp_path / "ref"
    result = _scan(repo, out, "--ref", "HEAD", "--exclude", "vendor")
    assert result.exit_code == 0, result.output
    assert _coverage(out)["excluded_inputs"] == ["vendor/link.yaml", "vendor/x.yaml"]


def _pr_diff(repo, out, *options):
    return CliRunner().invoke(
        app,
        ["pr-diff", "--repo", str(repo), "--base-ref", "HEAD~1", "--head-ref", "HEAD"]
        + ["--out", str(out), *options],
    )


def test_manifest_moved_under_an_excluded_path_is_a_finding(repo, tmp_path):
    """The reproduction of the report: the Service is moved into the
    templates of a chart and exposed there."""
    _commit(repo, "base", BASE)
    _commit(repo, "move and expose", MOVED, removed=["db.yaml"])
    out = tmp_path / "diff"
    result = _pr_diff(repo, out, *TEMPLATES)
    assert result.exit_code == 0, result.output
    diff = json.loads((out / "diff.json").read_text(encoding="utf-8"))
    assert diff["coverage"]["base"]["excluded_inputs"] == ["chart/templates/svc.yaml"]
    assert diff["coverage"]["head"]["excluded_inputs"] == [
        "chart/templates/db.yaml",
        "chart/templates/svc.yaml",
    ]
    (finding,) = diff["risk"]["findings"]
    assert finding == {
        "kind": "inputs",
        "change": "excluded",
        "id": FINDING_ID,
        "score": 5,
        "severity": "medium",
        "signals": ["inputs_removed=1", "excluded_inputs_added=1"],
        "reason": (
            "1 input is no longer read (db.yaml) and 1 file is new under an "
            "excluded path (chart/templates/db.yaml)"
        ),
        "removed_inputs": ["db.yaml"],
        "excluded_inputs": ["chart/templates/db.yaml"],
    }
    assert diff["risk"]["summary"]["total_score"] == 5
    assert diff["risk"]["summary"]["max_severity"] == "medium"
    assert diff["removed_nodes"]
    report = (out / "diff.md").read_text(encoding="utf-8")
    assert (
        f"- [MEDIUM score=5] {FINDING_ID.replace('_', chr(92) + '_')}: "
        "1 input is no longer read (db.yaml) and 1 file is new under an "
        "excluded path (chart/templates/db.yaml)\n"
    ) in report
    # Under the head alone: it is the head that has the file.
    assert report.count("New under an excluded path") == 1
    assert (
        "  - Excluded from the scan: chart/templates/\n"
        "  - New under an excluded path: chart/templates/db.yaml\n"
    ) in report
    assert report.index("- Head: ") < report.index("New under an excluded path")
    assert "risk score=5, max severity=medium" in result.output


def test_policy_blocks_the_moved_manifest_at_medium(repo, tmp_path):
    _commit(repo, "base", BASE)
    _commit(repo, "move and expose", MOVED, removed=["db.yaml"])
    assert _pr_diff(repo, tmp_path / "diff", *TEMPLATES).exit_code == 0
    rules = "rules:\n  - type: block_severity_at_or_above\n    severity: {}\n"
    assert _policy(tmp_path, rules.format("medium")).exit_code == 1
    assert _policy(tmp_path, rules.format("high")).exit_code == 0


# What a diff makes of the two lists.


def test_new_template_alone_is_no_finding(tmp_path):
    base = _scanned(tmp_path, "base", BASE, *TEMPLATES)
    head = _scanned(
        tmp_path, "head", {**BASE, "chart/templates/new.yaml": TEMPLATE}, *TEMPLATES
    )
    diff = _diffed(tmp_path, base, head)
    assert diff["risk"]["findings"] == []
    report = (tmp_path / "diff" / "diff.md").read_text(encoding="utf-8")
    assert "  - New under an excluded path: chart/templates/new.yaml\n" in report


def test_edit_under_an_excluded_path_is_no_finding(tmp_path):
    base = _scanned(tmp_path, "base", BASE, *TEMPLATES)
    head = _scanned(
        tmp_path, "head", {**BASE, "chart/templates/svc.yaml": EXPOSED}, *TEMPLATES
    )
    diff = _diffed(tmp_path, base, head)
    assert diff["risk"]["findings"] == []
    report = (tmp_path / "diff" / "diff.md").read_text(encoding="utf-8")
    assert "New under an excluded path" not in report


def test_removed_input_alone_is_no_finding(tmp_path):
    base = _scanned(tmp_path, "base", {**BASE, "web.yaml": WEB}, *TEMPLATES)
    head = _scanned(tmp_path, "head", BASE, *TEMPLATES)
    assert _inputs_findings(_diffed(tmp_path, base, head)) == []


def test_file_taken_out_of_an_excluded_path_is_no_finding(tmp_path):
    base = _scanned(
        tmp_path, "base", {**BASE, "chart/templates/old.yaml": TEMPLATE}, *TEMPLATES
    )
    head = _scanned(
        tmp_path, "head", {"chart/templates/svc.yaml": TEMPLATE}, *TEMPLATES
    )
    assert _inputs_findings(_diffed(tmp_path, base, head)) == []


def test_input_that_a_new_pattern_excludes_is_a_finding(tmp_path):
    """The file stays where it is and the head is scanned with one more
    pattern, which a diff of two stored scans can meet."""
    base = _scanned(tmp_path, "base", BASE, *TEMPLATES)
    head = _scanned(tmp_path, "head", BASE, *TEMPLATES, "--exclude", "db.yaml")
    (finding,) = _inputs_findings(_diffed(tmp_path, base, head))
    assert finding["removed_inputs"] == ["db.yaml"]
    assert finding["excluded_inputs"] == ["db.yaml"]


def test_finding_stands_beside_those_of_the_graph(tmp_path):
    base = _scanned(tmp_path, "base", {**BASE, "web.yaml": WEB}, *TEMPLATES)
    head = _scanned(
        tmp_path,
        "head",
        {**MOVED, "web.yaml": WEB.replace("ClusterIP", "LoadBalancer")},
        *TEMPLATES,
    )
    diff = _diffed(tmp_path, base, head)
    kinds = [item["kind"] for item in diff["risk"]["findings"]]
    assert kinds.count("inputs") == 1
    assert set(kinds) == {"inputs", "node", "edge"}
    scores = [item["score"] for item in diff["risk"]["findings"]]
    assert scores == sorted(scores, reverse=True)
    assert diff["risk"]["summary"]["total_score"] == sum(scores)
    assert diff["risk"]["summary"]["added_findings"] == len(scores)


def test_reason_names_five_files_of_each_list_and_counts_the_rest(tmp_path):
    inputs = {
        f"svc{index}.yaml": SERVICE.format(name=f"s{index}", kind="ClusterIP")
        for index in range(7)
    }
    moved = {f"chart/templates/t{index}.yaml": TEMPLATE for index in range(6)}
    base = _scanned(tmp_path, "base", {**BASE, **inputs}, *TEMPLATES)
    head = _scanned(tmp_path, "head", {**BASE, **moved}, *TEMPLATES)
    (finding,) = _inputs_findings(_diffed(tmp_path, base, head))
    assert finding["signals"] == ["inputs_removed=7", "excluded_inputs_added=6"]
    assert finding["removed_inputs"] == sorted(inputs)
    assert finding["excluded_inputs"] == sorted(moved)
    assert finding["score"] == 5
    assert finding["reason"] == (
        "7 inputs are no longer read (svc0.yaml, svc1.yaml, svc2.yaml, "
        "svc3.yaml, svc4.yaml and 2 more) and 6 files are new under an "
        "excluded path (chart/templates/t0.yaml, chart/templates/t1.yaml, "
        "chart/templates/t2.yaml, chart/templates/t3.yaml, "
        "chart/templates/t4.yaml and 1 more)"
    )


def test_reason_names_all_of_five_files(tmp_path):
    inputs = {
        f"svc{index}.yaml": SERVICE.format(name=f"s{index}", kind="ClusterIP")
        for index in range(5)
    }
    moved = {f"chart/templates/t{index}.yaml": TEMPLATE for index in range(5)}
    base = _scanned(tmp_path, "base", {**BASE, **inputs}, *TEMPLATES)
    head = _scanned(tmp_path, "head", {**BASE, **moved}, *TEMPLATES)
    (finding,) = _inputs_findings(_diffed(tmp_path, base, head))
    assert finding["reason"] == (
        f"5 inputs are no longer read ({', '.join(sorted(inputs))}) and 5 files "
        f"are new under an excluded path ({', '.join(sorted(moved))})"
    )


def test_review_names_twenty_new_files_and_counts_the_rest(tmp_path):
    added = {f"chart/templates/t{index:02}.yaml": TEMPLATE for index in range(22)}
    base = _scanned(tmp_path, "base", BASE, *TEMPLATES)
    head = _scanned(tmp_path, "head", {**BASE, **added}, *TEMPLATES)
    _diffed(tmp_path, base, head)
    report = (tmp_path / "diff" / "diff.md").read_text(encoding="utf-8")
    assert (
        "  - New under an excluded path: "
        + ", ".join(sorted(added)[:20])
        + " and 2 more\n"
    ) in report


def test_explain_prints_the_finding(tmp_path):
    base = _scanned(tmp_path, "base", BASE, *TEMPLATES)
    head = _scanned(tmp_path, "head", MOVED, *TEMPLATES)
    _diffed(tmp_path, base, head)
    result = CliRunner().invoke(
        app, ["explain", "--diff", str(tmp_path / "diff" / "diff.json")]
    )
    assert result.exit_code == 0, result.output
    assert (
        f"[MEDIUM score=5] {FINDING_ID}: 1 input is no longer read (db.yaml) "
        "and 1 file is new under an excluded path (chart/templates/db.yaml)"
    ) in result.output
    assert "(None)" not in result.output


def test_policy_reads_the_finding_from_the_diff_alone(tmp_path):
    """The lists are in the diff, so the risk is the same without the scans."""
    base = _scanned(tmp_path, "base", BASE, *TEMPLATES)
    head = _scanned(tmp_path, "head", MOVED, *TEMPLATES)
    _diffed(tmp_path, base, head)
    rules = "rules:\n  - type: max_total_risk_score\n    threshold: 4\n"
    alone = _policy(tmp_path, rules)
    assert alone.exit_code == 1
    assert "risk" in alone.output.lower()
    snapshots = _policy(
        tmp_path,
        rules,
        "--base-snapshot",
        str(base / "boundaries.json"),
        "--head-snapshot",
        str(head / "boundaries.json"),
    )
    assert snapshots.exit_code == 1


# Scans that recorded no list.


def _forget(graph):
    del graph["coverage"]["excluded_inputs"]


def test_scan_of_an_earlier_version_is_read(tmp_path):
    base = _edit(_scanned(tmp_path, "base", BASE, *TEMPLATES), _forget)
    head = _scanned(tmp_path, "head", MOVED, *TEMPLATES)
    diff = _diffed(tmp_path, base, head)
    assert "excluded_inputs" not in diff["coverage"]["base"]
    assert diff["coverage"]["base"]["excluded"] == ["chart/templates/"]
    assert diff["coverage"]["head"]["excluded_inputs"]


@pytest.mark.parametrize("side", ["base", "head"])
def test_side_without_a_list_gives_no_finding(tmp_path, side):
    """What is new cannot be told, and the rule is what says so."""
    scans = {
        "base": _scanned(tmp_path, "base", BASE, *TEMPLATES),
        "head": _scanned(tmp_path, "head", MOVED, *TEMPLATES),
    }
    _edit(scans[side], _forget)
    diff = _diffed(tmp_path, scans["base"], scans["head"])
    assert _inputs_findings(diff) == []
    report = (tmp_path / "diff" / "diff.md").read_text(encoding="utf-8")
    assert "New under an excluded path" not in report


@pytest.mark.parametrize(
    "value",
    ["chart/templates/a.yaml", [""], [1], [None], {"a.yaml": 1}, None, [["a.yaml"]]],
)
def test_malformed_list_in_an_artifact_is_refused(tmp_path, value):
    base = _scanned(tmp_path, "base", BASE, *TEMPLATES)
    head = _edit(
        _scanned(tmp_path, "head", BASE, *TEMPLATES),
        lambda graph: graph["coverage"].update(excluded_inputs=value),
    )
    result, _ = _diff(tmp_path, base, head)
    assert result.exit_code == 1
    assert "coverage excluded_inputs must be an array of paths" in result.output


@pytest.mark.parametrize(
    "name",
    ["db.yaml", "chart/templates.yaml", "chart/template/a.yaml", "chart/templates/"],
)
def test_listed_file_outside_the_excluded_paths_is_refused(tmp_path, name):
    base = _scanned(tmp_path, "base", BASE, *TEMPLATES)
    head = _edit(
        _scanned(tmp_path, "head", BASE, *TEMPLATES),
        lambda graph: graph["coverage"]["excluded_inputs"].append(name),
    )
    result, _ = _diff(tmp_path, base, head)
    assert result.exit_code == 1
    assert "coverage excluded_inputs must be under the excluded paths" in result.output


def test_listed_file_that_only_begins_like_an_excluded_file_is_refused(tmp_path):
    base = _scanned(tmp_path, "base", BASE, *TEMPLATES)
    head = _edit(
        _scanned(tmp_path, "head", BASE, *TEMPLATES, "--exclude", "db.yaml"),
        lambda graph: graph["coverage"]["excluded_inputs"].append("db.yaml.tf"),
    )
    result, _ = _diff(tmp_path, base, head)
    assert result.exit_code == 1
    assert "coverage excluded_inputs must be under the excluded paths" in result.output


def test_list_without_an_excluded_path_is_refused(tmp_path):
    base = _scanned(tmp_path, "base", BASE, *TEMPLATES)
    head = _edit(
        _scanned(tmp_path, "head", {"db.yaml": DB}),
        lambda graph: graph["coverage"].update(excluded_inputs=["x.yaml"]),
    )
    result, _ = _diff(tmp_path, base, head)
    assert result.exit_code == 1
    assert "coverage excluded_inputs must be under the excluded paths" in result.output


# The rule.

BLOCK = f"rules:\n  - type: {RULE}\n"


def test_rule_blocks_the_moved_manifest(tmp_path):
    base = _scanned(tmp_path, "base", BASE, *TEMPLATES)
    head = _scanned(tmp_path, "head", MOVED, *TEMPLATES)
    _diffed(tmp_path, base, head)
    result = _policy(tmp_path, BLOCK)
    assert result.exit_code == 1
    assert (
        "1 file is new under an excluded path: chart/templates/db.yaml "
        f"(rule {RULE})"
    ) in result.output
    assert "[HIGH score=7]" in result.output


def test_rule_blocks_a_new_file_while_every_input_is_read(tmp_path):
    """A manifest can also be written there to begin with, so the rule does
    not wait for an input to leave."""
    base = _scanned(tmp_path, "base", BASE, *TEMPLATES)
    head = _scanned(
        tmp_path,
        "head",
        {**BASE, "chart/templates/b.yaml": EXPOSED, "chart/templates/a.tf": "x\n"},
        *TEMPLATES,
    )
    assert _diffed(tmp_path, base, head)["risk"]["findings"] == []
    result = _policy(tmp_path, BLOCK)
    assert result.exit_code == 1
    assert (
        "2 files are new under an excluded path: chart/templates/a.tf, "
        "chart/templates/b.yaml"
    ) in result.output


def test_rule_passes_an_edit_and_a_removal_under_an_excluded_path(tmp_path):
    base = _scanned(
        tmp_path, "base", {**BASE, "chart/templates/old.yaml": TEMPLATE}, *TEMPLATES
    )
    head = _scanned(
        tmp_path, "head", {**BASE, "chart/templates/svc.yaml": EXPOSED}, *TEMPLATES
    )
    _diffed(tmp_path, base, head)
    result = _policy(tmp_path, BLOCK)
    assert result.exit_code == 0, result.output


def test_rule_passes_scans_without_an_exclusion(tmp_path):
    base = _scanned(tmp_path, "base", {"db.yaml": DB})
    head = _scanned(tmp_path, "head", {"db.yaml": EXPOSED})
    _diffed(tmp_path, base, head)
    result = _policy(tmp_path, BLOCK)
    assert result.exit_code == 0, result.output


def test_rule_names_five_files_and_counts_the_rest(tmp_path):
    added = {f"chart/templates/t{index}.yaml": TEMPLATE for index in range(7)}
    base = _scanned(tmp_path, "base", BASE, *TEMPLATES)
    head = _scanned(tmp_path, "head", {**BASE, **added}, *TEMPLATES)
    _diffed(tmp_path, base, head)
    result = _policy(tmp_path, BLOCK)
    assert result.exit_code == 1
    assert (
        "7 files are new under an excluded path: chart/templates/t0.yaml, "
        "chart/templates/t1.yaml, chart/templates/t2.yaml, "
        "chart/templates/t3.yaml, chart/templates/t4.yaml and 2 more"
    ) in " ".join(result.output.split())


@pytest.mark.parametrize("side", ["base", "head"])
def test_rule_blocks_when_a_side_recorded_no_list(tmp_path, side):
    """Passing would let a scan of an earlier version hide what is new."""
    scans = {
        "base": _scanned(tmp_path, "base", BASE, *TEMPLATES),
        "head": _scanned(tmp_path, "head", BASE, *TEMPLATES),
    }
    _edit(scans[side], _forget)
    _diffed(tmp_path, scans["base"], scans["head"])
    result = _policy(tmp_path, BLOCK)
    assert result.exit_code == 1
    assert (
        f"Violation [HIGH score=7] The {side} scan does not record the files "
        f"under its excluded paths (rule {RULE})"
    ) in " ".join(result.output.split())


@pytest.mark.parametrize("side", ["base", "head"])
def test_rule_blocks_when_a_side_has_no_coverage(tmp_path, side):
    scans = {
        "base": _scanned(tmp_path, "base", BASE, *TEMPLATES),
        "head": _scanned(tmp_path, "head", BASE, *TEMPLATES),
    }
    _edit(scans[side], lambda graph: graph.pop("coverage"))
    _diffed(tmp_path, scans["base"], scans["head"])
    result = _policy(tmp_path, BLOCK)
    assert result.exit_code == 1
    assert f"Scan coverage unavailable for {side} (rule {RULE})" in result.output


def test_violation_carries_every_new_file(tmp_path):
    added = {f"chart/templates/t{index}.yaml": TEMPLATE for index in range(7)}
    base = _scanned(tmp_path, "base", BASE, *TEMPLATES)
    head = _scanned(tmp_path, "head", {**BASE, **added}, *TEMPLATES)
    diff = compute_diff(
        read_graph(base / "boundaries.json"), read_graph(head / "boundaries.json")
    )
    policy = tmp_path / "policy.yaml"
    policy.write_text(BLOCK, encoding="utf-8")
    (violation,) = check_policy(diff, str(policy))
    assert violation["rule"] == RULE
    assert (violation["severity"], violation["score"]) == ("high", 7)
    assert violation["context"] == {
        "excluded_inputs": sorted(added),
        "evidence": [{"file": name} for name in sorted(added)],
    }


def test_rule_takes_no_setting(tmp_path):
    base = _scanned(tmp_path, "base", BASE, *TEMPLATES)
    _diffed(tmp_path, base, base)
    assert _policy(tmp_path, BLOCK).exit_code == 0
    result = _policy(tmp_path, BLOCK + "    paths: [chart]\n")
    assert result.exit_code == 1
    assert "Rule 1 has unknown settings" in result.output


def test_review_names_the_files_that_the_rule_blocks(tmp_path):
    base = _scanned(tmp_path, "base", BASE, *TEMPLATES)
    head = _scanned(tmp_path, "head", MOVED, *TEMPLATES)
    _diffed(tmp_path, base, head)
    report = tmp_path / "review.md"
    result = _policy(tmp_path, BLOCK, "--report", str(report))
    assert result.exit_code == 1
    review = report.read_text(encoding="utf-8")
    assert (
        f"- Block, rule `{RULE}`: 1 file is new under an excluded path: "
        "chart/templates/db.yaml\n  - Source: chart/templates/db.yaml\n"
    ) in review


# The documentation.


def _section(heading):
    start = README.index(f"\n{heading}\n")
    level = heading.split(" ", 1)[0]
    end = len(README)
    for marker in ("#" * count + " " for count in range(1, len(level) + 1)):
        found = README.find(f"\n{marker}", start + 1)
        if found != -1:
            end = min(end, found)
    return README[start:end]


def test_readme_describes_the_list_the_finding_and_the_rule():
    section = _section("### Excluding paths")
    assert "`coverage.excluded_inputs`" in section
    assert f"`{RULE}`" in section
    assert f"`{FINDING_ID}`" in section
    assert "issues/63" not in README


def test_readme_lists_the_rule_among_the_rule_types():
    assert f"| `{RULE}` | none |" in README
