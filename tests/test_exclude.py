"""Paths that a scan is told not to read.

A scan stops at the first file it cannot parse, and a repository with Helm
templates, vendored trees, or links cannot be scanned at all. --exclude takes
such paths out. Nothing under them is analyzed, so the scan lists every
excluded path in its coverage, where a reviewer sees what was left out. The
scan stays complete. Without the option a scan fails as it did before.
"""

import json
import os
import shutil
import subprocess

import pytest
from typer.testing import CliRunner

from boundarydiff.cli import app, merge_graphs
from boundarydiff.model.boundary import BoundaryGraph
from boundarydiff.model.coverage import ScanCoverage
from boundarydiff.parsers.source import PathExclusions

SERVICE = """apiVersion: v1
kind: Service
metadata:
  name: web
  namespace: shop
spec:
  type: LoadBalancer
  selector: {app: web}
  ports:
    - port: 80
"""
TEMPLATE = "apiVersion: v1\nkind: Service\nmetadata:\n  name: {{ .Release.Name }}\n"
TAGGED = "Resources:\n  Bucket:\n    Name: !Ref BucketName\n"
GROUP = 'resource "aws_security_group" "web" {}\n'
BROKEN_TERRAFORM = 'resource "aws_security_group" {\n'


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


def _exclude(*patterns):
    return [option for pattern in patterns for option in ("--exclude", pattern)]


def _coverage(out):
    return json.loads((out / "boundaries.json").read_text(encoding="utf-8"))["coverage"]


def _nodes(out):
    graph = json.loads((out / "boundaries.json").read_text(encoding="utf-8"))
    return {node["id"] for node in graph["nodes"]}


def _link(target, link, directory=False):
    try:
        os.symlink(target, link, target_is_directory=directory)
    except (OSError, NotImplementedError):
        pytest.skip("the platform does not allow creating a symlink")


# What a pattern covers.


@pytest.mark.parametrize(
    "pattern,path,covered",
    [
        ("chart/templates", "chart/templates/svc.yaml", "chart/templates/"),
        ("chart/templates/", "chart/templates/svc.yaml", "chart/templates/"),
        ("chart/templates", "chart/templates/a/b.yaml", "chart/templates/"),
        ("chart/templates", "chart/values.yaml", None),
        ("chart/templates", "chart/templates.yaml", None),
        # A pattern starts at the scan root.
        ("chart/templates", "other/chart/templates/svc.yaml", None),
        ("templates", "chart/templates/svc.yaml", None),
        ("svc.yaml", "svc.yaml", "svc.yaml"),
        ("svc.yaml", "a/svc.yaml", None),
        # * and ? stay within one segment.
        ("*.yaml", "svc.yaml", "svc.yaml"),
        ("*.yaml", "a/svc.yaml", None),
        ("a/*", "a/b/c.yaml", "a/b/"),
        ("a/*/c.yaml", "a/b/c.yaml", "a/b/c.yaml"),
        ("a/*/c.yaml", "a/b/x/c.yaml", None),
        ("a?.tf", "ab.tf", "ab.tf"),
        ("a?.tf", "a/.tf", None),
        ("a?.tf", "a.tf", None),
        # ** crosses segments, and none at all.
        ("**/node_modules", "node_modules/x.yaml", "node_modules/"),
        ("**/node_modules", "a/b/node_modules/x.yaml", "a/b/node_modules/"),
        ("**/node_modules", "a/node_modules_2/x.yaml", None),
        ("**/*.tpl.yaml", "a/b/c.tpl.yaml", "a/b/c.tpl.yaml"),
        ("**/*.tpl.yaml", "c.tpl.yaml", "c.tpl.yaml"),
        ("a/**/c.yaml", "a/c.yaml", "a/c.yaml"),
        ("a/**/c.yaml", "a/x/y/c.yaml", "a/x/y/c.yaml"),
        ("a/**/c.yaml", "b/a/c.yaml", None),
        ("a/**", "a/b/c.yaml", "a/b/"),
        ("a/**", "a", None),
        ("**", "a/b.yaml", "a/"),
        # Every other character stands for itself.
        ("a.yaml", "axyaml", None),
        ("[ab].yaml", "a.yaml", None),
        ("[ab].yaml", "[ab].yaml", "[ab].yaml"),
        ("a+b/(c)", "a+b/(c)/d.yaml", "a+b/(c)/"),
        # Names are compared as written.
        ("Chart", "chart/a.yaml", None),
    ],
)
def test_pattern_covers(pattern, path, covered):
    assert PathExclusions([pattern]).covering(path) == covered


def test_the_topmost_covered_directory_is_named():
    exclusions = PathExclusions(["a/b/c", "a"])
    assert exclusions.covering("a/b/c/d.yaml") == "a/"


def test_no_patterns_cover_nothing():
    assert PathExclusions([]).covering("a/b.yaml") is None


@pytest.mark.parametrize(
    "pattern",
    ["", "/", "/abs", "a\\b", "..", "../x", "a/../b", "a//b", "./a", "a/.", "//"],
)
def test_pattern_that_is_no_relative_path_is_refused(tmp_path, pattern):
    with pytest.raises(ValueError, match="--exclude"):
        PathExclusions([pattern])
    root = _tree(tmp_path / "repo", {"svc.yaml": SERVICE})
    result = _scan(root, tmp_path / "out", "--exclude", pattern)
    assert result.exit_code == 1
    assert "--exclude" in result.output
    assert not (tmp_path / "out").exists()


# The default does not change.


@pytest.mark.parametrize(
    "name,contents,message",
    [
        ("chart/templates/svc.yaml", TEMPLATE, "chart/templates/svc.yaml:4: invalid"),
        ("cfn/stack.yaml", TAGGED, "cfn/stack.yaml"),
        ("infra/main.tf", BROKEN_TERRAFORM, "infra/main.tf"),
    ],
)
def test_unreadable_file_ends_the_scan_without_the_option(
    tmp_path, name, contents, message
):
    root = _tree(tmp_path / "repo", {"svc.yaml": SERVICE, name: contents})
    result = _scan(root, tmp_path / "out")
    assert result.exit_code == 1
    assert message in result.output
    assert not (tmp_path / "out" / "boundaries.json").exists()


def test_scan_without_the_option_records_no_exclusion(tmp_path):
    root = _tree(tmp_path / "repo", {"svc.yaml": SERVICE})
    assert _scan(root, tmp_path / "out").exit_code == 0
    assert "excluded" not in _coverage(tmp_path / "out")


def test_pattern_that_covers_nothing_records_no_exclusion(tmp_path):
    root = _tree(tmp_path / "repo", {"svc.yaml": SERVICE})
    assert _scan(root, tmp_path / "out", *_exclude("vendor")).exit_code == 0
    coverage = _coverage(tmp_path / "out")
    assert "excluded" not in coverage
    assert coverage["inputs"] == ["svc.yaml"]


# What the option takes out, and what it records.


def test_helm_chart_is_scanned_with_its_templates_excluded(tmp_path):
    root = _tree(
        tmp_path / "repo",
        {
            "svc.yaml": SERVICE,
            "chart/app.yaml": SERVICE.replace("web", "app"),
            "chart/templates/svc.yaml": TEMPLATE,
            "chart/templates/deep/deploy.yaml": TEMPLATE,
        },
    )
    out = tmp_path / "out"
    result = _scan(root, out, "--require-complete", *_exclude("chart/templates"))
    assert result.exit_code == 0, result.output
    coverage = _coverage(out)
    assert coverage["status"] == "complete"
    assert coverage["excluded"] == ["chart/templates/"]
    assert coverage["inputs"] == ["chart/app.yaml", "svc.yaml"]
    assert coverage["gaps"] == []
    assert "1 path excluded" in result.output


@pytest.mark.parametrize(
    "name,contents",
    [("cfn/stack.yaml", TAGGED), ("infra/main.tf", BROKEN_TERRAFORM)],
)
def test_excluded_file_is_not_read_and_is_recorded(tmp_path, name, contents):
    root = _tree(tmp_path / "repo", {"svc.yaml": SERVICE, name: contents})
    out = tmp_path / "out"
    result = _scan(root, out, *_exclude(name))
    assert result.exit_code == 0, result.output
    assert _coverage(out)["excluded"] == [name]
    assert _coverage(out)["inputs"] == ["svc.yaml"]


def test_resources_under_an_excluded_path_are_not_in_the_graph(tmp_path):
    root = _tree(
        tmp_path / "repo",
        {"svc.yaml": SERVICE, "vendor/db.yaml": SERVICE.replace("web", "db")},
    )
    out = tmp_path / "out"
    assert _scan(root, out).exit_code == 0
    assert "workload:shop:db" in _nodes(out)
    assert _scan(root, out, *_exclude("vendor")).exit_code == 0
    assert "workload:shop:db" not in _nodes(out)
    assert "workload:shop:web" in _nodes(out)
    assert _coverage(out)["excluded"] == ["vendor/"]
    assert _coverage(out)["inputs"] == ["svc.yaml"]


def test_only_files_the_scan_would_read_are_recorded_one_by_one(tmp_path):
    root = _tree(
        tmp_path / "repo",
        {
            "svc.yaml": SERVICE,
            "a/one.tpl.yaml": TEMPLATE,
            "a/two.tpl.yml": TEMPLATE,
            "a/notes.tpl.md": "notes\n",
            "a/main.tpl.tf": BROKEN_TERRAFORM,
            "a/main.tpl.tf.json": "{}\n",
            "a/main.tpl.tofu": "x\n",
        },
    )
    out = tmp_path / "out"
    result = _scan(root, out, *_exclude("a/*.tpl.*"))
    assert result.exit_code == 0, result.output
    coverage = _coverage(out)
    assert coverage["excluded"] == [
        "a/main.tpl.tf",
        "a/main.tpl.tf.json",
        "a/main.tpl.tofu",
        "a/one.tpl.yaml",
        "a/two.tpl.yml",
    ]
    assert coverage["gaps"] == []
    assert "5 paths excluded" in result.output


def test_file_that_is_no_configuration_is_a_gap_unless_excluded(tmp_path):
    root = _tree(tmp_path / "repo", {"svc.yaml": SERVICE, "infra/main.tf.json": "[]\n"})
    out = tmp_path / "out"
    assert _scan(root, out).exit_code == 0
    assert [gap["code"] for gap in _coverage(out)["gaps"]] == [
        "terraform.file_format_unsupported"
    ]
    assert _scan(root, out, *_exclude("infra")).exit_code == 0
    assert _coverage(out)["gaps"] == []
    assert _coverage(out)["excluded"] == ["infra/"]


def test_directory_at_any_depth_is_excluded_and_each_is_recorded(tmp_path):
    root = _tree(
        tmp_path / "repo",
        {
            "svc.yaml": SERVICE,
            "node_modules/x/bad.yaml": TEMPLATE,
            "web/node_modules/y/bad.yaml": TEMPLATE,
            "web/app.yaml": SERVICE.replace("web", "app"),
        },
    )
    out = tmp_path / "out"
    result = _scan(root, out, *_exclude("**/node_modules"))
    assert result.exit_code == 0, result.output
    assert _coverage(out)["excluded"] == ["node_modules/", "web/node_modules/"]
    assert _coverage(out)["inputs"] == ["svc.yaml", "web/app.yaml"]


def test_several_patterns_are_recorded_sorted_and_once(tmp_path):
    root = _tree(
        tmp_path / "repo",
        {"svc.yaml": SERVICE, "b/bad.yaml": TEMPLATE, "a/bad.yaml": TEMPLATE},
    )
    out = tmp_path / "out"
    result = _scan(root, out, *_exclude("b", "a", "a/bad.yaml", "b/"))
    assert result.exit_code == 0, result.output
    assert _coverage(out)["excluded"] == ["a/", "b/"]


def test_pattern_does_not_reach_a_path_of_the_same_name_elsewhere(tmp_path):
    root = _tree(
        tmp_path / "repo",
        {"chart/templates/svc.yaml": TEMPLATE, "x/chart/templates/svc.yaml": TEMPLATE},
    )
    result = _scan(root, tmp_path / "out", *_exclude("chart/templates"))
    assert result.exit_code == 1
    assert "x/chart/templates/svc.yaml:4: invalid YAML" in result.output


def test_everything_excluded_is_an_empty_scan(tmp_path):
    root = _tree(tmp_path / "repo", {"a/svc.yaml": SERVICE})
    out = tmp_path / "out"
    assert _scan(root, out, *_exclude("**")).exit_code == 0
    assert _coverage(out)["status"] == "empty"
    assert _coverage(out)["excluded"] == ["a/"]
    assert _coverage(out)["inputs"] == []


def test_skipped_tool_directories_are_not_recorded(tmp_path):
    root = _tree(
        tmp_path / "repo",
        {"svc.yaml": SERVICE, ".terraform/modules/x/main.tf": BROKEN_TERRAFORM},
    )
    out = tmp_path / "out"
    assert _scan(root, out, *_exclude("vendor")).exit_code == 0
    assert "excluded" not in _coverage(out)


def test_option_needs_a_source_path(tmp_path):
    rendered = tmp_path / "rendered.yaml"
    rendered.write_text(SERVICE, encoding="utf-8")
    result = CliRunner().invoke(
        app,
        ["scan", "--rendered-kubernetes", str(rendered), "--rendered-by", "helm"]
        + ["--out", str(tmp_path / "out"), "--exclude", "vendor"],
    )
    assert result.exit_code == 1
    assert "--exclude applies to a source --path" in result.output
    result = CliRunner().invoke(
        app,
        ["scan", "--rendered-kubernetes", str(rendered), "--rendered-by", "helm"]
        + ["--out", str(tmp_path / "out")],
    )
    assert result.exit_code == 0, result.output
    assert "excluded" not in _coverage(tmp_path / "out")


def test_merged_graphs_keep_the_exclusions_of_each(tmp_path):
    graphs = [
        BoundaryGraph(
            [], [], coverage=ScanCoverage.collect(["a.yaml"], [], (), 0, excluded)
        )
        for excluded in (["v/", "b.yaml"], ["v/", "a/"])
    ]
    assert merge_graphs(graphs).coverage.excluded == ("a/", "b.yaml", "v/")


# Links.


def test_linked_directory_ends_the_scan_unless_excluded(tmp_path):
    root = _tree(tmp_path / "repo", {"svc.yaml": SERVICE})
    outside = _tree(tmp_path / "outside", {"db.yaml": SERVICE.replace("web", "db")})
    _link(outside, root / "linked", directory=True)
    out = tmp_path / "out"
    result = _scan(root, out)
    assert result.exit_code == 1
    assert "linked: symlink directory in scan input" in result.output
    result = _scan(root, out, *_exclude("linked"))
    assert result.exit_code == 0, result.output
    # A link is recorded by its name, as a link in a commit is.
    assert _coverage(out)["excluded"] == ["linked"]
    assert _nodes(out) >= {"workload:shop:web"}
    assert "workload:shop:db" not in _nodes(out)


def test_linked_file_ends_the_scan_unless_excluded(tmp_path):
    root = _tree(tmp_path / "repo", {"svc.yaml": SERVICE})
    outside = _tree(tmp_path / "outside", {"db.yaml": SERVICE.replace("web", "db")})
    _link(outside / "db.yaml", root / "db.yaml")
    out = tmp_path / "out"
    result = _scan(root, out)
    assert result.exit_code == 1
    assert "db.yaml" in result.output
    result = _scan(root, out, *_exclude("db.yaml"))
    assert result.exit_code == 0, result.output
    assert _coverage(out)["excluded"] == ["db.yaml"]
    assert "workload:shop:db" not in _nodes(out)


def test_excluded_link_is_recorded_whatever_its_name(tmp_path):
    root = _tree(tmp_path / "repo", {"svc.yaml": SERVICE, "docs/notes.md": "x\n"})
    _link(root / "docs" / "notes.md", root / "docs" / "latest")
    out = tmp_path / "out"
    assert _scan(root, out, *_exclude("docs/*")).exit_code == 0
    assert _coverage(out)["excluded"] == ["docs/latest"]


# Commits.


def _git(repo, *args, data=None):
    return subprocess.run(
        ["git", "-C", str(repo), *args], check=True, capture_output=True, input=data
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


def _commit(repo, message, files):
    _tree(repo, files)
    _git(repo, "add", "--all")
    _git(repo, "commit", "-m", message)


CHART = {
    "svc.yaml": SERVICE,
    "chart/templates/svc.yaml": TEMPLATE,
    "web/node_modules/y/bad.yaml": TEMPLATE,
    "a/one.tpl.yaml": TEMPLATE,
    "a/notes.tpl.md": "notes\n",
}
CHART_OPTIONS = _exclude("chart/templates", "**/node_modules", "a/*.tpl.*")
CHART_EXCLUDED = ["a/one.tpl.yaml", "chart/templates/", "web/node_modules/"]


def test_commit_is_scanned_with_the_same_exclusions_as_the_directory(repo, tmp_path):
    _commit(repo, "chart", CHART)
    result = _scan(repo, tmp_path / "ref", "--ref", "HEAD")
    assert result.exit_code == 1
    assert "invalid YAML" in result.output
    assert _scan(repo, tmp_path / "ref", "--ref", "HEAD", *CHART_OPTIONS).exit_code == 0
    assert _scan(repo, tmp_path / "dir", *CHART_OPTIONS).exit_code == 0
    assert _coverage(tmp_path / "ref") == _coverage(tmp_path / "dir")
    assert _coverage(tmp_path / "ref")["excluded"] == CHART_EXCLUDED


def test_excluded_directory_is_recorded_whatever_it_holds(repo, tmp_path):
    _commit(repo, "docs", {"svc.yaml": SERVICE, "docs/notes.md": "notes\n"})
    for name, options in (("dir", []), ("ref", ["--ref", "HEAD"])):
        out = tmp_path / name
        assert _scan(repo, out, *options, *_exclude("docs")).exit_code == 0
        assert _coverage(out)["excluded"] == ["docs/"]


def test_link_in_a_commit_ends_the_scan_unless_excluded(repo, tmp_path):
    _commit(repo, "base", {"svc.yaml": SERVICE})
    # Recorded in the index directly, so the test does not depend on the
    # platform allowing symlink creation.
    blob = _git(repo, "hash-object", "-w", "--stdin", data=b"svc.yaml").decode().strip()
    _git(repo, "update-index", "--add", "--cacheinfo", f"120000,{blob},docs/link.yaml")
    _git(repo, "update-index", "--add", "--cacheinfo", f"120000,{blob},docs/latest")
    _git(repo, "commit", "-m", "add links")
    out = tmp_path / "out"
    result = _scan(repo, out, "--ref", "HEAD")
    assert result.exit_code == 1
    assert "unsupported entry" in result.output
    # One link is excluded and the other is not.
    result = _scan(repo, out, "--ref", "HEAD", *_exclude("docs/link.yaml"))
    assert result.exit_code == 1
    assert "unsupported entry" in result.output
    result = _scan(repo, out, "--ref", "HEAD", *_exclude("docs"))
    assert result.exit_code == 0, result.output
    assert _coverage(out)["excluded"] == ["docs/"]
    # A link that is excluded by its own name is recorded whatever it is
    # called, since it is not a file the scan could have skipped unread.
    result = _scan(
        repo, out, "--ref", "HEAD", *_exclude("docs/link.yaml", "docs/latest")
    )
    assert result.exit_code == 0, result.output
    assert _coverage(out)["excluded"] == ["docs/latest", "docs/link.yaml"]


def test_pr_diff_excludes_on_both_sides_and_reports_it(repo, tmp_path):
    _commit(
        repo,
        "base",
        {**CHART, "svc.yaml": SERVICE.replace("LoadBalancer", "ClusterIP")},
    )
    _commit(repo, "expose", {"svc.yaml": SERVICE, "chart/templates/new.yaml": TEMPLATE})
    out = tmp_path / "diff"
    arguments = [
        "pr-diff",
        "--repo",
        str(repo),
        "--base-ref",
        "HEAD~1",
        "--out",
        str(out),
    ]
    result = CliRunner().invoke(app, arguments)
    assert result.exit_code == 1
    assert "invalid YAML" in result.output
    result = CliRunner().invoke(
        app, arguments + CHART_OPTIONS + ["--keep-scan-outputs"]
    )
    assert result.exit_code == 0, result.output
    diff = json.loads((out / "diff.json").read_text(encoding="utf-8"))
    assert diff["coverage"]["base"]["excluded"] == CHART_EXCLUDED
    assert diff["coverage"]["head"]["excluded"] == CHART_EXCLUDED
    assert diff["coverage"]["head"]["status"] == "complete"
    assert len(diff["added_edges"]) == 1
    assert _coverage(out / "head")["excluded"] == CHART_EXCLUDED
    report = (out / "diff.md").read_text(encoding="utf-8")
    assert "3 paths excluded" in report
    # The underscore is escaped for Markdown.
    listed = "a/one.tpl.yaml, chart/templates/, web/node\\_modules/"
    assert report.count(f"  - Excluded from the scan: {listed}\n") == 2
    assert "base complete (1 inputs, 0 gaps, 3 paths excluded)" in result.output


# Artifacts.


def _artifact(tmp_path, name, excluded):
    root = _tree(tmp_path / f"repo-{name}", {"svc.yaml": SERVICE, "v/x.yaml": TEMPLATE})
    out = tmp_path / name
    assert _scan(root, out, *_exclude("v")).exit_code == 0
    graph = json.loads((out / "boundaries.json").read_text(encoding="utf-8"))
    assert graph["coverage"]["excluded"] == ["v/"]
    graph["coverage"]["excluded"] = excluded
    (out / "boundaries.json").write_text(json.dumps(graph), encoding="utf-8")
    return out


def _diff(tmp_path, base, head):
    return CliRunner().invoke(
        app,
        ["diff", "--base", str(base), "--head", str(head)]
        + ["--out", str(tmp_path / "diff")],
    )


def test_diff_carries_the_exclusions_of_each_side(tmp_path):
    base = _artifact(tmp_path, "base", ["v/"])
    head = _artifact(tmp_path, "head", ["w/", "v/", "w/"])
    result = _diff(tmp_path, base, head)
    assert result.exit_code == 0, result.output
    diff = json.loads((tmp_path / "diff" / "diff.json").read_text(encoding="utf-8"))
    assert diff["coverage"]["base"]["excluded"] == ["v/"]
    assert diff["coverage"]["head"]["excluded"] == ["v/", "w/"]
    assert "1 path excluded" in result.output
    assert "2 paths excluded" in result.output


@pytest.mark.parametrize(
    "excluded", ["v/", [""], [1], [None], {"v/": 1}, None, [["v/"]]]
)
def test_malformed_exclusions_in_an_artifact_are_refused(tmp_path, excluded):
    base = _artifact(tmp_path, "base", ["v/"])
    head = _artifact(tmp_path, "head", excluded)
    result = _diff(tmp_path, base, head)
    assert result.exit_code == 1
    assert "coverage excluded must be an array of paths" in result.output
