"""Git ref scans must see exactly the committed content of the selected commit."""

import json
import shutil
import subprocess
import sys
import warnings
from pathlib import PureWindowsPath

import pytest
from typer.testing import CliRunner

from boundarydiff import cli
from boundarydiff.cli import app

OPEN_GROUP = """
resource "aws_security_group" "web" {
  name = "web"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
"""


def _git(repo, *args, data=None):
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        input=data,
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
    for name, contents in files.items():
        target = repo / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(contents, encoding="utf-8", newline="\n")
    _git(repo, "add", "--all")
    _git(repo, "commit", "-m", message)


@pytest.mark.parametrize(
    "attributes",
    ["infra/main.tf export-ignore\n", "infra export-ignore\n", "*.tf export-ignore\n"],
)
def test_export_ignore_cannot_hide_a_changed_file(repo, tmp_path, attributes):
    _commit(repo, "base", {"infra/main.tf": 'resource "aws_security_group" "web" {}\n'})
    _commit(
        repo,
        "open ssh and hide it",
        {"infra/main.tf": OPEN_GROUP, ".gitattributes": attributes},
    )
    out = tmp_path / "diff"
    result = CliRunner().invoke(
        app,
        ["pr-diff", "--repo", str(repo), "--base-ref", "HEAD~1", "--out", str(out)],
    )
    assert result.exit_code == 0, result.output
    diff = json.loads((out / "diff.json").read_text(encoding="utf-8"))
    assert [(edge["from_node"], edge["to_node"]) for edge in diff["added_edges"]] == [
        ("endpoint:public", "boundary:infra/web")
    ]
    assert diff["risk"]["summary"]["max_severity"] == "critical"


def test_snapshot_is_the_committed_bytes(repo, tmp_path):
    # export-subst and end-of-line attributes rewrite git archive output.
    manifest = "kind: Service\nmetadata:\n  name: $Format:%H$\n"
    _commit(
        repo,
        "attributes",
        {"svc.yaml": manifest, ".gitattributes": "*.yaml export-subst eol=crlf\n"},
    )
    out = tmp_path / "scan"
    result = CliRunner().invoke(
        app, ["scan", "--path", str(repo), "--ref", "HEAD", "--out", str(out)]
    )
    assert result.exit_code == 0, result.output
    graph = json.loads((out / "boundaries.json").read_text(encoding="utf-8"))
    assert [node["name"] for node in graph["nodes"]] == ["$Format:%H$"]


def test_symlink_entry_is_rejected(repo, tmp_path):
    _commit(repo, "base", {"svc.yaml": "kind: Service\nmetadata:\n  name: app\n"})
    # Record the link in the index directly so the test does not depend on
    # the platform allowing symlink creation.
    blob = _git(repo, "hash-object", "-w", "--stdin", data=b"svc.yaml").decode().strip()
    _git(repo, "update-index", "--add", "--cacheinfo", f"120000,{blob},link.yaml")
    _git(repo, "commit", "-m", "add link")
    out = tmp_path / "scan"
    result = CliRunner().invoke(
        app, ["scan", "--path", str(repo), "--ref", "HEAD", "--out", str(out)]
    )
    assert result.exit_code == 1
    assert "unsupported entry" in result.output
    assert not (out / "boundaries.json").exists()


def test_nested_paths_and_empty_files_are_exported(repo, tmp_path):
    _commit(
        repo,
        "nested",
        {
            "k8s/prod/svc.yaml": "kind: Service\nmetadata:\n  name: app\n",
            "k8s/prod/empty.yaml": "",
            "notes.txt": "not scanned\n",
        },
    )
    out = tmp_path / "scan"
    result = CliRunner().invoke(
        app, ["scan", "--path", str(repo), "--ref", "HEAD", "--out", str(out)]
    )
    assert result.exit_code == 0, result.output
    graph = json.loads((out / "boundaries.json").read_text(encoding="utf-8"))
    assert graph["coverage"]["inputs"] == ["k8s/prod/svc.yaml"]


# Names that Windows reserves.
#
# A commit can hold a file that Windows reads as a device, such as NUL or
# aux.yaml. A snapshot with one is refused on every system, so that a scan
# gives the same result wherever it runs. The names are listed in the code:
# pathlib held the check until Python 3.15 removed it, and a scan must not
# depend on the version of Python either.

MANIFEST = "kind: Service\nmetadata:\n  name: app\n"
RESERVED_NAMES = [
    "NUL",
    "nul",
    "con.yaml",
    "Aux.tf",
    "prn.txt",
    "COM1",
    "com9.yaml",
    "lpt1.yaml",
    "LPT9",
    "LPT\u00b9.yaml",
    "com\u00b2",
    "lpt\u00b3.txt",
    "CONIN$",
    "conout$.yaml",
    "nul .yaml",
    "nul.tar.gz",
    "aux.d",
]
RESERVED = RESERVED_NAMES + ["k8s/NUL/svc.yaml", "k8s/aux.d/svc.yaml"]
ORDINARY = [
    "null.yaml",
    "console.yaml",
    "com10.yaml",
    "com.yaml",
    "lpt.yaml",
    "lpt12.yaml",
    "auxiliary/svc.yaml",
    "svc.nul",
    "x.con.yaml",
    "nul-1.yaml",
    "conin.yaml",
    "com\u2074.yaml",
]


def _commit_entry(repo, name, contents=MANIFEST):
    """Commit a file by its name alone. Windows cannot hold some of these
    names in a directory, and Git for Windows refuses them unless told."""
    blob = _git(repo, "hash-object", "-w", "--stdin", data=contents.encode())
    entry = f"100644,{blob.decode().strip()},{name}"
    _git(
        repo,
        *("-c", "core.protectNTFS=false", "update-index", "--add"),
        *("--cacheinfo", entry),
    )
    _git(repo, "-c", "core.protectNTFS=false", "commit", "-m", "entry")


def _scan_ref(repo, out):
    return CliRunner().invoke(
        app, ["scan", "--path", str(repo), "--ref", "HEAD", "--out", str(out)]
    )


@pytest.mark.parametrize("name", RESERVED)
def test_commit_with_a_reserved_windows_name_is_refused(repo, tmp_path, name):
    _commit_entry(repo, "svc.yaml")
    _commit_entry(repo, name)
    result = _scan_ref(repo, tmp_path / "scan")
    assert result.exit_code == 1
    assert "Git snapshot contains an unsupported path" in result.output
    assert not (tmp_path / "scan" / "boundaries.json").exists()


@pytest.mark.parametrize("name", ORDINARY)
def test_commit_with_a_name_like_a_reserved_one_is_scanned(repo, tmp_path, name):
    _commit_entry(repo, name)
    result = _scan_ref(repo, tmp_path / "scan")
    assert result.exit_code == 0, result.output
    assert (tmp_path / "scan" / "boundaries.json").exists()


# Git for Windows reads a backslash in a path as a separator and refuses a
# colon, so a commit with either cannot be made there.
NOT_ON_WINDOWS = pytest.mark.skipif(
    sys.platform == "win32", reason="Git for Windows cannot record this path"
)
OTHER_REFUSED = [
    "svc.yaml.",
    "svc.yaml ",
    "k8s./svc.yaml",
    "k8s /svc.yaml",
    pytest.param("a:b.yaml", marks=NOT_ON_WINDOWS),
    pytest.param("k8s:1/svc.yaml", marks=NOT_ON_WINDOWS),
    pytest.param("a\\b.yaml", marks=NOT_ON_WINDOWS),
]


# The characters that Windows keeps for itself, and control characters.
REFUSED_CHARACTERS = [
    *("what?.yaml", "a*b.yaml", "a<b.yaml", "a>b.yaml", "a|b.yaml", 'a"b.yaml'),
    *("a\x01b.yaml", "a\tb.yaml", "a\nb.yaml", "a\x1fb.yaml", "Icon\r"),
    *("k8s?/svc.yaml", "k8s\t/svc.yaml"),
]
OTHER_REFUSED += REFUSED_CHARACTERS


@pytest.mark.parametrize("name", OTHER_REFUSED)
def test_commit_with_a_name_that_windows_cannot_hold_is_refused(repo, tmp_path, name):
    _commit_entry(repo, name)
    result = _scan_ref(repo, tmp_path / "scan")
    assert result.exit_code == 1
    assert "Git snapshot contains an unsupported path" in result.output
    assert not (tmp_path / "scan" / "boundaries.json").exists()


@pytest.mark.parametrize(
    "name", ["a b.yaml", "a\x7fb.yaml", "a\u00a0b.yaml", "\u00fc'%&!#$;.yaml"]
)
def test_commit_with_another_unusual_character_is_scanned(repo, tmp_path, name):
    _commit_entry(repo, name)
    result = _scan_ref(repo, tmp_path / "scan")
    assert result.exit_code == 0, result.output


@pytest.mark.parametrize(
    "name", ["vendor/aux.yaml", "vendor/NUL/svc.yaml", "vendor/what?.yaml"]
)
def test_reserved_name_under_an_excluded_path_is_not_checked(repo, tmp_path, name):
    # An excluded entry is not written, so its name cannot matter.
    _commit_entry(repo, "svc.yaml")
    _commit_entry(repo, name)
    result = CliRunner().invoke(
        app,
        ["scan", "--path", str(repo), "--ref", "HEAD", "--exclude", "vendor"]
        + ["--out", str(tmp_path / "scan")],
    )
    assert result.exit_code == 0, result.output
    graph = json.loads((tmp_path / "scan" / "boundaries.json").read_text("utf-8"))
    assert graph["coverage"]["inputs"] == ["svc.yaml"]
    assert graph["coverage"]["excluded_inputs"] == [name]


def test_pr_diff_refuses_a_reserved_windows_name_on_either_side(repo, tmp_path):
    _commit_entry(repo, "svc.yaml")
    _commit_entry(repo, "k8s/aux.yaml")
    _commit_entry(repo, "other.yaml")
    for base in ("HEAD~1", "HEAD~2"):
        result = CliRunner().invoke(
            app,
            ["pr-diff", "--repo", str(repo), "--base-ref", base, "--head-ref", "HEAD"]
            + ["--out", str(tmp_path / "diff")],
        )
        assert result.exit_code == 1
        assert "Git snapshot contains an unsupported path" in result.output


@pytest.mark.parametrize("name", RESERVED_NAMES)
def test_reserved_name_is_one_whatever_its_case(name):
    assert cli._reserved_on_windows(name) is True
    assert cli._reserved_on_windows(name.upper()) is True
    assert cli._reserved_on_windows(name.lower()) is True


@pytest.mark.parametrize(
    "name", [part for name in ORDINARY for part in name.split("/")] + ["k8s", "a"]
)
def test_name_like_a_reserved_one_is_not_reserved(name):
    assert cli._reserved_on_windows(name) is False
    assert cli._reserved_on_windows(name.upper()) is False


def test_blank_other_than_a_space_is_part_of_the_name():
    # Windows drops the spaces at the end of a name, and no other blank.
    assert cli._reserved_on_windows("nul\t") is False
    assert cli._reserved_on_windows("nul\u00a0") is False
    assert cli._reserved_on_windows("nul  ") is True


def test_reserved_names_are_those_that_pathlib_named():
    """The check that this one replaces. Python 3.15 no longer has it.

    From Python 3.13 on it also refused a name with a control character or
    one of the characters that Windows keeps for itself, which is no device
    name. The names here hold none of those."""
    if not hasattr(PureWindowsPath, "is_reserved"):
        pytest.skip("this Python has no PureWindowsPath.is_reserved")
    names = [part for name in RESERVED + ORDINARY for part in name.split("/")]
    names += [f"{stem}{digit}" for stem in ("com", "LPT") for digit in "0123456789"]
    names += ["a", "nul.", "NUL ", " nul", "n ul", "con.a.b", ".nul", "$CONIN"]
    assert len(set(names)) > 50
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        expected = {name: PureWindowsPath(name).is_reserved() for name in names}
    assert {name: cli._reserved_on_windows(name) for name in names} == expected
    assert sum(expected.values()) > 20


def test_reading_a_commit_gives_no_deprecation_warning_of_its_own(repo, tmp_path):
    """Python 3.13 and 3.14 warned for every part of every path."""
    _commit_entry(repo, "k8s/prod/svc.yaml")
    with warnings.catch_warnings():
        warnings.filterwarnings(
            "error", category=DeprecationWarning, module=r"boundarydiff(\.|$)"
        )
        result = _scan_ref(repo, tmp_path / "scan")
    assert result.exit_code == 0, result.output
    assert result.exception is None


def test_snapshot_listing_does_not_ask_pathlib_for_reserved_names():
    assert not hasattr(cli, "PureWindowsPath")


# A directory below the top of the repository.

GROUP = 'resource "aws_security_group" "{}" {{\n  name = "{}"\n}}\n'


def _scanned(path, out, *options):
    result = CliRunner().invoke(
        app, ["scan", "--path", str(path), "--out", str(out), *options]
    )
    assert result.exit_code == 0, result.output
    return json.loads((out / "boundaries.json").read_text(encoding="utf-8"))


@pytest.fixture
def nested(repo):
    _commit(
        repo,
        "base",
        {
            "infra/a.tf": GROUP.format("a", "a"),
            "infra/prod/b.tf": GROUP.format("b", "b"),
            "infra-old/c.tf": GROUP.format("c", "c"),
            "other/d.tf": GROUP.format("d", "d"),
        },
    )
    return repo


@pytest.mark.parametrize("name", ["infra", "infra/prod", "."])
def test_commit_of_a_subdirectory_is_that_subdirectory(nested, tmp_path, name):
    work = _scanned(nested / name, tmp_path / "work")
    commit = _scanned(nested / name, tmp_path / "commit", "--ref", "HEAD")
    assert commit["nodes"] == work["nodes"]
    assert commit["edges"] == work["edges"]
    assert commit["coverage"] == work["coverage"]


def test_exclusion_of_a_subdirectory_starts_at_it(nested, tmp_path):
    options = ("--exclude", "prod")
    work = _scanned(nested / "infra", tmp_path / "work", *options)
    commit = _scanned(nested / "infra", tmp_path / "commit", "--ref", "HEAD", *options)
    assert commit["coverage"] == work["coverage"]
    assert commit["coverage"]["excluded"] == ["prod/"]


def test_pr_diff_of_a_subdirectory(nested, tmp_path):
    _commit(nested, "head", {"other/e.tf": GROUP.format("e", "e")})
    _commit(nested, "head", {"infra/f.tf": GROUP.format("f", "f")})
    out = tmp_path / "diff"
    arguments = ["--base-ref", "HEAD~2", "--head-ref", "HEAD", "--out", str(out)]
    result = CliRunner().invoke(
        app, ["pr-diff", "--repo", str(nested / "infra"), *arguments]
    )
    assert result.exit_code == 0, result.output
    diff = json.loads((out / "diff.json").read_text(encoding="utf-8"))
    assert [node["id"] for node in diff["added_nodes"]] == ["boundary:f"]


def test_subdirectory_that_a_commit_does_not_have_is_empty(nested, tmp_path):
    _commit(nested, "head", {"new/f.tf": GROUP.format("f", "f")})
    old = _scanned(nested / "new", tmp_path / "old", "--ref", "HEAD~1")
    assert old["nodes"] == [] and old["coverage"]["status"] == "empty"


@pytest.mark.parametrize("mode", ["100644", "120000"])
def test_subdirectory_that_was_a_file_is_refused(nested, tmp_path, mode):
    _git(nested, "rm", "-r", "-q", "infra")
    blob = _git(nested, "hash-object", "-w", "--stdin", data=b"other").decode()
    _git(nested, "update-index", "--add", "--cacheinfo", mode, blob.strip(), "infra")
    _git(nested, "commit", "-m", "a file in its place")
    (nested / "infra").mkdir(exist_ok=True)
    result = CliRunner().invoke(
        app,
        ["scan", "--path", str(nested / "infra"), "--ref", "HEAD"]
        + ["--out", str(tmp_path / "out")],
    )
    assert result.exit_code == 1
    assert "not a directory" in result.output


def test_subdirectory_with_a_name_that_is_a_pattern(repo, tmp_path):
    files = {
        "[ab]é/a.tf": GROUP.format("a", "a"),
        "a/b.tf": GROUP.format("b", "b"),
    }
    _commit(repo, "base", files)
    commit = _scanned(repo / "[ab]é", tmp_path / "out", "--ref", "HEAD")
    assert [node["id"] for node in commit["nodes"]] == ["boundary:a"]
