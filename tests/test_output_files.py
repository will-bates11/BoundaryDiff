"""An output file appears under its name only once it is complete."""

import json
import os
import sys

import pytest

from boundarydiff.cli import _write_diff_output
from boundarydiff.diff.diff import Diff
from boundarydiff.diff.risk import assess_diff_risk
from boundarydiff.model.boundary import BoundaryGraph, Node, NodeType
from boundarydiff.render.dot import render_dot
from boundarydiff.render.files import output_file
from boundarydiff.render.html import render_html
from boundarydiff.render.json import render_json
from boundarydiff.render.md import render_md
from boundarydiff.render.review import write_review

posix_only = pytest.mark.skipif(
    sys.platform == "win32", reason="POSIX file modes and symbolic links"
)


def _graph(metadata=None):
    return BoundaryGraph(
        [
            Node("workload:default:web", NodeType.WORKLOAD, "web", {}),
            Node("workload:default:zzz", NodeType.WORKLOAD, "zzz", metadata or {}),
        ],
        [],
    )


def _names(directory):
    return sorted(path.name for path in directory.iterdir())


# JSON cannot write a set, so the encoder fails after the first node is out.
UNWRITABLE = {"value": {"a"}}


def test_failed_scan_output_leaves_no_file(tmp_path):
    with pytest.raises(TypeError):
        render_json(_graph(UNWRITABLE), str(tmp_path))

    assert _names(tmp_path) == []


def test_failed_scan_output_keeps_the_earlier_artifact(tmp_path):
    render_json(_graph(), str(tmp_path))
    earlier = (tmp_path / "boundaries.json").read_bytes()

    with pytest.raises(TypeError):
        render_json(_graph(UNWRITABLE), str(tmp_path))

    assert (tmp_path / "boundaries.json").read_bytes() == earlier
    assert _names(tmp_path) == ["boundaries.json"]


def test_failed_diff_output_leaves_no_file(tmp_path):
    diff = Diff([], [], [], [])
    risk = {"findings": [], "total_score": 0, "unwritable": {"a"}}

    with pytest.raises(TypeError):
        _write_diff_output(diff, str(tmp_path), risk)

    assert _names(tmp_path) == []


def test_failed_review_leaves_no_file(tmp_path):
    diff = Diff([_graph().nodes[0]], [], [], [])
    risk = assess_diff_risk(diff)
    # A finding that is not a record stops the writer below the heading.
    risk["findings"].insert(0, None)

    with pytest.raises((AttributeError, KeyError, TypeError)):
        write_review(tmp_path / "diff.md", diff, risk)

    assert _names(tmp_path) == []


def test_failed_review_keeps_the_earlier_report(tmp_path):
    diff = Diff([_graph().nodes[0]], [], [], [])
    risk = assess_diff_risk(diff)
    write_review(tmp_path / "diff.md", diff, risk)
    earlier = (tmp_path / "diff.md").read_bytes()
    risk["findings"].insert(0, None)

    with pytest.raises((AttributeError, KeyError, TypeError)):
        write_review(tmp_path / "diff.md", diff, risk)

    assert (tmp_path / "diff.md").read_bytes() == earlier
    assert _names(tmp_path) == ["diff.md"]


def _write_diff(graph, out_dir):
    diff = Diff(graph.nodes, [], [], [])
    _write_diff_output(diff, out_dir, assess_diff_risk(diff))


@pytest.mark.parametrize(
    "render,name",
    [
        (render_json, "boundaries.json"),
        (render_dot, "boundaries.dot"),
        (render_md, "boundaries.md"),
        (render_html, "boundaries.html"),
        (_write_diff, "diff.json"),
        (_write_diff, "diff.md"),
    ],
)
def test_each_output_replaces_its_file_and_does_not_write_into_it(
    tmp_path, render, name
):
    # A second name for the earlier file shows whether the bytes were written
    # into it, which is what would leave it cut short after a failure.
    out = tmp_path / "out"
    out.mkdir()
    kept = tmp_path / "kept"
    kept.write_text("earlier", encoding="utf-8")
    os.link(kept, out / name)

    render(_graph(), str(out))

    assert kept.read_text(encoding="utf-8") == "earlier"
    assert (out / name).read_text(encoding="utf-8") not in ("", "earlier")
    assert all(not path.name.startswith(".") for path in out.iterdir())


def test_output_file_writes_the_text(tmp_path):
    target = tmp_path / "report.md"

    with output_file(target) as file:
        file.write("first\n")
        file.write("second \u00e9\n")

    assert target.read_text(encoding="utf-8") == "first\nsecond \u00e9\n"
    assert _names(tmp_path) == ["report.md"]


def test_output_file_ends_lines_as_a_text_file_does(tmp_path):
    with output_file(tmp_path / "a.txt") as file:
        file.write("one\ntwo\n")
    with open(tmp_path / "b.txt", "w", encoding="utf-8") as file:
        file.write("one\ntwo\n")

    assert (tmp_path / "a.txt").read_bytes() == (tmp_path / "b.txt").read_bytes()


def test_output_file_is_not_visible_until_it_is_complete(tmp_path):
    target = tmp_path / "report.md"

    with output_file(target) as file:
        file.write("partial")
        file.flush()
        assert not target.exists()

    assert target.read_text(encoding="utf-8") == "partial"


def test_output_file_replaces_an_earlier_file_only_at_the_end(tmp_path):
    target = tmp_path / "report.md"
    target.write_text("earlier", encoding="utf-8")

    with output_file(target) as file:
        file.write("later")
        file.flush()
        assert target.read_text(encoding="utf-8") == "earlier"

    assert target.read_text(encoding="utf-8") == "later"
    assert _names(tmp_path) == ["report.md"]


def test_output_file_removes_what_it_wrote_when_the_writer_fails(tmp_path):
    target = tmp_path / "report.md"
    target.write_text("earlier", encoding="utf-8")

    with pytest.raises(RuntimeError, match="stop"):
        with output_file(target) as file:
            file.write("partial")
            raise RuntimeError("stop")

    assert target.read_text(encoding="utf-8") == "earlier"
    assert _names(tmp_path) == ["report.md"]


def test_output_file_removes_what_it_wrote_when_interrupted(tmp_path):
    with pytest.raises(KeyboardInterrupt):
        with output_file(tmp_path / "report.md") as file:
            file.write("partial")
            raise KeyboardInterrupt

    assert _names(tmp_path) == []


def test_output_file_reports_a_missing_directory(tmp_path):
    with pytest.raises(FileNotFoundError):
        with output_file(tmp_path / "absent" / "report.md") as file:
            file.write("text")

    assert _names(tmp_path) == []


def test_output_file_reports_a_directory_in_its_place(tmp_path):
    (tmp_path / "report.md").mkdir()

    with pytest.raises(OSError):
        with output_file(tmp_path / "report.md") as file:
            file.write("text")

    assert _names(tmp_path) == ["report.md"]
    assert (tmp_path / "report.md").is_dir()


@posix_only
def test_output_file_has_the_mode_of_an_ordinary_new_file(tmp_path):
    with output_file(tmp_path / "a.txt") as file:
        file.write("text")
    with open(tmp_path / "b.txt", "w", encoding="utf-8") as file:
        file.write("text")

    mode = (tmp_path / "a.txt").stat().st_mode & 0o777
    assert mode == (tmp_path / "b.txt").stat().st_mode & 0o777


@posix_only
def test_output_file_replaces_a_link_and_leaves_its_target(tmp_path):
    outside = tmp_path / "outside.txt"
    outside.write_text("untouched", encoding="utf-8")
    out = tmp_path / "out"
    out.mkdir()
    (out / "report.md").symlink_to(outside)

    with output_file(out / "report.md") as file:
        file.write("report")

    assert outside.read_text(encoding="utf-8") == "untouched"
    assert not (out / "report.md").is_symlink()
    assert (out / "report.md").read_text(encoding="utf-8") == "report"


def test_written_artifact_is_unchanged_by_the_way_it_is_written(tmp_path):
    render_json(_graph({"rules": []}), str(tmp_path))

    data = json.loads((tmp_path / "boundaries.json").read_text(encoding="utf-8"))
    assert [node["id"] for node in data["nodes"]] == [
        "workload:default:web",
        "workload:default:zzz",
    ]
    text = (tmp_path / "boundaries.json").read_text(encoding="utf-8")
    assert text == json.dumps(data, indent=2, sort_keys=True)
