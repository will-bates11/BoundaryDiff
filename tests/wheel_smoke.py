"""Validate a wheel and exercise its installed console commands on bundled inputs."""

import json
import shutil
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZipFile

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


def cli(*args, expected=0, cwd=None):
    proc = subprocess.run(
        ["boundarydiff", *map(str, args)],
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
        cwd=cwd,
    )
    assert proc.returncode == expected, proc.stdout + proc.stderr
    return proc.stdout


def smoke(wheel):
    with ZipFile(wheel) as archive:
        names = archive.namelist()
        assert "boundarydiff/cli.py" in names
        assert not any(name.startswith("tests/") for name in names)
        metadata_file = next(
            name for name in names if name.endswith(".dist-info/METADATA")
        )
        metadata = archive.read(metadata_file).decode("utf-8").splitlines()
        assert "License-Expression: MIT" in metadata
        assert "Requires-Python: >=3.12" in metadata
        assert "License-File: LICENSE" in metadata
        assert any(name.endswith(".dist-info/licenses/LICENSE") for name in names)
    with TemporaryDirectory(prefix="boundarydiff-smoke-") as directory:
        scratch = Path(directory)
        head = scratch / "head"
        head.mkdir()
        shutil.copy(EXAMPLES / "k8s.yaml", head)
        shutil.copy(EXAMPLES / "main.tf", head)
        head_out = scratch / "head-out"
        cli("--help")
        cli("scan", "--path", head, "--out", head_out, "--format", "all")
        assert {p.name for p in head_out.iterdir()} == {
            "boundaries.json",
            "boundaries.dot",
            "boundaries.md",
            "boundaries.html",
        }
        graph = json.loads((head_out / "boundaries.json").read_text(encoding="utf-8"))
        assert "boundary:example" in {node["id"] for node in graph["nodes"]}
        assert any(
            edge["from_node"] == "endpoint:public"
            and edge["to_node"] == "boundary:example"
            for edge in graph["edges"]
        )
        html = (head_out / "boundaries.html").read_text(encoding="utf-8")
        assert "<svg" in html and "boundary:example" in html and "<script" not in html
        clean = scratch / "clean"
        cli("diff", "--base", head_out, "--head", head_out, "--out", clean)
        artifact = clean / "diff.json"
        assert "No policy violations" in cli(
            "policy",
            "--diff",
            artifact,
            "--policy",
            EXAMPLES / "policy.yaml",
            "--base-snapshot",
            head_out / "boundaries.json",
            "--head-snapshot",
            head_out / "boundaries.json",
        )
        assert "Risk-oriented explanation" in cli("explain", "--diff", artifact)
        # A pattern reaches the scan as written, also where files of the
        # working directory match it. The launcher expands arguments on
        # Windows unless the command turns that off.
        templates = head / "templates"
        templates.mkdir()
        for name in ("one.tpl.yaml", "two.tpl.yaml"):
            (templates / name).write_text("{{ not YAML }}: {{\n", encoding="utf-8")
        excluded_out = scratch / "excluded-out"
        cli(
            *("scan", "--path", ".", "--out", excluded_out),
            *("--exclude", "templates/*.tpl.yaml"),
            cwd=head,
        )
        coverage = json.loads(
            (excluded_out / "boundaries.json").read_text(encoding="utf-8")
        )["coverage"]
        assert coverage["excluded"] == [
            "templates/one.tpl.yaml",
            "templates/two.tpl.yaml",
        ]
    print("Wheel contents and installed CLI smoke checks passed")


if __name__ == "__main__":
    smoke(sys.argv[1])
