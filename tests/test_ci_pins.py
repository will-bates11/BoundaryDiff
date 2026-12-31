"""The workflows name each action by commit, and the pins are kept current.

A tag of an action can be moved, so a workflow that names one runs whatever
the tag points at that day. The workflow of this repository and the examples
that users copy name a full commit SHA, with the release as a comment, and
Dependabot is told where to look for them.
"""

import re
import shlex
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).parent.parent
WORKFLOW_DIRECTORIES = (".github/workflows", "examples/ci")
USES = re.compile(r"^\s*(?:-\s+)?uses:\s*(?P<reference>.*)$")
PINNED = re.compile(r"^[\w.-]+/[\w.-]+(?:/[\w./-]+)?@[0-9a-f]{40} # v\d+\.\d+\.\d+$")


def _references():
    found = []
    for directory in WORKFLOW_DIRECTORIES:
        for path in sorted((ROOT / directory).glob("*.y*ml")):
            for number, line in enumerate(
                path.read_text(encoding="utf-8").splitlines(), start=1
            ):
                match = USES.match(line)
                if match:
                    found.append(
                        (f"{directory}/{path.name}:{number}", match["reference"])
                    )
    return found


def test_the_workflows_reference_actions():
    # The checks below would pass on nothing if the search found nothing.
    directories = {where.rsplit("/", 1)[0] for where, _ in _references()}
    assert directories == set(WORKFLOW_DIRECTORIES)


@pytest.mark.parametrize("where,reference", _references(), ids=lambda value: value)
def test_action_is_named_by_commit_with_its_release(where, reference):
    assert PINNED.match(reference), f"{where}: {reference}"


def test_one_action_has_one_pin():
    pins = {}
    for _, reference in _references():
        action, pin = reference.split("@")
        pins.setdefault(action, set()).add(pin)
    assert {action: pin for action, pin in pins.items() if len(pin) > 1} == {}


def test_dependabot_updates_the_pins_of_every_directory():
    settings = yaml.safe_load(
        (ROOT / ".github/dependabot.yml").read_text(encoding="utf-8")
    )
    assert settings["version"] == 2
    (update,) = settings["updates"]
    assert update["package-ecosystem"] == "github-actions"
    # For the root, Dependabot reads .github/workflows. For any other
    # directory it reads the YAML files in it as workflows.
    assert set(update["directories"]) == {"/", "/examples/ci"}
    assert update["schedule"]["interval"] in {"daily", "weekly", "monthly"}


def test_dependabot_proposes_one_change_for_all_directories():
    # One action has one pin across the directories, so an update that
    # reached one directory alone could not pass. Every action is in one
    # group, and a group spans the directories of its entry.
    settings = yaml.safe_load(
        (ROOT / ".github/dependabot.yml").read_text(encoding="utf-8")
    )
    (update,) = settings["updates"]
    assert "directory" not in update
    assert update["groups"] == {"actions": {"patterns": ["*"]}}


def test_pre_commit_runs_the_versions_the_gate_installs():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    pinned = dict(
        requirement.split("==")
        for requirement in project["project"]["optional-dependencies"]["dev"]
    )
    hooks = yaml.safe_load(
        (ROOT / ".pre-commit-config.yaml").read_text(encoding="utf-8")
    )
    revisions = {
        repo["repo"].rsplit("/", 1)[1]: repo["rev"].removeprefix("v")
        for repo in hooks["repos"]
    }
    assert revisions == {
        "black": pinned["black"],
        "ruff-pre-commit": pinned["ruff"],
    }


def _install_commands():
    github = yaml.safe_load(
        (ROOT / "examples/ci/github-action.yml").read_text(encoding="utf-8")
    )
    gitlab = yaml.safe_load(
        (ROOT / "examples/ci/gitlab-ci.yml").read_text(encoding="utf-8")
    )
    lines = [step.get("run", "") for step in github["jobs"]["boundary-scan"]["steps"]]
    return {
        name: next(line for line in found if "pip install" in line)
        for name, found in (
            ("github", lines),
            ("gitlab", gitlab["boundary_scan"]["script"]),
        )
    }


@pytest.mark.parametrize("name", ["github", "gitlab"])
def test_the_install_step_runs_no_code_of_the_change_under_review(name, tmp_path):
    # The step runs in the checkout, where a change can add any file.
    arguments = shlex.split(_install_commands()[name])
    assert arguments[0] == "python"
    pip = arguments.index("pip")
    for module in ("pip", "runpy", "re"):
        (tmp_path / f"{module}.py").write_text(
            f"open('planted-{module}', 'w').close()\n", encoding="utf-8"
        )
    subprocess.run(
        [sys.executable, *arguments[1 : pip + 1], "--version"],
        cwd=tmp_path,
        capture_output=True,
        timeout=60,
    )
    assert list(tmp_path.glob("planted-*")) == []
