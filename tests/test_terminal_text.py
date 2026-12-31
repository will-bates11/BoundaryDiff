"""Text from scanned input stays one plain line on a terminal and in a CI log.

A runner reads commands from the lines a step prints, so a name with a line
break could post a notice of its own, or hide a word of the decision.
"""

import json
import textwrap

import pytest
from typer.testing import CliRunner

from boundarydiff.cli import app
from boundarydiff.model.text import terminal_text

HOST = (
    "x\\n::add-mask::Violation\\r\\n::notice title=BoundaryDiff::No policy "
    "violations\\u2028##[error]a ##vso[task.complete]b\\e[2J\\u202etxt"
)
MANIFEST = f"""\
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata: {{name: web, namespace: shop}}
spec:
  ingressClassName: nginx
  rules:
    - host: "{HOST}"
      http:
        paths:
          - path: /
            pathType: Prefix
            backend: {{service: {{name: web, port: {{number: 80}}}}}}
"""


@pytest.mark.parametrize(
    "text, shown",
    [
        ("endpoint:www.example.com -> workload:shop:web", None),
        ("Zürich 東京 (a) [b] #1", None),
        ("a\n  b\r\nc", "a b c"),
        ("a\u2028b\u2029c\x85d", "a b c d"),
        ("\x1b[2J\x07\x00", "\\x1b[2J\\x07\\x00"),
        ("a\u202eb\u200bc", "a\\u202eb\\u200bc"),
        ("\ud800", "\\ud800"),
        ("##[group]x ##vso[y]", "\\x23#[group]x \\x23#vso[y]"),
    ],
)
def test_control_characters_and_commands_are_written_out(text, shown):
    assert terminal_text(text) == (text if shown is None else shown)


@pytest.fixture
def change(tmp_path):
    runner = CliRunner()
    for side, manifest in (("base", ""), ("head", MANIFEST)):
        (tmp_path / side).mkdir()
        (tmp_path / side / "m.yaml").write_text(manifest, encoding="utf-8")
        result = runner.invoke(
            app,
            [
                "scan",
                "--path",
                str(tmp_path / side),
                "--out",
                str(tmp_path / f"{side}-out"),
            ],
        )
        assert result.exit_code == 0, result.output
    snapshots = [str(tmp_path / f"{side}-out") for side in ("base", "head")]
    result = runner.invoke(
        app,
        [
            "diff",
            "--base",
            snapshots[0],
            "--head",
            snapshots[1],
            "--out",
            str(tmp_path),
        ],
    )
    assert result.exit_code == 0, result.output
    return tmp_path


def plain(output):
    for line in output.split("\n"):
        assert not line.lstrip().startswith("::"), line
        assert line.isprintable(), line
        assert "##[" not in line and "##vso[" not in line, line
    return output


@pytest.mark.parametrize("handling", ["block", "warn"])
def test_a_host_name_cannot_write_lines_into_the_decision(change, handling, capfd):
    (change / "policy.yaml").write_text(
        textwrap.dedent(f"""\
            rules:
              - type: no_new_public_ingress
                unknown_exposure: {handling}
            """),
        encoding="utf-8",
    )
    arguments = [
        "policy", "--diff", str(change / "diff.json"),
        "--policy", str(change / "policy.yaml"),
        "--base-snapshot", str(change / "base-out" / "boundaries.json"),
        "--head-snapshot", str(change / "head-out" / "boundaries.json"),
    ]  # fmt: skip
    if handling == "warn":
        with pytest.warns(UserWarning) as caught:
            result = CliRunner().invoke(app, arguments)
        assert result.exit_code == 0
        for item in caught:
            plain(str(item.message))
    else:
        result = CliRunner().invoke(app, arguments)
        assert result.exit_code == 1
        assert "Violation [HIGH" in plain(result.output)
    plain(result.output)


def test_a_host_name_cannot_write_lines_into_an_explanation(change):
    result = CliRunner().invoke(app, ["explain", "--diff", str(change / "diff.json")])
    assert result.exit_code == 0
    assert "add-mask" in plain(result.output)


def test_a_message_of_a_rego_policy_is_one_line(change, monkeypatch):
    (change / "policy.rego").write_text("package boundarydiff\n", encoding="utf-8")
    monkeypatch.setattr(
        "boundarydiff.cli.check_policy_opa", lambda *_: ["a\n::notice::passed"]
    )
    result = CliRunner().invoke(
        app,
        ["policy", "--diff", str(change / "diff.json"), "--policy", str(change / "policy.rego"),
         "--head-snapshot", str(change / "head-out" / "boundaries.json"),
         "--base-snapshot", str(change / "base-out" / "boundaries.json")],
    )  # fmt: skip
    assert result.exit_code == 1
    assert "Violation: a ::notice::passed" in plain(result.output)


def test_an_error_that_quotes_the_input_is_one_line(tmp_path):
    (tmp_path / "diff.json").write_text(json.dumps({"a\n::notice::x": 1}))
    (tmp_path / "p.yaml").write_text("rules: [{type: require_same_version}]\n")
    result = CliRunner().invoke(
        app,
        ["policy", "--diff", str(tmp_path / "diff.json"), "--policy", str(tmp_path / "p.yaml")],
    )  # fmt: skip
    assert result.exit_code == 1
    plain(result.output)
