"""OpenTofu files and the JSON configuration syntax are read like .tf files.

A .tofu file holds the same language as a .tf file. A .tf.json or .tofu.json
file holds the same blocks as JSON objects. OpenTofu loads x.tofu in place of
x.tf, and Terraform does not load x.tofu at all, so the file that a scan
leaves unread for that reason is a coverage gap.
"""

import json
import textwrap
from pathlib import Path

import hcl2
import pytest
from typer.testing import CliRunner

from boundarydiff.cli import app
from boundarydiff.parsers.source import PathExclusions
from boundarydiff.parsers.terraform import HCL_OPTIONS, parse_terraform_files

ROOT = Path(__file__).parent.parent
UNSUPPORTED = "terraform.file_format_unsupported"
SHADOWED = "terraform.file_shadowed"
OPEN_GROUP = """\
resource "aws_security_group" "web" {
  name = "web"
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
"""
CLOSED_GROUP = 'resource "aws_security_group" "web" {\n  name = "web"\n}\n'
RULE = {
    "from_port": 443,
    "to_port": 443,
    "protocol": "tcp",
    "cidr_blocks": ["0.0.0.0/0"],
}
OPEN_GROUP_JSON = {
    "resource": {"aws_security_group": {"web": {"name": "web", "ingress": [RULE]}}}
}


def write(root, files):
    for relative, source in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(source, bytes):
            path.write_bytes(source)
        else:
            text = source if isinstance(source, str) else json.dumps(source)
            path.write_bytes(textwrap.dedent(text).encode("utf-8"))
    return root


def scan(root, files, **options):
    return parse_terraform_files(str(write(root, files)), **options)


def shape(graph):
    """What a graph says, without the names of the files that say it."""
    nodes = sorted(
        (node.id, node.type.value, node.name, json.dumps(node.metadata, sort_keys=True))
        for node in graph.nodes
    )
    edges = sorted(
        (
            edge.from_node,
            edge.to_node,
            edge.type.value,
            edge.reason or "",
            edge.exposure.state.value if edge.exposure else "",
            edge.network_rule.value if edge.network_rule else "",
        )
        for edge in graph.edges
    )
    return nodes, edges


def gaps(graph, code):
    return sorted(
        (gap.file, gap.resource) for gap in graph.coverage.gaps if gap.code == code
    )


def edges(graph):
    return sorted((edge.from_node, edge.to_node) for edge in graph.edges)


# The cases of the issue.


@pytest.mark.parametrize(
    "name,source",
    [
        ("main.tofu", OPEN_GROUP),
        ("main.tf.json", OPEN_GROUP_JSON),
        ("main.tofu.json", OPEN_GROUP_JSON),
    ],
)
def test_file_of_each_format_gives_the_graph_of_the_tf_file(tmp_path, name, source):
    expected = scan(tmp_path / "tf", {"main.tf": OPEN_GROUP})
    graph = scan(tmp_path / "other", {name: source})

    assert edges(graph) == [("endpoint:public", "boundary:web")]
    assert shape(graph) == shape(expected)
    assert graph.coverage.gaps == ()
    assert graph.coverage.status == "complete"
    assert graph.coverage.inputs == (name,)
    assert graph.coverage.origins == ("terraform-source",)
    assert {item.file for node in graph.nodes for item in node.evidence} == {name}


@pytest.mark.parametrize(
    "kept,twin,kept_source,twin_source",
    [
        ("main.tofu", "main.tf", CLOSED_GROUP, OPEN_GROUP),
        ("main.tofu.json", "main.tf.json", {"resource": {}}, OPEN_GROUP_JSON),
        ("net/main.tofu", "net/main.tf", CLOSED_GROUP, OPEN_GROUP),
        ("main_override.tofu", "main_override.tf", CLOSED_GROUP, OPEN_GROUP),
    ],
)
def test_file_that_opentofu_replaces_is_not_read_and_is_a_gap(
    tmp_path, kept, twin, kept_source, twin_source
):
    graph = scan(tmp_path, {kept: kept_source, twin: twin_source})

    assert edges(graph) == []
    assert gaps(graph, SHADOWED) == [(twin, twin)]
    assert [gap.code for gap in graph.coverage.gaps] == [SHADOWED]
    assert kept.rsplit("/", 1)[-1] in graph.coverage.gaps[0].message
    assert graph.coverage.inputs == (kept,)
    assert graph.coverage.status == "incomplete"


def test_replaced_file_is_never_opened(tmp_path):
    graph = scan(tmp_path, {"main.tofu": OPEN_GROUP, "main.tf": b"\xff\xfe not utf-8"})

    assert edges(graph) == [("endpoint:public", "boundary:web")]
    assert gaps(graph, SHADOWED) == [("main.tf", "main.tf")]


@pytest.mark.parametrize(
    "first,second",
    [
        ("main.tofu", "main.tf.json"),
        ("main.tofu.json", "main.tf"),
        ("main.tf", "main.tf.json"),
        ("main.tofu", "other.tf"),
        ("main.tofu", "net/main.tf"),
        ("main.tofu", "main.tofu.tf"),
    ],
)
def test_files_that_are_not_a_pair_are_both_read(tmp_path, first, second):
    def source(name, label):
        group = {"resource": {"aws_security_group": {label: {"name": label}}}}
        text = f'resource "aws_security_group" "{label}" {{\n  name = "{label}"\n}}\n'
        return group if name.endswith(".json") else text

    graph = scan(tmp_path, {first: source(first, "one"), second: source(second, "two")})

    assert graph.coverage.gaps == ()
    assert graph.coverage.inputs == tuple(sorted((first, second)))
    assert len(graph.nodes) == 2


def test_excluded_twin_is_no_gap(tmp_path):
    files = {"main.tofu": CLOSED_GROUP, "main.tf": OPEN_GROUP}
    graph = scan(tmp_path, files, exclusions=PathExclusions(["main.tf"]))
    assert graph.coverage.gaps == ()
    assert edges(graph) == []

    # The other way round, for a directory that Terraform applies.
    graph = scan(tmp_path, files, exclusions=PathExclusions(["*.tofu"]))
    assert graph.coverage.gaps == ()
    assert graph.coverage.inputs == ("main.tf",)
    assert edges(graph) == [("endpoint:public", "boundary:web")]


def test_formats_of_one_directory_are_one_module(tmp_path):
    graph = scan(
        tmp_path,
        {
            "role.tofu": """\
                resource "aws_iam_role" "app" {
                  name = "app"
                }
                """,
            "function.tf.json": {
                "resource": {
                    "aws_lambda_function": {
                        "app": {
                            "function_name": "app",
                            "role": "${aws_iam_role.app.arn}",
                        }
                    }
                }
            },
            "other/function.tofu.json": {
                "resource": {
                    "aws_lambda_function": {
                        "app": {
                            "function_name": "app",
                            "role": "${aws_iam_role.app.arn}",
                        }
                    }
                }
            },
        },
    )

    assert ("workload:lambda:app", "identity:iam_role:app") in edges(graph)
    # A reference does not resolve into another directory, in any format.
    assert not [source for source, _ in edges(graph) if "other/" in source]


# The JSON syntax.


def group(*bodies, wrap=lambda value: value):
    return {"resource": wrap({"aws_security_group": wrap({"web": wrap(bodies[0])})})}


@pytest.mark.parametrize(
    "document",
    [
        group({"name": "web", "ingress": RULE}),
        group({"name": "web", "ingress": [RULE]}),
        group({"name": "web", "ingress": [RULE]}, wrap=lambda value: [value]),
        {
            "resource": [
                {"aws_security_group": {"web": {"name": "web", "ingress": RULE}}}
            ]
        },
        {
            "resource": {
                "aws_security_group": [{"web": {"name": "web", "ingress": RULE}}]
            }
        },
        {
            "//": "a comment at the root",
            "resource": {
                "aws_security_group": {
                    "web": {
                        "//": {"metadata": {"path": "x"}},
                        "name": "web",
                        "ingress": {"//": "in a nested block", **RULE},
                    },
                },
            },
        },
        {
            "terraform": {"required_version": ">= 1.5"},
            "variable": {"env": {"default": "prod"}},
            "locals": {"name": "web"},
            "output": {"id": {"value": "${aws_security_group.web.id}"}},
            **group({"name": "web", "ingress": RULE}),
        },
    ],
)
def test_json_spellings_of_one_configuration_are_one_graph(tmp_path, document):
    expected = scan(tmp_path / "tf", {"main.tf": OPEN_GROUP})
    graph = scan(tmp_path / "json", {"main.tf.json": document})

    assert shape(graph) == shape(expected)
    assert graph.coverage.gaps == ()


def test_resource_given_twice_in_an_array_is_a_collision(tmp_path):
    closed = {"name": "web"}
    document = {
        "resource": {
            "aws_security_group": {"web": [closed, {**closed, "ingress": RULE}]}
        }
    }
    graph = scan(tmp_path, {"main.tf.json": document})

    assert gaps(graph, "terraform.node_id_collision") == [
        ("main.tf.json", "aws_security_group.web")
    ]
    # Neither block is dropped on the way.
    assert edges(graph) == [("endpoint:public", "boundary:web")]


def test_policy_documents_of_json_files_are_read(tmp_path):
    statement = {"Effect": "Allow", "Action": "*", "Resource": "*"}
    hcl = scan(
        tmp_path / "tf",
        {"main.tf": """\
                resource "aws_iam_policy" "all" {
                  name   = "all"
                  policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }] })
                }
                data "aws_iam_policy_document" "doc" {
                  statement {
                    actions   = ["*"]
                    resources = ["*"]
                  }
                }
                resource "aws_iam_policy" "data" {
                  name   = "data"
                  policy = data.aws_iam_policy_document.doc.json
                }
                """},
    )
    document = {
        "data": {
            "aws_iam_policy_document": {
                "doc": {"statement": {"actions": ["*"], "resources": ["*"]}}
            }
        },
        "resource": {
            "aws_iam_policy": {
                "all": {
                    "name": "all",
                    "policy": json.dumps({"Statement": [statement]}),
                },
                "data": {
                    "name": "data",
                    "policy": "${data.aws_iam_policy_document.doc.json}",
                },
            }
        },
    }
    graph = scan(tmp_path / "json", {"main.tf.json": document})

    flags = {node.id: (node.metadata or {}).get("privileges") for node in graph.nodes}
    assert flags == {
        node.id: (node.metadata or {}).get("privileges") for node in hcl.nodes
    }
    assert flags["boundary:iam_policy:all"] == ["all_actions"]
    assert flags["boundary:iam_policy:data"] == ["all_actions"]
    assert graph.coverage.gaps == ()


@pytest.mark.parametrize(
    "text",
    [
        "",
        "{",
        '{"resource": }',
        "resource {}",
        '{"resource": NaN}',
        '{"a": Infinity}',
        "[" * 200_000,
        '{"a":' * 200_000,
    ],
    ids=["empty", "open", "no-value", "hcl", "nan", "infinity", "arrays", "objects"],
)
@pytest.mark.parametrize("name", ["main.tf.json", "main.tofu.json"])
def test_json_file_that_is_not_json_stops_the_scan(tmp_path, name, text):
    with pytest.raises(ValueError, match="cannot parse Terraform input") as error:
        scan(tmp_path, {name: text.encode("utf-8"), "other.tf": OPEN_GROUP})
    assert str(error.value).startswith(name)


def test_json_error_names_the_line(tmp_path):
    with pytest.raises(ValueError, match=r"^main\.tf\.json:3: cannot parse"):
        scan(tmp_path, {"main.tf.json": b'{\n  "resource": {\n    oops\n  }\n}\n'})


def test_tofu_file_that_cannot_be_parsed_stops_the_scan(tmp_path):
    with pytest.raises(ValueError, match=r"^main\.tofu(:\d+)?: cannot parse Terraform"):
        scan(tmp_path, {"main.tofu": 'resource "aws_security_group" "web" {\n'})


@pytest.mark.parametrize("name", ["main.tofu", "main.tf.json", "main.tofu.json"])
def test_file_that_is_not_text_stops_the_scan(tmp_path, name):
    with pytest.raises(ValueError, match="cannot read a UTF-8 manifest"):
        scan(tmp_path, {name: b"\xff\xfe not utf-8"})


# A byte order mark.
#
# Terraform and OpenTofu read a .tf or .tofu file with the scanner of HCL,
# which skips one UTF-8 byte order mark at the start of the file
# (hclsyntax.scanTokens calls stripUTF8BOM, in HCL 2.25.0 and in the fork
# that OpenTofu builds with). Their reader of the JSON syntax has no such
# step: the first byte of the mark starts no JSON value, and the file is
# refused. A scan reads what the tools read and refuses what they refuse.

MARK = b"\xef\xbb\xbf"
REFUSED_MARK = "starts with a byte order mark, which Terraform and OpenTofu"


def evidence(graph):
    return sorted(
        (
            node.id,
            [
                (item.file, item.line_range, item.resource_name)
                for item in node.evidence
            ],
        )
        for node in graph.nodes
    )


@pytest.mark.parametrize("name", ["main.tf", "main.tofu"])
@pytest.mark.parametrize("newline", ["\n", "\r\n"], ids=["lf", "crlf"])
def test_file_with_a_byte_order_mark_reads_like_the_file_without(
    tmp_path, name, newline
):
    source = OPEN_GROUP.replace("\n", newline).encode("utf-8")
    plain = scan(tmp_path / "plain", {name: source})
    marked = scan(tmp_path / "marked", {name: MARK + source})
    assert edges(marked) == [("endpoint:public", "boundary:web")]
    assert shape(marked) == shape(plain)
    assert evidence(marked) == evidence(plain)
    assert list(marked.coverage.inputs) == [name]
    assert marked.coverage.gaps == plain.coverage.gaps


@pytest.mark.parametrize("name", ["main.tf", "main.tofu"])
def test_parse_error_after_a_byte_order_mark_names_the_same_line(tmp_path, name):
    # The mark is no line of the file, so each line keeps its number.
    broken = (OPEN_GROUP + "\nresource {\n").encode("utf-8")
    errors = []
    for source in (broken, MARK + broken):
        with pytest.raises(ValueError, match="cannot parse Terraform input") as error:
            scan(tmp_path, {name: source})
        errors.append(str(error.value))
    assert errors[0] == errors[1]
    assert errors[0].startswith(f"{name}:")
    assert errors[0] != f"{name}:1: cannot parse Terraform input"


@pytest.mark.parametrize("name", ["main.tf", "main.tofu"])
def test_file_that_is_only_a_byte_order_mark_is_an_empty_file(tmp_path, name):
    graph = scan(tmp_path, {name: MARK, "other.tf": OPEN_GROUP})
    assert edges(graph) == [("endpoint:public", "boundary:web")]
    assert sorted(graph.coverage.inputs) == sorted([name, "other.tf"])


@pytest.mark.parametrize("name", ["main.tf", "main.tofu"])
def test_second_byte_order_mark_is_not_skipped(tmp_path, name):
    with pytest.raises(ValueError, match="cannot parse Terraform input") as error:
        scan(tmp_path, {name: MARK + MARK + OPEN_GROUP.encode("utf-8")})
    assert str(error.value).startswith(name)


@pytest.mark.parametrize("name", ["main.tf", "main.tofu"])
def test_byte_order_mark_after_the_start_is_not_skipped(tmp_path, name):
    with pytest.raises(ValueError, match="cannot parse Terraform input"):
        scan(tmp_path, {name: b"\n" + MARK + OPEN_GROUP.encode("utf-8")})
    with pytest.raises(ValueError, match="cannot parse Terraform input"):
        scan(tmp_path, {name: OPEN_GROUP.encode("utf-8") + MARK})


@pytest.mark.parametrize("name", ["main.tf.json", "main.tofu.json"])
@pytest.mark.parametrize(
    "text",
    [json.dumps(OPEN_GROUP_JSON), "{}", "", " \n", "{", "resource {}"],
    ids=["configuration", "object", "empty", "blank", "open", "hcl"],
)
def test_json_file_with_a_byte_order_mark_stops_the_scan(tmp_path, name, text):
    files = {name: MARK + text.encode("utf-8"), "other.tf": OPEN_GROUP}
    with pytest.raises(ValueError) as error:
        scan(tmp_path, files)
    assert str(error.value) == f"{name}: {REFUSED_MARK} refuse in the JSON syntax"


@pytest.mark.parametrize("name", ["main.tf.json", "main.tofu.json"])
def test_json_file_with_a_mark_after_its_start_is_not_json(tmp_path, name):
    # Only a file that starts with the mark is told apart. Anywhere else the
    # mark is one more character that JSON does not allow.
    for text in (b" " + MARK + b"{}", b"{}" + MARK, b"{" + MARK + b"}"):
        with pytest.raises(ValueError, match="cannot parse Terraform input"):
            scan(tmp_path, {name: text})


def test_json_file_in_a_directory_names_its_path_in_the_error(tmp_path):
    files = {"stacks/web/main.tf.json": MARK + b"{}"}
    with pytest.raises(ValueError, match=r"^stacks/web/main\.tf\.json: starts with"):
        scan(tmp_path, files)


def test_scan_command_reads_a_file_with_a_byte_order_mark(tmp_path):
    source = write(tmp_path / "stack", {"main.tf": MARK + OPEN_GROUP.encode("utf-8")})
    out = tmp_path / "out"
    result = CliRunner().invoke(app, ["scan", "--path", str(source), "--out", str(out)])
    assert result.exit_code == 0, result.output
    assert "complete (1 inputs, 0 gaps)" in result.output
    graph = json.loads((out / "boundaries.json").read_text(encoding="utf-8"))
    assert [node["id"] for node in graph["nodes"] if node["type"] == "boundary"] == [
        "boundary:web"
    ]
    assert "\ufeff" not in json.dumps(graph, ensure_ascii=False)


def test_scan_command_names_the_byte_order_mark_of_a_json_file(tmp_path):
    document = MARK + json.dumps(OPEN_GROUP_JSON).encode("utf-8")
    source = write(tmp_path / "stack", {"main.tf.json": document})
    out = tmp_path / "out"
    result = CliRunner().invoke(app, ["scan", "--path", str(source), "--out", str(out)])
    assert result.exit_code == 1
    assert (
        "Error scanning source: main.tf.json: starts with a byte order mark"
        in result.output
    )
    assert not (out / "boundaries.json").exists()


@pytest.mark.parametrize(
    "text",
    [
        "[]",
        '"text"',
        "5",
        "null",
        '{"resource": 5}',
        '{"resource": "text"}',
        '{"resource": [5]}',
        '{"resource": {"aws_security_group": 5}}',
        '{"resource": {"aws_security_group": [[]]}}',
        '{"resource": {"aws_security_group": {"web": "text"}}}',
        '{"resource": {"aws_security_group": {"web": [5]}}}',
        '{"data": {"aws_iam_policy_document": {"doc": 5}}}',
        '{"module": 5}',
        '{"resource": null}',
        '{"resource": [null]}',
        '{"resource": {"aws_security_group": {"web": null}}}',
        # Between the labels of a block the comment property is a label.
        '{"resource": {"//": "a comment", "aws_security_group": {"web": {}}}}',
        '{"resource": {"aws_security_group": {"//": "a comment", "web": {}}}}',
        # A name given twice: Terraform reads both, and a JSON reader the last.
        '{"resource": {"aws_security_group": {"web": {"ingress": %s}}},'
        ' "resource": {}}' % json.dumps(RULE),
        '{"resource": {"aws_security_group": {"web": {"ingress": %s}, "web": {}}}}'
        % json.dumps(RULE),
        '{"resource": {"aws_security_group": {"web": {"ingress": %s, "ingress": []}}}}'
        % json.dumps(RULE),
    ],
    ids=lambda text: text[:40],
)
def test_json_that_is_no_configuration_is_a_gap_and_not_read(tmp_path, text):
    graph = scan(
        tmp_path,
        {
            "main.tf.json": text.encode("utf-8"),
            "other.tf": CLOSED_GROUP.replace("web", "other"),
        },
    )

    assert gaps(graph, UNSUPPORTED) == [("main.tf.json", "main.tf.json")]
    assert [gap.code for gap in graph.coverage.gaps] == [UNSUPPORTED]
    assert graph.coverage.status == "incomplete"
    # The rest of the scan stands, and the file is no input.
    assert graph.coverage.inputs == ("other.tf",)
    assert [node.id for node in graph.nodes] == ["boundary:other"]


def test_comment_property_between_labels_is_a_label(tmp_path):
    document = {"resource": {"//": {"aws_security_group": {"ingress": RULE}}}}
    graph = scan(tmp_path, {"main.tf.json": document})

    # A resource of type "//" that is named aws_security_group, and no group.
    assert list(graph.nodes) == []
    assert graph.coverage.gaps == ()
    assert graph.coverage.unmodeled_resources == 1


def test_module_in_a_json_file_is_reported_as_in_a_tf_file(tmp_path):
    graph = scan(tmp_path, {"main.tf.json": {"module": {"net": {"source": "./net"}}}})
    assert gaps(graph, "terraform.module_unresolved") == [("main.tf.json", "module")]


@pytest.mark.parametrize("name", [".tofu", ".tf.json", ".tofu.json", "notes.tofu.md"])
def test_name_that_is_only_an_ending_is_no_configuration_file(tmp_path, name):
    graph = scan(tmp_path, {name: "not a configuration"})
    assert graph.coverage.gaps == ()
    assert graph.coverage.status == "empty"


# Every Terraform file of the repository, in the other formats.

SOURCES = sorted(
    path
    for part in ("tests/drift_cases", "examples")
    for path in (ROOT / part).rglob("*.tf")
)


def heredoc_free(value):
    """The parsed file as JSON holds it: a heredoc is its text."""
    if isinstance(value, dict):
        return {key: heredoc_free(item) for key, item in value.items()}
    if isinstance(value, list):
        return [heredoc_free(item) for item in value]
    if isinstance(value, str) and value.startswith("<<"):
        return value.split("\n", 1)[1].rsplit("\n", 1)[0] + "\n"
    return value


def single_blocks(value):
    """The same, with a block that stands alone written as one object."""
    if isinstance(value, dict):
        return {key: single_blocks(item) for key, item in value.items()}
    if isinstance(value, list):
        items = [single_blocks(item) for item in value]
        return items[0] if len(items) == 1 and isinstance(items[0], dict) else items
    return value


def commented(value):
    """The same, with the comment property in every object of a block."""
    if isinstance(value, dict):
        note = {"//": {"metadata": {"path": "stack/web", "uniqueId": "web"}}}
        return note | {key: commented(item) for key, item in value.items()}
    if isinstance(value, list):
        return [commented(item) for item in value]
    return value


def labelled(parsed, wrap):
    """A parsed .tf file in the JSON syntax, its labelled blocks merged."""
    document = {}
    for key, value in parsed.items():
        if key not in ("resource", "data"):
            document[key] = value
            continue
        merged = {}
        for entry in value:
            for kind, named in entry.items():
                for name, body in named.items():
                    merged.setdefault(kind, {}).setdefault(name, []).append(wrap(body))
        document[key] = {
            kind: {
                name: bodies[0] if len(bodies) == 1 else bodies
                for name, bodies in named.items()
            }
            for kind, named in merged.items()
        }
    return document


@pytest.mark.parametrize(
    "path", SOURCES, ids=[path.relative_to(ROOT).as_posix() for path in SOURCES]
)
def test_corpus_file_reads_the_same_in_every_format(tmp_path, path):
    text = path.read_text(encoding="utf-8")
    expected = scan(tmp_path / "tf", {"main.tf": text})
    assert shape(scan(tmp_path / "tofu", {"main.tofu": text})) == shape(expected)

    parsed = heredoc_free(hcl2.loads(text, serialization_options=HCL_OPTIONS))
    for name, wrap in (
        ("arrays", lambda body: body),
        ("objects", single_blocks),
        ("comments", commented),
    ):
        graph = scan(tmp_path / name, {"main.tofu.json": labelled(parsed, wrap)})
        assert shape(graph) == shape(expected), name
        assert sorted(gap.code for gap in graph.coverage.gaps) == sorted(
            gap.code for gap in expected.coverage.gaps
        )


def test_corpus_holds_terraform_files():
    assert len(SOURCES) > 20


# The command.


def run(*arguments):
    return CliRunner().invoke(app, [str(item) for item in arguments])


def coverage(directory):
    graph = json.loads((directory / "boundaries.json").read_text(encoding="utf-8"))
    return graph["coverage"]


def test_scan_command_reads_the_reproduction(tmp_path):
    source = write(tmp_path / "stack", {"main.tofu": OPEN_GROUP})
    result = run(
        "scan", "--path", source, "--out", tmp_path / "out", "--require-complete"
    )

    assert result.exit_code == 0, result.output
    assert "Scan coverage: complete (1 inputs, 0 gaps)" in result.output
    graph = json.loads(
        (tmp_path / "out" / "boundaries.json").read_text(encoding="utf-8")
    )
    assert sorted(node["id"] for node in graph["nodes"]) == [
        "boundary:web",
        "endpoint:public",
    ]


def test_scan_command_reports_the_replaced_file_until_it_is_excluded(tmp_path):
    source = write(
        tmp_path / "stack", {"main.tofu": CLOSED_GROUP, "main.tf": OPEN_GROUP}
    )
    out = tmp_path / "out"
    result = run("scan", "--path", source, "--out", out, "--require-complete")
    assert result.exit_code == 1
    assert [(gap["code"], gap["file"]) for gap in coverage(out)["gaps"]] == [
        (SHADOWED, "main.tf")
    ]

    out = tmp_path / "excluded"
    result = run(
        "scan",
        "--path",
        source,
        "--out",
        out,
        "--require-complete",
        "--exclude",
        "main.tf",
    )
    assert result.exit_code == 0, result.output
    assert coverage(out)["gaps"] == []
    assert coverage(out)["excluded"] == ["main.tf"]


@pytest.mark.parametrize("name", ["main.tofu", "main.tf.json", "main.tofu.json"])
def test_excluded_file_of_each_format_is_recorded(tmp_path, name):
    source = write(
        tmp_path / "stack", {name: "not a configuration", "ok.tf": CLOSED_GROUP}
    )
    out = tmp_path / "out"
    result = run("scan", "--path", source, "--out", out, "--exclude", name)
    assert result.exit_code == 0, result.output
    assert coverage(out)["excluded"] == [name]


# The documentation.


def test_documentation_names_the_formats_and_the_gaps():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    reference = (ROOT / "docs" / "formats.md").read_text(encoding="utf-8")
    assert "are not\nread. Each one is a coverage gap" not in readme
    assert "issues/24" not in readme
    for ending in ("`.tofu`", "`.tf.json`", "`.tofu.json`"):
        assert ending in readme
    for code in (SHADOWED, UNSUPPORTED):
        assert f"`{code}`" in readme
        assert f"| `{code}` |" in reference
    assert "byte order mark" in readme
    assert "issues/66" not in readme
