"""The configuration directory beside a Terraform plan.

A plan does not list a dynamic block. While the number of blocks is unknown
until apply, the plan of a role that generates its inline policies is the
plan of a role that writes none. --terraform-configuration names the files
that tell the two apart.

resolved_cases/dynamic-inline.plan.json was written by Terraform 1.17.3 with
version 6.75.0 of the AWS provider from the directory beside it, without an
account.
"""

import json
import shutil
from pathlib import Path

import pytest
from typer.testing import CliRunner

from boundarydiff.cli import app
from boundarydiff.parsers.terraform_configuration import PlanConfiguration
from boundarydiff.parsers.terraform_plan import parse_terraform_plan

CASES = Path(__file__).resolve().parent / "resolved_cases"
PLAN = CASES / "dynamic-inline.plan.json"
STACK = CASES / "dynamic-inline"

UNAVAILABLE = "terraform.plan_value_unavailable"
UNKNOWN = "Planned field inline_policy is unknown or sensitive"
NOT_FOUND = (
    "Planned field inline_policy is unknown, and the role is not in the "
    "configuration directory, so whether a dynamic block writes it is not known"
)

GENERATED = """
resource "aws_iam_role" "r" {
  name = "r"
  dynamic "inline_policy" {
    for_each = var.arns
    content {
      name   = "bucket"
      policy = "{}"
    }
  }
}
"""
BARE = 'resource "aws_iam_role" "r" {\n  name = "r"\n}\n'


def write(directory, files):
    for name, text in files.items():
        path = directory / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return directory


def generates(directory, modules=(), kind="aws_iam_role", name="r"):
    return PlanConfiguration(directory).generates(modules, kind, name, "inline_policy")


def gaps(graph):
    return sorted((gap.resource, gap.code, gap.message) for gap in graph.coverage.gaps)


def run(*arguments):
    return CliRunner().invoke(app, ["scan", *(str(item) for item in arguments)])


# The plan that Terraform wrote.


def test_generated_inline_policies_of_new_roles_are_gaps():
    graph = parse_terraform_plan(PLAN, PlanConfiguration(STACK))

    assert gaps(graph) == [
        ("aws_iam_role.generated", UNAVAILABLE, UNKNOWN),
        ("module.iam.aws_iam_role.generated", UNAVAILABLE, UNKNOWN),
    ]


def test_plan_alone_does_not_show_them():
    """The limitation that the README states."""
    assert gaps(parse_terraform_plan(PLAN)) == []


def test_scan_with_the_directory_is_refused_where_complete_coverage_is_required(
    tmp_path,
):
    result = run(
        "--terraform-plan",
        PLAN,
        "--terraform-configuration",
        STACK,
        "--out",
        tmp_path,
        "--require-complete",
    )

    assert result.exit_code == 1, result.output
    assert "incomplete (1 inputs, 2 gaps)" in result.output
    data = json.loads((tmp_path / "boundaries.json").read_text(encoding="utf-8"))
    assert data["coverage"]["inputs"] == ["dynamic-inline.plan.json"]


def test_module_that_the_directory_lacks_is_a_gap_for_each_of_its_roles(tmp_path):
    shutil.copy(STACK / "main.tf", tmp_path)

    graph = parse_terraform_plan(PLAN, PlanConfiguration(tmp_path))

    assert gaps(graph) == [
        ("aws_iam_role.generated", UNAVAILABLE, UNKNOWN),
        ("module.iam.aws_iam_role.bare", UNAVAILABLE, NOT_FOUND),
        ("module.iam.aws_iam_role.generated", UNAVAILABLE, NOT_FOUND),
    ]


def test_role_is_found_through_every_call_of_its_address(tmp_path):
    """Whatever the keys of the instances hold."""
    call = 'module "%s" {\n  source = "./%s"\n}\n'
    stack = write(
        tmp_path / "stack",
        {
            "main.tf": call % ("a", "a") + call % ("b", "b"),
            "a/main.tf": call % ("b", "b"),
            "a/b/main.tf": GENERATED,
            "b/main.tf": BARE,
        },
    )
    role = 'aws_iam_role.r["x.module.y"]'
    inner = {
        "address": 'module.a[0].module.b["module.c"]',
        "resources": [
            {
                "address": f'module.a[0].module.b["module.c"].{role}',
                "mode": "managed",
                "type": "aws_iam_role",
                "name": "r",
                "values": {"name": "r"},
            }
        ],
    }
    written = {
        "resources": [{"address": "aws_iam_role.r", "expressions": {"name": {}}}]
    }
    document = {
        "format_version": "1.2",
        "planned_values": {
            "root_module": {
                "child_modules": [{"address": "module.a[0]", "child_modules": [inner]}]
            }
        },
        "resource_changes": [
            {
                "address": inner["resources"][0]["address"],
                "change": {
                    "actions": ["create"],
                    "after_unknown": {"inline_policy": True},
                },
            }
        ],
        "configuration": {
            "root_module": {
                "module_calls": {
                    "a": {"module": {"module_calls": {"b": {"module": written}}}}
                }
            }
        },
    }
    plan = tmp_path / "plan.json"
    plan.write_text(json.dumps(document), encoding="utf-8")

    assert gaps(parse_terraform_plan(plan)) == []
    assert gaps(parse_terraform_plan(plan, PlanConfiguration(stack))) == [
        (inner["resources"][0]["address"], UNAVAILABLE, UNKNOWN)
    ]


# What the directory says of one resource.


@pytest.mark.parametrize(
    ("files", "expected"),
    [
        ({"main.tf": GENERATED}, True),
        ({"main.tf": BARE}, False),
        ({"main.tofu": GENERATED}, True),
        ({"main.tf": BARE, "main.tofu": GENERATED}, True),
        ({"main.tf": GENERATED, "main.tofu": BARE}, True),
        ({"main.tf": BARE, "main_override.tf": GENERATED}, True),
        ({"main.tf": GENERATED.replace('"inline_policy"', '"tags"')}, False),
        ({"main.tf": GENERATED.replace('" "r"', '" "other"')}, None),
        ({"main.tf": GENERATED.replace("aws_iam_role", "aws_iam_user")}, None),
        ({"main.tf": "", "sub/main.tf": GENERATED}, None),
        ({"main.tf": BARE, ".tf": "resource {"}, False),
    ],
)
def test_directory_says_whether_a_role_generates_its_policies(
    tmp_path, files, expected
):
    assert generates(write(tmp_path, files)) is expected


@pytest.mark.parametrize(
    "dynamic",
    [
        {"inline_policy": {"for_each": "${var.arns}", "content": {}}},
        {"inline_policy": [{"for_each": "${var.arns}", "content": {}}]},
        [{"tags": {}}, {"inline_policy": {"for_each": "${var.arns}"}}],
    ],
)
def test_directory_in_the_json_syntax_is_read(tmp_path, dynamic):
    role = {"name": "r", "dynamic": dynamic}
    text = json.dumps({"resource": {"aws_iam_role": {"r": role}}})

    assert generates(write(tmp_path, {"main.tf.json": text})) is True


def call(source, name="iam"):
    return f'module "{name}" {{\n  source = "{source}"\n}}\n'


@pytest.mark.parametrize("source", ["./iam", "./iam/", "./x/../iam", "../stack/iam"])
def test_local_module_is_followed(tmp_path, source):
    stack = write(tmp_path / "stack", {"main.tf": call(source), "iam/a.tf": GENERATED})

    assert generates(stack, ("iam",)) is True
    assert generates(stack) is None


def test_local_module_beside_the_directory_is_followed(tmp_path):
    write(tmp_path / "modules/iam", {"main.tf": call("../roles", "roles")})
    write(tmp_path / "modules/roles", {"main.tf": GENERATED})
    stack = write(tmp_path / "envs/prod", {"main.tf": call("../../modules/iam")})

    assert generates(stack, ("iam", "roles")) is True


@pytest.mark.parametrize(
    "calls",
    [
        "",
        call("./missing"),
        call("./empty"),
        call("terraform-aws-modules/iam/aws"),
        call("${var.source}"),
        call("./iam") + call("./other"),
        'module "iam" {\n  count = 1\n}\n',
    ],
    ids=["no call", "missing", "empty", "registry", "reference", "two", "no source"],
)
def test_module_that_is_not_found_is_not_known(tmp_path, calls):
    stack = write(
        tmp_path,
        {
            "main.tf": BARE + calls,
            "iam/a.tf": BARE,
            "other/a.tf": GENERATED,
            "empty/notes.md": "",
        },
    )

    assert generates(stack, ("iam",)) is None


def manifest(*modules):
    return json.dumps({"Modules": [{"Key": key, "Dir": path} for key, path in modules]})


MANIFEST = ".terraform/modules/modules.json"


def test_installed_module_is_found_where_terraform_recorded_it(tmp_path):
    stack = write(
        tmp_path,
        {
            "main.tf": call("terraform-aws-modules/iam/aws"),
            MANIFEST: manifest(
                ("", "."),
                ("iam", ".terraform/modules/iam/modules/role"),
                ("iam.inner", ".terraform/modules/iam.inner"),
            ),
            ".terraform/modules/iam/modules/role/main.tf": (
                BARE + call("./nested", "nested") + call("example/inner/aws", "inner")
            ),
            ".terraform/modules/iam/modules/role/nested/main.tf": GENERATED,
            ".terraform/modules/iam.inner/main.tf": GENERATED,
        },
    )

    assert generates(stack, ("iam",)) is False
    assert generates(stack, ("iam", "nested")) is True
    assert generates(stack, ("iam", "inner")) is True


def test_local_module_does_not_depend_on_the_record_of_terraform(tmp_path):
    """The record can be older than the files."""
    stack = write(
        tmp_path,
        {
            "main.tf": call("./new"),
            "new/main.tf": GENERATED,
            "old/main.tf": BARE,
            MANIFEST: manifest(("iam", "old")),
        },
    )

    assert generates(stack, ("iam",)) is True


@pytest.mark.parametrize("path", ["../outside", "/etc", "C:/outside", "a\\\\b", "", 7])
def test_installed_module_outside_the_directory_is_not_read(tmp_path, path):
    write(tmp_path / "outside", {"main.tf": BARE})
    stack = write(
        tmp_path / "stack",
        {"main.tf": call("example/iam/aws"), MANIFEST: manifest(("iam", path))},
    )

    assert generates(stack, ("iam",)) is None


@pytest.mark.parametrize(
    "text",
    ["{", "[]", "{}", '{"Modules": 7}', '{"Modules": [7]}', "[" * 100_000],
    ids=["broken", "array", "no modules", "number", "numbers", "too deep"],
)
def test_record_that_is_not_one_is_refused(tmp_path, text):
    stack = write(tmp_path, {"main.tf": call("example/iam/aws"), MANIFEST: text})

    with pytest.raises(ValueError, match="modules.json"):
        generates(stack, ("iam",))


def test_module_path_that_the_plan_does_not_give_is_not_known(tmp_path):
    assert generates(write(tmp_path, {"main.tf": BARE}), None) is None


@pytest.mark.parametrize("target", ["directory", "file"])
def test_link_is_not_followed(tmp_path, target):
    write(tmp_path / "outside", {"main.tf": GENERATED})
    stack = write(tmp_path / "stack", {"main.tf": call("./iam")})
    try:
        if target == "directory":
            (stack / "iam").symlink_to(tmp_path / "outside", target_is_directory=True)
        else:
            (stack / "iam").mkdir()
            (stack / "iam/main.tf").symlink_to(tmp_path / "outside/main.tf")
    except OSError:
        # Windows without the right to make a link has none to follow.
        return

    if target == "directory":
        assert generates(stack, ("iam",)) is None
    else:
        with pytest.raises(ValueError, match="regular file"):
            generates(stack, ("iam",))


# The option.


def test_option_belongs_to_a_plan(tmp_path):
    result = run("--path", STACK, "--terraform-configuration", STACK, "--out", tmp_path)

    assert result.exit_code == 1
    assert "--terraform-configuration applies to a --terraform-plan" in result.output


@pytest.mark.parametrize(
    ("files", "message"),
    [
        (None, "must be a directory"),
        ({}, "holds no Terraform configuration"),
        ({"main.tf": "resource {"}, "main.tf:1: cannot parse Terraform input"),
        ({"main.tf.json": '{"resource": 7}'}, "main.tf.json: "),
    ],
    ids=["missing", "empty", "broken", "no configuration"],
)
def test_directory_that_cannot_be_read_ends_the_scan(tmp_path, files, message):
    stack = tmp_path / "stack"
    if files is not None:
        stack.mkdir()
        write(stack, files)

    result = run(
        "--terraform-plan",
        PLAN,
        "--terraform-configuration",
        stack,
        "--out",
        tmp_path / "out",
    )

    assert result.exit_code == 1
    assert message in " ".join(result.output.split())
    assert not (tmp_path / "out").exists()
