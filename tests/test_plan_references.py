"""Values that a plan leaves unknown until apply, followed by reference.

The configuration section of a plan lists what each argument refers to, and
not how. An unknown value that refers to one planned resource and to nothing
else is taken to be that resource.

resolved_cases/references.plan.json was written by Terraform 1.17.3 with
version 6.75.0 of the AWS provider from the directory beside it, without an
account and with nothing applied.
"""

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from boundarydiff.cli import app
from boundarydiff.parsers.terraform_configuration import PlanConfiguration
from boundarydiff.parsers.terraform_plan import parse_terraform_plan

CASES = Path(__file__).resolve().parent / "resolved_cases"
PLAN = CASES / "references.plan.json"
STACK = CASES / "references"

UNAVAILABLE = "terraform.plan_value_unavailable"
LAMBDA = "Lambda function assumes IAM role"
ROLE, FUNCTION = "aws_iam_role", "aws_lambda_function"
GROUP, CLUSTER = "aws_security_group", "aws_redshift_cluster"
TRUST = json.dumps(
    {"Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {}}]}
)


def related(graph):
    return sorted((edge.from_node, edge.to_node) for edge in graph.edges)


def gaps(graph):
    return sorted((gap.resource, gap.message) for gap in graph.coverage.gaps)


def withheld(address, field):
    return (address, f"Planned field {field} is unknown or sensitive")


def open_list(address, field, target):
    return (
        address,
        f"Planned field {field} is unknown, and nothing shows that it lists "
        f"only {target}",
    )


# The plan that Terraform wrote.

INNER = "identity:iam_role:module.child.aws_iam_role.inner"
FUNCTIONS = [
    ("workload:lambda:direct", "identity:iam_role:app"),
    # The plan does not show the text around a reference.
    ("workload:lambda:changed", "identity:iam_role:app"),
    ("workload:lambda:interp", "identity:iam_role:app"),
    ("workload:lambda:zero", "identity:iam_role:aws_iam_role.counted[0]"),
    ("workload:lambda:keyed", 'identity:iam_role:aws_iam_role.each["a"]'),
    (
        'workload:lambda:aws_lambda_function.each["a"]',
        'identity:iam_role:aws_iam_role.each["a"]',
    ),
    (
        'workload:lambda:aws_lambda_function.each["b"]',
        'identity:iam_role:aws_iam_role.each["b"]',
    ),
    ("workload:lambda:output", INNER),
    (
        "workload:lambda:module.child.aws_lambda_function.passed",
        "identity:iam_role:app",
    ),
]


def test_functions_are_related_to_the_role_that_they_refer_to():
    graph = parse_terraform_plan(PLAN)

    assert [pair for pair in related(graph) if ":lambda:" in pair[0]] == sorted(
        FUNCTIONS
    )


def test_policies_are_related_to_the_role_that_they_refer_to():
    graph = parse_terraform_plan(PLAN)

    assert [pair for pair in related(graph) if "iam_policy" in pair[1]] == [
        ("identity:iam_role:auto", "boundary:iam_policy:p"),
        ("identity:iam_role:auto", "boundary:iam_policy_inline:inline"),
    ]


def test_rules_and_datastores_are_related_to_the_groups_that_they_refer_to():
    graph = parse_terraform_plan(PLAN)

    assert sorted(
        (edge.from_node, edge.to_node, edge.reason, edge.evidence[0].resource_name)
        for edge in graph.edges
        if edge.from_node in ("boundary:db", "boundary:web")
    ) == sorted(
        [
            (
                "boundary:web",
                "boundary:db",
                f"Ingress rule ports {port}-{port} protocol tcp",
                resource,
            )
            for port, resource in (
                (5432, "aws_security_group.db"),
                (5433, "aws_security_group.db"),
                (1, "aws_security_group_rule.r"),
                (2, "aws_vpc_security_group_ingress_rule.r"),
            )
        ]
        + [
            (
                "boundary:web",
                "boundary:web",
                "Ingress rule ports 3-3 protocol tcp",
                "module.child.aws_security_group_rule.in",
            )
        ]
        + [
            (
                "boundary:db",
                f"datastore:{kind}:{name}",
                "Datastore is in security group",
                f"{kind}.{name}",
            )
            for kind, name in (
                (CLUSTER, "one"),
                ("aws_rds_cluster", "mixed"),
                ("aws_msk_cluster", "nested"),
            )
        ]
    )


ALWAYS_OPEN = [
    # The provider fills these in, whatever the references say.
    withheld("aws_rds_cluster.mixed", "publicly_accessible"),
    withheld("aws_rds_cluster.two", "publicly_accessible"),
    # The plan leaves out what a dynamic block refers to.
    withheld("aws_security_group.generated", "ingress"),
    withheld("aws_lambda_function.choice", "role"),
    withheld("aws_lambda_function.indexed[0]", "role"),
    withheld("aws_lambda_function.indexed[1]", "role"),
    withheld("aws_lambda_function.local", "role"),
    withheld("aws_lambda_function.splat", "role"),
    withheld("aws_lambda_function.whole", "role"),
    withheld("aws_rds_cluster.two", "vpc_security_group_ids"),
    # The literal sg-0123 beside the reference is nowhere in the plan.
    open_list(
        "aws_rds_cluster.mixed", "vpc_security_group_ids", "aws_security_group.db"
    ),
    open_list(
        "aws_security_group.db", "ingress.security_groups", "aws_security_group.web"
    ),
]


def test_plan_alone_does_not_show_what_else_a_list_holds():
    assert gaps(parse_terraform_plan(PLAN)) == sorted(
        [
            *ALWAYS_OPEN,
            open_list(
                "aws_redshift_cluster.one",
                "vpc_security_group_ids",
                "aws_security_group.db",
            ),
            open_list(
                "aws_msk_cluster.nested",
                "broker_node_group_info.security_groups",
                "aws_security_group.db",
            ),
        ]
    )


def test_configuration_shows_the_lists_that_hold_one_reference():
    graph = parse_terraform_plan(PLAN, PlanConfiguration(STACK))

    # It also shows the text around a reference, which the plan does not.
    changed = ["aws_lambda_function.changed", "aws_lambda_function.interp"]
    assert gaps(graph) == sorted(
        [*ALWAYS_OPEN, *(withheld(address, "role") for address in changed)]
    )
    assert set(related(parse_terraform_plan(PLAN))) - set(related(graph)) == {
        ("workload:lambda:changed", "identity:iam_role:app"),
        ("workload:lambda:interp", "identity:iam_role:app"),
    }


ROLE_BLOCK = 'resource "aws_iam_role" "app" {}\n'
FUNCTION_BLOCK = 'resource "aws_lambda_function" "fn" {\n  role = %s\n}\n'


@pytest.mark.parametrize(
    ("written", "plain"),
    [
        ("aws_iam_role.app.arn", True),
        ('"${aws_iam_role.app.arn}"', True),
        ('replace(aws_iam_role.app.arn, "app", "admin")', False),
        ('"${aws_iam_role.app.arn}-x"', False),
        ('"${aws_iam_role.app.arn}${"x"}"', False),
        ("(aws_iam_role.app.arn)", False),
        ('true ? aws_iam_role.app.arn : "x"', False),
        ("[aws_iam_role.app.arn][0]", False),
    ],
)
def test_text_around_a_reference(tmp_path, written, plain):
    planned = [role(), function(references(f"{ROLE}.app.arn"))]
    graph = scan(
        tmp_path, *planned, configuration=ROLE_BLOCK + FUNCTION_BLOCK % written
    )
    assert related(graph) == ([APP] if plain else [])
    assert gaps(graph) == ([] if plain else [withheld(f"{FUNCTION}.fn", "role")])


def test_list_that_a_module_call_passes_can_hold_literals(tmp_path):
    """The relationship stands, and the gap says that the list is open."""
    group = resource(GROUP, "db", unknown=("id",))
    store = resource(
        CLUSTER,
        "one",
        unknown=("vpc_security_group_ids",),
        vpc_security_group_ids=references("var.groups"),
    )
    called = module(store, groups=references(f"{GROUP}.db.id"))
    (tmp_path / "stack/m").mkdir(parents=True)
    (tmp_path / "stack/main.tf").write_text(
        'module "m" {\n  source = "./m"\n'
        '  groups = ["sg-0123", aws_security_group.db.id]\n}\n'
    )
    (tmp_path / "stack/m/main.tf").write_text(
        f'resource "{CLUSTER}" "one" {{\n  vpc_security_group_ids = var.groups\n}}\n'
    )
    root = module(group, calls={"m": called})
    (tmp_path / "plan.json").write_text(json.dumps(document(root)))
    graph = parse_terraform_plan(
        tmp_path / "plan.json", PlanConfiguration(tmp_path / "stack")
    )
    address = f"module.m.{CLUSTER}.one"
    assert ("boundary:db", f"datastore:{CLUSTER}:{address}") in related(graph)
    assert open_list(address, "vpc_security_group_ids", f"{GROUP}.db") in gaps(graph)


@pytest.mark.parametrize(
    ("entry", "settled"),
    [
        ("aws_iam_policy.p.arn", True),
        ('replace(aws_iam_policy.p.arn, "p", "admin")', False),
        ('"${aws_iam_policy.p.arn}-2"', False),
    ],
)
def test_text_around_the_one_entry_of_a_list(tmp_path, entry, settled):
    text = 'resource "aws_iam_role" "own" {\n  managed_policy_arns = [%s]\n}\n'
    planned = [
        resource("aws_iam_policy", "p", values={"name": "p"}, unknown=("arn",)),
        resource(
            ROLE,
            "own",
            values={"name": "own", "assume_role_policy": TRUST},
            unknown=("managed_policy_arns",),
            managed_policy_arns=references("aws_iam_policy.p.arn"),
        ),
    ]
    found = gaps(scan(tmp_path, *planned, configuration=text % entry))
    message = open_list("aws_iam_role.own", "managed_policy_arns", "aws_iam_policy.p")
    assert (message not in found) is settled


def test_reference_that_the_directory_does_not_hold_is_a_gap(tmp_path):
    planned = [role(), function(references(f"{ROLE}.app.arn"))]
    for name, text in (("a", ROLE_BLOCK), ("b", FUNCTION_BLOCK.replace("role", "x"))):
        (tmp_path / name).mkdir()
        text = text.replace("%s", "1")
        graph = scan(tmp_path / name, *planned, configuration=text)
        assert gaps(graph) == [withheld(f"{FUNCTION}.fn", "role")]


@pytest.mark.parametrize("override", ["aws_iam_role.app.arn", 'lower("x")'])
def test_every_file_that_writes_the_argument_counts(tmp_path, override):
    planned = [role(), function(references(f"{ROLE}.app.arn"))]
    text = FUNCTION_BLOCK % "aws_iam_role.app.arn" + FUNCTION_BLOCK % override
    graph = scan(tmp_path, *planned, configuration=text)
    assert related(graph) == ([APP] if "app" in override else [])


CALLED = """
module "m" {
  source = "./m"
  role   = %s
}
resource "aws_iam_role" "app" {}
resource "aws_lambda_function" "fn" {
  role = %s
}
"""
CHILD = """
variable "role" {}
output "role" {
  value = %s
}
resource "aws_iam_role" "app" {}
resource "aws_lambda_function" "fn" {
  role = %s
}
"""
PLAIN_ROLE = "aws_iam_role.app.arn"


@pytest.mark.parametrize(
    ("passed", "output", "at_root", "in_child"),
    [
        (PLAIN_ROLE, PLAIN_ROLE, True, True),
        (f"upper({PLAIN_ROLE})", PLAIN_ROLE, True, False),
        (PLAIN_ROLE, f"upper({PLAIN_ROLE})", False, True),
    ],
)
def test_text_on_the_way_through_a_module(tmp_path, passed, output, at_root, in_child):
    (tmp_path / "stack/m").mkdir(parents=True)
    (tmp_path / "stack/main.tf").write_text(CALLED % (passed, "module.m.role"))
    (tmp_path / "stack/m/main.tf").write_text(CHILD % (output, "var.role"))
    child = module(
        role(),
        function(references("var.role")),
        outputs={"role": references(f"{ROLE}.app.arn")},
        role=references(f"{ROLE}.app.arn"),
    )
    root = module(role(), function(references("module.m.role")), calls={"m": child})
    (tmp_path / "plan.json").write_text(json.dumps(document(root)))
    graph = parse_terraform_plan(
        tmp_path / "plan.json", PlanConfiguration(tmp_path / "stack")
    )
    expected = []
    if at_root:
        expected.append(
            ("workload:lambda:fn", "identity:iam_role:module.m.aws_iam_role.app")
        )
    if in_child:
        expected.append(
            ("workload:lambda:module.m.aws_lambda_function.fn", "identity:iam_role:app")
        )
    assert related(graph) == sorted(expected)
    assert len(gaps(graph)) == 2 - len(expected)


# One reference at a time.


def references(*texts):
    """An expression as Terraform writes it: each reference, then what it is in."""
    found = []
    for text in texts:
        found.append(text)
        parts = text.split(".")
        keep = 3 if parts[0] == "data" else 2
        if parts[0] in ("var", "local", "each", "count"):
            continue
        while len(parts) > keep:
            parts.pop()
            found.append(".".join(parts))
        if found[-1].endswith("]"):
            found.append(found[-1].split("[")[0])
    return {"references": found}


def resource(kind, name, *, key=None, values=None, unknown=(), sensitive=(), **written):
    suffix = "" if key is None else f"[{json.dumps(key)}]"
    return {
        "kind": kind,
        "name": name,
        "suffix": suffix,
        "values": values or {},
        "unknown": (
            {field: True for field in unknown}
            if not isinstance(unknown, dict)
            else unknown
        ),
        "sensitive": {field: True for field in sensitive},
        "expressions": written,
    }


def role(name="app", key=None, unknown=("arn", "id"), **values):
    values = {"name": f"{name}{key or ''}", "assume_role_policy": TRUST} | values
    return resource(
        ROLE, name, key=key, values=values, unknown=unknown, name_={}, policy={}
    )


def function(expression, name="fn", key=None, **options):
    options.setdefault("unknown", ("role",))
    return resource(FUNCTION, name, key=key, role=expression, **options)


def module(*resources, calls=None, outputs=None, **expressions):
    """A module: its resources, its calls by address, and its outputs."""
    return {
        "resources": resources,
        "calls": calls or {},
        "outputs": outputs or {},
        "expressions": expressions,
    }


def document(root):
    changes = []

    def build(source, address):
        prefix = f"{address}." if address else ""
        planned, written = [], {}
        for item in source["resources"]:
            block = f"{item['kind']}.{item['name']}"
            planned.append(
                {
                    "address": f"{prefix}{block}{item['suffix']}",
                    "mode": "managed",
                    "type": item["kind"],
                    "name": item["name"],
                    "values": item["values"],
                }
            )
            changes.append(
                {
                    "address": planned[-1]["address"],
                    "change": {
                        "actions": ["create"],
                        "after_unknown": item["unknown"],
                        "after_sensitive": item["sensitive"],
                    },
                }
            )
            written[block] = {"address": block, "expressions": item["expressions"]}
        children, calls = [], {}
        for name, child in source["calls"].items():
            child_planned, child_written = build(child, f"{prefix}module.{name}")
            children.append(child_planned)
            calls[name.split("[")[0]] = {
                "expressions": child["expressions"],
                "module": child_written,
            }
        return (
            {"address": address, "resources": planned, "child_modules": children},
            {
                "resources": list(written.values()),
                "module_calls": calls,
                "outputs": {
                    name: {"expression": expression}
                    for name, expression in source["outputs"].items()
                },
            },
        )

    planned, written = build(root, "")
    return {
        "format_version": "1.2",
        "planned_values": {"root_module": planned},
        "resource_changes": changes,
        "configuration": {"root_module": written},
    }


def read(tmp_path, data, configuration=None):
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    if configuration is not None:
        directory = tmp_path / "stack"
        directory.mkdir()
        (directory / "main.tf").write_text(configuration, encoding="utf-8")
        configuration = PlanConfiguration(directory)
    return parse_terraform_plan(path, configuration)


def scan(tmp_path, *resources, configuration=None, **options):
    return read(tmp_path, document(module(*resources, **options)), configuration)


APP = ("workload:lambda:fn", "identity:iam_role:app")


def test_new_function_and_its_new_role_scan_complete(tmp_path):
    path = tmp_path / "plan.json"
    path.write_text(
        json.dumps(document(module(role(), function(references(f"{ROLE}.app.arn"))))),
        encoding="utf-8",
    )

    result = CliRunner().invoke(
        app,
        ["scan", "--terraform-plan", str(path), "--require-complete"]
        + ["--out", str(tmp_path / "out")],
    )

    assert result.exit_code == 0, result.output
    graph = parse_terraform_plan(path)
    assert related(graph) == [APP]
    assert gaps(graph) == []


@pytest.mark.parametrize("attribute", ["arn", "id", "name"])
def test_attribute_that_identifies_a_role(tmp_path, attribute):
    graph = scan(
        tmp_path,
        role(unknown=("arn", "id", "name")),
        function(references(f"{ROLE}.app.{attribute}")),
    )

    assert related(graph) == [APP]
    assert gaps(graph) == []


@pytest.mark.parametrize(
    "expression",
    [
        references(f"{ROLE}.app.unique_id"),
        references(f"{ROLE}.app"),
        references(f"{ROLE}.app.arn", "var.suffix"),
        references(f"{ROLE}.app.arn", f"{ROLE}.other.arn"),
        references(f"{ROLE}.app.arn", f"{ROLE}.app.id"),
        references(f"{ROLE}.app.arn", f"{ROLE}.apps.arn"),
        references(f"{ROLE}.app.arn", f"{ROLE}.ap"),
        references(f"{ROLE}.app.arn", "each.key"),
        references(f"{ROLE}.app.arn", "count.index"),
        references(f"{ROLE}.gone.arn"),
        references(f"{ROLE}.app[0].arn"),
        references(f"data.{ROLE}.app.arn"),
        references("local.role_arn"),
        references("var.role_arn"),
        references("module.gone.role_arn"),
        references("each.key"),
        references("each.value"),
        references(),
        {},
        {"constant_value": f"{ROLE}.app.arn"},
        {"references": f"{ROLE}.app.arn"},
        {"references": [f"{ROLE}.app.arn", 1]},
        {"references": None},
        [references(f"{ROLE}.app.arn")],
        None,
    ],
)
def test_expression_that_names_no_single_role_stays_a_gap(tmp_path, expression):
    graph = scan(
        tmp_path,
        role(unknown=("arn", "id", "unique_id")),
        role("other"),
        role("apps"),
        function(expression),
    )

    assert related(graph) == []
    assert gaps(graph) == [withheld("aws_lambda_function.fn", "role")]


def test_reference_to_a_known_value_is_not_what_makes_it_unknown(tmp_path):
    """As in "${aws_iam_role.app.name}-${uuid()}", which lists only the name."""
    graph = scan(tmp_path, role(), function(references(f"{ROLE}.app.name")))

    assert related(graph) == []
    assert gaps(graph) == [withheld("aws_lambda_function.fn", "role")]


def test_reference_to_another_type_is_not_a_role(tmp_path):
    graph = scan(
        tmp_path,
        resource("aws_iam_policy", "app", unknown=("arn",), policy={}),
        function(references("aws_iam_policy.app.arn")),
    )

    assert related(graph) == []
    assert gaps(graph) == [withheld("aws_lambda_function.fn", "role")]


def test_sensitive_value_is_not_followed(tmp_path):
    graph = scan(
        tmp_path,
        role(),
        function(references(f"{ROLE}.app.arn"), sensitive=("role",)),
    )

    assert related(graph) == []
    assert gaps(graph) == [withheld("aws_lambda_function.fn", "role")]


def test_known_value_wins_over_the_reference(tmp_path):
    graph = scan(
        tmp_path,
        role(),
        function(
            references(f"{ROLE}.app.arn"),
            unknown=(),
            values={"role": "arn:aws:iam::123456789012:role/elsewhere"},
        ),
    )

    assert related(graph) == [("workload:lambda:fn", "identity:iam_role:elsewhere")]


@pytest.mark.parametrize("part", ["configuration", "expressions"])
def test_plan_without_the_expression_leaves_the_gap(tmp_path, part):
    data = document(module(role(), function(references(f"{ROLE}.app.arn"))))
    if part == "configuration":
        del data["configuration"]
    else:
        del data["configuration"]["root_module"]["resources"][1]["expressions"]
    graph = read(tmp_path, data)

    assert related(graph) == []
    assert gaps(graph) == [withheld("aws_lambda_function.fn", "role")]


def attached(**change):
    data = document(
        module(
            role(),
            resource("aws_iam_policy", "p", unknown=("arn",), values={"policy": TRUST}),
            resource(
                "aws_iam_role_policy_attachment",
                "x",
                unknown=("role", "policy_arn"),
                role=references(f"{ROLE}.app.id"),
                policy_arn=references("aws_iam_policy.p.arn"),
            ),
        )
    )
    del data["planned_values"]["root_module"]["resources"][2]["values"]
    data["resource_changes"][2]["change"] |= change
    return data


def test_resource_of_which_nothing_is_known_is_read(tmp_path):
    """Terraform leaves its values out, as in the plan of a new attachment."""
    graph = read(tmp_path, attached(after={}))

    assert related(graph) == [("identity:iam_role:app", "boundary:iam_policy:p")]
    assert gaps(graph) == []


@pytest.mark.parametrize(
    "change",
    [
        {},
        {"after": None},
        {"after": {"role": "app"}},
        {"after": {}, "after_unknown": True},
    ],
)
def test_values_that_are_missing_for_another_reason_are_a_gap(tmp_path, change):
    graph = read(tmp_path, attached(**change))

    assert related(graph) == []
    assert gaps(graph) == [
        ("aws_iam_role_policy_attachment.x", "Planned resource values are unavailable")
    ]


def test_values_that_are_null_are_a_gap(tmp_path):
    data = attached(after={})
    data["planned_values"]["root_module"]["resources"][2]["values"] = None

    assert related(read(tmp_path, data)) == []


def test_role_without_planned_values_is_not_related(tmp_path):
    data = document(module(role(), function(references(f"{ROLE}.app.arn"))))
    del data["planned_values"]["root_module"]["resources"][0]["values"]
    graph = read(tmp_path, data)

    assert related(graph) == []
    assert [address for address, _ in gaps(graph)] == [
        "aws_iam_role.app",
        "aws_lambda_function.fn",
    ]


# Instances.


def test_reference_with_a_key_names_one_instance(tmp_path):
    graph = scan(
        tmp_path,
        role(key=0),
        role(key=1),
        role("each", key="a.b"),
        function(references(f"{ROLE}.app[1].arn")),
        function({"references": [f'{ROLE}.each["a.b"].arn', f"{ROLE}.each"]}, "dotted"),
    )

    assert related(graph) == [
        ("workload:lambda:dotted", 'identity:iam_role:aws_iam_role.each["a.b"]'),
        ("workload:lambda:fn", "identity:iam_role:aws_iam_role.app[1]"),
    ]


@pytest.mark.parametrize(
    "text", [f"{ROLE}.app.arn", f"{ROLE}.app", f"{ROLE}.app[2].arn"]
)
def test_reference_that_leaves_the_instance_open_stays_a_gap(tmp_path, text):
    graph = scan(tmp_path, role(key=0), role(key=1), function(references(text)))

    assert related(graph) == []
    assert gaps(graph) == [withheld("aws_lambda_function.fn", "role")]


def test_each_key_is_the_instance_of_the_same_key(tmp_path):
    expression = references(f"{ROLE}.app", "each.key")
    graph = scan(
        tmp_path,
        role(key="a"),
        role(key="b"),
        function(expression, key="a"),
        function(expression, key="c"),
    )

    assert related(graph) == [
        (
            'workload:lambda:aws_lambda_function.fn["a"]',
            'identity:iam_role:aws_iam_role.app["a"]',
        )
    ]
    assert gaps(graph) == [withheld('aws_lambda_function.fn["c"]', "role")]


@pytest.mark.parametrize("other", ["count.index", "each.value", "var.x"])
def test_instance_that_is_computed_stays_a_gap(tmp_path, other):
    """aws_iam_role.app[count.index - 1] lists the same as [count.index]."""
    graph = scan(
        tmp_path,
        role(key=0),
        role(key=1),
        function(references(f"{ROLE}.app", other), key=1),
    )

    assert related(graph) == []
    assert gaps(graph) == [withheld("aws_lambda_function.fn[1]", "role")]


def test_each_key_of_a_known_resource_stays_a_gap(tmp_path):
    graph = scan(
        tmp_path,
        role(key="a", unknown=()),
        function(references(f"{ROLE}.app", "each.key"), key="a"),
    )

    assert related(graph) == []


# Modules.


def test_variable_is_followed_to_the_call_and_output_into_the_module(tmp_path):
    graph = scan(
        tmp_path,
        function(references("module.iam.role_arn")),
        calls={
            "iam": module(
                role("inner"), outputs={"role_arn": references(f"{ROLE}.inner.arn")}
            ),
            "run": module(
                function(references("var.role"), "nested"),
                role=references("module.iam.role_arn"),
            ),
        },
    )

    inner = "identity:iam_role:module.iam.aws_iam_role.inner"
    assert related(graph) == [
        ("workload:lambda:fn", inner),
        ("workload:lambda:module.run.aws_lambda_function.nested", inner),
    ]
    assert gaps(graph) == []


def test_output_is_followed_through_several_modules(tmp_path):
    graph = scan(
        tmp_path,
        function(references("module.outer.role_arn")),
        calls={
            "outer": module(
                calls={
                    "inner": module(
                        role(), outputs={"arn": references(f"{ROLE}.app.arn")}
                    )
                },
                outputs={"role_arn": references("module.inner.arn")},
            )
        },
    )

    assert related(graph) == [
        (
            "workload:lambda:fn",
            "identity:iam_role:module.outer.module.inner.aws_iam_role.app",
        )
    ]


def test_name_in_a_module_is_not_that_of_its_parent(tmp_path):
    graph = scan(
        tmp_path,
        role(),
        calls={"run": module(function(references(f"{ROLE}.app.arn"), "nested"))},
    )

    assert related(graph) == []
    assert gaps(graph) == [
        withheld("module.run.aws_lambda_function.nested", "role"),
    ]


def test_instance_of_a_module_is_named_by_its_key(tmp_path):
    outputs = {"arn": references(f"{ROLE}.app.arn")}
    graph = scan(
        tmp_path,
        function(references('module.iam["b"].arn')),
        function(references("module.iam.arn"), "open"),
        calls={
            'iam["a"]': module(role(), outputs=outputs),
            'iam["b"]': module(role(), outputs=outputs),
        },
    )

    assert related(graph) == [
        ("workload:lambda:fn", 'identity:iam_role:module.iam["b"].aws_iam_role.app')
    ]
    assert gaps(graph) == [withheld("aws_lambda_function.open", "role")]


def test_each_key_in_a_call_is_the_key_of_the_module(tmp_path):
    def run(resource_key=None):
        return module(
            function(references("var.role"), "nested", key=resource_key),
            role=references(f"{ROLE}.app", "each.key"),
        )

    graph = scan(
        tmp_path,
        role(key="a"),
        role(key="b"),
        calls={'run["a"]': run(), 'run["b"]': run("a")},
    )

    assert related(graph) == [
        (
            'workload:lambda:module.run["a"].aws_lambda_function.nested',
            'identity:iam_role:aws_iam_role.app["a"]',
        ),
        (
            'workload:lambda:module.run["b"].aws_lambda_function.nested["a"]',
            'identity:iam_role:aws_iam_role.app["b"]',
        ),
    ]


def test_key_that_holds_a_bracket_is_read_whole(tmp_path):
    graph = scan(
        tmp_path,
        role(key="a[0]"),
        function(references(f"{ROLE}.app", "each.key"), key="a[0]"),
    )

    assert [target for _, target in related(graph)] == [
        'identity:iam_role:aws_iam_role.app["a[0]"]'
    ]


def test_module_whose_address_is_not_below_its_parent_is_not_followed(tmp_path):
    data = document(
        module(
            calls={
                "outer": module(
                    calls={
                        "inner": module(role(), function(references(f"{ROLE}.app.arn")))
                    }
                )
            }
        )
    )
    (outer,) = data["planned_values"]["root_module"]["child_modules"]
    outer["child_modules"][0]["address"] = "module.inner"
    for item in outer["child_modules"][0]["resources"] + data["resource_changes"]:
        item["address"] = item["address"].removeprefix("module.outer.")

    assert related(read(tmp_path, data)) == []


def test_variable_that_the_call_leaves_out_stays_a_gap(tmp_path):
    graph = scan(
        tmp_path, calls={"run": module(function(references("var.role"), "nested"))}
    )

    assert gaps(graph) == [withheld("module.run.aws_lambda_function.nested", "role")]


def test_references_that_lead_in_a_circle_end(tmp_path):
    graph = scan(
        tmp_path,
        function(references("module.iam.arn")),
        calls={
            "iam": module(
                outputs={"arn": references("var.arn")},
                arn=references("module.iam.arn"),
            )
        },
    )

    assert related(graph) == []
    assert gaps(graph) == [withheld("aws_lambda_function.fn", "role")]


# Every argument that names a role, a policy or an instance profile.


def test_every_iam_argument_is_followed(tmp_path):
    arn, policy_arn = references(f"{ROLE}.app.arn"), references("aws_iam_policy.p.arn")
    graph = scan(
        tmp_path,
        role(),
        resource(
            "aws_iam_policy", "p", unknown=("arn", "id"), values={"policy": TRUST}
        ),
        resource(
            "aws_iam_instance_profile",
            "host",
            unknown=("name", "role"),
            role=references(f"{ROLE}.app.name"),
        ),
        resource(
            "aws_iam_instance_profile",
            "named",
            unknown=("name", "role", "id"),
            role=references(f"{ROLE}.app.id"),
        ),
        resource(
            "aws_instance",
            "vm",
            unknown=("iam_instance_profile",),
            iam_instance_profile=references("aws_iam_instance_profile.named.name"),
        ),
        resource(
            "aws_ecs_task_definition",
            "task",
            unknown=("task_role_arn", "execution_role_arn"),
            task_role_arn=arn,
            execution_role_arn=arn,
        ),
        resource(
            "aws_iam_role_policy_attachment",
            "x",
            unknown=("role", "policy_arn"),
            role=references(f"{ROLE}.app.id"),
            policy_arn=policy_arn,
        ),
        resource(
            "aws_iam_role_policy",
            "x",
            values={"name": "x", "policy": TRUST},
            unknown=("role",),
            role=references(f"{ROLE}.app.id"),
        ),
        resource(
            "aws_eks_pod_identity_association",
            "x",
            values={"namespace": "shop", "service_account": "web"},
            unknown=("role_arn",),
            role_arn=arn,
        ),
    )

    assert sorted(
        (edge.from_node, edge.to_node, edge.reason) for edge in graph.edges
    ) == sorted(
        [
            (
                "workload:ec2:vm",
                "identity:iam_role:app",
                "EC2 instance uses IAM instance profile",
            ),
            (
                "workload:ecs_task:task",
                "identity:iam_role:app",
                "ECS task assumes IAM task role",
            ),
            (
                "workload:ecs_task:task",
                "identity:iam_role:app",
                "ECS task assumes IAM execution role",
            ),
            (
                "identity:iam_role:app",
                "boundary:iam_policy:p",
                "IAM role policy attachment",
            ),
            (
                "identity:iam_role:app",
                "boundary:iam_policy_inline:x",
                "IAM inline role policy",
            ),
            (
                "identity:sa:shop:web",
                "identity:iam_role:app",
                "EKS Pod Identity association",
            ),
        ]
    )
    # name of the role is known, so it is not what leaves the profile open.
    assert gaps(graph) == [withheld("aws_iam_instance_profile.host", "role")]


def test_followed_role_is_the_resource_and_not_its_name(tmp_path):
    """Two roles of one name in two accounts are told apart by reference."""
    graph = scan(
        tmp_path,
        role(name="app"),
        role("other") | {"values": {"name": "app", "assume_role_policy": TRUST}},
        function(references(f"{ROLE}.other.arn")),
    )

    assert related(graph) == [("workload:lambda:fn", "identity:iam_role:other")]


# Lists.


def owner(expression, **options):
    return resource(
        ROLE,
        "own",
        values={"name": "own", "assume_role_policy": TRUST},
        unknown=("arn", "managed_policy_arns"),
        managed_policy_arns=expression,
        **options,
    )


POLICY = resource("aws_iam_policy", "p", unknown=("arn",), values={"policy": TRUST})
OWN = ("identity:iam_role:own", "boundary:iam_policy:p")
OWN_GAP = open_list("aws_iam_role.own", "managed_policy_arns", "aws_iam_policy.p")


def written(entries, head=f'resource "{ROLE}" "own"'):
    return f"{head} {{\n  managed_policy_arns = {entries}\n}}\n"


def test_policy_list_is_followed_and_stays_a_gap(tmp_path):
    graph = scan(tmp_path, POLICY, owner(references("aws_iam_policy.p.arn")))

    assert related(graph) == [OWN]
    assert gaps(graph) == [OWN_GAP]
    (own,) = [node for node in graph.nodes if node.id == OWN[0]]
    assert "unmodeled_policies_sha256" not in own.metadata


def test_policy_that_does_not_resolve_is_not_hashed_as_an_arn(tmp_path):
    data = document(module(POLICY, owner(references("aws_iam_policy.p.arn"))))
    del data["planned_values"]["root_module"]["resources"][0]["values"]
    graph = read(tmp_path, data)

    assert related(graph) == []
    (own,) = [node for node in graph.nodes if node.id == OWN[0]]
    assert "unmodeled_policies_sha256" not in own.metadata


@pytest.mark.parametrize(
    "entries, closed",
    [
        ("[aws_iam_policy.p.arn]", True),
        ('["${aws_iam_policy.p.arn}"]', True),
        ('["arn:aws:iam::aws:policy/ReadOnlyAccess", aws_iam_policy.p.arn]', False),
        ("concat([aws_iam_policy.p.arn], [])", False),
        ("[for arn in [aws_iam_policy.p.arn] : arn]", False),
        ("local.arns", False),
        ("[]", False),
    ],
)
def test_configuration_tells_whether_a_list_has_one_entry(tmp_path, entries, closed):
    graph = scan(
        tmp_path,
        POLICY,
        owner(references("aws_iam_policy.p.arn")),
        configuration=written(entries),
    )

    assert related(graph) == [OWN]
    assert gaps(graph) == ([] if closed else [OWN_GAP])


@pytest.mark.parametrize(
    "configuration",
    [
        # Another file, or another version of the block, says otherwise.
        written("[aws_iam_policy.p.arn]") + written('["a", aws_iam_policy.p.arn]'),
        written("[aws_iam_policy.p.arn]", f'resource "{ROLE}" "another"'),
        f'resource "{ROLE}" "own" {{\n  name = "own"\n}}\n',
    ],
)
def test_configuration_that_does_not_settle_the_list_leaves_the_gap(
    tmp_path, configuration
):
    graph = scan(
        tmp_path,
        POLICY,
        owner(references("aws_iam_policy.p.arn")),
        configuration=configuration,
    )

    assert gaps(graph) == [OWN_GAP]


# Security groups.


def group(name, key=None, **options):
    options.setdefault("unknown", ("id", "arn"))
    return resource(GROUP, name, key=key, **options)


def cluster(expression, name="c", **options):
    return resource(
        CLUSTER,
        name,
        values={"publicly_accessible": False},
        unknown=("vpc_security_group_ids",),
        vpc_security_group_ids=expression,
        **options,
    )


DB = f"{GROUP}.db.id"
MEMBER = ("boundary:db", f"datastore:{CLUSTER}:c")


def test_datastore_is_in_the_group_that_it_refers_to(tmp_path):
    graph = scan(tmp_path, cluster(references(DB)), group("db"))

    assert related(graph) == [MEMBER]
    assert gaps(graph) == [
        open_list(f"{CLUSTER}.c", "vpc_security_group_ids", f"{GROUP}.db")
    ]


@pytest.mark.parametrize(
    "entries, closed",
    [(f"[{DB}]", True), (f'["sg-0123", {DB}]', False)],
)
def test_configuration_closes_the_groups_of_a_datastore(tmp_path, entries, closed):
    graph = scan(
        tmp_path,
        cluster(references(DB)),
        group("db"),
        configuration=(
            f'resource "{CLUSTER}" "c" {{\n  vpc_security_group_ids = {entries}\n}}\n'
        ),
    )

    assert related(graph) == [MEMBER]
    assert (gaps(graph) == []) is closed


@pytest.mark.parametrize(
    "text", [f"{GROUP}.db.arn", f"{GROUP}.db.name", f"{GROUP}.db.vpc_id"]
)
def test_only_the_id_of_a_group_puts_a_datastore_in_it(tmp_path, text):
    graph = scan(
        tmp_path,
        cluster(references(text)),
        group("db", unknown=("id", "arn", "name", "vpc_id")),
    )

    assert related(graph) == []
    assert gaps(graph) == [withheld(f"{CLUSTER}.c", "vpc_security_group_ids")]


def test_sensitive_groups_of_a_datastore_are_not_followed(tmp_path):
    graph = scan(
        tmp_path,
        cluster(references(DB), sensitive=("vpc_security_group_ids",)),
        group("db"),
    )

    assert related(graph) == []
    assert gaps(graph) == [withheld(f"{CLUSTER}.c", "vpc_security_group_ids")]


def test_group_without_planned_values_is_not_resolved(tmp_path):
    data = document(module(cluster(references(DB)), group("db")))
    del data["planned_values"]["root_module"]["resources"][1]["values"]
    graph = read(tmp_path, data)

    assert related(graph) == []
    assert f"{CLUSTER}.c" in [address for address, _ in gaps(graph)]


MSK = "aws_msk_cluster"


def broker(expressions, blocks=1, **options):
    return resource(
        MSK,
        "m",
        values={"broker_node_group_info": [{}] * blocks},
        unknown={"broker_node_group_info": [{"security_groups": True}] * blocks},
        broker_node_group_info=expressions,
        **options,
    )


def test_group_in_a_nested_block_is_followed(tmp_path):
    graph = scan(
        tmp_path,
        broker([{"security_groups": references(DB)}]),
        group("db"),
        configuration=(
            f'resource "{MSK}" "m" {{\n  broker_node_group_info {{\n'
            f"    security_groups = [{DB}]\n  }}\n}}\n"
        ),
    )

    assert related(graph) == [("boundary:db", f"datastore:{MSK}:m")]
    assert gaps(graph) == []


@pytest.mark.parametrize(
    "expressions, blocks",
    [
        ([], 1),
        ([{}], 1),
        ([None], 1),
        (None, 1),
        ({"security_groups": references(DB)}, 1),
        # A dynamic block is left out, so the blocks do not line up.
        ([{"security_groups": references(DB)}], 2),
    ],
)
def test_nested_block_that_the_plan_does_not_describe_is_a_gap(
    tmp_path, expressions, blocks
):
    graph = scan(tmp_path, broker(expressions, blocks), group("db"))

    assert related(graph) == []
    assert set(gaps(graph)) == {
        withheld(f"{MSK}.m", "broker_node_group_info.security_groups")
    }


def rule(kind="aws_security_group_rule", unknown=None, **written):
    values = {"from_port": 1, "to_port": 1}
    if kind == "aws_security_group_rule":
        values |= {"type": "ingress", "protocol": "tcp"}
    else:
        values |= {"ip_protocol": "tcp"}
    return resource(
        kind, "r", values=values, unknown=unknown or tuple(written), **written
    )


@pytest.mark.parametrize(
    "kind, peer, pair",
    [
        (
            "aws_security_group_rule",
            "source_security_group_id",
            ("boundary:web", "boundary:db"),
        ),
        (
            "aws_vpc_security_group_ingress_rule",
            "referenced_security_group_id",
            ("boundary:web", "boundary:db"),
        ),
        (
            "aws_vpc_security_group_egress_rule",
            "referenced_security_group_id",
            ("boundary:db", "boundary:web"),
        ),
    ],
)
def test_rule_between_two_new_groups_is_complete(tmp_path, kind, peer, pair):
    graph = scan(
        tmp_path,
        rule(
            kind,
            **{
                "security_group_id": references(DB),
                peer: references(f"{GROUP}.web.id"),
            },
        ),
        group("db"),
        group("web"),
    )

    assert related(graph) == [pair]
    assert gaps(graph) == []


def test_rule_with_one_end_that_is_not_followed_is_a_gap(tmp_path):
    graph = scan(
        tmp_path,
        rule(
            security_group_id=references(DB),
            source_security_group_id=references("local.web"),
        ),
        group("db"),
        group("web"),
    )

    assert related(graph) == []
    assert withheld("aws_security_group_rule.r", "source_security_group_id") in gaps(
        graph
    )


def ruled(*blocks, ingress, unknown=None, **options):
    """A group whose inline rules take their peers from an unknown list."""
    return group(
        "db",
        values={
            "ingress": [
                {"from_port": port, "to_port": port, "protocol": "tcp"} | extra
                for port, extra in blocks
            ]
        },
        unknown={"id": True, "ingress": unknown or [{"security_groups": True}]},
        ingress=ingress,
        **options,
    )


PEER = references(f"{GROUP}.web.id")
INLINE = f'resource "{GROUP}" "db" {{\n%s}}\n'
BLOCK = "  ingress {\n    security_groups = %s\n  }\n"
INLINE_GAP = open_list(f"{GROUP}.db", "ingress.security_groups", f"{GROUP}.web")


@pytest.mark.parametrize(
    "blocks, closed",
    [
        (BLOCK % f"[{GROUP}.web.id]", True),
        (BLOCK % f"[{GROUP}.web.id]" + BLOCK % '["sg-1", "sg-2"]', True),
        (BLOCK % f'["sg-1", {GROUP}.web.id]', False),
        (BLOCK % f"[{GROUP}.web.id]" + BLOCK % f'["sg-1", {GROUP}.web.id]', False),
        (BLOCK % '["sg-1"]', False),
        (
            BLOCK % f"[{GROUP}.web.id]"
            + '  dynamic "ingress" {\n    for_each = var.x\n    content {}\n  }\n',
            False,
        ),
        ("", False),
    ],
)
def test_configuration_closes_the_peers_of_inline_rules(tmp_path, blocks, closed):
    graph = scan(
        tmp_path,
        ruled((1, {}), ingress=PEER),
        group("web"),
        configuration=INLINE % blocks,
    )

    assert related(graph) == [("boundary:web", "boundary:db")]
    assert gaps(graph) == ([] if closed else [INLINE_GAP])


def test_known_rules_beside_an_unknown_peer_are_kept(tmp_path):
    graph = scan(
        tmp_path,
        ruled(
            (1, {}),
            (2, {"cidr_blocks": ["0.0.0.0/0"], "security_groups": []}),
            ingress=PEER,
            unknown=[{"security_groups": True}, {"cidr_blocks": [False]}],
        ),
        group("web"),
    )

    assert related(graph) == [
        ("boundary:web", "boundary:db"),
        ("endpoint:public", "boundary:db"),
    ]
    assert gaps(graph) == [INLINE_GAP]


@pytest.mark.parametrize(
    "unknown",
    [
        True,
        [True],
        [{"security_groups": True, "cidr_blocks": True}],
        [{"security_groups": [True]}],
        [{"from_port": True}],
        [{"security_groups": True}, {"security_groups": True}],
    ],
)
def test_inline_rules_with_anything_else_unknown_stay_a_gap(tmp_path, unknown):
    graph = scan(tmp_path, ruled((1, {}), ingress=PEER, unknown=unknown), group("web"))

    assert related(graph) == []
    assert gaps(graph) == [withheld(f"{GROUP}.db", "ingress")]


def test_block_whose_reference_the_plan_leaves_out_is_a_gap(tmp_path):
    """Terraform repeats a reference for each block, and skips dynamic ones."""
    peers = [{"security_groups": True}, {"security_groups": True}]
    for count, expected in ((1, []), (2, [("boundary:web", "boundary:db")])):
        ingress = {"references": PEER["references"] * count}
        graph = scan(
            tmp_path,
            ruled((1, {}), (2, {}), ingress=ingress, unknown=peers),
            group("web"),
        )

        assert sorted(set(related(graph))) == expected
        assert gaps(graph) == [
            INLINE_GAP if expected else withheld(f"{GROUP}.db", "ingress")
        ]


@pytest.mark.parametrize(
    "blocks, unknown, count",
    [
        # More marks than blocks, and a list that is known in part.
        (1, [{"security_groups": True}] * 2, 2),
        (2, [{"security_groups": True}, {"security_groups": [True]}], 1),
    ],
)
def test_inline_rules_whose_marks_do_not_fit_are_a_gap(
    tmp_path, blocks, unknown, count
):
    graph = scan(
        tmp_path,
        ruled(
            *((port, {}) for port in range(blocks)),
            ingress={"references": PEER["references"] * count},
            unknown=unknown,
        ),
        group("web"),
    )

    assert related(graph) == []
    assert gaps(graph) == [withheld(f"{GROUP}.db", "ingress")]


def test_inline_rules_that_are_known_are_not_an_open_list(tmp_path):
    graph = scan(
        tmp_path,
        ruled(
            (1, {"cidr_blocks": ["0.0.0.0/0"]}),
            ingress=PEER,
            unknown=[{"cidr_blocks": [False]}],
        ),
        group("web"),
    )

    assert related(graph) == [("endpoint:public", "boundary:db")]
    assert gaps(graph) == []


def test_inline_rules_with_a_sensitive_part_are_not_followed(tmp_path):
    graph = scan(
        tmp_path, ruled((1, {}), ingress=PEER, sensitive=("ingress",)), group("web")
    )

    assert related(graph) == []
    assert gaps(graph) == [withheld(f"{GROUP}.db", "ingress")]


def test_inline_rules_that_refer_to_two_groups_stay_a_gap(tmp_path):
    graph = scan(
        tmp_path,
        ruled((1, {}), ingress=references(f"{GROUP}.web.id", f"{GROUP}.other.id")),
        group("web"),
        group("other"),
    )

    assert related(graph) == []
    assert gaps(graph) == [withheld(f"{GROUP}.db", "ingress")]


ENDPOINT = "aws_opensearchserverless_vpc_endpoint"


@pytest.mark.parametrize(
    "marks, listed, joined",
    [
        ([True], [None], ["boundary:db"]),
        ([False, True], ["sg-1", None], ["boundary:db", "boundary:web"]),
        # Which of the two the reference is does not show.
        ([True, True], [None, None], None),
        ([True], [], None),
        ([True], ["sg-1", None], None),
        (["x"], [None], None),
    ],
)
def test_one_unknown_entry_of_a_known_list_is_followed(tmp_path, marks, listed, joined):
    """Some providers plan the entries of a list apart. The number of entries
    is then known without the configuration."""
    endpoint = resource(
        ENDPOINT,
        "e",
        values={"security_group_ids": listed},
        unknown={"security_group_ids": marks},
        security_group_ids=references(f"{GROUP}.db.id"),
    )
    graph = scan(
        tmp_path,
        endpoint,
        resource(GROUP, "db", unknown=("id",)),
        resource(GROUP, "web", values={"id": "sg-1"}),
    )
    target = f"datastore:{ENDPOINT}:e"

    if joined is None:
        assert withheld(f"{ENDPOINT}.e", "security_group_ids") in gaps(graph)
    else:
        assert [pair for pair in related(graph) if pair[1] == target] == [
            (group, target) for group in joined
        ]
        assert not [gap for gap in gaps(graph) if gap[0] == f"{ENDPOINT}.e"]
