"""What stands behind a coverage gap, compared between two scans.

A gap says that something was not evaluated. When both scans have the same
gap, a change behind it has to show all the same.
"""

import json
import re

import pytest
import yaml

from boundarydiff.diff.diff import compute_diff
from boundarydiff.diff.risk import assess_diff_risk
from boundarydiff.model.artifacts import read_coverage
from boundarydiff.model.coverage import (
    CoverageGap,
    ScanCoverage,
    changed_gaps,
    new_gaps,
)
from boundarydiff.parsers import source
from boundarydiff.parsers.gap_content import Sources
from boundarydiff.parsers.source import PathExclusions
from boundarydiff.parsers.terraform import parse_terraform_files
from boundarydiff.parsers.terraform_plan import parse_terraform_plan
from boundarydiff.policy.policy import check_policy
from boundarydiff.render.json import coverage_to_dict

FINDING = "scan:changed_gaps"
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
ROLE = 'resource "aws_iam_role" "app" {\n  name = "app"\n}\n'
ALLOW = '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"%s","Resource":"*"}]}'


def scan(path, files, **options):
    files = {"main.tf": files} if isinstance(files, str) else files
    for name, text in files.items():
        (path / name).parent.mkdir(parents=True, exist_ok=True)
        (path / name).write_text(text, encoding="utf-8")
    return parse_terraform_files(str(path), **options)


def finding(base, head):
    risk = assess_diff_risk(compute_diff(base, head), head)
    found = [item for item in risk["findings"] if item["id"] == FINDING]
    return found[0] if found else None


def changed(base, head):
    item = finding(base, head)
    return [gap["resource"] for gap in item["gaps"]] if item else []


def both(tmp_path, before, after, **options):
    return (
        scan(tmp_path / "base", before, **options),
        scan(tmp_path / "head", after, **options),
    )


def swapped(text, before, after):
    """The two sides of a change, as one template with a marked place."""
    assert text.count("@@") == 1
    return text.replace("@@", before), text.replace("@@", after)


DYNAMIC = """
resource "aws_security_group" "web" {
  dynamic "ingress" {
    for_each = [443, 8443]
    content {
      from_port   = ingress.value
      to_port     = ingress.value
      protocol    = "tcp"
      cidr_blocks = ["@@"]
    }
  }
}
"""
ATTACHMENT = ROLE + """
resource "aws_iam_role_policy_attachment" "admin" {
  for_each   = toset(concat(["arn:aws:iam::aws:policy/ReadOnlyAccess"@@]))
  role       = aws_iam_role.app.name
  policy_arn = each.value
}
"""
MODULE = 'module "sg" {\n  source = "./modules/sg"\n  cidr   = "@@"\n}\n'
DOCUMENT = ROLE + """
data "aws_iam_policy_document" "base" {
  statement {
    actions   = ["logs:PutLogEvents"]
    resources = ["*"]
  }
}
data "aws_iam_policy_document" "p" {
  source_policy_documents = [data.aws_iam_policy_document.base.json, var.more]
  statement {
    actions   = ["@@"]
    resources = ["*"]
  }
}
resource "aws_iam_role_policy" "p" {
  role   = aws_iam_role.app.id
  policy = data.aws_iam_policy_document.p.json
}
"""
QUEUE = """
resource "aws_sqs_queue_policy" "p" {
  queue_url = "https://sqs.us-east-1.amazonaws.com/123456789012/q"
  policy    = jsonencode({ Statement = [{ Effect = "Allow", Principal = @@, Action = "sqs:*", Resource = "*" }] })
}
"""


@pytest.mark.parametrize(
    ("text", "before", "after", "resource"),
    [
        (DYNAMIC, "10.0.0.0/8", "0.0.0.0/0", "aws_security_group.web"),
        (
            ATTACHMENT,
            "",
            ', "arn:aws:iam::aws:policy/AdministratorAccess"',
            "admin",
        ),
        (MODULE, "10.0.0.0/8", "0.0.0.0/0", "module"),
        (DOCUMENT, "logs:CreateLogStream", "*", "p"),
        (QUEUE, '{ AWS = "arn:aws:iam::1:role/app" }', '"*"', "aws_sqs_queue_policy.p"),
    ],
)
def test_change_behind_a_gap_is_a_finding(tmp_path, text, before, after, resource):
    base, head = both(tmp_path, *swapped(text, before, after))
    item = finding(base, head)
    assert [gap["resource"] for gap in item["gaps"]] == [resource]
    assert (item["kind"], item["change"]) == ("coverage", "modified")
    assert (item["score"], item["severity"]) == (4, "medium")
    assert item["signals"] == ["changed_gaps=1"]
    assert resource in item["reason"]
    assert finding(base, base) is None


def test_change_of_a_document_that_another_takes_over(tmp_path):
    text = DOCUMENT.replace("@@", "x")
    head = text.replace("logs:PutLogEvents", "*")
    assert changed(*both(tmp_path, text, head)) == ["p"]


INLINE = ROLE + """
resource "aws_iam_role_policy" "p" {
  role   = aws_iam_role.app.id
  policy = %s
}
"""


@pytest.mark.parametrize(
    "written",
    [
        'trimspace(file("${path.module}/p.json"))',
        'file("p.json")',
        'file("./p.json")',
        'templatefile("${path.module}/p.json", { a = 1 })',
        "local.document",
    ],
)
def test_file_that_a_policy_reads(tmp_path, written):
    text = INLINE % written + 'locals { document = file("${path.module}/p.json") }\n'
    files = [
        {"app/main.tf": text, "app/p.json": ALLOW % action, "p.json": ALLOW % action}
        for action in ("logs:PutLogEvents", "*")
    ]
    base, head = both(tmp_path, *files)
    assert changed(base, head) == ["p"]
    # A new line in the file is no change of it.
    spaced = {**files[0], "app/p.json": files[0]["app/p.json"].replace(",", ",\n ")}
    assert changed(base, scan(tmp_path / "spaced", spaced)) == []


def test_file_in_another_directory_of_the_scan(tmp_path):
    text = INLINE % 'file("${path.module}/../shared/p.json")'
    base, head = both(
        tmp_path,
        {"app/main.tf": text, "shared/p.json": "a"},
        {"app/main.tf": text, "shared/p.json": "b"},
    )
    assert changed(base, head) == ["p"]


@pytest.mark.parametrize(
    "name", ["../outside.json", "/etc/passwd", "${path.root}/p.json", "x.json", "."]
)
def test_file_that_is_not_read(tmp_path, name):
    """Nothing outside the scan is opened, and a missing file ends no scan."""
    text = INLINE % f'file("{name}")'
    (tmp_path / "outside.json").write_text("a")
    base = scan(tmp_path / "root", text)
    (tmp_path / "outside.json").write_text("b")
    assert changed(base, scan(tmp_path / "root", text)) == []


@pytest.mark.parametrize(
    "name", ["../x", "a/../../x", "/x", "C:/x", "D:x", ".git/x", "a/.terraform/x"]
)
def test_path_is_refused_before_it_is_opened(tmp_path, monkeypatch, name):
    opened = []
    monkeypatch.setattr(source, "read_regular", lambda *args: opened.append(args))
    assert source.read_beside(str(tmp_path), source.NO_EXCLUSIONS, name) is None
    assert opened == []
    source.read_beside(str(tmp_path), source.NO_EXCLUSIONS, "a/x")
    assert len(opened) == 1


@pytest.mark.parametrize("name", ["missing", "directory", "bin", "a\0b"])
def test_what_is_no_text_file_gives_none(tmp_path, name):
    (tmp_path / "directory").mkdir()
    (tmp_path / "bin").write_bytes(b"\xff\xfe")
    assert source.read_beside(str(tmp_path), source.NO_EXCLUSIONS, name) is None


def test_resource_that_the_file_does_not_declare_has_no_digest():
    parsed = {"": [("main.tf", {"resource": [{"a_b": {"x": {}}}]})]}
    sources = Sources(parsed, lambda path: None)
    assert DIGEST.fullmatch(sources.content("main.tf", "a_b.x"))
    assert sources.content("main.tf", "a_b.y") == ""
    assert sources.content("other.tf", "a_b.x") == ""


def test_file_under_an_excluded_path_is_not_read(tmp_path):
    text = INLINE % 'file("secret/p.json")'
    options = {"exclusions": PathExclusions(("secret",))}
    base, head = both(
        tmp_path,
        {"main.tf": text, "secret/p.json": "a"},
        {"main.tf": text, "secret/p.json": "b"},
        **options,
    )
    assert changed(base, head) == []


def test_link_is_not_followed(tmp_path):
    text = INLINE % 'file("sub/p.json")'
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "p.json").write_text("a")
    scan(tmp_path / "root", {"main.tf": text, "sub/p.json": "x"})
    (tmp_path / "root" / "sub" / "p.json").unlink()
    try:
        (tmp_path / "root" / "sub" / "p.json").symlink_to(outside / "p.json")
    except OSError:
        pytest.skip("links need a privilege here")
    base = parse_terraform_files(str(tmp_path / "root"))
    (outside / "p.json").write_text("b")
    assert changed(base, parse_terraform_files(str(tmp_path / "root"))) == []


@pytest.mark.parametrize(
    ("declaration", "before", "after"),
    [
        ('locals { x = "@@" }', "10.0.0.0/8", "0.0.0.0/0"),
        ('variable "x" { default = "@@" }', "10.0.0.0/8", "0.0.0.0/0"),
        ('locals {\n  x = local.y\n  y = "@@"\n}', "10.0.0.0/8", "0.0.0.0/0"),
        ('data "aws_vpc" "x" { id = "@@" }', "vpc-1", "vpc-2"),
        ('module "x" {\n  source = "./x"\n  a = "@@"\n}', "1", "2"),
    ],
)
def test_change_of_what_the_source_of_a_gap_refers_to(
    tmp_path, declaration, before, after
):
    kind = declaration.split()[0].replace("locals", "local").replace("variable", "var")
    name = {"data": "data.aws_vpc.x.cidr_block", "module": "module.x.y"}.get(
        kind, f"{kind}.x"
    )
    group = f"""
resource "aws_security_group" "web" {{
  dynamic "ingress" {{
    for_each = [1]
    content {{ cidr_blocks = [{name}] }}
  }}
}}
"""
    first, second = swapped(declaration, before, after)
    base, head = both(
        tmp_path,
        {"main.tf": group, "other.tf": first},
        {"main.tf": group, "other.tf": second},
    )
    assert "aws_security_group.web" in changed(base, head)


def test_names_that_refer_to_each_other_end(tmp_path):
    text = (
        DYNAMIC.replace('"@@"', "local.a") + "locals {\n a = local.b\n b = local.a\n}"
    )
    base, head = both(tmp_path, text, text + "\n")
    assert changed(base, head) == []


@pytest.mark.parametrize("edited", ["a", "b"])
def test_modules_that_refer_to_each_other_are_both_followed(tmp_path, edited):
    """Terraform allows this: the cycle is of the modules and not of the
    values that go through them."""
    text = "".join(
        DYNAMIC.replace('"@@"', f"module.{name}.cidr").replace('"web"', f'"{name}"')
        for name in ("a", "b")
    )
    text += """
module "a" {
  source = "./a"
  x      = module.b.y
}
module "b" {
  source = "./b"
  x      = module.a.y
}
"""
    names = changed(*both(tmp_path, text, text.replace(f"./{edited}", "./other")))
    assert {"aws_security_group.a", "aws_security_group.b"} <= set(names)


def test_long_chain_of_names_is_followed(tmp_path):
    def text(last):
        chain = "\n".join(f"  n{i} = local.n{i + 1}" for i in range(3000))
        return (
            DYNAMIC.replace('"@@"', "local.n0")
            + f'locals {{\n{chain}\n  n3000 = "{last}"\n}}\n'
        )

    base, head = both(tmp_path, text("a"), text("b"))
    assert changed(base, head) == ["aws_security_group.web"]


@pytest.mark.parametrize(
    ("before", "after"),
    [
        (DYNAMIC, DYNAMIC.replace("    ", "        ") + "\n# A comment\n"),
        (QUEUE, QUEUE.replace("{ Effect", "{\n      Effect")),
        (
            DYNAMIC.replace("  dynamic", '  tags = { a = "1" }\n  dynamic'),
            DYNAMIC.replace("  dynamic", '  tags = { a = "2" }\n  dynamic'),
        ),
        (
            DYNAMIC.replace("  dynamic", '  description = "a"\n  dynamic'),
            DYNAMIC,
        ),
        (DYNAMIC, DYNAMIC + ROLE),
    ],
)
def test_change_that_is_no_change_behind_the_gap(tmp_path, before, after):
    base, head = both(tmp_path, before.replace("@@", "x"), after.replace("@@", "x"))
    assert base.coverage.gaps and finding(base, head) is None


def test_change_of_another_resource_with_the_label_is_none(tmp_path):
    text = DYNAMIC.replace("@@", "x") + ATTACHMENT.replace("@@", "").replace(
        '"admin"', '"web"'
    )
    head = text.replace("443", "444")
    assert changed(*both(tmp_path, text, head)) == ["aws_security_group.web"]


def test_digest_holds_no_value_of_the_source(tmp_path):
    graph = scan(tmp_path, QUEUE.replace("@@", '"hunter2"'))
    (gap,) = graph.coverage.gaps
    assert DIGEST.fullmatch(gap.content)
    assert "hunter2" not in json.dumps(coverage_to_dict(graph.coverage))


def test_change_of_a_file_that_another_takes_the_place_of(tmp_path):
    group = 'resource "aws_security_group" "web" { name = "%s" }'
    base, head = both(
        tmp_path,
        {"main.tf": group % "a", "main.tofu": group % "x"},
        {"main.tf": group % "b", "main.tofu": group % "x"},
    )
    assert changed(base, head) == ["main.tf"]


def test_change_of_a_json_file_that_is_no_configuration(tmp_path):
    base, head = both(
        tmp_path,
        {"main.tf.json": '{"resource": [1]}'},
        {"main.tf.json": '{"resource": [2]}'},
    )
    assert base.coverage.gaps
    assert changed(base, head) == ["main.tf.json"]


def test_change_of_a_resource_that_is_merged_with_another(tmp_path):
    """The node shows one of them only."""
    text = """
resource "aws_iam_role" "app" {
  path = "/a/"
}
resource "aws_iam_role" "app" {
  path = "@@"
}
"""
    base, head = both(tmp_path, *swapped(text, "/b/", "/c/"))
    assert [gap.code for gap in base.coverage.gaps] == ["terraform.node_id_collision"]
    assert changed(base, head) == ["aws_iam_role.app"]


# Plans.


def plan(path, values, expressions=None, unknown=None, sensitive=None):
    path.mkdir(parents=True, exist_ok=True)
    head = {
        "address": "aws_sqs_queue_policy.p",
        "mode": "managed",
        "type": "aws_sqs_queue_policy",
        "name": "p",
    }
    data = {
        "format_version": "1.2",
        "planned_values": {"root_module": {"resources": [{**head, "values": values}]}},
        "resource_changes": [
            {
                **head,
                "change": {
                    "actions": ["update"],
                    "after_unknown": unknown or {},
                    "after_sensitive": sensitive or {},
                },
            }
        ],
    }
    if expressions is not None:
        resources = [{**head, "expressions": expressions}]
        data["configuration"] = {"root_module": {"resources": resources}}
    (path / "plan.json").write_text(json.dumps(data), encoding="utf-8")
    return parse_terraform_plan(path / "plan.json")


WRITTEN = {"policy": {"references": ["var.x"]}}
OTHER = {"policy": {"references": ["var.y"]}}
HIDDEN = {"policy": True}


@pytest.mark.parametrize(
    ("before", "after", "is_changed"),
    [
        (({"policy": "a"},), ({"policy": "b"},), True),
        (({"policy": "a"},), ({"policy": "a"},), False),
        (({"policy": "a"}, WRITTEN), ({"policy": "b"}, WRITTEN), True),
        # The provider fills in what the configuration does not write.
        (
            ({"policy": "a", "id": "1"}, WRITTEN),
            ({"policy": "a", "id": "2"}, WRITTEN),
            False,
        ),
        (({"policy": "a", "tags": {}},), ({"policy": "a", "tags": {"b": 1}},), False),
        # What is unknown is told by what it refers to.
        (({}, WRITTEN, HIDDEN), ({}, OTHER, HIDDEN), True),
        (({}, WRITTEN, HIDDEN), ({}, WRITTEN, HIDDEN), False),
        (({"policy": "a"}, WRITTEN), ({"policy": "a"}, OTHER), False),
        # A digest of a secret could be guessed.
        (
            ({"policy": "a"}, WRITTEN, {}, HIDDEN),
            ({"policy": "b"}, OTHER, {}, HIDDEN),
            False,
        ),
    ],
)
def test_change_behind_a_gap_of_a_plan(tmp_path, before, after, is_changed):
    base, head = plan(tmp_path / "a", *before), plan(tmp_path / "b", *after)
    assert base.coverage.gaps
    assert bool(finding(base, head)) is is_changed


# The comparison.


def gap(content="", file="main.tf", resource="x", code="a.b", message="m"):
    return CoverageGap(code, file, resource, message, content)


def report(*gaps):
    return ScanCoverage.collect(("main.tf",), gaps)


@pytest.mark.parametrize(
    ("base", "head", "new", "is_changed"),
    [
        ([], [gap("1")], 1, 0),
        ([gap("1")], [gap("1")], 0, 0),
        ([gap("1")], [gap("2")], 0, 1),
        ([gap("1")], [], 0, 0),
        # A scan of an older version records no content.
        ([gap()], [gap("2")], 0, 0),
        ([gap("1")], [gap()], 0, 0),
        # Two resources of one label.
        ([gap("1")], [gap("1"), gap("2")], 1, 0),
        ([gap("1"), gap("2")], [gap("1")], 0, 0),
        ([gap("1"), gap("2")], [gap("1"), gap("3")], 0, 1),
        ([gap("1")], [gap("2"), gap("3")], 1, 1),
        # The words of a message are no part of what is compared.
        ([gap("1")], [gap("1", message="other")], 0, 0),
        ([gap()], [gap(message="other")], 0, 0),
        ([gap("1")], [gap("1", code="a.c")], 1, 0),
        ([gap("1")], [gap("1", resource="y")], 1, 0),
        # Moved to another file as it is.
        ([gap("1")], [gap("1", file="b.tf")], 0, 0),
        ([gap("1")], [gap("2", file="b.tf")], 1, 0),
        ([gap()], [gap(file="b.tf")], 1, 0),
        ([gap("1")], [gap("1"), gap("1", file="b.tf")], 1, 0),
        ([gap("1")], [gap("1", file="b.tf"), gap("1", file="c.tf")], 1, 0),
    ],
)
def test_new_and_changed_gaps(base, head, new, is_changed):
    sides = report(*base), report(*head)
    assert len(new_gaps(*sides)) == new
    assert len(changed_gaps(*sides)) == is_changed


def test_side_without_coverage_has_no_new_gaps():
    assert new_gaps(None, report(gap())) == changed_gaps(None, report(gap())) == ()
    assert new_gaps(report(gap()), None) == changed_gaps(report(gap()), None) == ()


def test_content_is_written_and_read():
    digest = "sha256:" + "0" * 64
    record = coverage_to_dict(report(gap(digest), gap(resource="y")))
    assert [item.get("content") for item in record["gaps"]] == [digest, None]
    assert "content" not in record["gaps"][1]
    assert read_coverage(record) == report(gap(digest), gap(resource="y"))


@pytest.mark.parametrize("content", [1, "", "abc", None, "sha256:" + "G" * 64])
def test_content_that_no_scan_writes_is_refused(content):
    record = coverage_to_dict(report(gap()))
    record["gaps"][0]["content"] = content
    with pytest.raises(ValueError, match="content"):
        read_coverage(record)


# The policy.


def decide(tmp_path, base, head, rule=None, exceptions=(), used=None):
    policy = tmp_path / "policy.yaml"
    rules = [rule or {"type": "no_new_coverage_gaps"}]
    policy.write_text(yaml.safe_dump({"rules": rules, "exceptions": list(exceptions)}))
    diff = compute_diff(graph(base), graph(head))
    return check_policy(diff, str(policy), assess_diff_risk(diff), exceptions=used)


def graph(coverage):
    from boundarydiff.model.boundary import BoundaryGraph

    return BoundaryGraph(nodes=[], edges=[], coverage=coverage)


def test_new_gap_is_blocked(tmp_path):
    (violation,) = decide(tmp_path, report(), report(gap("1")))
    assert violation["rule"] == "no_new_coverage_gaps"
    assert violation["severity"] == "high"
    assert "a.b in main.tf (x)" in violation["message"]
    assert violation["context"]["gaps"] == [
        {"code": "a.b", "file": "main.tf", "resource": "x"}
    ]
    assert decide(tmp_path, report(gap("1")), report(gap("1"))) == []


def test_changed_gap_is_blocked_on_request(tmp_path):
    sides = report(gap("1")), report(gap("2"))
    assert decide(tmp_path, *sides) == []
    rule = {"type": "no_new_coverage_gaps", "changed": "allow"}
    assert decide(tmp_path, *sides, rule) == []
    (violation,) = decide(tmp_path, *sides, {**rule, "changed": "block"})
    assert "has a change behind it: a.b in main.tf (x)" in violation["message"]


@pytest.mark.parametrize("value", ["warn", True, ["block"], None])
def test_setting_that_does_not_exist_is_refused(tmp_path, value):
    rule = {"type": "no_new_coverage_gaps", "changed": value}
    with pytest.raises(ValueError, match="Rule 1 changed must be block or allow"):
        decide(tmp_path, report(), report(), rule)


@pytest.mark.parametrize("side", ["base", "head"])
def test_side_without_coverage_blocks(tmp_path, side):
    sides = (None, report()) if side == "base" else (report(), None)
    (violation,) = decide(tmp_path, *sides)
    assert violation["message"] == f"Scan coverage unavailable for {side}"


ACCEPTED = {
    "gap": "a.b",
    "file": "main.tf",
    "resource": "x",
    "reason": "Reviewed in SEC-1",
}


def test_reviewed_gap_passes(tmp_path):
    used = []
    head = report(gap("1"), gap("1", resource="y"))
    rule = {"type": "no_new_coverage_gaps"}
    (violation,) = decide(tmp_path, report(), head, rule, [ACCEPTED], used)
    assert [item["resource"] for item in violation["context"]["gaps"]] == ["y"]
    assert [(item["status"], item["kind"], item["subject"]) for item in used] == [
        ("applied", "gap", "a.b in main.tf (x)")
    ]
    expired = {**ACCEPTED, "expires": "2020-01-01"}
    used.clear()
    assert decide(tmp_path, report(), report(gap("1")), rule, [expired], used)
    assert used[0]["status"] == "expired"


def test_exception_for_a_gap_that_is_not_new_is_not_used(tmp_path):
    used = []
    decide(tmp_path, report(gap("1")), report(gap("1")), None, [ACCEPTED], used)
    assert used == []


def test_reviewed_gap_leaves_the_finding(tmp_path):
    base = report(gap("1"), gap("1", resource="y"))
    head = report(gap("2"), gap("2", resource="y"))
    severity = {"type": "block_severity_at_or_above", "severity": "medium"}
    (violation,) = decide(tmp_path, base, head, severity, [ACCEPTED])
    (left,) = violation["context"]["findings"]
    assert [item["resource"] for item in left["gaps"]] == ["y"]
    second = {**ACCEPTED, "resource": "y"}
    assert decide(tmp_path, base, head, severity, [ACCEPTED, second]) == []


@pytest.mark.parametrize(
    "entry",
    [
        {"gap": "a.b", "reason": "r"},
        {"file": "a", "resource": "b", "reason": "r"},
        {**ACCEPTED, "node": "n"},
        {**ACCEPTED, "scope": "cluster"},
        {**ACCEPTED, "file": ""},
        {**ACCEPTED, "resource": 1},
    ],
)
def test_malformed_exception_for_a_gap_is_refused(tmp_path, entry):
    with pytest.raises(ValueError, match="Exception 1"):
        decide(tmp_path, report(), report(), None, [entry])
