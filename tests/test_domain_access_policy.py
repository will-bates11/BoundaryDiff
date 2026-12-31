"""The access policy of an OpenSearch or Elasticsearch domain outside a VPC.

Such a domain has its endpoint on the internet, and its access policy decides
who is let in: everyone, requests from listed addresses, or signed requests
of IAM principals. The relationship from the internet keeps its public
exposure and records which of the three it is.
"""

import json
import textwrap
from pathlib import Path

import pytest
from typer.testing import CliRunner

from boundarydiff.cli import app
from boundarydiff.diff.diff import compute_diff
from boundarydiff.diff.risk import assess_diff_risk
from boundarydiff.model.artifacts import read_diff, read_graph
from boundarydiff.model.boundary import (
    Admits,
    BoundaryGraph,
    Edge,
    EdgeType,
    Exposure,
    ExposureState,
)
from boundarydiff.parsers.terraform import parse_terraform_files
from boundarydiff.parsers.terraform_plan import parse_terraform_plan
from boundarydiff.parsers.terraform_types import PLAN_TYPES, SOURCE_TYPES
from boundarydiff.policy.policy import check_policy
from boundarydiff.render.json import edge_to_dict, render_json

ROOT = Path(__file__).resolve().parents[1]
OPENSEARCH = "aws_opensearch_domain"
ELASTICSEARCH = "aws_elasticsearch_domain"
DOMAINS = [ELASTICSEARCH, OPENSEARCH]
NODE = f"datastore:{OPENSEARCH}:x"

ANYONE = "Datastore is publicly accessible"
PRINCIPALS = "Datastore endpoint is public and admits IAM principals alone"
ADDRESSES = "Datastore endpoint is public and admits listed addresses alone"
UNRESOLVED = "Datastore public access is unresolved"
OUTSIDE_VPC = "Terraform domain without vpc_options"
POLICY_UNRESOLVED = "Terraform domain access policy unresolved"

PUBLIC_GAP = "terraform.datastore_public_access_unresolved"
POLICY_GAP = "terraform.domain_policy_unresolved"
UNAVAILABLE = "terraform.plan_value_unavailable"
NOT_WRITTEN = "Domain access policy is not written out"
PRINCIPAL_NOT_WRITTEN = "Domain access policy has a principal that is not written out"
CONDITION = "Domain access policy has a Condition that is not evaluated"
UNREADABLE = "Domain access policy has a statement that cannot be read"
NO_STATEMENT = "Domain access policy has no Statement"

ROLE_ARN = '"arn:aws:iam::123456789012:role/app"'
SOURCE_IP = '{ IpAddress = { "aws:SourceIp" = %s } }'
OFFICE = SOURCE_IP % '["203.0.113.0/24"]'


def source(tmp_path, text, name="main.tf"):
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(textwrap.dedent(text).encode("utf-8"))
    return parse_terraform_files(str(tmp_path))


def statement(
    principal='"*"',
    action='"es:ESHttp*"',
    condition="",
    effect='"Allow"',
    element="Principal",
):
    lines = [
        f"      Effect = {effect}",
        f"      Action = {action}",
        '      Resource = "*"',
    ]
    if principal is not None:
        lines.append(f"      {element} = {principal}")
    if condition:
        lines.append(f"      Condition = {condition}")
    return "{\n" + "\n".join(lines) + "\n    }"


def policy(*statements):
    return (
        "  access_policies = jsonencode({\n"
        '    Version = "2012-10-17"\n'
        f"    Statement = [{', '.join(statements)}]\n"
        "  })\n"
    )


def domain(body="", kind=OPENSEARCH, name="x", domain_name='"x"'):
    return f'resource "{kind}" "{name}" {{\n  domain_name = {domain_name}\n{body}}}\n'


def separate(
    body, domain_name=f"{OPENSEARCH}.x.domain_name", kind=OPENSEARCH, name="p"
):
    return (
        f'resource "{kind}_policy" "{name}" {{\n'
        f"  domain_name = {domain_name}\n{body}}}\n"
    )


def reached(graph):
    """What the internet reaches: node, state, what is admitted, reason."""
    return sorted(
        (
            edge.to_node,
            edge.exposure.state.value,
            edge.admits.value if edge.admits else None,
            edge.reason,
        )
        for edge in graph.edges
        if edge.from_node == "endpoint:public"
    )


def gaps(graph):
    return sorted((gap.code, gap.resource, gap.message) for gap in graph.coverage.gaps)


def node(graph, node_id=NODE):
    (found,) = [item for item in graph.nodes if item.id == node_id]
    return found


def findings(base, head):
    risk = assess_diff_risk(compute_diff(base, head), head)
    return {item["id"]: item for item in risk["findings"]}


EDGE = f"endpoint:public->{NODE}:crosses_boundary"
EMPTY = BoundaryGraph([], [])


# The reproduction of the issue.


@pytest.mark.parametrize("kind", DOMAINS)
def test_policy_that_names_a_principal_admits_principals(tmp_path, kind):
    graph = source(
        tmp_path,
        domain(policy(statement(f"{{ AWS = {ROLE_ARN} }}")), kind),
    )

    assert reached(graph) == [
        (f"datastore:{kind}:x", "public", "principals", PRINCIPALS)
    ]
    (edge,) = graph.edges
    assert edge.exposure.basis == OUTSIDE_VPC
    assert [(item.file, item.resource_name) for item in edge.evidence] == [
        ("main.tf", "x")
    ]
    assert gaps(graph) == []
    assert graph.coverage.unmodeled_resources == 0


@pytest.mark.parametrize("kind", DOMAINS)
def test_policy_that_allows_everyone_is_reported_as_before(tmp_path, kind):
    graph = source(tmp_path, domain(policy(statement()), kind))

    assert reached(graph) == [(f"datastore:{kind}:x", "public", "anyone", ANYONE)]
    (edge,) = graph.edges
    assert edge.exposure.basis == OUTSIDE_VPC
    assert gaps(graph) == []


# Who a statement admits.


@pytest.mark.parametrize(
    "principal",
    [
        '"*"',
        '{ AWS = "*" }',
        '{ AWS = ["*"] }',
        f'{{ AWS = [{ROLE_ARN}, "*"] }}',
        '{ Service = "es.amazonaws.com", AWS = "*" }',
    ],
)
def test_star_principal_without_a_condition_admits_anyone(tmp_path, principal):
    graph = source(tmp_path, domain(policy(statement(principal))))

    assert reached(graph) == [(NODE, "public", "anyone", ANYONE)]
    assert gaps(graph) == []


@pytest.mark.parametrize(
    "principal",
    [
        ROLE_ARN,
        f"{{ AWS = {ROLE_ARN} }}",
        f'{{ AWS = [{ROLE_ARN}, "arn:aws:iam::123456789012:root"] }}',
        '{ AWS = "123456789012" }',
        '{ Service = "firehose.amazonaws.com" }',
        # A reference to a resource is its ARN, and never a star.
        "{ AWS = aws_iam_role.app.arn }",
        '{ AWS = "${aws_iam_role.app.arn}" }',
        "{ AWS = data.aws_caller_identity.current.arn }",
        '{ AWS = "arn:aws:iam::${var.account}:root" }',
        '{ AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root" }',
    ],
)
def test_named_principal_admits_principals(tmp_path, principal):
    graph = source(tmp_path, domain(policy(statement(principal))))

    assert reached(graph) == [(NODE, "public", "principals", PRINCIPALS)]
    assert gaps(graph) == []


def test_named_principal_with_a_condition_admits_principals(tmp_path):
    condition = '{ StringEquals = { "aws:PrincipalTag/team" = "search" } }'
    graph = source(
        tmp_path,
        domain(policy(statement(f"{{ AWS = {ROLE_ARN} }}", condition=condition))),
    )

    assert reached(graph) == [(NODE, "public", "principals", PRINCIPALS)]
    assert gaps(graph) == []


@pytest.mark.parametrize(
    "body",
    [
        # Without a policy, only an identity policy of the account lets a
        # request in, and such a request is signed.
        "",
        policy(),
        policy(statement(effect='"Deny"')),
        policy(statement(action='"s3:GetObject"')),
        policy(statement(action='["s3:*", "sqs:SendMessage"]')),
    ],
)
def test_domain_that_no_statement_opens_admits_principals(tmp_path, body):
    graph = source(tmp_path, domain(body))

    assert reached(graph) == [(NODE, "public", "principals", PRINCIPALS)]
    assert gaps(graph) == []


@pytest.mark.parametrize(
    "condition",
    [
        OFFICE,
        SOURCE_IP % '"203.0.113.7"',
        SOURCE_IP % '"203.0.113.7/24"',
        SOURCE_IP % '["203.0.113.0/24", "198.51.100.0/24"]',
        SOURCE_IP % '["2001:db8::/32"]',
        '{ IpAddress = { "aws:sourceip" = ["203.0.113.0/24"] } }',
    ],
)
def test_star_principal_with_source_addresses_admits_addresses(tmp_path, condition):
    graph = source(tmp_path, domain(policy(statement(condition=condition))))

    assert reached(graph) == [(NODE, "public", "addresses", ADDRESSES)]
    assert gaps(graph) == []


@pytest.mark.parametrize(
    "addresses",
    [
        '"0.0.0.0/0"',
        '["::/0"]',
        '["203.0.113.0/24", "0.0.0.0/0"]',
        '"0.0.0.0/00"',
        # Blocks that are the whole internet together.
        '["0.0.0.0/1", "128.0.0.0/1"]',
        '["128.0.0.0/1", "203.0.113.0/24", "64.0.0.0/2", "0.0.0.0/2"]',
        '["::/1", "8000::/1"]',
        '["203.0.113.0/24", "::/1", "8000::/1"]',
    ],
)
def test_source_addresses_of_the_whole_internet_admit_anyone(tmp_path, addresses):
    graph = source(tmp_path, domain(policy(statement(condition=SOURCE_IP % addresses))))

    assert reached(graph) == [(NODE, "public", "anyone", ANYONE)]
    assert gaps(graph) == []


@pytest.mark.parametrize(
    "written",
    [
        statement(element="NotPrincipal", principal=f"{{ AWS = {ROLE_ARN} }}"),
        # Everything but the listed actions, on a star.
        statement().replace("Action =", "NotAction ="),
        statement(action='"*"'),
        statement(action='["s3:GetObject", "ES:ESHttpGet"]'),
        statement(action='"e?:ESHttpGet"'),
        # An action or an effect that Terraform fills in may be either.
        statement(action="var.actions"),
        statement(effect="var.effect"),
    ],
)
def test_statement_that_may_open_the_domain_admits_anyone(tmp_path, written):
    graph = source(tmp_path, domain(policy(written)))

    assert reached(graph) == [(NODE, "public", "anyone", ANYONE)]
    assert gaps(graph) == []


@pytest.mark.parametrize(
    "addresses",
    [
        '["0.0.0.0/1"]',
        '["0.0.0.0/1", "128.0.0.0/2"]',
        # Half of each address family is no whole.
        '["0.0.0.0/1", "8000::/1"]',
    ],
)
def test_source_addresses_short_of_the_whole_internet_are_addresses(
    tmp_path, addresses
):
    graph = source(tmp_path, domain(policy(statement(condition=SOURCE_IP % addresses))))

    assert reached(graph) == [(NODE, "public", "addresses", ADDRESSES)]
    assert gaps(graph) == []


def test_statements_that_list_the_whole_internet_together_admit_anyone(tmp_path):
    halves = [
        statement(condition=SOURCE_IP % f'"{block}"')
        for block in ("0.0.0.0/1", "128.0.0.0/1")
    ]
    graph = source(tmp_path, domain(policy(*halves)))

    assert reached(graph) == [(NODE, "public", "anyone", ANYONE)]
    assert gaps(graph) == []


def test_addresses_of_a_deny_do_not_complete_the_internet(tmp_path):
    allowed = statement(condition=SOURCE_IP % '"0.0.0.0/1"')
    denied = statement(condition=SOURCE_IP % '"128.0.0.0/1"', effect='"Deny"')
    graph = source(tmp_path, domain(policy(allowed, denied)))

    assert reached(graph) == [(NODE, "public", "addresses", ADDRESSES)]


def test_widest_statement_decides(tmp_path):
    named = statement(f"{{ AWS = {ROLE_ARN} }}")
    office = statement(condition=OFFICE)

    assert reached(source(tmp_path / "a", domain(policy(named, office)))) == [
        (NODE, "public", "addresses", ADDRESSES)
    ]
    assert reached(
        source(tmp_path / "b", domain(policy(office, statement(), named)))
    ) == [(NODE, "public", "anyone", ANYONE)]


# A policy that cannot be decided.


@pytest.mark.parametrize(
    "body, message",
    [
        ("  access_policies = var.policy\n", NOT_WRITTEN),
        ('  access_policies = file("policy.json")\n', NOT_WRITTEN),
        ("  access_policies = module.search.policy\n", NOT_WRITTEN),
        ('  access_policies = "not json"\n', NOT_WRITTEN),
        (policy(statement("var.principal")), PRINCIPAL_NOT_WRITTEN),
        (policy(statement("{ AWS = var.principals }")), PRINCIPAL_NOT_WRITTEN),
        (
            policy(statement('{ AWS = "${local.account}${var.suffix}" }')),
            PRINCIPAL_NOT_WRITTEN,
        ),
        (policy(statement("{ AWS = module.iam.principal }")), PRINCIPAL_NOT_WRITTEN),
        (policy(statement(None)), UNREADABLE),
        (policy('"Allow"'), UNREADABLE),
        # AWS refuses these, and nothing in them says that the domain is closed.
        (policy(statement(action="null")), UNREADABLE),
        (policy(statement(action="[]")), UNREADABLE),
        (policy(statement().replace("Action =", "action =")), UNREADABLE),
        ('  access_policies = jsonencode({ Version = "2012-10-17" })\n', NO_STATEMENT),
        ("  access_policies = jsonencode({ Statement = null })\n", NO_STATEMENT),
        (
            policy(
                statement(
                    condition='{ StringEquals = { "aws:PrincipalTag/team" = "x" } }'
                )
            ),
            CONDITION,
        ),
        (
            policy(
                statement(
                    condition='{ NotIpAddress = { "aws:SourceIp" = "203.0.113.0/24" } }'
                )
            ),
            CONDITION,
        ),
        (
            policy(
                statement(
                    condition='{ IpAddress = { "aws:SourceIp" = "203.0.113.0/24" }, '
                    'Bool = { "aws:SecureTransport" = "true" } }'
                )
            ),
            CONDITION,
        ),
        (
            policy(
                statement(
                    condition='{ IpAddress = { "aws:SourceIp" = "203.0.113.0/24", '
                    '"aws:VpcSourceIp" = "10.0.0.0/8" } }'
                )
            ),
            CONDITION,
        ),
        (policy(statement(condition=SOURCE_IP % "var.offices")), CONDITION),
        (policy(statement(condition=SOURCE_IP % '"office"')), CONDITION),
        (
            policy(statement(condition=SOURCE_IP % '["203.0.113.0/24", "office"]')),
            CONDITION,
        ),
        (
            policy(
                statement(
                    condition='{ IpAddress = { "aws:VpcSourceIp" = "10.0.0.0/8" } }'
                )
            ),
            CONDITION,
        ),
        (policy(statement(condition=SOURCE_IP % "[]")), CONDITION),
        (policy(statement(condition='"none"')), CONDITION),
    ],
)
def test_policy_that_cannot_be_decided_is_unknown_exposure_with_a_gap(
    tmp_path, body, message
):
    graph = source(tmp_path, domain(body))

    assert reached(graph) == [(NODE, "unknown", None, UNRESOLVED)]
    (edge,) = graph.edges
    assert edge.exposure.basis == POLICY_UNRESOLVED
    assert gaps(graph) == [(PUBLIC_GAP, "x", message)]


def test_undecided_statement_beside_one_that_admits_anyone_is_no_gap(tmp_path):
    graph = source(tmp_path, domain(policy(statement("var.principal"), statement())))

    assert reached(graph) == [(NODE, "public", "anyone", ANYONE)]
    assert gaps(graph) == []


def test_undecided_statement_beside_a_narrower_one_is_a_gap(tmp_path):
    graph = source(
        tmp_path,
        domain(policy(statement(condition=OFFICE), statement("var.principal"))),
    )

    assert reached(graph) == [(NODE, "unknown", None, UNRESOLVED)]
    assert gaps(graph) == [(PUBLIC_GAP, "x", PRINCIPAL_NOT_WRITTEN)]


# How the document is written.


def test_policy_in_a_local_is_followed(tmp_path):
    text = (
        "locals {\n"
        + policy(statement(f"{{ AWS = {ROLE_ARN} }}")).replace(
            "access_policies", "policy"
        )
        + "}\n"
        + domain("  access_policies = local.policy\n")
    )
    graph = source(tmp_path, text)

    assert reached(graph) == [(NODE, "public", "principals", PRINCIPALS)]
    assert gaps(graph) == []


def test_policy_in_a_heredoc_is_read(tmp_path):
    body = (
        "  access_policies = <<-EOT\n"
        '    {"Version": "2012-10-17", "Statement": [{"Effect": "Allow",\n'
        '      "Principal": "*", "Action": "es:*", "Resource": "*",\n'
        '      "Condition": {"IpAddress": {"aws:SourceIp": ["203.0.113.0/24"]}}}]}\n'
        "  EOT\n"
    )
    graph = source(tmp_path, domain(body))

    assert reached(graph) == [(NODE, "public", "addresses", ADDRESSES)]
    assert gaps(graph) == []


DATA = """
data "aws_iam_policy_document" "search" {
  statement {
    actions   = ["es:ESHttp*"]
    resources = ["*"]
    principals {
      type        = "%s"
      identifiers = [%s]
    }
%s  }
}
"""
DATA_CONDITION = """    condition {
      test     = "IpAddress"
      variable = "aws:SourceIp"
      values   = [%s]
    }
"""
FROM_DATA = "  access_policies = data.aws_iam_policy_document.search.json\n"


@pytest.mark.parametrize(
    "document, admits, reason",
    [
        (DATA % ("*", '"*"', ""), "anyone", ANYONE),
        (DATA % ("AWS", '"*"', ""), "anyone", ANYONE),
        (DATA % ("AWS", ROLE_ARN, ""), "principals", PRINCIPALS),
        (
            DATA % ("*", '"*"', DATA_CONDITION % '"203.0.113.0/24"'),
            "addresses",
            ADDRESSES,
        ),
        (DATA % ("*", '"*"', DATA_CONDITION % '"0.0.0.0/0"'), "anyone", ANYONE),
    ],
)
def test_policy_of_a_data_source_is_read(tmp_path, document, admits, reason):
    graph = source(tmp_path, document + domain(FROM_DATA))

    assert reached(graph) == [(NODE, "public", admits, reason)]
    assert gaps(graph) == []


def test_condition_of_a_data_source_that_is_not_evaluated_is_a_gap(tmp_path):
    condition = DATA_CONDITION.replace("IpAddress", "StringLike") % '"203.0.113.0/24"'
    graph = source(tmp_path, DATA % ("*", '"*"', condition) + domain(FROM_DATA))

    assert reached(graph) == [(NODE, "unknown", None, UNRESOLVED)]
    assert gaps(graph) == [(PUBLIC_GAP, "x", CONDITION)]


def test_policy_in_the_json_syntax_is_read(tmp_path):
    document = {
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": "arn:aws:iam::123456789012:role/app"},
                "Action": "es:*",
                "Resource": "*",
            }
        ]
    }
    body = {
        "resource": {
            OPENSEARCH: {
                "x": {"domain_name": "x", "access_policies": json.dumps(document)}
            }
        }
    }
    (tmp_path / "main.tf.json").write_text(json.dumps(body), encoding="utf-8")

    graph = parse_terraform_files(str(tmp_path))

    assert reached(graph) == [(NODE, "public", "principals", PRINCIPALS)]
    assert gaps(graph) == []


# A domain inside a VPC, and one whose block is not known.

IN_VPC = "  vpc_options {\n    security_group_ids = [aws_security_group.a.id]\n  }\n"
GROUP = 'resource "aws_security_group" "a" {}\n'


def test_policy_of_a_domain_in_a_vpc_does_not_reach_it_from_the_internet(tmp_path):
    graph = source(tmp_path, GROUP + domain(IN_VPC + policy(statement())))

    assert reached(graph) == []
    assert gaps(graph) == []


def test_undecided_policy_of_a_domain_in_a_vpc_is_no_gap(tmp_path):
    graph = source(
        tmp_path, GROUP + domain(IN_VPC + "  access_policies = var.policy\n")
    )

    assert reached(graph) == []
    assert gaps(graph) == []


def test_generated_block_keeps_its_own_basis(tmp_path):
    body = (
        '  dynamic "vpc_options" {\n    for_each = var.vpc\n    content {\n'
        "      security_group_ids = []\n    }\n  }\n"
    )
    graph = source(tmp_path, domain(body + policy(statement(ROLE_ARN))))

    assert reached(graph) == [(NODE, "unknown", None, UNRESOLVED)]
    (edge,) = graph.edges
    assert edge.exposure.basis == "Terraform vpc_options unresolved"


# A policy in a resource of its own.


@pytest.mark.parametrize("kind", DOMAINS)
def test_policy_resource_decides_for_the_domain_it_refers_to(tmp_path, kind):
    graph = source(
        tmp_path,
        domain(kind=kind)
        + separate(policy(statement()), f"{kind}.x.domain_name", kind),
    )

    assert reached(graph) == [(f"datastore:{kind}:x", "public", "anyone", ANYONE)]
    assert sorted(item.id for item in graph.nodes) == [
        f"datastore:{kind}:x",
        "endpoint:public",
    ]
    assert gaps(graph) == []
    assert graph.coverage.unmodeled_resources == 0


def test_policy_resource_types_are_read():
    for kind in DOMAINS:
        assert f"{kind}_policy" in SOURCE_TYPES
        assert f"{kind}_policy" in PLAN_TYPES


@pytest.mark.parametrize(
    "domain_name, written",
    [
        (f"{OPENSEARCH}.x.id", '"x"'),
        (f'"${{{OPENSEARCH}.x.domain_name}}"', '"x"'),
        # The same name, as both resources write it.
        ('"x"', '"x"'),
        ("var.name", "var.name"),
        ("local.name", "local.name"),
    ],
)
def test_policy_resource_is_matched_by_reference_or_by_the_written_name(
    tmp_path, domain_name, written
):
    text = 'locals {\n  name = "search"\n}\n' + domain(domain_name=written)
    graph = source(
        tmp_path, text + separate(policy(statement(condition=OFFICE)), domain_name)
    )

    assert reached(graph) == [(NODE, "public", "addresses", ADDRESSES)]
    assert gaps(graph) == []


def test_widest_of_the_argument_and_the_policy_resource_decides(tmp_path):
    named = policy(statement(f"{{ AWS = {ROLE_ARN} }}"))
    opened = policy(statement())

    for index, (argument, resource) in enumerate(((named, opened), (opened, named))):
        graph = source(tmp_path / str(index), domain(argument) + separate(resource))
        assert reached(graph) == [(NODE, "public", "anyone", ANYONE)]
        assert gaps(graph) == []


def test_open_argument_beside_an_undecided_policy_resource_is_no_gap(tmp_path):
    graph = source(
        tmp_path,
        domain(policy(statement())) + separate("  access_policies = var.policy\n"),
    )

    assert reached(graph) == [(NODE, "public", "anyone", ANYONE)]
    assert gaps(graph) == []


def test_every_policy_resource_of_a_domain_is_read(tmp_path):
    graph = source(
        tmp_path,
        domain()
        + separate(policy(statement(f"{{ AWS = {ROLE_ARN} }}")), name="first")
        + separate(policy(statement(condition=OFFICE)), name="second"),
    )

    assert reached(graph) == [(NODE, "public", "addresses", ADDRESSES)]


@pytest.mark.parametrize(
    "body, message",
    [
        ("  access_policies = var.policy\n", NOT_WRITTEN),
        ("", NOT_WRITTEN),
        (policy(statement("var.principal")), PRINCIPAL_NOT_WRITTEN),
    ],
)
def test_policy_resource_that_cannot_be_decided_is_a_gap_at_the_resource(
    tmp_path, body, message
):
    graph = source(tmp_path, domain() + separate(body))

    assert reached(graph) == [(NODE, "unknown", None, UNRESOLVED)]
    (edge,) = graph.edges
    assert edge.exposure.basis == POLICY_UNRESOLVED
    assert gaps(graph) == [(PUBLIC_GAP, "p", message)]


@pytest.mark.parametrize(
    "domain_name",
    [
        '"other"',
        "var.name",
        f"{OPENSEARCH}.missing.domain_name",
        "module.search.domain_name",
        # A domain of the other kind with the same label.
        f"{ELASTICSEARCH}.x.domain_name",
    ],
)
def test_policy_resource_whose_domain_is_not_declared_is_a_gap(tmp_path, domain_name):
    graph = source(tmp_path, domain() + separate(policy(statement()), domain_name))

    # The domain is decided by what is known to apply to it.
    assert reached(graph) == [(NODE, "public", "principals", PRINCIPALS)]
    assert gaps(graph) == [
        (
            POLICY_GAP,
            "p",
            "The domain of this access policy is not declared in its directory",
        )
    ]


def test_policy_resource_of_the_other_kind_does_not_apply(tmp_path):
    graph = source(
        tmp_path,
        domain() + separate(policy(statement()), '"x"', ELASTICSEARCH),
    )

    assert reached(graph) == [(NODE, "public", "principals", PRINCIPALS)]
    assert [code for code, _, _ in gaps(graph)] == [POLICY_GAP]


def test_policy_resource_of_a_domain_in_a_vpc_is_matched_and_changes_nothing(tmp_path):
    graph = source(tmp_path, GROUP + domain(IN_VPC) + separate(policy(statement())))

    assert reached(graph) == []
    assert gaps(graph) == []


def test_policy_resource_applies_within_its_directory_only(tmp_path):
    source(tmp_path, domain(), "search/main.tf")

    graph = source(tmp_path, separate(policy(statement()), '"x"'), "policy/main.tf")

    assert reached(graph) == [
        (f"datastore:{OPENSEARCH}:search/x", "public", "principals", PRINCIPALS)
    ]
    assert [code for code, _, _ in gaps(graph)] == [POLICY_GAP]


# The policy is part of the node, so that a change to it is a change.


def test_node_records_a_hash_of_the_policy(tmp_path):
    first = source(tmp_path / "a", domain(policy(statement(ROLE_ARN))))
    again = source(tmp_path / "b", domain(policy(statement(ROLE_ARN))))
    other = source(
        tmp_path / "c",
        domain(policy(statement('"arn:aws:iam::999999999999:root"'))),
    )

    recorded = node(first).metadata["access_policy_sha256"]
    assert len(recorded) == 64 and set(recorded) <= set("0123456789abcdef")
    assert node(again).metadata["access_policy_sha256"] == recorded
    assert node(other).metadata["access_policy_sha256"] != recorded


def test_node_without_a_policy_records_no_hash(tmp_path):
    graph = source(tmp_path, domain())

    assert "access_policy_sha256" not in (node(graph).metadata or {})


def test_hash_covers_a_policy_resource(tmp_path):
    alone = source(tmp_path / "a", domain())
    first = source(tmp_path / "b", domain() + separate(policy(statement(ROLE_ARN))))
    other = source(
        tmp_path / "c", domain() + separate(policy(statement(condition=OFFICE)))
    )

    assert "access_policy_sha256" not in (node(alone).metadata or {})
    assert (
        node(first).metadata["access_policy_sha256"]
        != node(other).metadata["access_policy_sha256"]
    )


def test_hash_does_not_depend_on_which_resource_holds_which_document(tmp_path):
    named, office = policy(statement(ROLE_ARN)), policy(statement(condition=OFFICE))
    first = source(tmp_path / "a", domain(named) + separate(office))
    again = source(tmp_path / "b", domain(office) + separate(named))

    assert (
        node(first).metadata["access_policy_sha256"]
        == node(again).metadata["access_policy_sha256"]
    )


def test_hash_is_recorded_for_a_domain_in_a_vpc(tmp_path):
    graph = source(tmp_path, GROUP + domain(IN_VPC + policy(statement())))

    assert "access_policy_sha256" in node(graph).metadata


def test_changed_principal_is_a_finding(tmp_path):
    base = source(tmp_path / "base", domain(policy(statement(ROLE_ARN))))
    head = source(
        tmp_path / "head",
        domain(policy(statement('"arn:aws:iam::999999999999:root"'))),
    )

    found = findings(base, head)

    assert list(found) == [NODE]
    assert found[NODE]["change"] == "modified"
    assert "access_policy_sha256" in found[NODE]["reason"]


# Scoring.


def test_domain_that_admits_anyone_is_a_critical_finding(tmp_path):
    found = findings(EMPTY, source(tmp_path, domain(policy(statement()))))

    # 4 for the boundary, 4 for the internet and 3 for the datastore, at the
    # most that a finding scores.
    assert (found[EDGE]["score"], found[EDGE]["severity"]) == (10, "critical")
    assert found[EDGE]["signals"] == [
        "edge_type=crosses_boundary",
        "exposure=public",
        "admits=anyone",
        "public_source",
        "sensitive_destination",
    ]


@pytest.mark.parametrize(
    "written, admits",
    [(statement(ROLE_ARN), "principals"), (statement(condition=OFFICE), "addresses")],
)
def test_domain_that_admits_fewer_is_a_high_finding(tmp_path, written, admits):
    found = findings(EMPTY, source(tmp_path, domain(policy(written))))

    assert (found[EDGE]["score"], found[EDGE]["severity"]) == (7, "high")
    assert found[EDGE]["signals"] == [
        "edge_type=crosses_boundary",
        "exposure=public",
        f"admits={admits}",
        "sensitive_destination",
    ]


def test_opening_a_policy_is_a_critical_finding(tmp_path):
    base = source(tmp_path / "base", domain(policy(statement(ROLE_ARN))))
    head = source(tmp_path / "head", domain(policy(statement())))

    diff = compute_diff(base, head)
    found = findings(base, head)

    assert [(edge.reason, edge.admits) for edge in diff.removed_edges] == [
        (PRINCIPALS, Admits.PRINCIPALS)
    ]
    assert [(edge.reason, edge.admits) for edge in diff.added_edges] == [
        (ANYONE, Admits.ANYONE)
    ]
    # The relationship is between the same nodes, so the report calls the
    # new one a change of the old, and scores what it now is.
    assert (found[EDGE]["change"], found[EDGE]["score"]) == ("modified", 10)


def test_field_does_not_make_a_private_source_public():
    private = edge(Admits.ANYONE, ExposureState.PRIVATE)
    diff = compute_diff(EMPTY, BoundaryGraph([], [private]))

    (finding,) = assess_diff_risk(diff)["findings"]

    assert "public_source" not in finding["signals"]


def test_relationship_without_the_field_scores_as_before():
    edge = Edge(
        "endpoint:public",
        "workload:shop:web",
        EdgeType.CALLS,
        [],
        reason="r",
        exposure=Exposure(ExposureState.PUBLIC, "b"),
    )
    diff = compute_diff(EMPTY, BoundaryGraph([], [edge]))

    (finding,) = assess_diff_risk(diff)["findings"]

    assert finding["signals"] == ["edge_type=calls", "exposure=public", "public_source"]


# The policy rule.


def rule(tmp_path, setting=""):
    path = tmp_path / "rule.yaml"
    path.write_text(
        "rules:\n  - type: no_new_public_ingress\n" + setting, encoding="utf-8"
    )
    return str(path)


RESTRICTED = [statement(ROLE_ARN), statement(condition=OFFICE)]


@pytest.mark.parametrize("written", RESTRICTED)
def test_rule_blocks_a_restricted_domain_by_default(tmp_path, written):
    graph = source(tmp_path / "src", domain(policy(written)))

    (violation,) = check_policy(compute_diff(EMPTY, graph), rule(tmp_path))

    assert violation["rule"] == "no_new_public_ingress"
    assert violation["message"].startswith(
        f"New public ingress: endpoint:public -> {NODE}"
    )


@pytest.mark.parametrize("written", RESTRICTED)
def test_rule_setting_block_is_the_default(tmp_path, written):
    graph = source(tmp_path / "src", domain(policy(written)))
    diff = compute_diff(EMPTY, graph)

    assert check_policy(
        diff, rule(tmp_path, "    restricted_access: block\n")
    ) == check_policy(diff, rule(tmp_path))


@pytest.mark.parametrize("written", RESTRICTED)
def test_rule_setting_allow_passes_a_restricted_domain(tmp_path, written):
    graph = source(tmp_path / "src", domain(policy(written)))
    notices = []

    violations = check_policy(
        compute_diff(EMPTY, graph),
        rule(tmp_path, "    restricted_access: allow\n"),
        notices=notices,
    )

    assert violations == [] and notices == []


@pytest.mark.parametrize("written", RESTRICTED)
def test_rule_setting_warn_reports_a_restricted_domain(tmp_path, written):
    graph = source(tmp_path / "src", domain(policy(written)))
    notices = []

    with pytest.warns(UserWarning, match="Restricted public ingress"):
        violations = check_policy(
            compute_diff(EMPTY, graph),
            rule(tmp_path, "    restricted_access: warn\n"),
            notices=notices,
        )

    assert violations == []
    (notice,) = notices
    assert notice["rule"] == "no_new_public_ingress"
    assert notice["message"].startswith(
        f"Restricted public ingress: endpoint:public -> {NODE}"
    )


@pytest.mark.parametrize("handling", ["allow", "warn"])
def test_rule_setting_does_not_pass_a_domain_that_admits_anyone(tmp_path, handling):
    graph = source(tmp_path / "src", domain(policy(statement())))

    (violation,) = check_policy(
        compute_diff(EMPTY, graph),
        rule(tmp_path, f"    restricted_access: {handling}\n"),
    )

    assert violation["message"] == f"New public ingress: endpoint:public -> {NODE}"
    assert violation["severity"] == "critical"


def test_rule_setting_does_not_pass_public_exposure_without_the_field(tmp_path):
    edge = Edge(
        "endpoint:public",
        "workload:shop:web",
        EdgeType.CALLS,
        [],
        reason="r",
        exposure=Exposure(ExposureState.PUBLIC, "b"),
    )

    violations = check_policy(
        compute_diff(EMPTY, BoundaryGraph([], [edge])),
        rule(tmp_path, "    restricted_access: allow\n"),
    )

    assert len(violations) == 1


@pytest.mark.parametrize("value", ["ignore", "true", "[allow]", "{}", "''"])
def test_rule_setting_takes_the_three_values_alone(tmp_path, value):
    with pytest.raises(
        ValueError, match="restricted_access must be block, warn, or allow"
    ):
        check_policy(EMPTY_DIFF, rule(tmp_path, f"    restricted_access: {value}\n"))


EMPTY_DIFF = compute_diff(EMPTY, EMPTY)


def test_rule_setting_belongs_to_this_rule_alone(tmp_path):
    path = tmp_path / "rule.yaml"
    path.write_text(
        "rules:\n  - type: require_same_version\n    restricted_access: allow\n",
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="Rule 1 has unknown settings"):
        check_policy(EMPTY_DIFF, str(path))


# The artifacts.


def edge(admits=None, state=ExposureState.PUBLIC):
    return Edge(
        "endpoint:public",
        NODE,
        EdgeType.CROSSES_BOUNDARY,
        [],
        reason=ANYONE,
        exposure=Exposure(state, OUTSIDE_VPC),
        admits=admits,
    )


def test_field_is_written_where_it_is_set():
    for value in Admits:
        assert edge_to_dict(edge(value))["admits"] == value.value
    assert "admits" not in edge_to_dict(edge())


def test_field_has_the_three_values():
    assert sorted(item.value for item in Admits) == [
        "addresses",
        "anyone",
        "principals",
    ]


def test_snapshot_keeps_the_field(tmp_path):
    graph = source(tmp_path / "src", domain(policy(statement(ROLE_ARN))))
    (tmp_path / "out").mkdir()
    render_json(graph, str(tmp_path / "out"))

    loaded = read_graph(tmp_path / "out" / "boundaries.json")

    assert [item.admits for item in loaded.edges] == [Admits.PRINCIPALS]
    assert findings(EMPTY, loaded) == findings(EMPTY, graph)


def record(**fields):
    return {
        "from_node": "endpoint:public",
        "to_node": NODE,
        "type": "crosses_boundary",
        "evidence": [],
        "from_boundary": None,
        "to_boundary": None,
        "reason": PRINCIPALS,
        "exposure": {"state": "public", "basis": OUTSIDE_VPC},
        **fields,
    }


def diff_of(*records):
    return {
        "added_nodes": [],
        "removed_nodes": [],
        "added_edges": list(records),
        "removed_edges": [],
    }


@pytest.mark.parametrize("value", ["anyone", "addresses", "principals"])
def test_diff_keeps_the_field(value):
    (item,) = read_diff(diff_of(record(admits=value))).added_edges

    assert item.admits == Admits(value)


@pytest.mark.parametrize(
    "value", ["Anyone", "everyone", "", None, True, 1, ["anyone"], {"state": "anyone"}]
)
def test_unknown_value_of_the_field_is_rejected(value):
    with pytest.raises(
        ValueError, match="admits must be anyone, addresses, or principals"
    ):
        read_diff(diff_of(record(admits=value)))


def test_artifact_without_the_field_is_public_as_before():
    (item,) = read_diff(diff_of(record())).added_edges

    assert item.admits is None
    (finding,) = assess_diff_risk(read_diff(diff_of(record())))["findings"]
    assert "public_source" in finding["signals"]


def test_field_is_not_part_of_what_a_relationship_is():
    """It follows from the reason, which is."""
    base = BoundaryGraph([], [edge()])
    head = BoundaryGraph([], [edge(Admits.ANYONE)])

    for before, after in ((base, head), (head, base)):
        diff = compute_diff(before, after)
        assert diff.added_edges == [] and diff.removed_edges == []


def scan(tmp_path, name, text):
    (tmp_path / name).mkdir()
    (tmp_path / name / "main.tf").write_bytes(text.encode("utf-8"))
    result = CliRunner().invoke(
        app,
        [
            "scan",
            "--path",
            str(tmp_path / name),
            "--out",
            str(tmp_path / f"{name}-out"),
        ],
    )
    assert result.exit_code == 0, result.output
    return tmp_path / f"{name}-out"


def test_cli_writes_the_field_and_the_review_shows_it(tmp_path):
    base = scan(tmp_path, "base", 'resource "aws_security_group" "a" {}\n')
    head = scan(
        tmp_path,
        "head",
        'resource "aws_security_group" "a" {}\n' + domain(policy(statement(ROLE_ARN))),
    )

    written = json.loads((head / "boundaries.json").read_text("utf-8"))
    (item,) = [e for e in written["edges"] if e["from_node"] == "endpoint:public"]
    assert item["admits"] == "principals"
    assert item["exposure"] == {"state": "public", "basis": OUTSIDE_VPC}

    result = CliRunner().invoke(
        app,
        [
            "diff",
            "--base",
            str(base),
            "--head",
            str(head),
            "--out",
            str(tmp_path / "d"),
        ],
    )
    assert result.exit_code == 0, result.output
    diff = json.loads((tmp_path / "d" / "diff.json").read_text("utf-8"))
    (added,) = [e for e in diff["added_edges"] if e["from_node"] == "endpoint:public"]
    assert added["admits"] == "principals"
    review = (tmp_path / "d" / "diff.md").read_text("utf-8")
    assert "- Exposure: public (Terraform domain without vpc\\_options)" in review
    assert "- Admits: principals" in review


def test_schemas_describe_the_field():
    for name in ("boundaries", "diff"):
        schema = (ROOT / "docs" / "schemas" / f"{name}.schema.json").read_text("utf-8")
        assert schema.count('"admits"') == (1 if name == "boundaries" else 2)
        assert '"principals"' in schema


# Plan mode.


def planned(kind, values, name="x"):
    return {
        "address": f"{kind}.{name}",
        "mode": "managed",
        "type": kind,
        "name": name,
        "values": values,
    }


def plan(tmp_path, resources, unknown=None, sensitive=None, configuration=None):
    document = {
        "format_version": "1.2",
        "complete": True,
        "planned_values": {"root_module": {"resources": resources}},
        "resource_changes": [
            {
                "address": resource["address"],
                "change": {
                    "actions": ["create"],
                    "after_unknown": (unknown or {}).get(resource["address"], {}),
                    "after_sensitive": (sensitive or {}).get(resource["address"], {}),
                },
            }
            for resource in resources
        ],
    }
    if configuration is not None:
        document["configuration"] = {"root_module": {"resources": configuration}}
    tmp_path.mkdir(parents=True, exist_ok=True)
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    return parse_terraform_plan(path)


def allow(principal="*", condition=None, **elements):
    written = {
        "Effect": "Allow",
        "Principal": principal,
        "Action": "es:ESHttp*",
        "Resource": "*",
    } | elements
    if condition:
        written["Condition"] = condition
    return written


def document(*statements):
    return json.dumps({"Version": "2012-10-17", "Statement": list(statements)})


def planned_domain(access_policies=None, kind=OPENSEARCH, name="x", **values):
    written = {"domain_name": "x", "vpc_options": [], **values}
    if access_policies is not None:
        written["access_policies"] = access_policies
    return planned(kind, written, name)


def planned_policy(access_policies, domain_name="x", kind=OPENSEARCH, name="p"):
    return planned(
        f"{kind}_policy",
        {"domain_name": domain_name, "access_policies": access_policies},
        name,
    )


ROLE = {"AWS": "arn:aws:iam::123456789012:role/app"}
OFFICE_JSON = {"IpAddress": {"aws:SourceIp": ["203.0.113.0/24"]}}
ADDRESS = f"{OPENSEARCH}.x"


@pytest.mark.parametrize("kind", DOMAINS)
@pytest.mark.parametrize(
    "policies, admits, reason",
    [
        (document(allow()), "anyone", ANYONE),
        (document(allow(ROLE)), "principals", PRINCIPALS),
        (document(allow(condition=OFFICE_JSON)), "addresses", ADDRESSES),
        (
            document(allow({"AWS": "*"}, {"IpAddress": {"aws:SourceIp": "0.0.0.0/0"}})),
            "anyone",
            ANYONE,
        ),
        (document(), "principals", PRINCIPALS),
        (None, "principals", PRINCIPALS),
        ("", "principals", PRINCIPALS),
    ],
)
def test_plan_decides_by_the_planned_policy(tmp_path, kind, policies, admits, reason):
    graph = plan(tmp_path, [planned_domain(policies, kind)])

    assert reached(graph) == [(f"datastore:{kind}:x", "public", admits, reason)]
    (item,) = graph.edges
    assert item.exposure.basis == OUTSIDE_VPC
    assert gaps(graph) == []
    assert graph.coverage.unmodeled_resources == 0


@pytest.mark.parametrize(
    "policies, message",
    [
        ("not json", NOT_WRITTEN),
        ("[]", NOT_WRITTEN),
        # Deeper than the JSON reader goes.
        pytest.param('{"Statement": ' + "[" * 200_000, NOT_WRITTEN, id="too deep"),
        (document(allow({"AWS": [123456789012]})), PRINCIPAL_NOT_WRITTEN),
        (
            document(allow(condition={"StringEquals": {"aws:PrincipalTag/x": "o-1"}})),
            CONDITION,
        ),
        (document("Allow"), UNREADABLE),
        (json.dumps({"Statement": {"Effect": "Allow", "Principal": "*"}}), UNREADABLE),
        ("{}", NO_STATEMENT),
    ],
)
def test_plan_policy_that_cannot_be_decided_is_a_gap(tmp_path, policies, message):
    graph = plan(tmp_path, [planned_domain(policies)])

    assert reached(graph) == [(NODE, "unknown", None, UNRESOLVED)]
    (item,) = graph.edges
    assert item.exposure.basis == POLICY_UNRESOLVED
    assert gaps(graph) == [(PUBLIC_GAP, ADDRESS, message)]


@pytest.mark.parametrize("mask", ["unknown", "sensitive"])
def test_plan_policy_that_is_withheld_is_unknown_exposure(tmp_path, mask):
    graph = plan(
        tmp_path,
        [planned_domain()],
        **{mask: {ADDRESS: {"access_policies": True}}},
    )

    assert reached(graph) == [(NODE, "unknown", None, UNRESOLVED)]
    assert gaps(graph) == [
        (UNAVAILABLE, ADDRESS, "Planned field access_policies is unknown or sensitive")
    ]


def test_plan_policy_that_the_provider_fills_in_is_no_policy(tmp_path):
    # The configuration writes no access policy, so the unknown value is the
    # one that the provider reads back, and the domain has none.
    graph = plan(
        tmp_path,
        [planned_domain()],
        unknown={ADDRESS: {"access_policies": True}},
        configuration=[
            {
                "address": ADDRESS,
                "expressions": {"domain_name": {"constant_value": "x"}},
            }
        ],
    )

    assert reached(graph) == [(NODE, "public", "principals", PRINCIPALS)]
    assert gaps(graph) == []


def test_plan_policy_that_the_configuration_writes_and_is_unknown_is_a_gap(tmp_path):
    graph = plan(
        tmp_path,
        [planned_domain()],
        unknown={ADDRESS: {"access_policies": True}},
        configuration=[
            {
                "address": ADDRESS,
                "expressions": {"access_policies": {"references": ["var.policy"]}},
            }
        ],
    )

    assert reached(graph) == [(NODE, "unknown", None, UNRESOLVED)]
    assert [code for code, _, _ in gaps(graph)] == [UNAVAILABLE]


def test_plan_policy_that_is_sensitive_is_a_gap_whatever_the_configuration(tmp_path):
    marked = {ADDRESS: {"access_policies": True}}
    graph = plan(
        tmp_path,
        [planned_domain()],
        unknown=marked,
        sensitive=marked,
        configuration=[{"address": ADDRESS, "expressions": {}}],
    )

    assert reached(graph) == [(NODE, "unknown", None, UNRESOLVED)]
    assert [code for code, _, _ in gaps(graph)] == [UNAVAILABLE]


def test_plan_policy_of_a_domain_in_a_vpc_is_not_a_gap(tmp_path):
    group = planned(
        "aws_security_group", {"id": "sg-1", "ingress": [], "egress": []}, "a"
    )
    inside = planned_domain(
        vpc_options=[{"security_group_ids": ["sg-1"]}],
    )

    graph = plan(
        tmp_path, [group, inside], unknown={ADDRESS: {"access_policies": True}}
    )

    assert reached(graph) == []
    assert gaps(graph) == []


@pytest.mark.parametrize("kind", DOMAINS)
def test_plan_policy_resource_decides_for_the_domain_it_names(tmp_path, kind):
    graph = plan(
        tmp_path,
        [planned_domain(kind=kind), planned_policy(document(allow()), kind=kind)],
    )

    assert reached(graph) == [(f"datastore:{kind}:x", "public", "anyone", ANYONE)]
    assert gaps(graph) == []
    assert graph.coverage.unmodeled_resources == 0


def test_plan_policy_resource_is_read_whatever_the_order(tmp_path):
    graph = plan(tmp_path, [planned_policy(document(allow())), planned_domain()])

    assert reached(graph) == [(NODE, "public", "anyone", ANYONE)]


def test_plan_widest_of_the_argument_and_the_policy_resource_decides(tmp_path):
    graph = plan(
        tmp_path,
        [
            planned_domain(document(allow(condition=OFFICE_JSON))),
            planned_policy(document(allow(ROLE))),
        ],
    )

    assert reached(graph) == [(NODE, "public", "addresses", ADDRESSES)]


def test_plan_policy_resource_that_is_unknown_is_unknown_exposure(tmp_path):
    address = f"{OPENSEARCH}_policy.p"
    graph = plan(
        tmp_path,
        [planned_domain(), planned_policy(None)],
        unknown={address: {"access_policies": True}},
    )

    assert reached(graph) == [(NODE, "unknown", None, UNRESOLVED)]
    assert gaps(graph) == [
        (UNAVAILABLE, address, "Planned field access_policies is unknown or sensitive")
    ]


def test_plan_policy_resource_always_has_a_policy(tmp_path):
    # The argument is required, so one without a value is not one that the
    # provider fills in.
    address = f"{OPENSEARCH}_policy.p"
    absent = plan(tmp_path / "a", [planned_domain(), planned_policy(None)])
    unknown = plan(
        tmp_path / "b",
        [planned_domain(), planned_policy(None)],
        unknown={address: {"access_policies": True}},
        configuration=[{"address": address, "expressions": {}}],
    )

    assert reached(absent) == reached(unknown) == [(NODE, "unknown", None, UNRESOLVED)]
    assert gaps(absent) == [(PUBLIC_GAP, address, NOT_WRITTEN)]
    assert [code for code, _, _ in gaps(unknown)] == [UNAVAILABLE]


def test_plan_names_that_are_absent_do_not_match(tmp_path):
    graph = plan(
        tmp_path,
        [planned_domain(domain_name=None), planned_policy(document(allow()), None)],
    )

    assert reached(graph) == [(NODE, "public", "principals", PRINCIPALS)]
    assert [code for code, _, _ in gaps(graph)] == [POLICY_GAP]


@pytest.mark.parametrize(
    "resources, unknown",
    [
        ([planned_domain(), planned_policy(document(allow()), "other")], None),
        (
            [planned_domain(), planned_policy(document(allow()), kind=ELASTICSEARCH)],
            None,
        ),
        ([planned_policy(document(allow()))], None),
    ],
)
def test_plan_policy_resource_whose_domain_is_not_in_the_plan_is_a_gap(
    tmp_path, resources, unknown
):
    graph = plan(tmp_path, resources, unknown=unknown)

    assert [item for item in reached(graph) if item[2] == "anyone"] == []
    (gap,) = gaps(graph)
    assert gap[0] == POLICY_GAP
    assert gap[2] == "The domain of this access policy is not in the plan"


def test_plan_policy_resource_whose_domain_name_is_unknown_is_a_gap(tmp_path):
    address = f"{OPENSEARCH}_policy.p"
    graph = plan(
        tmp_path,
        [planned_domain(), planned_policy(document(allow()), None)],
        unknown={address: {"domain_name": True}},
    )

    assert reached(graph) == [(NODE, "public", "principals", PRINCIPALS)]
    assert gaps(graph) == [
        (UNAVAILABLE, address, "Planned field domain_name is unknown or sensitive")
    ]


def test_plan_node_records_a_hash_of_the_policy(tmp_path):
    first = plan(tmp_path / "a", [planned_domain(document(allow(ROLE)))])
    other = plan(
        tmp_path / "b", [planned_domain(document(allow(condition=OFFICE_JSON)))]
    )
    alone = plan(tmp_path / "c", [planned_domain()])
    apart = plan(
        tmp_path / "d", [planned_domain(), planned_policy(document(allow(ROLE)))]
    )

    assert (
        node(first).metadata["access_policy_sha256"]
        != node(other).metadata["access_policy_sha256"]
    )
    assert "access_policy_sha256" not in (node(alone).metadata or {})
    assert "access_policy_sha256" in node(apart).metadata


def test_plan_hash_does_not_depend_on_how_the_document_is_spaced(tmp_path):
    compact = document(allow(ROLE))
    # The statement's keys in reverse, on lines of their own.
    (written,) = json.loads(compact)["Statement"]
    turned = {"Statement": [dict(reversed(written.items()))], "Version": "2012-10-17"}
    spaced = json.dumps(turned, indent=2)

    first = plan(tmp_path / "a", [planned_domain(compact)])
    again = plan(tmp_path / "b", [planned_domain(spaced)])

    assert (
        node(first).metadata["access_policy_sha256"]
        == node(again).metadata["access_policy_sha256"]
    )


# The documentation.


def test_documentation_describes_the_rule():
    readme = " ".join((ROOT / "README.md").read_text(encoding="utf-8").split())
    formats = " ".join(
        (ROOT / "docs" / "formats.md").read_text(encoding="utf-8").split()
    )

    assert "issues/69" not in readme
    assert "whatever its access policy allows" not in readme
    for text in ("`admits`", "restricted_access", POLICY_GAP, "access_policy_sha256"):
        assert text in readme
    for text in (
        "`admits`",
        "`admits=<state>`",
        f"`{POLICY_GAP}`",
        "restricted_access",
    ):
        assert text in formats
