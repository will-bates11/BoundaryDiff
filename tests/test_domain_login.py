"""Fine-grained access control of an OpenSearch or Elasticsearch domain.

A domain with fine-grained access control demands a login whatever its access
policy says, so an open policy does not let everyone in. Anonymous
authentication, which AWS offers while such a domain is set up, does.
"""

import json
import textwrap

import pytest

from boundarydiff.diff.diff import compute_diff
from boundarydiff.diff.risk import assess_diff_risk
from boundarydiff.model.boundary import BoundaryGraph
from boundarydiff.parsers.terraform import parse_terraform_files
from boundarydiff.parsers.terraform_plan import parse_terraform_plan
from boundarydiff.policy.policy import check_policy

OPENSEARCH = "aws_opensearch_domain"
ELASTICSEARCH = "aws_elasticsearch_domain"
DOMAINS = [ELASTICSEARCH, OPENSEARCH]
NODE = f"datastore:{OPENSEARCH}:x"
ADDRESS = f"{OPENSEARCH}.x"
EDGE = f"endpoint:public->{NODE}:crosses_boundary"
BLOCK = "advanced_security_options"

ANYONE = "Datastore is publicly accessible"
PRINCIPALS = "Datastore endpoint is public and admits IAM principals alone"
ADDRESSES = "Datastore endpoint is public and admits listed addresses alone"
LOGIN = "Datastore endpoint is public and admits authenticated users alone"
UNRESOLVED = "Datastore public access is unresolved"
LOGIN_UNRESOLVED = "Terraform domain advanced_security_options unresolved"
POLICY_UNRESOLVED = "Terraform domain access policy unresolved"

PUBLIC_GAP = "terraform.datastore_public_access_unresolved"
UNAVAILABLE = "terraform.plan_value_unavailable"
NOT_KNOWN = (
    "Domain advanced_security_options cannot be read, so whether the domain "
    "demands a login is not known"
)

ROLE = {"AWS": "arn:aws:iam::123456789012:role/app"}
OFFICE = {"IpAddress": {"aws:SourceIp": ["203.0.113.0/24"]}}
ORGANIZATION = {"StringEquals": {"aws:PrincipalOrgID": "o-1"}}


def document(principal="*", condition=None):
    statement = {
        "Effect": "Allow",
        "Principal": principal,
        "Action": "es:ESHttp*",
        "Resource": "*",
    }
    if condition:
        statement["Condition"] = condition
    return json.dumps({"Version": "2012-10-17", "Statement": [statement]})


OPEN = document()


def options(enabled="true", more=""):
    return f"  {BLOCK} {{\n    enabled = {enabled}\n{more}  }}\n"


ANONYMOUS = "    anonymous_auth_enabled = %s\n"


def domain(body="", policy=OPEN, kind=OPENSEARCH):
    written = f"  access_policies = <<EOT\n{policy}\nEOT\n" if policy else ""
    return f'resource "{kind}" "x" {{\n  domain_name = "x"\n{written}{body}}}\n'


def source(tmp_path, text, name="main.tf"):
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(textwrap.dedent(text).encode("utf-8"))
    return parse_terraform_files(str(tmp_path))


def reached(graph):
    return [
        (
            edge.to_node,
            edge.exposure.state.value,
            edge.admits.value if edge.admits else None,
            edge.reason,
        )
        for edge in graph.edges
        if edge.from_node == "endpoint:public"
    ]


def basis(graph):
    (found,) = [e.exposure.basis for e in graph.edges if e.exposure]
    return found


def gaps(graph):
    return sorted((gap.code, gap.resource, gap.message) for gap in graph.coverage.gaps)


AUTHENTICATED = [(NODE, "public", "principals", LOGIN)]
OPEN_TO_ALL = [(NODE, "public", "anyone", ANYONE)]
UNKNOWN = [(NODE, "unknown", None, UNRESOLVED)]


# Source mode.


@pytest.mark.parametrize("kind", DOMAINS)
def test_open_policy_of_a_domain_that_demands_a_login_admits_no_one_else(
    tmp_path, kind
):
    graph = source(tmp_path, domain(options(), kind=kind))

    assert reached(graph) == [(f"datastore:{kind}:x", "public", "principals", LOGIN)]
    assert basis(graph) == "Terraform domain without vpc_options"
    assert gaps(graph) == []


@pytest.mark.parametrize(
    "body",
    [
        options(more=ANONYMOUS % "true"),
        options("false"),
        options("false", ANONYMOUS % "false"),
        # Anonymous requests are let in or fine-grained access control is off.
        options("var.login", ANONYMOUS % "true"),
        "",
    ],
)
def test_open_policy_without_a_login_admits_anyone(tmp_path, body):
    graph = source(tmp_path, domain(body))

    assert reached(graph) == OPEN_TO_ALL
    assert gaps(graph) == []


def test_anonymous_requests_that_are_turned_off_leave_the_login(tmp_path):
    graph = source(tmp_path, domain(options(more=ANONYMOUS % "false")))

    assert reached(graph) == AUTHENTICATED


@pytest.mark.parametrize(
    "policy, plain",
    [
        # A login is asked for on top of the source address.
        (document(condition=OFFICE), LOGIN),
        # What the policy leaves open cannot admit more than the login does.
        (document(condition=ORGANIZATION), LOGIN),
        ("not json", LOGIN),
        # The policy itself admits signed requests alone.
        (document(ROLE), PRINCIPALS),
        ("", PRINCIPALS),
    ],
)
def test_login_bounds_every_policy(tmp_path, policy, plain):
    graph = source(tmp_path, domain(options(), policy))

    assert reached(graph) == [(NODE, "public", "principals", plain)]
    assert gaps(graph) == []


GENERATED = (
    f'  dynamic "{BLOCK}" {{\n    for_each = var.login\n'
    "    content {\n      enabled = true\n    }\n  }\n"
)


@pytest.mark.parametrize(
    "body",
    [
        options("var.login"),
        options('"${var.login}"'),
        options(more=ANONYMOUS % "var.migration"),
        GENERATED,
    ],
)
def test_login_that_cannot_be_read_is_a_gap_where_the_policy_is_open(tmp_path, body):
    graph = source(tmp_path, domain(body))

    assert reached(graph) == UNKNOWN
    assert basis(graph) == LOGIN_UNRESOLVED
    assert gaps(graph) == [(PUBLIC_GAP, "x", NOT_KNOWN)]


@pytest.mark.parametrize(
    "policy, admits, reason",
    [
        (document(ROLE), "principals", PRINCIPALS),
        (document(condition=OFFICE), "addresses", ADDRESSES),
    ],
)
def test_login_that_cannot_be_read_does_not_matter_to_a_closed_policy(
    tmp_path, policy, admits, reason
):
    graph = source(tmp_path, domain(options("var.login"), policy))

    assert reached(graph) == [(NODE, "public", admits, reason)]
    assert gaps(graph) == []


def test_policy_that_is_undecided_keeps_its_own_gap(tmp_path):
    graph = source(
        tmp_path, domain(options("var.login"), document(condition=ORGANIZATION))
    )

    assert reached(graph) == UNKNOWN
    assert basis(graph) == POLICY_UNRESOLVED
    assert gaps(graph) == [
        (
            PUBLIC_GAP,
            "x",
            "Domain access policy has a Condition that is not evaluated",
        )
    ]


def test_login_holds_for_a_policy_resource_as_well(tmp_path):
    graph = source(
        tmp_path,
        domain(options(), "")
        + f'resource "{OPENSEARCH}_policy" "p" {{\n'
        + f"  domain_name = {OPENSEARCH}.x.domain_name\n"
        + f"  access_policies = <<EOT\n{OPEN}\nEOT\n}}\n",
    )

    assert reached(graph) == AUTHENTICATED


def test_json_syntax_is_read_alike(tmp_path):
    body = {"domain_name": "x", "access_policies": OPEN, BLOCK: {"enabled": True}}
    graph = source(
        tmp_path,
        json.dumps({"resource": {OPENSEARCH: {"x": body}}}),
        "main.tf.json",
    )

    assert reached(graph) == AUTHENTICATED


@pytest.mark.parametrize(
    "value",
    [
        "login",
        [["login"]],
        [{"enabled": "yes"}],
        # Which of two blocks applies is not known.
        [{"enabled": True}, {"enabled": "${var.login}"}],
    ],
)
def test_block_of_another_shape_is_a_gap(tmp_path, value):
    body = {"domain_name": "x", "access_policies": OPEN, BLOCK: value}
    graph = source(
        tmp_path,
        json.dumps({"resource": {OPENSEARCH: {"x": body}}}),
        "main.tf.json",
    )

    assert reached(graph) == UNKNOWN
    assert gaps(graph) == [(PUBLIC_GAP, "x", NOT_KNOWN)]


# What a review and a gate see.

EMPTY = BoundaryGraph([], [])


def findings(base, head):
    risk = assess_diff_risk(compute_diff(base, head), head)
    return {item["id"]: (item["score"], item["severity"]) for item in risk["findings"]}


RULES = "rules:\n  - type: no_new_public_ingress\n%s"


def test_new_domain_that_demands_a_login_can_pass_the_gate(tmp_path):
    graph = source(tmp_path / "src", domain(options()))
    diff = compute_diff(EMPTY, graph)
    blocked, allowed = tmp_path / "blocked.yml", tmp_path / "allowed.yml"
    blocked.write_text(RULES % "", encoding="utf-8")
    allowed.write_text(RULES % "    restricted_access: allow\n", encoding="utf-8")

    assert findings(EMPTY, graph)[EDGE] == (7, "high")
    assert len(check_policy(diff, blocked)) == 1
    assert check_policy(diff, allowed) == []


@pytest.mark.parametrize("after", [options("false"), options(more=ANONYMOUS % "true")])
def test_login_that_is_dropped_is_a_critical_finding(tmp_path, after):
    base = source(tmp_path / "a", domain(options()))
    head = source(tmp_path / "b", domain(after))

    assert findings(base, head)[EDGE] == (10, "critical")


def test_signed_requests_that_give_way_to_a_login_are_a_new_relationship(tmp_path):
    base = source(tmp_path / "a", domain(options(), document(ROLE)))
    head = source(tmp_path / "b", domain(options()))

    (added,) = compute_diff(base, head).added_edges
    assert added.reason == LOGIN


# Plan mode.


def plan(
    tmp_path,
    kind=OPENSEARCH,
    policy=OPEN,
    unknown=None,
    sensitive=None,
    written=None,
    actions=("create",),
    **values,
):
    address = f"{kind}.x"
    resource = {
        "address": address,
        "mode": "managed",
        "type": kind,
        "name": "x",
        "values": {
            "domain_name": "x",
            "vpc_options": [],
            "access_policies": policy,
            **values,
        },
    }
    content = {
        "format_version": "1.2",
        "complete": True,
        "planned_values": {"root_module": {"resources": [resource]}},
        "resource_changes": [
            {
                "address": address,
                "change": {
                    "actions": list(actions),
                    "after_unknown": unknown or {},
                    "after_sensitive": sensitive or {},
                },
            }
        ],
    }
    if written is not None:
        content["configuration"] = {
            "root_module": {"resources": [{"address": address, "expressions": written}]}
        }
    tmp_path.mkdir(parents=True, exist_ok=True)
    path = tmp_path / "plan.json"
    path.write_text(json.dumps(content), encoding="utf-8")
    return parse_terraform_plan(path)


def planned(enabled=True, **more):
    return {BLOCK: [{"enabled": enabled, **more}]}


@pytest.mark.parametrize("kind", DOMAINS)
def test_plan_of_a_domain_that_demands_a_login(tmp_path, kind):
    graph = plan(tmp_path, kind, **planned())

    assert reached(graph) == [(f"datastore:{kind}:x", "public", "principals", LOGIN)]
    assert gaps(graph) == []


@pytest.mark.parametrize(
    "values",
    [
        planned(anonymous_auth_enabled=True),
        planned(False),
        {BLOCK: []},
        {},
    ],
)
def test_plan_without_a_login_admits_anyone(tmp_path, values):
    graph = plan(tmp_path, **values)

    assert reached(graph) == OPEN_TO_ALL
    assert gaps(graph) == []


ANONYMOUS_UNKNOWN = {BLOCK: [{"anonymous_auth_enabled": True}]}
WRITTEN = {"enabled": {"constant_value": True}}
REFERRED = {"references": ["var.migration"]}


def test_plan_of_a_new_domain_that_leaves_anonymous_requests_to_the_provider(tmp_path):
    # The argument gets its value from the provider, which is off for a new
    # domain, so the plan shows it as unknown.
    graph = plan(
        tmp_path, unknown=ANONYMOUS_UNKNOWN, written={BLOCK: [WRITTEN]}, **planned()
    )

    assert reached(graph) == AUTHENTICATED
    assert gaps(graph) == []


@pytest.mark.parametrize(
    "case",
    [
        # The configuration writes the argument.
        {"written": {BLOCK: [WRITTEN | {"anonymous_auth_enabled": REFERRED}]}},
        # The domain exists, and what it has now can be on.
        {"written": {BLOCK: [WRITTEN]}, "actions": ["update"]},
        # A dynamic block is not listed.
        {"written": {}},
        {"written": {BLOCK: [WRITTEN, WRITTEN]}},
        {"written": {BLOCK: ["text"]}},
        {},
    ],
)
def test_plan_with_unknown_anonymous_requests_is_a_gap(tmp_path, case):
    graph = plan(tmp_path, unknown=ANONYMOUS_UNKNOWN, **case, **planned())

    assert reached(graph) == UNKNOWN
    assert basis(graph) == LOGIN_UNRESOLVED
    assert gaps(graph) == [
        (UNAVAILABLE, ADDRESS, f"Planned field {BLOCK} is unknown or sensitive")
    ]


@pytest.mark.parametrize(
    "masks",
    [
        {"unknown": {BLOCK: [{"enabled": True}]}},
        {"sensitive": {BLOCK: [{"enabled": True}]}},
        {"sensitive": {BLOCK: True}},
        {
            "unknown": ANONYMOUS_UNKNOWN,
            "sensitive": ANONYMOUS_UNKNOWN,
            "written": {BLOCK: [WRITTEN]},
        },
        {"unknown": {BLOCK: True}, "written": {BLOCK: [WRITTEN]}},
        {"unknown": {BLOCK: True}, "written": {}, "sensitive": {BLOCK: True}},
    ],
)
def test_plan_of_a_login_that_is_withheld_is_a_gap(tmp_path, masks):
    graph = plan(tmp_path, **masks, **planned())

    assert reached(graph) == UNKNOWN
    assert [code for code, _, _ in gaps(graph)] == [UNAVAILABLE]


def test_plan_of_a_new_domain_without_the_block(tmp_path):
    # The provider reads the block back, so it is unknown where the
    # configuration writes none.
    graph = plan(tmp_path, unknown={BLOCK: True}, written={})

    assert reached(graph) == OPEN_TO_ALL
    assert gaps(graph) == []


@pytest.mark.parametrize("value", ["login", ["login"], [{"enabled": "yes"}]])
def test_plan_of_a_block_of_another_shape_is_a_gap(tmp_path, value):
    graph = plan(tmp_path, **{BLOCK: value})

    assert reached(graph) == UNKNOWN
    assert gaps(graph) == [(PUBLIC_GAP, ADDRESS, NOT_KNOWN)]


def test_plan_login_that_is_withheld_does_not_matter_to_a_closed_policy(tmp_path):
    graph = plan(
        tmp_path,
        policy=document(ROLE),
        unknown={BLOCK: [{"enabled": True}]},
        **planned(),
    )

    assert reached(graph) == [(NODE, "public", "principals", PRINCIPALS)]
    assert gaps(graph) == []


def test_plan_policy_that_is_unknown_is_bounded_by_the_login(tmp_path):
    graph = plan(tmp_path, unknown={"access_policies": True}, **planned())

    assert reached(graph) == AUTHENTICATED
    assert gaps(graph) == []


def test_plan_login_of_a_domain_in_a_vpc_changes_nothing(tmp_path):
    graph = plan(
        tmp_path,
        unknown={BLOCK: [{"enabled": True}]},
        vpc_options=[{"security_group_ids": []}],
        **planned(),
    )

    assert reached(graph) == []
    assert UNAVAILABLE not in [code for code, _, _ in gaps(graph)]
