"""A modified Role is scored by whether the change adds grants."""

from pathlib import Path

import pytest
from typer.testing import CliRunner

from boundarydiff.cli import app
from boundarydiff.diff.diff import Diff, compute_diff
from boundarydiff.diff.rbac_grants import MAX_GRANTS, grant_changes
from boundarydiff.diff.risk import assess_diff_risk
from boundarydiff.model.boundary import Evidence, Node, NodeType
from boundarydiff.model.coverage import CoverageGap, ScanCoverage
from boundarydiff.parsers.k8s import parse_k8s_manifests

CORPUS = Path(__file__).parent / "drift_cases"
ROLE = "boundary:rbac_role:default:reader"
CLUSTER_ROLE = "boundary:rbac_cluster_role:reader"
NOT_WIDENED = "access_not_widened"


def _rule(verbs, resources=("configmaps",), groups=("",), **extra):
    return {
        "apiGroups": list(groups),
        "resources": list(resources),
        "verbs": list(verbs),
        **extra,
    }


def _urls(verbs, urls):
    return {"nonResourceURLs": list(urls), "verbs": list(verbs)}


def _role(rules, node_id=ROLE, name="reader", evidence=()):
    return Node(node_id, NodeType.BOUNDARY, name, {"rules": rules}, list(evidence))


def _finding(before, after):
    return assess_diff_risk(Diff([after], [before], [], []))["findings"][0]


def _rules_finding(before_rules, after_rules, node_id=ROLE):
    return _finding(_role(before_rules, node_id), _role(after_rules, node_id))


def _score_when_new(node):
    return assess_diff_risk(Diff([node], [], [], []))["findings"][0]["score"]


def _grant_signals(finding):
    return [
        signal
        for signal in finding["signals"]
        if signal.startswith("grants_") or signal == NOT_WIDENED
    ]


def _corpus_finding(base, head):
    before = parse_k8s_manifests(str(CORPUS / "rbac-expanded" / base))
    after = parse_k8s_manifests(str(CORPUS / "rbac-expanded" / head))
    findings = assess_diff_risk(compute_diff(before, after), after)["findings"]
    return {item["id"]: item for item in findings}[ROLE]


def test_role_that_loses_a_verb_scores_low():
    finding = _corpus_finding("head", "base")

    assert (finding["score"], finding["severity"]) == (1, "low")
    assert finding["change"] == "modified"
    assert finding["reason"] == "node modified: rules changed, 1 grant removed"
    assert finding["signals"] == [
        "node_type=boundary",
        "modified_boundary",
        "changed=rules",
        "grants_removed=1",
        NOT_WIDENED,
    ]


def test_role_that_gains_a_verb_keeps_its_score():
    finding = _corpus_finding("base", "head")

    assert (finding["score"], finding["severity"]) == (3, "medium")
    assert finding["reason"] == "node modified: rules changed, 1 grant added"
    assert finding["signals"] == [
        "node_type=boundary",
        "modified_boundary",
        "changed=rules",
        "grants_added=1",
    ]


def test_swapping_one_verb_for_another_is_a_widening():
    finding = _rules_finding([_rule(["get"])], [_rule(["list"])])

    assert (finding["score"], finding["severity"]) == (3, "medium")
    assert finding["reason"] == (
        "node modified: rules changed, 1 grant added, 1 grant removed"
    )
    assert _grant_signals(finding) == ["grants_added=1", "grants_removed=1"]


def test_grant_counts_are_plural_aware():
    finding = _rules_finding(
        [_rule(["get", "list", "watch"])], [_rule(["get", "create", "delete"])]
    )

    assert finding["reason"] == (
        "node modified: rules changed, 2 grants added, 2 grants removed"
    )


NARROWED = {
    "verb removed": ([_rule(["get", "list"])], [_rule(["get"])]),
    "resource removed": (
        [_rule(["get"], ["configmaps", "endpoints"])],
        [_rule(["get"])],
    ),
    "group removed": ([_rule(["get"], groups=["", "apps"])], [_rule(["get"])]),
    "rule removed": (
        [_rule(["get"]), _rule(["get"], ["deployments"], ["apps"])],
        [_rule(["get"])],
    ),
    "every rule removed": ([_rule(["get"])], []),
    "rules set to null": ([_rule(["get"])], None),
    "wildcard verb replaced by one verb": (
        [_rule(["*"])],
        [_rule(["get"])],
    ),
    "wildcard resource replaced by one resource": (
        [_rule(["get"], ["*"])],
        [_rule(["get"])],
    ),
    "wildcard group replaced by one group": (
        [_rule(["get"], groups=["*"])],
        [_rule(["get"], groups=["apps"])],
    ),
    "wildcard resource replaced by a subresource": (
        [_rule(["get"], ["*"])],
        [_rule(["get"], ["deployments/scale"])],
    ),
    "all names restricted to one name": (
        [_rule(["get"])],
        [_rule(["get"], resourceNames=["app"])],
    ),
    "one name removed": (
        [_rule(["get"], resourceNames=["app", "other"])],
        [_rule(["get"], resourceNames=["app"])],
    ),
    "every URL replaced by one URL": (
        [_urls(["get"], ["*"])],
        [_urls(["get"], ["/healthz"])],
    ),
    "URL verb removed": (
        [_urls(["get", "post"], ["/healthz"])],
        [_urls(["get"], ["/healthz"])],
    ),
}


@pytest.mark.parametrize("before,after", NARROWED.values(), ids=NARROWED.keys())
def test_change_that_only_removes_grants_scores_low(before, after):
    finding = _rules_finding(before, after)

    assert (finding["score"], finding["severity"]) == (1, "low")
    assert _grant_signals(finding)[-1] == NOT_WIDENED
    assert not [s for s in finding["signals"] if s.startswith("grants_added")]
    assert "grant" in finding["reason"] and "added" not in finding["reason"]


WIDENED = {
    "verb added": ([_rule(["get"])], [_rule(["get", "list"])]),
    "resource added": ([_rule(["get"])], [_rule(["get"], ["configmaps", "pods"])]),
    "group added": ([_rule(["get"])], [_rule(["get"], groups=["", "apps"])]),
    "rule added": ([], [_rule(["get"])]),
    "rule added to null rules": (None, [_rule(["get"])]),
    "one verb replaced by the wildcard": ([_rule(["get"])], [_rule(["*"])]),
    "one resource replaced by the wildcard": (
        [_rule(["get"])],
        [_rule(["get"], ["*"])],
    ),
    "one group replaced by the wildcard": (
        [_rule(["get"])],
        [_rule(["get"], groups=["*"])],
    ),
    "name restriction removed": (
        [_rule(["get"], resourceNames=["app"])],
        [_rule(["get"])],
    ),
    "name added": (
        [_rule(["get"], resourceNames=["app"])],
        [_rule(["get"], resourceNames=["app", "other"])],
    ),
    "URL added": (
        [_urls(["get"], ["/healthz"])],
        [_urls(["get"], ["/healthz", "/metrics"])],
    ),
    "one URL replaced by every URL": (
        [_urls(["get"], ["/healthz"])],
        [_urls(["get"], ["*"])],
    ),
    "resource rule replaced by a URL rule": (
        [_rule(["get"])],
        [_urls(["get"], ["/healthz"])],
    ),
    # Verbs and resources are compared as written. A pattern that is not the
    # plain wildcard covers only itself, so these stay at the head score.
    "verb written in another case": ([_rule(["get"])], [_rule(["GET"])]),
    "subresource pattern replaced by one subresource": (
        [_rule(["get"], ["pods/*"])],
        [_rule(["get"], ["pods/log"])],
    ),
    "URL prefix replaced by one URL": (
        [_urls(["get"], ["/healthz/*"])],
        [_urls(["get"], ["/healthz/ready"])],
    ),
    "resource replaced by its subresource": (
        [_rule(["get"], ["pods"])],
        [_rule(["get"], ["pods/log"])],
    ),
    "wildcard in the middle of a verb list": (
        [_rule(["get"])],
        [_rule(["get", "*"])],
    ),
}


@pytest.mark.parametrize("before,after", WIDENED.values(), ids=WIDENED.keys())
def test_change_that_adds_a_grant_scores_like_a_new_node(before, after):
    finding = _rules_finding(before, after)

    assert finding["score"] == _score_when_new(_role(after)) >= 3
    assert NOT_WIDENED not in finding["signals"]
    assert [s for s in finding["signals"] if s.startswith("grants_added=")]
    assert "added" in finding["reason"]


def test_rules_written_differently_with_the_same_grants_score_low():
    finding = _rules_finding(
        [_rule(["get", "list"])], [_rule(["list"]), _rule(["get"]), _rule(["get"])]
    )

    assert (finding["score"], finding["severity"]) == (1, "low")
    assert finding["reason"] == "node modified: rules changed, grants unchanged"
    assert _grant_signals(finding) == [NOT_WIDENED]


def test_narrowed_role_that_keeps_a_privilege_flag_scores_low():
    finding = _rules_finding(
        [_rule(["get", "list"], ["secrets"])], [_rule(["get"], ["secrets"])]
    )

    assert (finding["score"], finding["severity"]) == (1, "low")
    assert "privilege=rbac_secrets" in finding["signals"]
    assert _grant_signals(finding) == ["grants_removed=1", NOT_WIDENED]


def test_privilege_flag_gained_without_a_new_grant_keeps_the_score():
    # The wildcard already allowed reading secrets, so no grant is added, but
    # the flag is new. Both checks have to agree before a score is lowered.
    after = [_rule(["get"], ["secrets"])]

    finding = _rules_finding([_rule(["get"], ["*"])], after)

    assert finding["score"] == _score_when_new(_role(after)) == 6
    assert "privilege_added=rbac_secrets" in finding["signals"]
    assert _grant_signals(finding) == ["grants_removed=1"]


MALFORMED = {
    "rules are a string": "get",
    "rules are an object": {"verbs": ["get"]},
    "rules are a number": 5,
    "rule is a string": ["get"],
    "rule is a list": [["get"]],
    "rule is null": [None],
    "rule is empty": [{}],
    "verbs are a string": [{"apiGroups": [""], "resources": ["pods"], "verbs": "get"}],
    "verb is a number": [_rule([1])],
    "verb is null": [_rule([None])],
    "resource is an object": [_rule(["get"], [{"name": "pods"}])],
    "group is a number": [_rule(["get"], groups=[1])],
    "names are a string": [_rule(["get"], resourceNames="app")],
    "URLs are a string": [{"nonResourceURLs": "/healthz", "verbs": ["get"]}],
    "verbs are missing": [{"apiGroups": [""], "resources": ["pods"]}],
    "verbs are empty": [_rule([])],
    "resources are missing": [{"apiGroups": [""], "verbs": ["get"]}],
    "groups are missing": [{"resources": ["pods"], "verbs": ["get"]}],
    "groups are null": [_rule(["get"], groups=()) | {"apiGroups": None}],
    "URL rule has no verbs": [{"nonResourceURLs": ["/healthz"]}],
    "rule mixes resources and URLs": [_rule(["get"], nonResourceURLs=["/healthz"])],
    "URL rule has names": [_urls(["get"], ["/healthz"]) | {"resourceNames": ["a"]}],
    "rule has a key in another case": [_rule(["get"]) | {"Verbs": ["*"]}],
    "rule has an unknown key": [_rule(["get"]) | {"selector": {"app": "x"}}],
    "rule has a key that is not a string": [_rule(["get"]) | {1: ["*"]}],
}


@pytest.mark.parametrize("rules", MALFORMED.values(), ids=MALFORMED.keys())
@pytest.mark.parametrize("side", ["before", "after"])
def test_rules_that_cannot_be_listed_keep_the_score(rules, side):
    known = [_rule(["get", "list"])]
    before, after = (rules, known) if side == "before" else (known, rules)

    finding = _rules_finding(before, after)

    assert finding["score"] == _score_when_new(_role(after)) >= 3
    assert finding["reason"] == "node modified: rules changed"
    assert _grant_signals(finding) == []


def test_malformed_rule_beside_a_removed_grant_keeps_the_score():
    finding = _rules_finding(
        [_rule(["get", "list"])], [_rule(["get"]), {"verbs": ["*"]}]
    )

    assert finding["score"] == 6
    assert _grant_signals(finding) == []


def test_role_at_the_grant_limit_is_compared():
    verbs = [f"v{index}" for index in range(100)]
    resources = [f"r{index}" for index in range(MAX_GRANTS // 100)]
    assert len(verbs) * len(resources) == MAX_GRANTS

    finding = _rules_finding([_rule(verbs, resources)], [_rule(verbs[:-1], resources)])

    assert finding["score"] == 1
    assert _grant_signals(finding) == [
        f"grants_removed={len(resources)}",
        NOT_WIDENED,
    ]


@pytest.mark.parametrize("side", ["before", "after"])
def test_role_over_the_grant_limit_keeps_the_score(side):
    verbs = [f"v{index}" for index in range(101)]
    resources = [f"r{index}" for index in range(MAX_GRANTS // 100)]
    large, small = [_rule(verbs, resources)], [_rule(["v0"], ["r0"])]
    before, after = (large, small) if side == "before" else (small, large)

    finding = _rules_finding(before, after)

    assert finding["score"] == 3
    assert _grant_signals(finding) == []


def test_limit_counts_every_rule_of_a_role():
    rules = [_rule([f"v{index}"]) for index in range(MAX_GRANTS + 1)]

    assert grant_changes(rules, []) is None
    assert grant_changes(rules[:-1], []) == (0, MAX_GRANTS)


def test_rule_too_large_to_expand_is_not_expanded():
    names = [f"n{index}" for index in range(5000)]
    huge = [_rule(names, names, names, resourceNames=names)]

    assert grant_changes(huge, [_rule(["get"])]) is None
    assert grant_changes([_rule(["get"])], huge) is None


ADMIN = "rbac.authorization.k8s.io/aggregate-to-admin"
WIDE = [_rule(["get", "list"])]
NARROW = [_rule(["get"])]
SELECTORS = {"clusterRoleSelectors": [{"matchLabels": {"team": "core"}}]}


def _cluster_role(rules, labels=None, **metadata):
    node = _role(rules, CLUSTER_ROLE)
    if labels is not False:
        node.metadata["aggregation_labels"] = labels or {}
    node.metadata.update(metadata)
    return node


def test_cluster_role_that_loses_a_verb_scores_low():
    finding = _finding(_cluster_role(WIDE), _cluster_role(NARROW))

    assert (finding["score"], finding["severity"]) == (1, "low")
    assert finding["reason"] == "node modified: rules changed, 1 grant removed"
    assert finding["signals"] == [
        "node_type=boundary",
        "modified_boundary",
        "changed=rules",
        "grants_removed=1",
        NOT_WIDENED,
    ]


def test_cluster_role_that_gains_a_verb_keeps_its_score():
    finding = _finding(_cluster_role(NARROW), _cluster_role(WIDE))

    assert (finding["score"], finding["severity"]) == (3, "medium")
    assert finding["reason"] == "node modified: rules changed, 1 grant added"
    assert _grant_signals(finding) == ["grants_added=1"]


def test_cluster_role_with_the_same_aggregation_labels_is_compared():
    labels = {ADMIN: "true"}

    finding = _finding(_cluster_role(WIDE, labels), _cluster_role(NARROW, labels))

    assert finding["score"] == 1


@pytest.mark.parametrize(
    "before,after",
    [
        ({}, {ADMIN: "true"}),
        ({ADMIN: "true"}, {}),
        ({ADMIN: "true"}, {ADMIN: "false"}),
        ({ADMIN: "true"}, {"team": "core"}),
    ],
    ids=["added", "removed", "value changed", "replaced"],
)
def test_narrowed_cluster_role_whose_aggregation_labels_change_keeps_the_score(
    before, after
):
    # The label can add the role to another ClusterRole, or with a negative
    # selector remove it from one, and neither is settled by the two nodes.
    finding = _finding(_cluster_role(WIDE, before), _cluster_role(NARROW, after))

    assert (finding["score"], finding["severity"]) == (3, "medium")
    assert finding["reason"] == (
        "node modified: aggregation_labels, rules changed, 1 grant removed"
    )
    assert _grant_signals(finding) == ["grants_removed=1"]


def test_aggregation_label_change_alone_is_a_medium_finding_without_grants():
    finding = _finding(_cluster_role(WIDE), _cluster_role(WIDE, {ADMIN: "true"}))

    assert (finding["score"], finding["severity"]) == (3, "medium")
    assert finding["reason"] == "node modified: aggregation_labels changed"
    assert finding["signals"] == [
        "node_type=boundary",
        "modified_boundary",
        "changed=aggregation_labels",
    ]


@pytest.mark.parametrize(
    "before,after",
    [(SELECTORS, SELECTORS), (None, SELECTORS), (SELECTORS, None)],
    ids=["both sides", "added", "removed"],
)
def test_cluster_role_with_an_aggregation_rule_is_not_compared(before, after):
    # Its rules are filled in by the cluster from the roles it selects.
    def node(rules, rule):
        extra = {} if rule is None else {"aggregation_rule": rule}
        return _cluster_role(rules, **extra)

    finding = _finding(node(WIDE, before), node(NARROW, after))

    assert finding["score"] == 3
    assert _grant_signals(finding) == []


@pytest.mark.parametrize("value", [None, "", [], {}, 0, False])
def test_aggregation_rule_of_any_value_stops_the_comparison(value):
    finding = _finding(
        _cluster_role(WIDE, aggregation_rule=value),
        _cluster_role(NARROW, aggregation_rule=value),
    )

    assert finding["score"] == 3
    assert _grant_signals(finding) == []


@pytest.mark.parametrize("side", ["before", "after", "both"])
def test_cluster_role_from_a_scan_without_aggregation_labels_is_not_compared(side):
    # An artifact of an earlier version does not say which labels a
    # ClusterRole carried.
    finding = _finding(
        _cluster_role(WIDE, False if side in ("before", "both") else None),
        _cluster_role(NARROW, False if side in ("after", "both") else None),
    )

    assert finding["score"] == 3
    assert _grant_signals(finding) == []


@pytest.mark.parametrize("labels", [["a"], "team=core", 5, None, True])
def test_cluster_role_whose_labels_were_not_understood_is_not_compared(labels):
    before = _cluster_role(WIDE)
    after = _cluster_role(NARROW)
    before.metadata["aggregation_labels"] = labels
    after.metadata["aggregation_labels"] = labels

    finding = _finding(before, after)

    assert finding["score"] == 3
    assert _grant_signals(finding) == []


@pytest.mark.parametrize("side", ["base", "head"])
def test_cluster_role_that_a_scan_merged_is_not_compared(side):
    merged = _coverage(_collision("ClusterRole reader"))
    clean = _coverage()
    diff = Diff(
        [_cluster_role(NARROW)],
        [_cluster_role(WIDE)],
        [],
        [],
        merged if side == "base" else clean,
        merged if side == "head" else clean,
    )

    finding = assess_diff_risk(diff)["findings"][0]

    assert finding["score"] == 3
    assert _grant_signals(finding) == []


@pytest.mark.parametrize(
    "gap",
    [
        "ClusterRole other",
        "Role default/reader",
        "Role reader/reader",
        "ClusterRoleBinding reader",
    ],
)
def test_gap_about_another_resource_does_not_stop_a_cluster_role_comparison(gap):
    coverage = _coverage(_collision(gap))
    diff = Diff(
        [_cluster_role(NARROW)], [_cluster_role(WIDE)], [], [], coverage, coverage
    )

    assert assess_diff_risk(diff)["findings"][0]["score"] == 1


def test_cluster_role_whose_name_has_a_slash_is_matched_to_its_gap():
    node_id = "boundary:rbac_cluster_role:system:a/b"
    before, after = _cluster_role(WIDE), _cluster_role(NARROW)
    before.id = after.id = node_id
    coverage = _coverage(_collision("ClusterRole system:a/b"))

    diff = Diff([after], [before], [], [], coverage, coverage)

    assert assess_diff_risk(diff)["findings"][0]["score"] == 3


def test_narrowed_built_in_admin_cluster_role_scores_low_and_keeps_its_flag():
    before, after = _cluster_role(WIDE), _cluster_role(NARROW)
    before.id = after.id = "boundary:rbac_cluster_role:cluster-admin"

    finding = _finding(before, after)

    assert finding["score"] == 1
    assert "privilege=rbac_builtin_admin" in finding["signals"]


def test_role_with_unchanged_rules_reports_no_grants():
    before = _role(WIDE)
    after = _role(WIDE, name="renamed")

    finding = _finding(before, after)

    assert finding["reason"] == "node modified: name changed"
    assert _grant_signals(finding) == []


@pytest.mark.parametrize("side", ["before", "after"])
def test_role_declared_more_than_once_is_not_compared(side):
    twice = [Evidence("a.yaml"), Evidence("b.yaml")]
    before = _role([_rule(["get", "list"])], evidence=twice if side == "before" else ())
    after = _role([_rule(["get"])], evidence=twice if side == "after" else ())

    finding = _finding(before, after)

    assert finding["score"] == 3
    assert _grant_signals(finding) == []


def test_role_declared_once_on_each_side_is_compared():
    before = _role([_rule(["get", "list"])], evidence=[Evidence("a.yaml")])
    after = _role([_rule(["get"])], evidence=[Evidence("b.yaml")])

    assert _finding(before, after)["score"] == 1


def _coverage(*gaps):
    return ScanCoverage.collect(["role.yaml"], gaps)


def _collision(resource, code="k8s.node_id_collision"):
    return CoverageGap(code, "role.yaml", resource, "merged")


def _narrowed_with(base_coverage, head_coverage):
    diff = Diff(
        [_role([_rule(["get"])])],
        [_role([_rule(["get", "list"])])],
        [],
        [],
        base_coverage,
        head_coverage,
    )
    return assess_diff_risk(diff)["findings"][0]


@pytest.mark.parametrize("side", ["base", "head"])
def test_role_that_a_scan_merged_is_not_compared(side):
    merged = _coverage(_collision("Role default/reader"))
    clean = _coverage()

    finding = _narrowed_with(
        merged if side == "base" else clean, merged if side == "head" else clean
    )

    assert finding["score"] == 3
    assert finding["reason"] == "node modified: rules changed"
    assert _grant_signals(finding) == []


@pytest.mark.parametrize(
    "gap",
    [
        _collision("Role default/other"),
        _collision("Role other/reader"),
        _collision("ClusterRole reader"),
        _collision("ClusterRole default/reader"),
        _collision("RoleBinding default/reader"),
        _collision("Role default/reader", "k8s.resource_kind_unmodeled"),
        _collision("reader"),
    ],
)
def test_gap_about_another_resource_does_not_stop_the_comparison(gap):
    finding = _narrowed_with(_coverage(gap), _coverage(gap))

    assert finding["score"] == 1


def test_role_whose_name_has_colons_and_slashes_is_matched_to_its_gap():
    node_id = "boundary:rbac_role:kube-system:system:controller/x"
    diff = Diff(
        [_role([_rule(["get"])], node_id)],
        [_role([_rule(["get", "list"])], node_id)],
        [],
        [],
        _coverage(),
        _coverage(_collision("Role kube-system/system:controller/x")),
    )

    assert assess_diff_risk(diff)["findings"][0]["score"] == 3


def test_role_declared_twice_in_one_file_is_not_read_as_narrowed(tmp_path):
    def role(verbs):
        return (
            "apiVersion: rbac.authorization.k8s.io/v1\nkind: Role\n"
            "metadata: {name: reader, namespace: default}\n"
            f"rules: [{{apiGroups: [''], resources: [configmaps], verbs: {verbs}}}]\n"
        )

    for side, documents in {
        "base": [role("[get, list]")],
        "head": [role("[get]"), role("['*']")],
    }.items():
        (tmp_path / side).mkdir()
        (tmp_path / side / "role.yaml").write_text(
            "---\n".join(documents), encoding="utf-8"
        )
    before = parse_k8s_manifests(str(tmp_path / "base"))
    after = parse_k8s_manifests(str(tmp_path / "head"))

    finding = assess_diff_risk(compute_diff(before, after), after)["findings"][0]

    assert finding["id"] == ROLE
    assert finding["score"] == 3
    assert _grant_signals(finding) == []


@pytest.mark.parametrize(
    "before,after",
    [
        ({}, {"rules": []}),
        ({"rules": [_rule(["get"])]}, {}),
        (None, {"rules": []}),
        ({"rules": [_rule(["get"])]}, None),
    ],
)
def test_role_without_rules_on_one_side_is_not_compared(before, after):
    finding = _finding(
        Node(ROLE, NodeType.BOUNDARY, "reader", before),
        Node(ROLE, NodeType.BOUNDARY, "reader", after),
    )

    assert finding["score"] == 3
    assert _grant_signals(finding) == []


def test_another_changed_part_keeps_the_score():
    before = _role([_rule(["get", "list"])])
    after = _role([_rule(["get"])], name="renamed")

    finding = _finding(before, after)

    assert finding["score"] == 3
    assert finding["reason"] == ("node modified: name, rules changed, 1 grant removed")
    assert _grant_signals(finding) == ["grants_removed=1"]


def test_another_changed_metadata_key_keeps_the_score():
    before = _role([_rule(["get", "list"])])
    after = _role([_rule(["get"])])
    after.metadata["privileges"] = ["all_actions"]

    finding = _finding(before, after)

    assert finding["score"] == _score_when_new(after) == 6
    assert NOT_WIDENED not in finding["signals"]


@pytest.mark.parametrize(
    "node_id",
    [
        "boundary:iam_policy:reader",
        "boundary:rbac_role",
        "identity:iam_role:boundary:rbac_role:default:reader",
        "workload:default:reader",
    ],
)
def test_only_a_namespaced_role_is_compared(node_id):
    finding = _rules_finding([_rule(["get", "list"])], [_rule(["get"])], node_id)

    assert finding["score"] == _score_when_new(_role([_rule(["get"])], node_id))
    assert _grant_signals(finding) == []


def test_iam_policy_that_drops_a_privilege_keeps_the_head_score():
    node_id = "boundary:iam_policy:app"
    before = Node(
        node_id,
        NodeType.BOUNDARY,
        "app",
        {"policy_sha256": "a", "privileges": ["all_actions"]},
    )
    after = Node(node_id, NodeType.BOUNDARY, "app", {"policy_sha256": "b"})

    finding = _finding(before, after)

    assert (finding["score"], finding["severity"]) == (3, "medium")
    assert finding["reason"] == "node modified: policy_sha256, privileges changed"
    assert _grant_signals(finding) == []


def test_new_role_is_not_compared():
    node = _role([_rule(["get"])])

    finding = assess_diff_risk(Diff([node], [], [], []))["findings"][0]

    assert (finding["score"], finding["reason"]) == (3, "new node introduced")
    assert _grant_signals(finding) == []


def test_grant_changes_counts_what_each_side_does_not_cover():
    assert grant_changes([_rule(["get"])], [_rule(["get"], ["*"])]) == (1, 0)
    assert grant_changes([_rule(["get"], ["*"])], [_rule(["get"])]) == (0, 1)
    assert grant_changes([], []) == (0, 0)
    assert grant_changes(None, None) == (0, 0)


def _cluster_role_manifest(verbs, labels="{}", extra=""):
    return (
        "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\n"
        f"metadata: {{name: reader, labels: {labels}}}\n{extra}"
        f"rules: [{{apiGroups: [''], resources: [configmaps], verbs: {verbs}}}]\n"
    )


CLUSTER_ROLE_CASES = {
    "narrowed passes": (
        _cluster_role_manifest("[get, list]"),
        _cluster_role_manifest("[get]"),
        0,
        "[LOW score=1] boundary:rbac_cluster_role:reader (boundary): "
        "node modified: rules changed, 1 grant removed",
    ),
    "widened is blocked": (
        _cluster_role_manifest("[get]"),
        _cluster_role_manifest("[get, list]"),
        1,
        "[MEDIUM score=3] boundary:rbac_cluster_role:reader (boundary): "
        "node modified: rules changed, 1 grant added",
    ),
    "narrowed with a new aggregation label is blocked": (
        _cluster_role_manifest("[get, list]"),
        _cluster_role_manifest("[get]", f"{{{ADMIN}: 'true'}}"),
        1,
        "[MEDIUM score=3] boundary:rbac_cluster_role:reader (boundary): "
        "node modified: aggregation_labels, rules changed, 1 grant removed",
    ),
    "narrowed with a new aggregation rule is blocked": (
        _cluster_role_manifest("[get, list]"),
        _cluster_role_manifest(
            "[get]",
            extra="aggregationRule: {clusterRoleSelectors: [{matchLabels: {a: b}}]}\n",
        ),
        1,
        "[MEDIUM score=3] boundary:rbac_cluster_role:reader (boundary): "
        "node modified: aggregation_rule, rules changed",
    ),
    "narrowed with only a chart label change passes": (
        _cluster_role_manifest("[get, list]", "{helm.sh/chart: app-1}"),
        _cluster_role_manifest("[get]", "{helm.sh/chart: app-2}"),
        0,
        "[LOW score=1] boundary:rbac_cluster_role:reader (boundary): "
        "node modified: rules changed, 1 grant removed",
    ),
}


@pytest.mark.parametrize(
    "base,head,exit_code,line",
    CLUSTER_ROLE_CASES.values(),
    ids=CLUSTER_ROLE_CASES.keys(),
)
def test_corpus_policy_decides_a_cluster_role_by_direction(
    tmp_path, base, head, exit_code, line
):
    runner = CliRunner()
    for side, manifest in (("base", base), ("head", head)):
        (tmp_path / side).mkdir()
        (tmp_path / side / "role.yaml").write_text(manifest, encoding="utf-8")
        _scan(runner, tmp_path / side, tmp_path / f"{side}-out")
    result = runner.invoke(
        app,
        [
            "diff",
            "--base",
            str(tmp_path / "base-out"),
            "--head",
            str(tmp_path / "head-out"),
            "--out",
            str(tmp_path / "diff"),
        ],
    )
    assert result.exit_code == 0, result.output
    artifact = str(tmp_path / "diff" / "diff.json")

    explained = runner.invoke(app, ["explain", "--diff", artifact])
    decision = runner.invoke(
        app,
        ["policy", "--diff", artifact, "--policy", str(CORPUS / "policy.yaml")],
    )

    assert line in explained.output
    assert decision.exit_code == exit_code, decision.output


def _scan(runner, source, out):
    result = runner.invoke(app, ["scan", "--path", str(source), "--out", str(out)])
    assert result.exit_code == 0, result.output


@pytest.mark.parametrize(
    "base,head,exit_code,line",
    [
        (
            "head",
            "base",
            0,
            "[LOW score=1] boundary:rbac_role:default:reader (boundary): "
            "node modified: rules changed, 1 grant removed",
        ),
        (
            "base",
            "head",
            1,
            "[MEDIUM score=3] boundary:rbac_role:default:reader (boundary): "
            "node modified: rules changed, 1 grant added",
        ),
    ],
    ids=["narrowed passes", "widened is blocked"],
)
def test_corpus_policy_passes_a_narrowed_role_and_blocks_a_widened_one(
    tmp_path, base, head, exit_code, line
):
    runner = CliRunner()
    _scan(runner, CORPUS / "rbac-expanded" / base, tmp_path / "b")
    _scan(runner, CORPUS / "rbac-expanded" / head, tmp_path / "h")
    result = runner.invoke(
        app,
        [
            "diff",
            "--base",
            str(tmp_path / "b"),
            "--head",
            str(tmp_path / "h"),
            "--out",
            str(tmp_path / "diff"),
        ],
    )
    assert result.exit_code == 0, result.output
    artifact = str(tmp_path / "diff" / "diff.json")

    explained = runner.invoke(app, ["explain", "--diff", artifact])
    decision = runner.invoke(
        app,
        ["policy", "--diff", artifact, "--policy", str(CORPUS / "policy.yaml")],
    )

    assert line in explained.output
    assert decision.exit_code == exit_code, decision.output
