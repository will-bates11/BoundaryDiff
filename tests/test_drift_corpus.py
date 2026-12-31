import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from boundarydiff.cli import app

CORPUS = Path(__file__).parent / "drift_cases"
EXPECTED = json.loads((CORPUS / "expected.json").read_text(encoding="utf-8"))


def _invoke(*args, expected=0):
    result = CliRunner().invoke(app, list(map(str, args)))
    assert result.exit_code == expected, result.output
    return result.output


@pytest.mark.parametrize("name,expected", EXPECTED.items())
def test_labeled_drift_cases(tmp_path, name, expected):
    for side in ("base", "head"):
        _invoke("scan", "--path", CORPUS / name / side, "--out", tmp_path / side)
    out = tmp_path / "diff"
    output = _invoke(
        "diff",
        "--base",
        tmp_path / "base",
        "--head",
        tmp_path / "head",
        "--out",
        out,
    )
    artifact = out / "diff.json"
    diff = json.loads(artifact.read_text(encoding="utf-8"))
    for key in ("added_nodes", "removed_nodes"):
        assert sorted(node["id"] for node in diff[key]) == expected[key]
    for key in ("added_edges", "removed_edges"):
        assert (
            sorted(
                [edge["from_node"], edge["to_node"], edge["type"]] for edge in diff[key]
            )
            == expected[key]
        )
    for side in ("base", "head"):
        coverage = diff["coverage"][side]
        assert coverage["inputs"]
        assert (
            sorted({gap["code"] for gap in coverage["gaps"]})
            == expected["coverage_codes"]
        )
        assert coverage["status"] == (
            "incomplete" if expected["coverage_codes"] else "complete"
        )

    if expected["coverage_codes"]:
        assert "head incomplete" in output
        assert expected["coverage_codes"][0] in (out / "diff.md").read_text(
            encoding="utf-8"
        )
    policy_result = _invoke(
        "policy",
        "--diff",
        artifact,
        "--policy",
        CORPUS / "policy.yaml",
        "--base-snapshot",
        tmp_path / "base" / "boundaries.json",
        "--head-snapshot",
        tmp_path / "head" / "boundaries.json",
        "--report",
        out / "policy.md",
        expected=expected["exit"],
    )
    assert expected["decision"] in policy_result
    report = (out / "policy.md").read_text(encoding="utf-8")
    assert "## Policy Decision" in report
    if name == "rbac-expanded":
        assert report.count("Source: role.yaml (reader)") == 2
        assert (
            "Before: boundary reader" in report and "After: boundary reader" in report
        )
        assert "Permission:" in report and "'list'" in report
        assert "rule `max_findings_at_or_above`" in report
        assert (
            "[MEDIUM score=3] boundary:rbac\\_role:default:reader: "
            "node modified: rules changed, 1 grant added"
        ) in report
        assert "new node introduced" not in report
    if name == "rbac-narrowed":
        assert (
            "[LOW score=1] boundary:rbac\\_role:default:reader: "
            "node modified: rules changed, 1 grant removed"
        ) in report
        assert "grants\\_removed=1, access\\_not\\_widened" in report
        assert "Passed." in report
    if name == "iam-policy-narrowed":
        assert (
            "[LOW score=1] boundary:iam\\_policy:uploads: node modified: "
            "policy\\_sha256, policy\\_statements changed, 1 grant removed"
        ) in report
        assert "grants\\_removed=1, access\\_not\\_widened" in report
        assert "Passed." in report
    if name == "iam-policy-deny-removed":
        assert (
            "[HIGH score=6] boundary:iam\\_policy:uploads: node modified: "
            "policy\\_sha256, policy\\_statements changed, a Deny is gone, "
            "access to a datastore that it reaches may be wider\n"
        ) in report
        assert "grants\\_" not in report and "access\\_not\\_widened" not in report
        assert '"Effect": "Deny"' in report
    if name == "role-managed-admin":
        assert (
            "[HIGH score=7] identity:iam\\_role:deploy-&gt;"
            "boundary:iam\\_policy:AdministratorAccess:crosses\\_boundary: "
            "IAM role policy attachment"
        ) in report
        assert "node modified" not in report
    if name == "role-managed-full-access":
        assert (
            "[HIGH score=7] identity:iam\\_role:reports-&gt;"
            "boundary:iam\\_policy:AmazonS3FullAccess:crosses\\_boundary: "
            "IAM role policy attachment\n"
            "  - Signals: edge\\_type=crosses\\_boundary, "
            "privilege=service\\_wildcard\n"
        ) in report
    if name == "workload-privileged-role":
        assert (
            "[CRITICAL score=9] workload:lambda:deploy-&gt;"
            "identity:iam\\_role:deploy:assumes\\_identity: "
            "Lambda function assumes IAM role\n"
            "  - Signals: edge\\_type=assumes\\_identity, identity\\_assumption, "
            "privileged\\_identity, identity\\_privilege=aws\\_managed\\_admin\n"
        ) in report
    if name == "aggregated-role-binding":
        assert (
            "[HIGH score=8] identity:sa:build:ci-&gt;"
            "boundary:rbac\\_cluster\\_role:operator:crosses\\_boundary: "
            "ClusterRoleBinding grants permissions\n"
            "  - Signals: edge\\_type=crosses\\_boundary, privilege=rbac\\_secrets, "
            "aggregated\\_privilege, cluster\\_scope\n"
        ) in report
    if name == "cluster-role-narrowed":
        assert (
            "[LOW score=1] boundary:rbac\\_cluster\\_role:reader: "
            "node modified: rules changed, 1 grant removed"
        ) in report
        assert "helm.sh/chart" not in report
    if name == "cluster-role-aggregated":
        assert (
            "[MEDIUM score=3] boundary:rbac\\_cluster\\_role:reader: "
            "node modified: aggregation\\_labels, rules changed, 1 grant removed"
        ) in report
        assert (
            "- Aggregation labels: rbac.authorization.k8s.io/aggregate-to-admin=true"
        ) in report
        assert "access\\_not\\_widened" not in report
    if name == "workload-renamed":
        assert (
            "[HIGH score=7] workload:prod:db2: NetworkPolicy isolation not "
            "replaced: ingress is unrestricted, removed workload:prod:db was "
            "isolated"
        ) in report
    if name == "rbac-anonymous-admin":
        assert "[CRITICAL score=10]" in report
        assert "broad\\_subject, cluster\\_scope" in report
    if name == "network-policy-removed":
        assert (
            "workload:prod:db: NetworkPolicy isolation removed: "
            "ingress is now unrestricted"
        ) in report
        assert "Network isolation: ingress isolated, egress unrestricted" in report
    if name == "unresolved-role":
        assert "IAM policy attachment role is unresolved" in report
        assert "Workload IAM role or instance profile is unresolved" in report
    if name == "service-internal-load-balancer":
        assert "[MEDIUM score=3] endpoint:private: new node introduced" in report
        assert (
            "Exposure: private (Service type LoadBalancer with an internal scheme)"
        ) in report
        assert "exposure=private" in report
        assert "public" not in report
    if name == "datastore-declared":
        assert "[MEDIUM score=5]" in report
        assert "sensitive\\_destination" in report
    if name == "datastore-public":
        assert "[CRITICAL score=10] endpoint:public" in report
        assert "sensitive\\_destination" in report
    if name == "datastore-rule":
        assert "[HIGH score=8] boundary:app" in report
        assert "sensitive\\_destination" in report
    if name == "bucket-grant":
        assert (
            "[HIGH score=6] boundary:iam\\_policy:reports-&gt;"
            "datastore:aws\\_s3\\_bucket:ledger:writes: IAM policy allows writing\n"
            "  - Signals: edge\\_type=writes, sensitive\\_destination\n"
        ) in report
    if name == "bucket-named":
        assert (
            "[LOW score=1] boundary:iam\\_policy:reports-&gt;"
            "datastore:aws\\_s3\\_bucket:example-ledger:reads: "
            "IAM policy allows reading\n"
            "  - Signals: edge\\_type=reads, access\\_not\\_widened\n"
        ) in report
        assert "[LOW score=1] datastore:aws\\_s3\\_bucket:example-ledger" in report
        assert "Passed." in report
    if name == "datastore-retyped":
        assert "[MEDIUM score=4] workload:default:ledger" in report
        assert "datastore\\_retyped" in report
        assert "[MEDIUM score=5]" in report
        assert "sensitive\\_destination" in report
    if name == "public-name-call":
        assert "[LOW score=2] workload:default:public-holidays-api" in report
        assert "public\\_source" not in report
        assert "Passed." in report
    if name == "rule-words-in-names":
        assert (
            "[LOW score=2] workload:default:web-&gt;"
            "workload:default:ingress-nginx-controller:calls"
        ) in report
        assert "Env var EGRESS\\_PROXY points to Service" in report
        assert "network\\_exposure\\_rule" not in report
        assert "Passed." in report
    if name == "gateway-tls-route":
        assert (
            "rule `no_new_public_ingress`: Unknown ingress exposure: "
            "endpoint:ledger.example.test -&gt; workload:prod:ledger "
            "(Gateway class or address scope not established)"
        ) in report
        assert "TLSRoute ingress to port 8443; Gateway prod/edge class nginx" in report
        assert "k8s.resource\\_kind\\_unmodeled" not in report
    if name == "gateway-default-claim":
        assert (
            "rule `no_new_public_ingress`: Unknown ingress exposure: "
            "endpoint:admin.example.test -&gt; workload:prod:admin "
            "(Gateway class or address scope not established)"
        ) in report
        assert "k8s.route\\_parent\\_unmodeled" not in report
    if name == "gateway-cluster-ip":
        assert (
            "Exposure: private (Envoy Gateway Gateway Service type ClusterIP)"
        ) in report
        assert "[MEDIUM score=3] endpoint:admin.example.test: new node" in report
        assert "- Base: complete" in report and "- Head: complete" in report
        assert "public" not in report and "unknown" not in report
    if name == "gateway-route-not-allowed":
        assert "endpoint:admin.example.test" not in report
        assert "Passed." in report
        assert "- Base: complete" in report and "- Head: complete" in report
    if name == "gateway-route":
        assert (
            "rule `no_new_public_ingress`: Unknown ingress exposure: "
            "endpoint:admin.example.test -&gt; workload:prod:admin "
            "(Gateway class or address scope not established)"
        ) in report
        assert (
            "HTTPRoute ingress path /console (PathPrefix) to port 8080; "
            "Gateway prod/edge class nginx"
        ) in report
        assert "rule `require_complete_coverage`" in report
    if name == "unevaluated-policy":
        assert "rule `require_complete_coverage`" in report
        assert "Resource kind CiliumNetworkPolicy of cilium.io is not modeled" in report
        assert (
            "workload:prod:web: NetworkPolicy isolation removed: "
            "ingress is now unknown"
        ) in report
        assert "Network isolation: ingress unknown, egress unrestricted" in report
        assert "[HIGH score=7] workload:prod:web" in report
    if name == "custom-resource-kind":
        assert "rule `require_complete_coverage`" in report
        assert (
            "Resource kind NetworkPolicy of projectcalico.org is not modeled" in report
        )
    if name != "host-network":
        assert "Host network" not in report
    if name == "host-network":
        assert (
            "workload:prod:agent: NetworkPolicy isolation removed: "
            "ingress is now unknown"
        ) in report
        assert "Network isolation: ingress unknown, egress unrestricted" in report
        assert "Host network: pods share the network of their node" in report
    if name == "token-mounted":
        assert "[HIGH score=6] workload:default:web" in report
        assert "Deployment uses ServiceAccount reports" in report
    if name == "token-dropped":
        assert "Passed." in report
    if name == "statefulset-call":
        assert "[MEDIUM score=5] workload:default:web" in report
        assert "sensitive\\_destination" in report
    if name == "cronjob-identity":
        assert "[HIGH score=6] workload:default:nightly" in report
        assert "CronJob uses ServiceAccount reports" in report
    if name == "unmodeled-workload":
        assert "rule `require_complete_coverage`" in report
        assert "Resource kind Rollout is not modeled" in report
    if name == "datastore-call":
        assert "[MEDIUM score=5]" in report
        assert "sensitive\\_destination" in report
    if name == "unresolved-reference":
        assert "rule `require_complete_coverage`" in report
        assert "security group is absent or unresolved" in report
        assert "Source: main.tf (frontend)" in report


def test_coverage_required_on_both_sides_of_legacy_diff(tmp_path):
    artifact = tmp_path / "legacy.json"
    artifact.write_text(
        json.dumps(
            {
                "added_nodes": [],
                "removed_nodes": [],
                "added_edges": [],
                "removed_edges": [],
            }
        ),
        encoding="utf-8",
    )
    output = _invoke(
        "policy", "--diff", artifact, "--policy", CORPUS / "policy.yaml", expected=1
    )
    assert "Scan coverage unavailable for base" in output
    assert "Scan coverage unavailable for head" in output
