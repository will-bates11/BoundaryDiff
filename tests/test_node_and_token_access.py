"""Ways for a pod to gain its node or another identity, and what a cluster
says of them outside a pod: the Pod Security level of a namespace, a role
that is not in the scan, a token in a Secret, and the aws-auth ConfigMap."""

from pathlib import Path

import pytest
import yaml

from boundarydiff.diff.diff import compute_diff
from boundarydiff.diff.risk import assess_diff_risk
from boundarydiff.model.boundary import EdgeType, NodeType
from boundarydiff.parsers.cloud_identity import relate_cloud_identities
from boundarydiff.parsers.k8s import parse_k8s_manifests
from boundarydiff.parsers.terraform import parse_terraform_files
from boundarydiff.policy.policy import check_policy

EXAMPLE = Path(__file__).parents[1] / "examples" / "policy.yaml"
APP = "workload:shop:app"
CONTAINER = {"name": "c", "image": "example.invalid/app:1"}
PLACES = ["containers", "initContainers", "ephemeralContainers"]


def scan(path, *docs):
    path.mkdir(parents=True, exist_ok=True)
    (path / "a.yaml").write_text(yaml.safe_dump_all(docs), encoding="utf-8")
    return parse_k8s_manifests(str(path))


def manifest(api, kind, name, namespace="shop", **fields):
    metadata = {"name": name, **({"namespace": namespace} if namespace else {})}
    metadata.update(fields.pop("metadata", {}))
    return {"apiVersion": api, "kind": kind, "metadata": metadata, **fields}


def workload(place="containers", kind="Deployment", container=None, **pod):
    containers = {"containers": [CONTAINER]}
    containers[place] = [{**CONTAINER, **(container or {})}]
    spec = {"template": {"metadata": {"labels": {"app": "app"}}}}
    spec["template"]["spec"] = {
        **containers,
        "automountServiceAccountToken": False,
        **pod,
    }
    return manifest("apps/v1", kind, "app", spec=spec)


def node(graph, node_id=APP):
    return next((node for node in graph.nodes if node.id == node_id), None)


def access(graph):
    return (node(graph).metadata or {}).get("host_access")


def gaps(graph):
    return [(gap.code, gap.resource) for gap in graph.coverage.gaps]


def finding(base, head, item=APP):
    risk = assess_diff_risk(compute_diff(base, head), head)
    return {entry["id"]: entry for entry in risk["findings"]}.get(item)


def blocked(base, head):
    diff = compute_diff(base, head)
    return bool(check_policy(diff, str(EXAMPLE), assess_diff_risk(diff, head)))


# Fields of a pod.


@pytest.mark.parametrize("place", PLACES)
def test_host_port_is_an_entry_with_unknown_exposure(tmp_path, place):
    ports = [
        {"containerPort": 8080, "hostPort": 443},
        {"containerPort": 53, "hostPort": 53, "protocol": "UDP"},
        {"containerPort": 9090},
        {"containerPort": 9091, "hostPort": 0},
    ]
    base = scan(tmp_path / "a", workload(place))
    head = scan(tmp_path / "b", workload(place, container={"ports": ports}))

    (edge,) = head.edges
    assert (edge.from_node, edge.to_node) == ("endpoint:public", APP)
    assert edge.exposure.state.value == "unknown"
    assert edge.reason == "Deployment takes host ports 443/TCP, 53/UDP"
    assert gaps(head) == [("k8s.host_port_exposure_unknown", "app")]
    assert base.edges == [] and gaps(base) == []
    assert blocked(base, head) and not blocked(head, base)
    found = finding(base, head, f"endpoint:public->{APP}:calls")
    assert "network_exposure_rule" in found["signals"]


def test_order_of_the_host_ports_is_no_change(tmp_path):
    ports = [{"containerPort": 80, "hostPort": 8000 + number} for number in range(9)]
    graph = scan(tmp_path, workload(container={"ports": ports[::-1]}))
    names = [f"{8000 + number}/TCP" for number in range(9)]
    assert graph.edges[0].reason.endswith(f"host ports {', '.join(names)}")


@pytest.mark.parametrize("address", ["127.0.0.1", "127.8.0.1", "::1"])
def test_host_port_of_the_node_itself_is_no_entry(tmp_path, address):
    ports = [{"containerPort": 80, "hostPort": 80, "hostIP": address}]
    graph = scan(tmp_path, workload(container={"ports": ports}))
    assert graph.edges == [] and gaps(graph) == []


@pytest.mark.parametrize("address", ["0.0.0.0", "10.0.0.1", "", "node", None])
def test_host_port_of_any_other_address_is_an_entry(tmp_path, address):
    ports = [{"containerPort": 80, "hostPort": 80, "hostIP": address}]
    graph = scan(tmp_path, workload(container={"ports": ports}))
    assert len(graph.edges) == 1


ROOT = {"name": "r", "hostPath": {"path": "/"}}
LOGS = {"name": "l", "hostPath": {"path": "/var/log"}}
READ = {"name": "l", "mountPath": "/l", "readOnly": True}
WRITE = {"name": "l", "mountPath": "/l"}


@pytest.mark.parametrize(
    ("fields", "expected", "score"),
    [
        ({"container": {"securityContext": {"privileged": True}}}, "privileged", 7),
        (
            {
                "container": {
                    "securityContext": {"windowsOptions": {"hostProcess": True}}
                }
            },
            "hostProcess",
            7,
        ),
        (
            {"securityContext": {"windowsOptions": {"hostProcess": True}}},
            "hostProcess",
            7,
        ),
        (
            {
                "container": {
                    "securityContext": {"capabilities": {"add": ["CAP_SYS_ADMIN"]}}
                }
            },
            "capability SYS_ADMIN",
            7,
        ),
        (
            {"container": {"securityContext": {"capabilities": {"add": ["all"]}}}},
            "capability ALL",
            7,
        ),
        (
            {
                "container": {
                    "securityContext": {"capabilities": {"add": ["NET_ADMIN", "CHOWN"]}}
                }
            },
            "capability NET_ADMIN",
            4,
        ),
        ({"hostPID": True}, "hostPID", 4),
        ({"hostIPC": True}, "hostIPC", 4),
        ({"hostPID": "yes"}, "hostPID", 4),
        ({"volumes": [ROOT]}, "hostPath /", 7),
        ({"volumes": [LOGS]}, "hostPath /var/log", 4),
        (
            {"volumes": [LOGS], "container": {"volumeMounts": [WRITE]}},
            "hostPath /var/log",
            4,
        ),
        (
            {"volumes": [LOGS], "container": {"volumeMounts": [READ]}},
            "hostPath /var/log read-only",
            4,
        ),
        (
            {"volumes": [LOGS], "container": {"volumeMounts": [READ, WRITE]}},
            "hostPath /var/log",
            4,
        ),
    ],
)
@pytest.mark.parametrize("place", PLACES)
def test_access_to_the_node_is_recorded(tmp_path, place, fields, expected, score):
    base = scan(tmp_path / "a", workload(place))
    head = scan(tmp_path / "b", workload(place, **fields))

    assert access(base) is None
    assert access(head) == [expected]
    found = finding(base, head)
    assert found["score"] == score
    assert f"host_access_added={expected}" in found["signals"]
    assert blocked(base, head) == (score == 7)

    # A new workload scores the same, and dropping the access does not.
    assert finding(scan(tmp_path / "c"), head)["score"] == score
    assert finding(head, base)["score"] == 1 and not blocked(head, base)


@pytest.mark.parametrize(
    "fields",
    [
        {"hostPID": False},
        {"hostPID": None},
        {"container": {"securityContext": None}},
        {"container": {"securityContext": {"privileged": False}}},
        {"container": {"securityContext": {"capabilities": {"add": None}}}},
        {"container": {"securityContext": {"capabilities": {"drop": ["ALL"]}}}},
        {"securityContext": {"windowsOptions": {"hostProcess": False}}},
        {"volumes": [{"name": "e", "emptyDir": {}}]},
    ],
)
def test_ordinary_pod_records_nothing(tmp_path, fields):
    assert access(scan(tmp_path, workload(**fields))) is None


def test_mount_of_another_volume_says_nothing_of_a_host_path(tmp_path):
    volumes = [LOGS, {"name": "e", "emptyDir": {}}]
    mounts = [WRITE, {**READ, "name": "e"}]
    graph = scan(
        tmp_path / "a", workload(volumes=volumes, container={"volumeMounts": mounts})
    )
    assert access(graph) == ["hostPath /var/log"]
    mounts = [READ, {**WRITE, "name": "e"}]
    graph = scan(
        tmp_path / "b", workload(volumes=volumes, container={"volumeMounts": mounts})
    )
    assert access(graph) == ["hostPath /var/log read-only"]


def test_workloads_of_one_name_have_the_access_of_both(tmp_path):
    graph = scan(
        tmp_path, workload(hostPID=True), workload(kind="DaemonSet", hostIPC=True)
    )
    assert access(graph) == ["hostIPC", "hostPID"]


def test_access_of_a_datastore_counts_too(tmp_path):
    base = scan(tmp_path / "a", workload(container={"image": "postgres:16"}))
    head = scan(
        tmp_path / "b", workload(container={"image": "postgres:16"}, hostPID=True)
    )
    assert node(head).type == NodeType.DATASTORE
    assert "host_access_added=hostPID" in finding(base, head)["signals"]


def test_more_access_to_a_node_that_is_taken_already(tmp_path):
    held = {"container": {"securityContext": {"privileged": True}}}
    base = scan(tmp_path / "a", workload(**held))
    head = scan(tmp_path / "b", workload(hostPID=True, **held))
    assert finding(base, head)["score"] == 1


def test_mount_that_becomes_writable_is_more_access(tmp_path):
    def mounting(path, mount):
        return scan(path, workload(volumes=[LOGS], container={"volumeMounts": [mount]}))

    read, write = mounting(tmp_path / "a", READ), mounting(tmp_path / "b", WRITE)
    assert finding(read, write)["score"] == 4
    assert finding(write, read)["score"] == 1


@pytest.mark.parametrize(
    ("before", "after", "score"),
    [
        ([], "privileged", 7),
        ([], [5], 7),
        ([], {"a": 1}, 7),
        ("privileged", ["hostPID"], 4),
        ([5], ["hostPID"], 4),
    ],
)
def test_malformed_record_hides_no_access(tmp_path, before, after, score):
    base, head = scan(tmp_path / "a", workload()), scan(tmp_path / "b", workload())
    node(base).metadata["host_access"] = before
    node(head).metadata["host_access"] = after
    assert finding(base, head)["score"] == score


# Pod Security.

LEVEL = "pod-security.kubernetes.io/enforce"
SHOP = "boundary:namespace:shop"


def level(path, value, *docs):
    labels = {} if value is None else {LEVEL: value}
    metadata = {"labels": {"team": "a", **labels}}
    return scan(
        path, manifest("v1", "Namespace", "shop", None, metadata=metadata), *docs
    )


@pytest.mark.parametrize(
    ("before", "after", "score"),
    [
        ("restricted", "privileged", 7),
        ("baseline", "privileged", 7),
        ("restricted", None, 7),
        ("restricted", "strict", 7),
        ("restricted", "baseline", 4),
        ("baseline", "restricted", 1),
        (None, "privileged", 1),
        (None, "baseline", 1),
        ("privileged", None, 1),
        ("strict", "privileged", 7),
    ],
)
def test_enforced_pod_security_level(tmp_path, before, after, score):
    base, head = level(tmp_path / "a", before), level(tmp_path / "b", after)
    assert node(head, SHOP).type == NodeType.BOUNDARY
    assert (node(head, SHOP).metadata or {}).get("pod_security") == after
    found = finding(base, head, SHOP)
    assert found["score"] == score
    assert ("pod_security_lowered" in found["signals"]) == (score > 1)
    assert blocked(base, head) == (score == 7)


@pytest.mark.parametrize("value", [None, "restricted", "privileged"])
def test_new_namespace_is_a_low_finding(tmp_path, value):
    head = level(tmp_path / "b", value)
    assert finding(scan(tmp_path / "a"), head, SHOP)["score"] == 1


def test_other_label_of_a_namespace_is_no_change(tmp_path):
    base = level(tmp_path / "a", "restricted")
    labels = {LEVEL: "restricted", "team": "b"}
    head = scan(
        tmp_path / "b",
        manifest("v1", "Namespace", "shop", None, metadata={"labels": labels}),
    )
    assert finding(base, head, SHOP) is None


def test_namespace_is_a_node_of_its_environment(tmp_path):
    level(tmp_path, "baseline")
    graph = parse_k8s_manifests(str(tmp_path), environment="dev")
    assert [item.id for item in graph.nodes] == ["boundary:namespace:dev/shop"]


# Roles that the scan does not hold.


def binding(role, kind="ClusterRoleBinding", role_kind="ClusterRole", subjects=None):
    subject = {"kind": "ServiceAccount", "name": "ci", "namespace": "build"}
    return manifest(
        "rbac.authorization.k8s.io/v1",
        kind,
        "bind",
        None if kind == "ClusterRoleBinding" else "kube-system",
        roleRef={"kind": role_kind, "name": role},
        subjects=[subject] if subjects is None else subjects,
    )


UNRESOLVED = [("k8s.role_unresolved", "bind")]


@pytest.mark.parametrize("kind", ["ClusterRoleBinding", "RoleBinding"])
@pytest.mark.parametrize(
    "role",
    ["system:controller:clusterrole-aggregation-controller", "operator", "system:node"],
)
def test_binding_to_a_role_outside_the_scan_is_a_gap(tmp_path, kind, role):
    graph = scan(tmp_path, binding(role, kind))
    assert gaps(graph) == UNRESOLVED
    assert role in graph.coverage.gaps[0].message


@pytest.mark.parametrize("kind", ["ClusterRoleBinding", "RoleBinding"])
@pytest.mark.parametrize(
    "role",
    ["cluster-admin", "admin", "edit", "view", "system:auth-delegator"],
)
def test_role_that_every_cluster_has_is_no_gap(tmp_path, kind, role):
    assert gaps(scan(tmp_path, binding(role, kind))) == []


def test_role_of_a_namespace_outside_the_scan(tmp_path):
    named = binding("view", "RoleBinding", "Role")
    assert gaps(scan(tmp_path / "a", named)) == UNRESOLVED
    known = binding("extension-apiserver-authentication-reader", "RoleBinding", "Role")
    assert gaps(scan(tmp_path / "b", known)) == []
    # That one is of kube-system alone.
    known["metadata"]["namespace"] = "shop"
    assert gaps(scan(tmp_path / "c", known)) == UNRESOLVED


def test_role_that_the_scan_holds_is_no_gap(tmp_path):
    role = manifest("rbac.authorization.k8s.io/v1", "ClusterRole", "x", None, rules=[])
    own = manifest("rbac.authorization.k8s.io/v1", "Role", "x", "kube-system", rules=[])
    assert gaps(scan(tmp_path / "a", role, binding("x"))) == []
    assert gaps(scan(tmp_path / "b", own, binding("x", "RoleBinding", "Role"))) == []
    # A Role is no ClusterRole of its name, nor the other way round.
    assert gaps(scan(tmp_path / "c", own, binding("x", "RoleBinding"))) == UNRESOLVED
    named = binding("x", "RoleBinding", "Role")
    assert gaps(scan(tmp_path / "d", role, named)) == UNRESOLVED


def test_account_without_a_namespace_in_a_cluster_wide_binding(tmp_path):
    named = binding("view", subjects=[{"kind": "ServiceAccount", "name": "ci"}])
    named["metadata"]["namespace"] = "ignored"
    assert [edge.from_node for edge in scan(tmp_path, named).edges] == [
        "identity:sa:default:ci"
    ]


def test_binding_that_grants_to_nobody_is_no_gap(tmp_path):
    assert gaps(scan(tmp_path, binding("operator", subjects=[]))) == []


# Tokens in a Secret.

BOSS = "identity:sa:shop:boss"
CANARY = "c2VjcmV0LWNhbmFyeQ"


def token(name="boss-token", account="boss", namespace="shop", kind=None, **fields):
    return manifest(
        "v1",
        "Secret",
        name,
        namespace,
        type=kind or "kubernetes.io/service-account-token",
        metadata={"annotations": {"kubernetes.io/service-account.name": account}},
        data={"token": CANARY},
        **fields,
    )


ADMIN = binding(
    "cluster-admin",
    subjects=[{"kind": "ServiceAccount", "name": "boss", "namespace": "shop"}],
)
NAMED = {"name": "boss-token"}


@pytest.mark.parametrize("place", PLACES)
@pytest.mark.parametrize(
    "fields",
    [
        {"volumes": [{"name": "t", "secret": {"secretName": "boss-token"}}]},
        {"volumes": [{"name": "t", "projected": {"sources": [{"secret": NAMED}]}}]},
        {
            "container": {
                "env": [
                    {"name": "T", "valueFrom": {"secretKeyRef": {**NAMED, "key": "t"}}}
                ]
            }
        },
        {"container": {"envFrom": [{"secretRef": NAMED}]}},
    ],
)
def test_token_of_another_account_is_its_identity(tmp_path, place, fields):
    base = scan(tmp_path / "a", workload(place), token(), ADMIN)
    head = scan(tmp_path / "b", workload(place, **fields), token(), ADMIN)

    (edge,) = [edge for edge in head.edges if edge.from_node == APP]
    assert (edge.to_node, edge.type) == (BOSS, EdgeType.ASSUMES_IDENTITY)
    assert edge.reason == "Deployment reads the token of ServiceAccount boss"
    assert finding(base, head, f"{APP}->{BOSS}:assumes_identity")["score"] == 9
    assert blocked(base, head) and not blocked(head, base)
    assert gaps(head) == []


@pytest.mark.parametrize(
    "secret",
    [
        token(kind="Opaque"),
        token(namespace="other"),
        token(name="other"),
        token(account=None),
        token(account=""),
        token(account=5),
        {**token(), "apiVersion": "example.com/v1"},
        {**token(), "metadata": None},
        {**token(), "metadata": {"name": ["boss-token"], "namespace": "shop"}},
    ],
)
def test_secret_that_gives_no_token_to_the_pod(tmp_path, secret):
    volumes = [{"name": "t", "secret": {"secretName": "boss-token"}}]
    graph = scan(tmp_path, workload(volumes=volumes), secret)
    assert graph.edges == []


def test_content_of_a_secret_is_written_nowhere(tmp_path):
    volumes = [{"name": "t", "secret": {"secretName": "boss-token"}}]
    graph = scan(tmp_path, workload(volumes=volumes), token(stringData={"t": CANARY}))
    assert CANARY not in repr(graph)


def test_secret_is_an_input_only_when_it_holds_a_token(tmp_path):
    for name, secret in (("a", token(kind="Opaque")), ("b", token())):
        (tmp_path / f"{name}.yaml").write_text(yaml.safe_dump(secret), encoding="utf-8")
    graph = parse_k8s_manifests(str(tmp_path))
    assert [Path(name).name for name in graph.coverage.inputs] == ["b.yaml"]


# The aws-auth ConfigMap.

ROLE = "identity:iam_role:ci"
MASTERS = "identity:group:system:masters"
ARN = "arn:aws:iam::111122223333:role/path/ci"


def aws_auth(name="aws-auth", namespace="kube-system", **data):
    data = {
        key: value if isinstance(value, str) else yaml.safe_dump(value)
        for key, value in data.items()
    }
    return manifest("v1", "ConfigMap", name, namespace, data=data)


def role(groups, arn=ARN, **fields):
    return {"rolearn": arn, "username": "ci", "groups": groups, **fields}


def test_role_that_joins_the_masters_is_reported(tmp_path):
    base = scan(tmp_path / "a", aws_auth(mapRoles=[role(["viewers"])]))
    head = scan(tmp_path / "b", aws_auth(mapRoles=[role(["system:masters"])]))

    (edge,) = head.edges
    assert (edge.from_node, edge.to_node) == (ROLE, MASTERS)
    assert edge.type == EdgeType.ASSUMES_IDENTITY
    assert edge.reason == "ConfigMap aws-auth maps the IAM role to the group"
    found = finding(base, head, f"{ROLE}->{MASTERS}:assumes_identity")
    assert found["score"] == 9
    assert "identity_privilege=rbac_builtin_admin" in found["signals"]
    assert blocked(base, head)
    assert gaps(base) == gaps(head) == []


def test_user_and_name_of_a_mapping(tmp_path):
    user = {
        "userarn": "arn:aws:iam::111122223333:user/team/ops",
        "username": "ops",
        "groups": ["admins"],
    }
    named = binding("view", subjects=[{"kind": "User", "name": "ops"}])
    graph = scan(tmp_path, aws_auth(mapUsers=[user]), named)
    assert {
        (edge.from_node, edge.to_node, edge.reason)
        for edge in graph.edges
        if edge.type == EdgeType.ASSUMES_IDENTITY
    } == {
        (
            "identity:iam_user:ops",
            "identity:group:admins",
            "ConfigMap aws-auth maps the IAM user to the group",
        ),
        (
            "identity:iam_user:ops",
            "identity:user:ops",
            "ConfigMap aws-auth maps the IAM user to the user",
        ),
    }
    # A user that no binding names has no grant of its own.
    alone = scan(tmp_path / "b", aws_auth(mapUsers=[user]))
    assert [edge.to_node for edge in alone.edges] == ["identity:group:admins"]


def test_role_is_that_of_the_terraform_scan(tmp_path):
    (tmp_path / "main.tf").write_text(
        'resource "aws_iam_role" "deploy" {\n  name = "ci"\n'
        "  assume_role_policy = jsonencode({ Statement = [] })\n}\n",
        encoding="utf-8",
    )
    kubernetes = scan(tmp_path / "k", aws_auth(mapRoles=[role(["system:masters"])]))
    terraform = parse_terraform_files(str(tmp_path))
    merged = relate_cloud_identities(kubernetes, terraform)
    declared = next(
        item.id for item in terraform.nodes if (item.metadata or {}).get("role_name")
    )
    (edge,) = [
        edge for graph in merged for edge in graph.edges if edge.to_node == MASTERS
    ]
    assert edge.from_node == declared
    assert ROLE not in {item.id for graph in merged for item in graph.nodes}


@pytest.mark.parametrize(
    "value",
    [
        "- [",
        "a: b",
        "text",
        "- text",
        "- rolearn: 5\n  groups: [a]",
        "- groups: [a]",
        "- rolearn: arn:aws:iam::1:user/ci\n  groups: [a]",
        f"- rolearn: {ARN}\n  groups: a",
        f"- rolearn: {ARN}\n  groups: [5]",
        f"- rolearn: {ARN}\n  groups: ['{{{{ .Values.group }}}}']",
        "- rolearn: '{{ .Values.arn }}'\n  groups: [a]",
        "- &a [*a]",
        "[" * 5000,
    ],
)
def test_mapping_that_cannot_be_read_is_a_gap(tmp_path, value):
    graph = scan(tmp_path, aws_auth(mapRoles=value))
    assert graph.edges == []
    assert gaps(graph) == [("k8s.aws_auth_unresolved", "aws-auth")]


@pytest.mark.parametrize("data", [None, [], "x"])
def test_config_map_without_a_mapping(tmp_path, data):
    config = {**aws_auth(), "data": data}
    graph = scan(tmp_path, config)
    assert graph.edges == []
    expected = [] if data is None else [("k8s.aws_auth_unresolved", "aws-auth")]
    assert gaps(graph) == expected


def test_mapping_of_an_environment(tmp_path):
    user = {"userarn": "arn:aws:iam::1:user/ops", "groups": ["system:masters"]}
    masters = "identity:group:dev/system:masters"
    base = parse_k8s_manifests(str(tmp_path), environment="dev")
    scan(tmp_path, aws_auth(mapUsers=[user]))
    head = parse_k8s_manifests(str(tmp_path), environment="dev")
    # The IAM user is one identity whichever cluster it is let into.
    found = finding(base, head, f"identity:iam_user:ops->{masters}:assumes_identity")
    assert found["score"] == 9


def test_mapping_that_is_no_list_is_one_gap(tmp_path):
    graph = scan(tmp_path, aws_auth(mapRoles="{a: 1, b: 2}"))
    assert len(gaps(graph)) == 1


def test_mapping_beside_one_that_cannot_be_read(tmp_path):
    graph = scan(tmp_path, aws_auth(mapRoles=[role(["a"]), "x"], mapUsers="- ["))
    assert [edge.to_node for edge in graph.edges] == ["identity:group:a"]
    assert len(gaps(graph)) == 2


@pytest.mark.parametrize("groups", [None, []])
def test_mapping_without_a_group(tmp_path, groups):
    graph = scan(tmp_path, aws_auth(mapRoles=[role(groups)], mapUsers=""))
    assert graph.edges == [] and gaps(graph) == []


@pytest.mark.parametrize("place", [{"name": "aws-auth-2"}, {"namespace": "default"}])
def test_other_config_map_is_not_read(tmp_path, place):
    graph = scan(tmp_path, aws_auth(mapRoles="- [", **place))
    assert graph.nodes == [] and gaps(graph) == []
    assert graph.coverage.inputs == ()


def test_role_of_a_node_keeps_its_groups(tmp_path):
    groups = ["system:bootstrappers", "system:nodes"]
    name = "system:node:{{EC2PrivateDNSName}}"
    graph = scan(tmp_path, aws_auth(mapRoles=[role(groups, username=name)]))
    assert len(graph.edges) == 2 and gaps(graph) == []
