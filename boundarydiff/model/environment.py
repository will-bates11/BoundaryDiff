"""Kubernetes environments of one scan, and the node IDs of their resources.

An environment is a directory that is scanned as a cluster of its own. Its
directory stands in front of the namespace of a namespaced resource and in
front of the name of any other, so that the same resource of two environments
is two nodes:

    workload:overlays/prod/shop:web
    boundary:rbac_cluster_role:overlays/prod/admin

No namespace and no name of a namespaced or cluster-scoped resource holds a
slash in a cluster, so the last slash of that part ends the environment.
"""

from collections.abc import Iterable

OPTION = "--kubernetes-environment"
# What stands for the same thing in every environment: the internet, the
# network around a cluster, any peer of a NetworkPolicy, and a block of
# addresses.
SHARED_IDS = frozenset({"endpoint:public", "endpoint:private", "endpoint:network:any"})
SHARED_PREFIX = "endpoint:cidr:"
# A cloud identity that an annotation of a service account or the aws-auth
# ConfigMap names. It is one identity whichever environment names it.
IAM_ROLE_PREFIX = "identity:iam_role:"
IAM_USER_PREFIX = "identity:iam_user:"
GOOGLE_ACCOUNT_PREFIX = "identity:gcp_service_account:"
AZURE_IDENTITY_PREFIX = "identity:azure_identity:"
SHARED_PREFIXES = (
    SHARED_PREFIX,
    IAM_ROLE_PREFIX,
    IAM_USER_PREFIX,
    GOOGLE_ACCOUNT_PREFIX,
    AZURE_IDENTITY_PREFIX,
)
# Every form of node ID that a Kubernetes scan writes, by what comes before
# the namespace or the name.
KUBERNETES_PREFIXES = (
    "workload:",
    "identity:sa:",
    "identity:user:",
    "identity:group:",
    "boundary:rbac_role:",
    "boundary:rbac_cluster_role:",
    "boundary:namespace:",
    # A network policy that selects no workload of the scan.
    "boundary:network_policy:",
    "boundary:cluster_network_policy:",
    # A policy or an entry of another project that is not read.
    "boundary:unevaluated_policy:",
    "endpoint:unread:",
    # The pods that a network policy names and the scan does not hold.
    "endpoint:namespace:",
    "endpoint:pods:",
    "endpoint:gateway:",
    "endpoint:listener_set:",
    "endpoint:",
)


def _named(value: str) -> str:
    root = value.removesuffix("/")
    parts = root.split("/")
    if (
        any(part in ("", ".", "..") for part in parts)
        # A colon ends the namespace in a node ID, and is a drive on Windows.
        or any(char in root for char in "\\:*?")
        or root != root.strip()
        or not root.isprintable()
    ):
        raise ValueError(
            f"{OPTION} {value!r}: expected a directory below the scan root, "
            "with / between its parts"
        )
    return root


def named_environments(values: Iterable[str]) -> tuple[str, ...]:
    """The environments that an option names, once each and in order.

    A directory is named from the scan root down and never leaves it. One
    environment cannot hold another: a resource would belong to both.
    """
    roots = tuple(sorted({_named(value) for value in values}))
    for outer in roots:
        for inner in roots:
            if inner.startswith(outer + "/"):
                raise ValueError(
                    f"{OPTION} {inner!r} is inside {outer!r}: one environment "
                    "cannot hold another"
                )
    return roots


def environment_of(relative: str, roots: Iterable[str]) -> str | None:
    """The environment that holds a file of the scan, and None outside all."""
    for root in roots:
        if relative.startswith(root + "/"):
            return root
    return None


def is_shared(node_id: str) -> bool:
    """Whether a Kubernetes node is one node for every environment."""
    return node_id in SHARED_IDS or node_id.startswith(SHARED_PREFIXES)


def scoped_id(node_id: str, root: str) -> str:
    """The ID of a Kubernetes node as a resource of one environment.

    An ID of a form that is not listed here is refused. Left as it is, it
    would be shared between the environments without anyone deciding so.
    """
    if is_shared(node_id):
        return node_id
    for prefix in KUBERNETES_PREFIXES:
        if node_id.startswith(prefix):
            return f"{prefix}{root}/{node_id[len(prefix) :]}"
    raise ValueError(f"{node_id!r} is not a Kubernetes node ID")


def split_environment(scoped: str) -> tuple[str, str]:
    """The environment in front of a namespace or a name, and what follows.

    The environment keeps its slash and is empty outside an environment. A
    scan cannot tell a name that holds a slash from one in an environment. No
    cluster accepts such a namespace, service account, Role or ClusterRole,
    and a user or group of that kind is read as the name behind the slash.
    """
    root, slash, name = scoped.rpartition("/")
    return root + slash, name
