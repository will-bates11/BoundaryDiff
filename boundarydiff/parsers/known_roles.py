"""Roles that every cluster holds, and that manifests bind without declaring.

A binding to a role that is not in the scan grants something unknown, unless
the role is one of these. What cluster-admin, admin and edit grant is a
privilege flag of the risk score. The others let nobody read a Secret, run a
command in a pod, or change a workload or a role. Any other built-in role,
such as one of a controller, stays unknown.
"""

CLUSTER_ROLES = frozenset(
    {
        "admin",
        "cluster-admin",
        "edit",
        "system:auth-delegator",
        "system:basic-user",
        "system:discovery",
        "system:kube-dns",
        "system:monitoring",
        "system:public-info-viewer",
        "view",
    }
)
# (namespace, name)
ROLES = frozenset({("kube-system", "extension-apiserver-authentication-reader")})
