"""What the spec of a pod gives it besides its own containers: its node, a
port of the node, and the Secrets that it reads."""

from ipaddress import ip_address
from typing import Any

from boundarydiff.parsers.route_restrictions import items, mapping

# Every list of containers in a pod spec. Each can call a Service. Only the
# first decides what the workload is: an init or ephemeral container that
# runs the image of a datastore is its client, a migration or a shell.
CONTAINER_LISTS = ("containers", "initContainers", "ephemeralContainers")
# Capabilities that a container has by default, or can add under the baseline
# level of the Pod Security Standards.
BASELINE_CAPABILITIES = frozenset(
    {
        "AUDIT_WRITE",
        "CHOWN",
        "DAC_OVERRIDE",
        "FOWNER",
        "FSETID",
        "KILL",
        "MKNOD",
        "NET_BIND_SERVICE",
        "SETFCAP",
        "SETGID",
        "SETPCAP",
        "SETUID",
        "SYS_CHROOT",
    }
)
HOST_NAMESPACES = ("hostIPC", "hostPID")
READ_ONLY = " read-only"


def all_containers(pod_spec: dict) -> list:
    return [
        container
        for field in CONTAINER_LISTS
        for container in pod_spec.get(field) or []
    ]


def _is_set(value: Any) -> bool:
    """Anything but false counts as set, so a value that is not a boolean
    does not pass as isolation."""
    return value not in (None, False)


def host_access(pod_spec: dict) -> set[str]:
    """The ways in which a pod reaches past its containers into its node.

    The host network is not among them. It has a record of its own, because
    what it changes is how a NetworkPolicy applies.
    """
    found = {field for field in HOST_NAMESPACES if _is_set(pod_spec.get(field))}
    containers = [mapping(container) for container in all_containers(pod_spec)]
    contexts = [
        mapping(holder.get("securityContext")) for holder in (pod_spec, *containers)
    ]
    for context in contexts:
        # Only a container has these, and a pod with one is refused.
        if _is_set(context.get("privileged")):
            found.add("privileged")
        if _is_set(mapping(context.get("windowsOptions")).get("hostProcess")):
            found.add("hostProcess")
        for capability in items(mapping(context.get("capabilities")).get("add")):
            name = str(capability).upper().removeprefix("CAP_")
            if name not in BASELINE_CAPABILITIES:
                found.add(f"capability {name}")
    mounts = [
        mapping(mount)
        for container in containers
        for mount in items(container.get("volumeMounts"))
    ]
    for volume in map(mapping, items(pod_spec.get("volumes"))):
        if volume.get("hostPath") is None:
            continue
        modes = [
            mount.get("readOnly") is True
            for mount in mounts
            if mount.get("name") == volume.get("name")
        ]
        path = mapping(volume["hostPath"]).get("path")
        found.add(f"hostPath {path}{READ_ONLY if modes and all(modes) else ''}")
    return found


def _is_loopback(address: Any) -> bool:
    try:
        return ip_address(address).is_loopback
    except ValueError:
        return False


def host_ports(pod_spec: dict) -> list[str]:
    """The ports of the node that a pod takes and that others can reach."""
    found = {
        f"{port['hostPort']}/{port.get('protocol') or 'TCP'}"
        for container in map(mapping, all_containers(pod_spec))
        for port in map(mapping, items(container.get("ports")))
        if port.get("hostPort") and not _is_loopback(port.get("hostIP"))
    }
    return sorted(found)


def read_secrets(pod_spec: dict) -> set[str]:
    """The names of the Secrets that a pod mounts or has in its environment."""
    refs: list[Any] = []
    for volume in map(mapping, items(pod_spec.get("volumes"))):
        refs.append(mapping(volume.get("secret")).get("secretName"))
        for source in items(mapping(volume.get("projected")).get("sources")):
            refs.append(mapping(mapping(source).get("secret")).get("name"))
    for container in map(mapping, all_containers(pod_spec)):
        for entry in map(mapping, items(container.get("env"))):
            source = mapping(entry.get("valueFrom"))
            refs.append(mapping(source.get("secretKeyRef")).get("name"))
        for entry in map(mapping, items(container.get("envFrom"))):
            refs.append(mapping(entry.get("secretRef")).get("name"))
    return {ref for ref in refs if isinstance(ref, str) and ref}


TOKEN_TYPE = "kubernetes.io/service-account-token"
TOKEN_ACCOUNT = "kubernetes.io/service-account.name"


def token_secret(doc: dict) -> tuple[tuple[str, str], str] | None:
    """The namespace and the name of a Secret that holds the token of a
    service account, and the name of that account. None for any other Secret.

    The data of a Secret is never looked at, and its shape is not judged.
    """
    metadata = doc.get("metadata")
    if doc.get("type") != TOKEN_TYPE or not isinstance(metadata, dict):
        return None
    annotations = metadata.get("annotations")
    account = annotations.get(TOKEN_ACCOUNT) if isinstance(annotations, dict) else None
    held = (metadata.get("namespace", "default"), metadata.get("name"))
    if not all(isinstance(part, str) and part for part in (*held, account)):
        return None
    return held, account
