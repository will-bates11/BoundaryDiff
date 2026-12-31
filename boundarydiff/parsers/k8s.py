import datetime
from collections import Counter
from dataclasses import replace
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Tuple
from urllib.parse import urlparse

import yaml

from boundarydiff.diff.diff import edge_key
from boundarydiff.model.boundary import (
    BoundaryGraph,
    Edge,
    EdgeType,
    Evidence,
    Exposure,
    ExposureState,
    NetworkRule,
    Node,
    NodeType,
)
from boundarydiff.model.coverage import CoverageGap, ScanCoverage
from boundarydiff.model.environment import scoped_id
from boundarydiff.parsers import aws_auth, known_roles
from boundarydiff.parsers.alb_ingress import CONTROLLER as ALB_CONTROLLER
from boundarydiff.parsers.alb_ingress import (
    PARAMETERS,
    PARAMETERS_GROUP,
    authentication,
    class_parameters,
    load_balancer,
)
from boundarydiff.parsers.cloud_identity import UNRESOLVED as IDENTITY_UNRESOLVED
from boundarydiff.parsers.cloud_identity import named_identities
from boundarydiff.parsers.cluster_network_policy import GROUP as CLUSTER_POLICY_GROUP
from boundarydiff.parsers.cluster_network_policy import (
    VERSIONS as CLUSTER_POLICY_VERSIONS,
)
from boundarydiff.parsers.cluster_network_policy import evaluate_cluster_policies
from boundarydiff.parsers.gateway_api import (
    AWS_CONFIGURATION,
    AWS_GROUP,
    CONFIG_MAP,
    EXPOSURE_UNKNOWN,
    GATEWAY_GROUP,
    ISTIO_CLASS_DEFAULTS,
    ROUTE_KINDS,
    SERVICE_SETTINGS,
    GatewayResources,
    class_member,
    config_map_settings,
    gateway_config_map,
    gateway_nodes,
    named_gateway_classes,
    route_graph,
    service_settings,
)
from boundarydiff.parsers.json_manifests import (
    JSON_SUFFIX,
    MANIFEST_SUFFIXES,
    json_resources,
    manifest_files,
)
from boundarydiff.parsers.limits import TooManyRelationships
from boundarydiff.parsers.manifest_fields import drop_nulls, name_generated
from boundarydiff.parsers.manifest_yaml import AliasesTooLarge, ManifestLoader
from boundarydiff.parsers.network_policy import (
    OutsidePeers,
    Workload,
    behind_service,
    bounded_record,
    check_shape,
    isolation_states,
    network_policy_graph,
    policy_peers,
    sorted_records,
)
from boundarydiff.parsers.other_projects import (
    ENTRY_GROUPS,
    ENTRY_PREFIX,
    POLICY_PREFIX,
    RESTRICTING_KINDS,
    ROUTE,
    content_digest,
    delegates_of,
    named_delegates,
    record_id,
    route_entry,
    virtual_service_entry,
)
from boundarydiff.parsers.plain import plain
from boundarydiff.parsers.pod_access import (
    all_containers,
    host_access,
    host_ports,
    read_secrets,
    token_secret,
)
from boundarydiff.parsers.rbac_aggregation import (
    aggregation_metadata,
    named_label_keys,
    selector_keys,
)
from boundarydiff.parsers.service_backends import ServiceBackends, service_record
from boundarydiff.parsers.service_exposure import PROVIDERS, service_exposure
from boundarydiff.parsers.source import (
    NO_EXCLUSIONS,
    PathExclusions,
    source_file,
)
from boundarydiff.parsers.source_ranges import UNREAD


def _service_candidates(value: str, namespace: str) -> List[Tuple[str, str]]:
    """Return (Service name, namespace) pairs an env value may refer to."""
    value = (value or "").strip()
    if not value:
        return []

    candidates = [(value, namespace)]

    # Support env values like "http://backend-svc" and
    # "backend-svc.other.svc.cluster.local". Most env values are not URLs, and
    # urlparse rejects some of them (for example a JSON array), so a value that
    # does not parse simply names no Service.
    try:
        host = urlparse(value if "://" in value else f"//{value}").hostname
    except ValueError:
        host = None
    if host:
        labels = host.split(".")
        if len(labels) == 1:
            candidates.append((host, namespace))
        elif len(labels) == 2 or labels[2] == "svc":
            # Cluster DNS puts the namespace second: <service>.<namespace>[.svc...].
            candidates.append((labels[0], labels[1]))

    return list(dict.fromkeys(candidates))


def _name(value: Any) -> str:
    """A node name as text.

    YAML reads an unquoted date or number where Kubernetes expects text, such
    as an Ingress host of 2001-01-01. The name is written the way the node ID
    already spells it. Anything that is not a single value is malformed.
    """
    if isinstance(value, str):
        return value
    if isinstance(value, (bool, int, float, datetime.date)):
        return str(value)
    raise TypeError("expected a name")


def _add_node(
    nodes_by_id: Dict[str, Node],
    node_id: str,
    node_type: NodeType,
    name: Any,
    metadata: Dict[str, Any] = None,
    evidence: Evidence | None = None,
) -> None:
    name = _name(name)
    if node_id not in nodes_by_id:
        nodes_by_id[node_id] = Node(
            id=node_id, type=node_type, name=name, metadata=metadata or {}
        )
    if evidence is not None and evidence not in nodes_by_id[node_id].evidence:
        nodes_by_id[node_id].evidence.append(evidence)


# Images that run a datastore. Compared with the last path component of an
# image reference, so the registry and organization do not matter and an
# exporter, client or proxy image does not match. A message broker is one,
# as it is in Terraform: it holds the messages of its clients.
DATASTORE_IMAGES = frozenset(
    {
        "activemq",
        "activemq-artemis",
        "activemq-classic",
        "cassandra",
        "clickhouse-server",
        "cockroach",
        "couchdb",
        "cp-kafka",
        "cp-server",
        "elasticsearch",
        "etcd",
        "influxdb",
        "kafka",
        "kafka-native",
        "keydb",
        "mariadb",
        "memcached",
        "minio",
        "mongo",
        "mongodb",
        "mysql",
        "neo4j",
        "opensearch",
        "percona",
        "postgis",
        "postgres",
        "postgresql",
        "pulsar",
        "pulsar-all",
        "rabbitmq",
        "redis",
        "redpanda",
        "scylla",
        "timescaledb",
        "valkey",
    }
)


# Declares a workload or a Service a datastore, or not one, on the resource
# itself. A name or an image is a convention. This is what the owner says.
DATASTORE_ANNOTATION = "boundarydiff/datastore"


def _declared_datastore(
    doc: dict, file_path: str, name: str, gaps: list[CoverageGap]
) -> bool | None:
    """What the annotation of a resource declares, if it declares anything."""
    annotations = (doc.get("metadata") or {}).get("annotations") or {}
    value = annotations.get(DATASTORE_ANNOTATION)
    if value is None:
        return None
    declared = str(value).strip().lower()
    if declared in ("true", "false"):
        return declared == "true"
    # A misspelled declaration must not pass as none at all.
    gaps.append(
        CoverageGap(
            "k8s.datastore_annotation_invalid",
            file_path,
            name,
            f"Annotation {DATASTORE_ANNOTATION} is not true or false",
        )
    )
    return None


def _runs_datastore(containers: Any) -> bool:
    for container in containers if isinstance(containers, list) else []:
        image = container.get("image") if isinstance(container, dict) else None
        if not isinstance(image, str):
            continue
        repository = image.split("@", 1)[0].rsplit("/", 1)[-1].split(":", 1)[0]
        if repository.strip().lower() in DATASTORE_IMAGES:
            return True
    return False


# Where each kind that runs pods keeps its pod template, as the keys below
# spec that lead to the mapping holding it. A bare Pod is its own template.
POD_TEMPLATES: dict[str, tuple[str, ...]] = {
    "CronJob": ("jobTemplate", "spec"),
    "DaemonSet": (),
    "Deployment": (),
    "Job": (),
    "Pod": (),
    "ReplicaSet": (),
    "ReplicationController": (),
    "StatefulSet": (),
}

# These run to completion, and commonly run the client of a datastore from
# the image of that datastore: a backup with pg_dump, a migration with psql.
# The image therefore says nothing here, and only a declaration types them.
RUN_TO_COMPLETION_KINDS = frozenset({"CronJob", "Job"})

# Kinds of other projects that carry a pod template. They are not read, and
# a scan that holds one says so instead of passing as complete.
THIRD_PARTY_WORKLOAD_KINDS = frozenset(
    {"CloneSet", "DeploymentConfig", "Rollout", "ScaledJob"}
)

# Knative names its kinds like built-in or generic ones, so they are told
# apart by API group. A Route is its way in to a Service.
KNATIVE_SERVING_GROUP = "serving.knative.dev"
KNATIVE_SERVING_KINDS = frozenset({"Configuration", "Revision", "Route", "Service"})

# Kinds of other projects that publish a Service and that the scan does not
# read: Istio, Traefik, Contour, the NGINX, APISIX, and Kong ingress
# controllers, Skipper, Emissary, Knative, the AWS Load Balancer Controller,
# and GKE. The second set has names too general to match in any group.
EXPOSURE_KINDS = frozenset(
    {
        "ApisixRoute",
        "DomainMapping",
        "HTTPProxy",
        "IngressRoute",
        "IngressRouteTCP",
        "IngressRouteUDP",
        "MultiClusterIngress",
        "RouteGroup",
        "TCPIngress",
        "TCPMapping",
        "TargetGroupBinding",
        "TransportServer",
        "UDPIngress",
        "VirtualServer",
        "VirtualService",
    }
)
# Kinds that only configure a resource the scan reads. One of another group
# is a kind of another project of the same name: it is no way in, so it is
# not read and is no gap.
PARAMETER_KINDS = frozenset({AWS_CONFIGURATION, *SERVICE_SETTINGS})
GROUPED_EXPOSURE_KINDS = {
    "Mapping": frozenset({"getambassador.io"}),
    "Route": frozenset({"route.openshift.io"}),
}

# Policies that decide which traffic a pod accepts and that the scan does not
# evaluate. An AdminNetworkPolicy is decided before any NetworkPolicy, and the
# policies of Cilium, Calico, and Antrea can allow what a NetworkPolicy would
# drop, so a workload in their reach is not known to be isolated. The first
# set is cluster-scoped. A NetworkPolicy of a group that does not serve the
# built-in kind is one of the namespaced ones.
CLUSTER_POLICY_KINDS = frozenset(
    {
        "AdminNetworkPolicy",
        "BaselineAdminNetworkPolicy",
        "CiliumClusterwideNetworkPolicy",
        "ClusterNetworkPolicy",
        "GlobalNetworkPolicy",
    }
)
NAMESPACED_POLICY_KINDS = frozenset({"CiliumNetworkPolicy", "NetworkPolicy"})
# A policy for the networks of a pod besides that of the cluster. It says
# nothing about the isolation that a NetworkPolicy gives.
OTHER_NETWORK_POLICY = "MultiNetworkPolicy"

# The API groups that serve, or have served, each kind the scan reads. The
# core group has no name. A resource of the same kind in another group is a
# different resource with its own fields: a Calico NetworkPolicy, a Knative
# Service, a Role of an operator.
CORE_GROUP = ""
_CORE = frozenset({CORE_GROUP})
_APPS = frozenset({"apps"})
_APPS_OR_EXTENSIONS = frozenset({"apps", "extensions"})
_BATCH = frozenset({"batch"})
_NETWORKING = frozenset({"networking.k8s.io"})
_NETWORKING_OR_EXTENSIONS = frozenset({"networking.k8s.io", "extensions"})
_RBAC = frozenset({"rbac.authorization.k8s.io"})
_GATEWAY = frozenset({GATEWAY_GROUP})
KIND_GROUPS: dict[str, frozenset[str]] = {
    "Gateway": _GATEWAY,
    **dict.fromkeys(ROUTE_KINDS, _GATEWAY),
    "Endpoints": _CORE,
    "EndpointSlice": frozenset({"discovery.k8s.io"}),
    "GatewayClass": _GATEWAY,
    "ListenerSet": _GATEWAY,
    "ReferenceGrant": _GATEWAY,
    AWS_CONFIGURATION: frozenset({AWS_GROUP}),
    **{kind: frozenset({group}) for kind, group in SERVICE_SETTINGS.items()},
    "ClusterRole": _RBAC,
    "ClusterRoleBinding": _RBAC,
    "CronJob": _BATCH,
    "DaemonSet": _APPS_OR_EXTENSIONS,
    "Deployment": _APPS_OR_EXTENSIONS,
    "Ingress": _NETWORKING_OR_EXTENSIONS,
    "IngressClass": _NETWORKING,
    PARAMETERS: frozenset({PARAMETERS_GROUP}),
    "Job": _BATCH,
    "Namespace": _CORE,
    "NetworkPolicy": _NETWORKING_OR_EXTENSIONS,
    "Pod": _CORE,
    "ReplicaSet": _APPS_OR_EXTENSIONS,
    "ReplicationController": _CORE,
    "Role": _RBAC,
    "RoleBinding": _RBAC,
    "Service": _CORE,
    "ServiceAccount": _CORE,
    "StatefulSet": _APPS,
}


# A file of this group configures kustomize and is no resource of a cluster.
KUSTOMIZE_GROUP = "kustomize.config.k8s.io"


def _is_resource(doc: dict) -> bool:
    """Whether a document that is not read is a resource, by the two fields
    that every resource has."""
    return (
        isinstance(doc.get("kind"), str)
        and isinstance(doc.get("apiVersion"), str)
        and _api_group(doc) != KUSTOMIZE_GROUP
    )


def _is_exposure(kind: str, group: str | None) -> bool:
    """Whether a kind that is not read publishes a Service or a workload."""
    if kind in EXPOSURE_KINDS or group in GROUPED_EXPOSURE_KINDS.get(kind, ()):
        return True
    if group == KNATIVE_SERVING_GROUP:
        return kind in ("Route", "Service")
    return kind == "Gateway"


def _label(doc: dict) -> str:
    """The kind and the name of a resource, for an error about it."""
    metadata = doc.get("metadata")
    name = metadata.get("name") if isinstance(metadata, dict) else None
    parts = [part for part in (doc.get("kind"), name) if isinstance(part, str)]
    return " ".join(parts)


def _ingress_backend(backend: dict, legacy: bool) -> tuple[Any, Any]:
    """The Service and the port of an Ingress backend. The versions before v1
    name them in fields of their own."""
    if legacy and "serviceName" in backend:
        return backend["serviceName"], backend.get("servicePort")
    service = backend.get("service", {})
    port = service.get("port", {})
    return service.get("name"), port.get("number", port.get("name"))


def _api_group(doc: dict) -> str | None:
    """The API group of a resource, or None when it does not say.

    A manifest without a readable apiVersion is taken for the built-in kind,
    which is what a snippet that leaves the field out means.
    """
    api_version = doc.get("apiVersion")
    if not isinstance(api_version, str) or not api_version:
        return None
    if "/" not in api_version:
        return CORE_GROUP
    return api_version.split("/", 1)[0]


def _reads_null_as_absent(kind: Any) -> bool:
    """Whether a null field of a resource is an absent one.

    It is in the kinds that are read, except in those that hold a patch,
    where null takes a field out of the patched resource. A cluster-wide
    policy with one is not evaluated, which its own reader says.
    """
    return (
        isinstance(kind, str)
        and kind not in PARAMETER_KINDS
        and (kind in KIND_GROUPS or kind in ENTRY_GROUPS)
    )


def _foreign_group(kind: Any, doc: dict) -> str | None:
    """The group of a resource that only shares its kind with one the scan reads.

    A policy kind that the scan does not evaluate has its group named as well.
    """
    group = _api_group(doc)
    if group is None or not isinstance(kind, str):
        return None
    if ENTRY_GROUPS.get(kind) == group:
        return None
    if kind in KIND_GROUPS:
        if group in KIND_GROUPS[kind] or kind in PARAMETER_KINDS:
            return None
        return group
    if group == KNATIVE_SERVING_GROUP and kind in KNATIVE_SERVING_KINDS:
        return group
    if kind in CLUSTER_POLICY_KINDS or kind in NAMESPACED_POLICY_KINDS:
        return group
    if kind in EXPOSURE_KINDS or group in GROUPED_EXPOSURE_KINDS.get(kind, ()):
        return group
    return None


def _cluster_policy_version(kind: Any, doc: dict) -> str | None:
    """The version of a cluster-wide policy of the Kubernetes network policy
    API, and None for any other resource."""
    if not isinstance(kind, str) or kind not in CLUSTER_POLICY_VERSIONS:
        return None
    if _api_group(doc) != CLUSTER_POLICY_GROUP:
        return None
    return doc["apiVersion"].split("/", 1)[1]


def _policy_namespace(metadata: Any) -> str | None:
    """The namespace of a policy the scan does not evaluate.

    None when it cannot be read. The policy is then taken to reach every
    workload.
    """
    if metadata is None:
        return "default"
    if not isinstance(metadata, dict):
        return None
    namespace = metadata.get("namespace")
    if namespace is None:
        return "default"
    return namespace if isinstance(namespace, str) else None


def _mapping(value: Any) -> dict:
    """A part of a manifest that is a mapping. Null is an empty one."""
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise TypeError("expected a mapping")
    return value


def _pod_template(kind: str, doc: dict) -> tuple[Any, bool, dict]:
    """The labels of the pods of a workload, whether they are all of them,
    and the pod spec."""
    if kind == "Pod":
        # Nothing adds labels to a bare Pod, so the manifest shows them all.
        labels = _mapping(doc.get("metadata")).get("labels")
        return ({} if labels is None else labels), True, _mapping(doc.get("spec"))
    owner = _mapping(doc.get("spec"))
    for key in POD_TEMPLATES[kind]:
        owner = _mapping(owner.get(key))
    template = _mapping(owner.get("template"))
    pod_spec = _mapping(template.get("spec"))
    labels = _mapping(template.get("metadata")).get("labels")
    if labels is not None:
        return labels, True, pod_spec
    # The pods carry at least the labels that the selector asks for.
    selector = _mapping(owner.get("selector"))
    if kind != "ReplicationController":
        selector = _mapping(selector.get("matchLabels"))
    return selector, False, pod_spec


def _projects_token(pod_spec: dict) -> bool:
    """Whether a volume of the pod is a projected service account token.

    Such a volume mounts a token whatever automountServiceAccountToken says.
    """
    for volume in pod_spec.get("volumes") or []:
        projected = _mapping(_mapping(volume).get("projected"))
        for source in projected.get("sources") or []:
            if _mapping(source).get("serviceAccountToken") is not None:
                return True
    return False


CLUSTER_SCOPED_KINDS = {
    "ClusterRole",
    "ClusterRoleBinding",
    "GatewayClass",
    "IngressClass",
    PARAMETERS,
    "Namespace",
}


def parse_k8s_manifests(
    path: str,
    *,
    rendered_by: str | None = None,
    aggregation_label_keys: Iterable[str] = (),
    provider: str | None = None,
    complete_gateway_classes: Iterable[str] = (),
    exclusions: PathExclusions = NO_EXCLUSIONS,
    manifests: Iterable[Tuple[str, str | None]] | None = None,
    environment: str | None = None,
) -> BoundaryGraph:
    """Scan manifests. provider is the cloud provider of the target cluster,
    complete_gateway_classes are the classes whose Gateways are all in the
    scan, and exclusions are the paths of a directory scan that are not
    read.

    manifests are the files to scan in place of those below path, each as
    its evidence path and its text, or None for one that cannot be read. environment is the directory that they
    are one environment of. Its resources then relate to one another alone,
    and their node IDs carry it. See boundarydiff.model.environment."""
    # The relationship pass reports the manifest it was reading when a resource
    # has an unexpected shape, so the failure names a file instead of surfacing
    # a Python attribute or type error.
    current_file = [""]
    label_keys = named_label_keys(aggregation_label_keys)
    complete_classes = named_gateway_classes(complete_gateway_classes)
    if provider is not None and provider not in PROVIDERS:
        raise ValueError(
            "Unknown Kubernetes provider. Use one of " + ", ".join(PROVIDERS)
        )
    try:
        return _parse_k8s_manifests(
            path,
            rendered_by,
            current_file,
            label_keys,
            provider,
            complete_classes,
            exclusions,
            manifests,
            environment,
        )
    except (AttributeError, KeyError, TypeError) as exc:
        raise ValueError(
            f"{current_file[0]}: invalid Kubernetes resource shape"
        ) from exc


def _resources(docs: list, lists: tuple[int, ...] = ()) -> Iterator[dict]:
    """The resources of a file, with each item of a list on its own.

    kubectl applies the items of a List and of a typed list, such as a
    RoleList. The API server leaves the kind and the version out of the items
    of a typed list.
    """
    for doc in docs:
        if not doc or not isinstance(doc, dict):
            if lists and doc is not None:
                raise ValueError("expected a resource as the item of a list")
            continue
        kind = doc.get("kind")
        if not isinstance(kind, str) or not kind.endswith("List"):
            yield doc
            continue
        if "items" not in doc and kind != "List":
            # A kind of its own that only ends so.
            yield doc
            continue
        items = doc.get("items") or []
        if id(doc) in lists:
            raise ValueError("list holds itself")
        shared = {
            "kind": kind.removesuffix("List"),
            "apiVersion": doc.get("apiVersion"),
        }
        if kind != "List":
            items = [
                shared | item if isinstance(item, dict) else item for item in items
            ]
        yield from _resources(items, (*lists, id(doc)))


def _parse_k8s_manifests(
    path: str,
    rendered_by: str | None,
    current_file: List[str],
    label_keys: Tuple[str, ...] = (),
    provider: str | None = None,
    complete_classes: frozenset[str] = frozenset(),
    exclusions: PathExclusions = NO_EXCLUSIONS,
    manifests: Iterable[Tuple[str, str | None]] | None = None,
    environment: str | None = None,
) -> BoundaryGraph:
    nodes_by_id: Dict[str, Node] = {}
    edges: List[Edge] = []
    inputs: set[str] = set()
    # The manifests of each ConfigMap, as the Gateway settings hold it.
    config_map_files: dict[tuple[str, str, str], set[str]] = {}
    gaps: list[CoverageGap] = []

    # Store workloads and their selectors for resolution
    workloads: list[Workload] = []
    namespaces: dict[str, dict[str, str]] = {}
    ingress_classes: dict[str, dict] = {}
    ingress_parameters: dict[str, list[dict]] = {}
    service_annotations: dict[str, dict] = {}
    service_ids = set()
    service_selectors: list[tuple[str, str, dict]] = []
    backends = ServiceBackends()
    datastore_pods: list[tuple[str, dict]] = []
    # Nodes whose pods share the network of their node, and the labels of
    # those pods. NetworkPolicy behavior for such pods is undefined, and most
    # network plugins do not apply it.
    host_network: set[str] = set()
    host_network_pods: list[tuple[str, dict]] = []
    host_reached: dict[str, set[str]] = {}
    # (namespace, name) of a Secret with a service account token -> accounts.
    token_accounts: dict[tuple[str, str], set[str]] = {}
    iam_mappings: list[tuple[Evidence, aws_auth.Mapping]] = []
    # Service accounts that some declaration lets mount their token. One that
    # only says automountServiceAccountToken: false is recorded as False.
    account_mounts: dict[tuple[str, str], bool] = {}
    unmounted: list[Edge] = []
    # Service account -> the annotation and node of each cloud identity that
    # its annotations name.
    account_identities: dict[tuple[str, str], dict[tuple[str, str], None]] = {}
    # Node ID -> what its resources declare. A workload and a Service of
    # one name are one node, and a declaration of a datastore wins.
    datastore_declared: dict[str, bool] = {}

    # Store resources for 2nd pass
    policies: List[Dict[str, Any]] = []
    # Gateway API: the routes, and what they are read against.
    routes: List[Dict[str, Any]] = []
    gateway_resources = GatewayResources(
        namespace_labels=namespaces,
        provider=provider,
    )
    ingresses: List[Dict[str, Any]] = []
    pod_owners: List[Dict[str, Any]] = []
    role_bindings: List[Dict[str, Any]] = []
    cluster_role_bindings: List[Dict[str, Any]] = []
    # The document that each ClusterRole node was built from, and the label
    # keys that any aggregationRule in the scan selects on.
    cluster_roles: Dict[str, dict] = {}
    aggregation_keys: set[str] = set()

    # Where a policy that the scan does not evaluate can reach: namespaces,
    # or every workload.
    unevaluated_namespaces: set[str] = set()
    unevaluated_everywhere = False
    # The cluster-wide policies of the versions that are evaluated, and
    # whether the scan holds one of another version, whose rules may come
    # before theirs.
    cluster_policies: List[Dict[str, Any]] = []
    cluster_policies_blocked = False

    unmodeled_kinds = {
        # NetworkPolicy is left out: it is one of these only in another group.
        *CLUSTER_POLICY_KINDS,
        "CiliumNetworkPolicy",
        OTHER_NETWORK_POLICY,
        *EXPOSURE_KINDS,
        # The ListenerSet of the experimental channel, which adds listeners
        # to a Gateway and is not read.
        "XListenerSet",
        *THIRD_PARTY_WORKLOAD_KINDS,
    }

    # Entries of other projects that are read, and how many resources are of
    # a kind that is not.
    entries: List[Dict[str, Any]] = []
    unread = 0
    unread_config_maps: Counter[tuple[str, str, str]] = Counter()

    def record(
        node_id: str, node_type: NodeType, name: str, doc: dict, **metadata: Any
    ) -> None:
        """A resource that is not read, by the digest of its content."""
        _add_node(
            nodes_by_id,
            node_id,
            node_type,
            name,
            {"digests": [], **metadata},
            evidence=Evidence(file=current_file[0], resource_name=name),
        )
        held = nodes_by_id[node_id].metadata
        held["digests"] = sorted({*held["digests"], content_digest(doc)})

    # Files that declare each (kind, namespace, name).
    declared: dict[tuple[str, str, str], list[str]] = {}

    # Pass 1: Collect Nodes and raw resources
    if manifests is None:
        if rendered_by and not Path(path).is_dir():
            manifests = (source_file(Path(path), MANIFEST_SUFFIXES),)
        else:
            manifests = manifest_files(path, exclusions)
    for file_path, source in manifests:
        current_file[0] = file_path
        docs: list | None = None
        try:
            if not file_path.endswith(JSON_SUFFIX):
                docs = list(yaml.load_all(source, Loader=ManifestLoader))
            elif source is not None:
                docs = json_resources(source)
        except AliasesTooLarge as exc:
            raise ValueError(f"{file_path}: {exc}") from exc
        except yaml.YAMLError as exc:
            mark = getattr(exc, "problem_mark", None)
            line = f":{mark.line + 1}" if mark is not None else ""
            raise ValueError(f"{file_path}{line}: invalid YAML") from exc
        except RecursionError as exc:
            # The loader recurses once per level, so a document nested deeply
            # enough ends the scan. Report it like any other unreadable file.
            raise ValueError(f"{file_path}: YAML is nested too deeply") from exc
        except ValueError as exc:
            # A date that does not exist, for example.
            raise ValueError(f"{file_path}: invalid value in YAML") from exc
        if docs is None:
            inputs.add(file_path)
            gaps.append(
                CoverageGap(
                    "k8s.json_manifest_unreadable",
                    file_path,
                    Path(file_path).name,
                    "JSON file may hold a manifest and cannot be read",
                )
            )
            continue

        doc: dict = {}
        try:
            for doc in list(_resources(docs)):
                name_generated(doc)
                kind = doc.get("kind")
                if _reads_null_as_absent(kind):
                    drop_nulls(doc)
                version = _cluster_policy_version(kind, doc)
                if version is not None:
                    inputs.add(file_path)
                    name = _mapping(doc.get("metadata")).get("name")
                    if version in CLUSTER_POLICY_VERSIONS[kind]:
                        if not isinstance(name, str) or not name:
                            raise ValueError("expected a resource name")
                        cluster_policies.append(
                            {"doc": doc, "file": file_path, "name": name, "kind": kind}
                        )
                        continue
                    gaps.append(
                        CoverageGap(
                            "k8s.resource_kind_unmodeled",
                            file_path,
                            str(name or kind),
                            f"Resource kind {kind} of {CLUSTER_POLICY_GROUP} is "
                            f"not modeled in version {version}",
                        )
                    )
                    cluster_policies_blocked = True
                    unread += 1
                    held_id = record_id(
                        POLICY_PREFIX,
                        kind,
                        CLUSTER_POLICY_GROUP,
                        doc.get("metadata"),
                        False,
                    )
                    if held_id is not None:
                        record(held_id[0], NodeType.BOUNDARY, held_id[1], doc)
                    continue
                foreign = _foreign_group(kind, doc)
                group = _api_group(doc)
                is_entry = isinstance(kind, str) and (
                    ENTRY_GROUPS.get(kind) == group is not None
                )
                if not is_entry and (
                    foreign is not None
                    or (isinstance(kind, str) and kind in unmodeled_kinds)
                ):
                    unread += 1
                    inputs.add(file_path)
                    metadata = doc.get("metadata")
                    name = (
                        metadata.get("name") if isinstance(metadata, dict) else None
                    ) or kind
                    origin = (
                        ""
                        if foreign is None
                        else f" of {foreign or 'the core API group'}"
                    )
                    gaps.append(
                        CoverageGap(
                            "k8s.resource_kind_unmodeled",
                            file_path,
                            str(name),
                            f"Resource kind {kind}{origin} is not modeled",
                        )
                    )
                    is_policy = (
                        kind in CLUSTER_POLICY_KINDS
                        or kind in NAMESPACED_POLICY_KINDS
                        or kind == OTHER_NETWORK_POLICY
                    )
                    if is_policy or _is_exposure(kind, group):
                        held_id = record_id(
                            POLICY_PREFIX if is_policy else ENTRY_PREFIX,
                            kind,
                            group,
                            metadata,
                            kind not in CLUSTER_POLICY_KINDS,
                        )
                        if held_id is not None and is_policy:
                            record(held_id[0], NodeType.BOUNDARY, held_id[1], doc)
                        elif held_id is not None:
                            record(
                                held_id[0],
                                NodeType.ENDPOINT,
                                held_id[1],
                                doc,
                                exposure=ExposureState.UNKNOWN.value,
                            )
                    if kind in CLUSTER_POLICY_KINDS:
                        unevaluated_everywhere = True
                    elif kind in NAMESPACED_POLICY_KINDS:
                        policy_namespace = _policy_namespace(metadata)
                        if policy_namespace is None:
                            unevaluated_everywhere = True
                        else:
                            unevaluated_namespaces.add(policy_namespace)
                    continue
                if isinstance(kind, str) and (
                    RESTRICTING_KINDS.get(kind) == group is not None
                ):
                    unread += 1
                    held_id = record_id(
                        POLICY_PREFIX, kind, group, doc.get("metadata"), True
                    )
                    if held_id is not None:
                        inputs.add(file_path)
                        record(held_id[0], NodeType.BOUNDARY, held_id[1], doc)
                    continue
                if kind == CONFIG_MAP:
                    # Most repositories hold ConfigMaps. One is read only
                    # where it patches the Service of an Istio Gateway, so
                    # its shape is not judged, and it is an input only when
                    # a Gateway names it or it holds the defaults of a
                    # Gateway class.
                    metadata = doc.get("metadata")
                    if not isinstance(metadata, dict) or group not in (
                        None,
                        CORE_GROUP,
                    ):
                        unread += _is_resource(doc)
                        continue
                    held = (
                        CONFIG_MAP,
                        metadata.get("namespace", "default"),
                        metadata.get("name"),
                    )
                    if not all(isinstance(part, str) for part in held):
                        unread += _is_resource(doc)
                        continue
                    if aws_auth.is_aws_auth(metadata):
                        inputs.add(file_path)
                        mappings, problems = aws_auth.read_mappings(doc.get("data"))
                        source_of = Evidence(file=file_path, resource_name=held[2])
                        iam_mappings.extend((source_of, item) for item in mappings)
                        gaps.extend(
                            CoverageGap(
                                "k8s.aws_auth_unresolved", file_path, held[2], problem
                            )
                            for problem in problems
                        )
                    gateway_resources.settings.setdefault(held, []).append(
                        config_map_settings(doc)
                    )
                    config_map_files.setdefault(held, set()).add(file_path)
                    labels = metadata.get("labels")
                    class_name = (
                        labels.get(ISTIO_CLASS_DEFAULTS)
                        if isinstance(labels, dict)
                        else None
                    )
                    if not isinstance(class_name, str):
                        if not aws_auth.is_aws_auth(metadata):
                            unread_config_maps[held] += _is_resource(doc)
                    else:
                        inputs.add(file_path)
                        gateway_resources.class_defaults.setdefault(
                            class_name, set()
                        ).add(held[1:])
                    continue
                if kind == "Secret" and group in (None, CORE_GROUP):
                    token = token_secret(doc)
                    if token is not None:
                        inputs.add(file_path)
                        token_accounts.setdefault(token[0], set()).add(token[1])
                    else:
                        unread += _is_resource(doc)
                    continue
                if not is_entry and (
                    not isinstance(kind, str)
                    or kind not in KIND_GROUPS
                    or (kind in PARAMETER_KINDS and group not in KIND_GROUPS[kind])
                ):
                    unread += _is_resource(doc)
                    continue
                inputs.add(file_path)
                name = doc.get("metadata", {}).get("name", "")
                namespace = doc.get("metadata", {}).get("namespace", "default")
                if not isinstance(name, str) or not name:
                    raise ValueError("metadata.name is missing or is not text")
                if not isinstance(namespace, str):
                    raise ValueError("metadata.namespace is not text")
                if not isinstance(doc.get("spec", {}), dict):
                    raise ValueError("spec is not a mapping")
                scope = "" if kind in CLUSTER_SCOPED_KINDS else namespace
                declared.setdefault((kind, scope, name), []).append(file_path)

                evidence = Evidence(file=file_path, resource_name=name)
                if kind == "Service":
                    node_id = f"workload:{namespace}:{name}"
                    service_ids.add(node_id)
                    _add_node(
                        nodes_by_id, node_id, NodeType.WORKLOAD, name, evidence=evidence
                    )

                    declaration = _declared_datastore(doc, str(file_path), name, gaps)
                    if declaration is not None:
                        datastore_declared[node_id] = (
                            datastore_declared.get(node_id, False) or declaration
                        )

                    selector = doc.get("spec", {}).get("selector", {})
                    if selector:
                        workloads.append(Workload(node_id, namespace, selector, False))
                    nodes_by_id[node_id].metadata["service"] = service_record(
                        doc.get("spec", {})
                    )
                    backends.add_service(evidence, namespace, doc)
                    service_annotations[node_id] = _mapping(
                        _mapping(doc.get("metadata")).get("annotations")
                    )
                    if selector and isinstance(selector, dict):
                        service_selectors.append((node_id, namespace, selector))
                    sources, exposed, unresolved = service_exposure(
                        doc, namespace, name, str(file_path), provider
                    )
                    for source_id, source_name in sources:
                        _add_node(
                            nodes_by_id, source_id, NodeType.ENDPOINT, source_name
                        )
                    edges.extend(exposed)
                    gaps.extend(unresolved)

                elif kind in POD_TEMPLATES:
                    node_id = f"workload:{namespace}:{name}"
                    _add_node(
                        nodes_by_id, node_id, NodeType.WORKLOAD, name, evidence=evidence
                    )

                    labels, complete, pod_spec = _pod_template(kind, doc)
                    workloads.append(Workload(node_id, namespace, labels, complete))
                    declaration = _declared_datastore(doc, str(file_path), name, gaps)
                    if declaration is not None:
                        datastore_declared[node_id] = (
                            datastore_declared.get(node_id, False) or declaration
                        )
                    if declaration is None:
                        is_datastore = (
                            kind not in RUN_TO_COMPLETION_KINDS
                            and _runs_datastore(pod_spec.get("containers"))
                        )
                    else:
                        is_datastore = declaration
                    if is_datastore:
                        nodes_by_id[node_id].type = NodeType.DATASTORE
                        if complete and isinstance(labels, dict):
                            datastore_pods.append((namespace, labels))
                    # Anything but false is taken as set, so a value that is
                    # not a boolean does not pass as isolation.
                    if pod_spec.get("hostNetwork") not in (None, False):
                        host_network.add(node_id)
                        if complete and isinstance(labels, dict):
                            host_network_pods.append((namespace, labels))
                    if reached := host_access(pod_spec):
                        host_reached.setdefault(node_id, set()).update(reached)
                    if ports := host_ports(pod_spec):
                        # Who gets to the addresses of the nodes is not in the
                        # manifests, as for a Service of type NodePort.
                        _add_node(
                            nodes_by_id,
                            "endpoint:public",
                            NodeType.ENDPOINT,
                            "public",
                        )
                        edges.append(
                            Edge(
                                from_node="endpoint:public",
                                to_node=node_id,
                                type=EdgeType.CALLS,
                                evidence=[evidence],
                                reason=f"{kind} takes host ports {', '.join(ports)}",
                                exposure=Exposure(
                                    ExposureState.UNKNOWN,
                                    "Host port on the addresses of the node",
                                ),
                                network_rule=NetworkRule.INGRESS,
                            )
                        )
                        gaps.append(
                            CoverageGap(
                                "k8s.host_port_exposure_unknown",
                                file_path,
                                name,
                                f"{kind} takes ports of its node, which is reached "
                                "from wherever its addresses are",
                            )
                        )
                    pod_owners.append(
                        {
                            "id": node_id,
                            "kind": kind,
                            "namespace": namespace,
                            "name": name,
                            "containers": all_containers(pod_spec),
                            "file": str(file_path),
                            # serviceAccount is the deprecated name of the field.
                            "service_account_name": pod_spec.get("serviceAccountName")
                            or pod_spec.get("serviceAccount")
                            or "default",
                            "automount": pod_spec.get("automountServiceAccountToken"),
                            "projects_token": _projects_token(pod_spec),
                            "secrets": read_secrets(pod_spec),
                        }
                    )

                elif is_entry:
                    entries.append(
                        {
                            "doc": doc,
                            "file": str(file_path),
                            "kind": kind,
                            "name": name,
                            "namespace": namespace,
                        }
                    )

                elif kind in ("Endpoints", "EndpointSlice"):
                    backends.add_addresses(kind, evidence, namespace, doc)

                elif kind == "Ingress":
                    ingresses.append(
                        {
                            "doc": doc,
                            "file": str(file_path),
                            "name": name,
                            "namespace": namespace,
                        }
                    )

                elif kind in ("Gateway", "ListenerSet"):
                    held = (
                        gateway_resources.gateways
                        if kind == "Gateway"
                        else gateway_resources.listener_sets
                    )
                    held[(namespace, name)] = {
                        "doc": doc,
                        "file": str(file_path),
                        "name": name,
                    }
                    if kind == "Gateway":
                        member = class_member(doc, complete_classes)
                        if member is not None:
                            gateway_resources.class_members.setdefault(
                                member[0], []
                            ).append(member[1])

                elif kind in ROUTE_KINDS:
                    routes.append(
                        {
                            "doc": doc,
                            "file": str(file_path),
                            "kind": kind,
                            "name": name,
                            "namespace": namespace,
                        }
                    )

                elif kind == "ReferenceGrant":
                    gateway_resources.grants.setdefault(namespace, []).append(doc)

                elif kind == "GatewayClass":
                    spec = doc.get("spec", {})
                    # Read where the manifest is known, so that an error
                    # names it.
                    _mapping(spec.get("parametersRef"))
                    gateway_resources.classes.setdefault(name, []).append(spec)

                elif kind == AWS_CONFIGURATION:
                    gateway_resources.configurations.setdefault(
                        (namespace, name), []
                    ).append(doc.get("spec", {}))

                elif kind in SERVICE_SETTINGS:
                    gateway_resources.settings.setdefault(
                        (kind, namespace, name), []
                    ).append(service_settings(kind, doc))

                elif kind == "NetworkPolicy":
                    policies.append(
                        {
                            "doc": doc,
                            "file": str(file_path),
                            "name": name,
                            "namespace": namespace,
                        }
                    )

                elif kind == "Namespace":
                    labels = doc["metadata"].get("labels") or {}
                    namespaces[name] = labels
                    level = _mapping(labels).get("pod-security.kubernetes.io/enforce")
                    _add_node(
                        nodes_by_id,
                        f"boundary:namespace:{name}",
                        NodeType.BOUNDARY,
                        name,
                        {} if level is None else {"pod_security": plain(level)},
                        evidence=evidence,
                    )
                elif kind == "IngressClass":
                    ingress_classes[name] = _mapping(doc.get("spec"))

                elif kind == PARAMETERS:
                    ingress_parameters.setdefault(name, []).append(
                        _mapping(doc.get("spec"))
                    )

                elif kind == "ServiceAccount":
                    mounts = doc.get("automountServiceAccountToken") is not False
                    account_mounts[(namespace, name)] = (
                        account_mounts.get((namespace, name), False) or mounts
                    )
                    sa_node_id = f"identity:sa:{namespace}:{name}"
                    _add_node(
                        nodes_by_id,
                        sa_node_id,
                        NodeType.IDENTITY,
                        name,
                        evidence=evidence,
                    )
                    named, unresolved = named_identities(
                        (doc.get("metadata") or {}).get("annotations")
                    )
                    gaps.extend(
                        CoverageGap(
                            IDENTITY_UNRESOLVED,
                            file_path,
                            str(name),
                            f"Annotation {annotation} does not name a cloud identity",
                        )
                        for annotation in unresolved
                    )
                    for annotation, identity_id, identity_name in named:
                        _add_node(
                            nodes_by_id, identity_id, NodeType.IDENTITY, identity_name
                        )
                        edges.append(
                            Edge(
                                from_node=sa_node_id,
                                to_node=identity_id,
                                type=EdgeType.ASSUMES_IDENTITY,
                                evidence=[evidence],
                                reason=f"ServiceAccount annotation {annotation}",
                            )
                        )
                        account_identities.setdefault((namespace, name), {})[
                            (annotation, identity_id)
                        ] = None

                elif kind == "Role":
                    role_node_id = f"boundary:rbac_role:{namespace}:{name}"
                    _add_node(
                        nodes_by_id,
                        role_node_id,
                        NodeType.BOUNDARY,
                        name,
                        {"rules": plain(doc.get("rules", []))},
                        evidence=evidence,
                    )

                elif kind == "ClusterRole":
                    role_node_id = f"boundary:rbac_cluster_role:{name}"
                    cluster_roles.setdefault(role_node_id, doc)
                    aggregation_keys |= selector_keys(doc.get("aggregationRule"))
                    _add_node(
                        nodes_by_id,
                        role_node_id,
                        NodeType.BOUNDARY,
                        name,
                        {"rules": plain(doc.get("rules", []))},
                        evidence=evidence,
                    )

                elif kind == "RoleBinding":
                    role_bindings.append(
                        {
                            "doc": doc,
                            "file": str(file_path),
                            "name": name,
                            "namespace": namespace,
                        }
                    )

                elif kind == "ClusterRoleBinding":
                    cluster_role_bindings.append(
                        {
                            "doc": doc,
                            "file": str(file_path),
                            "name": name,
                            "namespace": namespace,
                        }
                    )
        except (AttributeError, TypeError, ValueError) as exc:
            # Only a ValueError was written to be read.
            detail = str(exc) if isinstance(exc, ValueError) else ""
            raise ValueError(
                ": ".join(
                    part
                    for part in (
                        file_path,
                        "invalid Kubernetes resource shape",
                        _label(doc),
                        detail,
                    )
                    if part
                )
            ) from exc

    # A Service is the address of the pods it selects, so a call to a Service
    # in front of a datastore reaches the datastore.
    for node_id, namespace, selector in service_selectors:
        if any(
            namespace == pod_namespace
            and all(labels.get(key) == value for key, value in selector.items())
            for pod_namespace, labels in datastore_pods
        ):
            nodes_by_id[node_id].type = NodeType.DATASTORE
        if any(
            namespace == pod_namespace
            and all(labels.get(key) == value for key, value in selector.items())
            for pod_namespace, labels in host_network_pods
        ):
            host_network.add(node_id)
    # A Service stands for the pods behind it. Where these are in the scan,
    # their labels say what a policy selects and its selector does not. The
    # workload of its own name is the same node and has the state of its pods.
    owned = {deployment["id"] for deployment in pod_owners}
    services = [workload for workload in workloads if workload.id not in owned]
    workloads = [workload for workload in workloads if workload.id in owned]
    if policies or cluster_policies:
        pods: dict[str, list[Workload]] = {}
        for workload in workloads:
            pods.setdefault(workload.namespace, []).append(workload)
        services = [
            behind_service(service, pods.get(service.namespace, []))
            for service in services
        ]
    workloads += services
    # A declaration decides for its node, whatever the scan detected.
    for node_id, is_datastore in datastore_declared.items():
        nodes_by_id[node_id].type = (
            NodeType.DATASTORE if is_datastore else NodeType.WORKLOAD
        )

    def find_service_node(service_name: str, namespace: str) -> str:
        target_id = f"workload:{namespace}:{service_name}"
        if target_id in service_ids:
            return target_id
        return ""

    def role_ref_to_node_id(binding_namespace: str, role_ref: Dict[str, Any]) -> str:
        role_name = role_ref.get("name", "")
        role_kind = role_ref.get("kind", "")
        if not role_name:
            return ""

        if role_kind == "Role":
            role_node_id = f"boundary:rbac_role:{binding_namespace}:{role_name}"
        else:
            role_node_id = f"boundary:rbac_cluster_role:{role_name}"

        _add_node(nodes_by_id, role_node_id, NodeType.BOUNDARY, role_name)
        return role_node_id

    def add_host(host: Any, resource: dict, what: str) -> None:
        """The endpoint of a hostname."""
        if str(host) in ("public", "private") or ":" in str(host):
            # Not a DNS name. The endpoint would merge with a node that
            # stands for the internet, the network around the cluster, a
            # CIDR, or another resource.
            gaps.append(
                CoverageGap(
                    "k8s.node_id_collision",
                    resource["file"],
                    resource["name"],
                    f"{what} host is merged with a reserved endpoint ID",
                )
            )
        _add_node(
            nodes_by_id,
            f"endpoint:{host}",
            NodeType.ENDPOINT,
            host,
            evidence=Evidence(file=resource["file"], resource_name=resource["name"]),
        )

    # Pass 2: Process Edges
    # 2a. Ingresses
    for ingress in ingresses:
        current_file[0] = ingress["file"]
        doc = ingress["doc"]
        namespace = ingress["namespace"]
        spec = doc.get("spec", {})
        rules = spec.get("rules") or []
        annotations = doc.get("metadata", {}).get("annotations") or {}
        ingress_class = spec.get("ingressClassName") or annotations.get(
            "kubernetes.io/ingress.class", "unspecified"
        )
        class_spec = ingress_classes.get(ingress_class)
        controller = class_spec.get("controller") if class_spec is not None else None
        legacy_alb = not spec.get("ingressClassName") and ingress_class == "alb"
        alb = controller == ALB_CONTROLLER or (controller is None and legacy_alb)
        # A class that the annotation names is served without parameters.
        parameters = (
            class_parameters(class_spec, ingress_parameters)
            if class_spec and spec.get("ingressClassName")
            else {}
        )
        balancer = load_balancer(annotations, parameters)
        declared_scheme = balancer.scheme
        exposure = (
            balancer.exposure
            if alb
            else Exposure(
                ExposureState.UNKNOWN, "Ingress controller or scheme not established"
            )
        )

        if not alb or balancer.scheme == "unknown" or UNREAD in balancer.exposure.basis:
            gaps.append(
                CoverageGap(
                    "k8s.ingress_exposure_unknown",
                    ingress["file"],
                    ingress["name"],
                    exposure.basis,
                )
            )
        # A default backend does not establish a hostname.
        legacy = doc.get("apiVersion") != "networking.k8s.io/v1"
        default_backend = spec.get("defaultBackend") or (
            spec.get("backend") if legacy else None
        )
        if default_backend and not _ingress_backend(default_backend, legacy)[0]:
            gaps.append(
                CoverageGap(
                    "k8s.ingress_backend_unmodeled",
                    ingress["file"],
                    ingress["name"],
                    "Ingress default backend does not reference a Service",
                )
            )
        elif default_backend:
            rules = [
                *rules,
                {
                    "host": "*",
                    "http": {
                        "paths": [
                            {
                                "backend": default_backend,
                                "path": "<default>",
                            }
                        ]
                    },
                },
            ]

        for rule in rules:
            host = rule.get("host") or "*"
            endpoint_id = f"endpoint:{host}"
            add_host(host, ingress, "Ingress")
            for path_rule in (rule.get("http") or {}).get("paths") or []:
                service_name, port = _ingress_backend(
                    path_rule.get("backend", {}), legacy
                )
                route = path_rule.get("path", "/")
                path_type = path_rule.get("pathType", "unspecified")
                if not service_name:
                    gaps.append(
                        CoverageGap(
                            "k8s.ingress_backend_unmodeled",
                            ingress["file"],
                            ingress["name"],
                            "Ingress path backend does not reference a Service",
                        )
                    )
                    continue
                if not find_service_node(service_name, namespace):
                    gaps.append(
                        CoverageGap(
                            "k8s.ingress_service_unresolved",
                            ingress["file"],
                            ingress["name"],
                            "Ingress backend Service is absent from the scan input",
                        )
                    )
                target = f"workload:{namespace}:{service_name}"
                edges.append(
                    Edge(
                        from_node=endpoint_id,
                        to_node=target,
                        type=EdgeType.CALLS,
                        evidence=[
                            Evidence(
                                file=ingress["file"], resource_name=ingress["name"]
                            )
                        ],
                        reason=(
                            f"Ingress route {route} ({path_type}) to port {port}; "
                            f"class {ingress_class}; declared ALB scheme {declared_scheme}"
                        ),
                        exposure=exposure,
                        network_rule=NetworkRule.INGRESS,
                        restrictions=(
                            tuple(
                                sorted(
                                    {
                                        *balancer.restrictions,
                                        *authentication(
                                            annotations,
                                            service_annotations.get(target, {}),
                                        ),
                                    }
                                )
                            )
                            if alb
                            else ()
                        ),
                    )
                )

    delegates = delegates_of(entries)
    handed_over = named_delegates(entries)
    for entry in entries:
        current_file[0] = entry["file"]
        if entry["kind"] == ROUTE:
            result = route_entry(entry, find_service_node)
        elif (entry["namespace"], entry["name"]) not in delegates:
            result = virtual_service_entry(entry, find_service_node, delegates)
        elif (entry["namespace"], entry["name"]) in handed_over:
            continue
        else:
            result = None
        if result is None:
            unread += 1
            gaps.append(
                CoverageGap(
                    "k8s.resource_kind_unmodeled",
                    entry["file"],
                    entry["name"],
                    "VirtualService of the mesh alone, or that only another one "
                    "hands over to, is not modeled",
                )
            )
            continue
        for host in result.hosts:
            add_host(host, entry, entry["kind"])
        edges.extend(result.edges)
        gaps.extend(result.gaps)

    for node in gateway_nodes(gateway_resources):
        nodes_by_id.setdefault(node.id, node)

    # A ConfigMap that a Gateway names as its parameters is read.
    for (namespace, _), gateway in gateway_resources.gateways.items():
        config_map = gateway_config_map(gateway["doc"], namespace)
        inputs.update(config_map_files.get(config_map, ()))
        unread_config_maps.pop(config_map, None)
    unread += unread_config_maps.total()

    # 2a. Gateway API routes
    # Gateways that serve a route and whose exposure is not established, in
    # the order the routes name them, so that the gaps have one order.
    attached_gateways: dict[tuple[str, Any], None] = {}
    for route in routes:
        current_file[0] = route["file"]
        result = route_graph(route, gateway_resources, find_service_node)
        for host in result.hostnames:
            _add_node(
                nodes_by_id,
                f"endpoint:{host}",
                NodeType.ENDPOINT,
                host,
                evidence=Evidence(file=route["file"], resource_name=route["name"]),
            )
        edges.extend(result.edges)
        gaps.extend(result.gaps)
        attached_gateways.update(dict.fromkeys(result.gateways))
    # A Gateway that serves no route is no way in, so only one that does is
    # a gap.
    for key in attached_gateways:
        gaps.append(
            CoverageGap(
                "k8s.gateway_exposure_unknown",
                gateway_resources.gateways[key]["file"],
                gateway_resources.gateways[key]["name"],
                EXPOSURE_UNKNOWN,
            )
        )

    # What the Services send on, to whoever reaches them by now.
    backend_nodes, backend_edges = backends.relate(
        (workload for workload in workloads if workload.id in owned), edges
    )
    for node in backend_nodes:
        nodes_by_id.setdefault(node.id, node)
    edges.extend(backend_edges)
    gaps.extend(backends.gaps)

    # 2b. Workloads
    for deployment in pod_owners:
        current_file[0] = deployment["file"]
        containers = deployment["containers"]

        # Workload assumes service account identity
        service_account_name = deployment["service_account_name"]
        # Without a token the pods cannot act as the service account. The pod
        # spec decides before the service account does, and only a literal
        # false drops the token.
        if deployment["automount"] is None:
            mounted = account_mounts.get(
                (deployment["namespace"], _name(service_account_name)), True
            )
        else:
            mounted = deployment["automount"] is not False
        service_account_node = (
            f"identity:sa:{deployment['namespace']}:{service_account_name}"
        )
        use = Edge(
            from_node=deployment["id"],
            to_node=service_account_node,
            type=EdgeType.ASSUMES_IDENTITY,
            evidence=[
                Evidence(file=deployment["file"], resource_name=deployment["name"])
            ],
            # The kind is part of the reason, so a workload that becomes
            # another kind shows as a changed relationship.
            reason=(f"{deployment['kind']} uses ServiceAccount {service_account_name}"),
        )
        if mounted or deployment["projects_token"]:
            _add_node(
                nodes_by_id,
                service_account_node,
                NodeType.IDENTITY,
                service_account_name,
            )
            edges.append(use)
        else:
            unmounted.append(use)
            # The cloud gives its token to the pods of an annotated service
            # account by other means than the mounted token, so these pods
            # act as the cloud identity and not as the service account.
            edges.extend(
                Edge(
                    from_node=deployment["id"],
                    to_node=identity_id,
                    type=EdgeType.ASSUMES_IDENTITY,
                    evidence=[
                        Evidence(
                            file=deployment["file"], resource_name=deployment["name"]
                        )
                    ],
                    reason=(
                        f"{deployment['kind']} uses ServiceAccount "
                        f"{service_account_name}, annotated with {annotation}"
                    ),
                )
                for annotation, identity_id in account_identities.get(
                    (deployment["namespace"], _name(service_account_name)), ()
                )
            )

        # A token in a Secret is that of the account that the Secret names,
        # whatever account the pod runs as.
        for account in sorted(
            {
                account
                for secret in deployment["secrets"]
                for account in token_accounts.get((deployment["namespace"], secret), ())
            }
        ):
            account_node = f"identity:sa:{deployment['namespace']}:{account}"
            _add_node(nodes_by_id, account_node, NodeType.IDENTITY, account)
            edges.append(
                replace(
                    use,
                    to_node=account_node,
                    reason=(
                        f"{deployment['kind']} reads the token of ServiceAccount "
                        f"{account}"
                    ),
                )
            )

        # Implicit app-to-app calls inferred from env vars
        for container in containers:
            for env in container.get("env") or []:
                value = env.get("value", "")
                if not isinstance(value, str) or not value:
                    continue

                for candidate, candidate_namespace in _service_candidates(
                    value, deployment["namespace"]
                ):
                    target_id = find_service_node(candidate, candidate_namespace)
                    if target_id and target_id != deployment["id"]:
                        edges.append(
                            Edge(
                                from_node=deployment["id"],
                                to_node=target_id,
                                type=EdgeType.CALLS,
                                evidence=[
                                    Evidence(
                                        file=deployment["file"],
                                        resource_name=deployment["name"],
                                    )
                                ],
                                reason=(
                                    f"Env var {env.get('name', '')} points to Service "
                                    f"{candidate}"
                                ),
                            )
                        )
                        break

    # 2c. NetworkPolicies, and the cluster-wide policies that are decided
    # around them.
    for policy in policies:
        # The API server fills in an empty selector, which selects every pod.
        spec = policy["doc"].setdefault("spec", {})
        spec.setdefault("podSelector", {})
        try:
            check_shape(spec)
        except ValueError as exc:
            raise ValueError(
                f"{policy['file']}: invalid NetworkPolicy {policy['name']}: {exc}"
            ) from exc
    selection = isolation_states(policies, workloads)
    # Read first: the admin tier decides for the pods outside the scan that a
    # NetworkPolicy names, too.
    outside = OutsidePeers(workloads, namespaces)
    policy_graphs = []
    # Workload -> direction -> the selectors that a policy admits.
    admitted: dict[str, dict[str, list[dict]]] = {}
    for policy in policies:
        current_file[0] = policy["file"]
        try:
            policy_graphs.append(
                network_policy_graph(policy, workloads, namespaces, outside)
            )
            for node_id, peers in policy_peers(policy, workloads, outside).items():
                for direction, records in peers.items():
                    admitted.setdefault(node_id, {}).setdefault(direction, []).extend(
                        records
                    )
        except TooManyRelationships:
            raise
        except (AttributeError, KeyError, TypeError, ValueError) as exc:
            detail = f": {exc}" if isinstance(exc, ValueError) else ""
            raise ValueError(
                f"{policy['file']}: invalid NetworkPolicy {policy['name']}{detail}"
            ) from exc
    cluster_wide = evaluate_cluster_policies(
        cluster_policies,
        workloads,
        namespaces,
        host_network,
        selection,
        outside,
        cluster_policies_blocked,
    )
    if not cluster_wide.evaluated:
        # A policy that is not read may allow what a NetworkPolicy drops.
        unevaluated_everywhere = True
    for node in cluster_wide.nodes:
        nodes_by_id.setdefault(node.id, node)
    edges.extend(cluster_wide.edges)
    gaps.extend(cluster_wide.gaps)
    for graph in policy_graphs:
        kept = [
            edge
            for edge in graph.edges
            if (edge.from_node, edge.to_node, edge.network_rule)
            not in cluster_wide.denied
        ]
        ends = {end for edge in kept for end in (edge.from_node, edge.to_node)}
        for node in graph.nodes:
            # A peer outside the scan is a node for its relationships alone.
            # Without one that the admin tier leaves, a diff would report it
            # as a new endpoint that nothing is related to.
            if node.id in ends or node.id not in outside.known:
                nodes_by_id.setdefault(node.id, node)
        edges.extend(kept)
        if graph.coverage is not None:
            gaps.extend(graph.coverage.gaps)
    # Recorded on the node so that losing isolation shows up in a diff even
    # though it adds no relationship.
    unevaluated = {
        workload.id
        for workload in workloads
        if unevaluated_everywhere or workload.namespace in unevaluated_namespaces
    }
    for node_id, isolation in selection.items():
        if node_id in host_network or node_id in unevaluated:
            # A policy that selects the pods does not establish that they are
            # isolated: it does not apply on the host network, and a policy
            # the scan does not evaluate may allow what it drops. That state
            # becomes unknown.
            isolation = {
                direction: "unknown" if state == "isolated" else state
                for direction, state in isolation.items()
            }
        nodes_by_id[node_id].metadata["network_isolation"] = isolation
        # What a policy admits says nothing of a workload that is open to
        # every peer, or that may be, or whose pods a cluster-wide Deny of
        # every pod closes first.
        # Where a policy that is not read may apply as well, a policy that
        # selects the pods still says what it admits.
        denied = cluster_wide.denies.get(node_id, {})
        isolated = [
            direction
            for direction, state in selection[node_id].items()
            if state == "isolated"
            and node_id not in host_network
            and denied.get(direction) != "all_pods"
        ]
        if isolated:
            by_policy = admitted.get(node_id, {})
            by_admin = cluster_wide.admitted.get(node_id, {})
            nodes_by_id[node_id].metadata["network_peers"] = {
                direction: bounded_record(
                    sorted_records(
                        by_policy.get(direction, []) + by_admin.get(direction, [])
                    )
                )
                for direction in isolated
            }
    # A Deny of a cluster-wide policy selects no NetworkPolicy state, so what
    # it covers is a record of its own.
    for node_id, denies in cluster_wide.denies.items():
        nodes_by_id[node_id].metadata["cluster_network_deny"] = denies
    for node_id, rules in cluster_wide.rules.items():
        nodes_by_id[node_id].metadata["cluster_network_rules"] = rules
    for node_id, reached in host_reached.items():
        nodes_by_id[node_id].metadata["host_access"] = sorted(reached)
    for node_id in host_network:
        nodes_by_id[node_id].metadata["host_network"] = True

    # Recorded once every document is read, because a selector anywhere in
    # the scan decides which labels of a ClusterRole matter.
    for node_id, doc in cluster_roles.items():
        nodes_by_id[node_id].metadata.update(
            aggregation_metadata(doc, aggregation_keys, label_keys)
        )

    # 2d. RBAC bindings
    for binding in [*role_bindings, *cluster_role_bindings]:
        current_file[0] = binding["file"]
        doc = binding["doc"]
        namespace = binding["namespace"]
        in_cluster = doc["kind"] == "ClusterRoleBinding"
        role_ref = doc.get("roleRef") or {}
        role_node_id = role_ref_to_node_id(namespace, role_ref)
        if not role_node_id:
            continue

        grants = False
        for subject in doc.get("subjects") or []:
            subject_kind = subject.get("kind", "")
            subject_name = subject.get("name", "")
            subject_namespace = subject.get("namespace") or (
                "default" if in_cluster else namespace
            )
            if not subject_name:
                continue

            if subject_kind == "ServiceAccount":
                subject_node_id = f"identity:sa:{subject_namespace}:{subject_name}"
            elif subject_kind == "User":
                subject_node_id = f"identity:user:{subject_name}"
            elif subject_kind == "Group":
                subject_node_id = f"identity:group:{subject_name}"
            else:
                continue

            grants = True
            _add_node(nodes_by_id, subject_node_id, NodeType.IDENTITY, subject_name)
            edges.append(
                Edge(
                    from_node=subject_node_id,
                    to_node=role_node_id,
                    type=EdgeType.CROSSES_BOUNDARY,
                    evidence=[
                        Evidence(file=binding["file"], resource_name=binding["name"])
                    ],
                    # Where the role is granted. The same subject and role
                    # in another namespace is another grant.
                    to_boundary="cluster" if in_cluster else f"namespace:{namespace}",
                    reason=(
                        "ClusterRoleBinding grants permissions"
                        if in_cluster
                        else f"RoleBinding grants permissions in namespace {namespace}"
                    ),
                )
            )

        role_name = role_ref.get("name")
        if role_ref.get("kind") == "Role":
            known = ("Role", namespace, role_name) in declared or (
                namespace,
                role_name,
            ) in known_roles.ROLES
        else:
            known = (
                role_node_id in cluster_roles or role_name in known_roles.CLUSTER_ROLES
            )
        if grants and not known:
            gaps.append(
                CoverageGap(
                    "k8s.role_unresolved",
                    binding["file"],
                    binding["name"],
                    f"What the binding grants is unknown: {role_ref.get('kind')} "
                    f"{role_name} is absent from the scan input",
                )
            )

    # 2e. IAM identities that the aws-auth ConfigMap lets into the cluster
    for source_of, mapped in iam_mappings:
        targets = [
            (f"identity:group:{group}", group, "group") for group in mapped.groups
        ]
        user = f"identity:user:{mapped.user}"
        if user in nodes_by_id:
            targets.append((user, str(mapped.user), "user"))
        for target, target_name, form in targets:
            _add_node(nodes_by_id, mapped.identity, NodeType.IDENTITY, mapped.name)
            _add_node(nodes_by_id, target, NodeType.IDENTITY, target_name)
            edges.append(
                Edge(
                    from_node=mapped.identity,
                    to_node=target,
                    type=EdgeType.ASSUMES_IDENTITY,
                    evidence=[source_of],
                    reason=f"ConfigMap aws-auth maps the {mapped.text} to the {form}",
                )
            )

    # A collision names the resource as its node ID does, environment first.
    within = f"{environment}/" if environment else ""
    for (kind, scope, name), files in declared.items():
        if len(files) > 1:
            # Two renderings of one object, for example overlays of several
            # environments. Their relationships are merged into one node.
            resource = (
                f"{kind} {within}{scope}/{name}" if scope else f"{kind} {within}{name}"
            )
            gaps.extend(
                CoverageGap(
                    "k8s.node_id_collision",
                    file_path,
                    resource,
                    "Resource is declared more than once and is merged",
                )
                for file_path in set(files)
            )

    # A workload and a Service of one name are one node by design. Two
    # workloads of different kinds are two sets of pods in one node.
    shared: dict[tuple[str, str], list[str]] = {}
    for kind, scope, name in declared:
        if kind in POD_TEMPLATES:
            shared.setdefault((scope, name), []).append(kind)
    for (scope, name), kinds in shared.items():
        if len(kinds) > 1:
            gaps.extend(
                CoverageGap(
                    "k8s.node_id_collision",
                    file_path,
                    f"{kind} {within}{scope}/{name}",
                    "Workloads of different kinds share a namespace and name "
                    "and are merged",
                )
                for kind in kinds
                for file_path in set(declared[(kind, scope, name)])
            )

    deduped_edges = list({edge_key(edge): edge for edge in edges}.values())
    nodes = list(nodes_by_id.values())
    if environment:
        # Everything above resolved names within these manifests, as within
        # one cluster. Only now do the IDs say which environment that is.
        nodes = [replace(node, id=scoped_id(node.id, environment)) for node in nodes]
        deduped_edges = [
            replace(
                edge,
                from_node=scoped_id(edge.from_node, environment),
                to_node=scoped_id(edge.to_node, environment),
            )
            for edge in deduped_edges
        ]
        unmounted = [
            replace(
                edge,
                from_node=scoped_id(edge.from_node, environment),
                to_node=scoped_id(edge.to_node, environment),
            )
            for edge in unmounted
        ]
    return BoundaryGraph(
        unmounted=unmounted,
        nodes=nodes,
        edges=deduped_edges,
        coverage=ScanCoverage.collect(
            inputs,
            gaps,
            (
                (f"kubernetes-rendered:{rendered_by}",)
                if rendered_by
                else (("kubernetes-source",) if inputs else ())
            ),
            unread,
        ),
    )
