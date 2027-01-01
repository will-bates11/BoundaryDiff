"""Which Kubernetes service accounts a Google or an Azure identity lets in.

An annotation of a service account asks for the identity, and the identity
decides. A Google service account has an IAM binding for the member
serviceAccount:<project>.svc.id.goog[<namespace>/<name>], and an Azure
identity a federated credential whose subject is
system:serviceaccount:<namespace>:<name>.

The bindings are compared with the annotations of the scan, and nothing else
is said about them. So the coverage gap of such a resource stays, unless all
that it grants shows as the relationship of an annotated service account.
"""

import json
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any

from boundarydiff.model.environment import AZURE_IDENTITY_PREFIX, GOOGLE_ACCOUNT_PREFIX
from boundarydiff.parsers.collection_access import written_out

GOOGLE_EMAIL = r"[a-z0-9][a-z0-9-]*@[a-z0-9][a-z0-9.-]*\.gserviceaccount\.com"
GOOGLE_ACCOUNT = "google_service_account"
GOOGLE_POLICY_DATA = "google_iam_policy"
MEMBER = "google_service_account_iam_member"
BINDING = "google_service_account_iam_binding"
POLICY = "google_service_account_iam_policy"
AZURE_IDENTITY = "azurerm_user_assigned_identity"
CREDENTIAL = "azurerm_federated_identity_credential"
# The types that bind members to the roles of one thing, by the argument that
# names it.
PROJECT_MEMBER = "google_project_iam_member"
PROJECT_BINDING = "google_project_iam_binding"
PROJECT_POLICY = "google_project_iam_policy"
TARGETS = {
    MEMBER: "service_account_id",
    BINDING: "service_account_id",
    POLICY: "service_account_id",
    PROJECT_MEMBER: "project",
    PROJECT_BINDING: "project",
    PROJECT_POLICY: "project",
}
POLICIES = frozenset({POLICY, PROJECT_POLICY})
MEMBERS = frozenset({MEMBER, PROJECT_MEMBER})
# What the identity of a credential is called, in each version of the provider.
CREDENTIAL_IDENTITY = ("user_assigned_identity_id", "parent_id")

WORKLOAD_IDENTITY_USER = "roles/iam.workloadIdentityUser"
# The predefined roles that let a member have a token of the account.
LETTING_IN = frozenset({WORKLOAD_IDENTITY_USER, "roles/iam.serviceAccountTokenCreator"})

# Stands for what Terraform fills in. No member holds it.
OPEN = "\x00"
INTERPOLATION = re.compile(r"[$%]\{[^{}]*\}")
IDENTITY = re.compile(rf"(?:projects/[^/]+/serviceAccounts/)?({GOOGLE_EMAIL})")
ACCOUNT_ID = re.compile(r"[a-z0-9][a-z0-9-]*")
CLUSTER_MEMBER = re.compile(
    r"serviceAccount:[^\[\]]*(?:\.svc\.id\.goog|\x00)\[([^/\[\]]*)/([^/\[\]]*)\]"
)
CLUSTER_POOL = re.compile(
    r"principal(?:Set)?://.*/workloadIdentityPools/[^/]*\.svc\.id\.goog/(.*)"
)
POOL_ACCOUNT = re.compile(r"subject/ns/([^/]*)/sa/([^/]*)")
POOL_NAMESPACE = re.compile(r"namespace/([^/]*)")
GOOGLE_REFERENCE = re.compile(
    r"\$\{\s*((?:data\.)?google_service_account\.[A-Za-z_][\w-]*)"
    r"(?:\[[^\[\]]*\])?\.(?:name|id|email)\s*\}"
)
POLICY_REFERENCE = re.compile(
    r"\$\{\s*data\.google_iam_policy\.([A-Za-z_][\w-]*)\.policy_data\s*\}"
)
SUBJECT = re.compile(r"system:serviceaccount:([^:]+):([^:]+)")
EVERY = "*"


@dataclass(frozen=True)
class Admitted:
    """A service account that an identity lets in. A star stands for every
    namespace or name, and None for one that is not known."""

    namespace: str | None
    name: str | None
    # Whether the role of the binding is known to let it in.
    sure: bool = True

    @property
    def known(self) -> bool:
        return self.sure and self.namespace is not None and self.name is not None

    @property
    def of_cluster(self) -> bool:
        """Whether this is some service account, whichever it is."""
        return self.sure and (self.namespace is not None or self.name is not None)

    def is_account(self, namespace: str | None, name: str) -> bool | None:
        """Whether this is an account. A namespace of None is not compared."""
        parts = [_same(self.name, name)]
        if namespace is not None:
            parts.append(_same(self.namespace, namespace))
        if False in parts:
            return False
        return None if None in parts or not self.sure else True


@dataclass(frozen=True)
class Binding:
    """What one resource says about who an identity lets in."""

    file: str
    resource: str
    # The start of the node ID of the identity, and the whole of it or "".
    kind: str
    identity: str
    admitted: tuple[Admitted, ...]
    # Whether the resource does nothing but let these accounts in.
    whole: bool
    # Whether nobody but these accounts is let in. An account that is not
    # among them is refused only then, because a resource that adds one member
    # can have others in another repository. The credentials of an Azure
    # identity are taken to be in one place.
    complete: bool = True

    @property
    def settled(self) -> bool:
        """Whether every account that it lets in is written out."""
        return (
            bool(self.identity and self.admitted)
            and self.whole
            and all(
                item.known and EVERY not in (item.namespace, item.name)
                for item in self.admitted
            )
        )


@dataclass(frozen=True)
class RoleMembers:
    """Who a resource gives one role. What limits it, or what the source does
    not write out of it, makes it conditional."""

    role: Any
    members: Any
    conditional: bool = False


@dataclass(frozen=True)
class Declared:
    """A resource that binds members to the roles of a service account or of a
    project, which is the target."""

    file: str
    resource: str
    # What the evidence of a relationship calls the resource.
    label: str
    resource_type: str
    target: Any
    # None where the policy of the resource is not read.
    roles: tuple[RoleMembers, ...] | None


@dataclass
class Found:
    """The members that a binding lets in."""

    admitted: list[Admitted] = field(default_factory=list)
    whole: bool = True


def _same(written: str | None, value: str) -> bool | None:
    return None if written is None else written in (EVERY, value)


def _any(results: Iterable[bool | None]) -> bool | None:
    answers = set(results)
    return True if True in answers else None if None in answers else False


def lets_in(
    bindings: Iterable[Binding], identity: str, namespace: str | None, name: str
) -> bool | None:
    """Whether an identity lets a service account in, by the bindings.

    True as well where none of them says who the identity lets in, because its
    bindings can be anywhere. None where they do not settle it.
    """
    own: list[Admitted] = []
    unplaced: list[Admitted] = []
    complete = False
    for binding in bindings:
        if binding.identity == identity:
            own += binding.admitted
            complete = complete or binding.complete
        elif not binding.identity and identity.startswith(binding.kind):
            unplaced += binding.admitted
    if not any(item.of_cluster for item in own):
        return True
    answer = _any(item.is_account(namespace, name) for item in own)
    if answer is False and unplaced:
        # A binding of an identity that is not known can be one of this.
        other = _any(item.is_account(namespace, name) for item in unplaced)
        answer = False if other is False else None
    if answer is False and not complete:
        return None
    return answer


def _open(text: str) -> bool:
    # An interpolation with braces of its own is left as it is written.
    return OPEN in text or "{" in text


def _part(text: str) -> str | None:
    return None if _open(text) else text


def add_member(member: Any, sure: bool, found: Found) -> None:
    """Add who one member of a binding stands for."""
    text = INTERPOLATION.sub(OPEN, member) if isinstance(member, str) else OPEN
    if account := CLUSTER_MEMBER.fullmatch(text):
        found.admitted.append(
            Admitted(_part(account.group(1)), _part(account.group(2)), sure)
        )
        return
    if pool := CLUSTER_POOL.fullmatch(text):
        if account := POOL_ACCOUNT.fullmatch(pool.group(1)):
            namespace, name = map(_part, account.groups())
        elif within := POOL_NAMESPACE.fullmatch(pool.group(1)):
            namespace, name = _part(within.group(1)), EVERY
        elif pool.group(1) == EVERY:
            namespace, name = EVERY, EVERY
        else:
            namespace, name = None, None
        found.admitted.append(Admitted(namespace, name, sure))
        return
    # Someone who is not in a cluster, and whose access is not modeled.
    found.whole = False
    if text in ("allUsers", "allAuthenticatedUsers"):
        found.admitted.append(Admitted(EVERY, EVERY, sure))
    elif _open(text):
        found.admitted.append(Admitted(None, None, sure))


def _add(role: Any, members: Any, found: Found) -> None:
    """Add the members of one role."""
    if role != WORKLOAD_IDENTITY_USER:
        found.whole = False
    known = isinstance(role, str) and "${" not in role
    if known and role.startswith("roles/") and role not in LETTING_IN:
        return
    # A custom role can hold the permission as well.
    sure = known and role in LETTING_IN
    for member in members if isinstance(members, list) else [None]:
        add_member(member, sure, found)


def _google_node(value: Any) -> str:
    """Node ID of the Google service account that an argument names, or ""."""
    text = INTERPOLATION.sub(OPEN, value) if isinstance(value, str) else ""
    match = IDENTITY.fullmatch(text)
    return GOOGLE_ACCOUNT_PREFIX + match.group(1) if match else ""


def _email(account_id: Any, project: Any) -> str:
    """The address of a Google service account, or "" where it is not known."""
    if isinstance(account_id, str) and re.fullmatch(GOOGLE_EMAIL, account_id):
        return account_id
    if all(
        isinstance(part, str) and ACCOUNT_ID.fullmatch(part)
        for part in (account_id, project)
    ):
        return f"{account_id}@{project}.iam.gserviceaccount.com"
    return ""


def _bodies(content: dict, block: str, kind: str) -> Iterable[tuple[str, dict]]:
    entries = content.get(block)
    for entry in entries if isinstance(entries, list) else [entries]:
        found = entry.get(kind) if isinstance(entry, dict) else None
        for name, body in (found if isinstance(found, dict) else {}).items():
            if isinstance(body, dict):
                yield name, body


def declared_in_source(
    parsed: list[tuple[str, dict]], follow: Callable[[Any], Any]
) -> list[Declared]:
    """The bindings of Google service accounts and projects in a directory.

    follow gives the value in place of a local.
    """
    emails: dict[str, str] = {}
    policies: dict[str, Any] = {}
    for _, content in parsed:
        for block, prefix in (("resource", ""), ("data", "data.")):
            for name, body in _bodies(content, block, GOOGLE_ACCOUNT):
                email = _email(
                    *(follow(body.get(part)) for part in ("account_id", "project"))
                )
                key = f"{prefix}{GOOGLE_ACCOUNT}.{name}"
                # Two of one name are not told apart.
                emails[key] = email if emails.get(key, email) == email else ""
        for name, body in _bodies(content, "data", GOOGLE_POLICY_DATA):
            # The bindings that a dynamic block makes are not written out.
            unclear = name in policies or "dynamic" in body
            policies[name] = None if unclear else body.get("binding")

    def stated(reference: str) -> Any:
        if match := GOOGLE_REFERENCE.fullmatch(reference):
            return emails.get(match.group(1)) or reference
        return follow(reference)

    def text(value: Any) -> Any:
        return written_out(value, stated) if isinstance(value, str) else value

    def texts(value: Any) -> Any:
        value = follow(value)
        return [text(item) for item in value] if isinstance(value, list) else value

    def policy(body: dict) -> tuple[RoleMembers, ...] | None:
        data = follow(body.get("policy_data"))
        match = isinstance(data, str) and POLICY_REFERENCE.fullmatch(data)
        blocks = policies.get(match.group(1)) if match else None
        return _role_members([blocks] if isinstance(blocks, dict) else blocks, texts)

    result = []
    for file, content in parsed:
        for kind, target in TARGETS.items():
            for name, body in _bodies(content, "resource", kind):
                roles: tuple[RoleMembers, ...] | None
                if kind in POLICIES:
                    roles = policy(body)
                else:
                    members = (
                        [text(body.get("member"))]
                        if kind in MEMBERS
                        else texts(body.get("members"))
                    )
                    # What limits a binding is in no relationship.
                    limited = bool(body.get("condition")) or "dynamic" in body
                    roles = (RoleMembers(text(body.get("role")), members, limited),)
                result.append(
                    Declared(
                        file,
                        f"{kind}.{name}",
                        name,
                        kind,
                        text(body.get(target)),
                        roles,
                    )
                )
    return result


def _role_members(
    bindings: Any, members: Callable[[Any], Any] = lambda value: value
) -> tuple[RoleMembers, ...] | None:
    """The bindings of a policy, or None where it is not a list of them."""
    if not isinstance(bindings, list) or not all(
        isinstance(item, dict) for item in bindings
    ):
        return None
    return tuple(
        RoleMembers(
            item.get("role"), members(item.get("members")), bool(item.get("condition"))
        )
        for item in bindings
    )


def account_bindings(declared: Iterable[Declared]) -> list[Binding]:
    """Who the Google service accounts let in.

    A project that gives the role lets its members into every account that it
    has. It is a binding of an account that is not known.

    The client ID of an Azure identity, which an annotation names, is never in
    a source file, so its credentials are read from a plan alone.
    """
    result = []
    for item in declared:
        found = Found()
        if item.roles is None:
            found.whole = False
            found.admitted.append(Admitted(None, None))
        for given in item.roles or ():
            _add(given.role, given.members, found)
            if given.conditional:
                found.whole = False
        result.append(
            Binding(
                item.file,
                item.resource,
                GOOGLE_ACCOUNT_PREFIX,
                _google_node(item.target),
                tuple(found.admitted),
                found.whole,
                _is_complete(item),
            )
        )
    return result


def _is_complete(item: Declared) -> bool:
    """Whether nobody else can hold the role that lets a cluster in.

    Terraform removes the members that another repository adds to a policy, or
    to a binding of the role. A binding for one condition leaves the others.
    """
    if item.resource_type == POLICY:
        return True
    return item.resource_type == BINDING and any(
        given.role == WORKLOAD_IDENTITY_USER and not given.conditional
        for given in item.roles or ()
    )


@dataclass(frozen=True)
class PlannedResource:
    """A resource of a plan. value gives an argument of it, or None where it
    is unknown or sensitive, and refers the address of the one resource of a
    type that an unknown argument refers to, or ""."""

    address: str
    resource_type: str
    value: Callable[[str], Any]
    refers: Callable[[str, str], str]


def declared_in_plan(file: str, resources: list[PlannedResource]) -> list[Declared]:
    """The bindings of Google service accounts and projects in a plan."""
    emails: dict[str, str] = {}
    for item in resources:
        if item.resource_type == GOOGLE_ACCOUNT:
            email = item.value("email")
            emails[item.address] = (
                email
                if isinstance(email, str)
                else _email(item.value("account_id"), item.value("project"))
            )

    result = []
    for item in resources:
        argument = TARGETS.get(item.resource_type)
        if argument is None:
            continue
        target = item.value(argument)
        if target is None:
            target = emails.get(item.refers(argument, GOOGLE_ACCOUNT))
        if item.resource_type in POLICIES:
            roles = _role_members(_policy_bindings(item.value("policy_data")))
        else:
            members = (
                [item.value("member")]
                if item.resource_type in MEMBERS
                else item.value("members")
            )
            # A plan writes an empty list where there is no condition.
            limited = item.value("condition") != []
            roles = (RoleMembers(item.value("role"), members, limited),)
        result.append(
            Declared(
                file, item.address, item.address, item.resource_type, target, roles
            )
        )
    return result


def credential_bindings(file: str, resources: list[PlannedResource]) -> list[Binding]:
    """Who the Azure identities of a plan let in."""
    clients: dict[str, str] = {}
    for item in resources:
        if item.resource_type == AZURE_IDENTITY:
            identity, client = item.value("id"), item.value("client_id")
            if isinstance(identity, str) and isinstance(client, str):
                # Azure does not tell the cases of an ID apart.
                clients[identity.lower()] = AZURE_IDENTITY_PREFIX + client.lower()

    result = []
    for item in resources:
        if item.resource_type != CREDENTIAL:
            continue
        identity = ""
        for argument in CREDENTIAL_IDENTITY:
            named = item.value(argument)
            if isinstance(named, str):
                identity = clients.get(named.lower(), "")
        subject = item.value("subject")
        admitted: tuple[Admitted, ...] = ()
        if not isinstance(subject, str):
            admitted = (Admitted(None, None),)
        elif match := SUBJECT.fullmatch(subject):
            admitted = (Admitted(*match.groups()),)
        result.append(
            Binding(file, item.address, AZURE_IDENTITY_PREFIX, identity, admitted, True)
        )
    return result


def _policy_bindings(text: Any) -> Any:
    try:
        policy = json.loads(text) if isinstance(text, str) else None
    except (json.JSONDecodeError, RecursionError):
        return None
    return policy.get("bindings") if isinstance(policy, dict) else None
