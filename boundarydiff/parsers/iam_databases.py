"""IAM statements that let a principal connect to a relational database.

A database of RDS is reached over the network with a login of its own, and
IAM can stand in for that login in two ways. `rds-db:connect` gives a token
that a database or a proxy takes in place of a password, and its ARN names
the database by an ID that AWS gives. The Data API runs statements on a
cluster, which its ARN names by the identifier that the resource states.

A policy is related to the databases that such a statement names, as reads and
as writes, because the database decides what the login may do. A statement
that allows every action on everything is not related: it names neither the
databases nor their service, and the privilege flags are about it.
"""

import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any

from boundarydiff.model.boundary import EdgeType
from boundarydiff.parsers.iam_datastores import (
    INTERPOLATED,
    MARK,
    NOT_AN_ARN,
    NOT_DECLARED,
    NOT_WRITTEN,
    OTHER_RESOURCE,
    PLANNED_REFERENCE,
    REFERENCE,
    STAND_INS,
    TOO_MANY,
    UNDECLARED,
    Declarations,
    Grants,
    _action,
    _as_list,
    _matches,
    _may_match_under,
    _strings,
    _TooMany,
    _written,
    datastore_grants,
)

INSTANCE = "aws_db_instance"
CLUSTER = "aws_rds_cluster"
PROXY = "aws_db_proxy"
# Type -> the argument for the name, the attribute that holds the ID that an
# rds-db ARN has, and what each such ID starts with. The ARN of a proxy ends
# with its ID.
DATABASE_TYPES = {
    INSTANCE: ("identifier", "resource_id", "db-"),
    CLUSTER: ("cluster_identifier", "cluster_resource_id", "cluster-"),
    PROXY: ("name", "arn", "prx-"),
}


@dataclass(frozen=True)
class DatabaseAccess:
    # The service of the actions, and the start of the names that connect.
    service: str
    actions: tuple[str, ...]
    # The service of the ARN, and what stands before the name in it.
    arn_service: str
    prefix: str
    resource_types: tuple[str, ...]
    # Whether the name in the ARN is the ID that AWS gives, with the name of a
    # login after it.
    by_id: bool


ACCESSES = (
    DatabaseAccess(
        "rds-db", ("connect",), "rds-db", "dbuser:", tuple(DATABASE_TYPES), True
    ),
    DatabaseAccess(
        "rds-data",
        ("batchexecute", "execute"),
        "rds",
        "cluster:",
        (CLUSTER,),
        False,
    ),
)
# The key of a resource in a plan can hold a slash.
BEFORE_LOGIN = re.compile(f"(?:{MARK}[^{MARK}]*{MARK}|[^/])*")
NOT_MATCHED = (
    "a Resource names a database that cannot be matched against those of the scan"
)
MAY_NAME = {
    True: "a Resource with a wildcard may name a database whose resource ID is "
    "not known",
    False: "a Resource with a wildcard may name a database cluster whose name is "
    "not written out",
}


@dataclass(frozen=True)
class Database:
    """A database, a cluster or a proxy of the scan."""

    node_id: str
    resource_type: str
    # The label that a reference names it by, or its address in a plan.
    label: str
    name: str | None = None
    resource_id: str | None = None

    @property
    def token(self) -> str:
        return f"{MARK}{self.node_id}{MARK}"

    @property
    def id_token(self) -> str:
        """What stands for its ID, which starts as every ID of its type."""
        return DATABASE_TYPES[self.resource_type][2] + self.token


def database(
    node_id: str,
    resource_type: str,
    label: str,
    value_of: Callable[[str], Any],
) -> Database:
    """A database, with what the values of its arguments say of it."""

    def stated(argument: str) -> str | None:
        value = value_of(argument)
        known = isinstance(value, str) and value and "${" not in value
        return value if known else None

    name, identity, start = DATABASE_TYPES[resource_type]
    resource_id = stated(identity)
    if resource_id:
        resource_id = resource_id.rpartition(":")[2]
        if not resource_id.startswith(start):
            resource_id = None
    return Database(node_id, resource_type, label, stated(name), resource_id)


class Databases:
    """The databases that the statements of one directory or plan can name."""

    def __init__(self, items: Iterable[Database], by_address: bool = False) -> None:
        self.items = list(items)
        self.by_label = {(item.resource_type, item.label): item for item in self.items}
        self.by_address = by_address
        # For each access: what an ARN can hold for a database -> the ones.
        self.forms: dict[str, dict[str, list[Database]]] = {}
        # Those for which it cannot be told what an ARN holds for them.
        self.unknown: dict[str, list[Database]] = {}
        for access in ACCESSES:
            forms = self.forms.setdefault(access.service, {})
            unknown = self.unknown.setdefault(access.service, [])
            for item in self.items:
                if item.resource_type not in access.resource_types:
                    continue
                forms.setdefault(
                    item.id_token if access.by_id else item.token, []
                ).append(item)
                known = item.resource_id if access.by_id else item.name
                if known is None:
                    unknown.append(item)
                else:
                    forms.setdefault(known, []).append(item)

    def in_place(self, text: str) -> str:
        """The text with a stand-in for each reference to a database."""

        def stand_in(whole: str, resource_type: str, label: str, attribute: str) -> str:
            if resource_type not in DATABASE_TYPES:
                return whole
            name, identity, _ = DATABASE_TYPES[resource_type]
            item = self.by_label.get((resource_type, label))
            if resource_type == PROXY:
                # Its ARN is one of RDS and holds the ID, which no expression
                # that is read here takes out of it.
                return whole
            if attribute == identity:
                return item.id_token if item else UNDECLARED
            token = item.token if item else UNDECLARED
            if attribute == "arn":
                kind = "cluster" if resource_type == CLUSTER else "db"
                return f"arn:aws:rds:::{kind}:{token}"
            # The id of an instance is not its identifier in every version of
            # the provider.
            if attribute == name or (attribute == "id" and resource_type == CLUSTER):
                return token
            return whole

        if self.by_address:
            text = PLANNED_REFERENCE.sub(
                lambda match: stand_in(match[0], match[2], match[1], match[3]), text
            )
        return REFERENCE.sub(
            lambda match: stand_in(
                match[0], match[1], match[2], match[3].removeprefix(".")
            ),
            text,
        )


def _allowed(statement: dict, access: DatabaseAccess) -> tuple[bool, bool]:
    """Whether a statement allows the access, and whether it names the
    service in doing so."""
    if "NotAction" in statement:
        left_out = filter(None, map(_action, _strings(statement["NotAction"])))
        return (
            not any(
                _matches(service, access.service)
                and any(_matches(name, action) for action in access.actions)
                for service, name in left_out
            ),
            False,
        )
    allowed = named = False
    for service, name in filter(None, map(_action, _strings(statement.get("Action")))):
        if _matches(service, access.service) and any(
            _may_match_under(name, action) for action in access.actions
        ):
            allowed = True
            named = named or bool(service.strip("*"))
    return allowed, named


def _named(text: str, access: DatabaseAccess, named: bool) -> tuple[str | None, str]:
    """What a Resource holds in the place of a database: a pattern for its
    name, or the cause for which that is not known, or neither where the
    Resource is about something else."""
    if text == "*":
        return ("*" if named else None), ""
    if text.startswith(OTHER_RESOURCE):
        return None, ""
    parts = text.split(":", 5)
    if len(parts) < 6:
        if INTERPOLATED in text or OTHER_RESOURCE in text:
            return None, NOT_WRITTEN
        # IAM takes an ARN or a star, so anything else names nothing.
        return None, NOT_AN_ARN if "*" in text or "?" in text else ""
    service, resource = parts[2], parts[5]
    if INTERPOLATED in service or OTHER_RESOURCE in service:
        return None, NOT_WRITTEN
    if not _matches(service, access.arn_service):
        return None, ""
    if not named and not service.strip("*"):
        return None, ""
    if resource.startswith(access.prefix):
        name = resource[len(access.prefix) :]
        if access.by_id:
            name = BEFORE_LOGIN.match(name)[0]
    elif _may_match_under(resource, access.prefix):
        # A wildcard in the place of the kind of resource, so the rest can
        # be anything.
        name = "*"
    elif resource.startswith((INTERPOLATED, OTHER_RESOURCE)):
        return None, NOT_WRITTEN
    else:
        return None, ""
    if UNDECLARED in name:
        return None, NOT_DECLARED
    if INTERPOLATED in name or OTHER_RESOURCE in name:
        return None, NOT_WRITTEN
    return name, ""


def _read(
    statements: Any,
    databases: Databases,
    declared: Declarations,
    follow: Callable[[Any], Any],
    found: Grants,
) -> None:
    def matched(pattern: str, forms: dict[str, list[Database]]) -> list[Database]:
        if "*" not in pattern and "?" not in pattern:
            return forms.get(pattern, [])
        return [
            item
            for form, items in forms.items()
            if _matches(pattern, form, declared)
            for item in items
        ]

    for statement in _as_list(statements):
        if not isinstance(statement, dict) or statement.get("Effect") == "Deny":
            continue
        allowed = [
            (access, named)
            for access in ACCESSES
            for allows, named in [_allowed(statement, access)]
            if allows
        ]
        if not allowed:
            continue
        excluding = "NotResource" in statement
        written = [
            _written(databases.in_place(value), declared)
            for value in _strings(
                [
                    follow(item)
                    for item in _as_list(
                        statement.get("NotResource" if excluding else "Resource")
                    )
                ]
            )
            if not any(stand_in in value for stand_in in STAND_INS)
        ]
        for access, named in allowed:
            forms = databases.forms[access.service]
            unknown = databases.unknown[access.service]
            patterns = []
            resolved = True
            for text in written:
                pattern, cause = _named(text, access, named)
                if cause:
                    found.problem(cause)
                    resolved = False
                elif pattern is not None:
                    patterns.append(pattern)
            if excluding:
                if named and resolved:
                    left_out = {
                        item.node_id
                        for pattern in patterns
                        for item in matched(pattern, forms)
                    }
                    _add(
                        found,
                        (
                            item
                            for item in databases.items
                            if item.resource_type in access.resource_types
                            and item.node_id not in left_out
                        ),
                    )
                continue
            for pattern in patterns:
                items = set(matched(pattern, forms))
                _add(found, items)
                if "*" not in pattern and "?" not in pattern:
                    if not items:
                        found.problem(NOT_MATCHED)
                elif any(
                    item not in items
                    and (
                        not access.by_id
                        or _may_match_under(
                            pattern, DATABASE_TYPES[item.resource_type][2], declared
                        )
                    )
                    for item in unknown
                ):
                    found.problem(MAY_NAME[access.by_id])


def _add(found: Grants, items: Iterable[Database]) -> None:
    for item in items:
        found.targets.setdefault(item.node_id, set()).update(
            (EdgeType.READS, EdgeType.WRITES)
        )


def policy_grants(
    statements: Any,
    declared: Declarations,
    databases: Databases,
    follow: Callable[[Any], Any] = lambda value: value,
) -> Grants:
    """What the statements of a policy allow on the datastores of a scan."""
    found = datastore_grants(statements, declared, follow)
    try:
        _read(statements, databases, declared, follow, found)
    except _TooMany:
        found.problem(TOO_MANY)
    return found
