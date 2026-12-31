"""Buckets, tables and the like, and the IAM statements that grant access.

An S3 bucket and a DynamoDB table are in no security group: IAM alone decides
what reaches them. So it is for the clusters of Aurora DSQL, the tables of
Keyspaces and Timestream, the directory buckets of S3, and the buckets of S3
Tables and S3 Vectors, and what is said of a bucket or table below holds for
each. Each is a datastore
node, and a policy document is related to the ones that its Allow statements
name, as reads, as writes, or as both.

A relationship says what the document allows. What a Deny, a Condition, a
permissions boundary, or a policy on the bucket itself takes away is not
evaluated, so AWS can grant less than a relationship shows and never more
than the statements that were read.
"""

import re
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Mapping

from boundarydiff.model.boundary import Edge, EdgeType, Evidence, Node, NodeType


@dataclass(frozen=True)
class GrantedType:
    # The service of the actions and of the ARN.
    service: str
    # The argument that holds the name in AWS.
    name_argument: str
    # What a message calls one.
    noun: str
    # What stands before the name in the resource part of an ARN.
    prefix: str = ""
    # Whether the ARN carries a region and an account. An S3 ARN with either
    # is an access point or a job, and not a bucket.
    regional: bool = True
    # For one whose ARN holds the name of what it is in before its own: the
    # argument for that name, and what stands between the two. Both and what
    # is between them are then the name of it here.
    container_argument: str = ""
    between: str = ""

    def arn(self, name: str) -> str:
        return f"arn:aws:{self.service}:::{self.prefix}{name}"

    def stated(self, value_of: Callable[[str], Any]) -> str | None:
        """The name, where the arguments write it out."""
        names = [
            value_of(argument)
            for argument in (self.container_argument, self.name_argument)
            if argument
        ]
        if all(isinstance(name, str) and name and "${" not in name for name in names):
            return self.between.join(names)
        return None

    def end(self, resource: str) -> int:
        """Where the name ends in the resource part of an ARN: at the first
        slash after it."""
        end = resource.find("/", len(self.prefix))
        if end >= 0 and self.between:
            end = resource.find("/", end + len(self.between))
        return len(resource) if end < 0 else end


GRANTED_TYPES: Dict[str, GrantedType] = {
    "aws_s3_bucket": GrantedType("s3", "bucket", "bucket", regional=False),
    "aws_s3_directory_bucket": GrantedType(
        "s3express", "bucket", "directory bucket", "bucket/"
    ),
    "aws_dynamodb_table": GrantedType("dynamodb", "name", "table", "table/"),
    # AWS gives a cluster its identifier, so only a plan can know it.
    "aws_dsql_cluster": GrantedType("dsql", "identifier", "cluster", "cluster/"),
    "aws_keyspaces_table": GrantedType(
        "cassandra",
        "table_name",
        "table",
        "/keyspace/",
        container_argument="keyspace_name",
        between="/table/",
    ),
    "aws_timestreamwrite_table": GrantedType(
        "timestream",
        "table_name",
        "table",
        "database/",
        container_argument="database_name",
        between="/table/",
    ),
    "aws_s3tables_table_bucket": GrantedType(
        "s3tables", "name", "table bucket", "bucket/"
    ),
    "aws_s3vectors_vector_bucket": GrantedType(
        "s3vectors", "vector_bucket_name", "vector bucket", "bucket/"
    ),
}
# The one of them whose name no other has, in any account or region. A table of
# a name can exist in each, and two directories can be two of those.
BUCKET = "aws_s3_bucket"
DIRECTORY_BUCKET = "aws_s3_directory_bucket"
# The attributes of a bucket or table that are an ARN of it or of a part
# of it.
ARN_ATTRIBUTES = ("arn", "stream_arn", "vector_bucket_arn")
# The resources whose ARN is that of one of them with more after it -> the
# type of that one, the argument that names it or holds its ARN, and the
# attribute that is the ARN of the part.
PART_OF = {
    "aws_s3tables_table": ("aws_s3tables_table_bucket", "table_bucket_arn", "arn"),
    "aws_s3vectors_index": (
        "aws_s3vectors_vector_bucket",
        "vector_bucket_name",
        "index_arn",
    ),
}
# Type -> an argument that names a datastore by its ARN and is an attribute as
# well. The examples of the provider pass the bucket on from resource to
# resource, so a reference to one stands for what the argument says.
REPEATED = {
    "aws_s3tables_namespace": "table_bucket_arn",
    "aws_s3tables_table": "table_bucket_arn",
}
# What the tables with two names are in -> the argument for its name, the type
# of the tables, and what its ARN ends with.
CONTAINERS = {
    "aws_keyspaces_keyspace": ("name", "aws_keyspaces_table", "/"),
    "aws_timestreamwrite_database": (
        "database_name",
        "aws_timestreamwrite_table",
        "",
    ),
}
# Type -> the argument of it that a reading of the grants needs, for the types
# that are no datastore of their own.
RELATED_ARGUMENTS = {
    **REPEATED,
    **{part: argument for part, (_, argument, _) in PART_OF.items()},
    **{container: argument for container, (argument, _, _) in CONTAINERS.items()},
}
# The types of the other resources of those services. The ARN of one, such
# as an object or an access point, names a bucket or a table.
SERVICE_TYPES = (
    "aws_dsql",
    "aws_dynamodb",
    "aws_keyspaces",
    "aws_s3",
    "aws_timestreamwrite",
)

READING = "IAM policy allows reading"
WRITING = "IAM policy allows writing"
REASONS = {EdgeType.READS: READING, EdgeType.WRITES: WRITING}
UNRESOLVED = "terraform.datastore_grant_unresolved"
NOT_WRITTEN = "a Resource is not written out"
NOT_DECLARED = "a Resource refers to a datastore that is not declared"
NOT_AN_ARN = "a Resource with a wildcard is not an ARN"
TOO_MANY = "the statements are too many to match against the datastores"

# Characters that matching the statements of one directory or one plan may
# examine. Source files and plans are untrusted input, and a pattern of many
# stars costs the product of its length and that of each name it is compared
# with. A reference and a written name are looked up and not compared with
# every bucket and table, so wildcards are what spends this.
MAX_MATCH_STEPS = 20_000_000

# The start of the name of an action that only reads. Any other action
# counts as one that writes, so that an action this list does not know is
# not shown as less than it is.
READ_ACTIONS = (
    "batchget",
    "conditioncheck",
    "describe",
    "get",
    "list",
    "partiqlselect",
    "query",
    "scan",
)

# The words of one service for reading. In another they can mean anything.
SERVICE_READS = {
    "aoss": ("readdocument",),
    "cassandra": ("select",),
    # Unload reads a table and writes to a bucket, which is an action of S3.
    "timestream": ("preparequery", "select", "unload"),
}
# The start of the name of an action that reads and writes. What a connection
# may do is up to the database, and a session with a directory bucket reads
# and writes its objects.
SERVICE_CONNECTS = {"dsql": ("dbconnect",), "s3express": ("createsession",)}

# Stand-ins for the parts of a Resource that are not text. None of them is a
# character of an ARN, and a Resource that holds one is not read.
INTERPOLATED = "\x00"
MARK = "\x01"
OTHER_RESOURCE = "\x02"
UNDECLARED = "\x03"
STAND_INS = (INTERPOLATED, MARK, OTHER_RESOURCE, UNDECLARED)

# A second $ in front of a reference makes it text.
REFERENCE = re.compile(
    r"(?<!\$)\$\{\s*([a-z][a-z0-9_]*)\.([A-Za-z_][A-Za-z0-9_-]*)(?:\[[^\[\]]*\])?"
    r"((?:\.[A-Za-z_][A-Za-z0-9_]*)*)\s*\}"
)
# A reference to a resource by the address that a plan has for it.
PLANNED_REFERENCE = re.compile(
    r"\$\{((?:module\.[\w-]+(?:\[(?:[0-9]+|\"(?:[^\"\\]|\\.)*\")\])?\.)*"
    r"(aws_[a-z0-9_]+)\.[\w-]+(?:\[(?:[0-9]+|\"(?:[^\"\\]|\\.)*\")\])?)\.(\w+)\}",
    re.S,
)
# The data sources that look one up by the argument that also names it in a
# resource.
LOOKED_UP_TYPES = (BUCKET, "aws_dynamodb_table")
# A data source that looks up a bucket or a table, and the attribute of it.
DATA_REFERENCE = re.compile(
    r"(?<!\$)\$\{\s*data\.("
    + "|".join(LOOKED_UP_TYPES)
    + r")\.([A-Za-z_][A-Za-z0-9_-]*)"
    r"(?:\[[^\[\]]*\])?\.([A-Za-z_][A-Za-z0-9_]*)\s*\}"
)
# The name of a bucket or a table. A star or a slash in the place of one would
# be read as part of a pattern.
NAME = re.compile(r"[A-Za-z0-9_.-]+")
BRACES = re.compile(r"\$?\{|\}|[^{}$]+|\$")
STARS = re.compile(r"\*{2,}")
MARKED = re.compile(f"{MARK}[^{MARK}]*{MARK}")
# What a reference can start with that is not the type of a resource.
NOT_A_RESOURCE = frozenset(
    {"count", "data", "each", "local", "module", "path", "self", "terraform", "var"}
)


@dataclass(frozen=True)
class Declared:
    """A bucket or table of the scan."""

    node_id: str
    resource_type: str
    # The name in AWS, where the scan knows it.
    name: str | None = None
    # The label that a reference of its directory names it by.
    label: str = ""

    @property
    def token(self) -> str:
        """What stands for it in a Resource that refers to it."""
        return f"{MARK}{self.node_id}{MARK}"


class _TooMany(Exception):
    """Matching has examined as many characters as it may."""


class Declarations:
    """The buckets and tables that the statements of one directory or one
    plan can name, and what is left of the cost of matching them."""

    def __init__(
        self,
        declared: Iterable[Declared],
        reserved: Iterable[str] = (),
        elsewhere: Mapping[str, List[str]] | None = None,
        looked_up: Mapping[tuple[str, str], Any] | None = None,
        related: Mapping[tuple[str, str], Any] | None = None,
        by_address: bool = False,
    ) -> None:
        """reserved holds node IDs that a datastore outside this directory
        has and that a bucket or table of that name must not be given.
        elsewhere holds the nodes of the buckets that carry a name in any
        directory of the scan. looked_up holds the name that each data source
        of a bucket or table states, by its type and label. related holds
        what each resource of RELATED_ARGUMENTS states, in the same way.
        by_address says that a label is the address of a planned resource.
        """
        self.by_address = by_address
        self.related = related or {}
        self.elsewhere = elsewhere or {}
        self.looked_up = looked_up or {}
        items = list(declared)
        self.taken = {item.node_id for item in items} | set(reserved)
        self.tokens = {(item.resource_type, item.label): item.token for item in items}
        self.steps = MAX_MATCH_STEPS
        # Each with the resource part of its ARN, in each form.
        self.of_type: Dict[str, list[tuple[Declared, list[str]]]] = {}
        self.by_token: Dict[str, tuple[Declared, list[str]]] = {}
        self.by_name: Dict[tuple[str, str], list[tuple[Declared, list[str]]]] = {}
        self.unnamed: Dict[str, list[Declared]] = {}
        for item in items:
            entry = item, _starts(item, GRANTED_TYPES[item.resource_type])
            self.of_type.setdefault(item.resource_type, []).append(entry)
            self.by_token[item.token] = entry
            if item.name is None:
                self.unnamed.setdefault(item.resource_type, []).append(item)
            else:
                stated = item.resource_type, item.name
                self.by_name.setdefault(stated, []).append(entry)

    def spend(self, count: int) -> None:
        self.steps -= count
        if self.steps < 0:
            raise _TooMany

    def compared(
        self, pattern: str, resource_type: str
    ) -> list[tuple[Declared, list[str]]]:
        """The buckets or tables that a pattern has to be compared with.

        A reference is to one of them, and a pattern that states a name is
        about those that carry it. Neither can match another, so only a
        wildcard in the place of the name is compared with every one.
        """
        marked = MARKED.search(pattern)
        if marked:
            entry = self.by_token.get(marked.group())
            return [entry] if entry and entry[0].resource_type == resource_type else []
        name = _stated_name(pattern, GRANTED_TYPES[resource_type])
        if name:
            return self.by_name.get((resource_type, name), [])
        return self.of_type.get(resource_type, [])


@dataclass
class Grants:
    """What the statements of one document allow on buckets and tables."""

    # Node ID -> the kinds of access.
    targets: Dict[str, set] = field(default_factory=dict)
    # The nodes of buckets and tables that are named and not declared.
    named: Dict[str, Node] = field(default_factory=dict)
    # Why a statement could not be matched.
    problems: List[str] = field(default_factory=list)

    def problem(self, cause: str) -> None:
        # A cause can stand more than once. The coverage of a scan keeps
        # each gap once.
        self.problems.append(cause)


def without_expressions(text: str, mark: str) -> str:
    """The text with a mark for each pair of braces, with all that is in it.

    Read once from start to end, because the nesting is up to whoever wrote
    the text.
    """
    parts: List[str] = []
    opened: List[int] = []
    for part in BRACES.findall(text):
        if part == "}" and opened:
            del parts[opened.pop() :]
            part = mark
        elif part.endswith("{"):
            opened.append(len(parts))
        parts.append(part)
    return "".join(parts)


def _single_stars(pattern: str) -> str:
    """The pattern with one star for a run of them, which matches the same.

    The time to match grows with the square of the length of a run.
    """
    return STARS.sub("*", pattern)


def _after(pattern: str, text: str, cost: Declarations | None = None) -> set[int]:
    """The places in an IAM pattern that reading a text can end at.

    A star stands for any characters and a question mark for one. A star is
    taken to reach across the colons of an ARN as well, which shows no less
    than IAM grants. cost is charged for the places that are examined. The
    name of an action is matched without it, against a few short words.
    """

    def closed(places: Iterable[int]) -> set[int]:
        result = set()
        for place in places:
            result.add(place)
            while place < len(pattern) and pattern[place] == "*":
                place += 1
                result.add(place)
        return result

    places = closed({0})
    for char in text:
        if cost is not None:
            cost.spend(len(places))
        following = set()
        for place in places:
            if place == len(pattern):
                continue
            if pattern[place] == "*":
                following.add(place)
            elif pattern[place] in ("?", char):
                following.add(place + 1)
        places = closed(following)
        if not places:
            break
    return places


def _matches(pattern: str, text: str, cost: Declarations | None = None) -> bool:
    pattern = _single_stars(pattern)
    return len(pattern) in _after(pattern, text, cost)


def _may_match_under(
    pattern: str, start: str, cost: Declarations | None = None
) -> bool:
    """Whether the pattern matches some text that begins with the start."""
    return bool(_after(_single_stars(pattern), start, cost))


def _may_match_inside(pattern: str, start: str, cost: Declarations) -> bool:
    """Whether the pattern matches some text that is longer than the start.

    The start is the ARN of a bucket or table with its slash, and what
    follows is a key or an index, which is never empty.
    """
    pattern = _single_stars(pattern)
    return any(place < len(pattern) for place in _after(pattern, start, cost))


def _covers_under(pattern: str, start: str, cost: Declarations) -> bool:
    """Whether the pattern matches every text that begins with the start."""
    pattern = _single_stars(pattern)
    return any(pattern[place:] == "*" for place in _after(pattern, start, cost))


def _strings(value: Any) -> list[str]:
    values = value if isinstance(value, list) else [value]
    return [item for item in values if isinstance(item, str)]


def _action(action: str) -> tuple[str, str] | None:
    """The service and the name of an action, in lower case."""
    text = action.lower()
    if "${" in text:
        # Terraform fills it in. The document is reported as unevaluated.
        return None
    if text == "*":
        return "*", "*"
    service, colon, name = text.partition(":")
    return (service, name) if colon else None


def access_kinds(statement: dict, service: str) -> set:
    """Whether an Allow statement reads, writes, or both, on a service."""
    if "NotAction" in statement:
        # Everything but the listed actions. Only a listed entry that is the
        # whole service takes the service out.
        left_out = filter(None, map(_action, _strings(statement["NotAction"])))
        if any(_matches(named, service) and name == "*" for named, name in left_out):
            return set()
        return {EdgeType.READS, EdgeType.WRITES}
    kinds = set()
    reading = READ_ACTIONS + SERVICE_READS.get(service, ())
    connecting = SERVICE_CONNECTS.get(service, ())
    for action in filter(None, map(_action, _strings(statement.get("Action")))):
        named, name = action
        if not _matches(named, service):
            continue
        if name.startswith(reading):
            # A wildcard after such a start matches only names with it.
            kinds.add(EdgeType.READS)
            continue
        kinds.add(EdgeType.WRITES)
        if any(_may_match_under(name, start) for start in reading + connecting):
            kinds.add(EdgeType.READS)
    return kinds


def passed_on(value: Any, related: Mapping[tuple[str, str], Any]) -> Any:
    """What a reference to an argument of another resource stands for."""
    seen = set()
    while isinstance(value, str) and (match := REFERENCE.fullmatch(value.strip())):
        resource_type, label, attribute = match.groups()
        if attribute != f".{REPEATED.get(resource_type)}":
            break
        if (resource_type, label) in seen:
            return None
        seen.add((resource_type, label))
        value = related.get((resource_type, label))
    return value


def container_name(value: Any, related: Mapping[tuple[str, str], Any]) -> str | None:
    """The name of a keyspace or a database, for a reference to that name."""
    match = REFERENCE.fullmatch(value) if isinstance(value, str) else None
    if match is None or match.group(1) not in CONTAINERS:
        return None
    resource_type, label, attribute = match.groups()
    if attribute != f".{CONTAINERS[resource_type][0]}":
        return None
    name = related.get((resource_type, label))
    return name if isinstance(name, str) and NAME.fullmatch(name) else None


def _written(value: str, declared: Declarations) -> str:
    """A Resource with a stand-in for each part that Terraform fills in."""

    def looked_up(match: re.Match) -> str:
        resource_type, label, attribute = match.groups()
        kind = GRANTED_TYPES[resource_type]
        name = declared.looked_up.get((resource_type, label))
        if isinstance(name, str) and NAME.fullmatch(name):
            if attribute in ARN_ATTRIBUTES:
                return kind.arn(name)
            if attribute in ("id", kind.name_argument):
                return name
        return INTERPOLATED

    def planned(match: re.Match) -> str:
        address, resource_type, attribute = match.groups()
        if resource_type in GRANTED_TYPES:
            return token_of(resource_type, address, attribute)
        # Only the kind of resource decides what is said of any other.
        return REFERENCE.sub(replaced, f"${{{resource_type}.planned.{attribute}}}")

    def token_of(resource_type: str, label: str, attribute: str) -> str:
        kind = GRANTED_TYPES[resource_type]
        token = declared.tokens.get((resource_type, label), UNDECLARED)
        if attribute in ARN_ATTRIBUTES:
            return kind.arn(token)
        # The ID that Terraform gives one with two names is neither.
        if attribute == kind.name_argument or (
            attribute == "id" and not kind.container_argument
        ):
            return token
        return INTERPOLATED

    def replaced(match: re.Match) -> str:
        resource_type, label = match.group(1), match.group(2)
        attribute = match.group(3).lstrip(".")
        if attribute == REPEATED.get(resource_type):
            return whole(match.group())
        if resource_type in PART_OF:
            return part(resource_type, label, attribute)
        if resource_type in CONTAINERS:
            argument, inside, end = CONTAINERS[resource_type]
            name = container_name(match.group(), declared.related)
            if name is None and attribute == "arn":
                name = container_name(
                    f"${{{resource_type}.{label}.{argument}}}", declared.related
                )
                name = name and GRANTED_TYPES[inside].arn(name) + end
            return name or INTERPOLATED
        kind = GRANTED_TYPES.get(resource_type)
        if kind is None:
            # Only the ARN of a resource of another service is known to name
            # no bucket and no table. Any other value can hold one.
            elsewhere = (
                resource_type not in NOT_A_RESOURCE
                and not resource_type.startswith(SERVICE_TYPES)
                and (attribute == "arn" or attribute.endswith("_arn"))
            )
            return OTHER_RESOURCE if elsewhere else INTERPOLATED
        return token_of(resource_type, label, attribute)

    def part(resource_type: str, label: str, attribute: str) -> str:
        """The ARN of a part, as that of what it is in with a slash."""
        kind, argument, arn = PART_OF[resource_type]
        if attribute != arn:
            return INTERPOLATED
        named = whole(declared.related.get((resource_type, label)))
        if not argument.endswith("_arn"):
            named = GRANTED_TYPES[kind].arn(named)
        return f"{named}/{INTERPOLATED}"

    def whole(named: Any) -> str:
        """What a part is in, as its argument names it."""
        named = passed_on(named, declared.related)
        if not isinstance(named, str):
            return INTERPOLATED
        if any(f"{inner}." in named for inner in (*PART_OF, *REPEATED)):
            # No part is in another, and one could be written to be in itself.
            return INTERPOLATED
        if any(stand_in in named for stand_in in STAND_INS):
            return INTERPOLATED
        return _written(named, declared)

    if declared.by_address:
        value = PLANNED_REFERENCE.sub(planned, value)
    text = REFERENCE.sub(replaced, DATA_REFERENCE.sub(looked_up, value))
    return without_expressions(text, INTERPOLATED)


def _pattern(
    text: str, kind: GrantedType, cost: Declarations
) -> tuple[str | None, str]:
    """What a Resource says about the buckets or the tables.

    Returns the pattern for the resource part of their ARNs, or the cause
    for which the Resource cannot be matched. Neither means that the
    Resource is not about them.
    """
    if text == "*":
        return "*", ""
    if text.startswith(OTHER_RESOURCE):
        # The ARN of another resource of the configuration.
        return None, ""
    parts = text.split(":", 5)
    if len(parts) < 6:
        if INTERPOLATED in text or OTHER_RESOURCE in text:
            return None, NOT_WRITTEN
        # IAM takes an ARN or a star, so anything else names nothing. With a
        # wildcard it may still match across the parts of an ARN.
        return None, NOT_AN_ARN if "*" in text or "?" in text else ""
    service, region, account, resource = parts[2:]
    if INTERPOLATED in service or OTHER_RESOURCE in service:
        return None, NOT_WRITTEN
    if not _matches(service, kind.service, cost):
        return None, ""
    if not kind.regional and not (
        _matches(region, "", cost) and _matches(account, "", cost)
    ):
        return None, ""
    cut = kind.end(resource)
    name, rest = resource[:cut], resource[cut:]
    if kind.between:
        # A reference in the place of the second name stands for both.
        _, between, second = name.rpartition(kind.between)
        if between and MARKED.fullmatch(second):
            name = kind.prefix + second
    if UNDECLARED in name:
        return None, NOT_DECLARED
    if INTERPOLATED in name or OTHER_RESOURCE in name:
        return None, NOT_WRITTEN
    # What Terraform fills in after the name stays as it is. It matches no
    # character, so the pattern still names the bucket or table and is not
    # taken to cover everything in it.
    return name + rest, ""


def _starts(item: Declared, kind: GrantedType) -> list[str]:
    """The resource part of the ARN of a bucket or table, in each form.

    A reference stands for the one it names, and a name that is written
    stands for every one that carries it.
    """
    names = [item.token] + ([item.name] if item.name else [])
    return [kind.prefix + name for name in names]


def _stated_name(pattern: str, kind: GrantedType) -> str:
    """The name of the one bucket or table that a pattern is about, or "".

    A reference stands for a name as well.
    """
    if not pattern.startswith(kind.prefix):
        return ""
    name = pattern[len(kind.prefix) : kind.end(pattern)]
    if "*" in name or "?" in name:
        return ""
    # With one name of two it is about what the table is in.
    return name if kind.between in name or MARKED.fullmatch(name) else ""


def datastore_grants(
    statements: Any,
    declared: Declarations,
    follow: Callable[[Any], Any] = lambda value: value,
) -> Grants:
    """Read the Allow statements of a policy document.

    declared holds the buckets and tables that a Resource can name: those of
    the directory in a source scan, and those of the plan. follow gives the
    value in place of a local.
    """
    found = Grants()
    try:
        _read(statements, declared, follow, found)
    except _TooMany:
        # What was matched so far stands, and the rest is not known.
        found.problem(TOO_MANY)
    return found


def _read(
    statements: Any,
    declared: Declarations,
    follow: Callable[[Any], Any],
    found: Grants,
) -> None:
    for statement in statements if isinstance(statements, list) else [statements]:
        if not isinstance(statement, dict) or statement.get("Effect") == "Deny":
            continue
        excluding = "NotResource" in statement
        written = [
            _written(value, declared)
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
        for resource_type, kind in GRANTED_TYPES.items():
            kinds = access_kinds(statement, kind.service)
            if not kinds:
                continue
            patterns = []
            resolved = True
            for text in written:
                pattern, cause = _pattern(text, kind, declared)
                if cause:
                    found.problem(cause)
                    resolved = False
                elif pattern is not None:
                    patterns.append(pattern)
            if excluding:
                if not resolved:
                    # What the statement leaves out is not known.
                    continue
                for item, starts in declared.of_type.get(resource_type, []):
                    # Left out whole: the bucket or table itself, and all
                    # that is in it.
                    whole = any(
                        _matches(pattern, start, declared)
                        for pattern in patterns
                        for start in starts
                    ) and any(
                        _covers_under(pattern, start + "/", declared)
                        for pattern in patterns
                        for start in starts
                    )
                    if not whole:
                        found.targets.setdefault(item.node_id, set()).update(kinds)
                continue
            for pattern in patterns:
                matched = [
                    item
                    for item, starts in declared.compared(pattern, resource_type)
                    if any(
                        _matches(pattern, start, declared)
                        or _may_match_inside(pattern, start + "/", declared)
                        for start in starts
                    )
                ]
                for item in matched:
                    found.targets.setdefault(item.node_id, set()).update(kinds)
                if (
                    any(
                        item not in matched
                        for item in declared.unnamed.get(resource_type, [])
                    )
                    and not _stated_name(pattern, kind)
                    and _may_match_under(pattern, kind.prefix, declared)
                ):
                    # A wildcard in the place of the name matches some names
                    # and not others, and the scan does not know this one.
                    found.problem(
                        f"a Resource with a wildcard may name a {kind.noun} "
                        "whose name is not written out"
                    )
                if matched:
                    continue
                if MARK in pattern:
                    # A reference inside a longer name.
                    found.problem(NOT_WRITTEN)
                    continue
                name = _stated_name(pattern, kind)
                if not name:
                    continue
                if resource_type == BUCKET and name in declared.elsewhere:
                    for node_id in declared.elsewhere[name]:
                        found.targets.setdefault(node_id, set()).update(kinds)
                    continue
                node_id = f"datastore:{resource_type}:{name}"
                if node_id in declared.taken:
                    found.problem(
                        f"the {kind.noun} {name} is not declared and shares its "
                        "node ID with a declared resource"
                    )
                    continue
                found.named.setdefault(
                    node_id, Node(node_id, NodeType.DATASTORE, name, {})
                )
                found.targets.setdefault(node_id, set()).update(kinds)


def _as_list(value: Any) -> list:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def grant_edges(
    policy_node_id: str, evidence: List[Evidence], found: Grants
) -> List[Edge]:
    """The relationships from a policy to what its statements allow."""
    return [
        Edge(
            from_node=policy_node_id,
            to_node=node_id,
            type=kind,
            evidence=evidence,
            reason=REASONS[kind],
        )
        for node_id in sorted(found.targets)
        for kind in sorted(found.targets[node_id], key=lambda item: item.value)
    ]


def gap_messages(found: Grants) -> List[str]:
    return [f"IAM policy grant is unresolved: {cause}" for cause in found.problems]
