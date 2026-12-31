"""The ConfigMap that gives IAM identities the users and groups of an EKS
cluster.

``mapRoles`` and ``mapUsers`` hold YAML in a text. An entry that cannot be
read may make its role an administrator, so it is a problem that the scan
reports. ``mapAccounts`` gives every identity of an account a user name and
no group, and is not read.
"""

import re
from dataclasses import dataclass
from typing import Any

import yaml

from boundarydiff.model.environment import IAM_ROLE_PREFIX, IAM_USER_PREFIX
from boundarydiff.parsers.manifest_yaml import AliasesTooLarge, ManifestLoader

NAMESPACE = "kube-system"
NAME = "aws-auth"
NAMED = r"/(?:[^/\s]+/)*([A-Za-z0-9_+=,.@-]{1,64})"


@dataclass(frozen=True)
class Kind:
    key: str
    arn: str
    names: re.Pattern
    prefix: str
    text: str


KINDS = (
    Kind(
        "mapRoles",
        "rolearn",
        re.compile(r"arn:[a-z-]+:iam::[^:\s]*:role" + NAMED),
        IAM_ROLE_PREFIX,
        "IAM role",
    ),
    Kind(
        "mapUsers",
        "userarn",
        re.compile(r"arn:[a-z-]+:iam::[^:\s]*:user" + NAMED),
        IAM_USER_PREFIX,
        "IAM user",
    ),
)


@dataclass(frozen=True)
class Mapping:
    """What one entry gives an IAM identity."""

    identity: str
    name: str
    text: str
    groups: tuple[str, ...]
    user: str | None


def is_aws_auth(metadata: dict) -> bool:
    return metadata.get("namespace") == NAMESPACE and metadata.get("name") == NAME


def _entry(kind: Kind, entry: Any) -> Mapping | None:
    if not isinstance(entry, dict):
        return None
    arn = entry.get(kind.arn)
    match = kind.names.fullmatch(arn) if isinstance(arn, str) else None
    groups = entry.get("groups") or []
    if (
        match is None
        or not isinstance(groups, list)
        # A group has no placeholder. The user name has some, such as
        # {{SessionName}}.
        or any(not isinstance(name, str) or "{{" in name for name in groups)
    ):
        return None
    user = entry.get("username")
    return Mapping(
        kind.prefix + match.group(1),
        match.group(1),
        kind.text,
        tuple(groups),
        user if isinstance(user, str) else None,
    )


def read_mappings(data: Any) -> tuple[list[Mapping], list[str]]:
    """The entries of the ConfigMap, and what of it cannot be read."""
    found: list[Mapping] = []
    problems: list[str] = []
    if data is None:
        return found, problems
    if not isinstance(data, dict):
        return found, ["ConfigMap aws-auth has no data that can be read"]
    for kind in KINDS:
        text = data.get(kind.key)
        if text is None:
            continue
        try:
            entries = yaml.load(text, Loader=ManifestLoader)
        except (AliasesTooLarge, AttributeError, RecursionError, yaml.YAMLError):
            entries = text
        if entries is None:
            continue
        if not isinstance(entries, list):
            problems.append(f"{kind.key} of aws-auth is not a list in YAML")
            continue
        for number, entry in enumerate(entries, 1):
            mapping = _entry(kind, entry)
            if mapping is None:
                problems.append(
                    f"Entry {number} of {kind.key} of aws-auth does not name an "
                    f"{kind.text} and its groups"
                )
            else:
                found.append(mapping)
    return found, problems
