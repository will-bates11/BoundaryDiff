"""Limits on what a scan makes of a short input.

A selector or a list that is combined with another gives a relationship for
every pair. A change under review can be written to give very many of them, and
a scan that hangs or fills the disk holds up the gate. Above a limit the scan
ends with an error, because leaving a part out would hide access.
"""

from boundarydiff.model.boundary import Evidence

# A relationship takes more than 250 bytes in boundaries.json, so an artifact
# of the size that can be read back holds fewer than this.
MAX_RELATIONSHIPS = 250_000
# The Gateway API takes at most 16 hostnames, 32 parents and 256 backends for
# a route. No real one comes near to all three.
MAX_ROUTE_RELATIONSHIPS = 10_000


class TooManyRelationships(ValueError):
    def __init__(self, resource: dict, kind: str, limit: int) -> None:
        super().__init__(
            f"{resource['file']}: {kind} {resource['name']} gives more than "
            f"{limit} relationships"
        )


def check_policy(policy: dict, kind: str, count: int) -> None:
    if count > MAX_RELATIONSHIPS:
        raise TooManyRelationships(policy, kind, MAX_RELATIONSHIPS)


def check_route(route: dict, count: int) -> None:
    if count > MAX_ROUTE_RELATIONSHIPS:
        raise TooManyRelationships(route, route["kind"], MAX_ROUTE_RELATIONSHIPS)


def check_services(evidence: Evidence, count: int) -> None:
    """count is that of all the Services so far."""
    if count > MAX_RELATIONSHIPS:
        named = {"file": evidence.file, "name": evidence.resource_name}
        raise TooManyRelationships(named, "Service", MAX_RELATIONSHIPS)
