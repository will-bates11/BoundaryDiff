"""What the AWS Load Balancer Controller makes of an Ingress."""

from dataclasses import dataclass
from typing import Any

from boundarydiff.model.boundary import Exposure, ExposureState
from boundarydiff.parsers.route_restrictions import items, mapping
from boundarydiff.parsers.source_ranges import Ranges, annotated, ranges

CONTROLLER = "ingress.k8s.aws/alb"
PARAMETERS_GROUP = "elbv2.k8s.aws"
PARAMETERS = "IngressClassParams"
PREFIX = "alb.ingress.kubernetes.io/"
STATES = {
    "internet-facing": ExposureState.PUBLIC,
    "internal": ExposureState.PRIVATE,
}
# The values of auth-type that make a visitor sign in.
AUTHENTICATION = frozenset({"cognito", "oidc"})


@dataclass(frozen=True)
class Balancer:
    scheme: str
    exposure: Exposure
    restrictions: tuple[str, ...] = ()


def class_parameters(class_spec: dict, declared: dict[Any, list[dict]]) -> dict | None:
    """The spec of the IngressClassParams that an IngressClass names.

    Empty where it names none. None where the scan does not hold them, or
    holds manifests of them that differ.
    """
    ref = mapping(class_spec.get("parameters"))
    if not ref:
        return {}
    if ref.get("apiGroup") != PARAMETERS_GROUP or ref.get("kind") != PARAMETERS:
        return None
    found = declared.get(ref.get("name")) or [None]
    return found[0] if all(spec == found[0] for spec in found) else None


def _listed(value: Any) -> list[str]:
    """The entries of an annotation, separated by commas."""
    return sorted({part.strip() for part in str(value or "").split(",")} - {""})


def load_balancer(annotations: dict, parameters: dict | None) -> Balancer:
    """The load balancer of an Ingress. What the parameters of its class set
    outweighs the annotation of the same meaning.

    parameters is what class_parameters gives for its class.
    """
    if parameters is None:
        return Balancer(
            "unknown",
            Exposure(
                ExposureState.UNKNOWN,
                f"{PARAMETERS} that the class names are not in the scan input",
            ),
        )
    scheme = parameters.get("scheme") or annotations.get(PREFIX + "scheme")
    if not isinstance(scheme, str) or scheme not in STATES:
        return Balancer(
            "unknown", Exposure(ExposureState.UNKNOWN, "ALB ingress scheme unknown")
        )
    exposure = Exposure(STATES[scheme], f"ALB ingress scheme {scheme}")
    groups = _listed(annotations.get(PREFIX + "security-groups"))
    if groups:
        # The controller then makes no group of its own, and the ranges and
        # prefix lists are ignored.
        return Balancer(scheme, exposure, (f"security groups {', '.join(groups)}",))
    prefixes = parameters.get("prefixListsIDs") or parameters.get("PrefixListsIDs")
    prefixes = sorted(map(str, items(prefixes))) or _listed(
        annotations.get(PREFIX + "security-group-prefix-lists")
    )
    allowed = parameters.get("inboundCIDRs")
    limit = (
        ranges(allowed) if allowed else annotated(annotations, PREFIX + "inbound-cidrs")
    )
    return Balancer(scheme, limited(exposure, limit, prefixes))


def limited(exposure: Exposure, limit: Ranges | None, prefixes: list[str]) -> Exposure:
    """The exposure of a load balancer that takes some ranges and the
    addresses of some prefix lists, whose content no manifest shows."""
    state = exposure.state
    if limit is not None:
        exposure = limit.limit(exposure)
    if not prefixes:
        return exposure
    if state == ExposureState.PUBLIC and (
        limit is None or exposure.state != ExposureState.PUBLIC
    ):
        state = ExposureState.UNKNOWN
    return Exposure(state, f"{exposure.basis}, prefix lists {', '.join(prefixes)}")


def authentication(annotations: dict, of_service: dict) -> tuple[str, ...]:
    """The restriction that makes a visitor sign in. An annotation of the
    Service outweighs that of the Ingress."""

    def value(name: str) -> str:
        key = PREFIX + name
        return str(of_service.get(key, annotations.get(key, ""))).strip().lower()

    if value("auth-type") not in AUTHENTICATION:
        return ()
    if value("auth-on-unauthenticated-request") == "allow":
        # Whoever does not sign in is let through.
        return ()
    return (f"ALB authentication {value('auth-type')}",)
