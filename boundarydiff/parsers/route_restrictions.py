"""What a request has to meet to get through a Gateway and one of its routes.

Each restriction is a text. A relationship that carries more of them than
before lets no more requests through, and one that lost any may. So two
restrictions that hold for different requests are never listed side by side:
where one of several ways through a rule is enough, they are one text.
"""

import hashlib
from typing import Any

from boundarydiff.parsers.network_policy import selector_text

# Filters that change a request or a response, or copy it, and let it pass.
# Any other can refuse it or answer it: a filter of an implementation can do
# anything, and a redirect answers in place of the backend.
PASSING_FILTERS = frozenset(
    {
        "CORS",
        "RequestHeaderModifier",
        "RequestMirror",
        "ResponseHeaderModifier",
        "URLRewrite",
    }
)
NO_GRANT = "no ReferenceGrant"
NO_TRAFFIC = "weight 0"


def mapping(value: Any) -> dict:
    """A part of a manifest that is a mapping. Null is an empty one."""
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise TypeError("expected a mapping")
    return value


def items(value: Any) -> list:
    """A part of a manifest that is a list. Null is an empty one."""
    if value is None:
        return []
    if not isinstance(value, list):
        raise TypeError("expected a list")
    return value


def _matched(what: str, match: dict) -> str:
    """A header or a parameter that a request must carry.

    The value can be a shared secret, so only its digest is told.
    """
    digest = hashlib.sha256(str(match.get("value")).encode()).hexdigest()[:12]
    verb = "like" if match.get("type") == "RegularExpression" else "is"
    return f"{what} {match.get('name')} {verb} sha256:{digest}"


def match_conditions(kind: str, match: dict) -> str:
    """What a match asks for besides its path or its gRPC method."""
    conditions = [
        _matched("header", mapping(entry)) for entry in items(match.get("headers"))
    ]
    if kind == "HTTPRoute":
        conditions += [
            _matched("parameter", mapping(entry))
            for entry in items(match.get("queryParams"))
        ]
        if match.get("method"):
            conditions.append(f"method {match['method']}")
    return " and ".join(sorted(conditions))


def rule_conditions(kind: str, matches: list[tuple[str, dict]]) -> list[str]:
    """The restrictions of the matches of a rule, each with its text.

    Matches of one text are alternatives. If one of them asks for nothing
    more, neither does the text.
    """
    alternatives: dict[str, set[str]] = {}
    for text, match in matches:
        alternatives.setdefault(text, set()).add(match_conditions(kind, match))
    return [
        f"{text} with {' or '.join(sorted(found))}"
        for text, found in alternatives.items()
        if "" not in found
    ]


def filter_restrictions(holder: dict, namespace: str) -> list[str]:
    """The filters of a rule or of a backend that can refuse a request."""
    found = []
    for entry in map(mapping, items(holder.get("filters"))):
        kind = entry.get("type")
        if kind in PASSING_FILTERS:
            continue
        text = f"filter {kind}"
        if kind == "ExtensionRef":
            ref = mapping(entry.get("extensionRef"))
            text += f" {ref.get('group')}/{ref.get('kind')} {ref.get('name')}"
        elif kind == "ExternalAuth":
            ref = mapping(mapping(entry.get("externalAuth")).get("backendRef"))
            text += (
                f" by {ref.get('namespace') or namespace}/{ref.get('name')}"
                f":{ref.get('port')}"
            )
        found.append(text)
    return found


def _client_certificate(validation: Any) -> str | None:
    validation = mapping(validation)
    names = [
        str(mapping(ref).get("name"))
        for ref in items(validation.get("caCertificateRefs"))
    ]
    if not names or validation.get("mode") == "AllowInsecureFallback":
        # The fallback lets a client without a valid certificate through.
        return None
    return f"client certificate of {', '.join(sorted(names))}"


def listener_restrictions(listener: dict, gateway_spec: dict) -> frozenset[str]:
    """What a listener asks of a connection. gateway_spec is that of its
    Gateway, which says whether clients show a certificate."""
    protocol = listener.get("protocol")
    if protocol not in ("HTTPS", "TLS"):
        return frozenset()
    tls = mapping(listener.get("tls"))
    found = {f"TLS {tls.get('mode') or 'Terminate'}"}
    if protocol == "HTTPS":
        frontend = mapping(mapping(gateway_spec.get("tls")).get("frontend"))
        chosen = frontend.get("default")
        for entry in map(mapping, items(frontend.get("perPort"))):
            if entry.get("port") == listener.get("port"):
                chosen = entry.get("tls")
        certificate = _client_certificate(
            mapping(chosen).get("validation")
            # Where releases of the API before 1.4 have it.
            or tls.get("frontendValidation")
        )
        if certificate:
            found.add(certificate)
    return frozenset(found)


def admitted_from(namespaces: Any, default: str) -> str:
    """The namespaces that a listener or a Gateway takes routes or sets of
    listeners from: none, same, all, or a label selector as text."""
    namespaces = mapping(namespaces)
    source = default if namespaces.get("from") is None else namespaces["from"]
    if source != "Selector":
        return str(source).lower()
    if namespaces.get("selector") is None:
        return "none"
    return f"selector {selector_text(mapping(namespaces['selector']))}"


def listeners(spec: dict) -> list[dict[str, Any]]:
    """The listeners of a Gateway or a ListenerSet, and where the routes that
    each takes can be."""
    found = [
        {
            "hostname": str(listener.get("hostname") or "*"),
            "port": str(listener.get("port")),
            "protocol": str(listener.get("protocol")),
            "routes_from": admitted_from(
                mapping(listener.get("allowedRoutes")).get("namespaces"),
                "Same",
            ),
        }
        for listener in map(mapping, items(spec.get("listeners")))
    ]
    return sorted(found, key=lambda entry: tuple(entry.values()))
