"""Fields without a value, generated names, and values that no number holds.

The API server reads null as an absent field, and as an empty text where a
mapping holds text alone."""

import textwrap

import pytest
import yaml

from boundarydiff.parsers.k8s import parse_k8s_manifests
from boundarydiff.parsers.manifest_fields import drop_nulls
from boundarydiff.parsers.manifest_yaml import read_plain

APP = """
apiVersion: apps/v1
kind: Deployment
metadata: {name: web, namespace: shop}
spec:
  template:
    metadata: {labels: {app: web}}
    spec: {automountServiceAccountToken: false, containers: [{name: c, image: a}]}
"""
POLICY = """
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: p, namespace: shop}
spec: %s
"""


def scan(path, *texts):
    path.mkdir(parents=True, exist_ok=True)
    text = "\n---\n".join(textwrap.dedent(text) for text in texts)
    (path / "m.yaml").write_text(text, encoding="utf-8")
    return parse_k8s_manifests(str(path))


def shape(graph):
    return (
        {node.id: node.metadata for node in graph.nodes},
        sorted((e.from_node, e.to_node, e.reason) for e in graph.edges),
        [(gap.code, gap.message) for gap in graph.coverage.gaps],
    )


@pytest.mark.parametrize(
    ("null", "absent"),
    [
        (
            "{podSelector: {}, policyTypes: [Ingress], ingress: }",
            "{podSelector: {}, policyTypes: [Ingress]}",
        ),
        ("{podSelector: {}, egress: }", "{podSelector: {}}"),
        ("{podSelector: {}, policyTypes: }", "{podSelector: {}}"),
        ("{podSelector: }", "{podSelector: {}}"),
        ("{podSelector: {matchLabels: }}", "{podSelector: {}}"),
        ("{podSelector: {matchExpressions: }}", "{podSelector: {}}"),
        (
            "{podSelector: {matchExpressions: "
            "[{key: app, operator: Exists, values: }]}}",
            "{podSelector: {matchExpressions: [{key: app, operator: Exists}]}}",
        ),
        ("{podSelector: {}, ingress: [{from: }]}", "{podSelector: {}, ingress: [{}]}"),
        ("{podSelector: {}, ingress: [{ports: }]}", "{podSelector: {}, ingress: [{}]}"),
        (
            "{podSelector: {}, ingress: [{ports: [{port: 80, protocol: , endPort: }]}]}",
            "{podSelector: {}, ingress: [{ports: [{port: 80}]}]}",
        ),
        (
            "{podSelector: {}, ingress: "
            "[{from: [{ipBlock: {cidr: 10.0.0.0/8, except: }}]}]}",
            "{podSelector: {}, ingress: [{from: [{ipBlock: {cidr: 10.0.0.0/8}}]}]}",
        ),
        (
            "{podSelector: {}, ingress: "
            "[{from: [{podSelector: {}, namespaceSelector: , ipBlock: }]}]}",
            "{podSelector: {}, ingress: [{from: [{podSelector: {}}]}]}",
        ),
        (
            "{podSelector: {matchLabels: {app: }}}",
            "{podSelector: {matchLabels: {app: ''}}}",
        ),
    ],
)
def test_null_in_a_network_policy_is_an_absent_field(tmp_path, null, absent):
    held = scan(tmp_path / "a", APP, POLICY % null)
    assert shape(held) == shape(scan(tmp_path / "b", APP, POLICY % absent))


@pytest.mark.parametrize(
    ("spec", "field"),
    [
        ("{podSelector: []}", "spec.podSelector"),
        ("{podSelector: {matchLabels: [a]}}", "spec.podSelector.matchLabels"),
        ("{podSelector: {matchExpressions: {}}}", "spec.podSelector.matchExpressions"),
        ("{podSelector: {}, policyTypes: Ingress}", "spec.policyTypes"),
        ("{podSelector: {}, ingress: {}}", "spec.ingress"),
        ("{podSelector: {}, ingress: ''}", "spec.ingress"),
        ("{podSelector: {}, ingress: false}", "spec.ingress"),
        ("{podSelector: {}, ingress: [a]}", "spec.ingress[0]"),
        ("{podSelector: {}, egress: 5}", "spec.egress"),
        ("{podSelector: {}, ingress: [{from: {}}]}", "spec.ingress[0].from"),
        ("{podSelector: {}, ingress: [{}, {from: [a]}]}", "spec.ingress[1].from[0]"),
        ("{podSelector: {}, ingress: [{ports: 80}]}", "spec.ingress[0].ports"),
        ("{podSelector: {}, ingress: [{ports: [80]}]}", "spec.ingress[0].ports[0]"),
        ("{podSelector: {}, egress: [{to: a}]}", "spec.egress[0].to"),
        (
            "{podSelector: {}, ingress: [{from: [{podSelector: a}]}]}",
            "spec.ingress[0].from[0].podSelector",
        ),
        (
            "{podSelector: {}, ingress: [{from: [{namespaceSelector: {matchLabels: a}}]}]}",
            "spec.ingress[0].from[0].namespaceSelector.matchLabels",
        ),
        (
            "{podSelector: {}, ingress: [{from: [{ipBlock: a}]}]}",
            "spec.ingress[0].from[0].ipBlock",
        ),
        (
            "{podSelector: {}, ingress: [{from: [{ipBlock: {cidr: a}}]}]}",
            "spec.ingress[0].from[0].ipBlock.cidr",
        ),
        (
            "{podSelector: {}, ingress: [{from: [{ipBlock: {}}]}]}",
            "spec.ingress[0].from[0].ipBlock.cidr",
        ),
        (
            "{podSelector: {}, ingress: "
            "[{from: [{ipBlock: {cidr: 10.0.0.0/8, except: 10.1.0.0/16}}]}]}",
            "spec.ingress[0].from[0].ipBlock.except",
        ),
        (
            "{podSelector: {}, ingress: "
            "[{from: [{ipBlock: {cidr: 10.0.0.0/8, except: [a]}}]}]}",
            "spec.ingress[0].from[0].ipBlock.except[0]",
        ),
    ],
)
def test_malformed_field_of_a_network_policy_is_named(tmp_path, spec, field):
    with pytest.raises(ValueError) as error:
        scan(tmp_path, APP, POLICY % spec)
    text = str(error.value)
    assert text.startswith(f"m.yaml: invalid NetworkPolicy p: {field} ")


def test_null_elsewhere_is_an_absent_field(tmp_path):
    graph = scan(
        tmp_path,
        """
        apiVersion: networking.k8s.io/v1
        kind: Ingress
        metadata: {name: i, annotations: , labels: }
        spec: {defaultBackend: , rules: , tls: }
        """,
        """
        apiVersion: v1
        kind: ServiceAccount
        metadata: {name: s}
        spec:
        """,
        """
        apiVersion: v1
        kind: List
        items:
        """,
    )
    assert [gap.code for gap in graph.coverage.gaps] == ["k8s.ingress_exposure_unknown"]


def test_null_label_is_an_empty_text(tmp_path):
    service = """
    apiVersion: v1
    kind: Service
    metadata: {name: front, namespace: shop}
    spec: {selector: {tier: }, ports: [{port: 80}]}
    """
    graph = scan(
        tmp_path / "a", APP.replace("{app: web}", "{app: web, tier: }"), service
    )
    written = service.replace("tier: ", "tier: ''")
    same = scan(
        tmp_path / "b", APP.replace("{app: web}", "{app: web, tier: ''}"), written
    )
    assert shape(graph) == shape(same)
    # A selector that lost its label would select every pod.
    assert shape(graph) != shape(scan(tmp_path / "c", APP, service))


# Generated names.


def test_generated_name_says_so(tmp_path):
    graph = scan(
        tmp_path,
        """
        apiVersion: batch/v1
        kind: Job
        metadata: {generateName: mig-, namespace: shop}
        spec: {template: {spec: {containers: [{name: c, image: x}]}}}
        """,
    )
    assert "workload:shop:mig-*" in {node.id for node in graph.nodes}
    assert graph.coverage.gaps == ()


def test_name_wins_over_a_generated_one(tmp_path):
    graph = scan(tmp_path, APP.replace("{name: web,", "{name: web, generateName: x-,"))
    assert "workload:shop:web" in {node.id for node in graph.nodes}


@pytest.mark.parametrize("name", ["name: ''", "name: "])
def test_empty_name_beside_a_generated_one(tmp_path, name):
    graph = scan(tmp_path, APP.replace("name: web,", f"{name}, generateName: x-,"))
    assert "workload:shop:x-*" in {node.id for node in graph.nodes}


@pytest.mark.parametrize(
    ("metadata", "field"),
    [
        ("{namespace: shop}", "metadata.name"),
        ("{generateName: 5}", "metadata.name"),
        ("{generateName: ''}", "metadata.name"),
        ("{name: [a]}", "metadata.name"),
        ("{name: a, namespace: 5}", "metadata.namespace"),
    ],
)
def test_error_names_the_field(tmp_path, metadata, field):
    with pytest.raises(ValueError) as error:
        scan(tmp_path, f"apiVersion: v1\nkind: Service\nmetadata: {metadata}\n")
    text = str(error.value)
    assert text.startswith("m.yaml: invalid Kubernetes resource shape: ")
    assert field in text


def test_spec_that_is_no_mapping_is_named(tmp_path):
    with pytest.raises(ValueError, match="m.yaml: .*: Service a: spec is not"):
        scan(tmp_path, "apiVersion: v1\nkind: Service\nmetadata: {name: a}\nspec: b\n")


# Numbers.


@pytest.mark.parametrize("digits", [19, 25, 400, 5000])
@pytest.mark.parametrize("sign", ["", "-"])
def test_integer_that_no_type_holds(tmp_path, digits, sign):
    config = (
        f"apiVersion: v1\nkind: ConfigMap\nmetadata: {{name: c}}\n"
        f"data: {{n: {sign}{'1' * digits}}}\n"
    )
    assert scan(tmp_path, config).coverage.gaps == ()


@pytest.mark.parametrize(
    "value", ["!!timestamp 2001-99-99", "!!python/name:os.system", "!!int x"]
)
def test_value_that_cannot_be_read_names_its_file(tmp_path, value):
    with pytest.raises(ValueError, match=r"^m\.yaml"):
        scan(tmp_path, f"a: {value}\n")


def test_alias_to_itself_is_walked_once(tmp_path):
    graph = scan(tmp_path, "apiVersion: v1\nkind: Thing\na: &a {b: *a, c: }\n")
    assert graph.nodes == []


# The backend of a legacy Ingress.


@pytest.mark.parametrize("api", ["extensions/v1beta1", "networking.k8s.io/v1beta1"])
def test_backends_of_a_legacy_ingress(tmp_path, api):
    def ingress(version, default, path):
        spec = {
            **default,
            "ingressClassName": "alb",
            "rules": [{"host": "a", "http": {"paths": [{"backend": path}]}}],
        }
        metadata = {
            "name": "i",
            "namespace": "shop",
        }
        doc = {"apiVersion": version, "kind": "Ingress", "metadata": metadata}
        return yaml.safe_dump({**doc, "spec": spec})

    service = {"name": "web", "port": {"number": 443}}
    legacy = {"serviceName": "web", "servicePort": 443}
    old = scan(tmp_path / "a", ingress(api, {"backend": legacy}, legacy))
    backend = {"service": service}
    new = scan(
        tmp_path / "b",
        ingress("networking.k8s.io/v1", {"defaultBackend": backend}, backend),
    )
    assert len(old.edges) == 2
    assert shape(old) == shape(new)


def test_backend_without_a_service_in_a_legacy_ingress_is_a_gap(tmp_path):
    graph = scan(
        tmp_path,
        """
        apiVersion: extensions/v1beta1
        kind: Ingress
        metadata: {name: i}
        spec: {backend: {resource: {kind: Bucket, name: b}}}
        """,
    )
    assert "k8s.ingress_backend_unmodeled" in {g.code for g in graph.coverage.gaps}


def test_legacy_field_in_a_current_ingress_is_not_read(tmp_path):
    graph = scan(
        tmp_path,
        """
        apiVersion: networking.k8s.io/v1
        kind: Ingress
        metadata: {name: i}
        spec:
          rules: [{http: {paths: [{backend: {serviceName: web, servicePort: 80}}]}}]
        """,
    )
    assert graph.edges == []
    assert "k8s.ingress_backend_unmodeled" in {g.code for g in graph.coverage.gaps}


def test_null_label_selector_of_a_workload_is_absent(tmp_path):
    null = APP.replace("  template:", "  selector: {matchLabels: }\n  template:")
    absent = APP.replace("  template:", "  selector: {}\n  template:")
    assert shape(scan(tmp_path / "a", null)) == shape(scan(tmp_path / "b", absent))


def test_selector_of_a_service_holds_labels_and_any_other_does_not():
    doc = {"spec": {"selector": {"app": None, "matchLabels": None}}}
    drop_nulls(doc)
    assert doc == {"spec": {"selector": {"app": ""}}}


def test_part_that_holds_itself_does_not_stop_the_walk():
    held = {"a": None, "b": [{"c": None}]}
    held["self"] = held
    drop_nulls(held)
    assert held == {"b": [{}], "self": held}


def test_error_does_not_tell_of_the_code(tmp_path):
    with pytest.raises(ValueError) as error:
        scan(tmp_path, "{apiVersion: v1, kind: Service, metadata: [a]}")
    assert str(error.value) == ("m.yaml: invalid Kubernetes resource shape: Service")


def test_default_backend_of_an_earlier_version_is_none_in_v1(tmp_path):
    ingress = """
        apiVersion: networking.k8s.io/v1
        kind: Ingress
        metadata: {name: i, namespace: shop}
        spec: {backend: {serviceName: web, servicePort: 80}}
    """
    graph = scan(tmp_path, ingress)
    assert graph.edges == []
    codes = {gap.code for gap in graph.coverage.gaps}
    assert "k8s.ingress_backend_unmodeled" not in codes


@pytest.mark.parametrize("number", [2**63 - 1, 2**64 - 1, -(2**63)])
def test_longest_integers_stay_integers(number):
    assert read_plain(str(number))[1] == number
