import os
import shutil

import pytest

from boundarydiff.policy.opa import check_policy_opa

# Mock diff data matching the structure CLI loads
MOCK_DIFF = {
    "added_edges": [
        {
            "from_node": "public-api",
            "to_node": "user-db",
            "type": "calls",
            "evidence": [],
        }
    ],
    "removed_edges": [],
}

MOCK_POLICY = """package boundarydiff

import rego.v1

deny contains msg if {
    edge := input.added_edges[_]
    edge.from_node == "public-api"
    edge.to_node == "user-db"
    msg := "Test Violation"
}
"""


@pytest.fixture
def opa_policy(tmp_path):
    if not shutil.which("opa"):
        if os.environ.get("BOUNDARYDIFF_REQUIRE_OPA") == "1":
            pytest.fail("OPA is required by this validation run")
        pytest.skip("OPA executable not found")
    return tmp_path / "test_policy.rego"


@pytest.mark.parametrize(
    "data, expected",
    [({"added_edges": []}, []), (MOCK_DIFF, ["Test Violation"])],
)
def test_opa_integration(opa_policy, data, expected):
    opa_policy.write_text(MOCK_POLICY, encoding="utf-8")
    assert check_policy_opa(data, str(opa_policy)) == expected


@pytest.mark.parametrize(
    "source,error",
    [
        ("package boundarydiff\n", "OPA must define boundarydiff.deny"),
        ("package boundarydiff\ndeny := [", "OPA policy evaluation failed"),
    ],
)
def test_opa_rejects_undefined_or_invalid_policy(opa_policy, source, error):
    opa_policy.write_text(source, encoding="utf-8")
    with pytest.raises(RuntimeError, match=error):
        check_policy_opa(MOCK_DIFF, str(opa_policy))
