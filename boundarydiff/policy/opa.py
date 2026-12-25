import json
import os
import shutil
import subprocess
import tempfile
from typing import Dict, List


def check_policy_opa(diff_data: Dict, policy_path: str) -> List[str]:
    """
    Run OPA policy against the diff data.
    """
    # 1. Check if OPA is installed
    if not shutil.which("opa"):
        raise RuntimeError(
            "OPA executable 'opa' not found in PATH. Please install OPA to use Rego policies."
        )

    # 2. Write diff to temp file
    with tempfile.NamedTemporaryFile(
        mode="w+", delete=False, suffix=".json"
    ) as temp_input:
        json.dump(diff_data, temp_input)
        temp_input_path = temp_input.name

    try:
        # 3. Run OPA eval
        # Query: data.boundarydiff.deny
        # Input: temp_input_path
        # Policy: policy_path

        cmd = [
            "opa",
            "eval",
            "--strict-builtin-errors",
            "--input",
            temp_input_path,
            "--data",
            policy_path,
            "data.boundarydiff.deny",
            "--format",
            "json",
        ]

        result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)

        if result.returncode != 0:
            raise RuntimeError("OPA policy evaluation failed")

        try:
            output = json.loads(result.stdout)
            results = output["result"]
            if len(results) != 1:
                raise ValueError("expected one result")
            expressions = results[0]["expressions"]
            if len(expressions) != 1:
                raise ValueError("expected one expression")
            violations = expressions[0]["value"]
            if not isinstance(violations, list) or not all(
                isinstance(message, str) for message in violations
            ):
                raise ValueError("expected a list of violation messages")
        except (KeyError, TypeError, ValueError) as exc:
            raise RuntimeError(
                "OPA must define boundarydiff.deny as a list of messages"
            ) from exc

    finally:
        # Cleanup
        if os.path.exists(temp_input_path):
            os.remove(temp_input_path)

    return violations
