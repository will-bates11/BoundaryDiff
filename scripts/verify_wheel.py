"""Build the wheel, install it into a fresh environment, and check it.

Usage: python scripts/verify_wheel.py [--require-opa]

This is the validation gate. It runs the dependency check, the lint and
static checks, the tests, and the CLI smoke test against the installed wheel
and not against the source tree. It needs Python and nothing else, so it is
the same on Linux, macOS, and Windows.

With --require-opa the pinned OPA release has to be on PATH or in .tools,
where install_opa.py puts it, and the tests that need OPA fail where they
would otherwise be skipped.
"""

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from install_opa import VERSION

ROOT = Path(__file__).resolve().parent.parent
# The lint and static checks of the Makefile, word for word. A test compares
# the two, so that make check and the gate do not drift apart.
CHECKS = [
    "ruff check .",
    "black --check .",
    "python -m compileall -q boundarydiff tests",
    "ruff check --select E9,F63,F7,F82 .",
]


def arguments_of(check):
    """The arguments that run a check with the Python of the fresh environment."""
    words = check.split()
    return words[1:] if words[0] == "python" else ["-m", *words]


def programs_of(venv, windows):
    return venv / ("Scripts" if windows else "bin")


def python_of(venv, windows):
    return programs_of(venv, windows) / ("python.exe" if windows else "python")


def environment(base, programs, require_opa):
    """The environment of every step: the fresh environment comes first."""
    env = dict(base)
    path = [str(programs)]
    if require_opa:
        path.append(str(ROOT / ".tools"))
        env["BOUNDARYDIFF_REQUIRE_OPA"] = "1"
    env["PATH"] = os.pathsep.join([*path, base.get("PATH", "")])
    return env


def is_pinned(output):
    return f"Version: {VERSION}" in output.splitlines()


def version_of(program, env):
    result = subprocess.run(
        [program, "version"],
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
        check=False,
    )
    return result.stdout


def require_opa(env):
    program = shutil.which("opa", path=env["PATH"])
    if program is None:
        raise SystemExit(
            "OPA is not on PATH. Install it with: python scripts/install_opa.py"
        )
    # Another release can evaluate a policy differently, and the tests would
    # then pass or fail for a reason that is not in this repository.
    if not is_pinned(version_of(program, env)):
        raise SystemExit(
            f"OPA {VERSION} is required. Install it with: "
            "python scripts/install_opa.py"
        )


def steps(python, wheel):
    """What is run once the wheel is built, in order."""
    return [
        [python, "-m", "pip", "install", f"{wheel}[dev]"],
        [python, "-m", "pip", "check"],
        *([python, *arguments_of(check)] for check in CHECKS),
        # -I keeps the working directory off the import path, so the tests
        # import the installed wheel and not the source tree.
        [python, "-I", "-m", "pytest", "tests/"],
        [python, "tests/wheel_smoke.py", str(wheel)],
    ]


def run(command, env):
    print("+", " ".join(command), flush=True)
    result = subprocess.run(command, cwd=ROOT, env=env, check=False)
    if result.returncode != 0:
        print(f"verify_wheel: step failed: {' '.join(command)}", file=sys.stderr)
        raise SystemExit(result.returncode)


def main(argv=None):
    arguments = sys.argv[1:] if argv is None else argv
    if arguments not in ([], ["--require-opa"]):
        print(__doc__.strip(), file=sys.stderr)
        raise SystemExit(2)
    with_opa = bool(arguments)
    windows = os.name == "nt"
    # A virtual environment on Windows can hold a file open for a moment
    # after its last process ends. The gate has passed or failed by then.
    with tempfile.TemporaryDirectory(
        prefix="boundarydiff-gate-", ignore_cleanup_errors=True
    ) as directory:
        scratch = Path(directory)
        venv = scratch / "venv"
        env = environment(os.environ, programs_of(venv, windows), with_opa)
        if with_opa:
            require_opa(env)
        run([sys.executable, "-m", "venv", str(venv)], env)
        python = str(python_of(venv, windows))
        dist = scratch / "dist"
        run(
            [python, "-m", "pip", "wheel", "--no-deps", "--wheel-dir", str(dist), "."],
            env,
        )
        (wheel,) = dist.glob("boundarydiff-*.whl")
        for step in steps(python, wheel):
            run(step, env)
    return 0


if __name__ == "__main__":
    sys.exit(main())
