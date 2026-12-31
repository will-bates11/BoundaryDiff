"""The validation gate runs on Linux, macOS, and Windows.

The gate is two Python scripts, so that it needs no shell and no make. One
installs the pinned OPA release and checks it against the checksum its
publisher lists. The other builds the wheel, installs it into a fresh
environment, and runs the checks and the tests against it.
"""

import hashlib
import importlib.util
import io
import os
import re
import stat
import sys
import urllib.error
import urllib.request
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).parent.parent
SCRIPTS = ROOT / "scripts"
PLATFORMS = [
    ("Linux", "x86_64", "opa_linux_amd64_static", "opa"),
    ("Linux", "aarch64", "opa_linux_arm64_static", "opa"),
    ("Linux", "arm64", "opa_linux_arm64_static", "opa"),
    ("Darwin", "x86_64", "opa_darwin_amd64", "opa"),
    ("Darwin", "arm64", "opa_darwin_arm64_static", "opa"),
    ("Windows", "AMD64", "opa_windows_amd64.exe", "opa.exe"),
    ("Windows", "x86_64", "opa_windows_amd64.exe", "opa.exe"),
]


def load(name):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def install_opa():
    return load("install_opa")


@pytest.fixture
def verify_wheel(install_opa, monkeypatch):
    # The script is run from its own directory, where it finds the other one.
    monkeypatch.setitem(sys.modules, "install_opa", install_opa)
    return load("verify_wheel")


def recipe(target):
    lines = (ROOT / "Makefile").read_text(encoding="utf-8").splitlines()
    found = []
    for line in lines[lines.index(f"{target}:") + 1 :]:
        if not line.startswith("\t"):
            break
        found.append(line.strip())
    return found


# Installing OPA.


@pytest.mark.parametrize("system,machine,asset,name", PLATFORMS)
def test_each_platform_has_its_binary_of_the_pinned_release(
    install_opa, system, machine, asset, name
):
    found, checksum = install_opa.asset_for(system, machine)
    assert found == asset
    assert re.fullmatch(r"[0-9a-f]{64}", checksum)
    assert install_opa.url_of(found) == (
        "https://github.com/open-policy-agent/opa/releases/download/"
        f"v{install_opa.VERSION}/{asset}"
    )
    assert install_opa.file_name(system) == name


def test_two_binaries_do_not_share_a_checksum(install_opa):
    checksums = [checksum for _, checksum in install_opa.ASSETS.values()]
    assert len(checksums) == len(set(checksums)) == 5


@pytest.mark.parametrize(
    "system,machine",
    [
        ("Windows", "ARM64"),
        ("Linux", "riscv64"),
        ("Linux", "i686"),
        ("FreeBSD", "amd64"),
        ("Darwin", "ppc"),
        ("", ""),
        # A name that is given is not replaced by that of this machine.
        ("", "x86_64"),
        ("", "arm64"),
        ("Linux", ""),
    ],
)
def test_platform_without_a_binary_is_refused(install_opa, system, machine, tmp_path):
    def download(url):
        raise AssertionError(f"downloaded {url}")

    destination = tmp_path / "tools"
    with pytest.raises(SystemExit) as refused:
        install_opa.install(
            destination, system=system, machine=machine, download=download
        )
    assert f"Install OPA {install_opa.VERSION} for your platform" in str(refused.value)
    assert not destination.exists()


def pinned_to(install_opa, monkeypatch, content, system="Linux", machine="x86_64"):
    """Pin the binary of a platform to the given content."""
    asset, _ = install_opa.asset_for(system, machine)
    key = next(key for key, value in install_opa.ASSETS.items() if value[0] == asset)
    monkeypatch.setitem(
        install_opa.ASSETS, key, (asset, hashlib.sha256(content).hexdigest())
    )
    return asset


@pytest.mark.parametrize("system,machine,asset,name", PLATFORMS)
def test_binary_that_matches_its_checksum_is_installed(
    install_opa, monkeypatch, tmp_path, system, machine, asset, name
):
    pinned_to(install_opa, monkeypatch, b"the binary", system, machine)
    asked = []

    def download(url):
        asked.append(url)
        return b"the binary"

    destination = tmp_path / "tools" / "bin"
    path = install_opa.install(
        destination, system=system, machine=machine, download=download
    )
    assert asked == [install_opa.url_of(asset)]
    assert path == destination / name
    assert path.read_bytes() == b"the binary"
    assert [item.name for item in destination.iterdir()] == [name]
    if os.name != "nt":
        assert stat.S_IMODE(path.stat().st_mode) == 0o755


@pytest.mark.parametrize(
    "received",
    [b"another binary", b"", b"the binary ", b"<html>Not Found</html>"],
)
def test_binary_that_does_not_match_is_not_installed(
    install_opa, monkeypatch, tmp_path, received
):
    asset = pinned_to(install_opa, monkeypatch, b"the binary")
    (tmp_path / "opa").write_bytes(b"the one installed before")
    with pytest.raises(SystemExit) as refused:
        install_opa.install(
            tmp_path, system="Linux", machine="x86_64", download=lambda url: received
        )
    assert f"Checksum of {asset} does not match" in str(refused.value)
    # Nothing unchecked is left behind, and what was there is untouched.
    assert [item.name for item in tmp_path.iterdir()] == ["opa"]
    assert (tmp_path / "opa").read_bytes() == b"the one installed before"


def test_installing_again_replaces_the_binary(install_opa, monkeypatch, tmp_path):
    pinned_to(install_opa, monkeypatch, b"the binary")
    (tmp_path / "opa").write_bytes(b"the one installed before")
    install_opa.install(
        tmp_path, system="Linux", machine="x86_64", download=lambda url: b"the binary"
    )
    assert (tmp_path / "opa").read_bytes() == b"the binary"
    assert [item.name for item in tmp_path.iterdir()] == ["opa"]


def test_failed_download_installs_nothing(install_opa, tmp_path):
    def download(url):
        raise urllib.error.URLError("no route to host")

    destination = tmp_path / "tools"
    with pytest.raises(SystemExit) as refused:
        install_opa.install(
            destination, system="Linux", machine="x86_64", download=download
        )
    assert "Could not download opa_linux_amd64_static" in str(refused.value)
    assert not destination.exists()


def test_nothing_is_created_for_a_binary_that_does_not_match(
    install_opa, monkeypatch, tmp_path
):
    pinned_to(install_opa, monkeypatch, b"the binary")
    destination = tmp_path / "tools"
    with pytest.raises(SystemExit):
        install_opa.install(
            destination,
            system="Linux",
            machine="x86_64",
            download=lambda url: b"another binary",
        )
    assert not destination.exists()


@pytest.mark.parametrize(
    "url",
    [
        "http://github.com/open-policy-agent/opa/releases/download/v1/opa",
        "file:///etc/passwd",
        "ftp://example.invalid/opa",
        "opa",
        "",
    ],
)
def test_download_refuses_anything_but_https(install_opa, url):
    with pytest.raises(ValueError, match="HTTPS"):
        install_opa.download(url)


@pytest.mark.parametrize(
    "target,followed",
    [
        ("https://release-assets.example.invalid/opa", True),
        ("http://release-assets.example.invalid/opa", False),
        ("file:///etc/passwd", False),
        ("ftp://example.invalid/opa", False),
    ],
)
def test_redirect_is_followed_to_https_alone(install_opa, target, followed):
    request = urllib.request.Request("https://github.com/opa")
    handler = install_opa.HttpsRedirects()
    if followed:
        assert handler.redirect_request(request, None, 302, "Found", {}, target)
    else:
        with pytest.raises(urllib.error.URLError, match="HTTPS"):
            handler.redirect_request(request, None, 302, "Found", {}, target)


def test_download_is_limited_in_size(install_opa):
    limit = install_opa.LIMIT
    # Every pinned binary is well below the limit, and the limit is finite.
    assert 70 * 1024 * 1024 < limit <= 512 * 1024 * 1024
    assert install_opa.read_limited(io.BytesIO(b"abc"), 3) == b"abc"
    assert install_opa.read_limited(io.BytesIO(b""), 3) == b""
    with pytest.raises(ValueError, match="larger than"):
        install_opa.read_limited(io.BytesIO(b"abcd"), 3)


def test_command_installs_into_the_directory_it_is_given(
    install_opa, monkeypatch, tmp_path, capsys
):
    calls = []
    monkeypatch.setattr(
        install_opa,
        "install",
        lambda destination: calls.append(destination) or destination / "opa",
    )
    assert install_opa.main([str(tmp_path / "bin")]) == 0
    assert install_opa.main([]) == 0
    assert calls == [tmp_path / "bin", ROOT / ".tools"]
    assert str(tmp_path / "bin" / "opa") in capsys.readouterr().out
    with pytest.raises(SystemExit) as usage:
        install_opa.main(["one", "two"])
    assert usage.value.code == 2


# Verifying the wheel.


def test_checks_of_the_gate_are_those_of_the_makefile(verify_wheel):
    assert verify_wheel.CHECKS == recipe("lint") + recipe("static")
    assert len(verify_wheel.CHECKS) == 4


@pytest.mark.parametrize(
    "check,arguments",
    [
        ("ruff check .", ["-m", "ruff", "check", "."]),
        ("black --check .", ["-m", "black", "--check", "."]),
        (
            "python -m compileall -q boundarydiff tests",
            ["-m", "compileall", "-q", "boundarydiff", "tests"],
        ),
    ],
)
def test_check_runs_with_the_python_of_the_fresh_environment(
    verify_wheel, check, arguments
):
    assert verify_wheel.arguments_of(check) == arguments


@pytest.mark.parametrize(
    "windows,folder,program",
    [(True, "Scripts", "python.exe"), (False, "bin", "python")],
)
def test_environment_layout_of_each_platform(verify_wheel, windows, folder, program):
    venv = Path("scratch") / "venv"
    assert verify_wheel.programs_of(venv, windows) == venv / folder
    assert verify_wheel.python_of(venv, windows) == venv / folder / program


@pytest.mark.parametrize(
    "output,pinned",
    [
        ("Version: 1.23.3\nBuild Commit: abc\n", True),
        ("Version: 1.23.3\r\nBuild Commit: abc\r\n", True),
        ("Version: 1.23.3", True),
        ("Version: 1.23.30\n", False),
        ("Version: 1.23.3-rc1\n", False),
        ("Version: 11.23.3\n", False),
        ("Version: 1.23.2\n", False),
        ("Rego Version: 1.23.3\n", False),
        ("Build Commit: abc\nGo Version: 1.23.3\n", False),
        ("", False),
    ],
)
def test_only_the_pinned_opa_release_is_accepted(verify_wheel, output, pinned):
    assert verify_wheel.VERSION == "1.23.3"
    assert verify_wheel.is_pinned(output) is pinned


def test_gate_and_installer_name_one_release(verify_wheel, install_opa):
    assert verify_wheel.VERSION == install_opa.VERSION
    image_check = (SCRIPTS / "verify-image.sh").read_text(encoding="utf-8")
    assert f'"Version: {install_opa.VERSION}"' in image_check
    assert f"OPA {install_opa.VERSION}" in (ROOT / "CONTRIBUTING.md").read_text(
        encoding="utf-8"
    )


def test_gate_that_requires_opa_fails_without_it(verify_wheel, tmp_path):
    with pytest.raises(SystemExit) as refused:
        verify_wheel.require_opa({"PATH": str(tmp_path)})
    assert "python scripts/install_opa.py" in str(refused.value)


def test_gate_refuses_an_opa_of_another_release(verify_wheel, tmp_path, monkeypatch):
    monkeypatch.setattr(verify_wheel.shutil, "which", lambda name, path=None: "opa")
    monkeypatch.setattr(
        verify_wheel, "version_of", lambda program, env: "Version: 1.22.0\n"
    )
    with pytest.raises(SystemExit) as refused:
        verify_wheel.require_opa({"PATH": str(tmp_path)})
    assert "OPA 1.23.3 is required" in str(refused.value)
    monkeypatch.setattr(
        verify_wheel, "version_of", lambda program, env: "Version: 1.23.3\n"
    )
    verify_wheel.require_opa({"PATH": str(tmp_path)})


def test_gate_environment_puts_the_fresh_environment_first(verify_wheel, tmp_path):
    programs = tmp_path / "venv" / "bin"
    plain = verify_wheel.environment(
        {"PATH": "elsewhere", "HOME": "h"}, programs, False
    )
    assert plain["PATH"].split(os.pathsep) == [str(programs), "elsewhere"]
    assert plain["HOME"] == "h"
    assert "BOUNDARYDIFF_REQUIRE_OPA" not in plain
    # With OPA required, the tests fail where they would skip, and the binary
    # that install_opa.py puts under the repository is found.
    strict = verify_wheel.environment({"PATH": "elsewhere"}, programs, True)
    assert strict["PATH"].split(os.pathsep) == [
        str(programs),
        str(verify_wheel.ROOT / ".tools"),
        "elsewhere",
    ]
    assert strict["BOUNDARYDIFF_REQUIRE_OPA"] == "1"
    # What the caller has set is left as it is.
    inherited = verify_wheel.environment(
        {"PATH": "elsewhere", "BOUNDARYDIFF_REQUIRE_OPA": "1"}, programs, False
    )
    assert inherited["BOUNDARYDIFF_REQUIRE_OPA"] == "1"


def test_gate_checks_the_installed_wheel(verify_wheel, tmp_path):
    wheel = tmp_path / "boundarydiff-1.0-py3-none-any.whl"
    steps = verify_wheel.steps("py", wheel)
    assert steps[0] == ["py", "-m", "pip", "install", f"{wheel}[dev]"]
    assert steps[1] == ["py", "-m", "pip", "check"]
    assert steps[2:6] == [
        ["py", *verify_wheel.arguments_of(check)] for check in verify_wheel.CHECKS
    ]
    # Isolated mode keeps the source tree off the import path, so what the
    # tests import is the wheel that was installed.
    assert steps[6] == ["py", "-I", "-m", "pytest", "tests/"]
    assert steps[7] == ["py", "tests/wheel_smoke.py", str(wheel)]
    assert len(steps) == 8


def test_gate_stops_at_the_first_step_that_fails(verify_wheel, tmp_path):
    ok = [sys.executable, "-c", "raise SystemExit(0)"]
    verify_wheel.run(ok, dict(os.environ))
    with pytest.raises(SystemExit) as failed:
        verify_wheel.run(
            [sys.executable, "-c", "raise SystemExit(3)"], dict(os.environ)
        )
    assert failed.value.code == 3


def test_gate_rejects_an_option_it_does_not_know(verify_wheel, monkeypatch):
    def unexpected(*arguments):
        raise AssertionError("the gate started")

    monkeypatch.setattr(verify_wheel, "run", unexpected)
    monkeypatch.setattr(verify_wheel, "require_opa", unexpected)
    for arguments in (["--require-oppa"], ["--require-opa", "extra"], ["tests"]):
        with pytest.raises(SystemExit) as usage:
            verify_wheel.main(arguments)
        assert usage.value.code == 2


# What calls the scripts.


def scripts_named(text):
    return set(re.findall(r"scripts/[\w.-]+", text))


@pytest.mark.parametrize(
    "path,expected",
    [
        (
            "Makefile",
            {
                "scripts/verify_wheel.py",
                "scripts/install_opa.py",
                "scripts/verify-image.sh",
            },
        ),
        ("Dockerfile", {"scripts/install_opa.py"}),
        (".dockerignore", {"scripts/install_opa.py"}),
        (
            ".github/workflows/check.yml",
            {"scripts/verify_wheel.py", "scripts/install_opa.py"},
        ),
        (
            "CONTRIBUTING.md",
            {
                "scripts/verify_wheel.py",
                "scripts/install_opa.py",
                "scripts/verify-image.sh",
            },
        ),
    ],
)
def test_scripts_are_named_where_they_are_used(path, expected):
    named = scripts_named((ROOT / path).read_text(encoding="utf-8"))
    assert named == expected
    for script in named:
        assert (ROOT / script).is_file(), script


def test_no_script_is_left_unused():
    used = set()
    for path in ("Makefile", "Dockerfile", ".github/workflows/check.yml"):
        used |= scripts_named((ROOT / path).read_text(encoding="utf-8"))
    assert {f"scripts/{item.name}" for item in SCRIPTS.iterdir() if item.is_file()} == (
        used
    )


def test_make_targets_run_the_scripts():
    assert recipe("install-opa") == ["python scripts/install_opa.py"]
    assert recipe("verify-wheel") == ["python scripts/verify_wheel.py"]
    assert recipe("verify-wheel-opa") == [
        "python scripts/verify_wheel.py --require-opa"
    ]


def workflow():
    return yaml.safe_load(
        (ROOT / ".github/workflows/check.yml").read_text(encoding="utf-8")
    )


def test_workflow_runs_the_gate_on_three_systems():
    job = workflow()["jobs"]["check"]
    matrix = job["strategy"]["matrix"]
    assert job["runs-on"] == "${{ matrix.os }}"
    assert matrix["os"] == ["ubuntu-latest", "macos-latest", "windows-latest"]
    # One failing system does not hide the result of the others.
    assert job["strategy"]["fail-fast"] is False
    runs = [step["run"] for step in job["steps"] if "run" in step]
    assert runs == [
        "python scripts/install_opa.py",
        "python scripts/verify_wheel.py --require-opa",
    ]
    # A run step names no shell, so each system uses its own.
    assert all("shell" not in step for step in job["steps"])


def test_workflow_verifies_the_image_on_both_architectures():
    # The names are fixed: branch protection requires the check "image".
    systems = {"image": "ubuntu-latest", "image-arm64": "ubuntu-24.04-arm"}
    jobs = workflow()["jobs"]
    assert set(jobs) == {"check", *systems}
    for name, system in systems.items():
        assert jobs[name]["runs-on"] == system
        runs = [step["run"] for step in jobs[name]["steps"] if "run" in step]
        assert runs == ["make verify-image"]


def test_workflow_runs_the_supported_python_and_a_newer_one():
    with open(ROOT / "pyproject.toml", "rb") as handle:
        import tomllib

        project = tomllib.load(handle)["project"]
    job = workflow()["jobs"]["check"]
    matrix = job["strategy"]["matrix"]
    oldest = project["requires-python"].removeprefix(">=")
    assert matrix["python-version"] == [oldest]
    (newer,) = matrix["include"]
    assert newer["os"] == "ubuntu-latest"
    assert tuple(map(int, newer["python-version"].split("."))) > tuple(
        map(int, oldest.split("."))
    )
    setup = next(
        step
        for step in job["steps"]
        if step.get("uses", "").startswith("actions/setup-python@")
    )
    assert setup["with"]["python-version"] == "${{ matrix.python-version }}"


def test_contributing_describes_the_gate_of_each_system():
    text = (ROOT / "CONTRIBUTING.md").read_text(encoding="utf-8")
    section = text.split("## Running Tests", 1)[1].split("\n## ", 1)[0]
    for system in ("Linux", "macOS", "Windows"):
        assert system in section
    assert "python scripts/install_opa.py" in section
    assert "python scripts/verify_wheel.py --require-opa" in section
