# Contributing to BoundaryDiff

Thank you for your interest in contributing to BoundaryDiff! We welcome contributions from the community to help make this tool better for everyone.

Everyone who takes part is expected to follow the [Code of Conduct](CODE_OF_CONDUCT.md).
Report a suspected vulnerability as [SECURITY.md](SECURITY.md) describes, not in a
public issue.

## Getting Started

1.  **Fork the repository** on GitHub.
2.  **Clone your fork** locally:
    ```bash
    git clone https://github.com/<your-username>/BoundaryDiff.git
    cd BoundaryDiff
    ```
3.  **Set up your environment**:
    We recommend using a virtual environment:
    ```bash
    python -m venv .venv
    source .venv/bin/activate  # On Windows: .venv\Scripts\activate
    python -m pip install -e ".[dev]"
    ```

## Running Tests

Run the formatting, lint, static, and test checks before submitting a change.

```bash
make check
```

Without GNU Make, as on Windows, `python -m pytest tests/` runs the tests, and
the validation gate below runs every check.

### The validation gate

The gate is what CI runs. It builds the wheel and installs it into a fresh
environment of Python 3.12 or later, then runs the dependency check, the lint
and static checks, the tests, and the bundled CLI smoke test against the
installed wheel. It is two Python scripts and needs no shell and no `make`, so
the commands are the same on Linux, macOS, and Windows:

```bash
python scripts/install_opa.py
python scripts/verify_wheel.py --require-opa
```

`install_opa.py` downloads the pinned OPA 1.23.3 binary into `.tools`, which
Git ignores, and refuses it unless it matches the checksum its publisher
lists. `verify_wheel.py --require-opa` finds it there, and fails if OPA is
missing or is another release.

| System | OPA binary that is installed | Notes |
| --- | --- | --- |
| Linux, x86-64 and arm64 | `opa_linux_amd64_static`, `opa_linux_arm64_static` | `make install-opa` and `make verify-wheel-opa` run the same two scripts. |
| macOS, x86-64 and arm64 | `opa_darwin_amd64`, `opa_darwin_arm64_static` | The `make` targets work here too. |
| Windows, x86-64 | `opa_windows_amd64.exe` | Tests that need a POSIX shell, POSIX file modes, or a colon in a directory name are skipped, and those that need symbolic links where the account cannot create one. |

On a platform without a pinned binary, put OPA 1.23.3 on your PATH. When OPA
is unavailable, run `python scripts/verify_wheel.py` without the option: the
OPA cases are then skipped if no executable is present.

CI runs the gate on Linux, macOS, and Windows with Python 3.12, and on Linux
with a newer Python as well.

After a change to the `Dockerfile`, to `.dockerignore`, or to how the CLI calls
`git` or `opa`, build the image and check it against a mounted checkout. This
needs Docker and Git on a Linux host:

```bash
make verify-image
```

Workflows name each action by a full commit SHA with the release as a comment,
and Dependabot proposes newer releases. Dependabot does not move the pins of
the development tools in `pyproject.toml`: change them by hand, and change the
matching `rev` in `.pre-commit-config.yaml` with `ruff` and `black`. The test
suite checks that the two agree. `fastjsonschema` is there for the tests that
validate real output against the schemas in `docs/schemas`.

The image check, `scripts/verify-image.sh`, is the one script that needs a
POSIX shell. On Windows or macOS, run it in a Linux virtual machine or
container that can reach Docker.

## Development Workflow

1.  Create a new branch for your feature or fix: `git checkout -b feature/my-feature`.
2.  Make your changes.
3.  Add tests for your changes (files in `tests/`), and add an entry under
    `Unreleased` in `CHANGELOG.md` for anything a user would notice.
4.  Run tests to ensure no regressions.
5.  Commit your changes with a short message that describes the change: `git commit -m "Add support for XYZ"`.
6.  Push to your fork: `git push origin feature/my-feature`.
7.  Open a **Pull Request** against the `main` branch.

## Coding Style

- We follow standard Python PEP 8 guidelines.
- Please ensure your code is clean and readable.
- Add type hints where possible.

## Reporting Issues

If you find a bug or have a feature request, please open an Issue on GitHub with details on how to reproduce it.

Do not open a public issue for a suspected vulnerability. Follow [SECURITY.md](SECURITY.md) instead.

Happy coding!
