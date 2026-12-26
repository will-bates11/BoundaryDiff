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

The CI validation command builds and installs a wheel in a fresh Python 3.12+
environment, then runs the dependency check, lint, static checks, tests and bundled
CLI smoke test. On Linux x86-64 or arm64, provision the pinned OPA binary before
running it:

```bash
make install-opa
make verify-wheel-opa
```

For another platform, put OPA 1.23.3 on your PATH. Run `make verify-wheel` when
OPA is unavailable. The OPA cases are skipped on that path if no executable is
present.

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

The `make` targets and the scripts under `scripts/` need GNU Make and a POSIX
shell. On Windows, run them in WSL or a Linux container. `python -m pytest tests/`
runs directly on Windows.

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
