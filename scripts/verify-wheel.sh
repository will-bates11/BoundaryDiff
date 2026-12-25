#!/bin/sh
set -eu

scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT HUP INT TERM
"${PYTHON:-python}" -m venv "$scratch/venv"
PATH="$scratch/venv/bin:$PATH"
export PATH
if [ "${1:-}" = "--require-opa" ]; then
    command -v opa >/dev/null || { echo "Install OPA with make install-opa" >&2; exit 1; }
    opa version | grep -Fx 'Version: 1.23.3'
    BOUNDARYDIFF_REQUIRE_OPA=1
    export BOUNDARYDIFF_REQUIRE_OPA
fi

python -m pip wheel --no-deps --wheel-dir "$scratch/dist" .
set -- "$scratch"/dist/boundarydiff-*.whl
python -m pip install "$1[dev]"
python -m pip check
make lint static
python -I -m pytest tests/
python tests/wheel_smoke.py "$1"
