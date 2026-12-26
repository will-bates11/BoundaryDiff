.PHONY: check lint test static format verify-wheel verify-wheel-opa install-opa verify-image

check: lint static test

lint:
	ruff check .
	black --check .

static:
	python -m compileall -q boundarydiff tests
	ruff check --select E9,F63,F7,F82 .

test:
	python -m pytest tests/

format:
	ruff check --fix .
	black .

verify-wheel:
	python scripts/verify_wheel.py

install-opa:
	python scripts/install_opa.py

verify-wheel-opa:
	python scripts/verify_wheel.py --require-opa

verify-image:
	sh scripts/verify-image.sh
