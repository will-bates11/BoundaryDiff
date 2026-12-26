# The wheel and the pinned OPA binary are made in a build stage, so the final
# image holds the installed package and nothing else of the source tree.
FROM python:3.12 AS build

WORKDIR /src
COPY . .
RUN pip wheel --no-cache-dir --no-deps --wheel-dir /wheels . \
    && python scripts/install_opa.py /opa

FROM python:3.12-slim

# scan --ref and pr-diff read commits with git.
RUN apt-get update \
    && apt-get install --yes --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/*

# Rego policies are evaluated with the OPA release the test suite pins.
COPY --from=build /opa/opa /usr/local/bin/opa
COPY --from=build /wheels /tmp/wheels
RUN pip install --no-cache-dir /tmp/wheels/*.whl && rm -rf /tmp/wheels

# The image does not run as root, and it trusts no repository on its own:
# Git reads a mounted checkout only for its owner, or where the caller names
# the path in safe.directory. See "Docker" in the README.
RUN useradd --uid 10001 --user-group --no-create-home --shell /usr/sbin/nologin boundarydiff
USER 10001:10001
WORKDIR /repo

ENTRYPOINT ["boundarydiff"]
CMD ["--help"]
