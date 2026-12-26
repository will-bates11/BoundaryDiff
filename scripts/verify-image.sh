#!/bin/sh
# Build the image and check what the README says about it against a throwaway
# repository mounted into the container. Needs docker and git on a Linux host.
set -eu

image="${1:-boundarydiff:verify}"
docker build --quiet --tag "$image" . >/dev/null
# The build context alone, to see what .dockerignore lets through.
printf 'FROM python:3.12-slim\nCOPY . /context\n' |
    docker build --quiet --tag "$image-context" --file - . >/dev/null

scratch="$(mktemp -d "${TMPDIR:-/tmp}/boundarydiff-image.XXXXXX")"
trap 'rm -rf "$scratch"' EXIT HUP INT TERM
repo="$scratch/repo"
out="$scratch/out"
policies="$scratch/policies"
mkdir "$repo" "$out" "$policies"

fail() {
    echo "verify-image: $1" >&2
    exit 1
}

# 1. What is in the image, and what reached the build.
context="$(docker run --rm "$image-context" sh -c '
    ls -A /context
    ls -A /context/scripts
    find /context -name __pycache__ -o -name "*.pyc"
' | tr '\n' ' ')"
[ "$context" = "LICENSE README.md boundarydiff pyproject.toml scripts install-opa.sh " ] ||
    fail "unexpected build context: $context"
docker run --rm --entrypoint sh "$image" -c '
    set -e
    [ "$(id -u)" != 0 ]
    [ -z "$(find / -xdev \( -name .git -o -name .venv -o -name .tools \) -print -quit 2>/dev/null)" ]
    git --version >/dev/null
    opa version | grep -Fqx "Version: 1.23.3"
    boundarydiff --version >/dev/null
' || fail "the image is not what the README describes"

# 2. A checkout with one change that opens SSH to the internet.
git -C "$repo" init --quiet
git -C "$repo" config user.email verify@example.com
git -C "$repo" config user.name "BoundaryDiff Verify"
printf 'resource "aws_security_group" "web" {}\n' >"$repo/main.tf"
git -C "$repo" add --all
git -C "$repo" commit --quiet --message base
cat >"$repo/main.tf" <<'EOF'
resource "aws_security_group" "web" {
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
EOF
git -C "$repo" add --all
git -C "$repo" commit --quiet --message "open ssh"

cat >"$policies/deny.rego" <<'EOF'
package boundarydiff

import rego.v1

deny contains msg if {
    some edge in input.added_edges
    edge.from_node == "endpoint:public"
    msg := "public exposure added"
}
EOF
cat >"$policies/allow.rego" <<'EOF'
package boundarydiff

import rego.v1

deny contains msg if {
    some edge in input.added_edges
    edge.from_node == "no such node"
    msg := "never"
}
EOF

# 3. As the owner of the checkout: pr-diff, scan --ref, and Rego policies.
as_owner() {
    docker run --rm --user "$(id -u):$(id -g)" \
        -v "$repo:/repo:ro" -v "$out:/out" -v "$policies:/policies:ro" "$image" "$@"
}
as_owner pr-diff --repo /repo --base-ref HEAD~1 --out /out/diff >/dev/null ||
    fail "pr-diff failed as the owner of the checkout"
grep -q '"endpoint:public"' "$out/diff/diff.json" || fail "pr-diff missed the change"
as_owner scan --path /repo --ref HEAD --out /out/scan >/dev/null ||
    fail "scan --ref failed as the owner of the checkout"
[ -f "$out/scan/boundaries.json" ] || fail "scan --ref wrote no graph"
as_owner policy --diff /out/diff/diff.json --policy /policies/allow.rego >/dev/null ||
    fail "a Rego policy that allows the change did not pass"
if as_owner policy --diff /out/diff/diff.json --policy /policies/deny.rego >"$scratch/deny.log" 2>&1; then
    fail "a Rego policy that denies the change passed"
fi
grep -q "public exposure added" "$scratch/deny.log" || fail "the Rego denial was not reported"

# 4. As the user of the image, which does not own the checkout: refused with
# the reason, and read once the caller names the path in safe.directory.
if [ "$(id -u)" != 10001 ]; then
    as_image() {
        docker run --rm -v "$repo:/repo:ro" "$@" "$image" \
            pr-diff --repo /repo --base-ref HEAD~1 --out /tmp/diff
    }
    if as_image >"$scratch/refused.log" 2>&1; then
        fail "a checkout of another user was read without safe.directory"
    fi
    grep -q "owned by another user" "$scratch/refused.log" ||
        fail "the refusal did not give the reason"
    as_image -e GIT_CONFIG_COUNT=1 -e GIT_CONFIG_KEY_0=safe.directory \
        -e GIT_CONFIG_VALUE_0=/repo >/dev/null ||
        fail "pr-diff failed with the checkout named in safe.directory"
fi

echo "Image checks passed"
