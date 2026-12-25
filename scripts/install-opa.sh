#!/bin/sh
set -eu

if [ "$(uname -s)" != Linux ] || [ "$(uname -m)" != x86_64 ]; then
    echo "Install OPA 1.23.3 for your platform and place it on PATH." >&2
    exit 1
fi

destination="${1:-.tools}"
mkdir -p "$destination"
scratch="$(mktemp -d "$destination/.opa.XXXXXX")"
trap 'rm -rf "$scratch"' EXIT HUP INT TERM
curl --fail --location --silent --show-error --proto '=https' --proto-redir '=https' \
    --output "$scratch/opa" \
    https://github.com/open-policy-agent/opa/releases/download/v1.23.3/opa_linux_amd64_static
(cd "$scratch" && printf '%s  opa\n' 'eb9f15fa31dcef64b0becae753dbd3e27ec6fe7641748614d4ea7903af50bd1c' | sha256sum -c -)
chmod 755 "$scratch/opa"
mv "$scratch/opa" "$destination/opa"
