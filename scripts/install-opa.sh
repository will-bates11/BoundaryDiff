#!/bin/sh
set -eu

# One pinned release, and the checksum its publisher lists for each binary.
case "$(uname -s)/$(uname -m)" in
    Linux/x86_64)
        asset=opa_linux_amd64_static
        checksum=eb9f15fa31dcef64b0becae753dbd3e27ec6fe7641748614d4ea7903af50bd1c
        ;;
    Linux/aarch64 | Linux/arm64)
        asset=opa_linux_arm64_static
        checksum=74ebcc877967025eefbf609436ae620470ddb6a504547d577b717c5610fc85c5
        ;;
    *)
        echo "Install OPA 1.23.3 for your platform and place it on PATH." >&2
        exit 1
        ;;
esac

destination="${1:-.tools}"
mkdir -p "$destination"
scratch="$(mktemp -d "$destination/.opa.XXXXXX")"
trap 'rm -rf "$scratch"' EXIT HUP INT TERM
curl --fail --location --silent --show-error --proto '=https' --proto-redir '=https' \
    --output "$scratch/opa" \
    "https://github.com/open-policy-agent/opa/releases/download/v1.23.3/$asset"
(cd "$scratch" && printf '%s  opa\n' "$checksum" | sha256sum -c -)
chmod 755 "$scratch/opa"
mv "$scratch/opa" "$destination/opa"
