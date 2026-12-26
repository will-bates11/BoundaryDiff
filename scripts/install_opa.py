"""Install the pinned OPA release for this platform.

Usage: python scripts/install_opa.py [DIRECTORY]

The binary comes from the release page of its publisher over HTTPS. It is
checked against the checksum listed there before it is put into DIRECTORY,
as opa, or as opa.exe on Windows. Without DIRECTORY it goes into .tools at
the root of the repository, where verify_wheel.py --require-opa looks for it.
"""

import hashlib
import os
import platform
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VERSION = "1.23.3"
RELEASE = f"https://github.com/open-policy-agent/opa/releases/download/v{VERSION}"
# One pinned release, and the checksum its publisher lists for each binary.
ASSETS = {
    ("linux", "x86_64"): (
        "opa_linux_amd64_static",
        "eb9f15fa31dcef64b0becae753dbd3e27ec6fe7641748614d4ea7903af50bd1c",
    ),
    ("linux", "arm64"): (
        "opa_linux_arm64_static",
        "74ebcc877967025eefbf609436ae620470ddb6a504547d577b717c5610fc85c5",
    ),
    ("darwin", "x86_64"): (
        "opa_darwin_amd64",
        "dd9596c39197c7aed6d828c96e44dab7014897f0dc50de1cb2f9c62a7fb8198d",
    ),
    ("darwin", "arm64"): (
        "opa_darwin_arm64_static",
        "25bb390076004088c21f5f8ecf99ff75f3d7510a208217301d8d009bc7d384f1",
    ),
    ("windows", "x86_64"): (
        "opa_windows_amd64.exe",
        "1e437b6baad831479e3a87a269095cfd2886c1e0c2fe50b017137e25beee650e",
    ),
}
# The names platform.machine() gives the two architectures.
MACHINES = {"x86_64": "x86_64", "amd64": "x86_64", "arm64": "arm64", "aarch64": "arm64"}
# The largest pinned binary is 66 MB. A response that goes on past this is
# not one of them, and is dropped before it is held in memory in full.
LIMIT = 200 * 1024 * 1024


def asset_for(system, machine):
    """The name and the checksum of the binary for a platform."""
    key = (system.lower(), MACHINES.get(machine.lower()))
    if key not in ASSETS:
        raise SystemExit(
            f"Install OPA {VERSION} for your platform and place it on PATH."
        )
    return ASSETS[key]


def url_of(asset):
    return f"{RELEASE}/{asset}"


def file_name(system):
    return "opa.exe" if system.lower() == "windows" else "opa"


class HttpsRedirects(urllib.request.HTTPRedirectHandler):
    """Follow a redirect to an HTTPS address and to no other."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urllib.parse.urlsplit(newurl).scheme != "https":
            raise urllib.error.URLError("The download was redirected away from HTTPS")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def read_limited(response, limit):
    chunks = []
    size = 0
    while chunk := response.read(1024 * 1024):
        size += len(chunk)
        if size > limit:
            raise ValueError(f"The download is larger than {limit} bytes")
        chunks.append(chunk)
    return b"".join(chunks)


def download(url):
    if urllib.parse.urlsplit(url).scheme != "https":
        raise ValueError("The binary is downloaded over HTTPS alone")
    opener = urllib.request.build_opener(HttpsRedirects())
    with opener.open(url, timeout=60) as response:
        return read_limited(response, LIMIT)


def install(destination, *, system=None, machine=None, download=download):
    """Download the binary, check it, and put it into destination."""
    system = platform.system() if system is None else system
    machine = platform.machine() if machine is None else machine
    asset, checksum = asset_for(system, machine)
    try:
        content = download(url_of(asset))
    except (OSError, ValueError) as exc:
        raise SystemExit(f"Could not download {asset}: {exc}") from exc
    # The checksum is the only thing that says the bytes are the release, so
    # nothing is written before it holds.
    if hashlib.sha256(content).hexdigest() != checksum:
        raise SystemExit(f"Checksum of {asset} does not match the pinned release")
    destination = Path(destination)
    destination.mkdir(parents=True, exist_ok=True)
    target = destination / file_name(system)
    # Written beside the target and moved into place, so that an interrupted
    # run leaves no partial binary under the name that is executed.
    handle, scratch = tempfile.mkstemp(dir=destination, prefix=".opa.")
    try:
        with os.fdopen(handle, "wb") as file:
            file.write(content)
        os.chmod(scratch, 0o755)
        os.replace(scratch, target)
    except BaseException:
        if os.path.exists(scratch):
            os.remove(scratch)
        raise
    return target


def main(argv=None):
    arguments = sys.argv[1:] if argv is None else argv
    if len(arguments) > 1 or any(item.startswith("-") for item in arguments):
        print(__doc__.strip(), file=sys.stderr)
        raise SystemExit(2)
    path = install(Path(arguments[0]) if arguments else ROOT / ".tools")
    print(f"Installed OPA {VERSION} at {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
