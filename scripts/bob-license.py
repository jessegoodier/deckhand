#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.12"
# dependencies = []
# ///
"""Copy IBM's license files out of the @ibm/bob package that the images install (BOB_VERSION).

The settings page links them where a user accepts Bob's license (services/workspace-gateway/bob_license.go), so they must
be the files Bob itself names: byte for byte those of dist/ibm-licence. scripts/image-bump-versions.py runs this when it
moves BOB_VERSION, and scripts/image-build-test.py compares the copies with the built image. If license.txt changed, the
page asks everyone to accept again.

Examples:
  scripts/bob-license.py            # after changing BOB_VERSION by hand
  scripts/bob-license.py --check    # exit 1 if the copies differ, change nothing
"""

import argparse
import base64
import hashlib
import io
import json
import re
import sys
import tarfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CONTAINERFILE = ROOT / "images/base/Containerfile"
COPIES = ROOT / "services/workspace-gateway/static/vendor/bob-license"
IN_PACKAGE = "package/dist/ibm-licence/"
# The files Bob's own license prompt lists. bob_license.go links the same ones.
FILES = {"license.txt", "non_ibm_license.txt", "notices.txt"}


def fetch(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "deckhand-image-bump"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return r.read()


def package(version: str) -> bytes:
    """The npm tarball, checked against the registry's sha512 as npm does."""
    dist = json.loads(fetch(f"https://registry.npmjs.org/@ibm/bob/{version}"))["dist"]
    tarball = fetch(dist["tarball"])
    if dist["integrity"] != "sha512-" + base64.b64encode(hashlib.sha512(tarball).digest()).decode():
        sys.exit(f"@ibm/bob {version}: the download does not match the registry's integrity")
    return tarball


def license_files(tarball: bytes) -> dict[str, bytes]:
    with tarfile.open(fileobj=io.BytesIO(tarball), mode="r:gz") as tar:
        found = {
            m.name.removeprefix(IN_PACKAGE): tar.extractfile(m).read()
            for m in tar
            if m.isfile() and m.name.startswith(IN_PACKAGE)
        }
    if set(found) != FILES:
        sys.exit(
            f"@ibm/bob ships license files {sorted(found)}, expected {sorted(FILES)}: "
            "update this script and bob_license.go to show what Bob shows"
        )
    return found


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--check", action="store_true", help="report only; exit 1 if a copy differs")
    args = p.parse_args()
    m = re.search(r"^ARG BOB_VERSION=(\d+\.\d+\.\d+)$", CONTAINERFILE.read_text(), re.MULTILINE)
    if not m:
        sys.exit(f"ARG BOB_VERSION not found in {CONTAINERFILE}")
    stale = []
    for name, data in sorted(license_files(package(m[1])).items()):
        path = COPIES / name
        if path.exists() and path.read_bytes() == data:
            continue
        stale.append(name)
        if not args.check:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
    verb = "differ" if args.check else "updated"
    print(f"Bob {m[1]} license files: " + (f"{verb}: {', '.join(stale)}" if stale else "up to date"))
    return 1 if args.check and stale else 0


if __name__ == "__main__":
    sys.exit(main())
