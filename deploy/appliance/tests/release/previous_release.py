# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group
"""previous_release.py: find the appliance release the update test starts from.

Usage: previous_release.py <version> <bucket URL>   (release tags on stdin)

Reads the repository's release tags (v0.50.0, v0.50.0-rc.1, ...) on
standard input, one per line. Prints the newest version below <version>
whose SHA256SUMS is in the bucket (<bucket URL>/<version>/SHA256SUMS), or
nothing when none is. The bucket cannot be listed, so each candidate is
asked for by its address, newest first, until one is there. Every older
tag is asked: "nothing" must mean that no older release is published.

Exit codes: 0 done (a version or nothing printed); 1 the bucket gave an
answer other than "there" or "not there"; 2 wrong usage.
"""

from __future__ import annotations

import re
import sys
import urllib.error
import urllib.request

# The version part of build.sh's VERSION_PATTERN.
VERSION = re.compile(r"^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?$")


def order(version: str) -> tuple[object, ...]:
    """Sort key: a pre-release sorts before its release (semver)."""
    match = VERSION.match(version)
    if not match:
        raise ValueError(version)
    major, minor, patch, pre = match.groups()
    if pre is None:
        return (int(major), int(minor), int(patch), 1, ())
    parts = tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in pre.split("."))
    return (int(major), int(minor), int(patch), 0, parts)


def published(url: str) -> bool:
    request = urllib.request.Request(url, method="HEAD")
    try:
        with urllib.request.urlopen(request, timeout=30):
            return True
    except urllib.error.HTTPError as error:
        # A bucket that cannot be listed answers 403 for a missing file.
        if error.code in (403, 404):
            return False
        raise


def main(argv: list[str]) -> int:
    if len(argv) != 3 or not VERSION.match(argv[1]):
        print(__doc__, file=sys.stderr)
        return 2
    current, bucket = argv[1], argv[2].rstrip("/")
    tags = (line.strip() for line in sys.stdin)
    versions = {
        tag[1:] for tag in tags if tag.startswith("v") and VERSION.match(tag[1:])
    }
    older = sorted(
        (v for v in versions if order(v) < order(current)), key=order, reverse=True
    )
    for version in older:
        try:
            if published(f"{bucket}/{version}/SHA256SUMS"):
                print(version)
                return 0
        except (urllib.error.URLError, OSError) as error:
            print(
                f"[FAIL] the bucket did not answer for {version}: {error}",
                file=sys.stderr,
            )
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
