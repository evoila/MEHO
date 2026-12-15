# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group
"""previous_release.py: find the appliance release the update test starts from.

Usage: previous_release.py <version> <bucket URL>   (releases on stdin)

Reads the repository's releases on standard input, one per line: the tag,
then the names of its files, with tabs between them. A release is an
appliance release when it has the file MARKER, which the upload job of
appliance-build adds after it uploaded the release to the bucket.

Prints the newest appliance release below <version>, after a check that
its SHA256SUMS is in the bucket (<bucket URL>/<version>/SHA256SUMS).
Prints nothing when no appliance release is below <version>. The bucket
answers 403 both for a missing file and for one it refuses to show, so
only the marker can say "not published": a marked release the bucket does
not give is an error, never "nothing".

Exit codes: 0 done (a version or nothing printed); 1 the bucket did not
give the SHA256SUMS of the release found; 2 wrong usage.
"""

from __future__ import annotations

import re
import sys
import urllib.error
import urllib.request

# The version part of build.sh's VERSION_PATTERN.
VERSION = re.compile(r"^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?$")
# The name appliance-build.yml's upload job gives the marker file.
MARKER = "meho-appliance-{version}-published.txt"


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


def appliance_releases(lines: object) -> set[str]:
    versions = set()
    for line in lines:
        tag, *files = line.rstrip("\n").split("\t")
        version = tag[1:]
        if tag.startswith("v") and VERSION.match(version) and MARKER.format(version=version) in files:
            versions.add(version)
    return versions


def main(argv: list[str]) -> int:
    if len(argv) != 3 or not VERSION.match(argv[1]):
        print(__doc__, file=sys.stderr)
        return 2
    current, bucket = argv[1], argv[2].rstrip("/")
    older = [v for v in appliance_releases(sys.stdin) if order(v) < order(current)]
    if not older:
        return 0
    version = max(older, key=order)
    url = f"{bucket}/{version}/SHA256SUMS"
    try:
        with urllib.request.urlopen(urllib.request.Request(url, method="HEAD"), timeout=30):
            pass
    except (urllib.error.URLError, OSError) as error:
        print(
            f"[FAIL] {version} is marked as an appliance release, but the bucket did not give its SHA256SUMS: {error}",
            file=sys.stderr,
        )
        return 1
    print(version)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
