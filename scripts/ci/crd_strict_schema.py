#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group
"""Turn one version of a CRD into a JSON schema for kubeconform.

Usage: crd_strict_schema.py <crd.json> <version> <out.json>

<crd.json> is the CRD file as JSON (yq -o json crd.yaml). The schema of a
CRD allows any extra field unless it says otherwise, so a misspelt field
(subjectRegex for subjectRegExp) passes. This script sets
additionalProperties: false on every object that lists its properties,
as kubeconform's own openapi2jsonschema.py does. Objects that keep
unknown fields (x-kubernetes-preserve-unknown-fields) stay open.

Used by scripts/ci/check_k8s_policies.sh.
"""

from __future__ import annotations

import json
import sys
from typing import Any


def close_objects(node: Any) -> Any:
    """Return node with additionalProperties: false on every closed object."""
    if isinstance(node, list):
        return [close_objects(item) for item in node]
    if not isinstance(node, dict):
        return node
    out = {key: close_objects(value) for key, value in node.items()}
    if (
        "properties" in out
        and "additionalProperties" not in out
        and not out.get("x-kubernetes-preserve-unknown-fields")
    ):
        out["additionalProperties"] = False
    return out


def version_schema(crd: dict[str, Any], version: str) -> dict[str, Any]:
    """Return the openAPIV3Schema of one served version of the CRD."""
    for entry in crd.get("spec", {}).get("versions", []):
        if entry.get("name") == version:
            schema = entry.get("schema", {}).get("openAPIV3Schema")
            if not isinstance(schema, dict):
                raise SystemExit(f"version {version} of the CRD has no openAPIV3Schema")
            return schema
    raise SystemExit(f"the CRD has no version {version}")


def main(argv: list[str]) -> int:
    if len(argv) != 4:
        print(__doc__.strip().splitlines()[2], file=sys.stderr)
        return 2
    with open(argv[1], encoding="utf-8") as src:
        crd = json.load(src)
    schema = version_schema(crd, argv[2])
    # Some CRDs list only spec and status at the top; every object has these.
    top = schema.setdefault("properties", {})
    top.setdefault("apiVersion", {"type": "string"})
    top.setdefault("kind", {"type": "string"})
    top.setdefault("metadata", {"type": "object"})
    schema = close_objects(schema)
    with open(argv[3], "w", encoding="utf-8") as dst:
        json.dump(schema, dst)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
