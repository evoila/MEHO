# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group
"""A fake kubectl that keeps the state of a small cluster, for the tests of
meho-host certificate, keyholder, unseal and target-networks.

cluster_harness.py puts a shell stub at the path of RKE2's kubectl. The stub
logs its arguments to calls.log, like every stub, and runs this script. The
state is one JSON file, $MEHO_FAKE/cluster.json:

- "objects": the Secrets of namespace meho by name, each with its "type",
  its "labels" and its "data", decoded;
- "configmaps": the ConfigMaps of namespace meho by name, each the decoded
  values of its "binaryData" and "data", as "kubectl apply" leaves them. A
  merge patch of a ConfigMap changes only the keys of its "data";
- "configmap_owners": the Helm release and namespace that Helm wrote on a
  ConfigMap it owns, by name. A ConfigMap without an entry has no Helm marks;
- "deployment_restarts": how many times "rollout restart
  deployment/meho" ran;
- "openbao": the one OpenBao pod: its "uid", whether it is "sealed", the
  unseal "key" that opens it, whether its server "answers" at all, and
  "boot_status_calls": how many "bao status" calls a new pod answers with
  an error before its server is up. After a restart the old pod still
  answers, with its old uid and state, for "terminating_calls" calls, as a
  pod that is shutting down does. "boot_unsealed": the new pod is unsealed
  at once, as when someone else unseals it. "stops_after_unseal": the server
  stops answering after an unseal call;
- "ingress": the Ingress meho as {"spec": ...}. meho-host reads the paths
  of its first rule with one jsonpath template and changes them with a
  JSON patch (RFC 6902) of the operations add, remove and test. A patch
  with an operation that does not apply changes nothing, as in kubectl.
  "ingress_changes_after_read": a path that someone else puts first into
  the rule right after the next read, so the indexes that meho-host read
  are out of date when it patches. "ingress_patches": every patch that
  was saved;
- the one node is Ready: "get nodes" answers True;
- "fail": the calls that fail: "patch" (of a Secret or a ConfigMap),
  "patch configmap" (of a ConfigMap only), "get configmap", "delete", "create", "apply" and "restart" (of OpenBao's StatefulSet and
  of the meho Deployment), "get ingress", "patch ingress" and "get secret";
- "down": true when RKE2 does not answer at all;
- "key_inputs": every call that got the unseal key on standard input.

Like the chart's unseal helper, the fake unseals a sealed server when the
Secret meho-core-vault-unseal holds the right key; it does so at the next
"bao status" call. A failed write quotes its request in the error text, as
a real error can, so the tests prove that meho-host does not show it.

The values of a Secret are the fake's answer to meho-host, as kubectl's are:
_answer() writes them to file descriptor 1, the pipe meho-host reads. They
are never a log line, so they never go through print or sys.stdout.
"""

from __future__ import annotations

import base64
import json
import os
import sys
from pathlib import Path
from typing import Any

STATE = Path(os.environ["MEHO_FAKE"]) / "cluster.json"
TLS_SECRET = "meho-core-tls"
UNSEAL_SECRET = "meho-core-vault-unseal"
UNSEAL_FIELD = "key"
POD = "meho-vault-0"
TLS_TEMPLATE_MARK = '{{"\\n#ca.crt\\n"}}'
HELM_OWNER_MARK = '"meta.helm.sh/release-name"'
UNSEAL_TEMPLATE_MARK = '{{"present\\n"}}'
INGRESS = "meho"
INGRESS_PATHS_TEMPLATE = (
    'jsonpath={range .spec.rules[0].http.paths[*]}{.path}{"|"}{.backend.service.name}'
    '{"|"}{.backend.service.port.number}{"\\n"}{end}'
)
CONSOLE_ADMIN_SECRET = "meho-core-console-admin"
CONSOLE_ADMIN_TEMPLATE = (
    'go-template={{with index .data "username"}}username={{base64decode .}}{{"\\n"}}{{end}}'
    '{{with index .data "password"}}password={{base64decode .}}{{"\\n"}}{{end}}'
)

State = dict[str, Any]


def _answer(text: str) -> None:
    """kubectl's answer to meho-host: written to file descriptor 1, which
    meho-host reads, after anything print() keeps in its buffer."""
    sys.stdout.flush()
    os.write(1, text.encode())


def _error(message: str) -> int:
    print(f"Error from server: {message}", file=sys.stderr)
    return 1


def _words(argv: list[str]) -> list[str]:
    """The arguments without the global ones meho-host always passes."""
    words: list[str] = []
    args = iter(argv)
    for arg in args:
        if arg in ("--kubeconfig", "-n"):
            next(args, None)
        elif not arg.startswith("--request-timeout="):
            words.append(arg)
    return words


def _old_pod(state: State) -> dict[str, Any] | None:
    """The pod that a restart replaces, while it still answers."""
    old: dict[str, Any] | None = state["openbao"].get("old_pod")
    if old is None or old["calls"] <= 0:
        return None
    old["calls"] -= 1
    return old


def _get(state: State, words: list[str]) -> int:
    if words[1] == "nodes":
        print("True", end="")
        return 0
    kind, name = words[1], words[2]
    if kind == "pod" and name == POD and "jsonpath={.metadata.uid}" in words:
        old = _old_pod(state)
        print(old["uid"] if old else state["openbao"]["uid"], end="")
        return 0
    if kind == "ingress":
        return _ingress_paths(state, name, words)
    template = next((word for word in words if word.startswith("go-template=")), "")
    if kind == "configmap" and HELM_OWNER_MARK in template:
        return _configmap_owner(state, name)
    if kind != "secret" or not template:
        return _error(f"the fake kubectl does not know: get {' '.join(words[1:])}")
    if "get secret" in state["fail"]:
        return _error("Internal error occurred: the Secret could not be read")
    entry = state["objects"].get(name)
    if entry is None:
        return 0 if "--ignore-not-found" in words else _error(f'secrets "{name}" not found')
    values = entry["data"]
    if name == TLS_SECRET and TLS_TEMPLATE_MARK in template:
        _answer(values.get("tls.crt", "") + "\n#ca.crt\n" + values.get("ca.crt", ""))
        return 0
    if name == UNSEAL_SECRET and UNSEAL_TEMPLATE_MARK in template:
        _answer("present\n" + values.get(UNSEAL_FIELD, ""))
        return 0
    if name == CONSOLE_ADMIN_SECRET and template == CONSOLE_ADMIN_TEMPLATE:
        lines = [f"{key}={values[key]}\n" for key in ("username", "password") if values.get(key)]
        _answer("".join(lines))
        return 0
    return _error("the fake kubectl gives Secret content only to the templates of meho-host")


def _ingress_paths(state: State, name: str, words: list[str]) -> int:
    """The answer to meho-host's template of the paths of the first rule."""
    if INGRESS_PATHS_TEMPLATE not in words:
        return _error(f"the fake kubectl does not know: get {' '.join(words[1:])}")
    if "get ingress" in state["fail"]:
        return _error("Internal error occurred: the Ingress could not be read")
    ingress = state.get("ingress")
    if name != INGRESS or ingress is None:
        return _error(f'ingresses.networking.k8s.io "{name}" not found')
    paths = ingress["spec"]["rules"][0]["http"]["paths"]
    lines = []
    for path in paths:
        service = path["backend"]["service"]
        lines.append(f"{path['path']}|{service['name']}|{service['port']['number']}\n")
    print("".join(lines), end="")
    other = state.pop("ingress_changes_after_read", None)
    if other is not None:
        paths.insert(0, other)
    return 0


def _pointer(document: Any, pointer: str) -> tuple[Any, str]:
    """The parent of a JSON pointer (RFC 6901) and its last part."""
    parts = pointer.split("/")[1:]
    parent = document
    for part in parts[:-1]:
        parent = parent[int(part)] if isinstance(parent, list) else parent[part]
    return parent, parts[-1]


def _json_patch(document: Any, operations: list[dict[str, Any]]) -> None:
    """Apply add, remove and test (RFC 6902) in order. Raises on an operation
    that does not apply."""
    for operation in operations:
        parent, last = _pointer(document, operation["path"])
        if operation["op"] == "add" and isinstance(parent, list):
            index = len(parent) if last == "-" else int(last)
            if not 0 <= index <= len(parent):
                raise IndexError(operation["path"])
            parent.insert(index, operation["value"])
        elif operation["op"] == "remove" and isinstance(parent, list):
            del parent[int(last)]
        elif operation["op"] == "test":
            found = parent[int(last)] if isinstance(parent, list) else parent[last]
            if found != operation["value"]:
                raise ValueError(f"testing value {operation['path']} failed")
        else:
            raise ValueError(f"the fake kubectl does not apply {operation['op']} there")


def _patch_ingress(state: State, name: str, words: list[str], stdin: str) -> int:
    if "--type=json" not in words or "--patch-file=/dev/stdin" not in words:
        return _error("the fake kubectl takes only a JSON patch of the Ingress on standard input")
    if "patch ingress" in state["fail"]:
        return _error(f"Internal error occurred: the patch {stdin.strip()} was not saved")
    ingress = state.get("ingress")
    if name != INGRESS or ingress is None:
        return _error(f'ingresses.networking.k8s.io "{name}" not found')
    changed = json.loads(json.dumps(ingress))
    try:
        _json_patch(changed, json.loads(stdin))
    except (IndexError, KeyError, ValueError) as error:
        return _error(f"the patch does not apply: {error}")
    state["ingress"] = changed
    state.setdefault("ingress_patches", []).append(json.loads(stdin))
    print(f"ingress.networking.k8s.io/{name} patched")
    return 0


def _configmap_owner(state: State, name: str) -> int:
    """The answer to meho-host's owner template: "<release> <namespace>", or nothing."""
    if "get configmap" in state["fail"]:
        return _error("Internal error occurred: the ConfigMap could not be read")
    if name not in state["configmaps"]:
        return _error(f'configmaps "{name}" not found')
    owner = state.get("configmap_owners", {}).get(name)
    print(" ".join(owner) if owner else "", end="")
    return 0


def _patch(state: State, words: list[str], stdin: str) -> int:
    kind, name = words[1], words[2]
    if kind == "ingress":
        return _patch_ingress(state, name, words, stdin)
    merge_from_stdin = "--type=merge" in words and "--patch-file=/dev/stdin" in words
    if kind not in ("secret", "configmap") or not merge_from_stdin:
        return _error(
            "the fake kubectl takes only a merge patch of a Secret or a ConfigMap on standard input"
        )
    if "patch" in state["fail"] or f"patch {kind}" in state["fail"]:
        return _error(f"Internal error occurred: the patch {stdin.strip()} was not saved")
    if kind == "configmap":
        values = state["configmaps"].get(name)
        if values is None:
            return _error(f'configmaps "{name}" not found')
        values.update(json.loads(stdin)["data"])
        print(f"configmap/{name} patched")
        return 0
    entry = state["objects"].get(name)
    if entry is None:
        return _error(f'secrets "{name}" not found')
    for field, value in json.loads(stdin)["data"].items():
        entry["data"][field] = base64.b64decode(value, validate=True).decode()
    print(f"secret/{name} patched")
    return 0


def _delete(state: State, words: list[str]) -> int:
    name = words[2]
    if "delete" in state["fail"]:
        return _error("Internal error occurred: the Secret was not deleted")
    if name not in state["objects"]:
        return 0 if "--ignore-not-found" in words else _error(f'secrets "{name}" not found')
    del state["objects"][name]
    print(f'secret "{name}" deleted')
    return 0


def _create(state: State, words: list[str], stdin: str) -> int:
    if words[1:] != ["-f", "-"]:
        return _error("the fake kubectl creates only from standard input")
    if "create" in state["fail"]:
        return _error(f"Internal error occurred: the object {stdin.strip()} was not saved")
    manifest = json.loads(stdin)
    name = manifest["metadata"]["name"]
    if manifest["kind"] != "Secret" or name in state["objects"]:
        return _error(f'secrets "{name}" already exists')
    values = dict(manifest.get("stringData", {}))
    for field, value in manifest.get("data", {}).items():
        values[field] = base64.b64decode(value, validate=True).decode()
    state["objects"][name] = {
        "type": manifest.get("type", "Opaque"),
        "labels": manifest["metadata"].get("labels", {}),
        "data": values,
    }
    print(f"secret/{name} created")
    return 0


def _apply(state: State, words: list[str], stdin: str) -> int:
    """``kubectl apply -f -`` of one ConfigMap: makes it, or replaces its data."""
    if words[1:] != ["-f", "-"]:
        return _error("the fake kubectl applies only from standard input")
    if "apply" in state["fail"]:
        return _error(f"Internal error occurred: the object {stdin.strip()} was not saved")
    manifest = json.loads(stdin)
    if manifest["kind"] != "ConfigMap":
        return _error(f"the fake kubectl applies only a ConfigMap, not a {manifest['kind']}")
    name = manifest["metadata"]["name"]
    values = dict(manifest.get("data", {}))
    for field, value in manifest.get("binaryData", {}).items():
        values[field] = base64.b64decode(value, validate=True).decode()
    verb = "configured" if name in state["configmaps"] else "created"
    state["configmaps"][name] = values
    print(f"configmap/{name} {verb}")
    return 0


def _rollout(state: State, words: list[str]) -> int:
    if words[1:] == ["restart", "deployment/meho"]:
        if "restart" in state["fail"]:
            return _error("Internal error occurred: the Deployment was not changed")
        state["deployment_restarts"] += 1
        print("deployment.apps/meho restarted")
        return 0
    if words[1:] != ["restart", "statefulset/meho-vault"]:
        return _error(f"the fake kubectl does not know: rollout {' '.join(words[1:])}")
    if "restart" in state["fail"]:
        return _error("Internal error occurred: the StatefulSet was not changed")
    bao = state["openbao"]
    bao["old_pod"] = {"uid": bao["uid"], "sealed": bao["sealed"], "calls": bao["terminating_calls"]}
    bao["restarts"] += 1
    bao["uid"] = f"uid-of-pod-{bao['restarts'] + 1}"
    bao["sealed"] = not bao["boot_unsealed"]
    bao["starting"] = bao["boot_status_calls"]
    print("statefulset.apps/meho-vault restarted")
    return 0


def _unseal_helper(state: State) -> None:
    bao = state["openbao"]
    entry = state["objects"].get(UNSEAL_SECRET)
    stored = "".join(entry["data"].get(UNSEAL_FIELD, "").split()) if entry else None
    if bao["sealed"] and stored == bao["key"]:
        bao["sealed"] = False


def _bao(state: State, command: list[str], interactive: bool, stdin: str) -> int:
    bao = state["openbao"]
    old = _old_pod(state)
    if old is not None and command == ["bao", "status"]:
        return 2 if old["sealed"] else 0
    if not bao["answers"] or bao["starting"] > 0:
        bao["starting"] = max(0, bao["starting"] - 1)
        print("Error checking seal status: connection refused", file=sys.stderr)
        return 1
    if command == ["bao", "status"]:
        _unseal_helper(state)
        print(f"Sealed          {str(bao['sealed']).lower()}")
        return 2 if bao["sealed"] else 0
    if command == ["bao", "write", "sys/unseal", "key=-"] and interactive:
        if bao["stops_after_unseal"]:
            bao["answers"] = False
        if stdin == bao["key"]:
            bao["sealed"] = False
            print("Key        Value\nsealed     false")
            return 0
        print(
            "Error writing data to sys/unseal: Code: 500. Errors:\n"
            "* failed to decrypt keys from storage: cipher: message authentication failed",
            file=sys.stderr,
        )
        return 2
    return _error(f"the fake bao does not know: {' '.join(command)}")


def _exec(state: State, words: list[str], stdin: str) -> int:
    separator = words.index("--")
    head, command = words[1:separator], words[separator + 1 :]
    if POD not in head or "-c" not in head or head[head.index("-c") + 1] != "bao":
        return _error(f"the fake kubectl does not know: exec {' '.join(head)}")
    return _bao(state, command, "-i" in head, stdin)


def main(argv: list[str]) -> int:
    state: State = json.loads(STATE.read_text())
    words = _words(argv)
    if state["down"]:
        print("The connection to the server was refused", file=sys.stderr)
        return 1
    verb = words[0] if words else ""
    reads_stdin = verb in ("patch", "create", "apply") or (verb == "exec" and "-i" in words)
    stdin = sys.stdin.read() if reads_stdin else ""
    if state["openbao"]["key"] in stdin:
        state["key_inputs"].append(" ".join(words))
    match verb:
        case "get":
            rc = _get(state, words)
        case "patch":
            rc = _patch(state, words, stdin)
        case "delete":
            rc = _delete(state, words)
        case "create":
            rc = _create(state, words, stdin)
        case "apply":
            rc = _apply(state, words, stdin)
        case "rollout":
            rc = _rollout(state, words)
        case "exec":
            rc = _exec(state, words, stdin)
        case _:
            rc = _error(f"the fake kubectl does not know: {' '.join(words)}")
    STATE.write_text(json.dumps(state, indent=2))
    return rc


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
