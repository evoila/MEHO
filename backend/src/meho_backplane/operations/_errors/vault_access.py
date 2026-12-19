# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Results for a Vault policy that refuses a read or a write, and for a
missing write capability.

Part of :mod:`meho_backplane.operations._errors`.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any
from urllib.parse import urlsplit

from meho_backplane.auth.store_errors import (
    STORE_REFUSED_TEXT,
    log_store_error,
)
from meho_backplane.connectors import OperationResult
from meho_backplane.connectors._shared.vault_creds import (
    TargetSecretForbiddenError,
)
from meho_backplane.operations._errors.common import _sanitize_free_text

#: HTTP methods with which hvac changes a secret.
_VAULT_WRITE_METHODS = frozenset({"PUT", "POST", "PATCH", "DELETE"})


def _vault_path_of(exc: BaseException) -> str | None:
    """Return the Vault API path hvac names in *exc*, without the address.

    hvac keeps the full request URL (``https://<vault>/v1/<path>``) on
    ``exc.url``. Only ``<path>`` is returned, so an answer can name the
    refused path without the Vault address. ``None`` when there is no URL.
    """
    url = getattr(exc, "url", None)
    if not isinstance(url, str) or not url:
        return None
    path = urlsplit(url).path
    if path.startswith("/v1/"):
        path = path[len("/v1/") :]
    path = path.strip("/")
    return path or None


def result_connector_vault_forbidden(
    op_id: str,
    exc: BaseException,
    target: Any,
    duration_ms: float,
    expected_secret_ref: str | None = None,
) -> OperationResult:
    """Vault denied a read/write with **permission denied** during dispatch.

    The Vault-authorization sibling of :func:`result_connector_http_403`
    and :func:`result_connector_auth_failed`. The policy MEHO reads Vault
    with is deploy-owned and re-applied on every upgrade, so every shape
    warns against widening it. Three shapes:

    * **the target's own ref** (*exc* is
      :exc:`~meho_backplane.connectors._shared.vault_creds.TargetSecretForbiddenError`,
      raised by the shared credential loader) — names the target and its
      ``secret_ref`` (taken from *exc*). When the ref is the default path
      MEHO builds from the target name (*expected_secret_ref*), the answer
      says so and advises a path MEHO may read plus
      ``meho targets update <name> --secret-ref <path>``. Otherwise it
      names the likely out-of-subtree cause and the expected path. The
      answer holds no hvac text and no Vault address: ``extras`` has no
      ``exception_message`` and the ``error`` has no ``Vault said:`` tail.
    * **another path on a target with a ``secret_ref``** (a plain hvac
      ``Forbidden``, for example a handler that reads a second Vault
      path) — does not blame the target's ``secret_ref``. It names the
      refused path (``extras.refused_path``, the path only, never the
      Vault address) and holds no hvac text either.
    * **no target / no ref** (a typed ``vault.*`` op denied by the Vault
      ACL itself) — a generic Vault-authorization cause that names the
      requested path in ``error``. ``extras.exception_message`` is a
      sentence MEHO wrote.

    Every shape logs the store's text as ``vault_request_failed``.

    ``target`` is typed :class:`typing.Any` because the dispatcher
    threads the live ORM/duck-typed target (or ``None``) through; only
    ``.name`` / ``.secret_ref`` are read, with ``getattr`` guards so any
    target shape degrades gracefully inside the never-raises error path.
    ``extras`` always carries ``error_code`` / ``secret_ref`` /
    ``secret_ref_derived`` / ``expected_secret_ref`` / ``exception_class``
    so an agent can branch without re-parsing the text.
    """
    log_store_error(exc, op_id=op_id)
    own_ref = isinstance(exc, TargetSecretForbiddenError)
    if isinstance(exc, TargetSecretForbiddenError):
        secret_ref: Any = exc.secret_ref
        target_name = exc.target_name
        # The stable class name of the Vault answer, not the loader's wrapper.
        exception_class = type(exc.__cause__ or exc).__name__
    else:
        secret_ref = getattr(target, "secret_ref", None)
        target_name = getattr(target, "name", None) or "the target"
        exception_class = type(exc).__name__
    # Call-time import: ``tenant_paths`` pulls in the Vault ops module.
    from meho_backplane.connectors.vault.tenant_paths import secret_ref_matches

    derived = secret_ref_matches(str(secret_ref) if secret_ref else None, expected_secret_ref)
    extras: dict[str, Any] = {
        "error_code": "connector_vault_forbidden",
        "secret_ref": secret_ref,
        "secret_ref_derived": derived,
        "expected_secret_ref": expected_secret_ref,
        "exception_class": exception_class,
    }
    if own_ref and derived:
        summary = (
            f"connector_vault_forbidden: Vault denied the credential read for "
            f"{target_name} (permission denied). The secret_ref {secret_ref!r} "
            f"is the default path MEHO builds from the target name. MEHO set it "
            f"when the target was added without a secret_ref, or a person set "
            f"the same path. This install does not let MEHO read that path. To "
            f"fix, store the credential at another path MEHO may read (not "
            f"{secret_ref!r}), then run "
            f"`meho targets update {target_name} --secret-ref <path>` and "
            f"retry. Do NOT widen the backplane's Vault policy — it is "
            f"deploy-owned and re-applied on every upgrade. See "
            f"docs/codebase/connectors-vault-tenant-scope.md for the "
            f"namespace convention and "
            f"docs/codebase/error-message-shape.md for the dispatch error "
            f"convention."
        )
    elif own_ref:
        expected_clause = (
            f"stage the credential at {expected_secret_ref!r} on the 'secret' mount "
            if expected_secret_ref is not None
            else "stage the credential under 'tenants/<tenant_id>/<name>' on the 'secret' mount "
        )
        summary = (
            f"connector_vault_forbidden: Vault denied the credential read for "
            f"{target_name} (permission denied). The target's secret_ref "
            f"{secret_ref!r} is most likely outside the operator's readable "
            f"per-tenant subtree — the canonical layout stores a target's "
            f"credential at 'tenants/<tenant_id>/<name>' (#1723, enforced by "
            f"the rendered VAULT_KV_TENANT_SCOPE_PREFIX). To fix, "
            f"{expected_clause}or at another path MEHO may read, and update "
            f"the target's secret_ref "
            f"(`meho targets update {target_name} --secret-ref <path>`), then "
            f"retry. Do NOT widen the backplane's Vault policy — it is "
            f"deploy-owned and re-applied on every upgrade. See "
            f"docs/codebase/connectors-vault-tenant-scope.md for the "
            f"namespace convention and "
            f"docs/codebase/error-message-shape.md for the dispatch error "
            f"convention."
        )
    elif secret_ref:
        refused_path = _vault_path_of(exc)
        extras["refused_path"] = refused_path
        refused = repr(refused_path) if refused_path else "a Vault path"
        # hvac keeps the request method on the error: PUT, POST, PATCH and
        # DELETE change a secret, the rest read it.
        method = str(getattr(exc, "method", None) or "").upper()
        action = "write" if method in _VAULT_WRITE_METHODS else "read"
        summary = (
            f"connector_vault_forbidden: Vault refused to {action} {refused} for "
            f"this operation on {target_name} (permission denied). This is not "
            f"the target's own secret_ref: the operation {action}s a second Vault "
            f"path, and this install does not let MEHO {action} it. Check the path "
            f"the operation names (for example in its parameters) and use a "
            f"path MEHO may {action}. Do NOT widen the backplane's Vault policy — "
            f"it is deploy-owned and re-applied on every upgrade. See "
            f"docs/codebase/connectors-vault-tenant-scope.md for the "
            f"namespace convention and "
            f"docs/codebase/error-message-shape.md for the dispatch error "
            f"convention."
        )
    else:
        summary = (
            "connector_vault_forbidden: Vault denied this operation "
            "(permission denied) under the operator's identity. The "
            "requested path is outside what the operator's Vault ACL policy "
            "/ tenant scope grants — per-tenant secrets live under "
            "'tenants/<tenant_id>/...' on the 'secret' mount (#1723). Check "
            "the requested path against that convention and the deploy's "
            "Vault policy for the meho role. See "
            "docs/codebase/connectors-vault-tenant-scope.md for the "
            "namespace convention and "
            "docs/codebase/error-message-shape.md for the dispatch error "
            "convention."
        )
        # Target-less denial: name only the requested path, never the store's
        # text or address.
        requested_path = _vault_path_of(exc)
        if requested_path:
            summary = f"{summary} The requested path is {requested_path!r}."
        extras["exception_message"] = STORE_REFUSED_TEXT
    return OperationResult(
        status="error",
        op_id=op_id,
        error=summary,
        duration_ms=duration_ms,
        extras=extras,
    )


#: Setup-doc anchor the write-identity-forbidden remediation points at.
#: Kept as a module constant so the operator-facing text and the machine
#: ``extras["doc_ref"]`` stay single-sourced.
_VAULT_WRITE_POLICY_DOC = "docs/cross-repo/connector-vault-policy.md"


def _vault_write_target_clause(target_name: str | None, vault_role: str | None) -> str:
    """Name the acting vault target and its role, or ``""`` when unknown (#3716)."""
    if not target_name:
        return ""
    if vault_role:
        return f" It was dispatched on target {target_name!r} under vault_role {vault_role!r}."
    return (
        f" It was dispatched on target {target_name!r}, which sets no vault_role "
        f"override, so the role came from the deployment's fallback chain "
        f"(for a check run: the check-runner role, or the global default when "
        f"it is unset; otherwise: the per-tenant role, then the global default)."
    )


def result_connector_vault_write_forbidden(
    op_id: str,
    exc: BaseException,
    duration_ms: float,
    *,
    write_path: str | None,
    identity_hint: str | None = None,
    target_name: str | None = None,
    vault_role: str | None = None,
) -> OperationResult:
    """A KV-v2 write was denied by Vault RBAC (post-approval write-identity gap).

    #2331 (Initiative #2364). The write-side sibling of
    :func:`result_connector_vault_forbidden` (#2091). The four-eyes flow
    can succeed end to end — park → approve → re-dispatch — and the write
    still fails at Vault's ACL because the identity the connector dispatches
    with lacks the required capability on the path the op authorizes against
    (``create``/``update`` on ``<mount>/data/<path>`` for ``put``,
    ``read``/``update`` there for ``patch`` — #4831,
    ``update`` on ``<mount>/delete/<path>`` for the ``vault.kv.delete``
    version soft-delete — #3274; ``read``/``delete`` on
    ``<mount>/metadata/<path>`` for the permanent
    ``vault.kv.metadata.delete`` — #3424). Routing that denial through the
    read-oriented :func:`result_connector_vault_forbidden` mis-describes it:
    that builder talks about a target's ``secret_ref`` being outside the
    readable per-tenant subtree, which does not apply to a typed
    ``vault.kv.*`` write (the write authorizes against the operator's own
    templated write path, not a target credential read). This builder names
    the **write** cause instead — the exact path Vault denied, the acting
    identity, the write-policy stanza to add — so the operator sees the
    actionable problem rather than a bare ``permission denied`` or a
    misleading read-path diagnosis.

    Unlike the read builder there is no ``secret_ref`` to fabricate: the
    path is the op's own authorization path (rendered by the caller via
    :func:`~meho_backplane.connectors.vault.ops.vault_kv_write_target_path`),
    and the identity hint is the dispatching / reviewing operator's ``sub``.
    The remediation names two fixes, cheapest first (#3716). The write runs
    under the operator's token logged in with the dispatch target's
    ``extras["vault_role"]`` (#3274), so the first fix is to check that role
    and run the same write on a vault target whose role can already write
    the path — no policy change. Only when no such target exists does it
    point at the write-capability stanza (§6.1) and the
    ``sys/capabilities-self`` probe (§6.2), and repeat the
    do-NOT-widen-the-shared-policy warning: the grant is per-operator
    templated, not a role-wide widen. ``target_name`` / ``vault_role`` name
    the acting target and its role in the text when the caller knows them.

    ``extras`` carries the machine-usable fields
    (``error_code`` / ``path`` / ``identity_hint`` / ``doc_ref`` /
    ``exception_class`` / ``exception_message``) so an agent can branch on
    the write-identity gap without re-parsing the text (#1141 convention).
    ``exception_message`` is a sentence MEHO wrote. The store's text goes
    to the server log as ``vault_request_failed``.
    """
    log_store_error(exc, op_id=op_id)
    path_clause = f" on {write_path!r}" if write_path else ""
    identity_clause = (
        f" The write dispatched under identity {identity_hint!r}." if identity_hint else ""
    )
    target_clause = _vault_write_target_clause(target_name, vault_role)
    # #3274: the capability + path kind is op-aware. A version soft-delete
    # (``vault.kv.delete``) authorizes with ``update`` on the ``/delete/``
    # path; ``put`` with ``create``/``update`` on the ``/data/`` path; ``patch``
    # reads before it writes, so ``read``/``update`` there (#4831). Keep the
    # message consistent with the ``write_path`` rendered by
    # ``vault_kv_write_target_path`` so the two never disagree. The permanent
    # delete (#3424) reads and deletes on the ``/metadata/`` path.
    if op_id == "vault.kv.delete":
        capability_clause = "lacks 'update' on that delete path"
    elif op_id == "vault.kv.metadata.delete":
        capability_clause = "lacks 'read' or 'delete' on that metadata path"
    elif op_id == "vault.kv.patch":
        capability_clause = "lacks 'read'/'update' on that data path"
    else:
        capability_clause = "lacks 'create'/'update' on that data path"
    summary = (
        f"vault_write_identity_forbidden: Vault denied the KV-v2 write{path_clause} "
        f"(permission denied). The approval handshake succeeded, but the identity "
        f"the connector dispatched the write with {capability_clause}.{identity_clause}"
        f"{target_clause} "
        f"This is a deploy write-identity gap, not a bug in the approve→execute flow. "
        f"Fix it in this order: (1) check the target's vault_role — the write runs "
        f"under the operator's token and the vault_role of the target it is "
        f"dispatched on, so another registered vault target may already hold this "
        f"path under a broader role; dispatch the same write there (no policy "
        f"change). (2) Otherwise add the per-operator write-capability stanza (§6.1) "
        f"so the dispatching/reviewing operator's token can write the path, and "
        f"verify it with the 'sys/capabilities-self' probe (§6.2). Do NOT widen the "
        f"backplane's shared Vault policy — the write grant is per-operator "
        f"templated. See {_VAULT_WRITE_POLICY_DOC} §6 for the write-identity contract."
    )
    return OperationResult(
        status="error",
        op_id=op_id,
        error=summary,
        duration_ms=duration_ms,
        extras={
            "error_code": "vault_write_identity_forbidden",
            "path": write_path,
            "identity_hint": identity_hint,
            "doc_ref": f"{_VAULT_WRITE_POLICY_DOC}#6-kv-v2-write-surface",
            "exception_class": type(exc).__name__,
            "exception_message": STORE_REFUSED_TEXT,
        },
    )


def result_write_capability_denied(
    op_id: str, preflight: Mapping[str, Any], duration_ms: float
) -> OperationResult:
    """Park refused: the park-time permission check says the write will fail (#3542).

    The op needs approval, and its park-time permission preflight
    (``vault.kv.*`` writes probe ``sys/capabilities-self``) returned
    ``will_be_denied: true``. Parking it would ask a person to approve a
    write that the identity cannot perform, so MEHO refuses instead: no
    approval row is written and the caller gets this result to fix the
    write grant and call again. ``status`` is ``"denied"`` with a distinct
    ``error_code``.

    *preflight* is the secret-free preflight dict (capability names, path,
    reason). Its ``granted`` / ``required`` / ``path`` / ``reason`` fields
    ride in ``extras`` next to the ``doc_ref`` for the write policy. The
    ``reason`` may hold a probe exception class or a target lookup problem,
    so it goes through :func:`_sanitize_free_text`. A check that is not a
    Vault check sets ``remediation`` (the next step) and ``doc_ref``; without
    them the text points at the Vault write policy.
    """
    path = preflight.get("path")
    granted = list(preflight.get("granted") or [])
    required = list(preflight.get("required") or [])
    reason = preflight.get("reason")
    reason = _sanitize_free_text(str(reason)) if reason else None
    detail = f" on {path!r}" if path else ""
    if required:
        detail += f" (needs {required}, has {granted})"
    if reason:
        detail += f" (check result: {reason})"
    # A check of another vendor names its own next step and doc.
    remediation = preflight.get("remediation")
    doc_ref = preflight.get("doc_ref")
    if not isinstance(remediation, str) or not remediation:
        remediation = (
            f"Add the write grant (see {_VAULT_WRITE_POLICY_DOC} section 6), "
            "then call the operation again."
        )
    if not isinstance(doc_ref, str) or not doc_ref:
        doc_ref = f"{_VAULT_WRITE_POLICY_DOC}#6-kv-v2-write-surface"
    summary = (
        f"write_capability_denied: the identity this write runs under cannot "
        f"perform it{detail}. MEHO did not create an approval request, because "
        f"the write would fail after approval. {remediation}"
    )
    return OperationResult(
        status="denied",
        op_id=op_id,
        error=f"denied: {summary}",
        duration_ms=duration_ms,
        extras={
            "error_code": "write_capability_denied",
            "path": path,
            "granted": granted,
            "required": required,
            "reason": reason,
            "doc_ref": doc_ref,
        },
    )
