# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Cross-connector shared helpers.

Exports:

* :mod:`meho_backplane.connectors._shared.vcf_auth` — the common subset
  of auth scaffolding the four VCF management-plane connectors
  (vROps #829, vRLI #830, Fleet #831; Automation #832 is intentionally
  excluded — its dual-plane shape doesn't fit) all share.
* :mod:`meho_backplane.connectors._shared.system_operator` — the
  synthesised system :class:`~meho_backplane.auth.operator.Operator` the
  operator-less connector probe/fingerprint paths thread to the HTTP auth
  surface (G3.9-T1).
* :mod:`meho_backplane.connectors._shared.execute_shim` — the shared body
  of the old ``Connector.execute`` shim: it runs an operation through the
  dispatcher as a system operator named after the connector.
* :mod:`meho_backplane.connectors._shared.vault_creds` — the single
  reusable operator-context Vault KV-v2 basic-credentials reader
  (G3.9-T2 #941). Every REST connector loader resolves a target's
  ``secret_ref`` to vendor credentials through it.
* :mod:`meho_backplane.connectors._shared.gsm_creds` — the GCP Secret
  Manager credential backend (#2230), registered under kind ``gsm`` on the
  #2229 resolver seam. Imported here so its ``register_credential_backend``
  call runs eagerly (as ``vault_creds`` does for ``vault``) and the ``gsm``
  kind is present before any credential resolution.
* :mod:`meho_backplane.connectors._shared.cache_key` — the canonical
  tenant-unique cache keys. ``target_cache_key`` is the ``(tenant_id, id)``
  per-target key (#1642) for client pools and credential caches;
  ``credential_cache_key`` is the per-credential key (#5033) for login
  tokens and sessions, so two targets that share one credential share one
  token. Same-named targets in different tenants never collapse to one
  entry.
* :mod:`meho_backplane.connectors._shared.rejected_token` — the one check
  a ``401`` runs before it drops a shared login token (#5033): drop the
  cached token only when the failed call sent it, so a late ``401`` never
  drops the new token another call just logged in for.
* :mod:`meho_backplane.connectors._shared.fingerprint` — the redaction
  seam for the direct-protocol connectors' ``fingerprint`` failure arms
  (#3297). Emits the exception type name plus a classified reason, never
  the raw driver message (which echoes the Vault-sourced username on an
  auth failure).
* :mod:`meho_backplane.connectors._shared.wrapped_creds` — the per-work-item
  short-lived response-wrapped credential broker + runner unwrap backend
  (#3191, satellite write-path mechanism 3), registered under kind
  ``wrapped`` on the #2229 resolver seam. Imported here so its
  ``register_credential_backend`` call runs eagerly (as ``gsm_creds`` does
  for ``gsm``) and the ``wrapped`` kind is present before any credential
  resolution.

* :mod:`meho_backplane.connectors._shared.soap_fault` — reads a SOAP 1.1
  ``<soapenv:Fault>`` body and carries the parsed fault on an exception.
  The core error builders use it to fill ``upstream_fault``, so it must not
  live in a connector folder.
* :mod:`meho_backplane.connectors._shared.url_safety` — ``vendor_segment``
  and ``vendor_path`` check each value a connector puts into a vendor URL
  path and refuse ``..``, ``/``, ``%2f`` and other unsafe values with a
  fixed error that never holds the value.

New cross-connector shared modules land alongside these — keep each
module focused on a single concern (auth, retries, pagination, etc.)
rather than growing this package into a god-module.
"""

from meho_backplane.connectors._shared import (
    cache_key,
    fingerprint,
    gsm_creds,
    rejected_token,
    system_operator,
    vault_creds,
    vcf_auth,
    wrapped_creds,
)

__all__ = [
    "cache_key",
    "fingerprint",
    "gsm_creds",
    "rejected_token",
    "system_operator",
    "vault_creds",
    "vcf_auth",
    "wrapped_creds",
]
