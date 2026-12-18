# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group
# code-quality-allow: file-size — pre-existing dispatcher debt (>1200 lines);
# a split into per-phase modules is its own refactor task, out of scope here.

"""``dispatch()`` -- the single entry point every operation flows through.

G0.6-T5 (#396) of Initiative #388. Every ``call_operation`` meta-tool,
every CLI alias verb, and every composite-handler-internal sub-call
routes through :func:`dispatch`. The function orchestrates the eight
phases the parent Initiative names:

1. Parse ``connector_id`` -> ``(product, version, impl_id)``
   (:func:`~meho_backplane.operations._lookup.parse_connector_id`).
2. Look up :class:`EndpointDescriptor` by the natural key
   (:func:`~meho_backplane.operations._lookup.lookup_descriptor`).
   Unknown -> structured ``unknown_op`` (or ``unknown_connector``) error.
3. For an ingested op whose catalog opts into a target check, the
   catalog must accept the target, or a sibling catalog of the same
   implementation that does must have the same op enabled; the dispatch
   then runs on that sibling
   (:mod:`meho_backplane.operations._catalog_guard`, #3600). Otherwise ->
   structured ``unqualified_target_version`` error. A composite op gets
   the same error when its connector states a target version range for
   composites and the target is outside it
   (:mod:`meho_backplane.operations._composite_version_guard`). Then validate
   ``params`` against the chosen ``descriptor.parameter_schema`` via
   :class:`Draft202012Validator` (JSON Schema 2020-12, OpenAPI 3.1
   compatible) -- :func:`~meho_backplane.operations._validate.validate_params`.
   Invalid -> structured ``invalid_params`` error. So for a guarded op a
   target the catalogs cannot serve is reported before bad params.
   Then check that the audit row of the call can be stored
   (:func:`~meho_backplane.operations.audit_row_precheck.audit_row_problem`,
   values only, no database statement). A row that can never be stored ->
   structured ``audit_row_invalid`` error naming the field; nothing is sent
   to the target and no approval request is made.
4. Policy gate (G11.2-T3 + T4;
   :func:`~meho_backplane.operations._validate.policy_gate`). **Agent**
   principals resolve a three-state
   :class:`~meho_backplane.db.models.PermissionVerdict` via the
   per-(principal, op, target) permission model. A **person** follows the
   rule for how the call arrived (#3980): in the web interface ``safe``
   and ``caution`` run at once; with a token only ``safe`` does. A
   **service** principal keeps its standing-grant rule. Branches:
   ``auto-execute`` proceeds; ``needs-approval`` ->
   :func:`~meho_backplane.operations.approval_queue.create_pending_request`
   writes a durable :class:`~meho_backplane.db.models.ApprovalRequest`
   row and returns an ``awaiting_approval`` result (G11.2-T4 #817);
   ``deny`` -> ``denied`` result. Any other verdict fails closed.
5. Resolve the connector class via
   :func:`~meho_backplane.connectors.resolver.resolve_connector` and
   instantiate it (cached at module level). Resolver miss ->
   structured ``no_connector`` error.
6. Branch on ``descriptor.source_kind`` -- ``ingested`` / ``typed`` /
   ``composite``. See :mod:`meho_backplane.operations._branches`.
7. **Connector-boundary redaction** (G11.4-T2 #1071) -- the raw
   response is captured, the
   :func:`~meho_backplane.redaction.middleware.apply_connector_boundary_redaction`
   helper resolves a per-(connector_id, tenant, op)
   :class:`~meho_backplane.redaction.policy.RedactionPolicy` (falling
   through to the conservative default-safe policy when no override
   is registered) and runs the
   :mod:`~meho_backplane.redaction.engine`. The caller / LLM only ever
   sees the redacted view; the raw payload + the engine's manifest
   land on the audit row (migration ``0030``).
8. JSONFlux-wrap the **redacted** response via the :class:`Reducer`
   (production default is
   :class:`~meho_backplane.operations.jsonflux_reducer.JsonFluxReducer`,
   installed at startup; the import-time default is the
   :class:`~meho_backplane.operations.reducer.PassThroughReducer` shim).
9. Write the audit row synchronously (no Broadcast event, #3758)
   (:func:`~meho_backplane.operations._audit.audit_safe`).
   The audit row carries the raw payload, the redaction manifest, and
   the resolved policy id.
10. Return the :class:`OperationResult`.

The dispatch function is async; safe to call from FastAPI routes, MCP
tool handlers, and from composite handlers (recursive).

Error contract
==============

The dispatcher never raises; it always returns an :class:`OperationResult`.
The error-shaped exit points carry structured ``error`` strings of the
form ``"<code>: <human-readable>"`` so callers can both string-match
(``error.startswith("unknown_op:")``) and parse the suffix for display.
Detail payloads land in ``extras``. Codes:

* ``unknown_op`` -- the natural key didn't resolve a descriptor.
  ``extras["connectors_with_op"]`` lists other caller-visible connectors
  that have the op (#4031); the message names them, or points at
  ``search_operations`` when the list is empty.
* ``unknown_connector`` -- the ``connector_id`` matches no connector the
  caller can see (#4031), the same test the discovery meta-tools use.
* ``invalid_params`` -- params failed JSON Schema validation.
* ``audit_row_invalid`` -- the audit row of the call can never be stored
  (for example a NUL character in the ticket id). Refused before the call;
  ``extras["field"]`` names the value, never its content.
* ``invalid_op_schema`` -- the **stored** ``parameter_schema`` itself is
  broken: it carries a ``$ref`` the validator cannot resolve within the
  stored schema document (a descriptor ingested before #3095's
  component bundling, or a hand-registered op with a dangling ref). The
  caller's params were never judged; ``extras`` carries ``missing_ref``
  and a ``remediation`` naming re-ingest as the durable fix. Before
  #3095 this escaped as an unhandled ``PointerToNowhere`` -> HTTP 500.
* ``no_connector`` -- resolver couldn't pick a connector for the target.
  ``extras["exception_message"]`` carries the
  :exc:`~meho_backplane.connectors.NoMatchingConnector` text when the
  resolver was the source (G0.14-T1 #1142); pre-#1142 ingested-branch
  misses pass through the bare ``(product, version)`` form.
* ``ambiguous_connector`` -- the resolver matched two or more
  connectors and the tie-break ladder couldn't pick. The
  :exc:`~meho_backplane.connectors.AmbiguousConnectorResolution`
  message naming the candidate set + the remediation step lands in
  ``extras["exception_message"]``. G0.14-T1 (#1142) added this branch
  to both the ``ingested`` and ``typed``/``composite`` source-kind
  paths; pre-#1142 the exception bubbled past the dispatcher as a
  bare 500.
* ``target_required`` -- a typed/composite op whose handler is a
  connector-bound (self-first) method was invoked with ``target=None``.
  The instance the method binds to is reached *through* the target, so a
  ``None`` target is an omitted-argument usage error. Caught at
  connector-resolution time (G0.20-T6 #1142 follow-up, #1506) before the
  handler proceeds unbound and trips ``dispatch_typed``'s self-guard
  :exc:`RuntimeError`. A module-level handler (no ``self``) needs no
  target and dispatches unchanged. Since #4139 every op that needs a
  target (:func:`descriptor_requires_target`, which includes every
  ``ingested`` op) is checked right after the descriptor lookup, before
  the policy gate, so it never surfaces as ``no_connector``.
* ``target_connector_mismatch`` -- a typed/composite op whose handler is
  a connector method, called on a target whose connector does not have
  that method (a linux op on an rke2 target). Refused right after the
  connector list check, before the policy gate and any wait for approval,
  with one audit row (:mod:`~meho_backplane.operations._target_connector_match`).
* ``connector_not_allowed`` -- a hosted agent with a connector list called
  an op on a target whose connector is not in the list, or that resolves
  no single connector. Refused right after the target check and before the
  mismatch check, so the answer names only connectors in the list. One
  audit row, no approval request
  (:mod:`~meho_backplane.operations._target_connector_limit`).
* ``handler_unreachable`` -- ``importlib`` couldn't resolve
  ``handler_ref``, or the resolved symbol is not callable.
* ``denied`` -- the policy gate issued an outright ``deny`` verdict.
* ``awaiting_approval`` -- the policy gate issued a ``needs_approval``
  verdict; a durable :class:`~meho_backplane.db.models.ApprovalRequest`
  row was created. ``extras["approval_request_id"]`` carries the UUID.
* ``write_capability_denied`` (status ``denied``) -- the op needed
  approval, but its park-time permission preflight said the write will
  be denied, so no approval row was created (#3542).
* ``connector_unsupported`` -- the connector / handler raised
  :exc:`NotImplementedError`: it *deliberately* does not implement
  what the dispatch requires (an unsupported ``target.auth_model``;
  an unreplaced ingest auto-shim). G0.23-T1 (#1627). The exception
  message is promoted verbatim into the ``error`` string and
  ``extras["detail"]``; ``extras["cause"]`` distinguishes
  ``unsupported_feature`` (fix the target config) from
  ``unreplaced_auto_shim`` (register the per-product subclass).
* ``connector_http_403`` -- the connector raised
  :exc:`httpx.HTTPStatusError` with a ``403`` status: the upstream
  refused the call (e.g. a GitHub App with ``issues: read`` but not
  ``issues: write``, or a vendor that answers a wrong password or a
  locked account with 403). G0.24-T4 (#1649), extending #1627's pattern
  to the transport-error sibling. The ``error`` names both causes
  (connector-agnostically -- any upstream 403); ``extras`` carries ``http_status=403``, the upstream
  ``upstream_message``, and any standard GitHub permission headers
  (``permission_headers``) that were present. The sibling
  ``connector_http_422`` (#1649) covers a ``422`` invalid-payload
  rejection in the same arm.
* ``connector_auth_failed`` -- the connector raised
  :exc:`httpx.HTTPStatusError` with an auth-class status (typed connectors:
  ``401`` plus vRLI's ``440``; a profiled connector: its profile-declared
  ``expiry_statuses``, the single source #1973 shares with the session
  harness): the credential reached the host but was rejected on
  authentication. T5 (#1804), the auth sibling of ``connector_http_403``
  in the same arm. The session connectors already retry once on a 401
  internally, so a 401 here means re-login *also* failed -- the
  credential is missing/invalid/expired in Vault, or the ``auth_model``
  is wrong. The ``error`` names the ``host``, the status, the likely
  session/credential-expiry or misconfigured-``auth_model`` cause, and
  the verify-the-Vault-credential/``auth_model`` remediation; ``extras``
  carries ``http_status`` (the actual auth-class status), ``host``, and
  the upstream ``upstream_message``. Only the auth-class set is siphoned
  here; every other ``HTTPStatusError`` status (404, 429, 5xx) falls
  through to ``connector_error`` (429 rate-limit is a deliberate
  follow-up, not this surface).
* ``connector_tls_verify_failed`` -- the connector raised
  :exc:`httpx.ConnectError` whose ``__cause__`` is an
  :exc:`ssl.SSLCertVerificationError` (with a ``CERTIFICATE_VERIFY_FAILED``
  substring fallback): the socket opened but the host's certificate chain
  is not trusted (a self-signed / internal-CA appliance). Initiative
  #1774 T3 (#1782), extending the #1627/#1649 dispatch structured-cause
  pattern to the connect-error sibling. The ``error`` names the ``host``
  + three remediations (the global ``SSL_CERT_FILE`` / trust-bundle path,
  the per-target ``tls_ca_pin`` CA-pin secure supersession (T5 #1784), and
  the ``verify_tls=false`` audited last resort); ``extras`` carries
  ``host``, the raw SSL string in ``exception_message``, and the three
  ``remediation_*`` clauses. Only TLS-verify failures are siphoned here;
  every other ``ConnectError`` (DNS, connection-refused, timeout) falls
  through to ``connector_error``.
* ``connector_vault_forbidden`` -- the handler raised
  :exc:`hvac.exceptions.Forbidden`: Vault answered ``permission denied``
  under the operator's identity. #2091 (Initiative #2150), extending the
  #1627/#1649 structured-cause pattern to the Vault-authorization
  sibling. Three answers, by what Vault refused:

  * the target's own ``secret_ref`` (the shared loader in
    ``connectors/_shared/vault_creds.py`` raises
    :exc:`~meho_backplane.connectors._shared.vault_creds.TargetSecretForbiddenError`):
    the ``error`` names the target and its ``secret_ref``, says whether
    MEHO built the ref from the target name (``secret_ref_derived``), and
    advises a path MEHO may read plus ``meho targets update``. It holds no
    Vault text and no Vault address;
  * another path on a target (a plain ``Forbidden``): the ``error`` names
    that path (``refused_path``, never the Vault address) and says "read"
    or "write" by the request method hvac keeps on the error;
  * no target (a typed ``vault.*`` op denied by the Vault ACL itself): the
    target-less generic shape. It names only the requested path. The Vault text
    and address are in no field; the server log has the text, with the
    address and secrets cut.

  The advice never says to widen the deploy-owned Vault policy.
  ``extras`` carries ``secret_ref`` / ``secret_ref_derived`` /
  ``expected_secret_ref`` / ``exception_class``. Login-phase denials are
  wrapped into the ``VaultClientError`` family before the handler sees
  them and still fall through to ``connector_error``.
* ``connector_probe_refused`` -- a ``net.*`` handler raised
  :exc:`~meho_backplane.connectors.net.allowlist.ProbeNotAllowedError`:
  ``MEHO_NETDIAG_PROBE_ALLOWLIST`` does not cover the destination it was
  asked to dial, so no socket was opened. #2784, extending the
  #1627/#2091 structured-cause pattern to the probe-policy sibling.
  Until #2784 the handlers converted this into a reading-shaped
  ``status="ok"`` result (``connected=false``,
  ``reason="not_in_probe_allowlist"``), so a Sensor asserting on the
  reading read a refused probe as a **down host** and flipped
  ``critical``; failing the dispatch instead lands it in the truthful
  ``unknown`` alongside the credential-denied case. The ``error`` names
  the env var, states that no probe ran, and carries the
  add-the-range-or-hostname remediation; ``extras`` carries
  ``allowlist_env`` / ``host`` (the caller's own destination string, never
  a resolved address) / ``detail`` / ``exception_class``. The one refusal
  that is *not* classified here is ``net.http_probe``'s mid-chain redirect
  re-gate -- the prior hop answered, so that stays a ``status="ok"``
  ``blocked_redirect`` observation and never reaches the dispatcher.
* ``probe_pool_busy`` -- a ``net.*`` handler raised
  :exc:`~meho_backplane.connectors.net.probe_pool.ProbePoolBusyError`: the
  caller's tenant already had its share of the probe pool in use, or the
  probe waited in the pool's queue longer than its own timeout. No socket
  was opened. ``extras`` carries ``tenant_share`` / ``detail`` /
  ``exception_class``. Narrowed out of the generic arm the same way as
  ``connector_probe_refused``.
* ``connector_error`` -- the connector / handler raised any other
  exception (any :exc:`httpx.HTTPStatusError` whose status is none of
  403 / 422 / the auth-class set, any non-TLS :exc:`httpx.ConnectError`
  included, and the reducer / redaction middleware raised *any*
  exception -- the ``connector_unsupported`` / ``connector_http_403`` /
  ``connector_http_422`` / ``connector_auth_failed`` /
  ``connector_tls_verify_failed`` / ``connector_vault_forbidden``
  classifications apply only to the
  source-kind branch where connector code runs). The raised exception's
  class name lands in
  ``extras["exception_class"]``; the (length-capped) message in
  ``extras["exception_message"]``.

Why "always return, never raise"
================================

Two distinct dispatch surfaces consume this function:

* HTTP routes via FastAPI -- a raised exception turns into a 500 via
  the chassis exception handler. Useful for genuine programming bugs
  (the dispatcher tries to import a handler from a deleted module),
  not for user-input errors (bad params, unknown op-id).
* MCP tool handlers, CLI verbs, and recursive composite calls -- the
  caller wants a structured result it can render to the operator; a
  raised exception across the MCP JSON-RPC boundary turns into a
  generic 500 with no diagnostic surface.

Returning a structured :class:`OperationResult` for every operator-
visible failure mode keeps the contract uniform across the three call
sites; genuine programming bugs (DB connection drops, audit insert
failures) are caught + logged via
:func:`~meho_backplane.operations._audit.audit_safe`'s
exception swallow, never crashing the dispatcher.

References
==========

* Parent Initiative -- #388 G0.6 (work item 5, "the heart of the substrate").
* Prerequisites -- #392 (tables + ORM), #393 (resolver), #394 (ABC
  metadata), #395 (typed-op registration helper).
* Audit row schema -- :class:`~meho_backplane.db.models.AuditLog`
  (extended in #351 with ``target_id``).
* Broadcast event schema -- :class:`~meho_backplane.broadcast.events.BroadcastEvent`.
"""

from __future__ import annotations

import asyncio
import inspect
import ssl
import time
import uuid
from collections.abc import Awaitable, Callable
from typing import Any, Final, Literal, NamedTuple

import httpx
import hvac.exceptions
import structlog
from sqlalchemy.exc import SQLAlchemyError

from meho_backplane.auth.caller_record import apply_caller_block, caller_columns
from meho_backplane.auth.operator import Operator
from meho_backplane.auth.principal_block import (
    PrincipalBlockedStepError,
    PrincipalBlockUnavailableError,
    raise_if_send_refused,
)
from meho_backplane.auth.principal_block_agents import agent_name_of_token
from meho_backplane.auth.principal_block_run import (
    mark_request_sent,
    mark_step_refused,
    raise_if_step_was_refused,
    tracking_run,
)
from meho_backplane.auth.secret_read_as import track_secret_read_as
from meho_backplane.broadcast.announce_gate import announce_gate_blocks
from meho_backplane.broadcast.events import scrub_secret_named_values
from meho_backplane.broadcast.reflex import build_reflex_advisory
from meho_backplane.broadcast.target_advisory import build_target_activity_advisory
from meho_backplane.checks.advisory import build_checks_alert_advisory
from meho_backplane.connectors import (
    OperationResult,
    ResolutionLabel,
    ResultHandle,
    resolve_connector_or_label,
    resolve_target_version,
)
from meho_backplane.connectors._shared.vault_creds import (
    SecretRefReadError,
    TargetSecretForbiddenError,
    TargetSecretNotFoundError,
)
from meho_backplane.connectors._shared.vcf_auth import ConnectorAuthError
from meho_backplane.connectors.adapters.http import change_sent_once_before
from meho_backplane.connectors.base import Connector, ConnectorResourceNotFoundError, shim_kind
from meho_backplane.connectors.resolver import stale_openbao_probe_hint
from meho_backplane.db.models import (
    ApprovalRequestStatus,
    AuditEventClass,
    EndpointDescriptor,
    PermissionVerdict,
)
from meho_backplane.flight_recorder import attach_agent_trace_handle
from meho_backplane.flight_recorder import capture as flight_recorder_capture
from meho_backplane.no_store import mark_answer_holds_secret
from meho_backplane.op_classes import CREDENTIAL_OP_CLASSES
from meho_backplane.operations._after_gate import AfterGateCheck, checks_after_gate
from meho_backplane.operations._audit import (
    AuditCommitError,
    audit_rejection_safe,
    audit_safe,
    parent_audit_id_var,
    policy_decision_var,
    policy_rule_var,
    restore_audit_extras,
    reveal_secret_var,
    snapshot_audit_extras,
    with_audit_receipt,
)
from meho_backplane.operations._branches import (
    dispatch_composite,
    dispatch_ingested,
    dispatch_typed,
)
from meho_backplane.operations._catalog_guard import select_catalog_for_target
from meho_backplane.operations._composite_steps import (
    mark_when_a_step_is_unknown,
    recording_steps,
    track_composite_steps,
)
from meho_backplane.operations._errors import (
    MESSAGE_SOURCE_KEY,
    is_auth_failed_status,
    is_probe_pool_busy,
    is_probe_refused,
    is_redirect_on_change,
    note_failed_call,
    redirect_change_may_have_run,
    result_ambiguous_connector,
    result_announce_required,
    result_audit_commit_failed,
    result_audit_row_invalid,
    result_awaiting_approval,
    result_blast_radius_required,
    result_composite_terminal_error,
    result_connector_auth_failed,
    result_connector_error,
    result_connector_http_403,
    result_connector_http_410,
    result_connector_http_422,
    result_connector_not_found,
    result_connector_probe_refused,
    result_connector_redirect_on_change,
    result_connector_timeout,
    result_connector_tls_verify_failed,
    result_connector_unsupported,
    result_connector_vault_forbidden,
    result_connector_vault_write_forbidden,
    result_denied,
    result_handler_unreachable,
    result_idempotency_key_conflict,
    result_invalid_op_schema,
    result_invalid_params,
    result_license_read_off,
    result_no_connector,
    result_park_check_refused,
    result_preview_binding_required,
    result_preview_hash_mismatch,
    result_probe_pool_busy,
    result_rate_limited,
    result_target_required,
    result_vault_credentials_read_error,
    result_write_capability_denied,
    wrap_ok_result,
)
from meho_backplane.operations._errors_target_secret import result_target_secret_not_found
from meho_backplane.operations._handler_resolve import (
    forget_target_if_changed,
    get_or_create_connector_instance,
    import_handler,
    is_unbound_method,
    reset_connector_instance_cache,
    reset_handler_cache,
)
from meho_backplane.operations._ingested_owner import (
    INGESTED_REFUSALS,
    ingested_class_refusal,
    result_ingested_refusal,
)
from meho_backplane.operations._license_refusal import (
    LICENSE_READ_OFF,
    audit_license_read_off,
    license_read_stand_in,
)
from meho_backplane.operations._lookup import (
    lookup_descriptor,
    parse_connector_id,
)
from meho_backplane.operations._op_miss import op_miss_result
from meho_backplane.operations._park_check import park_check_refusal
from meho_backplane.operations._preview import (
    BLAST_RADIUS_KEY,
    PreviewContext,
    blast_radius_missing_reason,
    build_card_warnings,
    build_permission_preflight,
    build_proposed_effect,
    describe_preview_provenance,
    has_blast_radius_preview,
)
from meho_backplane.operations._preview_steps import agent_acts as _agent_acts
from meho_backplane.operations._preview_steps import agent_step_refusal
from meho_backplane.operations._principal_block_gate import (
    refusal_for_blocked_step,
    refuse_if_principal_blocked,
    refuse_step_if_blocked,
)
from meho_backplane.operations._request_preview import preview_dispatch
from meho_backplane.operations._secret_values import (
    fingerprint_hidden_values,
    fingerprint_value,
    hide_secret_values,
    hides_secret_values,
    reveal_hidden_values,
    split_reveal_secret,
    without_caller_only_fields,
)
from meho_backplane.operations._session_expired_hook import (
    drop_login_before_approved_change,
    mark_session_relogin,
    may_resend_after_session_end,
    same_answer_after_signin_error,
    session_ended_not_resent_error,
    session_expired_by_hook,
    with_refused_signin_remediation,
)
from meho_backplane.operations._target_connector_limit import (
    refuse_target_connector_not_allowed,
)
from meho_backplane.operations._target_connector_match import refuse_target_connector_mismatch
from meho_backplane.operations._target_version_range import refuse_version_outside_range
from meho_backplane.operations._tls_other_host import (
    other_host_of_failure,
    result_other_host_tls_verify_failed,
)
from meho_backplane.operations._tls_presented import probe_presented_leaf
from meho_backplane.operations._validate import (
    TOKEN_CALL_WAIT,
    InvalidOpSchemaError,
    compute_audit_params_hash,
    compute_params_hash,
    ingested_schema_for_validation,
    params_errors,
    policy_gate,
    validate_params,
    waits_only_for_token_call,
)
from meho_backplane.operations._vendor_text import (
    redact_error_payload,
    redact_error_result,
    sends_secret,
    withhold_vendor_text,
)
from meho_backplane.operations.approved_run_rights import (
    REQUESTER_RECORD_MISSING,
    approved_run_refusal,
)
from meho_backplane.operations.approved_step_check import approved_step_refusal
from meho_backplane.operations.audit_row_precheck import audit_row_problem
from meho_backplane.operations.composite import (
    COMPOSITE_DEPTH_TOP_LEVEL,
    CompositeRecursionLimitExceeded,
    DispatchChild,
    approved_run_var,
    composite_depth_var,
    get_dispatch_child,
    runs_after_approval,
)
from meho_backplane.operations.composite_steps import (
    child_read_sent_again,
    earlier_run_sent_a_request,
    mark_child_cleared_by_person,
    note_child_op_class,
)
from meho_backplane.operations.deny_reasons import (
    INSUFFICIENT_ROLE,
    POLICY_DENIED,
    ROLE_INSUFFICIENT,
)
from meho_backplane.operations.dispatch_limits import (
    acquire_dispatch_slot,
    check_dispatch_rate_limit,
    dispatch_slots_retry_after,
    release_dispatch_slot,
    resolve_dispatch_concurrency_cap,
    resolve_dispatch_rate_limit,
)
from meho_backplane.operations.grant_approval import nobody_approves_reason
from meho_backplane.operations.license_reads import is_license_read
from meho_backplane.operations.op_class_of import (
    descriptor_op_class,
    is_audit_query_op,
    note_ran_op_class,
    write_note_op_class,
)
from meho_backplane.operations.reducer import (
    SECRET_REVEAL_CONTEXT_KEY,
    PassThroughReducer,
    Reducer,
    full_result_capture_var,
    handle_owner_sub_var,
)
from meho_backplane.operations.required_fields import (
    REQUIRED_FIELDS_CONTEXT_KEY,
    required_fields,
)
from meho_backplane.operations.result_document import json_text_bytes
from meho_backplane.operations.reveal_console_only import (
    may_return_secret_values,
    reveal_refusal,
)
from meho_backplane.operations.role_floors import reader_change_denial, role_floor_denial
from meho_backplane.operations.run_step_rules import run_step_wait_reason
from meho_backplane.operations.secondary_target_policy import (
    act_binding,
    approved_requester_sub,
    run_step_caller,
)
from meho_backplane.operations.service_grants import (
    credential_call_waits,
    descriptor_credential_card_line,
    descriptor_credential_waits,
)
from meho_backplane.operations.shutdown_drain import (
    is_draining,
    shutting_down_result,
    track_operation,
)
from meho_backplane.operations.switch_params import schema_for_checks
from meho_backplane.operations.target_param import (
    DeclaredTargetGoneError,
    declared_target,
    declared_target_param,
)
from meho_backplane.operations.uncertain_outcome import (
    UNCERTAIN_OUTCOME,
    changes_target,
    connection_lost_after_send,
    with_uncertain_outcome,
)
from meho_backplane.operations.wait_when_set import raise_descriptor_for_call
from meho_backplane.policy.stamp import row_rule, take_rule
from meho_backplane.redaction import (
    RedactionMiddlewareResult,
    apply_connector_boundary_redaction,
    manifest_to_audit_payload,
)
from meho_backplane.redaction.active_secrets import scrub_error_result, scrub_target_secrets
from meho_backplane.settings import get_settings
from meho_backplane.targets.caller_view import binds_caller_view
from meho_backplane.targets.keycloak_realm_warnings import target_managed_realm, target_warnings

_log = structlog.get_logger(__name__)

__all__ = [
    "HANDOFF_KEY_MISSING_REASON",
    "CompositeRecursionLimitExceeded",
    "DispatchChild",
    "Dispatcher",
    "compute_params_hash",
    "descriptor_requires_target",
    "dispatch",
    "import_handler",
    "parent_audit_id_var",
    "reset_dispatcher_caches",
    "set_default_reducer",
]


#: Why a call that keeps its params only in the encrypted one-time store is
#: refused when that store has no valid key. A connector's own refusal text
#: (``hidden_stored_param_refusal``) wins over it.
HANDOFF_KEY_MISSING_REASON = (
    "MEHO cannot keep this call while it waits: the encrypted one-time store "
    "has no valid key (APPROVAL_HANDOFF_ENCRYPTION_KEY)."
)

# Module-level default reducer instance. T6 (#397) will swap in the
# real reducer via :func:`set_default_reducer` (or replace the module
# outright); T5 wires a pass-through so the dispatcher's reducer
# invocation point is exercised end-to-end today.
_DEFAULT_REDUCER: Reducer = PassThroughReducer()


def set_default_reducer(reducer: Reducer) -> None:
    """Replace the module-level default reducer.

    T6 ships the per-op reducer selection logic; this hook lets the
    integration test in T6 install a real reducer without monkeypatching
    the dispatcher import. Production callers leave the default alone.
    """
    global _DEFAULT_REDUCER
    _DEFAULT_REDUCER = reducer


def reset_dispatcher_caches() -> None:
    """Empty the handler-ref + connector-instance caches.

    Test-only -- production code relies on the lifetime caching to
    amortise the importlib walk and the connector instantiation cost.
    Tests that re-register handlers or swap connector classes between
    test functions call this to start each test from a clean slate.
    """
    reset_handler_cache()
    reset_connector_instance_cache()


#: Type alias for the dispatcher callable a composite handler receives.
#: Composite handlers take ``(operator, target, params, dispatch)``; the
#: ``dispatch`` argument is annotated with this alias so static type
#: checkers see the same signature as :func:`dispatch` itself without
#: forcing handlers to import the function for typing alone.
type Dispatcher = Callable[..., Awaitable[OperationResult]]


def _handler_requires_target(handler_ref: str) -> bool:
    """True when *handler_ref* names a handler that reaches its connector via the target.

    Keys the no-target guard on **handler shape**, not just
    ``source_kind``. Two shapes reach their connector instance *through*
    the resolved target, so dispatching them with ``target=None`` is a
    usage error rather than a legitimate module-level no-target call:

    * **Self-first (bound method)** -- a typed/composite handler whose
      first parameter is ``self`` is a connector method that only binds
      to its instance through a resolved target (G0.20-T6 #1506).
    * **``connector``-declaring composite (direct-session, #2251)** -- a
      composite handler that declares a ``connector`` parameter receives
      the resolved connector instance the dispatcher built from the
      target (see
      :func:`~meho_backplane.operations._branches.dispatch_composite`).
      With ``target=None`` the resolver produces ``connector_instance=None``,
      which the handler would then dereference on its first
      ``connector._get_json`` call and raise an
      :exc:`AttributeError` deep in the handler body. Catching it here as
      ``target_required`` gives the operator the same clear
      omitted-argument diagnosis the self-first shape gets.

    A module-level handler that declares neither (no ``self``, no
    ``connector``) genuinely needs no target and keeps dispatching with
    ``connector_instance=None``.

    Mirrors the first-parameter check :func:`dispatch_typed` uses for its
    self-guard so the two stay in agreement on what "unbound" means.
    Resolution failures here are swallowed to ``False`` on purpose: an
    unimportable / non-callable ``handler_ref`` is the
    ``handler_unreachable`` path's concern, reached when the branch
    re-imports the handler for real — this probe must not pre-empt that
    diagnosis with a misleading ``target_required``.
    """
    try:
        handler = import_handler(handler_ref)
    except (ImportError, TypeError):
        return False
    param_names = list(inspect.signature(handler).parameters.keys())
    if param_names and param_names[0] == "self":
        return True
    return "connector" in param_names


def descriptor_requires_target(descriptor: EndpointDescriptor) -> bool:
    """True when dispatching *descriptor* needs a ``target``.

    An ``ingested`` op always reaches its vendor API through the target's
    connector, so it always needs one. A ``typed`` / ``composite`` op
    needs one only when its handler binds to a connector instance (see
    :func:`_handler_requires_target`). Mirrors the checks in
    :func:`_resolve_connector_instance`; the exact-op contract of
    ``search_operations`` uses it to tell the caller up front.
    """
    if descriptor.source_kind == "ingested":
        return True
    if descriptor.source_kind in ("typed", "composite"):
        return _handler_requires_target(descriptor.handler_ref or "")
    return False


async def _restore_saved_ingest_profiles(target: Any) -> None:
    """Build missing ingested connector classes for the target's product.

    #5016: another replica may have taken an ingest after this one
    started, so its class exists only there. Reading the saved login types
    of the target's product before the resolver runs lets this replica
    build the class first. This also covers a replica that already holds
    another connector for the same product: without the read the resolver
    would pick that one, even when the target prefers the new connector.
    A row whose key already has a class is skipped, so the read is cheap
    on the usual path. A database error is logged and the resolver runs
    on the classes this replica already has. A target without a product
    slug is left to the resolver, which reports the miss. Only the built-in
    rows and the rows of the target's tenant are read: the resolver sees no
    other tenant's login setup.
    """
    from meho_backplane.operations.ingest.ingest_auth_store import (
        restore_ingested_profiled_connectors,
    )

    product = getattr(target, "product", None)
    if not isinstance(product, str) or not product:
        return
    tenant_id = getattr(target, "tenant_id", None)
    try:
        await restore_ingested_profiled_connectors(
            product=product, tenant_id=tenant_id if isinstance(tenant_id, uuid.UUID) else None
        )
    except SQLAlchemyError:
        _log.warning("ingested_profile_restore_before_call_failed", exc_info=True)


async def _resolve_connector_instance(
    descriptor: EndpointDescriptor,
    target: Any,
) -> tuple[Connector | None, ResolutionLabel | None, str | None]:
    """Resolve a connector instance for *target* per ``descriptor.source_kind``.

    Returns ``(instance, error_reason, exception_message)``:

    * ``(instance, None, None)`` -- resolver picked a class; instance is
      the cached singleton.
    * ``(None, None, None)`` -- no connector needed (typed/composite
      with ``target is None`` -- a module-level handler that doesn't
      consume a target).
    * ``(None, "no_connector", msg)`` -- resolver miss; the caller
      surfaces this as the ``no_connector`` error and lands ``msg``
      (the :exc:`~meho_backplane.connectors.NoMatchingConnector`
      exception text) under ``extras["exception_message"]`` on the
      :class:`OperationResult`.
    * ``(None, "ambiguous_connector", msg)`` -- resolver matched two
      or more candidates and the tie-break ladder couldn't pick; the
      caller surfaces this as the ``ambiguous_connector`` error and
      lands ``msg`` (the
      :exc:`~meho_backplane.connectors.AmbiguousConnectorResolution`
      text — already naming the candidates + the remediation step)
      under ``extras["exception_message"]``.
    * ``(None, "target_required", None)`` -- typed/composite op invoked
      with ``target is None`` whose handler is a connector-bound method
      (self-first). The instance the method binds to is reached *through*
      the target, so a ``None`` target is an omitted-argument usage
      error; the caller surfaces it as the ``target_required`` error
      (G0.20-T6 #1506) instead of letting the handler proceed unbound
      and trip the self-guard :exc:`RuntimeError` in
      :func:`~meho_backplane.operations._branches.dispatch_typed`. A
      module-level handler (no ``self``) returns ``(None, None, None)``
      below and dispatches with ``connector_instance=None`` unchanged.

    G0.14-T1 (#1142) restructured this helper to:

    1. Mirror the ``ingested`` branch's explicit resolver-miss label on
       the ``typed``/``composite`` branch. Pre-#1142 the typed branch
       silently returned ``(None, None)`` on
       :exc:`NoMatchingConnector`, which let unbound-method handlers
       proceed to :func:`_maybe_bind_method` (which then left them
       unbound) and re-surface as the misleading "typed handler
       reached dispatch still unbound" :exc:`RuntimeError` from
       :func:`~meho_backplane.operations._branches.dispatch_typed`.
       The clean ``no_connector`` is the upstream diagnosis.
    2. Catch :exc:`AmbiguousConnectorResolution` on both branches.
       Pre-#1142 the exception propagated past the dispatcher into
       FastAPI, surfacing as a bare HTTP 500 with no JSON body — and
       the message itself is the most diagnostic single string in the
       MEHO surface (it names the target's ``(product, version)``,
       the conflicting candidates, and the remediation step). The
       label routes through
       :func:`~meho_backplane.operations._errors.result_ambiguous_connector`
       so operators see the resolver's diagnostic verbatim.

    Both branches share the
    :func:`~meho_backplane.connectors.resolve_connector_or_label`
    helper so the dispatcher and the ``/api/v1/targets/{name}/probe``
    route reach the same yes/no/ambiguous answer for the same target
    (consumer feedback signal 19).
    """
    if descriptor.source_kind == "ingested":
        await _restore_saved_ingest_profiles(target)
        cls, label, exc_message = resolve_connector_or_label(target)
        if label is not None:
            return None, label, exc_message
        # cls is guaranteed non-None here (label is None ⇔ cls is set).
        assert cls is not None
        # An ingested op runs none of the checks of a hand-written class,
        # so it runs only on a class that accepts ingested operations, and
        # only under one of that class's own names.
        refusal = _ingested_refusal_of(cls, descriptor, target)
        if refusal is not None:
            return None, *refusal
        return get_or_create_connector_instance(cls), None, None
    if declared_target_param(descriptor.op_id) is not None:
        # The op changes the target in MEHO's registry; no connector runs it.
        return None, None, None
    if descriptor.source_kind in ("typed", "composite") and target is not None:
        cls, label, exc_message = resolve_connector_or_label(target)
        if label is not None:
            return None, label, exc_message
        assert cls is not None
        return get_or_create_connector_instance(cls), None, None
    # No target → no resolution attempt. A module-level handler (no
    # ``self``) doesn't bind to a connector instance and dispatches with
    # ``connector_instance=None`` unchanged. A connector-bound (self-first)
    # handler, by contrast, reaches its instance *through* the target — so
    # ``target is None`` is an omitted-argument usage error (G0.20-T6
    # #1506). Catch it here as ``target_required`` rather than letting the
    # handler proceed unbound and trip the loud self-guard RuntimeError in
    # ``dispatch_typed`` (which stays a genuine instance-cache-fault signal).
    if descriptor.source_kind in ("typed", "composite") and _handler_requires_target(
        descriptor.handler_ref or ""
    ):
        return None, "target_required", None
    return None, None, None


def _ingested_refusal_of(
    cls: type[Connector], descriptor: EndpointDescriptor, target: Any
) -> tuple[str, str] | None:
    """The refusal code and reason of an ingested *descriptor* on *cls*, or ``None``.

    The class's own names are read in the view of the target's tenant, the
    view the resolver picks the class from.
    """
    tenant_id = getattr(target, "tenant_id", None)
    return ingested_class_refusal(
        cls,
        product=descriptor.product,
        impl_id=descriptor.impl_id,
        tenant_id=tenant_id if isinstance(tenant_id, uuid.UUID) else None,
    )


async def _ingested_ops_refusal(
    descriptor: EndpointDescriptor,
    target: Any,
    op_id: str,
    duration_ms: float,
) -> OperationResult | None:
    """The result of a refusal in ``INGESTED_REFUSALS``, or ``None``.

    Refuses an ingested op whose target resolves to a class that does not
    accept ingested operations, or that does not run an operation imported
    under this name (:mod:`~meho_backplane.operations._ingested_owner`).
    Runs before a call waits for approval, so no approval is spent on a call
    that cannot run. Any other resolution outcome is left to Step 5.
    """
    if descriptor.source_kind != "ingested" or target is None:
        return None
    _instance, label, message = await _resolve_connector_instance(descriptor, target)
    if label not in INGESTED_REFUSALS:
        return None
    return result_ingested_refusal(label, op_id, message or "", duration_ms)


def _maybe_bind_method(
    handler: Callable[..., Awaitable[Any]],
    connector_instance: Connector | None,
) -> Callable[..., Awaitable[Any]]:
    """Bind *handler* against *connector_instance* when it's an unbound method.

    :func:`import_handler` walks the dotted path via :func:`getattr`,
    which returns the **unbound** function for class-attribute lookups.
    Bound-method handlers need to be rebound against the connector
    instance the resolver chose so the dispatched call hits the right
    transport. Module-level handlers are returned unchanged.
    """
    if connector_instance is None:
        return handler
    if not is_unbound_method(handler, type(connector_instance)):
        return handler
    bound: Callable[..., Awaitable[Any]] = handler.__get__(
        connector_instance, type(connector_instance)
    )
    return bound


async def _run_source_kind_branch(
    *,
    descriptor: EndpointDescriptor,
    connector_instance: Connector | None,
    operator: Operator,
    target: Any,
    params: dict[str, Any],
    audit_id: uuid.UUID,
) -> Any:
    """Run the operation's branch; a step the block list refused stops it.

    Raises that refusal (:exc:`PrincipalBlockedStepError`) also when the
    handler caught the error of the step and went on or failed another way.
    The answer comes back with the target's own login secret removed
    (:func:`~meho_backplane.redaction.active_secrets.scrub_target_secrets`).
    """
    try:
        raw = await _run_source_kind_handler(
            descriptor=descriptor,
            connector_instance=connector_instance,
            operator=operator,
            target=target,
            params=params,
            audit_id=audit_id,
        )
    except Exception:
        raise_if_step_was_refused()
        raise
    raise_if_step_was_refused()
    return scrub_target_secrets(raw, target)


#: The handlers of the Vault connector note each request they send: every
#: Vault request passes the block check and is noted on its own
#: (:mod:`meho_backplane.auth.send_check`). So the dispatcher does not count
#: such an operation as sent from its start.
_HANDLERS_THAT_NOTE_EACH_SEND: Final[str] = "meho_backplane.connectors.vault."


async def _run_source_kind_handler(
    *,
    descriptor: EndpointDescriptor,
    connector_instance: Connector | None,
    operator: Operator,
    target: Any,
    params: dict[str, Any],
    audit_id: uuid.UUID,
) -> Any:
    """Execute the descriptor's source_kind branch and return the raw response.

    Composite branches additionally bind the
    :data:`~meho_backplane.operations._audit.parent_audit_id_var`
    contextvar to the composite's own ``audit_id`` for the whole handler
    body (in :func:`~meho_backplane.operations._branches.dispatch_composite`),
    so both the recursive ``dispatch_child`` seam and the direct
    ``enforce_subop_policy`` seam attach audit-tree linkage -- a parked
    child on either path records the composite as its ``parent_audit_id``
    (#398 promoted the linkage to a real ``audit_log`` column; #3348
    extended the bind to the direct seam so its parked children are no
    longer orphaned).
    """
    # The check right before the handler starts, for every kind of handler:
    # a login blocked while the call waited for its policy gate or its
    # credentials gets no handler run (``auth.principal_block``).
    await raise_if_send_refused()
    if (
        descriptor.source_kind != "composite"
        and not hasattr(connector_instance, "_request_json")
        and not (descriptor.handler_ref or "").startswith(_HANDLERS_THAT_NOTE_EACH_SEND)
    ):
        # The HTTP connector base and the Vault operations note each request
        # they send. Any other client (SSH, another vendor library) counts as
        # sent from its start.
        mark_request_sent()
    if descriptor.source_kind == "ingested":
        assert connector_instance is not None  # resolver miss handled by caller
        return await dispatch_ingested(
            connector=connector_instance,
            descriptor=descriptor,
            operator=operator,
            target=target,
            params=params,
        )
    if descriptor.source_kind == "typed":
        handler = import_handler(descriptor.handler_ref or "")
        handler = _maybe_bind_method(handler, connector_instance)
        return await dispatch_typed(
            handler=handler,
            operator=operator,
            target=target,
            params=params,
        )
    if descriptor.source_kind == "composite":
        handler = import_handler(descriptor.handler_ref or "")
        handler = _maybe_bind_method(handler, connector_instance)
        # Build the ``dispatch_child`` callable bound to this
        # composite's context. The callable owns the parent_audit_id
        # contextvar binding + the composite-depth guard internally so
        # the dispatcher itself stays unaware of recursion semantics
        # -- composite handlers see a plain callable, the audit-tree
        # column gets written automatically, and over-depth attempts
        # raise :class:`CompositeRecursionLimitExceeded` *before* a
        # rogue recursive dispatch fires (handled by the surrounding
        # exception branch in :func:`_execute_and_audit`).
        dispatch_child = recording_steps(
            get_dispatch_child(
                dispatch=dispatch,
                parent_operator=operator,
                parent_target=target,
                parent_audit_id=audit_id,
                parent_op_id=descriptor.op_id,
            ),
            audit_id,
        )
        return await dispatch_composite(
            handler=handler,
            operator=operator,
            # The composite's own op_id -- bound on ``composite_dispatch_var``
            # for the handler body so a sub-op parking on the direct seam
            # records this composite as its approval-resume parent (#3351).
            op_id=descriptor.op_id,
            target=target,
            params=params,
            dispatch_child=dispatch_child,
            # The composite's own audit-row id -- bound as the audit
            # parent for the whole handler body so a child that parks on
            # the direct ``enforce_subop_policy`` seam links back to this
            # composite (#3348), not just the recursive ``dispatch_child``
            # seam (which binds it again internally).
            audit_id=audit_id,
            # Forward the instance the resolver already built for this
            # composite's target (#2251). ``dispatch_composite`` hands it
            # to the handler only when the handler declares a ``connector``
            # parameter, so ``dispatch_child``-only handlers are untouched.
            connector_instance=connector_instance,
        )
    # The DB CHECK constraint on source_kind prevents this in practice;
    # the explicit raise keeps the dispatcher's error contract honest
    # if a future migration adds a kind without updating this branch.
    raise RuntimeError(f"unknown source_kind: {descriptor.source_kind!r}")


def _elapsed_ms(started: float) -> float:
    """Wall-clock-since-*started* in milliseconds."""
    return (time.monotonic() - started) * 1000


def _profile_expiry_statuses(connector_instance: Connector | None) -> frozenset[int] | None:
    """The profile-declared session-expiry status set, or ``None`` if typed.

    A profiled connector carries an
    :class:`~meho_backplane.connectors.profile.ExecutionProfile` whose
    ``expiry_statuses`` is the single source #1973 unifies across the
    session-retry harness and the dispatcher's auth-class arm. Returning it
    here lets :func:`~meho_backplane.operations._errors.is_auth_failed_status`
    classify a profiled connector's auth failure against the *profile's*
    set (default ``{401}``; vRLI ``{401, 440}``) rather than the typed-
    connector global.

    Typed (hand-coded) connectors have no profile, so this returns ``None``
    and the caller falls back to the unchanged global
    ``_AUTH_FAILED_STATUSES`` -- the regression guard in this task's AC. The
    ``getattr`` probe is deliberately duck-typed: the profile is bound onto
    the connector instance by T4 (#1970); until then no instance exposes it
    and every connector classifies via the global, so this change is inert
    for shipped connectors and live only once a profile is attached.
    """
    profile = getattr(connector_instance, "profile", None)
    if profile is None:
        return None
    expiry_statuses = getattr(profile, "expiry_statuses", None)
    if not isinstance(expiry_statuses, frozenset):
        return None
    return expiry_statuses


async def _execute_and_audit(
    *,
    op_id: str,
    connector_id: str,
    descriptor: EndpointDescriptor,
    connector_instance: Connector | None,
    operator: Operator,
    target: Any,
    params: dict[str, Any],
    params_hash: str,
    started: float,
    secret_view: SecretView = "hidden",
) -> OperationResult:
    """Run the source_kind branch, redact, reduce, audit, broadcast, return.

    Wraps the dispatch's success path (steps 6-9) so the main
    :func:`dispatch` body stays a flat sequence of phase calls.
    Failures inside the branch land as ``handler_unreachable`` /
    ``connector_error`` :class:`OperationResult` shapes; the audit row
    still gets written before the return so the operator-visible record
    is consistent with the dispatcher's reply.

    G11.4-T2 (#1071) inserts the connector-boundary redaction
    middleware between the handler's raw return and the JSONFlux
    reducer: the raw payload is captured, the redaction engine
    rewrites secret-shaped string leaves, and the redacted view is
    what the reducer (and therefore the caller / LLM) sees. The
    audit row records both the raw payload (verbatim) and the
    engine's manifest so an auditor can reconstruct the
    pre-redaction view and a CI gate (#1073) can prove the
    redactor stays deterministic across policy revisions.
    """
    audit_id = uuid.uuid4()
    # Flight-recorder capture seam (#3214). Opened once at the root dispatch
    # (F1 should_capture, fail-open) and joined by nested composite children so
    # every sub-step span lands under the one parent trace. Best-effort (F7):
    # begin/end never raise, and the trace is persisted in the ``finally`` after
    # the audit row has committed, so a recorder failure can never fail, block,
    # or materially slow the dispatch.
    capture_handle = await flight_recorder_capture.begin_dispatch_capture(
        audit_id=audit_id,
        operator=operator,
        target=target,
        descriptor=descriptor,
        connector_id=connector_id,
        # An approved call runs under the approver, but the trace belongs to
        # the requester, the same owner as its result handle.
        owner_sub=handle_owner_sub_var.get(),
        params=params,
    )
    try:
        # A multi-step run keeps a log of its steps, so its error result is
        # stored as uncertain when a step ended uncertain (_composite_steps).
        with (
            track_composite_steps(audit_id, enabled=descriptor.source_kind == "composite"),
            # What this operation sent, and the step the block list refused.
            tracking_run(
                is_step=composite_depth_var.get() != COMPOSITE_DEPTH_TOP_LEVEL,
                login=(operator.sub, operator.tenant_id),
                op_id=op_id,
                agent_name=agent_name_of_token(operator),
            ),
        ):
            result = await _execute_and_audit_inner(
                op_id=op_id,
                connector_id=connector_id,
                descriptor=descriptor,
                connector_instance=connector_instance,
                operator=operator,
                target=target,
                params=params,
                params_hash=params_hash,
                audit_id=audit_id,
                started=started,
                secret_view=secret_view,
            )
    finally:
        # Persists the trace via record_trace on the recorder's best-effort
        # path (owning root only); never raises (F7).
        await flight_recorder_capture.end_dispatch_capture(capture_handle)
    # Agent read-surface live trigger (#3216, F5). Only the owning ROOT dispatch
    # (whose OperationResult the agent sees) surfaces a trace handle; nested
    # composite children never persist their own trace, so they never attach.
    # ``attach_agent_trace_handle`` is best-effort (F7): it mints the handle
    # behind the per-tenant gate + redaction-uncertainty degrade and returns the
    # unmodified ``result`` on every no-handle / failure path, so the trigger can
    # never fail, block, or alter the dispatch. Runs after the audit commit.
    if capture_handle.owns and capture_handle.scope is not None:
        result = await attach_agent_trace_handle(
            result,
            operator=operator,
            audit_id=capture_handle.scope.audit_id,
        )
    return result


async def _execute_and_audit_inner(
    *,
    op_id: str,
    connector_id: str,
    descriptor: EndpointDescriptor,
    connector_instance: Connector | None,
    operator: Operator,
    target: Any,
    params: dict[str, Any],
    params_hash: str,
    audit_id: uuid.UUID,
    started: float,
    secret_view: SecretView = "hidden",
) -> OperationResult:
    """The redact -> reduce -> audit success/error body of :func:`_execute_and_audit`.

    Extracted so :func:`_execute_and_audit` stays a thin wrapper that owns only
    the flight-recorder capture scope (open before the branch runs, persist in
    ``finally`` after the audit commits). ``audit_id`` is minted by the caller
    so the trace and the audit row share one id.
    """
    branch_result = await _run_branch_with_error_handling(
        op_id=op_id,
        descriptor=descriptor,
        connector_instance=connector_instance,
        operator=operator,
        target=target,
        params=params,
        params_hash=params_hash,
        audit_id=audit_id,
        started=started,
    )
    if isinstance(branch_result, OperationResult):
        return branch_result
    raw = branch_result

    # Step 7a -- connector-boundary redaction (G11.4-T2 #1071). The raw
    # payload is captured for the audit row before the engine runs;
    # the engine's redacted output is what flows into the JSONFlux
    # reducer and ultimately back to the caller. Errors inside the
    # middleware surface as ``connector_error`` so the dispatcher's
    # never-raises contract is preserved -- a redactor failure must
    # not leak raw payloads through a 500 with no audit record.
    redaction = _apply_redaction_middleware(
        raw=raw,
        connector_id=connector_id,
        operator=operator,
        op_id=op_id,
        op_class=descriptor_op_class(descriptor),
    )
    if isinstance(redaction, OperationResult):
        return await _audit_error_and_return(
            redaction,
            audit_id=audit_id,
            operator=operator,
            descriptor=descriptor,
            target=target,
            params=params,
            params_hash=params_hash,
            duration_ms=_elapsed_ms(started),
        )
    # Step 7b -- composite terminal-error envelope (#3809). A composite handler
    # signals a load-bearing failure by RETURNING an envelope with an
    # ``error``-severity issue rather than raising; without this arm the
    # dispatcher would record it as ``result_status='ok'`` / 200 below. Re-route
    # it through the error-audit path so the failure is first-class: the durable
    # DISPATCH row reads ``error``, the caller (and a parked-then-approved run's
    # decision result + step events) sees ``status='error'`` + ``error_code``,
    # and the redacted envelope's upstream detail is preserved on both surfaces.
    #
    # The envelope goes through the reducer like a success payload, so a large
    # per-item list (``vm.power.bulk`` over hundreds of VMs) comes back as a
    # result handle, not inline (postulate 6). ``status`` / ``summary`` /
    # ``issues`` always stay inline so the caller can see why it failed.
    terminal_error_code = _composite_terminal_error_code(descriptor, redaction.redacted)
    if terminal_error_code is not None:
        return await _reduce_and_audit_composite_error(
            op_id=op_id,
            descriptor=descriptor,
            operator=operator,
            target=target,
            params=params,
            params_hash=params_hash,
            audit_id=audit_id,
            redaction=redaction,
            started=started,
            error_code=terminal_error_code,
            secret_view=secret_view,
        )

    redaction = await _protect_secret_values(redaction, op_id=op_id, secret_view=secret_view)
    op_result = await _reduce_and_audit_success(
        op_id=op_id,
        descriptor=descriptor,
        operator=operator,
        target=target,
        params=params,
        params_hash=params_hash,
        audit_id=audit_id,
        redaction=redaction,
        started=started,
    )
    await _maybe_harvest_topology_read(
        op_result=op_result,
        secret_view=secret_view,
        target=target,
        descriptor=descriptor,
        operator=operator,
        op_id=op_id,
        payload=redaction.redacted,
        audit_id=audit_id,
    )
    return op_result


async def _maybe_harvest_topology_read(
    *,
    op_result: OperationResult,
    secret_view: SecretView,
    target: Any,
    descriptor: EndpointDescriptor,
    operator: Operator,
    op_id: str,
    payload: Any,
    audit_id: uuid.UUID,
) -> None:
    """Passively harvest a safe, non-credential, non-revealed read into topology."""
    if (
        op_result.status != "ok"
        or secret_view != "hidden"
        or target is None
        or descriptor.safety_level != "safe"
        or descriptor.effect == "change"
        or not get_settings().topology_estate_graph
    ):
        return
    from meho_backplane.op_classes import CREDENTIAL_OP_CLASSES
    from meho_backplane.topology.observe import harvest_read_operation

    if descriptor_op_class(descriptor) in CREDENTIAL_OP_CLASSES:
        return
    await harvest_read_operation(
        operator=operator,
        target=target,
        op_id=op_id,
        payload=payload,
        audit_id=audit_id,
    )


#: How an operation answers. ``"hidden"`` is the default view of every
#: operation: the secret-named fields without their values, and for a secret
#: read every value. ``"revealed"`` is a ``reveal_secret: true`` from a
#: console value page: the secret fields as the connector returned them.
#: An operation that makes a new credential always gets ``"hidden"``.
#: Only :func:`_secret_view` picks ``"revealed"``.
SecretView = Literal["hidden", "revealed"]


def _secret_view(
    operator: Operator,
    *,
    reveal_secret: bool,
    console_value_page: bool = False,
    op_class: str | None,
) -> SecretView:
    """The view of this call's answer: the one place that may pick ``"revealed"``.

    The values are put back only when the caller asked for them and
    :func:`~meho_backplane.operations.reveal_console_only.may_return_secret_values`
    says yes. An operation that makes a new credential stores it and answers
    with the place: its answer is never revealed.
    """
    if (
        reveal_secret
        and op_class != "credential_mint"
        and may_return_secret_values(operator, console_value_page=console_value_page)
    ):
        return "revealed"
    return "hidden"


async def _protect_secret_values(
    redaction: RedactionMiddlewareResult,
    *,
    op_id: str,
    secret_view: SecretView,
    error_cleanup: bool = False,
) -> RedactionMiddlewareResult:
    """Build what the caller sees and what the audit row stores.

    ``redacted`` becomes the caller's answer. Every operation returns the
    default view (:func:`hide_secret_values`: the secret-named fields hidden,
    every value of a secret read hidden) unless *secret_view* is
    ``"revealed"`` (:func:`_secret_view`); then the fields the default view hides
    are put back as the connector returned them (:func:`reveal_hidden_values`),
    and the redaction of the other fields stays. An operation that makes a
    new credential gets the same view: it stores the credential in Vault and
    answers with the place, and a secret field in its answer is hidden like
    in any other answer. A revealed answer is
    marked (:func:`~meho_backplane.no_store.mark_answer_holds_secret`), so
    the HTTP answer that carries it says ``Cache-Control: no-store``.

    The default view runs in a worker thread, like the redaction pass of a
    script: a large text value in the answer takes time to read, and the
    event loop keeps serving other requests meanwhile.

    ``raw`` -- the copy the audit row stores as ``raw_payload`` -- gets a
    keyed fingerprint in place of every value the default view hides, whether
    the caller saw the value or not. So no secret value is stored in the
    audit table. A caller-only field of the operation
    (:func:`without_caller_only_fields`) is stored as one fixed mark: the
    caller gets it, the audit row does not.

    With *error_cleanup*, a multi-step error envelope, the full error cleanup
    (:func:`redact_error_payload`: the secret-field walk, then the pinned
    Tier-1 default policy) runs over the answer and the default view first.
    So a value that only the cleanup hides, for example a bearer token under
    a shadow-mode policy, is fingerprinted as well. Raises when the cleanup
    fails; the caller then withholds the envelope.
    """
    redacted = redaction.redacted
    shown = await asyncio.to_thread(hide_secret_values, op_id, redacted, raw=redaction.raw)
    if error_cleanup:
        redacted, shown = redact_error_payload(redacted), redact_error_payload(shown)
    if secret_view == "revealed":
        caller = reveal_hidden_values(redaction.raw, redacted, shown)
        # The answer carries the values: no browser or proxy may keep it.
        mark_answer_holds_secret()
    else:
        caller = shown
    stored = without_caller_only_fields(op_id, fingerprint_hidden_values(redaction.raw, shown))
    return redaction.model_copy(update={"raw": stored, "redacted": caller})


async def _agent_step_refusal(
    *, operator: Operator, descriptor: EndpointDescriptor, connector_id: str, target: Any
) -> str | None:
    """Refuse a multi-step call up front when the agent may not run a write step.

    A write step with no grant (#6189), or with a ``deny`` grant (#6285),
    or a multi-step operation that changes something and declares no
    steps (#6298). Run before the call waits for approval. An approved
    call is checked again by :func:`approved_step_refusal` (#6314).

    Only for an agent and only at the top level: the steps of the call are
    checked here, with the same list the preview checks, so the call never
    stops half-way at a step the agent's grants refuse.
    """
    if not _agent_acts(operator) or composite_depth_var.get() != COMPOSITE_DEPTH_TOP_LEVEL:
        return None
    return await agent_step_refusal(
        operator=operator, descriptor=descriptor, connector_id=connector_id, target=target
    )


def _requester_runs_approved_call(operator: Operator) -> bool:
    """True when the requester of an approved call runs it, not a reviewer.

    The agent's own resume and a hosted agent run (:func:`_agent_acts`), and
    the requester's re-run of a failed approved call, which binds the
    requester of the row (:func:`approved_requester_sub`). A reviewer who
    runs the call from an approvals surface is not the requester.
    """
    return _agent_acts(operator) or approved_requester_sub() == operator.sub


async def _refuse_reveal(
    result: OperationResult,
    *,
    operator: Operator,
    descriptor: EndpointDescriptor,
    target: Any,
    params_hash: str,
) -> OperationResult:
    """Refuse a ``reveal_secret: true`` call that does not come from a console value page.

    Nothing runs and no approval request is made. The answer is
    ``status: "denied"`` with the reason code and text of
    :func:`~meho_backplane.operations.reveal_console_only.reveal_refusal`:
    an agent, and a hosted agent run, get the agent refusal of release
    v0.49.0, word for word; a person's token and a service login get
    ``reveal_console_only`` and one fixed sentence with the console address.
    The answer names no target. The audit row is committed before the
    answer leaves, for every kind of caller: when it cannot be saved, the
    caller gets the audit failure error with ``execution_outcome:
    "not_started"`` (:func:`result_audit_commit_failed`) instead.
    """
    op_id, duration_ms = result.op_id, result.duration_ms
    try:
        receipt = await audit_safe(
            audit_id=uuid.uuid4(),
            event_class=AuditEventClass.POLICY_DECISION,
            operator=operator,
            descriptor=descriptor,
            target=target,
            params_hash=params_hash,
            result_status="denied",
            duration_ms=duration_ms,
            error_extras=_error_extras_for_audit(result),
            require_audit=True,
        )
    except AuditCommitError:
        return result_audit_commit_failed(op_id, duration_ms, not_started=True)
    return with_audit_receipt(result, receipt)


def _composite_terminal_error_code(descriptor: EndpointDescriptor, envelope: Any) -> str | None:
    """The ``error_code`` when *envelope* is a composite terminal-error envelope, else ``None``.

    #3809: a ``source_kind='composite'`` handler that hits a load-bearing sub-op
    failure **returns** a plain-dict envelope carrying an ``issues[]`` entry with
    ``severity == "error"`` (e.g. ``content_library.subscribed.create``'s
    ``create_error`` / ``datastore_not_found`` / ``ambiguous_datastore``) instead
    of raising. The dispatcher otherwise records that dict on the success path as
    ``result_status='ok'`` / 200, so the failed mutation reads as success. This
    predicate detects the marker so :func:`_execute_and_audit_inner` can re-route
    the envelope through the error-audit path.

    Rule: the signal
    is an ``error``-severity issue, NOT the ``status`` sentinel. The sentinel
    space is unbounded and mixes hard failures with legitimate soft refusals /
    idempotency guards (``rule_exists``, ``not_powered_off``,
    ``no_change_requested``) that must stay ``ok``, so a name-based partition
    would misfire; the ``error``-severity issue is the disciplined,
    author-controlled failure marker, and success / warning envelopes carry only
    ``warning`` / ``info`` issues (a power-on that fails after a successful deploy
    is a ``warning`` on the ``deployed`` envelope, not an ``error``). Scoped to
    ``source_kind='composite'`` so an ingested / typed vendor payload that merely
    contains an ``issues`` key is never reinterpreted. Returns the envelope's
    ``status`` sentinel as the code, or ``"composite_error"`` when it carries none.
    """
    if descriptor.source_kind != "composite":
        return None
    if not isinstance(envelope, dict):
        return None
    issues = envelope.get("issues")
    if not isinstance(issues, list):
        return None
    if not any(_is_error_issue(item) for item in issues):
        return None
    status = envelope.get("status")
    return status if isinstance(status, str) and status else "composite_error"


#: Envelope keys a composite terminal-error result keeps inline, verbatim, when
#: the reducer moved the rest of the envelope behind a result handle.
_TERMINAL_ERROR_INLINE_KEYS: tuple[str, ...] = ("status", "summary")

#: How many ``issues[]`` entries a reduced terminal-error result keeps inline.
#: Matches the reducer's default preview size.
_TERMINAL_ERROR_INLINE_ISSUES = 5

#: Budget for the inline ``issues`` list, in bytes of JSON text measured with
#: :func:`json_text_bytes` (escaped, the way the MCP transport sends it). Half
#: of the reducer's 4 KB inline threshold; the other half is left for the
#: reducer's own summary fields, ``status`` and ``summary``.
_TERMINAL_ERROR_ISSUES_BYTE_BUDGET = 2048

#: Longest string value an inline issue entry may carry, in bytes of JSON text
#: (a non-ASCII character costs six bytes, ``\u00fc``, not one). The same cap
#: as the result's ``error`` line
#: (:data:`~meho_backplane.operations._errors._EXC_MESSAGE_CAP`).
_TERMINAL_ERROR_ISSUE_TEXT_CAP = 256

_TERMINAL_ERROR_TEXT_CUT_MARK = "...<truncated>"


def _is_error_issue(item: Any) -> bool:
    return isinstance(item, dict) and item.get("severity") == "error"


def _cut_text_to_bytes(text: str, cap: int) -> str:
    """Cut *text* so its JSON text, cut mark included, is at most *cap* bytes."""
    if json_text_bytes(text) - 2 <= cap:  # minus the enclosing quotes
        return text
    budget = cap - len(_TERMINAL_ERROR_TEXT_CUT_MARK)
    used = 0
    kept = 0
    for char in text[:cap]:  # every character costs at least one byte
        cost = json_text_bytes(char) - 2
        if used + cost > budget:
            break
        used += cost
        kept += 1
    return text[:kept] + _TERMINAL_ERROR_TEXT_CUT_MARK


def _cap_issue_text(item: Any) -> Any:
    """Return *item* with every string value cut to the inline text cap."""
    if not isinstance(item, dict):
        return item
    return {
        key: _cut_text_to_bytes(value, _TERMINAL_ERROR_ISSUE_TEXT_CAP)
        if isinstance(value, str)
        else value
        for key, value in item.items()
    }


def _bounded_issues(issues: list[Any]) -> dict[str, Any]:
    """A bounded inline view of a terminal-error envelope's ``issues[]``.

    Keeps at most :data:`_TERMINAL_ERROR_INLINE_ISSUES` entries, in their
    original order, choosing the ``error``-severity entries first so the
    reason for the failure is never pushed out by warnings. Every string value
    is cut to :data:`_TERMINAL_ERROR_ISSUE_TEXT_CAP` bytes of JSON text, and
    the list as a whole stays within :data:`_TERMINAL_ERROR_ISSUES_BYTE_BUDGET`
    bytes: entries are added in rank order until the next one would not fit.
    The first ranked entry (the error, when there is one) is always kept so
    the reason for the failure stays visible. ``issues_total`` carries the
    full count so the caller can tell the view from the whole list.
    """
    ranked = [i for i, item in enumerate(issues) if _is_error_issue(item)]
    ranked += [i for i, item in enumerate(issues) if not _is_error_issue(item)]
    kept: dict[int, Any] = {}
    used = 2  # the enclosing brackets
    for index in ranked[:_TERMINAL_ERROR_INLINE_ISSUES]:
        capped = _cap_issue_text(issues[index])
        cost = json_text_bytes(capped) + 1  # plus the separating comma
        if kept and used + cost > _TERMINAL_ERROR_ISSUES_BYTE_BUDGET:
            break
        kept[index] = capped
        used += cost
    return {
        "issues": [kept[index] for index in sorted(kept)],
        "issues_total": len(issues),
    }


def _terminal_error_inline_fields(envelope: dict[str, Any]) -> dict[str, Any]:
    """The failure fields a reduced terminal-error result keeps inline."""
    inline = {key: envelope[key] for key in _TERMINAL_ERROR_INLINE_KEYS if key in envelope}
    issues = envelope.get("issues")
    if isinstance(issues, list):
        inline.update(_bounded_issues(issues))
    return inline


def _composite_error_summary(error_code: str, envelope: dict[str, Any]) -> str:
    """``"<sentinel>: <first error message>"`` for the error result's ``error`` line."""
    issues = envelope.get("issues")
    for item in issues if isinstance(issues, list) else []:
        if isinstance(item, dict) and item.get("severity") == "error":
            message = item.get("message")
            if isinstance(message, str) and message:
                return f"{error_code}: {message}"
    return error_code


def _composite_error_guidance(
    descriptor: EndpointDescriptor, envelope: dict[str, Any]
) -> str | None:
    """The ``guidance`` of a composite terminal-error envelope, for ``extras.remediation``.

    The envelope's ``guidance`` says what to do next (for example the right
    the login likely lacks). It becomes ``extras.remediation``, so the audit
    row of the run keeps it like the next step of a raised error (#7623).
    ``None`` for an operation that sends or handles a secret: an older
    connector could copy vendor text into ``guidance``, and the dispatcher
    never hides a ``remediation`` (the rule of #4854). The envelope has
    passed the error cleanup already.
    """
    op_class = descriptor_op_class(descriptor)
    if op_class in CREDENTIAL_OP_CLASSES or sends_secret(
        descriptor.op_id, descriptor.tags, op_class
    ):
        return None
    guidance = envelope.get("guidance")
    return guidance if isinstance(guidance, str) and guidance else None


async def _reduce_composite_error_envelope(
    full_envelope: dict[str, Any],
    *,
    op_id: str,
    descriptor: EndpointDescriptor,
    operator: Operator,
    target: Any,
    audit_id: uuid.UUID,
) -> tuple[dict[str, Any] | None, ResultHandle | None, Literal["unavailable"] | None]:
    """Run the reducer over a cleaned terminal-error envelope.

    Returns the inline envelope, the handle and the delivery: the envelope
    itself when it is small, the bounded summary with the failure fields
    copied over it (#3813) when the reducer minted a handle, and ``None`` /
    ``"unavailable"`` when the reducer failed.
    """
    try:
        summary, handle = await _DEFAULT_REDUCER.reduce(
            full_envelope,
            descriptor.response_schema,
            _build_reducer_context(
                op_id=op_id,
                descriptor=descriptor,
                operator=operator,
                target=target,
                audit_id=audit_id,
            ),
        )
    except Exception as exc:
        _log.warning(
            "result_delivery_unavailable",
            op_id=op_id,
            audit_id=str(audit_id),
            exception_class=type(exc).__name__,
        )
        return None, None, "unavailable"
    if handle is None:
        return full_envelope, None, None
    envelope = dict(summary) if isinstance(summary, dict) else {"value": summary}
    envelope.update(_terminal_error_inline_fields(full_envelope))
    return envelope, handle, None


async def _reduce_and_audit_composite_error(
    *,
    op_id: str,
    descriptor: EndpointDescriptor,
    operator: Operator,
    target: Any,
    params: dict[str, Any],
    params_hash: str,
    audit_id: uuid.UUID,
    redaction: RedactionMiddlewareResult,
    started: float,
    error_code: str,
    secret_view: SecretView = "hidden",
) -> OperationResult:
    """Reduce a composite terminal-error envelope, audit it as ``error``, return it.

    #4223: the error arm used to hand the redacted envelope to the caller
    verbatim, so only success payloads went through the result reducer. A
    refusal that lists many candidates (``folder.create``'s
    ``ambiguous_parent`` on a vCenter with hundreds of same-named folders)
    then shipped the whole list inline with no handle — the postulate-6 limit
    on inline lists applies to failures too. The envelope now takes the same
    reducer path as a success payload: a small envelope passes through
    unchanged, an oversized one comes back as the bounded summary with the
    full envelope behind a result handle (a document record, #3633).

    When the reducer hands out a handle, the failure fields are copied over its
    summary (#3813): ``status`` and ``summary`` verbatim, and a bounded view of
    ``issues`` (:func:`_bounded_issues`) with ``issues_total``. So the caller
    always sees why the call failed without a drill-in, and the inline result
    stays small however many issues the handler returned. The full list is in
    the stored result (as the handle's rows when ``issues`` is the envelope's
    one list, or as the whole document otherwise) and in the audit row's raw
    payload.

    The ``error_code`` and the ``"<sentinel>: <message>"`` line are read from
    the **full** envelope before the reduce, so they never depend on what the
    summary kept. A reducer failure keeps the operation an error and drops the
    inline envelope (``delivery="unavailable"``) instead of leaking it; the
    audit row still records the raw payload and the redaction manifest.

    #5031: the full error cleanup (the secret-field walk, then the pinned
    Tier-1 default policy) runs over the envelope **before** the reduce, the
    same cleanup every error result gets in :func:`_audit_error_and_return`.
    ``redaction.redacted`` went through the operator's policy only, and a
    shadow-mode policy leaves a ``Bearer`` token in place; the reducer would
    then store that token behind the handle, where the later cleanup of the
    inline result cannot reach it. The cleanup runs inside
    :func:`_protect_secret_values`, so the stored ``raw_payload`` holds a
    fingerprint for every value the cleanup hides as well. If the cleanup
    fails, the envelope is withheld like a reducer failure, the ``error`` line
    is the code alone, and the stored copy is one fingerprint of the whole
    envelope.
    """
    serialised_manifest = manifest_to_audit_payload(redaction.manifest)
    envelope: dict[str, Any] | None
    handle: ResultHandle | None = None
    delivery: Literal["complete", "partial", "unavailable"] | None = None
    try:
        redaction = await _protect_secret_values(
            redaction, op_id=op_id, secret_view=secret_view, error_cleanup=True
        )
    except Exception as exc:
        _log.warning(
            "result_delivery_unavailable",
            op_id=op_id,
            audit_id=str(audit_id),
            exception_class=type(exc).__name__,
            reason="error_redaction_failed",
        )
        error_summary = error_code
        remediation = None
        envelope, delivery = None, "unavailable"
        redaction = redaction.model_copy(update={"raw": fingerprint_value(redaction.raw)})
    else:
        full_envelope: dict[str, Any] = redaction.redacted
        error_summary = _composite_error_summary(error_code, full_envelope)
        remediation = _composite_error_guidance(descriptor, full_envelope)
        envelope, handle, delivery = await _reduce_composite_error_envelope(
            full_envelope,
            op_id=op_id,
            descriptor=descriptor,
            operator=operator,
            target=target,
            audit_id=audit_id,
        )
    duration_ms = _elapsed_ms(started)
    return await _audit_error_and_return(
        result_composite_terminal_error(
            op_id,
            error_code=error_code,
            envelope=envelope,
            error_summary=error_summary,
            duration_ms=duration_ms,
            handle=handle,
            delivery=delivery,
            remediation=remediation,
        ),
        audit_id=audit_id,
        operator=operator,
        descriptor=descriptor,
        target=target,
        params=params,
        params_hash=params_hash,
        duration_ms=duration_ms,
        raw_payload=redaction.raw,
        redaction_manifest=serialised_manifest,
        redaction_policy_id=redaction.policy_id,
        handle_metadata=_handle_metadata_for_audit(handle),
    )


async def _reduce_and_audit_success(
    *,
    op_id: str,
    descriptor: EndpointDescriptor,
    operator: Operator,
    target: Any,
    params: dict[str, Any],
    params_hash: str,
    audit_id: uuid.UUID,
    redaction: RedactionMiddlewareResult,
    started: float,
) -> OperationResult:
    """Run the reducer on the redacted payload, write the success-path
    audit row, and wrap the reduced summary into the final
    :class:`OperationResult`. Extracted from :func:`_execute_and_audit`
    so the orchestrator stays under the code-quality function-size cap
    and the redaction/reduce/audit ordering stays the only thing this
    helper expresses. Secret values are already hidden by
    :func:`_protect_secret_values`."""
    serialised_manifest = manifest_to_audit_payload(redaction.manifest)
    reduced = await _reduce_or_error(
        op_id=op_id,
        descriptor=descriptor,
        operator=operator,
        target=target,
        params=params,
        params_hash=params_hash,
        audit_id=audit_id,
        raw=redaction.redacted,
        started=started,
        raw_payload_for_audit=redaction.raw,
        redaction_manifest_for_audit=serialised_manifest,
        redaction_policy_id=redaction.policy_id,
    )
    if isinstance(reduced, OperationResult):
        return reduced
    summary, handle = reduced
    duration_ms = _elapsed_ms(started)
    try:
        receipt = await audit_safe(
            audit_id=audit_id,
            event_class=AuditEventClass.OPERATION_EXECUTION,
            operator=operator,
            descriptor=descriptor,
            target=target,
            params_hash=params_hash,
            result_status="ok",
            duration_ms=duration_ms,
            raw_payload=redaction.raw,
            redaction_manifest=serialised_manifest,
            redaction_policy_id=redaction.policy_id,
            handle_metadata=_handle_metadata_for_audit(handle),
            require_audit=True,
        )
    except AuditCommitError:
        # The handler already ran, but the durable DISPATCH row -- the only
        # record carrying raw_payload, redaction_manifest, target_id and
        # agent_session_id -- did not commit. That row is a precondition of
        # a successful return for every op, read or write (postulate 7 /
        # v0.1-spec §6). The outcome is uncertain and must not be retried.
        return result_audit_commit_failed(op_id, duration_ms)
    # The two write checks below use the class the audit row above stores,
    # except for a stored ``credential_read`` on an op that also changes
    # something: it keeps the write notes (``write_note_op_class``).
    op_class = write_note_op_class(descriptor)
    activity_advisory = await build_target_activity_advisory(
        operator,
        op_class=op_class,
        target_name=getattr(target, "name", None),
    )
    # Second extras fragment beside #2550: the checks-alert advisory
    # (#2718) applies to ALL op classes (its builder documents why) and
    # is deduped per (caller, dashboard, state); distinct keys, so a
    # plain merge can never clobber either fragment.
    checks_advisory = await build_checks_alert_advisory(operator)
    # Third extras fragment (#3133): the reflex advisory nudges an agent
    # session toward read-before-act / announce-before-mutate discipline,
    # deduped per (session, heuristic). Distinct key again -- the merge
    # stays a clobber-free union of the three fragments.
    reflex_advisory = await build_reflex_advisory(
        operator,
        op_class=op_class,
        target_name=getattr(target, "name", None),
    )
    return wrap_ok_result(
        op_id,
        summary,
        duration_ms,
        handle,
        extras={**activity_advisory, **checks_advisory, **reflex_advisory},
        audit_id=receipt,
    )


async def _run_branch_with_error_handling(
    *,
    op_id: str,
    descriptor: EndpointDescriptor,
    connector_instance: Connector | None,
    operator: Operator,
    target: Any,
    params: dict[str, Any],
    params_hash: str,
    audit_id: uuid.UUID,
    started: float,
) -> Any | OperationResult:
    """Invoke the source_kind branch; convert handler errors to OperationResults.

    Extracted from :func:`_execute_and_audit` so the success-path code
    is the linear "redact → reduce → audit → return" sequence. The
    handler's :exc:`ImportError` / :exc:`TypeError` map to
    ``handler_unreachable`` (the importlib walk failed or resolved a
    non-callable); every other exception maps to ``connector_error``.
    Both paths write the audit row before returning so the operator-
    visible record is consistent with the structured failure.

    G0.23-T1 (#1627) adds the symmetric ``connector_unsupported``
    catch for :exc:`NotImplementedError` -- the deliberate "this
    connector doesn't do that" signal (unsupported
    ``target.auth_model``; unreplaced ingest auto-shim) whose
    already-descriptive message used to flatten into the same opaque
    ``connector_error`` envelope.

    G0.24-T4 (#1649) adds ``connector_http_403`` / ``connector_http_422``
    catches for an upstream ``403`` / ``422`` :exc:`httpx.HTTPStatusError`
    -- a refused call (a missing permission, or a wrong password or
    locked account on vendors that answer that with 403) and an
    invalid-payload rejection
    (the upstream parsed the request but rejected its content), whose
    useful upstream body + GitHub permission headers / ``errors[]``
    validation array used to flatten into the same opaque
    ``connector_error``. Scoped to ``403`` + ``422``; every other status
    falls through to the auth-class check below or ``connector_error``.

    T5 (#1804) adds a ``connector_auth_failed`` catch in the same
    ``httpx.HTTPStatusError`` arm for an auth-class status (``401``, plus
    vRLI's ``440``); G0.29-T2 (#2067) then makes that status *recoverable*
    at the dispatch path itself (the delegation lives in
    :func:`_handle_http_status_error`): a session-stateful connector that
    advertises a duck-typed ``invalidate_session(target, *, rejected)`` hook has its
    cached token evicted and the op re-dispatched once, so an expired vCenter
    (401) / vRLI (440) session re-logs-in and recovers without a backplane
    restart. Only when the re-login *also* fails does the missing/invalid/
    expired-credential or misconfigured-``auth_model`` cause surface as
    ``connector_auth_failed`` (the shape that made the #1798 vRLI dispatch --
    ``connector_error (440)`` -- unactionable). Scoped to the auth-class set;
    every other status (404, 429, 5xx) still falls through to
    ``connector_error``.

    Initiative #1774 T3 (#1782) adds a ``connector_tls_verify_failed``
    catch for an :exc:`httpx.ConnectError` whose ``__cause__`` is an
    :exc:`ssl.SSLCertVerificationError` (with a ``CERTIFICATE_VERIFY_FAILED``
    substring fallback) -- the self-signed / internal-CA appliance case,
    whose actionable SSL cause used to vanish into the opaque
    ``connector_error: ConnectError``. Narrowed to TLS-verify failures;
    every other ``ConnectError`` (DNS, connection-refused, timeout) falls
    through to ``connector_error`` unchanged.

    #2091 adds a ``connector_vault_forbidden`` catch for
    :exc:`hvac.exceptions.Forbidden` -- Vault answering ``permission
    denied`` during dispatch, whose load-bearing case is credential
    resolution reading a ``target.secret_ref`` outside the readable
    per-tenant subtree (#1723). The bare ``connector_error: Forbidden``
    flatten read exactly like a missing Vault grant and invited the
    wrong fix (widening the deploy-owned Vault policy); the structured
    shape names the ref, the ``tenants/<tenant_id>/<name>`` convention,
    and the stage-the-credential remediation instead.
    """
    try:
        raw = await _run_source_kind_branch(
            descriptor=descriptor,
            connector_instance=connector_instance,
            operator=operator,
            target=target,
            params=params,
            audit_id=audit_id,
        )
    except PrincipalBlockedStepError as blocked_exc:
        # A step or a request was not sent: a login of the step is blocked,
        # or the list cannot be read.
        return await _audit_blocked_step_and_return(
            blocked_exc,
            op_id=op_id,
            audit_id=audit_id,
            operator=operator,
            descriptor=descriptor,
            target=target,
            params=params,
            params_hash=params_hash,
            started=started,
        )
    except (ImportError, TypeError) as exc:
        duration_ms = _elapsed_ms(started)
        return await _audit_error_and_return(
            result_handler_unreachable(op_id, descriptor.handler_ref or "", exc, duration_ms),
            audit_id=audit_id,
            operator=operator,
            descriptor=descriptor,
            target=target,
            params=params,
            params_hash=params_hash,
            duration_ms=duration_ms,
        )
    except NotImplementedError as nie_exc:
        # G0.23-T1 (#1627): a connector raising NotImplementedError is a
        # deliberate "I don't do this" -- VmwareRestConnector.auth_headers
        # on an unsupported target.auth_model, the ingest auto-shim's
        # auth_headers/execute, a vendor connector's unwired session
        # mode. The raise sites already carry actionable messages;
        # flattening them into the generic ``connector_error`` below
        # buried the diagnostic in extras.exception_message (the RDC
        # cycle-8 dead end). NotImplementedError subclasses RuntimeError,
        # not ImportError/TypeError, so this catch is disjoint from the
        # handler_unreachable branch above; it sits ahead of the generic
        # ``except Exception`` so the structured shape wins.
        #
        # The import is call-time on purpose: the dispatcher is imported
        # everywhere, while ``operations.ingest`` drags the whole
        # ingest-pipeline package (anthropic client, api schemas) in via
        # its __init__. Deferring to the error path keeps dispatcher
        # import light; in production the package is already loaded by
        # the REST routes, so this is a dict lookup.
        from meho_backplane.operations.ingest.connector_registration import (
            sibling_handrolled_impl_id,
        )

        # G0.28-T1 (#1967): only a *bare* auto-shim (GenericRestConnector,
        # shim_kind == "bare") is the "unreplaced auto-shim" dead end. A
        # profiled connector (shim_kind == "profiled") that raises
        # NotImplementedError is a dispatchable connector whose profile
        # wiring is incomplete, not a dead shim — it gets the generic
        # unsupported_feature cause.
        is_auto_shim = connector_instance is not None and shim_kind(connector_instance) == "bare"
        cause: Literal["unsupported_feature", "unreplaced_auto_shim"] = (
            "unreplaced_auto_shim" if is_auto_shim else "unsupported_feature"
        )
        # G0.25-T2 (#1753): when a stray auto-shim is what dispatch
        # landed on, check whether a hand-rolled class for the same
        # (product, version) already ships under a different impl_id.
        # If so, the remediation is "re-ingest under that sibling," not
        # "write a subclass" -- one exists. The shim carries its own
        # (product, version, impl_id) as class attrs; exclude its own
        # impl_id so it cannot name itself.
        sibling_impl_id: str | None = None
        if is_auto_shim and connector_instance is not None:
            sibling_impl_id = sibling_handrolled_impl_id(
                product=connector_instance.product,
                version=connector_instance.version,
                exclude_impl_id=connector_instance.impl_id,
            )
        duration_ms = _elapsed_ms(started)
        return await _audit_error_and_return(
            result_connector_unsupported(
                op_id,
                nie_exc,
                cause=cause,
                connector_class=(
                    type(connector_instance).__name__ if connector_instance is not None else None
                ),
                duration_ms=duration_ms,
                sibling_impl_id=sibling_impl_id,
            ),
            audit_id=audit_id,
            operator=operator,
            descriptor=descriptor,
            target=target,
            params=params,
            params_hash=params_hash,
            duration_ms=duration_ms,
        )
    except httpx.HTTPStatusError as http_exc:
        return await _handle_http_status_error(
            http_exc=http_exc,
            op_id=op_id,
            descriptor=descriptor,
            connector_instance=connector_instance,
            operator=operator,
            target=target,
            params=params,
            params_hash=params_hash,
            audit_id=audit_id,
            started=started,
        )
    except httpx.ConnectError as conn_exc:
        # #1782: a TLS-verify failure gets ``connector_tls_verify_failed``
        # (see :func:`_connect_error_result`); this arm sits ahead of the
        # generic ``except Exception`` so the structured shape wins.
        duration_ms = _elapsed_ms(started)
        conn_result = await _connect_error_result(
            op_id, conn_exc, connector_instance, target, duration_ms
        )
        return await _audit_error_and_return(
            conn_result,
            audit_id=audit_id,
            operator=operator,
            descriptor=descriptor,
            target=target,
            params=params,
            params_hash=params_hash,
            duration_ms=duration_ms,
        )
    except httpx.TimeoutException as timeout_exc:
        duration_ms = _elapsed_ms(started)
        return await _audit_error_and_return(
            result_connector_timeout(
                op_id,
                timeout_exc,
                duration_ms,
                changes_target=changes_target(descriptor.safety_level),
            ),
            audit_id=audit_id,
            operator=operator,
            descriptor=descriptor,
            target=target,
            params=params,
            params_hash=params_hash,
            duration_ms=duration_ms,
        )
    except httpx.TransportError as transport_exc:
        duration_ms = _elapsed_ms(started)
        return await _audit_error_and_return(
            result_connector_timeout(
                op_id,
                transport_exc,
                duration_ms,
                changes_target=changes_target(descriptor.safety_level),
            ),
            audit_id=audit_id,
            operator=operator,
            descriptor=descriptor,
            target=target,
            params=params,
            params_hash=params_hash,
            duration_ms=duration_ms,
        )
    except hvac.exceptions.Forbidden as vault_exc:
        # #2091: Vault answering "permission denied" during dispatch is a
        # classifiable authorization failure, not an unforeseen crash. The
        # builder picks the answer: the target's own ref (the loader's
        # ``TargetSecretForbiddenError``), another path, or no target. The
        # arm sits ahead of the generic ``except Exception`` so the
        # structured shape wins; ``hvac.exceptions.Forbidden`` is disjoint
        # from every earlier arm's exception types. Login-phase denials never
        # reach this arm: ``vault_client_for_operator`` wraps them into the
        # ``VaultClientError`` family before the handler sees them.
        duration_ms = _elapsed_ms(started)
        # #2331: a typed KV-v2 *write* (``vault.kv.put`` / ``patch`` /
        # ``delete``) that Vault denies is the post-approval write-identity
        # gap, not a credential-resolution read. The read-oriented
        # ``connector_vault_forbidden`` below would mis-describe it (it talks
        # about a target's ``secret_ref`` outside the readable subtree, which
        # does not apply to a write against the operator's own templated
        # write path). Emit the write-specific structured cause naming the
        # data path + acting identity + the §6.1 write stanza instead. The
        # park-time preflight (#1514) already warns on this at approval time;
        # this is the post-approval terminal error when the warning went
        # unheeded (or the reviewer's token lacked the grant the dispatcher's
        # did).
        from meho_backplane.connectors.vault.ops import (
            VAULT_KV_WRITE_CAPABILITIES,
            vault_kv_write_target_path,
        )
        from meho_backplane.connectors.vault.target_auth import resolve_vault_target_auth

        if op_id in VAULT_KV_WRITE_CAPABILITIES:
            try:
                write_path = vault_kv_write_target_path(op_id, params)
            except (KeyError, ValueError):
                # ``path`` normalises to nothing (validate_params guarantees
                # presence, but stay defensive inside the never-raises arm) —
                # omit the path rather than fault.
                write_path = None
            vault_result = result_connector_vault_write_forbidden(
                op_id,
                vault_exc,
                duration_ms,
                write_path=write_path,
                identity_hint=operator.sub,
                # #3716: name the acting target + role so the remediation can
                # point at a retarget before a policy edit.
                target_name=getattr(target, "name", None),
                vault_role=resolve_vault_target_auth(target).role,
            )
        else:
            expected_secret_ref: str | None = None
            # A refused read of a target's own ref names its target: the
            # ``targets.probe`` op reads a target that is not the dispatch target.
            target_name = (
                vault_exc.target_name
                if isinstance(vault_exc, TargetSecretForbiddenError)
                else getattr(target, "name", None)
            )
            if target_name:
                # Call-time import on purpose (the ingest-arm precedent above):
                # ``tenant_paths`` drags the vault ops module in via its
                # imports, and the dispatcher must stay import-light.
                from meho_backplane.connectors.vault.tenant_paths import tenant_secret_ref

                try:
                    expected_secret_ref = tenant_secret_ref(operator.tenant_id, target_name)
                except ValueError:
                    # Whitespace/slash-only target identity — no derivable
                    # leaf; the builder falls back to the convention template.
                    expected_secret_ref = None
            vault_result = result_connector_vault_forbidden(
                op_id,
                vault_exc,
                target,
                duration_ms,
                expected_secret_ref=expected_secret_ref,
            )
        return await _audit_error_and_return(
            vault_result,
            audit_id=audit_id,
            operator=operator,
            descriptor=descriptor,
            target=target,
            params=params,
            params_hash=params_hash,
            duration_ms=duration_ms,
        )
    except ConnectorAuthError as auth_exc:
        # #2329: a session *establish* rejected the credential (401/403 at the
        # login POST, family-wide across the VCF connectors). Before #2329
        # every establish site wrapped this into a bare ``RuntimeError`` that
        # fell through to the generic ``connector_error`` arm below, burying
        # the auth cause in ``extras.exception_message`` -- exactly the opaque
        # shape #2091 established the structured convention to prevent. Route
        # it to the same ``connector_auth_failed`` builder the mid-session
        # recovery path (#2067) reaches from the ``HTTPStatusError`` arm, so
        # the code is emitted consistently regardless of *when* auth died.
        # ``ConnectorAuthError`` subclasses ``SessionLoginError`` (a
        # ``RuntimeError``), so this arm MUST sit ahead of the generic
        # ``except Exception`` to win.
        #
        # #2396: evict any credentials the connector cached before the rejected
        # login so the operator's restage takes effect on the next dispatch
        # without a backplane restart (duck-typed; no-op for connectors with no
        # credential cache).
        await _evict_connector_credentials(connector_instance, target)
        duration_ms = _elapsed_ms(started)
        return await _audit_error_and_return(
            result_connector_auth_failed(
                op_id,
                auth_exc,
                target,
                duration_ms,
                changes_target=changes_target(descriptor.safety_level),
            ),
            audit_id=audit_id,
            operator=operator,
            descriptor=descriptor,
            target=target,
            params=params,
            params_hash=params_hash,
            duration_ms=duration_ms,
        )
    except SecretRefReadError as ref_exc:
        # #3864: a secret named in the op params (a password ref) could not be
        # read. The write did not run; say so with its own code.
        duration_ms = _elapsed_ms(started)
        return await _audit_error_and_return(
            result_vault_credentials_read_error(op_id, ref_exc, duration_ms),
            audit_id=audit_id,
            operator=operator,
            descriptor=descriptor,
            target=target,
            params=params,
            params_hash=params_hash,
            duration_ms=duration_ms,
        )
    except TargetSecretNotFoundError as missing_exc:
        # Vault has no secret at the target's own secret_ref. Name the target,
        # the ref and the fix, never the hvac text.
        duration_ms = _elapsed_ms(started)
        return await _audit_error_and_return(
            result_target_secret_not_found(
                op_id, missing_exc, tenant_id=operator.tenant_id, duration_ms=duration_ms
            ),
            audit_id=audit_id,
            operator=operator,
            descriptor=descriptor,
            target=target,
            params=params,
            params_hash=params_hash,
            duration_ms=duration_ms,
        )
    except DeclaredTargetGoneError as gone:
        # #8039: the target the params name went away, or out of the view,
        # while the handler ran. The answer is the one of a new call, and
        # the row names no target, as for a call whose target is not there.
        duration_ms = _elapsed_ms(started)
        return await _audit_error_and_return(
            gone.answer.model_copy(update={"duration_ms": duration_ms}),
            audit_id=audit_id,
            operator=operator,
            descriptor=descriptor,
            target=None,
            params=params,
            params_hash=params_hash,
            duration_ms=duration_ms,
        )
    except ConnectorResourceNotFoundError as not_found_exc:
        duration_ms = _elapsed_ms(started)
        return await _audit_error_and_return(
            result_connector_not_found(op_id, not_found_exc, duration_ms),
            audit_id=audit_id,
            operator=operator,
            descriptor=descriptor,
            target=target,
            params=params,
            params_hash=params_hash,
            duration_ms=duration_ms,
        )
    except Exception as exc:
        # #2784: a ``net.*`` probe the allowlist refused never opened a
        # socket, so it produced no observation -- the same "blocked from
        # observing" category as the #2091 Vault denial, and the opposite of
        # the return-failures contract's "a failed probe is the product".
        # ``ProbeNotAllowedError`` subclasses ``ValueError``, which no earlier
        # arm catches, so it is narrowed out of the generic arm here rather
        # than in a dedicated ``except``: the exception type is only
        # resolvable through a deferred import (``is_probe_refused``), because
        # importing ``connectors.net`` at module scope would close a cycle
        # back through ``operations/__init__``. A probe refused because its
        # tenant's share of the probe pool was in use is narrowed the same way.
        #
        # A change whose call timed out or lost its connection on a client
        # library that is not httpx (an SSH command under ``wait_for``, the
        # Kubernetes client, a database driver) may have reached the target.
        # It is stored as uncertain, like the httpx arms above do.
        duration_ms = _elapsed_ms(started)
        if is_probe_refused(exc):
            exc_result = result_connector_probe_refused(op_id, exc, duration_ms)
        elif is_probe_pool_busy(exc):
            exc_result = result_probe_pool_busy(op_id, exc, duration_ms)
        elif changes_target(descriptor.safety_level) and connection_lost_after_send(exc):
            exc_result = with_uncertain_outcome(result_connector_error(op_id, exc, duration_ms))
        else:
            exc_result = result_connector_error(op_id, exc, duration_ms)
        return await _audit_error_and_return(
            exc_result,
            audit_id=audit_id,
            operator=operator,
            descriptor=descriptor,
            target=target,
            params=params,
            params_hash=params_hash,
            duration_ms=duration_ms,
        )
    else:
        return await _audit_returned_result(
            raw,
            audit_id=audit_id,
            operator=operator,
            descriptor=descriptor,
            target=target,
            params=params,
            params_hash=params_hash,
            started=started,
        )


def _error_extras_for_audit(result: OperationResult) -> dict[str, Any] | None:
    """The structured error envelope to persist on the DISPATCH audit row (#2680).

    A plain-dict copy of the built error result's ``extras`` -- the same
    envelope the caller receives (``error_code``, plus ``http_status`` +
    ``upstream_message`` on an upstream HTTP error, and every per-builder
    diagnostic field). ``operations/_errors.py`` already Tier-1-redacts +
    caps every free-text leaf, so the copy is durable-ledger-safe as is.
    ``None`` when the result carries no extras (nothing to persist), which
    keeps ``payload["error"]`` absent rather than writing an empty dict.
    """
    extras = result.extras
    return dict(extras) if extras else None


def _without_message_source(result: OperationResult) -> OperationResult:
    """Drop the own-message mark from an error result a handler returned.

    Only :func:`~meho_backplane.operations._errors.result_connector_error`
    sets the mark, from the type of the raised error. A handler that returns
    its own result cannot set it, so the vendor text of an operation that
    sends a secret stays hidden.
    """
    if MESSAGE_SOURCE_KEY not in result.extras:
        return result
    extras = {key: value for key, value in result.extras.items() if key != MESSAGE_SOURCE_KEY}
    return result.model_copy(update={"extras": extras})


async def _audit_returned_result(
    raw: Any,
    *,
    audit_id: uuid.UUID,
    operator: Operator,
    descriptor: EndpointDescriptor,
    target: Any,
    params: dict[str, Any],
    params_hash: str,
    started: float,
) -> Any:
    """Write the operation's own audit row when a handler *returns* a result.

    A typed or composite handler can return an :class:`OperationResult`
    instead of raising: an error result (#4274, for example a composite's
    ``composite_resume_unsupported``), or the result of a step that stopped
    the operation part-way on the ``enforce_subop_policy`` seam (#4275): the
    step waits for approval (``awaiting_approval``) or is denied (``denied``).
    Without this row nothing carries this dispatch's ``audit_id``, yet the
    rows of the steps that ran point at it as ``parent_audit_id``, the waiting
    step's ``approval.request`` row does too, and the flight-recorder trace is
    stored under it. Any other status passes through unchanged, and anything
    that is not an :class:`OperationResult` is the raw payload and passes
    through too.

    The row is an ``operation_execution`` row: the operation's code ran, even
    if only partly. The step's own decision stays on the step's decision row
    (#3733). ``result_status`` is the status the caller got, and
    ``payload["error"]`` holds the result's extras (the ``approval_request_id``
    of a wait, the ``reason`` of a deny). The row records the real elapsed
    time, because a handler-built result may carry ``duration_ms=0``. The
    caller gets the handler's result as it was, plus the row's ``audit_id``.

    An error row is written fail-open, like every error row: when it does not
    commit the caller still gets the error, only without an ``audit_id``. A
    wait or deny row is written fail-closed (``require_audit=True``), like the
    ``ok`` row: the caller must never hear "waits for approval" or "denied"
    for a run that left no record (postulate 7). When that row does not
    commit the caller gets ``audit_commit_failed``; for a wait the result
    keeps the ``approval_request_id``, because the request is saved and still
    waits. The row is written last, after the handler returned, so it never
    shares the approval request's transaction and is never changed later
    (``docs/decisions/composite-audit-when-a-step-waits.md``).
    """
    if not isinstance(raw, OperationResult):
        return raw
    duration_ms = _elapsed_ms(started)
    if raw.status == "error":
        return await _audit_error_and_return(
            _without_message_source(raw),
            audit_id=audit_id,
            operator=operator,
            descriptor=descriptor,
            target=target,
            params=params,
            params_hash=params_hash,
            duration_ms=duration_ms,
        )
    if raw.status not in ("awaiting_approval", "denied"):
        return raw
    try:
        receipt = await audit_safe(
            audit_id=audit_id,
            event_class=AuditEventClass.OPERATION_EXECUTION,
            operator=operator,
            descriptor=descriptor,
            target=target,
            params_hash=params_hash,
            result_status=raw.status,
            duration_ms=duration_ms,
            error_extras=_error_extras_for_audit(raw),
            require_audit=True,
        )
    except AuditCommitError:
        approval_request_id = raw.extras.get("approval_request_id")
        return result_audit_commit_failed(
            descriptor.op_id,
            duration_ms,
            approval_request_id=str(approval_request_id) if approval_request_id else None,
        )
    return raw.model_copy(update={"audit_id": receipt})


async def _audit_blocked_step_and_return(
    blocked_exc: PrincipalBlockedStepError,
    *,
    op_id: str,
    audit_id: uuid.UUID,
    operator: Operator,
    descriptor: EndpointDescriptor,
    target: Any,
    params: dict[str, Any],
    params_hash: str,
    started: float,
) -> OperationResult:
    """Write the audit row of an operation the block list stopped, and return its answer.

    The row has the status the caller gets: ``denied`` (403) with the code
    ``principal_blocked`` for a blocked login, ``error`` when the list cannot
    be read. The refusal is noted for the running operation, so a multi-step
    operation above this one stops with it too. A refusal of the send check
    is noted where it was refused; a check that raised
    :class:`~meho_backplane.auth.principal_block.PrincipalBlockUnavailableError`
    is noted here.
    """
    mark_step_refused(blocked_exc)
    refusal = refusal_for_blocked_step(op_id, blocked_exc)
    audited: OperationResult = await _audit_returned_result(
        refusal.model_copy(update={"duration_ms": _elapsed_ms(started)}),
        audit_id=audit_id,
        operator=operator,
        descriptor=descriptor,
        target=target,
        params=params,
        params_hash=params_hash,
        started=started,
    )
    return audited


async def _audit_error_and_return(
    result: OperationResult,
    *,
    audit_id: uuid.UUID,
    operator: Operator,
    descriptor: EndpointDescriptor,
    target: Any,
    params: dict[str, Any],
    params_hash: str,
    duration_ms: float,
    raw_payload: Any | None = None,
    redaction_manifest: list[dict[str, Any]] | None = None,
    redaction_policy_id: str | None = None,
    handle_metadata: dict[str, Any] | None = None,
    change_may_have_run: bool = False,
) -> OperationResult:
    """Write the ``result_status='error'`` audit row for a built result, then return it.

    #2680: inverts the legacy audit-then-build ordering. Every error arm now
    builds its structured :class:`OperationResult` **first** so the envelope
    is in scope for the audit write; this helper threads that envelope
    (:func:`_error_extras_for_audit`) into ``audit_safe`` ->
    ``write_audit_row`` -> ``_build_audit_payload`` so the durable DISPATCH
    row records the same ``error_code`` / ``http_status`` / ``upstream_message``
    detail the caller received, not merely ``result_status='error'``. The
    audited duration equals the returned result's duration because the arm
    passes the one ``duration_ms`` it built the result with. The broadcast
    frame is untouched (params-only) -- the envelope rides the audit row alone.

    *raw_payload* / *redaction_manifest* / *redaction_policy_id* are available
    to error arms that already hold connector-boundary redaction artefacts;
    pre-response error arms pass ``None``. Fail-open on the audit write is
    preserved: ``audit_safe`` swallows its own internal failures,
    so the never-raises contract holds and the built ``result`` is always
    returned.

    *handle_metadata* (#4223) is set by the composite terminal-error arm when
    the reducer put an oversized error envelope behind a result handle, so the
    audit row carries the ``handle_id`` the way a reduced success row does.

    #3864: when the row commits, the returned result carries its ``audit_id``,
    the same receipt the success path returns. So an approver, and the stored
    result of an approved run, can point at the row that records the failure.

    #4854: for an operation that sends a secret, the vendor's text is replaced
    first (:func:`~meho_backplane.operations._vendor_text.withhold_vendor_text`).
    Every error result passes here, so the caller's answer, the audit row and
    the stored approval result all hold the same text.

    #5031: then, for every operation, secrets are removed from the whole
    result (:func:`~meho_backplane.operations._vendor_text.redact_error_result`):
    secret-named fields and Tier-1 shapes in every string of ``error``,
    ``extras`` and ``result``. The target's own login secret is removed
    first (:func:`~meho_backplane.redaction.active_secrets.scrub_error_result`).
    """
    result = mark_when_a_step_is_unknown(result, audit_id)
    result = scrub_error_result(result, target)
    result = withhold_vendor_text(
        result,
        op_id=descriptor.op_id,
        tags=descriptor.tags,
        op_class=descriptor_op_class(descriptor),
    )
    result = redact_error_result(result)
    error_extras = _error_extras_for_audit(result)
    if change_may_have_run:
        # The target may have run the change: the audit row says so, with the
        # switch ``redirect_on_change_result`` off and on.
        error_extras = {**(error_extras or {}), "execution_outcome": UNCERTAIN_OUTCOME}
    receipt = await audit_safe(
        audit_id=audit_id,
        event_class=AuditEventClass.OPERATION_EXECUTION,
        operator=operator,
        descriptor=descriptor,
        target=target,
        params_hash=params_hash,
        result_status="error",
        duration_ms=duration_ms,
        raw_payload=raw_payload,
        redaction_manifest=redaction_manifest,
        redaction_policy_id=redaction_policy_id,
        handle_metadata=handle_metadata,
        error_extras=error_extras,
    )
    return with_audit_receipt(result, receipt)


def _uses_change_rule(connector_instance: Any) -> bool:
    """Whether the requests of *connector_instance* get the change rule of its client.

    A connector package that does not name its logins keeps the rule of a
    read for every request (``HttpConnector.uses_change_rule``), and so the
    resend rule that goes with it.
    """
    uses_change_rule = getattr(type(connector_instance), "uses_change_rule", None)
    return bool(uses_change_rule()) if callable(uses_change_rule) else True


def _change_may_have_run(http_exc: httpx.HTTPStatusError, descriptor: EndpointDescriptor) -> bool:
    """Whether an operation that may change the target ended on a redirect after it may have run.

    A 301, 302 or 303 after a change: the target may have run it. A 307 or
    308 asks for the same request at another address, so it gets no mark.
    """
    return (
        changes_target(descriptor.safety_level)
        and is_redirect_on_change(http_exc)
        and redirect_change_may_have_run(http_exc)
    )


async def _evict_connector_credentials(connector_instance: Connector | None, target: Any) -> None:
    """Evict *connector_instance*'s cached credentials for *target*, if it advertises the hook.

    #2396: the establish-time companion to the #2067 ``invalidate_session``
    seam. A family of connectors caches the credential bytes it reads from
    Vault *before* attempting the login (e.g. ``SddcManagerConnector`` writes
    ``_creds_cache`` ahead of ``POST /v1/tokens``); when that login is rejected
    the cached bytes are the rejected ones, and ``invalidate_session`` leaves
    them intact by design (a mid-session 401 means the *token* expired, not the
    credential). A plain restage into Vault never reaches that in-process
    cache, so every re-dispatch replayed the rejected bytes until a backplane
    restart. Popping the cache on the establish-auth failure means the next
    dispatch re-reads the store and the restage converges with no restart.

    Duck-typed (``getattr``) like ``invalidate_session`` so connectors that
    re-read credentials on each establish and cache no raw credential (nsx,
    vmware_rest) or hold no credential cache at all (ProfiledRestConnector)
    expose no hook and are simply skipped -- absence is harmless.

    Eviction is deliberately *not* followed by a one-shot re-dispatch here (as
    ``invalidate_session`` is in :func:`_retry_after_session_invalidation`): at
    establish-auth-failure time the restage has not happened yet, so an
    immediate retry would only replay the same rejected bytes. Convergence
    needs the operator's out-of-band restage between dispatches; a single
    failed attempt to prime the eviction is sufficient and loop-free.
    """
    evict = getattr(connector_instance, "invalidate_credentials", None)
    if callable(evict):
        await evict(target)


def _classify_http_status_error(
    *,
    http_exc: httpx.HTTPStatusError,
    op_id: str,
    connector_instance: Connector | None,
    target: Any,
    duration_ms: float,
    relogin: Literal["not_available", "reestablished"] = "not_available",
    changes_target: bool = False,
    op_sends_secret: bool = False,
) -> OperationResult:
    """Map an upstream ``HTTPStatusError`` to its structured ``OperationResult``.

    The pure status -> builder mapping with no audit and no retry side effects,
    so both the first-failure path (after a retry is exhausted or skipped) and
    a retry's *second*-attempt failure classify a status identically:

    * ``403`` -> :func:`result_connector_http_403` (#1649) -- the credential
      authenticated but lacks the op's required scope.
    * a redirect after a change (301, 302, 303, 307, 308), only with the
      switch ``redirect_on_change_result`` on ->
      :func:`result_connector_redirect_on_change`, worded by what the code
      means, and marked uncertain after a 301, 302 or 303 when the operation
      may change the target. The redirect address is left out when the
      operation sends a secret (*op_sends_secret*). With the switch off, the
      redirect gets the generic ``connector_error`` answer below.
    * ``410`` -> :func:`result_connector_http_410` -- the product version
      removed the API.
    * ``422`` -> :func:`result_connector_http_422` (#1649) -- the upstream
      parsed the request and rejected its content.
    * an auth-class status (``401`` / vRLI's ``440``, scoped by the connector's
      profile ``expiry_statuses`` or the typed-connector global) ->
      :func:`result_connector_auth_failed` (#1804).
    * every other status (404, 429, 5xx) -> the generic
      :func:`result_connector_error`.

    *relogin* (#2400) tells the auth-failed builder which stage produced the
    status so the cause + summary are truthful. The first-failure caller
    reaches this arm only when the connector has **no** ``invalidate_session``
    hook (``not_available`` -- no session stage happened); the retry caller
    reaches it after a re-login SUCCEEDED and the fresh session was still
    rejected (``reestablished``). Only the auth-class branch consumes it.
    """
    note_failed_call(http_exc)
    status_code = http_exc.response.status_code
    if is_redirect_on_change(http_exc) and get_settings().redirect_on_change_result:
        # MEHO did not follow a redirect after a change. With the switch on,
        # the answer says what the code means. With it off, the answer is the
        # generic one below for that status.
        redirected = result_connector_redirect_on_change(
            op_id, http_exc, duration_ms, withhold_address=op_sends_secret
        )
        if changes_target and redirect_change_may_have_run(http_exc):
            return with_uncertain_outcome(redirected)
        return redirected
    if status_code == 403:
        return result_connector_http_403(op_id, http_exc, duration_ms)
    if status_code == 410:
        return result_connector_http_410(op_id, http_exc, duration_ms)
    if status_code == 422:
        return result_connector_http_422(op_id, http_exc, duration_ms)
    if is_auth_failed_status(status_code, _profile_expiry_statuses(connector_instance)):
        return result_connector_auth_failed(
            op_id, http_exc, target, duration_ms, relogin=relogin, changes_target=changes_target
        )
    return result_connector_error(op_id, http_exc, duration_ms)


async def _handle_http_status_error(
    *,
    http_exc: httpx.HTTPStatusError,
    op_id: str,
    descriptor: EndpointDescriptor,
    connector_instance: Connector | None,
    operator: Operator,
    target: Any,
    params: dict[str, Any],
    params_hash: str,
    audit_id: uuid.UUID,
    started: float,
) -> Any | OperationResult:
    """Convert a dispatch ``HTTPStatusError`` to a result, recovering session expiry.

    G0.24-T4 (#1649): an upstream 403 or 422 carries actionable detail the
    generic ``connector_error`` arm would bury in ``extras.exception_message``
    (consumer feedback), because the shared
    ``HttpConnector`` adapter does no error mapping. 403 -> insufficient
    permission (authenticated but lacking the op's scope); 422 -> invalid
    payload (the upstream parsed the request and rejected its content).

    G0.26-T5 (#1804) extended the same arm to auth-class statuses: a ``401``
    (and vRLI's ``440``) carries an actionable auth/session-failure cause the
    generic ``connector_error`` likewise buried (the #1798 vRLI dispatch the
    operator saw as opaque ``connector_error (440)``).

    G0.29-T2 (#2067) makes the auth-class status *recoverable* here, the seam
    both the typed session connectors (vCenter 401, vRLI 440, nsx) and a
    future ``ProfiledRestConnector`` traverse: this is the only place a
    generic-ingested dispatch acts on an auth failure. When the status is
    auth-class **and** the connector advertises a duck-typed
    ``invalidate_session(target, *, rejected)`` hook, evict the cached session token and
    re-dispatch the *same* ingested request exactly once. A re-login that
    succeeds returns the raw payload up to the caller's success path, which
    runs the redact -> reduce -> audit sequence -- so a recovered call writes
    exactly one *success* audit row and no spurious error row (the error audit
    is deferred until a failure is actually returned). A second auth failure
    (re-login also failed) falls through to ``connector_auth_failed`` -- the
    credential is missing/invalid/expired in Vault, or the ``auth_model`` is
    wrong. The hook is duck-typed (``getattr``) rather than an ``isinstance``
    ladder so it satisfies the typed connectors and a future profiled one
    without coupling; a connector with no session state (stateless / Basic)
    exposes no hook and is never retried.

    A ``401`` / ``440`` means the upstream refused *that* request before
    executing it. It does not mean the handler sent no change before it: a
    typed handler or a multi-step operation may have sent a write first. So
    the repeat is gated by :func:`may_resend_after_session_end`, the same
    rule as the "session ended" hook below: only a ``safe`` operation, or an
    ingested one that sent one request outside a run after an approval.
    Otherwise the session is dropped and the caller gets
    ``connector_auth_failed`` (:func:`_session_ended_not_resent`). The
    recovery is gated strictly on the auth-class set; a 5xx / timeout --
    which may have executed -- is never retried (it classifies straight to
    ``connector_error`` with no invalidation).

    The whole conversion stays inside the caller's ``try`` (this coroutine is
    awaited from the ``except httpx.HTTPStatusError`` arm) and the retry's
    second attempt is itself classified rather than re-raised, so the
    dispatcher's never-raises contract holds on every path. Scoped to
    403 + 422 + the auth-class set; every other status (404, 429, 5xx)
    flattens to the unchanged generic ``connector_error`` shape.

    A connector may also say that a 4xx status outside the auth-class set
    means "the session ended" (``is_session_expired(response)``, see
    :mod:`~meho_backplane.operations._session_expired_hook`). MEHO then drops
    the kept session. It repeats the call once
    (:func:`_retry_after_expired_session_answer`) only when a repeat cannot
    send a change twice; otherwise it returns ``connector_auth_failed`` and
    does not send the operation again (:func:`_session_ended_not_resent`).
    """
    status_code = http_exc.response.status_code
    is_auth_failure = is_auth_failed_status(
        status_code, _profile_expiry_statuses(connector_instance)
    )
    invalidate_session = getattr(connector_instance, "invalidate_session", None)
    # A connector package that does not name its logins keeps the resend
    # rule of a read for every request (``HttpConnector.uses_change_rule``).
    change_rule = _uses_change_rule(connector_instance)
    redirect_on_change = change_rule and is_redirect_on_change(http_exc)
    if (
        redirect_on_change
        and callable(invalidate_session)
        and (is_auth_failure or session_expired_by_hook(connector_instance, http_exc.response))
    ):
        # The login ended, so the kept session is dropped. The change is not
        # sent again; the redirect result below tells the caller what happened.
        await invalidate_session(target, rejected=http_exc.request)
        mark_session_relogin(status_code, resent=False)
    if (
        callable(invalidate_session)
        and not redirect_on_change
        and (is_auth_failure or session_expired_by_hook(connector_instance, http_exc.response))
    ):
        # One rule for both paths: repeat only when it cannot send a change twice.
        if not may_resend_after_session_end(
            descriptor,
            connector_instance,
            http_exc.request,
            after_redirect=change_rule and bool(http_exc.response.history),
        ):
            return await _session_ended_not_resent(
                invalidate_session=invalidate_session,
                rejected_exc=http_exc,
                descriptor=descriptor,
                operator=operator,
                target=target,
                params=params,
                params_hash=params_hash,
                audit_id=audit_id,
                op_id=op_id,
                started=started,
            )
        if is_auth_failure:
            mark_session_relogin(status_code, resent=True)
            return await _retry_after_session_invalidation(
                invalidate_session=invalidate_session,
                rejected=http_exc.request,
                descriptor=descriptor,
                connector_instance=connector_instance,
                operator=operator,
                target=target,
                params=params,
                params_hash=params_hash,
                audit_id=audit_id,
                op_id=op_id,
                started=started,
            )
        return await _retry_after_expired_session_answer(
            invalidate_session=invalidate_session,
            rejected_exc=http_exc,
            descriptor=descriptor,
            connector_instance=connector_instance,
            operator=operator,
            target=target,
            params=params,
            params_hash=params_hash,
            audit_id=audit_id,
            op_id=op_id,
            started=started,
        )

    duration_ms = _elapsed_ms(started)
    return await _audit_error_and_return(
        _classify_http_status_error(
            http_exc=http_exc,
            op_id=op_id,
            connector_instance=connector_instance,
            target=target,
            duration_ms=duration_ms,
            changes_target=changes_target(descriptor.safety_level),
            op_sends_secret=sends_secret(descriptor.op_id, descriptor.tags),
        ),
        audit_id=audit_id,
        operator=operator,
        descriptor=descriptor,
        target=target,
        params=params,
        params_hash=params_hash,
        duration_ms=duration_ms,
        change_may_have_run=_change_may_have_run(http_exc, descriptor),
    )


async def _session_ended_not_resent(
    *,
    invalidate_session: Callable[..., Awaitable[None]],
    rejected_exc: httpx.HTTPStatusError,
    descriptor: EndpointDescriptor,
    operator: Operator,
    target: Any,
    params: dict[str, Any],
    params_hash: str,
    audit_id: uuid.UUID,
    op_id: str,
    started: float,
) -> OperationResult:
    """Drop the kept session after "the session ended", without a repeat.

    The operation may already have changed the product (a typed handler or a
    multi-step operation that sent a write before the refused request, or a
    call that ran after a person's approval). So MEHO does not send it again.
    The next call signs in again on a fresh session. The caller gets
    ``connector_auth_failed`` that says the change may or may not have been
    made.
    """
    await invalidate_session(target, rejected=rejected_exc.request)
    mark_session_relogin(rejected_exc.response.status_code, resent=False)
    duration_ms = _elapsed_ms(started)
    return await _audit_error_and_return(
        result_connector_auth_failed(
            op_id,
            session_ended_not_resent_error(rejected_exc, target),
            target,
            duration_ms,
            changes_target=changes_target(descriptor.safety_level),
        ),
        audit_id=audit_id,
        operator=operator,
        descriptor=descriptor,
        target=target,
        params=params,
        params_hash=params_hash,
        duration_ms=duration_ms,
    )


async def _connect_error_result(
    op_id: str,
    conn_exc: httpx.ConnectError,
    connector_instance: Connector | None,
    target: Any,
    duration_ms: float,
) -> OperationResult:
    """The answer for a ``ConnectError``, on the first try and after a new sign-in.

    A failed certificate check on another host (for example the sign-in
    host) names that host; one on the target's own host gives the target's
    TLS advice. Any other ``ConnectError`` is ``connector_error``.
    """
    # The connectors' shared ``HttpConnector._retryable`` already
    # retried this ConnectError on idempotent verbs, so by here the
    # retries are exhausted -- a TLS-verify failure is deterministic
    # and never resolves on replay.
    #
    # Narrowing: a TLS-verify failure surfaces as a ConnectError whose
    # ``__cause__`` is an ``ssl.SSLCertVerificationError`` (verified
    # against httpx 0.28.1: the transport raises ConnectError ``from``
    # the underlying ssl error). The ``CERTIFICATE_VERIFY_FAILED``
    # substring is a belt-and-suspenders fallback for the case the
    # cause chain is ever empty. A non-SSL ConnectError (DNS failure,
    # connection refused, connect timeout) matches neither and MUST
    # fall through to ``result_connector_error`` -- never mislabelled
    # as a TLS fault.
    is_tls_verify_failure = isinstance(conn_exc.__cause__, ssl.SSLCertVerificationError) or (
        "CERTIFICATE_VERIFY_FAILED" in str(conn_exc)
    )
    if not is_tls_verify_failure:
        return result_connector_error(op_id, conn_exc, duration_ms)
    note_failed_call(conn_exc)
    other_origin = other_host_of_failure(conn_exc, connector_instance, target)
    if other_origin is not None:
        return result_other_host_tls_verify_failed(op_id, conn_exc, other_origin, duration_ms)
    presented = (
        await probe_presented_leaf(
            getattr(target, "host", None) or "",
            getattr(target, "port", None),
            getattr(target, "tls_server_name", None),
        )
        if getattr(target, "tls_ca_pin", None)
        else None
    )
    return result_connector_tls_verify_failed(op_id, conn_exc, target, duration_ms, presented)


async def _retry_after_expired_session_answer(
    *,
    invalidate_session: Callable[..., Awaitable[None]],
    rejected_exc: httpx.HTTPStatusError,
    descriptor: EndpointDescriptor,
    connector_instance: Connector | None,
    operator: Operator,
    target: Any,
    params: dict[str, Any],
    params_hash: str,
    audit_id: uuid.UUID,
    op_id: str,
    started: float,
) -> Any | OperationResult:
    """Sign in again once, after the connector said an answer means "session ended".

    The connector's ``is_session_expired(response)`` method said yes for a
    4xx status outside the known set (a product that answers an ended
    session with 403, for example), and a repeat cannot send a change twice
    (:func:`may_resend_after_session_end`). Like
    :func:`_retry_after_session_invalidation`, this drops the kept login and
    repeats the call once. Differences:

    * It is never a loop. The repeated call is not asked again.
    * The audit row and the trace show that MEHO signed in again
      (:func:`mark_session_relogin`).
    * When the fresh sign-in is refused, the caller gets
      ``connector_auth_failed`` with the text "the product refused the
      sign-in" (wrong password or locked account), never "grant a
      permission". When the repeated call gets the same "session ended"
      answer, the text says the product took the new sign-in and still
      ended the session.

    Any other answer to the repeated call is classified as it would be on
    its own, so a real 403 still reads as "insufficient permission".
    """
    await invalidate_session(target, rejected=rejected_exc.request)
    mark_session_relogin(rejected_exc.response.status_code, resent=True)
    may_have_run = False
    try:
        # The change was sent once already, so the repeat follows no redirect.
        with change_sent_once_before():
            raw = await _run_source_kind_branch(
                descriptor=descriptor,
                connector_instance=connector_instance,
                operator=operator,
                target=target,
                params=params,
                audit_id=audit_id,
            )
    except PrincipalBlockedStepError as blocked_exc:
        # The person was blocked before the repeat: the same answer as on the
        # first try.
        return await _audit_blocked_step_and_return(
            blocked_exc,
            op_id=op_id,
            audit_id=audit_id,
            operator=operator,
            descriptor=descriptor,
            target=target,
            params=params,
            params_hash=params_hash,
            started=started,
        )
    except httpx.HTTPStatusError as retry_exc:
        duration_ms = _elapsed_ms(started)
        if session_expired_by_hook(connector_instance, retry_exc.response):
            note_failed_call(retry_exc)
            result = result_connector_auth_failed(
                op_id,
                same_answer_after_signin_error(retry_exc, target),
                target,
                duration_ms,
                relogin="reestablished",
            )
        else:
            may_have_run = _change_may_have_run(retry_exc, descriptor)
            result = _classify_http_status_error(
                http_exc=retry_exc,
                op_id=op_id,
                connector_instance=connector_instance,
                target=target,
                duration_ms=duration_ms,
                relogin="reestablished",
                changes_target=changes_target(descriptor.safety_level),
                op_sends_secret=sends_secret(descriptor.op_id, descriptor.tags),
            )
    except ConnectorAuthError as retry_exc:
        # The fresh sign-in was refused. Drop the kept credential too, so a
        # restage is read on the next call.
        await _evict_connector_credentials(connector_instance, target)
        result = result_connector_auth_failed(
            op_id,
            with_refused_signin_remediation(retry_exc),
            target,
            _elapsed_ms(started),
            relogin="attempted_failed",
        )
    except httpx.ConnectError as retry_exc:
        result = await _connect_error_result(
            op_id, retry_exc, connector_instance, target, _elapsed_ms(started)
        )
    except Exception as retry_exc:
        result = result_connector_error(op_id, retry_exc, _elapsed_ms(started))
    else:
        return await _audit_returned_result(
            raw,
            audit_id=audit_id,
            operator=operator,
            descriptor=descriptor,
            target=target,
            params=params,
            params_hash=params_hash,
            started=started,
        )
    return await _audit_error_and_return(
        result,
        audit_id=audit_id,
        operator=operator,
        descriptor=descriptor,
        target=target,
        params=params,
        params_hash=params_hash,
        duration_ms=_elapsed_ms(started),
        change_may_have_run=may_have_run,
    )


async def _retry_after_session_invalidation(
    *,
    invalidate_session: Callable[..., Awaitable[None]],
    rejected: httpx.Request,
    descriptor: EndpointDescriptor,
    connector_instance: Connector | None,
    operator: Operator,
    target: Any,
    params: dict[str, Any],
    params_hash: str,
    audit_id: uuid.UUID,
    op_id: str,
    started: float,
) -> Any | OperationResult:
    """Evict the cached session for *target* and re-dispatch the op once.

    Helper for :func:`_handle_http_status_error`'s G0.29-T2 (#2067) recovery
    seam. Invalidates the connector's cached session token (forcing the next
    transport call to re-login -- vCenter's modern->legacy ``/api/session``
    404 fallback re-runs because ``_establish_and_cache_session`` runs on the
    now-cold cache), then re-runs :func:`_run_source_kind_branch` with the
    same arguments. On success the raw payload flows back to the caller's
    success path (redact -> reduce -> audit) so no error audit row is written.

    The second attempt is wrapped so any exception it raises is converted to a
    structured result with the error audit row written *here* -- the retry is
    awaited outside the dispatcher's ``except`` ladder, so a re-raise would
    not be caught by the sibling arms and would breach the never-raises
    contract. ``HTTPStatusError`` is classified through the same status map as
    the first failure (a second auth failure => ``connector_auth_failed``;
    every other status => its usual shape); a ``ConnectError`` gets the same
    answer as on the first try (:func:`_connect_error_result`); any other
    exception (a loader ``RuntimeError`` from the re-login itself, ...)
    flattens to ``connector_error``.

    The hook gets the *rejected* request (#5033). A connector whose token is
    shared by several targets drops its cached token only when the rejected
    request sent it: a late ``401`` must not drop the new token another call
    just logged in for.
    """
    await invalidate_session(target, rejected=rejected)
    try:
        # The change was sent once already, so the repeat follows no redirect.
        with change_sent_once_before():
            raw = await _run_source_kind_branch(
                descriptor=descriptor,
                connector_instance=connector_instance,
                operator=operator,
                target=target,
                params=params,
                audit_id=audit_id,
            )
    except PrincipalBlockedStepError as blocked_exc:
        # The person was blocked before the repeat: the same answer as on the
        # first try.
        return await _audit_blocked_step_and_return(
            blocked_exc,
            op_id=op_id,
            audit_id=audit_id,
            operator=operator,
            descriptor=descriptor,
            target=target,
            params=params,
            params_hash=params_hash,
            started=started,
        )
    except httpx.HTTPStatusError as retry_exc:
        duration_ms = _elapsed_ms(started)
        # #2400: the re-login SUCCEEDED (invalidate_session ran, the re-dispatch
        # re-established a fresh session) yet the fresh session was still
        # rejected -- ``reestablished`` stamps ``session_dispatch_<s>_after_relogin``.
        return await _audit_error_and_return(
            _classify_http_status_error(
                http_exc=retry_exc,
                op_id=op_id,
                connector_instance=connector_instance,
                target=target,
                duration_ms=duration_ms,
                relogin="reestablished",
                changes_target=changes_target(descriptor.safety_level),
                op_sends_secret=sends_secret(descriptor.op_id, descriptor.tags),
            ),
            audit_id=audit_id,
            operator=operator,
            descriptor=descriptor,
            target=target,
            params=params,
            params_hash=params_hash,
            duration_ms=duration_ms,
            change_may_have_run=_change_may_have_run(retry_exc, descriptor),
        )
    except ConnectorAuthError as retry_exc:
        # #2329 convergence with #2067: the one-shot re-dispatch forces a
        # cold-cache re-establish; if that re-login is itself rejected with a
        # 401/403, the establish site raises ``ConnectorAuthError``. Classify
        # it to the same ``connector_auth_failed`` code the first-failure path
        # uses rather than flattening to ``connector_error`` in the generic
        # arm below -- so a stale credential surfaced via mid-session recovery
        # reads identically to one surfaced at first establish.
        #
        # #2396: the cold-cache re-establish re-read Vault yet was still
        # rejected -- the cached credential is stale. Evict it (in addition to
        # the session token ``invalidate_session`` already dropped) so the next
        # dispatch after a restage re-reads the store without a restart.
        await _evict_connector_credentials(connector_instance, target)
        duration_ms = _elapsed_ms(started)
        # #2400: the forced re-login POST was itself rejected -- an establish
        # failure (``session_establish_<s>``), narrowed by ``attempted_failed``
        # to the "re-login after a mid-session expiry" sub-case in the summary.
        return await _audit_error_and_return(
            result_connector_auth_failed(
                op_id, retry_exc, target, duration_ms, relogin="attempted_failed"
            ),
            audit_id=audit_id,
            operator=operator,
            descriptor=descriptor,
            target=target,
            params=params,
            params_hash=params_hash,
            duration_ms=duration_ms,
        )
    except httpx.ConnectError as retry_exc:
        duration_ms = _elapsed_ms(started)
        return await _audit_error_and_return(
            await _connect_error_result(op_id, retry_exc, connector_instance, target, duration_ms),
            audit_id=audit_id,
            operator=operator,
            descriptor=descriptor,
            target=target,
            params=params,
            params_hash=params_hash,
            duration_ms=duration_ms,
        )
    except Exception as retry_exc:
        duration_ms = _elapsed_ms(started)
        return await _audit_error_and_return(
            result_connector_error(op_id, retry_exc, duration_ms),
            audit_id=audit_id,
            operator=operator,
            descriptor=descriptor,
            target=target,
            params=params,
            params_hash=params_hash,
            duration_ms=duration_ms,
        )
    else:
        return await _audit_returned_result(
            raw,
            audit_id=audit_id,
            operator=operator,
            descriptor=descriptor,
            target=target,
            params=params,
            params_hash=params_hash,
            started=started,
        )


def _apply_redaction_middleware(
    *,
    raw: Any,
    connector_id: str,
    operator: Operator,
    op_id: str,
    op_class: str,
) -> RedactionMiddlewareResult | OperationResult:
    """Wrap :func:`apply_connector_boundary_redaction` with error capture.

    The middleware is pure-Python regex over a Pydantic-validated
    policy; it can fail only on (a) the lazy default-policy YAML
    load (e.g. a packaging accident drops ``default.yaml``) or
    (b) an unforeseen Python-level exception inside the engine.
    The dispatcher must convert either to a structured
    ``connector_error`` :class:`OperationResult` rather than letting
    the exception bubble -- the never-raises contract is the only
    reason "store raw → redact → reduce" is safe at runtime. If we
    raised instead, the caller would see a 500 with **no audit
    record of the raw response**, defeating the trust-boundary
    discipline this middleware exists to enforce.

    The ``tenant`` label passes through as the operator's tenant id
    in string form (the resolver compares against the policy
    schema's ``Annotated[str | None]`` field). ``None`` tenant id
    (the chassis-era audit shape) flows through as ``None`` so the
    resolver only matches a non-tenant-scoped override.

    For a ``credential_mint`` op (an op whose answer holds a new
    credential, such as a Vault SecretID or a Harbor robot secret) the
    ``raw`` copy that goes to the audit row gets the secret-named values
    replaced (:func:`scrub_secret_named_values`). What the caller sees is
    built later, by the default view (:func:`_protect_secret_values`).
    """
    tenant = str(operator.tenant_id) if operator.tenant_id is not None else None
    try:
        redaction = apply_connector_boundary_redaction(
            raw,
            connector_id=connector_id,
            tenant=tenant,
            op=op_id,
        )
    except Exception as exc:
        return result_connector_error(op_id, exc, 0.0)
    if op_class != "credential_mint":
        return redaction
    # The audit row's raw copy of an op that makes a new credential keeps
    # only the other fields.
    audit_raw, _ = scrub_secret_named_values(redaction.raw)
    return redaction.model_copy(update={"raw": audit_raw})


def _handle_metadata_for_audit(handle: ResultHandle | None) -> dict[str, Any] | None:
    """Build the audit-payload hoist dict for a reducer's ``ResultHandle``.

    G0.15-T8 (#1219). Returns the ``handle_id`` (canonical UUID string),
    ``total_rows`` (int), and ``sample_rows_returned`` (int) the audit
    writer hoists into ``audit_log.payload``. ``None`` when the reducer
    did not materialize -- a pass-through reduce leaves the audit row's
    handle keys absent, which is the right signal for downstream
    consumers (audit-replay G8.2, the audit-query API) that "the
    operator/agent saw the full payload inline; no handle was minted".

    Pulled into a dispatcher helper rather than the reducer so the
    reducer stays decoupled from the audit-write contract (the
    :class:`~meho_backplane.operations.reducer.Reducer` Protocol does
    not surface audit metadata, and the dispatcher already owns the
    redact-reduce-audit ordering).
    """
    if handle is None:
        return None
    sample_count = len(handle.sample_rows) if handle.sample_rows is not None else 0
    return {
        "handle_id": str(handle.handle_id),
        "total_rows": handle.total_rows,
        "sample_rows_returned": sample_count,
    }


def _pagination_hint_from_descriptor(descriptor: EndpointDescriptor) -> dict[str, Any] | None:
    """Extract ``pagination_hint`` from a descriptor's ``llm_instructions``.

    G0.15-T8 (#1219). Connectors that ship pagination-aware ops attach
    a :class:`~meho_backplane.connectors.schemas.PaginationHint`-shaped
    dict under ``llm_instructions.pagination_hint``; the reducer reads
    it via the dispatcher-supplied context to build the
    ``fetch_more.native_pagination`` envelope. Returning a plain dict
    (rather than the validated :class:`PaginationHint`) keeps this
    layer free of a Pydantic-import dependency on the connectors
    schema; the reducer validates at consumption time.

    ``None`` outcomes (op didn't register a hint, ``llm_instructions``
    itself is ``None``, or the slot's value is not a dict) all flow
    to the reducer as "no hint" -- the reducer emits the unavailable
    branch with a curated rationale.
    """
    instructions = descriptor.llm_instructions
    if not isinstance(instructions, dict):
        return None
    raw = instructions.get("pagination_hint")
    if isinstance(raw, dict):
        return raw
    return None


def _result_ordering_from_descriptor(descriptor: EndpointDescriptor) -> dict[str, Any] | None:
    """Extract ``result_ordering`` from a descriptor's ``llm_instructions``.

    G0.19-T1 (#1479). Connectors whose op returns a chronologically-ordered
    collection (``k8s.logs`` emits oldest-first log lines) attach
    ``{"sample": "tail"}`` under ``llm_instructions.result_ordering``; the
    reducer reads it via the dispatcher-supplied context and samples the
    *most-recent* rows for the inline preview instead of the oldest. Mirrors
    :func:`_pagination_hint_from_descriptor` exactly -- a plain dict is
    returned (not a validated model) so this layer stays free of a
    connectors-schema import; the reducer interprets it.

    ``None`` outcomes (op didn't register the hint, ``llm_instructions`` is
    ``None``, or the slot's value is not a dict) all flow to the reducer as
    "no ordering hint" -- it keeps the head-first default.
    """
    instructions = descriptor.llm_instructions
    if not isinstance(instructions, dict):
        return None
    raw = instructions.get("result_ordering")
    if isinstance(raw, dict):
        return raw
    return None


def _result_scalars_from_descriptor(descriptor: EndpointDescriptor) -> dict[str, Any] | None:
    """Extract ``result_scalars`` from a descriptor's ``llm_instructions``.

    #3084. Connectors whose op returns a dict carrying poll-relevant scalars
    next to the collection that reduces (the VCF Installer's ``Validation``:
    ``id`` / ``executionStatus`` / ``resultStatus`` beside
    ``validationChecks[]``) attach ``{"keys": [...]}`` under
    ``llm_instructions.result_scalars``; the reducer reads it via the
    dispatcher-supplied context and copies the listed scalar values into the
    inline summary so the reduction never swallows the id the caller must
    feed to the next call. Mirrors :func:`_result_ordering_from_descriptor`
    exactly -- a plain dict is returned (not a validated model) so this
    layer stays free of a connectors-schema import; the reducer interprets
    it.

    ``None`` outcomes (op didn't register the hint, ``llm_instructions`` is
    ``None``, or the slot's value is not a dict) all flow to the reducer as
    "no hint" -- the summary keeps its reduction-bookkeeping-only shape.
    """
    instructions = descriptor.llm_instructions
    if not isinstance(instructions, dict):
        return None
    raw = instructions.get("result_scalars")
    if isinstance(raw, dict):
        return raw
    return None


def _result_objects_from_descriptor(descriptor: EndpointDescriptor) -> dict[str, Any] | None:
    """Extract a bounded ``result_objects`` projection from an operation.

    Connectors use ``{"objects": {"leaf": ["subject", "san"]}}`` when a
    collection reduction needs to keep selected fields from a top-level object
    inline. The reducer validates and bounds the projection; this layer only
    keeps descriptor access out of the reducer, mirroring ``result_scalars``.
    """
    instructions = descriptor.llm_instructions
    if not isinstance(instructions, dict):
        return None
    raw = instructions.get("result_objects")
    if isinstance(raw, dict):
        return raw
    return None


def _result_digest_from_descriptor(descriptor: EndpointDescriptor) -> dict[str, Any] | None:
    """Extract ``result_digest`` from a descriptor's ``llm_instructions``.

    #3122. Connectors whose op returns a dict-of-arrays with one dominant
    collection that must reduce even though a sibling array is present (the VCF
    Installer's ``SddcTask``: ``sddcSubTasks[]`` beside a populated
    ``milestones[]``) attach ``{"collection": ..., "status_field": ...,
    "active_states": [...], "failed_states": [...]}`` under
    ``llm_instructions.result_digest``; the reducer reads it via the
    dispatcher-supplied context to (1) reduce the named array instead of hitting
    the multi-list detail-object exemption and (2) write a per-state count /
    active-names / failed-rows digest inline. Mirrors
    :func:`_result_scalars_from_descriptor` exactly — a plain dict is returned
    (not a validated model) so this layer stays free of a connectors-schema
    import; the reducer validates it.

    ``None`` outcomes (op didn't register the hint, ``llm_instructions`` is
    ``None``, or the slot's value is not a dict) all flow to the reducer as
    "no hint" — it detects the collection heuristically and writes no digest.
    """
    instructions = descriptor.llm_instructions
    if not isinstance(instructions, dict):
        return None
    raw = instructions.get("result_digest")
    if isinstance(raw, dict):
        return raw
    return None


def _result_document_from_descriptor(descriptor: EndpointDescriptor) -> dict[str, Any] | None:
    """Extract ``result_document`` from a descriptor's ``llm_instructions``.

    An op whose whole result other operations load by its handle (the
    migration inventory reads) attaches ``{"always": true}`` under
    ``llm_instructions.result_document``; the reducer then keeps the payload
    as a document record whatever its size. A plain dict is returned, as for
    the other hints; the reducer validates it. ``None`` when the op did not
    register the hint.
    """
    instructions = descriptor.llm_instructions
    if not isinstance(instructions, dict):
        return None
    raw = instructions.get("result_document")
    if isinstance(raw, dict):
        return raw
    return None


def _result_handle_from_descriptor(descriptor: EndpointDescriptor) -> dict[str, Any] | None:
    """Extract ``result_handle`` from a descriptor's ``llm_instructions`` (#5143).

    An op whose result other operations take by its handle registers
    ``{"always": true}``; the reducer then stores even a small result and
    returns a handle next to it. A plain dict is returned, as for the other
    hints; the reducer checks it. ``None`` when the op did not register it.
    """
    instructions = descriptor.llm_instructions
    if not isinstance(instructions, dict):
        return None
    raw = instructions.get("result_handle")
    if isinstance(raw, dict):
        return raw
    return None


async def _unavailable_delivery_result(
    *,
    op_id: str,
    descriptor: EndpointDescriptor,
    operator: Operator,
    target: Any,
    params: dict[str, Any],
    params_hash: str,
    audit_id: uuid.UUID,
    duration_ms: float,
    raw_payload: Any | None,
    redaction_manifest: list[dict[str, Any]] | None,
    redaction_policy_id: str | None,
) -> OperationResult:
    """Record a completed handler whose response could not be shaped.

    The handler already returned successfully. A reducer failure must not invite a
    retry, particularly for a mutation, so the result says ``retry=False``. The
    audit row must commit; when it does not, the caller gets
    :func:`result_audit_commit_failed` instead of ``status="ok"``.
    """
    try:
        receipt = await audit_safe(
            audit_id=audit_id,
            event_class=AuditEventClass.OPERATION_EXECUTION,
            operator=operator,
            descriptor=descriptor,
            target=target,
            params_hash=params_hash,
            result_status="ok",
            duration_ms=duration_ms,
            raw_payload=raw_payload,
            redaction_manifest=redaction_manifest,
            redaction_policy_id=redaction_policy_id,
            require_audit=True,
        )
    except AuditCommitError:
        return result_audit_commit_failed(op_id, duration_ms)
    return OperationResult(
        status="ok",
        op_id=op_id,
        duration_ms=duration_ms,
        audit_id=receipt,
        delivery="unavailable",
        extras={
            "retry": False,
            "remediation": (
                "Operation already executed; inspect its audit record when an audit_id is present, "
                "or inspect operation status. Do not re-invoke it."
            ),
        },
    )


async def _reduce_or_error(
    *,
    op_id: str,
    descriptor: EndpointDescriptor,
    operator: Operator,
    target: Any,
    params: dict[str, Any],
    params_hash: str,
    audit_id: uuid.UUID,
    raw: Any,
    started: float,
    raw_payload_for_audit: Any | None = None,
    redaction_manifest_for_audit: list[dict[str, Any]] | None = None,
    redaction_policy_id: str | None = None,
) -> tuple[Any, ResultHandle | None] | OperationResult:
    """Run the reducer; return ``(summary, handle)`` or completed-delivery state.

    The dispatcher's module docstring contracts "never raises". The
    :class:`~meho_backplane.operations.reducer.PassThroughReducer` shim can't
    raise, but the production
    :class:`~meho_backplane.operations.jsonflux_reducer.JsonFluxReducer`
    (and other swappable reducers — DuckDB materialization, future MinIO/S3
    I/O, schema validation) can. Any reducer exception is
    converted into an ``ok`` result with unavailable delivery because the handler
    already completed. The audit row keeps the governed diagnostics while the caller
    receives only stable remediation, never exception text.

    *raw_payload_for_audit* / *redaction_manifest_for_audit* /
    *redaction_policy_id* carry the connector-boundary redaction
    artefacts through to the error-path audit row (G11.4-T2 #1071):
    even when the reducer fails, the audit trail still records the
    raw payload + manifest from the (successful) redaction step so
    a debugger has the same pre-redaction evidence available as on
    the success path.
    """
    reducer_context = _build_reducer_context(
        op_id=op_id,
        descriptor=descriptor,
        operator=operator,
        target=target,
        audit_id=audit_id,
    )
    # #4117: the sensor runner asks for the full redacted payload beside the
    # shortened result. Filled before the reduce so a reducer failure still
    # leaves the capture usable; every other caller leaves the var unset.
    capture = full_result_capture_var.get()
    if capture is not None:
        capture.payload = raw
        capture.captured = True
    try:
        return await _DEFAULT_REDUCER.reduce(
            raw,
            descriptor.response_schema,
            reducer_context,
        )
    except Exception as exc:
        _log.warning(
            "result_delivery_unavailable",
            op_id=op_id,
            audit_id=str(audit_id),
            exception_class=type(exc).__name__,
        )
        return await _unavailable_delivery_result(
            op_id=op_id,
            descriptor=descriptor,
            operator=operator,
            target=target,
            params=params,
            params_hash=params_hash,
            audit_id=audit_id,
            duration_ms=_elapsed_ms(started),
            raw_payload=raw_payload_for_audit,
            redaction_manifest=redaction_manifest_for_audit,
            redaction_policy_id=redaction_policy_id,
        )


def _build_reducer_context(
    *,
    op_id: str,
    descriptor: EndpointDescriptor,
    operator: Operator,
    target: Any,
    audit_id: uuid.UUID,
) -> dict[str, Any]:
    """The per-dispatch context dict handed to the result reducer.

    Shared by the success path (:func:`_reduce_or_error`) and the composite
    terminal-error arm (:func:`_reduce_and_audit_composite_error`, #4223) so
    both reduce under the same owner, tenant and author hints.
    """
    reducer_context: dict[str, Any] = {
        "op_id": op_id,
        # #3548: an approval resume runs under the approver but binds the
        # parking principal as the handle owner, so the parker can read it.
        "operator_sub": handle_owner_sub_var.get() or operator.sub,
        "audit_id": str(audit_id),
        "source_kind": descriptor.source_kind,
        # The class of the row that runs. The reducer reads it to decide whether
        # the answer may hold a secret (``jsonflux_reducer._is_credential_class``).
        "op_class": descriptor_op_class(descriptor),
    }
    # A reveal's answer holds secret values: the reducer keeps no copy of it. So
    # does the answer of an ingested operation whose row stores
    # ``credential_mint`` (a connector floor set it): it holds a new credential.
    if (
        reveal_secret_var.get() is True
        or getattr(descriptor, "op_class", None) == "credential_mint"
    ):
        reducer_context[SECRET_REVEAL_CONTEXT_KEY] = True
    # G0.20-T7 (#1507): carry the operator's tenant id so the reducer can
    # spill the full materialized set into the tenant-scoped
    # :class:`~meho_backplane.connectors.result_handle_store.ResultHandleStore`
    # keyed by ``(tenant_id, handle_id)``. ``None`` only on operators
    # without a tenant (never on a real dispatch); the reducer then skips
    # the spill and the handle's drill-in surface stays unavailable.
    if operator.tenant_id is not None:
        reducer_context["tenant_id"] = str(operator.tenant_id)
    target_id = getattr(target, "id", None)
    if target_id is not None:
        reducer_context["target_id"] = str(target_id)
    # G0.15-T8 (#1219): forward the op's pagination hint (when the
    # connector author registered one via ``llm_instructions``) into
    # the reducer context so :class:`JsonFluxReducer` can emit the
    # ``fetch_more.native_pagination`` envelope verbatim. ``None`` on
    # ops without a hint -- the reducer falls back to
    # ``available=False`` with a curated rationale. Pulled here (vs.
    # in the reducer) so the reducer stays decoupled from
    # :class:`EndpointDescriptor`'s shape.
    pagination_hint = _pagination_hint_from_descriptor(descriptor)
    if pagination_hint is not None:
        reducer_context["pagination_hint"] = pagination_hint
    # G0.19-T1 (#1479): forward the op's result-ordering hint (when the
    # connector author registered one via ``llm_instructions``) so the
    # reducer samples the *most-recent* rows of a chronologically-ordered
    # collection (``k8s.logs``) instead of the oldest. ``None`` on ops
    # without a hint -- the reducer keeps the head-first default. Pulled
    # here (vs. in the reducer) for the same decoupling reason as the
    # pagination hint: the reducer stays free of :class:`EndpointDescriptor`.
    result_ordering = _result_ordering_from_descriptor(descriptor)
    if result_ordering is not None:
        reducer_context["result_ordering"] = result_ordering
    # #3084: forward the op's preserved-scalar hint (when the connector
    # author registered one via ``llm_instructions``) so the reducer copies
    # the listed scalar siblings (a validation/task id, execution status)
    # into the inline summary instead of swallowing them with the rest of
    # the dict envelope. ``None`` on ops without a hint -- the reducer then
    # applies its bounded default scalar rule (#3633), except for
    # credential-class ops, which keep only the bookkeeping. Pulled here (vs. in the reducer)
    # for the same decoupling reason as the two hints above.
    result_scalars = _result_scalars_from_descriptor(descriptor)
    if result_scalars is not None:
        reducer_context["result_scalars"] = result_scalars
    result_objects = _result_objects_from_descriptor(descriptor)
    if result_objects is not None:
        reducer_context["result_objects"] = result_objects
    # #3122: forward the op's row-digest hint (when the connector author
    # registered one via ``llm_instructions``) so the reducer reduces the
    # named collection even in the presence of a sibling array and writes the
    # per-state counts / in-progress names / failed-rows digest inline.
    # ``None`` on ops without a hint -- the reducer detects the collection
    # heuristically and writes no digest. Pulled here (vs. in the reducer) for
    # the same decoupling reason as the three hints above.
    result_digest = _result_digest_from_descriptor(descriptor)
    if result_digest is not None:
        reducer_context["result_digest"] = result_digest
    result_document = _result_document_from_descriptor(descriptor)
    if result_document is not None:
        reducer_context["result_document"] = result_document
    result_handle = _result_handle_from_descriptor(descriptor)
    if result_handle is not None:
        reducer_context["result_handle"] = result_handle
    # The fields a connector keeps in every shortened answer. They do not come
    # from ``llm_instructions``: an admin can edit those, and the operation
    # detail shows them.
    kept = required_fields(descriptor.product)
    if kept:
        reducer_context[REQUIRED_FIELDS_CONTEXT_KEY] = kept
    return reducer_context


def _identifier_default_effect(
    *,
    op_id: str,
    connector_id: str,
    target: Any,
) -> dict[str, Any]:
    """Build the identifier-only ``proposed_effect`` default.

    Mirrors the default
    :func:`~meho_backplane.operations.approval_queue.create_pending_request`
    constructs when no preview is supplied, so a permission-preflight-only
    park — and a failed-preview park (#1628) — keeps the op identity on
    the row (``{op_id, connector_id, target_id}``) and merely appends the
    preflight banner / unavailability marker to it.
    """
    effect: dict[str, Any] = {"op_id": op_id, "connector_id": connector_id}
    raw_tid = getattr(target, "id", None) if target is not None else None
    if isinstance(raw_tid, uuid.UUID):
        effect["target_id"] = str(raw_tid)
    return effect


async def _build_proposed_effect(
    *,
    op_id: str,
    connector_id: str,
    descriptor: EndpointDescriptor,
    operator: Operator,
    target: Any,
    params: dict[str, Any],
) -> dict[str, Any] | None:
    """Resolve the connector + run the op's preview builder and permission preflight.

    G11.7 follow-up (#1437) + G0.20-T4 (#1504). Resolves the connector
    instance the same way the execute path does (so a ``k8s.apply``
    preview hits the same target the real apply would), assembles a
    :class:`PreviewContext`, and runs two independent, opt-in hooks:

    * :func:`build_proposed_effect` -- the side-effect-free *preview* of
      what the write would do. Suppressed for credential-class ops (the
      durable row must not echo secret material), so most Vault/k8s
      secret writes get ``None`` here.
    * :func:`build_permission_preflight` -- the park-time *permission
      check* (``vault.kv.put`` etc. probe ``sys/capabilities-self``).
      Returns only capability names -- no secret value -- so it runs even
      for credential-class ops and is merged under the
      ``"permission_preflight"`` key.

    Always returns a dict on the normal path with **one uniform envelope
    schema per connector** (#2681): the op-identity fields (``op_id`` /
    ``connector_id`` / ``target_id``) and ``op_class`` are stamped onto
    whatever base the preview hook produced — a computed
    ``{op_class, preview}``, the generic ``{op_class, params_echo}``, the
    ``preview_unavailable`` fail-soft marker, or the empty base when the op
    declined — so the field-set no longer swings with the per-op preview
    outcome (previously the identifier fields rode only the declines/raises
    paths, e.g. an ``app.delete`` parked against a nonexistent app carried
    them while one against a live app did not). The bespoke ``preview`` XOR
    generic ``params_echo`` content key legitimately still varies and is not
    unified. Onto that base it also stamps the catalog
    ``descriptor.safety_level`` (#1855) so *every* parked op carries its
    severity (``safe`` / ``caution`` / ``dangerous``) — a ``dangerous``
    op and a ``caution`` op are distinguishable on the reviewer-facing
    row even when neither registers a preview builder. The severity is
    read straight off the descriptor, never recomputed.

    When only the preflight fired, its result rides alongside the uniform
    identity fields so the reviewer still sees the denial banner. A
    *failed* preview (the hook's ``preview_unavailable`` marker, #1628)
    keeps the op identity and additionally surfaces that the blast radius
    could not be resolved, instead of a bare identifier default
    indistinguishable from a small action. The ``op_class`` / ``preview`` /
    fail-soft-marker envelope built by :func:`build_proposed_effect` itself
    is unchanged; the identity fields and ``safety_level`` are layered on
    here (``setdefault``, so a value the hook already supplied always wins).

    Returns ``None`` only when connector resolution / hook execution
    raises: those faults degrade to "no preview" (the caller stores its
    own identifier-only default) so the park always proceeds.
    """
    try:
        connector_instance, resolution_error, _ = await _resolve_connector_instance(
            descriptor, target
        )
        if resolution_error is not None:
            connector_instance = None
        ctx = PreviewContext(
            descriptor=descriptor,
            connector_instance=connector_instance,
            operator=operator,
            target=target,
            params=params,
            connector_id=connector_id,
        )
        preview = await build_proposed_effect(ctx)
        preflight = await build_permission_preflight(ctx)
        # Whatever the preview hook produced becomes the starting base: a
        # computed ``{op_class, preview}``, the generic ``{op_class,
        # params_echo}`` default, a ``{op_class, preview_unavailable,
        # preview_error}`` fail-soft marker, or ``None`` when the op
        # declined / is a suppressed credential-class write. The uniform
        # op-identity + metadata fields are stamped on below.
        base = dict(preview) if preview is not None else {}
        if preflight is not None:
            base["permission_preflight"] = preflight
            # #2331: promote a will-be-denied preflight to a named,
            # top-level warning on the envelope so the approval surface can
            # render a "this write may not land" banner without reaching
            # into the ``permission_preflight`` sub-dict. Since #3542 the
            # park seams refuse such a park (``_preflight_denied_refusal``),
            # so the warning only shows on rows parked before that change.
            if preflight.get("will_be_denied") is True:
                base["write_capability_warning"] = "connector_identity_may_lack_write"
        # The realm a Keycloak target works on, so the reviewer sees it
        # in the first lines of the card.
        realm_of_target = target_managed_realm(target)
        if realm_of_target is not None:
            base["target_realm"] = realm_of_target
        # A setting of the target that is allowed but risky, for example a
        # Keycloak target that manages MEHO's own sign-in realm. A write that
        # creates or changes a target gives its own lines, from the target as
        # it will be after the write.
        risky_settings = [*target_warnings(target), *await build_card_warnings(ctx)]
        if risky_settings:
            base["target_warnings"] = risky_settings
        # Stamp the reviewer-facing preview provenance onto every parked
        # op's envelope (#2332). ``preview_populated`` lets a caller
        # programmatically refuse to auto-approve an op-identity-only
        # (blind) request; ``preview_reason`` names WHY a sparse preview is
        # sparse — a deliberately-redacted credential write vs a connector
        # that never populated one — so the approval surface can style the
        # blind case as elevated-risk. Read from the value
        # :func:`build_proposed_effect` produced (``preview``), BEFORE the
        # identifier fields are merged below, so an identifier-only
        # (declined) envelope is classified not-populated rather than
        # mislabelled by the merged ``op_id``.
        preview_populated, preview_reason = describe_preview_provenance(
            preview, op_id=op_id, stored_op_class=descriptor_op_class(descriptor)
        )
        base["preview_populated"] = preview_populated
        if preview_reason is not None:
            base["preview_reason"] = preview_reason
        # Uniform op-identity + metadata envelope (#2681). The identifier
        # fields (``op_id`` / ``connector_id`` / ``target_id``) and
        # ``op_class`` are stamped onto EVERY parked envelope — builder
        # success, generic params-echo, decline-to-identifier, or fail-soft
        # marker — so a consumer reads one schema per connector regardless of
        # the per-op preview outcome (runtime state, e.g. whether a delete's
        # target app exists, no longer swings the field-set). Before this,
        # the identifier fields leaked onto only the declines/raises paths.
        # ``setdefault`` never overrides a value the preview hook already
        # supplied (its own ``op_class``, or an identifier a builder chose to
        # echo). The bespoke/generic content key (``preview`` XOR
        # ``params_echo``) legitimately still varies and is NOT unified.
        for _key, _value in _identifier_default_effect(
            op_id=op_id, connector_id=connector_id, target=target
        ).items():
            base.setdefault(_key, _value)
        base.setdefault("op_class", descriptor_op_class(descriptor))
        # Promote the catalog severity onto every parked op's envelope
        # (#1855). ``safety_level`` is op-identity metadata read straight
        # off the descriptor -- not recomputed -- so a parked ``dangerous``
        # op (e.g. ``keycloak.realm.create``) and a ``caution`` op (e.g.
        # ``k8s.namespace.create``) produce severity-distinguishable
        # approval rows even when neither registers a preview builder.
        # Stamped here (rather than in the per-op preview hook) so it
        # rides the identifier-only default too, keeping the
        # ``op_class`` / ``preview`` / fail-soft-marker envelope built by
        # :func:`build_proposed_effect` itself unchanged.
        base["safety_level"] = descriptor.safety_level
        # #3980: a person's ``caution`` call that waits only because it came
        # with a token says so on the request. The same person may then
        # approve it with a click in the web interface. Not in the re-run of
        # an approved call: *operator* then runs the re-run, and the request
        # belongs to the caller who started the run.
        from meho_backplane.operations.approval_queue import resume_requester_var

        if resume_requester_var.get() is None and waits_only_for_token_call(operator, descriptor):
            base["waits_because"] = TOKEN_CALL_WAIT
        # The approval card says in one line why a credential call waits.
        if descriptor_credential_waits(descriptor):
            base["credential_wait"] = descriptor_credential_card_line(descriptor)
        # #3197: promote a destructive op's blast-radius block (object
        # identity, enumerated child objects, irreversibility class) from the
        # builder's ``preview`` sub-dict to the top level of the envelope, so
        # the mandatory-block gate in :func:`_handle_needs_approval` and the
        # console modal read it without reaching into ``preview``. Mirrors the
        # top-level stamping of ``safety_level`` / ``op_class`` above;
        # ``setdefault`` never overrides a block a builder chose to place at
        # the top level itself. A non-destructive op simply never populates it.
        preview_body = base.get("preview")
        if isinstance(preview_body, dict) and preview_body.get(BLAST_RADIUS_KEY) is not None:
            base.setdefault(BLAST_RADIUS_KEY, preview_body[BLAST_RADIUS_KEY])
        return base
    except Exception:
        import structlog as _structlog

        _structlog.get_logger(__name__).warning(
            "proposed_effect_resolution_failed",
            op_id=op_id,
            operator_sub=operator.sub,
            exc_info=True,
        )
        return None


def _preview_failed_effect(
    *,
    op_id: str,
    connector_id: str,
    descriptor: EndpointDescriptor,
    target: Any,
) -> dict[str, Any]:
    """The ``proposed_effect`` of a request whose preview build raised.

    Keeps the op identity and the risk level and class from the catalog,
    so the approval rules read the operation's real level. The
    ``preview_failed`` key lets the approval card say that MEHO could not
    build the preview.
    """
    effect = _identifier_default_effect(op_id=op_id, connector_id=connector_id, target=target)
    effect["op_class"] = descriptor_op_class(descriptor)
    effect["safety_level"] = descriptor.safety_level
    effect["preview_populated"] = False
    effect["preview_failed"] = True
    return effect


async def _build_park_effect(
    *,
    op_id: str,
    connector_id: str,
    descriptor: EndpointDescriptor,
    operator: Operator,
    target: Any,
    params: dict[str, Any],
) -> dict[str, Any]:
    """The ``proposed_effect`` a parked request stores; never ``None``.

    :func:`_build_proposed_effect`, or :func:`_preview_failed_effect` when
    that build raised.
    """
    effect = await _build_proposed_effect(
        op_id=op_id,
        connector_id=connector_id,
        descriptor=descriptor,
        operator=operator,
        target=target,
        params=params,
    )
    if effect is not None:
        _log_unmarked_blast_radius(op_id, effect)
        return effect
    return _preview_failed_effect(
        op_id=op_id, connector_id=connector_id, descriptor=descriptor, target=target
    )


#: The key of the approval card that holds the level of the operation's own row.
REGISTERED_LEVEL_KEY: Final[str] = "registered_level"

_LEVEL_ORDER: Final[tuple[str, ...]] = ("safe", "caution", "dangerous", "destructive")


def stamp_card_levels(effect: dict[str, Any], registered: str, level_in_force: str | None) -> None:
    """Put the two levels on the approval card *effect*.

    ``safety_level`` is the level in force of the call (*level_in_force*,
    from the policy gate): the approve rules read it. It is never below
    *registered*. ``registered_level`` is *registered*, the level of the
    operation's own row with the stored raises of an edit: the preview
    binding checks at park time and at approve time read it, and so does
    the check that an approved call did not get a higher level since.
    """
    effect[REGISTERED_LEVEL_KEY] = registered
    levels = [level for level in (registered, level_in_force) if level in _LEVEL_ORDER]
    effect["safety_level"] = max(levels, key=_LEVEL_ORDER.index) if levels else registered


def _no_preview_text(op_id: str) -> str:
    return (
        f"the operation {op_id!r} has no preview that shows what else is affected, so it "
        "cannot run at the level 'destructive' on this target"
    )


def _log_unmarked_blast_radius(op_id: str, effect: dict[str, Any]) -> None:
    """Log a fault of the registration: the preview gave the block, but its builder has no mark.

    The level code reads the mark (``register_preview_builder(...,
    blast_radius=True)``), never the preview of one call. This line changes
    no answer.
    """
    if effect.get(BLAST_RADIUS_KEY) is not None and not has_blast_radius_preview(op_id):
        _log.warning("preview_blast_radius_without_mark", op_id=op_id)


async def _destructive_binding_refusal(
    *,
    op_id: str,
    connector_id: str,
    operator: Operator,
    target: Any,
    params: dict[str, Any],
    preview_hash: str | None,
    proposed_effect: dict[str, Any] | None,
    duration_ms: float,
) -> OperationResult | None:
    """Fail-closed gate for a ``destructive``-tier park (#3197, decision reqs 2 + 3).

    Enforced only when the parking op is ``safety_level='destructive'``.
    Returns a ``denied`` :class:`OperationResult` when the park must be
    refused, or ``None`` when it may proceed:

    * **Requirement 2 — preview-result-hash binding.** The caller must
      present a ``preview_hash`` (from a prior ``preview_operation`` of the
      identical ``(connector_id, op_id, target, params)``). The dispatcher
      recomputes the authoritative hash by resolving the same preview
      server-side and comparing: a missing hash, an op with no resolvable
      preview, or a mismatch (params swapped between preview and call) all
      refuse. This makes the binding tamper-evident rather than a
      best-effort echo.
    * **Requirement 3 — mandatory blast-radius statement.** The
      ``proposed_effect`` must carry a well-formed blast-radius block
      (:func:`~meho_backplane.operations._preview.blast_radius_missing_reason`);
      a destructive op cannot park with only the identifier-only default.

    Fail-closed throughout: the op is neither executed nor parked when any
    check fails.
    """
    # Requirement 2: the preview-result-hash binding.
    if not preview_hash:
        if not has_blast_radius_preview(op_id):
            return result_preview_binding_required(op_id, _no_preview_text(op_id), duration_ms)
        return result_preview_binding_required(
            op_id,
            "safety_level=destructive requires a preview_hash from a prior "
            "preview_operation of the identical (connector_id, op_id, target, "
            "params) — none was presented",
            duration_ms,
        )
    authoritative = await preview_dispatch(
        operator=operator,
        connector_id=connector_id,
        op_id=op_id,
        target=target,
        params=params,
    )
    if authoritative.get("status") != "ok":
        return result_preview_binding_required(
            op_id,
            "safety_level=destructive requires a resolvable preview to bind, "
            f"but preview_operation returned status={authoritative.get('status')!r} "
            "for this (connector_id, op_id, target, params)",
            duration_ms,
        )
    if authoritative.get("preview_hash") != preview_hash:
        return result_preview_hash_mismatch(op_id, duration_ms)

    # Requirement 3: the mandatory blast-radius statement.
    reason = blast_radius_missing_reason(proposed_effect)
    if reason is not None:
        if not has_blast_radius_preview(op_id):
            reason = _no_preview_text(op_id)
        return result_blast_radius_required(op_id, reason, duration_ms)
    return None


def _preflight_denied_refusal(
    *, op_id: str, proposed_effect: dict[str, Any] | None, duration_ms: float
) -> OperationResult | None:
    """Refuse a park whose permission preflight says the write will be denied (#3542).

    Returns a ``denied`` / ``write_capability_denied`` result when
    ``proposed_effect["permission_preflight"]["will_be_denied"]`` is
    ``True``, else ``None``. A person must not spend an approval on a write
    the identity cannot perform; the caller fixes the grant and retries.
    A missing preflight (none registered, or a fail-soft probe fault) never
    refuses.
    """
    preflight = (proposed_effect or {}).get("permission_preflight")
    if not isinstance(preflight, dict) or preflight.get("will_be_denied") is not True:
        return None
    return result_write_capability_denied(op_id, preflight, duration_ms)


async def _audit_denied_and_return(
    result: OperationResult,
    *,
    operator: Operator,
    descriptor: EndpointDescriptor,
    target: Any,
    params: dict[str, Any],
    params_hash: str,
    duration_ms: float,
    result_status: str = "denied",
    require_audit: bool = False,
) -> OperationResult:
    """Write the ``denied`` audit row for a refused park, then return the result.

    *result_status* is the status of the row. A refusal because MEHO cannot
    read the block list passes ``error``, like a call that runs. With
    *require_audit* the row must commit: when it does not, the answer is
    ``audit_commit_failed``.

    The one audit path for every refusal that stops a park before an approval
    row exists: the destructive-tier binding checks (#3197, #4647), a
    ``write_capability_denied`` preflight, an idempotency-key conflict, and
    a missing or malformed key of the encrypted one-time store. Shared by the dispatcher park
    (:func:`_handle_needs_approval`) and the composite sub-op gate
    (``composite.enforce_subop_policy``). The row lands
    on the refused op's own path with the refusal details under
    ``payload["error"]``, like an ordinary policy denial. For a sub-op the
    row carries the parent operation's audit id through
    :data:`~meho_backplane.operations._audit.parent_audit_id_var`, which the
    composite branch binds for the whole handler body. The parent operation
    gets its own ``denied`` execution row from :func:`_audit_returned_result`
    when the handler returns the refusal (#4275); this row records the step's
    decision, so the step keeps its own record (#3733).

    The op's own check before the wait for approval
    (:func:`~meho_backplane.operations._park_check.park_check_refusal`)
    uses this path too.

    #4669: when the row commits, the returned result carries its ``audit_id``,
    like an error result does. The parent operation's own row replaces it on
    the caller's answer for a sub-op (:func:`_audit_returned_result`).
    """
    try:
        receipt = await audit_safe(
            audit_id=uuid.uuid4(),
            event_class=AuditEventClass.POLICY_DECISION,
            operator=operator,
            descriptor=descriptor,
            target=target,
            params_hash=params_hash,
            result_status=result_status,
            duration_ms=duration_ms,
            error_extras=_error_extras_for_audit(result),
            require_audit=require_audit,
        )
    except AuditCommitError:
        return result_audit_commit_failed(descriptor.op_id, duration_ms)
    return with_audit_receipt(result, receipt)


async def _block_refusal_while_preparing(op_id: str, duration_ms: float) -> OperationResult | None:
    """The block refusal while MEHO prepares an approval request, else ``None``.

    Call it inside the record of the preparation (:func:`tracking_run`), so
    the answer says ``uncertain`` when a request of the preparation was sent
    and ``not_started`` when none was sent.
    """
    try:
        await raise_if_send_refused()
    except PrincipalBlockedStepError as exc:
        return refusal_for_blocked_step(op_id, exc).model_copy(update={"duration_ms": duration_ms})
    return None


async def _handle_needs_approval(
    *,
    op_id: str,
    connector_id: str,
    operator: Operator,
    descriptor: EndpointDescriptor,
    target: Any,
    params: dict[str, Any],
    params_hash: str,
    duration_ms: float,
    preview_hash: str | None = None,
    idempotency_key: str | None = None,
    reveal_secret: bool = False,
    wait_reason: str | None = None,
    level_in_force: str | None = None,
) -> OperationResult:
    """Create a durable pending approval row and return an awaiting_approval result.

    G11.2-T4 (#817). Called when :func:`policy_gate` returns
    ``"needs_approval"``. Opens its own DB session (same pattern as
    :func:`audit_safe`) so the pending row + request audit
    row commit atomically without coupling to any outer transaction.
    *wait_reason* is the reason of the policy gate; the request audit row
    keeps it. *level_in_force* is the level the policy gate decided with. The
    card stores it as ``safety_level``, so the approve rules read it: a call
    that its target raises to ``destructive`` is approved only by an Admin.
    The level of the operation's own row goes into ``registered_level``; the
    preview binding checks here and at approve time read that one.

    When the op's check before the wait for approval refuses the call
    (:func:`~meho_backplane.operations._park_check.park_check_refusal`), the
    park is refused with ``refused_before_approval`` before anything else
    runs, and no approval row is written.

    When the op's park-time permission preflight says the write will be
    denied, the park is refused with ``write_capability_denied`` and no
    approval row is written (#3542, :func:`_preflight_denied_refusal`). The
    refusal is still recorded as a ``denied`` audit row through the same
    writer an ordinary policy denial uses, so the attempt stays in the
    operation audit trail.

    For a ``destructive``-tier op (#3197) the park is gated first by
    :func:`_destructive_binding_refusal`: it refuses (fail-closed, no
    approval row written) unless the caller presented a matching
    ``preview_hash`` and the ``proposed_effect`` carries a blast-radius
    statement. The refusal is recorded as a ``denied`` audit row like the
    preflight refusal above (#4647). The verified ``preview_hash`` is then
    persisted on the row for approve-time re-verification.

    A missing or malformed approval encryption key
    (``ApprovalHandoffKeyError``) returns a ``denied`` result whose message
    names the key setting, and writes the same ``denied`` audit row as the
    refusals above (keyed audit hash only, no param values). A failure
    while saving the approval request writes no audit row: it is logged as
    ``approval_queue_create_failed`` and returns a ``denied`` result.

    On success returns :func:`~meho_backplane.operations._errors.result_awaiting_approval`
    with the pending row's id in ``extras["approval_request_id"]``.

    With an ``idempotency_key`` (#3486), a retry of the same call by the
    same caller, asked the same way (``_Asker`` in ``approval_queue``: the
    kind of login, the people behind it, the ``reveal_secret`` choice, the
    acting agent and the agent run), returns the existing live row's id (and
    ``extras["approval_request_reused"] = True``) instead of a new row; no
    second ``approval.pending`` event is published. The gates above still
    run first, unchanged. A key held by a different call is refused with
    ``idempotency_key_conflict`` and nothing is parked.
    On unexpected failure, logs at error level and falls back to a
    ``denied`` result so the dispatcher never raises.

    *reveal_secret* is the caller's ``reveal_secret: true`` (an agent was
    refused before this point). It is saved on the request, outside the
    params and the params hash, so the approved run returns the values the
    caller asked for instead of the default view.
    """
    # Thread the current agent run id (if any) from the contextvar so the
    # approval request links back to the paused run.
    from meho_backplane.agent.invoke import current_agent_run_id_var
    from meho_backplane.db.engine import get_sessionmaker
    from meho_backplane.op_classes import hidden_stored_param_refusal
    from meho_backplane.operations.approval_handoff import ApprovalHandoffKeyError
    from meho_backplane.operations.approval_queue import (
        IdempotencyKeyConflictError,
        NoPersonWaitsError,
        create_pending_request,
        record_approval_step_event,
        resume_requester_var,
        rights_change_note,
    )

    run_id = current_agent_run_id_var.get()

    # The op's own check, the preview and the permission check may send
    # requests (for example a Vault login and a capabilities request), and so
    # may the preview that a destructive call binds to. They run with the
    # caller's block check, like the call itself. The block is checked once
    # more right before the request is saved. A caller who is blocked
    # gets the block refusal, and no approval request is made.
    with tracking_run(
        is_step=composite_depth_var.get() != COMPOSITE_DEPTH_TOP_LEVEL,
        login=(operator.sub, operator.tenant_id),
        op_id=op_id,
        agent_name=agent_name_of_token(operator),
    ):
        # An op can turn on a check that runs before its call waits for
        # approval (``_park_check.register_park_check``). It refuses a param
        # that must not be stored in an approval request, for example a secret
        # given as a plain value. It runs first, so nothing of the call is
        # stored when it says no. The refusal is audited like the ones below.
        refusal = await park_check_refusal(
            op_id=op_id,
            connector_id=connector_id,
            descriptor=descriptor,
            operator=operator,
            target=target,
            params=params,
            duration_ms=duration_ms,
        )
        if refusal is None and AfterGateCheck.INGESTED_OPS in checks_after_gate(
            PermissionVerdict.NEEDS_APPROVAL
        ):
            refusal = await _ingested_ops_refusal(descriptor, target, op_id, duration_ms)
        blocked = await _block_refusal_while_preparing(op_id, duration_ms)
        proposed_effect: dict[str, Any] = {}
        if blocked is None and refusal is None:
            # G11.7 follow-up (#1437): give an op that can compute a
            # side-effect-free preview (notably ``k8s.apply``'s server-dry-run) a
            # chance to populate ``proposed_effect`` so the reviewer sees the diff
            # in the approval queue. Opt-in per op + fail-soft: ops without a
            # registered builder (or whose builder declines) yield ``None`` and
            # the queue stores the identifier-only default exactly as before. A
            # builder that *raises* parks with the identifier fields plus an
            # explicit ``preview_unavailable`` marker + reason (#1628), so the
            # reviewer can tell "blast-radius unknown" from a small action.
            #
            # G0.20-T4 (#1504): the same hook also runs the op's park-time
            # permission preflight (the Vault KV-write ops probe
            # ``sys/capabilities-self``) and merges its capability-only,
            # secret-free result under ``proposed_effect["permission_preflight"]``
            # so a write Vault would deny surfaces a "this write will be denied"
            # banner at park time instead of failing only after a four-eyes
            # approval. Fail-soft too: a probe fault degrades to no banner. When the
            # build raises, the request still stores the catalog risk level.
            proposed_effect = await _build_park_effect(
                op_id=op_id,
                connector_id=connector_id,
                descriptor=descriptor,
                operator=operator,
                target=target,
                params=params,
            )
            stamp_card_levels(proposed_effect, descriptor.safety_level, level_in_force)
            blocked = await _block_refusal_while_preparing(op_id, duration_ms)
        if blocked is None and refusal is None and descriptor.safety_level == "destructive":
            # #3197: the destructive tier refuses to park (fail-closed, no
            # approval row) unless the caller presented a matching
            # preview_hash and the blast-radius statement is present.
            # Non-destructive ops skip this entirely. #4647: the refused
            # attempt is still audited as a denial, like a policy denial.
            # Its preview belongs to the preparation, so the block is
            # checked once more after it, right before the request is saved.
            refusal = await _destructive_binding_refusal(
                op_id=op_id,
                connector_id=connector_id,
                operator=operator,
                target=target,
                params=params,
                preview_hash=preview_hash,
                proposed_effect=proposed_effect,
                duration_ms=duration_ms,
            )
            blocked = await _block_refusal_while_preparing(op_id, duration_ms)
    if blocked is not None:
        # ``denied`` for a blocked caller, ``error`` when MEHO cannot read
        # the block list: the same row as for a call that runs.
        return await _audit_denied_and_return(
            blocked,
            operator=operator,
            descriptor=descriptor,
            target=target,
            params=params,
            params_hash=params_hash,
            duration_ms=duration_ms,
            result_status=blocked.status,
        )
    if refusal is not None:
        return await _audit_denied_and_return(
            refusal,
            operator=operator,
            descriptor=descriptor,
            target=target,
            params=params,
            params_hash=params_hash,
            duration_ms=duration_ms,
        )

    # #3542: a preflight that says the write will be denied refuses the
    # park (no approval row written) instead of asking a person to approve
    # it. The attempt is still audited as a denial, like a policy denial,
    # with the capability-only refusal details on the row.
    refusal = _preflight_denied_refusal(
        op_id=op_id, proposed_effect=proposed_effect, duration_ms=duration_ms
    )
    # A card that nobody may approve (``register_nobody_approves``), for
    # example a policy import with no plan: the call does not wait.
    cannot_run = await nobody_approves_reason(
        op_id, proposed_effect, params, operator.tenant_id, stored=False
    )
    if refusal is None and cannot_run is not None:
        refusal = result_park_check_refused(op_id, cannot_run, duration_ms)
    if refusal is not None:
        return await _audit_denied_and_return(
            refusal,
            operator=operator,
            descriptor=descriptor,
            target=target,
            params=params,
            params_hash=params_hash,
            duration_ms=duration_ms,
        )

    try:
        sessionmaker = get_sessionmaker()
        async with sessionmaker() as session:
            request = await create_pending_request(
                session,
                operator=operator,
                connector_id=connector_id,
                op_id=op_id,
                target=target,
                params=params,
                # The approval check needs every value, so the request
                # stores the full hash, not the audit hash in ``params_hash``.
                params_hash=compute_params_hash(params),
                run_id=run_id,
                proposed_effect=proposed_effect,
                preview_hash=preview_hash,
                idempotency_key=idempotency_key,
                reveal_secret=reveal_secret,
                # A child call that waits while an approved run goes on belongs
                # to the caller who started the run, like a step of the step
                # gate. ``None`` outside such a run.
                requester=resume_requester_var.get(),
                wait_reason=wait_reason,
                op_class=descriptor_op_class(descriptor),
            )
            await session.commit()
        reused = bool(getattr(request, "_reused", False))
        # Record the add-on step events AFTER commit so a phantom event
        # cannot outlive a failed transaction (the helper is fail-open). A
        # late retry that expired its old request and got another waiting
        # request still sends the old one's expiry event.
        expired_request = getattr(request, "_expired_request", None)
        if expired_request is not None:
            await record_approval_step_event(
                tenant_id=operator.tenant_id,
                request=expired_request,
                decision="expired",
                audit_id=expired_request._audit_id,
            )
        if not reused:
            await record_approval_step_event(
                tenant_id=operator.tenant_id,
                request=request,
                decision="pending",
                audit_id=request._audit_id,  # type: ignore[attr-defined]
            )
    except NoPersonWaitsError as exc:
        return await _audit_denied_and_return(
            result_denied(op_id, str(exc), duration_ms, reason_code=exc.code),
            operator=operator,
            descriptor=descriptor,
            target=target,
            params=params,
            params_hash=params_hash,
            duration_ms=duration_ms,
        )
    except IdempotencyKeyConflictError as exc:
        return await _audit_denied_and_return(
            result_idempotency_key_conflict(op_id, exc.request_id, duration_ms),
            operator=operator,
            descriptor=descriptor,
            target=target,
            params=params,
            params_hash=params_hash,
            duration_ms=duration_ms,
        )
    except ApprovalHandoffKeyError:
        return await _audit_denied_and_return(
            result_denied(
                op_id,
                hidden_stored_param_refusal(op_id, params) or HANDOFF_KEY_MISSING_REASON,
                duration_ms,
            ),
            operator=operator,
            descriptor=descriptor,
            target=target,
            params=params,
            params_hash=params_hash,
            duration_ms=duration_ms,
        )
    except Exception:
        import structlog as _structlog

        _log = _structlog.get_logger(__name__)
        _log.exception(
            "approval_queue_create_failed",
            op_id=op_id,
            operator_sub=operator.sub,
        )
        # Fall back to denied so the caller gets a structured result
        # and the dispatcher's "never raises" contract is preserved.
        return result_denied(
            op_id,
            "requires_approval is True; approval queue unavailable",
            duration_ms,
        )
    # The request is saved. The note is read last, outside the ``try`` above,
    # so it can never turn a stored request into a "denied" answer.
    return result_awaiting_approval(
        op_id,
        request.id,
        duration_ms,
        reused=reused,
        # The ``approval.reuse`` audit row is written by a call that got the
        # waiting request of the same call (APPROVAL_SAME_CALL_REUSE) and by a
        # retry with the same key (APPROVAL_RETRY_OWN_AUDIT_ROW).
        audit_id=getattr(request, "_reuse_audit_id", None) or request.request_audit_id,
        note=await rights_change_note(request),
        already_approved=reused and request.status == ApprovalRequestStatus.APPROVED,
        reveal=bool(request.reveal_secret),
    )


def _params_error(
    descriptor: EndpointDescriptor,
    op_id: str,
    params: dict[str, Any],
    started: float,
    *,
    stored: bool = False,
) -> OperationResult | None:
    """Validate *params* against the descriptor's schema; ``None`` when they pass.

    With *stored* (a run after an approval: its refusal is stored), a map key
    the caller sent is named by its place in the error entries.

    #293 (security review S05): for an ingested (generic-connector) op,
    validate against a schema that forbids undeclared params. Freshly
    ingested descriptors already carry ``additionalProperties: false``
    (openapi._build_parameter_schema); this backstop applies the same
    clause to descriptors ingested before that fix, so an undeclared
    param is rejected as ``invalid_params`` here rather than defaulting
    onto the vendor query string in ``_split_ingested_params``.
    """
    schema_to_validate = schema_for_checks(descriptor)
    if descriptor.source_kind == "ingested":
        schema_to_validate = ingested_schema_for_validation(schema_to_validate)
    try:
        validation_errors = validate_params(schema_to_validate, params, stored=stored)
    except InvalidOpSchemaError as exc:
        # #3095: the stored schema itself is broken (dangling $ref) --
        # the descriptor is at fault, not the caller. Structured error
        # instead of letting PointerToNowhere escape as a 500.
        return result_invalid_op_schema(op_id, exc.missing_ref, _elapsed_ms(started))
    # The op's own params check (``register_params_check``): a problem the
    # schema cannot say, refused here, before the policy gate can park the
    # call with its params in the approval queue.
    problems = params_errors(op_id, params, validation_errors)
    if problems:
        return result_invalid_params(op_id, problems, _elapsed_ms(started))
    return None


async def new_call_refusal(
    op_id: str, operator: Operator, *, approved: bool = False
) -> OperationResult | None:
    """The first two checks of a new top-level call: a blocked login, a pod that stops.

    The preview of a call that asks for ``reveal_secret`` runs them too.
    """
    blocked_result = await refuse_if_principal_blocked(
        op_id,
        operator.sub,
        operator.tenant_id,
        # After an approval: what the run that waited had sent.
        earlier_sent=earlier_run_sent_a_request(op_id),
        agent_name=agent_name_of_token(operator),
    )
    if blocked_result is not None:
        _log.info("dispatch_refused_principal_blocked", op_id=op_id, operator_sub=operator.sub)
        return blocked_result
    if is_draining() and not approved:
        _log.info("dispatch_refused_shutting_down", op_id=op_id, operator_sub=operator.sub)
        return shutting_down_result(op_id)
    return None


class GateStop(NamedTuple):
    """The check that stops a call before the policy gate, and its answer."""

    kind: Literal["params", "audit_row", "rate", "concurrency", "reveal"]
    result: OperationResult


async def stop_before_gate(
    *,
    operator: Operator,
    descriptor: EndpointDescriptor,
    op_id: str,
    params: dict[str, Any],
    params_hash: str,
    started: float,
    reveal_refused: bool,
    approved: bool = False,
    preview: bool = False,
) -> tuple[GateStop | None, str | None]:
    """The checks of a call between the catalog choice and the policy gate.

    One function for the call and for the preview of a call that asks for
    ``reveal_secret``, so both give the same answer in the same order: wrong
    params, an audit row that cannot be stored, the per-minute limit, the
    limit on calls at the same time (#3500), and a reveal that does not come
    from a console value page (*reveal_refused*). Returns the first check
    that stops the call, and the key of the slot the call now holds (the
    caller releases it). Writes no audit row.

    The limits count top-level client requests only, not a step of a
    multi-step operation and not a run after an approval (*approved*), which
    was counted when it started to wait. A limit of 0 is off. A *preview*
    is counted as one request by the per-minute limit, as the call is. It
    takes no slot: it only reads the count of calls at the same time.
    """
    params_error = _params_error(descriptor, op_id, params, started, stored=approved)
    if params_error is not None:
        return GateStop("params", params_error), None
    # Every path (direct, a step, a run after approval, runbook, scheduler,
    # agent) comes through here: nothing is sent when the row cannot be stored.
    problem = audit_row_problem(operator=operator, descriptor=descriptor, params_hash=params_hash)
    if problem is not None:
        _log.warning("dispatch_refused_audit_row_invalid", op_id=op_id, field=problem.field)
        refused = result_audit_row_invalid(
            op_id, problem.field, problem.reason, _elapsed_ms(started)
        )
        return GateStop("audit_row", refused), None
    slot_key: str | None = None
    if composite_depth_var.get() == COMPOSITE_DEPTH_TOP_LEVEL and not approved:
        tenant_id, sub, settings = operator.tenant_id, operator.sub, get_settings()
        limit = resolve_dispatch_rate_limit(settings, tenant_id)
        retry = await check_dispatch_rate_limit(tenant_id, sub, limit)
        kind: Literal["rate", "concurrency"] = "rate"
        if retry is None:
            kind, limit = "concurrency", resolve_dispatch_concurrency_cap(settings, tenant_id)
            if preview:
                retry = await dispatch_slots_retry_after(tenant_id, sub, limit)
            else:
                retry, slot_key = await acquire_dispatch_slot(
                    tenant_id, sub, limit, settings.dispatch_concurrency_slot_ttl_seconds
                )
        if retry is not None:
            limited = result_rate_limited(
                op_id,
                kind=kind,
                limit=limit,
                retry_after_seconds=retry,
                duration_ms=_elapsed_ms(started),
            )
            return GateStop(kind, limited), None
    if reveal_refused:
        code, text = reveal_refusal(operator)
        denied = result_denied(op_id, text, _elapsed_ms(started), reason_code=code)
        return GateStop("reveal", denied), slot_key
    return None, slot_key


async def _audited_stop(
    stop: GateStop,
    *,
    operator: Operator,
    descriptor: EndpointDescriptor,
    target: Any,
    params: dict[str, Any],
    params_hash: str,
    approved: bool,
) -> OperationResult:
    """The answer of a call that :func:`stop_before_gate` stopped, with its audit row.

    A call over a limit gets a ``rate_limited`` row. Wrong params get a row
    only on a run that a person approved, with the approval as its decision.
    """
    result = stop.result
    if stop.kind in ("rate", "concurrency"):
        receipt = await audit_rejection_safe(
            audit_id=uuid.uuid4(),
            operator=operator,
            descriptor=descriptor,
            target=target,
            params_hash=params_hash,
            result_status="rate_limited",
            duration_ms=result.duration_ms,
        )
        return with_audit_receipt(result, receipt)
    if stop.kind != "params" or not approved:
        return result
    decision_token = policy_decision_var.set(PermissionVerdict.NEEDS_APPROVAL.value)
    try:
        return await _audit_error_and_return(
            result,
            audit_id=uuid.uuid4(),
            operator=operator,
            descriptor=descriptor,
            target=target,
            params=params,
            params_hash=params_hash,
            duration_ms=result.duration_ms,
        )
    finally:
        policy_decision_var.reset(decision_token)


@binds_caller_view
# code-quality-allow: 8-phase orchestrator -- phases stay linear so the
# 8-numbered-steps contract in the module docstring stays grep-visible;
# splitting would scatter structured-error returns + obscure never-raises.
async def dispatch(
    *,
    operator: Operator,
    connector_id: str,
    op_id: str,
    target: Any,
    params: dict[str, Any],
    _approved: bool = False,
    preview_hash: str | None = None,
    idempotency_key: str | None = None,
    console_value_page: bool = False,
) -> OperationResult:
    """Single entry point for every MEHO operation.

    See the module docstring for the full algorithm + error contract.
    The function never raises; every operator-visible failure mode
    returns a structured :class:`OperationResult`.

    ``preview_hash`` is the caller-presented preview-result-hash binding
    for the ``destructive`` tier (#3197): the hash a prior
    ``preview_operation`` of the identical ``(connector_id, op_id, target,
    params)`` returned. It is consulted **only** when the op is
    ``safety_level='destructive'`` and the policy gate routes the call to
    ``needs-approval`` — the park is refused fail-closed unless it matches
    the server-recomputed preview hash (see :func:`_destructive_binding_refusal`).
    ``None`` (the default) for every non-destructive dispatch and on the
    ``_approved`` resume path (the binding was verified at park + approve).

    ``idempotency_key`` is an optional client-chosen retry key (#3486). It
    is consulted **only** when the call parks for approval: a retry of the
    identical call by the same principal returns the existing live
    approval request instead of a second one (see
    :func:`_handle_needs_approval`). Ignored on every other path.

    ``_approved`` is an **internal** flag set only by the approval-queue
    resume path (:mod:`meho_backplane.api.v1.approvals`) after a human
    operator has explicitly approved a parked ``needs-approval`` request.
    The policy gate (Step 4) does not ask for the approval again — running
    the full gate would re-queue the call (a
    human/service principal now routes ``requires_approval`` to
    ``needs-approval`` per G11.7-T1 #1401; an agent re-hits the same
    floor), so the approved op would loop back into the queue and never
    execute. The run still checks again what can change while the call
    waits (:mod:`.approved_run_rights`). It is not part of the public
    agent/MCP/CLI surface; the gate is the only authorization path for an
    ordinary dispatch.

    While the pod stops (#5024, :mod:`.shutdown_drain`), a new top-level
    call is refused with ``meho_shutting_down`` before anything is sent.
    A step of a running multi-step operation and an approved run whose
    claim was already taken are not new work and go on. Every top-level
    call is kept in the list of running calls, so the stopping pod can wait
    for it and record it when it does not finish.

    A call of a person an admin blocked is refused before anything is sent
    (:mod:`._principal_block_gate`). Each step of a multi-step operation
    checks the block list again, so a block made while the operation runs
    stops its next step.

    ``console_value_page`` is ``True`` only when one of the three value
    pages of the web console sends the call
    (:mod:`.reveal_console_only`). A step of a multi-step operation never
    carries it.
    """
    # #6044: no policy rule until this call's own policy gate runs. A step
    # of a multi-step operation that is refused before its gate (wrong
    # target, bad params, rate limit) must not write the parent's rule on
    # its audit row. The reset puts the parent's rule back.
    rule_token = policy_rule_var.set(None)
    try:
        # Each call notes only the secret reads it made itself, from its first
        # check on, so a refusal row of a step never takes the parent's value.
        with track_secret_read_as():
            if composite_depth_var.get() != COMPOSITE_DEPTH_TOP_LEVEL:
                # A step of a multi-step operation: the person may be blocked
                # since the operation started, so each step checks again, with
                # the person who asked when an approver runs it.
                blocked_step = await refuse_step_if_blocked(op_id, operator)
                if blocked_step is not None:
                    _log.info(
                        "dispatch_step_refused_principal_blocked",
                        op_id=op_id,
                        operator_sub=operator.sub,
                    )
                    return blocked_step
                return await _dispatch_now(
                    operator=operator,
                    connector_id=connector_id,
                    op_id=op_id,
                    target=target,
                    params=params,
                    _approved=_approved,
                    preview_hash=preview_hash,
                    idempotency_key=idempotency_key,
                )
            not_started = await new_call_refusal(op_id, operator, approved=_approved)
            if not_started is not None:
                return not_started
            caller_payload: dict[str, Any] = {}
            audit_query = is_audit_query_op(op_id)
            apply_caller_block(caller_payload, operator, audit_query=audit_query)
            async with track_operation(
                op_id=op_id,
                connector_id=connector_id,
                operator_sub=operator.sub,
                tenant_id=operator.tenant_id,
                approved_run=_approved,
                caller=caller_columns(operator),
                caller_payload=caller_payload,
                audit_query=audit_query,
            ):
                return await _dispatch_now(
                    operator=operator,
                    connector_id=connector_id,
                    op_id=op_id,
                    target=target,
                    params=params,
                    _approved=_approved,
                    preview_hash=preview_hash,
                    idempotency_key=idempotency_key,
                    console_value_page=console_value_page,
                )
    finally:
        policy_rule_var.reset(rule_token)


async def _dispatch_now(
    *,
    operator: Operator,
    connector_id: str,
    op_id: str,
    target: Any,
    params: dict[str, Any],
    _approved: bool = False,
    preview_hash: str | None = None,
    idempotency_key: str | None = None,
    console_value_page: bool = False,
) -> OperationResult:
    """Run one operation call: the body of :func:`dispatch`."""
    started = time.monotonic()
    # ``reveal_secret`` is a MEHO dispatch control, not a connector op param.
    # Strip it before hashing / schema validation / handler forwarding: every
    # answer hides its secret-named fields by default, and a secret read (a
    # ``credential_read`` op, or an op of ``_secret_values._VALUE_HIDING_OPS``)
    # hides every value. Getting the values back needs this explicit opt-in
    # from a console value page (stamped on the audit row; every other such
    # call is refused: an agent's with ``agent_reveal_refused``, the rest with
    # ``reveal_console_only``). Stripping keeps the flag off the op's
    # ``additionalProperties: false`` schema, out of the handler's params,
    # and out of ``params_hash`` -- so a hidden answer and its reveal share
    # one hash (the reveal choice is recorded separately on the audit row,
    # and a call that waits for approval keeps it on the approval request).
    params, reveal_secret = split_reveal_secret(params, op_id)
    # The hash every audit row of this dispatch carries: keyed, with
    # secret-named values left out. A parked approval stores the full
    # approval hash instead (``_handle_needs_approval``).
    params_hash = compute_audit_params_hash(params)
    product, version, impl_id = parse_connector_id(connector_id)

    # --- Step 2: descriptor lookup ----------------------------------------
    descriptor = await lookup_descriptor(
        tenant_id=operator.tenant_id,
        product=product,
        version=version,
        impl_id=impl_id,
        op_id=op_id,
    )
    if descriptor is None:
        miss = await op_miss_result(
            tenant_id=operator.tenant_id,
            connector_id=connector_id,
            op_id=op_id,
            triple=(product, version, impl_id),
            started=started,
            target=target,
        )
        if miss.extras.get("error_code") != LICENSE_READ_OFF:
            return miss
        # #5791: the refused licence read gets its own audit row.
        return await audit_license_read_off(
            miss,
            operator=operator,
            descriptor=license_read_stand_in(
                product=product, version=version, impl_id=impl_id, op_id=op_id
            ),
            target=target,
            params_hash=params_hash,
        )
    # An ingested read of licence keys never runs: the ingest would give it
    # the safe level of its HTTP method, and its answer carries the keys in
    # full. Refused before the target check, the catalog guard, the policy
    # gate and any vendor call, whatever the row's enable flag says. The
    # refusal gets its own audit row (#5791).
    if descriptor.source_kind == "ingested" and is_license_read(descriptor.method, descriptor.path):
        return await audit_license_read_off(
            result_license_read_off(op_id, _elapsed_ms(started)),
            operator=operator,
            descriptor=descriptor,
            target=target,
            params_hash=params_hash,
        )
    # #8039: an op that names its target in a param finds it below, before
    # the policy gate. The target checks of a connector-bound op here do not
    # apply to it; a target the call carries is only compared with that one.
    carried_target = target
    if declared_target_param(op_id) is not None:
        target = None
    # #4139: an op that needs a target (every ingested op, or a typed op
    # bound to a connector) and got none fails here with one clear line,
    # before the catalog guard, the policy gate or a wait for approval.
    if target is None and descriptor_requires_target(descriptor):
        return result_target_required(op_id, _elapsed_ms(started))
    # A hosted agent with a connector list may use only targets whose
    # connector is in the list. Refused here, before the policy gate. This
    # check comes first, so its answer (which names only the listed
    # connectors) is the one a caller with a list gets.
    not_allowed = await refuse_target_connector_not_allowed(
        operator=operator,
        descriptor=descriptor,
        target=target,
        params_hash=params_hash,
        started=started,
    )
    if not_allowed is not None:
        return not_allowed
    # A connector-bound op whose handler the target's connector does not
    # have (a linux op on an rke2 target) cannot run. Refused here too,
    # before the policy gate and any wait for approval, with its own audit row.
    mismatch = await refuse_target_connector_mismatch(
        operator=operator,
        descriptor=descriptor,
        target=target,
        params_hash=params_hash,
        started=started,
    )
    if mismatch is not None:
        return mismatch
    # A target whose known version is outside the range of the connector
    # picked for it (through the fallback entry) is refused the same way.
    outside = await refuse_version_outside_range(
        operator=operator,
        descriptor=descriptor,
        target=target,
        params_hash=params_hash,
        started=started,
    )
    if outside is not None:
        return outside

    # --- Step 3: catalog target guard + parameter_schema validation -------
    # A connector may opt an ingested catalog into a target-compatibility
    # guard. When the named catalog cannot serve the target but a sibling
    # catalog of the same implementation can and has the same op enabled,
    # the dispatch moves to that sibling (#3600): its descriptor, its
    # connector_id (so policy, approval and audit name what really runs),
    # and its parameter schema. The params are checked once, after this
    # choice, against the descriptor that will run -- so for a guarded
    # ingested op, ``unqualified_target_version`` comes before
    # ``invalid_params``. An approval resume (``_approved``) never
    # switches: the approver saw and the gate checked the stored catalog,
    # and this path skips both. If the target's detected version moved
    # while the request waited, the resume is refused and the caller
    # must make a new request. A composite op is checked here against the
    # target version range its connector states for composites (one check
    # for the whole composite; its steps are not checked again).
    selection = await select_catalog_for_target(
        operator=operator,
        descriptor=descriptor,
        connector_id=connector_id,
        target=target,
        params_hash=params_hash,
        started=started,
        allow_sibling=not _approved,
    )
    if isinstance(selection, OperationResult):
        return selection
    pre_resolved_connector_class = selection.connector_class
    if selection.descriptor is not descriptor:
        descriptor = selection.descriptor
        connector_id = selection.connector_id
        product, version = descriptor.product, descriptor.version
    # The class comes from the row that runs, after any switch to a sibling
    # catalog, so the audit row, the policy and these flags all use the same
    # row. A stored class of an ingested op (a connector's safety floor set it
    # at ingest) counts like any other.
    op_class = descriptor_op_class(descriptor)
    # The outer MCP row of ``call_operation`` hides the detail by this class.
    note_ran_op_class(op_class)
    # A step of a multi-step operation keeps the class of this row on its
    # journal entry: it decides whether the entry may keep the result.
    note_child_op_class(op_id, op_class)
    secret_read = op_class == "credential_read" or hides_secret_values(op_id)
    if declared_target_param(op_id) is not None:
        target, no_target = await declared_target(operator, op_id, carried_target, params)
        if no_target is not None:
            return no_target.model_copy(update={"duration_ms": _elapsed_ms(started)})
    # --- Steps 3, 3.4, 3.5 and the reveal refusal: the checks before the gate.
    # One function, shared with the preview of a ``reveal_secret`` call. The
    # refusal of a reveal gets its row below, with the reveal choice bound.
    stop, _dispatch_slot_key = await stop_before_gate(
        operator=operator,
        descriptor=descriptor,
        op_id=op_id,
        params=params,
        params_hash=params_hash,
        started=started,
        reveal_refused=reveal_secret
        and not may_return_secret_values(operator, console_value_page=console_value_page),
        approved=_approved,
    )
    if stop is not None and stop.kind != "reveal":
        return await _audited_stop(
            stop,
            operator=operator,
            descriptor=descriptor,
            target=target,
            params=params,
            params_hash=params_hash,
            approved=_approved,
        )

    # --- Step 4: policy gate ---------------------------------------------
    # On the approval-queue resume path (``_approved``) a person already
    # approved this exact call, so the gate does not ask for it again. The
    # rights of who asked are checked again in the ``else`` branch below.
    # #130: scope the policy-gate verdict to this dispatch so both audit
    # writers (the dispatch-row writer and the approval-queue writer) can
    # stamp ``audit_log.policy_decision`` off ``policy_decision_var`` without
    # threading it through every write call site. Bound to the decided
    # verdict below (or to ``needs-approval`` on the approval resume path,
    # where a person approved the call). The token reset in the
    # ``finally`` restores a composite parent dispatch's verdict after a
    # child ``dispatch`` rebinds the var, and clears it for the next dispatch
    # reusing this task.
    _verdict_token = policy_decision_var.set(None)
    # Stamp the reveal choice on the audit row: on every secret read
    # (True/False = values / names only), and on any other operation only
    # when the caller asked for the values (True). Every other dispatch binds
    # ``None`` so the key stays absent. Same token/finally reset discipline
    # as ``policy_decision_var`` so a composite parent's value is restored
    # after a child dispatch rebinds it.
    _reveal_token = reveal_secret_var.set(reveal_secret if (secret_read or reveal_secret) else None)
    # #3980: a person approved this run, so the internal steps of a
    # multi-step operation go ahead under that approval
    # (``composite.enforce_subop_policy``). A child dispatch inherits it and
    # reads it after its policy gate below.
    _approved_run_token = approved_run_var.set(True) if _approved else None
    # #5211: ``audit_*`` keys the handler binds belong to this dispatch's
    # row only; the ``finally`` puts the caller's keys back.
    _audit_extras = snapshot_audit_extras()
    try:
        if stop is not None:
            return await _refuse_reveal(
                stop.result,
                operator=operator,
                descriptor=descriptor,
                target=target,
                params_hash=params_hash,
            )
        # A credential read that shows the hidden values only on request
        # (vault.kv.read) waits for approval when the call asks for them, and
        # some params make a call wait for a person on every call.
        raise_descriptor_for_call(descriptor, params, reveal_secret=reveal_secret)
        if not _approved:
            # G11.2-T3: async, three-state verdict (auto-execute / needs-approval
            # / deny). The call site signature is unchanged; the function now
            # awaits a DB read to load the principal's AgentPermission rows.
            # In a run after a person's approval, a child call is judged as the
            # one who asked for the run, whoever pressed the button.
            child = composite_depth_var.get() != COMPOSITE_DEPTH_TOP_LEVEL
            caller = run_step_caller(operator) if child else (operator, None)
            gate_code: str | None = None
            gate_reason: str | None
            judged: Operator = operator
            judged_act: str | None = None
            if isinstance(caller, str):
                verdict, gate_reason = PermissionVerdict.DENY, caller
                gate_code = REQUESTER_RECORD_MISSING
            else:
                judged, judged_act = caller
                with act_binding(judged_act):
                    verdict, gate_reason = await policy_gate(
                        operator=judged,
                        descriptor=descriptor,
                        target=target,
                        connector_id=connector_id,
                        preview_hash=preview_hash,
                        params=params,
                    )
            # The rule the gate kept for this call.
            kept_rule = take_rule()
            policy_rule_var.set(kept_rule)
            # The level in force the gate decided with; the approval card stores it.
            level_in_force = kept_rule.level if kept_rule is not None else None
            # #3980: in a run after a person's approval, a child call on the
            # approval card goes ahead under that approval, and any other child
            # call waits for its own approval (``run_step_wait_reason``). A
            # ``deny`` stays a deny. A credential read that a resume sends
            # again is refused whenever it would wait: an approval request
            # for it alone cannot finish the waiting run. A read that this
            # run sent at once before the wait is sent again with no new wait.
            if (
                verdict is not PermissionVerdict.DENY
                and composite_depth_var.get() != COMPOSITE_DEPTH_TOP_LEVEL
                and runs_after_approval()
            ):
                if verdict is PermissionVerdict.NEEDS_APPROVAL and child_read_sent_again(op_id):
                    verdict = PermissionVerdict.DENY
                    gate_reason = (
                        f"composite_resume_read_not_sent: the step {op_id!r} reads a "
                        "credential; the run after an approval sends it again only when "
                        "its policy lets it go ahead with no person"
                    )
                elif child_read_sent_again(op_id):
                    # A read sent again waits only for its credential class.
                    if credential_call_waits(
                        descriptor.op_id, getattr(descriptor, "op_class", None)
                    ):
                        _log.info("composite_credential_child_waits_after_approval", op_id=op_id)
                        verdict = PermissionVerdict.NEEDS_APPROVAL
                else:
                    with act_binding(judged_act):
                        step_wait = await run_step_wait_reason(
                            verdict,
                            kept_rule,
                            [descriptor],
                            judged,
                            target=target,
                            connector_id=connector_id,
                            params=params,
                        )
                    if step_wait is None and verdict is PermissionVerdict.NEEDS_APPROVAL:
                        _log.info("composite_child_covered_by_approved_run", op_id=op_id)
                        mark_child_cleared_by_person(op_id)
                        verdict = PermissionVerdict.AUTO_EXECUTE
                    elif step_wait is not None:
                        _log.info("composite_child_keeps_own_approval", op_id=op_id)
                        verdict, gate_reason = PermissionVerdict.NEEDS_APPROVAL, step_wait
            if verdict is not PermissionVerdict.DENY:
                step_refusal = await _agent_step_refusal(
                    operator=operator,
                    descriptor=descriptor,
                    connector_id=connector_id,
                    target=target,
                )
                if step_refusal is not None:
                    verdict, gate_reason = PermissionVerdict.DENY, step_refusal
            # The audit table takes only the three known verdicts. An unknown
            # one is refused below, so its row says ``deny``.
            known_verdict = isinstance(verdict, PermissionVerdict)
            policy_decision_var.set(
                verdict.value if known_verdict else PermissionVerdict.DENY.value
            )
            # The rule that decided this verdict.
            policy_rule_var.set(row_rule(kept_rule, verdict))
            if verdict == PermissionVerdict.DENY:
                duration_ms = _elapsed_ms(started)
                # The row keeps the reason and its code (#5773), so the audit
                # log says which rule refused the call.
                denied = result_denied(
                    op_id, gate_reason or "policy denied", duration_ms, reason_code=gate_code
                )
                receipt = await audit_safe(
                    audit_id=uuid.uuid4(),
                    event_class=AuditEventClass.POLICY_DECISION,
                    operator=operator,
                    descriptor=descriptor,
                    target=target,
                    params_hash=params_hash,
                    result_status="denied",
                    duration_ms=duration_ms,
                    error_extras=_error_extras_for_audit(denied),
                )
                return with_audit_receipt(denied, receipt)
            if verdict == PermissionVerdict.NEEDS_APPROVAL:
                # G11.2-T4 (#817): write a durable ApprovalRequest row (+ its
                # synchronous "request" audit row) and return an
                # awaiting_approval result. Reached by an agent principal
                # whose verdict floors to needs-approval AND (G11.7-T1 #1401)
                # by a human/service principal hitting a requires_approval op
                # — both park the call durably for an operator to decide.
                duration_ms = _elapsed_ms(started)
                return await _handle_needs_approval(
                    op_id=op_id,
                    connector_id=connector_id,
                    operator=operator,
                    descriptor=descriptor,
                    target=target,
                    params=params,
                    params_hash=params_hash,
                    duration_ms=duration_ms,
                    preview_hash=preview_hash,
                    idempotency_key=idempotency_key,
                    reveal_secret=reveal_secret,
                    wait_reason=gate_reason,
                    level_in_force=level_in_force,
                )
            if verdict is not PermissionVerdict.AUTO_EXECUTE:
                # Defensive fail-closed: only an explicit AUTO_EXECUTE proceeds
                # to execution. Any unexpected verdict (a future enum member, a
                # bug in the resolver) denies rather than silently executing.
                duration_ms = _elapsed_ms(started)
                denied = result_denied(
                    op_id,
                    gate_reason or f"unexpected policy verdict {verdict!r}; denied",
                    duration_ms,
                    reason_code=POLICY_DENIED,
                )
                receipt = await audit_safe(
                    audit_id=uuid.uuid4(),
                    event_class=AuditEventClass.POLICY_DECISION,
                    operator=operator,
                    descriptor=descriptor,
                    target=target,
                    params_hash=params_hash,
                    result_status="denied",
                    duration_ms=duration_ms,
                    error_extras=_error_extras_for_audit(denied),
                )
                return with_audit_receipt(denied, receipt)

            # --- Opt-in announce gate (#3133) --------------------------
            # Verdict is AUTO_EXECUTE. In a tenant that has enabled the
            # announce gate, a caller's caution-or-higher write-class op is
            # rejected before execution unless the caller holds an active
            # announce claim covering it; a person is never asked (#3762).
            # Off by default and fail-open, so an ordinary dispatch
            # reaches this line and proceeds unchanged.
            # Not run on the ``_approved`` resume path -- an operator
            # already approved that exact call; re-gating it here would
            # strand an approved op behind an announce it can no longer add.
            # ``checks_after_gate`` is shared with ``meho policy explain``.
            announce_block = None
            if AfterGateCheck.ANNOUNCE_RULE in checks_after_gate(verdict):
                announce_block = await announce_gate_blocks(
                    operator,
                    op_class=write_note_op_class(descriptor),
                    safety_level=descriptor.safety_level,
                    target_name=getattr(target, "name", None),
                )
            if announce_block is not None:
                duration_ms = _elapsed_ms(started)
                receipt = await audit_safe(
                    audit_id=uuid.uuid4(),
                    event_class=AuditEventClass.POLICY_DECISION,
                    operator=operator,
                    descriptor=descriptor,
                    target=target,
                    params_hash=params_hash,
                    result_status="denied",
                    duration_ms=duration_ms,
                )
                return with_audit_receipt(
                    result_announce_required(op_id, announce_block, duration_ms), receipt
                )
        else:
            # Approval-queue resume path: the gate does not ask for the
            # approval again, because a person approved this exact call.
            # The rights checks of the approved run follow. Stamp the row with
            # the verdict that governed it — ``needs-approval`` — so the
            # executed row honestly records it was four-eyes-gated, not
            # auto-executed.
            policy_decision_var.set(PermissionVerdict.NEEDS_APPROVAL.value)
            # The approval queue refuses an approver below the op's role
            # floor at the decision, so an approved call was approved by a
            # person with the role. From an approvals surface the call runs
            # under that reviewer; check the role again here as a backstop.
            # The requester's own run (an agent's resume, a hosted agent
            # run, or a re-run of a failed call by the requester) gets the
            # checks of a new call of its own login in
            # ``approved_run_refusal`` below.
            # A requester whose role is now Reader may not ask for the
            # change again: its own run is refused with the Reader sentence.
            requester_runs = _requester_runs_approved_call(operator)
            role_denial, role_code = (
                (await reader_change_denial(operator, descriptor, params), INSUFFICIENT_ROLE)
                if requester_runs
                else (role_floor_denial(op_id, operator.effective_tenant_role), ROLE_INSUFFICIENT)
            )
            if role_denial is not None:
                if requester_runs:
                    policy_decision_var.set(PermissionVerdict.DENY.value)
                duration_ms = _elapsed_ms(started)
                denied = result_denied(op_id, role_denial, duration_ms, reason_code=role_code)
                receipt = await audit_safe(
                    audit_id=uuid.uuid4(),
                    event_class=AuditEventClass.POLICY_DECISION,
                    operator=operator,
                    descriptor=descriptor,
                    target=target,
                    params_hash=params_hash,
                    result_status="denied",
                    duration_ms=duration_ms,
                    error_extras=_error_extras_for_audit(denied),
                )
                return with_audit_receipt(denied, receipt)
            # The rights of who asked are checked again, as for a new call
            # of the same login made now (:mod:`.approved_run_rights`).
            rights_refusal = await approved_run_refusal(
                operator=operator,
                requester_runs=requester_runs,
                descriptor=descriptor,
                connector_id=connector_id,
                target=target,
                params=params,
                preview_hash=preview_hash,
            )
            if rights_refusal is not None:
                policy_decision_var.set(PermissionVerdict.DENY.value)
                duration_ms = _elapsed_ms(started)
                # A refusal of the saved step names the step; the parent's row must commit.
                step_op_id = rights_refusal.step_op_id
                return await _audit_denied_and_return(
                    result_denied(
                        step_op_id or op_id,
                        rights_refusal.text,
                        duration_ms,
                        reason_code=rights_refusal.code,
                    ),
                    operator=operator,
                    descriptor=descriptor,
                    target=target,
                    params=params,
                    params_hash=params_hash,
                    duration_ms=duration_ms,
                    require_audit=step_op_id is not None,
                )
            # #6298, #6314: an agent's grants may have changed while the
            # call waited. Check its steps again before the first one runs,
            # also when a person runs the call from an approvals surface,
            # so the resumed call does not stop half-way. The approval
            # request then ends as a failed run with this reason.
            step_refusal = await approved_step_refusal(
                operator=operator,
                descriptor=descriptor,
                connector_id=connector_id,
                target=target,
            )
            if step_refusal is not None:
                policy_decision_var.set(PermissionVerdict.DENY.value)
                duration_ms = _elapsed_ms(started)
                return await _audit_denied_and_return(
                    result_denied(op_id, step_refusal, duration_ms),
                    operator=operator,
                    descriptor=descriptor,
                    target=target,
                    params=params,
                    params_hash=params_hash,
                    duration_ms=duration_ms,
                )

        # --- Step 5: connector resolution ---------------------------------
        connector_instance: Connector | None
        resolution_error: ResolutionLabel | None
        exception_message: str | None
        if pre_resolved_connector_class is None:
            (
                connector_instance,
                resolution_error,
                exception_message,
            ) = await _resolve_connector_instance(descriptor, target)
        elif descriptor.source_kind == "ingested" and (
            refusal := _ingested_refusal_of(pre_resolved_connector_class, descriptor, target)
        ):
            connector_instance = None
            resolution_error, exception_message = refusal
        else:
            connector_instance, resolution_error, exception_message = (
                get_or_create_connector_instance(pre_resolved_connector_class),
                None,
                None,
            )
        if resolution_error == "target_required":
            # G0.20-T6 (#1506): a connector-bound (self-first) typed/composite
            # handler invoked with ``target=None``. Clean usage error before
            # the handler proceeds unbound and trips ``dispatch_typed``'s loud
            # self-guard RuntimeError (preserved for genuine instance-cache
            # faults, which only arise when a target *was* supplied).
            return result_target_required(op_id, _elapsed_ms(started))
        if resolution_error in INGESTED_REFUSALS:
            # Also an approved call: nothing reaches the vendor.
            duration_ms = _elapsed_ms(started)
            return await _audit_denied_and_return(
                result_ingested_refusal(
                    resolution_error, op_id, exception_message or "", duration_ms
                ),
                operator=operator,
                descriptor=descriptor,
                target=target,
                params=params,
                params_hash=params_hash,
                duration_ms=duration_ms,
            )
        if resolution_error == "no_connector":
            # #2701: the resolver miss is on the TARGET's product/version,
            # not the ``connector_id`` the caller passed. That connector_id
            # already resolved a valid descriptor at Step 2 (else
            # ``result_unknown_op`` fired), so echoing its parsed
            # ``(product, version)`` here names the wrong input and reads as
            # "your connector_id is wrong" -- the exact misattribution that
            # sent the reporter chasing connector ids. Name the target's
            # registered product and the version the resolver actually read
            # (which may be ``None``). Fall back to the connector_id pair
            # only when there is no target product to name (e.g. an ingested
            # op dispatched with ``target=None``).
            target_product = getattr(target, "product", None)
            if isinstance(target_product, str) and target_product:
                miss_product = target_product
                miss_version: str | None = resolve_target_version(target)
            else:
                miss_product = product
                miss_version = version
            return result_no_connector(
                op_id,
                miss_product,
                miss_version,
                _elapsed_ms(started),
                exception_message=exception_message,
                hint=stale_openbao_probe_hint(target),
            )
        if resolution_error == "ambiguous_connector":
            # The exception's message is the single most diagnostic string
            # the resolver computes (candidate list + remediation step);
            # surface it verbatim under ``extras["exception_message"]``.
            # ``exception_message`` is guaranteed non-None for this label
            # by ``resolve_connector_or_label``'s contract — the empty
            # string fallback is a defensive type-check guard, never hit.
            return result_ambiguous_connector(
                op_id,
                product,
                version,
                exception_message or "",
                _elapsed_ms(started),
            )

        # #3879: a target changed on another server (or by this one, before
        # this process saw it) must not be served with the login kept for its
        # old values. One dict lookup per dispatch; a drop only on a change,
        # and also the first time this process sees the target.
        if target is not None:
            await forget_target_if_changed(target)

        # An approved change waited for a person, so its kept login may have
        # ended. It starts with a fresh login, for every connector kind. A
        # child step of an approved multi-step operation is not dispatched
        # with ``_approved``, so the login is dropped once for the whole run.
        if _approved and target is not None:
            await drop_login_before_approved_change(descriptor, connector_instance, target)

        # --- Steps 6/7/8/9: branch + reduce + audit + broadcast -----------
        return await _execute_and_audit(
            op_id=op_id,
            connector_id=connector_id,
            descriptor=descriptor,
            connector_instance=connector_instance,
            operator=operator,
            target=target,
            params=params,
            params_hash=params_hash,
            started=started,
            # The audit row stores fingerprints in place of the hidden values
            # either way.
            secret_view=_secret_view(
                operator,
                reveal_secret=reveal_secret,
                console_value_page=console_value_page,
                op_class=op_class,
            ),
        )
    except PrincipalBlockUnavailableError as unreadable:
        # The block list cannot be read in a check of this call: the policy gate
        # (the cover of a run approval reads the list with no copy), the
        # step checks, or the checks of an approved run. The call does not
        # run. A step notes the refusal, so its multi-step operation stops
        # with it. A check inside the run answers in the run
        # (:func:`_audit_blocked_step_and_return`).
        if composite_depth_var.get() != COMPOSITE_DEPTH_TOP_LEVEL:
            mark_step_refused(unreadable)
        refused = refusal_for_blocked_step(
            op_id,
            unreadable,
            # After an approval: what the run that waited had sent.
            earlier_sent=earlier_run_sent_a_request(op_id),
        )
        return await _audit_error_and_return(
            refused,
            audit_id=uuid.uuid4(),
            operator=operator,
            descriptor=descriptor,
            target=target,
            params=params,
            params_hash=params_hash,
            duration_ms=refused.duration_ms,
        )
    finally:
        policy_decision_var.reset(_verdict_token)
        reveal_secret_var.reset(_reveal_token)
        if _approved_run_token is not None:
            approved_run_var.reset(_approved_run_token)
        restore_audit_extras(_audit_extras)
        # #3500: release the concurrency slot (no-op when none was taken --
        # the disabled / non-top-level / approved paths). Best-effort: a
        # release hiccup must not turn a decided result into an exception,
        # and the slot's safety TTL is the backstop if the DECR never lands.
        try:
            await release_dispatch_slot(_dispatch_slot_key)
        except Exception:
            import structlog as _structlog

            _structlog.get_logger(__name__).exception(
                "dispatch_slot_release_failed",
                op_id=op_id,
                operator_sub=operator.sub,
            )
