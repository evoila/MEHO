# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Structured :class:`OperationResult` builders for the G0.6 dispatcher.

The dispatcher (T5 #396) never raises -- every operator-visible failure
mode returns one of these :class:`OperationResult` shapes. Keeping the
builders here (rather than inline in :mod:`dispatcher`) lets the
dispatcher's :func:`dispatch` body stay focused on control flow.

The builders live in one module per group: ``common`` (shared text
helpers), ``lookup``, ``policy``, ``approval``, ``connector``,
``upstream_http``, ``connector_auth``, ``vault_access``, ``tls`` and
``status``. Import them from this package, not from those modules.

Each builder owns one ``error_code`` from the contract documented in
:mod:`meho_backplane.operations.dispatcher`'s module docstring:
``unknown_op`` / ``unknown_connector`` / ``invalid_params`` /
``invalid_op_schema`` / ``no_connector`` /
``ambiguous_connector`` / ``handler_unreachable`` /
``connector_package_not_installed`` / ``denied`` /
``awaiting_approval`` / ``connector_unsupported`` /
``connector_http_403`` / ``connector_http_422`` /
``connector_auth_failed`` / ``connector_tls_verify_failed`` /
``connector_vault_forbidden`` / ``connector_probe_refused`` /
``probe_pool_busy`` / ``write_capability_denied`` / ``not_found`` / ``connector_timeout`` /
``vault_credentials_read_error`` / ``connector_error`` /
``release_changed_while_waiting``.
The ``status`` field maps
to ``OperationResult.status``; the ``error_code`` lives in ``extras``
so callers can both string-match the ``error`` field
(``error.startswith("unknown_op:")``) and parse the code for structured
handling.
"""

from __future__ import annotations

from meho_backplane.operations._errors.approval import (
    TARGET_NOT_RECORDED_CODE,
    result_already_resumed,
    result_awaiting_approval,
    result_composite_resume_read_not_sent,
    result_composite_resume_repeats_write,
    result_composite_resume_state_missing,
    result_composite_resume_step_outcome_unknown,
    result_composite_terminal_error,
    result_idempotency_key_conflict,
    result_object_changed_since_approval,
    result_park_check_refused,
    result_preview_changed_since_approval,
    result_release_changed_while_waiting,
    result_resume_params_unavailable,
    result_target_changed_since_approval,
    result_target_gone_since_approval,
    result_target_not_recorded,
)
from meho_backplane.operations._errors.approval import (
    result_announce_required as result_announce_required,
)
from meho_backplane.operations._errors.approval import (
    result_blast_radius_required as result_blast_radius_required,
)
from meho_backplane.operations._errors.approval import (
    result_preview_binding_required as result_preview_binding_required,
)
from meho_backplane.operations._errors.approval import (
    result_preview_hash_mismatch as result_preview_hash_mismatch,
)
from meho_backplane.operations._errors.common import (
    _EXC_MESSAGE_CAP as _EXC_MESSAGE_CAP,
)
from meho_backplane.operations._errors.common import (
    _UPSTREAM_MESSAGE_CAP as _UPSTREAM_MESSAGE_CAP,
)
from meho_backplane.operations._errors.common import (
    MESSAGE_SOURCE_KEY,
    MESSAGE_SOURCE_MEHO,
    UPSTREAM_SAID,
    VAULT_SAID,
    connector_failure_text,
)
from meho_backplane.operations._errors.common import (
    _sanitize_free_text as _sanitize_free_text,
)
from meho_backplane.operations._errors.connector import (
    is_probe_pool_busy as is_probe_pool_busy,
)
from meho_backplane.operations._errors.connector import (
    is_probe_refused as is_probe_refused,
)
from meho_backplane.operations._errors.connector import (
    is_redirect_on_change,
    note_failed_call,
    redirect_change_may_have_run,
    result_connector_error,
    result_connector_not_found,
    result_connector_probe_refused,
    result_connector_redirect_on_change,
    result_connector_unsupported,
    result_probe_pool_busy,
    result_vault_credentials_read_error,
)
from meho_backplane.operations._errors.connector import (
    result_connector_timeout as result_connector_timeout,
)
from meho_backplane.operations._errors.connector_auth import (
    RESTAGE_KV_PUT_DATA_ARG as RESTAGE_KV_PUT_DATA_ARG,
)
from meho_backplane.operations._errors.connector_auth import (
    _auth_restage_remediation as _auth_restage_remediation,
)
from meho_backplane.operations._errors.connector_auth import (
    _shell_arg as _shell_arg,
)
from meho_backplane.operations._errors.connector_auth import (
    is_auth_failed_status as is_auth_failed_status,
)
from meho_backplane.operations._errors.connector_auth import (
    result_connector_auth_failed,
)
from meho_backplane.operations._errors.lookup import (
    _MAX_VALIDATION_ERRORS as _MAX_VALIDATION_ERRORS,
)
from meho_backplane.operations._errors.lookup import (
    result_ambiguous_connector,
    result_ambiguous_target,
    result_connector_package_not_installed,
    result_handler_unreachable,
    result_if_left_out,
    result_invalid_op_schema,
    result_invalid_params,
    result_license_read_off,
    result_no_connector,
    result_no_target,
    result_operation_left_out,
    result_target_host_invalid,
    result_target_invalid_type,
    result_target_required,
    result_unknown_connector,
    result_unknown_op,
    result_unqualified_target_version,
    unknown_connector_message,
)
from meho_backplane.operations._errors.policy import (
    READ_SCOPE_DENIED_CODE,
    result_audit_commit_failed,
    result_denied,
    result_rate_limited,
    result_receipt_too_large,
)
from meho_backplane.operations._errors.policy import (
    result_audit_row_invalid as result_audit_row_invalid,
)
from meho_backplane.operations._errors.status import (
    status_code_for_result,
    wrap_ok_result,
)
from meho_backplane.operations._errors.tls import (
    result_connector_tls_verify_failed,
)
from meho_backplane.operations._errors.upstream_http import (
    result_connector_http_403,
    result_connector_http_410,
    result_connector_http_422,
)
from meho_backplane.operations._errors.vault_access import (
    result_connector_vault_forbidden,
    result_connector_vault_write_forbidden,
    result_write_capability_denied,
)

__all__ = [
    "MESSAGE_SOURCE_KEY",
    "MESSAGE_SOURCE_MEHO",
    "READ_SCOPE_DENIED_CODE",
    "TARGET_NOT_RECORDED_CODE",
    "UPSTREAM_SAID",
    "VAULT_SAID",
    "connector_failure_text",
    "is_redirect_on_change",
    "note_failed_call",
    "redirect_change_may_have_run",
    "result_already_resumed",
    "result_ambiguous_connector",
    "result_ambiguous_target",
    "result_audit_commit_failed",
    "result_awaiting_approval",
    "result_composite_resume_read_not_sent",
    "result_composite_resume_repeats_write",
    "result_composite_resume_state_missing",
    "result_composite_resume_step_outcome_unknown",
    "result_composite_terminal_error",
    "result_connector_auth_failed",
    "result_connector_error",
    "result_connector_http_403",
    "result_connector_http_410",
    "result_connector_http_422",
    "result_connector_not_found",
    "result_connector_package_not_installed",
    "result_connector_probe_refused",
    "result_connector_redirect_on_change",
    "result_connector_tls_verify_failed",
    "result_connector_unsupported",
    "result_connector_vault_forbidden",
    "result_connector_vault_write_forbidden",
    "result_denied",
    "result_handler_unreachable",
    "result_idempotency_key_conflict",
    "result_if_left_out",
    "result_invalid_op_schema",
    "result_invalid_params",
    "result_license_read_off",
    "result_no_connector",
    "result_no_target",
    "result_object_changed_since_approval",
    "result_operation_left_out",
    "result_park_check_refused",
    "result_preview_changed_since_approval",
    "result_probe_pool_busy",
    "result_rate_limited",
    "result_receipt_too_large",
    "result_release_changed_while_waiting",
    "result_resume_params_unavailable",
    "result_target_changed_since_approval",
    "result_target_gone_since_approval",
    "result_target_host_invalid",
    "result_target_invalid_type",
    "result_target_not_recorded",
    "result_target_required",
    "result_unknown_connector",
    "result_unknown_op",
    "result_unqualified_target_version",
    "result_vault_credentials_read_error",
    "result_write_capability_denied",
    "status_code_for_result",
    "unknown_connector_message",
    "wrap_ok_result",
]
