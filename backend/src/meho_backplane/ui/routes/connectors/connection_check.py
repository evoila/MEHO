# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The "Test connection" check of a target: three steps, each ok or failed.

The button on the target page runs, in this order, and stops at the first
step that fails:

1. **Credential.** MEHO sends the target's own ``secret_ref`` once more
   through :func:`~meho_backplane.api.v1.targets.update_target` (the
   documented way to make MEHO sign in again: connectors drop what they keep
   for the target). Then it reads the metadata of the secret
   (``vault.kv.versions``, no value). No stored credential stops the check.
2. **Product and version.** The probe of the target
   (:func:`~meho_backplane.api.v1.targets.probe_and_store_fingerprint`). It
   stores the detected product and version, as the re-probe button does.
   A failed probe stores a ``reason`` (one fixed list for every connector
   kind); the step shows a fixed text for it. For a refused address it shows
   the address rule's own text, kept from the failed try. When MEHO's own
   read of the target's secret failed, it says so, whatever the error. When
   the target has no secret path, or one in a wrong form, it says that MEHO
   did not call the secret store.
3. **A first read.** The connector's ``test_operation``, run on the target
   through :func:`~meho_backplane.operations.meta_tools.call_operation`, like
   the Operations page runs an operation. It runs only when it is on for the
   tenant, its risk level for the tenant is ``safe``, it needs no approval
   and it changes nothing (a write that its connector marks ``safe`` is left
   out). Otherwise, and for a connector with no test read (or one that
   MEHO left out at start), the page lists up to 25 such reads that need no
   input; the person picks one.

Every failure says what happened in plain words and what to do. Texts that
MEHO already has are reused. The answer never holds a value of the
credential and never the raw text of the system.

Steps 1 and 2 share one transaction that the caller opens. Step 3 runs after
it, so the dispatcher reads the stored product and version.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Final, Literal

import structlog
from fastapi import HTTPException
from sqlalchemy import Select, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.api.v1.targets import (
    PROBE_SETTINGS_CHANGED,
    FingerprintFailed,
    probe_and_store_fingerprint,
    update_target,
)
from meho_backplane.auth.operator import Operator
from meho_backplane.auth.store_errors import logs_without_store_text
from meho_backplane.connectors._shared.credential_backend import (
    SecretReadFailure,
    watch_secret_reads,
)
from meho_backplane.connectors._shared.fingerprint import (
    CaughtSecretReadError,
    SecretReadAnswer,
    address_refusal,
    failure_reason,
)
from meho_backplane.connectors._shared.vault_creds import (
    TargetSecretForbiddenError,
    TargetSecretNotFoundError,
    secret_field_map_of,
)
from meho_backplane.connectors.base import Connector
from meho_backplane.connectors.resolver import resolve_connector_or_label
from meho_backplane.connectors.schemas import ProbeFailureReason
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import EndpointDescriptor
from meho_backplane.db.models import Target as TargetORM
from meho_backplane.operations._errors_target_secret import target_secret_error_detail
from meho_backplane.operations._left_out import left_out_op
from meho_backplane.operations._lookup import (
    enabled_for_tenant_clause,
    installed_owner_clause,
    lookup_descriptor,
    parse_connector_id,
    visible_scope_clause,
)
from meho_backplane.operations.connector_declaration_check import _empty_call_problems
from meho_backplane.operations.meta_tools import call_operation
from meho_backplane.operations.op_policy import EffectivePolicy, OpKey, effective_policy_map
from meho_backplane.operations.role_floors import asks_for_change
from meho_backplane.targets.schemas import TargetUpdate
from meho_backplane.ui.routes.connectors.credential_plan import (
    StoredStatus,
    plan_credential_card,
    read_stored_status,
)
from meho_backplane.ui.routes.connectors.detail import _build_connector_id
from meho_backplane.ui.routes.vault.routes import _vault_connector_id

__all__ = [
    "MAX_OP_ID_LENGTH",
    "CheckResult",
    "ReadChoice",
    "Step",
    "check_credential_and_product",
    "pick_read",
    "run_test_read",
    "safe_reads_without_input",
]

_log = structlog.get_logger(__name__)

StepState = Literal["ok", "failed", "not_run"]

#: The most reads the picker lists, and the rows read from the catalog at a time.
_MAX_CHOICES: Final[int] = 25
_BATCH_SIZE: Final[int] = 500

#: The longest op id the form takes, the same as on the Operations page.
MAX_OP_ID_LENGTH: Final[int] = 512

_PICK_HINT: Final[str] = "Pick one of the reads below. MEHO runs it on this target."


@dataclass(frozen=True)
class Step:
    """One step of the check, as the page shows it."""

    title: str
    state: StepState
    text: str = ""
    todo: str = ""


@dataclass(frozen=True)
class ReadChoice:
    """A ``safe`` read that needs no input, offered when the connector names none."""

    op_id: str
    summary: str


@dataclass
class CheckResult:
    """Everything the page needs to show the result of the check."""

    target_name: str
    steps: list[Step] = field(default_factory=list)
    #: The answer of the test read, shown by the shared result fragment.
    envelope: dict[str, Any] | None = None
    #: Reads to pick from, when the connector names no test read.
    choices: list[ReadChoice] = field(default_factory=list)
    #: The connector has no read to test with (step 3 says so).
    no_read: bool = False


def _not_run(title: str) -> Step:
    return Step(title=title, state="not_run", text="Not run: an earlier step failed.")


_TITLE_CREDENTIAL: Final[str] = "Credential"
_TITLE_PRODUCT: Final[str] = "Product and version"
_TITLE_READ: Final[str] = "First read"


def _secret_failure(
    exc: TargetSecretNotFoundError | TargetSecretForbiddenError, op: Operator
) -> Step:
    detail = target_secret_error_detail(exc, tenant_id=op.tenant_id)
    return Step(
        title=_TITLE_PRODUCT,
        state="failed",
        text=str(detail["message"]),
    )


# ---------------------------------------------------------------------------
# Step 1: credential
# ---------------------------------------------------------------------------


def _stored_step(stored: StoredStatus, path: str) -> Step:
    if stored.state == "stored":
        when = f", changed {stored.changed_at}" if stored.changed_at else ""
        return Step(
            _TITLE_CREDENTIAL,
            "ok",
            f"A credential is stored at {path} (version {stored.version}{when}).",
        )
    if stored.state == "none":
        return Step(
            _TITLE_CREDENTIAL,
            "failed",
            f"No credential is stored at {path}.",
            "Store one in the Credential card on this page, then test again.",
        )
    code = ((stored.envelope or {}).get("extras") or {}).get("error_code")
    if code == "connector_vault_forbidden":
        return Step(
            _TITLE_CREDENTIAL,
            "failed",
            f"The secret store refused MEHO the read of {path}.",
            "Check that the login MEHO uses for the secret store may read this path.",
        )
    return Step(
        _TITLE_CREDENTIAL,
        "failed",
        f"MEHO could not read the details of the credential at {path}.",
        "Check that the secret store is reachable, then test again.",
    )


async def _check_credential(session: AsyncSession, operator: Operator, target: TargetORM) -> Step:
    plan = await plan_credential_card(operator, target)
    if plan.state == "no_credential":
        return Step(_TITLE_CREDENTIAL, "ok", "This connector needs no credential.")
    secret_ref = (target.secret_ref or "").strip()
    if not secret_ref:
        return Step(
            _TITLE_CREDENTIAL,
            "failed",
            "This target has no credential stored: it has no secret path.",
            "Store a credential in the Credential card, or set a secret path on the target.",
        )
    # The same secret_ref again: connectors drop the logins they keep, so the
    # next sign-in reads the newest credential.
    try:
        await update_target(target.name, TargetUpdate(secret_ref=secret_ref), operator, session)
    except HTTPException as exc:
        # A fixed text: the detail of an error is not shown on the page.
        return Step(
            _TITLE_CREDENTIAL,
            "failed",
            f"MEHO could not refresh the target's login (HTTP status {exc.status_code}).",
            "Open the target's edit page, check its settings, then test again.",
        )
    if plan.store == "vault":
        connector_id = await _vault_connector_id(operator)
        stored = await read_stored_status(operator, connector_id, plan.mount, plan.path)
        return _stored_step(stored, f"{plan.mount}/{plan.path}")
    return Step(
        _TITLE_CREDENTIAL,
        "ok",
        "MEHO will sign in again with the newest credential. This install keeps the "
        "credential outside Vault, so the read in step 3 shows whether it exists.",
    )


# ---------------------------------------------------------------------------
# Step 2: product and version
# ---------------------------------------------------------------------------


def _missing_map_fields(detail: Any, target: TargetORM) -> list[str] | None:
    """The missing field names of a "field map points to a missing field" error.

    Any connector can raise this kind with its own list, so only names that
    are source fields of the target's own stored field map are kept.
    """
    if not isinstance(detail, dict) or detail.get("kind") != "secret_field_map_source_missing":
        return None
    fields = detail.get("missing_source_fields")
    if not isinstance(fields, list):
        return []
    sources = set(secret_field_map_of(target).values())
    return [f for f in fields if isinstance(f, str) and f in sources]


def _probe_http_failure(exc: HTTPException, target: TargetORM) -> str:
    """Plain words for a probe that failed with an HTTP error other than a connector's.

    Only fixed texts: the detail of the error can hold a connector's own text.
    """
    detail = exc.detail
    if exc.status_code == 501:
        return f"No connector matches the product {target.product!r} of this target."
    if exc.status_code == 409 and detail == PROBE_SETTINGS_CHANGED:
        return "The target changed while MEHO probed it. Nothing was stored. Probe it again."
    if exc.status_code == 409:
        return (
            f"More than one connector matches the product {target.product!r}. Pick one on "
            "the target's edit page, then test again."
        )
    missing = _missing_map_fields(detail, target) if exc.status_code == 422 else None
    if missing:
        return (
            f"The stored credential has no field named {', '.join(missing)}, but the "
            "target's field map points to it. Fix the field map or the credential, then "
            "test again."
        )
    if missing is not None:
        return (
            "The stored credential lacks a field that the target's field map points to. "
            "Fix the field map or the credential, then test again."
        )
    return f"The probe failed (HTTP status {exc.status_code})."


#: The text and what to do for each reason of a failed probe. The address
#: rule's two reasons show the rule's own text (:func:`_refused_step`).
_REASON_TEXTS: Final[dict[str, tuple[str, str]]] = {
    "connect_failed": (
        "MEHO could not reach the system at this address.",
        "Check the host, the port and the network, then test again.",
    ),
    "auth_failed": (
        "The system refused the login.",
        "Check the credential in the Credential card, then test again.",
    ),
    "access_denied": (
        "The login works, but this account may not read what the probe reads.",
        "Give the account the right to read the product and version, or use another "
        "account, then test again.",
    ),
    "tls_failed": (
        "MEHO could not trust the certificate of the system.",
        "Check the certificate settings of the target (its CA pin and TLS server name), "
        "then test again.",
    ),
    "other": (
        "The probe of the system failed.",
        "Check the settings of the target and that the system works, then test again.",
    ),
}
#: For a failed probe with no reason (a connector that sets none).
_NOT_REACHED: Final[tuple[str, str]] = _REASON_TEXTS["connect_failed"]
_ADDRESS_REASONS: Final = frozenset({"address_refused", "name_unresolved"})
_REFUSED_BEFORE: Final[str] = "MEHO did not call the address: the address rule refused it."
#: MEHO's own read of the target's secret failed, whatever the class of its error.
_SECRET_READ_FAILED: Final[Step] = Step(
    _TITLE_PRODUCT,
    "failed",
    "MEHO could not read the secret of the target from the secret store.",
    "Check that the secret store works and that MEHO may read the target's secret path, "
    "then test again.",
)
#: The read failed before MEHO called the secret store (the ``fault`` of its record).
_WRONG_FORM: Final[Step] = Step(
    _TITLE_PRODUCT,
    "failed",
    "A secret path that the probe reads is not in a form MEHO can read. MEHO did not "
    "call the secret store.",
    "Check the secret path on the target's edit page: the kind of store before the colon, "
    "and the path inside the store (for Vault, without secret/data/ at the start). Then "
    "test again.",
)
_SECRET_REF_FAULTS: Final[dict[str, Step]] = {
    "missing": Step(
        _TITLE_PRODUCT,
        "failed",
        "The probe needs a secret, but this target has no secret path. MEHO did not call "
        "the secret store.",
        "Set a secret path on the target's edit page, or store a credential in the "
        "Credential card, then test again.",
    ),
    "wrong_form": _WRONG_FORM,
    "unknown_kind": _WRONG_FORM,
    "refused": Step(
        _TITLE_PRODUCT,
        "failed",
        "MEHO refused to read a secret of the probe: its Google Cloud project is not on "
        "MEHO's list of allowed projects. MEHO did not call the secret store.",
        "Check the project setting GSM_PARAM_ALLOWED_PROJECTS: add the project, or move the "
        "secret to a listed project. Then test again.",
    ),
}


def _ending_fault(exc: HTTPException, failures: list[SecretReadFailure]) -> str:
    """The reason of the failed read that ended the probe: carried, or of the noted error."""
    for error in (exc, exc.__cause__):
        if isinstance(error, (SecretReadAnswer, CaughtSecretReadError)):
            return error.fault
        for failure in failures:
            if failure.error is error:
                return failure.fault
    return ""


def _refused_step(refusal: str | None) -> Step:
    """The address rule refused the address: show the rule's own text from the failed try."""
    if not refusal:
        return Step(_TITLE_PRODUCT, "failed", _REFUSED_BEFORE)
    return Step(
        _TITLE_PRODUCT, "failed", f"MEHO did not call the address. {refusal} Nothing was probed."
    )


def _reason_step(reason: ProbeFailureReason | None, refusal: str | None) -> Step:
    """Step 2's fixed text for the *reason* of a failed probe."""
    if reason in _ADDRESS_REASONS:
        return _refused_step(refusal)
    text, todo = _REASON_TEXTS.get(reason or "", _NOT_REACHED)
    return Step(_TITLE_PRODUCT, "failed", text, todo)


@logs_without_store_text  # the whole probe: no log line holds store text
async def _check_product(session: AsyncSession, operator: Operator, target: TargetORM) -> Step:
    secret_read_failures: list[SecretReadFailure] = []
    try:
        # As before this change, an error of the target that v0.49.0 answered
        # as an error stores nothing here; the card shows its reason.
        with watch_secret_reads() as secret_read_failures:
            fp = await probe_and_store_fingerprint(
                session, target, operator=operator, asked_as=target.name, store_target_errors=False
            )
    except (TargetSecretNotFoundError, TargetSecretForbiddenError) as secret_exc:
        return _secret_failure(secret_exc, operator)
    except HTTPException as exc:
        cause = exc.__cause__
        if secret_read_failures:
            # MEHO's own read of a secret failed, and no later read of it
            # worked: the text for the fault of the read that ended the probe.
            fault = _ending_fault(exc, secret_read_failures)
            return _SECRET_REF_FAULTS.get(fault, _SECRET_READ_FAILED)
        if isinstance(exc, FingerprintFailed) and exc.probe_result is not None:
            # An error of the target, not stored: the reason the probe found.
            return _reason_step(exc.probe_result.reason, exc.probe_result.refusal)
        if exc.status_code == 500 and cause is not None:
            # MEHO's own failure: the reason from the error's class.
            refusal = address_refusal(cause)
            return _reason_step(failure_reason(cause), str(refusal) if refusal else None)
        return Step(_TITLE_PRODUCT, "failed", _probe_http_failure(exc, target))
    if not fp.reachable:
        return _reason_step(fp.reason, fp.refusal)
    version = f" {fp.version}" if fp.version else ""
    return Step(
        _TITLE_PRODUCT, "ok", f"Detected {fp.product}{version}. MEHO stored it on the target."
    )


async def check_credential_and_product(
    session: AsyncSession, operator: Operator, target: TargetORM
) -> list[Step]:
    """Run steps 1 and 2 in the caller's transaction; stop at the first failure."""
    credential = await _check_credential(session, operator, target)
    if credential.state != "ok":
        return [credential, _not_run(_TITLE_PRODUCT), _not_run(_TITLE_READ)]
    product = await _check_product(session, operator, target)
    if product.state != "ok":
        return [credential, product, _not_run(_TITLE_READ)]
    return [credential, product]


# ---------------------------------------------------------------------------
# Step 3: the first read
# ---------------------------------------------------------------------------


def _runs_without_approval(policy: EffectivePolicy) -> bool:
    """The tenant's own risk level is ``safe`` and the read needs no approval."""
    return policy.safety_level == "safe" and not policy.requires_approval and not policy.always_wait


def _catalog_batch(
    operator: Operator, product: str, version: str, impl_id: str, after: str | None
) -> Select[tuple[EndpointDescriptor]]:
    """The next rows of the connector a call on it can use, as the dispatcher finds them."""
    stmt = (
        select(EndpointDescriptor)
        .where(
            EndpointDescriptor.product == product,
            EndpointDescriptor.version == version,
            EndpointDescriptor.impl_id == impl_id,
            visible_scope_clause(
                EndpointDescriptor,
                tenant_id=operator.tenant_id,
                product=product,
                version=version,
                impl_id=impl_id,
            ),
            enabled_for_tenant_clause(tenant_id=operator.tenant_id),
            installed_owner_clause(),
            func.length(EndpointDescriptor.op_id) <= MAX_OP_ID_LENGTH,
        )
        .order_by(EndpointDescriptor.op_id)
        .limit(_BATCH_SIZE)
    )
    if after is not None:
        stmt = stmt.where(EndpointDescriptor.op_id > after)
    return stmt


async def safe_reads_without_input(operator: Operator, connector_id: str) -> list[ReadChoice]:
    """Reads of the connector that the tenant may run now and that need no input.

    The tenant's own risk level and approval count, not the stored ones. A
    row that changes something (:func:`asks_for_change`, for example a write
    that its connector marks ``safe``) is left out. This check reads the
    tenant's own risk level and approval too, never a stored approval flag
    that the tenant's policy turned off. The catalog is read in
    batches until the list is full or the catalog ends.
    """
    product, version, impl_id = parse_connector_id(connector_id)
    choices: list[ReadChoice] = []
    after: str | None = None
    async with get_sessionmaker()() as db_session:
        while len(choices) < _MAX_CHOICES:
            stmt = _catalog_batch(operator, product, version, impl_id, after)
            rows = list((await db_session.execute(stmt)).scalars().all())
            if not rows:
                break
            policies = await effective_policy_map(
                db_session, tenant_id=operator.tenant_id, rows=rows
            )
            for row in rows:
                policy = policies[OpKey.of(row)]
                if not _runs_without_approval(policy):
                    continue
                # The write check reads the tenant's own row, as the declared read does.
                db_session.expunge(row)
                row.safety_level = policy.safety_level
                row.requires_approval = policy.requires_approval
                row.policy_always_wait = policy.always_wait
                if await asks_for_change(operator.tenant_id, row, {}):
                    continue
                if _empty_call_problems(row.op_id, row.parameter_schema, row.source_kind):
                    continue
                choices.append(ReadChoice(op_id=row.op_id, summary=(row.summary or "").strip()))
                if len(choices) >= _MAX_CHOICES:
                    break
            if len(rows) < _BATCH_SIZE:
                break
            after = rows[-1].op_id
    return choices


_ERROR_TEXTS: Final[dict[str, str]] = {
    "connector_auth_failed": (
        "The system refused the login. Check the credential in the Credential card."
    ),
    "connector_tls_verify_failed": (
        "MEHO could not trust the certificate of the system. Check the certificate settings "
        "of the target."
    ),
    "connector_timeout": "The system did not answer in time. Check the address and the network.",
    "connector_vault_forbidden": (
        "The secret store refused MEHO the read of the credential. Check the rights of the "
        "login MEHO uses for the secret store."
    ),
    "no_connector": "No connector matches this target's product and version.",
    "unknown_op": "The connector does not know this read. Check that its operations are on.",
    "awaiting_approval": "This read waits for approval, so it did not run.",
    "denied": "MEHO's policy refused this read.",
}


def _read_failure_text(envelope: dict[str, Any]) -> str:
    extras = envelope.get("extras") or {}
    code = str(extras.get("error_code") or envelope.get("status") or "error")
    if code == "target_secret_not_found":
        return str(envelope.get("error") or "MEHO found no secret for this target.")
    text = _ERROR_TEXTS.get(code)
    if text is not None:
        return text
    return f"The read failed (error code {code})."


async def _declared_read(operator: Operator, cls: type[Connector], connector_id: str) -> str | None:
    """The connector's test read, when the tenant may run it now; else ``None``.

    A test read that MEHO left out at start counts as none, as in the
    target-form API. The read must be on for the tenant, and its risk level
    for the tenant must be ``safe`` with no approval. A test read that
    changes something (:func:`asks_for_change`) counts as none too.
    """
    op_id = cls.test_operation
    if not op_id:
        return None
    product, version, impl_id = parse_connector_id(connector_id)
    if left_out_op(product=product, version=version, impl_id=impl_id, op_id=op_id) is not None:
        return None
    row = await lookup_descriptor(
        tenant_id=operator.tenant_id,
        product=product,
        version=version,
        impl_id=impl_id,
        op_id=op_id,
    )
    # lookup_descriptor gives the tenant's own risk level and approval.
    if row is None or row.safety_level != "safe" or row.requires_approval:
        return None
    if getattr(row, "policy_always_wait", False):
        return None
    if await asks_for_change(operator.tenant_id, row, {}):
        return None
    return op_id


async def pick_read(
    operator: Operator, target: TargetORM, op_id: str
) -> tuple[str | None, str | None, list[ReadChoice]]:
    """Return ``(connector_id, op_id to run, choices)`` for step 3.

    The connector's test read runs when the tenant may run it now, whatever
    the form sent. Otherwise the form's ``op_id`` runs only when it is on the
    list of reads that MEHO builds here, never because the form says so.
    """
    cls, label, _message = resolve_connector_or_label(target)
    connector_id = _build_connector_id(target).connector_id
    if cls is None or label is not None or connector_id is None:
        return None, None, []
    declared = await _declared_read(operator, cls, connector_id)
    if declared is not None:
        return connector_id, declared, []
    choices = await safe_reads_without_input(operator, connector_id)
    if op_id and any(choice.op_id == op_id for choice in choices):
        return connector_id, op_id, choices
    return connector_id, None, choices


async def run_test_read(
    operator: Operator, target: TargetORM, op_id_from_form: str, result: CheckResult
) -> Step:
    """Step 3: run the test read (or offer the picker); fill *result*."""
    connector_id, op_id, choices = await pick_read(operator, target, op_id_from_form.strip())
    if connector_id is None:
        return Step(
            _TITLE_READ,
            "failed",
            "No connector matches this target's product and version.",
            "Check the product of the target.",
        )
    if op_id is None:
        result.choices = choices
        if not choices:
            result.no_read = True
            return Step(
                _TITLE_READ,
                "not_run",
                "This connector has no read to test with. Steps 1 and 2 still count.",
            )
        return Step(_TITLE_READ, "not_run", _PICK_HINT)
    envelope = await call_operation(
        operator,
        {"connector_id": connector_id, "op_id": op_id, "target": target.name, "params": {}},
    )
    _log.info(
        "ui_target_test_read",
        target_id=str(target.id),
        tenant_id=str(operator.tenant_id),
        op_id=op_id,
        status=envelope.get("status"),
    )
    if envelope.get("status") == "ok":
        result.envelope = envelope
        return Step(_TITLE_READ, "ok", f"The read {op_id} worked on this target.")
    return Step(_TITLE_READ, "failed", _read_failure_text(envelope))
