# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Shared steps of the approved-reveal tests (no-store headers, the value page, MCP).

A person asks to see a secret value of ``vault.kv.read``
(``reveal_secret: true``) in the web console. The call waits for approval;
a second person approves it, which runs nothing. The tests then fetch the
value on the value page, or try another way and get none.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import AsyncMock
from uuid import UUID

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.connectors.base import Connector
from meho_backplane.connectors.registry import register_connector_v2
from meho_backplane.connectors.schemas import FingerprintResult, OperationResult, ProbeResult
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.operations import dispatch, register_typed_operation
from meho_backplane.operations.approval_queue import (
    approve_request,
    resume_dispatch_after_approval,
)
from meho_backplane.operations.approved_reveal import (
    WAITING_FOR_REQUESTER,
    fetch_approved_reveal,
)
from meho_backplane.retrieval.embedding import EMBEDDING_DIMENSION

#: A made-up secret value. Joined from parts at run time, so neither the
#: source nor the compiled code holds the whole value.
SECRET_VALUE = "-".join(("made", "up", "password", "6273"))
CONNECTOR_ID = "vault-1.x"
READ_OP = "vault.kv.read"
#: A plain read (not a credential read) whose answer has a secret-named field.
#: A person's ``reveal_secret: true`` on it runs at once, with no approval.
PLAIN_OP = "vault.app.config"
#: An operation that makes a new credential and returns it. Its approved
#: reveal answers with :data:`SECRET_VALUE` in ``secret_id``.
MINT_OP = "vault.auth.approle.generate_secret_id"


class _VaultStub(Connector):
    product = "vault"
    version = "1.x"
    impl_id = "vault"

    async def fingerprint(self, target: Any, operator: Any = None) -> FingerprintResult:  # type: ignore[override]
        raise NotImplementedError

    async def probe(self, target: Any) -> ProbeResult:  # type: ignore[override]
        raise NotImplementedError

    async def execute(self, target: Any, op_id: str, params: dict[str, Any]) -> OperationResult:  # type: ignore[override]
        raise NotImplementedError


async def _read_handler(operator: Operator, target: Any, params: dict[str, Any]) -> dict[str, Any]:
    return {"data": {"password": SECRET_VALUE, "username": "app"}, "version": 1}


async def _plain_handler(operator: Operator, target: Any, params: dict[str, Any]) -> dict[str, Any]:
    return {"name": "app", "password": SECRET_VALUE}


async def _mint_handler(operator: Operator, target: Any, params: dict[str, Any]) -> dict[str, Any]:
    return {"data": {"secret_id": SECRET_VALUE, "secret_id_accessor": "accessor-6273"}}


def _embedding_service() -> AsyncMock:
    service = AsyncMock()
    service.encode_one.return_value = [0.0] * EMBEDDING_DIMENSION
    service.encode.return_value = [[0.0] * EMBEDDING_DIMENSION]
    service.dimension = EMBEDDING_DIMENSION
    return service


async def register_plain_read() -> None:
    """Register :data:`PLAIN_OP`, which answers with :data:`SECRET_VALUE` in ``password``.

    Call after :func:`register_vault_read`, which registers the connector.
    """
    await register_typed_operation(
        product="vault",
        version="1.x",
        impl_id="vault",
        op_id=PLAIN_OP,
        handler=_plain_handler,
        summary="Read the app config.",
        description="Read the app config.",
        parameter_schema={"type": "object", "properties": {}, "additionalProperties": False},
        when_to_use=None,
        embedding_service=_embedding_service(),
    )


async def register_mint_op() -> None:
    """Register :data:`MINT_OP`, which answers with a new :data:`SECRET_VALUE`.

    Call after :func:`register_vault_read`, which registers the connector.
    """
    await register_typed_operation(
        product="vault",
        version="1.x",
        impl_id="vault",
        op_id=MINT_OP,
        handler=_mint_handler,
        summary="Make a new AppRole secret ID.",
        description="Make a new AppRole secret ID.",
        parameter_schema={"type": "object", "properties": {}, "additionalProperties": False},
        when_to_use=None,
        embedding_service=_embedding_service(),
    )


async def register_vault_read() -> None:
    """Register a ``vault.kv.read`` stand-in that answers with :data:`SECRET_VALUE`."""
    service = _embedding_service()
    register_connector_v2(product="vault", version="", impl_id="", cls=_VaultStub)
    await register_typed_operation(
        product="vault",
        version="1.x",
        impl_id="vault",
        op_id=READ_OP,
        handler=_read_handler,
        summary="Read a KV v2 secret.",
        description="Read a secret.",
        parameter_schema={
            "type": "object",
            "properties": {"path": {"type": "string"}},
            "required": ["path"],
            "additionalProperties": False,
        },
        when_to_use=None,
        embedding_service=service,
    )


async def parked_reveal(requester: Operator, path: str | None = "app/db") -> UUID:
    """*requester* asks to see the value at *path*; the call waits for approval.

    With *path* ``None``, *requester* asks for a new credential of :data:`MINT_OP`.
    The request is made on a console value page: a call without its mark
    makes none.
    """
    parked = await dispatch(
        operator=requester.model_copy(update={"web_session": True}),
        connector_id=CONNECTOR_ID,
        op_id=READ_OP if path is not None else MINT_OP,
        target=None,
        params={"path": path, "reveal_secret": True}
        if path is not None
        else {"reveal_secret": True},
        console_value_page=True,
    )
    assert parked.status == "awaiting_approval", parked.error
    return UUID(parked.extras["approval_request_id"])


async def approved_reveal(requester: Operator, path: str | None = "app/db") -> UUID:
    """*requester*'s reveal waits; a tenant admin approves it. Nothing runs.

    An admin may approve also a dangerous change, such as :data:`MINT_OP`.
    """
    request_id = await parked_reveal(requester, path)
    reviewer = requester.model_copy(
        update={"sub": "reviewer-6273", "tenant_role": TenantRole.TENANT_ADMIN}
    )
    async with get_sessionmaker()() as session:
        approved = await approve_request(session, request_id, operator=reviewer)
        await session.commit()
    answer = await resume_dispatch_after_approval(operator=reviewer, request=approved, params=None)
    assert answer.status == WAITING_FOR_REQUESTER, answer
    assert SECRET_VALUE not in answer.model_dump_json()
    return request_id


async def fetch_on_value_page(
    requester: Operator, request_id: UUID, **kwargs: Any
) -> OperationResult:
    """*requester* fetches the approved reveal *request_id* on the console's value page."""
    return await fetch_approved_reveal(
        requester.model_copy(update={"web_session": True}),
        request_id,
        console_value_page=True,
        **kwargs,
    )
