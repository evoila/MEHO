# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""A run after a person's approval, set up as the real park, approve and resume set it up.

A test that checks a step of such a run binds the one who asked with
:func:`asked_by` (or runs the call with :func:`as_the_asker`), as
``composite_resume_binding`` does on the approve route and in the agent's
own wait. A step is judged as that login.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Iterator
from contextlib import contextmanager
from typing import Any
from unittest.mock import AsyncMock
from uuid import UUID

from meho_backplane.auth.operator import Operator, PrincipalKind, TenantRole
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import ApprovalRequest
from meho_backplane.operations._lookup import parse_connector_id
from meho_backplane.operations.approval_queue import (
    ResumeRequester,
    approve_request,
    resume_requester_var,
)
from meho_backplane.operations.typed_register import register_typed_operation


@contextmanager
def asked_by(asker: Operator) -> Iterator[None]:
    """Bind *asker* as the one who asked for the run, with its record and kind of session."""
    from meho_backplane.auth.caller_kind import caller_kind
    from meho_backplane.operations.secondary_target_policy import requester_subject

    token = resume_requester_var.set(
        ResumeRequester(
            sub=asker.sub,
            act=None,
            name=asker.name,
            kind=asker.principal_kind.value,
            subject=requester_subject(asker),
            caller_kind=caller_kind(asker, None),
        )
    )
    try:
        yield
    finally:
        resume_requester_var.reset(token)


async def as_the_asker[T](call: Callable[..., Awaitable[T]], /, **kwargs: Any) -> T:
    """Run *call* with its ``operator`` bound as the one who asked for the run."""
    with asked_by(kwargs["operator"]):
        return await call(**kwargs)


def with_card_levels(effect: dict[str, Any] | None, level: str = "caution") -> dict[str, Any]:
    """*effect* with the two levels a park stamps on the approval card."""
    return {**(effect or {}), "safety_level": level, "registered_level": level}


def with_asker_record(effect: dict[str, Any] | None, asker: Operator) -> dict[str, Any]:
    """*effect* with the record of who asked and the kind of session, as a park stores them.

    For a request row that a test builds by hand. The run of an approved
    request looks at its target as the one who asked, so a row with no
    such record does not run.
    """
    from meho_backplane.auth.caller_kind import caller_kind
    from meho_backplane.auth.caller_record import CALLER_KIND_KEY
    from meho_backplane.operations._preview import REQUESTER_RECORD_KEY
    from meho_backplane.operations.secondary_target_policy import requester_subject

    return {
        **(effect or {}),
        REQUESTER_RECORD_KEY: requester_subject(asker),
        CALLER_KIND_KEY: caller_kind(asker, None),
    }


async def _never_called(target: Any, params: dict[str, Any]) -> dict[str, Any]:
    raise AssertionError("the run goes through the stand-in for dispatch")


async def store_made_up_operation(connector_id: str, op_id: str) -> None:
    """Store *op_id* as a ``caution`` operation with the approval mark, as the re-run finds it.

    It declares every fact, so no floor lifts its level.
    """
    from tests.test_approved_run_level_in_force import _NINE_FACTS

    product, version, impl_id = parse_connector_id(connector_id)
    embedding = AsyncMock()
    embedding.encode_one.return_value = [0.1] * 384
    embedding.encode.return_value = [[0.1] * 384]
    embedding.dimension = 384
    await register_typed_operation(
        product=product,
        version=version,
        impl_id=impl_id,
        op_id=op_id,
        handler=_never_called,
        summary="Made-up operation.",
        description="Made-up operation.",
        parameter_schema={"type": "object"},
        safety_level="caution",
        requires_approval=True,
        when_to_use=None,
        embedding_service=embedding,
        **_NINE_FACTS,
    )


async def approve_as_an_admin(request_id: UUID, sub: str = "approver-admin") -> None:
    """A tenant Admin of the request's tenant approves it with ``approve_request``."""
    async with get_sessionmaker()() as session:
        request = await session.get(ApprovalRequest, request_id)
        assert request is not None
        admin = Operator(
            sub=sub,
            name=sub,
            email=None,
            raw_jwt="<test-raw-jwt>",
            tenant_id=request.tenant_id,
            tenant_role=TenantRole.TENANT_ADMIN,
            principal_kind=PrincipalKind.USER,
        )
        await approve_request(session, request_id, operator=admin, params=None)
        await session.commit()
