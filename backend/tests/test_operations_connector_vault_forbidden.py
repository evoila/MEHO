# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Behavioural tests for the ``connector_vault_forbidden`` structured error.

#2091 (Initiative #2150) acceptance criteria:

* A dispatch raising :exc:`hvac.exceptions.Forbidden` (Vault answering
  ``permission denied`` — the load-bearing case is credential resolution
  reading a ``target.secret_ref`` outside the readable per-tenant
  subtree, ``connectors/_shared/vault_creds.py``) returns a structured
  ``connector_vault_forbidden`` :class:`OperationResult` — NOT the bare
  ``connector_error: Forbidden`` that buried the cause in
  ``extras["exception_message"]`` and read exactly like a missing Vault
  grant (inviting the wrong fix: widening the deploy-owned Vault
  policy). The operator-facing ``error`` names the target's
  ``secret_ref``, the ``tenants/<tenant_id>/<name>`` convention, and the
  exact expected path; ``extras`` carries ``secret_ref`` /
  ``expected_secret_ref`` / ``exception_class`` / ``exception_message``.
* A target-less dispatch (a typed ``vault.*`` op denied by the Vault ACL
  itself) still yields the structured cause with the generic message
  shape — no fabricated ``secret_ref`` diagnosis.
* Any other hvac error (e.g. :exc:`hvac.exceptions.InvalidPath`) is
  unchanged — it falls through to the generic ``connector_error``
  flatten.
* A successful dispatch is unaffected.

The builder-shape tests mirror the #1649
``test_operations_connector_http_403`` discipline
(``docs/codebase/error-message-shape.md``): stable code, diagnostic
human message with a remediation imperative + doc reference, structured
``extras`` payload.
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime
from typing import Any
from unittest.mock import AsyncMock
from uuid import UUID

import hvac.exceptions
import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.connectors._shared.vault_creds import TargetSecretForbiddenError
from meho_backplane.connectors.adapters import HttpConnector
from meho_backplane.connectors.registry import (
    clear_registry,
    register_connector_v2,
)
from meho_backplane.connectors.schemas import FingerprintResult, ProbeResult
from meho_backplane.db.engine import get_sessionmaker
from meho_backplane.db.models import AuditLog, EndpointDescriptor
from meho_backplane.operations import dispatch, reset_dispatcher_caches
from meho_backplane.operations._errors import result_connector_vault_forbidden
from meho_backplane.settings import get_settings
from tests._confirmed_facts import confirmed_facts

# ---------------------------------------------------------------------------
# Settings / isolation fixtures (the sibling dispatcher-test pattern)
# ---------------------------------------------------------------------------

_TENANT: UUID = UUID("00000000-0000-0000-0000-000000000829")


@pytest.fixture(autouse=True)
def _required_settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Pin every env var :class:`Settings` requires for this module."""
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture(autouse=True)
def _reset_module_state() -> Iterator[None]:
    """Reset dispatcher caches + connector registry around every test."""
    reset_dispatcher_caches()
    clear_registry()
    yield
    reset_dispatcher_caches()
    clear_registry()


@pytest.fixture
def stub_embedding_service() -> AsyncMock:
    """Deterministic embedding stub so descriptor inserts don't pull ONNX."""
    service = AsyncMock()
    service.encode_one.return_value = [0.1] * 384
    service.encode.return_value = [[0.1] * 384]
    service.dimension = 384
    return service


@pytest.fixture
async def session() -> AsyncIterator[AsyncSession]:
    """Yield an :class:`AsyncSession` against the autouse-migrated engine."""
    sessionmaker = get_sessionmaker()
    async with sessionmaker() as s:
        yield s


def _make_operator(*, sub: str = "op-vault-forbidden") -> Operator:
    """Construct an :class:`Operator` directly -- no JWT round-trip."""
    return Operator(
        sub=sub,
        name="Vault-Forbidden Test Operator",
        email=None,
        raw_jwt="<test-raw-jwt>",
        tenant_id=_TENANT,
        tenant_role=TenantRole.OPERATOR,
    )


class _FakeFingerprint:
    """Duck-typed fingerprint for resolver lookups."""

    def __init__(self, version: str | None = None) -> None:
        self.version = version


class _FakeTarget:
    """Minimal target shape the resolver / dispatcher / connectors read."""

    def __init__(
        self,
        *,
        product: str = "vfb",
        version: str | None = "9",
        name: str = "vcf-prod",
        host: str = "vrli.corp.internal",
        port: int = 443,
        auth_model: str | None = "shared_service_account",
        secret_ref: str | None = "secret/meho/vcf-logs/logmaster",
    ) -> None:
        self.product = product
        self.fingerprint = _FakeFingerprint(version=version)
        self.preferred_impl_id: str | None = None
        self.id: UUID = uuid.uuid4()
        self.name = name
        self.host = host
        self.port = port
        self.auth_model = auth_model
        self.secret_ref = secret_ref


def _make_forbidden(
    path: str = "secret/meho/vcf-logs/logmaster",
) -> hvac.exceptions.Forbidden:
    """Build the hvac exception the production credential read raises.

    hvac 2.4.0 renders a KV-v2 metadata denial as ``permission denied,
    on GET https://<vault>/v1/<mount>/metadata/<path>`` — the shape the
    consumer report quoted verbatim.
    """
    return hvac.exceptions.Forbidden(
        "1 error occurred:\n\t* permission denied",
        errors=["permission denied"],
        method="GET",
        url=f"https://vault.test/v1/secret/metadata/{path}",
    )


def _own_ref_forbidden(
    secret_ref: str = "secret/meho/vcf-logs/logmaster", target_name: str = "vcf-prod"
) -> TargetSecretForbiddenError:
    """Build the error the shared loader raises for a refused read of the target's own ref."""
    err = TargetSecretForbiddenError(target_name=target_name, secret_ref=secret_ref)
    err.__cause__ = _make_forbidden(secret_ref)
    return err


class _VaultForbiddenConnector(HttpConnector):
    """Connector whose dispatch fails credential resolution with hvac Forbidden.

    Mirrors the production shape: the shared operator-context reader
    (``connectors/_shared/vault_creds.py``) turns a refused read of the
    target's own ref into :exc:`TargetSecretForbiddenError`, which passes
    through the connector's session/auth path into the dispatcher's
    error-handling arms. The transport is short-circuited
    so the test needs no live Vault.
    """

    product = "vfb"
    accepts_ingested_operations = True
    version = "9"
    impl_id = "vfb-rest"
    supported_version_range = ">=9,<10"
    priority = 1

    async def _post_json(
        self,
        target: Any,
        path: str,
        *,
        operator: Operator,
        verb: str = "POST",
        json: dict[str, Any] | None = None,
        data: dict[str, Any] | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        raise _own_ref_forbidden(target.secret_ref, target.name)

    async def _request_json(
        self,
        target: Any,
        method: str,
        path: str,
        *,
        operator: Operator,
        params: dict[str, Any] | None = None,
        json: dict[str, Any] | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        raise _own_ref_forbidden(target.secret_ref, target.name)

    async def fingerprint(  # type: ignore[override]
        self,
        target: Any,
        operator: Operator | None = None,
    ) -> FingerprintResult:
        raise NotImplementedError

    async def probe(self, target: Any) -> ProbeResult:  # type: ignore[override]
        raise NotImplementedError

    async def execute(  # type: ignore[override]
        self,
        target: Any,
        op_id: str,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        # Ingested dispatch routes through _post_json / _request_json, not
        # execute; this concrete impl only makes the abstract base
        # instantiable.
        raise NotImplementedError


class _InvalidPathConnector(_VaultForbiddenConnector):
    """Same shape but raises hvac's InvalidPath -- the scope-boundary pin.

    Only :exc:`hvac.exceptions.Forbidden` is siphoned into the
    structured cause; every other hvac error falls through to the
    generic ``connector_error`` flatten unchanged.
    """

    impl_id = "vfb-rest-404"

    async def _request_json(
        self,
        target: Any,
        method: str,
        path: str,
        *,
        operator: Operator,
        params: dict[str, Any] | None = None,
        json: dict[str, Any] | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        raise hvac.exceptions.InvalidPath("no value found")

    async def _post_json(
        self,
        target: Any,
        path: str,
        *,
        operator: Operator,
        verb: str = "POST",
        json: dict[str, Any] | None = None,
        data: dict[str, Any] | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        raise hvac.exceptions.InvalidPath("no value found")


class _SecondPathForbiddenConnector(_VaultForbiddenConnector):
    """A handler whose read of a second Vault path is refused (plain hvac Forbidden)."""

    impl_id = "vfb-rest-second"

    async def _request_json(
        self,
        target: Any,
        method: str,
        path: str,
        *,
        operator: Operator,
        params: dict[str, Any] | None = None,
        json: dict[str, Any] | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        raise _make_forbidden("tenants/shared/db-password")


async def _insert_ingested_descriptor(
    *,
    session: AsyncSession,
    product: str,
    version: str,
    impl_id: str,
    op_id: str,
    embedding: list[float],
    method: str = "GET",
    path: str = "/api/v1/events",
) -> None:
    """Seed one enabled ``source_kind='ingested'`` descriptor row."""
    descriptor = EndpointDescriptor(
        id=uuid.uuid4(),
        tenant_id=None,
        product=product,
        version=version,
        impl_id=impl_id,
        op_id=op_id,
        source_kind="ingested",
        method=method,
        path=path,
        handler_ref=None,
        summary="Query events.",
        description="Ingested read test op.",
        tags=[],
        parameter_schema={"type": "object", "properties": {}},
        response_schema=None,
        llm_instructions=None,
        safety_level="safe",
        requires_approval=False,
        is_enabled=True,
        embedding=embedding,
        custom_description=None,
        custom_notes=None,
        created_at=datetime.now(UTC),
        updated_at=datetime.now(UTC),
        # A person confirmed its facts, so the call does not wait for that.
        **confirmed_facts(method),
    )
    session.add(descriptor)
    await session.commit()


# ---------------------------------------------------------------------------
# Builder shape (docs/codebase/error-message-shape.md / #1141 convention)
# ---------------------------------------------------------------------------


def test_builder_shape_with_secret_ref_names_cause_and_convention() -> None:
    """Credential-resolution shape: ref, convention, expected path, remediation."""
    target = _FakeTarget()
    out = result_connector_vault_forbidden(
        "GET:/api/v1/events",
        _own_ref_forbidden(),
        target,
        duration_ms=1.0,
        expected_secret_ref=f"tenants/{_TENANT}/vcf-prod",
    )

    assert out.status == "error"
    assert out.op_id == "GET:/api/v1/events"
    assert out.error is not None
    assert out.error.startswith("connector_vault_forbidden:")
    # Names the target's secret_ref and the likely out-of-subtree cause.
    assert "'secret/meho/vcf-logs/logmaster'" in out.error
    assert "outside the operator's readable per-tenant subtree" in out.error
    # Names the convention + the exact expected path.
    assert "tenants/<tenant_id>/<name>" in out.error
    assert f"tenants/{_TENANT}/vcf-prod" in out.error
    # Remediation imperative + the policy warning + doc references.
    assert "Do NOT widen the backplane's Vault policy" in out.error
    assert "docs/codebase/connectors-vault-tenant-scope.md" in out.error
    assert "docs/codebase/error-message-shape.md" in out.error
    # The raw Vault text and its address are not shown.
    assert "Vault said:" not in out.error
    assert "http" not in out.error
    # Structured, machine-usable extras.
    assert out.extras["error_code"] == "connector_vault_forbidden"
    assert out.extras["secret_ref"] == "secret/meho/vcf-logs/logmaster"
    assert out.extras["expected_secret_ref"] == f"tenants/{_TENANT}/vcf-prod"
    assert out.extras["secret_ref_derived"] is False
    assert out.extras["exception_class"] == "Forbidden"
    assert "exception_message" not in out.extras
    assert "http" not in str(out.extras)


def test_builder_derived_ref_says_meho_built_it_and_does_not_advise_storing_there() -> None:
    """A ref MEHO built from the name: say so, and do not advise the same path."""
    derived = f"tenants/{_TENANT}/vcf-prod"
    out = result_connector_vault_forbidden(
        "GET:/api/v1/events",
        _own_ref_forbidden(derived),
        _FakeTarget(secret_ref=derived),
        duration_ms=1.0,
        expected_secret_ref=derived,
    )

    assert out.error is not None
    assert "is the default path MEHO builds from the target name" in out.error
    assert "or a person set the same path" in out.error
    assert "has no secret_ref of its own" not in out.error
    assert "--secret-ref <path>" in out.error
    assert f"store the credential at another path MEHO may read (not {derived!r})" in out.error
    assert f"stage the credential at {derived!r}" not in out.error
    assert "Vault said:" not in out.error
    assert "http" not in out.error
    assert out.extras["secret_ref_derived"] is True
    assert "exception_message" not in out.extras
    assert "http" not in str(out.extras)


def test_builder_second_path_on_a_target_names_that_path_not_the_secret_ref() -> None:
    """A refused read of another path does not blame the target's own ref."""
    derived = f"tenants/{_TENANT}/vcf-prod"
    out = result_connector_vault_forbidden(
        "GET:/api/v1/events",
        _make_forbidden("tenants/shared/db-password"),
        _FakeTarget(secret_ref=derived),
        duration_ms=1.0,
        expected_secret_ref=derived,
    )

    assert out.error is not None
    assert "'secret/metadata/tenants/shared/db-password'" in out.error
    assert "This is not the target's own secret_ref" in out.error
    assert "default path MEHO builds" not in out.error
    assert derived not in out.error
    assert "--secret-ref" not in out.error
    assert "Vault said:" not in out.error
    assert "vault.test" not in out.error
    assert out.extras["refused_path"] == "secret/metadata/tenants/shared/db-password"
    assert "exception_message" not in out.extras
    assert "vault.test" not in str(out.extras)


@pytest.mark.parametrize("method", ["PUT", "POST", "PATCH", "DELETE", "put"])
def test_builder_second_path_refused_write_says_write(method: str) -> None:
    """A refused write is not called a read."""
    derived = f"tenants/{_TENANT}/vcf-prod"
    exc = hvac.exceptions.Forbidden(
        "permission denied",
        method=method,
        url="https://vault.test/v1/secret/data/tenants/shared/k8s-secret",
    )
    out = result_connector_vault_forbidden(
        "k8s.secret.register",
        exc,
        _FakeTarget(secret_ref=derived),
        duration_ms=1.0,
        expected_secret_ref=derived,
    )

    assert out.error is not None
    assert "Vault refused to write 'secret/data/tenants/shared/k8s-secret'" in out.error
    assert "Vault refused to read" not in out.error
    assert "does not let MEHO write it" in out.error
    assert "vault.test" not in out.error


@pytest.mark.parametrize("method", ["GET", "LIST", None])
def test_builder_second_path_refused_read_or_unknown_method_says_read(method: str | None) -> None:
    """A refused read, or an error with no method, keeps the read wording."""
    exc = hvac.exceptions.Forbidden(
        "permission denied",
        method=method,
        url="https://vault.test/v1/secret/metadata/tenants/shared/db-password",
    )
    out = result_connector_vault_forbidden(
        "GET:/api/v1/events",
        exc,
        _FakeTarget(secret_ref=f"tenants/{_TENANT}/vcf-prod"),
        duration_ms=1.0,
    )

    assert out.error is not None
    assert "Vault refused to read 'secret/metadata/tenants/shared/db-password'" in out.error
    assert "Vault refused to write" not in out.error


def test_builder_shape_without_target_is_generic() -> None:
    """Target-less shape: generic Vault-authorization cause, no fabricated ref."""
    out = result_connector_vault_forbidden(
        "vault.token.create",
        hvac.exceptions.Forbidden("permission denied"),
        None,
        duration_ms=1.0,
    )
    assert out.status == "error"
    assert out.error is not None
    assert out.error.startswith("connector_vault_forbidden:")
    assert "under the operator's identity" in out.error
    # No secret_ref diagnosis fabricated for a target-less denial.
    assert "secret_ref" not in out.error
    assert out.extras["error_code"] == "connector_vault_forbidden"
    assert out.extras["secret_ref"] is None
    assert out.extras["expected_secret_ref"] is None
    assert out.extras["secret_ref_derived"] is False
    assert out.extras["exception_class"] == "Forbidden"


def test_builder_shape_without_expected_ref_falls_back_to_convention() -> None:
    """No derivable expected path: the convention template is named instead."""
    out = result_connector_vault_forbidden(
        "GET:/api/v1/events",
        _own_ref_forbidden(),
        _FakeTarget(),
        duration_ms=1.0,
        expected_secret_ref=None,
    )
    assert out.error is not None
    assert "'tenants/<tenant_id>/<name>' on the 'secret' mount" in out.error
    assert out.extras["expected_secret_ref"] is None


def test_builder_never_passes_on_an_oversized_store_message() -> None:
    """A target-less denial shows a MEHO sentence, never the store's text."""
    out = result_connector_vault_forbidden(
        "vault.token.create",
        hvac.exceptions.Forbidden("x" * 400),
        None,
        duration_ms=0.5,
    )
    assert out.extras["exception_message"] == "The secret store refused the request."
    assert "xxx" not in out.model_dump_json()


def test_builder_empty_message_has_no_dangling_tail() -> None:
    """An empty exception message leaves no dangling ``Vault said:`` tail.

    hvac's own ``VaultError.__str__`` always renders a non-empty string
    (it appends ``, on <method> <url>``), so a plain empty exception
    pins the guard for any future raise shape.
    """
    out = result_connector_vault_forbidden(
        "vault.token.create",
        Exception(),
        None,
        duration_ms=0.5,
    )
    assert out.error is not None
    assert "Vault said:" not in out.error


# ---------------------------------------------------------------------------
# Write-identity-forbidden builder shape (#2331)
# ---------------------------------------------------------------------------


def test_write_forbidden_names_path_identity_and_write_stanza() -> None:
    """Write shape: path, acting identity, §6.1 stanza, do-not-widen warning."""
    from meho_backplane.operations._errors import result_connector_vault_write_forbidden

    out = result_connector_vault_write_forbidden(
        "vault.kv.put",
        _make_forbidden("targets/op-x/prod"),
        duration_ms=1.0,
        write_path="secret/data/targets/op-x/prod",
        identity_hint="op-x",
    )
    assert out.status == "error"
    assert out.op_id == "vault.kv.put"
    assert out.error is not None
    assert out.error.startswith("vault_write_identity_forbidden:")
    # Names the denied data path + the acting identity.
    assert "'secret/data/targets/op-x/prod'" in out.error
    assert "'op-x'" in out.error
    # Frames it as a write-identity gap, not a read/secret_ref diagnosis.
    assert "lacks 'create'/'update'" in out.error
    assert "secret_ref" not in out.error
    # Remediation names the write stanza + probe + the policy-doc contract.
    assert "§6.1" in out.error
    assert "§6.2" in out.error
    assert "Do NOT widen the backplane's shared Vault policy" in out.error
    assert "docs/cross-repo/connector-vault-policy.md" in out.error
    # The store's own text is not passed on.
    assert "Vault said:" not in out.error
    # Structured, machine-usable extras.
    assert out.extras["error_code"] == "vault_write_identity_forbidden"
    assert out.extras["path"] == "secret/data/targets/op-x/prod"
    assert out.extras["identity_hint"] == "op-x"
    assert out.extras["doc_ref"].startswith("docs/cross-repo/connector-vault-policy.md")
    assert out.extras["exception_class"] == "Forbidden"
    assert out.extras["exception_message"] == "The secret store refused the request."


def test_write_forbidden_delete_names_update_on_delete_path() -> None:
    """#3274: a ``vault.kv.delete`` denial names ``update`` on the delete path.

    The version soft-delete authorizes with ``update`` on
    ``<mount>/delete/<path>`` — so the message must not claim
    ``create``/``update`` on the data path (which would contradict the
    ``write_path`` the caller renders for a delete).
    """
    from meho_backplane.operations._errors import result_connector_vault_write_forbidden

    out = result_connector_vault_write_forbidden(
        "vault.kv.delete",
        _make_forbidden("targets/op-x/prod"),
        duration_ms=1.0,
        write_path="secret/delete/targets/op-x/prod",
        identity_hint="op-x",
    )
    assert out.error is not None
    assert "'secret/delete/targets/op-x/prod'" in out.error
    assert "lacks 'update' on that delete path" in out.error
    # NOT the put/patch data-path phrasing.
    assert "create'/'update'" not in out.error
    assert out.extras["path"] == "secret/delete/targets/op-x/prod"


def test_write_forbidden_omits_clauses_when_path_and_identity_absent() -> None:
    """No path / identity → no fabricated clause, extras carry None."""
    from meho_backplane.operations._errors import result_connector_vault_write_forbidden

    out = result_connector_vault_write_forbidden(
        "vault.kv.delete",
        hvac.exceptions.Forbidden("permission denied"),
        duration_ms=1.0,
        write_path=None,
        identity_hint=None,
    )
    assert out.error is not None
    assert out.error.startswith("vault_write_identity_forbidden:")
    assert "dispatched under identity" not in out.error
    assert out.extras["path"] is None
    assert out.extras["identity_hint"] is None


def test_write_forbidden_names_target_role_retarget_before_policy_stanza() -> None:
    """#3716: the retarget fix comes first, the §6.1 stanza second.

    The write runs under the operator's token and the dispatch target's
    ``vault_role``, so the cheapest fix is to run the same write on a vault
    target whose role can already write the path. The policy stanza is the
    fallback, and it still carries the do-NOT-widen warning.
    """
    from meho_backplane.operations._errors import result_connector_vault_write_forbidden

    out = result_connector_vault_write_forbidden(
        "vault.kv.put",
        _make_forbidden("targets/op-x/prod"),
        duration_ms=1.0,
        write_path="secret/data/targets/op-x/prod",
        identity_hint="op-x",
    )
    assert out.error is not None
    retarget_at = out.error.index("(1) check the target's vault_role")
    stanza_at = out.error.index("(2) Otherwise add the per-operator write-capability stanza (§6.1)")
    assert retarget_at < stanza_at
    assert "dispatch the same write there (no policy change)" in out.error
    warning_at = out.error.index("Do NOT widen the backplane's shared Vault policy")
    assert stanza_at < warning_at


def test_write_forbidden_names_acting_target_and_role_when_passed() -> None:
    """#3716: target name + vault_role appear in the summary when passed."""
    from meho_backplane.operations._errors import result_connector_vault_write_forbidden

    out = result_connector_vault_write_forbidden(
        "vault.kv.put",
        _make_forbidden("targets/op-x/prod"),
        duration_ms=1.0,
        write_path="secret/data/targets/op-x/prod",
        identity_hint="op-x",
        target_name="vault-main",
        vault_role="meho-writer",
    )
    assert out.error is not None
    assert "dispatched on target 'vault-main' under vault_role 'meho-writer'" in out.error


def test_write_forbidden_names_target_without_role_override() -> None:
    """#3716: a target with no vault_role is named; the note says no override was
    set and does not claim which role was used (the login role resolver has a
    check-runner and a per-tenant tier before the global default)."""
    from meho_backplane.operations._errors import result_connector_vault_write_forbidden

    out = result_connector_vault_write_forbidden(
        "vault.kv.put",
        _make_forbidden("targets/op-x/prod"),
        duration_ms=1.0,
        write_path="secret/data/targets/op-x/prod",
        target_name="vault-main",
    )
    assert out.error is not None
    assert "dispatched on target 'vault-main', which sets no vault_role override" in out.error
    assert "fallback chain" in out.error
    assert "or the global default when it is unset" in out.error
    assert "under vault_role" not in out.error
    assert "default role was used" not in out.error


def test_write_forbidden_omits_target_clause_when_not_passed() -> None:
    """#3716: no target name → no target/role clause (role alone is ignored)."""
    from meho_backplane.operations._errors import result_connector_vault_write_forbidden

    out = result_connector_vault_write_forbidden(
        "vault.kv.put",
        _make_forbidden("targets/op-x/prod"),
        duration_ms=1.0,
        write_path="secret/data/targets/op-x/prod",
        vault_role="meho-writer",
    )
    assert out.error is not None
    assert "dispatched on target" not in out.error
    assert "'meho-writer'" not in out.error


def test_write_forbidden_never_passes_on_an_oversized_store_message() -> None:
    """A pathological store message is not passed on."""
    from meho_backplane.operations._errors import result_connector_vault_write_forbidden

    out = result_connector_vault_write_forbidden(
        "vault.kv.put",
        hvac.exceptions.Forbidden("x" * 400),
        duration_ms=0.5,
        write_path="secret/data/x",
    )
    assert out.extras["exception_message"] == "The secret store refused the request."
    assert "xxx" not in out.model_dump_json()


def test_write_forbidden_empty_message_has_no_dangling_tail() -> None:
    """An empty exception leaves no dangling ``Vault said:`` tail."""
    from meho_backplane.operations._errors import result_connector_vault_write_forbidden

    out = result_connector_vault_write_forbidden(
        "vault.kv.put",
        Exception(),
        duration_ms=0.5,
        write_path="secret/data/x",
    )
    assert out.error is not None
    assert "Vault said:" not in out.error


# ---------------------------------------------------------------------------
# Dispatcher conversion (the #2091 acceptance-criterion tests)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_dispatch_converts_vault_forbidden_to_structured_cause(
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
) -> None:
    """hvac Forbidden dispatch -> structured cause + audit row.

    The dispatcher catches :exc:`hvac.exceptions.Forbidden` ahead of the
    generic ``except Exception`` and emits the structured shape naming
    the target's ``secret_ref`` and the exact expected per-tenant path —
    not the pre-#2091 bare ``connector_error: Forbidden`` that read like
    a missing Vault grant.
    """
    register_connector_v2(
        product="vfb",
        version="9",
        impl_id="vfb-rest",
        cls=_VaultForbiddenConnector,
    )
    await _insert_ingested_descriptor(
        session=session,
        product="vfb",
        version="9",
        impl_id="vfb-rest",
        op_id="GET:/api/v1/events",
        embedding=stub_embedding_service.encode_one.return_value,
    )

    result = await dispatch(
        operator=_make_operator(),
        connector_id="vfb-rest-9",
        op_id="GET:/api/v1/events",
        target=_FakeTarget(),
        params={},
    )

    assert result.status == "error"
    assert result.error is not None
    assert result.error.startswith("connector_vault_forbidden:")
    assert result.extras["error_code"] == "connector_vault_forbidden"
    assert result.extras["secret_ref"] == "secret/meho/vcf-logs/logmaster"
    # The dispatcher derives the exact expected per-tenant path from the
    # operator's tenant + the target's name.
    assert result.extras["expected_secret_ref"] == f"tenants/{_TENANT}/vcf-prod"
    assert f"tenants/{_TENANT}/vcf-prod" in result.error
    # NOT the pre-#2091 flattened shape.
    assert not result.error.startswith("connector_error:")
    assert result.extras["error_code"] != "connector_error"

    sessionmaker = get_sessionmaker()
    async with sessionmaker() as fresh:
        rows = (
            (await fresh.execute(select(AuditLog).where(AuditLog.path == "GET:/api/v1/events")))
            .scalars()
            .all()
        )
    assert len(rows) == 1
    assert rows[0].payload["result_status"] == "error"


@pytest.mark.asyncio
async def test_dispatch_other_hvac_errors_fall_through_to_connector_error(
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
) -> None:
    """hvac InvalidPath is unchanged -- generic ``connector_error`` flatten.

    Scope boundary (#2091 AC): only :exc:`hvac.exceptions.Forbidden` is
    siphoned into the structured cause; every other hvac error falls
    through to the existing generic catch.
    """
    register_connector_v2(
        product="vfb",
        version="9",
        impl_id="vfb-rest-404",
        cls=_InvalidPathConnector,
    )
    await _insert_ingested_descriptor(
        session=session,
        product="vfb",
        version="9",
        impl_id="vfb-rest-404",
        op_id="GET:/api/v1/events",
        embedding=stub_embedding_service.encode_one.return_value,
    )

    result = await dispatch(
        operator=_make_operator(),
        connector_id="vfb-rest-404-9",
        op_id="GET:/api/v1/events",
        target=_FakeTarget(),
        params={},
    )

    assert result.status == "error"
    assert result.error is not None
    assert result.error.startswith("connector_error:")
    assert result.extras["error_code"] == "connector_error"
    assert result.extras["exception_class"] == "InvalidPath"
    # Did NOT get reclassified as the Forbidden shape.
    assert "connector_vault_forbidden" not in result.error
    assert "expected_secret_ref" not in result.extras


@pytest.mark.asyncio
async def test_dispatch_derived_ref_forbidden_marks_derived_and_hides_vault_text(
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
) -> None:
    """A denied read of the ref MEHO built from the name says so, with no Vault address."""
    register_connector_v2(
        product="vfb",
        version="9",
        impl_id="vfb-rest",
        cls=_VaultForbiddenConnector,
    )
    await _insert_ingested_descriptor(
        session=session,
        product="vfb",
        version="9",
        impl_id="vfb-rest",
        op_id="GET:/api/v1/events",
        embedding=stub_embedding_service.encode_one.return_value,
    )
    derived = f"tenants/{_TENANT}/vcf-prod"

    result = await dispatch(
        operator=_make_operator(),
        connector_id="vfb-rest-9",
        op_id="GET:/api/v1/events",
        target=_FakeTarget(secret_ref=derived),
        params={},
    )

    assert result.status == "error"
    assert result.error is not None
    assert result.extras["error_code"] == "connector_vault_forbidden"
    assert result.extras["secret_ref_derived"] is True
    assert "is the default path MEHO builds from the target name" in result.error
    assert "http" not in result.error
    assert "http" not in str(result.extras)
    assert f"stage the credential at {derived!r}" not in result.error


@pytest.mark.asyncio
async def test_dispatch_second_path_forbidden_on_a_derived_ref_target_names_that_path(
    stub_embedding_service: AsyncMock,
    session: AsyncSession,
) -> None:
    """A handler's refused read of a second path: no derived-ref answer, the path only."""
    register_connector_v2(
        product="vfb",
        version="9",
        impl_id="vfb-rest-second",
        cls=_SecondPathForbiddenConnector,
    )
    await _insert_ingested_descriptor(
        session=session,
        product="vfb",
        version="9",
        impl_id="vfb-rest-second",
        op_id="GET:/api/v1/events",
        embedding=stub_embedding_service.encode_one.return_value,
    )
    derived = f"tenants/{_TENANT}/vcf-prod"

    result = await dispatch(
        operator=_make_operator(),
        connector_id="vfb-rest-second-9",
        op_id="GET:/api/v1/events",
        target=_FakeTarget(secret_ref=derived),
        params={},
    )

    assert result.status == "error"
    assert result.error is not None
    assert result.extras["error_code"] == "connector_vault_forbidden"
    assert result.extras["refused_path"] == "secret/metadata/tenants/shared/db-password"
    assert "This is not the target's own secret_ref" in result.error
    assert "default path MEHO builds" not in result.error
    assert "vault.test" not in result.error
    assert "vault.test" not in str(result.extras)
