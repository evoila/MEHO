# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Unit tests for :mod:`meho_backplane.connectors.kubernetes` (G3.2-T1, #321).

The integration shape (real k3s cluster) lives in
:mod:`tests.integration.test_connectors_k8s_k3d`. This module
exercises the same contract with mocked ``kubernetes_asyncio`` /
``httpx`` so the gate runs in every CI lane regardless of Docker
availability.

Coverage matrix (per #321 acceptance criteria):

* :func:`product_from_git_version` correctly maps rke2 / k3s / eks /
  gke / aks / vanilla.
* ``fingerprint(target)`` builds the canonical shape from a mocked
  ``VersionApi.get_code()`` response — vendor="kubernetes", product
  derived, version + build + extras populated, ``probed_at`` set.
* ``probe(target)`` returns ``ok=True`` for HTTP 200 / 401 on
  ``/readyz`` and ``ok=False`` with an informative reason on
  network failure / non-OK status.
* ``execute`` returns the structured ``unknown_op`` shape for any
  op_id.
* ``_get_api_client`` reuses the cached client for the same target
  and builds distinct clients for different targets — the kubeconfig
  loader is called exactly once per target name.
* ``aclose`` calls ``ApiClient.close`` on every cached client and
  empties the cache.
* :func:`parse_kubeconfig_yaml` rejects non-mapping YAML inputs.
* Importing the package exposes the public surface.
"""

from __future__ import annotations

import asyncio
import ssl
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import UUID, uuid4

import httpx
import pytest

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.connectors import Connector
from meho_backplane.connectors._shared import credential_backend as cb
from meho_backplane.connectors._shared.cache_key import target_secret_cache_key
from meho_backplane.connectors._shared.system_operator import (
    SYSTEM_OPERATOR_SUB,
    synthesise_system_operator,
)
from meho_backplane.connectors._shared.vault_creds import VaultCredentialsReadError
from meho_backplane.connectors.kubernetes import (
    KubernetesConnector,
    KubernetesTargetLike,
    parse_kubeconfig_yaml,
    product_from_git_version,
)
from meho_backplane.connectors.kubernetes.connector import _DEFAULT_K8S_PORT
from meho_backplane.connectors.kubernetes.kubeconfig import load_kubeconfig_from_vault
from meho_backplane.connectors.schemas import FingerprintResult, OperationResult, ProbeResult
from meho_backplane.settings import get_settings

from ._vault_fakes import install_fake_client


@pytest.fixture(autouse=True)
def _required_settings_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Pin every env var :class:`Settings` requires.

    The G0.6 refactor (#391) made ``execute`` hit the descriptor table
    via the DB engine, so the lookup path needs ``Settings`` to
    construct -- which requires the three Keycloak/Vault env vars.
    Fingerprint / probe tests don't touch the DB but the fixture is
    autouse so all tests in the module see a consistent env. The Vault
    JWT/OIDC vars are needed too because G3.10-T4 (#948) wired the
    default kubeconfig loader against ``vault_client_for_operator``,
    which reads these on every call.
    """
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("VAULT_OIDC_ROLE", "meho-mcp")
    monkeypatch.setenv("VAULT_OIDC_MOUNT_PATH", "jwt")
    monkeypatch.setenv("VAULT_TIMEOUT_SECONDS", "5.0")
    monkeypatch.delenv("VAULT_NAMESPACE", raising=False)
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


# ---------------------------------------------------------------------------
# Target stub — satisfies KubernetesTargetLike Protocol structurally.
# Replaced by the real Target model when G0.3 (#224) lands.
# ---------------------------------------------------------------------------


@dataclass
class _StubTarget:
    name: str
    host: str
    port: int | None
    secret_ref: str
    # Tenant-unique cache key components (#1642, security F04). Distinct
    # ``id`` per instance so two stub targets never collapse onto one
    # cache entry; ``tenant_id`` defaults to the nil UUID.
    id: UUID = field(default_factory=uuid4)
    tenant_id: UUID = field(default_factory=lambda: UUID(int=0))


_TARGET_A = _StubTarget(
    name="rke2-meho",
    host="rke2-meho.test.invalid",
    port=6443,
    secret_ref="k8s/rke2-meho",
)
_TARGET_B = _StubTarget(
    name="example-rke2",
    host="example-rke2.test.invalid",
    port=None,
    secret_ref="k8s/example-rke2",
)


def _stub_kubeconfig_dict() -> dict[str, Any]:
    return {
        "apiVersion": "v1",
        "kind": "Config",
        "current-context": "default",
        "contexts": [{"name": "default", "context": {"cluster": "c1", "user": "u1"}}],
        "clusters": [{"name": "c1", "cluster": {"server": "https://k8s.test:6443"}}],
        "users": [{"name": "u1", "user": {"token": "stub-token"}}],
    }


def _stub_version() -> MagicMock:
    """A duck for ``kubernetes_asyncio.client.VersionInfo``.

    All nine fields VersionApi.get_code() populates are str — we mirror
    the live attribute_map so the connector code path is exercised
    unchanged.
    """
    v = MagicMock()
    v.git_version = "v1.28.5+rke2r1"
    v.build_date = "2024-01-04T15:00:00Z"
    v.major = "1"
    v.minor = "28+"
    v.platform = "linux/amd64"
    v.go_version = "go1.20.13"
    v.git_commit = "abc1234"
    v.git_tree_state = "clean"
    return v


def _make_operator(*, raw_jwt: str = "op.test.jwt") -> Operator:
    """Build a non-system operator with a non-empty ``raw_jwt``.

    The empty-``raw_jwt`` case is the fail-closed system-call carve-out;
    tests that exercise it pass ``raw_jwt=""`` explicitly.
    :func:`synthesise_system_operator` now carries a non-empty placeholder
    JWT (per G3.10 hygiene -- the cache fast-path's defense-in-depth
    empty-jwt guard) so it is not a substitute for an explicit empty
    ``raw_jwt`` operator.
    """
    return Operator(
        sub="op-test",
        name="Test Operator",
        email=None,
        raw_jwt=raw_jwt,
        tenant_id=__import__("uuid").UUID("00000000-0000-0000-0000-00000000a0a0"),
        tenant_role=TenantRole.OPERATOR,
    )


def _make_connector_with_stub_kubeconfig() -> KubernetesConnector:
    """Build a connector whose loader returns the stub kubeconfig dict.

    The injected loader accepts the same ``(target, operator)`` pair the
    production default
    :func:`~meho_backplane.connectors.kubernetes.kubeconfig.load_kubeconfig_from_vault`
    accepts (the G3.10-T4 #948 contract) so the wiring is exercised
    end-to-end through the test seam as well.
    """

    async def _loader(target: KubernetesTargetLike, operator: Operator) -> dict[str, Any]:
        del operator  # accepted by signature; stub doesn't need it
        return _stub_kubeconfig_dict()

    return KubernetesConnector(kubeconfig_loader=_loader)


# ---------------------------------------------------------------------------
# Package + ABC plumbing
# ---------------------------------------------------------------------------


def test_kubernetes_connector_subclasses_connector_abc() -> None:
    # G0.6 refactor (#391) flipped ``product`` from ``"kubernetes"`` to
    # the v2-canonical ``"k8s"``. G3.2-T6 precursor (#326) then realigned
    # ``impl_id`` from the library name ``"kubernetes-asyncio"`` to the
    # single-impl ``impl_id == product`` shape so the dispatcher's
    # connector_id parser round-trips the canonical ``"k8s-1.x"`` form
    # (``parse_connector_id("k8s-1.x")`` -> ``("k8s", "1.x", "k8s")``).
    assert issubclass(KubernetesConnector, Connector)
    assert KubernetesConnector.product == "k8s"
    assert KubernetesConnector.version == "1.x"
    assert KubernetesConnector.impl_id == "k8s"


def test_default_loader_fails_closed_on_empty_operator_jwt() -> None:
    """The default loader fails closed on the system-call carve-out (no JWT).

    Replaces the pre-G3.10-T4 (#948) ``deliberate stub`` test: the loader
    is now live (reads Vault under the operator's identity) but still
    fails closed when ``operator.raw_jwt`` is empty — the same fail-closed
    boundary :func:`load_basic_credentials` enforces. The Vault leaf is
    never reached on this path; the guard runs before
    :func:`vault_client_for_operator` is touched.

    Uses an explicit empty-``raw_jwt`` operator rather than
    :func:`synthesise_system_operator` (which now carries a non-empty
    placeholder JWT per G3.10 hygiene -- the cache fast-path's
    defense-in-depth empty-jwt guard would otherwise short-circuit every
    probe path). The empty-``raw_jwt`` constructor here is the precise
    contract under test.
    """

    async def _check() -> None:
        with pytest.raises(VaultCredentialsReadError, match="no operator JWT"):
            await load_kubeconfig_from_vault(_TARGET_A, _make_operator(raw_jwt=""))

    asyncio.run(_check())


def test_default_loader_fails_closed_on_unset_secret_ref(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Unset ``target.secret_ref`` raises before Vault is touched."""
    unconfigured = _StubTarget(name="unconfigured", host="x.test.invalid", port=6443, secret_ref="")

    async def _check() -> None:
        with pytest.raises(VaultCredentialsReadError, match="no secret_ref configured"):
            await load_kubeconfig_from_vault(unconfigured, _make_operator())

    asyncio.run(_check())


def test_default_loader_returns_parsed_kubeconfig_dict(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Live loader reads the ``kubeconfig`` KV-v2 field + returns the parsed dict.

    Uses the shared in-process Vault fake (``install_fake_client``)
    seeded with a kubeconfig YAML; the loader's real
    :func:`vault_client_for_operator` + ``read_secret_version`` code
    path runs against the fake.
    """
    kubeconfig_yaml = (
        "apiVersion: v1\n"
        "kind: Config\n"
        "current-context: default\n"
        "contexts:\n"
        "- name: default\n"
        "  context: {cluster: c1, user: u1}\n"
        "clusters:\n"
        "- name: c1\n"
        "  cluster: {server: 'https://k8s.test:6443'}\n"
        "users:\n"
        "- name: u1\n"
        "  user: {token: stub-token}\n"
    )
    fake = install_fake_client(monkeypatch, secret={"kubeconfig": kubeconfig_yaml})

    async def _check() -> None:
        operator = _make_operator(raw_jwt="op.live.jwt")
        result = await load_kubeconfig_from_vault(_TARGET_A, operator)
        assert result["apiVersion"] == "v1"
        assert result["clusters"][0]["cluster"]["server"] == "https://k8s.test:6443"
        assert result["current-context"] == "default"
        # The KV-v2 read happened under the operator's JWT (operator-context
        # Vault read — the locked Option A decision).
        assert fake.auth.jwt.login_calls[-1]["jwt"] == "op.live.jwt"
        assert fake.secrets.kv.v2.read_calls[-1]["path"] == _TARGET_A.secret_ref

    asyncio.run(_check())


def test_default_loader_raises_on_missing_kubeconfig_field(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A KV-v2 secret missing the ``kubeconfig`` field surfaces a clear error."""
    install_fake_client(monkeypatch, secret={"username": "wrong-shape"})

    async def _check() -> None:
        with pytest.raises(VaultCredentialsReadError, match="missing required field 'kubeconfig'"):
            await load_kubeconfig_from_vault(_TARGET_A, _make_operator())

    asyncio.run(_check())


def test_default_loader_raises_on_non_string_kubeconfig_field(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A ``kubeconfig`` field that isn't a string surfaces a clear error.

    Defence against a misconfigured secret that stored the kubeconfig as
    a nested dict (e.g. someone wrote a parsed dict instead of the YAML
    text) — the loader rejects it cleanly rather than passing a non-string
    to :func:`parse_kubeconfig_yaml`.
    """
    install_fake_client(monkeypatch, secret={"kubeconfig": {"oops": "dict"}})

    async def _check() -> None:
        with pytest.raises(VaultCredentialsReadError, match="expected a YAML string"):
            await load_kubeconfig_from_vault(_TARGET_A, _make_operator())

    asyncio.run(_check())


def test_default_loader_propagates_yaml_parse_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Malformed kubeconfig YAML surfaces a :class:`ValueError` (not a bare YAMLError).

    The loader's contract is one failure path for malformed YAML — the
    :func:`parse_kubeconfig_yaml` normalisation. Callers don't need to
    import ``yaml`` just to catch parse failures.
    """
    install_fake_client(monkeypatch, secret={"kubeconfig": "key: 'unterminated"})

    async def _check() -> None:
        with pytest.raises(ValueError, match="is not valid YAML"):
            await load_kubeconfig_from_vault(_TARGET_A, _make_operator())

    asyncio.run(_check())


# ---------------------------------------------------------------------------
# Credential-backend seam dispatch (#2397) — the kubeconfig loader routes
# through split_credential_ref instead of reading Vault directly, so a
# gsm: ref resolves on a CREDENTIAL_BACKEND=gsm / no-Vault deployment and
# the Vault-kind API-path-shape guard now covers kubeconfig refs too.
# ---------------------------------------------------------------------------


def test_default_loader_dispatches_gsm_ref_through_seam(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A ``gsm:`` secret_ref routes to the gsm backend, never a Vault read.

    Before #2397 the loader read Vault directly, so a ``gsm:`` ref was
    interpreted as a literal KV-v2 path and failed on a no-Vault deploy.
    Now it goes through
    :func:`~meho_backplane.connectors._shared.vault_creds.load_vault_secret_data`,
    which splits the scheme and dispatches to the registered ``gsm``
    backend; this loader then pulls the ``kubeconfig`` field out of the
    returned dict and parses it. The Vault fake proves the read never
    falls through to Vault.
    """
    kubeconfig_yaml = (
        "apiVersion: v1\n"
        "kind: Config\n"
        "current-context: default\n"
        "clusters:\n"
        "- name: c1\n"
        "  cluster: {server: 'https://gke.test:443'}\n"
    )
    # Seeded but must never be read — the gsm ref must not hit Vault.
    vault_fake = install_fake_client(monkeypatch, secret={"kubeconfig": "SHOULD-NOT-BE-READ"})

    class _FakeGsmBackend:
        def __init__(self) -> None:
            self.calls: list[dict[str, Any]] = []

        async def load_secret_data(
            self,
            secret_ref: str,
            operator: Operator,
            *,
            target_name: str,
            mount: str,
        ) -> dict[str, object]:
            del operator, mount
            self.calls.append({"secret_ref": secret_ref, "target_name": target_name})
            return {"kubeconfig": kubeconfig_yaml}

    fake_backend = _FakeGsmBackend()
    monkeypatch.setitem(cb.CREDENTIAL_BACKEND_REGISTRY, "gsm", fake_backend)
    # A target's gsm: login is read only from an allowed project.
    monkeypatch.setenv("GSM_PARAM_ALLOWED_PROJECTS", "my-project")
    get_settings.cache_clear()

    gsm_target = _StubTarget(
        name="gke-meho",
        host="gke-meho.test.invalid",
        port=443,
        secret_ref="gsm:my-project/gke-meho-kubeconfig#kubeconfig",
    )

    async def _check() -> None:
        result = await load_kubeconfig_from_vault(gsm_target, _make_operator())
        assert result["apiVersion"] == "v1"
        assert result["clusters"][0]["cluster"]["server"] == "https://gke.test:443"
        # Dispatched to the gsm backend with the scheme stripped.
        assert fake_backend.calls[-1]["secret_ref"] == "my-project/gke-meho-kubeconfig#kubeconfig"
        # Vault was never touched — the ref was not treated as a KV-v2 path.
        assert vault_fake.secrets.kv.v2.read_calls == []
        assert vault_fake.auth.jwt.login_calls == []

    asyncio.run(_check())


def test_default_loader_rejects_api_path_shaped_secret_ref(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A KV-v2 API-path-shaped secret_ref fails closed via the seam's guard.

    Routing through the seam means the kubeconfig loader inherits the
    Vault backend's API-path-shape guard: a ``secret/data/…``-shaped ref
    (which hvac would double-resolve to a 404) is rejected with an
    actionable error before Vault is touched — a latent defect the old
    direct-read bypass silently carried.
    """
    fake = install_fake_client(monkeypatch, secret={"kubeconfig": "apiVersion: v1"})
    bad = _StubTarget(
        name="rke2-bad",
        host="rke2-bad.test.invalid",
        port=6443,
        secret_ref="secret/data/k8s/rke2-meho",
    )

    async def _check() -> None:
        with pytest.raises(VaultCredentialsReadError, match="API-path-shaped secret_ref"):
            await load_kubeconfig_from_vault(bad, _make_operator())
        # The guard fires before any login / read.
        assert fake.secrets.kv.v2.read_calls == []
        assert fake.auth.jwt.login_calls == []

    asyncio.run(_check())


# ---------------------------------------------------------------------------
# product_from_git_version
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("git_version", "expected"),
    [
        ("v1.28.5+rke2r1", "rke2"),
        ("v1.27.4+k3s1", "k3s"),
        ("v1.29.0-eks-abc1234", "eks"),
        ("v1.28.3-gke.100", "gke"),
        ("v1.27.7-aks", "aks"),
        ("v1.29.0", "vanilla"),
        ("v1.29.0+0", "vanilla"),
    ],
)
def test_product_from_git_version(git_version: str, expected: str) -> None:
    assert product_from_git_version(git_version) == expected


# ---------------------------------------------------------------------------
# fingerprint
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_fingerprint_builds_canonical_shape() -> None:
    connector = _make_connector_with_stub_kubeconfig()

    with (
        patch(
            "kubernetes_asyncio.config.new_client_from_config_dict",
            new_callable=AsyncMock,
            return_value=MagicMock(close=AsyncMock()),
        ),
        patch(
            "meho_backplane.connectors.kubernetes.connector.client.VersionApi"
        ) as version_api_cls,
    ):
        version_api_cls.return_value.get_code = AsyncMock(return_value=_stub_version())
        result = await connector.fingerprint(_TARGET_A)

    assert isinstance(result, FingerprintResult)
    assert result.vendor == "kubernetes"
    assert result.product == "rke2"
    assert result.version == "v1.28.5+rke2r1"
    assert result.build == "2024-01-04T15:00:00Z"
    assert result.edition is None
    assert result.reachable is True
    assert result.probe_method == "GET /version"
    assert dict(result.extras) == {
        "major": "1",
        "minor": "28+",
        "platform": "linux/amd64",
        "go_version": "go1.20.13",
        "git_commit": "abc1234",
        "git_tree_state": "clean",
    }


# ---------------------------------------------------------------------------
# probe — happy path + failure modes
# ---------------------------------------------------------------------------


class _FakeAsyncClient:
    """Minimal async context-manager stub for ``httpx.AsyncClient``.

    The connector uses ``async with httpx.AsyncClient(...) as http:``;
    we replace the constructor with a factory that returns this stub
    so the test never hits the network. Pass ``status_code`` for a
    fixed-response stub or ``status_by_url`` for a per-URL mapping
    that exercises the ``/readyz`` → ``/healthz`` fallback path.
    """

    def __init__(
        self,
        *,
        status_code: int | None = None,
        status_by_url: dict[str, int] | None = None,
        exc: Exception | None = None,
    ) -> None:
        self._status_code = status_code
        self._status_by_url = status_by_url or {}
        self._exc = exc
        self.calls: list[str] = []
        self.extensions: list[dict[str, Any] | None] = []

    async def __aenter__(self) -> _FakeAsyncClient:
        return self

    async def __aexit__(self, *_: object) -> None:
        return None

    async def get(self, url: str, extensions: dict[str, Any] | None = None) -> Any:
        self.calls.append(url)
        self.extensions.append(extensions)
        if self._exc is not None:
            raise self._exc
        resp = MagicMock()
        if self._status_by_url:
            for suffix, code in self._status_by_url.items():
                if url.endswith(suffix):
                    resp.status_code = code
                    return resp
            raise AssertionError(f"unstubbed URL: {url}")
        resp.status_code = self._status_code
        return resp


@pytest.mark.asyncio
@pytest.mark.parametrize("status_code", [200, 401])
async def test_probe_ok_on_200_and_401(status_code: int) -> None:
    """200 = healthy; 401 = up + speaking TLS, auth surfaces elsewhere."""
    connector = _make_connector_with_stub_kubeconfig()
    with patch(
        "meho_backplane.connectors.kubernetes.connector.httpx.AsyncClient",
        return_value=_FakeAsyncClient(status_code=status_code),
    ):
        result = await connector.probe(_TARGET_A)
    assert isinstance(result, ProbeResult)
    assert result.ok is True
    assert result.reason is None
    assert result.latency_ms is not None and result.latency_ms >= 0.0


@pytest.mark.asyncio
async def test_probe_uses_default_port_when_target_port_is_none() -> None:
    connector = _make_connector_with_stub_kubeconfig()
    captured: dict[str, str] = {}

    class _Capturing(_FakeAsyncClient):
        async def get(self, url: str, extensions: dict[str, Any] | None = None) -> Any:
            captured["url"] = url
            return await super().get(url, extensions)

    with patch(
        "meho_backplane.connectors.kubernetes.connector.httpx.AsyncClient",
        return_value=_Capturing(status_code=200),
    ):
        await connector.probe(_TARGET_B)
    assert captured["url"] == f"https://{_TARGET_B.host}:{_DEFAULT_K8S_PORT}/readyz"


@pytest.mark.asyncio
async def test_probe_returns_not_ok_on_non_ok_status() -> None:
    connector = _make_connector_with_stub_kubeconfig()
    with patch(
        "meho_backplane.connectors.kubernetes.connector.httpx.AsyncClient",
        return_value=_FakeAsyncClient(status_code=503),
    ):
        result = await connector.probe(_TARGET_A)
    assert result.ok is False
    assert result.reason is not None and "503" in result.reason


@pytest.mark.asyncio
async def test_probe_returns_not_ok_on_transport_error() -> None:
    """Network-level failures surface as ``ok=False`` with a typed reason."""
    connector = _make_connector_with_stub_kubeconfig()
    with patch(
        "meho_backplane.connectors.kubernetes.connector.httpx.AsyncClient",
        return_value=_FakeAsyncClient(exc=httpx.ConnectError("connection refused")),
    ):
        result = await connector.probe(_TARGET_A)
    assert result.ok is False
    assert result.reason is not None and "ConnectError" in result.reason
    assert result.latency_ms is None


@pytest.mark.asyncio
async def test_probe_falls_back_to_healthz_on_readyz_404() -> None:
    """Legacy clusters without ``/readyz`` succeed via the ``/healthz`` fallback."""
    connector = _make_connector_with_stub_kubeconfig()
    stub = _FakeAsyncClient(status_by_url={"/readyz": 404, "/healthz": 200})
    with patch(
        "meho_backplane.connectors.kubernetes.connector.httpx.AsyncClient",
        return_value=stub,
    ):
        result = await connector.probe(_TARGET_A)
    assert result.ok is True
    assert [c.rsplit(":", 1)[1].split("/", 1)[1] for c in stub.calls] == ["readyz", "healthz"]


@pytest.mark.asyncio
async def test_probe_reports_healthz_in_reason_when_both_endpoints_fail() -> None:
    """Both endpoints non-OK → reason names ``/healthz`` (the last call)."""
    connector = _make_connector_with_stub_kubeconfig()
    with patch(
        "meho_backplane.connectors.kubernetes.connector.httpx.AsyncClient",
        return_value=_FakeAsyncClient(status_by_url={"/readyz": 404, "/healthz": 503}),
    ):
        result = await connector.probe(_TARGET_A)
    assert result.ok is False
    assert result.reason is not None
    assert "503" in result.reason
    assert "/healthz" in result.reason


@dataclass
class _TlsStubTarget(_StubTarget):
    """A stub target with the TLS fields of the concrete ``Target`` model."""

    verify_tls: bool = True
    tls_ca_pin: str | None = None
    tls_server_name: str | None = None


async def _probe_transport_verify(target: Any) -> tuple[Any, _FakeAsyncClient]:
    """Run ``probe(target)``; return the ``verify`` given to the transport and the client."""
    captured: dict[str, Any] = {}

    def _transport(resolver: Any, *, verify: Any) -> MagicMock:
        captured["verify"] = verify
        return MagicMock()

    stub = _FakeAsyncClient(status_code=200)
    with (
        patch(
            "meho_backplane.connectors.kubernetes.connector.build_pinned_async_transport",
            side_effect=_transport,
        ),
        patch(
            "meho_backplane.connectors.kubernetes.connector.httpx.AsyncClient",
            return_value=stub,
        ),
    ):
        result = await _make_connector_with_stub_kubeconfig().probe(target)
    assert result.ok is True
    return captured["verify"], stub


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("host", "server_name", "expected_sni"),
    [
        ("pinned.test.invalid", None, "pinned.test.invalid"),
        ("pinned.test.invalid", "cert-san.test.invalid", "cert-san.test.invalid"),
        ("[2001:db8::1]", None, "2001:db8::1"),
    ],
    ids=["dial-host", "tls-server-name", "ipv6-host"],
)
async def test_probe_checks_the_certificate_against_a_pinned_ca(
    host: str, server_name: str | None, expected_sni: str
) -> None:
    """A target with a pinned CA: the probe checks the certificate against it."""
    from tests.test_targets_schemas import _make_ca_pem

    target = _TlsStubTarget(
        name="pinned",
        host=host,
        port=6443,
        secret_ref="k8s/pinned",
        tls_ca_pin=_make_ca_pem(),
        tls_server_name=server_name,
    )
    verify, stub = await _probe_transport_verify(target)

    assert isinstance(verify, ssl.SSLContext)
    assert verify.verify_mode is ssl.CERT_REQUIRED
    assert verify.check_hostname is True
    assert verify.cert_store_stats()["x509_ca"] == 1
    assert stub.extensions == [{"sni_hostname": expected_sni}]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "target",
    [
        _TARGET_A,
        _TlsStubTarget(name="plain", host="plain.test.invalid", port=6443, secret_ref="k8s/p"),
        _TlsStubTarget(
            name="off", host="off.test.invalid", port=6443, secret_ref="k8s/o", verify_tls=False
        ),
    ],
    ids=["no-tls-fields", "no-pinned-ca", "verify-tls-off"],
)
async def test_probe_without_a_pinned_ca_keeps_the_unchecked_probe(target: Any) -> None:
    """A target without a pinned CA: the probe uses ``verify=False`` and no SNI name."""
    verify, stub = await _probe_transport_verify(target)

    assert verify is False
    assert stub.extensions == [{}]


# ---------------------------------------------------------------------------
# execute — skeleton dispatcher
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_execute_returns_unknown_op_for_every_op_id() -> None:
    """Unknown op_ids surface the dispatcher's structured ``unknown_op`` shape.

    Post-G0.6 (#391) the connector's ``execute`` is a thin shim that
    delegates to a global ``endpoint_descriptor`` lookup; this test
    never calls ``register_operations()``, so the DB row set is empty
    and any op_id -- including ones T3+ have since registered
    elsewhere -- hits
    :func:`~meho_backplane.operations._errors.result_unknown_op` and
    returns the dispatcher's canonical error envelope rather than the
    pre-refactor hard-coded ``{"known_ops": []}`` shape.
    """
    connector = _make_connector_with_stub_kubeconfig()
    result = await connector.execute(_TARGET_A, "k8s.pod.list", {"namespace": "argocd"})
    assert isinstance(result, OperationResult)
    assert result.status == "error"
    assert result.op_id == "k8s.pod.list"
    assert result.error is not None and result.error.startswith("unknown_op:")
    # Dispatcher's error envelope carries ``error_code`` + a numeric
    # ``known_op_count`` (the count of *enabled* descriptors for the
    # connector's natural-key triple) so callers can show a
    # "did-you-mean" hint without enumerating every op.
    assert result.extras.get("error_code") == "unknown_op"
    assert isinstance(result.extras.get("known_op_count"), int)


# ---------------------------------------------------------------------------
# _get_api_client — per-target caching
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_api_client_reused_for_same_target() -> None:
    loader_calls: list[str] = []

    async def _loader(target: KubernetesTargetLike, operator: Operator) -> dict[str, Any]:
        del operator
        loader_calls.append(target.name)
        return _stub_kubeconfig_dict()

    connector = KubernetesConnector(kubeconfig_loader=_loader)
    op = _make_operator()
    with patch(
        "kubernetes_asyncio.config.new_client_from_config_dict",
        new_callable=AsyncMock,
        return_value=MagicMock(close=AsyncMock()),
    ) as factory:
        c1 = await connector._get_api_client(_TARGET_A, op)
        c2 = await connector._get_api_client(_TARGET_A, op)

    assert c1 is c2
    assert factory.call_count == 1
    assert loader_calls == ["rke2-meho"]


@pytest.mark.asyncio
async def test_api_clients_per_target_are_distinct() -> None:
    async def _loader(target: KubernetesTargetLike, operator: Operator) -> dict[str, Any]:
        del operator
        return _stub_kubeconfig_dict()

    connector = KubernetesConnector(kubeconfig_loader=_loader)
    op = _make_operator()

    with patch(
        "kubernetes_asyncio.config.new_client_from_config_dict",
        new_callable=AsyncMock,
        side_effect=lambda _d: MagicMock(close=AsyncMock()),
    ):
        c_a = await connector._get_api_client(_TARGET_A, op)
        c_b = await connector._get_api_client(_TARGET_B, op)

    assert c_a is not c_b


@pytest.mark.asyncio
async def test_api_client_same_secret_ref_different_tenants_get_distinct_clients() -> None:
    """Same ``secret_ref`` in DIFFERENT tenants never share a cached ApiClient.

    Regression guard for security F04 (evoila/meho#266): the REST client
    cache used to key on ``target.secret_ref`` alone, so two targets in
    different tenants that happen to share a Vault path collapsed onto one
    entry — tenant B was served tenant A's authenticated client without
    ever passing B's credential-store authorization. The cache keys on the
    tenant-unique ``(tenant_id, id)`` tuple instead.
    """
    tenant_a = _StubTarget(
        name="rke2-meho",
        host="t-a.test",
        port=6443,
        secret_ref="k8s/shared",
        id=UUID(int=0x1),
        tenant_id=UUID(int=0x100),
    )
    tenant_b = _StubTarget(
        name="rke2-meho",
        host="t-b.test",
        port=6443,
        secret_ref="k8s/shared",
        id=UUID(int=0x2),
        tenant_id=UUID(int=0x200),
    )

    async def _loader(target: KubernetesTargetLike, operator: Operator) -> dict[str, Any]:
        del operator
        return _stub_kubeconfig_dict()

    connector = KubernetesConnector(kubeconfig_loader=_loader)
    op = _make_operator()
    with patch(
        "kubernetes_asyncio.config.new_client_from_config_dict",
        new_callable=AsyncMock,
        side_effect=lambda _d: MagicMock(close=AsyncMock()),
    ) as factory:
        c_a = await connector._get_api_client(tenant_a, op)
        c_b = await connector._get_api_client(tenant_b, op)

    # Each tenant triggered its own build -- no cross-tenant cache hit.
    assert c_a is not c_b
    assert factory.call_count == 2
    assert set(connector._api_clients.keys()) == {
        target_secret_cache_key(tenant_a),
        target_secret_cache_key(tenant_b),
    }


def _ws_build_patches(built: list[MagicMock]) -> tuple[Any, Any]:
    """Patch the WsApiClient build path so ``_get_ws_api_client`` needs no real config.

    Mirrors :mod:`tests.test_connectors_k8s_exec`: the connector loads the
    kubeconfig through ``load_passive_kubeconfig``, which calls
    ``kubernetes_asyncio.config.load_kube_config_from_dict`` through the
    module, so patching the module attribute is picked up on each call.
    ``WsApiClient`` is patched on the connector module (where it was
    imported) and records each built client.
    """

    def _make(**_kwargs: Any) -> MagicMock:
        client_mock = MagicMock(close=AsyncMock())
        built.append(client_mock)
        return client_mock

    return (
        patch("kubernetes_asyncio.config.load_kube_config_from_dict", new=AsyncMock()),
        patch(
            "meho_backplane.connectors.kubernetes.connector.WsApiClient",
            side_effect=_make,
        ),
    )


@pytest.mark.asyncio
async def test_ws_client_same_secret_ref_different_tenants_get_distinct_clients() -> None:
    """Same ``secret_ref`` in DIFFERENT tenants never share a cached WsApiClient.

    The exec/websocket cache is the second F04 fast-path (evoila/meho#266)
    and must key on the same tenant-unique ``(tenant_id, id)`` tuple as the
    REST cache — the exec forwarder is exactly the operator-less path an
    attacker would ride.
    """
    tenant_a = _StubTarget(
        name="rke2-meho",
        host="t-a.test",
        port=6443,
        secret_ref="k8s/shared",
        id=UUID(int=0x1),
        tenant_id=UUID(int=0x100),
    )
    tenant_b = _StubTarget(
        name="rke2-meho",
        host="t-b.test",
        port=6443,
        secret_ref="k8s/shared",
        id=UUID(int=0x2),
        tenant_id=UUID(int=0x200),
    )
    connector = _make_connector_with_stub_kubeconfig()
    op = _make_operator()
    built: list[MagicMock] = []
    load_patch, ws_patch = _ws_build_patches(built)
    with load_patch, ws_patch:
        c_a = await connector._get_ws_api_client(tenant_a, op)
        c_b = await connector._get_ws_api_client(tenant_b, op)

    assert c_a is not c_b
    assert len(built) == 2
    assert set(connector._ws_api_clients.keys()) == {
        target_secret_cache_key(tenant_a),
        target_secret_cache_key(tenant_b),
    }


@pytest.mark.asyncio
async def test_rest_warm_cache_not_served_to_system_operator() -> None:
    """A warm REST client primed by a real operator is NOT served to the system operator.

    The system/operator-less caller (:func:`synthesise_system_operator`,
    reachable through the operator-less ``k8s.ls`` forwarder) must fall
    through to the fail-closed loader — it can never borrow a warm client a
    real operator resolved (#1008). Keyed off ``SYSTEM_OPERATOR_SUB``.
    """
    call_log: list[str] = []

    async def _loader(target: KubernetesTargetLike, operator: Operator) -> dict[str, Any]:
        del target
        call_log.append(operator.sub)
        return _stub_kubeconfig_dict()

    connector = KubernetesConnector(kubeconfig_loader=_loader)
    with patch(
        "kubernetes_asyncio.config.new_client_from_config_dict",
        new_callable=AsyncMock,
        side_effect=lambda _d: MagicMock(close=AsyncMock()),
    ):
        await connector._get_api_client(_TARGET_A, _make_operator())
        await connector._get_api_client(_TARGET_A, synthesise_system_operator())

    assert call_log == ["op-test", SYSTEM_OPERATOR_SUB]


@pytest.mark.asyncio
async def test_ws_warm_cache_not_served_to_system_operator() -> None:
    """A warm exec/websocket client is NOT served to the system operator either."""
    call_log: list[str] = []

    async def _loader(target: KubernetesTargetLike, operator: Operator) -> dict[str, Any]:
        del target
        call_log.append(operator.sub)
        return _stub_kubeconfig_dict()

    connector = KubernetesConnector(kubeconfig_loader=_loader)
    built: list[MagicMock] = []
    load_patch, ws_patch = _ws_build_patches(built)
    with load_patch, ws_patch:
        await connector._get_ws_api_client(_TARGET_A, _make_operator())
        await connector._get_ws_api_client(_TARGET_A, synthesise_system_operator())

    assert call_log == ["op-test", SYSTEM_OPERATOR_SUB]


@pytest.mark.asyncio
async def test_rest_system_operator_fails_closed_against_warm_cache() -> None:
    """With a warm cache, a system-operator load runs the loader and fails closed.

    Proves the bypass is closed end to end: even though a real operator
    primed the cache, the system caller hits the loader, which fails closed
    per its contract (a system-initiated read cannot resolve per-target
    credentials).
    """

    async def _loader(target: KubernetesTargetLike, operator: Operator) -> dict[str, Any]:
        del target
        if operator.sub == SYSTEM_OPERATOR_SUB:
            raise VaultCredentialsReadError(
                "system-initiated calls cannot read per-target vendor credentials"
            )
        return _stub_kubeconfig_dict()

    connector = KubernetesConnector(kubeconfig_loader=_loader)
    with patch(
        "kubernetes_asyncio.config.new_client_from_config_dict",
        new_callable=AsyncMock,
        side_effect=lambda _d: MagicMock(close=AsyncMock()),
    ):
        await connector._get_api_client(_TARGET_A, _make_operator())  # warm the cache
        with pytest.raises(VaultCredentialsReadError, match=r"system-initiated"):
            await connector._get_api_client(_TARGET_A, synthesise_system_operator())


@pytest.mark.asyncio
async def test_real_operator_reuse_unchanged_after_system_operator_call() -> None:
    """Real-operator REST reuse is unaffected by the system-operator cache bypass.

    The system operator falls through to the loader, which fails closed
    (as it does in production — the placeholder JWT is rejected at the
    operator-context Vault read), so it never clobbers the warm entry a
    real operator primed. A second real-operator call still reuses the
    same cached client (loader run once for the real operator).
    """
    real_calls = 0

    async def _loader(target: KubernetesTargetLike, operator: Operator) -> dict[str, Any]:
        nonlocal real_calls
        del target
        if operator.sub == SYSTEM_OPERATOR_SUB:
            raise VaultCredentialsReadError(
                "system-initiated calls cannot read per-target vendor credentials"
            )
        real_calls += 1
        return _stub_kubeconfig_dict()

    connector = KubernetesConnector(kubeconfig_loader=_loader)
    with patch(
        "kubernetes_asyncio.config.new_client_from_config_dict",
        new_callable=AsyncMock,
        side_effect=lambda _d: MagicMock(close=AsyncMock()),
    ):
        c1 = await connector._get_api_client(_TARGET_A, _make_operator())  # cold real load
        with pytest.raises(VaultCredentialsReadError, match=r"system-initiated"):
            await connector._get_api_client(_TARGET_A, synthesise_system_operator())  # bypass
        c3 = await connector._get_api_client(_TARGET_A, _make_operator())  # warm real reuse

    assert real_calls == 1
    assert c1 is c3


@pytest.mark.asyncio
async def test_invalidate_credentials_drops_and_closes_both_caches() -> None:
    """Rotation / mutation / revocation evicts and closes both cached client types.

    Satisfies the F04 (evoila/meho#266) requirement that credential
    rotation, target mutation and revocation invalidate both cache types:
    :meth:`invalidate_credentials` pops the REST and exec/websocket clients
    for the target's tenant-unique key and closes them, so the next call
    re-reads the (possibly rotated) credential and rebuilds.
    """
    connector = _make_connector_with_stub_kubeconfig()
    op = _make_operator()
    rest_client = MagicMock(close=AsyncMock())
    built_ws: list[MagicMock] = []
    load_patch, ws_patch = _ws_build_patches(built_ws)
    with (
        patch(
            "kubernetes_asyncio.config.new_client_from_config_dict",
            new_callable=AsyncMock,
            return_value=rest_client,
        ),
        load_patch,
        ws_patch,
    ):
        await connector._get_api_client(_TARGET_A, op)
        await connector._get_ws_api_client(_TARGET_A, op)

        key = connector._cache_key(_TARGET_A)
        assert key in connector._api_clients
        assert key in connector._ws_api_clients

        await connector.invalidate_credentials(_TARGET_A)

    rest_client.close.assert_awaited_once()
    built_ws[0].close.assert_awaited_once()
    assert connector._api_clients == {}
    assert connector._ws_api_clients == {}

    # Idempotent: invalidating an already-clean target is a no-op.
    await connector.invalidate_credentials(_TARGET_A)


@pytest.mark.asyncio
async def test_loader_receives_operator_and_target() -> None:
    """The injected loader receives the same ``(target, operator)`` pair the default does.

    Locks in the G3.10-T4 (#948) contract: ``KubeconfigLoader`` carries
    ``operator`` so the dispatch path threads the operator's identity to
    the kubeconfig read. An injected test loader receives the same pair.
    """
    captured: list[tuple[str, str]] = []

    async def _loader(target: KubernetesTargetLike, operator: Operator) -> dict[str, Any]:
        captured.append((target.name, operator.sub))
        return _stub_kubeconfig_dict()

    connector = KubernetesConnector(kubeconfig_loader=_loader)
    op = _make_operator()
    with patch(
        "kubernetes_asyncio.config.new_client_from_config_dict",
        new_callable=AsyncMock,
        return_value=MagicMock(close=AsyncMock()),
    ):
        await connector._get_api_client(_TARGET_A, op)

    assert captured == [(_TARGET_A.name, "op-test")]


@pytest.mark.asyncio
async def test_aclose_closes_every_cached_client_and_clears_cache() -> None:
    async def _loader(target: KubernetesTargetLike, operator: Operator) -> dict[str, Any]:
        del operator
        return _stub_kubeconfig_dict()

    connector = KubernetesConnector(kubeconfig_loader=_loader)
    client_a = MagicMock(close=AsyncMock())
    client_b = MagicMock(close=AsyncMock())
    op = _make_operator()

    with patch(
        "kubernetes_asyncio.config.new_client_from_config_dict",
        new_callable=AsyncMock,
        side_effect=[client_a, client_b],
    ):
        await connector._get_api_client(_TARGET_A, op)
        await connector._get_api_client(_TARGET_B, op)

    await connector.aclose()

    client_a.close.assert_awaited_once()
    client_b.close.assert_awaited_once()
    assert connector._api_clients == {}

    # Idempotent: a second aclose is a no-op (no extra close calls).
    await connector.aclose()
    assert client_a.close.await_count == 1


# ---------------------------------------------------------------------------
# parse_kubeconfig_yaml
# ---------------------------------------------------------------------------


def test_parse_kubeconfig_yaml_round_trips_a_real_kubeconfig() -> None:
    text = """
apiVersion: v1
kind: Config
current-context: default
contexts:
- name: default
  context: {cluster: c1, user: u1}
clusters:
- name: c1
  cluster: {server: 'https://k8s.test:6443'}
users:
- name: u1
  user: {token: stub-token}
"""
    parsed = parse_kubeconfig_yaml(text)
    assert parsed["apiVersion"] == "v1"
    assert parsed["current-context"] == "default"
    assert parsed["clusters"][0]["cluster"]["server"] == "https://k8s.test:6443"


@pytest.mark.parametrize("malformed", ["", "  ", "just a string", "42"])
def test_parse_kubeconfig_yaml_rejects_non_mapping(malformed: str) -> None:
    with pytest.raises(ValueError, match="must parse to a mapping"):
        parse_kubeconfig_yaml(malformed)


@pytest.mark.parametrize(
    "broken_yaml",
    [
        "invalid: [unclosed",
        "key: 'unterminated",
        "{bad: [mismatched}",
    ],
)
def test_parse_kubeconfig_yaml_normalises_parser_errors_to_value_error(
    broken_yaml: str,
) -> None:
    """``yaml.YAMLError`` (parser/scanner) is re-raised as ``ValueError``."""
    with pytest.raises(ValueError, match="is not valid YAML"):
        parse_kubeconfig_yaml(broken_yaml)


# ---------------------------------------------------------------------------
# G0.16-T4 (#1306) probe-vs-dispatch convergence
# ---------------------------------------------------------------------------


def test_fingerprint_with_route_operator_forwards_to_kubeconfig_loader() -> None:
    """``fingerprint(target, operator=<route op>)`` forwards the operator
    to the injected ``KubeconfigLoader`` verbatim — back-to-back with a
    dispatch-style call, both legs see the same identity.

    The v0.8.0 dogfood cycle (#1302 + a consumer repository)
    surfaced ``vault OIDC malformed jwt: must have three parts`` on
    probe for K8s targets while dispatch worked. The bug: probe
    hard-coded the synthesised system operator (placeholder JWT) on
    the way into :func:`load_kubeconfig_from_vault`; dispatch passed
    the real route operator. Vault rejected the placeholder before the
    Vault KV-v2 read could fire.

    This test pins the convergence shape: when the probe route forwards
    its operator (the post-#1306 wiring), the kubeconfig loader sees
    that exact operator — not the system-operator stand-in — and the
    forwarded JWT has the compact-JWS shape (≥3 dot-separated parts,
    the issue body's acceptance criterion 4).

    The companion legacy carve-out — ``operator=None`` falling back to
    a system operator — is covered by
    :func:`test_fingerprint_without_operator_still_synthesises_system_operator`.
    """
    captured: list[Operator] = []
    stub_kubeconfig = _stub_kubeconfig_dict()

    async def _capturing_loader(
        target: KubernetesTargetLike,
        operator: Operator,
    ) -> dict[str, Any]:
        captured.append(operator)
        return stub_kubeconfig

    connector = KubernetesConnector(kubeconfig_loader=_capturing_loader)

    # The probe-route operator that the REST + UI routes lift via
    # ``resolve_operator_or_403`` / ``require_operator``. Real
    # production tokens land here as compact-JWS strings; we use a
    # synthetic three-part stand-in so the assertion is deterministic
    # without minting a real Keycloak token.
    route_operator = _make_operator(raw_jwt="header.payload.signature")

    fake_version = MagicMock()
    fake_version.git_version = "v1.31.4+rke2r1"
    fake_version.major = "1"
    fake_version.minor = "31"
    fake_version.build_date = "2026-02-14T18:01:25Z"
    fake_version.platform = "linux/amd64"
    fake_version.go_version = "go1.22.10"
    fake_version.git_commit = "abc"
    fake_version.git_tree_state = "clean"

    async def _run() -> None:
        with (
            patch(
                "kubernetes_asyncio.config.new_client_from_config_dict",
                new=AsyncMock(return_value=MagicMock()),
            ),
            patch(
                "meho_backplane.connectors.kubernetes.connector.client.VersionApi"
            ) as mock_version_api,
        ):
            mock_version_api.return_value.get_code = AsyncMock(return_value=fake_version)
            # Probe-style call (the post-#1306 wiring: the route forwards
            # its operator). Asserts the kubeconfig loader sees the route
            # operator's exact identity.
            await connector.fingerprint(_TARGET_A, operator=route_operator)
            # Dispatch-style call (the operator-aware path that always
            # worked) for back-to-back comparison.
            await connector.about(route_operator, _TARGET_B, params={})

    asyncio.run(_run())

    # The kubeconfig loader was invoked for each distinct target's
    # cold-cache path. Both call sites flowed the same identity — the
    # convergence point #1306 promises.
    assert len(captured) == 2, (
        f"expected two cold-cache loader invocations (one per target); got {len(captured)}"
    )
    for invocation_operator in captured:
        assert invocation_operator.sub == route_operator.sub, (
            "the kubeconfig loader saw a different identity than the route operator; "
            "this is the #1306 divergence — probe and dispatch must converge on the "
            "same operator"
        )
        # Acceptance criterion 4: compact-JWS sanity check on the
        # forwarded token. A real JWT has three dot-separated parts;
        # the pre-#1306 placeholder had zero.
        assert len(invocation_operator.raw_jwt.split(".")) >= 3, (
            f"forwarded JWT does not look like a compact-JWS (got "
            f"{len(invocation_operator.raw_jwt.split('.'))} parts; expected ≥3) — "
            "Vault would reject this with ``malformed jwt: must have three parts``"
        )


def test_fingerprint_without_operator_still_synthesises_system_operator() -> None:
    """``fingerprint(target)`` without ``operator`` keeps the legacy
    system-operator fall-back, preserving the architectural posture
    that *system-initiated calls cannot perform an operator-context
    Vault read* (the locked Option A decision).

    The fall-back's purpose is the readiness probe / topology refresh
    worker that has no real operator in scope; routing a real operator
    through every existing call site is out of scope for #1306. The
    fall-back identity is the system-operator stand-in whose sub is
    ``"system:connector-probe"`` (its non-empty placeholder JWT still
    fails closed at the live Vault round-trip).
    """
    captured: list[Operator] = []

    async def _capturing_loader(
        target: KubernetesTargetLike,
        operator: Operator,
    ) -> dict[str, Any]:
        captured.append(operator)
        return _stub_kubeconfig_dict()

    connector = KubernetesConnector(kubeconfig_loader=_capturing_loader)

    fake_version = MagicMock()
    fake_version.git_version = "v1.31.4+rke2r1"
    fake_version.major = "1"
    fake_version.minor = "31"
    fake_version.build_date = "2026-02-14T18:01:25Z"
    fake_version.platform = "linux/amd64"
    fake_version.go_version = "go1.22.10"
    fake_version.git_commit = "abc"
    fake_version.git_tree_state = "clean"

    async def _run() -> None:
        with (
            patch(
                "kubernetes_asyncio.config.new_client_from_config_dict",
                new=AsyncMock(return_value=MagicMock()),
            ),
            patch(
                "meho_backplane.connectors.kubernetes.connector.client.VersionApi"
            ) as mock_version_api,
        ):
            mock_version_api.return_value.get_code = AsyncMock(return_value=fake_version)
            # No ``operator=`` kwarg → legacy fall-back.
            await connector.fingerprint(_TARGET_A)

    asyncio.run(_run())
    assert len(captured) == 1
    assert captured[0].sub == "system:connector-probe", (
        "the legacy fall-back must synthesise the system operator (sub="
        "'system:connector-probe') — the #1306 widening preserved this "
        "carve-out for callers that have no real operator in scope"
    )
