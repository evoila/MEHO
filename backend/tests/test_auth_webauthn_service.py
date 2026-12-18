# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Approval passkeys: the checks of :mod:`meho_backplane.auth.webauthn_service`.

Every answer comes from a made-up device with a real key
(``tests/_webauthn_soft_authenticator.py``).

* Adding a passkey stores the public part and one ``passkey.register``
  audit row; removing it writes ``passkey.revoke``.
* Refused: no user verification, another origin or rp id, an expired, used
  or other person's challenge, a malformed answer, a credential id MEHO has
  already (also in another tenant), a bad label, more than the limit.
* A touch (assertion) works once, only for the request it was asked for,
  only with the person's own passkey in this tenant, only with user
  verification, a good signature and a counter that goes up.
* ``BACKPLANE_URL`` empty or plain ``http`` on a real host: nothing works.
* No credential id, key, signature or challenge in a log line, an error
  or an audit row, also when the database fails.
* A person has at most a few open challenges; a new one drops the oldest.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Awaitable, Callable, Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import select, update
from sqlalchemy.exc import OperationalError
from sqlalchemy.ext.asyncio import AsyncSession
from structlog.testing import CapturingLogger

from meho_backplane.auth import webauthn_service as svc
from meho_backplane.auth.webauthn_models import WebAuthnChallenge, WebAuthnCredential
from meho_backplane.db.engine import get_sessionmaker, reset_engine_for_testing
from meho_backplane.db.models import AuditEventClass, AuditLog
from meho_backplane.settings import get_settings
from tests._webauthn_soft_authenticator import SoftAuthenticator, b64url

_ORIGIN = "https://meho.test"
_TENANT_A = uuid.UUID("11111111-1111-1111-1111-111111111111")
_TENANT_B = uuid.UUID("22222222-2222-2222-2222-222222222222")
_ME = "op-self"
_OTHER = "op-other"
_BINDING = "sha256:request-one"


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    monkeypatch.setenv("BACKPLANE_URL", _ORIGIN + "/")
    get_settings.cache_clear()
    reset_engine_for_testing()
    yield
    get_settings.cache_clear()
    reset_engine_for_testing()


def _db() -> AsyncSession:
    session: AsyncSession = get_sessionmaker()()
    return session


async def _register(
    device: SoftAuthenticator,
    *,
    tenant_id: uuid.UUID = _TENANT_A,
    user_sub: str = _ME,
    label: str = "MacBook Touch ID",
    origin: str = _ORIGIN,
    rp_id: str | None = None,
    uv: bool = True,
    challenge: str | None = None,
) -> WebAuthnCredential:
    async with _db() as db:
        options = await svc.begin_registration(
            db, tenant_id=tenant_id, user_sub=user_sub, user_name="Made Up"
        )
    credential = device.register(options, origin=origin, rp_id=rp_id, uv=uv, challenge=challenge)
    async with _db() as db:
        return await svc.finish_registration(
            db,
            tenant_id=tenant_id,
            user_sub=user_sub,
            credential_json=json.dumps(credential),
            label=label,
        )


async def _touch_options(
    *, tenant_id: uuid.UUID = _TENANT_A, user_sub: str = _ME, binding: str = _BINDING
) -> str:
    async with _db() as db:
        return await svc.begin_assertion(
            db, tenant_id=tenant_id, user_sub=user_sub, binding_hash=binding
        )


async def _verify(
    answer: dict[str, object],
    *,
    tenant_id: uuid.UUID = _TENANT_A,
    user_sub: str = _ME,
    binding: str = _BINDING,
) -> WebAuthnCredential:
    async with _db() as db:
        return await svc.verify_assertion(
            db,
            tenant_id=tenant_id,
            user_sub=user_sub,
            credential_json=json.dumps(answer),
            binding_hash=binding,
        )


async def _rows(model: type[Any]) -> list[Any]:
    async with _db() as db:
        return list((await db.execute(select(model))).scalars())


async def _audit_rows() -> list[AuditLog]:
    async with _db() as db:
        result = await db.execute(select(AuditLog).where(AuditLog.path.like("passkey.%")))
        return list(result.scalars())


# ---------------------------------------------------------------------------
# Adding a passkey
# ---------------------------------------------------------------------------


async def test_register_stores_the_public_part_and_one_audit_row() -> None:
    device = SoftAuthenticator()
    row = await _register(device)
    stored = await _rows(WebAuthnCredential)
    assert [r.id for r in stored] == [row.id]
    assert stored[0].credential_id == device.credential_id
    assert stored[0].tenant_id == _TENANT_A
    assert stored[0].user_sub == _ME
    assert stored[0].label == "MacBook Touch ID"
    assert stored[0].sign_count == 0
    assert stored[0].transports == ["hybrid", "internal"]
    assert stored[0].revoked_at is None
    audit = await _audit_rows()
    assert len(audit) == 1
    assert audit[0].path == svc.PASSKEY_REGISTER_AUDIT_PATH
    assert audit[0].event_class == AuditEventClass.SECURITY_EVENT
    assert audit[0].operator_sub == _ME
    assert audit[0].tenant_id == _TENANT_A
    assert audit[0].payload["passkey_id"] == str(row.id)


async def test_register_options_ask_for_user_verification_and_list_my_passkeys() -> None:
    device = SoftAuthenticator()
    await _register(device)
    async with _db() as db:
        options = json.loads(
            await svc.begin_registration(db, tenant_id=_TENANT_A, user_sub=_ME, user_name="x")
        )
    assert options["rp"]["id"] == "meho.test"
    assert options["authenticatorSelection"]["userVerification"] == "required"
    assert [c["id"] for c in options["excludeCredentials"]] == [b64url(device.credential_id)]
    # The device never gets the login id, and the handle differs per tenant.
    assert _ME not in options["user"]["id"]
    assert svc.user_handle(_TENANT_A, _ME) != svc.user_handle(_TENANT_B, _ME)


async def test_register_without_user_verification_is_refused() -> None:
    with pytest.raises(svc.PasskeyRefusedError):
        await _register(SoftAuthenticator(), uv=False)
    assert await _rows(WebAuthnCredential) == []
    assert await _audit_rows() == []


@pytest.mark.parametrize(
    ("origin", "rp_id"),
    [
        ("https://evil.test", None),
        ("http://meho.test", None),
        ("https://meho.test:8443", None),
        (_ORIGIN, "evil.test"),
    ],
)
async def test_register_with_another_origin_or_rp_id_is_refused(
    origin: str, rp_id: str | None
) -> None:
    with pytest.raises(svc.PasskeyRefusedError):
        await _register(SoftAuthenticator(), origin=origin, rp_id=rp_id)
    assert await _rows(WebAuthnCredential) == []


async def test_register_with_a_made_up_challenge_is_refused() -> None:
    with pytest.raises(svc.PasskeyRefusedError, match="not valid any more"):
        await _register(SoftAuthenticator(), challenge=b64url(b"x" * 32))


async def test_register_answer_works_once() -> None:
    device = SoftAuthenticator()
    async with _db() as db:
        options = await svc.begin_registration(db, tenant_id=_TENANT_A, user_sub=_ME, user_name="x")
    answer = json.dumps(device.register(options, origin=_ORIGIN))
    async with _db() as db:
        await svc.finish_registration(
            db, tenant_id=_TENANT_A, user_sub=_ME, credential_json=answer, label="one"
        )
    with pytest.raises(svc.PasskeyRefusedError, match="not valid any more"):
        async with _db() as db:
            await svc.finish_registration(
                db, tenant_id=_TENANT_A, user_sub=_ME, credential_json=answer, label="two"
            )
    assert len(await _rows(WebAuthnCredential)) == 1


async def test_failed_register_still_uses_up_the_challenge() -> None:
    device = SoftAuthenticator()
    async with _db() as db:
        options = await svc.begin_registration(db, tenant_id=_TENANT_A, user_sub=_ME, user_name="x")
    bad = json.dumps(device.register(options, origin=_ORIGIN, uv=False))
    good = json.dumps(device.register(options, origin=_ORIGIN))
    with pytest.raises(svc.PasskeyRefusedError):
        async with _db() as db:
            await svc.finish_registration(
                db, tenant_id=_TENANT_A, user_sub=_ME, credential_json=bad, label=""
            )
    with pytest.raises(svc.PasskeyRefusedError, match="not valid any more"):
        async with _db() as db:
            await svc.finish_registration(
                db, tenant_id=_TENANT_A, user_sub=_ME, credential_json=good, label=""
            )


async def test_expired_register_challenge_is_refused() -> None:
    device = SoftAuthenticator()
    async with _db() as db:
        options = await svc.begin_registration(db, tenant_id=_TENANT_A, user_sub=_ME, user_name="x")
    async with _db() as db, db.begin():
        await db.execute(
            update(WebAuthnChallenge).values(expires_at=datetime.now(UTC) - timedelta(seconds=1))
        )
    with pytest.raises(svc.PasskeyRefusedError, match="not valid any more"):
        async with _db() as db:
            await svc.finish_registration(
                db,
                tenant_id=_TENANT_A,
                user_sub=_ME,
                credential_json=json.dumps(device.register(options, origin=_ORIGIN)),
                label="",
            )


@pytest.mark.parametrize(("tenant_id", "user_sub"), [(_TENANT_B, _ME), (_TENANT_A, _OTHER)])
async def test_challenge_of_another_person_or_tenant_is_refused(
    tenant_id: uuid.UUID, user_sub: str
) -> None:
    device = SoftAuthenticator()
    async with _db() as db:
        options = await svc.begin_registration(db, tenant_id=_TENANT_A, user_sub=_ME, user_name="x")
    with pytest.raises(svc.PasskeyRefusedError, match="not valid any more"):
        async with _db() as db:
            await svc.finish_registration(
                db,
                tenant_id=tenant_id,
                user_sub=user_sub,
                credential_json=json.dumps(device.register(options, origin=_ORIGIN)),
                label="",
            )
    assert await _rows(WebAuthnCredential) == []


@pytest.mark.parametrize(
    "credential_json",
    [
        "",
        "not json",
        "null",
        "[]",
        '{"id": "x"}',
        json.dumps({"id": "!!", "rawId": "!!", "type": "public-key", "response": {}}),
        json.dumps(
            {
                "id": "AA",
                "rawId": "AA",
                "type": "public-key",
                "response": {"clientDataJSON": "e30", "attestationObject": "oA"},
            }
        ),
    ],
)
async def test_malformed_register_answer_is_refused(credential_json: str) -> None:
    async with _db() as db:
        await svc.begin_registration(db, tenant_id=_TENANT_A, user_sub=_ME, user_name="x")
    with pytest.raises(svc.PasskeyRefusedError):
        async with _db() as db:
            await svc.finish_registration(
                db,
                tenant_id=_TENANT_A,
                user_sub=_ME,
                credential_json=credential_json,
                label="",
            )


async def test_same_credential_id_in_another_tenant_is_refused() -> None:
    credential_id = b"\x01" * 32
    await _register(SoftAuthenticator(credential_id))
    with pytest.raises(svc.PasskeyRefusedError, match="has this passkey already"):
        await _register(SoftAuthenticator(credential_id), tenant_id=_TENANT_B)
    with pytest.raises(svc.PasskeyRefusedError, match="has this passkey already"):
        await _register(SoftAuthenticator(credential_id), user_sub=_OTHER)
    stored = await _rows(WebAuthnCredential)
    assert [(r.tenant_id, r.user_sub) for r in stored] == [(_TENANT_A, _ME)]
    assert len(await _audit_rows()) == 1


@pytest.mark.parametrize(
    ("label", "stored"),
    [("", "Passkey"), ("   ", "Passkey"), ("  Work\tlaptop  ", "Work laptop")],
)
async def test_label_is_cleaned(label: str, stored: str) -> None:
    row = await _register(SoftAuthenticator(), label=label)
    assert row.label == stored


@pytest.mark.parametrize("label", ["x" * 65, "bad\x00name", "bad‮name"])
async def test_bad_label_is_refused_before_the_challenge_is_used(label: str) -> None:
    with pytest.raises(svc.PasskeyRefusedError, match="name"):
        await _register(SoftAuthenticator(), label=label)
    assert await _rows(WebAuthnCredential) == []


async def test_more_than_the_limit_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(svc, "MAX_PASSKEYS_PER_PERSON", 2)
    await _register(SoftAuthenticator())
    await _register(SoftAuthenticator())
    with pytest.raises(svc.PasskeyRefusedError, match="Remove one"):
        await _register(SoftAuthenticator())
    # Another tenant has its own count.
    await _register(SoftAuthenticator(), tenant_id=_TENANT_B)


# ---------------------------------------------------------------------------
# Removing a passkey
# ---------------------------------------------------------------------------


async def test_revoke_marks_the_row_and_writes_one_audit_row() -> None:
    row = await _register(SoftAuthenticator())
    async with _db() as db:
        await svc.revoke_passkey(db, tenant_id=_TENANT_A, user_sub=_ME, passkey_id=row.id)
    async with _db() as db:
        assert await svc.list_passkeys(db, tenant_id=_TENANT_A, user_sub=_ME) == []
    stored = await _rows(WebAuthnCredential)
    assert stored[0].revoked_at is not None
    paths = sorted(r.path for r in await _audit_rows())
    assert paths == [svc.PASSKEY_REGISTER_AUDIT_PATH, svc.PASSKEY_REVOKE_AUDIT_PATH]
    with pytest.raises(svc.PasskeyNotFoundError):
        async with _db() as db:
            await svc.revoke_passkey(db, tenant_id=_TENANT_A, user_sub=_ME, passkey_id=row.id)


@pytest.mark.parametrize(("tenant_id", "user_sub"), [(_TENANT_B, _ME), (_TENANT_A, _OTHER)])
async def test_revoke_of_another_person_or_tenant_is_not_found(
    tenant_id: uuid.UUID, user_sub: str
) -> None:
    row = await _register(SoftAuthenticator())
    with pytest.raises(svc.PasskeyNotFoundError):
        async with _db() as db:
            await svc.revoke_passkey(db, tenant_id=tenant_id, user_sub=user_sub, passkey_id=row.id)
    stored = await _rows(WebAuthnCredential)
    assert stored[0].revoked_at is None
    assert len(await _audit_rows()) == 1


async def test_list_is_scoped_to_person_and_tenant() -> None:
    mine = await _register(SoftAuthenticator())
    await _register(SoftAuthenticator(), tenant_id=_TENANT_B)
    await _register(SoftAuthenticator(), user_sub=_OTHER)
    async with _db() as db:
        rows = await svc.list_passkeys(db, tenant_id=_TENANT_A, user_sub=_ME)
    assert [r.id for r in rows] == [mine.id]


# ---------------------------------------------------------------------------
# A touch (assertion)
# ---------------------------------------------------------------------------


async def test_touch_works_and_stores_the_counter() -> None:
    device = SoftAuthenticator()
    row = await _register(device)
    options = await _touch_options()
    parsed = json.loads(options)
    assert parsed["userVerification"] == "required"
    assert [c["id"] for c in parsed["allowCredentials"]] == [b64url(device.credential_id)]
    used = await _verify(device.assertion(options, origin=_ORIGIN))
    assert used.id == row.id
    assert used.sign_count == 1
    assert used.last_used_at is not None


async def test_touch_without_user_verification_is_refused() -> None:
    device = SoftAuthenticator()
    await _register(device)
    with pytest.raises(svc.PasskeyRefusedError):
        await _verify(device.assertion(await _touch_options(), origin=_ORIGIN, uv=False))
    stored = await _rows(WebAuthnCredential)
    assert stored[0].sign_count == 0
    assert stored[0].last_used_at is None


async def test_replayed_touch_is_refused() -> None:
    device = SoftAuthenticator()
    await _register(device)
    answer = device.assertion(await _touch_options(), origin=_ORIGIN)
    await _verify(answer)
    with pytest.raises(svc.PasskeyRefusedError, match="not valid any more"):
        await _verify(answer)


async def test_tampered_signature_is_refused() -> None:
    device = SoftAuthenticator()
    await _register(device)
    with pytest.raises(svc.PasskeyRefusedError):
        await _verify(device.assertion(await _touch_options(), origin=_ORIGIN, tamper=True))


@pytest.mark.parametrize(("origin", "rp_id"), [("https://evil.test", None), (_ORIGIN, "evil.test")])
async def test_touch_with_another_origin_or_rp_id_is_refused(
    origin: str, rp_id: str | None
) -> None:
    device = SoftAuthenticator()
    await _register(device)
    options = await _touch_options()
    with pytest.raises(svc.PasskeyRefusedError):
        await _verify(device.assertion(options, origin=origin, rp_id=rp_id))


async def test_touch_for_another_request_is_refused() -> None:
    device = SoftAuthenticator()
    await _register(device)
    answer = device.assertion(await _touch_options(binding="sha256:one"), origin=_ORIGIN)
    with pytest.raises(svc.PasskeyRefusedError, match="not valid any more"):
        await _verify(answer, binding="sha256:two")


async def test_touch_needs_a_binding() -> None:
    await _register(SoftAuthenticator())
    with pytest.raises(svc.PasskeyRefusedError, match="must name the request"):
        await _touch_options(binding="")


async def test_counter_that_does_not_go_up_is_refused() -> None:
    device = SoftAuthenticator()
    await _register(device)
    await _verify(device.assertion(await _touch_options(), origin=_ORIGIN, count_step=5))
    # A copy of the key with an older counter.
    with pytest.raises(svc.PasskeyRefusedError):
        await _verify(device.assertion(await _touch_options(), origin=_ORIGIN, count_step=-1))
    stored = await _rows(WebAuthnCredential)
    assert stored[0].sign_count == 5


async def test_same_counter_again_is_refused() -> None:
    device = SoftAuthenticator()
    await _register(device)
    await _verify(device.assertion(await _touch_options(), origin=_ORIGIN, count_step=5))
    with pytest.raises(svc.PasskeyRefusedError):
        await _verify(device.assertion(await _touch_options(), origin=_ORIGIN, count_step=0))
    assert (await _rows(WebAuthnCredential))[0].sign_count == 5


async def test_device_that_does_not_count_works() -> None:
    # Many passkeys (synced ones) always answer 0; 0 after 0 is fine.
    device = SoftAuthenticator()
    await _register(device)
    for _ in range(2):
        await _verify(device.assertion(await _touch_options(), origin=_ORIGIN, count_step=0))
    assert (await _rows(WebAuthnCredential))[0].sign_count == 0


async def test_open_challenges_are_capped_and_the_oldest_goes() -> None:
    device = SoftAuthenticator()
    async with _db() as db:
        first = await svc.begin_registration(db, tenant_id=_TENANT_A, user_sub=_ME, user_name="x")
    for _ in range(svc.MAX_OPEN_CHALLENGES + 2):
        async with _db() as db:
            last = await svc.begin_registration(
                db, tenant_id=_TENANT_A, user_sub=_ME, user_name="x"
            )
    async with _db() as db:
        await svc.begin_registration(db, tenant_id=_TENANT_B, user_sub=_ME, user_name="x")
    stored = await _rows(WebAuthnChallenge)
    assert len([c for c in stored if c.tenant_id == _TENANT_A]) == svc.MAX_OPEN_CHALLENGES
    assert len([c for c in stored if c.tenant_id == _TENANT_B]) == 1
    async with _db() as db:
        with pytest.raises(svc.PasskeyRefusedError, match="not valid any more"):
            await svc.finish_registration(
                db,
                tenant_id=_TENANT_A,
                user_sub=_ME,
                credential_json=json.dumps(device.register(first, origin=_ORIGIN)),
                label="",
            )
    async with _db() as db:
        await svc.finish_registration(
            db,
            tenant_id=_TENANT_A,
            user_sub=_ME,
            credential_json=json.dumps(device.register(last, origin=_ORIGIN)),
            label="",
        )


async def test_expired_touch_challenge_is_refused() -> None:
    device = SoftAuthenticator()
    await _register(device)
    options = await _touch_options()
    async with _db() as db, db.begin():
        await db.execute(
            update(WebAuthnChallenge).values(expires_at=datetime.now(UTC) - timedelta(seconds=1))
        )
    with pytest.raises(svc.PasskeyRefusedError, match="not valid any more"):
        await _verify(device.assertion(options, origin=_ORIGIN))


async def test_register_challenge_does_not_work_for_a_touch() -> None:
    device = SoftAuthenticator()
    await _register(device)
    async with _db() as db:
        options = json.loads(
            await svc.begin_registration(db, tenant_id=_TENANT_A, user_sub=_ME, user_name="x")
        )
    touch = json.dumps({"challenge": options["challenge"], "rpId": "meho.test"})
    with pytest.raises(svc.PasskeyRefusedError, match="not valid any more"):
        await _verify(device.assertion(touch, origin=_ORIGIN))


async def test_touch_with_a_removed_passkey_is_refused() -> None:
    device = SoftAuthenticator()
    row = await _register(device)
    await _register(SoftAuthenticator())  # so the touch options still start
    options = await _touch_options()
    async with _db() as db:
        await svc.revoke_passkey(db, tenant_id=_TENANT_A, user_sub=_ME, passkey_id=row.id)
    with pytest.raises(svc.PasskeyRefusedError):
        await _verify(device.assertion(options, origin=_ORIGIN))


async def test_touch_with_a_passkey_of_another_tenant_is_refused() -> None:
    mine_b = SoftAuthenticator()
    await _register(mine_b, tenant_id=_TENANT_B)
    await _register(SoftAuthenticator())
    with pytest.raises(svc.PasskeyRefusedError):
        await _verify(mine_b.assertion(await _touch_options(), origin=_ORIGIN))


async def test_touch_options_need_a_passkey() -> None:
    await _register(SoftAuthenticator(), tenant_id=_TENANT_B)
    with pytest.raises(svc.PasskeyRefusedError, match="no passkey"):
        await _touch_options()


@pytest.mark.parametrize("credential_json", ["", "{}", "[1]", '{"id": 1, "response": null}'])
async def test_malformed_touch_answer_is_refused(credential_json: str) -> None:
    await _register(SoftAuthenticator())
    await _touch_options()
    with pytest.raises(svc.PasskeyRefusedError):
        async with _db() as db:
            await svc.verify_assertion(
                db,
                tenant_id=_TENANT_A,
                user_sub=_ME,
                credential_json=credential_json,
                binding_hash=_BINDING,
            )


# ---------------------------------------------------------------------------
# Settings and secrets
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "url", ["", "not a url", "http://meho.test", "ftp://meho.test", "https://"]
)
async def test_unusable_backplane_url_stops_everything(
    monkeypatch: pytest.MonkeyPatch, url: str
) -> None:
    monkeypatch.setenv("BACKPLANE_URL", url)
    get_settings.cache_clear()
    with pytest.raises(svc.PasskeyNotConfiguredError):
        async with _db() as db:
            await svc.begin_registration(db, tenant_id=_TENANT_A, user_sub=_ME, user_name="x")
    with pytest.raises(svc.PasskeyNotConfiguredError):
        await _touch_options()
    assert await _rows(WebAuthnChallenge) == []


def test_relying_party_from_backplane_url(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("BACKPLANE_URL", "https://Console.Example.test:8443/path?q=1")
    get_settings.cache_clear()
    assert svc.relying_party() == svc.RelyingParty(
        rp_id="console.example.test", origin="https://console.example.test:8443"
    )
    monkeypatch.setenv("BACKPLANE_URL", "http://localhost:8000")
    get_settings.cache_clear()
    assert svc.relying_party().origin == "http://localhost:8000"


@pytest.mark.parametrize(
    ("url", "origin"),
    [
        ("https://meho.test:443/", "https://meho.test"),
        ("http://localhost:80", "http://localhost"),
        ("https://meho.test:80", "https://meho.test:80"),
    ],
)
def test_default_port_is_left_out_of_the_origin(
    monkeypatch: pytest.MonkeyPatch, url: str, origin: str
) -> None:
    # The browser sends the origin without the default port.
    monkeypatch.setenv("BACKPLANE_URL", url)
    get_settings.cache_clear()
    assert svc.relying_party().origin == origin


async def test_no_key_material_in_logs_errors_or_audit_rows(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Patch the module logger (a cached module logger misses capture_logs).
    capturing = CapturingLogger()
    monkeypatch.setattr(svc, "_log", capturing)
    device = SoftAuthenticator(credential_id=b"MADE-UP-SECRET-CREDENTIAL-ID-123")
    secret_id = b64url(device.credential_id)
    await _register(device)
    options = await _touch_options()
    challenge = json.loads(options)["challenge"]
    bad = device.assertion(options, origin=_ORIGIN, tamper=True)
    with pytest.raises(svc.PasskeyRefusedError) as refused:
        await _verify(bad)
    logs = [{"event": c.args, **c.kwargs} for c in capturing.calls]
    assert {"passkey_registered", "passkey_assertion_refused"} <= {
        c.args[0] for c in capturing.calls
    }
    public_key = (await _rows(WebAuthnCredential))[0].public_key
    texts = [json.dumps(logs, default=str), refused.value.message, str(refused.value)]
    texts += [json.dumps(r.payload) for r in await _audit_rows()]
    for text in texts:
        assert secret_id not in text
        assert challenge not in text
        assert bad["response"]["signature"] not in text
        assert b64url(public_key) not in text
        assert public_key.hex() not in text


_DB_SECRET = "MADE-UP-SECRET-CHALLENGE-IN-A-DB-ERROR"


async def _db_fails(*_args: object, **_kwargs: object) -> object:
    # A real driver error prints its bound values; this one holds a secret.
    raise OperationalError(
        "UPDATE webauthn_challenges", {"challenge_bytes": _DB_SECRET}, Exception("database down")
    )


async def _step_after_setup(step: str) -> Callable[[AsyncSession], Awaitable[object]]:
    """Set up what *step* needs while the database works; return the step."""
    if step == "register_options":
        return lambda db: svc.begin_registration(
            db, tenant_id=_TENANT_A, user_sub=_ME, user_name="x"
        )
    if step == "list":
        return lambda db: svc.list_passkeys(db, tenant_id=_TENANT_A, user_sub=_ME)
    device = SoftAuthenticator()
    if step == "register":
        async with _db() as db:
            options = await svc.begin_registration(
                db, tenant_id=_TENANT_A, user_sub=_ME, user_name="x"
            )
        answer = json.dumps(device.register(options, origin=_ORIGIN))
        return lambda db: svc.finish_registration(
            db, tenant_id=_TENANT_A, user_sub=_ME, credential_json=answer, label=""
        )
    row = await _register(device)
    if step == "revoke":
        return lambda db: svc.revoke_passkey(
            db, tenant_id=_TENANT_A, user_sub=_ME, passkey_id=row.id
        )
    if step == "touch_options":
        return lambda db: svc.begin_assertion(
            db, tenant_id=_TENANT_A, user_sub=_ME, binding_hash=_BINDING
        )
    touch = json.dumps(device.assertion(await _touch_options(), origin=_ORIGIN))
    return lambda db: svc.verify_assertion(
        db, tenant_id=_TENANT_A, user_sub=_ME, credential_json=touch, binding_hash=_BINDING
    )


@pytest.mark.parametrize(
    "step", ["register_options", "register", "list", "revoke", "touch_options", "touch"]
)
async def test_database_failure_is_a_store_error_without_the_database_text(
    monkeypatch: pytest.MonkeyPatch, step: str
) -> None:
    capturing = CapturingLogger()
    monkeypatch.setattr(svc, "_log", capturing)
    run = await _step_after_setup(step)
    monkeypatch.setattr(AsyncSession, "execute", _db_fails)
    monkeypatch.setattr(AsyncSession, "scalar", _db_fails)
    with pytest.raises(svc.PasskeyStoreError) as failed:
        async with _db() as db:
            await run(db)
    assert failed.value.__cause__ is None
    assert failed.value.__suppress_context__ is True
    logs = json.dumps([{"args": c.args, **c.kwargs} for c in capturing.calls], default=str)
    for text in (logs, failed.value.message, str(failed.value)):
        assert _DB_SECRET not in text
        assert "webauthn_challenges" not in text
    assert any(c.method_name == "warning" for c in capturing.calls)
