# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The "high risk" mark of a target, and how MEHO finds its own components.

Every target stores ``high_risk`` (yes or no) and ``high_risk_source``: who
set the mark, :data:`SOURCE_MEHO` or :data:`SOURCE_ADMIN`. MEHO sets the mark
by itself, with the source ``meho``, on its own components
(:func:`meho_own_reason`):

* every secret-store target (product ``vault``): MEHO talks to one secret
  store only, so every such target is MEHO's own;
* a Keycloak target whose ``host``, ``fqdn`` or ``tls_server_name`` is the
  host of MEHO's own login address;
* a ``postgres`` target at a host of MEHO's own database address: every
  host of a host list, also the ``host`` and ``hostaddr`` query values.

Every other Keycloak target is high risk too, until a Platform Admin lowers
it (:func:`is_lowered`): a second name or address of MEHO's own login
system must not pass as low risk. This default is read from the stored
product only. It is never stored and never copied to a peer. A change of
the address of a Keycloak target takes its lowering away
(:func:`drop_lowering_if_moved`). A change that keeps the address keeps the
lowering, also next to a marked peer. MEHO's own login address is high risk
also when it is lowered.

An agent reads the mark only while the switch ``AGENT_TARGET_HIGH_RISK`` is
on (:func:`agent_sees_mark`); the operator surfaces always show it.

Addresses are compared in lower case, without a trailing dot and without a
port. A name is never resolved to an IP, and an IP never to a name: no DNS
lookup takes part in a decision.

A target at the same ``host`` or ``fqdn`` as a high-risk target of the same
tenant gets the mark too, with the source ``admin``
(:func:`mark_after_write`). A high-risk target here has the stored mark, or
is MEHO's own component by the settings MEHO reads now. A mark is never
cleared here: the register and change paths only add it, and take only a
lowering away.

:func:`is_high_risk` is the one reader a decision uses. No decision reads it
yet.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any, Final, Literal
from urllib.parse import parse_qsl, unquote, urlsplit

from sqlalchemy import func, or_, select
from sqlalchemy.engine import make_url
from sqlalchemy.exc import ArgumentError

from meho_backplane.db.models import Target as TargetORM
from meho_backplane.input_refusal import FixedMessageError
from meho_backplane.settings import get_settings

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncSession

    from meho_backplane.settings import Settings

__all__ = [
    "HIGH_RISK_DESCRIPTION",
    "HIGH_RISK_SOURCE_DESCRIPTION",
    "MARK_KEYS",
    "SOURCE_ADMIN",
    "SOURCE_MEHO",
    "HighRiskSource",
    "MehoOwnReason",
    "agent_sees_mark",
    "drop_lowering_if_moved",
    "high_risk_view",
    "is_high_risk",
    "is_keycloak_target",
    "is_lowered",
    "lowering_address",
    "mark_after_write",
    "mark_meho_own",
    "meho_own_reason",
    "normalise_address",
    "read_settings",
    "refuse_mark_keys",
]

HighRiskSource = Literal["meho", "admin"]
MehoOwnReason = Literal["secret_store", "login_system", "database"]

SOURCE_MEHO: Final[HighRiskSource] = "meho"
SOURCE_ADMIN: Final[HighRiskSource] = "admin"

#: The first sentence of the field ``high_risk`` in the REST schema and in
#: ``list_targets``. Both places start with this one sentence.
HIGH_RISK_DESCRIPTION: Final = (
    "True when the target is high risk: it has the mark, or MEHO counts it as high risk by default."
)

#: The text of the field ``high_risk_source`` in the REST schema and in
#: ``list_targets``. Both places use this one text.
HIGH_RISK_SOURCE_DESCRIPTION: Final = (
    "Who set the high risk mark: `meho` or `admin`. `meho` means that MEHO set "
    "the mark itself or applied a high-risk default: for one of MEHO's own "
    "components, for a Keycloak target that no Platform Admin has lowered, or "
    "for a target of a kind that MEHO counts as high risk while it cannot read "
    "its own settings. null when there is no mark."
)

#: The names a target change may not set: not as fields, and not as keys of
#: ``extras`` or ``extras_changes``.
MARK_KEYS: Final = frozenset({"high_risk", "high_risk_source"})

_VAULT_PRODUCT: Final = "vault"
_KEYCLOAK_PRODUCT: Final = "keycloak"
_POSTGRES_PRODUCT: Final = "postgres"
_ADDRESS_FIELDS: Final = ("host", "fqdn", "tls_server_name")
_COPY_FIELDS: Final = ("host", "fqdn")
#: The fields whose change takes a lowering away, with ``extras.scheme``.
_LOWERING_FIELDS: Final = ("product", "host", "port", "fqdn", "tls_server_name")
_OWN_PRODUCTS: Final = (_VAULT_PRODUCT, _KEYCLOAK_PRODUCT, _POSTGRES_PRODUCT)
_DATABASE_HOST_KEYS: Final = frozenset({"host", "hostaddr"})


def refuse_mark_keys[T](value: T, field: str) -> T:
    """Return *value*, or raise ``ValueError`` when it is a map that names a mark key."""
    if isinstance(value, dict):
        named = sorted(MARK_KEYS.intersection(value))
        if named:
            raise FixedMessageError(
                f"{field} may not hold the key {named[0]!r}: the high risk mark is "
                "not set or taken off by a target change; nothing was changed"
            )
    return value


def normalise_address(value: str | None) -> str | None:
    """Return *value* as an address to compare, or ``None`` when it holds none.

    Lower case, no trailing dot, no port, no ``[]`` around an IPv6 address.
    A URL gives its host.
    """
    if not isinstance(value, str):
        return None
    text = value.strip()
    if "://" in text:
        try:
            host = urlsplit(text).hostname
        except ValueError:
            return None
    elif text.startswith("["):
        host = text[1 : text.find("]")] if "]" in text else text[1:]
    elif text.count(":") == 1:
        host = text.split(":", 1)[0]
    else:
        host = text
    host = (host or "").strip().lower().rstrip(".")
    return host or None


def read_settings() -> Settings | None:
    """MEHO's settings, or ``None`` when they cannot be read."""
    try:
        return get_settings()
    except Exception:
        return None


def _addresses(target: Any, fields: tuple[str, ...]) -> set[str]:
    found = {normalise_address(getattr(target, name, None)) for name in fields}
    return {address for address in found if address is not None}


def _url_hosts(*urls: object) -> set[str]:
    found = {normalise_address(str(url)) for url in urls if url}
    return {address for address in found if address is not None}


def _sqlalchemy_hosts(text: str) -> list[str]:
    """The host and the ``host`` and ``hostaddr`` query values, as SQLAlchemy reads them.

    Empty when SQLAlchemy cannot read the address.
    """
    try:
        url = make_url(text)
    except (ArgumentError, ValueError):
        return []
    items = [url.host or ""]
    for key in _DATABASE_HOST_KEYS:
        value = url.query.get(key)
        values = (value,) if isinstance(value, str) else value or ()
        for one in values:
            items.extend(one.split(","))
    return items


def _database_hosts(url: object) -> set[str]:
    """Every host of a database address.

    The hosts of a host list (``@db1:5432,db2:5432/meho``) and every value
    of a ``host`` or ``hostaddr`` query parameter, one or more times, also
    as a comma list. A socket path (it starts with ``/``) is no host. The
    hosts that SQLAlchemy reads from the address count too.
    """
    text = str(url or "").strip()
    items = _sqlalchemy_hosts(text)
    try:
        parts = urlsplit(text)
    except ValueError:
        parts = None
    if parts is not None:
        items.extend(parts.netloc.rpartition("@")[2].split(","))
        for key, value in parse_qsl(parts.query):
            if key.lower() in _DATABASE_HOST_KEYS:
                items.extend(value.split(","))
    found = {normalise_address(unquote(item)) for item in items}
    return {address for address in found if address is not None and not address.startswith("/")}


def _product_name(product: object) -> str:
    return product.strip().lower() if isinstance(product, str) else ""


def _product(target: Any) -> str:
    return _product_name(getattr(target, "product", None))


def is_keycloak_target(target: Any) -> bool:
    """Whether the product of *target* is Keycloak, as the high-risk default reads it."""
    return _product(target) == _KEYCLOAK_PRODUCT


def meho_own_reason(target: Any, settings: Settings | None) -> MehoOwnReason | None:
    """Why *target* is one of MEHO's own components; ``None`` when it is not.

    *target* is a target row or a target model. *settings* is ``None`` when
    MEHO cannot read its settings: then every Keycloak target counts as
    MEHO's own login system, and every ``postgres`` target as MEHO's own
    database (fail closed).
    """
    product = _product(target)
    if product == _VAULT_PRODUCT:
        return "secret_store"
    if product == _KEYCLOAK_PRODUCT:
        if settings is None:
            return "login_system"
        own = _url_hosts(
            settings.keycloak_issuer_url,
            settings.keycloak_admin_url,
            settings.keycloak_discovery_url,
        )
        return "login_system" if _addresses(target, _ADDRESS_FIELDS) & own else None
    if product == _POSTGRES_PRODUCT:
        if settings is None:
            return "database"
        own = _database_hosts(settings.database_url)
        return "database" if _addresses(target, _ADDRESS_FIELDS) & own else None
    return None


def agent_sees_mark() -> bool:
    """The state of the switch ``AGENT_TARGET_HIGH_RISK`` (off when unreadable)."""
    settings = read_settings()
    return bool(settings is not None and settings.agent_target_high_risk)


def is_lowered(target: Any) -> bool:
    """Whether a Platform Admin lowered *target*: ``high_risk`` no, source ``admin``."""
    return not getattr(target, "high_risk", False) and (
        getattr(target, "high_risk_source", None) == SOURCE_ADMIN
    )


def _meho_default(target: Any) -> bool:
    """Whether MEHO counts *target* as high risk without a stored mark.

    MEHO's own component now, or a Keycloak target that is not lowered.
    """
    if meho_own_reason(target, read_settings()) is not None:
        return True
    return _product(target) == _KEYCLOAK_PRODUCT and not is_lowered(target)


def is_high_risk(target: Any) -> bool:
    """Whether *target* is high risk: the stored mark, or MEHO's default (:func:`_meho_default`)."""
    return bool(getattr(target, "high_risk", False)) or _meho_default(target)


def high_risk_view(target: Any) -> tuple[bool, HighRiskSource | None]:
    """The mark a read shows: :func:`is_high_risk`, and who set it.

    A target that is high risk by MEHO's default, with no stored mark, shows
    the source ``meho``.
    """
    if getattr(target, "high_risk", False):
        return True, getattr(target, "high_risk_source", None)
    if _meho_default(target):
        return True, SOURCE_MEHO
    return False, None


def lowering_address(target: Any) -> tuple[object, ...]:
    """The values whose change takes a lowering of *target* away.

    The product, ``host``, ``port``, ``fqdn``, ``tls_server_name`` and
    ``extras.scheme``, as stored. The scheme is kept as JSON text, so a key
    that is added or removed and a value of another JSON type count as a
    change (``"scheme": null`` is not the same as no ``scheme``).
    """
    extras = getattr(target, "extras", None)
    scheme = (
        json.dumps(extras["scheme"], sort_keys=True)
        if isinstance(extras, dict) and "scheme" in extras
        else None
    )
    return (*(getattr(target, name, None) for name in _LOWERING_FIELDS), scheme)


def drop_lowering_if_moved(row: TargetORM, before: tuple[object, ...]) -> None:
    """Take the lowering of a Keycloak *row* away when its address changed.

    *before* is :func:`lowering_address` before the change. Only a row whose
    product is ``keycloak`` before or after the change loses its lowering:
    the row has no stored mark after this, so it is high risk again by
    MEHO's default. A row of another product keeps its stored pair.
    """
    if not is_lowered(row) or lowering_address(row) == before:
        return
    if _KEYCLOAK_PRODUCT in (_product(row), _product_name(before[0])):
        row.high_risk_source = None


def _stored_reason(target: Any, settings: Settings | None) -> MehoOwnReason | None:
    """:func:`meho_own_reason` for a mark that is stored, so never a guess.

    A fail-closed answer is not stored: a stored ``meho`` mark never goes
    away, and :func:`is_high_risk` gives the fail-closed answer by itself.
    """
    if settings is None and _product(target) != _VAULT_PRODUCT:
        return None
    return meho_own_reason(target, settings)


async def _marked_peer_at_same_address(session: AsyncSession, row: TargetORM) -> bool:
    """Whether a high-risk target of *row*'s tenant has *row*'s ``host`` or ``fqdn``.

    A peer counts with its stored mark, or when it is MEHO's own component
    now (:func:`_stored_reason`), so an older row without a stored mark
    counts too.
    """
    addresses = _addresses(row, _COPY_FIELDS)
    if not addresses:
        return False
    result = await session.execute(
        select(
            TargetORM.product,
            TargetORM.host,
            TargetORM.fqdn,
            TargetORM.tls_server_name,
            TargetORM.high_risk,
        ).where(
            TargetORM.tenant_id == row.tenant_id,
            TargetORM.deleted_at.is_(None),
            TargetORM.id != row.id,
            or_(
                TargetORM.high_risk.is_(True),
                *(func.lower(TargetORM.product).contains(name) for name in _OWN_PRODUCTS),
            ),
        )
    )
    settings = read_settings()
    return any(
        _addresses(peer, _COPY_FIELDS) & addresses
        and (peer.high_risk or _stored_reason(peer, settings) is not None)
        for peer in result.all()
    )


def mark_meho_own(row: TargetORM) -> None:
    """Store the ``meho`` mark on *row* when it is MEHO's own component now.

    The change path runs it before and after the change, so a row from
    before the mark existed keeps its mark when its address changes.
    """
    if row.high_risk_source != SOURCE_MEHO and _stored_reason(row, read_settings()) is not None:
        row.high_risk = True
        row.high_risk_source = SOURCE_MEHO


def _keycloak_lowered(row: TargetORM) -> bool:
    """Whether *row* is a Keycloak target that a Platform Admin lowered.

    The change path takes the lowering away first when the address moved
    (:func:`drop_lowering_if_moved`), so a row that is still lowered here
    kept its address, and a marked peer does not take its lowering away.
    """
    return _product(row) == _KEYCLOAK_PRODUCT and is_lowered(row)


async def mark_after_write(session: AsyncSession, row: TargetORM) -> None:
    """Add the mark to *row* after it was registered or changed. Never clear it.

    MEHO's own component gets the source ``meho``, also over an ``admin``
    mark (:func:`mark_meho_own`). Otherwise a target at the same ``host`` or
    ``fqdn`` as a high-risk target of the same tenant gets the source
    ``admin`` (:func:`_marked_peer_at_same_address`), but not a lowered
    Keycloak target (:func:`_keycloak_lowered`).
    """
    mark_meho_own(row)
    if row.high_risk or _keycloak_lowered(row):
        return
    if await _marked_peer_at_same_address(session, row):
        row.high_risk = True
        row.high_risk_source = SOURCE_ADMIN
