# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Op classes a connector declares for its own operations.

The broadcast classifier (:func:`meho_backplane.broadcast.events.classify_op`)
decides how much of a call MEHO shows on the feed, in the approval queue,
in the preview, in the audit row and in the flight recorder. Most
operations get their class from a pattern rule on the op id. The
operations that need an exact class, for example a write whose request
carries a secret, declare it here.

A connector declares the classes in one module of its own package,
``connectors/<name>/op_classes.py``, and imports that module from its
``__init__.py``. So the classes are known as soon as the connector
package is imported, which the server does for every connector at
start. No core file lists another connector's op ids.

This module imports nothing from MEHO, so a connector and the classifier
can both import it without a cycle.

Example::

    from meho_backplane.op_classes import declare_op_classes

    declare_op_classes(
        credential_write=("example.user.set_password",),
        write=("example.cache.flush",),
    )

A package that ingests a vendor API file names its connector for the
generic operations (op ids such as ``POST:/v1/users``). The mark then holds
for that connector only, and the names of path parameters do not matter
(``{id}`` matches ``{clusterId}``)::

    declare_op_classes(
        credential_write=("POST:/v1/users", "PATCH:/v1/clusters/{id}"),
        product="example",
        impl_id="example-rest",
    )
    declare_per_call_approval(("POST:/v1/users",), product="example", impl_id="example-rest")
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Mapping
from typing import Any, Final

__all__ = [
    "CONNECTOR_OP_CLASSES",
    "CREDENTIAL_CHANGE_OP_CLASSES",
    "CREDENTIAL_OP_CLASSES",
    "DECLARABLE_OP_CLASSES",
    "GENERIC_OP_METHODS",
    "SECRET_REQUEST_OP_CLASSES",
    "call_always_waits",
    "card_reads_no_secret_ref",
    "connector_op_class_marks",
    "declare_card_reads_no_secret_ref",
    "declare_credential_capable",
    "declare_credential_capable_match",
    "declare_credential_check",
    "declare_hidden_stored_map_values",
    "declare_hidden_stored_param",
    "declare_no_secret_value",
    "declare_op_classes",
    "declare_per_call_approval",
    "declare_root_shell",
    "declare_safe_writes",
    "declare_secret_ref_params",
    "declare_wait_when_set",
    "declared_connector_op_class",
    "declared_op_class",
    "declared_op_ids",
    "generic_op_key",
    "has_param_rule",
    "hidden_stored_map_values",
    "hidden_stored_param",
    "hidden_stored_param_refusal",
    "is_credential_capable",
    "is_generic_op_id",
    "is_root_shell",
    "is_safe_write",
    "needs_per_call_approval",
    "params_make_credential_call",
    "returns_no_secret_value",
    "secret_ref_params",
    "sets_one_of",
    "sets_secret_ref",
    "unscoped_generic_marks",
    "waits_when_set",
]

#: The classes a connector may declare. ``credential_read``: the answer
#: holds a secret. ``credential_mint``: the operation makes a new credential,
#: and the answer holds it. ``credential_write``: the operation writes a
#: credential: it sets, changes or stores a password, key, token or
#: certificate, in MEHO or in the target. ``credential_use``: the request
#: carries a secret, or MEHO sends a stored secret to the target, but the
#: operation writes and makes no credential, for example a read inside a VM
#: guest that logs in with the stored guest password. ``write``: the
#: operation changes the target, but its op id does not end in a write word
#: the pattern rules know.
DECLARABLE_OP_CLASSES: Final[frozenset[str]] = frozenset(
    {"credential_read", "credential_mint", "credential_write", "credential_use", "write"}
)

#: The classes of an operation that reads, writes, makes or uses a
#: credential. MEHO keeps the body of such a call out of the broadcast, the
#: flight recorder and the approval preview, and no standing grant, agent
#: grant or run approval covers the call.
CREDENTIAL_OP_CLASSES: Final[frozenset[str]] = frozenset(
    {"credential_read", "credential_mint", "credential_write", "credential_use"}
)

#: The classes of an operation that writes or makes a credential.
CREDENTIAL_CHANGE_OP_CLASSES: Final[frozenset[str]] = frozenset(
    {"credential_mint", "credential_write"}
)

#: The classes of an operation whose request carries a secret. A waiting
#: call of such an operation keeps its params, and the params of a
#: multi-step operation it is a step of, only in the one-time store.
SECRET_REQUEST_OP_CLASSES: Final[frozenset[str]] = frozenset({"credential_write", "credential_use"})

#: The classes a package may declare for a generic operation of one
#: connector: the classes a connector's ingest floor may set, because MEHO
#: stores them on the rows of that connector.
CONNECTOR_OP_CLASSES: Final[frozenset[str]] = CREDENTIAL_CHANGE_OP_CLASSES | {
    "credential_read",
    "write",
}

#: An op id that starts with an HTTP method and ``:`` names a generic
#: (ingested) operation, for example ``POST:/v1/users``.
_GENERIC_OP_ID: Final[re.Pattern[str]] = re.compile(r"^[A-Z]+:/")
#: The HTTP methods the OpenAPI importer makes operations for. A mark for
#: one connector must start with one of them.
GENERIC_OP_METHODS: Final[frozenset[str]] = frozenset(
    {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE"}
)
#: A path parameter: an optional leading operator (the same ones as
#: :mod:`meho_backplane.operations._rfc6570`, kept only when a name follows
#: it) and the name.
_PATH_PARAM: Final[re.Pattern[str]] = re.compile(r"\{([+#./;?&](?=[^{}]))?[^{}]*\}")

_DECLARED: dict[str, str] = {}
_SAFE_WRITES: set[str] = set()
_ROOT_SHELL: set[str] = set()
_PER_CALL_APPROVAL: set[str] = set()
_NO_SECRET_VALUE: set[str] = set()
_WAIT_WHEN_SET: dict[str, frozenset[str]] = {}
_SECRET_REF_PARAMS: dict[str, frozenset[str]] = {}
_CARD_READS_NO_SECRET_REF: set[str] = set()
_CREDENTIAL_CAPABLE: set[str] = set()
_CREDENTIAL_CAPABLE_MATCHES: list[Callable[[str], bool]] = []
_CREDENTIAL_CHECKS: dict[str, Callable[[Mapping[str, Any]], bool]] = {}
#: ``op_id`` -> (param name, check, refusal text or ``None``).
_HIDDEN_STORED_PARAMS: dict[str, tuple[str, Callable[[Mapping[str, Any]], bool], str | None]] = {}
_HIDDEN_STORED_MAP_VALUES: dict[str, str] = {}
#: (product, impl_id, generic op key) -> class, and the per-call marks with
#: the same key. A mark here holds for that one connector.
_CONNECTOR_DECLARED: dict[tuple[str, str, str], str] = {}
_CONNECTOR_PER_CALL: set[tuple[str, str, str]] = set()
#: Generic op ids declared without a connector: they hold for every
#: connector, and MEHO logs a warning for each at start.
_UNSCOPED_GENERIC: set[str] = set()


def is_generic_op_id(op_id: str) -> bool:
    """Return ``True`` when *op_id* names a generic operation (``POST:/v1/users``)."""
    return _GENERIC_OP_ID.match(op_id) is not None


def generic_op_key(op_id: str) -> str:
    """Return *op_id* with the names of its path parameters taken out.

    ``PATCH:/v1/clusters/{clusterId}`` and ``PATCH:/v1/clusters/{id}`` both
    give ``PATCH:/v1/clusters/{}``. An operator before the name stays,
    because it changes how MEHO sends the value: ``GET:/files/{+path}``
    gives ``GET:/files/{+}``, not ``GET:/files/{}``.
    """
    return _PATH_PARAM.sub(lambda match: "{" + (match.group(1) or "") + "}", op_id)


def _connector_key(product: str | None, impl_id: str | None) -> tuple[str, str] | None:
    """Check the connector arguments of a mark; ``None`` when none is given."""
    if product is None and impl_id is None:
        return None
    if not product or not impl_id:
        raise ValueError("a mark for one connector needs both product and impl_id")
    return product, impl_id


def _check_generic(op_ids: Iterable[str]) -> tuple[str, ...]:
    op_ids = tuple(op_ids)
    for op_id in op_ids:
        if not is_generic_op_id(op_id):
            raise ValueError(
                f"op id {op_id!r} is not a generic operation; a mark for one connector "
                "takes only ids such as 'POST:/v1/users'"
            )
        method = op_id.split(":", 1)[0]
        if method not in GENERIC_OP_METHODS:
            raise ValueError(
                f"op id {op_id!r} starts with {method!r}, which is not an HTTP method "
                f"MEHO imports; use one of: {', '.join(sorted(GENERIC_OP_METHODS))}"
            )
    return op_ids


def _note_unscoped(op_ids: Iterable[str]) -> None:
    _UNSCOPED_GENERIC.update(op_id for op_id in op_ids if is_generic_op_id(op_id))


def declare_op_classes(
    *,
    credential_read: Iterable[str] = (),
    credential_mint: Iterable[str] = (),
    credential_write: Iterable[str] = (),
    credential_use: Iterable[str] = (),
    write: Iterable[str] = (),
    product: str | None = None,
    impl_id: str | None = None,
) -> None:
    """Declare the class of the given op ids.

    Safe to call twice with the same ids and classes, so a re-import of
    the connector module changes nothing. Raises :exc:`ValueError` when an
    op id already has a different class: two declarations for one op id
    must not disagree.

    With *product* and *impl_id*, the ids are generic op ids of that one
    connector (:func:`declared_connector_op_class`). MEHO stores the class
    on the operation rows of that connector, at ingest and at start, and no
    other connector gets it. Only the classes of
    :data:`CONNECTOR_OP_CLASSES` are allowed there.

    A generic op id declared without a connector holds for every connector
    that has an operation with that exact id, and MEHO logs a warning for
    it at start.
    """
    connector = _connector_key(product, impl_id)
    if connector is not None:
        _declare_connector_classes(
            connector,
            (
                ("credential_read", credential_read),
                ("credential_mint", credential_mint),
                ("credential_write", credential_write),
                ("credential_use", credential_use),
                ("write", write),
            ),
        )
        return
    for op_class, op_ids in (
        ("credential_read", credential_read),
        ("credential_mint", credential_mint),
        ("credential_write", credential_write),
        ("credential_use", credential_use),
        ("write", write),
    ):
        for op_id in op_ids:
            known = _DECLARED.get(op_id)
            if known is not None and known != op_class:
                raise ValueError(
                    f"op id {op_id!r} is already declared as {known!r}; "
                    f"cannot redeclare it as {op_class!r}"
                )
            _DECLARED[op_id] = op_class
            _note_unscoped((op_id,))


def _declare_connector_classes(
    connector: tuple[str, str], entries: Iterable[tuple[str, Iterable[str]]]
) -> None:
    for op_class, op_ids in entries:
        op_ids = _check_generic(op_ids)
        if op_ids and op_class not in CONNECTOR_OP_CLASSES:
            raise ValueError(
                f"the class {op_class!r} cannot be declared for one connector; "
                f"allowed: {', '.join(sorted(CONNECTOR_OP_CLASSES))}"
            )
        for op_id in op_ids:
            key = (*connector, generic_op_key(op_id))
            known = _CONNECTOR_DECLARED.get(key)
            if known is not None and known != op_class:
                raise ValueError(
                    f"op id {op_id!r} of {connector[1]!r} is already declared as {known!r}; "
                    f"cannot redeclare it as {op_class!r}"
                )
            _CONNECTOR_DECLARED[key] = op_class


def declared_connector_op_class(product: str, impl_id: str, op_id: str) -> str | None:
    """Return the class a package declared for *op_id* of one connector, or ``None``."""
    return _CONNECTOR_DECLARED.get((product, impl_id, generic_op_key(op_id)))


def connector_op_class_marks() -> dict[tuple[str, str], dict[str, str]]:
    """Return every class declared for one connector: (product, impl_id) -> {op key: class}."""
    marks: dict[tuple[str, str], dict[str, str]] = {}
    for (product, impl_id, key), op_class in _CONNECTOR_DECLARED.items():
        marks.setdefault((product, impl_id), {})[key] = op_class
    return marks


def unscoped_generic_marks() -> tuple[str, ...]:
    """Return the generic op ids that a package marked without naming its connector."""
    return tuple(sorted(_UNSCOPED_GENERIC))


def declared_op_class(op_id: str) -> str | None:
    """Return the declared class of *op_id*, or ``None`` when none was declared."""
    return _DECLARED.get(op_id)


def declare_safe_writes(op_ids: Iterable[str]) -> None:
    """Mark *op_ids* as ``safe`` writes: they need no approval, but they change things.

    Only a connector that registers such a write calls this, for example the
    GitHub ticket writes (``docs/decisions/2026-11-02-github-ticket-writes-are-safe.md``).
    A health check never runs a safe write, and a satellite runner never takes
    one as a read. Safe to call twice with the same ids.
    """
    _SAFE_WRITES.update(op_ids)


def is_safe_write(op_id: str) -> bool:
    """Return ``True`` when a connector marked *op_id* with :func:`declare_safe_writes`."""
    return op_id in _SAFE_WRITES


def declare_root_shell(op_ids: Iterable[str]) -> None:
    """Mark *op_ids* as operations that run a command as root on the host.

    A connector calls this for each operation that changes a host by running
    a command or script as root, for example over SSH with ``sudo``. A run
    approval never covers such an operation: a person approves each call
    (``docs/codebase/run-approvals.md``). The mark is separate from the op
    class, because an op id has only one class. Safe to call twice with the
    same ids.
    """
    _ROOT_SHELL.update(op_ids)


def is_root_shell(op_id: str) -> bool:
    """Return ``True`` when a connector marked *op_id* with :func:`declare_root_shell`."""
    return op_id in _ROOT_SHELL


def declare_per_call_approval(
    op_ids: Iterable[str], *, product: str | None = None, impl_id: str | None = None
) -> None:
    """Mark *op_ids* as operations that a person approves call by call.

    With *product* and *impl_id*, the ids are generic op ids of that one
    connector, and the mark holds for that connector only. The names of
    path parameters do not matter. A generic op id marked without a
    connector holds for every connector, and MEHO logs a warning for it at
    start.

    Neither a standing grant nor a run approval covers such an operation:
    each call waits for its own approval. A connector calls this for an
    operation whose call gives rights, for example adding a member to a
    directory group. Safe to call twice with the same ids.

    A platform admin can turn approval off for such an operation, for the
    whole install or for one tenant's own copy. Each path needs a written
    reason; the REST API and the CLI also need a fresh sign-in. The edit is
    written to the audit log. After it, a person in the web console runs a
    ``caution`` operation at once, and a ``dangerous`` operation still waits
    because of its risk level. A standing grant or a run approval still does
    not cover the operation. MEHO refuses the edit for a destructive
    operation and for a change of rights. An operation that writes or makes
    a credential, for example ``harbor.robot.create`` or
    ``pfsense.openvpn.user.create``, keeps its approval: the edit does not
    end its wait.
    """
    connector = _connector_key(product, impl_id)
    if connector is not None:
        _CONNECTOR_PER_CALL.update(
            (*connector, generic_op_key(op_id)) for op_id in _check_generic(op_ids)
        )
        return
    op_ids = tuple(op_ids)
    _PER_CALL_APPROVAL.update(op_ids)
    _note_unscoped(op_ids)


def needs_per_call_approval(
    op_id: str, product: str | None = None, impl_id: str | None = None
) -> bool:
    """Return ``True`` when a connector marked *op_id* with :func:`declare_per_call_approval`.

    A mark for one connector counts for the connector named by *product*
    and *impl_id*. A reader that names no connector gets ``True`` when any
    connector marked the op id: not sure means the call waits.
    """
    if op_id in _PER_CALL_APPROVAL:
        return True
    if not _CONNECTOR_PER_CALL or not is_generic_op_id(op_id):
        return False
    key = generic_op_key(op_id)
    if product is None or impl_id is None:
        return any(marked[2] == key for marked in _CONNECTOR_PER_CALL)
    return (product, impl_id, key) in _CONNECTOR_PER_CALL


def declare_no_secret_value(op_ids: Iterable[str]) -> None:
    """Mark *op_ids* as credential reads whose answer holds no secret value.

    A ``credential_read`` operation is at least ``caution`` and waits for a
    person's approval (:mod:`meho_backplane.operations.credential_read`).
    A read in that class whose answer holds no secret value is the
    exception: for example one that returns only key names, or only "same"
    or "different". Its connector marks it here, in code. A spec import or
    a tenant override cannot set the mark.

    Mark only a read whose answer holds no secret value also when the call
    asks for ``reveal_secret``. Safe to call twice with the same ids.
    """
    _NO_SECRET_VALUE.update(op_ids)


def returns_no_secret_value(op_id: str) -> bool:
    """Return ``True`` when a connector marked *op_id* with :func:`declare_no_secret_value`."""
    return op_id in _NO_SECRET_VALUE


def declare_wait_when_set(op_id: str, param_names: Iterable[str]) -> None:
    """Mark params of *op_id* that make a call wait for a person when they are set.

    A call of *op_id* that sets one of *param_names* waits for a person's
    approval on every call: neither a standing grant nor a run approval
    covers it. A call without them keeps the rules of the operation. A
    param counts as set when its value is not ``None`` and not an empty
    map or list. Safe to call twice; the names add up.
    """
    _WAIT_WHEN_SET[op_id] = _WAIT_WHEN_SET.get(op_id, frozenset()) | frozenset(param_names)


def sets_one_of(params: object, names: Iterable[str]) -> bool:
    """True when *params* set one of *names* to a value that is not null, ``{}`` or ``[]``.

    Params that are not a map set nothing.
    """
    if not isinstance(params, Mapping):
        return False
    return any(params.get(name) is not None and params.get(name) not in ({}, []) for name in names)


def waits_when_set(op_id: str, params: Mapping[str, Any]) -> bool:
    """Return ``True`` when *params* set a param marked with :func:`declare_wait_when_set`."""
    return sets_one_of(params, _WAIT_WHEN_SET.get(op_id, ()))


def declare_secret_ref_params(op_id: str, param_names: Iterable[str]) -> None:
    """Mark params of *op_id* that name a secret in Vault for MEHO to read.

    The params also get the rule of :func:`declare_wait_when_set`: a call
    that sets one waits for a person, and no standing grant and no run
    approval covers it. On top, the approval card of such a call runs no
    preview, check or warning of the connector, so MEHO reads the named
    secret only in the call a person approved. Safe to call twice; the
    names add up.
    """
    names = frozenset(param_names)
    _SECRET_REF_PARAMS[op_id] = _SECRET_REF_PARAMS.get(op_id, frozenset()) | names
    declare_wait_when_set(op_id, names)


def sets_secret_ref(op_id: str, params: Mapping[str, Any]) -> bool:
    """Return ``True`` when *params* set a param marked with :func:`declare_secret_ref_params`."""
    return sets_one_of(params, _SECRET_REF_PARAMS.get(op_id, ()))


def declare_card_reads_no_secret_ref(op_ids: Iterable[str]) -> None:
    """Keep the card hooks of *op_ids* for a call that names its own secret.

    A connector declares this only when no preview, check or warning of
    the op reads the secret the call names: the hooks show the name, or
    read the target system, never the secret. The call still waits for a
    person on every call (:func:`declare_secret_ref_params`).
    """
    _CARD_READS_NO_SECRET_REF.update(op_ids)


def card_reads_no_secret_ref(op_id: str) -> bool:
    """True when *op_id* is declared with :func:`declare_card_reads_no_secret_ref`."""
    return op_id in _CARD_READS_NO_SECRET_REF


def secret_ref_params(op_id: str) -> frozenset[str]:
    """The params of *op_id* marked with :func:`declare_secret_ref_params`."""
    return _SECRET_REF_PARAMS.get(op_id, frozenset())


def declare_credential_capable(op_ids: Iterable[str]) -> None:
    """Mark *op_ids* as operations that can read, write or make a credential.

    For an operation whose call can do anything the caller asks, for
    example run a command in a container or send a raw write to a vendor
    API. The op class stays as it is, so the approval card and the
    broadcast still show the call. The credential rule holds for every
    call: a person approves each one, and no standing grant, no agent
    grant and no run approval covers it
    (:func:`~meho_backplane.operations.service_grants.credential_grant_reason`).
    Safe to call twice with the same ids.
    """
    _CREDENTIAL_CAPABLE.update(op_ids)


def declare_credential_capable_match(match: Callable[[str], bool]) -> None:
    """Mark every op id for which *match* returns ``True`` as credential capable.

    The same rule as :func:`declare_credential_capable`, for a family of op
    ids that a connector cannot list one by one, for example the operations
    an ingest makes from a vendor API file (``POST:/api/v1/...``). A match
    that raises counts as ``True``. Safe to call twice with the same
    function.
    """
    if match not in _CREDENTIAL_CAPABLE_MATCHES:
        _CREDENTIAL_CAPABLE_MATCHES.append(match)


def _matches_credential_capable(op_id: str) -> bool:
    for match in _CREDENTIAL_CAPABLE_MATCHES:
        try:
            if match(op_id):
                return True
        except Exception:
            return True
    return False


def is_credential_capable(op_id: str) -> bool:
    """Return ``True`` when a connector marked *op_id* as credential capable.

    By :func:`declare_credential_capable` or by a match of
    :func:`declare_credential_capable_match`.
    """
    return op_id in _CREDENTIAL_CAPABLE or _matches_credential_capable(op_id)


def declare_credential_check(op_id: str, check: Callable[[Mapping[str, Any]], bool]) -> None:
    """Register *check* to tell from the params whether a call of *op_id* handles a credential.

    *check* gets the params of one call and returns ``True`` when the call
    writes or makes a credential, for example a manifest that holds a
    Kubernetes Secret. Such a call waits for a person, and no standing
    grant, no agent grant and no run approval covers it. A call for which
    *check* returns ``False`` keeps the rules of the operation. A new
    check for the same op id replaces the old one.
    """
    _CREDENTIAL_CHECKS[op_id] = check


def params_make_credential_call(op_id: str, params: Mapping[str, Any]) -> bool:
    """Return ``True`` when the check of :func:`declare_credential_check` flags *params*.

    A check that raises counts as ``True``: a call MEHO cannot read waits.
    """
    check = _CREDENTIAL_CHECKS.get(op_id)
    if check is None:
        return False
    try:
        return bool(check(params))
    except Exception:
        return True


def has_param_rule(op_id: str) -> bool:
    """True when the values of a call of *op_id* can make it wait for a person.

    A param of :func:`declare_wait_when_set`, or a check of
    :func:`declare_credential_check`.
    """
    return op_id in _WAIT_WHEN_SET or op_id in _CREDENTIAL_CHECKS


def call_always_waits(op_id: str, params: Mapping[str, Any]) -> bool:
    """Return ``True`` when a call of *op_id* with *params* waits for a person every time.

    The call of an operation marked credential capable, a call whose params
    a credential check flags (:func:`params_make_credential_call`), and a
    call that sets a param of :func:`declare_wait_when_set`. A sensor never
    runs such a call: it runs with no person.
    """
    return (
        is_credential_capable(op_id)
        or params_make_credential_call(op_id, params)
        or waits_when_set(op_id, params)
    )


def declare_hidden_stored_param(
    op_id: str,
    name: str,
    check: Callable[[Mapping[str, Any]], bool],
    *,
    refusal: str | None = None,
) -> None:
    """Hide the param *name* of a stored request of *op_id* when *check* flags its params.

    A stored approval request keeps its params only until the run starts or
    the request ends without a run. Then MEHO replaces the value of *name*
    with a marker when *check* returns ``True`` for the params, the same way
    it replaces a secret-named value. For example the manifest of a
    ``k8s.apply`` that holds a Kubernetes Secret. A new entry for the same
    op id replaces the old one.

    *refusal* is the text of the answer when such a request cannot be kept
    because the install has no key for the encrypted hand-off
    (:func:`hidden_stored_param_refusal`).
    """
    _HIDDEN_STORED_PARAMS[op_id] = (name, check, refusal)


def hidden_stored_param_refusal(op_id: str, params: Mapping[str, Any]) -> str | None:
    """The refusal *op_id* declared for a request whose params are kept only in the hand-off.

    The text names what to set for the hand-off key. It answers every call of
    *op_id* that MEHO cannot keep for want of the key, whatever rule kept its
    params in the hand-off. ``None`` when *op_id* declared no refusal text, or
    when *params* has no such param.
    """
    entry = _HIDDEN_STORED_PARAMS.get(op_id)
    if entry is None or entry[2] is None or entry[0] not in params:
        return None
    return entry[2]


def hidden_stored_param(op_id: str, params: Mapping[str, Any]) -> str | None:
    """The param of *params* that :func:`declare_hidden_stored_param` hides, or ``None``.

    ``None`` when *op_id* has no entry, *params* has no such param, or the
    check returns ``False``. A check that raises hides the param.
    """
    entry = _HIDDEN_STORED_PARAMS.get(op_id)
    if entry is None or entry[0] not in params:
        return None
    name, check, _refusal = entry
    try:
        flagged = bool(check(params))
    except Exception:
        flagged = True
    return name if flagged else None


def declare_hidden_stored_map_values(op_id: str, name: str) -> None:
    """Hide each value of the map param *name* of a stored request of *op_id*.

    At the moments MEHO hides a secret-named value of a stored request (the
    run starts, or the request ends without a run), each value of the map
    *name* that is not ``null`` is replaced with the marker. The key names
    stay, and so does a ``null`` value. So a run again without params needs
    the params, as for a request with a hidden password. For example the
    ``extras_changes`` of ``targets.update``. A new entry for the same op id
    replaces the old one.
    """
    _HIDDEN_STORED_MAP_VALUES[op_id] = name


def hidden_stored_map_values(op_id: str) -> str | None:
    """The map param of *op_id* that :func:`declare_hidden_stored_map_values` names, or ``None``."""
    return _HIDDEN_STORED_MAP_VALUES.get(op_id)


def declared_op_ids(op_class: str) -> frozenset[str]:
    """Return every op id declared with *op_class*."""
    return frozenset(op_id for op_id, known in _DECLARED.items() if known == op_class)


def _reset_declared_op_classes_for_testing() -> None:
    """Forget every declaration. Test-only."""
    _DECLARED.clear()
    _SAFE_WRITES.clear()
    _ROOT_SHELL.clear()
    _PER_CALL_APPROVAL.clear()
    _NO_SECRET_VALUE.clear()
    _WAIT_WHEN_SET.clear()
    _SECRET_REF_PARAMS.clear()
    _CARD_READS_NO_SECRET_REF.clear()
    _CREDENTIAL_CAPABLE.clear()
    _CREDENTIAL_CAPABLE_MATCHES.clear()
    _CREDENTIAL_CHECKS.clear()
    _HIDDEN_STORED_PARAMS.clear()
    _HIDDEN_STORED_MAP_VALUES.clear()
    _CONNECTOR_DECLARED.clear()
    _CONNECTOR_PER_CALL.clear()
    _UNSCOPED_GENERIC.clear()
