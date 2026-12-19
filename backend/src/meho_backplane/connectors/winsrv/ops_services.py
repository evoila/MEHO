# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""winsrv service ops — reads (``list`` / ``get`` safe) + lifecycle writes.

``start`` is ``caution`` (a service-state change, satellite-executable only
through the Stage-3 composed write gate, per the Initiative #3259 satellite
table); ``stop`` and ``restart`` are ``dangerous`` by their declared facts, so
a satellite runner never runs them. ``start`` and ``restart`` can be undone.
``stop`` declares ``cannot_be_undone``: stopping the SSH service cuts MEHO's
own way into the host, and then MEHO cannot start it again. Windows services are driven by the
``Microsoft.PowerShell.Management`` cmdlets (``Get-Service`` /
``Start-Service`` / ``Stop-Service`` / ``Restart-Service``) over the shared
PowerShell-over-SSH transport.

PowerShell injection safety
---------------------------

The operator-supplied service ``name`` is interpolated only inside a
single-quoted PowerShell literal via
:func:`~meho_backplane.connectors._shared.pwsh.ps_single_quote` (embedded
``'`` doubled — complete escaping inside a single-quoted PowerShell string).
``Get-Service`` / ``Start-Service`` / ``Stop-Service`` / ``Restart-Service``
read ``-Name`` as a wildcard pattern, so every op that takes a name refuses
``*``, ``?``, ``[`` or ``]``: ``Stop-Service -Name '*'`` would stop every
service. The name must also be 1 to 256 characters, not blank, and free of
control, line-break and format characters. The schema and the handler both
check this, so a name that skipped the schema still sends nothing.
The transport is ``powershell -EncodedCommand`` (base64 UTF-16LE), so the
shell never parses the script — only the PowerShell parser does.

References
----------

* ``Get-Service`` / ``Start-Service`` / ``Stop-Service`` / ``Restart-Service``:
  https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.management/
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Mapping
from typing import TYPE_CHECKING, Any, Literal

from meho_backplane.connectors._shared.pwsh import ps_single_quote, pwsh_run
from meho_backplane.connectors.winsrv.ops import SSH_TRANSPORT_NOTE, WinsrvOp, normalise_json_rows
from meho_backplane.operations.attribute_rules import Credential
from meho_backplane.operations.effect_sentence import register_effect_sentence

if TYPE_CHECKING:
    from meho_backplane.auth.operator import Operator
    from meho_backplane.connectors.winsrv.connector import WinsrvConnector

__all__ = [
    "SERVICE_OPS",
    "winsrv_service_get",
    "winsrv_service_list",
    "winsrv_service_restart",
    "winsrv_service_start",
    "winsrv_service_stop",
]

# The Get-Service projection every read returns — the operator-relevant
# subset. Selected explicitly so the JSON shape stays stable and bounded.
_SERVICE_SELECT: str = "Name, DisplayName, Status, StartType"

#: Windows caps a service name at 256 characters.
_NAME_MAX_LEN: int = 256

#: What a service name must not hold: a wildcard character (``*`` ``?`` ``[``
#: ``]``), a control character (C0, DEL, C1), a line or paragraph separator,
#: or a common format character (soft hyphen, zero-width and direction marks,
#: byte-order mark). One character class, so the search takes linear time.
#: Shared by the parameter schema (``not``/``pattern``) and
#: :func:`_validate_service_name`, which also refuses every other format
#: character by its Unicode category.
_NAME_FORBIDDEN_PATTERN: str = (
    r"[*?\[\]\x00-\x1f\x7f-\x9f\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202e"
    r"\u2060-\u206f\ufeff\ufff9-\ufffb]"
)
_NAME_FORBIDDEN_RE: re.Pattern[str] = re.compile(_NAME_FORBIDDEN_PATTERN)

#: Unicode categories a service name must not hold: control, format, line
#: separator, paragraph separator.
_NAME_FORBIDDEN_CATEGORIES: frozenset[str] = frozenset({"Cc", "Cf", "Zl", "Zp"})

#: The error text names the rule, never the value.
_NAME_RULE: str = (
    f"service name must be one exact name of 1 to {_NAME_MAX_LEN} characters, not blank, "
    "with no wildcard characters (* ? [ ]) and no control, line-break or format characters"
)

#: The agent hint for ``name`` states the same rule as the schema.
_NAME_HINT: str = (
    f"Required. One exact service short name, at most {_NAME_MAX_LEN} characters; "
    "no * ? [ ] and no control or line-break characters. Use winsrv.service.list to find it."
)


def _validate_service_name(raw: Any) -> str:
    """Return *raw* if it is one exact service name, else raise :exc:`ValueError`.

    Every handler that takes a name calls this before it builds the script,
    so a refused name never reaches the host. Real names such as
    ``MSSQL$SQLEXPRESS`` pass: the name only ever sits inside a single-quoted
    PowerShell literal.
    """
    if (
        not isinstance(raw, str)
        or not 1 <= len(raw) <= _NAME_MAX_LEN
        or not raw.strip()
        or _NAME_FORBIDDEN_RE.search(raw) is not None
        or any(unicodedata.category(ch) in _NAME_FORBIDDEN_CATEGORIES for ch in raw)
    ):
        raise ValueError(_NAME_RULE)
    return raw


async def winsrv_service_list(
    connector: WinsrvConnector,
    target: Any,
    params: dict[str, Any],
    operator: Operator | None = None,
) -> dict[str, Any]:
    """Handler for ``winsrv.service.list`` — every service (list-shaped).

    Runs ``Get-Service`` and returns ``{rows, total}`` (each row carries
    ``Name`` / ``DisplayName`` / ``Status`` / ``StartType``). Read-only.
    The ``@{ rows; total }`` envelope keeps stdout JSON-shaped even on a
    host with no services (never an empty-stdout ``PwshRunError``).
    """
    del params  # declared empty in schema; intentionally ignored
    script = (
        "$ErrorActionPreference = 'Stop'; "
        f"$svc = @(Get-Service | Select-Object {_SERVICE_SELECT}); "
        "ConvertTo-Json -Depth 3 -InputObject @{ rows = $svc; total = $svc.Count }"
    )
    payload = await pwsh_run(connector, target, script, operator=operator)
    raw_rows = payload.get("rows") if isinstance(payload, dict) else payload
    rows = normalise_json_rows(raw_rows)
    return {"rows": rows, "total": len(rows)}


async def winsrv_service_get(
    connector: WinsrvConnector,
    target: Any,
    params: dict[str, Any],
    operator: Operator | None = None,
) -> dict[str, Any]:
    """Handler for ``winsrv.service.get`` — one service by name.

    Runs ``Get-Service -Name <name>`` and returns ``{rows, total}`` — a
    missing service is a terminating error under ``'Stop'`` (a real
    ``PwshRunError``), not a false-empty read. ``rows`` normally has one
    element.
    """
    name = _validate_service_name(params.get("name"))
    script = (
        "$ErrorActionPreference = 'Stop'; "
        f"$svc = @(Get-Service -Name {ps_single_quote(name)} "
        f"| Select-Object {_SERVICE_SELECT}); "
        "ConvertTo-Json -Depth 3 -InputObject @{ rows = $svc; total = $svc.Count }"
    )
    payload = await pwsh_run(connector, target, script, operator=operator)
    raw_rows = payload.get("rows") if isinstance(payload, dict) else payload
    rows = normalise_json_rows(raw_rows)
    return {"name": name, "rows": rows, "total": len(rows)}


async def _service_action(
    connector: WinsrvConnector,
    target: Any,
    name: Any,
    cmdlet: str,
    action: str,
    operator: Operator | None,
) -> dict[str, Any]:
    """Run a service lifecycle cmdlet and return the post-action status.

    ``cmdlet`` is ``Start-Service`` / ``Stop-Service`` / ``Restart-Service``.
    Under ``$ErrorActionPreference = 'Stop'`` a cmdlet failure (missing
    service, insufficient rights) terminates the pwsh process non-zero →
    :class:`~meho_backplane.connectors._shared.pwsh.PwshRunError`. On success
    the trailing ``Get-Service`` reads back the resulting ``Status``.
    """
    name = _validate_service_name(name)
    quoted = ps_single_quote(name)
    script = (
        "$ErrorActionPreference = 'Stop'; "
        f"{cmdlet} -Name {quoted}; "
        f"$svc = Get-Service -Name {quoted}; "
        "ConvertTo-Json -Compress -InputObject @{ "
        "ok = $true; name = $svc.Name; status = $svc.Status.ToString() }"
    )
    payload = await pwsh_run(connector, target, script, operator=operator)
    status = payload.get("status") if isinstance(payload, dict) else None
    return {"name": name, "action": action, "status": status, "op_class": "write"}


async def winsrv_service_start(
    connector: WinsrvConnector,
    target: Any,
    params: dict[str, Any],
    operator: Operator | None = None,
) -> dict[str, Any]:
    """Handler for ``winsrv.service.start`` (caution) — ``Start-Service``."""
    return await _service_action(
        connector, target, params.get("name"), "Start-Service", "start", operator
    )


async def winsrv_service_stop(
    connector: WinsrvConnector,
    target: Any,
    params: dict[str, Any],
    operator: Operator | None = None,
) -> dict[str, Any]:
    """Handler for ``winsrv.service.stop`` (dangerous) — ``Stop-Service``."""
    return await _service_action(
        connector, target, params.get("name"), "Stop-Service", "stop", operator
    )


async def winsrv_service_restart(
    connector: WinsrvConnector,
    target: Any,
    params: dict[str, Any],
    operator: Operator | None = None,
) -> dict[str, Any]:
    """Handler for ``winsrv.service.restart`` (dangerous) — ``Restart-Service``."""
    return await _service_action(
        connector, target, params.get("name"), "Restart-Service", "restart", operator
    )


#: One exact service, never a wildcard pattern (every op that takes a name).
_NAME_PROP: dict[str, Any] = {
    "type": "string",
    "minLength": 1,
    "maxLength": _NAME_MAX_LEN,
    "pattern": "\\S",
    "not": {"pattern": _NAME_FORBIDDEN_PATTERN},
    "description": (
        "The Windows service short name (the ``Name`` column, e.g. ``MSSQLSERVER``). "
        f"One exact name of at most {_NAME_MAX_LEN} characters: ``*``, ``?``, ``[``, ``]`` "
        "and control or line-break characters are refused."
    ),
}

_LIST_RESPONSE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "rows": {"type": "array", "items": {"type": "object"}},
        "total": {"type": "integer"},
    },
    "required": ["rows", "total"],
    "additionalProperties": True,
}

_ACTION_RESPONSE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "name": {"type": "string"},
        "action": {"type": "string"},
        "status": {"type": ["string", "null"]},
        "op_class": {"type": "string", "enum": ["write"]},
    },
    "required": ["name", "action", "op_class"],
    "additionalProperties": True,
}


def _action_op(
    op_id: str,
    handler_attr: str,
    verb: str,
    cmdlet: str,
    *,
    effect: Literal["read", "change"],
    deletes: bool,
    cannot_be_undone: bool,
    runs_caller_code: bool,
    turns_off_safeguard: bool,
    interrupts_service: bool,
    credential: Credential | None = None,
    caller_address: bool | None = None,
    changes_rights: bool | None = None,
    safety_level: Literal["caution", "dangerous", "destructive"],
    requires_approval: bool = False,
) -> WinsrvOp:
    """Build one service lifecycle op (start / stop / restart); its texts name its level."""
    # Only ``stop`` cannot be undone; ``start`` and ``restart`` keep their released texts.
    change = "a service-state change" if cannot_be_undone else "a recoverable service-state change"
    undo_text = "MEHO cannot always undo this change." if cannot_be_undone else "Recoverable;"
    return WinsrvOp(
        op_id=op_id,
        handler_attr=handler_attr,
        summary=f"{verb.capitalize()} a Windows service via ``{cmdlet}`` ({safety_level}).",
        description=(
            f"Runs ``{cmdlet} -Name <name>`` on the Windows Server host under "
            "``$ErrorActionPreference = 'Stop'`` and reads back the resulting "
            f"service status. safety_level={safety_level} ({change}; the production-path "
            "gate is policy territory keyed on this value)."
        ),
        parameter_schema={
            "type": "object",
            "properties": {"name": _NAME_PROP},
            "required": ["name"],
            "additionalProperties": False,
        },
        response_schema=_ACTION_RESPONSE_SCHEMA,
        group_key="services",
        tags=("write", "service", verb),
        safety_level=safety_level,
        requires_approval=requires_approval,
        effect=effect,
        deletes=deletes,
        cannot_be_undone=cannot_be_undone,
        runs_caller_code=runs_caller_code,
        turns_off_safeguard=turns_off_safeguard,
        interrupts_service=interrupts_service,
        credential=credential,
        changes_rights=changes_rights,
        caller_address=caller_address,
        llm_instructions={
            "when_to_use": (
                f"{verb.capitalize()} a named Windows service (e.g. restart "
                f"``MSSQLSERVER`` after a config change). {undo_text} "
                f"safety_level={safety_level}. " + SSH_TRANSPORT_NOTE
            ),
            "parameter_hints": {"name": _NAME_HINT},
            "output_shape": "{'name', 'action', 'status', 'op_class': 'write'}.",
        },
    )


SERVICE_OPS: tuple[WinsrvOp, ...] = (
    WinsrvOp(
        op_id="winsrv.service.list",
        handler_attr="winsrv_service_list",
        summary="List every Windows service via ``Get-Service`` (name/status/start-type).",
        description=(
            "Runs ``Get-Service`` and returns one row per service (Name, "
            "DisplayName, Status, StartType). Read-only; the right op when "
            "the agent needs the service inventory or doesn't yet know a "
            "service's exact short name."
        ),
        parameter_schema={"type": "object", "properties": {}, "additionalProperties": False},
        response_schema=_LIST_RESPONSE_SCHEMA,
        group_key="services",
        tags=("read-only", "service", "inventory"),
        safety_level="safe",
        requires_approval=False,
        effect="read",
        deletes=False,
        cannot_be_undone=False,
        runs_caller_code=False,
        turns_off_safeguard=False,
        interrupts_service=False,
        credential="none",
        changes_rights=False,
        caller_address=False,
        llm_instructions={
            "when_to_use": (
                "Call to enumerate Windows services or find a service's short "
                "name before a start/stop/restart. Read-only. " + SSH_TRANSPORT_NOTE
            ),
            "parameter_hints": {},
            "output_shape": ("{'rows': [{Name, DisplayName, Status, StartType}], 'total': <int>}."),
        },
    ),
    WinsrvOp(
        op_id="winsrv.service.get",
        handler_attr="winsrv_service_get",
        summary="Read one Windows service by name via ``Get-Service -Name``.",
        description=(
            "Runs ``Get-Service -Name <name>`` and returns the single "
            "matching service (Name, DisplayName, Status, StartType) as a "
            "``{rows, total}`` envelope. A missing service is a terminating "
            "error, not a false-empty read. Read-only."
        ),
        parameter_schema={
            "type": "object",
            "properties": {"name": _NAME_PROP},
            "required": ["name"],
            "additionalProperties": False,
        },
        response_schema={
            "type": "object",
            "properties": {
                "name": {"type": "string"},
                "rows": {"type": "array", "items": {"type": "object"}},
                "total": {"type": "integer"},
            },
            "required": ["name", "rows", "total"],
            "additionalProperties": True,
        },
        group_key="services",
        tags=("read-only", "service", "lookup"),
        safety_level="safe",
        requires_approval=False,
        effect="read",
        deletes=False,
        cannot_be_undone=False,
        runs_caller_code=False,
        turns_off_safeguard=False,
        interrupts_service=False,
        credential="none",
        changes_rights=False,
        caller_address=False,
        llm_instructions={
            "when_to_use": (
                "Call to read one named Windows service's current state "
                "(e.g. is ``MSSQLSERVER`` running?). Read-only. " + SSH_TRANSPORT_NOTE
            ),
            "parameter_hints": {"name": _NAME_HINT},
            "output_shape": "{'name', 'rows': [<service object>], 'total': <int>}.",
        },
    ),
    _action_op(
        "winsrv.service.start",
        "winsrv_service_start",
        "start",
        "Start-Service",
        effect="change",
        deletes=False,
        cannot_be_undone=False,
        runs_caller_code=False,
        turns_off_safeguard=False,
        interrupts_service=False,
        credential="none",
        changes_rights=False,
        caller_address=False,
        safety_level="caution",
    ),
    _action_op(
        "winsrv.service.stop",
        "winsrv_service_stop",
        "stop",
        "Stop-Service",
        effect="change",
        deletes=False,
        cannot_be_undone=True,
        runs_caller_code=False,
        turns_off_safeguard=True,
        interrupts_service=True,
        credential="none",
        changes_rights=False,
        caller_address=False,
        safety_level="dangerous",
        requires_approval=True,
    ),
    _action_op(
        "winsrv.service.restart",
        "winsrv_service_restart",
        "restart",
        "Restart-Service",
        effect="change",
        deletes=False,
        cannot_be_undone=False,
        runs_caller_code=False,
        turns_off_safeguard=False,
        interrupts_service=True,
        credential="none",
        changes_rights=False,
        caller_address=False,
        safety_level="dangerous",
    ),
)


def _service_stop_sentence(params: Mapping[str, Any]) -> str:
    name = ps_single_quote(str(params.get("name")))
    return (
        f"Runs Stop-Service -Name {name} on the Windows server, then reads the "
        "state of the service (Get-Service). MEHO cannot undo this change."
    )


register_effect_sentence("winsrv.service.stop", _service_stop_sentence)
