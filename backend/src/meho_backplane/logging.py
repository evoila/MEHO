# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Structured logging configuration for the backplane.

structlog is configured to emit one JSON object per log record to
stdout, where the kubernetes log collector picks it up via the standard
container-stdout pathway. Every record carries an ISO 8601 UTC
timestamp, a level, and the event name; the request-context middleware
binds ``request_id`` into structlog's contextvars so handlers downstream
of the middleware automatically include it without threading the value
through every call site.

Python's standard :mod:`logging` module is **bridged** into the same
JSON pipeline: records emitted by third-party libraries (uvicorn,
httpx, SQLAlchemy, hvac, kubernetes_asyncio, ...) are routed through a
:class:`structlog.stdlib.ProcessorFormatter` on the root handler, so
they land as the same one-JSON-line-per-record shape — level,
timestamp, contextvar-merged ``request_id`` (when in a request
context), and locals-stripped structured tracebacks. Nothing on the
backplane emits plain-text log lines any more.

httpx logs one line per request at INFO with the full URL and the reason
phrase of the status line. The URL can be a credential (a vCenter download
URL, a pre-signed URL, a token in the query), and the reason phrase is free
text of the vendor system. So :class:`_HttpxUrlFilter` cuts every URL in
that line down to its scheme and host, and puts the standard phrase of the
status code in place of the reason phrase, before the bridge writes it.

MEHO holds the logger of each HTTP client library, and every child
logger, at the level in :data:`_HTTP_STACK_LOGGERS`.
:func:`_bridge_stdlib_logging` sets these levels and puts
:class:`_HttpStackLevelFilter` on MEHO's handler. The filter drops every
record below the held level, also when a library changes the level of its
own logger after :func:`configure_logging` ran (the Anthropic SDK does this
at its first import when ``ANTHROPIC_LOG`` is set).

:func:`configure_logging` also sets a log record factory. For a record of a
listed logger below its held level, the factory keeps only a fixed text: no
arguments, no exception and no stack. MEHO also wraps ``Logger.makeRecord``
once, so such a record gets no field that the caller added with ``extra``.
So every handler in the process gets that text, not only MEHO's. Four kinds
of record that help an operator get their own fixed line instead
(:data:`_SAFE_LINES`), and MEHO's handler lets that line through.

The configuration is idempotent — calling :func:`configure_logging`
twice has the same effect as calling it once (the root handler is
replaced, not stacked). Tests that need a clean slate call it again
after rebinding stdout.
"""

from __future__ import annotations

import logging
import sys
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from http import HTTPStatus
from typing import Any, TextIO

import httpx
import structlog
from structlog.tracebacks import ExceptionDictTransformer

#: Name pinned on the root-logger handler this module installs so that a
#: repeated :func:`configure_logging` call replaces it in place instead
#: of stacking a second handler (which would double every stdlib log
#: line). Named rather than clearing all root handlers, so pytest's own
#: ``caplog`` handler survives a mid-test :func:`configure_logging` call.
_STDLIB_BRIDGE_HANDLER_NAME = "meho-stdlib-json-bridge"


#: Loggers of the HTTP client libraries and the level MEHO holds each of them,
#: and their child loggers, at. The filter on MEHO's handler drops every
#: record below that level.
_HTTP_STACK_LOGGERS: dict[str, int] = {
    "httpcore": logging.WARNING,
    "httpx2": logging.WARNING,
    "httpcore2": logging.WARNING,
    "anthropic": logging.WARNING,
    "openai": logging.WARNING,
    "h2": logging.WARNING,
    "hpack": logging.WARNING,
    "urllib3": logging.ERROR,
    "botocore": logging.ERROR,
    "aiohttp.client": logging.ERROR,
    "kubernetes_asyncio.client.rest": logging.WARNING,
    "google.auth.transport": logging.WARNING,
}


def _held_level(name: str) -> int | None:
    """Return the held level of a listed logger or of a child of one."""
    while True:
        held = _HTTP_STACK_LOGGERS.get(name)
        if held is not None:
            return held
        parent, dot, _ = name.rpartition(".")
        if not dot:
            return None
        name = parent


#: Attribute that marks a record made into one of the fixed lines of
#: :data:`_SAFE_LINES`.
_SAFE_EVENT_ATTR = "meho_safe_event"

#: Fixed text of every other record below the held level.
_WITHHELD_TEXT = "HTTP library log text withheld"

#: The kinds of record below the held level that MEHO writes as a fixed line.
#: The key is the logger name and the library's format text, both exact. The
#: value is the event name and the fixed text of MEHO's line.
_SAFE_LINES: dict[tuple[str, str], tuple[str, str]] = {
    (
        "urllib3.connection",
        "Certificate did not match expected hostname: %s. Certificate: %s",
    ): ("http_tls_name_mismatch", "The server's certificate does not match the host name."),
    (
        "urllib3.connectionpool",
        "Retrying (%r) after connection broken by '%r': %s",
    ): ("http_retry_after_broken_connection", "A connection broke; the call is retried."),
    (
        "botocore.credentials",
        "Refreshing temporary credentials failed during %s refresh period.",
    ): ("aws_credential_refresh_failed", "Refreshing AWS credentials failed."),
    (
        "botocore.tokens",
        "Refreshing token failed during the %s refresh period.",
    ): ("aws_token_refresh_failed", "Refreshing an AWS token failed."),
    (
        "botocore.tokens",
        "SSO token refresh attempt failed",
    ): ("aws_token_refresh_failed", "Refreshing an AWS token failed."),
}


def _hold_record(record: logging.LogRecord) -> None:
    """Cut a record of a listed logger below its held level down to fixed text."""
    if not isinstance(record.name, str):
        # ``logging.makeLogRecord`` makes an empty record and fills it later.
        return
    held = _held_level(record.name)
    if held is None or record.levelno >= held:
        return
    safe = _SAFE_LINES.get((record.name, record.msg)) if isinstance(record.msg, str) else None
    if safe is not None:
        record.msg = f"{safe[0]}: {record.name}: {safe[1]}"
        record.levelno = logging.WARNING
        record.levelname = logging.getLevelName(logging.WARNING)
        setattr(record, _SAFE_EVENT_ATTR, safe[0])
    else:
        record.msg = _WITHHELD_TEXT
    record.args = ()
    record.exc_info = None
    record.exc_text = None
    record.stack_info = None


_previous_record_factory: Callable[..., logging.LogRecord] | None = None


def _hold_record_factory(*args: Any, **kwargs: Any) -> logging.LogRecord:
    """Make the record with the earlier factory, then cut it down if it is held."""
    assert _previous_record_factory is not None
    record = _previous_record_factory(*args, **kwargs)
    _hold_record(record)
    return record


_previous_make_record: Callable[..., logging.LogRecord] | None = None


def _hold_make_record(
    self: logging.Logger,
    name: str,
    level: int,
    fn: str,
    lno: int,
    msg: object,
    args: Any,
    exc_info: Any,
    func: str | None = None,
    extra: Any = None,
    sinfo: str | None = None,
) -> logging.LogRecord:
    """Make the record without the caller's added fields if it is held.

    ``Logger.makeRecord`` adds the ``extra`` fields after the record factory
    ran, so the factory alone cannot cut them.
    """
    assert _previous_make_record is not None
    held = _held_level(name)
    if held is not None and level < held:
        extra = None
    return _previous_make_record(
        self, name, level, fn, lno, msg, args, exc_info, func, extra, sinfo
    )


def _install_record_factory() -> None:
    """Set :func:`_hold_record_factory` and :func:`_hold_make_record` once.

    Each keeps the one set before it and calls it.
    """
    global _previous_record_factory, _previous_make_record
    if logging.Logger.makeRecord is not _hold_make_record:
        if _previous_make_record is None:
            _previous_make_record = logging.Logger.makeRecord
        logging.Logger.makeRecord = _hold_make_record  # type: ignore[method-assign]
    current = logging.getLogRecordFactory()
    if current is _hold_record_factory:
        return
    if _previous_record_factory is None:
        _previous_record_factory = current
    logging.setLogRecordFactory(_hold_record_factory)


class _HttpStackLevelFilter(logging.Filter):
    """Drop a record of an HTTP library logger below its held level.

    Sits on MEHO's handler, so the hold does not depend on the level of the
    library's own logger, which the library can change at any time. A record
    that :func:`_hold_record` made into a fixed line of :data:`_SAFE_LINES`
    passes.
    """

    def filter(self, record: logging.LogRecord) -> bool:
        held = _held_level(record.name)
        return (
            held is None
            or record.levelno >= held
            or getattr(record, _SAFE_EVENT_ATTR, None) is not None
        )


class _HttpxUrlFilter(logging.Filter):
    """Keep only the scheme and the host of a URL in an httpx log record.

    httpx logs ``HTTP Request: GET <url> "HTTP/1.1 200 OK"`` at INFO with the
    full :class:`httpx.URL` as an argument. The path and the query of that
    URL can be a credential (CWE-532): a vCenter download URL holds the
    download session, a pre-signed URL holds its signature. The method, the
    host and the status code stay, so the line is still useful for triage.

    The reason phrase in that line is the text the vendor system sent in its
    status line. The filter puts the standard phrase of the status code from
    :class:`http.HTTPStatus` in its place, or an empty text for a code that
    has none.
    """

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.args, tuple) and any(isinstance(a, httpx.URL) for a in record.args):
            args = [
                f"{a.scheme}://{a.netloc.decode()}" if isinstance(a, httpx.URL) else a
                for a in record.args
            ]
            if record.msg == _HTTPX_REQUEST_LINE and len(args) == 5:
                args[4] = _standard_phrase(args[3])
            record.args = tuple(args)
        return True


#: The format of the request line httpx logs, with the reason phrase last.
_HTTPX_REQUEST_LINE = 'HTTP Request: %s %s "%s %d %s"'


def _standard_phrase(code: object) -> str:
    """Return the standard phrase of an HTTP status code, or ``""`` for none."""
    if not isinstance(code, int):
        return ""
    try:
        return HTTPStatus(code).phrase
    except ValueError:
        return ""


#: One instance, so a repeated :func:`configure_logging` call adds no second
#: filter (``Logger.addFilter`` skips a filter that is already installed).
_HTTPX_URL_FILTER = _HttpxUrlFilter()


class _LazyStdoutHandler(logging.StreamHandler[TextIO]):
    """A ``StreamHandler`` that resolves ``sys.stdout`` at emit time.

    The structlog side of this module writes through a no-argument
    :class:`structlog.PrintLoggerFactory`, which resolves ``sys.stdout``
    lazily per write specifically so pytest's ``capsys`` / ``capfd``
    stream swap (which closes its wrapper at teardown) cannot strand a
    cached, closed stream on a later test -- see the note on
    :class:`~structlog.PrintLoggerFactory` in :func:`configure_logging`.

    The stdlib bridge must honour the same contract. A plain
    ``StreamHandler(sys.stdout)`` captures the stream at construction, so
    a bridge handler built while ``capsys`` is active would write to a
    closed buffer once a later test emits a stdlib log
    (``ValueError: I/O operation on closed file``). Resolving
    ``sys.stdout`` per emit keeps production behaviour identical (the
    real process stdout is never rebound at runtime) while staying
    test-safe.
    """

    def __init__(self) -> None:
        super().__init__(stream=sys.stdout)

    @property
    def stream(self) -> TextIO:
        return sys.stdout

    @stream.setter
    def stream(self, value: TextIO) -> None:
        # ``StreamHandler.__init__`` assigns ``self.stream``; swallow the
        # pin so the lazy property above always wins and stdout is
        # resolved per emit rather than frozen at construction.
        pass


#: True while :func:`quiet_info_lines` is open in this task.
_QUIET_INFO: ContextVar[bool] = ContextVar("quiet_info_lines", default=False)


@contextmanager
def quiet_info_lines() -> Iterator[None]:
    """Drop the debug and info lines of this task while the block runs.

    For a run that asks the same question thousands of times, like the
    import card of a policy file: one line per question would flood the
    log. Warnings and errors still pass.
    """
    token = _QUIET_INFO.set(True)
    try:
        yield
    finally:
        _QUIET_INFO.reset(token)


def drop_quiet_info_lines(
    logger: Any, method_name: str, event_dict: structlog.typing.EventDict
) -> structlog.typing.EventDict:
    """Drop a debug or info line while :func:`quiet_info_lines` is open."""
    del logger
    if _QUIET_INFO.get() and method_name in ("debug", "info"):
        raise structlog.DropEvent
    return event_dict


def _shared_processors() -> list[structlog.typing.Processor]:
    """Processors run on both structlog-native and bridged stdlib records.

    Kept in one place so the two rendering paths stay in lock-step:
    structlog's own chain appends the exception renderer + JSON renderer
    to this list, and the stdlib bridge feeds it as the
    ``foreign_pre_chain`` of its :class:`ProcessorFormatter`. Ordering
    matters — ``merge_contextvars`` surfaces the middleware-bound
    ``request_id`` (correlation), ``add_log_level`` adds ``level``, and
    ``TimeStamper`` adds the ISO 8601 UTC ``timestamp``.
    """
    return [
        structlog.contextvars.merge_contextvars,
        structlog.processors.add_log_level,
        structlog.processors.TimeStamper(fmt="iso", utc=True),
    ]


def _bridge_stdlib_logging(level: int, shared: list[structlog.typing.Processor]) -> None:
    """Route standard-library ``logging`` records through the JSON chain.

    Installs a single root-logger handler whose
    :class:`structlog.stdlib.ProcessorFormatter` renders every foreign
    (non-structlog) record as one JSON line. The ``foreign_pre_chain``
    runs :func:`_shared_processors` so bridged records gain the same
    ``request_id`` / ``level`` / ``timestamp`` keys; the final
    ``processors`` chain strips exception frame-locals
    (``show_locals=False``) exactly as the structlog-native path does,
    so a stdlib ``logging.exception`` carrying a secret as a frame local
    cannot leak it (CWE-532) any more than a structlog one can.

    uvicorn ships its own :func:`logging.config.dictConfig` at server
    startup -- which runs *before* the FastAPI lifespan calls
    :func:`configure_logging` -- pinning stderr handlers on ``uvicorn`` /
    ``uvicorn.error`` and a stdout access handler on ``uvicorn.access``,
    all with ``propagate=False``. This function re-points those loggers
    at the JSON root handler. Access logs are **dropped, not bridged**:
    :class:`~meho_backplane.middleware.RequestContextMiddleware` already
    emits a ``request_completed`` / ``request_failed`` JSON line per
    request (carrying ``request_id``), so a bridged ``uvicorn.access``
    line would merely duplicate it.

    Known limitation: uvicorn's pre-lifespan startup banner
    ("Started server process", "Uvicorn running on ...") is emitted
    before this reconfiguration runs, so those few lines keep uvicorn's
    own plain format. Everything logged once the app is serving is JSON.
    """
    formatter = structlog.stdlib.ProcessorFormatter(
        foreign_pre_chain=shared,
        processors=[
            structlog.stdlib.ProcessorFormatter.remove_processors_meta,
            structlog.processors.ExceptionRenderer(ExceptionDictTransformer(show_locals=False)),
            structlog.processors.JSONRenderer(),
        ],
    )
    handler = _LazyStdoutHandler()
    handler.name = _STDLIB_BRIDGE_HANDLER_NAME
    handler.setFormatter(formatter)
    handler.addFilter(_HttpStackLevelFilter())

    root = logging.getLogger()
    for existing in [h for h in root.handlers if h.name == _STDLIB_BRIDGE_HANDLER_NAME]:
        root.removeHandler(existing)
    root.addHandler(handler)
    root.setLevel(level)
    logging.getLogger("httpx").addFilter(_HTTPX_URL_FILTER)
    for name, held in _HTTP_STACK_LOGGERS.items():
        logging.getLogger(name).setLevel(held)
    # The loggers of the fixed lines must make their WARNING records, so that
    # the record factory and the handler filter can judge them.
    for name, _ in _SAFE_LINES:
        if (_held_level(name) or logging.NOTSET) > logging.WARNING:
            logging.getLogger(name).setLevel(logging.WARNING)
    _install_record_factory()

    for name in ("uvicorn", "uvicorn.error"):
        bridged = logging.getLogger(name)
        bridged.handlers.clear()
        bridged.propagate = True
    access = logging.getLogger("uvicorn.access")
    access.handlers.clear()
    access.propagate = False


def configure_logging(level: int = logging.INFO) -> None:
    """Configure structlog for JSON output to stdout and bridge stdlib logs.

    Processor chain (order matters):

    0. :func:`drop_quiet_info_lines` — drops a debug or info line while
       :func:`quiet_info_lines` is open, before any work is done on it.
    1. ``merge_contextvars`` — surfaces values bound via
       :func:`structlog.contextvars.bind_contextvars` (the middleware
       binds ``request_id`` here).
    2. ``add_log_level`` — adds the ``level`` key.
    3. ``TimeStamper(fmt="iso", utc=True)`` — adds the ``timestamp``
       key in ISO 8601 UTC form.
    4. ``ExceptionRenderer(ExceptionDictTransformer(show_locals=False))``
       — the ``dict_tracebacks`` processor with frame-local rendering
       **disabled**. When an event includes ``exc_info`` (set by
       :meth:`structlog.stdlib.BoundLogger.exception`), it serialises the
       exception chain into a structured ``exception`` list. Must run
       before ``JSONRenderer``; otherwise the exception surfaces as the
       unhelpful ``"exc_info": true`` literal and the traceback is lost.
       The structured frames (file / line / function / exception type +
       message) stay — only the per-frame *locals* dict is dropped.

       ``show_locals`` defaults to ``True`` in structlog, which renders
       every frame's local variables into the log line. That is a
       credential-disclosure vector (CWE-532): any secret held as a frame
       local on a traceback is written to stdout verbatim. The
       motivating incident was a failed scheduled agent run logging the
       agent's ``client_credentials`` secret (held as
       ``agent_client_secret`` on the scheduler fire path). The secret is
       now additionally wrapped in :class:`~pydantic.SecretStr` at the
       source (defense in depth), but disabling ``show_locals`` closes
       the vector for *every* frame across the backplane — including
       frames that must hold a secret as a plain ``str`` (e.g. the httpx
       form-post in :mod:`meho_backplane.auth.agent_token`, where the raw
       value is unavoidable). Frame locals are convenient for triage but
       not worth a standing credential-leak surface; the structured
       traceback without locals remains sufficient for 5xx triage. The
       same renderer runs in the stdlib bridge's ``ProcessorFormatter``
       (see :func:`_bridge_stdlib_logging`), so a *stdlib* exception log
       is locals-stripped identically.
    5. ``JSONRenderer`` — final processor; serialises the event dict
       to a single JSON line.

    Items 1-3 live in :func:`_shared_processors` because the stdlib
    bridge reuses them as its ``foreign_pre_chain``; items 4-5 are
    appended here (and again, independently, inside the bridge's
    formatter) so both paths render exceptions and JSON identically.

    The logger factory writes to ``sys.stdout`` **lazily** via
    :class:`structlog.PrintLoggerFactory` constructed with no ``file``
    argument. The factory then resolves stdout per-write inside
    :meth:`structlog.PrintLogger.msg`, which calls :func:`print` with
    no ``file=`` keyword whenever ``self._file is sys.stdout`` (the
    structlog-module-level alias captured at structlog import time, i.e.
    the *original* process stdout). With the no-arg factory shape, every
    constructed ``PrintLogger`` defaults its ``_file`` attribute to that
    same alias, so :func:`print` in ``msg`` runs without a pinned
    ``file`` and Python writes to whatever ``sys.stdout`` currently
    points at when the log call fires.

    This matters specifically for pytest: pytest's ``capfd`` /
    ``capsys`` machinery swaps ``sys.stdout`` for a file-descriptor
    wrapper for the duration of a test, then closes that wrapper at
    teardown. The previously-eager ``PrintLoggerFactory(file=sys.stdout)``
    shape captured the wrapper at ``configure_logging()`` time (called
    from FastAPI lifespan startup), and ``cache_logger_on_first_use=True``
    kept the resulting factory + cached PrintLogger alive into later
    tests where the wrapped fd was already closed — yielding
    ``ValueError: I/O operation on closed file.`` from the next
    middleware-emitted log line. The lazy shape avoids the capture
    entirely; production behaviour is unchanged because the real
    process ``sys.stdout`` does not get rebound at runtime. The stdlib
    bridge's :class:`_LazyStdoutHandler` resolves stdout per emit for
    the same reason.

    The standard-library ``logging`` module is bridged into this same
    pipeline by :func:`_bridge_stdlib_logging`; see its docstring for
    the uvicorn access-log decision and the startup-banner limitation.

    Args:
        level: Minimum log level emitted. Defaults to ``INFO``;
            tests pin this explicitly so capture is deterministic.
    """
    shared = _shared_processors()
    structlog.configure(
        processors=[
            drop_quiet_info_lines,
            *shared,
            # ``dict_tracebacks`` with frame-local rendering disabled.
            # ``show_locals=True`` (the structlog default) writes every
            # frame's locals into the log line -- a credential-disclosure
            # vector (CWE-532) for any secret held as a frame local on a
            # traceback. See :func:`configure_logging`'s docstring.
            structlog.processors.ExceptionRenderer(ExceptionDictTransformer(show_locals=False)),
            structlog.processors.JSONRenderer(),
        ],
        wrapper_class=structlog.make_filtering_bound_logger(level),
        logger_factory=structlog.PrintLoggerFactory(),
        cache_logger_on_first_use=True,
    )
    _bridge_stdlib_logging(level, shared)
