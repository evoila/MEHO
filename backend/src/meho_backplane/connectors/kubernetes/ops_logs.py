# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""``k8s.logs`` op -- non-streaming pod log fetch with body-size cap.

The op is the v0.2 K8s connector's answer to ``kubectl logs <pod>``: a
single-response, chunked fetch backed by
:meth:`kubernetes_asyncio.client.CoreV1Api.read_namespaced_pod_log`.
Streaming (``kubectl logs -f``) is out of scope -- the connector
returns a flat dict the dispatcher wraps into one
:class:`~meho_backplane.connectors.schemas.OperationResult`. v0.2.next
adds the streaming transport once MCP's ``tools/call`` envelope grows a
streaming shape.

The handler resolves prefix-style pod names (the same shape G3.2-T3
will introduce on ``k8s.pod.info``) before issuing the log fetch. The
resolver currently does the dumb thing -- ``list_namespaced_pod`` +
client-side filter; the server-side field selector route lands when
G3.2-T3 ships its production-grade resolver.

Multi-container pods without ``--container`` short-circuit to a
structured error carrying the available container names so the caller
can retry with an explicit container. Single-container pods auto-pick
the only container. Init containers can be named too (for example to
read the logs of a failed migration step); they are listed in the error
but never auto-picked.

The 1MB body cap is applied client-side. The k8s API exposes
``limit_bytes`` for a server-side cap, but it keeps the *first* bytes
and terminates the response mid-line (the k8s docs explicitly say "may
return slightly more or slightly less than the specified limit"), and
this read wants the newest lines. So the handler reads the body as a
stream (:func:`~.ops_logs_window.open_pod_log`) and holds only its last
1 MiB and a few bytes in memory (:func:`collect_newest`): ``tail`` caps
lines, not bytes, and 5000 very long lines would otherwise all be held
at once. It then drops the leading lines that push the response past
1 MiB, at a line boundary. ``truncated_byte_count`` in extras records
how much was dropped so the operator can decide whether to retry with a
smaller ``--tail`` or a tighter ``--since``. A newest line that is
larger than 1 MiB by itself cannot be returned: the call fails with
:class:`NewestLogLineTooLargeError`.

Time windows (#5071): ``since_time`` / ``until_time`` read one window of
the log, oldest line first, so a caller can page through a log that is
longer than the 1 MiB cap. In this mode the handler asks Kubernetes for
``timestamps=true`` (every line starts with its RFC 3339 time), keeps
the *oldest* lines that fit in the cap, and reports ``next_since_time``
(the time of the first line that did not fit) so the next call can
start there with no repeat and no gap. ``kubernetes_asyncio`` 36 does not
expose the API's ``sinceTime`` query parameter on
``read_namespaced_pod_log``, so this mode calls the same ``/log`` path
through :meth:`ApiClient.call_api` and reads the body as a stream,
stopping once the page is full (see :mod:`.ops_logs_window`).

References
----------
* Parent task: G3.2-T5 (#325).
* Parent Initiative: G3.2 (#320), kubernetes-asyncio typed connector.
* k8s API: https://kubernetes.io/docs/reference/generated/kubernetes-api/v1.32/#read-log-pod-v1-core
* ``kubernetes_asyncio.CoreV1Api.read_namespaced_pod_log``:
  https://github.com/tomplus/kubernetes_asyncio/blob/master/kubernetes_asyncio/docs/CoreV1Api.md
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from kubernetes_asyncio import client

from meho_backplane.connectors.kubernetes.ops_logs_window import (
    RFC3339_PATTERN,
    LogLineTooLargeError,
    LogWindowError,
    WindowPage,
    open_pod_log,
    parse_rfc3339,
    read_pod_log_window,
    window_from_params,
    window_query,
)

if TYPE_CHECKING:
    from collections.abc import AsyncIterator

    from meho_backplane.auth.operator import Operator
    from meho_backplane.connectors.kubernetes.connector import KubernetesConnector
    from meho_backplane.connectors.kubernetes.kubeconfig import KubernetesTargetLike

__all__ = [
    "K8S_LOGS_LLM_INSTRUCTIONS",
    "K8S_LOGS_PARAMETER_SCHEMA",
    "K8S_LOGS_RESPONSE_SCHEMA",
    "MAX_BODY_BYTES",
    "MAX_STREAM_BYTES",
    "MAX_TAIL_LINES",
    "ContainerNotFoundError",
    "LogLineTooLargeError",
    "LogStreamTooLargeError",
    "LogWindowError",
    "MultiContainerAmbiguityError",
    "NewestLogLineTooLargeError",
    "NewestPage",
    "PodNotFoundError",
    "collect_newest",
    "k8s_logs",
    "parse_duration",
    "parse_rfc3339",
    "resolve_pod_and_container",
    "truncate_lines_to_byte_cap",
]

#: Hard cap on ``--tail``. The k8s API itself has no upper bound, but
#: 5000 lines is the operator-facing ergonomics cap -- above this the
#: caller almost certainly wants ``--since`` instead, and pulling more
#: than 5000 lines blows past the 1 MiB body cap for any non-trivial
#: log line length.
MAX_TAIL_LINES = 5000

#: 1 MiB serialised body cap. The dispatcher's default
#: :class:`~meho_backplane.operations.jsonflux_reducer.JsonFluxReducer`
#: materializes the returned ``lines`` collection into a
#: :class:`~meho_backplane.connectors.schemas.ResultHandle` once it
#: crosses the threshold; capping the body keeps reduction overhead
#: bounded and the payload below the audit row's display size. 1 MiB
#: matches the operator's typical
#: terminal scrollback and the MCP envelope's practical payload
#: ceiling (no hard limit, but >1 MB choices stall clients).
MAX_BODY_BYTES = 1024 * 1024


#: JSON Schema 2020-12 for ``k8s.logs`` ``params``. The dispatcher
#: validates against this before the handler runs; the handler then
#: only re-reads validated values.
K8S_LOGS_PARAMETER_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "pod_name": {
            "type": "string",
            "minLength": 1,
            "pattern": "\\S",
            "description": (
                "Pod name. Exact match or unique prefix; the handler "
                "resolves prefixes against the namespace's pod list. "
                "Ambiguous prefixes return a structured error listing "
                "the matching pods."
            ),
        },
        "namespace": {
            "type": "string",
            "minLength": 1,
            "pattern": "\\S",
            "description": "Namespace the pod lives in.",
        },
        "container": {
            "type": "string",
            "minLength": 1,
            "description": (
                "Container name within the pod. Required when the pod "
                "has more than one container; auto-selected when there "
                "is only one. An init container name is accepted too."
            ),
        },
        "tail": {
            "type": "integer",
            "minimum": 1,
            "maximum": MAX_TAIL_LINES,
            "default": 100,
            "description": (
                "Lines from the end of the log. Capped at "
                f"{MAX_TAIL_LINES}; pass --since for time-bounded slices "
                "instead of larger tails."
            ),
        },
        "since": {
            "type": "string",
            "minLength": 1,
            "pattern": r"^\s*\d+\s*[smhd]\s*$",
            "description": (
                "Duration string -- '5m', '1h', '24h', '7d'. Resolves "
                "to ``since_seconds`` on the wire. Server-side filter; "
                "logs older than the cutoff are dropped before transit."
            ),
        },
        "previous": {
            "type": "boolean",
            "default": False,
            "description": (
                "Fetch logs from the previous container instance (i.e. "
                "before the most-recent restart). Maps to the API's "
                "``previous=true`` flag."
            ),
        },
        "since_time": {
            "type": "string",
            "pattern": RFC3339_PATTERN,
            "description": (
                "Exact start time, RFC 3339 (e.g. '2026-08-01T00:00:00Z'). "
                "Reads the log forward from this time, oldest line "
                "first, and every line starts with its timestamp. "
                "Cannot be combined with 'since'."
            ),
        },
        "until_time": {
            "type": "string",
            "pattern": RFC3339_PATTERN,
            "description": (
                "Exact end time, RFC 3339. Lines after this time are "
                "dropped by MEHO (Kubernetes has no end filter). Needs "
                "'since_time'."
            ),
        },
    },
    "required": ["pod_name", "namespace"],
    "additionalProperties": False,
}


#: Informational response schema for the meta-tools. The dispatcher's
#: default reducer does not validate outbound payloads against this
#: schema; it is descriptive metadata for ``describe_operation``.
K8S_LOGS_RESPONSE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "pod": {"type": "string"},
        "namespace": {"type": "string"},
        "container": {"type": "string"},
        "lines": {"type": "array", "items": {"type": "string"}},
        "truncated": {"type": "boolean"},
        "line_count": {"type": "integer", "minimum": 0},
        "byte_count": {"type": "integer", "minimum": 0},
        "truncated_byte_count": {"type": "integer", "minimum": 0},
        "truncated_end": {"type": "string", "enum": ["end"]},
        "next_since_time": {"type": "string"},
    },
    "required": ["pod", "namespace", "container", "lines", "truncated"],
    "additionalProperties": False,
}


#: ``llm_instructions`` blob the meta-tools (G0.6-T8 #399) inline into
#: ``describe_operation`` responses. Same discipline G3.3 will follow
#: for the full Vault op surface: when-to-use prose + parameter hints +
#: output-shape sketch.
K8S_LOGS_LLM_INSTRUCTIONS: dict[str, Any] = {
    "when_to_use": (
        "Fetch a chunk of pod logs as a single response. Use when the "
        "operator names a specific pod and wants its recent log lines "
        "(e.g. 'show me the last 200 lines from argocd-server'). "
        "Non-streaming -- for live tailing, the operator should keep "
        "using kubectl-vcf.sh -f until v0.2.next ships the streaming "
        "transport. Read-only; the log content is never written to "
        "the audit_log payload (which records only the request "
        "params, not the bytes returned)."
    ),
    "parameter_hints": {
        "pod_name": (
            "Exact pod name or unique prefix within the namespace. "
            "Prefer the full name when the agent already knows it "
            "(e.g. after a prior k8s.pod.list); fall back to a prefix "
            "for ad-hoc operator-driven queries."
        ),
        "namespace": "Required.",
        "container": (
            "Required for multi-container pods. The handler returns a "
            "structured error listing the pod's containers (app "
            "containers first, then init containers) when this is "
            "omitted and the pod has more than one. Pass an init "
            "container name to read its logs, e.g. a failed migration."
        ),
        "tail": (
            f"Defaults to 100; capped at {MAX_TAIL_LINES}. Prefer "
            "'since' over very large tails -- the response is capped "
            f"at {MAX_BODY_BYTES // (1024 * 1024)} MiB and oversize "
            "responses truncate from the front. With 'since_time', "
            "leave 'tail' unset: a tail picks the newest lines, so "
            "an older window would come back empty."
        ),
        "since": (
            "Duration string (e.g. '5m', '1h', '24h', '7d'). Server-"
            "side filter. Combine with a moderate tail for time-"
            "bounded slices. Cannot be combined with 'since_time'."
        ),
        "previous": (
            "Set true to fetch the previous container instance's logs "
            "(after a crash + restart). Defaults to false."
        ),
        "since_time": (
            "RFC 3339 start time. Use it to read an older part of a "
            "long log, one window per call. The answer holds the "
            "oldest lines from that time, at most "
            f"{MAX_BODY_BYTES // (1024 * 1024)} MiB. When the window "
            "is bigger, 'truncated' is true, 'truncated_end' is "
            "'end' and 'next_since_time' is the time of the first line "
            "that did not fit: call again with since_time set to that "
            "value to get the next lines. A page ends only at a time "
            "boundary, so the next call repeats no line and skips "
            "none. Repeat until 'truncated' is false."
        ),
        "until_time": (
            "RFC 3339 end time; needs 'since_time'. Lines after it are "
            "left out. Use since_time + until_time for a fixed window "
            "such as '1 August to 10 August'."
        ),
    },
    "limits": (
        f"At most {MAX_TAIL_LINES} lines with 'tail' and "
        f"{MAX_BODY_BYTES // (1024 * 1024)} MiB per call. To read past "
        "the newest MiB, page back in time with since_time (and "
        "until_time). Kubernetes keeps only part of a log: the node "
        "rotates old log files away, and MEHO cannot read what "
        "Kubernetes no longer serves. Kubernetes takes since_time in "
        "whole seconds only; MEHO drops the lines before since_time "
        "itself, so paging goes on with no gap, also when a lot is "
        "written within one second. One log line larger than "
        f"{MAX_BODY_BYTES // (1024 * 1024)} MiB cannot be returned, and "
        "neither can several lines with the same timestamp that are "
        "larger than that together: the call fails with a plain error "
        "that names the time. Set since_time to a later time to "
        "continue behind it."
    ),
    "output_shape": (
        "Flat dict: {'pod': <resolved-name>, 'namespace', 'container', "
        "'lines': [<str>], 'truncated': <bool>}. ``lines`` is "
        "chronological -- oldest first, newest last (the bottom of the "
        "window is the most-recent log line). When truncated is true, "
        "extras carries 'line_count', 'byte_count', and "
        "'truncated_byte_count' so callers can render an 'X KiB "
        "dropped from the front' hint. With 'since_time', each line "
        "starts with its RFC 3339 time and a cut window instead "
        "carries 'truncated_end': 'end', 'line_count' and "
        "'next_since_time'. A large ``lines`` collection is "
        "reduced to a JSONFlux handle whose inline ``sample`` shows the "
        "most-recent lines (not the oldest) -- see ``result_ordering`` "
        "below."
    ),
    # G0.19-T1 (#1479): ``lines`` is oldest-first, so the meaningful inline
    # preview of a reduced (>threshold) log response is the *tail* -- the
    # most-recent N lines a triage reader actually wants. Without this hint
    # the reducer's sample is the oldest N (health-probe noise). Threaded
    # through the dispatcher into ``reducer_context["result_ordering"]`` and
    # consumed by ``JsonFluxReducer._query_sample`` (sibling slot to
    # ``pagination_hint``).
    "result_ordering": {"sample": "tail"},
}


#: Duration suffix to seconds multiplier. The schema's regex
#: (``\d+[smhd]``) constrains the suffix to one of these characters;
#: this table is the parser's lookup.
_DURATION_UNITS: dict[str, int] = {
    "s": 1,
    "m": 60,
    "h": 60 * 60,
    "d": 24 * 60 * 60,
}

_DURATION_RE = re.compile(r"^\s*(\d+)\s*([smhd])\s*$")


def parse_duration(value: str | None) -> int | None:
    """Parse a duration string into seconds; ``None`` passes through.

    Accepts the same shape as the schema's ``pattern`` -- a positive
    integer followed by ``s`` / ``m`` / ``h`` / ``d``. Whitespace at
    the edges is tolerated; the schema already accepts it so the
    parser must too. Returns ``None`` for ``None`` input so the
    handler can splat the result into ``since_seconds`` unconditionally
    (``kubernetes_asyncio`` ignores ``None`` kwargs).

    Raises :class:`ValueError` for any string the regex doesn't match
    -- the schema rejects malformed input before the handler runs, so
    a raise here means schema/parser drift and should fail loud.
    """
    if value is None:
        return None
    match = _DURATION_RE.match(value)
    if match is None:
        # Schema-enforced unreachable in production; raise so the
        # dispatcher's connector_error envelope surfaces the bug if a
        # schema relaxation lets a bad value through.
        raise ValueError(f"invalid duration: {value!r}")
    quantity = int(match.group(1))
    unit = match.group(2)
    return quantity * _DURATION_UNITS[unit]


class PodNotFoundError(LookupError):
    """Pod prefix matched zero or many pods.

    Distinct from a generic ``ApiException`` so the dispatcher's
    ``connector_error`` envelope carries
    ``extras.exception_class="PodNotFoundError"`` and callers can
    render a "did-you-mean" hint listing the resolved candidates (if
    any) from ``args[1]``.
    """

    def __init__(self, message: str, candidates: list[str] | None = None) -> None:
        super().__init__(message, candidates or [])

    @property
    def candidates(self) -> list[str]:
        return list(self.args[1])


class MultiContainerAmbiguityError(ValueError):
    """Pod has multiple containers and the caller didn't pick one.

    The structured response includes the container list in
    ``args[1]`` so the dispatcher's ``connector_error`` envelope can
    surface them to the operator without a second round-trip.
    """

    def __init__(self, pod: str, containers: list[str]) -> None:
        super().__init__(
            f"pod {pod!r} has multiple containers; specify --container",
            containers,
        )

    @property
    def containers(self) -> list[str]:
        return list(self.args[1])


class ContainerNotFoundError(LookupError):
    """The caller named a container that the pod does not have.

    Kept apart from :class:`MultiContainerAmbiguityError` so the error
    says what went wrong: the name is wrong, not missing. The message
    lists the valid names, and ``containers`` carries them too.
    """

    def __init__(self, pod: str, container: str, containers: list[str]) -> None:
        listed = ", ".join(containers) if containers else "(none)"
        super().__init__(
            f"pod {pod!r} has no container named {container!r}; its containers are: {listed}",
            containers,
        )

    @property
    def containers(self) -> list[str]:
        return list(self.args[1])


async def resolve_pod_and_container(
    v1: client.CoreV1Api,
    namespace: str,
    pod_name: str,
    container: str | None,
    *,
    include_init_containers: bool = False,
) -> tuple[str, str]:
    """Resolve ``pod_name`` prefix + ``container`` against the cluster.

    Returns the exact pod name and the container name to pass to
    :meth:`read_namespaced_pod_log`. Raises:

    * :class:`PodNotFoundError` -- zero or multiple pods match the
      prefix. ``candidates`` carries the matched names so the caller
      can surface a "did-you-mean".
    * :class:`MultiContainerAmbiguityError` -- pod has multiple
      containers and ``container`` is ``None``. ``containers`` carries
      the candidate list.
    * :class:`ContainerNotFoundError` -- ``container`` names no
      container of the pod. ``containers`` carries the valid names.

    With ``include_init_containers=True`` the pod's init containers are
    valid ``container`` values and appear after the app containers in
    the candidate list. Auto-pick still looks only at the app
    containers, so a pod with one app container and some init
    containers keeps resolving to the app container.
    * :class:`kubernetes_asyncio.client.ApiException` -- API-side
      errors (RBAC denial, namespace missing). Propagated unchanged.

    Implementation note: ``list_namespaced_pod`` returns every pod in
    the namespace. Once G3.2-T3 (#323) ships a paginated resolver
    against ``read_namespaced_pod`` + ``field_selector``, switch to
    that path -- it's strictly faster and avoids the full-namespace
    list when the caller already has the exact name.
    """
    pod_list = await v1.list_namespaced_pod(namespace=namespace)
    matches: list[Any] = []
    for pod in pod_list.items:
        if pod.metadata.name == pod_name:
            matches = [pod]
            break
        if pod.metadata.name.startswith(pod_name):
            matches.append(pod)

    if not matches:
        raise PodNotFoundError(f"no pod in namespace {namespace!r} matches {pod_name!r}")
    if len(matches) > 1:
        names = sorted(p.metadata.name for p in matches)
        raise PodNotFoundError(
            f"pod prefix {pod_name!r} in namespace {namespace!r} matched {len(names)} pods",
            names,
        )

    pod = matches[0]
    container_names: list[str] = [c.name for c in (pod.spec.containers or [])]
    valid_names = list(container_names)
    if include_init_containers:
        valid_names += [c.name for c in (pod.spec.init_containers or [])]
    if container is not None:
        if container not in valid_names:
            raise ContainerNotFoundError(pod.metadata.name, container, valid_names)
        return pod.metadata.name, container

    if len(container_names) == 1:
        return pod.metadata.name, container_names[0]
    raise MultiContainerAmbiguityError(pod.metadata.name, valid_names)


def truncate_lines_to_byte_cap(lines: list[str], cap_bytes: int) -> tuple[list[str], int]:
    """Keep the most-recent lines that fit in ``cap_bytes`` UTF-8 bytes.

    Returns ``(kept_lines, dropped_byte_count)``. The cap accounts for
    the joining newline between lines (one byte per join, no trailing
    newline) so the consumer's serialised view matches the byte
    budget. When even the last line by itself exceeds ``cap_bytes``,
    the function returns it alone without slicing inside the line --
    line-boundary truncation is the contract.
    """
    if not lines:
        return [], 0

    kept_reversed: list[str] = []
    running_bytes = 0
    # Iterate tail-first: the most-recent lines are at the end of the
    # source list, and the body cap evicts the oldest lines first.
    for line in reversed(lines):
        line_bytes = len(line.encode("utf-8"))
        join_byte = 1 if kept_reversed else 0
        next_bytes = running_bytes + line_bytes + join_byte
        if next_bytes > cap_bytes and kept_reversed:
            break
        kept_reversed.append(line)
        running_bytes = next_bytes

    kept = list(reversed(kept_reversed))
    dropped = sum(len(line.encode("utf-8")) for line in lines[: len(lines) - len(kept)])
    # Account for the joining newlines we conceptually dropped along
    # with the lines themselves (one per dropped line that was joined
    # to something).
    if len(lines) - len(kept) > 0:
        dropped += len(lines) - len(kept)
    return kept, dropped


#: The most bytes the newest-lines read takes from the cluster before it
#: stops. ``tail`` caps lines and ``since`` caps time, but neither caps bytes,
#: so a log of very long lines is cut off here instead of read to its end.
MAX_STREAM_BYTES = 32 * 1024 * 1024


class LogStreamTooLargeError(ValueError):
    """The log answer of the cluster is larger than :data:`MAX_STREAM_BYTES`.

    The newest lines are at the end of the answer, so a read that stops
    early has none it may return. The message holds no part of the log.
    """

    def __init__(self, max_bytes: int) -> None:
        mib = max_bytes // (1024 * 1024)
        super().__init__(
            f"the log is larger than {mib} MiB for this read, so its newest lines "
            "cannot be found; ask for fewer lines with tail or a shorter time with since"
        )


class NewestLogLineTooLargeError(ValueError):
    """The newest log line alone is larger than :data:`MAX_BODY_BYTES`.

    The newest-lines read keeps whole lines only, so it has nothing it
    may return. The message holds no part of the log.
    """

    def __init__(self, cap_bytes: int) -> None:
        mib = cap_bytes // (1024 * 1024)
        super().__init__(
            f"the newest log line is larger than {mib} MiB, the most one answer "
            "may hold, so it cannot be returned"
        )


@dataclass(frozen=True)
class NewestPage:
    """The newest lines of a streamed log body that fit in the byte cap.

    ``byte_count`` is the size of the whole body as it was streamed;
    ``dropped_byte_count`` is what the leading lines that did not fit
    took (with their joining newlines), the same count
    :func:`truncate_lines_to_byte_cap` gives.
    """

    lines: list[str]
    byte_count: int
    dropped_byte_count: int


async def collect_newest(
    chunks: AsyncIterator[bytes], *, cap_bytes: int, max_stream_bytes: int = MAX_STREAM_BYTES
) -> NewestPage:
    """Keep the newest whole lines of a streamed log that fit in ``cap_bytes``.

    Only the last ``cap_bytes + 2`` bytes are held while the body
    streams in. Once older bytes were let go, those bytes joined are
    larger than the cap, so the first line in them -- which may have
    lost its start -- never fits and is never kept. Each line counts
    with its size as UTF-8 text after decoding: a byte that is not
    UTF-8 becomes the 3-byte replacement letter, so the answer may not
    grow past the cap that way. The lines are counted joined by
    newlines with no trailing one, like
    :func:`truncate_lines_to_byte_cap`.

    Raises :class:`NewestLogLineTooLargeError` when the newest line
    alone does not fit, and :class:`LogStreamTooLargeError` once more
    than ``max_stream_bytes`` came in.
    """
    keep = cap_bytes + 2
    tail = bytearray()
    total = 0
    async for chunk in chunks:
        total += len(chunk)
        if total > max_stream_bytes:
            raise LogStreamTooLargeError(max_stream_bytes)
        tail += chunk
        if len(tail) > keep:
            del tail[: len(tail) - keep]
    if total == 0:
        return NewestPage(lines=[], byte_count=0, dropped_byte_count=0)

    raw = bytes(tail)
    ends_with_newline = raw.endswith(b"\n")
    if ends_with_newline:
        raw = raw[:-1]
    parts = raw.split(b"\n")

    lines: list[str] = []
    kept_text_bytes = 0
    kept_raw_bytes = 0
    for part in reversed(parts):
        line = part.decode("utf-8", errors="replace")
        joiner = 1 if lines else 0
        size = len(line.encode("utf-8")) + joiner
        if kept_text_bytes + size > cap_bytes:
            break
        kept_text_bytes += size
        kept_raw_bytes += len(part) + joiner
        lines.append(line)
    if not lines:
        raise NewestLogLineTooLargeError(cap_bytes)
    lines.reverse()

    body_bytes = total - (1 if ends_with_newline else 0)
    return NewestPage(
        lines=lines,
        byte_count=total,
        dropped_byte_count=body_bytes - kept_raw_bytes,
    )


async def k8s_logs(
    connector: KubernetesConnector,
    target: KubernetesTargetLike,
    operator: Operator,
    params: dict[str, Any],
) -> dict[str, Any]:
    """Handler for ``k8s.logs``.

    Module-level free function so a future migration to per-op
    handler files keeps the API stable; the bound-method shim on
    :class:`KubernetesConnector` (``logs``) delegates here. Schema
    validation runs in the dispatcher, so ``params`` arrives
    pre-checked against :data:`K8S_LOGS_PARAMETER_SCHEMA` -- the
    handler only re-reads validated values.

    ``operator`` is forwarded to
    :meth:`KubernetesConnector._get_api_client` so a cold-cache
    kubeconfig load runs under the operator's identity.

    Raises propagate to the dispatcher's ``connector_error`` branch:

    * :class:`PodNotFoundError` -- prefix matched zero or many pods.
    * :class:`MultiContainerAmbiguityError` -- multi-container pod
      missing ``--container``.
    * :class:`ContainerNotFoundError` -- ``--container`` names no
      container of the pod.
    * :class:`LogWindowError` -- unusable ``since_time`` /
      ``until_time`` (bad time, or combined with ``since``).
    * :class:`LogLineTooLargeError` -- one line inside the window, or
      the lines at one timestamp together, are larger than
      :data:`MAX_BODY_BYTES`, so they can never be returned.
    * :class:`NewestLogLineTooLargeError` -- the newest line alone is
      larger than :data:`MAX_BODY_BYTES`.
    * :class:`LogStreamTooLargeError` -- the cluster's answer for the
      newest lines is larger than :data:`MAX_STREAM_BYTES`.
    * :class:`kubernetes_asyncio.client.ApiException` -- API errors
      (RBAC, missing namespace, container not running yet for
      ``previous=true``).
    """
    window = window_from_params(params)
    pod_name = params["pod_name"]
    namespace = params["namespace"]
    # ``tail`` is schema-defaulted to 100 but the dispatcher passes
    # raw ``params`` through without injecting defaults -- the
    # ``Draft202012Validator`` validates only, it does not coerce.
    tail = int(params.get("tail", 100))
    if tail > MAX_TAIL_LINES:
        # Defence in depth: the schema's ``maximum`` already enforces
        # this. Keep the explicit clamp so a future schema relaxation
        # cannot exceed the cap silently.
        tail = MAX_TAIL_LINES
    container_param: str | None = params.get("container")
    since_seconds = parse_duration(params.get("since"))
    previous = bool(params.get("previous", False))

    api_client = await connector._get_api_client(target, operator)
    v1 = client.CoreV1Api(api_client)

    exact_name, container_name = await resolve_pod_and_container(
        v1, namespace, pod_name, container_param, include_init_containers=True
    )

    if window is not None:
        query = window_query(
            window,
            container=container_name,
            previous=previous,
            tail_lines=tail if "tail" in params else None,
        )
        page = await read_pod_log_window(
            api_client,
            name=exact_name,
            namespace=namespace,
            query=query,
            window=window,
            cap_bytes=MAX_BODY_BYTES,
        )
        return _window_result(exact_name, namespace, container_name, page)

    # The query of the generated ``read_namespaced_pod_log``, sent by
    # :func:`open_pod_log` so the body streams instead of loading at
    # once. ``timestamps=False`` is the API default but log lines often
    # carry their own timestamp via the application.
    newest_query: dict[str, Any] = {
        "container": container_name,
        "previous": previous,
        "tailLines": tail,
    }
    if since_seconds is not None:
        newest_query["sinceSeconds"] = since_seconds

    async with open_pod_log(
        api_client, name=exact_name, namespace=namespace, query=newest_query
    ) as chunks:
        newest = await collect_newest(chunks, cap_bytes=MAX_BODY_BYTES)
    return _newest_result(exact_name, namespace, container_name, newest)


def _newest_result(pod: str, namespace: str, container: str, page: NewestPage) -> dict[str, Any]:
    """Build the ``k8s.logs`` answer for the default read (newest lines)."""
    truncated = page.dropped_byte_count > 0
    result: dict[str, Any] = {
        "pod": pod,
        "namespace": namespace,
        "container": container,
        "lines": page.lines,
        "truncated": truncated,
    }
    if truncated:
        result["line_count"] = len(page.lines)
        result["byte_count"] = page.byte_count
        result["truncated_byte_count"] = page.dropped_byte_count
    return result


def _window_result(pod: str, namespace: str, container: str, page: WindowPage) -> dict[str, Any]:
    """Build the ``k8s.logs`` answer for a ``since_time`` read.

    The page holds the oldest lines of the window that fit in
    :data:`MAX_BODY_BYTES`. When a line did not fit, the window goes on
    after this page: the answer says where it was cut and the time of
    the first line that did not fit, so the next call can start there.
    """
    result: dict[str, Any] = {
        "pod": pod,
        "namespace": namespace,
        "container": container,
        "lines": page.lines,
        "truncated": page.truncated,
    }
    if page.truncated:
        result["truncated_end"] = "end"
        result["line_count"] = len(page.lines)
        result["next_since_time"] = page.next_time
    return result
