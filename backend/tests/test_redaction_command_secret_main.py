# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The rule ``command_line_secret`` against main, its speed, and three operations.

* The answer and the trace only hide more than on main, and each change is
  a password value replaced by the mark.
* A long line is read in under a second, and the time grows in step with
  the length of the text.
* ``k8s.logs``, ``linux.log.tail`` and ``linux.journal.tail`` hide a
  password on a command line of their output.
"""

from __future__ import annotations

import json
import re
from collections.abc import AsyncIterator, Callable, Iterator
from dataclasses import dataclass
from functools import partial
from typing import Any, Final
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import UUID, uuid4

import pytest

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.connectors.kubernetes import KubernetesConnector
from meho_backplane.connectors.kubernetes.kubeconfig import KubernetesTargetLike
from meho_backplane.connectors.kubernetes.ops_logs import k8s_logs
from meho_backplane.connectors.linux import LinuxSshConnector
from meho_backplane.redaction.engine import redact
from meho_backplane.redaction.flight_recorder._content import _CONTENT_POLICY, scrub_content
from meho_backplane.redaction.middleware import apply_connector_boundary_redaction
from meho_backplane.redaction.patterns import get_pattern, secret_spans
from meho_backplane.redaction.policy import RedactionPolicy
from meho_backplane.redaction.resolver import get_default_policy
from meho_backplane.settings import get_settings
from tests._ssh_vault_stub import stub_ssh_vault_secrets
from tests._time_limits import fastest_times, wallclock_limit
from tests.test_redaction_command_secret import (
    HIDDEN,
    ORDINARY,
    PW,
    SHORT,
    TOOLS_THAT_RUN,
    without_command_rule,
)

_RULE: Final = "command_line_secret"
_ANY_PLACEHOLDER: Final = re.compile(r"\[REDACTED:[^\]]*\]")
_WORD: Final = re.compile(r"[A-Za-z0-9][\w.-]*")
#: A label of a secret (``password``, ``DB_PASSWORD``). Other rules hide the
#: label with the value; this rule keeps it readable.
_LABEL: Final = re.compile(r"(?i)[\w.-]*(?:pass(?:word|wd)?|pwd|pw|token|secret|key|id)")

#: Command texts from the tests of the other redaction rules.
_OTHER_RULE_TEXTS: Final[list[str]] = [
    f"PGPASSWORD={SHORT};tail",
    f"curl -u {'admin' + ':' + SHORT} https://example.invalid",
    f"PGPASSWORD={SHORT} pg_dump -h db app; id",
    f"export PGPASSWORD={SHORT} && pg_dump -h db app",
    f"--password={SHORT} --token={SHORT} --dry-run",
    f"tool --password {SHORT} 2>&1; id",
    f"mytool --password\n{SHORT}",
    f"mkdir -p /tmp/x\nsudo sshpass -p {SHORT} ssh deploy@host id\nmariadb -p{SHORT}\n",
    f"DB_PASSWORD={SHORT}{SHORT}",
    f"export GITHUB_TOKEN={SHORT}{SHORT}",
    f"x-api-key: {SHORT}{SHORT}",
    f"login password={SHORT}{SHORT};tail",
    f"run --token=[REDACTED:{_RULE}];{PW}",
    f"x-api-key: [REDACTED:{_RULE}]{PW}",
]


def _all_test_texts() -> list[str]:
    from tests.test_redaction_patterns import _PATTERN_TEST_ROWS

    texts = [text for _name, text, _hit in _PATTERN_TEST_ROWS] + _OTHER_RULE_TEXTS
    texts += [line for line, _gone, _kept in HIDDEN]
    texts += [line for line, _secret in TOOLS_THAT_RUN]
    return texts + ORDINARY


def _hidden_by_rule(text: str, policy: RedactionPolicy) -> dict[str, set[int]]:
    """The places of *text* that each rule of *policy* hides, the way the engine runs them.

    Each character of the answer keeps the place in *text* it came from. The
    answer built here is checked against the engine's answer.
    """
    current, origin = text, list(range(len(text)))
    hidden: dict[str, set[int]] = {}
    for rule in policy.rules:
        parts: list[str] = []
        places: list[int] = []
        pos = 0
        for start, end in secret_spans(get_pattern(rule.pattern), current):
            mark = f"[REDACTED:{rule.pattern}]"
            parts += [current[pos:start], mark]
            places += origin[pos:start] + [-1] * len(mark)
            hidden.setdefault(rule.pattern, set()).update(p for p in origin[start:end] if p >= 0)
            pos = end
        current = "".join([*parts, current[pos:]])
        origin = places + origin[pos:]
    assert current == redact(text, policy).redacted
    return hidden


def _changes_besides_values(text: str, policy: RedactionPolicy) -> list[str]:
    """Each difference to the answer of main that is not a value this rule hides."""
    on_main = set().union(*_hidden_by_rule(text, without_command_rule(policy)).values())
    by_rule = _hidden_by_rule(text, policy)
    now = set().union(*by_rule.values())
    values = by_rule.get(_RULE, set())
    wrong = [f"shown now: {text[p]!r} at {p}" for p in sorted(on_main - now)]
    wrong += [f"hidden now: {text[p]!r} at {p}" for p in sorted(now - on_main - values)]
    return wrong


def _shown(text: str) -> str:
    return _ANY_PLACEHOLDER.sub(" ", text)


def test_the_rule_only_hides_more() -> None:
    """No word that the policy without this rule hides is shown with it."""
    shown_now: dict[str, set[str]] = {}
    for text in _all_test_texts():
        for policy in (get_default_policy(), _CONTENT_POLICY):
            before = _shown(redact(text, without_command_rule(policy)).redacted)
            now = _shown(redact(text, policy).redacted)
            more = {
                word
                for word in _WORD.findall(now)
                if word not in before and not _LABEL.fullmatch(word)
            }
            if more:
                shown_now[text] = more
    assert shown_now == {}


def test_every_change_to_an_answer_is_a_secret_value_replaced_by_the_mark() -> None:
    """Over the texts of main's own tests and of the form tests, in the answer and the trace."""
    wrong: dict[str, list[str]] = {}
    for text in _all_test_texts():
        for policy in (get_default_policy(), _CONTENT_POLICY):
            if found := _changes_besides_values(text, policy):
                wrong[text] = found
    assert wrong == {}
    # Each value the rule hides in the form tests is the password itself.
    for line, secret in TOOLS_THAT_RUN:
        for policy in (get_default_policy(), _CONTENT_POLICY):
            values = _hidden_by_rule(line, policy).get(_RULE, set())
            spans = {p for m in re.finditer(re.escape(secret), line) for p in range(*m.span())}
            assert values == spans


# -- speed ----------------------------------------------------------------------

_LONG_LINE: Final = 200_000


@pytest.mark.parametrize(
    "unit",
    [
        "mysql -p ",
        "mysql -px ",
        '--password " ',
        "--password '",
        "--password a'",
        "--password x ",
        '"mysql" -p',
        'A_KEY="x ',
        "A_KEY=",
        "A_KEY=x ",
        "A_",
        "A",
        'curl -H "a;b" ',
        "curl -u a:b ",
        "curl a\\; ",
        "a/'b' ",
        'sh -c "mysql -p',
        "'--password ",
        "sshpass -p ",
        "sudo ",
        "sudo -u x ",
        "timeout 5 ",
        "\\\\",
        "a",
        "/",
        ";",
        "[REDACTED:",
        "--password=ab token=abcdefghij ",
    ],
)
def test_a_200000_character_line_is_read_in_under_a_second(unit: str) -> None:
    text = unit * (_LONG_LINE // len(unit))
    double = unit * (2 * _LONG_LINE // len(unit))
    for read in (_answer, _trace):
        _check_in_step(read, text, double, limit_the_double=False)


def test_a_line_of_4000_different_tool_names_is_read_in_under_a_second() -> None:
    text = " ".join(f"mysql{number} value" for number in range(4000))
    for read in (_answer, _trace):
        [seconds] = fastest_times([partial(read, text)], lambda t: t[0] < wallclock_limit(1.0))
        assert seconds < wallclock_limit(1.0)


_BS: Final = chr(92)
_SQ: Final = chr(39)
_DQ: Final = chr(34)


def _long_texts(size: int) -> list[str]:
    """Texts of about *size* characters: a value with a long run after it, and long runs."""
    return [
        "run --password=x" + _BS * size + "; echo ok",
        "DB_PASSWORD=x" + "y" * size + "; run",
        "mysql -px" + "y" * size + " | cat",
        "run --password x" + " " * size + "; echo ok",
        *(
            "run --password=" + unit * (size // len(unit)) + "; echo ok"
            for unit in (_BS, _SQ, _DQ, " ", "=", "--password ", "sudo ", "mysql -p", "A_")
        ),
    ]


def _answer(text: str) -> object:
    return redact(text, get_default_policy())


def _trace(text: str) -> object:
    return scrub_content(text)


def _check_in_step(
    read: Callable[[str], object], text: str, double: str, *, limit_the_double: bool
) -> None:
    """Check that the text is read in under a second, and twice the text in about twice the time.

    ``limit_the_double`` puts the one-second limit on ``double`` instead of
    ``text``. Each text is timed up to three times and the fastest time
    counts, so one pause of a busy runner does not fail the test.
    """

    def in_time(times: list[float]) -> bool:
        single, twice = times
        return (twice if limit_the_double else single) < wallclock_limit(1.0)

    def in_step(times: list[float]) -> bool:
        single, twice = times
        # Twice the text takes about twice the time; 0.05 seconds cover timer noise.
        return twice <= 3 * single + 0.05

    times = fastest_times(
        [lambda: read(text), lambda: read(double)], lambda t: in_time(t) and in_step(t)
    )
    assert in_time(times), f"too slow: {times[0]:.3f} s and {times[1]:.3f} s"
    assert in_step(times), (
        f"{len(text)} characters took {times[0]:.4f} s, {len(double)} took {times[1]:.4f} s"
    )


@pytest.mark.parametrize("case", range(len(_long_texts(10))))
@pytest.mark.parametrize("policy", ["answer", "trace"])
def test_a_long_run_after_a_password_value_is_read_in_linear_time(case: int, policy: str) -> None:
    read = _answer if policy == "answer" else _trace
    full_text = _long_texts(200_000)[case]
    assert len(full_text) >= 200_000
    _check_in_step(read, _long_texts(100_000)[case], full_text, limit_the_double=True)


# -- through the three operations ----------------------------------------------------

_LINE_FOR: Final[dict[str, str]] = {
    "k8s.logs": f"2026-11-15 job started: backup-agent --password {PW} --target s3",
    "linux.log.tail": f"Nov 15 agent[41]: exec mysqldump -u root -p{PW} appdb",
    "linux.journal.tail": f"sshpass -p {PW} ssh admin@host",
}


@dataclass
class _LinuxTarget:
    name: str
    host: str
    port: int | None
    secret_ref: str


_SECRET_PATH = "meho/testing/linux/command-secret-test"
_LINUX_TARGET = _LinuxTarget("linux-command-secret", "linux-host.test.invalid", 22, _SECRET_PATH)


@pytest.fixture
def _settings(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("KEYCLOAK_ISSUER_URL", "https://keycloak.test/realms/meho")
    monkeypatch.setenv("KEYCLOAK_AUDIENCE", "meho-backplane")
    monkeypatch.setenv("VAULT_ADDR", "https://vault.test")
    get_settings.cache_clear()
    with stub_ssh_vault_secrets({_SECRET_PATH: {"username": "root", "password": "made-up-ssh-1"}}):
        yield
    get_settings.cache_clear()


def _through_the_boundary(op: str, result: Any) -> str:
    done = apply_connector_boundary_redaction(
        result, connector_id=op.split(".")[0], tenant=None, op=op
    )
    return str(done.redacted)


def _proc(stdout: str) -> Any:
    proc = MagicMock()
    proc.stdout = stdout
    proc.stderr = ""
    proc.exit_status = 0
    return proc


@dataclass
class _K8sTarget:
    name: str
    host: str
    port: int | None
    secret_ref: str
    id: object = None
    tenant_id: object = None


@pytest.mark.asyncio
@pytest.mark.usefixtures("_settings")
async def test_k8s_logs_hides_a_password_on_a_command_line() -> None:
    async def _loader(_target: KubernetesTargetLike, _operator: Operator) -> dict[str, Any]:
        return {
            "apiVersion": "v1",
            "kind": "Config",
            "current-context": "default",
            "contexts": [{"name": "default", "context": {"cluster": "c1", "user": "u1"}}],
            "clusters": [{"name": "c1", "cluster": {"server": "https://k8s.test:6443"}}],
            "users": [{"name": "u1", "user": {"token": "stub"}}],
        }

    target = _K8sTarget("k8s-test", "k8s.test.invalid", 6443, "k8s/test", uuid4(), UUID(int=0))
    operator = Operator(
        sub="op-command-secret",
        name="Test",
        email=None,
        raw_jwt="op.jwt",
        tenant_id=UUID("00000000-0000-0000-0000-00000000a0a0"),
        tenant_role=TenantRole.OPERATOR,
    )
    pod = MagicMock()
    pod.metadata.name = "backup-agent-0"
    container = MagicMock()
    container.name = "agent"
    pod.spec.containers = [container]
    pod.spec.init_containers = []
    pod_list = MagicMock()
    pod_list.items = [pod]
    core_v1 = MagicMock()
    core_v1.list_namespaced_pod = AsyncMock(return_value=pod_list)
    # The log is streamed through the API client's ``call_api``.
    log_answer = MagicMock(status=200, release=MagicMock())
    log_body = (_LINE_FOR["k8s.logs"] + "\n").encode()

    async def _chunks() -> AsyncIterator[bytes]:
        yield log_body

    log_answer.content.iter_chunked = lambda _size: _chunks()
    api_client = MagicMock(close=AsyncMock(), call_api=AsyncMock(return_value=log_answer))
    with (
        patch(
            "kubernetes_asyncio.config.new_client_from_config_dict",
            new_callable=AsyncMock,
            return_value=api_client,
        ),
        patch(
            "meho_backplane.connectors.kubernetes.ops_logs.client.CoreV1Api",
            return_value=core_v1,
        ),
    ):
        result = await k8s_logs(
            KubernetesConnector(kubeconfig_loader=_loader),
            target,
            operator,
            {"pod_name": "backup-agent", "namespace": "ops"},
        )

    assert PW in str(result), "the stub log must hold the password before the filter"
    shown = _through_the_boundary("k8s.logs", result)
    assert PW not in shown
    assert "backup-agent --password [REDACTED:command_line_secret] --target s3" in shown


@pytest.mark.asyncio
@pytest.mark.usefixtures("_settings")
async def test_linux_log_tail_hides_a_password_on_a_command_line() -> None:
    path = "/var/log/agent.log"
    content = _LINE_FOR["linux.log.tail"] + "\n"
    connector = LinuxSshConnector()
    hex_path = (path + "\n").encode().hex()
    stdout = f"{hex_path}\n{len(content)}\n===MEHO_CONTENT===\n{content}"
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as run:
        run.return_value = _proc(stdout)
        result = await connector.log_tail(_LINUX_TARGET, {"path": path})

    assert result["rows"], "the stub log must give rows"
    shown = _through_the_boundary("linux.log.tail", result)
    assert PW not in shown
    assert "mysqldump -u root -p[REDACTED:command_line_secret] appdb" in shown


@pytest.mark.asyncio
@pytest.mark.usefixtures("_settings")
async def test_linux_journal_tail_hides_a_password_on_a_command_line() -> None:
    entry = json.dumps(
        {
            "__REALTIME_TIMESTAMP": "1700000000000000",
            "PRIORITY": "4",
            "MESSAGE": _LINE_FOR["linux.journal.tail"],
        }
    )
    connector = LinuxSshConnector()
    with patch.object(connector, "_run_command", new_callable=AsyncMock) as run:
        run.return_value = _proc(entry + "\n\nMEHO_JOURNAL_RC=0\n")
        result = await connector.journal_tail(_LINUX_TARGET, {})

    assert result["rows"], "the stub journal must give rows"
    shown = _through_the_boundary("linux.journal.tail", result)
    assert PW not in shown
    assert "sshpass -p [REDACTED:command_line_secret] ssh admin@host" in shown
