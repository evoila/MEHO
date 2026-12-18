# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Built-in connectors read every page, or say the answer is not known.

* GitHub ``gh.composite.pr_status_summary`` reads every page of the check runs
  and of the reviews. A failed check or a newer review on page 2 changes the
  status; a list not read to the end gives ``unknown``.
* Keycloak :func:`read_all_pages` and ``_find_group`` read every page of a list
  and raise when the list is too long to read to the end.
* Harbor ``harbor.artifact.vulnerabilities`` raises on an answer with no report
  (an artifact not scanned) or with findings in an unknown shape.

Each page goes out with the caller's own identity: a second tenant's caller
never gets a page read under the first tenant's.
"""

from __future__ import annotations

from typing import Any
from uuid import UUID

import httpx
import pytest
from structlog.testing import capture_logs

from meho_backplane.auth.operator import Operator, TenantRole
from meho_backplane.connectors.github.composites._read import (
    pr_status_summary_composite,
)
from meho_backplane.connectors.harbor.connector import (
    _extract_vuln_report,
    _report_vulnerabilities,
)
from meho_backplane.connectors.keycloak._paging import MAX_PAGES, PAGE_SIZE, read_all_pages
from meho_backplane.connectors.keycloak.connector import KeycloakConnector

_TENANT_A = UUID("00000000-0000-0000-0000-0000000000a1")
_TENANT_B = UUID("00000000-0000-0000-0000-0000000000b2")


def _operator(tenant: UUID = _TENANT_A) -> Operator:
    return Operator(
        sub=f"op-{tenant.hex[-2:]}",
        name="Paging Test Operator",
        email=None,
        raw_jwt=f"<jwt-{tenant.hex[-2:]}>",
        tenant_id=tenant,
        tenant_role=TenantRole.OPERATOR,
    )


# ---------------------------------------------------------------------------
# GitHub: pr_status_summary reads every page
# ---------------------------------------------------------------------------

_PR = "/repos/example-org/example-repo/pulls/7"
_CHECKS = "/repos/example-org/example-repo/commits/abc123/check-runs"
_REVIEWS = "/repos/example-org/example-repo/pulls/7/reviews"
_PARAMS = {"owner": "example-org", "repo": "example-repo", "pull_number": 7}


def _run(conclusion: str = "success") -> dict[str, Any]:
    return {"status": "completed", "conclusion": conclusion}


def _review(login: str, state: str) -> dict[str, Any]:
    return {"user": {"login": login}, "state": state}


def _runs(count: int, start: int = 0) -> list[dict[str, Any]]:
    return [{"id": start + n, **_run()} for n in range(count)]


def _approvals(count: int, start: int = 0) -> list[dict[str, Any]]:
    return [{"id": start + n, **_review("alice", "APPROVED")} for n in range(count)]


class _PagedGitHub:
    """GitHub stub that answers per page. A page value may be an exception."""

    def __init__(self, checks: list[Any], reviews: list[Any], head_sha: Any = "abc123") -> None:
        self._pages = {_CHECKS: checks, _REVIEWS: reviews}
        self._head_sha = head_sha
        self.calls: list[tuple[str, int | None, Operator]] = []

    async def mount_op_path(self, target: Any, path: str, operator: Operator) -> str:
        return path

    async def _get_json(
        self,
        target: Any,
        path: str,
        *,
        operator: Operator,
        params: dict[str, Any] | None = None,
    ) -> Any:
        page = (params or {}).get("page")
        self.calls.append((path, page, operator))
        if path == _PR:
            return {"number": 7, "head": {"sha": self._head_sha}, "mergeable": True}
        assert params is not None
        assert params["per_page"] == 100
        pages = self._pages[path]
        answer = pages[page - 1] if page - 1 < len(pages) else pages[-1]
        if isinstance(answer, Exception):
            raise answer
        return answer


async def _summary(stub: _PagedGitHub, operator: Operator | None = None) -> dict[str, Any]:
    return await pr_status_summary_composite(
        operator=operator or _operator(),
        target=object(),
        params=_PARAMS,
        connector=stub,  # type: ignore[arg-type]
    )


def _checks_page(runs: list[dict[str, Any]], total: Any) -> dict[str, Any]:
    return {"total_count": total, "check_runs": runs}


async def test_a_failed_check_on_page_two_is_seen() -> None:
    """Before, only GitHub's first page was read and this PR showed all_passed."""
    stub = _PagedGitHub(
        checks=[
            _checks_page([_run()] * 100, 101),
            _checks_page([_run("failure")], 101),
        ],
        reviews=[[]],
    )
    result = await _summary(stub)
    assert result["checks_status"] == "any_failed"
    assert len(result["checks"]["check_runs"]) == 101
    assert [page for path, page, _ in stub.calls if path == _CHECKS] == [1, 2]


async def test_checks_fewer_than_the_total_are_unknown() -> None:
    """A short page while total_count names more runs: the list is not complete."""
    stub = _PagedGitHub(checks=[_checks_page([_run()] * 3, 40)], reviews=[[]])
    assert (await _summary(stub))["checks_status"] == "unknown"


@pytest.mark.parametrize("total", [None, "3", True, -1])
async def test_checks_with_a_missing_or_odd_total_are_unknown(total: Any) -> None:
    payload = _checks_page([_run()] * 3, total)
    if total is None:
        del payload["total_count"]
    stub = _PagedGitHub(checks=[payload], reviews=[[]])
    assert (await _summary(stub))["checks_status"] == "unknown"


async def test_checks_past_the_page_cap_are_unknown() -> None:
    pages = [_checks_page(_runs(100, start=n * 100), 5000) for n in range(10)]
    stub = _PagedGitHub(checks=pages, reviews=[[]])
    result = await _summary(stub)
    assert result["checks_status"] == "unknown"
    assert len([1 for path, _, _ in stub.calls if path == _CHECKS]) == 10


async def test_a_checks_page_sent_twice_is_unknown() -> None:
    """Page 2 repeats page 1: 200 rows reach total_count 150, but 101-150 were never read."""
    page = _checks_page([_run()] * 100, 150)
    stub = _PagedGitHub(checks=[page, page], reviews=[[]])
    result = await _summary(stub)
    assert result["checks_status"] == "unknown"
    assert len([1 for path, _, _ in stub.calls if path == _CHECKS]) == 2


async def test_a_check_run_seen_twice_is_unknown() -> None:
    """Page 2 holds a run id from page 1 (the list moved while it was read)."""
    stub = _PagedGitHub(
        checks=[_checks_page(_runs(100), 101), _checks_page(_runs(1, start=99), 101)],
        reviews=[[]],
    )
    assert (await _summary(stub))["checks_status"] == "unknown"


async def test_a_total_that_changes_between_pages_is_unknown() -> None:
    stub = _PagedGitHub(
        checks=[_checks_page(_runs(100), 150), _checks_page(_runs(1, start=100), 101)],
        reviews=[[]],
    )
    assert (await _summary(stub))["checks_status"] == "unknown"


async def test_a_failed_second_checks_page_is_unknown() -> None:
    request = httpx.Request("GET", "https://api.github.com/x")
    error = httpx.HTTPStatusError(
        "boom", request=request, response=httpx.Response(502, request=request)
    )
    stub = _PagedGitHub(checks=[_checks_page([_run()] * 100, 150), error], reviews=[[]])
    result = await _summary(stub)
    assert result["checks"] is None
    assert result["checks_status"] == "unknown"


async def test_no_checks_is_still_no_checks() -> None:
    stub = _PagedGitHub(checks=[_checks_page([], 0)], reviews=[[]])
    assert (await _summary(stub))["checks_status"] == "no_checks"


async def test_a_newer_review_on_page_two_is_seen() -> None:
    """The reviewer approved on page 1 and asked for changes on page 2."""
    first = [_review("alice", "APPROVED")] + [_review("bob", "COMMENTED")] * 99
    stub = _PagedGitHub(
        checks=[_checks_page([], 0)],
        reviews=[first, [_review("alice", "CHANGES_REQUESTED")]],
    )
    result = await _summary(stub)
    assert result["review_status"] == "changes_requested"
    assert len(result["reviews"]) == 101


async def test_reviews_past_the_page_cap_are_unknown() -> None:
    pages = [_approvals(100, start=n * 100) for n in range(10)]
    stub = _PagedGitHub(checks=[_checks_page([], 0)], reviews=pages)
    result = await _summary(stub)
    assert result["review_status"] == "unknown"
    assert len([1 for path, _, _ in stub.calls if path == _REVIEWS]) == 10


async def test_a_reviews_page_sent_twice_stops_and_is_unknown() -> None:
    page = _approvals(100)
    stub = _PagedGitHub(checks=[_checks_page([], 0)], reviews=[page, page, []])
    assert (await _summary(stub))["review_status"] == "unknown"
    assert len([1 for path, _, _ in stub.calls if path == _REVIEWS]) == 2


async def test_a_review_seen_twice_is_unknown() -> None:
    stub = _PagedGitHub(
        checks=[_checks_page([], 0)], reviews=[_approvals(100), _approvals(1, start=50)]
    )
    assert (await _summary(stub))["review_status"] == "unknown"


@pytest.mark.parametrize(
    "head_sha", ["../../x", "abc123/../../y", "abc123?page=9", "abc%2F", "abc\n12", "", "abc", 123]
)
async def test_a_head_sha_that_is_not_hex_never_reaches_the_path(head_sha: Any) -> None:
    stub = _PagedGitHub(checks=[_checks_page([], 0)], reviews=[[]], head_sha=head_sha)
    with pytest.raises(RuntimeError, match=r"head\.sha"):
        await _summary(stub)
    assert [path for path, _, _ in stub.calls] == [_PR]


@pytest.mark.parametrize("odd", [{"message": "x"}, None, "text"])
async def test_a_second_reviews_page_in_an_odd_shape_is_unknown(odd: Any) -> None:
    stub = _PagedGitHub(
        checks=[_checks_page([], 0)],
        reviews=[[_review("alice", "APPROVED")] * 100, odd],
    )
    assert (await _summary(stub))["review_status"] == "unknown"


async def test_every_page_goes_out_as_the_caller_of_the_second_tenant() -> None:
    stub = _PagedGitHub(
        checks=[_checks_page([_run()] * 100, 101), _checks_page([_run()], 101)],
        reviews=[[_review("alice", "APPROVED")] * 100, []],
    )
    caller_b = _operator(_TENANT_B)
    await _summary(stub, caller_b)
    assert len(stub.calls) == 5
    assert all(operator is caller_b for _, _, operator in stub.calls)


async def test_a_failed_read_logs_only_the_error_class() -> None:
    made_up_secret = "made-up-gh-url-secret-3391"
    stub = _PagedGitHub(
        checks=[httpx.ConnectError(f"dial https://x:{made_up_secret}@api")],
        reviews=[[]],
    )
    with capture_logs() as logs:
        result = await _summary(stub)
    assert result["checks_status"] == "unknown"
    failed = [e for e in logs if e["event"] == "pr_status_summary_secondary_subcall_failed"]
    assert failed
    assert failed[0]["error"] == "ConnectError"
    assert made_up_secret not in repr(logs)
    assert made_up_secret not in repr(result)


# ---------------------------------------------------------------------------
# Keycloak: read_all_pages and _find_group
# ---------------------------------------------------------------------------


class _PagedKeycloak:
    """Keycloak stub: answers ``first`` / ``max`` from *rows*, or a fixed page."""

    def __init__(self, rows: list[Any] | None = None, *, fixed: Any = None) -> None:
        self._rows = rows or []
        self._fixed = fixed
        self.calls: list[tuple[str, dict[str, Any], Operator, bool]] = []

    async def _get_admin_list(
        self,
        target: Any,
        path: str,
        *,
        operator: Operator,
        params: dict[str, Any] | None = None,
        strict: bool = False,
    ) -> list[Any]:
        params = params or {}
        self.calls.append((path, params, operator, strict))
        if self._fixed is not None:
            if isinstance(self._fixed, Exception):
                raise self._fixed
            return list(self._fixed)
        first, size = int(params["first"]), int(params["max"])
        return self._rows[first : first + size]


def _groups(count: int, *, last_name: str | None = None) -> list[dict[str, Any]]:
    rows = [{"id": f"id-{n}", "name": f"team-{n}"} for n in range(count)]
    if last_name is not None:
        rows[-1] = {"id": "id-wanted", "name": last_name}
    return rows


async def test_read_all_pages_reads_to_the_short_page() -> None:
    stub = _PagedKeycloak(_groups(250))
    rows, complete = await read_all_pages(
        stub,  # type: ignore[arg-type]
        object(),  # type: ignore[arg-type]
        "/admin/realms/r/groups",
        operator=_operator(),
        params={"search": "team"},
    )
    assert len(rows) == 250
    assert complete is True
    sent = [params for _, params, _, _ in stub.calls]
    assert [p["first"] for p in sent] == ["0", "100", "200"]
    assert all(p["max"] == str(PAGE_SIZE) and p["search"] == "team" for p in sent)
    assert all(strict for _, _, _, strict in stub.calls)


async def test_read_all_pages_with_an_exact_page_multiple_reads_one_empty_page() -> None:
    stub = _PagedKeycloak(_groups(200))
    rows, complete = await read_all_pages(
        stub,
        object(),
        "/p",
        operator=_operator(),  # type: ignore[arg-type]
    )
    assert (len(rows), complete, len(stub.calls)) == (200, True, 3)


async def test_read_all_pages_past_the_cap_is_not_complete() -> None:
    stub = _PagedKeycloak(_groups(PAGE_SIZE * MAX_PAGES + 1))
    rows, complete = await read_all_pages(
        stub,
        object(),
        "/p",
        operator=_operator(),  # type: ignore[arg-type]
    )
    assert complete is False
    assert len(rows) == PAGE_SIZE * MAX_PAGES


async def test_read_all_pages_refuses_a_page_sent_twice() -> None:
    """An endpoint that ignores first/max sends page 1 again: never complete."""
    stub = _PagedKeycloak(fixed=_groups(PAGE_SIZE))
    with pytest.raises(ValueError, match="same page"):
        await read_all_pages(stub, object(), "/p", operator=_operator())  # type: ignore[arg-type]


async def test_read_all_pages_passes_an_odd_answer_error_on() -> None:
    stub = _PagedKeycloak(fixed=ValueError("expected a JSON array"))
    with pytest.raises(ValueError, match="JSON array"):
        await read_all_pages(stub, object(), "/p", operator=_operator())  # type: ignore[arg-type]


async def test_read_all_pages_sends_every_page_as_the_caller_of_the_second_tenant() -> None:
    stub = _PagedKeycloak(_groups(150))
    caller_b = _operator(_TENANT_B)
    await read_all_pages(stub, object(), "/p", operator=caller_b)  # type: ignore[arg-type]
    assert len(stub.calls) == 2
    assert all(operator is caller_b for _, _, operator, _ in stub.calls)


async def _find(stub: _PagedKeycloak, name: str, parent: str | None = None) -> Any:
    return await KeycloakConnector._find_group(
        stub,  # type: ignore[arg-type]
        object(),  # type: ignore[arg-type]
        "r",
        name,
        parent,
        operator=_operator(),
    )


async def test_find_group_finds_a_child_past_the_first_page() -> None:
    """Keycloak sends a parent's children 10 to a page by default; page 2 counts."""
    stub = _PagedKeycloak(_groups(130, last_name="wanted"))
    found = await _find(stub, "wanted", parent="parent-id")
    assert found == {"id": "id-wanted", "name": "wanted"}
    assert stub.calls[0][0].endswith("/groups/parent-id/children")
    assert len(stub.calls) == 2


async def test_find_group_answers_none_only_after_the_whole_level() -> None:
    stub = _PagedKeycloak(_groups(130))
    assert await _find(stub, "missing") is None
    assert len(stub.calls) == 2


async def test_find_group_raises_when_the_level_is_too_long_to_read() -> None:
    stub = _PagedKeycloak(_groups(PAGE_SIZE * MAX_PAGES + 1))
    with pytest.raises(ValueError, match="not known"):
        await _find(stub, "missing")


async def test_find_group_matches_the_exact_name_only() -> None:
    """The search is a substring match: ``team-1`` must not match ``team-10``."""
    stub = _PagedKeycloak([{"id": "a", "name": "team-10"}, {"id": "b", "name": "Team-1"}])
    assert await _find(stub, "team-1") is None


@pytest.mark.parametrize("row", [None, "team", {"name": "wanted"}, {"name": "wanted", "id": ""}])
async def test_find_group_skips_rows_without_a_usable_id(row: Any) -> None:
    stub = _PagedKeycloak([row])
    assert await _find(stub, "wanted") is None


# ---------------------------------------------------------------------------
# Harbor: a vulnerability report in an unknown shape is never "no findings"
# ---------------------------------------------------------------------------

_MIME = "application/vnd.security.vulnerability.report; version=1.1"


@pytest.mark.parametrize(
    "payload",
    [
        {},  # Harbor's answer for an artifact it has not scanned
        {"some-other-type": {"no": "report"}},
        [],
        None,
        "text",
        {_MIME: "not-a-report"},
        {_MIME: {}},
        {_MIME: {"error": "scan failed"}},
    ],
)
def test_no_report_in_a_known_shape_raises(payload: Any) -> None:
    with pytest.raises(ValueError, match="not known"):
        _extract_vuln_report(payload)


@pytest.mark.parametrize(
    "findings",
    ["text", {"id": "CVE-1"}, [None], [{"id": "CVE-1"}, "junk"], 0],
)
def test_findings_in_an_unknown_shape_raise(findings: Any) -> None:
    with pytest.raises(ValueError, match="not known"):
        _report_vulnerabilities({"vulnerabilities": findings})


def test_a_report_without_a_findings_list_raises() -> None:
    with pytest.raises(ValueError, match="not known"):
        _report_vulnerabilities({})


def test_a_null_findings_list_is_a_clean_report() -> None:
    assert _report_vulnerabilities({"vulnerabilities": None, "severity": "None"}) == []


def test_a_list_of_findings_passes() -> None:
    rows = [{"id": "CVE-1"}, {"id": "CVE-2"}]
    assert _report_vulnerabilities(_extract_vuln_report({_MIME: {"vulnerabilities": rows}})) == rows
