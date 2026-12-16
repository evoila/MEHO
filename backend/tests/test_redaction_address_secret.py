# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The finder of the secret parts of an address in the inputs of a call.

Every address is built from parts when the test runs
(``_approval_address_helpers.py``).
"""

from __future__ import annotations

import time
from typing import Any

import pytest

from meho_backplane.operations._preview import without_internal_effect_keys
from meho_backplane.operations.approval_card_inputs import (
    STORED_PREVIEW_DIFFERS,
    approved_card,
    card_for_store,
    card_without_secret_inputs,
    stored_card_cleaned,
)
from meho_backplane.operations.approval_handoff import ApprovalHandoffMissingError
from meho_backplane.operations.grant_approval import CALL_FACTS
from meho_backplane.redaction.address_secret import (
    ADDRESS_SECRET_MARKER,
    address_texts,
    hide_address_secrets,
    holds_address_secret,
)

from . import _approval_address_helpers as a
from ._time_limits import wallclock_limit

_LOGIN = "reader" + ":" + a.VALUE
_M = ADDRESS_SECRET_MARKER

_WITH_SECRET: dict[str, str] = {
    "login": a.with_login(),
    "login_upper_case_scheme": a.with_login(scheme="HTTPS"),
    "login_other_scheme": a.with_login(scheme="ftp"),
    "login_two_slashes": a.with_login(scheme=None),
    "login_no_scheme": a.with_login(scheme=None, slashes=False),
    "login_no_scheme_no_path": a.with_login(scheme=None, slashes=False, path=""),
    "login_with_port": a.with_login(scheme=None, slashes=False, path=":8443/a"),
    "user_only_with_scheme": "".join(["https", "://", a.VALUE, "@", a.HOST, "/a"]),
    "user_only_two_slashes": "".join(["//", a.VALUE, "@", a.HOST, "/a"]),
    "password_with_apostrophe": a.with_login(scheme=None).replace(a.VALUE, "it's" + a.VALUE),
    "query": a.with_query("token"),
    "query_semicolon": a.with_query("token", separator=";"),
    "query_html_ampersand": a.with_query("token", separator="&amp;"),
    "query_upper_case_name": a.with_query("TOKEN"),
    "query_encoded_name": a.with_query("%74oken", separator=";"),
    "query_signature": a.with_query("X-Amz-Signature", separator=";"),
    "query_no_scheme": a.with_query("api_key", separator=";").removeprefix("https://"),
    "in_single_quotes": "'" + a.with_login(scheme=None) + "'",
    "in_a_list_text": "['" + a.with_login(scheme=None) + "','plain']",
    "after_an_option": "--source=" + a.with_login(scheme=None, slashes=False),
    "inside_a_sentence": "copy from " + a.with_login(scheme=None, slashes=False) + " today",
    "second_address_of_a_text": "https://" + a.HOST + "/a " + a.with_login(scheme=None),
    "address_as_a_query_value": "https://" + a.HOST + "/a?next=" + a.with_login(scheme=None),
    "login_escaped_slashes": a.with_login().replace("/", "\\/"),
    "login_two_escaped_slashes": a.with_login(scheme=None).replace("/", "\\/"),
    "user_only_escaped_slashes": "".join(["https:\\/\\/", a.VALUE, "@", a.HOST, "\\/a"]),
    "login_in_an_escaped_json_text": '{\\"u\\": \\"' + a.with_login().replace("/", "\\/") + '\\"}',
}

_NO_SECRET: dict[str, Any] = {
    "plain": "https://" + a.HOST + "/a/index",
    "plain_with_port": "https://" + a.HOST + ":8443/a",
    "plain_query": "https://" + a.HOST + "/a?key=7;auth=basic&page=2",
    "query_empty_value": "https://" + a.HOST + "/a?token=&page=2",
    "query_name_only": "https://" + a.HOST + "/a?token",
    "mail": "person" + "@" + a.HOST,
    "git": "git" + "@" + a.HOST + ":team/repo.git",
    "image_digest": "web:1.25" + "@" + "sha256:" + "ab12" * 16,
    "image_digest_with_registry": a.HOST + ":5000/web" + "@" + "sha256:" + "ab12" * 16,
    "image_digest_list": ",".join(["web:1.25" + "@" + "sha256:" + "ab12" * 16] * 2),
    "mail_list": ",".join(["person" + "@" + a.HOST, "team" + "@" + a.HOST]),
    "json_text_with_mail": '{"a":"b","mail":"person' + "@" + a.HOST + '"}',
    "escaped_slashes": "https:\\/\\/" + a.HOST + "\\/a\\/index",
    "windows_path": "C:\\data\\index\\",
    "time": "12:30",
    "empty": "",
    "marks_only": "?&;=#//@",
    "number": 4711,
    "none": None,
    "true": True,
    "bytes": b"reader",
}


@pytest.mark.parametrize("form", sorted(_WITH_SECRET))
def test_each_form_is_found_and_replaced(form: str) -> None:
    text = _WITH_SECRET[form]

    shown, found = hide_address_secrets(text)

    assert holds_address_secret(text)
    assert found
    assert a.VALUE not in shown
    assert _M in shown
    assert a.HOST in shown


@pytest.mark.parametrize("form", sorted(_WITH_SECRET))
def test_a_replaced_text_holds_no_secret_part_and_stays_as_it_is(form: str) -> None:
    shown, _ = hide_address_secrets(_WITH_SECRET[form])

    assert not holds_address_secret(shown)
    assert hide_address_secrets(shown) == (shown, False)


@pytest.mark.parametrize("form", sorted(_NO_SECRET))
def test_a_value_with_no_secret_part_comes_back_as_it_is(form: str) -> None:
    value = _NO_SECRET[form]

    shown, found = hide_address_secrets(value)

    assert not holds_address_secret(value)
    assert not found
    assert shown is value


def test_only_the_secret_part_is_replaced() -> None:
    assert hide_address_secrets(a.with_login())[0] == a.with_login().replace(_LOGIN, _M)
    assert hide_address_secrets(a.with_login(scheme=None, slashes=False))[0] == (
        _M + "@" + a.HOST + "/a/index"
    )
    assert hide_address_secrets(a.with_query("token", separator=";"))[0] == (
        a.with_query("token", separator=";").replace(a.VALUE, _M)
    )


def test_values_and_keys_are_read_at_any_depth() -> None:
    tree = {
        "name": "web",
        "items": [{"links": ("plain", a.with_login())}, 7, None],
        "routes": {a.with_login(scheme=None): {"deep": [[a.with_query("sig")]]}},
        3: "three",
    }

    shown, found = hide_address_secrets(tree)

    assert found
    assert holds_address_secret(tree)
    assert a.VALUE not in repr(shown)
    assert shown["name"] == "web"
    assert shown["items"][1:] == [7, None]
    assert shown[3] == "three"
    assert a.VALUE in repr(tree)


@pytest.mark.parametrize(
    "tree",
    [{}, [], {"a": {"b": [1, 2.5, None, True, "plain"]}}, {"mail": "person" + "@" + a.HOST}],
    ids=["empty_map", "empty_list", "no_address", "mail"],
)
def test_a_tree_with_no_secret_part_comes_back_as_the_same_object(tree: Any) -> None:
    shown, found = hide_address_secrets(tree)

    assert not found
    assert shown is tree
    assert not holds_address_secret(tree)


@pytest.mark.parametrize("separator", [",", ";", "|"])
def test_each_address_of_a_list_is_found_and_replaced(separator: str) -> None:
    text = a.two_logins(separator)

    shown, found = hide_address_secrets(text)

    assert found
    assert holds_address_secret(text)
    assert a.VALUE not in shown
    assert a.OTHER_VALUE not in shown
    host_and_path = "@" + a.HOST + "/a/index"
    assert shown == _M + host_and_path + separator + _M + host_and_path


@pytest.mark.parametrize("scheme", ["https", None], ids=["scheme", "no_scheme"])
@pytest.mark.parametrize("between", [",", "|", "#top,", "#top|"])
def test_the_query_of_each_address_of_a_list_is_read(between: str, scheme: str | None) -> None:
    first = "".join(["" if scheme is None else scheme + "://", a.HOST, "/a/index", "?", "page=1"])
    second = a.with_query("token", value=a.OTHER_VALUE, scheme=scheme)
    third = a.with_query("sig", separator=";", scheme=scheme)
    text = between.join([first, second, third])

    shown, found = hide_address_secrets(text)

    assert found
    assert a.VALUE not in shown
    assert a.OTHER_VALUE not in shown
    assert shown.count(a.HOST) == 3
    assert shown.startswith(first)


def test_an_address_after_a_list_entry_with_no_login_is_found() -> None:
    text = a.HOST + "/a," + a.with_login(scheme=None, slashes=False)

    assert hide_address_secrets(text)[0] == a.HOST + "/a," + _M + "@" + a.HOST + "/a/index"


@pytest.mark.parametrize("separator", [",", ";", "|"])
@pytest.mark.parametrize("lead", ["https://", "//"], ids=["scheme", "two_slashes"])
def test_a_user_part_alone_in_a_later_address_of_a_list_is_replaced(
    lead: str, separator: str
) -> None:
    text = "https://" + a.HOST + "/a" + separator + lead + a.VALUE + "@" + a.HOST + "/b"

    shown, found = hide_address_secrets(text)

    assert found
    assert holds_address_secret(text)
    assert shown == "https://" + a.HOST + "/a" + separator + lead + _M + "@" + a.HOST + "/b"


@pytest.mark.parametrize("separator", [",", ";", "|"])
def test_a_login_before_an_image_digest_in_a_list_is_replaced(separator: str) -> None:
    image = "web:1.25" + "@" + "sha256:" + "ab12" * 16
    text = a.with_login(scheme=None, slashes=False, path="") + separator + image

    shown, found = hide_address_secrets(text)

    assert found
    assert holds_address_secret(text)
    assert shown == _M + "@" + a.HOST + separator + image


@pytest.mark.parametrize("mark", [",", ";", "|"])
def test_a_password_that_holds_a_list_mark_is_replaced_whole(mark: str) -> None:
    value = a.VALUE + mark + a.OTHER_VALUE
    text = a.with_login(scheme=None, slashes=False, login_value=value)

    assert hide_address_secrets(text)[0] == _M + "@" + a.HOST + "/a/index"


def test_two_keys_that_read_the_same_after_hiding_stay_two_entries() -> None:
    first = a.with_login(scheme=None, slashes=False)
    second = a.with_login(scheme=None, slashes=False, user="writer", login_value=a.OTHER_VALUE)
    hidden = _M + "@" + a.HOST + "/a/index"
    tree = {first: "one", "name": "web", second: "two", hidden: "three"}

    shown, found = hide_address_secrets(tree)

    assert found
    assert shown == {
        hidden + " (2)": "one",
        "name": "web",
        hidden + " (3)": "two",
        hidden: "three",
    }
    assert list(shown.values()) == list(tree.values())


def test_the_texts_with_a_secret_part_are_listed_whole_and_by_address() -> None:
    link = a.with_query("sig", separator=";")
    note = "copy " + link + " to the store"
    tree = {"note": note, "plain": a.HOST, "items": [{a.with_login(): 1}]}

    texts = address_texts(tree)

    assert texts == {
        note: note.replace(a.VALUE, _M),
        link: link.replace(a.VALUE, _M),
        a.with_login(): a.with_login().replace(_LOGIN, _M),
    }


def test_a_long_text_is_read_in_step_with_its_length() -> None:
    texts = [
        "//" * 200_000 + "a:b@",
        "a:b@" * 200_000,
        "?#" * 200_000 + "//",
        "a" * 400_000 + "//" + "b" * 400_000 + "//",
        "x?" + "a=1;" * 20_000,
        "a/" + ",b:c@" * 200_000,
        "a:b@" + ",;|" * 200_000,
        "//a" + "@" * 400_000,
        "a:b@" + ("sha256:" + "a" * 32 + "@") * 20_000,
    ]

    start = time.monotonic()
    for text in texts:
        holds_address_secret(text)

    assert time.monotonic() - start < wallclock_limit(10)


def test_a_card_map_with_keys_that_are_no_text_keeps_them() -> None:
    params = {"source_address": a.with_login()}
    # A key that is no text stays as it is: such a card is never stored as JSON.
    pair = ("pair", params["source_address"])
    card = {"preview": {pair: params["source_address"], 7: "seven"}}

    shown = card_without_secret_inputs(card, op_id="example.none", params=params)

    assert shown == {"preview": {pair: a.with_login().replace(_LOGIN, _M), 7: "seven"}}


def test_the_card_echo_hides_the_address_and_the_other_fields_stay() -> None:
    # A card text shaped like a login is hidden even when no input holds it.
    params = {"source_address": a.with_login(scheme=None, slashes=False), "name": "web"}
    card = {
        "op_class": "write",
        "params_echo": dict(params),
        "preview": {"params_echo": dict(params), "user": {"id": "f:directory-7:p@" + a.HOST}},
    }

    shown = card_without_secret_inputs(
        card, op_id="example.none", params=params, resume_parent=None
    )

    hidden = {"source_address": _M + "@" + a.HOST + "/a/index", "name": "web"}
    assert shown == {
        "op_class": "write",
        "params_echo": hidden,
        "preview": {"params_echo": hidden, "user": {"id": _M + "@" + a.HOST}},
    }
    assert card["params_echo"] == params


def test_a_card_text_that_repeats_an_input_of_the_parent_is_shown_hidden() -> None:
    link = a.with_query("sig")
    parent = {"op_id": "example.parent", "params": {"vm": "vm-1"}, "state": {"link": link}}
    card = {"preview": {"note": "reads " + link, link: 1, "count": 2}, "safety_level": "caution"}

    shown = card_without_secret_inputs(card, op_id="example.none", params={}, resume_parent=parent)

    assert a.VALUE not in repr(shown)
    assert shown["preview"]["count"] == 2
    assert shown["safety_level"] == "caution"


@pytest.mark.parametrize("card", [{}, {"params_echo": None}, {"preview": "text"}, {"preview": {}}])
def test_a_card_with_no_echo_and_no_input_comes_back_equal(card: dict[str, Any]) -> None:
    assert (
        card_without_secret_inputs(card, op_id="example.none", params=None, resume_parent=None)
        == card
    )


def _spec(link: str) -> dict[str, Any]:
    return {"source": {"address": link, "path": "apps/web"}, "sync": True}


@pytest.mark.parametrize(
    "link",
    [
        a.with_query("sig", separator=";"),
        a.with_login(scheme=None, slashes=False),
        a.with_login(scheme=None),
        a.two_logins(","),
    ],
    ids=["query_semicolon", "login_no_scheme", "login_two_slashes", "list"],
)
def test_a_card_field_that_copies_a_nested_input_shows_no_secret_part(link: str) -> None:
    params = {"name": "web", "spec": _spec(link)}
    card = {"preview": {"before_spec": _spec(a.HOST), "after_spec": _spec(link)}}

    shown = card_without_secret_inputs(card, op_id="example.none", params=params)

    assert a.VALUE not in repr(shown)
    assert a.OTHER_VALUE not in repr(shown)
    assert shown["preview"]["before_spec"] == _spec(a.HOST)
    assert shown["preview"]["after_spec"] == hide_address_secrets(_spec(link))[0]
    assert card["preview"]["after_spec"] == _spec(link)


def test_a_card_field_that_holds_only_the_address_of_an_input_text_shows_it_hidden() -> None:
    link = a.with_query("sig", separator=";")
    params = {"manifest": "kind: App\nsource: " + link + "\n"}
    card = {"preview": {"source": link, "count": 2}}

    shown = card_without_secret_inputs(card, op_id="example.none", params=params)

    assert shown == {"preview": {"source": link.replace(a.VALUE, _M), "count": 2}}


def test_a_card_field_that_writes_the_address_of_an_input_in_another_way_shows_it_hidden() -> None:
    link = a.with_query("sig", separator=";")
    params = {"command": "sync --from=" + link}
    card = {"preview": {"source": link, "note": "page=1 of " + link + "#top", "count": 2}}

    shown = card_without_secret_inputs(card, op_id="example.none", params=params)

    shown_link = link.replace(a.VALUE, _M)
    assert shown == {
        "preview": {"source": shown_link, "note": "page=1 of " + shown_link + "#top", "count": 2}
    }


def test_what_meho_itself_writes_on_the_card_keeps_its_value() -> None:
    looks_like_login = a.with_login(scheme=None, slashes=False, path="")
    params = {"user_id": looks_like_login}
    own = {
        "requester_record": {"sub": looks_like_login},
        "agent_requester_record": {"sub": looks_like_login},
        "client": {"client_id": looks_like_login},
        "caller_kind": looks_like_login,
        "call_facts": {"user_id": looks_like_login},
    }
    card = {
        **own,
        "preview": {"grant": {"user_id": looks_like_login}, "user": {"id": looks_like_login}},
    }

    shown = card_without_secret_inputs(card, op_id="example.none", params=params)

    assert {key: shown[key] for key in own} == own
    assert shown["preview"] == {
        "grant": {"user_id": looks_like_login},
        "user": {"id": _M + "@" + a.HOST},
    }


def test_two_card_keys_that_repeat_two_inputs_stay_two_entries() -> None:
    first = a.with_login(scheme=None, slashes=False)
    second = a.with_login(scheme=None, slashes=False, user="writer", login_value=a.OTHER_VALUE)
    params = {"routes": {first: "main", second: "spare"}}
    card = {"preview": {"routes": {first: "main", second: "spare"}}, "params_echo": params}
    hidden = _M + "@" + a.HOST + "/a/index"

    shown = card_without_secret_inputs(card, op_id="example.none", params=params)

    two_entries = {hidden: "main", hidden + " (2)": "spare"}
    assert shown == {"preview": {"routes": two_entries}, "params_echo": {"routes": two_entries}}


def test_the_card_for_the_store_names_a_preview_that_differs_and_gives_the_built_one() -> None:
    link = a.with_query("sig", separator=";")
    params = {"spec": _spec(link)}
    built = {"after_spec": _spec(link)}
    card = {"preview": built, "params_echo": params, STORED_PREVIEW_DIFFERS: False}

    stored, kept = card_for_store(card, op_id="example.none", params=params, resume_parent=None)

    assert kept == built
    assert stored[STORED_PREVIEW_DIFFERS] is True
    assert a.VALUE not in repr(stored)
    assert approved_card(stored, {"params": params, "preview": kept}) == {
        **stored,
        "preview": built,
    }
    with pytest.raises(ApprovalHandoffMissingError):
        approved_card(stored, {"params": params})
    with pytest.raises(ApprovalHandoffMissingError):
        approved_card(stored, None)


def test_the_two_keys_that_only_the_queue_sets_stay_out_of_the_rest_and_mcp_views() -> None:
    card = {"op_id": "example.none", STORED_PREVIEW_DIFFERS: True, CALL_FACTS: {"applies": True}}

    assert without_internal_effect_keys(card) == {"op_id": "example.none"}


def test_the_card_for_the_store_keeps_a_preview_with_no_secret_input() -> None:
    params = {"source_address": a.with_login()}
    card = {"preview": {"item_id": "item-7"}, "params_echo": params, "call_facts": {"a": 1}}

    stored, kept = card_for_store(card, op_id="example.none", params=params, resume_parent=None)

    assert kept is None
    assert STORED_PREVIEW_DIFFERS not in stored
    assert "call_facts" not in stored
    assert stored["preview"] == {"item_id": "item-7"}
    assert approved_card(stored, None) is stored


def test_a_stored_card_is_cleaned_from_its_own_echo_when_the_params_are_gone() -> None:
    link = a.with_login()
    card = {
        "params_echo": {"source_address": link},
        "preview": {"from": link, "grant": {"user_id": "user-7"}},
    }
    shown_link = link.replace(_LOGIN, _M)

    cleaned = stored_card_cleaned(card, op_id="example.none", params=None)

    assert cleaned == {
        "params_echo": {"source_address": shown_link},
        "preview": {"from": shown_link, "grant": {"user_id": "user-7"}},
        STORED_PREVIEW_DIFFERS: True,
    }
    assert stored_card_cleaned(cleaned, op_id="example.none", params=None) is None
    assert stored_card_cleaned(None, op_id="example.none", params=None) is None


@pytest.mark.parametrize(
    ("raw_suffix", "expected_secret"),
    [
        pytest.param("?token=?secretpart", "?secretpart", id="leading-question-mark"),
        pytest.param("?token=prefix?secretpart", "prefix?secretpart", id="inner-question-mark"),
        pytest.param(
            "?token=prefix,?secretpart", "prefix,?secretpart", id="comma-then-question-mark"
        ),
        pytest.param(
            "?token=prefix|?secretpart", "prefix|?secretpart", id="pipe-then-question-mark"
        ),
        pytest.param(
            "?token=prefix?secretpart&keep=1", "prefix?secretpart", id="inner-qmark-before-amp"
        ),
    ],
)
def test_a_question_mark_inside_a_query_secret_value_is_hidden_whole(
    raw_suffix: str, expected_secret: str
) -> None:
    address = f"files.example.invalid/download{raw_suffix}"
    assert holds_address_secret(address) is True
    shown, found = hide_address_secrets(address)
    assert found is True
    assert expected_secret not in shown
    assert "secretpart" not in shown
    assert shown == address.replace(expected_secret, _M)

    params = {"source_address": address}
    built = {"from": address}
    card = {"preview": built, "params_echo": params}
    stored, kept = card_for_store(card, op_id="example.none", params=params, resume_parent=None)
    assert kept == built
    assert "secretpart" not in repr(stored)


def test_a_declared_hidden_param_repeated_in_preview_is_hidden_and_built_preview_kept(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from meho_backplane.broadcast.events import HIDDEN_PARAM_MARKER
    from meho_backplane.operations import approval_card_inputs as card_mod

    secret_path_url = "".join(
        ["https://", "hooks.example.invalid", "/services/T00/B00/", "PathSecretToken99"]
    )
    monkeypatch.setattr(
        card_mod,
        "hidden_stored_param",
        lambda op_id, params: "webhook_url" if op_id == "example.webhook" else None,
    )
    params = {"webhook_url": secret_path_url}
    built = {"from": secret_path_url, "action": "notify"}
    card = {"preview": built, "params_echo": params, "summary": f"Send to {secret_path_url}"}

    stored, kept = card_for_store(card, op_id="example.webhook", params=params, resume_parent=None)

    assert kept == built
    assert stored[STORED_PREVIEW_DIFFERS] is True
    assert "PathSecretToken99" not in repr(stored)
    assert stored["preview"]["from"] == HIDDEN_PARAM_MARKER
    assert stored["params_echo"]["webhook_url"] == HIDDEN_PARAM_MARKER
    assert stored["summary"] == f"Send to {HIDDEN_PARAM_MARKER}"
    assert approved_card(stored, {"params": params, "preview": kept}) == {
        **stored,
        "preview": built,
    }


@pytest.mark.parametrize(
    "parts",
    [
        pytest.param(
            ("https://", "h.example.invalid/a?next=", "https://", "h.example.invalid/b?token=", ""),
            id="nested-https-token",
        ),
        pytest.param(
            ("h.example.invalid/a?next=", "h.example.invalid/b?token=", "&z=1"),
            id="nested-schemeless-token",
        ),
        pytest.param(
            ("https://", "h.example.invalid/login?return=/dl?sig=", ""),
            id="nested-relative-sig",
        ),
        pytest.param(
            ("h.example.invalid/a?x=1?token=", ""),
            id="two-question-marks-plain-first",
        ),
    ],
)
def test_a_nested_query_secret_inside_another_query_is_hidden(parts: tuple[str, ...]) -> None:
    secret = "NestedSecret9"
    address = "".join((*parts[:-1], secret, parts[-1]))
    assert holds_address_secret(address) is True
    shown, found = hide_address_secrets(address)
    assert found is True
    assert secret not in shown
    assert _M in shown


def test_card_for_store_stays_fast_with_many_repeated_addresses() -> None:
    import time

    items = [
        "".join([f"user{i}", ":", f"pw{i}", "@", f"h{i}.example.invalid/item"]) for i in range(1500)
    ]
    params = {"items": items}
    built = {"items": list(items)}
    card = {"preview": built, "params_echo": params}

    start = time.monotonic()
    stored, kept = card_for_store(card, op_id="example.none", params=params, resume_parent=None)
    elapsed = time.monotonic() - start

    assert kept == built
    assert stored[STORED_PREVIEW_DIFFERS] is True
    assert "pw0" not in repr(stored)
    assert "pw1499" not in repr(stored)
    assert elapsed < 2.0, f"card_for_store took {elapsed:.2f}s for 1500 addresses"


def _signed_link() -> str:
    """An address whose last query parameter is the secret ``sig``."""
    return "https://" + a.HOST + "/a?sig=" + a.VALUE


@pytest.mark.parametrize(
    "written",
    [
        pytest.param("source: '" + _signed_link() + "'\n", id="single-quoted-yaml"),
        pytest.param('{"source": "' + _signed_link().replace("/", "\\/") + '"}', id="escaped-json"),
    ],
)
def test_a_preview_parsed_from_an_input_that_quotes_or_escapes_the_address_shows_no_secret(
    written: str,
) -> None:
    params = {"manifest": written}
    built = {"source": _signed_link(), "count": 2}
    card = {"preview": built, "params_echo": params}

    stored, kept = card_for_store(card, op_id="example.none", params=params, resume_parent=None)

    assert a.VALUE not in repr(stored)
    assert stored["preview"] == {"source": _signed_link().replace(a.VALUE, _M), "count": 2}
    assert stored[STORED_PREVIEW_DIFFERS] is True
    assert kept == built
    assert approved_card(stored, {"params": params, "preview": kept})["preview"] == built


@pytest.mark.parametrize(
    ("written", "shown"),
    [
        pytest.param(
            a.with_login().replace("/", "\\/"),
            "https:\\/\\/" + _M + "@" + a.HOST + "\\/a\\/index",
            id="scheme",
        ),
        pytest.param(
            a.with_login(scheme=None).replace("/", "\\/"),
            "\\/\\/" + _M + "@" + a.HOST + "\\/a\\/index",
            id="two_slashes",
        ),
        pytest.param(
            '{\\"u\\": \\"' + a.with_query("token").replace("/", "\\/") + '\\"}',
            '{\\"u\\": \\"'
            + a.with_query("token").replace("/", "\\/").replace(a.VALUE, _M)
            + '\\"}',
            id="query_value_before_an_escaped_quote",
        ),
    ],
)
def test_an_address_with_escaped_slashes_keeps_every_mark_around_the_secret(
    written: str, shown: str
) -> None:
    """Only the secret part is replaced; the JSON escapes around it stay."""
    assert hide_address_secrets(written) == (shown, True)


def test_a_stored_card_hides_a_login_written_with_escaped_slashes() -> None:
    link = a.with_login()
    written = '{"source": "' + link.replace("/", "\\/") + '"}'
    params = {"manifest": written}
    built = {"source": link, "count": 2}
    card = {"preview": built, "params_echo": params}

    stored, kept = card_for_store(card, op_id="example.none", params=params, resume_parent=None)

    assert a.VALUE not in repr(stored)
    assert stored["params_echo"]["manifest"] == written.replace(_LOGIN, _M)
    assert stored["preview"] == {"source": link.replace(_LOGIN, _M), "count": 2}
    assert kept == built
    assert approved_card(stored, {"params": params, "preview": kept})["preview"] == built


def test_the_approved_card_gives_back_the_top_level_blast_radius_as_built() -> None:
    """The top-level ``blast_radius`` copy comes back as built, and the stored card stays."""
    user_id = "f:directory:person" + "@" + a.HOST
    block = {"object": {"id": user_id}, "children": [], "irreversibility": "reversible"}
    params = {"user_id": user_id}
    card = {"preview": {"blast_radius": block}, "blast_radius": block, "params_echo": params}

    stored, kept = card_for_store(card, op_id="example.none", params=params, resume_parent=None)
    before = repr(stored)

    assert user_id not in before
    restored = approved_card(stored, {"params": params, "preview": kept})
    assert restored is not None
    assert restored["blast_radius"] == block
    assert restored["preview"] == {"blast_radius": block}
    assert repr(stored) == before


@pytest.mark.parametrize(
    "preview",
    [{"item_id": "item-7"}, "text", None],
    ids=["no_block", "not_a_map", "none"],
)
def test_the_approved_card_keeps_the_stored_top_level_block_when_the_built_preview_has_none(
    preview: Any,
) -> None:
    stored = {"preview": {"x": 1}, "blast_radius": {"object": {"id": "o-1"}}}
    stored[STORED_PREVIEW_DIFFERS] = True

    restored = approved_card(stored, {"params": {}, "preview": preview})

    assert restored is not None
    assert restored["blast_radius"] == {"object": {"id": "o-1"}}
    assert restored["preview"] == preview
