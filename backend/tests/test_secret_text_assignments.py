# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""The text step hides a secret-named field written as ``key=value``.

A ``.env``, INI or ``.properties`` file, an AWS credentials file and a shell
script write a field as ``key=value`` or ``key = value``. The text step
(:func:`~meho_backplane.redaction.secret_text.hide_secret_text`) hides the
value of such a line when its key is a secret name, with the same name rule
as for ``key: value`` and no length floor. A line whose key is not a secret
name stays as it is, and so do the texts that only look like such a line.
"""

from __future__ import annotations

import pytest

from meho_backplane.redaction.secret_fields import SECRET_FIELD_MARKER
from meho_backplane.redaction.secret_text import hide_secret_text, hide_secret_text_leaves

_HIDDEN = SECRET_FIELD_MARKER


@pytest.mark.parametrize(
    ("text", "hidden"),
    [
        ("dbPassword=x1madeupA1\n", f"dbPassword={_HIDDEN}\n"),
        ("password=ab12cd\n", f"password={_HIDDEN}\n"),
        ("aws_secret_access_key = x1madeupB2\n", f"aws_secret_access_key = {_HIDDEN}\n"),
        ("jwtSecret=x1madeupC3", f"jwtSecret={_HIDDEN}"),
        ("encryptionKey=x1madeupD4\n", f"encryptionKey={_HIDDEN}\n"),
        ("export DB_PASSWORD=x1madeupE5\n", f"export DB_PASSWORD={_HIDDEN}\n"),
        ("  - DB_PASSWORD=x1madeupF6\n", f"  - DB_PASSWORD={_HIDDEN}\n"),
        ("# password=x1madeupG7\n", f"# password={_HIDDEN}\n"),
        ("password=a=b=c\n", f"password={_HIDDEN}\n"),
        ("PGPASSWORD=x1madeupH9 pg_dump app; id\n", f"PGPASSWORD={_HIDDEN} pg_dump app; id\n"),
        ("PASSWORD='x1 madeup' run\n", f"PASSWORD={_HIDDEN} run\n"),
        ("password = my madeup phrase\n", f"password = {_HIDDEN}\n"),
    ],
    ids=[
        "camel-case",
        "short-value",
        "spaces-around",
        "no-line-break",
        "encryption-key",
        "export",
        "list-item",
        "comment",
        "value-with-equals",
        "command-line-keeps-its-words",
        "quoted-value",
        "ini-value-with-spaces",
    ],
)
def test_a_secret_named_assignment_line_is_hidden(text: str, hidden: str) -> None:
    assert hide_secret_text(text) == hidden


def test_a_file_keeps_its_other_lines() -> None:
    text = "[db]\nhost=db.example.test\nuser=app\npassword=x1madeupH8\nport=5432\n"

    assert hide_secret_text(text) == (
        f"[db]\nhost=db.example.test\nuser=app\npassword={_HIDDEN}\nport=5432\n"
    )


@pytest.mark.parametrize(
    "text",
    [
        # A URL query inside a log line: the key does not start the line.
        "GET /login?user=app&password=x1madeup HTTP/1.1 200\n",
        # An export of a key that is no secret name.
        "export PATH=/usr/local/bin\n",
        # A plain sentence with "=".
        "The limit was set so that a=b holds for every run.\n",
        # A comparison, not an assignment.
        "password==expected\n",
        # A value that is no secret.
        "password=\npassword=true\n",
        # An empty value on a command line: the next word is the command.
        "PASSWORD= run app\n",
    ],
    ids=[
        "url-in-a-log-line",
        "export-of-a-plain-key",
        "sentence",
        "comparison",
        "no-secret",
        "empty-value-on-a-command-line",
    ],
)
def test_a_text_that_only_looks_like_an_assignment_stays(text: str) -> None:
    assert hide_secret_text(text) == text


def test_the_yaml_and_json_forms_stay_hidden() -> None:
    assert hide_secret_text("db:\n  password: x1madeupJ9\n") != "db:\n  password: x1madeupJ9\n"
    assert "x1madeupJ9" not in hide_secret_text('{"password": "x1madeupJ9"}')


def test_an_assignment_inside_a_configmap_text_is_hidden() -> None:
    manifest = (
        "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: app\ndata:\n"
        "  app.ini: |\n    [db]\n    host=db\n    password=x1madeupK1\n"
    )

    hidden = hide_secret_text(manifest)

    assert "x1madeupK1" not in hidden
    assert "host=db" in hidden


def test_every_string_of_an_answer_is_read() -> None:
    answer = {"files": [{"name": "f0", "content": "dbPassword=x1madeupL2\n"}], "count": 1}

    assert hide_secret_text_leaves(answer) == {
        "files": [{"name": "f0", "content": f"dbPassword={_HIDDEN}\n"}],
        "count": 1,
    }
