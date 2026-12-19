# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group

"""Every encoded copy of a secret that a vendor or proxy may send back.

Tests that check a secret is kept out of an error use these copies. Each one
must differ from the secret itself, else the test checks nothing new, so a
test secret needs a space, ``&``, ``/``, a quote, ``+``, ``*`` and a non-ASCII
letter (:func:`echo_forms` checks that).
"""

from __future__ import annotations

import html
import json
import re
from urllib.parse import quote, quote_plus

#: Characters an HTML encoder may write as a numeric entity.
_HTML_SPECIAL = "&<>\"'/"


def _lower_hex(text: str) -> str:
    return re.sub(r"%[0-9A-F]{2}", lambda match: match.group().lower(), text)


def echo_forms(secret: str) -> dict[str, str]:
    """The copies of *secret*, by name; raises when one is the same as the secret."""
    json_escaped = json.dumps(secret)[1:-1]
    json_utf8 = json.dumps(secret, ensure_ascii=False)[1:-1]
    forms = {
        "json escaped": json_escaped,
        "json escaped with \\/": json_escaped.replace("/", "\\/"),
        "json escaped, non-ASCII as is": json_utf8,
        "json escaped, non-ASCII as is, with \\/": json_utf8.replace("/", "\\/"),
        "url encoded": quote(secret, safe=""),
        "url encoded, lower-case hex": _lower_hex(quote(secret, safe="")),
        "url encoded, / kept": quote(secret),
        "form encoded": quote_plus(secret, safe=""),
        "form encoded, * kept (Java)": quote_plus(secret, safe="*"),
        "html escaped": html.escape(secret),
        "html decimal entities": "".join(
            f"&#{ord(c)};" if c in _HTML_SPECIAL else c for c in secret
        ),
        "html hex entities": "".join(
            f"&#x{ord(c):x};" if c in _HTML_SPECIAL else c for c in secret
        ),
        "html with &apos;": html.escape(secret).replace("&#x27;", "&apos;"),
    }
    same = [name for name, form in forms.items() if form == secret]
    if same:
        raise ValueError(f"the test secret is not changed by: {same}")
    return {"as is": secret, **forms}
