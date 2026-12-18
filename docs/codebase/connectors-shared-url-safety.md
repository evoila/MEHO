# Connector URL paths: `vendor_segment()` and `vendor_path()`

## Overview

`backend/src/meho_backplane/connectors/_shared/url_safety.py` checks a
value before a connector puts it into the path of a vendor request, for
example the `{id}` in `/api/vms/{id}`. A value such as `../admin` or
`a%2fb` could move the request to another path on the vendor. The helper
refuses it instead.

- `vendor_segment(value)` checks one path part and returns it
  percent-encoded (`quote(value, safe="")`), so `:`, `;` or `@` stay
  inside that one part.
- `vendor_path(*parts)` checks every part, fixed parts too, and joins them
  into one path that starts with `/`. No parts at all is refused.

## What is refused

A value is refused when it:

| Rule | `reason` |
|---|---|
| is not a `str` (`None`, `bytes`, numbers, `bool`) | `wrong_type` |
| is empty | `empty` |
| is `.` or `..` | `dot_segment` |
| holds `/`, `\`, `?` or `#` | `separator` |
| holds `%` (so no `%2f`, `%2e%2e`, `%252f`) | `encoded` |
| holds a space, tab, line break, null byte or other control character | `whitespace_or_control` |
| holds a non-ASCII character (look-alike slashes, wide spaces) | `non_ascii` |

Callers pass raw values, never encoded ones. A value is never changed to
make it pass.

## The error

A refused value raises `UnsafePathSegmentError` (a `ValueError`). The message
is always `a URL path part is not safe to send to the vendor (<reason>)`.
It never holds the value, because the value may be a secret passed by
mistake. The error has no cause or context that could hold it either.

## Status

This slice adds the helper and its tests only. No connector uses it yet,
and the connector-kit version is unchanged. The Keycloak connector keeps
its own `quote_segment` (`connectors/keycloak/_paths.py`), which encodes
instead of refusing.

## Tests

`backend/tests/test_connector_url_safety.py`: safe values, every refusal
rule, wrong types, and a made-up secret that must not show up in the
error, its traceback or the logs.
