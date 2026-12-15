## Note
When a connector id matches two copies (your tenant's copy and the install-wide copy) and the request names no copy, `POST /api/v1/connectors/{connector_id}/groups/{group_key}/confirm-attributes` and `meho connector confirm-group` answer `409 connector_scope_ambiguous`, name both copies and confirm nothing; the console's review drawer gives the same answer. With your tenant's old copy under a former product name next to the install-wide copy, a confirm that names no copy also answers `409 connector_scope_ambiguous`. Name the copy with the REST query `prefer` (`tenant`, `builtin` or `legacy`) or with `meho connector confirm-group --prefer`. With one copy nothing changes.

## Action
Name the copy with `prefer`: a script that confirms groups on an install where a connector id matches two copies must add `?prefer=tenant` or `?prefer=builtin` to the REST call, or `--prefer tenant` or `--prefer builtin` to `meho connector confirm-group`.
