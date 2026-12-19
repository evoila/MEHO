## Note
An MCP session id now works only for the login, and the tenant, MEHO gave it to. A request with the `Mcp-Session-Id` of another login or from another tenant, or with an id MEHO did not give out, gets HTTP 404 and does not run, so no call shows up in the audit replay of another person's session. Session ids given out before the upgrade are refused once: the client gets HTTP 404 on its next call and starts a new session with `initialize`, as the MCP spec says. A new `PARAMS_HASH_KEY` (or, without it, a new `DATABASE_URL`) does the same. The `Meho-Session-Id` header of the CLI is no longer read on `/mcp`.

## Action
None. A client that does not start a new session after HTTP 404 needs a restart.
