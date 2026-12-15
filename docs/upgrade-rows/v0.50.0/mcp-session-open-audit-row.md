## Note
A new MCP session writes one audit row, `mcp.session_open`, with the event class `security_event`, when the session has a chosen tenant. A login with several tenants can get a session id before it chooses a tenant; such a session writes no row. The row holds the name the client tool gives for itself, marked as self-declared, so a filter on security events returns these rows too. If the row cannot be written, the session does not start.

## Action
If you read security events, expect one `mcp.session_open` row for each new MCP session that has a chosen tenant. A session with no chosen tenant has no such row; that is not an audit fault.
