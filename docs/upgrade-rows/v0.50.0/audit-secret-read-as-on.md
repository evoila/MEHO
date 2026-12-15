## Note
The switch `AUDIT_SECRET_READ_AS` is on by default from release 0.50. After the upgrade, every audit read (REST, `meho audit`, the MCP audit tools and the web console) shows the field `secret_read_as`: the id of the login under which the secret a call used was read from the secret store, in that call or in an earlier call of the same caller. It can also be one of three fixed texts (`meho`, `check-runner`, `kept-login:reader-unknown`). It is empty when the call used no secret. MEHO wrote this column before the upgrade too, so rows of the last release can show a value.

## Action
None; a client that refuses fields it does not know must accept `secret_read_as`. To turn it off, set the switch with Helm: `extraEnv: [{name: AUDIT_SECRET_READ_AS, value: "false"}]`.
