## Note
While a stored `approvals` part of the install's or a tenant's policy cannot be read (the model refuses it, or it names a level, a role or an approver MEHO does not know), every call of that install or tenant waits for a person, and only a Platform Admin approves, rejects or turns down a request. For that tenant MEHO starts no Sensor tick (the Sensor records `unknown` with `stored_policy_not_readable`), issues no work to a satellite runner, and starts no scheduled agent run (its record ends `failed` with `policy_not_readable`). A call of MEHO's own code or of a runner login stores no approval request. The web console's policy page says which stored policy cannot be read. See https://github.com/evoila/meho/blob/main/docs/codebase/policy.md.

## Action
None while every stored policy can be read. If the policy page says that a stored policy cannot be read, a Platform Admin imports a readable policy file and approves the import.
