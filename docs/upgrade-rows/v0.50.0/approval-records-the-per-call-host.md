## Note
An approval request records the per-call host (`fqdn`) that the call named for its target, and the approval card shows it as "Host". Every run after the approval uses that host: the agent's wait, the console resume and the re-run. A host in the agent's call that is not the recorded one is refused with `not_the_approved_call`. A step's request also records the target of its parent, so the parent runs again on its own target. A per-call `fqdn` must be a plain host name; a value with a port, a user part, a path or a query is refused with the answer that says so (`target_host_invalid`).

## Action
Fix every stored check (sensor) whose target names an `fqdn` that is not a plain host name, for example one with a port: after the upgrade such a check reads `unknown` with the reason `target_host_invalid` until its target holds a plain host name. A stored check whose host field is empty (`"fqdn": ""`) also reads `unknown` after the upgrade; set a host or take the field out.
