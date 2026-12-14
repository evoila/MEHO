## Note
MEHO no longer makes sandbox delete grants. When the upgrade runs its database step (migration `0206`), every live sandbox delete grant ends. With your own PostgreSQL, Helm runs the database step while the 0.49 server keeps serving, so a sandbox delete grant made in that time stays live. It covers no call: 0.50 reads no sandbox delete grant. A delete waits by its risk level, like every other call.

## Action
Use a standing grant or the agent rules where an automation must run deletes that are not `destructive`.
