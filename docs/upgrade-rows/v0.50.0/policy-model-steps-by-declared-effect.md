## Note
A step counts as a read only when its own operation declares `effect="read"`, `changes_rights=False` and a `credential` that is not `write` or `mint`. Its name (`GET:` or `HEAD:`) does not decide. An imported operation as a step counts as a write step, also when its effect is confirmed as a read. The migration inventories declare their read steps, and a Reader runs them.

## Action
In a connector package, declare `effect="read"`, `changes_rights=False` and the `credential` on every step that only reads. Otherwise MEHO counts that step as a write.
