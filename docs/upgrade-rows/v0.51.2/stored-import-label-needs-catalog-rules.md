## Note
An imported operation that an older release stored without the catalog's safety rules for its version label no longer runs. A call or preview of a row under a label that belongs to none of the product's catalog versions (for example `0.2.0` when the catalog has `0.1.0`) is refused with `unknown_version_label`. A row stored before v0.50.2 under a label more exact than its catalog version (for example `9.0.2` for `9.0`) is refused with `rules_not_applied`, and so is a row whose stored catalog version is not the one the catalog now gives its label. Nothing is sent and no approval request is made; the rows stay stored.

## Action
For `rules_not_applied`, import the same API file again under the same label. For `unknown_version_label`, import the API file under a label that starts with one of the catalog versions the refusal names, switch on its operations, and remove the old import when you no longer need it.
