## Note
An imported operation runs on a target only when it was imported under a product and connector name that the connector of that target registers, in the view of the target's tenant. The name check passes for every version label of the own name; which rules then hold is decided by the import's label, and the version label is checked by the connector's version range, as before. An operation imported under another product or connector name answers `imported_under_another_name` on such a target, also in the preview, and nothing is sent. An import under a name the connector registers runs as it does.

## Action
Import the description under a name the connector registers. The refusal message names those names.
