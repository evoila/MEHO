## Note
An imported operation runs on a target only when it was imported under a name that holds the safety rules MEHO's code keeps for the connector of that target (its safety floor, its corrections of the API file, its marks, and the catalog's overlay and allow list). An operation imported under another name answers `imported_under_another_name` on such a target, also in the preview, and nothing is sent. A connector with no such rule runs an import under any name, and an import under the connector's own name runs as it does.

## Action
Import the description under the connector's own name.
