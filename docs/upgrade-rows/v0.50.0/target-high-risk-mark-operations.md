## Note
An Admin can mark a target as high risk, and a Platform Admin can take the mark off: the operations `targets.mark_high_risk` and `targets.unmark_high_risk`, the commands `meho targets mark-high-risk` and `meho targets unmark-high-risk`, and two buttons in the target edit window of the console. Both wait for approval. A take-off is refused for MEHO's own secret store, login system and database, for a mark that MEHO stored as its own, and for every Keycloak target. A mark that MEHO copies to a target at the same host counts as an Admin's mark: a Platform Admin can take it off. The approval request of a call whose risk level was raised shows one more line: "Raised: the target is high risk" or "Raised: inside MEHO".

## Action
Nothing to do. Mark the systems MEHO depends on that MEHO does not mark by itself, for example the cluster MEHO runs on.
