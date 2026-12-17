## Note
An operation imported from an API file that declares "changes rights" now has the risk level `destructive` on every target, also when it has no preview. Before, it was `dangerous`, and a standing grant or a run approval could cover it. Now a person approves each call, and the approval card says "Raised: the operation changes rights". A new standing grant or run approval list that names such an operation is refused, and one made before the upgrade covers no call of it. Operations in MEHO's own code and in connector packages keep their level. See https://github.com/evoila/meho/blob/main/docs/codebase/policy.md.

## Action
An agent or a service login that ran such an operation under a grant or a run approval now waits for a person on each call. Approve those calls in the web console, or confirm the facts of the operation again if it does not change rights. No schema action.
