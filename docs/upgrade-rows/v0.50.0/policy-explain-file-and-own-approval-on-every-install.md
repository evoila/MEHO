## Note
`meho policy explain` (`POST /api/v1/policy/explain`) accepts a policy file (`--file`) on every install: a valid file gets the explanation, no longer HTTP 422. For a call that waits, the answer now holds the part `own_approval` (may the person who asked approve the request of their own call) on every install. The fields `classification.entries`, `category` and `labels` of the answer stay empty: no call reads the classification.

## Action
No action. A script that expected HTTP 422 for `--file` now gets the explanation.
