## Note
The answer of `POST /api/v1/policy/explain` (`meho policy explain --json`) no longer has the field `engine`. The policy gate alone gives the answer.

## Action
If a script reads the field `engine`, remove that read.
