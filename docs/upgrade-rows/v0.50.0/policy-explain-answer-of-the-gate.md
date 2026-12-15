## Note
The answer of `meho policy explain` (`POST /api/v1/policy/explain`) has no `evaluator` part. The policy gate alone gives the answer, and `today.reason` names the rule that decided. With `--file`, the gate decides with that file in the place of the stored policy. Nothing of the file is stored.

## Action
If a script reads the `evaluator` part of the answer, change it to read `answer` and `today`.
