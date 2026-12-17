## Note
`requires_approval` now says whether the call of the one who asks waits. In a preview it is `true` exactly when `policy_verdict` is `needs-approval`, and `false` for a call that runs at once or is refused. In `list_operation_groups` and `search_operations` it is the answer for the caller by the default policy, so a `caution` operation now says `true` for a token, an agent or a service login. Before, both showed the stored setting. `meho connector review` keeps the stored setting in `requires_approval` and adds the field `token_call_waits` (the `tok` column).

## Action
A script that read `requires_approval` of a list or a preview as the stored setting reads it from `meho connector review` instead. No schema action.
