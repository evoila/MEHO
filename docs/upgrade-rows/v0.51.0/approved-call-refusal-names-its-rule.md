## Note
When the rights of the one who asked refuse a call after a person approved it (for example an agent grant set to `deny` while the call waited), the answer and the audit row carry the code of that rule, such as `agent_grant_denied`, not `policy_denied`. A re-run of an operation that was removed answers `operation_not_found`, not `preview_changed`. An approved call whose stored input MEHO cannot read at its start now ends as a failed run with `approval_resume_params_unavailable`, and the request no longer stays started.

## Action
A script that looks for `policy_denied` or `preview_changed` on these answers also reads the new codes. To run such a failed call, send it again with its params or ask again.
