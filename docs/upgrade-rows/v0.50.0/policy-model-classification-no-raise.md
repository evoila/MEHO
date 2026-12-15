## Note
A risk level or an "always wait" set in the old classification part of a policy file no longer changes whether a call waits. The decision reads only the `agents`, `limits` and `approvals` parts of a stored policy file. With no stored file, the install uses the default policy file.

## Action
For each operation whose level you raised in the classification part, make a per-operation raise instead (`meho connector edit-op`). For each operation that must wait on every call, name it under `approvals.operations` of the policy file.
