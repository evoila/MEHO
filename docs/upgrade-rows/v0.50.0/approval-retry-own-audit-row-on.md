## Note
The switch `APPROVAL_RETRY_OWN_AUDIT_ROW` is on by default from release 0.50. After the upgrade, a retry with the same `idempotency_key` that gets the waiting (or approved) request writes its own `approval.reuse` audit row. The row names the reused request and the session of the retry. The `audit_id` in the answer of the retry is this new row, not the row of the first call. There is still no second `approval.pending` event.

## Action
A script that reads the `audit_id` of a retry gets the retry's own row; the first call's row is its `parent_audit_id`. To turn it off, set the switch with Helm: `extraEnv: [{name: APPROVAL_RETRY_OWN_AUDIT_ROW, value: "false"}]`.
