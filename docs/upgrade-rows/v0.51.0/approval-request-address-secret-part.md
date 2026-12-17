## Note
A call that waits for approval and whose inputs hold an address with a secret part (a user name and a password before the host, or a query value under a secret name such as `token` or `sig`) keeps its inputs only in the encrypted one-time store, and the stored request and its card show `[REDACTED:url_secret]` in place of the secret part. Without `APPROVAL_HANDOFF_ENCRYPTION_KEY` MEHO refuses such a call instead of letting it wait. See https://github.com/evoila/meho/blob/main/docs/codebase/approvals.md.

## Action
Set `APPROVAL_HANDOFF_ENCRYPTION_KEY` (Helm chart: `approvalHandoff`) if it is not set. A re-run of a failed run of such a call needs the params sent again. When the approval card repeats such an input, a failed run needs a new request: the re-run answers `approved_preview_used`.
