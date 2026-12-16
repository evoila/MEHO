## Note
A call that names its own secret in Vault for MEHO to read now waits for a person on every call. The input that holds such a name carries the schema mark `x-meho-secret-ref: true`. No standing grant, no agent rule and no run approval covers such a call, and a sensor never runs it. The approval card of such a call runs no preview, check or warning of the connector, so MEHO reads the secret only in the call a person approved. A call that leaves the input out keeps the rules of its operation. In MEHO itself this holds for `k8s.secret.compare_to_ref`: its `ref` input names the Vault copy, so every call of it waits, also a person's call in the web console and the `operation_call` check of a runbook step.

## Action
Approve each `k8s.secret.compare_to_ref` call in the console or the CLI. A runbook step that checks with `k8s.secret.compare_to_ref` shows `awaiting_approval`; run the step again after the approval. No grant needs to change, and no schema action.
