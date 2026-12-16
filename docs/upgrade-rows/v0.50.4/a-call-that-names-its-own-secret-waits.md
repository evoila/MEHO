## Note
A call that names its own secret in Vault for MEHO to read now waits for a person on every call. The input that holds such a name carries the schema mark `x-meho-secret-ref: true`. No standing grant, no agent rule and no run approval covers such a call, and a sensor never runs it. The approval card of such a call runs no preview, check or warning of the connector, so MEHO reads the secret only in the call a person approved; the card of a credential read still shows the Vault names the call sets (for example mount, path and key), and no other param. A connector whose card checks never read the named secret keeps them: the built-in writes below keep their cards and checks (who must approve, and the object as the approver saw it). A call that leaves the input out keeps the rules of its operation. MEHO also reads the mark from the stored schema of an operation at each call, so the rule holds for a row loaded without its registration. A mark that is not `true` or `false` stops the operation from registering, and at call time it makes every call wait.

In MEHO itself these inputs carry the mark:

- `k8s.secret.compare_to_ref`: `ref`
- `vault.kv.compare`: `paths`
- `k8s.secret.create` and `k8s.secret.update`: `string_data_secret_ref` and `data_secret_ref`
- `keycloak.user.check_login`, `keycloak.user.create` and `keycloak.user.reset_password`: `password_secret_ref`
- `keycloak.realm.update`: `smtp_password_secret_ref`
- `vault.auth.userpass.write`: `password_secret_ref`
- `linux.script.run`: `secret_env`
- `msad.user.set-password`: `password_ref`

`k8s.secret.compare_to_ref`, `vault.kv.compare`, `keycloak.user.check_login`, `keycloak.user.reset_password` and `msad.user.set-password` always set the input, so every call of them waits, also a person's call in the web console and the `operation_call` check of a runbook step.

## Action
Approve each such call in the console or the CLI. A runbook step that checks with `k8s.secret.compare_to_ref` or `vault.kv.compare` shows `awaiting_approval`; run the step again after the approval. A standing grant or agent rule that ran one of these calls at once no longer does. No grant needs to change, and no schema action.
