## Note
MEHO no longer reads the install variable `POLICY_ENGINE_SHADOW`. The old policy evaluator never runs, so MEHO stores no shadow result and writes no `policy_shadow_mismatch` log line. The read route `GET /api/v1/audit/policy-shadow` answers zero counts and an empty list of differences. An install that still sets the variable starts and writes one warning.

## Action
Take `POLICY_ENGINE_SHADOW` out of the install settings (Helm: remove `config.policy.engineShadow` from your values file before the upgrade). Use `meho policy explain` to see the rule of a call.
