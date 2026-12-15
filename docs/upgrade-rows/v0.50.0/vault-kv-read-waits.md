## Note
**Action needed.** `vault.kv.read` moves from risk level `safe` to `dangerous`, so a call of it waits for a person unless the agent rules, a standing grant or a run approval let it run. `vault.kv.read_hidden` returns the key names and version of a secret and never a value. The health check behind `meho status` reads its proof secret with `vault.kv.read_hidden`, so it runs at once as before.

## Action
Tell the teams whose agents read Vault secrets to use `vault.kv.read_hidden` when they need only the key names.
