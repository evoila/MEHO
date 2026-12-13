## Note
The `secret_value.web_console` audit rows of the web console have two more values of `reason`. `no_connector` (with `outcome` `failed`): a Vault read on the Vault page found no Vault connector, so no read ran, and the row has no `connector_id`. `request_refused` (with `outcome` `refused`): the Operations page refused a call with `reveal_secret` before the run, for example for a ticket id that is too long; the answer is a `422`. Opening `GET /ui/vault/read` as a whole page (a browser navigation, not a request from the Vault page) gets a redirect (`303`) to `/ui/vault`: no read runs and no row is written. See https://github.com/evoila/meho/blob/main/docs/codebase/ui.md.

## Action
If a report or an alert reads the `reason` of these audit rows, add `no_connector` and `request_refused` to it. Change a bookmark or a script that opens `/ui/vault/read` as a page: open `/ui/vault`. No schema action.
