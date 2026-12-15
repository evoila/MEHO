## Note
From this release on, the `secret_value.web_console` audit row of the web console carries the name of the person who tried in `principal_name`, the same key as on the approval rows of the same request. MEHO writes this row for each try to show a secret value: a press on "Show value" on the value page, and a read or a call that asks for a secret value on the Vault page and the Operations page. So an audit search by a part of the person's name (`principal`) returns these rows too. An agent gets its registered name, else its client id; a service login gets its client id; a login with no name gets a row without the key. The upgrade changes no stored row. The fields and outcomes of the row are listed in https://github.com/evoila/meho/blob/main/docs/codebase/audit_query.md.

## Action
None. To find such rows of a person that an older release wrote, search by the user id.
