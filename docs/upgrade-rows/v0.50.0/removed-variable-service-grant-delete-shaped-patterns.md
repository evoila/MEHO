## Note
MEHO no longer reads the install variable `SERVICE_GRANT_DELETE_SHAPED_PATTERNS`. MEHO uses its built-in list of delete names (`DELETE:*`, `*.delete`, `*.destroy`, `*.remove`, `*.purge` and `POST:/vswitch/*`); an install cannot change it. An install that still sets the variable starts and writes one warning. A pattern that the variable added no longer counts as a delete name, so a standing grant can cover an operation that only that pattern matched.

## Action
Take `SERVICE_GRANT_DELETE_SHAPED_PATTERNS` out of the install settings. If an operation that only your own pattern matched must wait for a person on every call, name it under `approvals.operations` of the policy file after the upgrade, and get that import approved first. Make new standing grants only after that.
