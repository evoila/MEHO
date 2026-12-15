## Note
A run approval covers a call only with the role that the person who approved it has at the call. MEHO reads that role from its sign-in realm with its Keycloak admin client. A move to a lower group counts after at most one minute. Where MEHO cannot read the role, the role stored at the approve counts.

## Action
None. To have the role of the day count, set up MEHO's Keycloak admin client (`KEYCLOAK_ADMIN_URL`, `KEYCLOAK_ADMIN_CLIENT_ID`, `KEYCLOAK_ADMIN_CLIENT_SECRET`), and keep the `meho_tenant` values on the role groups, as the shipped realm does.
