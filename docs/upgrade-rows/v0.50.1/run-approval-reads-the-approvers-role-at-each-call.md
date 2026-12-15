## Note
A run approval covers a call only with the role that the person who approved it has at the call. MEHO reads that role from its sign-in realm with its Keycloak admin client, which needs the `view-users` role of the `realm-management` client. A move to a lower group counts after at most one minute. When a read fails, the last role MEHO read for that person counts; the role stored at the approve counts only when MEHO has not read the role since it started. In a realm whose groups carry `tenant_id` and `tenant_role` but no `meho_tenant`, MEHO reads the role from `tenant_role`.

## Action
Set up MEHO's Keycloak admin client (`KEYCLOAK_ADMIN_URL`, `KEYCLOAK_ADMIN_CLIENT_ID`, `KEYCLOAK_ADMIN_CLIENT_SECRET`) to have the role at the call count. Without it, MEHO writes a warning at start, and the role stored at the approve counts.
