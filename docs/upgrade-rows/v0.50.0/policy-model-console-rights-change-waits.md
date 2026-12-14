## Note
An Admin's own change of rights in the web console waits for approval, like every other call of its risk level. This holds for the Keycloak writes that change rights, a policy import and a classification change. The Admin who asked approves the waiting request in the web console. In MEHO's own login realm only a platform admin approves it. A Keycloak write in a protected realm (MEHO's own login realm, `master`, or the admin realm of the target) never runs at once: it waits for a person for every kind of caller and with every policy file.

## Action
After you ask for a change of rights in the web console, open the request on the Approvals page and approve it there.
