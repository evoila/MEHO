## Note
Install form 2 (the Linux server) has a new command: `sudo meho-host keycloak-console on`. It opens the Keycloak admin console on the MEHO address. There you add people, connect an AD or LDAP directory and put people in their groups. The command also writes the login of the console admin to `/var/lib/meho/console-admin-password`, for root only. `sudo meho-host keycloak-console off` closes the console and deletes that file. `sudo meho-host check` shows a warning while the console is open. An update writes the key `keycloak_console` to `/etc/meho/install.json` and `coreKeycloak.ingress.exposeAdmin` to `/etc/meho/values-place.yaml`. It keeps the console open or closed, as it was. The first update with this version keeps it closed. See https://evoila.github.io/meho/latest/install/form-2-linux-server/#add-more-people.

## Action
None.
