## Note
On a Linux server and on the appliance, the update with `install.sh` stops with one `[FAIL]` line, before it changes anything, when the new download does not have a connector package that is installed. `sudo meho-host check` names the installed packages in its line `connector-packages`. A new version of the same package is a normal update. The first update of an install made before 0.50.0 cannot check the packages, because its install record does not list them, and says so in a `[note]` line.

## Action
Update with the download that has the connector packages of the install. To update without them, run `install.sh` again with `--confirm-connector-removal`: their connectors then show `no-package`, and their operations are hidden until the packages are installed again. See https://evoila.github.io/meho/latest/install/form-2-linux-server/#update.
