## Note
The MEHO pod now reads its settings from the new ConfigMap `<release>-settings`, a normal object of the Helm release. So `helm upgrade --no-hooks` now changes the settings too, and `helm uninstall` deletes it. `<release>-config` stays as a Helm hook with the same data, for the migration Job.

## Action
None. If your own scripts read or change `<release>-config` to change the settings of the running pod, change `<release>-settings` instead.
