## Note
A Google Cloud target (`gcloud`) now impersonates its service account only when the new setting `GCLOUD_IMPERSONATE_SA_BY_TENANT` lists that account for the target's tenant, so one tenant cannot act as another tenant's service account. The setting is empty by default, and then every Google Cloud call is refused. A wrong entry stops MEHO from starting. Google lists that do not end within 50 pages now fail instead of coming back cut short.

## Action
If you have Google Cloud targets, set `GCLOUD_IMPERSONATE_SA_BY_TENANT` through the chart's `extraEnv` to comma-separated `<tenant-id>=<service-account-email>` pairs, one for each service account a tenant's targets impersonate, then restart MEHO. Without Google Cloud targets, no action is needed.
