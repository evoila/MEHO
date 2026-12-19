## Note
A gcloud target may only act as a service account that the new setting `GCLOUD_IMPERSONATION_BY_TENANT` (through the chart's `extraEnv`) lists for the target's tenant, as comma-separated `<tenant-uuid>=<service-account-email>` pairs. All tenants share the server's own Google identity, so without this list one tenant could name another tenant's service account. When the setting is empty, every gcloud call is refused with `connector_error: GcloudImpersonationNotAllowedError`. A wrong entry stops MEHO from starting. gcloud list calls now stop with an error after 100 pages, and a Google answer over the connector byte cap is refused.

## Action
If you use gcloud targets: for each tenant, run `meho tenants use <tenant>`, then `meho targets list --json`, and note the `gcp_impersonate_sa` of each gcloud target. Set `GCLOUD_IMPERSONATION_BY_TENANT` to one `<tenant-uuid>=<service-account-email>` pair for each of them, then restart MEHO. Without gcloud targets, no action is needed.
