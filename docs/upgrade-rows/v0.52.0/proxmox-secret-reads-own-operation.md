## Note
`proxmox.api.get` refuses with `invalid_params` every path whose answer can hold a secret, and sends no request: reads inside a guest (such as `agent/file-read`), cloud-init data, consoles, and the stored logins of ACME plugins, webhooks, metric servers, IPAM and DNS servers, auth realms and the subscription. In v0.51 these calls waited for a person. The new operation `proxmox.api.get_secret` reads only these paths, declares that it reads a credential, and waits for a person on every call.

## Action
A script or agent that reads one of these paths calls `proxmox.api.get_secret` in place of `proxmox.api.get`. A sensor of such a path was already refused. No schema action.
