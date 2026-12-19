## Note
The network rules of the built-in OpenBao and the built-in Keycloak are now on by default (`coreVault.networkPolicy.enabled` and `coreKeycloak.networkPolicy.enabled`). Only MEHO's own pods reach OpenBao on port 8200. Only MEHO's own pods and the namespace in `networkPolicy.ingressControllerNamespace` reach Keycloak on port 8080, and no pod reaches Keycloak's port 9000. Each rule needs a network plugin that enforces network rules.

## Action
Check that `networkPolicy.ingressControllerNamespace` names the namespace of your ingress controller, or browser and CLI logins stop with 504. If your ingress controller does not run in one namespace (for example OpenShift's router on the host network), set `coreKeycloak.networkPolicy.enabled: false` or list it in `coreKeycloak.networkPolicy.extraFrom`. If another pod of yours calls OpenBao or Keycloak, list it in `coreVault.networkPolicy.extraFrom` or `coreKeycloak.networkPolicy.extraFrom`.
