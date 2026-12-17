# Form 3: your Kubernetes

This page is for MEHO 0.50.0 and newer. Release 0.50.0 is the first one
with the ConfigMap `meho-core-ca` (Step 5) and the option `--ca-file` of
`meho login` (Step 6). With v0.49.0 or older, these two steps fail.

This chapter takes you from a Kubernetes cluster to a running MEHO and
a successful `meho login`. Follow it from top to bottom. The Helm chart
brings its own PostgreSQL (the database, with pgvector), Keycloak (the
login server) and OpenBao (the password safe, an open-source fork of
Vault). You bring none of them. The chart connects them and makes every
password and key.

Not sure this is your form? See
[Which install form is right for you?](which-form.md).

To connect your own PostgreSQL, Keycloak or Vault instead, use
[Bring your own parts](index.md#part-b-bring-your-own-parts-expert-path).
This chapter does not need it.

Only want to try MEHO first? [Try MEHO on your laptop](try-on-laptop.md)
needs no cluster and no DNS name.

## Step 1: Check what you need

| You bring | Requirements |
|---|---|
| **Kubernetes cluster** | Kubernetes 1.28 or newer, with an ingress controller (the examples use ingress-nginx; k3s and RKE2 bring Traefik: then change the ingress class, the controller namespace and two network rules, see [k3s](#k3s)) and a default storage class. The built-in parts keep their data on disks the cluster makes. |
| **Helm** | [Helm](https://helm.sh/) 3.8 or newer on your workstation, so it can install from an OCI registry. Helm 4 is recommended. |
| **Tools on your workstation** | `kubectl` for your cluster, `curl` and `jq`. Steps 5 and 6 use them. |
| **A DNS name** | A hostname for MEHO, for example `meho.example.com`, that points to your ingress controller. It must resolve through real DNS, for every person who uses MEHO and inside the cluster. A name that is only in the `/etc/hosts` file of your workstation is not enough: the logins of other people and MEHO's own checks of its address then fail. |
| **Cluster capacity** | With the default values, all parts together (MEHO, PostgreSQL, Keycloak, OpenBao and Valkey) ask for 0.77 CPU and 2.2 GiB of memory (requests). They may use up to 4.2 CPU and 5.1 GiB of memory (limits). They need 20 GiB of disk: 10 GiB for PostgreSQL and 10 GiB for OpenBao. Short setup jobs and the migration step run at install and upgrade. Each asks for 0.05 CPU and 256 MiB, so leave a little room. Bigger estates need more. See `values.yaml` to change each part. |
| **A browser** | The web console is built with Tailwind CSS 4, which is made for Chrome 111, Safari 16.4 and Firefox 128 or newer. Use a browser at least that new. |
| **A second platform admin** | Plan for a second platform admin. One platform admin is enough: as a platform admin you approve your own changes of rights, also in MEHO's own login realm. A second platform admin is good practice, in case the first one loses access, and for the one change only another person approves: a new password for your own login. MEHO refuses some changes in its own login realm completely. The approvals guide lists them. See [who approves a change of rights](../guides/approvals-and-break-glass.md#changes-of-rights-need-another-admin). |

Everything else ships inside the Helm release: the activity-feed store
(Valkey), the database migrations and the operations catalog.

### Which ingress controller does your cluster have?

The chart is set up for [ingress-nginx](https://kubernetes.github.io/ingress-nginx/)
in the namespace `ingress-nginx`. With another controller, the network
rules of the chart block the way in to MEHO and to its login page, until
you set the values for your controller. Find out what your cluster has:

```bash
# The ingress classes and the controller of each.
kubectl get ingressclass
# The namespace where the controller pods run.
kubectl get pods -A | grep -i -E 'ingress|traefik|router'
```

Then use the row of your controller:

| Your controller | What to set |
|---|---|
| ingress-nginx in the namespace `ingress-nginx` | The values file of Step 3 fits as it is. It sets the class `nginx`, and the labels and the port of the controller pods of the ingress-nginx Helm chart (`app.kubernetes.io/name: ingress-nginx`, `app.kubernetes.io/component: controller`, port `443`). MEHO needs them to check its own certificate. |
| Traefik on k3s | Use the example file of [k3s](#k3s). |
| Traefik that you installed yourself, for example from its Helm chart | Use the values of [Traefik that you installed](#traefik-that-you-installed) below. |
| Traefik on VKS | Use the example file of [VKS](#vks-vsphere-kubernetes-service). |
| The router of OpenShift | Use [Install MEHO on OpenShift by hand](form-3-openshift.md). |
| Any other controller, or ingress-nginx in another namespace | Set `ingress.className` to the class name from `kubectl get ingressclass`, and `networkPolicy.ingressControllerNamespace` to the namespace of the controller pods. In the `networkPolicy` block of Step 3, put the labels and the HTTPS port of your controller pods in place of those of ingress-nginx (for ingress-nginx in another namespace, they stay). If the controller is Traefik under another class name than `traefik`, or Traefik is the default class of the cluster and `ingress.className` is empty, also set the annotation `traefik.ingress.kubernetes.io/router.entrypoints: websecure` as in [Traefik that you installed](#traefik-that-you-installed). See [Tell the chart where your ingress controller runs](#tell-the-chart-where-your-ingress-controller-runs). |

#### Traefik that you installed

In your `values.yaml` of Step 3, these two blocks take the place of its
`ingress:` block and of its `networkPolicy:` block. A file has each key
only once: do not add a second `ingress:` or `networkPolicy:` line.

```yaml
ingress:
  enabled: true
  className: traefik
  annotations:
    # HTTPS only. Without it, Traefik also serves MEHO and its login page
    # on plain HTTP, with no redirect.
    traefik.ingress.kubernetes.io/router.entrypoints: websecure
  host: meho.example.com
  tls:
    enabled: true
    secretName: ""

networkPolicy:
  # The namespace where the Traefik pods run.
  ingressControllerNamespace: traefik
  ingressControllerEgress:
    # The label of the Traefik pods, and the pod port of the HTTPS entry
    # point. Both are the defaults of the Traefik Helm chart.
    podLabels:
      app.kubernetes.io/name: traefik
    port: 8443
```

Keep the other lines of Step 3. Put your own host name and TLS Secret
in the `ingress:` block, as in Step 3. If your Traefik runs in another
namespace, put that namespace in place of `traefik`. The rules of
[Let MEHO reach the systems it manages](#let-meho-reach-the-systems-it-manages)
go under this `networkPolicy:` key too.

#### No ingress controller yet

MEHO needs an ingress controller. If the cluster has none, this command
installs ingress-nginx from its Helm chart, in the namespace
`ingress-nginx`. The values file of Step 3 fits it as it is:

```bash
helm upgrade --install ingress-nginx ingress-nginx \
  --repo https://kubernetes.github.io/ingress-nginx \
  --version 4.15.1 \
  --namespace ingress-nginx --create-namespace \
  --wait --timeout 5m
```

The controller gets a Service of type LoadBalancer. Point your DNS name
to its address (`kubectl -n ingress-nginx get svc ingress-nginx-controller`,
under `EXTERNAL-IP`). A cluster with no load balancer (for example kind)
gives it no address. There, also pass
`--set controller.hostPort.enabled=true --set controller.service.type=ClusterIP`,
so the controller listens on the ports 80 and 443 of the node, as in
[Try MEHO on your laptop](try-on-laptop.md). On kind, this works only if
the cluster was made with the ports 80 and 443 passed to the node, as in
[Step 1 of that page](try-on-laptop.md#step-1-make-the-cluster).

On VKS (vSphere Kubernetes Service), read the
[VKS notes](#vks-vsphere-kubernetes-service) first.

## Step 2: Decide the hostname and the certificate

MEHO serves one hostname, set as `ingress.host`. The chart derives the
MCP audience from it. The MCP audience is the name every agent token
must be made for.

You can leave the certificate empty. Then the install makes a
self-signed certificate. Or name your own TLS Secret. If your company
uses an internal certificate authority, read
[TLS and ingress](tls-ingress.md).

## Step 3: Write your values file

Create `values.yaml`:

```yaml
image:
  # Pin an immutable tag: v<x.y.z> for a release (see
  # https://github.com/evoila/meho/releases).
  tag: "<REPLACE: a release tag>"

ingress:
  enabled: true
  # The class of your ingress controller. k3s and RKE2 use traefik: see
  # the notes for your platform.
  className: nginx
  host: meho.example.com
  tls:
    enabled: true
    # Empty: the install makes a self-signed certificate in the Secret
    # meho-core-tls. Or name your own TLS Secret here.
    secretName: ""

coreKeycloak:
  hostname: meho.example.com      # the same value as ingress.host
  # A UUID you pick once for your first tenant, and keep.
  # For example, make one with: uuidgen | tr 'A-Z' 'a-z'
  firstTenantId: "<REPLACE: a new UUID>"

# The web console at https://meho.example.com/ui/. It is off by default.
# The install makes the Secret that holds its login secret.
uiConsole:
  enabled: true
config:
  uiKeycloakClientId: meho-web

# For ingress-nginx from its Helm chart: MEHO reaches its own address
# through the controller pods. With another controller, use the values
# of its row in Step 1.
networkPolicy:
  ingressControllerEgress:
    podLabels:
      app.kubernetes.io/name: ingress-nginx
      app.kubernetes.io/component: controller
    port: 443
```

That is all. Leave `postgres.credentialsSecret`, `vault.address`,
`config.vaultAddr`, `config.keycloakIssuerUrl` and `keycloak.issuer`
empty. The chart sets them, and Helm stops with an error that names the
key if you set one. You never type a database password.

### Tell the chart where your ingress controller runs

The network rules let only one namespace reach MEHO. The default is
`ingress-nginx`. If your controller runs in another namespace, set
`networkPolicy.ingressControllerNamespace` to it. Without it, the
controller is blocked.

MEHO also needs to reach its own address, `ingress.host`. The first-start
checks `dns` and `certificate` use it. Name the pods of your ingress
controller in `networkPolicy.ingressControllerEgress.podLabels`, and the
port of their HTTPS entry point in `networkPolicy.ingressControllerEgress.port`
(the default is 8443). With no labels, MEHO has no rule for its own
address. [Traefik that you installed](#traefik-that-you-installed) shows both keys for Traefik.

### Give hosted agents a model (optional)

Hosted agents and the sensor investigator need a model and its key. Set
`agent.modelBackend`: `anthropic` (the default), `openai` for an
OpenAI-compatible server such as vLLM, `bedrock`, or `vcf-paif`. Then
give the key:

- **Anthropic:** set `agent.enabled: true` and `agent.secretName` to a
  Secret that holds the key (under `api_key`, or the name in
  `agent.secretKey`).
- **OpenAI-compatible server:** set `agent.openai.enabled: true`,
  `agent.openai.baseUrl`, `agent.openai.defaultModel` and
  `agent.openai.secretName`.

Without a model and key, every agent run fails at the start. Every tier
of every agent uses the one backend you set here.

### Let MEHO reach the systems it manages

The network rules of the chart are on by default. They let MEHO reach
its own parts and DNS, and nothing else. vCenter, NSX, ESXi, SSH hosts,
WinRM hosts and the AI service are blocked. MEHO still reports ready,
because its readiness check only tests its own parts. So list the
networks MEHO must reach in `networkPolicy.extraEgress`. Each item is a
normal Kubernetes egress rule. Open only the networks and ports MEHO
needs.

Put `extraEgress` under the `networkPolicy:` key that your file has
from Step 3, next to `ingressControllerEgress`. Do not add a second
`networkPolicy:` line: Helm then keeps only the last one, and the rule
for your ingress controller is lost. With the values of Step 3, the
block is:

```yaml
networkPolicy:
  ingressControllerEgress:
    podLabels:
      app.kubernetes.io/name: ingress-nginx
      app.kubernetes.io/component: controller
    port: 443
  extraEgress:
    # The systems MEHO manages. Replace the range with yours, and list
    # only the ports your connectors use.
    - to:
        - ipBlock:
            cidr: 192.0.2.0/24
      ports:
        - port: 443     # vCenter, NSX
          protocol: TCP
        - port: 22      # SSH
          protocol: TCP
```

Every rule needs a `to` list. The chart refuses a rule without one.

With approval notifications on (`webPush.enabled: true`), MEHO also needs
HTTPS to the push services of Apple, Google, Microsoft and Mozilla. The
host names are in
[Push services for approval notifications](index.md#push-services-for-approval-notifications).

**A target behind your ingress.** Kubernetes does not say whether a
network rule is checked before or after the cluster redirects a
connection. On Calico and Canal with kube-proxy (RKE2's default), it is
checked after. So when a target name points to your ingress load
balancer, the connection goes to an ingress Pod on that Pod's own port,
and a rule for the port you expect never matches. Write the rule for
the real Pod and its port, not for the load balancer address. For
ingress-nginx the port is usually 443. Check the `targetPort` of your
ingress Service.

### Let MEHO accept targets on private addresses

MEHO refuses a target on a private address (for example `192.168.x.x`
or `10.x.x.x`) by default. Most systems MEHO manages are on such
addresses. To allow them, list their networks in
`config.targetSsrfAllowlist`, separated by commas:

```yaml
config:
  # List only the networks of the systems MEHO manages. Never 0.0.0.0/0.
  # Never the pod and service networks of your cluster.
  targetSsrfAllowlist: "192.0.2.0/24"
  # The pod and service networks of your cluster (here the k3s defaults).
  targetSsrfProtectedRanges: "10.42.0.0/16,10.43.0.0/16"
```

The list can also hold host names. MEHO looks up a listed name and
refuses it when it points into `config.targetSsrfProtectedRanges`, or to
a loopback or link-local address. Inside the MEHO pod a short name is
looked up in the cluster's own DNS first, so set the pod and service
networks of your cluster there. Then a listed name cannot lead MEHO to
its own database or password safe.

This is a second rule, next to `networkPolicy.extraEgress` above. The
network rule decides what the pod may reach. This list decides which
addresses MEHO accepts as a target. A target needs both. The default
stays on until you set it. For the details, see
[Targets and secrets](../guides/targets-and-secrets.md).

### If a certificate comes from an internal authority

Skip this when every certificate you use is public. If a target or your
company login uses an internal certificate authority, MEHO must trust
it. Make a bundle that holds the public roots and your authority, put it
in a ConfigMap, and name it in the values. The bundle must hold both.
With only your authority, MEHO stops trusting every public site.

```bash
kubectl create namespace meho
# /etc/ssl/certs/ca-certificates.crt is the public roots on Debian and
# Ubuntu. On another system use any file of public roots.
cat /etc/ssl/certs/ca-certificates.crt my-internal-ca.pem > ca.crt
kubectl -n meho create configmap internal-ca-bundle --from-file=ca.crt=ca.crt
```

Then add the `extraVolumes`, `extraVolumeMounts` and `extraEnv` block
from
[TLS and ingress](tls-ingress.md#the-backplanes-own-trust-internal-ca-bundle)
to `values.yaml`.

### Set the first admin's password

The install makes one Admin login, `admin`. Choose its temporary
password now, so you never have to read it back from the cluster. Use at
least 16 characters, with no space at the start or the end. The prompt
does not show what you type:

```bash
kubectl get namespace meho >/dev/null 2>&1 || kubectl create namespace meho
printf 'Temporary password of admin (16 or more characters): '; IFS= read -rs ADMIN_PASSWORD; echo
printf '%s' "$ADMIN_PASSWORD" \
  | kubectl -n meho create secret generic meho-core-first-login \
      --from-literal=admin_username=admin --from-file=admin_password=/dev/stdin
unset ADMIN_PASSWORD
kubectl -n meho label secret meho-core-first-login meho.evoila.com/managed-by=core-bootstrap
```

The install keeps this Secret. At the first sign-in, the login system
asks for a new password and an authenticator code, so this password
works only once. If the password is too short or has a space at an end,
the install stops and says so. Then delete the Secret, run this block
again, and run the install again.

If you skip this step, the install makes a random password and keeps it
in the same Secret. Step 6 says how to copy it.

## Step 4: Install the chart

```bash
helm upgrade --install meho oci://ghcr.io/evoila/meho-chart \
  --version <chart-version> \
  --namespace meho --create-namespace \
  -f values.yaml \
  --wait --wait-for-jobs --timeout 20m
```

The first start takes up to 15 minutes (see below). Helm waits only 5
minutes by default, so the command gives it 20. Keep `--wait`: without it,
Helm says `deployed` while a pod still fails.

Put the chart version in place of `<chart-version>`, for example `1.2.3`
(the release tag without the `v`). Find the newest with
`helm show chart oci://ghcr.io/evoila/meho-chart`. To deploy by digest
and verify the signature, see
[Step 3 of the install trail](index.md#step-3-install-the-chart).

What happens, in order:

1. A setup Job makes every password and key once and keeps them in
   Secrets named `meho-core-*`. Every upgrade keeps them.
2. PostgreSQL, Keycloak and OpenBao start. Keycloak loads the realm
   `meho`. A second Job sets up OpenBao, and a third one makes the two
   first users in Keycloak.
3. MEHO runs its database migrations, then starts.

The **first start takes up to 15 minutes**. On an empty database, MEHO
first registers the full operations catalog and builds the search data,
before it starts listening. A Pod that is `Running` but not `Ready` for
some minutes is normal. Later starts take about 20 seconds.

The install notes (`helm status meho -n meho`) print the Secret with
OpenBao's unseal key, `meho-core-vault-unseal`. Copy the key to your own
key store now. See [OpenBao unseal key](openbao-unseal-key.md).

## Step 5: Check that it works

```bash
kubectl -n meho rollout status deploy/meho --timeout=960s

# The image has no curl, so use a port-forward.
kubectl -n meho port-forward deploy/meho 8000:8000 >/dev/null 2>&1 &
PF=$!
for _ in $(seq 30); do
  curl -s -o /dev/null http://localhost:8000/healthz && break
  sleep 1
done

curl -fsS http://localhost:8000/healthz
# /ready answers 503 until every check is green, so read the body.
curl -sS http://localhost:8000/ready | jq .
kill "$PF"

# From outside the cluster, through the ingress. With the self-signed
# certificate, curl needs its authority, the ca.crt key of the ConfigMap
# meho-core-ca. With your own TLS Secret, leave out --cacert.
kubectl -n meho get configmap meho-core-ca -o jsonpath='{.data.ca\.crt}' > meho-ca.crt
curl -fsS --cacert meho-ca.crt https://meho.example.com/healthz
curl -fsS --cacert meho-ca.crt https://meho.example.com/api/v1/auth-config
```

If the DNS name does not resolve yet, `curl` stops with "Could not
resolve host". To test before DNS is ready, tell `curl` the address of
your ingress controller with `--resolve`, for example
`curl -fsS --cacert meho-ca.crt --resolve meho.example.com:443:192.0.2.10 https://meho.example.com/healthz`.
For the login and for the work with MEHO, the name must resolve through
real DNS (see Step 1).

Keep `meho-ca.crt`. In Step 6 you give it to the CLI (`meho login
--ca-file meho-ca.crt`), and to your browser for the web console.

If `/healthz` is green but `/ready` answers 503, MEHO may not trust a
certificate. See
[TLS and ingress](tls-ingress.md#the-backplanes-own-trust-internal-ca-bundle).

## Step 6: Install the CLI and log in

Download the `meho` CLI for your platform from the
[releases page](https://github.com/evoila/meho/releases):

```bash
TAG=<the release tag of your backplane, for example vX.Y.Z>
TARBALL=meho_${TAG#v}_linux_amd64.tar.gz   # or darwin_arm64, etc.
curl -LO https://github.com/evoila/meho/releases/download/${TAG}/${TARBALL}
curl -LO https://github.com/evoila/meho/releases/download/${TAG}/SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
tar xzf ${TARBALL}
sudo install -m 0755 meho /usr/local/bin/meho
```

### Finish the first sign-in in the web console

Do this before you run `meho login`. At the first sign-in, the login
system (Keycloak) asks the first admin for four more steps. They can
take longer than the code of `meho login` is valid (10 minutes). The
web console uses no such code, so do them there.

Have this ready:

- **A one-time code app** on your phone, for example FreeOTP, Google
  Authenticator or Microsoft Authenticator.
- **The admin's login.** The install made one Admin login, `admin`
  (in `MEHO-Admins` and `MEHO-Platform-Admins`), with the temporary
  password you set in
  [Step 3](#set-the-first-admins-password).
  If you skipped that step, the install made a random password and keeps
  it in the Secret `meho-core-first-login`. Then read the user name, and
  copy the password to the clipboard, so it does not show on your
  screen:

    ```bash
    kubectl -n meho get secret meho-core-first-login \
      -o jsonpath='{.data.admin_username}' | base64 -d; echo
    # macOS
    kubectl -n meho get secret meho-core-first-login \
      -o jsonpath='{.data.admin_password}' | base64 -d | pbcopy
    # Linux with X11: ... | base64 -d | xclip -selection clipboard
    # Linux with Wayland: ... | base64 -d | wl-copy
    ```

    With no clipboard tool, put `; echo` in place of the last pipe. Then
    the password shows on your screen. In both ways, no password goes
    into a file or into your shell history.

- **An email address, a first name and a last name** for the admin.
- **A safe place** for a new password and for twelve recovery codes,
  for example your own key store.

Then:

1. Open `https://meho.example.com/ui/` in a browser. Do this only when
   the browser trusts the certificate of the install. That is your own
   certificate from Step 2, or the self-signed one. For the self-signed
   certificate, add its authority, the file `meho-ca.crt` from Step 5,
   to the trust store of your system, as the documentation of your
   system says. If the browser shows a certificate warning, stop. Do
   not type the password.
2. Sign in with the user name and the temporary password.
3. **Set up the one-time code app.** Scan the QR code with the app and
   type the code that the app shows.
4. **Set a new password.** Keep it in your own key store.
5. **Fill in the profile:** email, first name and last name.
6. **Save the recovery codes.** Keycloak shows twelve recovery codes
   once. Save them in your safe place. Each works one time, instead of
   the code from the app.

Keycloak shows these pages in the order of its required actions
(in the Keycloak admin console: **Authentication**, then **Required
actions**). MEHO does not change that order. If someone changed it
there, the same pages come in another order.

The web console opens. The first sign-in is done, and the temporary
password no longer works.

### Log in with the CLI

With the self-signed certificate, name its authority when you log in:
the file `meho-ca.crt` from Step 5. Later commands against this
backplane keep trusting it:

```bash
meho login https://meho.example.com --ca-file meho-ca.crt
```

With a certificate your workstation already trusts, leave `--ca-file`
out. To trust a private CA for every program on the workstation, add it
to the system trust store instead; see
[TLS and ingress](tls-ingress.md#your-workstation-os-trust-store).

!!! warning "`meho login` changes your default backplane"

    The CLI saves the address you log in to. If you already use another
    MEHO, later commands go to the new one. Run `meho status` after the
    login to see which backplane you talk to.

The CLI prints an address and a short code. Open the address on any
device with a browser and enter the code. No browser opens on the
machine where the CLI runs, and nothing comes back to it. Sign in with
the admin's user name, the new password and a code from the app. The
code of the CLI is valid for 10 minutes. If it runs out, run the whole
command again, with the address:

```bash
meho login https://meho.example.com --ca-file meho-ca.crt
```

With a certificate your workstation already trusts, leave `--ca-file`
out here too.

Prove the whole chain:

```bash
meho status
```

### If you are the only admin

The first login is an Admin, and an Admin may approve their own changes,
at every risk level. This is on purpose, so one person can use MEHO. Read
the rule in
[Who may approve](../guides/approvals-and-break-glass.md#who-may-approve).
Do not turn on the emergency switch for this.

- A change of rights (who may do what in MEHO) runs only with a click in
  the web console.
- `meho status` shows the rule for your own role on its `Approvals` line.
- MEHO refuses a change that resets or sets the password of your own
  login, before it waits. No approval allows it. Another person asks for it
  and a platform admin approves it. So you need a second active platform
  admin first: MEHO also refuses this reset for the last active platform
  admin, when another person asks for it.
- Some operations need the Admin role from the person who runs them and
  from the person who approves them, for example registering or changing a
  target, the topology writes, the space writes, the policy changes and
  signing out a tool. A person with a lower role is refused when they run
  one and when they approve one, also with break-glass on.
- In MEHO's own login realm, a change that can change the sign-in MEHO asks
  for before an approval never runs alone, also not for a platform admin
  with a fresh sign-in. It waits, and a platform admin approves it; that
  may be the platform admin who asked.
  This holds for a change that MEHO lets wait. MEHO refuses some of these
  changes at once, for example a change of the login flow of an approval
  client.

To add a second admin:

1. Route the Keycloak admin console. This is one upgrade, with the same
   chart version you installed. If you do not know it, run
   `helm list -n meho` and read it from the `CHART` column (for example
   `meho-chart-1.2.3` is version `1.2.3`):

    ```bash
    helm upgrade meho oci://ghcr.io/evoila/meho-chart \
      --version <chart-version> \
      --namespace meho \
      --reuse-values --set coreKeycloak.ingress.exposeAdmin=true
    ```

2. Log in to the console as the console admin. Its steps are in
   [The console admin](keycloak-realm.md#the-console-admin).
3. Create the person and join them to the group **MEHO-Admins**. The
   steps are in [Local users](login/local-users.md). In MEHO's own login
   realm only a platform admin approves a change of rights. If this person
   should do that, also join them to the group **MEHO-Platform-Admins**. The rule
   is in
   [More rules for a change of one login or one group](../guides/approvals-and-break-glass.md#more-rules-for-a-change-of-one-login-or-one-group).
4. Set the route back when you are done:

    ```bash
    helm upgrade meho oci://ghcr.io/evoila/meho-chart \
      --version <chart-version> \
      --namespace meho \
      --reuse-values --set coreKeycloak.ingress.exposeAdmin=false
    ```

If your values file already sets `coreKeycloak.ingress.exposeAdmin`,
change it there instead: `true` to open the admin console, `false` to
close it. Each time, run the install command of Step 4 with these
options, so the chart stays at the version you run:

- `--version <chart-version>`: the version you installed (item 1 above
  says how to find it);
- the same `-f` values files you used for the installation, in the same
  order.

```bash
helm upgrade --install meho oci://ghcr.io/evoila/meho-chart \
  --version <chart-version> \
  --namespace meho \
  -f values.yaml
```

**You now have a running MEHO and a logged-in operator.** Go on with
[the setup page and the settings file](setup-page.md).

## Notes for your platform

### k3s

No cluster yet? On a Linux machine, one command starts a k3s cluster
with one node ([k3s quick start](https://docs.k3s.io/quick-start)):

```bash
curl -sfL https://get.k3s.io | sh -
```

Then wait until the node is ready and Traefik has an address:

```bash
sudo k3s kubectl wait --for=condition=Ready node --all --timeout=5m
sudo k3s kubectl -n kube-system get svc traefik
```

Traefik is ready when the second command shows an address under
`EXTERNAL-IP`. That takes about a minute. If the command says the
Service is not found, wait a little and run it again.

Helm and `kubectl` need the login file of the cluster,
`/etc/rancher/k3s/k3s.yaml`. Only root can read it. Point the variable
`KUBECONFIG` at it. These steps do not touch an existing
`~/.kube/config`. As root:

```bash
export KUBECONFIG=/etc/rancher/k3s/k3s.yaml
```

Or, as your own user, copy the file to a separate private file and point
`KUBECONFIG` at that file:

```bash
mkdir -p ~/.kube
sudo cp /etc/rancher/k3s/k3s.yaml ~/.kube/k3s.yaml
sudo chown "$(id -u):$(id -g)" ~/.kube/k3s.yaml
chmod 600 ~/.kube/k3s.yaml
export KUBECONFIG=~/.kube/k3s.yaml
```

The variable holds only in this shell. Set it again in a new shell.

The file points to `https://127.0.0.1:6443`. To work from another
machine, copy the file there and change that address to the address of
the k3s machine.

k3s brings Traefik, in the namespace `kube-system`, and enforces
network rules. Use the example file
[`values-k3s.yaml`](https://github.com/evoila/meho/blob/main/deploy/values-examples/values-k3s.yaml).
It was made from the Traefik chart of k3s v1.37.2+k3s1. Download the
file of your release, next to your `values.yaml`, and take it as it is:

```bash
curl -fsSLO https://raw.githubusercontent.com/evoila/meho/<release tag>/deploy/values-examples/values-k3s.yaml
```

It sets:

- `ingress.className: traefik`, and the annotation
  `traefik.ingress.kubernetes.io/router.entrypoints: websecure`. MEHO
  then answers on HTTPS only.
- `networkPolicy.ingressControllerNamespace: kube-system`. Only pods in
  `kube-system`, where Traefik runs, may reach MEHO. This rule names the
  namespace, not the Traefik pods, so every pod in `kube-system` can reach
  MEHO.
- `networkPolicy.ingressControllerEgress.podLabels` with the label
  `app.kubernetes.io/name: traefik`. MEHO can then reach its own address
  through Traefik, on the pod port 8443.
- `uiConsole.enabled: true` and `config.uiKeycloakClientId: meho-web`:
  the web console.
- `coreKeycloak.networkPolicy` and `coreVault.networkPolicy`, on. Only
  MEHO and the setup Jobs reach them. Keycloak also lets in every pod in
  `kube-system`, where Traefik runs, for browser and CLI logins. If you
  copy this file for a Traefik in another namespace, put the namespace
  of your Traefik in `coreKeycloak.networkPolicy.extraFrom` (and in
  `networkPolicy.ingressControllerNamespace`). Otherwise the login page
  answers 504, while the health page of MEHO stays green.
- `corePostgres.persistence.storageClass` and
  `coreVault.persistence.storageClass`, empty. The disks use the default
  class of k3s, `local-path`.

In your own `values.yaml` from Step 3, remove only these lines:

- the line `className: nginx`;
- under `networkPolicy:`, the key `ingressControllerEgress` with its
  `podLabels` and `port` lines.

The example file sets the class and the network rule for Traefik. Keep
`networkPolicy.extraEgress` with the rules for the systems MEHO
manages. If no line is left under `networkPolicy:`, remove that line
too. Keep the `uiConsole` and `config` lines: they set the same values
as the example file. If you remove them, or leave an empty
`networkPolicy:` line, Helm reads the empty key as no value, and the
install fails. Then pass both files in Step 4, the example file first:

```bash
helm upgrade --install meho oci://ghcr.io/evoila/meho-chart \
  --version <chart-version> \
  --namespace meho --create-namespace \
  -f values-k3s.yaml -f values.yaml \
  --wait --wait-for-jobs --timeout 20m
```

MEHO's call to its own address works when the name `ingress.host`
resolves to an address that `kubectl -n kube-system get svc traefik`
shows under `EXTERNAL-IP`. k3s then sends the call straight to Traefik.
The install test of MEHO release 0.49.0 on a fresh k3s cluster showed
that this works.
If the name resolves to another address (for example a public address
that a router translates, or a proxy in front), the file's rule does not
match. Add a rule for that address in `networkPolicy.extraEgress`.

Also list the networks of your systems in `networkPolicy.extraEgress`
and `config.targetSsrfAllowlist`, as in Step 3. Never put the pod and
service networks of k3s (`10.42.0.0/16` and `10.43.0.0/16` by default)
in `config.targetSsrfAllowlist`, so `10.0.0.0/8` is a bad value on k3s.

### VKS (vSphere Kubernetes Service)

VKS is the Kubernetes that VMware Cloud Foundation (VCF) runs on a
vSphere Supervisor. MEHO is tested on two VKS clusters: Kubernetes
v1.35.5 on VCF 9.1, and Kubernetes v1.32.10 on vSphere 8.0 Update 3
(VCF 5.2). The chart needs no change for VKS. Every command,
step by step, is on [Install MEHO on VKS by hand](form-3-vks.md). The
steps above stay the same, with these differences:

- **The way in.** VKS brings no ingress controller. The cluster admin
  installs [Traefik](https://doc.traefik.io/traefik/) from its Helm
  chart first, in its own namespace `traefik`. Its Service of type
  LoadBalancer gets an address from the Supervisor. Point your DNS name
  to that address.
- **Storage.** VKS makes one storage class for each vSphere storage
  policy of the namespace, and marks none as the default. The cluster
  admin sets the annotation
  `storageclass.kubernetes.io/is-default-class: "true"` on one class.
  Or you name a class in your values file
  (`corePostgres.persistence.storageClass` and
  `coreVault.persistence.storageClass`).
- **Rights.** The kubeconfig from the Supervisor login
  (`kubectl vsphere login`) is a cluster admin inside the VKS cluster.
  MEHO needs less: an admin of one namespace is enough. For that, the
  cluster admin makes the namespace and a Role with a RoleBinding for
  the person who installs. Then leave out `--create-namespace` in
  Step 4.
- **Pod security.** MEHO runs under the strictest pod security rule
  (`restricted`). You do not need to relax anything.
- **The values.** Use the example file
  [`values-vks.yaml`](https://github.com/evoila/meho/blob/main/deploy/values-examples/values-vks.yaml).
  It sets Traefik as the way in with HTTPS only, turns on the web
  console, and turns on the network rules of the built-in OpenBao and
  Keycloak. Without these two rules, every pod in the cluster can reach
  OpenBao and Keycloak. In your own `values.yaml` from Step 3, remove
  the line `className: nginx`. Under `networkPolicy:`, put the
  `ingressControllerEgress` lines of
  [Traefik that you installed](#traefik-that-you-installed) in place of
  those of ingress-nginx. Keep `extraEgress` with the rules for the
  systems MEHO manages. The `networkPolicy:` block then starts with:

    ```yaml
    networkPolicy:
      ingressControllerEgress:
        podLabels:
          app.kubernetes.io/name: traefik
        port: 8443
    ```

    Then pass both files in Step 4, the example file first:

    ```bash
    helm upgrade --install meho oci://ghcr.io/evoila/meho-chart \
      --version <chart-version> \
      --namespace meho \
      -f values-vks.yaml -f values.yaml \
      --wait --wait-for-jobs --timeout 20m
    ```

- **vCenter and NSX.** List their networks in
  `networkPolicy.extraEgress`, as in Step 3. Without it, MEHO cannot
  reach the vCenter it runs on.
- **vSphere 8.** The install is the same as on VCF 9.1, with the same
  `values-vks.yaml`. A vSphere 8 Supervisor offers an older Kubernetes:
  v1.32.10 in our test. MEHO needs 1.28 or newer. In our test the
  load balancer was the NSX load balancer of the Supervisor and the
  disks were on NFS storage. Both worked with no extra setting.

!!! warning "No firewall rule between the nodes"

    Do not block the traffic from a worker node to its control plane,
    for example with an NSX firewall rule. If you do, the Supervisor
    rebuilds the worker nodes every few minutes.

One message is normal: right after the install, the Pods of PostgreSQL
and OpenBao show the warning "unbound immediate PersistentVolumeClaims"
for about 20 seconds. It goes away when vSphere has made the disks.

## Remove the install fully

This part says only what the install test ran: a k3s cluster that was
made only for MEHO, with the default storage of k3s.

`helm uninstall` leaves three kinds of objects behind: the two disks,
the Secrets with the passwords and keys, and the objects of the setup
Jobs. Delete them together, or none of them. New passwords do not match
old data, and old passwords do not match a new database.

The third command below deletes every Secret of the setup Job in the
namespace. So run it only in a namespace that holds this one release.

```bash
helm uninstall meho -n meho --wait
kubectl -n meho delete pvc -l app.kubernetes.io/instance=meho
kubectl -n meho delete secret -l meho.evoila.com/managed-by=core-bootstrap
kubectl -n meho delete configmap,serviceaccount,role,rolebinding -l app.kubernetes.io/instance=meho
```

You should see `release "meho" uninstalled`, then the two disks, the
Secrets and four other objects deleted. Each command lists what it
deletes. In the install test, both disks had the reclaim policy
`Delete`, the policy of the default storage of k3s.

To remove k3s too, run its uninstall script:

```bash
sudo /usr/local/bin/k3s-uninstall.sh
```

The script removes all k3s data, also the data of `local-path`.

This part does not cover these cases: a cluster that you keep and share
with other workloads, a storage class that keeps disks (reclaim policy
`Retain`), a reinstall over old disks, and a setup Job that failed. In
those cases, ask your cluster admin before you delete anything.

On VKS, follow
[Remove the install fully](form-3-vks.md#step-8-remove-the-install-fully).
