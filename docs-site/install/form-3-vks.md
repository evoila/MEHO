# Install MEHO on VKS by hand

This page takes you from an empty namespace on a VKS cluster to a
working `meho login`, one command at a time. VKS is vSphere Kubernetes
Service, the Kubernetes that VMware Cloud Foundation (VCF) runs. Each
step says what you should see when it worked.

- **Tested with:** MEHO v0.45.0 (chart 0.45.0), Kubernetes v1.35.5 on
  VCF 9.1, on 10 November 2026. The install itself took 2 minutes and
  17 seconds.
- **Also tested with:** the same MEHO version on Kubernetes v1.32.10 on
  vSphere 8.0 Update 3 (VCF 5.2), on 11 November 2026, with the same
  values file. The install itself took 2 minutes and 46 seconds.
- **Short version:** the [VKS notes](form-3-your-kubernetes.md#vks-vsphere-kubernetes-service)
  of the form 3 chapter. This page is the long version, with every
  command.

## Who does what

Two people take part. They can be the same person.

| Who | Rights | Steps |
|---|---|---|
| **The cluster admin** | Admin of the whole VKS cluster. `kubectl vsphere login` gives this. | [Step 1](#step-1-what-the-cluster-admin-does-first) and part of [Step 2](#step-2-with-no-internet-your-own-registry) |
| **You, the installer** | Admin of one namespace only | Steps 2 to 8 |

**Plan for a second platform admin.** One platform admin is enough: as a platform admin you approve your own changes of rights, also in MEHO's own login realm. A second platform admin is good practice, in case the first one loses access, and for the one change only another person approves: a new password for your own login. MEHO refuses some changes in its own login realm completely. The approvals guide lists them. See [who approves a change of rights](../guides/approvals-and-break-glass.md#changes-of-rights-need-another-admin).

The page uses these example values. They do not work on a real cluster.
Collect your own values before you start, and use them in their place.

| Example | What it is | Where you get it |
|---|---|---|
| `meho.example.com` | The DNS name of MEHO | You choose it, in your own domain. Your DNS team makes the record in [Step 1.6](#16-the-dns-name). |
| `meho` | The namespace | Keep `meho`, or choose another name and use it in every command. |
| `meho` | The name of the Helm release | Keep `meho`. The names in Steps 5 to 8 expect it. For another name, see [Another release name](#another-release-name). |
| `registry.example.com/meho` | Your own image registry, only with no internet | Your registry admin. |
| `192.0.2.20` | The address of Traefik | A free address from the Supervisor's load balancer range. Ask your vSphere admin. Or leave it out, and the Supervisor picks one ([Step 1.4](#14-traefik-the-way-in)). |
| `vsan-default-storage-policy` | A storage class of the cluster | The list from `kubectl get storageclass` ([Step 1.5](#15-a-default-storage-class)). |
| `tls.crt`, `tls.key` | The certificate for the DNS name, and its key | Your certificate team. With cert-manager, you need no files ([Step 1.7](#17-the-certificate)). |
| `192.0.2.10` | A vCenter that MEHO manages | Your vSphere admin. |

**Tools on your laptop:**

- `kubectl`, at most one minor version away from the cluster.
- [Helm](https://helm.sh/) 3.8 or newer.
- `curl` and `jq`.
- The `meho` command line, of the same version as the chart (here
  `v0.45.0`). See
  [Tools for your laptop](laptop-tools.md#step-2-install-the-meho-command-line).
  An older command line can print wrong answers without an error. For
  example, `meho targets add` for a target that waits for approval can
  print a target with empty fields and the id `00000000-…`. That looks
  like a success, but nothing was made yet. `meho version` prints the
  version of the command line and of MEHO. `meho approvals list` shows
  the real state.

## Step 1: What the cluster admin does first

The cluster admin does this once, with a cluster admin login.

### 1.1 The namespace and its pod security rule

```bash
kubectl create namespace meho
kubectl label --overwrite namespace meho \
  pod-security.kubernetes.io/enforce=restricted \
  pod-security.kubernetes.io/enforce-version=latest
```

You should see `namespace/meho created` and `namespace/meho labeled`.
`restricted` is the strictest pod security rule of Kubernetes. Every pod
of MEHO runs under it, so you do not need to relax anything.

### 1.2 An account for the installer

The installer gets an account in the namespace, and the built-in role
`admin` for that namespace only. The role allows almost everything
inside the namespace, but nothing outside it.

```bash
kubectl -n meho create serviceaccount meho-installer
kubectl -n meho create rolebinding meho-installer-admin \
  --clusterrole=admin --serviceaccount=meho:meho-installer
kubectl -n meho get rolebinding meho-installer-admin -o wide
```

You should see:

```text
NAME                   ROLE                AGE   USERS   GROUPS   SERVICEACCOUNTS
meho-installer-admin   ClusterRole/admin   5s                     meho/meho-installer
```

To use a person's own login instead of an account, bind the role to
that user or group (`--user` or `--group` in place of
`--serviceaccount`).

### 1.3 A login file for the installer

This makes a kubeconfig file (a login file for `kubectl` and Helm) with a
token that lasts 8 hours. Give the file to the installer in a safe way.
The step writes the token only into a new file that only you can read
(mode 600). If it cannot remove an old file of that name or make the new
file, it writes nothing and says so.

Run these lines in a folder that is not a git repository, for example a
new empty folder. The file holds a working login, and a file in a git
repository is easy to commit by mistake.

```bash
{
  umask 077
  KC=meho-installer.kubeconfig
  TOKEN=$(kubectl -n meho create token meho-installer --duration=8h)
  if [ -z "$TOKEN" ]; then
    echo 'No token came back. No login file was made.'
  elif rm -f $KC && (set -C; printf 'apiVersion: v1\nkind: Config\nusers:\n- name: meho-installer\n  user:\n    token: %s\n' "$TOKEN" > $KC); then
    SERVER=$(kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}')
    kubectl config view --minify --raw \
      -o jsonpath='{.clusters[0].cluster.certificate-authority-data}' | base64 -d > cluster-ca.crt
    kubectl config --kubeconfig=$KC set-cluster vks --server="$SERVER" \
      --certificate-authority=cluster-ca.crt --embed-certs=true
    kubectl config --kubeconfig=$KC set-context meho --cluster=vks --user=meho-installer --namespace=meho
    kubectl config --kubeconfig=$KC use-context meho
    rm -f cluster-ca.crt
  else
    echo 'The login file could not be made new. Nothing was written.'
  fi
  unset TOKEN
}
```

Check the file:

```bash
kubectl --kubeconfig=meho-installer.kubeconfig auth can-i create deployments
kubectl --kubeconfig=meho-installer.kubeconfig get nodes
```

You should see `yes`, and then
`Error from server (Forbidden): nodes is forbidden: User "system:serviceaccount:meho:meho-installer" cannot list resource "nodes"`.
That is right: the installer may do everything in `meho`, and nothing
outside it.

The token ends after 8 hours. Kubernetes recommends short tokens like
this one. A token that never ends is possible with a Secret of type
`kubernetes.io/service-account-token`, but Kubernetes calls that a
legacy way.

**When the token has ended**, commands fail with
`the server has asked for the client to provide credentials`. Then:

1. The installer asks the cluster admin for a new login file.
2. The cluster admin checks that their own login points to this VKS
   cluster: `kubectl config current-context` and `kubectl cluster-info`.
   Not the installer's file: `KUBECONFIG` must not point to it.
3. The cluster admin runs the commands of this step again. They make a
   new file with a new token. The admin gives it to the installer.
4. The installer puts the new file in place of the old one, selects it
   with `export KUBECONFIG=$PWD/meho-installer.kubeconfig`, and runs
   the two check commands above again.

### 1.4 Traefik, the way in

VKS brings no ingress controller (the program that takes web traffic
from outside and sends it to MEHO). Install Traefik from its Helm chart,
in its own namespace.

**The address of Traefik.** The Supervisor gives load balancer addresses
only from its own range. Your vSphere admin set that range when they
turned on the Supervisor (in vCenter, under Workload Management, in the
network settings of the Supervisor). You have two choices:

- **A fixed address:** ask your vSphere admin for a free address in that
  range, and put it in `loadBalancerIP` below. You can then make the DNS
  record and the certificate before the install.
- **No fixed address:** leave out `loadBalancerIP`. The Supervisor
  picks a free address. You make the DNS record and the certificate
  after this step. If the Service is ever deleted, the address can
  change.

Write `traefik-values.yaml`:

```yaml
service:
  spec:
    type: LoadBalancer
    # Optional: a fixed address. It must be a free address from the
    # Supervisor's load balancer range, or the address never comes.
    # Leave out this line to let the Supervisor pick a free address.
    loadBalancerIP: 192.0.2.20
# Only with no internet: the Traefik image from your registry. Copy it
# there first, as in Step 2.2. MEHO's image list does not include it.
# image:
#   registry: registry.example.com
#   repository: meho/traefik
#   tag: v3.7.17
# Only when your registry needs a login: the pull secret of Traefik.
# deployment:
#   imagePullSecrets:
#     - name: registry-pull
```

A pod can only use a pull secret of its own namespace. So when your
registry needs a login, Traefik needs its own pull secret in the
namespace `traefik`. The one of Step 2.4 is in `meho` and does not
count. Make it after the `kubectl label` line below and before
`helm install`, with the command of Step 2.4 and `-n traefik` in place
of `-n meho`. Without it, the Traefik pod stays in `ImagePullBackOff`
and `helm install` ends with an error.

Then install it:

```bash
helm repo add traefik https://traefik.github.io/charts
kubectl create namespace traefik
kubectl label namespace traefik \
  pod-security.kubernetes.io/enforce=restricted \
  pod-security.kubernetes.io/enforce-version=latest
helm install traefik traefik/traefik --version 42.3.1 -n traefik -f traefik-values.yaml --wait
kubectl -n traefik get service traefik
```

You should see the Service `traefik` of type `LoadBalancer` with an
address under `EXTERNAL-IP`. The Supervisor's load balancer gives that
address. In the first seconds, one event `SyncLoadBalancerFailed` can
show up. It goes away when the address comes.

If `EXTERNAL-IP` stays `<pending>` for more than two minutes, look at
the events:

```bash
kubectl -n traefik describe service traefik | tail -5
```

`VirtualMachineService IP not found` means the Supervisor cannot give
the address. Most often, `loadBalancerIP` is not in the Supervisor's
range, or another service already uses it. Fix the address in
`traefik-values.yaml`, then delete the Service and install it again, so
that the Supervisor gets a new request:

```bash
kubectl -n traefik delete service traefik
sleep 60   # the load balancer can need up to 60 seconds to free the old address
helm upgrade traefik traefik/traefik --version 42.3.1 -n traefik -f traefik-values.yaml --wait
```

Note the address under `EXTERNAL-IP`. You need it in Step 1.6.

### 1.5 A default storage class

VKS makes one storage class for each vSphere storage policy of the
Supervisor namespace, and marks none as the default. MEHO's disks need a
default, or a class named in your values file.

First list the classes of your cluster:

```bash
kubectl get storageclass
```

The names come from the storage policies of your vSphere. If you are
not sure which class suits MEHO, ask your vSphere admin which policy is
meant for this cluster. Then pick one of three cases:

- **A class shows `(default)` after its name, and it suits MEHO:** use
  it. Do nothing here.
- **A class shows `(default)`, but MEHO needs another class:** do not
  change the default. Other workloads of the cluster get their new
  disks from it. Name MEHO's class in your own `values.yaml` of
  Step 3.2:

    ```yaml
    corePostgres:
      persistence:
        storageClass: vsan-default-storage-policy
    coreVault:
      persistence:
        storageClass: vsan-default-storage-policy
    ```

- **No class shows `(default)`:** mark the class you picked as the
  default. Use its name in place of `vsan-default-storage-policy`:

    ```bash
    kubectl patch storageclass vsan-default-storage-policy \
      -p '{"metadata": {"annotations":{"storageclass.kubernetes.io/is-default-class":"true"}}}'
    kubectl get storageclass
    ```

    After the patch, the class shows `(default)` after its name.
    `Error from server (NotFound)` means the name is not in the list.

### 1.6 The DNS name

MEHO needs a DNS name that points to the `EXTERNAL-IP` of Traefik.
Nobody makes this record for you. You do it, or your DNS team does:

1. Choose the name, in your own domain, for example `meho.example.com`.
2. Ask your DNS team for an A record (the DNS entry that points a name
   to an address): your MEHO name → the `EXTERNAL-IP` from Step 1.4.
3. Wait until the record exists, then check it from your laptop:

```bash
dig +short meho.example.com
```

You should see `192.0.2.20`, the address of Traefik. An empty answer
means the record is not there yet, or your laptop asks another DNS
server. `dig` works on Linux and macOS. Do not use `getent hosts` on
macOS: it prints nothing there, even when the name exists.

If your cluster runs ExternalDNS (a tool that makes DNS records by
itself), it can make this record for you. Ask your cluster admin. When
ExternalDNS reads the names from Ingress objects, it sees MEHO's name
only when Step 4 makes the Ingress. Then do not wait here: skip the
`dig` check now, and run it right after Step 4.

### 1.7 The certificate

MEHO needs a certificate for its DNS name, and the key of that
certificate.

**With cert-manager** (a tool in the cluster that gets and renews
certificates): cert-manager keeps the certificate in a Secret in the
namespace `meho` and renews it there. Ask your cluster admin for the
name of that Secret. Put that name in `ingress.tls.secretName` in your
`values.yaml` (Step 3.2). Make no files and no Secret: skip the file
steps below. A copy of the Secret would not get the renewed certificate.
If cert-manager gets the certificate from an internal certificate
authority, every laptop must trust that authority: see
[Tools for your laptop](laptop-tools.md#step-1-trust-the-sites-own-certificate-authority).

If cert-manager has no certificate for your MEHO name, ask your cluster
admin which issuer to use. Add its annotation to `ingress.annotations`
in your `values.yaml`, for example
`cert-manager.io/cluster-issuer: <the issuer>`, and keep the name in
`ingress.tls.secretName`. When Step 4 makes the Ingress, cert-manager
makes that Secret. See
[The certificate on the ingress](tls-ingress.md#the-certificate-on-the-ingress).

**Without cert-manager**, get them from your certificate team. Ask for:

- the DNS name of Step 1.6 in the certificate;
- the certificate in PEM format (text that starts with
  `-----BEGIN CERTIFICATE-----`), with the certificates of the
  authority that signed it after it, in one file;
- the key in PEM format, without a password.

Save the certificate as `tls.crt` and the key as `tls.key`, in the
folder where you run the command below. Keep the key secret, and delete
both files after the command.

Put them into the namespace. The installer may do this too.

```bash
kubectl -n meho create secret tls meho-tls --cert=tls.crt --key=tls.key
```

You should see `secret/meho-tls created`. If your certificate comes
from an internal certificate authority, every laptop must trust it: see
[Tools for your laptop](laptop-tools.md#step-1-trust-the-sites-own-certificate-authority).

**Without a certificate**, the install makes a self-signed one, in the
Secret `meho-core-tls`. That is fine for a first test, but your laptop
must trust it before Step 5. Otherwise the `curl` lines of Step 5.2
print nothing, and the install check and `meho login` fail with a
certificate error. Right after Step 4, save the authority of that
certificate:

```bash
kubectl -n meho get secret meho-core-tls -o jsonpath='{.data.ca\.crt}' | base64 -d > meho-ca.crt
```

This page installs chart 0.45.0, which keeps the CA only in that Secret.
From chart 0.50.0 on, the CA is also in the ConfigMap `meho-core-ca`, and a
person who may not read Secrets gets it with
`kubectl -n meho get configmap meho-core-ca -o jsonpath='{.data.ca\.crt}' > meho-ca.crt`.

Then add `meho-ca.crt` to the trust store of your laptop, as in
[Tools for your laptop](laptop-tools.md#step-1-trust-the-sites-own-certificate-authority).
This file is a public certificate, not a secret.

## Step 2: With no internet: your own registry

Skip this step when the cluster can pull images from the internet
(`ghcr.io`, `docker.io` and `quay.io`).

### 2.1 The list of images

```bash
helm pull oci://ghcr.io/evoila/meho-chart --version 0.45.0 --untar
cat meho-chart/images.txt
```

You should see five lines. Each line has an image, fixed by its digest,
and its path in your registry:

```text
busybox@sha256:bdf57e528e45e4433820e045b29b4597825a1c9e38353532d90a01445013f82e library/busybox:1.37
pgvector/pgvector@sha256:ac08538c6f8b9904c33c8224c5e5706dbe760aca29db1d096972b4052c22a75d pgvector/pgvector:0.8.7-pg17-bookworm
quay.io/keycloak/keycloak@sha256:79c623a22abacf3fe6c00a5fb30f5b7843d717b234033b80995891c06116d244 keycloak/keycloak:26.8.1
quay.io/openbao/openbao-ubi@sha256:33c4c3a7aeb8b812d570939bd7275f829901031e0a6b3e655207d8f0945bd248 openbao/openbao-ubi:2.7.1
valkey/valkey@sha256:2d04268dfa26ab31cfa3fdc538866e76438b2d00e41db41b8cb86d780ac5a416 valkey/valkey:9.0-alpine
```

The list has every image of the chart except MEHO's own. You copy that
one too.

### 2.2 Copy the images

This uses [crane](https://github.com/google/go-containerregistry/blob/main/cmd/crane/doc/crane.md),
with a registry login that may push. Run it on a machine that reaches
both the internet and your registry, close to the registry: the MEHO
image has one layer of about 240 MB, and a slow or cut connection stops
the upload.

```bash
{
  printf 'Password of the push login: '; IFS= read -rs PUSH_PASSWORD; echo
  if [ -n "$PUSH_PASSWORD" ]; then
    printf '%s' "$PUSH_PASSWORD" | crane auth login registry.example.com -u <push user> --password-stdin
  else
    echo 'No password was typed. No login was made.'
  fi
  unset PUSH_PASSWORD
}
```

Then copy the images:

```bash
while read -r source path; do
  crane copy "$source" "registry.example.com/meho/$path"
done < meho-chart/images.txt
crane copy ghcr.io/evoila/meho:v0.45.0 registry.example.com/meho/evoila/meho:v0.45.0
crane digest ghcr.io/evoila/meho:v0.45.0
crane digest registry.example.com/meho/evoila/meho:v0.45.0
```

The two `crane digest` lines must print the same `sha256:` value. The
pods pull the five images of the list by their digest, so for them the
tag in your registry is only a label. MEHO's own image is pulled by its
tag, `v0.45.0`.

### 2.3 The nodes must trust your registry

The cluster admin does this. If your registry has a certificate from an
internal authority, the nodes of the VKS cluster must trust it.
Otherwise every pull fails with `x509: certificate signed by unknown authority`.

- Add the authority to the cluster variable
  `osConfiguration.trust.additionalTrustedCAs` of the VKS cluster. See
  the [VKS variable reference](https://developer.broadcom.com/xapis/vmware-vsphere-kubernetes-service/latest/variable-docs.html).
- VKS then replaces or updates the nodes. **A node that VKS updates in
  place can keep failing with `x509`.** Its container runtime keeps the
  old list of trusted authorities. Have VKS replace that node.
- Check one pull from your registry on every worker node before you go
  on.

### 2.4 The pull secret

The installer makes this in the namespace, with a registry login that
may only pull. `read -rs` keeps the password out of the screen and out
of your shell history.

```bash
{
  printf 'Password of the pull login: '; IFS= read -rs PULL_PASSWORD; echo
  if [ -n "$PULL_PASSWORD" ]; then
    printf '{"auths":{"registry.example.com":{"auth":"%s"}}}' \
      "$(printf '%s:%s' '<pull user>' "$PULL_PASSWORD" | base64 | tr -d '\n')" \
      | kubectl -n meho create secret generic registry-pull \
          --type=kubernetes.io/dockerconfigjson --from-file=.dockerconfigjson=/dev/stdin
  else
    echo 'No password was typed. Nothing was made.'
  fi
  unset PULL_PASSWORD
}
```

You should see `secret/registry-pull created`.

## Step 3: Your two values files

From here on, use the installer's login file:

```bash
export KUBECONFIG=$PWD/meho-installer.kubeconfig
```

### 3.1 `values-vks.yaml`, the same for every VKS cluster

```bash
curl -fsSLO https://raw.githubusercontent.com/evoila/meho/main/deploy/values-examples/values-vks.yaml
```

This file:

- sets Traefik as the way in, on HTTPS only (port 80 answers 404);
- turns on the web console;
- lets Traefik, in the namespace `traefik`, reach MEHO and the Keycloak
  login page. The built-in OpenBao and Keycloak have their own network
  rules, on by default: no other pod in the cluster reaches them.

It expects Traefik in the namespace `traefik`. If yours is in another
namespace, change `traefik` in the file.

It does not say which networks MEHO may manage. Your own file sets that
in Step 3.2 (`config.targetSsrfAllowlist`). Without it, MEHO refuses
every target on a private address.

You do not run anything with this file now. Step 4 installs MEHO once,
with this file and your own file of Step 3.2 together. Where both set
the same value, your own file wins.

### 3.2 `values.yaml`, your own

Make a new tenant id (a UUID you pick once and keep for the life of the
install):

```bash
uuidgen | tr A-Z a-z
```

Then write `values.yaml`:

```yaml
image:
  tag: v0.45.0
# Only with no internet (Step 2). Otherwise leave out these four lines,
# also the line "global:". An empty "global:" stops the install.
global:
  imageRegistry: registry.example.com/meho
  imagePullSecrets:
    - name: registry-pull
ingress:
  host: meho.example.com
  tls:
    secretName: meho-tls        # empty: the install makes a self-signed certificate
coreKeycloak:
  hostname: meho.example.com    # the same name as ingress.host
  firstTenantId: "<the UUID from uuidgen>"
networkPolicy:
  extraEgress:
    # The systems MEHO manages. One rule for each network and port.
    - to:
        - ipBlock:
            cidr: 192.0.2.10/32 # your vCenter
      ports:
        - port: 443
          protocol: TCP
```

MEHO may reach only its own parts and DNS. List here every system MEHO
must reach, for example the vCenter and NSX. Without a rule, MEHO cannot
reach the vCenter it runs on.

MEHO also refuses a target on a private address by default. The vCenter
and NSX are usually on one. List their networks in
`config.targetSsrfAllowlist`, separated by commas:

```yaml
config:
  # List only the networks of the systems MEHO manages. Never 0.0.0.0/0.
  targetSsrfAllowlist: "192.0.2.0/24"
```

The network rule above decides what the pod may reach. This list decides
which addresses MEHO accepts as a target. A target needs both. Without
this list, `meho targets add` for a vCenter on a private address fails
with 422 and *"target destination is not a public address; refusing it
as a server-side request forgery risk"*. You can add the list later with
`helm upgrade` and the same command as Step 4.

### Another release name

The steps use the release name `meho`. You need another name, for
example, when a second MEHO runs in the same cluster. Then:

- Give each release its own namespace. The cluster admin makes it and
  its installer account, as in Step 1. Use the new namespace in place
  of the namespace `meho` in every command: after `-n`, in
  `kubectl create namespace` and `kubectl label namespace` (Step 1.1),
  in `--serviceaccount=<namespace>:meho-installer` (Step 1.2) and in
  `--namespace=<namespace>` (Step 1.3). Otherwise the role in the new
  namespace goes to the installer account of the first release.
  Two releases must never share a namespace: the Secrets
  of the setup Job carry the same label in every release, so the
  cleanup of Step 8 would also delete the passwords and the OpenBao
  unseal key of the other release.
- Use your release name in place of `meho` in `helm install` and in the
  names of Steps 5 to 8. For example, for the release `meho-two`, the
  Secret `meho-core-first-login` is `meho-two-core-first-login`.
- In your own file of Step 3.2, set the Secret of the web console to
  `<release>-core-ui-auth`. The install makes this Secret.
  `values-vks.yaml` names `meho-core-ui-auth`, and your file wins. For
  the release `meho-two`:

  ```yaml
  uiConsole:
    secretName: meho-two-core-ui-auth
  ```

  Without it, `helm install` fails with *"uiConsole.secretName must be
  empty or "meho-two-core-ui-auth""*.

## Step 4: Install

```bash
helm install meho oci://ghcr.io/evoila/meho-chart --version 0.45.0 -n meho \
  -f values-vks.yaml -f values.yaml \
  --wait --wait-for-jobs --timeout 20m
```

Pass `values-vks.yaml` first, so your own file wins where both set a
value. Do not add `--create-namespace`: the namespace exists, and the
installer may not create one.

To watch it, run this in a second terminal:

```bash
kubectl -n meho get pods -w
```

What happens, with the times of our test:

| After | What happens |
|---|---|
| 6 s | A setup Job makes every password and key, and keeps them in Secrets named `meho-core-*`. |
| 17 s | PostgreSQL, Keycloak, OpenBao, Valkey (the store of the live activity) and MEHO start. vSphere makes the two disks in a few seconds. A second Job sets up OpenBao. |
| 43 s | MEHO's database migrations end, and MEHO starts. |
| 108 s | Keycloak has loaded the realm `meho` and is ready. |
| 113 s | MEHO is ready. |
| 123 s | A third Job makes the first user in Keycloak. |
| 137 s | Helm ends. |

When Helm ends, you should see:

```text
NAME: meho
LAST DEPLOYED: ...
NAMESPACE: meho
STATUS: deployed
REVISION: 1
```

Then the install notes follow. On a slow cluster, the first start of
MEHO can take up to 15 minutes, because MEHO builds its search data on
an empty database. A pod that is `Running` but not `Ready` for some
minutes is normal then.

## Step 5: Check the install

### 5.1 Pods, disks and the way in

```bash
kubectl -n meho get pods
kubectl -n meho get pvc
kubectl -n meho get ingress
```

You should see:

```text
NAME                       READY   STATUS      RESTARTS   AGE
meho-<id>                  1/1     Running     0          2m23s
meho-broadcast-<id>        1/1     Running     0          2m23s
meho-keycloak-0            1/1     Running     0          2m23s
meho-postgres-0            2/2     Running     0          2m23s
meho-vault-0               2/2     Running     0          2m23s
meho-vault-init-<id>       0/1     Completed   0          2m23s
```

`<id>` is a random part of the name, different in every install.

Both disks, `data-meho-postgres-0` and `data-meho-vault-0`, are `Bound`
with 10Gi on the storage class of Step 1.5: the default, or the class
named in your `values.yaml`. The Ingress `meho` has the
class `traefik` and the address of Traefik.

### 5.2 Health, through Traefik

```bash
curl -s https://meho.example.com/healthz
curl -s https://meho.example.com/ready | jq -c '[.status, (.checks[] | "\(.name)=\(.ok)")]'
curl -s -o /dev/null -w '%{http_code}\n' http://meho.example.com/healthz
```

You should see:

```text
{"status":"ok"}
["ready","keycloak=true","vault=true","db=true","broadcast=true","docs_backends=true"]
404
```

The `404` is right: MEHO answers on HTTPS only.

### 5.3 The install check

`install-verify.sh` runs the install checks of a release against your
install. Take the script of your version:

```bash
curl -fsSLO https://raw.githubusercontent.com/evoila/meho/v0.45.0/scripts/acceptance/install-verify.sh
COMMIT=$(helm show chart oci://ghcr.io/evoila/meho-chart --version 0.45.0 | sed -n 's/^appVersion: //p')
bash install-verify.sh --host meho.example.com --namespace meho --release meho --expected-git-sha "$COMMIT"
```

If your laptop does not trust the authority of your certificate yet,
add `--cacert <the authority's file>` to the last line.

You should see six lines that start with `[ok]`, and at the end:

```text
install-verify.sh: 6 passed, 0 failed, 0 warned
[ok]   MEHO is up
```

## Step 6: The first user, `meho login`, `meho status`

The install made one Admin login with a temporary password (`admin`, in
`MEHO-Admins` and `MEHO-Platform-Admins`).
Write the login into a file that only you can read:

```bash
umask 077
kubectl -n meho get secret meho-core-first-login \
  -o go-template='{{range $k,$v := .data}}{{$k}}: {{$v | base64decode}}{{"\n"}}{{end}}' > first-login.txt
```

`first-login.txt` has two lines: `admin_password` and `admin_username`.

Log in with the command line:

```bash
meho login https://meho.example.com
```

The command prints an address and a short code. Open the address on
any device with a browser, enter the code and sign in as `admin` with
its temporary password. Keycloak asks for a new password, a name and an
email. No browser opens on the machine where the CLI runs, and nothing
comes back to it from the browser: the CLI sees the login by itself.
Then you should see `Logged in to https://meho.example.com`.

!!! warning "`meho login` changes your default MEHO"

    The command line keeps one login. If you already use another MEHO,
    log in to this one with its own folder, for example
    `XDG_CONFIG_HOME=$HOME/.config/meho-second MEHO_KEYRING_DISABLE=1 meho login https://meho.example.com`,
    and use the same two settings for every later command.
    `MEHO_KEYRING_DISABLE=1` keeps the login in that folder, not in the
    keyring of your system.

Check the whole chain:

```bash
meho status
```

You should see:

```text
Logged in as <your email> (sub: ...)
  Tenants:
    main  tenant_admin  (current)
  Vault: reachable, read OK (version=1)
  DB:    migrated, revision 0137
  Readiness: ready (keycloak, vault, db, broadcast, docs_backends ok)
  Approvals: you may approve your own changes (a change of rights only with a click in the web console; in MEHO's own login realm a change of rights needs a platform admin, who may approve one they asked for, also with a token or an agent; one that can change the approval sign-in never runs alone, also not for a platform admin); MEHO refuses a change that resets or sets the password of your own login; decisions on someone else's instruction are refused; approval key configured
  Features: all configured
  Connector packages: none
```

`Connector packages: none` is right for the public image. With a
connector package, for example evoila's enterprise pack with the
VMware connectors, the last line lists each package with its version
and digest instead:

```text
  Connector packages:
    <package name> <version> (sha256:...)
```

Keep the new password in your key store, and delete the file. On
Linux:

```bash
shred -u first-login.txt
```

macOS has no `shred`. There, use `rm -P first-login.txt`.

## Step 7: The OpenBao unseal key

OpenBao, MEHO's built-in password safe, needs its unseal key after
every restart. The install keeps the key in the Secret
`meho-core-vault-unseal`, so OpenBao unseals itself. Copy the key to
your own key store now, for the day the Secret is lost:

```bash
umask 077
kubectl -n meho get secret meho-core-vault-unseal \
  -o jsonpath='{.data.key}' | base64 -d > unseal-key.txt
```

Copy the key from `unseal-key.txt` into your key store, then delete the
file with `shred -u unseal-key.txt` (on macOS: `rm -P unseal-key.txt`).
Keep the Secret in the cluster. To
copy the key without a file, and to choose who unseals OpenBao, see
[OpenBao unseal key](openbao-unseal-key.md#save-the-key-now).

**MEHO now runs.** Go on with
[the setup page and the settings file](setup-page.md). To manage a
vCenter, follow
[From a fresh install to the first VMware call](../guides/first-vmware-call.md).

## Step 8: Remove the install fully

`helm uninstall` leaves three kinds of objects behind: the two disks,
the Secrets with the passwords and keys, and the objects of the setup
Jobs. Delete them together, or none of them. New passwords do not match
old data, and old passwords do not match a new database.

The third command below deletes every Secret of the setup Job in the
namespace. So run it only in a namespace that holds this one release
(see [Another release name](#another-release-name)).

```bash
helm uninstall meho -n meho --wait
kubectl -n meho delete pvc -l app.kubernetes.io/instance=meho
kubectl -n meho delete secret -l meho.evoila.com/managed-by=core-bootstrap
kubectl -n meho delete configmap,serviceaccount,role,rolebinding -l app.kubernetes.io/instance=meho
kubectl -n meho get all,pvc,secrets,configmaps,serviceaccounts,roles,rolebindings
kubectl -n meho get secret -l meho.evoila.com/managed-by=core-bootstrap --no-headers
```

You should see `release "meho" uninstalled`, then the two disks, the
Secrets and four other objects deleted. Each command lists what it
deletes. The number of Secrets depends on your settings.

The fifth command shows only what the cluster admin made in Step 1 and
Step 2: the installer account and its RoleBinding, the pull secret and
the TLS Secret, plus the account `default` and the ConfigMap
`kube-root-ca.crt` that every namespace has. The last command checks
the Secrets of the setup Job: it must list no Secret.

The cluster admin can check with `kubectl get pv` that no disk of the
install is left.

## Common problems

| What you see | Why, and what to do |
|---|---|
| Traefik's `EXTERNAL-IP` stays `<pending>`, with `VirtualMachineService IP not found` | The Supervisor cannot give the address in `loadBalancerIP`. It is not in the Supervisor's range, or it is in use. See the end of Step 1.4. |
| `error: Cannot read file tls.crt` | The certificate files are not in the folder where you ran the command (Step 1.7). |
| "unbound immediate PersistentVolumeClaims" for some seconds | Normal on vSAN. It goes away when vSphere has made the disk. If it stays, check the storage class of Step 1.5: the cluster has no default, or the class named in your `values.yaml` is not in the list of `kubectl get storageclass`. |
| A pod stays in `ImagePullBackOff` | With your own registry: check the digest copy (Step 2.2), the pull secret (Step 2.4) and the trust of the nodes (Step 2.3). |
| `x509: certificate signed by unknown authority` in a pull | The nodes do not trust your registry (Step 2.3). |
| `https://meho.example.com/ui/` shows an error 503 | Your `values-vks.yaml` is an old copy without the web console. Take it again (Step 3.1) and run `helm upgrade` with the same command as Step 4. |
| `http://meho.example.com` answers with a page, not 404 | Your `values-vks.yaml` is an old copy without the HTTPS-only setting. Same fix. |
| The worker nodes are rebuilt every few minutes | A firewall rule, for example in NSX, blocks the traffic from the workers to the control plane. Remove that rule. |
| `the server has asked for the client to provide credentials` | The installer's token has ended after 8 hours. Ask the cluster admin for a new login file, as at the end of Step 1.3. |
| Your login to another MEHO is gone | You ran `meho login` without its own folder. Log in to that MEHO again. |
| `helm install` fails with *"uiConsole.secretName must be empty or …"* | Your release name is not `meho`, and your own values file does not set `uiConsole.secretName`. See [Another release name](#another-release-name). |
| `meho targets add` answers 422 *"target destination is not a public address"* | `config.targetSsrfAllowlist` does not list the network of the target. See the end of Step 3.2. |
| `meho targets add` prints a target with empty fields and the id `00000000-…` | Your `meho` command line is older than MEHO. The request waits for approval: check with `meho approvals list`. Install the command line of the chart's version. |
