# From a fresh install to the first VMware call

This page takes you from a fresh MEHO on your own Kubernetes (install
form 3, for example [on VKS](../install/form-3-vks.md)) to the first
read on a vCenter. It puts five steps on one page:

1. Let MEHO accept the vCenter's address.
2. Add the vCenter as a target.
3. Store the vCenter login.
4. Probe the target.
5. Run a first read.

Each step links to the page with all the details.

## What you need first

- MEHO runs, and `meho login` and `meho status` work
  ([Install MEHO on VKS by hand](../install/form-3-vks.md), Steps 1 to 6).
- The VMware connectors. They come with evoila's enterprise pack, a
  connector package on top of the public image. `meho status` lists the
  package under `Connector packages`, and `meho connector list` shows
  connector ids that start with `vmware-`, for example `vmware-rest-9.0`.
  Without the pack, MEHO refuses `product: vmware` with 422
  `unknown_product`. See the
  [connector reference](../reference/connectors.md#evoilas-enterprise-pack).
- The `meho` command line of the same version as MEHO. `meho version`
  prints both versions.
- You are a tenant admin (`MEHO-Admins`). The first user of the install,
  `admin`, is one.
- From your vSphere admin:
    - the address of the vCenter, as MEHO reaches it from inside the
      cluster. This page uses `192.0.2.10`;
    - the DNS name in the vCenter's certificate. This page uses
      `vcenter.example.com`;
    - the root certificate of the vCenter's own certificate authority
      (the VMCA root CA), in PEM format, saved as `vmca-root.pem`;
    - a vCenter login for MEHO, with the rights in
      [Network ports and account rights](targets-and-secrets.md#network-ports-and-account-rights-the-vmware-family).
      For a first read, the `Read-only` role is enough.

## Step 1: Let MEHO accept the vCenter's address

MEHO checks every target address twice:

- The network rule `networkPolicy.extraEgress` decides what the MEHO pod
  may reach.
- The list `config.targetSsrfAllowlist` decides which private addresses
  MEHO accepts as a target. It is empty after the install, so MEHO
  refuses every private address.

The vCenter needs both. Put both in your own `values.yaml` of
[Step 3.2](../install/form-3-vks.md#32-valuesyaml-your-own). List only
the networks of the systems MEHO manages:

```yaml
networkPolicy:
  extraEgress:
    - to:
        - ipBlock:
            cidr: 192.0.2.10/32 # the vCenter
      ports:
        - port: 443
          protocol: TCP
config:
  # Comma-separated. Never 0.0.0.0/0.
  targetSsrfAllowlist: "192.0.2.0/24"
```

If you set them after the install, run `helm upgrade` with the same
release name, namespace, chart version and values files as your
`helm install`. Give every `-f` file of the install, in the same order.
That includes the file that selects the image with the VMware
connectors, if your install has one. A file you leave out falls back to
the chart's default, for example the public image without the VMware
connectors:

```bash
helm upgrade <release> oci://ghcr.io/evoila/meho-chart --version <chart version> -n <namespace> \
  -f <first values file> -f <next values file> ... \
  --wait --wait-for-jobs --timeout 20m
```

`helm get values <release> -n <namespace>` shows the values of the
running install, so you can check that none is lost.

Without the list, Step 2 fails with 422 and *"target destination is not
a public address; refusing it as a server-side request forgery risk"*.
On a Linux server (install form 2), the list is set with
`sudo meho-host target-networks <list>` instead
([The target networks](../install/form-2-linux-server.md#the-target-networks)).

## Step 2: Add the vCenter as a target

```bash
meho targets add vcenter-01 --product vmware --host 192.0.2.10 \
  --tls-server-name vcenter.example.com \
  --tls-ca-pin "$(cat vmca-root.pem)"
```

- `--product vmware` is the part of the connector id before the first
  dash (`vmware-rest-9.0` gives `vmware`).
- `--tls-server-name` is needed because MEHO reaches the vCenter by its
  address, but the certificate names its DNS name.
- `--tls-ca-pin` makes MEHO trust the VMCA root CA for this target only.
  Pin the root, not the vCenter's own certificate. Then a new vCenter
  certificate does not break the target.

What the command prints depends on your MEHO version:

- It prints the new target. Then the target exists, and you go on with
  `meho targets describe` below. MEHO before v0.47.0 adds the target at
  once.
- It prints an approval id. Then the new target waits until a person
  approves it. Approve it:

    ```bash
    meho approvals approve <approval id>
    ```

    The command opens your browser for a fresh sign-in. A tenant admin
    may approve their own request. See
    [Approve on the command line](approvals-and-break-glass.md#approve-on-the-command-line).
    `meho approvals list` shows the requests that still wait.

Then read the place where MEHO looks for the target's login:

```bash
meho targets describe vcenter-01
#   ...
#   secret_ref:        tenants/<tenant-id>/vcenter-01
```

## Step 3: Store the vCenter login

MEHO keeps the login in its built-in OpenBao (its password safe), at the
`secret_ref` of Step 2. You store it with the `meho` command line. You
need no Vault token and no Vault target for this.

Make a new file that only you can read:

```bash
CREDS="$(mktemp)"
```

Open the file `$CREDS` in an editor and write the login. The password
stays out of your shell history:

```json
{"username": "svc-meho@vsphere.local", "password": "<password>"}
```

Save the file. Then send it, with the mount `secret` and the
`secret_ref` of Step 2:

```bash
meho vault kv put secret tenants/<tenant-id>/vcenter-01 --data @"$CREDS"
```

The write waits until a person approves it. The command prints an
approval id. Who may approve it depends on your MEHO version:

- From MEHO v0.46.0 on, a tenant admin may approve their own request.
  Approve it with `meho approvals approve <approval id>`, as in Step 2.
- MEHO before v0.46.0 refuses that with 403 `self_approval_forbidden`.
  Then a second person who is a tenant admin (`MEHO-Admins`) in the same
  tenant approves it, in the web console or with
  `meho approvals approve <approval id>`. A fresh install has one
  tenant admin, `admin`. The second login of the install, `approver`,
  is a tenant operator (`MEHO-SA-Operators`). It may approve the
  request, but MEHO then runs the write with its rights, and OpenBao
  lets a tenant operator write only under
  `tenants/<tenant-id>/rotation/`. So the write fails. Add a second
  person to `MEHO-Admins` first, with the steps "To add a second
  admin" in
  [If you are the only admin](../install/form-3-your-kubernetes.md#if-you-are-the-only-admin).

After the approval, MEHO writes the login. `meho approvals show
<approval id>` shows the result. Then delete the file:

```bash
rm -f "$CREDS"
```

The details, and the same steps in the web console, are in
[Store the credential through MEHO](targets-and-secrets.md#store-the-credential-through-meho).

## Step 4: Probe the target

```bash
meho targets probe vcenter-01
```

You should see `reachable: true`, with the product and version that
MEHO found. MEHO uses that version to pick the right VMware connector
for this target.

## Step 5: Run a first read

Take the VMware connector that matches the version of Step 4:
`vmware-rest-9.0` for vCenter 9.x, `vmware-rest-8.0` for vCenter 8.0
Update 1 to Update 3. This page uses `vmware-rest-9.0`.

The first read is `vmware.vm.list`, the list of virtual machines. It is
`safe`, and it needs no arguments:

```bash
meho operation call vmware-rest-9.0 vmware.vm.list --target vcenter-01
```

The first line of the answer names the operation and its status, for
example:

```text
vmware-rest-9.0 vmware.vm.list — status=ok (412ms)
```

`status=ok` means the whole chain works: the address, the certificate,
the login and the connector. The command then exits with 0. A long list
comes back as a link to the stored result (`result handle:`). See
[Run your first operations](first-operations.md) for the rest of the
ladder.

## Multi-step operations wait for a person

A multi-step operation runs other operations as its steps. MEHO looks
for a stored row for each step: a known operation with its facts. The
VMware connector package ships no stored rows for these steps. For an
operation of a connector package, a step with no stored row counts as
`dangerous`. The operation gets the highest level of itself and its
steps. For an imported operation, a step with no stored row counts as
`destructive`.

On a target marked high risk, a step with no stored row counts as
`destructive`, so the operation is `destructive` too.

**Which calls wait.** A person's call and an agent's call of such an
operation always wait for a person. A standing grant or a run approval
can cover a call of a service login, but not in these cases:

- the operation is `destructive`;
- the operation says it cannot be undone and has no preview that shows
  what else is affected (MEHO holds it at `dangerous`);
- the connector package marks each call of the operation for its own
  approval, for example a call that handles a password or runs inside a
  guest machine.

**Check one operation.** Ask `meho policy explain` with the target of
the call, for example
`meho policy explain vmware-rest-9.0 vmware.composite.datastore.dir.create --me --target <target-name>`.
The line `Today:` of the answer names the rule that decided:

- `model:destructive_waits` or `model:always_waits`: every call waits
  for a person. No standing grant and no run approval covers it.
- `model:waits_for_person`: a person approves the call. For a service
  login, a standing grant or a run approval can cover it.

The same line names the reason `step_row_missing_in_package` when a step
with no stored row set the level.
`GET /api/v1/operations/governed-subops` lists the steps of an
operation.

**Who may approve.** By default, an Operator, an Admin or a Platform
Admin approves a `dangerous` call, and an Admin or a Platform Admin
approves a `destructive` call. A Reader approves nothing and cannot run
these operations. A stored policy file can ask for a higher role: see
[Who may approve](approvals-and-break-glass.md#who-may-approve). The
line `Who may approve` of `meho policy explain` shows the roles for your
install.

**What comes later.** A later version of the VMware connector package
ships the step rows with their facts.

## When it does not work

| What you see | Why, and what to do |
|---|---|
| 422 *"target destination is not a public address"* at Step 2 | `config.targetSsrfAllowlist` does not list the vCenter's network. Step 1. |
| 422 `unknown_product` at Step 2 | No VMware connector package is installed. See [What you need first](#what-you-need-first). |
| `meho targets add` prints a target with empty fields and the id `00000000-…` | Your `meho` command line is older than MEHO. The request still waits: check `meho approvals list`. Install the command line of MEHO's version. |
| The probe or the call times out | The network rule `networkPolicy.extraEgress` does not let the MEHO pod reach the vCenter. Step 1. |
| `connector_tls_verify_failed` | The pin or the server name does not match the vCenter's certificate. Check `--tls-server-name` and the VMCA root CA. See [What can go wrong here](targets-and-secrets.md#what-can-go-wrong-here). |
| `connector_auth_failed` | The vCenter refused the login. Store the right login again (Step 3). |
| `connector_vault_forbidden` | Most often, the login is stored at another path than the target's `secret_ref`. Compare the path of Step 3 with `meho targets describe vcenter-01`. If the paths match, Vault still refused the read: see the `connector_vault_forbidden` row in [What can go wrong here](targets-and-secrets.md#what-can-go-wrong-here). |

More errors and their fixes are in
[Register targets and secrets](targets-and-secrets.md#what-can-go-wrong-here).
