# Form-2 install script: `deploy/linux-server/install.sh` (#4733, #4635, #4636, #4735, #4736, #6828)

## Overview

Install form 2 puts MEHO on a plain Linux server that has no internet. The
customer copies one download onto the machine and runs one script as root:
`install.sh`. The design is in the internal form-2 design note. Section 4
gives the layout of the download, and section 5 gives the steps. The
Linux server install is not released for customers yet.

Before step 1 the script finds out whether MEHO is installed already (see
[The update](#the-update)). On a machine without MEHO it runs the six steps
of the design:

1. **Check the machine.** Each check prints `[ok]` or `[WARN]`, or stops the
   script with exactly one `[FAIL]` line. The line says what is wrong and
   what to fix. Nothing on the machine changes in this step.
2. **Prepare the machine.** It creates `/var/lib/meho` and `/etc/meho`
   (both mode 0700). Then it turns on the MEHO host firewall and turns
   firewalld or ufw off (see [The host firewall](#the-host-firewall)).
   Then it writes RKE2's settings, with RKE2's CIS profile and its pod
   security file (see [RKE2's CIS profile](#rke2s-cis-profile)), copies the
   join token when the join options are given, copies the MEHO image archive and the storage
   manifest to the folders where RKE2 reads them, and writes the setting
   that makes RKE2's Traefik redirect port 80 to 443. It also
   installs the host command `meho-host`, with the three files of `lib/` it
   sources ([linux-server-meho-host.md](linux-server-meho-host.md)).
3. **Install and start RKE2.** It runs RKE2's own installer in offline
   mode. Then it runs the host steps of RKE2's CIS profile: the `etcd` user
   and group, and RKE2's kernel settings, copied to `/etc/sysctl.d` and
   loaded. Then it starts `rke2-server`, and waits until the node is Ready,
   until `local-path` is the default storage class, and until the storage
   provisioner runs.
4. **Install the MEHO core.** It writes the answers of this place to
   `/etc/meho/values-place.yaml` and runs the download's Helm with the
   chart, `values-single-node.yaml` and that file. Helm waits until every
   pod and Job is done.
5. **Write the two one-time files.** The first-login passwords and the
   unseal key go from two Kubernetes Secrets into two files that only root
   can read.
6. **Install the `meho` command, and write the console CA and the install
   record.** The result names the console address, the CA file, the paths
   of the two one-time files, and where to read the first-start list after
   the first login.

`--from-disk --hostname <fqdn>` runs only the steps that need the host name:
RKE2's settings, the start of RKE2, and steps 4 to 6. Before the start it
also runs the host steps of the CIS profile, which change nothing where a
full install ran before. It is for a machine
where RKE2's own state was removed on purpose, but its files, the chart and
the image archives are still on the disk. The appliance's first start uses
it (form-1 design, section 2).

On a machine where MEHO is installed, the same script updates it to the
version of its download (design, section 7). There is no separate update
command. See [The update](#the-update).

Exit codes: 0 when MEHO is installed or updated, 1 when a check or a step
failed, 2 for wrong usage (an unknown option or a bad value).

The download itself, `meho-linux-<version>-amd64.tar`, is built by
`build-download.sh` (#4734); see
[linux-server-download.md](linux-server-download.md).

The install, `--from-disk` and the update all end with the console CA and
the line that names where to read the first-start list (see
[Step 6](#step-6-the-meho-command-the-console-ca-and-the-install-record)).

## Key files

| File | What it holds |
| --- | --- |
| `install.sh` | Options, `--help`, the order of the steps, `--from-disk`, the error trap. |
| `lib/common.sh` | Machine paths, the lists of download files, the Helm release name, `ok`, `warn`, `fail` and `usage_error`, and `take_host_lock`, the lock that the `meho-host` commands that change the machine share (see [The target networks](#the-target-networks)). |
| `lib/net.sh` | IPv4 helpers: the format of an address or a range, and whether two ranges overlap. |
| `lib/checks.sh` | Step 1: one function per check. |
| `lib/firewall.sh` | The host firewall: the checks of step 1 (`nft`, the admin network), the files and the start in step 2, `firewall_state` and `firewall_port_list`. |
| `lib/prepare.sh` | Step 2: folders, `config.yaml`, join token, image archive, storage manifest, the Traefik redirect, and `meho-host` with the lib files it sources. |
| `lib/cis.sh` | RKE2's CIS profile: the pod security file that `config.yaml` names, the host steps of step 3 (the `etcd` user and group with the record of the parts the install created, the kernel settings), and `cis_state`. `meho-host` sources it too. |
| `lib/rke2.sh` | Step 3: RKE2's installer, the start, and the wait with one time limit. For the update: the restart, and the wait for the new run of `rke2-server`. |
| `lib/update.sh` | The update: finding the install, reading `install.json`, the refused options, the version step, the connector packages, the backup question, the OS packages of the appliance, the result lines. |
| `lib/targets.sh` | The rule of the target networks (`parse_target_networks`), for `--target-networks` and `meho-host target-networks`, and the last block of `values-place.yaml` (`render_target_values`); see [The target networks](#the-target-networks). `meho-host` sources it too. |
| `lib/core.sh` | Steps 4 to 6: the versions of the download, the place values, the Helm call, the two one-time files, the `meho` command, the console CA file, the install record, the result lines (with where to read the first-start list). |
| `values-single-node.yaml` | The Helm values for one node. The download ships it as `chart/values-single-node.yaml`. |
| `meho-host` | The host command: `check` (with the hardening lines), `support-bundle`, `admin-network`, `target-networks`, `log-server` (only on the appliance), `uninstall` and the others; see [linux-server-meho-host.md](linux-server-meho-host.md). |
| `storage/local-path-storage.yaml` | Rancher's local-path provisioner v0.0.37 manifest with five changes. |
| `tests/` | Python `unittest` suites that run `install.sh` against a fake machine. |
| `.shellcheckrc` | Lets shellcheck follow the `source` lines of `install.sh`. |

The files in `lib/` are sourced, not run. Functions get their inputs as
arguments. Global names are in upper case, which keeps shellcheck quiet
about names that another file defines.

## Control flow

### Step 1: the checks, in order

| Check | Passes when | Source of the facts |
| --- | --- | --- |
| root | `id -u` is 0 | `id` |
| operating system | x86-64 and systemd. Ubuntu 24.04 is `[ok]`; another Linux gets `[WARN] not tested` and the install goes on | `uname -m`, `/run/systemd/system`, `/etc/os-release` |
| download | every file of `DOWNLOAD_FILES` is next to `install.sh`, and the chart file that `VERSION` names exists | the download folder |
| processors | at least 4 online | `getconf _NPROCESSORS_ONLN` |
| memory | `MemTotal` at least 7 GiB, which a machine with 8 GB shows | `/proc/meminfo` |
| disk | at least 80 GB free for `/var/lib` | `df -P -k /var/lib` |
| other runtime | none of `k3s`, `rke2`, `kubelet`, `containerd`, `dockerd`, `crio` is on `PATH` or runs | `command -v`, `pgrep -x` |
| ports | TCP 80, 443, 6443, 9345, 10250, 2379, 2380, 2381, 9099, 8081, 9091 and UDP 8472 are free, and the ports that parts of RKE2 listen on only on 127.0.0.1: TCP 2382, 10010, 10248, 10249, 10256, 10257, 10258, 10259 | `ss -H -l -n` |
| clock | the clock is synchronised | `timedatectl show --property=NTPSynchronized` |
| host name | a fully qualified name; default `hostname -f`, in lower case | `--hostname` |
| DNS | the name has an A record in DNS; `/etc/hosts` does not count | see below |
| address | the record points to an address of this machine, or to `--public-address` | `ip -4 -o addr show scope global` |
| ranges | the pod and service ranges do not overlap each other, the machine's addresses or its routes (the default route is left out) | `ip -4 -o addr show`, `ip -4 route show` |
| nftables | `nft` is on the machine and can read the kernel's tables | `command -v nft`, `nft list tables` |
| admin network | SSH stays possible for the admin after the install; see [The admin network](#the-admin-network) | `--admin-network`, `SSH_CONNECTION` |
| join and firewall | with `--join-address`, a `[WARN]` that the rules block a join until both machines accept the other node | `--join-address` |

The checks of root, of the download and of its `VERSION` file run first,
under the header "Find the install", because finding the install needs
them (see [The update](#the-update)). The other checks follow under
"Step 1".

The place answers are checked before any step runs, as wrong usage (exit
code 2): `--first-tenant-id` must be a UUID, `--admin-user` takes letters,
digits and `. _ - @` and is put in lower case first (Keycloak keeps user
names in lower case). There is no `--approver-user`: the install makes
one Admin login. A record or a values file of an older install that has
an `approver_user` or `approverUsername` key still works: the update
ignores the key and writes both files again without it, and it leaves the
login that exists in Keycloak as it is. So the values go into the Helm values and the install record as
they are, with no escaping.

**Why DNS needs care.** On Ubuntu, `systemd-resolved` answers from
`/etc/hosts` too, also through its stub at 127.0.0.53. So when
`systemd-resolved` runs, the check asks with
`resolvectl query --synthesize=no --cache=no -4`. Without it, the check asks
`getent -s dns ahostsv4`, which uses only the `dns` source of the name
service.

### Step 2: what is written

| Path | Mode | Content |
| --- | --- | --- |
| `/var/lib/meho`, `/etc/meho` | 0700 | folders |
| `/etc/meho/firewall.nft` | 0600 | the MEHO host firewall: the table `inet meho` |
| `/etc/systemd/system/meho-firewall.service` | 0644 | the boot unit that loads `firewall.nft` |
| `/etc/systemd/system/rke2-server.service.d/meho-firewall.conf` | 0644 | RKE2 starts only while the table `inet meho` is loaded |
| `/etc/rancher/rke2/meho-pss.yaml` | 0600 | the pod security file of RKE2's CIS profile, with one more exempt namespace (see [The pod security file](#the-pod-security-file)) |
| `/etc/rancher/rke2/config.yaml` | 0600 | `write-kubeconfig-mode: "0600"`, `tls-san`, `ingress-controller: traefik`, `cluster-cidr`, `service-cidr`, `profile: cis`, `pod-security-admission-config-file`; with the join options also `server` and `token-file` |
| `/etc/meho/join-token` | 0600 | a copy of `--join-token-file`, only with the join options |
| `/var/lib/rancher/rke2/agent/images/meho-images.linux-amd64.tar.zst` | 0600 | the MEHO image archive |
| `/var/lib/rancher/rke2/server/manifests/local-path-storage.yaml` | 0600 | the storage manifest |
| `/var/lib/rancher/rke2/server/manifests/rke2-traefik-config.yaml` | 0600 | a `HelmChartConfig` for `rke2-traefik`: port 80 redirects to 443 |
| `/usr/local/sbin/meho-host` | 0755 | the host command, a copy of `meho-host` from the download |
| `/usr/local/lib/meho-host/firewall.sh`, `/usr/local/lib/meho-host/cis.sh`, `/usr/local/lib/meho-host/targets.sh` | 0644 | copies of `lib/firewall.sh` and `lib/cis.sh`, which `meho-host` sources for its hardening lines (#4638), and of `lib/targets.sh`, for the rule of `meho-host target-networks` (#6828) |

The join token goes from file to file with `install`. It is never on a
command line, in the output or in `config.yaml`.

RKE2's installer puts RKE2's own image archive into the images folder
itself, after it checks the archive against `sha256sum-amd64.txt`. So the
script copies only the MEHO archive.

### Step 3: start and wait

`install_rke2` runs `INSTALL_RKE2_ARTIFACT_PATH=<download>/rke2 sh <download>/rke2/install.sh`.

`prepare_cis_host` then makes the `etcd` user and group and loads RKE2's
kernel settings (see [The host steps](#the-host-steps)). RKE2 checks both
when it starts with the CIS profile and stops when one is missing, so they
must be in place before the start.

`start_rke2` runs `systemctl enable --now --no-block rke2-server.service`.
The unit sets `TimeoutStartSec=0`, so a start that waits for the service
could wait forever. With `--no-block` the script sets the time limit itself.

`wait_for_rke2` polls RKE2's own kubectl
(`/var/lib/rancher/rke2/bin/kubectl --kubeconfig /etc/rancher/rke2/rke2.yaml`)
every 5 seconds, for 15 minutes in total, for three things in order: the
node is Ready, `local-path` carries the default-class annotation, and the
provisioner Deployment has an available replica. On the time limit the
script prints one `[FAIL]` line that names what did not happen and the
command that shows RKE2's log.

### Step 4: the core

`write_place_values` writes `/etc/meho/values-place.yaml` (form-2 design,
section 6): the host name as `ingress.host` and `coreKeycloak.hostname`,
the first tenant's id and the two user names. Without `--first-tenant-id`,
the id comes from an existing `values-place.yaml`, so a second run keeps the
id Keycloak already uses; on a fresh machine it is a new UUID read once from
`/proc/sys/kernel/random/uuid`. The chart reaches its built-in parts by pod
label (#4047), so the file holds no network-policy range for them. Older
installs wrote the pod range there as `networkPolicy.postgresCIDR` and
`vaultCIDR`; the update writes the file again from the answers in
`install.json`, which removes them. The file holds no secret.

The block `coreKeycloak` ends with `ingress.exposeAdmin`, `false` on a
first install. It says whether the MEHO address routes the Keycloak admin
console. The value comes from the key `keycloak_console` of `install.json`,
which only `meho-host keycloak-console on` and `off` change
([linux-server-meho-host.md](linux-server-meho-host.md#keycloak-console-on-and-keycloak-console-off)).
So an update keeps an open console open and a closed console closed.

The file also holds the outgoing rule of the MEHO pod, as
`networkPolicy.extraEgress` (#6612, `render_egress_values`). The chart's
NetworkPolicy lets the pod reach only the built-in parts and DNS. Without
this rule, MEHO on form 2 reaches none of the systems it manages and not
the AI service. The rule lets the pod reach **every address outside the
built-in Kubernetes, on every port**: an `ipBlock` of `0.0.0.0/0` with
`except` for the pod range (`--cluster-cidr`), the service range
(`--service-cidr`), the link-local range `169.254.0.0/16` and each IPv4
address of this machine as a `/32` (`machine_addresses`). So the pod
reaches no other pod through this rule, and none of RKE2's own ports on
this machine (the Kubernetes API, the kubelet, etcd). The link-local range
holds a cloud's metadata service (`169.254.169.254`), which hands out the
login data of the machine. An address inside the two ranges, such as the
one of RKE2's `flannel.1` interface, is closed by its range already and is
left out. Kubernetes says an `ipBlock` should name addresses outside the
cluster; the `except` list keeps the cluster out.

The addresses are the ones of the moment install.sh runs. When DHCP gives
the machine a new address later, that address is open to MEHO until
install.sh runs again (an update, or the same version once more, writes
the rule with the addresses of then). So install.sh warns when an address
comes from DHCP (`dhcp_addresses`: `ip` marks it `dynamic`) and asks for a
fixed address or a DHCP reservation.

The pod reaches its own console address through a second rule, which the
chart adds from `values-single-node.yaml`
(`networkPolicy.ingressControllerEgress`, #6618; see
[Network policies and Traefik](#network-policies-and-traefik)). The
`ipBlock` rule cannot do it: a connection to this machine's address on
port 443 reaches the Traefik pod, inside the pod range, before Calico
checks the rules.

`values-single-node.yaml` also mounts the optional ConfigMap
`meho-console-trust` into the `meho` pod and sets `CONSOLE_CA_FILE` to its
file (#6698). The install writes no ConfigMap, so with the install's own
CA the first-start list trusts only the system trust bundle, and its
`certificate` line stays red. `meho-host certificate` writes the
ConfigMap with the customer's CA and restarts the pod
([linux-server-meho-host.md](linux-server-meho-host.md), `certificate`).

The last block of the file, `config`, is for the target guard
(`render_target_values` in `lib/targets.sh`; see
[The target networks](#the-target-networks)). It holds the target
networks, when the install has a list: `config.targetSsrfAllowlist`,
which the chart writes to `MEHO_TARGET_SSRF_ALLOWLIST` in the ConfigMap
`meho-settings`. Without a list there is no such line, and the chart's
default `""` keeps the target guard fully on. It always holds the pod
range and the service range of the install:
`config.targetSsrfProtectedRanges`, which the chart writes to
`MEHO_TARGET_SSRF_PROTECTED_RANGES` (#6869).

The rule comes from the answers of the install, so the update writes it
again with the ranges in `install.json`. When no address of this machine
can be read, the rule is written without the `/32` entries, and a
`[WARN]` line says that the ports of this machine are not closed to MEHO.
The decision and the lab test are on #6612.

`install_core` runs the download's Helm:

```text
bin/helm upgrade --install meho chart/meho-<chart version>.tgz
    --kubeconfig /etc/rancher/rke2/rke2.yaml
    --namespace meho --create-namespace
    --wait --wait-for-jobs --timeout 15m
    --set image.tag=<MEHO_IMAGE_TAG>
    -f chart/values-single-node.yaml -f /etc/meho/values-place.yaml
```

The versions come from the download's `VERSION` file. `--install` installs
the release when it does not exist and upgrades it otherwise. `--wait`
waits until the pods are ready, `--wait-for-jobs` also until every Job is
done, within `--timeout` per operation. The chart's bootstrap Job is a
post-install hook, and Helm blocks until a Job hook completes, so the
first-login Secret exists when Helm returns. The later file wins where two
values files set the same key, so the place values come last. Helm's own
output is dropped: it names `kubectl` commands, and the customer never sees
Kubernetes. Its error messages stay on the screen. On a failure the script
prints one `[FAIL]` line with the hint `meho-host support-bundle`.

### Step 5: the two one-time files

`write_secret_file` reads one Secret with RKE2's kubectl and a Go template
that decodes the values (`-o go-template`, with kubectl's `base64decode`
function), and writes them to a temporary file next to the target, which
`mktemp` creates with mode 0600. Then it moves the file into place. The
values are never on a command line, in the output or in a log. kubectl's
own messages are dropped, so a failure shows only the script's line.

| Path | Mode | Content |
| --- | --- | --- |
| `/var/lib/meho/first-login-passwords` | 0600 | one `key=value` line per key of `meho-core-first-login`: `admin_username`, `admin_password` (and `approver_username` and `approver_password` on a host whose Secret already has them) |
| `/var/lib/meho/unseal-key` | 0600 | the `key` of `meho-core-vault-unseal`, one line |

The first-login Secret must exist; the script stops otherwise. The unseal
Secret may be missing: without it OpenBao is in keyholder mode (a person
unseals it after every restart), so the script prints one `[WARN]` line,
writes no key file and goes on. The OpenBao setup Job (#4044) makes this
Secret on every fresh install, but `install.sh` still treats a missing one
as a warning, not a `[FAIL]` (`lib/core.sh`).

### Step 6: the `meho` command, the console CA and the install record

`install_cli` copies the download's `bin/meho` to `/usr/local/bin/meho`
(mode 0755).

`write_console_ca` writes `/var/lib/meho/console-ca.crt` (mode 0644): the
`ca.crt` key of the console's TLS Secret `meho-core-tls`, read with the Go
template `{{index .data "ca.crt" | base64decode}}`. The template never
reads `tls.key`. The CA is not secret. The admin gives the file to the
browsers and laptops that use MEHO, so they trust the console. With the
install's own certificate it is the CA "MEHO install CA" that the core
makes (`backend/src/meho_backplane/core/tls.py`). The server sends only its
own certificate, not the CA, so without this file the CA could be read only
with Kubernetes tools.

- Every run writes the file again: the install, `--from-disk` and the
  update. So it follows a certificate that changed in between.
  `meho-host certificate` (#4738) writes it too, with the customer's CA
  ([linux-server-meho-host.md](linux-server-meho-host.md), `certificate`).
- A Secret without a CA certificate (the read fails, or the value has no
  `-----BEGIN CERTIFICATE-----` line) removes the file and gives a
  `[WARN]`. A file from an earlier run could name a CA that the console no
  longer uses.
- The file is in `/var/lib/meho`, so the appliance's cleaning step
  (`deploy/appliance/clean.sh`) and `meho-host uninstall` remove it with
  the rest of that folder.

`write_install_record` writes `/etc/meho/install.json`: the MEHO, chart
and RKE2 versions from `VERSION`, the connector packages of an overlay
image (`CONNECTOR_PACKAGES` in `VERSION`, empty for the public image), the
date, and the options used. It holds
no secret. A later run reads it to find the install and its answers (see
[The update](#the-update)). The update reads the file with `awk`, one key
per line, so the file keeps this layout. `join_address` is in the record
because the update writes RKE2's settings again from the stored answers,
and `target_networks` because it writes the values file again.
`meho-host target-networks` changes the line of `target_networks`, or adds
it in front of `from_disk` in a record of an older `install.sh`.
`keycloak_console` (`true` or `false`, a JSON boolean) is in the record for
the same reason: it is the value of `coreKeycloak.ingress.exposeAdmin` in
the values file. A first install writes `false`.
`meho-host keycloak-console` changes the line, or adds it in front of
`from_disk` in a record of an older `install.sh`.

```json
{
  "meho_version": "0.36.0",
  "chart_version": "0.36.0",
  "rke2_version": "v1.37.1+rke2r1",
  "connector_packages": "",
  "installed_at": "2026-10-23T12:00:00Z",
  "options": {
    "hostname": "meho.example.com",
    "public_address": "",
    "first_tenant_id": "3f1c2a7e-9b4d-4e2a-8c1f-5d6e7f8a9b0c",
    "admin_user": "admin",
    "cluster_cidr": "10.42.0.0/16",
    "service_cidr": "10.43.0.0/16",
    "join_address": "",
    "target_networks": "",
    "keycloak_console": false,
    "from_disk": false
  }
}
```

The install does not read the first-start list. MEHO shows the list only
to a signed-in person who is a tenant admin or a platform admin
([first-start.md](first-start.md)), and the install has no login. So the
last line of the result names where to read it after the first login: the
console page `/ui/first-start`, or `meho login` and then
`meho status --first-start`. The install never runs the `meho` command.

`print_result` prints the console address `https://<hostname>/ui/`, the CA
file when it exists, the paths of the two one-time files with what to do
with them, the target networks (or, without a list, that MEHO accepts no
target on a private address and the command that sets them), and where to
read the first-start list:

```text
install.sh: MEHO 0.36.0 is installed on meho.example.com.
  Console:               https://meho.example.com/ui/
  Console CA:            /var/lib/meho/console-ca.crt (not secret; give it to the browsers and laptops that use MEHO)
  First-login passwords: /var/lib/meho/first-login-passwords (root only; delete it after the first login)
  Unseal key:            /var/lib/meho/unseal-key (root only; copy it to your key store, then delete it)
  Target networks:       none, so MEHO accepts no target on a private address. Name the networks of the systems it manages with: sudo meho-host target-networks <list>
  First-start list:      after the first login, open https://meho.example.com/ui/first-start, or run "meho login https://meho.example.com" and then "meho status --first-start"
```

### `--from-disk`

Step 1 then checks only root, the format of the host name, and that the
folder of `install.sh` holds the core files: `VERSION`,
`chart/values-single-node.yaml`, `bin/helm`, `bin/meho` and the chart file
that `VERSION` names. The RKE2 files and the image archive are not needed:
RKE2's installer already ran, and RKE2 imports the archives in its images
folder at every start. Step 2 writes only RKE2's settings and the pod
security file. Step 3 runs the host steps of the CIS profile, starts RKE2
and waits. RKE2's kernel settings file is still in RKE2's share folder,
because RKE2's own files stay on the disk. Steps 4 to 6 run as above, and `install.json` records
`"from_disk": true`. The DNS check does not run, so `--public-address` is
refused as wrong usage. The firewall is not touched (form-2 design,
section 5). `--from-disk` does not look for an install, and it refuses
`--confirm-backup`, `--confirm-connector-removal` and `--os-packages` as
wrong usage. It writes the
target networks it is given with `--target-networks`, and without the
option an empty list: unlike the tenant id, it does not keep a list from
an earlier `values-place.yaml`. The appliance's first start runs it once,
before an admin can set a list.

## The update

A new MEHO version is the new download's `install.sh`, run again (form-2
design, section 7). The customer takes a VM snapshot or a backup first.

### Finding the install

Before step 1, `find_install` looks for three signs of an install:

| Sign | How it is read |
| --- | --- |
| the install record | `/etc/meho/install.json` exists |
| RKE2 runs | `systemctl is-active --quiet rke2-server.service` |
| the Helm release | `helm list --all --filter '^meho$' --short` in the namespace `meho`, with the download's Helm |

- **None of them:** a first install. The script says "MEHO is not installed
  on this machine" and runs the six steps above.
- **All three:** an update. The script says, for example, "MEHO 0.36.0 is
  installed (2026-10-23). This run updates it to 0.37.0."
- **Only some of them:** the script stops with one `[FAIL]` line and
  changes nothing. The line names what it found and what is missing. When
  only the record exists, the fix is to start RKE2 and run the script
  again. Otherwise the fix is `meho-host support-bundle`.

Helm can look for the release only while RKE2 runs. So a machine where RKE2
does not run and no record exists counts as new. When RKE2 runs but its API
does not answer, the script stops and asks the admin to wait and try again.
`--from-disk` does not look.

`--confirm-backup`, `--confirm-connector-removal` and `--os-packages` are
only for an update. A first install with one of them stops.

### The answers

The update keeps the answers of the install. `read_install_record` reads
`install.json` into the array `RECORD`, and `use_install_answers` puts the
values into the same names as the options of a first install. A value that
breaks the rule of its option stops the update: the file was changed by
hand. A record of an older `install.sh` has no `join_address` and no
`target_networks`; each then counts as empty. `target_networks` is checked
with the rule of `lib/targets.sh` against the ranges of the record, so a
list changed by hand to one the rule refuses stops the update too. A record
without `keycloak_console` keeps the console closed. Any other value than
`true` or `false` stops the update.

The options of a first install stop an update with "An update keeps the
install's answers", even with the same value: `--hostname`,
`--public-address`, `--admin-network`, `--target-networks`,
`--first-tenant-id`, `--admin-user`, `--cluster-cidr`, `--service-cidr`,
`--join-address` and `--join-token-file`. The SSH range changes only with
`meho-host admin-network`, and the target networks only with
`meho-host target-networks`; the fix line of the refusal names both. For the same reason the DNS check of an update
names only the DNS record in its fix: when the record points elsewhere,
the fix is to point it at this machine, or at the `--public-address` of
the install (`check_dns <name> <public address> 1`).

### The steps of an update

| Step | What runs |
| --- | --- |
| 1. check the machine and the versions | the OS, processors, memory, disk, clock, the host name and its DNS record. Not the free ports, "no other Kubernetes", the ranges, nftables or the admin network: an installed MEHO fails them on purpose. With `--os-packages`, also the key and the format of the file. Then the version step and the connector packages (below). |
| 2. confirm a backup | `confirm_backup` (below) |
| 3. install the OS packages of the appliance | only with `--os-packages` (below) |
| 4. update RKE2 | RKE2's settings and the pod security file again from the stored answers, the MEHO image archive, the storage manifest and the Traefik setting again, RKE2's installer again (it replaces RKE2's own image archive), the CIS host steps again, then `systemctl restart --no-block rke2-server.service` and the wait |
| 5. update the MEHO core | `values-place.yaml` again from the stored answers, then the same `helm upgrade --install` as the install |
| 6. the commands, the record and the list | the new `meho` and `meho-host`, the console CA again, `install.json` with the new versions and the date of the update, on the appliance the `banner.sh` of the download and the console banner again (`systemctl start meho-banner.service`, so it shows the connector packages of the new record without a restart; a failure is only a warning), then the result: what the update kept, the removed connector packages when `--confirm-connector-removal` let the update remove some, the target networks line of the install (`print_target_networks_line`, with the list of the record; #6859), and the line that names where to read the first-start list |

Without `--os-packages` the steps after step 2 move up by one, so the
headers always count from 1 without a gap.

**The wait after the restart.** `rke2-server` has `KillMode=process`, so the
pods, the API server among them, keep running while RKE2 restarts. A check
for "the node is Ready" right after the restart could read the answer of
the old API server. So `wait_for_rke2` first waits until
`systemctl show --property=InvocationID` gives a new id and the unit is
`active`. systemd gives each run of a unit a new invocation id, and the
unit has `Type=notify`, so `active` means that the new RKE2 said it is
ready. Then the usual three waits follow, within the same 15 minutes.

**The core.** The chart's own Jobs run the database migrations, and its
`secrets` Job creates only the Secrets that do not exist yet. So every
password and key stays (core design, section 3). The update does not
depend on how the chart runs the migrations.

**What the update leaves alone:** the firewall file and its units (the
admin network changes only with `meho-host admin-network`), the two
one-time files (the update does not write them again, also when the
customer deleted them), the record of the `etcd` account
(`/etc/meho/etcd-account`, see [The host steps](#the-host-steps)), the
volumes in `/var/lib/meho/volumes`, OpenBao's data and the Secrets. It
takes no etcd snapshot of its own (design, section 7): RKE2 takes one
every 12 hours.

A failed step stops the update with one `[FAIL]` line. `install.json`
still names the old version then, so a second run is again an update. The
same version again is allowed for that reason.

### The version step

`check_rke2_step` compares the RKE2 version in `install.json` with the
download's `RKE2_VERSION`:

- the same minor version (any patch) or the next minor version passes;
- a skipped minor version stops the update and names the minor version to
  install first, for example "so RKE2 v1.38 must come first". The release
  notes name the RKE2 version of each MEHO release;
- an older minor version, or another major version, stops the update.

The reason: Kubernetes does not let the API server skip a minor version on
an upgrade, also with one node (Kubernetes version-skew policy), and RKE2's
manual upgrade page says the upgrade plan must not skip a minor version.

`check_meho_step` refuses a MEHO version older than the installed one,
because its database changes cannot be undone. The fix names the version
to use: the installed one or newer. `version_order` compares two versions
by the precedence rules of Semantic Versioning 2.0.0, section 11: the
three numbers first, then a pre-release such as `-rc.1` is older than the
release. A build of `main` is `0.1.<date>-<commit>`, so two builds of
different days compare by the date.

### The connector packages

The update installs the MEHO image of the new download: `install_core`
passes only the new download's chart values to Helm. So when the install
runs an overlay image with evoila's connector packages and the new
download has the public image, or an overlay image with fewer packages,
the update removes packages. Their connectors then show `no-package`, and
their operations are hidden until the package is installed again
([connector-packages.md](connector-packages.md#when-a-package-is-removed)).

`check_connector_removal` stops such an update before any change (#8160).
It compares `connector_packages` of `install.json` with `CONNECTOR_PACKAGES`
of the new download's `VERSION` file:

- Only the package names count. A new version of the same package passes.
  `removed_connector_packages` compares the names as Python does (PEP 503,
  and `canonical_name` in `deploy/connector-overlay/overlay_check.py`):
  in lower case, with each run of `-`, `_` and `.` as one `-`.
- A package of the install that the download does not have stops the
  update with one `[FAIL]` line. The line names the packages and the fix:
  use the download that has them, or run again with
  `--confirm-connector-removal`.
- With `--confirm-connector-removal` the update goes on, and its result
  has the line `Connector packages: removed <name> <version>, ...`. The new
  record lists the packages of the new download, so the appliance's
  console banner (`refresh_console_banner`) and the `connector-packages`
  line of `meho-host check` show the new state.
- The check reads the packages only from the line that
  `render_install_record` writes, `  "connector_packages": "...",`
  (`CONNECTOR_PACKAGES_LINE_RE` in `lib/update.sh`), and only when it is
  the one line of the record that names `connector_packages`.
- `install.sh` writes that line since MEHO 0.50.0
  (`CONNECTOR_PACKAGES_SINCE`). So the `meho_version` of the record
  decides whether a record without the key is one of an older
  `install.sh`. Only such a record goes on without the check, with a
  `[note]` line. The missing key alone does not decide it.
- Every other record stops the update with one `[FAIL]` line, also with
  the option. A JSON tool or a hand could have put the packages in a form
  that `read_install_record` does not read, and the check would then see
  no packages. Examples: a line break or another space around the colon,
  a second line with the key, the key in `options`, a record of MEHO
  0.50.0 or newer without the line, a value that does not have the form
  of `CONNECTOR_PACKAGES_RE` (`lib/core.sh`), or a record that cannot be
  read.
- Only the key counts. The same word as the value of another key, for
  example the admin user `connector_packages` (`USER_NAME_RE` accepts it),
  comes right after a colon and does not count.

A second run after a failed step reads the old record again, so it stops
again without the option.

### The backup question

`confirm_backup` asks "Did you take a VM snapshot or a backup of this
machine? Type yes to go on:" on the terminal. Only "yes" goes on; case and
spaces around the word do not matter. Any other answer stops the update.
Without a terminal on standard input (`[ -t 0 ]` is false) it stops and
names `--confirm-backup`. With `--confirm-backup` it does not ask. Runs
without a person, such as the release test (#4742), pass the option. The
question comes after the checks, the version step and the connector
packages, so a refused version or a removed package never asks.

### The OS packages of the appliance (`--os-packages <file>`)

Only the appliance uses this option. Its customer does not run apt; the OS
updates come with each MEHO release in an OS-package file that the
appliance build makes (#3958, #4814). A form-2 customer keeps the OS up to
date with their own tools (design, section 8).

**The file** is a tar of a flat apt repository, all files in its top
folder:

| File | What it is |
| --- | --- |
| `InRelease` | the index, signed with evoila's key: the checksum of each package list |
| `Packages` | the package list, as `dpkg-scanpackages` writes it |
| `Packages.gz` | optional, the same list compressed |
| `*.deb` | the packages |

The uncompressed `Packages` must be in the file and in `InRelease`. A test
with apt 2.8.3 (Ubuntu 24.04) showed it: when `InRelease` names only
`Packages.gz`, apt skips the repository with the warning "does not seem to
provide it" and installs nothing. `check_os_packages` refuses a file with
a folder, a link, a name with `..`, or a missing `InRelease`, `Packages` or
`.deb` file, before anything changes.

**The key** is `/etc/apt/keyrings/meho-os-packages.gpg`, the place for keys
of the system operator (`sources.list(5)`). The appliance build puts it
there (#4814), as the package `meho-os-packages-keyring`, and every
OS-package file brings that package. So the upgrade below also replaces
the key when a release brings a new one (`docs/RELEASING.md`, "Change
the key"). The file may hold the current key and the next one; apt
accepts a signature of any key in it. Without the file, `--os-packages`
stops in step 1: the machine is not the appliance.

**How apt runs.** `unpack_os_packages` unpacks the file into a new folder
`/var/tmp/meho-os-packages.XXXXXX` and writes a sources list with one line:

```text
deb [signed-by=/etc/apt/keyrings/meho-os-packages.gpg] file:/var/tmp/meho-os-packages.XXXXXX/repo ./
```

`./` is the form of a flat repository (`sources.list(5)`: the suite is an
exact path that ends with `/`, with no components). `signed-by` makes apt
accept only this key; `trusted=yes` is never used. apt's download helper
runs as the user `_apt`, so the folder is readable for all.

Both apt calls get these settings (`apt.conf(5)`), so apt reads only this
repository, needs no network, and the machine's own sources lists and
package lists stay as they are:

```text
-o Acquire::AllowInsecureRepositories=false (this setting of the machine cannot allow an unsigned repository)
-o Dir::Etc::SourceList=<work>/os-packages.list
-o Dir::Etc::SourceParts=<work>/sources.list.d      (an empty folder)
-o Dir::State::Lists=<work>/lists
-o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache=
```

1. `apt-get update --error-on=any` reads `InRelease`, checks its signature
   and the checksum of `Packages`. It fails on a missing signature, another
   key or a changed file. The script then checks that apt wrote a package
   list, which finds the case of an `InRelease` without `Packages`. The list
   may be compressed, for example `_Packages.lz4`, when the machine's apt
   sets `Acquire::GzipIndexes`.
2. `DEBIAN_FRONTEND=noninteractive apt-get -y -q -o
   Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold
   upgrade --with-new-pkgs` installs the newer versions of the installed
   packages. It may add a package that an update needs, and never removes
   one. A configuration file that the hardening changed keeps its version.
   apt's output goes to its own log, `/var/log/apt/term.log`.
3. `apt-get -s -q dist-upgrade`, with the same settings, simulates the
   upgrade that may also remove packages. Each `Inst` line names a package
   of the file that is still at its old version, because its new version
   needs the removal of another package. The script names these packages
   in one `[WARN]` line and goes on, so the admin and support see that an
   OS fix is missing. The release test of the appliance (#4816) compares
   the package versions with a fresh OVA.

The folder is removed after the run, also when a step fails. When
`/run/reboot-required` exists after the upgrade, for example after a new
kernel, the script prints a note to restart the machine after the update.

## The values files

`values-single-node.yaml` turns the built-in parts on (`corePostgres`,
`coreKeycloak`, `coreVault`), sets `ingress.className: traefik`,
`networkPolicy.ingressControllerNamespace: kube-system` (RKE2's Traefik
runs there), `networkPolicy.ingressControllerEgress.podLabels`
(`app.kubernetes.io/name: rke2-traefik`, so MEHO can reach its own
console address, see [Network policies and Traefik](#network-policies-and-traefik))
and `ingress.tls.secretName: meho-core-tls`, the self-signed
certificate the install makes. Every storage class stays at the chart's
default, empty, so the volumes use the default class. The chart points
MEHO at the built-in parts itself (#4047), so the file names no database
Secret and no OpenBao address.

It also turns on the web console (`uiConsole`), with the Secret
`meho-core-ui-auth` that the chart's secrets Job makes. The Job makes a
Secret when its values key is empty or holds the Job's own name, so naming
it changes nothing on a fresh install. The approval hand-off key needs no
line: with the built-in core the chart turns it on by itself (#4047). The schema requires a
console client when `uiConsole` is on, so the file sets
`config.uiKeycloakClientId: meho-web`, the client the chart uses with the
built-in Keycloak. Without these keys, `/ui/auth/login` answered 503
(`ui_oauth_not_configured`) after the week-4 install, and MEHO refused
every credential write that must wait for an approval (#5630). When #4766
lets the chart fill in the names for the built-in Keycloak, only the
`uiConsole.enabled: true` line stays. The update passes the new download's
file to the same Helm call (`install_core`), so an update turns the
console on too.

`/etc/meho/values-place.yaml` is written by step 4 (above). The download
build renders the chart with `packaging/render-values.yaml`, which holds
the same keys with placeholder values, and then `values-single-node.yaml`;
see [linux-server-download.md](linux-server-download.md).

## The target networks

MEHO's target guard (`backend/src/meho_backplane/targets/ssrf_guard.py`,
[target-ssrf-guard.md](target-ssrf-guard.md)) refuses a target on a
non-public address unless `MEHO_TARGET_SSRF_ALLOWLIST` lists it. It checks
when a target is added or changed, and again before each connection. Most
systems that MEHO manages on-prem have private addresses, so form 2 needs
the list; the outgoing rule of the pod (#6612) alone is not enough. On
form 2 the customer never uses Helm, so `install.sh --target-networks
<list>` and `meho-host target-networks <list>` set it (#6828).

`lib/targets.sh` holds the one rule that both use, `parse_target_networks
<list> <pod range> <service range>`. It sets `TARGET_NETWORKS` (the list in
lower case, without spaces and empty entries) or `TARGET_NETWORKS_PROBLEM`
(the problem of the first wrong entry). It needs `is_ipv4`,
`is_ipv4_network`, `cidrs_overlap` and `PREFIX_RE` from the script that
sources it: `lib/net.sh` in `install.sh`, the own copies in `meho-host`.

| Entry | Accepted | Why |
| --- | --- | --- |
| IPv4 range | `10.20.0.0/16`, starting at its first address | the same rule as `--admin-network` |
| IPv4 address | `10.30.0.5` | the guard makes it a `/32` |
| address with a port | `10.30.0.5:443`, port 1 to 65535 | the guard admits it on that port only |
| host name, with or without a port | refused | the list names the systems by their ranges and addresses (below) |
| range with a port | refused | the guard cannot read it: a token with `/` must be a CIDR, and a bad one makes every target check fail |
| IPv6 | refused | form 2 is IPv4 only, and the outgoing rule of the pod opens only `0.0.0.0/0` |
| overlaps the pod or the service range | refused | these are MEHO's own parts; a site system there is not reachable anyway (see the chapter, "The pod and service ranges") |
| overlaps `0.0.0.0/8`, `127.0.0.0/8`, `169.254.0.0/16` | refused | the ports of the `meho` pod itself, and a cloud's metadata service |
| a list with a line break | refused | `read` would keep only the first line, so the rest of the list would be lost without a message |
| `none` | the empty list | the guard stays fully on |

The rule refuses every host name. A target that the admin adds by its
name needs no entry of its own: the guard looks the name up, checks every
address against the listed ranges, and the connection uses the checked
address. When #6828 added the rule, the guard trusted a listed host name
as it was, and a short name such as `vc`, or a name such as
`kubernetes.default`, can point to a service of the built-in Kubernetes,
because the pod looks up names in its own cluster first. Since #6869 the
guard looks up a listed name too and refuses it when an address is in a
protected range: loopback, `0.0.0.0/8`, link-local, and the pod range and
the service range, which the install gives it as
`config.targetSsrfProtectedRanges`. The rule still takes no host name.

So `10.0.0.0/8` is refused with the default ranges: the admin names the
networks where the managed systems are. The guard accepts more forms than
this rule (IPv6, a range that does not start at its first address); the
rule is narrower on purpose, and every list it accepts is one the guard
reads without an error.

Where the list goes:

- `install.json`, key `target_networks` (`render_install_record`). The
  update reads it back (`use_install_answers`) and checks it again with the
  ranges of the record.
- `values-place.yaml`, in the last block `config`, as
  `config.targetSsrfAllowlist` (`render_target_values` in
  `lib/targets.sh`), only with a list. The same block always holds
  `config.targetSsrfProtectedRanges`, the pod range and the service range
  of the install (#6869). The chart writes both to the ConfigMap
  `meho-settings`, which the `meho` pod reads with `envFrom`.
- The result line `Target networks:` of the install and of the update
  (#6859).

`meho-host target-networks` writes the same two files, then patches the
key in `meho-settings` and restarts the `meho` Deployment, because a pod
reads its environment from a ConfigMap only when it starts
([linux-server-meho-host.md](linux-server-meho-host.md#target-networks)).
Helm owns `meho-settings`, and its next upgrade (an update) renders the same
list from `install.json`, so the patched value stays. Helm 3 compares the
old manifest, the live object and the new manifest when it upgrades; the
new manifest holds the list.

`install.sh` and every `meho-host` command that changes the machine
share one lock: the folder `/run/meho` itself, taken with `flock -n`
(`take_host_lock` in `lib/common.sh`, and its copy in `meho-host`).
`install.sh` takes it right after the root check, before it looks for the
install or reads the record, for an install, an update and `--from-disk`,
and holds it until it ends. Without it, an update that read the list and
waits for the backup answer would write the old list back after
`meho-host` changed it. A second run does not wait: it stops with a
`[FAIL]` line before it reads or changes anything. `flock` holds the lock
on the open folder, so it ends with the process, also after a crash.
`meho-host unseal` takes no lock, because a keyholder runs it while an
update waits for the unseal, and `check` and `support-bundle` only read
(#6870, [linux-server-meho-host.md](linux-server-meho-host.md#the-lock-of-installsh)).

`flock` takes a lock on a folder that is open only for reading, so only
root may open the folder: `mkdir -m 0700` makes a new one private at
once. A link, something that is not a folder, a folder of another user or
a folder with another mode than 0700 stops the run with a `[FAIL]` line
that names the problem. It is not repaired, because a repair could race
with another run. Nothing checks what is at that path, so the fix in the
line deletes nothing that could hold data: the admin makes sure that no
`install.sh` or `meho-host` command runs, looks with
`sudo ls -la /run/meho`, and removes an empty folder with
`sudo rmdir /run/meho`, which never deletes a file. A link or a file that
no program needs is moved aside with `sudo mv -n /run/meho /run/meho.old`,
which never replaces a file. A restart of the machine empties `/run` too.
The lock is the folder and not a file in it, so no link or second name of
a file can reach it, and there is nothing to clean up.

## The host firewall

ADR 0009 (closed by default) and the form-2 design, section 2, ask for one
host firewall that the install sets. From another machine only these
answer: TCP 80 and 443 from every address (80 only redirects to 443), and
SSH (TCP 22) from the admin network. Everything else that comes in on a
network card is dropped, RKE2's own ports too.

### The rules file

`/etc/meho/firewall.nft` holds every rule, with comments for the
customer's security team. `render_firewall_rules` writes it.
`tests/fixtures/firewall-admin-network.nft` is the whole file for
`--admin-network 10.0.50.0/24`.

- **Its own table.** The file defines only the table `inet meho`. It starts
  with `table inet meho` and `delete table inet meho`, then defines the
  table again. nft applies the whole file as one transaction, so a reload
  replaces the table in one step. The file never runs `flush ruleset`:
  kube-proxy and Canal (Calico and flannel) write their own rules into
  other tables of the same kernel firewall, and a flush would delete them.
- **Before the port forwarding.** RKE2's Traefik chart (`rke2-traefik`
  41.2.003 in RKE2 v1.37.1) sets `hostPort: 80` and `hostPort: 443`. The
  CNI `portmap` plugin turns a host port into a destination NAT in the
  prerouting hook, at priority `dstnat` (-100). After that NAT, a packet
  for port 443 of the machine is a packet for the Traefik pod, so a rule
  in the input hook would never see it. The chain that filters is the
  `filter` chain `prerouting`, in the prerouting hook at priority `mangle`
  (-150). It runs after connection tracking (-200) and before the NAT, so
  it sees the original port. Its policy is `drop`.
- **The machine's own traffic passes first.** Packets on `lo`, on Calico's
  pod interfaces (`cali*`) and on flannel's VXLAN interface (`flannel*`)
  come from this machine or its pods. The chain accepts them before any
  other rule. `lo` matches by its index (`iif "lo"`, `oif "lo"`): it always
  exists, and CIS rule 4.3.6 looks for exactly `iif "lo" accept`. The
  others match by name (`iifname "cali*"`), because Calico and flannel
  create them later and the names need a wildcard (nft(8), "META
  EXPRESSIONS"). Then it accepts the packets of connections that are already
  open (`ct state established,related`), and drops packets that
  connection tracking marks invalid.
- **Forged sources.** A packet from a network card with a source address
  in the loopback range (`127.0.0.0/8`, `::1`), the pod range or the
  service range is forged, so the chain drops it. kube-proxy in iptables
  mode sets `net.ipv4.conf.all.route_localnet` to 1 for NodePorts on
  127.0.0.1 (`--iptables-localhost-nodeports`, on by default). With it,
  the kernel no longer treats a loopback address as invalid ("martian")
  itself (ip-sysctl, `route_localnet`). The pod and service ranges are the
  `--cluster-cidr` and `--service-cidr` values that `config.yaml` gets
  too. The chain does not accept packets by these ranges alone, because
  anyone on the network can forge a source address.
- **Only for this machine.** The accept rules for 80, 443, SSH and ping
  match `fib daddr type local`: the packet is for an address of this
  machine. RKE2 turns IP forwarding on, so without this match a packet
  for a pod or service address (for example `10.43.0.1:443`, the
  Kubernetes API service) could be passed on from the network.
- **What else passes.** Ping from the admin network; IPv6 neighbour
  discovery, router advertisements and multicast listener queries; the
  replies of DHCP servers (UDP 67 to 68, and 547 to 546). The last rule
  is a `counter` of the packets that the policy drops.
- **Outgoing traffic** is not filtered on a form-2 machine. The chain
  `output` has policy `accept` and no drop rule (see the next point).
- **Three chains for the appliance.** The table also has base chains on
  the `input`, `forward` and `output` hooks, at priority `filter` (0).
  They hold the rules of the MEHO appliance for traffic to the machine,
  through it and from it. On a form-2 machine their policy is `accept`.
  Their only drop rules are the two loopback rules of CIS 4.3.6 in
  `input`, for packets that `prerouting` drops first, so they change
  nothing. The appliance build
  sets the three policies to `drop` and changes nothing else (form-2
  design, section 2, "One file for both forms"; ADR 0009 decision 1). The
  CIS Ubuntu 24.04 rules 4.3.5 to 4.3.8 look for a base chain with policy
  `drop` on each of these three hooks. They do not look at the prerouting
  hook. The design of 2026-10-22 named the `forward` and `output` chains.
  The `input` chain was added in the review of #4823, so that the
  appliance passes 4.3.5 and 4.3.8 too.
  - `input`: the same accept rules as the chain `prerouting`, without
    `fib daddr type local`, because the input hook sees only packets for
    this machine. The console on 80 and 443 does not normally come here:
    the host-port NAT sends it to the Traefik pod, through the `forward`
    hook. The kubelet, the API server and etcd reach each other over `lo`,
    also when they use the machine's own address, because Linux sends a
    packet for a local address through `lo`. Pods reach them over their
    `cali*` interfaces. After the cluster interfaces it drops the loopback
    sources `127.0.0.0/8` and `::1`, the rules that CIS rule 4.3.6 looks
    for. Its check (ComplianceAsCode `set_nftables_loopback_traffic`)
    reads `nft list ruleset | awk '/hook input/,/}/'`: from the
    `hook input` line to the next line with a closing brace. There it wants
    `iif "lo" accept`, an `ip saddr` rule and, with IPv6 on, an
    `ip6 saddr` rule. So these rules come before the first set of the
    chain. The other drop rules of `prerouting` (`ct state invalid` and the
    forged pod and service sources) stay in `prerouting` only.
  - `forward`: connections already set up, packets that the port
    forwarding rewrote (`ct status dnat`), and the pod and service ranges
    as source or destination.
  - `output`: `lo` and the cluster interfaces (for example the kubelet's
    health checks), the machine's own addresses (`fib daddr type local`,
    below), connections already set up, the pod and service
    ranges, DNS (UDP and TCP 53), NTP (UDP 123), the requests of the DHCP
    clients, ping, IPv6 neighbour discovery, and the multicast listener
    reports of MLD versions 1 and 2. Linux sends version 2 by default
    (`force_mld_version` is 0), so the chain accepts
    `mld2-listener-report` next to the design's list. On the appliance,
    `meho-host log-server` (#5752) adds one more rule in front of the
    counter: the way out to the customer's log server, to its addresses
    and TCP port only ([linux-server-meho-host.md](linux-server-meho-host.md)).
  - `fib daddr type local` in `output` is for kube-proxy's destination
    NAT. A connection from this machine to a service whose endpoint is
    this machine, for example the Kubernetes API service `10.43.0.1:443`,
    gets the machine's own address (`<host>:6443`) in the NAT of the
    output hook (priority `dstnat`). The chain `output` (priority
    `filter`) then still sees the network card of the first route as the
    output interface, not `lo`, so `oif "lo"` does not match it. The
    week-4 install (#4741) showed this with `nft monitor trace`. Without
    the rule, with the policy `drop`, Calico's CNI plugin could not reach
    the API service, and no new pod started (#5629). nft(8) allows the
    `type` result of `fib` in the output hook.
  - On the week-4 install (#4741), with the three policies set to `drop`
    and these rules, the ComplianceAsCode checks of the CIS rules 4.3.5,
    4.3.6 and 4.3.8 pass, new pods start, and every pod is Ready again
    after a restart of the machine. Before #5631, the file had no loopback
    drop rules, and 4.3.6 failed.
- **The customer's own rules.** The header of the file says where they
  go: accept rules in the chain `prerouting`, before its last rule
  (`counter`), then a reload. The form-2 design (section 8) tells the
  customer to add rules to this file, not to replace it.

### The boot unit and RKE2

`meho-firewall.service` loads the file with `nft -f` at every start. It
follows the `nftables.service` of Debian and Ubuntu (`DefaultDependencies=no`,
`Before=network-pre.target`, `WantedBy=sysinit.target`), without its stop
command. It also runs `Before=rke2-server.service` and
`After=nftables.service`.

The distribution's `nftables.service` is not used. On Ubuntu 24.04 its stop
command is `nft flush ruleset`, and `/etc/nftables.conf` starts with
`flush ruleset`. On RHEL 9 its stop and reload commands run
`flush ruleset`. Each of them would delete the rules of kube-proxy and
Canal. If a customer enables `nftables.service` anyway, the MEHO unit loads
after it at boot, so its start does not remove the MEHO table.

`meho-firewall.service` has no `ExecStop`. Stopping the unit leaves the
rules loaded, and `systemctl restart` or `reload` replaces the table in one
step. To remove the rules: `nft delete table inet meho`.

The drop-in `rke2-server.service.d/meho-firewall.conf` adds
`Wants=` and `After=meho-firewall.service`, and an `ExecStartPre=` that runs
`nft list table inet meho`. So RKE2 does not start while the table is
missing. `rke2-server.service` restarts itself after a failed start, so
RKE2 starts as soon as the firewall is loaded again. A `Requires=` would
not do this: with it, `systemctl restart meho-firewall.service` would also
restart RKE2.

### The order in step 2

`set_up_firewall` runs right after the folders exist, before RKE2's files:

1. write the rules file, the unit and the drop-in;
2. `nft -c -f /etc/meho/firewall.nft`: the kernel checks the file and
   nothing is loaded. A refused file stops the install here;
3. `systemctl daemon-reload`, `systemctl enable` and
   `systemctl restart meho-firewall.service`;
4. `firewall_state` must say `on`;
5. only then: `systemctl disable --now firewalld.service` when firewalld is
   active or enabled, and `ufw disable` when `ufw status` says
   `Status: active`. RKE2's known-issues page says firewalld conflicts with
   Canal. So the machine is never without a firewall.

### The admin network

`--admin-network` takes an IPv4 range (`10.0.50.0/24`, which must start at
the first address of the range), one IPv4 address, or `none`. A wrong
value exits with code 2. Step 1 decides what goes into the set
`admin_network` and stops when that would lock the admin out. Packets of
open connections always pass, so the SSH session that runs `install.sh`
stays open. The check is about the next login.

| Option | In an SSH session | On the machine's console |
| --- | --- | --- |
| a range or an address | `[ok]` when the session's address is inside it; `[FAIL]` when it is outside | `[ok]` |
| none given | `[WARN]`: SSH only from the session's address, and how to change it | `[FAIL]`: give `--admin-network` (ADR 0009: on the console the script stops and asks) |
| `none` | `[WARN]`: no new SSH login works after this session | `[ok]` |

More rules of the check:

- A session over IPv6 with no option stops: the set holds IPv4 only. With
  a range, it gets a `[WARN]`. An IPv4-mapped address (`::ffff:10.0.0.9`)
  counts as IPv4.
- A session that reached sshd on a port other than 22 stops, unless the
  option is `none`, because the rules open SSH only on port 22.
- `--admin-network 0.0.0.0/0` gets a `[WARN]`.

**How the script finds the session.** The admin runs `sudo ./install.sh`.
sudo resets the environment (`env_reset`, on by default; Ubuntu's sudoers
keeps no `SSH_*` variable), so `install.sh` has no `SSH_CONNECTION` of its
own. `ssh_connection` reads `SSH_CONNECTION` from the environment first,
then from `/proc/<pid>/environ` of each process above the script (sudo,
the login shell), at most 32 levels up. The first value found wins.

After the install, `meho-host admin-network <range>` (or `none`) changes
the set, with the same input rules and the same lock-out question; see
[linux-server-meho-host.md](linux-server-meho-host.md#admin-network). The
comment above the set says where its value came from: `--admin-network`,
the SSH session, `none`, or `meho-host admin-network`.

### For later Tasks

- `firewall_state` (read-only) prints `on`, or `off: <reason>`, and returns
  0 or 1. On means: the table `inet meho` is loaded, its chain
  `prerouting` filters the hook `prerouting` with `policy drop` (the rule
  that closes the machine), and `meho-firewall.service` is enabled. When
  `nft` is missing, it says `off: nft not found`. `meho-host check` shows
  it as its firewall line (#4638), and step 2 calls it after the start.
- `firewall_port_list` prints the ports as a port scan from another
  machine must see them: `80/tcp open`, `443/tcp open`,
  `22/tcp admin-network`, and RKE2's ports as `closed` (6443, 9345, 10250,
  2379, 2380, 2381, 9099, 8081, 9091, 30000-32767 and 8472/udp). 8081
  (flanneld) and 9091 (calico-node) are Canal's: they listen on every
  address, as `ss -tulpn` showed on the week-4 install (#4741). The arrays
  are in `lib/firewall.sh`. The release test of form 2 (#4742) reads this
  list. A test checks that every port of the free-port check of step 1 is
  in it. The ports that parts of RKE2 listen on only on 127.0.0.1
  (`REQUIRED_LOCAL_TCP_PORTS` in `lib/checks.sh`) are not in it: they
  never answer from another machine. Step 1 checks that they are free.
- The SSH rule reads the set `admin_network`. `meho-host admin-network`
  (#4739) changes only that set and its note, so a change to the rendering
  of the set must keep the lines it looks for (`set admin_network {`,
  `flags interval`, the note above the set).

### The redirect of port 80

`write_traefik_config` writes a `HelmChartConfig` named `rke2-traefik` in
`kube-system` into RKE2's manifests folder. It sets
`ports.web.http.redirections.entryPoint` to `websecure`, scheme `https`,
permanent. The chart turns this into the Traefik arguments
`--entryPoints.web.http.redirections.entryPoint.to=:443`, `scheme=https`
and `permanent=true` (checked with `helm template` against
`rke2-traefik` 41.2.003).

## RKE2's CIS profile

ADR 0009 (closed by default) asks for RKE2's CIS profile from the first
version. The profile is RKE2's built-in setting for the CIS Kubernetes
Benchmark, a common hardening standard. `config.yaml` sets `profile: cis`.
The facts below come from the source of RKE2 v1.37.1+rke2r1, the version
the download pins.

With `profile: cis`, RKE2:

- stops at its start when the host is not ready: the kernel must have the
  four values of RKE2's kernel settings file, and the `etcd` user and group
  must exist (`pkg/cli/cmds/profile_linux.go`). It also sets
  `protect-kernel-defaults` for the kubelet;
- runs etcd as the `etcd` user and writes its static pod files with mode
  0600 (`pkg/executor/staticpod/staticpod.go`);
- applies the "restricted" Pod Security Standard in every namespace,
  except the exempt namespaces of its pod security file (below);
- creates network policies in the namespaces `kube-system`, `kube-public`
  and `default` (below).

### The host steps

`prepare_cis_host` runs in step 3, after RKE2's installer and before RKE2
starts. The update runs it again after RKE2's installer, so both steps
change nothing when they ran before. A new RKE2 version may bring a new
kernel settings file; the step then copies and loads it.

1. **The `etcd` user and group.** RKE2 looks them up in `/etc/passwd` and
   `/etc/group` only (hardening guide), so the step reads these two files,
   not `getent`. When both are missing, it runs the hardening guide's
   command, `useradd -r -c "etcd user" -s /sbin/nologin -M -U etcd`. When
   only the group exists, `useradd` gets `-g etcd` instead of `-U`. When
   only the user exists, `groupadd -r etcd` adds the group.

   Right after it creates a part, the step adds it to the record
   `/etc/meho/etcd-account` (mode 0600): `user`, `group` or both, one per
   line, below two comment lines. `meho-host uninstall` reads the record
   before it removes `/etc/meho`, and it removes only the parts that the
   record names (#5133;
   [linux-server-meho-host.md](linux-server-meho-host.md)). So an `etcd`
   user or group that existed before the install is never removed.

   The record is a file of its own, not a key of `install.json`, for two
   reasons. `install.json` is written only at the end of step 6, but the
   account is created in step 3. When a run stops between the two, for
   example at the kernel settings below, the next run is a first install
   again and finds the user and group. Only a record written at once
   still says that MEHO created them. And no later run has to carry the
   answer over: a run that finds a part creates nothing and leaves the
   record as it is. An update finds the user and group that the first
   install created, so it keeps the first install's record. A part that a
   later run creates, because someone removed it, is added to the record.

   An install.sh from before #5133 wrote no record. An update of such an
   install writes none either, because it cannot know who created the
   account. `meho-host uninstall` then keeps the account and says how to
   remove it: never remove what the record does not say MEHO created.
2. **The kernel settings.** RKE2 ships them as `rke2-cis-sysctl.conf`.
   RKE2's installer puts it in RKE2's share folder:
   `/usr/local/share/rke2/` for the tarball, `/opt/rke2/share/rke2/` for the
   tarball when `/usr/local` is read-only or a mount point, and
   `/usr/share/rke2/` for the RPM. `install.sh` always installs the tarball
   (`INSTALL_RKE2_ARTIFACT_PATH`), on Ubuntu and RHEL alike, but the step
   looks in all three places. It copies the file to
   `/etc/sysctl.d/60-rke2-cis.conf` (mode 0644), where `systemd-sysctl`
   loads it at every start of the machine. It copies only when the content
   differs, so a changed copy is replaced by RKE2's file. Then it reads
   every value of the file from `/proc/sys`. Only when one differs, it runs
   `systemctl restart systemd-sysctl.service`, as the hardening guide does,
   and reads the values again. A value that is still wrong means a file
   that `systemd-sysctl` reads later sets it again, for example
   `/etc/sysctl.conf`. The step then stops with one `[FAIL]` line that names
   the key, so RKE2 does not fail later with a less clear message. The
   values always come from RKE2's file; `install.sh` holds none of them.

### The pod security file

RKE2 writes its own pod security file, `/etc/rancher/rke2/rke2-pss.yaml`,
at every start, but only when its settings name no other file
(`pkg/rke2/rke2_linux.go`). With the CIS profile, that file enforces, audits
and warns at the "restricted" level, and exempts three namespaces:
`kube-system`, `compliance-operator-system` and `tigera-operator`
(`pkg/rke2/psa.go`).

`write_pod_security_config` writes
`/etc/rancher/rke2/meho-pss.yaml` (mode 0600), and `config.yaml`
names it with `pod-security-admission-config-file`. It is RKE2's own file
with one more exempt namespace: `local-path-storage`. RKE2 mounts the file
into the API server, because its path is an argument of the API server.
`write_rke2_config` writes it before `config.yaml`, so the settings never
name a missing file, also with `--from-disk`. The name is the one of the
form-2 design (section 2). The appliance's cleaning step keeps this file
by that name (form-1 design), so the name must not change.

Why the storage namespace needs the exception: the local-path provisioner
starts a helper pod in its own namespace for each volume. The helper pod
mounts a folder of the host (`/var/lib/meho/volumes`), which even the
"baseline" level refuses. The provisioner itself also lacks fields that
"restricted" asks for, such as `runAsNonRoot` and a seccomp profile. No
MEHO namespace is exempt, and RKE2's own three
stay as they are. `kube-system` is exempt by RKE2's default, so RKE2's
Traefik, Canal and CoreDNS run as before.

Why a file and not a namespace label: the RKE2 docs name
`pod-security-admission-config-file` as the way to change the default. The
exemption then lives in a root-only file on the host. A namespace label
(`pod-security.kubernetes.io/enforce: privileged`) would also work, but
anyone who may edit namespaces could change it, and it would be a sixth
change to the upstream storage manifest. One difference: an exempt
namespace is not checked at all, so the audit log and the warnings skip it
too (Kubernetes docs, "Exemptions"). With a label, the restricted level
would still write audit notes for the namespace.

### Network policies and Traefik

With the profile, RKE2 creates these network policies (`pkg/rke2/np.go`,
`pkg/controllers/cisnetworkpolicy`). All of them limit only incoming
traffic.

| Namespace | Policy | What it lets in |
| --- | --- | --- |
| `kube-system`, `kube-public`, `default` | `default-network-policy` | traffic from pods of the same namespace |
| `kube-system`, `kube-public`, `default` | `rke2-flannel-host-networking` | traffic from the flannel address of each node (the first address of its pod range) |
| `kube-system` | `default-network-dns-policy` | TCP and UDP 53 to CoreDNS, from every address |
| `kube-system` | `default-network-traefik-policy` | the ports named `web` and `websecure` of the pods labelled `app.kubernetes.io/name: rke2-traefik`, from every address |
| `kube-system` | `default-network-ingress-policy`, `default-network-ingress-webhook-policy` | the same for ingress-nginx, which form 2 does not run |
| `kube-system` | `default-network-snapshot-validation-webhook-policy`, `default-network-metrics-server-policy` | `https` to the snapshot webhook and the metrics server |

RKE2's Traefik gets the console traffic on ports 80 and 443 through a host
port. The CNI `portmap` plugin turns that into a destination NAT to the
Traefik pod, so Calico checks the policies against the pod's ports. In
`rke2-traefik` 41.2.003 (checked with `helm template`), the Traefik pod has
the label `app.kubernetes.io/name: rke2-traefik` and the ports `web`
(container port 8000, host port 80) and `websecure` (container port 8443,
host port 443). So `default-network-traefik-policy` lets traffic from
every address in to both ports, and the console loads. MEHO adds no
network policy for Traefik.

The policies limit only traffic into `kube-system`. Traffic from Traefik
to the MEHO namespace is outgoing traffic of `kube-system`, which no RKE2
policy limits. The chart's own policies let the namespace `kube-system`
reach MEHO (`networkPolicy.ingressControllerNamespace: kube-system` in
`values-single-node.yaml`). No RKE2 policy is in `meho` or
`local-path-storage`.

The other way round, the chart's own policy limits what the `meho` pod
may reach. The first-start `certificate` check connects to the console
address on port 443. From a pod, that connection also goes through the
host port to the Traefik pod on port 8443, and Calico checks the
`meho` policy against that pod and port. So `values-single-node.yaml`
sets `networkPolicy.ingressControllerEgress.podLabels` to the Traefik
label, and the chart adds a rule to the Traefik pods in `kube-system` on
port 8443 (#6612). Without it the check says "could not connect".

### For later Tasks

`cis_state` (read-only) prints `on`, or `off: <reason>`, and returns 0 or
1, like `firewall_state`. On means: `config.yaml` sets `profile: cis`, the
pod security file exists, the `etcd` user and group are in `/etc/passwd`
and `/etc/group`, `/etc/sysctl.d/60-rke2-cis.conf` exists, and the kernel
has its values. `meho-host check` shows it as its CIS profile line
(#4638). Step 2 copies `lib/cis.sh` and `lib/firewall.sh` to
`/usr/local/lib/meho-host`, where `meho-host` sources them
([linux-server-meho-host.md](linux-server-meho-host.md#how-meho-host-finds-its-lib-files)).

### A newer RKE2

`tests/fixtures/rke2-pod-security-cis.yaml` is RKE2's pod security file of
`pkg/rke2/psa.go`, and `tests/fixtures/rke2-cis-sysctl.conf` is
`bundle/share/rke2/rke2-cis-sysctl.conf`. A CI step compares both with the
source of the RKE2 version in `packaging/common.sh`. It also checks that
this version still has `default-network-traefik-policy` for the ports
`web` and `websecure`, from every address. When RKE2 moves to a new
version and the step fails, copy RKE2's new files to the fixtures, update
their `sha256` in `tests/test_cis.py`, and write the new pod security file
in `render_pod_security_config` with `local-path-storage` added. Check the
labels and port names of the new `rke2-traefik` chart by hand.

## The storage manifest

`storage/local-path-storage.yaml` is the upstream v0.0.37 manifest with
five changes:

- the StorageClass `local-path` has `storageclass.kubernetes.io/is-default-class: "true"`;
- the volumes live in `/var/lib/meho/volumes`;
- both images are pinned by digest. Upstream names the helper image
  `busybox` with no tag, so it is pinned to `busybox:1.37`. The digests are
  the multi-platform index digests on Docker Hub;
- the provisioner requests and is limited to `100m` CPU and `128Mi` memory.
  These values come from the example in the
  [upstream v0.0.37 chart values](https://github.com/rancher/local-path-provisioner/blob/v0.0.37/deploy/chart/local-path-provisioner/values.yaml#L123-L133).
  They reserve room for the controller and bound its resource use. Upstream
  leaves resources unset by default. These are initial bounds, not measured
  MEHO usage. Check CPU throttling and memory use before changing them for
  a larger number of volumes;
- the provisioner container has `securityContext.allowPrivilegeEscalation: false`.
  So a process in it cannot gain more rights than it started with, for
  example through a program with the setuid bit. The provisioner only talks
  to the Kubernetes API and starts the helper pods, so it needs no extra
  rights. This matters because the strict pod security rule does not check
  the storage namespace (#4636): the container's own `securityContext` is
  the only guard there. Upstream v0.0.37 sets no `securityContext`.

`tests/fixtures/local-path-storage-v0.0.37.yaml` is the upstream file,
unchanged. A test compares the two files and accepts only these changes.
The CI job also compares the fixture with the file on GitHub.

To move to a newer provisioner: replace the fixture with the new upstream
file, apply the five changes again, and update the digests and the
`sha256` in `tests/test_storage_manifest.py`.

## Testing

The tests follow `scripts/tests/test_mint_review_app_token.py`: Python
`unittest`, stub commands on `PATH`. `tests/harness.py` builds a fake
machine for each test:

- the download (`install.sh`, `lib/`, `storage/`,
  `chart/values-single-node.yaml`, fake RKE2 files, a fake chart, a fake
  `bin/meho`, a `VERSION` file and a stub `bin/helm`) is copied into a
  temporary folder;
- `MEHO_TEST_ROOT` makes the script read and write below a temporary root
  folder instead of `/`. It is a test seam only. On a real machine it is not
  set;
- `PATH` holds only stub commands and links to a few real tools (`bash`,
  `awk`, `sed`, `grep` and some coreutils). Each stub answers from one file
  and logs its arguments, so a test changes one answer and reads the calls.
  The kubectl stub answers `get secret` with the decoded values the real
  kubectl would print for the script's templates, and a test greps every
  output and record for them. The RKE2 installer stub puts RKE2's kernel
  settings file in RKE2's share folder, the `systemctl` stub loads the
  files of `/etc/sysctl.d` into the fake `/proc/sys` on
  `restart systemd-sysctl.service`, and the `useradd` and `groupadd` stubs
  add their lines to the fake `/etc/passwd` and `/etc/group`.

`tests/test_firewall.py` covers the admin network check, the three
firewall files, the order of step 2, firewalld and ufw, the port list and
`firewall_state`. It also checks that the chains `input`, `forward` and
`output` have policy `accept` and no drop rule except the two loopback
drops in `input`, that these come before the first set of `input`, that
`output` accepts `fib daddr type local`, and that the chain `input`
accepts the same traffic as the chain `prerouting`, so the two cannot
drift apart. `tests/test_firewall_nft.py` checks the written rules
file with the real `nft` and the real kernel: `nft -c -f`, and a load
twice next to stand-in tables of kube-proxy and Canal. It also loads the
appliance variant, with the three policies set to `drop`, and opens a TCP
connection over `lo` with it. With a dummy network card and a stand-in
for kube-proxy's NAT, it connects to `10.43.0.1:443`, which the NAT sends
to the machine's own address; without `fib daddr type local` in `output`
that connection times out. It also runs the checks of the CIS rules
4.3.5, 4.3.6 and 4.3.8 (as the ComplianceAsCode scripts do them) on the
real `nft list ruleset`, for the form-2 file and the appliance variant.
It runs in a new
user and network namespace (`unshare --map-root-user --net`), so the
machine's own firewall stays as it is. It needs `nft`, user namespaces and
a kernel with `nft_ct` and `nft_fib_inet`, and the service test also needs
`ip` and dummy network cards. It is skipped without them.
The CI job installs `nftables` and `iproute2` and sets
`MEHO_REQUIRE_NFT_CHECK=1`, which turns that skip into a failure.

`tests/test_cis.py` covers RKE2's CIS profile: the two lines in
`config.yaml`, the pod security file against RKE2's own file (only
`local-path-storage` added, no MEHO namespace), the order of the host steps
(after the installer, before the start of RKE2), each place of RKE2's
kernel settings file, values that come from RKE2's file, a later file that
sets a value again, the existing `etcd` user or group, a second run that
changes nothing, `--from-disk`, and every answer of `cis_state`. For the
record of the `etcd` account it covers each part the install creates, no
record when both existed or `useradd` failed, the record of a run that
stopped later, an update that keeps the first install's record, an update
of an install without a record, and a part that a later run adds.
`tests/test_meho_host.py` runs the install, the update and
`meho-host uninstall` one after the other on the same fake machine.

`tests/test_update.py` covers finding the install (the three signs, each
half-installed case, `--from-disk`), the refused options, the order of the
update steps, the skipped checks, the answers from `install.json`, the new
record, the replaced files, and what stays: the firewall files, the
one-time files and a volume keep their checksums, and no `nft`, firewall or
Secret command runs. `tests/test_update_checks.py` covers the backup
question on a pseudo-terminal and without one, the version step, and
`version_order` against the examples of Semantic Versioning, section 11.
`tests/test_update_connector_packages.py` covers the connector packages:
the public download on a public install, the same packages, newer
versions and more packages pass; the public download on an overlay
install and a download with fewer packages stop before any change and
before the backup question, and run with `--confirm-connector-removal`;
a record of MEHO older than 0.50.0 without the key passes with a note;
a record of 0.50.0 or newer without the line, the key in another layout
(also across a line break), a second line with the key, the key in
`options`, and a record that cannot be read stop; an admin user named
`connector_packages` passes; and the name rule
of `removed_connector_packages`.
`tests/update_harness.py` gives them a fake machine with MEHO 0.36.0
installed and the download of 0.37.0. `FakeMachine.mark_installed()` makes
the fake RKE2 run and the fake Helm list the release.

`tests/test_target_networks.py` covers the target networks on the side of
`install.sh` (#6828): the rule of `lib/targets.sh` for each kind of entry,
each refused entry and the ranges of the install; `--target-networks` in
the record, the values file and the result line; no list line and an
empty key without it; the pod range and the service range of the install
in the values file, with and without a list (#6869); a wrong entry that
stops before any change; `--from-disk`; the update that keeps the list and
writes the ranges of the record, a record of an older `install.sh`, the
refused option and a list changed by hand; the result line of the update
with a list, with an empty list and without the key (#6859); and
`helm template` with the
two values files, which puts the list into `MEHO_TARGET_SSRF_ALLOWLIST`
and the two ranges into `MEHO_TARGET_SSRF_PROTECTED_RANGES` of
`meho-settings`.

`tests/test_os_packages.py` covers `--os-packages` with a stub `apt-get`:
the sources list, the apt settings, the order (after the backup, before
RKE2), each refused file, each apt failure, the warning for packages that
stay at their old version, and the removed folder. Its
`RealAptTests` run the real `apt-get` and `gpg`: the test builds a small
flat repository, signs `InRelease` with a new key, and checks that apt
accepts it, also with `Acquire::GzipIndexes` (a compressed list), refuses
a signature of another key, refuses a package list changed after signing
(in both forms, with apt's default order and with the compressed list
first, as on a machine with `Acquire::GzipIndexes`), and skips an
`InRelease` without `Packages`. They
need `apt-get`, `gpg` and `gpgv`, and they are skipped without them. The
CI job sets `MEHO_REQUIRE_APT_CHECK=1`, which turns that skip into a
failure.

`tests/test_core_install.py` also renders the chart with
`values-single-node.yaml` and the place values the script wrote. It checks
that the backplane reads the console and approval hand-off keys from the
two Secrets, and that the secrets Job makes both of them. It skips
when `helm` is not on `PATH`, unless `MEHO_REQUIRE_HELM=1` is set; CI sets
it, with the Helm version the download ships.

Run the tests and shellcheck locally (the script needs bash 4 or newer,
which macOS does not ship; run the tests on Linux or in a container):

```bash
python3 -m unittest discover -s deploy/linux-server/tests -v
shellcheck deploy/linux-server/install.sh deploy/linux-server/lib/*.sh
```

CI: `.github/workflows/linux-server-test.yml` runs on every pull request
that changes `deploy/linux-server/`, `deploy/appliance/`, the chart or the
workflow itself. It installs shellcheck
v0.11.0 and Helm v3.16.4 (both pinned with a checksum) and nftables, runs
shellcheck on every `*.sh` file and every file with a shell shebang there,
checks the local-path fixture against upstream, checks the two RKE2
fixtures and the Traefik policy against the source of the pinned RKE2
version (see [A newer RKE2](#a-newer-rke2)), and runs the unit tests with
`MEHO_REQUIRE_HELM=1`, `MEHO_REQUIRE_NFT_CHECK=1` and
`MEHO_REQUIRE_APT_CHECK=1`. Scripts that later
Tasks add in this folder are checked by the same job.

## Dependencies

- RKE2 v1.37.1+rke2r1 and its offline files, Helm v3.16.4 and the `meho`
  CLI, from the download that `build-download.sh` builds (#4734).
- On the machine: bash 4 or newer, coreutils, `awk`, `sed`, `grep`, `ss`
  and `ip` (iproute2), `systemctl`, `timedatectl`, `getent`, and
  `resolvectl` when `systemd-resolved` runs. Ubuntu 24.04 has all of them.
- For the firewall: `nft` from the `nftables` package (1.0.9 on Ubuntu
  24.04, in the server and cloud images), and a kernel with `nf_tables`,
  `nft_ct` and `nft_fib_inet` (modules of the Ubuntu 24.04 kernel; RHEL 9's
  firewalld uses the same parts). The download holds no OS packages, so a
  machine without `nft` stops in step 1.
- RKE2's own kubectl, for the waits and for reading the two Secrets.

## Known issues

- **The outgoing rule knows the addresses of this machine at the last run
  of `install.sh`.** An address the machine gets later is not in the
  `except` list until the next update, so the MEHO pod can reach the ports
  of this machine on that address until then. The rules cover IPv4 only.
  A second node that joins later (`--join-address`) is not in the list
  either.
- **The update is not proven on a real machine yet.** The tests here prove
  the order of the steps and what stays, against stub commands. The
  release test (#4742) runs the update from the previous version on a lab
  VM for every release. It checks that the data of every Secret, a test
  target and a tenant secret, the firewall file and the one-time files are
  the same before and after, and that `install.json` shows the new
  version. `--os-packages` on a VM with no route to the internet is proven
  with the appliance build (#3958, #4814).
- **The appliance-only parts of the update are not here yet.** The design
  (section 7, steps 3 and 6) also saves the CIS Ubuntu result before the OS
  packages, compares it with `meho-host check` at the end, and builds AIDE's
  database again. Those come with the appliance work (#3958).
- **Two builds of `main` of the same day** compare by their commit id as
  text, so an update between them may be refused as "older". Releases and
  builds of different days compare correctly.
- **The Helm time limit is 15 minutes per operation:** the wait for the
  pods, and each hook Job, so the whole install may take longer. The
  week-4 install (#4741) shows whether a 4-processor machine needs more.
- **The disk check counts free space.** A machine with an 80 GB disk has
  less than 80 GB free after the OS install, so it fails. The design calls
  80 GB the smallest disk. The week-4 install (#4741) should decide whether
  the check compares the size of the file system or the free space.
- **The pinned digests must survive the download build.** The manifest
  names both images by digest, so the image archive must keep the registry
  manifests. The download build (#4734) writes an OCI image layout for this
  reason, and `check-download.sh` checks every digest; see
  [linux-server-download.md](linux-server-download.md). A `docker save`
  archive would get new digests, and RKE2 would not find the images offline.
- **The CIS profile is proven on one real machine only.** The tests here
  prove the files and the order of the steps, not RKE2 itself. The week-4
  install (#4741, MEHO 0.41.0 on Ubuntu 24.04) had every pod Ready under
  the profile with no MEHO namespace exception, and the console loaded
  through Traefik. The release test (#4742) repeats this for every
  release.
- **A later sysctl file can undo a kernel setting.** The install stops when
  a file that `systemd-sysctl` reads after `60-rke2-cis.conf` sets one of
  RKE2's values again. If someone adds such a line after the install, RKE2
  does not start at the next start of the machine, and `cis_state` says
  `off` with the key.
- **IPv4 only.** The DNS check reads A records, and the ranges are IPv4.
  The admin network is IPv4 too, so SSH over IPv6 gets no answer.
- **SSH on port 22 only.** The rules open SSH on port 22. A session on
  another port stops the install (see [The admin network](#the-admin-network)).
- **The live proof is from one machine.** No test here runs RKE2 with
  Canal behind the rules. The week-4 install (#4741) checked them on a
  real machine: from the admin network only TCP 22, 80 and 443 answer,
  from outside it only 80 and 443, port 80 redirects, and every pod is
  Ready. With the policies of `input`, `forward` and `output` set to
  `drop`, as the appliance does, it found the two gaps that #5629 and
  #5631 close. The real port list is in #4741; the port check of step 1
  follows it in #5632. The kernel tests here prove that nft loads the
  appliance variant, that traffic over `lo` and to a service on the
  machine itself passes it, and that the CIS checks pass on it.
- **A customer's `nftables.service`.** Its stop command (and on RHEL its
  reload) runs `flush ruleset`, which removes the MEHO table and the rules
  of kube-proxy and Canal. RKE2 keeps running until its next start, which
  then waits for the MEHO table. `meho-host check` shows the firewall as
  off (#4638).
- **More nodes later.** The rules drop RKE2's ports from every other
  machine, the VXLAN port 8472/UDP too. A join (`--join-address`) needs
  rules that open them to the other nodes' addresses (ADR 0009). That comes
  with the high-availability work. Until then, step 1 prints a `[WARN]`
  when `--join-address` is given: the admin adds accept rules for the
  other node's address on both machines by hand.

## References

Firewall:

- `nft(8)`: priority names (`mangle` -150, `dstnat` -100), `-c`/`--check`,
  `fib`, `ct`: https://www.netfilter.org/projects/nftables/manpage.html
- nftables wiki, Netfilter hooks (conntrack at -200 before mangle; a
  packet for this machine passes prerouting and input, a forwarded packet
  prerouting, forward and postrouting, a local packet output and
  postrouting):
  https://wiki.nftables.org/wiki-nftables/index.php/Netfilter_hooks
- nftables wiki, base chains (an accept goes on to later base chains of
  the same hook; a drop is final):
  https://wiki.nftables.org/wiki-nftables/index.php/Configuring_chains
- nftables wiki, atomic rule replacement with `nft -f`:
  https://wiki.nftables.org/wiki-nftables/index.php/Atomic_rule_replacement
- Ubuntu 24.04 `nftables` 1.0.9-1ubuntu0.1: `debian/nftables.service`
  (`ExecStop=/usr/sbin/nft flush ruleset`, not enabled by default) and
  `debian/nftables.conf` (`flush ruleset`):
  https://git.launchpad.net/ubuntu/+source/nftables/tree/debian?h=ubuntu/noble-updates
- RHEL 9 `nftables.service` (`flush ruleset` in reload and stop):
  https://gitlab.com/redhat/centos-stream/rpms/nftables/-/blob/c9s/nftables.service
- CNI `portmap` (host ports as DNAT from `PREROUTING`):
  https://www.cni.dev/plugins/current/meta/portmap/
- RKE2 known issues (firewalld conflicts with Canal; Canal's interfaces):
  https://docs.rke2.io/known_issues
- RKE2 HelmChartConfig for packaged charts: https://docs.rke2.io/helm
- `rke2-traefik` 41.2.003 (`hostPort: 80`, `hostPort: 443`,
  `ports.web.http.redirections`):
  https://rke2-charts.rancher.io/assets/rke2-traefik/rke2-traefik-41.2.003.tgz
- sudo `env_reset` and its default list of kept variables (sudo 1.9.15p5,
  `plugins/sudoers/env.c`); Ubuntu 24.04's `/etc/sudoers`:
  https://git.launchpad.net/ubuntu/+source/sudo/tree/debian/etc/sudoers?h=ubuntu/noble-updates
- CIS rules 4.3.5 and 4.3.8 as the SCAP Security Guide checks them (base
  chains on the hooks input, forward and output at priority 0, and policy
  `drop` on each):
  https://docs.datadoghq.com/security/default_rules/xccdf-org-ssgproject-content-rule-set-nftables-base-chain,
  https://docs.datadoghq.com/security/default_rules/xccdf-org-ssgproject-content-rule-nftables-ensure-default-deny-policy
- Linux `force_mld_version` (default 0: MLD version 2, with a fallback to
  version 1): https://docs.kernel.org/networking/ip-sysctl.html

RKE2's CIS profile (RKE2 v1.37.1+rke2r1):

- RKE2 hardening guide (the `etcd` user, the kernel settings file and its
  places, `systemctl restart systemd-sysctl`, what the profile does):
  https://docs.rke2.io/security/hardening_guide
- RKE2 pod security standards (`/etc/rancher/rke2/rke2-pss.yaml`,
  `pod-security-admission-config-file`):
  https://docs.rke2.io/security/pod_security_standards
- RKE2 source at the pinned tag: `pkg/rke2/psa.go` (the default pod
  security file), `pkg/rke2/rke2_linux.go` (RKE2 writes its file only when
  none is named), `pkg/cli/cmds/profile_linux.go` (the checks at the
  start), `pkg/rke2/np.go` and `pkg/controllers/cisnetworkpolicy/` (the
  network policies), `pkg/executor/staticpod/staticpod.go` (etcd as the
  `etcd` user; the API server gets the file as an argument), `install.sh`
  (`INSTALL_RKE2_TAR_PREFIX`, `/opt/rke2`), and
  `bundle/share/rke2/rke2-cis-sysctl.conf`:
  https://github.com/rancher/rke2/tree/v1.37.1%2Brke2r1
- Kubernetes pod security admission, exemptions (an exempt namespace is
  not checked, audited or warned about):
  https://kubernetes.io/docs/concepts/security/pod-security-admission/#exemptions
- `rke2-traefik` 41.2.003 (the label `app.kubernetes.io/name: rke2-traefik`,
  the ports `web` and `websecure`):
  https://rke2-charts.rancher.io/assets/rke2-traefik/rke2-traefik-41.2.003.tgz

Update:

- RKE2 manual upgrade (run the installer again, then restart
  `rke2-server`; the plan must not skip intermediate minor versions; the
  Kubernetes version-skew policy applies): https://docs.rke2.io/upgrades/manual
- RKE2 air-gap upgrade (put the new image archives in `agent/images`):
  https://docs.rke2.io/install/airgap
- RKE2 installer at the pinned version (`install_airgap_tarball` moves the
  RKE2 image archive into `agent/images`, replacing the old one):
  https://github.com/rancher/rke2/blob/v1.37.1%2Brke2r1/install.sh
- RKE2 server unit (`Type=notify`, `KillMode=process`,
  `TimeoutStartSec=0`):
  https://github.com/rancher/rke2/blob/v1.37.1%2Brke2r1/bundle/lib/systemd/system/rke2-server.service
- Kubernetes version-skew policy ("require kube-apiserver to not skip minor
  versions when upgrading, even in single-instance clusters"):
  https://kubernetes.io/releases/version-skew-policy/
- Semantic Versioning 2.0.0, section 11 (precedence):
  https://semver.org/spec/v2.0.0.html
- Helm 3.16 `helm list` (`--all`, `--filter`, `--short`; by default only
  deployed or failed releases): `helm list --help` of the pinned v3.16.4
- systemd invocation id (a new id for each run of a unit):
  https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html#%24INVOCATION_ID
- `sources.list(5)` (an exact path that ends with `/` for a flat
  repository, `Signed-By`, `/etc/apt/keyrings` for keys of the system
  operator, `Trusted`): https://manpages.ubuntu.com/manpages/noble/man5/sources.list.5.html
- `apt.conf(5)` (`Dir::Etc::sourcelist`, `Dir::State` lists, turning off
  `pkgcache`): https://manpages.ubuntu.com/manpages/noble/man5/apt.conf.5.html
- `apt-get(8)` (`upgrade --with-new-pkgs` never removes packages,
  `--error-on=any`): https://manpages.ubuntu.com/manpages/noble/man8/apt-get.8.html
- `dpkg(1)` (`--force-confdef`, `--force-confold`):
  https://manpages.ubuntu.com/manpages/noble/man1/dpkg.1.html
- `dpkg-scanpackages(1)`, the tool that writes `Packages`:
  https://manpages.ubuntu.com/manpages/noble/man1/dpkg-scanpackages.1.html

Install:

- RKE2 offline install: https://docs.rke2.io/install/airgap
- RKE2 server options: https://docs.rke2.io/reference/server_config
- RKE2 configuration file: https://docs.rke2.io/install/configuration
- RKE2 requirements and ports: https://docs.rke2.io/install/requirements
- RKE2 installer and unit at the pinned version:
  https://github.com/rancher/rke2/blob/v1.37.1%2Brke2r1/install.sh,
  https://github.com/rancher/rke2/blob/v1.37.1%2Brke2r1/bundle/lib/systemd/system/rke2-server.service
- Helm `upgrade` flags at the pinned version (`--install`, `--wait`,
  `--wait-for-jobs`, `--create-namespace`, `--timeout`):
  https://github.com/helm/helm/blob/v3.16.4/cmd/helm/upgrade.go
- Helm hooks block until a Job hook completes:
  https://helm.sh/docs/topics/charts_hooks/
- kubectl's Go template printer, with `base64decode`:
  https://github.com/kubernetes/kubernetes/blob/release-1.31/staging/src/k8s.io/cli-runtime/pkg/printers/template.go
- `/proc/sys/kernel/random/uuid`, a new UUID at every read:
  https://www.kernel.org/doc/html/latest/admin-guide/sysctl/kernel.html
- local-path provisioner v0.0.37 manifest:
  https://github.com/rancher/local-path-provisioner/blob/v0.0.37/deploy/local-path-storage.yaml
- `resolvectl --synthesize`: https://www.freedesktop.org/software/systemd/man/latest/resolvectl.html
- `ReadEtcHosts=` of systemd-resolved: https://www.freedesktop.org/software/systemd/man/latest/resolved.conf.html
