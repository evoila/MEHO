# Form 2: the Linux server

!!! note "Available, in testing"

    Use this form for tests and pilots. Talk to evoila before you run
    it in production.

This chapter takes you from a plain Linux server to a running MEHO with
its first target. Follow Steps 1 to 6 from top to bottom.

!!! info "What you need before you start"

    - **A separate machine for MEHO alone**: x86-64, at least 4
      processors and 8 GB of memory, with nothing on it that runs
      containers (no Docker). Not your laptop.
    - **A DNS name for it in your DNS server.** An entry in `/etc/hosts`
      does not count, and the install refuses such a name.

    Step 1 lists every need. To try MEHO on your laptop instead, see
    [Try MEHO on your laptop](try-on-laptop.md).

One download holds everything: the install script, a small built-in
Kubernetes (RKE2), the MEHO chart, every container image, `helm` and the
`meho` command. One script, `install.sh`, installs MEHO with its
database (PostgreSQL), its login server (Keycloak) and its password safe
(OpenBao). The server needs no internet.

You never manage the built-in Kubernetes yourself, and you need no
Kubernetes tools. For the work after the install, the server has its
own command, `meho-host`.

Not sure this is your form? See
[Which install form is right for you?](which-form.md).

## Step 1: Check what the machine needs

| | Recommended | Minimum |
|---|---|---|
| Operating system | Ubuntu 24.04 LTS on x86-64. This is tested. | x86-64 with systemd. Another Linux, for example Red Hat Enterprise Linux 9, gets a "not tested" warning, and the install goes on. |
| Processors | 4 | 4 |
| Memory | 16 GB | 8 GB |
| Disk | 120 GB, on SSD | 80 GB free under `/var/lib` |

The install refuses a machine below the minimum. Processors means the
logical processors that Linux sees, for example the vCPUs of a virtual
machine. The install counts them with `getconf _NPROCESSORS_ONLN`.

The machine also needs:

- **Root access.** You run the install with `sudo`, over SSH or on the
  console of the machine.
- **A fixed IPv4 address.** The built-in Kubernetes and the DNS record
  use the address of the machine, so it must not change later, for example
  by DHCP.
- **A DNS name.** A full DNS name for the machine, for example
  `meho.example.com`. Your DNS server must have an A record for it that
  points to an address of the machine. An entry in `/etc/hosts` does not
  count. The install does not create the record. The server needs no
  internet, but it needs a DNS server in your network that it can reach.
  When a load balancer or other address translation inside your network is
  in front of the machine, the A record points to that address instead.
  Then give that address to the install with `--public-address` (see
  [The options](#the-options)).
- **A time server.** The clock of the machine must be synchronised with a
  time server in your network, for example with `systemd-timesyncd` or
  `chrony`. `timedatectl` must show `System clock synchronized: yes`.
- **The address range of your admin network.** The admin network is the
  network from which your administrators use SSH. After the install, only
  this range may use SSH. See [The admin network](#the-admin-network).
- **The networks of the systems that MEHO manages**, for example of your
  vCenter and your switches. MEHO accepts a system on a private address
  only inside these networks. See [The target networks](#the-target-networks).
- **Two address ranges for the built-in Kubernetes.** Its pods and
  services use `10.42.0.0/16` and `10.43.0.0/16` by default. When a system
  that MEHO will manage has an address in one of them, choose two other
  ranges. The ranges cannot change after the install. See
  [The pod and service ranges](#the-pod-and-service-ranges).
- **Nothing else that runs containers.** No Docker, containerd, k3s,
  RKE2 or other Kubernetes may be on the machine. The ports of the
  built-in Kubernetes must be free: TCP 80, 443, 2379 to 2382, 6443, 8081,
  9091, 9099, 9345, 10010, 10248 to 10250 and 10256 to 10259, and UDP
  8472. The install checks both.

You also need a computer on the management network with a browser:
Chrome 111, Safari 16.4 or Firefox 128, or newer. The management network
is the network from which your users open the console.

Have these ready too:

- for the download, a second machine with internet, with
  [cosign](https://docs.sigstore.dev/cosign/system_config/installation/)
  version 3 or newer, a checksum tool and a way to copy files to the
  server, for example `scp` ([Step 2](#step-2-download-and-check));
- about 4 GB of disk space on the server for the download and its
  unpacked folder ([Step 2](#step-2-download-and-check));
- a phone with an authenticator app, and a password store for the
  recovery codes and the unseal key ([Step 4](#step-4-first-login));
- for production, a certificate for the DNS name from your own
  certificate authority (CA)
  ([Use a certificate from your own CA](#use-a-certificate-from-your-own-ca));
- a way to take a VM snapshot or a backup of the machine before each
  [update](#update);
- for each system that MEHO will manage, its address and a login for
  MEHO. You add them after the install (see
  [Step 6](#step-6-set-up-meho-for-your-team)).

**Plan for a second platform admin.** One platform admin is enough: as a platform admin you approve your own changes of rights, also in MEHO's own login realm. A second platform admin is good practice, in case the first one loses access, and for the one change only another person approves: a new password for your own login. MEHO refuses some changes in its own login realm completely. The approvals guide lists them. See [who approves a change of rights](../guides/approvals-and-break-glass.md#changes-of-rights-need-another-admin). You add the second person after the install (see [Add more people](#add-more-people)).

MEHO runs on your management network only, never on the internet. Users
reach it on ports 80 and 443 from the management network. The MEHO
firewall leaves these two ports open to every address, so only the place
of the machine in your network keeps MEHO off the internet. MEHO holds the
logins for your systems, so an address on the internet is a risk you do
not need. See
[MEHO stays on the management network](first-start-checks.md#meho-stays-on-the-management-network).

## Step 2: Download and check

Each [GitHub release](https://github.com/evoila/meho/releases) has three
files for the Linux server:

- `meho-linux-<version>-amd64.tar`: the download;
- `SHA256SUMS-linux`: the checksum of the download;
- `SHA256SUMS-linux.cosign.bundle`: the signature of the checksum file.

The server needs no internet, so download the three files on another
machine. Check the signature of the checksum file there first, then the
download. You need
[cosign](https://docs.sigstore.dev/cosign/system_config/installation/)
version 3 or newer. Version 2 cannot read the signature file of the
release: it stops with `bundle does not contain cert for verification`.

The tag of a release has a `v`, and the file names have none. For
example, release `v0.49.0` has the download `meho-linux-0.49.0-amd64.tar`:

```bash
TAG=v0.49.0
cosign verify-blob \
  --certificate-identity "https://github.com/evoila/meho/.github/workflows/linux-download.yml@refs/tags/$TAG" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --bundle SHA256SUMS-linux.cosign.bundle SHA256SUMS-linux
sha256sum -c SHA256SUMS-linux
```

Both commands must succeed. cosign checks that the release workflow of
evoila/meho signed the checksum file for this tag. `sha256sum` prints
`OK` for the download.

On Windows, use PowerShell. The signature check is the same command with
PowerShell syntax. Go on only when it succeeds:

```powershell
$Tag = "v0.49.0"
cosign verify-blob `
  --certificate-identity "https://github.com/evoila/meho/.github/workflows/linux-download.yml@refs/tags/$Tag" `
  --certificate-oidc-issuer https://token.actions.githubusercontent.com `
  --bundle SHA256SUMS-linux.cosign.bundle SHA256SUMS-linux
```

Windows has no `sha256sum`. These two lines must show the same value:

```powershell
(Get-FileHash -Algorithm SHA256 meho-linux-0.49.0-amd64.tar).Hash.ToLower()
(Select-String -Path SHA256SUMS-linux -Pattern 'meho-linux-0.49.0-amd64.tar').Line.Split(' ')[0]
```

Copy the download and `SHA256SUMS-linux` to the server, for example with
`scp` to your home folder. Then run `sha256sum -c SHA256SUMS-linux` on the
server too. So you know that the copy is complete.

The download is about 2 GB, and its unpacked folder takes about as much
again. When the folder you copy it to is on the same file system as
`/var/lib`, this space counts against the 80 GB that the install needs
free there. After the install, MEHO does not use the download or the
unpacked folder, so you can delete both.

## Step 3: Install

Unpack the download and run the install script as root:

```bash
tar -xf meho-linux-<version>-amd64.tar
cd meho-linux-<version>-amd64
sudo ./install.sh --hostname meho.example.com --admin-network 192.0.2.0/24
```

Use your own DNS name and your own admin range.
`sudo ./install.sh --help` lists every option.

### The options

| Option | What it is | Default |
|---|---|---|
| `--hostname <fqdn>` | The full DNS name of the machine. Users open the console at this name. | The full name of the machine (`hostname -f`). |
| `--admin-network <range>` | The IPv4 addresses that may use SSH: a range such as `192.0.2.0/24`, one address, or `none`. | Only the address of your SSH session. |
| `--target-networks <list>` | The networks of the systems that MEHO manages: IPv4 ranges and addresses, with commas between them. See [The target networks](#the-target-networks). | None: MEHO accepts no system on a private address. |
| `--public-address <ipv4>` | Only when address translation inside your network is in front of the machine, for example a load balancer: the address that the DNS name points to. Never an address on the internet. | None. |
| `--first-tenant-id <uuid>` | The id of the first tenant. A tenant is one customer or team space in MEHO. Give the old id when you move MEHO to another machine. | A new random id. |
| `--admin-user <name>` | The user name of the one Admin login. | `admin` |
| `--cluster-cidr <cidr>` | The address range of the pods. | `10.42.0.0/16` |
| `--service-cidr <cidr>` | The address range of the services. | `10.43.0.0/16` |

An update keeps these answers and refuses these options. Only the SSH
range and the target networks can change after the install, with
`meho-host admin-network` and `meho-host target-networks` (see
[Daily work](#daily-work)).

### The admin network

After the install, SSH answers only from the admin network. A range must
start at its first address: `192.0.2.0/24` is right, `192.0.2.7/24` is
refused.

| You give | You run the install over SSH | You run the install on the console of the machine |
|---|---|---|
| A range or an address | The install goes on when your own address is in it. It stops when your address is not in it, so you do not lock yourself out. | The install goes on. |
| Nothing | SSH is allowed only from your own address. The install warns and goes on. | The install stops and asks for `--admin-network`. |
| `none` | The install warns: no new SSH login works after this session. Only the console works. | The install goes on. |

The SSH session that runs the install stays open in every case.

### The target networks

MEHO checks the address of each system that you add as a target. It
accepts a system on a public address. It accepts a system on a private
address, for example a vCenter on `10.20.0.5`, only inside the target
networks. So MEHO cannot be used to reach the other systems of your
network. Give the target networks with `--target-networks`, or later
with `sudo meho-host target-networks` (see
[Change the target networks](#change-the-target-networks)).

The list has entries with commas and no spaces between them:

| Entry | Example | MEHO accepts |
|---|---|---|
| An IPv4 range | `10.20.0.0/16` | A system with an address in the range, on every port. |
| One IPv4 address | `10.30.0.5` | A system with this address, on every port. |
| One IPv4 address with a port | `10.30.0.5:443` | The system with this address, on this port only. |

For example:

```bash
sudo ./install.sh --hostname meho.example.com --admin-network 192.0.2.0/24 \
    --target-networks 10.20.0.0/16,10.30.0.5:443
```

Name narrow ranges: the networks where your managed systems are, not
all of `10.0.0.0/8`.

The list takes no host names. You can still add a system by its name,
for example `vcenter.example.com`. MEHO looks up the name each time it
connects. It accepts the system when every private address of the name is
inside the list, and it connects only to an address that it checked.

The install refuses a list with a wrong entry, before it changes
anything. A range must start at its first address, as for the admin
network. MEHO on this form reaches systems only over IPv4, so an IPv6
entry is refused. No entry may hold an address of MEHO itself:

- the pod range and the service range of the built-in Kubernetes (see
  the next section). So with the default ranges, `10.0.0.0/8` is
  refused;
- `127.0.0.0/8`, `0.0.0.0/8` and the link-local range `169.254.0.0/16`.

The install also gives MEHO the pod range and the service range as
protected ranges. MEHO never connects to an address in them for a
target, also not when a host name points there.

Without the option, the list is empty, and MEHO accepts no system on a
private address. The result of the install then says so.

### The pod and service ranges

The built-in Kubernetes gives its pods and services addresses from two
ranges: `10.42.0.0/16` and `10.43.0.0/16` by default. The install stops
when a range overlaps an address or a route of the machine.

The install cannot see the addresses of the systems that MEHO will
manage. When one of them, for example a vCenter, has an address in one
of these ranges, MEHO cannot reach it. The machine sends that traffic to
its own pods or services. Then choose two other ranges that no system of
your site uses, and give them with `--cluster-cidr` and
`--service-cidr`. Decide this before the install: the ranges cannot
change after it.

### What the script does

1. **It checks the machine.** Each check prints `[ok]` or `[WARN]`. When
   something is wrong, the script stops with one `[FAIL]` line that says
   what to fix. Nothing on the machine has changed yet, so fix the
   problem and run the script again.
2. **It prepares the machine.** It turns on the MEHO host firewall (see
   [Security](#security)). When firewalld or ufw is on, it turns them off
   after the MEHO firewall is on, so the machine is never without a
   firewall. It writes the settings of RKE2 and installs the command
   `meho-host`.
3. **It installs and starts RKE2**, with its CIS hardening profile.
4. **It installs MEHO** with its database, login server and password
   safe.
5. **It writes the first-login passwords and the unseal key** to two
   files that only root can read. Nothing secret shows on the screen.
6. **It installs the `meho` command** and writes the install record
   `/etc/meho/install.json`. The record holds no secret. It also writes
   the CA of the console certificate to `/var/lib/meho/console-ca.crt`
   (see [The console certificate](#the-console-certificate)). The last
   line of the result names where to read the
   [first-start list](first-start-checks.md) after the first login. MEHO
   shows the list only to a signed-in person.

When a later step fails, its `[FAIL]` line says what to do. After RKE2
has started, a second run finds a machine that is only partly installed,
and it stops. Then run `sudo meho-host support-bundle` and send the file
to evoila support (see [Get help from support](#get-help-from-support)).

At the end, the script prints the result:

```text
install.sh: MEHO <version> is installed on meho.example.com.
  Console:               https://meho.example.com/ui/
  Console CA:            /var/lib/meho/console-ca.crt (not secret; give it to the browsers and laptops that use MEHO)
  First-login passwords: /var/lib/meho/first-login-passwords (root only; delete it after the first login)
  Unseal key:            /var/lib/meho/unseal-key (root only; copy it to your key store, then delete it)
  Target networks:       10.20.0.0/16,10.30.0.5:443
  First-start list:      after the first login, open https://meho.example.com/ui/first-start, or run "meho login https://meho.example.com" and then "meho status --first-start"
```

Read the list after the first login ([Step 4](#step-4-first-login)).
You can run `meho login` on the server or on a laptop with the `meho`
command (see [Tools for your laptop](laptop-tools.md)). In both cases the
computer must trust the console CA first (see
[The console certificate](#the-console-certificate)).

## Step 4: First login

The install made one Admin login with a temporary password. It is in
the group `MEHO-Admins`, the admins of the first tenant, and in the group
`MEHO-Platform-Admins`, which gives rights across all tenants (see
[The platform admin role](../guides/several-tenants.md#the-platform-admin-role)).

1. On the server, read the file with the passwords:

    ```bash
    sudo cat /var/lib/meho/first-login-passwords
    ```

    It has two lines, each as `name=value`: `admin_username` and
    `admin_password`.

2. From a computer on the management network, open the console address,
   for example `https://meho.example.com/ui/`. Port 80 sends you on to
   port 443.
3. Your browser warns about the certificate. The install made its own
   certificate, and your browser does not know who signed it. Check that
   the address is the one you installed, and go on. See
   [The console certificate](#the-console-certificate).
4. Log in as the admin, with the temporary password. The login page
   asks you to set up an authenticator app for one-time codes, then to
   set a new password, then for your email, first name and last name.
   Then it shows twelve recovery codes. Keep them in your key store.
5. Copy the unseal key to your key store, for example your password
   manager or a safe:

    ```bash
    sudo cat /var/lib/meho/unseal-key
    ```

    The key shows on your screen. Make sure that nobody else sees it,
    and clear the screen afterwards. You need the key to restore a
    backup and in an emergency. See
    [OpenBao unseal key](openbao-unseal-key.md).

6. Delete both files. MEHO does not need them, and an update does not
   write them again:

    ```bash
    sudo rm /var/lib/meho/first-login-passwords /var/lib/meho/unseal-key
    ```

7. In the console, open the first-start checks:
   `https://meho.example.com/ui/first-start`. The page is described in
   [The first-start checks](first-start-checks.md). With the install's
   own certificate, the `certificate` line is red. That is expected (see
   [The console certificate](#the-console-certificate)).
8. On the server, check the built-in Kubernetes and the hardening:

    ```bash
    sudo meho-host check
    ```

    Every line must be `[ok]`. See [Check the server](#check-the-server).

## Step 5: The certificate and the unseal key

### The console certificate

The install made a certificate for the DNS name. It is signed by the
install's own certificate authority (CA), "MEHO install CA". It is valid
for 825 days, and nothing renews it. From 30 days before the end, the
`console-certificate` line of `meho-host check` is a `[WARN]`. Put a
certificate from your own CA in place before then (see
[Use a certificate from your own CA](#use-a-certificate-from-your-own-ca)).
Your browsers and laptops do not know this CA. So:

- browsers warn at the first visit;
- the `certificate` line of the first-start list is red;
- the `meho` command and the Claude tools on your laptops refuse the
  certificate (see [Tools for your laptop](laptop-tools.md)).

The install writes this CA to
`/var/lib/meho/console-ca.crt`. The CA is not secret. Only root can open
the folder, so read the file with `sudo`:

```bash
sudo cat /var/lib/meho/console-ca.crt
```

Give the file to the computers that use MEHO. [Tools for your
laptop](laptop-tools.md#step-1-trust-the-sites-own-certificate-authority)
says how a computer trusts it. MEHO itself does not trust this CA, so the
`certificate` line of the first-start list stays red.

For production, use a certificate from your own CA.

### Use a certificate from your own CA

`meho-host certificate` puts a certificate from your own CA in place.

1. Get a certificate for the DNS name of the install from your CA. It
   must be made for a TLS server: ask your CA team for the extended key
   usage "TLS Web Server Authentication". You need two files:
    - `chain.pem`: the server certificate first, then every intermediate
      CA certificate, and your CA certificate last;
    - `key.pem`: the private key of the server certificate, without a pass
      phrase.
2. Copy both files to the server, and run:

    ```bash
    sudo meho-host certificate --cert chain.pem --key key.pem
    ```

    The command checks that the key belongs to the certificate, that the
    certificate names the DNS name of the install and is valid now, and
    that the chain ends at your CA. When a check fails, one `[FAIL]` line
    says what is wrong, and nothing changes.

3. When every check passes, the console, the API and the login show the
   new certificate within a minute. The command writes your CA to
   `/var/lib/meho/console-ca.crt`. Its last line is the `console-certificate`
   line of `meho-host check`. With 30 days or less left, the line is a
   `[WARN]`.
4. The command also gives your CA to MEHO, and MEHO restarts. The console is away for about a minute. After that, the
   `certificate` line of the first-start list is green.
5. From v0.50.0, the command also empties the CA in the ConfigMap
   `meho-core-ca`, so it does not hand out the CA of the install's own
   certificate. The next update fills it with your CA when your CA signed
   the server certificate directly. With an intermediate CA it stays
   empty: hand out your CA file yourself.
6. MEHO keeps the key. Delete your copy of `key.pem` from the server.

An update keeps your certificate, and MEHO keeps trusting your CA. To
replace the certificate, for example before it expires, run the command
again with the new files.

### The unseal key

OpenBao, the password safe, locks itself ("seals") at every restart. By
default it opens ("unseals") itself again within seconds, with a copy of
the key that the install keeps on the machine. So a restart of the
machine needs no person. The page
[OpenBao unseal key](openbao-unseal-key.md#what-self-unseal-protects-and-what-it-does-not)
says what this protects and what it does not.

In keyholder mode, OpenBao stays sealed after a restart until a person
unseals it with the key. `meho-host` switches the mode.

To switch to keyholder mode:

```bash
sudo meho-host keyholder on
```

The command asks for the unseal key from your key store. What you type
or paste is not shown. It checks that the key is the right one, deletes
the copy of the key that MEHO keeps on the machine, and restarts OpenBao.
OpenBao is then sealed, and MEHO waits. So you see at once that the
keyholder step works. Unseal OpenBao:

```bash
sudo meho-host unseal
```

From now on, after every restart of the machine, a keyholder runs
`sudo meho-host unseal`. Until then, MEHO waits. When an update restarts
OpenBao, it waits up to 10 minutes for a keyholder (see [Update](#update)).

To go back, so that OpenBao unseals itself again:

```bash
sudo meho-host keyholder off
```

It asks for the key, keeps a copy of it on the machine, and restarts
OpenBao.

Never give the key on the command line, because it would stay in the
shell history. A script gives the key on standard input instead.

## Step 6: Set up MEHO for your team

MEHO now runs, and the admin is its only user. These steps make it
ready for work. Do them in this order.

### Install the meho command on your laptop

Most of the steps below use the `meho` command. On your laptop, follow
Steps 1 to 3 of [Tools for your laptop](laptop-tools.md):

1. Trust the console CA, the file `/var/lib/meho/console-ca.crt` from
   the server (see [The console certificate](#the-console-certificate)).
   Skip this when your own CA signed the certificate and your laptop
   trusts that CA already.
2. Install the `meho` command of the same version as MEHO.
3. Log in as the admin, and check the login:

    ```bash
    meho login https://meho.example.com
    meho status
    ```

    `meho status` shows your tenant and your role.

Every other computer that opens the console needs the CA file too.

### Set the target networks

MEHO accepts a system on a private address only inside the target
networks (see [The target networks](#the-target-networks)). When you
gave `--target-networks` to the install, the `Target networks` line of
its result shows the list, and you skip this step. Otherwise set the
list now, on the server:

```bash
sudo meho-host target-networks 10.20.0.0/16,10.30.0.5:443
```

Use the networks of your own systems. MEHO restarts for this, and the
console is away for about a minute.

### Add your first target

A target is one system that MEHO manages, for example a Linux server or
a Kubernetes cluster. Each target names a product: the first part of the
id of the connector that serves it. For example, the connector
`linux-ssh-1.x` has the product `linux`. `meho connector list` shows the
connectors of your MEHO, and [Connectors](../reference/connectors.md)
describes them. The download holds the public connectors only. The
VMware and VCF connectors come with
[evoila's enterprise pack](../reference/connectors.md#evoilas-enterprise-pack).

Each change below waits for a person's approval, and the admin may
approve their own. Approve it in the web console on the page
**Approvals**, or with `meho approvals approve <approval id>`. The
command opens your browser for a sign-in.

1. Add the target, with your own name, product and address:

    ```bash
    meho targets add <name> --product <product> --host <address>
    ```

    The command prints an approval id. Approve it. Then read where MEHO
    looks for the login of the target:

    ```bash
    meho targets describe <name>
    #   ...
    #   secret_ref:        tenants/<tenant-id>/<name>
    ```

2. Store the login of the target. Make a new file that only you can
   read:

    ```bash
    CREDS="$(mktemp)"
    ```

    Open the file `$CREDS` in an editor, write the login, and save it.
    The password then stays out of your shell history:

    ```json
    {"username": "<user>", "password": "<password>"}
    ```

    Send the file, with the mount `secret` and the `secret_ref` of item 1:

    ```bash
    meho vault kv put secret tenants/<tenant-id>/<name> --data @"$CREDS"
    ```

    The command prints an approval id. Approve it, and MEHO writes the
    login into OpenBao. Then delete the file:

    ```bash
    rm -f "$CREDS"
    ```

3. Check that MEHO reaches the target:

    ```bash
    meho targets probe <name>
    ```

    You should see `reachable: true`.

Most connectors want the fields `username` and `password`. Some want
other fields, and some targets need TLS settings.
[Register targets and secrets](../guides/targets-and-secrets.md) has
the details, and the same steps in the web console.

### Read the first-start list again

Open `https://meho.example.com/ui/first-start`, or run
`meho status --first-start`. The list now also checks that MEHO reaches
your targets. Fix each red line. With the install's own certificate, the
`certificate` line stays red.

### Connect Claude

Follow Steps 4 and 5 of
[Tools for your laptop](laptop-tools.md#step-4-connect-claude-code-or-claude-desktop).
They connect Claude Code or Claude Desktop to MEHO, and you ask MEHO one
read-only question.

### Add more people

The install made one login, the admin. You add more people in the
Keycloak admin console. Keycloak is the login server of MEHO. In the
console you also connect your AD or LDAP directory and put people in
their groups. The install keeps the console closed. Open it only while
you need it.

1. Open the console:

    ```bash
    sudo meho-host keycloak-console on
    ```

    The command prints the address of the console,
    `https://meho.example.com/auth/admin/master/console/#/meho`. It also
    writes the user name and the temporary password of the console admin
    to `/var/lib/meho/console-admin-password`. Only root can read the
    file.

2. Read the login:

    ```bash
    sudo cat /var/lib/meho/console-admin-password
    ```

3. Open the address in a browser and log in with this user name and
   password. The console admin is a user of the realm `master`. A realm is
   one set of users in Keycloak. At the first login, Keycloak asks for a
   new password and sets up a one-time code app. Keep the new password in
   your password safe. The password in the file then no longer works.
4. Pick the realm `meho` and add the people. The steps are in
   [Local users](login/local-users.md), or in
   [AD / LDAP](login/ad-ldap.md) for the people of your directory.
   For a second admin, join the person to the group **MEHO-Admins**. In
   MEHO's own login realm only a platform admin approves a change of
   rights. If this person should do that, also join them to the group
   **MEHO-Platform-Admins**. The rule is in
   [More rules for a change of one login or one group](../guides/approvals-and-break-glass.md#more-rules-for-a-change-of-one-login-or-one-group).
5. The person logs in with `meho login https://meho.example.com`.
   `meho status` then shows their tenant and role.
6. Close the console when you are done:

    ```bash
    sudo meho-host keycloak-console off
    ```

    The command also deletes `/var/lib/meho/console-admin-password`.

While the console is open, `sudo meho-host check` shows a `[WARN]` line
`keycloak-console`. An update keeps the console open or closed, as it
was. The next time, open the console the same way, and log in with the
password and the one-time code you set at the first login.

An install made before MEHO 0.44.0 has no console admin. The command then
opens the console without the file, and says so. Make a console admin
once by hand, as
[Console admin on an older install](keycloak-realm.md#console-admin-on-an-older-install)
says.

Two more changes of the login need more than the console:

- A company login through [Entra ID](login/entra-id.md) or
  [authentik](company-login-authentik.md) uses Helm values. This form
  has no command that changes them. Ask evoila when you need one.
- [Add a tenant](../guides/tenant-bootstrap.md) works through MEHO's own
  Keycloak as a target, with a Keycloak admin login. The install of this
  form registers no such target.

**MEHO is now ready for work.**
[Run your first operations](../guides/first-operations.md) and the
other guides in [Do real work](../guides/index.md) show what comes next.
The rest of this chapter is for later: updates, daily work, the
operating system, security and uninstall.

## Update

A new MEHO version comes as a new download. You run its `install.sh` on
the same machine. There is no other update command.

1. **Take a VM snapshot or a backup of the machine.** When an update
   fails, you go back to it. There is no other way back.
2. Read the [notes of each version](upgrades.md#version-specific-notes)
   that the update crosses. Some name a step for the Linux server, for
   example a command to run after the update.
3. Download and check the new download as in
   [Step 2](#step-2-download-and-check). Copy it to the server and
   unpack it. The update checks the free space as the install does: 80 GB
   free under `/var/lib`. So delete the old download and its folder
   first.
4. Run its install script, without the options of a first install:

    ```bash
    cd meho-linux-<new version>-amd64
    sudo ./install.sh
    ```

    The script finds the install and says which version it updates to.
    Then it asks:
    `Did you take a VM snapshot or a backup of this machine? Type yes to go on:`.
    Only `yes` goes on. For a run with no person at the terminal, add
    `--confirm-backup`.

    In keyholder mode, when the update restarts OpenBao, it waits up to
    10 minutes for the unseal. A keyholder then runs
    `sudo meho-host unseal` in a second SSH session.

5. When the script is done, run `sudo meho-host check`.

The update keeps the answers of the install with the target networks,
the firewall with your SSH range, your certificate, the data, the
passwords and the keys. It does not
write the two first-login files again. It writes the CA file again and,
as the install does, names where to read the first-start list at the end. From v0.50.0, its result also has the `Target networks` line
of the install: the list, or that there is none and the command that sets
it.

**One minor version at a time.** RKE2 moves only one minor version at a
time, for example from v1.37 to v1.38, but not from v1.37 to v1.39. When
you skipped MEHO releases, the script may stop and name the RKE2
version that must come first. Then install the MEHO release with that
RKE2 version first. The file `VERSION` in each unpacked download names
its RKE2 version (`RKE2_VERSION`). `sudo cat /etc/meho/install.json`
shows the installed versions.

The script also refuses a MEHO version that is older than the installed
one, because the database changes of an update cannot be undone.

**Connector packages.** The update installs the MEHO of the new download,
with the connector packages of that download. When your MEHO has
evoila's connector packages, `sudo meho-host check` lists them in the
line `connector-packages`. When the new download does not have one of
them, the script stops before it changes anything. Its `[FAIL]` line
names the packages. Use the download that has them. A new version of the
same package is a normal update. To update without the packages, run the
script again with `--confirm-connector-removal`. Their connectors then
show `no-package`, and their operations are hidden until the packages
are installed again. The result of such an update names the removed
packages. The first update of an install made before v0.50.0 cannot
check the packages, because its install record does not list them. It
says so in a `[note]` line.

When a step fails, the script stops with one `[FAIL]` line. The install
record still names the old version. So you can fix the problem and run
the update again, or go back to the snapshot.

## Daily work

All commands run as root on the server.

While `install.sh` runs, for example during an update, a `meho-host`
command that changes the machine stops with a `[FAIL]` line and changes
nothing. Run it again when `install.sh` is done. `unseal` is the
exception: in keyholder mode, a keyholder runs it during an update.
`check` and `support-bundle` only read, so they always run.

### Check the server

```bash
sudo meho-host check
```

The command prints a red/green list:

| Line | What it checks |
|---|---|
| `node` | The built-in Kubernetes is ready. |
| `pods` | Every part of MEHO and of the built-in Kubernetes runs. |
| `disk` | The free space in `/var/lib/rancher` and `/var/lib/meho`. A warning below 20 %, red below 15 %: the built-in Kubernetes starts to stop pods when less than 15 % is free. |
| `certificates` | The internal certificates of the built-in Kubernetes. A warning when one has less than 30 days left, red when one has expired. |
| `firewall` | The MEHO host firewall is loaded, and it is loaded again at every start of the machine. |
| `cis-profile` | The CIS hardening profile of RKE2 is on. |
| `console-certificate` | The certificate of the console is valid, names the DNS name, and has more than 30 days left. |
| `connector-packages` | Only information, never red: evoila's connector packages in this MEHO, or `none`. |
| `keycloak-console` | A warning while the Keycloak admin console is open. Close it with `sudo meho-host keycloak-console off` (see [Add more people](#add-more-people)). |

Each line is `[ok]`, `[WARN]` or `[FAIL]`. A line that is not ok says
what to do. The exit code is 0 when every line is ok or a warning, and 1
when a line is red. So your monitoring can run the check. `--json`
prints the same list as JSON.

`sudo meho doctor` on the server shows the same lines, after its own
checks. See
[Troubleshooting](../clients/troubleshooting.md#start-with-meho-doctor).

### Change the SSH range

```bash
sudo meho-host admin-network 192.0.2.0/24
```

The command changes only the SSH rule of the MEHO firewall. It takes one
IPv4 range or one address. `none` closes SSH from every address, so only
the console of the machine works. Over SSH, the command asks first when
the new range does not hold your own address.

### Change the target networks

```bash
sudo meho-host target-networks 10.20.0.0/16,10.30.0.5:443
```

The command sets the networks of the systems that MEHO manages, with the
rule of [The target networks](#the-target-networks). It replaces the
whole list, so give every network again. `none` empties the list: MEHO
then accepts no system on a private address. When an entry is wrong,
nothing changes.

MEHO restarts for this: the console is away for about a minute. A target
that MEHO refused before can be added after the restart. An update keeps
the list. `sudo cat /etc/meho/install.json` shows it (`target_networks`).

The command does not run while `install.sh` runs, for example during an
update. It then stops with a `[FAIL]` line and changes nothing. Run it
again when the update is done.

### A person lost the one-time code app

Use this only in an emergency: when a person of a local account (the
first admin) lost the phone with the one-time code
app and also the recovery codes, so they cannot log in any more.

```bash
sudo meho-host reset-second-factor <user>
```

`<user>` is the person's user name in MEHO's login server, Keycloak (its
realm `meho` holds the local users of MEHO). The command runs on the
server, so it also helps when the person is the only admin. The command:

- removes the person's one-time code and recovery codes;
- makes the next login of the person ask for a new password and a new
  one-time code app, and then show twelve new recovery codes;
- writes one row into the MEHO audit for each tenant of the person. It
  names your Linux user (the one behind `sudo`), this server, the person's
  user name and the time. An admin of each of these tenants finds it with
  `meho audit query --op-id meho-host.reset-second-factor`, on a computer
  with the `meho` command, after `meho login`.

It prints what it removed. An unknown user name changes nothing, and the
command ends with exit code 1. Run as another user than root, it changes
nothing and ends with exit code 2. When the command cannot write the
audit row, it does not report success. When Keycloak does not answer a
change in time, the change may still have happened: the command says so,
writes the audit row with it, and ends with exit code 1. Run it again; a
second run is safe.

The person then logs in with their password and sets a new one. Only
when the person also forgot the password, give them a new temporary
password in a safe way, for example in the Keycloak admin console (see
[Local users](login/local-users.md)). The command does not apply to people
who log in through your company login: their second factor belongs to the
company login.

### Get help from support

```bash
sudo meho-host support-bundle
```

The command writes one file to `/var/lib/meho/support/` and prints its
path, for example:

```text
/var/lib/meho/support/meho-support-meho.example.com-20261127T002212Z.tar.gz
Send it to evoila support, then delete it: it holds the logs and the state of this machine.
```

The name holds the host name of the machine and the time in UTC. Only
root can read the file. It holds:

- the check list;
- the logs of MEHO and of its web entry point (Traefik);
- the state of the built-in Kubernetes;
- the log of RKE2 of the last 24 hours;
- facts about the operating system.

**Check the file before you send it.** The command removes the
passwords and keys that the install made, and the value of each setting
whose name has PASSWORD, TOKEN, SECRET or KEY in it. It cannot find
every secret in the logs. For example, it keeps a login token after
`Authorization: Bearer`, and a password inside an address such as
`https://<user>:<password>@<host>`.

So unpack the file and search it. Put the path that the command printed
into `bundle`, in the same shell session as the commands after it:

```bash
bundle=/var/lib/meho/support/meho-support-meho.example.com-20261127T002212Z.tar.gz
sudo install -d -m 0700 /root/support-check
sudo tar -xzf "$bundle" -C /root/support-check
sudo grep -r -n -i -E 'authorization:|bearer |://[^/@ ]+:[^/@ ]+@|--password' /root/support-check
```

The search shows the usual places where a secret can stay. It does not
find every secret. When it finds nothing, it prints nothing and ends with
exit code 1. Read each line it shows. When a line holds a secret,
replace the secret in that file, for example with `[removed]`. Then
pack the folder again and send the new file to evoila support:

```bash
sudo tar -czf /root/meho-support-checked.tar.gz -C /root/support-check .
```

When support has the file, delete the bundle, the folder and the new
file:

```bash
sudo rm -r "$bundle" /root/support-check /root/meho-support-checked.tar.gz
```

## Who keeps the operating system up to date

You do. The machine and its Linux are yours, with your patch cycle and
your tools. For example: Ubuntu's unattended upgrades, Red Hat
Satellite, or updates by hand. The download holds no operating system
packages. A server with no internet gets its updates from your own
package mirror.

While MEHO is on the machine:

- Install operating system updates as usual. A restart is fine: RKE2
  and MEHO start again by themselves, and OpenBao unseals itself. In
  keyholder mode, a keyholder runs `sudo meho-host unseal` after each
  restart (see [The unseal key](#the-unseal-key)).
- Do not change or delete `/var/lib/rancher`, `/etc/rancher`,
  `/var/lib/meho` or `/etc/meho`. They hold the built-in Kubernetes, the
  data of MEHO, its settings and the firewall file. There are three
  exceptions, each described in this chapter: your own rules in
  `/etc/meho/firewall.nft`, the two first-login files, and the support
  bundles in `/var/lib/meho/support/`.
- Do not replace the MEHO firewall, and do not turn on firewalld or ufw
  again. Add your own rules to the MEHO firewall file instead (see
  [The firewall file](#the-firewall-file)).
- Do not install Docker, another container runtime or another
  Kubernetes on the machine.

## Security

### Closed by default

From another machine, only these ports answer:

| Port | From where |
|---|---|
| TCP 443 | Every address: the console, the API and the login. |
| TCP 80 | Every address. It only redirects to 443. |
| TCP 22 (SSH) and ping | Only the admin network. |
| Everything else | Nothing. The MEHO firewall drops it. |

The ports of the built-in Kubernetes are closed from outside too. A port
scan from another machine shows only the ports above. Ports 80 and 443
answer every address, so the firewall does not keep MEHO off the
internet: the place of the machine in your network does (see
[Step 1](#step-1-check-what-the-machine-needs)). The traffic that
leaves the machine is not filtered, because the operating system and its
other software are yours.

### What MEHO connects to

MEHO connects to the systems it manages, and to the services that you
set up for it yourself, for example an AI service (see
[What leaves your network](../deployment-shapes.md#what-leaves-your-network)).
The network rule of MEHO lets it connect to every address outside the
built-in Kubernetes, on every port.

MEHO also checks each system before it connects to it. It accepts a
system on a private address only inside the target networks (see
[The target networks](#the-target-networks)). Most systems of a data
center have private addresses, so name their networks at the install or
with `sudo meho-host target-networks`.

Two things stay closed to MEHO:

- the other parts of the built-in Kubernetes. There MEHO reaches only its
  own parts, such as its database and its password safe, and DNS;
- the ports of this machine itself, except the console on port 443.

To limit where MEHO may connect, name narrow target networks, and use a
firewall in your network.

### The firewall file

The rules are in one file, `/etc/meho/firewall.nft`, with comments for
your security team. The file is for nftables, the firewall of the Linux
kernel. The install needs the package nftables (the command `nft`), and
it stops when the command is missing. It holds only its own table, `inet meho`, and leaves the rules
of other tables in place.

The service `meho-firewall.service` loads the file at every start of the
machine, before the network and before RKE2. RKE2 does not start while
the rules are missing.

To let more traffic in, add your own accept rules to the chain
`prerouting`, before its last rule (`counter`). For example, this rule
lets a monitoring server on `192.0.2.10` reach port 9100 of the machine:

```text
fib daddr type local ip saddr 192.0.2.10 tcp dport 9100 accept
```

An update and `meho-host admin-network` keep your own rules. Check the
file and load it again:

```bash
sudo nft -c -f /etc/meho/firewall.nft
sudo systemctl reload meho-firewall.service
```

The first command only checks the file. It changes nothing. Never add
`flush ruleset` to the file: the built-in Kubernetes keeps its own rules
in other tables, and that command deletes them.

### CIS hardening

The built-in Kubernetes runs with RKE2's CIS profile from the first
install. CIS, the Center for Internet Security, writes the hardening
checklists that security teams check against. The profile follows the
CIS Kubernetes Benchmark. With it:

- the strictest built-in pod rule of Kubernetes ("restricted") applies
  in every namespace, the namespace of MEHO too;
- the install creates the `etcd` user and group when they are missing,
  and sets the kernel settings of RKE2 in
  `/etc/sysctl.d/60-rke2-cis.conf`.

MEHO adds one exception: the namespace `local-path-storage`. Its storage
helper keeps the data of MEHO in folders of the machine
(`/var/lib/meho/volumes`), and the strictest rule refuses access to
folders of the machine. The exceptions of RKE2 itself stay as they are:
`kube-system`, `compliance-operator-system` and `tigera-operator`.

The profile hardens the built-in Kubernetes, not the operating system.
`meho-host check` shows whether the firewall and the profile are on.

### Files with secrets

- Only root can read `/var/lib/meho/first-login-passwords` and
  `/var/lib/meho/unseal-key`. Delete both after the first login
  ([Step 4](#step-4-first-login)).
- Only root can read `/var/lib/meho/console-admin-password`, the login
  of the console admin. `sudo meho-host keycloak-console on` writes it,
  and `sudo meho-host keycloak-console off` deletes it
  ([Add more people](#add-more-people)).
- Only root can open the folders `/etc/meho` and `/var/lib/meho`.
- `/var/lib/meho/console-ca.crt` holds only the CA certificate of the
  console. It is not secret.
- The support bundle can still hold secrets from the logs. Check it
  before you send it (see [Get help from support](#get-help-from-support)).

## Uninstall

```bash
sudo meho-host uninstall
```

The command removes MEHO and the built-in Kubernetes from the machine,
with all their data. It asks twice, and only `yes` goes on. Take a
backup first if you need the data.

It also removes the kernel settings file of RKE2, and the `etcd` user and
group when the install created them. A restart of the machine brings
back the kernel values of the operating system.

It also removes the route that the pod network of RKE2 leaves on the
machine. So you can run `install.sh` again right away, without a restart.

The MEHO firewall stays on, so the machine is never without a firewall.
The last lines of the command name the command that removes it. Turn on
your own firewall first, then remove the MEHO firewall.
