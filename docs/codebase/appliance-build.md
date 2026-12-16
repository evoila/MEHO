# Appliance build: `deploy/appliance/build.sh` (#4811)

## Overview

Install form 1 ships MEHO as a VMware appliance, `meho-appliance-<version>.ova`.
The appliance is a Linux machine where the form-2 install
([linux-server-install.md](linux-server-install.md)) already ran, then
cleaned of everything that must differ between appliances, and exported.
The design is the internal design note `form-1-appliance.md`: section 1 (the
steps), section 5 (the size: 4 processors, 16 GB, a 120 GB thin disk) and
section 6 (hardware version 20).

`deploy/appliance/build.sh <version> <out-dir>` runs the steps against the
lab's vSphere 8 cluster with `govc`. `.github/workflows/appliance-build.yml`
runs it on the lab runner and keeps the OVA and `SHA256SUMS-ova` as
workflow artifacts, and the OS update packages as an artifact of their
own (`meho-appliance-os-debs`). Its `publish` job signs and uploads them (below).

The clean step is the security-relevant part. A file missed there would be
copied from one OVA into every appliance: the same RKE2 keys, the same SSH
host keys, the same passwords. So `clean.sh` follows a fixed list, checks
itself before the power-off, and the unit tests pin what it deletes and
what it keeps.

## Key files

| File | What it holds |
| --- | --- |
| `deploy/appliance/build.sh` | Options, settings, the five steps, `--from-step`. |
| `deploy/appliance/clean.sh` | Runs on the build VM as root, outside any SSH session: the deletions, the check (`--check` runs only that), the power-off. |
| `deploy/appliance/os-packages.sh` | Makes `meho-appliance-<version>-os-packages.tar`, a flat apt repository with a signed `InRelease`. A release run (`MEHO_RELEASE=1`) reads the key only from `MEHO_OS_PACKAGES_SIGNING_KEY`, and refuses an empty key, a key whose user id holds `TEST KEY`, and a key whose fingerprint is not `MEHO_OS_PACKAGES_KEY_FINGERPRINT`. Each `.deb` file is named `<package>_<version>_<architecture>.deb` without the epoch, the names `install.sh --os-packages` accepts. It adds the package `meho-os-packages-keyring` (made by `os-packages-keyring.sh` from `os-packages-key.asc` or `MEHO_OS_PACKAGES_PUBLIC_KEY_FILE`) and stops when that keyring does not hold the signing key, or when the deb folder already has such a package. |
| `deploy/appliance/cis/os-debs.sh` | Runs on the build VM, inside the hardening: downloads every installed OS package, in its installed version, as a `.deb` file. See "The OS update packages" below. |
| `deploy/appliance/os-packages-keyring.sh` | Checks the armored public key file (one key, or two during a key change; no secret part; one key with `MEHO_OS_PACKAGES_KEY_FINGERPRINT` when that is set; in a release no `TEST KEY` and no expiry date) and makes `meho-os-packages.gpg` and the package `meho-os-packages-keyring_<version>_all.deb`. The package installs only `/etc/apt/keyrings/meho-os-packages.gpg` (root, 0644), not as a configuration file, because `install.sh` upgrades with `--force-confold`. Its version is the MEHO version with `~` for the first `-`, so a pre-release sorts first. `build.sh` and `os-packages.sh` both call it. |
| `deploy/appliance/os-packages-key.asc` | evoila's public key for the OS-package file, armored; during a key change also the next key. Step 3 puts it into the OVA, and every OS-package file brings it as the package `meho-os-packages-keyring`. ed25519, sign only, no expiry date, fingerprint `9890C588F75999F409F9F0417177C597B4C114E5` ([RELEASING.md](../RELEASING.md), "The public key in the OVA"). |
| `deploy/appliance/upload-release.sh` | Copies the OVA, the OS-package file, `SHA256SUMS` and its cosign bundle to `gs://<bucket>/<version>/`. With a third argument `enterprise` it copies `meho-appliance-enterprise-<version>.ova`, `meho-linux-<version>-amd64.tar` (the Linux server download that OVA was built from), `SHA256SUMS` and its bundle instead: the appliance with evoila's connectors, built in a private repository into a private bucket. Never creates a bucket, never overwrites. Stops when `SHA256SUMS` does not list a file it uploads, lists a file it does not upload, or has a line that is not `<checksum>  <file>` (a name is the whole rest of its line), when a second run finds `SHA256SUMS` in the folder but not each of its files, on a missing bucket and on any `gcloud` error other than "no such file". Tested against a stand-in `gcloud` (`tests/test_release_files.py`). |
| `deploy/appliance/rewrite-ovf.sh` | Replaces the product section of an exported `.ovf` and declares the OVF transports. `awk` does the rewrite. |
| `deploy/appliance/product-section.xml` | The wizard fields of the form-1 design, section 2, with `@VERSION@`. |
| `deploy/appliance/firststart/` | The first-start service and the console banner that step 3 puts into the OVA ([appliance-firststart.md](appliance-firststart.md)). |
| `deploy/appliance/cis/` | The OS hardening to CIS Ubuntu 24.04 Level 1 - Server that step 3 runs, its tailoring and its two lists ([appliance-cis.md](appliance-cis.md)). |
| `deploy/appliance/tests/` | `test_clean.py` with `clean_harness.py` (a fake build VM), `test_rewrite_ovf.py`, `test_build.py` (`build.sh` against a stub `govc`), `test_os_packages_key.py` (the public key of the OS-package file), `test_release_files.py` (the OS-package file, the keyring package, a key change, the upload), and the Ubuntu cloud image's own `.ovf` as the fixture. First start has its own tests; see [appliance-firststart.md](appliance-firststart.md). |
| `.github/workflows/appliance-build.yml` | The build on the lab runner, the release test, then signing and upload on a GitHub-hosted runner. |
| `.github/workflows/release-test-appliance.yml` and `deploy/appliance/tests/release/` | The release test (#4816): two fresh imports of the OVA on the lab cluster, checked as an admin checks them. See "The release test" below. |
| `.github/workflows/linux-server-test.yml` | shellcheck and the unit tests, on every pull request that touches `deploy/appliance/`. |

The scripts have the shape of `install.sh`: `set -Eeuo pipefail`, an ERR
trap that prints one `[FAIL]` line, `fail` and `usage_error`, and the exit
codes 0, 1 and 2. `clean.sh` reads and writes below `MEHO_TEST_ROOT` when
the tests set it, as `install.sh` does.

## Control flow

### `build.sh`, the five steps

1. **The base image.** The Ubuntu 24.04 cloud image OVA of one pinned
   serial, downloaded once into a cache folder and checked against the
   pinned sha256. `govc import.ova` deploys it with an options file that
   fills the image's own properties: `hostname`, `public-keys` and
   `user-data` (base64). The user-data makes only the build user
   `meho-build` with the build key and sudo (no `default` in the `users`
   list, so cloud-init makes no `ubuntu` user), sets a static address so
   the lab's DNS record for the placeholder name fits, and removes the
   image's DHCP file. Then `govc vm.change` sets 4 processors and 16 GB,
   `govc vm.disk.change` grows the one disk to 120 GB before the first
   power-on (cloud-init's growpart then grows the root file system),
   `govc vm.upgrade` sets hardware version 20 (the image ships `vmx-10`,
   and the in-guest trim of the clean step reaches the thin disk only from
   virtual hardware 13 on), and the VM starts. The build waits until SSH answers.
2. **The package updates and the form-2 install.** First every package
   update of the build day (`update_os`, #5778): `apt-get update
   --error-on=any`, then `apt-get upgrade --with-new-pkgs` with the same
   options as step 1 of `cis/harden.sh`. Then the VM restarts, and the
   build waits until SSH answers from the new boot (a new
   `/proc/sys/kernel/random/boot_id`) and the clock is synchronised
   (`timedatectl`, up to 2 minutes): the form-2 install checks the clock
   first, and a fast runner gets there before the time sync. So the install, the hardening and
   its scan run on the newest kernel. Only this step may restart the VM:
   from step 3 on, a restart would run first start, and after the
   hardening SSH no longer lets the build user in. Then the download goes
   to the VM with `scp`, and
   `sudo ./install.sh --hostname <placeholder>` runs. No `--admin-network`,
   so the host firewall lets in SSH only from the build's own address,
   which the clean step removes. Every build also proves the form-2
   install.
3. **The appliance pieces** under `/opt/meho/appliance`: a copy of the
   unpacked download without `rke2/` and `images/` (those files are already
   where RKE2 reads them), so `install.sh --from-disk` can run from
   `/opt/meho/appliance/download` at first start; and
   `/etc/cloud/cloud-init.disabled`, so cloud-init never runs on the
   appliance; and the first-start service and the console banner
   (`firststart/`, [appliance-firststart.md](appliance-firststart.md)):
   the scripts under `/opt/meho/appliance/firststart/`, the two units
   under `/etc/systemd/system/`, both enabled. `banner.sh` gets the git
   commit of this checkout as `DOCS_REF`, for its link to the boot-menu
   steps (`main` when the checkout has no git). They run at the customer's
   first boot; the build VM does not boot again. Then evoila's public key
   for the OS-package file (`install_os_packages_key`), which
   `install.sh --os-packages` needs: `dpkg -i` installs the package
   `meho-os-packages-keyring`, which puts the binary keyring at
   `/etc/apt/keyrings/meho-os-packages.gpg`, owned by `root:root` with
   mode 0644 (apt reads it as the user `_apt`). The build reads back that
   the package is installed, and owner, mode and sha256 of the keyring,
   and stops when they differ. The clean's check (step 4) reads it once
   more, right before the power-off and the export: `build.sh` passes the
   sha256 as `--os-packages-key-sha256`. As an installed package it is upgraded by
   the newer keyring package of a later OS-package file, which is how an
   installed appliance gets a new key ([RELEASING.md](../RELEASING.md),
   "Change the key"). The package comes from `os-packages-key.asc` (or
   `MEHO_OS_PACKAGES_PUBLIC_KEY_FILE` for a build by hand).
   `prepare_os_packages_key` makes it with `os-packages-keyring.sh` before
   step 1, so a bad key stops the build before the build VM exists: one
   or two public keys, no secret part, one with the fingerprint of
   `MEHO_OS_PACKAGES_KEY_FINGERPRINT` when that is set. A release build
   (`MEHO_RELEASE=1`) also needs the file and the fingerprint and refuses
   a user id with `TEST KEY`, the rules of `os-packages.sh`, and a key
   with an expiry date (field 7 of the `pub` line): an appliance that
   skips updates for a long time keeps its old keys. Without the file any
   other build goes on without the
   key and prints a `[note]` line. Then the OS hardening
   (`harden_os`, [appliance-cis.md](appliance-cis.md)): `build.sh`
   downloads the CIS content of ComplianceAsCode (pinned with its sha512,
   kept in the cache next to the base image), copies `cis/` and the data
   stream to the build VM and runs `cis/harden.sh` as root. It installs
   packages from the Ubuntu archive, runs the CIS fixes, sets the design's
   settings, sets the firewall to block by default, and scans. The scan's
   result list comes back as `meho-appliance-<version>-cis.txt` in the
   out-dir. It comes back also when `harden.sh` stops after its scan, for
   example on a failing rule that is in neither list; then the build
   stops. Before the run, `build.sh` deletes the list of an earlier run on
   the build VM. Last, `collect_os_debs` brings the OS packages that the
   hardening downloaded to the folder of `--os-debs` (default: `os-debs/`
   in the out-dir; "The OS update packages" below).
4. **Clean for copying.** `clean.sh` goes to `/run/meho-clean.sh` (a RAM
   disk, so it is not in the OVA) and starts with
   `systemd-run --unit=meho-clean --collect -p TTYPath=/dev/tty1 -p StandardOutput=tty /bin/bash /run/meho-clean.sh`
   (Ubuntu mounts `/run` with `noexec`, so `bash` reads the script),
   outside the SSH session, because it deletes the build user and closes
   SSH. build.sh passes the build user and the build's host name. Its
   lines go to the VM's screen (tty1), which the vCenter console shows. Not
   `journal+console`: the cloud image's system console is its serial port,
   so those lines would go nowhere. The build reads the VM's power state
   (`govc object.collect`) until it is off. When it is still on after 20
   minutes, the script stopped or its check found something, and the build
   fails with the advice to read the console. `--from-step 4` works only
   when `clean.sh` stopped in its step 1, while RKE2 still runs; after a
   later failure the VM is destroyed and the build starts again.
5. **Export.** `govc vm.upgrade -version 20` (already set in step 1; the
   call accepts a VM at that version), then `govc export.ovf`. The
   build checks that the descriptor says `vmx-20`. `rewrite-ovf.sh` puts
   our product section in and declares the transports. The manifest
   (`SHA256(file)= hash`, one line per file) is written again, and
   `tar --format=ustar` packs the descriptor first, then the manifest, then
   the disk: that is an OVA. `SHA256SUMS` goes next to it, and the build
   VM is destroyed. On a failure the VM stays, and `--from-step` goes on
   from the failed step. `--from-step 2` works only when `install.sh`
   stopped before it started RKE2 (its step 3): after a later failure,
   `install.sh` (v0.39.0 and later) finds a partly installed machine and
   changes nothing, so the VM is destroyed and the build starts again.

### The OS update packages

The update of an appliance installs OS packages only from the OS-package
file of the release (`install.sh --os-packages`, `apt-get upgrade
--with-new-pkgs` with that file as the only source). So the build keeps
one `.deb` file for every OS package in the OVA, in the version the OVA
has. An appliance of any earlier release then reaches the package
versions of the new OVA, also when it came from an older base image.

1. `build.sh` runs `harden.sh` with `--os-debs /var/lib/meho-os-debs`.
   Right before the firewall of the appliance blocks the way out
   (hardening step 5), `harden.sh` runs `cis/os-debs.sh`. The package set
   is final then: the fixes of step 3 were the last to install packages.
2. `os-debs.sh` lists the installed packages with `dpkg-query` (state
   `ii`, and `hi` for a package on hold) and asks `apt-cache madison`
   which versions the apt sources offer. It downloads each installed
   version that a source offers with one `apt-get download`, so apt checks
   every file against the signed package lists of the Ubuntu archive. It
   stops when no package is offered, when the download fails, and when a
   file is missing after it.
3. Only root writes the folder of the download, because the release signs
   these files. Before the download, `os-debs.sh` checks the whole path to
   it (`closed_path` in `cis/closed-path.sh`): every folder from the root
   of the machine down to the folder that holds it belongs to root, and
   the group and others cannot write it. So no other user can write,
   rename or replace a part of the path. A folder like `/tmp` or
   `/var/tmp` is refused. The check walks the path one name at a time and
   follows each link, so it checks the real folders; a link must belong to
   root too. A path that is not safe stops the script with a `[FAIL]` line
   that names the folder. Then the script makes the folder new for each
   run, with mode 0700. A folder of an earlier run goes first when it
   holds nothing but `.deb` files; with any other content, and for a link
   in its place, the script stops. apt downloads as root
   (`-o APT::Sandbox::User=root`): its own user `_apt` could not write the
   folder. At the end the folder has mode 0755 and the files 0644, so the
   build user can read them.
4. A package whose installed version no source offers is left out, and a
   `[note]` line names it: `meho-os-packages-keyring` (installed from a
   file; `os-packages.sh` adds it itself) and a package the archive no
   longer has in this version, like the kernel of the base image after a
   newer kernel came. An older appliance needs neither.
5. `build.sh` makes the folder of `--os-debs` (default:
   `<out-dir>/os-debs`) ready before step 1 (`prepare_os_debs_dir`), so a
   folder that is not safe stops the build before the build VM exists.
   The same `closed_path` checks the whole path: every folder from the
   root down to the folder belongs to the user of the build or to root,
   and the group and others cannot write it. A folder with the sticky bit,
   like `/tmp`, passes: there only the owner renames or removes what is in
   it, and each part of the path belongs to the user of the build or to
   root. A folder in a shared folder without the sticky bit is refused,
   also when the shared folder is higher up or behind a link. When the
   folder is missing, the build makes it with `mkdir -m 0700` without
   `-p`, which fails when the name exists, also as a link. The mode is
   part of the call, so the new folder is for its owner alone from the
   first moment, also when a default access rule (ACL) of the parent
   gives rights to new folders. When the name exists, one `stat` of the
   name itself, with no link followed, gives its kind and its owner: it
   must be a real folder of the user of the build. So no link can come
   between two checks. On both ways the folder has no write right for
   the group and others when `prepare_os_debs_dir` returns
   (`chmod go-w`). No file goes here: the `.deb` files of an earlier build
   stay until step 3 brings the new ones. The build works with the real
   path from then on, and it makes its own folders and files without
   write rights for the group and others (`umask 022`).
6. `collect_os_debs` in `build.sh` first removes the `.deb` files of an
   earlier build from the folder of `--os-debs`; every other file stays.
   It does this only here, in step 3, right before the new files come,
   and not before step 1. So a start that stops earlier keeps them: when
   step 3 was done and the clean stopped, a start with the default
   command stops because the build VM exists, and `--from-step 4` then
   still finds the packages on the runner. Then it copies the folder of
   the build VM with `scp -r` into a folder that this run makes with
   `mktemp -d` (`.from-build-vm.XXXXXX`) inside the folder of
   `--os-debs`, so the copy is never in a place that another user can
   change, and no folder of the user is in its way. There it
   compares the sha256 of every file with the build VM. Then it moves
   the `.deb` files to the folder of `--os-debs` and removes the folder
   that it made. Only after that it deletes the folder on the build VM
   (so it is not in the OVA). A build that stops between the two leaves
   the folder on the build VM, and the check of `clean.sh` stops the
   export. `collect_os_debs` stops the build, before the clean,
   when the copy fails, when there is no package, and when a checksum
   differs; nothing of the copy stays on the runner then. The firewall is closed by then, so step 3 cannot run again on
   this build VM: the `[FAIL]` line says to destroy the VM and build
   again from step 1.
7. The path check of point 5 takes a folder only when no other user
   can change a folder of the path to it. So the build job of the
   workflow gives the build a folder that meets this rule:
   - Its first step closes the home folder of the runner user for other
     users (`chmod go-w "${HOME}"`). It is the first step, so every file
     that the job puts below the home folder is made after that.
   - A later step makes a new folder below the home folder with
     `mktemp -d` and puts its path into the environment of the job
     (`MEHO_OS_DEBS_WORK`).
   - The build runs with
     `build.sh --os-debs "${MEHO_OS_DEBS_WORK}/os-debs"`, and the upload
     step keeps the `.deb` files of that folder as the artifact
     `meho-appliance-os-debs`. Both read the folder from the same value.
   - The last step of the job removes the folder that the job made, also
     after a failed step.

   A release run downloads the artifact, and `os-packages.sh` makes the
   signed OS-package file from it. The job of the appliance tests
   (`linux-server-test.yml`) closes the home folder too, before the
   tests, and one test makes its folder the way the build job does.

The folder on the build VM is under `/var/lib`: only root can change `/`,
`/var` and `/var/lib`, and it is on the disk. `/tmp` and `/run` are RAM
disks, and the packages would take their memory.

The packages are never in the OVA. `build.sh` removes the folder on the
build VM when the packages are in the folder of `--os-debs`. When step 3
stopped before that and someone goes
on with `--from-step 4`, the check of `clean.sh` finds
`/var/lib/meho-os-debs`, prints a `[LEFT]` line and stops without the
power-off, so there is no export. `clean.sh` does not remove the folder:
that build has no OS packages for the release, and its `[FAIL]` line says
to destroy the VM and build again from step 1.

### `clean.sh`, in order

1. **The Secrets of the core.** `kubectl delete secret -l meho.evoila.com/managed-by=core-bootstrap`
   in namespace `meho`, with RKE2's own kubectl and kubeconfig, then any
   `meho-core-*` Secret that is still there, by name. When one is still
   there after that, or when kubectl cannot list the Secrets at all, the
   script stops before it removes anything from the machine, so the VM is
   still reachable to find out why.
2. **RKE2, its pods and its own state.** `systemctl disable --now rke2-server`,
   so the customer's first boot does not start RKE2 with the build's
   placeholder name; first start turns it on again. A disable alone does
   not last: the clean resets the machine-id, systemd treats the next boot
   as a first boot and enables every unit without a preset rule. So the
   clean writes `/etc/systemd/system-preset/10-meho-appliance.preset` with
   `disable` rules for `rke2-server` and `rke2-agent`. A preset rule stops
   only the automatic enable; first start's `systemctl enable --now
   rke2-server` still works. The service stops only
   `rke2`, kubelet and containerd (`KillMode=process`); the pods keep
   running. So `/usr/local/bin/rke2-killall.sh` (RKE2's tarball installer
   puts it there) stops them and unmounts their volumes. Then `server/db`,
   `server/tls`, `server/cred`, `server/token`, `server/agent-token` and
   `server/node-token`; everything under `agent/` except `agent/images/`;
   the node password `/etc/rancher/node/password`; the kubeconfig
   `/etc/rancher/rke2/rke2.yaml`; all of `/var/lib/kubelet` (the pods'
   folders, with the on-disk `emptyDir` volumes of the core's Jobs), as
   RKE2's own uninstall script does; and, also as that script does,
   `/etc/cni` (Canal's settings, with the node's host name and a login
   token of the cluster) and `/var/lib/cni` (its address state). Canal
   writes them again at every start. Also as that script does,
   `/var/log/pods` and `/var/log/containers`: a static pod's name ends with
   the node name, the build's host name, and kubelet names the pod's log
   folder and link after the pod. kubelet makes them again at first
   start. **Kept:** `server/manifests/` (the
   storage manifest of the form-2 install), `agent/images/` (the image
   archives), `/etc/rancher/rke2/config.yaml` and the pod security file
   `/etc/rancher/rke2/meho-pss.yaml` of the CIS profile. RKE2 makes new
   certificate authorities, a new Secrets key and a new token at first
   start, and imports the archives again.
3. **MEHO's data**, now that no pod writes to it. Everything under
   `/var/lib/meho/`: the data volumes (PostgreSQL, OpenBao with its init,
   Valkey), the two one-time files, support bundles. The folder itself
   stays. Also the install's answers under `/etc/meho/`:
   `values-place.yaml` holds the first tenant id, which `install.sh` reuses
   when the file exists, and `install.json` holds the build VM's address.
   First start runs `install.sh`, which writes both again with a new
   tenant id.
4. **The machine.** The build user's sessions end (`loginctl`, `pkill`,
   then a wait of up to 30 seconds until no process of the user is left,
   because `userdel` refuses a user with a running process); `userdel -r`
   removes the user, its home and its key; the copy of the
   key that cloud-init writes into `/root/.ssh/authorized_keys` (with a
   "please log in as" command, because of `disable_root`), cloud-init's sudo
   rule and the build's network file `/etc/netplan/60-meho-build.yaml` go.
   `cloud-init clean --logs --machine-id` removes cloud-init's state and
   logs and writes `uninitialized` to `/etc/machine-id`. The SSH host keys
   under `/etc/ssh/ssh_host_*` go; first start makes new ones. The
   build's host name has a DNS record in the build network, so it must not
   ship: `/etc/hostname` becomes `meho-appliance`, and the name in
   `/etc/rancher/rke2/config.yaml` (its `tls-san`) is replaced with the
   same. First start sets the customer's name, and its
   `install.sh --from-disk` writes RKE2's settings again.
   `meho-host admin-network none` closes SSH for every address
   ([linux-server-meho-host.md](linux-server-meho-host.md)); the script
   runs in no SSH session, so the command does not ask. The journal is
   rotated and emptied, every file under `/var/log` except the journal
   files (journald has them open) is truncated, root's shell history goes,
   and `fstrim -av` lets the disk export small.
5. **The check**, also `clean.sh --check` on any machine. One `[LEFT]` line
   per finding, then one `[FAIL]` line with the count; the VM is not
   powered off, so the console shows the list. It looks for: a
   `meho-core-*` Secret (when `server/db` is gone there can be none; when
   it exists, kubectl must answer and list none); a running
   `containerd-shim` (a pod that still runs); a file under `/var/lib/meho/`;
   each RKE2 path of step 2; anything under `agent/` but `images/`; the
   node password; the kubeconfig; `/var/lib/kubelet`; `/etc/cni` and
   `/var/lib/cni`; `/var/log/pods` and `/var/log/containers`; the two
   files under
   `/etc/meho/`; root's `authorized_keys`; the build's network file and
   sudo rule; `rke2-server` enabled; an SSH host key; the build user
   and its home; a machine-id other than `uninitialized`; an
   `/etc/hostname` other than `meho-appliance`; the build's host name in
   any file under `/etc`; the folder `/var/lib/meho-os-debs` with the OS
   packages of the build ("The OS update packages" above). It also checks
   that what must stay is there: `agent/images/`, `server/manifests/`,
   `config.yaml`, `meho-pss.yaml`, the preset file,
   `/opt/meho/appliance/download/install.sh`,
   `/etc/cloud/cloud-init.disabled`, the two first-start scripts and their
   two unit files, and the links that enable the units. With
   `--os-packages-key-sha256 <sum>` (which `build.sh` passes when the OVA
   gets the key) it also needs `/etc/apt/keyrings/meho-os-packages.gpg`,
   owned by root, mode 0644, with that sha256. A key that a step after the
   first read-back changed or removed so stops the build before the export.
6. **Power off:** `sync`, `systemctl poweroff`.

### `rewrite-ovf.sh <file.ovf> <product-section.xml> <version>`

Removes every `<ProductSection>` block (the cloud image's cloud-init
properties: `instance-id`, `hostname`, `seedfrom`, `public-keys`,
`user-data`, `password`), prints ours before the one
`<VirtualHardwareSection>`, and sets `ovf:transport="com.vmware.guestInfo iso"`
on it, in place of the image's `iso`. With both transports, the appliance
reads the wizard values through VMware Tools
(`vmtoolsd --cmd 'info-get guestinfo.ovfEnv'`) or from the `ovf-env.xml`
CD-ROM. `@VERSION@` becomes the version. vCenter's
`<!--Generated by ... User: ...-->` comment goes, because it names the
vCenter login of the export. The export names the build VM's port group
(for example `dvportgroup-123`) in the network section and on the network
card; all four places become `VM Network`, the cloud image's own name, so
the import wizard shows no lab network. A descriptor with no hardware
section, or more than one, is refused unchanged.

### The product section

The properties of the form-1 design, section 2, in the wizard's order:
`hostname`, `net.ntp`, `net.mode` (`static` or `dhcp`, default `static`),
`net.ip`, `net.gateway`, `net.dns`, `net.admin_network`, `admin.password`
(a password field, `MinLen(14)`), `admin.ssh_key`, `cluster.join.address`,
`cluster.join.token` (a password field) and `cluster.vip`. The first-start
service reads them ([appliance-firststart.md](appliance-firststart.md)).
`cluster.vip` is not used yet, and first start refuses the two join fields:
this version runs as a single appliance.

## The workflow

`appliance-build.yml` runs on `workflow_dispatch` with a release tag. It
installs a pinned `govc`, fetches the tag's form-2 download from the
GitHub release and checks it the way `docs/RELEASING.md` says (the cosign
signature of `SHA256SUMS-linux`, then the checksum), makes a new ed25519
key for the build, runs `build.sh` and keeps the OVA, its unsigned
checksum `SHA256SUMS-ova` and the CIS scan's result list as one artifact
for 3 days. This `build` job has read rights only. On a release run it
passes `MEHO_RELEASE=1` and the repository variable
`MEHO_OS_PACKAGES_KEY_FINGERPRINT` to `build.sh`, so a release OVA gets
only the real public key of the OS-package file; it installs `gnupg` when
the runner has no `gpg`. A second job, `sign`, runs on a GitHub-hosted
runner: it checks the OVA checksum, signs `SHA256SUMS` with cosign and
checks it, and on a release run (input `publish`, started from the tag)
first makes and signs the OS-package file. A third job, `release-test`,
calls `release-test-appliance.yml` (below) after `sign`, so a release run
can test the update with the signed file. A fourth job, `upload`, runs
only on a release run and only after a green test: it checks the
signature and checksums again, signs in to Google Cloud, adds the marker
file `meho-appliance-<version>-published.txt` to the GitHub release (its
only use of `contents: write`; a second run keeps an existing marker), and
uploads. The marker comes first, so an upload that fails after it makes
the next release's update test fail, not skip. On a
release run `sign` uses the GitHub environment `release` (the signing
key) and `upload` the environment `release-upload` (only the Google
Cloud sign-in), so the run waits for two approvals
([RELEASING.md](../RELEASING.md), "Appliance release files"). Each of
the two jobs first runs `deploy/appliance/check-environment.sh` for its
environment, which reads it through the GitHub API and stops when it has
no required reviewer or its deployment rule is not "tags `v*` only". The job log of a public repository is public.
The vCenter login is in the repository secrets `GOVC_URL`,
`GOVC_USERNAME` and `GOVC_PASSWORD`. The place of the build VM and its
network are repository secrets too: `MEHO_LAB_DATASTORE`,
`MEHO_LAB_FOLDER`, `MEHO_LAB_RESOURCE_POOL`, `MEHO_LAB_NETWORK`,
`MEHO_BUILD_HOSTNAME`, `MEHO_BUILD_ADDRESS`, `MEHO_BUILD_GATEWAY` and
`MEHO_BUILD_DNS`. Not variables: the runner prints a step's `env:` block
before the step runs, and variables show there in clear text. GitHub masks
a secret only as a whole, so the build step masks the parts it takes from
them (the short host name, the address without its prefix, each DNS
server) with `::add-mask::`. There is no build log file, because a mask
does not reach a file. Only `MEHO_LAB_GOVC_INSECURE` is a repository
variable. One build at a time (`concurrency`).

## The release test

`release-test-appliance.yml` (#4816) imports the OVA of the run twice on
the lab cluster and checks each appliance as an admin would. On a release
run it also updates an appliance of the previous release in place (the
update part, below). The steps are in `deploy/appliance/tests/release/`:

| File | What it does |
|---|---|
| `release-test.sh` | One command per step: `import` (`govc import.spec`, then `wizard.py`, then `govc import.ova -options` and power on), `first-login`, `root` (a command with `sudo -S`, the password on standard input), `admin-network` (`meho-host admin-network`, with the answer `yes`; its output shows only on a failure, with the addresses hidden), `no-old-vms` (stops when `meho-release-test-*` VMs are left), `host-check` (`meho-host check --json`: names and states only), `ports` (an `nmap` scan of every TCP port and an SSH login without a key), `cis` (OpenSCAP with the build's content and tailoring, one `<result> <rule>` line per rule), `not-worse` (no rule that passes on the fresh appliance fails on the updated one), `secrets` (a sha256 per Secret of the `meho` namespace, made on the appliance, Helm's release records left out), `secrets-kept`, `update` (copies the form-2 download and the OS-package file, runs `install.sh --os-packages --confirm-backup`, restarts when `/run/reboot-required` asks and waits for a new boot id, then waits until `meho-host check` has no red line; IPv4 addresses in its output are hidden), `destroy` (a failed lookup fails it too). |
| `previous_release.py` | Finds the release the update part starts from: the newest GitHub release below this version with the marker file `meho-appliance-<version>-published.txt`, which the `upload` job adds. Then it checks that the bucket gives that release's `SHA256SUMS`; any other answer fails. The bucket answers 403 both for a missing file and for one it refuses to show, so only the marker says "not published". |
| `wizard.py` | Fills the wizard fields into the options file of `govc import.spec`, and stops when the OVA's fields changed. Makes random test passwords that meet the appliance's password rules. |
| `first-login.exp` | The first Linux login over `ssh -tt`: first start leaves the wizard password expired, and OpenSSH runs no command without a terminal until it is changed. |
| `keycloak_first_login.py` | The first login to the console through Keycloak's own pages, as a browser makes it: login, code app (the secret read from the page's manual mode), new password, profile, recovery codes, in the order Keycloak asks. It passes only when it went through each of these steps except the profile, stayed on the start URL's HTTPS site, and ended in the console with its session cookie. Standard library only. |

A and B get a made-up host name under `.test`. The runner reaches them at
their addresses (the Keycloak script pins the name to the address), and a
fresh install from the disk does not check DNS, so no DNS entry is needed.
C, which is updated, gets the name in `MEHO_TEST_HOSTNAME_C`: an update
checks the name through DNS, so it needs an A record in the lab DNS.
`release-test.sh dns` checks that record before the update, asking DNS as
`install.sh` does. The admin network is the secret
`MEHO_TEST_ADMIN_NETWORK`: the range the runners' SSH comes from, as the
appliance sees it. A guess from the runner's own address does not work
when the runners reach the lab through address translation.
Appliance B then gets `meho-host admin-network 192.0.2.1`, a documentation
address, so the port scan sees it as a machine outside the admin network
does. meho-host asks "Type yes" for that change, because it leaves out the
runner; `release-test.sh admin-network` answers it. Its warning names the
address the runner's SSH comes from, a lab address, so the script shows
meho-host's output only on a failure, with every IPv4 address hidden.

**The update part.** It runs only when the run has a signed OS-package
file (a release run) and `previous_release.py` finds an earlier release
in the bucket; otherwise the log says it is skipped and why. It checks the
previous OVA's cosign signature (`appliance-build.yml` at that tag) and
checksum, and the form-2 download of this version as the build does. A
third appliance C (`MEHO_TEST_ADDRESS_C`, same admin network as A) is
imported from it at the same time as A and B; the lab pool has room for
three. C's host name (`MEHO_TEST_HOSTNAME_C`) needs an A record in the
lab DNS: an update checks the name through DNS, a fresh install from the
disk does not. After the update, `release-test.sh update` checks that C
runs this version: `meho_version` in `/etc/meho/install.json` and the
version of the package `meho-os-packages-keyring`. C is scanned with A's
CIS files (the candidate's rules), because the update does not replace
the files in `/opt/meho/appliance/cis`, and that result is compared with
the fresh A's. The first login to MEHO on C is made after the update.

The test VMs are deleted when the test passed or was stopped. After a
failure they stay for a look at the console, and the job log names the
ones that exist for deletion by hand. While they are there, the next run
stops at its first test step (`no-old-vms`): they hold the test
addresses, and a re-run of the same run would meet VMs of the same name.
The first-login step has its own time limit (110 minutes), below the
job's (200): a step that runs out of time fails and keeps the VMs, while
a job that runs out of time is stopped and deletes them. `first-login`
counts its wait limits in real time (`$SECONDS`): each SSH try can take
ten seconds itself.

The first login asks for email, first and last name too: the realm keeps
Keycloak's default user profile, and the first admin is made without
them. The script fills in made-up values.

The tests are in `deploy/appliance/tests/test_release_test.py`: the
Keycloak script against real pages of Keycloak 26.8.1 with MEHO's realm
file (`tests/fixtures/keycloak-26.8.1-first-login/`; the code inside the
pages' `<script>` tags is removed, because the script never runs it and
code scanning would check it as our code), `wizard.py`
against the real output of `govc import.spec`
(`tests/fixtures/govc-import-spec.json`), and the shell and `expect`
scripts against stand-in programs. The update part of #4816 (the previous
release updated in place with the OS-package file) is not built yet.

## Dependencies

- `govc` v0.56.2 (vmware/govmomi), pinned with its sha256 in the workflow.
  Commands used: `find`, `import.ova`, `vm.change`, `device.ls`,
  `vm.disk.change`, `vm.power`, `object.collect`, `vm.upgrade`,
  `export.ovf`, `vm.destroy`. No `vm.info`: it also reads the VM's host,
  so it fails for a login that has rights only on the folder, the pool,
  the datastore and the network, and none on the host.
- The Ubuntu 24.04 cloud image OVA, serial `release-20261017`, pinned with
  its sha256 in `build.sh`. Its properties and its cloud-init are used
  only at the build; the appliance has cloud-init off.
- The form-2 download of the same version, v0.40.0 or later: the first
  release with `meho-host admin-network none` (#4739), the pod security
  file of the CIS profile (#4636), the migration fix (#5248) and the
  OpenBao setup (#4044). With an older download, step 2 or the clean
  fails. `install.sh --hostname` and `--from-disk` are used.
- On the runner: `ssh`, `scp`, `ssh-keygen`, `curl`, `tar`, `sha256sum`,
  `sha512sum`, GNU `base64`. No `ovftool`: `govc export.ovf` plus our own
  manifest and `tar` make the OVA.
- The CIS content of ComplianceAsCode 0.1.82, pinned with its sha512 in
  `build.sh`; and in steps 2 and 3 the Ubuntu archive, reached from the build VM
  ([appliance-cis.md](appliance-cis.md)).

## Known issues

- **Only one full build so far, and no import yet.** The first full build
  ran by hand in the lab on 2026-10-30, with a form-2 download built from
  `main` (it has the migration fix #5248 and the OpenBao setup #4044). All
  five steps passed and gave a 2.7 GB OVA. The form-2 install took about
  10 minutes and the clean a few; the copy of the download to the build VM
  took most of the time over the lab's slow link. Build from v0.40.0 or
  later, the first release with both fixes: v0.38.0 fails on the
  migration (#5145), and v0.39.0 has no OpenBao setup (#4044). That build
  had no first start in it, so two appliances from one OVA (different RKE2
  CAs and SSH host keys) wait for the next lab build and import.
- **The hardening** ran on the first real lab build. Its result and the
  fixes made since then are in [appliance-cis.md](appliance-cis.md),
  "Known issues".
- **No OVA with the key is out yet.** `os-packages-key.asc` came with
  evoila/meho#7971. OVAs built before it have no
  `/etc/apt/keyrings/meho-os-packages.gpg` and cannot take an OS update.
  The first OVA with the key installs it as the package
  `meho-os-packages-keyring`, so no appliance has the key file without the
  package.
- **The cloud image's `ubuntu` user** is not made (no `default` in the
  user-data). If a later cloud-init version changes that rule, the check
  finds no such user; add it to `check_clean` if the first build shows one.

## Testing

`deploy/appliance/tests/` follows `deploy/linux-server/tests/`: Python
`unittest`, stub commands on `PATH`, a temporary root folder that
`MEHO_TEST_ROOT` points the script to. `clean_harness.py` builds a fake
build VM after the form-2 install: MEHO's data, RKE2's state, the SSH host
keys, the build user (a fake `passwd` file that the `getent` and `userdel`
stubs read and write), a machine-id, logs and the appliance pieces. The
`kubectl` stub at RKE2's own path keeps the cluster's Secrets in one file
with their `managed-by` label. The `rke2-killall.sh` stub stops the fake
pods, which the `pgrep` stub reports until then; it fails when MEHO's data
is already gone, so the pods must stop first.

`test_clean.py` pins what goes and what stays, the order of the steps,
that a Secret that survives the delete stops the script before anything
else is removed, that a failed `admin-network none` leaves the VM on, and
that the build's host name is replaced, and that the check names each
kind of leftover and each missing keep. With the key option, a changed,
missing or wrongly-moded key stops the clean before the power-off. The
owner part runs only on a real machine: in the tests the owner is that
of the temporary root folder.
`test_rewrite_ovf.py` runs the rewrite on the Ubuntu cloud image's own
descriptor and parses the result. `test_build.py` runs `build.sh` against
a stub `govc` that refuses `vm.info`, as vCenter does for a login without
rights on the host: the export's power-state check and the check for an
existing build VM. It also runs the export on what the stub's
`export.ovf` writes, opens the OVA, and checks the order of its files,
the manifest's hashes and `SHA256SUMS`. `test_os_packages_key.py` runs
step 3 with a test key made in the test, against a stub `ssh` and `scp`
that keep the build VM's files in a folder: the stub `dpkg -i` unpacks
the keyring package, the keyring lands at its path in binary form, and the checks of `install.sh --os-packages` (with real
apt) accept an OS-package file that `os-packages.sh` signed with the test
key, and refuse one signed with another key. It also pins that a release
build stops before the build VM exists without the key, without the
fingerprint, with the test key and with a key that expires, that the
key file in the repository passes a release build with its fingerprint,
that two keys go into the image, and that a secret key, three keys, a
file that is not a key, another fingerprint, a keyring package that is not
installed and a wrong read-back stop the build. `test_release_files.py`
checks the keyring package (one file, root, 0644, no configuration file;
the version order of a pre-release) and runs a key change with the
checks of `install.sh --os-packages` and the real apt on a machine
folder: K1, then a file signed with K1 that brings K1 and K2, then a file
signed with K2 that brings K2 only, after which a file signed with K1 is
refused. A file signed with a key the machine does not have is refused,
and its keyring stays byte for byte the same. `test_os_debs.py` covers the
OS update packages: `os-debs.sh` against stand-ins for `dpkg-query`,
`apt-cache` and `apt-get` (which packages it asks for, which it leaves
out, each way it stops, and the folder: made new for one user, refused in
a place that other users can change, also when that place is higher up in
the path or behind a link, refused with other files in it), and
once against the real `dpkg-query` and
`apt-cache` of the test machine; `harden.sh --os-debs` on the fake build
VM (the download runs after the fixes and before the firewall closes, and
a failed download or a path that is not safe leaves the firewall as it
was); `build.sh`
against a stand-in `ssh` and `scp` (a folder in a shared folder is refused
before step 1, a folder below a folder like `/tmp` is taken, a link that
comes while the build makes the folder is refused, a new folder is for
its owner alone also below a parent with a default access rule, and on a
runner of the workflow the build takes a folder made the way the build
job makes it; the
packages reach the folder of
`--os-debs`, where only old `.deb` files go, and a folder
`.from-build-vm` of the user stays; a new start after step 3 and then
`--from-step 4` keep the packages; they
go from the build VM before the clean, and a build that stops after the
move still has the folder on the build VM, where the clean finds it; and
a build without packages, a
failed copy and a changed file stop in step 3 with a line that asks for a
new build); and the workflows (the build writes into the folder that the
upload step reads, the artifact has the name the release run downloads,
and `docs/RELEASING.md` names it; the first step of the build job
closes the home folder of the runner user, a later step makes the
package folder below it before the build, no step names a package
folder in the temporary folder, and the last step removes the folder;
the job of the appliance tests closes the home folder before the tests;
the steps are found by what they run, not by their title). The
hardening has its own tests;
see [appliance-cis.md](appliance-cis.md).

The tests need Linux bash 5; on macOS run them in Docker
(`deploy/appliance/README.md`). CI runs them with shellcheck in
`linux-server-test.yml`.

## References

- Task evoila/meho#4811, Initiative evoila/meho#3958.
- Design: the internal design note `form-1-appliance.md`,
  sections 1, 2, 5 and 6, and "What form 1 needs from form 2", needs 2, 3
  and 10.
- govc: `govc/USAGE.md` in vmware/govmomi at v0.56.2; the import options
  file shape from `ovf/importer/options.go`.
- cloud-init docs (read 2026-10-26): `cloud-init clean --logs --machine-id`
  (reference/cli), `/etc/cloud/cloud-init.disabled`
  (howto/disable_cloud_init), the `users` list without `default`
  (reference/yaml_examples/user_groups), growpart defaults
  (reference/modules).
- systemd: `StandardOutput=tty` and `TTYPath=` (systemd.exec), `systemd-run`.
- OVF: the envelope as vmware/govmomi `ovf/envelope.go` parses it
  (`ProductSection`, `Property`, `VirtualHardwareSection` `transport`).
