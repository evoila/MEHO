#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group
#
# build.sh: build the MEHO appliance OVA, meho-appliance-<version>.ova, on
# the lab's vSphere cluster (form-1 design, section 1). The steps:
#   1. base image: the Ubuntu 24.04 cloud image OVA, checksum-verified,
#      deployed with govc; a build-only SSH key and the placeholder host
#      name go in through the image's user-data property; 4 processors,
#      16 GB, a 120 GB thin disk (section 5)
#   2. every package update of the build day and a restart, so the install,
#      the hardening and its scan run on the newest kernel; then the form-2
#      install from the form-2 download, with the placeholder host name and
#      no settings
#   3. the appliance pieces under /opt/meho/appliance, cloud-init off, and
#      evoila's public key for the OS-package file (os-packages-key.asc), as
#      the package meho-os-packages-keyring (os-packages-keyring.sh);
#      then the OS hardening to the CIS Ubuntu 24.04 Benchmark, Level 1 -
#      Server, and its scan (cis/harden.sh); the scan's result list goes
#      next to the OVA. The hardening also downloads every installed OS
#      package (cis/os-debs.sh), and they go to the folder of --os-debs:
#      the release makes the OS-package file from them (os-packages.sh)
#   4. clean for copying: clean.sh, started with systemd-run outside any
#      SSH session; it checks itself and powers off
#   5. export: hardware version 20 (section 6), govc export.ovf, our product
#      section and the OVF transports (rewrite-ovf.sh), the manifest, the
#      OVA and SHA256SUMS
#
# .github/workflows/appliance-build.yml runs it on the lab runner. It also
# runs by hand; see README.md. See docs/codebase/appliance-build.md.
#
# Exit codes:
#   0  the OVA is built
#   1  a step failed; the [FAIL] line says what to fix. The build VM stays
#      in vCenter so you can look at it; destroy it by hand
#   2  wrong usage

set -Eeuo pipefail

APPLIANCE_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
readonly APPLIANCE_DIR

# closed_path: only root and the user of the build can change the way to a
# folder.
# shellcheck source=/dev/null
source "$APPLIANCE_DIR/cis/closed-path.sh"

# The Ubuntu 24.04 cloud image OVA, one fixed serial, and the sha256 from
# the SHA256SUMS file next to it. To move to a newer serial, change both.
readonly DEFAULT_BASE_IMAGE_URL=https://cloud-images.ubuntu.com/releases/noble/release-20261017/ubuntu-24.04-server-cloudimg-amd64.ova
readonly DEFAULT_BASE_IMAGE_SHA256=ce599f89777c6eaa1a3156698f004b7938dcc16680132d5f10da1269770e74a2
# The CIS content of ComplianceAsCode, one release, and the sha512 from the
# .sha512 file next to it. To move to a newer release, change all three and
# check cis/tailoring.xml against its rules.
readonly CIS_CONTENT_VERSION=0.1.82
readonly CIS_CONTENT_URL=https://github.com/ComplianceAsCode/content/releases/download/v$CIS_CONTENT_VERSION/scap-security-guide-$CIS_CONTENT_VERSION.tar.gz
readonly CIS_CONTENT_SHA512=fba053c2aeb8a6c4534b356bdc5c463268862b6b72771cc54748792dad84a6a60afab7c6d110c41d60328b360cbbe3097bba581f245eeba00ef19d0d76dad9d7
readonly CIS_DATA_STREAM=ssg-ubuntu2404-ds.xml
readonly VERSION_PATTERN='^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$'
readonly CPUS=4
readonly MEMORY_MB=16384
readonly DISK_SIZE=120G
readonly HARDWARE_VERSION=20
readonly BUILD_USER=meho-build
readonly CLEAN_UNIT=meho-clean
# Where install.sh --os-packages looks for evoila's public key
# (MEHO_OS_PACKAGES_KEYRING in deploy/linux-server/lib/update.sh).
readonly OS_PACKAGES_KEYRING=/etc/apt/keyrings/meho-os-packages.gpg
# Where the hardening downloads the OS packages on the build VM. Only root
# can change /var/lib, and it is on the disk: /tmp and /run are RAM disks.
# The build removes the folder after the copy.
readonly BUILD_VM_OS_DEBS=/var/lib/meho-os-debs
# How long to wait for SSH after the deploy, and for the power-off after
# the clean script starts.
readonly SSH_WAIT_SECONDS=600
readonly POWER_OFF_WAIT_SECONDS=1200

VERSION=""
OUT_DIR=""
OS_DEBS_DIR=""
FROM_STEP=1
VM=""
WORK=""
SSH_KEY=""
SSH_OPTIONS=()
OS_PACKAGES_KEY=""
OS_PACKAGES_KEYRING_DEB=""

usage() {
    cat <<'HELP'
build.sh: build the MEHO appliance OVA on the lab's vSphere cluster.

Usage:
  build.sh [--from-step <1-5>] [--os-debs <dir>] <version> <out-dir>

  <version>      The MEHO version without the leading "v", for example 0.40.0.
  <out-dir>      The folder for meho-appliance-<version>.ova, SHA256SUMS and
                 the CIS scan's result list meho-appliance-<version>-cis.txt.
  --os-debs <dir>
                 The folder for the OS packages of the build, one .deb file
                 for every OS package in the OVA. Default: <out-dir>/os-debs.
                 Its .deb files of an earlier build go when step 3 brings
                 the new ones; other files stay.
                 Every folder of the path to it must belong to you or to
                 root, and no other user may be able to write one of them.
  --from-step N  Go on from step N with the build VM that exists: 2 the
                 form-2 install, 3 the appliance pieces and the hardening,
                 4 the clean,
                 5 the export. Default: 1, a new build VM. 2 works only
                 when install.sh stopped before it started RKE2 (its
                 step 3). 4 works only when clean.sh stopped in its
                 step 1, while RKE2 still runs. After a later failure,
                 destroy the VM and build again from step 1.

Settings, from the environment:
  GOVC_URL, GOVC_USERNAME, GOVC_PASSWORD
                           Required. The vCenter and a login, as govc reads
                           them. GOVC_INSECURE=1 for a lab certificate.
  GOVC_DATASTORE, GOVC_FOLDER, GOVC_RESOURCE_POOL, GOVC_NETWORK
                           Required. Where the build VM goes.
  MEHO_DOWNLOAD            Required. The form-2 download of this version,
                           meho-linux-<version>-amd64.tar, already checked
                           against its signed SHA256SUMS-linux.
  MEHO_BUILD_HOSTNAME      Required. The placeholder host name of the build
                           VM. It must have a DNS record in the lab that
                           points to MEHO_BUILD_ADDRESS.
  MEHO_BUILD_ADDRESS, MEHO_BUILD_GATEWAY, MEHO_BUILD_DNS
                           Required. The build VM's address with prefix
                           (10.0.0.10/24), its gateway, and its DNS servers,
                           comma-separated.
  MEHO_BUILD_SSH_KEY       Required. A private SSH key for the build only,
                           with its public key next to it as <file>.pub.
                           Make a new one for every build.
  MEHO_BUILD_VM            The name of the build VM. Default:
                           meho-appliance-<version>. It must not exist yet.
  MEHO_BASE_IMAGE_URL, MEHO_BASE_IMAGE_SHA256
                           The Ubuntu cloud image OVA and its sha256.
                           Default: the pinned serial in this script.
  MEHO_BASE_IMAGE_CACHE    A folder that keeps the downloaded base image and
                           the CIS content between builds. Default:
                           <out-dir>/.cache.
  MEHO_OS_PACKAGES_PUBLIC_KEY_FILE
                           evoila's public key for the OS-package file,
                           armored. Default: os-packages-key.asc next to
                           this script. One key, or two during a key change.
                           Without the file the OVA gets no key and cannot
                           take OS updates. A test build may name a test key
                           here.
  MEHO_OS_PACKAGES_KEY_FINGERPRINT
                           When set, one of the keys must have this
                           fingerprint (40 hex digits).
  MEHO_RELEASE             1 for a release build. It stops without the key,
                           without the fingerprint, on a test key (a user
                           id with "TEST KEY") and on a key that expires.

The build VM must reach the Ubuntu archive in steps 2 and 3: the package
updates and the hardening install packages.

Tools on PATH: govc, ssh, scp, ssh-keygen, curl, tar, sha256sum,
sha512sum, base64, and gpg and dpkg-deb when there is a public key.
HELP
}

ok() { printf '[ok]   %s\n' "$*"; }

note() { printf '[note] %s\n' "$*"; }

step() { printf '\n== %s\n' "$*"; }

fail() {
    printf '[FAIL] %s Fix: %s\n' "$1" "$2" >&2
    exit 1
}

usage_error() {
    printf 'build.sh: %s\n' "$1" >&2
    printf "Run 'build.sh --help' to see the options.\n" >&2
    exit 2
}

on_error() {
    if ((BASHPID != $$)); then
        exit "$1"
    fi
    printf '[FAIL] build.sh stopped at line %s: a command failed with exit code %s. Fix: read the lines above, correct the cause and run the build again. The build VM %s stays in vCenter; destroy it with: govc vm.destroy %s\n' \
        "$2" "$1" "$VM" "$VM" >&2
    exit 1
}

need_env() {
    local name
    for name in "$@"; do
        [[ -n ${!name:-} ]] || usage_error "$name is not set."
    done
}

need_tools() {
    local tool
    for tool in "$@"; do
        command -v "$tool" >/dev/null 2>&1 || usage_error "$tool is not on PATH."
    done
}

parse_options() {
    while (($# > 0)); do
        case $1 in
            -h | --help)
                usage
                exit 0
                ;;
            --from-step)
                [[ ${2-} =~ ^[1-5]$ ]] || usage_error "--from-step takes a number from 1 to 5."
                FROM_STEP=$2
                shift
                ;;
            --os-debs)
                [[ -n ${2-} && $2 != -* ]] || usage_error "--os-debs takes a folder."
                OS_DEBS_DIR=$2
                shift
                ;;
            --*) usage_error "unknown option: $1" ;;
            *)
                if [[ -z $VERSION ]]; then
                    VERSION=$1
                elif [[ -z $OUT_DIR ]]; then
                    OUT_DIR=$1
                else
                    usage_error "unknown argument: $1"
                fi
                ;;
        esac
        shift
    done
    [[ -n $VERSION && -n $OUT_DIR ]] || usage_error "it needs two arguments: <version> <out-dir>."
    [[ $VERSION =~ $VERSION_PATTERN ]] || usage_error "the version '$VERSION' is not like 0.36.0 (no leading v)."
    OS_DEBS_DIR=${OS_DEBS_DIR:-$OUT_DIR/os-debs}
}

check_settings() {
    need_env GOVC_URL GOVC_USERNAME GOVC_PASSWORD GOVC_DATASTORE GOVC_FOLDER GOVC_RESOURCE_POOL GOVC_NETWORK \
        MEHO_DOWNLOAD MEHO_BUILD_HOSTNAME MEHO_BUILD_ADDRESS MEHO_BUILD_GATEWAY MEHO_BUILD_DNS MEHO_BUILD_SSH_KEY
    [[ -f $MEHO_DOWNLOAD ]] || usage_error "MEHO_DOWNLOAD $MEHO_DOWNLOAD is not a file."
    [[ $MEHO_DOWNLOAD == */meho-linux-$VERSION-amd64.tar ]] ||
        usage_error "MEHO_DOWNLOAD must be meho-linux-$VERSION-amd64.tar, the form-2 download of version $VERSION."
    [[ -f $MEHO_BUILD_SSH_KEY && -f $MEHO_BUILD_SSH_KEY.pub ]] ||
        usage_error "MEHO_BUILD_SSH_KEY must name a private key with its public key next to it as $MEHO_BUILD_SSH_KEY.pub."
    [[ $MEHO_BUILD_ADDRESS == */* ]] || usage_error "MEHO_BUILD_ADDRESS must have a prefix, for example 10.0.0.10/24."
    [[ $MEHO_BUILD_HOSTNAME == *.* ]] || usage_error "MEHO_BUILD_HOSTNAME must be a full DNS name."
    need_tools govc ssh scp ssh-keygen curl tar sha256sum sha512sum base64
    VM=${MEHO_BUILD_VM:-meho-appliance-$VERSION}
    SSH_KEY=$MEHO_BUILD_SSH_KEY
    SSH_OPTIONS=(
        -i "$SSH_KEY"
        -o IdentitiesOnly=yes
        -o StrictHostKeyChecking=accept-new
        -o UserKnownHostsFile="$WORK/known_hosts"
        -o ServerAliveInterval=30
        -o BatchMode=yes
        -o ConnectTimeout=10
    )
}

# prepare_os_packages_key: evoila's public key for the OS-package file, which
# install.sh --os-packages needs on the appliance. os-packages-keyring.sh
# checks the armored file (one key, or two during a key change; no secret
# part; the key of MEHO_OS_PACKAGES_KEY_FINGERPRINT when that is set; in a
# release no test key and no expiry date) and makes the package
# meho-os-packages-keyring, before the build VM exists. The OVA gets the
# key as that package, so a newer keyring package in an OS-package file
# replaces it on an installed appliance.
prepare_os_packages_key() {
    local file=${MEHO_OS_PACKAGES_PUBLIC_KEY_FILE:-$APPLIANCE_DIR/os-packages-key.asc}
    if [[ ! -e $file ]]; then
        [[ ${MEHO_RELEASE:-} != 1 ]] ||
            fail "There is no public key for the OS-package file at $file, and a release OVA must have it." \
                "the release owner adds evoila's public key there with a pull request; see docs/RELEASING.md."
        note "there is no public key for the OS-package file at $file. This OVA gets no $OS_PACKAGES_KEYRING, so install.sh --os-packages will not run on it."
        return 0
    fi
    need_tools gpg dpkg-deb
    # The script prints its own [FAIL] line.
    "$APPLIANCE_DIR/os-packages-keyring.sh" "$VERSION" "$file" "$WORK/os-packages-keyring" || exit 1
    OS_PACKAGES_KEY=$WORK/os-packages-keyring/meho-os-packages.gpg
    OS_PACKAGES_KEYRING_DEB=$(echo "$WORK"/os-packages-keyring/meho-os-packages-keyring_*_all.deb)
}

# ssh_build <command>: run a command on the build VM as the build user. The
# command is one string, built here on purpose.
ssh_build() {
    # shellcheck disable=SC2029
    ssh "${SSH_OPTIONS[@]}" "$BUILD_USER@${MEHO_BUILD_ADDRESS%/*}" "$@"
}

scp_build() {
    scp -q "${SSH_OPTIONS[@]}" "$@"
}

# Not govc vm.info: it also reads the VM's host, and a login with rights only
# on the folder, the pool, the datastore and the network may not read it.
vm_power_state() {
    govc object.collect -s "$VM" runtime.powerState
}

# user_data: the cloud-config for the build VM's first boot. Only the build
# user exists (no "default" in the users list, so cloud-init makes no
# "ubuntu" user), with the build key and sudo. The network is static, so
# the lab's DNS record for the placeholder name fits. The cloud image's own
# DHCP file goes, so there is one network file; clean.sh removes it too.
user_data() {
    local dns
    dns=$(printf '%s' "$MEHO_BUILD_DNS" | sed 's/,/, /g')
    cat <<EOT
#cloud-config
hostname: ${MEHO_BUILD_HOSTNAME%%.*}
fqdn: $MEHO_BUILD_HOSTNAME
prefer_fqdn_over_hostname: true
manage_etc_hosts: false
users:
  - name: $BUILD_USER
    sudo: "ALL=(ALL) NOPASSWD:ALL"
    shell: /bin/bash
    lock_passwd: true
    ssh_authorized_keys:
      - "$(cat "$SSH_KEY.pub")"
ssh_pwauth: false
disable_root: true
write_files:
  - path: /etc/netplan/60-meho-build.yaml
    permissions: "0600"
    content: |
      network:
        version: 2
        ethernets:
          build:
            match:
              name: "en*"
            dhcp4: false
            addresses: [$MEHO_BUILD_ADDRESS]
            routes:
              - to: default
                via: $MEHO_BUILD_GATEWAY
            nameservers:
              addresses: [$dns]
runcmd:
  - rm -f /etc/netplan/50-cloud-init.yaml
  - netplan apply
EOT
}

download_base_image() {
    local url=${MEHO_BASE_IMAGE_URL:-$DEFAULT_BASE_IMAGE_URL} sha256=${MEHO_BASE_IMAGE_SHA256:-$DEFAULT_BASE_IMAGE_SHA256}
    local cache=${MEHO_BASE_IMAGE_CACHE:-$OUT_DIR/.cache}
    BASE_IMAGE=$cache/${url##*/}
    mkdir -p "$cache"
    if [[ ! -f $BASE_IMAGE ]]; then
        note "downloading $url"
        curl -fsSL --retry 3 --retry-all-errors --speed-limit 1024 --speed-time 60 -o "$BASE_IMAGE.part" "$url"
        mv -f "$BASE_IMAGE.part" "$BASE_IMAGE"
    fi
    echo "$sha256  $BASE_IMAGE" | sha256sum -c - >/dev/null ||
        fail "The base image $BASE_IMAGE does not have the sha256 $sha256." \
            "delete the file and run the build again; if it is wrong again, check the serial and the sha256 in build.sh."
    ok "the base image ${url##*/} is checksum-verified"
}

deploy_build_vm() {
    local spec disk found
    # An assignment, so the ERR trap stops the build when govc find fails.
    found=$(govc find -type m -name "$VM")
    if [[ -n $found ]]; then
        fail "The VM $VM already exists in vCenter." \
            "destroy it with 'govc vm.destroy $VM', or go on from a later step with --from-step."
    fi
    spec=$WORK/import.json
    # The image's own properties: the host name, the key and the user-data
    # (base64, as the image's description says). The spec shape is the one
    # govc import.spec prints for this OVA.
    cat >"$spec" <<EOT
{
  "DiskProvisioning": "thin",
  "IPAllocationPolicy": "dhcpPolicy",
  "IPProtocol": "IPv4",
  "PropertyMapping": [
    {"Key": "instance-id", "Value": "$VM"},
    {"Key": "hostname", "Value": "${MEHO_BUILD_HOSTNAME%%.*}"},
    {"Key": "public-keys", "Value": "$(cat "$SSH_KEY.pub")"},
    {"Key": "user-data", "Value": "$(user_data | base64 -w 0)"}
  ],
  "NetworkMapping": [{"Name": "VM Network", "Network": "$GOVC_NETWORK"}],
  "MarkAsTemplate": false,
  "PowerOn": false,
  "InjectOvfEnv": true,
  "WaitForIP": false,
  "Name": "$VM"
}
EOT
    govc import.ova -name "$VM" -options "$spec" "$BASE_IMAGE" >/dev/null
    govc vm.change -vm "$VM" -c "$CPUS" -m "$MEMORY_MB"
    # The image has one disk. cloud-init grows the root file system to the
    # disk's size at the first boot, so the disk changes before power-on.
    disk=$(govc device.ls -vm "$VM" | awk '/^disk-/ { print $1; exit }')
    [[ -n $disk ]] || fail "The VM $VM has no disk device." "look at 'govc device.ls -vm $VM'."
    govc vm.disk.change -vm "$VM" -disk.name "$disk" -size "$DISK_SIZE"
    # Hardware version 20 from the start: the image ships vmx-10, and the
    # in-guest trim of the clean step (fstrim) reaches the thin disk only
    # from virtual hardware 13 on.
    govc vm.upgrade -version "$HARDWARE_VERSION" -vm "$VM"
    govc vm.power -on "$VM" >/dev/null
    ok "the build VM $VM runs: $CPUS processors, $((MEMORY_MB / 1024)) GB, a $DISK_SIZE thin disk, hardware version $HARDWARE_VERSION"
}

# wait_for_ssh [boot id]: wait until the build VM answers over SSH. With the
# boot id from before a restart, wait until it answers from a new boot.
wait_for_ssh() {
    local old_boot=${1:-} boot waited=0
    note "waiting for SSH at ${MEHO_BUILD_ADDRESS%/*}"
    until boot=$(ssh_build cat /proc/sys/kernel/random/boot_id 2>/dev/null) && [[ $boot != "$old_boot" ]]; do
        ((waited += 10))
        ((waited < SSH_WAIT_SECONDS)) ||
            fail "The build VM did not answer over SSH within $((SSH_WAIT_SECONDS / 60)) minutes." \
                "open the VM console in vCenter and read cloud-init's messages; check MEHO_BUILD_ADDRESS and the network."
        sleep 10
    done
    ok "the build VM answers over SSH"
}

# update_os: every package update of the build day, as in step 1 of
# cis/harden.sh, then a restart, so the form-2 install, the hardening and
# its scan run on the newest kernel (#5778). Only here may the build VM
# restart: from step 3 on, a restart would run first start, and after the
# hardening SSH no longer lets the build user in.
update_os() {
    local boot
    ssh_build "sudo DEBIAN_FRONTEND=noninteractive apt-get update -q --error-on=any &&
        sudo DEBIAN_FRONTEND=noninteractive apt-get -y -q -o APT::Get::Always-Include-Phased-Updates=true \
            -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold upgrade --with-new-pkgs" ||
        fail "The build VM could not install the package updates." \
            "check that it reaches the Ubuntu archive (archive.ubuntu.com and security.ubuntu.com over HTTP) and read apt-get's message above; then go on with --from-step 2."
    boot=$(ssh_build cat /proc/sys/kernel/random/boot_id)
    # The restart ends the SSH session, so ssh's exit code says nothing.
    ssh_build "sudo systemctl reboot" || true
    wait_for_ssh "$boot"
    # The form-2 install checks the clock first. Right after a restart the
    # time sync is not done yet, and a fast runner gets there before it.
    # shellcheck disable=SC2016  # the build VM expands this, not this shell
    ssh_build 'for _ in $(seq 60); do
            [ "$(timedatectl show --property=NTPSynchronized --value)" = yes ] && exit 0
            sleep 2
        done
        exit 1' ||
        fail "The build VM's clock did not synchronise within 2 minutes after the restart." \
            "check that the build VM reaches its time server ('timedatectl timesync-status' on the VM); then go on with --from-step 2."
    ok "installed every package update of today; the build VM restarted into the kernel $(ssh_build uname -r)"
}

run_form2_install() {
    local name
    name=$(basename "$MEHO_DOWNLOAD" .tar)
    scp_build "$MEHO_DOWNLOAD" "$BUILD_USER@${MEHO_BUILD_ADDRESS%/*}:$name.tar"
    ssh_build "tar -xf $name.tar && rm $name.tar"
    # No --admin-network: the firewall then lets in SSH only from this
    # session's address, which clean.sh removes.
    ssh_build "cd $name && sudo ./install.sh --hostname $MEHO_BUILD_HOSTNAME"
    ok "the form-2 install is done on $MEHO_BUILD_HOSTNAME"
}

add_appliance_pieces() {
    local name docs_ref
    name=$(basename "$MEHO_DOWNLOAD" .tar)
    # The banner links to the docs of the commit these scripts come from,
    # not of the download's version, which may be an older release.
    docs_ref=$(git -C "$APPLIANCE_DIR" rev-parse HEAD 2>/dev/null) || docs_ref=main
    # The unpacked download without the RKE2 files and the image archive,
    # which are already where RKE2 reads them: install.sh --from-disk needs
    # the rest at first start.
    ssh_build "sudo rm -rf /opt/meho/appliance/download && sudo mkdir -p /opt/meho/appliance &&
        sudo cp -a $name /opt/meho/appliance/download &&
        sudo rm -rf /opt/meho/appliance/download/rke2 /opt/meho/appliance/download/images &&
        sudo chown -R root:root /opt/meho/appliance &&
        sudo touch /etc/cloud/cloud-init.disabled"
    # The first-start service and the console banner. Enabled now, they run
    # at the customer's first boot; the build VM does not boot again.
    scp_build -r "$APPLIANCE_DIR/firststart" "$BUILD_USER@${MEHO_BUILD_ADDRESS%/*}:meho-firststart"
    ssh_build "sudo install -d -m 0755 /opt/meho/appliance/firststart &&
        sudo install -m 0755 meho-firststart/firststart.sh meho-firststart/banner.sh /opt/meho/appliance/firststart/ &&
        sudo sed -i 's/^readonly DOCS_REF=main\$/readonly DOCS_REF=$docs_ref/' /opt/meho/appliance/firststart/banner.sh &&
        sudo install -m 0644 meho-firststart/meho-firststart.service meho-firststart/meho-banner.service /etc/systemd/system/ &&
        rm -rf meho-firststart &&
        sudo systemctl daemon-reload &&
        sudo systemctl enable meho-firststart.service meho-banner.service"
    ok "the appliance pieces are under /opt/meho/appliance, cloud-init is off, and first start runs at the first boot"
}

# install_os_packages_key: dpkg installs the package meho-os-packages-keyring,
# which puts the keyring into /etc/apt/keyrings, owned by root and readable
# for all, because apt reads it as the user _apt. Then the build reads it
# back: the package is installed, and owner, mode and content of the
# keyring are what it sent.
install_os_packages_key() {
    local want got
    [[ -n $OS_PACKAGES_KEY ]] || return 0
    scp_build "$OS_PACKAGES_KEYRING_DEB" "$BUILD_USER@${MEHO_BUILD_ADDRESS%/*}:meho-os-packages-keyring.deb"
    ssh_build "sudo dpkg -i meho-os-packages-keyring.deb >/dev/null && rm meho-os-packages-keyring.deb"
    want=$(printf 'install ok installed\nroot:root 644\n%s  %s' "$(sha256sum "$OS_PACKAGES_KEY" | cut -d ' ' -f 1)" "$OS_PACKAGES_KEYRING")
    got=$(ssh_build "dpkg-query -W -f='\${Status}\n' meho-os-packages-keyring && stat -c '%U:%G %a' $OS_PACKAGES_KEYRING && sha256sum $OS_PACKAGES_KEYRING") || got=""
    [[ $got == "$want" ]] ||
        fail "The public key on the build VM is not as sent: the package meho-os-packages-keyring must be installed, and $OS_PACKAGES_KEYRING must be owned by root:root, have the mode 0644 and the same content." \
            "look at the package and the file on the build VM, then go on with --from-step 3."
    ok "evoila's public key for the OS-package file is in $OS_PACKAGES_KEYRING (root:root, 0644), from the package meho-os-packages-keyring"
}

download_cis_content() {
    local cache=${MEHO_BASE_IMAGE_CACHE:-$OUT_DIR/.cache} archive
    archive=$cache/${CIS_CONTENT_URL##*/}
    mkdir -p "$cache"
    if [[ ! -f $archive ]]; then
        note "downloading $CIS_CONTENT_URL"
        curl -fsSL --retry 3 --retry-all-errors --speed-limit 1024 --speed-time 60 -o "$archive.part" "$CIS_CONTENT_URL"
        mv -f "$archive.part" "$archive"
    fi
    echo "$CIS_CONTENT_SHA512  $archive" | sha512sum -c - >/dev/null ||
        fail "The CIS content $archive does not have the sha512 in build.sh." \
            "delete the file and run the build again; if it is wrong again, check CIS_CONTENT_VERSION and CIS_CONTENT_SHA512."
    tar -xzOf "$archive" "scap-security-guide-$CIS_CONTENT_VERSION/$CIS_DATA_STREAM" >"$WORK/$CIS_DATA_STREAM"
    ok "the CIS content of ComplianceAsCode $CIS_CONTENT_VERSION is checksum-verified"
}

# harden_os: cis/harden.sh on the build VM. Its result list holds rule names
# and results only, nothing of the lab, so it can be a public artifact.
harden_os() {
    local results=meho-appliance-$VERSION-cis.txt build_host=$BUILD_USER@${MEHO_BUILD_ADDRESS%/*} rc=0
    download_cis_content
    # No list of an earlier run, so a list that comes back is of this run.
    ssh_build "rm -rf meho-cis && sudo rm -f /run/meho-cis-results.txt"
    scp_build -r "$APPLIANCE_DIR/cis" "$build_host:meho-cis"
    scp_build "$WORK/$CIS_DATA_STREAM" "$build_host:meho-cis/$CIS_DATA_STREAM"
    # /run is a RAM disk, so neither the list nor the logs are in the OVA.
    ssh_build "sudo bash meho-cis/harden.sh --content meho-cis/$CIS_DATA_STREAM --results /run/meho-cis-results.txt --os-debs $BUILD_VM_OS_DEBS" || rc=$?
    if ((rc != 0)); then
        # When harden.sh got to its scan, the list names the rules to fix.
        if scp_build "$build_host:/run/meho-cis-results.txt" "$OUT_DIR/$results" 2>/dev/null; then
            note "the scan's result list is $OUT_DIR/$results"
        fi
        fail "cis/harden.sh stopped on the build VM (exit code $rc)." \
            "read its [FAIL] line and any [WARN] lines above, fix the cause, then go on with --from-step 3."
    fi
    scp_build "$build_host:/run/meho-cis-results.txt" "$OUT_DIR/$results"
    ssh_build "rm -rf meho-cis"
    ok "the OS is hardened to CIS Ubuntu 24.04 Level 1 - Server; the scan's result list is $OUT_DIR/$results"
}

# os_debs_path_closed <folder>: stop when another user can change the way to
# <folder>. Every folder on it, from the root down to <folder>, belongs to
# the user of the build or to root, and no other user can write, rename or
# replace one of them (cis/closed-path.sh). A folder like /tmp counts as
# closed: there only the owner renames or removes a file. CLOSED_PATH holds
# the real path.
os_debs_path_closed() {
    closed_path "$1" / yes ||
        fail "$CLOSED_PATH_WHY So the OS packages are not safe in $OS_DEBS_DIR." \
            "take the write right of the group and of others from that folder with 'chmod go-w', or name a folder with --os-debs that only you can change. Every folder of the path must belong to you or to root."
}

# prepare_os_debs_dir: the folder of --os-debs, before the build VM is
# touched. The release signs the files in it, so only the user of the build
# can change the folder and the way to it. A folder that the build makes is
# for its owner alone. No file in it goes here: the packages of an earlier
# build stay until step 3 brings the new ones, so a start that stops before
# that keeps them.
prepare_os_debs_dir() {
    local parent name there state
    parent=$(dirname -- "$OS_DEBS_DIR")
    name=$(basename -- "$OS_DEBS_DIR")
    # First the part of the way that exists, so no folder is made in a
    # place that another user can change.
    there=$parent
    while [[ ! -e $there && ! -L $there ]]; do
        there=$(dirname -- "$there")
    done
    os_debs_path_closed "$there"
    mkdir -p -- "$parent"
    os_debs_path_closed "$parent"
    OS_DEBS_DIR=${CLOSED_PATH%/}/$name
    # mkdir without -p fails when the name exists, also as a link, so a
    # folder that it makes is new and belongs to the user of the build. The
    # mode is part of the call, so the folder is for its owner alone from
    # the first moment. A default access rule (ACL) of the parent, which
    # gives rights to new folders, cannot add a right to it.
    if ! mkdir -m 0700 -- "$OS_DEBS_DIR" 2>/dev/null; then
        # The name exists. One read of the name itself, with no link
        # followed, gives its kind and its owner, so no link can come
        # between two checks.
        state=$(LC_ALL=C stat -c '%u %F' -- "$OS_DEBS_DIR" 2>/dev/null) || state=""
        case $state in
            "$EUID directory") ;;
            *" symbolic link")
                fail "$OS_DEBS_DIR is a link, so the OS packages are not safe in it." \
                    "name the folder itself with --os-debs."
                ;;
            *" directory")
                fail "The folder $OS_DEBS_DIR belongs to another user, so the OS packages are not safe in it." \
                    "name a folder of your own with --os-debs."
                ;;
            "")
                fail "The build cannot make the folder $OS_DEBS_DIR." \
                    "check your rights in $(dirname -- "$OS_DEBS_DIR"), or name another folder with --os-debs."
                ;;
            *)
                fail "$OS_DEBS_DIR is not a folder, so it cannot hold the OS packages." \
                    "name a folder with --os-debs."
                ;;
        esac
    fi
    # For a new folder and for one that was there: the group and others
    # cannot write it when this function returns.
    chmod go-w -- "$OS_DEBS_DIR"
}

# collect_os_debs: the OS packages that the hardening downloaded on the
# build VM (cis/os-debs.sh) go to the folder of --os-debs. The release makes
# the OS-package file from them. The .deb files of an earlier build go
# first, so the folder never holds packages of two builds. The copy lands in
# a folder that this run makes inside the folder of --os-debs, which only
# the user of the build can change, and the build reads it back there: the
# files have the checksums of the files on the build VM. Only the folder
# that this run made is removed. The folder on the build VM goes last, when
# the checked files are in the folder of --os-debs, so it is not in the
# OVA. Without packages the build stops here.
#
# The hardening has closed the firewall by now, so the build VM no longer
# reaches the Ubuntu archive and step 3 cannot run again on it. After a
# failure here, only a new build helps.
collect_os_debs() {
    local build_host=$BUILD_USER@${MEHO_BUILD_ADDRESS%/*} want got count incoming
    local new_build="the build VM is hardened and no longer reaches the Ubuntu archive, so step 3 cannot run again on it. Destroy it with 'govc vm.destroy $VM' and run the build again from step 1."
    rm -f -- "$OS_DEBS_DIR"/*.deb
    incoming=$(mktemp -d "$OS_DEBS_DIR/.from-build-vm.XXXXXX")
    if ! scp_build -r "$build_host:$BUILD_VM_OS_DEBS" "$incoming/debs"; then
        rm -rf -- "$incoming"
        fail "The OS packages did not come back from the build VM." \
            "check the free space in $OS_DEBS_DIR and the connection to the build VM. Then: $new_build"
    fi
    want=$(ssh_build "cd $BUILD_VM_OS_DEBS && sha256sum -- *.deb | LC_ALL=C sort") || want=""
    got=$(cd "$incoming/debs" && sha256sum -- *.deb 2>/dev/null | LC_ALL=C sort) || got=""
    if [[ -z $want || $got != "$want" ]]; then
        rm -rf -- "$incoming"
        [[ -n $want ]] ||
            fail "The build VM has no OS package in $BUILD_VM_OS_DEBS, so this build has no OS update packages." \
                "read the lines of cis/os-debs.sh above. Then: $new_build"
        fail "The OS packages on the runner are not the files of the build VM: the checksums differ." \
            "check the free space in $OS_DEBS_DIR. Then: $new_build"
    fi
    # Into their final folder first, then off the build VM. A build that
    # stops between the two leaves the folder on the build VM, and the
    # check of clean.sh stops the export when it finds that folder.
    mv -- "$incoming"/debs/*.deb "$OS_DEBS_DIR/"
    rm -rf -- "$incoming"
    ssh_build "sudo rm -rf $BUILD_VM_OS_DEBS"
    count=$(wc -l <<<"$got")
    ok "the $count OS packages of this build are in $OS_DEBS_DIR, for the OS-package file of the release"
}

run_clean() {
    local waited=0 state key_option=""
    # The clean's check reads the key once more, right before the export.
    [[ -z $OS_PACKAGES_KEY ]] ||
        key_option="--os-packages-key-sha256 $(sha256sum "$OS_PACKAGES_KEY" | cut -d ' ' -f 1)"
    scp_build "$APPLIANCE_DIR/clean.sh" "$BUILD_USER@${MEHO_BUILD_ADDRESS%/*}:meho-clean.sh"
    # /run is a RAM disk, so the script is not in the OVA. systemd-run
    # starts it outside this SSH session, which the script cuts. Its lines
    # go to the VM's screen (tty1), so a failed check can be read in the
    # vCenter console after SSH is closed. Not "console": on the cloud image
    # that is the serial port. --collect: a failed unit does not keep the
    # name, so a second run after a failure in its step 1 works. Ubuntu
    # mounts /run noexec, so bash reads the script; it is not run.
    ssh_build "sudo install -m 0700 meho-clean.sh /run/meho-clean.sh && rm meho-clean.sh &&
        sudo systemd-run --unit=$CLEAN_UNIT --collect -p TTYPath=/dev/tty1 -p StandardOutput=tty -p StandardError=tty \
            /bin/bash /run/meho-clean.sh --build-user $BUILD_USER --build-hostname $MEHO_BUILD_HOSTNAME $key_option"
    note "the clean script runs on the build VM; waiting for the power-off"
    until [[ $(vm_power_state) == poweredOff ]]; do
        ((waited += 15))
        ((waited < POWER_OFF_WAIT_SECONDS)) ||
            fail "The build VM is still on after $((POWER_OFF_WAIT_SECONDS / 60)) minutes, so clean.sh stopped or its check found something." \
                "open the VM console in vCenter and read the [FAIL] and [LEFT] lines."
        sleep 15
    done
    ok "the build VM is clean and powered off"
}

export_ova() {
    local export_dir=$WORK/export/$VM ovf name file manifest state files=() disks=()
    state=$(vm_power_state)
    [[ $state == poweredOff ]] ||
        fail "The build VM is $state, not powered off." "run the clean step first: --from-step 4."
    govc vm.upgrade -version "$HARDWARE_VERSION" -vm "$VM"
    rm -rf "$WORK/export"
    govc export.ovf -vm "$VM" -sha 0 "$WORK/export" >/dev/null
    ovf=$export_dir/$VM.ovf
    [[ -f $ovf ]] || fail "govc export.ovf wrote no $ovf." "look at the lines above."
    grep -q "<vssd:VirtualSystemType>vmx-$HARDWARE_VERSION</vssd:VirtualSystemType>" "$ovf" ||
        fail "The exported OVF is not at hardware version $HARDWARE_VERSION." \
            "check 'govc object.collect -s $VM config.version' and the ESXi version of the build host."
    "$APPLIANCE_DIR/rewrite-ovf.sh" "$ovf" "$APPLIANCE_DIR/product-section.xml" "$VERSION"
    name=meho-appliance-$VERSION
    manifest=$export_dir/$VM.mf
    rm -f "$manifest"
    for file in "$export_dir"/*; do
        files+=("${file##*/}")
        [[ ${file##*/} == "$VM.ovf" ]] || disks+=("${file##*/}")
    done
    for file in "${files[@]}"; do
        printf 'SHA256(%s)= %s\n' "$file" "$(sha256sum "$export_dir/$file" | cut -d ' ' -f 1)"
    done >"$manifest"
    # An OVA is a tar with the descriptor first, then the manifest.
    tar --format=ustar -C "$export_dir" -cf "$WORK/$name.ova" "$VM.ovf" "$VM.mf" "${disks[@]}"
    (cd "$WORK" && sha256sum "$name.ova" >SHA256SUMS)
    mv -f "$WORK/$name.ova" "$WORK/SHA256SUMS" "$OUT_DIR/"
    govc vm.destroy "$VM"
    ok "wrote $OUT_DIR/$name.ova and $OUT_DIR/SHA256SUMS; the build VM is destroyed"
}

main() {
    parse_options "$@"
    # Only the user of the build writes what the build makes.
    umask 022
    mkdir -p "$OUT_DIR"
    WORK=$(mktemp -d "$OUT_DIR/.build.XXXXXX")
    trap 'rm -rf "$WORK"' EXIT
    check_settings
    trap 'on_error "$?" "$LINENO"' ERR
    prepare_os_packages_key
    # Before step 1, so a folder that is not safe stops the build at once.
    if ((FROM_STEP <= 3)); then
        prepare_os_debs_dir
    fi

    if ((FROM_STEP <= 1)); then
        step "Step 1: the base image"
        download_base_image
        deploy_build_vm
        wait_for_ssh
    fi
    if ((FROM_STEP <= 2)); then
        step "Step 2: the package updates and the form-2 install"
        wait_for_ssh
        update_os
        run_form2_install
    fi
    if ((FROM_STEP <= 3)); then
        step "Step 3: the appliance pieces and the OS hardening"
        add_appliance_pieces
        install_os_packages_key
        harden_os
        collect_os_debs
    fi
    if ((FROM_STEP <= 4)); then
        step "Step 4: clean for copying"
        run_clean
    fi
    step "Step 5: export"
    export_ova
    printf '\nbuild.sh: wrote %s/meho-appliance-%s.ova\n' "$OUT_DIR" "$VERSION"
}

main "$@"
