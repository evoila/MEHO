# shellcheck shell=bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group
#
# Shared paths and output helpers for install.sh. This file is sourced, not run.
#
# The constants below are used by install.sh and the other files in lib/,
# so shellcheck cannot see their use from this file alone.
# shellcheck disable=SC2034

# Tests set MEHO_TEST_ROOT to a temporary folder. Every path on the machine is
# then read and written below that folder, so a test runs without root and
# changes nothing outside it. On a real machine the variable is not set.
HOST_ROOT="${MEHO_TEST_ROOT:-}"

# Paths as they are on the machine. Code that reads or writes them adds
# HOST_ROOT in front; messages and RKE2's settings use them as they are.
readonly MEHO_STATE_DIR=/var/lib/meho
readonly MEHO_CONFIG_DIR=/etc/meho
readonly MEHO_JOIN_TOKEN_FILE=/etc/meho/join-token
readonly MEHO_HOST_PATH=/usr/local/sbin/meho-host
# The files of lib/ that meho-host sources. install.sh copies them here;
# meho-host finds them at ../lib/meho-host from its own folder.
readonly MEHO_HOST_LIB_DIR=/usr/local/lib/meho-host
readonly MEHO_PLACE_VALUES=/etc/meho/values-place.yaml
readonly MEHO_INSTALL_RECORD=/etc/meho/install.json
readonly MEHO_FIRST_LOGIN_FILE=/var/lib/meho/first-login-passwords
readonly MEHO_UNSEAL_KEY_FILE=/var/lib/meho/unseal-key
# The CA of the console certificate. It is not secret: browsers and laptops
# need it to trust the console. It lives with the state of this machine, so
# the appliance's cleaning step removes it with the rest of /var/lib/meho.
readonly MEHO_CONSOLE_CA_FILE=/var/lib/meho/console-ca.crt
readonly MEHO_CLI_PATH=/usr/local/bin/meho
# The lock that install.sh and the meho-host commands that change the machine
# share, so that no two of them change the machine at the same time
# (take_host_lock below). The lock is this folder itself. /run is emptied at
# each boot, and the lock is never held across one.
readonly MEHO_HOST_LOCK=/run/meho
readonly RKE2_CONFIG_FILE=/etc/rancher/rke2/config.yaml
readonly RKE2_KUBECONFIG=/etc/rancher/rke2/rke2.yaml
readonly RKE2_KUBECTL=/var/lib/rancher/rke2/bin/kubectl
readonly RKE2_IMAGES_DIR=/var/lib/rancher/rke2/agent/images
readonly RKE2_MANIFESTS_DIR=/var/lib/rancher/rke2/server/manifests
readonly TRAEFIK_CONFIG_MANIFEST=rke2-traefik-config.yaml

# Files of the download, relative to the folder of install.sh. The layout is
# the one of the form-2 design, section 4. Steps 1 to 3 use the RKE2 files.
# The core install (steps 4 to 6) uses the core files, and --from-disk needs
# only those. The chart file is named by the VERSION file, so lib/core.sh
# checks it.
readonly MEHO_IMAGES_ARCHIVE=images/meho-images.linux-amd64.tar.zst
readonly STORAGE_MANIFEST=storage/local-path-storage.yaml
readonly MEHO_HOST_FILE=meho-host
readonly MEHO_HOST_LIB_FILES=(lib/firewall.sh lib/cis.sh lib/targets.sh)
# The appliance's console banner script. An update of an appliance installs
# it, so an older appliance gets the lines of this version.
readonly APPLIANCE_BANNER_FILE=appliance/banner.sh
readonly VERSION_FILE=VERSION
readonly SINGLE_NODE_VALUES=chart/values-single-node.yaml
readonly HELM_FILE=bin/helm
readonly CLI_FILE=bin/meho
readonly RKE2_DOWNLOAD_FILES=(
    rke2/install.sh
    rke2/rke2.linux-amd64.tar.gz
    rke2/rke2-images.linux-amd64.tar.zst
    rke2/sha256sum-amd64.txt
    "$MEHO_IMAGES_ARCHIVE"
    "$STORAGE_MANIFEST"
    "$MEHO_HOST_FILE"
    "$APPLIANCE_BANNER_FILE"
)
readonly CORE_DOWNLOAD_FILES=("$VERSION_FILE" "$SINGLE_NODE_VALUES" "$HELM_FILE" "$CLI_FILE")
readonly DOWNLOAD_FILES=("${RKE2_DOWNLOAD_FILES[@]}" "${CORE_DOWNLOAD_FILES[@]}")

readonly HELM_RELEASE=meho
readonly HELM_NAMESPACE=meho

readonly RKE2_LOG_COMMAND="journalctl -u rke2-server -e"

ok() { printf '[ok]   %s\n' "$*"; }

warn() { printf '[WARN] %s\n' "$*" >&2; }

note() { printf '[note] %s\n' "$*"; }

step() { printf '\n== %s\n' "$*"; }

# fail <problem> <fix>: print one [FAIL] line that says what is wrong and
# what to do about it, then stop with exit code 1.
fail() {
    printf '[FAIL] %s Fix: %s\n' "$1" "$2" >&2
    exit 1
}

# take_host_lock: hold MEHO_HOST_LOCK until install.sh ends. Every meho-host
# command that changes the machine takes the same lock, with its own copy of
# this function; unseal, check and support-bundle do not. Without the lock,
# an update that read the install record could write an old list of target
# networks back after meho-host changed it, and meho-host certificate and
# the update could both write the CA file. A second run does not wait: it
# stops at once, before it reads or changes anything. flock holds the lock
# on the open folder, so it ends with the process, also after a crash. The
# processes that install.sh starts end before it does, so none of them
# keeps the lock.
take_host_lock() {
    local lock="${HOST_ROOT}${MEHO_HOST_LOCK}" problem="" remove
    command -v flock >/dev/null ||
        fail "the command flock is missing, so install.sh cannot make sure that no meho-host command changes the machine at the same time. Nothing was changed." \
            "install the package util-linux, then run install.sh again."
    # The lock is the folder itself, not a file in it: there is no file
    # that a link or a second name could lead to, and nothing to clean up.
    # flock takes a lock on a folder that is open only for reading, so only
    # root may open it: root's, mode 0700, and no link. mkdir makes a new
    # folder with mode 0700 at once. -m sets the mode of the last folder
    # only, which is the one that counts: /run is root's and always there.
    # A folder in another state is not repaired: the run stops.
    if [[ ! -e $lock && ! -L $lock ]]; then
        # shellcheck disable=SC2174
        mkdir -p -m 0700 "$lock"
    fi
    if [[ -L $lock ]]; then
        problem="is a link"
    elif [[ ! -d $lock ]]; then
        problem="is not a folder"
    elif [[ $(stat -c %u "$lock") != "$EUID" ]]; then
        problem="belongs to the user $(stat -c %U "$lock")"
    elif [[ $(stat -c %a "$lock") != 700 ]]; then
        problem="has mode $(stat -c %a "$lock")"
    fi
    if [[ -n $problem ]]; then
        # Nothing here checks what is at that path, so the advice deletes
        # nothing that could hold data: rmdir removes only an empty folder,
        # and mv -n moves a link or a file aside, never what a link points
        # to, and never over a file that is there already.
        if [[ -d $lock && ! -L $lock ]]; then
            remove="When the folder is empty, remove it with 'sudo rmdir $MEHO_HOST_LOCK', which never deletes a file."
        else
            remove="When no program needs it, move it aside with 'sudo mv -n $MEHO_HOST_LOCK $MEHO_HOST_LOCK.old', which deletes nothing and never replaces a file."
        fi
        fail "the lock folder $MEHO_HOST_LOCK $problem. The lock must be a folder of root with mode 700, so that no other account can hold it. Nothing was changed." \
            "make sure that no install.sh or meho-host command runs, and look at it with 'sudo ls -la $MEHO_HOST_LOCK'. $remove A restart of the machine also empties /run. Then run install.sh again."
    fi
    exec {MEHO_HOST_LOCK_FD}<"$lock"
    flock -n "$MEHO_HOST_LOCK_FD" ||
        fail "another install.sh or meho-host command changes this machine now (lock $MEHO_HOST_LOCK). Nothing was changed." \
            "run install.sh again after the other command ends."
}

# usage_error <message>: wrong options; stop with exit code 2.
usage_error() {
    printf 'install.sh: %s\n' "$1" >&2
    printf "Run 'install.sh --help' to see the options.\n" >&2
    exit 2
}

# write_root_file <path on the machine> <mode>: write stdin to the file in
# one step, so a reader never sees half a file.
write_root_file() {
    local target="${HOST_ROOT}$1" mode=$2 temporary
    mkdir -p "${target%/*}"
    temporary=$(mktemp "${target}.XXXXXX")
    cat >"$temporary"
    chmod "$mode" "$temporary"
    mv -f "$temporary" "$target"
}

# join_by <separator> <item>...: print the items with the separator between them.
join_by() {
    local separator=$1 joined
    shift
    joined=${1-}
    shift || true
    local item
    for item in "$@"; do
        joined+="${separator}${item}"
    done
    printf '%s' "$joined"
}
