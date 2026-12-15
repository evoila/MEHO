#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group
#
# os-debs.sh: download the OS packages of the appliance build, for the
# OS-package file of the release (../os-packages.sh).
#
# Usage: os-debs.sh <dir>
#
# harden.sh --os-debs <dir> runs it on the build VM as root, right before
# the firewall blocks the way to the Ubuntu archive. It downloads every
# installed package, in its installed version, into <dir>. apt-get download
# does it, so apt checks each file against the signed package lists of the
# Ubuntu archive.
#
# The release signs these files. So only root ever writes <dir>:
#   - only root can change the way to <dir>: every folder from the root of
#     the machine down to the folder that holds <dir> belongs to root, and
#     the group and others cannot write it (closed-path.sh). A folder like
#     /tmp is refused. The check follows links and runs before the download;
#   - <dir> is made new for each run, for root only. A folder of an earlier
#     run goes first, when it holds nothing but .deb files;
#   - apt downloads as root, not as its own user _apt;
#   - at the end other users can read <dir> and its files, not write them.
#
# Every installed package, not only the updates of the build day: the update
# of an appliance (install.sh --os-packages) installs only from the
# OS-package file. So the file brings every package that an older appliance
# may have in an older version, also an appliance from an older base image.
#
# A package is left out when no apt source offers its installed version:
#   - a package installed from a file, like meho-os-packages-keyring, which
#     os-packages.sh adds itself;
#   - a package the Ubuntu archive no longer has in this version, like the
#     kernel of the base image after a newer kernel came.
# A [note] line names them.
#
# Exit codes:
#   0  the packages are in <dir>
#   1  a step failed; the [FAIL] line says what to fix
#   2  wrong usage

set -Eeuo pipefail

# Tests set MEHO_TEST_ROOT to the root folder of their fake build VM, like
# harden.sh. The check of the way to <dir> then starts at that folder. On a
# real machine it is not set.
HOST_ROOT="${MEHO_TEST_ROOT:-}"

# shellcheck source=/dev/null
source "$(dirname -- "${BASH_SOURCE[0]}")/closed-path.sh"

ok() { printf '[ok]   %s\n' "$*"; }

note() { printf '[note] %s\n' "$*"; }

fail() {
    printf '[FAIL] %s Fix: %s\n' "$1" "$2" >&2
    exit 1
}

on_error() {
    if ((BASHPID != $$)); then
        exit "$1"
    fi
    fail "os-debs.sh stopped at line $2: a command failed with exit code $1." \
        "read the lines above, correct the cause and run the build again from step 3."
}

# installed_packages: one line "<package>=<version>" for each installed
# package, as apt-get download takes it. dpkg-query prints three letters for
# the state of a package; the second is "i" when it is installed ("ii", and
# "hi" for a package on hold). A removed package that left its configuration
# files behind ("rc") is not installed.
installed_packages() {
    local list
    # The ${...} are dpkg-query's field names, not shell expansions.
    # shellcheck disable=SC2016
    list=$(dpkg-query -W -f='${db:Status-Abbrev}\t${binary:Package}\t${Version}\n') ||
        fail "dpkg-query could not list the installed packages." "read its message above."
    awk -F'\t' 'substr($1, 2, 1) == "i" && $2 != "" && $3 != "" { print $2 "=" $3 }' <<<"$list" | LC_ALL=C sort
}

# offered_versions <package>...: one line "<name>=<version>" for each version
# that an apt source offers. apt-cache madison prints
# "<name> | <version> | <source>", and never the installed version when no
# source has it. A source of packages ends in "Packages".
offered_versions() {
    local table
    table=$(apt-cache madison "$@") ||
        fail "apt-cache could not read the package lists." "run 'apt-get update' on the build VM and read its message."
    awk -F'[|]' '$3 ~ / Packages *$/ { gsub(/ /, "", $1); gsub(/ /, "", $2); print $1 "=" $2 }' <<<"$table"
}

# new_folder <dir>: make <dir> new, for root only, at the end of a way that
# only root can change, and put its real path into FOLDER. Without root (the
# tests), the user who runs the script counts like root.
FOLDER=""
new_folder() {
    local dir=${1%/} other
    closed_path "$(dirname -- "$dir")" "${HOST_ROOT:-/}" no ||
        fail "$CLOSED_PATH_WHY So the OS packages are not safe in $dir." \
            "use a folder under /var/lib on the build VM, where only root can change every folder of the path."
    dir=${CLOSED_PATH%/}/${dir##*/}
    if [[ -e $dir || -L $dir ]]; then
        [[ -d $dir && ! -L $dir ]] ||
            fail "$dir exists and is not a folder." "look at it on the build VM and remove it, then run the build again from step 3."
        other=$(find "$dir" -mindepth 1 ! \( -type f -name '*.deb' \) -print -quit)
        [[ -z $other ]] ||
            fail "$dir holds $other, which is not a .deb file of an earlier build." \
                "look at the folder on the build VM and remove it, then run the build again from step 3."
        rm -rf -- "$dir"
    fi
    mkdir -m 0700 -- "$dir"
    FOLDER=$dir
}

main() {
    [[ $# -eq 1 && -n $1 && $1 != -* ]] || {
        printf 'os-debs.sh: it needs one argument.\nUsage: os-debs.sh <dir>\n' >&2
        exit 2
    }
    local dir=$1 tool
    for tool in dpkg-query apt-cache apt-get; do
        command -v "$tool" >/dev/null 2>&1 || fail "$tool is not installed." "run this script on the build VM."
    done
    trap 'on_error "$?" "$LINENO"' ERR

    # Each function prints its own [FAIL] line.
    local list installed=() names=() package line
    list=$(installed_packages) || exit 1
    [[ -z $list ]] || mapfile -t installed <<<"$list"
    ((${#installed[@]} > 0)) ||
        fail "dpkg-query lists no installed package." "run 'dpkg-query -W' on the build VM and read its output."
    # "libc6:amd64=2.39" gives the name "libc6": apt-cache prints the name
    # without the architecture.
    for package in "${installed[@]}"; do
        names+=("${package%%[:=]*}")
    done
    local -A offered=()
    list=$(offered_versions "${names[@]}") || exit 1
    while IFS= read -r line; do
        [[ -z $line ]] || offered[$line]=1
    done <<<"$list"

    local wanted=() left=() name
    for package in "${installed[@]}"; do
        name=${package%%[:=]*}
        if [[ -n ${offered[$name=${package#*=}]:-} ]]; then
            wanted+=("$package")
        else
            left+=("${package%%=*}")
        fi
    done
    ((${#wanted[@]} > 0)) ||
        fail "No apt source offers the installed version of any package, so there is no OS package to download." \
            "run 'apt-get update' on the build VM and read its message, then run the build again from step 3."

    new_folder "$dir"
    dir=$FOLDER
    # As root, apt would download as its own user _apt, who cannot write the
    # folder. With the user root it downloads as root and prints no warning.
    (cd -- "$dir" && apt-get -o APT::Sandbox::User=root download -q "${wanted[@]}" >/dev/null) ||
        fail "apt-get could not download the OS packages." \
            "check that the build VM reaches the Ubuntu archive (archive.ubuntu.com and security.ubuntu.com over HTTP) and read apt-get's message above; then run the build again from step 3."
    local files=("$dir"/*.deb)
    [[ -e ${files[0]} ]] || files=()
    ((${#files[@]} == ${#wanted[@]})) ||
        fail "apt-get downloaded ${#files[@]} files for ${#wanted[@]} packages." \
            "look at $dir on the build VM, then run the build again from step 3."
    # The build user can read them, not write them: it copies them to the
    # runner.
    chmod 0755 -- "$dir"
    chmod 0644 -- "${files[@]}"
    ok "downloaded ${#wanted[@]} OS packages, each in its installed version, to $dir"
    ((${#left[@]} == 0)) ||
        note "left out, because no apt source offers the installed version: ${left[*]}"
}

main "$@"
