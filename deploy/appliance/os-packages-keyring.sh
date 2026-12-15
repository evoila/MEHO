#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group
#
# os-packages-keyring.sh: check evoila's public key for the OS-package file
# and make the package that installs it on the appliance,
# meho-os-packages-keyring.
#
# Usage: os-packages-keyring.sh <version> <public-key-file> <out-dir>
#
# <public-key-file> is armored (gpg --armor --export), as
# os-packages-key.asc holds it. It holds one key, or two during a key
# change: the key that signs now and the next one. apt accepts a signature
# of any key in the keyring.
#
# build.sh installs the package into the OVA, and os-packages.sh puts it
# into every OS-package file. install.sh --os-packages upgrades the
# installed packages from that file, so a newer keyring package replaces
# the key on an installed appliance. apt checks it with the key the
# appliance has.
#
# Writes into <out-dir>:
#   meho-os-packages.gpg                       the binary keyring
#   meho-os-packages-keyring_<v>_all.deb       only that file, as
#       /etc/apt/keyrings/meho-os-packages.gpg, root, 0644. Not a
#       configuration file: install.sh upgrades with --force-confold, which
#       would keep an old one.
# <v> is <version> with "~" for the first "-" and "." for any other, so a
# pre-release sorts before its release (0.50.0~rc.1 < 0.50.0).
#
# Settings, from the environment:
#   MEHO_OS_PACKAGES_KEY_FINGERPRINT  one of the keys must have it
#   MEHO_RELEASE=1                    a release: the fingerprint is required,
#                                     and a test key (user id with
#                                     "TEST KEY") or a key with an expiry
#                                     date stops
#
# Exit codes:
#   0  written
#   1  the key file is wrong; the [FAIL] line says what to fix
#   2  wrong usage

set -Eeuo pipefail

readonly PACKAGE=meho-os-packages-keyring
# MEHO_OS_PACKAGES_KEYRING in deploy/linux-server/lib/update.sh.
readonly KEYRING=/etc/apt/keyrings/meho-os-packages.gpg

fail() {
    printf '[FAIL] %s\n' "$1" >&2
    [[ -z ${2:-} ]] || printf '       To fix: %s\n' "$2" >&2
    exit 1
}

usage_error() {
    printf 'os-packages-keyring.sh: %s\nUsage: os-packages-keyring.sh <version> <public-key-file> <out-dir>\n' "$1" >&2
    exit 2
}

# deb_version <version>: see the header.
deb_version() {
    local version=${1/-/\~}
    printf '%s\n' "${version//-/.}"
}

main() {
    [[ $# -eq 3 ]] || usage_error "expected 3 arguments."
    local version=$1 file=$2 out_dir=$3
    [[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] ||
        usage_error "the version '$version' is not like 0.36.0."
    local tool
    for tool in gpg dpkg-deb; do
        command -v "$tool" >/dev/null || fail "$tool is not installed." "install it."
    done
    local release="" want=${MEHO_OS_PACKAGES_KEY_FINGERPRINT:-}
    [[ ${MEHO_RELEASE:-} != 1 ]] || release=1
    want=${want// /}
    want=${want^^}
    if [[ (-n $release || -n $want) && ! $want =~ ^[0-9A-F]{40}$ ]]; then
        fail "The fingerprint of the real signing key is not set up." \
            "ask the release owner to set the variable MEHO_OS_PACKAGES_KEY_FINGERPRINT (40 hex digits)."
    fi
    [[ -r $file ]] || fail "The public key file $file cannot be read." "check the path."

    # Not local: the EXIT trap runs after main returns.
    work=$(mktemp -d)
    trap 'gpgconf --kill gpg-agent >/dev/null 2>&1 || true; rm -rf "$work"' EXIT
    export GNUPGHOME=$work/gnupg
    mkdir -m 700 "$GNUPGHOME"
    local keys count fingerprints
    keys=$(gpg --batch --yes --dearmor --output "$work/keyring.gpg" "$file" 2>/dev/null &&
        gpg --batch --show-keys --with-colons "$work/keyring.gpg" 2>/dev/null) ||
        fail "gpg cannot read the public key in $file." "put evoila's public key there, armored (gpg --armor --export)."
    if awk -F: '$1 == "sec" || $1 == "ssb" { found = 1 } END { exit !found }' <<<"$keys"; then
        fail "The file $file holds a secret key." \
            "put only the public key there (gpg --armor --export). The secret key is no longer secret: make a new key."
    fi
    count=$(awk -F: '$1 == "pub" { n++ } END { print n + 0 }' <<<"$keys")
    ((count == 1 || count == 2)) ||
        fail "The file $file holds $count keys. It holds evoila's public key, and during a key change also the next key: one or two keys." \
            "put only those keys there, exported with one command (gpg --armor --export <fingerprint> [<fingerprint>])."
    if [[ -n $release ]] && awk -F: '$1 == "uid" && toupper($10) ~ /TEST KEY/ { found = 1 } END { exit !found }' <<<"$keys"; then
        fail "The public key in $file is a test key. A release never gets a test key." \
            "put evoila's real public key there."
    fi
    # Field 7 of the "pub" line is the expiry date; empty means never.
    if [[ -n $release ]] && awk -F: '$1 == "pub" && $7 != "" { found = 1 } END { exit !found }' <<<"$keys"; then
        fail "A public key in $file has an expiry date. A release needs keys that never expire: after that date apt refuses the OS updates of every appliance that has the key." \
            "put a key without an expiry date there (docs/RELEASING.md, \"Set up the signing key once\")."
    fi
    # The fingerprint of each primary key: the "fpr" line right after "pub".
    fingerprints=$(awk -F: '$1 == "pub" { primary = 1; next } primary && $1 == "fpr" { print $10; primary = 0 }' <<<"$keys")
    [[ -z $want ]] || grep -qxF "$want" <<<"$fingerprints" ||
        fail "The public key file $file does not hold the signing key $want. It holds: $(paste -sd ' ' <<<"$fingerprints")." \
            "put the public key of the signing key there, or correct the variable MEHO_OS_PACKAGES_KEY_FINGERPRINT."

    local package_version tree=$work/tree deb
    package_version=$(deb_version "$version")
    install -d -m 0755 "$tree/DEBIAN" "$tree${KEYRING%/*}"
    install -m 0644 "$work/keyring.gpg" "$tree$KEYRING"
    cat >"$tree/DEBIAN/control" <<EOT
Package: $PACKAGE
Version: $package_version
Architecture: all
Maintainer: evoila MEHO <security@meho.ai>
Section: misc
Priority: optional
Description: evoila's public key for the OS updates of the MEHO appliance
 The keyring that install.sh --os-packages checks the OS-package file with.
EOT
    chmod 0644 "$tree/DEBIAN/control"
    mkdir -p "$out_dir"
    deb=$out_dir/${PACKAGE}_${package_version}_all.deb
    dpkg-deb --root-owner-group --build "$tree" "$deb" >/dev/null ||
        fail "dpkg-deb could not build $deb. Its message is above." "check the free space in $out_dir."
    install -m 0644 "$work/keyring.gpg" "$out_dir/meho-os-packages.gpg"
    printf '[ok]   %s %s holds the public key(s) %s\n' "$PACKAGE" "$package_version" "$(paste -sd ' ' <<<"$fingerprints")"
}

main "$@"
