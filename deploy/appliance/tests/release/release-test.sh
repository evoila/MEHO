#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group
#
# release-test.sh: the steps of the appliance release test (#4816), which
# .github/workflows/release-test-appliance.yml runs on the lab runner. Each
# command does one step, as an admin does it, and prints [ok] or [FAIL].
#
#   import <vm> <ova> <address/prefix> <host name> <admin network>
#       govc import.spec writes the options file of the OVA, wizard.py fills
#       in the wizard fields, govc import.ova imports it, and the VM starts.
#   first-login <address>
#       The first Linux login as admin (first-login.exp) changes the expired
#       wizard password. Then wait until first start is done.
#   root <address> <command>...
#       Run a command as root on the appliance: sudo -S reads the admin
#       password from standard input.
#   admin-network <address> <range>
#       Change the appliance's admin network with meho-host, and answer its
#       question when the new range leaves out this machine. meho-host's
#       output is shown only on a failure, with every IPv4 address hidden.
#   host-check <address>
#       meho-host check --json: no red line, and the firewall and the CIS
#       profile lines are ok. Prints names and states only: a detail can
#       name the host.
#   ports <address> <ssh: open|closed>
#       Scan every TCP port from here. Only 80 and 443 may answer, and 22
#       only when it is open for this address; then 22 must refuse a
#       password.
#   cis <address> [<address of the appliance with the CIS files>]
#       Scan the appliance with OpenSCAP and the MEHO tailoring, as the build
#       does. Prints one line per rule: "<result> <rule>". With a second
#       address, the scan uses that appliance's CIS files, copied first: an
#       update does not replace them, so an updated appliance has the old
#       release's rules.
#   not-worse <fresh list> <updated list>
#       Compare two cis lists. Fails when a rule passes on the fresh
#       appliance and not on the updated one.
#   secrets <address>
#       One line per Secret of the meho namespace: "<name> <sha256 of its
#       data>". Helm's own release records are left out. The data stays on
#       the appliance: only the hash leaves it.
#   secrets-kept <before> <after>
#       Fails when a Secret of the before list is gone or has other data.
#   dns <address> <host name>
#       Fails unless the host name resolves to <address> through DNS, asked
#       on the appliance as install.sh asks: an entry in /etc/hosts does
#       not count. Refuses a name that holds an IPv4 address: the update's
#       output hides addresses, which would cut the name and show the rest.
#   update <address> <form-2 download> <OS-package file> <version>
#       Update the appliance as the guide says: copy both files, unpack the
#       download, run install.sh --os-packages --confirm-backup. Restart
#       when the new packages ask for it, then wait until meho-host check
#       has no red line. IPv4 addresses in install.sh's output are hidden.
#   no-old-vms
#       Stop when VMs of an earlier test run (meho-release-test-*) are still
#       there: they hold the test addresses.
#   destroy <vm>...
#       Delete the test VMs that exist. A VM that is not there is fine; a
#       failed lookup is not.
#
# Environment: govc's GOVC_* settings; MEHO_TEST_SSH_KEY_FILE (the private
# test key; its public key is next to it as .pub); MEHO_TEST_KNOWN_HOSTS;
# MEHO_ADMIN_OLD_PASSWORD (the wizard password) and MEHO_ADMIN_NEW_PASSWORD;
# for import also MEHO_TEST_NTP, MEHO_TEST_GATEWAY and MEHO_TEST_DNS.
# A restart after the update needs no person: the appliance opens OpenBao
# by itself by default.
#
# Exit codes: 0 done; 1 a step failed; 2 wrong usage.

set -Eeuo pipefail

HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
readonly HERE
# Tests make these short.
FIRST_LOGIN_WAIT=${MEHO_TEST_FIRST_LOGIN_WAIT:-2400}
FIRST_START_WAIT=${MEHO_TEST_FIRST_START_WAIT:-3600}
POLL=${MEHO_TEST_POLL:-20}
UPDATE_WAIT=${MEHO_TEST_UPDATE_WAIT:-1800}
readonly DONE_FILE=/var/lib/meho/firststart.done
readonly FAILED_FILE=/var/lib/meho/firststart/failed
readonly CIS_DIR=/opt/meho/appliance/cis
readonly CIS_PROFILE=xccdf_com.evoila.meho_profile_appliance
readonly CIS_DATA_STREAM=ssg-ubuntu2404-ds.xml
readonly RULE_PREFIX=xccdf_org.ssgproject.content_rule_
# Tests put a stand-in here.
readonly KUBECTL=${MEHO_TEST_KUBECTL:-/var/lib/rancher/rke2/bin/kubectl --kubeconfig /etc/rancher/rke2/rke2.yaml}
readonly REBOOT_REQUIRED_FILE=/run/reboot-required
readonly BOOT_ID_FILE=/proc/sys/kernel/random/boot_id
readonly INSTALL_RECORD=/etc/meho/install.json
# Its version is the release's version, as os-packages-keyring.sh writes it.
readonly KEYRING_PACKAGE=meho-os-packages-keyring

ok() { printf '[ok]   %s\n' "$*"; }
fail() {
    printf '[FAIL] %s\n' "$*" >&2
    exit 1
}
usage() {
    sed -n '/^#   import/,/^# Exit/p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//' >&2
    exit 2
}

ssh_admin() {
    ssh -i "$MEHO_TEST_SSH_KEY_FILE" -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=10 \
        -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$MEHO_TEST_KNOWN_HOSTS" \
        "admin@$1" "${@:2}"
}

scp_admin() {
    scp -q -i "$MEHO_TEST_SSH_KEY_FILE" -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=10 \
        -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$MEHO_TEST_KNOWN_HOSTS" "$@"
}

readonly IPV4_RE='[0-9]+(\.[0-9]+){3}'
hide_addresses() { sed -E "s/$IPV4_RE/<address>/g"; }

command_import() {
    (($# == 5)) || usage
    local vm=$1 ova=$2 spec options
    work=$(mktemp -d)
    # The options file holds the wizard password. work is global: the trap
    # runs after this function has returned.
    trap 'rm -rf "$work"' EXIT
    spec=$work/spec.json
    options=$work/options.json
    govc import.spec "$ova" >"$spec" || fail "govc import.spec could not read $ova."
    MEHO_TEST_ADDRESS=$3 MEHO_TEST_HOSTNAME=$4 MEHO_TEST_ADMIN_NETWORK=$5 \
        MEHO_TEST_ADMIN_PASSWORD=$MEHO_ADMIN_OLD_PASSWORD \
        MEHO_TEST_SSH_KEY=$(<"$MEHO_TEST_SSH_KEY_FILE.pub") \
        python3 "$HERE/wizard.py" options "$spec" "$vm" >"$options"
    govc import.ova -name "$vm" -options "$options" "$ova" >/dev/null ||
        fail "govc import.ova could not import $ova as $vm."
    govc vm.power -on "$vm" >/dev/null || fail "govc could not power on $vm."
    ok "imported $vm with the wizard fields and powered it on"
}

command_first_login() {
    (($# == 1)) || usage
    local address=$1 rc failed deadline
    # The real time: each try can take its own ten seconds or more.
    deadline=$((SECONDS + FIRST_LOGIN_WAIT))
    # Until first start has made the admin account, SSH lets nobody in.
    while :; do
        rc=0
        "$HERE/first-login.exp" "$address" "$MEHO_TEST_SSH_KEY_FILE" "$MEHO_TEST_KNOWN_HOSTS" || rc=$?
        ((rc == 0)) && break
        ((rc == 1)) || fail "the first login as admin was refused; the line above says why."
        ((SECONDS < deadline)) ||
            fail "admin could not log in over SSH within $((FIRST_LOGIN_WAIT / 60)) minutes. Open the VM console in vCenter and read the first start's [FAIL] line. No [FAIL] line: check that the admin network holds the address this machine's SSH comes from."
        sleep "$POLL"
    done
    ok "the first login changed the expired wizard password"
    deadline=$((SECONDS + FIRST_START_WAIT))
    # /var/lib/meho is for root only, so both files are read through sudo.
    until command_root "$address" test -e "$DONE_FILE"; do
        if failed=$(command_root "$address" cat "$FAILED_FILE" 2>/dev/null) && [[ -n $failed ]]; then
            fail "first start stopped: $failed"
        fi
        ((SECONDS < deadline)) || fail "first start was not done within $((FIRST_START_WAIT / 60)) minutes."
        sleep "$POLL"
    done
    ok "first start is done"
}

command_root() {
    (($# >= 2)) || usage
    local address=$1
    shift
    # -p '' keeps sudo's prompt out of the output. printf %q keeps each
    # argument whole on the far side.
    printf '%s\n' "$MEHO_ADMIN_NEW_PASSWORD" | ssh_admin "$address" "sudo -S -p '' $(printf '%q ' "$@")"
}

command_admin_network() {
    (($# == 2)) || usage
    local out
    # meho-host asks "Type yes" when the new range leaves out the SSH client,
    # and its warning names the address that SSH comes from: a lab address,
    # and the job log is public. So its output is kept, and shown only on a
    # failure, with every IPv4 address hidden.
    # shellcheck disable=SC2016 # $1 is the remote sh's argument
    if ! out=$(command_root "$1" sh -c 'echo yes | meho-host admin-network "$1"' sh "$2" 2>&1); then
        hide_addresses <<<"$out" >&2
        fail "meho-host admin-network failed; its output is above, with the addresses hidden."
    fi
    ok "meho-host changed the admin network"
}

command_host_check() {
    (($# == 1)) || usage
    local json rc=0
    json=$(command_root "$1" meho-host check --json) || rc=$?
    python3 -c '
import json, sys
checks = {c["name"]: c["status"] for c in json.loads(sys.argv[1])["checks"]}
for name, status in checks.items():
    print(f"  {name}: {status}")
bad = [n for n in ("firewall", "cis-profile") if checks.get(n) != "ok"]
sys.exit(f"[FAIL] not ok: {bad}" if bad else 0)
' "$json" || exit 1
    ((rc == 0)) || fail "meho-host check on $1 has a red line."
    ok "meho-host check: no red line; the firewall and the CIS profile are ok"
}

command_ports() {
    (($# == 2)) || usage
    local address=$1 ssh=$2 want scan open methods
    case $ssh in
        open) want="22 80 443" ;;
        closed) want="80 443" ;;
        *) usage ;;
    esac
    # A connect scan of every TCP port: it needs no root. Ports the firewall
    # drops show as filtered and are left out by --open.
    scan=$(nmap -Pn -n -sT -p- --open -T4 --max-retries 1 -oG - "$address") ||
        fail "nmap could not scan $address."
    open=$({ grep -o '[0-9]*/open/tcp' <<<"$scan" || true; } | cut -d/ -f1 | sort -n | xargs)
    [[ $open == "$want" ]] ||
        fail "the open TCP ports of $address are '${open:-none}', not '$want'."
    ok "only the TCP ports $want answer"
    [[ $ssh == open ]] || return 0
    # Offer no key: the server's answer lists the ways it would let us in.
    methods=$(ssh -o PubkeyAuthentication=no -o BatchMode=yes -o ConnectTimeout=10 \
        -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        "admin@$address" true 2>&1 | grep -o 'Permission denied ([^)]*)' || true)
    [[ -n $methods ]] || fail "SSH on $address gave no 'Permission denied' answer without a key."
    [[ $methods != *password* && $methods != *keyboard-interactive* ]] ||
        fail "SSH on $address offers a password login: $methods."
    ok "SSH takes keys only: $methods"
}

command_cis() {
    (($# == 1 || $# == 2)) || usage
    local scan lines dir=$CIS_DIR file
    if (($# == 2)); then
        dir=/home/admin/cis-candidate
        # work is global: the trap runs after this function has returned.
        work=$(mktemp -d)
        trap 'rm -rf "$work"' EXIT
        ssh_admin "$1" "mkdir -p $dir" || fail "could not make $dir on $1."
        for file in tailoring.xml "$CIS_DATA_STREAM"; do
            command_root "$2" cat "$CIS_DIR/$file" >"$work/$file" || fail "could not read $CIS_DIR/$file on $2."
            scp_admin "$work/$file" "admin@$1:$dir/" || fail "could not copy $file to $1."
        done
    fi
    # oscap exits 2 when a rule fails: that is a result, not an error.
    # shellcheck disable=SC2016 # $1, $2 and $3 are the remote sh's arguments
    scan=$(command_root "$1" sh -c 'oscap xccdf eval --tailoring-file "$1/tailoring.xml" --profile "$2" "$1/$3" || [ $? -eq 2 ]' \
        sh "$dir" "$CIS_PROFILE" "$CIS_DATA_STREAM") || fail "oscap could not scan $1."
    # oscap prints "Rule<CR><TAB><id>" and "Result<CR><TAB><result>" per rule.
    lines=$(tr -d '\r' <<<"$scan" | awk -F'\t' -v prefix="$RULE_PREFIX" '
        $1 == "Rule" { rule = $2; sub("^" prefix, "", rule) }
        $1 == "Result" { print $2, rule }')
    [[ -n $lines ]] || fail "the scan of $1 has no rule results."
    printf '%s\n' "$lines"
}

command_not_worse() {
    (($# == 2)) || usage
    local worse
    # A rule that passes on the fresh appliance and is missing from the
    # updated one's list counts as worse too.
    worse=$(awk 'NR == FNR { if ($1 == "pass") passed[$2] = 1; next }
        { seen[$2] = 1 } ($2 in passed) && $1 != "pass" { print $2 ": " $1 }
        END { for (rule in passed) if (!(rule in seen)) print rule ": missing" }' "$1" "$2")
    [[ -z $worse ]] ||
        fail "these CIS rules pass on the fresh appliance and not on the updated one: $(xargs <<<"$worse")"
    ok "the updated appliance passes every CIS rule the fresh one passes"
}

command_secrets() {
    (($# == 1)) || usage
    local lines
    # One kubectl call; go-template sorts the keys of .data. Each Secret's
    # data is hashed on the appliance. pipefail and the hash check: a read
    # or a hash that fails partway must not give a short list.
    # shellcheck disable=SC2016 # the template, $name and $hash are for the remote bash
    lines=$(command_root "$1" bash -c 'set -o pipefail; '"$KUBECTL"' -n meho get secrets --field-selector type!=helm.sh/release.v1 \
        -o go-template="{{range .items}}{{.metadata.name}} {{range \$k, \$v := .data}}{{\$k}}={{\$v}};{{end}}{{\"\\n\"}}{{end}}" |
        while read -r name data; do hash=$(printf %s "$data" | sha256sum) || exit 1; printf "%s %s\n" "$name" "${hash%% *}"; done') ||
        fail "could not read the Secrets of $1."
    [[ -n $lines ]] || fail "$1 has no Secrets in the meho namespace."
    printf '%s\n' "$lines"
}

command_secrets_kept() {
    (($# == 2)) || usage
    local changed
    changed=$(awk 'NR == FNR { after[$1] = $2; next }
        !($1 in after) { print $1 " (gone)"; next }
        after[$1] != $2 { print $1 " (other data)" }' "$2" "$1")
    [[ -z $changed ]] || fail "the update did not keep these Secrets: $(xargs <<<"$changed")"
    ok "the update kept all $(wc -l <"$1" | xargs) Secrets of the meho namespace"
}

command_dns() {
    (($# == 2)) || usage
    local answer
    # The message does not name it: the log's mask covers only the whole name.
    [[ ! $2 =~ $IPV4_RE ]] ||
        fail "the host name of $1 holds an IPv4 address. Use a name without one (the secret MEHO_TEST_HOSTNAME_C)."
    # As dns_addresses in deploy/linux-server/lib/checks.sh: systemd-resolved
    # answers from /etc/hosts too, unless asked with --synthesize=no. Only
    # the addresses of the answer count, not the name in it.
    # shellcheck disable=SC2016 # $1 is the remote sh's argument
    answer=$(command_root "$1" sh -c 'if systemctl is-active --quiet systemd-resolved; then resolvectl query --legend=no --synthesize=no --cache=no -4 "$1" | sed -e "s/^[^ ]*: //" -e "s/([^)]*)//g"; else getent -s dns ahostsv4 "$1" | awk "{ print \$1 }"; fi' \
        sh "$2" 2>/dev/null) || true
    grep -oE "$IPV4_RE" <<<"$answer" | grep -xF -- "$1" >/dev/null ||
        fail "$2 does not resolve to $1 through DNS on $1. Ask the lab owner to create the A record (the secret MEHO_TEST_HOSTNAME_C)."
    ok "$2 resolves to $1 through DNS"
}

command_update() {
    (($# == 4)) || usage
    local address=$1 download=$2 packages=$3 version=$4 folder deadline boot now rc=0 record installed deb
    folder=$(basename "$download" .tar)
    scp_admin "$download" "$packages" "admin@$address:" || fail "could not copy the two files to $address."
    ssh_admin "$address" tar -xf "$(basename "$download")" || fail "could not unpack $(basename "$download") on $address."
    # shellcheck disable=SC2016 # $1 and $2 are the remote sh's arguments
    command_root "$address" sh -c 'cd "$1" && ./install.sh --os-packages "$2" --confirm-backup' \
        sh "/home/admin/$folder" "/home/admin/$(basename "$packages")" 2>&1 | hide_addresses || rc=$?
    ((rc == 0)) || fail "install.sh --os-packages failed on $address; its output is above, with the addresses hidden."
    ok "install.sh --os-packages updated $address"
    deadline=$((SECONDS + UPDATE_WAIT))
    # test -e: 0 a restart is asked for, 1 not; anything else (255: SSH
    # failed) is no answer.
    rc=0
    command_root "$address" test -e "$REBOOT_REQUIRED_FILE" || rc=$?
    ((rc <= 1)) || fail "could not check whether $address asks for a restart."
    if ((rc == 0)); then
        # A new boot id shows the restart is done; before it, a check could
        # still reach the old boot. The connection drops while it goes down.
        boot=$(command_root "$address" cat "$BOOT_ID_FILE") || fail "could not read the boot id of $address."
        command_root "$address" systemctl reboot || true
        until now=$(command_root "$address" cat "$BOOT_ID_FILE" 2>/dev/null) && [[ $now != "$boot" ]]; do
            ((SECONDS < deadline)) || fail "$address did not come back within $((UPDATE_WAIT / 60)) minutes of the restart."
            sleep "$POLL"
        done
        ok "restarted $address, as the new packages ask"
    fi
    # MEHO starts again by itself; wait until it is up.
    until command_root "$address" meho-host check >/dev/null 2>&1; do
        ((SECONDS < deadline)) ||
            fail "meho-host check on $address still has a red line $((UPDATE_WAIT / 60)) minutes after the update."
        sleep "$POLL"
    done
    ok "meho-host check on $address has no red line after the update"
    # install.sh's exit code alone does not show that the update happened.
    record=$(command_root "$address" cat "$INSTALL_RECORD") || fail "could not read $INSTALL_RECORD on $address."
    installed=$(python3 -c 'import json, sys; print(json.load(sys.stdin).get("meho_version", ""))' <<<"$record") ||
        fail "$INSTALL_RECORD on $address is not JSON."
    [[ $installed == "$version" ]] || fail "$address has MEHO '$installed' after the update, not $version."
    # shellcheck disable=SC2016 # ${Version} is dpkg-query's field
    installed=$(command_root "$address" dpkg-query -W -f '${Version}' "$KEYRING_PACKAGE") ||
        fail "could not read the version of $KEYRING_PACKAGE on $address."
    # os-packages-keyring.sh: "~" for the first "-" and "." for any other.
    deb=${version/-/\~}
    deb=${deb//-/.}
    [[ $installed == "$deb" ]] ||
        fail "$address has $KEYRING_PACKAGE '$installed' after the update, not $deb: the OS packages of $version are not installed."
    ok "$address has MEHO $version and the OS packages of $version"
}

command_no_old_vms() {
    (($# == 0)) || usage
    local found
    found=$(govc find -type m -name 'meho-release-test-*') || fail "could not look for old test VMs in vCenter."
    # Names only: the full path names the lab's datacenter and folder.
    [[ -z $found ]] ||
        fail "VMs of an earlier test run are still there: $(awk -F/ '{ print $NF }' <<<"$found" | xargs). They hold the test addresses. Read their console if needed, delete them in vCenter, then run the test again."
    ok "no VMs of an earlier test run"
}

command_destroy() {
    local vm found rc=0
    for vm in "$@"; do
        if ! found=$(govc find -type m -name "$vm"); then
            printf '[FAIL] could not look up %s; check in vCenter that it is gone.\n' "$vm" >&2
            rc=1
        elif [[ -z $found ]]; then
            ok "$vm is not there"
        elif govc vm.destroy "$vm"; then
            ok "deleted $vm"
        else
            printf '[FAIL] could not delete %s; delete it by hand in vCenter.\n' "$vm" >&2
            rc=1
        fi
    done
    return "$rc"
}

main() {
    (($# >= 1)) || usage
    local command=$1
    shift
    case $command in
        import) command_import "$@" ;;
        first-login) command_first_login "$@" ;;
        root) command_root "$@" ;;
        admin-network) command_admin_network "$@" ;;
        no-old-vms) command_no_old_vms "$@" ;;
        host-check) command_host_check "$@" ;;
        ports) command_ports "$@" ;;
        cis) command_cis "$@" ;;
        not-worse) command_not_worse "$@" ;;
        secrets) command_secrets "$@" ;;
        secrets-kept) command_secrets_kept "$@" ;;
        dns) command_dns "$@" ;;
        update) command_update "$@" ;;
        destroy) command_destroy "$@" ;;
        *) usage ;;
    esac
}

main "$@"
