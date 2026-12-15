# shellcheck shell=bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group
#
# closed-path.sh: can only root and the user of the script change the way to
# a folder? os-debs.sh (on the build VM) and ../build.sh (on the machine of
# the build) source it. The release signs the OS packages of the build, so
# they are only ever in a folder that no other user can write, rename or
# replace.
#
# closed_path <path> <top> <sticky>
#   Walks <path> from the root, one name at a time, and follows each link.
#   - Every folder on the way, and <path> itself, exists, belongs to root or
#     to the user of the script, and gives the group and others no write
#     right.
#   - Every link on the way belongs to root or to the user of the script.
#   - <sticky> "yes" also takes a folder that others can write when it has
#     the sticky bit, like /tmp. There a user cannot rename or remove what
#     belongs to another user, and each part of the path belongs to root or
#     to the user of the script. "no" refuses such a folder.
#   - <top> is / on a real machine. The tests name the root folder of their
#     fake machine: the folders above it are not checked, and the path must
#     end in it.
#   True: CLOSED_PATH holds the real path, without a link.
#   False: CLOSED_PATH_WHY says in one sentence what is wrong.
#
# The caller prints the [FAIL] line. Call it as "closed_path ... || fail ...".

# The scripts that source this file read both variables.
# shellcheck disable=SC2034
CLOSED_PATH=""
CLOSED_PATH_WHY=""

closed_path() {
    local path=$1 top=${2%/} sticky=$3
    local here=/ rest name next state owner mode target links=0
    CLOSED_PATH=""
    CLOSED_PATH_WHY=""
    [[ $path == /* ]] || path=$PWD/$path
    rest=${path#/}
    while true; do
        if [[ ! -d $here ]]; then
            CLOSED_PATH_WHY="$here does not exist, or it is not a folder."
            return 1
        fi
        if [[ ${here%/}/ == "$top"/* ]]; then
            if ! state=$(stat -c '%u %a' -- "$here"); then
                CLOSED_PATH_WHY="stat cannot read $here."
                return 1
            fi
            owner=${state% *}
            mode=${state#* }
            # 022: the group or everyone may write. 1000: the sticky bit.
            if [[ $owner != 0 && $owner != "$EUID" ]] ||
                { ((8#$mode & 8#022)) && ! { [[ $sticky == yes ]] && ((8#$mode & 8#1000)); }; }; then
                CLOSED_PATH_WHY="Other users can change $here (owner $owner, mode $mode)."
                return 1
            fi
        fi
        # The next name. "//" and "/./" name the same folder.
        while [[ $rest == /* || $rest == ./* ]]; do
            rest=${rest#*/}
        done
        if [[ -z $rest || $rest == . ]]; then
            break
        fi
        name=${rest%%/*}
        if [[ $rest == */* ]]; then rest=${rest#*/}; else rest=""; fi
        if [[ $name == .. ]]; then
            here=$(dirname -- "$here")
            continue
        fi
        next=${here%/}/$name
        if [[ ! -L $next ]]; then
            here=$next
            continue
        fi
        links=$((links + 1))
        if ((links > 40)); then
            CLOSED_PATH_WHY="The way to $path goes through more than 40 links."
            return 1
        fi
        if [[ ${here%/}/ == "$top"/* ]]; then
            owner=$(stat -c '%u' -- "$next") || owner=unknown
            if [[ $owner != 0 && $owner != "$EUID" ]]; then
                CLOSED_PATH_WHY="Other users can change the link $next (owner $owner)."
                return 1
            fi
        fi
        if ! target=$(readlink -- "$next"); then
            CLOSED_PATH_WHY="readlink cannot read the link $next."
            return 1
        fi
        if [[ $target == /* ]]; then
            here=/
        fi
        rest=$target${rest:+/$rest}
    done
    if [[ ${here%/}/ != "$top"/* ]]; then
        CLOSED_PATH_WHY="$here is not in $top."
        return 1
    fi
    CLOSED_PATH=$here
}
