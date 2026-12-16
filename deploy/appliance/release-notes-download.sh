#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group
#
# release-notes-download.sh: add the download links of one install form to
# the notes of a GitHub release.
#
# Usage: release-notes-download.sh <tag> form-1 <bucket>
#        release-notes-download.sh <tag> form-2
#
# form-1 (the VMware appliance): the files in the public release bucket.
# appliance-build.yml runs it after the upload. form-2 (the Linux server):
# the files on the GitHub release. linux-download.yml runs it after it
# attached them. Needs gh with a token that may edit the release, and
# GITHUB_REPOSITORY. Each section starts with a marker line: when the notes
# have it, the script changes nothing, so a second run is safe.
set -euo pipefail

if [[ $# -lt 2 || ($2 == form-1 && $# -ne 3) || ($2 == form-2 && $# -ne 2) ]]; then
  echo "Usage: $0 <tag> form-1 <bucket> | $0 <tag> form-2" >&2
  exit 2
fi
tag=$1 form=$2 version=${1#v}
repo=${GITHUB_REPOSITORY:?GITHUB_REPOSITORY is not set}
docs=https://evoila.github.io/meho/latest/install

case $form in
  form-1)
    base="https://storage.googleapis.com/$3/${version}"
    section="### Download: form 1, the VMware appliance

- [meho-appliance-${version}.ova](${base}/meho-appliance-${version}.ova): the appliance, to import into vCenter.
- [meho-appliance-${version}-os-packages.tar](${base}/meho-appliance-${version}-os-packages.tar): the operating system updates. You need it only to update an appliance, together with the form-2 download of this release.
- [SHA256SUMS](${base}/SHA256SUMS) and [SHA256SUMS.cosign.bundle](${base}/SHA256SUMS.cosign.bundle): check the files with them before you import.

How to check, import and start it: [Form 1: the VMware appliance](${docs}/form-1-vmware-appliance/)."
    ;;
  form-2)
    base="https://github.com/${repo}/releases/download/${tag}"
    section="### Download: form 2, the Linux server

- [meho-linux-${version}-amd64.tar](${base}/meho-linux-${version}-amd64.tar): everything to install MEHO on a Linux server with no internet.
- [SHA256SUMS-linux](${base}/SHA256SUMS-linux) and [SHA256SUMS-linux.cosign.bundle](${base}/SHA256SUMS-linux.cosign.bundle): check the download with them before you install.

How to check and install it: [Form 2: the Linux server](${docs}/form-2-linux-server/)."
    ;;
  *)
    echo "Unknown form: ${form}. Use form-1 or form-2." >&2
    exit 2
    ;;
esac

marker="<!-- meho-download:${form} -->"
body=$(gh release view "${tag}" --repo "${repo}" --json body --jq .body)
if grep -qxF "${marker}" <<<"${body}"; then
  echo "[ok]   The notes of ${tag} already have the ${form} download links."
  exit 0
fi
notes=$(mktemp)
trap 'rm -f "${notes}"' EXIT
printf '%s\n\n%s\n%s\n' "${body}" "${marker}" "${section}" >"${notes}"
gh release edit "${tag}" --repo "${repo}" --notes-file "${notes}" >/dev/null
echo "[ok]   Added the ${form} download links to the notes of ${tag}."
