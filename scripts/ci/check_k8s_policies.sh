#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 evoila Group
#
# Check the Kubernetes policy bundle in deploy/k8s-policies/.
#
# Usage: scripts/ci/check_k8s_policies.sh
#
#   1. kubeconform checks the Kyverno, Policy Controller and Tetragon files
#      against the schemas of the pinned versions. The schemas come from
#      each project's own CRD file and refuse unknown fields.
#   2. `kyverno test` checks the Kyverno policy against real MEHO images:
#      a release passes, a main build and a missing image do not.
#   3. Policy Controller's tester does the same for its policy.
#   4. Falco checks its rules file (`falco -V`) in its pinned image.
#
# Steps 2 and 3 read the registry and the public Sigstore log, so the
# script needs the network. Step 4 needs docker. It needs yq, curl and
# python3 on the PATH. Every download has a pinned sha256. Run by
# .github/workflows/k8s-policies.yml; it runs the same on a laptop.
set -euo pipefail

KUBECONFORM_VER=v0.6.7
KUBECONFORM_SHA=95f14e87aa28c09d5941f11bd024c1d02fdc0303ccaa23f61cef67bc92619d73
KYVERNO_VER=v1.20.0
KYVERNO_SHA=06b8f3ca7b5626473be8fb4d343ad54ab84e317142766f72420e7d44b80942e2
KYVERNO_CRD_SHA=c09720e5b662384336cc68bf328c38c67e17f661fed07e80d4217abb9ad9de98
POLICY_CONTROLLER_VER=v0.15.1
POLICY_TESTER_SHA=bf9cd8d21dd17c2c1e890ee540ae19d36021d8d805db9c7754b391c405a41437
POLICY_CONTROLLER_CRD_SHA=e23467593124763d9937b1180d48cefe89dc72cf04e9bcf84cbf29822d51b20c
TETRAGON_VER=v1.8.0
TETRAGON_CRD_SHA=d99daa68c99faeab6a32ea843ab9a381ea2f63666b26e265bf048ac0ab617869
FALCO_IMAGE=docker.io/falcosecurity/falco:0.45.2@sha256:1562a643953f938e02f47319b5214d93a235f11f646d60e9b8a516fd5a64698e

# Policy Controller tester cases: image, then pass or fail.
RELEASE=ghcr.io/evoila/meho:v0.51.1
MAIN_BUILD=ghcr.io/evoila/meho@sha256:03feba43b2df7ce93874c680c7ca295a23f2009f857ad3977cf0657896a69922
MISSING=ghcr.io/evoila/meho@sha256:0000000000000000000000000000000000000000000000000000000000000000
TESTER_CASES=(
  "${RELEASE} pass"
  "${MAIN_BUILD} fail"
  "GHCR.IO/evoila/meho@${MAIN_BUILD#*@} fail"
  "ghcr.io:443/evoila/meho:${RELEASE##*:} pass"
  "ghcr.io:443/evoila/meho@${MAIN_BUILD#*@} fail"
  "${MISSING} fail"
)

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
bundle="${repo}/deploy/k8s-policies"
fetch="${repo}/scripts/ci/fetch_with_retry.sh"
work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT
mkdir -p "${work}/bin"

echo "== Download the tools and the CRD files"
"${fetch}" "https://github.com/yannh/kubeconform/releases/download/${KUBECONFORM_VER}/kubeconform-linux-amd64.tar.gz" \
  "${work}/kubeconform.tar.gz" "${KUBECONFORM_SHA}"
tar -xzf "${work}/kubeconform.tar.gz" -C "${work}/bin" kubeconform
"${fetch}" "https://github.com/kyverno/kyverno/releases/download/${KYVERNO_VER}/kyverno-cli_${KYVERNO_VER}_linux_x86_64.tar.gz" \
  "${work}/kyverno.tar.gz" "${KYVERNO_SHA}"
tar -xzf "${work}/kyverno.tar.gz" -C "${work}/bin" kyverno
"${fetch}" "https://github.com/sigstore/policy-controller/releases/download/${POLICY_CONTROLLER_VER}/tester-linux-amd64" \
  "${work}/bin/policy-tester" "${POLICY_TESTER_SHA}"
chmod 0755 "${work}/bin/policy-tester"

# group/kind_version.json, as kubeconform's -schema-location below reads.
crd() {  # <url> <sha256> <version> <schema path>
  "${fetch}" "$1" "${work}/crd.yaml" "$2"
  yq -o json '.' "${work}/crd.yaml" > "${work}/crd.json"
  mkdir -p "$(dirname "${work}/schemas/$4")"
  python3 "${repo}/scripts/ci/crd_strict_schema.py" "${work}/crd.json" "$3" "${work}/schemas/$4"
}
crd "https://raw.githubusercontent.com/kyverno/kyverno/${KYVERNO_VER}/config/crds/policies.kyverno.io/policies.kyverno.io_imagevalidatingpolicies.yaml" \
  "${KYVERNO_CRD_SHA}" v1 policies.kyverno.io/imagevalidatingpolicy_v1.json
crd "https://raw.githubusercontent.com/sigstore/policy-controller/${POLICY_CONTROLLER_VER}/config/300-clusterimagepolicy.yaml" \
  "${POLICY_CONTROLLER_CRD_SHA}" v1beta1 policy.sigstore.dev/clusterimagepolicy_v1beta1.json
crd "https://raw.githubusercontent.com/cilium/tetragon/${TETRAGON_VER}/pkg/k8s/apis/cilium.io/client/crds/v1alpha1/cilium.io_tracingpolicies.yaml" \
  "${TETRAGON_CRD_SHA}" v1alpha1 cilium.io/tracingpolicy_v1alpha1.json

echo "== kubeconform"
# No -ignore-missing-schemas: a file of a kind without a schema fails.
"${work}/bin/kubeconform" -strict -summary -verbose \
  -schema-location "${work}/schemas/{{.Group}}/{{.ResourceKind}}_{{.ResourceAPIVersion}}.json" \
  "${bundle}/kyverno" "${bundle}/policy-controller" "${bundle}/tetragon"

echo "== kyverno test"
"${work}/bin/kyverno" test "${bundle}/tests" --detailed-results

echo "== Policy Controller tester"
failed=0
for case in "${TESTER_CASES[@]}"; do
  image="${case% *}"
  want="${case##* }"
  if "${work}/bin/policy-tester" --policy "${bundle}/policy-controller/verify-meho-image.yaml" \
       --image "${image}" > "${work}/tester.log" 2>&1; then
    got=pass
  else
    got=fail
  fi
  if [[ "${got}" == "${want}" ]]; then
    echo "ok: ${image}: ${got}"
  else
    echo "WRONG: ${image}: want ${want}, got ${got}"
    tail -n 3 "${work}/tester.log"
    failed=1
  fi
done
if [[ "${failed}" != 0 ]]; then
  exit 1
fi

echo "== falco -V"
docker run --rm --entrypoint falco \
  -v "${bundle}/falco:/rules:ro" \
  "${FALCO_IMAGE}" -V /rules/meho-rules.yaml

echo "All Kubernetes policy checks passed."
