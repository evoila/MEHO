# Kubernetes policy bundle

`deploy/k8s-policies/` holds optional policies that customers apply to
their own cluster next to MEHO. They are not part of the Helm chart.
The customer guide is `deploy/k8s-policies/README.md`.

- **Image signature check at admission.** A pod may run
  `ghcr.io/evoila/meho` only when a MEHO release signed it: issuer
  `https://token.actions.githubusercontent.com`, signer
  `https://github.com/evoila/meho/.github/workflows/image.yml@refs/tags/<tag>`.
  These are the values of the security sheet
  ([release-security-sheet.md](release-security-sheet.md)).
- **Runtime alerts.** A shell, a secret file read, or a connection
  outside the private networks in a MEHO container.

## Key files

| File | What it holds |
| --- | --- |
| `deploy/k8s-policies/kyverno/verify-meho-image.yaml` | Kyverno `ImageValidatingPolicy` (`policies.kyverno.io/v1`). Checks every container, init container and debug container whose image is the MEHO image, also written in capital letters or with port 443, also when `kubectl debug` adds it (`pods/ephemeralcontainers`). Fails closed (`failurePolicy: Fail`, `required`, digest needed). |
| `deploy/k8s-policies/policy-controller/verify-meho-image.yaml` | Sigstore Policy Controller `ClusterImagePolicy`. Checks the SBOM attestation, because Policy Controller v0.15 cannot read an image signature in cosign 3's bundle format; the attestation has the same signer. Lists the image also with port 443; its patterns are case-sensitive, so `no-match-policy` must stay at `deny`. |
| `deploy/k8s-policies/falco/meho-rules.yaml` | Falco rules. Finds MEHO containers by image. Needs nothing from Falco's default rules. |
| `deploy/k8s-policies/tetragon/meho-tracing-policy.yaml` | Tetragon `TracingPolicy` with the same three alerts. Finds MEHO pods by the label `app.kubernetes.io/part-of=meho`, which the chart puts on every pod that runs the MEHO image (`meho.imagePodLabels`): the backplane and all its Jobs. |
| `deploy/k8s-policies/tests/` | Test pods and the `kyverno test` file: a release passes; a main build, a main build in an init container, the registry in capital letters, a missing image and an image without a digest fail. |
| `scripts/ci/check_k8s_policies.sh` | The CI check: kubeconform, `kyverno test`, the Policy Controller tester, `falco -V`. All tools and CRD files are pinned by sha256. Needs the network and docker. |
| `scripts/ci/crd_strict_schema.py` | Makes a kubeconform schema from a CRD that refuses unknown fields. |
| `.github/workflows/k8s-policies.yml` | Runs the check on a pull request that changes the bundle, and weekly. Advisory. |
| `backend/tests/test_k8s_policy_bundle.py` | Builds the signer from `security-sheet.yml` and the sheet template and checks both policies use exactly that; checks fail-closed settings and that Falco and Tetragon say the same thing. |

## Things to know

- Kyverno 1.20 refuses the older `kyverno.io/v1` `ClusterPolicy`; the
  bundle uses the newer policy type.
- `kyverno test` does not change tags to digests the way the live
  admission does, so the test pods use `tag@digest` references.
- The test images are a release (`v0.51.1`) and one main-branch build,
  pinned by digest. If the registry ever drops that main build, the
  weekly run fails: pick a newer main build.
- When the release signer changes (a renamed workflow, another tag
  pattern), change `security-sheet.yml`, the sheet template and both
  policies together; the unit test fails until all agree.
