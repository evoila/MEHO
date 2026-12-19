# Kubernetes policies for MEHO

Optional, ready-made policies for clusters that run MEHO. Nothing here is
part of the Helm chart: apply the files you want with `kubectl apply -f`.

| Folder | Checked with | What it does |
|---|---|---|
| `kyverno/` | Kyverno 1.20 (needs 1.17 or later) | Lets a pod start the MEHO image only when a MEHO release signed it. |
| `policy-controller/` | Sigstore Policy Controller 0.15 | The same check, for clusters with the Policy Controller. |
| `falco/` | Falco 0.45 | Alerts on a shell, a secret file read or an unexpected outbound connection in a MEHO container. |
| `tetragon/` | Tetragon 1.8 | The same three alerts, for clusters with Tetragon. |

Use one admission policy (Kyverno **or** Policy Controller) and one set of
runtime alerts (Falco **or** Tetragon).

## Image signature check (admission)

Every MEHO release signs the image `ghcr.io/evoila/meho` with cosign,
keyless. The policies accept the image only when the signing certificate
names exactly:

- issuer: `https://token.actions.githubusercontent.com`
- signer: `https://github.com/evoila/meho/.github/workflows/image.yml@refs/tags/<tag>`,
  where `<tag>` is a release tag such as `v0.51.1`

These are the values the security sheet of each release gives for
`cosign verify`. Builds of the main branch are signed as
`refs/heads/main`, so the policies turn them away: only releases run.

What happens:

- A pod with a MEHO image from a release starts.
- A pod with a main-branch build, an unsigned image, or an image that
  cannot be read is refused. When the policy engine cannot answer at all
  (down, timeout), the pod is refused too.
- Every container counts, also init containers (the database migration
  runs in one) and debug containers.
- Images of other projects in the same pod are left to your other rules.

Kyverno also changes each MEHO image tag to its digest, so the node runs
exactly the image that was checked.

### Kyverno

```sh
kubectl apply -f deploy/k8s-policies/kyverno/verify-meho-image.yaml
```

The file is an `ImageValidatingPolicy` (`policies.kyverno.io/v1`). Kyverno
1.20 no longer runs the older `ClusterPolicy` type.

### Sigstore Policy Controller

```sh
kubectl apply -f deploy/k8s-policies/policy-controller/verify-meho-image.yaml
kubectl label namespace meho policy.sigstore.dev/include=true
```

- The Policy Controller checks only namespaces with that label.
- MEHO's release signs with cosign 3, which stores signatures in the new
  Sigstore bundle format. The Policy Controller cannot read an image
  signature in that format yet, so this policy checks the SBOM
  attestation that the same release step signs for the same image, with
  the same issuer and signer.
- In a labelled namespace the Policy Controller refuses images that no
  policy covers (its `no-match-policy` setting, `deny` by default). Keep
  it at `deny`. Its image patterns are case-sensitive, so with `warn` a
  pod could start the MEHO image written as `GHCR.IO/evoila/meho`
  unchecked. With the built-in database, sign-in and secret store, the
  namespace runs other images too: add policies for them.

### Your own registry

If you copy the image to your own registry (for example with
`cosign copy`, which also copies the signatures), add its name to the
image patterns in the policy: `matchImageReferences` for Kyverno, `images`
for the Policy Controller.

## Runtime alerts (Falco or Tetragon)

MEHO runs Python only. The rules alert when a MEHO container:

1. **starts a shell** (`sh`, `bash` and similar). MEHO never does, so this
   is someone running commands in the container.
2. **reads a secret file**: `/etc/shadow`, `/etc/gshadow`, `/etc/sudoers`
   or an SSH key, by any program; or a mounted token
   (`/var/run/secrets/...`, `/var/run/meho/...`) by a program other than
   MEHO's own Python. Falco watches every `.ssh` folder. Tetragon matches
   the start of the path only, so it watches `/root/.ssh/`; the MEHO user
   has no home folder.
3. **connects to an address outside the private networks** (10.0.0.0/8,
   172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, and their IPv6 forms).

The rules only alert; they block nothing.

MEHO connects to the systems it operates. When some of them have public
addresses (for example the API of a public cloud), add those addresses,
or you get an alert for each connection:

- Falco: append to the list `meho_allowed_egress_networks` in your own
  rules file:

  ```yaml
  - list: meho_allowed_egress_networks
    items: ["203.0.113.0/24"]
    override:
      items: append
  ```

- Tetragon: add the addresses to the `NotDAddr` values in
  `tetragon/meho-tracing-policy.yaml`.

### Falco

Load `falco/meho-rules.yaml` as an extra rules file, for example with the
Falco Helm chart:

```sh
helm upgrade --install falco falcosecurity/falco -n falco --reuse-values \
  --set-file customRules.meho-rules\\.yaml=deploy/k8s-policies/falco/meho-rules.yaml
```

The rules find MEHO containers by their image, `ghcr.io/evoila/meho`. If
you run the image from your own registry, add its name to the list
`meho_images`.

### Tetragon

```sh
kubectl apply -f deploy/k8s-policies/tetragon/meho-tracing-policy.yaml
```

The policy finds MEHO pods by the label `app.kubernetes.io/part-of=meho`.
The chart puts it on every pod that runs the MEHO image: the backplane, the
database migration, the core's setup Jobs and the update Job. If you set
`nameOverride` in the chart values, change the label in the file.
To block a shell instead of only reporting it, change the shell
selector's action from `Post` to `Sigkill`.

## How the files are checked

`scripts/ci/check_k8s_policies.sh` runs in CI
(`.github/workflows/k8s-policies.yml`) on every change to this folder:

- kubeconform checks the Kyverno, Policy Controller and Tetragon files
  against the schemas of the pinned versions, and refuses unknown fields;
- `kyverno test` runs `tests/kyverno-test.yaml`: a release passes; a main
  build, a missing image and an image without a digest fail. The test does
  not run Kyverno's change of a tag to its digest, so a tag alone fails;
- the Policy Controller's tester looks up the digest of a tag itself. A
  release passes, also written with port 443; a main build (also with the
  registry in capitals or with port 443) and a missing image fail;
- `falco -V` checks the Falco rules.

`backend/tests/test_k8s_policy_bundle.py` checks that the issuer and
signer in the policies are the ones the security sheet publishes.
