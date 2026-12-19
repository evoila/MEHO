# Releasing MEHO

The precise, step-ordered runbook for cutting a MEHO release. Read it
top to bottom the first time; use the [checklist](#checklist) thereafter.
The `/release` skill walks these same steps interactively.

> **Why this exists.** v0.5.0 was tagged without rolling the CHANGELOG,
> so its release notes omitted ~24 shipped PRs; v0.3.2 was skipped
> entirely. Both failures are a missing *roll-the-changelog-before-you-tag*
> step. This runbook makes that step load-bearing.

## What a release is

A release is **a `v*` git tag**. The tag is the single source of truth
for the version — seven artefacts derive from it, all published
automatically on the tag push:

| Artefact | Where | Workflow | Version source |
|---|---|---|---|
| Backplane image | `ghcr.io/evoila/meho:vX.Y.Z` | [`image.yml`](../.github/workflows/image.yml) | git tag |
| Helm chart | `oci://ghcr.io/evoila/meho-chart` | [`chart.yml`](../.github/workflows/chart.yml) | chart workflow sets `version` + `appVersion` |
| CLI tarballs + GitHub Release | [releases](https://github.com/evoila/meho/releases) | [`cli-release.yml`](../.github/workflows/cli-release.yml) | GoReleaser bakes `{{.Tag}}` into `version.Version` |
| Claude Desktop `.mcpb` bundle | [releases](https://github.com/evoila/meho/releases) | [`cli-release.yml`](../.github/workflows/cli-release.yml) | `clients/claude-desktop-mcpb/build.sh` stamps the tag version |
| Form-2 download `meho-linux-X.Y.Z-amd64.tar` (Linux server, no internet), with `SHA256SUMS-linux` and its `.cosign.bundle` | [releases](https://github.com/evoila/meho/releases) | [`linux-download.yml`](../.github/workflows/linux-download.yml), called by `cli-release.yml` | `deploy/linux-server/build-download.sh` takes the tag's chart, image and CLI, and writes `VERSION` |
| Operation catalog `operation-catalog.json` and `operation-catalog-changes.json`, each with its `.cosign.bundle` | [releases](https://github.com/evoila/meho/releases) | [`operation-catalog.yml`](../.github/workflows/operation-catalog.yml), called by `cli-release.yml` | `backend/scripts/operation_catalog.py` writes the tag into the file |
| Docs site version | <https://evoila.github.io/meho/> | [`docs-site.yml`](../.github/workflows/docs-site.yml) | mike publishes the tag's `MAJOR.MINOR` + moves `latest`; a docs merge on main publishes the `dev` version only |

The Desktop `.mcpb` bundle rides `cli-release.yml`, attached to the same
GitHub Release as the CLI tarballs. Four workflows fire on the tag
(`image.yml`, `chart.yml`, `cli-release.yml`, `docs-site.yml`), and
`cli-release.yml` calls two more, `linux-download.yml` and
`operation-catalog.yml`. All
four fire on `tags: ['v*']` (image/chart have **no** path filter
on tags — a tag always publishes). `cli-release.yml` is **tag-only**: a
main push never cuts a release. Docs versions are cut **per minor** — a
patch tag republishes its minor's docs in place.

Only a tag moves the default docs page (`latest`). So the guide a
person reads comes from the same commit as the release they install. A
docs merge on main goes to the version `dev` ("next release (not
released yet)"), which is never the default. So a guide fix for a
released version goes public with the next release, or with a patch
tag. To publish the docs of the newest release again (for example
after a failed run), run `docs-site.yml` by hand on the tag of the
newest release only (Actions → docs-site → Run workflow → pick that
tag). A run on an older tag publishes that tag's pages and moves the
default page to the older release.

The form-2 download is the sixth artefact. After its `release` job,
`cli-release.yml` calls `linux-download.yml`. That workflow waits until
`chart.yml` and `image.yml` have published and signed the chart and the
image of the tag (at most 60 minutes). Then it builds the download, checks
it, attaches it to the same Release and adds its download links to the
release notes
([`docs/codebase/linux-server-download.md`](codebase/linux-server-download.md)).

The operation catalog is the seventh artefact. After its `release` job,
`cli-release.yml` also calls `operation-catalog.yml`. It writes the list of
every built-in operation and the list of changes since the previous release
tag, signs both and attaches them to the same Release
([`docs/codebase/operation-catalog-file.md`](codebase/operation-catalog-file.md)).

Last, `cli-release.yml` calls `security-sheet.yml`. It checks the
signature of the image, the chart and each checksum file, scans every
image of the release (the MEHO image and the images the install brings),
and attaches three files to the Release: the security sheet
`meho-security-sheet-vX.Y.Z.md` (one short file for the customer's
security team), the SBOM `meho-sbom-vX.Y.Z.spdx.json` and the full scan
reports `meho-vulnerability-scan-vX.Y.Z.json`
([`docs/codebase/release-security-sheet.md`](codebase/release-security-sheet.md)).

## Supply-chain and CI baseline

A release is only as trustworthy as the pipeline that built it. Two
supply-chain controls are baselines, not per-release choices — they hold
across every cut:

- **Build → quarantine → scan → promote → deploy by digest, and verify
  the signature.** `image.yml` builds to a quarantine digest, runs the
  required scans, and only then promotes and cosign-signs the **approved
  digest** — so a failing scan can never leave a publishable release
  candidate advertised as approved. The deploy side completes the chain:
  pin the chart's `image.digest` (`sha256:…`, the content-addressed digest
  the pipeline promoted) rather than deploying a mutable tag, and
  `cosign verify` that digest against the keyless workflow identity before
  `helm upgrade` — ideally enforced at admission (a Sigstore
  policy-controller / Kyverno rule). CLI tarballs carry `SHA256SUMS` plus
  cosign signatures for the same reason; the Desktop `.mcpb` bundle carries
  its own signed `SHA256SUMS-mcpb`, and the form-2 download its own signed
  `SHA256SUMS-linux`. Full recipes:
  [`docs/codebase/devops.md` § Image reference / Verifying provenance](codebase/devops.md)
  and the [repository README](https://github.com/evoila/meho#verify-image--chart--cli-signatures).

- **Untrusted PR code never runs on the internal runner pool.** The
  repository's fork-PR approval policy is **`all_external_contributors`**
  (a maintainer must "Approve and run" any external fork PR before any
  workflow runs), and every job that checks out and executes PR-controlled
  code routes fork PRs to a **disposable GitHub-hosted runner**, never the
  internal `meho-runners-ci` pool — with signing, deployment, and build-cache
  identities kept off the PR-triggered path. Org-level runner-group access
  restricts which workflows may schedule the internal pool as the durable
  backstop a PR cannot edit. The full enforcement map is in
  [`docs/codebase/devops.md` § Untrusted pull-request isolation](codebase/devops.md).

## Appliance release files

The appliance build (`appliance-build.yml`, run by hand with a release tag)
makes two files and a checksum list for a release:

- `meho-appliance-X.Y.Z.ova`: the appliance.
- `meho-appliance-X.Y.Z-os-packages.tar`: the OS updates for an update of
  the appliance, a signed flat apt repository. `deploy/appliance/os-packages.sh`
  makes it. `install.sh --os-packages` checks its signature with the key
  file `/etc/apt/keyrings/meho-os-packages.gpg`. The file also brings that
  key file as the package `meho-os-packages-keyring` ("The public key in
  the OVA").
- `SHA256SUMS` lists both files. `SHA256SUMS.cosign.bundle` is its cosign
  signature, keyless, as for `SHA256SUMS-linux`. The signature names
  `appliance-build.yml` and the ref the workflow ran on.

The files go to Google Cloud Storage, one folder per release:
`gs://<bucket>/X.Y.Z/`. The OVA is too big for a GitHub release file.

**Who.** One release owner and one backup person start and approve the
publish run. The backup acts only when the release owner is away. This
public repository names no people: the team keeps the two names outside
the repository, and both are required reviewers of the
environments `release` and `release-upload` (below).

**When and how to start the publish run.** After the tag is pushed and
`linux-download.yml` has put the form-2 download on the GitHub release,
the release owner starts `appliance-build.yml` by hand:

- "Use workflow from": the tag `vX.Y.Z` itself, not a branch;
- input `tag`: `vX.Y.Z`;
- input `publish`: on.

The workflow has four jobs:

1. `build` runs on the lab's runner with read rights only. It builds the
   OVA and keeps it, its checksum and the OS update packages as workflow
   artifacts.
2. `sign` runs on a GitHub-hosted runner. It checks the OVA checksum,
   makes and signs the OS-package file, writes `SHA256SUMS`, signs it with
   cosign and checks the signature.
3. `release-test` is the release test of the appliance, a release gate
   (see "The appliance release test" below). It imports this OVA on the
   lab cluster and checks it, and updates an appliance of the previous
   release with the signed OS-package file. When it fails, `upload` does
   not run, and the release does not ship.
4. `upload` runs on a GitHub-hosted runner. It checks the signature and
   the checksums again, signs in to Google Cloud and uploads the files.
   Just before the upload, it adds the file
   `meho-appliance-<version>-published.txt` to the GitHub release. That
   file marks it as an appliance release for the update test of the next
   release: the bucket answers 403 both for a missing file and for one it
   refuses to show, so the bucket alone cannot say which releases are
   there. A second run of `upload` keeps the marker. Until the files are
   in the bucket, the next release's update test fails, so no release
   ships without testing the update from this one. When the upload fails
   after the marker:
   - If the log says an earlier upload stopped half way, the release
     owner deletes the files of that release's folder in the bucket
     (`<version>/`) by hand first. The upload never replaces a file, so
     it stops until the folder is empty again.
   - Then run the `upload` job again.
   - Never delete the marker on the GitHub release: without it, the next
     release would skip its update test.

   After the upload, the job adds the download links of the four files to
   the release notes (`deploy/appliance/release-notes-download.sh`). A
   second run finds them and changes nothing.

**After the upload.** When this is the newest appliance, change the
version in the form-1 row of "Download" in `README.md`, and in the
download part of meho.ai.

Only `sign` and `upload` may get a GitHub sign-in token.

A release run is a run with `publish` on that started from the tag. In a
release run, `sign` uses the GitHub environment `release` and `upload`
uses the environment `release-upload`. So the run waits twice for the
release owner's approval: first "sign this build" (before the test, so
the test can use the signed OS-package file), then "publish after green
tests". Any other run (for example from a branch) signs `SHA256SUMS` with
cosign and checks it, but never reads the signing key, never runs the
update part of the test and never uploads.

Before the release owner approves the upload job, they:

1. start the appliance test on VCF 9 in our internal lab by hand, with the
   OVA of this run, following the internal steps, and wait until it passes;
2. check that the job `release-test` of this run (the vSphere 8 test) ran
   and is green. If it did not run, for example because its test place is
   not there, they start it by hand (`release-test-appliance.yml` with the
   build run id, see "The appliance release test" below) or do the same
   steps by hand.

**The appliance release test.** The job `fresh-install` of
`.github/workflows/release-test-appliance.yml` runs on the lab's runner.
It imports the OVA twice, the way an admin does: `govc import.spec`, the
wizard fields, `govc import.ova`. On each appliance it makes the first
Linux login (the expired wizard password is changed), waits for first
start, and checks:

- the first login to MEHO through Keycloak's own pages: a new password,
  the code app, the profile and the recovery codes;
- the two appliances have different RKE2 CA certificates;
- `meho-host check` has no red line, and the firewall and CIS profile
  lines are ok;
- from the runner, only ports 80 and 443 answer, and 22 only from the
  admin network; SSH refuses a password;
- the CIS scan of the first appliance, with the OpenSCAP content and the
  tailoring of the build.

**The update part.** In a release run, the test also takes the newest
appliance release below this one: the newest GitHub release with the
marker file of `upload`. It downloads it from the release bucket; when the
bucket does not give its files, the test fails. It checks its
signature and checksum, imports it as a third appliance and makes its
first login. Then it updates it in place the way the guide says: it
copies this release's form-2 download and OS-package file to it and runs
`sudo ./install.sh --os-packages <file> --confirm-backup`. When the new
packages ask for a restart, it restarts the appliance and waits until
`meho-host check` has no red line. After the update it checks:

- the appliance runs this release: the MEHO version of the install record
  and the version of the package `meho-os-packages-keyring`;
- every Secret of the `meho` namespace has the same data as before (only
  a hash of the data leaves the appliance). Helm's release records (type
  `helm.sh/release.v1`) are left out: Helm writes a new one at every
  update;
- `meho-host check` has no red line, and the firewall and CIS profile
  lines are ok;
- no CIS rule that passes on the fresh appliance fails on the updated one.
  Both scans use this release's CIS files: the update does not replace
  the files on the appliance, so the test copies them from the fresh one;
- the port scan, and the first login to MEHO.

A run without a signed OS-package file (any run that is not a release
run) skips the update part and says so in the log. So does the first
appliance release, which has no earlier release in the bucket.

It deletes every test VM at the end when the test passed or was stopped.
After a failure they stay, so someone can read the console in vCenter;
the job log names them, and someone deletes them by hand. While they are
there, the next test run stops at its start (they hold the test
addresses), and so does the next `appliance-build` run. When the whole
job runs out of time, GitHub stops it, and the VMs are deleted. Run the
test by hand on the OVA of an `appliance-build` run, within the 3 days
its artifacts are kept. The update part runs only when that run was a
release run:

```bash
gh workflow run release-test-appliance.yml --repo evoila/meho -f build_run_id=<run-id>
```

It needs five more repository secrets than the build:

- `MEHO_TEST_ADDRESS_A`, `MEHO_TEST_ADDRESS_B` and `MEHO_TEST_ADDRESS_C`:
  three free addresses with prefix (for example `10.0.0.21/24`) in the
  network of the build VM. Only the update part uses the third; a release
  run that updates stops without it;
- `MEHO_TEST_HOSTNAME_C`: a host name for the third address, with an A
  record for that address in the lab DNS (the DNS servers of the build
  VM). The name must not hold an IPv4 address: the log hides addresses,
  which would show the rest of the name. An update checks the host name through DNS, as the appliance guide
  asks. Only the update part uses it; a release run that updates stops
  without it;
- `MEHO_TEST_ADMIN_NETWORK`: the address range (for example `10.0.0.0/24`)
  that the runners' SSH comes from, as the test VMs see it. When the
  runners reach the lab through address translation, this is the
  translated range: ask the owner of the lab network for it. To check
  one address, read the SSH log of the build VM while a build runs (the
  VM is deleted after a good build): it shows the address the build job
  logged in from. The range must hold every address the runners can get.

Without `MEHO_TEST_ADDRESS_A`, `MEHO_TEST_ADDRESS_B` or
`MEHO_TEST_ADMIN_NETWORK`, the test, and so every `appliance-build` run,
stops at its first step. `MEHO_TEST_ADDRESS_C` and `MEHO_TEST_HOSTNAME_C`
are needed only when a release run has a release to update from. The test also reads the repository variable
`MEHO_RELEASE_BUCKET` to find the previous release.

**The environment `release`.** Set it up once in the repository settings:

- deployment rule: tags `v*` only;
- required reviewer: the release owner (and the backup person);
- the secret `MEHO_OS_PACKAGES_SIGNING_KEY`: the signing key, an armored
  secret key without a passphrase. It is an environment secret, not a
  repository secret, so no other run can read it.

**The environment `release-upload`.** Set it up once, the same way:

- deployment rule: tags `v*` only;
- required reviewer: the release owner (and the backup person);
- the secrets `MEHO_RELEASE_GCP_WIF_PROVIDER` and
  `MEHO_RELEASE_GCP_SERVICE_ACCOUNT` for the Google Cloud sign-in (see
  below), and nothing else.

Both the tag rule and the required reviewers are needed on both
environments. The workflow cannot set or enforce them; only the
repository settings can.

- Without the tag rule, a run from a branch can use the environment and
  read its secrets.
- Without a required reviewer, anyone with write access can start a
  release run from an existing tag.

So each job that uses one of them first runs
`deploy/appliance/check-environment.sh` for its environment ("Check the
settings of the environment release" and "... release-upload"). It
reads the environment through the GitHub API and stops the run, before
any secret of the environment is used, when the environment has no
required reviewer, or when its deployment rule is not "tags `v*` only".

**The OS update packages.** The artifact `meho-appliance-os-debs` holds
every OS package that is installed in the OVA: one `.deb` file for each,
in the installed version. A release run makes the OS-package file from
these files.

- Why every installed package, and not only the updates of the build day:
  an older appliance installs OS packages only from the OS-package file,
  never from the Ubuntu archive. So the file must bring every package
  that an older appliance may have in an older version.
- The build VM downloads them from the Ubuntu archive with
  `apt-get download` (`deploy/appliance/cis/os-debs.sh`), so apt checks
  each file. This runs inside the hardening, right before the firewall of
  the appliance blocks the way to the archive. Only root writes the
  folder of the download, and only root can change a folder of the path
  to it.
- `build.sh` copies them to the runner, compares the checksums with the
  build VM, moves them into the folder of its option `--os-debs`, and
  then deletes them on the build VM. The workflow keeps the `.deb` files
  of that folder as the artifact. The build stops before its step 1 when
  another user can change a folder of the path to that folder. So the
  build job closes the home folder of the runner user for other users as
  its first step, makes the folder new below it, and removes it at its
  end.
- They are not in the OVA. The clean of the build VM stops, before the
  export, when the folder of the packages is still on the build VM.
- A package is left out when the Ubuntu archive does not offer the
  installed version: the package `meho-os-packages-keyring`
  (`os-packages.sh` adds it itself), and an old kernel of the base image.
  The build log names them in a `[note]` line.
- A build without any package fails in the job `build`, with a `[FAIL]`
  line of `build.sh`. The same holds when the copy fails or a checksum
  differs. The build VM is hardened by then and no longer reaches the
  Ubuntu archive, so the fix is a new build.

**Signing the OS-package file.** A release run (`MEHO_RELEASE=1`) reads the
key only from `MEHO_OS_PACKAGES_SIGNING_KEY`, never from a file. It stops
with a plain message when the secret is empty. It stops when the key's
user id holds `TEST KEY`: the test key of the tests can never sign a
release. It also stops when the key's fingerprint is not the repository
variable `MEHO_OS_PACKAGES_KEY_FINGERPRINT` (40 hex digits), so no key
other than the real one can sign. Every run (a release or not) stops when
`deploy/appliance/os-packages-key.asc` does not hold the public part of
the signing key: the keyring package in the file must keep the key that
signed it.

**The public key in the OVA.** `install.sh --os-packages` checks the
OS-package file with evoila's public key in
`/etc/apt/keyrings/meho-os-packages.gpg` on the appliance, and stops
without it. The key comes from the file
`deploy/appliance/os-packages-key.asc` in the repository: the armored
public key, never the secret key. `deploy/appliance/os-packages-keyring.sh`
turns it into the package `meho-os-packages-keyring`, which installs only
that key file. Its version is the MEHO version (`0.50.0-rc.1` becomes
`0.50.0~rc.1`, so a pre-release sorts before its release). The build
installs the package into the OVA (step 3 of `build.sh`), and
`os-packages.sh` puts it into every OS-package file.

So an update with `--os-packages` brings the key too, and this is how a
key change reaches an installed appliance: apt upgrades the installed
keyring package from the file like any other package, after it checked
the file with the key the appliance has. A new key reaches every appliance that takes the OS-package file of
a release that has it, with no step by the admin. This is how Debian
changes the key of its archive (`debian-archive-keyring`). The file holds
one key, or two during a key change: apt accepts a signature of any key
in it.

The build checks the key file before it starts: one or two public keys,
no secret part, and, when the variable `MEHO_OS_PACKAGES_KEY_FINGERPRINT`
is set, that one of them has this fingerprint. A release run of
`appliance-build.yml` also stops early in the `build` job when the file
is missing, when the variable is not set, when a key's user id holds
`TEST KEY`, or when a key has an expiry date: an appliance that has not
taken an update for a long time still has the old keys, and after that
date apt would refuse its OS updates. Any other run without the file
builds an OVA without the key and says so in one `[note]` line; that OVA
cannot take an OS update.

**Who reviews a change of the key.** A pull request that changes the key
file and its checks together is caught by no test. So the rules of `main`
(the ruleset "protect main") ask for one approval by a member of the
evoila team `release-cutters` when a pull request changes one of these
files: `os-packages-key.asc`, `build.sh`, `os-packages.sh` and
`os-packages-keyring.sh` in `deploy/appliance/`,
`.github/workflows/appliance-build.yml`, and
`deploy/linux-server/lib/update.sh`. GitHub does not count the approval of
the person who opened the pull request, so another member of the team
approves. The rule is a repository setting, not a file: a repository admin
changes it under Settings → Rules → Rulesets.

**Change the key.** A key change reaches only the appliances that take
the OS-package files of the releases below, in this order. An appliance
may skip MEHO versions in between, but it must take one OS-package file
from release N to release M−1 before it takes release M. Write this into
the release notes of release M.

- *Planned change* (new owner, stronger key). The release owner makes the
  new key K2 as in "Set up the signing key once", steps 1 and 2 not yet:
  K1 still signs.
  1. Release N: a pull request puts both public keys into
     `os-packages-key.asc` (`gpg --armor --export <K1> <K2>`). K1 signs
     the OS-package file, which brings a keyring with K1 and K2.
  2. Release M (later than N): the release owner puts K2 into the secret
     `MEHO_OS_PACKAGES_SIGNING_KEY` and its fingerprint into
     `MEHO_OS_PACKAGES_KEY_FINGERPRINT`, and a pull request leaves only K2
     in `os-packages-key.asc`. K2 signs, and the keyring holds K2 only.
     After that, a file signed with K1 is refused.
- *A key that is no longer secret.* The same two steps, as two releases
  right one after the other, with a new key K2. Until an appliance takes
  release M, it still accepts a file signed with K1, so tell the admins to
  update at once and to check `SHA256SUMS` with cosign ("Check the signature")
  before they use an OS-package file.
- *Lost key* (the secret key is gone). No one can sign a file that the
  installed appliances accept, so option A cannot help. The release owner
  makes a new key K2 and follows the steps of "Set up the signing key
  once" with it. New OVAs have K2. On each installed appliance, the admin
  replaces the key by hand: take the public key from the
  `meho-os-packages-keyring` package of the new OS-package file,
  after `SHA256SUMS` passed the cosign check:

  ```bash
  tar -xf meho-appliance-X.Y.Z-os-packages.tar --wildcards './meho-os-packages-keyring_*.deb'
  sudo dpkg -i ./meho-os-packages-keyring_*.deb
  ```

  The admin checks the fingerprint with
  `gpg --show-keys /etc/apt/keyrings/meho-os-packages.gpg`, then runs the
  update with `--os-packages` again. The release notes give these
  commands and the fingerprint of K2.

**Set up the signing key once.** The release owner makes the key in
their own terminal and keeps the backup of the secret key in their own
secret store. The release owner:

1. makes the key: ed25519, sign only, no sub-key, no passphrase and no
   expiry date. Without `never`, gpg gives the key a default expiry date:

   ```bash
   gpg --batch --pinentry-mode loopback --passphrase '' \
     --quick-generate-key "evoila MEHO OS packages <address>" ed25519 sign never
   ```

2. puts the armored secret key (`gpg --armor --export-secret-keys`) into
   the secret `MEHO_OS_PACKAGES_SIGNING_KEY` of the environment `release`;
3. sets the repository variable `MEHO_OS_PACKAGES_KEY_FINGERPRINT` to its
   fingerprint (40 hex digits);
4. adds the armored public key (`gpg --armor --export <fingerprint>`) as
   `deploy/appliance/os-packages-key.asc` with a pull request (the first
   key came with evoila/meho#7971). The first release whose tag has this
   file is the first OVA that can take an OS update. For a new key later,
   see "Change the key".

**Google Cloud sign-in.** The upload job signs in with workload identity
federation (`google-github-actions/auth`): GitHub's sign-in token, no
stored key file. Two secrets of the environment `release-upload` name
them:
`MEHO_RELEASE_GCP_WIF_PROVIDER` (the workload identity provider) and
`MEHO_RELEASE_GCP_SERVICE_ACCOUNT` (the service account). They are
secrets, not variables: the job log is public and shows the inputs of
each step, and GitHub hides only secrets there. The service account may
only create and read objects in the release bucket (for example the role
"Storage Object Creator" plus "Storage Object Viewer" on that bucket
only), nothing else.

Set the condition of the workload identity provider to this repository
and the environment `release-upload`, for example:

```text
assertion.repository == 'evoila/meho' && assertion.environment == 'release-upload'
```

Without this condition, any workflow run of this repository could sign in
as the upload account.

**The upload step.** `deploy/appliance/upload-release.sh` copies the OVA,
the OS-package file, `SHA256SUMS` and its bundle to the folder of the
version. The bucket name is the repository variable `MEHO_RELEASE_BUCKET`.
When it is empty, or the bucket does not exist, the step stops with a
plain message. Any other `gcloud` error stops it too. The step never
creates a bucket, never changes who can read it and never overwrites a
file. A second run of the same release with the same content does nothing
when every file is in the folder. It stops when one of them is missing.
A second run with other content stops. It also stops when `SHA256SUMS`
does not list a file it would upload, lists a file it would not upload, or
has a line that is not `<checksum>  <file>`. So the published `SHA256SUMS`
names only files of its folder.

**The enterprise OVA.** Each release also has a second appliance,
`meho-appliance-enterprise-X.Y.Z.ova`, with evoila's signed connector
packages inside. It is not built here: the logs and files of a public
repository can be read by anyone. A private repository checks out this
repository at the release tag and runs the same scripts. The download
build takes evoila's connector image, checked with its public key
(`MEHO_OVERLAY_PUBLIC_KEY`). The upload uses
`upload-release.sh X.Y.Z <dir> enterprise` and goes to a private bucket:
the enterprise OVA, the Linux server download it was built from
(`meho-linux-X.Y.Z-amd64.tar`, with evoila's connector image), their own
`SHA256SUMS` and that file's signature. The OS-package file is the same
for both OVAs and stays in the public bucket.
The open-source OVA shows `Connectors: none` on its console; the
enterprise OVA lists its connector packages.

**Check the signature** of a published release:

```bash
cosign verify-blob \
  --certificate-identity "https://github.com/evoila/meho/.github/workflows/appliance-build.yml@refs/tags/vX.Y.Z" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --bundle SHA256SUMS.cosign.bundle \
  SHA256SUMS
sha256sum -c SHA256SUMS
```

**An urgent OS fix between MEHO releases** is a patch release
(`x.y.Z+1`). It may change nothing in MEHO itself; the new OVA and
OS-package file are the whole point:

- Every appliance build installs the newest Ubuntu updates, so a new
  build carries the fix. No code or build file has to change for it.
- Never build the published release again: the upload refuses to
  overwrite a file. The fix always gets a new tag.
- Cut it like every release, with the runbook below, from `main`. When
  `main` already holds MEHO changes that are not released, they ship with
  it. Then choose the bump from those changes, as "Versioning" says.
- Roll the CHANGELOG as in step 2, so the release notes say why this
  release exists. Name the fix, for example under `### Security`: "The
  appliance OVA and OS-package file carry the Ubuntu updates of
  YYYY-MM-DD (fixes CVE-YYYY-NNNNN)."
- The release test runs as for any release. Installed appliances get the
  fix through the update, so the update must be tested too. Until "The
  appliance release test" above includes the update from the previous
  release, the release owner runs that update by hand, as that paragraph
  says, before approving the publish job.

**The release owner sets up** the signing key (made once in the release
owner's own terminal, with the backup of the secret key in the release
owner's own secret store; see "Set up the signing key once") and its
fingerprint variable, the environments `release` and `release-upload`,
the bucket and its
public read access, and the workload identity provider and service
account. No secret key and no account name is in the repository; only
the public key is (`deploy/appliance/os-packages-key.asc`). The bucket
name is public: the download links in `README.md`, the form-1 guide and
the release notes name it. The workflows still take it from the variable.

## Versioning

[SemVer](https://semver.org). The version lives **only in the git tag** —
do not hand-edit version files:

- `backend/pyproject.toml` stays `0.1.0-dev` (the image is tagged from the
  git tag, not from pyproject).
- `deploy/charts/meho/Chart.yaml` `version`/`appVersion` are
  **set by `chart.yml`** at publish time: on a tag, `version` is the tag
  without the leading `v`; on a `main` push it is a calver
  (`0.1.<date>-<sha>`). `appVersion` is the git SHA.
- The CLI version is baked from `{{.Tag}}` by GoReleaser
  ([`cli/.goreleaser.yaml`](../cli/.goreleaser.yaml)).

Choose the bump from what's in `[Unreleased]`:

- **patch** (`x.y.Z`) — fixes / docs only. Also a release that only
  brings OS fixes to the appliance (see "An urgent OS fix between MEHO
  releases" under "Appliance release files").
- **minor** (`x.Y.0`) — new features, new connectors, additive API.
- **major** (`X.0.0`) — breaking-change-heavy (pre-1.0 we still ship
  breaking changes in minors with a migration recipe; see the CHANGELOG
  `Breaking changes` convention).
- **release candidate** (`X.Y.Z-rc.N`) — a SemVer pre-release of the
  final `X.Y.Z`, used for the v1.0.0 series; the same tag-driven
  publish, marked pre-release. See
  [Release candidates — the rc series](#release-candidates--the-rc-series).

### Claude Code plugin version

The Claude Code plugin (`clients/claude-code-plugin/`) is **not** a release
artefact, and its version does **not** come from the git tag:

- Users install the plugin straight from `main`
  (`claude plugin marketplace add evoila/meho`). A release does not change
  what they get.
- Claude Code installs a new copy of the plugin only when its `version`
  goes up. So the version is raised **in the pull request that changes the
  plugin**, not at release time. That way each fix reaches users as soon
  as it is merged.
- The version is written in three places that must agree:
  `clients/claude-code-plugin/.claude-plugin/plugin.json` and the two
  `version` fields in `.claude-plugin/marketplace.json`.
- The `Plugin Version Check` workflow
  ([`plugin-version-check.yml`](../.github/workflows/plugin-version-check.yml),
  script [`scripts/ci/check_plugin_version.py`](../scripts/ci/check_plugin_version.py))
  fails a pull request when those places disagree, or when it changes a
  file under `clients/claude-code-plugin/` (except `test/`) and does not
  raise the version. It also runs in the merge queue.
- So a release needs **no plugin step**. Do not set the plugin version to
  the MEHO version.

How users get the new version is in the
[plugin README](../clients/claude-code-plugin/README.md#get-updates).

## The runbook

### 1. Pre-flight

- [ ] The release Initiative's Tasks are merged and closed.
- [ ] **Release only from a confirmed-green `main` HEAD.** Every publish
  workflow (`image.yml` / `cli-release.yml` / `chart.yml`) fires on the
  `v*` tag with **no** other gate, so the tag publishes whatever `main`
  is at — a red `main` ships a broken or incomplete image, chart, and
  CLI. A push to `main` starts no CI run. The proof of green for the
  tagged commit is the **merge-queue run** of that merge commit. Confirm
  it before step 4, and also look at the latest nightly run on `main`:

  ```bash
  gh run list --repo evoila/meho --commit <merge-commit-sha> \
    --event merge_group --json headSha,conclusion,status,name,url
  gh run list --repo evoila/meho --workflow ci.yml --event schedule \
    --branch main --limit 3 --json headSha,conclusion,status,url
  ```

  An empty list is not green. A commit that was merged outside the
  merge queue (see "Merging an advisory fix" below) has no merge-queue
  run. For such a commit, the proof is the first green nightly CI run
  on `main` that contains the commit. Do not tag before that run is
  green.

- [ ] **"cancelled" ≠ "green".** A cancelled CI run is *inconclusive*,
  not a pass, even though it reads green-ish in a glance. (A hung
  `python-coverage` job is *no longer* a cause: since #2800 a pytest
  hang trips the step-level timeout and degrades to an absorbed job
  failure with run conclusion `success`, so a `cancelled` run
  means a genuine cancel.) Do not re-run a cancelled merge-queue run:
  after the merge its queue branch is gone. When the merge-queue run of the tagged commit is
  `cancelled` or missing, the proof is the next green nightly run on
  `main` that contains the commit. Wait for it before tagging.

- [ ] **Security-advisory reconciliation (every rc and GA tag).** Every
  `### Security` entry in `CHANGELOG.md` must have a row in the advisory
  ledger, and at a GA tag no row may still be undecided:

  ```bash
  python3 scripts/release/check_advisory_ledger.py --tag vX.Y.Z   # headings == rows; at a GA tag, zero Owed rows
  gh api /repos/evoila/meho/security-advisories --jq 'length'     # published GHSAs — record in the ledger snapshot
  ```

  The script fails when a `### Security` heading has no ledger row, when
  a row is malformed, or when a GA tag (v1.0.0 and later, no `-rc`) still
  has an "Owed — decision pending" row. CI runs it on every pull request
  that changes the CHANGELOG or the ledger (`advisory-ledger-check.yml`),
  and on every `v*` tag push, where `image.yml` runs it before the build,
  so a GA tag with an Owed row publishes no image.

  A heading without a row means a security fix shipped with no
  disclosure decision: add the row (class + disposition) in the
  release-cutting PR. A MEHO-code vulnerability row is closed either by
  a published GitHub repository security advisory (GHSA) linked on the
  row or by an exemption on the policy's sole ground (the entry predates `SECURITY.md`, 2026-05-09 — applies to no current row) — steps in
  [`SECURITY.md`](../SECURITY.md#coordinated-disclosure-steps), ledger
  at [`docs/security/advisory-ledger.md`](security/advisory-ledger.md).
  This is v1.0 gate 2 (Goal #2661).

  **Merging an advisory fix.** The fix is built in the advisory's
  temporary private fork. CI does not run there, so the fix cannot use
  the merge queue. Only the repository owner merges it, with a bypass
  of the "protect main" ruleset that is open for minutes, not days.
  The steps are in decision record 0010
  (`docs/decisions/0010-who-approves-pull-requests.md` in the private
  maintainer repo). Every other pull
  request keeps the normal path. Such a merge gets no merge-queue run,
  and a push to `main` starts no CI run. So after the merge, wait for
  the next green nightly CI run on `main` that contains the fix before
  you push the release tag.

- [ ] **The appliance's CIS exception list is approved (every release
  that ships the appliance OVA).** `deploy/appliance/cis/exceptions.md`
  lists each CIS rule that still fails on the appliance, with one
  sentence on why. The release owner approves the whole list once per release,
  with the release's security sheet, as a comment on the release-cutting
  PR. What changed since the last release:

  ```bash
  git diff <last-tag> -- deploy/appliance/cis/exceptions.md deploy/appliance/cis/not-applicable.md
  ```

  The release does not ship without the approval. The OVA build of the
  tag stops when any other rule fails, so the approved list is all that
  fails at the end of the build
  ([`docs/codebase/appliance-cis.md`](codebase/appliance-cis.md)).

- [ ] Pick `vX.Y.Z`.

### 2. Roll the CHANGELOG — the load-bearing step

This is the step that keeps getting skipped. Do it in the
**release-cutting PR**, before the tag. The release pull request is the
only pull request that edits `CHANGELOG.md`. Code pull requests add no
lines. The **Backfill** item below adds the lines for them.

1. **Audit completeness.** Every merged PR since the last tag must have a
   bullet. Cross-check:

   ```bash
   PREV=$(git describe --tags --abbrev=0 HEAD)   # last tag
   # PRs merged since the last tag:
   git log "$PREV"..main --pretty=format:'%s' | grep -oiE '#[0-9]+' | sort -u > /tmp/shipped.txt
   # PR/issue numbers already cited in [Unreleased]:
   awk '/^## \[Unreleased\]/{u=1;next} /^## \[/{u=0} u' CHANGELOG.md \
     | grep -oiE '#[0-9]+' | sort -u > /tmp/cited.txt
   comm -23 /tmp/shipped.txt /tmp/cited.txt   # numbers with NO bullet — backfill these
   ```

2. **Backfill** the missing bullets under the right category
   (Added / Changed / Fixed / Security / Breaking changes). Apply the
   **connector ship-state rubric** — a connector line must state its
   *exact* state (skeleton / dispatch+catalog / loader-wired /
   production), never the next state up
   ([`docs/codebase/connector-release-readiness.md`](codebase/connector-release-readiness.md)).

3. **Roll.** Move every `[Unreleased]` bullet that ships in this release
   under a new `## [X.Y.Z] - YYYY-MM-DD` heading; leave a fresh empty
   `## [Unreleased]`. **Leave behind** any bullet whose commit is *not*
   in this tag (post-tag work stays in `[Unreleased]`). End the new
   section with this line, so the Release text says what the Linux
   download is:

   ```markdown
   - `meho-linux-*.tar`: the install on a plain Linux server, available and in testing. Ask evoila before you use it in production. See [Ways to install MEHO](https://evoila.github.io/meho/latest/install/ways-to-install/).
   ```

4. **Update the public "What's new" page.** In the same release-cutting
   PR, add a `## [vX.Y.Z](release-link) — YYYY-MM-DD` section to
   [`docs-site/reference/whats-new.md`](../docs-site/reference/whats-new.md) —
   one plain-language, bold-lead bullet per notable change, in the page's
   existing format, linking the GitHub release. The docs site publishes on
   the `v*` tag via [`docs-site.yml`](../.github/workflows/docs-site.yml) (the
   docs-site artefact above), so a release cut without this ships a stale
   public "What's new" — it silently missed eight consecutive releases
   (v0.34.2 through v0.35.5, backfilled in #3782).

5. **Check the connector kit.** The connector kit is the module
   `meho_connector_kit`: the MEHO names a connector package may import.
   It has its own version. When the kit changed since the last tag, the
   `[X.Y.Z]` section needs a `### Connector kit` section that names the
   new kit version. For a change in the first number, each line says the
   smallest change a package must make, as the `Breaking changes` lines
   do. Run, after the roll:

   ```bash
   python3 scripts/release/check_connector_kit_release.py --version X.Y.Z
   ```

   Exit 0 → proceed (the kit did not change, or it changed and the notes
   say so). Exit 1 → the script lists each problem: the missing section,
   a kit version that did not go up far enough, or a removed name that
   was not marked as old at the last tag
   ([`connector-packages.md`](codebase/connector-packages.md#the-connector-kit)).

6. **Check the "Tested live on" table.** Open
   [`docs-site/reference/connectors.md`](../docs-site/reference/connectors.md).
   Each "Tested live on" cell must match a test you know of. If a live test
   happened since the last release, add its row to
   `docs/compatibility/live-tests.yaml` and build the page again. Then run:

   ```bash
   python3 scripts/ci/check_tested_live_claims.py
   ```

   Exit 0 → proceed. Exit 1 → a page or the release notes say "tested live"
   for a version that the record does not hold. Add the row or change the
   text.

### 3. Release-cutting PR → merge

Open the PR (CHANGELOG roll + any release-only edits), get it reviewed,
merge to `main`.

- [ ] **Upgrade-notes discipline.** When the release carries an
      upgrade-relevant change (a chart field operators may have hand-patched,
      a new default-on guard, a schema-breaking value, a forward-only
      migration with an operator caveat), add a row file
      under [`upgrade-rows/`](upgrade-rows/README.md) in this same PR (it
      shows in the version-specific upgrade-notes table of the docs site). This is the discipline
      that #2393's `startupProbe` (the Helm-4 SSA field-conflict caveat)
      would have triggered.
- [ ] **Upgrade rows into `deploying.md`.** In the release-cutting PR, after
      the CHANGELOG roll, check that the row folders under `docs/upgrade-rows/`
      carry the version you release (rename a folder if not). Then run
      `python3 scripts/ci/upgrade_rows.py --write` and commit
      `docs/deploying.md`. The script adds the new rows to the end of its
      table. A test fails while a row of a released version is missing there.

Before merging, run the **release-body path-freshness gate**. The same
recurring class of defect that motivated #928 at PR time (snapshot
drifts from the route table) shows up at release time as paths cited
in the release body that don't exist as written. Three consecutive
releases shipped with this drift (v0.5.0 missing notes entirely,
v0.5.1 catalog-vs-dispatch mismatch, v0.6.0 audit/replay +
tenant_conventions mismatch — see
[`docs/codebase/release-body-freshness.md`](codebase/release-body-freshness.md)).

```bash
# Extract the candidate release body to a file (the
# cli-release.yml workflow uses the same awk shape).
PREV=$(git describe --tags --abbrev=0 HEAD)
VERSION=X.Y.Z   # the version you picked in step 1
awk -v pat="${VERSION//./\\.}" '
  BEGIN { in_section = 0 }
  $0 ~ "^## \\[" pat "\\]" { in_section = 1; next }
  in_section && /^## / { exit }
  in_section { print }
' CHANGELOG.md > /tmp/release-body.md

# Assert every cited path resolves in the published OpenAPI snapshot.
cd backend
uv run python ../scripts/release/check_release_body_paths.py \
  --release-body /tmp/release-body.md \
  --openapi-snapshot ../cli/api/openapi.json
```

Exit 0 → proceed. Exit 1 → the script lists each unresolved citation
plus the closest matching snapshot path; amend the release body to
cite the shipped path (or pass `--allow-path` if the citation is
intentionally outside the snapshot's surface). The script tolerates
concrete IDs in citations (UUIDs / digits resolve against the
matching templated form) so example URLs in prose don't trip the
gate. A citation that spells out an HTTP method
(`POST /api/v1/operations/search`) is also held to that path's
actual verbs — a method the route doesn't expose fails the gate even
when the path itself resolves (#1914).

### 4. Tag + push

```bash
git checkout main && git pull
# Capture the release-cutting PR's merge commit explicitly — do NOT rely on
# HEAD. A concurrent merge between the Phase-2 merge and the tag push would
# otherwise drag unbulleted work into the tag (the exact failure /release
# exists to prevent). Substitute the PR number:
REL_SHA=$(gh pr view <phase2-pr#> --repo evoila/meho --json mergeCommit --jq .mergeCommit.oid)
git merge-base --is-ancestor "$REL_SHA" main || { echo "merge commit not on main — abort"; exit 1; }
git tag -a vX.Y.Z -m "MEHO X.Y.Z: <short summary>" "$REL_SHA"   # tag the release-cutting merge commit by SHA, not HEAD
git push origin vX.Y.Z
```

**The tag has a message** (git calls this an annotated tag). Always use
`git tag -a` with `-m`, never a plain `git tag vX.Y.Z`:

- The message is one line: `MEHO X.Y.Z: <short summary>`. The summary
  names the main changes in a few words.
- Why: the git manual says tags with a message are meant for releases.
  The tag also stores who made it and when.
- Nothing in the release reads the message. The GitHub Release text
  still comes from `CHANGELOG.md`.

The push fans out to `cli-release.yml`, `image.yml`, `chart.yml` and
`docs-site.yml`. `cli-release.yml` then calls `linux-download.yml` for the
form-2 download and `operation-catalog.yml` for the operation catalog.

**Release tags are protected.** A tag ruleset refuses to create, move or delete any `v*` tag, final or rc. Only members of the evoila team `release-cutters` may push one. GitHub logs each of their pushes as a bypass in the ruleset's Rule insights.

### 5. Verify the artefacts

- [ ] **GitHub Release** exists and its body is the `[X.Y.Z]` CHANGELOG
  section — **not** the empty `[Unreleased]` fallback (the v0.5.0 failure
  mode). A hand-curated narrative body is fine, but it must cover the
  release; keep `CHANGELOG.md` as the authoritative detail.
- [ ] Image `ghcr.io/evoila/meho:vX.Y.Z` published (`image.yml` green).
- [ ] Chart published to `oci://ghcr.io/evoila/meho-chart` (`chart.yml` green).
- [ ] CLI tarballs attached to the Release; `meho version` prints `vX.Y.Z`.
- [ ] Claude Desktop bundle `meho-claude-desktop-X.Y.Z.mcpb` attached to
  the Release (fifth asset, uploaded by `cli-release.yml` after GoReleaser).
- [ ] The bundle's checksum file `SHA256SUMS-mcpb` and its
  `SHA256SUMS-mcpb.cosign.bundle` are attached too. Download the bundle and
  the checksum file into one folder; `shasum -a 256 -c SHA256SUMS-mcpb`
  prints `OK`.
- [ ] The form-2 download `meho-linux-X.Y.Z-amd64.tar`, `SHA256SUMS-linux`
  and `SHA256SUMS-linux.cosign.bundle` are attached (job `linux-download`
  of `cli-release.yml` green). The signature names `linux-download.yml`,
  not `cli-release.yml`. Check the signature first, then the file:

  ```bash
  TAG=vX.Y.Z
  BASE=https://github.com/evoila/meho/releases/download/$TAG
  curl -fLO "$BASE/meho-linux-${TAG#v}-amd64.tar"
  curl -fLO "$BASE/SHA256SUMS-linux"
  curl -fLO "$BASE/SHA256SUMS-linux.cosign.bundle"
  cosign verify-blob \
    --certificate-identity "https://github.com/evoila/meho/.github/workflows/linux-download.yml@refs/tags/$TAG" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    --bundle SHA256SUMS-linux.cosign.bundle SHA256SUMS-linux
  sha256sum -c SHA256SUMS-linux
  ```

  If the job failed, read its `[FAIL]` line. The most likely one is the
  size limit (1.9 GiB): the design's answer is to split the download into
  two release files.
- [ ] The operation catalog `operation-catalog.json`,
  `operation-catalog-changes.json` and their two `.cosign.bundle` files are
  attached (job `operation-catalog` of `cli-release.yml` green). The
  signature names `operation-catalog.yml`. Check it:

  ```bash
  TAG=vX.Y.Z
  BASE=https://github.com/evoila/meho/releases/download/$TAG
  for FILE in operation-catalog.json operation-catalog-changes.json; do
    curl -fLO "$BASE/$FILE"
    curl -fLO "$BASE/$FILE.cosign.bundle"
    cosign verify-blob \
      --certificate-identity "https://github.com/evoila/meho/.github/workflows/operation-catalog.yml@refs/tags/$TAG" \
      --certificate-oidc-issuer https://token.actions.githubusercontent.com \
      --bundle "$FILE.cosign.bundle" "$FILE"
  done
  ```
- [ ] The security sheet `meho-security-sheet-vX.Y.Z.md`, the SBOM
  `meho-sbom-vX.Y.Z.spdx.json` and the scan report
  `meho-vulnerability-scan-vX.Y.Z.json` are attached (job `security-sheet`
  of `cli-release.yml` green). Read the sheet. If the job failed, fix the
  cause and run the workflow `security-sheet` by hand with the tag:
  `gh workflow run security-sheet.yml --repo evoila/meho -f tag=vX.Y.Z`.
- [ ] **Add the test-install results to the security sheet.** Three parts
  of the sheet come from a test install: a port scan of a form-2 install,
  RKE2's CIS result on it, and the appliance's CIS scan. Until the release
  tests add them by themselves, they say "Not measured for this release
  yet". A final release (not an rc) ships with all three filled. Put the
  results into a folder, as plain text:
  - `lab/ports.txt`: a port scan of the form-2 install from another
    machine (for example `nmap -sS -sU -p 22,80,443,6443,8472 <address>`);
  - `lab/rke2-cis.txt`: what shows that RKE2's CIS profile is on and every
    pod is ready (for example the output of `meho-host check`);
  - `lab/ubuntu-cis.txt`: the file `meho-appliance-X.Y.Z-cis.txt` of the
    `appliance-build` run of this tag.

  Remove host names from the files first: the sheet is public. The script
  replaces IPv4 addresses with `<address>` by itself. Then write the sheet
  again from the data of the release job and replace it on the Release:

  ```bash
  TAG=vX.Y.Z
  # <run-id>: the cli-release run of the tag, or the last security-sheet run.
  gh run download <run-id> --repo evoila/meho --name security-sheet-data --dir data
  python3 scripts/release/security_sheet.py --data data --lab lab \
    --out "meho-security-sheet-$TAG.md"
  # Read the sheet. Then:
  gh release upload "$TAG" "meho-security-sheet-$TAG.md" --repo evoila/meho --clobber
  ```

  A later run of the workflow `security-sheet` keeps these three parts: it
  takes them from the sheet that is on the Release.

#### Maintainer one-time setup — GHCR package visibility

The first time `image.yml` pushes to `ghcr.io/evoila/meho`, GHCR creates
the package as **private**. A maintainer must flip visibility to
**public** once so anonymous `docker pull` works (this is a one-time
action, not per-release):

```bash
gh api --method PATCH /orgs/evoila/packages/container/meho \
  -f visibility=public
```

Or via the UI: GitHub org `evoila` → Packages → `meho` → Package settings →
Change visibility → **Public**.

Verify:

```bash
gh api /orgs/evoila/packages/container/meho --jq '.visibility'   # -> "public"
docker logout ghcr.io && docker pull ghcr.io/evoila/meho:main    # -> succeeds
```

### 6. Deploy + smoke

- [ ] Before the deploy, check the SSH host-key pins on the release
  that runs now. It must end with exit code 0:

  ```bash
  MEHO_ACCESS_TOKEN=... bash scripts/acceptance/ssh-host-key-pins.sh \
    --backplane <backplane-url>
  ```

  Since v0.34.0, an SSH target with no `known_hosts` entry and no
  `known_hosts_insecure` setting in its secret stops working. A
  `[FAIL]` line names such a target. Fix it before the deploy (see the
  v0.34.0 row in
  [`deploying.md`](deploying.md#version-specific-upgrade-notes)). The
  script needs `curl`, `jq` and the `vault` CLI with a Vault login that
  can read the target secrets.
- [ ] Deploy to the lab cluster.
- [ ] Run smoke; confirm **smoke-green** (same pattern as
  v0.2.0 / v0.3.0 / v0.3.1).
- [ ] Audit replay (G8.2) auto-lights-up: the backplane **issues** an
  `Mcp-Session-Id` response header on every `initialize` per MCP
  2025-06-18 §"Session Management" rule 1 (G0.15-T4 #1213), and
  spec-conforming MCP clients (Claude Code, MCP Inspector, Cline)
  echo it on every subsequent POST (rule 2). The capture path then
  lands the id in `audit_log.agent_session_id`. No env var required
  after G0.14-T6 #1147 — capture is unconditional and issuance is
  unconditional. Pre-G0.15-T4 deploys (≤ v0.7.0) captured the header
  but never issued one, so audit rows from MCP clients that wait for
  a server-assigned id (the spec-compliant default) landed
  `agent_session_id: null` regardless of the `capture_mode: "when_negotiated"`
  advertisement; v0.7.1+ closes this gap. To confirm the deploy is
  in the expected capture mode (`when_negotiated` by default; `enforced` when
  `MCP_REQUIRE_SESSION_ID=true`), inspect
  `GET /api/v1/health`'s `mcp_session_id_capture` field.

### 6a. Post-deploy enablement — gated features

Some feature surfaces are **not lit up by the image alone**. Each needs
deploy configuration that the smoke pass at step 6 does *not* exercise.
An operator who expects "smoke green = everything works" gets a 503 the
first time they reach for one of these surfaces.

The state of each gate is visible in the `features` block of
`GET /ready`. One GET answers "which features will work out of the
box?". The chart sets a metrics token by default (`metricsAuth.enabled`),
and then `/ready` shows the `features` block only to a caller that sends
that token as a bearer (see the verify command below):

```json
{
  "features": {
    "agent_runtime":  {"configured": false, "missing_env": ["KEYCLOAK_ADMIN_URL", "..."], "docs": "..."},
    "ui_surface":     {"configured": false, "missing_env": ["UI_KEYCLOAK_CLIENT_ID", "..."], "docs": "..."},
    "audit_replay":   {"configured": true,  "capture_mode": "enforced", "missing_env": []},
    "approval_queue": {"configured": false, "depends_on": "agent_runtime", "yolo_mode": "off"},
    "approval_custody": {"configured": false, "custody": "missing", "missing_env": ["APPROVAL_HANDOFF_ENCRYPTION_KEY"], "docs": "docs/codebase/approvals.md"},
    "vault_tenant_scope": {"configured": true, "missing_env": [], "docs": "docs/codebase/connectors-vault-tenant-scope.md"}
  }
}
```

Walk the gates in the order an operator hits them:

- [ ] **UI surface** (Helm `config.uiKeycloakClientId` and `uiConsole.*`;
  affects every `/ui/auth/*` request). Set `UI_KEYCLOAK_CLIENT_ID`,
  `UI_KEYCLOAK_CLIENT_SECRET` and `UI_SESSION_ENCRYPTION_KEY` in the
  backplane pod's environment. The two secrets come from the Secret that
  `uiConsole.secretName` names. Provision the
  confidential `meho-web` Keycloak client per
  [`docs/cross-repo/keycloak-web-client.md`](cross-repo/keycloak-web-client.md).
  Without these, `GET /ui/auth/login` returns 503 `ui_oauth_not_configured`
  and the operator console cannot complete OAuth.

- [ ] **Agent runtime** (`POST /api/v1/agent-principals` lifecycle;
  affects everything downstream that needs an agent identity). Set
  `KEYCLOAK_ADMIN_URL`, `KEYCLOAK_ADMIN_CLIENT_ID`, and
  `KEYCLOAK_ADMIN_CLIENT_SECRET` (Helm `keycloakAdmin.*`; with the
  built-in Keycloak, the chart sets them itself). Provision the confidential
  admin Keycloak client (with `manage-clients` service-account role
  on the realm) per
  [`docs/cross-repo/keycloak-agent-client.md`](cross-repo/keycloak-agent-client.md).
  Without these, `POST /api/v1/agent-principals` returns 503
  `keycloak_admin_not_configured: KEYCLOAK_ADMIN_URL / KEYCLOAK_ADMIN_CLIENT_ID
  / KEYCLOAK_ADMIN_CLIENT_SECRET are unset.` — the named env vars are
  exactly the three to set.

- [ ] **Audit replay** (MCP session-id capture for the audit log's
  `agent_session_id` column). No env var is needed. MEHO issues an
  `Mcp-Session-Id` on every `initialize` and stores the id that a client
  sends back. The entry is always `"configured": true`. Its
  `capture_mode` reads `"when_negotiated"` by default, and `"enforced"`
  when `MCP_REQUIRE_SESSION_ID=true`; then MEHO rejects an MCP request
  without the header (`-32600`) before it runs.

- [ ] **Approval queue** (agent-grant approval surface;
  `POST /api/v1/agents/grants` and the agent grant lifecycle). No
  separate env vars — the queue activates automatically once
  **agent runtime** above is configured. The `/ready` block exposes
  `approval_queue.depends_on: "agent_runtime"` so operators know
  there is no second admin client to provision. The block also
  shows `yolo_mode`: `"on"` only on a test install
  (see `docs/codebase/test-mode.md`).

- [ ] **Approval custody** (required wherever a credential-write
  operation may wait for approval). Set
  `APPROVAL_HANDOFF_ENCRYPTION_KEY` to a Fernet key through the Helm
  `approvalHandoff` Secret reference. With a built-in core part, the
  install makes this key itself. Without it, MEHO denies every
  credential-write operation that must wait for approval. The `/ready`
  entry `approval_custody.custody` reads `configured`, `missing` or
  `malformed`. Steps: [`docs/codebase/approvals.md`](codebase/approvals.md).

- [ ] **Vault tenant scope** (the per-tenant path check on every
  `vault.kv.*` call). On by default: `VAULT_KV_TENANT_SCOPE_PREFIX` has a
  default value. The entry reads `"configured": false` only when a
  deploy clears it. Steps:
  [`docs/codebase/connectors-vault-tenant-scope.md`](codebase/connectors-vault-tenant-scope.md).

- [ ] **GitHub `gh-rest-3` connector credential** (optional;
  enables the `gh/3` typed connector, registered as product `gh`,
  version `3`). No backplane
  env vars — the credential lives per-target in Vault. Provision a
  GitHub App (preferred) or fine-grained PAT (fallback) per
  [`docs/cross-repo/github-app-credential.md`](cross-repo/github-app-credential.md),
  write `app_id` + `installation_id` + `private_key` (App) or `token`
  (PAT) to `secret/tenants/<tenant_id>/<target>/github-app`, and
  register the target row with `product: gh`,
  `secret_ref: tenants/<tenant_id>/<target>/github-app` (the path
  without the `secret/` mount, inside the tenant scope),
  `auth_model: shared_service_account`. MEHO picks App or PAT by the
  fields it finds in the secret. Without these, `meho targets probe
  <gh-target>` answers `reachable: false` with the reason in
  `extras.error` and the code in `extras.error_code` (for example
  `github_app_not_installed` or `github_jwt_mint_failed`), and no `gh.*`
  op can dispatch. Once
  the credential side is green, follow
  [`docs/cross-repo/github-connector.md`](cross-repo/github-connector.md)
  for the end-to-end first-day on-ramp (target probe → catalog
  ingest → group enable → write-op annotation → composite smoke-test).

- [ ] **Spec-ingestion grouping** (`meho connector ingest --catalog` /
  `--spec`; affects every connector that becomes dispatchable only
  after the LLM grouping pass — vmware-rest, nsx, sddc-manager, the
  `gh` L2 surface). The grouping pass reuses the agent runtime's
  `ANTHROPIC_API_KEY` (wired at lifespan startup, G3.17 #1407 / #1386).
  The chart renders that env **only under `agent.enabled: true`**, so a
  deploy that left the agent runtime off has no ingest key either and a
  non-dry-run ingest 503s `LlmClientUnavailable` on the grouping step.
  Set `agent.enabled: true` plus an operator-managed Secret or
  `eso.agent.enabled: true` per
  [`docs/cross-repo/ingest-llm-key.md`](cross-repo/ingest-llm-key.md).
  `--dry-run` ingest works without the key (no LLM call); a keyless
  air-gapped deploy keeps the 503 until grouping routes through the
  G11.5 resolver.

Verify the gates by re-hitting `GET /ready` after each provisioning
step and reading the `features` block:

```bash
TOKEN=$(kubectl get secret <release>-metrics-auth -n <namespace> -o jsonpath='{.data.token}' | base64 -d)
curl -s -H "Authorization: Bearer $TOKEN" "https://<your-meho-host>/ready" | jq '.features'
```

With `metricsAuth.enabled: false`, leave out the header. With your own
Secret (`metricsAuth.existingSecret`), read the token from it.

Every gate should read `"configured": true` when fully enabled
(`audit_replay` always does). Any `"configured": false` with a non-empty `missing_env`
list is an unfinished provisioning step — name the listed env vars
into the pod's environment and re-deploy.

### 6b. Rollback drill — the migration ↔ rollback contract

**Contract** (#1607, hardened after the 2026-06-08 outage):
`helm rollback` / `--rollback-on-failure` (Helm 4's name for the
deprecated `--atomic`) reverts **manifests only** — the
migration's schema commit survives the rollback. The migration runs in
the `pre-install,pre-upgrade` hook Job when the install brings its own
PostgreSQL, and in the `migrate` init container of each new backplane
pod with the built-in PostgreSQL (#5233); Helm tracks neither side
effect. Pods rolled back across a migration therefore run against a
*newer* schema than their code expects. Two enforced invariants make
that safe:

1. **Additive-only `upgrade()`** — `scripts/ci/check_migration_compat.py`
   (CI: `migration-compat.yml`) rejects destructive DDL, so an older
   image can always read a newer schema.
2. **DB-ahead-tolerant readiness** — the `db` probe
   (`backend/src/meho_backplane/db/migrations.py`) reports `ok=true`
   with detail `current=<newer> head=<older> db_ahead=true` when the
   DB revision is unknown to the image. DB *behind* head still fails
   readiness. Full rationale (including why a `pre-rollback`
   `alembic downgrade` hook cannot work):
   [`docs/codebase/migrations.md`](codebase/migrations.md) § "Rollback
   contract".

With the built-in PostgreSQL, every pod of the rolled-back release runs
the migration runner again when it starts. The runner sees a database
revision its image does not know, prints `migration_skipped`, and exits
`0`, so the older pods start (same check as the `db` probe).

Never run `alembic downgrade` as part of a deploy or rollback;
`downgrade()` bodies are the manual escape hatch only. **Caveat:** the
tolerance lives in the image being rolled back **to** — rolling back
to a pre-tolerance release (strict `current == head` probe) across a
migration still bricks readiness; recover those by rolling forward.

**Failure-injection drill** — run it when the release carries a
migration, and whenever the migration Job, the `migrate` init container,
the migration runner or the `db` probe changes.

**In CI (the normal way).** Start the `rollback-drill` job: GitHub
Actions → workflow `chart` → **Run workflow**. Pick the commit to test
(the release-cutting commit on `main`, or the candidate tag) and enter
the prior release in `prior` (for example `v0.44.0`; `v0.39.0` or later).

```bash
gh workflow run chart.yml --repo evoila/meho --ref <branch-or-tag> -f prior=v<n>
```

The job runs steps 1 to 5 below on a kind cluster, with a
bring-your-own PostgreSQL (the migration runs in the hook Job). It uses
the prior release's published chart and image, and the chart and image
of the chosen commit. The run summary says whether the way back works.
It fails when the database did not move, because then there is no new
migration and the drill proves nothing. There is no login server and no
Vault in the job, so logins are not tested.

**By hand.** Run the same steps on a sandbox (kind/minikube or the
staging namespace, never prod) when you need the built-in PostgreSQL or
your own values. Use Helm 4. Run it in the mode the release targets:

- [ ] 1. Install the prior release `v(n)` (DB at migration `00NN`) with
  your values file; wait Ready. Per the caveat above, `v(n)` must already
  carry the db-ahead-tolerant probe (#1607) — the drill proves the
  safety net of the release being rolled back *to*.
- [ ] 2. Upgrade to the candidate `v(n+1)` (carrying `00NN+1`) with
  readiness deliberately broken, so the rollout must fail and
  auto-roll-back. Pass the same values file as a normal install. Do not
  use `--reuse-values`: it keeps the old chart's defaults, so the upgrade
  can fail for another reason than the broken probe.

  ```bash
  helm upgrade meho oci://ghcr.io/evoila/meho-chart \
    --version <candidate> --values <your-values-file> \
    --rollback-on-failure --timeout 5m \
    --set probes.readiness.httpGet.path=/definitely-404
  ```

- [ ] 3. Confirm the upgrade fails and Helm auto-rolls-back:
  `helm history meho` shows a failed revision and then a deployed
  rollback revision; the Deployment runs the `v(n)` image again.
- [ ] 4. Delete the backplane pod, every time. A failed upgrade can leave
  the old pod running, so the rollback alone may start nothing. The
  proof is a brand new `v(n)` pod. Assert it reaches `READY 1/1`
  **without any manual `alembic` command**, and that the `db` check of
  `GET /ready` is `ok=true` with detail `current=00NN+1 head=00NN
  db_ahead=true`. With the built-in PostgreSQL, also check that the new
  pod's `migrate` init container logs `migration_skipped`.
- [ ] 5. Clean up by rolling **forward**: re-run the upgrade with
  readiness intact. The DB is already at `00NN+1`; the migration Job
  (or the new pods' `migrate` init container) re-runs as a no-op
  (`alembic upgrade head` is idempotent). The `db` check of the new
  version shows `revision=00NN+1`.

### 7. Post-release

- [ ] Close the release Initiative; update the board / MVP roadmap.
- [ ] Announce to consumers.

## Release candidates — the rc series

The road to v1.0.0 ([#2661](https://github.com/evoila/meho/issues/2661),
milestone "v0.29 — contract freeze (rc series)") is the first time MEHO
ships release candidates. An rc is a **real release** — the same `v*`
tag, the same publish workflows, the same seven artefacts — whose
version carries a SemVer pre-release identifier. Everything in steps
1–7 applies; this section carries only the deltas. No rc tag has ever
been pushed (`git tag -l 'v*-rc.*'` is empty as of v0.45.0), so every
workflow behaviour below is read from the YAML and must be confirmed on
the first rc. The gaps that are left are listed under
[Known gaps](#r9--known-gaps-rc-tags-in-the-pipeline).

### R1 — Version scheme

`vX.Y.Z-rc.N`, `N` starting at 1 — SemVer 2.0 pre-release with a
dot-separated numeric counter (`v1.0.0-rc.1`, `v1.0.0-rc.2`, …):

- The rc names the final version it is a candidate **for**:
  `v1.0.0-rc.N` promotes to `v1.0.0`, never to `v1.0.1`.
- `N` only increments. A re-cut is always `rc.N+1`, never a moved tag:
  `cli-release.yml` tolerates a re-pushed tag (concurrency group,
  L73–78), but a moved tag leaves the image alias, chart version and
  Release assets pointing at bytes no tag describes any more.
- No other identifiers (`-beta`, `-alpha`, `-rc1`). Every
  tag-consuming workflow derives the version by stripping the leading
  `v` and nothing else, so the identifier lands verbatim in the chart
  version, image alias, tarball names and `meho version` (see R4).
- Once an rc exists, `git describe --tags --abbrev=0` returns it.
  Wherever this runbook (steps 2.1 and 3) or the `/release` skill
  derives `PREV` and the question is "since the last **final**
  release", exclude rcs:

  ```bash
  PREV=$(git describe --tags --abbrev=0 --exclude='v*-rc.*' HEAD)   # last final tag
  RC_PREV=$(git describe --tags --abbrev=0 HEAD)                    # last tag of any kind
  ```

### R2 — When an rc is cut

- **`rc.1`** is cut when round 1 of the acceptance evaluation
  ([#2665](https://github.com/evoila/meho/issues/2665)) has delivered
  its matrix and the round-1-recommended GA set is encoded in the
  maturity registry (`backend/src/meho_backplane/features.py`, the
  single source of truth per
  [`docs/codebase/feature-maturity.md`](codebase/feature-maturity.md)).
  Round 2 ([#3379](https://github.com/evoila/meho/issues/3379)) hard-
  depends on both the matrix and the first rc tag — the rc is the
  build it measures.
- **`rc.N+1`** is cut only when the rule in R7 says so — never on a
  schedule.
- No rc for a `v0.x` release. Pre-1.0 minors keep shipping directly
  (breaking changes with migration recipes, per
  [Versioning](#versioning)).
- Nothing is cut from an rc branch. `main` is the only release line;
  an rc tags a confirmed-green `main` commit, exactly like a final tag.

### R3 — Before cutting an rc (pre-flight deltas)

Pin the candidate first — every check in R3 is bound to this one SHA,
and R4 tags exactly it:

```bash
git fetch origin main
RC_SHA=$(git rev-parse origin/main)   # the candidate; do not recompute it later
RC_PREV=$(git describe --tags --abbrev=0 "$RC_SHA")   # previous tag of any kind, relative to the candidate (not to your checkout)
git log -1 --format='%H %s' "$RC_SHA"
gh run list --repo evoila/meho --commit "$RC_SHA" --event merge_group   # the CI run you are verifying
```

If `main` moves while you work through R3, you have two honest
choices: tag `$RC_SHA` anyway (it is the commit the checks were run on),
or restart R3 with the new tip. Never tag a SHA that did not receive the
checks below — that is the moving-branch race the final-release
procedure avoids by selecting its merge commit explicitly.

Run step 1 as written (Tasks closed; **real** `success` on the
merge-queue run of `$RC_SHA` (`--event merge_group`), plus the nightly run; cancelled ≠ green). Then:

- [ ] **Contract gates green on the candidate commit.** Gate 4 of
  #2661 — "contract snapshots + compat gates green across the rc
  series". Confirm each on the run you are about to tag:
  - `CLI API snapshot freshness` (`ci.yml` job
    `cli-api-snapshot-freshness`): `cli/api/openapi.json`,
    `cli/internal/api/client.gen.go` and `docs-site/reference/cli.md`
    regenerate to a clean tree.
  - `backend/tests/test_mcp_tools_snapshot_drift.py` in the Python
    lanes: the committed MCP tools snapshot
    `backend/contracts/mcp-tools-list.json` matches the tool registry.
  - The contract test modules in the Python lanes:
    `backend/tests/test_api_v1_list_envelope_contract.py` (the
    `{items, next_cursor}` envelope over the governed list registry
    **and** the OpenAPI schema the CLI is generated from),
    `backend/tests/test_mcp_tools_list_shape_conventions.py`
    (`tools/list` `inputSchema` parity pins), and
    `backend/tests/cross/test_maturity_surface_drift.py` (#2678: every MCP
    tool / public REST operation / CLI command / `/ui` area resolves to
    a maturity tier, and `docs-site/reference/maturity.md` regenerates
    clean).
  - `migration-compat.yml` (additive-only `upgrade()`). It is
    PR-triggered, so check it on the PRs that carried migrations since
    the previous tag rather than on the `main` run.
- [ ] **Contract diff since the previous tag is classified.** Each pull
  request already ran the `compat-gates` workflow (job `REST API, MCP
  tools and Helm values compatibility`), which fails on a breaking change
  to the public REST API (`/api/v1/`), the MCP tools or the Helm values
  unless the pull request has the
  `breaking-change` label and a `## Breaking changes` section
  ([`docs/codebase/compat-gates.md`](codebase/compat-gates.md)). Run it
  once more over the whole range, on the candidate commit:

  ```bash
  gh workflow run compat-gates.yml --repo evoila/meho --ref main \
    -f base="${RC_PREV}" -f head="${RC_SHA}"
  gh run list --repo evoila/meho --workflow compat-gates.yml --limit 1   # wait for it, then read the log
  ```

  A manual run has no label, so it fails on every break it finds; each
  one must have a `### Breaking changes` bullet. The gate does not cover
  the CLI or the environment variables yet (Known gap 2), so classify
  those by hand and record the result on #2661. The chart job `Lint +
  template + kubeconform (PR build gate)` also keeps the golden renders in
  `deploy/golden/` equal to the chart, so a diff of that folder since the
  previous tag shows what changed in the installed objects. The chart job
  `Upgrade from the last release (Helm 4 server-side apply)` installs the
  last release and upgrades it to the candidate chart; check that it is
  green on the pull requests that changed the chart. To see the file
  diffs:

  ```bash
  git diff "${RC_PREV}".."${RC_SHA}" -- docs-site/reference/cli.md docs-site/reference/maturity.md deploy/charts/meho/values.yaml
  ```

  Anything that is not additive — removed path / operation / field,
  renamed key, tightened enum, changed envelope, dropped MCP tool or
  renamed argument, removed CLI verb or flag, dropped Helm value or env
  var — is a **break**: it needs a `### Breaking changes` bullet with a
  migration recipe in `[Unreleased]`, and, if it lands after `rc.1`, an
  explicit decision on #2661. For `rc.1` the diff spans the whole
  `v0.35.x → 1.0` gap and is expected to be large; the classification
  is what matters, not the size.
- [ ] **CHANGELOG completeness audit** (step 2.1) with `PREV` replaced
  by `RC_PREV` — every PR merged since the previous tag of any kind has
  a bullet in `[Unreleased]`. **Do not roll** `[Unreleased]` into a
  `## [1.0.0-rc.N]` heading: the rc Release body is the audited
  `[Unreleased]` block (R4), and the whole series rolls once, at
  promotion (R8).
- [ ] **Release-body path-freshness gate** (step 3) against the
  `[Unreleased]` block, since that is the body the rc Release carries:

  ```bash
  VERSION=Unreleased   # instead of X.Y.Z; the awk + check_release_body_paths.py lines from step 3 are unchanged
  ```

- [ ] **Security-advisory reconciliation** (step 1, #3380, 1.0 gate 2)
  — run the step-1 commands as written: `### Security` headings in
  `CHANGELOG.md` == rows in
  [`docs/security/advisory-ledger.md`](security/advisory-ledger.md), and
  the published-GHSA count recorded in the ledger snapshot. The rc
  difference is the third command: an **rc** may carry rows still at
  "Owed — decision pending" (the rc is how testers get a fix whose
  advisory is still a private draft, and the row records that), so a
  non-zero count blocks nothing at an rc but must be listed on #2661;
  at the **final** tag it must be `0` — every MEHO-code row closed by a
  published GHSA or an exemption on the policy's sole ground (the entry predates `SECURITY.md`, 2026-05-09 — applies to no current row) — and the dated
  gate-2 statement ("advisories … published" / "no pending advisories
  as of YYYY-MM-DD") is on #2661 (R8).

### R4 — Tag + push, and what the rc tag publishes

There is no release-cutting PR for an rc (nothing rolls). Tag the
candidate pinned at the top of R3 — `$RC_SHA`, unchanged — never a
recomputed `main` tip:

```bash
git fetch origin main
[ -n "${RC_SHA:-}" ] || { echo "RC_SHA is unset — re-run the R3 pin block (a new shell since R3 loses it)"; exit 1; }
git merge-base --is-ancestor "$RC_SHA" origin/main \
  || { echo "$RC_SHA is no longer on main (force-push or revert) — repeat R3 for the current tip"; exit 1; }
[ "$(git rev-parse origin/main)" = "$RC_SHA" ] \
  || echo "main moved past the verified candidate: tag $RC_SHA as verified, or repeat R3 for the new tip"
git tag -a v1.0.0-rc.N -m "MEHO 1.0.0-rc.N: <short summary>" "$RC_SHA"   # a tag with a message, as in step 4
git push origin v1.0.0-rc.N
```

The push fans out to the same four workflows as a final tag (all four
match `tags: ['v*']`: `cli-release.yml` L64, `image.yml` L116,
`chart.yml` L70, `docs-site.yml` L66). What each one does with a
pre-release identifier, read from the YAML:

| Artefact | What `v1.0.0-rc.N` produces | Where |
|---|---|---|
| GitHub Release | Created **auto-published and marked pre-release**: `prerelease: auto` flips the flag on the hyphen in the tag. Body = the `## [1.0.0-rc.N]` CHANGELOG section if one exists, else the `[Unreleased]` block — the documented pre-release fallback, and with R3's no-roll rule the intended path. The body starts with a one-line header: "**Release candidate.** `v1.0.0-rc.N` is a test version before `v1.0.0`. The notes below list all changes since `<last final tag>`." When both sections are empty (or hold only blank lines), the step **fails** and no Release is made: fill `[Unreleased]` and cut `rc.N+1`. | [`cli/.goreleaser.yaml`](../cli/.goreleaser.yaml) `prerelease: auto`; [`cli-release.yml`](../.github/workflows/cli-release.yml) step "Extract release notes from CHANGELOG.md" |
| CLI tarballs | `meho_1.0.0-rc.N_<os>_<arch>.tar.gz` (`{{ .Version }}` strips the `v`); `meho version` prints `v1.0.0-rc.N` (`{{.Tag}}` keeps it). The cosign identity regex `refs/tags/v.+` covers rc tags, so the step-5 verify recipe is unchanged. | `.goreleaser.yaml` L104, L117, L157; `cli-release.yml` L421 |
| `.mcpb` bundle | `meho-claude-desktop-1.0.0-rc.N.mcpb`, attached as the fifth asset. `mcpb pack` accepts a pre-release semver — the PR dry-run already packs `0.0.0-pr<N>` on every bundle PR. | `cli-release.yml` L308–320; [`mcpb-bundle.yml`](../.github/workflows/mcpb-bundle.yml) L90–94 |
| Form-2 download | `meho-linux-1.0.0-rc.N-amd64.tar`, `SHA256SUMS-linux` and `SHA256SUMS-linux.cosign.bundle` on the pre-release. The build waits for the rc's chart `1.0.0-rc.N` and image `:v1.0.0-rc.N`. The cosign identity is `linux-download.yml@refs/tags/v1.0.0-rc.N`, so the step-5 recipe works with `TAG=v1.0.0-rc.N`. | [`linux-download.yml`](../.github/workflows/linux-download.yml); `cli-release.yml` job `linux-download` |
| Backplane image | Alias `ghcr.io/evoila/meho:v1.0.0-rc.N` — `type=semver,pattern={{raw}}` is the only tag-push pattern, and `{{raw}}` keeps the pre-release part; `:main` is not emitted on a tag (`enable={{is_default_branch}}`). The step "Check the release tag is in the image tags" fails the run before the build when the tags do not include `:<tag name>`. Quarantine build → trivy gate → promote → cosign sign → SBOM attest run unchanged, so the rc's promoted **digest** is what the lab deploy pins (R5). | [`image.yml`](../.github/workflows/image.yml) L190–193, L200–307, L342–466 |
| Helm chart | Version `1.0.0-rc.N` (`VERSION="${REF#refs/tags/v}"`), `appVersion` = the git SHA; pushed to `oci://ghcr.io/evoila/meho-chart:1.0.0-rc.N` and anonymously pulled back by exact version. Hyphenated chart versions are already the norm for `main` pushes (`0.1.<date>-<sha>`), so the push path is proven. Always pass the exact `--version 1.0.0-rc.N` when installing. | [`chart.yml`](../.github/workflows/chart.yml) L1805–1823, L1867, L1998 |
| Docs site | **Never moves `latest` or the site default**, so the public site keeps showing the last final release. While the minor has no final tag (`v1.0.0-rc.N` before `v1.0.0`), the rc publishes under **`1.0`**: the rc docs are that minor's docs in progress. Once the minor has a final tag (`v1.0.1-rc.1` after `v1.0.0`), the rc publishes under its own name (`1.0.1-rc.1`), because `latest` serves the `1.0` folder. A maintainer can remove an old rc entry with `mike delete --push <name>`. | [`docs-site.yml`](../.github/workflows/docs-site.yml) step "Deploy versioned docs"; [`scripts/ci/docs_deploy.sh`](../scripts/ci/docs_deploy.sh) |

Verify per step 5, with these substitutions: the Release **is** marked
pre-release; `meho version` → `v1.0.0-rc.N`; image alias
`:v1.0.0-rc.N`; chart `1.0.0-rc.N`; bundle
`meho-claude-desktop-1.0.0-rc.N.mcpb`; docs at
`https://evoila.github.io/meho/1.0/` (the deploy step prints the
version it published). Do **not** add a `whats-new.md`
section for an rc — the single `[v1.0.0]` section at promotion covers
the series (the rc docs publish whatever `whats-new.md` holds at the
tagged commit, which is fine).

### R5 — Deploy the rc to the lab

Step 6 as written, against the lab cluster, with the rc pins:

- [ ] `helm upgrade … oci://ghcr.io/evoila/meho-chart --version 1.0.0-rc.N`
  (exact version) with `image.digest` set to the digest the rc's
  `image.yml` run promoted — the supply-chain baseline above (deploy by
  digest, `cosign verify` first) applies to an rc exactly as to a
  final; the rc is not a shortcut around it.
- [ ] Smoke; **smoke-green** with evidence. A red smoke on an rc is
  cheaper than on a final, but it is still a release incident: record
  it on #2661 and it forces `rc.N+1` (R7).
- [ ] 6a post-deploy enablement gates (`GET /ready` `features`).
- [ ] 6b rollback drill when the series carries a migration: the rc
  is the natural `v(n+1)` for the drill, with `v(n)` = the last
  **final** release (`PREV` from R1). Run it on the first rc that
  carries the migration and re-run only if the migration Job, the
  `migrate` init container, the migration runner or the `db` probe
  changes in a later rc.

### R6 — Acceptance round 2 against the rc (#3379)

Only after R5 is smoke-green. Round 2 is the release-candidate
regression run of the self-run acceptance evaluation:

- [ ] The operator re-runs the round-1 scenario set (S0–S14, rubric
  unchanged, the same execution kit reused as-is) against the R5
  deploy.
- [ ] Deliverable: the round-2-vs-round-1 matrix diff — per-feature
  usefulness / correctness deltas, new friction events, every
  regression tagged **blocker / major / minor**.
- [ ] Blocker / major regressions are filed into the per-cycle
  hardening line under #221 and either **fixed on `main`** (→ `rc.N+1`,
  R7) or **explicitly waived on #2661 with rationale**. Minors are
  filed and do not block.
- [ ] The GA set is confirmed or revised from the round-2 evidence and
  recorded on #2661. A revision is a `features.py` edit — a contract
  change (tool descriptions, OpenAPI `x-maturity`, CLI labels, the
  generated index all derive from it), so it lands on `main` **before
  the last rc**, never between the last rc and the final tag.
- [ ] Record on #2661: rc tag, run date, matrix-diff link, verdict.

### R7 — `rc.N+1` or promotion?

Cut **`rc.N+1`** (back to R3) when any of these holds after `rc.N`:

- Round 2 on `rc.N` found a blocker or major that was fixed rather than
  waived — the fix is on `main` and must be re-measured on a build that
  contains it.
- Any commit on `main` after `rc.N` touches a contract surface (the R3
  diff command run as `git diff v1.0.0-rc.N..main -- …` is non-empty),
  including the R6 maturity reclassification.
- A `### Security` fix landed after `rc.N`.
- `rc.N`'s smoke, 6a or 6b was red, or any of its four publish
  workflows was red. A red rc is not evidence of anything.

**Promote** `rc.N` to the final tag when all of these hold:

- Round 2 completed on `rc.N` with zero unresolved blocker / major
  regressions (#3379 DoD), and the final GA / Beta / Experimental scope
  is recorded on #2661 and encoded in `features.py` at `rc.N`.
- The R3 contract gates were green on `rc.N`'s commit, and nothing but
  Markdown changes `main` between `rc.N` and the release-cutting merge
  commit — the release-cutting PR is the **only** commit in that range:

  ```bash
  REL_SHA=$(gh pr view <release-cutting-pr#> --repo evoila/meho --json mergeCommit --jq .mergeCommit.oid)
  git log --oneline "v1.0.0-rc.N..${REL_SHA}"                 # exactly one entry: the release-cutting merge
  git diff --stat "v1.0.0-rc.N..${REL_SHA}" -- . ':!*.md'      # empty: no non-Markdown change since the last rc
  ```

  A non-empty second command means the final tag would ship code no rc
  measured. Cut `rc.N+1` instead.
- Gate 2 holds: the advisory ledger shows every owed GHSA published (R3)
  and the dated statement is on #2661.

### R8 — Promotion to the final tag

Steps 2–7 as written, with `PREV` = the last **final** tag (R1
`--exclude`), plus:

- [ ] **Roll the whole series once.** `[Unreleased]` → `## [1.0.0] -
  YYYY-MM-DD` covers everything since `PREV`, i.e. every rc's content.
  The completeness audit (step 2.1) runs from `PREV`, not from the last
  rc.
- [ ] **State the stability scope in the release notes (1.0 gate 5).**
  Open the `[1.0.0]` section with a `### Stability scope` block listing,
  by feature key, what ships **GA** (carries the 1.0 stability promise),
  **Beta** (with its target-GA milestone and tracking issue — its road
  to GA) and **Experimental** (outside the promise). Copy it from
  `docs-site/reference/maturity.md` at the tagged commit — the page is
  generated from `features.py` and freshness-gated by
  `test_maturity_surface_drift.py`, so it cannot disagree with what the
  build advertises — and link the published page. `cli-release.yml`
  makes this section the GitHub Release body, which is where gate 5
  is checked.
- [ ] `docs-site/reference/whats-new.md`: one `## [v1.0.0]` section
  for the series (step 2.4).
- [ ] Upgrade row files for v1.0.0 (step 3), covering every
  upgrade-relevant change since `PREV`, written into `deploying.md` by
  `upgrade_rows.py --write`.
- [ ] Tag `v1.0.0` on `REL_SHA` per step 4. Verify per step 5 — the
  Release is **not** marked pre-release; `meho version` → `v1.0.0`;
  chart `1.0.0`; docs republish `1.0` in place, and this final tag
  moves `latest` and the site default to `1.0` (the rc tags did not).
- [ ] The security sheet of `v1.0.0` is on the Release, and every
  measured part is filled from this release's data: the three
  test-install parts too (step 5).
- [ ] #2661 definition of done: all five gates recorded as holding on
  the promoted rc; the rc tags stay (they are the audit trail of what
  was measured).

### R9 — Known gaps: rc tags in the pipeline

The tag-driven workflows now handle rc tags (#3860): the docs site
keeps `latest` on the last final release, the rc Release has an rc
header and fails when its notes are empty, the image workflow checks
the `:v1.0.0-rc.N` tag, and the README guard skips rc tags. Two gaps
are left. Each is a follow-up task.

1. **The `/release` skill still uses `git describe --tags --abbrev=0`
   without `--exclude`.** Once an rc exists, that returns the rc.
   This runbook already excludes rcs where it derives `PREV` (R1); the
   skill needs the same edit (tracked separately).
2. **The compatibility gate covers only the REST API, the MCP tools and
   the Helm values.** The `compat-gates` workflow
   ([`docs/codebase/compat-gates.md`](codebase/compat-gates.md)) checks
   the public OpenAPI snapshot with oasdiff and the committed MCP
   `tools/list` snapshot (`backend/contracts/mcp-tools-list.json`), and
   a break needs the `breaking-change` label. It also compares the keys of
   `deploy/charts/meho/values.yaml` and `values.schema.json`, and the chart
   job keeps golden renders in `deploy/golden/`. The chart job also
   upgrades from the last release, but only for the Helm install. Still
   missing: an update-from-previous-tag test for the other install forms,
   an env-var registry snapshot, and a check of the CLI verbs and flags. Until they exist,
   R3 classifies those by hand. The workflow also does not run in the
   merge queue (labels are not visible there), so it is not a required
   check yet.

## Checklist

```
[ ] 1. Tasks merged; merge-queue CI GREEN on the tagged commit, nightly green (cancelled ≠ green —
       do not re-run a queue run, wait for the next green nightly run on `main`
       that contains the commit); version picked
[ ] 1a. Advisory ledger reconciled: `### Security` headings == ledger rows;
        GHSA count recorded; at a GA tag zero "Owed — decision pending"
        rows (docs/security/advisory-ledger.md; SECURITY.md disclosure steps)
[ ] 2. CHANGELOG: completeness audited, missing bullets backfilled,
       [Unreleased] rolled to [X.Y.Z] (post-tag work left behind);
       docs-site/reference/whats-new.md section added for [X.Y.Z]
       (publishes with the v* tag — skipping it ships a stale What's new);
       connector kit check green
       (scripts/release/check_connector_kit_release.py);
       "Tested live on" table checked, record up to date
       (scripts/ci/check_tested_live_claims.py)
[ ] 3. Release-body path-freshness gate green
       (scripts/release/check_release_body_paths.py — sister to #928);
       upgrade-relevant change → row files, written into deploying.md by
       upgrade_rows.py --write; release-cutting PR merged to main
[ ] 4. Tagged vX.Y.Z + pushed
[ ] 5. GH Release notes correct (not [Unreleased] fallback); image, chart,
       CLI tarballs all published; form-2 download + SHA256SUMS-linux
       attached, signature and checksum checked; appliance-build's
       release-test job green before its publish; operation catalog and
       change file attached, signatures checked; security sheet, SBOM
       and scan report attached, test-install results added (final
       release)
[ ] 6. Deployed to the lab cluster; smoke-green
[ ] 6a. Post-deploy enablement — for each gate in /ready features:
        configure the env vars per the cited doc; verify gate
        flips to configured (read features with the metrics token)
[ ] 6b. Rollback drill (releases carrying a migration): run the
        `rollback-drill` job of chart.yml; broken-readiness upgrade
        auto-rolls-back; a new rolled-back pod reaches Ready with
        db_ahead=true and no manual alembic (#1607)
[ ] 7. Initiative closed; board/roadmap updated; consumers notified

[ ] rc. Release candidates (vX.Y.Z-rc.N, the v1.0.0 series — section
        "Release candidates"): contract gates green on the candidate
        commit + contract diff since the previous tag classified;
        [Unreleased] audited (PREV = last tag of any kind) but NOT rolled;
        path-freshness gate run against [Unreleased]; advisory ledger
        reconciled per 1a ("Owed — decision pending" rows allowed on an
        rc, listed on #2661; zero at GA); RC_SHA pinned BEFORE the
        checks and tagged unchanged (R4 aborts if it left main); Release
        marked pre-release, image :vX.Y.Z-rc.N, chart X.Y.Z-rc.N; lab
        deploy pinned to exact chart version + promoted image digest,
        smoke-green; round-2 run (#3379) -> rc.N+1 on a fixed
        blocker/major, any contract-surface or Security change, or a red
        rc; promote via steps 2-7 with PREV excluding rcs, only Markdown
        between the last rc and the release-cutting merge, and a
        "Stability scope" (GA / Beta / Experimental) block opening [X.Y.Z]
```

## Failure modes seen (do not repeat)

- **v0.3.1 → v0.5.0:** `v0.3.2` skipped, and the CHANGELOG was never
  rolled, so v0.5.0's notes omitted ~24 PRs. Fixed retroactively; step 2
  prevents recurrence.
- **Empty release notes:** `cli-release.yml` falls back to `[Unreleased]`
  when no `## [X.Y.Z]` section exists at tag time. For a final tag,
  always roll (step 2) *before* tagging (step 4); an rc deliberately does
  not roll and rides this fallback (R3), so for an rc the audit of
  `[Unreleased]` is the guard.
- **Strict `current == head` readiness vs pre-upgrade migrations
  (v0.12.0, 2026-06-08, ~2.5h outage):** the migration Job committed
  `0037` before the Deployment rolled; the new release failed
  readiness; `--atomic` rolled the manifests back but not the schema,
  and the restored `v0.11.0` pods failed their own strict `db` probe
  (`current=0037 head=0036`) forever — recovery required rolling
  *forward*. Closed by #1607 (db-ahead-tolerant probe + section 6b's
  drill). Remember: the tolerance must exist in the image being
  rolled back **to**.
- **Tagging off a red / cancelled `main` (v0.5.0):** the publish
  workflows have no green-main gate — the `v*` tag publishes whatever
  `main` is. During the v0.5.0 cut, merge-storm concurrency cancellation
  made a red `main` read as "cancelled" rather than "failed", and a
  cancelled run was treated as good enough to tag. A cancelled run is
  inconclusive, not a pass. Step 1 now makes both gates explicit:
  confirm the tagged commit's merge-queue run is a real `success`. For a
  `cancelled` or missing run, wait for the next green nightly run on `main`
  that contains the commit. Do not re-run the queue run.

## v0.7 follow-ups (deprecation removals)

When cutting v0.7, drop these v0.6.x compatibility shims:

- **MCP `add_to_memory.content` -> `body` alias shim** (G0.13-T4,
  #1134). Remove the `content` field from
  `backend/src/meho_backplane/mcp/tools/memory.py`'s `inputSchema`
  `properties`; drop the `anyOf` clause; restore
  `required: ["body", "scope"]`. Drop the body/content resolution
  branch + the `add_to_memory_field_deprecated` log emission from
  `_add_to_memory_handler`. Update
  `backend/tests/test_mcp_tools_memory.py` to assert `content` is
  rejected by the JSON-Schema gate (re-introduce a variant of the
  deleted `test_tools_call_add_to_memory_rejects_legacy_content_field`
  test). CHANGELOG `[0.7.0]` entry under **Removed** naming the shim
  and pointing at this paragraph.
