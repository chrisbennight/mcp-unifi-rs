# Distribution and maintenance

## Available artifacts

The repository publishes a Linux x86-64 container to
`ghcr.io/chrisbennight/mcp-unifi-rs`. There are no separately published native
binaries or tested ARM images. Source builds use the locked Cargo dependencies;
CI validates Linux with the toolchain in `rust-toolchain.toml`.

GitHub Actions publishes only after source checks, source scanning, the image
build and isolated smoke tests succeed. The publishing job loads the exact
saved image from that exact workflow run and attempt. It verifies the archive
and loaded image configuration against the tested identity, then verifies the
published immutable manifest against that configuration. It does not rebuild the
image. Pull requests have no publication credentials.

The build explicitly selects `linux/amd64`, and the evidence step verifies that
platform and the full source revision after both native smokes and the existing
software inventory succeed. Skopeo reads the original archive and daemon
configuration bytes; Docker IDs are not assumed to be configuration digests.
The CI-only tool comes from the Ubuntu package repository. Runtime deployments
do not require Skopeo.

Checks select the changed inputs. Markdown runs documentation checks; Rust tests
run without building an image. Runtime and image packaging changes select the
image, while Compose examples select their configuration check. The tracked
source secret scan runs for every candidate. Manual runs select
all checks; missing Git history fails selection. Existing check names remain
required even when their costly steps are skipped.

The smoke test uses the image tagged for that commit and disables registry pulls.
If the locally built image is missing, validation fails rather than testing a
different image downloaded under the same tag.

Every push to `main` with image inputs, and every manual run on `main`, publishes its newest commit as
`sha-<full-commit>` and then moves `latest` forward; `latest` never moves back to an older commit. A version tag such
as `v1.2.3` runs the [release workflow](../.github/workflows/release.yml), which adds
that version to the image `main` already published for the tagged commit. It does
not build, does not move `latest`, and fails if there is no such image or `main` did not attest it.
Each attempt pushes its image under a temporary `candidate-<run ID>-<attempt>` tag. The commit
tag is assigned last, after the attestation and the publication record. If a run fails before
that, re-run its failed jobs within a day, while the tested image is still stored; later, re-run
all jobs. A new run for a commit that already has its tag builds nothing and succeeds. If another
run publishes the commit first, a re-run of the failed jobs fails and the published image stays. Someone with package access
can still move a tag, so use a registry digest for a repeatable deployment. Package visibility and pull permissions are separate
from repository visibility.

## Verify and retain a deployment

1. Select a successful main build that completed image publication in
   [GitHub Actions](https://github.com/chrisbennight/mcp-unifi-rs/actions/workflows/build.yml)
   and record its full source revision.
2. Pull the corresponding `sha-<full-commit>` image, authenticating to GHCR if
   the package is private. Record the `sha256:` registry digest printed by
   Docker, then use `ghcr.io/chrisbennight/mcp-unifi-rs@sha256:<digest>` in the
   deployment. See GitHub's [pull by digest instructions](https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-container-registry#pull-by-digest).
3. Inspect the pulled image with `docker image inspect`. Check
   `org.opencontainers.image.source`, `org.opencontainers.image.revision`, OS
   and architecture against the selected workflow and host. A label provides
   a consistency check; it is not a cryptographic attestation.
4. Retain the digest, source revision, protected configuration and software
   inventory alongside your deployment record. Do not put credentials in an
   issue or shared artifact.

CI attaches a `software-inventory` artifact to the build for 30 days. It contains
SPDX JSON inventories of the tracked source and tested container, image metadata,
the source revision, and SHA-256 checksums. Source inventory includes lockfile
dependencies for multiple platforms and tests; it is not an exact list of crates
linked into the executable. Image scanners can miss statically linked Rust
components, so use both inventories. Missing license or version fields mean
the scanner could not determine them.

The checksum for `image.tar` describes the saved Docker archive, available for
one day on publishing runs. The attempt-specific `tested-image` artifact also
contains `tested-image.json`, which binds the archive and configuration digests
to the source workflow and the attempt that tested the image. If only the publishing job
is repeated, its publication record has a later attempt number. These digests differ from a registry
manifest digest.

After the pushed image verifies against the tested configuration, CI retains
`unifi-publication.json` in `unifi-publication-<run ID>-<run attempt>`. It records
the canonical source repository, full revision, source ref, designated workflow,
run and attempt, the commit tag that is assigned next, immutable manifest digest, and platform.
A record is uploaded only after the pushed image is verified and attested, but before the commit
tag is assigned; if the run fails after that, the tag may name another run's image. Stale outputs are
removed before validation. Consumers must authenticate the designated successful
workflow run and its artifact. The unsigned record grants no deployment authority.
Checksums detect a mismatched download but do not authenticate its author.
Inventories are not vulnerability scans or signed attestations. Preserve them
before Actions retention expires if you need a longer record.

CI attests each published image with a GitHub build attestation, and a release
needs one from `main`. A private repository needs an eligible Enterprise Cloud
plan for this. The tested-image transfer currently uses `docker save`
and `docker load`, so it does not claim to preserve BuildKit attestations. See
[GitHub's availability and verification requirements](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations).

## Upgrade and rollback

Read changes since your recorded revision, including tool contracts,
configuration and controller compatibility. Keep the old image digest and
configuration, then start the new image with the same explicit transport and
permissions. Check liveness and make a read-only inventory call before enabling
workflows that confirm changes.

The server has no persistent application database to migrate. Rolling back means
redeploying the saved image digest with its matching configuration. It does not
undo changes already made to a controller. Secret rotations and controller
upgrades may also make an old configuration or image unusable; verify those
separately. Do not retry a timed-out confirmed action as part of a health check.

## Repository administration

Require pull requests on `main` and the current-head checks `test / test`,
`image`, and `pr-review/gate`. Prevent force pushes and deletion of `main`.
An administrator must apply and verify these rules in GitHub; committing a
workflow does not enforce branch protection. Request AERB through its GitHub
integration for every candidate and inspect the actual current-head result.
Its installation and posting access must cover this repository.

The existing [Renovate configuration](../renovate.json) permits routine image,
workflow and scanner updates and security-driven Cargo updates. Cargo lockfile
maintenance is disabled. Renovate must be installed or enrolled for this GitHub
repository; the configuration alone does not schedule it. Administrators should
verify a dependency update PR, enable available dependency alerts, and keep
the service's permissions limited to its needs. Do not carry over private Gitea
collaborator names or assume its webhook and permissions transferred.

Before public visibility, establish the monitored private reporting route
described in [SECURITY.md](../SECURITY.md). Repository visibility, package
visibility, protected-branch rules and security notifications are separate
settings, and none is implied by a merge.
