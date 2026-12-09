# Rafter stack releases

This repository publishes qualified Rafter stack releases. Each
[`releases/v*.json`](releases/) manifest pins exact commits for the Raft
kernel, application API, runtime and storage, transport, and starter. The
stack version follows SemVer independently of the component versions. A
runtime, app, transport, or starter change can ship with the same kernel.

## Qualify a release

Add a candidate manifest and its reviewed composed invariant lockfile at
`release-locks/<candidate-tag>/Cargo.lock`. The lockfile is resolved from the
exact component sources using the
[source composition helper](https://github.com/zraftz/rafter-qualification/blob/main/docs/invariant-source-composition.md).
Choose a published baseline and run the workflow from the candidate branch.

```sh
gh workflow run release.yml --repo zraftz/releases --ref main \
  -f baseline_tag=v0.0.2-alpha.3 -f candidate_tag=v0.0.2-alpha.4
```

Qualification uses the published baseline binary and builds the exact
candidate with locked dependencies. The three-node harness runs clean
restarts, forced kills, and planned maintenance with continuous reads and
writes through upgrade and rollback. Planned maintenance drains client
requests, verifies leadership handoff through a fresh quorum operation, and
waits for each returning replica to apply through a fixed committed index.
The startup check verifies that an incompatible directory is refused before
repair changes it. The supported window uses wire and disk format v1.

The historical [v0.0.2-alpha.2 release](https://github.com/zraftz/rafter/releases/tag/v0.0.2-alpha.2)
provides the retained baseline assets for both initial manifests.

## Publish a release

Merge the candidate manifest to the default branch and dispatch the same
workflow with `-F publish=true`. Publishing requires 44 green invariant verdicts
from the pinned qualification workflow. The receipt binds the verdicts to
the candidate manifest and lockfile, composed source tree, verifier commit,
Linux build dependency and feature graph, and current workflow attempt. The
verifier's graph must match the candidate executable's. The workflow verifies
the bundle and manifest pair from the same run. It then compares the draft
asset digests with the qualified files before publishing. Published tags and assets are immutable.
The public tag identifies the release manifest commit.

Each release includes the qualified Linux x86-64 binaries, build receipts,
Cargo lockfiles, six synthetic replica directories, and qualification evidence
in a single bundle. The release also attaches the startup refusal proof and
SHA-256 checksums. The replica directories are per-node captures for recovery
tests. Keep each archive side's node ID and cluster ID when restoring it, and
generate fresh development TLS credentials.
