# Use the reusable Go attestation workflow

Get signed [SLSA v1 provenance](https://slsa.dev/provenance/v1) for a Go binary
by calling one reusable GitHub Actions workflow from your repository. The
workflow installs the `stamp` CLI, builds your binary with the `go-builder`
attestor, signs the provenance and uploads a Sigstore bundle as a workflow
artifact.

**The build runs inside the workflow.** The workflow builds your binary itself,
from a build spec checked into your repository. There is no input that accepts a
build command, so a caller cannot inject commands into the signed job. The
signing certificate identifies the reusable workflow and its ref, not your
workflow.

## Prerequisites

- A `go.mod` at the repository root. The workflow reads the Go version from it.
- A build spec, `.slsa-goreleaser.yml` by default. See [Build spec](#build-spec).
- For key-based signing only: a private key and its public key. See
  [Sign with a local private key](sign-with-local-key.md) and
  [Generate signing keys](generate-keys.md).

## Call the workflow

```yaml
name: Build with provenance

on:
  push:
    tags: ["v*"]

jobs:
  provenance:
    permissions:
      id-token: write
      contents: read
    uses: thomsonreuters/stamp/.github/workflows/reusable-go-attestation.yml@<ref>
    with:
      build-config: .slsa-goreleaser.yml
```

Replace `<ref>` with a release tag or a commit SHA of `thomsonreuters/stamp`. A
commit SHA is the safest choice because it cannot be moved. The same ref appears
in the signing certificate, which is what verifiers pin.

The repository's own
[sample caller](https://github.com/thomsonreuters/stamp/blob/main/.github/workflows/sample-go-attestation.yml)
builds `stamp` and then runs `stamp verify` on the result.

## Inputs

| Name              | Required | Default                | Description                                                                                                       |
| ----------------- | -------- | ---------------------- | ----------------------------------------------------------------------------------------------------------------- |
| `build-config`    | No       | `.slsa-goreleaser.yml` | Path to the build spec in your repository.                                                                        |
| `stamp-version`   | No       | pinned release         | `stamp` release to install, such as `1.0.1` or `v1.0.1`. Pass `latest` to opt in to the newest release.           |
| `upload-to-rekor` | No       | `auto`                 | `auto` uploads for keyless signing and skips for key-based signing. `true` always uploads, `false` never uploads. |
| `tuf-url`         | No       | empty                  | TUF repository URL. Empty uses the public Sigstore TUF repository.                                                |
| `artifact-name`   | No       | `go-provenance`        | Name of the workflow artifact that holds the bundle.                                                              |

The default `stamp-version` is pinned, so a run does not change when a new
release appears. Raise it deliberately, or pass `latest` if you accept that.

## Secrets

All secrets are optional. Without `SIGNING_KEY` the workflow signs keyless.

| Name                   | Description                                                                                               |
| ---------------------- | --------------------------------------------------------------------------------------------------------- |
| `SIGNING_KEY`          | PEM-encoded private key. Setting it switches to key-based signing.                                        |
| `SIGNING_KEY_PUBLIC`   | PEM-encoded public key. Required when key-based signing uploads to Rekor. Also used to verify the bundle. |
| `SIGNING_KEY_PASSWORD` | Password for an encrypted `SIGNING_KEY`.                                                                  |

Pass them explicitly:

```yaml
    secrets:
      SIGNING_KEY: ${{ secrets.SIGNING_KEY }}
      SIGNING_KEY_PUBLIC: ${{ secrets.SIGNING_KEY_PUBLIC }}
      SIGNING_KEY_PASSWORD: ${{ secrets.SIGNING_KEY_PASSWORD }}
```

The workflow writes each key file with mode 600 under `${RUNNER_TEMP}` and
shreds it in a final step that runs even when the build fails.

Key-based signing only runs for a `push` or `workflow_dispatch` on a protected
branch. The build executes code and flags from the calling repository while the
key files are on the runner, so the workflow stops before checkout when
`SIGNING_KEY` is set and the run comes from a tag, a pull request or an
unprotected branch. Keyless signing has no such restriction. Turn on branch
protection for the branch you sign from.

## Outputs

| Name              | Description                                                             |
| ----------------- | ----------------------------------------------------------------------- |
| `artifact-name`   | Name of the uploaded artifact holding the Sigstore bundle.              |
| `subject-digest`  | Digest of the built binary (the in-toto subject), as `sha256:<hex>`.    |
| `rekor-log-index` | Rekor log index of the uploaded entry. Empty when nothing was uploaded. |

The artifact contains the [Sigstore bundle](https://docs.sigstore.dev/about/bundle/)
(v0.3) at `attestations/go-builder/<id>.sigstore.json`. The bundle holds the
signed provenance statement, the signing certificate or key hint, and the Rekor
entry when one was uploaded. It does not contain the binary itself.

To use the bundle in a later job, download the artifact:

```yaml
  publish:
    needs: provenance
    runs-on: ubuntu-latest
    steps:
      - uses: actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093 # v4.3.0
        with:
          name: ${{ needs.provenance.outputs.artifact-name }}
          path: attestations
```

## Permissions

The workflow runs a single job that needs exactly these permissions, and your
calling job must grant them because a called workflow cannot exceed the caller's
permissions:

| Permission        | Why                                                       |
| ----------------- | --------------------------------------------------------- |
| `id-token: write` | Requests the GitHub OIDC token used for keyless signing.  |
| `contents: read`  | Checks out your repository and reads the `stamp` release. |

Key-based signing does not use the OIDC token, but the permission stays so one
workflow serves both modes.

## Build spec

The `go-builder` attestor reads a YAML build spec:

```yaml
version: 1
binary: myapp
main: ./cmd/myapp
goos: linux
goarch: amd64
env:
  - CGO_ENABLED=0
flags:
  - -trimpath
ldflags:
  - "-s -w"
```

The attestor runs `go mod vendor` and then `go build` from this spec. See
[the go-builder reference](../../reference/attestors.md#go-builder) for the
fields.

## Verify the result

A verifier pins the signer identity to the reusable workflow and the ref you
called. For keyless signing:

```bash
stamp verify ./attestations/go-builder/<id>.sigstore.json --rekor \
  --expected-issuer https://token.actions.githubusercontent.com \
  --expected-san 'https://github.com/thomsonreuters/stamp/.github/workflows/reusable-go-attestation.yml@<ref>'
```

For key-based signing, pass `--public-key ./signer.pub` instead of the identity
flags. See [Verify an attestation](verify-attestation.md).

The workflow also runs `stamp verify` on its own output. For keyless signing
that check confirms the signature, the certificate chain, the Rekor inclusion
proof, the GitHub OIDC issuer and that the certificate subject is this workflow
file. It leaves the repository and ref open, because they depend on who calls
the workflow. Pin the exact identity in your own verification step as shown
above.

## Trust model

- **Trust root.** By default `stamp` trusts the public Sigstore TUF repository
  (`https://tuf-repo-cdn.sigstore.dev`) for the Fulcio, Rekor and timestamp
  services and their keys. Set `tuf-url` to use a different TUF repository.
- **Signer identity.** For keyless signing, the identity is the Fulcio
  certificate issued for this workflow run. Its subject names the reusable
  workflow file and ref, and its issuer is GitHub Actions OIDC.
- **Build isolation.** The build runs inside the signed job, driven by a spec in
  your repository. The caller supplies no commands, so the workflow's provenance
  describes exactly what ran in it.
- **Release download.** The workflow looks up the `stamp` release with the
  workflow token and verifies the archive against the release's
  `stamp_<version>_checksums.txt`. The checksum file comes from the same release
  as the archive, so it detects a corrupted or partial download but does not
  prove who built the release.
- **Key-based signing.** Whoever can read `SIGNING_KEY` can sign as you. Keys
  are not rotated or revoked by this workflow. Because the build runs caller
  code next to the key, the workflow only signs with a key on a `push` or
  `workflow_dispatch` from a protected branch. That makes the branch's review
  and protection rules the trust boundary for the key.

## Limitations

- Linux amd64 runners only. The workflow runs on `ubuntu-latest`.
- The signed provenance covers one binary, the one the build spec produces.
- A keyless run with `upload-to-rekor: false` leaves the short-lived certificate
  without a transparency-log timestamp, and the workflow warns about it.

## See also

- [Sign keyless with Fulcio and OIDC](sign-keyless-with-fulcio.md)
- [Sign with a local private key](sign-with-local-key.md)
- [Upload an existing attestation to Rekor](upload-to-rekor.md)
- [Verify an attestation](verify-attestation.md)
- [go-builder attestor reference](../../reference/attestors.md#go-builder)
