# Store Attestations in S3

Keep signed attestations in an S3 bucket under the digest of what they
describe, and find them again later by that digest.

## Prerequisites

- `stamp` binary on `PATH`.
- A bucket, and AWS credentials that the default credential chain can find:
  environment variables, a shared-config profile, a web-identity role (such as
  the role a GitHub Actions job assumes through OIDC), or an instance role.
  stamp has no credential flags, and a configuration file cannot carry a
  credential.
- A signing key. See [sign-with-local-key.md](sign-with-local-key.md).
- Permission to write (`s3:PutObject`) and, to read back, to list and get
  (`s3:ListBucket`, `s3:GetObject`). Example policies are in the
  [destinations reference](../../reference/destinations.md#credentials-and-permissions).

## Know what an attestation is stored under

An attestation is stored once under each digest its statement names, as
`<algorithm>/<value>/<bundle-digest>.sigstore.json`. Only `sha256`,
`gitCommit`, and `gitTree` digests are stored; others, such as `sha1`, are
skipped. You find an attestation again by one of those digests, so know which
one the attestor you use produces:

| Attestation                               | Stored under                                               | Look it up by                                      |
| ----------------------------------------- | ---------------------------------------------------------- | -------------------------------------------------- |
| `git` attestor                            | `gitCommit` (the commit SHA), and a `sha256` of the commit | The commit SHA, from `git rev-parse HEAD`          |
| `file` attestor, default                  | `sha256` of a manifest of the files                        | Not the file's own hash. Use `subject-mode`, below |
| `file` attestor, `subject-mode=all-files` | `sha256` of every file, and of the manifest                | `shasum -a 256 <file>` (`sha256sum` on Linux)      |
| `stamp container sign`                    | `sha256` of the image manifest                             | The image digest a registry reports                |

The `file` attestor's default subject is a digest of a manifest of the
attested files, so hashing the artifact does not find it. To store an
attestation under the artifact's own hash, add `--set subject-mode=all-files`
(or `hybrid` with `subject-include` patterns to choose which files).

## Write during a run

1. Run the attestor with an S3 destination:

   ```bash
   stamp run --attestor file --set paths=app.bin --set subject-mode=all-files \
     --signer key --private-key ./signing.key \
     --persist --destination s3 \
     --destination-set bucket=my-attestations \
     --destination-set region=us-east-1
   ```

   The run prints where the attestation went (digests shortened here):

   ```text
   ✓ Attestation saved to: s3://my-attestations/sha256/5998c9e0.../2b054316....sigstore.json
   ```

   Only the first location is printed. An attestation about several subjects is
   stored once under each, with identical bytes.

2. If the role that writes may use only some digest names, say so with
   `algorithms`. A git attestation carries a `sha256` digest of the commit as
   well as the `gitCommit` one, so a role limited to `gitCommit/` would be
   denied on the second write and fail the job. This writes only the first:

   ```bash
   stamp run --attestor git --signer key --private-key ./signing.key \
     --persist --destination s3 \
     --destination-set bucket=my-attestations \
     --destination-set algorithms=gitCommit
   ```

3. In workflow mode, list the destination on the workflow in the
   configuration file. No `--persist` is needed:

   ```yaml
   workflows:
     - name: release
       failure_policy: fail-fast
       destinations:
         - type: s3
           config:
             bucket: my-attestations
             region: us-east-1
       attestors:
         - name: artifact
           type: file
           config:
             paths: [dist/app.bin]
             subject-mode: all-files
   ```

   Run it with `stamp --config ./stamp.yaml run release`, giving the signing
   flags as above or setting them in the same file. Keep
   `failure_policy: fail-fast`, the default: with `continue`, a failed write is
   only logged and the workflow still reports success.

Writes are checked before any attestor runs, so a missing bucket or a
misspelled setting fails the job at once.

## Store a bundle you already have

`stamp store put` stores bundles that are already signed, from files or from
standard input:

```bash
stamp store put --bucket my-attestations bundle.sigstore.json

stamp run --attestor file --set paths=app.bin --set subject-mode=all-files \
  --signer key --private-key ./signing.key --quiet |
  stamp store put --bucket my-attestations -
```

Add `--algorithm gitCommit` to write under one digest name only. Putting the
same bundle again prints `already stored` and changes nothing.

## Look an attestation up and verify it

1. Work out the digest to look up. For a file stored with `subject-mode=all-files`:

   ```bash
   shasum -a 256 app.bin
   ```

2. Fetch what is stored under it, written to files so the bytes are exact:

   ```bash
   stamp store get --bucket my-attestations \
     --subject sha256:5998c9e0ff2673563c2e7cd95ed9bfc319c911c32da3852e1fc7544a15bfebad \
     --output-dir ./evidence
   ```

   Without `--output-dir` the result is JSON with each bundle inline. Add
   `--quiet` to print only the JSON.

3. Verify before you rely on it. The bucket is not a trust anchor: `get` only
   checks that a bundle's bytes match the digest in its name.

   ```bash
   stamp verify ./evidence/<bundle-digest>.sigstore.json --public-key ./public.pem
   ```

   See [verify-attestation.md](verify-attestation.md) for certificate-signed
   bundles.

## Try it without AWS

Any S3-compatible server works, such as MinIO. Give the endpoint and ask for
path-style addressing. The credentials still come from the environment.

```bash
export AWS_ACCESS_KEY_ID=minioadmin AWS_SECRET_ACCESS_KEY=minioadmin AWS_REGION=us-east-1

stamp run --attestor file --set paths=app.bin --signer key --private-key ./signing.key \
  --persist --destination s3 \
  --destination-set bucket=attestations \
  --destination-set endpoint=http://localhost:9000 \
  --destination-set path_style=true

stamp store get --bucket attestations --endpoint http://localhost:9000 \
  --path-style --insecure --subject sha256:<digest>
```

The `stamp store` commands need `--insecure` for a plain `http://` endpoint.
The destination used by `stamp run` does not.

## What you can rely on

- **Nothing is replaced.** Every write is conditional, so an object that
  exists is never overwritten.
- **Writing again is safe.** If a write to several subject prefixes stops
  partway, run the same command again to finish it.
- **Bundles are stored exactly as signed.** `--output-dir` returns the same
  bytes; the inline JSON does not keep the original whitespace.
- **Retention is the bucket's job.** Versioning, Object Lock, encryption, and
  lifecycle rules are bucket settings; stamp does not set them.

## Troubleshooting

| You see                                                                      | Cause                                                                                              | Do this                                                                                                   |
| ---------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------- |
| `bucket is required`                                                         | No bucket was given                                                                                | Add `--destination-set bucket=<name>`, or `--bucket` for `stamp store`                                    |
| `unknown setting access_key ...` and "no credential settings"                | A credential was passed as a setting                                                               | Remove it and supply credentials through the AWS credential chain                                         |
| `AccessDenied` on a write                                                    | The role cannot put under that prefix; often the git attestation's extra `sha256` digest           | Set `algorithms=gitCommit`, or widen the role. It is not retried                                          |
| `no usable subject digest`                                                   | The statement has no `sha256`, `gitCommit`, or `gitTree` digest, or `--algorithm` removed them all | Check the digests the attestor emits and the filter                                                       |
| `--destination and --destination-set given, but persist is off`              | `--persist=false`, or `--persist` is missing                                                       | Use `--persist`, or remove the destination flags                                                          |
| `HTTP URL ... requires --insecure flag`                                      | A `stamp store` command with an `http://` endpoint                                                 | Add `--insecure` (development only)                                                                       |
| `<subject>: no attestations stored`                                          | Nothing is under that digest                                                                       | Check the digest (see "Know what an attestation is stored under"), the prefix, the bucket, and the region |
| `N stored object(s) did not match the digest in their name and were ignored` | Something other than stamp wrote under that digest                                                 | Investigate: it was ignored, but it should not be there                                                   |
| `failed to look up ...` or `too many objects under prefix`                   | An S3 error, or more objects than the read limit                                                   | Check credentials and `--timeout`. Raise `--max-objects` only if the volume is expected                   |
| A workflow succeeded but nothing was stored                                  | `failure_policy: continue` logs a failed write and carries on                                      | Look for `failed to persist output` in the log; use `fail-fast`                                           |

## See also

- [Destinations reference](../../reference/destinations.md#s3-destination) — every setting, the object layout, and example IAM policies.
- [`stamp store`](../../reference/cli.md#store) — all the flags and exit codes.
- [Go library API](../../reference/library-api.md#attestation-store) — reading and writing from a program.
- [verify-attestation.md](verify-attestation.md)
- [sign-with-local-key.md](sign-with-local-key.md)
