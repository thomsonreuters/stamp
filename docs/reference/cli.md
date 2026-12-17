# CLI commands

The `stamp` binary is a Cobra application with a small set of top-level
commands. Each command groups one or more flag sets defined under
`pkg/config/flags`. This page documents the purpose, inputs, outputs, exit
behavior, and non-obvious flag interactions for every command. For the
authoritative list of flags, their defaults, and short forms, run
`stamp --help` and `stamp <command> --help`. Those outputs are generated
from the flag definitions themselves and will never drift.

## Configuration precedence

Every flag may also be set through environment variables (`STAMP_*`) or a
YAML configuration file (`~/.stamp.yaml`, or the path given by `--config`).
Values are resolved in this order, highest first:

1. CLI flags
2. Environment variables
3. Config file
4. Built-in defaults

Mutual-exclusion and `requires` constraints declared on flags apply equally no
matter which layer set the value.

## `run`

### Synopsis

```text
stamp run [workflow-name ...] [flags]
```

### Purpose

Execute attestors and produce signed in-toto attestations. `run` is the primary
command and operates in two distinct modes: single-attestor mode and
workflow mode (one or many workflows defined in the configuration file).

### Inputs

- Positional arguments are workflow names. Passing one or more workflow
  names selects exactly those workflows; passing none plus a selection
  flag (`--all`, `--tags`, `--include`, `--exclude`) selects by filter;
  passing none plus `--attestor` runs a single ad-hoc attestor.
- Selection flags (`--attestor`, `--all`, `--tags`, `--include`, `--exclude`)
  choose what to execute when no positional names are given.
- Signing flag groups (`--signer`, `--oidc-token`/`--oidc-token-file`/`--spire`/`--github`,
  `--private-key`, `--public-key`, password flags) control how attestations
  are signed.
- Rekor flag groups (`--rekor`, `--rekor-url`, `--rekor-upload`) control
  transparency-log upload.
- Output flags (`--output-mode`, `--persist`, `--destination`,
  `--destination-set`, `--template`, `--force`) control how attestations
  leave the process.
- For workflow mode, the config file's `workflows:` section is the source of
  attestor definitions and per-workflow Rekor settings.
- `--set key=value` (repeatable) overrides values inside the selected
  attestor's per-attestor configuration map. Values are type-coerced using the
  attestor's `ConfigSchema()`.

### Outputs

- Attestation JSON (in-toto Statement wrapped in a DSSE Envelope) on stdout
  by default, one document per attestation in `individual` mode, or one
  collection envelope in `collection` mode.
- When `--persist` is set, attestations are also written to a destination: a
  file by default, using the path template, or the type named by
  `--destination` such as `s3`. Workflow mode persists through the workflow's
  `destinations:` list instead. See [Destinations](destinations.md).
- Logs on stderr (suppressed by `--quiet`, redirected by `--log-file`).
- When Rekor upload is enabled, an entry is created on the configured Rekor
  server; the UUID and log index are logged.

### Flag interactions

- `--attestor` is mutually exclusive with `--all`, `--tags`, `--include`,
  and `--exclude`. You cannot mix single-attestor mode and workflow mode.
- `--set` requires `--attestor` and is mutually exclusive with the workflow
  selectors. Per-attestor overrides only make sense for a single attestor
  invocation; workflow configurations carry their own per-attestor blocks.
- `--persist` requires `--attestor`. In workflow mode, persistence comes from
  the workflow's `destinations:` list in the configuration file, which needs no
  `--persist` (see [Destinations](destinations.md#in-a-workflow)).
- `--force`, `--template`, and `--destination` additionally require
  `--persist`, and `--destination-set` requires `--destination`.
- `--template` and `--force` configure the file destination. With another
  `--destination` they are an error, and so is `--destination-set` with the
  file destination.
- `--persist=false` together with `--destination`, `--destination-set`,
  `--template`, or `--force` is an error: nothing would be written. The flag
  constraints only check that `--persist` was given, so this is refused when
  the destination is built, before any attestor runs.
- Repeating a `--destination-set` key with different values is an error.
- Signing token flags (`--oidc-token`, `--oidc-token-file`, `--spire`,
  `--github`, `--socket`) are mutually exclusive with one another. Pick one
  source for the OIDC token.
- Password flags (`--password`, `--password-file`, `--prompt`) are mutually
  exclusive.
- `--continue-on-error` only affects workflow-to-workflow progression. It
  does not override a workflow's own `failure_policy` for the attestors
  inside it.

### Examples

```sh
# Single attestor with key-based signing, written to a file
stamp run --attestor git --signer key --private-key ./signing.key \
  --persist --template './attestations/${attestor}.json'

# Single attestor, written to an S3 bucket under gitCommit/ only. S3 uses the
# default AWS credential chain; there are no credential flags.
stamp run --attestor git --signer key --private-key ./signing.key \
  --persist --destination s3 \
  --destination-set bucket=my-attestations \
  --destination-set algorithms=gitCommit

# All workflows defined in the config file, fail-fast across workflows
stamp run --all

# Workflows matching a glob, excluding experimental ones
stamp run --all --include '*-prod' --exclude 'experimental-*' \
  --continue-on-error
```

## `list`

### Synopsis

```text
stamp list [attestor-id]
```

### Purpose

Enumerate registered attestors and, optionally, describe their per-attestor
configuration schema. This is the discovery surface for `--set` keys and for
authoring `workflows[].attestors[].config` blocks.

### Inputs

- Optional positional `attestor-id`. If given, only that attestor's details
  are shown.
- `--show-config` expands the output to include each configuration field with
  its type, default, and description.

### Outputs

- Tabular listing on stdout. Without `--show-config`, one row per attestor
  with the identifier and a short description. With `--show-config` (or with
  a positional `attestor-id`), the per-attestor configuration schema.

### Flag interactions

None worth calling out; `list` has no mutual exclusions.

### Examples

```sh
# Compact list of every registered attestor
stamp list

# Configuration schema for one attestor (use this when authoring config)
stamp list git

# Schema for all attestors at once
stamp list --show-config
```

## `verify`

### Synopsis

```text
stamp verify <attestation-file> [flags]
```

### Purpose

Verify the cryptographic signature on an attestation and, optionally, its
inclusion in a Rekor transparency log. Auto-detects whether the envelope was
signed by an embedded Fulcio certificate or by a static key.

### Inputs

- Required positional `attestation-file`: path to a DSSE envelope JSON file.
- `--public-key` for static-key signatures. For certificate-based signatures
  the embedded certificate is used and a Fulcio trust bundle is fetched from
  `--fulcio-url`.
- `--rekor` enables transparency-log verification; `--rekor-url` selects the
  server; `--rekor-temporal-policy` controls how to treat entries logged
  outside the certificate's validity window.
- `--output-verification` writes a detailed verification result to the named
  JSON file in addition to the stdout summary.

### Outputs

- Verification result on stdout (status, signer identity, Rekor entry details
  when applicable).
- When `--output-verification` is given, the same result is serialized to the
  specified JSON file.
- Non-zero exit code on verification failure (see "Exit codes").

### Flag interactions

- `--rekor-temporal-policy` only takes effect when `--rekor` is set. The
  policy is silently ignored otherwise; supplying it without `--rekor` is a
  no-op rather than an error.
- `--public-key` is an alternative to certificate-based verification, not a
  supplement. When a certificate is present in the envelope, `--public-key`
  is unused.

### Examples

```sh
# Auto-detect signature type
stamp verify attestation.json

# Static-key verification
stamp verify attestation.json --public-key ./public.pem

# Full transparency-log verification with strict temporal validation
stamp verify attestation.json --rekor --rekor-temporal-policy strict
```

## `upload`

### Synopsis

```text
stamp upload <attestation-file> [flags]
```

### Purpose

Upload an already-signed attestation to a Rekor transparency log. This is the
out-of-band path for attestations generated without `--rekor` at `run` time,
or for re-uploading to a different server.

### Inputs

- Required positional `attestation-file`: the DSSE envelope to upload.
- `--rekor-url` selects the Rekor instance.
- `--public-key` is required when the attestation was signed with a static
  key; it is not required for certificate-based signatures because the
  certificate is embedded in the envelope.

### Outputs

- Rekor entry UUID and log index on stdout.
- Logs on stderr.

### Flag interactions

None beyond the standard global flags. The "public key required only for
file-based signatures" behavior is enforced at validation time, not via a
flag constraint.

### Examples

```sh
# Upload a certificate-signed attestation to the default server
stamp upload attestation.json

# Static-key attestation, custom server
stamp upload attestation.json --public-key ./public.pem \
  --rekor-url https://rekor.example.com
```

## `fetch`

### Synopsis

```text
stamp fetch [flags]
```

### Purpose

Retrieve an entry from a Rekor transparency log. Supports three input
identifiers: an attestation file (hash is computed and looked up), a Rekor
entry UUID, or a sequential log index.

### Inputs

- `--file`, `--uuid`, or `--log-index`: exactly one of the three.
- `--rekor-url` selects the Rekor instance.
- `--raw` returns the unprocessed Rekor API response; useful for debugging.
- `--output` writes the result to a JSON file in addition to stdout.

### Outputs

- Processed Rekor entry (or raw API response with `--raw`) on stdout as
  JSON.
- Same content to the file given by `--output`, when set.

### Flag interactions

- `--file`, `--uuid`, and `--log-index` are mutually exclusive. The command
  fails if more than one is set and if none is set.

### Examples

```sh
# Look up a Rekor entry by attestation file
stamp fetch --file attestation.json

# Look up by log index, save raw API response
stamp fetch --log-index 12345 --raw --output entry.json
```

## `store`

### Synopsis

```text
stamp store put <bundle-file>... [flags]
stamp store get --subject <algorithm>:<value> [flags]
```

### Purpose

Keep signed attestation bundles in a store and find them again by the digest
of the subject they describe. A store is a directory (`--dir`) or an S3
bucket (`--bucket`). Both use one layout, so a synced directory and the bucket
are interchangeable:

```text
[<prefix>/]<algorithm>/<value>/<bundle-digest>.sigstore.json
```

`<algorithm>` is `sha256`, `gitCommit`, or `gitTree`; `<value>` is lowercase
hex; `<bundle-digest>` is the SHA-256 of the stored bytes. See the
[S3 destination](destinations.md#s3-destination) for how the same layout is
written during `stamp run`.

A store is not a trust anchor. Bundles are kept exactly as signed, and
whoever reads one back verifies it with `stamp verify`. `put` does not verify
signatures, and `get` only checks that a bundle's bytes match the digest in
its name.

S3 uses the default AWS credential chain (environment, shared config, web
identity, instance roles). There are no credential flags. For a step-by-step
guide, see [Store attestations in S3](../how-to/cli/store-attestations-in-s3.md).

### Store flags

Both subcommands take these flags. Exactly one of `--dir` and `--bucket` is
needed.

| Flag                        | Default   | Meaning                                                                                                                                                                 |
| --------------------------- | --------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `--dir <path>`              |           | Use a filesystem store rooted at this directory. The directory may be a link; nothing below it may be, and a symbolic link there is refused. Exclusive with `--bucket`. |
| `--bucket <name>`           |           | Use an S3 store in this bucket. Exclusive with `--dir`.                                                                                                                 |
| `--region <region>`         | AWS chain | Region of the bucket. Requires `--bucket`.                                                                                                                              |
| `--prefix <prefix>`         | empty     | Key prefix inside the store, for sharing one bucket or directory.                                                                                                       |
| `--endpoint <url>`          | AWS       | Endpoint override for S3-compatible stores such as MinIO. Requires `--bucket`; plain `http://` also needs `--insecure`.                                                 |
| `--path-style`              | `false`   | Path-style S3 addressing, which most S3-compatible stores need. Requires `--bucket`.                                                                                    |
| `--no-hard-links`           | `false`   | For a filesystem that cannot hard-link (some network and FUSE mounts, FAT): create objects directly. A crash mid-write can leave a truncated object. Requires `--dir`.  |
| `--max-object-size <bytes>` | 5 MiB     | Largest bundle to read or write. `0` takes the default.                                                                                                                 |
| `--max-objects <n>`         | 1000      | Most bundles one digest may hold before a lookup fails. `0` takes the default.                                                                                          |
| `--timeout <duration>`      | `30s`     | Time limit for one S3 lookup or write, retries included. The same setting as `settings.timeout`.                                                                        |

The constraints are checked before anything is read or written: `--dir` and
`--bucket` are exclusive, `--region`, `--endpoint`, and `--path-style` need
`--bucket`, and `--no-hard-links` needs `--dir`. A flag for the wrong kind of
store is an error, not ignored.

### `store put`

#### Inputs

- One or more bundle files (`.sigstore.json`). Pass `-` to read one bundle
  from standard input.
- `--algorithm <name>` (repeatable, or comma-separated) writes only under the
  named digest names. Use it so a writer never attempts a prefix its
  permissions do not cover. The names are `sha256`, `gitCommit`, and
  `gitTree`.

Each bundle must hold an in-toto statement in a DSSE envelope. It is stored
exactly as given, under every usable subject digest of the statement: a bundle
about a commit and an image is found under either. Digest names that are not
keys, such as `sha1`, are skipped. A bundle with no usable digest, or one
larger than `--max-object-size`, is refused and nothing is written for it.
The predicate type is stored as a `predicate-type` hint on S3 objects.

#### Outputs

- A line per object (`stored` or `already stored`) and a summary, on stdout.
- The result as JSON on stdout. Use `--quiet` to print only the JSON:

```json
{
  "bundles": [
    {
      "source": "bundle.sigstore.json",
      "bundle_digest": "e6f9f787a4c9d60f797debf5af810d0b5965026d95e50aefac49ecbbd2c90841",
      "predicate_type": "https://github.com/thomsonreuters/stamp/file/v1",
      "objects": [
        {
          "subject": "sha256:ff8a85b7cd27125cbfc7070128e258081df1192f92ee059b222b80883b8116ec",
          "location": "s3://my-attestations/sha256/ff8a85b7.../e6f9f787....sigstore.json",
          "id": "9b2cf535f27731c974343645a3985328",
          "existed": false
        }
      ]
    }
  ]
}
```

Digests and locations are shortened in this example. `existed` is true when
the object was already stored. Writing the same bundle again changes nothing
and is not an error.

#### Flag interactions

- Bundles are stored one after another, stopping at the first failure. Every
  write is idempotent, so run the command again to repair a partial write.
- `-` can be given only once.

#### Examples

```sh
# A directory store
stamp store put --dir ./store bundle.sigstore.json

# S3, using the credentials the AWS chain finds
stamp store put --bucket my-attestations --region us-east-1 bundle.sigstore.json

# Write only under gitCommit/, for a role that may write nothing else
stamp store put --bucket my-attestations --algorithm gitCommit bundle.sigstore.json

# From a pipeline: sign, then store
stamp run --attestor file --set paths=app.bin --signer key --private-key ./signing.key --quiet |
  stamp store put --dir ./store -

# An S3-compatible store such as MinIO
stamp store put --bucket attestations --endpoint http://localhost:9000 \
  --path-style --insecure bundle.sigstore.json
```

### `store get`

#### Inputs

- `--subject, -s <algorithm>:<value>` (required, repeatable): the digest to
  look up, for example `gitCommit:<sha>`. The value is lowercase hex; an
  uppercase value is accepted and lowercased. Repeating a subject looks it up
  once.
- `--output-dir, -o <dir>` writes each bundle to
  `<dir>/<bundle-digest>.sigstore.json`, byte for byte.

#### Outputs

- The result as JSON on stdout, one entry per subject in the order given. By
  default each bundle is inline. With `--output-dir` each entry names its
  `file` instead. Use `--quiet` to print only the JSON:

```json
{
  "subjects": [
    {
      "subject": "gitCommit:4b7d0e1f2a3c5d6e7f8091a2b3c4d5e6f708192a",
      "bundles": [
        {
          "bundle_digest": "e6f9f787a4c9d60f797debf5af810d0b5965026d95e50aefac49ecbbd2c90841",
          "predicate_type": "https://github.com/thomsonreuters/stamp/git/v1",
          "bundle": { "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json" }
        }
      ]
    }
  ]
}
```

The `bundle` object is the whole Sigstore bundle; it is shortened here.

- A subject with nothing stored under it has an empty `bundles` list and a
  warning. That is not an error and exits 0.
- A stored object that matches its name but is not valid JSON is listed with
  an `error` and no inline bundle; `--output-dir` retrieves it unchanged.
- A warning counts stored objects whose bytes did not match the digest in
  their name. They are ignored: something unexpected is stored there.

JSON output does not keep a bundle's original whitespace. Use `--output-dir`
for the exact bytes, which is what to verify.

#### Flag interactions

- A lookup that cannot be answered completely is an error and returns
  nothing, because a partial answer could hide real evidence. That covers any
  S3 failure, and a digest holding more than `--max-objects` bundles or one
  larger than `--max-object-size`.
- `--output-dir` never overwrites. A file with the same name and the same
  bytes is left alone; one with different bytes is an error.

#### Examples

```sh
# Everything stored for a commit, from a directory store
stamp store get --dir ./store --subject gitCommit:4b7d0e1f2a3c5d6e7f8091a2b3c4d5e6f708192a

# From S3, written to files, then verified
stamp store get --bucket my-attestations --output-dir ./evidence \
  --subject gitCommit:4b7d0e1f2a3c5d6e7f8091a2b3c4d5e6f708192a
stamp verify ./evidence/<bundle-digest>.sigstore.json --public-key ./public.pem

# An image digest and the commit it was built from
stamp store get --dir ./store \
  --subject sha256:a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8 \
  --subject gitCommit:4b7d0e1f2a3c5d6e7f8091a2b3c4d5e6f708192a
```

#### Exit codes

Invalid flags, arguments, or subjects exit with `ExitValidationError` (3),
before any store is touched. A failure while reading or writing the store
exits with `ExitGeneralError` (1). See "Exit codes" below.

## `generate-key`

### Synopsis

```text
stamp generate-key [flags]
```

### Purpose

Generate an asymmetric key pair for use with the `key` signing backend.
Produces a private key file (`<output>.key`, mode `0600`) and a public key
file (`<output>.pub`, mode `0644`).

### Inputs

- `--type` selects the key algorithm (`rsa`, `ecdsa`).
- `--output` (required) is the base path for the generated key files.
- Password flags (`--password`, `--password-file`, `--prompt`) optionally
  encrypt the private key.
- `--overwrite` permits replacing existing files at the destination paths.

### Outputs

- Two files on disk: `<output>.key` and `<output>.pub`.
- Success summary on stdout.

### Flag interactions

- Password flags (`--password`, `--password-file`, `--prompt`) are mutually
  exclusive. Prefer `--prompt` or `--password-file` over `--password` to
  keep the password out of the process command line.

### Examples

```sh
# Unencrypted RSA pair
stamp generate-key --type rsa --output ./signing

# Encrypted ECDSA pair with interactive password prompt
stamp generate-key --type ecdsa --output ./signing --prompt

# Replace an existing pair
stamp generate-key --type rsa --output ./signing --overwrite
```

## Global flags

The following flags are persistent and may be used with any command. They
control infrastructure rather than the operation of a specific command.

- `--config, -c` — Path to an explicit configuration file. When unset, the
  binary loads `~/.stamp.yaml` if present. Cannot itself be set via the
  config file (it is bootstrap-only).
- `--log-level` — Log threshold (`debug`, `info`, `warn`, `error`).
  `--debug` overrides this to `debug`.
- `--log-format` — `console` for human-readable text, `json` for structured
  output.
- `--log-file` — Write logs to a file instead of stderr. The file is opened
  in append mode.
- `--quiet, -q` — Suppress logs and user messages; data output (attestations,
  fetch results) still goes to stdout. Mutually exclusive with `--log-only`
  and `--debug`.
- `--log-only` — Inverse of `--quiet`: suppress data output, keep logs and
  user messages. Mutually exclusive with `--quiet`.
- `--debug` — Enable debug-level logging and attach source-file annotations
  to log records. Mutually exclusive with `--quiet`.
- `--no-color` — Disable ANSI color in terminal output. The `NO_COLOR`
  environment variable has the same effect.
- `--insecure` — Skip TLS certificate verification on outbound HTTPS calls.
  Use only for development and internal testing.

The flags compose: for example, `--quiet --log-file ./stamp.log` discards
on-screen logs but still captures them to disk, leaving stdout for the
attestation JSON.

## Exit codes

The constants are defined in `pkg/errors` and are stable.

| Code | Name                  | Meaning                                                         |
| ---- | --------------------- | --------------------------------------------------------------- |
| 0    | `ExitSuccess`         | Operation completed successfully.                               |
| 1    | `ExitGeneralError`    | Unspecified error.                                              |
| 2    | `ExitUsageError`      | Invalid CLI usage (bad flag combination, etc.).                 |
| 3    | `ExitValidationError` | Field-level validation failed.                                  |
| 4    | `ExitConfigError`     | Configuration could not be loaded or parsed.                    |
| 5    | `ExitRuntimeError`    | Failure during execution (pipeline, attestor, signing, upload). |

Errors raised through `pkg/errors` carry their own exit code; unhandled
errors fall through to `ExitGeneralError`.
