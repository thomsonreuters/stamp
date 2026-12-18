# Destinations

A destination is an output sink for signed attestations. The framework
provides a destination subsystem (`pkg/destination`) with a registry, a
dispatch manager that handles retries, parallel writes, and failure
policies, and two implementations: `file` and `s3`.

## Where destinations are configured

There are three ways to choose where a run persists its attestations.

- **`stamp run --attestor <id> --persist`** writes each attestation to a
  file destination. This is the original behavior and is unchanged.
- **`stamp run --attestor <id> --persist --destination <type>`** writes to
  the named destination type instead. `--destination-set key=value`
  (repeatable) supplies that type's settings.
- **A `destinations:` list on a workflow** in the configuration file. This
  is the way to persist from workflow mode, and it needs no `--persist`.

Without any of these, no destination manager is constructed and nothing is
written through the destination subsystem. Attestations still go to stdout.

Implementation: `pkg/destination`, `pkg/destination/file`,
`pkg/destination/s3`, `pkg/pipeline/base.go` (`GetDestinationManager`,
`UseDestinations`).

### From the command line

`--persist` selects a single destination for a single attestor. The default
is a file, configured from `--template` and `--force`:

```sh
stamp run --attestor file --set paths=app.bin --signer key --private-key ./signing.key \
  --persist --template './attestations/${attestor}/${id}.sigstore.json'
```

`--destination` picks another type and `--destination-set` configures it.
Values stay strings; the destination converts them to the type it needs.

```sh
stamp run --attestor file --set paths=app.bin --signer key --private-key ./signing.key \
  --persist --destination s3 \
  --destination-set bucket=my-attestations \
  --destination-set region=us-east-1 \
  --destination-set algorithms=sha256
```

Conflicting settings are rejected before anything runs. Each of these is an
error, not a silent no-op:

- `--destination` needs `--persist`, and `--destination-set` needs
  `--destination`.
- `--persist=false` together with `--destination`, `--destination-set`,
  `--template`, or `--force`. The flag constraints only check that
  `--persist` was given, so the pipeline refuses this itself: nothing would
  be written.
- `--template` or `--force` with a destination other than `file`. They
  configure the file destination only; use `--destination-set` for others.
- `--destination-set` with the `file` destination. Use `--template` and
  `--force` there.
- The same `--destination-set` key twice with different values. The message
  names the key and never prints the values.

The same settings can come from the configuration file as
`commands.run.destination` and `commands.run.destination_set`.

### In a workflow

A workflow lists its destinations in the configuration file:

```yaml
workflows:
  - name: source
    output_mode: individual
    destinations:
      - type: s3
        config:
          bucket: my-attestations
          region: us-east-1
          prefix: source
          algorithms: [gitCommit]
      - name: local-copy
        type: file
        config:
          path: ./attestations/${attestor}/${id}.sigstore.json
    attestors:
      - name: source
        type: git
```

| Field    | Required | Meaning                                                                                 |
| -------- | -------- | --------------------------------------------------------------------------------------- |
| `type`   | yes      | A registered destination type: `file` or `s3`.                                          |
| `name`   | no       | Identifies the destination in logs and errors. Defaults to the type.                    |
| `config` | no       | The type's settings, as documented below. A setting the type does not have is an error. |

- A workflow's `destinations:` **replaces** the destination `--persist` would
  select for that workflow. A workflow without the field is unchanged.
- Every destination receives every attestation the workflow produces. The
  manager writes with `fail-fast`, so a failed write stops the remaining
  writes for that attestation. What that means for the run depends on the
  workflow's `failure_policy`: with `fail-fast` (the default) the run fails;
  with `continue` the failure is logged at error level and the workflow
  still completes successfully, with the attestation signed but not
  persisted. For a single attestor under `--persist`, a failed write fails
  the run.
- Names default to the type and are made unique: two unnamed `s3` entries are
  `s3` and `s3-2`. A name given explicitly is never taken by a default,
  whatever the order of the entries. Two entries with the same explicit name
  are rejected.
- An entry with no `type` is rejected when the workflow is loaded.

### What is checked, and when

Destinations are built and validated before any attestor runs, so a bad
bucket name or a misspelled setting fails the job at once and not after the
signing work is done. An unknown type lists the registered ones:

```text
destination "persist-ftp": destination type not found: ftp (available: file, s3)
```

An unknown or mistyped setting names what was wrong and what is accepted:

```text
unknown setting pth (valid: path, permissions, create_dirs, overwrite, compression, pretty, atomic_writes, format, aggregate, metadata)
```

The `s3` destination opens its client on first use, so configuring it needs
no credentials and no network access.

## Overview

Destinations sit at the tail of the pipeline. Once an attestor has produced
a statement and the signer has wrapped it in a DSSE envelope, every
configured destination receives the envelope plus metadata (attestation ID,
attestor ID, workflow name, predicate type, content hash, and the statement's
subjects). The destination decides where and how to persist it.

Two output paths exist alongside the destination manager:

- **Stdout** — every signed envelope is written to the process's standard
  output as JSON unless suppressed by `--quiet` or `--log-only`. This is
  always on, regardless of destinations.
- **Destinations** — `--persist` or a workflow's `destinations:` adds them to
  the manager for the run.

## Output mode and collections

`output_mode` (workflow field or `--output-mode`) decides whether a run
produces `individual` attestations, one `collection`, or `both`. Individual is
the default.

Not every destination can store a collection. A collection carries the union
of its members' subjects, so a destination keyed by subject digest, such as
`s3`, cannot place it. A destination that cannot store collections says so by
implementing `destination.CollectionSupporter` (`SupportsCollections() bool`);
one that does not implement it is assumed to accept them.

- With `both`, the collection is written only to the destinations that accept
  it, and individual attestations go to all of them. If none accepts the
  collection, it is skipped with a warning.
- With `collection`, a workflow whose destinations all refuse collections is
  rejected before any attestor runs: nothing would be written.

## File destination

The `file` destination serializes each envelope and writes it to the local
filesystem.

### Configuration keys

The keys below are what the file destination accepts, from `--persist`
(path, overwrite, pretty, create_dirs, atomic_writes) or from a workflow's
`destinations[].config`. A key not in this table, or a value of the wrong
type, is an error: ignoring it would write the attestation somewhere the
user did not ask for, for example to the default path when `path` is
misspelled.

| Key             | Type   | Default                                          | Notes                                                   |
| --------------- | ------ | ------------------------------------------------ | ------------------------------------------------------- |
| `path`          | string | `./attestations/${attestor}/${id}.sigstore.json` | Path template, see below                                |
| `format`        | string | `json`                                           | `json`, `yaml`, `yaml-stream`                           |
| `compression`   | string | `none`                                           | `none`, `gzip`, `zstd`                                  |
| `permissions`   | string | `0644`                                           | Octal file mode                                         |
| `create_dirs`   | bool   | `true`                                           | Create parent directories on demand                     |
| `overwrite`     | bool   | `false`                                          | Replace an existing file at the resolved path           |
| `atomic_writes` | bool   | `true`                                           | Write to a `.tmp` sibling, then rename                  |
| `pretty`        | bool   | `false`                                          | Pretty-print JSON output                                |
| `aggregate`     | bool   | `false`                                          | Write all envelopes to a single file (see below)        |
| `metadata`      | map    | unset                                            | Static key/value pairs available as `${metadata.<key>}` |

### Output formats

- `json` — one JSON document per file. In aggregate mode, a single JSON
  array of envelopes.
- `yaml` — one YAML document per file. In aggregate mode, a single YAML
  document containing the array of envelopes.
- `yaml-stream` — aggregate mode only in practice; emits multiple YAML
  documents separated by `---`, one per envelope.

### Compression

`none`, `gzip`, or `zstd`. Compression is applied transparently to the
serialized form; no file-extension change is performed, so include `.gz`
or `.zst` in the path template if you need it.

### Atomic writes

When `atomic_writes` is true (the default), the destination writes the
serialized envelope to `<path>.tmp`, calls `fsync`, and renames over the
final path. A crash mid-write leaves no half-written file at `<path>`.
The temporary file is removed on error.

### Aggregate mode

When `aggregate: true`, a single `WriteBatch` call collects every envelope
in the batch into one output file. The path template may not use
per-attestation variables (`${id}`, `${sha256}`, `${attestor}`,
`${predicate_type}`, `${short_predicate_type}`) because no single value
exists for the batch; validation rejects such templates up front. The
pipeline writes attestations one at a time with `Write`, so `aggregate` only
takes effect for embedders that call `WriteBatch` themselves.

## S3 destination

The `s3` destination stores each signed bundle in an S3 bucket, keyed by the
digest of the subject it describes. It is a thin wrapper over
[`store.Put`](library-api.md#attestation-store), so the keys are built in one
place, and a bundle written here is found by `stamp store get` and by any
program that reads through `pkg/store`.

### Object layout

Each attestation is written as one object under every usable subject digest
it carries:

```text
s3://<bucket>/[<prefix>/]<algorithm>/<value>/<bundle-digest>.sigstore.json
```

| Part              | Rule                                                                                                  |
| ----------------- | ----------------------------------------------------------------------------------------------------- |
| `<algorithm>`     | The digest name as it appears in the statement subject: `sha256`, `gitCommit`, or `gitTree`.          |
| `<value>`         | The digest, as lowercase hex.                                                                         |
| `<bundle-digest>` | SHA-256 of the stored bytes. It is part of the key, so writing the same bundle twice changes nothing. |
| `<prefix>`        | Optional, from the `prefix` setting. Not needed to separate environments if each has its own bucket.  |

A bundle about several subjects is stored once under each, with identical
bytes. Digest names outside the list above (for example `sha1`, or the
`run_id` a GitHub workflow attestation carries) are not keys and are skipped.
If none of the statement's digests is usable the write fails with
`no usable subject digest`, and nothing is written.

The key is derived from the subject digest, so there are no template
variables and no key template.

### What is written

- **The bundle exactly as signed.** The bytes are not re-encoded, so a
  signature that verified before the write still verifies after a read. The
  store is not a trust anchor: whoever reads a bundle verifies it.
- **A conditional write.** Every request carries `If-None-Match: *`, so an
  existing object is never replaced. A `412 Precondition Failed` means the
  object is already stored and is reported as success. A `409` from a
  concurrent conditional write is retried.
- **An SHA-256 checksum** of the body, sent with the request, and the content
  type `application/vnd.dev.sigstore.bundle.v0.3+json`.
- **A `predicate-type` metadata hint** (`x-amz-meta-predicate-type`) holding
  the predicate type URI, for people browsing the bucket. It is only a hint:
  nothing may rely on it, because the signed statement is what counts. A hint
  that cannot be sent as a header (not printable ASCII, empty, or past S3's
  2 KB limit for user metadata) is dropped, and never fails the write. The loss
  is not silent: the write result carries a `hints_dropped` entry such as
  `predicate-type (too_large)`, the manager logs a warning naming the
  destination, and the store's `HintsDropped` counter goes up.

Writes to several subject prefixes are not atomic. Every write is
idempotent, so running the job again repairs a partial one. Under the default
failure policy a failed write fails the job, so the gap is visible; with a
workflow `failure_policy: continue` it is only logged.

The `WriteResult` carries the `s3://` location and ETag of the first object,
in key order, and `Metadata` with the object count, how many already
existed, every location, and the duration.

### Settings

| Key               | Type     | Default           | Notes                                                                                                  |
| ----------------- | -------- | ----------------- | ------------------------------------------------------------------------------------------------------ |
| `bucket`          | string   | required          | Bucket name. A path or URL is rejected.                                                                |
| `region`          | string   | AWS default chain | Region of the bucket; when empty, `AWS_REGION` and shared config decide.                               |
| `prefix`          | string   | empty             | Key prefix inside the bucket. `..` and empty segments are rejected.                                    |
| `endpoint`        | string   | AWS               | Endpoint override for S3-compatible stores such as MinIO. Must be an http or https URL.                |
| `path_style`      | bool     | `false`           | Path-style addressing, which most S3-compatible stores need.                                           |
| `max_object_size` | int      | `5242880`         | Largest bundle, in bytes, that will be written.                                                        |
| `timeout`         | duration | `30s`             | Time limit for writing one attestation, retries included. A Go duration such as `45s`.                 |
| `algorithms`      | list     | all               | Write only these digest names (`sha256`, `gitCommit`, `gitTree`). A list, or a comma-separated string. |

There are **no credential settings**. A setting that is not in this table is
rejected, and one that looks like a credential gets a pointed message:

```text
unknown setting access_key (valid: bucket, region, prefix, endpoint, path_style, max_object_size, timeout, algorithms); the s3 destination has no credential settings and uses the default AWS credential chain
```

The value is never echoed in an error.

### Credentials and permissions

The destination uses the default AWS credential chain: environment
variables, shared config and profiles, web identity (such as the role a
GitHub Actions job assumed through OIDC), and instance or task roles.
Nothing in a configuration file can carry a secret.

Writing uses `PutObject` only. Reading with `stamp store get` also uses
`ListObjectsV2` and `GetObject`, and a bucket health check (not run by the
pipeline) uses `HeadBucket`, which needs `s3:ListBucket`.

Scope a writer to the prefixes it should write. Because a statement can carry
more digests than a role may write, set `algorithms` to match. A git
attestation, for example, carries `gitCommit` and also a `sha256` of the
commit. A role limited to `gitCommit/` that leaves `algorithms` unset would
be denied on the `sha256/` write and fail that write; with
`algorithms: [gitCommit]` that write is never attempted.

Leaving `algorithms` unset means every digest the statement carries, and that
is the default for every role, including a prefix-scoped one. The destination
does not infer what a role may write. The consequence is a partial write: the
digests are written in key order, so `gitCommit/` is stored before `sha256/` is
refused, the denial is not retried, and the job fails with the first object
already in the bucket. Running the job again, once the role or `algorithms` is
fixed, completes it. Set `algorithms` wherever the writer's role is narrower
than the statement.

These policies are examples to adapt: replace the bucket name, and the prefix
if you use one. They are not a complete security design.

A writer limited to one digest name:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "s3:PutObject",
      "Resource": "arn:aws:s3:::my-attestations/gitCommit/*"
    }
  ]
}
```

A reader of the whole bucket:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "s3:ListBucket",
      "Resource": "arn:aws:s3:::my-attestations"
    },
    {
      "Effect": "Allow",
      "Action": "s3:GetObject",
      "Resource": "arn:aws:s3:::my-attestations/*"
    }
  ]
}
```

With a `prefix`, add it only to object resource ARNs. Keep the bucket ARN
unchanged and restrict `s3:ListBucket` with an `s3:prefix` condition.
If the bucket uses SSE-KMS, writers also need
`kms:GenerateDataKey` and readers `kms:Decrypt` on the key. Conditional writes
are exercised in this repository against S3-compatible stand-ins; confirm that
`PutObject` alone is enough under your own bucket policy before relying on a
write-only role.

### Failure and retry

The manager retries a write when the destination marks the error retryable.
For `s3`:

- **Not retried:** an empty bundle, no usable subject, a bundle over
  `max_object_size`, an invalid key, cancellation, a timeout when the caller's
  own deadline has passed, and any response the service rejected with an HTTP
  4xx status, such as `AccessDenied`, `NoSuchBucket`, `InvalidAccessKeyId` and
  `BadDigest`. Retrying would not change the answer.
- **Retried:** HTTP 5xx errors, network failures and refused connections,
  throttling (`SlowDown`, `ThrottlingException`, HTTP 429), `RequestTimeout`
  (408), a `ConditionalRequestConflict` (409), and the store's own timeout
  while the caller still has time.

**How long the manager waits.** The manager allows each destination three
attempts, with 1 s and 2 s between them, and 5 s of slack. For a destination
without a limit of its own an attempt is 30 s, which gives 98 s. The `s3`
destination states its `timeout`, and the manager uses the longer of the two
for each attempt, so `timeout=3m` allows about 9 minutes and 8 seconds in
all. Destinations written one after the other add up, so a run with two
destinations at `3m` is allowed twice that. When they are written in
parallel, the slowest decides. A `timeout` shorter than 30 s does not shorten the
manager's allowance.

The AWS SDK also retries some failures on its own before an error reaches the
destination, so a persistent outage takes longer to surface than the manager's
retry settings alone suggest.

A collection attestation is refused with an error that says to use output
mode `individual`; the pipeline avoids sending one (see "Output mode and
collections").

### Examples

A bucket and prefix from the command line, writing only under `gitCommit/`:

```sh
stamp run --attestor git --signer key --private-key ./signing.key \
  --persist --destination s3 \
  --destination-set bucket=my-attestations \
  --destination-set prefix=source \
  --destination-set algorithms=gitCommit
```

An S3-compatible store such as MinIO, in a workflow:

```yaml
destinations:
  - type: s3
    config:
      bucket: attestations
      endpoint: http://localhost:9000
      path_style: true
```

Both an S3 bucket and a local copy, which also receives the collection in
`both` mode:

```yaml
output_mode: both
destinations:
  - name: bucket
    type: s3
    config:
      bucket: my-attestations
      algorithms: [gitCommit]
  - name: local
    type: file
    config:
      path: ./attestations/${attestor}/${id}.sigstore.json
```

To read attestations back, see [`stamp store`](cli.md#store). For a
step-by-step guide, see [Store attestations in
S3](../how-to/cli/store-attestations-in-s3.md).

## Path template variables

Path templates apply to the `file` destination. The `s3` destination has none:
its key comes from the subject digest.

Path templates support two equivalent syntaxes, `${var}` and `{{.var}}`,
and resolve at the moment of write. Environment-variable interpolation
uses the same `${...}` syntax. Unknown template variables are left
verbatim; unset environment variables resolve to the empty string (or to
the supplied default, if any).

| Variable                  | Replaced by                                                             |
| ------------------------- | ----------------------------------------------------------------------- |
| `${id}`                   | Attestation UUID (per envelope)                                         |
| `${attestor}`             | Attestor identifier; empty for collection envelopes                     |
| `${date}`                 | Current date, `YYYY-MM-DD`                                              |
| `${timestamp}`            | Current Unix timestamp (seconds since epoch)                            |
| `${year}`                 | Current four-digit year                                                 |
| `${month}`                | Current two-digit month (`01`-`12`)                                     |
| `${day}`                  | Current two-digit day of month (`01`-`31`)                              |
| `${sha256}`               | Hex SHA-256 of the serialized envelope                                  |
| `${workflow}`             | Workflow name; requires workflow context (i.e. `stamp run`)             |
| `${predicate_type}`       | Full predicate-type URI, sanitized for path safety                      |
| `${short_predicate_type}` | Last two path segments of the predicate-type URI (e.g. `provenance_v1`) |
| `${ENV_VAR}`              | Value of the named environment variable, or empty                       |
| `${ENV_VAR:default}`      | Value of the named environment variable, or `default` if unset          |

### Examples

A per-attestor file organized by date:

```text
./attestations/${date}/${attestor}/${id}.json
```

A single per-workflow file containing every envelope (aggregate mode, which
only embedders can use today):

```text
./out/${workflow}-${date}.yaml
```

A path keyed by CI run, falling back when run outside CI:

```text
./out/${BUILD_ID:local}/${attestor}.json
```

## Failure policy

The destination manager supports per-batch failure policies. These are
exposed through the manager's `WriteOptions` API. The pipeline always uses
`fail-fast`; the others are not selectable through the CLI.

| Policy      | Semantics                                                                 |
| ----------- | ------------------------------------------------------------------------- |
| `ignore`    | Continue on any destination error; the error is logged but never returned |
| `warn`      | Continue, but log a prominent warning for each failed write               |
| `fail-fast` | Abort the batch on the first destination error                            |
| `quorum`    | Succeed if at least `quorum_count` destinations write successfully        |

## Retry

The destination manager retries failed writes with exponential backoff
before applying the failure policy. The retry envelope is configured on
the manager (maximum attempts, initial delay, maximum delay, backoff
multiplier); the defaults are 3 attempts, a 1 second initial delay, a 30
second maximum, and a multiplier of 2. Only errors that the destination
flags as retryable are retried. The file destination treats write errors as
retryable and configuration or context-cancellation errors as terminal; the
rules for `s3` are under "S3 destination".
