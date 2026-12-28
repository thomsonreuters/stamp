# Go library API

`stamp` is built around a small, stable Go API that the CLI itself
consumes. Embedding applications can call the same surface to run
attestations, verify envelopes, upload to Rekor, and so on, without
shelling out to the binary.

This page documents the stable surface, the lifecycle every operation
follows, and the supporting types that operations return. For an
end-to-end embedding walkthrough, see [Embed attestor in a Go
application](../how-to/library/embed-in-a-go-app.md).

## Overview

The stable library surface is `pkg/operations` and `pkg/store`. Each command
in the CLI corresponds to one Op type in `pkg/operations`. Every Op follows
the same three-step lifecycle:

```go
type Op interface {
    // Validate inspects configuration and arguments. Safe to call before
    // Execute; returns a typed error suitable for surfacing to the user.
    Validate(args /* or string */) error

    // Execute performs the operation. Context cancellation is respected.
    Execute(ctx context.Context, args /* or string */) error
}

// Ops that produce structured results additionally expose:
type ResultProvider interface {
    GetResult() *pipeline.Result  // type varies per op
}
```

`Validate` is a pure check; it does not mutate external state. `Execute`
performs the work. Ops that produce structured output expose a
`GetResult()` method whose return type is documented per Op below.

`pkg/operations` and `pkg/store` are the packages with a stability
contract. `pkg/store` is the one to import when a program needs to read or
write attestations directly, as a policy engine would; it is described under
[Attestation store](#attestation-store). Helper packages (`pkg/pipeline`,
`pkg/intoto`, `pkg/types`) expose result types and enums consumed by
operations and are stable for that purpose. Everything else under `pkg/` is
internal in spirit; it may change without notice.

## Bootstrap

Every Op takes three collaborators: a configuration source, a logger, and
an output handler. Construct them once per process:

```go
import (
    "github.com/spf13/viper"
    "github.com/thomsonreuters/stamp/pkg/config"
    "github.com/thomsonreuters/stamp/pkg/config/flags"
    "github.com/thomsonreuters/stamp/pkg/logger"
    "github.com/thomsonreuters/stamp/pkg/operations"
    "github.com/thomsonreuters/stamp/pkg/output"
    "github.com/thomsonreuters/stamp/pkg/types"
)

v := viper.New()
v.Set(flags.RunAttestor, "git")
v.Set("attestors.git.repo_path", ".")

cfg := config.NewConfiguration(v)

log := logger.New(&logger.Config{
    Level:  types.LogLevelInfo,
    Format: types.LogFormatJSON,
})

// Suppress the human-friendly output stream when embedding.
out := output.New(output.WithQuiet(true))

op := operations.NewRunOp(cfg, log, out)
```

Embedders typically pass `output.WithQuiet(true)` so that progress
messages, success banners, and list rendering do not write to the
process's standard streams. Structured data emitted via `output.Data`
is still suppressed in quiet mode — read the result directly from the
Op instead.

## Operations

### `RunOp`

Executes one attestor, one workflow, multiple workflows, all workflows,
or a filtered subset, depending on which flags are set in the
configuration. This mirrors the CLI's `run` command.

```go
op := operations.NewRunOp(cfg, log, out)
if err := op.Validate(args); err != nil { ... }
if err := op.Execute(ctx, args); err != nil { ... }
result := op.GetResult()  // *pipeline.Result
```

- `Validate` resolves the execution mode (single attestor / single
  workflow / multiple workflows / filtered / all) from the configuration,
  rejects incompatible flag combinations, checks that referenced
  workflows and attestor types exist, and validates the signer and
  transparency configuration.
- `Execute` runs the selected attestors, signs the resulting statements,
  dispatches to destinations, and optionally uploads to Rekor.
- `GetResult` returns the aggregated `*pipeline.Result`. `nil` before the
  first call to `Execute`.

### `ListOp`

Lists the registered attestors or shows configuration schema for one
attestor. Mirrors `stamp list`.

```go
op := operations.NewListOp(cfg, log, out)
err := op.Execute(ctx, args)  // args[0] optionally selects one attestor
```

`ListOp` does not implement `Validate` (input is the args slice and the
list-show-config flag, both of which are checked in `Execute`) and does
not produce a structured result; output is emitted through the configured
`output.Output`.

### `FetchOp`

Retrieves a Rekor entry by file hash, UUID, or log index. Mirrors
`stamp fetch`. Exactly one of the three inputs must be set in the
configuration; `Validate` rejects combinations.

```go
op := operations.NewFetchOp(cfg, log, out)
if err := op.Validate(nil); err != nil { ... }
err := op.Execute(ctx, nil)
```

The fetched entry is emitted as structured data through the output
handler. To consume the result programmatically without going through
the output stream, call `transparency.NewClient` directly.

### `UploadOp`

Uploads a signed envelope to Rekor. Mirrors `stamp upload`.

```go
op := operations.NewUploadOp(cfg, log, out)
if err := op.Validate(attestationPath); err != nil { ... }
err := op.Execute(ctx, attestationPath)
```

`Validate` confirms the attestation file is readable and within size
limits, and that the Rekor URL is well-formed. `Execute` parses the
envelope, determines the verifier material (certificates from the
envelope when present, otherwise the `--public-key` file), uploads to
Rekor, and emits the UUID, log index, and integrated time. As with
`FetchOp`, programmatic consumers should call `transparency.NewClient`
directly when they need the entry struct back.

### `VerifyOp`

Verifies an envelope's signature and, optionally, its Rekor inclusion
with the configured temporal policy. Mirrors `stamp verify`.

```go
op := operations.NewVerifyOp(cfg, log, out)
if err := op.Validate(attestationPath); err != nil { ... }
err := op.Execute(ctx, attestationPath)
```

`Execute` returns `nil` on a successful verification and a wrapped error
on failure. The structured `verification.VerificationResult` (valid /
errors / warnings / Rekor UUID / attestation hash) is emitted via the
output handler. To get the struct in-process, call
`verification.New(...).Verify(ctx, env)` directly.

### `GenerateKeyOp`

Generates an RSA or ECDSA key pair and writes the private and public
halves to disk. Mirrors `stamp generate-key`.

```go
op := operations.NewGenerateKeyOp(cfg, log, out)
err := op.Execute(ctx, nil)
```

Reads key type, output path, overwrite flag, and password source (one of
inline, file, interactive prompt) from the configuration. `Validate` is
not implemented; configuration is checked inside `Execute`. The operation
has no structured result.

### `StorePutOp`

Stores signed attestation bundles in an attestation store. Mirrors
`stamp store put`.

```go
op := operations.NewStorePutOp(cfg, log, out)
if err := op.Validate(paths); err != nil { ... }
if err := op.Execute(ctx, paths); err != nil { ... }
result := op.GetResult()  // *operations.StorePutResult
```

`paths` are bundle files, or `"-"` for one bundle on standard input. The
store is chosen by configuration: `flags.StoreDir` for a directory or
`flags.StoreBucket` for S3, with the other `flags.Store*` settings, and
`flags.StorePutAlgorithm` to limit which digest names are written.

- `Validate` checks the arguments and every store setting, and reports all the
  problems it finds at once. It rejects a configuration that names both
  stores, or a setting that belongs to the other kind of store.
- `Execute` reads each bundle (refusing one over the size limit), takes its
  subjects from the in-toto statement, and stores it exactly as given under
  each usable digest. It stops at the first failure. Writes are idempotent, so
  running it again repairs a partial write.
- `GetResult` returns a `*StorePutResult` with one `StoredBundle` per bundle
  stored: its source, bundle digest, predicate type, and a `StoredObject` per
  subject digest (`Subject`, `Location`, `ID`, `Existed`). After a failure it
  holds what was stored before it. `nil` before the first call to `Execute`.

The operation does not verify signatures.

### `StoreGetOp`

Looks up the attestation bundles stored under subject digests. Mirrors
`stamp store get`.

```go
op := operations.NewStoreGetOp(cfg, log, out)
if err := op.Validate(); err != nil { ... }
if err := op.Execute(ctx); err != nil { ... }
result := op.GetResult()  // *operations.StoreGetResult
```

The subjects come from `flags.StoreGetSubject` as `algorithm:value` strings
(`operations.ParseSubject` splits and validates one), and
`flags.StoreGetOutputDir` writes the bundles to files instead of returning
them inline.

- `Execute` fails, and `GetResult` stays `nil`, if the store cannot answer for
  any one subject. A partial answer could hide real evidence.
- `GetResult` returns a `*StoreGetResult` with one `SubjectBundles` per
  subject, in the order given. Each `FoundBundle` has its `BundleDigest` and
  `PredicateType`, and either the `Bundle` inline or the `File` it was written
  to. A subject with nothing stored has an empty list.
- With an output directory the bundles are written byte for byte, and an
  existing file with different contents is an error, not an overwrite.

Both operations take all their settings from the configuration, so an
embedder needs no flags. A program that wants typed bundles without the output
formatting can use `pkg/store` directly.

## Result types

### `pipeline.Result`

Aggregates the outcome of one or more pipeline executions. The contract:

- `Successful()`, `Failed()` — slices of per-attestor results filtered by
  whether the attestor produced an envelope without error.
- `Envelopes()` — every non-nil `*intoto.Envelope` across the result,
  regardless of error state on the producing attestor.
- `Errors()` — every non-nil error encountered.
- `HasCollection()` — whether any collection envelopes were produced.
- `Merge(other)` — combine another `*Result` into this one. Used by the
  multi-workflow execution path.

The `Metrics` field is a `*pipeline.Metrics`; the `Collections` field is a
slice of `pipeline.CollectionResult` pairing each collection envelope
with the workflow that produced it.

### `pipeline.EnvelopeResult`

The atom of `Result.Attestations`. Holds the envelope (if any), the
producing attestor's name and predicate type, and any error encountered
during that attestor's execution. A nil `Error` and a non-nil `Envelope`
means success.

### `pipeline.Metrics`

Tracks timing and counts across a pipeline run: start/end time,
successful and failed attestor counts, and the cumulative time spent in
signing, destination writes, and Rekor uploads. `Duration()` and
`Finalize()` close out the window; `Merge(other)` accumulates metrics
across multiple runs.

## In-toto types

`pkg/intoto` provides the DSSE envelope and in-toto statement
implementations consumed throughout the library.

### `intoto.Envelope`

A DSSE envelope. Carries the base64-encoded payload, the payload type
URI, and the list of signatures. Notable methods:

- `Sign(ctx, signer)` — append a signature using a `signing.Signer`. If
  the signer also satisfies `signing.CertificateSigner` (the Fulcio
  signer does), the certificate is embedded in the signature.
- `Verify(verifier)` — verify every signature with the supplied verifier.
- `GetStatement()` — decode the payload back into an `*intoto.Statement`.
- `SHA256()` — hex SHA-256 of the serialized envelope. This is the value
  Rekor indexes against.
- `ExtractCertificate()`, `ExtractCertificates()` — pull X.509
  certificates out of `signatures[].cert`.

The `Signature.Certificate` field is the one place certificate-based
signing differs visibly from key-based signing: it is empty for `key`
signer output and populated with the base64-encoded PEM certificate for
`fulcio` signer output. Verification and Rekor upload both branch on
this field.

### `intoto.Statement`

The in-toto v1 statement embedded in the envelope payload. `Validate()`
enforces the statement-type URI, presence of at least one subject with at
least one digest, a non-empty predicate type, and a non-nil predicate.
`ToJSON()` and `ToJSONIndent()` serialize the statement.

`intoto.StatementFromBundleJSON(data)` reads the statement out of a serialized
Sigstore bundle's DSSE envelope. It accepts standard and URL-safe base64, with
or without padding, and fails with `ErrNotAnAttestationBundle`,
`ErrUnexpectedPayloadType`, or `ErrNoSubjects` for a bundle that is not an
in-toto attestation. It does not verify the signature.

### `intoto.Subject`

A name plus a digest map (algorithm to hex hash). One or more are
required by every statement.

## Attestation store

`pkg/store` keeps signed attestation bundles and finds them again by the
digest of the subject they describe. It is what `stamp store` and the `s3`
destination sit on, so the keys are built in one place, and it is the package
for other programs, such as a policy engine, to import when they read or write
attestations.

A bundle is one object, stored under the digest of every subject it names:

```text
[<prefix>/]<algorithm>/<value>/<bundle-digest>.sigstore.json
```

- `<algorithm>` is the digest name as it appears in a statement subject:
  `sha256`, `gitCommit`, or `gitTree`. Matching is exact.
- `<value>` is lowercase hex, 16 to 128 characters.
- `<bundle-digest>` is the SHA-256 of the stored bytes. It is in the key, so
  writing the same bundle twice changes nothing, and a reader can tell an
  object whose bytes do not match its name.

Bundles are kept exactly as signed. The store is not a trust anchor: it holds
no secrets, and a caller must verify a bundle's signature and signer before
trusting it. The digest check only shows that a bundle was stored intact.

### The `Store` interface

```go
type Store interface {
    // Get returns every verified bundle stored under the subject digest.
    // An empty prefix returns an empty slice and no error.
    Get(ctx context.Context, algorithm, value string) ([][]byte, error)

    // Put stores the bundle verbatim under each usable subject digest.
    // Writing a bundle that is already stored is not an error.
    Put(ctx context.Context, bundle []byte, subjects []intoto.Subject, opts ...PutOption) (*PutResult, error)

    // HealthCheck verifies the store is reachable. It is cheap.
    HealthCheck(ctx context.Context) error
}
```

Two implementations ship, and both pass the same contract suite.

```go
// A directory.
dirStore, err := store.NewFileStore(store.FileConfig{Root: "./store", Prefix: "team-1"})

// An S3 bucket, using the default AWS credential chain.
s3Store, err := store.OpenS3Store(ctx, store.S3Config{
    Bucket: "my-attestations",
    Region: "us-east-1",
})
```

`FileConfig`:

| Field         | Meaning                                                                                                          |
| ------------- | ---------------------------------------------------------------------------------------------------------------- |
| `Root`        | Directory the store lives in. Created on first write. It may itself be a symbolic link; nothing below it may be. |
| `Prefix`      | Optional sub-directory under `Root`. Empty, `.` and `..` segments, and backslashes, are rejected.                |
| `Limits`      | What a read or write accepts. Zero fields take the defaults.                                                     |
| `Parallelism` | How many objects `Get` reads at once. Zero takes the default (8).                                                |
| `Observer`    | Receives metrics events. Nil discards them.                                                                      |
| `NoHardLinks` | For filesystems that cannot hard-link. Writes use an exclusive create instead; see below.                        |

`S3Config`:

| Field          | Meaning                                                             |
| -------------- | ------------------------------------------------------------------- |
| `Bucket`       | Bucket name. Required.                                              |
| `Region`       | Region of the bucket. Empty falls back to the AWS default chain.    |
| `Prefix`       | Optional key prefix inside the bucket. Validated the same way.      |
| `Endpoint`     | Endpoint override, for S3-compatible stores such as MinIO.          |
| `UsePathStyle` | Path-style addressing, which most S3-compatible stores need.        |
| `Limits`       | What a read or write accepts. Zero fields take the defaults.        |
| `Parallelism`  | How many objects `Get` reads at once. Zero takes the default (8).   |
| `Timeout`      | Bounds one `Get` or `Put`, retries included. Zero takes 30 seconds. |
| `Observer`     | Receives metrics events. Nil discards them.                         |

There are no credential fields. `OpenS3Store` loads the default AWS credential
chain (`store.LoadAWSConfig`); environment variables, shared config, web
identity, and instance or task roles all work. `NewS3Store` takes a client
that satisfies `store.S3API` instead, which is how tests supply a fake.

### Reading

```go
bundles, err := s3Store.Get(ctx, store.AlgorithmGitCommit, commitSHA)
if err != nil {
    return err // fail closed: do not evaluate on a partial answer
}
for _, raw := range bundles {
    // verify raw first, then read its statement
}
```

- An invalid key is rejected before any backend call. The algorithm must be one
  of `store.Algorithms()` and the value lowercase hex, so a digest that arrives
  from outside the process can never build an unchecked prefix.
- The listing is of `<algorithm>/<value>/`, with the trailing slash, so a
  short value never matches a longer one.
- A prefix with more than `Limits.MaxObjects` objects, or any object larger
  than `Limits.MaxObjectSize`, is an error and returns nothing. Junk under one
  digest must not be able to hide real evidence behind a partial answer.
- Every object's bytes are hashed, and one that does not match the digest in
  its name is dropped and counted. The result has no duplicates and is ordered
  by bundle digest, so it is deterministic.
- Any backend error other than an empty prefix is returned. Callers fail closed.
- A missing prefix is not an error: `Get` returns an empty, non-nil slice.

The defaults are 1000 objects and 5 MiB (`store.DefaultLimits()`). Reads are
parallel and bounded by `Parallelism`.

### Writing

```go
statement, err := intoto.StatementFromBundleJSON(raw)
if err != nil {
    return err
}
res, err := s3Store.Put(ctx, raw, statement.Subject,
    store.WithMetadata(map[string]string{
        store.MetadataPredicateType: statement.PredicateType,
    }))
if err != nil {
    return err
}
for _, obj := range res.Objects {
    fmt.Println(obj.Key, obj.Location, obj.Existed)
}
```

- `Put` writes one object per usable subject digest, from
  `store.KeysFromSubjects(subjects)`. Digest names that are not keys, such as
  `sha1`, are skipped. If none is usable it returns `ErrNoSubjects` and writes
  nothing. `store.FilterSubjects(subjects, names)` narrows a statement to the
  digest names a writer is allowed to use.
- The S3 store writes with `If-None-Match: *` and an SHA-256 checksum, so an
  existing object is never replaced. A `412 Precondition Failed` is reported
  as `Existed: true`. A `409` from a concurrent conditional write is retried;
  the store makes three attempts in all.
- Writes to several subject prefixes are not atomic, but each is idempotent,
  so calling `Put` again repairs a partial write.
- `PutResult.Objects` has one `PutObject` per key, in key order: the `Key`, the
  `Location` (an `s3://` URL or a file path), an `ID` (an S3 ETag, or the
  bundle digest when the object already existed), and `Existed`.

`WithMetadata` attaches hints to the stored object, such as
`store.MetadataPredicateType`. The S3 store sends them as user-defined
metadata. They travel as HTTP headers, so a key must be a lowercase token and a
value printable ASCII; an entry that does not fit, or that would exceed S3's
2 KB limit, is dropped without failing the write. A hint is never part of an
object's identity: the same bundle with different hints is the same object.
The file store accepts the option and ignores it. A `Store` implementation
reads the hints with `store.PutMetadata(opts...)`.

The file store never follows a symbolic link below its root. Every operation
(creating directories, staging, linking, listing, and reading) goes through an
`os.Root`, which refuses any path that would leave the root, and the store also
refuses a symbolic link on the way to an object, with `ErrUnsafePath`. A write
through a link is refused and creates nothing through it, and a read fails,
never returning an empty or a partial answer. A link swapped in between the
check and the use still cannot lead outside the root. The root directory itself
may be a link, which is the operator's choice. An object that is itself a
symbolic link is not followed either: it is dropped as an object whose bytes do
not match its name. The tests create symbolic links, so they run on platforms
where that is allowed; Windows junctions and mount points have not been tested.

`FileConfig.NoHardLinks` is for filesystems that cannot create hard links,
such as some network and FUSE mounts and FAT. The file store normally stages a
temporary file and hard-links it into place, so a reader never sees a partial
object. With `NoHardLinks`, `Put` creates the object directly with an
exclusive create, which is still atomic about who creates it but exposes the
object while it is written. A crash mid-write can leave a truncated object.
`Get` drops it, but a later `Put` will not replace it, so delete it by hand.
It is never switched on automatically, so a weaker guarantee is never taken
silently.

### Errors

`Get` and `Put` wrap these sentinels, so match them with `errors.Is`:

| Error               | Returned when                                                                                            | `ErrorKind`        |
| ------------------- | -------------------------------------------------------------------------------------------------------- | ------------------ |
| `ErrInvalidKey`     | An algorithm is not supported, or a value is not 16 to 128 lowercase hex characters.                     | `invalid_key`      |
| `ErrEmptyBundle`    | `Put` is given no bytes.                                                                                 | `empty_bundle`     |
| `ErrNoSubjects`     | None of a statement's digests can be used as a key.                                                      | `no_subjects`      |
| `ErrTooManyObjects` | A digest holds more objects than `Limits.MaxObjects`.                                                    | `too_many_objects` |
| `ErrObjectTooLarge` | An object, or a bundle being written, exceeds `Limits.MaxObjectSize`.                                    | `object_too_large` |
| `ErrUnsafePath`     | A directory store finds a symbolic link below its root.                                                  | `unsafe_path`      |
| context errors      | The context was canceled or its deadline passed.                                                         | `canceled`         |
| anything else       | The backend failed, for example an S3 error.                                                             | `other`            |

```go
switch {
case errors.Is(err, store.ErrTooManyObjects), errors.Is(err, store.ErrObjectTooLarge):
    // more is stored under this digest than a read allows: treat it as junk
case errors.Is(err, store.ErrInvalidKey):
    // the digest was not valid; nothing was read
}
label := store.ErrorKind(err) // a fixed set of labels, for metrics
```

`store.IsLimitError(err)` is true for the two limit errors, which are worth an
alert: they mean something other than real evidence is stored under a digest.

### Metrics

The package has no metrics backend. It reports what it does through an
`Observer`, and the embedding program feeds its own backend. Set
`FileConfig.Observer` or `S3Config.Observer`; nil discards events.

| Event        | Method         | Carries                                                                                                |
| ------------ | -------------- | ------------------------------------------------------------------------------------------------------ |
| `ListEvent`  | `ObserveList`  | Duration, pages, objects listed, error. One per listing.                                               |
| `ReadEvent`  | `ObserveRead`  | Duration, bytes, error. One per object read.                                                           |
| `GetEvent`   | `ObserveGet`   | Key, duration, bundles returned, objects dropped by the digest check, error. One per `Get`.            |
| `WriteEvent` | `ObserveWrite` | Key, duration, outcome (`created`, `existed`, `failed`), attempts, error. One per subject key written. |

An `Observer` must be safe for concurrent use and must not block.

```go
type datadog struct{ /* client */ }

func (datadog) ObserveList(e store.ListEvent)   { /* histogram: e.Duration */ }
func (datadog) ObserveRead(e store.ReadEvent)   { /* histogram: e.Duration */ }
func (datadog) ObserveGet(e store.GetEvent) {
    // counters: e.Returned, e.Dropped, store.ErrorKind(e.Err)
}
func (datadog) ObserveWrite(e store.WriteEvent) {
    // counters by e.Outcome; e.Attempts > 1 means a conflicting concurrent write
}
```

`store.Counters` is an `Observer` that keeps running totals in memory, for the
CLI, tests, or reading totals out of a long-running process:

```go
counters := &store.Counters{}
s, err := store.OpenS3Store(ctx, store.S3Config{Bucket: "my-attestations", Observer: counters})
// ... use s ...
snap := counters.Snapshot()
fmt.Println(snap.ObjectsDropped, snap.ExistedRate(), snap.List.Mean())
```

`snap.HintsDropped` counts metadata hints a store could not keep with an
object. `PutResult.DroppedHints` lists them for one write, each with its key and
a reason (`invalid_key`, `empty`, `not_ascii` or `too_large`). A hint never
fails a write, so these are where the loss shows. `WriteEvent.HintsDropped`
reports the count once per `Put`, on its first key.

`ExistedRate()` is the share of successful writes that found the object
already stored, which is S3's 412 rate.

### Implementing a store

Another backend implements `store.Store` and runs the contract suite, which is
the definition of correct behavior:

```go
func TestMyStore(t *testing.T) {
    storetest.Run(t, storetest.Harness{
        New: func(t *testing.T, limits store.Limits, obs store.Observer) store.Store {
            // return an empty store that enforces limits and reports to obs
        },
        Inject: func(t *testing.T, s store.Store, key store.Key, name string, data []byte) {
            // write data under key's prefix as name, bypassing Put, to plant junk
        },
    })
}
```

The suite covers round trips, idempotent and concurrent writes, multi-subject
bundles, invalid keys, objects that do not match their name, over-limit
prefixes, cancellation, hints, and the metrics events. The helpers an
implementation needs are exported: `CheckPut`, `CheckListing`, `ReadObjects`,
`VerifiedBundles`, `BundleDigest`, `JoinPrefix`, and `ValidatePrefix`.

`store.S3API` and `store.LoadAWSConfig` expose `aws-sdk-go-v2` types, so they
follow the SDK's own major versions.

## Stability

| Package                                                                                  | Stability            |
| ---------------------------------------------------------------------------------------- | -------------------- |
| `pkg/operations`                                                                         | Stable               |
| `pkg/store`, `pkg/store/storetest`                                                       | Stable               |
| `pkg/pipeline` (result types: `Result`, `EnvelopeResult`, `CollectionResult`, `Metrics`) | Stable               |
| `pkg/intoto` (envelope, statement, subject, `StatementFromBundleJSON`)                   | Stable               |
| `pkg/types` (enums: log level, output mode, temporal policy, failure policy, signer ID)  | Stable               |
| All other packages under `pkg/`                                                          | Internal; may change |

Internal packages remain importable, but consumers should expect them to
break across versions. Pin a dependency and read the release notes
before upgrading if you import anything outside the stable surface.

## See also

- [Embed attestor in a Go application](../how-to/library/embed-in-a-go-app.md)
- [Signers](signing.md), [Destinations](destinations.md),
  [Transparency (Rekor)](transparency.md) — reference for the runtime
  components an embedded `RunOp` will exercise.
- [`stamp store`](cli.md#store) — the command-line front end of
  `pkg/store`, and [the S3 destination](destinations.md#s3-destination),
  which writes through it during `stamp run`.
