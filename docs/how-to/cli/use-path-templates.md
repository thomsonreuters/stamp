# Use Path Templates for Attestation Output

Write attestation output files using a dynamic, structured path layout
instead of a fixed filename.

## Prerequisites

Path templates apply to the `file` destination. You set one in either of two
places:

- `stamp run --attestor <id> --persist --template '...'` for a single
  attestor.
- The `path` setting of a `file` entry in a workflow's `destinations:` list in
  the configuration file, for workflow mode.

The `s3` destination has no templates: its keys are derived from the subject
digest. See [destinations](../../reference/destinations.md#s3-destination).

## Variables

| Variable                          | Substitution                                                       |
| --------------------------------- | ------------------------------------------------------------------ |
| `${id}`                           | Attestation UUID (per envelope).                                   |
| `${attestor}`                     | Attestor identifier (e.g. `git`, `ec2`).                           |
| `${date}`                         | Current date, `YYYY-MM-DD`.                                        |
| `${timestamp}`                    | Current Unix timestamp (seconds since epoch), as decimal digits.   |
| `${year}` / `${month}` / `${day}` | Individual date components (`YYYY`, `01`-`12`, `01`-`31`).         |
| `${sha256}`                       | Hex SHA-256 of the serialized envelope.                            |
| `${workflow}`                     | Workflow name. Only valid in workflow context.                     |
| `${predicate_type}`               | Full predicate type URI, sanitized for path safety.                |
| `${short_predicate_type}`         | Last two path segments of the URI joined with `_` (e.g. `git_v1`). |
| `${ENV_VAR}`                      | Value of the named environment variable, or empty.                 |
| `${ENV_VAR:default}`              | Same, with a fallback when the variable is unset or empty.         |

Both `${var}` and `{{.var}}` syntaxes are accepted. The `${VAR:default}`
fallback applies only to environment-variable lookups — there is no
substring slicing syntax (`${sha256:0:12}` is not supported).

## Examples

Per-day, per-attestor layout:

```bash
stamp run --attestor git --persist \
  --template './attestations/${date}/${attestor}-${id}.json'
```

S3-style date partitions for archival:

```bash
stamp run --attestor ec2 --persist \
  --template './out/${year}/${month}/${day}/${attestor}.json'
```

Pull an identifier from a CI environment variable, with a local fallback:

```bash
stamp run --attestor git --persist \
  --template './attestations/${BUILD_ID:local}/${attestor}.json'
```

In a workflow, `${workflow}` resolves, so you can scope by workflow name.
`--persist` and `--template` are for a single attestor, so a workflow sets the
path on a file destination in the configuration file instead:

```yaml
workflows:
  - name: example-release
    destinations:
      - type: file
        config:
          path: ./attestations/${workflow}/${date}/${attestor}-${id}.json
    attestors:
      - name: source
        type: git
```

Then run it with `stamp --config ./stamp.yaml run example-release`.

## Behaviour

- Missing intermediate directories are created automatically.
- Writes are atomic: the file is written to a temporary path in the same
  directory and renamed into place.
- If the target file already exists, the command fails. Pass `--force` to
  replace, or set `overwrite: true` on a workflow's file destination.
- A setting the file destination does not have, such as a misspelled `path`,
  is an error and nothing is written. The default path is never used as a
  silent fallback.
- Per-attestation variables (`${id}`, `${sha256}`, `${attestor}`,
  `${predicate_type}`, `${short_predicate_type}`) cannot be used in
  aggregate-mode destination paths because no single value exists for the
  batch; the validator rejects such templates up front.

## See also

- [destinations reference](../../reference/destinations.md) — every file
  destination setting, and the S3 destination.
- [sign-with-local-key.md](sign-with-local-key.md)
- [sign-keyless-with-fulcio.md](sign-keyless-with-fulcio.md)
