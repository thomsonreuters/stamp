// Copyright 2026 Thomson Reuters
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package operations

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/thomsonreuters/stamp/pkg/config"
	"github.com/thomsonreuters/stamp/pkg/config/flags"
	pkgerrors "github.com/thomsonreuters/stamp/pkg/errors"
	"github.com/thomsonreuters/stamp/pkg/intoto"
	"github.com/thomsonreuters/stamp/pkg/logger"
	"github.com/thomsonreuters/stamp/pkg/output"
	"github.com/thomsonreuters/stamp/pkg/store"
)

// stdinPath is the argument that means "read the bundle from standard input".
const stdinPath = "-"

// StorePutOp stores signed attestation bundles in an attestation store. Each
// bundle is stored exactly as given, under the digest of every subject its
// statement names, so it can be found again by `stamp store get`.
//
// The store is not a trust anchor and put does not verify signatures: whoever
// reads a bundle back verifies it.
type StorePutOp struct {
	config config.ConfigurationIface
	logger logger.Logger
	output output.OutputIface
	stdin  io.Reader
	result *StorePutResult
}

// StorePutResult is what a put stored, in the order the bundles were given.
type StorePutResult struct {
	Bundles []StoredBundle `json:"bundles"`
}

// StoredBundle describes one bundle that was put.
type StoredBundle struct {
	// Source is the file the bundle came from, or "-" for standard input.
	Source string `json:"source"`

	// BundleDigest is the SHA-256 of the stored bytes, and the object's file name.
	BundleDigest string `json:"bundle_digest"`

	// PredicateType is the predicate type of the statement the bundle carries.
	PredicateType string `json:"predicate_type"`

	// Objects has one entry per subject digest the bundle was stored under.
	Objects []StoredObject `json:"objects"`
}

// StoredObject describes the object stored under one subject digest.
type StoredObject struct {
	// Subject is the digest the object is stored under, as algorithm:value.
	Subject string `json:"subject"`

	// Location is where the object lives: a file path or an s3:// URL.
	Location string `json:"location"`

	// ID identifies the object in the store, such as an S3 ETag.
	ID string `json:"id"`

	// Existed is true when the object was already stored and nothing was written.
	Existed bool `json:"existed"`
}

// NewStorePutOp creates a StorePutOp.
func NewStorePutOp(cfg config.ConfigurationIface, log logger.Logger, out output.OutputIface) *StorePutOp {
	return &StorePutOp{config: cfg, logger: log, output: out, stdin: os.Stdin}
}

// GetResult returns what Execute stored, including the bundles stored before a failure.
// It is nil until Execute has run.
func (o *StorePutOp) GetResult() *StorePutResult {
	return o.result
}

// Validate checks the arguments and flags before anything is read or written.
func (o *StorePutOp) Validate(paths []string) error {
	validator := pkgerrors.NewValidator()

	if len(paths) == 0 {
		validator.AddError("arguments", "at least one bundle file is required")
	}
	if count := countOf(paths, stdinPath); count > 1 {
		validator.AddError("arguments", fmt.Sprintf("%q (standard input) can be given only once", stdinPath))
	}
	for _, path := range paths {
		if path == "" {
			validator.AddError("arguments", "a bundle path is empty")
		}
	}

	validateStoreLocation(o.config, validator)

	supported := store.Algorithms()
	for _, algorithm := range o.config.GetStringSlice(flags.StorePutAlgorithm) {
		if !slices.Contains(supported, algorithm) {
			validator.AddError("algorithm", fmt.Sprintf("unsupported digest name %q (supported: %s)", algorithm, strings.Join(supported, ", ")))
		}
	}

	if validator.HasErrors() {
		_ = validator.Suggest(append([]string{"Example: stamp store put --dir ./store bundle.sigstore.json"}, storeSuggestions...)...)
		return validator
	}
	return nil
}

// Execute stores each bundle, one after another, and stops at the first failure.
// Every write is idempotent, so running it again repairs a partial write.
func (o *StorePutOp) Execute(ctx context.Context, paths []string) error {
	o.result = &StorePutResult{Bundles: make([]StoredBundle, 0, len(paths))}

	opened, err := openStore(ctx, o.config, o.logger)
	if err != nil {
		return err
	}
	defer opened.logStats(ctx, o.logger)

	o.logger.InfoContext(ctx, "storing attestation bundles", "count", len(paths), "store", opened.where)
	o.output.Progress("Storing %d bundle(s) in %s", len(paths), opened.where)

	for _, path := range paths {
		stored, putErr := o.putOne(ctx, opened.store, path)
		if putErr != nil {
			return putErr
		}
		o.result.Bundles = append(o.result.Bundles, stored)
		o.report(stored)
	}

	o.summarize()
	if dataErr := o.output.Data(o.logger, "stored attestations", o.result); dataErr != nil {
		o.logger.WarnContext(ctx, "failed to output the result", "error", dataErr.Error())
	}
	return nil
}

// putOne reads one bundle and stores it.
func (o *StorePutOp) putOne(ctx context.Context, st store.Store, path string) (StoredBundle, error) {
	data, err := o.readBundle(path)
	if err != nil {
		return StoredBundle{}, err
	}

	statement, err := intoto.StatementFromBundleJSON(data)
	if err != nil {
		return StoredBundle{}, pkgerrors.WrapWithContext(err, "store", "parse",
			fmt.Sprintf("%s is not a Sigstore attestation bundle", describe(path))).
			Suggest(
				"stamp store put expects a Sigstore bundle (.sigstore.json) that holds an in-toto statement",
				"Produce one with `stamp run` or `stamp container sign`",
			)
	}

	subjects := store.FilterSubjects(statement.Subject, o.config.GetStringSlice(flags.StorePutAlgorithm))
	put, err := st.Put(ctx, data, subjects,
		store.WithMetadata(map[string]string{store.MetadataPredicateType: statement.PredicateType}))
	if err != nil {
		return StoredBundle{}, o.putError(err, path)
	}

	stored := StoredBundle{
		Source:        path,
		BundleDigest:  store.BundleDigest(data),
		PredicateType: statement.PredicateType,
		Objects:       make([]StoredObject, 0, len(put.Objects)),
	}
	for _, obj := range put.Objects {
		stored.Objects = append(stored.Objects, StoredObject{
			Subject: obj.Key.String(), Location: obj.Location, ID: obj.ID, Existed: obj.Existed,
		})
	}
	return stored, nil
}

// readBundle reads a bundle from a file or standard input, refusing anything
// over the size limit without reading it all into memory.
func (o *StorePutOp) readBundle(path string) ([]byte, error) {
	limit := int64(o.config.GetInt(flags.StoreMaxObjectSize))
	if limit <= 0 {
		limit = store.DefaultMaxObjectSize
	}

	reader := o.stdin
	if path != stdinPath {
		file, err := os.Open(path)
		if err != nil {
			return nil, pkgerrors.WrapWithContext(err, "file", "read", fmt.Sprintf("failed to open %s", describe(path))).
				Suggest("Check the path and that you can read the file")
		}
		defer func() { _ = file.Close() }()
		reader = file
	}

	data, err := io.ReadAll(io.LimitReader(reader, limit+1))
	if err != nil {
		return nil, pkgerrors.WrapWithContext(err, "file", "read", fmt.Sprintf("failed to read %s", describe(path)))
	}
	if int64(len(data)) > limit {
		return nil, pkgerrors.NewWithContext("store", "size",
			fmt.Sprintf("%s is larger than the %d byte limit", describe(path), limit)).
			Suggest("Raise the limit with --max-object-size if this bundle is expected to be large")
	}
	return data, nil
}

// putError turns a store error into one that says what to do about it.
func (o *StorePutOp) putError(err error, path string) error {
	wrapped := pkgerrors.WrapWithContext(err, "store", "put", fmt.Sprintf("failed to store %s", describe(path)))
	switch {
	case errors.Is(err, store.ErrNoSubjects):
		return wrapped.Suggest(
			"None of the statement's subject digests can be used as a key. Only sha256, gitCommit and gitTree are stored",
			"If --algorithm is set, the statement must carry one of the names it lists",
		)
	case errors.Is(err, store.ErrObjectTooLarge):
		return wrapped.Suggest("Raise the limit with --max-object-size if this bundle is expected to be large")
	case errors.Is(err, store.ErrUnsafePath):
		return wrapped.Suggest(
			"The store directory has a symbolic link below --dir, which the store never follows because it could lead outside the directory",
			"Replace the link with a real directory, or point --dir at the link's target. --dir itself may be a link",
		)
	default:
		return wrapped.Suggest(
			"Writes are idempotent: run the command again to repair a partial write",
			"For S3, check the credentials and that the role may put objects under the subject's prefix",
		)
	}
}

// report prints what was stored for one bundle.
func (o *StorePutOp) report(stored StoredBundle) {
	for _, obj := range stored.Objects {
		if obj.Existed {
			o.output.List("already stored  %s  %s", obj.Subject, obj.Location)
		} else {
			o.output.List("stored          %s  %s", obj.Subject, obj.Location)
		}
	}
}

// summarize prints the totals.
func (o *StorePutOp) summarize() {
	created, existed := 0, 0
	for _, stored := range o.result.Bundles {
		for _, obj := range stored.Objects {
			if obj.Existed {
				existed++
			} else {
				created++
			}
		}
	}
	o.output.Success("Stored %d bundle(s): %d object(s) written, %d already stored", len(o.result.Bundles), created, existed)
}

// describe names a bundle source for messages.
func describe(path string) string {
	if path == stdinPath {
		return "standard input"
	}
	return path
}

func countOf(items []string, want string) int {
	count := 0
	for _, item := range items {
		if item == want {
			count++
		}
	}
	return count
}
