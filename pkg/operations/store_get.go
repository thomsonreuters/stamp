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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/thomsonreuters/stamp/pkg/config"
	"github.com/thomsonreuters/stamp/pkg/config/flags"
	pkgerrors "github.com/thomsonreuters/stamp/pkg/errors"
	"github.com/thomsonreuters/stamp/pkg/intoto"
	"github.com/thomsonreuters/stamp/pkg/logger"
	"github.com/thomsonreuters/stamp/pkg/output"
	"github.com/thomsonreuters/stamp/pkg/store"
)

// StoreGetOp looks up the attestation bundles stored under one or more subject
// digests.
//
// The store is not a trust anchor: a bundle that comes back has only been
// checked against the digest in its key, which shows it was stored intact.
// Whether the signature is valid, and who signed it, is for `stamp verify`.
type StoreGetOp struct {
	config config.ConfigurationIface
	logger logger.Logger
	output output.OutputIface
	result *StoreGetResult
}

// StoreGetResult is what a get found, for each subject asked for, in the order asked.
type StoreGetResult struct {
	Subjects []SubjectBundles `json:"subjects"`
}

// SubjectBundles are the bundles found under one subject digest.
type SubjectBundles struct {
	// Subject is the digest looked up, as algorithm:value.
	Subject string `json:"subject"`

	// Bundles is empty when nothing is stored under the digest.
	Bundles []FoundBundle `json:"bundles"`
}

// FoundBundle is one bundle found under a subject digest.
type FoundBundle struct {
	// BundleDigest is the SHA-256 of the stored bytes.
	BundleDigest string `json:"bundle_digest"`

	// PredicateType is the predicate type of the statement the bundle carries.
	// It is empty if the bundle does not hold an in-toto statement.
	PredicateType string `json:"predicate_type"`

	// File is where the bundle was written, when --output-dir is used.
	File string `json:"file,omitempty"`

	// Bundle is the bundle itself, when --output-dir is not used. JSON output
	// does not keep the original whitespace; use --output-dir for the exact bytes.
	Bundle json.RawMessage `json:"bundle,omitempty"`

	// Error is set when the stored object is not valid JSON, so it cannot be
	// shown inline. It passed the digest check, so it is what was stored.
	Error string `json:"error,omitempty"`
}

// NewStoreGetOp creates a StoreGetOp.
func NewStoreGetOp(cfg config.ConfigurationIface, log logger.Logger, out output.OutputIface) *StoreGetOp {
	return &StoreGetOp{config: cfg, logger: log, output: out}
}

// GetResult returns what Execute found. It is nil until Execute has run.
func (o *StoreGetOp) GetResult() *StoreGetResult {
	return o.result
}

// ParseSubject splits "algorithm:value" and validates it as a store key. The
// value is lowercased first: hex digits are case-insensitive, and the store
// keeps them in lowercase.
func ParseSubject(subject string) (store.Key, error) {
	algorithm, value, found := strings.Cut(subject, ":")
	if !found {
		return store.Key{}, fmt.Errorf("%w: %q is not algorithm:value, for example gitCommit:<sha>", store.ErrInvalidKey, subject)
	}
	return store.NewKey(algorithm, strings.ToLower(value))
}

// subjects parses and de-duplicates the --subject flags, keeping their order.
func (o *StoreGetOp) subjects() ([]store.Key, error) {
	var keys []store.Key
	seen := make(map[store.Key]bool)
	for _, raw := range o.config.GetStringSlice(flags.StoreGetSubject) {
		key, err := ParseSubject(strings.TrimSpace(raw))
		if err != nil {
			return nil, err
		}
		if !seen[key] {
			seen[key] = true
			keys = append(keys, key)
		}
	}
	return keys, nil
}

// Validate checks the flags before anything is read.
func (o *StoreGetOp) Validate() error {
	validator := pkgerrors.NewValidator()

	if len(o.config.GetStringSlice(flags.StoreGetSubject)) == 0 {
		validator.AddError("subject", "at least one --subject is required")
	} else if _, err := o.subjects(); err != nil {
		validator.AddError("subject", err.Error())
	}

	validateStoreLocation(o.config, validator)

	if dir := o.config.GetString(flags.StoreGetOutputDir); dir != "" {
		if info, err := os.Stat(dir); err == nil && !info.IsDir() {
			validator.AddError("output-dir", fmt.Sprintf("%s exists and is not a directory", dir))
		}
	}

	if validator.HasErrors() {
		_ = validator.Suggest(append([]string{
			"Example: stamp store get --dir ./store --subject gitCommit:<sha>",
			"Subjects are algorithm:value; the algorithm is one of " + strings.Join(store.Algorithms(), ", ") + " and the value is lowercase hex",
		}, storeSuggestions...)...)
		return validator
	}
	return nil
}

// Execute looks up each subject. It fails, returning nothing, if the store
// cannot answer for any of them: a partial answer could hide real evidence.
func (o *StoreGetOp) Execute(ctx context.Context) error {
	o.result = nil
	keys, err := o.subjects()
	if err != nil {
		return pkgerrors.WrapWithContext(err, "store", "subject", "invalid --subject")
	}

	opened, err := openStore(ctx, o.config, o.logger)
	if err != nil {
		return err
	}
	defer opened.logStats(ctx, o.logger)

	o.logger.InfoContext(ctx, "looking up attestation bundles", "subjects", len(keys), "store", opened.where)
	o.output.Progress("Looking up %d subject(s) in %s", len(keys), opened.where)

	found := make([]SubjectBundles, 0, len(keys))
	raw := make(map[string][]byte)
	for _, key := range keys {
		bundles, getErr := opened.store.Get(ctx, key.Algorithm, key.Value)
		if getErr != nil {
			return o.getError(getErr, key)
		}
		entry := SubjectBundles{Subject: key.String(), Bundles: make([]FoundBundle, 0, len(bundles))}
		for _, data := range bundles {
			digest := store.BundleDigest(data)
			raw[digest] = data
			entry.Bundles = append(entry.Bundles, FoundBundle{BundleDigest: digest, PredicateType: predicateTypeOf(data)})
		}
		found = append(found, entry)
	}

	if err := o.deliver(ctx, found, raw); err != nil {
		return err
	}
	o.result = &StoreGetResult{Subjects: found}

	// An object whose bytes do not match its name was ignored. Nothing is wrong
	// with the answer, but something unexpected is stored under that digest.
	if dropped := opened.counters.Snapshot().ObjectsDropped; dropped > 0 {
		o.output.Warning("%d stored object(s) did not match the digest in their name and were ignored", dropped)
	}

	o.summarize()
	if dataErr := o.output.Data(o.logger, "found attestations", o.result); dataErr != nil {
		o.logger.WarnContext(ctx, "failed to output the result", "error", dataErr.Error())
	}
	return nil
}

// deliver attaches each bundle to the result, or writes it to --output-dir.
func (o *StoreGetOp) deliver(ctx context.Context, found []SubjectBundles, raw map[string][]byte) error {
	dir := o.config.GetString(flags.StoreGetOutputDir)
	if dir == "" {
		for i := range found {
			for j := range found[i].Bundles {
				data := raw[found[i].Bundles[j].BundleDigest]
				if !json.Valid(data) {
					found[i].Bundles[j].Error = "the stored object is not valid JSON; use --output-dir to retrieve it"
					o.logger.WarnContext(ctx, "stored object is not valid JSON", "bundle_digest", found[i].Bundles[j].BundleDigest)
					continue
				}
				found[i].Bundles[j].Bundle = json.RawMessage(data)
			}
		}
		return nil
	}

	if err := os.MkdirAll(dir, storeDirMode); err != nil {
		return pkgerrors.WrapWithContext(err, "file", "mkdir", fmt.Sprintf("failed to create %s", dir))
	}
	written := make(map[string]string, len(raw))
	for i := range found {
		for j := range found[i].Bundles {
			digest := found[i].Bundles[j].BundleDigest
			if _, done := written[digest]; !done {
				path, err := writeBundleFile(dir, digest, raw[digest])
				if err != nil {
					return err
				}
				o.logger.DebugContext(ctx, "wrote bundle", "path", path)
				written[digest] = path
			}
			found[i].Bundles[j].File = written[digest]
		}
	}
	return nil
}

// writeBundleFile writes a bundle to <dir>/<digest>.sigstore.json, byte for
// byte. The name is content-addressed, so a file that is already there with the
// same bytes is left alone, and one with different bytes is an error rather
// than an overwrite.
func writeBundleFile(dir, digest string, data []byte) (string, error) {
	path := filepath.Join(dir, digest+store.ObjectSuffix)

	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, storeFileMode)
	if errors.Is(err, fs.ErrExist) {
		existing, readErr := os.ReadFile(path)
		if readErr != nil {
			return "", pkgerrors.WrapWithContext(readErr, "file", "read", fmt.Sprintf("failed to read %s", path))
		}
		if !bytes.Equal(existing, data) {
			return "", pkgerrors.NewWithContext("file", "write", fmt.Sprintf("%s exists with different contents", path)).
				Suggest("Remove the file, or write to an empty directory")
		}
		return path, nil
	}
	if err != nil {
		return "", pkgerrors.WrapWithContext(err, "file", "write", fmt.Sprintf("failed to create %s", path))
	}

	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		_ = os.Remove(path)
		return "", pkgerrors.WrapWithContext(err, "file", "write", fmt.Sprintf("failed to write %s", path))
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(path)
		return "", pkgerrors.WrapWithContext(err, "file", "write", fmt.Sprintf("failed to write %s", path))
	}
	return path, nil
}

// predicateTypeOf returns the predicate type of the statement a bundle carries,
// or "" if it does not hold one.
func predicateTypeOf(data []byte) string {
	statement, err := intoto.StatementFromBundleJSON(data)
	if err != nil {
		return ""
	}
	return statement.PredicateType
}

// getError turns a store error into one that says what to do about it.
func (o *StoreGetOp) getError(err error, key store.Key) error {
	wrapped := pkgerrors.WrapWithContext(err, "store", "get", fmt.Sprintf("failed to look up %s", key))
	switch {
	case errors.Is(err, store.ErrTooManyObjects), errors.Is(err, store.ErrObjectTooLarge):
		return wrapped.Suggest(
			"The store holds more under this digest than the read limit allows, which can mean junk was written there",
			"Raise --max-objects or --max-object-size only if the volume is expected",
		)
	case errors.Is(err, store.ErrUnsafePath):
		return wrapped.Suggest(
			"The store directory has a symbolic link below --dir, which the store never follows because it could lead outside the directory",
			"Replace the link with a real directory, or point --dir at the link's target. --dir itself may be a link",
		)
	default:
		return wrapped.Suggest(
			"A lookup that cannot be answered completely fails, because a partial answer could hide evidence",
			"For S3, check the credentials, the region, and that the role may list and read the bucket",
		)
	}
}

// summarize prints the totals.
func (o *StoreGetOp) summarize() {
	total := 0
	for _, entry := range o.result.Subjects {
		total += len(entry.Bundles)
		switch len(entry.Bundles) {
		case 0:
			o.output.Warning("%s: no attestations stored", entry.Subject)
		default:
			o.output.List("%s: %d attestation(s)", entry.Subject, len(entry.Bundles))
		}
	}
	o.output.Success("Found %d attestation(s) for %d subject(s)", total, len(o.result.Subjects))
}
