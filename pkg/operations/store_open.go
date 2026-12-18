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
	"fmt"
	"path/filepath"
	"strings"

	"github.com/thomsonreuters/stamp/pkg/config"
	"github.com/thomsonreuters/stamp/pkg/config/flags"
	pkgerrors "github.com/thomsonreuters/stamp/pkg/errors"
	"github.com/thomsonreuters/stamp/pkg/logger"
	"github.com/thomsonreuters/stamp/pkg/store"
	"github.com/thomsonreuters/stamp/pkg/validation"
)

const (
	storeDirMode  = 0o755
	storeFileMode = 0o644
)

// openedStore is an attestation store opened from the --dir or --bucket flags.
type openedStore struct {
	store store.Store

	// where describes the store for messages, such as s3://bucket/prefix.
	where string

	// counters collects what the store did, for the debug log and for warnings.
	counters *store.Counters
}

// validateStoreLocation checks the flags that say where the store is. The flag
// constraints catch most conflicts, but an operation can be used as a library
// without them, so the rules are checked here too.
func validateStoreLocation(cfg config.ConfigurationIface, validator *pkgerrors.ValidationError) {
	dir := cfg.GetString(flags.StoreDir)
	bucket := cfg.GetString(flags.StoreBucket)

	switch {
	case dir == "" && bucket == "":
		validator.AddError("store", "a store is required: use --dir for a directory or --bucket for S3")
	case dir != "" && bucket != "":
		validator.AddError("store", "--dir and --bucket are mutually exclusive")
	}

	if bucket != "" {
		validateS3Location(cfg, validator)
		if cfg.GetBool(flags.StoreNoHardLinks) {
			validator.AddError("no-hard-links", "--no-hard-links applies to a directory store, not to --bucket")
		}
	}
	if dir != "" {
		for flag, path := range map[string]string{"region": flags.StoreRegion, "endpoint": flags.StoreEndpoint} {
			if cfg.GetString(path) != "" {
				validator.AddError(flag, fmt.Sprintf("--%s applies to an S3 store, not to --dir", flag))
			}
		}
		if cfg.GetBool(flags.StorePathStyle) {
			validator.AddError("path-style", "--path-style applies to an S3 store, not to --dir")
		}
	}

	if err := store.ValidatePrefix(cfg.GetString(flags.StorePrefix)); err != nil {
		validator.AddError("prefix", err.Error())
	}
	if cfg.GetInt(flags.StoreMaxObjectSize) < 0 {
		validator.AddError("max-object-size", "must not be negative")
	}
	if cfg.GetInt(flags.StoreMaxObjects) < 0 {
		validator.AddError("max-objects", "must not be negative")
	}
}

func validateS3Location(cfg config.ConfigurationIface, validator *pkgerrors.ValidationError) {
	bucket := cfg.GetString(flags.StoreBucket)
	if strings.ContainsAny(bucket, "/ \t\n") {
		validator.AddError("bucket", fmt.Sprintf("%q must be a bucket name, not a path or URL", bucket))
	}
	if err := validation.ValidateURLFormat(cfg.GetString(flags.StoreEndpoint), cfg.GetBool(flags.Insecure), "S3 endpoint"); err != nil {
		validator.AddError("endpoint", err.Error())
	}
}

// storeSuggestions are added to every validation error that concerns the store.
var storeSuggestions = []string{
	"Use --dir <path> for a filesystem store, or --bucket <name> for S3",
	"S3 uses the default AWS credential chain; there are no credential flags",
}

// openStore opens the store the flags select.
func openStore(ctx context.Context, cfg config.ConfigurationIface, log logger.Logger) (*openedStore, error) {
	counters := &store.Counters{}
	limits := store.Limits{
		MaxObjectSize: int64(cfg.GetInt(flags.StoreMaxObjectSize)),
		MaxObjects:    cfg.GetInt(flags.StoreMaxObjects),
	}
	prefix := cfg.GetString(flags.StorePrefix)

	if dir := cfg.GetString(flags.StoreDir); dir != "" {
		fileStore, err := store.NewFileStore(store.FileConfig{
			Root: dir, Prefix: prefix, Limits: limits, NoHardLinks: cfg.GetBool(flags.StoreNoHardLinks), Observer: counters,
		})
		if err != nil {
			return nil, pkgerrors.WrapWithContext(err, "store", "open", "failed to open the directory store")
		}
		log.DebugContext(ctx, "opened directory store", "dir", dir, "prefix", prefix)
		return &openedStore{store: fileStore, where: filepath.Join(dir, filepath.FromSlash(prefix)), counters: counters}, nil
	}

	bucket := cfg.GetString(flags.StoreBucket)
	s3Store, err := store.OpenS3Store(ctx, store.S3Config{
		Bucket:       bucket,
		Region:       cfg.GetString(flags.StoreRegion),
		Prefix:       prefix,
		Endpoint:     cfg.GetString(flags.StoreEndpoint),
		UsePathStyle: cfg.GetBool(flags.StorePathStyle),
		Limits:       limits,
		Timeout:      cfg.GetDuration(flags.Timeout),
		Observer:     counters,
	})
	if err != nil {
		return nil, pkgerrors.WrapWithContext(err, "store", "open", "failed to open the S3 store").
			Suggest("Check AWS credentials: the default chain reads AWS_* environment variables, shared config and web identity")
	}
	log.DebugContext(ctx, "opened S3 store", "bucket", bucket, "prefix", prefix)

	where := "s3://" + bucket
	if prefix != "" {
		where += "/" + strings.Trim(prefix, "/")
	}
	return &openedStore{store: s3Store, where: where, counters: counters}, nil
}

// logStats writes what the store did to the debug log.
func (s *openedStore) logStats(ctx context.Context, log logger.Logger) {
	snap := s.counters.Snapshot()
	log.DebugContext(ctx, "store statistics",
		"gets", snap.Gets, "objects_returned", snap.ObjectsReturned, "objects_dropped", snap.ObjectsDropped,
		"list_calls", snap.List.Count, "list_mean_ms", snap.List.Mean().Milliseconds(), "list_max_ms", snap.List.Max.Milliseconds(),
		"reads", snap.Read.Count, "read_mean_ms", snap.Read.Mean().Milliseconds(), "read_max_ms", snap.Read.Max.Milliseconds(),
		"writes_created", snap.WritesCreated, "writes_existed", snap.WritesExisted, "writes_failed", snap.WritesFailed,
		"write_retries", snap.WriteRetries)
}
