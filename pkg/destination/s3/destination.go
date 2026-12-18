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

// Package s3 provides a destination that stores signed attestation bundles in
// an S3 bucket, keyed by the digest of the subject they describe.
//
// The destination is a thin wrapper over store.Put, so there is one place that
// builds keys. Every usable subject digest of the attestation gets one object:
//
//	[<prefix>/]<algorithm>/<value>/<bundle-digest>.sigstore.json
//
// Bundles are stored exactly as signed, with a conditional write so an existing
// object is never replaced. Writing the same attestation twice changes nothing.
//
// The destination has no credential settings and uses the default AWS
// credential chain, which in a GitHub Actions job picks up the role the
// workflow assumed. It writes individual attestations only: a collection
// carries the union of its members' subjects, and nothing reads one.
//
// Settings: bucket (required), region, prefix, endpoint, path_style,
// max_object_size, timeout and algorithms.
package s3

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aws/smithy-go"
	"github.com/thomsonreuters/stamp/pkg/destination"
	"github.com/thomsonreuters/stamp/pkg/store"
)

// destinationType is the registered type name.
const destinationType = "s3"

// ErrCollectionNotSupported is returned when asked to write a collection attestation.
var ErrCollectionNotSupported = errors.New(
	"the s3 destination stores individual attestations only; use output mode \"individual\"")

// Compile-time interface check.
var (
	_ destination.Destination         = (*Destination)(nil)
	_ destination.CollectionSupporter = (*Destination)(nil)
)

// opener builds the store for a configuration.
type opener func(ctx context.Context, cfg store.S3Config) (store.Store, error)

// Destination writes attestations to S3.
type Destination struct {
	mu       sync.Mutex
	config   *Config
	store    store.Store
	injected bool
	observer store.Observer
	open     opener
}

// Option customizes a Destination.
type Option func(*Destination)

// WithObserver reports store metrics events to obs.
func WithObserver(obs store.Observer) Option {
	return func(d *Destination) { d.observer = obs }
}

// WithStore makes the destination write through s instead of opening an S3
// store from its configuration. Use it to share one store between a
// destination and a reader, or in tests.
func WithStore(s store.Store) Option {
	return func(d *Destination) {
		d.store = s
		d.injected = true
	}
}

func init() {
	destination.Register(destinationType, func() destination.Destination {
		return New()
	})
}

// New creates an s3 destination. It must be configured before use.
func New(opts ...Option) *Destination {
	d := &Destination{
		config: DefaultConfig(),
		open: func(ctx context.Context, cfg store.S3Config) (store.Store, error) {
			return store.OpenS3Store(ctx, cfg)
		},
	}
	for _, opt := range opts {
		opt(d)
	}
	return d
}

// Type returns the destination type identifier.
func (d *Destination) Type() string { return destinationType }

// Name returns the human-readable name.
func (d *Destination) Name() string { return "Amazon S3" }

// Description returns a description of the destination.
func (d *Destination) Description() string {
	return "Store signed attestations in an S3 bucket, keyed by subject digest"
}

// SupportsAggregate reports that aggregate mode is not supported: each
// attestation is its own object.
func (d *Destination) SupportsAggregate() bool { return false }

// SupportsCollections reports that collection attestations are not stored: a
// collection carries the union of its members' subjects, and no policy reads one.
func (d *Destination) SupportsCollections() bool { return false }

// ValidateConfig validates the destination configuration.
func (d *Destination) ValidateConfig(config map[string]any) error {
	cfg, err := configFromMap(config)
	if err == nil {
		err = cfg.Validate()
	}
	if err != nil {
		return destination.ErrConfigurationInvalid("validation", err)
	}
	return nil
}

// Configure applies the configuration. The S3 client is opened on first use,
// so configuring does not need AWS credentials or network access.
func (d *Destination) Configure(config map[string]any) error {
	cfg, err := configFromMap(config)
	if err == nil {
		err = cfg.Validate()
	}
	if err != nil {
		return fmt.Errorf("invalid configuration: %w", err)
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	d.config = cfg
	if !d.injected {
		d.store = nil
	}
	return nil
}

// GetConfigSchema returns the configuration schema.
func (d *Destination) GetConfigSchema() []destination.ConfigField {
	return []destination.ConfigField{
		{
			Name:        keyBucket,
			Type:        "string",
			Required:    true,
			Description: "Bucket to write attestations to. No credentials are configured here: the default AWS credential chain is used.",
			Examples:    []string{"my-attestations"},
		},
		{
			Name:        keyRegion,
			Type:        "string",
			Required:    false,
			Description: "Region of the bucket. When empty, the AWS default chain decides (AWS_REGION, shared config).",
			EnvVar:      "AWS_REGION",
			Examples:    []string{"us-east-1"},
		},
		{
			Name:        keyPrefix,
			Type:        "string",
			Required:    false,
			Default:     "",
			Description: "Optional key prefix inside the bucket. Objects are stored at <prefix>/<algorithm>/<value>/<bundle-digest>.sigstore.json. Template variables are not supported: the key is derived from the subject digest.",
			Examples:    []string{"attestations", "team-1/prod"},
		},
		{
			Name:        keyEndpoint,
			Type:        "string",
			Required:    false,
			Description: "Endpoint override for S3-compatible stores such as MinIO.",
			Examples:    []string{"http://localhost:9000"},
		},
		{
			Name:        keyPathStyle,
			Type:        "bool",
			Required:    false,
			Default:     false,
			Description: "Use path-style addressing, which most S3-compatible stores need.",
		},
		{
			Name:        keyMaxObjectSize,
			Type:        "int",
			Required:    false,
			Default:     store.DefaultMaxObjectSize,
			Description: "Largest bundle, in bytes, that will be written.",
		},
		{
			Name:        keyAlgorithms,
			Type:        "[]string",
			Required:    false,
			Description: "Write only these subject digest names (sha256, gitCommit, gitTree). Empty writes every one the statement carries. Set it to match the role's permissions: a writer allowed to put under gitCommit/ only should list gitCommit, because a git attestation also carries a sha256 digest.",
			Examples:    []string{"gitCommit", "gitCommit,gitTree"},
		},
		{
			Name:        keyTimeout,
			Type:        "string",
			Required:    false,
			Default:     store.DefaultS3Timeout.String(),
			Description: "Time limit for writing one attestation, including retries.",
			Examples:    []string{"30s", "1m"},
		},
	}
}

// snapshot is what one operation uses from the configuration. It is taken under
// one lock and used throughout: a write that read the store, the digest filter
// and the time limit separately could mix one configuration's bucket with
// another's filter or limit.
type snapshot struct {
	store      store.Store
	algorithms []string
	timeout    time.Duration
}

// snapshot returns the current configuration's store, opening it on first use,
// with the digest names it may write under and the time limit of one write.
func (d *Destination) snapshot(ctx context.Context) (snapshot, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	if d.store == nil {
		if d.config.Bucket == "" {
			return snapshot{}, errors.New("s3 destination is not configured: bucket is required")
		}
		s, err := d.open(ctx, d.config.storeConfig(d.observer))
		if err != nil {
			return snapshot{}, err
		}
		d.store = s
	}
	return snapshot{store: d.store, algorithms: slices.Clone(d.config.Algorithms), timeout: d.config.Timeout}, nil
}

// WriteTimeout is the limit on one write, so the manager allows for it. Write
// enforces the same value itself, whatever limit the store carries, so the
// figure announced here is an upper bound on one write.
func (d *Destination) WriteTimeout() time.Duration {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.config.Timeout
}

// Write stores one attestation under each of its subject digests.
func (d *Destination) Write(ctx context.Context, attestation *destination.Attestation) (*destination.WriteResult, error) {
	if attestation == nil {
		return nil, destination.NewDestinationError(destinationType, "validate",
			errors.New("attestation is nil"), false)
	}
	if attestation.IsCollection {
		return nil, destination.NewDestinationError(destinationType, "validate", ErrCollectionNotSupported, false)
	}
	if err := ctx.Err(); err != nil {
		return nil, destination.NewDestinationError(destinationType, "context_cancelled", err, false)
	}

	snap, err := d.snapshot(ctx)
	if err != nil {
		return nil, destination.NewDestinationError(destinationType, "open_store", err, false)
	}

	// The limit of the configuration the write started under. The caller's ctx
	// is kept for classifying the error: only its own expiry is final.
	putCtx, cancel := context.WithTimeout(ctx, snap.timeout)
	defer cancel()

	start := time.Now()
	put, err := snap.store.Put(putCtx, attestation.Bundle, store.FilterSubjects(attestation.Subjects, snap.algorithms), putOptions(attestation)...)
	if err != nil {
		return nil, destination.NewDestinationError(destinationType, "put",
			fmt.Errorf("failed to store attestation %s: %w", attestation.ID, err), retryable(ctx, err))
	}

	result := resultFrom(put, int64(len(attestation.Bundle)), time.Since(start))
	if len(put.DroppedHints) > 0 {
		result.Metadata[destination.MetadataHintsDropped] = joinHints(put.DroppedHints)
	}
	return result, nil
}

// joinHints reads "predicate-type (too_large), note (not_ascii)".
func joinHints(hints []store.DroppedHint) string {
	parts := make([]string, len(hints))
	for i, hint := range hints {
		parts[i] = hint.String()
	}
	return strings.Join(parts, ", ")
}

// putOptions carries the attestation's predicate type to the store as a hint.
func putOptions(attestation *destination.Attestation) []store.PutOption {
	if attestation.PredicateType == "" {
		return nil
	}
	return []store.PutOption{store.WithMetadata(map[string]string{store.MetadataPredicateType: attestation.PredicateType})}
}

// resultFrom summarizes a store write. The location and ID are those of the
// first object, in key order.
func resultFrom(put *store.PutResult, size int64, elapsed time.Duration) *destination.WriteResult {
	locations := make([]string, 0, len(put.Objects))
	existed := 0
	for _, obj := range put.Objects {
		locations = append(locations, obj.Location)
		if obj.Existed {
			existed++
		}
	}

	result := &destination.WriteResult{
		Timestamp: put.Timestamp,
		Size:      size,
		Metadata: map[string]string{
			"objects":     strconv.Itoa(len(put.Objects)),
			"existed":     strconv.Itoa(existed),
			"locations":   strings.Join(locations, ","),
			"duration_ms": strconv.FormatInt(elapsed.Milliseconds(), 10),
		},
	}
	if len(put.Objects) > 0 {
		result.Location = put.Objects[0].Location
		result.ID = put.Objects[0].ID
	}
	return result
}

// WriteBatch writes the attestations one after another. It stops at the first
// failure and returns the results so far.
func (d *Destination) WriteBatch(
	ctx context.Context,
	attestations []*destination.Attestation,
	_ destination.WriteOptions,
) ([]*destination.WriteResult, error) {
	results := make([]*destination.WriteResult, 0, len(attestations))
	for _, attestation := range attestations {
		result, err := d.Write(ctx, attestation)
		if err != nil {
			return results, err
		}
		results = append(results, result)
	}
	return results, nil
}

// HealthCheck verifies the bucket is reachable.
func (d *Destination) HealthCheck(ctx context.Context) error {
	snap, err := d.snapshot(ctx)
	if err != nil {
		return destination.NewDestinationError(destinationType, "health_check", err, false)
	}
	if err := snap.store.HealthCheck(ctx); err != nil {
		return destination.NewDestinationError(destinationType, "health_check", err, false)
	}
	return nil
}

// Close releases resources. The S3 client holds none that need closing.
func (d *Destination) Close(context.Context) error { return nil }

// retryable decides whether the manager should try a failed write again.
// Bad input and permission problems will not fix themselves; throttling,
// server errors and network failures might.
func retryable(ctx context.Context, err error) bool {
	switch {
	case errors.Is(err, store.ErrInvalidKey),
		errors.Is(err, store.ErrEmptyBundle),
		errors.Is(err, store.ErrNoSubjects),
		errors.Is(err, store.ErrObjectTooLarge):
		return false
	case errors.Is(err, context.Canceled):
		return false
	case errors.Is(err, context.DeadlineExceeded):
		// The store's own timeout fired while the caller still has time left.
		return ctx.Err() == nil
	}

	if !clientFault(err) {
		return true
	}
	// A request the service rejected. These few say "try again later".
	if apiErr, ok := errors.AsType[smithy.APIError](err); ok {
		switch apiErr.ErrorCode() {
		case "ConditionalRequestConflict", "RequestTimeout", "SlowDown", "Throttling", "ThrottlingException":
			return true
		}
	}
	switch httpStatus(err) {
	case http.StatusRequestTimeout, http.StatusConflict, http.StatusTooManyRequests:
		return true
	}
	return false
}

// clientFault reports whether the service rejected the request itself, as
// opposed to failing to handle it or never being reached. The SDK does not set
// an error fault on the S3 errors it decodes, so the HTTP status is what says:
// 4xx is the caller's doing.
func clientFault(err error) bool {
	if apiErr, ok := errors.AsType[smithy.APIError](err); ok && apiErr.ErrorFault() == smithy.FaultClient {
		return true
	}
	status := httpStatus(err)
	return status >= http.StatusBadRequest && status < http.StatusInternalServerError
}

// httpStatus returns the HTTP status of the response behind err, or 0 when
// there was none, as for a refused connection.
func httpStatus(err error) int {
	var withStatus interface{ HTTPStatusCode() int }
	if errors.As(err, &withStatus) {
		return withStatus.HTTPStatusCode()
	}
	return 0
}
