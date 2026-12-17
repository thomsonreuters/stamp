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

// Package store defines how signed attestation bundles are stored and found by
// the digest of the subject they describe.
//
// Each bundle is one object, stored verbatim under every subject digest it
// attests to:
//
//	[<prefix>/]<algorithm>/<value>/<bundle-digest>.sigstore.json
//
// where <algorithm> is the digest name as it appears in the statement subject
// (sha256, gitCommit, gitTree), <value> is lowercase hex, and <bundle-digest>
// is the SHA-256 of the stored bytes. Writing the same bundle twice therefore
// changes nothing, and a reader can detect an object whose bytes do not match
// its key.
//
// This package holds the Store interface and the rules every implementation
// shares: key validation, key building, read limits and the digest check.
// Bundles are never trusted because of where they are stored; callers verify
// signatures when they read.
package store

import (
	"context"
	"errors"
	"maps"
	"time"

	"github.com/thomsonreuters/stamp/pkg/intoto"
)

// Sentinel errors returned by Store implementations.
var (
	// ErrInvalidKey is returned when an algorithm or digest value fails validation.
	ErrInvalidKey = errors.New("invalid store key")

	// ErrEmptyBundle is returned when Put is given no bundle bytes.
	ErrEmptyBundle = errors.New("bundle is empty")

	// ErrNoSubjects is returned when none of a statement's subject digests can be used as a key.
	ErrNoSubjects = errors.New("no usable subject digest")

	// ErrTooManyObjects is returned when a prefix holds more objects than the configured limit.
	ErrTooManyObjects = errors.New("too many objects under prefix")

	// ErrObjectTooLarge is returned when an object, or a bundle being written, exceeds the size limit.
	ErrObjectTooLarge = errors.New("object too large")

	// ErrUnsafePath is returned when a directory store finds a symbolic link
	// below its root. The store never follows one: it could lead outside the root.
	ErrUnsafePath = errors.New("unsafe path in the store")
)

// Store keeps signed attestation bundles and finds them by subject digest.
// Implementations must be safe for concurrent use.
type Store interface {
	// Get returns every bundle stored under the given subject digest.
	// An empty prefix returns an empty slice and no error. Any other failure,
	// including a prefix over its object or size limit, is an error: a partial
	// answer could hide real evidence behind junk.
	// Objects whose bytes do not match the digest in their key are dropped.
	Get(ctx context.Context, algorithm, value string) ([][]byte, error)

	// Put stores the bundle verbatim under each usable subject digest.
	// Writing a bundle that is already stored is not an error. Options carry
	// hints an implementation may store beside the object; see WithMetadata.
	Put(ctx context.Context, bundle []byte, subjects []intoto.Subject, opts ...PutOption) (*PutResult, error)

	// HealthCheck verifies the store is reachable. It must be cheap.
	HealthCheck(ctx context.Context) error
}

// MetadataPredicateType is the metadata key holding the predicate type URI of
// the attestation. It is a hint for people browsing the bucket and for
// tooling: nothing is allowed to trust it, because the signed statement inside
// the bundle is what counts.
const MetadataPredicateType = "predicate-type"

// PutOption customizes one Put.
type PutOption func(*putOptions)

type putOptions struct {
	metadata map[string]string
}

// WithMetadata attaches hints to the stored object, such as MetadataPredicateType.
// Implementations keep what their backend can hold and drop the rest; it never
// affects the object's key, so the same bundle with different hints is the same
// object. The filesystem store has nowhere to put them and ignores them.
func WithMetadata(metadata map[string]string) PutOption {
	return func(o *putOptions) {
		if o.metadata == nil {
			o.metadata = make(map[string]string, len(metadata))
		}
		maps.Copy(o.metadata, metadata)
	}
}

// PutMetadata returns the hints the options carry. Implementations of Store
// call it to honour WithMetadata.
func PutMetadata(opts ...PutOption) map[string]string {
	var o putOptions
	for _, opt := range opts {
		opt(&o)
	}
	return o.metadata
}

// PutResult describes where a bundle was written.
type PutResult struct {
	// Objects has one entry per subject key, in key order.
	Objects []PutObject

	// Timestamp is when the write completed.
	Timestamp time.Time

	// DroppedHints lists the hints given with WithMetadata that the store could
	// not keep with the object, and why. A hint never fails a write, so this is
	// the only place the loss shows. Empty when every hint was kept.
	DroppedHints []DroppedHint
}

// DroppedHint is a metadata hint a store did not keep.
type DroppedHint struct {
	// Key is the hint's key, as given.
	Key string

	// Reason is one of the HintDropped constants.
	Reason string
}

// Why a hint was dropped.
const (
	HintDroppedInvalidKey = "invalid_key" // not a lowercase token of at most 64 characters
	HintDroppedEmpty      = "empty"       // nothing but whitespace
	HintDroppedNotASCII   = "not_ascii"   // not printable ASCII, so not safe as an HTTP header
	HintDroppedTooLarge   = "too_large"   // would take the metadata past what S3 allows
)

// String reads "key (reason)".
func (h DroppedHint) String() string { return h.Key + " (" + h.Reason + ")" }

// PutObject describes the object written under one subject key.
type PutObject struct {
	// Key is the subject digest the object is stored under.
	Key Key

	// Location is where the object lives (an s3:// URL or a file path).
	Location string

	// ID is an implementation-specific identifier, such as an S3 ETag.
	ID string

	// Existed is true when the object was already stored and nothing was written.
	Existed bool
}

// Limits bounds what a single Get will read, so junk under one digest
// results in an error and not in an unbounded read.
type Limits struct {
	// MaxObjects is the most objects Get will accept under one prefix.
	MaxObjects int

	// MaxObjectSize is the largest object, in bytes, Get or Put will accept.
	MaxObjectSize int64
}

// Default limits. A signed bundle with certificate and transparency proofs is
// tens of kilobytes; these leave generous headroom.
const (
	DefaultMaxObjects          = 1000
	DefaultMaxObjectSize int64 = 5 << 20
)

// DefaultLimits returns the default read limits.
func DefaultLimits() Limits {
	return Limits{MaxObjects: DefaultMaxObjects, MaxObjectSize: DefaultMaxObjectSize}
}

// WithDefaults returns l with unset (non-positive) fields replaced by defaults.
func (l Limits) WithDefaults() Limits {
	if l.MaxObjects <= 0 {
		l.MaxObjects = DefaultMaxObjects
	}
	if l.MaxObjectSize <= 0 {
		l.MaxObjectSize = DefaultMaxObjectSize
	}
	return l
}
